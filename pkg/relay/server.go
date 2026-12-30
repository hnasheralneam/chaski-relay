package relay

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hnasheralneam/chaski-relay/proto"

	"github.com/gorilla/websocket"
)

const (
	wsReadLimit           = 6*proto.MaxBodyBytes + 16<<10
	wsWriteTimeout        = 10 * time.Second
	wsPingInterval        = 30 * time.Second
	rateWindow            = time.Minute
	rateLimitMsgs         = 30
	rateLimitCtrl         = 20
	rateLimitEphemeral    = 120
	rateLimitUploads      = 20
	unlinkedAttachmentTTL = time.Hour
	attachmentPurgeEvery  = 10 * time.Minute
	maxRateBuckets        = 4096
)

type Server struct {
	store      *Store
	version    string
	adminToken string
	publicURL  string
	upgrader   websocket.Upgrader

	wsWG    sync.WaitGroup
	mu      sync.RWMutex
	closed  bool
	conns   map[*websocket.Conn]struct{}
	clients map[*client]struct{}
	tokens  map[string]string // session_token -> member_id

	uploadLimiter *memberRateLimiter
	purgeMu       sync.Mutex
	lastPurge     time.Time
}

type memberRateLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	limit   int
	buckets map[string][]time.Time
	lastGC  time.Time
}

func newMemberRateLimiter(window time.Duration, limit int) *memberRateLimiter {
	return &memberRateLimiter{
		window:  window,
		limit:   limit,
		buckets: make(map[string][]time.Time),
	}
}

func (l *memberRateLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	if now.Sub(l.lastGC) >= l.window || len(l.buckets) > maxRateBuckets {
		for k, times := range l.buckets {
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(l.buckets, k)
			} else {
				l.buckets[k] = kept
			}
		}
		l.lastGC = now
	}
	if _, exists := l.buckets[key]; !exists && len(l.buckets) >= maxRateBuckets {
		return false
	}
	times := l.buckets[key]
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.buckets[key] = kept
		return false
	}
	l.buckets[key] = append(kept, now)
	return true
}

type client struct {
	conn      *websocket.Conn
	member    proto.Member
	token     string
	send      chan []byte
	ready     bool // protected by Server.mu; prevents broadcasts from preceding FrameReady
	rateMu    sync.Mutex
	msgTimes  []time.Time
	ctrlTimes []time.Time
	ephTimes  []time.Time
}

func NewServer(st *Store, version, adminToken, publicURL string) *Server {
	if adminToken != "" && st != nil {
		st.SetAdminManaged(true)
	}
	return &Server{
		store:         st,
		version:       version,
		adminToken:    adminToken,
		publicURL:     publicURL,
		upgrader:      websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		conns:         make(map[*websocket.Conn]struct{}),
		clients:       make(map[*client]struct{}),
		tokens:        make(map[string]string),
		uploadLimiter: newMemberRateLimiter(rateWindow, rateLimitUploads),
	}
}

func (s *Server) Store() *Store { return s.store }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/ws", s.handleWS)
	mux.HandleFunc("GET /v1/channels/{id}/messages", s.handleListMessages)
	mux.HandleFunc("POST /v1/attachments", s.handleUploadAttachment)
	mux.HandleFunc("GET /v1/attachments/{id}", s.handleDownloadAttachment)
	mux.HandleFunc("POST /v1/admin/invites", s.handleCreateInvite)
	mux.HandleFunc("POST /v1/admin/sync-channels", s.handleAdminSyncChannels)
	mux.HandleFunc("GET /v1/admin/members", s.handleAdminListMembers)
	mux.HandleFunc("PUT /v1/admin/members/{external}", s.handleAdminSyncMember)
	mux.HandleFunc("DELETE /v1/admin/members/{id}", s.handleAdminRevokeMember)
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"name":        s.store.Info().Name,
		"fingerprint": s.store.Info().Fingerprint,
		"version":     s.version,
	})
}

func (s *Server) checkAdmin(w http.ResponseWriter, r *http.Request) bool {
	if s.adminToken == "" {
		writeErr(w, http.StatusForbidden, "admin API is disabled (set CHASKI_RELAY_ADMIN_TOKEN)")
		return false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
		writeErr(w, http.StatusUnauthorized, proto.CodeUnauthorized)
		return false
	}
	return true
}

func (s *Server) sessionMember(r *http.Request) string {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		return ""
	}
	s.mu.RLock()
	memberID := s.tokens[tok]
	s.mu.RUnlock()
	return memberID
}

// memberOf returns a copy of the client's current identity. SyncMember changes it while frames are being handled.
func (s *Server) memberOf(c *client) proto.Member {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return c.member
}

// CreateInvite creates an invite directly (useful when embedded in-process).
func (s *Server) CreateInvite(opts InviteOpts) (code, inviteURI string, err error) {
	code, err = s.store.CreateInviteWithOpts(opts)
	if err != nil {
		return "", "", err
	}
	if s.publicURL != "" {
		inviteURI = proto.FormatInvite(s.publicURL, code)
	}
	return code, inviteURI, nil
}

// SyncRoleChannels ensures role-scoped channels exist and pushes new or re-scoped channels to eligible online clients.
func (s *Server) SyncRoleChannels(roles []string) ([]proto.Channel, error) {
	created, rescoped, err := s.store.syncRoleChannels(roles)
	if err != nil {
		return nil, err
	}
	for _, ch := range created {
		chCopy := ch
		s.broadcastScoped(chCopy.RoleScope, proto.Frame{Type: proto.FrameChannelNew, Channel: &chCopy})
	}
	if len(rescoped) > 0 {
		s.broadcastChannelsSync()
	}
	return created, nil
}

// SyncMember updates a managed member's verified display name and roles and refreshes their live channel list.
func (s *Server) SyncMember(externalUser, displayName string, roles []string) error {
	ids, err := s.store.SyncMember(externalUser, displayName, roles)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	norm := normalizeRoles(roles)
	s.mu.Lock()
	var matched []*client
	for c := range s.clients {
		if slices.Contains(ids, c.member.ID) {
			if displayName = strings.TrimSpace(displayName); displayName != "" {
				c.member.DisplayName = displayName
			}
			c.member.Roles = norm
			c.member.Verified = true
			matched = append(matched, c)
		}
	}
	s.mu.Unlock()
	for _, c := range matched {
		m := s.memberOf(c)
		m.Online = true
		s.broadcastAll(proto.Frame{Type: proto.FrameMemberNew, Member: &m})
		if chs, err := s.store.ListChannelsFor(m.ID); err == nil {
			s.sendTo(c, proto.Frame{Type: proto.FrameChannelsSync, Channels: chs})
		}
	}
	return nil
}

// SetServerName updates the server's display name and notifies connected clients.
func (s *Server) SetServerName(name string) error {
	if err := s.store.SetServerName(name); err != nil {
		return err
	}
	info := s.store.Info()
	s.broadcastAll(proto.Frame{Type: proto.FrameServerUpdate, ServerName: info.Name})
	return nil
}

// RevokeMember bans a member by ID or external_user and disconnects all active sessions.
func (s *Server) RevokeMember(idOrExternal string) ([]string, error) {
	ids, err := s.store.RevokeMember(idOrExternal)
	if err != nil || len(ids) == 0 {
		return ids, err
	}
	s.mu.Lock()
	var toClose []*client
	for c := range s.clients {
		if slices.Contains(ids, c.member.ID) {
			toClose = append(toClose, c)
		}
	}
	for tok, mid := range s.tokens {
		if slices.Contains(ids, mid) {
			delete(s.tokens, tok)
		}
	}
	s.mu.Unlock()
	for _, c := range toClose {
		s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeRevoked, ErrMessage: "membership revoked"})
	}
	if len(toClose) > 0 {
		// Give writeLoop a brief window to flush the revoked error frame before tearing down the sockets.
		time.Sleep(50 * time.Millisecond)
		for _, c := range toClose {
			_ = c.conn.Close()
		}
	}
	for _, id := range ids {
		s.broadcastAll(proto.Frame{Type: proto.FrameMemberRemoved, MemberID: id})
	}
	return ids, nil
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdmin(w, r) {
		return
	}
	var req struct {
		MaxUses      int      `json:"max_uses"`
		ExpiresHours int      `json:"expires_hours"`
		ExternalUser string   `json:"external_user"`
		DisplayName  string   `json:"display_name"`
		Roles        []string `json:"roles"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.MaxUses < 0 || req.ExpiresHours < 0 {
		writeErr(w, http.StatusBadRequest, "max_uses and expires_hours must be non-negative")
		return
	}
	if req.ExpiresHours > maxInviteExpiresHours {
		writeErr(w, http.StatusBadRequest, "expires_hours exceeds maximum (87600)")
		return
	}
	code, err := s.store.CreateInviteWithOpts(InviteOpts{
		MaxUses:      req.MaxUses,
		ExpiresIn:    time.Duration(req.ExpiresHours) * time.Hour,
		ExternalUser: req.ExternalUser,
		DisplayName:  req.DisplayName,
		Roles:        req.Roles,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	pub := s.publicURL
	if pub == "" {
		pub = "http://" + r.Host
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"invite_uri": proto.FormatInvite(pub, code),
	})
}

func (s *Server) handleAdminSyncChannels(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdmin(w, r) {
		return
	}
	var req struct {
		Roles []string `json:"roles"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	created, err := s.SyncRoleChannels(req.Roles)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if created == nil {
		created = []proto.Channel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "created": created})
}

func (s *Server) handleAdminListMembers(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdmin(w, r) {
		return
	}
	members, err := s.store.ListMembers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	online := s.onlineMemberSet()
	for i := range members {
		members[i].Online = online[members[i].ID]
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

func (s *Server) handleAdminSyncMember(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdmin(w, r) {
		return
	}
	var req struct {
		DisplayName string   `json:"display_name"`
		Roles       []string `json:"roles"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if err := s.SyncMember(r.PathValue("external"), req.DisplayName, req.Roles); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleAdminRevokeMember(w http.ResponseWriter, r *http.Request) {
	if !s.checkAdmin(w, r) {
		return
	}
	ids, err := s.RevokeMember(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": ids})
}

func (s *Server) maybePurgeUnlinkedAttachments() {
	s.purgeMu.Lock()
	if time.Since(s.lastPurge) < attachmentPurgeEvery {
		s.purgeMu.Unlock()
		return
	}
	s.lastPurge = time.Now()
	s.purgeMu.Unlock()
	_, _ = s.store.PurgeUnlinkedAttachments(unlinkedAttachmentTTL)
}

func (s *Server) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	memberID := s.sessionMember(r)
	if memberID == "" {
		writeErr(w, http.StatusUnauthorized, proto.CodeUnauthorized)
		return
	}
	if !s.uploadLimiter.allow(memberID) {
		writeErr(w, http.StatusTooManyRequests, "upload rate limit exceeded")
		return
	}
	s.maybePurgeUnlinkedAttachments()
	r.Body = http.MaxBytesReader(w, r.Body, proto.MaxAttachmentBytes+64*1024)
	var name, contentType string
	var data []byte
	var err error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		if err := r.ParseMultipartForm(proto.MaxAttachmentBytes); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid multipart upload")
			return
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "file field required")
			return
		}
		defer f.Close()
		name = hdr.Filename
		contentType = hdr.Header.Get("Content-Type")
		data, err = io.ReadAll(io.LimitReader(f, proto.MaxAttachmentBytes+1))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "read failed")
			return
		}
	} else {
		name = r.Header.Get("X-Filename")
		contentType = r.Header.Get("Content-Type")
		data, err = io.ReadAll(io.LimitReader(r.Body, proto.MaxAttachmentBytes+1))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "read failed")
			return
		}
	}
	if len(data) > proto.MaxAttachmentBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "attachment exceeds 10 MiB limit")
		return
	}
	if contentType == "" || contentType == "application/octet-stream" {
		contentType = http.DetectContentType(data)
	}
	att, err := s.store.SaveAttachment(memberID, name, contentType, data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, att)
}

func (s *Server) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	memberID := s.sessionMember(r)
	if memberID == "" {
		writeErr(w, http.StatusUnauthorized, proto.CodeUnauthorized)
		return
	}
	att, uploaderID, channelID, err := s.store.GetAttachmentMeta(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	if channelID == "" {
		if uploaderID != memberID {
			writeErr(w, http.StatusForbidden, "attachment not accessible")
			return
		}
	} else {
		ok, _, _, err := s.store.CanAccessChannel(channelID, memberID)
		if err != nil || !ok {
			writeErr(w, http.StatusForbidden, "attachment not accessible")
			return
		}
	}
	f, err := s.store.OpenAttachmentBlob(att.ID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "attachment not found")
		return
	}
	defer f.Close()
	setAttachmentHeaders(w, att)
	var modTime time.Time
	if fi, err := f.Stat(); err == nil {
		modTime = fi.ModTime()
	}
	http.ServeContent(w, r, cleanAttachmentName(att.Name), modTime, f)
}

// safeAttachmentTypes are the only content types served as themselves. A member can upload any bytes with any type;
// an HTML or SVG file must never render as a document on the relay's origin.
var safeAttachmentTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "image/avif": true,
}

func setAttachmentHeaders(w http.ResponseWriter, att proto.Attachment) {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(att.ContentType, ";")[0]))
	if safeAttachmentTypes[ct] {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": cleanAttachmentName(att.Name)})
	w.Header().Set("Content-Disposition", cmp.Or(disposition, "attachment"))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=86400")
}

// writeAttachment serves an upload as a download. Raster images keep their type so clients can show them; everything
// else is inert. The response never includes the uploader's Content-Disposition.
func writeAttachment(w http.ResponseWriter, att proto.Attachment, data []byte) {
	setAttachmentHeaders(w, att)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	memberID := s.sessionMember(r)
	if memberID == "" {
		writeErr(w, http.StatusUnauthorized, proto.CodeUnauthorized)
		return
	}
	channelID := r.PathValue("id")
	ok, _, _, err := s.store.CanAccessChannel(channelID, memberID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusForbidden, "channel not accessible")
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	msgs, err := s.store.ListMessages(channelID, after, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if msgs == nil {
		msgs = []proto.Message{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) onlineMemberSet() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]bool, len(s.clients))
	for c := range s.clients {
		out[c.member.ID] = true
	}
	return out
}

// Close closes all active WebSocket connections and waits for handleWS and writeLoop goroutines to exit,
// returning ctx.Err() if the context expires before they finish.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	conns := make([]*websocket.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()

	for _, conn := range conns {
		_ = conn.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wsWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "server shutting down", http.StatusServiceUnavailable)
		return
	}
	s.wsWG.Add(1)
	s.mu.Unlock()
	defer s.wsWG.Done()

	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	conn.SetReadLimit(wsReadLimit)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	var hello proto.Frame
	if err := conn.ReadJSON(&hello); err != nil || hello.Type != proto.FrameHello || hello.Protocol != proto.ProtocolVersion {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeBadHello, ErrMessage: "expected v1 hello frame"})
		return
	}
	pubBytes, err := proto.DecodeKey(hello.PubKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeBadKey, ErrMessage: "invalid ed25519 public key"})
		return
	}
	pub := ed25519.PublicKey(pubBytes)
	displayName, err := proto.ValidateDisplayName(hello.DisplayName)
	if err != nil {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeBadName, ErrMessage: err.Error()})
		return
	}

	nonce := randomToken(24)
	info := s.store.Info()
	if err := conn.WriteJSON(proto.Frame{
		Type:              proto.FrameChallenge,
		Nonce:             nonce,
		ServerID:          info.ID,
		ServerName:        info.Name,
		ServerFingerprint: info.Fingerprint,
	}); err != nil {
		return
	}

	var auth proto.Frame
	if err := conn.ReadJSON(&auth); err != nil || auth.Type != proto.FrameAuth {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeBadAuth, ErrMessage: "expected auth frame"})
		return
	}
	sig, err := proto.DecodeKey(auth.Signature)
	if err != nil || !ed25519.Verify(pub, proto.ChallengePayload(nonce, info.Fingerprint), sig) {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeInvalidSignature, ErrMessage: "signature verification failed"})
		return
	}

	member, created, err := s.store.UpsertMember(pub, displayName, hello.InviteCode)
	if err != nil {
		_ = conn.WriteJSON(proto.Frame{Type: proto.FrameError, Code: proto.CodeUnauthorized, ErrMessage: err.Error()})
		return
	}

	channels, err := s.store.ListChannelsFor(member.ID)
	if err != nil {
		return
	}
	members, err := s.store.ListMembers()
	if err != nil {
		return
	}

	tok := randomToken(24)
	c := &client{conn: conn, member: member, token: tok, send: make(chan []byte, 256)}
	wasOnline := false
	s.mu.Lock()
	for existing := range s.clients {
		if existing.member.ID == member.ID {
			wasOnline = true
			break
		}
	}
	s.clients[c] = struct{}{}
	s.tokens[tok] = member.ID
	online := make(map[string]bool, len(s.clients))
	for existing := range s.clients {
		online[existing.member.ID] = true
	}
	s.mu.Unlock()

	// Re-check ban status after registering c so a concurrent RevokeMember cannot miss this socket.
	if banned, err := s.store.IsMemberBanned(member.ID); err != nil || banned {
		s.mu.Lock()
		if _, ok := s.clients[c]; ok {
			delete(s.clients, c)
			delete(s.tokens, c.token)
			close(c.send)
		}
		s.mu.Unlock()
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "revoked", ErrMessage: "membership revoked"})
		return
	}
	defer s.removeClient(c)

	for i := range members {
		members[i].Online = online[members[i].ID]
	}
	member.Online = true

	s.wsWG.Add(1)
	go func() {
		defer s.wsWG.Done()
		c.writeLoop()
	}()

	s.sendReady(c, proto.Frame{
		Type:              proto.FrameReady,
		MemberID:          member.ID,
		SessionToken:      tok,
		ServerID:          info.ID,
		ServerName:        info.Name,
		ServerFingerprint: info.Fingerprint,
		Channels:          channels,
		Members:           members,
	})
	if created {
		s.broadcastExcept(c, proto.Frame{Type: proto.FrameMemberNew, Member: &member})
	} else if !wasOnline {
		online := true
		s.broadcastExcept(c, proto.Frame{Type: proto.FramePresenceUpdate, MemberID: member.ID, Online: &online})
	}

	extend := func(string) error { return conn.SetReadDeadline(time.Now().Add(2 * wsPingInterval)) }
	_ = extend("")
	conn.SetPongHandler(extend)

	for {
		var f proto.Frame
		if err := conn.ReadJSON(&f); err != nil {
			if errors.Is(err, websocket.ErrReadLimit) {
				_ = conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseMessageTooBig, "frame exceeds read limit"),
					time.Now().Add(wsWriteTimeout))
				log.Printf("ws read limit exceeded for member %s", member.ID)
			}
			return
		}
		_ = extend("")
		s.handleFrame(c, f)
	}
}

func (s *Server) handleFrame(c *client, f proto.Frame) {
	member := s.memberOf(c)
	switch f.Type {
	case proto.FrameMessageSend:
		if !c.allowMessage() {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeRateLimited, ErrMessage: "slow down"})
			return
		}
		body, err := proto.ValidateMessageBody(f.Body, len(f.Attachments))
		if err != nil {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadBody, ErrMessage: err.Error()})
			return
		}
		senderType := f.SenderType
		if senderType != "human" && senderType != "agent" {
			senderType = "human"
		}
		ok, dmPair, roleScope, err := s.store.CanAccessChannel(f.ChannelID, member.ID)
		if err != nil || !ok {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "cannot post to channel"})
			return
		}
		hopCount := max(0, min(f.HopCount, proto.MaxHopCount))
		msg, err := s.store.AppendMessageWithAttachments(proto.Message{
			ChannelID:   f.ChannelID,
			SenderID:    member.ID,
			SenderName:  member.DisplayName,
			SenderType:  senderType,
			Body:        body,
			Attachments: f.Attachments,
			ReplyTo:     f.ReplyTo,
			HopCount:    hopCount,
		})
		if err != nil {
			if errors.Is(err, ErrBadAttachment) {
				s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadAttachment, ErrMessage: strings.TrimPrefix(err.Error(), ErrBadAttachment.Error()+": ")})
				return
			}
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeStoreError, ErrMessage: err.Error()})
			return
		}
		out := proto.Frame{Type: proto.FrameMessageNew, Message: &msg}
		if dmPair != "" {
			s.broadcastMembers(strings.Split(dmPair, ":"), out)
		} else {
			s.broadcastScoped(roleScope, out)
		}

	case proto.FrameTyping:
		if !c.allowEphemeral() {
			return
		}
		ok, dmPair, roleScope, err := s.store.CanAccessChannel(f.ChannelID, member.ID)
		if err != nil || !ok {
			return
		}
		senderType := f.SenderType
		if senderType != "human" && senderType != "agent" {
			senderType = "human"
		}
		out := proto.Frame{
			Type:       proto.FrameTyping,
			ChannelID:  f.ChannelID,
			MemberID:   member.ID,
			SenderName: member.DisplayName,
			SenderType: senderType,
			Active:     f.Active,
		}
		if dmPair != "" {
			s.broadcastMembersExcept(c, strings.Split(dmPair, ":"), out)
		} else {
			s.broadcastScopedExcept(c, roleScope, out)
		}

	case proto.FrameChannelRead:
		if !c.allowEphemeral() {
			return
		}
		ok, _, _, err := s.store.CanAccessChannel(f.ChannelID, member.ID)
		if err != nil || !ok {
			return
		}
		_ = s.store.MarkRead(member.ID, f.ChannelID, f.Seq)

	case proto.FrameChannelCreate:
		if !c.allowControl() {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: "rate_limited", ErrMessage: "slow down"})
			return
		}
		if s.store.isAdminManaged() && member.Role != "admin" {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "only admins can create channels"})
			return
		}
		ch, err := s.store.CreateChannel(f.Name)
		if err != nil {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadChannel, ErrMessage: err.Error()})
			return
		}
		s.broadcastAll(proto.Frame{Type: proto.FrameChannelNew, Channel: &ch})

	case "channel.rename":
		if !c.allowControl() {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: "rate_limited", ErrMessage: "slow down"})
			return
		}
		if member.Role != "admin" {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "only admins can rename channels"})
			return
		}
		ok, _, roleScope, err := s.store.CanAccessChannel(f.ChannelID, member.ID)
		if err != nil || !ok {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadChannel, ErrMessage: "channel not found"})
			return
		}
		if roleScope != "" {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "cannot rename role-scoped channel"})
			return
		}
		if _, err := s.store.RenameChannel(f.ChannelID, f.Name); err != nil {
			code := proto.CodeBadChannel
			if errors.Is(err, ErrDuplicateChannel) {
				code = "conflict"
			}
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: code, ErrMessage: err.Error()})
			return
		}
		s.broadcastChannelsSync()

	case "channel.delete":
		if !c.allowControl() {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: "rate_limited", ErrMessage: "slow down"})
			return
		}
		if member.Role != "admin" {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "only admins can delete channels"})
			return
		}
		ok, _, roleScope, err := s.store.CanAccessChannel(f.ChannelID, member.ID)
		if err != nil || !ok {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadChannel, ErrMessage: "channel not found"})
			return
		}
		if roleScope != "" {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeForbidden, ErrMessage: "cannot delete role-scoped channel"})
			return
		}
		if err := s.store.DeleteChannel(f.ChannelID); err != nil {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadChannel, ErrMessage: err.Error()})
			return
		}
		s.broadcastChannelsSync()

	case proto.FrameDMOpen:
		if !c.allowControl() {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: "rate_limited", ErrMessage: "slow down"})
			return
		}
		ch, created, err := s.store.OpenDM(member.ID, f.PeerID)
		if err != nil {
			s.sendTo(c, proto.Frame{Type: proto.FrameError, Code: proto.CodeBadDM, ErrMessage: err.Error()})
			return
		}
		s.sendTo(c, proto.Frame{Type: proto.FrameChannelNew, Channel: &ch})
		if created {
			peerCh := ch
			peerCh.PeerID = member.ID
			peerCh.PeerName = member.DisplayName
			peerCh.Name = member.DisplayName
			s.broadcastMembers([]string{f.PeerID}, proto.Frame{Type: proto.FrameChannelNew, Channel: &peerCh})
		}
	}
}

func (c *client) allowEvent(times *[]time.Time, limit int) bool {
	c.rateMu.Lock()
	defer c.rateMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rateWindow)
	kept := (*times)[:0]
	for _, t := range *times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	*times = kept
	if len(*times) >= limit {
		return false
	}
	*times = append(*times, now)
	return true
}

func (c *client) allowMessage() bool {
	return c.allowEvent(&c.msgTimes, rateLimitMsgs)
}

func (c *client) allowControl() bool {
	return c.allowEvent(&c.ctrlTimes, rateLimitCtrl)
}

func (c *client) allowEphemeral() bool {
	return c.allowEvent(&c.ephTimes, rateLimitEphemeral)
}

// sendReady enqueues FrameReady before marking the client ready for broadcasts,
// guaranteeing ready is always the first post-auth frame on the wire.
func (s *Server) sendReady(c *client, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	full := false
	s.mu.Lock()
	if _, ok := s.clients[c]; ok {
		select {
		case c.send <- data:
			c.ready = true
		default:
			full = true
		}
	}
	s.mu.Unlock()
	if full {
		s.dropSlowClient(c)
	}
}

func (s *Server) sendTo(c *client, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	// A client removed concurrently has its send channel closed under the write lock. Holding a read lock while
	// checking that the client is still present prevents sending on a closed channel.
	full := false
	s.mu.RLock()
	if _, ok := s.clients[c]; ok {
		select {
		case c.send <- data:
		default:
			full = true
		}
	}
	s.mu.RUnlock()
	if full {
		s.dropSlowClient(c)
	}
}

func (s *Server) broadcastChannelsSync() {
	type target struct {
		c        *client
		memberID string
	}
	s.mu.RLock()
	targets := make([]target, 0, len(s.clients))
	memberIDs := make([]string, 0, len(s.clients))
	for c := range s.clients {
		if !c.ready {
			continue
		}
		targets = append(targets, target{c: c, memberID: c.member.ID})
		memberIDs = append(memberIDs, c.member.ID)
	}
	s.mu.RUnlock()
	if len(targets) == 0 {
		return
	}
	byMember, err := s.store.ListChannelsForMembers(memberIDs)
	if err != nil {
		return
	}
	for _, t := range targets {
		if chs, ok := byMember[t.memberID]; ok {
			s.sendTo(t.c, proto.Frame{Type: "channels.sync", Channels: chs})
		}
	}
}

func (s *Server) broadcastAll(f proto.Frame) {
	s.broadcastExcept(nil, f)
}

func (s *Server) broadcastExcept(skip *client, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	var slow []*client
	s.mu.RLock()
	for c := range s.clients {
		if c == skip || !c.ready {
			continue
		}
		select {
		case c.send <- data:
		default:
			slow = append(slow, c)
		}
	}
	s.mu.RUnlock()
	for _, c := range slow {
		s.dropSlowClient(c)
	}
}

func (s *Server) broadcastScoped(roleScope string, f proto.Frame) {
	s.broadcastScopedExcept(nil, roleScope, f)
}

func (s *Server) broadcastScopedExcept(skip *client, roleScope string, f proto.Frame) {
	if roleScope == "" {
		s.broadcastExcept(skip, f)
		return
	}
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	var slow []*client
	s.mu.RLock()
	for c := range s.clients {
		if c == skip || !c.ready {
			continue
		}
		if !canAccessRoleScope(roleScope, c.member.Role, c.member.Roles) {
			continue
		}
		select {
		case c.send <- data:
		default:
			slow = append(slow, c)
		}
	}
	s.mu.RUnlock()
	for _, c := range slow {
		s.dropSlowClient(c)
	}
}

func (s *Server) broadcastMembers(memberIDs []string, f proto.Frame) {
	s.broadcastMembersExcept(nil, memberIDs, f)
}

func (s *Server) broadcastMembersExcept(skip *client, memberIDs []string, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	want := make(map[string]struct{}, len(memberIDs))
	for _, id := range memberIDs {
		want[id] = struct{}{}
	}
	var slow []*client
	s.mu.RLock()
	for c := range s.clients {
		if c == skip || !c.ready {
			continue
		}
		if _, ok := want[c.member.ID]; ok {
			select {
			case c.send <- data:
			default:
				slow = append(slow, c)
			}
		}
	}
	s.mu.RUnlock()
	for _, c := range slow {
		s.dropSlowClient(c)
	}
}

func (s *Server) dropSlowClient(c *client) {
	log.Printf("disconnecting slow client for member %s: send buffer full", c.member.ID)
	if c.conn != nil {
		_ = c.conn.Close()
	}
	s.removeClient(c)
}

func (s *Server) removeClient(c *client) {
	removed := false
	stillOnline := false
	s.mu.Lock()
	if _, ok := s.clients[c]; ok {
		delete(s.clients, c)
		delete(s.tokens, c.token)
		close(c.send)
		removed = true
	}
	for other := range s.clients {
		if other.member.ID == c.member.ID {
			stillOnline = true
			break
		}
	}
	s.mu.Unlock()
	if removed && !stillOnline {
		online := false
		s.broadcastAll(proto.Frame{Type: proto.FramePresenceUpdate, MemberID: c.member.ID, Online: &online})
	}
}

func (c *client) writeLoop() {
	defer c.conn.Close()
	ping := time.NewTicker(wsPingInterval)
	defer ping.Stop()
	for {
		kind, payload := websocket.PingMessage, []byte(nil)
		select {
		case data, ok := <-c.send:
			if !ok {
				return
			}
			kind, payload = websocket.TextMessage, data
		case <-ping.C:
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		if err := c.conn.WriteMessage(kind, payload); err != nil {
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
