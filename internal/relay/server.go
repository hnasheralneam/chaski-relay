package relay

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"chaski-relay/internal/proto"

	"github.com/gorilla/websocket"
)

const (
	wsReadLimit    = 32 << 10
	wsWriteTimeout = 10 * time.Second
	wsPingInterval = 30 * time.Second
	rateWindow     = time.Minute
	rateLimitMsgs  = 30
)

type Server struct {
	store      *Store
	version    string
	adminToken string
	publicURL  string
	upgrader   websocket.Upgrader

	mu      sync.RWMutex
	clients map[*client]struct{}
	tokens  map[string]string // session_token -> member_id
}

type client struct {
	conn     *websocket.Conn
	member   proto.Member
	token    string
	send     chan []byte
	rateMu   sync.Mutex
	msgTimes []time.Time
}

func NewServer(st *Store, version, adminToken, publicURL string) *Server {
	return &Server{
		store:      st,
		version:    version,
		adminToken: adminToken,
		publicURL:  publicURL,
		upgrader:   websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		clients:    make(map[*client]struct{}),
		tokens:     make(map[string]string),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/ws", s.handleWS)
	mux.HandleFunc("GET /v1/channels/{id}/messages", s.handleListMessages)
	mux.HandleFunc("POST /v1/admin/invites", s.handleCreateInvite)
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

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	if s.adminToken == "" {
		writeErr(w, http.StatusForbidden, "admin API is disabled (set CHASKI_RELAY_ADMIN_TOKEN)")
		return
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(s.adminToken)) != 1 {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		MaxUses      int `json:"max_uses"`
		ExpiresHours int `json:"expires_hours"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	code, err := s.store.CreateInvite(req.MaxUses, time.Duration(req.ExpiresHours)*time.Hour)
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

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.RLock()
	memberID := s.tokens[tok]
	s.mu.RUnlock()
	if memberID == "" {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	channelID := r.PathValue("id")
	ok, _, err := s.store.CanAccessChannel(channelID, memberID)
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

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(wsReadLimit)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))

	var hello proto.Frame
	if err := conn.ReadJSON(&hello); err != nil || hello.Type != "hello" || hello.Protocol != proto.ProtocolVersion {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "bad_hello", ErrMessage: "expected v1 hello frame"})
		return
	}
	pubBytes, err := proto.DecodeKey(hello.PubKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "bad_key", ErrMessage: "invalid ed25519 public key"})
		return
	}
	pub := ed25519.PublicKey(pubBytes)
	displayName, err := proto.ValidateDisplayName(hello.DisplayName)
	if err != nil {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "bad_name", ErrMessage: err.Error()})
		return
	}

	nonce := randomToken(24)
	info := s.store.Info()
	if err := conn.WriteJSON(proto.Frame{
		Type:              "challenge",
		Nonce:             nonce,
		ServerID:          info.ID,
		ServerName:        info.Name,
		ServerFingerprint: info.Fingerprint,
	}); err != nil {
		return
	}

	var auth proto.Frame
	if err := conn.ReadJSON(&auth); err != nil || auth.Type != "auth" {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "bad_auth", ErrMessage: "expected auth frame"})
		return
	}
	sig, err := proto.DecodeKey(auth.Signature)
	if err != nil || !ed25519.Verify(pub, proto.ChallengePayload(nonce, info.Fingerprint), sig) {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "invalid_signature", ErrMessage: "signature verification failed"})
		return
	}

	member, created, err := s.store.UpsertMember(pub, displayName, hello.InviteCode)
	if err != nil {
		_ = conn.WriteJSON(proto.Frame{Type: "error", Code: "unauthorized", ErrMessage: err.Error()})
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
	s.mu.Lock()
	s.clients[c] = struct{}{}
	s.tokens[tok] = member.ID
	s.mu.Unlock()
	defer s.removeClient(c)

	go c.writeLoop()

	s.sendTo(c, proto.Frame{
		Type:              "ready",
		MemberID:          member.ID,
		SessionToken:      tok,
		ServerID:          info.ID,
		ServerName:        info.Name,
		ServerFingerprint: info.Fingerprint,
		Channels:          channels,
		Members:           members,
	})
	if created {
		s.broadcastExcept(c, proto.Frame{Type: "member.new", Member: &member})
	}

	extend := func(string) error { return conn.SetReadDeadline(time.Now().Add(2 * wsPingInterval)) }
	_ = extend("")
	conn.SetPongHandler(extend)

	for {
		var f proto.Frame
		if err := conn.ReadJSON(&f); err != nil {
			return
		}
		_ = extend("")
		s.handleFrame(c, f)
	}
}

func (s *Server) handleFrame(c *client, f proto.Frame) {
	switch f.Type {
	case "message.send":
		if !c.allowMessage() {
			s.sendTo(c, proto.Frame{Type: "error", Code: "rate_limited", ErrMessage: "slow down"})
			return
		}
		body := strings.TrimSpace(f.Body)
		if body == "" || len(body) > proto.MaxBodyBytes {
			s.sendTo(c, proto.Frame{Type: "error", Code: "bad_body", ErrMessage: "message body must be 1..16384 bytes"})
			return
		}
		senderType := f.SenderType
		if senderType != "human" && senderType != "agent" {
			senderType = "human"
		}
		ok, dmPair, err := s.store.CanAccessChannel(f.ChannelID, c.member.ID)
		if err != nil || !ok {
			s.sendTo(c, proto.Frame{Type: "error", Code: "forbidden", ErrMessage: "cannot post to channel"})
			return
		}
		msg, err := s.store.AppendMessage(proto.Message{
			ChannelID:  f.ChannelID,
			SenderID:   c.member.ID,
			SenderName: c.member.DisplayName,
			SenderType: senderType,
			Body:       body,
			ReplyTo:    f.ReplyTo,
			HopCount:   max(0, f.HopCount),
		})
		if err != nil {
			s.sendTo(c, proto.Frame{Type: "error", Code: "store_error", ErrMessage: err.Error()})
			return
		}
		out := proto.Frame{Type: "message.new", Message: &msg}
		if dmPair != "" {
			parts := strings.Split(dmPair, ":")
			s.broadcastMembers(parts, out)
		} else {
			s.broadcastAll(out)
		}

	case "channel.create":
		ch, err := s.store.CreateChannel(f.Name)
		if err != nil {
			s.sendTo(c, proto.Frame{Type: "error", Code: "bad_channel", ErrMessage: err.Error()})
			return
		}
		s.broadcastAll(proto.Frame{Type: "channel.new", Channel: &ch})

	case "dm.open":
		ch, created, err := s.store.OpenDM(c.member.ID, f.PeerID)
		if err != nil {
			s.sendTo(c, proto.Frame{Type: "error", Code: "bad_dm", ErrMessage: err.Error()})
			return
		}
		s.sendTo(c, proto.Frame{Type: "channel.new", Channel: &ch})
		if created {
			peerCh := ch
			peerCh.PeerID = c.member.ID
			peerCh.PeerName = c.member.DisplayName
			peerCh.Name = c.member.DisplayName
			s.broadcastMembers([]string{f.PeerID}, proto.Frame{Type: "channel.new", Channel: &peerCh})
		}
	}
}

func (c *client) allowMessage() bool {
	c.rateMu.Lock()
	defer c.rateMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rateWindow)
	kept := c.msgTimes[:0]
	for _, t := range c.msgTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	c.msgTimes = kept
	if len(c.msgTimes) >= rateLimitMsgs {
		return false
	}
	c.msgTimes = append(c.msgTimes, now)
	return true
}

func (s *Server) sendTo(c *client, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	select {
	case c.send <- data:
	default:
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	for c := range s.clients {
		if c == skip {
			continue
		}
		select {
		case c.send <- data:
		default:
		}
	}
}

func (s *Server) broadcastMembers(memberIDs []string, f proto.Frame) {
	data, err := json.Marshal(f)
	if err != nil {
		return
	}
	want := make(map[string]struct{}, len(memberIDs))
	for _, id := range memberIDs {
		want[id] = struct{}{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for c := range s.clients {
		if _, ok := want[c.member.ID]; ok {
			select {
			case c.send <- data:
			default:
			}
		}
	}
}

func (s *Server) removeClient(c *client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.clients[c]; ok {
		delete(s.clients, c)
		delete(s.tokens, c.token)
		close(c.send)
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
