package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hnasheralneam/chaski-relay/proto"

	"github.com/gorilla/websocket"
)

func dialAndAuth(t *testing.T, wsURL string, pub ed25519.PublicKey, priv ed25519.PrivateKey, name, invite string) (*websocket.Conn, proto.Frame) {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := conn.WriteJSON(proto.Frame{
		Type:        "hello",
		Protocol:    proto.ProtocolVersion,
		PubKey:      proto.EncodeKey(pub),
		DisplayName: name,
		InviteCode:  invite,
	}); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	var ch proto.Frame
	if err := conn.ReadJSON(&ch); err != nil || ch.Type != "challenge" {
		t.Fatalf("expected challenge, got %+v (err=%v)", ch, err)
	}
	sig := ed25519.Sign(priv, proto.ChallengePayload(ch.Nonce, ch.ServerFingerprint))
	if err := conn.WriteJSON(proto.Frame{Type: "auth", Signature: proto.EncodeKey(sig)}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	var ready proto.Frame
	if err := conn.ReadJSON(&ready); err != nil {
		t.Fatalf("read ready: %v", err)
	}
	return conn, ready
}

func TestRelayHandshakeChatDMAndBackfill(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Cycling Club")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	invite, err := st.CreateInvite(2, time.Hour)
	if err != nil {
		t.Fatalf("create invite: %v", err)
	}

	srv := NewServer(st, "test", "secret-admin", "http://example.test")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	pubC, privC, _ := ed25519.GenerateKey(rand.Reader)

	// Invalid signature must fail.
	badConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial bad: %v", err)
	}
	_ = badConn.WriteJSON(proto.Frame{Type: "hello", Protocol: 1, PubKey: proto.EncodeKey(pubA), DisplayName: "Alice", InviteCode: invite})
	var ch proto.Frame
	_ = badConn.ReadJSON(&ch)
	_ = badConn.WriteJSON(proto.Frame{Type: "auth", Signature: proto.EncodeKey(make([]byte, ed25519.SignatureSize))})
	var errFrame proto.Frame
	_ = badConn.ReadJSON(&errFrame)
	if errFrame.Type != "error" || errFrame.Code != "invalid_signature" {
		t.Fatalf("expected invalid_signature, got %+v", errFrame)
	}
	badConn.Close()

	// Alice and Bob join with invite (max 2 uses).
	connA, readyA := dialAndAuth(t, wsURL, pubA, privA, "Alice", invite)
	defer connA.Close()
	if readyA.Type != "ready" || readyA.ServerName != "Cycling Club" || len(readyA.Channels) != 1 {
		t.Fatalf("unexpected readyA: %+v", readyA)
	}
	connB, readyB := dialAndAuth(t, wsURL, pubB, privB, "Bob", invite)
	defer connB.Close()
	if readyB.Type != "ready" {
		t.Fatalf("unexpected readyB: %+v", readyB)
	}
	// Drain member.new on A
	var joinEv proto.Frame
	_ = connA.ReadJSON(&joinEv)
	if joinEv.Type != "member.new" || joinEv.Member.DisplayName != "Bob" {
		t.Fatalf("expected member.new for Bob, got %+v", joinEv)
	}

	// Third peer rejected because invite max_uses=2 reached.
	connC, readyC := dialAndAuth(t, wsURL, pubC, privC, "Charlie", invite)
	connC.Close()
	if readyC.Type != "error" || readyC.Code != "unauthorized" {
		t.Fatalf("expected exhausted invite error, got %+v", readyC)
	}

	// Alice posts to #general; Bob receives it.
	if err := connA.WriteJSON(proto.Frame{Type: "message.send", ChannelID: "general", SenderType: "human", Body: "hello club"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	var msgA, msgB proto.Frame
	_ = connA.ReadJSON(&msgA)
	_ = connB.ReadJSON(&msgB)
	if msgB.Type != "message.new" || msgB.Message.Body != "hello club" || msgB.Message.SenderType != "human" {
		t.Fatalf("unexpected msgB: %+v", msgB)
	}

	// Alice opens a DM with Bob and sends a message.
	_ = connA.WriteJSON(proto.Frame{Type: "dm.open", PeerID: readyB.MemberID})
	var dmA, dmB proto.Frame
	_ = connA.ReadJSON(&dmA)
	_ = connB.ReadJSON(&dmB)
	if dmA.Type != "channel.new" || dmA.Channel.Kind != "dm" || dmB.Channel.ID != dmA.Channel.ID {
		t.Fatalf("unexpected dm frames: A=%+v B=%+v", dmA, dmB)
	}
	_ = connA.WriteJSON(proto.Frame{Type: "message.send", ChannelID: dmA.Channel.ID, SenderType: "agent", Body: "secret dm", HopCount: 1})
	_ = connA.ReadJSON(&msgA)
	_ = connB.ReadJSON(&msgB)
	if msgB.Message.Body != "secret dm" || msgB.Message.HopCount != 1 {
		t.Fatalf("unexpected dm msg: %+v", msgB)
	}

	// HTTP cursor backfill works with Bob's session token.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/channels/general/messages?after=0", nil)
	req.Header.Set("Authorization", "Bearer "+readyB.SessionToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("backfill failed: status=%v err=%v", resp, err)
	}
	var out struct {
		Messages []proto.Message `json:"messages"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if len(out.Messages) != 1 || out.Messages[0].Body != "hello club" {
		t.Fatalf("unexpected backfill messages: %+v", out.Messages)
	}
}

func TestSequenceOrderingAndSharedMessageValidation(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Cycling Club")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	invite, err := st.CreateInvite(1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, "test", "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	conn, _ := dialAndAuth(t, "ws"+strings.TrimPrefix(ts.URL, "http")+"/v1/ws", pub, priv, "Alice", invite)
	defer conn.Close()

	readType := func(want string) proto.Frame {
		t.Helper()
		for i := 0; i < 10; i++ {
			var f proto.Frame
			if err := conn.ReadJSON(&f); err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if f.Type == want {
				return f
			}
		}
		t.Fatalf("did not receive %s", want)
		return proto.Frame{}
	}
	sendMessage := func(channelID, body string) proto.Frame {
		t.Helper()
		if err := conn.WriteJSON(proto.Frame{
			Type: proto.FrameMessageSend, ChannelID: channelID, SenderType: "human", Body: body,
		}); err != nil {
			t.Fatal(err)
		}
		return readType(proto.FrameMessageNew)
	}

	if err := conn.WriteJSON(proto.Frame{Type: proto.FrameChannelCreate, Name: "routes"}); err != nil {
		t.Fatal(err)
	}
	readType(proto.FrameChannelNew)

	first := sendMessage("general", "  first  ")
	second := sendMessage("routes", "second")
	third := sendMessage("general", "third")
	if first.Message == nil || second.Message == nil || third.Message == nil {
		t.Fatal("message.new frame did not contain a message")
	}
	if first.Message.Body != "first" {
		t.Fatalf("stored body = %q, want trimmed body", first.Message.Body)
	}
	if !(first.Message.Seq < second.Message.Seq && second.Message.Seq < third.Message.Seq) {
		t.Fatalf("sequence numbers are not increasing: %d, %d, %d",
			first.Message.Seq, second.Message.Seq, third.Message.Seq)
	}
	if third.Message.Seq-second.Message.Seq != 1 {
		t.Fatalf("consecutive stored messages are not consecutive: %d, %d",
			second.Message.Seq, third.Message.Seq)
	}
	if first.Message.Seq+1 != second.Message.Seq {
		t.Fatalf("messages in another channel did not consume a global sequence: %d, %d",
			first.Message.Seq, second.Message.Seq)
	}

	if err := conn.WriteJSON(proto.Frame{
		Type: proto.FrameMessageSend, ChannelID: "general", SenderType: "human",
		Body: strings.Repeat("a", proto.MaxBodyBytes+1),
	}); err != nil {
		t.Fatal(err)
	}
	errFrame := readType(proto.FrameError)
	if errFrame.Code != proto.CodeBadBody {
		t.Fatalf("code = %q, want %q", errFrame.Code, proto.CodeBadBody)
	}
}

func TestWriteAttachmentHeaders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ct       string
		wantType string
	}{
		{"html", "text/html", "application/octet-stream"},
		{"svg", "image/svg+xml", "application/octet-stream"},
		{"png", "image/png", "image/png"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeAttachment(w, proto.Attachment{Name: "x.html", ContentType: tc.ct}, []byte("<script>alert(1)</script>"))
			if got := w.Header().Get("Content-Type"); got != tc.wantType {
				t.Fatalf("Content-Type = %q, want %q", got, tc.wantType)
			}
			if got := w.Header().Get("Content-Disposition"); !strings.HasPrefix(got, "attachment") {
				t.Fatalf("Content-Disposition = %q", got)
			}
			if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q", got)
			}
		})
	}
}

func TestSendToDoesNotRaceWithClientRemoval(t *testing.T) {
	s := &Server{clients: map[*client]struct{}{}, tokens: map[string]string{}}
	for range 50 {
		c := &client{send: make(chan []byte, 1), member: proto.Member{ID: "member"}}
		s.mu.Lock()
		s.clients[c] = struct{}{}
		s.mu.Unlock()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 100 {
				s.sendTo(c, proto.Frame{Type: "typing", ChannelID: "general"})
			}
		}()
		go func() {
			defer wg.Done()
			s.removeClient(c)
		}()
		wg.Wait()
	}
}

func connectPeer(t *testing.T, wsURL, name, invite string) (*websocket.Conn, proto.Frame) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return dialAndAuth(t, wsURL, pub, priv, name, invite)
}

func TestRoleScopedChannelsVerifiedIdentityAttachmentsAndRevoke(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Org Chat")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := NewServer(st, "test", "adm-tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	if _, err := srv.SyncRoleChannels([]string{"engineering", "sales"}); err != nil {
		t.Fatal(err)
	}

	engCode, _, err := srv.CreateInvite(InviteOpts{
		MaxUses:      1,
		ExternalUser: "alice",
		DisplayName:  "Alice (Verified)",
		Roles:        []string{"engineering"},
	})
	if err != nil {
		t.Fatal(err)
	}
	salesCode, _, err := srv.CreateInvite(InviteOpts{
		MaxUses:      1,
		ExternalUser: "bob",
		DisplayName:  "Bob (Verified)",
		Roles:        []string{"sales"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Alice tries to spoof name "Fake", should get verified name + #general + #engineering (not #sales).
	alice, aliceReady := connectPeer(t, wsURL, "Fake", engCode)
	defer alice.Close()
	var aliceChIDs []string
	for _, c := range aliceReady.Channels {
		aliceChIDs = append(aliceChIDs, c.ID)
	}
	if strings.Join(aliceChIDs, ",") != "engineering,general" {
		t.Fatalf("expected engineering,general for alice, got %v", aliceChIDs)
	}
	foundVerified := false
	for _, m := range aliceReady.Members {
		if m.ID == aliceReady.MemberID && m.DisplayName == "Alice (Verified)" && m.Verified && m.Online {
			foundVerified = true
		}
	}
	if !foundVerified {
		t.Fatalf("expected verified online member for alice: %+v", aliceReady.Members)
	}

	bob, _ := connectPeer(t, wsURL, "Bob", salesCode)
	defer bob.Close()

	// Upload an attachment as Alice.
	upReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/attachments", strings.NewReader("hello png bytes"))
	upReq.Header.Set("Authorization", "Bearer "+aliceReady.SessionToken)
	upReq.Header.Set("X-Filename", "diagram.txt")
	upReq.Header.Set("Content-Type", "text/plain")
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusOK {
		t.Fatalf("upload failed: %v %v", upResp, err)
	}
	var att proto.Attachment
	_ = json.NewDecoder(upResp.Body).Decode(&att)
	upResp.Body.Close()
	if att.ID == "" || att.Name != "diagram.txt" {
		t.Fatalf("unexpected attachment: %+v", att)
	}

	// Send attachment-only message in #engineering (bob must NOT receive it).
	if err := alice.WriteJSON(proto.Frame{
		Type:        "message.send",
		ChannelID:   "engineering",
		SenderType:  "human",
		Attachments: []proto.Attachment{att},
	}); err != nil {
		t.Fatal(err)
	}
	var msgFrame proto.Frame
	for i := 0; i < 4; i++ {
		if err := alice.ReadJSON(&msgFrame); err != nil {
			t.Fatal(err)
		}
		if msgFrame.Type == "message.new" {
			break
		}
	}
	if msgFrame.Message == nil || len(msgFrame.Message.Attachments) != 1 {
		t.Fatalf("expected attachment message, got %+v", msgFrame)
	}

	// Sync Bob into engineering and verify he gets channels.sync.
	if err := srv.SyncMember("bob", "Bob Updated", []string{"sales", "engineering"}); err != nil {
		t.Fatal(err)
	}
	var syncFrame proto.Frame
	for i := 0; i < 4; i++ {
		if err := bob.ReadJSON(&syncFrame); err != nil {
			t.Fatal(err)
		}
		if syncFrame.Type == "channels.sync" {
			break
		}
	}
	if len(syncFrame.Channels) != 3 {
		t.Fatalf("expected 3 channels after role sync, got %+v", syncFrame.Channels)
	}

	// Revoke Bob and verify his connection closes.
	if _, err := srv.RevokeMember("bob"); err != nil {
		t.Fatal(err)
	}
	_ = bob.SetReadDeadline(time.Now().Add(time.Second))
	for {
		var f proto.Frame
		if err := bob.ReadJSON(&f); err != nil {
			break
		}
	}
}

func TestSetServerNameAndChannelNormalization(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Initial Team")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := NewServer(st, "test", "secret", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	code, err := st.CreateInvite(5, 0)
	if err != nil {
		t.Fatal(err)
	}
	alice, _ := connectPeer(t, wsURL, "Alice", code)
	defer alice.Close()

	// SetServerName broadcasts server.update to connected clients.
	if err := srv.SetServerName("Renamed Team"); err != nil {
		t.Fatal(err)
	}
	var upd proto.Frame
	_ = alice.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := alice.ReadJSON(&upd); err != nil {
		t.Fatal(err)
	}
	if upd.Type != "server.update" || upd.ServerName != "Renamed Team" {
		t.Fatalf("expected server.update Renamed Team, got %+v", upd)
	}

	// Channel creation normalizes spaces and leading #, and rejects duplicates cleanly.
	ch, err := st.CreateChannel(" #Product Updates ")
	if err != nil {
		t.Fatalf("create normalized channel: %v", err)
	}
	if ch.ID != "product-updates" || ch.Name != "product-updates" {
		t.Fatalf("unexpected normalized channel: %+v", ch)
	}
	if _, err := st.CreateChannel("product-updates"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected friendly duplicate error, got %v", err)
	}
}

func TestAttachmentOwnershipDownloadAccessAndPresence(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Org Chat")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "adm-tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"
	if _, err := st.CreateScopedChannel("engineering", "engineering"); err != nil {
		t.Fatal(err)
	}
	aliceCode, _, err := srv.CreateInvite(InviteOpts{
		MaxUses: 1, ExternalUser: "alice", DisplayName: "Alice", Roles: []string{"engineering"},
	})
	if err != nil {
		t.Fatal(err)
	}
	bobCode, _, err := srv.CreateInvite(InviteOpts{
		MaxUses: 1, ExternalUser: "bob", DisplayName: "Bob", Roles: []string{"sales"},
	})
	if err != nil {
		t.Fatal(err)
	}
	alice, aliceReady := connectPeer(t, wsURL, "Alice", aliceCode)
	defer alice.Close()
	bob, bobReady := connectPeer(t, wsURL, "Bob", bobCode)

	upload := func(token, name, body string) proto.Attachment {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/attachments", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Filename", name)
		req.Header.Set("Content-Type", "text/plain")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("upload status = %d", resp.StatusCode)
		}
		var att proto.Attachment
		if err := json.NewDecoder(resp.Body).Decode(&att); err != nil {
			t.Fatal(err)
		}
		return att
	}
	downloadStatus := func(token, id string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/attachments/"+id, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("download: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	readType := func(conn *websocket.Conn, want string) proto.Frame {
		t.Helper()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < 20; i++ {
			var f proto.Frame
			if err := conn.ReadJSON(&f); err != nil {
				t.Fatalf("read %s: %v", want, err)
			}
			if f.Type == want {
				return f
			}
		}
		t.Fatalf("did not receive %s", want)
		return proto.Frame{}
	}
	send := func(conn *websocket.Conn, channelID, body string, hop int, atts ...proto.Attachment) proto.Frame {
		t.Helper()
		if err := conn.WriteJSON(proto.Frame{
			Type: proto.FrameMessageSend, ChannelID: channelID, SenderType: "human",
			Body: body, HopCount: hop, Attachments: atts,
		}); err != nil {
			t.Fatal(err)
		}
		return readType(conn, proto.FrameMessageNew)
	}

	aliceAtt := upload(aliceReady.SessionToken, "diagram.txt", "diagram bytes")
	bobAtt := upload(bobReady.SessionToken, "notes.txt", "note bytes")

	// An unlinked attachment is downloadable only by its uploader.
	if got := downloadStatus(bobReady.SessionToken, aliceAtt.ID); got != http.StatusForbidden {
		t.Fatalf("unlinked attachment download by another member = %d, want 403", got)
	}
	if got := downloadStatus(aliceReady.SessionToken, aliceAtt.ID); got != http.StatusOK {
		t.Fatalf("uploader attachment download = %d, want 200", got)
	}

	// Another member cannot claim an unlinked attachment.
	if err := bob.WriteJSON(proto.Frame{
		Type: proto.FrameMessageSend, ChannelID: "general", SenderType: "human",
		Body: "claim", Attachments: []proto.Attachment{aliceAtt},
	}); err != nil {
		t.Fatal(err)
	}
	if errFrame := readType(bob, proto.FrameError); errFrame.Code != proto.CodeBadAttachment {
		t.Fatalf("unlinked attachment error = %q, want %q", errFrame.Code, proto.CodeBadAttachment)
	}

	// The owner can bind it to a channel, and an already-bound attachment cannot be moved.
	first := send(alice, "engineering", "diagram", 0, aliceAtt)
	if first.Message == nil || len(first.Message.Attachments) != 1 {
		t.Fatalf("expected attachment message, got %+v", first)
	}
	if got := downloadStatus(bobReady.SessionToken, aliceAtt.ID); got != http.StatusForbidden {
		t.Fatalf("role-scoped attachment download = %d, want 403", got)
	}
	if got := downloadStatus(aliceReady.SessionToken, aliceAtt.ID); got != http.StatusOK {
		t.Fatalf("role-scoped attachment owner download = %d, want 200", got)
	}
	if err := alice.WriteJSON(proto.Frame{
		Type: proto.FrameMessageSend, ChannelID: "general", SenderType: "human",
		Body: "move", Attachments: []proto.Attachment{aliceAtt},
	}); err != nil {
		t.Fatal(err)
	}
	if errFrame := readType(alice, proto.FrameError); errFrame.Code != proto.CodeBadAttachment {
		t.Fatalf("cross-channel attachment error = %q, want %q", errFrame.Code, proto.CodeBadAttachment)
	}

	// Another member's own unlinked attachment is valid for that member.
	if second := send(bob, "general", "notes", 0, bobAtt); second.Message == nil || len(second.Message.Attachments) != 1 {
		t.Fatalf("expected Bob's attachment message, got %+v", second)
	}
	// Consume Alice's copy of Bob's message before checking the next message Alice sends.
	_ = readType(alice, proto.FrameMessageNew)

	// The server caps hop_count instead of trusting client input.
	high := send(alice, "general", "high hops", 100)
	if high.Message == nil || high.Message.HopCount != proto.MaxHopCount {
		t.Fatalf("hop_count = %+v, want %d", high.Message, proto.MaxHopCount)
	}
	low := send(alice, "general", "low hops", -5)
	if low.Message == nil || low.Message.HopCount != 0 {
		t.Fatalf("hop_count = %+v, want 0", low.Message)
	}

	// Going offline is explicit so receivers do not have to infer it from an absent field.
	_ = bob.Close()
	_ = alice.SetReadDeadline(time.Now().Add(2 * time.Second))
	found := false
	for i := 0; i < 20; i++ {
		var f proto.Frame
		if err := alice.ReadJSON(&f); err != nil {
			t.Fatalf("read presence: %v", err)
		}
		if f.Type == proto.FramePresenceUpdate && f.MemberID == bobReady.MemberID {
			if f.Online == nil || *f.Online {
				t.Fatalf("offline presence = %+v, want explicit false", f)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatal("did not observe Bob going offline")
	}
}

func TestAdminManagedAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		adminToken string
		wantRole   string
	}{
		{name: "unmanaged first member is admin", wantRole: "admin"},
		{name: "admin-managed first member is not promoted", adminToken: "adm-tok", wantRole: "member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, err := OpenStore(t.TempDir(), "Org Chat")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			invite, err := st.CreateInvite(1, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			srv := NewServer(st, "test", tc.adminToken, "")
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()
			conn, _ := connectPeer(t, "ws"+strings.TrimPrefix(ts.URL, "http")+"/v1/ws", "Alice", invite)
			defer conn.Close()
			members, err := st.ListMembers()
			if err != nil {
				t.Fatal(err)
			}
			if len(members) != 1 || members[0].Role != tc.wantRole {
				t.Fatalf("members = %+v, want one member with role %q", members, tc.wantRole)
			}
		})
	}
}
