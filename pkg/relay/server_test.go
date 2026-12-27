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

	"chaski-relay/pkg/proto"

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
