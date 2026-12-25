package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"chaski-relay/internal/proto"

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
