package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hnasheralneam/chaski-relay/proto"

	"github.com/gorilla/websocket"
)

func TestMigrateAddsAttachmentsChannelID(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "relay.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE attachments (
			id TEXT PRIMARY KEY,
			uploader_id TEXT NOT NULL,
			name TEXT NOT NULL,
			content_type TEXT NOT NULL,
			size INTEGER NOT NULL,
			created_at TEXT NOT NULL
		);
		INSERT INTO attachments(id, uploader_id, name, content_type, size, created_at)
		VALUES('legacy1', 'u1', 'old.txt', 'text/plain', 3, '2025-01-01T00:00:00Z');
	`)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := OpenStore(dir, "Legacy")
	if err != nil {
		t.Fatalf("OpenStore legacy db: %v", err)
	}
	defer st.Close()

	att, uploaderID, channelID, err := st.GetAttachmentMeta("legacy1")
	if err != nil {
		t.Fatalf("GetAttachmentMeta legacy1: %v", err)
	}
	if att.ID != "legacy1" || uploaderID != "u1" || channelID != "" {
		t.Fatalf("unexpected legacy attachment meta: att=%+v uploader=%q channel=%q", att, uploaderID, channelID)
	}
}

func readFrameType(t *testing.T, conn *websocket.Conn, want string) proto.Frame {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for range 8 {
		var f proto.Frame
		if err := conn.ReadJSON(&f); err != nil {
			t.Fatalf("waiting for frame %q: %v", want, err)
		}
		if f.Type == want {
			return f
		}
	}
	t.Fatalf("did not receive frame %q", want)
	return proto.Frame{}
}

func TestChannelMutationAuthzAndRoleScopeProtection(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Authz Test")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create an admin directly (non-admin-managed first joiner would also be admin, so insert explicitly).
	srv := NewServer(st, "test", "adm-tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	if _, err := srv.SyncRoleChannels([]string{"engineering"}); err != nil {
		t.Fatal(err)
	}

	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	adminCode, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: "admin-user", DisplayName: "Admin", Roles: []string{"engineering"}})
	if err != nil {
		t.Fatal(err)
	}
	adminConn, adminReady := dialAndAuth(t, wsURL, adminPub, adminPriv, "Admin", adminCode)
	defer adminConn.Close()
	if _, err := st.db.Exec(`UPDATE members SET role = 'admin' WHERE id = ?`, adminReady.MemberID); err != nil {
		t.Fatal(err)
	}
	// Reconnect so server loads role = 'admin'.
	adminConn.Close()
	adminConn, _ = dialAndAuth(t, wsURL, adminPub, adminPriv, "Admin", "")
	defer adminConn.Close()

	memCode, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: "member-user", DisplayName: "Member", Roles: []string{"engineering"}})
	if err != nil {
		t.Fatal(err)
	}
	memConn, _ := connectPeer(t, wsURL, "Member", memCode)
	defer memConn.Close()

	if _, err := st.CreateChannel("lobby"); err != nil {
		t.Fatal(err)
	}

	// Non-admin cannot create in adminManaged mode, rename, or delete.
	for _, f := range []proto.Frame{
		{Type: "channel.create", Name: "rogue"},
		{Type: "channel.rename", ChannelID: "lobby", Name: "pwned"},
		{Type: "channel.delete", ChannelID: "lobby"},
		{Type: "channel.rename", ChannelID: "engineering", Name: "pwned-eng"},
		{Type: "channel.delete", ChannelID: "engineering"},
	} {
		if err := memConn.WriteJSON(f); err != nil {
			t.Fatal(err)
		}
		errF := readFrameType(t, memConn, "error")
		if errF.Code != "forbidden" {
			t.Fatalf("frame %s: expected forbidden, got %+v", f.Type, errF)
		}
	}

	// Admin cannot rename or delete role-scoped channel via WS.
	for _, f := range []proto.Frame{
		{Type: "channel.rename", ChannelID: "engineering", Name: "eng2"},
		{Type: "channel.delete", ChannelID: "engineering"},
	} {
		if err := adminConn.WriteJSON(f); err != nil {
			t.Fatal(err)
		}
		errF := readFrameType(t, adminConn, "error")
		if errF.Code != "forbidden" {
			t.Fatalf("admin frame %s on role-scoped: expected forbidden, got %+v", f.Type, errF)
		}
	}

	// Admin can create, rename, and delete normal channels; clients get channels.sync.
	if err := adminConn.WriteJSON(proto.Frame{Type: "channel.create", Name: "ops"}); err != nil {
		t.Fatal(err)
	}
	chNew := readFrameType(t, adminConn, "channel.new")
	if chNew.Channel == nil || chNew.Channel.ID != "ops" {
		t.Fatalf("expected channel ops, got %+v", chNew)
	}

	if err := adminConn.WriteJSON(proto.Frame{Type: "channel.rename", ChannelID: "ops", Name: "operations"}); err != nil {
		t.Fatal(err)
	}
	syncF := readFrameType(t, memConn, "channels.sync")
	foundRenamed := false
	for _, c := range syncF.Channels {
		if c.ID == "ops" && c.Name == "operations" {
			foundRenamed = true
		}
	}
	if !foundRenamed {
		t.Fatalf("expected renamed ops->operations in channels.sync, got %+v", syncF.Channels)
	}

	if err := adminConn.WriteJSON(proto.Frame{Type: "channel.delete", ChannelID: "ops"}); err != nil {
		t.Fatal(err)
	}
	syncDel := readFrameType(t, memConn, "channels.sync")
	for _, c := range syncDel.Channels {
		if c.ID == "ops" {
			t.Fatalf("expected ops to be deleted, still present: %+v", syncDel.Channels)
		}
	}

	// Control frames are rate-limited.
	var gotRateLimit bool
	for range rateLimitCtrl + 5 {
		if err := memConn.WriteJSON(proto.Frame{Type: "channel.create", Name: "spam"}); err != nil {
			t.Fatal(err)
		}
		errF := readFrameType(t, memConn, "error")
		if errF.Code == "rate_limited" {
			gotRateLimit = true
			break
		}
	}
	if !gotRateLimit {
		t.Fatal("expected control frame rate limit error")
	}
}

func TestRevokeMemberInvalidatesInvitesAndBlocksChannelAccess(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Revoke Test")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create two invites for external user "eve": one redeemed, one unused.
	inv1, err := st.CreateInviteWithOpts(InviteOpts{MaxUses: 1, ExternalUser: "eve", DisplayName: "Eve", Roles: []string{"eng"}})
	if err != nil {
		t.Fatal(err)
	}
	inv2, err := st.CreateInviteWithOpts(InviteOpts{MaxUses: 1, ExternalUser: "eve", DisplayName: "Eve", Roles: []string{"eng"}})
	if err != nil {
		t.Fatal(err)
	}
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	eve, _, err := st.UpsertMember(pub1, "Eve", inv1)
	if err != nil {
		t.Fatal(err)
	}
	pubOther, _, _ := ed25519.GenerateKey(rand.Reader)
	invOther, err := st.CreateInviteWithOpts(InviteOpts{MaxUses: 1, ExternalUser: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	bob, _, err := st.UpsertMember(pubOther, "Bob", invOther)
	if err != nil {
		t.Fatal(err)
	}
	dm, _, err := st.OpenDM(eve.ID, bob.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Revoke by member ID should still delete unused invites for eve's external_user.
	ids, err := st.RevokeMember(eve.ID)
	if err != nil || len(ids) != 1 || ids[0] != eve.ID {
		t.Fatalf("unexpected RevokeMember result: ids=%v err=%v", ids, err)
	}
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := st.UpsertMember(pub2, "Eve Reborn", inv2); err == nil {
		t.Fatal("expected unused invite for revoked external_user to be invalidated")
	}

	// Banned member cannot access public channels or DMs.
	if ok, _, _, err := st.CanAccessChannel("general", eve.ID); err != nil || ok {
		t.Fatalf("banned member accessed #general: ok=%v err=%v", ok, err)
	}
	if ok, _, _, err := st.CanAccessChannel(dm.ID, eve.ID); err != nil || ok {
		t.Fatalf("banned member accessed DM: ok=%v err=%v", ok, err)
	}

	// Revoking an external_user with only unredeemed invites also deletes them.
	invUnredeemed, err := st.CreateInviteWithOpts(InviteOpts{MaxUses: 1, ExternalUser: "mallory", DisplayName: "Mallory"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RevokeMember("mallory"); err != nil {
		t.Fatal(err)
	}
	pub3, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := st.UpsertMember(pub3, "Mallory", invUnredeemed); err == nil {
		t.Fatal("expected unredeemed invite for revoked external_user to be invalidated")
	}
}

func TestSyncRoleChannelsDoubleDashSlug(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Slug Test")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	created1, err := st.SyncRoleChannels([]string{"Data  --  Science"})
	if err != nil {
		t.Fatal(err)
	}
	if len(created1) != 1 || created1[0].ID != "data-science" || created1[0].Name != "data-science" {
		t.Fatalf("unexpected created1: %+v", created1)
	}
	created2, err := st.SyncRoleChannels([]string{"Data  --  Science"})
	if err != nil {
		t.Fatal(err)
	}
	if len(created2) != 0 {
		t.Fatalf("expected idempotent second sync, got %+v", created2)
	}
}

func TestOpenDMConcurrent(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "DM Race")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	inv, _ := st.CreateInvite(2, time.Hour)
	pubA, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB, _, _ := ed25519.GenerateKey(rand.Reader)
	a, _, err := st.UpsertMember(pubA, "Alice", inv)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := st.UpsertMember(pubB, "Bob", inv)
	if err != nil {
		t.Fatal(err)
	}

	const n = 16
	var wg sync.WaitGroup
	var createdCount atomic.Int32
	ids := make([]string, n)
	errs := make([]error, n)
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			m1, m2 := a.ID, b.ID
			if i%2 == 1 {
				m1, m2 = b.ID, a.ID
			}
			ch, created, err := st.OpenDM(m1, m2)
			errs[i] = err
			ids[i] = ch.ID
			if created {
				createdCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d failed: %v", i, err)
		}
		if ids[i] != ids[0] {
			t.Fatalf("mismatched DM ids: %q vs %q", ids[i], ids[0])
		}
	}
	if createdCount.Load() != 1 {
		t.Fatalf("expected exactly 1 created=true, got %d", createdCount.Load())
	}
}

func TestDownloadAttachmentStreamsAndPurgeUnlinked(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Attachment Test")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := NewServer(st, "test", "adm", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	code, _, _ := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: "alice", DisplayName: "Alice"})
	conn, ready := connectPeer(t, wsURL, "Alice", code)
	defer conn.Close()

	// Multipart upload works cleanly.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("0123456789abcdef"))
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/attachments", &body)
	req.Header.Set("Authorization", "Bearer "+ready.SessionToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("multipart upload failed: resp=%v err=%v", resp, err)
	}
	var att proto.Attachment
	_ = json.NewDecoder(resp.Body).Decode(&att)
	resp.Body.Close()

	// Range download verifies streaming via http.ServeContent.
	dlReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/attachments/"+att.ID, nil)
	dlReq.Header.Set("Authorization", "Bearer "+ready.SessionToken)
	dlReq.Header.Set("Range", "bytes=0-3")
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusPartialContent || string(data) != "0123" {
		t.Fatalf("range download: status=%d body=%q", dlResp.StatusCode, string(data))
	}
	if dlResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}

	// Purge unlinked attachments removes expired unlinked rows + blobs, preserves linked/fresh.
	stale, err := st.SaveAttachment(ready.MemberID, "stale.txt", "text/plain", []byte("stale"))
	if err != nil {
		t.Fatal(err)
	}
	linked, err := st.SaveAttachment(ready.MemberID, "linked.txt", "text/plain", []byte("linked"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ValidateAndLinkAttachments("general", ready.MemberID, []proto.Attachment{linked}); err != nil {
		t.Fatal(err)
	}
	oldTS := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano)
	if _, err := st.db.Exec(`UPDATE attachments SET created_at = ? WHERE id IN (?, ?)`, oldTS, stale.ID, linked.ID); err != nil {
		t.Fatal(err)
	}

	purged, err := st.PurgeUnlinkedAttachments(time.Hour)
	if err != nil || purged != 1 {
		t.Fatalf("PurgeUnlinkedAttachments: purged=%d err=%v", purged, err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "blobs", stale.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected stale blob to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "blobs", linked.ID)); err != nil {
		t.Fatalf("expected linked blob to remain, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "blobs", att.ID)); err != nil {
		t.Fatalf("expected fresh unlinked blob to remain, stat err=%v", err)
	}

	// Upload rate limit returns 429.
	var got429 bool
	for range rateLimitUploads + 2 {
		upReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/attachments", strings.NewReader("x"))
		upReq.Header.Set("Authorization", "Bearer "+ready.SessionToken)
		upReq.Header.Set("X-Filename", "x.txt")
		upReq.Header.Set("Content-Type", "text/plain")
		upResp, err := http.DefaultClient.Do(upReq)
		if err != nil {
			t.Fatal(err)
		}
		upResp.Body.Close()
		if upResp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests on upload burst")
	}
}

func TestChannelReadBounds(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Receipts")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, err = st.db.Exec(`
		INSERT INTO channels(id,kind,name,created_at) VALUES('a','public','A',''),('b','public','B','');
		INSERT INTO messages(channel_id,sender_id,sender_name,sender_type,body,created_at)
		VALUES('a','u','U','user','first',''),('a','u','U','user','second',''),('b','u','U','user','third','');`)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int64) {
		t.Helper()
		var got int64
		if err := st.db.QueryRow("SELECT last_read_seq FROM channel_reads WHERE member_id='u' AND channel_id='a'").Scan(&got); err != nil || got != want {
			t.Fatalf("receipt = %d, want %d, err = %v", got, want, err)
		}
	}
	for _, seq := range []int64{2, 1, 3, 9000} {
		if err := st.MarkRead("u", "a", seq); err != nil {
			t.Fatal(err)
		}
		check(2)
	}
	if _, err := st.db.Exec("DELETE FROM meta WHERE key='read_seq_repaired'; UPDATE channel_reads SET last_read_seq=9000"); err != nil {
		t.Fatal(err)
	}
	if err := migrate(st.db); err != nil {
		t.Fatal(err)
	}
	check(2)
}

func TestWSReadLimitEscapedMaxBody(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "ReadLimit")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	inv, _ := st.CreateInvite(1, time.Hour)
	conn, _ := connectPeer(t, wsURL, "Alice", inv)
	defer conn.Close()

	// Each \x01 encodes as \u0001 (6 bytes) in JSON, producing ~98 KiB on the wire for a legal 16 KiB body.
	body := "a" + strings.Repeat("\x01", proto.MaxBodyBytes-2) + "z"
	if err := conn.WriteJSON(proto.Frame{Type: "message.send", ChannelID: "general", Body: body}); err != nil {
		t.Fatal(err)
	}
	msgF := readFrameType(t, conn, "message.new")
	if msgF.Message == nil || len(msgF.Message.Body) != proto.MaxBodyBytes {
		t.Fatalf("unexpected message.new body length: %v", msgF.Message)
	}
}

func TestSyncRoleChannelsRescopeBroadcast(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Rescope")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "adm-tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	if _, err := st.CreateChannel("ops"); err != nil {
		t.Fatal(err)
	}

	memCode, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: "u1", DisplayName: "User", Roles: []string{"sales"}})
	if err != nil {
		t.Fatal(err)
	}
	conn, ready := connectPeer(t, wsURL, "User", memCode)
	defer conn.Close()

	hasOps := func(chs []proto.Channel) bool {
		for _, ch := range chs {
			if ch.ID == "ops" {
				return true
			}
		}
		return false
	}
	if !hasOps(ready.Channels) {
		t.Fatalf("expected unscoped ops in initial ready.Channels, got %+v", ready.Channels)
	}

	created, err := srv.SyncRoleChannels([]string{"ops"})
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 0 {
		t.Fatalf("expected existing channel not in created, got %+v", created)
	}
	syncF := readFrameType(t, conn, "channels.sync")
	if hasOps(syncF.Channels) {
		t.Fatalf("expected re-scoped ops removed from non-ops member channels.sync, got %+v", syncF.Channels)
	}

	// Second sync is idempotent and reports no re-scoped channels.
	created2, rescoped2, err := st.syncRoleChannels([]string{"ops"})
	if err != nil || len(created2) != 0 || len(rescoped2) != 0 {
		t.Fatalf("expected idempotent sync, got created=%+v rescoped=%+v err=%v", created2, rescoped2, err)
	}
}

func TestServerCloseDrainsWSConnections(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "CloseTest")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	inv, _ := st.CreateInvite(1, time.Hour)
	conn, _ := connectPeer(t, wsURL, "Alice", inv)
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Close(ctx); err != nil {
		t.Fatalf("srv.Close returned error: %v", err)
	}

	// Subsequent WS upgrade should be rejected with 503.
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err == nil {
		t.Fatal("expected dial after Close to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after Close, got resp=%v err=%v", resp, err)
	}
}

func TestSlowClientDisconnected(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "SlowClient")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "", "")

	addFull := func(tok, id, role string) *client {
		c := &client{
			token:  tok,
			member: proto.Member{ID: id, Role: role},
			send:   make(chan []byte, 1),
			ready:  true,
		}
		c.send <- []byte(`{}`)
		srv.mu.Lock()
		srv.clients[c] = struct{}{}
		srv.tokens[tok] = id
		srv.mu.Unlock()
		return c
	}

	checkDropped := func(name string, c *client) {
		t.Helper()
		srv.mu.RLock()
		_, still := srv.clients[c]
		srv.mu.RUnlock()
		if still {
			t.Fatalf("%s: expected slow client to be removed", name)
		}
		<-c.send
		if _, ok := <-c.send; ok {
			t.Fatalf("%s: expected slow client send channel to be closed", name)
		}
	}

	c1 := addFull("t1", "m1", "member")
	srv.sendTo(c1, proto.Frame{Type: "pong"})
	checkDropped("sendTo", c1)

	c2 := addFull("t2", "m2", "member")
	srv.broadcastExcept(nil, proto.Frame{Type: "pong"})
	checkDropped("broadcastExcept", c2)

	c3 := addFull("t3", "m3", "admin")
	srv.broadcastScopedExcept(nil, "ops", proto.Frame{Type: "pong"})
	checkDropped("broadcastScopedExcept", c3)

	c4 := addFull("t4", "m4", "member")
	srv.broadcastMembersExcept(nil, []string{"m4"}, proto.Frame{Type: "pong"})
	checkDropped("broadcastMembersExcept", c4)
}

func TestRenameChannelRejectsDuplicate(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "DupRename")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	if _, err := st.CreateChannel("alpha"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateChannel("beta"); err != nil {
		t.Fatal(err)
	}

	if _, err := st.RenameChannel("beta", "ALPHA"); !errors.Is(err, ErrDuplicateChannel) {
		t.Fatalf("expected ErrDuplicateChannel for case-insensitive dup, got %v", err)
	}
	if _, err := st.RenameChannel("beta", "BETA"); err != nil {
		t.Fatalf("expected self-rename to succeed, got %v", err)
	}

	inv, _ := st.CreateInvite(1, time.Hour)
	conn, _ := connectPeer(t, wsURL, "Admin", inv)
	defer conn.Close()

	if err := conn.WriteJSON(proto.Frame{Type: "channel.rename", ChannelID: "beta", Name: "alpha"}); err != nil {
		t.Fatal(err)
	}
	errF := readFrameType(t, conn, "error")
	if errF.Code != "conflict" {
		t.Fatalf("expected error code conflict, got %+v", errF)
	}
}

func TestAppendMessageWithAttachmentsAtomic(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "AtomicAtt")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	att, err := st.SaveAttachment("u1", "doc.txt", "text/plain", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`CREATE TRIGGER fail_msg_insert BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'boom'); END`); err != nil {
		t.Fatal(err)
	}

	_, err = st.AppendMessageWithAttachments(proto.Message{
		ChannelID:   "general",
		SenderID:    "u1",
		SenderName:  "Alice",
		SenderType:  "human",
		Body:        "with file",
		Attachments: []proto.Attachment{att},
	})
	if err == nil {
		t.Fatal("expected error from failing message insert trigger")
	}

	var linkedCh string
	if err := st.db.QueryRow(`SELECT channel_id FROM attachments WHERE id = ?`, att.ID).Scan(&linkedCh); err != nil {
		t.Fatal(err)
	}
	if linkedCh != "" {
		t.Fatalf("expected attachment to remain unlinked after rollback, got channel_id=%q", linkedCh)
	}
}

func TestDeleteChannelRemovesAttachmentsAndBlobs(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "DelChanAtt")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.CreateChannel("temp"); err != nil {
		t.Fatal(err)
	}
	attTemp, err := st.SaveAttachment("u1", "temp.txt", "text/plain", []byte("temp"))
	if err != nil {
		t.Fatal(err)
	}
	attKeep, err := st.SaveAttachment("u1", "keep.txt", "text/plain", []byte("keep"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessageWithAttachments(proto.Message{
		ChannelID:   "temp",
		SenderID:    "u1",
		SenderName:  "Alice",
		SenderType:  "human",
		Body:        "temp file",
		Attachments: []proto.Attachment{attTemp},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessageWithAttachments(proto.Message{
		ChannelID:   "general",
		SenderID:    "u1",
		SenderName:  "Alice",
		SenderType:  "human",
		Body:        "keep file",
		Attachments: []proto.Attachment{attKeep},
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteChannel("temp"); err != nil {
		t.Fatal(err)
	}

	var count int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM attachments WHERE id = ?`, attTemp.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("expected deleted channel attachment row to be removed, got count=%d", count)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "blobs", attTemp.ID)); !os.IsNotExist(err) {
		t.Fatalf("expected deleted channel blob to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "blobs", attKeep.ID)); err != nil {
		t.Fatalf("expected other channel blob to remain, stat err=%v", err)
	}
}

func TestCreateInviteRejectsOverflowingExpiresHours(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "InviteExpiry")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv := NewServer(st, "test", "adm-tok", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, body := range []string{
		`{"max_uses":1,"expires_hours":87601}`,
		`{"max_uses":1,"expires_hours":999999999999}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/invites", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer adm-tok")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body=%s: expected 400 Bad Request, got %d", body, resp.StatusCode)
		}
	}

	// Boundary value 87600 hours should be accepted.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/invites", strings.NewReader(`{"max_uses":1,"expires_hours":87600}`))
	req.Header.Set("Authorization", "Bearer adm-tok")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expires_hours=87600: expected 200 OK, got %d", resp.StatusCode)
	}

	// Store layer also enforces the cap.
	if _, err := st.CreateInviteWithOpts(InviteOpts{MaxUses: 1, ExpiresIn: (maxInviteExpiresHours + 1) * time.Hour}); err == nil {
		t.Fatal("expected CreateInviteWithOpts to reject expiry > maxInviteExpiresHours")
	}
}
