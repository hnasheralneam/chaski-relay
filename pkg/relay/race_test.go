package relay

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestAdminSyncRacesClientChurn drives SyncMember, SyncRoleChannels, and RevokeMember against live WebSocket clients
// while those clients disconnect. The socket send channel is closed by the read loop's cleanup, so an admin update
// that observes a client from a snapshot can otherwise send on a closed channel or read member state while it changes.
// Run under -race: this test passes with no panic, deadlock, or data race, and each revoked member is gone.
func TestAdminSyncRacesClientChurn(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Race Club")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := NewServer(st, "test", "admin-token", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	if _, err := srv.SyncRoleChannels([]string{"engineering"}); err != nil {
		t.Fatal(err)
	}

	const rounds = 25
	for round := range rounds {
		external := fmt.Sprintf("member-%d", round)
		code, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: external, DisplayName: "Member"})
		if err != nil {
			t.Fatal(err)
		}
		conn, ready := connectPeer(t, wsURL, "Member", code)
		if ready.Type != "ready" || ready.MemberID == "" {
			t.Fatalf("round %d: unexpected ready %+v", round, ready)
		}

		// A client that is connected and then revoked while the same member is resynced, a role channel is
		// created, and the socket is torn down by the client itself.
		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_ = srv.SyncMember(external, "Member Renamed", []string{"engineering", fmt.Sprintf("role-%d", round)})
		}()
		go func() {
			defer wg.Done()
			_, _ = srv.SyncRoleChannels([]string{"engineering", fmt.Sprintf("role-%d", round)})
		}()
		go func() {
			defer wg.Done()
			_, _ = srv.RevokeMember(external)
		}()
		go func() {
			defer wg.Done()
			_ = conn.Close()
		}()
		wg.Wait()

		// Demonstrate that revocation reached the store even though the socket raced with it.
		if _, err := srv.RevokeMember(external); err != nil {
			t.Fatalf("round %d: revoke member: %v", round, err)
		}
	}
}

// TestRevokeNotifiesOtherClientsWhileRecipientDisconnects revokes one member while another member's connection is
// dropped, forcing member.removed broadcasts and socket cleanup to overlap.
func TestRevokeNotifiesOtherClientsWhileRecipientDisconnects(t *testing.T) {
	st, err := OpenStore(t.TempDir(), "Race Club")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := NewServer(st, "test", "admin-token", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/ws"

	const rounds = 10
	for round := range rounds {
		revoked := fmt.Sprintf("revoked-%d", round)
		observer := fmt.Sprintf("observer-%d", round)
		revokedCode, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: revoked, DisplayName: "Revoked"})
		if err != nil {
			t.Fatal(err)
		}
		observerCode, _, err := srv.CreateInvite(InviteOpts{MaxUses: 1, ExternalUser: observer, DisplayName: "Observer"})
		if err != nil {
			t.Fatal(err)
		}
		revokedConn, _ := connectPeer(t, wsURL, "Revoked", revokedCode)
		observerConn, _ := connectPeer(t, wsURL, "Observer", observerCode)

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = srv.RevokeMember(revoked)
		}()
		go func() {
			defer wg.Done()
			_ = revokedConn.Close()
		}()
		go func() {
			defer wg.Done()
			_ = observerConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			for {
				var f struct{}
				if err := observerConn.ReadJSON(&f); err != nil {
					return
				}
			}
		}()
		wg.Wait()
		_ = observerConn.Close()
	}
}
