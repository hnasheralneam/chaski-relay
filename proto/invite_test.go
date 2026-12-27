package proto_test

import (
	"testing"

	"github.com/hnasheralneam/chaski-relay/proto"
)

func TestInviteRoundTrip(t *testing.T) {
	cases := []struct {
		publicURL string
		baseURL   string
	}{
		{"https://chat.example.com", "wss://chat.example.com"},
		{"http://localhost:8090", "ws://localhost:8090"},
		{"ws://localhost:8090", "ws://localhost:8090"},
		{"wss://chat.example.com/base", "wss://chat.example.com/base"},
	}
	for _, tc := range cases {
		t.Run(tc.publicURL, func(t *testing.T) {
			uri := proto.FormatInvite(tc.publicURL, "abc123")
			base, code, err := proto.ParseInviteURI(uri)
			if err != nil {
				t.Fatalf("parse %q: %v", uri, err)
			}
			if base != tc.baseURL || code != "abc123" {
				t.Fatalf("parse %q = (%q, %q), want (%q, abc123)", uri, base, code, tc.baseURL)
			}
		})
	}
}

func TestParseInviteURI(t *testing.T) {
	u, code, err := proto.ParseInviteURI("chaski://chat.example.com?invite=abc123")
	if err != nil || u != "wss://chat.example.com" || code != "abc123" {
		t.Fatalf("got (%q, %q, %v)", u, code, err)
	}
	u, code, err = proto.ParseInviteURI("chaski://localhost:8090?invite=xyz")
	if err != nil || u != "ws://localhost:8090" || code != "xyz" {
		t.Fatalf("got (%q, %q, %v)", u, code, err)
	}
}
