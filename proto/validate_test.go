package proto_test

import (
	"strings"
	"testing"

	"github.com/hnasheralneam/chaski-relay/proto"
)

func TestValidateDisplayName(t *testing.T) {
	got, err := proto.ValidateDisplayName("  Alice  ")
	if err != nil || got != "Alice" {
		t.Fatalf("got (%q, %v), want Alice", got, err)
	}
	if _, err := proto.ValidateDisplayName("  "); err == nil {
		t.Fatal("empty display name accepted")
	}
	if got, err := proto.ValidateDisplayName(strings.Repeat("é", proto.MaxNameRunes)); err != nil || got == "" {
		t.Fatalf("name at rune limit rejected: %v", err)
	}
	if _, err := proto.ValidateDisplayName(strings.Repeat("é", proto.MaxNameRunes+1)); err == nil {
		t.Fatal("name over rune limit accepted")
	}
}

func TestValidateMessageBody(t *testing.T) {
	got, err := proto.ValidateMessageBody("  hello  ", 0)
	if err != nil || got != "hello" {
		t.Fatalf("got (%q, %v), want hello", got, err)
	}
	if _, err := proto.ValidateMessageBody(" \n ", 0); err == nil {
		t.Fatal("empty body without attachments accepted")
	}
	if _, err := proto.ValidateMessageBody("", 1); err != nil {
		t.Fatalf("attachment-only message rejected: %v", err)
	}
	if _, err := proto.ValidateMessageBody(strings.Repeat("a", proto.MaxBodyBytes), 0); err != nil {
		t.Fatalf("body at byte limit rejected: %v", err)
	}
	if _, err := proto.ValidateMessageBody(strings.Repeat("a", proto.MaxBodyBytes+1), 0); err == nil {
		t.Fatal("body over byte limit accepted")
	}
}
