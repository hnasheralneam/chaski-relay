package proto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	ProtocolVersion    = 1
	MaxBodyBytes       = 16 << 10
	MaxNameRunes       = 64
	MaxAttachmentBytes = 10 << 20 // 10 MiB
	MaxAttachmentsMsg  = 8
	MaxHopCount        = 16
)

// PeerID derives a stable 16-char URL-safe identifier from an Ed25519 public key.
func PeerID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:16]
}

// ChallengePayload returns the exact byte string signed during auth.
func ChallengePayload(nonce, serverFingerprint string) []byte {
	return []byte(nonce + "|" + serverFingerprint)
}

func EncodeKey(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }
func DecodeKey(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// FormatInvite builds a shareable invite URI for a server URL and invite code.
func FormatInvite(publicURL, code string) string {
	u, err := url.Parse(strings.TrimSpace(publicURL))
	if err != nil || u.Host == "" {
		return fmt.Sprintf("chaski://%s?invite=%s", strings.TrimSpace(publicURL), url.QueryEscape(code))
	}
	scheme := "chaski"
	if u.Scheme == "http" || u.Scheme == "ws" {
		scheme = "ws"
	}
	q := u.Query()
	q.Set("invite", code)
	return (&url.URL{Scheme: scheme, Host: u.Host, Path: u.Path, RawQuery: q.Encode()}).String()
}

// Frame is the generic envelope for WebSocket messages.
type Frame struct {
	Type string `json:"type"`

	// Handshake
	Protocol          int       `json:"protocol,omitempty"`
	PubKey            string    `json:"pub_key,omitempty"`
	DisplayName       string    `json:"display_name,omitempty"`
	InviteCode        string    `json:"invite_code,omitempty"`
	Nonce             string    `json:"nonce,omitempty"`
	Signature         string    `json:"signature,omitempty"`
	ServerID          string    `json:"server_id,omitempty"`
	ServerName        string    `json:"server_name,omitempty"`
	ServerFingerprint string    `json:"server_fingerprint,omitempty"`
	MemberID          string    `json:"member_id,omitempty"`
	SessionToken      string    `json:"session_token,omitempty"`
	Channels          []Channel `json:"channels,omitempty"`
	Members           []Member  `json:"members,omitempty"`

	// Messaging, rooms, presence, typing, read cursors
	ChannelID   string       `json:"channel_id,omitempty"`
	SenderType  string       `json:"sender_type,omitempty"`
	SenderName  string       `json:"sender_name,omitempty"`
	Body        string       `json:"body,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
	ReplyTo     int64        `json:"reply_to,omitempty"`
	HopCount    int          `json:"hop_count,omitempty"`
	Name        string       `json:"name,omitempty"`
	PeerID      string       `json:"peer_id,omitempty"`
	Seq         int64        `json:"seq,omitempty"`
	Active      bool         `json:"active,omitempty"`
	Online      *bool        `json:"online,omitempty"`
	Message     *Message     `json:"message,omitempty"`
	Channel     *Channel     `json:"channel,omitempty"`
	Member      *Member      `json:"member,omitempty"`

	// Errors
	Code       string `json:"code,omitempty"`
	ErrMessage string `json:"error,omitempty"`
}

type Attachment struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size"`
}

type Channel struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"` // "channel" | "dm"
	Name        string `json:"name"`
	RoleScope   string `json:"role_scope,omitempty"`
	PeerID      string `json:"peer_id,omitempty"`
	PeerName    string `json:"peer_name,omitempty"`
	LastSeq     int64  `json:"last_seq,omitempty"`
	LastReadSeq int64  `json:"last_read_seq,omitempty"`
	UnreadCount int    `json:"unread_count,omitempty"`
}

type Member struct {
	ID           string   `json:"id"`
	DisplayName  string   `json:"display_name"`
	Role         string   `json:"role"`
	Online       bool     `json:"online,omitempty"`
	Verified     bool     `json:"verified,omitempty"`
	ExternalUser string   `json:"external_user,omitempty"`
	Roles        []string `json:"roles,omitempty"`
}

type Message struct {
	Seq         int64        `json:"seq"`
	ChannelID   string       `json:"channel_id"`
	SenderID    string       `json:"sender_id"`
	SenderName  string       `json:"sender_name"`
	SenderType  string       `json:"sender_type"` // "human" | "agent"
	Body        string       `json:"body"`
	Attachments []Attachment `json:"attachments,omitempty"`
	ReplyTo     int64        `json:"reply_to,omitempty"`
	HopCount    int          `json:"hop_count"`
	CreatedAt   time.Time    `json:"created_at"`
}

func ValidateDisplayName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("display name is required")
	}
	if len([]rune(s)) > MaxNameRunes {
		return "", fmt.Errorf("display name exceeds %d characters", MaxNameRunes)
	}
	return s, nil
}
