package proto

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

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

// ParseInviteURI parses chaski://host[:port]?invite=<code>, wss://..., or ws://...
// and returns the normalized base URL (ws:// or wss://) and invite code.
func ParseInviteURI(raw string) (baseURL, inviteCode string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("invite URL is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "chaski://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", "", errors.New("invalid invite URL")
	}
	inviteCode = u.Query().Get("invite")
	scheme := u.Scheme
	switch scheme {
	case "chaski", "https", "wss":
		host := u.Hostname()
		if scheme == "chaski" && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
			scheme = "ws"
		} else {
			scheme = "wss"
		}
	case "http", "ws":
		scheme = "ws"
	default:
		return "", "", errors.New("unsupported URL scheme: " + scheme)
	}
	clean := &url.URL{Scheme: scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}
	return clean.String(), inviteCode, nil
}
