package proto

import (
	"errors"
	"fmt"
	"strings"
)

// ValidateDisplayName trims and checks a display name.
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

// ValidateMessageBody trims and checks a message body against the v1 limits.
// attachmentCount is part of the rule because an attachment-only message has
// an empty body.
func ValidateMessageBody(body string, attachmentCount int) (string, error) {
	body = strings.TrimSpace(body)
	if (body == "" && attachmentCount == 0) || len(body) > MaxBodyBytes {
		return "", fmt.Errorf("message body must be 1..%d bytes (or include attachments)", MaxBodyBytes)
	}
	return body, nil
}
