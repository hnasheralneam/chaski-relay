package proto

// WebSocket frame types in protocol v1.
const (
	FrameHello          = "hello"
	FrameChallenge      = "challenge"
	FrameAuth           = "auth"
	FrameReady          = "ready"
	FrameMessageSend    = "message.send"
	FrameMessageNew     = "message.new"
	FrameTyping         = "typing"
	FramePresenceUpdate = "presence.update"
	FrameChannelRead    = "channel.read"
	FrameChannelNew     = "channel.new"
	FrameChannelsSync   = "channels.sync"
	FrameChannelCreate  = "channel.create"
	FrameDMOpen         = "dm.open"
	FrameMemberNew      = "member.new"
	FrameMemberRemoved  = "member.removed"
	FrameServerUpdate   = "server.update"
	FrameError          = "error"
)

// Error codes in protocol v1. These strings are part of the wire contract and
// must not be renamed after release.
const (
	CodeBadHello         = "bad_hello"
	CodeBadKey           = "bad_key"
	CodeBadName          = "bad_name"
	CodeBadAuth          = "bad_auth"
	CodeInvalidSignature = "invalid_signature"
	CodeUnauthorized     = "unauthorized"
	CodeRateLimited      = "rate_limited"
	CodeBadBody          = "bad_body"
	CodeBadAttachment    = "bad_attachment"
	CodeForbidden        = "forbidden"
	CodeStoreError       = "store_error"
	CodeBadChannel       = "bad_channel"
	CodeBadDM            = "bad_dm"
	CodeRevoked          = "revoked"
)
