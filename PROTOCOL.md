# Chaski Relay Protocol (v1)

Versioned JSON-over-WebSocket + HTTP protocol between `chaski-relay` servers and Chaski clients.

## Identity

- Every client holds a local Ed25519 keypair.
- `peer_id = base64url_nopad(sha256(ed25519_public_key))[:16]`.
- Every server holds a local Ed25519 keypair; `server_fingerprint` is its `peer_id`.

## Invite URI

```text
chaski://<host>[:port]?invite=<code>
```

For local development without TLS, `ws://<host>[:port]?invite=<code>` is also accepted; `chaski://` defaults to `wss://` (or `ws://` for `localhost` / `127.0.0.1`).

## WebSocket Handshake (`GET /v1/ws`)

1. Client sends `hello`:
   ```json
   {"type": "hello", "protocol": 1, "pub_key": "<base64url>", "display_name": "Alice", "invite_code": "<optional>"}
   ```
2. Server replies `challenge`:
   ```json
   {"type": "challenge", "nonce": "<base64url>", "server_id": "<uuid>", "server_name": "Cycling Club", "server_fingerprint": "<id>"}
   ```
3. Client signs `nonce + "|" + server_fingerprint` with its Ed25519 private key and sends `auth`:
   ```json
   {"type": "auth", "signature": "<base64url>"}
   ```
4. Server verifies signature (and consumes `invite_code` if the peer is not yet a member) and replies `ready`:
   ```json
   {"type": "ready", "member_id": "<peer_id>", "session_token": "<token>", "server_id": "...", "server_name": "...", "server_fingerprint": "...", "channels": [...], "members": [...]}
   ```

## Frames (Post-Auth)

### Client -> Server
- `message.send`: `{"type": "message.send", "channel_id": "...", "sender_type": "human|agent", "body": "...", "reply_to": 0, "hop_count": 0}`
- `channel.create`: `{"type": "channel.create", "name": "routes"}`
- `dm.open`: `{"type": "dm.open", "peer_id": "<member_id>"}`

### Server -> Client
- `message.new`: `{"type": "message.new", "message": {seq, channel_id, sender_id, sender_name, sender_type, body, reply_to, hop_count, created_at}}`
- `channel.new`: `{"type": "channel.new", "channel": {id, kind, name, peer_id, peer_name}}`
- `member.new`: `{"type": "member.new", "member": {id, display_name, role}}`
- `error`: `{"type": "error", "code": "...", "message": "..."}`

## HTTP Endpoints

- `GET /healthz` — `{"ok": true, "name": "...", "version": "..."}`
- `GET /v1/channels/{id}/messages?after=<seq>&limit=100` — `Authorization: Bearer <session_token>`
- `POST /v1/admin/invites` — `Authorization: Bearer <CHASKI_RELAY_ADMIN_TOKEN>`, body `{"max_uses": 10, "expires_hours": 168}`
