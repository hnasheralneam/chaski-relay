# Chaski Relay Protocol (v1)

This document is the contract between a `chaski-relay` server and clients such
as Chaski. It covers the JSON-over-WebSocket frames and the HTTP endpoints used
with the same server. The Go definitions live in this module; canonical JSON
examples live under `fixtures/testdata/`.

Protocol version 1 is an append-only channel and DM protocol. It has no message
editing, deletion, reactions, threads, buttons, or session/approval operations.
Those belong to a separate chat-adapter contract, not to this protocol.

## Versioning and compatibility

- `hello.protocol` must equal `ProtocolVersion`, which is `1`. The server
  rejects any other value with `bad_hello`. There is no negotiation of
  multiple protocol versions in v1.
- The module version and the wire protocol version are independent. A module
  release may add Go API or documentation without changing `ProtocolVersion`.
- Within v1, additive optional fields are safe. Receivers ignore unknown JSON
  fields and unknown frame type values. A sender must not rename, remove, or
  change the meaning of an existing field without a new protocol version.
- Most optional fields use `omitempty`. An absent `active`, `verified`, `online`
  in a member record, `hop_count`, `reply_to`, `last_seq`, `last_read_seq`, or
  `unread_count` means zero or false. It does not mean "unknown". The required
  fields are the ones without `omitempty` in the Go types (for example `type`,
  IDs, names, message text, `seq`, `created_at`, and `hop_count` on a
  `Message`).
- `presence.update.online` is an explicit true or false on every presence
  event. A receiver must still accept an absent `online` as false so that older
  senders remain compatible. `member.online` remains optional and is omitted
  when false.
- A feature that changes behavior must not be inferred from the mere presence
  of an unknown field. v1 has no capability handshake. New behavior needs a
  separately designed compatibility path.

## Transport and limits

The WebSocket endpoint is `GET /v1/ws` using the standard WebSocket upgrade.
Each WebSocket text message is one JSON object with a `type` field. The HTTP
endpoints are described below.

| Limit | Value | Applies to |
| --- | --- | --- |
| Message body | `16384` bytes | `message.send`, after trimming surrounding whitespace |
| Display name | `64` Unicode code points | `hello.display_name`, after trimming |
| Attachment upload | `1` to `10485760` bytes | `POST /v1/attachments` and stored attachment data |
| Attachments per message | `8` | Stored files; see the truncation rule below |
| Hop count | `0` to `16` | `message.send.hop_count`, clamped by the server |
| WebSocket frame read limit | `32768` bytes | Every frame the server reads |
| Message rate | `30` attempts per rolling minute | `message.send` per WebSocket connection |
| History page | `100` by default, at most `200` | `GET /v1/channels/{id}/messages` |
| Admin request bodies | `8192` or `16384` bytes | Individual admin endpoints below |

The server sets a 15-second read deadline while it reads `hello` and `auth`.
After a successful handshake it pings the client and refreshes the read
deadline as frames arrive. Inputs over the WebSocket limit, invalid JSON, or a
missed deadline close the connection rather than producing an error frame.

## Identity and admission

- A client identity is an Ed25519 keypair. Its `peer_id` is
  `base64url_nopad(sha256(public_key))[:16]`. Public keys, signatures, and
  other keys use unpadded base64url on the wire.
- A server also has an Ed25519 keypair. Its `server_fingerprint` is the same
  derivation from the server public key, and its `server_id` is a stable UUID.
- A new member must present a valid invite code in `hello.invite_code`.
  Existing members reconnect without consuming an invite. Banned members are
  refused. A failed admission is returned as `unauthorized` before `ready`.
- An invite can have a maximum use count, an expiry, an optional
  `external_user`, an optional display name, and roles. Roles are trimmed,
  lowercased, deduplicated, and sorted.
- When no admin token is configured and no members exist, the first member
  admitted by an invite without an `external_user` receives the base role
  `admin`. The base role is otherwise `member`. A configured admin token makes
  the server admin-managed: no member is auto-promoted, so invitation and
  administrator synchronization are the only sources of roles. An invite is not
  a way to set the base role.
- A member with an `external_user` is verified. An administrator may set the
  verified display name and roles. An unverified member may change their own
  display name by reconnecting with a different `hello.display_name`.
- Every authenticated member receives the non-banned member directory in
  `ready.members` and `member.new`. This includes `external_user`; it is
  visible to all members of the relay, not just administrators.
- A successful handshake creates a random `session_token`. The server keeps
  tokens in memory. A restart invalidates all of them; revocation invalidates
  the member's tokens. HTTP callers send it as
  `Authorization: Bearer <session_token>`. It is a bearer credential, not a
  signed, expiring token.

### Invite URIs

The canonical invite URI is:

```text
chaski://<host>[:port]?invite=<code>
```

`chaski://` means `wss://`, except for `localhost`, `127.0.0.1`, and `::1`,
where it means `ws://`. `https://` and `wss://` also normalize to `wss://`;
`http://` and `ws://` normalize to `ws://`. A URI without a scheme is treated
as `chaski://`. The base URL returned by parsing has no trailing slash, and the
invite code is taken from the `invite` query parameter.

### Server identity pinning

Chaski clients pin the server fingerprint when a server is configured. During
the handshake they require:

1. the `challenge.server_fingerprint` to equal the stored fingerprint, and
2. `ready.server_fingerprint` and `ready.server_id` to repeat the values from
   the challenge.

The fingerprint is public. In v1 the server does not sign the nonce, so this
check identifies the expected server but does not prove that the endpoint
holds the corresponding private key. TLS and the fingerprint pin are the
available protections. A server-signed challenge is future work.

## Handshake

The normal exchange is:

1. Client sends `hello`:
   ```json
   {"type":"hello","protocol":1,"pub_key":"<base64url>","display_name":"Alice","invite_code":"<optional>"}
   ```
   The server checks the exact protocol, the key length, and the display name.
   The corresponding pre-auth errors are `bad_hello`, `bad_key`, and `bad_name`.
2. Server sends `challenge` with `nonce`, `server_id`, `server_name`, and
   `server_fingerprint`.
3. Client sends `auth` with a signature over
   `nonce + "|" + server_fingerprint`. A wrong frame type returns `bad_auth`; a
   bad signature or wrong key returns `invalid_signature`.
4. Server admits or rejects the member with `unauthorized` on failure.
   Otherwise it sends `ready` with the session token, all channels visible to
   the member, and the member directory with current online flags.
   `ready` also repeats `server_id`, `server_name`, and `server_fingerprint`.
5. Other connected clients receive `member.new` for a new or updated member, or
   `presence.update` with `online: true` when an existing member comes online.
   A reconnect already online does not emit that presence frame.

An error during the pre-auth exchange is followed by closing the connection.
After `ready`, the connection is a normal framed session.

## Frames

The direction column is the normal direction. `typing` exists in both
directions with different fields.

| Frame | Direction | Purpose |
| --- | --- | --- |
| `hello` | client to server | Start authentication and admission |
| `challenge` | server to client | Nonce and server identity |
| `auth` | client to server | Signature over the challenge |
| `ready` | server to client | Session token, visible channels, and members |
| `message.send` | client to server | Append a message or DM |
| `message.new` | server to client | Stored message with its sequence number |
| `typing` | both | Ephemeral typing indicator |
| `presence.update` | server to client | A member's online state changed |
| `channel.read` | client to server | Advance the member's read cursor |
| `channel.create` | client to server | Create an unscoped public channel |
| `channel.new` | server to client | A channel is visible to this receiver |
| `channels.sync` | server to client | Replace the receiver's visible channel list |
| `dm.open` | client to server | Open or find the DM with a member |
| `member.new` | server to client | A member joined or their record changed |
| `member.removed` | server to client | A member was revoked |
| `server.update` | server to client | The server changed its display name |
| `error` | server to client | A protocol or admission error |

### Messages

`message.send` carries `channel_id`, `sender_type`, `body`, optional
`attachments`, `reply_to`, and `hop_count`. The server:

1. Consumes one message-rate allowance. More than 30 attempts in a rolling
   minute returns `rate_limited`.
2. Trims surrounding whitespace from the body. An empty body is accepted only
   when attachments are present. A body over 16 KiB returns `bad_body`.
3. Treats a `sender_type` other than `human` or `agent` as `human`.
4. Clamps `hop_count` into the range 0 to 16. This is a sanity bound, not a
   routing-loop proof; clients still enforce their own policy, and Chaski uses
   a smaller local limit.
5. Checks that the sender can access the channel. Failure returns `forbidden`.
   A DM is accessible only to its two members.
6. Truncates attachment references to the first eight entries and validates
   them. Every referenced ID must exist. An unlinked attachment can only be
   referenced by its uploader and is linked to this channel on first use; an
   attachment already linked to another channel is rejected. A bad reference
   returns `bad_attachment`. Stores the message and assigns a new global `seq`.
7. Broadcasts `message.new` to the appropriate receivers, including the sender,
   and advances the sender's read cursor to the new `seq`.

`message.new` contains the stored message. The sender sees its own message as
`sender_type` `human` or `agent` and `sender_id` equal to its member ID. A
failed append returns `store_error`.

There is no client message ID and no idempotency window. A retry after a lost
acknowledgement can store the same text twice. There are no edit or delete
frames. Reusing a `message.send` for a retry is therefore not safe as a
deduplicated send.

### Typing, presence, and read cursors

- `typing` has `channel_id`, `sender_type`, and `active`. The server checks
  channel access, writes the sender's identity into the outgoing frame, and
  forwards it to other members of the channel or DM. It is not stored,
  sequenced, or sent back as an acknowledgement. Typing for an inaccessible
  channel is silently ignored. `active: false` is represented by omitting
  `active`.
- `presence.update` carries `member_id` and an explicit `online` true or false.
  It is emitted when an existing member's first connection appears or their
  last connection closes. A receiver must accept an absent `online` as false
  for older senders. Presence is not sequenced.
- `channel.read` carries `channel_id` and `seq`. An accessible, valid cursor
  advances the member's stored cursor with a maximum operation; the server
  does not clamp the requested sequence to the latest message and sends no
  acknowledgement. An inaccessible channel is silently ignored. Sender-side
  sends also advance their own cursor automatically.
- Visible channel entries report `last_seq`, `last_read_seq`, and an
  `unread_count` computed from messages by other senders after the cursor. The
  cursor is per member and channel. Read cursors are not broadcast to other
  members.

### Channels, DMs, and members

- Any authenticated member may send `channel.create` with a `name`. The server
  trims and lowercases it, removes a leading `#`, converts spaces to hyphens,
  keeps ASCII letters, digits, hyphens, and underscores, drops other
  characters, collapses repeated hyphens, and trims leading or trailing
  hyphens and underscores. The result must be 1 to 48 bytes. The channel ID is
  the normalized name. The resulting channel has an empty role scope and is
  visible to every member. A duplicate or invalid name returns `bad_channel`.
  The server broadcasts `channel.new` to all connected members.
- `dm.open` with `peer_id` finds or creates a DM with an existing, non-banned
  member. It rejects the sender's own ID and unknown peers with `bad_dm`. The
  caller always receives `channel.new`; if the DM was created, the peer also
  receives a `channel.new`. DM channels are visible only to their two members.
- A channel with an empty `role_scope` is visible to every member. A non-empty
  role scope is visible to a member whose base role is `admin` or whose role
  list contains that lowercased scope. The `role_scope` itself is case-folded
  and is not a security boundary against server administrators.
- A member's visible channels are sorted by channel kind and then name.
  Members in `ready.members` are sorted by display name.
- `channel.new` is sent for a newly created visible channel. An administrator
  syncing role channels emits it only to members eligible for that scope.
  `channels.sync` is sent to a member after their roles change and contains the
  complete current accessible channel list; the receiver replaces its list.
- `member.new` carries the full member record for a new member or an
  administrator's update to an existing member's display name or roles.
  `member.removed` carries only `member_id` and is broadcast when an
  administrator revokes membership. There is no client-initiated leave frame.
  Revocation also sends `revoked` to each active connection and then closes it.
- `server.update` carries a changed `server_name`. It is sent when an embedded
  server changes its display name through its server API; it is not sequenced
  or retained for a later reconnect.

## Errors

Error frames have `{"type":"error","code":"...","error":"human text"}`. Codes are
stable strings. The `error` text is diagnostic and must not be parsed for
control flow. v1 has no request IDs; errors are not reliably correlated with a
specific frame.

| Code | Meaning |
| --- | --- |
| `bad_hello` | The first frame was not a protocol-1 `hello` |
| `bad_key` | The public key was not a valid 32-byte Ed25519 key |
| `bad_name` | The display name was empty or over 64 code points |
| `bad_auth` | The expected `auth` frame was not received |
| `invalid_signature` | Signature or challenge verification failed |
| `unauthorized` | Invite/admission failure, or an HTTP session-token failure |
| `rate_limited` | A connection exceeded the `message.send` rate |
| `bad_body` | Empty body without attachments, or body over 16 KiB |
| `bad_attachment` | An attachment is missing, belongs to another sender before linking, or is linked to another channel |
| `forbidden` | The member cannot post to the channel |
| `store_error` | The server failed to store a message |
| `bad_channel` | `channel.create` supplied an invalid or duplicate name |
| `bad_dm` | The DM peer is invalid, unknown, banned, or the sender |
| `revoked` | The member's sessions were revoked and are being closed |

Unknown frame types and unknown fields are ignored, so an old receiver may
silently skip a newer frame. An invalid `typing` or `channel.read` request is
also silently ignored when the server has no error to return. Do not wait for
an acknowledgement from those frames.

## Ordering, delivery, and replay

- `messages.seq` is a global, monotonically increasing database sequence
  number, assigned when a message is stored. It is unique across the relay.
  Because history is filtered by channel, a channel's sequence numbers can have
  gaps caused by messages in other channels. Do not expect contiguity.
- `GET /v1/channels/{id}/messages` returns messages with `seq > after` in
  ascending sequence order, up to the requested limit. The endpoint returns an
  empty `messages` array when there are none. `after` is exclusive. The
  default limit is 100; a non-positive or greater-than-200 limit falls back to
  100.
- The `message.new` frames are live notifications, not a replay log. The
  server's per-connection send queue is bounded and drops a frame when that
  queue is full. Concurrent message handlers can enqueue frames in a different
  order from their sequence numbers. Consumers must therefore merge live
  messages by `seq`, tolerate duplicates and missing live notifications, and
  use history to recover. Do not infer a channel gap from a sequence gap and do
  not depend on live arrival order.
- There is no automatic replay after reconnect and no server-side "caught up"
  marker. A fresh handshake's `ready.channels` gives each channel's current
  `last_seq`, but not the messages. Use the history endpoint from the last
  sequence the client has stored and repeat paging until it has caught up.
  Writing a read cursor does not retrieve messages.
- `ready` snapshots the channel and member lists at handshake time. Later
  changes arrive as `channel.new`, `channels.sync`, `member.new`,
  `member.removed`, `server.update`, and presence frames. Typing and presence
  are deliberately non-durable and can be missed across disconnects.
- The server acknowledges a stored message by echoing it as `message.new` and
  advancing the sender's cursor. If the connection is lost before that frame,
  the client can recover the stored message from history, but cannot know
  whether a retry was already stored because there is no client message ID.

## Attachments

- Upload bytes with `POST /v1/attachments` and a session token. A multipart
  form uses the `file` field; a raw body uses `X-Filename` and `Content-Type`.
  An empty or over-10-MiB upload fails. The response is an `Attachment`
  (`id`, `name`, `content_type`, `size`). The server cleans the filename and
  may detect a content type from the bytes. Uploading does not attach the file
  to a message until a `message.send` references its ID.
- A message stores attachment metadata, not bytes. The server currently does
  not trust the sender's metadata. On `message.send`, references beyond the
  first eight are dropped, and every remaining ID must exist. An unlinked
  attachment may only be referenced by its uploader and becomes linked to the
  channel on first use; an attachment already linked to another channel is
  rejected with `bad_attachment`. The server stores the metadata it read from
  the attachment table, not the metadata supplied in the frame.
- `GET /v1/attachments/{id}` requires a valid session token. An attachment
  linked to a channel is available only to members who can access that
  channel; an unlinked attachment is available only to its uploader. Raster
  image types (PNG, JPEG, GIF, WebP, AVIF) are served with their image type.
  Everything else is served as `application/octet-stream` with an attachment
  disposition and `X-Content-Type-Options: nosniff`. The response never
  includes the uploader's original content disposition.

## HTTP endpoints

All session-authenticated routes use `Authorization: Bearer <session_token>`.
All admin routes use the separate configured admin token, not a member's
`session_token` and not the member role `admin`. If no admin token is
configured, the admin API returns 403. A wrong or missing admin token returns
401.

- `GET /healthz` (unauthenticated): `{"ok":true,"name":"...","fingerprint":"...","version":"..."}`.
- `GET /v1/channels/{id}/messages?after=<seq>&limit=<n>`: history for a channel
  the session member can access. Shape: `{"messages":[Message,...]}`.
- `POST /v1/attachments`: upload, as described above. Response is an
  `Attachment`.
- `GET /v1/attachments/{id}`: download, as described above.
- `POST /v1/admin/invites`: body
  `{"max_uses":10,"expires_hours":168,"external_user":"...","display_name":"...","roles":["..."]}`.
  Response: `{"code":"...","invite_uri":"chaski://..."}`. When no public URL is
  configured the server derives one from the request host. Negative `max_uses`
  or `expires_hours` values are rejected; zero means no limit or no expiry.
- `POST /v1/admin/sync-channels`: body `{"roles":["engineering","sales"]}`.
  Response: `{"ok":true,"created":[Channel,...]}`. New role-scoped channels
  are pushed to eligible online members.
- `GET /v1/admin/members`: response `{"members":[Member,...]}` with online
  flags filled from current connections.
- `PUT /v1/admin/members/{external_user}`: body
  `{"display_name":"...","roles":["..."]}`. Response `{"ok":true}`.
- `DELETE /v1/admin/members/{id_or_external}`: response
  `{"ok":true,"revoked":["..."]}`. Active sessions receive `revoked` and are
  closed.

## Known limitations in v1

These are current behaviors, recorded so that consumers do not mistake them
for stronger guarantees:

- No idempotent message send and no client-supplied message ID.
- Live message delivery is best-effort and can be reordered; history is the
  recovery path. There is no automatic replay marker.
- The hop-count cap is only a sanity bound; the server does not prove that
  message routes are loop-free. Clients still enforce their own policy.
- No capability negotiation, no server signature over the challenge nonce, and
  no session-token expiry or device binding beyond server-side revocation.
- No message edit, delete, reaction, thread, or other interactive chat feature.

These are candidates for later protocol revisions or independent security
work. They are not implicitly enabled by this document.
