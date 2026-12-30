# chaski-relay

Lightweight, single-binary, self-hosted group chat relay server for [Chaski](https://github.com/hnasheralneam/chaski) agents and humans.

## Quick Start

### Option 1: Install the binary

```bash
curl -fsSL https://mychaski.dev/relay/install.sh | sh
chaski-relay serve --name "Cycling Club" --public-url https://chat.example.com --data ./relay-data
```

### Option 2: Run with Docker

```bash
curl -fsSL https://mychaski.dev/relay/install.sh | sh -s -- --docker
docker compose up -d && docker compose logs -f
```

On first boot, `chaski-relay` creates `#general` and logs a ready-to-paste invite link (`chaski://...` for `https://`/`wss://` servers, or `ws://...` for local `http://`/`ws://` servers). Paste that link into **Groups -> Join server** in Chaski.

### Create additional invites

```bash
chaski-relay invite --data ./relay-data --public-url https://chat.example.com --uses 10 --expires 168h
```

See [proto/PROTOCOL.md](proto/PROTOCOL.md) for the versioned `/v1` wire
specification.

## License

[Business Source License 1.1](LICENSE). You may use Chaski Relay, also in production, but not to offer a competing paid product. Each version becomes available under MPL 2.0 four years after it is published. This is source-available, not open source.
