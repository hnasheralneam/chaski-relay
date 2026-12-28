#!/usr/bin/env sh
set -eu

# Install chaski-relay binary (default) or set up the Docker container (--docker):
#   curl -fsSL https://raw.githubusercontent.com/hnasheralneam/chaski-relay/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/hnasheralneam/chaski-relay/main/install.sh | sh -s -- --docker

REPO="${CHASKI_RELAY_REPO:-hnasheralneam/chaski-relay}"
VERSION="${CHASKI_RELAY_VERSION:-latest}"
INSTALL_DIR="${CHASKI_RELAY_INSTALL_DIR:-/usr/local/bin}"
IMAGE="ghcr.io/${REPO}:${VERSION}"
MODE="binary"

for arg in "$@"; do
  case "$arg" in
    --docker) MODE="docker" ;;
    *)
      echo "usage: install.sh [--docker]" >&2
      exit 2
      ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

if [ "$MODE" = "docker" ]; then
  need_cmd docker
  echo "Pulling ${IMAGE}..."
  docker pull "$IMAGE"
  if [ ! -f docker-compose.yml ]; then
    cat > docker-compose.yml <<EOF
services:
  chaski-relay:
    image: ${IMAGE}
    restart: unless-stopped
    ports:
      - "8090:8090"
    environment:
      CHASKI_RELAY_NAME: "\${CHASKI_RELAY_NAME:-Chaski Group}"
      CHASKI_RELAY_PUBLIC_URL: "\${CHASKI_RELAY_PUBLIC_URL:-http://localhost:8090}"
      CHASKI_RELAY_ADMIN_TOKEN: "\${CHASKI_RELAY_ADMIN_TOKEN:-}"
    volumes:
      - relay_data:/data

volumes:
  relay_data:
EOF
    echo "Wrote docker-compose.yml"
  fi
  echo "Start your relay server with:"
  echo "  docker compose up -d && docker compose logs -f"
  exit 0
fi

need_cmd uname
need_cmd mktemp
need_cmd chmod
need_cmd mv

if command -v curl >/dev/null 2>&1; then
  DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
  DOWNLOADER="wget"
else
  echo "error: curl or wget is required" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  linux|darwin) ;;
  *) echo "error: unsupported OS: $OS" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "error: unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

ASSET="chaski-relay-${OS}-${ARCH}"
if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
trap 'rm -rf "$TMP_DIR"; exit 130' INT
trap 'rm -rf "$TMP_DIR"; exit 143' TERM
TMP_BIN="${TMP_DIR}/chaski-relay"

echo "Downloading ${URL}..."
if [ "$DOWNLOADER" = "curl" ]; then
  curl -fsSL "$URL" -o "$TMP_BIN"
  curl -fsSL "${URL%/*}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"
else
  wget -qO "$TMP_BIN" "$URL"
  wget -qO "${TMP_DIR}/SHA256SUMS" "${URL%/*}/SHA256SUMS"
fi

WANT="$(awk -v f="$ASSET" '$2 == f { print $1 }' "${TMP_DIR}/SHA256SUMS")"
if command -v sha256sum >/dev/null 2>&1; then
  GOT="$(sha256sum "$TMP_BIN" | cut -d ' ' -f 1)"
elif command -v shasum >/dev/null 2>&1; then
  GOT="$(shasum -a 256 "$TMP_BIN" | cut -d ' ' -f 1)"
else
  echo "error: sha256sum or shasum is required to verify checksum" >&2
  exit 1
fi
if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
  echo "error: checksum mismatch for ${ASSET}" >&2
  exit 1
fi

chmod +x "$TMP_BIN"
if [ ! -d "$INSTALL_DIR" ]; then
  mkdir -p "$INSTALL_DIR" 2>/dev/null || { command -v sudo >/dev/null 2>&1 && sudo mkdir -p "$INSTALL_DIR"; } || true
fi
if [ -w "$INSTALL_DIR" ]; then
  mv "$TMP_BIN" "${INSTALL_DIR}/chaski-relay"
elif command -v sudo >/dev/null 2>&1; then
  sudo mv "$TMP_BIN" "${INSTALL_DIR}/chaski-relay"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
  mv "$TMP_BIN" "${INSTALL_DIR}/chaski-relay"
fi

echo "Installed chaski-relay to ${INSTALL_DIR}/chaski-relay"
echo "Start your server:"
echo "  chaski-relay serve --name \"My Group\" --data ./relay-data"
