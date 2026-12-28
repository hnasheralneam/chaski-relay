#!/usr/bin/env bash
# Run the full chaski-relay CI suite locally before pushing or tagging a release.
# Usage: scripts/pre-release.sh [--skip-docker]
set -euo pipefail

cd "$(dirname "$0")/.."
SKIP_DOCKER=0
for arg in "$@"; do
  case "$arg" in
    --skip-docker) SKIP_DOCKER=1 ;;
    -h|--help) echo "Usage: $0 [--skip-docker]"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$1"; }

step "Check Go formatting"
unformatted="$(gofmt -l cmd pkg proto)"
if [ -n "$unformatted" ]; then
  echo "These files need gofmt:" >&2
  echo "$unformatted" >&2
  exit 1
fi

step "Check Go modules are tidy"
go mod tidy
git diff --exit-code go.mod go.sum

step "Check shell syntax & release assets"
sh -n install.sh
python3 scripts/check-release.py

if command -v actionlint >/dev/null 2>&1; then
  step "Lint GitHub workflows"
  actionlint .github/workflows/*.yml
fi

step "Vet & test protocol module"
(cd proto && go vet ./... && go test -race ./...)

step "Vet & test relay"
go vet ./...
go test -race ./...

step "Build static binary"
tmp_bin="$(mktemp)"
trap 'rm -f "$tmp_bin"' EXIT
CGO_ENABLED=0 go build -o "$tmp_bin" ./cmd/chaski-relay

if [ "$SKIP_DOCKER" -eq 0 ] && command -v docker >/dev/null 2>&1; then
  step "Build container image"
  docker build -t chaski-relay:pre-release .
fi

printf '\nAll chaski-relay pre-release checks passed.\n'
