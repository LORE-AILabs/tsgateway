#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
OUT_DIR="${OUT_DIR:-dist}"
mkdir -p "$OUT_DIR"

LDFLAGS="-s -w -H=windowsgui -X main.version=${VERSION}"
if [[ "${CONSOLE:-0}" == "1" ]]; then
  LDFLAGS="-s -w -X main.version=${VERSION}"
fi

echo "Building Windows amd64 executable (${VERSION})..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build \
  -trimpath \
  -ldflags "$LDFLAGS" \
  -o "${OUT_DIR}/tsgateway.exe" \
  ./cmd/tsgateway

echo "Built ${OUT_DIR}/tsgateway.exe"
