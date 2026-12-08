#!/bin/sh
set -eu

REPO="juw3x/vpsguard"
INSTALL_DIR="/usr/local/bin"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"

case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

if [ "$OS" != "linux" ] && [ "$OS" != "darwin" ]; then
  echo "Unsupported OS: $OS" >&2
  exit 1
fi

BIN_NAME="vpsguard-${OS}-${ARCH}"
URL="https://github.com/${REPO}/releases/latest/download/${BIN_NAME}"

echo "Downloading ${BIN_NAME} from ${URL}..."
TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT

curl -fsSL "$URL" -o "$TMP_FILE"
chmod +x "$TMP_FILE"
mv "$TMP_FILE" "${INSTALL_DIR}/vpsguard"

echo "Installed vpsguard to ${INSTALL_DIR}/vpsguard"
"${INSTALL_DIR}/vpsguard" --version
