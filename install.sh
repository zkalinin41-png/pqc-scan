#!/bin/sh
# pqc-scan installer: downloads the latest release binary for your OS/arch,
# verifies its SHA-256 checksum and installs it to $PQC_SCAN_INSTALL_DIR
# (default: /usr/local/bin, or ~/.local/bin if that isn't writable).
#
#   curl -fsSL https://raw.githubusercontent.com/zkalinin41-png/pqc-scan/main/install.sh | sh
#   PQC_SCAN_VERSION=v0.1.0 sh install.sh
set -eu

REPO="zkalinin41-png/pqc-scan"
VERSION="${PQC_SCAN_VERSION:-latest}"

err() { echo "pqc-scan install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || err "needs $1"; }
need uname; need tar
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL "$1" -o "$2"; }
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    # avoids the anonymous API rate limit on shared CI runners
    fetch_stdout() { curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" "$1"; }
  else
    fetch_stdout() { curl -fsSL "$1"; }
  fi
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -qO "$2" "$1"; }
  fetch_stdout() { wget -qO- "$1"; }
else
  err "needs curl or wget"
fi

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin|freebsd) ;;
  msys*|mingw*|cygwin*) err "on Windows, download the .zip from https://github.com/$REPO/releases" ;;
  *) err "unsupported OS: $os" ;;
esac
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) err "unsupported architecture: $arch" ;;
esac

if [ "$VERSION" = "latest" ]; then
  VERSION=$(fetch_stdout "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)
  [ -n "$VERSION" ] || err "could not find the latest release"
fi
num=${VERSION#v}
file="pqc-scan_${num}_${os}_${arch}.tar.gz"
base="https://github.com/$REPO/releases/download/$VERSION"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
echo "Downloading pqc-scan $VERSION ($os/$arch)..."
fetch "$base/$file" "$tmp/$file"
fetch "$base/checksums.txt" "$tmp/checksums.txt"

expected=$(awk -v f="$file" '$2 == f {print $1; exit}' "$tmp/checksums.txt")
[ -n "$expected" ] || err "no checksum for $file"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$file" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$tmp/$file" | cut -d' ' -f1)
fi
[ "$expected" = "$actual" ] || err "checksum mismatch for $file"

tar -xzf "$tmp/$file" -C "$tmp" pqc-scan

on_path() { case ":$PATH:" in *":$1:"*) return 0 ;; esac; return 1; }

dir="${PQC_SCAN_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ] && on_path /usr/local/bin; then
    dir=/usr/local/bin
  else
    # prefer a user directory that is already on PATH
    for d in "$HOME/.local/bin" "$HOME/bin" "$HOME/go/bin"; do
      if on_path "$d" && { [ -d "$d" ] || mkdir -p "$d" 2>/dev/null; } && [ -w "$d" ]; then dir="$d"; break; fi
    done
    [ -n "$dir" ] || { dir="$HOME/.local/bin"; mkdir -p "$dir"; }
  fi
fi
mkdir -p "$dir"
install -m 0755 "$tmp/pqc-scan" "$dir/pqc-scan" 2>/dev/null || { cp "$tmp/pqc-scan" "$dir/pqc-scan"; chmod 0755 "$dir/pqc-scan"; }
echo "Installed pqc-scan $VERSION to $dir/pqc-scan"
if on_path "$dir"; then
  echo "Try: pqc-scan cloudflare.com"
else
  echo
  echo "$dir is not on your PATH yet. Run it directly:"
  echo "  $dir/pqc-scan cloudflare.com"
  echo "or add it to PATH (then open a new shell):"
  echo "  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile"
fi
