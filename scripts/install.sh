#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# Install the qsafe binary on Linux or macOS.
#
#   sudo sh install.sh                  use qsafe_<os>_<arch> + SHA256SUMS next to this script,
#                                       otherwise download them from the latest GitHub release
#   sudo sh install.sh --from DIR       use the files in DIR
#   curl -fsSL <url>/install.sh | sudo sh
#
# Environment: QSAFE_RELEASE_URL (download base), QSAFE_PREFIX (default /usr/local).
# The binary is always checked against SHA256SUMS before it is installed.
set -eu

RELEASE_URL="${QSAFE_RELEASE_URL:-https://github.com/techroka/qsafe/releases/latest/download}"
PREFIX="${QSAFE_PREFIX:-/usr/local}"
FROM=""

die() { echo "install.sh: $*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --from) [ $# -ge 2 ] || die "--from needs a directory"; FROM="$2"; shift 2 ;;
    --from=*) FROM="${1#--from=}"; shift ;;
    -h|--help) sed -n '5,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

case "$(uname -s)" in
  Linux) OS=linux ;;
  Darwin) OS=darwin ;;
  *) die "unsupported OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported CPU architecture: $(uname -m)" ;;
esac
BIN="qsafe_${OS}_$ARCH"

if [ -z "$FROM" ]; then
  here="$(cd "$(dirname "$0")" 2>/dev/null && pwd || true)"
  if [ -n "$here" ] && [ -f "$here/$BIN" ] && [ -f "$here/SHA256SUMS" ]; then FROM="$here"; fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM

if [ -n "$FROM" ]; then
  [ -f "$FROM/$BIN" ] || die "$FROM/$BIN not found"
  [ -f "$FROM/SHA256SUMS" ] || die "$FROM/SHA256SUMS not found"
  echo "using $FROM/$BIN"
  cp "$FROM/$BIN" "$FROM/SHA256SUMS" "$WORK/"
else
  echo "downloading $BIN from $RELEASE_URL"
  for f in "$BIN" SHA256SUMS; do
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --proto "=https" --tlsv1.2 -o "$WORK/$f" "$RELEASE_URL/$f" || die "download failed: $RELEASE_URL/$f"
    elif command -v wget >/dev/null 2>&1; then
      wget -q --https-only -O "$WORK/$f" "$RELEASE_URL/$f" || die "download failed: $RELEASE_URL/$f"
    else
      die "need curl or wget to download, or pass --from DIR"
    fi
  done
fi

want="$(awk -v f="$BIN" '$2 == f || $2 == "*" f { print $1 }' "$WORK/SHA256SUMS")"
[ -n "$want" ] || die "$BIN is not listed in SHA256SUMS"
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$WORK/$BIN" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  got="$(shasum -a 256 "$WORK/$BIN" | awk '{ print $1 }')"
else
  die "need sha256sum or shasum to verify the download"
fi
[ "$got" = "$want" ] || die "checksum mismatch for $BIN (expected $want, got $got)"
echo "checksum ok"

SUDO=""
probe="$PREFIX/bin"
while [ ! -e "$probe" ]; do probe="$(dirname "$probe")"; done
if [ "$(id -u)" -ne 0 ] && [ ! -w "$probe" ]; then
  command -v sudo >/dev/null 2>&1 || die "run as root or install sudo"
  SUDO=sudo
fi
$SUDO mkdir -p "$PREFIX/bin"
$SUDO install -m 0755 "$WORK/$BIN" "$PREFIX/bin/qsafe"

echo "installed $PREFIX/bin/qsafe ($("$PREFIX/bin/qsafe" version))"
echo "next: sudo qsafe agent identity"
