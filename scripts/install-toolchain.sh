#!/usr/bin/env bash
# Installs the pinned Blood compiler from the official anomalyco/blood GitHub
# release (verified against the SHA-256 in scripts/blood-rev) and fetches the
# locked `source: .Blood` dependencies from package.lock.
#
# Usage: bash scripts/install-toolchain.sh
#   Prints the directory holding the `blood` binary on stdout.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"

: "${BLOOD_REPO:?missing BLOOD_REPO in scripts/blood-rev}"
: "${BLOOD_TAG:?missing BLOOD_TAG in scripts/blood-rev}"

ARCHIVE_EXT="tar.gz"
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x86_64; SHA="$TOOLCHAIN_LINUX_X86_64_SHA256" ;;
    Linux-aarch64) PLATFORM=linux-arm64; SHA="$TOOLCHAIN_LINUX_ARM64_SHA256" ;;
    Darwin-arm64) PLATFORM=macos-arm64; SHA="$TOOLCHAIN_MACOS_ARM64_SHA256" ;;
    MINGW64_NT*-x86_64|MSYS_NT*-x86_64)
        PLATFORM=windows-x86_64; SHA="$TOOLCHAIN_WINDOWS_X86_64_SHA256"; ARCHIVE_EXT="zip" ;;
    *) echo "error: no Blood toolchain for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

: "${SHA:?missing SHA-256 for $PLATFORM in scripts/blood-rev}"

COMPILER="blood-${BLOOD_TAG#v}-$PLATFORM.$ARCHIVE_EXT"
URL="https://github.com/${BLOOD_REPO}/releases/download/${BLOOD_TAG}/${COMPILER}"
DEST_PARENT="${RUNNER_TEMP:-$ROOT_DIR/.build}/blood-toolchain"
DEST="$DEST_PARENT/${BLOOD_TAG}-$PLATFORM"
mkdir -p "$DEST_PARENT"
TMP_DIR="$(mktemp -d "$DEST_PARENT/.tmp.XXXXXX")"
cleanup() {
    if [[ -d "$TMP_DIR/install" && ! -L "$TMP_DIR/install" ]]; then
        find -P "$TMP_DIR/install" -type d -exec chmod u+w {} + 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$1" "$2" | sha256sum -c - >/dev/null
    else
        printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c - >/dev/null
    fi
}

curl -fsSL --retry 3 --retry-delay 2 "$URL" -o "$TMP_DIR/$COMPILER"
verify "$SHA" "$TMP_DIR/$COMPILER"

mkdir -p "$TMP_DIR/install"
if [[ "$ARCHIVE_EXT" == "zip" ]]; then
    if command -v unzip >/dev/null 2>&1; then
        unzip -q "$TMP_DIR/$COMPILER" -d "$TMP_DIR/install"
    else
        "${WINDIR:-C:/Windows}/System32/tar.exe" -xf "$TMP_DIR/$COMPILER" -C "$TMP_DIR/install"
    fi
    BIN_REL="bin"
    BLOOD_EXE="blood.exe"
    STD_STORE="share/blood/std-store"
else
    tar -xzf "$TMP_DIR/$COMPILER" -C "$TMP_DIR/install"
    BIN_REL="."
    BLOOD_EXE="blood"
    STD_STORE="std-store"
fi
if [[ ! -f "$TMP_DIR/install/$BIN_REL/$BLOOD_EXE" || ! -s "$TMP_DIR/install/$STD_STORE/sysroot.k2" ]]; then
    echo "error: expected $BIN_REL/$BLOOD_EXE and $STD_STORE/sysroot.k2 in $COMPILER" >&2
    exit 1
fi

if [[ -e "$DEST" || -L "$DEST" ]]; then
    if [[ -d "$DEST" && ! -L "$DEST" ]]; then
        find -P "$DEST" -type d -exec chmod u+w {} + 2>/dev/null || true
    fi
    rm -rf "$DEST"
fi
mv "$TMP_DIR/install" "$DEST"

if [[ "$BIN_REL" == "." ]]; then BIN_DIR="$DEST"; else BIN_DIR="$DEST/$BIN_REL"; fi
BLOOD_BIN="$BIN_DIR/$BLOOD_EXE"
(cd "$ROOT_DIR" && "$BLOOD_BIN" --no-color pkg fetch >&2 && "$BLOOD_BIN" --no-color --frozen pkg lock >&2)

echo "installed Blood $BLOOD_TAG ($PLATFORM) from $BLOOD_REPO and fetched package.lock deps" >&2
printf '%s\n' "$BIN_DIR"
