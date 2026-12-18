#!/usr/bin/env bash
# Installs the pinned Blood compiler and the synced pkg/* sources from this
# repo's toolchain mirror release (see scripts/blood-rev), checking each
# tarball against its pinned SHA-256. Needs only read access to this repo, so
# CI runs it with GITHUB_TOKEN.
#
# Usage: bash scripts/install-toolchain.sh [--ui|--all]
#   Prints the directory holding the `blood` binary on stdout.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"

: "${TOOLCHAIN_TAG:?missing TOOLCHAIN_TAG in scripts/blood-rev}"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x86_64; SHA="$TOOLCHAIN_LINUX_X86_64_SHA256" ;;
    Darwin-arm64) PLATFORM=macos-arm64; SHA="$TOOLCHAIN_MACOS_ARM64_SHA256" ;;
    *) echo "error: no Blood toolchain for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

PKGS=(pkg/tls)
if [[ "${1:-}" == "--ui" || "${1:-}" == "--all" ]]; then
    PKGS+=(pkg/abi pkg/ui_authority pkg/ui_doc pkg/ui_handoff pkg/ui_render_plan pkg/ui pkg/ui_kit)
fi

REPO="${GITHUB_REPOSITORY:-anomalyco/blood-deadbolt}"
COMPILER="blood-${BLOOD_TAG#v}-$PLATFORM.tar.gz"
DEST="${RUNNER_TEMP:-$ROOT_DIR/.build}/blood-toolchain/${BLOOD_TAG}-$PLATFORM"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

verify() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s  %s\n' "$1" "$2" | sha256sum -c - >/dev/null
    else
        printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c - >/dev/null
    fi
}

gh release download "$TOOLCHAIN_TAG" -R "$REPO" -p "$COMPILER" -p "$TOOLCHAIN_PKGS" -D "$TMP_DIR" >&2
verify "$SHA" "$TMP_DIR/$COMPILER"
verify "$TOOLCHAIN_PKGS_SHA256" "$TMP_DIR/$TOOLCHAIN_PKGS"

chmod -R u+w "$DEST" 2>/dev/null || true
rm -rf "$DEST"
mkdir -p "$DEST" "$TMP_DIR/pkgs"
tar -xzf "$TMP_DIR/$COMPILER" -C "$DEST"
tar -xzf "$TMP_DIR/$TOOLCHAIN_PKGS" -C "$TMP_DIR/pkgs"

BLOOD_BIN="$(find "$DEST" -type f -name blood -perm -u+x | head -n 1)"
if [[ -z "$BLOOD_BIN" ]]; then
    echo "error: blood binary not found in $COMPILER" >&2
    exit 1
fi

mkdir -p "$ROOT_DIR/pkg"
for p in "${PKGS[@]}"; do
    rm -rf "${ROOT_DIR:?}/$p"
    mv "$TMP_DIR/pkgs/$p" "$ROOT_DIR/$p"
done

echo "installed Blood $BLOOD_TAG ($PLATFORM) and ${PKGS[*]} from $REPO@$TOOLCHAIN_TAG" >&2
dirname "$BLOOD_BIN"
