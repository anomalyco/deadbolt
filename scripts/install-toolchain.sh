#!/usr/bin/env bash
# Installs the pinned Blood compiler from the official anomalyco/blood GitHub
# release (verified against the SHA-256 in scripts/blood-rev), stages the
# temporary gitignored pkg/{abi,ui,verify} snapshot (v0.0.23 + merged upstream
# pkg/ui/win fixes until v0.0.24), and fetches the locked `source: .Blood`
# dependencies (tls, zip) from package.lock.
#
# Usage: bash scripts/install-toolchain.sh
#   Prints the directory holding the `blood` binary on stdout.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"

: "${BLOOD_REPO:?missing BLOOD_REPO in scripts/blood-rev}"
: "${BLOOD_TAG:?missing BLOOD_TAG in scripts/blood-rev}"
: "${BLOOD_REV:?missing BLOOD_REV in scripts/blood-rev}"

ARCHIVE_EXT="tar.gz"
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) PLATFORM=linux-x86_64; SHA="$TOOLCHAIN_LINUX_X86_64_SHA256" ;;
    Linux-aarch64) PLATFORM=linux-arm64; SHA="$TOOLCHAIN_LINUX_ARM64_SHA256" ;;
    Darwin-arm64) PLATFORM=macos-arm64; SHA="$TOOLCHAIN_MACOS_ARM64_SHA256" ;;
    MINGW64_NT*-x86_64|MSYS_NT*-x86_64)
        PLATFORM=windows-x86_64
        SHA="$TOOLCHAIN_WINDOWS_X86_64_SHA256"
        ARCHIVE_EXT="zip"
        ;;
    *) echo "error: no Blood toolchain for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

: "${SHA:?missing SHA-256 for $PLATFORM in scripts/blood-rev}"

COMPILER="blood-${BLOOD_TAG#v}-${PLATFORM}.${ARCHIVE_EXT}"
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
        tar -xf "$TMP_DIR/$COMPILER" -C "$TMP_DIR/install"
    fi
    if [[ ! -f "$TMP_DIR/install/bin/blood.exe" || ! -s "$TMP_DIR/install/share/blood/std-store/sysroot.k2" ]]; then
        echo "error: expected bin/blood.exe and share/blood/std-store/sysroot.k2 in $COMPILER" >&2
        exit 1
    fi
else
    tar -xzf "$TMP_DIR/$COMPILER" -C "$TMP_DIR/install"
    if [[ ! -x "$TMP_DIR/install/blood" || ! -s "$TMP_DIR/install/std-store/sysroot.k2" ]]; then
        echo "error: expected blood and std-store/sysroot.k2 at archive root of $COMPILER" >&2
        exit 1
    fi
fi

if [[ -e "$DEST" || -L "$DEST" ]]; then
    if [[ -d "$DEST" && ! -L "$DEST" ]]; then
        find -P "$DEST" -type d -exec chmod u+w {} + 2>/dev/null || true
    fi
    rm -rf "$DEST"
fi
mv "$TMP_DIR/install" "$DEST"

if [[ "$PLATFORM" == "windows-x86_64" ]]; then
    BIN_DIR="$DEST/bin"
    BLOOD_BIN="$BIN_DIR/blood.exe"
else
    BIN_DIR="$DEST"
    BLOOD_BIN="$DEST/blood"
fi

# Stage gitignored pkg/{abi,ui,verify} via real copy (never symlinks/junctions).
stage_pkg_from_tar() {
    local archive="$1"
    verify "$PKG_WIN2_SHA256" "$archive"
    mkdir -p "$TMP_DIR/pkg-stage"
    tar -xzf "$archive" -C "$TMP_DIR/pkg-stage" pkg/abi pkg/ui pkg/verify
}

have_gh_auth() {
    command -v gh >/dev/null 2>&1 || return 1
    if [[ -n "${GH_TOKEN:-}" || -n "${GITHUB_TOKEN:-}" ]]; then
        return 0
    fi
    gh auth status >/dev/null 2>&1
}

if [[ -n "${PKG_WIN2_ARCHIVE:-}" ]]; then
    stage_pkg_from_tar "$PKG_WIN2_ARCHIVE"
elif have_gh_auth; then
    gh release download "$PKG_WIN2_TAG" \
        --repo "$PKG_WIN2_REPO" \
        --pattern "$PKG_WIN2_ASSET" \
        --dir "$TMP_DIR" >&2
    stage_pkg_from_tar "$TMP_DIR/$PKG_WIN2_ASSET"
elif [[ "$PLATFORM" != "windows-x86_64" ]]; then
    # macOS and Linux files in pkg-win2 are byte-identical to upstream BLOOD_REV.
    # Allow unauthenticated non-Windows CI/dev installs to pull straight from upstream.
    git clone --quiet --filter=blob:none --no-checkout "https://github.com/${BLOOD_REPO}.git" "$TMP_DIR/blood-src" >&2
    mkdir -p "$TMP_DIR/pkg-stage"
    git -C "$TMP_DIR/blood-src" archive "$BLOOD_REV" pkg/abi pkg/ui pkg/verify | tar -x -C "$TMP_DIR/pkg-stage"
else
    echo "error: Windows requires $PKG_WIN2_ASSET from $PKG_WIN2_REPO ($PKG_WIN2_TAG); set GH_TOKEN, run 'gh auth login', or set PKG_WIN2_ARCHIVE" >&2
    exit 1
fi

for sub in abi ui verify; do
    if [[ ! -f "$TMP_DIR/pkg-stage/pkg/$sub/package.blood" ]]; then
        echo "error: staged pkg/$sub/package.blood missing" >&2
        exit 1
    fi
    rm -rf "$ROOT_DIR/pkg/$sub"
    cp -R "$TMP_DIR/pkg-stage/pkg/$sub" "$ROOT_DIR/pkg/$sub"
done

(cd "$ROOT_DIR" && "$BLOOD_BIN" --no-color pkg fetch >&2 && "$BLOOD_BIN" --no-color --frozen pkg lock >&2)

echo "installed Blood $BLOOD_TAG ($PLATFORM) from $BLOOD_REPO, staged pkg/{abi,ui,verify}, and fetched package.lock deps" >&2
printf '%s\n' "$BIN_DIR"
