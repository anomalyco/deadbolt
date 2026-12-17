#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REV_FILE="$ROOT_DIR/scripts/blood-rev"
DEST_DIR="$ROOT_DIR/pkg/tls"

if [[ ! -f "$REV_FILE" ]]; then
    echo "error: missing $REV_FILE" >&2
    exit 1
fi

# shellcheck disable=SC1090
source "$REV_FILE"

: "${BLOOD_REPO:?missing BLOOD_REPO in scripts/blood-rev}"
: "${BLOOD_TAG:?missing BLOOD_TAG in scripts/blood-rev}"
: "${BLOOD_REV:?missing BLOOD_REV in scripts/blood-rev}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

stage_from_git_dir() {
    local repo_dir="$1"
    if ! git -C "$repo_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        echo "error: BLOOD_PRIVATE_DIR is not a git repository" >&2
        exit 1
    fi
    local resolved
    resolved="$(git -C "$repo_dir" rev-parse --verify "${BLOOD_REV}^{commit}" 2>/dev/null || true)"
    if [[ "$resolved" != "$BLOOD_REV" ]]; then
        echo "error: commit $BLOOD_REV ($BLOOD_TAG) not found in BLOOD_PRIVATE_DIR; fetch tags first" >&2
        exit 1
    fi
    git -C "$repo_dir" archive "$BLOOD_REV" pkg/tls | tar -x -C "$TMP_DIR"
}

if [[ -n "${BLOOD_PRIVATE_DIR:-}" ]]; then
    if [[ ! -d "$BLOOD_PRIVATE_DIR" ]]; then
        echo "error: BLOOD_PRIVATE_DIR does not exist" >&2
        exit 1
    fi
    stage_from_git_dir "$BLOOD_PRIVATE_DIR"
else
    CLONE_DIR="$TMP_DIR/repo"
    if command -v gh >/dev/null 2>&1; then
        gh repo clone "$BLOOD_REPO" "$CLONE_DIR" -- --depth 1 --branch "$BLOOD_TAG" --filter=blob:none --sparse >/dev/null
    elif command -v git >/dev/null 2>&1; then
        git clone --depth 1 --branch "$BLOOD_TAG" --filter=blob:none --sparse "https://github.com/$BLOOD_REPO.git" "$CLONE_DIR" >/dev/null
    else
        echo "error: set BLOOD_PRIVATE_DIR or install gh/git to fetch $BLOOD_REPO@$BLOOD_TAG" >&2
        exit 1
    fi
    git -C "$CLONE_DIR" sparse-checkout set pkg/tls >/dev/null
    actual="$(git -C "$CLONE_DIR" rev-parse HEAD)"
    if [[ "$actual" != "$BLOOD_REV" ]]; then
        echo "error: $BLOOD_TAG resolved to $actual, expected $BLOOD_REV" >&2
        exit 1
    fi
    mkdir -p "$TMP_DIR/pkg"
    cp -R "$CLONE_DIR/pkg/tls" "$TMP_DIR/pkg/tls"
fi

if [[ ! -f "$TMP_DIR/pkg/tls/package.blood" ]]; then
    echo "error: staged pkg/tls is missing package.blood" >&2
    exit 1
fi

mkdir -p "$ROOT_DIR/pkg"
BACKUP_DIR=""
if [[ -e "$DEST_DIR" ]]; then
    BACKUP_DIR="$TMP_DIR/prev-tls"
    mv "$DEST_DIR" "$BACKUP_DIR"
fi
if ! mv "$TMP_DIR/pkg/tls" "$DEST_DIR"; then
    if [[ -n "$BACKUP_DIR" ]]; then
        mv "$BACKUP_DIR" "$DEST_DIR"
    fi
    echo "error: failed to install staged pkg/tls" >&2
    exit 1
fi

echo "synced pkg/tls at $BLOOD_TAG ($BLOOD_REV)"
