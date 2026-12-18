#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REV_FILE="$ROOT_DIR/scripts/blood-rev"

if [[ ! -f "$REV_FILE" ]]; then
    echo "error: missing $REV_FILE" >&2
    exit 1
fi

# shellcheck disable=SC1090
source "$REV_FILE"

: "${BLOOD_REPO:?missing BLOOD_REPO in scripts/blood-rev}"
: "${BLOOD_TAG:?missing BLOOD_TAG in scripts/blood-rev}"
: "${BLOOD_REV:?missing BLOOD_REV in scripts/blood-rev}"

PKGS=(pkg/tls)
if [[ "${1:-}" == "--ui" || "${1:-}" == "--all" ]]; then
    PKGS+=(pkg/abi pkg/ui_authority pkg/ui_doc pkg/ui_handoff pkg/ui_render_plan pkg/ui pkg/ui_kit)
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [[ -n "${BLOOD_PRIVATE_DIR:-}" ]]; then
    git -C "$BLOOD_PRIVATE_DIR" archive "$BLOOD_REV" "${PKGS[@]}" | tar -x -C "$TMP_DIR"
else
    CLONE_DIR="$TMP_DIR/repo"
    gh repo clone "$BLOOD_REPO" "$CLONE_DIR" -- --depth 1 --branch "$BLOOD_TAG" --filter=blob:none --sparse >/dev/null
    git -C "$CLONE_DIR" sparse-checkout set "${PKGS[@]}" >/dev/null
    actual="$(git -C "$CLONE_DIR" rev-parse HEAD)"
    if [[ "$actual" != "$BLOOD_REV" ]]; then
        echo "error: $BLOOD_TAG resolved to $actual, expected $BLOOD_REV" >&2
        exit 1
    fi
    mkdir -p "$TMP_DIR/pkg"
    for p in "${PKGS[@]}"; do
        cp -R "$CLONE_DIR/$p" "$TMP_DIR/$p"
    done
fi

mkdir -p "$ROOT_DIR/pkg"
for p in "${PKGS[@]}"; do
    rm -rf "$ROOT_DIR/$p"
    mv "$TMP_DIR/$p" "$ROOT_DIR/$p"
done

echo "synced ${PKGS[*]} at $BLOOD_TAG ($BLOOD_REV)"
