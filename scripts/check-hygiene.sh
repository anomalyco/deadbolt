#!/usr/bin/env bash
# Shared static hygiene checks for scripts/check-all.sh and CI.
# Fails on any match (excluding full-line // comments) AND on grep errors (exit >= 2).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

forbid() {
    local label="$1"
    local pattern="$2"
    local skip_comments="$3"
    shift 3
    local p
    for p in "$@"; do
        if [[ ! -e "$p" ]]; then
            echo "error: hygiene target missing: $p" >&2
            exit 1
        fi
    done
    local out rc=0
    out="$(grep -RHInE --include='*.blood' -- "$pattern" "$@")" || rc=$?
    if [[ "$rc" -ge 2 ]]; then
        echo "error: grep failed (exit $rc) while checking $label" >&2
        exit 1
    fi
    if [[ "$rc" -eq 0 ]]; then
        if [[ "$skip_comments" == "1" ]]; then
            local filtered frc=0
            filtered="$(printf '%s\n' "$out" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//')" || frc=$?
            if [[ "$frc" -ge 2 ]]; then
                echo "error: comment filter failed (exit $frc) while checking $label" >&2
                exit 1
            fi
            out="$filtered"
        fi
        if [[ -n "$out" ]]; then
            printf '%s\n' "$out" >&2
            echo "error: $label" >&2
            exit 1
        fi
    fi
}

forbid "found forbidden unsafe in pkg/db_* or apps/deadbolt*" \
    '(^|[^[:alnum:]_])(unsafe|std[[:space:]]*\.[[:space:]]*(r#)?Unsafe)([^[:alnum:]_]|$)' \
    1 pkg/db_* apps/deadbolt*

forbid "found forbidden reveal in broker surface" \
    '(^|[^[:alnum:]_])reveal([^[:alnum:]_]|$)' \
    0 pkg/db_broker apps/deadbolt/broker_ops.blood apps/deadbolt/ask_ops.blood apps/deadbolt-wasm

forbid "found forbidden host service, effect, or TrustStore reference in pure core/wasm package" \
    'std[[:space:]]*\.[[:space:]]*(r#)?(sys|os|fs_ops|rt|ffi)([^[:alnum:]_]|$)|(^|[^[:alnum:]_])(r#)?TrustStore([^[:alnum:]_]|$)|(^|[^[:alnum:]_])(needs|provide)[[:space:]]*\{' \
    1 pkg/db_crypto pkg/db_vault pkg/db_sync pkg/db_mesh pkg/db_broker apps/deadbolt-wasm

forbid "found forbidden ffi or allow_ffi in core/CLI package.blood" \
    '(^|[^[:alnum:]_])(ffi|allow_ffi)[[:space:]]*:' \
    1 pkg/db_*/package.blood apps/deadbolt/package.blood apps/deadbolt-cli/package.blood

echo "ok: hygiene"
