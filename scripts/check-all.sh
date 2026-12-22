#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"

BLOOD="${BLOOD:-blood}"

need_sync=0
for staged_pkg in "${BLOOD_PKGS[@]}"; do
    if [[ ! -d "$staged_pkg" ]]; then
        need_sync=1
        break
    fi
done
if [[ "$need_sync" -eq 1 ]]; then
    echo "==> staging workspace packages (scripts/sync-blood.sh --all)"
    bash scripts/sync-blood.sh --all
fi

echo "==> cleaning .blood"
rm -rf .blood

echo "==> check"
"$BLOOD" --no-color check --all-errors

echo "==> lint"
"$BLOOD" --no-color lint \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> test (native, scrubbed, all-reaching)"
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color --frozen test --engine native --all-reaching \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> build CLI + selftest"
"$BLOOD" --no-color --frozen build deadbolt.main -o .build/deadbolt
./.build/deadbolt selftest

echo "==> build WASM"
"$BLOOD" --no-color --frozen build deadbolt_wasm.main \
    --target wasm32-unknown-unknown --cdylib --release -o extension/dist/deadbolt.wasm

if [[ -d pkg/ui && "$(uname -s)" == "Darwin" ]]; then
    echo "==> UI staged: lint, test, build"
    "$BLOOD" --no-color lint apps/deadbolt-ui
    BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color --frozen test --engine native --timeout='deadbolt_ui.duit_retina_coretext_screens_and_viewports=240' apps/deadbolt-ui
    "$BLOOD" --no-color --frozen build deadbolt_ui.main -o .build/deadbolt-ui
else
    echo "==> pkg/ui not staged; skipping apps/deadbolt-ui"
fi

echo "==> extension build + test"
(
    cd extension
    bun run build:js
    bun test
)

echo "==> relay-cf test + build"
(
    cd relay-cf
    bun test
    bun run build
    grep -q "RelayRoomDO" dist/index.js
    grep -q "BlindRouteDO" dist/index.js
    grep -q "SendDO" dist/index.js
    rm -rf dist
)

echo "==> hygiene grep"
if grep -RIn --include='*.blood' -w 'unsafe' pkg/db_* apps/deadbolt* | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
    echo "error: found forbidden unsafe in pkg/db_* or apps/deadbolt*" >&2
    exit 1
fi
if grep -RIn --include='*.blood' -w 'reveal' \
    pkg/db_broker apps/deadbolt/broker_ops.blood apps/deadbolt/ask_ops.blood apps/deadbolt-wasm; then
    echo "error: found forbidden reveal in broker surface" >&2
    exit 1
fi

echo "==> all checks passed"
