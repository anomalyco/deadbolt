#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

BLOOD="${BLOOD:-blood}"

echo "==> fetch locked dependencies"
if [[ "${BLOOD_OFFLINE:-0}" == "1" ]]; then
    "$BLOOD" --no-color pkg fetch --offline
else
    "$BLOOD" --no-color pkg fetch
fi

echo "==> check"
"$BLOOD" --no-color check --all-errors

echo "==> lint"
"$BLOOD" --no-color lint \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> test (native, scrubbed, all-reaching)"
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native --all-reaching \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> build CLI + selftest"
mkdir -p .build extension/dist
"$BLOOD" --no-color build deadbolt.main -o .build/deadbolt
./.build/deadbolt selftest

echo "==> build WASM"
"$BLOOD" --no-color build deadbolt_wasm.main \
    --target wasm32-unknown-unknown --emit cdylib --release -o extension/dist/deadbolt.wasm

if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "==> macOS UI: lint, test, build"
    "$BLOOD" --no-color lint apps/deadbolt-ui
    BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native \
        --timeout='deadbolt_ui.duit_retina_coretext_screens_and_viewports=240' apps/deadbolt-ui
    "$BLOOD" --no-color build deadbolt_ui.main -o .build/deadbolt-ui
else
    echo "==> non-macOS host; skipping apps/deadbolt-ui test/build"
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
if grep -RInE --include='*.blood' 'std\.(sys|os)\.|TrustStore' \
    pkg/db_crypto pkg/db_vault pkg/db_sync pkg/db_mesh pkg/db_broker apps/deadbolt-wasm \
    | grep -vE '^[^:]+:[0-9]+:[[:space:]]*//'; then
    echo "error: found forbidden host service or TrustStore reference in pure core/wasm package" >&2
    exit 1
fi

echo "==> all checks passed"
