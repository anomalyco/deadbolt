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
"$BLOOD" --no-color --frozen pkg lock

echo "==> check"
"$BLOOD" --no-color check --all-errors

echo "==> lint"
"$BLOOD" --no-color lint \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-cli apps/deadbolt-wasm

echo "==> test (native, scrubbed, all-reaching)"
env -u BLOOD_RT_NOCACHE BLOOD_RT_SCRUB=1 "$BLOOD" --no-color test --engine native --all-reaching \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> test (native, no-cache, all-reaching)"
env -u BLOOD_RT_SCRUB BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native --all-reaching \
    pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh \
    apps/deadbolt apps/deadbolt-wasm

echo "==> build CLI + selftest"
mkdir -p .build extension/dist
"$BLOOD" --no-color build deadbolt_cli.main -o .build/deadbolt
./.build/deadbolt selftest

echo "==> build WASM"
"$BLOOD" --no-color build deadbolt_wasm.main \
    --target wasm32-unknown-unknown --emit cdylib --release -o extension/dist/deadbolt.wasm

if [[ "$(uname -s)" == "Darwin" ]]; then
    echo "==> macOS UI: lint, test, build"
    "$BLOOD" --no-color lint apps/deadbolt-ui
    env -u BLOOD_RT_NOCACHE BLOOD_RT_SCRUB=1 "$BLOOD" --no-color test --engine native \
        --timeout='deadbolt_ui.duit_retina_coretext_screens_and_viewports=240' apps/deadbolt-ui
    env -u BLOOD_RT_SCRUB BLOOD_RT_NOCACHE=1 "$BLOOD" --no-color test --engine native \
        --timeout='deadbolt_ui.duit_retina_coretext_screens_and_viewports=240' apps/deadbolt-ui
    "$BLOOD" --no-color build deadbolt_ui.main -o .build/deadbolt-ui
    bash macos/enclave/build.sh
    swiftc -typecheck -swift-version 6 -warnings-as-errors -target arm64-apple-macosx14.0 -application-extension -parse-as-library -framework AuthenticationServices -framework AppKit -framework LocalAuthentication macos/autofill/CredentialProviderViewController.swift
    bash scripts/package-app.sh
    codesign --verify --deep --strict .build/Deadbolt.app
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
bash scripts/check-hygiene.sh

echo "==> all checks passed"
