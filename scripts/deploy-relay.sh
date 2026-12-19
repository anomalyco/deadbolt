#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RELAY="$ROOT/relay-cf"
WASM="$ROOT/extension/dist/deadbolt.wasm"

if [[ ! -f "$WASM" ]]; then
  echo "error: missing $WASM; build it first with: blood --no-color --frozen build deadbolt_wasm.main --target wasm32-unknown-unknown --cdylib --release -o extension/dist/deadbolt.wasm" >&2
  exit 1
fi

mkdir -p "$RELAY/public"
cp "$WASM" "$RELAY/public/deadbolt.wasm"

(
  cd "$RELAY"
  bun test
  bun run build
  grep -q "RelayRoomDO" dist/index.js
  grep -q "BlindRouteDO" dist/index.js
  grep -q "SendDO" dist/index.js
  rm -rf dist
)

if [[ -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]]; then
  echo "note: CLOUDFLARE_ACCOUNT_ID is unset; set it or pass wrangler flags (e.g. --profile / --env) if deploying to a specific account."
fi

if command -v wrangler >/dev/null 2>&1; then
  WRANGLER=(wrangler)
else
  WRANGLER=(bunx wrangler)
fi

cd "$RELAY"
exec "${WRANGLER[@]}" deploy "$@"