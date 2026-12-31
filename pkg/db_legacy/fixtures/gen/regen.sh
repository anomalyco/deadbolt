#!/usr/bin/env bash
# Regenerates the deadbolt-legacy golden fixtures with the old Rust app.
# Usage: regen.sh [rust-final checkout]  (default: ../deadbolt-rust-final next to deadbolt-legacy)
# Never touches the real store: every data, config, state and runtime dir points into
# deadbolt-legacy/.build/fixtures-env, and the generator only writes temp dirs there.
set -euo pipefail
legacy="$(cd "$(dirname "$0")/../../../.." && pwd)"
rust="${1:-$(dirname "$legacy")/deadbolt-rust-final}"
gen="$legacy/pkg/db_legacy/fixtures/gen"
env_dir="$legacy/.build/fixtures-env"

test "$(git -C "$rust" rev-parse HEAD)" = "$(git -C "$rust" rev-parse 'rust-final^{commit}')" \
  || { echo "$rust is not at tag rust-final" >&2; exit 1; }
if ! git -C "$rust" apply --check -R "$gen/rust-final.patch" 2>/dev/null; then
  git -C "$rust" apply "$gen/rust-final.patch"
fi

mkdir -p "$env_dir"/{home,data,config,state,run,scratch}
chmod 700 "$env_dir/run"
cd "$rust"
env CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
  HOME="$env_dir/home" \
  XDG_DATA_HOME="$env_dir/data" XDG_CONFIG_HOME="$env_dir/config" \
  XDG_STATE_HOME="$env_dir/state" XDG_RUNTIME_DIR="$env_dir/run" \
  DEADBOLT_HOME="$env_dir/data/deadbolt" \
  DEADBOLT_FIXTURE_OUT="$legacy/pkg/db_legacy/fixtures" \
  DEADBOLT_FIXTURE_SCRATCH="$env_dir/scratch" \
  cargo test -p deadbolt-cli --bin deadbolt daemon::sim::fixtures:: -- --ignored --nocapture