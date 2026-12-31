#!/usr/bin/env bash
# Builds the release deadbolt binary for Inferno and rejects it if it needs a newer glibc than
# Inferno's Debian 13 (2.41). Run from the repo root.
set -euo pipefail

OUT="${1:-./out/deadbolt-node}"
MAX_GLIBC="${MAX_GLIBC:-2.41}"
BLOOD="${BLOOD:-blood}"

mkdir -p "$(dirname "$OUT")"
"$BLOOD" --no-color build deadbolt_cli.main --release -o "$OUT"

if [[ "$(uname -s)" == "Linux" ]]; then
  max_found="$(objdump -T "$OUT" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sed 's/^GLIBC_//' | sort -Vu | tail -n 1 || true)"
  if [[ -n "$max_found" ]]; then
    highest="$(printf '%s\n%s\n' "$MAX_GLIBC" "$max_found" | sort -V | tail -n 1)"
    if [[ "$highest" != "$MAX_GLIBC" ]]; then
      echo "error: $OUT requires GLIBC_${max_found} > ${MAX_GLIBC} (Inferno runs Debian 13)" >&2
      rm -f "$OUT"
      exit 1
    fi
  fi
fi