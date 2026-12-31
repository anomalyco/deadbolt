#!/usr/bin/env bash
set -euo pipefail
[[ "$(uname -s)" == "Darwin" ]] || { echo "build.sh requires macOS" >&2; exit 1; }

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../.." && pwd)"
OUT="$ROOT/.build/deadbolt-enclave"

mkdir -p "$ROOT/.build"
plutil -lint "$DIR/Info.plist" >/dev/null

swiftc -O -swift-version 6 -target arm64-apple-macosx15.0 -parse-as-library \
  -framework LocalAuthentication -framework Security -framework Foundation \
  -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$DIR/Info.plist" \
  "$DIR/enclave.swift" -o "$OUT"

strip "$OUT"
chmod +x "$OUT"
codesign --force --sign - "$OUT" >/dev/null 2>&1
shasum -a 256 "$OUT"
