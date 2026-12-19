#!/usr/bin/env bash
# Package .build/deadbolt-ui into .build/Deadbolt.app with the Deadbolt icon.
# Usage: package-app.sh [--icon blood|crimson|obsidian] [bin] [out.app]
set -euo pipefail
[[ "$(uname -s)" == "Darwin" ]] || { echo "package-app.sh requires macOS" >&2; exit 1; }

ICON="${DEADBOLT_ICON:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --icon) ICON="$2"; shift 2 ;;
    --icon=*) ICON="${1#--icon=}"; shift ;;
    *) break ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/.build/deadbolt-ui}"
OUT="${2:-$ROOT/.build/Deadbolt.app}"
ICON_DIR="$ROOT/assets"
if [[ -n "$ICON" ]]; then
  ICON_DIR="$ROOT/assets/icons/$ICON"
fi

[[ -x "$BIN" ]] || { echo "missing executable: $BIN (build deadbolt_ui.main first)" >&2; exit 1; }
[[ -f "$ICON_DIR/Deadbolt.icns" ]] || { echo "missing $ICON_DIR/Deadbolt.icns (valid icons: blood, crimson, obsidian)" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/Contents/MacOS" "$OUT/Contents/Resources"
cp "$BIN" "$OUT/Contents/MacOS/Deadbolt"
chmod +x "$OUT/Contents/MacOS/Deadbolt"
cp "$ICON_DIR/Deadbolt.icns" "$OUT/Contents/Resources/Deadbolt.icns"
if [[ -f "$ICON_DIR/Assets.car" ]]; then
  cp "$ICON_DIR/Assets.car" "$OUT/Contents/Resources/Assets.car"
fi
if [[ -d "$ROOT/apps/deadbolt-ui/fonts" ]]; then
  mkdir -p "$OUT/Contents/Resources/Fonts"
  cp "$ROOT/apps/deadbolt-ui/fonts/"*.ttf "$ROOT/apps/deadbolt-ui/fonts/"*-LICENSE.txt "$OUT/Contents/Resources/Fonts/"
fi
if [[ -f "$ROOT/.build/deadbolt-enclave" ]]; then
  mkdir -p "$OUT/Contents/Helpers"
  cp "$ROOT/.build/deadbolt-enclave" "$OUT/Contents/Helpers/deadbolt-enclave"
  chmod +x "$OUT/Contents/Helpers/deadbolt-enclave"
fi

cat > "$OUT/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Deadbolt</string>
<key>CFBundleDisplayName</key><string>Deadbolt</string>
<key>CFBundleIdentifier</key><string>anomaly.blood-deadbolt</string>
<key>CFBundleExecutable</key><string>Deadbolt</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleIconFile</key><string>Deadbolt</string>
<key>CFBundleIconName</key><string>Deadbolt</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict></plist>
PLIST

codesign --force --deep --sign - "$OUT" >/dev/null 2>&1 || true
echo "packaged $OUT"