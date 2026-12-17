#!/bin/bash
# Run on macOS: bash crates/app/scripts/bundle.sh
# CI can invoke this script directly. --universal requires both Rust Darwin targets.
set -euo pipefail
[[ $(uname -s) == Darwin ]] || { echo 'Bundling requires macOS.' >&2; exit 1; }
universal=false
if [[ ${1:-} == --universal ]]; then universal=true; shift; fi
root=$(cd "$(dirname "$0")/../../.." && pwd)
# A relative output path is relative to where the script was run from.
out=${1:-$root/.lab-output/Deadbolt.app}
[[ $out == /* ]] || out="$PWD/$out"
[[ ! -e "$out" && ! -L "$out" ]] || { echo "Refusing to replace $out; choose a fresh output path." >&2; exit 1; }
cd "$root"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
export MACOSX_DEPLOYMENT_TARGET=12.0
version=$(cargo +stable metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "deadbolt-cli"))')
# CFBundleVersion must be numeric: a dev build's run number, or X.Y.Z as XXYYZZ.
case "$version" in
  0.0.0-dev-*) build=${version#0.0.0-dev-}; build=${build%%.*} ;;
  *) build=$(printf '%s\n' "${version%%-*}" | awk -F. '{ print ($1 * 10000) + ($2 * 100) + $3 }') ;;
esac
target=$(cargo +stable metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
bundle_autofill=false
if [[ ${DEADBOLT_BUNDLE_AUTOFILL:-} == 1 ]]; then
  bundle_autofill=true
elif [[ ${DEADBOLT_BUNDLE_AUTOFILL:-} == 0 ]]; then
  bundle_autofill=false
elif [[ -n ${DEADBOLT_AUTOFILL_PROVISION_PROFILE:-} || -z ${DEADBOLT_ENCLAVE_PREBUILT:-} ]]; then
  bundle_autofill=true
fi

# Two programs from one build: the app, `deadbolt-ui`, as Contents/MacOS/Deadbolt
# (signed as anomaly.deadbolt), and the headless CLI and daemon, `deadbolt`, as
# Contents/Helpers/deadbolt (signed as anomaly.deadbolt.cli, deadbolt-client's
# DAEMON_ID and the release's DEADBOLT_CLI_ID). The daemon tells the app from
# the CLI by signature (and, ad hoc, by path). Both pin the same deadbolt-enclave. When
# DeadboltAutoFill.appex is bundled, the same build also makes deadbolt-ffi's
# library, which build-autofill.sh links into it.
cargo_targets=(-p deadbolt-cli -p deadbolt-app --bin deadbolt --bin deadbolt-ui)
if $bundle_autofill; then
  cargo_targets+=(-p deadbolt-ffi --lib)
fi
if $universal; then
  # Build both thin helpers up front when DEADBOLT_ENCLAVE_PREBUILT is unset so
  # both Rust targets pin SHA256 and PEER_SHA256 for the universal helper.
  if [[ -z ${DEADBOLT_ENCLAVE_PREBUILT:-} ]]; then
    enclave_dir="$scratch/enclave"
    sh crates/enclave/scripts/build-enclave.sh "$enclave_dir"
    local_sign_id=${DEADBOLT_APPLE_SIGNING_IDENTITY:--}
    if [[ $local_sign_id != "-" ]]; then
      local_team_id=${DEADBOLT_APPLE_TEAM_ID:-${DEADBOLT_TEAM_ID:-}}
      if [[ -z $local_team_id && $local_sign_id =~ \(([A-Za-z0-9]{10})\)$ ]]; then
        local_team_id=${BASH_REMATCH[1]}
      fi
      enclave_sign_args=(--force --options runtime --timestamp)
      if [[ -n $local_team_id ]]; then
        cat > "$scratch/enclave.entitlements" <<ENTITLEMENTS
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.application-groups</key>
<array><string>${local_team_id}.anomaly.deadbolt</string></array>
</dict></plist>
ENTITLEMENTS
        plutil -lint "$scratch/enclave.entitlements" >/dev/null
        enclave_sign_args+=(--entitlements "$scratch/enclave.entitlements")
      fi
      for arch in aarch64 x86_64; do
        codesign "${enclave_sign_args[@]}" --sign "$local_sign_id" "$enclave_dir/$arch/deadbolt-enclave"
      done
    fi
    export DEADBOLT_ENCLAVE_PREBUILT="$enclave_dir"
  fi
  for arch in aarch64 x86_64; do
    cargo +stable build --release --locked "${cargo_targets[@]}" --target "$arch-apple-darwin" -j 2
  done
  for bin in deadbolt deadbolt-ui deadbolt-enclave; do
    lipo -create "$target/aarch64-apple-darwin/release/$bin" "$target/x86_64-apple-darwin/release/$bin" -output "$scratch/$bin"
  done
else
  cargo +stable build --release --locked "${cargo_targets[@]}" -j 2
  cp "$target/release/deadbolt" "$target/release/deadbolt-ui" "$target/release/deadbolt-enclave" "$scratch/"
fi
app="$scratch/Deadbolt.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources"
cp "$scratch/deadbolt-ui" "$app/Contents/MacOS/Deadbolt"
cp "$scratch/deadbolt" "$app/Contents/Helpers/deadbolt"
cp "$scratch/deadbolt-enclave" "$app/Contents/Helpers/deadbolt-enclave"
chmod 755 "$app/Contents/MacOS/Deadbolt" "$app/Contents/Helpers/deadbolt" "$app/Contents/Helpers/deadbolt-enclave"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Deadbolt</string>
<key>CFBundleDisplayName</key><string>Deadbolt</string>
<key>CFBundleIdentifier</key><string>anomaly.deadbolt</string>
<key>CFBundleExecutable</key><string>Deadbolt</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleVersion</key><string>$build</string>
<key>CFBundleIconFile</key><string>Deadbolt</string>
<key>CFBundleIconName</key><string>Deadbolt</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
</dict></plist>
PLIST
# The app icon is crates/app/assets/Deadbolt.icon (Icon Composer). Xcode 26+'s
# actool compiles it into the Liquid Glass Assets.car (CFBundleIconName) and a
# matching Deadbolt.icns (CFBundleIconFile, for older macOS). Without it, Icon
# Composer's ictool renders the .icns sizes; without either, icon.swift draws a
# flat copy. Each fallback still ships a Deadbolt.icns, so no runner breaks.
icon_src=crates/app/assets/Deadbolt.icon
mkdir "$scratch/icon-out" "$scratch/Deadbolt.iconset"
if xcrun --find actool >/dev/null 2>&1 \
  && xcrun actool "$icon_src" --compile "$scratch/icon-out" --platform macosx \
    --minimum-deployment-target 12.0 --app-icon Deadbolt --standalone-icon-behavior all \
    --output-partial-info-plist "$scratch/icon-out/partial.plist" \
    --output-format human-readable-text --errors --warnings >"$scratch/actool.log" 2>&1 \
  && [[ -f "$scratch/icon-out/Assets.car" && -f "$scratch/icon-out/Deadbolt.icns" ]]; then
  cp "$scratch/icon-out/Assets.car" "$scratch/icon-out/Deadbolt.icns" "$app/Contents/Resources/"
else
  echo "actool can't compile Deadbolt.icon here; packing Deadbolt.icns without Assets.car." >&2
  ictool="$(xcode-select -p 2>/dev/null)/../Applications/Icon Composer.app/Contents/Executables/ictool"
  if [[ -x $ictool ]]; then
    # ictool renders the tile edge to edge; macOS icons sit in 824 of 1024 points.
    for size in 16 32 128 256 512; do
      for scale in 1 2; do
        px=$((size * scale)) art=$(((size * scale * 824 + 512) / 1024))
        name=icon_${size}x${size}$([[ $scale == 2 ]] && echo @2x || true)
        "$ictool" "$icon_src" --export-image --output-file "$scratch/icon-out/$name.png" \
          --platform macOS --rendition Default --width "$art" --height "$art" --scale 1 >/dev/null
        sips --padToHeightWidth "$px" "$px" "$scratch/icon-out/$name.png" --out "$scratch/Deadbolt.iconset/$name.png" >/dev/null
      done
    done
  else
    swift crates/app/scripts/icon.swift "$scratch/icon.png"
    for size in 16 32 128 256 512; do
      sips -z "$size" "$size" "$scratch/icon.png" --out "$scratch/Deadbolt.iconset/icon_${size}x${size}.png" >/dev/null
      double=$((size * 2))
      sips -z "$double" "$double" "$scratch/icon.png" --out "$scratch/Deadbolt.iconset/icon_${size}x${size}@2x.png" >/dev/null
    done
  fi
  iconutil -c icns "$scratch/Deadbolt.iconset" -o "$app/Contents/Resources/Deadbolt.icns"
fi

if $bundle_autofill; then
  autofill_flags=(--ffi-target-dir "$target")
  if $universal; then
    autofill_flags=(--universal "${autofill_flags[@]}")
  fi
  bash crates/app/scripts/build-autofill.sh "${autofill_flags[@]}" "$scratch/DeadboltAutoFill.appex" "$version" "$build" >/dev/null
  mkdir -p "$app/Contents/PlugIns"
  cp -R "$scratch/DeadboltAutoFill.appex" "$app/Contents/PlugIns/DeadboltAutoFill.appex"
fi
if [[ -n ${DEADBOLT_APP_PROVISION_PROFILE:-} ]]; then
  cp "$DEADBOLT_APP_PROVISION_PROFILE" "$app/Contents/embedded.provisionprofile"
fi

# Nested executable first, outer seal last.
# Do NOT re-sign `Contents/Helpers/deadbolt-enclave` here: `crates/enclave/build.rs`
# already signed it (or took the release workflow's Developer ID-signed helper
# from `DEADBOLT_ENCLAVE_PREBUILT`; docs/releasing.md) (using `DEADBOLT_APPLE_SIGNING_IDENTITY` with `--options runtime
# --timestamp` when set, or ad-hoc `-` otherwise) before embedding its whole-file
# SHA-256 (`DEADBOLT_ENCLAVE_SHA256`) into `deadbolt` and `deadbolt-ui`. Re-signing `deadbolt-enclave`
# after they are compiled would alter its `__LINKEDIT` signature bytes and
# break the daemon's SHA-256 verification.
sign_id=${DEADBOLT_APPLE_SIGNING_IDENTITY:--}
if [[ $sign_id != "-" ]]; then
  team_id=${DEADBOLT_APPLE_TEAM_ID:-${DEADBOLT_TEAM_ID:-}}
  if [[ -z $team_id && $sign_id =~ \(([A-Za-z0-9]{10})\)$ ]]; then
    team_id=${BASH_REMATCH[1]}
  fi
  if [[ -n $team_id ]]; then
    cat > "$scratch/app.entitlements" <<ENTITLEMENTS
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.application-groups</key>
<array><string>${team_id}.anomaly.deadbolt</string></array>
</dict></plist>
ENTITLEMENTS
    plutil -lint "$scratch/app.entitlements" >/dev/null
    codesign --force --options runtime --timestamp --identifier anomaly.deadbolt.cli --entitlements "$scratch/app.entitlements" --sign "$sign_id" "$app/Contents/Helpers/deadbolt"
    codesign --force --options runtime --timestamp --entitlements "$scratch/app.entitlements" --sign "$sign_id" "$app"
  else
    codesign --force --options runtime --timestamp --identifier anomaly.deadbolt.cli --sign "$sign_id" "$app/Contents/Helpers/deadbolt"
    codesign --force --options runtime --timestamp --sign "$sign_id" "$app"
  fi
else
  codesign --force --identifier anomaly.deadbolt.cli --sign - "$app/Contents/Helpers/deadbolt"
  codesign --force --sign - "$app"
fi
plutil -lint "$app/Contents/Info.plist"
codesign --verify --strict "$app/Contents/Helpers/deadbolt-enclave"
if $bundle_autofill; then
  plutil -lint "$app/Contents/PlugIns/DeadboltAutoFill.appex/Contents/Info.plist"
  codesign --verify --strict "$app/Contents/PlugIns/DeadboltAutoFill.appex"
fi
codesign --verify --deep --strict "$app"
# The app and its CLI both pin the helper they ship, built against it.
helper="$app/Contents/Helpers/deadbolt-enclave"
if $universal; then slices="arm64 x86_64"; else slices=thin; fi
for slice in $slices; do
  if [[ $slice == thin ]]; then cp "$helper" "$scratch/helper-$slice"; else lipo "$helper" -thin "$slice" -output "$scratch/helper-$slice"; fi
  pin=$(shasum -a 256 "$scratch/helper-$slice" | cut -d' ' -f1)
  for bin in MacOS/Deadbolt Helpers/deadbolt; do
    grep -aqF "$pin" "$app/Contents/$bin" || { echo "$bin doesn't pin its $slice deadbolt-enclave ($pin)." >&2; exit 1; }
  done
done
"$app/Contents/Helpers/deadbolt" --version
"$app/Contents/Helpers/deadbolt-enclave" status >/dev/null
"$app/Contents/MacOS/Deadbolt" --list-scenes >/dev/null
mkdir -p "$(dirname "$out")"
mv "$app" "$out"
echo "$out"
