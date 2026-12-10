#!/usr/bin/env bash
# Builds Deadbolt for iOS: the two Rust static libraries (deadbolt-mobile for
# Deadbolt.app, deadbolt-viewer for DeadboltAutoFill.appex), their UniFFI
# Swift bindings, the two XCFrameworks, and the Xcode project (XcodeGen).
#
#   ios/scripts/build.sh [--device | --all] [--skip-rust] [--build] [--test]
#
#   (default)    aarch64-apple-ios-sim only
#   --device     aarch64-apple-ios only
#   --all        both slices in each XCFramework
#   --skip-rust  reuse ios/Generated from an earlier run; only regenerate the project
#   --build      xcodebuild build both apps (Simulator, or a device with --device)
#   --test       xcodebuild test DeadboltTests on the iOS Simulator
#                ($SIM_UDID picks the simulator; otherwise the first booted iPhone)
#
# DEADBOLT_IOS_TEAM sets DEVELOPMENT_TEAM (empty: unsigned Simulator builds).
# Each library is built by its own cargo invocation so Cargo never unifies
# deadbolt-viewer's `ffi` feature into libdeadbolt_mobile.a: the app and the
# extension never share a UniFFI symbol.
set -euo pipefail

[[ $(uname -s) == Darwin ]] || { echo "Building Deadbolt for iOS requires macOS." >&2; exit 1; }
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"

sim=true device=false skip_rust=false do_build=false do_test=false
while [[ $# -gt 0 ]]; do
  case $1 in
    --device) sim=false; device=true ;;
    --all) sim=true; device=true ;;
    --skip-rust) skip_rust=true ;;
    --build) do_build=true ;;
    --test) do_test=true ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

root=$(cd "$(dirname "$0")/../.." && pwd)
ios="$root/ios"
gen="$ios/Generated"
target_dir=${CARGO_TARGET_DIR:-$root/target}
export IPHONEOS_DEPLOYMENT_TARGET=26.1
export DEADBOLT_IOS_TEAM=${DEADBOLT_IOS_TEAM:-}

command -v bun >/dev/null || { echo "Install Bun to build the Safari web extension: https://bun.sh" >&2; exit 1; }
command -v xcodegen >/dev/null || { echo "Install XcodeGen: brew install xcodegen" >&2; exit 1; }

targets=()
$sim && targets+=(aarch64-apple-ios-sim)
$device && targets+=(aarch64-apple-ios)

# <crate> <module>: one static library per target, then bindings and an
# XCFramework whose headers sit in Headers/<module>FFI/ so the two module
# maps never collide in a shared include directory.
package() {
  local crate=$1 lib=$2 framework=$3 out=$4
  local args=()
  for t in "${targets[@]}"; do
    cargo +stable build --manifest-path "$root/Cargo.toml" --locked --release -p "$crate" --lib --target "$t" >&2
  done

  local first="$target_dir/${targets[0]}/release/lib$lib.a"
  rm -rf "$gen/$out" "$gen/$framework.xcframework" "$gen/.headers-$lib" "$gen/.bindings-$lib"
  mkdir -p "$gen/$out" "$gen/.headers-$lib/${lib}FFI"
  "$bindgen" generate --no-format --library "$first" --crate "$lib" --language swift --out-dir "$gen/.bindings-$lib" >&2
  mv "$gen/.bindings-$lib/$lib.swift" "$gen/$out/"
  mv "$gen/.bindings-$lib/${lib}FFI.h" "$gen/.headers-$lib/${lib}FFI/"
  mv "$gen/.bindings-$lib/${lib}FFI.modulemap" "$gen/.headers-$lib/${lib}FFI/module.modulemap"
  rm -rf "$gen/.bindings-$lib"

  for t in "${targets[@]}"; do
    args+=(-library "$target_dir/$t/release/lib$lib.a" -headers "$gen/.headers-$lib")
  done
  xcodebuild -create-xcframework "${args[@]}" -output "$gen/$framework.xcframework" >&2
  rm -rf "$gen/.headers-$lib"
}

if ! $skip_rust; then
  for t in "${targets[@]}"; do rustup target add "$t" >/dev/null 2>&1 || true; done
  CARGO_TARGET_DIR="$target_dir/uniffi-bindgen" \
    cargo +stable build --manifest-path "$root/crates/ffi/bindgen/Cargo.toml" --locked -q >&2
  bindgen="$target_dir/uniffi-bindgen/debug/uniffi-bindgen"
  package deadbolt-mobile deadbolt_mobile DeadboltMobile Mobile
  package deadbolt-viewer deadbolt_viewer DeadboltViewer Viewer
fi

for f in "$gen/Mobile/deadbolt_mobile.swift" "$gen/Viewer/deadbolt_viewer.swift"; do
  [[ -f $f ]] || { echo "Missing $f; run without --skip-rust first." >&2; exit 1; }
done

if [[ ! -d "$root/extension/node_modules" ]]; then
  (cd "$root/extension" && bun install --frozen-lockfile >&2)
fi
(cd "$root/extension" && bun scripts/build.ts --safari "$gen/SafariExtension" >&2)
[[ -f "$gen/SafariExtension/manifest.json" ]] || { echo "Safari extension build missing manifest.json in $gen/SafariExtension" >&2; exit 1; }

xcodegen generate --spec "$ios/project.yml" --project "$ios" --quiet

derived=${SIM_DD:-$ios/build/DerivedData}
destination() {
  local udid=${SIM_UDID:-}
  if [[ -z $udid ]]; then
    udid=$(xcrun simctl list devices booted -j | python3 -c '
import json, sys
devices = [d for runtime in json.load(sys.stdin)["devices"].values() for d in runtime if "iPhone" in d["name"]]
print(devices[0]["udid"] if devices else "")')
  fi
  [[ -n $udid ]] || { echo "No booted iPhone simulator; set SIM_UDID or boot one." >&2; exit 1; }
  echo "platform=iOS Simulator,id=$udid"
}

if $do_build; then
  if $sim; then platform='generic/platform=iOS Simulator'; else platform='generic/platform=iOS'; fi
  xcodebuild build -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt \
    -destination "$platform" -derivedDataPath "$derived" -quiet
fi
if $do_test; then
  xcodebuild test -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt \
    -destination "$(destination)" -derivedDataPath "$derived" \
    -resultBundlePath "$ios/build/DeadboltTests-$(date +%s).xcresult"
fi