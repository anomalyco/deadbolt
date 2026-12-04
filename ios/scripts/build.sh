#!/usr/bin/env bash
# Builds what the iOS app links and generates its Xcode project:
#
#   ios/Generated/DeadboltViewer.xcframework   deadbolt-viewer's static library
#                                              for iPhone and the Simulator
#   ios/Generated/deadbolt_viewer.swift        its UniFFI Swift bindings
#   ios/Deadbolt.xcodeproj                     from ios/project.yml (xcodegen)
#
#   ios/scripts/build.sh [--debug] [--app] [--test] [--device]
#
# --debug: build the Rust library without optimizations (faster to build).
# --app:   also build Deadbolt.app for the Simulator with xcodebuild, into
#          ios/build/ (unsigned: "Sign to Run Locally").
# --test:  also run the app's unit tests on a Simulator.
# --device: build signed for a connected iPhone and install it there.
#          Needs DEADBOLT_IOS_TEAM (your team id) and DEADBOLT_IOS_BUNDLE_ID
#          (an id of your own, e.g. com.example.deadbolt: the App Group and
#          Keychain group derive from it); DEADBOLT_IOS_DEVICE picks a phone
#          by UDID, else the first paired one. -allowProvisioningUpdates
#          registers the ids and capabilities, as the Apple ID signed in to
#          Xcode or with an App Store Connect API key (DEADBOLT_IOS_ASC_KEY,
#          the .p8's path, with DEADBOLT_IOS_ASC_KEY_ID and
#          DEADBOLT_IOS_ASC_ISSUER). Neither can attach an App Group to an App
#          ID: do that once at developer.apple.com (Identifiers → the App ID →
#          App Groups → Configure → Save) for both the app and .autofill.
#
# Needs Xcode, xcodegen (brew install xcodegen) and the Rust targets
# aarch64-apple-ios and aarch64-apple-ios-sim (rustup target add …).
set -euo pipefail

[[ $(uname -s) == Darwin ]] || { echo "Building the iOS app requires macOS." >&2; exit 1; }

profile=release
app=false
test=false
device=false
while [[ ${1:-} == --* ]]; do
  case $1 in
    --debug) profile=debug; shift ;;
    --app) app=true; shift ;;
    --test) test=true; shift ;;
    --device) device=true; shift ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done
[[ $# -eq 0 ]] || { echo "Usage: $0 [--debug] [--app] [--test] [--device]" >&2; exit 1; }
if $device; then
  : "${DEADBOLT_IOS_TEAM:?--device needs DEADBOLT_IOS_TEAM, your Apple team id}"
  : "${DEADBOLT_IOS_BUNDLE_ID:?--device needs DEADBOLT_IOS_BUNDLE_ID, a bundle id of your own}"
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
ios="$root/ios"
gen="$ios/Generated"
command -v xcodegen >/dev/null || { echo "xcodegen is missing: brew install xcodegen" >&2; exit 1; }

targets=(aarch64-apple-ios aarch64-apple-ios-sim)
installed=$(rustup target list --installed --toolchain stable)
for target in "${targets[@]}"; do
  grep -qx "$target" <<<"$installed" ||
    { echo "Missing Rust target $target: rustup target add --toolchain stable $target" >&2; exit 1; }
done

# The C in the library's dependencies (blake3's) for the app's own minimum iOS.
export IPHONEOS_DEPLOYMENT_TARGET=${IPHONEOS_DEPLOYMENT_TARGET:-17.0}
cargo_profile=()
[[ $profile == release ]] && cargo_profile=(--release)
cargo +stable build --manifest-path "$root/Cargo.toml" --locked -p deadbolt-viewer --lib \
  ${cargo_profile[@]+"${cargo_profile[@]}"} --target aarch64-apple-ios --target aarch64-apple-ios-sim >&2

target_dir=$(cargo +stable metadata --manifest-path "$root/Cargo.toml" --no-deps --format-version 1 |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
lib() { echo "$target_dir/$1/$profile/libdeadbolt_viewer.a"; }

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# The Swift bindings, from the library's own UniFFI metadata, with the same
# generator the macOS AutoFill extension uses (crates/ffi/bindgen).
CARGO_TARGET_DIR="$target_dir/uniffi-bindgen" cargo +stable build \
  --manifest-path "$root/crates/ffi/bindgen/Cargo.toml" --locked -q >&2
(cd "$root" && "$target_dir/uniffi-bindgen/debug/uniffi-bindgen" generate --no-format \
  --library "$(lib aarch64-apple-ios-sim)" --language swift --out-dir "$scratch/ffi" >&2)
[[ -f $scratch/ffi/deadbolt_viewer.swift && -f $scratch/ffi/deadbolt_viewerFFI.h ]] ||
  { echo "uniffi-bindgen wrote no Swift bindings for deadbolt-viewer." >&2; exit 1; }

mkdir -p "$scratch/headers"
cp "$scratch/ffi/deadbolt_viewerFFI.h" "$scratch/headers/"
cp "$scratch/ffi/deadbolt_viewerFFI.modulemap" "$scratch/headers/module.modulemap"
# Line tables are no use in an app bundle and make the library ~100 MB.
for target in "${targets[@]}"; do
  mkdir -p "$scratch/$target"
  cp "$(lib "$target")" "$scratch/$target/"
  strip -S -x "$scratch/$target/libdeadbolt_viewer.a" 2>/dev/null || true
done

rm -rf "$gen"
mkdir -p "$gen"
xcodebuild -create-xcframework \
  -library "$scratch/aarch64-apple-ios/libdeadbolt_viewer.a" -headers "$scratch/headers" \
  -library "$scratch/aarch64-apple-ios-sim/libdeadbolt_viewer.a" -headers "$scratch/headers" \
  -output "$gen/DeadboltViewer.xcframework" >&2
cp "$scratch/ffi/deadbolt_viewer.swift" "$gen/"

(cd "$ios" && xcodegen generate --quiet --spec project.yml)
echo "$ios/Deadbolt.xcodeproj"

simulator() {
  xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = [d for runtime, ds in json.load(sys.stdin)["devices"].items() if "iOS" in runtime for d in ds]
phones = [d for d in devices if d["name"].startswith("iPhone")]
print((phones or devices)[0]["udid"])'
}

if $app || $test; then
  destination="platform=iOS Simulator,id=${DEADBOLT_IOS_SIMULATOR:-$(simulator)}"
  xcodebuild -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt -configuration Debug \
    -destination "$destination" -derivedDataPath "$ios/build" \
    CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO -quiet build >&2
  echo "$ios/build/Build/Products/Debug-iphonesimulator/Deadbolt.app"
fi
if $test; then
  xcodebuild -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt -configuration Debug \
    -destination "$destination" -derivedDataPath "$ios/build" \
    CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO -quiet test >&2
fi

if $device; then
  udid=${DEADBOLT_IOS_DEVICE:-}
  if [[ -z $udid ]]; then
    xcrun devicectl list devices --json-output "$scratch/devices.json" >/dev/null
    udid=$(python3 - "$scratch/devices.json" <<'PY'
import json, sys
for d in json.load(open(sys.argv[1]))["result"]["devices"]:
    hw, conn = d.get("hardwareProperties", {}), d.get("connectionProperties", {})
    if hw.get("platform") == "iOS" and hw.get("reality") == "physical" and conn.get("pairingState") == "paired" \
            and hw.get("deviceType") == "iPhone":
        print(hw["udid"]); break
PY
)
    [[ -n $udid ]] || { echo "No paired iPhone found; connect one or set DEADBOLT_IOS_DEVICE." >&2; exit 1; }
  fi
  auth=()
  if [[ -n ${DEADBOLT_IOS_ASC_KEY:-} ]]; then
    auth=(-authenticationKeyPath "$DEADBOLT_IOS_ASC_KEY"
      -authenticationKeyID "${DEADBOLT_IOS_ASC_KEY_ID:?DEADBOLT_IOS_ASC_KEY needs DEADBOLT_IOS_ASC_KEY_ID}"
      -authenticationKeyIssuerID "${DEADBOLT_IOS_ASC_ISSUER:?DEADBOLT_IOS_ASC_KEY needs DEADBOLT_IOS_ASC_ISSUER}")
  fi
  xcodebuild -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt -configuration Debug \
    -destination "id=$udid" -derivedDataPath "$ios/build" -allowProvisioningUpdates ${auth[@]+"${auth[@]}"} \
    DEVELOPMENT_TEAM="$DEADBOLT_IOS_TEAM" DEADBOLT_BUNDLE_ID="$DEADBOLT_IOS_BUNDLE_ID" -quiet build >&2
  app_path="$ios/build/Build/Products/Debug-iphoneos/Deadbolt.app"
  xcrun devicectl device install app --device "$udid" "$app_path" >&2
  echo "$app_path"
fi
