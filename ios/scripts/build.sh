#!/usr/bin/env bash
# Builds Deadbolt for iOS: the Blood mobile core (pkg/db_mobile through pkg/db_ffi_ios)
# as Generated/DeadboltCore.xcframework, then the Xcode project (XcodeGen).
#
#   ios/scripts/build.sh [--device] [--skip-core] [--build] [--test]
#
#   (default)    build for the iOS Simulator
#   --device     build for devices
#   --skip-core  reuse Generated/DeadboltCore.xcframework from an earlier run
#   --build      xcodebuild build every target (Simulator, or a device with --device)
#   --test       xcodebuild test DeadboltTests on the iOS Simulator
#                ($SIM_UDID picks the simulator; otherwise the first booted iPhone)
#
# The xcframework always carries both arm64 slices (device and Simulator). Without
# `blood` on PATH, scripts/install-toolchain.sh installs the pinned toolchain.
# DEADBOLT_IOS_TEAM sets DEVELOPMENT_TEAM (empty: unsigned Simulator builds).
set -euo pipefail

[[ $(uname -s) == Darwin ]] || { echo "Building Deadbolt for iOS requires macOS." >&2; exit 1; }
export PATH="/opt/homebrew/bin:$PATH"

device=false skip_core=false do_build=false do_test=false
while [[ $# -gt 0 ]]; do
  case $1 in
    --device) device=true ;;
    --skip-core) skip_core=true ;;
    --build) do_build=true ;;
    --test) do_test=true ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

root=$(cd "$(dirname "$0")/../.." && pwd)
ios="$root/ios"
gen="$ios/Generated"
export DEADBOLT_IOS_TEAM=${DEADBOLT_IOS_TEAM:-}

command -v xcodegen >/dev/null || { echo "Install XcodeGen: brew install xcodegen" >&2; exit 1; }

if ! $skip_core; then
  if ! command -v blood >/dev/null; then
    export PATH="$("$root/scripts/install-toolchain.sh" | tail -1):$PATH"
  fi
  (cd "$root" && blood --no-color run tools.main -- ios-core >&2)
fi
[[ -f "$gen/DeadboltCore.xcframework/Info.plist" ]] || { echo "Missing $gen/DeadboltCore.xcframework; run without --skip-core first." >&2; exit 1; }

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
  if $device; then platform='generic/platform=iOS'; else platform='generic/platform=iOS Simulator'; fi
  xcodebuild build -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt \
    -destination "$platform" -derivedDataPath "$derived" -quiet
fi
if $do_test; then
  xcodebuild test -project "$ios/Deadbolt.xcodeproj" -scheme Deadbolt \
    -destination "$(destination)" -derivedDataPath "$derived" \
    -resultBundlePath "$ios/build/DeadboltTests-$(date +%s).xcresult"
fi