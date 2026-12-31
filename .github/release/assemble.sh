#!/usr/bin/env bash
# assemble.sh <in> <dist>: gathers the release files from the verified
# artifacts in <in>/<name>/ into <dist>, refusing any file that is not a
# release file of DEADBOLT_VERSION or that two artifacts both hold, and writes
# <dist>/SHA256SUMS. A stable release (DEADBOLT_RELEASE_CHANNEL=stable) must
# have every file; others may lack the macOS files (an unsigned run).
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

in=$1
dist=$2
v=$DEADBOLT_VERSION
files=()
for t in linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl; do
  files+=("deadbolt-$v-$t.tar.gz" "deadbolt-$v-$t")
done
files+=("deadbolt-ui-$v-linux-x64" "deadbolt-ui-$v-linux-arm64")
files+=("deadbolt-$v-windows-x64.zip" "deadbolt-$v-windows-x64.exe" "deadbolt-ui-$v-windows-x64.exe")
macos=("deadbolt-$v-darwin-arm64.tar.gz" "deadbolt-$v-darwin-x64.tar.gz" "deadbolt-$v-darwin-arm64" "deadbolt-$v-darwin-x64"
  "Deadbolt-$v-macos-universal.zip" "Deadbolt-$v-macos-universal.dmg")
files+=("${macos[@]}" "deadbolt-extension-$v.zip")
mkdir -p "$dist"
for file in "$in"/*/*; do
  name=$(basename "$file")
  [ "$name" = SHA256SUMS ] && continue
  known=false
  for release in "${files[@]}"; do [ "$name" != "$release" ] || known=true; done
  $known || die "$name is not a release file of Deadbolt $v."
  [ ! -e "$dist/$name" ] || die "Two artifacts hold $name."
  cp "$file" "$dist/$name"
done
for release in "${files[@]}"; do
  [ -f "$dist/$release" ] && continue
  is_macos=false
  for m in "${macos[@]}"; do [ "$m" != "$release" ] || is_macos=true; done
  if $is_macos && [ "${DEADBOLT_RELEASE_CHANNEL:-}" != stable ]; then continue; fi
  die "The release needs $release."
done
write_sums "$dist" > /dev/null
(cd "$dist" && ls -l && cat SHA256SUMS) | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"