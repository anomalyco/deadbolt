#!/usr/bin/env bash
# release-service.sh publish <artifact> <dist> <notes-url>: publishes one of
# Deadbolt's artifacts from <dist> to the Anomaly release service through its
# shared client (https://anoma.ly/release/client.sh): a publish session from
# this job's OIDC token, uploads that skip stored files, then the release, and
# a re-download of every published file compared with the local bytes.
# Writes <dist>/manifest-<artifact>.json. Targets whose file is absent (an
# unsigned run has no macOS files) are skipped; an artifact with none is.
#
# release-service.sh distribution <artifact> <kind> <version>: records that a
# package manager (brew, npm) now serves <version>.
#
# Artifacts, each at $RELEASE/deadbolt/<artifact>/<channel>.json:
#
#   cli        <os>-<arch>[-musl]: the tarball or zip; <target>-bin: the bare
#              `deadbolt` the updater installs
#   desktop    macos-{arm64,x64}: the universal Deadbolt.app zip (the updater's
#              file), macos-*-dmg the DMG; linux-*/windows-x64: the tarball or
#              zip, <target>-bin the bare `deadbolt-ui` the updater installs
#   extension  chromium: the Chrome Web Store zip
#
# Environment: RELEASE (https://anoma.ly/release), DEADBOLT_VERSION,
# DEADBOLT_RELEASE_CHANNEL.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

: "${RELEASE:?Set RELEASE}"
: "${DEADBOLT_VERSION:?Set DEADBOLT_VERSION}"
: "${DEADBOLT_RELEASE_CHANNEL:?Set DEADBOLT_RELEASE_CHANNEL}"
[ "$RELEASE" = https://anoma.ly/release ] || die "RELEASE must be https://anoma.ly/release."
v=$DEADBOLT_VERSION
channel=$DEADBOLT_RELEASE_CHANNEL

temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT
curl -fsSL --retry 5 --retry-all-errors "$RELEASE/client.sh" -o "$temporary/client.sh"
client() { RELEASE=$RELEASE bash "$temporary/client.sh" "$@"; }

targets() {
  case "$1" in
    cli)
      for t in linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl; do
        echo "$t=deadbolt-$v-$t.tar.gz"
        echo "$t-bin=deadbolt-$v-$t"
      done
      for a in arm64 x64; do
        echo "macos-$a=deadbolt-$v-darwin-$a.tar.gz"
        echo "macos-$a-bin=deadbolt-$v-darwin-$a"
      done
      echo "windows-x64=deadbolt-$v-windows-x64.zip"
      echo "windows-x64-bin=deadbolt-$v-windows-x64.exe"
      ;;
    desktop)
      for a in arm64 x64; do
        echo "macos-$a=Deadbolt-$v-macos-universal.zip"
        echo "macos-$a-dmg=Deadbolt-$v-macos-universal.dmg"
        echo "linux-$a=deadbolt-$v-linux-$a.tar.gz"
        echo "linux-$a-bin=deadbolt-ui-$v-linux-$a"
      done
      echo "windows-x64=deadbolt-$v-windows-x64.zip"
      echo "windows-x64-bin=deadbolt-ui-$v-windows-x64.exe"
      ;;
    extension)
      echo "chromium=deadbolt-extension-$v.zip"
      ;;
    *) die "Unknown artifact $1." ;;
  esac
}

distributions() {
  case "$1" in
    cli)
      jq -nc --arg tag "$([ "$channel" = stable ] && echo latest || echo "$channel")" '[
        {kind: "brew", formula: "anomalyco/tap/deadbolt", command: "brew upgrade anomalyco/tap/deadbolt"},
        {kind: "npm", package: "@deadbolt/cli", command: ("npm install -g @deadbolt/cli@" + $tag)}]'
      ;;
    desktop) echo '[{"kind": "brew", "cask": "anomalyco/tap/deadbolt", "command": "brew upgrade --cask anomalyco/tap/deadbolt"}]' ;;
    *) echo '[]' ;;
  esac
}

publish() {
  artifact=$1 dist=$2 notes_url=$3
  set --
  for pair in $(targets "$artifact"); do
    target=${pair%%=*} name=${pair#*=}
    [ -f "$dist/$name" ] || continue
    set -- "$@" --target "$target=$dist/$name"
  done
  if [ $# -eq 0 ]; then
    echo "No $artifact files for $v; not publishing $artifact." >&2
    return 0
  fi
  jq -n --arg channel "$channel" --arg version "$v" --arg notes_url "$notes_url" \
    --argjson distributions "$(distributions "$artifact")" \
    '{channel: $channel, version: $version, notes_url: $notes_url,
      distributions: ([{kind: "direct"}] + $distributions)}' > "$temporary/release.json"
  client publish --app deadbolt --artifact "$artifact" --release "$temporary/release.json" \
    --out "$dist/manifest-$artifact.json" --verify-downloads "$@"
}

distribution() {
  entry=$(distributions "$1" | jq -ec --arg kind "$2" --arg version "$3" \
    'map(select(.kind == $kind))[0] // error("unknown distribution \($kind)") | . + {version: $version}')
  client distribution --app deadbolt --artifact "$1" --channel "$channel" --entry "$entry"
}

case "${1:-}" in
  publish) [ $# -eq 4 ] || die "Usage: $0 publish <artifact> <dist> <notes-url>"; publish "$2" "$3" "$4" ;;
  distribution) [ $# -eq 4 ] || die "Usage: $0 distribution <artifact> <kind> <version>"; distribution "$2" "$3" "$4" ;;
  *) die "Usage: $0 publish <artifact> <dist> <notes-url> | distribution <artifact> <kind> <version>" ;;
esac