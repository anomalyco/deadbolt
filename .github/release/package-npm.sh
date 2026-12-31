#!/usr/bin/env bash
# package-npm.sh <version> <dist> <out>: packs Deadbolt's npm packages from the
# assembled release files in <dist>: one package per platform holding its CLI
# tarball's files in bin/, and @deadbolt/cli, whose launcher
# (.github/release/npm/deadbolt.js) runs the installed platform package's
# `deadbolt` (optionalDependencies, picked by os, cpu and libc). Writes
# <out>/deadbolt-cli-*.tgz. Build side: runs with no secrets.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

[ $# -eq 3 ] || die "Usage: $0 <version> <dist> <out>"
v=$1 dist=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
repository=git+https://github.com/anomalyco/deadbolt.git
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

package_json() {
  jq -n --arg name "$1" --arg version "$v" --arg description "$2" --arg repository "$repository" \
    --arg os "${3:-}" --arg cpu "${4:-}" --arg libc "${5:-}" '
    {name: $name, version: $version, description: $description, license: "UNLICENSED",
     homepage: "https://deadbolt.pw", repository: {type: "git", url: $repository},
     bugs: {url: "https://github.com/anomalyco/deadbolt/issues"}}
    + (if $os == "" then {} else {os: [$os], cpu: [$cpu]} end)
    + (if $libc == "" then {} else {libc: [$libc]} end)'
}

pack() { (cd "$1" && npm pack --ignore-scripts --silent --pack-destination "$out" > /dev/null); }

dependencies='{}'
for target in linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl darwin-arm64 darwin-x64; do
  name="@deadbolt/cli-$target"
  dir="$work/cli-$target"
  arch=${target#*-}
  arch=${arch%-musl}
  case "$target" in
    linux-*-musl) libc=musl files="deadbolt" what="Linux $arch (musl, static, CLI only)" ;;
    linux-*) libc=glibc files="deadbolt deadbolt-ui" what="Linux $arch (glibc, with the desktop app)" ;;
    darwin-*) libc= files="deadbolt deadbolt-enclave" what="macOS $arch (the app is Deadbolt.app)" ;;
  esac
  tarball="$dist/deadbolt-$v-$target.tar.gz"
  [ -f "$tarball" ] || die "$tarball is missing."
  mkdir -p "$dir/bin"
  tar -xzf "$tarball" -C "$dir/bin"
  [ "$(cd "$dir/bin" && echo *)" = "$files" ] || die "$tarball must hold exactly $files, not $(cd "$dir/bin" && echo *)."
  for file in $files; do
    [ -f "$dir/bin/$file" ] && [ ! -L "$dir/bin/$file" ] || die "$tarball's $file is not a regular file."
    chmod 755 "$dir/bin/$file"
  done
  package_json "$name" "Deadbolt for $what, installed by @deadbolt/cli." "${target%%-*}" "$arch" "$libc" > "$dir/package.json"
  pack "$dir"
  dependencies=$(jq -c --arg name "$name" --arg version "$v" '. + {($name): $version}' <<< "$dependencies")
done

wrapper="$work/cli"
mkdir -p "$wrapper/bin"
cp "$here/npm/deadbolt.js" "$wrapper/bin/deadbolt.js"
chmod 755 "$wrapper/bin/deadbolt.js"
package_json @deadbolt/cli "Deadbolt, a local-first password manager: the CLI (and on Linux desktops, the app)." |
  jq --argjson dependencies "$dependencies" '. + {
    bin: {deadbolt: "bin/deadbolt.js"},
    os: ["darwin", "linux"], cpu: ["arm64", "x64"],
    optionalDependencies: $dependencies}' > "$wrapper/package.json"
pack "$wrapper"
ls -l "$out"