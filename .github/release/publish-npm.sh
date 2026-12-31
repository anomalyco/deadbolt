#!/usr/bin/env bash
# publish-npm.sh <dir>: publishes the npm tarballs in <dir> through npm trusted
# publishing (this job's OIDC token is the credential; there is no npm token),
# platform packages first and @deadbolt/cli last, with provenance, under
# dist-tag `latest` (stable) or the channel. Reads each package.json as data and
# requires exactly the expected names at DEADBOLT_VERSION and no install
# scripts. Versions the registry already has are skipped, so a rerun resumes.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

dir=$1
v=$DEADBOLT_VERSION
case "$DEADBOLT_RELEASE_CHANNEL" in
  stable) tag=latest ;;
  dev | beta) tag=$DEADBOLT_RELEASE_CHANNEL ;;
  *) die "No npm dist-tag for channel $DEADBOLT_RELEASE_CHANNEL." ;;
esac
platforms=(linux-x64 linux-arm64 linux-x64-musl linux-arm64-musl darwin-arm64 darwin-x64)
order=()
for p in "${platforms[@]}"; do order+=("deadbolt-cli-$p-$v.tgz"); done
order+=("deadbolt-cli-$v.tgz")
[ "$(cd "$dir" && ls ./*.tgz | sed 's|^\./||' | LC_ALL=C sort)" = "$(printf '%s\n' "${order[@]}" | LC_ALL=C sort)" ] ||
  die "Unexpected npm tarballs in $dir."

npmrc=$(mktemp)
trap 'rm -f "$npmrc"' EXIT
printf 'registry=https://registry.npmjs.org/\n' > "$npmrc"
for file in "${order[@]}"; do
  meta=$(tar -xzOf "$dir/$file" package/package.json)
  name=$(jq -r .name <<< "$meta")
  case "$file" in
    "deadbolt-cli-$v.tgz") want=@deadbolt/cli ;;
    *) p=${file#deadbolt-cli-}; want="@deadbolt/cli-${p%-"$v".tgz}" ;;
  esac
  [ "$name" = "$want" ] || die "$file is $name, expected $want."
  [ "$(jq -r .version <<< "$meta")" = "$v" ] || die "$file is not version $v."
  [ "$(jq -c '.scripts // {}' <<< "$meta")" = "{}" ] || die "$file has install scripts."
  [ "$(jq -c '.publishConfig // {}' <<< "$meta")" = "{}" ] || die "$file sets publishConfig."
  if npm view --userconfig "$npmrc" "$name@$v" version > /dev/null 2>&1; then
    echo "$name@$v is already published."
    continue
  fi
  npm publish --userconfig "$npmrc" "$dir/$file" --tag "$tag" --access public --ignore-scripts --provenance
done