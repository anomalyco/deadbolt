#!/usr/bin/env bash
# verify-artifacts.sh <dir> <name>=<digest>...: each downloaded artifact
# <dir>/<name>/ must carry a SHA256SUMS whose own SHA-256 is <digest> (the
# output of the job that made it), list exactly its files, and match them, so
# nothing swapped between jobs is signed or published.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

dir=$1
shift
[ $# -gt 0 ] || die "Usage: verify-artifacts.sh <dir> <name>=<digest>..."
for pair in "$@"; do
  name=${pair%%=*} want=${pair#*=}
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "No digest for $name (got '$want')."
  art="$dir/$name"
  [ -f "$art/SHA256SUMS" ] || die "$name has no SHA256SUMS."
  got=$(sha256 "$art/SHA256SUMS" | cut -c1-64)
  [ "$got" = "$want" ] || die "$name's SHA256SUMS is $got, expected $want."
  listed=$(awk '{ sub(/^\*/, "", $2); print $2 }' "$art/SHA256SUMS" | LC_ALL=C sort)
  present=$(cd "$art" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort)
  [ "$listed" = "$present" ] || die "$name holds files its SHA256SUMS does not list."
  (cd "$art" && sha256 -c SHA256SUMS > /dev/null) || die "$name does not match its SHA256SUMS."
  echo "Verified $name ($want)."
done