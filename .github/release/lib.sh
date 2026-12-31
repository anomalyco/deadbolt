# shellcheck shell=bash
# Shared helpers for the release scripts. Sourced, never executed.
#
# .github/release/ and .github/workflows/release.yml are the security boundary
# for releases (docs/RELEASING.md). Jobs that hold a secret or an OIDC token
# check out only this directory and run only these scripts, on verified
# artifacts they treat as data: they never build, install dependencies, or run
# repository code or the artifacts. Every value that names a destination comes
# from the environment the workflow sets.

set -euo pipefail

die() {
  echo "::error::$*" >&2
  exit 1
}

sha256() {
  if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# The code identities a release signs with. The updater (apps/deadbolt/update_ops.blood,
# UP_APP_ID / UP_CLI_ID / UP_TEAM_ID) requires exactly these of its replacements.
# shellcheck disable=SC2034 # Used by the scripts that source this.
DEADBOLT_APP_ID=anomaly.blood-deadbolt
# shellcheck disable=SC2034
DEADBOLT_CLI_ID=anomaly.blood-deadbolt.cli
# shellcheck disable=SC2034
DEADBOLT_ENCLAVE_ID=anomaly.blood-deadbolt.enclave

# developer_id_requirement <identifier>: code signed by Deadbolt's Developer ID
# Application certificate (team DEADBOLT_TEAM_ID) with that identifier.
developer_id_requirement() {
  : "${DEADBOLT_TEAM_ID:?Set DEADBOLT_TEAM_ID}"
  printf 'anchor apple generic and identifier "%s" and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "%s"' \
    "$1" "$DEADBOLT_TEAM_ID"
}

# check_developer_id <identifier> <path>: signed with the Developer ID as
# <identifier>, with the hardened runtime and a secure timestamp.
check_developer_id() {
  codesign --verify --strict --all-architectures --verbose=2 -R="$(developer_id_requirement "$1")" "$2" ||
    die "$2 is not signed with Deadbolt's Developer ID as $1."
  local details
  details=$(codesign -d --verbose=4 "$2" 2>&1)
  grep -q 'flags=.*(runtime)' <<< "$details" || die "$2 is not signed with the hardened runtime."
  grep -q '^Timestamp=' <<< "$details" || die "$2 has no secure timestamp."
}

# mach_o_files <dir>: every Mach-O file under <dir>, relative and sorted.
mach_o_files() {
  (cd "$1" && find . -type f -exec sh -c 'file -b "$1" | grep -q Mach-O && printf "%s\n" "${1#./}"' _ {} \; | LC_ALL=C sort)
}

# write_sums <dir>: <dir>/SHA256SUMS over every other file, and prints its digest.
write_sums() {
  local sums
  sums=$(mktemp)
  (cd "$1" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do sha256 "$f"; done) > "$sums"
  chmod 644 "$sums"
  mv "$sums" "$1/SHA256SUMS"
  sha256 "$1/SHA256SUMS" | cut -c1-64
}