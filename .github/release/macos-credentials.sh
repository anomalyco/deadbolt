#!/usr/bin/env bash
# macos-credentials.sh <dir>: imports the Developer ID certificate into a new
# keychain in <dir> and writes the App Store Connect API key for notarytool
# there. Prints nothing secret. Appends DEADBOLT_KEYCHAIN,
# DEADBOLT_SIGNING_IDENTITY and DEADBOLT_NOTARY_KEY to $GITHUB_ENV.
# macos-credentials.sh --cleanup <dir>: deletes the keychain and <dir>.
#
# Environment: APPLE_SIGNING_CERTIFICATE (a base64 .p12 with no password),
# APPLE_NOTARY_KEY (the .p8, as PEM or base64), DEADBOLT_TEAM_ID.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

if [ "${1:-}" = --cleanup ]; then
  security delete-keychain "$2/signing.keychain-db" 2> /dev/null || true
  rm -rf "$2"
  exit 0
fi

dir=$1
mkdir -p "$dir"
chmod 700 "$dir"
certificate="$dir/certificate.p12"
keychain="$dir/signing.keychain-db"
key="$dir/notary-key.p8"

(umask 077 && printf '%s' "$APPLE_SIGNING_CERTIFICATE" | tr -d '\r\n ' | base64 -D > "$certificate") ||
  die "APPLE_SIGNING_CERTIFICATE is not base64."
[ -s "$certificate" ] || die "APPLE_SIGNING_CERTIFICATE is empty."

password=$(uuidgen)
security create-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$password" "$keychain"
security import "$certificate" -k "$keychain" -f pkcs12 -P "" \
  -T /usr/bin/codesign -T /usr/bin/security > /dev/null 2>&1 ||
  die "APPLE_SIGNING_CERTIFICATE did not import; it must be a .p12 with no password."
rm -f "$certificate"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" > /dev/null
# shellcheck disable=SC2046
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')
identity=$(security find-identity -v -p codesigning "$keychain" |
  sed -n "s/.*\"\(Developer ID Application:.*($DEADBOLT_TEAM_ID)\)\"/\1/p" | head -1)
[ -n "$identity" ] || die "APPLE_SIGNING_CERTIFICATE has no Developer ID Application identity for team $DEADBOLT_TEAM_ID."
echo "Signing as $identity."

case "$APPLE_NOTARY_KEY" in
  -----BEGIN*) (umask 077 && printf '%s\n' "$APPLE_NOTARY_KEY" > "$key") ;;
  *) (umask 077 && printf '%s' "$APPLE_NOTARY_KEY" | tr -d '\r\n ' | base64 -D > "$key") || die "APPLE_NOTARY_KEY is neither PEM nor base64." ;;
esac
grep -q -- '-----BEGIN PRIVATE KEY-----' "$key" || die "APPLE_NOTARY_KEY is not an App Store Connect API key (.p8)."

{
  echo "DEADBOLT_KEYCHAIN=$keychain"
  echo "DEADBOLT_SIGNING_IDENTITY=$identity"
  echo "DEADBOLT_NOTARY_KEY=$key"
} >> "$GITHUB_ENV"