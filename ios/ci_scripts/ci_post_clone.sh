#!/bin/sh
set -eu

cd "${CI_PRIMARY_REPOSITORY_PATH:?}"
case "${CI_BUILD_NUMBER:-}" in
  ''|*[!0-9]*) echo "Expected a numeric CI_BUILD_NUMBER" >&2; exit 1 ;;
esac

export HOMEBREW_NO_AUTO_UPDATE=1
command -v xcodegen >/dev/null || brew install xcodegen

# The pinned Blood toolchain (scripts/blood-rev) for build.sh.
PATH="$(scripts/install-toolchain.sh | tail -1):$PATH"
export PATH
export DEADBOLT_IOS_TEAM=5NZ4Q7NXJ4
sed -i '' -E "s/^( +CURRENT_PROJECT_VERSION: ).*/\1\"$CI_BUILD_NUMBER\"/" ios/project.yml
# A public release is tagged ios-release-<version> (e.g. ios-release-1.0.2) and is
# stamped with that version. Every other build (the internal workflow on dev)
# keeps project.yml's 9.0.0, so internal builds always sort above releases.
case "${CI_TAG:-}" in
  ios-release-*)
    version="${CI_TAG#ios-release-}"
    case "$version" in
      *[!0-9.]* | "" | .* | *. | *..*) echo "Bad release version in tag: $CI_TAG" >&2; exit 1 ;;
    esac
    sed -i '' -E "s/^( +MARKETING_VERSION: ).*/\1\"$version\"/" ios/project.yml
    ;;
esac
grep -nE 'MARKETING_VERSION|CURRENT_PROJECT_VERSION: ' ios/project.yml
exec ios/scripts/build.sh --device
