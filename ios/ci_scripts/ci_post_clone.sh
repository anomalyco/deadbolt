#!/bin/sh
set -eu

cd "${CI_PRIMARY_REPOSITORY_PATH:?}"
case "${CI_BUILD_NUMBER:-}" in
  ''|*[!0-9]*) echo "Expected a numeric CI_BUILD_NUMBER" >&2; exit 1 ;;
esac

# Homebrew's rustup installs its cargo/rustc proxies in the formula's bin.
export PATH="$HOME/.cargo/bin:$HOME/.bun/bin:$(brew --prefix)/opt/rustup/bin:$PATH"
export HOMEBREW_NO_AUTO_UPDATE=1
command -v rustup >/dev/null || brew install rustup
command -v xcodegen >/dev/null || brew install xcodegen
command -v bun >/dev/null || brew install oven-sh/bun/bun

# With no toolchain argument rustup reads the checkout's rust-toolchain.toml.
rustup toolchain install --profile minimal --no-update
export DEADBOLT_IOS_TEAM=5NZ4Q7NXJ4
sed -i '' -E "s/^( +CURRENT_PROJECT_VERSION: ).*/\1\"$CI_BUILD_NUMBER\"/" ios/project.yml
exec ios/scripts/build.sh --device
