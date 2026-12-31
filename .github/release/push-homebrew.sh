#!/usr/bin/env bash
# push-homebrew.sh <cli manifest> <desktop manifest>: renders the formula
# (anomalyco/tap/deadbolt: the CLI tarballs) and cask (the DMG) from the
# published stable manifests, as data, and pushes both to anomalyco/homebrew-tap
# with the deploy key in HOMEBREW_TAP_KEY.
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

cli=$1 desktop=$2
v=$DEADBOLT_VERSION
origin=https://anoma.ly
for m in "$cli" "$desktop"; do
  [ "$(jq -r .release.version "$m")" = "$v" ] || die "$m is not version $v."
done
field() { jq -er --arg t "$2" ".release.targets[\$t].$3" "$1"; }
url() { printf '%s%s' "$origin" "$(field "$1" "$2" url)"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/deadbolt.rb" << EOF
class Deadbolt < Formula
  desc "Local-first password manager"
  homepage "https://deadbolt.pw"
  version "$v"
  license :cannot_represent

  on_macos do
    on_arm do
      url "$(url "$cli" macos-arm64)"
      sha256 "$(field "$cli" macos-arm64 sha256)"
    end
    on_intel do
      url "$(url "$cli" macos-x64)"
      sha256 "$(field "$cli" macos-x64 sha256)"
    end
  end

  on_linux do
    on_arm do
      url "$(url "$cli" linux-arm64)"
      sha256 "$(field "$cli" linux-arm64 sha256)"
    end
    on_intel do
      url "$(url "$cli" linux-x64)"
      sha256 "$(field "$cli" linux-x64 sha256)"
    end
  end

  def install
    bin.install "deadbolt"
    bin.install "deadbolt-enclave" if OS.mac?
    bin.install "deadbolt-ui" if OS.linux?
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/deadbolt version")
  end
end
EOF
cat > "$work/deadbolt-cask.rb" << EOF
cask "deadbolt" do
  version "$v"
  sha256 "$(field "$desktop" macos-arm64-dmg sha256)"

  url "$(url "$desktop" macos-arm64-dmg)"
  name "Deadbolt"
  desc "Local-first password manager"
  homepage "https://deadbolt.pw"

  depends_on macos: ">= :sequoia"

  app "Deadbolt.app"
  binary "#{appdir}/Deadbolt.app/Contents/Helpers/deadbolt"
end
EOF
{ echo '### Homebrew'; echo '```ruby'; cat "$work/deadbolt.rb" "$work/deadbolt-cask.rb"; echo '```'; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

key="$work/key"
(umask 077 && printf '%s\n' "$HOMEBREW_TAP_KEY" > "$key")
export GIT_SSH_COMMAND="ssh -i $key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
git clone -q --depth 1 git@github.com:anomalyco/homebrew-tap.git "$work/tap"
cp "$work/deadbolt.rb" "$work/tap/deadbolt.rb"
mkdir -p "$work/tap/Casks"
cp "$work/deadbolt-cask.rb" "$work/tap/Casks/deadbolt.rb"
cd "$work/tap"
git add deadbolt.rb Casks/deadbolt.rb
if git diff --cached --quiet; then
  echo "The tap already has deadbolt $v."
  exit 0
fi
git -c user.name="deadbolt-release" -c user.email="deadbolt-release@users.noreply.github.com" commit -qm "deadbolt $v"
git push -q origin HEAD
echo "Pushed deadbolt $v to anomalyco/homebrew-tap."