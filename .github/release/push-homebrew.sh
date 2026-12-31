#!/usr/bin/env bash
# push-homebrew.sh <cli manifest> <desktop manifest>: renders the formula
# (anomalyco/tap/deadbolt: the CLI tarballs) and cask (the DMG) from the
# published stable manifests, as data, and pushes both to anomalyco/homebrew-tap
# with the deploy key in HOMEBREW_TAP_KEY.
#
# push-homebrew.sh --render <dist>: renders both from the assembled release
# files in <dist> as the manifests would name them, checks their Ruby syntax,
# and pushes nothing (the check channel).
# shellcheck source=.github/release/lib.sh
. "$(dirname "$0")/lib.sh"

v=$DEADBOLT_VERSION
origin=https://anoma.ly
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
render_only=false
if [ "${1:-}" = --render ]; then
  render_only=true
  dist=$2
  local_manifest() {
    args=()
    for pair in "$@"; do
      file="$dist/${pair#*=}"
      [ -f "$file" ] || die "Homebrew needs $file."
      sum=$(sha256 "$file" | cut -d ' ' -f 1)
      args+=("${pair%%=*}" "$sum" "/release/deadbolt/files/$sum/${pair#*=}")
    done
    printf '%s\n' "${args[@]}" | jq -nR --arg v "$v" \
      '[inputs] | [range(0; length; 3) as $i | {key: .[$i], value: {sha256: .[$i + 1], url: .[$i + 2]}}]
        | {release: {version: $v, targets: from_entries}}'
  }
  local_manifest "macos-arm64=deadbolt-$v-darwin-arm64.tar.gz" "macos-x64=deadbolt-$v-darwin-x64.tar.gz" \
    "linux-arm64=deadbolt-$v-linux-arm64.tar.gz" "linux-x64=deadbolt-$v-linux-x64.tar.gz" > "$work/cli.json"
  local_manifest "macos-arm64-dmg=Deadbolt-$v-macos-universal.dmg" > "$work/desktop.json"
  cli=$work/cli.json desktop=$work/desktop.json
else
  cli=$1 desktop=$2
fi
for m in "$cli" "$desktop"; do
  [ "$(jq -r .release.version "$m")" = "$v" ] || die "$m is not version $v."
done
field() { jq -er --arg t "$2" ".release.targets[\$t].$3" "$1"; }
url() { printf '%s%s' "$origin" "$(field "$1" "$2" url)"; }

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
if $render_only; then
  ruby -c "$work/deadbolt.rb" > /dev/null && ruby -c "$work/deadbolt-cask.rb" > /dev/null
  cat "$work/deadbolt.rb" "$work/deadbolt-cask.rb"
  exit 0
fi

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