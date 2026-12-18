#!/usr/bin/env bash
# Mirrors BLOOD_TAG/BLOOD_REV from scripts/blood-rev into a release in this
# repo, so CI installs Blood with GITHUB_TOKEN instead of a cross-repo token.
# Run locally (needs read access to blood-private and write access here), then
# paste the printed TOOLCHAIN_* lines into scripts/blood-rev.
#
# Usage: BLOOD_PRIVATE_DIR=~/dev/projects/anomalyco/blood-private bash scripts/mirror-toolchain.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT_DIR/scripts/blood-rev"
: "${BLOOD_PRIVATE_DIR:?set BLOOD_PRIVATE_DIR to a blood-private checkout}"

SHORT="${BLOOD_REV:0:8}"
VER="${BLOOD_TAG#v}"
TAG="toolchain-$BLOOD_TAG-$SHORT"
PKGS_TAR="blood-pkgs-$VER-$SHORT.tar.gz"
PKGS=(pkg/tls pkg/abi pkg/ui_authority pkg/ui_doc pkg/ui_handoff pkg/ui_render_plan pkg/ui pkg/ui_kit)

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

gh release download "$BLOOD_TAG" -R "$BLOOD_REPO" -p "blood-$VER-*.tar.gz" -p SHA256SUMS.txt -D "$OUT"
(cd "$OUT" && sha256sum -c SHA256SUMS.txt && rm SHA256SUMS.txt)
git -C "$BLOOD_PRIVATE_DIR" fetch -q origin "$BLOOD_REV" 2>/dev/null || true
git -C "$BLOOD_PRIVATE_DIR" archive --format=tar.gz "$BLOOD_REV" "${PKGS[@]}" > "$OUT/$PKGS_TAR"
(cd "$OUT" && sha256sum ./*.tar.gz | sed 's| \./| |' > SHA256SUMS.txt)

gh release create "$TAG" -R anomalyco/blood-deadbolt --target dev --prerelease \
    --title "Blood toolchain mirror $BLOOD_TAG ($SHORT)" \
    --notes "CI mirror of $BLOOD_REPO release $BLOOD_TAG ($BLOOD_REV): unmodified compiler tarballs plus a git archive of pkg/tls and the UI packages at that commit." \
    "$OUT"/*

sum() { awk -v f="$1" '$2 == f { print $1 }' "$OUT/SHA256SUMS.txt"; }
cat <<EOF
TOOLCHAIN_TAG=$TAG
TOOLCHAIN_PKGS=$PKGS_TAR
TOOLCHAIN_PKGS_SHA256=$(sum "$PKGS_TAR")
TOOLCHAIN_LINUX_X86_64_SHA256=$(sum "blood-$VER-linux-x86_64.tar.gz")
TOOLCHAIN_MACOS_ARM64_SHA256=$(sum "blood-$VER-macos-arm64.tar.gz")
EOF
