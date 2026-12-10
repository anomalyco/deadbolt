#!/bin/sh
# Renders the app's scenes headless (offscreen, no window) to PNGs.
# Usage: crates/app/scripts/snap.sh [OUT] [extra Rune flags...]   (default OUT: crates/app/snaps)
set -eu
cd "$(dirname "$0")/.."
out=${1:-snaps}
[ $# -gt 0 ] && shift
mkdir -p "$out"
# The app is its own program, `deadbolt-ui`.
bin=$(cargo build --release --quiet -p deadbolt-app --bin deadbolt-ui --message-format=json | sed -n 's/.*"executable":"\([^"]*\/deadbolt-ui\)".*/\1/p' | tail -1)
app() { "$bin" "$@"; }
for scene in command-offer install-command command-installed locked locked-error vault vault-search revealed code-copied empty failed \
  welcome welcome-set-up create create-typing create-ready create-shown create-invalid create-failed recovery \
  join code code-cli join-wrong-code pairing join-passphrase join-passphrase-wrong join-cancelled join-failed; do
  app --scene "$scene" --snap "$out/$scene.png" "$@"
done
# The command raised from ember and ash: the rise, the settled mark, light, and the
# smallest window.
app --scene command-installed --at 0.2 --snap "$out/command-installed-rise.png" "$@"
app --scene command-installed --at 2.5 --snap "$out/command-installed.png" "$@"
app --scene command-installed --at 2.5 --theme light --snap "$out/command-installed-light.png" "$@"
app --scene command-installed --at 2.5 --size 700x450 --snap "$out/command-installed-compact.png" "$@"

# The moment: working, the bolt at contact, cooling, and joined.
app --scene creating --at 0.5 --snap "$out/creating.png" "$@"
app --scene creating --at 1.34 --snap "$out/created-contact.png" "$@"
app --scene creating --at 1.9 --snap "$out/created.png" "$@"
app --scene joined --at 1.0 --snap "$out/joined.png" "$@"
# The copy notice mid-countdown: 2.4 s after copying.
app --scene copied --at 2.4 --snap "$out/copied.png" "$@"
app --scene copied --at 2.4 --theme light --snap "$out/copied-light.png" "$@"
app --scene locked --theme light --snap "$out/locked-light.png" "$@"
# Item kinds, dark and light: a login, a secure note (masked, then shown), an
# SSH key (its public key wrapping, then its private key shown), an identity,
# a passkey (delete only), then its delete confirm, a card, an API
# credential, a database, a Wi-Fi network, a document and a passport.
for theme in dark light; do
  for scene in vault note note-revealed ssh ssh-revealed identity passkey passkey-delete card api database wifi document passport; do
    app --scene "$scene" --theme "$theme" --snap "$out/$scene-$theme.png" "$@"
  done
done
# The keys, dark and light: ⇥ into a login's fields, the ⌘K palette (open,
# filtered, matching nothing, and its tag picker), the ? shortcut sheet, and the ⌘, Settings page on its second row.
for theme in dark light; do
  for scene in field actions actions-filtered actions-none palette-tags sheet settings-page; do
    app --scene "$scene" --theme "$theme" --snap "$out/$scene-$theme.png" "$@"
  done
done
# The quick panel's shortcut, dark and light: Settings at rest, recording, a
# conflict shown in place (Finder search holds ⌥⌘Space), changed (with a way
# back to the default), and when it couldn't be registered: the vault's notice
# and Settings with Try again. Settings is taller than the window, so these
# are taken in one tall enough to show the shortcut's row.
for theme in dark light; do
  app --scene settings --theme "$theme" --snap "$out/settings-$theme.png" "$@"
  app --scene settings --size 820x900 --script scripts/settings-shortcut.json --at 1.2 --theme "$theme" --snap "$out/settings-recording-$theme.png" "$@"
  app --scene settings --size 820x900 --script scripts/settings-shortcut.json --theme "$theme" --snap "$out/settings-conflict-$theme.png" "$@"
  app --scene settings-changed --size 820x900 --theme "$theme" --snap "$out/settings-changed-$theme.png" "$@"
  app --scene shortcut-conflict --theme "$theme" --snap "$out/shortcut-conflict-$theme.png" "$@"
  app --scene settings-unavailable --size 820x900 --theme "$theme" --snap "$out/settings-unavailable-$theme.png" "$@"
  app --scene settings-touch-id --theme "$theme" --snap "$out/settings-touch-id-$theme.png" "$@"
  app --scene locked-touch-id --theme "$theme" --snap "$out/locked-touch-id-$theme.png" "$@"
  app --scene locked-touch-id-reset --theme "$theme" --snap "$out/locked-touch-id-reset-$theme.png" "$@"
done
# A short window (850×480): both nudges, one at a time in the corner over
# the page, and a new login under them, which they wait for.
for theme in dark light; do
  for scene in nudges new-login-nudges; do
    app --scene "$scene" --size 850x480 --theme "$theme" --snap "$out/$scene-short-$theme.png" "$@"
  done
done
# Settings whole, in a window tall enough for every card; a choice's menu
# open; Items searched and Recently Deleted; and Devices and Activity.
for theme in dark light; do
  app --scene settings-page --size 820x1000 --theme "$theme" --snap "$out/settings-whole-$theme.png" "$@"
  app --scene settings-menu --theme "$theme" --snap "$out/settings-menu-$theme.png" "$@"
  app --scene vault-search --theme "$theme" --snap "$out/vault-search-$theme.png" "$@"
  app --scene trash --theme "$theme" --snap "$out/trash-$theme.png" "$@"
  for scene in devices devices-add devices-joined devices-join devices-create devices-selected devices-remove settings-leave settings-leave-unreachable settings-delete-vault; do
    app --scene "$scene" --theme "$theme" --snap "$out/$scene-$theme.png" "$@"
  done
  app --scene activity --theme "$theme" --snap "$out/activity-$theme.png" "$@"
done
# Importing, dark and light: the empty vault's drop zone, an export dragged
# over it, a preview, one with nothing new, a file it can't read, and ⇧⌘I in
# a vault with items.
for theme in dark light; do
  for scene in empty import-hover import-preview import-nothing-new import-nothing-to-import import-changed import-error import; do
    app --scene "$scene" --theme "$theme" --snap "$out/$scene-$theme.png" "$@"
  done
done
# Adding, changing and deleting, dark and light: a new login with a generated
# password, the type list as ⌘N opens it and filtered by "key", a new card, a new secure note, a new SSH key, a new identity, a
# new API credential, database, Wi-Fi network and document, an
# edit, an SSH key's edit (its private key hidden, then shown), a refused
# card number, the delete confirm, and an edit another device changed
# meanwhile.
for theme in dark light; do
  for scene in new-login new-login-generated picker-open picker-key new-card new-note new-ssh new-identity new-api new-database new-wifi new-document edit edit-ssh edit-ssh-revealed edit-invalid delete-confirm edit-conflict; do
    app --scene "$scene" --theme "$theme" --snap "$out/$scene-$theme.png" "$@"
  done
done
# The quick panel, dark and light: just opened, filtering, its ⌘K, nothing found, an
# empty vault, locked, a wrong passphrase, not set up, failed, an agent's Ask
# (a browser sign-in, a brokered API key, and one waiting on an unlock), and
# 0.6 s after a copy (the footer shows the countdown).
for theme in dark light; do
  for scene in empty filtering actions no-match empty-vault locked locked-error locked-touch-id locked-touch-id-reset not-set-up failed ask-browser-fill ask-browser-fill-brand ask-browser-fill-subdomain ask-browser-fill-picker ask-browser-enroll ask-broker ask-remote-exact ask-remote-fuzzy ask-locked; do
    app --window panel --scene "$scene" --theme "$theme" --snap "$out/panel-$scene-$theme.png" "$@"
  done
  app --window panel --scene copied --at 0.6 --theme "$theme" --snap "$out/panel-copied-$theme.png" "$@"
done
