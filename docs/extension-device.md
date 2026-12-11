# The browser extension as a device

The Chromium extension is a Deadbolt device of its own, like the phone or the
desktop: it holds its own copy of the vault, unlocks with its own passphrase,
and syncs with the other devices the way they sync with each other. Nothing
outside the extension is needed: no `deadbolt` program, no daemon, no native
messaging host. Installing only the extension gives a working Deadbolt.

```text
web page ─ content script ─ service worker ── offscreen document ── vault worker
                            (bg/local.ts)     (offscreen.ts)        (vault-worker.ts)
                                                                     crates/ext-core (wasm)
                                                                     ├─ deadbolt-engine
                                                                     ├─ deadbolt-pack ── IndexedDB
                                                                     └─ deadbolt-net ─── n0 relays ── other devices
```

## The core (`crates/ext-core`)

A wasm32 build of the same pieces the daemon and `deadbolt-mobile` run, with
the host's IO in their place:

- **Store (`store.rs`).** `deadbolt-mobile`'s layout: `device/local-<m>.sealed`
  holds the device seed and metadata, sealed under a random device root that an
  Argon2id passphrase slot (64 MiB, 3 passes) unwraps; each vault is a
  `deadbolt-pack` directory `v/<vault>/` (`members.log`, `wal-<n>.log`, its own
  sealed local state, anchored against rollback in the device's). No packs are
  kept: vaults fold from their frames.
- **Files (`files.rs`).** `deadbolt-pack`'s `Blocks` is synchronous and
  IndexedDB isn't, so the files live in memory and every write is journaled.
  The worker commits each batch in one IndexedDB transaction (`durability:
  "strict"`), chunk by chunk (`[path, offset]` keys: an append is one new chunk),
  so what survives a crash is always a prefix of the writes, which the pack's
  crash rules (W1–W6) are built for. Nothing is acknowledged before it is
  durable: a request that wrote answers, and sync or pairing sends this
  device's own frames, only once `Files::durable` says IndexedDB holds them (a
  frame sent and then lost here could be signed again differently, which the
  other devices would take for equivocation).
- **Session (`session.rs`).** `deadbolt-engine` over the store, the passwords
  made for pages until they're saved, and the network.
- **Sync (`net.rs`).** One iroh node per unlocked session on the device's
  `D_net` key, the membership gate, and one `deadbolt_net::schedule` per peer,
  as the phone runs them. A browser reaches other devices through relays only
  (n0's, with pkarr address lookup).
- **Pairing (`pair.rs`).** Four-word codes (`deadbolt/pair/4`), wire-compatible
  with `deadbolt devices add`, the desktop app and the phone. A device in the
  vault shows the code (Add device); the new device types it (Join). Using the
  code is the whole approval.
- **Requests (`browser.rs`, `device.rs`).** The pages' requests are
  `deadbolt_proto::browser`'s, the same messages `deadbolt browser-host` answers,
  with the same shape checks and rate limits, answered from the engine
  (`autofill`, `forms`, `passkeys`, `generate`). The extension's own pages
  have their own requests (`device::Page`): first run, unlock, items, devices.

Its tests run natively: two devices in one process on local-only nodes pair,
sync both ways, and a store reloads from what IndexedDB would hold.

## First run

As the desktop app's (docs/app.md, "First run"). A new install opens the vault
page: **Create a vault** or **Join from another device**.

- **Create** asks for a passphrase twice (the three-bar `zxcvbn` meter; under 8
  characters refused), sets the device up, makes the first vault (`personal`)
  and shows its recovery kit once.
- **Join** takes the code another device's **Devices › Add device** shows (or
  `deadbolt devices add`), in one large field; a whole code pasted in joins at
  once. The pairing runs then, on a node with a fresh device key, and the vault
  it brings waits in the worker's memory (`Fresh`, as the daemon's "Welcome &
  passphrase last") while this device's passphrase is chosen. Only then is
  anything stored; cancelling before saves nothing (the inviter has already
  admitted it, a member never seen, which Devices removes like any other).

The device names itself after the browser and system ("Chrome on macOS").

## Unlock and lock

The passphrase is typed only in the extension's own pages: the popup, or the
vault page. A page's menu offers **Unlock Deadbolt**, which opens the popup
(`unlock-prompt`), never a field beside the page's own. After three wrong
passphrases in a row each try waits 1 s, then 2, 4, … up to a minute.

The keys live only in the vault worker's memory: locking ends the worker. It
locks when the browser quits, after the chosen minutes unused (15 by default;
Settings), and when the computer locks or sleeps (`chrome.idle`, on by
default).

## The vault page

`vault.html`: **Items** (search, an item's fields with secrets masked until
shown, Copy, add, edit, delete, generated passwords), **Devices** (the vault's
devices, **Add device**, Remove) and **Settings** (auto-lock, Lock now, Sync
now, the passphrase, erasing this device).

## Not yet

- Quick unlock (a WebAuthn PRF slot) and biometrics.
- Remote stores (S3, R2, WebDAV) and the phone's QR invites (`dbjoin1:`).
- Cross-device approvals (`deadbolt/approve/1`), Send, SSH keys, import and
  Activity in the extension.
- Copying a card's number from the popup (`copy-card`).
- Checkpoint packs: a vault folds from its frames on every unlock.
- Agent sign-ins (`deadbolt browser-fill`): they reach a browser through
  `deadbolt browser-host`, which the extension no longer talks to.

## The native host

The shipped extension never uses native messaging. `deadbolt browser-host` and
`deadbolt browser install` stay in the CLI for now: the extension's fake-host
e2e suite drives an e2e build through it (`scripts/build.ts --e2e`,
`DEADBOLT_NATIVE`), and agent sign-ins depend on it. Removing them, and moving
that suite onto the device backend, is follow-up work.
