# Deadbolt for Chromium

Deadbolt's browser extension for Chrome, Brave, Arc, Edge, Chromium and Helium
(Manifest V3). It is a Deadbolt device of its own: it holds its own copy of
the vault, unlocks with its own passphrase, and syncs with the other devices
the way they sync with each other. It fills and saves logins, makes and signs
in with passkeys, and fills addresses and cards. Nothing else needs to be
installed.

The vault is `crates/ext-core` built to WebAssembly, running in a worker an
offscreen document owns ([`docs/extension-device.md`](../docs/extension-device.md)).
Which pages get logins, and the messages the background sends the vault, are
in [`docs/autofill.md`](../docs/autofill.md).

## Develop

```sh
bun install
bun run build       # dist/, load it unpacked; builds wasm/ when it's missing
bun run build:wasm  # build crates/ext-core into wasm/ again
bun run watch       # rebuild on change
bun run check       # typecheck and unit tests
```

The wasm build needs the `wasm32-unknown-unknown` target and the
`wasm-bindgen` CLI of the version `crates/ext-core` pins
(`scripts/wasm.sh` says which). Load `dist/` with **Load unpacked** on
`brave://extensions` (or `chrome://extensions`) with Developer mode on: the
vault page opens for first run. The build writes `manifest-key.txt` into the
manifest's `key`, which fixes the id at `jhocodkhpifjndffenppfmdkmiolngal`.

## Layout

| Path                     | What                                                                         |
| ------------------------ | ---------------------------------------------------------------------------- |
| `src/background.ts`      | Service worker: routes messages                                              |
| `src/bg/local.ts`        | The extension's own vault: the offscreen document, status, page requests     |
| `src/bg/auto-lock.ts`    | When the vault locks by itself                                               |
| `src/offscreen.ts`       | Owns the vault's worker; lock ends it                                        |
| `src/vault-worker.ts`    | Runs crates/ext-core (wasm) over IndexedDB (`src/vault/idb.ts`)              |
| `src/vault.ts`           | The vault page: first run, unlock, Items, Devices, Settings (`src/vault/`)   |
| `src/bg/host.ts`         | The native port, for the fake-host e2e build only (`DEADBOLT_NATIVE`)        |
| `src/bg/frames.ts`       | Which frames get logins; delivery to one document                            |
| `src/bg/autofill.ts`     | Menu tokens, fills, generated passwords, multi-step sign-in sessions, popup  |
| `src/bg/save.ts`         | Captured submits, sign-in outcomes, `check`, offers, `save`                  |
| `src/bg/site.ts`         | Fillable origins and same-site frames                                        |
| `src/bg/forms.ts`        | Addresses and cards: menu tokens, frames that may get them, fills            |
| `src/payments.ts`        | Payment providers whose card frames get cards                                |
| `src/bg/signinwith.ts`   | "Sign in with" sessions: popup, provider pages, chooser account              |
| `src/bg/passkeys.ts`     | WebAuthn calls: frame and rpId checks, prompts, fallback                     |
| `src/bg/learn.ts`        | Record: one per tab, saved-username check, timeline, log lines, REC badge    |
| `src/learn.ts`           | Learning log records and value-free helpers (shape, scrub)                   |
| `src/passkey-hook.ts`    | Page-world `navigator.credentials` hook                                      |
| `src/passkey-options.ts` | The hook's options, serialized whole for the extension                       |
| `src/content.ts`         | Content script: scans, submit capture, settled-page signal                   |
| `src/content/outcome.ts` | What a settled page shows, as yes-or-no facts for `bg/save.ts`               |
| `src/content/ring.ts`    | Ring and pill around what the user should click, closed shadow               |
| `src/content/forms.ts`   | Identity and payment field roles and sections; `transform.ts` shapes values  |
| `src/content/`           | Detection, Shadow DOM, filling, the menu frame, field rules, passkey channel |
| `src/menu.ts`            | The in-page surface: account list, generated password, fill pill, save offer |
| `src/popup.ts`           | Toolbar popup: logins, cards, addresses, Fill, concealed copy, offers, passkeys, Record |
| `src/ui/motion.ts`       | Springs (CSS `linear()` and retargeting), morphed labels                     |
| `src/gen/proto.ts`       | Host message types, generated from crates/proto (`bun run gen:proto`)        |
| `src/protocol.ts`        | Reply helpers and checks on what the host sends                              |
| `src/signin.ts`          | "Sign in with" providers: names, hosts, button words                         |
| `src/messages.ts`        | Messages inside the extension                                                |
| `static/`                | Manifest, pages, CSS (Rune's OpenCode theme), Inter and IBM Plex Mono, icons |
| `e2e/`                   | Headless Chromium runs: two devices (`device.ts`), and against a fake host  |
| `corpus/`                | Real-site crawl, and `learned.ts` for Record's logs                          |

Tests in `test/` run under `bun test` with happy-dom: form detection on
fixtures (including Shadow DOM and frames), origin and same-site rules, frame
targeting, menu tokens and fills against a fake `chrome`, offers and their
timers, host message parsing, the host client against a fake port, and
learning sessions (what a step records, and that no typed value leaves it).

`bun run e2e:device` runs the extension as it ships in two headless Chromium
profiles: one creates a vault and saves a login, shows a code (Add device),
the other joins with it and chooses its passphrase, and logins replicate both
ways over n0's relays (it needs the network). Its build (`--e2e-device`) has a
fast passphrase KDF. `bun run e2e:device --idle-reset` uses one fresh profile
instead: it generates a reset password, waits 36 seconds with the vault page
closed, submits via `form.submit()`, and accepts the save offer after redirect.

`bun run e2e` loads an e2e build of the extension (`scripts/build.ts --e2e`,
which e2e/run.ts makes for itself) in headless Chromium with fresh
profiles and `e2e/fake-host.py` as the host: that build talks to a native
host (`DEADBOLT_NATIVE`), the vault behind it faked. `--only security` runs the
hidden, covered, swapped and navigated cases first in CI; `--stills <dir>`
saves screenshots, and `--video <dir>` records the `film` run (menu, fill,
sign-in, save offer in the page). `--only passkeys --deadbolt <path to deadbolt>` runs the
passkey cases against the real `deadbolt browser-host` and a throwaway store,
and checks every registration and assertion with `@simplewebauthn/server`.
`--shard <i>/<n>` runs one of n balanced slices (`--list` shows them); CI runs
the whole suite as four. `bun run e2e:parallel [--jobs <n>]` builds once and
runs the slices side by side (about 2 minutes instead of about 12).

## Not here

- Firefox and Safari.

## Credit

Much of this extension is adapted from
[Foyer](https://github.com/R44VC0RP/foyer) by Ryan Vogel, an autofill
extension for pluggable password managers. Each adapted file says so in its
header.

Adapted from Foyer: form and field detection with weighted clues
(`content/clues.ts`, `content/detect.ts`), Shadow DOM traversal
(`content/shadow.ts`), filling that frameworks notice (`content/fill.ts`), the
inline menu as an extension frame in a closed shadow root
(`content/inline.ts`, `menu.ts`; the top-layer popover host is Deadbolt's), the visibility guard (`ui/dom.ts`),
token-bound frame targeting and the email-first continuation, which sign-in sessions grew from (`bg/frames.ts`,
`bg/autofill.ts`), the capture-check-save flow (`bg/save.ts`), sender origin
rules (`bg/site.ts`), the passkey hook (`passkey-hook.ts`,
`passkey-options.ts`), its channel
(`content/passkeys.ts`), the passkey frame and relying party checks and the
autofill sign-in (`bg/passkeys.ts`), and the build script.

Left out: Foyer's provider abstraction and Bun bridge (Deadbolt has one host),
its passkey store and signing in the extension (the daemon holds and signs),
its call reporting and FedCM hooks, SSO memory, the external-extension allowlist, sign-in recipe learning
and its dataset, and the dashboard.

New for Deadbolt: the host client and protocol types, the popup and its save
offers, the one in-page surface and its motion, the same-site frame check, the sign-in outcome probe, the
postMessage token handoff, form-bound fills and fill acks, the single acked
passkey port (Foyer accepted whichever port acked first), passkey prompts in
the popup, generated passwords held by the daemon until a sign-up goes through
(only strong ones, with page patterns read by a small parser rather than run),
the OpenCode theme and the icons.
