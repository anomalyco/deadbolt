# Deadbolt Chrome extension (MV3)

The extension is written in Blood with [blood-web](https://github.com/anomalyco/blood-web): the
popup is a zero-import `wasm32` blood-web app (`deadbolt_ext`) that compiles the vault core
(`apps/deadbolt-wasm`, `pkg/db_*`) in directly. There is no handwritten app JS or TS and no native
messaging host: the vault is the extension's own, encrypted in `chrome.storage.local`.

- `*.blood`: the popup app. `core.blood` is the only file that knows the `deadbolt_wasm` device API;
  `net.blood` hosts its relay socket (blood-web `Subs.socket`) for pairing and sync; `passkey.blood`
  answers WebAuthn calls.
  `fields.blood` and `match.blood` hold the autofill and save-offer heuristics and origin checks.
- `blood-web-mv3/`: app-agnostic MV3 glue (popup `chrome.*` bridge, top-frame content runtime,
  service worker) meant to move upstream into blood-web. See its README.
- `build/`: `deadbolt_ext_build`, which writes `dist/`: `manifest.json`, `popup.html` (rendered
  by blood-web), the embedded blood-web runtime, the MV3 glue, and `static/`.
- `e2e/e2e.mjs`: headless Chromium check over raw CDP (dev tool, not shipped).

## What it does

The extension is a full Deadbolt device: the popup runs `apps/deadbolt-wasm`'s device (the same
`deadbolt` library as the CLI) on an in-memory volume, persisted as one sealed archive in
`chrome.storage.local`. Create a vault, or join one you have with the four-word code another device
shows (blood-p2p, relay `p2p.anoma.ly`); unlock (the secret key is remembered on this device; the
unlock key is kept in `chrome.storage.session` and wiped after 15 minutes or when the OS locks);
search, item detail with copy and TOTP, generator, add/edit/delete; fill the active tab's top-frame
login form (origin matched against the item and re-checked in the page); save/update offers when a
login form with a password is submitted; passkeys (create and sign in, stored in the vault, the
browser-reported origin checked against the RP ID; "Use another device" hands the call to the
browser); devices list and sync with every device in the vault (on unlock, after each write, and
Sync now) over a direct WebRTC DataChannel when the other device is reachable over UDP (held by an
offscreen document, negotiated inside the encrypted relay link), else over the relay;
recovery-symbol check, encrypted export, and reset.

Not ported from the TypeScript extension: the in-page inline menu, conditional (autofill)
passkey UI, "sign in with" provider sessions, address and card fill, and filling in frames.

## Build

From the repo root, with the pinned toolchain on `PATH`:

```sh
blood --no-color build deadbolt_ext.bw_call --target wasm32-unknown-unknown --emit cdylib --release -o extension/dist/popup.wasm
blood --no-color run deadbolt_ext_build.main -- extension/dist
```

Then load `extension/dist` unpacked from `chrome://extensions` (Developer mode).

## Test

```sh
blood --no-color test --engine native extension
blood --no-color build deadbolt_cli.main -o .build/deadbolt   # for the pairing and sync steps
CHROME_BIN=/path/to/chromium bun extension/e2e/e2e.mjs extension/dist
```

The pairing and sync steps use the CLI and the dev relay (`DEADBOLT_RELAY`); `E2E_NO_NET=1` skips them.
Sync must go over a direct DataChannel (the popup's path telemetry and the CLI's `listen` log both
say `direct-… (webrtc)`). The fallback runs (`E2E_ONLY_SYNC=1` skips the vault UI checks):

```sh
E2E_ONLY_SYNC=1 E2E_UDP_BLOCKED=1 CHROME_BIN=... bun extension/e2e/e2e.mjs extension/dist     # no UDP for the browser's WebRTC
E2E_ONLY_SYNC=1 E2E_CLI_RELAY_ONLY=1 CHROME_BIN=... bun extension/e2e/e2e.mjs extension/dist  # CLI listens --relay-only
```

The e2e run needs a Chromium that honors `--load-extension` (Chrome for Testing, Playwright's
Chromium, or branded Chrome with `--disable-features=DisableLoadExtensionCommandLineSwitch`).
