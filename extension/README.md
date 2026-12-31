# Deadbolt Chrome extension (MV3)

The extension is written in Blood with [blood-web](https://github.com/anomalyco/blood-web): the
popup is a zero-import `wasm32` blood-web app (`deadbolt_ext`) that compiles the vault core
(`apps/deadbolt-wasm`, `pkg/db_*`) in directly. There is no handwritten app JS or TS and no native
messaging host: the vault is the extension's own, encrypted in `chrome.storage.local`.

- `*.blood`: the popup app. `core.blood` is the only file that knows the `deadbolt_wasm` op API.
  `fields.blood` and `match.blood` hold the autofill and save-offer heuristics and origin checks.
- `blood-web-mv3/`: app-agnostic MV3 glue (popup `chrome.*` bridge, top-frame content runtime,
  service worker) meant to move upstream into blood-web. See its README.
- `build/`: `deadbolt_ext_build`, which writes `dist/`: `manifest.json`, `popup.html` (rendered
  by blood-web), the embedded blood-web runtime, the MV3 glue, and `static/`.
- `e2e/e2e.mjs`: headless Chromium check over raw CDP (dev tool, not shipped).

## What it does

Create or import a vault, unlock (the secret key is remembered on this device; the unlock key is
kept in `chrome.storage.session` and expires after 15 minutes without opening the popup), search,
item detail with copy and TOTP, generator, add/edit/delete, fill the active tab's top-frame login
form (origin matched against the item and re-checked in the page), save/update offers when a login
form with a password is submitted, recovery-symbol check, encrypted export, and reset.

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
CHROME_BIN=/path/to/chromium bun extension/e2e/e2e.mjs extension/dist
```

The e2e run needs a Chromium that honors `--load-extension` (Chrome for Testing, Playwright's
Chromium, or branded Chrome with `--disable-features=DisableLoadExtensionCommandLineSwitch`).
