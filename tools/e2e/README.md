# Cross-device end-to-end suite

`tools/e2e` (`deadbolt_e2e`) drives real devices through one vault over a live blood-p2p relay
and checks what every device sees after each step. It is Blood (`std`-only); the only non-Blood
piece is `browser.mjs`, which drives the Chrome extension's popup in headless Chromium over raw CDP.

Devices:

- **A**: the CLI on this machine. Creates the vault and is the online peer (`listen`).
- **B**: a second CLI, on another machine with `--remote HOST` (over ssh), else on this machine.
- **browser**: the Chrome extension (`extension/dist`) in headless Chromium, used through its
  popup the way a person would (pair, Sync now, add, edit, detail with conflicts).
- **iOS** and **Android**: the mobile cores driven through their C ABI (`dbf_mobile_call`) by
  `pkg/db_ffi_ios/abi/mobile_driver.c`: iOS links `pkg/db_ffi_ios` (static, as in
  DeadboltCore.xcframework; built and run on the remote host with `--remote-build`, e.g. a Mac),
  Android links the `pkg/db_ffi` host cdylib the app loads through JNA. `--no-mobile` skips them.
- **N**: a blind node (`deadbolt node`) on this machine.
- **R**: a fresh device (on the remote host with `--remote`) restored from the 24 recovery words and the blind node alone.

Steps, each printed as `ok - ...`:

1. A creates the vault and adds an item.
2. B, the browser, iOS and Android join with A's four-word codes (`pair host` / `pair join`);
   every join rotates the epoch, so each earlier device catches up through a handoff.
3. Items added on B, in the browser and on both phones show up on every device; edits on each
   travel too.
4. The browser goes offline and edits a password while B edits the same password and syncs. On
   reconnect every device (phones included) keeps both values and shows the conflict; resolving
   on B converges all.
   (`--no-browser`: A is the offline device.)
5. A revokes the browser (`--no-browser`: a third local CLI). The revoked device can no longer
   sync and never sees an item written after; B catches up to the new epoch.
6. A writes, pushes to the blind node and goes offline; B catches up from the node.
7. A fresh, empty device recovers the vault with only the 24 words and the blind node
   (`recover --node`: every `sync --node` leaves a recovery bundle sealed to the recovery key).

## Run

```sh
export PATH="$(bash scripts/install-toolchain.sh):$PATH"
blood --no-color build deadbolt_cli.main -o .build/deadbolt
blood --no-color build deadbolt_ext.bw_call --target wasm32-unknown-unknown --emit cdylib --release -o extension/dist/popup.wasm
blood --no-color run deadbolt_ext_build.main -- extension/dist
blood --no-color run deadbolt_e2e.main -- [--remote HOST --remote-build] [--relay dev|prod|wss://HOST/ws]
```

- Default relay is `dev` (`wss://p2p.dev.anoma.ly/ws`).
- `--remote HOST --remote-build` copies this checkout to `/tmp/deadbolt-e2e/src` on HOST and builds
  the CLI there; `--remote-bin PATH` uses a CLI already on HOST instead. HOST needs ssh keys
  (BatchMode) and, for `--remote-build`, a C toolchain.
- The browser device needs `bun` and a Chromium: `CHROME_BIN`, else the newest
  `~/.cache/ms-playwright/chromium-*`. `--no-browser` skips it.
- Logs and vaults stay in `.build/e2e/` (`a/listen-1.log`, `browser.log`, ...) for a failed run;
  background processes are stopped at the end either way.

The mobile C ABI has its own live check against a CLI vault: `blood run tools.main -- ffi-live`.