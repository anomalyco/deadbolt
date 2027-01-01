# Deadbolt

A local-first password manager written in [Blood](https://github.com/anomalyco/blood) (`v0.0.28`). No accounts: each device holds the vault, devices pair with a one-time 22-character pairing code and sync peer-to-peer over [blood-p2p](https://github.com/anomalyco/blood-p2p) (relay `wss://p2p.anoma.ly/ws`, dev `wss://p2p.dev.anoma.ly/ws`). An optional blind node (`deadbolt node`) keeps a ciphertext-only copy.

Targets: macOS, Linux and Windows (CLI + desktop app), Chrome extension, iOS, Android.

> Not audited. Don't store real passwords yet.

## Layout

| Path | What |
|---|---|
| `pkg/db_crypto` | Primitives. Ed25519, Argon2id, HMAC/HKDF go through Blood's `crypto.Crypto` service (`crypto.awslc.Live` native, `crypto.Unaudited` in wasm and tests); BLAKE3, XChaCha20-Poly1305, CMT-4 AEAD, STREAM, HPKE (X25519), P-256 ECDSA, TOTP and the password generator are Blood. |
| `pkg/db_vault` | Vault model: ids, signed `EpochManifest` chain, split `Overview`/`Detail` items, DVV/MVR/OR-Set CRDTs, signed delta log, templates, Padmé padding, RS(24,20) recovery words, CSV/1PUX import, export, health, passkeys. |
| `pkg/db_store` | On-disk store: WAL, compacted packs, signed local heads, ciphertext-addressed objects. The only core package that touches `std.sys.Fs`. |
| `pkg/db_sync` | Sync messages and wire codec, 16-ary RBSR, blind-node state, epoch handoff store, ask/approve messages, Send links. |
| `pkg/db_p2p` | Sans-IO blood-p2p glue: relay signaling, links, `deadbolt-sync/1`, `deadbolt-pair/2` and legacy rendezvous engines. |
| `pkg/db_legacy` | Read-only reader for the old Rust app's data folders (tag `rust-final`); format in [`pkg/db_legacy/FORMAT.md`](pkg/db_legacy/FORMAT.md), fixtures in `pkg/db_legacy/fixtures`. |
| `pkg/db_broker` | Agent capability broker behind `deadbolt mcp` (no raw-secret export). |
| `pkg/db_mobile`, `pkg/db_ffi`, `pkg/db_ffi_ios` | Mobile core (keyring, items, viewer, pairing, sync) behind one JSON call; `db_ffi` is the cdylib (Android via JNA), `db_ffi_ios` the iOS staticlib (`DeadboltCore.xcframework`). |
| `apps/deadbolt` | Shared CLI/host library: vault ops, replay, devices, pairing, sync, blind node, ask/approve, MCP, update. |
| `apps/deadbolt-cli` | `deadbolt` binary root (`deadbolt_cli.main`). |
| `apps/deadbolt-ui` | Desktop app on Blood's `pkg/ui` (`deadbolt_ui.main`). |
| `apps/deadbolt-wasm` | The vault core as a zero-import wasm32 cdylib for the extension (see [`docs/WASM_DEVICE.md`](docs/WASM_DEVICE.md)). |
| `extension/` | Chrome MV3 extension in Blood via [blood-web](https://github.com/anomalyco/blood-web); `extension/build` assembles `extension/dist`. |
| `macos/` | Touch ID helper (`macos/enclave`) and AutoFill provider (`macos/autofill`), both Blood. |
| `ios/`, `android/` | Swift and Kotlin UIs on the Blood core. |
| `tools/` | Repo tooling: `blood run tools.main -- help`. |
| `deploy/node/` | Hosted blind node config (not deployed). |
| `site/` | deadbolt website. |

## Build and test

```sh
export PATH="$(bash scripts/install-toolchain.sh):$PATH"   # pinned Blood + package.lock deps
blood --no-color check --all-errors
blood --no-color lint pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker apps/deadbolt apps/deadbolt-cli apps/deadbolt-wasm pkg/db_ffi tools
BLOOD_RT_SCRUB=1 blood --no-color test --engine native --all-reaching pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker apps/deadbolt apps/deadbolt-wasm pkg/db_ffi tools
blood --no-color build deadbolt_cli.main -o .build/deadbolt
blood --no-color build deadbolt_ui.main -o .build/deadbolt-ui
blood --no-color run tools.main -- check-all   # what CI runs on this OS
```

Native builds need Clang (19+ for `apps/deadbolt-ui`; Xcode CLT 16.3+ on macOS, LLVM + MSVC Build Tools on Windows). Lint warnings fail CI. On Linux `apps/deadbolt-ui` renders through `wgpu-native` v29: CI and releases link `libwgpu_native.a` statically through a `BLOOD_CC` wrapper (the `deadbolt-ui-linux` job in `.github/workflows/ci.yml`); a build without it opens no window.

## CLI

Unlocking takes the master password plus the vault's 64-hex `secret_key` (printed by `init`). `DEADBOLT_KDF=fast` is for tests only.

```sh
deadbolt init --vault ./v --password "correct horse battery staple"   # prints secret_key and 24 recovery words
export DEADBOLT_VAULT=./v DEADBOLT_PASSWORD="correct horse battery staple" DEADBOLT_SECRET_KEY=<hex>
ID=$(deadbolt add --title GitHub --username alice --password s3cret --url https://github.com)
deadbolt list; deadbolt get "$ID"; deadbolt edit "$ID" --password n3w; deadbolt delete "$ID"

deadbolt pair host                        # prints a one-time pairing code
deadbolt pair join --vault ./v2 --code <CODE>
deadbolt listen                           # serve this vault's other devices
deadbolt sync                             # sync with them (relay first, direct UDP when possible)
deadbolt node --data ./node --print-id    # blind node; then: deadbolt sync --node <NODE_ID>
deadbolt revoke <DEVICE_ID>               # rotates the epoch key
deadbolt recover --words "<24 words>" --master-password "new"   # in a vault folder that lost bootstrap.dbv
deadbolt recover --vault ./fresh --words "<24 words>" --master-password "new" --node <NODE_ID>   # fresh device, words + blind node only
```

`deadbolt help` lists everything (`status`, `verify`, `devices`, `vaults`, `templates`, `trash`, `export`, `import`, `health`, `gen`, `totp`, `send`, `passkey`, `ask`/`approve`, `mcp`, `touchid`, `settings`, `update`). `DEADBOLT_RELAY` picks the relay: `prod` (default), `dev` or a `ws(s)://` URL.

### Coming from the old (Rust) Deadbolt

Nothing in the old app's folder is changed. Where the old app kept it: `~/.local/share/deadbolt` on Linux and macOS (`$XDG_DATA_HOME/deadbolt` if set), `%LOCALAPPDATA%\Deadbolt\data` on Windows, `filesDir/deadbolt` on Android, `Application Support/deadbolt` plus the `group.anomaly.deadbolt.ios` App Group on iOS. `DEADBOLT_LEGACY_HOME` points somewhere else.

```sh
deadbolt init                             # finds the old vault and asks for its passphrase (Enter starts empty)
deadbolt import --legacy [DIR] --vault ./v [--old-vault NAME]   # same, explicitly
deadbolt legacy listen                    # finds your other devices that imported the same old vault; they merge into one
```

The desktop and phone apps ask on first run. Each device that imports the old vault makes its own new vault; `legacy listen` (and the apps, while unlocked) meet over the relay under keys only current members of the old vault can derive, and one device joins the other and brings its items along. Items keep their ids, so unchanged items dedupe and edits made since the import show up as normal conflicts. `pair join` into an imported vault merges the same way. A device that was removed from the old vault, or missed its last key rotation, can't find the others this way and needs `pair join`. The old browser extension's vault (IndexedDB under extension id `jhocodkhpifjndffenppfmdkmiolngal`, never on the Web Store) can't be reached from the new extension: pair the new extension with a device that imported it.

### Blind node

`deadbolt node` stores sealed blobs and signed pins per route and dials out to the relay, so it needs no open ports. It never holds vault keys; writes are signed by a per-epoch route key and members reach it with throwaway p2p identities. `--closed --allow-route <HEX>` limits it to your vaults. See [`deploy/node/`](deploy/node/README.md).

## CI and releases

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to `dev`: Linux (check, lint, tests, CLI, wasm, extension), extension e2e in headless Chromium, macOS (desktop app, Touch ID helper, AutoFill, `Deadbolt.app`), Windows (tests, CLI + UI build, NTFS ACL smoke) and the Android APK. `ios.yml` builds and tests the iOS app. Releases: [`docs/RELEASING.md`](docs/RELEASING.md).

More: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (how it works), [`INTERFACE.md`](INTERFACE.md) (formats and contracts), [`AGENTS.md`](AGENTS.md) (rules for changes).
