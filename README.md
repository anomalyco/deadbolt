# Blood Deadbolt

A clean-sheet, local-first password manager written in **100% pure Blood** — zero legacy wire compatibility, zero cipher agility, zero C FFI, and zero `unsafe` in core packages.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the v1 architecture (D1–D7) and wave plan, and [`INTERFACE.md`](INTERFACE.md) for the locked per-package contract.

## Build & Test

Requires Blood `v0.0.28` (`workspace.blood`, or install via `scripts/install-toolchain.sh`; on Windows run it from Git Bash) and Clang 16+ for native builds/tests (building `apps/deadbolt-ui` requires Xcode CLT 16.3+ on macOS, Clang 19+ on Linux, or LLVM/Clang 19+ with MSVC Build Tools and the Windows SDK on Windows for `pkg/ui`'s `-std=c23`).

```sh
# 1. Fetch locked source: .Blood dependencies (tls, zip, motion, ui, ui.doc, ui.tokens) from package.lock
blood --no-color pkg fetch

# 2. Typecheck, lint, test (native scrubbed and no-cache passes), and build
blood --no-color check --all-errors
blood --no-color lint pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh apps/deadbolt apps/deadbolt-cli apps/deadbolt-wasm tools
BLOOD_RT_SCRUB=1 blood --no-color test --engine native --all-reaching pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh apps/deadbolt apps/deadbolt-wasm tools
BLOOD_RT_NOCACHE=1 blood --no-color test --engine native --all-reaching pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker pkg/db_mesh apps/deadbolt apps/deadbolt-wasm tools
blood --no-color build deadbolt_cli.main -o .build/deadbolt
```

## CLI Quickstart

Vault unlock uses 2-Secret Key Derivation (2SKD): a master password plus the 64-hex-char vault `secret_key` printed by `init` or `recover`. Set `DEADBOLT_KDF=fast` **only** for local testing (reduced Argon2id cost).

```sh
export DEADBOLT_VAULT=./my-vault

# Create a vault (save the printed secret_key, recovery_key_id, and 24-symbol recovery_words)
./.build/deadbolt init --password "correct horse battery staple"

export DEADBOLT_PASSWORD="correct horse battery staple"
export DEADBOLT_SECRET_KEY="<64-hex-char-secret-key>"

# Zero-KDF status, offline integrity check, and device roster (no password or secret key needed)
./.build/deadbolt status
./.build/deadbolt verify
./.build/deadbolt devices

# Add, list, inspect, edit, and delete items
ID=$(./.build/deadbolt add \
  --title "GitHub" \
  --username "alice" \
  --password "initial-secret" \
  --url "https://github.com" \
  --notes "work account")
./.build/deadbolt list
./.build/deadbolt get "$ID"
./.build/deadbolt edit "$ID" --password "rotated-secret"
# Or read the new item password explicitly from DEADBOLT_ITEM_PASSWORD, and/or
# pass --resolve to overwrite a field that has unresolved concurrent MVR conflict values
DEADBOLT_ITEM_PASSWORD="rotated-secret-2" ./.build/deadbolt edit "$ID" --password-env
./.build/deadbolt edit "$ID" --password "chosen-value" --resolve
./.build/deadbolt delete "$ID"

# Compact active items from WAL into the next immutable gen-<n>.pack
./.build/deadbolt compact

# Manage named vaults in the local registry (DEADBOLT_REGISTRY / ~/.config/deadbolt/vaults.dbv)
./.build/deadbolt vaults add main ./my-vault
./.build/deadbolt vaults use main
./.build/deadbolt vaults list
./.build/deadbolt vaults remove main

# Inspect and manage item templates (14 built-ins plus CMT-4-sealed custom templates)
./.build/deadbolt templates list
./.build/deadbolt templates create bank "Bank" routing:text account:secret
./.build/deadbolt templates show bank
./.build/deadbolt templates delete bank

# Pair a second device via QR URI or copyable short code (Noise_XXpsk0 + CPace + 6-digit SAS)
./.build/deadbolt pair host --vault ./my-vault --udp-listen 127.0.0.1:0
./.build/deadbolt pair join --vault ./device-b --uri "dbpair1:<...>" [--peer 127.0.0.1:<port>]
./.build/deadbolt pair host --vault ./my-vault --code --udp-listen 127.0.0.1:0 [--yes]
./.build/deadbolt pair join --vault ./device-b --code "TAG.w0-w1-w2-w3" --peer 127.0.0.1:<port> [--yes]

# Request a credential from a locked device (no password/secret key/KDF) and approve from an unlocked peer
./.build/deadbolt approve --vault ./my-vault --udp-listen 127.0.0.1:0 [--pick N | --deny REASON] [--timeout-ms MS]
./.build/deadbolt ask --vault ./device-b --approver 127.0.0.1:<port> [--approver-device HEX] [--query TEXT] [--item HEX] [--reason TEXT] [--timeout-ms MS]

# Revoke a device (rotates epoch + k_{e+1}, records e -> e+1 handoff, optional blind-node pin)
./.build/deadbolt revoke --vault ./my-vault <64-hex-device-id> [--node <NODE_ID_HEX> [--node-relay URL]] [--timeout-ms MS]

# Verify a 24-symbol RS(24,20) recovery code (? marks up to 4 erasures; corrects 2e + s <= 4)
./.build/deadbolt recover-verify --words "<24-symbols>" --key-id "<32-hex-key-id>"

# Recover offline (even after deleting bootstrap.dbv) by enrolling a new child epoch + device
./.build/deadbolt recover --words "<24-symbols>" --master-password "new master password"
export DEADBOLT_PASSWORD="new master password"
export DEADBOLT_SECRET_KEY="<new-64-hex-char-secret-key>"

# Truncate an uncommitted/torn WAL tail back to the committed signed LocalHead offset
./.build/deadbolt repair

# Live sync (direct UDP, stateless WS/UDP relay, or opt-in self-hosted blind node)
./.build/deadbolt relay --udp-listen 127.0.0.1:0 [--once N] [--timeout-ms MS]
./.build/deadbolt relay --ws-listen 127.0.0.1:0 [--timeout-ms MS]
# Blind node: always-on ciphertext-only peer over blood-p2p (dials out to the relay, no open ports)
./.build/deadbolt node --data ./blind-node [--relay wss://p2p.anoma.ly/ws] [--quota-mib 32] [--max-routes 256] [--max-total-mib 1024] [--closed] [--allow-route HEX] [--print-id]
./.build/deadbolt listen --vault ./my-vault --udp-listen 127.0.0.1:0 [--peer-pk HEX] [--timeout-ms MS]
./.build/deadbolt listen --vault ./my-vault --relay ws://127.0.0.1:<port> [--udp-listen 127.0.0.1:0] [--udp-relay IP:PORT] [--timeout-ms MS]
./.build/deadbolt sync --vault ./my-vault --peer 127.0.0.1:<port> [--peer-pk HEX] [--timeout-ms MS]
./.build/deadbolt sync --vault ./my-vault --relay ws://127.0.0.1:<port> [--udp-relay IP:PORT] [--relay-only] [--peer-pk HEX] [--timeout-ms MS]
# NODE_ID_HEX is the node's p2p identity, printed by `deadbolt node` (or `--print-id`); it pins the node
./.build/deadbolt sync --vault ./my-vault --node <NODE_ID_HEX> [--node-relay wss://p2p.anoma.ly/ws] [--timeout-ms MS]

# Generate passwords/passphrases and RFC 6238 TOTP codes (no vault unlock required)
./.build/deadbolt gen [--len 20] [--no-symbols] [--no-digits] [--no-upper] [--no-lower] [--no-ambiguous]
./.build/deadbolt gen --words 5 [--sep "-"]
# Pass - to read one trimmed line from stdin, or omit flags to use DEADBOLT_TOTP_URI / DEADBOLT_TOTP_SECRET
./.build/deadbolt totp --uri "otpauth://totp/Example:alice?secret=BASE32&issuer=Example"
./.build/deadbolt totp --secret - [--algo sha1|sha256] [--digits 6|8] [--period 30]

# Zero-secret-export MCP server over newline-delimited JSON-RPC 2.0 (stdio; fails closed without --auto-approve)
./.build/deadbolt mcp --vault ./my-vault [--peer-id <64-hex>] [--auto-approve]

# Wave 10 additions
./.build/deadbolt health [--breach]                       # password health (local checks; --breach opt-in)
./.build/deadbolt import --format 1password|1pux|chrome|bitwarden|csv <file>
./.build/deadbolt send --vault ./my-vault --item "$ID"    # zero-knowledge #fragment burn-after-read link
./.build/deadbolt passkey --vault ./my-vault [--create ...] # WebAuthn ES256 passkeys
./.build/deadbolt settings get|set <key> [value]          # persistent settings.dbv
./.build/deadbolt update                                  # atomic self-update from anoma.ly/release (size + SHA-256, Developer ID on macOS)
```

> **Note on `recover`:** `recover` performs **device-loss re-enrollment**, not compromise revocation. It reuses `k_epoch` so historical items stay readable without re-encryption, and prior devices remain `active: true`. After `recover`, update `DEADBOLT_PASSWORD` and `DEADBOLT_SECRET_KEY` to the new credentials printed for the enrolled device.

> **Note on `edit`:** `edit` refuses to silently overwrite a field with unresolved concurrent MVR sibling values unless `--resolve` is passed, and never reads ambient `DEADBOLT_ITEM_PASSWORD` unless `--password-env` is explicitly given.

> **Note on `mcp`:** Approval is strictly host-controlled: `deadbolt_issue_handle` ignores any agent-supplied approval flag, caps `ttl_secs <= 3600` and `max_uses <= 100`, and fails closed (`approval required from host`) unless the host starts `deadbolt mcp --auto-approve`. `sign_ssh` / `sign_passkey` derive Ed25519 keys from the bound item's `private_key` (or `password`) via BLAKE3 (`deadbolt.v1.mcp-sign`), so public keys persist across epoch rotations without exporting secret bytes.

**Commands (27):** `init`, `status`, `verify`, `vaults` (`list` / `add` / `remove` / `use`), `templates` (`list` / `show` / `create` / `delete`), `add`, `list`, `get`, `edit`, `delete`, `compact`, `recover` (plus `recover-verify`), `repair`, `devices`, `revoke`, `pair` (`host` / `join`, QR or `--code`), `ask`, `approve`, `relay` / `node`, `listen` / `sync`, `mcp`, `health`, `import`, `send`, `passkey`, `settings`, `update`.
**Utility commands:** `gen`, `totp`, `selftest`, `bench-argon2`, `version`, `help`.
**Environment variables:** `DEADBOLT_VAULT` (overrides active registry entry), `DEADBOLT_REGISTRY` (default `~/.config/deadbolt/vaults.dbv`), `DEADBOLT_PASSWORD` (overridden by `--password` / `--master-password`), `DEADBOLT_SECRET_KEY`, `DEADBOLT_ITEM_PASSWORD` (item password for `add` when `--password` is omitted, or for `edit` only when `--password-env` is passed), and `DEADBOLT_TOTP_URI` / `DEADBOLT_TOTP_SECRET` (used by `totp` when neither `--uri` nor `--secret` is passed; mutually exclusive).

For an optional, standalone Cloudflare Workers deployment (hibernating stateless WS relay + burn-after-read Send), see [`relay-cf/`](relay-cf/README.md).

### Self-hosting a blind node

`deadbolt node` is the same binary on Linux, macOS and Windows. It keeps a data dir with ciphertext blobs, route metadata and its p2p identity (`node.key`), and dials out to a blood-p2p relay (default `wss://p2p.anoma.ly/ws`), so it needs no inbound ports or port forwarding. It never holds vault keys: each vault registers a route under a write key derived from the epoch key, every push and pin is signed by that key, and members dial the node with a fresh throwaway p2p identity, so the node can't tell devices apart.

```sh
# Linux / macOS (run under systemd or launchd to keep it up)
deadbolt node --data ~/.local/share/deadbolt-node --closed --allow-route <ROUTE_HEX>
# Windows (PowerShell; run as a scheduled task or service)
deadbolt.exe node --data "$env:LOCALAPPDATA\deadbolt-node"
```

It prints `node_id: <hex>`; give that to `sync --node` / `revoke --node`. `--closed` with `--allow-route` limits it to your own vaults; quotas bound storage per route and overall. A hosted node design for Inferno lives in [`deploy/node/`](deploy/node/README.md).

## Packages & Capabilities

| Package | `caps` | Role & Status |
|---|---|---|
| `tls` (`source: .Blood`) | `[.Fs]`\* | Locked from `anomalyco/blood` `v0.0.28` in `package.lock`; pure-Blood TLS 1.3 handshake/record engine, X.509/trust, and NIST P-256 ECDSA (SHA-256, X25519, and ChaCha20-Poly1305 come from `std.crypto`; HMAC, HKDF, Ed25519, and Argon2id go through `crypto.Crypto`). |
| `pkg/db_crypto` | `[.Fs]`\* | Pure-Blood primitives plus `crypto.Crypto` wrappers (HMAC/HKDF-SHA-256, strict Ed25519, Argon2id 2SKD; shared KATs in `kat.blood`): BLAKE3, XChaCha20-Poly1305, linear `SecretKey`/`Nonce24`/`Nonce12`, CMT-4 AEAD (`HtE+UtC`), STREAM, HPKE Base, Ristretto255, Noise (sequential & `NoiseDatagram`), CPace, P-256 ECDSA. |
| `pkg/db_vault` | `[.Fs]`\* | Vault/device/epoch IDs, Padmé padding, DVV/MVR/OR-Set CRDTs, `RS(24,20)` over `GF(2^10)`, signed `EpochManifest` hash-DAG, split `Overview`/`Detail` items, causal `LogIndex` with equivocation proofs. |
| `pkg/db_store` | `[.Fs]` | Write-once ciphertext-addressed local store (`objects/`, `blobs/`), framed WAL (`wal/seg-<n>.log`), immutable compacted packs (`packs/gen-<n>.pack`), monotonic signed `LocalHead` (`heads/head-<seq>.signed`). |
| `pkg/db_broker` | `[.Fs]`\* | Zero-reveal agent capability broker with policy checks, revocation, and audit drain (no raw-secret export surface). |
| `pkg/db_sync` | `[.Fs]`\* | 16-ary RBSR, strict sync wire codec, Ed25519-authenticated blind node state machine, direct-only epoch handoff store, and `Noise_XXpsk0` + CPace device pairing. |
| `pkg/db_mesh` | `[.Fs]`\* | Pure-Blood STUN, Disco path selection, AIMD chunk window/receiver, dual-path `MeshSession`, and RFC 6455 WebSocket framing. |
| `apps/deadbolt` | `[.Stdio, .Env, .Fs, .Random, .Clock, .Net, .Process]` | Shared CLI/host-adapter library (zero C FFI, no `ffi:` block) with multi-epoch `DBBT` key ring, `pair`, `devices`, `revoke`, direct UDP + WS/TLS 1.3 relay `listen`/`sync`, `relay`, `node`, and direct-only epoch handoff serving. |
| `apps/deadbolt-cli` | `[.Stdio, .Env, .Fs, .Random, .Clock, .Net, .Process]` | Leaf CLI binary root (`deadbolt_cli.main`; links AWS-LC as the `crypto.awslc.Live` backend) wiring live host services into `apps/deadbolt`. |
| `tools` | `[.Stdio, .Env, .Fs, .Process]` | `std`-only repo tooling (`tools.main`, zero C FFI): `hygiene`, `python-files`, `check-all`, `build-enclave`, `package-app`, and `deploy-relay`. |
| `relay-cf/` | — | Optional TypeScript Cloudflare Worker + Durable Objects (`RelayRoomDO`, and `SendDO` for zero-knowledge Send links; zero dependencies, zero vault secrets). |

## Architecture & Current Status

- **Implemented (`0.0.0-v1`):** **100% pure Blood**, **0 C FFI**, and **0 `unsafe`** across all core packages and the CLI binary (\*in Blood `v0.0.28`, upstream `tls` declares `caps: [.Fs]` solely for `TrustStore.system()`, so `pkg/db_{crypto,vault,sync,mesh,broker}` and `apps/deadbolt-wasm` carry transitive `[.Fs]` for P-256 ECDSA; none of them call `std.sys.*`, `std.os.*`, or `TrustStore`, enforced in CI, and only `pkg/db_store` uses `std.sys.Fs`). Covers RFC 9106 2SKD Argon2id, Padmé-padded split `Overview`/`Detail` CMT-4 envelopes, DVV-MVR field edits via `mvr_apply_bounded`, causal WAL replay and `repair`, multi-epoch `bootstrap.dbv` (`DBBT` v1) key ring, pack-aware replay with `compact`, offline `RS(24,20)` `recover`, `Noise_XXpsk0` device pairing (`pair host|join`), `devices`, `revoke` with rotated epochs and persisted `handoffs.dbv` (served direct-only over UDP `HandoffReq`/`HandoffResp`), direct UDP + blind-node sync, pure-Blood TLS 1.3 + RFC 6455 WebSocket relay (`relay --ws-listen`, `listen --relay`, `sync --relay [--relay-only]`), and the standalone `relay-cf/` Worker.
- **Not yet wired / upstream stdlib asks:**
  - Background daemon and hardware-gated unlock are deferred beyond the CLI v1 binary (stdio `mcp` capability broker is wired).
  - Automatic zero-relay LAN mDNS discovery and IPv6 endpoints await upstream Blood stdlib networking primitives: `local_addrs`, `join_multicast_v4`, and `AF_INET6`. Explicit `--peer`, `--relay`, and `--node` over IPv4 work today.
- **Pending v1 scope decisions** (tracked in `docs/ARCHITECTURE.md` §6):
  1. Post-quantum epoch wrapping: the hand-written X-Wing/ML-KEM-768 code was deleted (unused); epoch keys wrap with `kem_id=0x00` (X25519 HPKE) until a PQ KEM lands in `crypto.Crypto`.
  2. Hosted relay free-tier admission (PoW + rate limits vs. Privacy Pass VOPRF behind platform attestation).
  3. Day-1 mandatory 2SKD `S_local` backup UX vs. deferred prompt.
- **Security gate:** Do **not** store real user passwords yet. External release is gated on an independent **binary-level constant-time (CT) audit** of compiled `db_crypto`/`tls`/`db_vault` code, compiler spill/zeroization review, and post-quantum epoch wrapping.

## Clients & WebAssembly

- **`apps/deadbolt-wasm` + `extension/` (standalone Chromium MV3):** compiles the exact same pure-Blood `db_crypto`, `db_vault`, `db_sync`, `db_mesh`, and `db_broker` packages straight to `extension/dist/deadbolt.wasm` (`~743 KB`, `--target wasm32-unknown-unknown --emit cdylib --release`, **zero WASM imports**, full `64 MiB / t=3 / p=4` Argon2id inside WASM). No `nativeMessaging` host or broad host permissions — the extension pairs as its own independent device over `ws(s)://` and uses `activeTab` + `scripting` for explicit, on-demand autofill. Build & test: `cd extension && bun run build && bun test`.
- **macOS integration:** no Swift: `macos/enclave` is the Blood Touch ID / Secure Enclave helper and `macos/autofill` the Blood AutoFill credential provider (`DeadboltAutoFill.appex`), both on AppKit/Security/AuthenticationServices through `@objc` externs and built via `blood run tools.main -- build-enclave`; `blood run tools.main -- package-app` packages and signs `Deadbolt.app` (ad hoc, or `DEADBOLT_SIGN_IDENTITY`).
- **Windows 11 x64:** the default registry lives under `%APPDATA%\deadbolt\vaults.dbv` and default UI vaults under `%LOCALAPPDATA%\deadbolt\vaults\<name>`. New vault/node directories, the default registry, and exports (locked down at 0 bytes before writing) receive owner-only + `SYSTEM` NTFS DACLs via `%SystemRoot%\System32\{whoami,icacls}.exe` with zero C FFI. `deadbolt-ui.exe` links with `/SUBSYSTEM:WINDOWS` and reads bundled fonts from a sibling `fonts\` folder (falling back to Segoe UI Variable and Cascadia Mono). Windows Hello / DPAPI unlock is not shipped yet.
- **`apps/deadbolt-ui` (native 120 Hz desktop app):** built on Blood's `pkg/ui` (`ui.Scene`, Metal/wgpu/D3D12, zero warm-frame heap allocations). Top vault switcher, **Items**, **Devices** (QR + 5-word code pairing), **Activity**, **Settings**, and the incoming **Approval Prompt** picker modal. Fetch locked dependencies with `blood pkg fetch`, then build with `blood build deadbolt_ui.main -o .build/deadbolt-ui`.

## CI & Local Verification

Run `blood --no-color run tools.main -- check-all` to mirror CI locally: it fetches locked `package.lock` deps, runs `check`, `lint`, separate scrubbed and no-cache native tests (`--all-reaching`), builds and runs the CLI `selftest`, builds the WASM extension and runs its JS build + tests, builds and tests `relay-cf`, and runs the pure-Blood `unsafe` / `reveal` / pure-core host-service hygiene checks plus the zero-new-Python ratchet (plus UI lint/test/build on macOS). Override the compiler with `BLOOD=/path/to/blood`, or set `BLOOD_OFFLINE=1` for offline dependency checks. Run `blood --no-color run tools.main -- hygiene` for just the hygiene and Python checks, or `blood --no-color run tools.main -- deploy-relay` to stage `deadbolt.wasm` and deploy `relay-cf`.

GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs four jobs on pushes and PRs to `dev` / `main`: `relay-cf` (ubuntu), `blood-linux` (ubuntu, full check/lint/test/CLI/WASM/extension), `blood-macos-ui` (macos-15, UI check/lint/test/build, CLI build/selftest, Touch ID helper and AutoFill extension build/selftest, and `Deadbolt.app` packaging/codesign verification), and `blood-windows` (windows-2025, check/lint, scrubbed core/CLI/WASM tests, CLI + UI build with PE subsystem checks, and a CLI smoke test that verifies owner-only NTFS DACLs). The Blood jobs run `scripts/install-toolchain.sh`, which downloads the pinned `blood` release archive directly from `anomalyco/blood` (SHA-256s pinned in `scripts/blood-rev`) and runs `blood pkg fetch` against `package.lock`, so CI needs no secrets or mirror release. To bump Blood, update `toolchain` in `workspace.blood` and the version/SHA-256s in `scripts/blood-rev`, then run `blood pkg update`.
