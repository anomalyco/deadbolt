# Blood Deadbolt

A clean-sheet, local-first password manager written in **100% pure Blood** — zero legacy wire compatibility, zero cipher agility, zero C FFI, and zero `unsafe` in core packages.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the v1 architecture (D1–D7) and wave plan, and [`INTERFACE.md`](INTERFACE.md) for the locked per-package contract.

## Build & Test

Requires the Blood compiler (`blood`) and Clang 16+ for native builds/tests.

```sh
# 1. Stage pinned pkg/tls (uses $BLOOD_PRIVATE_DIR if set, else clones via gh/git)
./scripts/sync-blood.sh

# 2. Typecheck, lint, test (native with memory scrubbing), and build
blood --no-color check --all-errors
blood --no-color lint pkg/db_crypto pkg/db_vault pkg/db_store pkg/db_sync pkg/db_broker apps/deadbolt
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 blood --no-color test --engine native --all-reaching
blood --no-color build deadbolt.main -o .build/deadbolt
```

## CLI Quickstart

Vault unlock uses 2-Secret Key Derivation (2SKD): a master password plus the 64-hex-char device `secret_key` printed by `init` or `recover`. Set `DEADBOLT_KDF=fast` **only** for local testing (reduced Argon2id cost).

```sh
export DEADBOLT_VAULT=./my-vault

# Create a vault (save the printed secret_key, recovery_key_id, and 24-symbol recovery_words)
./.build/deadbolt init --password "correct horse battery staple"

export DEADBOLT_PASSWORD="correct horse battery staple"
export DEADBOLT_SECRET_KEY="<64-hex-char-secret-key>"

# Zero-KDF status and offline integrity check (no password or secret key needed)
./.build/deadbolt status
./.build/deadbolt verify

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

# Verify a 24-symbol RS(24,20) recovery code (? marks up to 4 erasures; corrects 2e + s <= 4)
./.build/deadbolt recover-verify --words "<24-symbols>" --key-id "<32-hex-key-id>"

# Recover offline (even after deleting bootstrap.dbv) by enrolling a new child epoch + device
./.build/deadbolt recover --words "<24-symbols>" --master-password "new master password"
# Update DEADBOLT_PASSWORD and DEADBOLT_SECRET_KEY to the new master password and printed secret_key!
export DEADBOLT_PASSWORD="new master password"
export DEADBOLT_SECRET_KEY="<new-64-hex-char-secret-key>"

# Truncate an uncommitted/torn WAL tail back to the committed signed LocalHead offset
./.build/deadbolt repair

# Live UDP sync (direct-first, or via an opt-in self-hosted blind node)
./.build/deadbolt relay --udp-listen 127.0.0.1:0 [--once N] [--timeout-ms MS]
./.build/deadbolt node --data ./blind-node --udp-listen 127.0.0.1:0 [--quota-mib 32] [--max-routes 256] [--max-total-mib 1024] [--timeout-ms MS]
./.build/deadbolt listen --vault ./my-vault --udp-listen 127.0.0.1:0 [--peer-pk HEX] [--timeout-ms MS]
./.build/deadbolt sync --vault ./my-vault --peer 127.0.0.1:<port> [--peer-pk HEX] [--timeout-ms MS]
# --node-pk <64-hex> (printed by `deadbolt node`) is required; unpinned sync is rejected
./.build/deadbolt sync --vault ./my-vault --node 127.0.0.1:<port> --node-pk <64-hex> [--timeout-ms MS]
```

> **Note on `recover`:** `recover` performs **device-loss re-enrollment**, not compromise revocation. It reuses `k_epoch` so historical items stay readable without re-encryption, and prior devices remain `active: true`. After `recover`, update `DEADBOLT_PASSWORD` and `DEADBOLT_SECRET_KEY` to the new credentials printed for the enrolled device.

> **Note on `edit`:** `edit` refuses to silently overwrite a field with unresolved concurrent MVR sibling values unless `--resolve` is passed, and never reads ambient `DEADBOLT_ITEM_PASSWORD` unless `--password-env` is explicitly given.

Utility commands: `version`, `selftest`, `bench-argon2`, `help`.
Environment variables: `DEADBOLT_VAULT`, `DEADBOLT_PASSWORD` (overridden by `--password` / `--master-password`), `DEADBOLT_SECRET_KEY`, and `DEADBOLT_ITEM_PASSWORD` (item password for `add` when `--password` is omitted, or for `edit` only when `--password-env` is passed).

## Packages & Capabilities

| Package | `caps` | Role & Status |
|---|---|---|
| `pkg/tls` | `[]` | Read-only staged pin from `anomalyco/blood-private` (`scripts/blood-rev`); HMAC-SHA-256, HKDF, X25519, ChaCha20-Poly1305, CT helpers. |
| `pkg/db_crypto` | `[]` | Pure-Blood primitives: SHA-3, BLAKE2b, BLAKE3, XChaCha20-Poly1305, Argon2id (RFC 9106), linear `SecretKey`/`Nonce24`/`Nonce12`, CMT-4 AEAD (`HtE+UtC`), STREAM, ML-KEM-768, X-Wing, HPKE Base, Ristretto255, Noise, CPace. |
| `pkg/db_vault` | `[]` | Vault/device/epoch IDs, Padmé padding, DVV/MVR/OR-Set CRDTs, `RS(24,20)` over `GF(2^10)` + Shamir over `GF(2^8)`, signed `EpochManifest` hash-DAG, split `Overview`/`Detail` items, causal `LogIndex` with equivocation proofs. |
| `pkg/db_store` | `[.Fs]` | Write-once ciphertext-addressed local store (`objects/`, `blobs/`), framed WAL (`wal/seg-<n>.log`), immutable compacted packs (`packs/gen-<n>.pack`), monotonic signed `LocalHead` (`heads/head-<seq>.signed`). |
| `pkg/db_broker` | `[]` | Zero-reveal agent capability broker with policy checks, revocation, and audit drain (no raw-secret export surface). |
| `pkg/db_sync` | `[]` | 16-ary RBSR, strict sync wire codec, Ed25519-authenticated blind node state machine, and epoch handoff. |
| `pkg/db_mesh` | `[]` | Pure-Blood STUN, Disco path selection, AIMD chunk window/receiver, and dual-path `MeshSession`. |
| `apps/deadbolt` | `[.Stdio, .Env, .Fs, .Random, .Clock, .Time, .Net, .Sleep]` | Local-first CLI binary (`deadbolt.main`, zero C FFI) with direct-first UDP `relay`, `node`, `listen`, and `sync`. |

## Architecture & Current Status

- **Implemented (Wave 2d):** End-to-end single-device local CLI with RFC 9106 2SKD Argon2id, Padmé-padded split `Overview`/`Detail` CMT-4 envelopes, DVV-MVR field edits via `mvr_apply_bounded`, causal WAL replay and `repair`, multi-epoch `bootstrap.dbv` (`DBBT` v1) verifying `genesis -> ... -> current` manifest chains, pack-aware replay with `compact` (`gen-<n>.pack` pinned by BLAKE3 `pack_digest` in `LocalHead`), and offline `RS(24,20)` `recover` with child-epoch re-enrollment.
- **Not yet wired:** Network sync (`pkg/db_sync` RBSR/mailbox/pairing), background daemon/MCP server, and hardware-gated unlock.
- **Pending v1 scope decisions** (tracked in `docs/ARCHITECTURE.md` §6):
  1. Gating external vaults on hybrid `X-Wing` (`kem_id=0x01`) vs. internal-only dogfooding on `X25519` (`kem_id=0x00`) during early waves (current CLI wraps epoch keys with `kem_id=0x00`).
  2. Hosted relay free-tier admission (PoW + rate limits vs. Privacy Pass VOPRF behind platform attestation).
  3. Day-1 mandatory 2SKD `S_local` backup UX vs. deferred prompt.
- **Security gate:** Do **not** store real passwords yet. External release is gated on an independent **binary-level constant-time (CT) audit** of compiled `db_crypto`/`tls`/`db_vault` code, compiler spill/zeroization review, and X-Wing epoch wrapping.