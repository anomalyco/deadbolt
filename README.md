# Blood Deadbolt

A clean-sheet, local-first password manager written in **100% pure Blood** — zero legacy wire compatibility, zero cipher agility, zero C FFI, and zero `unsafe` in core packages.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the definitive v1 architecture (D1–D7) and wave roadmap, and [`INTERFACE.md`](INTERFACE.md) for the locked per-package contract.

## Layout

- `pkg/tls` — gitignored, staged read-only from `anomalyco/blood-private` (`scripts/blood-rev`); provides pure-Blood HMAC-SHA-256, HKDF, X25519, ChaCha20-Poly1305, and constant-time helpers.
- `pkg/db_crypto` (`caps: []`) — cryptographic primitives: wrappers over `std.crypto` and `tls`, BLAKE2b, BLAKE3, XChaCha20-Poly1305, Argon2id (Wave 1a); linear `SecretKey`/`Nonce24`/`Nonce12`, CMT-4 AEAD, STREAM, HPKE Base (X25519 dev/CI suite), and Ristretto255 (Wave 1b).
- `pkg/db_vault` (`caps: []`) — v1 vault identifiers and causal `Dot`, Padmé padding (Wave 1a); DVV/MVR/OR-Set CRDTs and recovery coding (`RS(24, 20)` over `GF(2^10)` + Shamir over `GF(2^8)`, Wave 1b).
- `apps/deadbolt` — CLI entry point (`deadbolt.main`).

## Quickstart

```sh
# 1. Stage pinned pkg/tls (uses $BLOOD_PRIVATE_DIR if set, else clones via gh/git)
./scripts/sync-blood.sh

# 2. Typecheck, lint, test (native, scrubbed), and build
blood --no-color check --all-errors
blood --no-color lint pkg/db_crypto pkg/db_vault apps/deadbolt
BLOOD_RT_SCRUB=1 BLOOD_RT_NOCACHE=1 blood --no-color test --engine native --all-reaching pkg/db_crypto pkg/db_vault
blood --no-color build deadbolt.main -o .build/deadbolt

# 3. Smoke-test the native binary
./.build/deadbolt version
./.build/deadbolt selftest
```
