# Blood Deadbolt

A local-first password manager written in **100% pure Blood** — zero C FFI and zero `unsafe` in core packages, built to be wire-compatible with Deadbolt v2 (`DBF2`).

## Layout

- `pkg/tls` — gitignored, staged from `anomalyco/blood-private` (`scripts/blood-rev`); provides pure-Blood HMAC-SHA-256, HKDF, X25519, ChaCha20-Poly1305, and constant-time helpers.
- `pkg/db_crypto` (`caps: []`) — cryptographic primitives: wrappers over `std.crypto` and `tls`, plus pure-Blood BLAKE2b, BLAKE3, XChaCha20-Poly1305, and Argon2id.
- `pkg/db_core` (`caps: []`) — core Deadbolt v2 types, Padmé padding, key hierarchy, and `DBF2` frame rules.
- `apps/deadbolt` — CLI entry point (`deadbolt.main`).

## Quickstart

```sh
# 1. Stage pinned pkg/tls (uses $BLOOD_PRIVATE_DIR if set, else clones via gh/git)
./scripts/sync-blood.sh

# 2. Typecheck, lint, test (native), and build
blood --no-color check --all-errors
blood --no-color lint pkg/db_crypto pkg/db_core apps/deadbolt
blood --no-color test --engine native pkg/db_crypto pkg/db_core
blood --no-color build deadbolt.main -o .build/deadbolt

# 3. Smoke-test the native binary
./.build/deadbolt version
./.build/deadbolt selftest
```
