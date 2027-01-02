# Deadbolt

Local-first password manager in Blood. Start with `README.md` (layout), `docs/ARCHITECTURE.md` (how it works) and `INTERFACE.md` (formats, domains, prefixes). Open gaps live in `HOLES.json`.

## Rules

- **Pure core:** packages under `pkg/` have no `ffi:` block and no `unsafe`, and only `pkg/db_store` calls `std.sys.Fs` (`blood run tools.main -- hygiene` checks it). Their transitive `caps: [.Fs]` comes from upstream `tls` (`TrustStore.system()`); drop it once upstream splits that out. Host I/O lives in `apps/` and the platform folders.
- **Crypto:** Ed25519, Argon2id, HMAC/HKDF-SHA-256, PBKDF2 and AES-GCM go through `crypto.Crypto` (`needs { crypto.Crypto }`); never hand-write them. Native roots (`deadbolt_cli.main`, `deadbolt_ui.main`, `db_ffi`, `db_ffi_ios`) provide `crypto.awslc.Sys, crypto.awslc.Live` and `dtls.awslc.Sys, dtls.awslc.Live`; wasm roots and tests provide `crypto.Unaudited` (plus `p2p_core.McTestCrypto` / `p2p_dtls.Unaudited` where `p2p_conn` needs P-256 cert generation and `dtls.Dtls`). Blood code stays only for what the service lacks (BLAKE3, XChaCha20/ChaCha20-Poly1305, X25519, SHA-1 TOTP). New vectors go in `pkg/db_crypto/kat.blood`. Never weaken a vector or test to make it pass.
- **Networking:** sync and pairing run on blood-p2p (`pkg/db_p2p`). Don't add another transport or relay.
- **Upstream:** `tls`, `crypto`, `ui`, `zip`, `motion`, blood-p2p and blood-web are consumed from their repos, pinned in `package.lock`. Never vendor or patch them here; fix upstream, or record the gap in `HOLES.json`.
- **No compat:** no migrations, no legacy formats, no dead code. Delete what a change replaces, including its docs.
- **Names:** Blood namespaces span a package; every file uses its own prefix (`INTERFACE.md` lists them).
- **Size:** production `.blood` files stay at or below 800 lines.
- **No Python** anywhere (`tools python-files`), including inline in workflows.
- **Privacy:** never commit home paths, machine names, internal URLs, credentials or session ids.

## Workflow

- Work on `dev`: rebase on `origin/dev`, commit small, push. Linear history.
- Before pushing, run `blood --no-color check --all-errors` and `blood --no-color lint <packages you touched>`; lint **warnings** fail CI (advice doesn't). Run the tests for what you touched.
- CI: `.github/workflows/ci.yml` (Linux, macOS, Windows, extension e2e, Android) and `ios.yml`. If dev is red, fix it.
- Keep `README.md`, `docs/ARCHITECTURE.md`, `INTERFACE.md` and `HOLES.json` true when you change what they describe.
- Build output goes in `.build/`.
