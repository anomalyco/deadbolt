# Deadbolt architecture

How the code in this repo works today. Formats and exact contracts are in [`INTERFACE.md`](../INTERFACE.md).

## Threat model

Relays, blind nodes and networks are hostile: they see ciphertext, sizes and timing, never plaintext or keys. Disks crash and reorder writes. Local AI agents are untrusted and get handles, never secret bytes. An attacker on an unlocked device is out of scope.

## Layers

```text
 hosts      apps/deadbolt-cli   apps/deadbolt-ui   extension/ (+ apps/deadbolt-wasm)   ios/ android/ (+ pkg/db_mobile, db_ffi*)   macos/
              \_________________ apps/deadbolt (host library: Fs, Net, Clock, Random, Process) _________________/
 core       db_p2p (sans-IO blood-p2p glue)   db_sync   db_broker   db_store (Fs)   db_vault   db_crypto
 upstream   blood std, crypto (crypto.Crypto), tls, ui; blood-p2p (p2p_core, p2p_conn, p2p_relay, p2p_pair); blood-web
```

Core packages under `pkg/` have no `ffi:` and no `unsafe`, and only `db_store` calls `std.sys.Fs` (`tools hygiene` enforces it). Native roots (including `db_ffi_ios`) provide `crypto.awslc.Sys, crypto.awslc.Live` and `dtls.awslc.Sys, dtls.awslc.Live` (AWS-LC is the only C in a binary); wasm roots and tests provide `crypto.Unaudited` (plus `p2p_core.McTestCrypto` and `p2p_dtls.Unaudited` where `p2p_conn` needs P-256 cert generation and `dtls.Dtls`). Hosts own all I/O; protocol engines (`db_p2p`, `db_sync`, blind node state) are state machines fed bytes, so the CLI, desktop, wasm and mobile hosts share them.

## Crypto

One suite, no negotiation:

- **Unlock (2SKD):** `Argon2id(master password)` bound to a device-local 256-bit `secret_key`. Loses nothing to a relay: without the secret key there is no offline password oracle.
- **AEAD:** CMT-4 key-committing `HtE+UtC(BLAKE3, XChaCha20-Poly1305)` for records; STREAM (ChaCha20-Poly1305, 64 KiB chunks) for blobs; Padmé padding (256 B floor), no compression.
- **Signatures:** strict Ed25519 (device keys, manifests, deltas, route writes). **KEM:** HPKE Base with X25519 (`kem_id = 0x00`); a post-quantum KEM waits on `crypto.Crypto`.
- **KDF:** `kdf(s, x) = blake3_derive_key("deadbolt.v1." || s, x)` everywhere.

## Vault

- **Identity and membership:** a vault is a signed hash-DAG of `EpochManifest`s. Each lists member devices (Ed25519 key, X25519 key, role: Recovery root / Admin / Member / ReadOnly) and wraps the epoch key `K_e` to each member with HPKE. Adding or revoking a device mints `K_{e+1}`; revoked devices can't follow.
- **Items:** split `Overview` (title, url, username, tags; searchable without opening secrets) and `Detail` envelopes, each CMT-4 sealed under keys from `K_e`. Edits are signed deltas in a causal log; fields are multi-value registers tracked by dotted version vectors, so concurrent edits are kept as siblings until one is chosen; tags are an OR-Set; deletes are tombstones (trash).
- **Bootstrap:** `bootstrap.dbv` (`DBBT` v1) holds the public header and, sealed under the unlock key, the device seeds and the epoch key ring.
- **Recovery:** 24 words encode a recovery root with RS(24,20) over GF(2^10) (fixes 2 errors or 4 erasures). `recover` enrolls a new device offline.
- **Storage:** write-once ciphertext-addressed objects, a framed WAL, immutable compacted packs and monotonic signed local heads. Commits are payload, fsync, then a new head; torn tails are ignored and `repair` truncates them.

## Sync and pairing (blood-p2p)

- **Transport:** every device's p2p identity is its Ed25519 device key, addressed and pinned on blood-p2p v2 by its canonical 32-byte hashed `peer_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || 0x01 || ed_pk)` (vault manifests still store raw Ed25519 keys). Peers meet on the blood-p2p relay, start on the relay path and upgrade to direct UDP (ICE, STUN on the relay host, DTLS 1.2 via `dtls.Dtls`) when they can. `p2p_conn` authenticates and encrypts the link to the pinned `peer_id`; a peer is accepted only if its `peer_id` matches an active member of the current manifest.
- **`deadbolt-sync/1`:** `HELLO` (route id proves `K_e`), client-driven 16-ary RBSR over blob hashes, `FETCH`, signed `PUSH`. A device that missed an epoch rotation fetches the sealed handoff manifest (`HANDOFF`) and redials. Blobs are already sealed, so sync moves them verbatim and is idempotent.
- **`deadbolt-pair/2`:** the host shows a one-time 22-character pairing code (128 random bits) and publishes under a lookup key derived from it with HKDF; the joiner looks it up, dials the host, and both run blood-p2p's `opencode-pair-token/2` (AES-256-GCM, keyed on `lookup_id`): one request encrypted under the code and signed by the joiner's link key, one forward-secret response signed by the host's. Junk requests don't spend the code; the first valid one does. The joiner sends its keys, the host rotates to a new epoch that includes it and sends the onboarding bundle; the joiner checks the chain and commits.
- **Legacy merge:** devices that imported the same old Rust vault derive the same per-slot pairing tokens from its current epoch key (so removed old devices can't), find each other on the relay, prove the key to each other and fold the smaller new vault into the larger one.
- **Blind node:** `deadbolt node` is a blood-p2p peer that stores sealed blobs and pinned head/pack/manifest slots per `route_id = kdf("sync-route", K_e || vault_id)`. Every push and pin is signed by a per-epoch route key the node only knows the public half of. Quotas evict unpinned blobs oldest first and bump an eviction counter so clients resync. Members dial it with throwaway identities. After a rotation, `sync --node` pins the new manifest sealed for the previous epoch on the previous route, so a device that only syncs through the node finds it and applies the handoff.
- **Browser:** the extension can't open sockets to peers; the wasm core runs the same engines and the popup pumps bytes over one relay WebSocket ([`docs/WASM_DEVICE.md`](WASM_DEVICE.md)).

## Clients

- **CLI** (`deadbolt`) and **desktop app** (`deadbolt-ui`, Blood `pkg/ui`) on macOS, Linux and Windows. On Windows, vault folders, the registry and exports get owner-only NTFS ACLs.
- **macOS:** Touch ID unlock via the Blood `deadbolt-enclave` helper (Secure Enclave), AutoFill via the Blood `DeadboltAutoFill.appex`, packaged into `Deadbolt.app` by `tools package-app`.
- **Chrome extension:** a full device with its own vault in `chrome.storage.local`, Blood UI via blood-web, no native messaging: fill and save logins in the top frame, passkeys, join with a pairing code and sync over blood-p2p.
- **iOS / Android:** Swift and Kotlin UIs over `pkg/db_mobile`: a device keyring opened by passphrase or biometrics, multi-vault item ops, pairing and sync, and a zero-KDF AutoFill viewer pack.
- **Agents:** `deadbolt mcp` serves item metadata and opaque, host-approved capability handles from `db_broker` over stdio; raw secrets never leave. `ask`/`approve` let a locked device request one credential from an unlocked one (HPKE-sealed request/grant over UDP, signed by a request-only key).

## Open

- Post-quantum epoch wrapping (needs a PQ KEM in `crypto.Crypto`).
- Independent constant-time and binary audit before anyone stores real passwords.
- `deadbolt send` has no hosted server since the Cloudflare relay was removed.
- `ask`/`approve` still use a direct IPv4 UDP address instead of blood-p2p.
