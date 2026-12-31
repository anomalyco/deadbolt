# Blood Deadbolt — Clean-Sheet Architecture

**Status:** Definitive v1 target for [anomalyco/deadbolt](https://github.com/anomalyco/deadbolt) (100 research cards, 10 domains). Zero legacy wire compatibility, cipher agility, C FFI, or `unsafe` in core libraries.

**Adversary model:** Relays, object stores, CDNs, and networks are active, Byzantine, and harvest-now-decrypt-later (HNDL) capable. Disks crash, reorder writes, or snapshot at rest. Local AI agents are untrusted, prompt-injectable, and assumed to leak any plaintext byte they read. Compromised kernels and active physical or microarchitectural attackers on unlocked endpoints lie outside userland cryptography; mitigate with hardware-gated unlock, lock-on-suspend, and OS isolation.

---

## 1. Property Contract

Classes: **Compile-time** (linear types, taint, `caps: []`), **Crypto** (computational reduction; `2^128` collision / hybrid PQ confidentiality), **Bounded** (explicit quantitative limit), **Runtime** (daemon/broker checks, seeded tests), **Operational** (platform policy or device-measured targets).

| ID | Property | Invariant (Ref) | Guarantee Class | What Breaks It / Exact Limit |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | **Zero-Knowledge** | Zero plaintext and no offline password oracle (`≥2^128` work) for relays: 2SKD + split envelopes (**D1–D2**). | Crypto | Leaking *both* `S_local` and ciphertext falls back to `Argon2id(passphrase)`. Unlocked endpoint exposes opened items. |
| **P2** | **CMT-4 AEAD** | No `(C,T,P)` opens under two distinct `(K,N,A,M)`; partitioning oracles `≤1` key/query (**D1**). | Crypto | `2^-128` collision bound on 256-bit `P_cmt`. Does not stop online guessing alone. |
| **P3** | **Nonce Safety** | No keystream or Poly1305 one-time-key reuse: 192-bit CSPRNG nonces, linear `Nonce`, `A` in `K_enc` (**D1**). | Compile-time + Bounded | Not full MRAE: VM snapshot cloning CSPRNG with equal `(K,N,A)` leaks `M1⊕M2`. Collision bound `q^2/2^193`. |
| **P4** | **FS & PCS** | Compromise exposes neither past (FS) nor post-revocation (PCS) epochs, including HNDL (**D3**). | Crypto + Compile-time | Exhausted prekeys fall back to last-resort prekey (FS degraded until refill). Cannot erase already-read secrets. |
| **P5** | **Conflict Preservation** | Concurrent offline secret edits never drop despite clock skew: DVV-MVRs; agents fail closed (**D2**). | Runtime + Crypto | Malicious/buggy member can pick the wrong sibling (recoverable from bounded history until purged). |
| **P6** | **Rollback & Equivocation** | Only consistent extensions accepted; conflicting same-device manifests yield a fraud proof and quarantine (**D3–D5**). | Crypto + Operational | Tail withholding needs gossip or a witness; without either, a relay forks disjoint subsets indefinitely. Restores without HW counters mimic valid restores. |
| **P7** | **Length Hiding** | Leaks `≤O(log log L)` bits; zero CRIME/BREACH oracle. No compressor; Padmé `256 B` floor (**D1–D2**). | Bounded + Compile-time | `≤12%` overhead; leaks coarse magnitude bucket (10 MB vs. 200 B) and item count/churn. |
| **P8** | **Metadata Minimization** | Relays see no sender, roster, or item type; revoked devices cannot locate `route_id(e+1)`; OHTTP unlinks breach checks (**D5**). | Crypto + Operational | Relay sees timing, frequency, IP↔`route_id`. Breaks under issuer–relay collusion or shared IP; `recovery_route_id` updates correlate without jitter; APNs leaks wake rhythm. |
| **P9** | **Crypto Erasure** | Purge drops access across SSDs, snapshots, and relays without overwrite; equal files never link (**D2–D3**). | Crypto | Copied ciphertext stays readable until old `K_e` is destroyed on all backups; offline replicas stall GC until fenced. |
| **P10** | **Crash Consistency** | Power loss, torn writes, or reordering never corrupt committed state; `EIO` fails closed (**D4**). | Runtime + Operational | Lying volatile write caches or silent corruption without a surviving prior head. Seeded tests, not complete FS exploration. |
| **P11** | **Offline-First Sync** | Indefinite offline reads/writes; zero-account, zero-overlap sync via WS mailbox + 16-ary RBSR (**D5**). | Runtime | Pairing needs brief rendezvous. Unbounded growth drops oldest deltas (live state stays intact via head/RBSR). |
| **P12** | **Mobile Cold Start** | Zero-KDF viewer reads `⌈log₂ P⌉` 4 KiB pages (12 KiB for 8; 40 KiB for 1,024); `≤12 MB` iOS RSS is a **release target** (**D4**). | Bounded + Operational | Page reads do not prove peak RSS or jetsam immunity; device profiling (Wave 4) required. `K_viewer` is biometric/HW-bound; QuickType hints are opt-in. |
| **P13** | **Recovery** | Lost devices + forgotten passphrase recover offline via 24-word `RS(24,20)` root fixing `≤2` errors or `4` erasures (**D3**). | Crypto + Bounded | `2^-40` detection-only false accept; `~2^-12` (~1/3,800) blind 2-word miscorrection on `≥3` errors (checked via `recovery_key_id` + prompt). Losing sheet and devices is permanent. |
| **P14** | **Agent Safety** | Agents/MCP never read raw secrets; confused-deputy calls fail closed via broker (**D7**). | Compile-time + Runtime | Stops **byte theft**, not **action theft**: injected agents can run policy-legal destructive calls or leak via timing/responses. Same-UID `ptrace` needs separate UID/sandbox. |
| **P15** | **Pure-Blood TCB** | Core has `caps: []` (except `pkg/db_store` `[.Fs]`), zero C FFI, zero `unsafe`; linear `Secret<T>`, binary CT CI, TUF + reproducible builds (**§2, Wave 4**). | Compile-time + Operational | External CT audit gates real passwords. Cannot stop compiler spills, Spectre, cold-boot, or hibernation; mitigate via `mlock2`/`MADV_DONTDUMP`/`MAP_NOCORE` and lock-on-suspend. |

---

## 2. Clean-Sheet Architecture

All `pkg/` libraries are **100% pure Blood** (`caps: []` except `pkg/db_store` `caps: [.Fs]`, zero `ffi:`, zero `unsafe`). Only thin `apps/` shells hold network/process/stdio/clock/random capabilities, enabling deterministic simulation over fake `Clock`, `Entropy`, `Fs`, and `Network` effects.

```text
+----------------------------------------------------------------------------+
|                  THIN HOST SHELLS (minimal explicit caps)                  |
| apps/deadbolt (~1.8k) apps/deadbolt-ui (~2.5k) apps/deadbolt-relay (~0.9k) |
| CLI+daemon [.Fs,.Net, Rune [.Gpu,.Ipc,.Clock,  WS+SQLite [.Net,.Fs,        |
| .Clock,.Entropy,.Ipc,  .Stdio]                  .Clock,.Entropy]           |
| .Keychain,.Stdio]     mobile/ (~1.4k Swift/Kt) extension/ (~1.8k TS MV3)   |
|                       relay-cf/ (~0.6k optional CF Worker + DO + R2)       |
+----------------------------------------------------------------------------+
                          | effects + opaque handles
                          v
+----------------------------------------------------------------------------+
|     PURE-BLOOD CORE (pkg/* -- caps: [] except db_store [.Fs], ~11.1k)      |
| db_broker (~1.4k)   Linear handles, Sign/RFC8693/egress, taint, MCP        |
| db_mesh   (~1.6k)   Noise rev 34, CPace, QR, WS mailbox, VOPRF, OHTTP      |
| db_sync   (~1.3k)   16-ary RBSR, SyncBudget, RFC 9162/C2SP, ObjStore       |
| db_store  (~1.5k)   [.Fs] Ciphertext-addressed store, LocalHead, 4 KiB pack|
| db_vault  (~2.2k)   DVV-MVR/OR-Set, EpochManifest DAG, Padme, RS root      |
| db_crypto (~3.05k)  CMT-4 AEAD, STREAM, Argon2id, BLAKE3/2b, X-Wing HPKE,  |
|                     XChaCha20-Poly1305, Ristretto255, linear keys          |
|----------------------------------------------------------------------------|
| tls (pin) + std.crypto  TLS 1.3, ChaChaPoly, X25519, strict Ed25519,       |
|                         SHA-2, HMAC, HKDF, ct_eq, Secret/WipeGuard         |
+----------------------------------------------------------------------------+
```

Dependencies point strictly downward (`db_broker`→`db_crypto`→`tls`). Production `.blood` files stay `≤800 LOC`; `db_core` renames to `db_vault`; `db_store`/`db_sync` hold no decryption keys; `db_broker` delegates TLS 1.3 egress via `apps/deadbolt` + `pkg/tls`. `db_crypto` totals `1,351` Wave 1a + `~1.68k` new lines (`~3.05k`; core `~11.05k`).

**Independent-device clients & desktop shell (Wave 4b):** Every client (CLI `apps/deadbolt`, Chrome MV3 extension `extension/`, desktop app `apps/deadbolt-ui`) is its own independent enrolled `DeviceId` with its own keypair and local store — zero cross-client dependency. In particular, the Chrome extension has **zero native-messaging requirement**: it syncs standalone over WS:443 + `BlindNode` (and direct relay). The desktop app (`apps/deadbolt-ui`) centers on a top **vault switcher** (multi-vault), four primary sections (**`Items`**, **`Devices`**, **`Activity`**, **`Settings`**), and an interactive **approval prompt** for remote credential requests (D7).

---

## 3. Seven Core Design Decisions

Notation: `kdf(s,x)=blake3_derive_key("deadbolt.v1."||s,x)`; `xof(s,x,n)=blake3_derive_key_xof("deadbolt.v1."||s,x,n)`; `H(x)=BLAKE3(x)`.

### D1. Cryptographic Suite & Key-Committing AEAD

**Authoritative Suite Registry** (zero negotiation; immutable IDs, never reassigned; `ver=1` pins `HtE+UtC(BLAKE3, XChaCha20-Poly1305)`, `STREAM` 64 KiB, `Argon2id`, and HPKE Base with `HKDF-SHA256` + `ChaCha20-Poly1305`):

| Field | ID | Algorithm | Status |
| :--- | :--- | :--- | :--- |
| `kem_id` | `0x00` | `X25519` (HPKE Base, RFC 9180) | Internal dev/CI only; never external |
| `kem_id` | `0x01` | `X-Wing` (`ML-KEM-768+X25519+SHA3-256`) | Reserved; not implemented (hand-written code deleted, waits on a PQ KEM in `crypto.Crypto`) |
| `sig_id` | `0x01` | Strict `Ed25519` (RFC 8032; rejects non-canonical `A`/`R`, `S≥L`, small-order) | Production v1 default |
| `sig_id` | `0x02` | `Ed25519+ML-DSA-65` composite (`draft-ietf-lamps-pq-composite-sigs`) | Reserved (manifests only; HNDL-immune) |

Bellare–Hoang `HtE+UtC` wraps `XChaCha20-Poly1305` (192-bit nonce) with `xof("aead",...,64)`. Blobs use `STREAM` (`65536 B` chunks) over `ChaCha20-Poly1305` (RFC 8439): reject `i==u64::MAX`, require `is_final==1` once on the last chunk, reject trailing bytes. Use `BLAKE3` everywhere, `BLAKE2b` only for `Argon2id` (RFC 9106), `SHA-256`/`HKDF-SHA256` only for Noise/HPKE. **2SKD:** `Argon2id` (via `crypto.Crypto`) bound to the device-local 256-bit `S_local` by `xof("argon2id-bind", u64le(|S_local|)||S_local||u64le(|ad|)||ad||Argon2id(pw,salt))`; floor `(64 MiB,t=3,p=1)`, default `(64 MiB,3,4)`, ceiling `m≤256 MiB, t≤24, p≤64, m·t≤1,572,864 KiB·passes`.

```text
CMT-4 seal(K[32],N[24],A,M):  // N carried alongside (implicit in D4 ViewerPage)
  (K_enc[32],P_cmt[32]) = xof("aead", K||N||u64le(|A|)||A, 64)
  (C,T[16]) = XChaCha20-Poly1305.seal(K_enc,N,b"",M);  wire = C||T[16]||P_cmt[32]
STREAM (Padme-padded, 64 KiB chunks i=0..k):
  (K_str[32],P_hdr[32]) = xof("stream", K||N[24]||u64le(|A|)||A, 64)
  hdr = N[24]||P_hdr[32];  chunk_i = ChaCha20-Poly1305.seal(K_str,u64le(i)||0[3]||is_final,b"",M_i)
```

`open` checks `P_cmt` via `ct_eq` first, returning one uniform `.BadTag` on auth or padding failure.

**Why:** Polynomial MACs allow salamanders and partitioning oracles (Dodis et al., 2018; Len et al., 2021; Albertini et al., 2022); `HtE+UtC` gives CMT-4 in ~60 LOC (Bellare & Hoang, 2022) before touching `C`. `AES-256-GCM-SIV` (RFC 8452) needs AES-NI/CLMUL, 96-bit nonces, and two passes. `X-Wing` yields hybrid IND-CCA2 if either component holds (Barbosa et al., 2024); `STREAM` avoids `Bao` complexity (Hoang et al., 2015). **Flip:** Universal CT AES-NI/ARMv8-Crypto intrinsics *plus* primary VM-cloning risk → revisit AES-256-GCM-SIV headers; if 48 B tags pinch, fold to 32 B `CTX`-style tags.

### D2. Data Model & CRDT

Causal, signed delta log over **per-field MVRs tracked by DVVs**, an **OR-Set** for tags, split `Overview`/`Detail` encryption (`K_overview(e)`, `K_detail(e)` from `K_e`), bounded version history (default 30), and external `STREAM` blobs. Secret fields (`password`, `totp_seed`, `passkey_key`, `ssh_key`, `api_secret`, `recovery_codes`, `blob_ref`) expose all concurrent siblings until a dominating write resolves them; agents fail closed on unresolved MVRs. Metadata (`title`, `username`, `urls`, `notes`) uses the same MVR with an encrypted HLC advisory display winner (never dropping siblings). Observed-remove tombstones record seen DVV dots to block resurrection. Item schemas start from four **lean built-in templates** (`login`, `credit_card`, `api_credential`, `ssh_key`) plus **user-created custom templates** (`db_vault` `tpl_*`, up to 64 custom templates of up to 32 typed fields) and **arbitrary custom fields per item**. Attachments are Padmé-padded (uncompressed; Nikitin et al., 2019), sealed under fresh random `K_blob`, addressed by `blob_id=H(ct)`.

```text
ItemDelta (AAD = ver||kem_id||sig_id||vault_id||epoch_id||item_id||tier):
  item_id:[u8;16], epoch_id:[u8;32], dot:(DeviceId,u64), ctx:Vec<(DeviceId,u64)>
  overview:   CmtAead(K_overview(e), Padme(title,urls,username,tags,kind,hlc,flags))
  k_ver_wrap: Option<CmtAead(K_detail(e), K_ver[32])>   // None on delete tombstone
  detail:     CmtAead(K_ver, Padme(fields_mvr,prev_refs,blob_refs[(blob_id,K_blob)]))
  author_sig: Ed25519(kdf("delta", canonical(fields_above)))   // signer = dot.0
```

**Why:** DVV-MVRs preserve concurrent intent with bounded per-device state (Shapiro et al., 2011; Preguiça et al., 2010; Almeida et al., 2018); HLC is advisory-only (Kulkarni et al., 2014). Split envelopes keep secrets out of RAM during search (1Password, 2021–2023). Rejects convergent encryption (Bellare et al., 2013) and Eg-walker's replay/DoS surface (Gentle & Kleppmann, 2025). **Flip:** Real-time collaborative editing of large notes → sequence CRDT strictly inside `notes`.

### D3. Vault Identity, Sharing, Revocation & Recovery

**Signed `EpochManifest` hash-DAG + `O(N)` single-use prekey HPKE Base wrapping** (no sequencer, no ratchet tree). Throughout, **`N` = active member devices** (typical vault: `N=1–50`, roughly `1–15` people).

- `vault_id=kdf("vault-id",recovery_pk||genesis_nonce[32])`; `DeviceId=kdf("device-id",kem_id||sig_id||ed_pk||kem_lr_pk)`. Roles: `0` Recovery Root (signs `Genesis`), `1` Admin, `2` Member, `3` ReadOnly (peers reject `class=3` deltas).
- Devices publish 16 signed single-use `X-Wing` prekeys plus 1 signed last-resort prekey (`prekey_id=0`; its 1,216 B `kem_lr_pk` sits in a signed content-addressed `DeviceKeyBundle`, stored by 32-byte hash in `members`). On add/revoke/purge/rotation (e.g., 90 d), an admin mints `K_{e+1}`, commits `key_cmt` in `header` (blocking rogue-admin split-key wraps), and wraps `K_{e+1}` (`1,208 B`/recipient) to surviving devices plus `class=0`: `~7.2 KB` at `N=5`, `~61.6 KB` at `N=50` (`~67 KB` full manifest; offloads to R2 above `64 KiB`).
- **Forks & erasure:** Divergent manifests enter `ForkQuarantined`; **revocation dominates** (grants from a concurrently revoked admin drop); a surviving Admin — or `class=0` on mutual revocation — signs `E_merge`. Two distinct manifests from one `author` at identical `(parents,seq)` form a fraud proof suspending `author`. Revocation/purge drops deleted `K_ver`s, eagerly re-wraps live `K_ver`s, re-encrypts `Overview`s, and wipes `K_e`.
- **Recovery:** 24-word `class=0` root using **`RS(24,20)` over `GF(2^10)`** on a 1,024-word, unique-4-char-prefix list (`192`-bit entropy + `8`-bit header + `40`-bit parity: fixes `≤2` errors or `4` erasures; `2^-40` detection-only false accept, `~2^-12` blind 2-word miscorrection on `≥3` errors — always confirmed via `recovery_key_id` + prompt). Derives `R_sign`, `R_kem`, `K_recovery`, and `R_lookup` (**D5**). Optional flat 2-of-3 Shamir over `GF(2^10)` reuses the same code. WebAuthn PRF is optional hybrid unlock only.

```text
EpochManifest (EpochId = kdf("epoch", canonical(header))):
  header { ver,kem_id,sig_id, vault_id:[u8;32], seq:u64, author:DeviceId, parents:Vec<EpochId>,
           key_cmt: kdf("epoch-key-cmt", K_e||vault_id||u64le(seq)||H(sorted_parents)),
           members: Vec<(DeviceId,Role,ed_pk[32],kem_lr_pk_hash[32])>,
           reason: Genesis|Add|Revoke|Purge|Rotate|Merge, prev_route_hint:[u8;32] }
  wraps: Vec<(DeviceId,prekey_id:u64,xwing_enc[1120],wrapped_k_e[48])> // info="deadbolt.v1.epoch-wrap"||vault_id||EpochId||DeviceId
  sig:   Ed25519(kdf("epoch-sig", canonical(header||wraps)))
```

**Why:** MLS (RFC 9420; Alwen et al., 2020) trades `O(log N)` for a sequencer and tree state unneeded at `N=1–50`. DCGKA (Weidner et al., 2021) and Keyhive target high-churn/eventual models; conflating E2EE with auth caused Matrix splits (Albrecht et al., 2023; Kleppmann, 2022). BIP-39 only detects; SLIP-0039 nests groups; FROST (RFC 9591) signs rather than decrypts. **Flip:** `N>250` active devices (`>303 KB` wraps/churn) with daily churn → TreeKEM-style tree.

### D4. Local Storage & Crash Consistency

**Immutable, ciphertext-addressed files** plus **monotonic signed local heads** — no overwrites, `rename` atomicity, SQLite, or `mmap`. Layout: `wal/seg-<u64>.log`, `packs/gen-<u64>.pack`, `objects/<xx>/<hash>.obj`, `blobs/<xx>/<hash>.blob`, `heads/head-<u64>.signed`. Commit: write payload → barrier (`F_FULLFSYNC` Darwin, `fsync` Linux/BSD, `FlushFileBuffers` Windows; never `F_BARRIERFSYNC` for heads) + `fsync` parent dir → write `head-<seq+1>.signed` + barrier + `fsync(heads/)`; `EIO` fails closed read-only. Readers pick highest valid `seq` (hash tie-break) and ignore torn tails. `K_local_head` derives from `K_root` + device-local key (blocks offline forgery). Coarse HW NV counters (SEP/`TPM2_NV_Increment`/RPMB) bump strictly at epoch boundaries.

Desktop builds an ephemeral RAM trigram index (wiped on lock). Mobile AutoFill reads `viewer/idx-<pack_gen>.vpack`: **4 KiB CMT-4** pages sorted by keyed `eTLD+1` HMAC, sealed under `K_viewer(e)` bound to SEP (`biometryCurrentSet`)/StrongBox (zero Argon2id). Each rebuild mints a fresh 128-bit `pack_salt[16]` in the authenticated header (pinned by `viewer_hash`) so same-epoch rebuilds never reuse nonces. Offline saves seal into `viewer/outbox/` via HPKE. `≤12 MB` peak iOS RSS is a **release acceptance target** pending physical-device profiling.

```text
LocalHead: "DBHD"|ver|vault_id|seq|epoch_id|active_pack|wal_tip|viewer_hash|tlog_root|tlog_size|hw_counter
         | BLAKE3_keyed(K_local_head, canonical(fields_above))
ViewerPage (4,096 B; fresh pack_salt[16] per rebuild):
  CmtAead(K_viewer(e), N=pack_salt[16]||u64le(page_idx), aad="deadbolt.v1.viewer"||vault_id||epoch_id||pack_gen||page_idx,
          entries[(etld1_hmac[16],origin,username,label,item_id,wrapped_k_ver)])
```

**Why:** Avoids SQLite page/free-list leaks, C FFI, `mmap` `SIGBUS`, and KDBX `rename` fragility (Pillai et al., 2014). Fake-effect simulation gives reproducible seeded crash tests (Zhou et al., 2021); **10,000 seeds sample randomized partial orders, not complete coverage** (reserve complete checks for small 2–3 node head/fork models). **Flip:** `>500,000` items on one device → 2-level B-tree of 4 KiB pages.

### D5. Transport, Relay & Sync

**Direct-first** sync (start on a stateless TLS 1.3 + WS:443 **Connection Relay**, concurrently upgrade to LAN or UDP hole punch, fall back to WS:443) speaking **one unified sync protocol** (`HELLO → PIN_LIST → RBSR → FETCH/PUSH` over `BlobHash`) shared by **`MemberNode`** devices and an **opt-in `BlindNode`**. Connecting (stateless relay, default-on, zero stored vault blobs) is strictly separated from storing ciphertext (opt-in blind node). The legacy `mailbox.blood` FIFO ring and `GAP` cursors are deleted.

- **Transport crypto (unified `NoiseDatagram`):** Every `Member↔Member` session completes `Noise_IKpsk2_25519_ChaChaPoly_SHA256` (`psk=kdf("deadbolt.v1.sync-psk",K_epoch)`, pinned `noise_pk`, scratch-safe accept `noise_accept_ikpsk2`) **once** on the initial path (relay WS:443) and calls `noise_split_datagram(hs)`, producing non-`Copy` `pair.direct` (`path_id = 1`) and `pair.relay` (`path_id = 2`) — four separate `(direct, relay)` × `(i2r, r2i)` subkeys with independent explicit `u64` counters (`path_id[1]||u64_le(counter)` in AAD, capped at `2^64-2`) and 128-bit sliding replay windows updated strictly after Poly1305 verification. Even over WS:443, `Member↔Member` frames use `NoiseDatagram(path_id = 2)` (no second sequential-Noise framing on `Member↔Member` sessions; sequential `NoiseTransport` remains only for non-migrating streams such as pairing). `SyncMsg` chunks are path-agnostic and idempotent by `(hash, offset)`. Switching `relay → direct` (or back on failover) simply routes *new* outgoing datagrams onto the active `NoiseDatagram` without renegotiating Noise; late in-flight packets on the old path still decrypt cleanly on the old `NoiseDatagram` and deduplicate cleanly. `Member↔BlindNode` runs TLS 1.3 (WS:443) or `Noise_IK` to the node key and never learns `K_epoch` or `vault_id`.
- **Unified protocol, metadata sealing & direct-only handoff:** Sealed deltas and `STREAM` blobs move verbatim by `BlobHash=BLAKE3(ct)` via 16-ary RBSR (leaf threshold 32) and idempotent chunks (`≤1,200 B` UDP; `≤63 KiB` WS/TCP), plus optional `HAVE` hints. `EpochManifest`, `LocalHead`, and `gen-<n>.pack` are sealed under `kdf("deadbolt.v1.sync-meta",K_epoch)` before upload to a `BlindNode` (or `K_recovery` at `recovery_route_id=kdf("recovery-route",vault_id||R_lookup)` for sheet-only restore). For direct-only epoch rotation catch-up, peers retain a read-only `HandoffStore` window of the last `8` prior epochs (`SYNC_HANDOFF_WINDOW_EPOCHS = 8`, max `1 MiB` sealed manifest) served via `HandoffReq`/`HandoffResp` using a separate `handoff_psk=kdf("deadbolt.v1.sync-handoff-psk",K_prev_epoch)` (distinct from `sync-psk`, so a handoff handshake can never be confused with a full sync handshake); `sealed_manifest` is sealed under `sync-meta` of `K_from_epoch` so revoked devices can inspect the membership transition metadata without ever learning `K_{e+1}` or `route_id(e+1)`.
- **Blind-node admission, asymmetric Ed25519 pins & non-silent quota:** `route_id=kdf("deadbolt.v1.sync-route",K_epoch||vault_id)`. To prevent a malicious `BlindNode` from forging pushes/pins while preserving roster privacy (**P8**, avoiding raw `DeviceRecord.ed_pk`), members derive deterministic per-epoch route Ed25519 keypairs: `(write_sk, write_pk)` from `blake3_derive_key("deadbolt.v1.sync-write-ed25519",K_epoch||vault_id)` and `(admin_pin_sk, admin_pin_pk)` from `blake3_derive_key("deadbolt.v1.sync-admin-pin-ed25519",K_admin||epoch_id)`. The `BlindNode` stores **only** `write_pk` and `admin_pin_pk` (never any secret) and cannot forge a single push or pin; revoking one device's write access rotates `e → e+1`, minting a new `write_pk(e+1)` and abandoning `route_id(e)`. `PUSH` and `PIN_SET` carry a 64-byte strict Ed25519 `sig` over `"deadbolt.v1.sync-write-sig"||op||route_id||conn_nonce||u64_le(msg_seq)||BlobHash||u64_le(extra)` with strictly monotonic `msg_seq`. Each route enforces a byte quota (`32 MiB` default, `≤2` concurrent multi-chunk uploads) and evicts oldest **unpinned** blobs FIFO; pinned `Head`/`Pack` (`write_pk`) and `Manifest`/`Recovery` (`admin_pin_pk`, blocking `ReadOnly` from overwriting `e→e+1`) slots stay exempt and require monotonic `seq`. To avoid silent eviction, each route tracks `eviction_gen: u64` (starts at `0`, incremented once per push that evicts one or more unpinned blobs, saturating at `u64::MAX`) and advertises it in `HELLO` and `ACK` so offline peers know to perform a full RBSR + pinned-`Head`/`Pack` resync. New hosted routes use PoW or Privacy Pass VOPRF (RFC 9497, 9576–9578); self-hosted disables gating.
- **Relay, MV3 & LAN discovery:** Stateless relay combines tiny UDP STUN echo VMs with hibernating Cloudflare Workers/DO WS:443 (plus pairing/wake); `BlindNode` is `deadbolt node`, an always-on blood-p2p peer that stores and forwards ciphertext only (self-hosted on any OS, or an opt-in hosted node on Inferno next to p2p-relay; see `deploy/node/`). MV3 receives `THROTTLE` + `CloseEvent 4029` and 20 s pings. Direct UDP exposes peer IPs only to authenticated members (`--relay-only` / `--relay` overrides). **LAN discovery** (rotating 64-bit `kdf("lan-beacon",K_epoch||floor(t/300))[0..8]` mDNS/UDP multicast beacon) is **ON by default** (opt-out via `--no-lan` for untrusted networks), with `--peer` working immediately alongside it. Manifest hashes still hook into RFC 9162 / C2SP checkpoints; breach checks stay OHTTP-wrapped HIBP.

```text
Unified Sync (Member<->Member: NoiseDatagram path_id=1 direct, path_id=2 WS:443; Member<->BlindNode: TLS/Noise_IK):
  HELLO(v,role,route_id,conn_nonce,eviction_gen) -> PIN_LIST / PIN_SET(sig) -> RBSR(16-ary, leaf 32)
    -> HAVE / FETCH / PUSH(sig) / ACK(msg_seq,eviction_gen) | HANDOFF_REQ(from_epoch) / HANDOFF_RESP(next_epoch,sealed)
  sig = Ed25519(sk, "deadbolt.v1.sync-write-sig"||op[1]||route_id[32]||conn_nonce[16]||u64_le(msg_seq)||hash[32]||u64_le(extra))
```

**Tradeoffs & `deadbolt init` copy:** (1) In **Direct-only** mode (no opt-in `BlindNode`), devices must be online together to sync (reads/writes remain offline-first), **and sheet-only restore requires a blind node (or a local backup of your vault folder)** — if you lose all devices with no blind node, no cloud copy exists for the 24-word recovery code to fetch. (2) Opting out of hosted storage opts out of storing ciphertext; the stateless Connection Relay stays on by default (`--relay` overrides). `deadbolt init` presents: `[1] Direct only (default — devices must be online together; sheet-only restore requires a blind node or local vault backup)`, `[2] Self-hosted blind node`, `[3] Hosted blind node (encrypted, opt-in)`. **Why:** Matches QUIC/Iroh NAT traversal at ~10–20× smaller TCB (`≤1,500` LOC vs. `15–25k` LOC) because `BlobHash` chunks are already immutable and idempotent; RBSR handles arbitrary `|Δ|`. **Flip:** `>10 MB` lossy transfers stall or UDP recovery exceeds `~500` LOC → adopt upstream pure-Blood QUIC; global-passive-adversary resistance → Tor/mixnet/OHTTP plug-in beneath `db_mesh`.

### D6. Pairing & Onboarding

Zero accounts, local-first init, two paths over Noise:
1. **1-Scan QR (default):** `~120 B` QR (5-min TTL) carries 256-bit `psk`, 128-bit `room_id`, relay hint, and `H(host_noise_pk)`. `Joiner` runs **`Noise_XXpsk0`** (empty msg-1 payload; hides both static keys under `psk` against HNDL), verifies `host_noise_pk`, and shows a 3-word SAS (Vaudenay, 2005) for `Host` approval before `Host` mints `Epoch e+1` and sends `(S_local,K_root_wrap,K_{e+1})`.
2. **Copyable / Spoken Short Code (headless & cross-device):** `Host` opens a 5-min, 4-base32-char `room_tag` (20-bit, mapped to relay `room_id[16]`; rejected if `>2` peers join) and shows a **4-word (40-bit)** `code` that never leaves the devices. Peers run `Noise_XX` (binding `h`) + **CPace over Ristretto255** (1 RTT) + mutual BLAKE3 confirmation MACs, with explicit `Host` approval. **Single-attempt loud abort** (`≤2^-40` online MITM; tampered `room_id` breaks `sid` and aborts). `(S_local,K_root_wrap)` is additionally HPKE-wrapped to `Joiner`'s verified `X-Wing` key for passive HNDL safety.

```text
QR:     "dbpair1:"||b64url(ver[1]||relay_hint||room_id[16]||psk[32]||H(host_noise_pk))
Spoken: K7M2 . amber-cobalt-falcon-quartz    // 20-bit room_tag + 40-bit secret (never sent)
CPace:  ISK = CPace_Ristretto255(prs=code,sid=room_id,ad="deadbolt.v1.pair"||h||roles)
        mac_j/h = BLAKE3_keyed(ISK,"deadbolt.v1.pair-{j|h}"||h)   // abort loudly on mismatch
```

**Why:** OPAQUE-3DH (RFC 9807; Jarecki et al., 2018) fits server-stored login, not ephemeral pairing; CPace gives UC security in 1 RTT (`~250 LOC`) without NUMS `M`/`N` points (Abdalla, Haase & Hesse, ePrint 2021/114; `draft-irtf-cfrg-cpace`). Beats SRP-6a (RFC 5054) and 16-bit codes (`10^6×`). **Flip:** If CPace stalls, use **SPAKE2** (RFC 9382) + explicit MAC. Any future password-only cloud login **must** use **OPAQUE-3DH** (RFC 9807).

### D7. Agent Safety, OS Boundary & Clients

Out-of-process **linear-capability broker** (`db_broker`: `mcp`, `broker`, `ask`, `run`) over UDS. No `reveal()` on the agent surface; callers hold opaque, short-lived handles checked linearly internally and atomically at IPC (Hardy, 1988; Miller, 2006).

- **Three tiers:** (1) `Sign(ns,context_hash,ttl)` oracle (SSH/passkeys, replacing `SSH_AUTH_SOCK`) and **RFC 8693** token exchange. (2) **Broker-originated egress** (no TLS-MITM CA): agent calls `POST unix://broker/egress/<handle>/...`; broker resolves DNS once (rejecting private/link-local/loopback IPs), dials TLS 1.3 (`pkg/tls`) to that IP, checks WebPKI + optional dual-pin SPKI SHA-256, checks method/path allowlist, **refuses redirects**, injects `Authorization`, and scrubs raw/base64/URL-encoded echoes (defense-in-depth, not proof against transformed echoes). (3) Single-use TOTP/HOTP (RFC 6238/4226); autofill bound to exact `(scheme,host,port)` (never `eTLD+1`), visible field, and user gesture (Silver et al., 2014; Li et al., 2014); raw env vars only in human `deadbolt run` with UV + warning.
- **Taint & identity:** CaMeL-inspired taint gating without dual-LLM runtime (Debenedetti et al., 2025): tainted data cannot reach side effects, unbound audiences, unresolved MVRs, or bulk exports without a single-use **UV witness** naming the target. Fixes PID reuse and `setsid()` escape: macOS `LOCAL_PEERTOKEN` (`audit_token_t`→`SecCodeCopyGuestWithAttributes`); Linux `SO_PEERPIDFD` (6.5+; fallback `SO_PEERCRED`+`pidfd_open`) + `cgroupv2` pinning + Landlock (separate UID/sandbox still needed vs. same-UID `ptrace`).
- **Hygiene & standards:** `mlock2(MLOCK_ONFAULT)`, `MADV_DONTDUMP`/`MAP_NOCORE`, `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`, best-effort `memfd_secret(2)`, lock-on-suspend, volatile wipe, advisory clipboard/capture flags. WebAuthn L3/CTAP 2.1–2.2 passkeys via `Sign`. FIDO CXF/CXP (2025 drafts) behind a single-use UV handle (quarantine unknown fields, reject RP-ID homoglyphs, never downgrade passkeys). Thin TS MV3 Chrome extension (`~1.8k LOC`) runs as an independent device with **zero native-messaging requirement** — it syncs standalone over WS:443 + `BlindNode` and uses `IndexedDB` past `chrome.storage.local`'s `10 MiB` cap. The Rune desktop app (`apps/deadbolt-ui`) exposes a top **vault switcher** (multi-vault), four sections (`Items`, `Devices`, `Activity`, `Settings`), and an interactive **approval prompt**.
- **Locked-client remote approval:** A locked CLI or agent device with no master password reads only the plaintext `DBBT` v1 public bootstrap header and verified epoch chain (`vo_load_bootstrap_public`) and signs a `CredRequest` using a dedicated request-only `<vault>/ask.key` (`0o600`, Ed25519 seed; cannot decrypt items or sign deltas/epochs). The request is HPKE-sealed to an unlocked approver device's `kem_lr_pk` (zero-knowledge to relays). The unlocked approver displays the requester's `device_id` (and 8-hex `ask_pk` fingerprint), `query`, and `reason`, presents a **human picker** when requesting by intent/query (e.g., `"Google"` -> pick work vs. personal), and replies with a signed HPKE-sealed `CredGrant` (to the requester's ephemeral X25519 key) or signed `CredDeny`.

```text
CapHandle (UDS): token:[u8;32], principal:PeerIdentity, expires_at:u64, uses_left:u32,
  op: Sign(ns)|TokenExchange(aud)|Egress(scheme,host,port,Option<spki_pins[2]>,paths)|TotpOnce|AutofillOnce(origin,frame),
  taint_policy: CleanOnly|RequireUvWitness
```

**Why:** Local MITM CAs break pinning and bloat TCB; env-var/`memfd` leaks via `/proc` and dumps; `SO_PEERCRED`-only races on PID reuse. **Flip:** Legacy SDK hardcoding HTTPS URLs → opt-in per-host `CONNECT` in an ephemeral sandbox, never a system-wide root CA.

---

## 4. 100-Card Scorecard (Top 12 Rejected Ideas)

| # | Rejected Idea | Why Rejected | Replacement |
| :--- | :--- | :--- | :--- |
| **1** | **Non-committing AEAD** | Salamanders & `\|S\|`-key partitioning (Albertini et al., 2022). | `HtE+UtC` CMT-4. |
| **2** | **libsodium / Monocypher** | Breaks zero-FFI/zero-`unsafe` TCB; C breaks CT (Simon et al., 2018). | Pure-Blood `db_crypto` + CT CI. |
| **3** | **SRP-6a / PBKDF2 / Argon2d** | Modexp leaks/zero-share (RFC 5054); GPU-weak or cache-leaky. | `Argon2id`+2SKD; `CPace` (`OPAQUE`). |
| **4** | **MLS / DCGKA / Keyhive** | Sequencer/tree cost wasted on `1–50` active devices; eventual revoke. | `EpochManifest` DAG + `O(N)` HPKE. |
| **5** | **LWW on secrets** | Clock skew/offline rotation drops passwords. | DVV-MVR (fail-closed agents). |
| **6** | **Inline base64 blobs** | `33%` bloat; defeats chunked verify; OOMs mobile extensions. | External `STREAM` blobs + R2. |
| **7** | **Convergent encryption** | Leaks equality & confirmation oracles (Bellare et al., 2013). | Random `K_blob`; `H(ct)`. |
| **8** | **Pre-encrypt compression** | CRIME/BREACH oracles (Kelsey, 2002; Rizzo & Duong, 2012). | None + Padmé (`256 B` floor). |
| **9** | **SQLCipher / `mmap` / LMDB** | B-tree/free-list leaks, C FFI, jetsam risk, `SIGBUS`. | Immutable store + `vpack`. |
| **10** | **QUIC / iroh / pkarr / DHT** | ~15–25k LOC TCB, no MV3 UDP, enumerable DHT metadata; chunks are already idempotent. | `NoiseDatagram`/UDP (STUN punch) + stateless WS/TLS 1.3 relay + LAN. |
| **11** | **Daily `route_id`** | Bypassable quota; probes leak downtime & spike DO starts. | Epoch-scoped `route_id`. |
| **12** | **Env vars / TLS-MITM CA** | Leaks via `/proc` & dumps; breaks pinning & bloats TCB. | Linear-capability broker. |

---

## 5. Package Map & Wave 1b–Wave 4 Build Plan

**Exact diff from Wave 1a** (`3,025` `.blood` lines: `1,630` prod, `1,349` test, `46` manifest incl. `workspace.blood`; `3,475` tracked lines; `40/40` scrubbed native tests passing):
- **`pkg/tls`** (consumed via `source: .Blood` from [anomalyco/blood](https://github.com/anomalyco/blood) and pinned in `package.lock`): untouched.
- **`pkg/db_crypto`** (`1,351` prod, `1,060` test: `spine`, `argon2id`, `blake2b`, `blake3`, `xchacha20`): keep all 5; bump `ARGON2_DEFAULT_LANES` in `spine.blood` `1→4` (Wave 1a hit `74.2 ms` median at `64 MiB,t=3,p=1` with full wipe); add linear `SecretKey`/`Nonce`, `cmt_aead` (~60), `stream` (~140), `hpke` (~180), `ristretto255` (~400), `sha3`/`ml_kem_768`/`xwing` (~900).
- **`pkg/db_core`** (`153` prod, `289` test): delete the 4 `DBF2_*` constants (`DBF2_MAGIC`, `DBF2_HEADER_LEN`, `DBF2_SIGNATURE_LEN`, `DBF2_MAX_BODY_LEN`) in `spine.blood` (plus `spine_tests.blood` and `apps/deadbolt/main.blood`); rename to **`pkg/db_vault`**, keeping `padme.blood` (floor `256`) and the four `ct_eq` IDs (`VaultId`, `DeviceId`, `EpochId`, `FrameHash`→`BlobHash`).
- **`AGENTS.md`/`INTERFACE.md`/`HOLES.json`/`README.md`:** drop Rust `DBF2` oracle; lock v1 schemas + RFC vectors. **`apps/deadbolt`** (`126` prod): update `selftest`.

Each wave locks `INTERFACE.md` + `HOLES.json`, runs disjoint allowlisted packets (`≤800 LOC`/file), and closes on one scrubbed native gate.

| Wave | Parallel Packets | Exit Gate |
| :--- | :--- | :--- |
| **1b** *(ready)* | `db_crypto`: linear keys, `cmt_aead`, `stream`, `hpke` (X25519), `ristretto255`. `db_vault`: rename, strip `DBF2_*`, DVV/MVR/OR-Set, `recovery` (`RS(24,20)`+Shamir). Docs + `selftest`. | `caps: []`; RFC 9180/9496, CMT-4 salamander, 2-word RS vectors pass. |
| **1c** | `db_crypto`: `sha3`, `ml_kem_768`, `xwing` (`kem_id=0x01`). `db_vault`: `epoch` DAG (`key_cmt`, prekeys, fork quarantine, fraud proofs, eager re-wrap). `db_store`: store, `LocalHead`, `viewer` (4 KiB `vpack` + `pack_salt`, `outbox/`). | `10,000` seeded randomized crash/reorder runs + complete 2–3 node head/fork model check; `X-Wing` vectors pass. |
| **2** | `db_sync`: 16-ary RBSR, `SyncBudget`, `ObjStore`, RFC 9162/C2SP. `db_mesh`: Noise rev 34, `TAI64N`, `MAC1`/cookie, `CPace`, `dbpair1` QR, SAS, WS mailbox (`4029`, `recovery_route_id`), VOPRF, OHTTP. `apps/deadbolt-relay` + `relay-cf/`. | Noise vectors; seeded partition sim (loss, `drop_oldest`, fork relay, offline revoke); MV3 `4029`/ping/wake check. |
| **3** | `db_broker`: handles, `Sign`, RFC 8693, egress (SSRF, dual SPKI, no redirects, scrubber), taint/UV, MCP. `apps/deadbolt`: OS adapters (`F_FULLFSYNC`, `LOCAL_PEERTOKEN`, `SO_PEERPIDFD`+`cgroupv2`+Landlock, `mlock2`, SEP/Hello, CLI). `db_vault`: CXF/CXP + WebAuthn L3. | `setsid()`, PID-reuse, SSRF, `302`-redirect, unresolved-MVR tests pass; initial viewer RSS profiling. |
| **4** | `apps/deadbolt-ui` & `extension/` (MVR UI, UV prompt, sheet QR, brand icons from [deadbolt#491](https://github.com/anomalyco/deadbolt/pull/491)). `mobile/` AutoFill shells. `Binsec/Rel`+`ctgrind`+`dudect`, **external CT audit**, TUF + reproducible builds. | Zero open CT findings; APFS/ext4/XFS crash tests; iOS `≤12 MB` target verified on device; reproducible release. |

---

## 6. Three Remaining Decisions for Kit & Dax

1. **`X-Wing` (`kem_id=0x01`) at external release vs. internal dogfood first.** **Pick:** Gate external vaults on `kem_id=0x01` (`sig_id=0x01`); keep `kem_id=0x00` strictly internal in Waves 1b–2. **Flip:** If `ML-KEM-768` + CT audit slips `>3` weeks, dogfood *internally* on `0x00` with mandatory epoch rotation to `0x01` before public beta (never reuse IDs).
2. **Hosted relay free-tier admission (D5).** **Pick:** Free tier (`4 MiB` FIFO, `10 MiB` R2) gates new-slot creation with PoW + per-IP limits; paid tier (`1 GiB` R2) redeems unlinkable Privacy Pass VOPRF tokens issued from receipts. **Flip:** If Sybil spend spikes, switch free-tier allocation to Privacy Pass issued behind App Attest/Play Integrity (self-hosted/BYO stay ungated).
3. **Mandatory 2SKD `S_local` on day 1.** **Pick:** Mandatory 2SKD behind **one** printable/QR sheet holding the 24-word root, `vault_id`, relay hint, and optional `S_local` backup (for passphrase-only local unlock; 24 words alone recover without `S_local` or passphrase). Pairing copies `S_local` automatically. **Flip:** If creation drop-off exceeds `20%`, defer the save prompt (7 days/5th item) while enforcing 2SKD on disk immediately.

---

## 7. Selected Primary Sources

*Live web search was offline during the 100-card run; no external paper/RFC URLs are linked. Only [anomalyco/deadbolt](https://github.com/anomalyco/deadbolt), [anomalyco/blood](https://github.com/anomalyco/blood), and [anomalyco/deadbolt/pull/491](https://github.com/anomalyco/deadbolt/pull/491) are linked.*

- **Crypto/KDF:** Albertini et al., *USENIX Sec* 2022 (ePrint 2020/1456); Bellare & Hoang, *EUROCRYPT* 2022 (ePrint 2022/268); Len et al., *USENIX Sec* 2021; Dodis et al., *CRYPTO* 2018; Hoang et al., *CRYPTO* 2015; Nir & Langley, RFC 8439 (2018); `draft-irtf-cfrg-xchacha-03`; RFC 8452 (2019); RFC 9106 (2021); O'Connor et al., BLAKE3 (2020); Barbosa et al., "X-Wing: The Hybrid KEM You've Been Looking For", *IACR CiC* 2024 (ePrint 2024/039); RFC 9180 (2022); RFC 8032; RFC 9496 (2023); NIST FIPS 203/204 (2024); `draft-ietf-lamps-pq-composite-sigs`.
- **PAKE/Privacy Pass:** Abdalla, Haase & Hesse, "Security Analysis of CPace" (ePrint 2021/114); `draft-irtf-cfrg-cpace`; Bourdrez et al., RFC 9807 (OPAQUE, 2025); Jarecki et al., *EUROCRYPT* 2018; RFC 9382 (SPAKE2, Sept. 2023); Taylor, Wu, Mavrogiannopoulos & Perrin, RFC 5054 (2007); Vaudenay, *CRYPTO* 2005; RFC 9497 (2023); RFC 9576–9578 (2024).
- **Groups/CRDT/Sync:** RFC 9420 (2023); Alwen et al., *CRYPTO* 2020; Weidner et al., *CCS* 2021; Keyhive/BeeKEM (2024–2025); Kleppmann, *PaPoC* 2022; Albrecht et al., Matrix E2EE analysis (*IEEE S&P* 2023; verify exact citation online); Shapiro et al., *SSS* 2011; Preguiça, Baquero, Almeida, Fonte & Gonçalves, arXiv:1011.5808 (2010); Almeida et al., *JPDC* 111 (2018); Kulkarni et al., *OPODIS* 2014; Gentle & Kleppmann, *EuroSys* 2025; Hoyte, Negentropy (2023); Meyer, RBSR (2023).
- **Integrity/Transport:** RFC 9162 (2021); C2SP `tlog-checkpoint`/`tlog-witness`; Nikitin et al., PURBs/Padmé, *PoPETs* 2019(4); RFC 9458 (2024); Perrin, Noise rev. 34 (2018); Donenfeld, *NDSS* 2017; RFC 8446; RFC 6455; RFC 9000; RFC 6762/6763; Signal, Sealed Sender (2018); van den Hooff et al., *SOSP* 2015.
- **Storage/CT/Recovery:** Pillai et al., *OSDI* 2014; Zhou et al., *SIGMOD* 2021; Bellare et al., *EUROCRYPT* 2013; Kelsey, *FSE* 2002; Rizzo & Duong (2012); Gluck et al. (2013); Simon et al., *EuroS&P* 2018; Daniel et al., *S&P* 2020; Reparaz et al., *DATE* 2017; Langley, `ctgrind` (2010); BIP-39; SLIP-0039; Connolly, Komlo, Goldberg & Wood, RFC 9591 (2024); Samuel et al., TUF, *CCS* 2010.
- **Agents/Auth:** 1Password Security Design (2021–2023); Hardy, *OSR* 22(4) (1988); Miller, "Robust Composition" (2006); Debenedetti et al., CaMeL, arXiv:2503.18813 (2025); Silver et al., *USENIX Sec* 2014; Li et al., *USENIX Sec* 2014; RFC 8693; RFC 4226/6238; W3C WebAuthn L3; FIDO CTAP 2.1/2.2; FIDO CXP/CXF drafts (2025).