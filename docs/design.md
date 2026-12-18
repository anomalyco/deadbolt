# Deadbolt v2 — design

Deadbolt is a local-first password manager in Rust with signed `DBF2` frames,
epoch-encrypted vault data, a `class = 0` 24-word recovery root, crash-safe
append-only on-disk storage (`deadbolt-pack`), direct iroh sync plus optional
blind HTTP remote sync (`deadbolt-remote`), process-level capability and taint
isolation (`CapTable`, `TaintTable`, `deadbolt broker`, `deadbolt mcp`), and a
zero-KDF read-only pack viewer (`deadbolt-viewer`) for mobile AutoFill
extensions. The browser extension is a full device of its own
(`crates/ext-core` in wasm, [`docs/extension-device.md`](extension-device.md)).

## Keys

1. **Device seed & derived device keys (`crates/core/src/v2/crypto.rs`).** Each
   device generates a 32-byte seed from which domain-separated BLAKE3 KDFs
   derive three distinct keys:
   - `D_sign` (Ed25519): signs `DBF2` frames and join/recovery consents.
   - `D_kem` (X25519): receives wrapped epoch keys (`X25519Wrap`) and sealed
     `outbox/` saves from mobile viewers.
   - `D_net` (Ed25519, distinct from `D_sign`): authenticates the device's iroh
     transport endpoint, keeping vault signing keys out of transport listeners
     and decoupled from network endpoint rotation.
2. **Local device root & unlock slots (`crates/cli/src/disk.rs`).** A random
   256-bit device root seals `device/local-<m>.sealed` (holding the device seed
   and per-vault rollback anchors), each vault's `v/<vault>/local-<m>.sealed`,
   and `device/activity-<k>.log`. The device root is wrapped under
   `Argon2id(passphrase)` in the local state header and optionally in
   `device/biometric.slot` behind a macOS Secure Enclave key for quick unlock with Touch ID or With
   this Mac ([`docs/touch-id.md`](touch-id.md), device-only, never synced). While
   unlocked, the root and seed live in `deadbolt_os::mem::LockedSecret` pages
   locked in RAM and zeroized on drop.
3. **24-word recovery root (`class = 0`).** Each vault has a 256-bit BIP-39
   recovery kit (`RecoverySecret`) whose derived Ed25519/X25519 keys sit at
   `class = 0`, outranking ordinary devices (`class = 1`). Every clean-tip
   epoch wraps its epoch key to the current recovery root so a user who loses
   every device can recover the vault and mint a fresh lineage, and
   `RotateRecovery` lets active devices rotate the recovery root with consent.
   Remote stores never offer password-only recovery: without a hardware HSM
   rate-limiter, remote ciphertext under a human passphrase alone would be
   offline-crackable.

## Signed `DBF2` frames, `X25519Wrap` clean-tip epochs, and back-links

- Every vault event is a canonical, Ed25519-signed `DBF2` frame
  (`crates/core/src/v2/frame.rs`) split across two logs: plaintext-signed
  `Member` frames (`members.log`) and epoch-encrypted `Data` / `Checkpoint`
  frames (`wal-<n>.log`).
- **Epoch encryption & `X25519Wrap`:** `Data` bodies are Padmé-padded
  (`PADME_FLOOR = 256`) and XChaCha20-Poly1305-sealed under `K_data(e)`, derived
  from an `EpochKey` `K_e` (`SUITE_X25519_WRAP`, with `SUITE_XWING_RESERVED`
  reserved for future hybrid PQ). Each `Rotate` or `Create` mints a fresh
  epoch, commits to `K_e` via `commit = KDF("epoch commit", ...)` (preventing
  multi-key AEAD collision attacks), and wraps `K_e` to every current member's
  `D_kem` and the recovery root. Because personal vaults span ~2–10 devices,
  pairwise `X25519Wrap` (`O(n)`) stays coordination-free without MLS's
  total-order requirement or BeeKEM's conflict-tree complexity.
- **Clean-tip epochs & back-links:** removing a device triggers a clean-tip
  epoch rotation so future writes are cryptographically unreadable to the
  removed device even over an untrusted store or relay. Each rotation seals
  encrypted back-links (`K_back(e)`) to predecessor epoch keys so authorized
  members and newly joined devices can decrypt historical frames without
  re-encrypting the log; `Rewrap` frames deliver keys to devices that need them.
- **Equivocation & causal ordering:** `FraudProof` detects a device signing two
  distinct frames at the same `(author, seq)`. Data frames carry delta clocks
  (`DeltaClock`) and fold deterministically (`crates/core/src/v2/fold.rs`) in
  any arrival order without wall-clock or HLC timestamps (which a skewed or
  compromised peer could push into the future to poison LWW merges).

## Membership & recovery-lineage resolver

- Signed `Member` ops (`Create`, `Add` with join consent, `Remove`, `Rotate`,
  `Rewrap`, `RotateRecovery`) form a causal DAG resolved by
  `crates/core/src/v2/membership.rs`.
- The `class = 0` recovery root outranks ordinary devices in conflict
  resolution; among ordinary devices, seniority and recovery-lineage rules
  resolve mutual removals deterministically. Removed keys can never be
  re-added (preventing causal delegation revival).
- `check_parking` parks local writes when the device detects unresolved epochs,
  missing keys (`Error::AwaitingKeys`), or verified fraud, preventing silent
  forks until reconciled.
- **Transport membership gate (`crates/net`):** one check ("is this peer's
  `D_net` a current member?") runs on accept and on dial. When a `Remove`
  arrives, open connections to that device close immediately. On startup,
  membership syncs with reachable peers before serving data. The one
  exception is an *introduction*: a key no held vault names (a member whose
  `Add` this device hasn't received, because its inviter went away first)
  may open one inbound session to present the membership frames behind its
  own `Add`. It is sent nothing but the request, gets its own budget (4 at
  once, 8 then one per 2 s, 10 s, 1 MiB frames, 2 MiB read, 256 frames), and
  the frames commit only if, in a private transaction, they admit a member
  with that key; otherwise nothing it sent is kept.

## On-disk storage (`deadbolt-pack`, W1–W6)

Local persistence lives in `crates/pack` and `crates/cli/src/disk.rs` (no
embedded SQL/B-tree database). Directories are `0700`, files `0600`:

```text
<data>/
  device/
    local-<m>.sealed          device seed + metadata + per-vault rollback anchors
    biometric.slot            device root wrapped under Secure Enclave key + token
    activity-<k>.log          sealed Activity rows (90-day retention)
    LOCK                      single-writer lock
  v/<vault>/
    members.log               Member frames, append-only, never compacted
    gen-<n>.pack              immutable checkpoint pack (matches remote p/<pack_hash>)
    wal-<n>.log               Data and Checkpoint frames after generation n
    blob/<hash>               content-addressed attachments
    local-<m>.sealed          vault-local state (parking memory, remote config)
    outbox/<rand>.wrap        offline saves sealed to D_kem (from deadbolt-viewer)
    LOCK                      single-writer lock; readers never take it
```

Enforced crash rules:
- **W1** create-new, append, and delete only — never rename or overwrite (`Blocks`).
- **W2** the commit point is the fsync of an appended record.
- **W3** reopen from the newest verifying pack, then replay every WAL.
- **W4** a torn trailing record is truncated; earlier corruption fails with `CorruptLog`.
- **W5** compaction writes and syncs the new generation before deleting the old.
- **W6** readers (`VaultReader`, `PackReader`) take no lock.

Local state commits use alternating `local-<m>.sealed` files guarded by a
two-phase rollback anchor.

## Sync: direct iroh & blind HTTP remote (`deadbolt-remote`)

- **Direct iroh sync (`crates/net`):** devices exchange heads and stream
  missing `DBF2` frames (membership before data) over authenticated QUIC
  connections with bounded handshakes (256, 5 s timeout, QUIC Retry), bounded
  authenticated sync slots (32 total, 2 per member, 60 s idle close), and
  one-frame sender scratch.
- **Per-peer push sync (`crates/cli/src/daemon/sync/schedule.rs`):** there
  are no rounds. Each peer has its own schedule and session: a local write,
  or frames received from one peer, makes every other reachable peer due at
  once, and each session commits and forwards the moment it ends, so one
  away device delays only itself. Frames are signed, self-contained and fold
  in any order, so nothing needs batching. A peer that can't be reached backs
  off on its own (2 s doubling to 60 s, ±25% jitter, one session at a time)
  and is retried at once when it opens a session to us or the computer wakes;
  every peer also gets a heads exchange every 60 s (±25%) as anti-entropy.
  A completed session's connection is kept and reused until the peer closes
  it, so a push to an online peer costs one exchange, not a handshake.
  The startup barrier is per peer too: it opens once each member completed
  an exchange or a dial failed (dials get 5 s while it's closed), bounded by
  30 s overall. `deadbolt sync` still dials everyone and reports on each.
- **Welcome:** the inviter's `Add` wraps one epoch key; in the same commit
  it does reader duty (`Rewrap`) for every other epoch that counts, so a
  device joining while concurrent rotations are unresolved can read
  everything the moment its welcome lands.
- **Blind HTTP remote sync (`crates/remote`):** optional four-verb `ObjStore`
  (create-only `PUT`, ranged `GET`, sorted `LIST`, idempotent `DELETE`) over
  S3/R2 (SigV4) or WebDAV. The remote sees only signed/sealed `DBF2` frames and
  immutable `gen-<n>.pack` checkpoints — never plaintext items, field names, or
  keys. Includes a push/pull planner, rollback/withholding/self-rollback
  detection, and store-backed Deadbolt Send.
- **Checkpoints & GC (`crates/core/src/v2/{checkpoint,gc}.rs`):** once WAL bytes
  or frame counts pass compaction thresholds, devices emit signed `Checkpoint`
  frames pointing to immutable `gen-<n>.pack` snapshots and reclaim superseded
  logs after a grace window.
- **Catch-up across interrupted sessions:** sync commits the first complete
  entry immediately, then prefixes of 2, 4, 8, … entries up to batch limits, so
  interrupted sessions on slow links make durable forward progress instead of
  restarting from the same heads on every retry. Admissions and removals are
  pushed to every peer immediately; received data is forwarded to the other
  peers once its stream reaches `DONE`.

## Zero-KDF mobile reader (`deadbolt-viewer`)

`crates/viewer` reads a single `gen-<n>.pack` directly inside memory-constrained
mobile AutoFill extensions using pack-scoped keys (`K_pack`, `K_ix`, never
`K_e` or `D_sign`), and seals offline saves to the host app's `D_kem` into
`outbox/`. `crates/viewer/src/tests/deps.rs` enforces that `argon2`, `tokio`,
`iroh`, `reqwest`, `hyper`, `redb`, `rune`, `wgpu`, and `deadbolt-net` never
enter its dependency graph.

## Items, favorites, and tags

- **Open item types (`crates/core/src/item/schemas.rs`):** `login`, `card`,
  `note`, `ssh`, `identity`, `passkey`, `api`, `database`, `server`, `wifi`,
  `license`, `bank`, `document`, `passport`, `driver-license`, `membership`,
  `crypto`, and `id-document`. Each type defines its known fields, fixed field
  types (`text`, `secret`, `url`, `email`, `otp`, `month`, `date`, `note`,
  `file`), and required fields; items may carry extra typed fields on top.
  Invalid ops are rejected at `Vault::write` and ignored deterministically op by
  op at `Vault::apply`.
- **OTP & passkeys:** `otp` writes validate SHA-1/256/512 6–8 digit TOTP
  secrets (HOTP/Steam refused; older stored values stay readable). `passkey`
  items store synced ES256 PKCS#8 keys with WebAuthn sign counter `0` and
  `BE`/`BS` flags (aligned with FIDO CXF 1.0, since multi-device replicas cannot
  keep a monotonic counter without coordination).

| type | field | field type | required |
|---|---|---|---|
| login | password | secret | |
| | username, sign-in-with (`<= 64` chars), sign-in-account (32-hex id), autofill-recipe (`<= 512` B JSON) | text | |
| | url | url | |
| | otp | otp | |
| | notes | note | |
| card | number (12–19 digits) | secret | yes |
| | expiry | month | |
| | cvv (3–4 digits), pin | secret | |
| | cardholder, brand, billing (identity id) | text | |
| | notes | note | |
| note | notes | secret, multi-line | |
| ssh | private-key | secret, multi-line | yes |
| | public-key, fingerprint, comment | text | |
| | passphrase | secret | |
| | notes | note | |
| identity | honorific, given-name, additional-name, family-name, nickname, organization, job-title | text | |
| | email | email | |
| | phone (E.164 when international), address-line1..3, city, region, postal-code, country (ISO alpha-2) | text | |
| | birthday | date | |
| | national-id, passport, license | secret | |
| | notes | note | |
| passkey | rp-id, credential-id, user-handle | text | yes |
| | private-key | secret | yes |
| | username, display-name | text | |
| | created | date | |
| | notes | note | |
| api | credential | secret | yes |
| | username, type, host, environment | text | |
| | url | url | |
| | expires | date | |
| | notes | note | |
| database | type, host, database, username, port (1–5 digits) | text | |
| | password, connection-string | secret | |
| | notes | note | |
| server | url, admin-console | url | |
| | username | text | |
| | password | secret | |
| | notes | note | |
| wifi | ssid, security | text | |
| | password | secret | |
| | notes | note | |
| license | product, version, licensed-to, order-number | text | |
| | license-key | secret, multi-line | |
| | email | email | |
| | purchased, expires | date | |
| | notes | note | |
| bank | bank, account-holder, routing-number, swift | text | |
| | account-number, iban, pin | secret | |
| | notes | note | |
| document | file | file | yes |
| | notes | note | |
| passport | full-name, type, issuing-country, issuing-authority, nationality, sex, birthplace | text | |
| | number | secret | |
| | birthday, issued, expires | date | |
| | notes | note | |
| driver-license | full-name, class, conditions, state, country, sex, height | text | |
| | number | secret | |
| | address, notes | note | |
| | birthday | date | |
| | expires | month | |
| membership | organization, member-name, phone | text | |
| | member-id, pin | secret | |
| | url | url | |
| | member-since, expires | month | |
| | notes | note | |
| crypto | recovery-phrase | secret, multi-line | |
| | password | secret | |
| | address, network | text | |
| | notes | note | |
| id-document | full-name, type, country | text | |
| | number | secret | |
| | issued, expires | date | |
| | notes | note | |

- **Files (`item::MAX_FILE = 10 MiB`):** `document` holds one file; any item may
  carry extra `file` fields up to 10 MiB combined per item (enforced on create
  and `Vault::write`, skipped on `Vault::apply` so concurrent offline edits stay
  order-independent). File contents travel encrypted inside item entries (no
  separate chunked blob protocol on native logs), leave the daemon only when
  explicitly named in `ItemGet.files` (`deadbolt get -f`, app `Save…`, or
  single-reference `deadbolt inject -o`), and write via atomic `0600` temp-file
  rename.
- **Favorites & nested tags (`crates/core/src/tag.rs`, `crates/core/src/vault/view.rs`):**
  stored as reserved registers outside `Item.fields` (alongside `@name`,
  `@source`, `@password-changed`, and `@ignore/<kind>`) so they never collide
  with user fields or leak into `deadbolt://` references or `send` bundles:
  - `@favorite`: causal boolean register (`Change::Favorite`); concurrent star
    vs. unstar breaks ties deterministically by `(author, seq, frame_id, index)`,
    independently of password or tag edits.
  - `@tag/<folded tag>`: per-tag **add-wins Observed-Remove Set** preserving
    display case (`Work/AWS`), where concurrent `TagAdd` and `TagRemove` keep
    the tag and distinct tags merge without conflict.
  - Tags normalize `/` segments (`MAX_TAG_LEN = 128`, non-empty trimmed
    segments, no leading `#`, `MAX_TAGS = 64` per item enforced at
    `Vault::write` and skipped on `Vault::apply`). `#work` matches `work` and
    `work/*`, `#"Tax 2026"` or `#tax-2026` matches spaces, and `is:favorite`
    filters stars. Favorites sort first across CLI, app, quick panel, forms,
    passkeys, and equal-closeness autofill matches.
- **Labels & lookup:** `name` is an optional non-unique label; unnamed items
  derive labels from their non-secret identifying fields. Lookup ANDs
  case-insensitive query words across non-secret identifying fields, tags, and
  hex ID prefixes, streaming one item at a time without materializing every
  secret.

## CLI & daemon control protocol

- **Protocol version:** `DAEMON_PROTOCOL_VERSION = 38`
  (`crates/proto/src/lib.rs`). `status` and `stop` stay version-independent so
  `deadbolt_client::ensure_running` cleanly stops an older daemon and starts its
  own binary, while refusing a newer daemon. Legacy `deadbolt agent` /
  `agent.sock` links forward to `daemon.sock` (`crates/cli/src/daemon/legacy.rs`).
- **Agent-first CLI:** works from flags, `DEADBOLT_PASSPHRASE`, and stdin
  (`field=-`, `--passphrase-stdin`), prompting only on an interactive TTY.
- **Imports (`deadbolt import [FILE] [--by-vault] [--key-file] [--dry-run]`):**
  imports 1Password `.1pux`/`.csv`, Apple Passwords `.csv`, Bitwarden `.json`,
  KeePass `.kdbx` (Passbolt's export included; the daemon opens it with its own
  passphrase or key file), and generic CSVs. Carries attachments (`<= 10 MiB`),
  `sign-in-with` links,
  `@password-changed` dates, favorites, and tags/folders; records hidden
  `@source` registers (`1password/<account>/<vault>/<item>` and
  `<updatedAt>:<digest>:import`) so re-importing a newer `.1pux` updates
  unedited items in place (preserving IDs and `sign-in-account` links) while
  keeping locally edited items with a warning. `--by-vault` maps each 1Password
  vault to a matching or newly created Deadbolt vault.
- **TOTP (`deadbolt code`):** computed inside the daemon (`ItemCode`) without
  extending `unlock_timeout` or exposing OTP secrets unless `show --reveal` or
  `get -f` explicitly requests them.
- **Subsystems:** one-time shares (`deadbolt send` / `receive`,
  [`docs/send.md`](send.md)); command secret injection
  (`deadbolt run`, `inject`, `read`, [`docs/secrets.md`](secrets.md)); secret
  brokering (`deadbolt run --broker`, [`docs/broker.md`](broker.md)); browser &
  macOS AutoFill ([`docs/autofill.md`](autofill.md),
  [`docs/autofill-protocol.md`](autofill-protocol.md)); and password health
  (`deadbolt health`, [`docs/password-health.md`](password-health.md)).

## Callers (threat model)

**While unlocked, any process running as this OS user can read the vault. Lock
it (or rely on `unlock_timeout`) when away.**

- `daemon.sock` is `0600` user-only, matching the unlocked-session model of
  `op`, `pass` + `gpg-agent`, or an unlocked OS keychain. Protection at rest
  comes from Argon2id sealing, `unlock_timeout`, sleep/screen-lock locking, and
  quick unlock (`docs/touch-id.md`). With this Mac (`unlock_method =
  "device-session"`) trusts the Mac's own console login until `passphrase_after`
  or reboot; with Touch ID (`unlock_method = "touch-id"`), every caller also
  needs Touch ID for browser card numbers/CVVs, SSH key export, passkey
  deletion, and `UV` passkey ceremonies.
- **Caller identity & Activity (`crates/cli/src/daemon/caller.rs`):** labels
  every request in `deadbolt activity` (item/field names only, never values,
  90-day sealed retention) and gates internal app/browser-host/macOS-AutoFill
  commands by code signature on macOS.
- **Browser profiles (`crates/cli/src/daemon/browser.rs`, `docs/autofill.md`):**
  the browser host gets vault data only for a browser profile the person
  connected once with Touch ID or the app's approval card, named by an
  install secret the extension keeps; the daemon stores only its keyed hash.
- **Process taint & capabilities (`TaintTable` / `CapTable`):** `deadbolt run`
  registers its `(pid, start_time)` in `crates/cli/src/daemon/taint.rs` before
  spawning its child; descendants are pinned to that run's `CapTable` capability
  (none by default) and denied ambient vault reads, unlocks, or prompts.
  `deadbolt ask` requests explicit Quick Panel approval when an agent needs a
  scoped capability.
- **Secret brokering (`deadbolt run --broker` and `deadbolt ask`, `docs/broker.md`):**
  `deadbolt ask` prompts in the Quick Panel before each use (unless covered by
  `auto_approve_vaults` or a 15-minute lease). Both inject placeholder tokens
  and a loopback proxy URL while a hardened `deadbolt broker` process
  (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) swaps real credentials into allowed
  HTTP/SigV4 routes.
- **Metadata-only MCP (`deadbolt mcp`):** exposes value-free `deadbolt_status`,
  `deadbolt_list_vaults`, `deadbolt_list_items`, `deadbolt_health_summary`, and
  `deadbolt_ask` tools over stdio (including stateless `2026-07-28`
  `server/discover` pooling).

## Pairing (`deadbolt/pair/4`)

One direction, one action per device: the device already in the vault shows a
code (and a QR code for phones), the new device enters it, and that is the
whole approval.

```text
member$ deadbolt devices add
Code: violin-garden-tiger-lamp
On the new device, run: deadbolt join violin-garden-tiger-lamp
✓ beta joined personal

new$ deadbolt join violin-garden-tiger-lamp
✓ joined "personal" from alpha
```

- **Four-word code (44 bits):** drawn from BIP-39's 2,048-word English list
  (`crates/net/src/words.txt`) via OS CSPRNG; valid once for 5 minutes, and
  ended when its sheet (or `devices add`) closes. With one online guess per
  code, 44 bits leave no room to guess; there is no confirmation step after.
- **Rendezvous (`crates/net/src/rendezvous.rs`):** derives an Ed25519 key via
  Argon2id (64 MiB, 6 passes, salt `"deadbolt/pair/4 rendezvous"` + 6-hour UTC
  bucket; resolver checks current, preceding, and following buckets) and
  publishes a signed pkarr record with no public nameplate. The member listens;
  the new device resolves the record and dials. Four words + 6-hour
  buckets bound offline precomputation while tolerating boundary crossings.
- **SPAKE2 + TLS exporter (`crates/net/src/pair.rs`):** over authenticated iroh
  QUIC, both peers bind `K = HMAC-SHA256(SPAKE2, "deadbolt/pair/4" || listener
  || dialer || TLS exporter)` and exchange key confirmations before any vault
  metadata or join consent flows. One failed PAKE confirmation burns the code
  loudly (`2^-44` online guess chance). The member admits the device that
  proved the code at once and records it in Activity (`device-add`).
- **Welcome & passphrase last (`crates/cli/src/daemon/pairing.rs`,
  `crates/ext-core/src/pair.rs`):** the joiner verifies the streamed genesis and frames in memory before prompting for a new
  device passphrase and persisting to disk; interrupted joins after `Add` can
  complete on retry without a duplicate `Add`. The mobile core does the same
  for a phone that isn't set up (`crates/mobile/src/net/pending.rs`,
  `MobilePendingJoin`): a fresh key pairs on a node that refuses all sync
  (four words or a `dbjoin1:` invite), and `finish` creates the store on that
  key once the passphrase is chosen. So does the browser extension (`Fresh`).

## Removing a device

Signing `Remove(B)` rotates to a fresh clean-tip epoch wrapped only to remaining
members and the `class = 0` recovery root, closing open connections and blocking
future sync from `B`. Because revocation cannot erase secrets `B` already
decrypted before removal, rotate passwords `B` had access to.

A device can leave on its own (`deadbolt vault leave`, Settings' Leave vault):
it signs `Remove(self)`, hands it to another member in a sync round (it relays
only its own frames once removed), then deletes the vault locally. An epoch a
removed device minted is never a clean tip (E4), so the next member to write
rotates past the key its removal minted. With no member reachable, `--force`
deletes locally without the hand-off. The local delete drops the vault's
rollback anchor first, then renames `v/<vault>/` aside in one step (the commit
point) and clears it, again at the next unlock after a crash. A vault this
device alone is in is deleted outright, once confirmed.
