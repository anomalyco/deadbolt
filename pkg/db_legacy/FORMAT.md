# Deadbolt legacy (Rust, tag `rust-final`) on-disk format, as a read-only reader needs it

Source: worktree `deadbolt-rust-final` (HEAD `c67d347f`, tag `rust-final`). Every `path:line`
below is relative to that worktree. This document describes what a **read-only** importer
(written in Blood, in `pkg/db_legacy`) has to parse, decrypt and fold to recover a user's
items. It does not describe how to write anything.

Conventions used below:

- `‖` means concatenation. `u32be`/`u64be` are big-endian unsigned integers; `u32le` is little-endian.
- `KDF(ctx, a ‖ b ‖ …)` is `BLAKE3::derive_key(context = ctx, key_material = a ‖ b ‖ …)`, i.e.
  `blake3::Hasher::new_derive_key(ctx)` fed each part in order with **no** length prefixes
  (`crates/core/src/v2/crypto.rs:80-92`, `crates/pack/src/crypto.rs:24-30`).
- `KEYED(k, m)` is `BLAKE3::keyed_hash(k, m)`; `H(m)` is unkeyed BLAKE3-256.
- `XC(k, nonce24, aad, pt)` is XChaCha20-Poly1305 (24-byte nonce, 16-byte tag appended to the
  ciphertext). Every AEAD in this format is XChaCha20-Poly1305.
- "string" on the v2 wire always means `u32be byte_len ‖ UTF-8 bytes` (`crates/core/src/v2/wire.rs:102-123, 217-225`).
- "count" always means `u32be n` (`crates/core/src/v2/wire.rs:86-100, 174-194`).
- Ids: `DeviceId` = 32-byte Ed25519 public key; `VaultId`, `FrameId`, `EpochId` = 32 bytes;
  `ItemId` = 16 bytes. All print as lowercase hex (`crates/core/src/id.rs:7-30, 72-76`).
- Decoders in the Rust code are **strict and canonical**: every sorted list must be strictly
  ascending (byte-wise lexicographic on the encoded key), trailing bytes are an error
  (`crates/core/src/v2/wire.rs:227-245`). A reader may be lenient, but anything it accepts that
  Rust would reject is a frame Rust ignored, so being strict is the safer way to match.

---------------------------------------------------------------------------------------------

## 0. Big picture

```
<data>/                                   (see §15 for <data> per platform)
  device/                                 the device's own state (DeviceRoot-sealed)
    local-<m>.sealed                      passphrase slot + seed + device meta  (§3, §4)
    biometric.slot | biometric-<n>.slot   optional quick-unlock slot           (§4.3)
    LOCK
  v/<vault id hex, 64 chars>/             one dir per vault
    members.log                           DBLG log of Member frames (plaintext bodies)  (§2, §6)
    wal-<n>.log                           DBLG logs of Data + Checkpoint frames (sealed) (§2, §6)
    gen-<n>.pack                          DBPK checkpoint pack (sealed)                  (§12)
    local-<m>.sealed                      per-vault meta (no seed)                       (§3)
    activity-<k>.log                      local activity rows (optional, not needed)
    outbox/<hex16>.wrap                   iOS-extension saves sealed to the app (optional)
    blob/<hex64>                          reserved for attachments; never written     (§14.6)
    LOCK
```

Unlock chain for a reader that knows the passphrase:

```
passphrase --Argon2id(slot KdfHeader)--> slot key --XC open--> DeviceRoot (32 B)
DeviceRoot --KDF("deadbolt/v2 local seal")--> K_seal --XC open--> device body = seed32 ‖ meta
seed --KDF("deadbolt/v2 device kem")--> X25519 secret (D_kem)
seed --KDF("deadbolt/v2 device sign")--> Ed25519 secret → DeviceId (my id)
members.log → Member frames → epoch graph → unwrap wraps addressed to my DeviceId with D_kem
            → verify commit → walk back-links → K_e for every reachable epoch
wal-*.log   → Data/Checkpoint frames → open with K_data(K_e) → Padmé unpad → payloads
fold (optionally on top of gen-<n>.pack opened with K_pack(K_e of the pack's epoch))
           → registers → items
```

---------------------------------------------------------------------------------------------

## 1. Crypto primitives

| Use | Primitive | Cite |
|---|---|---|
| Passphrase KDF | Argon2id v0x13, params from the slot header, 32-byte output | `crates/cli/src/disk/kdf.rs:64-144` |
| All AEAD | XChaCha20-Poly1305, 24 B nonce, 16 B tag | `crates/core/src/v2/crypto.rs:488-528`, `crates/pack/src/crypto.rs` |
| All KDFs / ids | BLAKE3 `derive_key` | `crates/core/src/v2/crypto.rs:32-48, 80-100` |
| MACs / hashes | BLAKE3 keyed / unkeyed | `crates/core/src/v2/state.rs:493-497`, `crates/pack/src/crypto.rs:32-40` |
| Signatures | Ed25519, `verify_strict` | `crates/core/src/v2/crypto.rs:434-441` |
| Key wrap | X25519 + BLAKE3 KDF + XChaCha20-Poly1305 with all-zero nonce ("X25519Wrap", suite 1) | `crates/core/src/v2/crypto.rs:576-700` |
| Padding | Padmé with a 256-byte floor | `crates/core/src/v2/crypto.rs:702-755` |

### 1.1 KDF contexts (complete list a reader needs)

```
"deadbolt/v2 vault id"          VaultId = KDF(ctx, creator_device_id ‖ nonce32)               crypto.rs:33,94-96
"deadbolt/v2 frame id"          FrameId = KDF(ctx, hdr145 ‖ H(body))                         crypto.rs:34,99-100
"deadbolt/v2 device sign"       Ed25519 secret seed = KDF(ctx, seed32)                        crypto.rs:37,286
"deadbolt/v2 device kem"        X25519 secret       = KDF(ctx, seed32)                        crypto.rs:38,287
"deadbolt/v2 device net"        transport key       = KDF(ctx, seed32)   (not needed)         crypto.rs:39,288
"deadbolt/v2 recovery sign"     recovery Ed25519    = KDF(ctx, recovery_secret)               crypto.rs:35,240
"deadbolt/v2 recovery kem"      recovery X25519     = KDF(ctx, recovery_secret)               crypto.rs:36,246
"deadbolt/v2 epoch data"        K_data  = KDF(ctx, K_e ‖ vault ‖ epoch_id)                    crypto.rs:369-375
"deadbolt/v2 epoch back"        K_back  = KDF(ctx, K_e ‖ vault ‖ author ‖ u64be seq)          crypto.rs:377-392
"deadbolt/v2 epoch state"       K_mac   = KDF(ctx, K_e ‖ vault ‖ epoch_id)                    crypto.rs:394-400
"deadbolt/v2 epoch commit"      commit  = KDF(ctx, K_e ‖ vault ‖ author ‖ u64be seq)          crypto.rs:402-425
"deadbolt/v2 x25519 wrap"       wrap_key= KDF(ctx, dh ‖ pk_e ‖ pk_r ‖ u16be info_len ‖ info)  crypto.rs:576-593
"deadbolt/v2 recovery wrap kem" deterministic sk_e for recovery wraps (writers only)          crypto.rs:614-636
"deadbolt/v2 epoch pack"        K_pack  = KDF(ctx, K_e ‖ vault ‖ epoch_id ‖ PackId)           crates/pack/src/pack.rs:157-170
"deadbolt/v2 epoch index"       K_ix    = KDF(ctx, K_e ‖ vault ‖ epoch_id ‖ PackId)           crates/pack/src/pack.rs:157-170
"deadbolt/v2 local seal"        K_seal  = KDF(ctx, DeviceRoot)                                crates/pack/src/local.rs:170
"deadbolt/v2 local mac"         K_lmac  = KDF(ctx, DeviceRoot)                                crates/pack/src/local.rs:171
"deadbolt/v2 device push registration v1"  push record ItemId (XOF, 16 B)                    crates/core/src/vault/push.rs:54-61
```

The `(author, seq)` in commit/back is the minting Member frame's header author/seq, **not**
the EpochId (`crypto.rs:377-381`).

Ed25519 key from seed: `SigningKey::from_bytes(KDF("deadbolt/v2 device sign", seed))`
(`crypto.rs:192, 286`); the public key is the DeviceId. X25519 secret is
`StaticSecret::from(KDF("deadbolt/v2 device kem", seed))` (standard clamping on use)
(`crypto.rs:151, 287`).

### 1.2 Padmé (needed to read every Data/Checkpoint frame)

`crates/core/src/v2/crypto.rs:702-755`, `PADME_FLOOR = 256`:

```
padded_len(n):                      # n = plaintext length
  raw = n + 4
  if raw <= 256: return 256
  e = floor(log2(raw)); s = floor(log2(e)) + 1
  mask = (1 << (e - s)) - 1
  return (raw + mask) & ~mask

pad(pt)   = u32be(len(pt)) ‖ pt ‖ 0x00 * (padded_len(len(pt)) - 4 - len(pt))

unpad(p):
  require len(p) >= 256
  n = u32be(p[0..4]); require len(p) == padded_len(n)
  require 4 + n <= len(p) and all p[4+n..] == 0
  return p[4 .. 4+n]
```

---------------------------------------------------------------------------------------------

## 2. DBLG append-only logs (`members.log`, `wal-<n>.log`, `activity-<k>.log`)

`crates/pack/src/log.rs:1-55`

```
record = magic[8] ‖ len u32le ‖ payload[len] ‖ chk[8]
magic  = "DBLG" 0x02 0x00 0x00 0x00
chk    = H(magic ‖ len_le4 ‖ payload)[0..8]
len   <= MAX_RECORD = 16 MiB + 209                       (log.rs:28-31)
```

Note the **little-endian** length here; everything else on the v2 wire is big-endian.

Reading (`log.rs:141-187`, simplified for a read-only reader):

```
at = 0; records = []
while at < len(file):
  if file[at..at+8] == magic and len fits and chk matches: records += payload; at = end; continue
  # Rust: if valid records follow the bad one -> CorruptLog (file quarantined);
  #       otherwise it is a torn, unacknowledged tail -> stop.
  stop (warn if any later offset starts a valid chain)
```

Each payload in `members.log` and `wal-*.log` is exactly one wire DBF2 frame (§5).
`members.log` holds Member frames; `wal-*.log` holds Data and Checkpoint frames
(`crates/pack/src/vault_dir.rs:157, 497-511`).

Which WALs to read: **all** `wal-<n>.log` in the dir, ascending `n` (`vault_dir.rs:436-441,
504-511`). Local compaction copies every WAL frame into the new WAL ("this device keeps its
whole history, and only a remote collects behind a checkpoint", `crates/cli/src/disk/packs.rs:6-7`).
Duplicate frames (same FrameId) are harmless: every fold dedups by id.

File-name numbers are canonical decimal without leading zeros (`crates/pack/src/names.rs:24-67`):
`gen-<n>.pack`, `wal-<n>.log`, `local-<m>.sealed`, `activity-<k>.log`.

---------------------------------------------------------------------------------------------

## 3. DBLS local state files (`local-<m>.sealed`)

`crates/pack/src/local.rs:4-9, 47-48, 165-224`

```
file = "DBLS" 02 00 00 00            (8)
     ‖ m        u64be               (commit number, first commit is 1)
     ‖ prev_mac [24]                (zero for m = 1)
     ‖ slots_len u32be ‖ slots[slots_len]          (plaintext key slots)
     ‖ sealed_len u32be ‖ sealed[sealed_len]
sealed = nonce[24] ‖ ct ‖ tag[16]
body   = XC_open(K_seal, nonce, aad, ct‖tag)
aad    = "deadbolt/v2 local\0" ‖ vault[32] ‖ u64be m ‖ prev_mac[24] ‖ slots
K_seal = KDF("deadbolt/v2 local seal", DeviceRoot)
K_lmac = KDF("deadbolt/v2 local mac",  DeviceRoot)
cur_mac = KEYED(K_lmac, whole file)[0..24]      (chains to the next file's prev_mac)
```

- `vault` in the AAD is the 32 zero bytes for `device/` (`crates/cli/src/disk.rs:123-124`) and
  the real VaultId for `v/<id>/local-*.sealed`.
- Pick the **highest `m` whose body decrypts**; lower ones are normally deleted, and torn ones
  fail to parse/decrypt (`local.rs:14-29`).
- The OS-keystore rollback anchor (`anchor/<vault>` meta + `RollbackToken`) only guards against
  rollback. A reader can skip it.
- Vault `local-*.sealed` files are sealed with the **same DeviceRoot** (`disk.rs:557`). Their
  slots are empty and their body is just `meta` (no seed).

### 3.1 Meta encoding (body of both kinds)

`crates/cli/src/disk.rs:143-175`

```
meta = count u32be ‖ { name_len u16be ‖ name ‖ val_len u32be ‖ val } * count   (sorted by name)
device body = seed[32] ‖ meta                (disk.rs:335-340)
vault  body = meta
```

Device-wide meta keys (informational): `anchor/<vault hex>` (rollback token, `disk.rs:410-412`),
`cli/device-name`, `cli/default-vault`, `cli/peers` (`crates/engine/src/state.rs:22-24`),
`cli/autofill-filled`, `cli/browser-profiles`, `cli/hibp-cache`, `cli/site-breaches`,
`cli/migrated-kits`, `cli/win-hello-anchor`.
A name `vault/<hex>/<rest>` is stored in that vault's own local file under `<rest>`
(`disk.rs:489-504`). Per-vault keys: `remote`, `anchor`, `proofs` (`crates/engine/src/recovery.rs:17-18`),
`removed` (`crates/engine/src/state.rs:26-27`); mobile adds `outbox_applied`,
`outbox_quarantined`, `self_rolled_back`. **None of these are needed to read items.**
`cli/default-vault` may help choose which vault to import first.

---------------------------------------------------------------------------------------------

## 4. Device unlock

### 4.1 Passphrase slot (desktop, Android, iOS, extension all identical)

`device/local-<m>.sealed` `slots` field (`crates/cli/src/disk.rs:125-126, 177-202`;
mobile `crates/mobile/src/store/kdf.rs:13-14`):

```
slots      = 0x01 (SLOT_PASSPHRASE) ‖ KdfHeader[29] ‖ sealed_root
KdfHeader  = alg u8 (=1: Argon2id v0x13) ‖ m_cost_kib u32le ‖ t_cost u32le ‖ p_cost u32le ‖ salt[16]
                                                                  (crates/cli/src/disk/kdf.rs:64-118)
slot_key   = Argon2id(password = passphrase bytes, salt, m, t, p, out = 32)  (kdf.rs:120-144)
sealed_root= nonce[24] ‖ ct[32] ‖ tag[16]                                   (kdf.rs:159-176)
DeviceRoot = XC_open(slot_key, nonce, aad = "deadbolt/v2 passphrase slot" ‖ KdfHeader, ct‖tag)
```

Defaults are `m = 65536 KiB, t = 3, p = 1`, but **always use the header's values**. Passphrase
bytes are the UTF-8 string as typed. No normalization is applied anywhere in this path.

### 4.2 Device keys

```
seed    = device body[0..32]
my_id   = Ed25519 public key of SigningKey(KDF("deadbolt/v2 device sign", seed))
my_kem  = X25519 StaticSecret(KDF("deadbolt/v2 device kem", seed))
```

`crates/core/src/v2/crypto.rs:280-292`

### 4.3 Quick-unlock slots (cannot be used by an importer)

- Desktop `device/biometric.slot` = `token_len u32be ‖ token ‖ nonce24 ‖ ct ‖ tag`, opened with a
  key the Secure Enclave or Windows Hello releases, under aad `"deadbolt/v2 biometric slot" ‖ token`
  (`crates/cli/src/disk.rs:122, 127, 204-216`). The hardware key cannot be exported, so an
  importer must use the passphrase.
- Mobile uses `device/biometric-<n>.slot` (magic `"DBBIO01\0"`, same AAD) and wraps the root under
  a random key kept in the iOS Keychain or Android Keystore
  (`crates/mobile/src/store/biometric.rs:1-32`, `crates/mobile/src/store/kdf.rs:15, 190-242`).

---------------------------------------------------------------------------------------------

## 5. DBF2 frames

`crates/core/src/v2/frame.rs:22-49, 98-122, 124-199, 286-330, 495-520`

### 5.1 Header (145 bytes, big-endian)

```
off  len  field
  0    4  magic "DBF2"
  4    1  kind: 0 Member | 1 Data | 2 Checkpoint
  5   32  vault
 37   32  author (DeviceId, Ed25519 pk)
 69    8  seq u64be           per-author, per-log (Member log and Data log counted separately)
 77   32  prev FrameId        zero iff seq == 0
109   32  epoch EpochId       zero for Member, non-zero for Data/Checkpoint
141    4  body_len u32be      <= 16 MiB
```

Validation (`frame.rs:169-198`): `seq==0 ⇔ prev==0`; Member ⇒ epoch zero; Data/Checkpoint ⇒
epoch non-zero; body_len ≤ 16 MiB. The **log** of a frame is Member for kind 0 and Data for kinds 1
and 2 (`frame.rs:116-121`). Data and Checkpoint frames of one author share one seq/prev chain.

### 5.2 Wire, signature, id

```
wire      = hdr[145] ‖ body[body_len] ‖ sig[64]          (exact length; frame.rs:286-312)
body_hash = H(body)
sig_msg   = "deadbolt/v2 frame\0" ‖ hdr[145] ‖ body_hash  (195 bytes; frame.rs:512-520)
verify    = Ed25519 verify_strict(author, sig_msg, sig)   (frame.rs:316-323)
FrameId   = KDF("deadbolt/v2 frame id", hdr ‖ body_hash)  (crypto.rs:99-100; frame.rs:482)
EpochId   = FrameId of the Member frame that carries the Rotate minting it (epoch.rs:189)
```

The signature covers the header and the hash of the whole body (ciphertext for sealed frames).
**Verification can be skipped** by a trusted importer of the user's own disk: frames were verified
before being written. FrameId must still be computed, because ids, `prev` links, deps, mheads and
epochs all refer to it.

### 5.3 Sealed bodies (Data and Checkpoint)

`crates/core/src/v2/frame.rs:388-410, 494-509`

```
body   = nonce[24] ‖ ct ‖ tag[16]              (min length 24 + 256 + 16)
K_data = KDF("deadbolt/v2 epoch data", K_e ‖ hdr.vault ‖ hdr.epoch)
padded = XC_open(K_data, nonce, aad = hdr[145] (exact header bytes), ct‖tag)
pt     = padme_unpad(padded)
kind 1 → DataPayload (§9.1), kind 2 → CheckpointPayload (§9.3)
```

Member bodies are **plaintext** (§6).

---------------------------------------------------------------------------------------------

## 6. Member body (plaintext)

`crates/core/src/v2/codec.rs:204-295, 316-459`. All integers are big-endian.

```
MemberBody =
    deps:   count u32be (<= 4096) ‖ FrameId[32] * n        strictly ascending
  ‖ op?:    u8 0 | (u8 1 ‖ MemberOp)
  ‖ rotate?: u8 0 | (u8 1 ‖ Rotate)

MemberOp =
  0 Create        nonce[32] ‖ recovery_kem[32]
  1 Add           device[32] ‖ kem[32] ‖ net[32] ‖ consent_sig[64] ‖ net_proof_sig[64]
                  ‖ rewrap?: u8 0 | (u8 1 ‖ Rewrap)
  2 Remove        device[32]
                  ‖ last_seen_seq?: u8 0 | (u8 1 ‖ u64be)
                  ‖ pinned_data?:   u8 0 | (u8 1 ‖ FrameId[32])
                  ‖ pinned_member?: u8 0 | (u8 1 ‖ u64be seq ‖ FrameId[32])
  3 RotateRecovery new[32] ‖ new_kem[32] ‖ consent_sig[64]
                  ‖ pinned_prev_member?: u8 0 | (u8 1 ‖ u64be ‖ FrameId[32])
  4 Rewrap        Rewrap

Rewrap = target_epoch[32] ‖ suite u8 ‖ count u32be (<=256) ‖ (recipient[32] ‖ wrap[80]) * n   recipients ascending
Rotate = suite u8
       ‖ parents: count (<=256) ‖ EpochId[32]*n                      ascending
       ‖ commit[32]
       ‖ back:    count (<=256) ‖ (parent EpochId[32] ‖ backlink[72])*n   ascending by parent
       ‖ wraps:   count (<=256) ‖ (recipient[32] ‖ wrap[80])*n        ascending by recipient
```

`suite` must be 1 (X25519Wrap; `crypto.rs:17`). Anything else does not unwrap.
`validate_member_body` (`codec.rs:457`) also enforces structural rules (for example, genesis
shape). A reader can rely on the frame having been written by a validating writer.

Genesis (`crates/core/src/v2/membership.rs:1042-1056`, `crates/core/src/v2/builder.rs:180-219`):
`seq == 0`, `prev == 0`, `deps == []`, op = Create, rotate present and wrapping to the author,
and `KDF("deadbolt/v2 vault id", author ‖ nonce) == vault`. The genesis author is the **recovery
root** `R_0`, not a device.

---------------------------------------------------------------------------------------------

## 7. Epoch keys

### 7.1 Wraps (80 bytes)

`crates/core/src/v2/crypto.rs:564-700`, `crates/core/src/v2/builder.rs:23-42`

```
wrap   = pk_e[32] ‖ ct[32] ‖ tag[16]
info   = "deadbolt/v2 wrap"(16 ASCII bytes, no NUL) ‖ vault ‖ offer_author ‖ u64be offer_seq ‖ recipient   (120 B)
           offer_author/offer_seq = header of the Member frame that CARRIES the wrap
dh     = X25519(my_kem_secret, pk_e)    # reject an all-zero (non-contributory) result
key    = KDF("deadbolt/v2 x25519 wrap", dh ‖ pk_e ‖ my_kem_public ‖ u16be(120) ‖ info)
aad    = Rotate wrap:            hdr[145] of the carrying frame
         Rewrap / Add.rewrap:    hdr[145] of the carrying frame ‖ target_epoch[32]   (177 B)
K_e    = XC_open(key, nonce = 24 zero bytes, aad, ct‖tag)      # 32 bytes
```

### 7.2 Commit check (always do it)

```
info(epoch) = the minting frame's (author, seq, rotate.commit)
accept K_e  iff KDF("deadbolt/v2 epoch commit", K_e ‖ vault ‖ author ‖ u64be seq) == commit
```

`crates/core/src/v2/crypto.rs:402-425`, `crates/core/src/v2/epoch.rs:250-255`

### 7.3 Back-links (72 bytes)

```
backlink = nonce[24] ‖ ct[32] ‖ tag[16]
K_back   = KDF("deadbolt/v2 epoch back", K_child ‖ vault ‖ child.author ‖ u64be child.seq)
aad      = child minting hdr[145] ‖ parent_epoch[32]
K_parent = XC_open(K_back, nonce, aad, ct‖tag)   then verify parent's commit (§7.2)
```

`crates/core/src/v2/crypto.rs:530-562`, `crates/core/src/v2/epoch.rs:362-383`

### 7.4 Unlock algorithm

`crates/core/src/v2/epoch.rs:171-248, 259-360`

```
build_epoch_graph(member_frames, resolved):
  for each Member frame F with body.rotate = R:
     E = EpochId(F.id)
     epochs[E] = {author: F.author, seq: F.seq, hdr: F.hdr, commit: R.commit,
                  parents: R.parents, back: R.back, suite: R.suite,
                  authorized: F.id ∈ resolved.authorized_frames,
                  offers: {recipient: [(F, R.suite, wrap, is_rewrap=false)] for (recipient,wrap) in R.wraps}}
  for each Member frame F with F.id ∈ resolved.authorized_frames:      # ONLY authorized frames
     rw = op.Rewrap  or  op.Add.rewrap
     if rw and rw.target_epoch ∈ epochs:
        epochs[rw.target_epoch].offers[recipient] += (F, rw.suite, wrap, is_rewrap=true)

unlock(my_id, my_kem):
  keyring = {}
  for E, info in epochs (any order):
     for offer in info.offers.get(my_id, []):          # in insertion order: rotate wrap first
        aad = offer.is_rewrap ? offer.hdr ‖ E : offer.hdr
        k = unwrap(offer.suite, my_kem, wrap_info(vault, offer.author, offer.seq, my_id), aad, offer.wrap)
        if k ok and commit(E) verifies: keyring[E] = k; break
  # back-links: BFS from every held key
  queue = keys(keyring); visited = {}
  while queue: E = pop
     for (P, link) in epochs[E].back:
        k = open_back(E, keyring[E], P, link); if ok and commit(P) verifies and P ∉ keyring:
           keyring[P] = k; queue.push(P)
  return keyring
```

Notes:

- Rotate wraps count whether or not the frame is authorized. Rewrap offers count only from
  authorized frames (`epoch.rs:218-221`). **Reader shortcut:** accept a Rewrap offer from any
  frame as long as the unwrapped key passes the commit check. That is safe for confidentiality
  (the commit proves it is the right key), but it may give you keys for epochs the membership
  does not authorize. Data under those epochs never counts (§10.1), so the fold is still correct
  as long as you use `is_authorized_epoch` from the resolver, or (shortcut) only keys reachable
  from a properly unwrapped key.
- `unlock_back_links` without KEM (`epoch.rs:271-278`) exists for writers; a reader always has the KEM.
- A recovery-kit reader would do the same with `recipient = recovery root id` and the recovery
  X25519 secret (§1.1).

### 7.5 Current / write epoch (clean tip) — informational for a reader

`crates/core/src/v2/epoch.rs:428-523`

```
authorized_tips = { E authorized : no authorized epoch lists E as a parent }
clean_tips      = [ E ∈ authorized_tips : E.author ∉ resolved.removed
                                     and keys(E.offers) ⊆ resolved.devices ∪ {active_recovery} ]
write epoch     = clean_tips[0] (BTreeMap order = ascending EpochId) if held, else AwaitingRewrap / MintRotate
```

A reader only needs the keyring; the write epoch is only for writers. Packs are sealed under the
epoch named in the pack header (§12), which may be any epoch the device holds.

---------------------------------------------------------------------------------------------

## 8. Membership resolution

`crates/core/src/v2/membership.rs:20-163, 206-478, 481-1079`, `crates/core/src/v2/dag.rs:40-176`,
`crates/core/src/v2/membership/pins.rs`, `crates/core/src/v2/fraud.rs:163-191`

Inputs: every Member frame (from `members.log`) **and every Data/Checkpoint frame** (for fork
detection only), plus fraud proofs. Fraud proofs are **not stored locally**: they come from the
remote (`crates/cli/src/daemon/remote/sync.rs`), so a reader relies on the implicit detection
below.

Outputs a reader needs (`membership.rs:20-66`):

```
devices              set of active ordinary DeviceIds
active_recovery      Option<DeviceId>
removed              map DeviceId → Option<u64> (highest data seq that still counts; None = none)
authorized_frames    set of Member FrameIds that count (→ is_authorized_epoch)
data_fork_seq        map DeviceId → u64 (data stream cut)
member_fork_seq      map DeviceId → u64
pinned_data          map DeviceId → (seq, FrameId)
dag_frames           placed Member frame ids
fork_descendants     map FrameId → set<DeviceId>
nets, kem_keys       (not needed to read)
```

### 8.1 Fork detection (implicit fraud proofs)

```
for each frame F (all kinds): slot = (vault, log_kind(F.kind), F.author, F.seq)
   by_slot[slot] += F.id
raw_member_forks[author] ∪= {seq}   for every Member slot with ≥ 2 distinct ids
raw_data_forks[author]   ∪= {seq}   for every Data slot with ≥ 2 distinct ids
```

(`fraud.rs:165-191`, `membership.rs:231-266`)

**For a normal single-user vault there are no forks.** The code paths for `raw_member_forks ≠ ∅`
(pins, voiding, `apply_voids`, `collect_member_pins`; `membership.rs:301-322`,
`membership/pins.rs`) are complex. The minimal reader plan (§17) is to **detect them and refuse or
warn**, not to port them.

### 8.2 DAG placement (`dag.rs:60-152`)

```
parents(F) = F.body.deps ∪ ({F.prev} if F.seq > 0)
continues_own_log(F) = F.seq == 0 or (frames[F.prev].author == F.author and frames[F.prev].seq + 1 == F.seq)
repeat until no progress:
   for F (Member, ascending FrameId) not yet placed, continues_own_log(F), all parents placed:
       depth[F] = max(depth[p] + 1 for p in parents) (0 if none); place F
nodes = placed frames sorted by (depth, FrameId); index i
past[i] = ⋃ over placed parents p: {p} ∪ past[p]           # "saw"
node.saw(j) ⇔ j ∈ past[i]          (strict: a node does not "see" itself)
unplaced = held Member frames that never placed (count for nothing)
```

### 8.3 Rotation coverage (`rotation_ok[i]`, `membership.rs:500-738`)

Every node gets `ok[i]`. A node without a rotate is ok. A node with a rotate is ok if:

```
new_covered = Create:         is_genesis
              RotateRecovery: rot.wraps contains `new`
              else:           true
leaving     = Remove → its device; RotateRecovery → the author; else none
covered(d)  = d == leaving or d ∈ rot.wraps recipients
over past j < i with ok[j] and saw(j):
    Create j          ⇒ require covered(author_j)
    RotateRecovery j  ⇒ require covered(new_j)
    Add j (device d)  ⇒ if !covered(d): needs the slow path
fast path: all roots and admissions covered → ok
slow path (uncovered Add): ok only if a Remove in the past explains it, judged against
the membership resolved on that past view (recursive resolve_checked; membership.rs:562-738)
```

Writers always wrap every eligible recipient, so for honest single-user data **every rotation is
ok**. A reader can set `ok[i] = true` when there are no forks and no removals, and must run the
real check otherwise (or accept the documented risk; §18).

### 8.4 Recovery lineage (`membership.rs:740-806`)

```
g = first node (in node order) that is_genesis and not void; if none: everything is empty
order = [author(g)]; admitted[author(g)] = g; retired = {}
for i in nodes (order), i != g, !void, ok[i]:
   a = author(i); if a ∉ admitted or !saw(i, admitted[a]) or a ∈ retired: continue
   if op(i) = RotateRecovery{new} and new ∉ admitted and no non-void Add(new) in past(i):
       order.push(new); admitted[new] = i; retired[a] = i
lineage.contains(d) ⇔ d ∈ admitted
retired_before(a, i) ⇔ retired[a] < i
```

### 8.5 Authorize (`membership.rs:808-897`)

```
authorize(chosen_removals):
  cuts[victim] = [r for r in chosen_removals if Remove(r).device == victim]
  g = genesis node (as above), Create{recovery_kem}
  admissions[author(g)] = [g]; kem[author(g)] = recovery_kem; non_removal_frames = {g.id}
  removals = {}
  for i in node order, i != g, !void, ok[i]:
     a = author(i)
     if any r in cuts[a] with r != i and !saw(r, i): continue          # authored after being cut
     if retired_before(a, i): continue
     if no add in admissions[a] with saw(i, add): continue             # not admitted before i
     match op(i):
       Create:                   nothing
       Add{device d}:            if d ∉ lineage and not (any r in cuts[d] with saw(i, r)):
                                     admissions[d] += i; kem[d] ?= kem; nets[d] ?= net
                                     non_removal_frames += i
       Remove{device d}:         if d ∉ lineage and admitted_before(d, i): removals += i
       RotateRecovery{new}:      if retired[a] == i: admissions[new] += i; non_removal_frames += i
       Rewrap or no op:          non_removal_frames += i
  return {admissions, removals, non_removal_frames, kem, nets}
```

### 8.6 Choosing removals (`membership.rs:899-968`)

```
structural = authorize([])
candidates = structural.removals sorted by
   (class = 0 if author ∈ lineage else 1,
    depth(first admission of author), id(first admission of author),
    depth(candidate), id(candidate))
chosen = []; current = structural
for c in candidates:
   v = Remove(c).device
   if some w ∈ chosen with target(w) == v and saw(c, w): continue          # superseded
   cuts_nothing = for every non-void node n:
        (author(n) != v or n == c or saw(c, n))   and   not (saw(n, c) and n is Add(v))
   if cuts_nothing:
        if c ∈ current.removals and no w ∈ chosen with target(w) == v and saw(w, c): chosen += c
        continue
   chosen += c
   trial = authorize(chosen)
   valid = every w ∈ chosen: w ∈ trial.removals and no other o ∈ chosen with target(o)==target(w) and saw(w, o)
   if valid: current = trial else chosen.pop()
return (chosen, current)
```

With no Remove frames at all, `chosen = []` and `current = structural`.

### 8.7 Final outputs (`membership.rs:325-478`)

```
devices = keys(current.admissions) − lineage
removed = {}; pinned_data = {}
for r in chosen (in order): d = Remove(r).device; devices −= d
    removed[d] = max(removed[d], last_seen_seq)          # Option max: None < Some
    if author(r) != d and last_seen_seq = Some(s) and pinned_data = Some(id) and (d ∉ pinned_data or s > cur):
        pinned_data[d] = (s, id)
data_fork_seq[a] = effective_fork_seq(raw_data_forks[a], pinned_data[a].seq)
    where effective_fork_seq(seqs, pin) = (min(seqs) <= pin) ? pin + 1 : min(seqs)   (pins.rs:18-24)
recovery_frozen = genesis author member-forked at 0
               or a retired root member-forked at seq <= its retire seq
               or the active root (last in lineage) has any member or data fork
active_recovery = frozen ? None : lineage.order.last
for (a, s) in data_fork_seq, a ∉ lineage:
    if a ∈ devices: devices −= a; data_fork_ejected += a
    if was active or a ∈ removed: removed[a] = min(removed[a], s - 1)   (None if s == 0)
authorized_frames = current.non_removal_frames ∪ {ids of chosen}
```

### 8.8 Questions a reader asks of the membership

```
is_authorized_epoch(E)  = E (as FrameId) ∈ authorized_frames                     (membership.rs:121-127)

counted_through(a, last):                                                       (membership.rs:105-119)
   cap  = data_fork_seq[a] - 1 if present (None if that is -1) else ∞
   base = last if a ∈ devices else removed[a] (None → nothing counts)
   return min(base, cap, last)

counts_data(a, seq, mheads):                                                    (membership.rs:143-162)
   counted_through(a, seq) == seq
   and (a ∉ member_fork_seq or all h in mheads: h ∈ dag_frames and a ∉ fork_descendants[h])

am_i_removed(me) = me ∈ removed  or  me ∉ devices
```

Note: frames authored by the **recovery root** never count as data (`counted_through` needs the
author in `devices` or `removed`, and lineage members are in neither). The recovery root only
writes Member frames.

If `me` is removed, the device still holds every key it unwrapped before removal and can read all
data up to the epoch that removed it. The Rust app keeps showing the folded state; the importer
should do the same and report "removed" to the user.

---------------------------------------------------------------------------------------------

## 9. Data plaintexts

### 9.1 DataPayload (frame kind 1)

`crates/core/src/v2/data.rs:1-25, 91-132, 267-314`

```
DataPayload =
    mheads:  count (<= 4096) ‖ FrameId[32]*n          strictly ascending (Member heads the writer saw)
  ‖ dclock:  count ‖ (DeviceId[32] ‖ u64be count)*n   ascending by DeviceId, counts non-zero
  ‖ timestamp_ms u64be                                author's wall clock
  ‖ ops:     count (<= 4096) ‖ DataOp*n
```

### 9.2 DataOp

`crates/core/src/v2/data.rs:59-89, 134-161, 176-265`. Limits: labels ≤ 1024 bytes
(`MAX_LABEL_LEN`), field value ≤ 14 MiB (`MAX_FIELD_VALUE_LEN`). Field names must be non-empty.

```
FieldValue = kind: string(<=1024) ‖ value: string(<=14 MiB)

tag 0 PutItem      item[16] ‖ kind: string
tag 1 SetField     item[16] ‖ field: string(non-empty) ‖ FieldValue
tag 2 ClearField   item[16] ‖ field: string(non-empty)
tag 3 DeleteItem   item[16]
tag 4 RestoreItem  item[16]
tag 5 VaultMeta    name: string                  (the vault's display name)
tag 6 DeviceCard   device[32] ‖ net_pk[32] ‖ label: string
tag 7 Dispute      checkpoint FrameId[32] ‖ expected_state_mac[32]
```

### 9.3 CheckpointPayload (frame kind 2)

`crates/core/src/v2/checkpoint.rs:52-112`

```
frontier:  count ‖ (DeviceId[32] ‖ u64be seq ‖ FrameId[32])*n    ascending by DeviceId
mheads:    as above
timestamp_ms u64be
state_mac[32]   = KEYED(K_mac(checkpoint frame's epoch), FoldedState.encode())     (state.rs:493-497)
meta_mac[32]    = BLAKE3 keyed(K_mac) over "checkpoint metadata" ‖ PackMeta.encode() (checkpoint.rs:314-319)
pack_hash[32]   = H(sealed DBPK file bytes)  (= pack trailer)
pack_len  u64be
```

A Checkpoint frame contributes **no ops**. In the fold it only advances its author's chain and
closes clocks (its frontier acts like a dclock; `data.rs:421-436`, `fold.rs:134-149`). The pack it
names is only needed if you fold from that pack (§12).

---------------------------------------------------------------------------------------------

## 10. Causality and the fold

### 10.1 Which frames count

`crates/core/src/v2/fold.rs:38-66`, `crates/core/src/vault.rs:278-360`

```
opened    = every Data/Checkpoint frame whose epoch key you hold and that decrypts/decodes
unreadable= frames you cannot open whose epoch is placed in the Member DAG but NOT authorized
            (void_epoch); they fold as an empty Data payload so the author's chain continues
            (data.rs:388-411, vault.rs:308-314, 348-354)
frames you cannot open under an authorized or unplaced epoch: absent → the author's chain stops there
counts(F) = is_authorized_epoch(F.epoch) and counts_data(F.author, F.seq, F.mheads)
```

Only Data frames that `count` apply ops. Every chained frame (counted or not) still takes part in
clock closure.

### 10.2 Clocks (`crates/core/src/v2/clock.rs:1-8, 17-100, 161-240`)

```
VectorClock: map DeviceId → count (count n means frames 0..n-1 seen; zero entries omitted)
covers(clock, a, s) ⇔ clock[a] > s
raise(a, n)   : clock[a] = max(clock[a], n)
observe(a, s) : raise(a, s + 1)
frame_clock(prev_clock, dclock, a, s) = prev_clock ⊔ dclock ⊔ {a: s+1}
Dot = (author, seq, FrameId); Ord is (author, seq, frame) lexicographic (derived)
```

### 10.3 Causal closure (`crates/core/src/v2/causal.rs:1-97`, `crates/core/src/v2/fold.rs:151-197`)

```
Closure = { clock: VectorClock, pre: map DeviceId → u64 }   # pre: highest compacted seq seen per author
refs(F) = []                                   if !is_authorized_epoch(F.epoch)
        = F.dclock entries                     if Data
        = [(a, s+1) for (a, s, _) in frontier] if Checkpoint

close(F):                       # None = not resolvable yet (wait)
  c = closure of F.author's previous chained frame, or start[F.author].closure, or empty
  for (a, n) in refs(F):
     cut = cuts[a]; if cut == 0: continue
     n = min(n, cut) if cut exists
     s = n - 1                   # n == 0 → None
     c.clock.raise(a, n)
     if start[a].frontier exists and s <= start[a].frontier:       # compacted by a base pack
         c.pre[a] = max(c.pre[a], s); if s == start[a].frontier: c ⊔= start[a].closure
         continue
     named = chain[a][s - start[a].next]   (must already be resolved) else return None
     c ⊔= named.closure
  c.clock.observe(F.author, F.seq)
  return c
```

### 10.4 Chains (`crates/core/src/v2/fold.rs:199-317`)

```
chains(membership, frames, starts):
  cuts = copy of membership.data_fork_seq
  for F in frames:
     if F.seq < starts[F.author].next: skip
     if pinned_data[F.author] = (ps, _) and F.seq <= ps: pinned_pool[F.author][F.id] = F; continue
     slot = by_author[F.author][F.seq]
     if slot empty: slot = F
     elif slot.id != F.id: slot = FORKED; cuts[F.author] = min(cuts[F.author], F.seq)
  for each author a:
     (seq, prev) = (starts[a].next or 0, starts[a].prev or ZERO)
     if pinned_data[a] = (ps, pid) and seq <= ps:
        walk back from pid in pinned_pool via prev down to seq; require exact seqs and
        that the lowest frame's prev == prev, else chain[a] = [] and stop
        chain[a] += that walk (ascending); seq = ps + 1; prev = pid
     while seq < cuts[a] (∞ if none) and by_author[a][seq] = F (not FORKED) and F.prev == prev:
        chain[a] += F; prev = F.id; seq += 1
  # resolve closures to a fixed point, author by author, in prefix order
  done[a] = []
  loop: progress = false
     for a in authors (ascending): while next frame F of chain[a] has close(F) = c:
        done[a] += (F, c); progress = true
     if !progress: break
  return done
```

### 10.5 Applying ops (`crates/core/src/v2/fold.rs:319-366`, `crates/core/src/v2/state.rs:273-393`)

```
book = all closures from done, keyed by (author, seq); plus the base pack's seen_by
for (F, _) in done (any order — merges are order-independent), F is Data and counts(F):
   for (index, op) in enumerate(F.ops):
      dot = (F.author, F.seq, F.id); w = Write{dot, index (u32), value}
      alive = Write{dot, index, Life::Alive}
      PutItem{item, kind}         items[item].kind.insert(w(kind));          items[item].life.insert(alive)
      SetField{item, f, v}        items[item].fields[f].insert(w(Some(v)));  items[item].life.insert(alive)
      ClearField{item, f}         items[item].fields[f].insert(w(None));     items[item].life.insert(alive)
      DeleteItem{item}            items[item].life.insert(w(Deleted{at_ms = F.timestamp_ms}))
      RestoreItem{item}           items[item].life.insert(alive)
      VaultMeta{name}             vault_meta.insert(w(name))
      DeviceCard{device, net, label}:
           skip unless F.author == device or adders[device] == F.author
           own = (F.author == device)
           if !own and some standing write in cards[device] has author == device: skip
           if own: drop every standing write in cards[device] whose author != device
           cards[device].insert(w({net, label}))
      Dispute{cp, mac}            disputes += (cp, F.author, mac)
```

`adders[device]` = author of the authorized `Add` of `device` with the lowest FrameId
(`fold.rs:68-89`). It only matters for DeviceCards, which an importer does not need.

### 10.6 Registers: multi-value register with deterministic winner

`crates/core/src/v2/state.rs:30-118`

```
follows(x, y):                    # "x was based on y"
   if x.author == y.author and x.seq == y.seq: return y.index < x.index      # same frame: later op wins
   return book.covers((x.author, x.seq), (y.author, y.seq))

book.covers(holder, target):      (causal.rs:74-96)
   if holder has a closure c: return c.clock covers target
                              or (seen_by[target] exists and any (a, s) in c.pre with s >= seen_by[target][a])
   else (holder is compacted, from a base pack): return seen_by[target][holder.author] <= holder.seq

Register.insert(w):
   if a standing write has the same (dot, index): return
   if any standing e follows w: return                         # w is obsolete
   remove every standing e that w follows
   insert w, keeping writes sorted by (dot, index) = (author, seq, frame_id, index)
winner(reg) = the LAST (largest) standing write                  # tie-break among concurrent writes
```

So: **multi-value register (MVR)** semantics, plus **LWW by `(author DeviceId bytes, seq, FrameId,
op index)`** to pick a displayed value among concurrent writes. Wall-clock `timestamp_ms` is
**never** used for ordering, only as the tombstone time.

### 10.7 Delete / trash / restore

`crates/core/src/v2/state.rs:120-219`, `crates/core/src/vault/view.rs:212-215`

```
deleted(item)   = no standing write in item.life has value Alive
tombstone(item) = if deleted: max over standing Deleted writes of (at_ms, dot)
deleted_at_secs = tombstone.at_ms / 1000
```

Any edit (PutItem, SetField, ClearField, RestoreItem) writes `Alive`. A delete that did not see a
concurrent edit therefore loses to it ("a concurrent edit beats a delete"). A delete that saw the
edit supersedes it. Deleted items keep their fields: this is the **trash**. There is no local
pruning of tombstones (`state.rs:276-277`); GC of tombstones only happens through checkpoints.

### 10.8 OR-set: tags

`crates/core/src/vault/view.rs:1-11, 127-139, 261-262`, `crates/core/src/tag.rs:16-18`

Each tag is its own field register `@tag/<lowercase(tag)>`. Add = `SetField(kind "tag", value =
original spelling)`; remove = `ClearField`. The tag is **present iff any standing write is `Some`**
(add-wins). It is spelled by the highest `Some` write (iterate standing writes from the end). This
is not the register winner: a concurrent remove can be the winner and the tag still shows.

### 10.9 Full fold entry points

```
fold_from_scratch(frames)          = apply_chains(chains(frames, starts = {}))              (fold.rs:417-427)
fold_from_checkpoint(pack, tail)   = require pack.meta.validate(pack.state)
                                     and check_still_valid(membership, pack.meta)
                                     state = pack.state; starts = starts_of(pack.meta)
                                     apply_chains(chains(tail, starts)) with book = Book(pack.meta.seen_by)
                                                                                             (fold.rs:524-537)
starts_of(meta)[a] = { next: frontier[a].seq + 1, prev: frontier[a].id,
                       closure: {clock: stream_clocks[a], pre: {a: frontier[a].seq}},
                       frontier: frontier[a].seq }                                          (fold.rs:114-132)
check_still_valid: for every (a, (s, id)) in frontier: counts_data(a, s, meta.mheads[a]) and
                   not (pinned_data[a] == (s, other id)); every epoch in meta.epochs authorized;
                   for (d, adder) in card_adders: adders[d] == adder                        (fold.rs:479-522)
```

The app does (`crates/core/src/vault.rs:331-346`): if a base pack is installed, fold from it and
fall back to a scratch fold if it no longer validates; if a counted member disputes the base, drop
it and fold from scratch.

---------------------------------------------------------------------------------------------

## 11. Canonical FoldedState encoding (state_mac input; also how registers are serialized)

`crates/core/src/v2/state.rs:395-491, 507-605`

```
Dot      = author[32] ‖ u64be seq ‖ FrameId[32]                         (clock.rs:193-207)
Register<V> = count ‖ (Dot ‖ u32be index ‖ V)*n      strictly ascending by (Dot, index)
V:
  String (kind, vault name)  = string(<=1024)
  Option<FieldValue>         = u8 0  |  u8 1 ‖ FieldValue
  Life                       = u8 0 (Alive)  |  u8 1 ‖ u64be at_ms
  DeviceCardValue            = net_pk[32] ‖ label string

FoldedState =
   "deadbolt/v2 state\0"
 ‖ items: count ‖ (ItemId[16] ‖ kind Register<String>
                   ‖ fields: count ‖ (name string ‖ Register<Option<FieldValue>>)*   (names ascending)
                   ‖ life Register<Life>)*                                           (ids ascending)
 ‖ vault_meta Register<String>
 ‖ device_cards: count ‖ (DeviceId ‖ Register<DeviceCardValue>)*
 ‖ disputes: count ‖ (FrameId ‖ DeviceId ‖ mac[32])*
```

A reader only needs this to verify `state_mac`. Verification is optional.

---------------------------------------------------------------------------------------------

## 12. DBPK checkpoint packs (`gen-<n>.pack`)

### 12.1 File layout

`crates/pack/src/pack.rs:1-56, 155-170, 250-295`, `crates/pack/src/pack/reader.rs:139-260`

```
PackHeader (136 B) = "DBPK" 02 00 00 00
                   ‖ vault[32] ‖ author[32] ‖ seq u64be ‖ epoch[32]
                   ‖ gen u64be ‖ record_count u32be ‖ index_off u64be ‖ index_len u32be
PackId   = H(PackHeader)
record   = len u32be ‖ nonce[24] ‖ XC(K_pack, nonce, aad, body) (ct ‖ tag16)   # len counts nonce+ct+tag
aad      = PackId[32] ‖ u32be ix ‖ u8 tag          tag: 0 Meta, 1 Index, 2 Head, 3 Secret
layout   = header ‖ Meta record (ix 0, at offset 136)
                  ‖ Index record (ix 1, at index_off, total length index_len incl. prefix)
                  ‖ for item p = 0..: Head (ix 2+2p) ‖ Secret (ix 3+2p)     # tile up to the trailer
                  ‖ trailer[32] = H(every byte before it)                 (= pack_hash)
K_pack = KDF("deadbolt/v2 epoch pack",  K_e ‖ vault ‖ epoch ‖ PackId)
K_ix   = KDF("deadbolt/v2 epoch index", K_e ‖ vault ‖ epoch ‖ PackId)
```

- `epoch` in the header names the epoch key to use (`crates/cli/src/disk/packs.rs:59-80`).
- The pack's (author, seq) is its Checkpoint frame's (author, seq).
- Index body = concatenated 40-byte entries `key_hash[16] ‖ head_off u64be ‖ head_len u32be ‖
  secret_off u64be ‖ secret_len u32be`, sorted. `key_hash = KEYED(K_ix, key)[0..16]`. Keys are the
  item id, its sites, and a passkey's rp id; push records use the key `"push\0"`
  (`crates/viewer/src/repack.rs:12-44`). One item can appear under several keys. **A full reader
  does not need the index**: walk the records sequentially after the index and assign `ix = 2 + 2p`
  / `3 + 2p` in order (items are ordered by `head_off`, which equals ItemId order;
  `crates/pack/src/pack.rs:20-23`).
- Which generation (`vault_dir.rs:74-136, 380-398, 436-491`): the highest `gen-<n>.pack` whose
  trailer verifies and whose header `gen == n`. If the newest `wal-<k>.log` has `k ≥ 1`, then
  `gen-<k>.pack` must verify, or the directory is corrupt.
- The iOS AutoFill extension receives `K_pack` and `K_ix` directly in a "DBVK" bundle in the
  Keychain (`crates/viewer/src/bundle.rs:1-30`). A reader derives them itself.

### 12.2 Record plaintexts

`crates/core/src/v2/pack/records.rs:1-24, 42-47, 154-343, 345-439`, `crates/core/src/v2/pack.rs:24-242`

```
Meta   = "deadbolt/v2 pack meta\0"
       ‖ vault_meta Register<String>
       ‖ device_cards: count ‖ (DeviceId ‖ Register<DeviceCardValue>)*
       ‖ disputes: count ‖ (FrameId ‖ DeviceId ‖ mac[32])*
       ‖ PackMeta
       ‖ item_count u32be

PackMeta =
   frontier:      count ‖ (DeviceId ‖ u64be seq ‖ FrameId ‖ stream_clock VectorClock)*
   dots:          count ‖ (DeviceId ‖ u64be seq ‖ VectorClock)*
   tombstones:    count ‖ (ItemId[16] ‖ Dot ‖ u64be at_ms)*
   mheads:        count ‖ (DeviceId ‖ count ‖ FrameId*)*
   card_adders:   count ‖ (DeviceId ‖ DeviceId)*
   seen_by:       count ‖ (DeviceId ‖ u64be seq ‖ count ‖ (DeviceId ‖ u64be at)*)*
   epochs:        count ‖ EpochId*
VectorClock = count ‖ (DeviceId ‖ u64be count)*          (all lists strictly ascending)

Head   = "deadbolt/v2 pack head\0" ‖ ItemId[16]
       ‖ kind Register<String> ‖ life Register<Life>
       ‖ public fields: count ‖ (name string ‖ Register<Option<FieldValue>>)*
       ‖ secret field names: count ‖ (name string ‖ winning kind string ("" if cleared))*
Secret = "deadbolt/v2 pack secret\0" ‖ ItemId[16]
       ‖ secret fields: count ‖ (name string ‖ Register<Option<FieldValue>>)*
       ‖ fill copies: count ‖ (name string ‖ value string(<=14 MiB))*   # names from {"credential-id","user-handle"}
```

`is_secret_register(name, reg)` = name does not start with `@` and some standing write has
kind `secret`, `otp`, `note` or `file` (`records.rs:154-165`). Join = Head fields ∪ Secret fields
(`records.rs:302-343`). The result is the full `FoldedState` at the frontier plus `PackMeta`
(`Pack::join`, `records.rs:200-250`).

### 12.3 Do you need the pack?

- **Desktop/Android device that created the vault or has been in it from the start:** it holds
  every frame (local compaction never drops frames), so `fold_from_scratch` over
  members.log + all WALs gives the full state. The pack is redundant.
- **Device that joined or was restored after another device checkpointed and the remote GC'd:**
  frames below the remote checkpoint's frontier were **never downloaded**. The pack it fetched and
  installed as `gen-<n>.pack` is the only copy of that history. Then you **must** do
  `fold_from_checkpoint(pack, wal frames)`, including `seen_by`/`pre` handling (§10.3, §10.6).
- Safe rule: if a pack exists, fold from it. If its validation fails, fall back to scratch, as
  the app does.

---------------------------------------------------------------------------------------------

## 13. Items: from registers to user-visible records

`crates/core/src/vault/view.rs:1-216`, `crates/core/src/item.rs:22-220`, `crates/core/src/item/schemas.rs:56-311`

### 13.1 Reserved registers (`@…`) inside `ItemState.fields`

| Register name | Written as `SetField(kind, value)` | Projection |
|---|---|---|
| `@name` | `("name", name)`; `ClearField` clears | `item.name` = winning value |
| `@source` | `(source.id, source.version)` (kind holds the id!) | `Source{id: kind, version: value}` |
| `@favorite` | `("flag", "1")`; clear = unstar | `favorite = winner is Some` |
| `@password-changed` | `("date", "YYYY-MM-DD")` | `password_changed` |
| `@tag/<lowercase tag>` | `("tag", spelling)` | add-wins set (§10.8) |
| `@ignore/<kind>` | `("hash", 64-hex)` | `ignored[kind] = hash` |

(`view.rs:20-25, 168-209, 249-270`.) Any other `@…` name is ignored. Every non-`@` name is a
user field: `Field{type = FieldType::parse(kind), value}` of the **winning** write; a winner of
`None` (cleared) means the field is absent.

`password_entry` = FrameId of the winning write to `password` (`passphrase` for kind `ssh`)
(`view.rs:98-104, 191-195`). Informational.

### 13.2 Field types (`item.rs:22-82`)

`text`, `secret`, `url`, `email`, `otp` (TOTP secret / otpauth), `month` (`YYYY-MM`),
`date` (`YYYY-MM-DD`), `note` (multi-line), `file`; anything else is `Other(s)`, which Rust treats
as invalid but still stores. Secret-like for display: `secret`, `otp`.

### 13.3 Files are inline

`item.rs:118-195`: a `file` field's value is `file_name ‖ "\n" ‖ base64(contents)`, standard
alphabet with padding, canonical (unused bits zero). At most 10 MiB decoded **per item** in
total; names are 1-255 chars without `/ \ :` or control characters. The `blob/` directory is
never used (§14.6).

### 13.4 Item kinds and known fields (`schemas.rs:56-311`)

```
login        password(secret) username(text) url(url) otp(otp) notes(note)
             sign-in-with(line≤64) sign-in-account(item ref: 32 hex) autofill-recipe(line≤512, JSON)
card         number*(digits 12-19) expiry(month) cvv(digits 3-4) cardholder pin(secret) brand notes billing(item ref)
note         notes(secret, multiline)
ssh          private-key*(secret, multiline) public-key fingerprint passphrase(secret) comment notes
identity     honorific given-name additional-name family-name nickname organization job-title email(email)
             phone(E.164) address-line1..3 city region postal-code country(ISO alpha-2) birthday(date)
             national-id(secret) passport(secret) license(secret) notes
passkey      rp-id* username display-name credential-id* user-handle* private-key*(secret, PKCS#8 P-256, base64url)
             created(date) notes
api          credential*(secret) username type url host environment expires(date) notes
database     type host port(digits 1-5) database username password(secret) connection-string(secret) notes
server       url username password(secret) admin-console(url) notes
wifi         ssid password(secret) security notes
license      product version license-key(secret, multiline) licensed-to email purchased expires notes
bank         bank account-holder account-number(secret) routing-number iban(secret) swift pin(secret) notes
document     file*(file) notes
passport     full-name number(secret) type issuing-country issuing-authority nationality sex birthday birthplace issued expires notes
driver-license full-name number(secret) class conditions state country address(note) birthday sex height expires(month) notes
membership   organization member-name member-id(secret) pin(secret) url phone member-since(month) expires(month) notes
crypto       recovery-phrase(secret, multiline) password(secret) address network notes
id-document  full-name number(secret) type country issued expires notes
(* = required; unlisted types are text)
```

Items can also carry **extra fields** of any type under any valid field name (lowercase ASCII,
`ops.rs:16-23`).

### 13.5 Which items to show

```
for (id, st) in state.items:
   if id ∈ push_record_ids: skip        # push_record_id(d) = first 16 bytes of the BLAKE3 XOF of
                                        #   derive_key("deadbolt/v2 device push registration v1", vault ‖ d)
                                        #   for every d in membership.nets (removed devices included)
                                        #   (vault.rs:280-285, vault/push.rs:54-61)
   kind = winner(st.kind) or ""; if schema(kind) is None: skip   (Vault::known, view.rs:84-92)
   item = project(st); item.deleted = st.deleted()  → trash if deleted
```

Push records have no kind and one field `push-registration-v1` (`vault/push.rs:1-3, 15`).

### 13.6 Vault name

`FoldedState.vault_meta` winner (`state.rs:231-234`). `Vault::name()` falls back to `"vault"`
when it is missing or invalid (1-64 bytes, lowercase letter first, then `[a-z0-9_-]`;
`vault.rs:387-394`, `ops.rs:16-23`). On iOS it is also in plaintext in `vaults.json` (§15.4).

---------------------------------------------------------------------------------------------

## 14. Things a reader can ignore (and why)

1. **Signatures** (§5.2): verifying is only needed against a hostile disk. Note that skipping
   them also skips Rust's rejection of forged frames, so a tampered disk could inject data.
2. **Join consent / net-binding / rotate-recovery consent signatures** in Add/RotateRecovery
   (`frame.rs:46-49, 522-560`): authorization of membership. Skipping them is the same trade.
3. **state_mac / meta_mac / pack_hash** (§9.3): integrity of checkpoints. Optional.
4. **Rollback anchors** (§3).
5. **activity-<k>.log**: local activity rows, sealed under
   `KDF("deadbolt/v2 2026-11-25 activity rows", …)` with AAD `"deadbolt/v2 activity"`
   (`crates/cli/src/disk/activity.rs:18-19`). Not item data.
6. **blob/**: `put_blob`/`get_blob` store raw bytes named `H(bytes)` with **no encryption**
   (`crates/pack/src/objects.rs:18-43`), but nothing in production writes them (remote sync
   always passes `blobs: Vec::new()`, `crates/cli/src/daemon/remote/sync.rs:529`,
   `crates/mobile/src/remote/sync.rs:760`). Files are inline (§13.3).
7. **outbox/<hex16>.wrap** (iOS extension saves not yet applied by the app):
   `"DBOX" ‖ ver 1 ‖ suite 1 ‖ wrap80 ‖ nonce24 ‖ XC(k, padme(json))`, wrap to the app's D_kem with
   `aad = "deadbolt/v2 outbox\0" ‖ vault ‖ id16 ‖ entry[0..6]` (`crates/viewer/src/outbox.rs:1-30`).
   Optional: these may hold the last few passwords saved from Safari or AutoFill that the app has
   not merged yet. **Worth importing on iOS** if present.

---------------------------------------------------------------------------------------------

## 15. Data directory locations

### 15.1 Linux and macOS (desktop CLI/daemon; same code)

`crates/client/src/paths.rs:113-155`

```
store = $DEADBOLT_HOME
     or $XDG_DATA_HOME/deadbolt
     or $HOME/.local/share/deadbolt          ← also on macOS (no ~/Library path)
     (HOME unset → temp dir)
config  = $XDG_CONFIG_HOME/deadbolt/config.toml  or ~/.config/deadbolt/config.toml
log     = $XDG_STATE_HOME/deadbolt<sfx>/daemon.log or ~/.local/state/deadbolt<sfx>/daemon.log
socket  = $XDG_RUNTIME_DIR/deadbolt<sfx>/daemon.sock | /run/user/<uid>/deadbolt<sfx>/ | $TMPDIR/deadbolt<sfx>-<uid>/
<sfx>   = "" for the default store, else "-" ‖ hex(H(store path bytes))[0..8]
```

The macOS AutoFill app extension `anomaly.deadbolt.autofill` talks to the daemon over a socket
`s` in `~/Library/Group Containers/<TEAM_ID>.anomaly.deadbolt`
(`crates/cli/src/daemon/macos_autofill.rs:3-5`). It holds no vault data.

### 15.2 Windows

`crates/client/src/paths.rs:158-243`

```
base  = %LOCALAPPDATA%\Deadbolt      (SHGetKnownFolderPath → LOCALAPPDATA → USERPROFILE\AppData\Local)
store = %DEADBOLT_HOME% or %XDG_DATA_HOME%\deadbolt or <base>\data
config= <base>\config.toml           state = <base>\state<sfx>\daemon.log
pipe  = \\.\pipe\deadbolt-<hex(H(user SID))[0..16]><sfx>
```

### 15.3 Android (`com.anomaly.deadbolt`; debug `com.anomaly.deadbolt.debug`)

`android/app/build.gradle.kts:16, 20, 54`, `android/.../state/VaultController.kt:49`

```
<data> = context.filesDir/deadbolt = /data/data/com.anomaly.deadbolt/files/deadbolt
```

Single-directory layout identical to desktop. `allowBackup="false"` (AndroidManifest.xml:13-15).
Biometric unlock key: AndroidKeyStore alias `deadbolt_biometric_wrap`, with IV and ciphertext in
SharedPreferences `deadbolt.biometric` (`wrap_iv`, `wrap_ct`) (`crypto/BiometricKeyStore.kt:211-216`).
Other aliases and prefs: `deadbolt_autofill_rsa_v1`, `deadbolt.autofill`, `deadbolt.ui`.

### 15.4 iOS (`anomaly.deadbolt.ios`)

`ios/project.yml:9, 62, 122-134, 154, 186-187, 242, 261-262, 279`, `ios/Shared/AppGroup.swift:14-126`,
`crates/mobile/src/store.rs:3-14, 52-53`

```
app bundle id        anomaly.deadbolt.ios
extensions           anomaly.deadbolt.ios.autofill, anomaly.deadbolt.ios.safari, anomaly.deadbolt.ios.controls
app group            group.anomaly.deadbolt.ios
keychain groups      $(AppIdentifierPrefix)anomaly.deadbolt.ios          (app private)
                     $(AppIdentifierPrefix)anomaly.deadbolt.ios.shared   (app + extensions)
keychain service     "anomaly.deadbolt.ios"; accounts "biometric-wrapping-key", "viewer-bundle.<vaultId>"

PRIVATE dir  <app sandbox>/Library/Application Support/deadbolt
             device/*, v/<id>/{members.log, wal-*, local-*.sealed, LOCK, activity-*, blob/*}
SHARED dir   <group.anomaly.deadbolt.ios container>/deadbolt
             vaults.json, v/<id>/gen-<n>.pack, v/<id>/outbox/
             (unsigned simulator: Application Support/deadbolt-shared)
```

**Split mode:** a vault's `gen-<n>.pack` lives in the shared container and everything else lives
in the private dir. A reader on iOS must merge the two trees per vault.
`vaults.json` = `{vaults: [{id, name, path: "v/<id>", generation, itemCount, expiresUnix,
isDefault}], updatedUnix}` in plaintext JSON (`AppGroup.swift:109-126`).

### 15.5 Browser extension (WASM build of the same store)

`crates/ext-core/src/store.rs:1-24`, `extension/src/vault/idb.ts:1-27`

Same `device/` and `v/<id>/` file tree, stored as chunks in IndexedDB database
`"deadbolt-vault"`, object store `"chunks"`, key `[path, offset]`. To read it, concatenate a
path's chunks by ascending offset, then parse as above. Only reachable from inside the extension
origin.

---------------------------------------------------------------------------------------------

## 16. The old browser extension

- Chrome extension ID **`jhocodkhpifjndffenppfmdkmiolngal`**, fixed by the public key in
  `extension/manifest-key.txt` (`crates/cli/src/browser.rs:28`, `extension/README.md:30`).
  No separate Web Store listing id appears in the repo.
- Manifest key (`extension/manifest-key.txt`, injected as `manifest.key` by
  `extension/scripts/build.ts:73-75`):
  `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAy9Gpd8B7x9LvwTBUJ8WKVx1lx5vM8Me6qVK9jaypnrtY2SMG2kkx8mUKqXKb8nvmHWkdT+QqFUv5OkjyT3XCd6uyjPzbjoB41TPTXQ03IHbsn98XuUai+AQ4tKW3LrbB503zrqv+WOUmvR97dgLLa93Tyb+WG4Aq7QmNZ+C+BY3Ol2tsobUeU8rnUidYflHSKKjG45zxnjEtkyBYNhzC3DA0vMP3exu3shvBA4TOZvsMs1RxyfyXsdQGApf99OZKGvX0IYBDI73PQVXpY+bEChjVSxas73pVBlVLWOi2oBsniudStZxMNqHLVP0o8rNcZce22V0YesC8OQ5dTlckTwIDAQAB`
- Manifest (`extension/static/manifest.json`): MV3, `minimum_chrome_version "128"`. Permissions:
  storage, unlimitedStorage, webNavigation, favicon, contextMenus, scripting, offscreen, alarms,
  idle; host permissions `http://*/*`, `https://*/*`; `incognito: not_allowed`; CSP
  `'wasm-unsafe-eval'`; commands `record` (Alt+Shift+D, mac Alt+Shift+R) and `fill`
  (Ctrl+Shift+L, mac Cmd+Shift+L).
- Release config (`extension/scripts/build.ts`):
  - `--native` adds `nativeMessaging` and writes to `dist-native/`; otherwise `dist/` (:33, :76).
  - `DEADBOLT_VERSION=X.Y.Z-beta.N` → manifest `version X.Y.Z.N` plus `version_name` (:77-78, :133-141).
  - `--safari` → `dist-safari`, permissions `["nativeMessaging","activeTab","scripting"]` (:116).
    The Safari native app is `anomaly.deadbolt.ios` (`extension/src/safari/protocol.ts:10`).
- Native messaging host `anomaly.deadbolt.browser` (`crates/proto/src/browser.rs:43`), manifest
  `{name, description: "Deadbolt password manager", path, type: "stdio", allowed_origins:
  ["chrome-extension://jhocodkhpifjndffenppfmdkmiolngal/"]}` (`crates/cli/src/browser.rs:183-190`)
  written to `<browser dir>/NativeMessagingHosts/anomaly.deadbolt.browser.json` (:156-160).
  Browser dirs: macOS `~/Library/Application Support/{Google/Chrome, BraveSoftware/Brave-Browser,
  Arc/User Data, Microsoft Edge, Chromium, net.imput.helium}` (:74-81); Linux
  `${XDG_CONFIG_HOME:-~/.config}/{google-chrome, BraveSoftware/Brave-Browser, microsoft-edge,
  chromium, net.imput.helium}` (:85-91); Windows
  `%LOCALAPPDATA%\Deadbolt\NativeMessagingHosts\anomaly.deadbolt.browser.json` registered under
  `HKCU\Software\{Google\Chrome|Microsoft\Edge|BraveSoftware\Brave-Browser|Chromium}\NativeMessagingHosts\anomaly.deadbolt.browser`
  (:97-106, :287-291).
- `chrome.storage.local`:

| key | value | cite |
|---|---|---|
| `deadbolt.autoLock` | `{idleMinutes ∈ {1,5,15,60,240,0}, withSystem: bool}`, default `{15, true}` | `extension/src/bg/auto-lock.ts:7, 11-18, 35` |
| `deadboltProfile` | 64-hex install secret (32 random bytes), sent in every hello | `bg/profile.ts:8, 27-34` |
| `offerToSignIn` | bool | `auth-state.ts:3`, `ui/signin-setting.ts:14` |
| `signinFlows` | `{[salted 16-byte hex]: {identifierFirst, code, navigates, seen, codeSeen, at}}`, ≤ 300 | `bg/flow.ts:32, 379-387, 459` |
| `signinFlowsSalt` | 16-byte hex | `bg/flow.ts:34`, `salted-key.ts:22-25` |
| `neverSave` | `string[]` of sites (plaintext) | `bg/save.ts:76, 193, 1390` |
| `siteIconsMenu`, `siteIconsVault` | bool | `ui/icon-store.ts:11-12, 34` |
| `lastReloadedTo` | version string | `bg/reload.ts:27, 157` |

- `chrome.storage.session` (ephemeral): `deadbolt.lastUse`, `deadbolt.passphraseTries`
  `{fails, at}`, `session:<tabId>`, `learn:<tabId>`, `learned:<tabId>`, `pk:later`, `reinjected`,
  `notNow` + `notNowSalt`, `opened:<site>`, `siteIconsChecked` + `siteIconsSalt`,
  `siteIconsRevealed`, `signin-memory:<hostHash>` (`bg/local.ts:44`, `bg/learn.ts:30-32`,
  `bg/passkeys.ts:46`, `bg/save.ts:77-80, 1241-1245`, `site-icons.ts:28-30`, `bg/universal.ts:30-34`).
- `chrome.storage.sync`: unused. Other IndexedDB databases: `deadbolt-vault` (the store, §15.5),
  `deadbolt-learn`, `deadbolt-site-icons`.
- **Nothing in chrome.storage holds secrets or vault data.** Importable settings: `neverSave`,
  `deadbolt.autoLock`, `offerToSignIn`.

---------------------------------------------------------------------------------------------

## 17. Minimal reader plan

```
INPUT: data_dir, passphrase   (or: data_dir + recovery secret, not covered here)

1  device = data_dir/device
   L = highest local-<m>.sealed that parses                         §3
   (tag, hdr, sealed) = parse slots; require tag == 1               §4.1
   root = XC_open(Argon2id(hdr, passphrase), …)                     wrong passphrase ⇒ AEAD fails
   body = XC_open(KDF("deadbolt/v2 local seal", root), aad(vault=0³², m, prev_mac, slots))
   seed = body[0..32]; my_id, my_kem from seed                      §4.2
   (optional) meta = decode_meta(body[32..]) for cli/default-vault, cli/device-name

2  for each dir v/<64 hex>/ (skip names starting with ".deleted-"):
     vault = unhex(dir name)
     M = frames(members.log); W = frames(all wal-*.log ascending)    §2, §5
         parse header, compute FrameId; drop frames whose header.vault != vault; dedupe by id
     (iOS: gen-*.pack and outbox/ come from the shared container dir)

3  membership                                                        §8
     forks = detect(M ∪ W)
     if forks.member non-empty: WARN "forked membership"; continue with the approximation
        (treat as no voiding) or abort this vault — see §18
     build DAG over M; rotation_ok = all true if (no Remove frames and no forks), else run §8.3
     lineage, structural = authorize([]), (chosen, current) = choose_removals(...)
     produce devices, removed, authorized_frames, data_fork_seq, pinned_data, …

4  keys                                                              §7
     graph = build_epoch_graph(M, authorized_frames); keyring = unlock(my_id, my_kem)
     if keyring empty: "this device holds no key for vault" (never added / pairing never finished)

5  data frames
     for F in W: K = keyring[F.epoch]
        if K: payload = decode(unpad(XC_open(K_data(K, vault, F.epoch), F.nonce, F.hdr, …)))
        elif F.epoch placed and not authorized: unreadable stand-in
        else: missing (its author's chain stops)

6  base pack (optional but required for late joiners)              §12
     P = newest verified gen-<n>.pack; K = keyring[P.header.epoch]
     pack = join(Meta, Heads, Secrets) using K_pack
     state = fold_from_checkpoint(pack, frames) if check_still_valid else fold_from_scratch(frames)

7  items                                                             §13
     for each item: skip push records and unknown kinds; project registers; deleted ⇒ trash
     vault name = winner(vault_meta) or "vault"

8  report: vault id, name, device removed?, item counts, any warnings (forks, unreadable frames,
   epochs with offers that failed commit, CorruptLog)
```

Test vectors: the Rust repo's tests (`crates/core/src/v2/*/tests`, `crates/pack/src/*tests*`,
`crates/viewer/src/tests`) build vaults deterministically. The easiest end-to-end check is to
build a vault with the `rust-final` CLI in a temp `DEADBOLT_HOME`, export it with the Rust
exporter (`crates/client/src/export.rs`), and diff that against the Blood reader's output.

---------------------------------------------------------------------------------------------

## 18. Risks and sharp edges

1. **Endianness trap:** DBLG record length is **u32le** (§2) and the Argon2 params in KdfHeader
   are **u32le** (§4.1). Everything else is big-endian.
2. **Late-joiner history lives only in the pack.** Ignoring `gen-<n>.pack` silently loses every
   item last written before the remote checkpoint on devices that paired after GC (§12.3).
   Folding onto a pack needs the `seen_by` / `pre` machinery (§10.3, §10.6) to judge
   concurrency against compacted writes; get it wrong and concurrent edits pick different winners.
3. **Rewrap authorization.** Rewrap/Add-rewrap offers only count from authorized frames. A
   shortcut that accepts any commit-verified key is safe for confidentiality, but data counting
   must still use `is_authorized_epoch` (§7.4, §10.1).
4. **Membership forks and removals** (§8.3, §8.6, `membership/pins.rs`) are the most complex part
   and are not fully specified here (pins, voids, recursive `resolve_checked` for rotation
   coverage). For vaults with no forks and no removals the simplified resolver is exact. With
   removals but no forks, port §8.3's slow path faithfully. With member forks, warn.
5. **Winner order is byte order of DeviceId, then seq, then FrameId, then op index**, not time.
   Matching the app's displayed value requires exactly this order (§10.6).
6. **Tags are add-wins over standing writes**, not the register winner (§10.8).
   **`@source` stores its id in the FieldValue *kind*** (§13.1).
7. **Delete semantics:** an edit concurrent with a delete revives the item. Restoring a
   deleted item does not clear fields (§10.7).
8. **Chain gaps stop an author's stream:** a frame you cannot open under an authorized epoch, or a
   missing seq, hides all later frames of that author, and also hides any frame of another author
   whose dclock names them (it "waits"). This matches the app (§10.4).
9. **iOS split layout:** packs and outbox live in the app-group container, everything else in the
   app's private Application Support. On macOS the desktop store is `~/.local/share/deadbolt`,
   **not** `~/Library` (§15).
10. **Strict canonical decoding:** Rust rejects non-ascending lists, empty field names, bad UTF-8,
    unknown tags and trailing bytes. A frame that fails to decode is treated as not opened. Being
    more lenient than Rust can resurrect data Rust ignored.