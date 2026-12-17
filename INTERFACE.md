# Blood Deadbolt Interface Contract

Behavioral contracts for Wave 0 and Wave 1a. All core packages (`pkg/db_crypto`, `pkg/db_core`) are pure Blood (`caps: []`, no `ffi:`, no `unsafe`). The frozen external oracle is `anomalyco/deadbolt` (Rust) plus the cited RFCs.

## 1. Ownership & Memory Wiping

- **Borrowed inputs:** read-only `[u8]` / `str` slices are borrowed; callers retain ownership.
- **Owned outputs:** returned `[u8; N]` and `Vec<u8>` buffers belong to the caller. Whenever a returned value holds secret material (PRK, OKM, shared secret, subkey, derived key, decrypted plaintext), the caller is responsible for wiping it via `db_crypto.wipe_bytes` once finished.
- **Internal intermediates:** every primitive must overwrite secret intermediate stack arrays and scratch heap allocations using `std.mem.volatile_zero` (via `db_crypto.wipe_bytes` or `std.bytes.Bytes.zeroize`) on **both** success and failure paths before returning.
- **Linear handles:** when wrapping `tls.Secret32`, call `.zeroize()` in place before `.wipe()` (moving to consume the linear value) so no copy remains unzeroed.
- **Error isolation:** on AEAD open failure (`.BadTag`), no decrypted plaintext bytes may be returned.
- **Package-wide namespaces:** Blood namespaces span the whole package. Every Wave 1a helper, constant, private type, and test helper must carry its unique packet prefix from `HOLES.json`.

## 2. `pkg/db_crypto` (namespace `db_crypto`)

### 2.1 Shared Error & Types (`spine.blood`, locked)

```blood
@derive(Copy, Eq, Show)
pub enum CryptoError {
    Unwired,
    BadTag,
    BadKeyShare,
    BadSignature,
    BadParam,
    BufferTooSmall,
    OutputTooLong,
}

@derive(Copy, Eq, Show)
pub struct Argon2Params {
    mem_kib: u32,
    time_cost: u32,
    lanes: u32,
}

@derive(Copy)
pub struct Digest32 {
    bytes: [u8; 32],
}
// Implements constant-time `std.Eq` via `ct_eq`.
```

- `argon2_default() -> Argon2Params` returns `{ mem_kib: 65536, time_cost: 3, lanes: 1 }` (64 MiB, 3 passes, 1 lane — matches Rust `deadbolt::disk::kdf::KdfParams::DEFAULT`).
- Deadbolt's untrusted-slot policy caps (for callers decoding stored KDF headers): `ARGON2_MAX_M_COST_KIB = 262144`, `ARGON2_MAX_T_COST = 24`, `ARGON2_MAX_P_COST = 64`, `ARGON2_MAX_WORK_KIB = 1572864`.

### 2.2 Live Wrappers (`spine.blood`, locked)

| Function | Contract |
|---|---|
| `sha256(data: [u8]) -> [u8; 32]` | FIPS 180-4 SHA-256 via `std.crypto.sha256`. |
| `hmac_sha256(key: [u8], data: [u8]) -> [u8; 32]` | RFC 2104 / RFC 4231 HMAC-SHA-256 via `tls.hmac_into(HashAlg.Sha256, ...)`. |
| `hkdf_sha256_extract(salt: [u8], ikm: [u8]) -> [u8; 32]` | RFC 5869 §2.2 via `tls.hkdf_extract`. Empty `salt` equals 32 zero bytes. |
| `hkdf_sha256_expand(prk: [u8; 32], info: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }` | RFC 5869 §2.3 via `tls.hkdf_expand`. Fails `.OutputTooLong` when `out_len > 255 * 32` (8160). `out_len == 0` returns empty `Vec`. |
| `ed25519_public(seed: [u8; 32]) -> [u8; 32]` | RFC 8032 public key derivation via `std.crypto.ed25519_public`. |
| `ed25519_sign(seed: [u8; 32], msg: [u8]) -> [u8; 64]` | Deterministic RFC 8032 signing via `std.crypto.ed25519_sign_bytes`. |
| `ed25519_verify(pub_key: [u8; 32], msg: [u8], sig: [u8; 64]) -> bool` | Strict verification (see §2.3). |
| `x25519_public(secret: [u8; 32]) -> [u8; 32]` | RFC 7748 §6.1 `X25519(secret, 9)` via `tls.x25519_public`. |
| `x25519_shared(secret: [u8; 32], peer: [u8; 32]) -> [u8; 32] fails { CryptoError }` | RFC 7748 §6.1 via `tls.x25519_shared`. Rejects all-zero (non-contributory) shared secrets with `.BadKeyShare`. |
| `chacha20_poly1305_seal(key: [u8; 32], nonce: [u8; 12], aad: [u8], plain: [u8]) -> Vec<u8>` | RFC 8439 §2.8 via `tls.chacha20_poly1305_seal`. Returns `ciphertext \|\| tag[16]`. |
| `chacha20_poly1305_open(key: [u8; 32], nonce: [u8; 12], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }` | RFC 8439 §2.8 via `tls.chacha20_poly1305_open`. Returns plaintext on valid tag; fails `.BadTag` if `sealed.len < 16` or tag mismatches (verifies tag before decrypting). |
| `ct_eq(a: [u8], b: [u8]) -> bool` | Constant-time equality over `a` and `b` via `tls.ct_eq`. Unequal lengths return `false` immediately (lengths are public). |
| `wipe_bytes(mut buf: [u8])` | DSE-proof volatile zeroing via `std.mem.volatile_zero`. |

### 2.3 Strict Ed25519 Parity

`ed25519_verify` matches Rust `deadbolt_core::v2::verify_strict` (`ed25519_dalek::VerifyingKey::verify_strict`):

1. Rejects non-canonical scalar `S >= L` (where `L = 2^252 + 27742317777372353535851937790883648493`).
2. Rejects non-canonical public key encoding (`y >= p` or `x == 0` with sign bit `1`).
3. Rejects identity and all small-order public keys (specifically, `std.crypto.ed25519_verify_bytes` checks `A` lies in the prime-order subgroup `E[L]`, also rejecting mixed-order keys; every clamped RFC 8032 key `A = [a]B` is prime-order).
4. Rejects non-canonical `R` because `[S]B - [k]A` is canonically encoded and compared byte-for-byte against `sig[0..32]`.
5. Rejects identity `R = [1, 0, ..., 0]` explicitly before verification (since `A` and `B` are in `E[L]`, none of the other 7 small-order torsion points can satisfy `[S]B - [k]A = R`).

### 2.4 BLAKE2b (`blake2b.blood`, prefix `b2b_`, RFC 7693)

- `Blake2bState`: opaque streaming state with `priv` fields (`@derive(Copy)`, matching `std.crypto.Sha256`; always pass by `mut` so updates, `blake2b_finish`, and `blake2b_wipe` operate on and zero the caller's slot in place without duplicating secret state).
- `blake2b_init(out_len: u64) -> Blake2bState fails { CryptoError }`: `out_len` must be in `1..=64`; else `.BadParam`.
- `blake2b_init_keyed(key: [u8], out_len: u64) -> Blake2bState fails { CryptoError }`: `out_len` in `1..=64` and `key.len <= 64`; else `.BadParam`. When `key.len > 0`, first absorbed 128-byte block is `key || 0x00*(128 - key.len)` with `t` advancing on compression (per RFC 7693 §3.3).
- `blake2b_update(mut st: Blake2bState, data: [u8]) fails { CryptoError }`: fails `.BadParam` if `st` was already finalized. Must delay compressing a full 128-byte buffer until strictly more bytes arrive so `finish` sets the finalization flag `f[0] = 0xffff_ffff_ffff_ffff` on the last block (including empty input and exact multiples of 128 bytes).
- `blake2b_finish(mut st: Blake2bState) -> Vec<u8> fails { CryptoError }`: fails `.BadParam` if already finalized. Emits exactly `out_len` bytes in little-endian word order, marks `finalized = true`, and wipes internal chaining words and block buffer.
- `blake2b_wipe(mut st: Blake2bState)`: volatile-zeros internal buffer and chaining state (safe to call multiple times or after `finish`).
- `blake2b_hash(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`: unkeyed one-shot.
- `blake2b_keyed(key: [u8], data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`: keyed one-shot.
- `blake2b_512(data: [u8]) -> [u8; 64] fails { CryptoError }`: convenience 64-byte unkeyed digest.

### 2.5 BLAKE3 (`blake3.blood`, prefix `b3_`, official BLAKE3 spec)

- `blake3_hash(data: [u8]) -> [u8; 32] fails { CryptoError }`: default 32-byte digest.
- `blake3_hash_xof(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`: arbitrary-length XOF output (`out_len == 0` returns empty `Vec`). Uses 64-bit little-endian output block counter `t = 0, 1, 2, ...`.
- `blake3_keyed(key: [u8; 32], data: [u8]) -> [u8; 32] fails { CryptoError }`: keyed mode (`KEYED_HASH` flag, key words parsed little-endian).
- `blake3_derive_key(context: str, material: [u8]) -> [u8; 32] fails { CryptoError }`: derives context key using `DERIVE_KEY_CONTEXT` over `context` UTF-8 bytes, then hashes `material` using `DERIVE_KEY_MATERIAL`.
- `blake3_derive_key_xof(context: str, material: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`: XOF variant of `blake3_derive_key`.
- Must handle empty input, single block (`<= 64`), single chunk (`<= 1024`), exact chunk boundary (`1024`, `1025`, `2048`, `2049`), and deep multi-chunk trees via CV stack merging. Wipe context keys and working CV/block arrays before returning.

### 2.6 XChaCha20-Poly1305 (`xchacha20.blood`, prefix `xcc_`, draft-irtf-cfrg-xchacha)

- `hchacha20(key: [u8; 32], nonce16: [u8; 16]) -> [u8; 32] fails { CryptoError }`: runs 20 ChaCha rounds (10 double rounds) over the 4x4 matrix initialized with constants `"expand 32-byte k"`, `key[0..32]`, `nonce16[0..16]` (little-endian `u32`) **without** adding the initial state back; outputs words `[0..4]` and `[12..16]` in little-endian. Wipes state matrix before returning.
- `xchacha20_poly1305_seal(key: [u8; 32], nonce: [u8; 24], aad: [u8], plain: [u8]) -> Vec<u8> fails { CryptoError }`: computes `subkey = hchacha20(key, nonce[0..16])` and `subnonce = [0, 0, 0, 0] || nonce[16..24]`, calls `chacha20_poly1305_seal(subkey, subnonce, aad, plain)`, and wipes `subkey` before returning.
- `xchacha20_poly1305_open(key: [u8; 32], nonce: [u8; 24], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }`: derives `subkey` and `subnonce`, calls `chacha20_poly1305_open`, wipes `subkey` on **both** success and failure, and propagates `.BadTag`.

### 2.7 Argon2id (`argon2id.blood`, prefix `a2id_`, RFC 9106 v0x13)

- `argon2id_derive(params: Argon2Params, password: [u8], salt: [u8], secret: [u8], ad: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`
- Algorithm type `y = 2` (Argon2id), version `v = 0x13` (19).
- Parameter validation (all failures return `.BadParam`):
  - `lanes >= 1` and `lanes <= 0x00ff_ffff` (`2^24 - 1`)
  - `time_cost >= 1`
  - `mem_kib.to_u64() >= 8 * lanes.to_u64()`
  - `salt.len >= 8` and `salt.len <= 0xffff_ffff`
  - `password.len <= 0xffff_ffff`, `secret.len <= 0xffff_ffff`, `ad.len <= 0xffff_ffff`
  - `out_len >= 4` and `out_len <= 0xffff_ffff`
- Geometry: `m' = 4 * p * floor(m / (4 * p))`, `q = m' / p` columns per lane, `SL = q / 4` blocks per slice, each block is 128 `u64` words (1024 bytes).
- Uses `blake2b_init` / `blake2b_update` / `blake2b_finish` / `blake2b_wipe` for `H_0` and the RFC 9106 §3.2 variable-length hash `H'`.
- Indexing: Argon2id uses data-independent addressing (Argon2i) when `pass == 0 && slice < 2`, and data-dependent addressing (Argon2d) for all other `(pass, slice)`.
- Compression `G(X, Y)`: overwrites on `pass == 0`, XORs with previous block contents on `pass > 0`.
- Lane execution: outer loop over `pass in 0..t`, then `slice in 0..4`, then `lane in 0..p`, then `index in 0..SL` (single-threaded, deterministic, exact sync-point ordering).
- Finalization: `C = B[0][q-1] ^ B[1][q-1] ^ ... ^ B[p-1][q-1]` (little-endian bytes), output `H'_{out_len}(C)`.
- Wiping: volatile-zero the entire block matrix, `H_0`, `C`, and scratch blocks before returning on both success and failure.

## 3. `pkg/db_core` (namespace `db_core`)

### 3.1 Core Types & Constants (`spine.blood`, locked)

```blood
@derive(Copy, Eq, Show)
pub enum CoreError {
    Unwired,
    InvalidMagic,
    BadVersion,
    BadSignature,
    BadTag,
    Truncated,
    InvalidParam,
    InvalidPadding,
    Crypto { err: db_crypto.CryptoError },
}

pub const DBF2_MAGIC: [u8; 4] = [0x44, 0x42, 0x46, 0x32] // "DBF2"
pub const DBF2_HEADER_LEN: u64 = 145
pub const DBF2_SIGNATURE_LEN: u64 = 64
pub const DBF2_MAX_BODY_LEN: u64 = 16 * 1024 * 1024
pub const PADME_FLOOR: u64 = 256
```

Identifiers (all `@derive(Copy)` 32-byte wrappers with constant-time `std.Eq` via `db_crypto.ct_eq`, matching Rust `deadbolt_core::v2`):
- `VaultId { bytes: [u8; 32] }`
- `DeviceId { bytes: [u8; 32] }`
- `EpochId { bytes: [u8; 32] }` — 1:1 bijection with the minting `Member` frame's 32-byte `FrameId` (note: 32 bytes, matching the 145-byte `DBF2` header, not `u64`).
- `FrameHash { bytes: [u8; 32] }`

### 3.2 Padmé Padding (`padme.blood`, prefix `pdm_`)

Matches Rust `deadbolt_core::v2::crypto::{padme_padded_len, padme_pad, padme_unpad}` bit for bit:

- `padme_padded_len(len: u64) -> u64 fails { CoreError }`:
  - If `len > 0xffff_ffff` (`u32::MAX`), fail `.InvalidParam`.
  - `raw = len + 4` (4-byte big-endian plaintext length prefix).
  - If `raw <= 256` (`PADME_FLOOR`), return `256`.
  - Otherwise `e = floor(log2(raw))` (`63 - raw.leading_zeros()`), `s = floor(log2(e)) + 1`, `mask = (1u64 << (e - s)) - 1`, return `(raw + mask) & ~mask`.
- `padme_pad(plain: [u8]) -> Vec<u8> fails { CoreError }`:
  - Computes `total = padme_padded_len(plain.len())?`.
  - Returns `u32_be(plain.len()) || plain || 0x00*(total - 4 - plain.len())`.
- `padme_unpad(padded: [u8]) -> Vec<u8> fails { CoreError }`:
  - If `padded.len() < 256`, fail `.InvalidPadding`.
  - Reads `pt_len = u32_be(padded[0..4]).to_u64()`.
  - Computes `expected = padme_padded_len(pt_len)` (mapping any error to `.InvalidPadding`).
  - If `padded.len() != expected`, fail `.InvalidPadding`.
  - Every trailing byte in `padded[4 + pt_len .. padded.len()]` must be `0x00`; else fail `.InvalidPadding`.
  - Returns a copy of `padded[4 .. 4 + pt_len]`.

### 3.3 `DBF2` Key Hierarchy & Frame Header (Reference for Wave 2+)

All KDF calls use `blake3_derive_key` with exact ASCII context strings:

| Purpose | Context | Input material |
|---|---|---|
| `VaultId` | `"deadbolt/v2 vault id"` | `creator_pub[32] \|\| nonce[32]` |
| `FrameId` | `"deadbolt/v2 frame id"` | `header[145] \|\| BLAKE3(body)[32]` |
| `R_sign` seed | `"deadbolt/v2 recovery sign"` | `RS[32]` |
| `R_kem` seed | `"deadbolt/v2 recovery kem"` | `RS[32]` |
| `D_sign` seed | `"deadbolt/v2 device sign"` | `device_seed[32]` |
| `D_kem` seed | `"deadbolt/v2 device kem"` | `device_seed[32]` |
| `D_net` seed | `"deadbolt/v2 device net"` | `device_seed[32]` |
| `K_data(e)` | `"deadbolt/v2 epoch data"` | `K_e[32] \|\| vault[32] \|\| epoch[32]` |
| `K_back(e)` | `"deadbolt/v2 epoch back"` | `K_e[32] \|\| vault[32] \|\| author[32] \|\| seq:u64_be` |
| `K_mac(e)` | `"deadbolt/v2 epoch state"` | `K_e[32] \|\| vault[32] \|\| epoch[32]` |
| `commit(e)` | `"deadbolt/v2 epoch commit"` | `K_e[32] \|\| vault[32] \|\| author[32] \|\| seq:u64_be` |
| `X25519Wrap` key | `"deadbolt/v2 x25519 wrap"` | `dh[32] \|\| pk_e[32] \|\| pk_r[32] \|\| info.len:u16_be \|\| info` |
| Recovery wrap KEM | `"deadbolt/v2 recovery wrap kem"` | `K_e[32] \|\| info.len:u16_be \|\| info \|\| aad` |

Fixed 145-byte `DBF2` header layout:

```text
offset   len   field
0        4     magic   = "DBF2" (0x44 0x42 0x46 0x32)
4        1     kind    = 0 (Member) | 1 (Data) | 2 (Checkpoint)
5        32    vault   = VaultId
37       32    author  = DeviceId (Ed25519 D_sign public key)
69       8     seq     = u64_be (0 => prev == 0; > 0 => prev != 0)
77       32    prev    = FrameId (previous frame in author's log stream)
109      32    epoch   = EpochId (Member => 0; Data/Checkpoint => != 0)
141      4     blen    = u32_be (<= 16 MiB)
```

- Wire frame: `hdr[145] || body[blen] || sig[64]`.
- Frame signing payload (195 bytes): `"deadbolt/v2 frame\0" || hdr[145] || BLAKE3(body)[32]`.
- Keyless `FrameWitness` (241 bytes): `hdr[145] || BLAKE3(body)[32] || sig[64]`.
- Passphrase KDF header (29 bytes): `alg:u8(=1) || m_kib:u32_le || t:u32_le || p:u32_le || salt[16]`.
