# Blood Deadbolt Interface Contract

Behavioral contracts for clean-sheet v1 (Wave 1a live, Wave 1b locked). All core packages (`pkg/db_crypto`, `pkg/db_vault`) are pure Blood (`caps: []`, no `ffi:`, no `unsafe`). The normative architecture lives in `docs/ARCHITECTURE.md` (D1–D7); standard RFCs and primary specifications supply the external test vectors.

Domain notation (from `docs/ARCHITECTURE.md` §3):
- `kdf(s, x) = blake3_derive_key("deadbolt.v1." || s, x)`
- `xof(s, x, n) = blake3_derive_key_xof("deadbolt.v1." || s, x, n)`
- `H(x) = blake3_hash(x)`

## 1. Ownership & Memory Wiping

- **Borrowed inputs:** read-only `[u8]` / `str` slices are borrowed; callers retain ownership.
- **Owned outputs:** returned `[u8; N]`, `Vec<u8>`, and struct buffers holding secret material (PRK, OKM, shared secret, `stream_key`, `HpkeKeypair.sk`, `RecoveryRoot.entropy`, `ShamirShare.value`, decrypted plaintext) belong to the caller, who must wipe them via `db_crypto.wipe_bytes` once finished.
- **Internal intermediates:** every primitive must overwrite secret intermediate stack arrays and scratch heap allocations using `std.mem.volatile_zero` (via `db_crypto.wipe_bytes` or `std.bytes.Bytes.zeroize`) on **both** success and failure paths before returning.
- **Linear handles:** prefer `SecretKey` (wrapping `std.crypto.Secret<[u8; 32]>`), `Nonce24`, and `Nonce12` for must-consume keys and single-use nonces. When wrapping `tls.Secret32`, call `.zeroize()` in place before `.wipe()`.
- **Error isolation:** on AEAD open failure (`.BadTag`), no decrypted plaintext bytes may be returned.
- **Package-wide namespaces:** Blood namespaces span the entire package. Every helper, constant, private type, and test helper in a packet must carry its unique packet prefix from `HOLES.json`.
- **Constant-time discipline:** secret-dependent arithmetic (Ristretto255 field/scalar ops, `GF(2^10)` RS coding, `GF(2^8)` Shamir, commitment/tag comparisons) must avoid secret-dependent branches and secret-indexed table lookups.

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
    InvalidEncoding,
    DecapFailed,
    MessageLimit,
    InvalidChunk,
    NonCanonical,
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

- `argon2_default() -> Argon2Params` returns `{ mem_kib: 65536, time_cost: 3, lanes: 4 }` (64 MiB, 3 passes, 4 lanes — per D1 & §5).
- Floor (per D1): `(64 MiB, t=3, p=1)`.
- Untrusted-slot policy ceilings (per D1): `ARGON2_MAX_M_COST_KIB = 262144`, `ARGON2_MAX_T_COST = 24`, `ARGON2_MAX_P_COST = 64`, `ARGON2_MAX_WORK_KIB = 1572864`.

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
| `chacha20_poly1305_open(key: [u8; 32], nonce: [u8; 12], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }` | RFC 8439 §2.8 via `tls.chacha20_poly1305_open`. Verifies tag before decrypting; fails `.BadTag` if `sealed.len < 16` or tag mismatches. |
| `ct_eq(a: [u8], b: [u8]) -> bool` | Constant-time equality via `tls.ct_eq`. Unequal lengths return `false` immediately (lengths are public). |
| `wipe_bytes(mut buf: [u8])` | DSE-proof volatile zeroing via `std.mem.volatile_zero`. |

### 2.3 Strict Ed25519 (`sig_id = 0x01`)

`ed25519_verify` enforces RFC 8032 strict verification (per D1):

1. Rejects non-canonical scalar `S >= L` (where `L = 2^252 + 27742317777372353535851937790883648493`).
2. Rejects non-canonical public key encoding (`y >= p` or `x == 0` with sign bit `1`).
3. Rejects identity, small-order, and mixed-order public keys (`std.crypto.ed25519_verify_bytes` checks `A` lies in the prime-order subgroup `E[L]`).
4. Rejects non-canonical `R` because `[S]B - [k]A` is canonically encoded and compared byte-for-byte against `sig[0..32]`.
5. Rejects identity `R = [1, 0, ..., 0]` explicitly before verification.

### 2.4 BLAKE2b (`blake2b.blood`, prefix `b2b_`, RFC 7693 — Wave 1a, live)

Used exclusively for Argon2id (per D1).

- `Blake2bState`: opaque streaming state (`priv` fields, `@derive(Copy)`; pass by `mut`).
- `blake2b_init(out_len: u64) -> Blake2bState fails { CryptoError }` (`out_len in 1..=64`, else `.BadParam`).
- `blake2b_init_keyed(key: [u8], out_len: u64) -> Blake2bState fails { CryptoError }` (`out_len in 1..=64`, `key.len <= 64`, else `.BadParam`).
- `blake2b_update(mut st: Blake2bState, data: [u8]) fails { CryptoError }` (fails `.BadParam` if finalized).
- `blake2b_finish(mut st: Blake2bState) -> Vec<u8> fails { CryptoError }` (fails `.BadParam` if finalized; emits LE bytes and wipes state).
- `blake2b_wipe(mut st: Blake2bState)`.
- `blake2b_hash(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`.
- `blake2b_keyed(key: [u8], data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`.
- `blake2b_512(data: [u8]) -> [u8; 64] fails { CryptoError }`.

### 2.5 BLAKE3 (`blake3.blood`, prefix `b3_`, official spec — Wave 1a, live)

- `blake3_hash(data: [u8]) -> [u8; 32] fails { CryptoError }`.
- `blake3_hash_xof(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`.
- `blake3_keyed(key: [u8; 32], data: [u8]) -> [u8; 32] fails { CryptoError }`.
- `blake3_derive_key(context: str, material: [u8]) -> [u8; 32] fails { CryptoError }`.
- `blake3_derive_key_xof(context: str, material: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`.

### 2.6 XChaCha20-Poly1305 (`xchacha20.blood`, prefix `xcc_`, `draft-irtf-cfrg-xchacha` — Wave 1a, live)

- `hchacha20(key: [u8; 32], nonce16: [u8; 16]) -> [u8; 32] fails { CryptoError }`.
- `xchacha20_poly1305_seal(key: [u8; 32], nonce: [u8; 24], aad: [u8], plain: [u8]) -> Vec<u8> fails { CryptoError }`.
- `xchacha20_poly1305_open(key: [u8; 32], nonce: [u8; 24], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }`.

### 2.7 Argon2id (`argon2id.blood`, prefix `a2id_`, RFC 9106 v0x13 — Wave 1a, live)

- `argon2id_derive(params: Argon2Params, password: [u8], salt: [u8], secret: [u8], ad: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }`.
- 2SKD (D1) passes the device-local 256-bit `S_local` as `secret`. Wipes the entire block matrix, `H_0`, `C`, and scratch blocks on every exit.

### 2.8 Linear Keys & Nonces (`linear.blood`, prefix `lin_` — Wave 1b)

Compile-time must-consume wrappers enforcing P3 (no nonce reuse) and P15 (explicit key zeroization). Note: `std.crypto.Secret` is used for `SecretKey` (`[u8; 32]`, heap-boxed); `Nonce24` and `Nonce12` wrap inline fixed arrays (nonces are public wire values).

```blood
pub linear struct SecretKey { priv inner: std.crypto.Secret<[u8; 32]> }
// impl std.Show prints "<redacted>"
pub fn SecretKey.from_mut(mut bytes: [u8; 32]) -> SecretKey fails { CryptoError }
pub fn SecretKey.from_slice(bytes: [u8]) -> SecretKey fails { CryptoError }
pub fn SecretKey.expose_bytes(k: SecretKey) -> [u8] from { k }
pub fn SecretKey.zeroize(mut k: SecretKey)
pub fn SecretKey.wipe(move k: SecretKey)

pub linear struct Nonce24 { priv bytes: [u8; 24] }
pub fn Nonce24.from_bytes(bytes: [u8; 24]) -> Nonce24 fails { CryptoError }
pub fn Nonce24.from_slice(bytes: [u8]) -> Nonce24 fails { CryptoError }
pub fn Nonce24.expose_bytes(n: Nonce24) -> [u8] from { n }
pub fn Nonce24.consume(move n: Nonce24) -> [u8; 24]
pub fn Nonce24.wipe(move n: Nonce24)

pub linear struct Nonce12 { priv bytes: [u8; 12] }
pub fn Nonce12.from_bytes(bytes: [u8; 12]) -> Nonce12 fails { CryptoError }
pub fn Nonce12.from_slice(bytes: [u8]) -> Nonce12 fails { CryptoError }
pub fn Nonce12.expose_bytes(n: Nonce12) -> [u8] from { n }
pub fn Nonce12.consume(move n: Nonce12) -> [u8; 12]
pub fn Nonce12.wipe(move n: Nonce12)
```

- `SecretKey.from_mut` transfers via `std.crypto.Secret.from_mut(mut bytes)`, leaving the caller's `bytes` array all-zero.
- `SecretKey.from_slice` / `Nonce24.from_slice` / `Nonce12.from_slice` reject wrong lengths with `.InvalidEncoding` (and `SecretKey.from_slice` wipes its staging stack array before returning).
- `SecretKey.zeroize` wipes in place without consuming; `SecretKey.wipe` wipes in place and consumes the linear handle.
- `Nonce24.consume` / `Nonce12.consume` move out the raw array and consume the linear handle (enforcing single-use). `wipe` zeroes and consumes an unused nonce.

### 2.9 CMT-4 Key-Committing AEAD (`cmt_aead.blood`, prefix `cmt_` — Wave 1b)

Bellare–Hoang `HtE+UtC(BLAKE3, XChaCha20-Poly1305)` matching `docs/ARCHITECTURE.md` D1 verbatim:

- Constants: `CMT_DOMAIN = "deadbolt.v1.aead"`, `CMT_COMMIT_LEN = 32`, `CMT_OVERHEAD_LEN = 48`.
- KDF input: `key[32] || nonce[24] || u64_le(aad.len()) || aad`.
- Derive 64 bytes: `okm = blake3_derive_key_xof("deadbolt.v1.aead", input, 64)`; `k_enc = okm[0..32]`, `p_cmt = okm[32..64]`.
- **Wire layout** (per D1, commitment at tail): `C || T[16] || P_cmt[32]` (total length `plain.len() + 48`; `nonce` is carried alongside by the caller or implicit as in D4 `ViewerPage`).
- `cmt_seal(key: [u8; 32], nonce: [u8; 24], aad: [u8], plain: [u8]) -> Vec<u8> fails { CryptoError }`:
  - Computes `(k_enc, p_cmt)`, runs `ct_tag = xchacha20_poly1305_seal(k_enc, nonce, b"", plain)` (empty inner AAD because `aad` is already bound in `k_enc` and `p_cmt`), appends `p_cmt[32]`, wipes `k_enc`, `okm`, `p_cmt`, and `input` on every exit.
- `cmt_open(key: [u8; 32], nonce: [u8; 24], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }`:
  - If `sealed.len() < CMT_OVERHEAD_LEN` (48), fail `.BadTag`.
  - Computes `(k_enc, p_cmt)`.
  - Checks `ct_eq(p_cmt, sealed[sealed.len() - 32 .. sealed.len()])` **first**; on mismatch, wipe intermediates and fail `.BadTag` without invoking Poly1305/XChaCha20.
  - Opens `sealed[0 .. sealed.len() - 32]` with `xchacha20_poly1305_open(k_enc, nonce, b"", ...)`.
  - Wipes `k_enc`, `okm`, `p_cmt`, and `input` on both success and failure. Returns one uniform `.BadTag` on any authentication failure.

### 2.10 STREAM Online AEAD (`stream.blood`, prefix `stm_` — Wave 1b)

Hoang–Reyhanitabar–Rogaway–Vizár STREAM (2015) over RFC 8439 ChaCha20-Poly1305 with a CMT-4-style 56-byte authenticated header, matching `docs/ARCHITECTURE.md` D1 verbatim:

- Constants: `STREAM_DOMAIN = "deadbolt.v1.stream"`, `STREAM_CHUNK_LEN = 65536`, `STREAM_SEALED_CHUNK_LEN = 65552`, `STREAM_NONCE_LEN = 24`, `STREAM_COMMIT_LEN = 32`, `STREAM_HEADER_LEN = 56`, `STREAM_MAX_INDEX = 0xffff_ffff_ffff_fffe`.
- Header derivation: `okm = blake3_derive_key_xof("deadbolt.v1.stream", key[32] || nonce[24] || u64_le(aad.len()) || aad, 64)`; `k_str = okm[0..32]`, `p_hdr = okm[32..64]`.
- Wire header (56 bytes): `hdr = nonce[24] || p_hdr[32]`.
- Per-chunk 12-byte RFC 8439 nonce: `u64_le(index) || 0x00 || 0x00 || 0x00 || (is_final ? 0x01 : 0x00)`. Inner AAD is `b""`.
- Wire layout: `hdr[56] || chunk_0 || chunk_1 || ... || chunk_k` (always at least 1 chunk; empty plaintext emits 1 final chunk of 16 tag bytes, total 72 bytes).
- `StreamInit { stream_key: [u8; 32], header: [u8; 56] }`.
- `stream_seal_header(key: [u8; 32], nonce: [u8; 24], aad: [u8]) -> StreamInit fails { CryptoError }`: derives `(k_str, p_hdr)`, wipes `okm` and KDF input.
- `stream_open_header(key: [u8; 32], aad: [u8], header: [u8; 56]) -> [u8; 32] fails { CryptoError }`: parses `nonce = header[0..24]`, `p_hdr = header[24..56]`, derives `(k_str, p_hdr_exp)`, verifies `ct_eq(p_hdr_exp, p_hdr)` first (else wipes and fails `.BadTag`), returns `k_str`.
- `stream_seal_chunk(stream_key: [u8; 32], index: u64, is_final: bool, plain: [u8]) -> Vec<u8> fails { CryptoError }`:
  - Rejects `index == 0xffff_ffff_ffff_ffff` with `.MessageLimit`.
  - Requires `plain.len() == STREAM_CHUNK_LEN` when `!is_final`, and `plain.len() <= STREAM_CHUNK_LEN` when `is_final`; else `.InvalidChunk`.
- `stream_open_chunk(stream_key: [u8; 32], index: u64, is_final: bool, sealed: [u8]) -> Vec<u8> fails { CryptoError }`:
  - Rejects `index == 0xffff_ffff_ffff_ffff` with `.MessageLimit`.
  - Requires `sealed.len() == STREAM_SEALED_CHUNK_LEN` when `!is_final`, and `POLY1305_TAG_LEN <= sealed.len() <= STREAM_SEALED_CHUNK_LEN` when `is_final`; else `.InvalidChunk`.
  - Tag mismatch fails `.BadTag`.
- `stream_seal(key: [u8; 32], nonce: [u8; 24], aad: [u8], plain: [u8]) -> Vec<u8> fails { CryptoError }`:
  - Splits `plain` into 65,536-byte non-final chunks plus one final chunk of `0..=65536` bytes (so `plain.len() == 65536` emits a single final chunk, `plain.len() == 65537` emits two chunks). Wipes `k_str` before returning.
- `stream_open(key: [u8; 32], aad: [u8], sealed: [u8]) -> Vec<u8> fails { CryptoError }`:
  - If `sealed.len() < STREAM_HEADER_LEN`, fail `.InvalidChunk`.
  - Verifies `header` via `stream_open_header` **first** (wrong key/nonce/AAD fails `.BadTag`).
  - Let `body_len = sealed.len() - STREAM_HEADER_LEN`. If `body_len < POLY1305_TAG_LEN`, fail `.InvalidChunk`.
  - Let `last_start = ((body_len - 1) / STREAM_SEALED_CHUNK_LEN) * STREAM_SEALED_CHUNK_LEN`. If `body_len - last_start < POLY1305_TAG_LEN`, fail `.InvalidChunk`.
  - Decrypts chunks `0..last_start` with `is_final = false` and `last_start..body_len` with `is_final = true`. Truncation, reordering, or trailing bytes fail `.BadTag` (or `.InvalidChunk` if trailing bytes leave `< 16` bytes after a chunk boundary). Wipes `k_str` and any partial plaintext on failure.

### 2.11 HPKE Base (`hpke.blood`, prefix `hpke_`, RFC 9180 — Wave 1b)

Single-shot HPKE Base (`mode = 0x00`) for internal dev/CI suite `kem_id = 0x00` (D1):
- `KEM = DHKEM(X25519, HKDF-SHA256)` (`0x0020`), `KDF = HKDF-SHA256` (`0x0001`), `AEAD = ChaCha20Poly1305` (`0x0003`).
- `suite_id` for KEM: `"KEM" || 0x00 || 0x20` (5 bytes).
- `suite_id` for HPKE: `"HPKE" || 0x00 || 0x20 || 0x00 || 0x01 || 0x00 || 0x03` (10 bytes).
- Version prefix in `LabeledExtract` / `LabeledExpand`: `"HPKE-v1"` (7 bytes).
- Constants: `HPKE_KEM_X25519_SHA256 = 0x0020`, `HPKE_KDF_HKDF_SHA256 = 0x0001`, `HPKE_AEAD_CHACHA20_POLY1305 = 0x0003`, `HPKE_MODE_BASE = 0x00`, `HPKE_NENC = 32`, `HPKE_NPK = 32`, `HPKE_NSK = 32`, `HPKE_NSECRET = 32`, `HPKE_NK = 32`, `HPKE_NN = 12`, `HPKE_TAG_LEN = 16`.
- `HpkeKeypair { sk: [u8; 32], pk: [u8; 32] }` (`@derive(Copy)`, not `Show`; callers must wipe `sk`).
- `HpkeSealed { enc: [u8; 32], ct: Vec<u8> }`.
- `hpke_derive_keypair(ikm: [u8]) -> HpkeKeypair fails { CryptoError }`:
  - RFC 9180 §7.1.3 `DeriveKeyPair(ikm)`. Fails `.BadParam` if `ikm.len() < 32`.
  - `dkp_prk = LabeledExtract(b"", "dkp_prk", ikm)`, `sk = LabeledExpand(dkp_prk, "sk", b"", 32)`, `pk = x25519_public(sk)`. Wipes `dkp_prk`.
- `hpke_seal_base_with_ephemeral(pk_r: [u8; 32], info: [u8], aad: [u8], pt: [u8], ikm_e: [u8]) -> HpkeSealed fails { CryptoError }`:
  - Deterministic Base-mode single-shot encryption for RFC 9180 Appendix A.2.1 vector verification.
  - Fails `.BadParam` if `ikm_e.len() < 32`. Fails `.BadKeyShare` if `X25519(sk_e, pk_r)` is all-zero.
  - Wipes `sk_e`, `dh`, `shared_secret`, `secret`, `key`, `base_nonce`, `exporter_secret`, and context buffers on every exit.
- `hpke_open_base(enc: [u8; 32], sk_r: [u8; 32], info: [u8], aad: [u8], ct: [u8]) -> Vec<u8> fails { CryptoError }`:
  - Fails `.DecapFailed` if `X25519(sk_r, enc)` is all-zero. Fails `.BadTag` if `ct.len() < 16` or AEAD open fails.
  - Wipes all derived secrets on both success and failure.

### 2.12 Ristretto255 (`ristretto255.blood`, prefix `r255_`, RFC 9496 — Wave 1b)

Prime-order group of order `L = 2^252 + 27742317777372353535851937790883648493` over `GF(2^255 - 19)`, used by CPace (D6) and Privacy Pass VOPRF (D5).

- Constants: `R255_POINT_LEN = 32`, `R255_SCALAR_LEN = 32`, `R255_UNIFORM_LEN = 64`.
- `RistrettoPoint`: opaque `@derive(Copy)` struct holding extended twisted Edwards coordinates `(X, Y, Z, T)` as five radix-`2^51` `u64` limbs each (matching `pkg/tls/x25519.blood`).
- `r255_identity() -> RistrettoPoint fails { CryptoError }`
- `r255_basepoint() -> RistrettoPoint fails { CryptoError }`
- `r255_decode(bytes: [u8; 32]) -> RistrettoPoint fails { CryptoError }` — RFC 9496 §4.3.1; rejects non-canonical/invalid encodings with `.NonCanonical`.
- `r255_encode(p: RistrettoPoint) -> [u8; 32] fails { CryptoError }` — RFC 9496 §4.3.2; constant-time canonical 32-byte encoding.
- `r255_eq(a: RistrettoPoint, b: RistrettoPoint) -> bool fails { CryptoError }` — RFC 9496 §4.3.3; constant-time equivalence `X1*Y2 == Y1*X2 || Y1*Y2 == X1*X2`.
- `r255_add(a: RistrettoPoint, b: RistrettoPoint) -> RistrettoPoint fails { CryptoError }` — complete addition.
- `r255_sub(a: RistrettoPoint, b: RistrettoPoint) -> RistrettoPoint fails { CryptoError }` — complete subtraction.
- `r255_neg(a: RistrettoPoint) -> RistrettoPoint fails { CryptoError }` — negation `(-X, Y, Z, -T)`.
- `r255_mul(p: RistrettoPoint, scalar: [u8; 32]) -> RistrettoPoint fails { CryptoError }` — constant-time scalar multiplication (all 256 bits of LE `scalar`; no secret-dependent branches or table indexing; wipes any local scalar copies).
- `r255_mul_base(scalar: [u8; 32]) -> RistrettoPoint fails { CryptoError }` — constant-time basepoint multiplication.
- `r255_from_uniform_bytes(bytes: [u8; 64]) -> RistrettoPoint fails { CryptoError }` — RFC 9496 §4.3.4 (`MAP(bytes[0..32]) + MAP(bytes[32..64])` via Elligator 2).

## 3. `pkg/db_vault` (namespace `db_vault`)

### 3.1 Vault Types & Constants (`spine.blood`, locked)

```blood
pub const VAULT_VERSION: u8 = 1u8
pub const PADME_FLOOR: u64 = 256

@derive(Copy, Eq, Show)
pub enum VaultError {
    Unwired,
    InvalidParam,
    InvalidPadding,
    Truncated,
    BadChecksum,
    Uncorrectable,
    DuplicateDot,
    Crypto { err: db_crypto.CryptoError },
}

@derive(Copy, Eq)
pub struct Dot {
    device: DeviceId,
    counter: u64,
}
```

Identifiers (all `@derive(Copy)` 32-byte wrappers with constant-time `std.Eq` via `db_crypto.ct_eq`):
- `VaultId { bytes: [u8; 32] }` — `kdf("vault-id", recovery_pk || genesis_nonce[32])`.
- `DeviceId { bytes: [u8; 32] }` — `kdf("device-id", kem_id || sig_id || ed_pk || kem_lr_pk)` (also the CRDT actor ID).
- `EpochId { bytes: [u8; 32] }` — `kdf("epoch", canonical(header))`.
- `BlobHash { bytes: [u8; 32] }` — `H(ct)` ciphertext-addressed blob digest.

### 3.2 Padmé Padding (`padme.blood`, prefix `pdm_` — Wave 1a, live)

Nikitin et al. (2019) Padmé padding with 256-byte floor (per P7, D2):

- `padme_padded_len(len: u64) -> u64 fails { VaultError }`: rejects `len > 0xffff_ffff` with `.InvalidParam`; `raw = len + 4`; floor `256`; else `e = floor(log2(raw))`, `s = floor(log2(e)) + 1`, `mask = (1 << (e - s)) - 1`, returns `(raw + mask) & ~mask`.
- `padme_pad(plain: [u8]) -> Vec<u8> fails { VaultError }`: `u32_be(plain.len()) || plain || 0x00*(total - 4 - plain.len())`.
- `padme_unpad(padded: [u8]) -> Vec<u8> fails { VaultError }`: rejects `padded.len() < 256`, non-canonical lengths, and any non-zero trailing byte with `.InvalidPadding`.

### 3.3 Causal CRDTs (`crdt.blood`, prefix `crdt_` — Wave 1b)

Implements D2/P5 delta-CRDT causal context, per-field Multi-Value Register, and add-wins Observed-Remove Set (Almeida et al., 2018):

- **`Dvv`** (`DotContext`): `entries: Vec<DvvEntry>` (contiguous prefix `1..=counter`, `counter >= 1`, strictly sorted by `device.bytes`) plus `cloud: Vec<Dot>` (out-of-order dots `> counter`, strictly sorted by `(device.bytes, counter)`, always compacted into `entries` on insert/merge so gaps never falsely mark unseen dots as observed).
  - `dvv_new() -> Dvv fails { VaultError }`
  - `dvv_get(dvv: Dvv, device: DeviceId) -> u64 fails { VaultError }`
  - `dvv_contains(dvv: Dvv, dot: Dot) -> bool fails { VaultError }` (`false` if `dot.counter == 0`)
  - `dvv_next_dot(mut dvv: Dvv, device: DeviceId) -> Dot fails { VaultError }` (allocates `max(contiguous, max_cloud) + 1`, inserts, compacts; fails `.InvalidParam` on `u64::MAX` overflow)
  - `dvv_insert(mut dvv: Dvv, dot: Dot) fails { VaultError }` (`counter == 0` -> `.InvalidParam`; already present -> `.DuplicateDot`)
  - `dvv_merge(a: Dvv, b: Dvv) -> Dvv fails { VaultError }` (commutative, associative, idempotent join)
  - `dvv_dominates(a: Dvv, b: Dvv) -> bool fails { VaultError }`
  - `dvv_eq(a: Dvv, b: Dvv) -> bool fails { VaultError }`
- **`Mvr`**: `entries: Vec<MvrEntry { dot, value }>` sorted by `(dot.device.bytes, dot.counter)`, plus `ctx: Dvv`.
  - `mvr_new() -> Mvr fails { VaultError }`
  - `mvr_set(mut mvr: Mvr, device: DeviceId, value: [u8]) -> Dot fails { VaultError }` (allocates dot, replaces all observed siblings)
  - `mvr_clear(mut mvr: Mvr) fails { VaultError }` (clears observed siblings, retaining `ctx`)
  - `mvr_apply(mut mvr: Mvr, dot: Dot, observed: Dvv, value: [u8]) fails { VaultError }` (rejects `dot.counter == 0` with `.InvalidParam`; rejects equivocating `dot` already active with different bytes via `.DuplicateDot`)
  - `mvr_merge(a: Mvr, b: Mvr) -> Mvr fails { VaultError }` (keeps `(d, v)` in `a` iff present in `b` with equal value or `d not in b.ctx`, and symmetrically for `b`; rejects same `d` with differing values via `.DuplicateDot`; merges `ctx`)
  - `mvr_len(mvr: Mvr) -> u64 fails { VaultError }`
  - `mvr_is_conflicted(mvr: Mvr) -> bool fails { VaultError }` (`entries.len() > 1`)
- **`OrSet`**: `entries: Vec<OrSetEntry { dot, tag }>` sorted by `(tag, dot.device.bytes, dot.counter)`, plus `ctx: Dvv`.
  - `orset_new() -> OrSet fails { VaultError }`
  - `orset_add(mut set: OrSet, device: DeviceId, tag: str) -> Dot fails { VaultError }`
  - `orset_remove(mut set: OrSet, tag: str) fails { VaultError }` (drops active witnesses for `tag`, leaving their dots in `ctx`)
  - `orset_contains(set: OrSet, tag: str) -> bool fails { VaultError }`
  - `orset_merge(a: OrSet, b: OrSet) -> OrSet fails { VaultError }` (add-wins causal-context join; rejects same `dot` with differing `tag` via `.DuplicateDot`)
  - `orset_elements(set: OrSet) -> Vec<str> fails { VaultError }` (deduplicated, lexicographically sorted)

### 3.4 Recovery Coding (`recovery.blood`, prefix `rec_` — Wave 1b)

#### `RS(24, 20)` over `GF(2^10)` (matches `docs/ARCHITECTURE.md` D3 verbatim)

- **Field:** `GF(2^10)` (1,024 elements, 10-bit symbols `0..=1023`, matching a 1,024-word unique-4-char-prefix list).
- **Primitive polynomial:** `p(x) = x^10 + x^3 + 1 = 0x0409` (`REC_GF10_POLY`). Primitive element `alpha = x = 2` (`REC_GF10_ALPHA`, multiplicative order 1,023).
- **Bit layout:** `n = 24` symbols (240 bits = 24 words) = `k = 20` data symbols (200 bits = 8-bit header + 192-bit root entropy = 25 bytes) + `4` parity symbols (40 bits).
- **Bit packing:** MSB-first over `buf[25] = header[1] || entropy[24]`: bit `sym * 10 + b` (`b in 0..10`) maps to `(buf[bit / 8] >> (7 - (bit % 8))) & 1`.
- **Generator polynomial (narrow-sense, FCR = 1):**
  `g(x) = (x - alpha^1)(x - alpha^2)(x - alpha^3)(x - alpha^4) = x^4 + 30*x^3 + 216*x^2 + 960*x + 9` (`[0x001, 0x01e, 0x0d8, 0x3c0, 0x009]`).
- **Systematic encoding:** highest-degree first: `m(x) = sum_{i=0}^{19} m_i * x^{19 - i}`, `r(x) = (m(x) * x^4) mod g(x)`, codeword `c = [m_0..m_19, r_0..r_3]` satisfying `c(alpha^j) = 0` for `j = 1, 2, 3, 4`. Reference vector: `[0, 1, ..., 19]` produces parity `[192, 517, 620, 260]`.
- **Correction capacity:** `2e + s <= 4` (up to 2 unknown errors, or 1 error + 2 erasures, or 4 erasures).
- **Constant-time arithmetic:** use branchless 10-bit carryless multiply mod `0x409` and branchless Fermat inversion `a^1022` (no secret-indexed log/exp tables).
- `rec_pack_root(header: u8, entropy: [u8; 24]) -> [u16; 20] fails { VaultError }`
- `rec_unpack_root(data: [u16; 20]) -> RecoveryRoot fails { VaultError }` (rejects any `data[i] >= 1024` with `.InvalidParam`)
- `rec_rs_encode(data: [u16; 20]) -> [u16; 24] fails { VaultError }` (rejects any `data[i] >= 1024` with `.InvalidParam`)
- `rec_rs_decode(codeword: [u16; 24], erasures: [bool; 24]) -> RsDecoded fails { VaultError }` (rejects any non-erased `codeword[i] >= 1024` with `.InvalidParam`; rejects `s > 4`, invalid/out-of-range/duplicate locator roots, or failed post-correction syndrome/range check with `.Uncorrectable`).

#### Shamir Secret Sharing over `GF(2^8)`

*Note:* D3 also describes optional flat 2-of-3 Shamir over `GF(2^10)` for 20-symbol roots (reusing the `GF(2^10)` code); in Wave 1b `rec_shamir_split` / `rec_shamir_combine` operate over `GF(2^8)` for 32-byte secrets using deterministic caller-supplied coefficients (pure `caps: []`).

- **Field:** `GF(2^8)` modulo `x^8 + x^4 + x^3 + x + 1 = 0x011b` (`REC_GF256_POLY`, AES/SLIP-0039). Use branchless multiply and Fermat inversion `a^254`.
- **Polynomial layout:** for byte `b in 0..32`, `f_b(x) = secret[b] + sum_{d=1}^{t-1} coeffs[(d - 1) * 32 + b] * x^d`. Shares evaluate at `x = 1, 2, ..., shares`.
- `rec_shamir_split(secret: [u8; 32], threshold: u8, shares: u8, coeffs: [u8]) -> Vec<ShamirShare> fails { VaultError }`: requires `1 <= threshold <= shares` and `coeffs.len() == (threshold - 1) * 32`, else `.InvalidParam`.
- `rec_shamir_combine(shares: [ShamirShare], threshold: u8) -> [u8; 32] fails { VaultError }`: requires `threshold >= 1`, `shares.len() >= threshold`, every `share.index in 1..=255`, and all provided indices distinct (else `.InvalidParam`). Interpolates at `x = 0` from the first `threshold` shares, and checks any additional provided shares match the interpolated polynomial (else `.BadChecksum`).
