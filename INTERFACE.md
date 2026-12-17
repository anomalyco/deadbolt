# Blood Deadbolt Interface Contract

Behavioral contracts for clean-sheet v1 (Wave 1a/1b live, Wave 2a locked). All core packages (`pkg/db_crypto`, `pkg/db_vault`) are pure Blood (`caps: []`, no `ffi:`, no `unsafe`). The normative architecture lives in `docs/ARCHITECTURE.md` (D1–D7); standard RFCs and primary specifications supply the external test vectors.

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
    InvalidState,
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
| `sha512(data: [u8]) -> [u8; 64]` | FIPS 180-4 SHA-512 via `std.crypto.sha512` (used by CPace §2.17). |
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


### 2.13 SHA-3 & SHAKE (`sha3.blood`, prefix `s3_`, FIPS 202 — Wave 2a)

Keccak-f[1600] sponge functions used by ML-KEM-768 (§2.14) and X-Wing (§2.15):

- Constants: `SHA3_256_LEN = 32`, `SHA3_512_LEN = 64`, `SHA3_256_RATE = 136`, `SHA3_512_RATE = 72`, `SHAKE128_RATE = 168`, `SHAKE256_RATE = 136`, `SHA3_DOMAIN_SEP = 0x06`, `SHAKE_DOMAIN_SEP = 0x1f`.
- `ShakeState`: opaque `@derive(Copy)` streaming sponge state (`lanes: [u64; 25]`, `buf: [u8; 200]`, `rate`, `pos`, `squeezing`). Pass by `mut` to `shake_absorb`, `shake_squeeze`, and `shake_wipe`.
- `sha3_256(data: [u8]) -> [u8; 32] fails { CryptoError }` — FIPS 202 §6.1 (`c = 512`, rate 136, pad10*1 with `0x06..0x80`).
- `sha3_512(data: [u8]) -> [u8; 64] fails { CryptoError }` — FIPS 202 §6.1 (`c = 1024`, rate 72, pad10*1 with `0x06..0x80`).
- `shake128_init(data: [u8]) -> ShakeState fails { CryptoError }` — initializes SHAKE128 (rate 168) and absorbs `data` without finalizing.
- `shake256_init(data: [u8]) -> ShakeState fails { CryptoError }` — initializes SHAKE256 (rate 136) and absorbs `data` without finalizing.
- `shake_absorb(mut st: ShakeState, data: [u8]) fails { CryptoError }` — absorbs additional bytes before squeezing; fails `.InvalidState` if `squeezing == true` or `rate`/`pos` are invalid.
- `shake_squeeze(mut st: ShakeState, mut out: [u8]) fails { CryptoError }` — on first call (`!squeezing`), applies FIPS 202 §6.2 pad10*1 with `0x1f` (XORing `0x80` at byte `rate - 1`), permutes, and sets `squeezing = true`; copies `out.len()` bytes across arbitrary block boundaries. Fails `.InvalidState` if `rate`/`pos` are invalid.
- `shake_wipe(mut st: ShakeState)` — wipes all sponge lanes and staging buffer via volatile stores (also wipes counters).
- `shake128(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }` — one-shot SHAKE128 (`out_len == 0` returns empty `Vec`; wipes sponge state before returning).
- `shake256(data: [u8], out_len: u64) -> Vec<u8> fails { CryptoError }` — one-shot SHAKE256 (`out_len == 0` returns empty `Vec`; wipes sponge state before returning).
- All one-shot functions wipe their sponge state before returning (including on error).

### 2.14 ML-KEM-768 (`ml_kem_768.blood`, prefix `mlk_`, FIPS 203 — Wave 2a)

NIST FIPS 203 final ML-KEM-768 (`n = 256`, `q = 3329`, `k = 3`, `eta_1 = 2`, `eta_2 = 2`, `d_u = 10`, `d_v = 4`), reusing `sha3_*` and `shake*` from §2.13:

- Constants: `MLKEM768_K = 3`, `MLKEM768_EK_LEN = 1184`, `MLKEM768_DK_LEN = 2400`, `MLKEM768_CT_LEN = 1088`, `MLKEM768_SS_LEN = 32`, `MLKEM768_SEED_LEN = 32`.
- `MlKem768Keypair { ek: Vec<u8>, dk: Vec<u8> }` (callers must wipe `dk` via `wipe_bytes`).
- `MlKem768Encap { ct: Vec<u8>, ss: [u8; 32] }` (callers must wipe `ss` via `wipe_bytes`).
- `mlkem768_keygen_internal(d: [u8; 32], z: [u8; 32]) -> MlKem768Keypair fails { CryptoError }`:
  - FIPS 203 Algorithm 16 (`G(d || 3)` with final domain-separation byte `k = 3`). Returns `ek` (1,184 B) and `dk = dk_PKE || ek || H(ek) || z` (2,400 B).
  - Wipes `(rho, sigma)`, secret polynomials `s`, `e`, and NTT scratch before returning.
- `mlkem768_encaps_internal(ek: [u8], m: [u8; 32]) -> MlKem768Encap fails { CryptoError }`:
  - FIPS 203 §7.2 encapsulation key check: rejects `ek.len() != 1184` with `.InvalidEncoding`; rejects any 12-bit decoded coefficient of `t_hat` `>= 3329` with `.NonCanonical`.
  - FIPS 203 Algorithm 17: `(K, r) = G(m || H(ek))`, `ct = K-PKE.Encrypt(ek, m, r)`. Wipes `r`, noise polynomials, and scratch.
- `mlkem768_decaps(dk: [u8], ct: [u8]) -> [u8; 32] fails { CryptoError }`:
  - FIPS 203 §7.3 input checks: rejects `dk.len() != 2400` or `ct.len() != 1088` with `.InvalidEncoding`; rejects `ct_eq(H(dk[1152..2336]), dk[2336..2368]) == false` with `.InvalidEncoding`.
  - FIPS 203 Algorithm 18: decrypts `m'`, computes `(K', r') = G(m' || h)`, `K_bar = J(z || ct)`, re-encrypts `ct' = K-PKE.Encrypt(ek, m', r')`, and selects `K'` iff `ct_eq(ct, ct')` else `K_bar` using **constant-time byte selection** (`std.crypto.ct_select_u8` — never branches or fails on ciphertext mismatch).
  - Constant-time arithmetic throughout (Montgomery/Barrett reduction, no secret-dependent division or branches; `Compress`/`Decompress` use exact integer arithmetic with round-half-up via `((x << d) + 1664) * 80635 >> 28` or equivalent). Wipes all secret intermediates on every exit.

### 2.15 X-Wing Hybrid KEM (`xwing.blood`, prefix `xw_`, ePrint 2024/039 — Wave 2a)

Production v1 hybrid KEM (`kem_id = 0x01`, D1) combining FIPS 203 ML-KEM-768 and RFC 7748 X25519 per Barbosa et al. (IACR CiC 2024, ePrint 2024/039) and `draft-connolly-cfrg-xwing-kem`:

- Constants: `XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]` (`\.//^\`), `XWING_PK_LEN = 1216`, `XWING_SK_LEN = 32` (compact seed), `XWING_ESEED_LEN = 64`, `XWING_CT_LEN = 1120`, `XWING_SS_LEN = 32`.
- `XWingKeypair { pk: Vec<u8>, sk: [u8; 32] }` (callers must wipe `sk`).
- `XWingEncap { ct: Vec<u8>, ss: [u8; 32] }` (callers must wipe `ss`).
- `ExpandDecapsulationKey(seed[32])`: `expanded = shake256(seed, 96)`, `(pk_M, dk_M) = mlkem768_keygen_internal(expanded[0..32], expanded[32..64])`, `sk_X = expanded[64..96]`, `pk_X = x25519_public(sk_X)`.
- `Combiner(ss_M, ss_X, ct_X, pk_X) = sha3_256(ss_M || ss_X || ct_X || pk_X || XWING_LABEL)` (134 bytes, verified against `draft-connolly-cfrg-xwing-kem` / ePrint 2024/039 test vectors).
- Raw X25519 rule: per X-Wing's spec, `ss_X = X25519(sk, peer)` does **not** abort on all-zero outputs (catch `CryptoError.BadKeyShare` from `x25519_shared` and substitute `[0; 32]`) so `xwing_decaps` preserves IND-CCA2 implicit rejection even on low-order `ct_X`.
- `xwing_keygen_derand(seed: [u8; 32]) -> XWingKeypair fails { CryptoError }`: expands `seed`, returns `pk = pk_M || pk_X` (1,216 B) and `sk = seed`, wiping `expanded`, `dk_M`, and `sk_X`.
- `xwing_encaps_derand(pk: [u8], eseed: [u8; 64]) -> XWingEncap fails { CryptoError }`: rejects `pk.len() != 1216` with `.InvalidEncoding` (and non-canonical `pk_M` with `.NonCanonical`). Sets `ek_X = eseed[32..64]`, `ct_X = x25519_public(ek_X)`, `ss_X = raw_x25519(ek_X, pk[1184..1216])`, `(ct_M, ss_M) = mlkem768_encaps_internal(pk[0..1184], eseed[0..32])?`, `ct = ct_M || ct_X`, `ss = Combiner(ss_M, ss_X, ct_X, pk[1184..1216])`. Wipes `ek_X`, `ss_X`, `ss_M`, and combiner buffer.
- `xwing_decaps(seed: [u8; 32], ct: [u8]) -> [u8; 32] fails { CryptoError }`: rejects `ct.len() != 1120` with `.InvalidEncoding`. Expands `seed`, computes `ss_M = mlkem768_decaps(dk_M, ct[0..1088])?`, `ss_X = raw_x25519(sk_X, ct[1088..1120])`, returns `Combiner(ss_M, ss_X, ct[1088..1120], pk_X)`. Wipes `expanded`, `dk_M`, `sk_X`, `ss_M`, `ss_X`, and combiner buffer on every exit.

### 2.16 Noise Protocol Framework rev 34 (`noise.blood`, prefix `ns_` — Wave 2a)

Strictly standard Noise rev 34 supporting `Noise_IKpsk2_25519_ChaChaPoly_SHA256` (D5 pinned 1-RTT sync) and `Noise_XXpsk0_25519_ChaChaPoly_SHA256` (D6 QR pairing), reusing `x25519_*`, `sha256`, `hmac_sha256`, `chacha20_poly1305_*`, and `wipe_bytes`:

- Constants: `NOISE_PROTO_IKPSK2 = "Noise_IKpsk2_25519_ChaChaPoly_SHA256"`, `NOISE_PROTO_XXPSK0 = "Noise_XXpsk0_25519_ChaChaPoly_SHA256"`, `NOISE_KEY_LEN = 32`, `NOISE_HASH_LEN = 32`, `NOISE_TAG_LEN = 16`, `NOISE_MAX_MSG_LEN = 65535`, `NOISE_MAX_NONCE = 0xffff_ffff_ffff_fffe`.
- Types: `NoiseRole { Initiator, Responder }`, `NoisePattern { IKpsk2, XXpsk0 }`, opaque `@derive(Copy)` `NoiseCipherState`, opaque `@derive(Copy)` `NoiseHandshake`, and `@derive(Copy)` `NoiseTransport { send_cipher: NoiseCipherState, recv_cipher: NoiseCipherState, handshake_hash: [u8; 32], remote_static: Option<[u8; 32]>, priv wiped: bool }`.
- Noise rev 34 rules:
  - Both protocol names are 36 bytes (`> 32`), so `InitializeSymmetric` sets `h = sha256(protocol_name)` and `ck = h`, then `MixHash(prologue)`.
  - `HKDF(ck, ikm, num_outputs)` uses Noise's `hmac_sha256` (1, 2, or 3 outputs with trailing `0x01`/`0x02`/`0x03`).
  - `ChaChaPoly` 12-byte nonce is `[0, 0, 0, 0] || u64_le(n)`. Reject `n == u64::MAX` with `.MessageLimit`.
  - **PSK modifier (§9.2):** because both patterns contain a `psk` token, processing `e` MUST call `MixKey(e.public_key)` (when writing) and `MixKey(re)` (when reading) immediately after `MixHash`.
  - `IKpsk2`: pre-message `<- s`; msg 0 (`I->R`): `e, es, s, ss`; msg 1 (`R->I`): `e, ee, se, psk`.
  - `XXpsk0`: no pre-message; msg 0 (`I->R`): `psk, e`; msg 1 (`R->I`): `e, ee, s, es`; msg 2 (`I->R`): `s, se`.
  - All DH outputs check for all-zero via `x25519_shared` (`.BadKeyShare`).
- `noise_init_handshake(pattern, role, prologue, local_static_sk, local_ephemeral_sk, remote_static_pk, psk) -> NoiseHandshake fails { CryptoError }`: `IKpsk2` + `Initiator` requires `.Some(rs)`; all other combinations require `.None` (else `.BadParam`).
- `noise_write_message(mut hs, payload) -> Vec<u8> fails { CryptoError }`: fails `.InvalidState` if wrong turn or handshake finished/split, `.OutputTooLong` if output `> 65535` bytes, `.BadKeyShare` on all-zero DH (rolling back `hs` on failure).
- `noise_read_message(mut hs, message) -> Vec<u8> fails { CryptoError }`: fails `.InvalidState` if wrong turn or finished/split, `.OutputTooLong` if `message.len() > 65535`, `.InvalidEncoding` if truncated, `.BadKeyShare` on all-zero DH, `.BadTag` on AEAD failure. **Must restore `hs` to its pre-call snapshot on any error** so WireGuard-style silent drop cannot corrupt state.
- `noise_split(mut hs) -> NoiseTransport fails { CryptoError }`: requires completed handshake (2 messages for `IKpsk2`, 3 for `XXpsk0`) and `!split_done` (else `.InvalidState`). Derives `(k1, k2) = HKDF(ck, b"", 2)`; `Initiator` sends on `k1`/recvs on `k2`, `Responder` swaps. Copies `handshake_hash = h` and `remote_static`, marks `split_done = true`, and wipes `hs` secret fields.
- `noise_encrypt(mut tr, aad, plain) -> Vec<u8> fails { CryptoError }`: rejects `wiped` (`.InvalidState`), `send_cipher.n == u64::MAX` (`.MessageLimit`), `plain.len() + 16 > 65535` (`.OutputTooLong`). Increments `send_cipher.n`.
- `noise_decrypt(mut tr, aad, ciphertext) -> Vec<u8> fails { CryptoError }`: rejects `wiped` (`.InvalidState`), `recv_cipher.n == u64::MAX` (`.MessageLimit`), `ciphertext.len() > 65535` (`.OutputTooLong`), short/tampered ciphertext (`.BadTag`) **without incrementing `recv_cipher.n`**.
- `noise_wipe_handshake(mut hs)` / `noise_wipe_transport(mut tr)`: wipe all secret key/chaining fields via volatile stores and mark `split_done = true` / `wiped = true`.

### 2.17 CPace Balanced PAKE (`cpace.blood`, prefix `cp_`, `draft-irtf-cfrg-cpace` — Wave 2a)

Initiator-Responder (IR) mode `CPaceRistretto255` over Ristretto255 (§2.12) and SHA-512 (§2.2) for D6 spoken/typed-code pairing:

- Constants: `CPACE_DSI = "CPaceRistretto255"`, `CPACE_S_IN_BYTES = 128`, `CPACE_MSG_LEN = 32`, `CPACE_SCALAR_LEN = 32`, `CPACE_ISK_LEN = 64`.
- Types: `CpaceRole { Initiator, Responder }`, opaque non-`Copy` `CpaceState`.
- Length-value concatenation `lv_cat(x_0, ..., x_k)`: `prepend_len(x_0) || ... || prepend_len(x_k)` where `prepend_len(x) = uleb128(x.len()) || x` (`draft-irtf-cfrg-cpace` §7.1).
- `cpace_calculate_generator(prs: [u8], ci: [u8], sid: [u8]) -> RistrettoPoint fails { CryptoError }`:
  - `used = 1 + len(prepend_len(prs)) + len(prepend_len(CPACE_DSI))`; `len_zpad = if used >= 128 { 0 } else { 128 - used }`.
  - `gen_str = lv_cat(CPACE_DSI, prs, zpad(len_zpad), ci, sid)`.
  - Returns `r255_from_uniform_bytes(sha512(gen_str))?`, wiping `gen_str` and hash buffer before returning.
- `cpace_init(role: CpaceRole, prs: [u8], ci: [u8], sid: [u8], ad: [u8], ephemeral_scalar: [u8; 32]) -> (CpaceState, [u8; 32]) fails { CryptoError }`:
  - Computes `G = cpace_calculate_generator(prs, ci, sid)?`, `Y = r255_mul(G, ephemeral_scalar)?`.
  - Rejects identity `Y` with `.BadKeyShare`. Encodes `msg = r255_encode(Y)?` and stores `(role, ephemeral_scalar, msg, sid, ad, finished: false)` in `CpaceState`.
- `cpace_finish(mut state: CpaceState, peer_msg: [u8; 32], peer_ad: [u8]) -> [u8; 64] fails { CryptoError }`:
  - Fails `.InvalidState` if `state.finished == true`.
  - Decodes `peer_pt = r255_decode(peer_msg)?` (`.NonCanonical`); rejects identity `peer_pt` with `.BadKeyShare`.
  - Computes `K_pt = r255_mul(peer_pt, state.scalar)?`; rejects identity `K_pt` with `.BadKeyShare`; encodes `K = r255_encode(K_pt)?`.
  - Orders `(ya, ada, yb, adb)` as `(my_msg, ad, peer_msg, peer_ad)` for `Initiator` and `(peer_msg, peer_ad, my_msg, ad)` for `Responder`.
  - Returns `ISK = sha512(lv_cat("CPaceRistretto255_ISK", sid, K, ya, ada, yb, adb))`.
  - Marks `state.finished = true` and wipes `state.scalar`, `state.sid`, `state.ad`, `K`, and transcript buffer on **both** success and failure.
- `cpace_wipe(mut state: CpaceState)`: wipes secret state buffers and marks `finished = true`.
## 3. `pkg/db_vault` (namespace `db_vault`)

### 3.1 Vault Types & Constants (`spine.blood`, locked)

```blood
pub const VAULT_VERSION: u8 = 1u8
pub const PADME_FLOOR: u64 = 256
pub const KEM_ID_X25519: u8 = 0x00u8
pub const KEM_ID_XWING: u8 = 0x01u8
pub const SIG_ID_ED25519: u8 = 0x01u8

@derive(Copy, Eq, Show)
pub enum VaultError {
    Unwired,
    InvalidParam,
    InvalidPadding,
    Truncated,
    BadChecksum,
    Uncorrectable,
    DuplicateDot,
    Equivocation,
    Unauthorized,
    MissingParent,
    BadVersion,
    InvalidFormat,
    InvalidState,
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
### 3.5 Signed `EpochManifest` DAG (`epoch.blood`, prefix `ep_`, D3 — Wave 2a)

Signed membership/key-rotation manifest nodes and `O(N)` HPKE Base X25519 epoch-key wrapping (D3):

- Constants: `EPOCH_ID_DOMAIN = "deadbolt.v1.epoch"`, `EPOCH_SIG_DOMAIN = "deadbolt.v1.epoch-sig"`, `EPOCH_WRAP_DOMAIN = "deadbolt.v1.epoch-wrap"`, `EPOCH_KEY_LEN = 32`, `EPOCH_PREKEY_LAST_RESORT = 0`.
- Types:
  - `MemberRole { RecoveryRoot, Admin, Member, ReadOnly }` (wire tags `0, 1, 2, 3`).
  - `DeviceRecord { device_id: DeviceId, role: MemberRole, ed_pk: [u8; 32], kem_lr_pk: [u8; 32], active: bool }`.
  - `WrappedEpochKey { device_id: DeviceId, prekey_id: u64, kem_id: u8, enc: Vec<u8>, ct: Vec<u8> }`.
  - `EpochManifest { version: u8, vault_id: VaultId, seq: u64, parents: Vec<EpochId>, members: Vec<DeviceRecord>, wrapped_keys: Vec<WrappedEpochKey>, signer: DeviceId, sig: [u8; 64] }`.
- Canonical byte layouts (all multi-byte integers little-endian; any `u32_le` length/count `> 0xffff_ffff` fails `.InvalidFormat`):
  - `epoch_header_bytes` (excludes `wrapped_keys` and `sig`, used for `epoch_id` so wraps can bind the real `EpochId` without circularity):
    - `version[1] || vault_id[32] || u64_le(seq)`
    - `u32_le(|parents|) || parents[i].bytes[32]...`
    - `u32_le(|members|) || (device_id[32] || role[1] || ed_pk[32] || kem_lr_pk[32] || active[1])...`
    - `signer[32]`
  - `epoch_canonical_bytes` (excludes `sig`, keeps `wrapped_keys`, used for signing/verifying):
    - `version[1] || vault_id[32] || u64_le(seq)`
    - `u32_le(|parents|) || parents[i].bytes[32]...`
    - `u32_le(|members|) || (device_id[32] || role[1] || ed_pk[32] || kem_lr_pk[32] || active[1])...`
    - `u32_le(|wrapped_keys|) || (device_id[32] || u64_le(prekey_id) || kem_id[1] || u32_le(|enc|) || enc || u32_le(|ct|) || ct)...`
    - `signer[32]`
- `epoch_header_bytes(manifest: EpochManifest) -> Vec<u8> fails { VaultError }`.
- `epoch_canonical_bytes(manifest: EpochManifest) -> Vec<u8> fails { VaultError }`.
- `epoch_id(manifest: EpochManifest) -> EpochId fails { VaultError }` — `EpochId { bytes: db_crypto.blake3_derive_key(EPOCH_ID_DOMAIN, header) }` where `header = epoch_header_bytes(manifest)?`.
- `epoch_sign(mut manifest: EpochManifest, signer_ed_seed: [u8; 32]) fails { VaultError }` — sets `manifest.sig = ed25519_sign(signer_ed_seed, blake3_derive_key(EPOCH_SIG_DOMAIN, canonical))`, wiping the digest.
- `epoch_verify(manifest: EpochManifest) fails { VaultError }` — self-consistency checks (callers/DAG layer must separately verify `VaultId`, `DeviceId` key-binding derivation, parent-DAG existence/monotonic `seq`/prior-epoch signer authorization, and revocation-dominance merge rules; `key_cmt` will be added when `epoch` integrates with `db_sync` in Wave 3):
  1. `version == VAULT_VERSION` (else `.BadVersion`).
  2. `seq == 0` requires `parents.len() == 0` (else `.InvalidFormat`); `seq > 0` requires `parents.len() > 0` (else `.MissingParent`).
  3. `parents` strictly ascending by `bytes`, `members` strictly ascending by `device_id.bytes` (no duplicate devices), `wrapped_keys` strictly ascending by `(device_id.bytes, prekey_id)` (no duplicates) (else `.InvalidFormat`).
  4. `signer` appears in `members` with `active == true` and role `RecoveryRoot` or `Admin`; genesis (`seq == 0`) requires `RecoveryRoot` (else `.Unauthorized`).
  5. Strict `db_crypto.ed25519_verify(signer_rec.ed_pk, digest, manifest.sig)` (else `.Crypto { err: .BadSignature }`).
- `epoch_wrap_key_x25519(vault_id, epoch, recipient, prekey_id, recipient_pk, epoch_key, ikm_e) -> WrappedEpochKey fails { VaultError }` — calls `db_crypto.hpke_seal_base_with_ephemeral` with `info = "deadbolt.v1.epoch-wrap" || vault_id[32] || epoch[32] || recipient[32] || u64_le(prekey_id)` and `aad = b""`, returning `kem_id = KEM_ID_X25519`. Maps `CryptoError` to `.Crypto`.
- `epoch_unwrap_key_x25519(vault_id, epoch, wrapped, recipient_sk) -> [u8; 32] fails { VaultError }` — rejects `wrapped.kem_id != KEM_ID_X25519` or `wrapped.enc.len() != 32` with `.InvalidFormat`; calls `db_crypto.hpke_open_base` with matching `info` and `aad = b""`; verifies opened length == 32 (else wipes and fails `.InvalidFormat`); wipes temporary `Vec<u8>`.

### 3.6 Split Item Schema & Envelopes (`item.blood`, prefix `itm_`, D2 — Wave 2a)

Clean-sheet split `Overview` / `Detail` envelopes encrypted under distinct epoch subkeys derived from `K_e`, using Padmé padding (§3.2) and CMT-4 AEAD (§2.9):

- Constants: `ITEM_ID_LEN = 16`, `ITEM_OVERVIEW_KEY_DOMAIN = "deadbolt.v1.epoch-overview"`, `ITEM_DETAIL_KEY_DOMAIN = "deadbolt.v1.epoch-detail"`, `ITEM_TIER_OVERVIEW = 0x01`, `ITEM_TIER_DETAIL = 0x02`.
- Types:
  - `ItemKind { Login, Note, Card, Identity, SshKey, ApiSecret, Passkey }` (wire tags `0..=6`).
  - `ItemOverview { item_id: [u8; 16], kind: ItemKind, title: str, subtitle: str, origins: Vec<str>, favorite: bool, trashed: bool, tags: OrSet, updated_at: u64 }`.
  - `SecretField { name: str, value: Mvr }`.
  - `BlobRef { hash: BlobHash, key: [u8; 32], size: u64, mime: str }`.
  - `ItemDetail { fields: Vec<SecretField>, notes: Mvr, blobs: Vec<BlobRef> }`.
- `derive_epoch_subkeys(k_epoch: [u8; 32]) -> ([u8; 32], [u8; 32]) fails { VaultError }` — `(blake3_derive_key(ITEM_OVERVIEW_KEY_DOMAIN, k_epoch), blake3_derive_key(ITEM_DETAIL_KEY_DOMAIN, k_epoch))`.
- Canonical wire encoding (all integers LE; strings/bytes prefixed by `u32_le(len)` + UTF-8 bytes; booleans `0x00`/`0x01`):
  - `Dvv`: `u32_le(|entries|) || (device[32] || u64_le(counter))... || u32_le(|cloud|) || (device[32] || u64_le(counter))...` (decoder verifies `counter >= 1`, strict canonical sorting, and compacted cloud; else `.InvalidFormat`).
  - `Mvr`: `u32_le(|entries|) || (device[32] || u64_le(counter) || u32_le(|value|) || value)... || Dvv` (decoder verifies strict sort by `(device, counter)` and `counter >= 1`).
  - `OrSet`: `u32_le(|entries|) || (device[32] || u64_le(counter) || str(tag))... || Dvv` (decoder verifies strict sort by `(tag, device, counter)` and `counter >= 1`).
  - `ItemOverview`: `VAULT_VERSION[1] || ITEM_TIER_OVERVIEW[1] || item_id[16] || kind[1] || str(title) || str(subtitle) || u32_le(|origins|) || str(origins[i])... || favorite[1] || trashed[1] || OrSet(tags) || u64_le(updated_at)`.
  - `ItemDetail`: `VAULT_VERSION[1] || ITEM_TIER_DETAIL[1] || u32_le(|fields|) || (str(name) || Mvr(value))... || Mvr(notes) || u32_le(|blobs|) || (hash[32] || key[32] || u64_le(size) || str(mime))...`.
  - Decoders (`item_decode_overview`, `item_decode_detail`) reject wrong version (`.BadVersion`), short input (`.Truncated`), wrong tier tag / unknown `ItemKind` / non-0..1 bool / invalid UTF-8 / non-canonical CRDT / trailing bytes (`.InvalidFormat`).
- 82-byte CMT-4 AAD: `VAULT_VERSION[1] || vault_id[32] || epoch_id[32] || item_id[16] || tier[1]`.
- `item_seal_overview(k_overview, nonce, vault_id, epoch_id, overview) -> Vec<u8> fails { VaultError }` — `encode -> padme_pad -> cmt_seal` (tier `0x01`); wipes encoded and padded buffers on every exit.
- `item_open_overview(k_overview, nonce, vault_id, epoch_id, item_id, sealed) -> ItemOverview fails { VaultError }` — `cmt_open -> padme_unpad -> decode`; verifies `decoded.item_id == item_id` (else `.InvalidFormat`); wipes plaintext buffers on every exit.
- `item_seal_detail(k_detail, nonce, vault_id, epoch_id, item_id, detail) -> Vec<u8> fails { VaultError }` — `encode -> padme_pad -> cmt_seal` (tier `0x02`); wipes encoded and padded buffers on every exit.
- `item_open_detail(k_detail, nonce, vault_id, epoch_id, item_id, sealed) -> ItemDetail fails { VaultError }` — `cmt_open -> padme_unpad -> decode`; wipes plaintext buffers on every exit.

### 3.7 Causal Signed Delta Log (`log.blood`, prefix `log_`, D2 — Wave 2a)

Signed delta entries and an in-memory DAG/chain index with equivocation detection (P6, D2):

- Constants: `DELTA_HASH_DOMAIN = "deadbolt.v1.delta-hash"`, `DELTA_SIG_DOMAIN = "deadbolt.v1.delta"`.
- Types:
  - `DeltaKind { Epoch, ItemPut, ItemDelete, PrekeyRefill }` (wire tags `0..=3`).
  - `DeltaEntry { version: u8, vault_id: VaultId, epoch_id: EpochId, seq: u64, author: DeviceId, prev: Option<BlobHash>, parents: Vec<BlobHash>, kind: DeltaKind, payload: Vec<u8>, sig: [u8; 64] }`.
  - `LogAuthorEntry { author: DeviceId, seq: u64, hash: BlobHash }`, `LogAuthorTip { author: DeviceId, seq: u64, hash: BlobHash }`.
  - `LogIndex { heads: Vec<BlobHash>, seen: Vec<BlobHash>, tips: Vec<LogAuthorTip>, by_author_seq: Vec<LogAuthorEntry> }`.
- Canonical wire layout (`delta_encode`, LE integers):
  - Unsigned prefix: `version[1] || vault_id[32] || epoch_id[32] || u64_le(seq) || author[32] || has_prev[1] || (prev[32] if has_prev == 1) || u32_le(|parents|) || parents[i].bytes[32]... || kind[1] || u32_le(|payload|) || payload`.
  - Full entry: `unsigned_prefix || sig[64]`.
- `delta_decode(bytes: [u8]) -> DeltaEntry fails { VaultError }` — rejects wrong version (`.BadVersion`), short input (`.Truncated`), invalid `has_prev`/`kind`/unsorted or duplicate `parents`/inconsistent `seq == 0` vs `has_prev`/trailing bytes (`.InvalidFormat`).
- `delta_hash(entry: DeltaEntry) -> BlobHash fails { VaultError }` — `BlobHash { bytes: db_crypto.blake3_derive_key(DELTA_HASH_DOMAIN, delta_encode(entry)?) }`.
- `delta_sign(mut entry: DeltaEntry, author_ed_seed: [u8; 32]) fails { VaultError }` — sets `entry.sig = ed25519_sign(author_ed_seed, blake3_derive_key(DELTA_SIG_DOMAIN, unsigned_prefix))`, wiping the digest.
- `delta_verify(entry: DeltaEntry, author_ed_pk: [u8; 32], author_role: MemberRole) fails { VaultError }` — rejects `version != VAULT_VERSION` (`.BadVersion`), `author_role == MemberRole.ReadOnly` (`.Unauthorized`), unsorted/duplicate `parents` or `(seq == 0) != (prev is .None)` (`.InvalidFormat`), and invalid strict Ed25519 signature (`.Crypto { err: .BadSignature }`).
- `log_index_new() -> LogIndex fails { VaultError }`.
- `log_index_insert(mut idx: LogIndex, entry: DeltaEntry) -> BlobHash fails { VaultError }`:
  - Computes `hash = delta_hash(entry)?`.
  - Checks `entry.version == VAULT_VERSION` (`.BadVersion`), strictly sorted/unique `parents` and `(seq == 0) == (prev is .None)` (`.InvalidFormat`).
  - **Equivocation check first:** if `(entry.author, entry.seq)` is already recorded with `existing != hash`, fail `.Equivocation`. If `existing == hash` (or `hash` already in `seen`), return `hash` (idempotent no-op).
  - **Per-author chain check:** if `seq > 0`, `(author, seq - 1)` must already be indexed (else `.MissingParent`) and its recorded hash must equal `prev` (else `.InvalidFormat`).
  - **Parent check:** every `p` in `entry.parents` must already be in `seen` (else `.MissingParent`).
  - Inserts `hash` into sorted `seen`, inserts `(author, seq, hash)` into sorted `by_author_seq`, updates `tips` for `author`, removes `prev` (if any) and every `p` in `parents` from `heads`, inserts `hash` into sorted `heads`, and returns `hash`.
- `log_index_heads(idx) -> Vec<BlobHash> fails { VaultError }`, `log_index_contains(idx, hash) -> bool fails { VaultError }`, `log_index_author_tip(idx, author) -> Option<LogAuthorTip> fails { VaultError }`, `log_index_len(idx) -> u64 fails { VaultError }`.
