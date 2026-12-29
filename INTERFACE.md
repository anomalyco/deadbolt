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
- Types: `NoiseRole { Initiator, Responder }`, `NoisePattern { IKpsk2, XXpsk0 }`, and **non-`Copy`** (affine-checked in `blood-lint.json`) opaque `NoiseCipherState`, `NoiseHandshake`, and `NoiseTransport { send_cipher: NoiseCipherState, recv_cipher: NoiseCipherState, handshake_hash: [u8; 32], remote_static: Option<[u8; 32]>, priv wiped: bool }`.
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
- `noise_remote_static(hs: NoiseHandshake) -> Option<[u8; 32]>`: returns the authenticated remote static key once received (and `!hs.failed && !hs.split_done`).
- `noise_wipe_handshake(mut hs)` / `noise_wipe_transport(mut tr)`: wipe all secret key/chaining fields (plus `hs.rs` and `hs.has_rs = false` on handshakes) via volatile stores and mark `split_done = true` / `wiped = true`.
- **Datagram transport & scratch accept (`noise_dgram.blood`, prefix `ndg_` — Wave 3a / 3a.5):**
  - **Unified `Member↔Member` framing contract (D5):** Every `Member↔Member` session completes `Noise_IKpsk2` once on the initial path (relay WS:443) and calls `noise_split_datagram(hs)` producing `pair.direct` (`path_id = 1`) and `pair.relay` (`path_id = 2`) with independent 64-bit counters and 128-bit replay windows. Even over WS:443, frames use `NoiseDatagram(path_id = 2)` (no second sequential-`NoiseTransport` framing on `Member↔Member` sessions). `SyncMsg` chunks are path-agnostic and idempotent by `(hash, offset)`. Switching `relay → direct` (or back on failover) simply routes *new* outgoing datagrams onto the active `NoiseDatagram` without renegotiating Noise; late in-flight packets on the old path still decrypt cleanly on the old `NoiseDatagram` and deduplicate cleanly.
  - Constants: `NOISE_PATH_DIRECT = 1u8`, `NOISE_PATH_RELAY = 2u8`, `NOISE_DGRAM_WINDOW = 128u64`, `NOISE_DGRAM_HEADER_LEN = 9u64`, `NOISE_DGRAM_OVERHEAD = 25u64` (`path_id[1] + counter[8] + tag[16]`).
  - **Non-`Copy`** (affine-checked) types: opaque `NoiseDatagram` (exposes `path_id: u8`; private keys, `send_nonce`, 128-bit replay bitmap `has_seen`/`max_seen`/`win_lo`/`win_hi`, `failed`), `NoiseDatagramPair { direct: NoiseDatagram, relay: NoiseDatagram, handshake_hash: [u8; 32], remote_static: Option<[u8; 32]> }`, and `NoiseAcceptResult { hs: NoiseHandshake, payload: Vec<u8>, remote_static: [u8; 32] }`.
  - `noise_split_datagram(mut hs: NoiseHandshake) -> NoiseDatagramPair fails { CryptoError }`: requires finished, unsplit, non-failed `hs` (`.InvalidState`). Splits `(k_i2r, k_r2i)`, wipes `hs`, derives four distinct BLAKE3 subkeys (`"deadbolt.v1.noise-dg-direct-i2r"`, `"deadbolt.v1.noise-dg-direct-r2i"`, `"deadbolt.v1.noise-dg-relay-i2r"`, `"deadbolt.v1.noise-dg-relay-r2i"`), orients `(send_key, recv_key)` by `hs.role`, and wipes all intermediate keys.
  - `noise_dgram_encrypt(mut dg: NoiseDatagram, aad: [u8], plain: [u8]) -> Vec<u8> fails { CryptoError }`: rejects `failed` (`.InvalidState`), `send_nonce > NOISE_MAX_NONCE` (`.MessageLimit`), and `plain.len() > NOISE_MAX_MSG_LEN - NOISE_DGRAM_OVERHEAD` (`.OutputTooLong`). Emits `hdr || ct || tag` where `hdr = path_id[1] || u64_le(counter)`, authenticating `hdr || aad` with nonce `[0; 4] || u64_le(counter)`, then increments `send_nonce`.
  - `noise_dgram_decrypt(mut dg: NoiseDatagram, aad: [u8], packet: [u8]) -> Vec<u8> fails { CryptoError }`: rejects `failed` (`.InvalidState`), `packet.len() < 25` (`.BadParam`), `packet.len() > 65535` (`.OutputTooLong`), wrong `path_id` (`.BadTag`), `counter > NOISE_MAX_NONCE` (`.MessageLimit`), and stale/duplicate counters inside/below the 128-packet sliding window (`.BadTag`) **before** decrypting. On Poly1305 failure (`.BadTag`), leaves `dg` untouched (no window shift, `failed` stays `false`). Updates the 128-bit window strictly **after** AEAD succeeds.
  - `noise_wipe_datagram(mut dg)` / `noise_wipe_datagram_pair(mut p)`: volatile-zero keys/handshake hash, reset replay state, and set `failed = true`.
  - `noise_accept_ikpsk2(local_static_sk: [u8; 32], local_ephemeral_sk: [u8; 32], psk: [u8; 32], prologue: [u8], msg0: [u8]) -> NoiseAcceptResult fails { CryptoError }`: rejects `msg0.len() < 96 || msg0.len() > NOISE_MAX_MSG_LEN` with `.BadParam` before initializing a handshake, then parses `IKpsk2` msg 0 inside a fresh scratch responder handshake (wiping scratch state on any failure) so forged UDP packets cannot poison a live listener. Because `IKpsk2` mixes `psk` in msg 1 (not msg 0), callers MUST check `remote_static` against pinned peers, guard `payload` against replay, supply 32 fresh CSPRNG bytes in `local_ephemeral_sk`, and wipe `hs` on rejection.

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
- `DeviceId { bytes: [u8; 32] }` — `kdf("device-id", kem_id || sig_id || ed_pk || kem_lr_pk || noise_pk)` (also the CRDT actor ID).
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
  - `DeviceRecord { device_id: DeviceId, role: MemberRole, ed_pk: [u8; 32], kem_lr_pk: [u8; 32], noise_pk: [u8; 32], active: bool }` (with `device_id_from_keys(kem_id, sig_id, ed_pk, kem_lr_pk, noise_pk) -> DeviceId`).
  - `WrappedEpochKey { device_id: DeviceId, prekey_id: u64, kem_id: u8, enc: Vec<u8>, ct: Vec<u8> }`.
  - `EpochManifest { version: u8, vault_id: VaultId, seq: u64, parents: Vec<EpochId>, members: Vec<DeviceRecord>, wrapped_keys: Vec<WrappedEpochKey>, signer: DeviceId, sig: [u8; 64] }`.
- Canonical byte layouts (all multi-byte integers little-endian; any `u32_le` length/count `> 0xffff_ffff` fails `.InvalidFormat`):
  - `epoch_header_bytes` (excludes `wrapped_keys` and `sig`, used for `epoch_id` so wraps can bind the real `EpochId` without circularity):
    - `version[1] || vault_id[32] || genesis_nonce[32] || u64_le(seq)`
    - `u32_le(|parents|) || parents[i].bytes[32]...`
    - `u32_le(|members|) || (device_id[32] || role[1] || ed_pk[32] || kem_lr_pk[32] || noise_pk[32] || active[1])...`
    - `key_cmt[32] || signer[32]`
  - `epoch_canonical_bytes` (excludes `sig`, keeps `wrapped_keys`, used for signing/verifying):
    - `version[1] || vault_id[32] || genesis_nonce[32] || u64_le(seq)`
    - `u32_le(|parents|) || parents[i].bytes[32]...`
    - `u32_le(|members|) || (device_id[32] || role[1] || ed_pk[32] || kem_lr_pk[32] || noise_pk[32] || active[1])...`
    - `key_cmt[32] || u32_le(|wrapped_keys|) || (device_id[32] || u64_le(prekey_id) || kem_id[1] || u32_le(|enc|) || enc || u32_le(|ct|) || ct)...`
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
- `log_index_heads(idx) -> Vec<BlobHash> fails { VaultError }`, `log_index_contains(idx, hash) -> bool fails { VaultError }`, `log_index_author_tip(idx, author) -> Option<LogAuthorTip> fails { VaultError }`, `log_index_export_authors(idx) -> Vec<LogAuthorTip>` (strictly ascending by `author.bytes`), `log_index_len(idx) -> u64 fails { VaultError }`.
- `log_index_seed(mut idx: LogIndex, authors: Vec<LogAuthorTip>, heads: Vec<BlobHash>) fails { VaultError }` — seeds an empty `LogIndex` (else `.InvalidState`) with strictly ascending unique `authors` and `heads` (else `.InvalidParam`) so post-compaction inserts continue from `tip.seq + 1` with `prev == Some(tip.hash)`, accept seeded `heads`/`author` tips as parents, and reject replayed/lower `seq <= tip.seq` with `.Equivocation`.

### 3.8 Item Templates (`template.blood`, prefix `tpl_`, D2 — Wave 4b)

Lean built-in item templates, user-created custom templates, validation, and canonical binary list encoding (pure `caps: []`, zero `ffi:`, zero `unsafe`):

- Constants: `TPL_VERSION = 1u8`, `TPL_MAX_FIELDS = 32u64`, `TPL_MAX_CUSTOM = 64u64`, `TPL_MAX_ID_LEN = 64u64`, `TPL_MAX_NAME_LEN = 128u64`.
- Types:
  - `FieldKind { Text, Secret, Url, Email, Multiline, Totp }` (`@derive(Copy, Eq, Show)`, wire tags `0..=5`).
  - `TemplateFieldSpec { name: str, label: str, kind: FieldKind, required: bool }`.
  - `Template { id: str, name: str, fields: Vec<TemplateFieldSpec>, is_builtin: bool }`.
- `tpl_builtins() -> Vec<Template>` — returns the 4 built-in templates (`login`, `credit_card`, `api_credential`, `ssh_key`), each with `is_builtin = true`.
- `tpl_find(id: str, custom: [Template]) -> Option<Template>` — searches `tpl_builtins()` first, then `custom`.
- `tpl_validate(t: Template) fails { VaultError }` — validates non-empty `id` (`[a-z0-9_-]`, `<= TPL_MAX_ID_LEN`), non-empty `name` (`<= TPL_MAX_NAME_LEN`), `fields.len() <= TPL_MAX_FIELDS`, non-empty unique field `name` (`[a-z0-9_-]`, `<= TPL_MAX_ID_LEN`), non-empty `label` (`<= TPL_MAX_NAME_LEN`). Fails `.InvalidParam` on error.
- `tpl_encode_list(custom: [Template]) -> Vec<u8> fails { VaultError }` — rejects `custom.len() > TPL_MAX_CUSTOM`, `is_builtin == true`, invalid templates, duplicate `id`s, or `id`s colliding with `tpl_builtins()` (`.InvalidParam`). Canonical layout: `TPL_VERSION[1] || u32_le(|custom|) || (str(id) || str(name) || u32_le(|fields|) || (str(name) || str(label) || kind[1] || required[1])...)...` (all strings `u32_le(len) || utf8`).
- `tpl_decode_list(buf: [u8]) -> Vec<Template> fails { VaultError }` — rejects wrong version (`.BadVersion`), truncation (`.Truncated`), trailing bytes, invalid UTF-8, unknown `FieldKind`, non-`0..=1` bool, `> TPL_MAX_CUSTOM`, duplicate/built-in-colliding `id`s, or invalid templates (`.InvalidFormat`). Sets `is_builtin = false` on every decoded entry.

## 4. `pkg/db_store` (namespace `db_store`)

Local immutable storage over `std.sys.Fs` (`caps: [.Fs]`, `test_caps: [.Fs]`, zero `ffi:`, zero `unsafe`). Dependencies: `db_crypto` (`caps: []`), `db_vault` (`caps: []`). Production code uses `std.os.SyncMode.Stable` (`F_FULLFSYNC` on Darwin, `fsync` on Linux/BSD) and `std.sys.Fs.sync_dir_os(std.path.OsPath.from_str(dir))`; tests run deterministically with `provide { std.sys.Fs = std.sys.MemFs } { ... }`.

### 4.1 Store Types, Constants & Path Helpers (`spine.blood`, locked)

```blood
pub const WAL_MAGIC: [u8; 4] = [0x44, 0x57, 0x41, 0x4c]  // "DWAL"
pub const PACK_MAGIC: [u8; 4] = [0x44, 0x50, 0x41, 0x4b] // "DPAK"
pub const HEAD_MAGIC: [u8; 4] = [0x44, 0x48, 0x45, 0x44] // "DHED"
pub const STORE_VERSION: u8 = 1u8
pub const HEAD_MAX_TIPS: u64 = 1024

@derive(Copy, Eq, Show)
pub enum StoreError {
    Unwired, Io, Corrupt, Rollback, NotFound, Truncated,
    AlreadyExists, InvalidParam, BadSignature, BadVersion, Vault, Crypto,
}

pub struct LocalHead {
    version: u8,
    vault_id: db_vault.VaultId,
    seq: u64,
    epoch_id: db_vault.EpochId,
    pack_gen: u64,
    pack_digest: [u8; 32], // BLAKE3 digest pinning `gen-<pack_gen>.pack` (all-zero when `pack_gen == 0`)
    wal_seg: u64,
    wal_offset: u64,
    tips: Vec<db_vault.BlobHash>,
    author_tips: Vec<db_vault.LogAuthorTip>, // per-author baseline tips at start of `wal_seg` (set on compact; empty when `pack_gen == 0`)
    baseline_tips: Vec<db_vault.BlobHash>,   // DAG head baseline at start of `wal_seg` (set on compact; empty when `pack_gen == 0`)
    signer: db_vault.DeviceId,
    sig: [u8; 64],
}
```

Live path helpers (trailing `/` trimmed from `root`; `"/"` preserved; `""` yields relative paths; numeric suffixes are plain base-10 `u64`; hashes are 64 lowercase hex chars sharded by their first byte `<xx>`):
- `wal_path(root: str, seg: u64) -> str` — `<root>/wal/seg-<seg>.log`
- `pack_path(root: str, gen: u64) -> str` — `<root>/packs/gen-<gen>.pack`
- `object_path(root: str, hash: db_vault.BlobHash) -> str` — `<root>/objects/<xx>/<hex>.obj`
- `blob_path(root: str, hash: db_vault.BlobHash) -> str` — `<root>/blobs/<xx>/<hex>.blob`
- `head_path(root: str, seq: u64) -> str` — `<root>/heads/head-<seq>.signed`

### 4.2 Framed WAL (`wal.blood`, prefix `wal_`, D4 — Wave 2b)

- Constants: `WAL_HEADER_LEN = 8`, `WAL_TAG_LEN = 8`, `WAL_OVERHEAD_LEN = 16`, `WAL_MAX_RECORD_LEN = 32 * 1024 * 1024`.
- Wire layout (LE integers): `WAL_MAGIC[4] || u32_le(len) || payload || blake3_hash(WAL_MAGIC || u32_le(len) || payload)[0..8]`.
- `WalScanResult { records: Vec<Vec<u8>>, valid_offset: u64, truncated: bool }`.
- `wal_encode_record(payload: [u8]) -> Vec<u8> fails { StoreError }` — rejects `payload.len() > WAL_MAX_RECORD_LEN` (`.InvalidParam`); maps crypto errors to `.Crypto`.
- `wal_decode_record(bytes: [u8]) -> Vec<u8> fails { StoreError }` — single exact frame; rejects short input (`.Truncated`), bad magic / `len > WAL_MAX_RECORD_LEN` / trailing bytes / checksum mismatch via `db_crypto.ct_eq` (`.Corrupt`).
- `wal_scan_records(bytes: [u8]) -> WalScanResult fails { StoreError }` — scans consecutive frames from offset 0; stops cleanly at the first incomplete, oversized, or corrupt frame (`.Truncated`, `.Corrupt`, `.BadVersion`) setting `valid_offset` to the end of the last valid record and `truncated = (valid_offset < bytes.len())`, while propagating `.Crypto` and other unexpected errors.

### 4.3 Compacted Checkpoint Pack (`pack.blood`, prefix `pk_`, D4 — Wave 2b)

- Constants: `PACK_HEADER_LEN = 100`, `PACK_INDEX_ENTRY_LEN = 40`, `PACK_DIGEST_LEN = 32`, `PACK_MAX_ENTRIES = 1_000_000`.
- Types: `PackEntry { item_id: [u8; 16], sealed_overview: Vec<u8>, sealed_detail: Vec<u8> }`, `PackOverview { item_id: [u8; 16], sealed_overview: Vec<u8> }`, `PackFile { version: u8, vault_id: VaultId, epoch_id: EpochId, pack_gen: u64, entries: Vec<PackEntry> }`, `PackOverviewSet { version: u8, vault_id: VaultId, epoch_id: EpochId, pack_gen: u64, overviews: Vec<PackOverview> }`.
- Canonical wire layout (LE integers; entries strictly ascending by `item_id[16]`):
  - Header (100 B): `PACK_MAGIC[4] || version[1] || reserved[3] (zeros) || vault_id[32] || epoch_id[32] || u64_le(pack_gen) || u32_le(n) || u64_le(ov_region_len) || u64_le(dt_region_len)`.
  - Index table (`n * 40` B): `(item_id[16] || u64_le(ov_off) || u32_le(ov_len) || u64_le(dt_off) || u32_le(dt_len))...` (contiguous offsets starting at 0 in each region).
  - Overview region (`ov_region_len` B) + `overview_digest[32] = blake3_hash(header || index || overview_region)`.
  - Detail region (`dt_region_len` B) + `pack_digest[32] = blake3_hash(header || index || overview_region || overview_digest || detail_region)`.
- `pack_encode(pack: PackFile) -> Vec<u8> fails { StoreError }` — rejects wrong version (`.BadVersion`), `n > PACK_MAX_ENTRIES`, unsorted/duplicate `item_id`, or envelope length `> u32::MAX` (`.InvalidParam`).
- `pack_decode(bytes: [u8]) -> PackFile fails { StoreError }` — verifies header, magic, version, zero reserved bytes, exact length (no trailing bytes; short -> `.Truncated`), sorted unique `item_id`s, contiguous offsets, `overview_digest`, and `pack_digest`.
- `pack_read_overviews(bytes: [u8]) -> PackOverviewSet fails { StoreError }` — zero-KDF overview-only reader (accepts strictly `bytes.len() == prefix_len` or `bytes.len() == total`). Verifies header, index table (including `ov_*` and `dt_*` offset/length contiguity and bounds), and `overview_digest`. Must **never** slice, copy, hash, or decode the detail region or `pack_digest`.

### 4.4 Signed `LocalHead` (`head.blood`, prefix `hd_`, D4 — Wave 2b)

- Constants: `HEAD_SIG_DOMAIN = "deadbolt.v1.local-head"`, `HEAD_SIG_LEN = 64`, `HEAD_MAX_TIPS = 1024`.
- Canonical unsigned bytes (`head_canonical_bytes`): `HEAD_MAGIC[4] || version[1] || vault_id[32] || u64_le(seq) || epoch_id[32] || u64_le(pack_gen) || pack_digest[32] || u64_le(wal_seg) || u64_le(wal_offset) || u32_le(|tips|) || tips[i].bytes[32]... || u32_le(|author_tips|) || (author_tips[i].author.bytes[32] || u64_le(author_tips[i].seq) || author_tips[i].hash.bytes[32])... || u32_le(|baseline_tips|) || baseline_tips[i].bytes[32]... || signer[32]` (`pack_digest` is all-zero when `pack_gen == 0`, otherwise the BLAKE3 digest pinning `gen-<pack_gen>.pack`).
- `tips`, `author_tips` (sorted strictly ascending by `author.bytes`), and `baseline_tips` must each have length `<= HEAD_MAX_TIPS` and strictly ascending unique keys.
- `head_canonical_bytes(head: LocalHead) -> Vec<u8> fails { StoreError }` — rejects oversized, unsorted, or duplicate `tips`/`author_tips`/`baseline_tips` with `.InvalidParam`.
- `head_sign(mut head: LocalHead, signer_ed_seed: [u8; 32]) fails { StoreError }` — validates `version == STORE_VERSION` (`.BadVersion`) and bounded strictly ascending unique `tips`/`author_tips`/`baseline_tips` (`.InvalidParam`), then signs `blake3_derive_key(HEAD_SIG_DOMAIN, canonical)` via `db_crypto.ed25519_sign`; wipes digest.
- `head_verify(head: LocalHead, signer_ed_pk: [u8; 32]) fails { StoreError }` — checks `version == STORE_VERSION` (`.BadVersion`), bounded strictly ascending unique `tips`/`author_tips`/`baseline_tips` (`.Corrupt`), and strict `db_crypto.ed25519_verify` (`.BadSignature`); wipes digest. **Precondition:** the caller must already bind `signer_ed_pk` to `head.signer` (`DeviceId`), e.g. via `head_verify_in_epoch`.
- `head_verify_in_epoch(head: LocalHead, manifest: db_vault.EpochManifest) fails { StoreError }` — checks `head.vault_id == manifest.vault_id` (`.Corrupt`), finds `head.signer` as an active member in `manifest.members` (`.BadSignature`), verifies `db_vault.device_id_from_keys(KEM_ID_X25519, SIG_ID_ED25519, m.ed_pk, m.kem_lr_pk, m.noise_pk) == head.signer` (`.Corrupt`), and calls `head_verify(head, m.ed_pk)`.
- `head_encode(head: LocalHead) -> Vec<u8> fails { StoreError }` — checks `version` (`.BadVersion`) and bounded strictly ascending unique `tips`/`author_tips`/`baseline_tips` (`.InvalidParam`), returns `canonical || sig[64]`.
- `head_decode(bytes: [u8]) -> LocalHead fails { StoreError }` — rejects short input (`.Truncated`), wrong magic / count `> HEAD_MAX_TIPS` / unsorted or duplicate `tips`, `author_tips`, or `baseline_tips` / trailing bytes (`.Corrupt`), and bad version (`.BadVersion`).
- `head_check_monotonic(prev_seq: u64, next_seq: u64) fails { StoreError }` — requires `next_seq > prev_seq`, else `.Rollback`.

### 4.5 Local Store (`store.blood`, prefix `str_`, D4 — Wave 2b)

All functions declare `needs { std.sys.Fs } fails { StoreError }` and map `IoKind.NotFound` -> `.NotFound`, `IoKind.Exists` -> `.AlreadyExists` (except CAS idempotent puts below), and other IO errors -> `.Io`.
- `StoreHandle { root: str }`.
- Bounded-read constants: `HEAD_MAX_BYTES = 1 MiB`, `WAL_MAX_SEGMENT_BYTES = 256 MiB`, `PACK_MAX_BYTES = 512 MiB`.
- `store_init(root: str) -> StoreHandle` — rejects empty or NUL-containing `root` (`.InvalidParam`), trims trailing slashes (preserving `"/"`), creates missing directories with mode `0o700`, and flushes each via `sync_dir_os`. Idempotent on reopen.
- `store_put_object(store, data: [u8]) -> BlobHash` / `store_put_blob(store, data: [u8]) -> BlobHash` — computes `hash = BlobHash { bytes: blake3_hash(data)? }`, ensures `<xx>` shard dir exists (mode `0o700`), stages to a sibling `.<basename>.tmp` (mode `0o600`, unlinking stale temp file if present, `errdefer` cleanup), `write_all`, `sync(fd, SyncMode.Stable)`, `close`, `link_os` + `remove_os`, `sync_dir_os(shard_dir)`. If the target already exists, verifies its BLAKE3 matches (else `.Corrupt`) and syncs both the file and shard directory. Always finishes with `sync_dir_os` on the parent `objects/` or `blobs/` directory (so a transient `EIO` after earlier shard creation recovers on retry) before returning `hash`.
- `store_get_object(store, hash) -> Vec<u8>` / `store_get_blob(store, hash) -> Vec<u8>` — rejects symlinks/non-regular files (`.Io`), reads with size bound (`.NotFound` if absent), and verifies `ct_eq(blake3_hash(bytes)?, hash.bytes)` (else `.Corrupt`).
- `store_has_object(store, hash) -> bool` — rejects symlinks (`.Io`) and returns `true` iff a regular file exists at `object_path`.
- `store_list_objects(store) -> Vec<BlobHash>` — scans `objects/<xx>/<hex>.obj` for regular non-symlink files with a valid 2-lowercase-hex shard matching the 64-lowercase-hex hash's first byte, returning strictly sorted ascending `BlobHash`es (ignoring non-matching/symlink entries).
- `store_delete_object(store, hash) -> bool` — removes `object_path(store.root, hash)` if present as a regular file, returning `true` if deleted or `false` on `NotFound`. Rejects symlinks/non-regular files (`.Io`) and calls `sync_dir_os` on the shard directory.
- `store_truncate_wal(store, seg: u64, valid_offset: u64)` — locks WAL segment `seg` exclusively, rejects symlinks (`.Io`) and `valid_offset > size` (`.InvalidParam`), truncates to `valid_offset`, and flushes with `SyncMode.Stable`.
- `store_append_wal(store, seg: u64, payload: [u8]) -> u64` — encodes via `wal_encode_record`, rejects symlinks (`.Io`), opens `OpenHow.Append` (mode `0o600`), acquires `FlockMode.Exclusive`, records pre-append `size`, runs `write_all` (truncating back to pre-append `size` on failure), `sync(fd, SyncMode.Stable)`, queries `size(fd)`, `close`, calls `sync_dir_os(wal_dir)`, returns new byte offset. Callers must call `store_truncate_wal` when `store_read_wal` reports `truncated`.
- `store_read_wal(store, seg: u64) -> WalScanResult` — rejects symlinks (`.Io`), reads segment within `WAL_MAX_SEGMENT_BYTES` (`.NotFound` if absent), and runs `wal_scan_records`.
- `store_write_pack(store, pack: PackFile)` — encodes via `pack_encode`, rejects encoded length `> PACK_MAX_BYTES` (`.InvalidParam`), writes write-once via atomic staged link (`AlreadyExists` if present) with `SyncMode.Stable` + `sync_dir_os(packs_dir)`.
- `store_read_pack(store, gen: u64) -> PackFile` — rejects symlinks (`.Io`), reads pack within `PACK_MAX_BYTES` (`.NotFound` if absent), runs `pack_decode`, and verifies `pack.pack_gen == gen` (else `.Corrupt`).
- `store_write_head(store, head: LocalHead)` — validates `version`, `|tips| <= HEAD_MAX_TIPS`, and strictly ascending unique `tips`, encodes via `head_encode`, and writes write-once via atomic staged link (`AlreadyExists` if present) with `SyncMode.Stable` + `sync_dir_os(heads_dir)`.
- `store_load_latest_head(store, signer_ed_pk: [u8; 32]) -> Option<LocalHead>` — lists `heads/`, parses canonical `head-<u64>.signed` names (rejecting leading zeros such as `head-05.signed`), sorts descending by `seq`, and returns the first valid decoded/verified head with `head.seq == filename_seq` without double decoding (or `.None`). Propagates real I/O errors (`.Io`); skips only vanished (`.NotFound`) or invalid/bad-signature files.
- `store_load_latest_head_checked(store, expected_vault_id: VaultId, signer_ed_pk: [u8; 32], min_seq: u64) -> Option<LocalHead>` — calls `store_load_latest_head`, verifies `head.vault_id == expected_vault_id` (`.Corrupt`), and fails `.Rollback` if a head exists with `min_seq > 0` and `head.seq < min_seq`.

## 5. `pkg/db_sync` (namespace `db_sync`)

Pure-Blood sync protocol primitives (`caps: []`, `test_caps: []`, zero `ffi:`, zero `unsafe`). Dependencies: `db_crypto` (`caps: []`), `db_vault` (`caps: []`).

### 5.1 Sync Types & Constants (`spine.blood`, locked — Wave 3a / 3a.5)

```blood
pub const SYNC_VERSION: u8 = 1u8
pub const SYNC_UDP_CHUNK_MAX: u64 = 1200u64
pub const SYNC_WS_CHUNK_MAX: u64 = 64512u64
pub const SYNC_MAX_OBJECT: u64 = 18 * 1024 * 1024u64
pub const SYNC_DEFAULT_QUOTA: u64 = 32 * 1024 * 1024u64
pub const SYNC_DEFAULT_MAX_ROUTES: u64 = 1024u64
pub const SYNC_MAX_INFLIGHT_PER_ROUTE: u64 = 2u64
pub const SYNC_MAX_PINS: u64 = 64u64
pub const SYNC_MAX_HAVE: u64 = 256u64
pub const SYNC_MAX_RBSR_RANGES: u64 = 256u64
pub const SYNC_MAX_RBSR_IDS: u64 = 64u64
pub const RBSR_FANOUT: u64 = 16u64
pub const RBSR_LEAF_THRESHOLD: u64 = 32u64
pub const SYNC_HANDOFF_WINDOW_EPOCHS: u64 = 8u64
pub const SYNC_MAX_HANDOFF_MANIFEST: u64 = 1024 * 1024u64
pub const SYNC_INFLIGHT_TTL_SECS: u64 = 300u64
pub const SYNC_MAX_BLOBS_PER_ROUTE: u64 = 16384u64
pub const SYNC_BLOB_OVERHEAD: u64 = 64u64
pub const SYNC_DGRAM_MAX_PLAIN: u64 = 65510u64

@derive(Copy, Eq, Show)
pub enum NodeRole { Member, Blind }

@derive(Copy, Eq, Show)
pub enum PinKind { Head, Pack, Manifest, Recovery }

@derive(Copy, Eq)
pub struct PinEntry { kind: PinKind, hash: db_vault.BlobHash, seq: u64, size: u64 }

@derive(Copy, Eq, Show)
pub enum SyncError {
    Unwired, InvalidParam, InvalidFormat, TooLarge, QuotaExceeded, Expired,
    Unauthorized, NotFound, HashMismatch, Replay, Crypto, Vault,
}
```

### 5.2 16-ary RBSR (`rbsr.blood`, prefix `rbsr_`, D5 — Wave 3a)

- Constant: `RBSR_FP_DOMAIN = "deadbolt.v1.rbsr-fp"`.
- Types: `RbsrRange { lower: BlobHash, upper: Option<BlobHash> }` (half-open `[lower, upper)`; `upper = .None` is `+infinity`), `RbsrPayload { Fingerprint { count: u64, hash: [u8; 32] }, IdList { ids: Vec<BlobHash> } }`, `RbsrEntry { range: RbsrRange, payload: RbsrPayload }`, `RbsrMsg { entries: Vec<RbsrEntry> }`, `RbsrStepResult { next: RbsrMsg, deferred: Vec<RbsrRange>, peer_missing: Vec<BlobHash>, we_want: Vec<BlobHash>, done: bool }`.
- `rbsr_cmp_hash(a, b) -> i32` — big-endian lexicographic comparison (`-1`, `0`, `1`).
- `rbsr_validate_sorted(ids: [BlobHash]) fails { SyncError }` — rejects unsorted/duplicate IDs (`.InvalidParam`).
- `rbsr_fingerprint(sorted_ids: [BlobHash]) -> [u8; 32] fails { SyncError }` — validates strictly ascending; returns `blake3_derive_key(RBSR_FP_DOMAIN, u64_le(n) || id_0 || ... || id_{n-1})`.
- `rbsr_init(local_sorted_ids: [BlobHash]) -> RbsrMsg fails { SyncError }` — emits one entry over `[[0; 32], .None)` as `.IdList` if `len <= RBSR_LEAF_THRESHOLD`, else `.Fingerprint`.
- `rbsr_pack_ranges(local_sorted_ids: [BlobHash], ranges: [RbsrRange], max_ranges: u64, max_bytes: u64) -> (RbsrMsg, Vec<RbsrRange>) fails { SyncError }` — packs deferred ranges into one budget-bounded `RbsrMsg` plus any still-deferred ranges.
- `rbsr_step(local_sorted_ids: [BlobHash], incoming: RbsrMsg, max_ranges: u64, max_bytes: u64) -> RbsrStepResult fails { SyncError }`:
  - Rejects unsorted/duplicate `local_sorted_ids` or `max_bytes < 109` (`.InvalidParam`), `incoming.entries.len() > SYNC_MAX_RBSR_RANGES`, invalid (`upper <= lower`), overlapping, or unsorted `incoming.entries`, and oversized/unsorted/duplicate/out-of-range `IdList` entries (`.InvalidFormat`). Effective budget clamps `max_ranges` to `1..=SYNC_MAX_RBSR_RANGES` and `max_bytes` to `<= SYNC_DGRAM_MAX_PLAIN`.
  - Matching `.Fingerprint` (equal `count` and `ct_eq` hash): skip (reconciled).
  - Mismatching `.Fingerprint`: if `|local_sub| <= RBSR_LEAF_THRESHOLD`, emit `.IdList(local_sub)` (splitting if needed for a tight `max_bytes`); else split into `RBSR_FANOUT` (16) contiguous sub-ranges at quantile pivots `local_sub[(i * len) / 16]` (`i = 1..16`), emitting `.IdList` or `.Fingerprint` per sub-range. Any generated range exceeding `max_ranges` or exact encoded `max_bytes` (at least 1 range allowed if it fits `max_bytes`) is pushed to `deferred` so no range is ever dropped.
  - `.IdList(peer_ids)`: validates `peer_ids` first. If `|local_sub| > SYNC_MAX_HAVE`, splits into `RBSR_FANOUT` `.Fingerprint` sub-ranges instead of growing `peer_missing` unboundedly; if `peer_missing.len() + |local_sub| > SYNC_MAX_HAVE`, emits the range as a follow-up entry; otherwise appends `local_sub \ peer_ids` to `peer_missing` and `peer_ids \ local_sub` to `we_want`. `done = next.entries.len() == 0 && deferred.len() == 0`.

### 5.3 Unified Sync Wire & Key Derivations (`sync_wire.blood`, prefix `sw_`, D5 — Wave 3a / 3a.5)

*(Replaces removed `mailbox.blood`.)*

- Domains: `SYNC_ROUTE_DOMAIN = "deadbolt.v1.sync-route"`, `SYNC_WRITE_DOMAIN = "deadbolt.v1.sync-write-ed25519"`, `SYNC_WRITE_SIG_DOMAIN = "deadbolt.v1.sync-write-sig"`, `SYNC_META_DOMAIN = "deadbolt.v1.sync-meta"`, `SYNC_PSK_DOMAIN = "deadbolt.v1.sync-psk"`, `SYNC_HANDOFF_PSK_DOMAIN = "deadbolt.v1.sync-handoff-psk"`, `SYNC_ADMIN_PIN_DOMAIN = "deadbolt.v1.sync-admin-pin-ed25519"`. Op bytes: `SYNC_OP_PUSH = 1u8`, `SYNC_OP_PIN_SET = 2u8` (`sync_pin_op(kind)` yields `2..=5` for `Head`/`Pack`/`Manifest`/`Recovery`).
- Derivations (via `blake3_derive_key`, wiping concatenated input buffers):
  - `sync_derive_route_id(k_epoch, vault_id) -> [u8; 32]`, `sync_derive_meta_key(k_epoch) -> [u8; 32]`, `sync_derive_psk(k_epoch) -> [u8; 32]`, `sync_derive_handoff_psk(k_prev_epoch) -> [u8; 32]` (distinct from `sync_derive_psk` so a handoff handshake can never be confused with a full sync handshake).
  - `sync_derive_write_keypair(k_epoch, vault_id) -> ([u8; 32], [u8; 32])` — returns deterministic per-epoch route Ed25519 `(sk_seed, pk)` (never raw `DeviceRecord.ed_pk`, preserving roster privacy P8; callers must wipe `sk_seed`). Revoking one device's write access rotates `e -> e+1`, minting a new `write_pk(e+1)` and abandoning `route_id(e)`.
  - `sync_derive_admin_pin_keypair(k_admin, epoch_id) -> ([u8; 32], [u8; 32])` — returns deterministic per-epoch admin-pin Ed25519 `(sk_seed, pk)` (callers must wipe `sk_seed`).
- `sync_sign_write(sk_seed, op, route_id, conn_nonce, msg_seq, hash, extra_u64, total_len, data_hash) -> [u8; 64]` / `sync_verify_write(pk, op, route_id, conn_nonce, msg_seq, hash, extra_u64, total_len, data_hash, sig) -> bool` — strict RFC 8032 Ed25519 signature over `"deadbolt.v1.sync-write-sig" || op[1] || route_id[32] || conn_nonce[16] || u64_le(msg_seq) || hash[32] || u64_le(extra_u64) || u64_le(total_len) || data_hash[32]`. For `PushChunk`, `extra_u64 = offset`, `total_len = total_len`, `data_hash = blake3_hash(data)`; for `PinSet`, `extra_u64 = entry.seq`, `total_len = 0`, `data_hash = [0; 32]`. `msg_seq` is 1-based (`>= 1`).
- `SyncMsg`: `Hello { version, role, route_id, conn_nonce, eviction_gen }`, `PinListReq`, `PinListResp { pins }`, `PinSet { msg_seq, entry, sig }`, `RbsrReq { msg }`, `RbsrResp { msg }`, `Have { hashes }`, `FetchReq { hash, offset, len }`, `FetchResp { hash, offset, total_len, data }`, `PushChunk { msg_seq, hash, offset, total_len, data, sig }`, `Ack { msg_seq, eviction_gen }`, `HandoffReq { from_epoch, offset, len }`, `HandoffResp { next_epoch, offset, total_len, data }`. (`eviction_gen` is `0` for `Member` or when no eviction has occurred; `sig` is `[u8; 64]`.)
- `sync_msg_encode(msg) -> Vec<u8>` / `sync_msg_decode(bytes) -> SyncMsg` (`fails { SyncError }`): strict little-endian tags `1..=13`; enforces `SYNC_VERSION`, `SYNC_MAX_*`, `SYNC_MAX_HANDOFF_MANIFEST`, `SYNC_WS_CHUNK_MAX`, `SYNC_MAX_OBJECT`, 1-based `msg_seq >= 1` on `PinSet`/`PushChunk` (`.InvalidParam` on encode, `.InvalidFormat` on decode), `PinEntry.size <= SYNC_MAX_OBJECT`, `FetchReq` `1 <= len <= SYNC_WS_CHUNK_MAX` and `offset + len <= SYNC_MAX_OBJECT`, `!(total_len > 0 && data.len() == 0)` on `FetchResp`/`PushChunk`, `HandoffReq` `1 <= len <= SYNC_WS_CHUNK_MAX` and `offset + len <= SYNC_MAX_HANDOFF_MANIFEST`, `HandoffResp` `1 <= total_len <= SYNC_MAX_HANDOFF_MANIFEST`, `1 <= data.len() <= SYNC_WS_CHUNK_MAX`, `offset + data.len() <= total_len`, valid enum bytes, no truncation, and zero trailing bytes.

### 5.4 Blind Node State (`blind_node.blood`, prefix `bn_`, D5 — Wave 3a / 3a.5)

- `BlindNodeState { quota_bytes: u64, max_routes: u64, priv routes }` (`caps: []`). Each route stores **only** Ed25519 public keys `write_pk` and `admin_pin_pk` (never any secret, so a malicious `BlindNode` cannot forge a push or pin) plus `eviction_gen: u64` (starts at `0`).
- `bn_new(quota_bytes) -> BlindNodeState`, `bn_wipe(mut st)` (clears all routes and volatile-zeroes route IDs and public keys for hygiene).
- `bn_register_route(mut st, route_id, write_pk, admin_pin_pk) fails { SyncError }` — rejects duplicate route (`.InvalidParam`) and `routes.len() >= max_routes` (`.QuotaExceeded`).
- `bn_eviction_gen(st, route_id) -> u64 fails { SyncError }` — returns the route's monotonic `eviction_gen` counter (`.NotFound` if unknown).
- `bn_evict_stale_inflight(mut st, route_id, now_secs) -> u64` — evicts inflight uploads on `route_id` idle for `>= SYNC_INFLIGHT_TTL_SECS`, returning count evicted (`0` if route unknown).
- `bn_abort_inflight(mut st, route_id, hash) -> bool` — discards the inflight upload for `hash` on `route_id` immediately, returning `true` if removed.
- `bn_handle_push(mut st, route_id, conn_nonce, mut last_seq, msg_seq, hash, offset, total_len, data, sig, now_secs) -> bool fails { SyncError }` — runs route lookup, `msg_seq >= 1`, and static bounds checks (`total_len <= SYNC_MAX_OBJECT`, `data.len() <= SYNC_WS_CHUNK_MAX`, `offset + data.len() <= total_len`, `!(total_len > 0 && data.len() == 0)`) **before** Ed25519 verification; enforces `msg_seq > last_seq` (`.Replay`) and `sync_verify_write` under `write_pk` (`.Unauthorized`, binding `offset`, `total_len`, `blake3_hash(data)`) before advancing `last_seq`; reassembles single- or multi-chunk uploads with `O(log C)` sorted-chunk binary search (`<= 2` concurrent incomplete per route, evicting stale slots after `SYNC_INFLIGHT_TTL_SECS` before rejecting `.QuotaExceeded`; rejects partial/conflicting overlaps, idempotent exact duplicate chunks); rejects new inflight uploads immediately on first chunk if `pinned_bytes + total_len + SYNC_BLOB_OVERHEAD > quota_bytes` without buffering; verifies `BLAKE3(assembled) == hash` (`.HashMismatch`); counts `SYNC_BLOB_OVERHEAD` (64 B) per stored blob plus current inflight received bytes toward `quota_bytes` and enforces `blobs.len() <= SYNC_MAX_BLOBS_PER_ROUTE`, evicting oldest **unpinned** blobs FIFO (`.QuotaExceeded` if pinned bytes leave no room) and incrementing `eviction_gen` once per evicting push (saturating at `u64::MAX`); returns `true` once committed.
- `bn_handle_pin_set(mut st, route_id, conn_nonce, mut last_seq, msg_seq, entry, sig) fails { SyncError }` — validates route existence, `msg_seq >= 1`, and `entry.size <= SYNC_MAX_OBJECT` before verifying `sig` under `admin_pin_pk` for `Manifest`/`Recovery` and `write_pk` for `Head`/`Pack` (op `sync_pin_op(entry.kind)`, `extra_u64 = entry.seq`, `total_len = 0`, `data_hash = [0; 32]`); requires stored blob (`.NotFound`) with matching `entry.size` (`.InvalidParam`); rejects `entry.seq < prev.seq` and `entry.seq == prev.seq && entry.hash != prev.hash` with `.Replay`, returning `Ok` idempotently when `entry.seq == prev.seq && entry.hash == prev.hash`.
- `bn_list_hashes(st, route_id) -> Vec<BlobHash>` (`O(N)` clone of maintained strictly ascending `sorted_hashes`), `bn_list_pins(st, route_id) -> Vec<PinEntry>`, `bn_fetch_chunk(st, route_id, hash, offset, len) -> (u64, Vec<u8>)`.

### 5.5 Direct-Only Epoch Handoff Store (`handoff.blood`, prefix `ho_`, D5 — Wave 3a.5)

- `HandoffStore { priv entries }` (`caps: []`) — bounded FIFO cache retaining at most `SYNC_HANDOFF_WINDOW_EPOCHS` (`8`) prior epochs mapping `from_epoch -> (next_epoch, sealed_manifest)`, where `sealed_manifest` is sealed under `sync_derive_meta_key(K_from_epoch)` (revoked peers see only membership transition metadata, never `K_{e+1}` or `route_id(e+1)`).
- `ho_new() -> HandoffStore`, `ho_len(st: HandoffStore) -> u64`, `ho_entry_at(st: HandoffStore, index: u64) -> Option<(EpochId, EpochId, [u8])>` (FIFO order, borrowed manifest slice).
- `ho_put(mut st, from_epoch: EpochId, next_epoch: EpochId, sealed_manifest: [u8]) fails { SyncError }` — rejects `from_epoch == next_epoch` or empty `sealed_manifest` (`.InvalidParam`) and `sealed_manifest.len() > SYNC_MAX_HANDOFF_MANIFEST` (`.TooLarge`); replaces an existing `from_epoch` entry in place, otherwise evicts the oldest entry FIFO when at capacity (`SYNC_HANDOFF_WINDOW_EPOCHS`).
- `ho_get(st: HandoffStore, from_epoch: EpochId) -> Option<(EpochId, Vec<u8>)>` — returns a cloned copy of `(next_epoch, sealed_manifest)` if present.
- `ho_fetch_chunk(st: HandoffStore, from_epoch: EpochId, offset: u64, len: u32) -> (EpochId, u64, Vec<u8>) fails { SyncError }` — fetches up to `len` bytes at `offset` (clamped to remaining bytes), returning `(next_epoch, total_len, chunk)`. Rejects `len == 0` or `offset >= total_len` (`.InvalidParam`), `len > SYNC_WS_CHUNK_MAX` (`.TooLarge`), and unknown epoch (`.NotFound`).

### 5.6 Pairing (`pairing.blood`, prefix `pr_`, D6 — Wave 3cd)

- Constants: `PAIR_VERSION = 1u8`, `PAIR_URI_PREFIX = "dbpair1:"`, `PAIR_SAS_LEN = 6u64`, `PAIR_MAX_RELAY_HINT_LEN = 128u64`, `PAIR_PROLOGUE = "deadbolt.v1.pair-prologue"`, `PAIR_SAS_DOMAIN = "deadbolt.v1.pair-sas"`, `PAIR_CPACE_CI = "deadbolt.v1.pair-cpace"`.
- Types: `QrPayload { version, psk, room_id, relay_hint, host_pk_hash }`, `PairingPhase { Init, AwaitMsg, Completed, Failed }`, `PairingResult { pair: db_crypto.NoiseDatagramPair, handshake_hash: [u8; 32], remote_static: [u8; 32], sas: [u8; 6] }`, `PairingHost`, `PairingJoiner`. `PairingResult`, `PairingHost`, and `PairingJoiner` are non-`Copy` and listed in `blood-lint.json` `affine`.
- `pr_qr_encode(p: QrPayload) -> Vec<u8> fails { SyncError }` — encodes `version[1] || u16_le(|relay_hint|) || relay_hint || room_id[16] || psk[32] || host_pk_hash[32]`. Rejects `version != 1` or `relay_hint.len() > 128` (`.InvalidParam`).
- `pr_qr_decode(buf: [u8]) -> QrPayload fails { SyncError }` — rejects wrong version, `relay_hint.len() > 128`, invalid UTF-8, truncation, or trailing bytes (`.InvalidFormat`).
- `pr_qr_uri_encode(p: QrPayload) -> str fails { SyncError }` — `"dbpair1:" || b64url_nopad(pr_qr_encode(p)?)` (RFC 4648 §5, unpadded).
- `pr_qr_uri_decode(uri: str) -> QrPayload fails { SyncError }` — strips `"dbpair1:"`, runs strict unpadded RFC 4648 §5 base64url decode (rejecting `=` padding, non-zero trailing pad bits, invalid chars), then `pr_qr_decode` (`.InvalidFormat`).
- `pr_sas_code(handshake_hash: [u8; 32]) -> [u8; 6] fails { SyncError }` — `d = blake3_derive_key(PAIR_SAS_DOMAIN, handshake_hash)`, `n = u64_le(d[0..8]) % 1_000_000`, returns 6 big-endian decimal digits in `0..=9` (`fails { SyncError }` because `blake3_derive_key` is fallible and negative controls return `.Unwired`).
- `Noise_XXpsk0` 3-message handshake (`Joiner -> Host -> Joiner -> Host`, `prologue = PAIR_PROLOGUE || room_id[16]`, empty payloads):
  - `pr_host_new_qr(local_noise_sk, psk, room_id, eph_sk) -> PairingHost fails { SyncError }`
  - `pr_joiner_new_qr(local_noise_sk, qr, eph_sk) -> PairingJoiner fails { SyncError }` (rejects `qr.version != 1` with `.InvalidParam`)
  - `pr_joiner_write_m0(mut j) -> Vec<u8> fails { SyncError }`
  - `pr_host_step_m0_write_m1(mut h, m0) -> Vec<u8> fails { SyncError }`
  - `pr_joiner_step_m1_write_m2(mut j, m1) -> (Vec<u8>, PairingResult) fails { SyncError }` — verifies `ct_eq(blake3_hash(remote_static), j.expected_host_pk_hash)` **before** emitting `m2`, splits via `noise_split_datagram`, derives `sas`, wipes `j`, sets `phase = .Completed`.
  - `pr_host_finish_m2(mut h, m2) -> PairingResult fails { SyncError }` — reads `m2`, splits via `noise_split_datagram`, derives `sas`, wipes `h`, sets `phase = .Completed`.
  - Any step failure wipes secret state, sets `phase = .Failed`, and fails `.Crypto` (or `.InvalidFormat` on wrong phase / post-completion).
  - `pr_host_wipe(mut h)`, `pr_joiner_wipe(mut j)`, `pr_result_wipe(mut r)` — volatile-zero all secret material (and `noise_wipe_datagram_pair`).
- Spoken-code CPace helper pair (using `db_crypto.cpace_init_checked`, `cpace_finish`, `cpace_confirm_tags`, `ci = PAIR_CPACE_CI`, `ad = handshake_hash`, `sid.len() >= 16`, rejecting empty `prs` with `.InvalidParam`):
  - `pr_cpace_public(prs, sid, is_joiner, my_scalar) -> [u8; 32] fails { SyncError }` — returns `Y_a` (`Initiator`) if `is_joiner` else `Y_b` (`Responder`), wiping the temporary `CpaceState`.
  - `pr_cpace_confirm(prs, sid, handshake_hash, is_joiner, peer_ya, my_scalar) -> ([u8; 32], [u8; 32]) fails { SyncError }` — returns `(my_mac, expected_peer_mac)` (`(kc_i, kc_r)` for joiner, `(kc_r, kc_i)` for host), wiping `CpaceState`, `isk`, and temporary tags.

### 5.7 Locked-Client Remote Approval (`approval.blood`, prefix `ap_`, D7 — Wave 4b)

Zero-knowledge remote credential approval messages signed with strict Ed25519 and sealed with RFC 9180 HPKE Base (`db_crypto.hpke_seal_base_with_ephemeral` / `db_crypto.hpke_open_base`; note `db_crypto` has no `hpke_seal_base` alias). Pure `caps: []`, zero `ffi:`, zero `unsafe`.

- Constants: `AP_VERSION = 1u8`, `AP_MAX_TTL_SECS = 300u64`, `AP_CLOCK_SKEW_SECS = 60u64`, `AP_MAX_QUERY = 256u64`, `AP_MAX_REASON = 256u64`, `AP_MAX_FIELDS = 16u64`, `AP_MAX_FIELD_NAME = 64u64`, `AP_MAX_FIELD_VALUE = 16384u64`, `AP_MAX_TITLE = 256u64`.
- Domain strings: `AP_REQ_INFO = "deadbolt.v1.cred-req-hpke"`, `AP_GRANT_INFO = "deadbolt.v1.cred-grant-hpke"`, `AP_DENY_INFO = "deadbolt.v1.cred-deny"`, `AP_REQ_SIG_DOMAIN = "deadbolt.v1.cred-req-sig"`, `AP_GRANT_SIG_DOMAIN = "deadbolt.v1.cred-grant-sig"`, `AP_DENY_SIG_DOMAIN = "deadbolt.v1.cred-deny-sig"`.
- Types:
  - `CredRequest { version: u8, req_id: [u8; 16], vault_id: db_vault.VaultId, requester_device_id: db_vault.DeviceId, ask_pk: [u8; 32], reply_eph_pk: [u8; 32], item_id: Option<[u8; 16]>, query: str, reason: str, created_at: u64, expires_at: u64, sig: [u8; 64] }`.
  - `CredGrantField { name: str, value: Vec<u8> }`.
  - `CredGrant { version: u8, req_id: [u8; 16], vault_id: db_vault.VaultId, approver_device_id: db_vault.DeviceId, item_id: [u8; 16], title: str, fields: Vec<CredGrantField>, issued_at: u64, expires_at: u64, sig: [u8; 64] }`.
  - `CredDeny { version: u8, req_id: [u8; 16], vault_id: db_vault.VaultId, approver_device_id: db_vault.DeviceId, reason: str, issued_at: u64, sig: [u8; 64] }`.
- Canonical wire layouts (all LE; strings/bytes prefixed by `u32_le(len)`; `unsigned_prefix || sig[64]`; decoders reject bad version/bounds/UTF-8/truncation/trailing bytes with `.InvalidFormat` or `.TooLarge`):
  - `CredRequest`: `version[1] || req_id[16] || vault_id[32] || requester_device_id[32] || ask_pk[32] || reply_eph_pk[32] || has_item_id[1] || (item_id[16] if 1) || str(query) || str(reason) || u64_le(created_at) || u64_le(expires_at) || sig[64]`.
  - `CredGrant`: `version[1] || req_id[16] || vault_id[32] || approver_device_id[32] || item_id[16] || str(title) || u32_le(|fields|) || (str(name) || bytes(value))... || u64_le(issued_at) || u64_le(expires_at) || sig[64]`.
  - `CredDeny`: `version[1] || req_id[16] || vault_id[32] || approver_device_id[32] || str(reason) || u64_le(issued_at) || sig[64]`.
- Functions (all fallible functions `fails { SyncError }`):
  - `ap_request_encode(req) -> Vec<u8>`, `ap_request_decode(buf: [u8]) -> CredRequest`.
  - `ap_seal_request(approver_kem_pk: [u8; 32], req: CredRequest, ikm: [u8]) -> (Vec<u8>, Vec<u8>)` — encodes `req`, seals via `hpke_seal_base_with_ephemeral` (`info = AP_REQ_INFO`, `aad = b""`), wipes plaintext buffer, returns `(enc[32], ct)`.
  - `ap_open_request(approver_kem_sk: [u8; 32], enc: [u8], ct: [u8]) -> CredRequest` — requires `enc.len() == HPKE_NENC`, opens via `hpke_open_base`, wipes plaintext buffer, decodes.
  - `ap_sign_request(mut req, ask_sk: [u8; 32])` — signs `blake3_derive_key(AP_REQ_SIG_DOMAIN, unsigned_prefix)` with `ask_sk`.
  - `ap_verify_request(req, ask_pk: [u8; 32], now_secs: u64)` — checks `version == AP_VERSION`, bounds, `ct_eq(req.ask_pk, ask_pk)`, `expires_at > created_at && expires_at - created_at <= AP_MAX_TTL_SECS`, `created_at <= now_secs + AP_CLOCK_SKEW_SECS` (saturating), `expires_at <= now_secs + AP_MAX_TTL_SECS + AP_CLOCK_SKEW_SECS`, `now_secs < expires_at` (else `.Expired`), and strict Ed25519 sig (else `.Unauthorized`).
  - `ap_grant_encode(grant) -> Vec<u8>`, `ap_grant_decode(buf: [u8]) -> CredGrant`.
  - `ap_seal_grant(req_eph_pk: [u8; 32], grant: CredGrant, ikm: [u8]) -> (Vec<u8>, Vec<u8>)`, `ap_open_grant(req_eph_sk: [u8; 32], enc: [u8], ct: [u8]) -> CredGrant` (`info = AP_GRANT_INFO`, `aad = b""`; wipes plaintext buffers).
  - `ap_sign_grant(mut grant, approver_ed_sk: [u8; 32])`, `ap_verify_grant(grant, approver_ed_pk: [u8; 32], expected_req_id: [u8; 16], now_secs: u64)` (checks `ct_eq(grant.req_id, expected_req_id)`, TTL, `issued_at <= now_secs + AP_CLOCK_SKEW_SECS`, `now_secs < expires_at`, and sig).
  - `ap_deny_encode(deny) -> Vec<u8>`, `ap_deny_decode(buf: [u8]) -> CredDeny`.
  - `ap_seal_deny(req_eph_pk: [u8; 32], deny: CredDeny, ikm: [u8]) -> (Vec<u8>, Vec<u8>)`, `ap_open_deny(req_eph_sk: [u8; 32], enc: [u8], ct: [u8]) -> CredDeny` (`info = AP_DENY_INFO`, `aad = b""`; wipes plaintext buffers).
  - `ap_sign_deny(mut deny, approver_ed_sk: [u8; 32])`, `ap_verify_deny(deny, approver_ed_pk: [u8; 32], expected_req_id: [u8; 16])` (checks `ct_eq(deny.req_id, expected_req_id)` and sig).
  - `ap_match_query(query: str, title: str, username: str, url: str, tags: [str]) -> bool` — ASCII case-insensitive substring match against `title`, `username`, `url`, or any tag (empty/whitespace-only `query` returns `false`).
  - `ap_wipe_grant(mut g: CredGrant)` — volatile-zeros every `g.fields[i].value`, `g.req_id`, and `g.sig`.

## 6. `pkg/db_broker` (namespace `db_broker`)

Pure-Blood agent capability broker (`caps: []`, `test_caps: []`, zero `ffi:`, zero `unsafe`). Dependencies: `db_crypto` (`caps: []`), `db_vault` (`caps: []`). **Invariant (D7, P14):** intentionally defines **no** raw-secret export variant or function anywhere in the package.

### 6.1 Broker Types & Constants (`spine.blood`, locked)

```blood
pub const BROKER_HANDLE_LEN: u64 = 16
pub const BROKER_PEER_TAG_LEN: u64 = 16
pub const BROKER_PEER_TAG_DOMAIN: str = "deadbolt.v1.broker-peer-tag"
pub const BROKER_DEFAULT_AUDIT_CAP: u64 = 4096

@derive(Copy, Eq, Show)
pub enum BrokerError {
    Unwired, InvalidHandle, Expired, Exhausted, Unauthorized, Conflicted, InvalidParam, AuditFull,
}

@derive(Copy, Eq, Show)
pub enum CapScope {
    SignSsh, SignPasskey, InjectHttpHeader, InjectEnv, TokenExchange,
}

// PeerId { bytes: [u8; 32] } and CapHandle { id: [u8; 16] } derive Copy and implement std.Eq via ct_eq.
pub struct CapPolicy { scope: CapScope, target: str, expires_at: u64, max_uses: u32, require_approval: bool }
pub struct AuditEvent { seq: u64, timestamp: u64, peer_tag: [u8; 16], scope: CapScope, allowed: bool, reason: str }
```

### 6.2 Broker State & Operations (`broker.blood`, prefix `brk_`, D7 — Wave 2b)

- `CapGrant`, `BrokerState`.
- `brk_new(audit_cap: u64) -> BrokerState fails { BrokerError }` — rejects `audit_cap == 0` (`.InvalidParam`); initializes `next_audit_seq = 1`.
- `brk_issue(mut state, handle_id: [u8; 16], peer: PeerId, policy: CapPolicy, approved: bool, now: u64) -> CapHandle fails { BrokerError }` — rejects all-zero `handle_id` (via `ct_eq`), empty / `> 1024`-byte / `\0`/`\r`/`\n`-containing `policy.target`, `policy.max_uses == 0`, or `policy.expires_at <= now` (`.InvalidParam`); checks `policy.require_approval && !approved` (`.Unauthorized`) **before** checking duplicate `handle_id` (`.Conflicted`, full scan via `ct_eq`).
- `brk_use(mut state, handle: CapHandle, peer: PeerId, scope: CapScope, target: str, now: u64) fails { BrokerError }` — checks `audit.len() >= audit_cap || next_audit_seq == u64::MAX` **first** (`.AuditFull`, fail-closed). Computes `peer_tag = blake3_derive_key(BROKER_PEER_TAG_DOMAIN, peer.bytes)[0..16]` and wipes the 32-byte digest. Checks existence/non-revoked (`.InvalidHandle`), peer/scope/target/approval (`.Unauthorized`), `now < policy.expires_at` (`.Expired`), and `uses_left > 0` (`.Exhausted`). On success decrements `uses_left`. Appends an `AuditEvent` (monotonic `seq`, `timestamp = now`, `peer_tag`, `scope`, `allowed`, `reason`) on every decision (allowed or denied).
- `brk_revoke(mut state, handle: CapHandle) fails { BrokerError }` — revokes active grant matching `handle` (else `.InvalidHandle`).
- `brk_revoke_peer(mut state, peer: PeerId) -> u64 fails { BrokerError }` — revokes all active grants for `peer`, returning count revoked.
- `brk_prune_expired(mut state, now: u64) -> u64 fails { BrokerError }` — removes expired (`now >= expires_at`), revoked, or exhausted (`uses_left == 0`) grants, returning count removed.
- `brk_audit_events(state: BrokerState) -> Vec<AuditEvent> fails { BrokerError }` — returns cloned `AuditEvent`s in ascending `seq` order.
- `brk_drain_audit(mut state: BrokerState) -> Vec<AuditEvent>` — returns all queued `AuditEvent`s in ascending `seq` order and clears `state.audit`, preserving `next_audit_seq` and `audit_cap`.

## 7. `pkg/db_mesh` (namespace `db_mesh`)

Pure-Blood peer-to-peer mesh transport primitives (`caps: []`, `test_caps: []`, zero `ffi:`, zero `unsafe`). Dependencies: `db_crypto`, `db_vault`, `db_sync` (all `caps: []`).

### 7.1 Spine (`spine.blood`, prefix `ms_`)

- Constants: `MESH_STUN_MAGIC = 0x2112_a442`, `MESH_STUN_HDR_LEN = 20`, `MESH_LAN_BEACON_PERIOD_SECS = 300`, `MESH_LAN_PREFER_MS = 50`, `MESH_HYSTERESIS_MS = 25`, `MESH_PING_INTERVAL_MS = 1000`, `MESH_FAILOVER_MISSES = 3`, `MESH_PUNCH_TIMEOUT_MS = 1000`, `MESH_MAX_CANDIDATES = 16`, `MESH_MAX_PENDING_PINGS = 32`, `MESH_MAX_RTT_MS = 60_000`, `MESH_MIN_CHUNK_SIZE = 64`, `MESH_MAX_UDP_PAYLOAD = 1200`.
- `MeshError`: `InvalidParam`, `InvalidFormat`, `TooLarge`, `NotFound`, `HashMismatch`, `Timeout`, `Failed`, `Crypto`, `MessageLimit`, `Sync`.
- `PathKind { Direct, Relay }`, `Endpoint { ip: u32, port: u16 }` (host-order IPv4). Helpers: `ms_ipv4`, `ms_is_lan_ip` (RFC 1918, `169.254/16`, `127/8`), `ms_parse_endpoint` (strict `a.b.c.d:port`, no port `0`), `ms_format_endpoint`.
- `ms_lan_beacon_tag(k_epoch, now_secs) -> [u8; 8]` — `blake3_derive_key("deadbolt.v1.lan-beacon", k_epoch || u64_le(now_secs / 300))[0..8]`. `ms_lan_beacon_matches(k_epoch, now_secs, tag) -> bool` — constant-time check over `[w - 1, w, w + 1]` (guarding `w > 0` and `w < u64::MAX`). `LanBeacon` is strictly an unauthenticated discovery hint.

### 7.2 STUN & Disco (`stun.blood`, `disco.blood`, prefixes `stn_`, `dsc_`)

- `stun_encode_request`, `stun_decode_request`, `stun_encode_response`, `stun_decode_response(buf, expected_tx) -> Endpoint` — constant-time `tx_id` check; scans and validates every TLV attribute in `body_len` (up to `STN_MAX_ATTRS = 64`) before returning the first IPv4 `XOR-MAPPED-ADDRESS`; rejects `port == 0`, `ip == 0`, and `XOR-MAPPED-ADDRESS` lengths other than `8` or `20`.
- `DiscoMsg` (`CallMeMaybe`, `Ping`, `Pong`, `LanBeacon`), `disco_encode` / `disco_decode` (tags `1..=4`, no port `0`, no trailing bytes).
- `PendingPing { tx_id, dst, sent_ms }` and `PathSelector`: starts on `Relay`. `ps_add_candidate`, `ps_start_punch` (validates non-zero port, non-zero/non-broadcast IPv4, deduplicates, caps at `16`), `ps_record_ping` (registered endpoints only, drops oldest above `32`). `ps_on_verified_pong(mut ps, src, tx_id, now_ms) -> bool` matches `(tx_id, src)` with `ct_eq`, consumes the pending ping, computes RTT locally, and rejects `now_ms < sent_ms`, `now_ms < last_pong_ms`, or `rtt_ms > MESH_MAX_RTT_MS`. `ps_on_pong` enforces the same endpoint/RTT/non-rewind checks (Noise-authenticated callers only; prefer `ps_on_verified_pong`).
- Switching: same class needs `cur - new >= 25 ms`; `WAN -> LAN` wins if `new - cur <= 50 ms`; `LAN -> WAN` requires `cur - new > 75 ms` (overflow-safe). `ps_on_tick` sets `missed_pings = elapsed / 1000` (clamped to `u32::MAX`), fails over to `Relay` at `>= 3`, and clears `punch_started_ms` on both promotion and failover. `ps_reset_for_network_change` returns to `Relay` and clears `candidates` and `pending_pings`.

### 7.3 AIMD Chunks & Dual-Path Session (`chunk_win.blood`, `mesh_session.blood`, prefixes `cw_`, `msess_`)

- `ChunkSender` (`cws_new`, `cws_next_to_send`, `cws_on_ack`, `cws_is_done`) and `ChunkReceiver` (`cwr_new`, `cwr_on_chunk`, `cwr_finish`): enforce `MESH_MIN_CHUNK_SIZE <= chunk_size <= SYNC_WS_CHUNK_MAX` and `total_len <= SYNC_MAX_OBJECT`. Exponential RTO backoff (`250 -> min(rto * 2, 8000)`, reset to `250` on ACK), at most one `cwnd /= 2` per `rto_ms` recovery epoch (`last_loss_ms`), and constant-time BLAKE3 verification on `cwr_finish`.
- `MeshSession { priv pair: NoiseDatagramPair, selector: PathSelector }` (affine, non-`Copy`): `msess_new(move pair) -> MeshSession fails { MeshError }` validates `NOISE_PATH_DIRECT`/`NOISE_PATH_RELAY` (wiping `pair` on `.InvalidParam`); `msess_remote_static` / `msess_handshake_hash` expose read-only handshake metadata; `msess_send` fails `.Failed` if `active == Direct` with `active_direct == None`; `msess_send`/`msess_recv` map `CryptoError.MessageLimit` to `MeshError.MessageLimit`; `msess_wipe` zeroes `pair` and resets/clears `selector`.

### 7.4 RFC 6455 WebSocket Framing (`ws.blood`, prefix `ws_` — Wave 3c-1, live)

- Pure sans-IO framing (`caps: []`): `WS_MAX_FRAME_PAYLOAD = 65536`, `WS_CLOSE_NORMAL = 1000`, `WS_CLOSE_POLICY = 1008`, `WS_CLOSE_TOO_BIG = 1009`, `WS_CLOSE_THROTTLE = 4029`, `WS_THROTTLE_PREFIX = 0x54`.
- `WsOpcode { Binary, Close, Ping, Pong }`, `WsFrame { opcode, payload }`.
- `ws_encode_client_handshake`, `ws_parse_client_handshake`, `ws_encode_server_handshake`, `ws_parse_server_handshake`, `ws_encode_frame`, `ws_decode_frame`, `ws_encode_close`, `ws_decode_close`, `ws_encode_throttle`, `ws_decode_throttle`.

## 8. `apps/deadbolt` (namespace `deadbolt` — Wave 3cd Spine)

CLI binary (`entry: "deadbolt.main"`, `caps: [.Stdio, .Env, .Fs, .Random, .Clock, .Time, .Net, .Sleep]`, zero `ffi:`). Depends on `tls` (`caps: []`, read-only staged); `std.sys.TlsRoots` and `std.sys.Dns` are standard services gated under existing `.Fs` / `.Net` caps in Blood 0.0.4 (no separate `.TlsRoots` or `.Dns` cap keyword).

### 8.1 Multi-Epoch Key Ring (`boot.blood`, `vault_ops.blood`, `recover_ops.blood`, `replay.blood`, `net_merge.blood`)

- `DBBT` v1 `sealed_secrets` plaintext (clean-sheet, CMT-4 sealed under `k_unlock` with header AAD):
  - Fixed 160-byte prefix (preserving existing field offsets): `device_ed_seed[32] || device_kem_sk[32] || device_noise_sk[32] || k_epoch[32] || genesis_nonce[32]`.
  - Followed by `u16_le(hist_count)` (`0..=64`, `VO_BOOTSTRAP_MAX_HIST`) and `hist_count * (epoch_id[32] || k_e[32])` (`VO_BOOTSTRAP_HIST_ENTRY_LEN = 64`).
  - `VO_BOOTSTRAP_MIN_PLAIN_LEN = 162`, `VO_BOOTSTRAP_MAX_BYTES = 8192`. `vo_read_bootstrap` enforces `min_sealed <= sealed_len <= max_sealed` and `(sealed_len - min_sealed) % 64 == 0`.
- `vo_build_bootstrap_bytes(..., hist_keys: [(db_vault.EpochId, [u8; 32])])`: omits an entry equal to `current_epoch_id` if `ct_eq(k_e, k_epoch)` (fails `.Corrupt` on mismatch), rejects duplicate `epoch_id`s or `hist_count > 64` (`.Corrupt`).
- `UnlockedVault.epoch_keys: Vec<(db_vault.EpochId, [u8; 32])>` — always begins with `(boot.current_epoch_id, k_epoch)` followed by historical entries verified against `chain[i].key_cmt` (when present in the verified epoch chain) and deduplicated.
- `vo_epoch_key(u: UnlockedVault, epoch_id: db_vault.EpochId) -> [u8; 32] fails { CliError }` — matches `epoch_id.bytes` with `ct_eq`, else `.NotFound`.
- `vo_wipe_epoch_keys(mut keys)` and `vo_wipe_unlocked(mut u)` volatile-zero every `k_e` in `epoch_keys`.
- `vo_init` writes `hist_count = 0` (unlock yields `[(genesis_epoch_id, k_epoch)]`). `rc_recover` writes all prior `chain` epoch IDs (unwrapping each via `rc_try_unwrap_rec_key` or falling back to `k_epoch`).
- `rp_open_delta_in_keys(u, env_nonce, ct) -> (DeltaEntry, [u8; 32])`, `rp_replay_overviews(sh, u, head)`, `rp_replay_full(sh, u, head)`, `rp_open_merged_detail(u, slot)`, `nm_try_open_delta(u, obj)`, and `nm_merge_deltas(sh, u)` all derive `(k_ov, k_dt)` per delta/pack epoch via `u.epoch_keys` / `vo_epoch_key` and bind `entry.epoch_id` to the opening key's matching `epoch_keys` entry. `cm_compact` re-seals merged multi-delta slots under `u.bootstrap.current_epoch_id`.

### 8.2 WebSocket + TLS 1.3 Adapter (`net_ws.blood`, prefix `nws_`)

- `pub linear struct NwsConn { fd: std.os.Fd, tls_sess: Option<tls.TlsSession>, is_client: bool, rx_buf: std.bytes.Bytes, plain_buf: std.bytes.Bytes, tx_buf: std.bytes.Bytes, closed: bool }`.
- `nws_connect_ws(host, port, path, use_tls, timeout_ms) -> NwsConn` (`needs { Clock, Dns, Net, Random, Sleep, Time, TlsRoots }`, provides `tls.NativeAes` internally, verifies TLS 1.3 via `tls.TrustStore.system()`).
- `nws_accept_ws(move fd: std.os.Fd, timeout_ms) -> NwsConn` (`needs { Clock, Net, Sleep }`; closes `fd` on error).
- `nws_send_binary(mut c, payload: [u8])`, `nws_send_ping(mut c)`, `nws_send_throttle_close(mut c, retry_after_ms, reason)`, `nws_recv_poll(mut c) -> Option<db_mesh.WsFrame>`, `nws_close(move c)`.

### 8.3 Stateless WS Relay & Dual-Path Sync (`net_relay_ws.blood`, prefix `nrw_`)

- `nrw_run_ws_relay(addr_str, timeout_ms)` — zero disk storage, stateless WS signaling & single-destination `RelayFwd`, sends `THROTTLE` + Close `4029` under load.
- `nrw_sync_via_relay(vault_dir, relay_addr, peer_pk_opt, udp_relay_opt, relay_only, timeout_ms)` — relay-first start, concurrent UDP `Disco` upgrade when `!relay_only`, mid-transfer failover to relay.
- `nrw_listen_via_relay(vault_dir, relay_addr, udp_listen_opt, udp_relay_opt, timeout_ms)`.

### 8.4 Pairing CLI Workflows (`pair_ops.blood`, prefix `po_`)

- `po_pair_host(vault_dir, listen_str, relay_hint, auto_yes, timeout_ms)`
- `po_pair_join(vault_dir, uri, peer_str, auto_yes, timeout_ms)`
- `po_parse_pair_host(args: Vec<str>, vault_in: str)`, `po_parse_pair_join(args: Vec<str>, vault_in: str)`.

### 8.5 Device Management & Handoff Persistence (`device_ops.blood`, prefix `dv_`)

- `DV_HANDOFF_FILE = "handoffs.dbv"`, `dv_handoff_path(root) -> str`.
- `dv_list_devices(vault_dir)` (zero-KDF listing of active/revoked members).
- `dv_revoke_device(vault_dir, target_id_hex, node_addr_opt, node_pk_opt, timeout_ms)`.
- `dv_load_handoff_store(sh) -> db_sync.HandoffStore`, `dv_save_handoff_store(sh, hs)`.
- `dv_apply_handoff(vault_dir, u, next_epoch, sealed_manifest, pw, sk) -> UnlockedVault`.

## 9. `apps/deadbolt` (namespace `deadbolt` — Wave 4b Spine)

All four Wave 4b CLI stub files keep `DBBT` v1 untouched and add zero new `Unwired` enum variants (stubs fail with `CliError.Usage` / `VaultError.InvalidParam` / `SyncError.InvalidParam` and carry `// STUB: WAVE 4B`). Because `blood 0.0.7` enforces `unused_needs`, CLI stubs omit `needs` clauses until implemented; each leaf adds the exact `needs` listed below (keeping 0 `unused_needs` warnings).

### 9.0 Shared Zero-KDF Helper & Approval UDP Tags

- `vault_ops.blood`: `vo_load_bootstrap_public(vault_dir: str) -> (db_store.StoreHandle, Bootstrap, Vec<db_vault.EpochManifest>) needs { std.sys.Fs } fails { CliError }` — reads `DBBT` v1 plaintext `Bootstrap` (the actual struct name in `boot.blood`) and verifies the epoch manifest chain from genesis with zero KDF / zero master password.
- `net_common.blood`: outer UDP tags `NC_TAG_CRED_REQ = 0x61u8`, `NC_TAG_CRED_GRANT = 0x62u8`, `NC_TAG_CRED_DENY = 0x63u8`, `NC_TAG_CRED_ACK = 0x64u8`.

### 9.1 Multi-Vault Registry (`vault_registry.blood`, prefix `vr_`)

- Constants: `VR_MAX_VAULTS = 64u64`, `VR_VERSION = 1u8`, `VR_MAGIC = "DBVR"`, `VR_MAX_NAME_LEN = 64u64`, `VR_MAX_PATH_LEN = 4096u64`.
- Types: `VrEntry { name: str, path: str }`, `VrRegistry { active: Option<str>, entries: Vec<VrEntry> }`.
- Binary format: `VR_MAGIC[4] || VR_VERSION[1] || has_active[1] || (str(active) if 1) || u32_le(|entries|) || (str(name) || str(path))...` (atomic write via `bt_write_file_atomic_replace`; missing file yields empty registry).
- `vr_load(reg_path) -> VrRegistry` (`Fs`), `vr_save(reg_path, reg)` (`Fs`), `vr_add(reg_path, name, path)` (`Fs`, sibling `<reg_path>.lock`), `vr_remove(reg_path, name)` (`Fs`, locked), `vr_use(reg_path, name)` (`Fs`, locked), `vr_list(reg_path)` (`Fs, Stdio`), `vr_default_path() -> str fails { CliError }` (`Env`; `DEADBOLT_REGISTRY` else `$HOME/.config/deadbolt/vaults.dbv`; fails `.NotFound` when both unset), `vr_resolve_vault(flag_opt: Option<str>) -> str fails { CliError }` (`Env, Fs`; `flag_opt` -> `DEADBOLT_VAULT` -> active registry entry -> `"."` only on `.NotFound` / empty active; surfaces `.Corrupt` / `.Io`).

### 9.2 Template CLI Operations (`template_ops.blood`, prefix `to_`)

- Constants: `TO_TEMPLATES_FILE = "templates.dbv"`, `TO_TEMPLATES_KEY_DOMAIN = "deadbolt.v1.templates"`.
- Sealed persistence: `epoch_id[32] || nonce24[24] || cmt_seal(blake3_derive_key(TO_TEMPLATES_KEY_DOMAIN, vo_epoch_key(u, epoch_id)), nonce24, vault_id || TO_TEMPLATES_KEY_DOMAIN || epoch_id, tpl_encode_list(custom))` written via `bt_write_file_atomic_replace` under `vo_lock_vault`; missing file yields empty custom list.
- `to_list(vault_dir)` (`Env, Fs, Stdio`), `to_show(vault_dir, id)` (`Env, Fs, Stdio`), `to_create(vault_dir, id, name, field_specs: [str])` (`Env, Fs, Random, Stdio`; each spec `name[:kind[:required[:label]]]`), `to_delete(vault_dir, id)` (`Env, Fs, Random, Stdio`; rejects built-ins with `.Usage`).

### 9.3 Locked-Client Remote Approval CLI (`ask_ops.blood` `ao_` + `ask_store.blood` `aks_`)

- Constants: `AO_ASK_KEY_FILE = "ask.key"` (`0o600`, 32-byte Ed25519 seed, created under `vo_lock_vault`; request-only), `AO_DEFAULT_TTL_SECS = 120u64`, `AKS_PINS_FILE = "ask-pins.dbv"` (`0o600` TOFU pin store, max 256), `AKS_SEEN_FILE = "ask-seen.dbv"` (`0o600` replay cache, max 256, pruned on load), `AKS_GRANT_CHUNK_DATA = 1077u64`, `AKS_GRANT_MAX_CHUNKS = 256u64`.
- UDP payload layout: `NC_TAG_CRED_REQ || u16_le(|enc|) || enc || ct`, `NC_TAG_CRED_GRANT || req_id[16] || u16_le(idx) || u16_le(total) || u16_le(enc_len) || data` (`<= 1100 B`, max 256 chunks, payload is `enc || ct`), `NC_TAG_CRED_ACK || req_id[16] || u16_le(idx)`, `NC_TAG_CRED_DENY || u16_le(|enc|) || enc || ct` (HPKE-sealed with `AP_DENY_INFO`).
- `ao_ask(vault_dir, approver_addr, approver_dev_hex_opt, query, item_id_hex_opt, reason, timeout_ms)` — **strictly locked** (`Clock, Fs, Net, Random, Sleep, Stdio, Time`; **no** `std.sys.Env` / zero master password / zero KDF). Prints `ask_pk: <64-hex>` when creating `ask.key` (also via `--print-ask-pk`). Spoof-tolerant receive loop drops malformed/forged `0x62`/`0x63` packets and continues until deadline.
- `ao_approve(vault_dir, listen_str, pick_opt, deny_reason_opt, allow_ask_pk_opt, timeout_ms)` — unlocked (`Clock, Env, Fs, Net, Random, Sleep, Stdio, Time`). Requires `req.requester_device_id` is an active non-root member in `u.manifest`, enforces `ask-seen.dbv` replay cache and `ask-pins.dbv` TOFU pinning (32-hex 128-bit fingerprint; non-interactive `--pick N` requires an existing pin or matching `--allow-ask-pk <64-hex>`; mismatched pin fails `.Auth`), re-checks expiry after stdin, and replies with ACKed chunked `CredGrant` or HPKE-sealed `CredDeny`.

### 9.4 Copyable Short-Code Pairing (`pair_code.blood`, prefix `pc_`)

- Constants: `PC_ROOM_TAG_LEN = 4u64`, `PC_ROOM_ID_DOMAIN = "deadbolt.v1.pair-code-room"`, `PC_PROLOGUE = "deadbolt.v1.pair-code"` (distinct from QR `PAIR_PROLOGUE`).
- Uses a built-in 256-word list (1 byte per word from `entropy: [u8; 5]`, 40 bits) formatted as `<TAG>.<w0>-<w1>-<w2>-<w3>-<w4>` where `<TAG>` is 4 uppercase RFC 4648 base32 chars (`A-Z2-7`).
- Handshake security note: `pc_host_code` / `pc_join_code` run `Noise_XXpsk0` on scratch `NoiseHandshake` states (dropping invalid `m0`/`m1`/`m2` without aborting; host per-`m0` `m2` wait capped at `2000 ms`) with public `psk = [0u8; 32]`, prologue `PC_PROLOGUE || room_id`, `errdefer noise_wipe_handshake` on split error, and authenticate `pair.handshake_hash` with strictly single-attempt CPace using 128-bit `sid = blake3_hash(room_id || handshake_hash)[0..16]`. Joiner retransmits `m2` until CPace reply arrives, retransmits `pc_msg_join` until the first bundle chunk arrives, verifies `pair.remote_static` matches an active Admin in the latest manifest before writing to disk, and supports `DEADBOLT_PAIR_CODE` when `--code` is omitted.
- `pc_format_code(room_tag: str, entropy: [u8; 5]) -> str fails { CliError }`, `pc_parse_code(code: str) -> (str, str) fails { CliError }`.
- `pc_host_code(vault_dir, listen_str, auto_yes, timeout_ms)` and `pc_join_code(vault_dir, code, peer_str, auto_yes, timeout_ms)` (`Clock, Env, Fs, Net, Random, Sleep, Stdio`).
