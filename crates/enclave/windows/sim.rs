//! Deterministic CNG RSA-2048 implementation for `deadbolt-hello-test.exe`.

use super::*;
use std::path::PathBuf;
use std::time::Duration;

const BCRYPT_PAD_PKCS1: u32 = 2;
const BCRYPT_RSAPUBLIC_MAGIC: u32 = 0x3141_5352; // "RSA1"

#[repr(C)]
struct BcryptPkcs1PaddingInfo {
    alg_id: *const u16,
}

#[repr(C)]
struct BcryptRsaKeyBlob {
    magic: u32,
    bit_length: u32,
    cb_public_exp: u32,
    cb_modulus: u32,
    cb_prime1: u32,
    cb_prime2: u32,
}

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        ph_algorithm: *mut *mut c_void,
        psz_alg_id: *const u16,
        psz_implementation: *const u16,
        dw_flags: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(h_algorithm: *mut c_void, dw_flags: u32) -> i32;
    fn BCryptGenerateKeyPair(
        h_algorithm: *mut c_void,
        ph_key: *mut *mut c_void,
        dw_length: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptFinalizeKeyPair(h_key: *mut c_void, dw_flags: u32) -> i32;
    fn BCryptDestroyKey(h_key: *mut c_void) -> i32;
    fn BCryptExportKey(
        h_key: *mut c_void,
        h_export_key: *mut c_void,
        psz_blob_type: *const u16,
        pb_output: *mut u8,
        cb_output: u32,
        pcb_result: *mut u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptImportKeyPair(
        h_algorithm: *mut c_void,
        h_import_key: *mut c_void,
        psz_blob_type: *const u16,
        ph_key: *mut *mut c_void,
        pb_input: *const u8,
        cb_input: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptSignHash(
        h_key: *mut c_void,
        p_padding_info: *const c_void,
        pb_input: *const u8,
        cb_input: u32,
        pb_output: *mut u8,
        cb_output: u32,
        pcb_result: *mut u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptCreateHash(
        h_algorithm: *mut c_void,
        ph_hash: *mut *mut c_void,
        pb_hash_object: *mut u8,
        cb_hash_object: u32,
        pb_secret: *const u8,
        cb_secret: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptHashData(
        h_hash: *mut c_void,
        pb_input: *const u8,
        cb_input: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptFinishHash(
        h_hash: *mut c_void,
        pb_output: *mut u8,
        cb_output: u32,
        dw_flags: u32,
    ) -> i32;
    fn BCryptDestroyHash(h_hash: *mut c_void) -> i32;
}

struct Alg(*mut c_void);
impl Drop for Alg {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
        }
    }
}

struct Key(*mut c_void);
impl Drop for Key {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { BCryptDestroyKey(self.0) };
        }
    }
}

struct Hash(*mut c_void);
impl Drop for Hash {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { BCryptDestroyHash(self.0) };
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

struct Opts {
    store: Option<PathBuf>,
    sleep_ms: u64,
    attestation: u32,
    corrupt_sig: bool,
    force_status: Option<u8>,
    supported: bool,
}

fn parse_opts() -> Result<Opts, (u8, String)> {
    let mut opts = Opts {
        store: None,
        sleep_ms: 0,
        attestation: 0,
        corrupt_sig: false,
        force_status: None,
        supported: true,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--store" => {
                let v = args.next().ok_or((ST_INVALID_INPUT, "missing --store".into()))?;
                opts.store = Some(PathBuf::from(v));
            }
            "--sleep-ms" => {
                let v = args.next().ok_or((ST_INVALID_INPUT, "missing --sleep-ms".into()))?;
                opts.sleep_ms = v.parse().map_err(|_| (ST_INVALID_INPUT, "bad --sleep-ms".into()))?;
            }
            "--attestation" => {
                let v = args.next().ok_or((ST_INVALID_INPUT, "missing --attestation".into()))?;
                opts.attestation = v.parse().map_err(|_| (ST_INVALID_INPUT, "bad --attestation".into()))?;
            }
            "--corrupt-sig" => opts.corrupt_sig = true,
            "--force-status" => {
                let v = args.next().ok_or((ST_INVALID_INPUT, "missing --force-status".into()))?;
                opts.force_status = Some(v.parse().map_err(|_| (ST_INVALID_INPUT, "bad --force-status".into()))?);
            }
            "--supported" => {
                let v = args.next().ok_or((ST_INVALID_INPUT, "missing --supported".into()))?;
                opts.supported = v != "0";
            }
            _ => return Err((ST_INVALID_INPUT, format!("unknown arg {arg}"))),
        }
    }
    Ok(opts)
}

fn sha256(data: &[u8]) -> Result<[u8; 32], (u8, String)> {
    let alg_name = wide("SHA256");
    let mut raw_alg = null_mut();
    let st = unsafe { BCryptOpenAlgorithmProvider(&raw mut raw_alg, alg_name.as_ptr(), null(), 0) };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptOpenAlgorithmProvider(SHA256) 0x{:08x}", st as u32)));
    }
    let alg = Alg(raw_alg);
    let mut raw_hash = null_mut();
    let st = unsafe { BCryptCreateHash(alg.0, &raw mut raw_hash, null_mut(), 0, null(), 0, 0) };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptCreateHash 0x{:08x}", st as u32)));
    }
    let hash = Hash(raw_hash);
    if !data.is_empty() {
        let st = unsafe { BCryptHashData(hash.0, data.as_ptr(), data.len() as u32, 0) };
        if st < 0 {
            return Err((ST_FAILED, format!("BCryptHashData 0x{:08x}", st as u32)));
        }
    }
    let mut out = [0u8; 32];
    let st = unsafe { BCryptFinishHash(hash.0, out.as_mut_ptr(), 32, 0) };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptFinishHash 0x{:08x}", st as u32)));
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(H[(b >> 4) as usize]));
        s.push(char::from(H[(b & 0x0f) as usize]));
    }
    s
}

fn key_path(store: &PathBuf, name: &str) -> Result<PathBuf, (u8, String)> {
    let h = sha256(name.as_bytes())?;
    Ok(store.join(format!("{}.rsakey", hex(&h))))
}

fn open_rsa_alg() -> Result<Alg, (u8, String)> {
    let name = wide("RSA");
    let mut raw = null_mut();
    let st = unsafe { BCryptOpenAlgorithmProvider(&raw mut raw, name.as_ptr(), null(), 0) };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptOpenAlgorithmProvider(RSA) 0x{:08x}", st as u32)));
    }
    Ok(Alg(raw))
}

fn export_blob(key: &Key, blob_type: &str) -> Result<WipeVec, (u8, String)> {
    let bt = wide(blob_type);
    let mut len = 0u32;
    let st = unsafe { BCryptExportKey(key.0, null_mut(), bt.as_ptr(), null_mut(), 0, &raw mut len, 0) };
    if st < 0 || len == 0 {
        return Err((ST_FAILED, format!("BCryptExportKey size 0x{:08x}", st as u32)));
    }
    let mut buf = WipeVec(vec![0u8; len as usize]);
    let st = unsafe { BCryptExportKey(key.0, null_mut(), bt.as_ptr(), buf.0.as_mut_ptr(), len, &raw mut len, 0) };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptExportKey 0x{:08x}", st as u32)));
    }
    buf.0.truncate(len as usize);
    Ok(buf)
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn der_uint(out: &mut Vec<u8>, be: &[u8]) {
    let trimmed = match be.iter().position(|&b| b != 0) {
        Some(i) => &be[i..],
        None => &[0u8],
    };
    let pad = usize::from(trimmed[0] >= 0x80);
    out.push(0x02);
    der_len(out, trimmed.len() + pad);
    if pad == 1 {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn spki_from_key(key: &Key) -> Result<WipeVec, (u8, String)> {
    let pub_blob = export_blob(key, "RSAPUBLICBLOB")?;
    let hdr_size = core::mem::size_of::<BcryptRsaKeyBlob>();
    if pub_blob.0.len() < hdr_size {
        return Err((ST_FAILED, "short RSAPUBLICBLOB".into()));
    }
    let hdr = unsafe { ptr::read_unaligned(pub_blob.0.as_ptr().cast::<BcryptRsaKeyBlob>()) };
    if hdr.magic != BCRYPT_RSAPUBLIC_MAGIC {
        return Err((ST_FAILED, "bad RSAPUBLICBLOB magic".into()));
    }
    let exp_start = hdr_size;
    let exp_end = exp_start + hdr.cb_public_exp as usize;
    let mod_end = exp_end + hdr.cb_modulus as usize;
    if mod_end > pub_blob.0.len() {
        return Err((ST_FAILED, "truncated RSAPUBLICBLOB".into()));
    }
    let exp = &pub_blob.0[exp_start..exp_end];
    let modulus = &pub_blob.0[exp_end..mod_end];

    let mut rsa_pub = Vec::new();
    der_uint(&mut rsa_pub, modulus);
    der_uint(&mut rsa_pub, exp);
    let mut rsa_seq = vec![0x30];
    der_len(&mut rsa_seq, rsa_pub.len());
    rsa_seq.extend_from_slice(&rsa_pub);

    let mut bit_str = vec![0x03];
    der_len(&mut bit_str, 1 + rsa_seq.len());
    bit_str.push(0x00);
    bit_str.extend_from_slice(&rsa_seq);

    // AlgorithmIdentifier: rsaEncryption (1.2.840.113549.1.1.1) + NULL
    const ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut spki = vec![0x30];
    der_len(&mut spki, ALG_ID.len() + bit_str.len());
    spki.extend_from_slice(ALG_ID);
    spki.extend_from_slice(&bit_str);
    Ok(WipeVec(spki))
}

fn sign_rsa_pkcs1_sha256(key: &Key, challenge: &[u8]) -> Result<WipeVec, (u8, String)> {
    let digest = sha256(challenge)?;
    let sha_name = wide("SHA256");
    let pad = BcryptPkcs1PaddingInfo {
        alg_id: sha_name.as_ptr(),
    };
    let mut sig_len = 0u32;
    let st = unsafe {
        BCryptSignHash(
            key.0,
            (&raw const pad).cast::<c_void>(),
            digest.as_ptr(),
            32,
            null_mut(),
            0,
            &raw mut sig_len,
            BCRYPT_PAD_PKCS1,
        )
    };
    if st < 0 || sig_len == 0 {
        return Err((ST_FAILED, format!("BCryptSignHash size 0x{:08x}", st as u32)));
    }
    let mut sig = WipeVec(vec![0u8; sig_len as usize]);
    let st = unsafe {
        BCryptSignHash(
            key.0,
            (&raw const pad).cast::<c_void>(),
            digest.as_ptr(),
            32,
            sig.0.as_mut_ptr(),
            sig_len,
            &raw mut sig_len,
            BCRYPT_PAD_PKCS1,
        )
    };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptSignHash 0x{:08x}", st as u32)));
    }
    sig.0.truncate(sig_len as usize);
    Ok(sig)
}

fn load_key(alg: &Alg, store: &PathBuf, name: &str) -> Result<Key, (u8, String)> {
    let path = key_path(store, name)?;
    let bytes = WipeVec(
        std::fs::read(&path).map_err(|_| (ST_NOT_FOUND, "test credential not found".into()))?,
    );
    let bt = wide("RSAPRIVATEBLOB");
    let mut raw_key = null_mut();
    let st = unsafe {
        BCryptImportKeyPair(
            alg.0,
            null_mut(),
            bt.as_ptr(),
            &raw mut raw_key,
            bytes.0.as_ptr(),
            bytes.0.len() as u32,
            0,
        )
    };
    if st < 0 {
        return Err((ST_FAILED, format!("BCryptImportKeyPair 0x{:08x}", st as u32)));
    }
    Ok(Key(raw_key))
}

pub(super) fn handle(req: Request) -> Result<WipeVec, (u8, String)> {
    let opts = parse_opts()?;
    if opts.sleep_ms > 0 {
        std::thread::sleep(Duration::from_millis(opts.sleep_ms));
    }
    if let Some(st) = opts.force_status {
        return Err((st, format!("forced status {st}")));
    }
    match req {
        Request::Status => Ok(WipeVec(vec![u8::from(opts.supported)])),
        Request::Create { name, challenge } => {
            let store = opts.store.ok_or((ST_INVALID_INPUT, "--store required".into()))?;
            std::fs::create_dir_all(&store)
                .map_err(|e| (ST_FAILED, format!("create store dir: {e}")))?;
            let alg = open_rsa_alg()?;
            let mut raw_key = null_mut();
            let st = unsafe { BCryptGenerateKeyPair(alg.0, &raw mut raw_key, 2048, 0) };
            if st < 0 {
                return Err((ST_FAILED, format!("BCryptGenerateKeyPair 0x{:08x}", st as u32)));
            }
            let key = Key(raw_key);
            let st = unsafe { BCryptFinalizeKeyPair(key.0, 0) };
            if st < 0 {
                return Err((ST_FAILED, format!("BCryptFinalizeKeyPair 0x{:08x}", st as u32)));
            }
            let priv_blob = export_blob(&key, "RSAPRIVATEBLOB")?;
            let path = key_path(&store, &name)?;
            std::fs::write(&path, &priv_blob.0)
                .map_err(|e| (ST_FAILED, format!("write test key: {e}")))?;
            let spki = spki_from_key(&key)?;
            let mut sig = sign_rsa_pkcs1_sha256(&key, &challenge.0)?;
            if opts.corrupt_sig && !sig.0.is_empty() {
                sig.0[0] ^= 0x01;
            }
            let mut body = WipeVec(Vec::with_capacity(4 + 4 + spki.0.len() + 4 + sig.0.len()));
            body.0.extend_from_slice(&opts.attestation.to_le_bytes());
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            body.0.extend_from_slice(&(sig.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&sig.0);
            Ok(body)
        }
        Request::OpenPubkey { name } => {
            let store = opts.store.ok_or((ST_INVALID_INPUT, "--store required".into()))?;
            let alg = open_rsa_alg()?;
            let key = load_key(&alg, &store, &name)?;
            let spki = spki_from_key(&key)?;
            let mut body = WipeVec(Vec::with_capacity(4 + 4 + spki.0.len()));
            body.0.extend_from_slice(&opts.attestation.to_le_bytes());
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            Ok(body)
        }
        Request::Sign { name, challenge } => {
            let store = opts.store.ok_or((ST_INVALID_INPUT, "--store required".into()))?;
            let alg = open_rsa_alg()?;
            let key = load_key(&alg, &store, &name)?;
            let spki = spki_from_key(&key)?;
            let mut sig = sign_rsa_pkcs1_sha256(&key, &challenge.0)?;
            if opts.corrupt_sig && !sig.0.is_empty() {
                sig.0[0] ^= 0x01;
            }
            let mut body = WipeVec(Vec::with_capacity(4 + spki.0.len() + 4 + sig.0.len()));
            body.0.extend_from_slice(&(spki.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&spki.0);
            body.0.extend_from_slice(&(sig.0.len() as u32).to_le_bytes());
            body.0.extend_from_slice(&sig.0);
            Ok(body)
        }
        Request::Delete { name } => {
            let store = opts.store.ok_or((ST_INVALID_INPUT, "--store required".into()))?;
            let path = key_path(&store, &name)?;
            let _ = std::fs::remove_file(path);
            Ok(WipeVec(Vec::new()))
        }
    }
}
