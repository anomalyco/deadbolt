//! The macOS Touch ID helper, `deadbolt-enclave` (`swift/`), its pin, and its
//! Mach-O SHA-256 verifier.
//! The build script compiles and signs it (or takes the release's signed one
//! from `DEADBOLT_ENCLAVE_PREBUILT`), stages it beside the binaries in Cargo's
//! profile directory, and hashes it. `deadbolt` checks the helper against
//! [`SHA256`] before running it, and `deadbolt-ui` checks the helper beside its
//! daemon before sending a passphrase (daemon identity itself is verified via
//! `deadbolt-os`); both get the same pin from this one build script
//! (docs/touch-id.md). Every value is empty off macOS, or when `swiftc` is
//! missing.

use sha2::{Digest, Sha256};

/// The SHA-256 of the production helper's exact signed bytes.
pub const SHA256: &str = env!("DEADBOLT_ENCLAVE_SHA256");
/// Optional SHA-256 of the opposite-architecture signed helper slice, populated
/// automatically from `DEADBOLT_ENCLAVE_PREBUILT` when both architectures are
/// present (release builds) or via `DEADBOLT_ENCLAVE_SHA256_PEER`.
pub const PEER_SHA256: &str = env!("DEADBOLT_ENCLAVE_PEER_SHA256");
/// The production helper staged in Cargo's profile directory
/// (`target/<triple?>/<profile>/deadbolt-enclave`).
pub const STAGED_BIN: &str = env!("DEADBOLT_ENCLAVE_STAGED_BIN");
/// A helper built with `-DDEADBOLT_TEST`, for tests.
pub const TEST_BIN: &str = env!("DEADBOLT_ENCLAVE_TEST_BIN");
/// The SHA-256 of [`TEST_BIN`].
pub const TEST_SHA256: &str = env!("DEADBOLT_ENCLAVE_TEST_SHA256");

const FAT_MAGIC: [u8; 4] = [0xca, 0xfe, 0xba, 0xbe];
const MH_MAGIC_64: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
const MH_HEADER_64_SIZE: usize = 32;
/// Mach-O `CPU_TYPE_X86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// Mach-O `CPU_TYPE_ARM64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000c;
/// Mach-O `CPU_SUBTYPE_ARM64_ALL`.
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
/// Mach-O `CPU_SUBTYPE_X86_64_ALL`.
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
const CPU_SUBTYPE_MASK: u32 = 0xff00_0000;
const MAX_FAT_ALIGN: u32 = 16;

/// Mach-O CPU type for the architecture this binary was compiled for, or `0`
/// off `aarch64` / `x86_64`.
#[cfg(target_arch = "aarch64")]
pub const CURRENT_CPU: u32 = CPU_TYPE_ARM64;
/// Mach-O CPU type for the architecture this binary was compiled for, or `0`
/// off `aarch64` / `x86_64`.
#[cfg(target_arch = "x86_64")]
pub const CURRENT_CPU: u32 = CPU_TYPE_X86_64;
/// Mach-O CPU type for the architecture this binary was compiled for, or `0`
/// off `aarch64` / `x86_64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const CURRENT_CPU: u32 = 0;

/// Lowercase hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Whether this process is running under Rosetta 2 translation on macOS.
/// Only `x86_64` macOS binaries can run under Rosetta; fails closed (`true`)
/// without caching if `/usr/sbin/sysctl` fails transiently.
pub fn is_rosetta_translated() -> bool {
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        use std::process::{Command, Stdio};
        use std::sync::OnceLock;
        static TRANSLATED: OnceLock<bool> = OnceLock::new();
        if let Some(&cached) = TRANSLATED.get() {
            return cached;
        }
        let Ok(output) = Command::new("/usr/sbin/sysctl")
            .args(["-in", "sysctl.proc_translated"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        else {
            return true;
        };
        if !output.status.success() {
            return true;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let translated = !matches!(text.trim(), "" | "0");
        drop(TRANSLATED.set(translated));
        translated
    }
    #[cfg(not(all(target_os = "macos", target_arch = "x86_64")))]
    {
        false
    }
}

/// Verifies a thin Mach-O or universal (`lipo -create`) binary against
/// `expected_hex` for the architecture this binary was built for.
///
/// When `expected_hex` is the pinned production [`SHA256`], universal binaries
/// always require [`PEER_SHA256`] to be configured and match the opposite slice
/// (never accepting an unpinned opposite-architecture slice). For non-production
/// pins under Rosetta translation, unpinned universal binaries are also rejected
/// because `exec` may launch the opposite architecture.
pub fn matches_current_arch(bytes: &[u8], expected_hex: &str) -> bool {
    let peer = pinned_peer(expected_hex, CURRENT_CPU);
    let require_peer = is_production_pin(expected_hex, CURRENT_CPU) || is_rosetta_translated();
    matches_with_policy(bytes, expected_hex, peer, CURRENT_CPU, require_peer)
}

/// Verifies a thin Mach-O or universal (`lipo -create`) binary against
/// `expected_hex`.
///
/// Universal binaries must have exactly 2 non-overlapping slices for
/// `{CPU_TYPE_ARM64, CPU_TYPE_X86_64}` with canonical `cpusubtype` values
/// (no unexpected capability bits), valid bounded alignment, matching 64-bit
/// Mach-O headers, and no trailing unmapped bytes. The slice for `current_cpu`
/// must match `expected_hex`. When `expected_hex` is the pinned production
/// [`SHA256`] for [`CURRENT_CPU`], [`PEER_SHA256`] is strictly required for
/// universal binaries so an unpinned opposite-architecture slice is never
/// accepted.
pub fn matches_sha256_or_fat_slice(bytes: &[u8], expected_hex: &str, current_cpu: u32) -> bool {
    let peer = pinned_peer(expected_hex, current_cpu);
    let require_peer = is_production_pin(expected_hex, current_cpu);
    matches_with_policy(bytes, expected_hex, peer, current_cpu, require_peer)
}

/// Verifies a thin Mach-O or universal (`lipo -create`) binary against
/// `expected_hex` for `current_cpu` and, when `peer_hex` is `Some`, against
/// `peer_hex` for the opposite-architecture slice.
///
/// Rejects unpinned universal binaries when verifying the production [`SHA256`]
/// pin or when running under Rosetta translation on `CURRENT_CPU`.
pub fn matches_sha256_or_fat_slices(
    bytes: &[u8],
    expected_hex: &str,
    peer_hex: Option<&str>,
    current_cpu: u32,
) -> bool {
    let require_peer = is_production_pin(expected_hex, current_cpu)
        || (current_cpu == CURRENT_CPU && is_rosetta_translated());
    matches_with_policy(bytes, expected_hex, peer_hex, current_cpu, require_peer)
}

fn is_production_pin(expected_hex: &str, current_cpu: u32) -> bool {
    !SHA256.is_empty() && expected_hex == SHA256 && current_cpu == CURRENT_CPU
}

fn pinned_peer(expected_hex: &str, current_cpu: u32) -> Option<&'static str> {
    (is_production_pin(expected_hex, current_cpu) && !PEER_SHA256.is_empty()).then_some(PEER_SHA256)
}

fn matches_with_policy(
    bytes: &[u8],
    expected_hex: &str,
    peer_hex: Option<&str>,
    current_cpu: u32,
    require_peer: bool,
) -> bool {
    if expected_hex.len() != 64 {
        return false;
    }
    if bytes.get(..4) != Some(&FAT_MAGIC[..]) {
        return sha256_hex(bytes) == expected_hex;
    }
    if require_peer && peer_hex.is_none() {
        return false;
    }
    let header_end = 8 + 2 * 20;
    if bytes.len() < header_end || be32(bytes, 4) != Some(2) {
        return false;
    }
    let (Some((cpu0, off0, end0)), Some((cpu1, off1, end1))) = (
        fat_entry(bytes, 8, header_end),
        fat_entry(bytes, 28, header_end),
    ) else {
        return false;
    };
    if !(end0 <= off1 || end1 <= off0) {
        return false;
    }
    if end0.max(end1) != bytes.len() {
        return false;
    }
    let valid_pair = (cpu0 == CPU_TYPE_ARM64 && cpu1 == CPU_TYPE_X86_64)
        || (cpu0 == CPU_TYPE_X86_64 && cpu1 == CPU_TYPE_ARM64);
    if !valid_pair {
        return false;
    }
    let (current_slice, peer_slice) = if cpu0 == current_cpu {
        (&bytes[off0..end0], &bytes[off1..end1])
    } else if cpu1 == current_cpu {
        (&bytes[off1..end1], &bytes[off0..end0])
    } else {
        return false;
    };
    if sha256_hex(current_slice) != expected_hex {
        return false;
    }
    match peer_hex {
        Some(peer) => peer.len() == 64 && sha256_hex(peer_slice) == peer,
        None => true,
    }
}

fn canonical_subtype(cpu: u32) -> Option<u32> {
    match cpu {
        CPU_TYPE_ARM64 => Some(CPU_SUBTYPE_ARM64_ALL),
        CPU_TYPE_X86_64 => Some(CPU_SUBTYPE_X86_64_ALL),
        _ => None,
    }
}

/// A `fat_arch` entry's cpu type and slice bounds: must lie past the header
/// and inside the file, carry the canonical `cpusubtype` with zero capability
/// bits, have bounded power-of-two alignment satisfied by `offset`, and open
/// with a matching little-endian 64-bit Mach-O header.
fn fat_entry(bytes: &[u8], entry: usize, min_offset: usize) -> Option<(u32, usize, usize)> {
    let cpu = be32(bytes, entry)?;
    let expected_subtype = canonical_subtype(cpu)?;
    let subtype = be32(bytes, entry + 4)?;
    if (subtype & CPU_SUBTYPE_MASK) != 0 || (subtype & !CPU_SUBTYPE_MASK) != expected_subtype {
        return None;
    }
    let offset = usize::try_from(be32(bytes, entry + 8)?).ok()?;
    let size = usize::try_from(be32(bytes, entry + 12)?).ok()?;
    let align = be32(bytes, entry + 16)?;
    if align > MAX_FAT_ALIGN {
        return None;
    }
    let alignment = 1usize.checked_shl(align)?;
    if !offset.is_multiple_of(alignment) {
        return None;
    }
    let end = offset.checked_add(size)?;
    if offset < min_offset || size < MH_HEADER_64_SIZE || end > bytes.len() {
        return None;
    }
    let slice = &bytes[offset..end];
    if slice.get(..4) != Some(&MH_MAGIC_64[..])
        || le32(slice, 4) != Some(cpu)
        || le32(slice, 8) != Some(subtype)
    {
        return None;
    }
    Some((cpu, offset, end))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(word.try_into().ok()?))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let word = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(word.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn macho64(cpu: u32, subtype: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(MH_HEADER_64_SIZE + payload.len());
        out.extend_from_slice(&MH_MAGIC_64);
        out.extend_from_slice(&cpu.to_le_bytes());
        out.extend_from_slice(&subtype.to_le_bytes());
        out.resize(MH_HEADER_64_SIZE, 0);
        out.extend_from_slice(payload);
        out
    }

    fn build_fat_with(slices: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = FAT_MAGIC.to_vec();
        out.extend_from_slice(&u32::try_from(slices.len()).unwrap().to_be_bytes());
        let mut offset = 8 + slices.len() * 20;
        let mut offsets = Vec::with_capacity(slices.len());
        for &(cpu, subtype, align, data) in slices {
            let alignment = 1usize.checked_shl(align).unwrap_or(1);
            let rem = offset % alignment;
            if rem != 0 {
                offset += alignment - rem;
            }
            offsets.push(offset);
            out.extend_from_slice(&cpu.to_be_bytes());
            out.extend_from_slice(&subtype.to_be_bytes());
            out.extend_from_slice(&u32::try_from(offset).unwrap().to_be_bytes());
            out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            out.extend_from_slice(&align.to_be_bytes());
            offset += data.len();
        }
        for (&(_, _, _, data), start) in slices.iter().zip(offsets) {
            out.resize(start, 0);
            out.extend_from_slice(data);
        }
        out
    }

    fn build_fat(slices: &[(u32, &[u8])]) -> Vec<u8> {
        let entries: Vec<(u32, u32, u32, &[u8])> = slices
            .iter()
            .map(|&(cpu, data)| (cpu, canonical_subtype(cpu).unwrap_or(0), 12, data))
            .collect();
        build_fat_with(&entries)
    }

    #[test]
    fn thin_and_universal_binaries_verify_their_slice() {
        let arm = macho64(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"arm64 slice");
        let x86 = macho64(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, b"x86_64 slice");
        let arm_sha = sha256_hex(&arm);
        let x86_sha = sha256_hex(&x86);

        assert!(matches_sha256_or_fat_slice(&arm, &arm_sha, CPU_TYPE_ARM64));
        assert!(!matches_sha256_or_fat_slice(&arm, &x86_sha, CPU_TYPE_ARM64));
        assert!(!matches_sha256_or_fat_slice(&arm, "", CPU_TYPE_ARM64));

        let both = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        assert!(matches_sha256_or_fat_slice(&both, &arm_sha, CPU_TYPE_ARM64));
        assert!(matches_sha256_or_fat_slice(
            &both,
            &x86_sha,
            CPU_TYPE_X86_64
        ));
        assert!(matches_sha256_or_fat_slices(
            &both,
            &arm_sha,
            Some(&x86_sha),
            CPU_TYPE_ARM64
        ));
        assert!(!matches_sha256_or_fat_slices(
            &both,
            &arm_sha,
            Some(&arm_sha),
            CPU_TYPE_ARM64
        ));
        assert!(!matches_sha256_or_fat_slice(
            &both,
            &x86_sha,
            CPU_TYPE_ARM64
        ));
        assert!(!matches_sha256_or_fat_slice(
            &both,
            &arm_sha,
            CPU_TYPE_X86_64
        ));
        assert!(!matches_sha256_or_fat_slice(&both, &arm_sha, 0));

        // Overlapping slices are rejected.
        let mut overlapping = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        let shared_offset = overlapping[8 + 8..8 + 12].to_vec();
        overlapping[28 + 8..28 + 12].copy_from_slice(&shared_offset);
        assert!(!matches_sha256_or_fat_slice(
            &overlapping,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        for odd in [
            build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_ARM64, &x86)]),
            build_fat(&[(CPU_TYPE_ARM64, &arm), (7, &x86)]),
            build_fat(&[(CPU_TYPE_ARM64, &arm)]),
            both[..30].to_vec(),
        ] {
            assert!(!matches_sha256_or_fat_slice(&odd, &arm_sha, CPU_TYPE_ARM64));
        }
    }

    #[test]
    fn fat_verifier_rejects_bad_subtype_align_headers_trailing_and_unpinned_rosetta() {
        let arm = macho64(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, b"arm64");
        let x86 = macho64(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, b"x86_64");
        let arm_sha = sha256_hex(&arm);
        let x86_sha = sha256_hex(&x86);

        // Non-canonical arm64 subtype (e.g. arm64e = 2) or capability bits (e.g. ptrauth).
        let arm64e = macho64(CPU_TYPE_ARM64, 2, b"arm64e");
        let fat_arm64e = build_fat_with(&[
            (CPU_TYPE_ARM64, 2, 14, &arm64e),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 12, &x86),
        ]);
        assert!(!matches_sha256_or_fat_slice(
            &fat_arm64e,
            &sha256_hex(&arm64e),
            CPU_TYPE_ARM64
        ));

        let arm_caps = macho64(CPU_TYPE_ARM64, 0x8000_0000, b"caps");
        let fat_caps = build_fat_with(&[
            (CPU_TYPE_ARM64, 0x8000_0000, 14, &arm_caps),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 12, &x86),
        ]);
        assert!(!matches_sha256_or_fat_slice(
            &fat_caps,
            &sha256_hex(&arm_caps),
            CPU_TYPE_ARM64
        ));

        // Mismatched fat_arch subtype vs Mach-O header subtype.
        let mut mismatch_sub = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        mismatch_sub[8 + 4..8 + 8].copy_from_slice(&2u32.to_be_bytes());
        assert!(!matches_sha256_or_fat_slice(
            &mismatch_sub,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Opposite slice carries wrong Mach-O magic / cputype.
        let junk_x86 = vec![0u8; 64];
        let fat_junk = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &junk_x86)]);
        assert!(!matches_sha256_or_fat_slice(
            &fat_junk,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Zero-size opposite slice.
        let fat_zero = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, b"")]);
        assert!(!matches_sha256_or_fat_slice(
            &fat_zero,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Misaligned slice offset (align=12 requires multiple of 4096).
        let mut misaligned = build_fat_with(&[
            (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, 0, &arm),
            (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0, &x86),
        ]);
        misaligned[8 + 16..8 + 20].copy_from_slice(&12u32.to_be_bytes());
        assert!(!matches_sha256_or_fat_slice(
            &misaligned,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Excess alignment (> MAX_FAT_ALIGN).
        let mut huge_align = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        huge_align[8 + 16..8 + 20].copy_from_slice(&(MAX_FAT_ALIGN + 1).to_be_bytes());
        assert!(!matches_sha256_or_fat_slice(
            &huge_align,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Trailing unmapped bytes past max(end0, end1).
        let mut trailing = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        trailing.push(0);
        assert!(!matches_sha256_or_fat_slice(
            &trailing,
            &arm_sha,
            CPU_TYPE_ARM64
        ));

        // Tampered opposite slice caught when peer pin is supplied.
        let evil_x86 = macho64(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, b"evil");
        let fat_evil = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &evil_x86)]);
        assert!(!matches_sha256_or_fat_slices(
            &fat_evil,
            &arm_sha,
            Some(&x86_sha),
            CPU_TYPE_ARM64
        ));

        // When a peer pin is required (production pin or Rosetta), unpinned fat
        // binaries are refused; pinned fat binaries and thin binaries pass.
        let valid = build_fat(&[(CPU_TYPE_ARM64, &arm), (CPU_TYPE_X86_64, &x86)]);
        assert!(!matches_with_policy(
            &valid,
            &x86_sha,
            None,
            CPU_TYPE_X86_64,
            true
        ));
        assert!(matches_with_policy(
            &valid,
            &x86_sha,
            Some(&arm_sha),
            CPU_TYPE_X86_64,
            true
        ));
        assert!(matches_with_policy(
            &x86,
            &x86_sha,
            None,
            CPU_TYPE_X86_64,
            true
        ));
    }

    /// On Windows, both `deadbolt-hello.exe` (staged beside target binaries)
    /// and `deadbolt-hello-test.exe` are compiled, PE-formatted, and SHA-256 pinned.
    #[cfg(windows)]
    #[test]
    fn windows_hello_helpers_are_built_staged_and_pinned() {
        assert_eq!(SHA256.len(), 64, "SHA256={SHA256:?}");
        assert_eq!(TEST_SHA256.len(), 64, "TEST_SHA256={TEST_SHA256:?}");
        assert!(!STAGED_BIN.is_empty());
        assert!(!TEST_BIN.is_empty());

        let prod = std::fs::read(STAGED_BIN).unwrap();
        assert_eq!(&prod[..2], b"MZ");
        assert_eq!(sha256_hex(&prod), SHA256);
        assert!(matches_current_arch(&prod, SHA256));

        let test_bin = std::fs::read(TEST_BIN).unwrap();
        assert_eq!(&test_bin[..2], b"MZ");
        assert_eq!(sha256_hex(&test_bin), TEST_SHA256);
    }

    /// Even outside Rosetta, the compiled-in production pin rejects a universal
    /// helper whenever `PEER_SHA256` is empty (single-arch builds only ship thin
    /// helpers), while accepting the matching thin binary or an explicitly
    /// dual-pinned universal binary.
    #[cfg(target_os = "macos")]
    #[test]
    fn production_pin_rejects_unpinned_universal_binary() {
        if SHA256.is_empty() || !PEER_SHA256.is_empty() || STAGED_BIN.is_empty() {
            return;
        }
        let thin = std::fs::read(STAGED_BIN).unwrap();
        assert!(matches_current_arch(&thin, SHA256));
        let (peer_cpu, peer_sub) = match CURRENT_CPU {
            CPU_TYPE_ARM64 => (CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL),
            CPU_TYPE_X86_64 => (CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL),
            _ => return,
        };
        let dummy_peer = macho64(peer_cpu, peer_sub, b"unverified peer slice");
        let peer_sha = sha256_hex(&dummy_peer);
        let fat = build_fat(&[(CURRENT_CPU, &thin), (peer_cpu, &dummy_peer)]);
        assert!(!matches_current_arch(&fat, SHA256));
        assert!(!matches_sha256_or_fat_slice(&fat, SHA256, CURRENT_CPU));
        assert!(!matches_sha256_or_fat_slices(
            &fat,
            SHA256,
            None,
            CURRENT_CPU
        ));
        assert!(matches_sha256_or_fat_slices(
            &fat,
            SHA256,
            Some(&peer_sha),
            CURRENT_CPU
        ));
    }

    /// Release builds take `deadbolt-enclave` from `scripts/build-enclave.sh`,
    /// not `build.rs`, so both compile every Swift source in the helper, or a
    /// release ships a helper missing part of it.
    #[test]
    fn the_release_helper_builds_every_swift_source() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let script = std::fs::read_to_string(root.join("scripts/build-enclave.sh")).unwrap();
        let build = std::fs::read_to_string(root.join("build.rs")).unwrap();
        let mut sources: Vec<String> = std::fs::read_dir(root.join("swift"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".swift"))
            .collect();
        sources.sort();
        assert!(!sources.is_empty(), "{sources:?}");
        for name in &sources {
            assert!(
                script.contains(&format!("\"$src/{name}\"")),
                "build-enclave.sh doesn't compile {name}"
            );
            assert!(
                build.contains(&format!("\"swift/{name}\"")),
                "build.rs doesn't compile {name}"
            );
        }
    }
}
