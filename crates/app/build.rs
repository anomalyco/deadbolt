//! Embeds Windows PE resources into `deadbolt-ui.exe`: multi-size keyhole icon
//! (uncompressed 32-bit DIBs for 16..=128 px so `LoadImageW` never loads WIC,
//! plus a 256 px PNG), `VS_VERSIONINFO`, and an application manifest declaring
//! `asInvoker`, `PerMonitorV2`, `longPathAware`, `UTF-8`, and Common Controls v6.
//!
//! Runs only when targeting Windows so macOS and Linux builds pay zero cost.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
const LANG_EN_US: u16 = 0x0409;

const DIB_SIZES: [u32; 6] = [16, 24, 32, 48, 64, 128];
const PNG_SIZE: u32 = 256;

const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="Anomaly.Deadbolt" type="win32"/>
  <description>Deadbolt</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    if std::env::var_os("CARGO_CFG_TARGET_OS").as_deref() != Some(OsStr::new("windows")) {
        return;
    }
    let Some(out_dir) = std::env::var_os("OUT_DIR").map(PathBuf::from) else {
        panic!("OUT_DIR is unset");
    };
    let version = std::env::var_os("CARGO_PKG_VERSION")
        .and_then(|v| v.into_string().ok())
        .unwrap_or_else(|| String::from("0.0.0"));

    let mut frames: Vec<(u32, Vec<u8>)> = Vec::with_capacity(DIB_SIZES.len() + 1);
    for size in DIB_SIZES {
        let rgba = render_icon(size);
        frames.push((size, encode_dib(size, &rgba)));
    }
    let rgba_256 = render_icon(PNG_SIZE);
    frames.push((PNG_SIZE, encode_png(PNG_SIZE, &rgba_256)));

    let ico = build_ico(&frames);
    let ico_path = out_dir.join("deadbolt.ico");
    if let Err(err) = fs::write(&ico_path, &ico) {
        panic!("writing {}: {err}", ico_path.display());
    }

    let res = build_res(&frames, &version);
    let res_path = out_dir.join("deadbolt.res");
    if let Err(err) = fs::write(&res_path, &res) {
        panic!("writing {}: {err}", res_path.display());
    }

    if std::env::var_os("CARGO_CFG_TARGET_ENV").as_deref() == Some(OsStr::new("msvc")) {
        println!(
            "cargo:rustc-link-arg-bin=deadbolt-ui={}",
            res_path.display()
        );
    }
}

/// Renders the Deadbolt icon matching `crates/app/scripts/icon.swift` on a
/// `1024 x 1024` coordinate grid (`#090909` rounded rect, `#F02E29` keyhole
/// oval and trapezoid stem) using 8x8 supersampling per output pixel.
fn render_icon(size: u32) -> Vec<u8> {
    const SAMPLES: u32 = 8;
    const INV_SAMPLES: f64 = 1.0 / (SAMPLES * SAMPLES) as f64;
    let scale = 1024.0 / f64::from(size);
    let mut out = vec![0u8; (size * size * 4) as usize];

    for py in 0..size {
        for px in 0..size {
            let mut r_acc = 0.0f64;
            let mut g_acc = 0.0f64;
            let mut b_acc = 0.0f64;
            let mut a_acc = 0.0f64;

            for sy in 0..SAMPLES {
                let y = (f64::from(py) + (f64::from(sy) + 0.5) / f64::from(SAMPLES)) * scale;
                for sx in 0..SAMPLES {
                    let x = (f64::from(px) + (f64::from(sx) + 0.5) / f64::from(SAMPLES)) * scale;
                    if !in_rounded_rect(x, y) {
                        continue;
                    }
                    a_acc += 1.0;
                    if in_keyhole(x, y) {
                        // #F02E29 (calibratedRed: 0.94, green: 0.18, blue: 0.16)
                        r_acc += 240.0;
                        g_acc += 46.0;
                        b_acc += 41.0;
                    } else {
                        // #090909 (calibratedWhite: 0.035)
                        r_acc += 9.0;
                        g_acc += 9.0;
                        b_acc += 9.0;
                    }
                }
            }

            let idx = ((py * size + px) * 4) as usize;
            if a_acc > 0.0 {
                let alpha = (a_acc * INV_SAMPLES * 255.0).round().clamp(0.0, 255.0) as u8;
                out[idx] = (r_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 1] = (g_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 2] = (b_acc / a_acc).round().clamp(0.0, 255.0) as u8;
                out[idx + 3] = alpha;
            }
        }
    }
    out
}

/// `NSBezierPath(roundedRect: NSRect(x: 60, y: 60, width: 904, height: 904),
/// xRadius: 200, yRadius: 200)` in top-down 1024x1024 coordinates.
fn in_rounded_rect(x: f64, y: f64) -> bool {
    let dx = (x - 512.0).abs() - (452.0 - 200.0);
    let dy = (y - 512.0).abs() - (452.0 - 200.0);
    if dx <= 0.0 && dy <= 0.0 {
        return true;
    }
    let ox = dx.max(0.0);
    let oy = dy.max(0.0);
    ox * ox + oy * oy <= 200.0 * 200.0
}

/// Keyhole oval (`NSRect(352, 482, 320, 320)` bottom-up -> center `(512, 382)`
/// top-down, radius `160`) union trapezoid stem (top `y=490`, `x=451..573`;
/// bottom `y=780`, `x=392..632`).
fn in_keyhole(x: f64, y: f64) -> bool {
    let cx = x - 512.0;
    let cy = y - 382.0;
    if cx * cx + cy * cy <= 160.0 * 160.0 {
        return true;
    }
    if (490.0..=780.0).contains(&y) {
        let t = (y - 490.0) / (780.0 - 490.0);
        let half_w = 61.0 + t * (120.0 - 61.0);
        if cx.abs() <= half_w {
            return true;
        }
    }
    false
}

/// Encodes an uncompressed 32-bit `BI_RGB` icon DIB (`BITMAPINFOHEADER` with
/// doubled height + bottom-up BGRA pixels + 1-bit bottom-up AND mask).
fn encode_dib(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mask_stride = size.div_ceil(32) * 4;
    let pixel_bytes = size * size * 4;
    let mask_bytes = mask_stride * size;
    let mut dib = Vec::with_capacity((40 + pixel_bytes + mask_bytes) as usize);

    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&pixel_bytes.to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    for y in (0..size).rev() {
        for x in 0..size {
            let i = ((y * size + x) * 4) as usize;
            dib.push(rgba[i + 2]); // B
            dib.push(rgba[i + 1]); // G
            dib.push(rgba[i]); // R
            dib.push(rgba[i + 3]); // A
        }
    }

    for y in (0..size).rev() {
        let mut row = vec![0u8; mask_stride as usize];
        for x in 0..size {
            let a = rgba[((y * size + x) * 4 + 3) as usize];
            if a == 0 {
                row[(x / 8) as usize] |= 0x80 >> (x % 8);
            }
        }
        dib.extend_from_slice(&row);
    }

    dib
}

/// Encodes an RGBA image as a valid 8-bit RGBA PNG using uncompressed stored
/// DEFLATE blocks (zero external dependencies).
fn encode_png(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((size * (size * 4 + 1)) as usize);
    for y in 0..size {
        raw.push(0); // Filter type 0 (None)
        let start = (y * size * 4) as usize;
        raw.extend_from_slice(&rgba[start..start + (size * 4) as usize]);
    }

    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: FCHECK so (0x78*256 + 0x01) % 31 == 0
    let mut pos = 0;
    while pos < raw.len() {
        let len = (raw.len() - pos).min(65535);
        let last = u8::from(pos + len == raw.len());
        zlib.push(last); // BFINAL | BTYPE=00 (stored)
        let len16 = len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[pos..pos + len]);
        pos += len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in kind.iter().chain(data.iter()) {
        crc = crc32_step(crc, b);
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_step(mut crc: u32, byte: u8) -> u32 {
    crc ^= u32::from(byte);
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            (crc >> 1) ^ 0xEDB8_8320
        } else {
            crc >> 1
        };
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

/// Packages icon frames as a standard `.ico` file.
fn build_ico(frames: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let count = frames.len() as u16;
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + u32::from(count) * 16;
    for (size, data) in frames {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in frames {
        out.extend_from_slice(data);
    }
    out
}

/// Builds a 32-bit Win32 `.res` file containing `RT_ICON`, `RT_GROUP_ICON`,
/// `RT_VERSION`, and `RT_MANIFEST`.
fn build_res(frames: &[(u32, Vec<u8>)], version: &str) -> Vec<u8> {
    let mut res = Vec::new();
    // Required empty 32-bit `.res` marker header.
    write_res_record(&mut res, 0, 0, 0, 0, &[]);

    let mut group = Vec::with_capacity(6 + frames.len() * 14);
    group.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    group.extend_from_slice(&1u16.to_le_bytes()); // idType = RES_ICON
    group.extend_from_slice(&(frames.len() as u16).to_le_bytes());

    for (idx, (size, data)) in frames.iter().enumerate() {
        let id = (idx + 1) as u16;
        write_res_record(&mut res, RT_ICON, id, 0x1010, LANG_EN_US, data);
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        group.push(dim); // bWidth
        group.push(dim); // bHeight
        group.push(0); // bColorCount
        group.push(0); // bReserved
        group.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        group.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        group.extend_from_slice(&(data.len() as u32).to_le_bytes()); // dwBytesInRes
        group.extend_from_slice(&id.to_le_bytes()); // nId
    }
    write_res_record(&mut res, RT_GROUP_ICON, 1, 0x1030, LANG_EN_US, &group);

    let version_info = build_version_info(version);
    write_res_record(&mut res, RT_VERSION, 1, 0x0030, LANG_EN_US, &version_info);
    write_res_record(
        &mut res,
        RT_MANIFEST,
        1,
        0x0030,
        LANG_EN_US,
        MANIFEST_XML.as_bytes(),
    );

    res
}

fn write_res_record(
    out: &mut Vec<u8>,
    res_type: u16,
    res_id: u16,
    memory_flags: u16,
    lang: u16,
    data: &[u8],
) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_type.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&res_id.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes()); // MemoryFlags
    out.extend_from_slice(&lang.to_le_bytes()); // LanguageId
    out.extend_from_slice(&0u32.to_le_bytes()); // Version
    out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    out.extend_from_slice(data);
    pad4(out);
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn utf16_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn parse_version(version: &str) -> (u16, u16, u16, u16) {
    let core = version.split(['-', '+']).next().unwrap_or("0.0.0");
    let mut parts = core.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    let build = parts.next().unwrap_or(0);
    (major, minor, patch, build)
}

fn build_version_info(version: &str) -> Vec<u8> {
    let (maj, min, pat, bld) = parse_version(version);
    let ver_str = format!("{maj}.{min}.{pat}.{bld}");

    let mut fixed = Vec::with_capacity(52);
    let ver_ms = (u32::from(maj) << 16) | u32::from(min);
    let ver_ls = (u32::from(pat) << 16) | u32::from(bld);
    fixed.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes()); // dwSignature
    fixed.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwFileVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwFileVersionLS
    fixed.extend_from_slice(&ver_ms.to_le_bytes()); // dwProductVersionMS
    fixed.extend_from_slice(&ver_ls.to_le_bytes()); // dwProductVersionLS
    fixed.extend_from_slice(&0x0000_003Fu32.to_le_bytes()); // dwFileFlagsMask
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileFlags
    fixed.extend_from_slice(&0x0004_0004u32.to_le_bytes()); // dwFileOS = VOS_NT_WINDOWS32
    fixed.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // dwFileType = VFT_APP
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileSubtype
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateMS
    fixed.extend_from_slice(&0u32.to_le_bytes()); // dwFileDateLS

    let entries = [
        ("CompanyName", "Anomaly"),
        ("FileDescription", "Deadbolt"),
        ("FileVersion", ver_str.as_str()),
        ("InternalName", "deadbolt-ui"),
        ("OriginalFilename", "deadbolt-ui.exe"),
        ("ProductName", "Deadbolt"),
        ("ProductVersion", ver_str.as_str()),
    ];
    let mut string_children = Vec::new();
    for (k, v) in entries {
        pad4(&mut string_children);
        let val = utf16_nul(v);
        let val_words = (val.len() / 2) as u16;
        string_children.extend_from_slice(&version_block(k, 1, val_words, &val, &[]));
    }
    let string_table = version_block("040904b0", 1, 0, &[], &string_children);
    let string_file_info = version_block("StringFileInfo", 1, 0, &[], &string_table);

    let translation = [0x09u8, 0x04, 0xB0, 0x04]; // 0x0409, 0x04B0 (Unicode)
    let var_entry = version_block("Translation", 0, 4, &translation, &[]);
    let var_file_info = version_block("VarFileInfo", 1, 0, &[], &var_entry);

    let mut root_children = Vec::new();
    root_children.extend_from_slice(&string_file_info);
    pad4(&mut root_children);
    root_children.extend_from_slice(&var_file_info);

    version_block(
        "VS_VERSION_INFO",
        0,
        fixed.len() as u16,
        &fixed,
        &root_children,
    )
}

fn version_block(
    key: &str,
    w_type: u16,
    w_value_len: u16,
    value: &[u8],
    children: &[u8],
) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&0u16.to_le_bytes()); // wLength placeholder
    block.extend_from_slice(&w_value_len.to_le_bytes());
    block.extend_from_slice(&w_type.to_le_bytes());
    block.extend_from_slice(&utf16_nul(key));
    if !value.is_empty() {
        pad4(&mut block);
        block.extend_from_slice(value);
    }
    if !children.is_empty() {
        pad4(&mut block);
        block.extend_from_slice(children);
    }
    let len = block.len() as u16;
    block[0..2].copy_from_slice(&len.to_le_bytes());
    block
}
