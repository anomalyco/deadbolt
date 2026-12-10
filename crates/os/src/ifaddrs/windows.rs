//! Active non-loopback, non-PPP, non-tunnel IPv4 network interfaces via
//! `GetAdaptersAddresses(AF_INET)`.

#![expect(
    unsafe_code,
    reason = "Windows GetAdaptersAddresses linked-list traversal and SOCKADDR_IN reads"
)]

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    loop {
        let elem_ptr = ptr.wrapping_add(len);
        // SAFETY: `ptr` is a valid NUL-terminated UTF-16 string inside the
        // `GetAdaptersAddresses` buffer.
        let unit = unsafe { *elem_ptr };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 {
        return None;
    }
    // SAFETY: `ptr` is valid for `len` `u16` elements before the NUL.
    let units = unsafe { slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(units))
}

fn adapter_display_name(adapter: &IP_ADAPTER_ADDRESSES_LH) -> Option<String> {
    if let Some(friendly) = wide_ptr_to_string(adapter.FriendlyName) {
        return Some(friendly);
    }
    if adapter.AdapterName.is_null() {
        return None;
    }
    // SAFETY: `AdapterName` is a non-null NUL-terminated ANSI string inside the
    // `GetAdaptersAddresses` buffer.
    let cstr = unsafe { CStr::from_ptr(adapter.AdapterName.cast::<i8>()) };
    let text = cstr.to_string_lossy().into_owned();
    (!text.is_empty()).then_some(text)
}

/// Returns `(interface_name, ipv4_addr)` for every active (`IfOperStatusUp`),
/// non-loopback, non-PPP, non-tunnel `AF_INET` interface on this host.
pub fn lan_ipv4_interfaces() -> io::Result<Vec<(String, Ipv4Addr)>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut bytes_cap: usize = 16 * 1024;
    let mut buf: Vec<u64>;

    let mut attempts = 0usize;
    loop {
        // 8-byte aligned buffer (`IP_ADAPTER_ADDRESSES_LH` requires 8-byte alignment).
        let words = bytes_cap.div_ceil(size_of::<u64>());
        buf = vec![0u64; words];
        let mut size = u32::try_from(words * size_of::<u64>())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "adapter buffer overflow"))?;
        // SAFETY: `buf` is 8-byte aligned and writable for `size` bytes.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_INET),
                flags,
                ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        if rc == ERROR_SUCCESS {
            break;
        }
        if rc == ERROR_NO_DATA {
            return Ok(Vec::new());
        }
        if rc == ERROR_BUFFER_OVERFLOW && attempts < 6 {
            attempts += 1;
            let needed = usize::try_from(size).unwrap_or(bytes_cap * 2);
            bytes_cap = needed.max(bytes_cap * 2);
            continue;
        }
        return Err(io::Error::from_raw_os_error(rc as i32));
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: `cur` points to an `IP_ADAPTER_ADDRESSES_LH` node inside `buf`.
        let adapter = unsafe { &*cur };
        cur = adapter.Next.cast_const();

        if adapter.OperStatus != IfOperStatusUp {
            continue;
        }
        if matches!(
            adapter.IfType,
            IF_TYPE_SOFTWARE_LOOPBACK | IF_TYPE_PPP | IF_TYPE_TUNNEL
        ) {
            continue;
        }
        let Some(name) = adapter_display_name(adapter) else {
            continue;
        };

        let mut unicast_ptr = adapter.FirstUnicastAddress.cast_const();
        while !unicast_ptr.is_null() {
            // SAFETY: `unicast_ptr` points to an `IP_ADAPTER_UNICAST_ADDRESS_LH`
            // node inside `buf`.
            let unicast = unsafe { &*unicast_ptr };
            unicast_ptr = unicast.Next.cast_const();

            let sa = unicast.Address.lpSockaddr;
            let Ok(sa_len) = usize::try_from(unicast.Address.iSockaddrLength) else {
                continue;
            };
            if sa.is_null() || sa_len < size_of::<SOCKADDR_IN>() {
                continue;
            }
            // SAFETY: `sa` is non-null and at least `size_of::<SOCKADDR_IN>()` bytes.
            let family = unsafe { (*sa).sa_family };
            if family != AF_INET {
                continue;
            }
            // SAFETY: `sa_family == AF_INET` and `sa_len >= size_of::<SOCKADDR_IN>()`.
            let sin = unsafe { ptr::read_unaligned(sa.cast::<SOCKADDR_IN>()) };
            // SAFETY: `S_un.S_addr` is a plain `u32` representation of the IPv4 address.
            let addr_u32 = unsafe { sin.sin_addr.S_un.S_addr };
            let ip = Ipv4Addr::from(addr_u32.to_ne_bytes());
            if ip.is_loopback() {
                continue;
            }
            out.push((name.clone(), ip));
        }
    }

    Ok(out)
}
