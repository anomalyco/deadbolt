//! Active non-loopback, non-point-to-point IPv4 network interfaces (`getifaddrs`).

#![expect(
    unsafe_code,
    reason = "POSIX getifaddrs/freeifaddrs has no safe stdlib wrapper"
)]

use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a successful `libc::getifaddrs` call
            // and is freed exactly once when this guard drops.
            unsafe { libc::freeifaddrs(self.0) };
        }
    }
}

/// Returns `(interface_name, ipv4_addr)` for every active (`IFF_UP`),
/// non-loopback (`!IFF_LOOPBACK`), non-point-to-point (`!IFF_POINTOPOINT`)
/// `AF_INET` interface on this host.
pub fn lan_ipv4_interfaces() -> io::Result<Vec<(String, Ipv4Addr)>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid writable pointer for `getifaddrs` to populate.
    let rc = unsafe { libc::getifaddrs(&raw mut head) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = IfAddrsGuard(head);

    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the linked list returned by `getifaddrs`,
        // valid until `_guard` drops at function exit.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;

        let flags = i32::try_from(ifa.ifa_flags).unwrap_or(ifa.ifa_flags as i32);
        if (flags & libc::IFF_UP) == 0
            || (flags & libc::IFF_LOOPBACK) != 0
            || (flags & libc::IFF_POINTOPOINT) != 0
        {
            continue;
        }
        if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa.ifa_addr` was checked non-null above and points to a valid `sockaddr`.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        if family != libc::AF_INET {
            continue;
        }
        // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`;
        // `read_unaligned` avoids any alignment assumption across platforms.
        let sin = unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
        // SAFETY: `ifa.ifa_name` is non-null and NUL-terminated for the lifetime of `_guard`.
        let name_cstr = unsafe { CStr::from_ptr(ifa.ifa_name) };
        let Ok(name) = name_cstr.to_str() else {
            continue;
        };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        out.push((name.to_owned(), ip));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::lan_ipv4_interfaces;

    #[test]
    fn lan_ipv4_interfaces_excludes_loopback_and_succeeds() {
        let list = lan_ipv4_interfaces().unwrap();
        for (name, ip) in &list {
            assert!(!name.is_empty());
            assert!(!ip.is_loopback(), "loopback {ip} leaked on {name}");
        }
    }
}
