//! Active non-loopback, non-point-to-point IPv4 network interfaces.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::lan_ipv4_interfaces;
#[cfg(windows)]
pub use windows::lan_ipv4_interfaces;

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
