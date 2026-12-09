//! Where the add-server probe may connect. The operator types the host, so the probe
//! must not become a way to reach services that only the panel machine can see.

use std::net::{IpAddr, SocketAddr};

use qalaa_core::runtime::RuntimeError;

/// Loopback, link-local (cloud metadata lives at 169.254.169.254), multicast,
/// unspecified and broadcast addresses are never valid server targets.
///
/// Private RFC1918 / ULA ranges are deliberately allowed: real servers live on a LAN or
/// behind a VPN, and refusing them would break the main use case.
pub fn is_forbidden_target(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Resolves `host` and refuses it if ANY resolved address is forbidden. Returns the
/// address to dial, so the connection uses the checked answer and a second lookup
/// cannot be steered elsewhere.
pub(crate) async fn resolve_checked(host: &str, port: u16) -> Result<SocketAddr, RuntimeError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| RuntimeError::Connection(format!("name lookup failed: {e}")))?
        .collect();
    if addrs.iter().any(|a| is_forbidden_target(a.ip())) {
        return Err(RuntimeError::Connection(
            "target address is not allowed".into(),
        ));
    }
    addrs
        .first()
        .copied()
        .ok_or_else(|| RuntimeError::Connection("name did not resolve".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn refuses_loopback_link_local_multicast_and_unspecified() {
        for s in [
            "127.0.0.1",
            "127.8.8.8",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "224.0.0.1",
            "ff02::1",
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_forbidden_target(ip(s)), "{s} must be refused");
        }
    }

    #[test]
    fn allows_public_and_private_lan_addresses() {
        for s in [
            "8.8.8.8",
            "10.0.0.5",
            "172.16.3.4",
            "192.168.1.10",
            "fd00::5",
        ] {
            assert!(!is_forbidden_target(ip(s)), "{s} must be allowed");
        }
    }

    #[tokio::test]
    async fn resolve_checked_refuses_localhost_names_and_literals() {
        assert!(resolve_checked("localhost", 22).await.is_err());
        assert!(resolve_checked("127.0.0.1", 22).await.is_err());
        assert!(resolve_checked("169.254.169.254", 80).await.is_err());
        assert!(resolve_checked("10.1.2.3", 22).await.is_ok());
    }
}
