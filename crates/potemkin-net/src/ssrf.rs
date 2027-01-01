//! SSRF and private/reserved IP protection (Phase 1 `P1.8`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` if `ip` belongs to a loopback, private, link-local, metadata,
/// multicast, unspecified, or IPv4-embedded special range blocked by default SSRF policy.
pub(crate) fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    // 0.0.0.0/8 ("this network", broader than Ipv4Addr::is_unspecified)
    let is_this_network = oct[0] == 0;
    // 100.64.0.0/10 (RFC 6598 CGNAT / shared address space)
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    // 240.0.0.0/4 (reserved for future use + 255.255.255.255 broadcast)
    let is_reserved_high = oct[0] >= 240;

    is_this_network
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_cgnat
        || is_reserved_high
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }

    let seg = v6.segments();

    // SIIT IPv4-translated IPv6 (::ffff:0:0/96, e.g. ::ffff:0:127.0.0.1)
    if seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    // Teredo tunneling (2001::/32)
    if seg[0] == 0x2001 && seg[1] == 0x0000 {
        return true;
    }

    // Deprecated IPv4-compatible IPv6 (::/96, e.g. ::127.0.0.1)
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        if v6.is_unspecified() || v6.is_loopback() {
            return true;
        }
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) embedding IPv4 in last 32 bits
    if seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2..6] == [0, 0, 0, 0] || seg[2] == 0x0001) {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }

    // 6to4 (2002::/16) embedding IPv4 in segments[1..=2]
    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }

    // Deprecated site-local fec0::/10
    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;

    v6.is_loopback()
        || v6.is_multicast()
        || v6.is_unspecified()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || is_site_local
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_reserved_and_private_ipv4_ranges() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "100.64.0.1",
            "240.0.0.1",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ssrf_ip(ip), "expected {ip} to be blocked");
        }
    }

    #[test]
    fn allows_public_ipv4_addresses() {
        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "192.169.0.1",
            "11.0.0.1",
            "100.128.0.1",
            "203.0.113.10",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked_ssrf_ip(ip), "expected {ip} to be allowed");
        }
    }

    #[test]
    fn blocks_private_and_mapped_ipv6_addresses() {
        let blocked = [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456:789a::1",
            "fe80::1",
            "ff02::1",
            "fec0::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:0.0.0.5",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().unwrap();
            assert!(is_blocked_ssrf_ip(ip), "expected {ip} to be blocked");
        }
    }

    #[test]
    fn allows_public_ipv6_and_public_mapped_addresses() {
        let allowed = [
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
        ];
        for s in allowed {
            let ip: IpAddr = s.parse().unwrap();
            assert!(!is_blocked_ssrf_ip(ip), "expected {ip} to be allowed");
        }
    }
}
