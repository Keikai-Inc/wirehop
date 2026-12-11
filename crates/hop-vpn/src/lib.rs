//! The VPN data plane of WireHop, as a library.
//!
//! IP packets read from a TUN device travel as QUIC datagrams (`hop/vpn/1`)
//! between iroh endpoints. This crate owns that path and nothing above it:
//!
//! - **ingress**: a datagram reaches the TUN only if its sender is on the
//!   [`Roster`], its source address is that sender's address (anti-spoof), and
//!   it is addressed to this node (or to a route this node gateways);
//! - **egress**: a packet read from the TUN goes to the endpoint the roster
//!   maps its destination to, after the caller's reach check
//!   ([`VpnHooks::reach_allowed`]);
//! - **path upkeep**: keepalives every 5 s, a stale path (nothing heard for
//!   12 s) is closed and redialed, the peer's inbound connection is preferred
//!   after it restarts;
//! - **MagicDNS** wire format and server loop ([`magicdns`]);
//! - **devices**: the TUN, created directly when privileged or wrapped from an
//!   fd handed over by `hop-privhelper` ([`device`]).
//!
//! Membership, address assignment, policy and names come from the caller,
//! which fills the [`Roster`] and implements [`VpnHooks`]. hop fills it from
//! its warren document; Slade from its workspace view.
//!
//! ```ignore
//! let dp = hop_vpn::DataPlane::new(endpoint.clone());
//! let router = iroh::protocol::Router::builder(endpoint)
//!     .accept(hop_vpn::VPN_ALPN, dp.inbound())
//!     .spawn();
//! dp.roster().set_local(Some(my_addr));
//! dp.roster().replace(table);                 // endpoint→addr, addr→route, addr→member
//! let tun = hop_vpn::device::tun_from_fd(helper.create_tun(my_addr, 16)?)?;
//! dp.start(std::sync::Arc::new(tun), std::sync::Arc::new(MyHooks));
//! ```

use std::net::Ipv4Addr;

#[cfg(unix)]
mod dataplane;
#[cfg(unix)]
pub mod device;
pub mod dns;
pub mod magicdns;
mod roster;
pub mod siit;
pub mod stats;

#[cfg(unix)]
pub use dataplane::{
    DataPlane, GatewayCidrs, GatewayRouteEntry, PqDataplaneConfig, SiitSlot, SiitState, VpnHooks,
    VpnInbound, gateway_forwards,
};
pub use roster::{Roster, RosterTable, Route};

/// A node's identity on the data plane: its iroh endpoint id.
pub type EndpointId = iroh::PublicKey;

/// ALPN for the VPN packet plane (QUIC datagrams carrying L3 IP packets).
pub const VPN_ALPN: &[u8] = b"hop/vpn/1";

/// Keepalive heartbeat datagram. Sent periodically to every peer connection to
/// keep the QUIC path validated/warm and the remote's `last_rx` fresh, so a
/// live-but-idle connection is never mistaken for silently-dead and redialed.
/// The leading `0xFF` is not a valid IP version (4/6), so even if the marker
/// check is bypassed the ingress IP-parse rejects it safely (never injected to
/// the TUN).
pub const VPN_KEEPALIVE: &[u8] = b"\xffhKA1";

/// TUN MTU. QUIC's effective datagram payload (~1232B after framing) bounds
/// this; 1280 leaves headroom and matches the IPv6 minimum-MTU convention.
pub const VPN_MTU: u16 = 1280;

/// Parse the destination IPv4 address from a raw L3 packet read off a TUN
/// device. Returns `None` for non-IPv4 (e.g. IPv6) or truncated packets.
///
/// A TUN device in this configuration hands us bare IP packets (no Ethernet
/// header). The IPv4 header's destination address is bytes 16..20, valid only
/// when the version nibble is 4 and the packet is at least 20 bytes.
pub fn parse_dest_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

/// Parse the destination transport port (TCP/UDP) from a raw L3 packet, if the
/// protocol carries ports and the packet is long enough. ICMP etc. → `None`.
pub fn parse_dest_port(packet: &[u8]) -> Option<u16> {
    if packet.len() < 24 || (packet[0] >> 4) != 4 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let proto = packet[9];
    // TCP (6) / UDP (17): destination port is bytes 2..4 of the transport header.
    if !(proto == 6 || proto == 17) || packet.len() < ihl + 4 {
        return None;
    }
    Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]))
}

/// Parse the source IPv4 address from a raw L3 packet (bytes 12..16).
pub fn parse_src_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ))
}

/// Parse the destination IPv6 address from a raw L3 packet (bytes 24..40), or
/// `None` for non-IPv6/truncated. (4via6, Tier 3a.)
pub fn parse_dest_ipv6(packet: &[u8]) -> Option<std::net::Ipv6Addr> {
    if packet.len() < 40 || (packet[0] >> 4) != 6 {
        return None;
    }
    Some(std::net::Ipv6Addr::from(
        <[u8; 16]>::try_from(&packet[24..40]).ok()?,
    ))
}

/// Whether an address falls in hop's virtual range `100.64.0.0/10`.
pub fn is_virtual_addr(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

/// The 4via6 SIIT source pool: the top `/16` of the warren `/10`
/// (`100.127.0.0/16`). A gateway maps each via6 client to a stable v4 in this
/// range as the source of the translated (v6→v4) packet; the kernel then
/// masquerades it onto the LAN exactly like any warren source (it's inside the
/// `100.64/10` the gateway already NATs), and a reply routed back to it on the
/// TUN is recognized for reverse translation. Reserved from vIP allocation so a
/// pooled address can never collide with a real member's vIP.
pub const SIIT_POOL_BASE: Ipv4Addr = Ipv4Addr::new(100, 127, 0, 0);

/// Whether `addr` is in the 4via6 SIIT source pool (`100.127.0.0/16`).
pub fn is_siit_pool_addr(addr: Ipv4Addr) -> bool {
    let o = addr.octets();
    o[0] == 100 && o[1] == 127
}

/// Parse an IPv4 CIDR `"a.b.c.d/n"` into `(network, prefix_len)` with the host
/// bits masked off. `None` if malformed or `n > 32`. (Tier 1 LAN bridging.)
pub fn parse_cidr_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    if len > 32 {
        return None;
    }
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Some((Ipv4Addr::from(u32::from(ip) & mask), len))
}

/// hop's 4via6-style ULA prefix (first 64 bits) for overlapping-subnet routing
/// (P3). A device's real IPv4 at a given site is reached via a unique IPv6 that
/// embeds `(site_id, ipv4)`; the gateway translates it back to the real v4 on the
/// far LAN. This lets two sites that both use e.g. `192.168.1.0/24` coexist —
/// the address that would collide in v4 is unambiguous in v6. Address layout:
/// `<64-bit hop prefix> : <32-bit site id> : <32-bit embedded IPv4>`. The prefix
/// bytes spell `fd 'hopvia6'` (`0xfd` makes it a ULA, `fc00::/7`).
const VIA6_PREFIX: [u8; 8] = [0xfd, 0x68, 0x6f, 0x70, 0x76, 0x69, 0x61, 0x36];

/// The via6 **destination** prefix as a routable CIDR. A client routes this `/64`
/// into the warren TUN so packets to any `via6(site, ipv4)` are forwarded over
/// the tunnel to the owning gateway. (The prefix is 64 bits; the low 64 carry the
/// `site_id`+`ipv4` payload.)
pub const VIA6_ROUTE_CIDR: &str = "fd68:6f70:7669:6136::/64";

/// hop's via6 **client-source** prefix (first 64 bits) — a sibling ULA of the
/// destination prefix, used for a client's own TUN IPv6 source address so it never
/// overlaps a via6 destination. The bytes spell `fd 'hopvia5'`.
const CLIENT_V6_PREFIX: [u8; 8] = [0xfd, 0x68, 0x6f, 0x70, 0x76, 0x69, 0x61, 0x35];

/// The client's own TUN IPv6 source address (4via6, Tier 3a), derived from its
/// warren vIP so it is stable and unique per node: `<client prefix>::<vip>`. This
/// is the address a client sends via6 traffic *from* and the gateway maps replies
/// back *to*; assigning it to the TUN makes the kernel accept the translated
/// reply packets.
pub fn client_v6(vip: Ipv4Addr) -> std::net::Ipv6Addr {
    let mut o = [0u8; 16];
    o[0..8].copy_from_slice(&CLIENT_V6_PREFIX);
    o[12..16].copy_from_slice(&vip.octets());
    std::net::Ipv6Addr::from(o)
}

/// Whether `addr` falls in the via6 client-source prefix (defensive validation at
/// the privsep boundary — the monitor only assigns a TUN v6 address in this range).
pub fn is_client_v6(addr: std::net::Ipv6Addr) -> bool {
    addr.octets()[0..8] == CLIENT_V6_PREFIX
}

/// Build the 4via6 IPv6 address for `ipv4` at site `site_id` (overlap routing).
pub fn via6_encode(site_id: u32, ipv4: Ipv4Addr) -> std::net::Ipv6Addr {
    let mut o = [0u8; 16];
    o[0..8].copy_from_slice(&VIA6_PREFIX);
    o[8..12].copy_from_slice(&site_id.to_be_bytes());
    o[12..16].copy_from_slice(&ipv4.octets());
    std::net::Ipv6Addr::from(o)
}

/// Decode a 4via6 address back to `(site_id, ipv4)`, or `None` if it doesn't carry
/// hop's via6 prefix (an ordinary IPv6 destination).
pub fn via6_decode(addr: std::net::Ipv6Addr) -> Option<(u32, Ipv4Addr)> {
    let o = addr.octets();
    if o[0..8] != VIA6_PREFIX {
        return None;
    }
    let site_id = u32::from_be_bytes([o[8], o[9], o[10], o[11]]);
    Some((site_id, Ipv4Addr::new(o[12], o[13], o[14], o[15])))
}

/// MagicDNS label for a via6 device, Tailscale's `-via-` convention:
/// `via6(7, 192.168.1.50)` → `192-168-1-50-via-7` (the host part; the warren
/// domain is appended by the resolver). Lets users/apps name an overlapping-subnet
/// device without typing the IPv6.
pub fn via_name(site_id: u32, ipv4: Ipv4Addr) -> String {
    let o = ipv4.octets();
    format!("{}-{}-{}-{}-via-{}", o[0], o[1], o[2], o[3], site_id)
}

/// Parse a `<a>-<b>-<c>-<d>-via-<site>` MagicDNS label back to `(site_id, ipv4)`.
/// `None` if it isn't a via name or the octets/site don't parse. Case/strictness:
/// the four octets must each be `0..=255` and the site id a valid `u32`.
pub fn parse_via_name(host: &str) -> Option<(u32, Ipv4Addr)> {
    let (ip_part, site_part) = host.rsplit_once("-via-")?;
    let site_id: u32 = site_part.parse().ok()?;
    let mut it = ip_part.split('-');
    let a = it.next()?.parse::<u8>().ok()?;
    let b = it.next()?.parse::<u8>().ok()?;
    let c = it.next()?.parse::<u8>().ok()?;
    let d = it.next()?.parse::<u8>().ok()?;
    if it.next().is_some() {
        return None; // trailing junk after the four octets
    }
    Some((site_id, Ipv4Addr::new(a, b, c, d)))
}

/// HA gateway failover rule: from same-route `candidates`, return the index of the
/// first one for which `is_live` holds (a gateway we've heard from recently); if
/// none is live (cold start, or all silent), index 0. So traffic prefers a live
/// gateway and falls over to a backup when the primary goes silent, deterministic
/// on a cold start.
pub fn select_live<T>(candidates: &[T], is_live: impl Fn(&T) -> bool) -> usize {
    candidates.iter().position(is_live).unwrap_or(0)
}

/// Whether `cidr` (an IPv4 CIDR string) contains `ip`. Malformed CIDR → false.
pub fn cidr_contains_v4(cidr: &str, ip: Ipv4Addr) -> bool {
    let Some((net, len)) = parse_cidr_v4(cidr) else {
        return false;
    };
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    (u32::from(ip) & mask) == u32::from(net)
}

/// From an iterator of `(cidr, value)`, return the value whose CIDR contains
/// `ip` with the **longest** prefix (most specific). Ties broken by iteration
/// order. `None` if nothing matches. Used to resolve which gateway routes a
/// given destination (a `/32` device route wins over a `/24` subnet route).
pub fn longest_prefix_match<'a, T>(
    routes: impl IntoIterator<Item = (&'a str, T)>,
    ip: Ipv4Addr,
) -> Option<T> {
    let mut best: Option<(u8, T)> = None;
    for (cidr, value) in routes {
        if let Some((_, len)) = parse_cidr_v4(cidr)
            && cidr_contains_v4(cidr, ip)
            && best.as_ref().is_none_or(|(blen, _)| len > *blen)
        {
            best = Some((len, value));
        }
    }
    best.map(|(_, v)| v)
}

/// Address MagicDNS binds on and the OS resolver is pointed at. On Linux the
/// node's own vIP works (the kernel delivers packets addressed to a local
/// interface). On macOS a point-to-point utun routes a query to the node's OWN
/// vIP back *out* the tunnel instead of to the bound socket, so MagicDNS is
/// unreachable on the vIP from the same host — serve on loopback instead, which
/// is always locally deliverable.
pub fn magicdns_bind_addr(vip: Ipv4Addr) -> Ipv4Addr {
    if cfg!(target_os = "macos") {
        Ipv4Addr::LOCALHOST
    } else {
        vip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal IPv4 packet header with the given src/dst.
    fn ipv4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // version 4, IHL 5
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn parses_ipv4_src_and_dest() {
        let p = ipv4([100, 64, 0, 1], [100, 64, 7, 42]);
        assert_eq!(parse_dest_ipv4(&p), Some(Ipv4Addr::new(100, 64, 7, 42)));
        assert_eq!(parse_src_ipv4(&p), Some(Ipv4Addr::new(100, 64, 0, 1)));
    }

    #[test]
    fn keepalive_marker_is_not_a_valid_ip_packet() {
        // Defense in depth: even if the explicit marker check in
        // `pump_vpn_datagrams` were bypassed, the heartbeat must never parse as
        // an IP packet — so it can't be injected into the TUN or pass the
        // source-vIP anti-spoof check. Its leading byte is not IPv4 (0x4_) or
        // IPv6 (0x6_).
        assert_eq!(parse_src_ipv4(VPN_KEEPALIVE), None);
        assert_eq!(parse_dest_ipv4(VPN_KEEPALIVE), None);
        assert_ne!(VPN_KEEPALIVE[0] >> 4, 4);
        assert_ne!(VPN_KEEPALIVE[0] >> 4, 6);
    }

    #[test]
    fn rejects_non_ipv4_and_truncated() {
        let mut v6 = vec![0u8; 20];
        v6[0] = 0x60; // version 6
        assert_eq!(parse_dest_ipv4(&v6), None);
        assert_eq!(parse_dest_ipv4(&[0x45, 0, 0]), None); // truncated
    }

    #[test]
    fn virtual_range_check() {
        assert!(is_virtual_addr(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_virtual_addr(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_virtual_addr(Ipv4Addr::new(100, 63, 0, 1)));
        assert!(!is_virtual_addr(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_virtual_addr(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn cidr_parse_and_contains() {
        assert_eq!(
            parse_cidr_v4("192.168.1.0/24"),
            Some((Ipv4Addr::new(192, 168, 1, 0), 24))
        );
        // host bits are masked off in the returned network
        assert_eq!(
            parse_cidr_v4("192.168.1.128/24"),
            Some((Ipv4Addr::new(192, 168, 1, 0), 24))
        );
        assert_eq!(
            parse_cidr_v4("0.0.0.0/0"),
            Some((Ipv4Addr::new(0, 0, 0, 0), 0))
        );
        assert_eq!(
            parse_cidr_v4("10.0.0.5/32"),
            Some((Ipv4Addr::new(10, 0, 0, 5), 32))
        );
        assert_eq!(parse_cidr_v4("nonsense"), None);
        assert_eq!(parse_cidr_v4("1.2.3.4/33"), None);

        assert!(cidr_contains_v4(
            "192.168.1.0/24",
            Ipv4Addr::new(192, 168, 1, 128)
        ));
        assert!(!cidr_contains_v4(
            "192.168.1.0/24",
            Ipv4Addr::new(192, 168, 2, 1)
        ));
        assert!(cidr_contains_v4("0.0.0.0/0", Ipv4Addr::new(8, 8, 8, 8)));
        assert!(cidr_contains_v4("10.0.0.5/32", Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!cidr_contains_v4("10.0.0.5/32", Ipv4Addr::new(10, 0, 0, 6)));
    }

    #[test]
    fn longest_prefix_wins() {
        // a /32 device route must win over a covering /24 and the default route
        let routes = [
            ("0.0.0.0/0", "exit"),
            ("192.168.1.0/24", "subnet"),
            ("192.168.1.128/32", "device"),
        ];
        let hit = longest_prefix_match(
            routes.iter().map(|(c, v)| (*c, *v)),
            Ipv4Addr::new(192, 168, 1, 128),
        );
        assert_eq!(hit, Some("device"));
        let hit = longest_prefix_match(
            routes.iter().map(|(c, v)| (*c, *v)),
            Ipv4Addr::new(192, 168, 1, 50),
        );
        assert_eq!(hit, Some("subnet"));
        let hit = longest_prefix_match(
            routes.iter().map(|(c, v)| (*c, *v)),
            Ipv4Addr::new(8, 8, 8, 8),
        );
        assert_eq!(hit, Some("exit"));
    }

    #[test]
    fn gateway_gate_enforces_route_tags() {
        use std::collections::HashSet;
        let alice = Ipv4Addr::new(100, 64, 0, 1);
        let bob = Ipv4Addr::new(100, 64, 0, 2);
        let dst = Ipv4Addr::new(192, 168, 1, 50);

        // Untagged route → reachable by any member.
        let open = vec![GatewayRouteEntry {
            cidr: "192.168.1.0/24".into(),
            tags: vec![],
            allowed_vips: HashSet::new(),
        }];
        assert!(gateway_forwards(&open, alice, dst));
        assert!(gateway_forwards(&open, bob, dst));
        // …but only for destinations inside an advertised route.
        assert!(!gateway_forwards(&open, alice, Ipv4Addr::new(10, 0, 0, 1)));

        // Tagged route → only members in the role-derived allow-set (alice, not bob).
        let gated = vec![GatewayRouteEntry {
            cidr: "192.168.1.0/24".into(),
            tags: vec!["media".into()],
            allowed_vips: HashSet::from([alice]),
        }];
        assert!(gateway_forwards(&gated, alice, dst));
        assert!(!gateway_forwards(&gated, bob, dst));
    }

    #[test]
    fn ha_failover_prefers_live_gateway() {
        let gws = ["primary", "backup"];
        // Cold start (none live) → the first (deterministic).
        assert_eq!(select_live(&gws, |_| false), 0);
        // Primary live → primary.
        assert_eq!(select_live(&gws, |g| *g == "primary"), 0);
        // Primary silent, backup live → fail over to the backup.
        assert_eq!(select_live(&gws, |g| *g == "backup"), 1);
        // Both live → prefer the first (stable; no needless flapping).
        assert_eq!(select_live(&gws, |_| true), 0);
    }

    #[test]
    fn via6_roundtrips_and_disambiguates_overlap() {
        // The SAME real v4 at two different sites encodes to DIFFERENT v6 — the
        // whole point of 4via6 for overlapping subnets.
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let a = via6_encode(1, ip);
        let b = via6_encode(2, ip);
        assert_ne!(a, b);
        assert_eq!(via6_decode(a), Some((1, ip)));
        assert_eq!(via6_decode(b), Some((2, ip)));
        // Round-trip a few values.
        for (site, ip) in [
            (0u32, Ipv4Addr::new(10, 0, 0, 1)),
            (65535, Ipv4Addr::new(192, 168, 1, 127)),
            (0xDEAD_BEEF, Ipv4Addr::new(255, 255, 255, 255)),
        ] {
            assert_eq!(via6_decode(via6_encode(site, ip)), Some((site, ip)));
        }
        // A non-via6 IPv6 address (e.g. localhost) is not decoded.
        assert_eq!(via6_decode(std::net::Ipv6Addr::LOCALHOST), None);
    }

    #[test]
    fn via_name_roundtrips() {
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        assert_eq!(via_name(7, ip), "192-168-1-50-via-7");
        assert_eq!(parse_via_name("192-168-1-50-via-7"), Some((7, ip)));
        // Round-trip across sites/ips.
        for (site, ip) in [
            (1u32, Ipv4Addr::new(10, 0, 0, 1)),
            (4_000_000_000, Ipv4Addr::new(255, 254, 253, 252)),
        ] {
            assert_eq!(parse_via_name(&via_name(site, ip)), Some((site, ip)));
        }
    }

    #[test]
    fn parse_via_name_rejects_malformed() {
        assert_eq!(parse_via_name("laptop"), None); // ordinary host
        assert_eq!(parse_via_name("192-168-1-via-7"), None); // only 3 octets
        assert_eq!(parse_via_name("192-168-1-50-1-via-7"), None); // 5 octets
        assert_eq!(parse_via_name("192-168-1-256-via-7"), None); // octet > 255
        assert_eq!(parse_via_name("192-168-1-50-via-"), None); // empty site
        assert_eq!(parse_via_name("192-168-1-50-via-abc"), None); // non-numeric site
    }

    #[cfg(unix)]
    #[test]
    fn siit_pool_maps_clients_stably_and_reverses() {
        let mut s = SiitState::default();
        let c1 = client_v6(Ipv4Addr::new(100, 64, 0, 9));
        let c2 = client_v6(Ipv4Addr::new(100, 64, 0, 10));
        let p1 = s.map_client(c1).unwrap();
        // Stable: the same client always maps to the same pool address.
        assert_eq!(s.map_client(c1).unwrap(), p1);
        // Pooled addresses are in the reserved /16 and distinct per client.
        assert!(is_siit_pool_addr(p1));
        let p2 = s.map_client(c2).unwrap();
        assert_ne!(p1, p2);
        // Reverse lookup recovers the client for a reply routed to the pool addr.
        assert_eq!(s.client_for_pool(p1), Some(c1));
        assert_eq!(s.client_for_pool(p2), Some(c2));
        assert_eq!(s.client_for_pool(Ipv4Addr::new(100, 127, 9, 9)), None);
    }

    #[test]
    fn siit_pool_addrs_excluded_from_virtual_membership_check() {
        // A pool address is still inside the warren /10 (so the gateway's existing
        // masquerade covers it) but is recognized as pool, not a member vIP.
        let p = Ipv4Addr::new(100, 127, 0, 5);
        assert!(is_virtual_addr(p));
        assert!(is_siit_pool_addr(p));
        assert!(!is_siit_pool_addr(Ipv4Addr::new(100, 64, 0, 9)));
    }

    #[test]
    fn client_v6_is_stable_unique_and_recognized() {
        let a = client_v6(Ipv4Addr::new(100, 64, 0, 9));
        // Stable + embeds the vIP in the low bytes.
        assert_eq!(a, client_v6(Ipv4Addr::new(100, 64, 0, 9)));
        assert_eq!(&a.octets()[12..16], &[100, 64, 0, 9]);
        // Different vIP → different client address.
        assert_ne!(a, client_v6(Ipv4Addr::new(100, 64, 0, 10)));
        // Recognized as a client-prefix address, and distinct from a via6 dest.
        assert!(is_client_v6(a));
        assert!(!is_client_v6(via6_encode(
            7,
            Ipv4Addr::new(192, 168, 1, 50)
        )));
    }

    #[cfg(unix)]
    #[test]
    fn the_mtu_matches_the_helpers_tun_mtu() {
        assert_eq!(VPN_MTU, hop_privhelper::TUN_MTU);
    }
}
