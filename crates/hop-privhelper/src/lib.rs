//! The privileged half of an overlay VPN, and nothing else.
//!
//! A VPN node needs root (or `CAP_NET_ADMIN`) for exactly three things: create
//! a TUN device, give it a route, and bind DNS on port 53. This crate does those
//! three things for one unprivileged user and hands back the file descriptors
//! over a unix socket (`SCM_RIGHTS`). It never opens a shell, runs a command
//! chosen by the client, or touches an interface it did not create.
//!
//! Validation is the security boundary, and it is the same validation hop's
//! privsep monitor has always applied (hop's monitor calls these functions):
//!
//! | Request | Accepted only when |
//! |---|---|
//! | create a TUN for `addr/prefix` | `addr` is inside the allowed range and the block `addr/prefix` does not reach outside it |
//! | bind DNS on `addr` | port 53, and `addr` is the address of a TUN created for this client, or loopback |
//! | route a LAN range into a TUN | the TUN is this client's; the range is RFC 1918 and covers none of this host's addresses ([`routes`]) |
//! | forward from a TUN to LAN ranges (gateway) | the TUN is this client's; RFC 1918 ranges only; Linux (nftables) ([`routes`]) |
//!
//! The pieces:
//! - [`wire`]: length-prefixed bincode messages and fd passing on a unix socket;
//! - [`create_tun`], [`ensure_route`], [`bind_dns`]: the privileged acts;
//! - [`routes`]: subnet routes (members) and LAN forwarding with NAT (gateways);
//! - [`Client`]: the unprivileged side (`Client::connect(path)?.create_tun(..)`);
//! - [`server::serve`]: the helper side, run by the `hop-privhelper` binary.
#![cfg(unix)]

use std::fmt;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;

use anyhow::{Context, Result};

pub mod client;
pub mod routes;
pub mod server;
pub mod wire;

pub use client::Client;

/// TUN MTU. QUIC's datagram payload (about 1232 bytes after framing) bounds
/// it; 1280 leaves headroom and matches the IPv6 minimum MTU.
pub const TUN_MTU: u16 = 1280;

/// The DNS port, the only port the helper binds.
pub const DNS_PORT: u16 = 53;

/// An IPv4 block `net/prefix` with the host bits masked off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct Range {
    pub net: Ipv4Addr,
    pub prefix: u8,
}

impl Range {
    /// The shared address space `100.64.0.0/10` (RFC 6598), which hop's warren
    /// and Slade's workspace blocks live in.
    pub const CGNAT: Range = Range {
        net: Ipv4Addr::new(100, 64, 0, 0),
        prefix: 10,
    };

    /// The block of `prefix` bits containing `addr`. `None` if `prefix > 32`.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Range> {
        if prefix > 32 {
            return None;
        }
        Some(Range {
            net: Ipv4Addr::from(u32::from(addr) & mask_bits(prefix)),
            prefix,
        })
    }

    /// Parse `"a.b.c.d/n"`.
    pub fn parse(s: &str) -> Option<Range> {
        let (ip, len) = s.split_once('/')?;
        Range::new(ip.trim().parse().ok()?, len.trim().parse().ok()?)
    }

    /// The netmask, e.g. `255.192.0.0` for a /10.
    pub fn mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(mask_bits(self.prefix))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask_bits(self.prefix) == u32::from(self.net)
    }

    /// Whether all of `other` lies inside this range.
    pub fn contains_range(&self, other: Range) -> bool {
        other.prefix >= self.prefix && self.contains(other.net)
    }
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix)
    }
}

fn mask_bits(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

/// Accept a TUN for `addr` with a `prefix`-bit block only when `addr` is inside
/// `allowed` and the whole block is too. Returns the block.
pub fn validate_create_tun(addr: Ipv4Addr, prefix: u8, allowed: Range) -> Result<Range> {
    anyhow::ensure!(
        allowed.contains(addr),
        "refusing CreateTun for {addr}: not in the allowed range {allowed}"
    );
    let block = Range::new(addr, prefix)
        .with_context(|| format!("refusing CreateTun for {addr}/{prefix}: bad prefix"))?;
    anyhow::ensure!(
        allowed.contains_range(block),
        "refusing CreateTun for {addr}/{prefix}: the block {block} reaches outside {allowed}"
    );
    Ok(block)
}

/// Accept a privileged bind only for DNS (port 53) on an address inside
/// `allowed` or on loopback (macOS serves MagicDNS on 127.0.0.1, because a
/// point-to-point utun cannot deliver a packet to its own address locally).
pub fn validate_bind_dns(addr: Ipv4Addr, port: u16, allowed: Range) -> Result<()> {
    anyhow::ensure!(
        port == DNS_PORT,
        "refusing BindPrivPort: only :53 (MagicDNS) is permitted, not :{port}"
    );
    anyhow::ensure!(
        allowed.contains(addr) || addr == Ipv4Addr::LOCALHOST,
        "refusing BindPrivPort: {addr} is neither in {allowed} nor loopback"
    );
    Ok(())
}

/// [`validate_bind_dns`], or a bind on loopback at one of `loopback_ports`:
/// a product's own MagicDNS port, so two VPNs on one machine (hop and one
/// built on hop-privhelper) never fight over `127.0.0.1:53`. The user could
/// bind such a port on loopback without the helper when it is unprivileged;
/// the helper binds it so the port can be a privileged one that nothing
/// running as the user can take first.
pub fn validate_bind_dns_on(
    addr: Ipv4Addr,
    port: u16,
    allowed: Range,
    loopback_ports: &[u16],
) -> Result<()> {
    if addr == Ipv4Addr::LOCALHOST && loopback_ports.contains(&port) {
        return Ok(());
    }
    validate_bind_dns(addr, port, allowed)
}

/// Create and bring up a TUN at `addr` for `block` (netmask = the block), and
/// make sure the block routes to it. Needs root. The caller keeps the device
/// alive; the interface goes away when the last fd to it closes.
pub fn create_tun(addr: Ipv4Addr, block: Range) -> Result<tun::Device> {
    use tun::AbstractDevice;
    let mut config = tun::configure();
    config.address(addr).netmask(block.mask()).mtu(TUN_MTU).up();
    let dev = tun::create(&config).map_err(|e| anyhow::anyhow!("create TUN {addr}: {e}"))?;
    if let Ok(name) = dev.tun_name()
        && let Err(e) = ensure_route(block, &name)
    {
        tracing::warn!("vpn: route setup for {block} on {name} failed: {e:#}");
    }
    Ok(dev)
}

/// Pin the route for `block` to `iface`. A macOS point-to-point utun does not
/// install the block route from its netmask (Linux does), so without this the
/// traffic falls through to the default route. Idempotent, and cheap when the
/// route is already right (a route enforcer calls it every 30 s; tearing a
/// correct route down even briefly would drop packets). Needs root.
#[cfg(target_os = "macos")]
pub fn ensure_route(block: Range, iface: &str) -> Result<()> {
    if route_iface(block).as_deref() == Some(iface) {
        return Ok(());
    }
    // Missing, or pointing at a stale interface (a utun of a SIGKILLed process,
    // whose dead route macOS keeps). A plain `route add` would fail "route
    // already exists" and leave the stale one, so delete first.
    let cidr = block.to_string();
    let _ = std::process::Command::new("/sbin/route")
        .args(["-n", "delete", "-net", &cidr])
        .output();
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", "add", "-net", &cidr, "-interface", iface])
        .output()
        .map_err(|e| anyhow::anyhow!("spawning route add: {e}"))?;
    anyhow::ensure!(
        out.status.success(),
        "route add {cidr} -> {iface} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    tracing::info!("vpn: installed route {cidr} -> {iface}");
    Ok(())
}

/// The interface the routing table uses for `block` now (`route -n get` on its
/// first host).
#[cfg(target_os = "macos")]
pub fn route_iface(block: Range) -> Option<String> {
    let probe = Ipv4Addr::from(u32::from(block.net).wrapping_add(1)).to_string();
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", "get", &probe])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).lines().find_map(|l| {
        l.trim()
            .strip_prefix("interface:")
            .map(|i| i.trim().to_string())
    })
}

/// Linux: the kernel installs the block route from the address and netmask.
#[cfg(not(target_os = "macos"))]
pub fn ensure_route(_block: Range, _iface: &str) -> Result<()> {
    Ok(())
}

/// Bind a UDP socket on `addr:53` for MagicDNS. Needs root (port < 1024).
pub fn bind_dns(addr: Ipv4Addr) -> Result<OwnedFd> {
    bind_dns_on(addr, DNS_PORT)
}

/// Bind a UDP socket on `addr:port` ([`Request::BindDnsOn`]).
pub fn bind_dns_on(addr: Ipv4Addr, port: u16) -> Result<OwnedFd> {
    let sock = std::net::UdpSocket::bind((addr, port))
        .with_context(|| format!("binding {addr}:{port}"))?;
    Ok(OwnedFd::from(sock))
}

/// What a client asks the helper for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Request {
    /// Create a TUN at `addr` whose block is `addr/prefix`, route the block to
    /// it, and return its fd.
    CreateTun { addr: [u8; 4], prefix: u8 },
    /// Bind UDP `addr:53` and return the socket's fd.
    BindDns { addr: [u8; 4] },
    /// Route the LAN range `net/prefix` into this client's TUN at `tun`.
    AddRoute {
        tun: [u8; 4],
        net: [u8; 4],
        prefix: u8,
    },
    /// Withdraw a route added with `AddRoute`.
    DelRoute {
        tun: [u8; 4],
        net: [u8; 4],
        prefix: u8,
    },
    /// Forward (with NAT) from this client's TUN at `tun` to exactly these LAN
    /// ranges, replacing the previous set; empty stops forwarding.
    Forward {
        tun: [u8; 4],
        routes: Vec<([u8; 4], u8)>,
    },
    /// Bind UDP `addr:port` and return the socket's fd: a product's own
    /// MagicDNS port on loopback (`Policy::loopback_dns_ports`), so two VPNs
    /// on one machine never fight over `127.0.0.1:53`. Last in the enum on
    /// purpose: an older helper cannot decode it and closes the connection
    /// instead of binding the wrong port.
    BindDnsOn { addr: [u8; 4], port: u16 },
}

/// The helper's answer. `OkFd` is followed by one fd on the socket.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Reply {
    OkFd,
    Error {
        message: String,
    },
    /// Done; no fd follows.
    Ok,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_parse_mask_contains() {
        let r = Range::parse("100.64.0.0/10").unwrap();
        assert_eq!(r, Range::CGNAT);
        assert_eq!(r.mask(), Ipv4Addr::new(255, 192, 0, 0));
        assert!(r.contains(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!r.contains(Ipv4Addr::new(100, 128, 0, 1)));
        assert_eq!(
            Range::parse("10.1.2.3/8").unwrap().net,
            Ipv4Addr::new(10, 0, 0, 0)
        );
        assert_eq!(Range::parse("1.2.3.4/33"), None);
        assert_eq!(Range::parse("junk"), None);
        assert_eq!(Range::CGNAT.to_string(), "100.64.0.0/10");
        let block = Range::parse("100.70.0.0/16").unwrap();
        assert!(Range::CGNAT.contains_range(block));
        assert!(!block.contains_range(Range::CGNAT));
    }

    #[test]
    fn create_tun_validation_keeps_hops_range_check() {
        let cg = Range::CGNAT;
        assert!(validate_create_tun(Ipv4Addr::new(100, 64, 0, 1), 10, cg).is_ok());
        assert!(validate_create_tun(Ipv4Addr::new(100, 127, 255, 254), 10, cg).is_ok());
        assert!(validate_create_tun(Ipv4Addr::new(10, 0, 0, 1), 10, cg).is_err());
        assert!(validate_create_tun(Ipv4Addr::new(8, 8, 8, 8), 24, cg).is_err());
        // A workspace block inside the range is fine; one wider than it is not.
        assert_eq!(
            validate_create_tun(Ipv4Addr::new(100, 70, 3, 9), 16, cg).unwrap(),
            Range::parse("100.70.0.0/16").unwrap()
        );
        assert!(validate_create_tun(Ipv4Addr::new(100, 70, 3, 9), 8, cg).is_err());
        assert!(validate_create_tun(Ipv4Addr::new(100, 70, 3, 9), 40, cg).is_err());
    }

    #[test]
    fn dns_bind_validation_is_port_53_on_range_or_loopback() {
        let cg = Range::CGNAT;
        assert!(validate_bind_dns(Ipv4Addr::new(100, 64, 0, 7), 53, cg).is_ok());
        assert!(validate_bind_dns(Ipv4Addr::LOCALHOST, 53, cg).is_ok());
        assert!(validate_bind_dns(Ipv4Addr::new(100, 64, 0, 7), 22, cg).is_err());
        assert!(validate_bind_dns(Ipv4Addr::new(0, 0, 0, 0), 53, cg).is_err());
        assert!(validate_bind_dns(Ipv4Addr::new(192, 168, 1, 1), 53, cg).is_err());
    }

    #[test]
    fn a_loopback_dns_port_is_bound_only_when_the_policy_lists_it() {
        let cg = Range::CGNAT;
        assert!(validate_bind_dns_on(Ipv4Addr::LOCALHOST, 60, cg, &[60]).is_ok());
        assert!(validate_bind_dns_on(Ipv4Addr::LOCALHOST, 53, cg, &[60]).is_ok(), ":53 stays allowed");
        assert!(validate_bind_dns_on(Ipv4Addr::LOCALHOST, 60, cg, &[]).is_err(), "hop's own helper lists none");
        assert!(validate_bind_dns_on(Ipv4Addr::LOCALHOST, 61, cg, &[60]).is_err());
        assert!(validate_bind_dns_on(Ipv4Addr::new(100, 64, 0, 7), 60, cg, &[60]).is_err(), "loopback only");
    }
}
