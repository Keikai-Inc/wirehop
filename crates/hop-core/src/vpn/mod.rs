//! VPN (Phase 3 — see `docs/technical/p2p-network.md`).
//!
//! The data plane itself (datagrams, ingress authentication, egress
//! forwarding, path upkeep, MagicDNS wire format, TUN setup) is the `hop_vpn`
//! crate, re-exported here so `crate::vpn::*` paths keep working; hop's warren
//! document fills its roster (`NetDoc::refresh_vpn_peer_ips`). What stays here
//! is hop policy and host integration: role/Cedar reach, gateway forwarding,
//! the OS resolver, the CGNAT conflict guard.

pub use hop_vpn::*;
#[cfg(unix)]
pub use hop_vpn::device::{ensure_warren_route, spawn_route_enforcer};

pub mod acl;
pub mod cedar;
pub mod discovery;
pub mod gateway;
pub mod resolver;
pub mod tailscale_import;

/// If another network interface already holds an address in `100.64.0.0/10`,
/// return it. hop's virtual network shares the CGNAT range with Tailscale and
/// some carrier-grade NATs, so when the VPN is left at its default (auto) we
/// refuse to bring up our TUN in that case rather than clobber the existing
/// overlay's route. An explicit `HOP_VPN=1` overrides this guard.
///
/// This runs *before* hop's own TUN exists, so it never matches our own address.
#[cfg(unix)]
pub fn cgnat_range_in_use() -> Option<std::net::Ipv4Addr> {
    crate::net::netmon::current_interface_addrs()
        .into_iter()
        .find_map(|ip| match ip {
            std::net::IpAddr::V4(v4) if is_virtual_addr(v4) => Some(v4),
            _ => None,
        })
}

/// Create the warren TUN at `addr` (the whole /10 routed to it) directly. The
/// process must be privileged; a privsep worker asks the monitor instead
/// (`privsep::acquire_tun`).
#[cfg(unix)]
pub async fn create_tun(addr: std::net::Ipv4Addr) -> anyhow::Result<tun::AsyncDevice> {
    hop_vpn::device::create_warren_tun(addr)
}

#[cfg(test)]
mod tests {
    #[test]
    fn deterministic_site_id_is_stable_nonzero_and_distinct() {
        use crate::netdoc::deterministic_site_id;
        let a = deterministic_site_id("node-aaaa");
        assert_eq!(a, deterministic_site_id("node-aaaa"));
        assert_ne!(a, 0);
        assert_ne!(a, deterministic_site_id("node-bbbb"));
    }
}
