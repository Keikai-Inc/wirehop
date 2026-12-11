//! iroh endpoint lifecycle and connection management.
//!
//! The generic plumbing (transport tuning, overlay filter, mDNS discovery,
//! dialing with the last-direct-path cache) lives in the `hop-net` crate; this
//! module binds it to hop's ALPNs and relay.

pub mod health;
pub mod netmon;
pub mod relay;

use std::time::Duration;

use anyhow::Result;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointId, PublicKey, RelayUrl, SecretKey};

use crate::proto::{ALPN_PROBE, ALPN_V0, ALPN_V1, ALPN_V2, ALPN_V3, ALPN_V4};

pub use hop_net::{last_direct_addr, note_direct_path};

#[cfg(test)]
use hop_net::{is_overlay_addr as is_vpn_overlay_addr, remember_direct};

/// Address filter applied to every hop endpoint: drop the VPN overlay ranges
/// (`100.64.0.0/10`, `fc00::/7`) from the addresses this node publishes.
#[cfg(test)]
fn hop_addr_filter() -> iroh::address_lookup::AddrFilter {
    hop_net::overlay_addr_filter()
}

/// Hop's own relay server.
pub const HOP_RELAY_URL: &str = "https://relay.keik.ai";

/// The warren relay URL: `HOP_RELAY_URL` env override if set (self-hosting a relay,
/// or a local relay in tests), else the built-in [`HOP_RELAY_URL`] constant.
pub fn hop_relay_url() -> String {
    std::env::var("HOP_RELAY_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| HOP_RELAY_URL.to_string())
}

/// Only hop's relay. iroh selects its home relay by lowest latency, so
/// including n0's public relays would cause ours to be ignored. If the relay is
/// unreachable, iroh still falls back to discovery-based direct connections.
fn hop_relays() -> hop_net::Relays {
    let hop_relay: RelayUrl = hop_relay_url().parse().expect("valid relay URL");
    hop_net::Relays::Custom(vec![hop_relay])
}

fn hop_options_for_kex(
    alpns: Vec<Vec<u8>>,
    online_timeout: Duration,
    kex_mode: hop_net::PqKexMode,
) -> hop_net::EndpointOptions {
    hop_net::EndpointOptions {
        relays: hop_relays(),
        alpns,
        online_timeout,
        local_discovery: true,
        port: None,
        crypto_provider: kex_mode.crypto_provider(),
        ..Default::default()
    }
}

fn hop_options(alpns: Vec<Vec<u8>>, online_timeout: Duration) -> hop_net::EndpointOptions {
    let kex_mode = hop_net::PqKexMode::from_env_opt().unwrap_or(hop_net::PqKexMode::PqRequired);
    hop_options_for_kex(alpns, online_timeout, kex_mode)
}

/// Create an iroh endpoint configured for hosting (accepting connections).
/// Waits up to 30 s for the relay so clients can find us.
pub async fn create_host_endpoint(secret_key: SecretKey) -> Result<Endpoint> {
    create_host_endpoint_with_kex(
        secret_key,
        hop_net::PqKexMode::from_env_opt().unwrap_or(hop_net::PqKexMode::PqRequired),
    )
    .await
}

/// Create a host endpoint honoring `pq_kex` from `config_dir/host_config.json` (or `HOP_PQ_KEX`).
pub async fn create_host_endpoint_for_config(
    secret_key: SecretKey,
    config_dir: &std::path::Path,
) -> Result<Endpoint> {
    let kex_mode = crate::pq::effective_pq_kex_mode(config_dir);
    create_host_endpoint_with_kex(secret_key, kex_mode).await
}

async fn create_host_endpoint_with_kex(
    secret_key: SecretKey,
    kex_mode: hop_net::PqKexMode,
) -> Result<Endpoint> {
    let alpns = vec![
        ALPN_V4.to_vec(),
        ALPN_V3.to_vec(),
        ALPN_V2.to_vec(),
        ALPN_V1.to_vec(),
        ALPN_V0.to_vec(),
        // The host's own inbound-liveness probe (`health`): handshake only.
        ALPN_PROBE.to_vec(),
    ];
    hop_net::bind(secret_key, &hop_options_for_kex(alpns, Duration::from_secs(30), kex_mode)).await
}

/// Create an iroh endpoint configured for connecting (client mode): no ALPNs,
/// and only a 5 s wait for the relay since discovery can still connect.
pub async fn create_client_endpoint(secret_key: SecretKey) -> Result<Endpoint> {
    hop_net::bind(secret_key, &hop_options(Vec::new(), Duration::from_secs(5))).await
}

/// Create a client endpoint honoring `pq_kex` from `config_dir/host_config.json` (or `HOP_PQ_KEX`).
pub async fn create_client_endpoint_for_config(
    secret_key: SecretKey,
    config_dir: &std::path::Path,
) -> Result<Endpoint> {
    let kex_mode = crate::pq::effective_pq_kex_mode(config_dir);
    hop_net::bind(
        secret_key,
        &hop_options_for_kex(Vec::new(), Duration::from_secs(5), kex_mode),
    )
    .await
}

/// Derive a stable, dedicated secret key for the network-document endpoint, so
/// the iroh-docs stack runs on its own node id without a second stored secret.
pub fn derive_netdoc_secret_key(host_secret: &SecretKey) -> SecretKey {
    hop_net::derive_secret_key(host_secret, b"hop-netdoc-endpoint-v1")
}

/// Create the iroh endpoint for the network-document (replication) stack. Binds
/// no ALPNs: the iroh-docs/gossip/blobs `Router` registers its own.
pub async fn create_netdoc_endpoint(secret_key: SecretKey) -> Result<Endpoint> {
    hop_net::bind(secret_key, &hop_options(Vec::new(), Duration::from_secs(10))).await
}

/// Get the relay URL for a host endpoint, if available.
pub fn host_relay_url(endpoint: &Endpoint) -> Option<RelayUrl> {
    hop_net::home_relay(endpoint)
}

/// Connect to a remote host by their PublicKey, optionally with a relay URL hint.
pub async fn connect_to_host(
    endpoint: &Endpoint,
    remote_id: PublicKey,
    relay_url: Option<&RelayUrl>,
) -> Result<(Connection, bool)> {
    connect_to_host_with_alpn(endpoint, remote_id, relay_url, ALPN_V2).await
}

/// Connect with a specific ALPN protocol version (30 s dial timeout).
pub async fn connect_to_host_with_alpn(
    endpoint: &Endpoint,
    remote_id: PublicKey,
    relay_url: Option<&RelayUrl>,
    alpn: &[u8],
) -> Result<(Connection, bool)> {
    connect_to_host_with_alpn_timeout(endpoint, remote_id, relay_url, alpn, Duration::from_secs(30)).await
}

/// Like [`connect_to_host_with_alpn`] but with an explicit dial timeout. The VPN
/// data plane uses a short one so a dial to a briefly stale address fails fast
/// and is retried on the next packet.
pub async fn connect_to_host_with_alpn_timeout(
    endpoint: &Endpoint,
    remote_id: PublicKey,
    relay_url: Option<&RelayUrl>,
    alpn: &[u8],
    dial_timeout: Duration,
) -> Result<(Connection, bool)> {
    let conn = hop_net::connect(endpoint, remote_id, relay_url, alpn, dial_timeout).await?;
    Ok((conn, false))
}

/// Return the protocol version negotiated on a connection.
/// Returns 4 for `hop/4`, 3 for `hop/3`, 2 for `hop/2`, 1 for `hop/1`, 0 for `hop/0` or anything else.
pub fn negotiated_protocol_version(conn: &Connection) -> u8 {
    let alpn = conn.alpn();
    if alpn == ALPN_V4 {
        4
    } else if alpn == ALPN_V3 {
        3
    } else if alpn == ALPN_V2 {
        2
    } else if alpn == ALPN_V1 {
        1
    } else {
        0
    }
}

/// Get the EndpointId (public key) of an endpoint.
pub fn endpoint_id(endpoint: &Endpoint) -> EndpointId {
    endpoint.id()
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::TransportAddr;
    use std::net::SocketAddr;

    #[test]
    fn a_dial_remembers_the_last_direct_path_per_host() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        assert_eq!(last_direct_addr(&a), None);
        let addr: SocketAddr = "172.22.0.2:47868".parse().unwrap();
        remember_direct(a, addr);
        assert_eq!(last_direct_addr(&a), Some(addr));
        assert_eq!(last_direct_addr(&b), None);
        let moved: SocketAddr = "10.0.0.5:1234".parse().unwrap();
        remember_direct(a, moved);
        assert_eq!(last_direct_addr(&a), Some(moved), "the latest path wins");
    }

    #[test]
    fn overlay_range_detection() {
        let cg = |s: &str| is_vpn_overlay_addr(s.parse().unwrap());
        // Inside 100.64.0.0/10 (the VPN overlay) — must be filtered.
        assert!(cg("100.64.0.0"));
        assert!(cg("100.93.75.76")); // the address observed looping in the wild
        assert!(cg("100.127.255.255"));
        assert!(cg("100.100.1.1"));
        // Just outside the /10 — must NOT be filtered.
        assert!(!cg("100.63.255.255"));
        assert!(!cg("100.128.0.0"));
        assert!(!cg("99.64.0.1"));
        assert!(!cg("10.0.0.1"));
        assert!(!cg("136.38.27.175")); // a real public peer addr from the same trace
        assert!(!cg("127.0.0.1"));
        // IPv6 ULA (fd00::/8) — hop's via6 overlay + any unique-local — filtered.
        assert!(cg("fd68:6f70:7669:6136::1")); // via6 overlay prefix
        assert!(cg("fdff::1"));
        assert!(cg("fc00::1")); // fc00::/7 lower half
        // Real/global IPv6 — must survive.
        assert!(!cg("2605:a601:a9dd:ee00::1"));
        assert!(!cg("fe80::1")); // link-local is not ULA (kept; iroh handles scoping)
    }

    #[test]
    fn addr_filter_drops_only_vpn_ips() {
        let mk_ip = |s: &str| {
            let sa: SocketAddr = format!("{s}:51820").parse().unwrap();
            TransportAddr::Ip(sa)
        };
        let relay = TransportAddr::Relay(HOP_RELAY_URL.parse().unwrap());
        let vpn = mk_ip("100.93.75.76"); // overlay — drop
        let public = mk_ip("136.38.27.175"); // real — keep
        let lan = mk_ip("192.168.1.10"); // real — keep

        let input: Vec<TransportAddr> =
            vec![relay.clone(), vpn.clone(), public.clone(), lan.clone()];
        let kept = hop_addr_filter().apply(&input);

        assert!(kept.contains(&relay), "relay must survive");
        assert!(kept.contains(&public), "public IP must survive");
        assert!(kept.contains(&lan), "LAN IP must survive");
        assert!(!kept.contains(&vpn), "VPN overlay IP must be filtered out");
    }
}
