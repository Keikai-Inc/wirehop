//! iroh endpoint plumbing shared by `hop` and Slade.
//!
//! [`bind`] builds an endpoint with hop's QUIC tuning, an address filter that
//! never advertises overlay ranges, mDNS local discovery, and a bounded wait for
//! the relay. [`connect`] dials with a relay hint, the last direct path the
//! peer was reached on, and a timeout. Nothing here knows any application ALPN.
//!
//! Handshakes use [`pq_crypto_provider`] by default: hybrid post-quantum
//! `X25519MLKEM768` key exchange with peers that have it, classical `X25519`
//! with peers that do not.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::address_lookup::AddrFilter;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey, TransportAddr};

/// True if `ip` is an overlay address that is only reachable *through* a
/// tunnel: IPv4 CGNAT `100.64.0.0/10` and IPv6 unique-local `fc00::/7`.
/// Advertising one as a direct address makes peers hole-punch through the
/// tunnel itself (a routing loop). See [`overlay_addr_filter`].
pub fn is_overlay_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (64..=127).contains(&o[1])
        }
        IpAddr::V6(v6) => (v6.octets()[0] & 0xfe) == 0xfc,
    }
}

/// Address filter that drops overlay IPs from what an endpoint publishes and
/// offers as NAT-traversal candidates. Relays and custom transports pass.
///
/// Dead loop paths otherwise pile up against `max_concurrent_multipath_paths`,
/// so after a network change iroh cannot establish the real new path and the
/// connection cannot migrate.
pub fn overlay_addr_filter() -> AddrFilter {
    AddrFilter::new(|addrs: &BTreeSet<TransportAddr>| {
        addrs
            .iter()
            .filter(|a| match a {
                TransportAddr::Ip(sa) => !is_overlay_addr(sa.ip()),
                _ => true,
            })
            .cloned()
            .collect()
    })
}

/// QUIC transport tuned for resilience on spotty networks.
///
/// - 60 s idle timeout survives Wi-Fi handoffs and cellular tower switches;
///   5 s keepalive; 300 ms initial RTT for cellular.
/// - Up to 13 concurrent multipath paths so a path failure migrates to a warm
///   backup instead of reconnecting; per-path keepalive 5 s, idle 20 s.
/// - Observed-address reports for better hole-punching.
pub fn transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_idle_timeout(Some(Duration::from_secs(60).try_into().expect("valid idle timeout")))
        .keep_alive_interval(Duration::from_secs(5))
        .initial_rtt(Duration::from_millis(300))
        .max_concurrent_multipath_paths(13)
        .default_path_keep_alive_interval(Duration::from_secs(5))
        .default_path_max_idle_timeout(Duration::from_secs(20))
        .send_observed_address_reports(true)
        .receive_observed_address_reports(true)
        .set_max_remote_nat_traversal_addresses(12)
        .build()
}

/// rustls' aws-lc-rs provider, which offers the hybrid post-quantum
/// `X25519MLKEM768` key share first and an `X25519` one beside it.
///
/// Two endpoints on it negotiate `X25519MLKEM768`. A peer whose provider lacks
/// ML-KEM (iroh's `ring` default, as in hop builds before this one) picks the
/// `X25519` share from the same ClientHello, or, when it is the dialer, offers
/// only `X25519`, which this provider accepts: both fall back to classical key
/// exchange without a retry.
pub fn pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Which relays an endpoint uses.
#[derive(Debug, Clone)]
pub enum Relays {
    /// Only these relays. iroh picks its home relay by lowest latency among
    /// them, so listing a public relay beside your own can mean yours is
    /// ignored; list exactly the set you want eligible.
    Custom(Vec<RelayUrl>),
    /// iroh's default (n0-operated) relays.
    Default,
    /// No relay: direct paths and discovery only (tests, LAN).
    Disabled,
}

impl Relays {
    fn mode(&self) -> RelayMode {
        match self {
            Relays::Custom(urls) if !urls.is_empty() => RelayMode::custom(urls.iter().cloned()),
            Relays::Custom(_) | Relays::Default => RelayMode::Default,
            Relays::Disabled => RelayMode::Disabled,
        }
    }
}

/// Everything [`bind`] needs besides the key.
#[derive(Debug, Clone)]
pub struct EndpointOptions {
    pub relays: Relays,
    /// ALPNs this endpoint accepts. Empty for dial-only endpoints, and for
    /// endpoints whose `Router` registers its own ALPNs (iroh-docs/gossip/blobs).
    pub alpns: Vec<Vec<u8>>,
    /// How long to wait for the relay to come online before returning anyway.
    pub online_timeout: Duration,
    /// Add mDNS local discovery (best-effort).
    pub local_discovery: bool,
    /// Bind this UDP port on all interfaces (IPv4 required, IPv6 best-effort)
    /// instead of a random one, so addresses peers remember stay valid across
    /// restarts. `None` keeps iroh's default (random) binding.
    pub port: Option<u16>,
    /// TLS crypto provider for the QUIC handshake, both directions. Its
    /// key-exchange groups decide what a connection can negotiate. Defaults to
    /// [`pq_crypto_provider`].
    pub crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        Self {
            relays: Relays::Default,
            alpns: Vec::new(),
            online_timeout: Duration::from_secs(10),
            local_discovery: true,
            port: None,
            crypto_provider: pq_crypto_provider(),
        }
    }
}

/// Bind an endpoint with n0 DNS/pkarr address lookup, hop's transport tuning
/// and the overlay filter, then wait up to `online_timeout` for the relay.
pub async fn bind(secret_key: SecretKey, opts: &EndpointOptions) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .relay_mode(opts.relays.mode())
        .transport_config(transport_config())
        .addr_filter(overlay_addr_filter())
        .crypto_provider(opts.crypto_provider.clone())
        .alpns(opts.alpns.clone());
    if let Some(port) = opts.port {
        use iroh::endpoint::BindOpts;
        builder = builder
            .clear_ip_transports()
            .bind_addr_with_opts(SocketAddr::from(([0, 0, 0, 0], port)), BindOpts::default().set_is_default_route(true))
            .context("IPv4 bind address")?
            .bind_addr_with_opts(
                SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
                BindOpts::default().set_is_required(false).set_is_default_route(true),
            )
            .context("IPv6 bind address")?;
    }
    let endpoint = builder.bind().await.context("Failed to bind iroh endpoint")?;
    if opts.local_discovery {
        enable_local_discovery(&endpoint);
    }
    if !matches!(opts.relays, Relays::Disabled)
        && tokio::time::timeout(opts.online_timeout, endpoint.online()).await.is_err()
    {
        tracing::warn!("relay did not come online within {:?}, proceeding anyway", opts.online_timeout);
    }
    Ok(endpoint)
}

/// Best-effort mDNS address lookup so same-LAN peers find each other's current
/// address in seconds after a restart or roam. Never fatal.
pub fn enable_local_discovery(endpoint: &Endpoint) {
    match iroh::address_lookup::MdnsAddressLookup::builder().build(endpoint.id()) {
        Ok(mdns) => match endpoint.address_lookup() {
            Ok(al) => {
                al.add(mdns);
                tracing::debug!("local (mDNS) address lookup enabled");
            }
            Err(e) => tracing::debug!("local discovery: address_lookup unavailable: {e}"),
        },
        Err(e) => tracing::debug!("local discovery: mDNS build failed: {e}"),
    }
}

/// Derive a stable secondary key from `secret` and a domain separator, so a
/// node can run separate endpoints (distinct node ids) without storing more
/// secrets.
pub fn derive_secret_key(secret: &SecretKey, domain: &[u8]) -> SecretKey {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(secret.to_bytes());
    h.update(domain);
    let out: [u8; 32] = h.finalize().into();
    SecretKey::from_bytes(&out)
}

/// The relay URL an endpoint is currently homed on, if any.
pub fn home_relay(endpoint: &Endpoint) -> Option<RelayUrl> {
    endpoint.addr().relay_urls().next().cloned()
}

/// The last direct (IP) path each peer was reached on. A dial carries it next
/// to the relay URL, so reaching a peer again does not depend on the relay
/// (after a blackout the relay reconnects with backoff while the LAN path is
/// already open). A stale entry costs nothing: iroh tries every address at once.
static LAST_DIRECT: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<PublicKey, SocketAddr>>> =
    std::sync::LazyLock::new(Default::default);

/// Bound on [`LAST_DIRECT`]; only stops unbounded growth.
const LAST_DIRECT_MAX: usize = 1024;

/// Record `conn`'s selected path for `remote_id` if it is a direct one.
pub fn note_direct_path(remote_id: PublicKey, conn: &Connection) {
    let Some(path) = conn.to_info().selected_path() else { return };
    if let TransportAddr::Ip(addr) = path.remote_addr() {
        remember_direct(remote_id, *addr);
    }
}

pub fn remember_direct(remote_id: PublicKey, addr: SocketAddr) {
    let mut map = LAST_DIRECT.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= LAST_DIRECT_MAX && !map.contains_key(&remote_id) {
        map.clear();
    }
    map.insert(remote_id, addr);
}

/// The last direct address `remote_id` was reached on, if any.
pub fn last_direct_addr(remote_id: &PublicKey) -> Option<SocketAddr> {
    LAST_DIRECT.lock().unwrap_or_else(|e| e.into_inner()).get(remote_id).copied()
}

/// Dial `remote_id` on `alpn` with an optional relay hint and the cached last
/// direct path, failing after `dial_timeout`.
pub async fn connect(
    endpoint: &Endpoint,
    remote_id: PublicKey,
    relay_url: Option<&RelayUrl>,
    alpn: &[u8],
    dial_timeout: Duration,
) -> Result<Connection> {
    let mut addr = match relay_url {
        Some(relay) => EndpointAddr::from(remote_id).with_relay_url(relay.clone()),
        None => EndpointAddr::from(remote_id),
    };
    if let Some(direct) = last_direct_addr(&remote_id) {
        addr = addr.with_ip_addr(direct);
    }
    tracing::info!(
        "Connecting to {} (relay hint: {}, alpn: {})",
        remote_id.fmt_short(),
        relay_url.is_some(),
        std::str::from_utf8(alpn).unwrap_or("?")
    );
    let conn = tokio::time::timeout(dial_timeout, endpoint.connect(addr, alpn))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "Connection timed out after {}s. The host may be offline, behind a strict firewall, \
                 or unable to reach the relay. Check that the host daemon is running and has network access.",
                dial_timeout.as_secs()
            )
        })?
        .context("Failed to connect to host")?;
    tracing::info!("Connected to {} ({})", remote_id.fmt_short(), std::str::from_utf8(conn.alpn()).unwrap_or("?"));
    note_direct_path(remote_id, &conn);
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dial_remembers_the_last_direct_path_per_host() {
        let a = SecretKey::generate(&mut rand::rng()).public();
        let b = SecretKey::generate(&mut rand::rng()).public();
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
        let cg = |s: &str| is_overlay_addr(s.parse().unwrap());
        assert!(cg("100.64.0.0"));
        assert!(cg("100.93.75.76"));
        assert!(cg("100.127.255.255"));
        assert!(!cg("100.63.255.255"));
        assert!(!cg("100.128.0.0"));
        assert!(!cg("10.0.0.1"));
        assert!(cg("fd68:6f70:7669:6136::1"));
        assert!(cg("fc00::1"));
        assert!(!cg("2605:a601:a9dd:ee00::1"));
        assert!(!cg("fe80::1"));
    }

    #[test]
    fn addr_filter_drops_only_overlay_ips() {
        let ip = |s: &str| TransportAddr::Ip(format!("{s}:51820").parse().unwrap());
        let relay = TransportAddr::Relay("https://relay.example".parse().unwrap());
        let input: BTreeSet<TransportAddr> =
            [relay.clone(), ip("100.93.75.76"), ip("136.38.27.175"), ip("192.168.1.10")].into_iter().collect();
        let kept = overlay_addr_filter().apply(&input);
        assert!(kept.contains(&relay));
        assert!(kept.contains(&ip("136.38.27.175")));
        assert!(kept.contains(&ip("192.168.1.10")));
        assert!(!kept.contains(&ip("100.93.75.76")));
    }

    #[test]
    fn derived_keys_are_stable_and_domain_separated() {
        let k = SecretKey::generate(&mut rand::rng());
        assert_eq!(derive_secret_key(&k, b"a").public(), derive_secret_key(&k, b"a").public());
        assert_ne!(derive_secret_key(&k, b"a").public(), derive_secret_key(&k, b"b").public());
        assert_ne!(derive_secret_key(&k, b"a").public(), k.public());
    }

    #[tokio::test]
    async fn fixed_port_is_bound_and_reusable_after_close() {
        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let opts = EndpointOptions { relays: Relays::Disabled, local_discovery: false, port: Some(port), ..Default::default() };
        for _ in 0..2 {
            let ep = bind(SecretKey::generate(&mut rand::rng()), &opts).await.unwrap();
            assert!(ep.bound_sockets().iter().any(|a| a.port() == port), "{:?}", ep.bound_sockets());
            ep.close().await;
        }
    }

    #[tokio::test]
    async fn two_local_endpoints_connect_without_a_relay() {
        const ALPN: &[u8] = b"hop-net-test/1";
        let opts = EndpointOptions {
            relays: Relays::Disabled,
            alpns: vec![ALPN.to_vec()],
            online_timeout: Duration::from_secs(1),
            local_discovery: false,
            ..Default::default()
        };
        let server = bind(SecretKey::generate(&mut rand::rng()), &opts).await.unwrap();
        let client = bind(SecretKey::generate(&mut rand::rng()), &EndpointOptions { alpns: vec![], ..opts })
            .await
            .unwrap();
        let server_addr = server.addr();
        let accept = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let msg = recv.read_to_end(64).await.unwrap();
            send.write_all(&msg).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
        let conn = tokio::time::timeout(Duration::from_secs(10), client.connect(server_addr, ALPN))
            .await
            .unwrap()
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"ping").await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(64).await.unwrap(), b"ping");
        conn.close(0u32.into(), b"done");
        let _ = accept.await;
    }

    /// The key-exchange group each end of a fresh connection negotiated, with
    /// `server_provider` accepting and `client_provider` dialing.
    async fn negotiated_groups(
        server_provider: Arc<rustls::crypto::CryptoProvider>,
        client_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (rustls::NamedGroup, rustls::NamedGroup) {
        const ALPN: &[u8] = b"hop-net-kex/1";
        fn group(conn: &Connection) -> rustls::NamedGroup {
            conn.handshake_data()
                .unwrap()
                .downcast::<noq_proto::crypto::rustls::HandshakeData>()
                .unwrap()
                .negotiated_key_exchange_group
        }
        let opts = |alpns: Vec<Vec<u8>>, crypto_provider| EndpointOptions {
            relays: Relays::Disabled,
            alpns,
            online_timeout: Duration::from_secs(1),
            local_discovery: false,
            port: None,
            crypto_provider,
        };
        let server = bind(SecretKey::generate(&mut rand::rng()), &opts(vec![ALPN.to_vec()], server_provider))
            .await
            .unwrap();
        let client = bind(SecretKey::generate(&mut rand::rng()), &opts(vec![], client_provider)).await.unwrap();
        let server_addr = server.addr();
        let accept = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let g = group(&conn);
            conn.closed().await;
            g
        });
        let conn = tokio::time::timeout(Duration::from_secs(10), client.connect(server_addr, ALPN))
            .await
            .unwrap()
            .unwrap();
        let client_group = group(&conn);
        conn.close(0u32.into(), b"done");
        (client_group, accept.await.unwrap())
    }

    fn classic() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    #[tokio::test]
    async fn default_endpoints_negotiate_hybrid_post_quantum_kex() {
        let pq = EndpointOptions::default().crypto_provider;
        let both = (rustls::NamedGroup::X25519MLKEM768, rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(negotiated_groups(pq.clone(), pq).await, both);
    }

    #[tokio::test]
    async fn default_endpoint_falls_back_to_x25519_with_a_classic_peer() {
        let classical = (rustls::NamedGroup::X25519, rustls::NamedGroup::X25519);
        assert_eq!(negotiated_groups(classic(), pq_crypto_provider()).await, classical, "classic acceptor");
        assert_eq!(negotiated_groups(pq_crypto_provider(), classic()).await, classical, "classic dialer");
    }
}
