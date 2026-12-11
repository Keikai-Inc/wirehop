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

pub mod pq;

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh::address_lookup::AddrFilter;
use iroh::endpoint::{Connection, QuicTransportConfig, presets};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayMode, RelayProtocolVersion, RelayUrl, SecretKey,
    TransportAddr,
};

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
    AddrFilter::new(|addrs: &Vec<TransportAddr>| {
        Cow::Owned(
            addrs
                .iter()
                .filter(|a| match a {
                    TransportAddr::Ip(sa) => !is_overlay_addr(sa.ip()),
                    _ => true,
                })
                .cloned()
                .collect(),
        )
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
        .max_remote_nat_traversal_addresses(12)
        .build()
}

/// Post-quantum key exchange policy for peer-to-peer QUIC handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqKexMode {
    /// Fail-closed: permit ONLY hybrid post-quantum key exchange (`X25519MLKEM768` /
    /// ML-KEM hybrid groups). Classical `X25519`-only peers fail the TLS 1.3 handshake.
    /// Default for all new hosts and warrens.
    PqRequired,
    /// Legacy migration mode: prefer `X25519MLKEM768`, permit fallback to `X25519`
    /// with a warning so pre-PQ peers can still connect during rolling upgrades.
    PqPrefer,
}

impl PqKexMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PqRequired => "pq_required",
            Self::PqPrefer => "pq_prefer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pq_required" | "required" | "strict" => Some(Self::PqRequired),
            "pq_prefer" | "prefer" | "hybrid_migrate" | "migrate" => Some(Self::PqPrefer),
            _ => None,
        }
    }

    /// Resolve policy from `HOP_PQ_KEX` env var if set.
    pub fn from_env_opt() -> Option<Self> {
        std::env::var("HOP_PQ_KEX").ok().and_then(|v| Self::parse(&v))
    }

    /// Build the rustls `CryptoProvider` enforcing this KEX policy.
    pub fn crypto_provider(self) -> Arc<rustls::crypto::CryptoProvider> {
        match self {
            Self::PqRequired => pq_only_crypto_provider(),
            Self::PqPrefer => pq_crypto_provider(),
        }
    }
}

/// True if `group` is a hybrid post-quantum ML-KEM key-exchange group.
pub fn is_pq_kex_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::secp256r1MLKEM768
    )
}

/// Human-readable name for a negotiated TLS 1.3 key-exchange group.
pub fn kex_group_name(group: Option<rustls::NamedGroup>) -> String {
    match group {
        Some(rustls::NamedGroup::X25519MLKEM768) => "X25519MLKEM768".to_string(),
        Some(rustls::NamedGroup::secp256r1MLKEM768) => "SecP256r1MLKEM768".to_string(),
        Some(rustls::NamedGroup::X25519) => "X25519".to_string(),
        Some(other) => format!("{other:?}"),
        None => "unknown".to_string(),
    }
}

/// rustls' aws-lc-rs provider restricted strictly to post-quantum hybrid key exchange
/// (`X25519MLKEM768` / `SecP256r1MLKEM768`). Classical `X25519`-only peers fail the
/// TLS 1.3 handshake (fail-closed, eliminating silent KEX downgrade).
pub fn pq_only_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| is_pq_kex_group(g.name()));
    debug_assert!(
        !provider.kx_groups.is_empty(),
        "aws-lc-rs provider must include X25519MLKEM768"
    );
    Arc::new(provider)
}

/// rustls' aws-lc-rs provider, which offers the hybrid post-quantum
/// `X25519MLKEM768` key share first and an `X25519` one beside it (`pq_prefer`).
pub fn pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Parse `HOP_RELAY_MIN_PROTOCOL_VERSION` (`v1`, `v2`, `v3`). Defaults to `V3`
/// (URL-bound relay handshake, mitigating GHSA-6c8f-xpqm-ff3v).
pub fn min_relay_protocol_version_from_env() -> RelayProtocolVersion {
    match std::env::var("HOP_RELAY_MIN_PROTOCOL_VERSION")
        .ok()
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("v1" | "1" | "oldest") => RelayProtocolVersion::V1,
        Some("v2" | "2") => RelayProtocolVersion::V2,
        Some("v3" | "3") | None => RelayProtocolVersion::V3,
        Some(other) => {
            tracing::warn!(
                "Unknown HOP_RELAY_MIN_PROTOCOL_VERSION={other:?}; enforcing V3"
            );
            RelayProtocolVersion::V3
        }
    }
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
    /// TLS crypto provider for the peer-to-peer QUIC handshake, both directions.
    /// Defaults to [`pq_only_crypto_provider`] (`pq_kex = "pq_required"`).
    pub crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    /// Minimum iroh relay protocol version accepted when connecting to relays.
    /// Defaults to [`RelayProtocolVersion::V3`] (URL-bound challenge signature,
    /// mitigating GHSA-6c8f-xpqm-ff3v).
    pub min_relay_protocol_version: RelayProtocolVersion,
}

impl Default for EndpointOptions {
    fn default() -> Self {
        let kex_mode = PqKexMode::from_env_opt().unwrap_or(PqKexMode::PqRequired);
        Self {
            relays: Relays::Default,
            alpns: Vec::new(),
            online_timeout: Duration::from_secs(10),
            local_discovery: true,
            port: None,
            crypto_provider: kex_mode.crypto_provider(),
            min_relay_protocol_version: min_relay_protocol_version_from_env(),
        }
    }
}

/// Bind an endpoint with n0 DNS/pkarr address lookup, hop's transport tuning
/// and the overlay filter, then wait up to `online_timeout` for the relay.
pub async fn bind(secret_key: SecretKey, opts: &EndpointOptions) -> Result<Endpoint> {
    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .relay_mode(opts.relays.mode())
        .min_relay_protocol_version(opts.min_relay_protocol_version)
        // Force a fresh forward-secret X25519MLKEM768 handshake on every new
        // connection (no 0-RTT replay window or 0-RTT ObservedAddr frame mismatch).
        .max_tls_tickets(0)
        .transport_config(transport_config())
        .addr_filter(overlay_addr_filter())
        .crypto_provider(opts.crypto_provider.clone())
        // Use pq_prefer (aws-lc-rs with X25519MLKEM768 preferred) for external
        // HTTPS relay/pkarr/DNS discovery TLS while keeping peer-to-peer QUIC
        // strictly on `opts.crypto_provider`.
        .ca_crypto_provider(pq_crypto_provider())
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
    match iroh_mdns_address_lookup::MdnsAddressLookup::builder().build(endpoint.id()) {
        Ok(mdns) => {
            endpoint.address_lookup().expect("endpoint open").add(mdns);
            tracing::debug!("local (mDNS) address lookup enabled");
        }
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
    let paths = conn.paths();
    let Some(path) = paths.iter().find(|p| p.is_selected()) else { return };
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
        let input: Vec<TransportAddr> =
            vec![relay.clone(), ip("100.93.75.76"), ip("136.38.27.175"), ip("192.168.1.10")];
        let kept = overlay_addr_filter().apply(&input);
        assert!(kept.contains(&relay));
        assert!(kept.contains(&ip("136.38.27.175")));
        assert!(kept.contains(&ip("192.168.1.10")));
        assert!(!kept.contains(&ip("100.93.75.76")));
    }

    #[test]
    fn derived_keys_are_stable_and_domain_separated() {
        let k = SecretKey::generate();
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
            let ep = bind(SecretKey::generate(), &opts).await.unwrap();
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
        let server = bind(SecretKey::generate(), &opts).await.unwrap();
        let client = bind(SecretKey::generate(), &EndpointOptions { alpns: vec![], ..opts })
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
    async fn try_negotiated_groups(
        server_provider: Arc<rustls::crypto::CryptoProvider>,
        client_provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<(rustls::NamedGroup, rustls::NamedGroup)> {
        const ALPN: &[u8] = b"hop-net-kex/1";
        fn group(conn: &Connection) -> rustls::NamedGroup {
            conn.negotiated_key_exchange_group()
                .expect("completed TLS 1.3 handshake must expose KEX group")
        }
        let opts = |alpns: Vec<Vec<u8>>, crypto_provider| EndpointOptions {
            relays: Relays::Disabled,
            alpns,
            online_timeout: Duration::from_secs(1),
            local_discovery: false,
            port: None,
            crypto_provider,
            min_relay_protocol_version: RelayProtocolVersion::V3,
        };
        let server = bind(SecretKey::generate(), &opts(vec![ALPN.to_vec()], server_provider))
            .await
            .unwrap();
        let client = bind(SecretKey::generate(), &opts(vec![], client_provider)).await.unwrap();
        let server_addr = server.addr();
        let accept = tokio::spawn(async move {
            let incoming = server.accept().await.ok_or_else(|| anyhow::anyhow!("no incoming"))?;
            let conn = incoming.await?;
            let g = group(&conn);
            conn.closed().await;
            Ok::<_, anyhow::Error>(g)
        });
        let conn = tokio::time::timeout(Duration::from_secs(5), client.connect(server_addr, ALPN))
            .await
            .map_err(|_| anyhow::anyhow!("handshake timeout"))??;
        let client_group = group(&conn);
        conn.close(0u32.into(), b"done");
        let server_group = accept.await??;
        Ok((client_group, server_group))
    }

    #[allow(deprecated)]
    fn classic() -> Arc<rustls::crypto::CryptoProvider> {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups.retain(|g| g.name() == rustls::NamedGroup::X25519);
        Arc::new(p)
    }

    #[tokio::test]
    async fn default_endpoints_negotiate_hybrid_post_quantum_kex() {
        let pq = EndpointOptions::default().crypto_provider;
        let both = (rustls::NamedGroup::X25519MLKEM768, rustls::NamedGroup::X25519MLKEM768);
        assert_eq!(try_negotiated_groups(pq.clone(), pq).await.unwrap(), both);
    }

    #[tokio::test]
    async fn pq_required_rejects_classical_x25519_downgrade_both_directions() {
        assert!(
            try_negotiated_groups(pq_only_crypto_provider(), classic()).await.is_err(),
            "pq_required server must reject classical X25519-only client"
        );
        assert!(
            try_negotiated_groups(classic(), pq_only_crypto_provider()).await.is_err(),
            "pq_required client must reject classical X25519-only server"
        );
    }

    #[tokio::test]
    async fn pq_prefer_migration_mode_falls_back_to_x25519_with_a_classic_peer() {
        let classical = (rustls::NamedGroup::X25519, rustls::NamedGroup::X25519);
        assert_eq!(
            try_negotiated_groups(classic(), pq_crypto_provider()).await.unwrap(),
            classical,
            "classic acceptor"
        );
        assert_eq!(
            try_negotiated_groups(pq_crypto_provider(), classic()).await.unwrap(),
            classical,
            "classic dialer"
        );
    }
}
