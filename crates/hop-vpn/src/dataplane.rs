//! The forwarding pipe: TUN ⇄ QUIC datagrams, authenticated against the
//! [`Roster`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use iroh::Endpoint;
use iroh::endpoint::Connection;

use crate::device::{BoxFuture, PacketDevice};
use crate::roster::{Roster, Route};
use crate::stats::NET_STATS;
use crate::{
    EndpointId, VPN_ALPN, VPN_KEEPALIVE, cidr_contains_v4, client_v6, is_client_v6,
    is_siit_pool_addr, is_virtual_addr, parse_dest_ipv4, parse_src_ipv4, via6_decode,
};

/// What the caller decides, beyond the roster tables. Every method has a
/// default, so a caller with a flat network (everyone reaches everyone, no
/// gateways, no names) implements nothing.
pub trait VpnHooks: Send + Sync + 'static {
    /// Egress reach check: may `src_member` send to `dst_member` (on `port`, for
    /// TCP/UDP)? Called per packet with the roster's member ids, so keep it to
    /// in-memory work. Default: yes.
    fn reach_allowed<'a>(
        &'a self,
        src_member: &'a str,
        dst_member: &'a str,
        port: Option<u16>,
    ) -> BoxFuture<'a, bool> {
        let _ = (src_member, dst_member, port);
        Box::pin(async { true })
    }

    /// A member address the roster has no route for yet (a peer that joined in
    /// the last refresh interval). The data plane has already asked for a
    /// refresh. Default: drop the packet.
    fn resolve_miss(&self, addr: Ipv4Addr) -> BoxFuture<'_, Option<Route>> {
        let _ = addr;
        Box::pin(async { None })
    }

    /// The gateway owning 4via6 site `site`. Default: none.
    fn resolve_site(&self, site: u32) -> BoxFuture<'_, Option<Route>> {
        let _ = site;
        Box::pin(async { None })
    }

    /// Subnet/exit routes this node accepted: `(cidr, gateway)`. Re-read every
    /// 15 s and on [`DataPlane::refresh_routes`]; each one is installed on the
    /// TUN. Default: none.
    fn accepted_routes(&self) -> BoxFuture<'_, Vec<(String, Route)>> {
        Box::pin(async { Vec::new() })
    }

    /// Install a kernel route for an accepted `cidr` onto the TUN `dev`.
    fn install_route(&self, cidr: &str, dev: &str) {
        let _ = (cidr, dev);
    }

    /// Withdraw a route installed by [`VpnHooks::install_route`].
    fn uninstall_route(&self, cidr: &str, dev: &str) {
        let _ = (cidr, dev);
    }

    /// A VPN dial to `peer` succeeded (health reporting).
    fn dial_ok(&self, peer: &EndpointId) {
        let _ = peer;
    }

    /// A VPN dial to `peer` failed (health reporting; called on every failure,
    /// rate-limit any logging).
    fn dial_failed(&self, peer: &EndpointId, error: &str) {
        let _ = (peer, error);
    }

    /// MagicDNS: the address for `host` (the zone suffix already stripped).
    fn resolve_name<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Option<IpAddr>> {
        let _ = host;
        Box::pin(async { None })
    }
}

/// The default hooks: a flat network.
impl VpnHooks for () {}

/// A gateway-advertised route plus its per-role reach gate (LAN bridging).
#[derive(Clone, Debug, Default)]
pub struct GatewayRouteEntry {
    /// The advertised CIDR this gateway forwards onto its LAN.
    pub cidr: String,
    /// Reach tags gating the route. Empty = reachable by any member.
    pub tags: Vec<String>,
    /// Member addresses allowed to reach this route (consulted only when
    /// `tags` is non-empty).
    pub allowed_vips: std::collections::HashSet<Ipv4Addr>,
}

/// Shared, settable gateway routing table.
pub type GatewayCidrs = Arc<RwLock<Vec<GatewayRouteEntry>>>;

/// Whether this gateway should forward a datagram from `src_vip` to `dst`: an
/// advertised route covers `dst`, and it is untagged or `src_vip` is allowed.
pub fn gateway_forwards(routes: &[GatewayRouteEntry], src_vip: Ipv4Addr, dst: Ipv4Addr) -> bool {
    routes.iter().any(|r| {
        cidr_contains_v4(&r.cidr, dst) && (r.tags.is_empty() || r.allowed_vips.contains(&src_vip))
    })
}

/// Gateway-side 4via6 SIIT translation state (overlapping-subnet routing): this
/// gateway's `site_id` and a stable per-client source mapping. Each via6
/// client (its `client_v6` source) gets one IPv4 from the SIIT pool
/// (`100.127.0.0/16`); the kernel's conntrack keeps connection state. Inert on
/// a node with no site.
#[derive(Default)]
pub struct SiitState {
    /// This gateway's site id. `None` until known; via6 ingress is dropped until then.
    pub my_site: Option<u32>,
    next: u32,
    by_client: HashMap<Ipv6Addr, Ipv4Addr>,
    by_pool: HashMap<Ipv4Addr, Ipv6Addr>,
}

impl SiitState {
    /// Map a via6 client's source address to its stable pooled IPv4, allocating
    /// on first use. `None` if the pool (65 534 clients) is exhausted.
    pub fn map_client(&mut self, client_v6: Ipv6Addr) -> Option<Ipv4Addr> {
        if let Some(v4) = self.by_client.get(&client_v6) {
            return Some(*v4);
        }
        let base = u32::from(crate::SIIT_POOL_BASE);
        for _ in 0..0xffff {
            self.next = self.next.wrapping_add(1) & 0xffff;
            if self.next == 0 {
                continue;
            }
            let cand = Ipv4Addr::from(base + self.next);
            if !self.by_pool.contains_key(&cand) {
                self.by_client.insert(client_v6, cand);
                self.by_pool.insert(cand, client_v6);
                return Some(cand);
            }
        }
        None
    }

    /// The via6 client a reply destined to `pooled_v4` belongs to.
    pub fn client_for_pool(&self, pooled_v4: Ipv4Addr) -> Option<Ipv6Addr> {
        self.by_pool.get(&pooled_v4).copied()
    }
}

/// Shared, settable gateway SIIT state.
pub type SiitSlot = Arc<RwLock<SiitState>>;

/// Post-quantum peer authentication configuration for the VPN data plane.
#[derive(Clone, Debug)]
pub struct PqDataplaneConfig {
    pub mode: hop_net::pq::PqAuthMode,
    pub keypair: hop_net::pq::MlDsaKeypair,
    pub psk: Option<hop_net::pq::WarrenPsk>,
}

/// The data plane for one endpoint. Cheap to clone (shared state).
#[derive(Clone)]
pub struct DataPlane {
    inner: Arc<Inner>,
}

struct Inner {
    endpoint: Endpoint,
    alpn: Vec<u8>,
    roster: Roster,
    tun: RwLock<Option<Arc<dyn PacketDevice>>>,
    /// Live inbound connection per peer (newest wins). The forwarder prefers it
    /// over its own dial: after a peer restarts and redials, replies ride the
    /// fresh inbound connection, not a silently dead cached dial.
    conns: RwLock<HashMap<EndpointId, Connection>>,
    /// When a datagram (or an inbound handshake) was last received per peer:
    /// the liveness signal that tells a working path from a silently dead one
    /// (QUIC datagram sends return Ok on a dead path).
    last_rx: RwLock<HashMap<EndpointId, Instant>>,
    /// When a datagram was last actually received per peer. Never seeded by an
    /// accept, so it is proof of data, not of a handshake. Written at most once
    /// a second per peer.
    last_datagram: RwLock<HashMap<EndpointId, Instant>>,
    gateway: GatewayCidrs,
    siit: SiitSlot,
    /// Re-read [`VpnHooks::accepted_routes`] now (the caller's routes changed).
    routes_changed: tokio::sync::Notify,
    /// Test-only fault: when it returns true the data plane is dead.
    wedged: OnceLock<fn() -> bool>,
    /// Post-quantum mutual peer authentication config (ML-DSA-65 + optional Warren PSK).
    pq_auth: RwLock<Option<PqDataplaneConfig>>,
    /// Negotiated PQ session metadata per active peer.
    pq_sessions: RwLock<HashMap<EndpointId, hop_net::pq::PqSessionInfo>>,
}

impl std::fmt::Debug for DataPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPlane")
            .field("endpoint", &self.inner.endpoint.id())
            .finish_non_exhaustive()
    }
}

fn rd<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn wr<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

/// The data plane's timing. Each value is a measured fix in WireHop's history;
/// change one only with the soak numbers that justify it.
pub mod timing {
    use std::time::Duration;

    /// A pooled connection is used only if the peer was heard from within this
    /// (a received datagram or keepalive; QUIC datagram sends return Ok on a
    /// dead path, so nothing else proves liveness). About 2.4 keepalives.
    /// Was 20 s; 12 s bounds founder-restart recovery under 30 s (68df8ff).
    pub const STALE_AFTER: Duration = Duration::from_secs(12);
    /// A just-dialed connection is used this long before its first reply must
    /// have arrived (a relay-only path needs time to validate; redialing
    /// mid-establishment was a reconnect storm, ccbea25). Equal to
    /// `STALE_AFTER`, so a dial that reached a peer's old address is abandoned
    /// as fast as a dead established one (68df8ff: 30 s cost a fixed ~27 s tail).
    pub const DIAL_GRACE: Duration = Duration::from_secs(12);
    /// Keepalive to every connection, so an idle live path never reads stale.
    pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
    /// Wait this long for datagram send-buffer space before dropping a packet
    /// (backpressure instead of the buffer silently dropping the oldest queued
    /// datagram, which collapsed tunneled TCP; 4081600). Bounds head-of-line
    /// blocking on the single forwarder when one peer's path wedges.
    pub const SEND_TIMEOUT: Duration = Duration::from_millis(100);
    /// A send faster than this did not wait for buffer space (not counted).
    pub const BACKPRESSURE_MIN: Duration = Duration::from_micros(200);
    /// Short, so a dial to a briefly stale address fails fast and retries.
    pub const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
    /// Per peer: make iroh forget a dead path (`reset_node`) at most this often.
    /// Above `DIAL_TIMEOUT`, so each reset's dial finishes before the next;
    /// per peer, so one peer's reset never delays another's (68df8ff).
    pub const PATH_RESET_COOLDOWN: Duration = Duration::from_secs(12);
    /// How often accepted subnet/exit routes are re-read.
    pub const ROUTE_REFRESH: Duration = Duration::from_secs(15);
}

use timing::STALE_AFTER;

/// Overlay (VPN) addresses an endpoint would advertise as transport paths.
/// Must be empty: a peer that dials our VPN address *through* the VPN loops
/// (1284b6a: sessions flapped). `hop_net::bind` installs the filter that keeps
/// it so; a caller binding its own endpoint must install
/// `hop_net::overlay_addr_filter()` too.
pub fn advertised_overlay_addrs(addr: &iroh::EndpointAddr) -> Vec<std::net::SocketAddr> {
    addr.ip_addrs()
        .filter(|a| hop_net::is_overlay_addr(a.ip()))
        .copied()
        .collect()
}

impl DataPlane {
    /// A data plane for `endpoint`, speaking [`VPN_ALPN`].
    pub fn new(endpoint: Endpoint) -> Self {
        Self::with_alpn(endpoint, VPN_ALPN)
    }

    /// A data plane speaking `alpn` (mount [`DataPlane::inbound`] under the same
    /// ALPN on the endpoint's router).
    pub fn with_alpn(endpoint: Endpoint, alpn: &[u8]) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint,
                alpn: alpn.to_vec(),
                roster: Roster::new(),
                tun: RwLock::new(None),
                conns: RwLock::new(HashMap::new()),
                last_rx: RwLock::new(HashMap::new()),
                last_datagram: RwLock::new(HashMap::new()),
                gateway: Arc::new(RwLock::new(Vec::new())),
                siit: Arc::new(RwLock::new(SiitState::default())),
                routes_changed: tokio::sync::Notify::new(),
                wedged: OnceLock::new(),
                pq_auth: RwLock::new(None),
                pq_sessions: RwLock::new(HashMap::new()),
            }),
        }
    }

    /// Enable mutual TLS-exporter-bound `ML-DSA-65` (+ optional Warren PSK) peer
    /// authentication on every inbound and outbound `hop/vpn/1` connection.
    pub fn set_pq_auth(&self, config: PqDataplaneConfig) {
        *wr(&self.inner.pq_auth) = Some(config);
    }

    /// Negotiated PQ KEX and peer-auth info for `peer`, if known.
    pub fn pq_session_info(&self, peer: &EndpointId) -> Option<hop_net::pq::PqSessionInfo> {
        rd(&self.inner.pq_sessions).get(peer).cloned()
    }

    /// The protocol handler to mount on the endpoint's router under the ALPN.
    /// Datagrams are dropped until [`DataPlane::start`] sets a device.
    pub fn inbound(&self) -> VpnInbound {
        VpnInbound { dp: self.clone() }
    }

    pub fn roster(&self) -> &Roster {
        &self.inner.roster
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    pub fn alpn(&self) -> &[u8] {
        &self.inner.alpn
    }

    /// The gateway routes this node forwards for (LAN bridging).
    pub fn gateway_routes(&self) -> &GatewayCidrs {
        &self.inner.gateway
    }

    pub fn siit(&self) -> &SiitSlot {
        &self.inner.siit
    }

    /// The caller's accepted routes changed: the egress loop re-reads
    /// [`VpnHooks::accepted_routes`] now instead of at the next 15 s tick.
    pub fn refresh_routes(&self) {
        self.inner.routes_changed.notify_one();
    }

    /// Install a fault check (tests): while it returns true, nothing is sent,
    /// received or dialed. Set once.
    pub fn set_fault_check(&self, wedged: fn() -> bool) {
        let _ = self.inner.wedged.set(wedged);
    }

    fn wedged(&self) -> bool {
        self.inner.wedged.get().is_some_and(|f| f())
    }

    /// Whether a device is attached (the VPN is up on this node).
    pub fn is_up(&self) -> bool {
        rd(&self.inner.tun).is_some()
    }

    /// When a datagram from `peer` last arrived or `peer` last connected.
    pub fn last_rx(&self, peer: &EndpointId) -> Option<Instant> {
        rd(&self.inner.last_rx).get(peer).copied()
    }

    /// When a datagram from `peer` last arrived (never set by a handshake alone).
    pub fn last_datagram(&self, peer: &EndpointId) -> Option<Instant> {
        rd(&self.inner.last_datagram).get(peer).copied()
    }

    /// The live inbound connection from `peer`, if any (newest wins).
    pub fn inbound_connection(&self, peer: &EndpointId) -> Option<Connection> {
        rd(&self.inner.conns).get(peer).cloned()
    }

    /// Dial `route` on the VPN ALPN and close: does this peer's data plane
    /// answer? The self-repair building block. A failed probe means little on
    /// its own (the peer may be offline); the caller pairs it with a *witness*
    /// that the peer is up by another path — hop dials the peer's host
    /// endpoint; a node sharing one endpoint for VPN and docs can use "this
    /// peer completed a docs/gossip exchange recently". VPN dead to every
    /// witness for several rounds means this node is the broken one: re-discover,
    /// then rebuild the endpoint (WireHop 6c7efb5).
    pub async fn probe(&self, route: &Route, timeout: Duration) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.wedged(),
            "injected fault: VPN endpoint wedged (HOP_FAULT_VPN_WEDGE_FILE)"
        );
        let c = hop_net::connect(
            &self.inner.endpoint,
            route.endpoint,
            route.relay.as_ref(),
            &self.inner.alpn,
            timeout,
        )
        .await?;
        c.close(0u32.into(), b"probe");
        Ok(())
    }

    /// Attach `device` and start forwarding: spawns the egress loop, which runs
    /// until the device fails. Ingress starts delivering at once.
    pub fn start(
        &self,
        device: Arc<dyn PacketDevice>,
        hooks: Arc<dyn VpnHooks>,
    ) -> tokio::task::JoinHandle<()> {
        self.attach(device.clone());
        let me = self.clone();
        tokio::spawn(async move { me.outbound_loop(device, hooks).await })
    }

    /// Attach `device` for ingress only (datagrams are delivered from now on);
    /// [`DataPlane::start`] attaches it too and also starts egress.
    pub fn attach(&self, device: Arc<dyn PacketDevice>) {
        *wr(&self.inner.tun) = Some(device);
    }

    /// Detach the device: ingress drops from now on (the egress loop ends when
    /// its device read fails or the task is aborted).
    pub fn stop(&self) {
        *wr(&self.inner.tun) = None;
    }

    fn device(&self) -> Option<Arc<dyn PacketDevice>> {
        rd(&self.inner.tun).clone()
    }

    fn note_datagram(&self, remote: &EndpointId) {
        let now = Instant::now();
        let stale = rd(&self.inner.last_datagram)
            .get(remote)
            .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(1));
        if stale {
            wr(&self.inner.last_datagram).insert(*remote, now);
        }
    }

    /// Read datagrams off a connection (inbound or dialed; QUIC datagrams are
    /// bidirectional) and deliver each to the device after [`DataPlane::ingress`]
    /// authenticates it. Returns when the connection dies.
    pub async fn pump(&self, conn: &Connection) {
        let remote = conn.remote_id();
        while let Ok(dg) = conn.read_datagram().await {
            if self.wedged() {
                continue;
            }
            let t0 = Instant::now();
            wr(&self.inner.last_rx).insert(remote, Instant::now());
            self.note_datagram(&remote);
            let out = match self.ingress(&remote, &dg) {
                Ingress::Deliver => std::borrow::Cow::Borrowed(&dg[..]),
                Ingress::DeliverTranslated(p) => std::borrow::Cow::Owned(p),
                Ingress::Keepalive | Ingress::Drop(_) => continue,
            };
            if let Some(dev) = self.device() {
                match dev.send(&out).await {
                    Ok(_) => {
                        NET_STATS.in_tun_written.fetch_add(1, Relaxed);
                        NET_STATS.in_tun_bytes.fetch_add(out.len() as u64, Relaxed);
                        NET_STATS.record_ingress_latency(t0.elapsed());
                    }
                    Err(_) => {
                        NET_STATS.in_drop_tun.fetch_add(1, Relaxed);
                    }
                }
            }
        }
    }

    /// The ingress decision for one datagram from the authenticated `remote`
    /// (the QUIC/TLS-verified endpoint id). Counts it in [`NET_STATS`].
    ///
    /// Delivered only if `remote` is on the roster, the packet's source is
    /// `remote`'s address (anti-spoof; a non-overlay source is LAN return
    /// traffic from a gateway), and the destination is this node's address or
    /// a gateway route `remote` may use.
    pub fn ingress(&self, remote: &EndpointId, dg: &[u8]) -> Ingress {
        if dg == VPN_KEEPALIVE {
            NET_STATS.in_keepalive.fetch_add(1, Relaxed);
            return Ingress::Keepalive;
        }
        NET_STATS.in_dg.fetch_add(1, Relaxed);
        NET_STATS.in_bytes.fetch_add(dg.len() as u64, Relaxed);
        if (dg.first().copied().unwrap_or(0) >> 4) == 6 {
            return self.ingress_v6(remote, dg);
        }
        let roster = &self.inner.roster;
        // Looked up per datagram, so a roster refresh mid-connection (the peer
        // restarted with a new address) applies without dropping the connection.
        let Some(expected) = roster.peer_addr(remote) else {
            NET_STATS.in_drop_unknown_peer.fetch_add(1, Relaxed);
            tracing::debug!(
                "vpn ingress: DROP datagram from {} — no endpoint→vIP mapping (map has {} entries); refresh requested",
                remote.fmt_short(),
                roster.peer_count()
            );
            roster.request_refresh();
            return Ingress::Drop(DropReason::UnknownPeer);
        };
        match parse_src_ipv4(dg) {
            Some(src) if src == expected => {}
            // LAN return traffic through a gateway peer has a non-overlay
            // source; it cannot impersonate a member (all are in 100.64/10) and
            // the destination check below still confines it.
            Some(src) if !is_virtual_addr(src) => {}
            _ => {
                NET_STATS.in_drop_spoof.fetch_add(1, Relaxed);
                // A mismatch can mean the peer changed address: refresh rather
                // than blackhole it.
                roster.request_refresh();
                return Ingress::Drop(DropReason::Spoof);
            }
        }
        if let Some(local) = roster.local() {
            let dst = parse_dest_ipv4(dg);
            let for_us = dst == Some(local);
            let for_gateway =
                dst.is_some_and(|d| gateway_forwards(&rd(&self.inner.gateway), expected, d));
            if !for_us && !for_gateway {
                NET_STATS.in_drop_dest.fetch_add(1, Relaxed);
                return Ingress::Drop(DropReason::NotForUs);
            }
            if for_gateway && !for_us {
                tracing::debug!(
                    "vpn ingress: forwarding {dst:?} → LAN (gateway route); kernel will NAT"
                );
            }
        }
        Ingress::Deliver
    }

    fn ingress_v6(&self, remote: &EndpointId, dg: &[u8]) -> Ingress {
        if dg.len() < 40 {
            return Ingress::Drop(DropReason::Malformed);
        }
        // Authenticate the sending peer against the roster BEFORE inspecting or
        // translating any IPv6 / 4via6 payload (prevents unauthenticated LAN or
        // TUN injection).
        let Some(expected_vip) = self.inner.roster.peer_addr(remote) else {
            NET_STATS.in_drop_unknown_peer.fetch_add(1, Relaxed);
            self.inner.roster.request_refresh();
            return Ingress::Drop(DropReason::UnknownPeer);
        };
        let (Ok(dst), Ok(src)) = (
            <[u8; 16]>::try_from(&dg[24..40]),
            <[u8; 16]>::try_from(&dg[8..24]),
        ) else {
            return Ingress::Drop(DropReason::Malformed);
        };
        let (dst_v6, src_v6) = (Ipv6Addr::from(dst), Ipv6Addr::from(src));
        // Gateway path: a via6 address for OUR site → SIIT v6→v4 → TUN.
        if let Some((site, real_v4)) = via6_decode(dst_v6)
            && rd(&self.inner.siit).my_site == Some(site)
        {
            if !is_client_v6(src_v6) {
                NET_STATS.in_drop_via6.fetch_add(1, Relaxed);
                return Ingress::Drop(DropReason::Via6);
            }
            let o = src_v6.octets();
            let client_vip = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            // Anti-spoof: the embedded 4via6 client vIP MUST match `remote`'s
            // roster-assigned vIP so a peer cannot impersonate another member to
            // bypass gateway ACLs.
            if client_vip != expected_vip {
                NET_STATS.in_drop_spoof.fetch_add(1, Relaxed);
                return Ingress::Drop(DropReason::Spoof);
            }
            if !gateway_forwards(&rd(&self.inner.gateway), client_vip, real_v4) {
                NET_STATS.in_drop_via6.fetch_add(1, Relaxed);
                tracing::debug!("via6 ingress: DROP — {client_vip} not authorized for {real_v4}");
                return Ingress::Drop(DropReason::Via6);
            }
            let Some(pooled) = wr(&self.inner.siit).map_client(src_v6) else {
                NET_STATS.in_drop_via6.fetch_add(1, Relaxed);
                return Ingress::Drop(DropReason::Via6);
            };
            return match crate::siit::translate_v6_to_v4(dg, pooled, real_v4) {
                Some(p) => Ingress::DeliverTranslated(p),
                None => Ingress::Drop(DropReason::Via6),
            };
        }
        // Client path: a translated reply to OUR own via6 client address.
        if self.inner.roster.local().map(client_v6) == Some(dst_v6) {
            return Ingress::Deliver;
        }
        Ingress::Drop(DropReason::Via6)
    }

    /// Where an egress packet for `addr` goes: the roster's route, else (after
    /// asking for a refresh) the caller's miss resolution.
    async fn resolve(&self, addr: Ipv4Addr, hooks: &dyn VpnHooks) -> Option<Route> {
        if let Some(r) = self.inner.roster.route(addr) {
            return Some(r);
        }
        self.inner.roster.request_refresh();
        hooks.resolve_miss(addr).await
    }

    /// Member-to-member reach for an egress packet. An address the roster
    /// cannot place yet is allowed (and a refresh requested): resolution still
    /// gates delivery, so this cannot forward to a non-member, it only avoids
    /// dropping a new member's packets during the refresh lag.
    async fn reach(
        &self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        port: Option<u16>,
        hooks: &dyn VpnHooks,
    ) -> bool {
        let roster = &self.inner.roster;
        let (Some(src_m), Some(dst_m)) = (roster.member(src), roster.member(dst)) else {
            tracing::debug!(
                "reach ALLOW(sync) {src}->{dst}: vIP owner not in roster yet — refreshing rather than blackholing"
            );
            roster.request_refresh();
            return true;
        };
        hooks.reach_allowed(&src_m, &dst_m, port).await
    }

    /// Read packets off the device and forward each to its owner over a QUIC
    /// datagram connection, reusing, preferring the peer's inbound, or
    /// redialing as path liveness dictates.
    async fn outbound_loop(&self, tun: Arc<dyn PacketDevice>, hooks: Arc<dyn VpnHooks>) {
        use timing::{
            BACKPRESSURE_MIN, DIAL_GRACE, DIAL_TIMEOUT as VPN_DIAL_TIMEOUT, KEEPALIVE_INTERVAL,
            PATH_RESET_COOLDOWN, ROUTE_REFRESH, SEND_TIMEOUT,
        };
        let mut warned_overlay = false;

        let endpoint = self.inner.endpoint.clone();
        let mut conns: HashMap<EndpointId, (Connection, Instant)> = HashMap::new();
        let mut path_resets: HashMap<EndpointId, Instant> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let tun_name = tun.name().unwrap_or_default();
        let mut accepted_routes = hooks.accepted_routes().await;
        for (cidr, _) in &accepted_routes {
            hooks.install_route(cidr, &tun_name);
        }
        let mut route_refresh = tokio::time::interval(ROUTE_REFRESH);
        route_refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let n = tokio::select! {
                _ = keepalive.tick() => {
                    if !warned_overlay {
                        let leaked = advertised_overlay_addrs(&endpoint.addr());
                        if !leaked.is_empty() {
                            warned_overlay = true;
                            tracing::warn!(
                                "vpn: this endpoint advertises VPN overlay address(es) {leaked:?} as paths; \
                                 bind it with hop_net::overlay_addr_filter() or peers will route the VPN through itself"
                            );
                        }
                    }
                    let hb = bytes::Bytes::from_static(VPN_KEEPALIVE);
                    // Warm every live connection; reap closed ones.
                    conns.retain(|_, (conn, _)| {
                        if conn.close_reason().is_none() {
                            let _ = conn.send_datagram(hb.clone());
                            true
                        } else {
                            false
                        }
                    });
                    wr(&self.inner.conns).retain(|_, conn| {
                        if conn.close_reason().is_none() {
                            let _ = conn.send_datagram(hb.clone());
                            true
                        } else {
                            false
                        }
                    });
                    continue;
                }
                _ = async {
                    tokio::select! {
                        _ = route_refresh.tick() => {}
                        _ = self.inner.routes_changed.notified() => {}
                    }
                } => {
                    let fresh = hooks.accepted_routes().await;
                    for (cidr, _) in &fresh {
                        if !accepted_routes.iter().any(|(c, _)| c == cidr) {
                            hooks.install_route(cidr, &tun_name);
                        }
                    }
                    for (cidr, _) in &accepted_routes {
                        if !fresh.iter().any(|(c, _)| c == cidr) {
                            hooks.uninstall_route(cidr, &tun_name);
                        }
                    }
                    accepted_routes = fresh;
                    continue;
                }
                r = tun.recv(&mut buf) => match r {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!("vpn: TUN read error, stopping forwarder: {e}");
                        break;
                    }
                },
            };
            let pkt = &buf[..n];
            let t0 = Instant::now();
            NET_STATS.eg_tun_pkts.fetch_add(1, Relaxed);
            NET_STATS.eg_tun_bytes.fetch_add(n as u64, Relaxed);
            let Some((route, out_pkt)) = self
                .egress_target(pkt, &accepted_routes, hooks.as_ref())
                .await
            else {
                continue;
            };
            let pubkey = route.endpoint;
            let rx_fresh = self
                .last_rx(&pubkey)
                .is_some_and(|t| t.elapsed() < STALE_AFTER);

            // Prefer the peer's live INBOUND connection when we heard from it
            // recently; else our dial if fresh or within grace; else redial.
            let inbound = rd(&self.inner.conns).get(&pubkey).cloned();
            let conn = match inbound {
                Some(c) if c.close_reason().is_none() && rx_fresh => {
                    // One connection per peer: only the lower id drops its
                    // redundant dial, so exactly one side of a pair does.
                    if endpoint.id().as_bytes() < pubkey.as_bytes()
                        && let Some((old, _)) = conns.remove(&pubkey)
                    {
                        old.close(0u32.into(), b"superseded by peer inbound connection");
                    }
                    c
                }
                _ => match conns.get(&pubkey) {
                    Some((c, dialed))
                        if c.close_reason().is_none()
                            && (rx_fresh || dialed.elapsed() < DIAL_GRACE) =>
                    {
                        c.clone()
                    }
                    _ => {
                        // Close the dead connections first, so the dial below is
                        // genuinely fresh (a datagram send never notices a dead
                        // path, and a dial can hand back the pooled one).
                        if let Some((old, _)) = conns.remove(&pubkey) {
                            old.close(0u32.into(), b"stale path, redialing fresh");
                        }
                        if let Some(old) = wr(&self.inner.conns).remove(&pubkey) {
                            old.close(0u32.into(), b"stale path, redialing fresh");
                        }
                        let due = path_resets
                            .get(&pubkey)
                            .is_none_or(|t| t.elapsed() >= PATH_RESET_COOLDOWN);
                        if due {
                            path_resets.insert(pubkey, Instant::now());
                            let ep = endpoint.clone();
                            tokio::spawn(async move { ep.reset_node(pubkey).await });
                        }
                        let dialed = if self.wedged() {
                            Err(anyhow::anyhow!("injected fault: VPN endpoint wedged"))
                        } else {
                            hop_net::connect(
                                &endpoint,
                                pubkey,
                                route.relay.as_ref(),
                                &self.inner.alpn,
                                VPN_DIAL_TIMEOUT,
                            )
                            .await
                        };
                        match dialed {
                            Ok(c) => {
                                // Mutual ML-DSA-65 (+ optional Warren PSK) TLS-exporter
                                // authentication before sending any VPN datagrams.
                                let pq_cfg = rd(&self.inner.pq_auth).clone();
                                if let Some(cfg) = pq_cfg {
                                    let expected_pk = self.inner.roster.peer_ml_dsa_pub(&pubkey);
                                    let local_id = endpoint.id();
                                    let pq_res = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        hop_net::pq::vpn_pq_handshake_client(
                                            &c,
                                            &local_id,
                                            &cfg.keypair,
                                            expected_pk.as_ref(),
                                            cfg.psk.as_ref(),
                                        ),
                                    )
                                    .await;
                                    match pq_res {
                                        Ok(Ok((_pk, info))) => {
                                            wr(&self.inner.pq_sessions).insert(pubkey, info);
                                        }
                                        Ok(Err(e)) if cfg.mode == hop_net::pq::PqAuthMode::HybridMigrate && expected_pk.is_none() => {
                                            tracing::warn!(
                                                "vpn: peer {} failed PQ auth ({e:#}); allowing classical fallback under hybrid_migrate",
                                                pubkey.fmt_short()
                                            );
                                            wr(&self.inner.pq_sessions).insert(pubkey, hop_net::pq::PqSessionInfo::from_connection(&c));
                                        }
                                        Err(_) if cfg.mode == hop_net::pq::PqAuthMode::HybridMigrate && expected_pk.is_none() => {
                                            tracing::warn!(
                                                "vpn: peer {} timed out on PQ auth; allowing classical fallback under hybrid_migrate",
                                                pubkey.fmt_short()
                                            );
                                            wr(&self.inner.pq_sessions).insert(pubkey, hop_net::pq::PqSessionInfo::from_connection(&c));
                                        }
                                        other => {
                                            let reason = match other {
                                                Ok(Err(e)) => format!("{e:#}"),
                                                Err(_) => "PQ handshake timed out".to_string(),
                                                _ => unreachable!(),
                                            };
                                            tracing::warn!(
                                                "vpn: REJECTING outbound peer {} — PQ auth failed: {reason}",
                                                pubkey.fmt_short()
                                            );
                                            c.close(1u32.into(), b"pq auth failed");
                                            NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
                                            hooks.dial_failed(&pubkey, &format!("PQ auth failed: {reason}"));
                                            continue;
                                        }
                                    }
                                }
                                // Replies come back on the connection we dialed.
                                let me = self.clone();
                                let c2 = c.clone();
                                tokio::spawn(async move { me.pump(&c2).await });
                                conns.insert(pubkey, (c.clone(), Instant::now()));
                                hooks.dial_ok(&pubkey);
                                c
                            }
                            Err(e) => {
                                NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
                                hooks.dial_failed(&pubkey, &format!("{e:#}"));
                                continue;
                            }
                        }
                    }
                },
            };
            if self.wedged() {
                continue;
            }
            let payload = bytes::Bytes::copy_from_slice(&out_pkt);
            let send_started = Instant::now();
            match tokio::time::timeout(SEND_TIMEOUT, conn.send_datagram_wait(payload)).await {
                Ok(Ok(())) => {
                    NET_STATS.eg_sent_ok.fetch_add(1, Relaxed);
                    let waited = send_started.elapsed();
                    if waited >= BACKPRESSURE_MIN {
                        NET_STATS.eg_backpressure_waits.fetch_add(1, Relaxed);
                        NET_STATS
                            .eg_backpressure_nanos
                            .fetch_add(waited.as_nanos() as u64, Relaxed);
                    }
                    NET_STATS.record_egress_latency(t0.elapsed());
                }
                // Abandon only a genuinely closed connection; a transient send
                // failure (no validated path yet, over-MTU) must not tear a
                // fresh connection down, or every packet redials.
                Ok(Err(e)) if conn.close_reason().is_some() => {
                    NET_STATS.eg_drop_send_closed.fetch_add(1, Relaxed);
                    tracing::debug!(
                        "vpn: connection to {pubkey} closed ({e}); dropping from cache"
                    );
                    conns.remove(&pubkey);
                    let mut shared = wr(&self.inner.conns);
                    if shared.get(&pubkey).map(|c| c.stable_id()) == Some(conn.stable_id()) {
                        shared.remove(&pubkey);
                    }
                }
                Ok(Err(e)) => {
                    NET_STATS.eg_send_transient.fetch_add(1, Relaxed);
                    tracing::trace!(
                        "vpn: transient send failure to {pubkey} ({e}); keeping connection"
                    );
                }
                Err(_timeout) => {
                    NET_STATS.eg_backpressure_waits.fetch_add(1, Relaxed);
                    NET_STATS
                        .eg_backpressure_nanos
                        .fetch_add(SEND_TIMEOUT.as_nanos() as u64, Relaxed);
                    NET_STATS.eg_drop_send_timeout.fetch_add(1, Relaxed);
                    tracing::trace!(
                        "vpn: send to {pubkey} blocked past {SEND_TIMEOUT:?} (buffer full); packet dropped"
                    );
                }
            }
        }
    }

    /// Resolve an egress packet to its next hop and the (possibly translated)
    /// payload. `None` drops it (counted).
    async fn egress_target<'p>(
        &self,
        pkt: &'p [u8],
        accepted_routes: &[(String, Route)],
        hooks: &dyn VpnHooks,
    ) -> Option<(Route, std::borrow::Cow<'p, [u8]>)> {
        use std::borrow::Cow;
        let version = pkt.first().map(|b| b >> 4).unwrap_or(0);
        if version == 6 {
            // 4via6 client egress: tunnel as-is to the owning gateway.
            let dst_v6 = crate::parse_dest_ipv6(pkt)?;
            let (site, _) = via6_decode(dst_v6)?;
            return match hooks.resolve_site(site).await {
                Some(r) => Some((r, Cow::Borrowed(pkt))),
                None => {
                    NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
                    tracing::debug!("via6 egress: site {site} UNRESOLVED — packet dropped");
                    None
                }
            };
        }
        let dst = parse_dest_ipv4(pkt)?;
        if is_siit_pool_addr(dst) {
            // Gateway reply path: reverse-translate a LAN device's reply to the
            // via6 form and tunnel it back to the originating client.
            let (client_v6, my_site) = {
                let s = rd(&self.inner.siit);
                (s.client_for_pool(dst)?, s.my_site?)
            };
            let real_src = parse_src_ipv4(pkt)?;
            let new_src = crate::via6_encode(my_site, real_src);
            let v6pkt = crate::siit::translate_v4_to_v6(pkt, new_src, client_v6)?;
            let o = client_v6.octets();
            let client_vip = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
            return match self.resolve(client_vip, hooks).await {
                Some(r) => Some((r, Cow::Owned(v6pkt))),
                None => {
                    NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
                    tracing::debug!("via6 reply: client {client_vip} UNRESOLVED — dropped");
                    None
                }
            };
        }
        if is_virtual_addr(dst) {
            // A member. The reach check applies when the source is a member
            // too; a non-overlay source is LAN return traffic we gateway, which
            // the destination member already had reach for.
            let src = parse_src_ipv4(pkt)?;
            if is_virtual_addr(src)
                && !self
                    .reach(src, dst, crate::parse_dest_port(pkt), hooks)
                    .await
            {
                NET_STATS.eg_drop_reach.fetch_add(1, Relaxed);
                tracing::debug!("vpn egress: reach DENIED {src} -> {dst} (role policy) — dropped");
                return None;
            }
            return match self.resolve(dst, hooks).await {
                Some(r) => Some((r, Cow::Borrowed(pkt))),
                None => {
                    NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
                    tracing::debug!("vpn egress: {dst} UNRESOLVED (no endpoint) — packet dropped");
                    None
                }
            };
        }
        // LAN bridging + HA: the accepted gateways covering `dst` at the
        // longest prefix; prefer one heard from recently.
        let mut best_len: Option<u8> = None;
        let mut candidates: Vec<&Route> = Vec::new();
        for (cidr, route) in accepted_routes {
            if let Some((_, len)) = crate::parse_cidr_v4(cidr)
                && cidr_contains_v4(cidr, dst)
            {
                match best_len {
                    Some(bl) if len < bl => {}
                    Some(bl) if len == bl => candidates.push(route),
                    _ => {
                        best_len = Some(len);
                        candidates = vec![route];
                    }
                }
            }
        }
        if candidates.is_empty() {
            NET_STATS.eg_drop_noroute.fetch_add(1, Relaxed);
            return None;
        }
        let idx = crate::select_live(&candidates, |r| {
            self.last_rx(&r.endpoint)
                .is_some_and(|t| t.elapsed() < STALE_AFTER)
        });
        if candidates.len() > 1 {
            tracing::debug!(
                "vpn egress: {dst} routed via gateway {} ({} HA candidates)",
                candidates[idx].endpoint.fmt_short(),
                candidates.len()
            );
        }
        Some((candidates[idx].clone(), Cow::Borrowed(pkt)))
    }

    /// Serve MagicDNS on `sock` for names under `domain`, resolving through
    /// [`VpnHooks::resolve_name`]. Runs forever.
    pub async fn serve_dns(
        &self,
        sock: tokio::net::UdpSocket,
        domain: &str,
        hooks: Arc<dyn VpnHooks>,
    ) {
        crate::magicdns::serve(sock, domain, |host| {
            let hooks = hooks.clone();
            async move { hooks.resolve_name(&host).await }
        })
        .await
    }
}

/// What ingress does with one datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingress {
    /// Write it to the device as is.
    Deliver,
    /// Write this translated packet instead (4via6 gateway).
    DeliverTranslated(Vec<u8>),
    /// A keepalive: proof of life, nothing to deliver.
    Keepalive,
    Drop(DropReason),
}

/// Why ingress dropped a datagram (each has a [`NET_STATS`] counter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The sender is not on the roster (never was, or was removed).
    UnknownPeer,
    /// The source address is not the sender's.
    Spoof,
    /// Not addressed to this node or to a route it gateways.
    NotForUs,
    /// A 4via6 datagram this node may not translate.
    Via6,
    Malformed,
}

/// The `iroh` protocol handler for the VPN ALPN (from [`DataPlane::inbound`]).
#[derive(Clone)]
pub struct VpnInbound {
    dp: DataPlane,
}

impl std::fmt::Debug for VpnInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnInbound").finish_non_exhaustive()
    }
}

impl iroh::protocol::ProtocolHandler for VpnInbound {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let remote = conn.remote_id();
        let my_id = conn.stable_id();
        let inner = &self.dp.inner;

        // Enforce mutual ML-DSA-65 (+ optional Warren PSK) TLS-exporter-bound
        // authentication BEFORE inserting into `inner.conns` or pumping datagrams.
        let pq_cfg = rd(&inner.pq_auth).clone();
        if let Some(cfg) = pq_cfg {
            let expected_pk = inner.roster.peer_ml_dsa_pub(&remote);
            let local_id = inner.endpoint.id();
            let pq_res = tokio::time::timeout(
                Duration::from_secs(5),
                hop_net::pq::vpn_pq_handshake_server(
                    &conn,
                    &local_id,
                    &cfg.keypair,
                    expected_pk.as_ref(),
                    cfg.psk.as_ref(),
                ),
            )
            .await;
            match pq_res {
                Ok(Ok((_pk, info))) => {
                    wr(&inner.pq_sessions).insert(remote, info);
                }
                Ok(Err(e)) if cfg.mode == hop_net::pq::PqAuthMode::HybridMigrate && expected_pk.is_none() => {
                    tracing::warn!(
                        "vpn: inbound peer {} failed PQ auth ({e:#}); allowing classical fallback under hybrid_migrate",
                        remote.fmt_short()
                    );
                    wr(&inner.pq_sessions).insert(remote, hop_net::pq::PqSessionInfo::from_connection(&conn));
                }
                Err(_) if cfg.mode == hop_net::pq::PqAuthMode::HybridMigrate && expected_pk.is_none() => {
                    tracing::warn!(
                        "vpn: inbound peer {} sent no PQ auth within 5s; allowing classical fallback under hybrid_migrate",
                        remote.fmt_short()
                    );
                    wr(&inner.pq_sessions).insert(remote, hop_net::pq::PqSessionInfo::from_connection(&conn));
                }
                other => {
                    let reason = match other {
                        Ok(Err(e)) => format!("{e:#}"),
                        Err(_) => "PQ handshake timed out (classical-only peer)".to_string(),
                        _ => unreachable!(),
                    };
                    tracing::warn!(
                        "vpn: REJECTING inbound peer {} — PQ auth failed: {reason}",
                        remote.fmt_short()
                    );
                    conn.close(1u32.into(), b"pq auth required");
                    return Ok(());
                }
            }
        }

        // Newest wins: a peer that just restarted redials us, and replies must
        // ride this connection, not a dead cached dial.
        wr(&inner.conns).insert(remote, conn.clone());
        // A completed handshake is the freshest liveness signal there is. Seed
        // it now, or the forwarder may see the peer as stale before its first
        // datagram and tear this connection down (the restart livelock).
        wr(&inner.last_rx).insert(remote, Instant::now());
        self.dp.pump(&conn).await;
        let mut conns = wr(&inner.conns);
        if conns.get(&remote).map(|c| c.stable_id()) == Some(my_id) {
            conns.remove(&remote);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
