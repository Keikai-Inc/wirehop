use super::*;
use crate::RosterTable;
use std::collections::HashSet;
use tokio::sync::{Mutex, mpsc};

const A: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const C: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 3);

fn key(n: u8) -> EndpointId {
    iroh::SecretKey::from_bytes(&[n; 32]).public()
}

/// An IPv4 packet `src → dst` (ICMP-sized header plus a payload marker).
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, marker: u8) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[9] = 1;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[27] = marker;
    p
}

async fn endpoint(secret: Option<iroh::SecretKey>) -> Endpoint {
    let mut b = iroh::endpoint::Builder::empty()
        .bind_addr("127.0.0.1:0")
        .unwrap();
    if let Some(s) = secret {
        b = b.secret_key(s);
    }
    b.bind().await.unwrap()
}

/// A data plane on node `B` whose roster has A at `A` (key 1) and C at `C` (key 3).
async fn plane_b() -> DataPlane {
    let dp = DataPlane::new(endpoint(None).await);
    dp.roster().set_local(Some(B));
    let mut t = RosterTable::default();
    t.insert("alice", A, key(1), None);
    t.insert("carol", C, key(3), None);
    dp.roster().replace(t);
    dp
}

#[tokio::test]
async fn ingress_delivers_only_authenticated_packets_for_us() {
    let dp = plane_b().await;
    assert_eq!(dp.ingress(&key(1), VPN_KEEPALIVE), Ingress::Keepalive);
    assert_eq!(dp.ingress(&key(1), &ipv4(A, B, 0)), Ingress::Deliver);
    // Not for this node.
    assert_eq!(
        dp.ingress(&key(1), &ipv4(A, C, 0)),
        Ingress::Drop(DropReason::NotForUs)
    );
    // Truncated and non-IP datagrams never reach the device.
    assert_eq!(
        dp.ingress(&key(1), &[0x45, 0, 0]),
        Ingress::Drop(DropReason::Spoof)
    );
}

#[tokio::test]
async fn ingress_from_an_endpoint_off_the_roster_is_dropped_and_asks_for_a_refresh() {
    let dp = plane_b().await;
    assert_eq!(
        dp.ingress(&key(9), &ipv4(A, B, 0)),
        Ingress::Drop(DropReason::UnknownPeer)
    );
    tokio::time::timeout(Duration::from_secs(1), dp.roster().refreshed())
        .await
        .expect("refresh requested");
}

#[tokio::test]
async fn anti_spoof_rejects_another_members_source_address() {
    let dp = plane_b().await;
    // Alice (key 1) claiming Carol's address, or an address nobody holds.
    assert_eq!(
        dp.ingress(&key(1), &ipv4(C, B, 0)),
        Ingress::Drop(DropReason::Spoof)
    );
    assert_eq!(
        dp.ingress(&key(1), &ipv4(Ipv4Addr::new(100, 64, 9, 9), B, 0)),
        Ingress::Drop(DropReason::Spoof)
    );
    // Carol from her own address is fine.
    assert_eq!(dp.ingress(&key(3), &ipv4(C, B, 0)), Ingress::Deliver);
    // A non-overlay source is LAN return traffic through a gateway peer.
    assert_eq!(
        dp.ingress(&key(1), &ipv4(Ipv4Addr::new(192, 168, 1, 7), B, 0)),
        Ingress::Deliver
    );
}

#[tokio::test]
async fn a_removed_member_is_dropped_from_the_next_datagram() {
    let dp = plane_b().await;
    assert_eq!(dp.ingress(&key(3), &ipv4(C, B, 0)), Ingress::Deliver);
    dp.roster().remove_member("carol");
    assert_eq!(
        dp.ingress(&key(3), &ipv4(C, B, 0)),
        Ingress::Drop(DropReason::UnknownPeer)
    );
    // Alice is unaffected.
    assert_eq!(dp.ingress(&key(1), &ipv4(A, B, 0)), Ingress::Deliver);
}

#[tokio::test]
async fn a_roster_update_moves_the_authorized_source() {
    let dp = plane_b().await;
    let moved = Ipv4Addr::new(100, 64, 0, 77);
    let mut t = dp.roster().table();
    t.peers.insert(key(1), moved);
    dp.roster().set_peers(t.peers);
    assert_eq!(
        dp.ingress(&key(1), &ipv4(A, B, 0)),
        Ingress::Drop(DropReason::Spoof)
    );
    assert_eq!(dp.ingress(&key(1), &ipv4(moved, B, 0)), Ingress::Deliver);
}

#[tokio::test]
async fn gateway_routes_admit_only_permitted_members() {
    let dp = plane_b().await;
    let lan = Ipv4Addr::new(192, 168, 1, 50);
    assert_eq!(
        dp.ingress(&key(1), &ipv4(A, lan, 0)),
        Ingress::Drop(DropReason::NotForUs)
    );
    *dp.gateway_routes().write().unwrap() = vec![GatewayRouteEntry {
        cidr: "192.168.1.0/24".into(),
        tags: vec!["media".into()],
        allowed_vips: HashSet::from([A]),
    }];
    assert_eq!(dp.ingress(&key(1), &ipv4(A, lan, 0)), Ingress::Deliver);
    assert_eq!(
        dp.ingress(&key(3), &ipv4(C, lan, 0)),
        Ingress::Drop(DropReason::NotForUs)
    );
}

#[test]
fn gateway_gate_enforces_route_tags() {
    let dst = Ipv4Addr::new(192, 168, 1, 50);
    let open = vec![GatewayRouteEntry {
        cidr: "192.168.1.0/24".into(),
        tags: vec![],
        allowed_vips: HashSet::new(),
    }];
    assert!(gateway_forwards(&open, A, dst));
    assert!(gateway_forwards(&open, B, dst));
    assert!(!gateway_forwards(&open, A, Ipv4Addr::new(10, 0, 0, 1)));
    let gated = vec![GatewayRouteEntry {
        cidr: "192.168.1.0/24".into(),
        tags: vec!["media".into()],
        allowed_vips: HashSet::from([A]),
    }];
    assert!(gateway_forwards(&gated, A, dst));
    assert!(!gateway_forwards(&gated, B, dst));
}

#[test]
fn siit_pool_maps_clients_stably_and_reverses() {
    let mut s = SiitState::default();
    let c1 = client_v6(Ipv4Addr::new(100, 64, 0, 9));
    let c2 = client_v6(Ipv4Addr::new(100, 64, 0, 10));
    let p1 = s.map_client(c1).unwrap();
    assert_eq!(s.map_client(c1).unwrap(), p1);
    assert!(is_siit_pool_addr(p1));
    let p2 = s.map_client(c2).unwrap();
    assert_ne!(p1, p2);
    assert_eq!(s.client_for_pool(p1), Some(c1));
    assert_eq!(s.client_for_pool(p2), Some(c2));
    assert_eq!(s.client_for_pool(Ipv4Addr::new(100, 127, 9, 9)), None);
}

/// A packet device backed by channels: the test plays the kernel.
struct ChanDev {
    /// Packets the "kernel" hands the data plane (egress).
    from_kernel: Mutex<mpsc::Receiver<Vec<u8>>>,
    /// Packets the data plane delivered (ingress).
    to_kernel: mpsc::Sender<Vec<u8>>,
}

impl PacketDevice for ChanDev {
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            let _ = self.to_kernel.send(packet.to_vec()).await;
            Ok(packet.len())
        })
    }
    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(async move {
            match self.from_kernel.lock().await.recv().await {
                Some(p) => {
                    buf[..p.len()].copy_from_slice(&p);
                    Ok(p.len())
                }
                None => Err(std::io::Error::other("device closed")),
            }
        })
    }
}

struct Node {
    dp: DataPlane,
    inject: mpsc::Sender<Vec<u8>>,
    delivered: mpsc::Receiver<Vec<u8>>,
    _router: iroh::protocol::Router,
}

async fn node(secret: iroh::SecretKey, addr: Ipv4Addr) -> Node {
    let ep = endpoint(Some(secret)).await;
    let dp = DataPlane::new(ep.clone());
    let router = iroh::protocol::Router::builder(ep)
        .accept(VPN_ALPN, dp.inbound())
        .spawn();
    dp.roster().set_local(Some(addr));
    let (inject, from_kernel) = mpsc::channel(16);
    let (to_kernel, delivered) = mpsc::channel(16);
    dp.start(
        Arc::new(ChanDev {
            from_kernel: Mutex::new(from_kernel),
            to_kernel,
        }),
        Arc::new(()),
    );
    Node {
        dp,
        inject,
        delivered,
        _router: router,
    }
}

/// Inject `pkt` at `from` until `to` delivers a packet with `marker`, or give up.
async fn delivered_within(from: &Node, to: &mut Node, pkt: Vec<u8>, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        from.inject.send(pkt.clone()).await.unwrap();
        if let Ok(Some(got)) =
            tokio::time::timeout(Duration::from_millis(300), to.delivered.recv()).await
            && got == pkt
        {
            return true;
        }
    }
    false
}

/// Two real endpoints exchanging QUIC datagrams: forwarding works both ways,
/// a spoofed source never arrives, and removing a member stops its traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_endpoints_forward_authenticate_and_revoke() {
    let (ka, kb) = (
        iroh::SecretKey::from_bytes(&[11; 32]),
        iroh::SecretKey::from_bytes(&[12; 32]),
    );
    let (ida, idb) = (ka.public(), kb.public());
    let mut a = node(ka, A).await;
    let mut b = node(kb, B).await;
    // Direct addresses (no discovery in the test endpoints).
    hop_net::remember_direct(ida, a.dp.endpoint().bound_sockets()[0]);
    hop_net::remember_direct(idb, b.dp.endpoint().bound_sockets()[0]);
    let mut t = RosterTable::default();
    t.insert("alice", A, ida, None);
    t.insert("bob", B, idb, None);
    a.dp.roster().replace(t.clone());
    b.dp.roster().replace(t);

    assert!(
        delivered_within(&a, &mut b, ipv4(A, B, 1), Duration::from_secs(10)).await,
        "A → B"
    );
    assert!(
        delivered_within(&b, &mut a, ipv4(B, A, 2), Duration::from_secs(10)).await,
        "B → A"
    );

    // A sends with someone else's source address: B drops it.
    let spoofs = NET_STATS.in_drop_spoof.load(Relaxed);
    assert!(
        !delivered_within(&a, &mut b, ipv4(C, B, 3), Duration::from_secs(1)).await,
        "spoofed source delivered"
    );
    assert!(NET_STATS.in_drop_spoof.load(Relaxed) > spoofs);

    // B removes A: A's packets stop arriving.
    b.dp.roster().remove_member("alice");
    assert!(
        !delivered_within(&a, &mut b, ipv4(A, B, 4), Duration::from_secs(1)).await,
        "removed member delivered"
    );
    assert_eq!(
        b.dp.ingress(&ida, &ipv4(A, B, 5)),
        Ingress::Drop(DropReason::UnknownPeer)
    );
    assert!(b.dp.last_datagram(&ida).is_some());
}

/// Egress consults the reach hook with the roster's member ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_applies_the_reach_hook() {
    struct NoBob;
    impl VpnHooks for NoBob {
        fn reach_allowed<'a>(
            &'a self,
            _src: &'a str,
            dst: &'a str,
            _port: Option<u16>,
        ) -> BoxFuture<'a, bool> {
            Box::pin(async move { dst != "bob" })
        }
    }
    let (ka, kb) = (
        iroh::SecretKey::from_bytes(&[21; 32]),
        iroh::SecretKey::from_bytes(&[22; 32]),
    );
    let (ida, idb) = (ka.public(), kb.public());
    let ep = endpoint(Some(ka)).await;
    let dp = DataPlane::new(ep.clone());
    let _router = iroh::protocol::Router::builder(ep)
        .accept(VPN_ALPN, dp.inbound())
        .spawn();
    dp.roster().set_local(Some(A));
    let (inject, from_kernel) = mpsc::channel(16);
    let (to_kernel, _delivered) = mpsc::channel(16);
    dp.start(
        Arc::new(ChanDev {
            from_kernel: Mutex::new(from_kernel),
            to_kernel,
        }),
        Arc::new(NoBob),
    );
    let mut b = node(kb, B).await;
    hop_net::remember_direct(idb, b.dp.endpoint().bound_sockets()[0]);
    let mut t = RosterTable::default();
    t.insert("alice", A, ida, None);
    t.insert("bob", B, idb, None);
    dp.roster().replace(t.clone());
    b.dp.roster().replace(t);
    let denied = NET_STATS.eg_drop_reach.load(Relaxed);
    inject.send(ipv4(A, B, 1)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), b.delivered.recv())
            .await
            .is_err(),
        "denied packet delivered"
    );
    assert!(NET_STATS.eg_drop_reach.load(Relaxed) > denied);
}

/// The timing every soak result in WireHop's history was measured with.
#[test]
fn timing_constants_are_the_measured_ones() {
    use timing::*;
    assert_eq!(STALE_AFTER, Duration::from_secs(12));
    assert_eq!(DIAL_GRACE, Duration::from_secs(12));
    assert_eq!(KEEPALIVE_INTERVAL, Duration::from_secs(5));
    assert_eq!(DIAL_TIMEOUT, Duration::from_secs(8));
    assert_eq!(SEND_TIMEOUT, Duration::from_millis(100));
    // A reset must outlast its dial, and a keepalive must land well inside
    // the stale window (at least two per window).
    assert!(PATH_RESET_COOLDOWN > DIAL_TIMEOUT);
    assert!(STALE_AFTER >= KEEPALIVE_INTERVAL * 2);
}

#[test]
fn overlay_addresses_are_never_advertised_paths() {
    let id = key(1);
    let clean = iroh::EndpointAddr::from(id).with_ip_addr("192.168.1.10:5000".parse().unwrap());
    assert!(advertised_overlay_addrs(&clean).is_empty());
    let leaky = clean
        .clone()
        .with_ip_addr("100.64.0.9:5000".parse().unwrap());
    assert_eq!(
        advertised_overlay_addrs(&leaky),
        vec!["100.64.0.9:5000".parse().unwrap()]
    );
    // hop_net::bind installs the filter that keeps a node's own vIP out.
    let filtered = hop_net::overlay_addr_filter().apply(
        &[iroh::TransportAddr::Ip("100.64.0.9:5000".parse().unwrap())]
            .into_iter()
            .collect(),
    );
    assert!(filtered.is_empty());
}

#[tokio::test]
async fn refresh_requests_coalesce() {
    let dp = plane_b().await;
    for _ in 0..100 {
        assert_eq!(
            dp.ingress(&key(9), &ipv4(A, B, 0)),
            Ingress::Drop(DropReason::UnknownPeer)
        );
    }
    tokio::time::timeout(Duration::from_secs(1), dp.roster().refreshed())
        .await
        .expect("one wake");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), dp.roster().refreshed())
            .await
            .is_err(),
        "a flood must coalesce into one refresh"
    );
}

/// An accepted connection is proof of life before any datagram (the
/// founder-restart livelock fix, 68df8ff), but not proof of data; the newest
/// inbound connection per peer wins; a keepalive is liveness, never a packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_seeds_liveness_and_the_newest_inbound_wins() {
    let kb = iroh::SecretKey::from_bytes(&[32; 32]);
    let b = node(kb.clone(), B).await;
    let (b_id, b_sock) = (kb.public(), b.dp.endpoint().bound_sockets()[0]);
    let client = endpoint(Some(iroh::SecretKey::from_bytes(&[31; 32]))).await;
    let cid = client.id();
    let addr = iroh::EndpointAddr::from(b_id).with_ip_addr(b_sock);
    let c1 = client.connect(addr.clone(), VPN_ALPN).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.dp.inbound_connection(&cid).is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(b.dp.last_rx(&cid).is_some(), "accept seeds last_rx");
    assert!(
        b.dp.last_datagram(&cid).is_none(),
        "a handshake is not data"
    );
    let first =
        b.dp.inbound_connection(&cid)
            .expect("inbound registered")
            .stable_id();
    let _c2 = client.connect(addr, VPN_ALPN).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.dp.inbound_connection(&cid).map(|c| c.stable_id()) == Some(first)
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_ne!(
        b.dp.inbound_connection(&cid).map(|c| c.stable_id()),
        Some(first),
        "newest inbound wins"
    );
    // A keepalive refreshes liveness and proves data, and is never delivered.
    c1.send_datagram(bytes::Bytes::from_static(VPN_KEEPALIVE))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.dp.last_datagram(&cid).is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(b.dp.last_datagram(&cid).is_some());
    let mut b = b;
    assert!(
        b.delivered.try_recv().is_err(),
        "keepalive reached the device"
    );
}

/// Two peers that both send converge on one connection: the lower endpoint id
/// drops its own dial and uses the peer's inbound (3eac3de).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pair_converges_on_one_connection() {
    let (ka, kb) = (
        iroh::SecretKey::from_bytes(&[41; 32]),
        iroh::SecretKey::from_bytes(&[42; 32]),
    );
    let (ida, idb) = (ka.public(), kb.public());
    let mut a = node(ka, A).await;
    let mut b = node(kb, B).await;
    hop_net::remember_direct(ida, a.dp.endpoint().bound_sockets()[0]);
    hop_net::remember_direct(idb, b.dp.endpoint().bound_sockets()[0]);
    let mut t = RosterTable::default();
    t.insert("alice", A, ida, None);
    t.insert("bob", B, idb, None);
    a.dp.roster().replace(t.clone());
    b.dp.roster().replace(t);
    assert!(delivered_within(&a, &mut b, ipv4(A, B, 1), Duration::from_secs(10)).await);
    assert!(delivered_within(&b, &mut a, ipv4(B, A, 2), Duration::from_secs(10)).await);
    let (low, high, low_id, high_id) = if ida.as_bytes() < idb.as_bytes() {
        (&mut a, &mut b, ida, idb)
    } else {
        (&mut b, &mut a, idb, ida)
    };
    // Traffic from the lower side once more makes it pick the inbound and close its dial.
    let (lo_addr, hi_addr) = if low_id == ida { (A, B) } else { (B, A) };
    assert!(delivered_within(low, high, ipv4(lo_addr, hi_addr, 3), Duration::from_secs(5)).await);
    let deadline = Instant::now() + Duration::from_secs(5);
    while high
        .dp
        .inbound_connection(&low_id)
        .is_some_and(|c| c.close_reason().is_none())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        high.dp
            .inbound_connection(&low_id)
            .is_none_or(|c| c.close_reason().is_some()),
        "the lower id must drop its dial to the higher"
    );
    assert!(
        low.dp.inbound_connection(&high_id).is_some(),
        "the lower id keeps the higher's inbound"
    );
    // And traffic still flows both ways on the one connection left.
    assert!(delivered_within(low, high, ipv4(lo_addr, hi_addr, 4), Duration::from_secs(5)).await);
    assert!(delivered_within(high, low, ipv4(hi_addr, lo_addr, 5), Duration::from_secs(5)).await);
}

/// `refresh_routes` makes the egress loop re-read the accepted routes at once
/// (not at the next 15 s tick): new ones are installed, withdrawn ones removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_routes_applies_accepted_routes_at_once() {
    #[derive(Default)]
    struct Routes {
        accepted: std::sync::Mutex<Vec<(String, Route)>>,
        log: std::sync::Mutex<Vec<String>>,
    }
    struct Hooks(Arc<Routes>);
    impl VpnHooks for Hooks {
        fn accepted_routes(&self) -> BoxFuture<'_, Vec<(String, Route)>> {
            let v = self.0.accepted.lock().unwrap().clone();
            Box::pin(async move { v })
        }
        fn install_route(&self, cidr: &str, _dev: &str) {
            self.0.log.lock().unwrap().push(format!("+{cidr}"));
        }
        fn uninstall_route(&self, cidr: &str, _dev: &str) {
            self.0.log.lock().unwrap().push(format!("-{cidr}"));
        }
    }
    let routes = Arc::new(Routes::default());
    let dp = DataPlane::new(endpoint(None).await);
    dp.roster().set_local(Some(A));
    let (_inject, from_kernel) = mpsc::channel(16);
    let (to_kernel, _delivered) = mpsc::channel(16);
    dp.start(
        Arc::new(ChanDev {
            from_kernel: Mutex::new(from_kernel),
            to_kernel,
        }),
        Arc::new(Hooks(routes.clone())),
    );
    // The first tick of the 15 s interval fires at once; let it pass.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let gw = Route {
        endpoint: key(2),
        relay: None,
    };
    *routes.accepted.lock().unwrap() = vec![("192.168.77.0/24".into(), gw)];
    dp.refresh_routes();
    let log = |want: &[&str]| {
        let routes = routes.clone();
        let want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        async move {
            for _ in 0..20 {
                if *routes.log.lock().unwrap() == want {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        }
    };
    assert!(
        log(&["+192.168.77.0/24"]).await,
        "{:?}",
        routes.log.lock().unwrap()
    );
    routes.accepted.lock().unwrap().clear();
    dp.refresh_routes();
    assert!(
        log(&["+192.168.77.0/24", "-192.168.77.0/24"]).await,
        "{:?}",
        routes.log.lock().unwrap()
    );
}
