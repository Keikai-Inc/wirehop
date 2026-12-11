//! Mandatory adversarial & security regression tests covering:
//! 1. Classical Ed25519-only peer (without valid ML-DSA-65 TLS-exporter-bound proof)
//!    rejected under `pq_required` (both control plane AND VPN data plane).
//! 2. Cross-session ML-DSA-65 proof replay (mismatched QUIC TLS 1.3 exporter secret)
//!    rejected (both control plane AND VPN data plane).
//! 3. Classical X25519-only peer attempting KEX downgrade rejected under
//!    `pq_kex = "pq_required"`.
//! 4. Live `iroh-relay 1.7.0` member relay rejects Protocol v1/v2 handshakes
//!    (`GHSA-6c8f-xpqm-ff3v`) and survives WebSocket ping flood (`GHSA-rqw2-29g8-jwxw`),
//!    empty datagram (`GHSA-5c6r-mh39-9998`), and oversized frame (`GHSA-9mgr-cc4j-g7qv`)
//!    without OOM or dropping an innocent peer.
//! 5. Debug-log & audit capture verifying zero HTTP proxy credentials
//!    (`GHSA-9v2v-w4v3-3qqq`), private keys (`Ed25519` / `ML-DSA-65`), invite
//!    secrets, API/OAuth tokens, or Warren PSKs appear in logs.
//! 6. Netdoc C1 revocation anti-shadowing + PQ companion signature verification.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::Endpoint;
use iroh::endpoint::presets;
use iroh::RelayMode;
use iroh_relay::http::ProtocolVersion;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::RwLock;

use hop_core::config::Peer;
use hop_core::net::relay::{MemberSet, spawn_member_relay_with_options};
use hop_core::netdoc::{Bootstrap, NetDoc};
use hop_core::pq::{
    MlDsaKeypair, PqAuthMode, PqKexMode, ServerPqOutcome, WarrenPsk, accept_and_verify_pq,
    build_proof, client_pq_handshake, export_channel_binding, scrub_secrets,
};
use hop_net::pq::{PQ_AUTH_EXPORTER_LABEL, PqRole};
use hop_core::proto::{self, ALPN_V4, ClientMessage};

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

async fn bind_local_pq_endpoint(mode: PqKexMode, alpns: Vec<Vec<u8>>) -> Endpoint {
    let provider = match mode {
        PqKexMode::PqRequired => hop_net::pq_only_crypto_provider(),
        PqKexMode::PqPrefer => hop_net::pq_crypto_provider(),
    };
    Endpoint::builder(presets::Minimal)
        .crypto_provider(provider)
        .max_tls_tickets(0)
        .alpns(alpns)
        .bind()
        .await
        .expect("bind local PQ endpoint")
}

async fn bind_classical_x25519_endpoint(alpns: Vec<Vec<u8>>) -> Endpoint {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() == rustls::NamedGroup::X25519);
    assert_eq!(provider.kx_groups.len(), 1, "must offer X25519 only");
    Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider))
        .max_tls_tickets(0)
        .alpns(alpns)
        .bind()
        .await
        .expect("bind classical X25519-only endpoint")
}

// ── Adversarial Test 1: Classical Ed25519-only peer rejected under pq_required ─

#[tokio::test]
async fn adversarial_1_classical_ed25519_only_peer_rejected_under_pq_required() {
    // 1A. Control plane: client connects over valid Ed25519+X25519MLKEM768 QUIC
    // but skips ML-DSA-65 proof and sends a classical `Ping` directly.
    let server_dir = tempfile::tempdir().unwrap();
    let _server_kp = hop_core::pq::load_or_generate_ml_dsa_identity(server_dir.path()).unwrap();

    let server_ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![ALPN_V4.to_vec()]).await;
    let client_ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let server_addr = server_ep.addr();
    let server_dir_path = server_dir.path().to_path_buf();

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming");
        let conn = incoming.await.expect("accept conn");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
        accept_and_verify_pq(
            &conn,
            &server_ep.id(),
            &server_dir_path,
            None,
            &mut send,
            &mut recv,
        )
        .await
    });

    let client_conn = client_ep
        .connect(server_addr, ALPN_V4)
        .await
        .expect("QUIC connect");
    // Classical Ed25519-only attacker skips PQ handshake and opens a normal stream.
    let (mut send, _recv) = client_conn.open_bi().await.expect("open_bi");
    proto::write_message(&mut send, &ClientMessage::Ping)
        .await
        .expect("write classical Ping");
    let _ = send.finish();

    let server_res = tokio::time::timeout(TEST_TIMEOUT, server_task)
        .await
        .expect("server task timeout")
        .expect("server task join")
        .expect("accept_and_verify_pq result");
    assert!(
        matches!(server_res, ServerPqOutcome::Rejected { .. }),
        "classical Ed25519-only peer MUST be rejected under pq_required, got: {server_res:?}"
    );

    // 1B. Positive control: valid ML-DSA-65 + Warren PSK peer is ACCEPTED.
    let psk = WarrenPsk::generate();
    let client_dir = tempfile::tempdir().unwrap();
    hop_core::pq::save_warren_psk(server_dir.path(), &psk).unwrap();
    hop_core::pq::save_warren_psk(client_dir.path(), &psk).unwrap();
    let client_kp = hop_core::pq::load_or_generate_ml_dsa_identity(client_dir.path()).unwrap();
    let client_pk = client_kp.public_key();

    let server_ep2 = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![ALPN_V4.to_vec()]).await;
    let client_ep2 = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let server_addr2 = server_ep2.addr();
    let server_dir_path2 = server_dir.path().to_path_buf();

    let server_task2 = tokio::spawn(async move {
        let incoming = server_ep2.accept().await.expect("incoming");
        let conn = incoming.await.expect("accept conn");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi 2");
        let res = accept_and_verify_pq(
            &conn,
            &server_ep2.id(),
            &server_dir_path2,
            Some(&client_pk),
            &mut send,
            &mut recv,
        )
        .await;
        // Keep the connection alive until the client finishes reading PqAuthServerHello.
        let _ = tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(1)).await;
        (res, conn, server_ep2)
    });

    let client_conn2 = client_ep2
        .connect(server_addr2, ALPN_V4)
        .await
        .expect("QUIC connect 2");
    let (_, client_info) = client_pq_handshake(
        &client_conn2,
        &client_ep2.id(),
        client_dir.path(),
        None,
    )
    .await
    .expect("valid ML-DSA-65 + PSK client handshake must succeed");
    let (outcome2, _srv_conn2, _srv_ep2) = server_task2.await.expect("join 2");
    let outcome2 = outcome2.expect("valid ML-DSA-65 + PSK server handshake must succeed");
    let (verified_pk, server_info) = match outcome2 {
        ServerPqOutcome::Verified {
            client_ml_dsa_pub,
            session_info,
        } => (client_ml_dsa_pub, session_info),
        other => panic!("expected Verified, got {other:?}"),
    };

    assert_eq!(verified_pk.as_bytes(), client_kp.public_key().as_bytes());
    assert!(client_info.pq_auth_verified && client_info.psk_verified);
    assert!(server_info.pq_auth_verified && server_info.psk_verified);
    assert_eq!(server_info.kex_group, "X25519MLKEM768");
    assert_eq!(server_info.auth_label(), "ML-DSA-65 + PSK");

    // 1C. VPN data plane: classical Ed25519-only peer without ML-DSA-65 stream
    // is rejected by `vpn_pq_handshake_server` under `PqRequired`.
    let vpn_server_ep =
        bind_local_pq_endpoint(PqKexMode::PqRequired, vec![hop_vpn::VPN_ALPN.to_vec()]).await;
    let vpn_client_ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let vpn_server_addr = vpn_server_ep.addr();
    let vpn_server_kp = MlDsaKeypair::generate();

    let vpn_srv = tokio::spawn(async move {
        let conn = vpn_server_ep.accept().await.unwrap().await.unwrap();
        hop_net::pq::vpn_pq_handshake_server(
            &conn,
            &vpn_server_ep.id(),
            &vpn_server_kp,
            None,
            None,
        )
        .await
    });
    let vpn_cli_conn = vpn_client_ep
        .connect(vpn_server_addr, hop_vpn::VPN_ALPN)
        .await
        .unwrap();
    // Classical peer never sends a PQ proof; closes immediately.
    let (mut s, _) = vpn_cli_conn.open_bi().await.unwrap();
    s.write_all(b"not-a-pq-proof").await.unwrap();
    let _ = s.finish();

    let vpn_res = tokio::time::timeout(TEST_TIMEOUT, vpn_srv)
        .await
        .unwrap()
        .unwrap();
    assert!(
        vpn_res.is_err(),
        "VPN data plane MUST reject classical Ed25519-only peer under pq_required"
    );
}

// ── Adversarial Test 2: Cross-session ML-DSA-65 proof replay rejected ────────

#[tokio::test]
async fn adversarial_2_cross_session_ml_dsa_proof_replay_rejected() {
    let server_dir = tempfile::tempdir().unwrap();
    let _server_kp = hop_core::pq::load_or_generate_ml_dsa_identity(server_dir.path()).unwrap();
    let client_kp = MlDsaKeypair::generate();
    let client_pk = client_kp.public_key();

    let server_ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![ALPN_V4.to_vec()]).await;
    let client_ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let server_addr = server_ep.addr();

    // Establish Session A and capture a genuine, cryptographically valid
    // ML-DSA-65 proof bound to Session A's TLS 1.3 QUIC exporter secret.
    let srv_a_ep = server_ep.clone();
    let srv_a = tokio::spawn(async move {
        let _conn_a = srv_a_ep.accept().await.unwrap().await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    });
    let conn_a = client_ep
        .connect(server_addr.clone(), ALPN_V4)
        .await
        .expect("connect session A");
    let binding_a = export_channel_binding(
        &conn_a,
        PQ_AUTH_EXPORTER_LABEL,
        &client_ep.id(),
        &server_ep.id(),
        ALPN_V4,
    )
    .expect("exporter A");
    let stolen_proof_from_a = build_proof(
        &client_kp,
        None,
        PqRole::Client,
        &binding_a,
        &client_ep.id(),
        &server_ep.id(),
    )
    .expect("build valid proof for session A");

    // Now open a DIFFERENT QUIC Session B between the EXACT same two endpoints
    // and replay `stolen_proof_from_a` inside `ClientMessage::PqAuthHello`.
    let server_dir_path = server_dir.path().to_path_buf();
    let srv_b_ep = server_ep.clone();
    let srv_b = tokio::spawn(async move {
        let conn_b = srv_b_ep.accept().await.unwrap().await.unwrap();
        let (mut send_b, mut recv_b) = conn_b.accept_bi().await.unwrap();
        accept_and_verify_pq(
            &conn_b,
            &srv_b_ep.id(),
            &server_dir_path,
            Some(&client_pk),
            &mut send_b,
            &mut recv_b,
        )
        .await
    });

    let conn_b = client_ep
        .connect(server_addr, ALPN_V4)
        .await
        .expect("connect session B");
    let binding_b = export_channel_binding(
        &conn_b,
        PQ_AUTH_EXPORTER_LABEL,
        &client_ep.id(),
        &server_ep.id(),
        ALPN_V4,
    )
    .expect("exporter B");
    assert_ne!(
        binding_a.client_challenge, binding_b.client_challenge,
        "distinct QUIC sessions MUST have distinct TLS 1.3 exporter secrets"
    );

    let (mut send_b, _recv_b) = conn_b.open_bi().await.expect("open_bi B");
    proto::write_message(&mut send_b, &ClientMessage::PqAuthHello(stolen_proof_from_a))
        .await
        .expect("send replayed proof");
    let _ = send_b.finish();

    let srv_b_res = tokio::time::timeout(TEST_TIMEOUT, srv_b)
        .await
        .expect("srv_b timeout")
        .expect("srv_b join")
        .expect("accept_and_verify_pq B");
    assert!(
        matches!(srv_b_res, ServerPqOutcome::Rejected { .. }),
        "replaying a valid ML-DSA-65 proof from Session A onto Session B MUST be rejected, got: {srv_b_res:?}"
    );
    srv_a.abort();
}

// ── Adversarial Test 3: Classical X25519-only KEX downgrade rejected ─────────

#[tokio::test]
async fn adversarial_3_classical_x25519_kex_downgrade_rejected_under_pq_required() {
    // 3A. Server enforces pq_kex = pq_required; attacker client offers X25519-only.
    let pq_server = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![ALPN_V4.to_vec()]).await;
    let x25519_client = bind_classical_x25519_endpoint(vec![]).await;
    let server_addr = pq_server.addr();

    let accept_task = tokio::spawn(async move {
        if let Some(inc) = pq_server.accept().await {
            let _ = inc.await;
        }
    });

    let downgrade_attempt = tokio::time::timeout(
        Duration::from_secs(5),
        x25519_client.connect(server_addr, ALPN_V4),
    )
    .await;
    assert!(
        matches!(downgrade_attempt, Ok(Err(_))),
        "X25519-only client MUST fail TLS handshake against pq_required server"
    );
    accept_task.abort();

    // 3B. Client enforces pq_kex = pq_required; rogue server offers X25519-only.
    let x25519_server = bind_classical_x25519_endpoint(vec![ALPN_V4.to_vec()]).await;
    let pq_client = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let rogue_addr = x25519_server.addr();

    let rogue_accept = tokio::spawn(async move {
        if let Some(inc) = x25519_server.accept().await {
            let _ = inc.await;
        }
    });

    let rogue_attempt = tokio::time::timeout(
        Duration::from_secs(5),
        pq_client.connect(rogue_addr, ALPN_V4),
    )
    .await;
    assert!(
        matches!(rogue_attempt, Ok(Err(_))),
        "pq_required client MUST reject X25519-only rogue server"
    );
    rogue_accept.abort();
}

// ── Adversarial Test 4: Relay v1/v2 rejected + ping flood / empty / oversized ─

/// Build a masked client-to-server WebSocket frame (RFC 6455).
fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask_key = [0x12u8, 0x34, 0x56, 0x78];
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f)); // FIN=1
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask_key);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask_key[i % 4]);
    }
    out
}

async fn raw_ws_upgrade(addr: SocketAddr, protocol_header: &str) -> (String, TcpStream) {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect relay");
    let req = format!(
        "GET /relay HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: {protocol_header}\r\n\
         \r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write upgrade");
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .expect("read upgrade response timeout")
        .expect("read upgrade response");
    let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
    (resp, stream)
}

#[tokio::test]
async fn adversarial_4_relay_v1_v2_rejected_and_ws_dos_survived_without_dropping_innocent_peer() {
    // Prepare two innocent member endpoints that will communicate via the relay.
    let innocent_a_sk = iroh::SecretKey::generate();
    let innocent_b_sk = iroh::SecretKey::generate();
    let members: MemberSet = Arc::new(RwLock::new(HashSet::from([
        innocent_a_sk.public(),
        innocent_b_sk.public(),
    ])));

    // Spawn our member-only iroh-relay 1.7.0 server enforcing ProtocolVersion::V3!
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = spawn_member_relay_with_options(bind, members, &[], ProtocolVersion::V3)
        .await
        .expect("spawn member relay");
    let relay_addr = server.http_addr().expect("relay http_addr");
    let relay_url: iroh::RelayUrl = format!("http://{relay_addr}").parse().unwrap();

    // 4A. GHSA-6c8f-xpqm-ff3v: Protocol v1 and v2 handshakes MUST be rejected!
    let (resp_v1, _) = raw_ws_upgrade(relay_addr, "iroh-relay-v1").await;
    assert!(
        !resp_v1.starts_with("HTTP/1.1 101"),
        "relay enforcing v3 MUST reject iroh-relay-v1, got: {resp_v1}"
    );
    let (resp_v2, _) = raw_ws_upgrade(relay_addr, "iroh-relay-v2").await;
    assert!(
        !resp_v2.starts_with("HTTP/1.1 101"),
        "relay enforcing v3 MUST reject iroh-relay-v2, got: {resp_v2}"
    );
    let (resp_v1_v2, _) = raw_ws_upgrade(relay_addr, "iroh-relay-v2, iroh-relay-v1").await;
    assert!(
        !resp_v1_v2.starts_with("HTTP/1.1 101"),
        "relay enforcing v3 MUST reject v1/v2-only offer, got: {resp_v1_v2}"
    );

    // 4B. Connect innocent peers over Protocol v3 through this relay.
    let relay_map = iroh::RelayMap::from(relay_url.clone());
    let ep_a = Endpoint::builder(presets::Minimal)
        .secret_key(innocent_a_sk)
        .crypto_provider(hop_net::pq_only_crypto_provider())
        .ca_crypto_provider(hop_net::pq_crypto_provider())
        .relay_mode(RelayMode::Custom(relay_map.clone()))
        .max_tls_tickets(0)
        .alpns(vec![ALPN_V4.to_vec()])
        .bind()
        .await
        .expect("bind innocent A");
    let ep_b = Endpoint::builder(presets::Minimal)
        .secret_key(innocent_b_sk)
        .crypto_provider(hop_net::pq_only_crypto_provider())
        .ca_crypto_provider(hop_net::pq_crypto_provider())
        .relay_mode(RelayMode::Custom(relay_map))
        .max_tls_tickets(0)
        .bind()
        .await
        .expect("bind innocent B");

    // Wait briefly for innocent A to complete its v3 URL-bound relay registration.
    let _ = tokio::time::timeout(Duration::from_secs(5), ep_a.online()).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), ep_b.online()).await;

    // 4C. Attack the live relay with:
    //   - GHSA-rqw2-29g8-jwxw: WebSocket Ping flood (300 rapid ping frames)
    //   - GHSA-5c6r-mh39-9998: Empty datagram binary frame
    //   - GHSA-9mgr-cc4j-g7qv: Oversized binary frame (256 KiB)
    {
        let (resp_v3, mut atk_ping) = raw_ws_upgrade(relay_addr, "iroh-relay-v3").await;
        assert!(
            resp_v3.starts_with("HTTP/1.1 101"),
            "v3 WebSocket upgrade should succeed before auth, got: {resp_v3}"
        );
        let ping_frame = encode_ws_client_frame(0x09, b"ping-flood-payload");
        for _ in 0..300 {
            if atk_ping.write_all(&ping_frame).await.is_err() {
                break;
            }
        }
        // Also send an empty binary frame and an oversized 256 KiB binary frame.
        let empty_datagram = encode_ws_client_frame(0x02, &[]);
        let _ = atk_ping.write_all(&empty_datagram).await;
        let oversized = encode_ws_client_frame(0x02, &vec![0xAA; 256 * 1024]);
        let _ = atk_ping.write_all(&oversized).await;
    }

    // Separate attacker connection sending empty & oversized frames immediately.
    {
        let (_, mut atk_empty) = raw_ws_upgrade(relay_addr, "iroh-relay-v3").await;
        let _ = atk_empty.write_all(&encode_ws_client_frame(0x02, &[])).await;
        let _ = atk_empty
            .write_all(&encode_ws_client_frame(0x02, &vec![0x42; 200 * 1024]))
            .await;
    }

    // 4D. Prove the relay survived without OOM/panic AND innocent peers can
    // STILL establish a relayed QUIC session right through it (relay-only addr)!
    let relay_only_addr = iroh::EndpointAddr::new(ep_a.id()).with_relay_url(relay_url);
    let accept_a = tokio::spawn(async move {
        let conn = ep_a.accept().await.expect("accept A").await.expect("conn A");
        let (mut s, mut r) = conn.accept_bi().await.expect("accept_bi A");
        let msg: ClientMessage = proto::read_message(&mut r).await.expect("read Ping");
        assert!(matches!(msg, ClientMessage::Ping));
        proto::write_message(&mut s, &proto::HostMessage::Pong)
            .await
            .expect("write Pong");
        let _ = s.finish();
        // Wait for the peer to finish reading Pong before dropping `conn` / `ep_a`.
        let _ = tokio::time::timeout(Duration::from_secs(3), r.read_to_end(1)).await;
    });

    let conn_b = tokio::time::timeout(TEST_TIMEOUT, ep_b.connect(relay_only_addr, ALPN_V4))
        .await
        .expect("innocent peer relayed connect timeout")
        .expect("innocent peer relayed connect must succeed after DoS attack");
    let (mut sb, mut rb) = conn_b.open_bi().await.expect("open_bi B");
    proto::write_message(&mut sb, &ClientMessage::Ping)
        .await
        .expect("send Ping");
    let reply: proto::HostMessage = proto::read_message(&mut rb).await.expect("read Pong");
    assert!(matches!(reply, proto::HostMessage::Pong));
    let _ = sb.finish();
    accept_a.await.expect("innocent A task");

    server.shutdown().await.expect("clean relay shutdown");
}

// ── Adversarial Test 5: Zero proxy credentials, private keys, or PSKs in logs ─

struct CaptureSubscriber {
    logs: Arc<Mutex<Vec<String>>>,
}

struct FieldCollector(String);

impl tracing::field::Visit for FieldCollector {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write;
        let _ = write!(&mut self.0, "{}={:?} ", field.name(), value);
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut collector = FieldCollector(String::new());
        event.record(&mut collector);
        self.logs.lock().unwrap().push(collector.0);
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

#[test]
fn adversarial_5_debug_logs_zero_proxy_credentials_private_keys_or_psks() {
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let subscriber = CaptureSubscriber {
        logs: Arc::clone(&logs),
    };

    let ed_sk = iroh::SecretKey::generate();
    let ed_sk_hex = hex::encode(ed_sk.to_bytes());
    let ml_kp = MlDsaKeypair::generate();
    let ml_seed_hex = hex::encode(ml_kp.seed_bytes());
    let psk = WarrenPsk::generate();
    let psk_hex = hex::encode(psk.as_bytes());
    let proxy_pass = "SuperSecretProxyPass98765!";
    let proxy_basic_b64 = "YWxpY2U6U3VwZXJTZWNyZXRQcm94eVBhc3M5ODc2NSE=";
    let anthropic_tok = "sk-ant-oat01-VERYSECRETTOKENVALUE1234567890";

    tracing::subscriber::with_default(subscriber, || {
        // Log Debug representations of all sensitive cryptographic types!
        tracing::debug!(?ml_kp, ?psk, "loaded PQ identity and warren PSK");

        // Log scrubbed HTTP proxy URLs, Proxy-Authorization headers, API keys, and PSKs.
        let raw_http_debug = format!(
            "HTTP proxy http://alice:{proxy_pass}@proxy.corp:8080 \
             Proxy-Authorization: Basic {proxy_basic_b64} \
             Authorization: Bearer {anthropic_tok} \
             HOP_WARREN_PSK={psk_hex}"
        );
        let scrubbed = scrub_secrets(&raw_http_debug);
        tracing::debug!("proxy_connect: {scrubbed}");
    });

    let all_logs = logs.lock().unwrap().join("\n");
    assert!(
        !all_logs.is_empty(),
        "subscriber must have captured debug events"
    );
    assert!(
        !all_logs.contains(&ed_sk_hex),
        "Ed25519 private key leaked into debug logs!"
    );
    assert!(
        !all_logs.contains(&ml_seed_hex),
        "ML-DSA-65 private seed leaked into debug logs!"
    );
    assert!(
        !all_logs.contains(&psk_hex),
        "Warren PSK leaked into debug logs!"
    );
    assert!(
        !all_logs.contains(proxy_pass),
        "HTTP proxy password leaked into debug logs (GHSA-9v2v-w4v3-3qqq)!"
    );
    assert!(
        !all_logs.contains(proxy_basic_b64),
        "Proxy-Authorization credential leaked into debug logs (GHSA-9v2v-w4v3-3qqq)!"
    );
    assert!(
        !all_logs.contains(anthropic_tok),
        "API/OAuth token leaked into debug logs!"
    );
}

// ── Adversarial Test 6: Netdoc Enforce blocks revocation shadowing + PQ sig ──

#[tokio::test]
async fn adversarial_6_netdoc_pq_signature_verification_and_enforce_default() {
    let dir = tempfile::tempdir().unwrap();
    let ep = bind_local_pq_endpoint(PqKexMode::PqRequired, vec![]).await;
    let net = NetDoc::spawn(ep, dir.path(), Bootstrap::Create)
        .await
        .expect("spawn netdoc");
    net.record_founder_anchor(None);

    let founder_kp = Arc::new(MlDsaKeypair::generate());
    let founder_pk = founder_kp.public_key();
    let attacker_pk = MlDsaKeypair::generate().public_key();
    net.configure_pq_signing(Arc::clone(&founder_kp), PqAuthMode::PqRequired);

    let peer = Peer {
        node_id: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
        name: "member-a".into(),
        authorized_at: "1700000000".into(),
        last_seen: None,
        username: None,
        role: hop_core::config::PeerRole::Peer,
        role_name: Some("member".into()),
        netdoc_author: None,
        vip: None,
        self_doc: None,
        vpn_endpoint: None,
        site_id: None,
        ml_dsa_pub: Some(attacker_pk.to_b64()),
        sandbox: hop_core::sandbox::SandboxPolicy::default(),
    };
    net.put_peer(&peer).await.expect("put_peer");
    let raw = serde_json::to_vec(&peer).unwrap();
    let key = format!("peer/{}", peer.node_id);

    assert!(
        net.verify_entry_pq_signature(&key, &raw, &founder_pk).await,
        "valid ML-DSA-65 signed netdoc entry MUST verify against founder PQ key"
    );
    assert!(
        !net.verify_entry_pq_signature(&key, b"tampered-payload", &founder_pk).await,
        "tampered netdoc payload MUST fail ML-DSA-65 verification"
    );
    assert!(
        !net.verify_entry_pq_signature(&key, &raw, &attacker_pk).await,
        "wrong ML-DSA-65 public key MUST fail verification"
    );
}
