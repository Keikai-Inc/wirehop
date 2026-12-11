//! Post-quantum identity persistence, policy resolution, control-plane mutual
//! `ML-DSA-65` (+ optional 256-bit Warren PSK) authentication bound to the
//! QUIC TLS 1.3 exporter secret, and secret-scrubbing utilities.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use iroh::PublicKey;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use hop_net::PqKexMode;
pub use hop_net::pq::{
    ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, ML_DSA_NETDOC_CTX, MlDsaKeypair, MlDsaPublicKey,
    PQ_AUTH_EXPORTER_LABEL, PQ_VPN_EXPORTER_LABEL, PqAuthMode, PqChannelBinding, PqProof, PqRole,
    PqSessionInfo, WARREN_PSK_LEN, WarrenPsk, build_proof, ct_eq, export_channel_binding,
    hmac_sha256, ml_dsa_fingerprint, verify_proof, vpn_pq_handshake_client,
    vpn_pq_handshake_server,
};

use crate::config::{HostConfig, write_secret_file};
use crate::proto::{self, ClientMessage, HostMessage};

/// Persisted `ML-DSA-65` identity file (`identity_pq.json`, mode 0600).
/// Stores only the 32-byte FIPS 204 seed (base64url) + public key fingerprint.
#[derive(Serialize, Deserialize)]
struct PqIdentityFile {
    algorithm: String,
    seed: String,
    fingerprint: String,
}

impl std::fmt::Debug for PqIdentityFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqIdentityFile")
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

/// Timeout for the control-plane mutual PQ authentication round trip.
pub const PQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Load or generate this node's `ML-DSA-65` (FIPS 204) keypair in `config_dir/identity_pq.json`
/// with strict `0600` file permissions. Zero key material is ever logged.
pub fn load_or_generate_ml_dsa_identity(config_dir: &Path) -> Result<MlDsaKeypair> {
    let path = config_dir.join("identity_pq.json");
    if path.exists() {
        enforce_secret_perms(&path);
        let data = Zeroizing::new(
            std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?,
        );
        let file: PqIdentityFile =
            serde_json::from_str(&data).context("Failed to parse identity_pq.json")?;
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(file.seed.trim())
                .context("Invalid base64url seed in identity_pq.json")?,
        );
        let seed: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid ML-DSA-65 seed length in identity_pq.json"))?;
        return Ok(MlDsaKeypair::from_seed(seed));
    }

    let kp = MlDsaKeypair::generate();
    let file = PqIdentityFile {
        algorithm: "ml-dsa-65".to_string(),
        seed: URL_SAFE_NO_PAD.encode(kp.seed_bytes()),
        fingerprint: kp.fingerprint(),
    };
    let json = Zeroizing::new(serde_json::to_string_pretty(&file)?);
    write_secret_file(&path, &json)?;
    tracing::info!(
        "Generated ML-DSA-65 (FIPS 204) post-quantum identity (fingerprint: {})",
        kp.fingerprint()
    );
    Ok(kp)
}

/// Read-only load of this node's `ML-DSA-65` keypair if it exists.
pub fn load_ml_dsa_identity(config_dir: &Path) -> Result<Option<MlDsaKeypair>> {
    let path = config_dir.join("identity_pq.json");
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(load_or_generate_ml_dsa_identity(config_dir)?))
}

/// Load optional 256-bit symmetric Warren PSK from `HOP_WARREN_PSK` env var or
/// `config_dir/warren_psk.key` (mode `0600`).
pub fn load_warren_psk(config_dir: &Path) -> Result<Option<WarrenPsk>> {
    if let Ok(raw) = std::env::var("HOP_WARREN_PSK") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some(WarrenPsk::from_b64(trimmed)?));
        }
    }
    let path = config_dir.join("warren_psk.key");
    if !path.exists() {
        return Ok(None);
    }
    enforce_secret_perms(&path);
    let data = Zeroizing::new(
        std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.display()))?,
    );
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(WarrenPsk::from_b64(trimmed)?))
}

/// Persist a 256-bit symmetric Warren PSK to `config_dir/warren_psk.key` (`0600`).
pub fn save_warren_psk(config_dir: &Path, psk: &WarrenPsk) -> Result<()> {
    let path = config_dir.join("warren_psk.key");
    let encoded = psk.to_b64();
    write_secret_file(&path, &encoded)
}

fn enforce_secret_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Ok(meta) = std::fs::metadata(path) {
            let owned_by_us = meta.uid() == unsafe { libc::geteuid() };
            if owned_by_us && meta.mode() & 0o077 != 0 {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Effective `pq_auth` policy: `HOP_PQ_AUTH` env var > `host_config.json` > `PqRequired`.
pub fn effective_pq_auth_mode(config_dir: &Path) -> PqAuthMode {
    if let Some(env_mode) = PqAuthMode::from_env_opt() {
        return env_mode;
    }
    HostConfig::load(config_dir)
        .ok()
        .and_then(|c| PqAuthMode::parse(&c.pq_auth))
        .unwrap_or(PqAuthMode::PqRequired)
}

/// Effective `pq_kex` policy: `HOP_PQ_KEX` env var > `host_config.json` > `PqRequired`.
pub fn effective_pq_kex_mode(config_dir: &Path) -> PqKexMode {
    if let Some(env_mode) = PqKexMode::from_env_opt() {
        return env_mode;
    }
    HostConfig::load(config_dir)
        .ok()
        .and_then(|c| PqKexMode::parse(&c.pq_kex))
        .unwrap_or(PqKexMode::PqRequired)
}

/// Outcome of the host-side PQ authentication gate on stream 0 of an incoming connection.
#[derive(Debug)]
pub enum ServerPqOutcome {
    /// Mutual `ML-DSA-65` (+ optional Warren PSK) TLS-exporter-bound auth succeeded.
    /// The PQ bi-stream has been completed; the caller should accept the next bi-stream
    /// for application auth / session dispatch.
    Verified {
        client_ml_dsa_pub: MlDsaPublicKey,
        session_info: PqSessionInfo,
    },
    /// Peer did not speak `PqAuthHello` (classical `Ed25519`-only), permitted ONLY
    /// under `PqAuthMode::HybridMigrate` when the peer has no pinned `ML-DSA-65` key.
    /// `first_msg` is the already-read application message on the SAME bi-stream.
    LegacyClassical {
        first_msg: Box<ClientMessage>,
        session_info: PqSessionInfo,
    },
    /// Rejected (fail-closed under `pq_required`, invalid/replayed proof, key mismatch,
    /// missing/wrong PSK, or KEX downgrade).
    Rejected { reason: String },
}

/// Client-side control-plane mutual PQ authentication over a freshly dialed QUIC
/// connection. Opens bi-stream 0, sends `ClientMessage::PqAuthHello`, verifies
/// `HostMessage::PqAuthServerHello` against the live connection's TLS 1.3 exporter
/// secret, optional pinned `expected_server_pub`, and optional Warren PSK.
pub async fn client_pq_handshake(
    conn: &Connection,
    local_id: &PublicKey,
    config_dir: &Path,
    expected_server_pub: Option<&MlDsaPublicKey>,
) -> Result<(MlDsaPublicKey, PqSessionInfo)> {
    let kex_mode = effective_pq_kex_mode(config_dir);
    let mut info = PqSessionInfo::from_connection(conn);
    if kex_mode == PqKexMode::PqRequired && !info.kex_is_pq {
        bail!(
            "PQ key exchange required (pq_kex=pq_required), but connection negotiated classical group {}",
            info.kex_group
        );
    }

    let keypair = load_or_generate_ml_dsa_identity(config_dir)?;
    let psk = load_warren_psk(config_dir)?;
    let remote_id = conn.remote_id();

    let binding = export_channel_binding(
        conn,
        PQ_AUTH_EXPORTER_LABEL,
        local_id,
        &remote_id,
        conn.alpn(),
    )?;
    let client_proof = build_proof(
        &keypair,
        psk.as_ref(),
        PqRole::Client,
        &binding,
        local_id,
        &remote_id,
    )?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("open control-plane PQ auth bi-stream")?;
    proto::write_message(&mut send, &ClientMessage::PqAuthHello(client_proof))
        .await
        .context("send PqAuthHello")?;
    let _ = send.finish();

    let reply: HostMessage = tokio::time::timeout(
        PQ_HANDSHAKE_TIMEOUT,
        proto::read_message(&mut recv),
    )
    .await
    .context("timed out waiting for host PqAuthServerHello")??;

    let server_proof = match reply {
        HostMessage::PqAuthServerHello(proof) => proof,
        HostMessage::AuthResult { authorized: false } => {
            bail!("host rejected PQ authentication handshake");
        }
        HostMessage::AuthResultV2 {
            authorized: false,
            reason,
            ..
        } => {
            bail!(
                "host rejected PQ authentication handshake: {}",
                reason.unwrap_or_else(|| "rejected".into())
            );
        }
        other => bail!("unexpected host response during PQ auth handshake: {other:?}"),
    };

    let (server_pk, psk_verified) = verify_proof(
        &server_proof,
        expected_server_pub,
        psk.as_ref(),
        PqRole::Server,
        &binding,
        &remote_id,
        local_id,
    )?;

    info.pq_auth_verified = true;
    info.psk_verified = psk_verified;
    info.peer_ml_dsa_fingerprint = Some(server_pk.fingerprint());
    Ok((server_pk, info))
}

/// Host-side control-plane mutual PQ authentication gate.
///
/// Inspects the first message received on the first bi-stream of `conn`:
/// - Enforces `pq_kex` policy (`X25519MLKEM768` under `pq_required`).
/// - If `ClientMessage::PqAuthHello`, verifies the peer's `ML-DSA-65` TLS-exporter-bound
///   proof (+ Warren PSK MAC if configured) and sends `HostMessage::PqAuthServerHello`.
/// - If any other message (classical `Ed25519`-only peer):
///   - Under `PqAuthMode::PqRequired` (default): **rejects** and closes!
///   - Under `PqAuthMode::HybridMigrate`: allows ONLY if `expected_client_pub` is `None`
///     (an already-PQ-enrolled peer cannot be silently downgraded!), emitting a loud warning.
pub async fn server_pq_handshake(
    conn: &Connection,
    local_id: &PublicKey,
    config_dir: &Path,
    expected_client_pub: Option<&MlDsaPublicKey>,
    send: &mut SendStream,
    first_msg: ClientMessage,
) -> Result<ServerPqOutcome> {
    let kex_mode = effective_pq_kex_mode(config_dir);
    let auth_mode = effective_pq_auth_mode(config_dir);
    let mut info = PqSessionInfo::from_connection(conn);
    let remote_id = conn.remote_id();

    if kex_mode == PqKexMode::PqRequired && !info.kex_is_pq {
        let reason = format!(
            "classical KEX {} rejected under pq_kex=pq_required",
            info.kex_group
        );
        let _ = proto::write_message(send, &HostMessage::AuthResult { authorized: false }).await;
        return Ok(ServerPqOutcome::Rejected { reason });
    }

    match first_msg {
        ClientMessage::PqAuthHello(client_proof) => {
            let keypair = load_or_generate_ml_dsa_identity(config_dir)?;
            let psk = load_warren_psk(config_dir)?;
            let binding = export_channel_binding(
                conn,
                PQ_AUTH_EXPORTER_LABEL,
                &remote_id,
                local_id,
                conn.alpn(),
            )?;

            let (client_pk, psk_verified) = match verify_proof(
                &client_proof,
                expected_client_pub,
                psk.as_ref(),
                PqRole::Client,
                &binding,
                &remote_id,
                local_id,
            ) {
                Ok(v) => v,
                Err(e) => {
                    let reason = format!("{e:#}");
                    let _ = proto::write_message(
                        send,
                        &HostMessage::AuthResult { authorized: false },
                    )
                    .await;
                    return Ok(ServerPqOutcome::Rejected { reason });
                }
            };

            let server_proof = build_proof(
                &keypair,
                psk.as_ref(),
                PqRole::Server,
                &binding,
                local_id,
                &remote_id,
            )?;
            proto::write_message(send, &HostMessage::PqAuthServerHello(server_proof)).await?;
            let _ = send.finish();

            info.pq_auth_verified = true;
            info.psk_verified = psk_verified;
            info.peer_ml_dsa_fingerprint = Some(client_pk.fingerprint());
            Ok(ServerPqOutcome::Verified {
                client_ml_dsa_pub: client_pk,
                session_info: info,
            })
        }
        other => {
            if auth_mode == PqAuthMode::HybridMigrate && expected_client_pub.is_none() {
                tracing::warn!(
                    "Peer {} connected with classical Ed25519-only auth (kex={}); permitted ONLY under pq_auth=hybrid_migrate",
                    remote_id.fmt_short(),
                    info.kex_group
                );
                Ok(ServerPqOutcome::LegacyClassical {
                    first_msg: Box::new(other),
                    session_info: info,
                })
            } else {
                let reason = if expected_client_pub.is_some() {
                    "PQ downgrade rejected: peer has pinned ML-DSA-65 key".to_string()
                } else {
                    "classical Ed25519-only peer rejected under pq_auth=pq_required".to_string()
                };
                let _ = proto::write_message(send, &HostMessage::AuthResult { authorized: false })
                    .await;
                Ok(ServerPqOutcome::Rejected { reason })
            }
        }
    }
}

/// Read the first message on an accepted stream and run [`server_pq_handshake`].
pub async fn accept_and_verify_pq(
    conn: &Connection,
    local_id: &PublicKey,
    config_dir: &Path,
    expected_client_pub: Option<&MlDsaPublicKey>,
    send: &mut SendStream,
    recv: &mut RecvStream,
) -> Result<ServerPqOutcome> {
    let first_msg: ClientMessage = proto::read_message(recv).await?;
    server_pq_handshake(conn, local_id, config_dir, expected_client_pub, send, first_msg).await
}

/// Scrub secret material (proxy credentials, bearer/API tokens, private keys, PSKs)
/// from arbitrary diagnostic strings before writing to logs or audit records.
pub fn scrub_secrets(input: &str) -> String {
    let mut out = input.to_string();
    // Redact Proxy-Authorization / Authorization header values
    for header in ["Proxy-Authorization:", "proxy-authorization:", "Authorization:", "authorization:"] {
        while let Some(idx) = out.find(header) {
            let after = idx + header.len();
            let end = out[after..]
                .find(['\r', '\n', ',', ';', '"', '\''])
                .map(|o| after + o)
                .unwrap_or(out.len());
            if out[after..end].trim() == "[REDACTED]" {
                break;
            }
            out.replace_range(after..end, " [REDACTED]");
        }
    }
    // Redact embedded userinfo credentials in http(s)://user:pass@host URLs
    for scheme in ["http://", "https://", "socks5://", "socks5h://"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(scheme) {
            let start = search_from + rel + scheme.len();
            let rest = &out[start..];
            let authority_end = rest
                .find(['/', ' ', '\t', '\r', '\n', '"', '\''])
                .unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if let Some(at_pos) = authority.rfind('@') {
                out.replace_range(start..start + at_pos, "[REDACTED]");
                search_from = start + "[REDACTED]".len() + 1;
            } else {
                search_from = start + authority_end;
            }
        }
    }
    // Redact HOP_WARREN_PSK=..., secret_key=..., ml_dsa_seed=... key-value pairs
    for key in ["HOP_WARREN_PSK=", "warren_psk=", "secret_key=", "ml_dsa_seed="] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(key) {
            let start = search_from + rel + key.len();
            let rest = &out[start..];
            let end = rest
                .find([' ', '\t', '\r', '\n', ',', ';', '"', '\''])
                .map(|o| start + o)
                .unwrap_or(out.len());
            if out[start..end].trim() != "[REDACTED]" {
                out.replace_range(start..end, "[REDACTED]");
            }
            search_from = start + "[REDACTED]".len();
        }
    }
    // Redact Anthropic / OAuth bearer tokens (`sk-ant-...`)
    {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find("sk-ant-") {
            let start = search_from + rel;
            let rest = &out[start..];
            let end = rest
                .find([' ', '\t', '\r', '\n', ',', ';', '"', '\'', ']', ')'])
                .map(|o| start + o)
                .unwrap_or(out.len());
            out.replace_range(start..end, "[REDACTED]");
            search_from = start + "[REDACTED]".len();
        }
    }
    out
}

/// Signed netdoc entry envelope: wraps a JSON payload with an `ML-DSA-65`
/// signature over `domain || key || payload_bytes`, allowing verifiers to
/// prove post-quantum authorship even if classical `Ed25519` is broken.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqSignedEnvelope {
    /// Raw JSON payload string.
    pub payload: String,
    /// Signer's `ML-DSA-65` public key (base64url).
    pub ml_dsa_pub: String,
    /// `ML-DSA-65` signature (base64url) over `key || 0x00 || payload`.
    pub signature: String,
}

impl PqSignedEnvelope {
    pub fn sign(keypair: &MlDsaKeypair, doc_key: &[u8], payload: String) -> Result<Self> {
        let mut msg = Vec::with_capacity(doc_key.len() + 1 + payload.len());
        msg.extend_from_slice(doc_key);
        msg.push(0);
        msg.extend_from_slice(payload.as_bytes());
        let sig = keypair.sign(&msg, ML_DSA_NETDOC_CTX)?;
        Ok(Self {
            payload,
            ml_dsa_pub: keypair.public_key_b64(),
            signature: URL_SAFE_NO_PAD.encode(sig),
        })
    }

    pub fn verify(&self, doc_key: &[u8], expected_pub: Option<&MlDsaPublicKey>) -> Result<MlDsaPublicKey> {
        let pk = MlDsaPublicKey::from_b64(&self.ml_dsa_pub)?;
        if let Some(pinned) = expected_pub
            && !ct_eq(pk.as_bytes(), pinned.as_bytes())
        {
            bail!("netdoc PQ envelope signer mismatch");
        }
        let sig = URL_SAFE_NO_PAD
            .decode(self.signature.trim())
            .context("invalid base64url netdoc PQ signature")?;
        let mut msg = Vec::with_capacity(doc_key.len() + 1 + self.payload.len());
        msg.extend_from_slice(doc_key);
        msg.push(0);
        msg.extend_from_slice(self.payload.as_bytes());
        if !pk.verify(&msg, &sig, ML_DSA_NETDOC_CTX) {
            bail!("invalid ML-DSA-65 signature on netdoc entry");
        }
        Ok(pk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_pq_persists_with_0600_and_reloads_identically() {
        let dir = tempfile::tempdir().unwrap();
        let kp1 = load_or_generate_ml_dsa_identity(dir.path()).unwrap();
        let kp2 = load_or_generate_ml_dsa_identity(dir.path()).unwrap();
        assert_eq!(kp1.public_key(), kp2.public_key());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("identity_pq.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "identity_pq.json must be 0600");
        }
    }

    #[test]
    fn warren_psk_persists_with_0600_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let psk = WarrenPsk::generate();
        save_warren_psk(dir.path(), &psk).unwrap();
        let loaded = load_warren_psk(dir.path()).unwrap().unwrap();
        assert!(ct_eq(psk.as_bytes(), loaded.as_bytes()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("warren_psk.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "warren_psk.key must be 0600");
        }
    }

    #[test]
    fn scrub_secrets_removes_proxy_credentials_and_auth_headers() {
        let raw = "dialing via http://alice:s3cr3tPass!@proxy.internal:8080 with Proxy-Authorization: Basic YWxpY2U6czNjcjN0\nnext line";
        let scrubbed = scrub_secrets(raw);
        assert!(!scrubbed.contains("s3cr3tPass!"));
        assert!(!scrubbed.contains("YWxpY2U6czNjcjN0"));
        assert!(scrubbed.contains("http://[REDACTED]@proxy.internal:8080"));
        assert!(scrubbed.contains("Proxy-Authorization: [REDACTED]"));
    }

    #[test]
    fn signed_netdoc_envelope_verifies_and_rejects_tampering() {
        let kp = MlDsaKeypair::generate();
        let env = PqSignedEnvelope::sign(&kp, b"peer/abc", r#"{"node_id":"abc"}"#.into()).unwrap();
        assert_eq!(env.verify(b"peer/abc", Some(&kp.public_key())).unwrap(), kp.public_key());
        assert!(env.verify(b"peer/other", Some(&kp.public_key())).is_err());
        let other = MlDsaKeypair::generate();
        assert!(env.verify(b"peer/abc", Some(&other.public_key())).is_err());
    }
}
