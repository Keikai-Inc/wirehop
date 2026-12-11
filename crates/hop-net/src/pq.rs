//! Post-quantum peer authentication (`ML-DSA-65` FIPS 204 + optional 256-bit
//! symmetric Warren PSK) bound to the QUIC TLS 1.3 exporter secret
//! (`export_keying_material`).
//!
//! Together with hybrid post-quantum key exchange (`X25519MLKEM768` via
//! [`crate::PqKexMode`]), this eliminates classical ECC (`Ed25519` / `X25519`)
//! as a single point of failure: even a total break of `Ed25519` cannot forge a
//! peer handshake, impersonate a node, or MITM a relayed session.

use std::fmt;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use iroh::PublicKey;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// ML-DSA-65 (FIPS 204) public key length in bytes.
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN;
/// ML-DSA-65 (FIPS 204) signature length in bytes.
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
/// Warren symmetric pre-shared key length in bytes (256 bits).
pub const WARREN_PSK_LEN: usize = 32;

/// TLS 1.3 exporter label for control-plane (`hop/*`) mutual PQ peer auth.
pub const PQ_AUTH_EXPORTER_LABEL: &[u8] = b"EXPORTER-wirehop-pq-auth-v1";
/// TLS 1.3 exporter label for VPN dataplane (`hop/vpn/1`) mutual PQ peer auth.
pub const PQ_VPN_EXPORTER_LABEL: &[u8] = b"EXPORTER-wirehop-vpn-pq-auth-v1";

/// FIPS 204 signing context string for WireHop handshake proofs.
const ML_DSA_HANDSHAKE_CTX: &[u8] = b"wirehop-pq-auth-v1";
/// FIPS 204 signing context string for signed netdoc entries.
pub const ML_DSA_NETDOC_CTX: &[u8] = b"wirehop-netdoc-pq-v1";

/// Maximum frame size for standalone VPN PQ handshake messages (16 KiB).
const MAX_VPN_PQ_FRAME: usize = 16 * 1024;
/// Wire tag for VPN PQ handshake frames.
const VPN_PQ_MAGIC: [u8; 4] = *b"HPQ1";

/// Post-quantum peer authentication policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqAuthMode {
    /// Fail-closed: require valid mutual `ML-DSA-65` TLS-exporter-bound proof
    /// (and valid Warren PSK MAC whenever a PSK is configured). Classical
    /// `Ed25519`-only peers are rejected. Default for all new hosts/warrens.
    #[default]
    PqRequired,
    /// Temporary migration mode for rolling fleet upgrades: accept PQ-verified
    /// peers and allow legacy classical-`Ed25519`-only peers with warnings.
    HybridMigrate,
}

impl PqAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PqRequired => "pq_required",
            Self::HybridMigrate => "hybrid_migrate",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pq_required" | "required" | "strict" => Some(Self::PqRequired),
            "hybrid_migrate" | "migrate" | "hybrid" => Some(Self::HybridMigrate),
            _ => None,
        }
    }

    /// Resolve policy override from `HOP_PQ_AUTH` env var if set.
    pub fn from_env_opt() -> Option<Self> {
        std::env::var("HOP_PQ_AUTH").ok().and_then(|v| Self::parse(&v))
    }
}

/// Constant-time equality over arbitrary byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k_block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Short human-readable fingerprint (first 16 hex chars of SHA-256) of an
/// ML-DSA-65 public key. Safe for logs, `hop status`, and `hop peers`.
pub fn ml_dsa_fingerprint(pk_bytes: &[u8]) -> String {
    let hash = Sha256::digest(pk_bytes);
    hex::encode(&hash[..8])
}

/// Validated FIPS 204 `ML-DSA-65` public key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaPublicKey {
    bytes: Vec<u8>,
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("fingerprint", &self.fingerprint())
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl MlDsaPublicKey {
    /// Parse and structurally validate raw FIPS 204 `ML-DSA-65` public key bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; ML_DSA_65_PK_LEN] = bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "invalid ML-DSA-65 public key length: got {} expected {}",
                bytes.len(),
                ML_DSA_65_PK_LEN
            )
        })?;
        // Validate encoding via FIPS 204 pkDecode.
        ml_dsa_65::PublicKey::try_from_bytes(arr)
            .map_err(|e| anyhow::anyhow!("invalid ML-DSA-65 public key: {e}"))?;
        Ok(Self {
            bytes: arr.to_vec(),
        })
    }

    /// Decode a base64url (no-pad) encoded `ML-DSA-65` public key.
    pub fn from_b64(encoded: &str) -> Result<Self> {
        let raw = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .context("invalid base64url ML-DSA-65 public key")?;
        Self::from_bytes(&raw)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn to_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.bytes)
    }

    pub fn fingerprint(&self) -> String {
        ml_dsa_fingerprint(&self.bytes)
    }

    /// Verify a FIPS 204 `ML-DSA-65` signature over `message` with `ctx`.
    pub fn verify(&self, message: &[u8], signature: &[u8], ctx: &[u8]) -> bool {
        let Ok(pk_arr): Result<[u8; ML_DSA_65_PK_LEN], _> = self.bytes.as_slice().try_into() else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; ML_DSA_65_SIG_LEN], _> = signature.try_into() else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        pk.verify(message, &sig_arr, ctx)
    }
}

/// FIPS 204 `ML-DSA-65` signing identity keypair, backed by a 32-byte seed.
///
/// The seed is zeroized on drop and NEVER printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsaKeypair {
    seed: [u8; 32],
    #[zeroize(skip)]
    pk_bytes: Vec<u8>,
}

impl fmt::Debug for MlDsaKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKeypair")
            .field("fingerprint", &self.fingerprint())
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl MlDsaKeypair {
    /// Generate a fresh `ML-DSA-65` keypair from the OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// Deterministically derive an `ML-DSA-65` keypair from a 32-byte seed
    /// (FIPS 204 Algorithm 6 `ML-DSA.KeyGen_internal`).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_bytes = pk.into_bytes().to_vec();
        drop(sk);
        Self { seed, pk_bytes }
    }

    /// Raw 32-byte seed (for 0600-protected persistence ONLY; never log).
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> MlDsaPublicKey {
        MlDsaPublicKey {
            bytes: self.pk_bytes.clone(),
        }
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    pub fn public_key_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(&self.pk_bytes)
    }

    pub fn fingerprint(&self) -> String {
        ml_dsa_fingerprint(&self.pk_bytes)
    }

    /// Sign `message` with FIPS 204 `ML-DSA-65` under context `ctx`.
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let (_pk, sk) = ml_dsa_65::KG::keygen_from_seed(&self.seed);
        let sig = sk
            .try_sign(message, ctx)
            .map_err(|e| anyhow::anyhow!("ML-DSA-65 signing failed: {e}"))?;
        Ok(sig.to_vec())
    }
}

/// Optional 256-bit symmetric Warren Pre-Shared Key (PSK).
///
/// Zeroized on drop and NEVER printed by `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WarrenPsk {
    key: [u8; WARREN_PSK_LEN],
}

impl fmt::Debug for WarrenPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WarrenPsk([REDACTED])")
    }
}

impl WarrenPsk {
    /// Generate a fresh random 256-bit Warren PSK.
    pub fn generate() -> Self {
        let mut key = [0u8; WARREN_PSK_LEN];
        rand::rng().fill_bytes(&mut key);
        Self { key }
    }

    pub fn from_bytes(key: [u8; WARREN_PSK_LEN]) -> Self {
        Self { key }
    }

    pub fn from_b64(encoded: &str) -> Result<Self> {
        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded.trim())
                .context("invalid base64url Warren PSK")?,
        );
        let key: [u8; WARREN_PSK_LEN] = raw.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "invalid Warren PSK length: got {} expected {}",
                raw.len(),
                WARREN_PSK_LEN
            )
        })?;
        Ok(Self { key })
    }

    pub fn to_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(URL_SAFE_NO_PAD.encode(self.key))
    }

    pub fn as_bytes(&self) -> &[u8; WARREN_PSK_LEN] {
        &self.key
    }

    /// Compute domain-separated HMAC-SHA256 tag under this Warren PSK.
    pub fn mac(&self, domain: &[u8], data: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(domain.len() + 1 + data.len());
        buf.extend_from_slice(domain);
        buf.push(0);
        buf.extend_from_slice(data);
        hmac_sha256(&self.key, &buf)
    }

    /// Constant-time verification of a Warren PSK MAC.
    pub fn verify_mac(&self, domain: &[u8], data: &[u8], presented: &[u8]) -> bool {
        let expected = self.mac(domain, data);
        ct_eq(&expected, presented)
    }
}

/// Direction of a handshake proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqRole {
    Client,
    Server,
}

/// Session-unique TLS 1.3 exporter secrets bound to a live QUIC connection.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PqChannelBinding {
    pub client_challenge: [u8; 32],
    pub server_challenge: [u8; 32],
}

impl fmt::Debug for PqChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PqChannelBinding([REDACTED])")
    }
}

/// Derive directional 32-byte PQ authentication challenges from a live QUIC
/// connection's TLS 1.3 exporter (`export_keying_material`).
pub fn export_channel_binding(
    conn: &Connection,
    label: &[u8],
    client_id: &PublicKey,
    server_id: &PublicKey,
    alpn: &[u8],
) -> Result<PqChannelBinding> {
    let mut ctx = Vec::with_capacity(32 + 32 + 2 + alpn.len());
    ctx.extend_from_slice(client_id.as_bytes());
    ctx.extend_from_slice(server_id.as_bytes());
    ctx.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    ctx.extend_from_slice(alpn);

    let mut out = Zeroizing::new([0u8; 64]);
    conn.export_keying_material(&mut *out, label, &ctx)
        .map_err(|_| anyhow::anyhow!("TLS 1.3 export_keying_material failed (handshake incomplete)"))?;

    let mut client_challenge = [0u8; 32];
    let mut server_challenge = [0u8; 32];
    client_challenge.copy_from_slice(&out[..32]);
    server_challenge.copy_from_slice(&out[32..]);
    Ok(PqChannelBinding {
        client_challenge,
        server_challenge,
    })
}

/// Wire payload carrying a peer's `ML-DSA-65` TLS-exporter-bound proof and
/// optional Warren PSK MAC.
#[derive(Clone, Serialize, Deserialize)]
pub struct PqProof {
    /// Raw FIPS 204 `ML-DSA-65` public key bytes (1952 bytes).
    pub ml_dsa_pub: Vec<u8>,
    /// FIPS 204 `ML-DSA-65` signature bytes (3309 bytes) over the bound transcript.
    pub signature: Vec<u8>,
    /// Optional 32-byte HMAC-SHA256 tag under the 256-bit Warren PSK.
    #[serde(default)]
    pub psk_mac: Option<[u8; 32]>,
}

impl fmt::Debug for PqProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqProof")
            .field("fingerprint", &ml_dsa_fingerprint(&self.ml_dsa_pub))
            .field("pk_len", &self.ml_dsa_pub.len())
            .field("sig_len", &self.signature.len())
            .field("has_psk_mac", &self.psk_mac.is_some())
            .finish()
    }
}

fn build_transcript(
    role: PqRole,
    binding: &PqChannelBinding,
    signer_id: &PublicKey,
    peer_id: &PublicKey,
    ml_dsa_pub: &[u8],
) -> Vec<u8> {
    let (tag, challenge) = match role {
        PqRole::Client => (b"wirehop-pq-auth-v1:client".as_slice(), &binding.client_challenge),
        PqRole::Server => (b"wirehop-pq-auth-v1:server".as_slice(), &binding.server_challenge),
    };
    let pk_hash = Sha256::digest(ml_dsa_pub);
    let mut msg = Vec::with_capacity(tag.len() + 32 + 32 + 32 + 32);
    msg.extend_from_slice(tag);
    msg.extend_from_slice(challenge);
    msg.extend_from_slice(signer_id.as_bytes());
    msg.extend_from_slice(peer_id.as_bytes());
    msg.extend_from_slice(&pk_hash);
    msg
}

/// Construct a TLS-exporter-bound `ML-DSA-65` (+ optional Warren PSK) proof.
pub fn build_proof(
    keypair: &MlDsaKeypair,
    psk: Option<&WarrenPsk>,
    role: PqRole,
    binding: &PqChannelBinding,
    signer_id: &PublicKey,
    peer_id: &PublicKey,
) -> Result<PqProof> {
    let ml_dsa_pub = keypair.public_key_bytes().to_vec();
    let transcript = build_transcript(role, binding, signer_id, peer_id, &ml_dsa_pub);
    let signature = keypair.sign(&transcript, ML_DSA_HANDSHAKE_CTX)?;
    let psk_mac = psk.map(|k| k.mac(b"wirehop-pq-psk-v1", &transcript));
    Ok(PqProof {
        ml_dsa_pub,
        signature,
        psk_mac,
    })
}

/// Verify a peer's TLS-exporter-bound `ML-DSA-65` (+ optional Warren PSK) proof.
///
/// - If `expected_pub` is `Some`, rejects any proof presenting a different ML-DSA-65 key.
/// - If `psk` is `Some`, requires a valid constant-time HMAC-SHA256 tag under `psk`.
/// - Returns the verified [`MlDsaPublicKey`] and whether a PSK MAC was verified.
pub fn verify_proof(
    proof: &PqProof,
    expected_pub: Option<&MlDsaPublicKey>,
    psk: Option<&WarrenPsk>,
    role: PqRole,
    binding: &PqChannelBinding,
    signer_id: &PublicKey,
    peer_id: &PublicKey,
) -> Result<(MlDsaPublicKey, bool)> {
    let pk = MlDsaPublicKey::from_bytes(&proof.ml_dsa_pub)?;
    if let Some(pinned) = expected_pub
        && !ct_eq(pk.as_bytes(), pinned.as_bytes())
    {
        bail!(
            "ML-DSA-65 public key mismatch for peer {} (expected {}, got {})",
            signer_id.fmt_short(),
            pinned.fingerprint(),
            pk.fingerprint()
        );
    }

    let transcript = build_transcript(role, binding, signer_id, peer_id, pk.as_bytes());
    if !pk.verify(&transcript, &proof.signature, ML_DSA_HANDSHAKE_CTX) {
        bail!(
            "ML-DSA-65 handshake proof verification failed for peer {} (invalid signature or cross-session replay)",
            signer_id.fmt_short()
        );
    }

    let psk_verified = match psk {
        Some(expected_psk) => {
            let Some(tag) = proof.psk_mac.as_ref() else {
                bail!(
                    "Warren PSK MAC missing from peer {} PQ handshake",
                    signer_id.fmt_short()
                );
            };
            if !expected_psk.verify_mac(b"wirehop-pq-psk-v1", &transcript, tag) {
                bail!(
                    "Warren PSK MAC verification failed for peer {}",
                    signer_id.fmt_short()
                );
            }
            true
        }
        None => false,
    };

    Ok((pk, psk_verified))
}

/// Summary of the cryptographic security negotiated on a connection.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PqSessionInfo {
    /// Negotiated TLS 1.3 key exchange group name (e.g. `"X25519MLKEM768"`).
    pub kex_group: String,
    /// True if the negotiated KEX group is post-quantum hybrid (`X25519MLKEM768` / ML-KEM).
    pub kex_is_pq: bool,
    /// True if mutual `ML-DSA-65` TLS-exporter-bound auth succeeded.
    pub pq_auth_verified: bool,
    /// True if a 256-bit Warren PSK MAC was also verified.
    pub psk_verified: bool,
    /// Fingerprint of the peer's verified `ML-DSA-65` public key, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_ml_dsa_fingerprint: Option<String>,
}

impl PqSessionInfo {
    /// Inspect KEX properties from a completed QUIC connection.
    pub fn from_connection(conn: &Connection) -> Self {
        let group = conn.negotiated_key_exchange_group();
        Self {
            kex_group: crate::kex_group_name(group),
            kex_is_pq: group.is_some_and(crate::is_pq_kex_group),
            pq_auth_verified: false,
            psk_verified: false,
            peer_ml_dsa_fingerprint: None,
        }
    }

    /// Human-readable label for PQ authentication status.
    pub fn auth_label(&self) -> &'static str {
        match (self.pq_auth_verified, self.psk_verified) {
            (true, true) => "ML-DSA-65 + PSK",
            (true, false) => "ML-DSA-65",
            (false, _) => "classical-Ed25519-only",
        }
    }
}

/// Write a standalone VPN PQ handshake proof frame onto a QUIC `SendStream`.
/// Format: `MAGIC (4B) || pk_len (u16 BE) || pk || sig_len (u16 BE) || sig || has_psk (u8) || [psk_mac (32B)]`.
pub async fn write_vpn_pq_proof(send: &mut SendStream, proof: &PqProof) -> Result<()> {
    let mut buf = Vec::with_capacity(
        4 + 2 + proof.ml_dsa_pub.len() + 2 + proof.signature.len() + 1 + 32,
    );
    buf.extend_from_slice(&VPN_PQ_MAGIC);
    let pk_len = u16::try_from(proof.ml_dsa_pub.len()).context("ML-DSA pub too large")?;
    let sig_len = u16::try_from(proof.signature.len()).context("ML-DSA sig too large")?;
    buf.extend_from_slice(&pk_len.to_be_bytes());
    buf.extend_from_slice(&proof.ml_dsa_pub);
    buf.extend_from_slice(&sig_len.to_be_bytes());
    buf.extend_from_slice(&proof.signature);
    match &proof.psk_mac {
        Some(tag) => {
            buf.push(1);
            buf.extend_from_slice(tag);
        }
        None => buf.push(0),
    }
    anyhow::ensure!(buf.len() <= MAX_VPN_PQ_FRAME, "VPN PQ frame too large");
    let frame_len = (buf.len() as u32).to_be_bytes();
    send.write_all(&frame_len).await.context("write VPN PQ frame len")?;
    send.write_all(&buf).await.context("write VPN PQ frame body")?;
    send.finish().context("finish VPN PQ send stream")?;
    Ok(())
}

/// Read a standalone VPN PQ handshake proof frame from a QUIC `RecvStream`.
pub async fn read_vpn_pq_proof(recv: &mut RecvStream) -> Result<PqProof> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .context("read VPN PQ frame length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    anyhow::ensure!(
        (4 + 2 + 2 + 1..=MAX_VPN_PQ_FRAME).contains(&len),
        "invalid VPN PQ frame length {len}"
    );
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .context("read VPN PQ frame body")?;
    if buf[..4] != VPN_PQ_MAGIC {
        bail!("invalid VPN PQ handshake magic");
    }
    let mut pos = 4;
    let pk_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    anyhow::ensure!(pos + pk_len + 2 <= buf.len(), "truncated ML-DSA pubkey in VPN PQ frame");
    let ml_dsa_pub = buf[pos..pos + pk_len].to_vec();
    pos += pk_len;

    let sig_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    anyhow::ensure!(pos + sig_len < buf.len(), "truncated ML-DSA sig in VPN PQ frame");
    let signature = buf[pos..pos + sig_len].to_vec();
    pos += sig_len;

    let has_psk = buf[pos];
    pos += 1;
    let psk_mac = match has_psk {
        0 => {
            anyhow::ensure!(pos == buf.len(), "trailing bytes in VPN PQ frame");
            None
        }
        1 => {
            anyhow::ensure!(pos + 32 == buf.len(), "invalid PSK MAC length in VPN PQ frame");
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&buf[pos..pos + 32]);
            Some(tag)
        }
        other => bail!("invalid PSK flag {other} in VPN PQ frame"),
    };

    Ok(PqProof {
        ml_dsa_pub,
        signature,
        psk_mac,
    })
}

/// Client-side mutual PQ handshake on a freshly dialed VPN (`hop/vpn/1`) connection.
pub async fn vpn_pq_handshake_client(
    conn: &Connection,
    local_id: &PublicKey,
    keypair: &MlDsaKeypair,
    expected_server_pub: Option<&MlDsaPublicKey>,
    psk: Option<&WarrenPsk>,
) -> Result<(MlDsaPublicKey, PqSessionInfo)> {
    let remote_id = conn.remote_id();
    let binding = export_channel_binding(conn, PQ_VPN_EXPORTER_LABEL, local_id, &remote_id, conn.alpn())?;
    let client_proof = build_proof(keypair, psk, PqRole::Client, &binding, local_id, &remote_id)?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("open VPN PQ auth bi-stream")?;
    write_vpn_pq_proof(&mut send, &client_proof).await?;
    let server_proof = read_vpn_pq_proof(&mut recv).await?;

    let (server_pk, psk_verified) = verify_proof(
        &server_proof,
        expected_server_pub,
        psk,
        PqRole::Server,
        &binding,
        &remote_id,
        local_id,
    )?;

    let mut info = PqSessionInfo::from_connection(conn);
    info.pq_auth_verified = true;
    info.psk_verified = psk_verified;
    info.peer_ml_dsa_fingerprint = Some(server_pk.fingerprint());
    Ok((server_pk, info))
}

/// Server-side mutual PQ handshake on an inbound VPN (`hop/vpn/1`) connection.
pub async fn vpn_pq_handshake_server(
    conn: &Connection,
    local_id: &PublicKey,
    keypair: &MlDsaKeypair,
    expected_client_pub: Option<&MlDsaPublicKey>,
    psk: Option<&WarrenPsk>,
) -> Result<(MlDsaPublicKey, PqSessionInfo)> {
    let remote_id = conn.remote_id();
    let binding = export_channel_binding(conn, PQ_VPN_EXPORTER_LABEL, &remote_id, local_id, conn.alpn())?;

    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .context("accept VPN PQ auth bi-stream (classical-only peer?)")?;
    let client_proof = read_vpn_pq_proof(&mut recv).await?;
    let (client_pk, psk_verified) = verify_proof(
        &client_proof,
        expected_client_pub,
        psk,
        PqRole::Client,
        &binding,
        &remote_id,
        local_id,
    )?;

    let server_proof = build_proof(keypair, psk, PqRole::Server, &binding, local_id, &remote_id)?;
    write_vpn_pq_proof(&mut send, &server_proof).await?;

    let mut info = PqSessionInfo::from_connection(conn);
    info.pq_auth_verified = true;
    info.psk_verified = psk_verified;
    info.peer_ml_dsa_fingerprint = Some(client_pk.fingerprint());
    Ok((client_pk, info))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndpointOptions, Relays, bind};
    use iroh::SecretKey;
    use std::time::Duration;

    #[test]
    fn ml_dsa_65_sign_verify_and_seed_determinism() {
        let kp = MlDsaKeypair::generate();
        let kp2 = MlDsaKeypair::from_seed(*kp.seed_bytes());
        assert_eq!(kp.public_key(), kp2.public_key());
        assert_eq!(kp.public_key_bytes().len(), ML_DSA_65_PK_LEN);

        let sig = kp.sign(b"hello pq world", ML_DSA_HANDSHAKE_CTX).unwrap();
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        assert!(kp.public_key().verify(b"hello pq world", &sig, ML_DSA_HANDSHAKE_CTX));
        assert!(!kp.public_key().verify(b"tampered", &sig, ML_DSA_HANDSHAKE_CTX));

        let other = MlDsaKeypair::generate();
        assert!(!other.public_key().verify(b"hello pq world", &sig, ML_DSA_HANDSHAKE_CTX));

        // Base64url round-trip
        let b64 = kp.public_key_b64();
        let parsed = MlDsaPublicKey::from_b64(&b64).unwrap();
        assert_eq!(parsed, kp.public_key());
    }

    #[test]
    fn warren_psk_mac_and_debug_redaction() {
        let psk = WarrenPsk::generate();
        let other = WarrenPsk::generate();
        let tag = psk.mac(b"wirehop-pq-psk-v1", b"transcript");
        assert!(psk.verify_mac(b"wirehop-pq-psk-v1", b"transcript", &tag));
        assert!(!other.verify_mac(b"wirehop-pq-psk-v1", b"transcript", &tag));
        assert!(!psk.verify_mac(b"wirehop-pq-psk-v1", b"other", &tag));

        // Zero secret leakage in Debug formatting
        let kp = MlDsaKeypair::generate();
        let seed_hex = hex::encode(kp.seed_bytes());
        let psk_hex = hex::encode(psk.as_bytes());
        let psk_b64 = psk.to_b64();
        let dbg_kp = format!("{kp:?}");
        let dbg_psk = format!("{psk:?}");
        assert!(!dbg_kp.contains(&seed_hex), "ML-DSA seed leaked in Debug");
        assert!(!dbg_psk.contains(&psk_hex), "PSK hex leaked in Debug");
        assert!(!dbg_psk.contains(&*psk_b64), "PSK b64 leaked in Debug");
        assert!(dbg_kp.contains("REDACTED"));
        assert!(dbg_psk.contains("REDACTED"));
    }

    #[tokio::test]
    async fn mutual_pq_proof_binds_to_tls_exporter_and_rejects_cross_session_replay() {
        const ALPN: &[u8] = b"hop-pq-test/1";
        let opts = |alpns| EndpointOptions {
            relays: Relays::Disabled,
            alpns,
            online_timeout: Duration::from_secs(1),
            local_discovery: false,
            ..Default::default()
        };
        let server_ep = bind(SecretKey::generate(), &opts(vec![ALPN.to_vec()])).await.unwrap();
        let client_ep = bind(SecretKey::generate(), &opts(vec![])).await.unwrap();
        let server_kp = MlDsaKeypair::generate();
        let client_kp = MlDsaKeypair::generate();
        let psk = WarrenPsk::generate();

        let server_addr = server_ep.addr();
        let server_id = server_ep.id();
        let client_id = client_ep.id();

        // Session 1: establish valid mutual PQ proof and capture it
        let server_kp_c = server_kp.clone();
        let client_pk_c = client_kp.public_key();
        let psk_c = psk.clone();
        let s1 = tokio::spawn(async move {
            let conn = server_ep.accept().await.unwrap().await.unwrap();
            let (pk, info) = vpn_pq_handshake_server(
                &conn,
                &server_id,
                &server_kp_c,
                Some(&client_pk_c),
                Some(&psk_c),
            )
            .await
            .unwrap();
            assert_eq!(pk, client_pk_c);
            assert!(info.kex_is_pq);
            assert_eq!(info.kex_group, "X25519MLKEM768");
            assert_eq!(info.auth_label(), "ML-DSA-65 + PSK");
            let binding1 = export_channel_binding(&conn, PQ_AUTH_EXPORTER_LABEL, &client_id, &server_id, ALPN).unwrap();
            // Keep server open for session 2
            let conn2 = server_ep.accept().await.unwrap().await.unwrap();
            let binding2 = export_channel_binding(&conn2, PQ_AUTH_EXPORTER_LABEL, &client_id, &server_id, ALPN).unwrap();
            conn.closed().await;
            conn2.closed().await;
            (binding1, binding2)
        });

        let c1 = client_ep.connect(server_addr.clone(), ALPN).await.unwrap();
        let (spk, cinfo) = vpn_pq_handshake_client(
            &c1,
            &client_id,
            &client_kp,
            Some(&server_kp.public_key()),
            Some(&psk),
        )
        .await
        .unwrap();
        assert_eq!(spk, server_kp.public_key());
        assert_eq!(cinfo.auth_label(), "ML-DSA-65 + PSK");

        // Build a valid client proof for Session 1
        let c_binding1 = export_channel_binding(&c1, PQ_AUTH_EXPORTER_LABEL, &client_id, &server_id, ALPN).unwrap();
        let proof_from_session_1 =
            build_proof(&client_kp, Some(&psk), PqRole::Client, &c_binding1, &client_id, &server_id)
                .unwrap();

        // Session 2: fresh QUIC connection between the exact same two peers
        let c2 = client_ep.connect(server_addr, ALPN).await.unwrap();
        c1.close(0u32.into(), b"done");
        c2.close(0u32.into(), b"done");

        let (s_binding1, s_binding2) = s1.await.unwrap();
        // Session 1 proof verifies on Session 1's exporter secret...
        assert!(verify_proof(
            &proof_from_session_1,
            Some(&client_kp.public_key()),
            Some(&psk),
            PqRole::Client,
            &s_binding1,
            &client_id,
            &server_id,
        )
        .is_ok());

        // ...but REPLAYING that exact proof onto Session 2 MUST FAIL!
        assert!(
            verify_proof(
                &proof_from_session_1,
                Some(&client_kp.public_key()),
                Some(&psk),
                PqRole::Client,
                &s_binding2,
                &client_id,
                &server_id,
            )
            .is_err(),
            "replaying an ML-DSA-65 proof across a different QUIC session MUST be rejected"
        );
    }
}
