//! Member-only BYO relay (`hop host --relay`).
//!
//! Spawns an in-process iroh relay (iroh-relay 1.7.0) that only warren MEMBERS
//! may use — the fix for the "open relay" problem — and enforces Relay Protocol
//! v3 (`serverside_url_bound`, `ProtocolVersion::at_least(V3)`) by default to
//! prevent cross-relay challenge signature replay (`GHSA-6c8f-xpqm-ff3v`).
//!
//! During a staged rolling fleet upgrade, operators may temporarily set
//! `HOP_RELAY_MIN_PROTOCOL_VERSION=v1` or `v2` before flipping back to `v3`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use iroh_relay::http::ProtocolVersion;
use iroh_relay::server::{Access, AccessControl, ClientRequest, RelayUrls};
use tokio::sync::RwLock;

/// Endpoints allowed to use the relay (warren members + self), refreshed from the
/// roster. An `RwLock` so a background task can swap the set as the roster changes.
pub type MemberSet = Arc<RwLock<HashSet<iroh::EndpointId>>>;

/// Default HTTP bind port for a BYO relay.
pub const DEFAULT_RELAY_PORT: u16 = 3340;

/// Access control policy admitting only endpoints present in `members`.
#[derive(Debug, Clone)]
pub struct MemberAccessControl {
    members: MemberSet,
}

impl MemberAccessControl {
    pub fn new(members: MemberSet) -> Self {
        Self { members }
    }

    pub async fn is_allowed(&self, endpoint_id: iroh::EndpointId) -> bool {
        self.members.read().await.contains(&endpoint_id)
    }
}

impl AccessControl for MemberAccessControl {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if self.is_allowed(request.endpoint_id()).await {
            Access::Allow
        } else {
            Access::Deny {
                reason: Some("not an authorized warren member".to_string()),
            }
        }
    }
}

/// Resolve the relay server's minimum accepted protocol version from
/// `HOP_RELAY_MIN_PROTOCOL_VERSION` (default: [`ProtocolVersion::V3`]).
pub fn relay_min_protocol_version() -> ProtocolVersion {
    hop_net::min_relay_protocol_version_from_env()
}

/// Build the set of relay URLs verified by Relay Protocol v3 (`serverside_url_bound`).
/// Includes any comma-separated URLs from `HOP_RELAY_PUBLIC_URLS` (plus `HOP_RELAY_URL`
/// if overridden) alongside `http://<local_addr>` for local/direct reachability.
pub fn build_relay_urls(local_addr: SocketAddr, extra_urls: &[iroh::RelayUrl]) -> Result<RelayUrls> {
    let mut urls: Vec<iroh::RelayUrl> = Vec::new();
    for u in extra_urls {
        urls.push(u.clone());
    }
    if let Ok(raw) = std::env::var("HOP_RELAY_PUBLIC_URLS") {
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(parsed) = part.parse::<iroh::RelayUrl>() {
                urls.push(parsed);
            } else {
                tracing::warn!("relay: ignoring invalid URL in HOP_RELAY_PUBLIC_URLS: {part:?}");
            }
        }
    }
    let local_url: iroh::RelayUrl = format!("http://{local_addr}")
        .parse()
        .context("format local relay URL")?;
    if !urls.contains(&local_url) {
        urls.push(local_url);
    }
    if local_addr.ip().is_unspecified() {
        let loopback_url: iroh::RelayUrl = format!("http://127.0.0.1:{}", local_addr.port())
            .parse()
            .context("format loopback relay URL")?;
        if !urls.contains(&loopback_url) {
            urls.push(loopback_url);
        }
    }
    RelayUrls::new(urls).map_err(|e| anyhow::anyhow!("invalid relay URLs: {e}"))
}

/// Spawn a member-only relay listening on `bind` enforcing Relay Protocol v3
/// (`HOP_RELAY_MIN_PROTOCOL_VERSION`, default `V3`) and URL-bound challenge
/// signatures (`serverside_url_bound`). Returns the running server — drop it to stop.
pub async fn spawn_member_relay(
    bind: SocketAddr,
    members: MemberSet,
) -> Result<iroh_relay::server::Server> {
    spawn_member_relay_with_options(bind, members, &[], relay_min_protocol_version()).await
}

/// Spawn a member-only relay with explicit public URLs and minimum protocol version.
pub async fn spawn_member_relay_with_options(
    bind: SocketAddr,
    members: MemberSet,
    extra_urls: &[iroh::RelayUrl],
    min_protocol_version: ProtocolVersion,
) -> Result<iroh_relay::server::Server> {
    use iroh_relay::server::{Limits, RelayConfig, Server, ServerConfig};

    let listener = std::net::TcpListener::bind(bind)
        .with_context(|| format!("bind member relay on {bind}"))?;
    listener
        .set_nonblocking(true)
        .context("set member relay listener nonblocking")?;
    let local_addr = listener.local_addr().context("relay local_addr")?;
    let relay_urls = build_relay_urls(local_addr, extra_urls)?;

    let mut relay = RelayConfig::from_http_listener(listener)?;
    relay.tls = None;
    relay.limits = Limits::default();
    relay.key_cache_capacity = None;
    relay.access = Arc::new(MemberAccessControl::new(members));
    relay.min_protocol_version = min_protocol_version;
    relay.relay_urls = Some(relay_urls);

    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    config.quic = None;

    let server = Server::spawn(config).await?;
    tracing::info!(
        "relay: member-only BYO relay listening on http://{local_addr} (min_protocol_version={min_protocol_version:?})"
    );
    Ok(server)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gate admits warren members and denies strangers — the "open relay" fix,
    /// proven deterministically without standing up a live relay.
    #[tokio::test]
    async fn member_gating_admits_members_denies_strangers() {
        let member = iroh::SecretKey::generate().public();
        let stranger = iroh::SecretKey::generate().public();
        let members: MemberSet = Arc::new(RwLock::new(HashSet::from([member])));

        let access = MemberAccessControl::new(members);
        assert!(
            access.is_allowed(member).await,
            "a warren member must be admitted to the BYO relay"
        );
        assert!(
            !access.is_allowed(stranger).await,
            "a non-member must be denied by the BYO relay (the open-relay fix)"
        );
    }
}
