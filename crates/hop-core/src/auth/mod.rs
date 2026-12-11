//! Connection authentication and peer authorization.

use anyhow::{Result, anyhow};
use iroh::PublicKey;

use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use crate::config::{PeerRole, PeersStore};
use crate::invite::PendingInvitesStore;
use crate::proto::{self, ClientMessage, HostMessage};
use iroh::endpoint::{RecvStream, SendStream};

/// Lock to prevent TOCTOU races when consuming invites.
/// Without this, two concurrent connections with the same invite token
/// could both pass verification before either removes the invite.
static INVITE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Per-remote-node budget for invite attempts. The invite path is the only
/// thing an unauthorized node can make this host do work for, so it is
/// metered before any store is touched: a burst of 5 attempts, refilling at 5
/// per minute, and a 60 s cool-off once spent ([`hop_invite::AttemptLimiter`]'s
/// defaults). Keyed by node id (the QUIC handshake already proved it).
type AuthLimiter = hop_invite::AttemptLimiter<PublicKey>;

static AUTH_LIMITER: LazyLock<Mutex<AuthLimiter>> = LazyLock::new(|| Mutex::new(AuthLimiter::default()));

/// Spend one invite attempt for `remote`. `false` means the attempt must be
/// refused without looking at the invite store.
pub fn auth_attempt_allowed(remote: &PublicKey) -> bool {
    let mut limiter = AUTH_LIMITER.lock().unwrap_or_else(|e| e.into_inner());
    limiter.allow(remote, Instant::now())
}

#[cfg(test)]
fn auth_attempt_allowed_at(limiter: &mut AuthLimiter, remote: &PublicKey, now: Instant) -> bool {
    limiter.allow(remote, now)
}

/// Tell the client how auth went. hop/4 clients get the full grant; older
/// clients get the one-bit answer they understand.
async fn send_auth_result(
    send: &mut SendStream,
    protocol_version: u8,
    authorized: bool,
    reason: Option<&str>,
    grant: Option<crate::invite::InviteGrant>,
) -> Result<()> {
    if protocol_version >= 4 {
        let g = grant.unwrap_or_default();
        proto::write_message(
            send,
            &HostMessage::AuthResultV2 {
                authorized,
                reason: reason.map(String::from),
                tier: g.tier,
                warren_ticket: g.warren_ticket,
                founder_author: g.founder_author,
                host_name: g.host_name,
            },
        )
        .await
    } else {
        proto::write_message(send, &HostMessage::AuthResult { authorized }).await
    }
}

/// Result of authenticating a connecting client.
pub enum AuthOutcome {
    /// Client is an already-authorized peer.
    Authorized {
        /// Unix username this peer is bound to (None = host's own user).
        username: Option<String>,
        /// Role of this peer.
        role: PeerRole,
        /// Sandbox restrictions for this peer.
        sandbox: crate::sandbox::SandboxPolicy,
    },
    /// Client was authorized via invite (newly added).
    InviteAccepted {
        /// Unix username from the invite (None = host's own user).
        username: Option<String>,
        /// Role assigned via the invite.
        role: PeerRole,
        /// Sandbox restrictions from the invite.
        sandbox: crate::sandbox::SandboxPolicy,
    },
    /// Client was rejected.
    Rejected,
}

/// Derive a short suffix that hints at a sandbox preset.
///
/// Compares the policy against known presets and falls back to flag-based
/// labels so that `hop peers` output is immediately informative.
pub fn sandbox_suffix(sandbox: &crate::sandbox::SandboxPolicy) -> &'static str {
    use crate::sandbox::SandboxPolicy;

    if *sandbox == SandboxPolicy::preset_monitor() {
        return "monitor";
    }
    if *sandbox == SandboxPolicy::preset_audit() {
        return "audit";
    }
    if *sandbox == SandboxPolicy::preset_deploy() {
        return "deploy";
    }

    // Fall back to flag-based labels
    if sandbox.read_only && sandbox.no_network {
        return "readonly";
    }
    if sandbox.read_only {
        return "readonly";
    }
    if !sandbox.allowed_commands.is_empty() {
        return "restricted";
    }
    ""
}

/// Build a human-friendly display name for a newly-authorized peer.
///
/// Priority:
/// 1. `{username}-{short_id}` when a username is bound
/// 2. `creator-{short_id}` for the Creator role
/// 3. `peer-{short_id}-{suffix}` when the sandbox matches a known preset
/// 4. `peer-{short_id}` as the default
pub fn generate_peer_display_name(
    short_id: &str,
    username: Option<&str>,
    role: &PeerRole,
    sandbox: &crate::sandbox::SandboxPolicy,
) -> String {
    if let Some(user) = username {
        return format!("{user}-{short_id}");
    }
    if *role == PeerRole::Creator {
        return format!("creator-{short_id}");
    }
    let suffix = sandbox_suffix(sandbox);
    if !suffix.is_empty() {
        return format!("peer-{short_id}-{suffix}");
    }
    format!("peer-{short_id}")
}

/// Record a rejected (unauthorized) connection attempt in the audit log.
fn record_unauthorized(remote_id: &PublicKey) {
    crate::audit::record(
        crate::audit::AuditEvent::new(
            crate::audit::AuditCategory::Connection,
            "connection.rejected",
            crate::audit::AuditOutcome::Deny,
        )
        .actor(remote_id.to_string())
        .detail("unauthorized"),
    );
}

/// Host-side: authenticate an incoming connection (legacy wrapper without PQ metadata).
pub async fn authenticate_client(
    send: &mut SendStream,
    recv: &mut RecvStream,
    remote_id: &PublicKey,
    config_dir: &Path,
    netdoc: Option<&crate::netdoc::NetDoc>,
    protocol_version: u8,
) -> Result<(AuthOutcome, Option<ClientMessage>)> {
    authenticate_client_with_pq(
        send,
        recv,
        remote_id,
        config_dir,
        netdoc,
        protocol_version,
        None,
        None,
        None,
    )
    .await
}

/// Host-side: authenticate an incoming connection with optional pre-verified
/// `ML-DSA-65` public key, optional already-read first message (when a legacy
/// classical peer connected under `pq_auth=hybrid_migrate`), and negotiated
/// [`crate::pq::PqSessionInfo`] for audit logging.
#[allow(clippy::too_many_arguments)]
pub async fn authenticate_client_with_pq(
    send: &mut SendStream,
    recv: &mut RecvStream,
    remote_id: &PublicKey,
    config_dir: &Path,
    netdoc: Option<&crate::netdoc::NetDoc>,
    protocol_version: u8,
    pq_verified_pub: Option<&crate::pq::MlDsaPublicKey>,
    pre_read_msg: Option<ClientMessage>,
    pq_session: Option<&crate::pq::PqSessionInfo>,
) -> Result<(AuthOutcome, Option<ClientMessage>)> {
    let peers = PeersStore::load(config_dir)?;
    let pq_audit_tag = pq_session
        .map(|s| format!("kex={} pq_auth={}", s.kex_group, s.auth_label()))
        .unwrap_or_default();

    // Read the first message from the client (or reuse the one already read by the PQ gate)
    let msg: ClientMessage = match pre_read_msg {
        Some(m) => m,
        None => proto::read_message(recv).await?,
    };

    match &msg {
        ClientMessage::AuthResponse { secret } => {
            // Meter first: an unauthorized node must not be able to make this
            // host hash anything at will.
            if !auth_attempt_allowed(remote_id) {
                send_auth_result(send, protocol_version, false, Some("too many attempts; try again in a minute"), None).await?;
                tracing::warn!("Invite attempt from {} rate-limited", remote_id.fmt_short());
                crate::audit::record(
                    crate::audit::AuditEvent::new(
                        crate::audit::AuditCategory::Connection,
                        "connection.rejected",
                        crate::audit::AuditOutcome::Deny,
                    )
                    .actor(remote_id.to_string())
                    .detail("invite attempts rate-limited"),
                );
                return Ok((AuthOutcome::Rejected, None));
            }
            // Invite flow: verify the secret.
            // Hold a lock to prevent TOCTOU races (two connections consuming the same invite).
            // The store lock also covers other processes and concurrent mints.
            let consumed = {
                let _guard = INVITE_LOCK
                    .lock()
                    .map_err(|e| anyhow!("invite lock poisoned: {e}"))?;
                PendingInvitesStore::update(config_dir, |invites| {
                    invites.prune_expired(15 * 60);
                    Ok(invites.try_consume(secret))
                })?
            };

            if let Some(consumed) = consumed {
                // Add to authorized peers. Re-read under the store lock: the
                // `peers` loaded when this connection arrived may be stale by now
                // (another member redeemed meanwhile), and saving it would drop
                // that member.
                let short_id = remote_id.fmt_short().to_string();
                let display_name = generate_peer_display_name(
                    &short_id,
                    consumed.username.as_deref(),
                    &consumed.role,
                    &consumed.sandbox,
                );
                let admitted = PeersStore::update(config_dir, |peers| {
                    peers.add_peer(
                        remote_id,
                        display_name,
                        consumed.username.clone(),
                        consumed.role.clone(),
                        consumed.sandbox.clone(),
                    );
                    // Record the named role (resolves to a RoleDefinition: reach +
                    // confinement). `None` → the peer is governed by the legacy tier.
                    let entry = peers.peers.iter_mut().find(|p| p.node_id == remote_id.to_string());
                    if let Some(p) = entry {
                        p.role_name = consumed.role_name.clone();
                        if let Some(pk) = pq_verified_pub {
                            p.ml_dsa_pub = Some(pk.to_b64());
                        }
                        Some(p.clone())
                    } else {
                        None
                    }
                })?;

                // Clear any stale revocation FIRST: a node that was removed and is
                // now redeeming a fresh invite must come back. The tombstone
                // outlives the local entry by design (it overrides peers.json in
                // the authorization order above), so without this the re-invited
                // peer lands in peers.json, reports "authorized", and is then
                // rejected on every single connection it opens.
                if let Some(nd) = netdoc
                    && nd.is_revoked(&remote_id.to_string()).await.unwrap_or(false)
                {
                    match nd.clear_revocation(&remote_id.to_string()).await {
                        Ok(()) => tracing::info!(
                            "Cleared revocation for {} — re-admitted by invite",
                            remote_id.fmt_short()
                        ),
                        // Keep going: peers.json still authorizes on a host whose
                        // doc write failed, and the next redemption retries.
                        Err(e) => tracing::warn!(
                            "netdoc: clearing revocation for {} failed: {e:#}",
                            remote_id.fmt_short()
                        ),
                    }
                }

                // Dual-write to the network document (best-effort) so the new
                // peer replicates to other nodes. `admit_peer` also allocates the
                // member's vIP (`peer/N.vip`, the addr→owner authority the data
                // plane resolves endpoints by — #3b). Never fail auth on a doc error.
                if let Some(nd) = netdoc
                    && let Some(entry) = admitted.as_ref()
                    && let Err(e) = nd.admit_peer(entry).await
                {
                    tracing::warn!("netdoc: failed to mirror invited peer: {e:#}");
                }

                // Tell the client it is authorized, and (hop/4) what the
                // invite grants: the warren ticket and founder anchor for
                // warren tiers, resolved now rather than embedded in the token.
                let grant = crate::invite::grant_for_tier(config_dir, consumed.tier);
                send_auth_result(send, protocol_version, true, None, Some(grant)).await?;
                tracing::info!(
                    "Invite accepted for peer {} (role: {:?}, tier: {})",
                    remote_id.fmt_short(),
                    consumed.role,
                    consumed.tier.as_str()
                );
                crate::audit::record(
                    crate::audit::AuditEvent::new(
                        crate::audit::AuditCategory::Membership,
                        "member.join",
                        crate::audit::AuditOutcome::Success,
                    )
                    .actor(remote_id.to_string())
                    .user_opt(consumed.username.as_deref())
                    .detail(if pq_audit_tag.is_empty() {
                        format!("role={:?} tier={} invite={}", consumed.role, consumed.tier.as_str(), consumed.id)
                    } else {
                        format!("role={:?} tier={} invite={} {}", consumed.role, consumed.tier.as_str(), consumed.id, pq_audit_tag)
                    }),
                );
                Ok((AuthOutcome::InviteAccepted { username: consumed.username, role: consumed.role, sandbox: consumed.sandbox }, None))
            } else {
                send_auth_result(send, protocol_version, false, Some("invite rejected (expired, already used, or unknown)"), None).await?;
                tracing::warn!("Invalid invite from peer {}", remote_id.fmt_short());
                crate::audit::record(
                    crate::audit::AuditEvent::new(
                        crate::audit::AuditCategory::Connection,
                        "connection.rejected",
                        crate::audit::AuditOutcome::Deny,
                    )
                    .actor(remote_id.to_string())
                    .detail("invalid invite"),
                );
                Ok((AuthOutcome::Rejected, None))
            }
        }
        ClientMessage::RequestShell
        | ClientMessage::RequestShellV2 { .. }
        | ClientMessage::RequestShellV3 { .. }
        | ClientMessage::RequestTransfer(_)
        | ClientMessage::RequestExec { .. }
        | ClientMessage::RequestExecV2 { .. }
        | ClientMessage::RequestTunnel { .. }
        | ClientMessage::AnnounceNetdocAuthor { .. }
        | ClientMessage::RequestAdmin(_)
        // A client agent pings a connection it just dialed to replace a
        // degraded one, before any session has used it. Rejecting that ping
        // closed every replacement, so the agent kept the bad path forever.
        | ClientMessage::Ping => {
            // Authorization order:
            //   0. An *explicit* doc revocation (tombstone) rejects even a
            //      locally-authorized peer. Revocation is an intentional admin
            //      action and must take effect on every host without first
            //      requiring the local peers.json entry to be deleted
            //      (security-audit M5). Doc errors/absence still fall through to
            //      the local allow, preserving the no-lockout property.
            //   1. peers.json authorizes -> allow (trusted local truth).
            //   2. otherwise consult the replicated doc: revoked -> reject;
            //      present -> allow (federated / inviter-offline peer); else reject.
            if let Some(nd) = netdoc
                && nd.is_revoked(&remote_id.to_string()).await.unwrap_or(false)
            {
                proto::write_message(send, &HostMessage::AuthResult { authorized: false }).await?;
                tracing::warn!(
                    "Peer {} rejected: revoked in network document (overrides local entry)",
                    remote_id.fmt_short()
                );
                crate::audit::record(
                    crate::audit::AuditEvent::new(
                        crate::audit::AuditCategory::Connection,
                        "connection.rejected",
                        crate::audit::AuditOutcome::Deny,
                    )
                    .actor(remote_id.to_string())
                    .detail("revoked in network document"),
                );
                return Ok((AuthOutcome::Rejected, None));
            }
            if peers.is_authorized(remote_id) {
                let username = peers.peer_username(remote_id).map(String::from);
                let role = peers.peer_role(remote_id);
                let sandbox = peers.peer_sandbox(remote_id);
                // Under the store lock, on a fresh read (see the redemption above).
                // Also pin the peer's verified ML-DSA-65 pubkey if not yet pinned
                // (e.g. a peer upgrading from hybrid_migrate to PQ).
                let pq_b64 = pq_verified_pub.map(|k| k.to_b64());
                PeersStore::update(config_dir, |peers| {
                    if let Some(b64) = pq_b64.as_ref()
                        && peers.peer_ml_dsa_pub(remote_id).is_none()
                    {
                        peers.set_peer_ml_dsa_pub(remote_id, b64.clone());
                    }
                    peers.update_last_seen(remote_id)
                })?;
                let mut ev = crate::audit::AuditEvent::new(
                    crate::audit::AuditCategory::Connection,
                    "connection.authorized",
                    crate::audit::AuditOutcome::Allow,
                )
                .actor(remote_id.to_string())
                .user_opt(username.as_deref());
                if !pq_audit_tag.is_empty() {
                    ev = ev.detail(pq_audit_tag.clone());
                }
                crate::audit::record(ev);
                Ok((AuthOutcome::Authorized { username, role, sandbox }, Some(msg)))
            } else if let Some(nd) = netdoc {
                let remote_hex = remote_id.to_string();
                if nd.is_revoked(&remote_hex).await.unwrap_or(false) {
                    proto::write_message(send, &HostMessage::AuthResult { authorized: false }).await?;
                    tracing::warn!("Revoked peer {} rejected (netdoc)", remote_id.fmt_short());
                    Ok((AuthOutcome::Rejected, None))
                } else if let Some(dp) = nd.get_peer(&remote_hex).await.ok().flatten() {
                    tracing::info!("Authorized peer {} via netdoc replica", remote_id.fmt_short());
                    let detail = if pq_audit_tag.is_empty() {
                        "via netdoc replica".to_string()
                    } else {
                        format!("via netdoc replica {pq_audit_tag}")
                    };
                    crate::audit::record(
                        crate::audit::AuditEvent::new(
                            crate::audit::AuditCategory::Connection,
                            "connection.authorized",
                            crate::audit::AuditOutcome::Allow,
                        )
                        .actor(remote_id.to_string())
                        .user_opt(dp.username.as_deref())
                        .detail(detail),
                    );
                    Ok((
                        AuthOutcome::Authorized {
                            username: dp.username,
                            role: dp.role,
                            sandbox: dp.sandbox,
                        },
                        Some(msg),
                    ))
                } else {
                    proto::write_message(send, &HostMessage::AuthResult { authorized: false }).await?;
                    tracing::warn!("Unauthorized peer {} rejected", remote_id.fmt_short());
                    record_unauthorized(remote_id);
                    Ok((AuthOutcome::Rejected, None))
                }
            } else {
                proto::write_message(send, &HostMessage::AuthResult { authorized: false })
                    .await?;
                tracing::warn!("Unauthorized peer {} rejected", remote_id.fmt_short());
                record_unauthorized(remote_id);
                Ok((AuthOutcome::Rejected, None))
            }
        }
        _ => {
            tracing::warn!(
                "Unexpected first message from {}: {:?}",
                remote_id.fmt_short(),
                msg
            );
            Ok((AuthOutcome::Rejected, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use crate::sandbox::SandboxPolicy;

    fn node(n: u8) -> PublicKey {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn limiter_allows_burst_then_bans_then_recovers() {
        let mut map = AuthLimiter::default();
        let t0 = Instant::now();
        let a = node(1);
        for _ in 0..5 {
            assert!(auth_attempt_allowed_at(&mut map, &a, t0));
        }
        assert!(!auth_attempt_allowed_at(&mut map, &a, t0));
        assert!(!auth_attempt_allowed_at(&mut map, &a, t0 + Duration::from_secs(30)));
        assert!(auth_attempt_allowed_at(&mut map, &a, t0 + Duration::from_secs(61)));
        assert!(!auth_attempt_allowed_at(&mut map, &a, t0 + Duration::from_secs(62)));
    }

    #[test]
    fn limiter_is_per_node() {
        let mut map = AuthLimiter::default();
        let t0 = Instant::now();
        let (a, b) = (node(1), node(2));
        for _ in 0..6 {
            auth_attempt_allowed_at(&mut map, &a, t0);
        }
        assert!(!auth_attempt_allowed_at(&mut map, &a, t0));
        assert!(auth_attempt_allowed_at(&mut map, &b, t0));
    }

    #[test]
    fn limiter_refills_over_time() {
        let mut map = AuthLimiter::default();
        let t0 = Instant::now();
        let a = node(3);
        for _ in 0..5 {
            assert!(auth_attempt_allowed_at(&mut map, &a, t0));
        }
        assert!(auth_attempt_allowed_at(&mut map, &a, t0 + Duration::from_secs(12)));
    }

    #[test]
    fn name_with_username() {
        let name = generate_peer_display_name("abc1", Some("alice"), &PeerRole::Peer, &SandboxPolicy::default());
        assert_eq!(name, "alice-abc1");
    }

    #[test]
    fn name_creator_no_username() {
        let name = generate_peer_display_name("abc1", None, &PeerRole::Creator, &SandboxPolicy::default());
        assert_eq!(name, "creator-abc1");
    }

    #[test]
    fn name_creator_with_username_prefers_username() {
        let name = generate_peer_display_name("abc1", Some("bob"), &PeerRole::Creator, &SandboxPolicy::default());
        assert_eq!(name, "bob-abc1");
    }

    #[test]
    fn name_peer_monitor_sandbox() {
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &SandboxPolicy::preset_monitor());
        assert_eq!(name, "peer-abc1-monitor");
    }

    #[test]
    fn name_peer_audit_sandbox() {
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &SandboxPolicy::preset_audit());
        assert_eq!(name, "peer-abc1-audit");
    }

    #[test]
    fn name_peer_deploy_sandbox() {
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &SandboxPolicy::preset_deploy());
        assert_eq!(name, "peer-abc1-deploy");
    }

    #[test]
    fn name_peer_readonly_sandbox() {
        let sandbox = SandboxPolicy {
            read_only: true,
            ..Default::default()
        };
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &sandbox);
        assert_eq!(name, "peer-abc1-readonly");
    }

    #[test]
    fn name_peer_restricted_sandbox() {
        let sandbox = SandboxPolicy {
            allowed_commands: vec!["ls".into(), "cat".into()],
            ..Default::default()
        };
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &sandbox);
        assert_eq!(name, "peer-abc1-restricted");
    }

    #[test]
    fn name_peer_default_sandbox() {
        let name = generate_peer_display_name("abc1", None, &PeerRole::Peer, &SandboxPolicy::default());
        assert_eq!(name, "peer-abc1");
    }

    #[test]
    fn sandbox_suffix_empty_for_default() {
        assert_eq!(sandbox_suffix(&SandboxPolicy::default()), "");
    }

    #[test]
    fn sandbox_suffix_known_presets() {
        assert_eq!(sandbox_suffix(&SandboxPolicy::preset_monitor()), "monitor");
        assert_eq!(sandbox_suffix(&SandboxPolicy::preset_audit()), "audit");
        assert_eq!(sandbox_suffix(&SandboxPolicy::preset_deploy()), "deploy");
    }
}
