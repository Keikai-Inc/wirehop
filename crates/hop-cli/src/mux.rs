//! Client-side connection multiplexer IPC protocol and helpers.
//!
//! Provides the IPC protocol for communicating with the hop agent process,
//! and helpers for auto-starting the agent and connecting to remote hosts
//! through it.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use hop_core::config::KnownHostsStore;
use hop_core::invite;
use hop_core::proto::{self, ClientMessage, HostMessage};

/// Client → Agent: request to connect to a host.
#[derive(Debug, Serialize, Deserialize)]
pub struct MuxConnect {
    /// Target host's PublicKey (32 bytes).
    pub host_id: [u8; 32],
    /// Optional relay URL hint for first connection to this host.
    pub relay_url: Option<String>,
    /// Evict any pooled connection to this host before connecting. Set by the
    /// reconnect paths: after an abnormal disconnect the pooled connection may be
    /// half-open (dead path, but `close_reason()` not yet set), and reusing it
    /// would land the reconnect on the same dead path → another 75s read-deadline
    /// → an endless reconnect loop. Forcing a fresh dial closes that window
    /// without waiting for the ~90s relay-health flush. `#[serde(default)]` keeps
    /// the wire format compatible with older agents/clients.
    #[serde(default)]
    pub evict_first: bool,
}

/// Agent → Client: connection result.
#[derive(Debug, Serialize, Deserialize)]
pub enum MuxResult {
    /// Connection ready — bi-stream open, start sending hop protocol messages.
    Ready,
    /// Connection failed.
    Error(String),
}

/// Path to the agent Unix socket.
pub fn agent_sock_path(config_dir: &Path) -> PathBuf {
    config_dir.join("agent.sock")
}

/// The host daemon's mux socket. Deliberately not `agent.sock`: when a client
/// shares its config dir with the daemon (containers, single-config installs)
/// a user agent and the daemon raced for that one path, and whichever bound
/// last left the other listening on an unlinked, unreachable socket.
pub fn daemon_mux_sock_path(config_dir: &Path) -> PathBuf {
    config_dir.join("mux.sock")
}

/// Path to the agent PID file.
pub fn agent_pid_path(config_dir: &Path) -> PathBuf {
    config_dir.join("agent.pid")
}

/// Path to the agent log file.
pub fn agent_log_path(config_dir: &Path) -> PathBuf {
    config_dir.join("agent.log")
}

/// Write a length-prefixed bincode IPC message.
pub async fn write_ipc_message<T: Serialize>(
    stream: &mut (impl AsyncWriteExt + Unpin),
    msg: &T,
) -> Result<()> {
    let payload =
        bincode::serde::encode_to_vec(msg, bincode::config::standard()).context("encode failed")?;
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len).await.context("write IPC length")?;
    stream
        .write_all(&payload)
        .await
        .context("write IPC payload")?;
    stream.flush().await.context("flush IPC")?;
    Ok(())
}

/// Read a length-prefixed bincode IPC message.
pub async fn read_ipc_message<T: for<'de> Deserialize<'de>>(
    stream: &mut (impl AsyncReadExt + Unpin),
) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("read IPC length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 16 * 1024 * 1024 {
        anyhow::bail!("IPC frame too large: {len} bytes");
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .await
        .context("read IPC payload")?;
    let (msg, _) = bincode::serde::decode_from_slice(&payload, bincode::config::standard())
        .context("decode IPC message")?;
    Ok(msg)
}

/// Connect to a running agent, or start one if none is running.
///
/// Returns a connected UnixStream to the agent.
pub async fn ensure_agent(config_dir: &Path) -> Result<UnixStream> {
    let sock = agent_sock_path(config_dir);

    // Prefer a running host daemon's mux socket. The daemon owns the machine's
    // single iroh endpoint, so routing client connects through it avoids a
    // SECOND endpoint under the same node-id — which the relay prunes against
    // the daemon every few seconds (the identity collision that destabilizes
    // both client sessions and the VPN). Falls through if no daemon is serving.
    // Order: a daemon serving this config dir, then the system daemon (its
    // `mux.sock`, or `agent.sock` for a daemon older than `mux.sock`).
    let mut daemon_socks = vec![daemon_mux_sock_path(config_dir)];
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let sys = hop_core::config::system_config_dir();
        daemon_socks.push(daemon_mux_sock_path(&sys));
        let legacy = agent_sock_path(&sys);
        if legacy != sock {
            daemon_socks.push(legacy);
        }
    }
    for path in &daemon_socks {
        if let Ok(stream) = UnixStream::connect(path).await {
            return Ok(stream);
        }
    }

    // Try existing (user) agent
    if let Ok(stream) = UnixStream::connect(&sock).await {
        return Ok(stream);
    }

    // A host daemon serving THIS config dir (containers, single-config
    // installs) has its `mux.sock` here. If it is briefly not answering — the
    // daemon is still starting — wait for it rather than spawn a user agent,
    // which would be a second endpoint under the same node id.
    // (An older daemon, or one whose mux listener failed to bind, never
    // answers: after ~4 s fall through to a user agent so the client works.)
    #[cfg(unix)]
    if UnixStream::connect(config_dir.join("daemon.sock")).await.is_ok() {
        let mux = daemon_mux_sock_path(config_dir);
        for i in 0..20u64 {
            tokio::time::sleep(Duration::from_millis(50 * (i + 1).min(5))).await;
            if let Ok(stream) = UnixStream::connect(&mux).await {
                return Ok(stream);
            }
        }
        tracing::warn!(
            "the hop daemon serving {} has no mux socket; starting a user agent",
            config_dir.display()
        );
    }

    // Start the user agent — unless one is already coming up. A live agent.pid
    // means another `hop connect` just spawned it and it's still binding its
    // socket; spawning a SECOND would create competing agents (each dialing the
    // same host), the exact pile-up behind the post-restart storm. In that case
    // skip the spawn and fall through to wait for the existing agent's socket.
    #[cfg(unix)]
    let already_starting = user_agent_alive(config_dir);
    #[cfg(not(unix))]
    let already_starting = false;
    if !already_starting {
        let exe = std::env::current_exe().context("could not determine hop executable path")?;
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(agent_log_path(config_dir))
            .context("failed to open agent log file")?;
        std::process::Command::new(exe)
            .args(["agent", "--daemon", "--config"])
            .arg(config_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file))
            .spawn()
            .context("failed to spawn agent process")?;
    }

    // Wait for agent to be ready (retry with backoff)
    for i in 0..20 {
        tokio::time::sleep(Duration::from_millis(50 * (i + 1))).await;
        if let Ok(stream) = UnixStream::connect(&sock).await {
            return Ok(stream);
        }
    }
    anyhow::bail!("Agent failed to start within timeout")
}

/// How long the client waits for the agent to report the connection ready
/// before giving up on a single attempt. The agent's dial to the host can hang
/// (dead path, relay flap) far longer than a user will tolerate; without this
/// the client blocks indefinitely with no feedback. On timeout we drop the IPC
/// stream, which the agent observes (it watches for IPC close) and aborts its
/// dial — so a wedged attempt can't leak. The responsive connect/reconnect loops
/// use a shorter per-attempt deadline on top of this; this is the backstop for
/// any caller.
const AGENT_DIAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Resolved target info retained for reconnection.
#[derive(Clone)]
pub struct ResolvedHost {
    pub host_id: iroh::PublicKey,
    pub relay_url: Option<iroh::RelayUrl>,
}

/// What a redeemed invite granted, as written by the auth step for the
/// `hop connect` flow to consume (`take_invite_grant`). Lives only between
/// the authorized handshake and the warren self-upgrade that follows it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct InviteGrantFile {
    pub tier: hop_core::invite::InviteTier,
    pub warren_ticket: Option<String>,
    pub founder_author: Option<String>,
    /// The inviting host's node id.
    pub founder_node: String,
    /// True when the ticket came from a pre-hop/4 token rather than the host.
    pub legacy_token: bool,
}

const GRANT_FILE: &str = "invite-grant.json";

impl InviteGrantFile {
    pub fn save(&self, config_dir: &Path) -> Result<()> {
        let json = serde_json::to_string(self)?;
        hop_core::config::write_secret_file(&config_dir.join(GRANT_FILE), &json)
    }
}

/// Take (read and delete) the grant left by the last authorized invite
/// redemption, if any.
pub fn take_invite_grant(config_dir: &Path) -> Option<InviteGrantFile> {
    let path = config_dir.join(GRANT_FILE);
    let data = std::fs::read_to_string(&path).ok()?;
    let _ = std::fs::remove_file(&path);
    serde_json::from_str(&data).ok()
}

/// One-shot authentication to perform after the dial succeeds, before the
/// session request. Resolved up front from the target so the responsive connect
/// loop only has to drive the (retriable) dial.
pub enum AuthStep {
    /// Known alias or raw NodeId — no pre-session auth.
    None,
    /// Invite token — send the secret, expect an AuthResult, then save the host.
    Invite {
        secret: Vec<u8>,
        /// Alias to save the host under. `None` when the token did not name
        /// the host; the host's own name (from `AuthResultV2`) is used then.
        desired_name: Option<String>,
        /// Legacy (pre-hop/4) tokens carry the warren ticket themselves.
        warren_ticket: Option<String>,
        /// Host's pinned ML-DSA-65 public key carried in the invite token.
        host_ml_dsa_pub: Option<String>,
    },
}

/// A resolved connect target plus its one-shot auth step. Produced by
/// [`resolve_target`] (fast, local, prints in cooked mode); consumed by the
/// responsive connect loop. Splitting resolution from the dial is what lets the
/// initial connect enable raw mode + start polling stdin BEFORE the (slow,
/// hangable) dial — so `q`/Ctrl-C and the spinner stay live the whole time.
pub struct ConnectPlan {
    pub host_id: iroh::PublicKey,
    pub relay_url: Option<iroh::RelayUrl>,
    pub auth: AuthStep,
}

impl ConnectPlan {
    pub fn resolved(&self) -> ResolvedHost {
        ResolvedHost {
            host_id: self.host_id,
            relay_url: self.relay_url.clone(),
        }
    }

    fn relay_str(&self) -> Option<String> {
        self.relay_url.as_ref().map(|u| u.to_string())
    }
}

/// Resolve a connect target (alias / invite token / raw NodeId) into a
/// [`ConnectPlan`] without dialing. Local and fast; prints the "Resolved …" /
/// "Connecting to …" banner in cooked mode before the caller switches to raw
/// mode for the responsive dial.
pub fn resolve_target(
    config_dir: &Path,
    target: &str,
    cli_name: Option<&str>,
) -> Result<ConnectPlan> {
    // 1. Known-hosts alias.
    let hosts = KnownHostsStore::load(config_dir)?;
    if let Some(node_id_str) = hosts.resolve_alias(target) {
        let host_id: iroh::PublicKey = node_id_str
            .parse()
            .context("Invalid NodeId in known_hosts")?;
        let relay_url: Option<iroh::RelayUrl> = hosts
            .hosts
            .iter()
            .find(|h| h.node_id == node_id_str)
            .and_then(|h| h.relay_url.as_deref())
            .map(|u| u.parse())
            .transpose()
            .ok()
            .flatten();
        crate::agent_out::banner(&format!("Resolved '{}' -> {}...", target, host_id.fmt_short()));
        return Ok(ConnectPlan { host_id, relay_url, auth: AuthStep::None });
    }

    // 2. Invite token.
    if invite::is_invite_token(target) {
        let token = invite::decode_invite(target)?;
        let host_id: iroh::PublicKey = token
            .node_id
            .parse()
            .context("Invalid NodeId in invite token")?;
        let relay_url: Option<iroh::RelayUrl> = token
            .relay_url
            .as_deref()
            .map(|u| u.parse())
            .transpose()
            .context("Invalid relay URL in invite token")?;
        let desired_name = cli_name.map(String::from).or(token.host_name);
        // Validate and stage the host's pinned ML-DSA-65 public key so the agent
        // verifies the server's PQ handshake BEFORE the invite secret is sent.
        if let Some(ref pk_b64) = token.host_ml_dsa_pub {
            hop_core::pq::MlDsaPublicKey::from_b64(pk_b64)
                .context("Invalid host ML-DSA-65 public key in invite token")?;
            let pin_path = config_dir.join(format!("pq-pin-{host_id}.pub"));
            let _ = hop_core::config::write_secret_file(&pin_path, pk_b64);
        }
        crate::agent_out::banner(&format!("Connecting to host {}...", host_id.fmt_short()));
        return Ok(ConnectPlan {
            host_id,
            relay_url,
            auth: AuthStep::Invite {
                secret: token.secret.as_bytes().to_vec(),
                desired_name,
                warren_ticket: token.warren_ticket,
                host_ml_dsa_pub: token.host_ml_dsa_pub,
            },
        });
    }

    // 3. Raw NodeId (64-char hex). Always carry the default relay as a hint so
    // iroh can reach the host without relying on DNS/pkarr discovery (which can
    // fail on musl or restricted networks).
    let host_id: iroh::PublicKey = target
        .parse()
        .context("Unknown host alias, invalid invite token, or invalid NodeId")?;
    let relay_url: Option<iroh::RelayUrl> = hop_core::net::HOP_RELAY_URL.parse().ok();
    crate::agent_out::banner(&format!("Connecting to {}...", host_id.fmt_short()));
    Ok(ConnectPlan { host_id, relay_url, auth: AuthStep::None })
}

/// One-shot blocking connect: resolve the target, dial, run any auth, and send
/// the session request. Used by the NON-interactive commands (exec, cp, sync,
/// mcp, …) that don't want the interactive spinner/retry UI — `cmd_connect`
/// drives the responsive [`crate::reconnect::run_initial_connect`] loop instead.
pub async fn connect_to_host(
    config_dir: &Path,
    target: &str,
    cli_name: Option<&str>,
    session_request: &ClientMessage,
) -> Result<(
    ResolvedHost,
    tokio::net::unix::OwnedWriteHalf,
    tokio::net::unix::OwnedReadHalf,
)> {
    let plan = resolve_target(config_dir, target, cli_name)?;
    let (mut write, mut read) = dial_initial(config_dir, &plan).await?;
    finish_auth_and_request(config_dir, &plan, session_request, &mut write, &mut read).await?;
    Ok((plan.resolved(), write, read))
}

/// Dial the host through the agent for an initial connect (no eviction). The
/// retriable unit the responsive loop drives; on its own it is bounded by
/// [`AGENT_DIAL_TIMEOUT`].
pub async fn dial_initial(
    config_dir: &Path,
    plan: &ConnectPlan,
) -> Result<(
    tokio::net::unix::OwnedWriteHalf,
    tokio::net::unix::OwnedReadHalf,
)> {
    dial_initial_with(config_dir, plan, false).await
}

/// [`dial_initial`] with an explicit eviction flag: `evict_first` drops any
/// pooled connection to the host before dialing. The initial-connect loop sets
/// it after an attempt that got a connection but no answer to the session
/// request — the signature of a pooled connection whose path is dead.
pub async fn dial_initial_with(
    config_dir: &Path,
    plan: &ConnectPlan,
    evict_first: bool,
) -> Result<(
    tokio::net::unix::OwnedWriteHalf,
    tokio::net::unix::OwnedReadHalf,
)> {
    open_agent_stream(config_dir, &plan.host_id, plan.relay_str(), evict_first).await
}

/// After the dial is up, run any one-shot auth and send the session request.
/// Prints are raw-mode-safe (`\r\n`) because the caller holds raw mode by the
/// time this runs. Invite auth is intentionally NOT retried by the loop — an
/// invite is single-use, so a failure here is terminal.
pub async fn finish_auth_and_request(
    config_dir: &Path,
    plan: &ConnectPlan,
    session_request: &ClientMessage,
    write: &mut tokio::net::unix::OwnedWriteHalf,
    read: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<()> {
    use std::io::Write as _;
    match &plan.auth {
        AuthStep::None => {
            proto::write_message(write, session_request).await?;
        }
        AuthStep::Invite { secret, desired_name, warren_ticket, host_ml_dsa_pub } => {
            proto::write_message(
                write,
                &ClientMessage::AuthResponse { secret: secret.clone() },
            )
            .await?;
            let result: HostMessage =
                tokio::time::timeout(AGENT_DIAL_TIMEOUT, proto::read_message(read))
                    .await
                    .context("timed out waiting for the host's auth result")??;
            // The grant: on hop/4 it arrives in `AuthResultV2`; a legacy token
            // may carry the ticket itself (older hosts still answer with the
            // one-bit `AuthResult`).
            let (host_name, grant) = match result {
                HostMessage::AuthResult { authorized: true } => (None, InviteGrantFile {
                    tier: hop_core::invite::InviteTier::default(),
                    warren_ticket: warren_ticket.clone(),
                    founder_author: None,
                    founder_node: plan.host_id.to_string(),
                    legacy_token: warren_ticket.is_some(),
                }),
                HostMessage::AuthResultV2 { authorized: true, tier, warren_ticket: granted, founder_author, host_name, .. } => {
                    (host_name, InviteGrantFile {
                        tier,
                        warren_ticket: granted,
                        founder_author,
                        founder_node: plan.host_id.to_string(),
                        legacy_token: false,
                    })
                }
                HostMessage::AuthResult { authorized: false } => {
                    anyhow::bail!("Invite rejected by host (expired or already used)");
                }
                HostMessage::AuthResultV2 { authorized: false, reason, .. } => {
                    anyhow::bail!("Invite rejected by host: {}", reason.unwrap_or_else(|| "expired or already used".into()));
                }
                other => anyhow::bail!("Unexpected response from host: {other:?}"),
            };
            print!("Authorized!\r\n");
            let name = desired_name
                .clone()
                .or(host_name)
                .unwrap_or_else(|| format!("host-{}", plan.host_id.fmt_short()));
            let mut hosts = KnownHostsStore::load(config_dir)?;
            let actual_name = hosts.add_host_dedup(&plan.host_id, name, plan.relay_str());
            if let Some(pk_b64) = host_ml_dsa_pub {
                hosts.set_host_ml_dsa_pub(&plan.host_id, pk_b64.clone());
            }
            hosts.save(config_dir)?;
            let _ = std::fs::remove_file(config_dir.join(format!("pq-pin-{}.pub", plan.host_id)));
            print!("Saved as known host: {actual_name}\r\n");
            let _ = std::io::stdout().flush();
            if let Some(ticket) = grant.warren_ticket.as_deref() {
                if let Err(e) = hop_core::config::write_secret_file(
                    &config_dir.join("warren-ticket"),
                    ticket,
                ) {
                    tracing::debug!("could not persist warren ticket: {e}");
                }
                // The full grant, for `hop connect` to act on right after this
                // session request (self-upgrade to a warren node).
                if let Err(e) = grant.save(config_dir) {
                    tracing::debug!("could not persist invite grant: {e}");
                }
            }
            proto::write_message(write, session_request).await?;
        }
    }
    Ok(())
}

/// Kill a wedged USER agent (the one this client spawned) so the next dial
/// starts a fresh one — the automated form of the `killall hop` users have had
/// to run by hand when the agent gets stuck storm-redialing. Only ever touches
/// a user agent recorded in `config_dir`'s `agent.pid`; with no such agent it
/// is a no-op. In particular it must not remove `agent.sock` then: when the
/// client shares its config dir with the host daemon (containers, single-config
/// installs) that socket is the daemon's mux, and deleting it sent every later
/// connect to a freshly spawned user agent with a second endpoint under the
/// same node id.
pub fn restart_user_agent(config_dir: &Path) {
    let pid_path = agent_pid_path(config_dir);
    let Ok(pid) = std::fs::read_to_string(&pid_path)
        .map_err(|_| ())
        .and_then(|s| s.trim().parse::<i32>().map_err(|_| ()))
    else {
        return; // no user agent of ours: leave whatever serves the socket alone
    };
    #[cfg(unix)]
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let _ = std::fs::remove_file(&pid_path);
    let _ = std::fs::remove_file(agent_sock_path(config_dir));
}

/// True if a user agent we spawned is recorded and its process is alive.
#[cfg(unix)]
fn user_agent_alive(config_dir: &Path) -> bool {
    std::fs::read_to_string(agent_pid_path(config_dir))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .map(|pid| unsafe { libc::kill(pid, 0) == 0 })
        .unwrap_or(false)
}

/// Open a bi-stream to a host through the agent (public for reconnection).
///
/// Sends MuxConnect, reads MuxResult::Ready, then splits the socket.
pub async fn open_agent_stream_pub(
    config_dir: &Path,
    host_id: &iroh::PublicKey,
    relay_url: Option<String>,
    evict_first: bool,
) -> Result<(
    tokio::net::unix::OwnedWriteHalf,
    tokio::net::unix::OwnedReadHalf,
)> {
    open_agent_stream(config_dir, host_id, relay_url, evict_first).await
}

/// Open a bi-stream to a host through the agent.
///
/// Sends MuxConnect, reads MuxResult::Ready, then splits the socket. When
/// `evict_first` is set, the agent drops any pooled connection to this host
/// before dialing (used by reconnect to avoid reusing a half-open connection).
async fn open_agent_stream(
    config_dir: &Path,
    host_id: &iroh::PublicKey,
    relay_url: Option<String>,
    evict_first: bool,
) -> Result<(
    tokio::net::unix::OwnedWriteHalf,
    tokio::net::unix::OwnedReadHalf,
)> {
    let mut ipc = ensure_agent(config_dir).await?;

    let req = MuxConnect {
        host_id: *host_id.as_bytes(),
        relay_url,
        evict_first,
    };
    write_ipc_message(&mut ipc, &req).await?;

    // Bound the wait for the agent to report ready. A hung dial (dead path,
    // relay flap) would otherwise block here for the full QUIC idle timeout with
    // no feedback. On timeout we return an error and drop `ipc`, which the agent
    // sees (it watches for IPC close) and uses to abort its dial.
    let result: MuxResult = tokio::time::timeout(AGENT_DIAL_TIMEOUT, read_ipc_message(&mut ipc))
        .await
        .context("agent timed out establishing the connection")??;
    match result {
        MuxResult::Ready => {}
        MuxResult::Error(msg) => anyhow::bail!("Agent connection failed: {msg}"),
    }

    let (ipc_read, ipc_write) = ipc.into_split();
    Ok((ipc_write, ipc_read))
}

#[cfg(test)]
mod tests {
    /// No user agent recorded: the socket is someone else's (the host daemon's
    /// mux when client and daemon share a config dir) and must survive.
    #[test]
    fn restart_user_agent_leaves_a_socket_it_does_not_own() {
        let dir = tempfile::tempdir().unwrap();
        let sock = super::agent_sock_path(dir.path());
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        super::restart_user_agent(dir.path());
        assert!(sock.exists(), "the daemon's mux socket was deleted");
    }

    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn resolve_target_raw_nodeid_is_noauth_with_relay() {
        let dir = tempfile::tempdir().unwrap();
        let pk = iroh::SecretKey::from_bytes(&[3u8; 32]).public();
        let plan = resolve_target(dir.path(), &pk.to_string(), None).unwrap();
        assert_eq!(plan.host_id, pk);
        assert!(matches!(plan.auth, AuthStep::None));
        // A raw NodeId carries the default relay as a discovery hint.
        assert!(plan.relay_url.is_some());
    }

    #[test]
    fn resolve_target_rejects_garbage() {
        let dir = tempfile::tempdir().unwrap();
        assert!(resolve_target(dir.path(), "not-a-host", None).is_err());
    }

    #[tokio::test]
    async fn ipc_roundtrip_mux_connect() {
        let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();
        let msg = MuxConnect {
            host_id: [7u8; 32],
            relay_url: Some("https://relay.example.com".into()),
            evict_first: false,
        };
        write_ipc_message(&mut a, &msg).await.unwrap();
        let decoded: MuxConnect = read_ipc_message(&mut b).await.unwrap();
        assert_eq!(decoded.host_id, [7u8; 32]);
        assert_eq!(decoded.relay_url.as_deref(), Some("https://relay.example.com"));
    }

    #[tokio::test]
    async fn ipc_roundtrip_mux_result_ready() {
        let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();
        write_ipc_message(&mut a, &MuxResult::Ready).await.unwrap();
        let decoded: MuxResult = read_ipc_message(&mut b).await.unwrap();
        assert!(matches!(decoded, MuxResult::Ready));
    }

    #[tokio::test]
    async fn ipc_roundtrip_mux_result_error() {
        let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();
        let error_msg = "connection refused: host unreachable".to_string();
        write_ipc_message(&mut a, &MuxResult::Error(error_msg.clone()))
            .await
            .unwrap();
        let decoded: MuxResult = read_ipc_message(&mut b).await.unwrap();
        match decoded {
            MuxResult::Error(msg) => assert_eq!(msg, error_msg),
            _ => panic!("expected MuxResult::Error"),
        }
    }

    #[tokio::test]
    async fn ipc_frame_too_large_rejected() {
        let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();

        // Write a length prefix claiming 17MB (over the 16MB limit)
        let huge_len: u32 = 17 * 1024 * 1024;
        a.write_all(&huge_len.to_be_bytes()).await.unwrap();

        let result: Result<MuxConnect> = read_ipc_message(&mut b).await;
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(
            err_msg.contains("too large"),
            "Expected 'too large' error, got: {err_msg}"
        );
    }

    #[tokio::test]
    async fn ipc_concurrent_independent_streams() {
        let mut handles = Vec::new();

        for i in 0..50u32 {
            handles.push(tokio::spawn(async move {
                let (mut a, mut b) = tokio::net::UnixStream::pair().unwrap();
                let msg = MuxConnect {
                    host_id: {
                        let mut id = [0u8; 32];
                        id[0] = (i & 0xFF) as u8;
                        id[1] = ((i >> 8) & 0xFF) as u8;
                        id
                    },
                    relay_url: Some(format!("https://relay-{i}.example.com")),
                    evict_first: false,
                };
                write_ipc_message(&mut a, &msg).await.unwrap();
                let decoded: MuxConnect = read_ipc_message(&mut b).await.unwrap();
                assert_eq!(decoded.host_id[0], (i & 0xFF) as u8);
                assert_eq!(decoded.host_id[1], ((i >> 8) & 0xFF) as u8);
                assert_eq!(
                    decoded.relay_url.as_deref(),
                    Some(format!("https://relay-{i}.example.com").as_str())
                );
            }));
        }

        for h in handles {
            h.await.unwrap();
        }
    }
}
