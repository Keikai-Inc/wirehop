//! `hop-privhelper --socket <path> --uid <uid> [--range <cidr>]`
//!
//! Runs as root and serves TUN creation, route setup, the DNS bind, LAN routes
//! into its TUNs and LAN forwarding (gateways, Linux, nftables) to the
//! one user `--uid`, over the unix socket at `--socket` (created owned by that
//! user, mode 0600). Every address must be inside `--range` (default
//! `100.64.0.0/10`). See the library docs for exactly what it will do.

#[cfg(unix)]
fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    if let Err(e) = run() {
        eprintln!("hop-privhelper: {e:#}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("hop-privhelper: unix only");
    std::process::exit(1);
}

#[cfg(unix)]
fn run() -> anyhow::Result<()> {
    use anyhow::Context;
    use hop_privhelper::Range;
    use hop_privhelper::server::{Policy, serve};
    use std::os::unix::fs::PermissionsExt;

    let mut socket: Option<std::path::PathBuf> = None;
    let mut uid: Option<u32> = None;
    let mut range = Range::CGNAT;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--socket" => socket = Some(val()?.into()),
            "--uid" => uid = Some(val()?.parse().context("--uid")?),
            "--range" => {
                let v = val()?;
                range =
                    Range::parse(&v).with_context(|| format!("--range {v}: expected a.b.c.d/n"))?;
            }
            "-h" | "--help" => {
                println!("usage: hop-privhelper --socket <path> --uid <uid> [--range <cidr>]");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument {other} (see --help)"),
        }
    }
    let socket = socket.context("--socket is required")?;
    let uid = uid.context("--uid is required")?;
    anyhow::ensure!(
        hop_privhelper::Range::CGNAT.contains_range(range)
            || std::env::var_os("HOP_PRIVHELPER_ANY_RANGE").is_some(),
        "--range {range} is outside 100.64.0.0/10"
    );
    anyhow::ensure!(nix::unistd::geteuid().is_root(), "must run as root");

    match std::fs::remove_file(&socket) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("removing stale {}", socket.display())),
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket)
        .with_context(|| format!("binding {}", socket.display()))?;
    std::os::unix::fs::chown(&socket, Some(uid), None).context("chown socket")?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .context("chmod socket")?;
    tracing::info!(
        "hop-privhelper: serving uid {uid} on {} (range {range})",
        socket.display()
    );
    serve(
        listener,
        Policy {
            allowed_uid: uid,
            range,
            loopback_dns_ports: &[],
        },
    )
}
