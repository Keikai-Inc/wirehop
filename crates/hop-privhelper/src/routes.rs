//! Subnet routes (a LAN behind a gateway node), the helper's two acts:
//!
//! - **Route** a LAN range into one of the client's TUNs (a member that uses a
//!   gateway): `ip route replace <range> dev <tun>` (macOS `route add`).
//! - **Forward** from one of the client's TUNs to LAN ranges (the gateway):
//!   IPv4 forwarding on, and an nftables table per TUN that forwards only
//!   packets from that TUN to those ranges (and their replies), drops every
//!   other packet in or out of the TUN, clamps TCP MSS to the TUN's MTU and
//!   masquerades the TUN block's sources onto the LAN. Linux only.
//!
//! Least privilege: both accept only RFC 1918 ranges (never the overlay range,
//! loopback, link-local or public space), at most [`MAX_ROUTES`] per request
//! or client, and only on a TUN this client holds. A route that covers one of
//! this host's own addresses is refused: it would take the host off its LAN.
//! Everything is undone when the client disconnects.

use std::net::Ipv4Addr;
use std::process::Command;

use anyhow::{Context, Result};

use crate::Range;

/// Most ranges one client may route, and one forward request may name.
pub const MAX_ROUTES: usize = 64;

/// The private (RFC 1918) ranges, the only ones the helper routes or forwards.
pub const PRIVATE: [Range; 3] = [
    Range {
        net: Ipv4Addr::new(10, 0, 0, 0),
        prefix: 8,
    },
    Range {
        net: Ipv4Addr::new(172, 16, 0, 0),
        prefix: 12,
    },
    Range {
        net: Ipv4Addr::new(192, 168, 0, 0),
        prefix: 16,
    },
];

/// Accept `r` as a LAN range: inside one RFC 1918 range, written with its host
/// bits clear.
pub fn validate_lan_range(r: Range) -> Result<Range> {
    let canonical = Range::new(r.net, r.prefix).context("bad prefix")?;
    anyhow::ensure!(
        canonical == r,
        "refusing {r}: host bits set (did you mean {canonical}?)"
    );
    anyhow::ensure!(
        PRIVATE.iter().any(|p| p.contains_range(r)),
        "refusing {r}: only private (RFC 1918) ranges are routed: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
    );
    Ok(r)
}

/// Accept `r` as a route into a TUN: a LAN range that covers none of this
/// host's own addresses (`local`).
pub fn validate_route(r: Range, local: &[Ipv4Addr]) -> Result<Range> {
    let r = validate_lan_range(r)?;
    if let Some(a) = local.iter().find(|a| r.contains(**a)) {
        anyhow::bail!(
            "refusing {r}: it covers this host's own address {a}, so it would take the host off its LAN"
        );
    }
    Ok(r)
}

/// This host's IPv4 interface addresses.
pub fn local_addrs() -> Vec<Ipv4Addr> {
    nix::ifaddrs::getifaddrs()
        .map(|it| {
            it.filter_map(|ifa| ifa.address.and_then(|a| a.as_sockaddr_in().map(|s| s.ip())))
                .collect()
        })
        .unwrap_or_default()
}

/// A system tool from the standard root directories only (the helper runs as
/// root and does not trust `PATH`).
fn tool(name: &str) -> String {
    ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or_else(|| name.to_string())
}

fn run(cmd: &mut Command) -> Result<()> {
    let out = cmd.output().with_context(|| format!("running {cmd:?}"))?;
    anyhow::ensure!(
        out.status.success(),
        "{cmd:?} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// Route `r` into the interface `iface`. Idempotent. Needs root.
pub fn add_route(r: Range, iface: &str) -> Result<()> {
    let cidr = r.to_string();
    if cfg!(target_os = "macos") {
        let _ = Command::new("/sbin/route")
            .args(["-n", "delete", "-net", &cidr])
            .output();
        run(Command::new("/sbin/route").args(["-n", "add", "-net", &cidr, "-interface", iface]))?;
    } else {
        run(Command::new(tool("ip")).args(["route", "replace", &cidr, "dev", iface]))?;
    }
    tracing::info!("privhelper: route {cidr} -> {iface}");
    Ok(())
}

/// Remove the route for `r` from `iface` (best effort).
pub fn del_route(r: Range, iface: &str) {
    let cidr = r.to_string();
    let res = if cfg!(target_os = "macos") {
        run(Command::new("/sbin/route").args(["-n", "delete", "-net", &cidr, "-interface", iface]))
    } else {
        run(Command::new(tool("ip")).args(["route", "del", &cidr, "dev", iface]))
    };
    match res {
        Ok(()) => tracing::info!("privhelper: removed route {cidr} -> {iface}"),
        Err(e) => tracing::debug!("privhelper: removing route {cidr}: {e:#}"),
    }
}

/// The nftables table the helper owns for one TUN (`hop_ph_<iface>`).
pub fn table_name(iface: &str) -> String {
    let safe: String = iface
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("hop_ph_{safe}")
}

/// The forwarding ruleset for `iface` (whose block is `block`) to `routes`.
/// Pure, for tests. Two tables, as hop's gateway learned: NAT in an `inet`
/// table silently does nothing on older kernels, so masquerade is in `ip`.
pub fn forward_ruleset(iface: &str, block: Range, routes: &[Range]) -> String {
    let t = table_name(iface);
    let set = routes
        .iter()
        .map(|r| r.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "table inet {t} {{\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority 0; policy accept;\n\
         \x20   iifname \"{iface}\" tcp flags syn tcp option maxseg size set rt mtu\n\
         \x20   oifname \"{iface}\" tcp flags syn tcp option maxseg size set rt mtu\n\
         \x20   iifname \"{iface}\" ip saddr {block} ip daddr {{ {set} }} accept\n\
         \x20   oifname \"{iface}\" ct state established,related accept\n\
         \x20   iifname \"{iface}\" counter drop\n\
         \x20   oifname \"{iface}\" counter drop\n\
         \x20 }}\n\
         }}\n\
         table ip {t} {{\n\
         \x20 chain postrouting {{\n\
         \x20   type nat hook postrouting priority srcnat; policy accept;\n\
         \x20   ip saddr {block} ip daddr {{ {set} }} counter masquerade\n\
         \x20 }}\n\
         }}\n"
    )
}

/// Forward from `iface` (block `block`) to `routes`, replacing what was set for
/// it before; no routes removes it. Linux only. Needs root.
pub fn set_forward(iface: &str, block: Range, routes: &[Range]) -> Result<()> {
    if !cfg!(target_os = "linux") {
        anyhow::ensure!(
            routes.is_empty(),
            "forwarding to a LAN is supported on Linux only"
        );
        return Ok(());
    }
    if routes.is_empty() {
        clear_forward(iface);
        return Ok(());
    }
    delete_tables(iface);
    lock_users().insert(iface.to_string());
    enable_ip_forward()?;
    let mut child = Command::new(tool("nft"))
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("running nft (is nftables installed?)")?;
    {
        use std::io::Write;
        child
            .stdin
            .take()
            .context("nft stdin")?
            .write_all(forward_ruleset(iface, block, routes).as_bytes())?;
    }
    let out = child.wait_with_output().context("waiting for nft")?;
    anyhow::ensure!(
        out.status.success(),
        "nft failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    tracing::info!(
        "privhelper: forwarding {iface} ({block}) to {}",
        routes
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Stop forwarding for `iface` (best effort). When no TUN forwards any more,
/// IPv4 forwarding goes back off if the helper turned it on.
pub fn clear_forward(iface: &str) {
    if !cfg!(target_os = "linux") {
        return;
    }
    delete_tables(iface);
    let mut users = lock_users();
    users.remove(iface);
    if users.is_empty() && ENABLED_BY_US.swap(false, std::sync::atomic::Ordering::SeqCst) {
        let _ = std::fs::write(IP_FORWARD, "0");
        tracing::info!("privhelper: IPv4 forwarding off again (no gateway left)");
    }
}

fn delete_tables(iface: &str) {
    let t = table_name(iface);
    for fam in ["inet", "ip"] {
        let _ = Command::new(tool("nft"))
            .args(["delete", "table", fam, &t])
            .output();
    }
}

const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";

/// Turn IPv4 forwarding on. Already on (by the host or a container runtime,
/// whose `/proc/sys` may be read-only) is fine.
fn enable_ip_forward() -> Result<()> {
    if std::fs::read_to_string(IP_FORWARD).is_ok_and(|s| s.trim() == "1") {
        return Ok(());
    }
    std::fs::write(IP_FORWARD, "1").with_context(|| {
        format!("enabling {IP_FORWARD} (or set net.ipv4.ip_forward=1 on this host)")
    })?;
    ENABLED_BY_US.store(true, std::sync::atomic::Ordering::SeqCst);
    tracing::info!("privhelper: IPv4 forwarding on");
    Ok(())
}

static ENABLED_BY_US: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// TUNs that forward now.
static USERS: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn lock_users() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<String>> {
    USERS.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(s: &str) -> Range {
        Range::parse(s).unwrap()
    }

    #[test]
    fn only_private_ranges_with_clear_host_bits() {
        assert!(validate_lan_range(r("192.168.77.0/24")).is_ok());
        assert!(validate_lan_range(r("10.0.0.0/8")).is_ok());
        assert!(validate_lan_range(r("172.20.1.0/24")).is_ok());
        assert!(
            validate_lan_range(r("172.32.0.0/16")).is_err(),
            "outside 172.16/12"
        );
        assert!(validate_lan_range(r("8.8.8.0/24")).is_err(), "public");
        assert!(validate_lan_range(r("0.0.0.0/0")).is_err(), "default route");
        assert!(
            validate_lan_range(r("100.64.0.0/10")).is_err(),
            "the overlay"
        );
        assert!(validate_lan_range(r("127.0.0.0/8")).is_err(), "loopback");
        assert!(
            validate_lan_range(r("169.254.0.0/16")).is_err(),
            "link-local"
        );
        assert!(
            validate_lan_range(r("10.0.0.0/7")).is_err(),
            "wider than 10/8"
        );
        let unmasked = Range {
            net: Ipv4Addr::new(192, 168, 77, 5),
            prefix: 24,
        };
        assert!(format!("{:#}", validate_lan_range(unmasked).unwrap_err()).contains("host bits"));
    }

    #[test]
    fn a_route_over_this_hosts_own_lan_is_refused() {
        let local = [Ipv4Addr::new(192, 168, 1, 20), Ipv4Addr::LOCALHOST];
        assert!(validate_route(r("192.168.1.0/24"), &local).is_err());
        assert!(validate_route(r("192.168.0.0/16"), &local).is_err());
        assert!(validate_route(r("192.168.2.0/24"), &local).is_ok());
    }

    #[test]
    fn the_forward_ruleset_is_scoped_to_the_tun_and_ranges() {
        let rs = forward_ruleset(
            "tun0",
            r("100.70.0.0/18"),
            &[r("192.168.77.0/24"), r("10.1.0.0/16")],
        );
        assert!(rs.contains("table inet hop_ph_tun0"), "{rs}");
        assert!(rs.contains("table ip hop_ph_tun0"), "{rs}");
        assert!(rs.contains("iifname \"tun0\" ip saddr 100.70.0.0/18 ip daddr { 192.168.77.0/24, 10.1.0.0/16 } accept"), "{rs}");
        assert!(
            rs.contains("oifname \"tun0\" ct state established,related accept"),
            "{rs}"
        );
        assert!(
            rs.contains("iifname \"tun0\" counter drop")
                && rs.contains("oifname \"tun0\" counter drop"),
            "{rs}"
        );
        assert!(rs.contains("ip saddr 100.70.0.0/18 ip daddr { 192.168.77.0/24, 10.1.0.0/16 } counter masquerade"), "{rs}");
        assert_eq!(table_name("utun-3"), "hop_ph_utun_3");
    }
}
