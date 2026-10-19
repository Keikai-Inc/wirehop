//! MagicDNS: answer `A`/`AAAA` queries for `<host>.<domain>` on the VPN.
//!
//! The socket comes from the caller: bound directly when privileged, or the
//! helper's `BindDns` fd ([`crate::device::udp_from_fd`]). Bind it on
//! [`crate::magicdns_bind_addr`] and point the OS resolver for the domain there.

use std::future::Future;
use std::net::IpAddr;

/// Serve queries on `sock` forever. `resolve` gets the host label with the
/// `.domain` suffix stripped; names outside the domain get NXDOMAIN.
pub async fn serve<F, Fut>(sock: tokio::net::UdpSocket, domain: &str, resolve: F)
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Option<IpAddr>>,
{
    let suffix = format!(".{domain}");
    if let Ok(addr) = sock.local_addr() {
        tracing::info!("vpn: MagicDNS serving *.{domain} on {addr}");
    }
    let mut buf = [0u8; 512];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(query) = crate::dns::parse_query(&buf[..n]) else {
            continue;
        };
        let resolved = match query.name.strip_suffix(&suffix) {
            Some(host) => resolve(host.to_string()).await,
            None => None,
        };
        let resp = crate::dns::build_response(&query, resolved);
        let _ = sock.send_to(&resp, peer).await;
    }
}
