//! The helper side: serve [`Request`]s from one allowed uid.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};

use anyhow::{Context, Result};

use crate::wire::{recv_msg, send_fd, send_msg};
use crate::{Range, Reply, Request, bind_dns, create_tun, validate_bind_dns, validate_create_tun};

/// How many TUNs one client may hold at once (one per workspace with the VPN
/// on is the expected use).
pub const MAX_TUNS_PER_CLIENT: usize = 16;

/// Who may ask, and for what.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// The one uid whose connections are served; everyone else is refused.
    pub allowed_uid: u32,
    /// Every TUN address and block must lie inside this range.
    pub range: Range,
}

/// Accept clients forever, one thread each. Connections from any uid other
/// than `policy.allowed_uid` get an error reply and are closed.
pub fn serve(listener: UnixListener, policy: Policy) -> Result<()> {
    for conn in listener.incoming() {
        let conn = match conn {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("privhelper: accept failed: {e}");
                continue;
            }
        };
        match peer_uid(&conn) {
            Ok(uid) if uid == policy.allowed_uid => {
                std::thread::spawn(move || {
                    if let Err(e) = handle(conn, &policy) {
                        tracing::warn!("privhelper: client session ended: {e:#}");
                    }
                });
            }
            Ok(uid) => {
                tracing::warn!("privhelper: refused a connection from uid {uid}");
                let _ = send_msg(
                    conn.as_raw_fd(),
                    &Reply::Error {
                        message: format!("uid {uid} is not allowed to use this helper"),
                    },
                );
            }
            Err(e) => tracing::warn!("privhelper: could not read the peer's uid: {e:#}"),
        }
    }
    Ok(())
}

/// Serve one client until it disconnects. Devices and sockets created for it
/// are held until then.
pub fn handle(conn: UnixStream, policy: &Policy) -> Result<()> {
    let fd = conn.as_raw_fd();
    let mut tuns: Vec<(Ipv4Addr, tun::Device)> = Vec::new();
    let mut socks: Vec<OwnedFd> = Vec::new();
    while let Ok(req) = recv_msg::<Request>(fd) {
        let result: Result<OwnedFdOrDevice> = match req {
            Request::CreateTun { addr, prefix } => {
                let addr = Ipv4Addr::from(addr);
                validate_create_tun(addr, prefix, policy.range)
                    .and_then(|block| {
                        anyhow::ensure!(
                            tuns.len() < MAX_TUNS_PER_CLIENT,
                            "too many TUNs for one client"
                        );
                        create_tun(addr, block)
                    })
                    .map(|dev| OwnedFdOrDevice::Device(addr, dev))
            }
            Request::BindDns { addr } => {
                let addr = Ipv4Addr::from(addr);
                validate_bind_dns(addr, crate::DNS_PORT, policy.range)
                    .and_then(|()| {
                        anyhow::ensure!(
                            addr == Ipv4Addr::LOCALHOST || tuns.iter().any(|(a, _)| *a == addr),
                            "refusing BindPrivPort: {addr} is not the address of a TUN created for this client"
                        );
                        bind_dns(addr)
                    })
                    .map(OwnedFdOrDevice::Fd)
            }
        };
        match result {
            Ok(made) => {
                send_msg(fd, &Reply::OkFd)?;
                match made {
                    OwnedFdOrDevice::Device(addr, dev) => {
                        send_fd(fd, dev.as_raw_fd())?;
                        tracing::info!("privhelper: created TUN {addr}");
                        tuns.push((addr, dev));
                    }
                    OwnedFdOrDevice::Fd(sock) => {
                        send_fd(fd, sock.as_raw_fd())?;
                        socks.push(sock);
                    }
                }
            }
            Err(e) => {
                tracing::warn!("privhelper: {e:#}");
                send_msg(
                    fd,
                    &Reply::Error {
                        message: format!("{e:#}"),
                    },
                )?;
            }
        }
    }
    Ok(())
}

enum OwnedFdOrDevice {
    Device(Ipv4Addr, tun::Device),
    Fd(OwnedFd),
}

/// The uid of the process on the other end of `conn`.
pub fn peer_uid(conn: &UnixStream) -> Result<u32> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let cred = nix::sys::socket::getsockopt(conn, nix::sys::socket::sockopt::PeerCredentials)
            .context("SO_PEERCRED")?;
        Ok(cred.uid())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let (uid, _) = nix::unistd::getpeereid(conn).context("getpeereid")?;
        Ok(uid.as_raw())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Client;

    fn me() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    fn served(policy: Policy) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || serve(listener, policy));
        (dir, path)
    }

    #[test]
    fn the_peer_uid_is_read_from_the_socket() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a).unwrap(), me());
    }

    #[test]
    fn a_different_uid_is_refused() {
        let (_dir, path) = served(Policy {
            allowed_uid: me().wrapping_add(1),
            range: Range::CGNAT,
        });
        let err = Client::connect(&path)
            .unwrap()
            .create_tun(Ipv4Addr::new(100, 64, 0, 9), 10)
            .unwrap_err();
        assert!(format!("{err:#}").contains("is not allowed"), "{err:#}");
    }

    #[test]
    fn out_of_range_requests_are_refused_without_privilege() {
        let (_dir, path) = served(Policy {
            allowed_uid: me(),
            range: Range::parse("100.70.0.0/16").unwrap(),
        });
        let mut c = Client::connect(&path).unwrap();
        let err = c.create_tun(Ipv4Addr::new(100, 64, 0, 9), 16).unwrap_err();
        assert!(
            format!("{err:#}").contains("not in the allowed range"),
            "{err:#}"
        );
        let err = c.create_tun(Ipv4Addr::new(100, 70, 0, 9), 10).unwrap_err();
        assert!(format!("{err:#}").contains("reaches outside"), "{err:#}");
        // DNS only on an address this client holds a TUN for (none yet), or loopback.
        let err = c.bind_dns(Ipv4Addr::new(100, 70, 0, 9)).unwrap_err();
        assert!(
            format!("{err:#}").contains("not the address of a TUN"),
            "{err:#}"
        );
        // The session survives refusals.
        assert!(c.bind_dns(Ipv4Addr::new(8, 8, 8, 8)).is_err());
    }
}
