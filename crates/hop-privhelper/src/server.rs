//! The helper side: serve [`Request`]s from one allowed uid.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};

use anyhow::{Context, Result};

use crate::wire::{recv_msg, send_fd, send_msg};
use crate::{
    Range, Reply, Request, bind_dns, bind_dns_on, create_tun, routes, validate_bind_dns,
    validate_bind_dns_on, validate_create_tun,
};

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
    /// Ports besides :53 the helper binds on loopback for a client
    /// ([`Request::BindDnsOn`]): a product's own MagicDNS port. hop's own
    /// helper lists none.
    pub loopback_dns_ports: &'static [u16],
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
/// are held until then; its routes and forwarding are undone then.
pub fn handle(conn: UnixStream, policy: &Policy) -> Result<()> {
    let fd = conn.as_raw_fd();
    let mut s = Session::default();
    while let Ok(req) = recv_msg::<Request>(fd) {
        let result: Result<Made> = match req {
            Request::CreateTun { addr, prefix } => {
                let addr = Ipv4Addr::from(addr);
                validate_create_tun(addr, prefix, policy.range).and_then(|block| {
                    anyhow::ensure!(
                        s.tuns.len() < MAX_TUNS_PER_CLIENT,
                        "too many TUNs for one client"
                    );
                    create_tun(addr, block).map(|dev| Made::Device(addr, block, dev))
                })
            }
            Request::BindDns { addr } => {
                let addr = Ipv4Addr::from(addr);
                validate_bind_dns(addr, crate::DNS_PORT, policy.range)
                    .and_then(|()| {
                        anyhow::ensure!(
                            addr == Ipv4Addr::LOCALHOST || s.tuns.iter().any(|t| t.addr == addr),
                            "refusing BindPrivPort: {addr} is not the address of a TUN created for this client"
                        );
                        bind_dns(addr)
                    })
                    .map(Made::Fd)
            }
            Request::AddRoute { tun, net, prefix } => {
                s.add_route(tun, net, prefix).map(|()| Made::Nothing)
            }
            Request::DelRoute { tun, net, prefix } => {
                s.del_route(tun, net, prefix).map(|()| Made::Nothing)
            }
            Request::Forward { tun, routes } => s.forward(tun, &routes).map(|()| Made::Nothing),
            Request::BindDnsOn { addr, port } => {
                let addr = Ipv4Addr::from(addr);
                validate_bind_dns_on(addr, port, policy.range, policy.loopback_dns_ports)
                    .and_then(|()| {
                        anyhow::ensure!(
                            addr == Ipv4Addr::LOCALHOST || s.tuns.iter().any(|t| t.addr == addr),
                            "refusing BindPrivPort: {addr} is not the address of a TUN created for this client"
                        );
                        bind_dns_on(addr, port)
                    })
                    .map(Made::Fd)
            }
        };
        match result {
            Ok(Made::Nothing) => send_msg(fd, &Reply::Ok)?,
            Ok(made) => {
                send_msg(fd, &Reply::OkFd)?;
                match made {
                    Made::Device(addr, block, dev) => {
                        send_fd(fd, dev.as_raw_fd())?;
                        tracing::info!("privhelper: created TUN {addr}");
                        let name = {
                            use tun::AbstractDevice;
                            dev.tun_name().unwrap_or_default()
                        };
                        s.tuns.push(Tun {
                            addr,
                            block,
                            name,
                            dev,
                        });
                    }
                    Made::Fd(sock) => {
                        send_fd(fd, sock.as_raw_fd())?;
                        s.socks.push(sock);
                    }
                    Made::Nothing => {}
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
    s.undo();
    Ok(())
}

/// What one client holds.
#[derive(Default)]
struct Session {
    tuns: Vec<Tun>,
    socks: Vec<OwnedFd>,
    /// Routes added into this client's TUNs: (TUN name, range).
    routes: Vec<(String, Range)>,
    /// TUN names this client forwards from.
    forwarding: Vec<String>,
}

struct Tun {
    addr: Ipv4Addr,
    block: Range,
    name: String,
    #[allow(dead_code)] // held: the interface lives as long as this fd
    dev: tun::Device,
}

impl Session {
    fn tun(&self, addr: [u8; 4]) -> Result<&Tun> {
        let addr = Ipv4Addr::from(addr);
        let t = self.tuns.iter().find(|t| t.addr == addr).with_context(|| {
            format!("refusing: {addr} is not the address of a TUN created for this client")
        })?;
        anyhow::ensure!(
            !t.name.is_empty(),
            "the TUN at {addr} has no interface name"
        );
        Ok(t)
    }

    fn add_route(&mut self, tun: [u8; 4], net: [u8; 4], prefix: u8) -> Result<()> {
        let name = self.tun(tun)?.name.clone();
        let r = routes::validate_route(
            Range {
                net: net.into(),
                prefix,
            },
            &routes::local_addrs(),
        )?;
        if self.routes.iter().any(|(n, x)| *n == name && *x == r) {
            return Ok(());
        }
        anyhow::ensure!(
            self.routes.len() < routes::MAX_ROUTES,
            "too many routes for one client"
        );
        routes::add_route(r, &name)?;
        self.routes.push((name, r));
        Ok(())
    }

    fn del_route(&mut self, tun: [u8; 4], net: [u8; 4], prefix: u8) -> Result<()> {
        let name = self.tun(tun)?.name.clone();
        let r = Range {
            net: net.into(),
            prefix,
        };
        let before = self.routes.len();
        self.routes.retain(|(n, x)| !(*n == name && *x == r));
        anyhow::ensure!(
            self.routes.len() < before,
            "refusing: {r} was not routed into {name} by this client"
        );
        routes::del_route(r, &name);
        Ok(())
    }

    fn forward(&mut self, tun: [u8; 4], wanted: &[([u8; 4], u8)]) -> Result<()> {
        let t = self.tun(tun)?;
        let (name, block) = (t.name.clone(), t.block);
        anyhow::ensure!(
            wanted.len() <= routes::MAX_ROUTES,
            "too many ranges to forward"
        );
        let ranges = wanted
            .iter()
            .map(|(net, prefix)| {
                routes::validate_lan_range(Range {
                    net: (*net).into(),
                    prefix: *prefix,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        routes::set_forward(&name, block, &ranges)?;
        self.forwarding.retain(|n| *n != name);
        if !ranges.is_empty() {
            self.forwarding.push(name);
        }
        Ok(())
    }

    /// Undo routes and forwarding before the devices go away.
    fn undo(&mut self) {
        for (name, r) in self.routes.drain(..) {
            routes::del_route(r, &name);
        }
        for name in self.forwarding.drain(..) {
            routes::clear_forward(&name);
        }
    }
}

enum Made {
    Device(Ipv4Addr, Range, tun::Device),
    Fd(OwnedFd),
    Nothing,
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
            range: Range::CGNAT, loopback_dns_ports: &[],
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
            range: Range::parse("100.70.0.0/16").unwrap(), loopback_dns_ports: &[],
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

    #[test]
    fn routes_and_forwarding_only_on_this_clients_tun() {
        let (_dir, path) = served(Policy {
            allowed_uid: me(),
            range: Range::CGNAT, loopback_dns_ports: &[],
        });
        let mut c = Client::connect(&path).unwrap();
        let lan = Range::parse("192.168.77.0/24").unwrap();
        let tun = Ipv4Addr::new(100, 64, 0, 9);
        let err = c.add_route(tun, lan).unwrap_err();
        assert!(
            format!("{err:#}").contains("not the address of a TUN"),
            "{err:#}"
        );
        let err = c.forward(tun, &[lan]).unwrap_err();
        assert!(
            format!("{err:#}").contains("not the address of a TUN"),
            "{err:#}"
        );
        let err = c.del_route(tun, lan).unwrap_err();
        assert!(
            format!("{err:#}").contains("not the address of a TUN"),
            "{err:#}"
        );
    }
}
