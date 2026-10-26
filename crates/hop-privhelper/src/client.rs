//! The unprivileged side: ask the helper for a TUN or a DNS socket.
//!
//! ```no_run
//! # fn main() -> anyhow::Result<()> {
//! let mut helper = hop_privhelper::Client::connect("/var/run/hop-privhelper.sock")?;
//! let tun_fd = helper.create_tun("100.70.0.9".parse()?, 16)?; // TUN + route for 100.70.0.0/16
//! let dns_fd = helper.bind_dns("100.70.0.9".parse()?)?;       // UDP 100.70.0.9:53
//! # let _ = (tun_fd, dns_fd); Ok(()) }
//! ```
//!
//! The helper keeps each device it created for as long as this client stays
//! connected; dropping the client lets the interfaces go away once the
//! returned fds are closed too.

use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{Context, Result};

use crate::wire::{recv_fd, recv_msg, send_msg};
use crate::{Range, Reply, Request};

/// A connection to the helper. Calls block briefly (a local round trip).
pub struct Client {
    sock: UnixStream,
}

impl Client {
    pub fn connect(path: impl AsRef<Path>) -> Result<Client> {
        let path = path.as_ref();
        let sock = UnixStream::connect(path).with_context(|| {
            format!("connecting to the privileged helper at {}", path.display())
        })?;
        Ok(Client { sock })
    }

    /// Use an already-connected stream (for example one end of a socketpair).
    pub fn from_stream(sock: UnixStream) -> Client {
        Client { sock }
    }

    /// A TUN at `addr` for the block `addr/prefix`, with the block routed to it.
    pub fn create_tun(&mut self, addr: Ipv4Addr, prefix: u8) -> Result<OwnedFd> {
        self.call(&Request::CreateTun {
            addr: addr.octets(),
            prefix,
        })
    }

    /// A UDP socket bound to `addr:53` (`addr` must be one of this client's TUN
    /// addresses, or loopback).
    pub fn bind_dns(&mut self, addr: Ipv4Addr) -> Result<OwnedFd> {
        self.call(&Request::BindDns {
            addr: addr.octets(),
        })
    }

    /// A UDP socket bound to `addr:port`: a product's own MagicDNS port on
    /// loopback, which the helper's policy must list. A helper older than
    /// this request closes the connection, so ask on a connection of its own.
    pub fn bind_dns_on(&mut self, addr: Ipv4Addr, port: u16) -> Result<OwnedFd> {
        self.call(&Request::BindDnsOn {
            addr: addr.octets(),
            port,
        })
    }

    /// Route the LAN range `range` into this client's TUN at `tun` (a member
    /// using a gateway). Only RFC 1918 ranges that do not cover this host's own
    /// addresses are accepted.
    pub fn add_route(&mut self, tun: Ipv4Addr, range: Range) -> Result<()> {
        self.call_ok(&Request::AddRoute {
            tun: tun.octets(),
            net: range.net.octets(),
            prefix: range.prefix,
        })
    }

    /// Withdraw a route added with [`Client::add_route`].
    pub fn del_route(&mut self, tun: Ipv4Addr, range: Range) -> Result<()> {
        self.call_ok(&Request::DelRoute {
            tun: tun.octets(),
            net: range.net.octets(),
            prefix: range.prefix,
        })
    }

    /// Forward, with NAT, from this client's TUN at `tun` to exactly `routes`
    /// (a gateway); an empty list stops forwarding. Linux only.
    pub fn forward(&mut self, tun: Ipv4Addr, routes: &[Range]) -> Result<()> {
        self.call_ok(&Request::Forward {
            tun: tun.octets(),
            routes: routes.iter().map(|r| (r.net.octets(), r.prefix)).collect(),
        })
    }

    fn call(&mut self, req: &Request) -> Result<OwnedFd> {
        let fd = self.sock.as_raw_fd();
        send_msg(fd, req).context("sending to the privileged helper")?;
        match recv_msg::<Reply>(fd).context("reading the privileged helper's reply")? {
            Reply::OkFd => recv_fd(fd),
            Reply::Ok => anyhow::bail!("the privileged helper sent no fd"),
            Reply::Error { message } => anyhow::bail!("the privileged helper refused: {message}"),
        }
    }

    fn call_ok(&mut self, req: &Request) -> Result<()> {
        let fd = self.sock.as_raw_fd();
        send_msg(fd, req).context("sending to the privileged helper")?;
        match recv_msg::<Reply>(fd).context("reading the privileged helper's reply")? {
            Reply::Ok => Ok(()),
            Reply::OkFd => {
                drop(recv_fd(fd));
                anyhow::bail!("the privileged helper sent an unexpected fd")
            }
            Reply::Error { message } => anyhow::bail!("the privileged helper refused: {message}"),
        }
    }
}
