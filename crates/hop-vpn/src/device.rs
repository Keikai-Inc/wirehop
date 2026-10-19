//! The packet device under the data plane: a TUN, created directly when this
//! process is privileged, or wrapped from an fd that `hop-privhelper` (or hop's
//! privsep monitor) created and passed over.

use std::future::Future;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::pin::Pin;

use anyhow::{Context, Result};

pub use hop_privhelper::{Client as Helper, Range};

/// A boxed, sendable future (the hook and device traits return these so they
/// stay object-safe).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Something that reads and writes whole IP packets. A TUN in production; a
/// channel pair in tests.
pub trait PacketDevice: Send + Sync + 'static {
    /// Write one packet.
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, std::io::Result<usize>>;
    /// Read one packet into `buf`, returning its length.
    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>>;
    /// The interface name, if this is a kernel device (routes are added to it).
    fn name(&self) -> Option<String> {
        None
    }
}

impl PacketDevice for tun::AsyncDevice {
    fn send<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(tun::AsyncDevice::send(self, packet))
    }
    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, std::io::Result<usize>> {
        Box::pin(tun::AsyncDevice::recv(self, buf))
    }
    fn name(&self) -> Option<String> {
        use tun::AbstractDevice;
        self.tun_name().ok()
    }
}

/// Create a TUN at `addr` for `block`, route the block to it, and bring it up.
/// Needs root (or `CAP_NET_ADMIN`); an unprivileged process asks the helper
/// instead ([`Helper::create_tun`] then [`tun_from_fd`]).
pub fn create_tun(addr: Ipv4Addr, block: Range) -> Result<tun::AsyncDevice> {
    let block = hop_privhelper::validate_create_tun(addr, block.prefix, block)?;
    let dev = hop_privhelper::create_tun(addr, block)?;
    tun::AsyncDevice::new(dev).context("wrapping the TUN for async I/O")
}

/// Create hop's warren TUN (`addr` in `100.64.0.0/10`, the whole /10 routed to
/// it) and keep the route asserted (macOS flushes it on sleep/wake).
pub fn create_warren_tun(addr: Ipv4Addr) -> Result<tun::AsyncDevice> {
    let dev = create_tun(addr, Range::CGNAT)?;
    spawn_route_enforcer();
    Ok(dev)
}

/// Wrap a TUN fd created by a privileged process. Only wraps: the device was
/// already configured by whoever had the rights to configure it.
pub fn tun_from_fd(fd: OwnedFd) -> Result<tun::AsyncDevice> {
    use std::os::fd::IntoRawFd;
    let mut config = tun::configure();
    config.raw_fd(fd.into_raw_fd());
    tun::create_as_async(&config).map_err(|e| anyhow::anyhow!("wrapping passed TUN fd: {e}"))
}

/// Wrap a UDP socket fd (the helper's DNS bind) for tokio.
pub fn udp_from_fd(fd: OwnedFd) -> Result<tokio::net::UdpSocket> {
    let sock = std::net::UdpSocket::from(fd);
    sock.set_nonblocking(true)
        .context("setting the passed UDP socket non-blocking")?;
    tokio::net::UdpSocket::from_std(sock).context("wrapping the passed UDP socket for tokio")
}

/// Pin the warren `100.64.0.0/10` route to `iface` (macOS; a no-op on Linux,
/// whose kernel installs it from the netmask). Needs root.
pub fn ensure_warren_route(iface: &str) -> Result<()> {
    hop_privhelper::ensure_route(Range::CGNAT, iface)
}

/// The interface holding an address in `100.64.0.0/10`, if one is up.
#[cfg(target_os = "macos")]
pub fn warren_tun_iface() -> Option<String> {
    let addrs = nix::ifaddrs::getifaddrs().ok()?;
    for ifa in addrs {
        if let Some(v4) = ifa.address.and_then(|a| a.as_sockaddr_in().map(|s| s.ip()))
            && crate::is_virtual_addr(v4)
        {
            return Some(ifa.interface_name);
        }
    }
    None
}

/// Every 30 s re-find the warren TUN and re-assert its /10 route, so a route
/// flushed by sleep/wake or a network change comes back without a restart.
/// macOS only (Linux keeps the interface route); must run as root. One per
/// process.
#[cfg(target_os = "macos")]
pub fn spawn_route_enforcer() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(30));
            if let Some(iface) = warren_tun_iface()
                && let Err(e) = ensure_warren_route(&iface)
            {
                tracing::debug!("vpn: route re-assert on {iface} failed: {e:#}");
            }
        }
    });
}

#[cfg(not(target_os = "macos"))]
pub fn spawn_route_enforcer() {}
