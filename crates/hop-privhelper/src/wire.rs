//! The socket plumbing between a privileged process and an unprivileged one:
//! length-prefixed bincode messages on a unix stream, and file descriptors
//! passed with `SCM_RIGHTS`. hop's privsep monitor/worker channel and the
//! helper's client socket both use it.

use std::io::{IoSlice, IoSliceMut};
use std::os::fd::{OwnedFd, RawFd};

use anyhow::{Context, Result};
use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};

/// Cap on a single control message (defensive — these are tiny structs).
const MAX_CTRL_MSG: usize = 64 * 1024;

/// Write all of `buf` to a raw socket fd, looping over short writes.
fn write_all(sock: RawFd, buf: &[u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe {
            libc::write(
                sock,
                buf[off..].as_ptr() as *const libc::c_void,
                buf.len() - off,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e).context("write to control socket");
        }
        if n == 0 {
            anyhow::bail!("control socket closed mid-write");
        }
        off += n as usize;
    }
    Ok(())
}

/// Read exactly `buf.len()` bytes from a raw socket fd.
fn read_exact(sock: RawFd, buf: &mut [u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe {
            libc::read(
                sock,
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e).context("read from control socket");
        }
        if n == 0 {
            anyhow::bail!("control socket closed mid-read");
        }
        off += n as usize;
    }
    Ok(())
}

/// Send a length-prefixed, bincode-encoded control message.
pub fn send_msg<T: serde::Serialize>(sock: RawFd, msg: &T) -> Result<()> {
    let bytes = bincode::serde::encode_to_vec(msg, bincode::config::standard())
        .context("encoding control message")?;
    anyhow::ensure!(bytes.len() <= MAX_CTRL_MSG, "control message too large");
    write_all(sock, &(bytes.len() as u32).to_be_bytes())?;
    write_all(sock, &bytes)
}

/// Receive a length-prefixed, bincode-encoded control message.
pub fn recv_msg<T: serde::de::DeserializeOwned>(sock: RawFd) -> Result<T> {
    let mut len_buf = [0u8; 4];
    read_exact(sock, &mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    anyhow::ensure!(
        len <= MAX_CTRL_MSG,
        "control message length {len} exceeds cap"
    );
    let mut buf = vec![0u8; len];
    read_exact(sock, &mut buf)?;
    let (msg, _) = bincode::serde::decode_from_slice(&buf, bincode::config::standard())
        .context("decoding control message")?;
    Ok(msg)
}

/// Send a single file descriptor over `sock` via `SCM_RIGHTS`, with one byte of
/// in-band data (some platforms require ≥1 real byte alongside the ancillary
/// data). The kernel duplicates `fd` into the receiver; the sender keeps its own
/// copy (so it can remain the canonical owner that keeps the device alive).
pub fn send_fd(sock: RawFd, fd: RawFd) -> Result<()> {
    let fds = [fd];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    let iov = [IoSlice::new(&[0u8])];
    sendmsg::<()>(sock, &iov, &cmsgs, MsgFlags::empty(), None).context("sendmsg SCM_RIGHTS")?;
    Ok(())
}

/// Receive a single file descriptor sent via [`send_fd`]. Returns an [`OwnedFd`]
/// so the caller's drop closes it deterministically.
pub fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    use std::os::fd::FromRawFd;

    let mut data = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut data)];
    let mut cmsg_space = nix::cmsg_space!(RawFd);
    let msg = recvmsg::<()>(sock, &mut iov, Some(&mut cmsg_space), MsgFlags::empty())
        .context("recvmsg SCM_RIGHTS")?;
    for cmsg in msg.cmsgs().context("decoding control messages")? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg
            && let Some(&fd) = fds.first()
        {
            // SAFETY: the kernel just installed this fd into our table.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    anyhow::bail!("no file descriptor in control message");
}

/// Send several file descriptors in one `SCM_RIGHTS` message (kept as a single
/// ancillary block so the receiver gets them atomically, in order). Used by
/// `SpawnExec`, which hands back stdin/stdout/stderr + a status pipe at once.
pub fn send_fds(sock: RawFd, fds: &[RawFd]) -> Result<()> {
    let cmsgs = [ControlMessage::ScmRights(fds)];
    let count = [fds.len() as u8];
    let iov = [IoSlice::new(&count)];
    sendmsg::<()>(sock, &iov, &cmsgs, MsgFlags::empty(), None).context("sendmsg SCM_RIGHTS (n)")?;
    Ok(())
}

/// Receive exactly `n` file descriptors sent via [`send_fds`], in order.
pub fn recv_fds(sock: RawFd, n: usize) -> Result<Vec<OwnedFd>> {
    use std::os::fd::FromRawFd;

    let mut data = [0u8; 1];
    let mut iov = [IoSliceMut::new(&mut data)];
    // Space for up to `n` fds in the ancillary buffer.
    let mut cmsg_space =
        vec![0u8; unsafe { libc::CMSG_SPACE((n * std::mem::size_of::<RawFd>()) as u32) } as usize];
    let msg = recvmsg::<()>(sock, &mut iov, Some(&mut cmsg_space), MsgFlags::empty())
        .context("recvmsg SCM_RIGHTS (n)")?;
    let mut out = Vec::with_capacity(n);
    for cmsg in msg.cmsgs().context("decoding control messages")? {
        if let ControlMessageOwned::ScmRights(fds) = cmsg {
            for fd in fds {
                // SAFETY: the kernel just installed these fds into our table.
                out.push(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }
    anyhow::ensure!(
        out.len() == n,
        "expected {n} file descriptors, received {}",
        out.len()
    );
    Ok(out)
}

/// A connected, anonymous `AF_UNIX` stream pair (macOS has no
/// `SOCK_SEQPACKET`, so messages are length-prefixed over a stream).
pub fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    use nix::sys::socket::{AddressFamily, SockFlag, SockType};
    nix::sys::socket::socketpair(
        AddressFamily::Unix,
        SockType::Stream,
        None,
        SockFlag::empty(),
    )
    .context("creating socketpair")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    #[test]
    fn messages_round_trip() {
        let (a, b) = socketpair().unwrap();
        let msg = crate::Request::CreateTun {
            addr: [100, 64, 0, 9],
            prefix: 10,
        };
        send_msg(a.as_raw_fd(), &msg).unwrap();
        assert_eq!(recv_msg::<crate::Request>(b.as_raw_fd()).unwrap(), msg);
    }

    #[test]
    fn scm_rights_round_trips_a_pipe_fd() {
        let (a, b) = socketpair().unwrap();
        let (pr, mut pw) = std::io::pipe().unwrap();
        pw.write_all(b"helper-ok").unwrap();
        drop(pw);
        send_fd(a.as_raw_fd(), pr.as_raw_fd()).unwrap();
        drop(pr);
        let mut s = String::new();
        std::fs::File::from(recv_fd(b.as_raw_fd()).unwrap())
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "helper-ok");
    }
}
