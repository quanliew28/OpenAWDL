//! A blocking generic-netlink client for nl80211.
//!
//! [`Client::request`] sends one command and collects its replies;
//! unsolicited messages that arrive meanwhile (frame RX, TX status, multicast
//! events) are queued for [`Client::next_event`].

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use super::*;

/// How long [`Client::request`] waits for each reply datagram.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// `SOL_NETLINK` and `NETLINK_ADD_MEMBERSHIP` from <linux/netlink.h>.
const SOL_NETLINK: libc::c_int = 270;
const NETLINK_ADD_MEMBERSHIP: libc::c_int = 1;

/// Why an nl80211 exchange failed.
#[derive(Debug)]
pub enum Error {
    /// A socket call failed; `EACCES`/`EPERM` usually means SELinux or DAC.
    Io(io::Error),
    /// The kernel has no nl80211 generic-netlink family.
    NoNl80211,
    /// The kernel answered with an errno.
    Kernel(i32),
    /// The reply could not be parsed.
    Malformed,
    /// No reply arrived in time.
    Timeout,
}

/// The wiphy dump's error type (the client's).
pub type DumpError = Error;

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "netlink socket: {e}"),
            Self::NoNl80211 => f.write_str("nl80211 family not registered"),
            Self::Kernel(e) => write!(f, "kernel error: {}", io::Error::from_raw_os_error(*e)),
            Self::Malformed => f.write_str("malformed netlink reply"),
            Self::Timeout => f.write_str("no netlink reply in time"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

/// Reads every wiphy's advertised capabilities. Sends only `GET` requests.
pub fn dump_wiphys() -> Result<Vec<Wiphy>, Error> {
    let mut client = Client::connect()?;
    let bodies = client.request(
        NL80211_CMD_GET_WIPHY,
        true,
        &[(NL80211_ATTR_SPLIT_WIPHY_DUMP, &[])],
    )?;
    let mut dump = WiphyDump::default();
    for body in &bodies {
        dump.push(body)?;
    }
    Ok(dump.finish())
}

/// An open nl80211 socket.
pub struct Client {
    sock: OwnedFd,
    family: u16,
    /// The controller's reply describing nl80211 (for multicast groups).
    family_desc: Vec<u8>,
    seq: u32,
    events: VecDeque<Vec<u8>>,
    buf: Vec<u8>,
}

impl Client {
    /// Opens a socket and resolves the nl80211 family.
    pub fn connect() -> Result<Self, Error> {
        let mut client = Self {
            sock: open().map_err(Error::Io)?,
            family: 0,
            family_desc: Vec::new(),
            seq: 0,
            events: VecDeque::new(),
            buf: vec![0u8; 64 * 1024],
        };
        let replies = client
            .exchange(
                GENL_ID_CTRL,
                NLM_F_REQUEST | NLM_F_ACK,
                CTRL_CMD_GETFAMILY,
                &[(CTRL_ATTR_FAMILY_NAME, b"nl80211\0")],
            )
            .map_err(|e| match e {
                Error::Kernel(code) if code == libc::ENOENT => Error::NoNl80211,
                e => e,
            })?;
        let desc = replies.into_iter().next().ok_or(Error::NoNl80211)?;
        client.family = family_id(&desc)?.ok_or(Error::NoNl80211)?;
        client.family_desc = desc;
        Ok(client)
    }

    /// The nl80211 family id.
    pub fn family(&self) -> u16 {
        self.family
    }

    /// Subscribes to an nl80211 multicast group such as `mlme`.
    pub fn join_group(&mut self, name: &str) -> Result<(), Error> {
        let id = mcast_group(&self.family_desc, name)?.ok_or(Error::Malformed)?;
        let id = id as libc::c_int;
        // SAFETY: `id` is a live c_int and its size is passed with it.
        let rc = unsafe {
            libc::setsockopt(
                self.sock.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_ADD_MEMBERSHIP,
                (&raw const id).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Sends nl80211 command `cmd` and returns the body (generic-netlink
    /// header onward) of every reply, in order. A dump reads until
    /// `NLMSG_DONE`; anything else asks for, and waits for, the ACK.
    pub fn request(
        &mut self,
        cmd: u8,
        dump: bool,
        attrs: &[(u16, &[u8])],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { NLM_F_ACK };
        self.exchange(self.family, flags, cmd, attrs)
    }

    /// The next unsolicited nl80211 message body, waiting up to `timeout`.
    /// `Ok(None)` when nothing arrived.
    pub fn next_event(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, Error> {
        if let Some(ev) = self.events.pop_front() {
            return Ok(Some(ev));
        }
        match self.recv(timeout) {
            Ok(n) => {
                let family = self.family;
                for msg in messages(&self.buf[..n])? {
                    if msg.kind == family {
                        self.events.push_back(msg.body.to_vec());
                    }
                }
                Ok(self.events.pop_front())
            }
            Err(Error::Timeout) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn exchange(
        &mut self,
        family: u16,
        flags: u16,
        cmd: u8,
        attrs: &[(u16, &[u8])],
    ) -> Result<Vec<Vec<u8>>, Error> {
        self.seq = self.seq.wrapping_add(1).max(1);
        let seq = self.seq;
        let msg = request(family, flags, seq, cmd, attrs);
        // SAFETY: `msg` is a live slice and its length is passed with it. A
        // bound netlink socket with no destination sends to the kernel.
        let n = unsafe { libc::send(self.sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if n < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }

        let mut replies = Vec::new();
        loop {
            let n = self.recv(REPLY_TIMEOUT)?;
            for msg in messages(&self.buf[..n])? {
                if msg.seq != seq {
                    if msg.kind == self.family {
                        self.events.push_back(msg.body.to_vec());
                    }
                    continue;
                }
                match msg.kind {
                    NLMSG_DONE => return Ok(replies),
                    NLMSG_ERROR => {
                        return match error_code(msg.body)? {
                            0 => Ok(replies),
                            e => Err(Error::Kernel(-e)),
                        };
                    }
                    _ => replies.push(msg.body.to_vec()),
                }
            }
        }
    }

    /// Receives one datagram into `self.buf`, returning its length.
    fn recv(&mut self, timeout: Duration) -> Result<usize, Error> {
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY: `tv` is a live timeval and its size is passed with it.
        let rc = unsafe {
            libc::setsockopt(
                self.sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }
        loop {
            // SAFETY: `buf` is writable for `buf.len()` bytes.
            let n = unsafe {
                libc::recv(
                    self.sock.as_raw_fd(),
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                    0,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => return Err(Error::Timeout),
                _ => return Err(Error::Io(err)),
            }
        }
    }
}

fn open() -> io::Result<OwnedFd> {
    // SAFETY: socket(2) takes no pointers; the result is checked below.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_GENERIC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly created descriptor owned by nobody else.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    // SAFETY: sockaddr_nl is plain data for which all-zero is valid.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `addr` is a valid sockaddr_nl and the length matches its size.
    let rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}
