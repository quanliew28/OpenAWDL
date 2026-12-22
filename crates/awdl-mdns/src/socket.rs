//! One IPv6 UDP socket pinned to an interface.

use std::ffi::CString;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::{MAX_PACKET, MDNS_GROUP, MDNS_PORT};

/// The interface index of `ifname`.
pub fn ifindex(ifname: &str) -> Result<u32, String> {
    let name = CString::new(ifname).map_err(|_| "a NUL in the interface name".to_string())?;
    // SAFETY: `name` is a valid NUL-terminated string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err(format!("{ifname}: {}", io::Error::last_os_error()))
    } else {
        Ok(index)
    }
}

/// One IPv6 UDP socket pinned to `ifname`.
pub struct MdnsSocket {
    fd: OwnedFd,
    ifindex: u32,
    buf: Vec<u8>,
    ifname: String,
}

impl MdnsSocket {
    /// Binds `[::]:5353` to `ifname`, joins `ff02::fb` there and selects it
    /// for multicast output.
    pub fn open(ifname: &str) -> Result<MdnsSocket, String> {
        let ifindex = ifindex(ifname)?;
        // SAFETY: socket(2) takes no pointers.
        let fd = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                libc::IPPROTO_UDP,
            )
        };
        if fd < 0 {
            return Err(format!("socket: {}", io::Error::last_os_error()));
        }
        // SAFETY: fd is a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw = fd.as_raw_fd();

        set_int(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        set_int(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        set_int(raw, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
        let name = CString::new(ifname).map_err(|_| "a NUL in the interface name".to_string())?;
        // SAFETY: name is a valid C string of len+1 bytes, as
        // SO_BINDTODEVICE expects on Linux/Android.
        let r = unsafe {
            libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                (name.as_bytes().len() + 1) as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(format!(
                "SO_BINDTODEVICE {ifname}: {}",
                io::Error::last_os_error()
            ));
        }

        // SAFETY: sockaddr_in6 is plain old data; all-zero is valid.
        let mut local: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        local.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        local.sin6_port = MDNS_PORT.to_be();
        // SAFETY: local is valid for the bind below.
        if unsafe {
            libc::bind(
                raw,
                (&local as *const libc::sockaddr_in6).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "bind [::]:{MDNS_PORT}: {}",
                io::Error::last_os_error()
            ));
        }

        let mreq = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr {
                s6_addr: MDNS_GROUP.octets(),
            },
            ipv6mr_interface: ifindex as _,
        };
        // SAFETY: mreq is a valid ipv6_mreq for the size given.
        if unsafe {
            libc::setsockopt(
                raw,
                libc::IPPROTO_IPV6,
                libc::IPV6_ADD_MEMBERSHIP,
                (&mreq as *const libc::ipv6_mreq).cast(),
                std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(format!(
                "join ff02::fb on {ifname}: {}",
                io::Error::last_os_error()
            ));
        }
        set_int(
            raw,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            ifindex as i32,
        )?;
        set_int(raw, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 255)?;
        set_int(raw, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;

        Ok(MdnsSocket {
            fd,
            ifindex,
            buf: vec![0; MAX_PACKET + 1],
            ifname: ifname.to_string(),
        })
    }

    /// The interface index this socket is pinned to.
    pub fn ifindex(&self) -> u32 {
        self.ifindex
    }

    /// The interface name.
    pub fn ifname(&self) -> &str {
        &self.ifname
    }

    /// Waits up to `timeout`; true when a datagram is readable.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: pfd is a valid pollfd for the call.
        let n = unsafe { libc::poll(&mut pfd, 1, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(e);
        }
        Ok(pfd.revents & (libc::POLLIN | libc::POLLERR) != 0)
    }

    /// One datagram and its source, without blocking; `Ok(None)` if no
    /// datagram is ready. A datagram larger than [`MAX_PACKET`] is reported
    /// as an error, not silently cut.
    pub fn recv(&mut self) -> io::Result<Option<(Vec<u8>, SocketAddrV6)>> {
        // SAFETY: sockaddr_in6 is plain old data; all-zero is valid.
        let mut from: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: buf and from are valid for writes of their sizes; the
        // kernel updates len.
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                self.buf.as_mut_ptr().cast(),
                self.buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                (&mut from as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(e)
            };
        }
        let n = n as usize;
        if n > MAX_PACKET {
            return Err(io::Error::other(format!(
                "datagram of {n} bytes is larger than mDNS allows"
            )));
        }
        let scope = from.sin6_scope_id;
        let addr = SocketAddrV6::new(
            Ipv6Addr::from(from.sin6_addr.s6_addr),
            u16::from_be(from.sin6_port),
            0,
            scope,
        );
        Ok(Some((self.buf[..n].to_vec(), addr)))
    }

    /// Sends one datagram to `ff02::fb:5353` on this interface.
    pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.send_to(bytes, &self.group_addr())
    }

    /// Sends one datagram to a specific address (a unicast answer), on this
    /// interface.
    pub fn send_to(&self, bytes: &[u8], to: &SocketAddrV6) -> io::Result<()> {
        // SAFETY: sockaddr_in6 is plain old data; all-zero is valid.
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = to.port().to_be();
        addr.sin6_addr = libc::in6_addr {
            s6_addr: to.ip().octets(),
        };
        addr.sin6_scope_id = to.scope_id();
        // SAFETY: bytes is valid for reads of its length, and addr is a
        // valid sockaddr_in6 for the size given.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                0,
                (&addr as *const libc::sockaddr_in6).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n as usize != bytes.len() {
            Err(io::ErrorKind::WriteZero.into())
        } else {
            Ok(())
        }
    }

    fn group_addr(&self) -> SocketAddrV6 {
        SocketAddrV6::new(MDNS_GROUP, MDNS_PORT, 0, self.ifindex)
    }
}

fn set_int(fd: RawFd, level: libc::c_int, name: libc::c_int, value: i32) -> Result<(), String> {
    // SAFETY: value is a valid int for the size given.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&value as *const i32).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if r < 0 {
        Err(format!(
            "setsockopt({level}, {name}): {}",
            io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}
