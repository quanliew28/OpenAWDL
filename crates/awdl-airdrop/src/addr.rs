//! Scoped IPv6 addresses, such as `fe80::1%awdl0`, and interface lookup.

use std::fmt;
use std::net::{Ipv6Addr, SocketAddrV6};

/// An IPv6 address and the interface index that scopes a link-local route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopedAddr {
    /// The address itself.
    pub ip: Ipv6Addr,
    /// The interface index; `0` means the OS picks one.
    pub scope: u32,
}

impl ScopedAddr {
    /// Builds the socket address for `port`.
    pub fn socket(self, port: u16) -> SocketAddrV6 {
        SocketAddrV6::new(self.ip, port, 0, self.scope)
    }
}

impl fmt::Display for ScopedAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.scope == 0 {
            write!(f, "[{}]", self.ip)
        } else {
            write!(f, "[{}%{}]", self.ip, self.scope)
        }
    }
}

/// Parses an IPv6 address with an optional `%zone`, and an optional
/// `--interface` default for the zone. The zone is an interface name or a
/// numeric index.
pub fn parse(text: &str, interface: Option<&str>) -> Result<ScopedAddr, String> {
    let (ip_text, zone) = match text.rsplit_once('%') {
        Some((ip, zone)) => (ip, Some(zone)),
        None => (text, None),
    };
    let ip: Ipv6Addr = ip_text
        .parse()
        .map_err(|e| format!("{text}: not an IPv6 address ({e})"))?;
    let zone = zone.or(interface);
    let scope = match zone {
        Some(zone) if !zone.is_empty() => index(zone)?,
        _ => 0,
    };
    Ok(ScopedAddr { ip, scope })
}

/// Resolves an interface name (or decimal index) to its index.
pub fn index(zone: &str) -> Result<u32, String> {
    if let Ok(index) = zone.parse::<u32>() {
        return Ok(index);
    }
    #[cfg(unix)]
    {
        use std::ffi::CString;

        let name = CString::new(zone).map_err(|_| format!("{zone}: contains a NUL"))?;
        // SAFETY: `name` is a valid NUL-terminated string for the duration of
        // the call. if_nametoindex reads it and returns 0 on failure.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("{zone}: {err}"));
        }
        Ok(index)
    }
    #[cfg(not(unix))]
    {
        Err(format!(
            "{zone}: interface names need a numeric scope on this platform"
        ))
    }
}

/// Finds `interface`'s IPv6 link-local address and index.
pub fn link_local(interface: &str) -> Result<ScopedAddr, String> {
    let scope = index(interface)?;
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        use std::ptr;

        // SAFETY: getifaddrs allocates a list of ifaddrs; freeifaddrs releases
        // it. Every pointer is checked before dereference.
        let mut head: *mut libc::ifaddrs = ptr::null_mut();
        // SAFETY: head is a valid out-pointer; the call fills it or fails.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(format!(
                "{interface}: getifaddrs: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut found = None;
        let mut current = head;
        while !current.is_null() {
            // SAFETY: `current` is one node of the list just fetched.
            let ifa = unsafe { &*current };
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                // SAFETY: ifa_name is a NUL-terminated string owned by the
                // list.
                let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
                // SAFETY: ifa_addr points to a sockaddr whose family we read
                // before casting it to sockaddr_in6.
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if name.to_bytes() == interface.as_bytes() && family == libc::AF_INET6 {
                    // SAFETY: sa_family says AF_INET6, so the cast is valid.
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if ip.is_unicast_link_local() {
                        found = Some(ip);
                        break;
                    }
                }
            }
            // SAFETY: ifa_next is the next node or null.
            current = ifa.ifa_next;
        }
        // SAFETY: head came from getifaddrs and is freed exactly once.
        unsafe { libc::freeifaddrs(head) };
        found
            .map(|ip| ScopedAddr { ip, scope })
            .ok_or_else(|| format!("{interface} has no IPv6 link-local address"))
    }
    #[cfg(not(unix))]
    {
        let _ = scope;
        Err(format!(
            "{interface}: automatic link-local lookup is unix-only"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_bare_address() {
        let addr = parse("fe80::1", None).unwrap();
        assert_eq!(addr.ip, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(addr.scope, 0);
    }

    #[test]
    fn parses_a_numeric_zone_and_an_interface_default() {
        assert_eq!(parse("fe80::1%7", None).unwrap().scope, 7);
        assert_eq!(parse("fe80::1", Some("7")).unwrap().scope, 7);
        assert_eq!(parse("fe80::1%9", Some("7")).unwrap().scope, 9);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("not-an-address", None).is_err());
        assert!(parse("192.0.2.1", None).is_err());
    }

    #[test]
    fn loopback_is_unscoped() {
        assert_eq!(parse("::1", None).unwrap().socket(8770).port(), 8770);
        assert_eq!(parse("::1", None).unwrap().socket(8770).scope_id(), 0);
    }
}
