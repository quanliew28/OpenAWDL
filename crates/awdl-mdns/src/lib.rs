//! mDNS/DNS-SD browsing and resolution on one interface.
//!
//! This is the browse half of the former `awdl-lab` mDNS module: a
//! `simple-dns` codec, an interface-bound UDP socket (`SO_BINDTODEVICE`,
//! `ff02::fb` joined on that interface, multicast output pinned to it) and a
//! small PTR -> SRV -> AAAA resolver. It never opens a socket on another
//! interface: packets whose received scope names another interface are
//! dropped ([`same_link`]).
//!
//! Advertisers stay with their callers; `awdl-lab` keeps its record shapes
//! and `owly-airdrop`'s definitions.
//!
//! Why `simple-dns`: it is a pure-Rust message codec with no C dependencies,
//! builds for `aarch64-linux-android`, and has no interest in sockets, so
//! the interface pinning stays visible here instead of in a daemon that
//! browses every interface.

mod browse;
mod codec;
pub mod resolver;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod socket;

pub use browse::{Event, Summary, browse};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use codec::link_local_addr;
pub use codec::{Error, link_local_from_proc, local_name, parse, query, record_line, same_link};
pub use resolver::{Receiver, Resolver};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use socket::{MdnsSocket, ifindex};

/// The mDNS port.
pub const MDNS_PORT: u16 = 5353;
/// `ff02::fb`, the link-local mDNS group.
pub const MDNS_GROUP: std::net::Ipv6Addr = std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// RFC 6762 §17: the largest message, on any link.
pub const MAX_PACKET: usize = 9000;
/// Enough distinct instances to track for follow-up questions.
pub const MAX_INSTANCES: usize = 32;
/// A browse repeats its questions this often, because an AWDL peer is on our
/// channel in only some slots.
pub const QUERY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Packets handled per wakeup before the loop re-checks its timers.
pub const BURST: usize = 16;
