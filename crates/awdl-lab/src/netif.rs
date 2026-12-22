//! `awdl0`: the TAP link that carries owly-awdl's IPv6 packets, and the
//! routing that lets Android's policy routing reach it.
//!
//! Adapted from Owly's `owly-radio` (`native.rs`, `rtnl.rs`), MIT. Only what
//! a TAP and a few rtnetlink messages need is ported, on libc.
//!
//! # Frame budget
//!
//! The monitor interface opens with MTU 1500, so an AF_PACKET write is at
//! most 1500 + 14 (Ethernet header) + 4 (FCS) = 1518 bytes. An AWDL data
//! frame is 24 (802.11 header; 26 with QoS) + 16 (LLC/SNAP and the AWDL data
//! header) + the IPv6 packet. TAP MTU 1450 bounds the IPv6 packet at 1450
//! and the Ethernet frame at 1464, so the on-air frame is 24 + 16 + 1450 =
//! 1490 bytes (1492 with QoS): inside the monitor's 1518 and the kernel
//! patch's 2304. IPv6's minimum MTU, 1280, fits.
//!
//! # Routing
//!
//! netd routes Android by policy: its rules (priority 18000/19000/32000)
//! never fall through to the main table for unmarked sockets, so `ping6
//! fe80::peer%awdl0` fails even though the kernel has `fe80::/64 dev awdl0`
//! in main. This module owns a table (`TABLE`, 100 by default) holding
//! `fe80::/64 dev awdl0`, and adds a priority-4900 rule "to
//! fe80::<peer-eui64>/128 lookup TABLE" for each peer. The phone's reply to
//! that peer has the peer's address as its destination, so the same
//! destination rule routes it back; no iif/oif rule is needed for unicast.
//!
//! Link-local multicast (`ff02::fb` for mDNS) is different: the kernel's own
//! `ff00::/8 dev awdl0` lives in the local table, which the priority-0 rule
//! that netd keeps still reaches for a socket that selected the link, so it
//! already works. This module also owns an explicit `ff00::/8 dev awdl0` in [`TABLE`]
//! and an `oif awdl0` rule at [`RULE_PRIORITY`] as a belt-and-braces path.
//! An `oif` rule matches the packet's output interface, which only a socket
//! that selected `awdl0` has, so Android's own mDNS stack and every other
//! app keep their routes. Nothing here installs a default route or touches
//! another interface's routes or rules.
//!
//! # Ownership
//!
//! Every resource is either created by this session and therefore deleted by
//! it, or was already there and is then left alone for good. In detail:
//!
//! - the link is created with `IFF_TUN_EXCL`, so an existing `awdl0` is
//!   refused instead of adopted; a non-persistent TAP disappears when its
//!   descriptor closes;
//! - the address, the table route, the multicast route and the `oif` rule are
//!   added with `NLM_F_EXCL`; an `EEXIST` records `Foreign` and the entry is
//!   never deleted;
//! - a peer's neighbour entry belongs to this link, so it is always ours;
//! - a peer's rule that the kernel refused with `EEXIST` is `Foreign` and is
//!   not deleted (finding 1);
//! - a failed add rolls the whole peer transaction back: a neighbour added
//!   for a rule that could not be added is deleted again (finding 3);
//! - a failed delete keeps its ownership marker and is retried at close, then
//!   counted and reported (findings 4 and 5);
//! - an unanswered request is conservative ownership: the kernel may have
//!   done it, so close tries to delete it and reports the request as lost.
//!
//! Peer changes run through a small non-blocking control queue: [`TABLE`]'s
//! netlink socket is non-blocking, at most [`os::CONTROL_MAX`] requests are in
//! flight, and their acknowledgements are drained when the socket is readable
//! (or by the loop's next service call). Nothing on a peer event waits for
//! the kernel, so radio timers keep their deadlines (finding 10).
//!
//! # Termination
//!
//! SIGINT/SIGTERM set a flag that the session loop checks; the session then
//! leaves the loop, prints its summary and closes this link, which runs
//! [`Tap::close`]. The signal handler itself does no work.
//!
//! SIGKILL cannot run anything. Closing the descriptor is what deletes a
//! non-persistent TAP, so SIGKILL (which closes every descriptor) deletes the
//! link and with it the address, the permanent neighbours and — on kernels
//! that purge routes with their device — the table route. Netlink *rules* are
//! not attached to a link, so the per-peer `to fe80::/128` rules can stay
//! behind, and a table route may too.
//!
//! A signature is not proof of ownership. This module therefore keeps a
//! persistent [`journal`] of every object it creates: an intent before the
//! kernel request, a created mark after its acknowledgement, and a removed
//! mark after its delete. `awdl-lab netif-cleanup` and [`Tap::open`] replay
//! that journal and delete only entries whose exact live object (family,
//! table, priority, selectors, destination, output name and ifindex, link
//! name and ifindex) still matches what was recorded. Entries whose object is
//! gone are marked removed; a live object that does not match the record is
//! reported and left alone. The old signature sweep is gone from the default
//! path; `netif-cleanup --sweep-signature` keeps it as an explicit emergency
//! tool.
//!
//! One OpenAWDL session at a time is enforced with [`lock`]: `flock(2)` on a
//! file in the private state directory, with the recorded PID and `/proc`
//! start time used to recognise a stale leftover from a killed run.

#![allow(dead_code)] // monitor.rs's session loop integrates this next.

use std::net::Ipv6Addr;

use owly_awdl::{Ipv6Packet, MacAddr};

use journal::Object;

mod journal;
mod lock;
mod ownership;

/// `awdl0`'s MTU: see the frame budget above.
pub const TAP_MTU: u32 = 1450;
/// The policy table this link's route and per-peer rules live in.
pub const TABLE: u32 = 100;
/// The per-peer rules' preference: ahead of netd's (18000 and up).
pub const RULE_PRIORITY: u32 = 4900;

const LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0);
const MULTICAST: Ipv6Addr = Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0);
const ETHERNET_HEADER: usize = 14;
const IPV6_HEADER: usize = 40;
const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const RTM_GETNEIGH: u16 = 30;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;
const IFLA_ADDRESS: u16 = 1;
const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_FLAGS: u16 = 8;
const IFA_F_NODAD: u32 = 0x02;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const FRA_DST: u16 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_TABLE: u16 = 15;
const FRA_OIFNAME: u16 = 17;
const AF_UNSPEC: u8 = 0;
const AF_INET6: u8 = 10;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTN_MULTICAST: u8 = 2;
const RTPROT_STATIC: u8 = 4;
const FR_ACT_TO_TBL: u8 = 1;
const NUD_PERMANENT: u16 = 0x80;
const IFF_UP: u32 = 0x1;
/// The metric `addrconf_add_mroute` gives a device's `ff00::/8` route.
const IP6_RT_PRIO_ADDRCONF: u32 = 256;

/// The link's counters for the session summary. Attempts and deliveries are
/// separate so a TAP that refuses writes cannot hide behind the attempts
/// (finding 8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Frames read from the TAP.
    pub rx: u64,
    /// Frames dropped for carrying something other than IPv6.
    pub rx_non_ipv6: u64,
    /// Frames dropped for being too short for Ethernet and IPv6.
    pub rx_runt: u64,
    /// Packets offered to the TAP.
    pub tx_attempted: u64,
    /// Packets written to the TAP in full.
    pub tx: u64,
    /// Packets dropped because the TAP's queue was full.
    pub tx_full: u64,
    /// Packets dropped by another write error.
    pub tx_error: u64,
    /// Packets never written: larger than the TAP's MTU allows.
    pub tx_too_big: u64,
    /// Packets rejected because the kernel took only part of the frame.
    pub tx_short: u64,
    /// Failures adding or removing a peer's neighbour entry or rule.
    pub peer_errors: u64,
    /// Peers not tracked because the ownership table was full.
    pub peer_overflow: u64,
    /// Service calls that left requests waiting for room in the control
    /// queue (congestion; the requests are retried).
    pub control_full: u64,
    /// Peer requests with no kernel answer within the control timeout.
    pub control_timeout: u64,
    /// Control-socket send/receive errors and stray acknowledgements.
    pub control_errors: u64,
}

/// The modified EUI-64 link-local address of a peer's MAC (NET-1, NET-2).
pub fn peer_addr(mac: MacAddr) -> Ipv6Addr {
    mac.link_local()
}

/// Decodes one Ethernet frame into an IPv6 packet, counting why one was
/// dropped.
fn decode_frame(counters: &mut Counters, frame: &[u8]) -> Option<Ipv6Packet> {
    counters.rx += 1;
    if frame.len() < ETHERNET_HEADER || frame[12..14] != ETHERTYPE_IPV6 {
        counters.rx_non_ipv6 += u64::from(frame.len() >= ETHERNET_HEADER);
        counters.rx_runt += u64::from(frame.len() < ETHERNET_HEADER);
        return None;
    }
    if frame.len() < ETHERNET_HEADER + IPV6_HEADER {
        counters.rx_runt += 1;
        return None;
    }
    Ipv6Packet::from_ethernet(frame)
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Appends one rtnetlink attribute, padded to four bytes.
fn put_attr(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
    let len = 4 + value.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(align4(out.len()), 0);
}

/// Calls `f` for each well-formed attribute in `rest`.
fn each_attr<'a>(mut rest: &'a [u8], mut f: impl FnMut(u16, &'a [u8])) {
    while rest.len() >= 4 {
        let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        let ty = u16::from_ne_bytes([rest[2], rest[3]]);
        if len < 4 || len > rest.len() {
            return;
        }
        f(ty, &rest[4..len]);
        let next = align4(len);
        if next > rest.len() {
            return;
        }
        rest = &rest[next..];
    }
}

/// The first attribute of `ty`, if any.
fn attr(rest: &[u8], ty: u16) -> Option<&[u8]> {
    let mut found = None;
    each_attr(rest, |t, v| {
        if t == ty && found.is_none() {
            found = Some(v);
        }
    });
    found
}

/// One netlink message: header and payload.
fn nlmsg(ty: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut msg = Vec::with_capacity(len);
    msg.extend_from_slice(&(len as u32).to_ne_bytes());
    msg.extend_from_slice(&ty.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// `RTM_NEWLINK` carrying any of a MAC, an MTU, and `IFF_UP`.
fn link_msg(seq: u32, index: u32, mac: Option<[u8; 6]>, mtu: Option<u32>, up: bool) -> Vec<u8> {
    let mut body = vec![AF_UNSPEC, 0];
    body.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    body.extend_from_slice(&(index as i32).to_ne_bytes());
    body.extend_from_slice(&(if up { IFF_UP } else { 0 }).to_ne_bytes());
    body.extend_from_slice(&IFF_UP.to_ne_bytes());
    if let Some(mac) = mac {
        put_attr(&mut body, IFLA_ADDRESS, &mac);
    }
    if let Some(mtu) = mtu {
        put_attr(&mut body, IFLA_MTU, &mtu.to_ne_bytes());
    }
    nlmsg(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

/// `RTM_NEWADDR`/`RTM_DELADDR` for the link-local address, with
/// `IFA_F_NODAD`. A new address is exclusive so an existing one is foreign.
fn addr_msg(ty: u16, seq: u32, index: u32, addr: Ipv6Addr) -> Vec<u8> {
    let mut body = vec![AF_INET6, 64, IFA_F_NODAD as u8, RT_SCOPE_LINK];
    body.extend_from_slice(&index.to_ne_bytes());
    put_attr(&mut body, IFA_LOCAL, &addr.octets());
    put_attr(&mut body, IFA_ADDRESS, &addr.octets());
    put_attr(&mut body, IFA_FLAGS, &IFA_F_NODAD.to_ne_bytes());
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWADDR {
            NLM_F_CREATE | NLM_F_EXCL
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// `RTM_NEWNEIGH`/`RTM_DELNEIGH`: a permanent neighbour entry.
fn neigh_msg(ty: u16, seq: u32, index: u32, addr: Ipv6Addr, mac: Option<[u8; 6]>) -> Vec<u8> {
    let mut body = vec![AF_INET6, 0];
    body.extend_from_slice(&0u16.to_ne_bytes()); // ndm_pad2
    body.extend_from_slice(&(index as i32).to_ne_bytes());
    let state = if ty == RTM_NEWNEIGH { NUD_PERMANENT } else { 0 };
    body.extend_from_slice(&state.to_ne_bytes());
    body.extend_from_slice(&[0, 0]); // ndm_flags, ndm_type
    put_attr(&mut body, NDA_DST, &addr.octets());
    if let Some(mac) = mac {
        put_attr(&mut body, NDA_LLADDR, &mac);
    }
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWNEIGH {
            NLM_F_CREATE | NLM_F_REPLACE
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// `RTM_NEWROUTE`/`RTM_DELROUTE` for `fe80::/64 dev <index>` in `table`.
fn route_msg(ty: u16, seq: u32, index: u32, table: u32) -> Vec<u8> {
    let mut body = vec![AF_INET6, 64, 0, 0];
    body.push(if table < 256 { table as u8 } else { 0 });
    body.extend_from_slice(&[RTPROT_STATIC, RT_SCOPE_LINK, RTN_UNICAST]);
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    put_attr(&mut body, RTA_DST, &LINK_LOCAL.octets());
    put_attr(&mut body, RTA_OIF, &index.to_ne_bytes());
    put_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWROUTE {
            NLM_F_CREATE | NLM_F_EXCL
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// `RTM_NEWRULE`/`RTM_DELRULE`: "to `dst`/128 lookup `table`".
fn rule_msg(ty: u16, seq: u32, table: u32, priority: u32, dst: Ipv6Addr) -> Vec<u8> {
    let mut body = vec![AF_INET6, 128, 0, 0];
    body.push(if table < 256 { table as u8 } else { 0 });
    body.extend_from_slice(&[0, 0, FR_ACT_TO_TBL]); // res1, res2, action
    body.extend_from_slice(&0u32.to_ne_bytes()); // flags
    put_attr(&mut body, FRA_DST, &dst.octets());
    put_attr(&mut body, FRA_TABLE, &table.to_ne_bytes());
    put_attr(&mut body, FRA_PRIORITY, &priority.to_ne_bytes());
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWRULE {
            NLM_F_CREATE | NLM_F_EXCL
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// `RTM_NEWRULE`/`RTM_DELRULE` for an output interface: "oif `name` lookup
/// `table`". Only sockets that selected `name` (for example with
/// `SO_BINDTODEVICE`, which sets the flow's output interface) match it, so
/// other apps' traffic is untouched.
fn oif_rule_msg(ty: u16, seq: u32, table: u32, priority: u32, name: &[u8]) -> Vec<u8> {
    let mut body = vec![AF_INET6, 0, 0, 0];
    body.push(if table < 256 { table as u8 } else { 0 });
    body.extend_from_slice(&[0, 0, FR_ACT_TO_TBL]); // res1, res2, action
    body.extend_from_slice(&0u32.to_ne_bytes()); // flags
    let mut ifname = name.to_vec();
    ifname.push(0);
    put_attr(&mut body, FRA_OIFNAME, &ifname);
    put_attr(&mut body, FRA_TABLE, &table.to_ne_bytes());
    put_attr(&mut body, FRA_PRIORITY, &priority.to_ne_bytes());
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWRULE {
            NLM_F_CREATE | NLM_F_EXCL
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// `RTM_NEWROUTE`/`RTM_DELROUTE` for `ff00::/8 dev <index>` in `table`: the
/// multicast route an `oif` rule sends a bound socket's groups to.
fn mroute_msg(ty: u16, seq: u32, index: u32, table: u32) -> Vec<u8> {
    let mut body = vec![AF_INET6, 8, 0, 0];
    body.push(if table < 256 { table as u8 } else { 0 });
    body.extend_from_slice(&[RTPROT_STATIC, RT_SCOPE_UNIVERSE, RTN_MULTICAST]);
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags
    put_attr(&mut body, RTA_DST, &MULTICAST.octets());
    put_attr(&mut body, RTA_OIF, &index.to_ne_bytes());
    put_attr(&mut body, RTA_PRIORITY, &IP6_RT_PRIO_ADDRCONF.to_ne_bytes());
    put_attr(&mut body, RTA_TABLE, &table.to_ne_bytes());
    let flags = NLM_F_REQUEST
        | NLM_F_ACK
        | if ty == RTM_NEWROUTE {
            NLM_F_CREATE | NLM_F_EXCL
        } else {
            0
        };
    nlmsg(ty, flags, seq, &body)
}

/// An `RTM_GETRULE` dump request.
fn rule_dump_msg(seq: u32) -> Vec<u8> {
    let body = [AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    nlmsg(RTM_GETRULE, NLM_F_REQUEST | NLM_F_DUMP, seq, &body)
}

/// An `RTM_GETROUTE` dump request for IPv6 routes.
fn route_dump_msg(seq: u32) -> Vec<u8> {
    let body = [AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    nlmsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq, &body)
}

/// An `RTM_GETADDR` dump request for IPv6 addresses.
fn addr_dump_msg(seq: u32) -> Vec<u8> {
    let body = [AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    nlmsg(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq, &body)
}

/// An `RTM_GETNEIGH` dump request for IPv6 neighbours.
fn neigh_dump_msg(seq: u32) -> Vec<u8> {
    let body = [AF_INET6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    nlmsg(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq, &body)
}

/// `RTM_DELLINK` by index: the journal's exact-match path for a live TAP.
fn del_link_msg(seq: u32, index: u32) -> Vec<u8> {
    let mut body = vec![AF_UNSPEC, 0];
    body.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    body.extend_from_slice(&(index as i32).to_ne_bytes());
    body.extend_from_slice(&0u32.to_ne_bytes()); // ifi_flags
    body.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change
    nlmsg(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq, &body)
}

/// The fields of a dumped route that identify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteKey {
    table: u32,
    /// The output interface index the route points at.
    oif: u32,
    dst: Ipv6Addr,
    priority: u32,
}

/// Reads a dumped `RTM_NEWROUTE` body, but only for a static unicast
/// `fe80::/64` route: the narrow signature of this module's table route.
fn route_key(body: &[u8]) -> Option<RouteKey> {
    if body.len() < 12
        || body[0] != AF_INET6
        || body[1] != 64
        || body[5] != RTPROT_STATIC
        || body[7] != RTN_UNICAST
    {
        return None;
    }
    let mut table = u32::from(body[4]);
    let mut oif = None;
    let mut dst = None;
    let mut priority = 0;
    each_attr(&body[12..], |ty, v| match ty {
        RTA_TABLE if v.len() == 4 => {
            table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        RTA_OIF if v.len() == 4 => {
            oif = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        }
        RTA_PRIORITY if v.len() == 4 => {
            priority = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        RTA_DST if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            dst = Some(Ipv6Addr::from(o));
        }
        _ => {}
    });
    let dst = dst?;
    if dst != LINK_LOCAL {
        return None;
    }
    Some(RouteKey {
        table,
        oif: oif?,
        dst,
        priority,
    })
}

/// The fields of a dumped rule that identify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuleKey {
    table: u32,
    priority: u32,
    dst: Ipv6Addr,
}

impl RuleKey {
    /// Whether the rule is in `table` at our preference: this module's
    /// exact signature, together with [`rule_key`]'s destination check.
    fn is_ours(&self, table: u32) -> bool {
        self.table == table && self.priority == RULE_PRIORITY
    }
}

/// Reads a dumped `RTM_NEWRULE` body, but only for destination rules whose
/// address is a modified-EUI-64 link-local one: the narrow signature that
/// makes the cleanup sweep safe (finding 6).
fn rule_key(body: &[u8]) -> Option<RuleKey> {
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
    // type (which is the action for a rule), then flags.
    if body.len() < 12 || body[0] != AF_INET6 || body[1] != 128 || body[7] != FR_ACT_TO_TBL {
        return None;
    }
    let mut table = u32::from(body[4]);
    let mut priority = None;
    let mut dst = None;
    each_attr(&body[12..], |ty, v| match ty {
        FRA_TABLE if v.len() == 4 => {
            table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        FRA_PRIORITY if v.len() == 4 => {
            priority = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        }
        FRA_DST if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            dst = Some(Ipv6Addr::from(o));
        }
        _ => {}
    });
    let dst = dst?;
    MacAddr::from_link_local(dst)?;
    Some(RuleKey {
        table,
        priority: priority?,
        dst,
    })
}

/// The fields of a dumped `oif` rule that identify it: our output-interface
/// rule has no destination prefix and names the link.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OifRuleKey {
    table: u32,
    priority: u32,
    name: String,
}

impl OifRuleKey {
    /// Whether this is the exact output-interface rule for `name`.
    fn is_ours(&self, table: u32, name: &str) -> bool {
        self.table == table && self.priority == RULE_PRIORITY && self.name == name
    }
}

/// Reads a dumped `RTM_NEWRULE` body, but only for a rule with no
/// destination prefix that names an output interface: the narrow signature
/// of this module's multicast rule. Destination rules (the peer rules) have
/// `dst_len` 128 and do not match.
fn oif_rule_key(body: &[u8]) -> Option<OifRuleKey> {
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
    // type (which is the action for a rule), then flags.
    if body.len() < 12
        || body[0] != AF_INET6
        || body[1] != 0
        || body[2] != 0
        || body[7] != FR_ACT_TO_TBL
    {
        return None;
    }
    let mut table = u32::from(body[4]);
    let mut priority = None;
    let mut name = None;
    each_attr(&body[12..], |ty, v| match ty {
        FRA_TABLE if v.len() == 4 => {
            table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        FRA_PRIORITY if v.len() == 4 => {
            priority = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        }
        FRA_OIFNAME => {
            name = Some(
                String::from_utf8_lossy(v)
                    .trim_end_matches('\0')
                    .to_string(),
            );
        }
        _ => {}
    });
    Some(OifRuleKey {
        table,
        priority: priority?,
        name: name?,
    })
}

/// The fields of a dumped multicast route that identify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MrouteKey {
    table: u32,
    oif: u32,
    priority: u32,
}

/// Reads a dumped `RTM_NEWROUTE` body, but only for a static multicast
/// `ff00::/8` route: the narrow signature of this module's multicast route.
/// The kernel's own device route is `proto kernel` in the local table and
/// does not match.
fn mroute_key(body: &[u8]) -> Option<MrouteKey> {
    if body.len() < 12
        || body[0] != AF_INET6
        || body[1] != 8
        || body[5] != RTPROT_STATIC
        || body[7] != RTN_MULTICAST
    {
        return None;
    }
    let mut table = u32::from(body[4]);
    let mut oif = None;
    let mut dst = None;
    let mut priority = 0;
    each_attr(&body[12..], |ty, v| match ty {
        RTA_TABLE if v.len() == 4 => {
            table = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        RTA_OIF if v.len() == 4 => {
            oif = Some(u32::from_ne_bytes([v[0], v[1], v[2], v[3]]));
        }
        RTA_PRIORITY if v.len() == 4 => {
            priority = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
        }
        RTA_DST if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            dst = Some(Ipv6Addr::from(o));
        }
        _ => {}
    });
    if dst? != MULTICAST {
        return None;
    }
    Some(MrouteKey {
        table,
        oif: oif?,
        priority,
    })
}

/// The fields of a dumped IPv6 address that identify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddrKey {
    index: u32,
    addr: Ipv6Addr,
    prefix: u8,
}

/// Reads a dumped `RTM_NEWADDR` body. `IFA_LOCAL` is the address on a
/// point-to-point link; `IFA_ADDRESS` is the peer. A TAP sets both to the
/// same value, so either identifies it.
fn addr_key(body: &[u8]) -> Option<AddrKey> {
    if body.len() < 8 || body[0] != AF_INET6 {
        return None;
    }
    let prefix = body[1];
    let index = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let mut local = None;
    let mut peer = None;
    each_attr(&body[8..], |ty, v| match ty {
        IFA_LOCAL if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            local = Some(Ipv6Addr::from(o));
        }
        IFA_ADDRESS if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            peer = Some(Ipv6Addr::from(o));
        }
        _ => {}
    });
    Some(AddrKey {
        index,
        addr: local.or(peer)?,
        prefix,
    })
}

/// The fields of a dumped neighbour entry that identify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NeighKey {
    index: u32,
    dst: Ipv6Addr,
    mac: Option<[u8; 6]>,
}

/// Reads a dumped `RTM_NEWNEIGH` body.
fn neigh_key(body: &[u8]) -> Option<NeighKey> {
    if body.len() < 12 || body[0] != AF_INET6 {
        return None;
    }
    let index = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let mut dst = None;
    let mut mac = None;
    each_attr(&body[12..], |ty, v| match ty {
        NDA_DST if v.len() == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v);
            dst = Some(Ipv6Addr::from(o));
        }
        NDA_LLADDR if v.len() == 6 => {
            let mut o = [0u8; 6];
            o.copy_from_slice(v);
            mac = Some(o);
        }
        _ => {}
    });
    Some(NeighKey {
        index,
        dst: dst?,
        mac,
    })
}

/// The delete a recorded object needs, built from the recorded attributes so
/// recovery never guesses at a signature.
fn delete_object_msg(object: &Object, seq: u32) -> Vec<u8> {
    match object {
        Object::Link { index, .. } => del_link_msg(seq, *index),
        Object::Addr { index, addr, .. } => addr_msg(RTM_DELADDR, seq, *index, *addr),
        Object::Route {
            table,
            index,
            unicast,
            ..
        } => {
            if *unicast {
                route_msg(RTM_DELROUTE, seq, *index, *table)
            } else {
                mroute_msg(RTM_DELROUTE, seq, *index, *table)
            }
        }
        Object::Rule {
            table,
            priority,
            dst,
            oif,
            ..
        } => match (dst, oif) {
            (Some(dst), None) => rule_msg(RTM_DELRULE, seq, *table, *priority, *dst),
            (None, Some(name)) => {
                oif_rule_msg(RTM_DELRULE, seq, *table, *priority, name.as_bytes())
            }
            _ => Vec::new(),
        },
        Object::Neigh { index, dst, .. } => neigh_msg(RTM_DELNEIGH, seq, *index, *dst, None),
    }
}

/// What recovery found for one journal entry: the kernel object matches the
/// recorded attributes exactly, still exists under the same identity with
/// different attributes, or is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Exact,
    Mismatch,
    Missing,
}

/// Classifies a recorded link against what `/sys/class/net` reports.
fn link_verdict(object: &Object, index: Option<u32>, mac: Option<[u8; 6]>) -> Verdict {
    let Object::Link {
        index: rec_index,
        mac: rec_mac,
        ..
    } = object
    else {
        return Verdict::Missing;
    };
    match (index, mac) {
        (Some(index), Some(mac)) if index == *rec_index && mac == *rec_mac => Verdict::Exact,
        (None, _) => Verdict::Missing,
        _ => Verdict::Mismatch,
    }
}

fn addr_verdict(object: &Object, live: &[AddrKey]) -> Verdict {
    let Object::Addr {
        index,
        addr,
        prefix,
    } = object
    else {
        return Verdict::Missing;
    };
    let mut seen = false;
    for key in live {
        if key.index == *index && key.addr == *addr {
            if key.prefix == *prefix {
                return Verdict::Exact;
            }
            seen = true;
        }
    }
    if seen {
        Verdict::Mismatch
    } else {
        Verdict::Missing
    }
}

fn route_verdict(
    object: &Object,
    live: &[RouteKey],
    name_of: impl Fn(u32) -> Option<String>,
) -> Verdict {
    let Object::Route {
        table,
        dst,
        index,
        name,
        unicast,
        priority,
        ..
    } = object
    else {
        return Verdict::Missing;
    };
    if !unicast {
        return Verdict::Missing;
    }
    let mut seen = false;
    for key in live {
        if key.table != *table || key.dst != *dst {
            continue;
        }
        seen = true;
        let name_ok = name_of(key.oif).is_none_or(|n| n == *name);
        if key.oif == *index && key.priority == *priority && name_ok {
            return Verdict::Exact;
        }
    }
    if seen {
        Verdict::Mismatch
    } else {
        Verdict::Missing
    }
}

fn mroute_verdict(
    object: &Object,
    live: &[MrouteKey],
    name_of: impl Fn(u32) -> Option<String>,
) -> Verdict {
    let Object::Route {
        table,
        dst,
        index,
        name,
        unicast,
        priority,
        ..
    } = object
    else {
        return Verdict::Missing;
    };
    if *unicast || *dst != MULTICAST {
        return Verdict::Missing;
    }
    let mut seen = false;
    for key in live {
        if key.table != *table {
            continue;
        }
        seen = true;
        let name_ok = name_of(key.oif).is_none_or(|n| n == *name);
        if key.oif == *index && key.priority == *priority && name_ok {
            return Verdict::Exact;
        }
    }
    if seen {
        Verdict::Mismatch
    } else {
        Verdict::Missing
    }
}

fn rule_verdict(object: &Object, dst_rules: &[RuleKey], oif_rules: &[OifRuleKey]) -> Verdict {
    let Object::Rule {
        table,
        priority,
        dst,
        oif,
        ..
    } = object
    else {
        return Verdict::Missing;
    };
    match (dst, oif) {
        (Some(dst), None) => {
            let mut seen = false;
            for key in dst_rules {
                if key.table != *table || key.dst != *dst {
                    continue;
                }
                seen = true;
                if key.priority == *priority {
                    return Verdict::Exact;
                }
            }
            if seen {
                Verdict::Mismatch
            } else {
                Verdict::Missing
            }
        }
        (None, Some(oif)) => {
            let mut seen = false;
            for key in oif_rules {
                if key.name != *oif {
                    continue;
                }
                seen = true;
                if key.table == *table && key.priority == *priority {
                    return Verdict::Exact;
                }
            }
            if seen {
                Verdict::Mismatch
            } else {
                Verdict::Missing
            }
        }
        _ => Verdict::Missing,
    }
}

fn neigh_verdict(object: &Object, live: &[NeighKey]) -> Verdict {
    let Object::Neigh { index, dst, mac } = object else {
        return Verdict::Missing;
    };
    let mut seen = false;
    for key in live {
        if key.index != *index || key.dst != *dst {
            continue;
        }
        seen = true;
        if key.mac == Some(*mac) {
            return Verdict::Exact;
        }
    }
    if seen {
        Verdict::Mismatch
    } else {
        Verdict::Missing
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod os {
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use owly_awdl::{Ipv6Packet, MacAddr};

    use super::journal::{Journal, Object};
    use super::lock::Lock;
    use super::ownership::{Ack, Asset, Book, Op};
    use super::*;

    const IFNAMSIZ: usize = 16;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
    const IFF_TAP: u16 = 0x0002;
    const IFF_NO_PI: u16 = 0x1000;
    /// Refuse to attach to an interface that already exists: this session
    /// must own the link whose descriptor later deletes it (finding 2).
    const IFF_TUN_EXCL: u16 = 0x8000;
    /// How long a setup or close request may wait for its ack.
    const ACK_TIMEOUT: Duration = Duration::from_secs(5);
    /// Most peer requests in flight at once (finding 10).
    pub const CONTROL_MAX: usize = 32;
    /// A request unanswered this long counts as "the kernel may have done it":
    /// ownership is kept conservatively and the request is reported.
    const CONTROL_TTL: Duration = Duration::from_secs(5);
    /// Back-off after a control-socket error, so a broken socket cannot spin
    /// the radio loop.
    const CONTROL_RETRY: Duration = Duration::from_secs(1);
    /// Budget for resolving in-flight peer requests before close deletes.
    const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
    /// Total budget for the close-time deletes; whatever is not answered
    /// within it is reported as failed and left for `netif-cleanup`.
    const CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);
    const TAP_RX_BUF: usize = 2048;
    const NL_BUF: usize = 64 * 1024;

    /// What a close removed, and what it could not.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct Cleanup {
        /// Resources whose delete succeeded (or which were already gone).
        pub removed: u32,
        /// Deletes the kernel refused; they are reported and left in place.
        pub failed: u32,
        /// In-flight requests that never got an answer in time.
        pub lost: u32,
        /// Equivalent rules that already existed and were left alone.
        pub foreign: u32,
        /// Journal entries whose object no longer existed; marked removed.
        pub missing: u32,
        /// Journal entries whose live object did not match; left alone.
        pub mismatched: u32,
    }

    impl Cleanup {
        /// Whether the close left nothing of ours behind that it knows of.
        pub fn ok(&self) -> bool {
            self.failed == 0 && self.lost == 0
        }
    }

    /// Journal ids of the link-wide objects, so close can mark exactly the
    /// records this session wrote.
    #[derive(Default)]
    struct Ids {
        link: Option<u64>,
        addr: Option<u64>,
        route: Option<u64>,
        mroute: Option<u64>,
        oif_rule: Option<u64>,
    }

    /// The setup transaction: journal an intent, let the kernel act, mark the
    /// outcome, and on any error roll back every created object with verified
    /// deletes before returning the error.
    struct Builder<'a> {
        sock: &'a mut Sock,
        journal: &'a mut Journal,
        name: String,
        index: u32,
        mtu: u32,
        table: u32,
        mac: MacAddr,
        file: Option<File>,
        link_id: Option<u64>,
        created: Vec<(Object, u64)>,
        ids: Ids,
        route: Asset,
        mroute: Asset,
        oif_rule: Asset,
        addr: Ipv6Addr,
        addr_state: Asset,
    }

    impl<'a> Builder<'a> {
        fn new(
            sock: &'a mut Sock,
            journal: &'a mut Journal,
            name: &str,
            mac: MacAddr,
            mtu: u32,
            table: u32,
        ) -> Builder<'a> {
            Builder {
                sock,
                journal,
                name: name.to_string(),
                index: 0,
                mtu,
                table,
                mac,
                file: None,
                link_id: None,
                created: Vec::new(),
                ids: Ids::default(),
                route: Asset::Absent,
                mroute: Asset::Absent,
                oif_rule: Asset::Absent,
                addr: peer_addr(mac),
                addr_state: Asset::Absent,
            }
        }

        /// Rolls back everything this transaction created, newest first, and
        /// closes the TAP last. The returned error names what could not be
        /// rolled back so the caller can point at `netif-cleanup`.
        fn fail(&mut self, what: &str, e: io::Error) -> io::Error {
            let mut removed = 0u32;
            let mut failed = 0u32;
            for (object, id) in self.created.drain(..).rev() {
                match self.sock.request(|seq| delete_object_msg(&object, seq)) {
                    Ok(()) => {
                        let _ = self.journal.removed(id);
                        removed += 1;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        let _ = self.journal.removed(id);
                        removed += 1;
                    }
                    Err(_) => failed += 1,
                }
            }
            // The address and neighbours go with the TAP's descriptor.
            drop(self.file.take());
            if let Some(id) = self.link_id.take() {
                let _ = self.journal.removed(id);
            }
            io::Error::new(
                e.kind(),
                format!("{what}: {e} (rollback removed {removed}, failed {failed})"),
            )
        }

        fn add(
            &mut self,
            what: &str,
            object: Object,
            build: impl FnOnce(u32) -> Vec<u8>,
        ) -> io::Result<Asset> {
            let id = match self.journal.intent(&object) {
                Ok(id) => id,
                Err(e) => return Err(self.fail("journal intent", e)),
            };
            match self.sock.request(build) {
                Ok(()) => {
                    self.created.push((object, id));
                    if let Err(e) = self.journal.created(id) {
                        return Err(self.fail("journal created", e));
                    }
                    Ok(Asset::Ours)
                }
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    let _ = self.journal.removed(id);
                    Ok(Asset::Foreign)
                }
                Err(e) => {
                    let _ = self.journal.removed(id);
                    Err(self.fail(what, e))
                }
            }
        }

        fn run(mut self) -> io::Result<Built> {
            let link = Object::Link {
                name: self.name.clone(),
                index: 0,
                mac: self.mac.0,
                mtu: self.mtu,
            };
            let link_id = match self.journal.intent(&link) {
                Ok(id) => id,
                Err(e) => return Err(context("journal the link intent", e)),
            };
            self.link_id = Some(link_id);
            self.file = match open_tap(&self.name) {
                Ok(file) => Some(file),
                Err(e) => {
                    let _ = self.journal.removed(link_id);
                    self.link_id = None;
                    return Err(context("create the TAP", e));
                }
            };
            self.index = match if_index(&self.name) {
                Ok(index) => index,
                Err(e) => {
                    drop(self.file.take());
                    let _ = self.journal.removed(link_id);
                    self.link_id = None;
                    return Err(context("read the TAP's ifindex", e));
                }
            };
            self.ids.link = Some(link_id);
            if let Err(e) = self.journal.created_link(link_id, self.index) {
                return Err(self.fail("journal the created link", e));
            }
            // The kernel adds no address of its own beside ours, and doesn't
            // wait for DAD on the one we add. A failed write means the link is
            // not configured as this module promises, so it is an error.
            for (key, value) in [("addr_gen_mode", "1"), ("accept_dad", "0")] {
                let path = format!("/proc/sys/net/ipv6/conf/{}/{key}", self.name);
                if let Err(e) = std::fs::write(&path, value) {
                    let e = io::Error::new(e.kind(), format!("{path}: {e}"));
                    return Err(self.fail("configure the link", e));
                }
            }
            let index = self.index;
            let mac = self.mac;
            let mtu = self.mtu;
            if let Err(e) = self
                .sock
                .request(|seq| link_msg(seq, index, Some(mac.0), Some(mtu), false))
            {
                return Err(self.fail("set the link's address and MTU", e));
            }
            let addr_object = Object::Addr {
                index,
                addr: peer_addr(mac),
                prefix: 64,
            };
            self.addr_state = self.add("add the link-local address", addr_object, |seq| {
                addr_msg(RTM_NEWADDR, seq, index, peer_addr(mac))
            })?;
            if let Err(e) = self
                .sock
                .request(|seq| link_msg(seq, index, None, None, true))
            {
                return Err(self.fail("bring the link up", e));
            }
            let table = self.table;
            let name = self.name.clone();
            self.route = self.add(
                "add the fe80::/64 route",
                Object::Route {
                    table,
                    dst: LINK_LOCAL,
                    prefix: 64,
                    index,
                    name: name.clone(),
                    unicast: true,
                    priority: 0,
                },
                |seq| route_msg(RTM_NEWROUTE, seq, index, table),
            )?;
            self.mroute = self.add(
                "add the ff00::/8 multicast route",
                Object::Route {
                    table,
                    dst: MULTICAST,
                    prefix: 8,
                    index,
                    name: name.clone(),
                    unicast: false,
                    priority: IP6_RT_PRIO_ADDRCONF,
                },
                |seq| mroute_msg(RTM_NEWROUTE, seq, index, table),
            )?;
            self.oif_rule = self.add(
                "add the oif rule",
                Object::Rule {
                    table,
                    priority: RULE_PRIORITY,
                    dst: None,
                    dst_len: 0,
                    oif: Some(name.clone()),
                },
                move |seq| oif_rule_msg(RTM_NEWRULE, seq, table, RULE_PRIORITY, name.as_bytes()),
            )?;
            Ok(Built {
                file: self.file.take(),
                index: self.index,
                mtu: self.mtu,
                route: self.route,
                mroute: self.mroute,
                oif_rule: self.oif_rule,
                addr: self.addr,
                addr_state: self.addr_state,
                ids: self.ids,
            })
        }
    }

    /// What a successful setup transaction hands back to [`Tap::open`].
    struct Built {
        file: Option<File>,
        index: u32,
        mtu: u32,
        route: Asset,
        mroute: Asset,
        oif_rule: Asset,
        addr: Ipv6Addr,
        addr_state: Asset,
        ids: Ids,
    }

    /// `awdl0`: a non-blocking TAP carrying Ethernet frames, its link-local
    /// address, and the route and rules that reach it.
    pub struct Tap {
        file: Option<File>,
        name: String,
        index: u32,
        mtu: u32,
        table: u32,
        control: Control,
        /// Journal ids of the link-wide objects.
        ids: Ids,
        /// The table route: ours, or foreign if it already existed.
        route: Asset,
        /// The multicast route: ours, or foreign if it already existed.
        mroute: Asset,
        /// The `oif <name>` rule: ours, or foreign if it already existed.
        oif_rule: Asset,
        /// The link-local address and whether this session added it.
        addr: Ipv6Addr,
        addr_state: Asset,
        counters: Counters,
        /// One Ethernet frame for [`crate::session::Host::recv_packet`].
        buf: Vec<u8>,
        deliver_err_logged: bool,
        peer_err_logged: bool,
        /// The last `deliver`'s result, for the ICMP trace.
        last_deliver: Option<&'static str>,
        closed: bool,
        /// Held for the session's lifetime: one OpenAWDL session at a time.
        _lock: Lock,
    }

    impl Tap {
        /// Creates `name` with `mac` and `mtu` (see the frame budget above),
        /// gives it the EUI-64 link-local address without DAD, and brings it
        /// up in table [`TABLE`]. Takes the session lock, replays the journal
        /// for leftovers from an earlier run, and journals every object it
        /// creates.
        pub fn open(name: &str, mac: MacAddr, mtu: u32, state_dir: &Path) -> io::Result<Tap> {
            let lock = Lock::acquire(state_dir)?;
            if let Some(note) = lock.stale() {
                println!("netif: {note}");
            }
            let mut journal = Journal::open(state_dir)?;
            let mut sock = Sock::open()?;
            let recovered = recover(&mut sock, &mut journal)?;
            if recovered.removed + recovered.missing + recovered.mismatched + recovered.failed > 0 {
                println!(
                    "netif: journal recovery: removed {}, missing {}, mismatched {}, failed {} ({})",
                    recovered.removed,
                    recovered.missing,
                    recovered.mismatched,
                    recovered.failed,
                    journal.path().display()
                );
            }
            if recovered.failed > 0 {
                return Err(io::Error::other(format!(
                    "netif: {} leftover(s) could not be removed; run `awdl-lab netif-cleanup`",
                    recovered.failed
                )));
            }
            let built = Builder::new(&mut sock, &mut journal, name, mac, mtu, TABLE).run()?;
            Ok(Tap {
                file: built.file,
                name: name.to_string(),
                index: built.index,
                mtu: built.mtu,
                table: TABLE,
                control: Control::new(sock, journal),
                route: built.route,
                mroute: built.mroute,
                oif_rule: built.oif_rule,
                addr: built.addr,
                addr_state: built.addr_state,
                ids: built.ids,
                counters: Counters::default(),
                buf: vec![0; TAP_RX_BUF],
                deliver_err_logged: false,
                peer_err_logged: false,
                last_deliver: None,
                closed: false,
                _lock: lock,
            })
        }

        /// The interface index, for the session log.
        pub fn index(&self) -> u32 {
            self.index
        }

        /// The descriptor to poll for readable packets.
        pub fn fd(&self) -> RawFd {
            match &self.file {
                Some(file) => file.as_raw_fd(),
                None => -1,
            }
        }

        /// The descriptor to poll for netlink acknowledgements.
        pub fn control_fd(&self) -> RawFd {
            self.control.fd()
        }

        /// The drop counters so far, including the ownership book's.
        pub fn counters(&self) -> Counters {
            let b = &self.control.book;
            Counters {
                peer_errors: b.errors,
                peer_overflow: b.overflow,
                control_full: b.dropped,
                control_timeout: b.timeouts,
                control_errors: self.control.send_errors + self.control.stray,
                ..self.counters
            }
        }

        /// Reads one Ethernet frame, if one is ready: `Ok(None)` when none
        /// is, or when the frame was dropped (and counted).
        pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<Ipv6Packet>> {
            let Some(file) = self.file.as_mut() else {
                return Ok(None);
            };
            match file.read(buf) {
                Ok(n) => Ok(decode_frame(&mut self.counters, &buf[..n])),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }

        /// Writes `packet` as one Ethernet frame, counting every attempt and
        /// the reason it failed.
        pub fn deliver(&mut self, packet: &Ipv6Packet) -> io::Result<()> {
            self.counters.tx_attempted += 1;
            let frame = packet.to_ethernet();
            if frame.len() > ETHERNET_HEADER + self.mtu as usize {
                self.counters.tx_too_big += 1;
                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
            }
            let Some(file) = self.file.as_mut() else {
                self.counters.tx_error += 1;
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            };
            match file.write(&frame) {
                Ok(n) if n == frame.len() => {
                    self.counters.tx += 1;
                    Ok(())
                }
                Ok(_) => {
                    self.counters.tx_short += 1;
                    Err(io::ErrorKind::WriteZero.into())
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    self.counters.tx_full += 1;
                    Err(e)
                }
                Err(e) => {
                    self.counters.tx_error += 1;
                    Err(e)
                }
            }
        }

        /// Drains control acknowledgements and queues the next peer requests,
        /// without blocking.
        fn service(&mut self) {
            self.control.service(self.index, self.table);
        }

        /// Removes everything this session owns and reports what it could not.
        /// Called once by [`Tap::close`]; safe to retry.
        pub fn close(mut self) -> Cleanup {
            let cleanup = self.cleanup();
            self.closed = true;
            cleanup
        }

        fn cleanup(&mut self) -> Cleanup {
            // Resolve in-flight requests so every Pending asset becomes a
            // decision (Ours, Foreign or absent), never "maybe".
            let mut cleanup = Cleanup {
                lost: self.control.flush(),
                ..Cleanup::default()
            };
            // One overall budget for the deletes: a wedged kernel cannot make
            // an orderly stop hang per resource.
            let deadline = Instant::now() + CLEANUP_TIMEOUT;
            for op in self.control.book.cleanup() {
                let object = op_object(op, self.index, self.table);
                let id = self.control.journal.find(&object);
                match self
                    .control
                    .sock
                    .request_op_before(op, self.index, self.table, deadline)
                {
                    Ok(()) => {
                        self.control.book.cleaned(op, Ack::Ok);
                        cleanup.removed += 1;
                        self.mark_removed(id);
                    }
                    Err(e) => {
                        // A timeout has no errno and must not look like `0`.
                        let ack = match e.raw_os_error() {
                            Some(errno) => ack_of(errno),
                            None => Ack::Failed,
                        };
                        if self.control.book.cleaned(op, ack) {
                            cleanup.removed += 1;
                            self.mark_removed(id);
                        } else {
                            cleanup.failed += 1;
                            self.note_cleanup(&e);
                        }
                    }
                }
            }
            cleanup.foreign =
                self.control.book.foreign as u32 + u32::from(self.oif_rule == Asset::Foreign);
            let name = self.name.clone();
            if self.oif_rule == Asset::Ours {
                match self.control.sock.request_before(
                    |seq| {
                        oif_rule_msg(RTM_DELRULE, seq, self.table, RULE_PRIORITY, name.as_bytes())
                    },
                    deadline,
                ) {
                    Ok(()) => {
                        self.oif_rule = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.oif_rule.take();
                        self.mark_removed(id);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        self.oif_rule = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.oif_rule.take();
                        self.mark_removed(id);
                    }
                    Err(e) => {
                        self.oif_rule = Asset::DeleteFailed;
                        cleanup.failed += 1;
                        eprintln!("netif: cleanup: oif rule: {e}");
                    }
                }
            }
            if self.mroute == Asset::Ours {
                match self.control.sock.request_before(
                    |seq| mroute_msg(RTM_DELROUTE, seq, self.index, self.table),
                    deadline,
                ) {
                    Ok(()) => {
                        self.mroute = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.mroute.take();
                        self.mark_removed(id);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        self.mroute = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.mroute.take();
                        self.mark_removed(id);
                    }
                    Err(e) => {
                        self.mroute = Asset::DeleteFailed;
                        cleanup.failed += 1;
                        eprintln!("netif: cleanup: multicast route: {e}");
                    }
                }
            }
            if self.route == Asset::Ours {
                match self.control.sock.request_before(
                    |seq| route_msg(RTM_DELROUTE, seq, self.index, self.table),
                    deadline,
                ) {
                    Ok(()) => {
                        self.route = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.route.take();
                        self.mark_removed(id);
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        self.route = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.route.take();
                        self.mark_removed(id);
                    }
                    Err(e) => {
                        self.route = Asset::DeleteFailed;
                        cleanup.failed += 1;
                        eprintln!("netif: cleanup: route: {e}");
                    }
                }
            }
            if self.addr_state == Asset::Ours {
                match self.control.sock.request_before(
                    |seq| addr_msg(RTM_DELADDR, seq, self.index, self.addr),
                    deadline,
                ) {
                    Ok(()) => {
                        self.addr_state = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.addr.take();
                        self.mark_removed(id);
                    }
                    Err(e)
                        if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EADDRNOTAVAIL)) =>
                    {
                        self.addr_state = Asset::Absent;
                        cleanup.removed += 1;
                        let id = self.ids.addr.take();
                        self.mark_removed(id);
                    }
                    Err(e) => {
                        self.addr_state = Asset::DeleteFailed;
                        cleanup.failed += 1;
                        eprintln!("netif: cleanup: address: {e}");
                    }
                }
            }
            // A non-persistent TAP is deleted with its last descriptor, so the
            // link and anything attached to it go now. Verify it is really
            // gone before marking the journal, and ask the kernel to delete it
            // if it somehow survived.
            drop(self.file.take());
            if let Some(id) = self.ids.link.take() {
                match if_index(&name) {
                    Err(_) => self.mark_removed(Some(id)),
                    // Only delete the index if it still carries our name: an
                    // index can be reused between the close and the check.
                    Ok(index) if if_name(index).as_deref() == Some(name.as_str()) => {
                        match self.control.sock.request(|seq| del_link_msg(seq, index)) {
                            Ok(()) => self.mark_removed(Some(id)),
                            Err(e) => {
                                cleanup.failed += 1;
                                eprintln!("netif: cleanup: link {}: {e}", name);
                            }
                        }
                    }
                    Ok(_) => self.mark_removed(Some(id)),
                }
            }
            cleanup
        }

        fn mark_removed(&mut self, id: Option<u64>) {
            if let Some(id) = id
                && let Err(e) = self.control.journal.removed(id)
            {
                self.control.send_errors += 1;
                self.control.note("journal", &e);
            }
        }

        fn note_cleanup(&mut self, e: &io::Error) {
            if !self.peer_err_logged {
                eprintln!("netif: cleanup: peer entry: {e} (further errors counted only)");
                self.peer_err_logged = true;
            }
        }
    }

    impl Drop for Tap {
        fn drop(&mut self) {
            if self.closed {
                return;
            }
            let cleanup = self.cleanup();
            if !cleanup.ok() {
                eprintln!("netif: cleanup incomplete: {cleanup:?}; run `awdl-lab netif-cleanup`");
            }
        }
    }

    impl crate::session::Host for Tap {
        fn poll_fd(&self) -> Option<RawFd> {
            Some(self.fd())
        }

        fn control_fd(&self) -> Option<RawFd> {
            Some(Tap::control_fd(self))
        }

        fn service(&mut self) {
            Tap::service(self);
        }

        fn recv_packet(&mut self) -> io::Result<Option<Ipv6Packet>> {
            let mut buf = std::mem::take(&mut self.buf);
            let packet = self.read_packet(&mut buf);
            self.buf = buf;
            packet
        }

        fn deliver(&mut self, packet: &Ipv6Packet) {
            let result = Tap::deliver(self, packet);
            self.last_deliver = Some(match &result {
                Ok(()) => "ok",
                Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => "toobig",
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    "full"
                }
                Err(e) if e.kind() == io::ErrorKind::WriteZero => "short",
                Err(_) => "error",
            });
            if let Err(e) = result
                && !self.deliver_err_logged
            {
                eprintln!("netif: deliver: {e} (further errors counted only)");
                self.deliver_err_logged = true;
            }
        }

        fn deliver_outcome(&self) -> Option<&'static str> {
            self.last_deliver
        }

        // Peer changes only touch the ownership book and, at most, one
        // non-blocking send per request: the radio loop never waits for the
        // kernel (finding 10).
        fn peer_up(&mut self, mac: MacAddr) {
            self.control.book.up(mac);
            self.control.queue(self.index, self.table);
        }

        fn peer_down(&mut self, mac: MacAddr) {
            self.control.book.down(mac);
            self.control.queue(self.index, self.table);
        }

        fn counters(&self) -> Counters {
            Tap::counters(self)
        }
    }

    /// The peer request queue and its ownership book.
    struct Control {
        sock: Sock,
        book: Book,
        journal: Journal,
        outstanding: Vec<Outstanding>,
        retry_at: Option<Instant>,
        send_errors: u64,
        stray: u64,
        error_logged: bool,
    }

    struct Outstanding {
        seq: u32,
        op: Op,
        at: Instant,
        /// The journal entry an add created (or a delete will resolve).
        id: Option<u64>,
    }

    impl Control {
        fn new(sock: Sock, journal: Journal) -> Control {
            Control {
                sock,
                book: Book::default(),
                journal,
                outstanding: Vec::new(),
                retry_at: None,
                send_errors: 0,
                stray: 0,
                error_logged: false,
            }
        }

        fn fd(&self) -> RawFd {
            self.sock.fd()
        }

        fn queue(&mut self, index: u32, table: u32) {
            let now = Instant::now();
            if self.retry_at.is_some_and(|t| now < t) {
                return;
            }
            let room = CONTROL_MAX.saturating_sub(self.outstanding.len());
            let ops = self.book.wanted(CONTROL_MAX);
            if ops.len() > room {
                // Congestion, not loss: the remainder stays wanted and is
                // retried on a later service call. Count the episode once.
                self.book.dropped += 1;
            }
            for op in ops.into_iter().take(room) {
                let object = op_object(op, index, table);
                // An add is journaled before the request; a delete resolves
                // the entry its add wrote.
                let id = match op {
                    Op::NeighAdd(_) | Op::RuleAdd(_) => match self.journal.intent(&object) {
                        Ok(id) => Some(id),
                        Err(e) => {
                            self.send_errors += 1;
                            self.retry_at = Some(now + CONTROL_RETRY);
                            self.note("journal", &e);
                            break;
                        }
                    },
                    Op::NeighDel(_) | Op::RuleDel(_) => self.journal.find(&object),
                };
                match self.sock.send_op(op, index, table) {
                    Ok(seq) => {
                        self.book.sent(op);
                        self.outstanding.push(Outstanding {
                            seq,
                            op,
                            at: now,
                            id,
                        });
                    }
                    Err(e) => {
                        if let Some(id) = id {
                            let _ = self.journal.removed(id);
                        }
                        self.send_errors += 1;
                        self.retry_at = Some(now + CONTROL_RETRY);
                        self.note("send", &e);
                        break;
                    }
                }
            }
        }

        fn service(&mut self, index: u32, table: u32) {
            match self.sock.drain() {
                Ok(acks) => {
                    for (seq, errno) in acks {
                        self.resolve(seq, errno);
                    }
                }
                Err(e) => {
                    self.send_errors += 1;
                    self.retry_at = Some(Instant::now() + CONTROL_RETRY);
                    self.note("recv", &e);
                }
            }
            let now = Instant::now();
            let mut i = 0;
            while i < self.outstanding.len() {
                if now.saturating_duration_since(self.outstanding[i].at) >= CONTROL_TTL {
                    let o = self.outstanding.remove(i);
                    self.book.timed_out(o.op);
                } else {
                    i += 1;
                }
            }
            self.queue(index, table);
        }

        fn resolve(&mut self, seq: u32, errno: i32) {
            let Some(i) = self.outstanding.iter().position(|o| o.seq == seq) else {
                self.stray += 1;
                return;
            };
            let o = self.outstanding.remove(i);
            let ack = ack_of(errno);
            self.book.acked(o.op, ack);
            let Some(id) = o.id else {
                return;
            };
            let result = match (o.op, ack) {
                // A neighbour on our own link is ours even if it existed.
                (Op::NeighAdd(_), Ack::Ok | Ack::Exists) | (Op::RuleAdd(_), Ack::Ok) => {
                    Some(self.journal.created(id))
                }
                // An `EEXIST` rule is foreign, and a refused/failed add did
                // not create anything: do not keep its intent.
                (Op::NeighAdd(_) | Op::RuleAdd(_), _) => Some(self.journal.removed(id)),
                (Op::RuleDel(_) | Op::NeighDel(_), Ack::Ok | Ack::Missing) => {
                    Some(self.journal.removed(id))
                }
                // A failed delete stays owned; keep the record as it was.
                (Op::RuleDel(_) | Op::NeighDel(_), _) => None,
            };
            if let Some(Err(e)) = result {
                self.send_errors += 1;
                self.note("journal", &e);
            }
        }

        /// Waits briefly for every in-flight request; returns how many never
        /// answered (they keep conservative ownership).
        fn flush(&mut self) -> u32 {
            let deadline = Instant::now() + FLUSH_TIMEOUT;
            loop {
                match self.sock.drain() {
                    Ok(acks) => {
                        for (seq, errno) in acks {
                            self.resolve(seq, errno);
                        }
                    }
                    Err(e) => {
                        self.note("recv", &e);
                        break;
                    }
                }
                if self.outstanding.is_empty() {
                    return 0;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                match self.sock.poll(left) {
                    Ok(true) => continue,
                    Ok(false) | Err(_) => break,
                }
            }
            let lost = self.outstanding.len() as u32;
            for o in self.outstanding.drain(..) {
                self.book.timed_out(o.op);
            }
            lost
        }

        fn note(&mut self, what: &str, e: &io::Error) {
            if !self.error_logged {
                eprintln!("netif: control {what}: {e} (further errors counted only)");
                self.error_logged = true;
            }
        }
    }

    /// The journal object for a peer request.
    fn op_object(op: Op, index: u32, table: u32) -> Object {
        match op {
            Op::NeighAdd(mac) | Op::NeighDel(mac) => Object::Neigh {
                index,
                dst: peer_addr(mac),
                mac: mac.0,
            },
            Op::RuleAdd(mac) | Op::RuleDel(mac) => Object::Rule {
                table,
                priority: RULE_PRIORITY,
                dst: Some(peer_addr(mac)),
                dst_len: 128,
                oif: None,
            },
        }
    }

    fn describe(object: &Object) -> String {
        match object {
            Object::Link { name, index, .. } => format!("link {name}#{index}"),
            Object::Addr { index, addr, .. } => format!("address {addr} dev#{index}"),
            Object::Route {
                table,
                dst,
                prefix,
                index,
                unicast,
                ..
            } => format!(
                "{} route {dst}/{prefix} table {table} dev#{index}",
                if *unicast { "unicast" } else { "multicast" }
            ),
            Object::Rule {
                table,
                priority,
                dst,
                oif,
                ..
            } => match (dst, oif) {
                (Some(dst), _) => format!("rule to {dst} table {table} pref {priority}"),
                (None, Some(name)) => format!("rule oif {name} table {table} pref {priority}"),
                _ => format!("rule table {table} pref {priority}"),
            },
            Object::Neigh { index, dst, .. } => format!("neighbour {dst} dev#{index}"),
        }
    }

    fn read_link_mac(name: &str) -> Option<[u8; 6]> {
        let text = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
        let mut out = [0u8; 6];
        let mut parts = text.trim().split(':');
        for byte in &mut out {
            *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        Some(out)
    }

    fn dump_addrs(sock: &mut Sock) -> io::Result<Vec<AddrKey>> {
        let mut out = Vec::new();
        for (ty, body) in sock.dump(addr_dump_msg)? {
            if ty == RTM_NEWADDR
                && let Some(key) = addr_key(&body)
            {
                out.push(key);
            }
        }
        Ok(out)
    }

    fn dump_neighs(sock: &mut Sock) -> io::Result<Vec<NeighKey>> {
        let mut out = Vec::new();
        for (ty, body) in sock.dump(neigh_dump_msg)? {
            if ty == RTM_NEWNEIGH
                && let Some(key) = neigh_key(&body)
            {
                out.push(key);
            }
        }
        Ok(out)
    }

    fn dump_routes(sock: &mut Sock) -> io::Result<(Vec<RouteKey>, Vec<MrouteKey>)> {
        let mut unicast = Vec::new();
        let mut multicast = Vec::new();
        for (ty, body) in sock.dump(route_dump_msg)? {
            if ty != RTM_NEWROUTE {
                continue;
            }
            if let Some(key) = route_key(&body) {
                unicast.push(key);
            }
            if let Some(key) = mroute_key(&body) {
                multicast.push(key);
            }
        }
        Ok((unicast, multicast))
    }

    fn dump_rules(sock: &mut Sock) -> io::Result<(Vec<RuleKey>, Vec<OifRuleKey>)> {
        let mut dst = Vec::new();
        let mut oif = Vec::new();
        for (ty, body) in sock.dump(rule_dump_msg)? {
            if ty != RTM_NEWRULE {
                continue;
            }
            if let Some(key) = rule_key(&body) {
                dst.push(key);
            }
            if let Some(key) = oif_rule_key(&body) {
                oif.push(key);
            }
        }
        Ok((dst, oif))
    }

    /// Replays the journal: exact matches are deleted, missing objects are
    /// forgotten, and mismatches are reported and left alone.
    fn recover(sock: &mut Sock, journal: &mut Journal) -> io::Result<Cleanup> {
        let entries: Vec<_> = journal.live().cloned().collect();
        if entries.is_empty() {
            return Ok(Cleanup::default());
        }
        let mut cleanup = Cleanup::default();
        let mut addrs: Option<Vec<AddrKey>> = None;
        let mut routes: Option<(Vec<RouteKey>, Vec<MrouteKey>)> = None;
        let mut rules: Option<(Vec<RuleKey>, Vec<OifRuleKey>)> = None;
        let mut neighs: Option<Vec<NeighKey>> = None;
        for entry in entries {
            let verdict = match &entry.object {
                Object::Link { name, .. } => {
                    link_verdict(&entry.object, if_index(name).ok(), read_link_mac(name))
                }
                Object::Addr { .. } => {
                    if addrs.is_none() {
                        addrs = Some(dump_addrs(sock)?);
                    }
                    addr_verdict(&entry.object, addrs.as_deref().unwrap_or_default())
                }
                Object::Route { unicast: true, .. } => {
                    if routes.is_none() {
                        routes = Some(dump_routes(sock)?);
                    }
                    route_verdict(&entry.object, &routes.as_ref().unwrap().0, if_name)
                }
                Object::Route { .. } => {
                    if routes.is_none() {
                        routes = Some(dump_routes(sock)?);
                    }
                    mroute_verdict(&entry.object, &routes.as_ref().unwrap().1, if_name)
                }
                Object::Rule { .. } => {
                    if rules.is_none() {
                        rules = Some(dump_rules(sock)?);
                    }
                    let (dst, oif) = rules.as_ref().unwrap();
                    rule_verdict(&entry.object, dst, oif)
                }
                Object::Neigh { .. } => {
                    if neighs.is_none() {
                        neighs = Some(dump_neighs(sock)?);
                    }
                    neigh_verdict(&entry.object, neighs.as_deref().unwrap_or_default())
                }
            };
            match verdict {
                Verdict::Exact => match sock.request(|seq| delete_object_msg(&entry.object, seq)) {
                    Ok(()) => {
                        journal.removed(entry.id)?;
                        cleanup.removed += 1;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                        journal.removed(entry.id)?;
                        cleanup.removed += 1;
                    }
                    Err(e) => {
                        cleanup.failed += 1;
                        eprintln!("netif: recovery: {}: {e}", describe(&entry.object));
                    }
                },
                Verdict::Mismatch => {
                    eprintln!(
                        "netif: recovery: {} exists but does not match the journal; leaving it alone",
                        describe(&entry.object)
                    );
                    journal.removed(entry.id)?;
                    cleanup.mismatched += 1;
                }
                Verdict::Missing => {
                    journal.removed(entry.id)?;
                    cleanup.missing += 1;
                }
            }
        }
        Ok(cleanup)
    }

    fn ack_of(errno: i32) -> Ack {
        match errno {
            0 => Ack::Ok,
            libc::EEXIST => Ack::Exists,
            libc::ENOENT | libc::ESRCH => Ack::Missing,
            _ => Ack::Failed,
        }
    }

    fn context(what: &str, e: io::Error) -> io::Error {
        io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    fn open_tap(name: &str) -> io::Result<File> {
        if name.len() >= IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name}: too long for an interface"),
            ));
        }
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no /dev/tun or /dev/net/tun");
        let mut opened = None;
        for path in ["/dev/tun", "/dev/net/tun"] {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
            {
                Ok(file) => {
                    opened = Some(file);
                    break;
                }
                Err(e) => error = e,
            }
        }
        let file = opened.ok_or(error)?;

        // struct ifreq: the name, then the flags. TUN_EXCL makes an existing
        // interface an error rather than one this session silently adopts.
        let mut ifreq = [0u8; 40];
        ifreq[..name.len()].copy_from_slice(name.as_bytes());
        ifreq[IFNAMSIZ..IFNAMSIZ + 2]
            .copy_from_slice(&(IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL).to_ne_bytes());
        // SAFETY: TUNSETIFF reads and fills a struct ifreq, which `ifreq` is
        // big enough for and outlives; `file` is open.
        let r = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, ifreq.as_mut_ptr()) };
        if r < 0 {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(libc::EBUSY) {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{name}: already exists (another session?); \
                         stop it or run `awdl-lab netif-cleanup`"
                    ),
                )
            } else {
                context("TUNSETIFF", e)
            });
        }
        // No offloads: the frames we write are the frames that go out.
        // SAFETY: TUNSETOFFLOAD takes its argument by value.
        if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, 0 as libc::c_ulong) } < 0 {
            return Err(context("TUNSETOFFLOAD", io::Error::last_os_error()));
        }
        Ok(file)
    }

    /// The name of interface `index`, if it exists.
    fn if_name(index: u32) -> Option<String> {
        let mut buf = [0u8; IFNAMSIZ];
        // SAFETY: buf is valid for writes of IFNAMSIZ bytes and is filled with
        // a NUL-terminated name on success.
        let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
        if p.is_null() {
            return None;
        }
        // SAFETY: on success `if_indextoname` returns `buf`, a NUL-terminated
        // name that lives for the call.
        let name = unsafe { std::ffi::CStr::from_ptr(p) };
        Some(name.to_string_lossy().into_owned())
    }

    fn if_index(name: &str) -> io::Result<u32> {
        let name = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a NUL in the name"))?;
        // SAFETY: `name` is a valid NUL-terminated string.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(index)
        }
    }

    /// The idempotent recovery path: takes the session lock, replays the
    /// ownership journal and deletes only entries whose exact live object
    /// still matches. Missing objects are marked removed; mismatches are
    /// reported and left alone.
    ///
    /// Refuses while the link exists, because a live session may own it.
    /// `sweep_signature` is the explicit emergency fallback that also removes
    /// table-100 objects by their signature, off by default.
    pub fn cleanup(name: &str, state_dir: &Path, sweep_signature: bool) -> io::Result<Cleanup> {
        if if_index(name).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{name} exists: stop the session that owns it first (nothing removed)"),
            ));
        }
        let lock = Lock::acquire(state_dir)?;
        if let Some(note) = lock.stale() {
            println!("netif: {note}");
        }
        let mut journal = Journal::open(state_dir)?;
        let mut sock = Sock::open()?;
        let mut cleanup = recover(&mut sock, &mut journal)?;
        if sweep_signature {
            let (removed, failed) = sweep_rules(&mut sock, TABLE)?;
            cleanup.removed += removed;
            cleanup.failed += failed;
            let (removed, failed) = sweep_oif_rules(&mut sock, TABLE, name)?;
            cleanup.removed += removed;
            cleanup.failed += failed;
            let (removed, failed) = sweep_routes(&mut sock, TABLE, None)?;
            cleanup.removed += removed;
            cleanup.failed += failed;
            let (removed, failed) = sweep_mroutes(&mut sock, TABLE, None)?;
            cleanup.removed += removed;
            cleanup.failed += failed;
        }
        Ok(cleanup)
    }

    /// Deletes every route a killed session may have left. `RTM_GETROUTE`
    /// gives the full list; only table-route exact matches are touched, and
    /// only when their output interface is ours (`Some(index)`, startup) or
    /// no longer exists (cleanup). A route on another live interface is left
    /// alone even if its table and destination match.
    fn sweep_routes(sock: &mut Sock, table: u32, our_index: Option<u32>) -> io::Result<(u32, u32)> {
        let mut removed = 0;
        let mut failed = 0;
        for (ty, body) in sock.dump(route_dump_msg)? {
            if ty != RTM_NEWROUTE {
                continue;
            }
            let Some(key) = route_key(&body).filter(|key| key.table == table) else {
                continue;
            };
            if Some(key.oif) != our_index && if_name(key.oif).is_some() {
                continue;
            }
            match sock.request(|seq| route_msg(RTM_DELROUTE, seq, key.oif, key.table)) {
                Ok(()) => removed += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => removed += 1,
                Err(_) => failed += 1,
            }
        }
        Ok((removed, failed))
    }

    /// Deletes every `oif <name>` rule a killed session may have left.
    /// `RTM_GETRULE` gives the full list; only an exact match of
    /// `oif_rule_key` for this interface name is touched. The rule keeps its
    /// name after the link is gone, so `netif-cleanup` can find it.
    fn sweep_oif_rules(sock: &mut Sock, table: u32, name: &str) -> io::Result<(u32, u32)> {
        let mut removed = 0;
        let mut failed = 0;
        for (ty, body) in sock.dump(rule_dump_msg)? {
            if ty != RTM_NEWRULE {
                continue;
            }
            let Some(key) = oif_rule_key(&body).filter(|key| key.is_ours(table, name)) else {
                continue;
            };
            match sock.request(|seq| {
                oif_rule_msg(RTM_DELRULE, seq, key.table, key.priority, name.as_bytes())
            }) {
                Ok(()) => removed += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => removed += 1,
                Err(_) => failed += 1,
            }
        }
        Ok((removed, failed))
    }

    /// Deletes every multicast route a killed session may have left.
    /// `RTM_GETROUTE` gives the full list; only an exact match of
    /// `mroute_key` in our table is touched, and only when its output
    /// interface is ours (`Some(index)`, startup) or no longer exists
    /// (cleanup). A route on another live interface is left alone.
    fn sweep_mroutes(
        sock: &mut Sock,
        table: u32,
        our_index: Option<u32>,
    ) -> io::Result<(u32, u32)> {
        let mut removed = 0;
        let mut failed = 0;
        for (ty, body) in sock.dump(route_dump_msg)? {
            if ty != RTM_NEWROUTE {
                continue;
            }
            let Some(key) = mroute_key(&body).filter(|key| key.table == table) else {
                continue;
            };
            if Some(key.oif) != our_index && if_name(key.oif).is_some() {
                continue;
            }
            match sock.request(|seq| mroute_msg(RTM_DELROUTE, seq, key.oif, key.table)) {
                Ok(()) => removed += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => removed += 1,
                Err(_) => failed += 1,
            }
        }
        Ok((removed, failed))
    }

    /// Deletes every rule a killed session may have left. `RTM_GETRULE` gives
    /// the full list; only exact matches of `rule_key` are touched.
    fn sweep_rules(sock: &mut Sock, table: u32) -> io::Result<(u32, u32)> {
        let mut removed = 0;
        let mut failed = 0;
        for (ty, body) in sock.dump(rule_dump_msg)? {
            if ty != RTM_NEWRULE {
                continue;
            }
            let Some(key) = rule_key(&body).filter(|key| key.is_ours(table)) else {
                continue;
            };
            match sock.request(|seq| rule_msg(RTM_DELRULE, seq, key.table, key.priority, key.dst)) {
                Ok(()) => removed += 1,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => removed += 1,
                Err(_) => failed += 1,
            }
        }
        Ok((removed, failed))
    }

    struct Msg {
        ty: u16,
        seq: u32,
        body: Vec<u8>,
    }

    /// A NETLINK_ROUTE socket. Requests are non-blocking; setup and close
    /// wait for their ack with a bounded poll.
    struct Sock {
        fd: OwnedFd,
        seq: u32,
        buf: Vec<u8>,
    }

    impl Sock {
        fn open() -> io::Result<Sock> {
            // SAFETY: socket(2) takes no pointers.
            let fd = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                    libc::NETLINK_ROUTE,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fd is a fresh descriptor nobody else owns.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: sockaddr_nl is plain data; all-zero is valid. Connecting
            // to the kernel (port 0) also assigns our own port.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            let len = std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: addr is a valid sockaddr_nl for the size given.
            if unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    (&addr as *const libc::sockaddr_nl).cast(),
                    len,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(Sock {
                fd,
                seq: 0,
                buf: vec![0; NL_BUF],
            })
        }

        fn fd(&self) -> RawFd {
            self.fd.as_raw_fd()
        }

        fn send(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> io::Result<u32> {
            self.seq = self.seq.wrapping_add(1).max(1);
            let seq = self.seq;
            let msg = build(seq);
            // SAFETY: msg is valid for reads of msg.len() bytes.
            let n = unsafe { libc::send(self.fd(), msg.as_ptr().cast(), msg.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n as usize != msg.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(seq)
        }

        fn send_op(&mut self, op: Op, index: u32, table: u32) -> io::Result<u32> {
            self.send(|seq| match op {
                Op::NeighAdd(mac) => {
                    neigh_msg(RTM_NEWNEIGH, seq, index, peer_addr(mac), Some(mac.0))
                }
                Op::NeighDel(mac) => neigh_msg(RTM_DELNEIGH, seq, index, peer_addr(mac), None),
                Op::RuleAdd(mac) => {
                    rule_msg(RTM_NEWRULE, seq, table, RULE_PRIORITY, peer_addr(mac))
                }
                Op::RuleDel(mac) => {
                    rule_msg(RTM_DELRULE, seq, table, RULE_PRIORITY, peer_addr(mac))
                }
            })
        }

        /// Sends one request and waits for its ack.
        fn request(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> io::Result<()> {
            self.request_before(build, Instant::now() + ACK_TIMEOUT)
        }

        /// Sends one request and waits for its ack until `deadline`.
        fn request_before(
            &mut self,
            build: impl FnOnce(u32) -> Vec<u8>,
            deadline: Instant,
        ) -> io::Result<()> {
            let seq = self.send(build)?;
            self.wait_before(seq, deadline)
        }

        /// Sends one peer request and waits for its ack until `deadline`.
        fn request_op_before(
            &mut self,
            op: Op,
            index: u32,
            table: u32,
            deadline: Instant,
        ) -> io::Result<()> {
            let seq = self.send_op(op, index, table)?;
            self.wait_before(seq, deadline)
        }

        fn wait_before(&mut self, seq: u32, deadline: Instant) -> io::Result<()> {
            loop {
                for (acked, errno) in self.drain()? {
                    if acked == seq {
                        return if errno == 0 {
                            Ok(())
                        } else {
                            Err(io::Error::from_raw_os_error(errno))
                        };
                    }
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the kernel didn't answer a netlink request",
                    ));
                }
                self.poll(left)?;
            }
        }

        /// Reads every acknowledgement that is ready, without blocking.
        fn drain(&mut self) -> io::Result<Vec<(u32, i32)>> {
            let mut out = Vec::new();
            while let Some(msgs) = self.recv()? {
                for m in msgs {
                    if m.ty != NLMSG_ERROR {
                        continue;
                    }
                    if m.body.len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "a short netlink error message",
                        ));
                    }
                    let error = i32::from_ne_bytes([m.body[0], m.body[1], m.body[2], m.body[3]]);
                    let errno = if error == 0 {
                        0
                    } else {
                        error.checked_neg().unwrap_or(libc::EIO)
                    };
                    out.push((m.seq, errno));
                }
            }
            Ok(out)
        }

        /// Reads one datagram, or `None` if none is ready.
        fn recv(&mut self) -> io::Result<Option<Vec<Msg>>> {
            loop {
                // SAFETY: the buffer is valid for writes of buf.len() bytes.
                let n = unsafe {
                    libc::recv(self.fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0)
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    return match e.kind() {
                        io::ErrorKind::WouldBlock => Ok(None),
                        io::ErrorKind::Interrupted => continue,
                        _ => Err(e),
                    };
                }
                if n == 0 {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                return Ok(Some(parse(&self.buf[..n as usize])?));
            }
        }

        /// Waits up to `timeout` for the socket to become readable.
        fn poll(&self, timeout: Duration) -> io::Result<bool> {
            let mut p = libc::pollfd {
                fd: self.fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
            // SAFETY: p is one valid pollfd for the duration of the call.
            let n = unsafe { libc::poll(&mut p, 1, ms.max(1)) };
            if n < 0 {
                let e = io::Error::last_os_error();
                return if e.kind() == io::ErrorKind::Interrupted {
                    Ok(false)
                } else {
                    Err(e)
                };
            }
            Ok(n > 0)
        }

        /// One `NLM_F_DUMP` request, collecting every reply body until
        /// `NLMSG_DONE`.
        fn dump(&mut self, build: impl FnOnce(u32) -> Vec<u8>) -> io::Result<Vec<(u16, Vec<u8>)>> {
            let seq = self.send(build)?;
            let deadline = Instant::now() + ACK_TIMEOUT;
            let mut out = Vec::new();
            loop {
                let Some(msgs) = self.recv()? else {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "the kernel didn't answer a netlink dump",
                        ));
                    }
                    self.poll(left)?;
                    continue;
                };
                for m in msgs {
                    if m.seq != seq {
                        continue;
                    }
                    match m.ty {
                        NLMSG_DONE => return Ok(out),
                        NLMSG_ERROR => {
                            let error = m
                                .body
                                .get(..4)
                                .map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
                                .unwrap_or(-libc::EIO);
                            let errno = error.checked_neg().filter(|e| *e > 0).unwrap_or(libc::EIO);
                            return Err(io::Error::from_raw_os_error(errno));
                        }
                        _ => out.push((m.ty, m.body)),
                    }
                }
            }
        }
    }

    /// Splits one netlink datagram into its messages.
    fn parse(buf: &[u8]) -> io::Result<Vec<Msg>> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + NLMSG_HDRLEN <= buf.len() {
            let len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            if len < NLMSG_HDRLEN || off + len > buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "a malformed netlink message",
                ));
            }
            let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            let seq =
                u32::from_ne_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]);
            out.push(Msg {
                ty,
                seq,
                body: buf[off + NLMSG_HDRLEN..off + len].to_vec(),
            });
            off += align4(len);
        }
        Ok(out)
    }
}

#[allow(unused_imports)] // used by monitor.rs and lab.rs.
pub use journal::default_state_dir;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unused_imports)] // monitor.rs's session loop uses it next.
pub use os::{Cleanup, Tap, cleanup};

#[cfg(test)]
mod tests {
    use super::*;

    fn header(msg: &[u8]) -> (u16, u16, u32) {
        assert_eq!(
            u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize,
            msg.len()
        );
        (
            u16::from_ne_bytes(msg[4..6].try_into().unwrap()),
            u16::from_ne_bytes(msg[6..8].try_into().unwrap()),
            u32::from_ne_bytes(msg[8..12].try_into().unwrap()),
        )
    }

    fn test_mac() -> MacAddr {
        MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
    }

    #[test]
    fn ethernet_and_ipv6_round_trip() {
        let packet = Ipv6Packet {
            src: MacAddr([0x02, 0, 0, 0, 0, 0x11]),
            dst: MacAddr([0x02, 0, 0, 0, 0, 0x22]),
            data: vec![0x60; IPV6_HEADER + 8],
        };
        let frame = packet.to_ethernet();
        assert_eq!(&frame[..6], &packet.dst.0);
        assert_eq!(&frame[6..12], &packet.src.0);
        assert_eq!(&frame[12..14], &ETHERTYPE_IPV6);
        assert_eq!(Ipv6Packet::from_ethernet(&frame), Some(packet.clone()));
        let mut counters = Counters::default();
        assert_eq!(decode_frame(&mut counters, &frame), Some(packet));
        assert_eq!(counters.rx, 1);
    }

    #[test]
    fn link_local_is_the_modified_eui64() {
        assert_eq!(
            peer_addr(test_mac()),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0011, 0x22ff, 0xfe33, 0x4455)
        );
        assert_eq!(
            MacAddr::from_link_local(peer_addr(test_mac())),
            Some(test_mac())
        );
    }

    #[test]
    fn drop_accounting_names_the_reason() {
        let mut counters = Counters::default();
        let mut v4 = [0u8; 60];
        v4[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(decode_frame(&mut counters, &v4).is_none());
        let mut runt = [0u8; 50];
        runt[12..14].copy_from_slice(&ETHERTYPE_IPV6);
        assert!(decode_frame(&mut counters, &runt).is_none());
        assert!(decode_frame(&mut counters, &[0u8; 10]).is_none());
        assert_eq!(
            (counters.rx, counters.rx_non_ipv6, counters.rx_runt),
            (3, 1, 2)
        );
    }

    #[test]
    fn netlink_newaddr_is_nodad_link_scope_and_exclusive() {
        let addr = peer_addr(test_mac());
        let msg = addr_msg(RTM_NEWADDR, 7, 3, addr);
        assert_eq!(
            header(&msg),
            (
                RTM_NEWADDR,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                7
            )
        );
        assert_eq!(
            &msg[16..24],
            &[AF_INET6, 64, IFA_F_NODAD as u8, RT_SCOPE_LINK, 3, 0, 0, 0]
        );
        assert_eq!(attr(&msg[24..], IFA_LOCAL), Some(&addr.octets()[..]));
        assert_eq!(attr(&msg[24..], IFA_ADDRESS), Some(&addr.octets()[..]));
        assert_eq!(
            attr(&msg[24..], IFA_FLAGS),
            Some(&IFA_F_NODAD.to_ne_bytes()[..])
        );
    }

    #[test]
    fn netlink_deladdr_keeps_the_same_address_but_does_not_create() {
        let addr = peer_addr(test_mac());
        let msg = addr_msg(RTM_DELADDR, 7, 3, addr);
        assert_eq!(header(&msg).0, RTM_DELADDR);
        assert_eq!(header(&msg).1, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(attr(&msg[24..], IFA_LOCAL), Some(&addr.octets()[..]));
    }

    #[test]
    fn netlink_neighbour_is_permanent() {
        let addr = peer_addr(test_mac());
        let msg = neigh_msg(RTM_NEWNEIGH, 8, 3, addr, Some(test_mac().0));
        assert_eq!(header(&msg).0, RTM_NEWNEIGH);
        assert_eq!(
            &msg[16..28],
            &[AF_INET6, 0, 0, 0, 3, 0, 0, 0, NUD_PERMANENT as u8, 0, 0, 0]
        );
        assert_eq!(attr(&msg[28..], NDA_DST), Some(&addr.octets()[..]));
        assert_eq!(attr(&msg[28..], NDA_LLADDR), Some(&test_mac().0[..]));
    }

    #[test]
    fn netlink_rule_sends_the_peer_to_our_table() {
        let peer = peer_addr(test_mac());
        let msg = rule_msg(RTM_NEWRULE, 10, TABLE, RULE_PRIORITY, peer);
        assert_eq!(header(&msg).0, RTM_NEWRULE);
        assert_eq!(&msg[16..20], &[AF_INET6, 128, 0, 0]);
        assert_eq!(msg[20], TABLE as u8);
        assert_eq!(msg[23], FR_ACT_TO_TBL);
        assert_eq!(attr(&msg[28..], FRA_DST), Some(&peer.octets()[..]));
        assert_eq!(attr(&msg[28..], FRA_TABLE), Some(&TABLE.to_ne_bytes()[..]));
        assert_eq!(
            attr(&msg[28..], FRA_PRIORITY),
            Some(&RULE_PRIORITY.to_ne_bytes()[..])
        );
    }

    #[test]
    fn netlink_route_is_link_scope_in_our_table() {
        let msg = route_msg(RTM_NEWROUTE, 9, 5, TABLE);
        assert_eq!(header(&msg).0, RTM_NEWROUTE);
        assert_eq!(
            &msg[16..24],
            &[
                AF_INET6,
                64,
                0,
                0,
                TABLE as u8,
                RTPROT_STATIC,
                RT_SCOPE_LINK,
                RTN_UNICAST
            ]
        );
        assert_eq!(attr(&msg[28..], RTA_DST), Some(&LINK_LOCAL.octets()[..]));
        assert_eq!(attr(&msg[28..], RTA_OIF), Some(&5u32.to_ne_bytes()[..]));
        assert_eq!(attr(&msg[28..], RTA_TABLE), Some(&TABLE.to_ne_bytes()[..]));
    }

    #[test]
    fn netlink_multicast_route_is_scoped_to_the_link_in_our_table() {
        let msg = mroute_msg(RTM_NEWROUTE, 11, 5, TABLE);
        assert_eq!(
            header(&msg),
            (
                RTM_NEWROUTE,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                11
            )
        );
        // ff00::/8, our table, a static multicast route with the kernel's
        // address-configuration metric.
        assert_eq!(
            &msg[16..24],
            &[
                AF_INET6,
                8,
                0,
                0,
                TABLE as u8,
                RTPROT_STATIC,
                RT_SCOPE_UNIVERSE,
                RTN_MULTICAST
            ]
        );
        assert_eq!(attr(&msg[28..], RTA_DST), Some(&MULTICAST.octets()[..]));
        assert_eq!(attr(&msg[28..], RTA_OIF), Some(&5u32.to_ne_bytes()[..]));
        assert_eq!(
            attr(&msg[28..], RTA_PRIORITY),
            Some(&IP6_RT_PRIO_ADDRCONF.to_ne_bytes()[..])
        );
        assert_eq!(attr(&msg[28..], RTA_TABLE), Some(&TABLE.to_ne_bytes()[..]));
    }

    #[test]
    fn netlink_oif_rule_only_matches_sockets_on_the_link() {
        let msg = oif_rule_msg(RTM_NEWRULE, 12, TABLE, RULE_PRIORITY, b"awdl0");
        assert_eq!(
            header(&msg),
            (
                RTM_NEWRULE,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                12
            )
        );
        // No destination or source prefix: the rule is the output interface.
        assert_eq!(&msg[16..20], &[AF_INET6, 0, 0, 0]);
        assert_eq!(msg[20], TABLE as u8);
        assert_eq!(msg[23], FR_ACT_TO_TBL);
        assert_eq!(
            attr(&msg[28..], FRA_OIFNAME),
            Some(&b"awdl0\0"[..]),
            "the interface is a NUL-terminated name"
        );
        assert_eq!(attr(&msg[28..], FRA_TABLE), Some(&TABLE.to_ne_bytes()[..]));
        assert_eq!(
            attr(&msg[28..], FRA_PRIORITY),
            Some(&RULE_PRIORITY.to_ne_bytes()[..])
        );
    }

    #[test]
    fn multicast_delete_requests_carry_the_same_key() {
        let rule = oif_rule_msg(RTM_DELRULE, 13, TABLE, RULE_PRIORITY, b"awdl0");
        assert_eq!(header(&rule).1, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(attr(&rule[28..], FRA_OIFNAME), Some(&b"awdl0\0"[..]));
        let route = mroute_msg(RTM_DELROUTE, 14, 5, TABLE);
        assert_eq!(header(&route).1, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(attr(&route[28..], RTA_DST), Some(&MULTICAST.octets()[..]));
        assert_eq!(attr(&route[28..], RTA_OIF), Some(&5u32.to_ne_bytes()[..]));
    }

    #[test]
    fn the_cleanup_oif_rule_signature_is_only_ours() {
        let msg = oif_rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, b"awdl0");
        let key = oif_rule_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert!(key.is_ours(TABLE, "awdl0"));
        assert!(!key.is_ours(TABLE, "awdl1"));
        assert!(!key.is_ours(101, "awdl0"));

        // A peer destination rule has a prefix and no output interface.
        let peer = peer_addr(test_mac());
        let peer_rule = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, peer);
        assert_eq!(oif_rule_key(&peer_rule[NLMSG_HDRLEN..]), None);
        // A destination multicast rule is not this rule either.
        let multicast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let mcast = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, multicast);
        assert_eq!(oif_rule_key(&mcast[NLMSG_HDRLEN..]), None);
    }

    #[test]
    fn the_cleanup_multicast_route_signature_is_only_ours() {
        let msg = mroute_msg(RTM_NEWROUTE, 1, 5, TABLE);
        assert_eq!(
            mroute_key(&msg[NLMSG_HDRLEN..]),
            Some(MrouteKey {
                table: TABLE,
                oif: 5,
                priority: IP6_RT_PRIO_ADDRCONF
            })
        );
        // The unicast table route is not the multicast one, and the unicast
        // sweep must never claim the multicast one.
        let unicast = route_msg(RTM_NEWROUTE, 1, 5, TABLE);
        assert_eq!(mroute_key(&unicast[NLMSG_HDRLEN..]), None);
        assert!(route_key(&msg[NLMSG_HDRLEN..]).is_none());
        // Only our subtype: a kernel-style multicast route with a different
        // protocol or type is not ours.
        let mut dynamic = msg.clone();
        dynamic[NLMSG_HDRLEN + 5] = 2; // RTPROT_KERNEL
        assert_eq!(mroute_key(&dynamic[NLMSG_HDRLEN..]), None);
        let mut plain = msg.clone();
        plain[NLMSG_HDRLEN + 7] = RTN_UNICAST;
        assert_eq!(mroute_key(&plain[NLMSG_HDRLEN..]), None);
    }

    #[test]
    fn the_cleanup_signature_is_only_our_peer_rules() {
        let peer = peer_addr(test_mac());
        let ours = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, peer);
        let key = rule_key(&ours[NLMSG_HDRLEN..]).unwrap();
        assert!(key.is_ours(TABLE));
        assert_eq!(key.dst, peer);

        // A different table or preference is not ours.
        let other_table = rule_msg(RTM_NEWRULE, 1, 101, RULE_PRIORITY, peer);
        assert!(
            !rule_key(&other_table[NLMSG_HDRLEN..])
                .unwrap()
                .is_ours(TABLE)
        );
        let other_priority = rule_msg(RTM_NEWRULE, 1, TABLE, 5000, peer);
        assert!(
            !rule_key(&other_priority[NLMSG_HDRLEN..])
                .unwrap()
                .is_ours(TABLE)
        );

        // The mDNS multicast rules must never match: the destination is not
        // a modified-EUI-64 link-local address.
        let multicast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        let mcast = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, multicast);
        assert_eq!(rule_key(&mcast[NLMSG_HDRLEN..]), None);
        let short = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let short = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, short);
        assert_eq!(rule_key(&short[NLMSG_HDRLEN..]), None);
    }

    #[test]
    fn the_cleanup_route_signature_is_only_our_table_route() {
        let msg = route_msg(RTM_NEWROUTE, 1, 5, TABLE);
        let key = route_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(
            key,
            RouteKey {
                table: TABLE,
                oif: 5,
                dst: LINK_LOCAL,
                priority: 0
            }
        );
        // Another table parses the same way; the sweep filters on the table.
        let other = route_msg(RTM_NEWROUTE, 1, 5, 101);
        assert_eq!(route_key(&other[NLMSG_HDRLEN..]).unwrap().table, 101);

        // Not the table route: wrong prefix length, protocol, or destination.
        let mut longer = msg.clone();
        longer[NLMSG_HDRLEN + 1] = 128;
        assert_eq!(route_key(&longer[NLMSG_HDRLEN..]), None);
        let mut dynamic = msg.clone();
        dynamic[NLMSG_HDRLEN + 5] = 0;
        assert_eq!(route_key(&dynamic[NLMSG_HDRLEN..]), None);
        let mut wrong_dst = msg.clone();
        wrong_dst[NLMSG_HDRLEN + 12 + 4] ^= 0x01;
        assert_eq!(route_key(&wrong_dst[NLMSG_HDRLEN..]), None);
    }

    #[test]
    fn a_foreign_rule_is_recognised_but_not_claimed() {
        // `ip -6 rule add to fe80::.../128 table 100 pref 4900` parses the
        // same shape; the module attributes it to nobody and leaves it.
        let peer = peer_addr(test_mac());
        let msg = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, peer);
        let key = rule_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(key.table, TABLE);
        assert_eq!(key.priority, RULE_PRIORITY);
    }

    fn recorded_route(unicast: bool) -> Object {
        Object::Route {
            table: TABLE,
            dst: if unicast { LINK_LOCAL } else { MULTICAST },
            prefix: if unicast { 64 } else { 8 },
            index: 5,
            name: "awdl0".into(),
            unicast,
            priority: if unicast { 0 } else { IP6_RT_PRIO_ADDRCONF },
        }
    }

    #[test]
    fn an_exact_route_is_recovered_and_a_different_one_is_not_touched() {
        let msg = route_msg(RTM_NEWROUTE, 1, 5, TABLE);
        let key = route_key(&msg[NLMSG_HDRLEN..]).unwrap();
        let name = |_: u32| Some("awdl0".to_string());
        assert_eq!(
            route_verdict(&recorded_route(true), &[key], name),
            Verdict::Exact
        );

        let mut other_link = key;
        other_link.oif = 6;
        assert_eq!(
            route_verdict(&recorded_route(true), &[other_link], name),
            Verdict::Mismatch,
            "the same route on another interface is not ours"
        );
        let mut other_priority = key;
        other_priority.priority = 9;
        assert_eq!(
            route_verdict(&recorded_route(true), &[other_priority], name),
            Verdict::Mismatch
        );
        let mut other_name = key;
        other_name.oif = 5;
        assert_eq!(
            route_verdict(&recorded_route(true), &[other_name], |_| Some(
                "awdl1".into()
            )),
            Verdict::Mismatch,
            "the ifindex was reused by a different interface"
        );
        assert_eq!(
            route_verdict(&recorded_route(true), &[], name),
            Verdict::Missing
        );
    }

    #[test]
    fn an_exact_multicast_route_is_recovered_and_a_different_one_is_not_touched() {
        let msg = mroute_msg(RTM_NEWROUTE, 1, 5, TABLE);
        let key = mroute_key(&msg[NLMSG_HDRLEN..]).unwrap();
        let name = |_: u32| Some("awdl0".to_string());
        assert_eq!(
            mroute_verdict(&recorded_route(false), &[key], name),
            Verdict::Exact
        );
        let mut other = key;
        other.priority = 9;
        assert_eq!(
            mroute_verdict(&recorded_route(false), &[other], name),
            Verdict::Mismatch
        );
        assert_eq!(
            mroute_verdict(&recorded_route(false), &[], name),
            Verdict::Missing
        );
    }

    #[test]
    fn an_exact_peer_rule_is_recovered_and_a_foreign_priority_is_not_touched() {
        let peer = peer_addr(test_mac());
        let recorded = Object::Rule {
            table: TABLE,
            priority: RULE_PRIORITY,
            dst: Some(peer),
            dst_len: 128,
            oif: None,
        };
        let msg = rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, peer);
        let key = rule_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(rule_verdict(&recorded, &[key], &[]), Verdict::Exact);

        let foreign = rule_msg(RTM_NEWRULE, 1, TABLE, 5000, peer);
        let foreign_key = rule_key(&foreign[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(
            rule_verdict(&recorded, &[foreign_key], &[]),
            Verdict::Mismatch
        );
        assert_eq!(rule_verdict(&recorded, &[], &[]), Verdict::Missing);
    }

    #[test]
    fn an_exact_oif_rule_is_recovered_and_a_different_table_is_not_touched() {
        let recorded = Object::Rule {
            table: TABLE,
            priority: RULE_PRIORITY,
            dst: None,
            dst_len: 0,
            oif: Some("awdl0".into()),
        };
        let msg = oif_rule_msg(RTM_NEWRULE, 1, TABLE, RULE_PRIORITY, b"awdl0");
        let key = oif_rule_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(rule_verdict(&recorded, &[], &[key]), Verdict::Exact);

        let other = oif_rule_msg(RTM_NEWRULE, 1, 101, RULE_PRIORITY, b"awdl0");
        let other_key = oif_rule_key(&other[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(
            rule_verdict(&recorded, &[], &[other_key]),
            Verdict::Mismatch
        );
    }

    #[test]
    fn an_exact_address_is_recovered_and_a_different_prefix_is_not_touched() {
        let addr = peer_addr(test_mac());
        let recorded = Object::Addr {
            index: 3,
            addr,
            prefix: 64,
        };
        let msg = addr_msg(RTM_NEWADDR, 1, 3, addr);
        let key = addr_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(addr_verdict(&recorded, &[key]), Verdict::Exact);

        let mut wrong = key;
        wrong.prefix = 128;
        assert_eq!(addr_verdict(&recorded, &[wrong]), Verdict::Mismatch);
        assert_eq!(addr_verdict(&recorded, &[]), Verdict::Missing);
    }

    #[test]
    fn an_exact_neighbour_is_recovered_and_a_different_mac_is_not_touched() {
        let dst = peer_addr(test_mac());
        let recorded = Object::Neigh {
            index: 3,
            dst,
            mac: test_mac().0,
        };
        let msg = neigh_msg(RTM_NEWNEIGH, 1, 3, dst, Some(test_mac().0));
        let key = neigh_key(&msg[NLMSG_HDRLEN..]).unwrap();
        assert_eq!(neigh_verdict(&recorded, &[key]), Verdict::Exact);

        let mut wrong = key;
        wrong.mac = Some([2, 0, 0, 0, 0, 0xff]);
        assert_eq!(neigh_verdict(&recorded, &[wrong]), Verdict::Mismatch);
        assert_eq!(neigh_verdict(&recorded, &[]), Verdict::Missing);
    }

    #[test]
    fn an_exact_link_is_recovered_and_a_reused_index_is_not_touched() {
        let recorded = Object::Link {
            name: "awdl0".into(),
            index: 5,
            mac: test_mac().0,
            mtu: TAP_MTU,
        };
        assert_eq!(
            link_verdict(&recorded, Some(5), Some(test_mac().0)),
            Verdict::Exact
        );
        assert_eq!(
            link_verdict(&recorded, Some(6), Some(test_mac().0)),
            Verdict::Mismatch
        );
        assert_eq!(link_verdict(&recorded, None, None), Verdict::Missing);
    }

    #[test]
    fn recovery_deletes_use_the_recorded_attributes() {
        let peer = peer_addr(test_mac());
        assert_eq!(
            delete_object_msg(&recorded_route(true), 7),
            route_msg(RTM_DELROUTE, 7, 5, TABLE)
        );
        assert_eq!(
            delete_object_msg(&recorded_route(false), 7),
            mroute_msg(RTM_DELROUTE, 7, 5, TABLE)
        );
        let rule = Object::Rule {
            table: TABLE,
            priority: RULE_PRIORITY,
            dst: Some(peer),
            dst_len: 128,
            oif: None,
        };
        assert_eq!(
            delete_object_msg(&rule, 7),
            rule_msg(RTM_DELRULE, 7, TABLE, RULE_PRIORITY, peer)
        );
        let oif = Object::Rule {
            table: TABLE,
            priority: RULE_PRIORITY,
            dst: None,
            dst_len: 0,
            oif: Some("awdl0".into()),
        };
        assert_eq!(
            delete_object_msg(&oif, 7),
            oif_rule_msg(RTM_DELRULE, 7, TABLE, RULE_PRIORITY, b"awdl0")
        );
        let neigh = Object::Neigh {
            index: 3,
            dst: peer,
            mac: test_mac().0,
        };
        assert_eq!(
            delete_object_msg(&neigh, 7),
            neigh_msg(RTM_DELNEIGH, 7, 3, peer, None)
        );
        assert_eq!(
            delete_object_msg(
                &Object::Link {
                    name: "awdl0".into(),
                    index: 9,
                    mac: test_mac().0,
                    mtu: TAP_MTU,
                },
                7
            ),
            del_link_msg(7, 9)
        );
    }
}
