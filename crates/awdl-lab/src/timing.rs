//! Measures AWDL receive timing and synchronisation, for a live monitor
//! session or a capture.
//!
//! [`SyncProbe`] times each frame with [`RxClock`] (radio timestamp mapped
//! to the host clock) and also feeds a shadow, receive-only owly-awdl node
//! the same frames stamped with their host *arrival* time, the way the
//! session did before. For every frame from the node's sync master it
//! records the master's schedule error as owly computes it before adopting
//! it (`Peer::sync_offset_us`): with good timestamps that is the residual
//! phase error between consecutive master frames (the TLV counts in whole
//! TU, so ±1 TU is quantisation), not the absolute clock offset, which the
//! node absorbs when it follows the master.

use std::collections::{BTreeMap, VecDeque};
use std::net::Ipv6Addr;

use owly_awdl::{Config, Input, MacAddr, Node, RadioConstraints, Time};

use crate::bound::SampleWindow;
use crate::clock::{RxClock, RxStamp, percentiles};
use crate::pcap::Radiotap;

/// Unicast frames to our own address: indirect evidence that the sender's
/// peer heard (and so acknowledged) them. A frame the sender retransmits
/// carries the Retry bit and repeats its sequence number. This is not a
/// driver ACK; it only says the transmitter behaved as if an ACK were
/// missing.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AckProbe {
    /// All unicast frames to us, over every transmitter.
    pub to_us: u64,
    pub retry_flagged: u64,
    pub repeated_seq: u64,
    /// Transmitters dropped from the table when it was full.
    pub overflow: u64,
    transmitters: BTreeMap<[u8; 6], TxAck>,
}

/// One transmitter's unicast frames to us.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TxAck {
    pub frames: u64,
    pub retry_flagged: u64,
    /// A `(seq, ta)` pair repeated by `ta` (the frame before it from the
    /// same transmitter had the same 12-bit sequence number).
    pub repeated_seq: u64,
    last_seq: Option<u16>,
}

/// Transmitters kept for the per-transmitter ACK view; bounded so a busy
/// channel cannot grow the report without limit.
const MAX_ACK_TRANSMITTERS: usize = 64;
/// Echo requests remembered for correlation. At one request per peer every
/// 3 s this is many minutes of history, and old entries are forgotten.
const MAX_PENDING_ECHO: usize = 256;
/// RTT samples kept for the summary (thousands of matches).
const MAX_RTT_SAMPLES: usize = 4096;

impl AckProbe {
    pub fn observe(&mut self, own: MacAddr, frame: &[u8]) {
        if frame.len() < 24 || frame[4..10] != own.0 {
            return;
        }
        let retry = frame[1] & 0x08 != 0;
        let ta: [u8; 6] = frame[10..16].try_into().expect("6 bytes");
        let seq = u16::from_le_bytes([frame[22], frame[23]]) >> 4;
        self.to_us += 1;
        if retry {
            self.retry_flagged += 1;
        }
        if !self.transmitters.contains_key(&ta)
            && self.transmitters.len() == MAX_ACK_TRANSMITTERS
            && let Some(first) = self.transmitters.keys().next().copied()
        {
            self.transmitters.remove(&first);
            self.overflow += 1;
        }
        let e = self.transmitters.entry(ta).or_default();
        e.frames += 1;
        if retry {
            e.retry_flagged += 1;
        }
        if e.last_seq == Some(seq) {
            self.repeated_seq += 1;
            e.repeated_seq += 1;
        }
        e.last_seq = Some(seq);
    }
}

/// The ICMPv6 echo requests we transmitted and their replies, correlated.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EchoProbe {
    /// Every echo request we observed leaving, including ones since
    /// forgotten.
    pub requests: u64,
    /// Every ICMPv6 echo reply addressed to us, whatever its id.
    pub replies: u64,
    /// Replies that matched exactly one request (addresses swapped, id,
    /// seq and payload all equal, checksum valid).
    pub matched: u64,
    /// Replies matching no remembered request, checksum failures included.
    pub unmatched: u64,
    /// Replies matching a request that was already answered.
    pub duplicates: u64,
    /// Replies whose ICMPv6 checksum did not verify.
    pub bad_checksum: u64,
    /// Unanswered requests dropped from the bounded history.
    pub evicted: u64,
    pending: VecDeque<PendingEcho>,
    rtt_us: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingEcho {
    dst_mac: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u16,
    seq: u16,
    payload_hash: u64,
    payload_len: usize,
    sent_us: u64,
    matched: bool,
}

/// The fields of an ICMPv6 echo message used for correlation.
struct Echo<'a> {
    /// Peer MAC: the request's destination, the reply's transmitter.
    mac: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u16,
    seq: u16,
    payload: &'a [u8],
}

impl EchoProbe {
    fn record(&mut self, e: Echo, sent_us: u64) {
        self.requests += 1;
        if self.pending.len() == MAX_PENDING_ECHO
            && let Some(old) = self.pending.pop_front()
            && !old.matched
        {
            self.evicted += 1;
        }
        self.pending.push_back(PendingEcho {
            dst_mac: e.mac,
            src: e.src,
            dst: e.dst,
            id: e.id,
            seq: e.seq,
            payload_hash: payload_hash(e.payload),
            payload_len: e.payload.len(),
            sent_us,
            matched: false,
        });
    }

    fn observe_reply(&mut self, e: Echo, now_us: u64, checksum_ok: bool) {
        self.replies += 1;
        if !checksum_ok {
            self.bad_checksum += 1;
            self.unmatched += 1;
            return;
        }
        let hash = payload_hash(e.payload);
        for p in self.pending.iter_mut().rev() {
            if p.dst_mac == e.mac
                && p.src == e.dst
                && p.dst == e.src
                && p.id == e.id
                && p.seq == e.seq
                && p.payload_hash == hash
                && p.payload_len == e.payload.len()
            {
                if p.matched {
                    self.duplicates += 1;
                } else {
                    p.matched = true;
                    self.matched += 1;
                    if self.rtt_us.len() < MAX_RTT_SAMPLES {
                        self.rtt_us.push(now_us.saturating_sub(p.sent_us));
                    }
                }
                return;
            }
        }
        self.unmatched += 1;
    }

    /// Requests sent, replies, match outcome, loss and RTT, one line.
    pub fn report(&self) -> String {
        let loss = self.requests.saturating_sub(self.matched);
        let loss_pct = if self.requests == 0 {
            0.0
        } else {
            100.0 * loss as f64 / self.requests as f64
        };
        let rtt = if self.rtt_us.is_empty() {
            "RTT n=0".to_string()
        } else {
            let mut v = self.rtt_us.clone();
            v.sort_unstable();
            let max = v.len() - 1;
            format!(
                "RTT n={} min={} median={} max={} us",
                v.len(),
                v[0],
                v[v.len() / 2],
                v[max]
            )
        };
        format!(
            "ICMPv6 echo correlation: requests sent {} replies {} matched {} unmatched {} duplicates {} loss {} ({loss_pct:.1}%) evicted {} bad checksum {}; {rtt}",
            self.requests,
            self.replies,
            self.matched,
            self.unmatched,
            self.duplicates,
            loss,
            self.evicted,
            self.bad_checksum
        )
    }
}

/// Data frames from peers: the receive side of the AWDL data path.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DataProbe {
    pub multicast: u64,
    pub unicast_to_us: u64,
    /// ICMPv6 echo requests to us (a peer pinging the node).
    pub echo_requests: u64,
    /// ICMPv6 Neighbor Solicitations addressed to our IPv6 or MAC.
    pub neighbour_solicits: u64,
    /// ICMPv6 Neighbor Advertisements addressed to our IPv6 or MAC.
    pub neighbour_adverts: u64,
    pub echo: EchoProbe,
}

impl DataProbe {
    /// Records an echo request we transmitted (`bytes` is our data frame).
    pub fn observe_tx(&mut self, own: MacAddr, bytes: &[u8], now_us: u64) {
        use owly_awdl::frame::{Received, msdus, parse};
        let Ok(Received::Data {
            header,
            amsdu,
            body,
        }) = parse(bytes)
        else {
            return;
        };
        if header.src != own {
            return;
        }
        for m in msdus(&header, amsdu, body).unwrap_or_default() {
            if m.ethertype != 0x86dd {
                continue;
            }
            let Some(icmp) = icmpv6(m.payload) else {
                continue;
            };
            // Only a request from our own address is ours to correlate.
            if icmp.typ == 128 && icmp.src == own.link_local() {
                self.echo.record(
                    Echo {
                        mac: m.dst.0,
                        src: icmp.src,
                        dst: icmp.dst,
                        id: icmp.id,
                        seq: icmp.seq,
                        payload: icmp.payload,
                    },
                    now_us,
                );
            }
        }
    }

    pub fn observe(&mut self, own: MacAddr, bytes: &[u8], now_us: u64) {
        use owly_awdl::frame::{Received, msdus, parse};
        let Ok(Received::Data {
            header,
            amsdu,
            body,
        }) = parse(bytes)
        else {
            return;
        };
        if header.src == own {
            return;
        }
        if header.dst.is_multicast() {
            self.multicast += 1;
        } else if header.dst == own {
            self.unicast_to_us += 1;
        } else {
            return;
        }
        let own_ip = own.link_local();
        let solicited = solicited_node(own_ip);
        for m in msdus(&header, amsdu, body).unwrap_or_default() {
            if m.ethertype != 0x86dd {
                continue;
            }
            let Some(icmp) = icmpv6(m.payload) else {
                continue;
            };
            let to_our_ip = icmp.dst == own_ip || icmp.dst == solicited;
            match icmp.typ {
                129 if to_our_ip => self.echo.observe_reply(
                    Echo {
                        mac: header.src.0,
                        src: icmp.src,
                        dst: icmp.dst,
                        id: icmp.id,
                        seq: icmp.seq,
                        payload: icmp.payload,
                    },
                    now_us,
                    icmp.checksum_ok,
                ),
                128 if to_our_ip => self.echo_requests += 1,
                135 if to_our_ip || m.dst == own || icmp.target == Some(own_ip) => {
                    self.neighbour_solicits += 1;
                }
                136 if to_our_ip || m.dst == own => self.neighbour_adverts += 1,
                _ => {}
            }
        }
    }
}

/// An ICMPv6 message in an IPv6 packet (no extension headers).
struct Icmpv6<'a> {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    typ: u8,
    id: u16,
    seq: u16,
    /// The Neighbor Solicitation target, if the message is long enough.
    target: Option<Ipv6Addr>,
    /// The message after the 8-byte ICMPv6 header (echo data).
    payload: &'a [u8],
    checksum_ok: bool,
}

impl Icmpv6<'_> {
    fn new<'a>(packet: &'a [u8]) -> Option<Icmpv6<'a>> {
        if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 58 {
            return None;
        }
        let len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
        if len < 8 || packet.len() < 40 + len {
            return None;
        }
        let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
        let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
        let msg = &packet[40..40 + len];
        Some(Icmpv6 {
            src,
            dst,
            typ: msg[0],
            id: u16::from_be_bytes([msg[4], msg[5]]),
            seq: u16::from_be_bytes([msg[6], msg[7]]),
            target: msg
                .get(8..24)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(Ipv6Addr::from),
            payload: &msg[8..],
            checksum_ok: checksum(src, dst, msg) == 0,
        })
    }
}

fn icmpv6(packet: &[u8]) -> Option<Icmpv6<'_>> {
    Icmpv6::new(packet)
}

/// The solicited-node multicast address of `ip` (RFC 4291 §2.7.1).
fn solicited_node(ip: Ipv6Addr) -> Ipv6Addr {
    let o = ip.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        0x0001,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    )
}

/// FNV-1a of the echo payload; collisions are checked against its length.
fn payload_hash(payload: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in payload {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The Internet checksum of an ICMPv6 message with its IPv6 pseudo-header.
/// A correctly checksummed message yields 0.
fn checksum(src: Ipv6Addr, dst: Ipv6Addr, msg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    add_words(&mut sum, &src.octets());
    add_words(&mut sum, &dst.octets());
    add_words(&mut sum, &(msg.len() as u32).to_be_bytes());
    add_words(&mut sum, &[0, 0, 0, 58]);
    add_words(&mut sum, msg);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn add_words(sum: &mut u32, bytes: &[u8]) {
    let mut even = bytes.chunks_exact(2);
    for c in &mut even {
        *sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = even.remainder() {
        *sum += u32::from(*last) << 8;
    }
}

/// How a frame's receive time is given to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timing {
    /// Host arrival time (the old way): late by the delivery batch.
    Arrival,
    /// Radio timestamp mapped to the host clock (PPDU start).
    Radio,
    /// Radio time less the sender's own TX delay (`phy_tx - target_tx`
    /// from the AWDL action header): when the sender meant to send it,
    /// which its sync counters refer to.
    RadioTxDelay,
}

impl Timing {
    pub const ALL: [Timing; 3] = [Timing::Arrival, Timing::Radio, Timing::RadioTxDelay];

    pub fn name(self) -> &'static str {
        match self {
            Timing::Arrival => "arrival",
            Timing::Radio => "radio",
            Timing::RadioTxDelay => "radio-txdelay",
        }
    }
}

/// A receive-only node fed with one [`Timing`], and its master errors.
struct Shadow {
    timing: Timing,
    node: Node,
    last_sync: Option<MacAddr>,
    err_us: SampleWindow,
}

/// Per-peer samples kept: a bounded window is enough for a residual fit,
/// and a 30-minute session must not grow one vector per transmitter.
const PEER_SAMPLES: usize = 512;

/// Transmitters whose `phy_tx` clocks are tracked. MAC randomisation can
/// otherwise grow the peer table for the whole session.
const MAX_PEERS: usize = 64;

/// One peer's action frames: its `phy_tx` clock against our receive times.
#[derive(Default)]
struct PeerClock {
    last_phy: Option<u64>,
    /// (unwrapped phy_tx, radio time, arrival time), µs; newest kept.
    samples: VecDeque<(u64, Option<u64>, u64)>,
}

impl PeerClock {
    fn push(&mut self, sample: (u64, Option<u64>, u64)) {
        if self.samples.len() >= PEER_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }
}

/// See the module documentation.
pub struct SyncProbe {
    pub clock: RxClock,
    shadows: Vec<Shadow>,
    peers: BTreeMap<[u8; 6], PeerClock>,
    /// Radio-to-host delay of each radio-timed frame (µs).
    pub delay_us: SampleWindow,
    /// The sender's TX delay, `phy_tx - target_tx`, per action frame (µs).
    pub tx_delay_us: SampleWindow,
    /// Transmitters not given a per-peer clock because [`MAX_PEERS`] were
    /// already tracked.
    pub peer_overflow: u64,
    pub spread_max_us: u64,
    pub quarantined: u64,
    pub master_changes: u32,
    last_master: Option<MacAddr>,
    main_last_sync: Option<MacAddr>,
    /// Master errors of the node the session runs (fed `main`).
    pub main_err_us: SampleWindow,
    pub main: Timing,
    pub ack: AckProbe,
    pub data: DataProbe,
}

impl SyncProbe {
    pub fn new(own: MacAddr, radio: RadioConstraints, now: Time, main: Timing) -> SyncProbe {
        SyncProbe {
            clock: RxClock::default(),
            shadows: Timing::ALL
                .iter()
                .map(|&timing| Shadow {
                    timing,
                    node: Node::new(Config::new(own, "shadow", radio.clone()), now),
                    last_sync: None,
                    err_us: SampleWindow::default(),
                })
                .collect(),
            peers: BTreeMap::new(),
            delay_us: SampleWindow::default(),
            tx_delay_us: SampleWindow::default(),
            peer_overflow: 0,
            spread_max_us: 0,
            quarantined: 0,
            master_changes: 0,
            last_master: None,
            main_last_sync: None,
            main_err_us: SampleWindow::default(),
            main,
            ack: AckProbe::default(),
            data: DataProbe::default(),
        }
    }

    /// Records an echo request we transmitted, for reply correlation.
    pub fn observe_tx(&mut self, bytes: &[u8], host_us: u64) {
        let own = self.shadows[0].node.config().addr;
        self.data.observe_tx(own, bytes, host_us);
    }

    /// A peer's clock state, unless [`MAX_PEERS`] distinct transmitters are
    /// already tracked (then the frame still feeds the nodes, just not the
    /// per-peer fit).
    fn peer_clock(&mut self, ta: [u8; 6]) -> Option<&mut PeerClock> {
        if !self.peers.contains_key(&ta) && self.peers.len() >= MAX_PEERS {
            self.peer_overflow += 1;
            return None;
        }
        Some(self.peers.entry(ta).or_default())
    }

    /// Times a received frame (`frame` without FCS) read at `host_us`, and
    /// feeds the shadow nodes. Returns the time to give the session's node
    /// (with [`SyncProbe::main`] timing), or `None` if the frame's radio
    /// timestamp is quarantined.
    pub fn stamp(&mut self, rt: &Radiotap, frame: &[u8], host_us: u64) -> Option<Time> {
        let own = self.shadows[0].node.config().addr;
        self.ack.observe(own, frame);
        self.data.observe(own, frame, host_us);
        let radio = match self
            .clock
            .stamp(rt.tsft, rt.rate_500k, frame.len() + 4, host_us)
        {
            RxStamp::Radio(m) => {
                self.delay_us.push(m.delay_us as i64);
                if m.locked {
                    self.spread_max_us = self.spread_max_us.max(m.spread_us);
                }
                Some(m.host_us)
            }
            RxStamp::Arrival(t) => Some(t),
            RxStamp::Quarantined => {
                self.quarantined += 1;
                None
            }
        };
        let ta = crate::describe::transmitter(frame);
        let mut tx_delay = 0;
        if let Ok(owly_awdl::frame::Received::Action {
            phy_tx, target_tx, ..
        }) = owly_awdl::frame::parse(frame)
        {
            let d = phy_tx.wrapping_sub(target_tx) as i32;
            if (0..=100_000).contains(&d) {
                tx_delay = d as u64;
                self.tx_delay_us.push(d.into());
            }
            if let Some(ta) = ta
                && let Some(p) = self.peer_clock(ta)
            {
                let phy = unwrap32(p.last_phy, phy_tx);
                p.last_phy = Some(phy);
                p.push((phy, radio, host_us));
            }
        }
        let at = |t: Timing| match t {
            Timing::Arrival => Some(host_us),
            Timing::Radio => radio,
            Timing::RadioTxDelay => radio.map(|r| r.saturating_sub(tx_delay)),
        };
        for sh in &mut self.shadows {
            let now = Time(host_us);
            sh.node.handle(Input::Timer(now)).for_each(drop);
            let Some(rx) = at(sh.timing) else { continue };
            sh.node
                .handle(Input::Frame {
                    rx_time: Time(rx),
                    rssi: rt.signal_dbm,
                    bytes: frame,
                })
                .for_each(drop);
            if let Some(e) = master_error(&sh.node, ta.map(MacAddr), &mut sh.last_sync) {
                sh.err_us.push(e);
            }
        }
        at(self.main).map(Time)
    }

    /// After the session's node handled a frame from `ta`: records its
    /// master error and master changes.
    pub fn after(&mut self, node: &Node, ta: [u8; 6]) {
        let master = node.election().master;
        if self.last_master.is_some_and(|m| m != master) {
            self.master_changes += 1;
        }
        self.last_master = Some(master);
        if let Some(e) = master_error(node, Some(MacAddr(ta)), &mut self.main_last_sync) {
            self.main_err_us.push(e);
        }
    }

    /// The summary lines: delay, schedule error per timing, the peers'
    /// clocks against ours, mapper health, and unicast ACK evidence.
    pub fn report(&self) -> Vec<String> {
        let mut out = vec![dist("radio-to-host delay", &self.delay_us, false)];
        out.push(dist(
            "peer TX delay (phy_tx - target_tx)",
            &self.tx_delay_us,
            false,
        ));
        for sh in &self.shadows {
            out.push(dist(
                &format!("|master error| {}", sh.timing.name()),
                &sh.err_us,
                true,
            ));
        }
        if !self.main_err_us.is_empty() {
            out.push(dist(
                &format!("|master error| session node ({})", self.main.name()),
                &self.main_err_us,
                true,
            ));
        }
        for (ta, p) in &self.peers {
            let radio: Vec<(f64, f64)> = p
                .samples
                .iter()
                .filter_map(|&(x, r, _)| Some((x as f64, r? as f64)))
                .collect();
            let arrival: Vec<(f64, f64)> = p
                .samples
                .iter()
                .map(|&(x, _, a)| (x as f64, a as f64))
                .collect();
            out.push(format!(
                "peer {} phy_tx clock vs ours, |residual| of a linear fit: radio {}; arrival {}",
                crate::describe::short_mac(*ta),
                fit_residuals(&radio),
                fit_residuals(&arrival)
            ));
        }
        let s = self.clock.stats();
        out.push(format!(
            "peer clocks: {} tracked, {} not tracked (table full)",
            self.peers.len(),
            self.peer_overflow
        ));
        out.push(format!(
            "clock map: mapped {} quarantined {} restarts {} out_of_order {} no_tsft {} no_airtime {} envelope_spread_max {} us fit_recomputes {}",
            s.mapped,
            s.quarantined,
            s.restarts,
            s.out_of_order,
            self.clock.no_tsft,
            self.clock.no_airtime,
            self.spread_max_us,
            s.fit_computations
        ));
        out.push(format!("master changes: {}", self.master_changes));
        out.push(format!(
            "unicast to us (indirect ACK evidence: Retry bit and repeated seq, not a driver ACK): {} frames, {} with Retry, {} repeated seq, {} transmitters not tracked (table full)",
            self.ack.to_us, self.ack.retry_flagged, self.ack.repeated_seq, self.ack.overflow
        ));
        for (ta, e) in &self.ack.transmitters {
            out.push(format!(
                "  from {} (indirect ACK evidence): {} frames, {} with Retry, {} repeated seq",
                crate::describe::short_mac(*ta),
                e.frames,
                e.retry_flagged,
                e.repeated_seq
            ));
        }
        let d = &self.data;
        out.push(format!(
            "peer data: multicast {} unicast-to-us {}; ICMPv6 to us: echo requests {}, neighbor solicits {}, adverts {}",
            d.multicast,
            d.unicast_to_us,
            d.echo_requests,
            d.neighbour_solicits,
            d.neighbour_adverts
        ));
        out.push(d.echo.report());
        out
    }
}

/// `name: n= median= p95= p99= max=` of `w` (absolute values if `abs`).
/// `n` counts the whole session; when the window has evicted samples, the
/// percentiles cover the last `sampled` and `max` is still exact.
fn dist(name: &str, w: &SampleWindow, abs: bool) -> String {
    match w.percentiles(abs) {
        Some([p50, p95, p99, max]) => {
            let seen = w.seen();
            let sampled = w.sampled();
            let n = if (sampled as u64) < seen {
                format!("{seen} (last {sampled})")
            } else {
                seen.to_string()
            };
            format!("{name}: n={n} median={p50} p95={p95} p99={p99} max={max} us")
        }
        None => format!("{name}: n=0"),
    }
}

/// Extends a 32-bit µs counter next to the previous unwrapped value.
fn unwrap32(last: Option<u64>, raw: u32) -> u64 {
    let Some(last) = last else {
        return raw.into();
    };
    let cand = (last & !0xffff_ffff) | u64::from(raw);
    [
        Some(cand),
        cand.checked_add(1 << 32),
        cand.checked_sub(1 << 32),
    ]
    .into_iter()
    .flatten()
    .min_by_key(|c| c.abs_diff(last))
    .unwrap_or(cand)
}

/// Median/p95/max of |y - (a + b x)| for a least-squares line, in µs.
fn fit_residuals(xy: &[(f64, f64)]) -> String {
    if xy.len() < 3 {
        return "n<3".into();
    }
    let n = xy.len() as f64;
    let (x0, y0) = xy[0];
    let mx = xy.iter().map(|p| p.0 - x0).sum::<f64>() / n;
    let my = xy.iter().map(|p| p.1 - y0).sum::<f64>() / n;
    let (mut num, mut den) = (0.0, 0.0);
    for &(x, y) in xy {
        num += (x - x0 - mx) * (y - y0 - my);
        den += (x - x0 - mx).powi(2);
    }
    let b = if den > 0.0 { num / den } else { 1.0 };
    let mut r: Vec<i64> = xy
        .iter()
        .map(|&(x, y)| ((y - y0 - my) - b * (x - x0 - mx)).abs().round() as i64)
        .collect();
    match percentiles(&mut r) {
        Some([p50, p95, _, max]) => format!("n={} median={p50} p95={p95} max={max} us", r.len()),
        None => "n=0".into(),
    }
}

/// The schedule error owly recorded for `ta` if it is `node`'s sync
/// master, skipping the first frame after the sync master changes (that
/// one carries the whole offset being adopted).
fn master_error(node: &Node, ta: Option<MacAddr>, last_sync: &mut Option<MacAddr>) -> Option<i64> {
    let ta = ta?;
    let sync = node.election().sync;
    if sync != ta || sync == node.config().addr {
        return None;
    }
    let first = *last_sync != Some(sync);
    *last_sync = Some(sync);
    if first {
        return None;
    }
    node.peer(ta)?.sync_offset_us
}

/// Replays a capture through receive-only nodes, one per [`Timing`];
/// returns the report and the TSFT-vs-host spacing of the most compressed
/// pair of consecutive frames.
pub fn analyse(frames: &[crate::pcap::Captured]) -> Result<Vec<String>, String> {
    use owly_awdl::{Channel, Presence};
    let first = frames.first().ok_or("no frames")?;
    let freq = frames.iter().find_map(|f| f.freq).unwrap_or(5745);
    let channel = Channel::from_freq_mhz(freq.into()).ok_or("not an AWDL channel")?;
    let radio = RadioConstraints {
        channel,
        presence: Presence::Fixed,
    };
    let own = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
    // Host times relative to the first frame, plus a margin so owly's
    // clock never needs a negative time.
    let t = |f: &crate::pcap::Captured| f.host_us.saturating_sub(first.host_us) + 1_000_000;
    let mut probe = SyncProbe::new(own, radio, Time(t(first)), Timing::Radio);
    let mut worst: Option<(i64, i64)> = None;
    let mut prev: Option<(u64, u64)> = None;
    for f in frames {
        let rt = Radiotap {
            len: 0,
            fcs: false,
            tsft: f.tsft,
            rate_500k: f.rate_500k,
            freq: f.freq,
            signal_dbm: f.signal_dbm,
        };
        let host = t(f);
        if let (Some((pt, ph)), Some(ts)) = (prev, f.tsft) {
            let (dt, dh) = (ts as i64 - pt as i64, host as i64 - ph as i64);
            if worst.is_none_or(|(wt, wh)| dt - dh > wt - wh) {
                worst = Some((dt, dh));
            }
        }
        if let Some(ts) = f.tsft {
            prev = Some((ts, host));
        }
        probe.stamp(&rt, &f.frame, host);
    }
    let mut out = probe.report();
    if let Some((dt, dh)) = worst {
        out.push(format!(
            "most compressed consecutive pair: TSFT {dt} us apart, host {dh} us apart"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECHO_ID: u16 = 0x4f77;

    fn echo_msg(typ: u8, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut m = vec![typ, 0, 0, 0];
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&seq.to_be_bytes());
        m.extend_from_slice(payload);
        m
    }

    /// An IPv6 packet carrying `msg`, checksum filled in.
    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, mut msg: Vec<u8>) -> Vec<u8> {
        let c = checksum(src, dst, &msg);
        msg[2..4].copy_from_slice(&c.to_be_bytes());
        let mut out = vec![0x60, 0, 0, 0];
        out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        out.extend_from_slice(&[58, 255]);
        out.extend_from_slice(&src.octets());
        out.extend_from_slice(&dst.octets());
        out.extend_from_slice(&msg);
        out
    }

    fn ns_msg(target: Ipv6Addr) -> Vec<u8> {
        let mut m = vec![135, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&target.octets());
        m
    }

    fn na_msg(target: Ipv6Addr) -> Vec<u8> {
        let mut m = vec![136, 0, 0, 0, 0x20, 0, 0, 0];
        m.extend_from_slice(&target.octets());
        m
    }

    fn rx_frame(peer: MacAddr, dst_mac: MacAddr, packet: &[u8]) -> Vec<u8> {
        owly_awdl::frame::data_frame(peer, dst_mac, 1, 1, packet)
    }

    fn ack_frame(to: MacAddr, ta: MacAddr, seq: u16, retry: bool) -> Vec<u8> {
        let mut f = vec![0x08, if retry { 0x08 } else { 0 }, 0, 0];
        f.extend_from_slice(&to.0);
        f.extend_from_slice(&ta.0);
        f.extend_from_slice(&[0x00, 0x25, 0x00, 0xff, 0x94, 0x73]);
        f.extend_from_slice(&(seq << 4).to_le_bytes());
        f
    }

    #[test]
    fn echo_requests_match_their_replies() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let peer = MacAddr([0xaa; 6]);
        let req = owly_awdl::Ipv6Packet::echo_request(own, peer, ECHO_ID, 7, b"owly");
        let mut p = DataProbe::default();
        p.observe_tx(
            own,
            &owly_awdl::frame::data_frame(own, peer, 1, 1, &req.data),
            1_000,
        );
        let reply = ipv6_packet(
            peer.link_local(),
            own.link_local(),
            echo_msg(129, ECHO_ID, 7, b"owly"),
        );
        p.observe(own, &rx_frame(peer, own, &reply), 3_500);
        assert_eq!(
            (
                p.echo.requests,
                p.echo.replies,
                p.echo.matched,
                p.echo.unmatched,
                p.echo.duplicates
            ),
            (1, 1, 1, 0, 0)
        );
        assert_eq!(p.echo.rtt_us, vec![2_500]);
        assert!(p.echo.report().contains("loss 0 (0.0%)"));

        // The same reply again is a duplicate, not another match.
        p.observe(own, &rx_frame(peer, own, &reply), 4_000);
        assert_eq!((p.echo.matched, p.echo.duplicates), (1, 1));
    }

    #[test]
    fn echo_replies_must_match_the_request() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let peer = MacAddr([0xaa; 6]);
        let req = owly_awdl::Ipv6Packet::echo_request(own, peer, ECHO_ID, 7, b"owly");
        let tx = owly_awdl::frame::data_frame(own, peer, 1, 1, &req.data);

        let mut p = DataProbe::default();
        p.observe_tx(own, &tx, 1_000);
        // Wrong sequence number.
        let reply = ipv6_packet(
            peer.link_local(),
            own.link_local(),
            echo_msg(129, ECHO_ID, 8, b"owly"),
        );
        p.observe(own, &rx_frame(peer, own, &reply), 2_000);
        assert_eq!((p.echo.matched, p.echo.unmatched), (0, 1));

        let mut p = DataProbe::default();
        p.observe_tx(own, &tx, 1_000);
        // Same length, different payload.
        let reply = ipv6_packet(
            peer.link_local(),
            own.link_local(),
            echo_msg(129, ECHO_ID, 7, b"OWLY"),
        );
        p.observe(own, &rx_frame(peer, own, &reply), 2_000);
        assert_eq!((p.echo.matched, p.echo.unmatched), (0, 1));

        let mut p = DataProbe::default();
        p.observe_tx(own, &tx, 1_000);
        // A reply whose ICMPv6 checksum does not verify.
        let mut reply = ipv6_packet(
            peer.link_local(),
            own.link_local(),
            echo_msg(129, ECHO_ID, 7, b"owly"),
        );
        reply[42] ^= 0xff;
        p.observe(own, &rx_frame(peer, own, &reply), 2_000);
        assert_eq!(
            (p.echo.matched, p.echo.unmatched, p.echo.bad_checksum),
            (0, 1, 1)
        );
        assert!(p.echo.report().contains("bad checksum 1"));
    }

    #[test]
    fn echo_history_is_bounded() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let peer = MacAddr([0xaa; 6]);
        let mut p = DataProbe::default();
        for seq in 0..MAX_PENDING_ECHO as u16 + 3 {
            let req = ipv6_packet(
                own.link_local(),
                peer.link_local(),
                echo_msg(128, ECHO_ID, seq, b"owly"),
            );
            p.observe_tx(
                own,
                &owly_awdl::frame::data_frame(own, peer, seq, seq, &req),
                u64::from(seq),
            );
        }
        assert_eq!(p.echo.requests, MAX_PENDING_ECHO as u64 + 3);
        assert_eq!(p.echo.pending.len(), MAX_PENDING_ECHO);
        assert_eq!(p.echo.evicted, 3);
    }

    #[test]
    fn counts_neighbour_solicitations_and_advertisements_to_us() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let peer = MacAddr([0xaa; 6]);
        let own_ip = own.link_local();
        let solicited = solicited_node(own_ip);
        let mut p = DataProbe::default();

        // NS to our solicited-node multicast.
        let ns = ipv6_packet(peer.link_local(), solicited, ns_msg(own_ip));
        let dst_mac = MacAddr([0x33, 0x33, 0xff, 0, 0, 1]);
        p.observe(own, &rx_frame(peer, dst_mac, &ns), 0);
        assert_eq!(p.neighbour_solicits, 1);

        // NA unicast to us.
        let na = ipv6_packet(peer.link_local(), own_ip, na_msg(peer.link_local()));
        p.observe(own, &rx_frame(peer, own, &na), 0);
        assert_eq!(p.neighbour_adverts, 1);

        // NS about another node, to another solicited-node group.
        let other = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x99);
        let ns = ipv6_packet(peer.link_local(), solicited_node(other), ns_msg(other));
        let dst_mac = MacAddr([0x33, 0x33, 0xff, 0, 0, 0x99]);
        p.observe(own, &rx_frame(peer, dst_mac, &ns), 0);
        assert_eq!((p.neighbour_solicits, p.neighbour_adverts), (1, 1));
    }

    #[test]
    fn ack_probe_counts_retries_and_repeats_per_transmitter() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let a = MacAddr([0xaa; 6]);
        let b = MacAddr([0xbb; 6]);
        let mut p = AckProbe::default();
        p.observe(own, &ack_frame(own, a, 7, false));
        p.observe(own, &ack_frame(own, a, 7, true));
        p.observe(own, &ack_frame(own, b, 9, false));
        p.observe(own, &ack_frame(own, b, 10, false));
        p.observe(own, &ack_frame(own, a, 7, false));
        let other = MacAddr([0xcc; 6]);
        p.observe(own, &ack_frame(other, a, 7, false)); // not to us
        assert_eq!((p.to_us, p.retry_flagged, p.repeated_seq), (5, 1, 2));
        assert_eq!(
            p.transmitters[&a.0],
            TxAck {
                frames: 3,
                retry_flagged: 1,
                repeated_seq: 2,
                last_seq: Some(7)
            }
        );
        assert_eq!(
            p.transmitters[&b.0],
            TxAck {
                frames: 2,
                retry_flagged: 0,
                repeated_seq: 0,
                last_seq: Some(10)
            }
        );
    }

    #[test]
    fn peer_table_is_bounded() {
        use owly_awdl::{Channel, Presence};
        let radio = RadioConstraints {
            channel: Channel::from_freq_mhz(5745).unwrap(),
            presence: Presence::Fixed,
        };
        let mut p = SyncProbe::new(MacAddr([2, 0, 0, 0, 0, 1]), radio, Time(0), Timing::Radio);
        for i in 0..MAX_PEERS {
            assert!(p.peer_clock([i as u8 + 1; 6]).is_some());
        }
        assert!(p.peer_clock([0xee; 6]).is_none());
        assert!(p.peer_clock([1; 6]).is_some());
        assert_eq!(p.peers.len(), MAX_PEERS);
        assert_eq!(p.peer_overflow, 1);
    }

    #[test]
    fn own_transmissions_are_not_counted_as_received_data() {
        let own = MacAddr([2, 0, 0, 0, 0, 1]);
        let peer = MacAddr([0xaa; 6]);
        let req = owly_awdl::Ipv6Packet::echo_request(own, peer, ECHO_ID, 1, b"owly");
        let f = owly_awdl::frame::data_frame(own, peer, 1, 1, &req.data);
        let mut p = DataProbe::default();
        p.observe(own, &f, 0);
        assert_eq!((p.unicast_to_us, p.echo.requests), (0, 0));
    }
}
