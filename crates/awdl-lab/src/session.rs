//! The monitor session's event loop, separate from the AF_PACKET socket so
//! that it compiles and its tests run on every host.
//!
//! The loop follows owly-awdl's driver (see its `driver.rs`): a node input
//! yields actions that are carried out at once and end with `ArmTimer`; the
//! host waits until that deadline or the next frame, whichever comes first.
//! On a monitor radio the wait is `poll`, and one datagram is one radiotap
//! header plus one 802.11 frame.
//!
//! Two clocks meet here. The host clock (`now_us`, µs since the session
//! started) drives the wait and the node's timers. Frame timestamps are the
//! radio's TSFT mapped onto the same host clock ([`crate::clock`]), so they
//! can sit behind the host by the frame's delivery delay. Both are
//! microseconds on the same epoch; the delivery delay is the only difference
//! and it is normal for a frame to be older than the moment it was read.
//! [`InputTime`] keeps the pair so a timer the node arms from a frame's
//! timestamp can be turned back into a host deadline, and hold-queue checks
//! can be made in the node's own time.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use owly_awdl::sync::UNICAST_GUARD_US;
use owly_awdl::{
    Action, Channel, Config, Frame, Input, Ipv6Packet, MacAddr, Node, Presence, RadioConstraints,
    Time,
};

use crate::bound::{HELD_TTL_US, HeldFrames, NodeClock, SampleWindow};
use crate::clock::MapperStats;
use crate::describe::{kind, short_mac, transmitter};
use crate::netif::Counters;
use crate::pacer::{Config as PaceConfig, Outcome, Pacer};
use crate::pcap::radiotap;
use crate::timing::{SyncProbe, Timing};
use crate::trace::{self, Trace};

/// A minimal radiotap header: version 0, length 8, no fields.
pub const RADIOTAP_EMPTY: [u8; 8] = [0, 0, 8, 0, 0, 0, 0, 0];
/// Largest frame read; AWDL frames are far smaller. A datagram longer than
/// this is counted as truncated, not decoded.
pub const RX_BUF: usize = 4096;
/// Data frames held for their slot at most.
const HELD_MAX: usize = 64;
/// Shortest wait between polls. The timer the node asks for has 1 ms of
/// resolution in `poll(2)` anyway; a shorter wait would only spin.
const MIN_WAIT_US: u64 = 1_000;
/// Longest wait between polls: bounds how late a session notices it has
/// reached its duration and how long a missed wakeup can last.
const MAX_WAIT_US: u64 = 100_000;
/// TX submissions tolerated before the session fails: one in this many.
const TX_ERROR_PERCENT: u32 = 1;
/// Absolute count always tolerated (transient radio queue full at startup,
/// for example), so a short session cannot fail on a couple of ENOBUFS.
const TX_ERROR_FLOOR: u32 = 8;
/// Air datagrams decoded per wakeup before the loop re-checks its timers.
const AIR_BURST: usize = 32;
/// Host packets taken per wakeup before the loop re-checks its timers.
const HOST_BURST: usize = 64;
/// Distinct transmitters kept for the per-peer diagnostics. MAC randomisation
/// can otherwise grow the table for a whole session; the stalest entry makes
/// room for a new peer, and the rest are counted as overflow.
pub const MAX_PEER_DIAGNOSTICS: usize = 128;
/// ICMPv6 echo id of the opt-in session keepalive. Distinct from the node's
/// own neighbour echo (0x4f77) and from a host ping; `icmp_trace.py` ignores
/// this id so it never enters the ping accounting.
pub const KEEPALIVE_ECHO_ID: u16 = 0x4b41;
const KEEPALIVE_PAYLOAD: &[u8] = b"ka";

/// Which of the loop's sources `wait` found readable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ready {
    /// The radio socket has a datagram.
    pub air: bool,
    /// The host link's data or control descriptor is readable.
    pub host: bool,
    /// The host link's descriptor reported `POLLERR`, `POLLHUP` or
    /// `POLLNVAL`: the link is gone and the session must end.
    pub host_hungup: bool,
}

/// One datagram in and one frame out: the socket, or a script in a test.
pub trait Air {
    /// Waits up to `timeout` for the radio, the host packet descriptor or
    /// the host control descriptor to become readable.
    fn wait(
        &mut self,
        host_fd: Option<RawFd>,
        control_fd: Option<RawFd>,
        timeout: Duration,
    ) -> io::Result<Ready>;
    /// Reads one datagram without blocking; `Ok(0)` if none is ready.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    /// Hands one 802.11 frame to the radio; the transport adds its radiotap.
    fn send(&mut self, frame: &[u8]) -> io::Result<()>;
}

/// The host's IP link (the TAP on a device), or a script in a test.
///
/// Errors are the implementation's to count and log: a failed delivery or
/// neighbour change must not end the session.
pub trait Host {
    /// The descriptor to poll for readable packets, if it has one.
    fn poll_fd(&self) -> Option<RawFd>;
    /// The descriptor to poll for asynchronous control acknowledgements
    /// (the TAP's netlink socket), if it has one.
    fn control_fd(&self) -> Option<RawFd> {
        None
    }
    /// Drains control acknowledgements without blocking. Called once per
    /// loop iteration; a host without a control channel does nothing.
    fn service(&mut self) {}
    /// One IPv6 packet the kernel wants sent, without blocking.
    fn recv_packet(&mut self) -> io::Result<Option<Ipv6Packet>>;
    /// Hands one packet to the kernel.
    fn deliver(&mut self, packet: &Ipv6Packet);
    /// The result of the last [`Host::deliver`], for the ICMP trace:
    /// `ok`, `full`, `error`, `toobig`, `short`, or `None` if the host
    /// keeps no such record.
    fn deliver_outcome(&self) -> Option<&'static str> {
        None
    }
    /// A peer turned valid: give it a neighbour entry. Must not block.
    fn peer_up(&mut self, mac: MacAddr);
    /// A peer went away: remove its neighbour entry. Must not block.
    fn peer_down(&mut self, mac: MacAddr);
    /// The link's drop counters, for the summary.
    fn counters(&self) -> Counters {
        Counters::default()
    }
}

/// What a session does.
pub struct Opts<'a> {
    /// The node's AWDL address.
    pub own: [u8; 6],
    /// The channel the monitor interface is on, in MHz.
    pub freq: u32,
    /// How long to run, µs.
    pub duration_us: u64,
    /// Run an owly-awdl node that transmits, with this host name.
    pub tx_name: Option<&'a str>,
    /// Also send the node's data frames. Without the kernel data path they
    /// are counted and dropped.
    pub data: bool,
    /// Experiment: carry out a timer's actions after the next wait, as the
    /// loop on `main` does (its sends land >= 1 ms after the decision),
    /// instead of at once.
    pub defer_timer_tx: bool,
    /// Data frames per 16 TU availability window; `None` disables pacing
    /// and restores the uncapped baseline.
    pub pace: Option<u32>,
    /// Instead of a frame budget, the microseconds of estimated airtime per
    /// 16 TU window (see `pacer::airtime_us`).
    pub pace_airtime_us: Option<u32>,
    /// Read-side backpressure: stop reading the TAP above the pacer's high
    /// watermark, resume at the low one.
    pub pace_backpressure: bool,
    /// Round-robin across peers (off restores queue-order service).
    pub pace_fair: bool,
    /// The old open-loop pacer (no backpressure, no tail check).
    pub pace_legacy: bool,
    /// Adapt the budget from the lagging sysfs `tx_errors` delta.
    pub pace_aimd: bool,
    /// Experiment: advertise only the sync master's slots on our channel
    /// (Owly `Presence::Share`) instead of every slot (`Presence::Fixed`).
    pub presence_share: bool,
    /// Send a small unicast ICMPv6 echo to the first valid peer every N ms,
    /// through the normal data path (and therefore the pacer). `None` is off.
    pub keepalive_ms: Option<u32>,
    /// The monitor interface's `tx_errors` file, read when `pace_aimd` is
    /// set.
    pub tx_errors_path: Option<PathBuf>,
    /// Set by SIGINT/SIGTERM (monitor.rs): the loop then leaves in an orderly
    /// way so the summary prints and the host link is cleaned up. The signal
    /// handler only stores this flag.
    pub stop: Option<&'a std::sync::atomic::AtomicBool>,
}

/// The host and node time of one input handed to the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputTime {
    /// Host µs since the session started.
    pub host_us: u64,
    /// The time the node was given.
    pub node: Time,
}

impl InputTime {
    /// A timer input: the node's time is the host time.
    pub fn timer(host_us: u64) -> InputTime {
        InputTime {
            host_us,
            node: Time(host_us),
        }
    }

    /// A frame read at `host_us` and placed at `node`: the difference is the
    /// frame's delivery delay.
    pub fn frame(host_us: u64, node: Time) -> InputTime {
        InputTime { host_us, node }
    }

    /// Turns a node time armed by this input into a host deadline. The
    /// node's time is already host time: a frame's radio timestamp is mapped
    /// onto the host clock (clock.rs), to when the frame was on air. Adding
    /// the frame's delivery delay (tens of ms when the driver batches RX)
    /// would fire the node's timers that much late, and its unicast would
    /// miss the peer's slots (measured: 29% ICMPv6 loss against 2%).
    pub fn host_deadline(&self, at: Time) -> u64 {
        at.0
    }
}

/// A transmitter's diagnostics, bounded by [`PeerTable`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PeerDiag {
    /// Frame kinds seen from it.
    pub kinds: BTreeMap<&'static str, u32>,
    /// The last signal strength reported.
    pub rssi: Option<i8>,
    last_seen_us: u64,
}

/// Per-transmitter diagnostics with a fixed number of entries.
#[derive(Debug, Default)]
struct PeerTable {
    peers: BTreeMap<[u8; 6], PeerDiag>,
    cap: usize,
    overflow: u64,
}

impl PeerTable {
    /// A table for at most `cap` transmitters.
    pub fn new(cap: usize) -> PeerTable {
        assert!(cap > 0);
        PeerTable {
            peers: BTreeMap::new(),
            cap,
            overflow: 0,
        }
    }

    /// Records one frame from `mac` at host time `at_us`.
    pub fn observe(&mut self, mac: [u8; 6], kind: &'static str, rssi: Option<i8>, at_us: u64) {
        if !self.peers.contains_key(&mac) && self.peers.len() >= self.cap {
            self.evict_stalest();
            self.overflow += 1;
        }
        let p = self.peers.entry(mac).or_default();
        *p.kinds.entry(kind).or_default() += 1;
        p.rssi = rssi.or(p.rssi);
        p.last_seen_us = at_us;
    }

    fn evict_stalest(&mut self) {
        if let Some(old) = self
            .peers
            .iter()
            .min_by_key(|(_, p)| p.last_seen_us)
            .map(|(m, _)| *m)
        {
            self.peers.remove(&old);
        }
    }

    /// Transmitters tracked.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Transmitters seen but not tracked because the table was full.
    pub fn overflow(&self) -> u64 {
        self.overflow
    }

    /// The tracked transmitters and their diagnostics.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8; 6], &PeerDiag)> {
        self.peers.iter()
    }
}

#[derive(Debug, Default)]
struct RxCounters {
    datagrams: u64,
    own: u64,
    malformed: u64,
    truncated: u64,
    skipped: u64,
}

/// What a finished session saw.
///
/// The live session writes the summary as it goes; these fields are for the
/// TX-failure decision and for the unit tests, so not all are read by the
/// binary itself.
#[allow(dead_code)]
#[derive(Debug)]
pub struct Report {
    rx_total: u64,
    rx_own: u64,
    rx_malformed: u64,
    rx_truncated: u64,
    rx_skipped: u64,
    rx_clamped: u64,
    peer_events: u32,
    peer_count: usize,
    peer_overflow: u64,
    /// Packets read from the host link.
    outbound: u64,
    /// Packets offered to the host link for delivery (attempts; the link's
    /// own counters say how many were written).
    deliver_attempts: u64,
    /// The loop left because SIGINT/SIGTERM asked it to, not because the
    /// duration ended.
    interrupted: bool,
    tx: BTreeMap<&'static str, u32>,
    tx_errors: BTreeMap<String, u32>,
    /// Submissions that failed transiently and were retried.
    tx_transient: BTreeMap<String, u32>,
    tx_attempts: u32,
    tx_data_not_sent: u32,
    held: usize,
    held_dropped: u64,
    pacing: Option<crate::pacer::Snapshot>,
    clock: MapperStats,
    quarantined: u64,
}

impl Report {
    /// Frames whose submission to the radio failed.
    pub fn tx_errors_total(&self) -> u32 {
        self.tx_errors.values().sum()
    }

    /// Why the session's TX path should be treated as failed, if it should.
    ///
    /// A handful of failed submissions is a radio queue that was briefly
    /// full. More than [`TX_ERROR_PERCENT`] of them (with a floor of
    /// [`TX_ERROR_FLOOR`]), or a path on which nothing at all was accepted,
    /// means the session did not do what it claims and must not exit 0.
    pub fn tx_failure(&self) -> Option<String> {
        tx_failure(self.tx_attempts, self.tx_errors_total())
    }
}

/// The threshold behind [`Report::tx_failure`], without a report.
fn tx_failure(attempts: u32, errors: u32) -> Option<String> {
    if errors == 0 {
        return None;
    }
    let allowed = TX_ERROR_FLOOR.max(attempts / TX_ERROR_PERCENT.max(1) / 100);
    if errors == attempts || errors > allowed {
        return Some(format!(
            "TX: {errors} of {attempts} frame submissions failed (limit {allowed}); \
             the AF_PACKET/firmware TX path is not working"
        ));
    }
    None
}

/// Runs a session on `air` and returns what it saw. `now_us` is host µs
/// since the session started; `log` receives the human-readable lines.
/// `host` is the TAP link when `--netif` asked for one.
#[cfg(test)]
pub fn run<'a, A: Air, F, L>(
    air: &'a mut A,
    host: Option<&'a mut dyn Host>,
    o: &Opts<'a>,
    now_us: F,
    log: L,
) -> Result<Report, String>
where
    F: FnMut() -> u64,
    L: FnMut(&str),
{
    run_traced(air, host, o, None, now_us, log)
}

/// [`run`] with an optional ICMPv6 trace. The trace is off in every test and
/// every session that did not pass `--trace-icmp`, and its hooks are one
/// branch each (see [`crate::trace`]).
pub fn run_traced<'a, A: Air, F, L>(
    air: &'a mut A,
    host: Option<&'a mut dyn Host>,
    o: &Opts<'a>,
    mut trace: Option<&'a mut Trace>,
    mut now_us: F,
    mut log: L,
) -> Result<Report, String>
where
    F: FnMut() -> u64,
    L: FnMut(&str),
{
    let channel = Channel::from_freq_mhz(o.freq).ok_or("--freq is not a channel")?;
    let radio = RadioConstraints {
        channel,
        presence: if o.presence_share {
            Presence::Share
        } else {
            Presence::Fixed
        },
    };
    let own = MacAddr(o.own);
    let name = o.tx_name.unwrap_or("awdl-lab");
    let node = Node::new(Config::new(own, name, radio.clone()), Time(0));
    let probe = SyncProbe::new(own, radio, Time(0), Timing::RadioTxDelay);

    let pacer = o
        .pace
        .filter(|_| o.data)
        .or(o.pace_airtime_us.filter(|_| o.data))
        .map(|_| {
            let mut cfg = if o.pace_legacy {
                PaceConfig::legacy(o.pace.unwrap_or(crate::pacer::DEFAULT_DATA_BUDGET))
            } else {
                match o.pace_airtime_us {
                    Some(us) => PaceConfig::airtime(us),
                    None => PaceConfig::new(o.pace.unwrap_or(crate::pacer::DEFAULT_DATA_BUDGET)),
                }
            };
            cfg.backpressure = o.pace_backpressure;
            cfg.fair = o.pace_fair;
            cfg.aimd = o.pace_aimd && o.tx_errors_path.is_some();
            if cfg.airtime {
                log(&format!(
                    "pacing: data airtime budget {} us per {} us window (estimate: \
                     frame length at the frame's PHY rate + {} us overhead), queue {} \
                     frames, ttl {} us, {} retries, backpressure {}, fair {}",
                    cfg.budget,
                    crate::pacer::PACE_WINDOW_US,
                    crate::pacer::PHY_OVERHEAD_US,
                    cfg.queue_max,
                    cfg.ttl_us,
                    cfg.max_retries,
                    cfg.backpressure,
                    cfg.fair
                ));
            } else {
                log(&format!(
                    "pacing: data {} frames per {} us window (~{}/s), queue {} frames, \
                     ttl {} us, {} retries, backpressure {}, fair {}",
                    cfg.budget,
                    crate::pacer::PACE_WINDOW_US,
                    u64::from(cfg.budget) * 1_000_000 / crate::pacer::PACE_WINDOW_US,
                    cfg.queue_max,
                    cfg.ttl_us,
                    cfg.max_retries,
                    cfg.backpressure,
                    cfg.fair
                ));
            }
            if cfg.aimd {
                log("pacing: AIMD on the lagging sysfs tx_errors delta, sampled every 100 ms (aggregate, after the fact)");
            }
            Pacer::new(cfg, 0)
        });

    log(&format!(
        "monitor session {} s on {} MHz, node {} tx={} data={} timing={}",
        o.duration_us / 1_000_000,
        o.freq,
        short_mac(o.own),
        o.tx_name.is_some(),
        o.data,
        probe.main.name()
    ));

    trace::start(
        &mut trace,
        o.freq,
        o.pace.filter(|_| o.data),
        o.data,
        o.tx_name.is_some(),
        o.own,
        o.presence_share,
        o.keepalive_ms,
    );
    log(&format!(
        "presence: {}",
        if o.presence_share { "share" } else { "fixed" }
    ));
    if let Some(ms) = o.keepalive_ms {
        log(&format!(
            "keepalive: unicast echo id {KEEPALIVE_ECHO_ID:#06x} every {ms} ms to the first valid peer (through the pacer)"
        ));
    }

    let mut s = Session {
        air,
        host,
        trace,
        node,
        probe,
        buf: vec![0u8; RX_BUF],
        rx: RxCounters::default(),
        peers: PeerTable::new(MAX_PEER_DIAGNOSTICS),
        tx: BTreeMap::new(),
        tx_errors: BTreeMap::new(),
        tx_transient: BTreeMap::new(),
        tx_attempts: 0,
        tx_data_not_sent: 0,
        held: HeldFrames::new(HELD_MAX, HELD_TTL_US),
        held_gone: 0,
        pacer,
        tx_late: SampleWindow::default(),
        timer_late: SampleWindow::default(),
        congestion_path: o.tx_errors_path.clone(),
        congestion_last: 0,
        congestion_seen: false,
        congestion_at_us: 0,
        peer_events: 0,
        outbound: 0,
        deliver_attempts: 0,
        node_time: NodeClock::new(0),
        next_timer: 0,
        pending_timer: None,
        defer_timer_tx: o.defer_timer_tx,
        stop: o.stop,
        interrupted: false,
        actions: Vec::with_capacity(32),
        tx_enabled: o.tx_name.is_some(),
        data: o.data,
        keepalive_us: o.keepalive_ms.map(|ms| u64::from(ms) * 1_000),
        next_keepalive_us: o.keepalive_ms.map_or(u64::MAX, |ms| u64::from(ms) * 1_000),
        keepalive_seq: 0,
        keepalive_generated: 0,
        keepalive_skipped: 0,
    };
    s.run(o.duration_us, &mut now_us, &mut log)?;
    let end_us = now_us();
    Ok(s.report(end_us, &mut log))
}

struct Session<'a, A: Air> {
    air: &'a mut A,
    host: Option<&'a mut dyn Host>,
    /// Opt-in ICMPv6 trace; `None` leaves every hook a single branch.
    trace: Option<&'a mut Trace>,
    node: Node,
    probe: SyncProbe,
    buf: Vec<u8>,
    rx: RxCounters,
    peers: PeerTable,
    tx: BTreeMap<&'static str, u32>,
    tx_errors: BTreeMap<String, u32>,
    tx_transient: BTreeMap<String, u32>,
    tx_attempts: u32,
    tx_data_not_sent: u32,
    held: HeldFrames,
    held_gone: u32,
    /// Bulk data pacing; `None` is the uncapped baseline.
    pacer: Option<Pacer>,
    /// The monitor interface's cumulative `tx_errors`, sampled as a lagging
    /// congestion signal only when AIMD asked for it.
    congestion_path: Option<PathBuf>,
    congestion_last: u64,
    congestion_seen: bool,
    congestion_at_us: u64,
    tx_late: SampleWindow,
    timer_late: SampleWindow,
    peer_events: u32,
    /// Packets read from the host link.
    outbound: u64,
    /// Packets offered to the host link.
    deliver_attempts: u64,
    node_time: NodeClock,
    /// Host-clock µs deadline from the last `ArmTimer`.
    next_timer: u64,
    /// A timer input whose actions wait for the end of the next poll
    /// (`defer_timer_tx`).
    pending_timer: Option<InputTime>,
    defer_timer_tx: bool,
    /// The signal flag; see [`Opts::stop`].
    stop: Option<&'a AtomicBool>,
    /// Whether the loop left because of that flag.
    interrupted: bool,
    actions: Vec<Action>,
    /// Whether the node's action frames are transmitted.
    tx_enabled: bool,
    /// Whether the node's data frames are transmitted.
    data: bool,
    /// Keepalive interval, host µs; `None` is off.
    keepalive_us: Option<u64>,
    /// Host µs of the next keepalive.
    next_keepalive_us: u64,
    keepalive_seq: u16,
    keepalive_generated: u64,
    keepalive_skipped: u64,
}

impl<A: Air> Session<'_, A> {
    fn run<F: FnMut() -> u64, L: FnMut(&str)>(
        &mut self,
        duration_us: u64,
        now_us: &mut F,
        log: &mut L,
    ) -> Result<(), String> {
        while now_us() < duration_us {
            // A signal only stores the flag; the loop decides here, so the
            // session leaves in an orderly way (summary, close, exit).
            if self.stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                self.interrupted = true;
                break;
            }
            // 1. Timers that expired while we waited.
            let host = now_us();
            if host >= self.next_timer {
                self.timer_late
                    .push(host.saturating_sub(self.next_timer) as i64);
                // The node's time is the host time, as on `main`: timers do
                // not go through the node clock (clamping them forward to a
                // frame's mapped time lost unicast on hardware).
                let input = InputTime::timer(host);
                let actions = self.node.handle(Input::Timer(input.node));
                self.actions.extend(actions);
                if self.defer_timer_tx {
                    self.pending_timer = Some(input);
                } else {
                    // 2. Due actions go out before the next wait.
                    self.dispatch(input, now_us(), log);
                }
            }
            // The opt-in keepalive: a small unicast echo to the first
            // valid peer, fed through Input::Outbound so it takes the same
            // held/pacer path as host data.
            if let Some(interval) = self.keepalive_us {
                let khost = now_us();
                if khost >= self.next_keepalive_us {
                    self.keepalive(khost, log);
                    self.next_keepalive_us = khost.saturating_add(interval);
                }
            }
            if !self.defer_timer_tx {
                self.service_tx(now_us());
            }

            // 3. The next deadline: the node's timer, the pacer's next
            // data frame, or the session's end.
            let now = now_us();
            let paused = self.observe_pacer(now);
            self.sample_congestion(now);
            let pacer_wake = self.pacer.as_ref().and_then(|p| p.deadline(now));
            let wake = self
                .next_timer
                .min(duration_us)
                .min(pacer_wake.unwrap_or(u64::MAX));
            let wait = wait_us(wake, now);

            // 4. Wait for the radio, the host link, or its control channel,
            // with a timeout to the deadline. While the pacer's queue is
            // above the high watermark the TAP's data descriptor is left out
            // of the poll: the packets stay in the kernel's qdisc and TCP
            // sees backpressure. The control descriptor is still polled so
            // netlink acknowledgements keep flowing, and the bounded timeout
            // means the loop cannot spin on a readable-but-unread TAP.
            let host_fd = if paused {
                None
            } else {
                self.host.as_deref().and_then(|h| h.poll_fd())
            };
            let control_fd = self.host.as_deref().and_then(|h| h.control_fd());
            let ready = self
                .air
                .wait(host_fd, control_fd, Duration::from_micros(wait))
                .map_err(|e| format!("recv: {e}"))?;
            // POLLERR/POLLHUP/POLLNVAL on the TAP: the link is gone. End the
            // session with a reported error instead of spinning on a dead fd.
            if ready.host_hungup {
                return Err("netif: the TAP link is gone (POLLERR/POLLHUP/POLLNVAL)".into());
            }
            // Acknowledgements first: they may make a peer's rule or
            // neighbour available to the packets handled below.
            if let Some(host) = self.host.as_deref_mut() {
                host.service();
            }

            // 5. Decode a bounded burst; a malformed header must not cost
            // the actions of the frames beside it.
            if ready.air {
                let host = now_us();
                for _ in 0..AIR_BURST {
                    let n = self
                        .air
                        .recv(&mut self.buf)
                        .map_err(|e| format!("recv: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    self.rx.datagrams += 1;
                    if n > self.buf.len() {
                        self.rx.truncated += 1;
                        continue;
                    }
                    if let Some(input) = self.receive(n, host) {
                        // 6. The actions the frame caused (transmits, timer,
                        // peers). A deferred timer's actions are already in
                        // front of them; held frames go first, as on `main`.
                        if self.defer_timer_tx {
                            self.retry_held(now_us());
                            self.pending_timer = None;
                        }
                        self.dispatch(input, now_us(), log);
                    }
                }
            }
            // A deferred timer that no frame carried out goes now.
            if let Some(input) = self.pending_timer.take() {
                // The pending timer's actions go before any paced data.
                self.retry_held(now_us());
                self.dispatch(input, now_us(), log);
                self.flush_pacer(now_us());
            } else {
                self.service_tx(now_us());
            }

            // 7. The host's outbound packets, bounded too. The host is also
            // tried when the air is idle, so a test host without a
            // descriptor still runs. Never while the pacer has paused reads.
            let paused = self.observe_pacer(now_us());
            if self.host.is_some() && !paused && (ready.host || !ready.air) {
                let host = now_us();
                self.host_burst(host, log)?;
            }
        }
        // Flush the pacer's last occupancy/pause interval for the summary.
        if let Some(p) = self.pacer.as_mut() {
            p.close(now_us());
        }
        Ok(())
    }

    /// Hands up to [`HOST_BURST`] host packets to the node, then carries out
    /// their actions. A read error other than WouldBlock ends the session.
    /// Reading stops as soon as the pacer's queue reaches its high
    /// watermark, so the rest stay in the kernel and TCP slows down instead
    /// of the pacer dropping them.
    fn host_burst<L: FnMut(&str)>(&mut self, host_us: u64, log: &mut L) -> Result<(), String> {
        for _ in 0..HOST_BURST {
            if self.observe_pacer(host_us) {
                break;
            }
            let Some(host) = self.host.as_deref_mut() else {
                break;
            };
            let packet = match host.recv_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(e) => return Err(format!("netif: {e}")),
            };
            self.outbound += 1;
            trace::tap_read(&mut self.trace, host_us, &packet);
            // Host time, as for a timer: not through the node clock, whose
            // forward clamps lost unicast on hardware.
            let input = InputTime::timer(host_us);
            let node_t = input.node;
            let actions = self.node.handle(Input::Outbound {
                now: node_t,
                packet,
            });
            self.actions.extend(actions);
            self.dispatch(input, host_us, log);
            self.service_tx(host_us);
        }
        Ok(())
    }

    /// Updates the pacer's read-side pause/occupancy state and returns
    /// whether TAP reads should stay paused. `false` without a pacer.
    fn observe_pacer(&mut self, now_us: u64) -> bool {
        self.pacer.as_mut().is_some_and(|p| p.observe(now_us))
    }

    /// Reads the monitor interface's cumulative `tx_errors` every
    /// [`CONGESTION_SAMPLE_US`] and feeds its delta to the pacer's AIMD.
    /// This is a lagging aggregate (firmware busy + nomem + submit
    /// failures, no per-frame attribution), only used when `--pace-aimd`
    /// asked for it and the first sample only establishes the baseline.
    fn sample_congestion(&mut self, now_us: u64) {
        let Some(path) = self.congestion_path.as_deref() else {
            return;
        };
        if !self.pacer.as_ref().is_some_and(Pacer::aimd) {
            return;
        }
        if now_us.saturating_sub(self.congestion_at_us) < crate::pacer::CONGESTION_SAMPLE_US {
            return;
        }
        self.congestion_at_us = now_us;
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(value) = text.trim().parse::<u64>() else {
            return;
        };
        if !self.congestion_seen || value < self.congestion_last {
            // First sample, or the interface counter restarted: only set
            // the baseline, do not treat history as this interval's loss.
            self.congestion_seen = true;
            self.congestion_last = value;
            return;
        }
        let delta = value - self.congestion_last;
        self.congestion_last = value;
        if let Some(pacer) = self.pacer.as_mut() {
            pacer.congestion_sample(delta);
        }
    }

    /// Decodes one datagram and hands the frame to the node. Returns the
    /// input's timing if the node was fed.
    fn receive(&mut self, n: usize, host_us: u64) -> Option<InputTime> {
        let Self {
            buf,
            probe,
            node,
            peers,
            node_time,
            rx,
            actions,
            trace,
            ..
        } = self;
        let Some(rt) = radiotap(&buf[..n]) else {
            rx.malformed += 1;
            return None;
        };
        let mut frame = &buf[rt.len..n];
        if rt.fcs && frame.len() >= 4 {
            frame = &frame[..frame.len() - 4];
        }
        // Every frame helps the radio-to-host clock map.
        let rx_time = probe.stamp(&rt, frame, host_us);
        let k = kind(frame);
        let ta = transmitter(frame).filter(|_| k != "other")?;
        if ta == node.config().addr.0 {
            rx.own += 1;
            return None;
        }
        peers.observe(ta, k, rt.signal_dbm, host_us);
        trace::rx(
            trace,
            host_us,
            frame,
            rt.tsft,
            rx_time.map(|mapped| mapped.micros()),
        );
        let Some(rx_time) = rx_time else {
            rx.skipped += 1;
            return None;
        };
        // The node treats rx_time as "now". A frame without a usable radio
        // timestamp is fed its arrival; the node clock keeps the node's
        // inputs non-decreasing and counts what it clamped.
        let node_t = Time(node_time.next(rx_time.micros()));
        let input = InputTime::frame(host_us, node_t);
        actions.extend(node.handle(Input::Frame {
            rx_time: node_t,
            rssi: rt.signal_dbm,
            bytes: frame,
        }));
        probe.after(node, ta);
        Some(input)
    }

    /// Sends one keepalive echo to a valid peer through the node's normal
    /// outbound path. A keepalive with no valid peer is counted and skipped;
    /// it never bypasses the pacer.
    fn keepalive<L: FnMut(&str)>(&mut self, host_us: u64, log: &mut L) {
        let Some(peer) = self
            .node
            .peers()
            .filter(|p| p.valid && !p.mac.is_multicast())
            .max_by_key(|p| p.last_seen)
            .map(|p| p.mac)
        else {
            self.keepalive_skipped += 1;
            return;
        };
        let seq = self.keepalive_seq;
        self.keepalive_seq = self.keepalive_seq.wrapping_add(1);
        let packet = Ipv6Packet::echo_request(
            self.node.config().addr,
            peer,
            KEEPALIVE_ECHO_ID,
            seq,
            KEEPALIVE_PAYLOAD,
        );
        let input = InputTime::timer(host_us);
        let actions = self.node.handle(Input::Outbound {
            now: input.node,
            packet,
        });
        self.actions.extend(actions);
        self.dispatch(input, host_us, log);
        self.service_tx(host_us);
        self.keepalive_generated += 1;
    }

    /// Carries out one input's actions: transmits now, peers, and the next
    /// timer. `host_us` is the host time when they are carried out.
    fn dispatch<L: FnMut(&str)>(&mut self, input: InputTime, host_us: u64, log: &mut L) {
        let mut actions = std::mem::take(&mut self.actions);
        for a in actions.drain(..) {
            match a {
                Action::Transmit { at, frame } if self.tx_enabled => {
                    let is_data = !frame.is_action();
                    if is_data && !self.data {
                        self.tx_data_not_sent += 1;
                        continue;
                    }
                    if is_data && let Some(pacer) = self.pacer.as_mut() {
                        // Pacing decides when this goes (budget and the
                        // peer's next availability window), in FIFO order.
                        let wait = self.node.send_wait(frame.to, Time(host_us)).unwrap_or(0);
                        trace::transmit(
                            &mut self.trace,
                            host_us,
                            &frame.bytes,
                            at.0,
                            Some(wait),
                            "pace",
                        );
                        pacer.enqueue(frame, at, wait, host_us);
                        continue;
                    }
                    // A data frame the node decided on at its radio time is
                    // already late when the host sees it; Owly's driver holds
                    // such a frame for the peer's next slot, so does this.
                    if is_data
                        && (host_us.saturating_sub(at.0) > UNICAST_GUARD_US
                            || self.held.holds(frame.to))
                    {
                        let wait = self.node.send_wait(frame.to, Time(host_us));
                        trace::transmit(&mut self.trace, host_us, &frame.bytes, at.0, wait, "held");
                        self.held.push(frame, at);
                        continue;
                    }
                    let wait = self.node.send_wait(frame.to, Time(host_us));
                    trace::transmit(&mut self.trace, host_us, &frame.bytes, at.0, wait, "sent");
                    self.tx_late.push(host_us.saturating_sub(at.0) as i64);
                    // A failed submission of a data frame is kept for the
                    // peer's next slot, as Owly's driver keeps what the
                    // radio queue refused; an action frame is built for the
                    // moment and is dropped.
                    if !self.send_frame(&frame, is_data, host_us) && is_data {
                        self.held.push(frame, at);
                    }
                }
                Action::PeerUp(info) => {
                    let line = format!(
                        "+{:.3}s peer up {} devclass={} rssi={:?}",
                        host_us as f64 / 1e6,
                        short_mac(info.mac.0),
                        info.devclass,
                        info.rssi
                    );
                    log(&line);
                    if let Some(host) = self.host.as_deref_mut() {
                        host.peer_up(info.mac);
                    }
                    self.peer_events += 1;
                }
                Action::PeerDown(mac) => {
                    let line = format!(
                        "+{:.3}s peer down {}",
                        host_us as f64 / 1e6,
                        short_mac(mac.0)
                    );
                    log(&line);
                    if let Some(host) = self.host.as_deref_mut() {
                        host.peer_down(mac);
                    }
                    self.peer_events += 1;
                }
                Action::Deliver(packet) => {
                    // The keepalive's reply is for the node itself, not the
                    // host TAP; the Mac still answered, which is the point.
                    if packet.is_echo_reply(KEEPALIVE_ECHO_ID) {
                        continue;
                    }
                    if let Some(host) = self.host.as_deref_mut() {
                        host.deliver(&packet);
                        self.deliver_attempts += 1;
                        let result = host.deliver_outcome().unwrap_or("unknown");
                        trace::deliver(&mut self.trace, host_us, &packet, result);
                    }
                }
                Action::ArmTimer(at) => self.next_timer = input.host_deadline(at),
                // A transmit without --tx does nothing, as before.
                Action::Transmit { .. } => {}
            }
        }
        self.actions = actions;
    }

    /// Hands one frame to the radio and counts the outcome; false on error.
    fn send_frame(&mut self, frame: &Frame, is_data: bool, host_us: u64) -> bool {
        self.tx_attempts += 1;
        match self.air.send(&frame.bytes) {
            Ok(()) => {
                self.probe.observe_tx(&frame.bytes, host_us);
                let k = if is_data { "data" } else { kind(&frame.bytes) };
                *self.tx.entry(k).or_default() += 1;
                trace::submit(&mut self.trace, host_us, &frame.bytes, None);
                true
            }
            Err(e) => {
                *self.tx_errors.entry(e.to_string()).or_default() += 1;
                trace::submit(&mut self.trace, host_us, &frame.bytes, Some(&e.to_string()));
                false
            }
        }
    }

    /// Carries out whatever the TX paths may send now: held data frames
    /// (pacing off) and paced data frames (pacing on). Called at the same
    /// boundaries as the held-frame retry, so action frames dispatched
    /// first always win.
    fn service_tx(&mut self, host_us: u64) {
        self.retry_held(host_us);
        self.flush_pacer(host_us);
    }

    /// Submits the data frames the pacer allows at `host_us`, refreshing
    /// each frame's readiness at this boundary.
    fn flush_pacer(&mut self, host_us: u64) {
        let Self {
            pacer,
            node,
            air,
            tx,
            tx_errors,
            tx_transient,
            tx_attempts,
            tx_late,
            probe,
            trace,
            ..
        } = self;
        let Some(pacer) = pacer.as_mut() else {
            return;
        };
        let before = pacer.snapshot();
        let now = Time(host_us);
        let remaining = node.clock().next_slot_us(now);
        while let Some(q) = pacer.take(host_us, remaining, |to| node.send_wait(to, now)) {
            *tx_attempts += 1;
            match air.send(q.bytes()) {
                Ok(()) => {
                    tx_late.push(host_us.saturating_sub(q.at().0) as i64);
                    probe.observe_tx(q.bytes(), host_us);
                    *tx.entry("data").or_default() += 1;
                    trace::submit(trace, host_us, q.bytes(), None);
                    pacer.sent(q, host_us);
                }
                Err(e) => {
                    let msg = e.to_string();
                    trace::submit(trace, host_us, q.bytes(), Some(&msg));
                    match pacer.failed(q, &e, host_us) {
                        Outcome::Retried => *tx_transient.entry(msg).or_default() += 1,
                        Outcome::Dropped => *tx_errors.entry(msg).or_default() += 1,
                    }
                }
            }
        }
        let after = pacer.snapshot();
        let drops = [
            ("expired", after.dropped_expired - before.dropped_expired),
            (
                "queue_full",
                after.dropped_queue_full - before.dropped_queue_full,
            ),
            ("no_peer", after.dropped_no_peer - before.dropped_no_peer),
            (
                "permanent",
                after.dropped_permanent - before.dropped_permanent,
            ),
            ("retries", after.dropped_retries - before.dropped_retries),
            ("retried", after.retried - before.retried),
        ];
        if drops.iter().any(|(_, n)| *n > 0) {
            trace::pace(trace, host_us, &drops);
        }
    }

    /// Retries data frames held for their peer's slot, in the node's time.
    fn retry_held(&mut self, host_us: u64) {
        // Host time, as on `main`.
        let node_now = host_us;
        let Self {
            held,
            node,
            air,
            tx,
            tx_errors,
            tx_attempts,
            held_gone,
            probe,
            trace,
            ..
        } = self;
        // Trace the frames `expire` is about to drop before it drops them;
        // the queue itself stays bounded and unchanged.
        for (f, due) in held.iter() {
            if Time(node_now).since(*due) > HELD_TTL_US {
                trace::drop(trace, host_us, &f.bytes, "held_expired");
            }
        }
        held.expire(Time(node_now));
        // Peers with a frame still waiting: their later frames wait too.
        let mut blocked: Vec<MacAddr> = Vec::new();
        held.retain(|f, _| match node.send_wait(f.to, Time(node_now)) {
            _ if blocked.contains(&f.to) => true,
            Some(0) => {
                *tx_attempts += 1;
                match air.send(&f.bytes) {
                    Ok(()) => {
                        probe.observe_tx(&f.bytes, host_us);
                        *tx.entry("data").or_default() += 1;
                        trace::submit(trace, host_us, &f.bytes, None);
                        false
                    }
                    // As Owly's driver does when the radio is full: keep the
                    // frame for as long as [`HELD_TTL_US`] allows and count
                    // the failure instead of hiding it.
                    Err(e) => {
                        *tx_errors.entry(e.to_string()).or_default() += 1;
                        trace::submit(trace, host_us, &f.bytes, Some(&e.to_string()));
                        blocked.push(f.to);
                        true
                    }
                }
            }
            Some(_) => {
                blocked.push(f.to);
                true
            }
            None => {
                *held_gone += 1;
                trace::drop(trace, host_us, &f.bytes, "no_peer");
                false
            }
        });
    }

    fn report<L: FnMut(&str)>(&mut self, end_us: u64, log: &mut L) -> Report {
        let errors: u32 = self.tx_errors.values().sum();
        let pacing = self.pacer.as_ref().map(Pacer::snapshot);
        trace::end(
            &mut self.trace,
            end_us,
            &[
                ("rx", self.rx.datagrams),
                ("deliver", self.deliver_attempts),
                ("outbound", self.outbound),
                ("tx_attempts", u64::from(self.tx_attempts)),
                ("tx_errors", u64::from(errors)),
                ("keepalive_generated", self.keepalive_generated),
                ("keepalive_skipped", self.keepalive_skipped),
                (
                    "held_dropped",
                    self.held.dropped() + u64::from(self.held_gone),
                ),
                ("held_now", self.held.len() as u64),
                (
                    "pace_queued",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.queued),
                ),
                (
                    "pace_sent",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.sent),
                ),
                (
                    "pace_expired",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.dropped_expired),
                ),
                (
                    "pace_queue_full",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.dropped_queue_full),
                ),
                (
                    "pace_no_peer",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.dropped_no_peer),
                ),
                (
                    "pace_permanent",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.dropped_permanent),
                ),
                (
                    "pace_retries",
                    pacing.map_or(0, |p: crate::pacer::Snapshot| p.dropped_retries),
                ),
            ],
        );
        if self.keepalive_us.is_some() {
            log(&format!(
                "keepalive: generated {} unicast echo(es), skipped {} with no valid peer",
                self.keepalive_generated, self.keepalive_skipped
            ));
        }
        if self.interrupted {
            log("session: SIGINT/SIGTERM; ending early and cleaning up");
        }
        log(&format!(
            "rx: {} frames, {} without radiotap, {} truncated, {} of our own, \
             {} AWDL frames not given to the node (timestamp quarantined), \
             {} node inputs clamped to keep time monotonic",
            self.rx.datagrams,
            self.rx.malformed,
            self.rx.truncated,
            self.rx.own,
            self.rx.skipped,
            self.node_time.clamped()
        ));
        for (mac, p) in self.peers.iter() {
            let state = self.node.peer(MacAddr(*mac));
            log(&format!(
                "  AWDL from {}: {:?} rssi={:?} valid={} sync_offset_us={:?}",
                short_mac(*mac),
                p.kinds,
                p.rssi,
                state.is_some_and(|s| s.valid),
                state.and_then(|s| s.sync_offset_us)
            ));
        }
        let e = self.node.election();
        log(&format!(
            "election: master {} (metric {}, height {}), sync {}",
            short_mac(e.master.0),
            e.master_metric,
            e.height,
            short_mac(e.sync.0)
        ));
        for l in self.probe.report() {
            log(&format!("timing: {l}"));
        }
        let st = self.node.stats();
        log(&format!("node stats: {st:?}"));
        if let Some(host) = self.host.as_deref() {
            let c = host.counters();
            log(&format!(
                "netif: tap rx {} tx {} of {} attempted (full {} error {} too_big {} short {}), \
                 non-ipv6 {} runt {}; peers: errors {} overflow {} control: full {} timeout {} errors {}; \
                 outbound {} deliver attempts {}",
                c.rx,
                c.tx,
                c.tx_attempted,
                c.tx_full,
                c.tx_error,
                c.tx_too_big,
                c.tx_short,
                c.rx_non_ipv6,
                c.rx_runt,
                c.peer_errors,
                c.peer_overflow,
                c.control_full,
                c.control_timeout,
                c.control_errors,
                self.outbound,
                self.deliver_attempts
            ));
        }
        if self.tx_enabled {
            let total: u32 = self.tx.values().sum();
            let errors: u32 = self.tx_errors.values().sum();
            let retried: u32 = self.tx_transient.values().sum();
            log(&format!(
                "tx: queued to driver {total} {:?}, errors {errors} {:?}, transient retries {retried} {:?}, data frames not sent {}, held {} dropped {}",
                self.tx,
                self.tx_errors,
                self.tx_transient,
                self.tx_data_not_sent,
                self.held.len(),
                self.held.dropped() + u64::from(self.held_gone)
            ));
            if let Some(p) = self.pacer.as_ref().map(Pacer::snapshot) {
                log(&format!(
                    "pacing: {} {} queued {} sent {} (late {}) deferred budget {} slot {} tail {}; \
                     retried {}; dropped queue_full {} expired {} permanent {} retries {} no_peer {}; \
                     occupancy max {} now {}; paused_read {} us in {} pauses; watermark high {} low {}",
                    if p.budget_is_airtime {
                        "airtime"
                    } else {
                        "budget"
                    },
                    p.budget,
                    p.queued,
                    p.sent,
                    p.sent_late,
                    p.deferred_budget,
                    p.deferred_slot,
                    p.deferred_tail,
                    p.retried,
                    p.dropped_queue_full,
                    p.dropped_expired,
                    p.dropped_permanent,
                    p.dropped_retries,
                    p.dropped_no_peer,
                    p.max_occupancy,
                    p.queued_now,
                    p.paused_read_us,
                    p.read_pause_entries,
                    p.high_watermark,
                    p.low_watermark
                ));
                let h = &p.occupancy_us;
                log(&format!(
                    "pacing: occupancy_us empty {} 1-8 {} 9-16 {} 17-32 {} 33-48 {} 49+ {}",
                    h[0], h[1], h[2], h[3], h[4], h[5]
                ));
                if p.congestion_samples > 0 || p.aimd_increases + p.aimd_decreases > 0 {
                    log(&format!(
                        "pacing: aimd tx_errors samples {} budget {} up {} down {} \
                         (lagging aggregate signal)",
                        p.congestion_samples, p.budget, p.aimd_increases, p.aimd_decreases
                    ));
                }
            }
            log(&format!(
                "tx submit: {} attempts, {errors} failed ({}%)",
                self.tx_attempts,
                if self.tx_attempts == 0 {
                    0
                } else {
                    errors * 100 / self.tx_attempts
                }
            ));
            log(&format!(
                "timing: {}",
                dist_line("TX send minus decision", &self.tx_late)
            ));
            log(&format!(
                "timing: {}",
                dist_line("timer lateness", &self.timer_late)
            ));
        }
        let awdl_peers = self.peers.len();
        log(&format!(
            "RESULT monitor: {} AWDL frames from {awdl_peers} transmitters{}, {} peer up/down events{}",
            self.peers
                .iter()
                .flat_map(|(_, p)| p.kinds.values())
                .sum::<u32>(),
            if self.peers.overflow() > 0 {
                format!(" ({} more not tracked)", self.peers.overflow())
            } else {
                String::new()
            },
            self.peer_events,
            if self.tx_enabled {
                " (TX: driver queue only; the kernel logs firmware completions; verify on the peer)"
            } else {
                ""
            }
        ));
        Report {
            rx_total: self.rx.datagrams,
            rx_own: self.rx.own,
            rx_malformed: self.rx.malformed,
            rx_truncated: self.rx.truncated,
            rx_skipped: self.rx.skipped,
            rx_clamped: self.node_time.clamped(),
            peer_events: self.peer_events,
            peer_count: self.peers.len(),
            peer_overflow: self.peers.overflow(),
            outbound: self.outbound,
            deliver_attempts: self.deliver_attempts,
            interrupted: self.interrupted,
            tx: std::mem::take(&mut self.tx),
            tx_errors: std::mem::take(&mut self.tx_errors),
            tx_transient: std::mem::take(&mut self.tx_transient),
            tx_attempts: self.tx_attempts,
            tx_data_not_sent: self.tx_data_not_sent,
            held: self.held.len(),
            held_dropped: self.held.dropped() + u64::from(self.held_gone),
            pacing: self.pacer.as_ref().map(Pacer::snapshot),
            clock: self.probe.clock.stats(),
            quarantined: self.probe.quarantined,
        }
    }
}

/// The poll timeout: until the earliest deadline (timer or session end),
/// clamped so the loop cannot spin on a past deadline and cannot sleep
/// through a short session.
fn wait_us(wake: u64, now: u64) -> u64 {
    wake.saturating_sub(now).clamp(MIN_WAIT_US, MAX_WAIT_US)
}

fn dist_line(name: &str, w: &SampleWindow) -> String {
    match w.percentiles(false) {
        Some([p50, p95, p99, max]) => format!(
            "{name}: n={} median={p50} p95={p95} p99={p99} max={max} us",
            w.seen()
        ),
        None => format!("{name}: n=0"),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    use owly_awdl::frame::{self, Received};

    use super::*;

    fn opts<'a>(tx_name: Option<&'a str>, data: bool, duration_us: u64) -> Opts<'a> {
        Opts {
            own: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            freq: 5745,
            duration_us,
            tx_name,
            data,
            defer_timer_tx: false,
            pace: None,
            pace_airtime_us: None,
            pace_backpressure: true,
            pace_fair: true,
            pace_legacy: false,
            pace_aimd: false,
            presence_share: false,
            keepalive_ms: None,
            tx_errors_path: None,
            stop: None,
        }
    }

    fn radio() -> RadioConstraints {
        RadioConstraints {
            channel: Channel::from_freq_mhz(5745).unwrap(),
            presence: Presence::Fixed,
        }
    }

    /// Host time advancing by a fixed step on every read.
    struct StepClock {
        t: u64,
        step: u64,
    }

    impl StepClock {
        fn new(step: u64) -> StepClock {
            StepClock { t: 0, step }
        }

        fn now(&mut self) -> u64 {
            let t = self.t;
            self.t = self.t.saturating_add(self.step);
            t
        }
    }

    #[derive(Default)]
    struct FakeAir {
        datagrams: VecDeque<Vec<u8>>,
        /// Returned on every `recv`, for sustained traffic.
        repeat: Option<Vec<u8>>,
        /// Frames that reached the radio.
        sent: Vec<Vec<u8>>,
        fail_sends: bool,
        /// Report every receive as longer than the buffer.
        overlong: bool,
        /// Errors for the next data-frame sends, as Linux errno values:
        /// one entry per data send, then successes again.
        data_errors: VecDeque<i32>,
        /// Rows for the scripted test: host time, datagram.
        timed: VecDeque<(u64, Vec<u8>)>,
        /// What `wait` last set the shared host clock to.
        host: Option<Rc<Cell<u64>>>,
        /// Host time reported once `timed` is empty.
        end: u64,
        /// The datagram `wait` found, for `recv` to hand over.
        pending: Option<Vec<u8>>,
        /// Report `POLLHUP` on the host link on every wait.
        hungup: bool,
        /// Every host descriptor `wait` was given (`None` while paused).
        host_fds: Vec<Option<RawFd>>,
    }

    impl Air for FakeAir {
        fn wait(
            &mut self,
            host_fd: Option<RawFd>,
            _control_fd: Option<RawFd>,
            _timeout: Duration,
        ) -> io::Result<Ready> {
            self.host_fds.push(host_fd);
            if self.hungup {
                return Ok(Ready {
                    host_hungup: true,
                    ..Ready::default()
                });
            }
            if let Some((host, d)) = self.timed.pop_front() {
                if let Some(h) = &self.host {
                    h.set(host);
                }
                self.pending = Some(d);
                return Ok(Ready {
                    air: true,
                    ..Ready::default()
                });
            }
            if let Some(h) = &self.host {
                h.set(self.end);
                return Ok(Ready::default());
            }
            Ok(Ready {
                air: self.repeat.is_some() || !self.datagrams.is_empty(),
                ..Ready::default()
            })
        }

        fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let datagram = self
                .pending
                .take()
                .or_else(|| self.repeat.clone())
                .or_else(|| self.datagrams.pop_front());
            let Some(d) = datagram else {
                return Ok(0);
            };
            if self.overlong {
                return Ok(RX_BUF + 1);
            }
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            Ok(d.len())
        }

        fn send(&mut self, frame: &[u8]) -> io::Result<()> {
            if self.fail_sends {
                return Err(io::Error::other("radio queue full"));
            }
            if kind(frame) == "data"
                && let Some(errno) = self.data_errors.pop_front()
            {
                return Err(io::Error::from_raw_os_error(errno));
            }
            self.sent.push(frame.to_vec());
            Ok(())
        }
    }

    /// A host link in place of the TAP: scripted outbound packets, recorded
    /// deliveries and peer changes.
    #[derive(Default)]
    struct FakeHost {
        packets: VecDeque<Ipv6Packet>,
        /// Hold the scripted packets back until a peer has come up.
        after_peer_up: bool,
        /// An endless stream of one packet, for the starvation test.
        flood: Option<Ipv6Packet>,
        /// The descriptor `poll_fd` reports, if any.
        fd: Option<RawFd>,
        up: Vec<MacAddr>,
        down: Vec<MacAddr>,
        delivered: Vec<Ipv6Packet>,
    }

    impl Host for FakeHost {
        fn poll_fd(&self) -> Option<RawFd> {
            self.fd
        }

        fn recv_packet(&mut self) -> io::Result<Option<Ipv6Packet>> {
            if let Some(p) = &self.flood {
                return Ok(Some(p.clone()));
            }
            if self.after_peer_up && self.up.is_empty() {
                return Ok(None);
            }
            Ok(self.packets.pop_front())
        }

        fn deliver(&mut self, packet: &Ipv6Packet) {
            self.delivered.push(packet.clone());
        }

        fn peer_up(&mut self, mac: MacAddr) {
            self.up.push(mac);
        }

        fn peer_down(&mut self, mac: MacAddr) {
            self.down.push(mac);
        }
    }

    #[test]
    fn a_host_packet_becomes_a_data_frame_for_its_peer() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let own = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut host = FakeHost {
            after_peer_up: true,
            packets: VecDeque::from([Ipv6Packet {
                dst: peer,
                src: MacAddr(own),
                data: vec![0x60; 40],
            }]),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 500_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert!(host.up.contains(&peer), "the peer never came up");
        assert!(host.packets.is_empty(), "the outbound packet was not taken");
        let data = air
            .sent
            .iter()
            .find_map(|f| match frame::parse(f) {
                Ok(Received::Data { header, .. }) => Some(header),
                _ => None,
            })
            .expect("no data frame was sent");
        assert_eq!(data.dst, peer);
        assert!(report.outbound >= 1);
    }

    #[test]
    fn a_received_data_frame_is_delivered_to_the_host() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let own = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let payload = vec![0x60; 40];
        let data = frame::data_frame(peer, MacAddr(own), 0, 1, &payload);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        air.datagrams.push_back(stamped(10_100_000, &data));
        let mut host = FakeHost::default();
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 100_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert_eq!(host.delivered.len(), 1);
        assert_eq!(host.delivered[0].src, peer);
        assert_eq!(host.delivered[0].dst, MacAddr(own));
        assert_eq!(host.delivered[0].data, payload);
        assert_eq!(report.deliver_attempts, 1);
    }

    #[test]
    fn a_hung_up_host_link_ends_the_session_with_an_error() {
        let mut air = FakeAir {
            hungup: true,
            ..FakeAir::default()
        };
        let mut host = FakeHost::default();
        let mut clock = StepClock::new(1_000);
        let o = opts(None, false, 1_000_000);
        let err = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap_err();
        assert!(err.contains("POLL"), "{err}");
    }

    #[test]
    fn a_signal_flag_stops_the_loop_in_order() {
        let mut air = FakeAir::default();
        let mut clock = StepClock::new(1_000);
        let stop = AtomicBool::new(false);
        let mut reads = 0u32;
        let o = Opts {
            stop: Some(&stop),
            ..opts(Some("test"), false, 60_000_000)
        };
        let report = run(
            &mut air,
            None,
            &o,
            || {
                if reads == 5 {
                    stop.store(true, Ordering::Relaxed);
                }
                reads += 1;
                clock.now()
            },
            |_| {},
        )
        .unwrap();
        assert!(report.interrupted);
        assert!(reads < 100, "the loop kept running for {reads} clock reads");
        assert!(!air.sent.is_empty(), "no timer ran before the signal");
    }

    #[test]
    fn a_host_multicast_packet_becomes_a_group_data_frame() {
        let own = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        // ff02::fb as an Ethernet group address.
        let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
        let mut air = FakeAir::default();
        let mut host = FakeHost {
            packets: VecDeque::from([Ipv6Packet {
                dst: group,
                src: MacAddr(own),
                data: vec![0x60; 40],
            }]),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 500_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert_eq!(report.outbound, 1);
        let data = air
            .sent
            .iter()
            .find_map(|f| match frame::parse(f) {
                Ok(Received::Data { header, .. }) => Some(header),
                _ => None,
            })
            .expect("no multicast data frame was sent");
        assert_eq!(data.dst, group);
        // No peer was needed: a fixed-presence node has a slot for it.
        assert!(host.up.is_empty());
    }

    #[test]
    fn a_received_multicast_data_frame_is_delivered_to_the_host() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let group = MacAddr([0x33, 0x33, 0, 0, 0, 0xfb]);
        let mut payload = vec![0u8; 40];
        payload[0] = 0x60;
        payload[24..40]
            .copy_from_slice(&"ff02::fb".parse::<std::net::Ipv6Addr>().unwrap().octets());
        let data = frame::data_frame(peer, group, 0, 1, &payload);
        let mut air = FakeAir::default();
        // The MIF first: group data from a peer that is not valid yet is
        // not handed up.
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        air.datagrams.push_back(stamped(10_100_000, &data));
        let mut host = FakeHost::default();
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 100_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert_eq!(host.delivered.len(), 1);
        assert_eq!(host.delivered[0].dst, group);
        assert_eq!(host.delivered[0].src, peer);
        assert_eq!(host.delivered[0].data, payload);
        assert_eq!(report.deliver_attempts, 1);
    }

    #[test]
    fn a_quiet_peer_is_reported_down_to_the_host() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut host = FakeHost::default();
        let mut clock = StepClock::new(10_000);
        let o = opts(Some("test"), true, 7_000_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert!(host.up.contains(&peer), "the peer never came up");
        assert!(host.down.contains(&peer), "the peer never went down");
        assert!(report.peer_events >= 2);
    }

    #[test]
    fn sustained_host_input_does_not_starve_timers() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        let mut host = FakeHost {
            flood: Some(Ipv6Packet {
                dst: peer,
                src: MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
                data: vec![0x60; 40],
            }),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 300_000);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        assert!(report.outbound > 100, "only {} packets", report.outbound);
        assert!(
            air.sent.iter().any(|f| kind(f) == "psf"),
            "no PSF in {} sends",
            air.sent.len()
        );
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
    }

    #[test]
    fn a_malformed_radiotap_frame_does_not_drop_timer_actions() {
        let mut air = FakeAir::default();
        air.datagrams.push_back(vec![0xff; 32]); // version != 0
        let mut clock = StepClock::new(10_000);
        let o = opts(Some("test"), false, 100_000);
        let report = run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert_eq!(report.rx_malformed, 1);
        // The timer due at the start of the session (a MIF) was sent before
        // the malformed frame was even decoded.
        assert!(
            air.sent.iter().any(|f| kind(f) == "mif"),
            "timer action lost: sent {}",
            air.sent.len()
        );
    }

    #[test]
    fn deferred_timer_actions_go_out_after_the_wait() {
        // No frames at all: the deferred actions still go out after the
        // poll times out, and the node keeps its timers.
        let mut air = FakeAir::default();
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), false, 300_000);
        o.defer_timer_tx = true;
        run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
        assert!(air.sent.iter().any(|f| kind(f) == "psf"));
        // A malformed frame does not drop them either.
        let mut air = FakeAir::default();
        air.datagrams.push_back(vec![0xff; 32]);
        let mut clock = StepClock::new(10_000);
        run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
    }

    #[test]
    fn sustained_rx_does_not_starve_timers() {
        let mut air = FakeAir {
            repeat: Some(vec![0xff; 32]), // every datagram malformed
            ..FakeAir::default()
        };
        let mut clock = StepClock::new(1_000);
        // 300 ms spans more than two 110-TU PSF intervals.
        let o = opts(Some("test"), false, 300_000);
        let report = run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(report.rx_malformed > 20);
        assert!(
            air.sent.iter().any(|f| kind(f) == "psf"),
            "no PSF in {} sends",
            air.sent.len()
        );
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
    }

    #[test]
    fn an_overlong_datagram_is_counted_as_truncated() {
        let mut air = FakeAir {
            overlong: true,
            ..FakeAir::default()
        };
        air.datagrams.push_back(vec![0; 64]);
        let mut clock = StepClock::new(10_000);
        let o = opts(None, false, 100_000);
        let report = run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(report.rx_truncated > 0);
        assert_eq!(report.rx_malformed, 0);
    }

    #[test]
    fn tx_failure_is_a_session_error() {
        let mut air = FakeAir {
            fail_sends: true,
            ..FakeAir::default()
        };
        let mut clock = StepClock::new(10_000);
        let o = opts(Some("test"), false, 100_000);
        let report = run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(report.tx_attempts > 0);
        assert_eq!(report.tx_errors_total(), report.tx_attempts);
        assert!(report.tx_failure().is_some());
    }

    #[test]
    fn tx_threshold_tolerates_a_few_transient_failures() {
        // The measured 30-minute session: 599 submissions, 4 failed.
        assert!(tx_failure(599, 4).is_none());
        assert!(tx_failure(1_000, 9).is_none());
        assert!(tx_failure(1_000, 20).is_some());
        // Nothing accepted at all is always a failure.
        assert!(tx_failure(3, 3).is_some());
        assert!(tx_failure(0, 0).is_none());
    }

    #[test]
    fn node_time_is_host_time() {
        let frame = InputTime::frame(1_000_000, Time(900_000));
        // The frame was on air 100 ms before it was read: a deadline the node
        // set 50 ms after it is 50 ms before the read, and fires at once,
        // not 100 ms late.
        assert_eq!(frame.host_deadline(Time(950_000)), 950_000);
        // A timer input is already on the host clock.
        assert_eq!(InputTime::timer(5).host_deadline(Time(7)), 7);
    }

    /// An AWDL MIF frame from a peer, to wrap in radiotap.
    fn peer_frame() -> Vec<u8> {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut n = Node::new(Config::new(peer, "peer", radio()), Time(0));
        n.handle(Input::Timer(Time(0)))
            .find_map(|a| match a {
                Action::Transmit { frame, .. } if frame.is_action() => Some(frame.bytes),
                _ => None,
            })
            .expect("the peer sends a MIF at its start")
    }

    /// Radiotap with only the TSFT field (present bit 0), then `frame`.
    fn stamped(tsft: u64, frame: &[u8]) -> Vec<u8> {
        let mut d = vec![0, 0, 16, 0, 1, 0, 0, 0];
        d.extend_from_slice(&tsft.to_le_bytes());
        d.extend_from_slice(frame);
        d
    }

    #[test]
    fn a_tsft_reset_is_quarantined_and_the_map_restarts() {
        let frame = peer_frame();
        let mut air = FakeAir {
            end: 0,
            ..FakeAir::default()
        };
        let host = Rc::new(Cell::new(0));
        air.host = Some(host.clone());

        // A locked map: 4 s of frames, 100 ms apart, delivered 1 ms after
        // the radio received them.
        let mut tsf = 10_000_000u64;
        for _ in 0..40 {
            air.timed.push_back((tsf + 1_000_000, stamped(tsf, &frame)));
            tsf += 100_000;
        }
        // The radio clock restarts from 0 while the host clock continues.
        let mut tsf = 0u64;
        let mut arrival = 15_000_000;
        for _ in 0..6 {
            air.timed.push_back((arrival, stamped(tsf, &frame)));
            tsf += 100_000;
            arrival += 100_000;
        }
        air.end = arrival + 1_000_000;

        let o = opts(None, false, air.end);
        let now_host = host.clone();
        let report = run(&mut air, None, &o, move || now_host.get(), |_| {}).unwrap();
        assert!(report.clock.quarantined >= 3);
        // The first two reset samples are not given to the node; the third
        // restarts the mapper and is.
        assert_eq!(report.rx_skipped, 2);
        assert_eq!(report.clock.restarts, 1);
        assert_eq!(report.rx_clamped, 0);
        assert_eq!(report.rx_own, 0);
    }

    #[test]
    fn peer_diagnostics_are_bounded_and_count_overflow() {
        let mut t = PeerTable::new(2);
        t.observe([1; 6], "psf", None, 10);
        t.observe([2; 6], "mif", Some(-40), 20);
        assert_eq!(t.len(), 2);
        assert_eq!(t.overflow(), 0);
        // A third peer replaces the stalest (the first), and is counted.
        t.observe([3; 6], "data", None, 30);
        assert_eq!(t.len(), 2);
        assert_eq!(t.overflow(), 1);
        assert!(t.iter().all(|(m, _)| *m != [1; 6]));
        assert_eq!(
            t.iter().find(|(m, _)| **m == [2; 6]).unwrap().1.rssi,
            Some(-40)
        );
    }

    #[test]
    fn waits_are_bounded() {
        assert_eq!(wait_us(5_000, 0), 5_000);
        assert_eq!(wait_us(500_000, 0), MAX_WAIT_US);
        assert_eq!(wait_us(1_000_000, 900_000), MAX_WAIT_US);
        assert_eq!(wait_us(10_000, 9_000), MIN_WAIT_US);
        // A past deadline still yields a minimum wait, never a spin.
        assert_eq!(wait_us(0, 10_000), MIN_WAIT_US);
    }

    /// A peer's MIF, from an arbitrary address, for the two-peer tests.
    fn peer_frame_from(mac: MacAddr) -> Vec<u8> {
        let mut n = Node::new(Config::new(mac, "peer", radio()), Time(0));
        n.handle(Input::Timer(Time(0)))
            .find_map(|a| match a {
                Action::Transmit { frame, .. } if frame.is_action() => Some(frame.bytes),
                _ => None,
            })
            .expect("the peer sends a MIF at its start")
    }

    /// The IPv6 payloads of the data frames that reached the radio.
    fn sent_data(air: &FakeAir) -> Vec<(MacAddr, Vec<u8>)> {
        air.sent
            .iter()
            .filter_map(|f| match frame::parse(f) {
                Ok(Received::Data {
                    header,
                    amsdu,
                    body,
                }) => {
                    let msdus = frame::msdus(&header, amsdu, body).ok()?;
                    Some((header.dst, msdus[0].payload.to_vec()))
                }
                _ => None,
            })
            .collect()
    }

    fn echo_id(payload: &[u8]) -> Option<u16> {
        if payload.len() >= 48 && payload[0] >> 4 == 6 && payload[6] == 58 && payload[40] == 128 {
            Some(u16::from_be_bytes([payload[44], payload[45]]))
        } else {
            None
        }
    }

    #[test]
    fn keepalive_sends_a_data_echo_and_off_sends_none() {
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 200_000);
        o.pace = Some(8);
        o.keepalive_ms = Some(20);
        let report = run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        let ids: Vec<u16> = sent_data(&air)
            .iter()
            .filter_map(|(_, payload)| echo_id(payload))
            .collect();
        assert!(
            ids.contains(&KEEPALIVE_ECHO_ID),
            "keepalive not sent: {ids:?}"
        );
        assert!(report.pacing.is_some(), "pacing was not used");

        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 200_000);
        o.pace = Some(8);
        run(&mut air, None, &o, || clock.now(), |_| {}).unwrap();
        assert!(
            !sent_data(&air)
                .iter()
                .any(|(_, payload)| echo_id(payload) == Some(KEEPALIVE_ECHO_ID)),
            "keepalive was sent while off"
        );
    }

    #[test]
    fn a_keepalive_reply_is_not_delivered_to_the_host() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let own = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let mut req = Ipv6Packet::echo_request(own, peer, KEEPALIVE_ECHO_ID, 0, b"ka");
        let (src, dst) = req.addrs().unwrap();
        req.data[8..24].copy_from_slice(&dst.octets());
        req.data[24..40].copy_from_slice(&src.octets());
        req.data[40] = 129;
        let data = frame::data_frame(peer, own, 0x11, 1, &req.data);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        air.datagrams.push_back(stamped(10_100_000, &data));
        let mut host = FakeHost::default();
        let mut clock = StepClock::new(1_000);
        let o = opts(Some("test"), true, 100_000);
        run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();
        assert!(host.delivered.is_empty(), "{:?}", host.delivered);
    }

    fn packet(to: MacAddr, id: u8) -> Ipv6Packet {
        let mut data = vec![0x60; 40];
        data[0] = id;
        Ipv6Packet {
            dst: to,
            src: MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            data,
        }
    }

    #[test]
    fn pacing_preserves_order_within_each_peer() {
        let a = MacAddr([0x02, 0xaa, 0, 0, 0, 0xa1]);
        let b = MacAddr([0x02, 0xbb, 0, 0, 0, 0xb2]);
        let mut air = FakeAir::default();
        air.datagrams
            .push_back(stamped(10_000_000, &peer_frame_from(a)));
        air.datagrams
            .push_back(stamped(10_100_000, &peer_frame_from(b)));
        let mut host = FakeHost {
            after_peer_up: true,
            packets: VecDeque::new(),
            ..FakeHost::default()
        };
        // Interleaved so a global FIFO would still pass, while a pacer that
        // sent a later frame for a peer early would not.
        for id in 0..12 {
            host.packets.push_back(packet(a, id));
            host.packets.push_back(packet(b, 100 + id));
        }
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 2_000_000);
        o.pace = Some(2);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        let p = report.pacing.expect("pacing was enabled");
        assert!(p.deferred_budget > 0, "the budget never deferred a frame");
        let mut by_peer: BTreeMap<[u8; 6], Vec<u8>> = BTreeMap::new();
        for (dst, payload) in sent_data(&air) {
            by_peer.entry(dst.0).or_default().push(payload[0]);
        }
        let ids_a = by_peer.get(&a.0).expect("no data for A");
        let ids_b = by_peer.get(&b.0).expect("no data for B");
        assert!(ids_a.windows(2).all(|w| w[0] < w[1]), "{ids_a:?}");
        assert!(ids_b.windows(2).all(|w| w[0] < w[1]), "{ids_b:?}");
        assert_eq!(ids_a.len(), 12);
        assert_eq!(ids_b.len(), 12);
    }

    #[test]
    fn pacing_bounds_bulk_data_and_lets_action_frames_through() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut host = FakeHost {
            flood: Some(packet(peer, 1)),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 300_000);
        o.pace = Some(1);
        // Without read-side backpressure the flood fills the queue.
        o.pace_backpressure = false;
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        let p = report.pacing.expect("pacing was enabled");
        assert!(p.deferred_budget > 0, "budget never deferred");
        assert!(p.queued > p.sent, "the budget did not bound submissions");
        // The host flood outruns both the budget and the bounded queue.
        assert!(p.dropped_queue_full > 0, "queue never filled: {p:?}");
        assert!(p.max_occupancy <= crate::pacer::PACER_QUEUE_MAX);
        assert!(
            air.sent.iter().any(|f| kind(f) == "psf"),
            "no PSF in {} sends",
            air.sent.len()
        );
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
        // One frame per 16 TU window over 300 ms is about 18, not hundreds.
        assert!(p.sent < 40, "{} data frames sent with budget 1", p.sent);
    }

    #[test]
    fn paced_saturation_with_backpressure_drops_nothing_and_pauses_reads() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut host = FakeHost {
            flood: Some(packet(peer, 1)),
            // A readable TAP: if it stayed in the poll while paused the
            // loop would wake on it forever.
            fd: Some(7),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 300_000);
        o.pace = Some(1);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        let p = report.pacing.expect("pacing was enabled");
        assert_eq!(p.dropped_queue_full, 0, "userspace drops: {p:?}");
        assert_eq!(p.max_occupancy, p.high_watermark, "{p:?}");
        assert!(p.paused_read_us > 0, "reads never paused: {p:?}");
        assert_eq!(p.read_pause_entries, 1, "watermark flapped: {p:?}");
        // The TAP was left out of the poll while paused, so the kernel
        // holds the rest instead of userspace reading and dropping them.
        assert!(
            air.host_fds.iter().any(Option::is_none),
            "the paused TAP was still polled: {:?}",
            air.host_fds
        );
        // One burst fills the queue to the high watermark, and the budget
        // drains it only slowly; it never refills much.
        assert!(report.outbound < 200, "{} packets read", report.outbound);
        // Management frames keep their absolute priority while paused.
        assert!(
            air.sent.iter().any(|f| kind(f) == "psf"),
            "no PSF in {} sends",
            air.sent.len()
        );
        assert!(air.sent.iter().any(|f| kind(f) == "mif"));
    }

    #[test]
    fn a_transient_data_error_is_retried_and_not_a_session_failure() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        // The first data submission is refused as a full queue; the retry
        // succeeds.
        air.data_errors.push_back(105); // ENOBUFS
        let mut host = FakeHost {
            after_peer_up: true,
            packets: VecDeque::from([packet(peer, 1)]),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 500_000);
        o.pace = Some(4);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        let p = report.pacing.expect("pacing was enabled");
        assert_eq!(p.retried, 1);
        assert_eq!(p.sent, 1);
        assert_eq!(p.dropped_permanent, 0);
        assert_eq!(report.tx_transient.values().sum::<u32>(), 1);
        assert_eq!(report.tx_errors_total(), 0);
        assert!(report.tx_failure().is_none());
    }

    #[test]
    fn paced_data_still_goes_with_deferred_timer_actions() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        let mut host = FakeHost {
            after_peer_up: true,
            packets: VecDeque::from([packet(peer, 1)]),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 500_000);
        o.pace = Some(8);
        o.defer_timer_tx = true;
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();
        let p = report.pacing.expect("pacing was enabled");
        assert_eq!(p.sent, 1, "the paced frame never left: {p:?}");
    }

    #[test]
    fn a_permanent_data_error_drops_the_frame_and_counts_it() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        air.data_errors.push_back(22); // EINVAL
        let mut host = FakeHost {
            after_peer_up: true,
            packets: VecDeque::from([packet(peer, 1)]),
            ..FakeHost::default()
        };
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 500_000);
        o.pace = Some(4);
        let report = run(&mut air, Some(&mut host), &o, || clock.now(), |_| {}).unwrap();

        let p = report.pacing.expect("pacing was enabled");
        assert_eq!(p.retried, 0);
        assert_eq!(p.dropped_permanent, 1);
        assert_eq!(p.sent, 0);
        assert_eq!(report.tx_errors_total(), 1);
    }

    #[test]
    fn an_icmp_trace_records_the_receive_deliver_and_reply_stages() {
        let peer = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        let own = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let req = Ipv6Packet::echo_request(peer, MacAddr(own), 0x1234, 5, b"hello");
        let data = frame::data_frame(peer, MacAddr(own), 0x11, 1, &req.data);
        let mut air = FakeAir::default();
        air.datagrams.push_back(stamped(10_000_000, &peer_frame()));
        air.datagrams.push_back(stamped(10_100_000, &data));
        // The kernel's reply to the request, read back from the TAP.
        let mut reply = req.clone();
        let (s, d) = reply.addrs().unwrap();
        reply.data[8..24].copy_from_slice(&d.octets());
        reply.data[24..40].copy_from_slice(&s.octets());
        reply.data[40] = 129;
        let mut host = FakeHost {
            packets: VecDeque::from([Ipv6Packet {
                dst: peer,
                src: MacAddr(own),
                data: reply.data,
            }]),
            ..FakeHost::default()
        };
        let path = std::env::temp_dir().join(format!(
            "awdl-session-trace-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut trace = Trace::open(path.to_str().unwrap()).unwrap();
        let mut clock = StepClock::new(1_000);
        let mut o = opts(Some("test"), true, 500_000);
        o.pace = Some(8);
        run_traced(
            &mut air,
            Some(&mut host),
            &o,
            Some(&mut trace),
            || clock.now(),
            |_| {},
        )
        .unwrap();
        drop(trace);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert!(text.contains("ev=start"), "{text}");
        // The Mac's request: received, then delivered to the TAP.
        assert!(text.contains("ev=rx t=") && text.contains("k=req d=in id=4660 seq=5"));
        assert!(text.contains("ev=deliver t=") && text.contains("k=req d=in id=4660 seq=5"));
        assert!(text.contains(" r="), "{text}");
        // The reply: read from the TAP, decided, then submitted.
        assert!(text.contains("ev=tap_read t=") && text.contains("k=rep d=out id=4660 seq=5"));
        assert!(
            text.contains("ev=tx t=") && text.contains("path=pace"),
            "{text}"
        );
        assert!(
            text.contains("ev=sub t=") && text.contains("ok=1"),
            "{text}"
        );
        assert!(text.contains("ev=end t="), "{text}");
        assert!(text.contains("keepalive=off"), "{text}");
    }
}
