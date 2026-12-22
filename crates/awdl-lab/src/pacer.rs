//! Userspace pacing, fairness and read-side backpressure for the node's
//! data frames.
//!
//! A successful `sendmsg` on the AF_PACKET monitor socket only means the
//! kernel driver queued the frame: the helper workqueue and the firmware
//! ring are deeper than userspace can see, and both drop silently
//! (`research/tx-pacing.md`). The node's data path has no completion
//! feedback, so the only safe control is to hand the radio a bounded amount
//! of bulk traffic per AWDL availability window and let action frames
//! bypass it.
//!
//! A [`Pacer`] is a bounded queue of data frames with these gates:
//!
//! - the node's availability gate (`send_wait`, passed in as a closure),
//!   the same one the held-frame path uses, plus a check that the frame's
//!   estimated airtime still fits before the slot's tail guard;
//! - a token budget per 16 TU availability window, either counted in
//!   frames or charged as estimated airtime (see [`airtime_us`]); credit is
//!   capped at one window (no saved-up burst beyond that);
//! - per-peer round-robin, so one peer cannot monopolise the budget;
//! - a retry backoff for transient submission errors.
//!
//! Frames are kept per peer in FIFO order and only a peer's head frame is
//! considered, so the peer never sees them reordered. Peers are independent:
//! a closed slot for one does not block another, and they are served in
//! round-robin order rather than by queue position.
//!
//! The pacer also owns the read-side watermark. When the queue is at or
//! above the high watermark the session stops reading the TAP (packets then
//! wait in the kernel's qdisc/socket, which is what makes TCP slow down);
//! it resumes only at or below the low watermark, so a busy moment does not
//! flap the read path. Action and management frames never enter this queue
//! and keep absolute priority.
//!
//! The timestamps are refreshed at the processing boundaries: `at` is when
//! the node decided on the frame and never changes, while `ready_us` is
//! recomputed from the current host time whenever the slot is closed. A
//! frame deliberately waiting for a future window is therefore not counted
//! as late; only a frame submitted after its decision time by more than the
//! unicast guard is (`sent_late`).

use std::collections::VecDeque;
use std::io;

use owly_awdl::sync::{AW_PERIOD_TU, UNICAST_GUARD_US};
use owly_awdl::{Frame, MacAddr, TU, Time, TxRate};

/// Default bulk-data budget: data frames per 16 TU availability window.
/// 12 per 16.4 ms is about 730 frames/s. The Phase 7 hardware matrix
/// (4/8/12/16, off, legacy; `research/evidence/pocof3-phase7-pacing-2026-12-10.md`)
/// found 12 the knee: Mac->phone 10 MiB 7.6 -> 11.1 Mbit/s from 8 with
/// kernel `busy` 158 -> 76, while 16 gained 15% more for 3.5x the `busy`.
pub const DEFAULT_DATA_BUDGET: u32 = 12;
/// One AWDL availability window (16 TU).
pub const PACE_WINDOW_US: u64 = AW_PERIOD_TU as u64 * TU;
/// Data frames the pacer may hold. The kernel's own TX queue is 64 deep;
/// a longer userspace queue would only add latency to frames TCP will
/// retransmit anyway.
pub const PACER_QUEUE_MAX: usize = 64;
/// A queued data frame older than this is stale (TCP retransmits it).
pub const PACER_TTL_US: u64 = 1_000_000;
/// Transient retries per frame before the frame is dropped.
pub const PACER_MAX_RETRIES: u32 = 8;
/// First retry delay; doubled on each further attempt.
const RETRY_MIN_US: u64 = 1_000;
/// Upper bound on the retry delay, so a frame is not parked for its TTL.
const RETRY_MAX_US: u64 = 16_000;
/// Default slack kept before the end of the availability window so a frame's
/// estimated airtime (plus ACK and backoff) does not run into the guard.
/// This is an estimate, not a measurement of the peer's actual window.
pub const TAIL_GUARD_US: u64 = TU;
/// Rough fixed over-the-air cost of a frame: preamble/PLCP, SIFS, ACK and
/// backoff. A documented estimate (see [`airtime_us`]), not a measurement.
pub const PHY_OVERHEAD_US: u64 = 64;
/// Occupancy histogram buckets, in frames: 0, 1-8, 9-16, 17-32, 33-48, 49+.
pub const OCC_BUCKETS: usize = 6;
/// How often the lagging `tx_errors` congestion signal is sampled.
pub const CONGESTION_SAMPLE_US: u64 = 100_000;

/// Pacing limits, all bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Data frames per availability window (at least 1), or microseconds of
    /// estimated airtime per window when `airtime` is set.
    pub budget: u32,
    /// Charge the budget in estimated airtime rather than frames.
    pub airtime: bool,
    /// Frames the queue may hold (at least 1).
    pub queue_max: usize,
    /// Occupancy at which reading the TAP pauses; 0 derives 3/4 of
    /// `queue_max`.
    pub high_watermark: usize,
    /// Occupancy at which reading resumes; 0 derives 1/4 of `queue_max`.
    pub low_watermark: usize,
    /// Age at which a queued frame is dropped.
    pub ttl_us: u64,
    /// Transient retries before a frame is given up on.
    pub max_retries: u32,
    /// Stop reading the host link above the high watermark.
    pub backpressure: bool,
    /// Round-robin across peers (otherwise old queue-order service).
    pub fair: bool,
    /// Never start a frame that will not fit before the window's tail
    /// guard. Disabled in the legacy control mode.
    pub window_aware: bool,
    /// Slack kept before the window's end, µs.
    pub tail_guard_us: u64,
    /// Adapt the budget from the lagging sysfs `tx_errors` delta.
    pub aimd: bool,
}

impl Config {
    /// The defaults for a frame budget (clamped to a window's worth of
    /// microsecond slots).
    pub fn new(budget: u32) -> Config {
        Config {
            budget: budget.clamp(1, PACE_WINDOW_US as u32),
            airtime: false,
            queue_max: PACER_QUEUE_MAX,
            high_watermark: 0,
            low_watermark: 0,
            ttl_us: PACER_TTL_US,
            max_retries: PACER_MAX_RETRIES,
            backpressure: true,
            fair: true,
            window_aware: true,
            tail_guard_us: TAIL_GUARD_US,
            aimd: false,
        }
    }

    /// A budget in microseconds of estimated airtime per window.
    pub fn airtime(budget_us: u32) -> Config {
        Config {
            airtime: true,
            ..Config::new(budget_us)
        }
    }

    /// The old open-loop pacer: queue-order service, no read-side
    /// backpressure, no window-tail check and no AIMD. The A/B control.
    pub fn legacy(budget: u32) -> Config {
        Config {
            backpressure: false,
            fair: false,
            window_aware: false,
            tail_guard_us: 0,
            aimd: false,
            ..Config::new(budget)
        }
    }
}

/// What the pacer did over a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub budget: u32,
    pub budget_is_airtime: bool,
    pub window_us: u64,
    /// Frames accepted into the queue.
    pub queued: u64,
    /// Data frames whose submission returned `Ok`.
    pub sent: u64,
    /// Frames submitted more than the unicast guard after their decision.
    pub sent_late: u64,
    /// Frames that were due and slot-clear but had to wait for budget.
    pub deferred_budget: u64,
    /// Frames whose peer's availability window was closed.
    pub deferred_slot: u64,
    /// Frames deferred because their airtime would not fit before the
    /// window's tail guard.
    pub deferred_tail: u64,
    /// Transient submission errors that were retried.
    pub retried: u64,
    /// Accepted frames dropped because the queue was full.
    pub dropped_queue_full: u64,
    /// Queued frames dropped for age.
    pub dropped_expired: u64,
    /// Frames dropped on a permanent submission error.
    pub dropped_permanent: u64,
    /// Frames dropped after their retry allowance ran out.
    pub dropped_retries: u64,
    /// Frames dropped because the node no longer knows their peer.
    pub dropped_no_peer: u64,
    /// Largest occupancy seen.
    pub max_occupancy: usize,
    /// Frames still queued at the end.
    pub queued_now: usize,
    /// Effective high/low watermarks actually used.
    pub high_watermark: usize,
    pub low_watermark: usize,
    /// Host time spent with the TAP read path paused, and how many times it
    /// paused.
    pub paused_read_us: u64,
    pub read_pause_entries: u64,
    /// Time-weighted occupancy histogram, one bucket per [`OCC_BUCKETS`].
    pub occupancy_us: [u64; OCC_BUCKETS],
    /// Lagging `tx_errors` samples and the AIMD moves they caused.
    pub congestion_samples: u64,
    pub aimd_increases: u64,
    pub aimd_decreases: u64,
}

impl Default for Snapshot {
    fn default() -> Snapshot {
        Snapshot {
            budget: 0,
            budget_is_airtime: false,
            window_us: PACE_WINDOW_US,
            queued: 0,
            sent: 0,
            sent_late: 0,
            deferred_budget: 0,
            deferred_slot: 0,
            deferred_tail: 0,
            retried: 0,
            dropped_queue_full: 0,
            dropped_expired: 0,
            dropped_permanent: 0,
            dropped_retries: 0,
            dropped_no_peer: 0,
            max_occupancy: 0,
            queued_now: 0,
            high_watermark: 0,
            low_watermark: 0,
            paused_read_us: 0,
            read_pause_entries: 0,
            occupancy_us: [0; OCC_BUCKETS],
            congestion_samples: 0,
            aimd_increases: 0,
            aimd_decreases: 0,
        }
    }
}

/// What became of a failed submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Transient: the frame is back in the queue with a backoff.
    Retried,
    /// Permanent, or the retry allowance ran out: the frame is gone.
    Dropped,
}

/// One data frame waiting to go.
#[derive(Debug)]
pub struct Queued {
    frame: Frame,
    /// When the node decided on the frame (`Action::Transmit::at`).
    at: Time,
    /// Earliest host µs this frame may be submitted.
    ready_us: u64,
    /// Attempts already made.
    attempts: u32,
    /// Earliest host µs of the next attempt after a transient error.
    retry_at_us: u64,
}

impl Queued {
    /// The frame's bytes, for the radio.
    pub fn bytes(&self) -> &[u8] {
        &self.frame.bytes
    }

    /// When the node decided on the frame.
    pub fn at(&self) -> Time {
        self.at
    }
}

/// A bounded, budgeted queue of data frames (see the module docs).
#[derive(Debug)]
pub struct Pacer {
    cfg: Config,
    q: VecDeque<Queued>,
    /// Microseconds of airtime credit; one window holds `budget` frames (or
    /// `budget` microseconds in airtime mode).
    credit_us: u64,
    /// Host µs of the last credit refill.
    last_us: u64,
    /// Frame-mode cost of one frame, `PACE_WINDOW_US / budget`.
    cost_us: u64,
    /// The configured budget and the AIMD-adjusted one.
    base_budget: u32,
    budget: u32,
    /// Next peer position for round-robin: the last peer served.
    rr_last: Option<MacAddr>,
    /// Effective watermarks.
    high: usize,
    low: usize,
    /// Read-side pause state.
    paused: bool,
    /// Last host µs the occupancy histogram was accumulated to.
    occ_last_us: u64,
    /// Do not try to send again before this host µs (tail of the window).
    tail_until_us: u64,
    st: Snapshot,
}

impl Pacer {
    /// A pacer that starts with one full window's credit.
    pub fn new(cfg: Config, now_us: u64) -> Pacer {
        assert!(cfg.budget > 0 && cfg.queue_max > 0 && cfg.ttl_us > 0);
        let high = if cfg.high_watermark == 0 {
            (cfg.queue_max * 3 / 4).max(1)
        } else {
            cfg.high_watermark.min(cfg.queue_max)
        };
        let low = if cfg.low_watermark == 0 {
            (cfg.queue_max / 4).min(high.saturating_sub(1))
        } else {
            cfg.low_watermark.min(high.saturating_sub(1))
        };
        let base_budget = cfg.budget;
        let airtime = cfg.airtime;
        Pacer {
            cfg,
            q: VecDeque::with_capacity(cfg.queue_max),
            credit_us: if airtime {
                u64::from(base_budget)
            } else {
                PACE_WINDOW_US
            },
            last_us: now_us,
            cost_us: (PACE_WINDOW_US / u64::from(base_budget)).max(1),
            base_budget,
            budget: base_budget,
            rr_last: None,
            high,
            low,
            paused: false,
            occ_last_us: now_us,
            tail_until_us: 0,
            st: Snapshot {
                budget: base_budget,
                budget_is_airtime: airtime,
                window_us: PACE_WINDOW_US,
                high_watermark: high,
                low_watermark: low,
                ..Snapshot::default()
            },
        }
    }

    /// The counters so far, with the current occupancy.
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            queued_now: self.q.len(),
            budget: self.budget,
            ..self.st
        }
    }

    /// Whether the AIMD congestion control is enabled.
    pub fn aimd(&self) -> bool {
        self.cfg.aimd
    }

    /// Whether reading the host link is currently paused.
    #[cfg(test)]
    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// Queues a data frame the node decided at `at`, with `slot_wait_us`
    /// until its peer's availability window. Returns false if a frame had
    /// to be dropped to make room (the oldest, to keep the head moving).
    pub fn enqueue(&mut self, frame: Frame, at: Time, slot_wait_us: u64, now_us: u64) -> bool {
        self.expire(now_us);
        let mut made_room = true;
        if self.q.len() >= self.cfg.queue_max {
            self.q.pop_front();
            self.st.dropped_queue_full += 1;
            made_room = false;
        }
        // A frame decided in the future is not sent before its time.
        let ready_us = now_us.saturating_add(slot_wait_us).max(at.0);
        self.q.push_back(Queued {
            frame,
            at,
            ready_us,
            attempts: 0,
            retry_at_us: 0,
        });
        self.st.queued += 1;
        self.st.max_occupancy = self.st.max_occupancy.max(self.q.len());
        made_room
    }

    /// Takes the next frame that may be submitted at `now_us`, charging the
    /// budget. `remaining_window_us` is how long the current on-channel
    /// window lasts (the node's next slot boundary); a frame whose estimated
    /// airtime plus the tail guard would not fit is deferred.
    ///
    /// `slot_wait` is the node's availability gate for a peer (`0` open,
    /// `Some(µs)` until it opens, `None` the peer is gone). `None` means
    /// nothing can go now; [`deadline`](Pacer::deadline) says when to look
    /// again.
    pub fn take<W>(
        &mut self,
        now_us: u64,
        remaining_window_us: u64,
        mut slot_wait: W,
    ) -> Option<Queued>
    where
        W: FnMut(MacAddr) -> Option<u64>,
    {
        self.expire(now_us);
        self.refill(now_us);
        self.purge_gone(&mut slot_wait);
        if self.q.is_empty() || now_us < self.tail_until_us {
            return None;
        }
        let peers = self.head_peers();
        let n = peers.len();
        if n == 0 {
            return None;
        }
        let start = if self.cfg.fair {
            match self.rr_last {
                Some(last) => peers.iter().position(|m| m.0 > last.0).unwrap_or(0),
                None => 0,
            }
        } else {
            0
        };
        for step in 0..n {
            let idx = (start + step) % n;
            let to = peers[idx];
            let Some(i) = self.head_index(to) else {
                continue;
            };
            match slot_wait(to) {
                None => {
                    self.q.remove(i);
                    self.st.dropped_no_peer += 1;
                    continue;
                }
                Some(wait) if wait > 0 => {
                    // Refresh the readiness at this boundary: the frame is
                    // waiting for a future window, not late.
                    self.q[i].ready_us = now_us.saturating_add(wait);
                    self.st.deferred_slot += 1;
                    continue;
                }
                Some(_) => {}
            }
            if self.q[i].retry_at_us > now_us || self.q[i].ready_us > now_us {
                continue;
            }
            let cost = self.cost_of(&self.q[i].frame);
            if self.cfg.window_aware
                && remaining_window_us < cost.saturating_add(self.cfg.tail_guard_us)
            {
                self.st.deferred_tail += 1;
                self.tail_until_us = now_us.saturating_add(remaining_window_us).max(now_us + 1);
                continue;
            }
            if self.credit_us < cost {
                self.st.deferred_budget += 1;
                continue;
            }
            self.credit_us -= cost;
            if self.cfg.fair {
                self.rr_last = Some(to);
            }
            self.tail_until_us = 0;
            return self.q.remove(i);
        }
        None
    }

    /// Records a successful submission.
    pub fn sent(&mut self, q: Queued, now_us: u64) {
        if now_us.saturating_sub(q.at.0) > UNICAST_GUARD_US {
            self.st.sent_late += 1;
        }
        self.st.sent += 1;
    }

    /// Records a failed submission: transient errors go back to the front
    /// of the queue behind a growing backoff, up to the retry allowance;
    /// anything else is dropped.
    pub fn failed(&mut self, mut q: Queued, err: &io::Error, now_us: u64) -> Outcome {
        q.attempts += 1;
        if transient(err) && q.attempts <= self.cfg.max_retries {
            self.st.retried += 1;
            let shift = (q.attempts - 1).min(4);
            let backoff = (RETRY_MIN_US << shift).min(RETRY_MAX_US);
            q.retry_at_us = now_us.saturating_add(backoff);
            self.q.push_front(q);
            return Outcome::Retried;
        }
        if transient(err) {
            self.st.dropped_retries += 1;
        } else {
            self.st.dropped_permanent += 1;
        }
        Outcome::Dropped
    }

    /// Drops frames older than the TTL.
    pub fn expire(&mut self, now_us: u64) {
        let ttl = self.cfg.ttl_us;
        let before = self.q.len();
        self.q.retain(|q| now_us.saturating_sub(q.at.0) <= ttl);
        self.st.dropped_expired += (before - self.q.len()) as u64;
    }

    /// When the queue next has work for [`take`](Pacer::take), host µs.
    /// The first frame per peer is enough: later frames wait behind it.
    pub fn deadline(&self, now_us: u64) -> Option<u64> {
        if self.q.is_empty() {
            return None;
        }
        let token_at = if self.credit_us >= self.min_cost() {
            now_us
        } else {
            now_us.saturating_add(self.min_cost() - self.credit_us)
        };
        let floor = if self.tail_until_us > now_us {
            self.tail_until_us
        } else {
            0
        };
        let mut seen: Vec<MacAddr> = Vec::new();
        let mut best: Option<u64> = None;
        for q in &self.q {
            if seen.contains(&q.frame.to) {
                continue;
            }
            seen.push(q.frame.to);
            let t = token_at.max(q.ready_us).max(q.retry_at_us).max(floor);
            best = Some(best.map_or(t, |b| b.min(t)));
        }
        best
    }

    /// Updates the read-side pause state and the time-weighted occupancy at
    /// `now_us`; returns whether the TAP read path should stay paused.
    ///
    /// Call once per loop pass. The transition is hysteretic: pause at the
    /// high watermark, resume only at or below the low one.
    pub fn observe(&mut self, now_us: u64) -> bool {
        self.accumulate(now_us);
        if !self.cfg.backpressure {
            if self.paused {
                self.paused = false;
            }
            return false;
        }
        if !self.paused && self.q.len() >= self.high {
            self.paused = true;
            self.st.read_pause_entries += 1;
        } else if self.paused && self.q.len() <= self.low {
            self.paused = false;
        }
        self.paused
    }

    /// Flushes the last histogram/pause interval at the end of a session.
    pub fn close(&mut self, now_us: u64) {
        self.accumulate(now_us);
    }

    /// Feeds one lagging `tx_errors` sample (the delta since the previous
    /// one) into an AIMD budget. This signal is a cumulative aggregate: it
    /// mixes firmware busy, nomem and submit failures, says nothing about a
    /// particular frame or peer, and arrives after the fact. It is only
    /// enabled behind `Config::aimd` (default off until measured).
    pub fn congestion_sample(&mut self, errors_delta: u64) {
        if !self.cfg.aimd {
            return;
        }
        self.st.congestion_samples += 1;
        let (min, max) = self.aimd_bounds();
        if errors_delta > 0 {
            let next = (u64::from(self.budget) * 3 / 4).max(u64::from(min));
            if next < u64::from(self.budget) {
                self.st.aimd_decreases += 1;
            }
            self.budget = next as u32;
        } else {
            let step = (self.base_budget / 8).max(1);
            let next = self.budget.saturating_add(step).min(max);
            if next > self.budget {
                self.st.aimd_increases += 1;
            }
            self.budget = next;
        }
        self.recompute_cost();
        self.st.budget = self.budget;
    }

    fn aimd_bounds(&self) -> (u32, u32) {
        let cap = if self.cfg.airtime {
            PACE_WINDOW_US as u32
        } else {
            1024
        };
        let min = (self.base_budget / 4).max(1);
        let max = self.base_budget.saturating_mul(2).min(cap).max(min);
        (min, max)
    }

    fn recompute_cost(&mut self) {
        self.cost_us = if self.cfg.airtime {
            0
        } else {
            (PACE_WINDOW_US / u64::from(self.budget)).max(1)
        };
        let cap = self.cap_us();
        self.credit_us = self.credit_us.min(cap);
    }

    fn cost_of(&self, frame: &Frame) -> u64 {
        if self.cfg.airtime {
            airtime_us(frame.bytes.len(), frame.rate)
        } else {
            self.cost_us
        }
    }

    fn min_cost(&self) -> u64 {
        if self.cfg.airtime {
            self.q
                .iter()
                .map(|q| airtime_us(q.frame.bytes.len(), q.frame.rate))
                .min()
                .unwrap_or(1)
        } else {
            self.cost_us
        }
    }

    fn cap_us(&self) -> u64 {
        if self.cfg.airtime {
            u64::from(self.budget)
        } else {
            PACE_WINDOW_US
        }
    }

    /// Distinct peers with a frame, in MAC order so round-robin does not
    /// depend on which peer's queue entry happened to be first.
    fn head_peers(&self) -> Vec<MacAddr> {
        let mut seen: Vec<MacAddr> = Vec::new();
        for q in &self.q {
            if !seen.contains(&q.frame.to) {
                seen.push(q.frame.to);
            }
        }
        seen.sort_by_key(|m| m.0);
        seen
    }

    /// The first queued frame for `to`, if any.
    fn head_index(&self, to: MacAddr) -> Option<usize> {
        self.q.iter().position(|q| q.frame.to == to)
    }

    /// Removes every head frame whose peer the node no longer knows.
    fn purge_gone<W>(&mut self, slot_wait: &mut W)
    where
        W: FnMut(MacAddr) -> Option<u64>,
    {
        let mut i = 0;
        while i < self.q.len() {
            if slot_wait(self.q[i].frame.to).is_none() {
                self.q.remove(i);
                self.st.dropped_no_peer += 1;
            } else {
                i += 1;
            }
        }
    }

    fn accumulate(&mut self, now_us: u64) {
        if now_us <= self.occ_last_us {
            return;
        }
        let dt = now_us - self.occ_last_us;
        self.st.occupancy_us[occupancy_bucket(self.q.len())] += dt;
        if self.paused {
            self.st.paused_read_us += dt;
        }
        self.occ_last_us = now_us;
    }

    fn refill(&mut self, now_us: u64) {
        let elapsed = now_us.saturating_sub(self.last_us);
        if now_us > self.last_us {
            self.last_us = now_us;
        }
        let cap = self.cap_us();
        self.credit_us = self.credit_us.saturating_add(elapsed).min(cap);
    }
}

/// Occupancy histogram bucket for `len` frames.
pub fn occupancy_bucket(len: usize) -> usize {
    match len {
        0 => 0,
        1..=8 => 1,
        9..=16 => 2,
        17..=32 => 3,
        33..=48 => 4,
        _ => 5,
    }
}

/// Estimated over-the-air microseconds for a frame of `len` bytes at
/// `rate`: payload bits at the PHY rate plus [`PHY_OVERHEAD_US`].
///
/// This is an estimate. The frame's actual airtime depends on the driver's
/// radiotap preamble, retries, aggregation, the peer's ACK and channel
/// conditions, none of which userspace measures. The radiotap TX path does
/// not even carry a rate field here (`monitor.rs` writes an empty header),
/// so the rate is the one the node put in `Frame::rate`. It is useful for
/// comparing frame sizes and for keeping a frame from starting just before
/// a window closes, not for exact in-flight accounting.
pub fn airtime_us(len: usize, rate: TxRate) -> u64 {
    let bits = (len as u64).saturating_add(4) * 8; // + FCS
    let bps = rate_bits_per_s(rate).max(1);
    // Round up: a fraction of a microsecond still occupies the air.
    let payload_us = bits.saturating_mul(1_000_000).div_ceil(bps);
    payload_us.saturating_add(PHY_OVERHEAD_US)
}

/// The PHY rate in bits/s for a [`TxRate`].
///
/// HT rates are the 20 MHz, one-spatial-stream MCS table for MCS 0-7 and
/// two streams for MCS 8-15, with optional short guard interval.
fn rate_bits_per_s(rate: TxRate) -> u64 {
    match rate {
        // Legacy rates are in units of 500 kbit/s (radiotap's encoding).
        TxRate::Legacy(r) => u64::from(r) * 500_000,
        TxRate::Ht { mcs, sgi } => {
            // 100 kbit/s units, long GI / short GI, one stream.
            const LGI: [u64; 8] = [65, 130, 195, 260, 390, 520, 585, 650];
            const SGI: [u64; 8] = [72, 144, 217, 289, 433, 578, 650, 722];
            let (table, streams) = if sgi {
                (&SGI, 1 + u64::from(mcs >= 8))
            } else {
                (&LGI, 1 + u64::from(mcs >= 8))
            };
            table[usize::from(mcs % 8)] * 100_000 * streams
        }
    }
}

/// Whether a submission error is congestion (retry) or a broken path.
///
/// Linux errno values, as this transport only runs on Linux/Android: EIO is
/// what the helper's submit failure becomes, and the rest are the queue-full
/// family. A plain `io::ErrorKind` check catches test-made errors with no
/// raw code.
pub fn transient(err: &io::Error) -> bool {
    const EINTR: i32 = 4;
    const EIO: i32 = 5;
    const EAGAIN: i32 = 11; // EWOULDBLOCK is the same on Linux
    const ENOMEM: i32 = 12;
    const EBUSY: i32 = 16;
    const ENOBUFS: i32 = 105;
    const ETIMEDOUT: i32 = 110;
    match err.raw_os_error() {
        Some(e) => matches!(
            e,
            EINTR | EIO | EAGAIN | ENOMEM | EBUSY | ENOBUFS | ETIMEDOUT
        ),
        None => matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(id: u8, to: MacAddr) -> Frame {
        Frame {
            bytes: vec![0x08, id],
            to,
            rate: TxRate::BASIC,
            no_ack: false,
        }
    }

    fn sized(id: u8, to: MacAddr, len: usize, rate: TxRate) -> Frame {
        let mut bytes = vec![0x08, id];
        bytes.resize(len, 0);
        Frame {
            bytes,
            to,
            rate,
            no_ack: false,
        }
    }

    const A: MacAddr = MacAddr([0x02, 0xaa, 0, 0, 0, 0x01]);
    const B: MacAddr = MacAddr([0x02, 0xbb, 0, 0, 0, 0x02]);
    const C: MacAddr = MacAddr([0x02, 0xcc, 0, 0, 0, 0x03]);

    #[test]
    fn budget_is_per_window_with_no_saved_burst_beyond_one() {
        let mut p = Pacer::new(Config::new(2), 0);
        for id in 0..6 {
            p.enqueue(frame(id, A), Time(0), 0, 0);
        }
        // Two fit in the opening window, the third has to wait.
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_some());
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_some());
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_none());
        assert_eq!(p.snapshot().deferred_budget, 1);
        // A quarter of a window later still no token.
        assert!(p.take(PACE_WINDOW_US / 4, u64::MAX, |_| Some(0)).is_none());
        let due = p.deadline(PACE_WINDOW_US / 4).unwrap();
        assert_eq!(due, PACE_WINDOW_US / 2);
        assert!(p.take(due, u64::MAX, |_| Some(0)).is_some());
        // Credit is capped at one window: 10 idle windows still give two.
        assert!(p.take(20 * PACE_WINDOW_US, u64::MAX, |_| Some(0)).is_some());
        assert!(p.take(20 * PACE_WINDOW_US, u64::MAX, |_| Some(0)).is_some());
        assert!(p.take(20 * PACE_WINDOW_US, u64::MAX, |_| Some(0)).is_none());
    }

    #[test]
    fn per_peer_order_survives_a_closed_slot() {
        let mut p = Pacer::new(Config::new(8), 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        p.enqueue(frame(2, A), Time(0), 0, 0);
        p.enqueue(frame(11, B), Time(0), 0, 0);
        // Block A only; B still goes, and A's frames stay in order.
        let closed = |to: MacAddr| if to == A { Some(5_000) } else { Some(0) };
        let b = p.take(0, u64::MAX, closed).expect("B is open");
        assert_eq!(b.bytes()[1], 11);
        assert_eq!(p.snapshot().deferred_slot, 1);
        assert!(p.take(0, u64::MAX, closed).is_none());
        assert_eq!(p.snapshot().queued_now, 2);
        p.take(0, u64::MAX, closed);
        let first = p.take(5_000, u64::MAX, |_| Some(0)).expect("A is open now");
        assert_eq!(first.bytes()[1], 1);
        let second = p.take(5_000, u64::MAX, |_| Some(0)).expect("A is open now");
        assert_eq!(second.bytes()[1], 2);
    }

    #[test]
    fn round_robin_serves_each_peer_before_a_peer_is_served_twice() {
        let mut p = Pacer::new(Config::new(16), 0);
        for id in 0..8 {
            p.enqueue(frame(id, A), Time(0), 0, 0);
        }
        p.enqueue(frame(100, B), Time(0), 0, 0);
        p.enqueue(frame(200, C), Time(0), 0, 0);
        let mut order = Vec::new();
        for _ in 0..3 {
            order.push(p.take(0, u64::MAX, |_| Some(0)).unwrap().bytes()[1]);
        }
        assert_eq!(order, vec![0, 100, 200], "not round-robin: {order:?}");
        // A's later frames wait behind its head, so A is next again only
        // after every served peer has had its turn.
        assert_eq!(p.take(0, u64::MAX, |_| Some(0)).unwrap().bytes()[1], 1);
    }

    #[test]
    fn legacy_mode_keeps_queue_order() {
        let mut cfg = Config::legacy(16);
        cfg.queue_max = 8;
        let mut p = Pacer::new(cfg, 0);
        for id in 0..4 {
            p.enqueue(frame(id, A), Time(0), 0, 0);
        }
        p.enqueue(frame(100, B), Time(0), 0, 0);
        let order: Vec<u8> = (0..5)
            .map(|_| p.take(0, u64::MAX, |_| Some(0)).unwrap().bytes()[1])
            .collect();
        assert_eq!(
            order,
            vec![0, 1, 2, 3, 100],
            "legacy order changed: {order:?}"
        );
        // No read-side pause in the legacy control.
        for _ in 0..8 {
            p.enqueue(frame(9, A), Time(0), 0, 0);
        }
        assert!(!p.observe(1_000));
    }

    #[test]
    fn queue_full_drops_the_oldest_and_is_counted() {
        let mut cfg = Config::new(4);
        cfg.queue_max = 2;
        let mut p = Pacer::new(cfg, 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        p.enqueue(frame(2, A), Time(0), 0, 0);
        assert_eq!(p.snapshot().max_occupancy, 2);
        assert!(!p.enqueue(frame(3, A), Time(0), 0, 0));
        let s = p.snapshot();
        assert_eq!(s.dropped_queue_full, 1);
        assert_eq!(s.queued_now, 2);
        // The oldest went; the two newest remain (same peer order).
        let first = p.take(0, u64::MAX, |_| Some(0)).unwrap();
        assert_eq!(first.bytes()[1], 2);
    }

    #[test]
    fn expiry_drops_a_stale_frame() {
        let mut cfg = Config::new(4);
        cfg.ttl_us = 100_000;
        let mut p = Pacer::new(cfg, 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        p.enqueue(frame(2, A), Time(99_000), 0, 0);
        p.expire(150_000);
        let s = p.snapshot();
        assert_eq!(s.dropped_expired, 1);
        assert_eq!(s.queued_now, 1);
        let q = p.take(150_000, u64::MAX, |_| Some(0)).unwrap();
        assert_eq!(q.bytes()[1], 2);
    }

    #[test]
    fn transient_errors_retry_with_backoff_and_permanent_ones_drop() {
        let mut p = Pacer::new(Config::new(8), 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        let q = p.take(0, u64::MAX, |_| Some(0)).unwrap();
        let busy = io::Error::from_raw_os_error(105); // ENOBUFS
        assert_eq!(p.failed(q, &busy, 0), Outcome::Retried);
        assert_eq!(p.snapshot().retried, 1);
        // Backoff: not before 1 ms, open at 1 ms.
        assert!(p.take(500, u64::MAX, |_| Some(0)).is_none());
        assert_eq!(p.deadline(500), Some(1_000));
        let q = p.take(1_000, u64::MAX, |_| Some(0)).expect("retry is due");
        let invalid = io::Error::from_raw_os_error(22); // EINVAL
        assert_eq!(p.failed(q, &invalid, 1_000), Outcome::Dropped);
        let s = p.snapshot();
        assert_eq!(s.dropped_permanent, 1);
        assert_eq!(s.queued_now, 0);
    }

    #[test]
    fn retries_are_bounded() {
        let mut cfg = Config::new(8);
        cfg.max_retries = 2;
        let mut p = Pacer::new(cfg, 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        let busy = io::Error::from_raw_os_error(11); // EAGAIN
        let mut now = 0;
        for _ in 0..2 {
            let q = p.take(now, u64::MAX, |_| Some(0)).expect("due");
            assert_eq!(p.failed(q, &busy, now), Outcome::Retried);
            now += RETRY_MAX_US;
        }
        let q = p.take(now, u64::MAX, |_| Some(0)).expect("due");
        assert_eq!(p.failed(q, &busy, now), Outcome::Dropped);
        let s = p.snapshot();
        assert_eq!(s.retried, 2);
        assert_eq!(s.dropped_retries, 1);
        assert_eq!(s.queued_now, 0);
    }

    #[test]
    fn a_gone_peer_is_dropped_and_a_future_frame_is_not_early() {
        let mut p = Pacer::new(Config::new(8), 0);
        p.enqueue(frame(1, A), Time(0), 0, 0);
        p.enqueue(frame(2, B), Time(10_000), 0, 0);
        let only_a_gone = |to: MacAddr| if to == A { None } else { Some(0) };
        assert!(p.take(0, u64::MAX, only_a_gone).is_none());
        assert_eq!(p.snapshot().dropped_no_peer, 1);
        // B's decision is still in the future: not sent, not late.
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_none());
        assert_eq!(p.snapshot().deferred_slot, 0);
        let q = p.take(10_000, u64::MAX, |_| Some(0)).unwrap();
        p.sent(q, 10_000);
        let s = p.snapshot();
        assert_eq!(s.sent, 1);
        assert_eq!(s.sent_late, 0);
    }

    #[test]
    fn classification_covers_congestion_and_permanent_errors() {
        for e in [4, 5, 11, 12, 16, 105, 110] {
            assert!(transient(&io::Error::from_raw_os_error(e)), "errno {e}");
        }
        for e in [1, 2, 9, 19, 22, 90, 95, 100] {
            assert!(!transient(&io::Error::from_raw_os_error(e)), "errno {e}");
        }
        assert!(transient(&io::Error::from(io::ErrorKind::WouldBlock)));
    }

    #[test]
    fn watermark_hysteresis_pauses_high_and_resumes_low() {
        let mut cfg = Config::new(16);
        cfg.queue_max = 8;
        cfg.high_watermark = 4;
        cfg.low_watermark = 2;
        let mut p = Pacer::new(cfg, 0);
        for id in 0..3 {
            p.enqueue(frame(id, A), Time(0), 0, 0);
        }
        assert!(!p.observe(0), "paused below the high watermark");
        p.enqueue(frame(3, A), Time(0), 0, 0);
        assert!(p.observe(1_000), "not paused at high: {:?}", p.snapshot());
        let s = p.snapshot();
        assert_eq!(s.read_pause_entries, 1);
        // Draining one frame stays paused (above low)...
        assert!(p.is_paused());
        assert!(p.take(2_000, u64::MAX, |_| Some(0)).is_some());
        assert!(p.observe(3_000));
        assert_eq!(p.snapshot().paused_read_us, 2_000);
        // ...and at the low watermark it resumes, once.
        assert!(p.take(3_000, u64::MAX, |_| Some(0)).is_some());
        assert!(p.take(3_000, u64::MAX, |_| Some(0)).is_some());
        assert!(!p.observe(4_000));
        assert!(!p.observe(5_000));
        let s = p.snapshot();
        assert_eq!(s.read_pause_entries, 1);
        assert_eq!(s.paused_read_us, 3_000);
    }

    #[test]
    fn occupancy_histogram_is_time_weighted() {
        let mut p = Pacer::new(Config::new(8), 0);
        p.observe(1_000); // empty for 1 ms
        p.enqueue(frame(1, A), Time(0), 0, 1_000);
        p.enqueue(frame(2, A), Time(0), 0, 1_000);
        p.observe(4_000); // 2 frames (bucket 1) for 3 ms
        p.close(4_000);
        let s = p.snapshot();
        assert_eq!(s.occupancy_us[0], 1_000);
        assert_eq!(s.occupancy_us[1], 3_000);
        assert_eq!(s.occupancy_us[2..], [0, 0, 0, 0]);
    }

    #[test]
    fn window_tail_defers_a_frame_that_would_not_fit() {
        let mut cfg = Config::new(8);
        cfg.tail_guard_us = 1_000;
        let mut p = Pacer::new(cfg, 0);
        p.enqueue(sized(1, A, 1500, TxRate::BASIC), Time(0), 0, 0);
        let cost = PACE_WINDOW_US / 8; // one frame-mode budget unit
        // Exactly enough room: it goes.
        let q = p.take(0, cost + 1_000, |_| Some(0)).expect("fits exactly");
        p.sent(q, 0);
        p.enqueue(sized(2, A, 1500, TxRate::BASIC), Time(0), 0, 0);
        // One microsecond short: wait for the next window, and no early
        // deadline (the loop must not spin in the tail).
        assert!(p.take(0, cost + 999, |_| Some(0)).is_none());
        assert_eq!(p.snapshot().deferred_tail, 1);
        assert_eq!(p.deadline(0), Some(cost + 999));
        assert!(p.take(100, u64::MAX, |_| Some(0)).is_none());
        // After the boundary the node's gate would have opened; the pacer
        // is willing again.
        assert!(p.take(cost + 999, u64::MAX, |_| Some(0)).is_some());
    }

    #[test]
    fn airtime_budget_charges_length_and_rate() {
        // Faster and shorter frames cost less estimated airtime.
        assert!(airtime_us(1500, TxRate::Legacy(108)) < airtime_us(1500, TxRate::BASIC));
        assert!(airtime_us(500, TxRate::BASIC) < airtime_us(1500, TxRate::BASIC));
        assert!(
            airtime_us(1500, TxRate::Ht { mcs: 7, sgi: true }) < airtime_us(1500, TxRate::BASIC)
        );

        let mut cfg = Config::airtime(2_000); // 2 ms per window
        cfg.tail_guard_us = 0;
        let mut p = Pacer::new(cfg, 0);
        let big = airtime_us(1500, TxRate::BASIC);
        p.enqueue(sized(1, A, 1500, TxRate::BASIC), Time(0), 0, 0);
        p.enqueue(sized(2, A, 1500, TxRate::BASIC), Time(0), 0, 0);
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_some());
        // The second would exceed the 2 ms airtime budget.
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_none());
        assert_eq!(p.snapshot().deferred_budget, 1);
        // A short frame for another peer still fits in the remaining
        // 2 ms - big; the big head for A stays deferred.
        p.enqueue(sized(3, B, 100, TxRate::BASIC), Time(0), 0, 0);
        assert!(p.take(0, u64::MAX, |_| Some(0)).is_some());
        assert!(big > 1_000);
    }

    #[test]
    fn aimd_is_bounded_and_moves_on_the_lagging_signal() {
        let mut cfg = Config::new(8);
        cfg.aimd = true;
        let mut p = Pacer::new(cfg, 0);
        assert!(p.aimd());
        let mut seen = Vec::new();
        for _ in 0..40 {
            p.congestion_sample(1);
            seen.push(p.snapshot().budget);
        }
        assert!(seen.iter().all(|b| (2..=8).contains(b)), "{seen:?}");
        assert_eq!(seen.last(), Some(&2));
        let low = p.snapshot().budget;
        // Clean intervals add one step (base/8) back up, capped at 16.
        for _ in 0..40 {
            p.congestion_sample(0);
        }
        let high = p.snapshot().budget;
        assert!(high <= 16 && high > low, "bounds: {high}");
        assert!(p.snapshot().aimd_decreases > 0);
        assert!(p.snapshot().aimd_increases > 0);
        // A disabled pacer ignores samples.
        let mut off = Pacer::new(Config::new(8), 0);
        off.congestion_sample(10);
        assert_eq!(off.snapshot().budget, 8);
        assert_eq!(off.snapshot().congestion_samples, 0);
    }
}
