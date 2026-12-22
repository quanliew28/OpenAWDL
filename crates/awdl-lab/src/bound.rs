//! Bounded buffers for a session that may run for half an hour: the sample
//! windows behind the percentiles, the hold queue for data frames the node
//! asked to send before their slot, and the monotonic time handed to the
//! node.
//!
//! A live session sees tens to hundreds of frames a second and can run for
//! as long as the operator leaves it. Raw per-frame `Vec`s grow without
//! bound; these types keep the memory fixed while still reporting the
//! whole-session count and extremes.

use std::collections::VecDeque;

use owly_awdl::{Frame, MacAddr, Time};

use crate::clock::percentiles;

/// Samples a [`SampleWindow`] keeps. At 10-100 frames/s a 30-minute session
/// sees 18k-180k samples; the window keeps the recent past, while `seen`
/// and the exact extremes cover everything.
pub const SAMPLE_WINDOW: usize = 4096;

/// A fixed window of the most recent samples, plus the exact count and
/// extremes over all samples.
#[derive(Debug, Clone)]
pub struct SampleWindow {
    cap: usize,
    samples: Vec<i64>,
    next: usize,
    seen: u64,
    max: i64,
    abs_max: i64,
}

impl Default for SampleWindow {
    fn default() -> SampleWindow {
        SampleWindow::new(SAMPLE_WINDOW)
    }
}

impl SampleWindow {
    pub fn new(cap: usize) -> SampleWindow {
        assert!(cap > 0);
        SampleWindow {
            cap,
            samples: Vec::with_capacity(cap),
            next: 0,
            seen: 0,
            max: i64::MIN,
            abs_max: 0,
        }
    }

    /// Adds a sample, evicting the oldest once the window is full.
    pub fn push(&mut self, x: i64) {
        if self.samples.len() < self.cap {
            self.samples.push(x);
        } else {
            self.samples[self.next] = x;
        }
        self.next = (self.next + 1) % self.cap;
        self.seen += 1;
        self.max = self.max.max(x);
        self.abs_max = self.abs_max.max(x.saturating_abs());
    }

    /// Samples observed over the whole session, including evicted ones.
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Samples currently held (at most the window size).
    pub fn sampled(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen == 0
    }

    /// Median, p95, p99 and maximum (`[i64; 4]`); the maximum is over the
    /// whole session, the rest over the window. Absolute values if `abs`.
    pub fn percentiles(&self, abs: bool) -> Option<[i64; 4]> {
        if self.seen == 0 {
            return None;
        }
        let mut v: Vec<i64> = self
            .samples
            .iter()
            .map(|&x| if abs { x.saturating_abs() } else { x })
            .collect();
        let mut p = percentiles(&mut v)?;
        p[3] = if abs { self.abs_max } else { self.max };
        Some(p)
    }
}

/// The longest a data frame may wait for its slot before it is stale.
pub const HELD_TTL_US: u64 = 1_000_000;

/// A bounded FIFO of data frames the node wanted sent before their slot,
/// each with the node time it was due. Overflow drops the oldest (the
/// newest is the most likely to still be useful), and [`expire`] drops
/// frames whose slot is more than the TTL in the past.
///
/// [`expire`]: HeldFrames::expire
pub struct HeldFrames {
    q: VecDeque<(Frame, Time)>,
    cap: usize,
    ttl_us: u64,
    dropped: u64,
}

impl HeldFrames {
    pub fn new(cap: usize, ttl_us: u64) -> HeldFrames {
        assert!(cap > 0);
        HeldFrames {
            q: VecDeque::with_capacity(cap),
            cap,
            ttl_us,
            dropped: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    /// The queued frames and the times they are due, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &(Frame, Time)> {
        self.q.iter()
    }

    /// Frames dropped by overflow or expiry.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Queues a frame due at `due`, evicting the oldest if full.
    pub fn push(&mut self, frame: Frame, due: Time) {
        if self.q.len() >= self.cap {
            self.q.pop_front();
            self.dropped += 1;
        }
        self.q.push_back((frame, due));
    }

    /// Drops frames due more than the TTL before `now`.
    pub fn expire(&mut self, now: Time) {
        let ttl = self.ttl_us;
        let before = self.q.len();
        self.q.retain(|(_, due)| now.since(*due) <= ttl);
        self.dropped += (before - self.q.len()) as u64;
    }

    /// Whether a frame for `to` is waiting: a later frame for that peer must
    /// queue behind it, or the peer sees them out of order.
    pub fn holds(&self, to: MacAddr) -> bool {
        self.q.iter().any(|(f, _)| f.to == to)
    }

    /// Keeps the frames for which `f` returns true.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&Frame, Time) -> bool,
    {
        self.q.retain(|(frame, due)| f(frame, *due));
    }
}

/// The time handed to the node, made non-decreasing. A frame without a
/// radio timestamp is fed its arrival time; a radio-timed frame read after
/// it can map to an earlier time, and the node must not see its clock go
/// backwards. Such a frame is clamped to the last time and counted.
#[derive(Debug, Clone, Copy)]
pub struct NodeClock {
    last: u64,
    clamped: u64,
}

impl NodeClock {
    pub fn new(t0: u64) -> NodeClock {
        NodeClock {
            last: t0,
            clamped: 0,
        }
    }

    /// The last time handed to the node, never earlier than the previous.
    pub fn next(&mut self, t: u64) -> u64 {
        if t < self.last {
            self.clamped += 1;
            self.last
        } else {
            self.last = t;
            t
        }
    }

    /// How many inputs were clamped.
    pub fn clamped(&self) -> u64 {
        self.clamped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owly_awdl::{MacAddr, TxRate};

    #[test]
    fn sample_window_is_bounded_and_keeps_exact_extremes() {
        let mut w = SampleWindow::new(4);
        for i in 0..10 {
            w.push(i);
        }
        assert_eq!(w.seen(), 10);
        assert_eq!(w.sampled(), 4);
        assert_eq!(w.percentiles(false).unwrap()[3], 9);
        // The window holds the last four samples: 6, 7, 8, 9.
        let mut v: Vec<i64> = (6..=9).collect();
        assert_eq!(w.percentiles(false), percentiles(&mut v));
        // A big early sample is gone from the window but not from max.
        w.push(100);
        assert_eq!(w.percentiles(false).unwrap()[3], 100);
        assert_eq!(w.percentiles(true).unwrap()[3], 100);
        assert_eq!(w.sampled(), 4);
    }

    #[test]
    fn sample_window_tracks_absolute_maximum() {
        let mut w = SampleWindow::default();
        w.push(-5);
        w.push(2);
        assert_eq!(w.percentiles(false).unwrap(), [2, 2, 2, 2]);
        assert_eq!(w.percentiles(true).unwrap()[3], 5);
        assert_eq!(w.seen(), 2);
        assert!(!w.is_empty());
        assert!(SampleWindow::default().percentiles(true).is_none());
    }

    fn frame(i: u8) -> Frame {
        Frame {
            bytes: vec![i, 0],
            to: MacAddr([0xaa; 6]),
            rate: TxRate::BASIC,
            no_ack: true,
        }
    }

    #[test]
    fn held_frames_drop_the_oldest_when_full() {
        let mut h = HeldFrames::new(2, HELD_TTL_US);
        h.push(frame(1), Time(1_000));
        h.push(frame(2), Time(2_000));
        h.push(frame(3), Time(3_000));
        assert_eq!(h.len(), 2);
        assert_eq!(h.dropped(), 1);
        let mut kept = Vec::new();
        h.retain(|f, _| {
            kept.push(f.bytes[0]);
            true
        });
        assert_eq!(kept, vec![2, 3]);
    }

    #[test]
    fn held_frames_report_a_waiting_peer() {
        let mut h = HeldFrames::new(4, HELD_TTL_US);
        assert!(!h.holds(MacAddr([0xaa; 6])));
        h.push(frame(1), Time(1_000));
        assert!(h.holds(MacAddr([0xaa; 6])));
        assert!(!h.holds(MacAddr([0xbb; 6])));
    }

    #[test]
    fn held_frames_expire_when_their_slot_is_too_old() {
        let mut h = HeldFrames::new(4, HELD_TTL_US);
        h.push(frame(1), Time(1_000_000));
        h.push(frame(2), Time(1_900_000));
        // Frame 1's slot is 1.1 s past: expired; frame 2's is 0.2 s past.
        h.expire(Time(2_100_000));
        assert_eq!(h.len(), 1);
        assert_eq!(h.dropped(), 1);
    }

    #[test]
    fn node_clock_never_goes_backwards() {
        let mut c = NodeClock::new(1_000);
        assert_eq!(c.next(2_000), 2_000);
        assert_eq!(c.next(1_500), 2_000);
        assert_eq!(c.next(2_500), 2_500);
        assert_eq!(c.clamped(), 1);
    }
}
