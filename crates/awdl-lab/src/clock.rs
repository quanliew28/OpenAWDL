//! Maps a radio's receive timestamps (radiotap TSFT, microseconds) onto
//! the host clock the AWDL node runs on.
//!
//! The monitor path delivers frames in batches: a frame can reach the host
//! hundreds of milliseconds after the radio received it, and frames
//! received far apart can arrive microseconds apart. For each frame the
//! host knows `host = tsf + offset + delay`, with an unknown `delay >= 0`
//! (the frame cannot arrive before it was received). The frames delivered
//! with the least delay sit on the lower envelope of `host - tsf`. This
//! mapper keeps the minimum of `host - tsf` per bucket of radio time and
//! fits a line through those minima (offset and drift), so a frame maps to
//! `tsf + fit(tsf)`, not to its arrival time.
//!
//! The result keeps the radio's relative timing exactly (up to drift) and
//! carries the absolute error of the envelope: the delay of the fastest
//! delivery in a bucket, which the host cannot see. That error is common
//! to every frame and does not change a peer's phase relative to ours by
//! more than its spread across buckets (`spread_us`).
//!
//! What this establishes: intervals between radio-timed frames, and their
//! drift with the host clock, on the relative scale (limited by the fit's
//! residual spread). What it does not: absolute alignment to the host or
//! to a peer. The unknown minimum delivery delay — from the radio's
//! timestamp to the host reading radiotap — shifts every mapped frame by
//! the same offset. It cannot be measured from receive timestamps alone;
//! a one-way frame has no independent arrival time. Absolute alignment
//! also needs a round-trip measurement (for example the AWDL sync TLV
//! exchange) or an external clock, and the drift fit only removes what is
//! visible over the buckets kept.
//!
//! A sample that the current fit says arrived before it was received (by
//! more than [`EARLY_TOLERANCE_US`] plus twice the envelope's spread, once
//! two buckets back the fit), or later than [`MAX_DELAY_US`], is a
//! discontinuity: the radio clock was reset or jumped. Such samples are
//! quarantined, not mapped; [`QUARANTINE_AGREE`] consecutive ones that agree
//! with each other restart the mapper on the new clock.

use std::collections::VecDeque;

/// Width of each envelope bucket, in radio microseconds.
pub const BUCKET_US: u64 = 1_000_000;
/// Buckets kept: the drift fit spans this many seconds.
pub const BUCKETS: usize = 32;
/// How far a sample may land below the envelope before it counts as a
/// jump rather than a better (faster) delivery.
pub const EARLY_TOLERANCE_US: i64 = 5_000;
/// The longest a frame is believed to wait between radio and host.
pub const MAX_DELAY_US: i64 = 2_000_000;
/// Consecutive discontinuous samples, consistent with each other, that
/// restart the mapper.
pub const QUARANTINE_AGREE: usize = 3;
/// Buckets needed before the fit is trusted: two complete ones and the
/// one filling.
pub const LOCK_BUCKETS: usize = 3;
/// Largest drift accepted from the fit, in parts per million. Crystal
/// oscillators are within ±100 ppm of each other; a fit beyond this is noise.
pub const MAX_DRIFT_PPM: f64 = 200.0;

/// A radio timestamp placed on the host clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mapped {
    /// When the radio received the frame, on the host clock (µs).
    pub host_us: u64,
    /// How long the frame took to reach the host by this mapping (µs).
    pub delay_us: u64,
    /// Whether [`LOCK_BUCKETS`] buckets back the fit (offset and drift).
    /// Before that the offset is the smallest `host - tsf` seen and drift
    /// is taken as zero.
    pub locked: bool,
    /// Median distance of the bucket minima above the fitted envelope
    /// (µs): how slow the fastest delivery of a second typically was.
    pub spread_us: u64,
}

/// Why a sample was not mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// It disagrees with the current clock by `excess_us` (negative: it
    /// would have arrived before it was received). Quarantined.
    Discontinuity { excess_us: i64 },
}

/// Counters, for the session summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MapperStats {
    pub mapped: u64,
    pub quarantined: u64,
    pub restarts: u64,
    /// Samples whose radio time went backwards (out of order or a wrap).
    pub out_of_order: u64,
    pub wraps: u64,
    /// How often the lower-envelope fit was recomputed (see `Fit`).
    pub fit_computations: u64,
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    index: u64,
    tsf: u64,
    min_d: i64,
}

/// The cached lower-envelope line: `host - tsf = a + slope * (tsf - x0)`.
#[derive(Debug, Clone, Copy)]
struct Fit {
    a: f64,
    slope: f64,
    /// Radio time (µs) at which `a` applies.
    x0: f64,
    spread: u64,
    locked: bool,
}

impl Fit {
    fn at(&self, tsf: u64) -> f64 {
        self.a + self.slope * (tsf as f64 - self.x0)
    }
}

/// See the module documentation.
#[derive(Debug, Clone)]
pub struct TsfMapper {
    /// Bits of the radio counter; it wraps at `2^bits`.
    bits: u32,
    last: Option<u64>,
    buckets: VecDeque<Bucket>,
    /// Recent samples that disagreed with the current clock. Bounded to
    /// [`QUARANTINE_AGREE`]: only a run that agrees with itself restarts
    /// the map, so older samples cannot poison it forever.
    quarantine: Vec<(u64, i64)>,
    /// The fit for the current bucket minima; `None` until recomputed.
    fit: Option<Fit>,
    stats: MapperStats,
}

impl TsfMapper {
    /// A mapper for a counter of `bits` bits (64: no wrap in practice).
    pub fn new(bits: u32) -> TsfMapper {
        assert!((16..=64).contains(&bits));
        TsfMapper {
            bits,
            last: None,
            buckets: VecDeque::new(),
            quarantine: Vec::new(),
            fit: None,
            stats: MapperStats::default(),
        }
    }

    pub fn stats(&self) -> MapperStats {
        self.stats
    }

    /// Extends a raw counter value to 64 bits next to the last one seen.
    fn unwrap(&mut self, raw: u64) -> u64 {
        if self.bits == 64 {
            return raw;
        }
        let range = 1u64 << self.bits;
        let raw = raw & (range - 1);
        let Some(last) = self.last else {
            return raw;
        };
        let base = last & !(range - 1);
        // The candidate nearest the last value: same, next or previous wrap.
        let mut best = base | raw;
        for c in [
            (base | raw).checked_add(range),
            (base | raw).checked_sub(range),
        ]
        .into_iter()
        .flatten()
        {
            if c.abs_diff(last) < best.abs_diff(last) {
                best = c;
            }
        }
        if best >> self.bits != last >> self.bits && best > last {
            self.stats.wraps += 1;
        }
        best
    }

    /// Whether the fit rests on enough complete buckets.
    fn locked(&self) -> bool {
        self.buckets.len() >= LOCK_BUCKETS
    }

    /// The fitted `host - tsf` at radio time `tsf`, and the spread.
    ///
    /// Every sample satisfies `host - tsf >= offset(tsf)`, so the fit is a
    /// lower envelope: of the lines through two bucket minima that lie on
    /// or below all of them (the edges of their lower convex hull), the
    /// one with the least total gap to the minima, its slope within
    /// [`MAX_DRIFT_PPM`]. A bucket whose fastest delivery was still slow
    /// then sits above the line instead of pulling it up. The newest bucket
    /// may still be filling, so once locked the line is fitted through the
    /// others and extrapolated; before that the offset is the smallest
    /// `host - tsf` seen and drift is zero. The spread is the median gap.
    ///
    /// Only the bucket minima enter the fit, so it is cached and recomputed
    /// only when a bucket's minimum changes or the bucket set moves. That
    /// turns the O(buckets³) hull search from twice per frame into at most
    /// once per frame, and usually much less.
    fn ensure_fit(&mut self) -> Option<Fit> {
        if self.fit.is_none() {
            self.fit = self.compute_fit();
        }
        self.fit
    }

    fn compute_fit(&mut self) -> Option<Fit> {
        self.stats.fit_computations += 1;
        if self.buckets.is_empty() {
            return None;
        }
        if !self.locked() {
            let min = self.buckets.iter().map(|b| b.min_d).min()?;
            return Some(Fit {
                a: min as f64,
                slope: 0.0,
                x0: 0.0,
                spread: 0,
                locked: false,
            });
        }
        let t0 = self.buckets[0].tsf as f64;
        let pts: Vec<(f64, f64)> = self
            .buckets
            .iter()
            .take(self.buckets.len() - 1)
            .map(|b| (b.tsf as f64 - t0, b.min_d as f64))
            .collect();
        let max = MAX_DRIFT_PPM * 1e-6;
        let gap = |a: f64, s: f64, x0: f64| -> Option<f64> {
            let mut total = 0.0;
            for &(x, y) in &pts {
                let g = y - (a + s * (x - x0));
                if g < -0.5 {
                    return None; // a point below the line: not a hull edge
                }
                total += g;
            }
            Some(total)
        };
        // (intercept, slope, x0) of the best line; a flat line through the
        // lowest point always qualifies.
        let lowest = pts
            .iter()
            .cloned()
            .fold((0.0, f64::MAX), |m, p| if p.1 < m.1 { p } else { m });
        let mut best = (
            lowest.1,
            0.0,
            lowest.0,
            gap(lowest.1, 0.0, lowest.0).unwrap_or(f64::MAX),
        );
        for (i, &(xi, yi)) in pts.iter().enumerate() {
            for &(xj, yj) in &pts[i + 1..] {
                if xj - xi < 1.0 {
                    continue;
                }
                let s = (yj - yi) / (xj - xi);
                if s.abs() > max {
                    continue;
                }
                if let Some(g) = gap(yi, s, xi)
                    && g < best.3
                {
                    best = (yi, s, xi, g);
                }
            }
        }
        let (a, slope, x0, _) = best;
        let at = |t: f64| a + slope * (t - x0);
        let mut gaps: Vec<i64> = pts
            .iter()
            .map(|&(x, y)| (y - at(x)).round() as i64)
            .collect();
        gaps.sort_unstable();
        let spread = gaps[gaps.len() / 2].max(0) as u64;
        Some(Fit {
            a,
            slope,
            x0: x0 + t0,
            spread,
            locked: true,
        })
    }

    fn insert(&mut self, tsf: u64, d: i64) {
        let index = tsf / BUCKET_US;
        if let Some(b) = self.buckets.iter_mut().find(|b| b.index == index) {
            if d < b.min_d {
                b.min_d = d;
                b.tsf = tsf;
                self.fit = None;
            }
            return;
        }
        let newest = self.buckets.back().map(|b| b.index);
        if newest.is_some_and(|n| index < n.saturating_sub(BUCKETS as u64 - 1)) {
            return; // Too old to matter.
        }
        let pos = self
            .buckets
            .iter()
            .position(|b| b.index > index)
            .unwrap_or(self.buckets.len());
        self.buckets.insert(
            pos,
            Bucket {
                index,
                tsf,
                min_d: d,
            },
        );
        let newest = self.buckets.back().map_or(index, |b| b.index);
        while self
            .buckets
            .front()
            .is_some_and(|b| b.index + (BUCKETS as u64) <= newest)
        {
            self.buckets.pop_front();
        }
        self.fit = None;
    }

    /// Places a frame the radio stamped `tsf_raw` and the host read at
    /// `host_us` (both µs) on the host clock.
    pub fn map(&mut self, tsf_raw: u64, host_us: u64) -> Result<Mapped, Rejected> {
        let tsf = self.unwrap(tsf_raw);
        let d = host_us as i64 - tsf as i64;
        if let Some(fit) = self.ensure_fit() {
            let excess = d - fit.at(tsf).round() as i64;
            // Until two buckets agree, the envelope may itself sit on a late
            // batch, so a much earlier sample is a better one, not a jump.
            let early = if fit.locked {
                EARLY_TOLERANCE_US + 2 * fit.spread as i64
            } else {
                MAX_DELAY_US
            };
            if !(-early..=MAX_DELAY_US).contains(&excess) {
                self.stats.quarantined += 1;
                self.quarantine.push((tsf, d));
                // Only the newest QUARANTINE_AGREE samples can restart the
                // clock; an old outlier must not block a later agreement.
                if self.quarantine.len() > QUARANTINE_AGREE {
                    self.quarantine.remove(0);
                }
                if self.quarantine_agrees() {
                    let q = std::mem::take(&mut self.quarantine);
                    self.buckets.clear();
                    self.fit = None;
                    self.stats.restarts += 1;
                    for (t, qd) in q {
                        self.insert(t, qd);
                    }
                    self.last = Some(tsf);
                    return self.finish(tsf, host_us);
                }
                return Err(Rejected::Discontinuity { excess_us: excess });
            }
        }
        self.quarantine.clear();
        if self.last.is_some_and(|l| tsf < l) {
            self.stats.out_of_order += 1;
        } else {
            self.last = Some(tsf);
        }
        self.insert(tsf, d);
        self.finish(tsf, host_us)
    }

    /// Whether the quarantined samples describe one consistent new clock.
    fn quarantine_agrees(&self) -> bool {
        if self.quarantine.len() < QUARANTINE_AGREE {
            return false;
        }
        let ds = self.quarantine.iter().map(|&(_, d)| d);
        let (lo, hi) = ds.fold((i64::MAX, i64::MIN), |(l, h), d| (l.min(d), h.max(d)));
        hi - lo <= MAX_DELAY_US
    }

    fn finish(&mut self, tsf: u64, host_us: u64) -> Result<Mapped, Rejected> {
        let fit = self.ensure_fit().expect("a bucket was just inserted");
        let mapped = (tsf as f64 + fit.at(tsf)).round();
        // Never later than the frame's arrival, nor before the epoch.
        let mapped = mapped.clamp(0.0, host_us as f64) as u64;
        self.stats.mapped += 1;
        Ok(Mapped {
            host_us: mapped,
            delay_us: host_us - mapped,
            locked: fit.locked,
            spread_us: fit.spread,
        })
    }
}

/// How a received frame was timed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RxStamp {
    /// From its radio timestamp: when its PPDU started on the air.
    Radio(Mapped),
    /// No usable radio timestamp: its host arrival time, which can be late
    /// by the whole delivery batch.
    Arrival(u64),
    /// Its radio timestamp disagrees with the radio clock (a jump or reset
    /// being confirmed): not to be used for timing.
    Quarantined,
}

/// Times received frames for the AWDL node: radiotap TSFT (the PPDU's end
/// on qcacld) less the PPDU's airtime, mapped to the host clock.
#[derive(Debug, Clone)]
pub struct RxClock {
    mapper: TsfMapper,
    /// Frames without TSFT.
    pub no_tsft: u64,
    /// Frames whose airtime was unknown (no legacy OFDM rate): their
    /// timestamp is the PPDU end, late by the airtime.
    pub no_airtime: u64,
}

impl Default for RxClock {
    fn default() -> RxClock {
        RxClock {
            mapper: TsfMapper::new(64),
            no_tsft: 0,
            no_airtime: 0,
        }
    }
}

impl RxClock {
    pub fn stats(&self) -> MapperStats {
        self.mapper.stats()
    }

    /// `tsft` and `rate_500k` from radiotap, `mpdu_len` the 802.11 frame's
    /// length with FCS, `host_us` when the host read it.
    pub fn stamp(
        &mut self,
        tsft: Option<u64>,
        rate_500k: Option<u8>,
        mpdu_len: usize,
        host_us: u64,
    ) -> RxStamp {
        let Some(end) = tsft else {
            self.no_tsft += 1;
            return RxStamp::Arrival(host_us);
        };
        let air = rate_500k.and_then(|r| crate::pcap::ofdm_airtime_us(mpdu_len, r));
        if air.is_none() {
            self.no_airtime += 1;
        }
        match self
            .mapper
            .map(end.saturating_sub(air.unwrap_or(0)), host_us)
        {
            Ok(m) => RxStamp::Radio(m),
            Err(_) => RxStamp::Quarantined,
        }
    }
}

/// Median, p95, p99 and maximum of `v` (sorted in place); `None` if empty.
pub fn percentiles(v: &mut [i64]) -> Option<[i64; 4]> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    let at = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
    Some([at(0.5), at(0.95), at(0.99), v[v.len() - 1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A radio clock `offset` µs behind the host and running `ppm` fast.
    fn radio(host: u64, offset: i64, ppm: f64) -> u64 {
        ((host as i64 - offset) as f64 * (1.0 + ppm * 1e-6)).round() as u64
    }

    /// Frames received every 100 ms, delivered in batches every `batch`
    /// frames (the batch arrives 1 ms after its last frame was received).
    fn batched(n: usize, batch: usize, offset: i64, ppm: f64) -> Vec<(u64, u64, u64)> {
        let mut out = Vec::new();
        for i in 0..n {
            let rx_host = 1_000_000 + i as u64 * 100_000;
            let last_in_batch = (i / batch + 1) * batch - 1;
            let arrive = 1_000_000 + last_in_batch as u64 * 100_000 + 1_000;
            out.push((radio(rx_host, offset, ppm), arrive, rx_host));
        }
        out.sort_by_key(|&(_, a, _)| a); // delivered in arrival order
        out
    }

    #[test]
    fn batched_delivery_keeps_radio_timing() {
        let mut m = TsfMapper::new(64);
        let mut worst = 0u64;
        for (i, (tsf, arrive, truth)) in batched(200, 5, -7_000_000, 0.0).into_iter().enumerate() {
            let got = m.map(tsf, arrive).unwrap();
            if i >= 30 {
                worst = worst.max(got.host_us.abs_diff(truth));
                assert!(got.locked);
            }
        }
        // The envelope sits on the 1 ms batch latency: every frame is off
        // by the same 1 ms, not by up to 400 ms.
        assert!(worst <= 1_001, "worst {worst}");
    }

    #[test]
    fn relative_timing_is_exact_within_a_batch() {
        let mut m = TsfMapper::new(64);
        let frames = batched(50, 10, -3_000, 0.0);
        let mapped: Vec<u64> = frames
            .iter()
            .map(|&(t, a, _)| m.map(t, a).unwrap().host_us)
            .collect();
        // Frames 40..49 share one arrival time but keep 100 ms spacing.
        for w in mapped[40..50].windows(2) {
            assert_eq!(w[1] - w[0], 100_000);
        }
    }

    #[test]
    fn drift_is_tracked() {
        let mut m = TsfMapper::new(64);
        let mut last_err = 0;
        for (tsf, arrive, truth) in batched(300, 3, 12_345, 40.0) {
            last_err = m.map(tsf, arrive).unwrap().host_us.abs_diff(truth);
        }
        // 30 s at 40 ppm is 1.2 ms of drift; the fit removes it.
        assert!(last_err <= 1_100, "err {last_err}");
    }

    #[test]
    fn a_reset_is_quarantined_then_adopted() {
        let mut m = TsfMapper::new(64);
        for (tsf, arrive, _) in batched(50, 2, 1_000_000, 0.0) {
            m.map(tsf, arrive).unwrap();
        }
        // The radio clock restarts from 0 at host time 10 s.
        let host = |i: u64| 10_000_000 + i * 100_000;
        for i in 0..QUARANTINE_AGREE as u64 - 1 {
            assert!(matches!(
                m.map(i * 100_000, host(i) + 500),
                Err(Rejected::Discontinuity { .. })
            ));
        }
        let i = QUARANTINE_AGREE as u64 - 1;
        let got = m.map(i * 100_000, host(i) + 500).unwrap();
        assert_eq!(got.host_us, host(i) + 500); // single-bucket envelope
        assert_eq!(m.stats().restarts, 1);
        // And it keeps going on the new clock.
        let got = m.map(5 * 100_000, host(5) + 200).unwrap();
        assert!(got.host_us.abs_diff(host(5)) <= 500);
    }

    #[test]
    fn a_second_without_a_fast_delivery_does_not_lift_the_envelope() {
        // One frame every 250 ms, normally delivered within 1 ms; during
        // seconds 5 and 6 every frame waits 300 ms.
        let mut m = TsfMapper::new(64);
        let mut worst = 0;
        for i in 0..80u64 {
            let rx = 2_000_000 + i * 250_000;
            let slow = (5_000_000..7_000_000).contains(&(rx - 2_000_000));
            let arrive = rx + if slow { 300_000 } else { 1_000 };
            let got = m.map(rx + 40_000_000, arrive).unwrap();
            if i > 12 {
                worst = worst.max(got.host_us.abs_diff(rx));
            }
        }
        assert!(worst <= 1_000, "worst {worst}");
    }

    #[test]
    fn a_single_wild_sample_does_not_move_the_clock() {
        let mut m = TsfMapper::new(64);
        for (tsf, arrive, _) in batched(40, 4, 0, 0.0) {
            m.map(tsf, arrive).unwrap();
        }
        let before = m.map(4_000_000, 5_000_500).unwrap().host_us;
        assert!(m.map(4_100_000 + 60_000_000, 5_100_500).is_err());
        let after = m.map(4_200_000, 5_200_500).unwrap().host_us;
        assert_eq!(after - before, 200_000);
        assert_eq!(m.stats().quarantined, 1);
        assert_eq!(m.stats().restarts, 0);
    }

    #[test]
    fn a_32_bit_counter_wraps_cleanly() {
        let mut m = TsfMapper::new(32);
        let wrap = 1u64 << 32;
        let start = wrap - 300_000;
        let mut prev = None;
        for i in 0..8u64 {
            let true_tsf = start + i * 100_000;
            let host = 50_000_000 + i * 100_000 + 700;
            let got = m.map(true_tsf & (wrap - 1), host).unwrap();
            if let Some(p) = prev {
                assert_eq!(got.host_us - p, 100_000);
            }
            prev = Some(got.host_us);
        }
        assert_eq!(m.stats().wraps, 1);
        assert_eq!(m.stats().quarantined, 0);
    }

    #[test]
    fn out_of_order_samples_still_map() {
        let mut m = TsfMapper::new(64);
        m.map(1_000_000, 2_000_100).unwrap();
        m.map(1_300_000, 2_300_100).unwrap();
        let got = m.map(1_200_000, 2_300_200).unwrap();
        assert_eq!(got.host_us, 2_200_100);
        assert_eq!(m.stats().out_of_order, 1);
    }

    #[test]
    fn mapped_time_never_follows_arrival() {
        let mut m = TsfMapper::new(64);
        m.map(0, 10_000).unwrap();
        // Faster than anything seen: arrival bounds it.
        let got = m.map(100_000, 109_000).unwrap();
        assert!(got.host_us <= 109_000);
    }

    #[test]
    fn fit_is_recomputed_only_when_a_bucket_minimum_changes() {
        let mut m = TsfMapper::new(64);
        // Constant `host - tsf`: each bucket's minimum is its first sample,
        // so after the bucket set settles only a new bucket or a faster
        // sample forces a new fit.
        for i in 0..4000u64 {
            let tsf = 1_000_000 + i * 1_000;
            let got = m.map(tsf, tsf + 1_000_000).unwrap();
            if i >= 2_000 {
                assert!(got.locked);
            }
        }
        let fits = m.stats().fit_computations;
        assert!(
            fits <= 2 * LOCK_BUCKETS as u64,
            "fit recomputed {fits} times for 4000 frames"
        );
        // A faster delivery lowers its bucket's minimum and does force one.
        let tsf = 1_500_000;
        m.map(tsf, tsf + 999_000).unwrap();
        assert!(m.stats().fit_computations > fits);
    }

    #[test]
    fn quarantine_is_bounded_and_recovers_after_mixed_jumps() {
        let mut m = TsfMapper::new(64);
        for (tsf, arrive, _) in batched(50, 2, 1_000_000, 0.0) {
            m.map(tsf, arrive).unwrap();
        }
        // Wild samples that alternate between two delays far apart: they
        // never agree, so no restart, and the quarantine must stay small.
        for i in 0..2_000u64 {
            let tsf = i * 100_000;
            let host = 400_000_000 + i * 100_000 + (i % 2) * 50_000_000;
            assert!(m.map(tsf, host).is_err());
        }
        assert!(m.quarantine.len() <= QUARANTINE_AGREE);
        assert_eq!(m.stats().restarts, 0);
        // A consistent new clock then restarts the mapper.
        let base = 900_000_000;
        for i in 0..QUARANTINE_AGREE as u64 {
            let got = m.map(600_000_000 + i * 100_000, base + i * 100_000 + 500);
            if i + 1 < QUARANTINE_AGREE as u64 {
                assert!(got.is_err());
            } else {
                assert!(got.is_ok());
            }
        }
        assert_eq!(m.stats().restarts, 1);
        assert!(m.map(600_500_000, base + 500_000 + 400).is_ok());
    }

    /// Micro-benchmark, not part of the normal suite. Run with
    /// `cargo test -p awdl-lab --release fit_cost -- --ignored --nocapture`.
    #[test]
    #[ignore = "micro-benchmark"]
    fn fit_cost() {
        let mut m = TsfMapper::new(64);
        // 32 buckets, each with a jittery minimum.
        for i in 0..BUCKETS as u64 {
            for j in 0..64u64 {
                let tsf = i * BUCKET_US + j * 10_000;
                m.map(tsf, tsf + 1_000_000 + (j % 7) * 100).unwrap();
            }
        }
        let n = 20_000u32;
        let t = std::time::Instant::now();
        let mut acc = 0.0;
        for _ in 0..n {
            acc += m.compute_fit().map_or(0.0, |f| f.a);
        }
        let uncached = t.elapsed().as_secs_f64() / f64::from(n);
        std::hint::black_box(acc);

        // Samples that never lower a minimum keep the cached fit warm.
        let before = m.stats().fit_computations;
        let t = std::time::Instant::now();
        for i in 0..n as u64 {
            let tsf = (i % BUCKETS as u64) * BUCKET_US + 500_000;
            m.map(tsf, tsf + 3_000_000).unwrap();
        }
        let cached = t.elapsed().as_secs_f64() / f64::from(n);
        let map_fits = m.stats().fit_computations - before;
        eprintln!(
            "compute_fit {:.2} us/call; map with warm fit {:.2} us/frame; \
             fits during the {n}-frame cached loop: {map_fits}",
            uncached * 1e6,
            cached * 1e6,
        );
        assert_eq!(map_fits, 0, "no bucket minimum changed");
        assert!(cached < uncached, "cache must not be slower");
    }

    #[test]
    fn rx_clock_takes_off_the_airtime_and_falls_back_without_tsft() {
        let mut c = RxClock::default();
        // 100-byte MPDU at 6 Mb/s: 20 + 4*ceil(822/24) = 160 us on air.
        let RxStamp::Radio(m) = c.stamp(Some(10_000_160), Some(12), 100, 500_000) else {
            panic!()
        };
        assert_eq!(m.host_us, 500_000);
        // 200 ms later on the radio, read 1 ms after the first: the radio
        // timing wins, bounded by arrival.
        let RxStamp::Radio(m) = c.stamp(Some(10_200_160), Some(12), 100, 700_100) else {
            panic!()
        };
        assert_eq!(m.host_us, 700_000);
        assert_eq!(c.stamp(None, None, 100, 800_000), RxStamp::Arrival(800_000));
        assert_eq!(c.no_tsft, 1);
        // An HT frame (no legacy rate): mapped from the PPDU end.
        assert!(matches!(
            c.stamp(Some(10_300_000), None, 100, 800_100),
            RxStamp::Radio(_)
        ));
        assert_eq!(c.no_airtime, 1);
    }

    #[test]
    fn percentiles_of_a_sample() {
        let mut v: Vec<i64> = (1..=100).rev().collect();
        assert_eq!(percentiles(&mut v), Some([51, 95, 99, 100]));
        assert_eq!(percentiles(&mut []), None);
    }
}
