//! Reads a monitor-mode capture (pcap, radiotap or raw 802.11) and
//! summarises the AWDL frames in it. Pure; runs on any host.

use std::collections::BTreeMap;

use crate::describe::{describe, kind, short_mac, transmitter};

/// One captured 802.11 frame.
#[derive(Debug, Clone, PartialEq)]
pub struct Captured {
    /// Seconds since the first frame.
    pub t: f64,
    /// Radio receive timestamp (radiotap TSFT), µs.
    pub tsft: Option<u64>,
    /// Host capture time, µs since the epoch of the pcap clock.
    pub host_us: u64,
    /// Legacy rate in 500 kb/s units, from radiotap.
    pub rate_500k: Option<u8>,
    pub freq: Option<u16>,
    pub signal_dbm: Option<i8>,
    /// From the 802.11 header on, FCS removed.
    pub frame: Vec<u8>,
}

const LINKTYPE_IEEE802_11: u32 = 105;
const LINKTYPE_RADIOTAP: u32 = 127;

/// Parses a classic pcap file (either byte order, µs or ns timestamps).
pub fn parse(file: &[u8]) -> Result<Vec<Captured>, String> {
    let magic = file.get(..4).ok_or("not a pcap file")?;
    let (le, nanos) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err("not a classic pcap file (pcapng is not supported)".into()),
    };
    let u32_at = |b: &[u8], o: usize| -> Option<u32> {
        let a: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    };
    let linktype = u32_at(file, 20).ok_or("truncated pcap header")?;
    if linktype != LINKTYPE_RADIOTAP && linktype != LINKTYPE_IEEE802_11 {
        return Err(format!(
            "link type {linktype}: expected radiotap (127) or 802.11 (105)"
        ));
    }

    let mut out = Vec::new();
    let mut off = 24;
    let mut t0 = None;
    while off + 16 <= file.len() {
        let sec = u32_at(file, off).unwrap_or_default();
        let frac = u32_at(file, off + 4).unwrap_or_default();
        let incl = u32_at(file, off + 8).unwrap_or_default() as usize;
        let data = file
            .get(off + 16..off + 16 + incl)
            .ok_or("truncated pcap record")?;
        off += 16 + incl;

        let t = f64::from(sec) + f64::from(frac) / if nanos { 1e9 } else { 1e6 };
        let t0 = *t0.get_or_insert(t);
        let rec = if linktype == LINKTYPE_RADIOTAP {
            match radiotap(data) {
                Some(r) => r,
                None => continue,
            }
        } else {
            Radiotap {
                len: 0,
                fcs: false,
                tsft: None,
                rate_500k: None,
                freq: None,
                signal_dbm: None,
            }
        };
        let mut frame = data[rec.len..].to_vec();
        if rec.fcs && frame.len() >= 4 {
            frame.truncate(frame.len() - 4);
        }
        let host_us = u64::from(sec) * 1_000_000
            + if nanos {
                u64::from(frac) / 1000
            } else {
                u64::from(frac)
            };
        out.push(Captured {
            t: t - t0,
            tsft: rec.tsft,
            host_us,
            rate_500k: rec.rate_500k,
            freq: rec.freq,
            signal_dbm: rec.signal_dbm,
            frame,
        });
    }
    Ok(out)
}

pub(crate) struct Radiotap {
    pub(crate) len: usize,
    pub(crate) fcs: bool,
    /// TSFT: on qcacld/QCA6390 the PPDU-end "WB timestamp", a free-running
    /// 64-bit µs counter (not a beacon-synced TSF).
    pub(crate) tsft: Option<u64>,
    /// Legacy rate in 500 kb/s units (absent for HT/VHT/HE frames).
    pub(crate) rate_500k: Option<u8>,
    pub(crate) freq: Option<u16>,
    pub(crate) signal_dbm: Option<i8>,
}

/// The radiotap header's length and the few fields read here (TSFT, flags,
/// rate, channel, FHSS, antenna signal: present bits 0-5 of the first
/// word). `None` if the header is malformed or a field runs past it.
pub(crate) fn radiotap(d: &[u8]) -> Option<Radiotap> {
    if *d.first()? != 0 {
        return None; // version
    }
    let len = usize::from(u16::from_le_bytes([*d.get(2)?, *d.get(3)?]));
    if len > d.len() || len < 8 {
        return None;
    }
    let h = &d[..len];
    let present = u32::from_le_bytes(h.get(4..8)?.try_into().ok()?);
    // Skip extended present words; the fields read here are all in the first.
    let mut off = 8;
    let mut word = present;
    while word & (1 << 31) != 0 {
        word = u32::from_le_bytes(h.get(off..off + 4)?.try_into().ok()?);
        off += 4;
    }
    let align = |o: usize, a: usize| (o + a - 1) & !(a - 1);
    let mut r = Radiotap {
        len,
        fcs: false,
        tsft: None,
        rate_500k: None,
        freq: None,
        signal_dbm: None,
    };
    if present & 1 != 0 {
        off = align(off, 8);
        r.tsft = Some(u64::from_le_bytes(h.get(off..off + 8)?.try_into().ok()?));
        off += 8;
    }
    if present & (1 << 1) != 0 {
        r.fcs = h.get(off)? & 0x10 != 0; // flags: FCS at end
        off += 1;
    }
    if present & (1 << 2) != 0 {
        r.rate_500k = Some(*h.get(off)?).filter(|&x| x != 0);
        off += 1;
    }
    if present & (1 << 3) != 0 {
        off = align(off, 2);
        r.freq = Some(u16::from_le_bytes([*h.get(off)?, *h.get(off + 1)?]));
        h.get(off + 3)?;
        off += 4;
    }
    if present & (1 << 4) != 0 {
        h.get(off + 1)?;
        off += 2; // FHSS
    }
    if present & (1 << 5) != 0 {
        r.signal_dbm = Some(*h.get(off)? as i8);
    }
    Some(r)
}

/// Airtime of an OFDM (5 GHz legacy) PPDU carrying `bytes` (MPDU incl.
/// FCS) at `rate_500k`: 20 µs preamble and SIGNAL, then 4 µs symbols for
/// SERVICE (16 bits) + data + tail (6 bits). `None` for a rate that is
/// not an OFDM rate.
pub(crate) fn ofdm_airtime_us(bytes: usize, rate_500k: u8) -> Option<u64> {
    let bits_per_symbol = match rate_500k {
        12 => 24,   // 6 Mb/s
        18 => 36,   // 9
        24 => 48,   // 12
        36 => 72,   // 18
        48 => 96,   // 24
        72 => 144,  // 36
        96 => 192,  // 48
        108 => 216, // 54
        _ => return None,
    };
    let bits = 16 + 8 * bytes as u64 + 6;
    Some(20 + 4 * bits.div_ceil(bits_per_symbol))
}

/// Prints a summary of the AWDL frames in `frames`: per transmitter, the
/// frame kinds, channels and signal; then up to `examples` described frames.
pub fn summarise(frames: &[Captured], examples: usize) {
    let mut kinds: BTreeMap<&str, u32> = BTreeMap::new();
    #[derive(Default)]
    struct Tx {
        kinds: BTreeMap<&'static str, u32>,
        freqs: BTreeMap<u16, u32>,
        rssi: Option<(i8, i8)>,
    }
    let mut per_tx: BTreeMap<String, Tx> = BTreeMap::new();
    let mut shown = 0;
    for f in frames {
        let k = kind(&f.frame);
        *kinds.entry(k).or_default() += 1;
        if k == "other" {
            continue;
        }
        let Some(ta) = transmitter(&f.frame) else {
            continue;
        };
        let e = per_tx.entry(short_mac(ta)).or_default();
        *e.kinds.entry(k).or_default() += 1;
        if let Some(fr) = f.freq {
            *e.freqs.entry(fr).or_default() += 1;
        }
        if let Some(s) = f.signal_dbm {
            e.rssi = Some(e.rssi.map_or((s, s), |(lo, hi)| (lo.min(s), hi.max(s))));
        }
        if shown < examples {
            shown += 1;
            println!(
                "+{:.3}s freq={} rssi={} {}",
                f.t,
                f.freq.map_or("?".into(), |x| x.to_string()),
                f.signal_dbm.map_or("?".into(), |x| x.to_string()),
                describe(&f.frame)
            );
        }
    }
    println!("frames: {} {kinds:?}", frames.len());
    for (ta, e) in &per_tx {
        println!(
            "  AWDL transmitter {ta}: {:?} freqs {:?} rssi {:?}",
            e.kinds, e.freqs, e.rssi
        );
    }
    let awdl: u32 = per_tx.values().flat_map(|e| e.kinds.values()).sum();
    println!(
        "RESULT capture: {awdl} AWDL frames from {} transmitters",
        per_tx.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap(linktype: u32, records: &[Vec<u8>]) -> Vec<u8> {
        let mut f = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        f.extend([0u8; 8]);
        f.extend(65535u32.to_le_bytes());
        f.extend(linktype.to_le_bytes());
        for (i, r) in records.iter().enumerate() {
            f.extend((100 + i as u32).to_le_bytes());
            f.extend(0u32.to_le_bytes());
            f.extend((r.len() as u32).to_le_bytes());
            f.extend((r.len() as u32).to_le_bytes());
            f.extend(r);
        }
        f
    }

    #[test]
    fn radiotap_fields_and_fcs_are_handled() {
        // present: flags, channel, antsignal (bits 1, 3, 5)
        let mut rt = vec![0, 0, 0, 0];
        rt.extend(0b10_1010u32.to_le_bytes());
        rt.push(0x10); // flags: FCS
        rt.push(0); // pad to 2
        rt.extend(5745u16.to_le_bytes());
        rt.extend(0x0140u16.to_le_bytes());
        rt.push((-42i8) as u8);
        let len = rt.len() as u16;
        rt[2..4].copy_from_slice(&len.to_le_bytes());
        let frame = vec![0xd0, 0, 1, 2, 3, 4];
        let mut rec = rt.clone();
        rec.extend(&frame);
        rec.extend([9, 9, 9, 9]); // FCS
        let got = parse(&pcap(127, &[rec.clone(), rec])).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].frame, frame);
        assert_eq!(got[0].freq, Some(5745));
        assert_eq!(got[0].signal_dbm, Some(-42));
        assert_eq!(got[1].t, 1.0);
    }

    fn rt(present: &[u32], fields: &[u8]) -> Vec<u8> {
        let mut r = vec![0, 0, 0, 0];
        for p in present {
            r.extend(p.to_le_bytes());
        }
        r.extend(fields);
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_le_bytes());
        r
    }

    #[test]
    fn tsft_is_read_little_endian_and_aligned() {
        // TSFT, flags, rate, channel, antsignal: the qcacld layout.
        let mut f = 0x0102_0304_0506_0708u64.to_le_bytes().to_vec();
        f.extend([0x00, 12, 0, 0]); // flags, rate 6M, pad... channel at 18
        f.truncate(10);
        f.extend(5745u16.to_le_bytes());
        f.extend(0x0140u16.to_le_bytes());
        f.push((-60i8) as u8);
        let h = rt(&[0b10_1111], &f);
        let r = radiotap(&h).unwrap();
        assert_eq!(r.tsft, Some(0x0102_0304_0506_0708));
        assert_eq!(r.rate_500k, Some(12));
        assert_eq!(r.freq, Some(5745));
        assert_eq!(r.signal_dbm, Some(-60));
    }

    #[test]
    fn tsft_follows_extended_present_words() {
        // Two present words (bit 31 set in the first): TSFT starts at 16.
        let h = rt(&[1 | 1 << 31, 0, 0], &42u64.to_le_bytes());
        assert_eq!(h.len(), 24);
        assert_eq!(radiotap(&h).unwrap().tsft, Some(42));
        // One extra word: 12 bytes of words, TSFT padded to 16.
        let mut f = vec![0; 4];
        f.extend(7u64.to_le_bytes());
        let h = rt(&[1 | 1 << 31, 0], &f);
        assert_eq!(radiotap(&h).unwrap().tsft, Some(7));
    }

    #[test]
    fn truncated_or_missing_tsft() {
        // TSFT announced but the header ends early.
        let h = rt(&[1], &[1, 2, 3, 4]);
        assert!(radiotap(&h).is_none());
        // A field may not be read from the frame that follows the header.
        let mut h = rt(&[1 << 5], &[]);
        h.push(0xd0);
        assert!(radiotap(&h).is_none());
        // No TSFT bit: no timestamp.
        assert_eq!(radiotap(&rt(&[0], &[])).unwrap().tsft, None);
        // Version must be 0.
        let mut h = rt(&[0], &[]);
        h[0] = 1;
        assert!(radiotap(&h).is_none());
        // Never panics on junk.
        for n in 0..40 {
            let j: Vec<u8> = (0..n).map(|i| (i * 37 + 3) as u8).collect();
            let _ = radiotap(&j);
        }
    }

    #[test]
    fn ofdm_airtime() {
        // 14-byte ACK at 6 Mb/s: 20 + 4*ceil((16+112+6)/24) = 44 us.
        assert_eq!(ofdm_airtime_us(14, 12), Some(44));
        assert_eq!(ofdm_airtime_us(14, 2), None); // 1 Mb/s is DSSS
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert!(parse(&[]).is_err());
        assert!(parse(&pcap(1, &[])).is_err());
        let mut p = pcap(127, &[vec![1, 2, 3]]);
        p.truncate(p.len() - 1);
        assert!(parse(&p).is_err());
        for n in 0..64 {
            let junk: Vec<u8> = (0..n).map(|i| (i * 31) as u8).collect();
            let _ = parse(&pcap(127, &[junk]));
        }
    }
}
