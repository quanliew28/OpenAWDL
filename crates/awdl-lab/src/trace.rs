//! Opt-in per-packet tracing for ICMPv6 echo traffic (`--trace-icmp FILE`).
//!
//! A session can run for half an hour and sees every frame on the channel;
//! writing a line per event for all of it would grow without bound and
//! slow the radio loop. This module therefore does two things only:
//!
//! - it recognises ICMPv6 echo requests and replies in the frames and IPv6
//!   packets the session already has in hand;
//! - when [`Trace`] is open, it writes one compact `key=value` line per
//!   stage event, with the host monotonic microsecond timestamp first.
//!
//! Every entry point is a free function taking `&mut Option<&mut Trace>`:
//! with no trace open they return after one branch, so the session's hot
//! path is unchanged. The writer is a fixed [`BufWriter`] flushed per line,
//! the line buffer is not accumulated, and after [`MAX_LINES`] the file gets
//! one `ev=limit` line and no more.
//!
//! The stages are the ones `research/icmp-asymmetry.md` localises:
//! `rx` (a data frame carrying an echo arrived on the monitor), `deliver`
//! (the node handed the packet to the TAP, with the write's result),
//! `tap_read` (the kernel's packet was read back from the TAP), `tx` (the
//! node decided to transmit a frame carrying an echo, with `at`, the
//! availability wait and the path), `sub` (the userspace `sendmsg` result)
//! and `drop` (a held or paced frame was given up on). `start`/`end` carry
//! the session configuration and counters.

use std::fmt::Display;
use std::fs::File;
use std::io::{BufWriter, Write};

use owly_awdl::frame::{self, Received};
use owly_awdl::{Ipv6Packet, MacAddr};

/// Lines written before the trace stops (about 20 MB at ~100 bytes a line).
pub const MAX_LINES: u64 = 200_000;

/// One ICMPv6 echo message, from the IPv6 header on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Echo {
    /// True for an echo reply (type 129), false for a request (128).
    pub reply: bool,
    pub id: u16,
    pub seq: u16,
    /// ICMPv6 message length: 8 plus the payload.
    pub len: usize,
}

/// The echo message in one IPv6 packet, if it is one.
pub fn echo(packet: &[u8]) -> Option<Echo> {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 58 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let icmp = packet.get(40..40 + len)?;
    if icmp.len() < 8 {
        return None;
    }
    match icmp[0] {
        128 | 129 => Some(Echo {
            reply: icmp[0] == 129,
            id: u16::from_be_bytes([icmp[4], icmp[5]]),
            seq: u16::from_be_bytes([icmp[6], icmp[7]]),
            len,
        }),
        _ => None,
    }
}

/// The echo messages in one 802.11 data frame (an A-MSDU can hold several).
pub fn frame_echoes(bytes: &[u8]) -> Vec<Echo> {
    let Ok(Received::Data {
        header,
        amsdu,
        body,
    }) = frame::parse(bytes)
    else {
        return Vec::new();
    };
    let Ok(msdus) = frame::msdus(&header, amsdu, body) else {
        return Vec::new();
    };
    msdus
        .iter()
        .filter(|m| m.ethertype == 0x86dd)
        .filter_map(|m| echo(m.payload))
        .collect()
}

/// The echo in an IPv6 packet, if it is one.
pub fn packet_echo(packet: &Ipv6Packet) -> Option<Echo> {
    echo(&packet.data)
}

/// An open trace file. Dropping it flushes the buffered tail.
pub struct Trace {
    out: BufWriter<File>,
    lines: u64,
    limited: bool,
}

impl Trace {
    /// Opens `path` for writing, creating or truncating it.
    pub fn open(path: &str) -> std::io::Result<Trace> {
        let file = File::create(path)?;
        Ok(Trace {
            out: BufWriter::with_capacity(8 * 1024, file),
            lines: 0,
            limited: false,
        })
    }

    fn begin(&mut self, ev: &str, t: u64) -> bool {
        if self.limited {
            return false;
        }
        if self.lines >= MAX_LINES {
            let _ = writeln!(self.out, "ev=limit t={t} lines={}", self.lines);
            let _ = self.out.flush();
            self.limited = true;
            return false;
        }
        let _ = write!(self.out, "ev={ev} t={t}");
        true
    }

    fn kv(&mut self, key: &str, value: impl Display) {
        let _ = write!(self.out, " {key}={value}");
    }

    fn end(&mut self) {
        let _ = writeln!(self.out);
        // Flush per line: a SIGKILL or a wedged radio must not lose the
        // last few events, and the echo rate is a few lines a second.
        let _ = self.out.flush();
        self.lines += 1;
    }
}

fn opt_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_string(), |v| v.to_string())
}

/// A value safe for one `key=value` token: no whitespace, bounded length.
fn token(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(48));
    for c in value.chars().take(48) {
        out.push(if c.is_whitespace() { '_' } else { c });
    }
    out
}

/// `ev=start`: the session's fixed configuration.
#[allow(clippy::too_many_arguments)]
pub fn start(
    trace: &mut Option<&mut Trace>,
    freq: u32,
    pace: Option<u32>,
    data: bool,
    tx: bool,
    own: [u8; 6],
    presence_share: bool,
    keepalive_ms: Option<u32>,
) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    if !t.begin("start", 0) {
        return;
    }
    t.kv("freq", freq);
    t.kv(
        "pace",
        pace.map_or_else(|| "off".to_string(), |p| p.to_string()),
    );
    t.kv("data", u8::from(data));
    t.kv("tx", u8::from(tx));
    t.kv("own", MacAddr(own));
    t.kv("presence", if presence_share { "share" } else { "fixed" });
    t.kv(
        "keepalive",
        keepalive_ms.map_or_else(|| "off".to_string(), |ms| ms.to_string()),
    );
    t.end();
}

/// `ev=rx`: one echo message in a data frame received from the air.
pub fn rx(
    trace: &mut Option<&mut Trace>,
    host_us: u64,
    bytes: &[u8],
    tsft: Option<u64>,
    mapped_us: Option<u64>,
) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    let Some(header) = frame::parse_header(bytes) else {
        return;
    };
    let Ok(Received::Data {
        header: data,
        amsdu,
        body,
    }) = frame::parse(bytes)
    else {
        return;
    };
    let Ok(msdus) = frame::msdus(&data, amsdu, body) else {
        return;
    };
    let retry = u8::from(header.fc & frame::fc::RETRY != 0);
    for m in msdus {
        let Some(e) = echo(m.payload) else {
            continue;
        };
        if !t.begin("rx", host_us) {
            return;
        }
        t.kv("k", if e.reply { "rep" } else { "req" });
        t.kv("d", "in");
        t.kv("id", e.id);
        t.kv("seq", e.seq);
        t.kv("len", e.len);
        t.kv("tx", header.src);
        t.kv("sctrl", header.seq);
        t.kv("retry", retry);
        t.kv("amsdu", u8::from(amsdu));
        t.kv("tsft", opt_u64(tsft));
        t.kv("tmap", opt_u64(mapped_us));
        t.end();
    }
}

/// `ev=deliver`: the node handed an echo packet to the host link.
pub fn deliver(trace: &mut Option<&mut Trace>, host_us: u64, packet: &Ipv6Packet, result: &str) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    let Some(e) = packet_echo(packet) else {
        return;
    };
    if !t.begin("deliver", host_us) {
        return;
    }
    t.kv("k", if e.reply { "rep" } else { "req" });
    t.kv("d", "in");
    t.kv("id", e.id);
    t.kv("seq", e.seq);
    t.kv("len", e.len);
    t.kv("r", result);
    t.end();
}

/// `ev=tap_read`: an echo packet was read back from the host link.
pub fn tap_read(trace: &mut Option<&mut Trace>, host_us: u64, packet: &Ipv6Packet) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    let Some(e) = packet_echo(packet) else {
        return;
    };
    if !t.begin("tap_read", host_us) {
        return;
    }
    t.kv("k", if e.reply { "rep" } else { "req" });
    t.kv("d", "out");
    t.kv("id", e.id);
    t.kv("seq", e.seq);
    t.kv("len", e.len);
    t.end();
}

/// `ev=tx`: the node decided to transmit a frame carrying an echo.
///
/// `wait` is `send_wait` at the decision: `Some(0)` the peer is available
/// now, `Some(us)` its next window, `None` it is no longer a peer. `path`
/// is `sent` (straight to the radio), `held` (the held-frame queue) or
/// `pace` (the pacer).
pub fn transmit(
    trace: &mut Option<&mut Trace>,
    host_us: u64,
    bytes: &[u8],
    at: u64,
    wait: Option<u64>,
    path: &str,
) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    for e in frame_echoes(bytes) {
        if !t.begin("tx", host_us) {
            return;
        }
        t.kv("k", if e.reply { "rep" } else { "req" });
        t.kv("d", "out");
        t.kv("id", e.id);
        t.kv("seq", e.seq);
        t.kv("len", e.len);
        t.kv("at", at);
        t.kv(
            "wait",
            wait.map_or_else(|| "none".to_string(), |w| w.to_string()),
        );
        t.kv("path", path);
        t.end();
    }
}

/// `ev=sub`: the userspace submission of a frame carrying an echo.
pub fn submit(trace: &mut Option<&mut Trace>, host_us: u64, bytes: &[u8], err: Option<&str>) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    for e in frame_echoes(bytes) {
        if !t.begin("sub", host_us) {
            return;
        }
        t.kv("k", if e.reply { "rep" } else { "req" });
        t.kv("d", "out");
        t.kv("id", e.id);
        t.kv("seq", e.seq);
        t.kv("len", e.len);
        match err {
            None => t.kv("ok", 1),
            Some(e) => {
                t.kv("ok", 0);
                t.kv("err", token(e));
            }
        }
        t.end();
    }
}

/// `ev=drop`: a frame carrying an echo was given up on.
pub fn drop(trace: &mut Option<&mut Trace>, host_us: u64, bytes: &[u8], reason: &str) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    for e in frame_echoes(bytes) {
        if !t.begin("drop", host_us) {
            return;
        }
        t.kv("k", if e.reply { "rep" } else { "req" });
        t.kv("d", "out");
        t.kv("id", e.id);
        t.kv("seq", e.seq);
        t.kv("len", e.len);
        t.kv("reason", reason);
        t.end();
    }
}

/// `ev=pace`: the pacer dropped or deferred frames between two boundaries.
/// The per-frame identity is not exposed by the pacer, so this is an
/// aggregate event with the counters that changed; the `end` line repeats
/// the totals.
pub fn pace(trace: &mut Option<&mut Trace>, host_us: u64, fields: &[(&str, u64)]) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    if !t.begin("pace", host_us) {
        return;
    }
    for (key, value) in fields {
        t.kv(key, value);
    }
    t.end();
}

/// `ev=end`: the session's counters, for the correlator's aggregate reasons.
pub fn end(trace: &mut Option<&mut Trace>, host_us: u64, fields: &[(&str, u64)]) {
    let Some(t) = trace.as_deref_mut() else {
        return;
    };
    if !t.begin("end", host_us) {
        return;
    }
    for (key, value) in fields {
        t.kv(key, value);
    }
    t.end();
}

#[cfg(test)]
mod tests {
    use super::*;
    use owly_awdl::frame;
    use owly_awdl::{Ipv6Packet, MacAddr};

    const US: MacAddr = MacAddr([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    const PEER: MacAddr = MacAddr([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);

    fn request() -> Ipv6Packet {
        Ipv6Packet::echo_request(PEER, US, 0x1234, 7, b"0123456789abcdef")
    }

    fn reply() -> Ipv6Packet {
        let mut p = request();
        let (s, d) = p.addrs().unwrap();
        p.data[8..24].copy_from_slice(&d.octets());
        p.data[24..40].copy_from_slice(&s.octets());
        p.data[40] = 129;
        p
    }

    #[test]
    fn echo_parses_requests_and_replies() {
        let req = request();
        assert_eq!(
            echo(&req.data),
            Some(Echo {
                reply: false,
                id: 0x1234,
                seq: 7,
                len: 8 + 16
            })
        );
        let rep = reply();
        assert_eq!(
            echo(&rep.data),
            Some(Echo {
                reply: true,
                id: 0x1234,
                seq: 7,
                len: 8 + 16
            })
        );
        // Not ICMPv6, not echo, or truncated: no event.
        let mut tcp = req.data.clone();
        tcp[6] = 6;
        assert_eq!(echo(&tcp), None);
        let mut other = req.data.clone();
        other[40] = 135; // neighbour solicitation
        assert_eq!(echo(&other), None);
        assert_eq!(echo(&req.data[..20]), None);
    }

    #[test]
    fn frame_echoes_finds_the_payload() {
        let req = request();
        let bytes = frame::data_frame(PEER, US, 0x321, 9, &req.data);
        assert_eq!(
            frame_echoes(&bytes),
            vec![Echo {
                reply: false,
                id: 0x1234,
                seq: 7,
                len: 24
            }]
        );
        // An action frame carries no echo.
        assert!(frame_echoes(&[0xd0, 0x00]).is_empty());
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "awdl-trace-{}-{}-{name}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn a_trace_writes_one_line_per_stage_and_no_more_when_off() {
        let path = temp_path("stages");
        let mut file = Trace::open(path.to_str().unwrap()).unwrap();
        let mut trace = Some(&mut file);
        let req = request();
        let rep = reply();
        let bytes = frame::data_frame(PEER, US, 0x321, 9, &req.data);
        rx(&mut trace, 1_000, &bytes, Some(9_000), Some(1_100));
        deliver(&mut trace, 1_100, &req, "ok");
        tap_read(&mut trace, 1_200, &rep);
        transmit(&mut trace, 1_300, &bytes, 1_250, Some(0), "pace");
        submit(&mut trace, 1_310, &bytes, None);
        drop(&mut trace, 1_400, &bytes, "held_expired");
        end(&mut trace, 1_500, &[("rx", 1), ("tx", 1)]);
        std::mem::drop(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 7, "{text}");
        assert!(lines[0].starts_with("ev=rx t=1000 "), "{}", lines[0]);
        assert!(
            lines[0].contains("k=req d=in id=4660 seq=7 len=24"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("sctrl=801 retry=0"), "{}", lines[0]);
        assert!(lines[1].starts_with("ev=deliver t=1100 "), "{}", lines[1]);
        assert!(lines[1].contains("r=ok"), "{}", lines[1]);
        assert!(lines[2].starts_with("ev=tap_read t=1200 "), "{}", lines[2]);
        assert!(lines[2].contains("k=rep d=out"), "{}", lines[2]);
        assert!(lines[3].starts_with("ev=tx t=1300 "), "{}", lines[3]);
        assert!(
            lines[3].contains("at=1250 wait=0 path=pace"),
            "{}",
            lines[3]
        );
        assert!(lines[4].starts_with("ev=sub t=1310 "), "{}", lines[4]);
        assert!(lines[4].contains("ok=1"), "{}", lines[4]);
        assert!(lines[5].starts_with("ev=drop t=1400 "), "{}", lines[5]);
        assert!(lines[5].contains("reason=held_expired"), "{}", lines[5]);
        assert!(lines[6].starts_with("ev=end t=1500 "), "{}", lines[6]);

        // No trace: every entry point is a no-op.
        let mut none = None;
        rx(&mut none, 1, &bytes, None, None);
        deliver(&mut none, 1, &req, "ok");
        transmit(&mut none, 1, &bytes, 0, Some(0), "sent");
        submit(&mut none, 1, &bytes, None);
        assert!(none.is_none());
    }

    #[test]
    fn start_records_presence_and_keepalive() {
        let path = temp_path("start");
        let mut file = Trace::open(path.to_str().unwrap()).unwrap();
        let mut trace = Some(&mut file);
        start(
            &mut trace,
            5745,
            Some(8),
            true,
            true,
            US.0,
            false,
            Some(100),
        );
        start(&mut trace, 5745, Some(8), true, true, US.0, true, None);
        std::mem::drop(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].contains("presence=fixed keepalive=100"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains("presence=share keepalive=off"),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn the_line_cap_stops_writing() {
        let path = temp_path("limit");
        let mut file = Trace::open(path.to_str().unwrap()).unwrap();
        file.lines = MAX_LINES;
        let mut trace = Some(&mut file);
        let req = request();
        deliver(&mut trace, 1, &req, "ok");
        deliver(&mut trace, 2, &req, "ok");
        std::mem::drop(file);
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("ev=limit"), "{text}");
    }

    #[test]
    fn tokens_do_not_break_the_line() {
        assert_eq!(token("EAGAIN (os error 11)"), "EAGAIN_(os_error_11)");
        assert_eq!(token("x".repeat(100).as_str()).len(), 48);
    }
}
