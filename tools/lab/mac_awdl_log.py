#!/usr/bin/env python3
"""Parse the Mac's AWDL kernel log and correlate it with an ICMP trace.

The Mac's `log stream` output for `com.apple.p2p.awdl0` carries, per peer:

  Cached:<MAC> txQ[<depth>][BE:<n>,BK:<n>,VI:<n>,VO:<n>] txOk[16 buckets]
  Cached:<MAC> RxPkts[16 buckets]
  Cached:<MAC> [C: ] (txQ:<n>, txFail:<n>[<p>%], ...) txNoAck[16] txFailOther[16 buckets]
  AWDL ON:... [16 channel numbers] ...

`txQ[...]` is the four access-category queue depths (BE/BK/VI/VO). The
16-element `txOk`/`RxPkts`/`txFailOther` arrays are a per-bucket breakdown
of the scalar counters; the log does not name the bucket dimension, so this
script prints them as `bucket 0..15` and keeps the channel sequence
separate. It then joins the phone trace and the Mac ping by wall clock:
each lost echo sequence is placed at `first_rx + seq * interval` and
assigned to the next `txFail` stats line. `--phase` additionally places each
request in the Mac's advertised channel sequence and estimates the time
since the last phone MIF the Mac could hear. It sanitises every MAC to
`..:xx`.

    python3 -I tools/lab/mac_awdl_log.py --log mac-log.txt \
        --trace icmp-trace.txt --ping ping-mac2phone.txt

No capture is needed to test it; `tools/lab/test_mac_awdl_log.py` uses
synthetic lines.
"""

import argparse
import datetime as _dt
import re
import sys
from collections import Counter

TS_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+[+-]\d{4})")
MAC_RE = re.compile(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
CACHED_RE = re.compile(
    r"Cached:<(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})> (?P<cum>C: )?"
    r"txQ\[(?P<q>\d+)\]\[(?P<ac>[^\]]*)\] "
    r"txOk\[(?P<txok>[0-9 ]+)\]"
)
RX_RE = re.compile(
    r"Cached:<(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})> (?P<cum>C: )?"
    r"RxPkts\[(?P<rx>[0-9 ]+)\]"
)
STATS_RE = re.compile(
    r"Cached:<(?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})> (?P<cum>C: )?"
    r"\(txQ:(?P<q>\d+), txFail:(?P<fail>\d+)\[(?P<pct>\d+)%\], "
    r"txFIn:(?P<fin>\d+) ms:(?P<ms>\d+)\[(?P<mspct>\d+)%\]\) "
    r"txNoAck\[(?P<noack>[0-9 ]+)\] txFailOther\[(?P<other>[0-9 ]+)\]"
)
SEQ_RE = re.compile(r"AWDL ON:.*\[(?P<seq>[0-9 ]+)\]")
ADD_RE = re.compile(r"handlePeerAddIndication.*for (?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")
ABS_RE = re.compile(r"Posted Peer Absence for (?P<mac>(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})")
DATA_RE = re.compile(r"monitorAWDLDataMode.*In AW: Tx:(?P<tx>\d+) Rx:(?P<rx>\d+)")
CHANGE_RE = re.compile(r"setChannelSequenceUnconditional.*sequenceDidChange (?P<change>\d)")
PSF_RE = re.compile(r"setSyncFramePeriod::Setting PSF period to (?P<period>\d+)")


def short_mac(mac):
    """A MAC as `..:xx`: the only form findings may carry."""
    return "..:" + mac.lower().split(":")[-1]


def parse_ts(text):
    return _dt.datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f%z")


def ints(text):
    return [int(x) for x in text.split()]


def parse_log(text):
    """Parse the lines this analysis needs, in order."""
    out = {
        "cached": [],
        "rxpkts": [],
        "stats": [],
        "sequences": [],
        "presence": [],
        "data_mode": [],
        "changes": [],
        "psf": [],
        "first": None,
        "last": None,
    }
    for line in text.splitlines():
        m = TS_RE.match(line)
        if not m:
            continue
        ts = parse_ts(m.group(1))
        out["first"] = out["first"] or ts
        out["last"] = ts
        if (m := CACHED_RE.search(line)) is not None:
            out["cached"].append(
                {
                    "ts": ts,
                    "mac": m.group("mac"),
                    "q": int(m.group("q")),
                    "ac": m.group("ac"),
                    "txok": ints(m.group("txok")),
                    "cumulative": bool(m.group("cum")),
                }
            )
        elif (m := RX_RE.search(line)) is not None:
            out["rxpkts"].append(
                {
                    "ts": ts,
                    "mac": m.group("mac"),
                    "rx": ints(m.group("rx")),
                    "cumulative": bool(m.group("cum")),
                }
            )
        elif (m := STATS_RE.search(line)) is not None:
            out["stats"].append(
                {
                    "ts": ts,
                    "mac": m.group("mac"),
                    "cumulative": bool(m.group("cum")),
                    "q": int(m.group("q")),
                    "fail": int(m.group("fail")),
                    "pct": int(m.group("pct")),
                    "other": ints(m.group("other")),
                    "noack": ints(m.group("noack")),
                }
            )
        elif (m := SEQ_RE.search(line)) is not None:
            out["sequences"].append({"ts": ts, "slots": ints(m.group("seq"))})
        elif (m := ADD_RE.search(line)) is not None:
            out["presence"].append({"ts": ts, "mac": m.group("mac"), "up": True})
        elif (m := ABS_RE.search(line)) is not None:
            out["presence"].append({"ts": ts, "mac": m.group("mac"), "up": False})
        elif (m := DATA_RE.search(line)) is not None:
            out["data_mode"].append(
                {"ts": ts, "tx": int(m.group("tx")), "rx": int(m.group("rx"))}
            )
        elif (m := CHANGE_RE.search(line)) is not None:
            out["changes"].append({"ts": ts, "change": int(m.group("change"))})
        elif (m := PSF_RE.search(line)) is not None:
            out["psf"].append({"ts": ts, "period": int(m.group("period"))})
    return out


def parse_ping(text):
    received, timeouts = [], []
    transmitted = None
    for line in text.splitlines():
        if (m := re.search(r"icmp_seq[= ](\d+)", line)) is not None:
            seq = int(m.group(1))
            if seq not in received:
                received.append(seq)
        elif (m := re.search(r"Request timeout for icmp_seq (\d+)", line)) is not None:
            timeouts.append(int(m.group(1)))
        elif (m := re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", line)) is not None:
            transmitted = int(m.group(1))
    return {
        "received": sorted(received),
        "timeouts": sorted(timeouts),
        "transmitted": transmitted,
    }


def parse_trace(text):
    """The `rx` and `sub` events, enough for the correlation."""
    rxs, subs = [], []
    for line in text.splitlines():
        fields = {}
        for token in line.split():
            if "=" in token:
                k, v = token.split("=", 1)
                try:
                    v = int(v)
                except ValueError:
                    pass
                fields[k] = v
        if fields.get("ev") == "rx" and fields.get("k") == "req" and fields.get("d") == "in":
            if "seq" in fields and "t" in fields:
                rxs.append(
                    {
                        "id": fields.get("id"),
                        "seq": fields["seq"],
                        "t": fields["t"],
                        "retry": fields.get("retry", 0),
                    }
                )
        elif fields.get("ev") == "sub" and fields.get("k") == "rep" and fields.get("d") == "out":
            if "t" in fields:
                subs.append({"t": fields["t"]})
    return rxs, subs


def fit_times(rxs):
    """(start, interval) from the first-seen seq times, least squares."""
    points = {}
    for rx in rxs:
        if rx.get("retry"):
            continue
        points.setdefault(rx["seq"], rx["t"])
    if not points:
        return None
    xs = sorted(points)
    if len(xs) == 1:
        return points[xs[0]], 1_000_000
    n = len(xs)
    sx = sum(xs)
    sy = sum(points[x] for x in xs)
    sxx = sum(x * x for x in xs)
    sxy = sum(x * points[x] for x in xs)
    denom = n * sxx - sx * sx
    if denom == 0:
        return points[xs[0]], 1_000_000
    slope = (n * sxy - sx * sy) / denom
    intercept = (sy - slope * sx) / n
    return intercept, slope


SLOT_US = 64 * 1024
SEQUENCE_SLOTS = 16


def in_session_sequence(log):
    """The sequence the Mac advertised during the session, and its cutoff."""
    cumulative = [s for s in log["stats"] if s["cumulative"]]
    cutoff = cumulative[-1]["ts"] if cumulative else (
        log["stats"][-1]["ts"] if log["stats"] else log["last"]
    )
    before = [s for s in log["sequences"] if cutoff is None or s["ts"] <= cutoff]
    seq = before[-1]["slots"] if before else (
        log["sequences"][-1]["slots"] if log["sequences"] else None
    )
    return seq, cutoff


def percentile(values, p):
    if not values:
        return None
    values = sorted(values)
    return values[min(len(values) - 1, max(0, int(round(p * (len(values) - 1)))))]


def phase_report(log, trace_text, ping_text):
    """Correlate each Mac request with the Mac's own channel sequence.

    The Mac hears the phone only in its 149 slots; the phone's MIF is sent
    at mid-slot. `since` below is the time from the last phone MIF the Mac
    could have heard to the request's nominal send time. Replies are sent
    immediately after a heard frame, so their `since` is small; a
    spontaneous request can fall into a long off-channel gap.
    """
    seq, _ = in_session_sequence(log)
    if not seq or not trace_text or not ping_text:
        return None
    rxs, _ = parse_trace(trace_text)
    ping = parse_ping(ping_text)
    if not rxs or not ping:
        return None
    ids = Counter(r.get("id") for r in rxs)
    if not ids:
        return None
    ping_id = ids.most_common(1)[0][0]
    seen = {}
    for rx in rxs:
        if rx.get("id") == ping_id and not rx.get("retry"):
            seen.setdefault(rx["seq"], rx["t"])
    if not seen:
        return None
    fit = fit_times([{"seq": s, "t": t} for s, t in seen.items()])
    if not fit:
        return None
    base, interval = fit
    expected = ping["transmitted"] if ping["transmitted"] is not None else (
        max(ping["received"]) + 1 if ping["received"] else 0
    )
    got = set(ping["received"])
    lost = [s for s in range(expected) if s not in got]
    period = SEQUENCE_SLOTS * SLOT_US
    active = [i for i, ch in enumerate(seq) if ch == 149]
    if not active:
        return None

    def in_active_slot(t, phi):
        phase = (t - phi) % period
        return any(i * SLOT_US <= phase < (i + 1) * SLOT_US for i in active)

    bad, phi = min(
        (sum(1 for t in seen.values() if not in_active_slot(t, off)), off)
        for off in range(0, period, 1000)
    )

    def slot_of(t):
        return int((((t - phi) % period) // SLOT_US))

    def since_last_heard(t):
        # Mid-slot MIF of the current slot if it has already happened; else
        # the mid-slot MIF of the previous 149 slot.
        phase = (t - phi) % period
        slot = int(phase // SLOT_US)
        into = phase - slot * SLOT_US
        half = SLOT_US // 2
        for back in range(SEQUENCE_SLOTS + 1):
            idx = (slot - back) % SEQUENCE_SLOTS
            if idx not in active:
                continue
            if back > 0 or into >= half:
                return back * SLOT_US + into - half
        return period

    seen_t = list(seen.values())
    lost_t = [base + s * interval for s in lost]
    seen_slot = Counter(slot_of(t) for t in seen_t)
    lost_slot = Counter(slot_of(t) for t in lost_t)
    seen_since = [since_last_heard(t) / 1000 for t in seen_t]
    lost_since = [since_last_heard(t) / 1000 for t in lost_t]
    print(
        f"  phase join: offset {phi/1000:.0f} ms, {bad} seen request(s) "
        f"outside the 149 slots (jitter)"
    )
    print("    slot  ch   seen lost")
    for i, ch in enumerate(seq):
        print(
            f"    {i:>3} {str(ch):>4}   {seen_slot.get(i, 0):>3} {lost_slot.get(i, 0):>4}"
        )
    print(
        "    time since the last phone MIF the Mac could hear (ms): "
        f"seen n={len(seen_since)} median={percentile(seen_since, 0.5):.1f} "
        f"p95={percentile(seen_since, 0.95):.1f} max={max(seen_since):.1f}; "
        f"lost n={len(lost_since)} median={percentile(lost_since, 0.5):.1f} "
        f"p95={percentile(lost_since, 0.95):.1f} max={max(lost_since):.1f}"
    )
    slow = lambda values: 100.0 * sum(1 for v in values if v > 200) / len(values)
    print(
        f"    over 200 ms: seen {slow(seen_since):.0f}% "
        f"({sum(1 for v in seen_since if v > 200)}/{len(seen_since)}), "
        f"lost {slow(lost_since):.0f}% "
        f"({sum(1 for v in lost_since if v > 200)}/{len(lost_since)})"
    )
    return {
        "phi": phi,
        "bad": bad,
        "seen_since": seen_since,
        "lost_since": lost_since,
        "seen_slot": seen_slot,
        "lost_slot": lost_slot,
    }


def slot_class(seq, slot):
    ch = seq[slot] if slot < len(seq) else 0
    if ch == 149:
        return "149"
    if ch == 6:
        return "6"
    if ch == 44:
        return "44"
    if ch == 0:
        return "off"
    return str(ch)


def print_array(name, values):
    # The 16-element arrays are a per-bucket breakdown of the scalar
    # counters; the log does not name the bucket dimension. The separate
    # `txQ[...]` field is the four access-category queue depths.
    print(f"  {name:<11} " + " ".join(f"{v:>3}" for v in values))
    print(f"  {'bucket':<11} " + " ".join(f"{i:>3}" for i in range(len(values))))


def analyse(log, trace_text, ping_text, trace_start=None, offset_s=0.0):
    rxs, subs = parse_trace(trace_text) if trace_text else ([], [])
    ping = parse_ping(ping_text) if ping_text else None
    cumulative = [s for s in log["stats"] if s["cumulative"]]
    # The in-session sequence is the last one before the cumulative stats
    # (the Mac changes to an Infra Priority sequence after the session).
    cutoff = cumulative[-1]["ts"] if cumulative else (
        log["stats"][-1]["ts"] if log["stats"] else log["last"]
    )
    seq = None
    before = [s for s in log["sequences"] if cutoff is None or s["ts"] <= cutoff]
    if before:
        seq = before[-1]["slots"]
    elif log["sequences"]:
        seq = log["sequences"][-1]["slots"]
    first = log["first"]
    start = first
    if trace_start:
        start = parse_ts(trace_start)
    if start is None:
        start = first
    # Trace t is microseconds since the session start; `start` is the wall
    # clock of trace t=0 (or the first log line when not given).
    def rel(ts):
        return (ts - start).total_seconds()

    print("Mac AWDL log")
    if log["first"]:
        print(f"  span {log['first']} .. {log['last']} ({rel(log['last']):.1f} s)")
    for p in log["presence"]:
        print(f"  {'peer up  ' if p['up'] else 'peer down'} {short_mac(p['mac'])} at {rel(p['ts']):.1f} s")
    if seq:
        print(f"  sequence {seq}")
        print("  slots    " + " ".join(f"{i:>3}" for i in range(len(seq))))
        print("  channel  " + " ".join(f"{slot_class(seq, i):>3}" for i in range(len(seq))))
        print("  classes  " + str(Counter(slot_class(seq, i) for i in range(len(seq)))))
    for c in log["changes"]:
        print(f"  channel-sequence change {c['change']} at {rel(c['ts']):.1f} s")
    if log["psf"]:
        print(f"  PSF period {log['psf'][-1]['period']} TU")

    def last_before(items, when):
        kept = [item for item in items if when is None or item["ts"] <= when]
        return kept[-1] if kept else None

    def last_array(items, when):
        # Prefer the cumulative `C:` line; a plain line is the current
        # window and may not cover the whole cell.
        kept = [
            item
            for item in items
            if item.get("cumulative") and (when is None or item["ts"] <= when)
        ]
        return kept[-1] if kept else last_before(items, when)

    noncum = [s for s in log["stats"] if not s["cumulative"]]
    if noncum:
        print(
            f"  cell txFail (sum of the non-cumulative window lines): "
            f"{sum(s['fail'] for s in noncum)} over {len(noncum)} line(s)"
        )
    if cumulative:
        c = cumulative[-1]
        print(
            f"  cumulative {short_mac(c['mac'])}: txQ {c['q']}, txFail {c['fail']} "
            f"({c['pct']}%), txFailOther sum {sum(c['other'])}"
            " (the peer cache may make this include earlier cells)"
        )
        if c["other"]:
            print_array("txFailOther", c["other"])
        rx_last = last_array(log["rxpkts"], cutoff)
        if rx_last:
            print_array("RxPkts", rx_last["rx"])
        tx_last = last_array(log["cached"], cutoff)
        if tx_last:
            print(f"  txQ depth {tx_last['q']} [{tx_last['ac']}]")
            print_array("txOk", tx_last["txok"])

    # Lost sequences from the Mac ping.
    lost = []
    if ping:
        expected = ping["transmitted"] if ping["transmitted"] is not None else (
            max(ping["received"]) + 1 if ping["received"] else 0
        )
        got = set(ping["received"])
        lost = [s for s in range(expected) if s not in got]
        print(
            f"  ping: {len(ping['received'])}/{expected} received, "
            f"{len(lost)} lost {lost}"
        )
    fit = fit_times(rxs)
    if fit and lost:
        base, interval = fit
        print(f"  trace fit: seq0 at {base/1e6:.3f} s, interval {interval/1e6:.3f} s")
        expected_t = {
            s: base / 1e6 + s * interval / 1e6 + offset_s
            for s in range(max(lost) + 1)
        }
        # The non-cumulative stats lines report the failures seen up to that
        # line; assign each lost sequence to the first line at or after its
        # expected time.
        lines = [s for s in log["stats"] if not s["cumulative"]]
        print("  txFail lines vs lost sequences in the same window:")
        prev = None
        for line in lines:
            t = rel(line["ts"])
            # A stats line is emitted near the window boundary, not exactly
            # on it; allow 3/4 of an interval so a sequence whose expected
            # time is just after the line still belongs to it.
            window_lost = [
                s
                for s in lost
                if (prev is None or expected_t[s] > prev)
                and expected_t[s] <= t + 0.75 * interval / 1e6
            ]
            other = [(i, n) for i, n in enumerate(line["other"]) if n]
            print(
                f"    {t:6.1f} s  txQ {line['q']:>3}  txFail {line['fail']:2} "
                f"({line['pct']:2}%)  txFailOther {other}  lost {window_lost}"
            )
            prev = t + 0.75 * interval / 1e6
        print("  expected times of the lost sequences (s):")
        print("    " + " ".join(f"{s}:{expected_t[s]:.1f}" for s in lost))

    # Phone replies are counted for the summary; the Mac's RxPkts array is
    # per channel-sequence slot over a different window, so it is printed
    # above rather than compared line by line.
    if subs:
        print(f"  phone echo replies submitted in the trace: {len(subs)}")

    return {
        "lost": lost,
        "sequence": seq,
        "cumulative": cumulative[-1] if cumulative else None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, help="Mac log stream output")
    parser.add_argument("--trace", help="phone icmp trace")
    parser.add_argument("--ping", help="Mac->phone ping output")
    parser.add_argument(
        "--trace-start",
        help="wall clock of trace t=0 (default: the first log timestamp)",
    )
    parser.add_argument(
        "--offset",
        type=float,
        default=0.0,
        help="seconds added to trace time when joining (clock offset)",
    )
    parser.add_argument(
        "--phase",
        action="store_true",
        help="join each request to the Mac's channel sequence (slot and time since the last audible phone MIF)",
    )
    args = parser.parse_args(argv)
    try:
        with open(args.log, encoding="utf-8", errors="replace") as f:
            log_text = f.read()
    except OSError as e:
        print(f"error: {args.log}: {e}", file=sys.stderr)
        return 2
    trace_text = ping_text = None
    for path, attr in ((args.trace, "trace"), (args.ping, "ping")):
        if not path:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError as e:
            print(f"error: {path}: {e}", file=sys.stderr)
            return 2
        if attr == "trace":
            trace_text = text
        else:
            ping_text = text
    log = parse_log(log_text)
    analyse(log, trace_text, ping_text, args.trace_start, args.offset)
    if args.phase:
        if not trace_text or not ping_text:
            print("phase: needs --trace and --ping", file=sys.stderr)
        else:
            phase_report(log, trace_text, ping_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
