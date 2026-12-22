#!/usr/bin/env python3
"""Join an awdl-lab ICMPv6 trace with ping output and localise echo loss.

The phone writes one ``ev=<stage> t=<host us> k=...`` line per event
(``--trace-icmp``); the Mac's ping output says which sequence numbers it
got replies for. This script prints, per sequence number, the last stage
the trace reached, the per-stage loss counts, the stage-to-stage delays and
histograms of the reply decision (``at``) and its submission lateness
against the 16 TU and 64 TU availability windows.

Stdlib only, meant to run with ``python3 -I``:

    python3 -I tools/lab/icmp_trace.py --trace trace.txt \
        --ping ping-mac2phone.txt --ping-reverse ping-phone2mac.txt

Stages, in order for a Mac-initiated echo (the forward direction):

    rx        a data frame carrying the request arrived on the monitor
    deliver   Owly handed the request to the TAP (r=ok/full/error/...)
    tap_read  the kernel's echo reply was read back from the TAP
    tx        the node decided to transmit the reply (at, wait, path)
    submit    sendmsg returned (ok=1/0; err=... on failure)

For a phone-initiated echo (the control direction) the order is
``tap_read, tx, submit, rx, deliver``: the request leaves first and the
Mac's reply arrives last.

A sequence number whose last stage is ``tap_read`` was lost between the
kernel's reply and the node's transmit decision; one whose last stage is
``tx`` was lost in the held queue or the pacer; one that reaches ``submit``
was lost after userspace (radio, firmware or the Mac).
"""

import argparse
import re
import sys
from collections import Counter, defaultdict

# Stages in the order a packet passes them, per direction.
STAGES = {
    "mac2phone": ("rx", "deliver", "tap_read", "tx", "submit"),
    "phone2mac": ("tap_read", "tx", "submit", "rx", "deliver"),
}

# Histogram edges in microseconds. The AWDL windows are 16 TU = 16384 us
# (one availability window) and 64 TU = 65536 us (one channel-sequence slot).
WINDOW_EDGES = (0, 1_000, 4_096, 16_384, 65_536, 1_000_000)
WINDOW_LABELS = (
    "0",
    "1us-1ms",
    "1-4ms",
    "4-16ms",
    "16-64ms",
    "64ms-1s",
    ">1s",
)

# The session keepalive's ICMPv6 echo id (`KEEPALIVE_ECHO_ID` in
# session.rs); it is not a ping and must not enter the accounting.
KEEPALIVE_ID = 0x4B41

# A trace event's `ev` name where it differs from the stage name.
EVENT_STAGE = {"sub": "submit"}


def parse_trace(text):
    """Return (events, start, end, bad). A malformed line is counted."""
    events, start, end, bad = [], None, None, 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fields = {}
        for token in line.split():
            if "=" not in token:
                continue
            key, value = token.split("=", 1)
            try:
                value = int(value)
            except ValueError:
                pass
            fields[key] = value
        if "ev" not in fields:
            bad += 1
            continue
        if fields.get("id") == KEEPALIVE_ID:
            continue
        ev = fields["ev"]
        if ev == "start":
            start = fields
        elif ev == "end":
            end = fields
        else:
            events.append(fields)
    return events, start, end, bad


def direction(event):
    """Which ping direction an event belongs to, from its ICMP type and side."""
    kind, side = event.get("k"), event.get("d")
    if kind == "req":
        return "mac2phone" if side == "in" else "phone2mac"
    if kind == "rep":
        return "mac2phone" if side == "out" else "phone2mac"
    return None


def parse_ping(text):
    """Sequence numbers a ping reported, and its transmitted/received totals."""
    received, timeouts = [], []
    transmitted = None
    for line in text.splitlines():
        m = re.search(r"icmp_seq[= ](\d+)", line)
        if m:
            seq = int(m.group(1))
            if seq not in received:
                received.append(seq)
            continue
        m = re.search(r"Request timeout for icmp_seq (\d+)", line)
        if m:
            timeouts.append(int(m.group(1)))
        m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", line)
        if m:
            transmitted = int(m.group(1))
    return {
        "received": sorted(received),
        "timeouts": sorted(timeouts),
        "transmitted": transmitted,
    }


def build_groups(events):
    """Group events by (direction, id, seq), keeping the first time per stage."""
    groups = {}
    for event in events:
        d = direction(event)
        if d is None or "id" not in event or "seq" not in event:
            continue
        key = (d, event["id"], event["seq"])
        g = groups.setdefault(
            key,
            {
                "dir": d,
                "id": event["id"],
                "seq": event["seq"],
                "times": {},
                "counts": Counter(),
                "rxs": [],
                "tx": [],
                "subs": [],
                "drops": [],
                "dups": 0,
            },
        )
        ev = event["ev"]
        g["counts"][ev] += 1
        if ev == "rx":
            g["rxs"].append(event)
            if event.get("retry") == 1:
                g["dups"] += 1
        stage = EVENT_STAGE.get(ev, ev)
        if stage in STAGES[d] and stage not in g["times"]:
            g["times"][stage] = event.get("t")
        if ev == "tx":
            g["tx"].append(event)
        elif ev == "sub":
            g["subs"].append(event)
        elif ev == "drop":
            g["drops"].append(event)
    return groups


def last_stage(group):
    """(index, name) of the furthest stage the group reached, or (None, None)."""
    order = STAGES[group["dir"]]
    best = None
    for name in order:
        if name in group["times"]:
            best = name
    return (order.index(best), best) if best else (None, None)


def submit_failed(group):
    """True when every submission for this group failed."""
    subs = group["subs"]
    return bool(subs) and not any(s.get("ok") == 1 for s in subs)


def loss_stage(group, got_reply):
    """Where the echo was lost, from the trace and the peer's ping.

    ``got_reply`` is True/False when the peer's ping says whether that
    sequence got a reply, or None when no ping file was given.
    """
    order = STAGES[group["dir"]]
    idx, name = last_stage(group)
    if idx is None:
        return "before_rx"
    if submit_failed(group):
        return "submit_failed"
    if idx == len(order) - 1:
        if got_reply is False:
            return "after_" + name
        return "none"
    return name + "->" + order[idx + 1]


def expected_seqs(groups, ping):
    if ping is not None:
        if ping.get("transmitted"):
            return list(range(ping["transmitted"]))
        return list(ping.get("received", []))
    return sorted({g["seq"] for g in groups})


def dominant_id(groups, direction_name):
    """The id of the ping itself, apart from the node's neighbour echo.

    The node sends its own ICMPv6 echo with id 0x4f77 every few seconds
    (`node.rs` ECHO_ID); its sequence numbers collide with the phone ping's.
    The ping's requests are the ones the host read from the TAP (forward:
    `rx`; control: `tap_read`), so the id with the most of those is the
    ping. Without that, the neighbour echo's undelivered reply is mistaken
    for a control-ping loss.
    """
    counts = Counter()
    stage = "rx" if direction_name == "mac2phone" else "tap_read"
    for g in groups:
        counts[g["id"]] += g["counts"].get(stage, 0)
    return counts.most_common(1)[0][0] if counts else None


def pick_group(groups, direction_name, seq, ping_id=None):
    """The group for one sequence, preferring the ping's own id."""
    matches = [
        g
        for g in groups
        if g["dir"] == direction_name
        and g["seq"] == seq
        and (ping_id is None or g["id"] == ping_id)
    ]
    if not matches:
        return None
    return max(matches, key=lambda g: sum(g["counts"].values()))


def percentiles(values):
    if not values:
        return None
    values = sorted(values)
    n = len(values)

    def at(p):
        return values[min(n - 1, max(0, int(round(p * (n - 1)))))]

    return {"n": n, "median": at(0.5), "p95": at(0.95), "max": values[-1]}


def histogram(values):
    """Counts per WINDOW_LABELS bucket; negative and missing are separate.

    Bucket 0 is exactly zero, bucket i (1..) is ``edges[i-1] < value <=
    edges[i]``, and the last bucket is everything above the last edge.
    """
    counts = [0] * len(WINDOW_LABELS)
    missing = 0
    for value in values:
        if value is None:
            missing += 1
            continue
        value = abs(int(value))
        if value == 0:
            counts[0] += 1
            continue
        placed = False
        for i in range(1, len(WINDOW_EDGES)):
            if value <= WINDOW_EDGES[i]:
                counts[i] += 1
                placed = True
                break
        if not placed:
            counts[-1] += 1
    return counts, missing


def delays(groups):
    """Stage-to-stage delays and decision/submission lateness, in us."""
    out = defaultdict(list)
    for g in groups:
        t = g["times"]
        if "rx" in t and "deliver" in t:
            out["rx->deliver"].append(t["deliver"] - t["rx"])
        # tmap is when the radio received the frame, on the host clock; the
        # difference to the TAP write is the delivery + Owly processing delay.
        for rx in g.get("rxs", []):
            if isinstance(rx.get("tmap"), int) and "deliver" in t:
                out["rx_map->deliver"].append(t["deliver"] - rx["tmap"])
        if "deliver" in t and "tap_read" in t:
            out["deliver->tap_read"].append(t["tap_read"] - t["deliver"])
        if "tap_read" in t and "tx" in t:
            out["tap_read->tx"].append(t["tx"] - t["tap_read"])
        if "tx" in t and "submit" in t:
            out["tx->submit"].append(t["submit"] - t["tx"])
        if "submit" in t and "rx" in t:
            out["submit->rx"].append(t["rx"] - t["submit"])
        for tx in g["tx"]:
            if "at" in tx and "submit" in t:
                out["submit-at"].append(t["submit"] - tx["at"])
            if "at" in tx and "tx" in t:
                out["tx-at"].append(t["tx"] - tx["at"])
    return out


def loss_table(subset, ping_data, direction_name):
    """(rows, per-loss counts, reasons) for one direction."""
    seqs = expected_seqs(subset, ping_data)
    received = set(ping_data["received"]) if ping_data else None
    ping_id = dominant_id(subset, direction_name) if ping_data else None
    rows, losses, reasons = [], Counter(), Counter()
    for seq in seqs:
        g = pick_group(subset, direction_name, seq, ping_id)
        got = (seq in received) if received is not None else None
        if g is None:
            rows.append((seq, None, None, "never seen", got, ""))
            losses["before_rx"] += 1
            continue
        _, stage = last_stage(g)
        loss = loss_stage(g, got)
        losses[loss] += 1
        for drop in g["drops"]:
            reasons[drop.get("reason", "?")] += 1
        for sub in g["subs"]:
            if sub.get("ok") == 0:
                reasons["submit:" + str(sub.get("err", "?"))] += 1
        seen = ",".join(s for s in STAGES[direction_name] if s in g["times"])
        rows.append((seq, g["id"], stage, loss, got, seen))
    return rows, losses, reasons


def summarise(events, groups, ping, ping_reverse, trace_path):
    lines = []
    lines.append(f"trace: {trace_path}")
    counts = Counter(e["ev"] for e in events)
    lines.append(
        "events: "
        + " ".join(f"{k}={counts[k]}" for k in ("rx", "deliver", "tap_read", "tx", "sub", "drop"))
    )
    pace_events = [e for e in events if e.get("ev") == "pace"]
    if pace_events:
        lines.append("pacer events (aggregate; the pacer does not expose a frame id):")
        for event in pace_events[:20]:
            fields = " ".join(f"{k}={v}" for k, v in event.items() if k not in ("ev", "t"))
            lines.append(f"  t={event.get('t')} {fields}")
        if len(pace_events) > 20:
            lines.append(f"  ... {len(pace_events) - 20} more")

    for name, ping_data, label in (
        ("mac2phone", ping, "Mac->phone"),
        ("phone2mac", ping_reverse, "phone->Mac (control)"),
    ):
        subset = [g for g in groups.values() if g["dir"] == name]
        lines.append("")
        ping_id = dominant_id(subset, name) if ping_data else None
        id_text = f" (ping id 0x{ping_id:04x})" if ping_id is not None else ""
        lines.append(f"{label}: {len(subset)} echo id/seq groups{id_text}")
        seqs = expected_seqs(subset, ping_data)
        if not seqs:
            lines.append("  no sequence numbers (no ping file and no trace events)")
            continue
        rows, losses, reasons = loss_table(subset, ping_data, name)
        for row in rows[: getattr(summarise, "limit", 200)]:
            seq, ident, stage, loss, got, seen = row
            ident_s = "-" if ident is None else f"0x{ident:04x}"
            got_s = "?" if got is None else ("yes" if got else "no")
            lines.append(
                f"  seq={seq:<4} id={ident_s:<6} last={str(stage):<8} "
                f"loss={loss:<14} peer_reply={got_s:<3} {seen}"
            )
        if len(rows) > getattr(summarise, "limit", 200):
            lines.append(f"  ... {len(rows) - summarise.limit} more")
        lines.append("  per-stage loss:")
        for key in stage_loss_order(name):
            if losses[key]:
                lines.append(f"    {key:<20} {losses[key]}")
        if reasons:
            lines.append("  reasons: " + ", ".join(f"{k}={v}" for k, v in sorted(reasons.items())))
        d = delays(subset)
        lines.append("  delays (us):")
        for key in delay_order(name):
            p = percentiles(d.get(key, []))
            if p:
                lines.append(
                    f"    {key:<18} n={p['n']:<5} median={p['median']:<8} "
                    f"p95={p['p95']:<8} max={p['max']}"
                )
        waits = [tx.get("wait") for g in subset for tx in g["tx"] if tx.get("wait") != "none"]
        wait_counts, wait_missing = histogram(waits)
        lines.append("  histogram availability wait at tx:")
        for label, n in zip(WINDOW_LABELS, wait_counts):
            if n:
                lines.append(f"    {label:<10} {n}")
        if wait_missing:
            lines.append(f"    peer_gone  {wait_missing}")
        lateness = d.get("submit-at", [])
        lat_counts, _ = histogram(lateness)
        lines.append("  histogram submit-at (reply lateness vs decision):")
        for label, n in zip(WINDOW_LABELS, lat_counts):
            if n:
                lines.append(f"    {label:<10} {n}")
        dispatch = d.get("tx-at", [])
        dis_counts, _ = histogram(dispatch)
        lines.append("  histogram tx-at (dispatch delay):")
        for label, n in zip(WINDOW_LABELS, dis_counts):
            if n:
                lines.append(f"    {label:<10} {n}")
    return "\n".join(lines)


def stage_loss_order(name):
    order = STAGES[name]
    out = ["before_rx"]
    out += [f"{order[i]}->{order[i + 1]}" for i in range(len(order) - 1)]
    out.append("submit_failed")
    out.append("after_" + order[-1])
    return out


def delay_order(name):
    if name == "mac2phone":
        return [
            "rx->deliver",
            "rx_map->deliver",
            "deliver->tap_read",
            "tap_read->tx",
            "tx->submit",
            "tx-at",
            "submit-at",
        ]
    return [
        "tap_read->tx",
        "tx->submit",
        "submit->rx",
        "rx->deliver",
        "tx-at",
        "submit-at",
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trace", required=True, help="phone trace file")
    parser.add_argument("--ping", help="Mac->phone ping output (forward direction)")
    parser.add_argument("--ping-reverse", help="phone->Mac ping output (control)")
    parser.add_argument("--limit", type=int, default=200, help="sequence rows to print")
    args = parser.parse_args(argv)

    try:
        with open(args.trace, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        print(f"error: {args.trace}: {e}", file=sys.stderr)
        return 2
    ping = ping_reverse = None
    if args.ping:
        try:
            with open(args.ping, encoding="utf-8", errors="replace") as f:
                ping = parse_ping(f.read())
        except OSError as e:
            print(f"error: {args.ping}: {e}", file=sys.stderr)
            return 2
    if args.ping_reverse:
        try:
            with open(args.ping_reverse, encoding="utf-8", errors="replace") as f:
                ping_reverse = parse_ping(f.read())
        except OSError as e:
            print(f"error: {args.ping_reverse}: {e}", file=sys.stderr)
            return 2

    events, start, end, bad = parse_trace(text)
    if bad:
        print(f"warning: {bad} malformed trace line(s)", file=sys.stderr)
    groups = build_groups(events)
    summarise.limit = args.limit
    print(summarise(events, groups, ping, ping_reverse, args.trace))
    if start:
        print("config: " + " ".join(f"{k}={v}" for k, v in start.items() if k != "ev"))
    if end:
        print("counters: " + " ".join(f"{k}={v}" for k, v in end.items() if k != "ev"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
