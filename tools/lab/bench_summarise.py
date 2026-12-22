#!/usr/bin/env python3
"""Turn one bench.sh run directory into a sanitised summary.

    python3 -I tools/lab/bench_summarise.py RUN_DIR [--out DIR]

Writes summary.md and summary.csv into --out (default: RUN_DIR). The raw
session log, per-run JSON and errors stay where they are; this only reads
them. MAC addresses are shortened to `..:<last octet>` so the Markdown/CSV
can go into research/evidence/ while the raw captures do not.

Failed runs are never dropped: they count in `runs_failed` and appear in the
Failures table with the sender's or receiver's error.
"""

import argparse
import csv
import io
import json
import os
import re
import statistics
import sys

MAC_RE = re.compile(r"(?i)\b(?:[0-9a-f]{2}:){5}([0-9a-f]{2})\b")
RTT_RE = re.compile(r"time[=<]\s*([0-9.]+)\s*ms")
LOSS_RE = re.compile(
    r"(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets\s+)?received", re.I
)


def sanitize(text):
    return MAC_RE.sub(r"..:\1", text)


def read_meta(run_dir):
    meta = {}
    path = os.path.join(run_dir, "meta.txt")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if "=" in line:
                    key, value = line.split("=", 1)
                    meta[key.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return meta


def read_results(run_dir):
    """Returns (entries, malformed lines)."""
    entries = []
    malformed = 0
    path = os.path.join(run_dir, "results.jsonl")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    malformed += 1
                    continue
                if not isinstance(entry, dict):
                    malformed += 1
                    continue
                entries.append(entry)
    except FileNotFoundError:
        pass
    return entries, malformed


def human_size(n):
    n = int(n)
    for unit, factor in (("MiB", 1 << 20), ("KiB", 1 << 10)):
        if n >= factor:
            value = n / factor
            return ("%g %s" % (round(value, 3), unit))
    return "%d B" % n


def percentile(values, p):
    """Nearest-rank percentile of an ascending list."""
    if not values:
        return None
    k = max(1, int(-(-p * len(values) // 100)))
    return values[min(k, len(values)) - 1]


def ran_ok(entry):
    sender = entry.get("sender")
    receiver = entry.get("receiver")
    if not isinstance(sender, dict) or not isinstance(receiver, dict):
        return False
    if not sender.get("ok") or not receiver.get("ok"):
        return False
    if entry.get("send_rc", 0) not in (0, "0", None):
        return False
    if entry.get("recv_rc", 0) not in (0, "0", None):
        return False
    return True


def sha_ok(entry):
    sender = entry.get("sender")
    receiver = entry.get("receiver")
    if not isinstance(sender, dict) or not isinstance(receiver, dict):
        return False
    return bool(sender.get("sha256_match")) and bool(receiver.get("sha256_match"))


def run_error(entry):
    parts = []
    for side in ("sender", "receiver"):
        obj = entry.get(side)
        if isinstance(obj, dict) and obj.get("error"):
            parts.append("%s: %s" % (side, obj["error"]))
    for side in ("send_rc", "recv_rc"):
        rc = entry.get(side)
        if rc not in (0, "0", None):
            parts.append("%s=%s" % (side, rc))
    if not parts:
        parts.append("missing JSON or ok:false")
    return "; ".join(parts)


def aggregate(entries, sizes):
    groups = {}
    for entry in entries:
        direction = entry.get("dir", "?")
        size = entry.get("size")
        groups.setdefault((direction, size), []).append(entry)

    rows = []
    for direction in ("phone2mac", "mac2phone"):
        for size in sizes:
            group = groups.get((direction, size), [])
            ok = [e for e in group if ran_ok(e)]
            goodput = [
                float(e["sender"]["goodput_mbps"])
                for e in ok
                if isinstance(e.get("sender"), dict)
                and e["sender"].get("goodput_mbps") is not None
            ]
            setup = [
                float(e["sender"]["setup_ms"])
                for e in ok
                if isinstance(e.get("sender"), dict)
                and e["sender"].get("setup_ms") is not None
            ]
            cv = None
            setup_cv = None
            if len(goodput) >= 2:
                mean = statistics.mean(goodput)
                if mean > 0:
                    cv = statistics.stdev(goodput) / mean * 100.0
            if len(setup) >= 2:
                mean = statistics.mean(setup)
                if mean > 0:
                    setup_cv = statistics.stdev(setup) / mean * 100.0
            rows.append(
                {
                    "direction": direction,
                    "size": size,
                    "runs": len(group),
                    "runs_ok": len(ok),
                    "runs_failed": len(group) - len(ok),
                    "goodput": goodput,
                    "setup": setup,
                    "cv": cv,
                    "setup_cv": setup_cv,
                    "sha_match": sum(1 for e in ok if sha_ok(e)),
                    "sha_mismatch": len(ok) - sum(1 for e in ok if sha_ok(e)),
                }
            )
    return rows


def read_text(run_dir, name):
    try:
        with open(os.path.join(run_dir, name), encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def parse_ping(text):
    rtts = []
    for match in RTT_RE.finditer(text):
        try:
            rtts.append(float(match.group(1)))
        except ValueError:
            pass
    transmitted = received = None
    loss = LOSS_RE.search(text)
    if loss:
        transmitted = int(loss.group(1))
        received = int(loss.group(2))
    if received is None:
        received = len(rtts)
    lost = None
    if transmitted:
        lost = (transmitted - received) * 100.0 / transmitted
    rtts.sort()
    return {
        "transmitted": transmitted,
        "received": received,
        "loss_pct": lost,
        "min": rtts[0] if rtts else None,
        "median": statistics.median(rtts) if rtts else None,
        "p95": percentile(rtts, 95),
        "p99": percentile(rtts, 99),
        "max": rtts[-1] if rtts else None,
    }


COUNTER_PATTERNS = [
    ("rx frames", re.compile(r"^rx: (\d+) frames", re.M)),
    (
        "netif tap rx/tx",
        re.compile(r"^netif: tap rx (\d+) tx (\d+)", re.M),
    ),
    (
        "netif drops (non-ipv6/runt/tx_full/tx_error/tx_too_big/peer_errors)",
        re.compile(
            r"^netif: .*non-ipv6 (\d+) runt (\d+) tx_full (\d+) tx_error (\d+) "
            r"tx_too_big (\d+) peer_errors (\d+)",
            re.M,
        ),
    ),
    (
        "outbound/delivered",
        re.compile(r"; outbound (\d+) delivered (\d+)", re.M),
    ),
    (
        "tx queued/errors/data-not-sent/held/dropped",
        re.compile(
            r"^tx: queued to driver \d+ .*errors (\d+) .*data frames not sent (\d+), "
            r"held (\d+) dropped (\d+)",
            re.M,
        ),
    ),
    (
        "tx submit attempts/failed",
        re.compile(r"^tx submit: (\d+) attempts, (\d+) failed \((\d+)%\)", re.M),
    ),
]


def parse_counters(log_text):
    counters = []
    for name, pattern in COUNTER_PATTERNS:
        match = pattern.search(log_text)
        if match:
            counters.append((name, " / ".join(match.groups())))
    for name in (
        "TX send minus decision",
        "timer lateness",
        "master error",
        "radio-txdelay",
    ):
        for line in log_text.splitlines():
            if line.startswith("timing: " + name):
                counters.append((name, line[len("timing: ") + len(name) + 2 :]))
                break
    for line in log_text.splitlines():
        if line.startswith("RESULT monitor:"):
            counters.append(("RESULT monitor", line[len("RESULT monitor: ") :]))
            break
    return counters


def parse_pacing(log_text):
    """Structured pacer counters from the `pacing:` session lines."""
    out = {}
    line = next(
        (
            l
            for l in log_text.splitlines()
            if l.startswith("pacing:") and "queued" in l
        ),
        "",
    )
    patterns = {
        "queued": r"queued (\d+) sent \d+",
        "sent": r"queued \d+ sent (\d+)",
        "sent_late": r"\(late (\d+)\)",
        "deferred_budget": r"deferred budget (\d+)",
        "deferred_slot": r"budget \d+ slot (\d+)",
        "deferred_tail": r"slot \d+ tail (\d+)",
        "retried": r"retried (\d+);",
        "dropped_queue_full": r"queue_full (\d+)",
        "dropped_expired": r"queue_full \d+ expired (\d+)",
        "dropped_permanent": r"expired \d+ permanent (\d+)",
        "dropped_retries": r"permanent \d+ retries (\d+)",
        "dropped_no_peer": r"retries \d+ no_peer (\d+)",
        "max_occupancy": r"occupancy max (\d+)",
        "queued_now": r"occupancy max \d+ now (\d+)",
        "paused_read_us": r"paused_read (\d+) us",
        "read_pause_entries": r"paused_read \d+ us in (\d+) pauses",
        "high_watermark": r"watermark high (\d+)",
        "low_watermark": r"watermark high \d+ low (\d+)",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, line)
        if match:
            out[key] = int(match.group(1))
    for l in log_text.splitlines():
        match = re.search(
            r"aimd tx_errors samples (\d+) budget (\d+) up (\d+) down (\d+)", l
        )
        if match:
            out["aimd_samples"] = int(match.group(1))
            out["aimd_budget"] = int(match.group(2))
            out["aimd_increases"] = int(match.group(3))
            out["aimd_decreases"] = int(match.group(4))
            break
    return out


KERNEL_FIELDS = [
    ("sent_mgmt", r"sent mgmt (\d+)"),
    ("sent_data", r"data (\d+)"),
    ("completed_ok", r"completed ok (\d+)"),
    ("no_ack", r"no_ack (\d+)"),
    ("discard", r"discard (\d+)"),
    ("other", r"other (\d+)"),
    ("stale", r"stale (\d+)"),
    ("busy", r"busy (\d+)"),
    ("nomem", r"nomem (\d+)"),
    ("submit_failed", r"submit_failed (\d+)"),
    ("not_ready", r"not_ready (\d+)"),
    ("reg_blocked", r"reg_blocked (\d+)"),
    ("lifecycle_failed", r"lifecycle_failed (\d+)"),
    ("outstanding", r"outstanding (\d+)"),
]


def parse_kernel(text):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return None, {}
    chosen = lines[-1]
    for line in reversed(lines):
        if "removed" in line:
            chosen = line
            break
    values = {}
    for name, pattern in KERNEL_FIELDS:
        match = re.search(pattern, chosen)
        if match:
            values[name] = int(match.group(1))
    return chosen, values


def parse_cleanup(text):
    checks = []
    for line in text.splitlines():
        parts = line.split("|", 2)
        if len(parts) < 2:
            continue
        checks.append(
            {
                "status": parts[0],
                "name": parts[1],
                "detail": parts[2] if len(parts) > 2 else "",
            }
        )
    return checks


def parse_samples(text, tick_hz=100):
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        try:
            rows.append(
                {
                    "t": int(parts[0]),
                    "ticks": int(parts[1]) + int(parts[2]),
                    "rss": int(parts[3]),
                }
            )
        except ValueError:
            continue
    if not rows:
        return None
    rss = sorted(row["rss"] for row in rows)
    result = {
        "samples": len(rows),
        "rss_min": rss[0],
        "rss_median": statistics.median(rss),
        "rss_max": rss[-1],
        "cpu_pct": None,
    }
    if len(rows) >= 2 and rows[-1]["t"] > rows[0]["t"]:
        dt = rows[-1]["t"] - rows[0]["t"]
        ticks = rows[-1]["ticks"] - rows[0]["ticks"]
        result["cpu_pct"] = ticks / float(tick_hz) / dt * 100.0
    return result


def fmt(value, digits=2, suffix=""):
    if value is None:
        return "-"
    return ("%." + str(digits) + "f%s") % (value, suffix)


def fmt_triple(values, digits=2):
    if not values:
        return "-"
    lo = min(values)
    mid = statistics.median(values)
    hi = max(values)
    return "%s / %s / %s" % (fmt(lo, digits), fmt(mid, digits), fmt(hi, digits))


def summarise(run_dir):
    meta = read_meta(run_dir)
    entries, malformed = read_results(run_dir)
    try:
        sizes = [int(s) for s in meta.get("sizes", "").split(",") if s]
    except ValueError:
        sizes = []
    if not sizes:
        sizes = sorted({int(e["size"]) for e in entries if "size" in e})

    rows = aggregate(entries, sizes)
    failures = [e for e in entries if not ran_ok(e)]
    session_rc = read_text(run_dir, "session.rc").strip()
    log_text = read_text(run_dir, "session.log")
    counters = parse_counters(log_text)
    kernel_text = read_text(run_dir, "kernel-tx.txt")
    if not kernel_text.strip():
        # monitor.sh prints the helper's lines during restore.
        kernel_text = "\n".join(
            line for line in log_text.splitlines() if "awdl-mon-tx:" in line
        )
    kernel_line, kernel = parse_kernel(kernel_text)
    pings = {
        "phone2mac": parse_ping(read_text(run_dir, "ping-phone2mac.txt")),
        "mac2phone": parse_ping(read_text(run_dir, "ping-mac2phone.txt")),
    }
    cleanup = parse_cleanup(read_text(run_dir, "cleanup.txt"))
    samples = parse_samples(read_text(run_dir, "phone-samples.tsv"))
    cleanup_failed = any(c["status"].upper() == "FAIL" for c in cleanup)
    no_cleanup = not cleanup
    ok = (
        bool(entries)
        and not failures
        and not malformed
        and not cleanup_failed
        and not no_cleanup
        and session_rc in ("0", "")
    )

    out = io.StringIO()
    w = out.write
    w("# Phase 6 TCP benchmark summary\n\n")
    w("- Date: %s\n" % meta.get("date", "-"))
    w("- Phone: %s (serial %s), %s MHz\n" % (
        meta.get("model", "-"),
        meta.get("serial", "-"),
        meta.get("freq_mhz", "-"),
    ))
    w("- Session: %s s, mode %s; host %s\n" % (
        meta.get("session_seconds", "-"),
        meta.get("mode", "-"),
        meta.get("host", "-"),
    ))
    w("- Matrix: reps %s, sizes %s, seed %s\n" % (
        meta.get("reps", "-"),
        ", ".join(human_size(s) for s in sizes) or "-",
        meta.get("seed", "-"),
    ))
    w("- Result: **%s** (%d runs, %d failed, %d malformed)\n\n" % (
        "PASS" if ok else "FAIL",
        len(entries),
        len(failures),
        malformed,
    ))

    w("## TCP goodput and setup\n\n")
    w("Goodput is the sender's bytes over its transfer time; setup is the\n")
    w("sender's connect time. CV is the coefficient of variation across\n")
    w("successful runs.\n\n")
    w("| Direction | Size | Runs ok/total | Goodput Mbps min / median / max | CV % | Setup ms min / median / max | Setup CV % | SHA match |\n")
    w("|---|---|---|---|---|---|---|---|\n")
    for row in rows:
        w("| %s | %s | %d/%d | %s | %s | %s | %s | %d/%d |\n" % (
            row["direction"],
            human_size(row["size"]),
            row["runs_ok"],
            row["runs"],
            fmt_triple(row["goodput"]),
            fmt(row["cv"]),
            fmt_triple(row["setup"]),
            fmt(row["setup_cv"]),
            row["sha_match"],
            row["sha_match"] + row["sha_mismatch"],
        ))
    w("\n")

    w("## Failures\n\n")
    if not failures and not malformed:
        w("None.\n\n")
    else:
        w("| Direction | Size | Rep | Error |\n")
        w("|---|---|---|---|\n")
        for entry in failures:
            w("| %s | %s | %s | %s |\n" % (
                entry.get("dir", "?"),
                human_size(entry.get("size", 0)),
                entry.get("rep", "?"),
                run_error(entry).replace("|", "\\|"),
            ))
        if malformed:
            w("| - | - | - | %d malformed results.jsonl line(s) |\n" % malformed)
        w("\n")

    w("## ping6\n\n")
    w("| Direction | Sent | Received | Loss % | RTT ms min / median / p95 / p99 / max |\n")
    w("|---|---|---|---|---|\n")
    for direction, ping in pings.items():
        w("| %s | %s | %s | %s | %s / %s / %s / %s / %s |\n" % (
            direction,
            ping["transmitted"] if ping["transmitted"] is not None else "-",
            ping["received"],
            fmt(ping["loss_pct"], 1),
            fmt(ping["min"]),
            fmt(ping["median"]),
            fmt(ping["p95"]),
            fmt(ping["p99"]),
            fmt(ping["max"]),
        ))
    w("\n")

    w("## Session counters\n\n")
    if not counters:
        w("No session summary lines found.\n\n")
    else:
        w("| Counter | Value |\n|---|---|\n")
        for name, value in counters:
            w("| %s | %s |\n" % (name, value.replace("|", "\\|")))
        w("\n")

    w("## Pacing\n\n")
    pacing = parse_pacing(log_text)
    if not pacing:
        w("No `pacing:` summary line found (pacing off, or an old binary).\n\n")
    else:
        w("| Counter | Value |\n|---|---|\n")
        for key in (
            "queued",
            "sent",
            "sent_late",
            "deferred_budget",
            "deferred_slot",
            "deferred_tail",
            "retried",
            "dropped_queue_full",
            "dropped_expired",
            "dropped_permanent",
            "dropped_retries",
            "dropped_no_peer",
            "max_occupancy",
            "queued_now",
            "paused_read_us",
            "read_pause_entries",
            "high_watermark",
            "low_watermark",
            "aimd_samples",
            "aimd_budget",
            "aimd_increases",
            "aimd_decreases",
        ):
            if key in pacing:
                w("| %s | %d |\n" % (key, pacing[key]))
        w("\n")

    w("## Kernel TX helper\n\n")
    if kernel_line is None:
        w("No `awdl-mon-tx` line found (kernel log or session log missing).\n\n")
    else:
        w("```\n%s\n```\n\n" % kernel_line)
        if kernel:
            w("| Field | Value |\n|---|---|\n")
            for name, value in kernel.items():
                w("| %s | %d |\n" % (name, value))
            w("\n")

    w("## Phone CPU and RSS\n\n")
    if samples is None:
        w("No samples.\n\n")
    else:
        w("- Samples: %d\n" % samples["samples"])
        w("- RSS KiB min / median / max: %d / %g / %d\n" % (
            samples["rss_min"],
            samples["rss_median"],
            samples["rss_max"],
        ))
        w("- CPU: %s (utime+stime over sampled wall time; 100 Hz assumed)\n\n" % (
            fmt(samples["cpu_pct"], 1, "%")
        ))

    w("## Cleanup\n\n")
    if not cleanup:
        w("No cleanup results (device was not verified, or the run stopped early).\n\n")
    else:
        w("| Check | Result | Detail |\n|---|---|---|\n")
        for check in cleanup:
            w("| %s | %s | %s |\n" % (
                check["name"],
                check["status"],
                check["detail"].replace("|", "\\|"),
            ))
        w("\n")
    w("- Session exit status: %s\n" % (session_rc or "not recorded"))
    w("\n")

    markdown = sanitize(out.getvalue())

    csv_out = io.StringIO()
    writer = csv.writer(csv_out, lineterminator="\n")
    writer.writerow(
        [
            "direction",
            "size_bytes",
            "size",
            "runs_ok",
            "runs_failed",
            "runs_total",
            "goodput_min_mbps",
            "goodput_median_mbps",
            "goodput_max_mbps",
            "goodput_cv_pct",
            "setup_cv_pct",
            "setup_min_ms",
            "setup_median_ms",
            "setup_max_ms",
            "sha_match",
            "sha_mismatch",
        ]
    )
    for row in rows:
        goodput = row["goodput"]
        setup = row["setup"]
        writer.writerow(
            [
                row["direction"],
                row["size"],
                human_size(row["size"]),
                row["runs_ok"],
                row["runs_failed"],
                row["runs"],
                fmt(min(goodput)) if goodput else "",
                fmt(statistics.median(goodput)) if goodput else "",
                fmt(max(goodput)) if goodput else "",
                fmt(row["cv"]) if row["cv"] is not None else "",
                fmt(row["setup_cv"]) if row["setup_cv"] is not None else "",
                fmt(min(setup)) if setup else "",
                fmt(statistics.median(setup)) if setup else "",
                fmt(max(setup)) if setup else "",
                row["sha_match"],
                row["sha_mismatch"],
            ]
        )
    return markdown, sanitize(csv_out.getvalue())


def run_summary(run_dir):
    """Everything one bench.sh run directory contributes to the matrix."""
    meta = read_meta(run_dir)
    entries, malformed = read_results(run_dir)
    try:
        sizes = [int(s) for s in meta.get("sizes", "").split(",") if s]
    except ValueError:
        sizes = []
    if not sizes:
        sizes = sorted({int(e["size"]) for e in entries if "size" in e})
    log_text = read_text(run_dir, "session.log")
    kernel_text = read_text(run_dir, "kernel-tx.txt")
    if not kernel_text.strip():
        kernel_text = "\n".join(
            line for line in log_text.splitlines() if "awdl-mon-tx:" in line
        )
    _, kernel = parse_kernel(kernel_text)
    return {
        "name": os.path.basename(os.path.normpath(run_dir)),
        "meta": meta,
        "rows": aggregate(entries, sizes),
        "entries": entries,
        "malformed": malformed,
        "pacer": parse_pacing(log_text),
        "kernel": kernel,
        "pings": {
            "phone2mac": parse_ping(read_text(run_dir, "ping-phone2mac.txt")),
            "mac2phone": parse_ping(read_text(run_dir, "ping-mac2phone.txt")),
        },
        "samples": parse_samples(read_text(run_dir, "phone-samples.tsv")),
    }


def median(values):
    return statistics.median(values) if values else None


def compare_runs(parent):
    """One table across the configuration subdirectories of a matrix run."""
    names = sorted(
        d
        for d in os.listdir(parent)
        if os.path.isdir(os.path.join(parent, d))
        and (
            os.path.exists(os.path.join(parent, d, "results.jsonl"))
            or os.path.exists(os.path.join(parent, d, "session.log"))
        )
    )
    if not names:
        raise SystemExit("no configuration run directories under %s" % parent)
    runs = [run_summary(os.path.join(parent, name)) for name in names]

    out = io.StringIO()
    w = out.write
    w("# Phase 7 pacing comparison\n\n")
    w("- Date: %s\n" % read_meta(os.path.join(parent, names[0])).get("date", "-"))
    w("- Configurations: %s\n" % ", ".join(r["name"] for r in runs))
    first = runs[0]["meta"]
    w("- Matrix: reps %s, sizes %s\n" % (
        first.get("reps", "-"),
        ", ".join(
            human_size(int(s)) for s in first.get("sizes", "").split(",") if s
        )
        or "-",
    ))
    w("- Summary is per configuration and direction; kernel and pacer columns\n")
    w("  are the one monitor session that configuration ran.\n\n")

    w("## Configurations\n\n")
    w("| Config | Pacing | Frames/window | Airtime us/window | Backpressure | Legacy | AIMD | Session |\n")
    w("|---|---|---|---|---|---|---|---|\n")
    for run in runs:
        meta = run["meta"]
        w("| %s | %s | %s | %s | %s | %s | %s | %s s, %s |\n" % (
            run["name"],
            "off" if meta.get("pacing", "1") == "0" else "on",
            meta.get("pace_budget", "-"),
            meta.get("pace_airtime_us", "-") or "-",
            meta.get("pace_backpressure", "1"),
            meta.get("pace_legacy", "0"),
            meta.get("pace_aimd", "0"),
            meta.get("session_seconds", "-"),
            meta.get("freq_mhz", "-") + " MHz",
        ))
    w("\n")

    w("## Comparison\n\n")
    w("Goodput and setup are medians over the successful reps. Kernel busy/no_ack/\n")
    w("discard are the TX helper's cumulative counters; pacer drops sum every\n")
    w("userspace drop reason. RTT/loss are from the Mac->phone ping; the phone->Mac\n")
    w("loss is shown beside it.\n\n")
    header = (
        "| Config | Direction | Size | ok/total | Goodput Mbps | Setup ms | SHA | "
        "busy | no_ack | discard | Pacer sent | Pacer drops | Deferred | Occ max | "
        "Paused ms | RTT med ms | Loss M->P % | Loss P->M % | CPU % |\n"
    )
    w(header)
    w("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
    for run in runs:
        pacer = run["pacer"]
        kernel = run["kernel"]
        drops = sum(
            pacer.get(k, 0)
            for k in (
                "dropped_queue_full",
                "dropped_expired",
                "dropped_permanent",
                "dropped_retries",
                "dropped_no_peer",
            )
        )
        deferred = sum(
            pacer.get(k, 0)
            for k in ("deferred_budget", "deferred_slot", "deferred_tail")
        )
        mac2phone = run["pings"]["mac2phone"]
        phone2mac = run["pings"]["phone2mac"]
        cpu = run["samples"]["cpu_pct"] if run["samples"] else None
        for row in run["rows"]:
            if row["runs"] == 0:
                continue
            total = row["sha_match"] + row["sha_mismatch"]
            w("| %s | %s | %s | %d/%d | %s | %s | %d/%d | %s | %s | %s | %s | %d | %d | %s | %s | %s | %s | %s | %s |\n" % (
                run["name"],
                row["direction"],
                human_size(row["size"]),
                row["runs_ok"],
                row["runs"],
                fmt(median(row["goodput"])),
                fmt(median(row["setup"])),
                row["sha_match"],
                total,
                kernel.get("busy", "-"),
                kernel.get("no_ack", "-"),
                kernel.get("discard", "-"),
                pacer.get("sent", "-"),
                drops,
                deferred,
                pacer.get("max_occupancy", "-"),
                fmt(
                    pacer["paused_read_us"] / 1000.0
                    if "paused_read_us" in pacer
                    else None,
                    1,
                ),
                fmt(mac2phone.get("median")),
                fmt(mac2phone.get("loss_pct"), 1),
                fmt(phone2mac.get("loss_pct"), 1),
                fmt(cpu, 1),
            ))
    w("\n")
    w("Stop rule: stop raising the budget when busy/no_ack or loss rise\n")
    w("materially (for example busy or no_ack about 25% above the previous\n")
    w("budget, or loss more than 5 percentage points) without a matching\n")
    w("goodput gain; keep the lowest budget that reaches the best goodput with\n")
    w("busy/no_ack flat. See research/tx-pacing.md.\n")

    markdown = sanitize(out.getvalue())

    csv_out = io.StringIO()
    writer = csv.writer(csv_out, lineterminator="\n")
    writer.writerow(
        [
            "config",
            "direction",
            "size_bytes",
            "runs_ok",
            "runs_total",
            "goodput_median_mbps",
            "setup_median_ms",
            "sha_match",
            "sha_mismatch",
            "kernel_busy",
            "kernel_no_ack",
            "kernel_discard",
            "pacer_sent",
            "pacer_drops",
            "pacer_deferred",
            "occupancy_max",
            "paused_read_ms",
            "rtt_median_ms",
            "loss_mac2phone_pct",
            "loss_phone2mac_pct",
            "cpu_pct",
        ]
    )
    for run in runs:
        pacer = run["pacer"]
        kernel = run["kernel"]
        drops = sum(
            pacer.get(k, 0)
            for k in (
                "dropped_queue_full",
                "dropped_expired",
                "dropped_permanent",
                "dropped_retries",
                "dropped_no_peer",
            )
        )
        deferred = sum(
            pacer.get(k, 0)
            for k in ("deferred_budget", "deferred_slot", "deferred_tail")
        )
        mac2phone = run["pings"]["mac2phone"]
        phone2mac = run["pings"]["phone2mac"]
        cpu = run["samples"]["cpu_pct"] if run["samples"] else None
        for row in run["rows"]:
            if row["runs"] == 0:
                continue
            writer.writerow(
                [
                    run["name"],
                    row["direction"],
                    row["size"],
                    row["runs_ok"],
                    row["runs"],
                    fmt(median(row["goodput"])) or "",
                    fmt(median(row["setup"])) or "",
                    row["sha_match"],
                    row["sha_mismatch"],
                    kernel.get("busy", ""),
                    kernel.get("no_ack", ""),
                    kernel.get("discard", ""),
                    pacer.get("sent", ""),
                    drops,
                    deferred,
                    pacer.get("max_occupancy", ""),
                    fmt(
                        pacer["paused_read_us"] / 1000.0
                        if "paused_read_us" in pacer
                        else None,
                        1,
                    )
                    or "",
                    fmt(mac2phone.get("median")) or "",
                    fmt(mac2phone.get("loss_pct"), 1) or "",
                    fmt(phone2mac.get("loss_pct"), 1) or "",
                    fmt(cpu, 1) or "",
                ]
            )
    return markdown, sanitize(csv_out.getvalue())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "run_dir", nargs="?", help="bench.sh run directory (single-run summary)"
    )
    parser.add_argument(
        "--out", help="write summary.md/summary.csv here (default: RUN_DIR)"
    )
    parser.add_argument(
        "--compare",
        metavar="DIR",
        help="DIR holding one subdirectory per pacing configuration; writes "
        "compare.md/compare.csv there",
    )
    args = parser.parse_args(argv)
    if args.compare:
        markdown, csv_text = compare_runs(args.compare)
        base = args.out or args.compare
        md_name, csv_name = "compare.md", "compare.csv"
    elif args.run_dir:
        markdown, csv_text = summarise(args.run_dir)
        base = args.out or args.run_dir
        md_name, csv_name = "summary.md", "summary.csv"
    else:
        parser.error("give a run directory or --compare DIR")
    os.makedirs(base, exist_ok=True)
    with open(os.path.join(base, md_name), "w", encoding="utf-8") as f:
        f.write(markdown)
    with open(os.path.join(base, csv_name), "w", encoding="utf-8") as f:
        f.write(csv_text)
    print(os.path.join(base, md_name))
    print(os.path.join(base, csv_name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
