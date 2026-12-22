# Phase 6 TCP benchmark runbook

`tools/lab/bench.sh` measures TCP over the phone's `awdl0` TAP while a
`NETIF=1` monitor session runs, and leaves sanitised results for
`research/evidence/`. It is built and tested with fakes only; the hardware
run is the operator's.

## Prerequisites

- Poco F3 (`SERIAL`, `M2012K11AG`) attached over USB, booted into the
  patched kernel (`/proc/version` has `openawdl@awdl-lab`).
- `ANDROID_NDK_HOME` set to NDK r26+ (the script uses the same Android clang
  as `monitor.sh`).
- The Mac's `awdl0` is up (Apple creates it; `ifconfig awdl0` shows a
  `fe80::` address).

The phone's Wi-Fi is turned off and `con_mode` goes to 4 while the session
runs; `monitor.sh` restores both, and `bench.sh` verifies the restore.

## Run

```sh
ANDROID_NDK_HOME=... tools/lab/bench.sh SERIAL 5745 600
```

`600` is the session length in seconds. The default matrix (5 sizes x 2
directions x 3 reps, plus 2 x 30 pings) takes roughly 6 minutes at the
0.2-0.3 MB/s seen in R30; a shorter session ends mid-benchmark and is
reported as a failure. Useful knobs:

```sh
REPS=3 SIZES="1024 102400 1048576 2097152 10485760" \
PING_COUNT=30 PING_INTERVAL=0.2 RUN_TIMEOUT=120 \
tools/lab/bench.sh SERIAL 5745 600
```

To benchmark against a session someone else started:

```sh
BENCH_SKIP_MONITOR=1 BENCH_SESSION_LOG=/path/to/monitor.output \
  tools/lab/bench.sh SERIAL 5745 600
```

`BENCH_SKIP_MONITOR=1` still runs discovery, the matrix and the summariser;
it only skips starting the session. Cleanup is recorded as `skipped` because
the external session owns the restore; set `BENCH_CHECK_CLEANUP=1` (and pass
`BENCH_SESSION_RC`) if the session has already restored and you want the
checks anyway.

## What it does

1. Verifies serial/model and, when it starts the session, the patched-kernel
   string, exactly as `monitor.sh` does.
2. Builds the host and Android `awdl-lab`, pushes it to
   `/data/local/tmp/awdl-lab`, then starts
   `NETIF=1 monitor.sh ... node-tx-data` with `MONITOR_SKIP_BUILD=1`.
3. Discovers the phone's address with `ip -6 addr show dev awdl0` and the
   Mac's with `ip -6 neigh show dev awdl0 | grep PERMANENT` (both on the
   phone). `AWDL_HOST_ADDR` overrides the Mac-side address.
4. For each direction, size and repetition, starts `tcp-bench recv` on one
   side and `tcp-bench send` on the other. The receiver rebuilds the seeded
   payload and compares SHA-256; the sender waits for the receiver's
   `OKAY`/`FAIL` verdict.
5. Runs `ping6` both ways.
6. Samples `awdl-lab` CPU/RSS from `/proc/PID/stat` and `/proc/PID/status`.
7. Waits for the session to end and for `monitor.sh` to restore, then saves
   the last `awdl-mon-tx: vdev ... removed: ... completed ok ... no_ack ...
   discard ... busy ...` line and runs the cleanup checks: no `awdl0`, no
   precedence-4900 rule, table 100 empty, `con_mode 0`, Wi-Fi state as
   before, and no `/data/local/tmp/awdl-*` files.
8. Runs the summariser and prints the path to `summary.md`.

## Raw and sanitised output

Everything goes under
`$AWDL_CAPTURES/phase6/bench-<stamp>/` (default
`~/openawdl-captures/phase6/`):

| File | Contents |
|---|---|
| `meta.txt` | serial, model, frequency, matrix, host |
| `session.log`, `session.rc` | full `monitor.sh` output and exit status |
| `results.jsonl` | one line per transfer, with the sender's and receiver's JSON |
| `runs/` | per-run stdout/stderr (`send.json`, `recv.err`, ...) |
| `ping-phone2mac.txt`, `ping-mac2phone.txt` | raw `ping6` |
| `phone-samples.tsv` | `unix_s utime stime rss_kb` |
| `kernel-tx.txt` | `awdl-mon-tx` lines from `dmesg` |
| `cleanup.txt` | one `ok|FAIL|skipped`, check, detail line each |
| `summary.md`, `summary.csv` | sanitised; the only files for `research/evidence/` |

MACs in the summary are shortened to `..:<last octet>`. Failed runs stay in
the table as `runs_failed` and appear in a Failures section with the error.

## Reading a result

- **Goodput**: sender bytes over transfer time; `setup_ms` is connect time
  (receiver setup is accept + header and is in its JSON).
- **SHA match**: both sides verified the payload digest. A mismatch (or a
  missing verdict) fails the run.
- **Failures**: the harness stops at the first failed transfer, still records
  it, waits for the restore, and exits nonzero. The raw run files show
  whether connect, accept, write or the verdict failed.
- **Counters**: `tx submit` is the session's own count of failed radio
  submissions (held/dropped and timer lateness are on the same lines); the
  kernel line adds firmware `completed ok`, `no_ack`, `discard`, `busy`,
  `submit_failed` and `outstanding`. R30 showed `busy`/`no_ack` only in TCP
  bursts, so compare those with the ping-only numbers rather than expecting
  zero.
- **Cleanup**: any `FAIL` line sets the exit status to 3 even when every
  transfer succeeded. A missing `awdl0`/rule/route check means the phone
  could not be queried, which is also a failure.

On hardware, check specifically that:

1. The first `phone2mac` 1 KiB run reports `"sha256_match":true` on both
   sides (the bind path works).
2. 10 MiB runs finish inside `RUN_TIMEOUT`; if not, raise it rather than
   dropping the size.
3. Phone `ping6` loss stays near R30's 4/1500, and Mac `ping6` is compared
   against the R30 47/60 early-sample caveat (rerun before calling it a
   regression).
4. `cleanup.txt` is all `ok` and `session.rc` is 0. A teardown fault makes
   `monitor.sh` exit nonzero and appears in `session.log`.

Then copy only the summary:

```sh
cp "$AWDL_CAPTURES/phase6/bench-<stamp>/summary.md" \
   research/evidence/phase6-tcp-bench-2026-12-09.md
```

## Self-tests (no hardware)

```sh
cargo test -p awdl-lab
sh tools/lab/test-bench.sh
python3 -I tools/lab/test_bench_summarise.py
```

`test-bench.sh` covers identity refusal, a failing transfer (stops, keeps the
failed run), cleanup failures and the default `monitor.sh` start path;
`test_bench_summarise.py` covers aggregation, failed runs, SHA mismatches,
ping stats, counters, kernel parsing and MAC sanitisation.
