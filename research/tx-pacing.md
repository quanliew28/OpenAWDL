# TX pacing and backpressure (Phase 6, extended in Phase 7)

R30 (30 min, `NETIF=1`, TCP both ways) had `busy 181`, `no_ack 161` and
`discard 69` in the kernel helper; ping-only runs have 0 `busy` and ~0
`no_ack`. This note follows one data frame through the whole path, says what
the kernel already reports, describes the bounded userspace pacer added in
`crates/awdl-lab/src/pacer.rs`, and gives the A/B procedure and the kernel
interface that would make exact completion pacing possible.

## Path of one frame

1. **Host packet.** The TAP `awdl0` takes an IPv6 packet from the kernel
   (`netif.rs`), and `Session::host_burst` hands it to the node as
   `Input::Outbound` (`session.rs`).
2. **Node decision.** The node queues it in its own unicast queue (128 deep),
   and `service()` emits `Action::Transmit { at: now, frame }` only when
   `unicast_wait()` says the peer's availability window is open
   (`owly-awdl` rev b611c30, `crates/owly-awdl/src/node.rs:555`, `:800`).
   Nothing about the radio queue is visible here.
3. **Dispatch / held frames.** `Session::dispatch` sends the frame at once,
   or queues it in `HeldFrames` when it is already late or the peer has a
   frame waiting (`session.rs:652`). `retry_held` retries held frames at the
   same availability gate (`session.rs:794`). Both paths only know about
   `sendmsg`.
4. **`sendmsg` on the monitor socket.** `PacketSocket::send` writes
   radiotap + frame (`monitor.rs:156`). A return of `Ok` means the driver's
   `ndo_start_xmit` accepted the skb, not that the frame reached the air.
5. **Kernel helper queue.** `hdd_awdl_mon_xmit` classifies the frame,
   queues it in a 64-deep `awdl_queue`, and returns `NETDEV_TX_OK`
   (`kernel/poco-f3/0002-...patch`, `wlan_hdd_awdl_mon_tx.c:124-173`). If
   the queue is full, the skb is freed and `dev->stats.tx_dropped++`, still
   with `NETDEV_TX_OK` (`:154-158`, `:169-172`). A work item drains the
   queue and calls `wma_awdl_mon_tx_send` (`:67-86`).
6. **Firmware ring.** `wma_awdl_mon_tx_send` reserves one of 64 firmware
   slots (`AWDL_SLOTS`, `wma_awdl_mon_tx.c:80`) and sends
   `WMI_MGMT_TX_SEND`. The buffer stays DMA-mapped until the firmware's TX
   completion event, matched by slot and generation (`:366-410`). With all
   64 slots still owned by the firmware the send fails with `-EBUSY` and
   `awdl.st.busy++` (`:839-850`).
7. **Firmware completion / over-the-air ACK.** The completion handler counts
   `COMPLETE_OK`, `COMPLETE_NO_ACK` (sent, no 802.11 ACK) or `DISCARD`
   (`:383-396`). This is the only point that knows the frame's fate, and it
   is in the kernel, not userspace.

The ranks of queues are therefore host/node 128 (node) + 64 (HDD) + 64
(firmware slots); the old `HOST_BURST` (64) lets one wakeup fill the whole
firmware ring.

## What `busy` means

- Counted in `wma_awdl_mon_tx_send`, inside the slot-table scan, when every
  one of the 64 slots still holds a buffer the firmware has not completed
  (`wma_awdl_mon_tx.c:839-850`). It is congestion, not a bad frame.
- The frame is **dropped**, not returned to `sendmsg`: `send()` returns
  `-EBUSY`, the HDD work item sees it, increments
  `awdl_cnt.failed` and `dev->stats.tx_errors`, logs a rate-limited
  `awdl-mon-tx: send failed: -16`, and frees the skb
  (`wlan_hdd_awdl_mon_tx.c:72-85`). `ndo_start_xmit` had already returned
  `NETDEV_TX_OK`, so the userspace `sendmsg` succeeded and the frame is
  lost without a trace at the socket.
- `no_ack` is a firmware completion: the frame was transmitted but no
  802.11 ACK arrived (`wma_awdl_mon_tx.c:387-389`). `discard` is the
  firmware throwing the frame away (`:390-392`). Neither reaches userspace
  per frame.
- `nomem`, `submit_failed`, `not_ready` and `reg_blocked` are the other
  per-send errors (`:829-889`, `:803-827`); they also become `tx_errors`.

## Telemetry available today (no kernel change)

| Signal | Where | What it says |
|---|---|---|
| `sendmsg` return | `monitor.rs:173` | Only path errors (`EINVAL`, `ENOBUFS` from the qdisc, `ENETDOWN`, ...). Never the helper's `-EBUSY`. |
| `tx_errors` | `/sys/class/net/<mon>/statistics/tx_errors` (`hdd_get_stats`, `wlan_hdd_stats.c:5146`) | Cumulative helper-send failures: busy + nomem + submit_failed + not_ready + reg_blocked, mixed together, with no per-frame attribution. |
| `tx_dropped` | same directory | Classification failures, inactive state and HDD queue overflow. |
| `tx_packets` / `tx_bytes` | same directory | Not maintained by the monitor TX path (the driver only updates the two counters above), so they cannot confirm a frame. |
| `dmesg` | `awdl-mon-tx` lines | Rate-limited per failure with the errno; the full `busy/no_ack/discard/...` summary is printed only when the helper is removed (`awdl_log_stats`, `wma_awdl_mon_tx.c:457-470`) and the netdev counters at stop (`wlan_hdd_awdl_mon_tx.c:266-272`). |
| module params | `/sys/module/wlan/parameters/awdl_*` | Configuration only (`awdl_start_variant`, `awdl_vdev_mac_xor`, `awdl_node_mac_is_monitor`, `awdl_monitor_local_mac`), no counters. |

So today userspace can see *that* something failed, after the fact and
without knowing which frame, but cannot see completions, in-flight depth or
whether a particular frame was ACKed. `monitor.sh` already prints the
`awdl-mon-tx` dmesg lines on exit, which is where R30's `busy 181` came
from.

## Is completion-aware pacing possible without a kernel change?

No exact completion-aware pacing: the only completion signals are inside
the kernel (WMI events) and are exposed only as tear-down counters. What is
possible without a change is **open-loop** pacing plus a lagging congestion
signal:

- The node already has the availability API (`Node::send_wait`, the same one
  `HeldFrames` uses), so a frame can be held for its peer's next slot.
- A conservative per-window submission budget keeps the 64-slot ring from
  being filled by a burst. This is what `pacer.rs` does.
- `tx_errors`/`tx_dropped` could be sampled between bursts as an adaptive
  back-off hint, but the counters mix all failure reasons, lag the event,
  and cannot tell which peer or frame was affected. It is not used here.

The `awdl` node's own unicast queue is already bounded (128) and drops the
oldest; the missing piece was between the node and the ring, not a bigger
queue. Raising queue sizes would only add latency and memory: the limit is
firmware completion, not buffering.

## The userspace pacer (Phase 7)

`crates/awdl-lab/src/pacer.rs`, used by `session.rs` only on the data path.
Phase 6's open-loop FIFO is still the default budget mechanism; Phase 7 adds
read-side backpressure, per-peer fairness, an airtime budget, a window-tail
check and an optional AIMD controller.

- **Bounded admission** (64 frames, 1 s TTL, drop-oldest on overflow). A
  full queue is now a bug signal, not the normal way to slow the host down:
  with backpressure on, the session stops reading before it gets there.
- **Read-side backpressure.** When the queue reaches the high watermark
  (3/4 of the queue, 48 frames by default) the session stops reading the
  TAP; when it drains to the low watermark (1/4, 16) it resumes. While
  paused, the TAP data descriptor is left out of `poll(2)` entirely (the
  netlink control descriptor is still polled, and the poll timeout stays
  bounded), so a readable-but-unread TAP cannot spin the loop. Packets wait
  in the kernel's qdisc/socket, which is what makes TCP see backpressure
  instead of userspace drops. Counters: `paused_read_us`,
  `read_pause_entries`, the occupancy histogram below. `--no-backpressure`
  disables it for A/B.
- **Fairness.** Peers are served round-robin, keyed on the sorted peer MAC
  so the order does not depend on queue insertion; only each peer's head
  frame is considered, so per-peer order is preserved and one peer cannot
  drain the budget. Action and management frames never enter this queue and
  are dispatched before it, so bulk data cannot starve MIF/PSF. The
  `--pace-legacy` control restores Phase 6's queue-order service with no
  backpressure and no tail check.
- **Availability-aware release.** Before every submission the pacer calls
  `node.send_wait(to, now)`, exactly as `retry_held` does, and also reads
  `Clock::next_slot_us(now)` to know how much of the on-channel window is
  left. A frame is released only if its estimated airtime plus a tail guard
  (default 1 TU, 1024 us) fits before the window ends; otherwise it waits
  for the next window (`deferred_tail`). The node's own `send_wait` already
  keeps 3 TU clear of the slot edges; the pacer's guard is about the frame
  itself, not a replacement for it. Both are estimates of the peer's window,
  not a measurement.
- **Budget**, either counted in frames or charged as estimated airtime per
  16 TU window. The token credit is capped at one window, so idle time
  cannot buy a burst longer than one window.
  - Frames: `--pace-budget N` (default 8, about 488 frames/s).
  - Airtime: `--pace-airtime US` charges
    `ceil((len+4)*8 / rate_bps) + 64` us per frame, where `rate_bps` comes
    from `Frame::rate` (legacy radiotap units of 500 kbit/s, or the 20 MHz
    one/two-stream HT MCS table with optional short GI) and 64 us is a
    documented estimate for preamble, SIFS, ACK and backoff. It does not
    include the driver's radiotap header, retries, aggregation or channel
    conditions, so it is an estimate for comparing frame sizes and keeping
    frames out of the window tail, not exact airtime accounting.
- **AIMD congestion control** (`--pace-aimd`, default off). Every 100 ms the
  session reads the monitor interface's cumulative
  `/sys/class/net/<monitor>/statistics/tx_errors`, takes its delta and feeds
  it to the pacer: any increase multiplies the budget by 3/4, a clean
  interval adds `base/8`, bounded to `[base/4, 2*base]` (frames) or the
  same in microseconds (airtime). This is a **lagging aggregate** signal:
  it mixes firmware busy, nomem, submit failures and registration blocks,
  has no per-frame or per-peer attribution, and arrives after the fact. It
  is off until the matrix below measures whether it helps. The first sample
  only establishes a baseline.
- **Errors**: `EINTR`, `EIO`, `EAGAIN`/`EWOULDBLOCK`, `ENOMEM`, `EBUSY`,
  `ENOBUFS` and `ETIMEDOUT` are transient; the frame goes back to the front
  of the queue with 1, 2, 4, ... ms backoff (capped at 16 ms), at most 8
  retries (9 submissions). Everything else (`EINVAL`, `ENODEV`, `EPERM`,
  `ENETDOWN`, ...) is permanent and the frame is dropped.
- **Counters** (`pacing:` summary lines): `queued`, `sent`, `sent_late`,
  `deferred_budget`, `deferred_slot`, `deferred_tail`, `retried`,
  `dropped_queue_full`, `dropped_expired`, `dropped_permanent`,
  `dropped_retries`, `dropped_no_peer`, `max_occupancy`, `queued_now`, the
  watermarks, `paused_read_us`/`read_pause_entries`, a time-weighted
  occupancy histogram (`empty`, `1-8`, `9-16`, `17-32`, `33-48`, `49+`),
  and (when AIMD is on) samples, current budget and up/down moves.

Transient retries are reported separately from unrecovered errors, so the
session's existing TX-failure gate still measures frames that never left
(`tx submit: N attempts, E failed`), not attempts.

Actions and other frames still use the old path unchanged (immediate send,
held frames when pacing is off), so `--no-pacing` is byte-for-byte the old
behaviour on the data path too.


## Kernel interface proposal (deferred, no kernel edits here)

1. **Minimal, recommended: queue stop/wake instead of silent drops.**
   When `wma_awdl_mon_tx_send` returns `-EBUSY` (or the HDD queue crosses a
   high-water mark), stop the netdev TX queue
   (`netif_stop_queue`/`wlan_hdd_netif_queue_control`); on an event
   completion that frees a slot below a low-water mark, wake it. A blocking
   `sendmsg` then sleeps in the qdisc and TCP sees real backpressure
   without losing frames. No new ABI and no per-frame cookies. The work
   item already runs in process context; the completion path needs a small
   work item because it runs in the WMI event context.
2. **Full interface: per-frame completion to userspace.** Carry a 32-bit
   cookie in a radiotap vendor field (or a per-socket option), preserve it
   through `hdd_awdl_mon_xmit` into the descriptor, and report
   `(cookie, status)` from `wma_awdl_mon_tx_completion` through a generic
   netlink multicast group (`AWDL_TX`) or a pollable per-interface ring.
   Statuses: completed-ok, no-ack, discard, submit-failed. That gives exact
   in-flight accounting, per-peer credit and a real ACK signal for TCP
   pacing. It is more surface than the stop/wake change and needs its own
   review; it is not needed to remove `busy`.

Both are deferred. The userspace budget is deliberately conservative and
CAN be tuned without a kernel change.

## Experiment plan (Phase 7)

Requirements: the patched kernel from R30 (`67aa18c`, `/proc/version`
contains `openawdl@awdl-lab`), the Poco F3 `SERIAL` over USB, the Mac as
the peer. The harness is `awdl-lab tcp-bench`, not `nc`: it exercises the
same `awdl0` path with a reproducible payload and verifies SHA-256 on both
sides.

One matrix run does all configurations back to back in one boot:

```sh
ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358 \
SIZES="1048576 10485760" REPS=3 \
    tools/lab/bench-pacing.sh SERIAL 5745 1800
```

It runs `bench.sh` once per configuration and writes one table:

- `bp4`, `bp8`, `bp12`, `bp16`: frame budgets with read-side backpressure
  on (the default) and per-peer round-robin;
- `off`: `PACING=0`, the uncapped baseline;
- `legacy8`: `PACE_LEGACY=1 PACE_BUDGET=8`, the old queue-order pacer with
  no read pause and no tail check;
- optionally `PACE_AIRTIME_US=2000` (or similar) as an airtime-budget
  datapoint, and `PACE_AIMD=1` once the matrix has shown whether the
  lagging `tx_errors` signal correlates with loss. Do not enable AIMD in
  the first pass; it is off until measured.

Output: `$AWDL_CAPTURES/phase7/pacing-<stamp>/<config>/` per configuration
and `compare.md` / `compare.csv` at the top, with goodput, setup, SHA-256,
kernel `busy`/`no_ack`/`discard`, pacer sent/drops/deferred, occupancy
watermark and paused-read time, ping RTT/loss both ways, and phone CPU/RSS.
Only the sanitised `compare.md`/`compare.csv` go into `research/evidence/`.

Also record, per configuration, the `awdl-mon-tx: vdev N removed:` line from
the session log (`completed ok`, `no_ack`, `discard`, `busy`, `nomem`,
`submit_failed`, `not_ready`, `outstanding`), the `netdev: accepted ...
overflow ... send_failed` line, and any `monitor.sh` STOP line. These are
printed on restore and the summariser does not parse the netdev line.

**Stop rule for raising the budget.** Stop when `busy`/`no_ack` or ping loss
rise materially without a matching goodput gain: concretely, if a higher
budget's `busy` or `no_ack` is about 25% above the previous budget's, or
loss rises by more than 5 percentage points, and goodput does not improve
by roughly 10% or more. Keep the lowest budget that reaches the best
goodput with `busy`/`no_ack` flat. If `busy` persists at every budget,
completions are taking longer than 64 frames and the fixed budget cannot
fix it; record that for the kernel interface. If `no_ack` stays high with
`busy` at 0, the loss is peer-side collisions or ACK behaviour, not ring
pressure.

Success criterion: the best budget has `busy` near 0, `no_ack` clearly below
`off` and `legacy8`, no userspace `dropped_queue_full` while backpressure is
on (the queue should pause at the high watermark instead), no
`dropped_permanent`/`dropped_retries` beyond the baseline, the session exits
0, and TCP completes both ways with SHA-256 match. A lower `sent` count and
a longer TCP time than `off` is the pacing cost; the comparison table makes
the trade visible.

For a single configuration outside the matrix, `monitor.sh` still takes the
knobs directly, for example:

```sh
NETIF=1 PACE_BUDGET=8 tools/lab/monitor.sh SERIAL 5745 1800 node-tx-data
PACING=0 tools/lab/monitor.sh SERIAL 5745 1800 node-tx-data
```

and `bench.sh` accepts the same environment plus `BENCH_RUN_DIR` for a fixed
output directory.

## Phase 7 hardware result (2026-12-10)

Evidence: `research/evidence/pocof3-phase7-pacing-2026-12-10.md` (one
session per configuration, 3 reps per size and direction, all 72 transfers
SHA-256 equal). 10 MiB medians, Mbit/s:

| Config | Mac->phone | phone->Mac | kernel busy | no_ack | pacer drops |
|---|---|---|---|---|---|
| bp4 | 3.55 | 1.85 | 0 | 18 | 0 |
| bp8 | 7.62 | 2.70 | 158 | 840 | 71 |
| bp12 | 11.13 | 2.69 | 76 | 864 | 0 |
| bp16 | 12.86 | 2.69 | 267 | 1130 | 0 |
| off | 12.87 | 2.70 | 575 | 1023 | 0 |
| legacy8 | 14.13 | 2.68 | 92 | 805 | 5858 |

Findings:

- phone->Mac goodput is flat at about 2.7 Mbit/s from bp8 up: the budget is
  not its limit (the Mac's availability for the phone is; see
  `research/icmp-asymmetry.md`).
- Mac->phone goodput tracks the budget because the phone's frames in that
  direction are mostly TCP ACKs: the budget caps the ACK clock. `legacy8`
  scores highest because it drops 5858 frames in userspace, mostly ACKs,
  and cumulative ACKs tolerate that; it is not a better pacer.
- Applying the stop rule: bp8 -> bp12 gains 46% with `busy` falling; bp12
  -> bp16 gains 15% for 3.5x the `busy` and 31% more `no_ack`. The default
  budget is therefore 12 (`pacer::DEFAULT_DATA_BUDGET`). `off` matches bp16
  on goodput with about twice its `busy`.
- Next userspace step (not done): give pure TCP ACKs (and other small
  frames) a separate allowance or priority so the Mac->phone direction is
  not throttled by the data budget, then rerun bp8/bp12 against `off`.

## Risks / limits

- No completion feedback, so the budget is open-loop; the A/B numbers are
  the only validation. The 8-frames-per-window default is a starting point,
  not a measured optimum. Read-side backpressure bounds the userspace queue
  and makes TCP slow down, but it still cannot see the firmware ring: a
  frame the driver accepted (`sendmsg` returned `Ok`) may be dropped later.
- The airtime estimate ignores the driver's radiotap header, retries,
  aggregation and channel conditions; it is useful for comparing frame
  sizes and for the tail check, not for exact accounting.
- The tail check uses the node's slot clock. With a stale or unsynced
  clock it can defer more than necessary (or, if the peer's window differs,
  less than ideal); `send_wait` remains the authoritative availability
  gate.
- AIMD's `tx_errors` delta is a lagging aggregate with no per-frame or
  per-peer attribution, and its thresholds are unmeasured; that is why it
  is off by default until the matrix shows a correlation.
- Pacing adds latency and can drop frames at queue full or TTL; TCP
  recovers, but a UDP-like workload would see the loss.
- `no_ack` may be dominated by collisions with the peer's own transmissions
  rather than ring pressure; pacing helps the burst but cannot remove that.
- The transient/permanent classification assumes Linux errno values; the
  transport only runs on Linux/Android.
- Action frames are still unpaced. They are low-rate, but an action burst
  from a received frame could still add pressure; the budget only covers
  data.

## Completion-aware pacing remains a future kernel interface

Phase 7 did not close the loop: `busy` is still dropped after
`ndo_start_xmit` returned `Ok`, and userspace still sees only the cumulative
`tx_errors` netdev counter. The kernel interface proposed above is
unchanged and is the prerequisite for exact in-flight accounting:

1. **Queue stop/wake (minimal).** Stop the netdev TX queue when the HDD
   queue or firmware slots cross a high-water mark; wake it from the
   completion path below a low-water mark. `sendmsg` then sleeps in the
   qdisc, and even a read-side-backpressured userspace pacer becomes a
   safety net rather than the only throttle.
2. **Per-frame completion (full).** A cookie carried from userspace to the
   descriptor and reported with `(cookie, status)` from
   `wma_awdl_mon_tx_completion` on a netlink group or pollable ring. That
   would let the pacer release on real completions, credit per peer, and
   react to `no_ack` per frame instead of via a lagging aggregate.

Until then, the Phase 7 pacer can only bound what it hands the driver and
watch the aggregate after the fact; `research/evidence/` should say so when
reporting any budget result.
