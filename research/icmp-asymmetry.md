# Asymmetric ICMPv6 loss: instrumentation and hypotheses (Phase 7)

Mac -> phone `ping6 fe80::<phone>%awdl0` loses 20-27% on hardware in every
run; phone -> Mac loses 0-0.3%; TCP is complete both ways. This note adds
the instrumentation that says at which stage an echo disappears, a
correlator that joins the phone trace with the Mac's ping output, and the
controlled matrix that varies the knobs most likely to move the loss. It
also ranks the code-level hypotheses and gives the exact run for the operator.
No fix is attempted here: the next hardware run should first localise the
loss.

Phase 6 numbers this starts from (evidence:
[pocof3-phase6-airdrop-mdns-2026-12-09.md](evidence/pocof3-phase6-airdrop-mdns-2026-12-09.md)):

| Run | phone -> Mac | Mac -> phone |
|---|---|---|
| S1a 300 s | 120/120 | - |
| S1b 240 s | 60/60 | 46/60 (23.3% loss) |
| R30 30 min | 0.0% | 21.7% |
| pacing off | 60/60 | 48/60 (20%) |
| pacing on (budget 8) | 60/60 | 48/60 (20%) |

So the loss is not caused by pacing alone (idle runs lose the same), and it
is a property of the phone's transmit direction, not of the radio link in
general.

## What the trace records

`awdl-lab mon-session ... --trace-icmp FILE` (or `AWDL_TRACE_ICMP=FILE`)
writes one compact `key=value` line per stage event, for ICMPv6 echo
packets only. With no file open every hook is one branch, so the session is
unchanged. The writer is a fixed 8 KiB `BufWriter`, flushed per line, and
stops after `MAX_LINES` (200 000) with one `ev=limit` line. The module is
`crates/awdl-lab/src/trace.rs`; the hooks are in `session.rs` and `netif.rs`.

| Stage | Event | Where | Fields |
|---|---|---|---|
| 1. request on air | `rx` | `Session::receive` after the own-address filter (`session.rs:673`) | `k=req`, `id`, `seq`, `len`, `tx` (transmitter), `sctrl` (802.11 sequence control), `retry`, `amsdu`, `tsft`, `tmap` (mapped host time) |
| 2. Owly -> TAP | `deliver` | `Action::Deliver` (`session.rs:779`) | `k`, `id`, `seq`, `len`, `r=ok/full/error/toobig/short/unknown` (the TAP write result) |
| 3. TAP -> node | `tap_read` | `Session::host_burst` (`session.rs:626`) | `k`, `id`, `seq`, `len` |
| 4. node decides | `tx` | `Action::Transmit` (`session.rs:714`, `:733`, `:738`) | `k`, `id`, `seq`, `len`, `at` (decision), `wait` (`send_wait` at the decision), `path=sent/held/pace` |
| 5. userspace submit | `sub` | `send_frame`, `flush_pacer`, `retry_held` (`session.rs:798`, `:846`, `:913`) | `k`, `id`, `seq`, `len`, `ok=1/0`, `err` |
| drop | `drop` | held expiry/no peer (`session.rs:899`, `:933`) | `k`, `id`, `seq`, `len`, `reason=held_expired/no_peer` |
| pacer drops | `pace` | `flush_pacer` boundary (`session.rs:859-875`) | the pacer counters that changed: `expired`, `queue_full`, `no_peer`, `permanent`, `retries`, `retried` (aggregate: the pacer exposes no frame id) |
| config/counters | `start`, `end` | `run_traced`, `report` | frequency, pacing, data/tx, own MAC; rx/deliver/tx/error/held/pacer counters |

Example lines:

```
ev=rx t=1234567 k=req d=in id=4660 seq=7 len=64 tx=02:aa:bb:cc:dd:ee sctrl=81 retry=0 amsdu=0 tsft=987654321 tmap=1234500
ev=deliver t=1234700 k=req d=in id=4660 seq=7 len=64 r=ok
ev=tap_read t=1234800 k=rep d=out id=4660 seq=7 len=64
ev=tx t=1234800 k=rep d=out id=4660 seq=7 len=64 at=1234800 wait=0 path=pace
ev=sub t=1234800 k=rep d=out id=4660 seq=7 len=64 ok=1
```

`k=req` is an echo request (type 128), `k=rep` a reply (129); `d=in` came
from the air, `d=out` from the TAP. The correlator uses those two fields to
put the Mac's request and the phone's reply into one group. `at` is the
node's decision time on the host clock; `wait` is `Node::send_wait` at the
decision (`Some(0)` available now, a number is the next window, `none` the
peer is gone); `path` says whether the frame went straight to the radio,
through the held queue, or through the pacer.

## Correlator

`tools/lab/icmp_trace.py` (stdlib, `python3 -I`) joins the phone trace with
one or both ping outputs and prints, per sequence number, the last stage
reached, the per-stage loss counts, stage-to-stage delays and histograms:

```sh
python3 -I tools/lab/icmp_trace.py \
    --trace icmp-trace.txt \
    --ping ping-mac2phone.txt \
    --ping-reverse ping-phone2mac.txt
```

It understands macOS (`icmp_seq=N`, `N packets transmitted, M received`)
and Android toybox (`icmp_seq=N`, `N packets transmitted, M received`).
For the forward direction the stages are `rx -> deliver -> tap_read -> tx
-> submit`; for the control direction they are `tap_read -> tx -> submit ->
rx -> deliver`. A sequence number whose last stage is `tap_read` was lost
between the kernel's reply and the node's decision; one whose last stage is
`tx` was lost in the held queue or the pacer; one that reaches `submit` was
lost after userspace (radio, firmware or the Mac). `submit_failed` means
`sendmsg` refused it, and `after_submit` means the trace says it left but
the peer's ping says no reply arrived. The `end` line's pacer counters give
the aggregate reason when a per-frame drop reason is not available.

The histograms use the AWDL windows: `0`, 1 us-1 ms, 1-4 ms, 4-16 ms
(one 16 TU availability window), 16-64 ms (one channel-sequence slot),
64 ms-1 s, `>1 s`. `wait` is the availability wait at the decision;
`submit-at` is the reply's lateness against `at`; `tx-at` is the dispatch
delay; `rx_map->deliver` is the mapped radio timestamp to TAP-write delay
(the driver's delivery batching plus Owly's processing), which is where a
timestamp-mapping problem would show up.

`tools/lab/mac_awdl_log.py` (stdlib, `python3 -I`) parses the Mac's
`Cached:<peer>` / `p2p.stats.awdl0` lines: the in-session channel sequence,
`txQ` depth, the 16-element `txOk`/`RxPkts`/`txFailOther` bucket arrays, the
cumulative `txFail`, and the per-window failure lines. It joins them to
the trace and the Mac ping by wall clock, fits `seq -> time` from the
trace's `rx` events, and prints which lost sequences fall in each
`txFail` window. MACs are printed only as `..:xx`.

```sh
python3 -I tools/lab/mac_awdl_log.py \
    --log mac-log.txt --trace icmp-trace.txt --ping ping-mac2phone.txt
```

## Controlled matrix

`tools/lab/losstest.sh` runs one `node-tx-data` monitor session per cell,
with `NETIF=1`, `TRACE_ICMP`, optional `PACING=0`, an optional concurrent
`tcp-bench` stream, both pings at the same payload/interval, then pulls the
trace and runs the correlator. `MATRIX=quick` is the screening set:
PACING `1 0` x LOAD `idle loaded` at 1 s / 56 B / 60 s (4 cells).
`MATRIX=full` is the whole matrix:

| Knob | Values |
|---|---|
| pacing | on (default budget 12) / off (`PACING=0`) |
| load | idle / one concurrent `tcp-bench` stream (`LOAD_DIR=mac2phone` by default) |
| ping interval | 1 s / 0.2 s |
| payload | 56 B / 1000 B |
| duration | 60 s / 300 s |
| keepalive | off (`0`) / 100 / 50 / 20 ms (`KEEPALIVE_LIST`; default `0`) |

With the default keepalive off that is 32 cells; a nonzero
`KEEPALIVE_LIST` multiplies it and names each cell `-kN`. The two pings
run one after the other, so each session lasts `2 * DURATION +
START_MARGIN` (default 40 s after both pings); it is
stopped with SIGTERM when the pings finish, and its trap restores the
device. (The first hardware cell used `DURATION + START_MARGIN` and cut
the control ping off; that is fixed.) Raw evidence goes under
`$AWDL_CAPTURES/phase7/losstest-<stamp>/`; each cell keeps `session.log`,
`ping-mac2phone.txt`, `ping-phone2mac.txt`, `icmp-trace.txt`,
`analysis.txt`, `kernel-before/after.txt` and, with `MAC_LOG=1`, the Mac's
`log stream` output and its parsed `mac-analysis.txt`.

Knobs worth knowing: `PING_COUNT`, `LOAD_SIZE`, `LOAD_DIR`, `SEED`,
`BASE_PORT`, `TRACE_PHONE`, `MONITOR_STOP=0` (let a cell end by itself),
`PLAN_ONLY=1` (print the cells and exit, used by the tests).

Android's toybox `ping6` may accept only whole seconds for `-i`; if the
control ping exits nonzero at 0.2 s, `losstest.sh` retries it at 1 s and
logs that. The forward Mac -> phone ping (the one that loses) keeps the
requested 0.2 s, because it runs on macOS.

## Code investigation and ranked hypotheses

The node is `Presence::Fixed` on the monitor (`session.rs`), so
`Node::adopt_sequence` always advertises the home channel in every slot
(`node.rs:663-686`, especially `:671-672`). Unicast to a peer is gated by
`Node::unicast_wait`, which requires `same_channel` with the *peer's*
advertised sequence at the current slot (`node.rs:725-756`). In other
words: the Mac can send to the phone in any slot (the phone advertises
5745 everywhere), but the phone sends to the Mac only in the slots the
Mac's own sequence names 5745. That is the structural asymmetry to test.

### 1. Replies are scheduled into slots where the Mac is not on 5745

*(The first hardware cell did not support this as the loss cause: every
request the phone saw got a reply. See the Phase 7 result below.)*

The phone's `send_wait` uses the Mac's last advertised channel sequence and
the phone's sync clock (`node.rs:329-334`, `:725-756`; `sync.rs:55-103`).
If that sequence is stale, if the Mac changes its sequence without a MIF
the phone hears, or if the sync phase is off by a slot, `send_wait` can
return 0 while the Mac is on 6/44, or a large wait while it is on 5745.
The monitor TX path submits each data frame once and userspace never sees
an ACK or a retry (hypothesis 3), so a frame sent in the wrong slot is
lost.

*Predicts:* `tx` with `path=sent/pace` and `wait=0` (the node believed the
slot was open) followed by `sub ok=1` and `after_submit` loss; or `tx` with
a large `wait` and then a `held_expired` drop. Losses should cluster by
`t mod 65536` (the 64 TU slot), and the Mac's `log stream` `RxPkts` for the
node should be lower than the phone's `sub` count. The control direction
(phone -> Mac ping) should not show it: those requests are queued by the
node until a slot opens, whereas a reply is generated by the kernel inside
a slot and can land near its end.

### 2. A late reply waits for the next 5745 slot and expires in the held queue or pacer

`HELD_TTL_US` and the pacer TTL are both 1 s (`bound.rs:98`,
`pacer.rs:49`); the node's own unicast queue expires at 2 s
(`node.rs:188`). If the Mac's sequence has few 5745 slots, the next one can
be up to 16 slots (about 1.05 s) away. A reply that arrives just after the
last 5745 slot then waits longer than the 1 s TTL.

*Predicts:* `tap_read` then `tx` with `path=held` or `path=pace` and
`wait` in the 64 ms-1 s or `>1 s` histogram bucket, then `drop
reason=held_expired` (per sequence) or a rising `pace_expired` in the `end`
line. `tx->submit` delays should be large for the lost sequences and small
for the successful ones. The held queue is only used when pacing is off or
the frame is already late; with pacing on the same loss appears as
`pace_expired`.

### 3. The monitor TX path is one-shot, so a slot miss is not retried

*(Not the forward-loss cause in the first hardware cell: the Mac failed
before the air. It remains a risk for a phone reply that lands in a bad
slot, but no such loss appeared.)*

Owly's `Frame.no_ack` is only a driver hint (`node.rs:131-133`, `:858`);
this transport never carries it: `monitor.rs` `PacketSocket::send` writes
only radiotap plus the frame bytes. The kernel patch submits every frame
once through `WMI_MGMT_TX_SEND`; the only completion signals are the
aggregate `ok`/`no_ack`/`discard` counters, and userspace sees none of
them per frame. The Mac's own frames are ACKed and retried by the Mac. So
a phone-side slot miss or a marginal transmission becomes a lost echo,
while the reverse direction gets the Mac's retries.

*Predicts:* `sub ok=1` with no Mac reply (`after_submit`) at a rate that
tracks the slot-boundary misses; the Mac's log should show `txFail`/low
`RxPkts` for the phone's frames. The phone -> Mac ping should stay clean
because its requests are scheduled by the node at a moment the Mac is
available, rather than being generated by the kernel inside a slot.

### 4. Radio timestamp mapping or sync phase is off near slot edges

`clock.rs` maps the radio TSFT onto the host clock; `sync.rs` derives the
slot from the master's `next_tu`/`aw_counter`. The mapper has an unknown
common delivery delay and the sync update is quantised to TU. A phase error
of a few TU is enough to cross the 3 TU `UNICAST_GUARD_US`
(`sync.rs:23`, `:199-209`).

*Predicts:* `tsft`/`tmap` differences that drift or jump, `sync_offset_us`
away from 0 in the session summary, and losses concentrated in the last
few TU of a slot (the correlator's `t mod 65536` histogram would show it).
`wait=0` with `after_submit` is the same signature as hypothesis 1, so the
next run should also record the Mac's sequence/sync lines (the existing
`describe` output already prints `chseq` and `sync(...)` for MIFs).

### 5. Pacing budget or queue delays/drops the reply under load

The pacer allows 8 data frames per 16 TU window, holds 64, and expires at
1 s (`pacer.rs:41-55`). A reply shares that queue with TCP. Under load a
reply can wait behind bulk data or be evicted.

*Predicts:* loss only in the `loaded` cells, with `path=pace`,
`deferred_budget`/`deferred_slot` high, `pace_queue_full` or `pace_expired`
in `end`. Phase 6's idle runs already lose 20-27%, so pacing cannot be the
primary cause; it can still widen the loss under load.

### 6. TAP write/read or kernel reply path

`Tap::deliver` reports `full`/`error`/`toobig`/`short` (`netif.rs:855-883`)
and `Host::deliver_outcome` exposes it to the trace. The TAP MTU is 1450,
so a 1000 B payload is far inside it, and a local TAP write rarely fails.

*Predicts:* `deliver` with `r=full/error`, or `deliver` followed by no
`tap_read` (the kernel did not produce a reply). `netif` counters
`tx_full`/`tx_error` rise. This would not explain the direction asymmetry
by itself, so it is ranked below the slot hypotheses.

### 7. Owly RX duplicate/retry handling or peer validity

`frame::parse` reads the RETRY bit but does not reject retried frames
(`frame.rs:139-180`); `rx_data` has no sequence tracking and delivers every
copy (`node.rs:457-513`). That produces duplicate `rx`/`deliver` events for
the same id+seq with `retry=1`, not missing ones. A peer that is not
`valid` and not `known` is dropped (`node.rs:475-511`), but the Mac sends a
MIF every slot, so this should be rare.

*Predicts:* duplicate `rx retry=1`/`deliver` lines for one sequence (a
duplicate, not a loss), or `rx` with no `deliver` plus a peer-down event.
If the next run shows duplicates but the Mac's ping still reports loss, the
loss is on the phone's transmit side, not in Owly RX.

## Phase 7 hardware result (2026-12-09, cell d60-p1-idle-i1-b56)

The first hardware cell (`MATRIX=quick`, pacing on, idle, 60 s, 1 s / 56 B)
localised the forward loss **before the phone's monitor RX**: the Mac's
own counters account for 17 of its 60 echo requests as `txFailOther`, and
the phone's monitor never saw them. The phone's receive, TAP and reply
path handled every request it saw; the phone -> Mac control direction in
this cell is invalid because the session ended before that ping finished
(see below).

### Trace

`rx=114 deliver=81 tap_read=82 tx=114 sub=114 drop=0`. The Mac -> phone
direction had 43 groups (requests the phone saw) and **17 `before_rx`**;
no group stopped at `deliver`, `tap_read`, `tx` or `submit`. All 43 seen
requests were delivered, replied to, submitted and answered (`peer_reply`
yes for every one). The Mac's own ping output: 60 transmitted, 43
received, +1 duplicate, 28.3% loss; the lost sequence numbers are
`8,9,10,12,13,14,16,32,33,34,36,37,38,39,40,58,59`.

The phone's reply path had no loss and no drops:

| Measure | Mac -> phone (43 replies) |
|---|---|
| `tap_read->tx` | median 0, p95 324 ms, max 388 ms (the node's own unicast queue waiting for a Mac 149 slot) |
| `tx->submit` | median 0, p95 51 us, max 72 us |
| `submit-at` | median 0, p95 113 us, max 6.9 ms |
| `wait` at `tx` | 0 for all 44 |
| held/pacer drops | `held_dropped=0`, `pace_expired=0`, `pace_queue_full=0` |

`rx->deliver` was 181 us median (370 us p95); `deliver->tap_read` 492 us
median (873 us p95); `rx_map->deliver` 9.0 ms median (27.1 ms p95, 52.7 ms
max), the driver's RX batching. `sync_offset_us=0`; `|master error|
radio-txdelay` median 0, p95 1024 us; the session counters were
`tx_attempts=2534`, `tx_errors=0`, `held_dropped=0`, `pace_queued=121`,
`pace_sent=121`, `pace_expired=0`, `pace_queue_full=0`.

### Mac log

`tools/lab/mac_awdl_log.py` parses the per-peer `Cached`/`p2p.stats` lines
and joins them to the trace by wall clock (the first log line is within
about 0.1 s of trace `t=0`; the trace fit is seq 0 at 1.477 s with a
1.005 s interval). The Mac's in-session channel sequence was

```
[149 149 149 0 0 0 0 0 6 149 149 0 0 0 0 0]
```

so 5 of 16 slots are on 149, one slot (index 8) is on 6, and 10 are off.
The cumulative per-peer counters at the end were `txQ 225`, `txFail 17
(7%)`, `txFailOther` 17, all in **bucket 8**. The 16-element
`txOk`/`RxPkts`/`txFailOther` arrays are a per-bucket breakdown of the
scalar counters; the log does not name the bucket dimension. The
`txQ[...]` field is the four access-category queue depths. The bucket
array therefore does not identify the channel slot of a failure.
`txNoAck` is zero throughout, so the failures are not "sent but no ACK":
they are `txFailOther`, consistent with a frame the Mac gave up before it
reached the air.

The five non-cumulative `p2p.stats` lines report 3, 4, 3, 5 and 2 failures
in their windows, and the lost sequences in the same wall-clock windows are
exactly `[8,9,10]`, `[12,13,14,16]`, `[32,33,34]`, `[36,37,38,39,40]` and
`[58,59]`:

| Log window | `txFail` | `txFailOther` | Lost sequences | Expected time (s) |
|---|---|---|---|---|
| 12.1 s | 3 | bucket 8: 3 | 8,9,10 | 9.5, 10.5, 11.5 |
| 18.1 s | 4 | bucket 8: 4 | 12,13,14,16 | 13.5, 14.5, 15.5, 17.6 |
| 35.1 s | 3 | bucket 8: 3 | 32,33,34 | 33.6, 34.6, 35.6 |
| 41.1 s | 5 | bucket 8: 5 | 36,37,38,39,40 | 37.6, 38.7, 39.7, 40.7, 41.7 |
| 63.1 s | 2 | bucket 8: 2 | 58,59 | 59.7, 60.8 |

The cumulative `txFail 17` is exactly the 17 lost requests. The operator's
rough parse compared the `txFail` increase with a larger "frames lost"
count and concluded most losses were not TX failures; the per-sequence
join shows the opposite: every lost echo request is one of the Mac's
`txFailOther` attempts, and the 17/17 match is exact. The other frames in
`txQ` (mDNS/action frames) explain the larger raw count.

### Control direction

The phone -> Mac ping was started after the 60 s Mac ping, but the session
was only 100 s (`duration + 40`), so the control ping's last 23 requests
ran after the TAP was gone: the output has 22 `ping: sendmsg: Network is
unreachable` lines from sequence 38 on, plus one request the trace read
from the TAP (`tap_read` for sequence 38) but did not transmit before
`ev=end t=100000362`. The "38% loss" and the 22 `before_rx` + 1
`tap_read->tx` are therefore a harness cutoff, not a radio result.
`losstest.sh` now sizes the session as `2 * duration + START_MARGIN`, so
the next run will give a valid control.

### Four-cell quick matrix (2026-12-10)

The next four cells (main `4c03a1e`, same 60 s / 1 s / 56 B) repeat the
signature. Their session was still 100 s (`duration + 40`), so the
phone -> Mac control direction in these four is cut off as above; the
Mac -> phone forward direction is valid. The matrix's first column is
`mac2phone` and the second `phone2mac`: the forward losses are 33.3, 8.3,
26.7 and 20.0%, not 33/8/20/27. The Mac's per-peer counters are
cumulative across cells (the peer MAC stays cached), so the final `C:`
line in a later cell includes earlier cells; the per-cell number below is
the sum of the non-cumulative `txFail` lines inside that cell's log.

| Cell | Mac -> phone | Forward stages | Cell `txFail` | Bucket-8 share | Phone -> Mac (invalid) |
|---|---|---|---|---|---|
| single, p1-idle (235231) | 28.3% (17 lost) | `before_rx` 17 | 17 | 17/17 | - |
| p1-idle (235950) | 33.3% (20 lost) | `before_rx` 19, `after_submit` 1 | 19 | 19/19 | 36% |
| p1-loaded | 8.3% (5 lost) | `before_rx` 5 | 27 (TCP included) | 25/27 | 61% |
| p0-idle | 26.7% (16 lost) | `before_rx` 15, `after_submit` 1 | 16 (15 cell + 1 baseline) | 15/16 | 36% |
| p0-loaded | 20.0% (12 lost) | `before_rx` 10, `after_submit` 2 | 48 (TCP included) | 46/48 | 56% |

In every cell the forward losses are dominated by `before_rx`, and the
Mac's failures are overwhelmingly in bucket 8; the loaded cells also
fail in other buckets, and those are mostly TCP frames, not the echo
requests. The per-sequence join shows the echo losses in the bucket-8
windows: for example p1-idle loses 8-14 around the 11.8/17.8 s lines and
54-59 around 57.8/62.8 s; p0-loaded loses 3-8 around 18.9 s, 28-31 around
40.9/46.9 s and 53-55 around 68.9 s. Pacing on vs off makes no consistent
difference (33.3% vs 26.7% idle; 8.3% vs 20.0% loaded), and the bucket-8
failures are present in all four, so pacing is not the lever.

The residual `after_submit` (1-2) is a phone reply that was submitted but
not seen by the Mac; that is the only place the phone's one-shot TX could
matter. The rest of the forward loss is the Mac's TX failure (bucket 8), before
the phone's RX.

### `rx->deliver` under load: not a TAP drop

The four-cell summary showed a new `rx->deliver` stage of 6-10 frames under
TCP load and `rx->deliver` p95 of 2.4-3.5 ms. The 6-10 are a correlator
artifact, not a drop: they are the node's own neighbour echo, id `0x4f77`
(`node.rs` `ECHO_ID`), whose sequence numbers collide with the phone
ping's. Its reply is received (`rx`) but deliberately not delivered:
`rx_data` drops an echo reply to its own `ECHO_ID` (`node.rs:497-499`).
The first correlator picked the group with the most events and attributed
that missing `deliver` to the control ping. `icmp_trace.py` now chooses the
ping's own id (the one with the most `rx`/`tap_read` events) before
picking a sequence; with that, the control direction has no `rx->deliver`
losses in the loaded cells.

The p95 growth is real but is processing latency, not loss. The loaded
cells' session logs show `netif: tap rx 28496 tx 56653 of 56653 attempted
(full 0 error 0 too_big 0 short 0)` and `deliver attempts 56653`; the
238k-frame cell shows `tap rx 44568 tx 87292 of 87292 attempted (full 0
error 0)`, `delivered 87292`. Nothing is refused by the TAP. A TAP EAGAIN
would still produce a `deliver r=full` line, because the trace hook runs
after `host.deliver`; a held/pacer drop is a TX stage, not a deliver stage.
The only path that yields `rx` with no `deliver` is `rx_data` not emitting
`Action::Deliver` at all, and in this capture that was the node's own
`ECHO_ID` reply filter. The session loop processes an air burst of up to 32
frames and a host burst of up to 64, and the node's `rx_data` runs per
frame; under 2-3 k frames/s that adds 1-3 ms between the trace's `rx` and
`deliver`. The loaded logs also report 559-782 `node inputs clamped`
(out-of-order radio timestamps clamped to keep the node clock monotonic);
clamping feeds the node the previous time, it does not drop the packet, but
it is a sign of the same RX batching.

### Presence A/B and the request/reply asymmetry (2026-12-10)

Four 60 s cells alternated `share,fixed,share,fixed`, pacing budget 12, idle
(`D-ab1..4`). The session-length fix is visible: phone -> Mac is 60/60 in
every run. The advertised-sequence hypothesis is **ruled out**.

| Run | Presence | Mac -> phone | Phone -> Mac | Mac cell `txFail` | mgmt / data / no_ack / discard |
|---|---|---|---|---|---|
| ab1 | share | 45/60 (25.0%) | 60/60 (0%) | 15 | 3861 / 166 / 0 / 0 |
| ab2 | fixed | 44/60 (26.7%) | 60/60 (0%) | 16 | 3862 / 165 / 1 / 0 |
| ab3 | share | 44/60 (26.7%) | 60/60 (0%) | 16 | 3862 / 165 / 0 / 0 |
| ab4 | fixed | 42/60 (30.0%) | 60/60 (0%) | 18 | 3861 / 163 / 2 / 0 |

`Presence::Share` advertises the 5/16 intersection of the Mac's sequence
with 5745; `Presence::Fixed` advertises 149 in all 16 slots. The loss and
the Mac's per-cell `txFail` are the same within noise (share 25.0/26.7 vs
fixed 26.7/30.0; txFail 15/16 vs 16/18), and the phone's kernel totals are
identical (3861-3862 mgmt, 163-166 data, 0-2 no_ack, 0 discard). The
phone's action frames total 3861-3862 mgmt over the ~160 s session, or
24.1/s, exactly the expected MIF 15.3/s plus PSF 8.9/s; a sustained stop
would show as a lower total, and there is none. (The trace logs only ICMP
echo events, so a per-second action-frame breakdown would need a new
trace hook; the kernel total is the direct evidence here.) The Mac is master (metric 510) and the phone follows in
all four; the Mac's `runElection`/`programChipWithNewMaster` lines every
~3 s show the phone's election updates still arriving. No `Peer Absence`
appears until the session ends. The captures contain no separate
`extension`/`extension count` field; the availability state the Mac
prints is the `AWDL ON: ... [sequence]` line (and the
`monitorAWDLDataMode` `In AW: Tx/Rx` counters), and it stays on the same
5/16 149-slot sequence in all four. In Owly terms, `Presence::Fixed`
advertises `Sequence::fixed(home)` in every slot and `Presence::Share`
advertises the intersection (`node.rs` `adopt_sequence`); neither changes
the Mac's own sequence, which is the one that decides when it can hear
the phone. `Node::service` (`node.rs`) emits a PSF every 110 TU and a MIF
at `next_mif = now + next_slot_us + SLOT_US/2`, both broadcast action
frames; `Session::dispatch` lets action frames bypass the pacer.
`sync.rs` defines AW = 16 TU and slot = 64 TU, and `Clock` follows the
master's `next_tu`/`aw_counter`; `election.rs` keeps the Mac master.
There is no separate availability-extension counter in this code:
`Presence` and `Sequence` are the availability advertisement. The Mac
log's `AWDL ON` sequence stays the same 5/16 149 sequence throughout, and
the phone's MIF/PSF totals match the expected 24.1/s, so the phone is not
pausing action frames.

The new observation is the request/reply asymmetry: the Mac's **replies**
to the phone never fail (phone -> Mac 0% in all four), while its
**spontaneous echo requests** lose 25-30% with `txFailOther`. A reply is
sent immediately after the Mac heard a phone frame; a request is timed by
macOS and is independent of the AWDL channel sequence.

### Request phase against the Mac's own sequence

The Mac's in-session sequence is the same in all four:
`[149 149 149 0 0 0 0 0 6 149 149 0 0 0 0 0]` — 5/16 slots on 149, one
on 6, 10 off. The measured ping interval is 1.006 s, while the sequence
period is 16 x 64 TU = 1.048576 s, so the request phase drifts by about
42.6 ms per ping and the loss repeats in bursts every ~23.5 s. The lost
sequence bursts are:

| Run | Lost bursts | Centers (s) | Spacing (s) |
|---|---|---|---|
| share ab1 | 5-13, 31-38, 57-59 | 9, 34.5, 58 | 25.5, 23.5 |
| fixed ab2 | 7-14, 32-40, 58-59 | 10.5, 36, 58.5 | 25.5, 22.5 |
| share ab3 | 4-11, 29-37, 54-58 | 7.5, 33, 56 | 25.5, 23 |
| fixed ab4 | 4-12, 30-37, 55-59 | 8, 33.5, 57 | 25.5, 23.5 |

That is the 1.048576 s / 1.006 s beat. `mac_awdl_log.py --phase` fits the
Mac's slot phase from the requests the phone saw and places the lost ones:
they cluster in the Mac's slots 5-8 (off/6) and 9-10 (the first 149 slots
after a gap), while seen requests cluster in slots 0-2 and 9-10. Summing
the four runs, 42 of 65 lost requests fall in slots 5-8 and 23 in slots
9-10; only a few seen requests fall outside the 149 slots (2-3 per run,
phase-fit jitter). The inferred time since the last phone MIF the Mac
could hear is a median 274-316 ms for lost requests versus 17-93 ms for
seen requests; 62-78% of lost requests are over 200 ms versus 7-50% of
seen (the first share run has the loosest phase fit, 3 seen outside the
149 slots). The Mac's off-channel gap is up to 6 slots (about 393 ms), and
the phone's MIF is sent at mid-slot, so the first half of the first 149
slot after a gap has no fresh phone frame at all.

This is a model from the phone's action cadence and the Mac's advertised
sequence, not a per-frame Mac RX timestamp: the Mac log has periodic
`RxPkts` counters but no per-frame receive time. It fits the observed
beat, the phase clustering, the reply/request asymmetry, and the fact that
`Presence::Share` changes the phone's advertisement but not the Mac's own
5/16 149-slot schedule.

### What this does to the ranked hypotheses

| Hypothesis | Status across the five matrix cells and the four A/B runs |
|---|---|
| 1. Phone replies scheduled into a slot where the Mac is not on 5745 | **Ruled out as the loss cause.** Every request the phone saw produced a reply; 1-2 replies in three cells were lost after submission (`after_submit`), and the rest of the forward loss is before the phone's `rx`. Some replies waited up to ~400 ms in the node's own queue, but none were dropped. |
| 2. Held-frame or pacer TTL expiry | **Ruled out.** `held_dropped=0`, `pace_expired=0`, `pace_queue_full=0`, no `drop` events in any cell. Under load `tx->submit` is delayed (p1-loaded median 65 ms, max 285 ms) but the replies are submitted, not dropped. |
| 3. One-shot monitor TX (no retry) | **Residual only.** The Mac's TX fails before the air, not the phone's reply. The forward `after_submit` residue is 1-2 replies in three cells; that is the only place the phone's one-shot TX could matter. |
| 4. Radio timestamp mapping / sync phase | **Not supported.** `sync_offset_us=0`, master error radio-txdelay median 0 / p95 1024 us, and every received request was delivered; `rx_map->deliver` is only RX batching. |
| 5. Pacing budget / queue under load | **Ruled out as a loss cause.** No pacer drops in any cell; under load the pacer defers and delays (`deferred_budget` 88256, `deferred_slot` 7374, `sent_late` 28150, occupancy max 49 in p1-loaded), but it does not drop. Pacing on/off does not change the forward loss consistently. |
| 6. TAP write/read or kernel reply | **Ruled out.** No TAP `full`/`error`/`too_big` in any cell; `deliver attempts = delivered` (e.g. 87292/87292 in p1-loaded), and every delivered request produced a reply. |
| 7. Owly RX duplicate/retry or peer validity | **Ruled out for the loss.** Retries appear but no duplicate loss; the missing requests never reached the phone. |
| **New 0. The Mac's TX path fails the spontaneous echo requests before the air** | **Supported in all nine runs (five cells plus four A/B):** the lost echo requests fall in the Mac's `txFail` windows (the first cell is an exact 17/17 match), and the failures are `txFailOther` in bucket 8, not `txNoAck`. The request phase clusters in the Mac's own off/6 slots (5-8) and at the start of the 149 runs (9-10); replies, sent immediately after a heard phone frame, never fail. The earlier sub-hypothesis that the *phone's* advertisement (Presence::Fixed vs Share) causes it was tested directly and **ruled out** in the A/B: the Mac's own 5/16 149-slot sequence is unchanged and so is the loss. |

### Smallest next experiment / userspace fix

`Presence::Share` has been tested and ruled out: it changes the phone's
advertisement but not the Mac's own 5/16 149-slot schedule, and the loss
and Mac `txFail` are unchanged (see the A/B above). The remaining
hypotheses are Mac-side request timing/peer-state age, with the phone's
MIF phase as the only phone-side contributor. The experiment is
implemented, default off:

- `mon-session --keepalive-ms N` (N = 10..1000; absent/0 off) sends a
  small ICMPv6 echo request from the node's own link-local to the most
  recently seen valid peer every N ms. It is fed as `Input::Outbound`, so
  it takes the same held/pacer path as host data (it respects the pacer).
  The echo id is `0x4b41`, distinct from the host ping and the node's
  neighbour echo `0x4f77`; the node intercepts its reply before the TAP,
  and `icmp_trace.py` ignores the id, so it does not enter the ping
  accounting. The trace `start` line records `keepalive=N|off`; the
  session log and trace `end` line count generated/skipped keepalives.
- `monitor.sh KEEPALIVE_MS=N` (0 = off) passes the flag for
  `node-tx-data`; `losstest.sh KEEPALIVE_LIST='0 100 50 20'` adds a
  matrix axis and names each cell `-kN`, with `keepalive_ms` in
  `meta.txt`.

Exact screening run for the operator (four cells, one per N, 60 s at 1 s /
56 B, pacing 12, idle):

```sh
export ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358
MATRIX=quick PACING_LIST=1 LOAD_LIST=idle \
  KEEPALIVE_LIST='0 100 50 20' \
  tools/lab/losstest.sh SERIAL 5745
```

Each cell's `mac-analysis.txt` has the `txFail`/phase join; compare
`txFailOther` and Mac -> phone loss across `-k0/-k100/-k50/-k20`.

Expected: if the failures are peer-state age/MIF phase, `txFailOther` and
the Mac -> phone loss fall as N shrinks; the phone -> Mac direction should
stay 0%. If they do not, the Mac is attempting the request while it is
itself off 5745 (slots 5-8), which no phone-side frame can fix; the next
discriminator is a third-radio capture or a Mac-side scheduling change
(not a kernel change in this repo).

The phase join is available in the parser:

```sh
python3 -I tools/lab/mac_awdl_log.py --phase \
    --log mac-log.txt --trace icmp-trace.txt --ping ping-mac2phone.txt
```

Look for lost requests in slots 5-8/9-10 and a lost `since` median near
300 ms versus a small seen median.

## Keepalive result (2026-12-10, hardware run)

Two sweeps of the same 60 s idle cell (pacing budget 12, presence fixed),
`KEEPALIVE_LIST='0 100 50 20'`; the trace start line confirms each cell's
`keepalive=` value. The first sweep's 20 ms cell failed in the harness (the
host `adb` server re-attached the phone's wireless-debugging TLS transport
and returned a protocol fault); the second ran with
`ADB_MDNS_AUTO_CONNECT=0`.

| Keepalive | Mac->phone loss (sweep 1 / 2) | Mac cell txFailOther (1 / 2) | phone->Mac | phone data frames / session |
|---|---|---|---|---|
| off | 28.3% / 30.0% | 17 / 18 | 0% / 0% | ~163 |
| 100 ms | 15.0% / 13.3% | 9 / 8 | 0% / 0% | ~1620 |
| 50 ms | 13.3% / 15.0% | 9 / 9 | 0% / 0% | ~2720 |
| 20 ms | - / 13.3% | - / 9 | - / 0% | ~5180 |

Conclusions:

- Recency matters: a unicast keepalive from the phone halves the Mac's own
  TX failures toward the phone (txFailOther 17-18 -> 8-9) and the
  Mac->phone loss (about 29% -> about 14%). The effect saturates at 100 ms;
  50 and 20 ms add airtime (kernel no_ack 9 -> 31) for no further gain.
- The residual ~13% matches the phase analysis above: requests the Mac
  attempts while its own radio is off 5745 (its off/channel-6 slots) or at
  the start of a 149 run. The phone cannot change when the Mac is off
  channel; closing that needs Mac-side scheduling evidence (a third radio).
- Replies (phone->Mac pings) stay at 0% in every cell.
- The keepalive stays default-off. Recommendation for the next phase: turn
  it on at 100 ms for interactive sessions (about 10 small frames/s) and
  re-measure TCP goodput with it, since a TCP flow already keeps the Mac's
  view of the phone fresh in the loaded direction.

## Exact hardware run

Preconditions: Poco F3 `SERIAL` booted into the patched kernel
(`fastboot boot kernel/poco-f3/out/boot-awdl.img`), Wi-Fi on before the
run, Mac on the same desk with AWDL working, no other `awdl-lab` session,
`ANDROID_NDK_HOME` set. `losstest.sh` refuses a stock kernel and a
different serial/model.

```sh
export ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358

# 1. Screening run: 4 cells, 2 * 60 s pings + margin each.
MATRIX=quick tools/lab/losstest.sh SERIAL 5745

# 2. Read the four analyses and the Mac log of each cell.
for f in ~/openawdl-captures/phase7/losstest-*/d*/analysis.txt; do
    echo "== $f"; sed -n '1,80p' "$f"
done
for d in ~/openawdl-captures/phase7/losstest-*/d*/; do
    echo "== $d"
    python3 -I tools/lab/mac_awdl_log.py --log "$d/mac-log.txt" \
        --trace "$d/icmp-trace.txt" --ping "$d/ping-mac2phone.txt"
done
```

The first cell already showed the forward loss is `before_rx` and the Mac
log's `txFailOther` in bucket 8 accounts for all 17 lost sequences. The
screening run is still useful to see whether the same signature repeats
across pacing/load cells; the control direction is only valid now that the
session lasts `2 * DURATION + START_MARGIN`. The next decisive run is the
implemented keepalive experiment: run the same 60 s cell with N = 0 / 100 /
50 / 20 and compare the Mac's `txFailOther` and the Mac -> phone loss:

```sh
MATRIX=quick PACING_LIST=1 LOAD_LIST=idle \
  KEEPALIVE_LIST='0 100 50 20' \
  tools/lab/losstest.sh SERIAL 5745
```

If the keepalive reduces the loss, run the full matrix for robustness:

```sh
# Full controlled matrix (32 cells; long, run when the phone can stay put).
MATRIX=full tools/lab/losstest.sh SERIAL 5745
# Or a single dimension, for example pacing A/B at 0.2 s / 1000 B:
MATRIX=quick INTERVALS=0.2 PAYLOADS=1000 tools/lab/losstest.sh SERIAL 5745
```

If the script itself fails, one manual cell is:

```sh
# Terminal A: the session (the trace file stays on the phone until pulled).
NETIF=1 PACING=1 TRACE_ICMP=/data/local/tmp/icmp-trace.txt \
  sh tools/lab/monitor.sh SERIAL 5745 180 node-tx-data

# Terminal B, once awdl0 and the neighbour exist:
PHONE=$(adb -s SERIAL shell su -c "'ip -6 addr show dev awdl0'" |
        awk '/inet6 fe80/ { sub(/\/.*/, "", $2); print $2; exit }')
PEER=$(adb -s SERIAL shell su -c "'ip -6 neigh show dev awdl0'" |
       awk '$1 ~ /^fe80:/ && /PERMANENT/ { print $1; exit }')
ping6 -c 60 -i 0.2 -s 1000 "$PHONE%awdl0" > ping-mac2phone.txt 2>&1
adb -s SERIAL shell su -c "'ping6 -c 60 -i 0.2 -s 1000 $PEER%awdl0'" \
    > ping-phone2mac.txt 2>&1
adb -s SERIAL pull /data/local/tmp/icmp-trace.txt icmp-trace.txt
adb -s SERIAL shell su -c "'rm -f /data/local/tmp/icmp-trace.txt'"
python3 -I tools/lab/icmp_trace.py --trace icmp-trace.txt \
    --ping ping-mac2phone.txt --ping-reverse ping-phone2mac.txt
```

Mac-side peer evidence, in a third terminal for the same interval (no
sudo):

```sh
/usr/bin/log stream --level debug \
  --predicate 'process == "kernel" AND eventMessage CONTAINS "awdl"' \
  > mac-awdl.log
# Afterwards, for the node's address, look for Peer Presence and the
# txOk/txFail/RxPkts counters; the phone's MAC is the monitor MAC printed
# by monitor.sh ("..:35" in the Phase 6 evidence).
```

Kernel/firmware counters are aggregate: `losstest.sh` saves
`/sys/class/net/<mon>/statistics/tx_errors`, `tx_dropped`, `tx_packets` and
the `awdl-mon-tx`/`no_ack`/`busy`/`discard` dmesg lines before and after
each cell in `kernel-before.txt`/`kernel-after.txt`. The session's `end`
line carries the userspace `tx_attempts`/`tx_errors` and the pacer/held
counters, so a cell can be read without the raw dmesg.

Cleanup: each cell stops the session with SIGTERM and `monitor.sh`
restores `con_mode 0`, Wi-Fi and the `awdl_*` parameters; `losstest.sh`
then checks `awdl0` is gone, no pref-4900 rules, table 100 empty,
`con_mode 0`, and the trace file removed, and exits 3 on any failure. If a
run is interrupted, `awdl-lab netif-cleanup` and
`echo 0 > /sys/module/wlan/parameters/con_mode` are the manual recovery.

## Tests and limits

Host tests: `cargo test -p awdl-lab` (trace parsing/format, the session
hooks with a synthetic Mac request and reply, each correlator loss stage,
and the keepalive: argument bounds, pacer scheduling, no traffic when off,
and the reply not reaching the TAP), `python3 -I tools/lab/test_icmp_trace.py`
(including the node's own neighbour echo id `0x4f77` colliding with the
phone ping's sequence and the keepalive id `0x4b41` being ignored),
`python3 -I tools/lab/test_mac_awdl_log.py` (the Mac log parser, its
in-session sequence choice, cumulative arrays, the per-window `txFail`
join and the `--phase` slot/MIF join, with synthetic lines and sanitised
MACs), `sh tools/lab/test-losstest.sh`,
`sh tools/lab/test-monitor.sh`, `sh tools/lab/test-bench.sh`. Gates also
include `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
and the Android build.

Limits: the trace is per ICMPv6 echo only; a frame carrying several echoes
(A-MSDU) writes one line per echo. Host time is the session's monotonic
microseconds, radio time is the radiotap TSFT and its mapped host time, so
absolute alignment to the Mac is not available. Firmware completion is
invisible to userspace (the kernel only exposes aggregate counters), so
`after_submit` still needs the Mac's log or a third radio to separate radio
loss from the Mac not listening. The correlator groups by `(direction,
id, seq)`; the Mac's ping id is constant for a run, and a phone ping with a
different id is a separate group.
