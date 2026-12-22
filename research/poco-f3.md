# Second device: Poco F3 (alioth), rooted

Read-only probe as root, 2026-12-09. Report:
[`evidence/pocof3-alioth-cp2a.260605.016-2026-12-09.json`](evidence/pocof3-alioth-cp2a.260605.016-2026-12-09.json)
(`AWDL_PROBE_SU=1 tools/device-probe/run.sh SERIAL --json report`).

## Device

| Item | Value |
|---|---|
| Model | Xiaomi M2012K11AG (`alioth`), SoC SM8250 (`kona`) |
| OS | custom Android 17 ROM, build `CP2A.260605.016`, patch 2026-09-01 (fingerprint spoofs MIUI 13 stock) |
| Kernel | `4.19.325-cip135-st19-perf` (not GKI) |
| Root | Magisk (`u:r:magisk:s0`), SELinux enforcing |
| WLAN driver | qcacld-3.0 **built into the kernel** (`CONFIG_QCA_CLD_WLAN=y`, `/sys/module/wlan`), `cfg80211` built in |
| Firmware revision | unknown (not in the retained kernel log) |
| Android | `wifi.aware` and `wifi.rtt` declared and their services registered; Mosey app installed, no Mosey daemon or libraries |

## Driver-advertised capabilities (nl80211 `GET_WIPHY`)

- iftypes: ADHOC, STATION, AP, MONITOR, P2P_CLIENT, P2P_GO, NAN.
- Commands include `JOIN_IBSS`, `FRAME`, `REMAIN_ON_CHANNEL`, `SET_CHANNEL`,
  `NEW_INTERFACE`.
- Management TX: every subtype on ADHOC, STATION, AP, P2P; action (`0xd0`)
  RX registrable on ADHOC, STATION, AP, P2P.
- `OFFCHANNEL_TX_OK`; remain-on-channel up to 5000 ms.
- Combinations: STATION + ADHOC (2 channels); up to 3 MONITOR (monitor only).
- Ext features include `MGMT_TX_RANDOM_TA`, `VHT_IBSS`.

These say what the driver *registers*, not what the firmware does.

## IBSS experiment, 2026-12-09 (history, do not retry)

Tool: `crates/awdl-lab` via `tools/lab/run.sh`. Kernel-log excerpt:
[`evidence/pocof3-ibss-join-panic-2026-12-09.txt`](evidence/pocof3-ibss-join-panic-2026-12-09.txt).

1. `NEW_INTERFACE` type ADHOC succeeds, but qcacld creates a STATION
   interface. `JOIN_IBSS` on it gets `EOPNOTSUPP` from cfg80211.
2. `SET_INTERFACE` type ADHOC on the new interface (still down) succeeds;
   `JOIN_IBSS` (5745 MHz, BSSID `00:25:00:ff:94:73`, `FREQ_FIXED`) then gets
   `ECONNREFUSED`: the policy manager refuses IBSS while wlan0 is associated,
   although the wiphy advertises STATION + ADHOC.
3. With Android Wi-Fi off, `JOIN_IBSS` returns success (runtime accepted),
   then `reg_freq_to_chan: invalid frequency 149` (a channel number passed
   where a frequency is expected), the vdev start fails
   (`wma_vdev_start_resp_handler: Failed to get bssid`), and 12 s later a
   serialization timeout ends in **`Kernel panic - not syncing: CFI failure`**
   and a reboot. Wi-Fi was re-enabled and wlan0 reassociated; no interface was
   left behind.

**Conclusion:** IBSS is advertised but broken on this build. cfg80211 never
records a joined BSS, so `CMD_FRAME` on it would fail the kernel 4.19 BSSID
check anyway. Tests A (RX on IBSS) and B2 (PSF TX) were not run. Never run
`ibss-up` on this device: every attempt is expected to crash it.

## Patch 0001: action TX from an unassociated STATION (history)

Patch [`kernel/poco-f3/0001`](../kernel/poco-f3/) adds
`CONFIG_CFG80211_AWDL_MGMT_TX`, which lets AWDL action frames skip
cfg80211's association and BSSID checks. It was booted once with
`fastboot boot`, never flashed. Backups taken first (outside the repo,
a private backup directory):

| Partition | SHA-256 |
|---|---|
| boot_a | `aec0b66891cd6898b3ee34dd38b0ca6b912a21bc54c79ebeaa3ed0c8c5fe95aa` |
| vendor_boot_a | `7b4d9adba1c61ebabdcffd33239ba510275ae8905ff46ff15efe691e8cd83617` |
| dtbo_a | `9f2d2dc1abe1290885b2d359e47f1343b77ed08ce0e25562fb80fe852e34dbe5` |

Interface: `awdl0`, an extra unassociated STATION (`awdl-lab sta-up`), so
wlan0 stayed connected. P2P_DEVICE (p2p0) cannot be used: the wiphy declares
no TX frame types for it. Evidence:
[`evidence/pocof3-awdl-tx-patched-kernel-2026-12-09.txt`](evidence/pocof3-awdl-tx-patched-kernel-2026-12-09.txt).

| Test | Patched kernel | Stock kernel (control) |
|---|---|---|
| Remain-on-channel on an unassociated STATION, 5745/5180/5220 MHz, 5000 ms, renewed | works, no errors | (works; not the gate) |
| B2: owly-awdl PSF/MIF TX, `CMD_FRAME` + `OFFCHANNEL_TX_OK`, 5745 MHz | 241/241 accepted, TX status ACK 241/241 | 72/72 rejected, `ENOTCONN` |
| A: AWDL action RX (`REGISTER_FRAME` `7f 00 17 f2`), Mac AirDrop open | 0 frames on 5745, 5180, 5220 | — |
| Any action frame RX (empty match) on 5745 | 0 frames | — |

For broadcast frames, the TX-status ACK flag means only that the firmware
says it transmitted them. RX delivered nothing at all during
remain-on-channel. A debug patch (`kernel/poco-f3/debug/0002`) traced the RX
path: the firmware delivered only probe requests from unknown peers, not one
action frame from a foreign BSS (see
[`evidence/pocof3-rx-path-debug-2026-12-09.txt`](evidence/pocof3-rx-path-debug-2026-12-09.txt)).
No host-side patch could fix RX on the remain-on-channel path; RX needed
monitor mode.

The patched boot also showed `rmnet_perf`/`rmnet_shs` modules refusing to
load (CRC mismatch from the different compiler). This was temporary and did
not affect Wi-Fi.

## Monitor RX, 2026-12-09 (history)

With the stock kernel, `tools/lab/monitor.sh` (Wi-Fi off, `con_mode=4`,
`SET_WIPHY` 5745 MHz, tcpdump, then restored) captured 46 AWDL frames in
20 s. 42 MIFs and 1 data frame came from the Mac (`..:f0`, -26 dBm) and 3
MIFs from a distant Apple device. owly-awdl decoded them fully: sync and
election parameters, the channel sequence (36/149/6 with the infra channel
36), version and data-path TLVs. At that point monitor mode was global
(no station at the same time) and receive-only.

Evidence:
[`evidence/pocof3-monitor-rx-and-mac-peer-2026-12-09.txt`](evidence/pocof3-monitor-rx-and-mac-peer-2026-12-09.txt).

## Election by TX only (history)

With the patched station interface, the Poco ran an owly-awdl node for 60 s
(1448 PSFs/MIFs, 1446 reported sent). The Mac's kernel log (`/usr/bin/log
stream`, no sudo) posted **Peer Presence** for the Poco's MAC 1 s after it
started and **Peer Absence** 5 s after it stopped; its peer count went 0 → 1
→ 2, and it kept itself as master (metric 510). `awdl-lab send-psf --metric
600` still left the Mac master. This is peer interop for management frames,
not election success.

## Patch 0002: RX and TX in one firmware session (current)

Kernel patch [`kernel/poco-f3/0002`](../kernel/poco-f3/)
(`CONFIG_QCACLD_AWDL_MON_TX`, enabled by `build.sh`) gives the global-monitor
interface a transmit path through a firmware-only helper STA vdev. The idea
comes from Loukious' SM8150 injection patch, referenced by the POCO F4
`munch-wifi-audit-kernel` project; this is a separate implementation, not a
port of those 10k lines.

- On set-channel it creates a helper STA vdev and a self peer on the monitor
  channel. **It does not start the vdev**: QCA6390 answers `WMI_VDEV_START`
  with status `0xffffffff` (11a and 11ax HE20 alike), so
  `awdl_start_variant=2` (default) skips the start and carries the channel in
  `WMI_MGMT_TX_SEND`. Gate A's original helper ignored that status and was
  never started either.
- Raw radiotap + 802.11 frames written to the monitor interface (AF_PACKET)
  are queued (bounded) to a work item and sent with `WMI_MGMT_TX_SEND`.
  Action frames are the default; data frames are opt-in (`--data`) and use
  the tx-params TLV with `frame_type=1`.
- Completions are matched by a private descriptor-id range; the DMA buffers
  are freed there. The helper is torn down before every channel change and
  before the monitor vdev is destroyed.
- Addresses: the node's on-air MAC is the monitor vdev's own MAC
  (`awdl_node_mac_is_monitor=1`, default since Phase 4). The helper's MAC
  differs in byte 4 (`awdl_vdev_mac_xor`, default 1); a helper MAC equal to
  the monitor's is refused. A helper owning the node MAC would hide peer
  unicast from the monitor ring.
- The regulatory state of the channel is checked at every send; a country
  change stops TX.

`awdl-lab mon-session` runs owly-awdl on the monitor interface and sends the
node's frames back through the same socket.

Result (60 s, 5745 MHz, Mac AirDrop open):

- **RX:** 228 AWDL frames received while transmitting (`con_mode=4` has no
  station). The node marked the Mac valid and adopted it as master (height 1).
- **TX:** 1449 PSFs/MIFs reported `COMPLETE_OK` by the firmware in Gate A;
  revalidated at the current patch: **1448/1448 in 60 s, 0 outstanding, no
  CFI/panic**.
- **Over the air:** the Mac logged Peer Presence for the node 1 s after TX
  began and Peer Absence after it stopped. That is peer interop for
  management frames; no data path or AirDrop exchange was involved in that
  run.
- **Stability:** no driver restart between RX and TX, no crash, and Android
  Wi-Fi restored afterwards.

Evidence:
[`evidence/pocof3-monitor-rxtx-gate-a-2026-12-09.txt`](evidence/pocof3-monitor-rxtx-gate-a-2026-12-09.txt).

### Timing

A 60 s run with the Mac as master: master-error magnitude (radio TX delay)
median 0, p95 1024, p99 6144, max 13312 µs; radio without TX delay median
4096, p95 5120 µs; host arrival median 13312, p95 448512 µs. Clock map: 182
mapped, 0 quarantined, 0 restarts. This shows relative timing consistency
against the master's frames. It does not establish absolute clock alignment
(the lower-envelope map has an unknown minimum delivery delay) and it is not a
measurement of our over-the-air TX timing.

### Data path

With `--data`, the patch sends the node's data frames through
`WMI_MGMT_TX_SEND` with the tx-params TLV (`frame_type=1`). The kernel
accepted them and the firmware completed them (e.g. 29 data frames,
completions OK, a few `no_ack`). On the Mac, `awdl0` input packets rose by 20
during the session, per-peer RxPkts counted, and the node's EUI-64 link-local
appeared in the neighbour table. There is no byte-level independent capture
(no sniffer; the Mac's log does not expose frame bytes).

ICMPv6 echo inside Owly, before Phase 4 (alias node MAC): in one 90 s
session 29 echo requests were sent and 2 replies matched transmitted
requests exactly (addresses swapped, id, seq,
payload, valid checksum), RTT 31-41 ms; 15 further copies were peer
retransmissions. Another session had 0 replies; an earlier one had 20 replies
counted by echo id only. Raw IPv6 echo works but is unreliable, and it is not
an Android network interface (nothing implements one).

### Hardware ACK (Phase 4)

The firmware ACKs unicast to the **started monitor vdev's own MAC**, and the
monitor ring still receives a copy. With the node on that address
(`awdl_node_mac_is_monitor=1`) against the same Mac on 5745 MHz:

| Node address | Mac TX success to node | Retry on unicast to node | ICMPv6 matched |
|---|---|---|---|
| alias (old default), 60 s x2 | 0/19, 0/19 (100% txFailOther) | 94%, 91%; repeated seq | 6/28, 4/19 (~79% loss, many duplicates) |
| monitor MAC, 60 s | 37/38 | 18%, 0 repeated | 18/19 |
| monitor MAC, 300 s | 136/137 | 9%, 0 repeated | 99/99 |
| monitor MAC, 1800 s | 595/599 | 8.6%, 0 repeated | 609/623 (2.2% loss, 0 duplicates; RTT median 34 ms) |

The runs were interleaved (A, B, B, B, A, B), so the difference is the
address, not the radio environment. This is peer-reported evidence (the
Mac's per-peer counters and the Poco's own monitor); no third radio captured
an ACK. The source does not explain why a monitor vdev's address is ACKed
yet still mirrored to the monitor ring (a helper vdev owning the address is
filter-pass and goes to the REO path, which global monitor mode never
services); this is a measured result.

Routes investigated and not pursued (source review, 2026-12-09): active
monitor (qcacld never advertises `NL80211_FEATURE_ACTIVE_MONITOR` and ignores
monitor flags); STA + packet capture (`WLAN_FEATURE_PKT_CAPTURE` compiled out,
its enable flags and RX callback never wired, monitor global-only); starting
the helper with a peer created first (every normal qcacld start does that,
but a started helper owning the node MAC would hide its unicast from the
monitor and the host would drop it for lack of a DP peer).

Privacy: the monitor MAC was the provisioned, globally administered address,
so these runs put a stable device identifier on air. Patch 0002 now creates
the monitor adapter with a locally administered MAC
(`awdl_monitor_local_mac`, default 1). Verified for 60 s: the Mac reported
TX success 16 to the local address with no failures, Retry 4/22, ICMPv6
16/19 (the 3 losses were our data frames, firmware `no_ack 3`). Changing the MAC from userspace (link up/down/set) was tried first and
dropped: the down armed the psoc idle timer and an idle shutdown ran right
after the reopen (WARNING in `__irq_startup`, then `SET_WIPHY` EBUSY).

Evidence:
[`evidence/pocof3-ack-monitor-mac-2026-12-09.txt`](evidence/pocof3-ack-monitor-mac-2026-12-09.txt).

### Regulatory

In global monitor mode Android does not set the country and the driver falls
back to a default (CN on one boot). `awdl-lab set-country` passes Android's
country to the driver with `REQ_SET_REG` and a cellular-base user hint (the
only hint qcacld accepts); `monitor.sh` refuses to run without a country. The
helper refuses disabled, passive and DFS channels, and re-checks the channel
before every send.

## Stability

One channel: PASS for 5- and 30-minute sessions with the node on the monitor
MAC (30 min: 44058 frames completed, 9 no_ack, 0 outstanding, peer up
throughout, awdl-lab CPU max 7.4%, RSS flat at 2.5 MB, no new kernel
warnings).

Channel changes: FAIL, under investigation. The 10-cycle run (30 s sessions, alternating
5745/5180 MHz) passed cycle 1 (734 frames, completions balanced, 0
outstanding). In cycle 2 the helper was created on 5180 MHz; 0.11 s later
the next channel change deleted it (responses received) and the driver's
monitor vdev restart to 5745 MHz was refused by the firmware ("Set
channel failed for monitor mode"); every later set-channel timed out and
the driver went through recovery at unload. No firmware crash dump was
seen; the phone stayed up. Control: on the stock kernel (no helper) six
switches 5745/5180, 2 s apart, all succeeded. The 5- and 30-minute runs
never started (the driver was wedged). Source analysis: the firmware
refused a `WMI_VDEV_RESTART` sent 0.21 s after the previous one (the stock
control used 2 s spacing, so timing is not ruled out), and the host then
delivers `START_REQ_FAIL` to a vdev in `RESTART_PROG`, where it is unhandled,
so the monitor vdev stays stuck and every later set-channel waits 12 s. The
error now logs the firmware status. Helper teardown now stops a started vdev
before deleting its peer (QCA6390 order). Until isolated: keep sessions on
one channel.

## Limitations and next steps

Next: verify the locally administered monitor MAC on hardware, isolate the
channel-change fault one variable at a time, run 10 same-channel cycles, then
an IPv6 network interface and mDNS, then AirDrop. Hardware ACK is only
peer-reported until a third radio captures it.
