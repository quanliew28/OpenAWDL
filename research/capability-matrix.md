# Capability matrix

Single authoritative status for OpenAWDL. Other documents link here instead
of restating capability status. Device details and experiment narratives are
in [poco-f3.md](poco-f3.md), [driver.md](driver.md), [hardware.md](hardware.md).

Values: **PASS** tested and works · **FAIL** tested and does not work ·
**UNSUPPORTED** no code path exists · **UNVERIFIED** not tested or not
measured. A cell that does not apply (for example firmware completion for a
receive-only path) is UNVERIFIED, not PASS.

Column meanings:

- **source-supported**: a code path exists in the driver, patch or tool.
- **compiled**: that path is in the built image or binary.
- **runtime accepted**: the kernel, driver or tool accepted the request.
- **firmware completion**: WMI/firmware reported completion (not a cfg80211
  ACK and not an 802.11 ACK).
- **independently observed**: a third radio (not the peer, not the Poco's own monitor) captured it on air. No such capture exists yet, so every Poco row is UNVERIFIED here; peer-side and own-monitor evidence goes in the evidence note.
- **peer interop**: Apple's AWDL stack accepted the Poco as a peer.
- **end-to-end**: a user-facing flow (mDNS, AirDrop) works.

## Poco F3, patched kernel (QCA6390, global monitor mode, patch 0002)

| Capability | source-supported | compiled | runtime accepted | firmware completion | independently observed | peer interop | end-to-end | Evidence |
|---|---|---|---|---|---|---|---|---|
| Monitor RX (global `con_mode=4`) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | Mac's AWDL MIFs/data decoded by the Poco's own monitor on 5745 MHz (own-monitor evidence, not a third radio); receive-only path, no completion concept. |
| AWDL action/mgmt TX (helper STA vdev, `WMI_MGMT_TX_SEND`) | PASS | PASS | PASS | PASS | UNVERIFIED | PASS | UNVERIFIED | Gate A revalidated: 1448/1448 completed in 60 s, 0 outstanding; Mac posted Peer Presence/Absence. Helper is not started (`WMI_VDEV_START` → 0xffffffff; `awdl_start_variant=2`). |
| RX and TX in one firmware session | PASS | PASS | PASS | PASS | UNVERIFIED | PASS | UNVERIFIED | Gate A: 228 RX frames while transmitting, no driver restart or panic; revalidated with the 1448 completions. |
| AWDL data TX (`tx_params.frame_type=1`, opt-in `--data`) | PASS | PASS | PASS | PASS | UNVERIFIED | PASS | UNVERIFIED | 29 data frames completed (a few `no_ack`); Mac `awdl0` input +20, per-peer RxPkts, node EUI-64 in neighbour table; no byte-level capture. |
| 802.11 ACK for unicast to the node (node = monitor vdev MAC, `awdl_node_mac_is_monitor=1`) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | PASS | UNVERIFIED | Indirect (peer counters, no third radio): Mac TX success to the node 595/599 over 30 min, 136/137 over 5 min; Retry on 8.6% of unicast to the node, 0 repeated seq. The started monitor vdev's MAC is ACKed by the target and the monitor ring still gets a copy (`pocof3-ack-monitor-mac-2026-12-09.txt`). |
| 802.11 ACK for unicast to the node (node = alias MAC, old default) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | FAIL | FAIL | Mac TX success 0/19 (100% txFailOther) in two interleaved controls; 91-94% Retry, repeated seq. Nothing owns the alias. |
| Peer unicast visible in monitor | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | Node on the monitor MAC: ICMPv6 replies and the peer's data seen in the monitor ring. A helper vdev owning the node MAC (`awdl_vdev_mac_xor=0`) hides them (filter-pass to the REO path, which global monitor mode never services). |
| Raw IPv6 echo inside Owly (ICMPv6) | PASS | PASS | PASS | PASS | UNVERIFIED | PASS | UNVERIFIED | Node on the monitor MAC: 609/623 matched over 30 min (2.2% loss, 0 duplicates), 99/99 over 5 min; RTT median 34 ms, max 565 ms. Alias MAC: 6/28 and 4/19 (~79% loss). Not a network interface. |
| Sync to the Mac as master (relative) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | PASS | UNVERIFIED | 30 min: master error magnitude (radio-txdelay) median 0, p95 1024, p99 1024, max 21504 µs (n=9353); clock map 41442 mapped, 0 quarantined, 0 restarts. Relative only: no absolute alignment and not our TX timing. |
| Election (become master) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | FAIL | UNVERIFIED | `--metric 600` still leaves the Mac master (510); Mac may require sync, unverified. |
| Regulatory control | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | Android country passed via `REQ_SET_REG` cellular hint; helper refuses disabled/passive/DFS channels and re-checks every send. |
| Remain-on-channel on an unassociated STATION | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | 5000 ms renewable; firmware passes only probe requests, no foreign action frames. |
| IBSS join with the AWDL BSSID | PASS | PASS | FAIL | FAIL | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | History: `JOIN_IBSS` succeeds, the vdev never starts, CFI panic 12 s later; do not retry (`pocof3-ibss-join-panic-2026-12-09.txt`). |
| 16 TU availability-window scheduling / channel switch | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNVERIFIED | UNVERIFIED | UNVERIFIED | No driver API for 16 TU scheduling; monitor is fixed-channel (single-channel Owly "Exclusive" mode). |
| Locally administered node MAC (`awdl_monitor_local_mac`, default 1) | PASS | PASS | PASS | PASS | UNVERIFIED | PASS | UNVERIFIED | The monitor adapter is created with a local MAC (independent review GO). 60 s: Mac TX success 16 to the local node address (no failures logged), Retry 4/22, ICMPv6 16/19 (the 3 losses are our data frames the Mac did not ACK, firmware `no_ack 3`). A userspace MAC change (up/down/set) triggered a stock idle-shutdown race (WARNING, EBUSY) and was dropped. |
| STA + packet-capture concurrency | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNVERIFIED | UNVERIFIED | UNVERIFIED | `WLAN_FEATURE_PKT_CAPTURE` compiled out; the component's enable flags and RX callback are never wired; monitor is global-only (source review). Not pursued: monitor-MAC ACK works. |
| Active monitor (`NL80211_MNTR_FLAG_ACTIVE`) | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNVERIFIED | UNVERIFIED | UNVERIFIED | qcacld never advertises `NL80211_FEATURE_ACTIVE_MONITOR` and ignores monitor flags; no host ACK-enable control (only `disable_hw_ack`). |
| Helper vdev start (`WMI_VDEV_START`) | PASS | PASS | FAIL | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | Status 0xffffffff (variants 0/1). Source review: every normal start creates a peer first; peer-before-start is untested and no longer needed for ACK. |

## Phase 7 status by layer (Poco F3 patched kernel + Mac, 2026-12-10)

Same labels as the Phase 6 table below, which this supersedes where rows
overlap. Evidence:
[pocof3-phase7-airdrop-lifecycle-2026-12-10.md](evidence/pocof3-phase7-airdrop-lifecycle-2026-12-10.md),
[pocof3-phase7-pacing-2026-12-10.md](evidence/pocof3-phase7-pacing-2026-12-10.md).

| Capability | Status | Evidence |
|---|---|---|
| AirDrop BLE wake (Everyone mode, `android/ble-advertiser`) | Peer-observed | Mac `sharingd` finds the advert, opens its AWDL listener (8770) and publishes `_airdrop._tcp` within ~2 s; also with the AWDL session up. |
| AirDrop sending (Android -> Mac) | End-to-end verified | 73 B, 1 KiB, 100 KiB, 1 MiB, 10 MiB delivered, SHA-256 equal; explicit decline -> exit 2. 100 MiB and cancel not run. |
| Sender peer selection (`--peer-name`, `--any`, re-resolve) | Host-tested | The Mac's instance label rotates per wake; `--peer` by an old label failed twice on hardware. |
| AirDrop receiving, hardened (`--lab-auto-accept HASH`, budget, no-replace) | Host-tested | 11 security tests; Phase 6 hardware receive predates the hardening. |
| Ownership journal + session lock + recovery | Hardware-tested | SIGKILL: 7/7 journal entries removed by restore; cleanup refused while live. |
| TX pacing (backpressure, fairness, budget 12) | Hardware-tested | Matrix bp4/8/12/16/off/legacy, 72/72 transfers SHA-256 equal; 12 is the knee. |
| Mac -> phone ICMPv6 loss | Localised, partly mitigated | Mac-side `txFailOther` before our RX; `--keepalive-ms 100` halves it (29% -> 14%); residual while the Mac is off channel. Default off. |
| Android app + stdio root backend (`android/app`, `awdl-lab serve --stdio`) | Host-tested | Builds, 17 Kotlin + 15 backend tests; never run on the device; send is gated off in the app. |
| OnePlus 13 module rebuild fidelity | Research (no device) | 588/588 imports, CRC-equal, shipped clang; Kleaf blocked (not published here). |
| Rootless USB backend | Research (no device) | Interface spec, MT7612U vs RTL8812AU, mock `Air` (not published here). |

## Phase 6 status by layer (Poco F3 patched kernel + Mac, 2026-12-09)

Labels: **Implemented** code exists · **Compiled** builds for host and
Android · **Host-tested** automated tests pass on the host · **Hardware-tested**
ran on the Poco F3 · **Peer-observed** the Mac's own logs or tools show it ·
**End-to-end verified** the user-facing result was checked (content hash or
equivalent) · **Unverified** not demonstrated. Evidence:
[pocof3-phase6-airdrop-mdns-2026-12-09.md](evidence/pocof3-phase6-airdrop-mdns-2026-12-09.md).

| Capability | Status | Evidence |
|---|---|---|
| Native wireless transport (AWDL mgmt + data RX/TX, patch 0002) | End-to-end verified | Every Phase 6 run; 30/30 TCP transfers per benchmark with SHA-256 match. |
| Hardware ACK (node = monitor vdev MAC) | Peer-observed | Mac txOk/txFail counters (R30: 4646/4665); no third-radio capture. |
| IPv6 networking (TAP `awdl0`, ownership-tracked routes/rules) | End-to-end verified | Android `ping6` 0-0.3% loss; Stage 1 cleanup after normal end, SIGINT and SIGKILL (+ sweep). Mac->phone ping loses 20-27% (open). |
| TCP | End-to-end verified | Bench: 1 KiB-10 MiB both directions, 3 reps, SHA-256 match; ~2.7 Mbit/s phone->Mac, ~13 Mbit/s Mac->phone. macOS needs sockets bound to awdl0. |
| TX pacing (userspace, budget 8 per 16 TU) | Hardware-tested | A/B: kernel busy 821 -> 80, no_ack 1240 -> 961, bulk goodput unchanged; not completion-aware (needs a kernel interface, see [tx-pacing.md](tx-pacing.md)). |
| Multicast (ff02::/16 over awdl0, scoped `oif awdl0` rule + table-100 route) | End-to-end verified | mDNS records exchanged both ways; no global ff00::/8 rule. |
| mDNS / DNS-SD | End-to-end verified | Android advertise -> Mac browse and Mac register -> Android browse, all records scoped to awdl0 ([mdns.md](mdns.md)). |
| AirDrop discovery (phone as receiver) | Peer-observed | Mac sees `_airdrop._tcp` instance and `sharingd` completes `/Discover` against the phone. |
| AirDrop receiving (Mac -> Android) | End-to-end verified | Finder AirDrop sent a 57-byte file; explicit accept; SHA-256 equal on both ends ([airdrop.md](airdrop.md)). |
| AirDrop sending (Android -> Mac) | Unverified (blocked) | `/Discover` refused: the Mac opens no AirDrop listener over AWDL without an AirDrop BLE advertisement, which OpenAWDL does not emit. Protocol path host-tested on loopback only. |
| Rootless operation | Unverified | Requires root and a patched kernel today; MT7612U USB backend is research only (not published here). |

## Poco F3, stock kernel (control)

| Capability | source-supported | compiled | runtime accepted | firmware completion | independently observed | peer interop | end-to-end | Evidence |
|---|---|---|---|---|---|---|---|---|
| Management/action TX from an unassociated STATION | PASS | PASS | FAIL | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | Stock kernel rejects 72/72 with `ENOTCONN` (`pocof3-awdl-tx-patched-kernel-2026-12-09.txt`). |
| Monitor RX (global `con_mode=4`) | PASS | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | 46 AWDL frames in 20 s decoded by the Poco's own monitor; stock kernel, receive-only (`pocof3-monitor-rx-and-mac-peer-2026-12-09.txt`). |

## OnePlus 13, stock unrooted (CPH2653, OxygenOS 17.0.1.202)

| Capability | source-supported | compiled | runtime accepted | firmware completion | independently observed | peer interop | end-to-end | Evidence |
|---|---|---|---|---|---|---|---|---|
| AWDL action TX off-association (cat. 127) | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | GKI `net/wireless/mlme.c` check; bootloader locked (`driver.md`). |
| Monitor RX | PASS | PASS | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | UNVERIFIED | Driver advertises STA+MON; never run (no root, locked bootloader). |
| Raw data TX / vendor AWDL offload (`ART_*`, Wonder) | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | No monitor TX or passthrough vdev; Mosey `ART_*` absent from the shipped driver (`hardware.md`). |
| 16 TU scheduling | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNSUPPORTED | UNVERIFIED | UNVERIFIED | UNVERIFIED | No driver API; ROC is scan-based (`driver.md`). |

## Stability

| Run | Result |
|---|---|
| 10 cycles with channel changes | FAIL: cycle 1 passed; in cycle 2 the firmware refused the monitor vdev restart 0.21 s after the previous one; the host then sends `START_REQ_FAIL` to a vdev in `RESTART_PROG` (unhandled), wedging later set-channels (12 s timeouts). The stock control used 2 s spacing, so timing is not ruled out. Isolation tests pending. |
| 5-minute sustained session (one channel) | PASS: 300 s, node on the monitor MAC: 7339/7339 completed, 0 outstanding, ICMPv6 99/99, no kernel warnings. |
| 30-minute sustained session (one channel) | PASS: 1800 s: 44058 completed ok, 9 no_ack, 2 discard, 0 outstanding, 0 stale; peer stayed up; ICMPv6 609/623; awdl-lab CPU max 7.4%, RSS flat 2.5 MB; no new kernel warnings. |
| 10 same-channel start/stop cycles | UNVERIFIED: not run. Six single-channel sessions in one boot were clean. |

## Evidence

- [pocof3-monitor-rxtx-gate-a-2026-12-09.txt](evidence/pocof3-monitor-rxtx-gate-a-2026-12-09.txt)
- [pocof3-monitor-rx-and-mac-peer-2026-12-09.txt](evidence/pocof3-monitor-rx-and-mac-peer-2026-12-09.txt)
- [pocof3-awdl-tx-patched-kernel-2026-12-09.txt](evidence/pocof3-awdl-tx-patched-kernel-2026-12-09.txt)
- [pocof3-promisc-roc-and-election-2026-12-09.txt](evidence/pocof3-promisc-roc-and-election-2026-12-09.txt)
- [pocof3-rx-path-debug-2026-12-09.txt](evidence/pocof3-rx-path-debug-2026-12-09.txt)
- [pocof3-ibss-join-panic-2026-12-09.txt](evidence/pocof3-ibss-join-panic-2026-12-09.txt)
- [pocof3-ack-monitor-mac-2026-12-09.txt](evidence/pocof3-ack-monitor-mac-2026-12-09.txt)
- [pocof3-phase6-airdrop-mdns-2026-12-09.md](evidence/pocof3-phase6-airdrop-mdns-2026-12-09.md) and the three `pocof3-bench-*-2026-12-09.md` summaries

Numbers marked "session" above come from 2026-12-09 hardware sessions; the
sync, data, ACK and MAC-alias logs are kept outside the repo with the
captures (a private directory outside the repo).
