# Driver, kernel and Mosey: why AWDL is not reachable on stock OnePlus 13

Evidence levels are defined in [capability-matrix.md](capability-matrix.md).
"FW-unknown" marks behaviour of the closed WLAN firmware that no available
source or test settles.

## Sources audited

| Source | Revision | Use |
|---|---|---|
| `OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8750`, branch `oneplus/sm8750_b_16.0.0_oneplus_13` | `d50b305f7da9e14715a25120a4ac7b1a4b8b97c3` (2026-07-22), WLAN tag `AU_TECHPACK_WLAN.LA.1.0.R1.00.00.00.000.075` | qcacld-3.0, qca-wifi-host-cmn, fw-api, `vendor/oplus/kernel/wifi` |
| `OnePlusOSS/android_kernel_common_oneplus_sm8750` | `e1b346b6` (Linux 6.6.118) | GKI `net/wireless/mlme.c` |
| `OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8850`, branch `oneplus/sm8850_b_16.0.0_oneplus_15` | `4c03af1d6d462b9573a7a9f85b983c6bae49497a` (2026-11-11), WLAN tag `LA.2.0.R3.00.00.00.000.037` | cross-check (OnePlus 15) |
| Device module image `qca_cld3_peach_v2.ko` (`5.2.1.119O`) and `libmosey_daemon_ffi.so` | OxygenOS 17.0.1.202 | binary string search, read-only |

No OxygenOS 17 kernel source for the OnePlus 13 was located; the audited tree
is the OxygenOS 16 release. Binary checks on the device agree with it where
they overlap.

## 1. Mosey's driver contract

Google's Mosey (Quick Share ↔ AirDrop) ships on this device but its daemon
needs a driver interface the OnePlus 13 does not have.

- `libmosey_daemon_ffi.so` is Rust (`location/nearby/protocolx/mosey_*`). Its
  frame crate names AWDL TLVs (`SyncParams`, `ElectionParams`,
  `ServiceParams`, `ChannelSeq`, `DataPathState`): the protocol is AWDL. (E1,
  strings)
- It sends driver private commands `ART_SET_CHAN 6 2g 20`,
  `ART_SET_CHAN 44 5g 80`, `ART_SET_CHAN 149 5g 80`, `ART_BSSID`,
  `ART_GET_IF_ADDR`, `ART_TX_RATE HT|VHT`, names interfaces `wonder0` and
  `radiotap0`, captures with libpcap on packet sockets, and carries IPv6 over
  `/dev/net/tun`. It also parses vendor attributes `ATTR_CAP_CHANNEL_HOPPING`,
  `ATTR_MAC_TSF*`. (E1, strings)
- The shipped SELinux policy matches: `mosey_server` may use `packet_socket`,
  `tun_device`, generic/route netlink, and ioctl `0x89f1`
  (`SIOCDEVPRIVATE+1`, the Android driver-command ioctl) on UDP sockets.
  (E1, `/system_ext/etc/selinux/system_ext_sepolicy.cil`)
- On the device, `qca_cld3_peach_v2.ko` contains **no** `ART_*`, `wonder` or
  `awdl` string, while the stock qcacld command `P2P_DEV_ADDR` (positive
  control) is found. Nothing named `wonder` is loaded or installed. (E1,
  `awdl-probe driver-info`)

## 2. Where the transport actually lives: Wonder + passthrough

- `vendor/oplus/kernel/wifi/wonder/` in the OnePlus 13 tree is "Google Wonder
  WiFi Virtual Soft-MAC Driver" (GPL-2.0): a mac80211 soft-MAC that hands
  radiotap frames to a vendor netdev (`wondertap.c`, `mac80211.c`). Its fixed
  channels are 6, 149 and 44 (`wonder/core.h`) — the AWDL social channels.
- It is built only when `target == "canoe"` (SM8850)
  (`vendor/oplus/kernel/wifi/oplus_local_modules.bzl`, around line 114). The
  OnePlus 13 is `sun`.
- The Qualcomm half exists only in the OnePlus 15 tree:
  `qcacld-3.0/core/hdd/src/wlan_hdd_wondertap.c`, a `QDF_PASSTHRU_MODE`
  vdev, `dp_tx_send_passthru()` sending with no peer, and firmware vdev type
  `WMI_VDEV_TYPE_WIFI_PASSTHRU 0x9` (`fw-api/fw/wmi_unified.h:17534`), enabled
  by `CONFIG_DRIVER_PASSTHRU_MODE=y` and `CONFIG_WONDER_SUPPORT=y`
  (`configs/canoe_gki_peach-v2_defconfig:438-439`).
- The OnePlus 13 tree has no `passthru`/`wondertap` code in qcacld, and its
  `fw-api` defines vdev types only up to `MESH_POINT 0x8`.

**Conclusion (E1):** Mosey on the OnePlus 13 has its app, daemon and policy
but no radio transport. The transport Google and Qualcomm built for it exists
for SM8850 and was not shipped for SM8750.

## 3. Stock interfaces, requirement by requirement

| AWDL requirement | Blocking layer | Evidence |
|---|---|---|
| TX vendor action frame (cat. 127, BSSID `00:25:00:ff:94:73`, broadcast DA) | **GKI kernel**: `cfg80211_mlme_mgmt_tx` rejects non-Public action frames unless associated with DA == BSSID == current AP (STA: `-ENOTCONN`); P2P-device/NAN/monitor `-EOPNOTSUPP` (`net/wireless/mlme.c` ~750-815). The driver itself would accept cat. 127 on a STA vdev (`p2p_vdev_check_valid`, `wlan_p2p_off_chan_tx.c:152-205`). Firmware behaviour: FW-unknown. | E1 |
| RX vendor action frames | Driver: LIM drops cat. 127 without a session (`lim_process_action_frame.c:2592`); the P2P path delivers peer-less frames only while a remain-on-channel is active (`wlan_p2p_tgt_api.c:374-384`). Firmware delivery: FW-unknown. | E1 |
| TX unicast data to an unassociated peer | Driver: `dp_start_xmit` only sends STA data to the AP BSSID; monitor netdev has no TX (`wlan_hdd_main.c:7309-7345`) and monitor TX in STA+MON is dropped (`wlan_dp_txrx.c:654-657`); raw encap never configured. No passthrough vdev in this fw-api. | E1 |
| RX AWDL data frames | Monitor capture is the only route; STA+MON concurrency exists (`wlan_hdd_p2p.c:887-971`, INI `monitor_mode_concurrency=1` on device), needs `CAP_NET_ADMIN` + SELinux. | E1 |
| 16 TU availability windows on 6/44/149 | Remain-on-channel is a serialized firmware scan (200 ms default, 1500 ms max, `wlan_p2p_roc.h`); channel change is a vdev restart. No TSF-anchored dwell API. | E1 |

Wiphy facts from source (not yet observed at runtime, because the shell user
cannot open an nl80211 socket): all iftypes may TX any management subtype;
STA may register for ACTION RX; max remain-on-channel 2000 ms advertised;
`OFFCHANNEL_TX_OK`; no STA+monitor combination advertised (the driver handles
it outside the combination table).

## 4. Community claims (not verified here)

Summarised from the repositories listed in [upstream.md](upstream.md):

- `spiral009/aviumui-wlan-tools`: monitor-mode capture on this driver (root),
  including passive AWDL capture; injection from monitor "not radiated by
  firmware". No captures published. Consistent with the source finding that
  monitor TX is dropped in the host driver.
- `Hipuu/OnePlus13-KernelBuilder`: patched kernel/module reported to radiate
  management frames from a "ghost STA vdev" (24-26 of 40 seen by a receiver).
  No captures published. Management frames only; says nothing about data.
- `leofungwai/oneplus13-mosey-research` (OxygenOS 16): `mosey_server`
  missing. On OxygenOS 17 it is present (see [hardware.md](hardware.md)); the
  missing piece has moved from the daemon to the driver.

## 5. Smallest experiments that would change this assessment

Ordered by value; all need an unlocked bootloader and root unless stated.

1. **Firmware passthrough support (decisive).** Backport the OnePlus 15
   `wondertap`/passthrough host code to the SM8750 qcacld tree and ask the
   OnePlus 13 firmware to create a vdev of type `0x9`. A WMI error means the
   firmware lacks the mode and stock-firmware AWDL is blocked; success makes
   Mosey's own transport (and an OpenAWDL `Air` on `radiotap0`) plausible.
   Independent receiver required before any TX claim.
2. **Passive RX (milestone M1).** STA+monitor (`flags otherbss`) on 5745 MHz
   near a Mac with AirDrop open; look for addr3 `00:25:00:ff:94:73` and SNAP
   `aa aa 03 00 17 f2`. Validate with Owly's parser.
3. **Kernel gate confirmation (no firmware risk).** `NL80211_CMD_FRAME` with a
   cat. 127 frame on unassociated `wlan0` should fail with `ENOTCONN`; the same
   call with a Public (cat. 4) action frame should yield a TX-status event and
   be seen by a receiver, isolating the kernel as the only TX gate for action
   frames.
