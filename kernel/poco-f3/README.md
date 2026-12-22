# Poco F3 (alioth) kernel patches

Both patches apply to
[PixelOS-Devices/android_kernel_xiaomi_sm8250](https://github.com/PixelOS-Devices/android_kernel_xiaomi_sm8250)
at `2fbe35cee4e6`, the commit the device's PixelOS 17 kernel
(`4.19.325-cip135-st19-perf-g2fbe35cee4e6`) was built from. They are not
signed off (see also [Licence](#licence)); add `Signed-off-by`
(`git commit -s`) before sending them anywhere.

## 0001: action TX from an unassociated station

`0001-cfg80211-allow-unassociated-AWDL-action-frame-TX.patch` adds
`CONFIG_CFG80211_AWDL_MGMT_TX` (default n). With it set,
`cfg80211_mlme_mgmt_tx()` lets one frame shape skip the association and
BSSID checks: action category 127, OUI `00:17:f2`, AWDL type 8, BSSID
`00:25:00:ff:94:73`. The TX-stype check and the own-source-address check still
apply. For this patch qcacld needs no change: HDD hands the frame to its P2P
off-channel TX path, which remains on channel first if needed.

## 0002: TX in global monitor mode (RX and TX together)

`0002-qcacld-action-frame-TX-in-global-monitor-mode-via-a-.patch` adds
`CONFIG_QCACLD_AWDL_MON_TX` (default off; `build.sh` enables it). On
set-channel the monitor path creates a firmware-only helper STA vdev and a
self peer on the monitor channel. Raw radiotap + 802.11 frames written to the
monitor interface (AF_PACKET) are queued (bounded) and sent with
`WMI_MGMT_TX_SEND`; completions are matched by a private descriptor-id range.
The helper is torn down before every channel change and before the monitor
vdev is destroyed.

- **The helper is not started by default.** QCA6390 answers
  `WMI_VDEV_START` for a second vdev beside the monitor with status
  `0xffffffff` (11a and 11ax HE20 alike), so `awdl_start_variant=2` skips the
  start and the frames carry the channel in `WMI_MGMT_TX_SEND`.
- **Data frames** are opt-in and use the tx-params TLV with `frame_type=1`;
  action frames are the default.
- **MAC alias:** the helper MAC is the monitor MAC with `0x02` set in byte 0
  and bit 0 of byte 5 flipped, then byte 4 XOR `awdl_vdev_mac_xor`. The
  firmware hides frames addressed to a MAC its vdev owns from the monitor
  ring; the alias (default 1) avoids that.
- **Regulatory:** the channel's state is re-checked on every send; disabled,
  passive or DFS channels stop TX (`reg_blocked` counter).

Module parameters:

| Parameter | Default | Meaning |
|---|---|---|
| `awdl_start_variant` | `2` | `2` no `WMI_VDEV_START`; `0` start as 11a; `1` as 11ax HE20 |
| `awdl_vdev_mac_xor` | `1` | XOR applied to byte 4 of the helper MAC (0: same address) |

## Build and boot

```sh
kernel/poco-f3/build.sh SERIAL      # Docker + adb; ~9 min on an M-series Mac
adb -s SERIAL reboot bootloader
fastboot -s SERIAL boot kernel/poco-f3/out/boot-awdl.img   # one boot, nothing flashed
```

`build.sh` builds in Docker (`Dockerfile`: Debian trixie, clang/LLD 19) in a
volume named `poco-kernel`, because the kernel tree needs a case-sensitive
filesystem. It uses the device's own `/proc/config.gz` plus the two options,
keeps the release string with `.scmversion`, and repacks the device's current
boot image with Magisk's `magiskboot` (only the kernel changes).
`/proc/version` then reads `openawdl@awdl-lab` and
`Debian clang version 19.1.7`. `BUILD_ONLY=1` compiles from the saved config
without the device.

Known differences on the patched boot:

- The vendor `rmnet_perf`/`rmnet_shs` modules do not load (`disagrees about
  version of symbol module_layout`: a different compiler changes the CRCs).
  Mobile data loses those offloads; Wi-Fi is unaffected.
- `olddefconfig` adds a few options the device config lacks (for example
  `ARM64_ERRATUM_1286807`, `DISABLE_TRACE_PRINTK`) and changes the toolchain
  version symbols.
- `/proc/config.gz` does not list the new options, although the build config
  and `mlme.o` (`cfg80211_is_awdl_action`) have it. Not investigated.

A normal reboot returns to the stock kernel. Backups of `boot_a`,
`vendor_boot_a` and `dtbo_a` taken before the first boot are outside the repo,
in a private backup directory (SHA-256 in
`research/poco-f3.md`).

## Debug patches

`debug/0002-DEBUG-ONLY-...patch` adds rate-limited `openawdl:` kernel log
lines at three points of qcacld's management RX path. Build with
`AWDL_DEBUG=1 kernel/poco-f3/build.sh SERIAL`; it writes
`out/boot-awdl-debug.img`. Don't keep it on a device. `debug/0003` (debug
only) sets the promiscuous flag on the remain-on-channel scan; the firmware
ignores it.

## Result (2026-12-09)

With `0002` and the helper never started: management frames complete
(1448/1448 in 60 s, 0 outstanding), data frames complete when opted in, the
Mac's AWDL stack posts the Poco as a peer, and monitor RX and TX coexist. The
firmware did not ACK unicast to the node at that point; using the monitor
vdev's own MAC later fixed that.
Status by capability: [research/capability-matrix.md](../../research/capability-matrix.md);
narrative: `research/poco-f3.md`.

## Licence

The patches are distributed under GPL-2.0, like the kernel they modify; the
text is in [`../LICENSE.GPL-2.0`](../LICENSE.GPL-2.0). The new qcacld source
files that patch `0002` adds are marked `SPDX-License-Identifier: ISC`, a
permissive, GPL-compatible licence used by the surrounding Qualcomm driver.
