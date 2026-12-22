# Target hardware: OnePlus 13 (reconnaissance, 2026-12-09)

All values below come from one device, read as the ADB `shell` user (uid
2000) with no modification. The machine-readable report is
[`evidence/op13-cph2653-17.0.1.202-2026-12-09.json`](evidence/op13-cph2653-17.0.1.202-2026-12-09.json),
produced by `tools/device-probe/run.sh SERIAL --json report`.

## Device

| Item | Value | Source |
|---|---|---|
| Model / codename | CPH2653 / OP5D55L1 | `ro.product.model`, `ro.product.device` |
| SoC | QTI SM8750, platform `sun` | `ro.soc.model`, `ro.board.platform` |
| OS | OxygenOS **17.0.1** (`CPH2653_17.0.1.202(EX01)`), Android **17**, SDK 37 | `ro.build.*` |
| Build | `OnePlus/CPH2653/OP5D55L1:17/CP2A.260605.016/V.R4T3.3c2f68a-1536804-1545cf6:user/release-keys` | `ro.build.fingerprint` |
| Security patch | 2026-11-01 | `ro.build.version.security_patch` |
| Kernel | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` (GKI) | `uname -r` |
| Boot state | bootloader **locked**, verified boot **green**, `user` build, not debuggable | `ro.boot.*`, `ro.build.type` |
| Root | none (`su` absent, uid 2000) | `id -u`, `command -v su` |

The project brief assumed OxygenOS 16; the device runs 17. Community findings
made on OxygenOS 16 must be re-checked (see [driver.md](driver.md)).

## WLAN

| Item | Value | Notes |
|---|---|---|
| Host driver module | `qca_cld3_peach_v2` (qcacld-3.0), version string `5.2.1.119O` | `/proc/modules`; version from the module image (strings) |
| Module file | `/vendor_dlkm/lib/modules/qca_cld3_peach_v2.ko`, not stripped | `kiwi_v2` and `peach` variants also shipped |
| Platform driver | `cnss2` over PCIe (`cnss_pci`, `b0000000.qcom,cnss-peach`) | sysfs |
| Wireless netdevs | `wlan0`, `p2p0`, `wifi-aware0` (all `cnss_pci`) | sysfs |
| Wiphys | `phy0` | `/sys/class/ieee80211` |
| `mac80211` | loaded, unused (refcount 0) | `/proc/modules` |
| Module parameters | `con_mode` etc. exist; all **permission denied** | `/sys/module/qca_cld3_peach_v2/parameters` |
| Firmware images | `/vendor/firmware/wlan`: **permission denied**; firmware revision unknown | |
| Board data | `/odm/etc/wifi/peach/bdwlan.*`, `regdb.bin`; `bin_version` 25 | world-readable |
| nl80211 | generic-netlink socket **permission denied** for `shell` (SELinux) | probe `--local` |
| Utilities | no `iw`, `iwpriv`, `tcpdump` on the device | |

### Driver configuration (INI)

Four `WCNSS_qcom_cfg.ini` files are readable. Which one the driver loads
cannot be confirmed without root (the `fwpath` parameter and kernel log are
unreadable). The OEM overlay `/odm/vendor/etc/wifi/WCNSS_qcom_cfg.ini` differs
from the vendor copies in the keys that matter here:

| Key | `/odm/vendor/...` | `/vendor/etc/wifi/peach_v2/...` |
|---|---|---|
| `monitor_mode_concurrency` | 1 | unset (driver default) |
| `local_packet_capture` | 0 | unset |
| `gNumVdevs` | 5 | 5 |
| `gEnableTDLSOffChannel` | 1 | 1 |
| `dp_direct_link_enable` | unset | 1 |

## Android integration

| Item | Value |
|---|---|
| Features | `wifi`, `wifi.direct`, `wifi.passpoint` declared; **`wifi.aware` and `wifi.rtt` not declared** (although a `wifi-aware0` netdev exists) |
| Binder services | `wifi`, `wifip2p`, `nearby` registered; `wifiaware`, `wifirtt` absent |
| Mosey app | `com.google.android.mosey` 1.0.1019059359, installed and enabled (updated copy in `/data/app`) |
| Mosey daemon | `/system_ext/bin/mosey_server` present; init service `mosey_server` declared `disabled oneshot` with `NET_ADMIN NET_RAW`; **never started**; `IMoseyService/default` not registered |
| Mosey FFI | `/system_ext/lib64/libmosey_daemon_ffi.so` (sha256 `ec8f58c6…`) |

What the Mosey stack expects from the driver, and why it cannot work on this
build, is in [driver.md](driver.md).
