# OpenAWDL

### We got an Android phone to AirDrop with a Mac. Both ways. 🤯

No cloud. No shared Wi-Fi network. The Mac shows its normal AirDrop prompt,
you click Accept, and the file lands in Downloads, sent by a **Poco F3**.

AirDrop runs on **AWDL**, Apple's private Wi-Fi protocol. Google has its own
closed-source way in, on selected phones. The Poco F3 isn't one of them, so we
patched its kernel, taught its Wi-Fi chip to join in, and built the rest in
Rust on top of the excellent [Owly](https://github.com/t4t5/owly). It's all
open source.

| | |
|---|---|
| 📤 **Android → Mac** | ✅ 73 bytes to 10 MiB, every delivered file SHA-256 identical |
| 📥 **Mac → Android** | ✅ Sent straight from Finder's AirDrop window (one small file so far) |
| 🌐 **Real networking over AWDL** | ✅ IPv6, TCP and mDNS, up to ~13 Mbit/s |
| 📱 **iPhone** | 🧪 Not tested yet |
| 🔓 **Without root** | ❌ Not yet |

> [!WARNING]
> **This is experimental research, not an app you can install.** Today it needs
> a rooted Poco F3, a patched kernel and a terminal. There's no APK or kernel
> image to download. Read the [known limitations](#known-limitations) first.

**Think this should work on every Android phone? ⭐ Star the repo and follow
along.**

## How we pulled it off

1. **Wake the Mac.** The phone sends the same kind of Bluetooth signal AirDrop
   uses, and the Mac switches on its AirDrop receiver.
2. **Speak Apple's secret Wi-Fi.** Our [kernel patches](kernel/poco-f3/) make
   the Poco F3's Qualcomm chip send and receive AWDL frames at the same time.
   The Mac sees the phone as just another AWDL device.
3. **Build a real network on it.** The phone gets an `awdl0` interface with
   IPv6, so ordinary TCP connections just work.
4. **AirDrop.** The phone finds the Mac, asks to send, the Mac's user clicks
   Accept, and the file goes across. Declining works too.

An early attempt [crashed the phone's kernel](research/evidence/pocof3-ibss-join-panic-2026-12-09.txt).
We kept the receipts: every claim here is tracked in the
[capability matrix](research/capability-matrix.md), failures included.

## Plot twist: the OnePlus 13 already has half of this

We started with a stock OnePlus 13 and found Google's own AWDL software,
"Mosey", already on the phone. **It just can't reach the radio.** The Wi-Fi
driver is missing the piece it needs, which we found built only for the
OnePlus 15.

The full teardown is in [driver.md](research/driver.md).

## Want to help?

- **Have an iPhone, or another rooted Qualcomm phone?** Those are the big
  unknowns.
- **Know kernels, Wi-Fi drivers or Rust?** Start with the
  [capability matrix](research/capability-matrix.md) and
  [CONTRIBUTING.md](CONTRIBUTING.md).
- **Just think it's cool?** A star helps other people find it. ⭐

## Known limitations

- **Root and a patched kernel are required.** Only the Poco F3 (alioth) has
  patches, and only one fixed Wi-Fi channel is used at a time.
- **The root backend's launch path is not secure.** The Android app starts it
  from `/data/local/tmp/awdl-lab`, and Android state is kept in
  `/data/local/tmp/openawdl`. Anything with ADB shell access can change files
  there, so use a dedicated test phone only.
- **The Android app (`android/app`) has never run on a phone**, and sending is
  switched off in it. The verified transfers used the command-line tools.
- **The hardened receiver has only been tested on a host computer.** The
  successful receive from a Mac was made before the hardening.
- **A dependency has an open advisory:** `crypto-bigint` 0.5.5
  ([RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387),
  timing variability), pulled in through Owly. Its impact here has not been
  assessed.
- No independent third radio has confirmed the over-the-air results; they come
  from the phone's and the Mac's own logs.

# For developers

## awdl-probe

A read-only probe of the Wi-Fi capabilities AWDL depends on. It never changes
device state and never transmits.

```sh
# From a host with adb (one device attached, or pass --serial):
cargo run -p awdl-probe -- report
cargo run -p awdl-probe -- --json report > report.json

# On the device itself (adds the nl80211 wiphy dump where permitted).
# Pushes a temporary binary to /data/local/tmp and removes it afterwards.
ANDROID_NDK_HOME=/path/to/ndk tools/device-probe/run.sh SERIAL report
```

Commands: `device-info`, `interfaces`, `driver-info`, `firmware-info`,
`android`, `capabilities`, `report`. Each fact is reported as a value,
absent, permission denied, utility unavailable or failed — a refused read is
never reported as missing hardware.

## awdl-lab

Opt-in **active** experiments for rooted Linux/Android devices. It creates
interfaces, sets the monitor channel, runs an owly-awdl node on a monitor
interface (`mon-session`, optional `--tx` and `--data`) and reports what the
driver and firmware did. It changes device state (and on the Poco F3 the IBSS
path crashed the kernel); use it only with the device owner's approval, over
USB adb, and restore the device afterwards.

```sh
ANDROID_NDK_HOME=/path/to/ndk tools/lab/run.sh SERIAL status
ANDROID_NDK_HOME=/path/to/ndk tools/lab/run.sh SERIAL sta-up --ifname awdl0
ANDROID_NDK_HOME=/path/to/ndk tools/lab/run.sh SERIAL send-psf --ifname awdl0 --freq 5745 --seconds 10
ANDROID_NDK_HOME=/path/to/ndk tools/lab/run.sh SERIAL teardown --ifname awdl0
```

For global monitor mode, `tools/lab/monitor.sh SERIAL FREQ SECONDS MODE` runs
a capture, an RX-only node, a transmitting node (`node-tx`), or one that also
sends data frames (`node-tx-data`). Sending needs the patched kernel.
`ibss-up` panics the Poco F3's kernel; do not use it there. The nl80211 code
both tools share is in `crates/awdl-nl80211`.

With `NETIF=1`, `node-tx-data` also creates the TAP link `awdl0` (IPv6
link-local, routes and rules owned and removed on exit; `awdl-lab
netif-cleanup` sweeps leftovers after a crash). On that link, `awdl-lab
mdns-advertise`/`mdns-browse` speak DNS-SD (`--airdrop` publishes an
`_airdrop._tcp` receiver), `awdl-lab tcp-bench` and `tools/lab/bench.sh`
measure TCP, and `crates/awdl-airdrop` (`awdl-airdrop receive|send`) is the
AirDrop CLI on Owly's MIT `owly-airdrop` core; it never accepts a transfer
without an explicit answer. On the Mac, `tools/macos/awdl-mdns.c` browses
and registers over AWDL, and TCP sockets must be bound to `awdl0`
(`nc -6 -b awdl0`).

## Building and checking

Toolchain is pinned in `rust-toolchain.toml` (Rust 1.94.1, with the
`aarch64-linux-android` target).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --target aarch64-linux-android -- -D warnings
cargo test --workspace
```

## Scope and safety

Only owned devices. `awdl-probe` is read-only; `awdl-lab` makes temporary,
reversible changes and is run only with the owner's approval. No bootloader,
kernel, firmware or SELinux changes are made without the device owner's
explicit approval; no proprietary binaries, firmware or raw captures are
committed. Kernel images are booted with `fastboot boot`, never flashed.

## Licence

- Everything outside `kernel/` is [MIT](LICENSE), except the Gradle wrapper
  files (Apache-2.0).
- The kernel patches in `kernel/` are GPL-2.0, like the kernel they modify
  ([text](kernel/LICENSE.GPL-2.0)). New driver files added by patch `0002`
  carry an ISC notice; see [`kernel/poco-f3/`](kernel/poco-f3/README.md#licence).

The AWDL and AirDrop protocol code comes from
[Owly](https://github.com/t4t5/owly) (MIT). GPL-licensed references (OWL,
OpenDrop) are read, never copied.

OpenAWDL is an independent project, not affiliated with or endorsed by Apple,
Google, OnePlus or Xiaomi. AirDrop is a trademark of Apple Inc.

## Star History

<a href="https://www.star-history.com/#quanliew28/OpenAWDL&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=quanliew28/OpenAWDL&type=Date&theme=dark">
    <img alt="Star history chart for quanliew28/OpenAWDL" src="https://api.star-history.com/svg?repos=quanliew28/OpenAWDL&type=Date">
  </picture>
</a>
