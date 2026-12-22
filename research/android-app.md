# Android app foundations (Phase 7)

Status: code and host tests complete; the app has **not** run on a phone (the
operator runs hardware). Design, protocol, threat model, build results and the
exact hardware steps are below.

The app is a thin Kotlin UI (`android/app/`) over the existing Rust
components. It does not implement AWDL, AirDrop, mDNS or TLS in Kotlin. The
privileged work runs in `awdl-lab serve --stdio`, a child of the app started
through `su`, and the only channel is that child's stdin/stdout.

## Architecture

```
┌──────────────────────────────┐         ┌─────────────────────────────────┐
│ org.openawdl.app (app UID)   │         │ awdl-lab serve (root, child)    │
│                              │         │                                 │
│ MainActivity + Views         │  pipes  │ stdin  ── line-JSON protocol    │
│ BackendClient ───────────────┼────────>│ stdout ── replies/events        │
│ AppStateMachine              │         │ stderr ── human log (diagnostics)│
│ AirDropAdvertiser (BLE)      │         │                                 │
│ SAF copy in/out              │         │ session thread: monitor + TAP   │
└──────────────────────────────┘         │ awdl0, owly-awdl, pacer         │
                                         │ receiver/sender: awdl-airdrop   │
                                         └─────────────────────────────────┘
```

* The UI never runs as root and never opens a socket or Binder service.
* The backend is per-app-process, not a daemon: stdin EOF ends it, so there
  is no endpoint left behind.
* AWDL frames, the TAP, mDNS and AirDrop TLS stay in Rust. The Kotlin side
  only starts/stops, lists receivers, accepts/declines and draws progress.
* BLE wake-up runs in the app with the public `BluetoothLeAdvertiser` API.
  The class is `org.openawdl.bleadvertiser.AirDropAdvertiser` from the
  BLE advertiser app; its sources live in
  `android/shared/src/main/kotlin/` and both Gradle projects compile that one
  copy (no duplication).

### Module layout

| Path | What |
|---|---|
| `android/app/` | the Phase 7 app (`org.openawdl.app`), one launcher activity |
| `android/shared/src/main/kotlin/org/openawdl/bleadvertiser/` | UI-free BLE advertiser, shared with the BLE lab app |
| `android/ble-advertiser/` | Standalone BLE lab app; still builds from the shared sources |
| `crates/awdl-lab/src/serve/mod.rs` | protocol loop, lifecycle, command handling, event fan-out |
| `crates/awdl-lab/src/serve/protocol.rs` | line parser/validator, file-id confinement |
| `crates/awdl-lab/src/serve/device.rs` | Android Wi-Fi/`con_mode`/monitor/TAP session |
| `crates/awdl-lab/src/mdns.rs` | `browse_peers`, cancellable `advertise_until` |
| `crates/awdl-lab/src/monitor.rs` | `session_with_stop(o, flag, log)` (existing loop reused) |

Screens (plain programmatic Views, no AndroidX, no Compose dependency):
Compatibility, Discovery, Send, Receive, Progress, Diagnostics. They are
functional, not final visual design.

## IPC protocol

One JSON object per line, UTF-8, newline-terminated. The backend rejects a
line over 64 KiB (and drains it), malformed JSON, unknown commands, unknown
fields, wrong types and out-of-range values. Requests carry a numeric `id`;
**every** request is answered, with either `reply.ok=true` or an error code.

Requests (fixed set, no shell strings and no paths):

| `cmd` | Fields | Meaning |
|---|---|---|
| `compat_check` | — | root, kernel patch, `awdl_*` params, model, Bluetooth, warnings |
| `session_start` | `freq` 2400–7125 | Wi-Fi off, `con_mode=4`, monitor, TAP `awdl0`, node TX/data |
| `session_stop` | — | stop receiver + session, restore Wi-Fi and `con_mode=0` |
| `browse` | `seconds` 1–60 (default 8) | browse `_airdrop._tcp` on `awdl0` |
| `send` | `peer`, `file_ids[]` | gated: returns `send_not_available` (see below) |
| `receive_start` | — | TLS receiver on `[fe80::…%awdl0]:8770` + `_airdrop._tcp` advertisement |
| `answer` | `request_id`, `accept` | explicit Accept/Decline for one `/Ask` |
| `cancel` | `transfer_id` | decline a pending request, or stop the receive listener |
| `diagnostics` | — | counters, state, uptime, recent errors |

Pushed events: `state` (`starting`, `sharing`, `receiving`, `stopped`,
`stopped_receiving`), `discovered`, `request`, `progress`, `file`, `done`,
`error`, `urls`, plus `reply` for the request they answer.

Examples:

```json
{"id":2,"cmd":"session_start","freq":5745}
{"event":"state","state":"sharing","freq":5745,"ifname":"awdl0"}
{"event":"reply","id":2,"ok":true,"result":{"state":"sharing","freq":5745,"ifname":"awdl0"}}

{"event":"request","request_id":7,"peer":"[fe80::…%awdl0]:50123",
 "sender":"Mac","model":"MacBook","files":[{"name":"a.txt","bytes":57,"directory":false}],
 "offered":57,"sha256":"…","unverified":true}
{"id":9,"cmd":"answer","request_id":7,"accept":true}
{"event":"progress","transfer_id":7,"direction":"receive","received":57,"total":57}
{"event":"done","transfer_id":7,"ok":true,"paths":["a.txt"],
 "files":[{"name":"a.txt","bytes":57,"sha256":"…"}]}
```

`file_ids` are **not paths**: each is one component (no `/`, `\`, NUL,
control byte, leading dot, or `..`; at most 200 bytes) resolved beneath
`<app files>/send/`. The backend never accepts a path, so there is nothing
to traverse. Received paths are reported relative to `<app files>/receive/`.

Every output is serialized in one place and flushed. At startup `fd 1` is
duplicated for the protocol and then pointed at `fd 2`, so a stray
`println!` from any Rust component becomes a diagnostic line on stderr; it
cannot corrupt the JSON.

## Lifecycle

`session_start` (blocking, seconds):

1. read Android's country (`cmd wifi get-country-code`, cellular fallback);
2. `cmd wifi set-wifi-enabled disabled` (`svc wifi disable` fallback);
3. write `4` to `/sys/module/wlan/parameters/con_mode`;
4. `REQ_SET_REG` with the country, then wait up to 20 s for the monitor
   interface the driver creates;
5. `SET_WIPHY` to the requested channel (also creates the TX helper vdev on
   patch 0002), `ip link set up`, and check the AWDL TX carrier;
6. spawn the existing `monitor::session_with_stop` loop with
   `--netif` semantics: TAP `awdl0`, node action/data TX, pacing budget 8.

`receive_start` binds the AirDrop TLS receiver on the `awdl0` link-local
address and publishes `_airdrop._tcp` (port 8770, Owly's flags) in a second
thread. Stopping the receiver withdraws the records (goodbye), then the
session stops.

Stops happen on `session_stop`, stdin EOF (the app died), SIGTERM and
SIGINT. Each path joins the session thread (which closes the TAP and removes
its owned routes/rules) and restores `con_mode=0` and Android Wi-Fi. There is
no service, no boot receiver, and only the launcher activity is exported;
leaving the UI ends sharing, so nothing runs in the background.

## Files and consent

* **Send:** `ACTION_OPEN_DOCUMENT`; the app copies the selected document
  into `<files>/send/<safe name>` and sends only that one-component id. This
  build then returns `send_not_available` (below).
* **Receive:** `ACTION_OPEN_DOCUMENT_TREE` (persistable grant); the backend
  stages accepted uploads in `<files>/receive/`; after `done` the app copies
  each staged item into the chosen tree with `DocumentsContract` and deletes
  the copy. The app never opens a received file. If no folder was chosen yet,
  the files stay staged and the Receive screen's **Move staged files** button
  moves them later. Because the backend runs as root, it hands `send/`,
  `receive/` and each completed receive tree to the app's UID/GID (the owner
  of the app's files directory) so the UI can write the SAF copy and delete
  what it moved.
* **Consent:** every `/Ask` becomes one `request` event; nothing is accepted
  until the user taps Accept. The screen labels the sender name
  **UNVERIFIED** (Everyone mode has no Apple identity check), shows the
  offered file list, sizes and the `/Ask` SHA-256. Dropping the pending
  request or `cancel` declines it.

## Threat model: who can talk to the root backend

* **Only the app's own process.** The backend is a child of the app, so its
  stdin/stdout pipes are file descriptors the app owns. Another app has a
  different UID and cannot open `/proc/<pid>/fd/0` or `fd/1`; there is no
  listening socket, no abstract/UNIX socket, no TCP port and no Binder
  service. After the app exits, stdin EOF stops the session and the process
  exits, so an endpoint does not outlive the app.
* **The pipe is the capability, and `su` is the authorization.** `su`
  grants root to this app's UID once at spawn (the user/root manager sees the
  prompt). There is no protocol token to leak, because holding the pipe is
  the only way to send a command.
* **A compromised UI gains only the fixed command set.** It cannot run a
  shell command, cannot name a path, cannot choose an interface, cannot send
  to an arbitrary port and cannot read an arbitrary file. File ids stay under
  the app's own send directory; receive staging stays under its files
  directory; the peer must be an IPv6 literal; the frequency is bounded;
  request lines are bounded and schema-checked. The worst it can do is start
  and stop sharing, accept/decline and cancel transfers, and send files it
  already placed in its own send directory.
* **Root can always ptrace or replace the binary.** A process that already
  has root is outside this boundary. The backend assumes the binary was
  installed by the operator; a production build would ship it as a signed
  library extracted at install time.
* **Network peers are untrusted.** Any AirDrop sender can send `/Discover`
  and `/Ask`; only an explicit user Accept starts `/Upload`, the archive
  extraction rules and size limits come from `awdl-airdrop` (4 GiB default,
  clamped to free space, reserve 64 MiB), and received files are staged in
  the app sandbox and never executed or opened by the app. mDNS and BLE are
  unauthenticated by design; that is why sender names are shown unverified.
* **Denial of service is bounded.** Oversized lines are drained, output is
  one line per event, receiver progress is coalesced by `awdl-airdrop`
  (100 ms), and only 20 recent errors are kept for diagnostics.

## Send is gated in this build

Phase 6 established that Android-to-Mac AirDrop send is blocked: the Mac
opens no AirDrop TCP listener and publishes no `_airdrop._tcp` record on
`awdl0` until it hears an AirDrop BLE advertisement, which the backend does
not emit (BLE is the app's job). The command is parsed and its peer/file
inputs are validated, then it returns:

```json
{"event":"reply","id":5,"ok":false,"error":"send_not_available",
 "detail":"Android-to-Mac AirDrop send is blocked in this build: …"}
```

The sender implementation (`awdl-airdrop::sender`) is untouched and can be
called once the BLE wake-up plus Mac discovery path is proven.

## Build and test results

Host (macOS, 2026-12-09):

```sh
cargo fmt --all -- --check                 # pass
cargo clippy --all-targets -- -D warnings  # pass
cargo test                                 # pass: 134 awdl-lab (1 ignored), 12+4 awdl-airdrop, 13 nl80211, 11 probe
```

Rust Android cross build (NDK 28.2, API 30):

```sh
B=$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/bin
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$B/aarch64-linux-android30-clang \
CC_aarch64_linux_android=$B/aarch64-linux-android30-clang \
AR_aarch64_linux_android=$B/llvm-ar \
cargo build --release --target aarch64-linux-android -p awdl-lab -p awdl-airdrop
# pass (target/aarch64-linux-android/release/awdl-lab)
```

`cargo clippy --target aarch64-linux-android` currently fails on a
**pre-existing** `awdl-airdrop/src/receiver.rs:557` `u64::from` lint (Android
only); it is not introduced here. Host clippy is the required gate and passes.

Android app (JDK 17, SDK android-36, Gradle 8.13, offline):

```sh
cd android/app
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug testDebugUnitTest
# BUILD SUCCESSFUL; 17 unit tests (9 state machine, 8 protocol), 0 failures
```

The BLE lab app also still builds with the shared sources:

```sh
cd android/ble-advertiser
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug testDebugUnitTest
# BUILD SUCCESSFUL
```

Unit tests cover: protocol encoding for every command; event parsing
including malformed/oversized/unknown; request and done aggregation; replies
and error codes; state transitions (start/stop/receiving), explicit consent,
progress/failure/cancel, error bounding. Rust tests additionally cover:
unknown/malformed/oversized lines, every request answered, schema and range
rejection, path-shaped file ids rejected and confined, commands that need a
session, `send_not_available`, unknown request ids, failed start, and
**EOF stops the session**.

## Hardware steps

Prerequisites: Poco F3 (`SERIAL`) on the patched kernel, rooted `su` that
will grant the app, Wi-Fi connected, Mac reachable on the same AWDL channel
(default 5745 MHz). Never flash. All commands over USB adb with `-s`.

```sh
# 1. Host gates (already green in this branch)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test

# 2. Cross-build and install the backend
B=$HOME/Library/Android/sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/darwin-x86_64/bin
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$B/aarch64-linux-android30-clang \
CC_aarch64_linux_android=$B/aarch64-linux-android30-clang \
AR_aarch64_linux_android=$B/llvm-ar \
cargo build --release --target aarch64-linux-android -p awdl-lab
adb -s SERIAL push target/aarch64-linux-android/release/awdl-lab /data/local/tmp/awdl-lab
adb -s SERIAL shell chmod 755 /data/local/tmp/awdl-lab
adb -s SERIAL shell /data/local/tmp/awdl-lab status    # sanity, as root later

# 3. Install the app
cd android/app
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug
adb -s SERIAL install -r app/build/outputs/apk/debug/app-debug.apk
adb -s SERIAL logcat -c
adb -s SERIAL shell am start -n org.openawdl.app/.MainActivity
adb -s SERIAL logcat -s OpenAWDLBackend AirDropAdv awdl-lab
```

Then, in the app:

1. **Compatibility → Run compatibility check.** Expect `Root: yes`,
   `Kernel patch: yes`, the model, Bluetooth adapter yes, and the
   `awdl_*` parameters listed. If root/patch is NO, stop; the session cannot
   work on a stock kernel.
2. Grant the Bluetooth permission when asked (Android 12+).
3. **Discovery → 5745 MHz → Start sharing.** The root manager may prompt for
   the app; approve. Expect the phone's Wi-Fi to turn off and the backend
   log to show `Wi-Fi off, con_mode 4`, the monitor channel and the TAP. The
   app shows "Sharing"; the receiver starts automatically.
4. On the Mac open Finder → AirDrop ("Everyone for 10 minutes" is fine).
   The phone should appear as an AirDrop receiver (`_airdrop._tcp` is now
   advertised). Send a small file.
5. The phone switches to **Receive** and shows the request with
   **UNVERIFIED** sender name. Tap **Accept**. Watch **Progress**, then pick
   a save folder if none is set. Confirm the file appears in that folder and
   the SHA-256 matches:
   `shasum -a 256 <file>` on the Mac vs `adb shell sha256sum
   /sdcard/Download/<file>` (or the chosen folder).
6. **Stop sharing.** Expect Wi-Fi to come back and `con_mode` to return to 0:
   `adb shell su -c 'cat /sys/module/wlan/parameters/con_mode'` → 0;
   `adb shell cmd wifi status` → enabled; `adb shell ip link show awdl0` →
   no such device; `adb shell su -c '/data/local/tmp/awdl-lab netif-cleanup'`
   → removed 0.
7. **App death test.** Start sharing again, then
   `adb -s SERIAL shell am force-stop org.openawdl.app`. Within a few
   seconds the backend must see stdin EOF, stop the session and restore
   Wi-Fi/`con_mode`. Check the same three commands. If `awdl0` remains, the
   session thread did not get to close the TAP; collect dmesg and the app
   log.
8. **SIGTERM test:** `adb shell su -c 'pkill -TERM -f "awdl-lab serve"'` with
   sharing active; expect the same clean stop.
9. **Send screen:** select a file and a discovered receiver; **Send** must
   show `send_not_available` with the explanation, not crash.

If anything fails, collect: `adb logcat -d > app.log`, `adb shell su -c
'dmesg' > dmesg.log`, the app's Diagnostics screen, and the session's last
lines (the backend writes them to stderr, visible in logcat).

## Known gaps and next steps

* Hardware run is pending (never run on a device).
* Android-to-Mac send stays gated until the BLE wake-up plus Mac
  `_airdrop._tcp` discovery path is proven end-to-end.
* The binary path is a constant (`/data/local/tmp/awdl-lab`). A production
  app should ship a signed `jniLibs` binary and exec it from the app's
  native library directory, with an install-time hash check.
* `su` policy is the user's root manager; no app-side token is used because
  the pipe is the capability.
* Cancel during a receive stops the listener (the upstream receiver exposes
  one cancel signal). Re-open Receive to listen again.
* The session start blocks the protocol read loop for the several seconds
  the driver needs; the UI shows "starting" and disables sharing. A future
  version can run the platform steps in a task and stream intermediate
  `state` details.
* The receive path advertises `_airdrop._tcp` unconditionally while
  receiving; stopping sharing or receiving withdraws it. No contact hashes
  are advertised (Everyone mode only), matching the Phase 6 receiver.
* Only a 5 GHz AWDL channel is exposed in the UI (5745 default, 5775, 5180);
  the backend accepts any 2400–7125 MHz value, but the compatibility screen
  does not yet enumerate what the firmware accepts.
