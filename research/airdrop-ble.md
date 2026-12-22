# AirDrop BLE wake-up (Phase 7)

Status: research + `android/ble-advertiser/` implemented and built (debug APK,
19 JVM unit tests). **Written before any hardware run**;
the procedure is in §6. The goal is to make a Mac in AirDrop
"Everyone" mode open its AWDL AirDrop listener by advertising the Apple
AirDrop BLE trigger from the Poco F3 during an explicit session.

Short version: a receiver in Everyone mode activates AWDL and its AirDrop
server on *any* AirDrop BLE advertisement, with no Apple ID, no contact hash,
no GATT connection and no Apple-signed certificate. The advertisement is small
enough for legacy BLE advertising (24 bytes of AD, 27 with connectable flags,
against a 31-byte limit). We emit it anonymously (four zero hashes), at
100 ms, for the length of the session. The open question is not the bytes but
whether this particular Android 17 / QCA6390 Bluetooth stack puts them on the
air while Wi-Fi is in global monitor mode; that is the first hardware check.

## 1. OpenDrop: it has no BLE trigger (correcting the brief)

The brief expected `opendrop/client.py` / `ble.py` to define the advertisement.
At the current OpenDrop commit there is **no BLE code at all**:

- Repository tree at `11fe7ba7861093b302bc0637e8cb10adf2d29337`
  (2026-08-17, README-only since 2021): files are
  `opendrop/{__init__,__main__,cli,client,config,server,util}.py`, no `ble.py`
  and no Bluetooth import.
  <https://github.com/seemoo-lab/opendrop/tree/11fe7ba7861093b302bc0637e8cb10adf2d29337/opendrop>
- `README.md:95` lists "*Triggering macOS/iOS receivers via Bluetooth Low
  Energy*" as an unimplemented limitation: Apple devices start AWDL and the
  AirDrop server only after the BLE advertisement, so OpenDrop "may not be
  discovered even if they are discoverable by *everyone*."
  <https://github.com/seemoo-lab/opendrop/blob/11fe7ba7861093b302bc0637e8cb10adf2d29337/README.md#L95>
- What OpenDrop does do in Everyone mode: a self-signed certificate and no
  `SenderRecordData` (`opendrop/config.py`, `client.py`), which Apple treats as
  an unauthenticated but valid Everyone-mode sender. It sends **no** BLE
  values because it sends no BLE frame.

So the zeros convention is not from OpenDrop; it is defined by Owly's
specification and observed in Apple's own adverts (§2, §3). Our implementation
follows Owly.

## 2. Owly: the exact advertisement

Owly (`t4t5/owly`, MIT) is the same repository and commit this project already
pins for `owly-awdl` (`b611c3024924cf9fa20a048dfeaaafd3ce1e39c2`). It has both
the normative description and a working encoder:

- `docs/SPEC.md:81-102`, requirements BLE-1 to BLE-5.
- `crates/owly-airdrop/src/proto/ble.rs:6-19` (constants),
  `:46-57` (struct), `:59-67` (anonymous), `:69-81` (encoder).
- `crates/owly-cli/src/bluez.rs:64-88` (BlueZ mapping: connectable
  "peripheral", 100 ms min/max, manufacturer data keyed by 0x004C).
- A standalone reference: `crates/omdrop-owl/omdrop-awdl/ble-airdrop-adv.py`
  (same repo, not part of the `owly-*` crates) documents the measured shapes
  and the 1.13 s wake in its docstring, lines 4-24.

### 2.1 AD structure and TLV

Apple manufacturer-specific data, company ID `0x004C` (Bluetooth SIG Apple),
little-endian on air as `4C 00`, carrying one Apple Continuity TLV:

```
AD structure (legacy advertising):
  17 FF 4C 00 05 12 40 <tag:3> 00 00 00 00 03 <hash:8> 00
  |  |  |     |  |  |  |                      |
  |  |  |     |  |  |  +-- 18-byte AirDrop payload starts
  |  |  |     |  +--+-- TLV type 0x05, length 0x12
  |  |  +-----+-- company ID 0x004C (little-endian)
  |  +-- AD type 0xFF (manufacturer specific)
  +-- AD length 0x17 = 23 (type + company + 20-byte value)
```

Length: 24 bytes total AD structure. Android adds the Flags AD (3 bytes) when
the advertisement is connectable, so at most 27 bytes: still inside the legacy
31-byte limit. This is why legacy advertising is sufficient and why we do not
need extended advertising (`setLegacyMode(true)`).

### 2.2 Version 3 payload (current Apple devices)

Manufacturer-data **value** (the bytes after `4C 00`), 20 bytes:

| Value offset | Size | Field | Ours |
|---|---|---|---|
| 0 | 1 | TLV type | `0x05` |
| 1 | 1 | TLV length | `0x12` (18) |
| 2 | 1 | reserved | `0x40` |
| 3 | 3 | tag | random per session |
| 6 | 4 | reserved | `00 00 00 00` |
| 10 | 1 | version | `0x03` |
| 11 | 8 | contact hashes | four 2-byte values, **all zero** |
| 19 | 1 | reserved | `0x00` |

Example with tag `01 02 03`:

```
05 12 40 01 02 03 00 00 00 00 03 00 00 00 00 00 00 00 00 00
```

Version 1 is the same 18-byte payload with offsets 0-7 all zero and `0x01` at
payload offset 8 (value offset 10), then the same four hashes and trailing
zero:

```
05 12 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00
```

The four hashes are the first two bytes (most significant 16 bits) of
SHA-256 of the sender's Apple ID, phone number or email addresses. Slot order
is not fixed; Apple rotates which identifiers occupy the slots. A sender with
no Apple identity sends all zeros, which means "no contact match" and wakes
Everyone-mode receivers; it can never match a contact in Contacts Only mode
(Owly BLE-3; `ble.rs:59-67`; Celosia & Cunche 2020 Fig. 3 and §8). **Our app
never computes or transmits a hash from any identifier.** The tag is three
random bytes from `SecureRandom`; with version 1 the tag bytes are ignored and
remain zero.

### 2.3 Timing and shape

- Interval: 100 ms. Owly `BLE-5` and `INTERVAL_MS` (`ble.rs:18-19`); the
  2019 USENIX paper notes the Bluetooth minimum for non-connectable
  undirected advertising is 100 ms and that Apple's firmware usually enforces
  it (§4.3).
- Connectable: **conflicting evidence, so ours is switchable.**
  - USENIX Security 2019 §4.1 inspected Apple's AirDrop frames and states
    they are broadcast as *non-connectable undirected advertising*
    (`ADV_NONCONN_IND`).
  - Owly's 2026 spec/BlueZ code says a sender SHOULD use a connectable
    advertisement "as Apple's own adverts are" (`SPEC.md:102`,
    `bluez.rs:64-68`), and its 2025 measurement script defaults to
    connectable (`ble-airdrop-adv.py:200-201`).
  - The `apple-ble` Rust crate advertises the older v1 shape as
    `Type::Broadcast` at 100-200 ms.
  Both are receivable by a scanner and the AirDrop wake does not require a
  connection, so either should be heard. Our default is non-connectable
  (matching the published Apple observation and the task's Android hint); the
  operator can flip it with `--ez connectable true` for an A/B test (§6F).
- Address type: Apple used a **random non-resolvable** address for AirDrop,
  unchanged until Bluetooth was toggled (Celosia & Cunche 2020 §3.2.2). This
  matters for tracking, not for the wake: the receiver matches the TLV, not
  the address. Android's public API cannot choose the address type;
  `AdvertisingSetParameters.Builder.setOwnAddressType` is `@SystemApi` and
  needs `BLUETOOTH_PRIVILEGED` (AOSP
  `framework/java/android/bluetooth/le/AdvertisingSetParameters.java:547-565`).
  We use the adapter default and log the actual TX power from the callback.

## 3. What the Mac does with it

### 3.1 Wake condition

- Everyone mode: any AirDrop BLE advertisement activates AWDL, no hash match
  needed — "Devices in everyone mode will enable AWDL immediately after
  receiving any AirDrop BLE advertisement" (USENIX Security 2019 §4). Owly
  BLE-3 says the same for zero hashes.
- Contacts Only: the receiver compares the four hashes with its address book;
  zero hashes match nothing, so our advert cannot wake or reach it. We do not
  bypass Contacts Only and do not impersonate a contact.
- No GATT exchange is needed: the wake is advertisement-only. The 2019 paper
  activated iOS devices from a BBC micro:bit injecting adverts; Owly's
  BlueZ advertiser only registers an advertisement.

### 3.2 Latency

- USENIX 2019 §4.4 measured the first AWDL action frame about 1 s after the
  advert for a receiver with ~100 contacts (median ~10 s with only 10
  contacts, because the scan/hash work dominates in Contacts Only).
- Owly measured a Mac with Finder > AirDrop open: no `_airdrop._tcp` in its
  MIFs for 4 min 35 s, then it published **1.13 s** after the BLE advert
  appeared (`ble-airdrop-adv.py:4-8`).
- Apple scans periodically; the 2019 analysis assumes a 30 ms scan window
  every 300 ms. A 100 ms advert interval therefore gives several chances per
  second. Expect the listener within a few seconds once the advert is on air.

### 3.3 How long the listener stays after the advert stops

There is no Apple-published timeout, and we have no measurement. The
third-party evidence points to roughly a minute of idleness:

- OmDrop, a BlueZ AirDrop implementation, reports that a Mac "stopped
  answering this computer about a minute after first seeing it" until AirDrop
  was reset, and that its fix was to *keep the Bluetooth wake up from the
  first knock through the transfer*
  (<https://github.com/netmojo-systems/omdrop-plugin/releases>, v0.19.0 notes;
  the same README says a send that waits broadcasts the advert "for as long as
  it waits", README:127-131).
- A user report on macOS: AWDL goes silent about a minute after AirDrop
  activity stops (<https://forums.theregister.com/post/reply/5167344>,
  2025-10-23).
- The AWDL link layer drops a silent peer after 5 s (Owly `AWDL-17`), which is
  a different timer from the AirDrop listener.

Consequence: keep advertising for the whole session, not just the first
second. Our default lab session is 60 s; use 300 s for a real `/Discover` +
`/Ask` + `/Upload` run (`--ei seconds 300`). The operator should measure the
linger time as part of the hardware run (§6E).

### 3.4 mDNS and listener are not the same gate

A Mac with no Finder AirDrop window open may publish no `_airdrop._tcp`
record over mDNS while still listening on TCP 8770 (OmDrop README:123). So
after the wake, check **both** `lsof` for the listener and an `_airdrop._tcp`
browse; a missing mDNS record alone is not proof that the wake failed. Phase 6
saw neither, which is why the BLE trigger is the missing piece (evidence:
`research/evidence/pocof3-phase6-airdrop-mdns-2026-12-09.md:63-69`).

### 3.5 Does the Mac validate a sender record before listening?

No evidence that it does. In Everyone mode the 2019 paper says AWDL activates
on the advert; record/hash validation belongs to Contacts Only. The TLS
`/Discover` can be unauthenticated: Apple "will establish an unauthenticated
connection with devices that use a self-signed certificate and provide no
record data" (USENIX 2019 §4.1). Our `awdl-airdrop` sender already does this.
Caveat: this was proven on older macOS; current macOS could add a gate, so the
hardware run should record whether the listener appears before `/Discover` is
attempted.

## 4. Android API notes (API 37 device, compile/target 36)

Device: Poco F3 (`alioth`, SM8250, qcacld-3.0/QCA6390) runs a custom Android
17 ROM, SDK 37 (`research/poco-f3.md:8-12`), so the Android 12+ permission
model applies. The project uses `compileSdk = 36`, `targetSdk = 36`,
`minSdk = 26` (SDK 36 platform and build-tools 36.0.0 are installed).

- **Advertiser.** `BluetoothAdapter.getBluetoothLeAdvertiser()`; one
  `AdvertisingSet` via `startAdvertisingSet(...)`. The class documents "up to
  31 bytes of advertisement data" for legacy advertising.
  <https://developer.android.com/reference/android/bluetooth/le/BluetoothLeAdvertiser>
- **Parameters.** `AdvertisingSetParameters.Builder`
  `setLegacyMode(true)`, `setConnectable(false)` (or true),
  `setScannable(connectable)`, `setInterval(INTERVAL_LOW)`,
  `setTxPowerLevel(TX_POWER_HIGH)`. AOSP rejects legacy non-directed
  advertising that is connectable but not scannable, so the connectable A/B
  uses `ADV_IND` while the default uses `ADV_NONCONN_IND`.
  `INTERVAL_LOW` is 160 in 0.625 ms units =
  100 ms (AOSP `AdvertisingSetParameters.java:56-66`; docs).
  `setLegacyMode` makes a 4.x-spec legacy advertisement, which is all this
  24-byte payload needs. TX power is reported in `onAdvertisingSetStarted`.
- **Manufacturer data.** `AdvertiseData.Builder.addManufacturerData(0x004C,
  value)`, with `setIncludeDeviceName(false)` and
  `setIncludeTxPowerLevel(false)` to stay inside 31 bytes. Android inserts the
  company ID and the AD header; the value we pass is the 20-byte TLV above.
  The framework has **no company-ID allowlist**: AOSP
  `AdvertiseData.java:323-344` rejects only a negative manufacturer ID or null
  data, so Apple's ID 0x004C is accepted. (A vendor Bluetooth stack could
  still behave differently; this is what the hardware test checks.)
- **Permissions (Android 12+, API 31+).** `BLUETOOTH_ADVERTISE` and
  `BLUETOOTH_CONNECT` are runtime permissions; `BLUETOOTH` and
  `BLUETOOTH_ADMIN` are declared with `maxSdkVersion="30"` for older devices.
  No location permission: the app never scans and asserts no location use.
  <https://developer.android.com/develop/connectivity/bluetooth/bt-permissions>
  The activity requests the two runtime permissions and only starts after they
  are granted.
- **Failure codes.** `AdvertisingSetCallback`:
  1 data too large, 2 too many advertisers, 3 already started, 4 internal
  error, 5 feature unsupported. The app logs `ADV start failed <code>` for
  these (and negative codes for local conditions such as Bluetooth off).
  <https://developer.android.com/reference/android/bluetooth/le/AdvertisingSetCallback>
- **Lifecycle.** Advertising runs only while the process lives; the activity is
  exported (`android:exported="true"`, `singleTop`, launcher intent) and there
  is no service, receiver, or boot hook. Stop, timeout, `onDestroy`, and a
  platform stop all end in `STOPPED`; the advertiser is not restarted in the
  background. The activity stays in the foreground, so Android's background
  execution limits do not apply.
- **Address type.** Not selectable without the system API/permission above;
  the controller chooses. Fine for this protocol.
- **Wi-Fi/BT coexistence.** The Poco F3's Wi-Fi is qcacld/QCA6390; Bluetooth is
  a separate function on the same combo with shared antenna/front end and
  firmware coexistence arbitration. Global monitor mode (`con_mode 4`) is a
  Wi-Fi MAC/PHY configuration and should not logically disable BT, and BLE
  adverts are very short at 100 ms, so coexistence should leave them airtime.
  But qcacld monitor mode has produced driver-level surprises in this project
  (idle-shutdown races, restart failures), so this is a **hardware question**:
  test the advert alone first, then with `awdl0` in monitor mode (§6C/§6D).
  If the Mac wakes alone but not with the monitor session, suspect coexistence
  or the BT firmware rather than the payload.

## 5. Implementation

```
android/ble-advertiser/
  app/src/main/kotlin/org/openawdl/bleadvertiser/
    AirDropPayload.kt        # pure Kotlin: exact 20-byte value, v1/v3
    AdvSession.kt            # pure Kotlin lifecycle state machine
    AirDropAdvertiser.kt     # Android BluetoothLeAdvertiser, UI-free
    ShareSessionActivity.kt  # exported lab entry point, permissions, UI
  app/src/test/kotlin/...    # 8 payload + 11 lifecycle tests
```

- `AirDropPayload.anonymous(tag, version)` returns the 20-byte manufacturer
  value; it requires a 3-byte tag and accepts only version 1 or 3. All four
  hashes stay zero; no hashing code exists.
- `AdvSession` states: `IDLE -> STARTING -> ADVERTISING -> STOPPED`;
  `failed(code)` and `timedOut()` also end in `STOPPED`. Double start while
  starting/advertising is rejected; a stopped session may start again as a new
  session.
- `AirDropAdvertiser` builds legacy parameters and manufacturer data, owns a
  main-thread `Handler` for the timeout, and logs:
  `ADV start ok ...`, `ADV start failed <code> (...)`,
  `ADV stopped <reason>`, plus a diagnostic `ADV start requested ...` line.
  A stop while the platform is still starting the set is remembered and the
  set is stopped in `onAdvertisingSetStarted`.
- `ShareSessionActivity` parses `seconds` (1-3600, default 60),
  `connectable` (default false) and `version` (1 or 3, default 3), requests
  the runtime permissions, shows state, and has Stop/Start buttons. Stop,
  timeout, `onDestroy`, and failure all stop advertising.

Build/test (offline, JDK 17, cached Gradle 8.13):

```sh
cd android/ble-advertiser
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug testDebugUnitTest
```

Result: `BUILD SUCCESSFUL`; 19/19 unit tests; APK at
`android/ble-advertiser/app/build/outputs/apk/debug/app-debug.apk`
(`org.openawdl.bleadvertiser`, minSdk 26, targetSdk 36). The APK is not
committed (the repo ignores `*.apk`); build it from the branch.

## 6. Hardware procedure

### A. Build and install

```sh
cd android/ble-advertiser
JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home \
  ./gradlew --offline assembleDebug testDebugUnitTest
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Pre-grant (optional; otherwise tap Allow on the phone):

```sh
adb shell pm grant org.openawdl.bleadvertiser android.permission.BLUETOOTH_ADVERTISE
adb shell pm grant org.openawdl.bleadvertiser android.permission.BLUETOOTH_CONNECT
```

### B. Mac observation (three terminals)

```sh
# 1. sharingd's own view; info/debug includes BLE/AWDL activation lines.
log stream --info --debug --predicate 'process == "sharingd"' --style compact

# 2. The listener. Run before and after the wake.
lsof -nP -iTCP -sTCP:LISTEN | grep sharingd

# 3. The published service (build the helper once).
cc -O2 -o tools/macos/awdl-mdns tools/macos/awdl-mdns.c
./tools/macos/awdl-mdns browse _airdrop._tcp --seconds 120
```

Set AirDrop to **Everyone** and open Finder > AirDrop (Phase 6's known-good
starting state). Note the Mac's `awdl0` link-local for later:
`ifconfig awdl0 | grep 'inet6 fe80'`.

### C. Control: BLE alone (no phone awdl0)

```sh
adb logcat -c
adb shell am start -n org.openawdl.bleadvertiser/.ShareSessionActivity \
  --ei seconds 120
adb logcat -s AirDropAdv
```

Expect `ADV start ok tx=<dBm> connectable=false interval=100ms` within a
second. On the Mac, within a few seconds, `sharingd` should log AWDL/BLE
activity and `lsof` should show a `sharingd` TCP listener (usually port 8770).
`awdl-mdns browse _airdrop._tcp` should then show the Mac's instance with its
SRV port and AAAA. If the MAC address of the advertiser is useful, add
`adb shell dumpsys bluetooth_manager | grep -i -A3 advertis` (OEM output
varies).

This control distinguishes "the advert is on air and the Mac wakes" from
"the Wi-Fi monitor session breaks BLE".

### D. Full path: phone awdl0 + mDNS + `/Discover`

Start the phone's AWDL data path (known-good Phase 6 setup) in another
terminal:

```sh
ANDROID_NDK_HOME=$HOME/Library/Android/sdk/ndk/28.2.13676358 \
  NETIF=1 tools/lab/monitor.sh <serial> 5745 300 node-tx-data
```

Wait until `awdl0` is up, then start the BLE session as in C. On the phone,
browse the Mac's record:

```sh
adb shell /data/local/tmp/awdl-lab mdns-browse --service _airdrop._tcp \
  --seconds 60 --ifname awdl0
```

Then send (use the Mac's `awdl0` link-local and the SRV port; 8770 is the
default):

```sh
adb shell /data/local/tmp/awdl-airdrop send --iface awdl0 \
  --to <mac-awdl0-link-local> --port <srv-port> /data/local/tmp/hello.txt
```

Success at this stage is `/Discover` returning a receiver name rather than
`Connection refused`, followed by `/Ask`/`/Upload`. Record the time from
`ADV start ok` to the first `_airdrop._tcp` record and to the listener.

### E. Stop and timeout checks

- Press **Stop**: `adb logcat -s AirDropAdv` must print `ADV stopped cancel`;
  the advertiser must not restart.
- Or let it expire: `--ei seconds 10` must print `ADV stopped timeout` and the
  controller must stop the set.
- Swipe the activity away / `adb shell am force-stop
  org.openawdl.bleadvertiser`: `ADV stopped destroy` if `onDestroy` runs;
  force-stop kills the process and the advert with it (no service).
- After stopping, note how long the Mac keeps the TCP listener and the
  `_airdrop._tcp` record (expected order: tens of seconds to about a minute;
  this is the measurement missing from §3.3). Then confirm the listener is
  gone or that a fresh `/Discover` is refused again.

### F. If there is no wake: A/B matrix

Run each for 120 s, with the Mac state unchanged, and record which one wakes:

1. `--ez connectable false --ei version 3` (default; Apple 2019 shape)
2. `--ez connectable true --ei version 3` (Owly 2026 shape)
3. `--ez connectable false --ei version 1` (older Apple shape)
4. `--ez connectable true --ei version 1`
5. Repeat the winning shape with the phone's `awdl0` monitor session running
   (coexistence check).

Also confirm what is actually on air with a spare BLE scanner (nRF Connect on
any Android/iOS device, filter company `0x4C00`): look for `05 12 40 ... 03`
and the four zero hashes. The app's `ADV start ok` only proves the controller
accepted the set, not that the radio transmitted it.

### G. What to record

For each run: `ADV` log lines, `sharingd` lines around the wake, `lsof`
before/after, `_airdrop._tcp` instance/SRV/AAAA and timestamps, whether
`/Discover` succeeds, and whether the phone was in monitor mode. Raw logs stay
outside git per repo policy.

## 7. If a valid advertisement is not sufficient

The wake should not require a connection, a GATT exchange, an Apple ID, or a
sender record, but the following are the plausible failure points in order:

1. **The advert never reaches the air.** Android accepted the set but the
   QCA6390 BT firmware/coexistence drops it, or the OEM Bluetooth stack filters
   Apple manufacturer data. Check with a BLE scanner and `dumpsys
   bluetooth_manager`; try BLE with Wi-Fi off/monitor off. This is the most
   likely hardware issue.
2. **macOS 26 requires a connectable advert.** The 2019 evidence says
   non-connectable, Owly's 2026 code says connectable. The A/B in §6F settles
   it; a connectable set is still only an advertisement (we never accept a
   connection).
3. **macOS 26 only accepts v1 or a different reserved byte.** Try version 1;
   the payload builder supports both. Note the observed v3 `0x40` + rotating
   tag shape is from a 2025/2026 capture, so v3 should be current.
4. **The receiver is not actually in Everyone mode.** iOS reverts to Contacts
   Only after 10 minutes; macOS's setting can also be changed by the user. In
   Contacts Only, zero hashes cannot match anything by design; never work
   around this by deriving hashes from a real contact.
5. **The Mac needs the AirDrop pane open to publish mDNS.** Try with Finder >
   AirDrop open; check the listener with `lsof` even when mDNS is empty.
6. **`sharingd` wakes but `/Discover` is rejected.** That would move the
   blocker from BLE to the TLS/identity layer (record validation, TLS
   version/cipher, HTTP shape). Record the exact status; do not add an Apple
   identity or impersonate a contact.

## 8. Sources

- OpenDrop, commit `11fe7ba7861093b302bc0637e8cb10adf2d29337`:
  tree <https://github.com/seemoo-lab/opendrop/tree/11fe7ba7861093b302bc0637e8cb10adf2d29337/opendrop>
  (no BLE module); `README.md:95` BLE trigger TODO;
  `opendrop/client.py`, `config.py` for the Everyone-mode TLS/record behavior.
- Owly, commit `b611c3024924cf9fa20a048dfeaaafd3ce1e39c2` (MIT):
  - `docs/SPEC.md:78-102` (trigger layer, BLE-1..BLE-5)
  - `crates/owly-airdrop/src/proto/ble.rs:6-19,46-81`
  - `crates/owly-cli/src/bluez.rs:14-88`
  - `crates/omdrop-owl/omdrop-awdl/ble-airdrop-adv.py:1-31,49-63,156-201`

  <https://github.com/t4t5/owly/tree/b611c3024924cf9fa20a048dfeaaafd3ce1e39c2>
- Stute, Narain, Mariotto, Heinrich, Kreitschmann, Noubir, Hollick,
  *A Billion Open Interfaces for Eve and Mallory*, USENIX Security 2019:
  §3.2 (BLE advert -> AWDL), §4 and §4.1 (Everyone wakes on any advert;
  `ADV_NONCONN_IND`; unauthenticated TLS), §4.3 (100 ms minimum), §4.4
  (~1 s response). <https://www.usenix.org/system/files/sec19fall_stute_prepub.pdf>
- Celosia, Cunche, *Discontinued Privacy: Personal Data Leaks in Apple
  Bluetooth-Low-Energy Continuity Protocols*, PoPETs 2020:
  §3.2.2 (random non-resolvable AirDrop address), Fig. 3 and §8 (TLV layout,
  truncated SHA-256 hashes). <https://petsymposium.org/2020/files/papers/issue1/popets-2020-0003.pdf>
- furiousMAC/continuity, `messages/airdrop.md:28-68` (field-by-field TLV,
  type `0x05`, length `0x12`, eight zero bytes, four 2-byte hashes, suffix).
  <https://github.com/furiousMAC/continuity/blob/master/messages/airdrop.md>
- OmDrop (BlueZ implementation): listener/mDNS nuance (README:123), advert
  kept for the whole wait/transfer (README:127-131), zero hashes and Everyone
  mode (README:133), ~1 minute reachability in the v0.19.0 release notes.
  <https://github.com/netmojo-systems/omdrop-awdl>,
  <https://github.com/netmojo-systems/omdrop-plugin/releases>
- Android platform documentation:
  - <https://developer.android.com/reference/android/bluetooth/le/BluetoothLeAdvertiser>
    (31-byte legacy limit, BLUETOOTH_ADVERTISE)
  - <https://developer.android.com/reference/android/bluetooth/le/AdvertisingSetParameters>
    and `.../AdvertisingSetParameters.Builder` (legacy, interval, TX power)
  - <https://developer.android.com/reference/android/bluetooth/le/AdvertiseData.Builder>
    (manufacturer data, device name/TX inclusion)
  - <https://developer.android.com/reference/android/bluetooth/le/AdvertisingSetCallback>
    (status codes)
  - <https://developer.android.com/develop/connectivity/bluetooth/bt-permissions>
    (Android 12+ runtime permissions)
- AOSP `platform/packages/modules/Bluetooth`, `main`:
  `framework/java/android/bluetooth/le/AdvertiseData.java:323-344` (no
  company-ID allowlist); `AdvertisingSetParameters.java:56-66` (interval
  constants), `:547-565` (`setOwnAddressType` is `@SystemApi`, needs
  `BLUETOOTH_PRIVILEGED`).
  <https://android.googlesource.com/platform/packages/modules/Bluetooth/+/refs/heads/main/framework/java/android/bluetooth/le/>
- This repo: `research/poco-f3.md:8-12` (Poco F3, Android 17/SDK 37, qcacld /
  QCA6390); `research/evidence/pocof3-phase6-airdrop-mdns-2026-12-09.md:63-69`
  (Phase 6: no Mac listener/`_airdrop._tcp` without BLE); `research/airdrop.md`
  (Phase 6 sender/receiver, Everyone-mode TLS).
