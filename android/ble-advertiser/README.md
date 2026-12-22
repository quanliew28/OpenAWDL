# AirDrop BLE advertiser (Phase 7)

Minimal, UI-free-capable Android app that transmits the Apple AirDrop BLE
wake advertisement (`0x004C`, Continuity TLV `0x05`) during one explicit,
visible session. It never scans, never derives contact hashes, and sends only
the anonymous Everyone-mode form (four zero hashes).

## Build and test

JDK 17 and the Android SDK with platform 36 are required.

```sh
cd android/ble-advertiser
./gradlew --offline assembleDebug testDebugUnitTest
```

The debug APK is `app/build/outputs/apk/debug/app-debug.apk`.

## Run (lab)

```sh
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb logcat -c
adb shell am start -n org.openawdl.bleadvertiser/.ShareSessionActivity \
  --ei seconds 120
adb logcat -s AirDropAdv
```

The activity asks for `BLUETOOTH_ADVERTISE` and `BLUETOOTH_CONNECT` on
Android 12+; grant them (or `adb shell pm grant` both). Expected log lines:

```
ADV start ok tx=<dBm> connectable=false interval=100ms
ADV stopped cancel        # Stop button
ADV stopped timeout       # seconds elapsed
ADV stopped destroy       # activity destroyed
ADV start failed <code>   # controller refused the set
```

Optional A/B extras: `--ez connectable true` and `--ei version 1`.

## Reuse

`AirDropPayload.kt` and `AdvSession.kt` have no Android dependencies.
`AirDropAdvertiser.kt` is UI-free; construct it with a `Context` and an
optional `Listener`, call `start(seconds, connectable, version)`, `stop(reason)`,
and `shutdown()`. All callbacks arrive on the main thread.

## Protocol summary

Version 3 manufacturer-data value (20 bytes; Android adds the `0x004C`
company ID and the AD header):

```
05 12 40 <tag:3> 00 00 00 00 03 <hash:8> 00
```

With zero hashes this wakes a receiver in Everyone mode and cannot match a
contact in Contacts Only mode. See `research/airdrop-ble.md` for sources and
the hardware procedure.
