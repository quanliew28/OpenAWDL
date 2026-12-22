# Poco F3 Phase 7 hardware evidence: AirDrop both ways, lifecycle, loss (2026-12-09/10)

Sanitised summary; raw captures stay outside Git
(`openawdl-captures/phase7/`). Device: POCO F3 (M2012K11AG),
temporary `fastboot boot` of the Phase 6 image (patch 0002, kernel 67aa18c
build), SELinux enforcing, 5745 MHz. Peer: a MacBook Air (macOS 26),
AirDrop set to Everyone. Restored to the stock kernel afterwards.

## BLE wake (`android/ble-advertiser`)

- Control, stock kernel, no AWDL session: the app's legacy non-connectable
  advertisement (company 0x004C, AirDrop TLV 0x05, zeroed hashes) started
  (`ADV start ok`); within ~1.3 s `sharingd` logged the BLE device found,
  started its AirDrop Bonjour server, and `lsof` showed a `sharingd`
  listener on TCP 8770 bound to `awdl0`.
- With the AWDL session up on the patched kernel the advert still woke the
  Mac: the phone's mDNS browse resolved the Mac's `_airdrop._tcp` instance
  (SRV port 8770, link-local AAAA, TXT flags 0x1b3fb) and `/Discover`
  returned the Mac's computer name.
- The Mac's instance label changes on every wake and the record is
  withdrawn after some minutes; restarting the advertiser re-publishes it.

## Android -> Mac AirDrop send

Owly's 20 s `/Ask` timer closed the connection while the Mac's accept sheet
was still waiting (Mac log: "User did not accept request"); the sender now
drives the `/Ask` wait itself (`--ask-timeout`, default 120 s).

| File | Result | SHA-256 phone = Mac |
|---|---|---|
| 73 B text | delivered | yes |
| 1 KiB random | delivered | yes |
| 100 KiB random | delivered | yes |
| 1 MiB random | delivered | yes |
| 10 MiB random | delivered (~37 s incl. accept) | yes |
| 100 KiB, user pressed Decline | exit 2 "declined", nothing uploaded | n/a |

Two sends by `--peer <instance>` failed with exit 3 because the instance had
changed or been withdrawn; the same files then went by `--addr`/`--port`.
The follow-up (`--peer-name`, `--any`, re-resolution before `/Discover`,
option-value validation) is merged but not yet hardware-run.

Not run in Phase 7: 100 MiB, cancel during upload, the hardened receiver
(Mac -> Android) on hardware, the Android app on the device.

## Lifecycle

- While a session ran, `netif-cleanup` refused ("awdl0 exists: stop the
  session that owns it first (nothing removed)", exit 1).
- After `kill -9` of the session, the journal (`/data/local/tmp/openawdl`,
  0600 root) held 7 intent+created records (link, address, fe80::/64 and
  ff00::/8 routes, `oif awdl0` rule, neighbour, per-peer rule); monitor.sh's
  restore replayed it and marked all 7 removed; afterwards no `awdl0`, no
  pref-4900 rules, table 100 empty, Wi-Fi restored, con_mode 0.

## ICMPv6 loss localisation

60 s cells, 1 s pings each way; per-stage trace on the phone, Mac AWDL log.

- Every lost Mac->phone request is `before_rx` (never reached the phone's
  monitor RX); the Mac's own log shows them as `txFailOther` (bucket 8, not
  no-ACK), matching the lost sequences one for one.
- Phone->Mac pings are 0% loss once the session outlives both pings (the
  earlier 36-61% was a harness cut-off).
- Advertising only the master's slots (`--presence share`) did not help:
  25.0/26.7% vs 26.7/30.0% (fixed), txFailOther 15/16 vs 16/18.
- A unicast keepalive from the phone halves it: off 28.3/30.0%, 100 ms
  15.0/13.3%, 50 ms 13.3/15.0%, 20 ms 13.3%; txFailOther 17-18 -> 8-9.
- The residual ~13% clusters where the Mac's own sequence is off 5745.

## Pacing

See `pocof3-phase7-pacing-2026-12-10.md`: default budget now 12.

## Harness defects found on hardware (fixed)

- `losstest.sh`: `adb shell` read the plan from stdin (only 1 of 4 cells
  ran); the device binary was deleted between cells.
- `bench.sh`: waited out the full session; then signalled the wrapper and
  raced monitor.sh's restore.
- Host `adb` held both USB and a wireless-debugging TLS transport for the
  phone and intermittently returned "protocol fault (status 17 03 03 ..)":
  run lab sessions with `ADB_MDNS_AUTO_CONNECT=0` and the TLS transport
  disconnected.
