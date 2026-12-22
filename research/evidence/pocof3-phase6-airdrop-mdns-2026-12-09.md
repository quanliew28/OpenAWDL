# Phase 6 hardware evidence (Poco F3 + MacBook Air, 2026-12-09)

Poco F3 `SERIAL` (M2012K11AG), patched kernel 67aa18c booted with
`fastboot boot` (not flashed), SELinux enforcing, fixed 5745 MHz, node on
the locally administered monitor MAC (`..:35`). Peer: a MacBook Air with
AirDrop set to "Everyone for 10 minutes". Raw outputs are outside git in
`~/openawdl-captures/phase6/` (S1a..S4c, bench-*).

## Stage 1: netif ownership and cleanup (main f419f5c)

| Run | Result |
|---|---|
| S1a 300 s `NETIF=1` | phone->Mac ping 120/120; session ICMPv6 219/219; `netif cleanup: removed 4, failed 0, lost 0, foreign rules left 0`; kernel busy 0, no_ack 16; awdl0, pref-4900 rules, table 100 all gone |
| S1b 240 s `NETIF=1` | phone->Mac 60/60; Mac->phone 46/60 (23.3% loss); cleanup removed 4, failed 0 |
| S1c TCP checks | phone->Mac 2 MB complete in 6.8 s with clean FIN; Mac->phone 2 MB SHA-256 match in 2.2 s. The S1a/S1b TCP "mismatches" were the operator's script (toybox `nc -q 2` and `-W` piped into `sha256sum`), not the link |
| S1c SIGINT mid-session | `session: SIGINT/SIGTERM; ending early and cleaning up`, cleanup removed 4, failed 0, exit 0, con_mode 0, Wi-Fi on |
| S1d SIGKILL | awdl0 gone with the fd; the pref-4900 rule survived the kill as documented; `monitor.sh` reported `FAILED: mon-session exit 137` and its restore sweep removed the rule (0 rules, table 100 empty) |

## Stage 2: TX pacing A/B (main with pacing merged)

Full tables: `pocof3-bench-baseline-2026-12-09.md` (main before pacing; its
Mac->phone ping row is empty because of a harness bug fixed in cb2dae1),
`pocof3-bench-pacing-off-2026-12-09.md` (`PACING=0`) and
`pocof3-bench-pacing-on-2026-12-09.md` (default budget 8 per 16 TU). Each:
5 sizes x 2 directions x 3 reps, 30/30 runs passed with SHA-256 match.

| Metric | Pacing off | Pacing on |
|---|---|---|
| Kernel busy | 821 | 80 |
| Kernel no_ack | 1240 | 961 |
| Kernel discard | 26 | 14 |
| TCP phone->Mac 10 MiB median | 2.70 Mbit/s | 2.69 Mbit/s |
| TCP Mac->phone 10 MiB median | 12.37 Mbit/s | 13.92 Mbit/s |
| TCP Mac->phone 100 KiB median | 8.77 Mbit/s | 5.38 Mbit/s |
| Pacer drops (queue full, TCP retransmits) | n/a | 6173 of 47000 queued |
| ping phone->Mac / Mac->phone | 60/60, 48/60 | 60/60, 48/60 |
| awdl-lab CPU, RSS | 3.8%, 4.4 MB | 4.1%, 4.5 MB |

## Stage 3: mDNS / DNS-SD over awdl0 (S3)

- Android advertises `_openawdl-test._tcp`, Mac browses with
  `kDNSServiceFlagsIncludeAWDL` (`tools/macos/awdl-mdns.c`): PTR, SRV
  `awdl-cb7a35.local.:12345`, TXT `ver=1`, AAAA = the phone's awdl0
  link-local, all on `if=13(awdl0)`. Phone: 30 announcements, 7 queries, 6
  answered, 0 malformed.
- Mac registers `Mac test` `_openawdl-test._tcp` port 23456; Android
  `mdns-browse` on awdl0 prints PTR, SRV port 23456, TXT `ver=1`, AAAA = the
  Mac's awdl0 link-local, scope = awdl0; 22 records, 0 malformed.

## Stage 4-5: AirDrop (S4)

- Discovery: the Mac's helper browse of `_airdrop._tcp` over awdl0 shows the
  phone's instance `9e5a..35`, SRV port 8770, TXT `flags=137` (0x89), AAAA
  the phone's awdl0 address. The Mac's `sharingd` sent `/Discover` to the
  phone's receiver (`discovered by [fe80::..%awdl0]`).
- **Mac -> Android transfer: PASS.** From Finder's AirDrop window the Mac
  sent `openawdl-test.txt` (57 bytes). Receiver log: sender "MacBook Air",
  sender record present (not verified, Everyone mode), accepted by the
  explicit `--accept-once-for openawdl-test.txt` switch, saved to
  `/data/local/tmp/airdrop-in/`. SHA-256 on the Mac
  `3e597a6d5486ff47388eff2f054271e94b76a55a6907a1a2d7f1f0b9a2fb33e1`
  equals the SHA-256 of the received file on the phone.
- **Android -> Mac transfer: FAIL (blocked).** `awdl-airdrop send` to the
  Mac's awdl0 address, port 8770: `/Discover: Connection refused`, twice,
  including with the Finder AirDrop window open. The Mac publishes no
  `_airdrop._tcp` instance on awdl0 and `sharingd` (running as the user)
  holds no listening TCP socket (`lsof -iTCP -sTCP:LISTEN`). macOS opens its
  AirDrop receiver only after an AirDrop BLE advertisement from a sender,
  which OpenAWDL does not emit.

## Open observation

Mac->phone ICMPv6 echo loses 20-27% in every run (R30 21.7%, S1a 26.7%,
S1b 23.3%, both pacing runs 20%), while phone->Mac loses 0-0.3% and TCP in
both directions is complete. Not explained at the time; see
[icmp-asymmetry.md](../icmp-asymmetry.md).
