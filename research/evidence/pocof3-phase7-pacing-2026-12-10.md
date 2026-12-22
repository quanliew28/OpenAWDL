# Poco F3 Phase 7 pacing matrix (2026-12-10)

Sanitised from `bench_summarise.py --compare` over the hardware runs below
(raw captures stay outside Git). Device: POCO F3 (M2012K11AG), temporary boot
of the Phase 6 kernel image (patch 0002), 5745 MHz, `node-tx-data` with
`NETIF=1`, peer a MacBook Air on macOS. Each configuration is one monitor
session: TCP `tcp-bench` 1 MiB and 10 MiB, 3 reps per direction, SHA-256
checked, then 30 pings each way.

Provenance: bp4 from run 003302; bp8 and bp12 from run 005131; bp16, off and
legacy8 from run 004145. Earlier attempts of bp8/bp12 failed in the harness,
not the link: the host's `adb` server also held a wireless-debugging (TLS)
transport to the same phone and returned "protocol fault (status 17 03 03..)"
(a TLS record header) mid-session; with that transport disconnected every
configuration passed. Two harness bugs found on the way are fixed
(bench.sh now stops only the phone's `awdl-lab` and waits for monitor.sh's
restore; it no longer waits out the full session).

Caveats: one session per configuration. Kernel `busy`/`no_ack` are per
session and vary run to run (bp8 had busy 128 in a failed-harness run and 158
here). Ping loss is from 30-ping samples and reflects the Mac-side slot
mismatch analysed in `research/icmp-asymmetry.md`, not pacing.

## Configurations

| Config | Pacing | Frames/window | Airtime us/window | Backpressure | Legacy | AIMD | Session |
|---|---|---|---|---|---|---|---|
| bp12 | on | 12 | - | 1 | 0 | 0 | 1800 s, 5745 MHz |
| bp16 | on | 16 | - | 1 | 0 | 0 | 1800 s, 5745 MHz |
| bp4 | on | 4 | - | 1 | 0 | 0 | 1800 s, 5745 MHz |
| bp8 | on | 8 | - | 1 | 0 | 0 | 1800 s, 5745 MHz |
| legacy8 | on | 8 | - | 0 | 1 | 0 | 1800 s, 5745 MHz |
| off | off | default | - | 1 | 0 | 0 | 1800 s, 5745 MHz |

## Comparison

Goodput and setup are medians over the successful reps. Kernel busy/no_ack/
discard are the TX helper's cumulative counters; pacer drops sum every
userspace drop reason. RTT/loss are from the Mac->phone ping; the phone->Mac
loss is shown beside it.

| Config | Direction | Size | ok/total | Goodput Mbps | Setup ms | SHA | busy | no_ack | discard | Pacer sent | Pacer drops | Deferred | Occ max | Paused ms | RTT med ms | Loss M->P % | Loss P->M % | CPU % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| bp12 | phone2mac | 1 MiB | 3/3 | 2.44 | 36.16 | 3/3 | 76 | 864 | 8 | 39395 | 0 | 30078 | 49 | 21928.8 | 23.28 | 16.7 | 0.0 | 6.9 |
| bp12 | phone2mac | 10 MiB | 3/3 | 2.69 | 25.06 | 3/3 | 76 | 864 | 8 | 39395 | 0 | 30078 | 49 | 21928.8 | 23.28 | 16.7 | 0.0 | 6.9 |
| bp12 | mac2phone | 1 MiB | 3/3 | 7.85 | 35.08 | 3/3 | 76 | 864 | 8 | 39395 | 0 | 30078 | 49 | 21928.8 | 23.28 | 16.7 | 0.0 | 6.9 |
| bp12 | mac2phone | 10 MiB | 3/3 | 11.13 | 55.60 | 3/3 | 76 | 864 | 8 | 39395 | 0 | 30078 | 49 | 21928.8 | 23.28 | 16.7 | 0.0 | 6.9 |
| bp16 | phone2mac | 1 MiB | 3/3 | 2.63 | 115.22 | 3/3 | 267 | 1130 | 14 | 39250 | 0 | 10324 | 48 | 4128.0 | 35.30 | 3.3 | 0.0 | 6.4 |
| bp16 | phone2mac | 10 MiB | 3/3 | 2.69 | 32.98 | 3/3 | 267 | 1130 | 14 | 39250 | 0 | 10324 | 48 | 4128.0 | 35.30 | 3.3 | 0.0 | 6.4 |
| bp16 | mac2phone | 1 MiB | 3/3 | 11.45 | 29.98 | 3/3 | 267 | 1130 | 14 | 39250 | 0 | 10324 | 48 | 4128.0 | 35.30 | 3.3 | 0.0 | 6.4 |
| bp16 | mac2phone | 10 MiB | 3/3 | 12.86 | 17.71 | 3/3 | 267 | 1130 | 14 | 39250 | 0 | 10324 | 48 | 4128.0 | 35.30 | 3.3 | 0.0 | 6.4 |
| bp4 | phone2mac | 1 MiB | 3/3 | 1.77 | 178.65 | 3/3 | 0 | 18 | 1 | 39332 | 0 | 203210 | 50 | 228762.9 | 28.51 | 6.7 | 0.0 | 5.6 |
| bp4 | phone2mac | 10 MiB | 3/3 | 1.85 | 21.95 | 3/3 | 0 | 18 | 1 | 39332 | 0 | 203210 | 50 | 228762.9 | 28.51 | 6.7 | 0.0 | 5.6 |
| bp4 | mac2phone | 1 MiB | 3/3 | 2.00 | 29.50 | 3/3 | 0 | 18 | 1 | 39332 | 0 | 203210 | 50 | 228762.9 | 28.51 | 6.7 | 0.0 | 5.6 |
| bp4 | mac2phone | 10 MiB | 3/3 | 3.55 | 16.73 | 3/3 | 0 | 18 | 1 | 39332 | 0 | 203210 | 50 | 228762.9 | 28.51 | 6.7 | 0.0 | 5.6 |
| bp8 | phone2mac | 1 MiB | 3/3 | 2.63 | 199.86 | 3/3 | 158 | 840 | 9 | 39524 | 71 | 51352 | 64 | 38170.2 | 23.71 | 23.3 | 0.0 | 6.9 |
| bp8 | phone2mac | 10 MiB | 3/3 | 2.70 | 25.34 | 3/3 | 158 | 840 | 9 | 39524 | 71 | 51352 | 64 | 38170.2 | 23.71 | 23.3 | 0.0 | 6.9 |
| bp8 | mac2phone | 1 MiB | 3/3 | 5.18 | 24.93 | 3/3 | 158 | 840 | 9 | 39524 | 71 | 51352 | 64 | 38170.2 | 23.71 | 23.3 | 0.0 | 6.9 |
| bp8 | mac2phone | 10 MiB | 3/3 | 7.62 | 30.80 | 3/3 | 158 | 840 | 9 | 39524 | 71 | 51352 | 64 | 38170.2 | 23.71 | 23.3 | 0.0 | 6.9 |
| legacy8 | phone2mac | 1 MiB | 3/3 | 2.51 | 212.40 | 3/3 | 92 | 805 | 16 | 33641 | 5858 | 35650 | 64 | 0.0 | 29.70 | 16.7 | 0.0 | 7.1 |
| legacy8 | phone2mac | 10 MiB | 3/3 | 2.68 | 49.24 | 3/3 | 92 | 805 | 16 | 33641 | 5858 | 35650 | 64 | 0.0 | 29.70 | 16.7 | 0.0 | 7.1 |
| legacy8 | mac2phone | 1 MiB | 3/3 | 9.16 | 53.49 | 3/3 | 92 | 805 | 16 | 33641 | 5858 | 35650 | 64 | 0.0 | 29.70 | 16.7 | 0.0 | 7.1 |
| legacy8 | mac2phone | 10 MiB | 3/3 | 14.13 | 20.58 | 3/3 | 92 | 805 | 16 | 33641 | 5858 | 35650 | 64 | 0.0 | 29.70 | 16.7 | 0.0 | 7.1 |
| off | phone2mac | 1 MiB | 3/3 | 2.66 | 22.10 | 3/3 | 575 | 1023 | 14 | - | 0 | 0 | - | - | 31.24 | 13.3 | 0.0 | 6.1 |
| off | phone2mac | 10 MiB | 3/3 | 2.70 | 29.62 | 3/3 | 575 | 1023 | 14 | - | 0 | 0 | - | - | 31.24 | 13.3 | 0.0 | 6.1 |
| off | mac2phone | 1 MiB | 3/3 | 11.92 | 42.32 | 3/3 | 575 | 1023 | 14 | - | 0 | 0 | - | - | 31.24 | 13.3 | 0.0 | 6.1 |
| off | mac2phone | 10 MiB | 3/3 | 12.87 | 33.45 | 3/3 | 575 | 1023 | 14 | - | 0 | 0 | - | - | 31.24 | 13.3 | 0.0 | 6.1 |

Stop rule: stop raising the budget when busy/no_ack or loss rise
materially (for example busy or no_ack about 25% above the previous
budget, or loss more than 5 percentage points) without a matching
goodput gain; keep the lowest budget that reaches the best goodput with
busy/no_ack flat. See research/tx-pacing.md.
