# Phase 6 TCP benchmark summary

- Date: 20261209-213345
- Phone: M2012K11AG (serial SERIAL), 5745 MHz
- Session: 900 s, mode started; host Darwin 25.6.0 arm64
- Matrix: reps 3, sizes 1 KiB, 100 KiB, 1 MiB, 2 MiB, 10 MiB, seed 1
- Result: **PASS** (30 runs, 0 failed, 0 malformed)

## TCP goodput and setup

Goodput is the sender's bytes over its transfer time; setup is the
sender's connect time. CV is the coefficient of variation across
successful runs.

| Direction | Size | Runs ok/total | Goodput Mbps min / median / max | CV % | Setup ms min / median / max | Setup CV % | SHA match |
|---|---|---|---|---|---|---|---|
| phone2mac | 1 KiB | 3/3 | 0.48 / 0.50 / 0.51 | 2.92 | 31.41 / 147.79 / 842.23 | 128.76 | 3/3 |
| phone2mac | 100 KiB | 3/3 | 1.83 / 1.93 / 2.23 | 10.36 | 15.22 / 29.41 / 73.19 | 76.94 | 3/3 |
| phone2mac | 1 MiB | 3/3 | 2.52 / 2.64 / 2.66 | 2.93 | 12.54 / 15.17 / 16.23 | 12.98 | 3/3 |
| phone2mac | 2 MiB | 3/3 | 2.53 / 2.68 / 2.68 | 3.36 | 18.00 / 45.49 / 48.48 | 45.01 | 3/3 |
| phone2mac | 10 MiB | 3/3 | 2.71 / 2.71 / 2.71 | 0.13 | 18.68 / 27.80 / 176.79 | 119.28 | 3/3 |
| mac2phone | 1 KiB | 3/3 | 0.12 / 0.47 / 0.81 | 74.09 | 26.11 / 71.77 / 368.69 | 119.61 | 3/3 |
| mac2phone | 100 KiB | 3/3 | 3.71 / 8.58 / 9.12 | 41.72 | 37.16 / 37.68 / 61.58 | 30.68 | 3/3 |
| mac2phone | 1 MiB | 3/3 | 8.67 / 10.16 / 12.77 | 19.70 | 19.32 / 28.13 / 36.64 | 30.91 | 3/3 |
| mac2phone | 2 MiB | 3/3 | 10.18 / 11.38 / 11.58 | 6.88 | 11.71 / 12.08 / 36.36 | 70.46 | 3/3 |
| mac2phone | 10 MiB | 3/3 | 12.23 / 13.01 / 13.11 | 3.75 | 23.54 / 32.98 / 149.46 | 102.15 | 3/3 |

## Failures

None.

## ping6

| Direction | Sent | Received | Loss % | RTT ms min / median / p95 / p99 / max |
|---|---|---|---|---|
| phone2mac | 60 | 60 | 0.0 | 11.10 / 102.70 / 354.00 / 418.00 / 418.00 |
| mac2phone | - | 0 | - | - / - / - / - / - |

## Session counters

| Counter | Value |
|---|---|
| rx frames | 171189 |
| netif tap rx/tx | 47112 / 47055 |
| tx queued/errors/data-not-sent/held/dropped | 0 / 0 / 0 / 0 |
| tx submit attempts/failed | 69133 / 0 / 0 |
| TX send minus decision | n=68842 median=15 p95=19 p99=22 max=5817 us |
| timer lateness | n=24748 median=628 p95=1077 p99=1147 max=194949 us |
| RESULT monitor | 52265 AWDL frames from 17 transmitters, 1 peer up/down events (TX: driver queue only; the kernel logs firmware completions; verify on the peer) |

## Kernel TX helper

```
[ 1778.776583] awdl-mon-tx: vdev 3 removed: sent mgmt 21710 data 46445; completed ok 66764 no_ack 1369 discard 22 other 0; stale 0; busy 978 nomem 0 submit_failed 0 not_ready 0 reg_blocked 0; lifecycle_failed 0; outstanding 0
```

| Field | Value |
|---|---|
| sent_mgmt | 21710 |
| sent_data | 46445 |
| completed_ok | 66764 |
| no_ack | 1369 |
| discard | 22 |
| other | 0 |
| stale | 0 |
| busy | 978 |
| nomem | 0 |
| submit_failed | 0 |
| not_ready | 0 |
| reg_blocked | 0 |
| lifecycle_failed | 0 |
| outstanding | 0 |

## Phone CPU and RSS

- Samples: 47
- RSS KiB min / median / max: 4180 / 4464 / 4464
- CPU: 4.6% (utime+stime over sampled wall time; 100 Hz assumed)

## Cleanup

| Check | Result | Detail |
|---|---|---|
| awdl0 absent | ok |  |
| no pref-4900 rules | ok |  |
| table 100 empty | ok |  |
| con_mode 0 | ok |  |
| Wi-Fi restored | ok | wifi_on=1 |
| no awdl files left | ok |  |

- Session exit status: 0

