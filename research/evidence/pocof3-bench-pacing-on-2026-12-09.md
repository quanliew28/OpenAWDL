# Phase 6 TCP benchmark summary

- Date: 20261209-215822
- Phone: M2012K11AG (serial SERIAL), 5745 MHz
- Session: 480 s, mode started; host Darwin 25.6.0 arm64
- Matrix: reps 3, sizes 1 KiB, 100 KiB, 1 MiB, 2 MiB, 10 MiB, seed 1
- Result: **PASS** (30 runs, 0 failed, 0 malformed)

## TCP goodput and setup

Goodput is the sender's bytes over its transfer time; setup is the
sender's connect time. CV is the coefficient of variation across
successful runs.

| Direction | Size | Runs ok/total | Goodput Mbps min / median / max | CV % | Setup ms min / median / max | Setup CV % | SHA match |
|---|---|---|---|---|---|---|---|
| phone2mac | 1 KiB | 3/3 | 0.49 / 0.53 / 0.96 | 39.34 | 37.55 / 384.29 / 749.50 | 91.18 | 3/3 |
| phone2mac | 100 KiB | 3/3 | 1.81 / 2.23 / 2.25 | 11.86 | 12.19 / 15.14 / 25.70 | 40.18 | 3/3 |
| phone2mac | 1 MiB | 3/3 | 2.49 / 2.63 / 2.65 | 3.35 | 27.12 / 113.34 / 197.19 | 75.55 | 3/3 |
| phone2mac | 2 MiB | 3/3 | 2.59 / 2.68 / 2.68 | 1.89 | 7.55 / 15.44 / 179.83 | 143.88 | 3/3 |
| phone2mac | 10 MiB | 3/3 | 2.62 / 2.69 / 2.71 | 1.67 | 40.43 / 45.53 / 53.70 | 14.38 | 3/3 |
| mac2phone | 1 KiB | 3/3 | 0.14 / 0.29 / 0.55 | 63.37 | 19.80 / 25.65 / 444.84 | 149.13 | 3/3 |
| mac2phone | 100 KiB | 3/3 | 2.81 / 5.38 / 5.42 | 32.91 | 15.59 / 19.85 / 72.64 | 88.21 | 3/3 |
| mac2phone | 1 MiB | 3/3 | 5.40 / 9.19 / 9.26 | 27.79 | 20.14 / 20.23 / 25.83 | 14.78 | 3/3 |
| mac2phone | 2 MiB | 3/3 | 9.20 / 11.62 / 12.71 | 16.04 | 16.36 / 17.59 / 21.39 | 14.20 | 3/3 |
| mac2phone | 10 MiB | 3/3 | 13.48 / 13.92 / 14.21 | 2.67 | 12.40 / 35.51 / 159.82 | 114.51 | 3/3 |

## Failures

None.

## ping6

| Direction | Sent | Received | Loss % | RTT ms min / median / p95 / p99 / max |
|---|---|---|---|---|
| phone2mac | 60 | 60 | 0.0 | 8.37 / 117.00 / 372.00 / 418.00 / 418.00 |
| mac2phone | 60 | 48 | 20.0 | 12.96 / 116.53 / 361.21 / 425.72 / 425.72 |

## Session counters

| Counter | Value |
|---|---|
| rx frames | 134393 |
| netif tap rx/tx | 46841 / 48732 |
| tx queued/errors/data-not-sent/held/dropped | 0 / 0 / 0 / 0 |
| tx submit attempts/failed | 52412 / 0 / 0 |
| TX send minus decision | n=52412 median=15 p95=20 p99=25 max=517102 us |
| timer lateness | n=13716 median=615 p95=1081 p99=1126 max=102061 us |
| RESULT monitor | 52206 AWDL frames from 6 transmitters, 1 peer up/down events (TX: driver queue only; the kernel logs firmware completions; verify on the peer) |

## Kernel TX helper

```
[ 2829.529819] awdl-mon-tx: vdev 3 removed: sent mgmt 11576 data 40756; completed ok 51357 no_ack 961 discard 14 other 0; stale 0; busy 80 nomem 0 submit_failed 0 not_ready 0 reg_blocked 0; lifecycle_failed 0; outstanding 0
```

| Field | Value |
|---|---|
| sent_mgmt | 11576 |
| sent_data | 40756 |
| completed_ok | 51357 |
| no_ack | 961 |
| discard | 14 |
| other | 0 |
| stale | 0 |
| busy | 80 |
| nomem | 0 |
| submit_failed | 0 |
| not_ready | 0 |
| reg_blocked | 0 |
| lifecycle_failed | 0 |
| outstanding | 0 |

## Phone CPU and RSS

- Samples: 59
- RSS KiB min / median / max: 4216 / 4504 / 4564
- CPU: 4.1% (utime+stime over sampled wall time; 100 Hz assumed)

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

