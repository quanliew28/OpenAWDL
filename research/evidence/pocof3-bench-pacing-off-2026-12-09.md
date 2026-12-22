# Phase 6 TCP benchmark summary

- Date: 20261209-214955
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
| phone2mac | 1 KiB | 3/3 | 0.09 / 0.51 / 0.90 | 80.79 | 13.35 / 26.95 / 658.78 | 158.25 | 3/3 |
| phone2mac | 100 KiB | 3/3 | 1.89 / 2.22 / 3.64 | 36.05 | 10.94 / 11.84 / 115.75 | 130.49 | 3/3 |
| phone2mac | 1 MiB | 3/3 | 2.39 / 2.47 / 2.65 | 5.33 | 13.15 / 17.07 / 23.52 | 29.23 | 3/3 |
| phone2mac | 2 MiB | 3/3 | 2.67 / 2.68 / 2.69 | 0.37 | 13.04 / 23.51 / 41.81 | 55.74 | 3/3 |
| phone2mac | 10 MiB | 3/3 | 2.67 / 2.70 / 2.71 | 0.86 | 9.00 / 137.65 / 173.32 | 81.04 | 3/3 |
| mac2phone | 1 KiB | 3/3 | 0.30 / 0.46 / 0.48 | 23.26 | 10.97 / 18.93 / 20.71 | 30.74 | 3/3 |
| mac2phone | 100 KiB | 3/3 | 8.59 / 8.77 / 9.11 | 2.97 | 10.65 / 72.12 / 398.56 | 129.95 | 3/3 |
| mac2phone | 1 MiB | 3/3 | 7.97 / 11.81 / 12.46 | 22.60 | 23.05 / 37.14 / 156.75 | 101.59 | 3/3 |
| mac2phone | 2 MiB | 3/3 | 9.70 / 10.81 / 13.05 | 15.26 | 29.69 / 35.35 / 57.44 | 35.91 | 3/3 |
| mac2phone | 10 MiB | 3/3 | 11.87 / 12.37 / 12.96 | 4.41 | 13.47 / 34.59 / 45.68 | 52.37 | 3/3 |

## Failures

None.

## ping6

| Direction | Sent | Received | Loss % | RTT ms min / median / p95 / p99 / max |
|---|---|---|---|---|
| phone2mac | 60 | 60 | 0.0 | 6.79 / 137.00 / 374.00 / 437.00 / 437.00 |
| mac2phone | 60 | 48 | 20.0 | 15.42 / 132.47 / 368.90 / 424.87 / 424.87 |

## Session counters

| Counter | Value |
|---|---|
| rx frames | 154641 |
| netif tap rx/tx | 47569 / 47057 |
| tx queued/errors/data-not-sent/held/dropped | 0 / 0 / 0 / 0 |
| tx submit attempts/failed | 59313 / 0 / 0 |
| TX send minus decision | n=59009 median=15 p95=19 p99=22 max=10291 us |
| timer lateness | n=13672 median=599 p95=1072 p99=1129 max=85321 us |
| RESULT monitor | 50551 AWDL frames from 6 transmitters, 1 peer up/down events (TX: driver queue only; the kernel logs firmware completions; verify on the peer) |

## Kernel TX helper

```
[ 2328.905373] awdl-mon-tx: vdev 3 removed: sent mgmt 11577 data 46915; completed ok 57226 no_ack 1240 discard 26 other 0; stale 0; busy 821 nomem 0 submit_failed 0 not_ready 0 reg_blocked 0; lifecycle_failed 0; outstanding 0
```

| Field | Value |
|---|---|
| sent_mgmt | 11577 |
| sent_data | 46915 |
| completed_ok | 57226 |
| no_ack | 1240 |
| discard | 26 |
| other | 0 |
| stale | 0 |
| busy | 821 |
| nomem | 0 |
| submit_failed | 0 |
| not_ready | 0 |
| reg_blocked | 0 |
| lifecycle_failed | 0 |
| outstanding | 0 |

## Phone CPU and RSS

- Samples: 59
- RSS KiB min / median / max: 4216 / 4440 / 4440
- CPU: 3.8% (utime+stime over sampled wall time; 100 Hz assumed)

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

