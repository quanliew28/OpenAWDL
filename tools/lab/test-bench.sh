#!/bin/sh
# Regression tests for bench.sh with a fake adb (and a fake host awdl-lab).
# No phone, NDK or cargo: MONITOR_SKIP_BUILD=1 and BENCH_SKIP_MONITOR=1 (except
# the one case that starts monitor.sh through the same fake adb).
#
#   sh tools/lab/test-bench.sh
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
bench=$here/bench.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-bench.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/captures"
log=$tmp/adb.log
lab_log=$tmp/lab.log
: > "$log"
: > "$lab_log"

# Timing is not under test.
cat > "$tmp/bin/sleep" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$tmp/bin/sleep"

# Host awdl-lab stand-in: emits one JSON line for each role.
cat > "$tmp/bin/fake-lab" <<'FAKELAB'
#!/bin/sh
log=${FAKE_LAB_LOG:-/dev/null}
printf '%s\n' "$*" >> "$log"
case " $* " in
    *" tcp-bench recv "*)
        printf '{"role":"recv","bind_if":"awdl0","bytes":1024,"setup_ms":1.0,"transfer_ms":2.0,"goodput_mbps":4.0,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n'
        exit 0 ;;
    *" tcp-bench send "*)
        if [ "${FAKE_HOST_SEND_FAIL:-0}" = 1 ]; then
            printf '{"role":"send","ok":false,"sha256_match":false,"error":"fake host send failure"}\n'
            exit 1
        fi
        printf '{"role":"send","bind_if":"awdl0","bytes":1024,"setup_ms":2.0,"transfer_ms":3.0,"goodput_mbps":2.7,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n'
        exit 0 ;;
esac
exit 0
FAKELAB
chmod +x "$tmp/bin/fake-lab"

# Phone ping stand-in (the Mac-side ping uses this too in the test).
cat > "$tmp/bin/ping6" <<'FAKEPING'
#!/bin/sh
printf 'PING6(56=40+8+8 bytes)\n'
printf '16 bytes from fe80::1%%awdl0, icmp_seq=0 hlim=64 time=1.5 ms\n'
printf '16 bytes from fe80::1%%awdl0, icmp_seq=1 hlim=64 time=2.5 ms\n'
printf '2 packets transmitted, 2 packets received, 0.0%% packet loss\n'
exit 0
FAKEPING
chmod +x "$tmp/bin/ping6"

cat > "$tmp/bin/adb" <<'FAKE'
#!/bin/sh
set -u
log=${FAKE_LOG:-/dev/null}
{
    printf 'adb'
    for a in "$@"; do printf ' %s' "$a"; done
    printf '\n'
} >> "$log"

if [ "${1:-}" = devices ]; then
    if [ "${FAKE_ATTACHED:-1}" = 1 ]; then
        printf '%s device usb:1-1 product:p model:m\n' "${FAKE_USB_SERIAL:-0123abcd}"
    fi
    exit 0
fi
[ "${1:-}" = -s ] && shift 2
[ "${1:-}" = shell ] || exit 0
shift
if [ "${1:-}" = su ]; then
    shift
    [ "${1:-}" = -c ] && shift
    cmd=$1
    cmd=${cmd#\'}
    cmd=${cmd%\'}
else
    cmd=$*
fi

case $cmd in
    "getprop ro.serialno") printf '%s\n' "${FAKE_SERIAL:-0123abcd}" ;;
    "getprop ro.product.model") printf '%s\n' "${FAKE_MODEL:-M2012K11AG}" ;;
    "cat /proc/version") printf '%s\n' "${FAKE_VERSION:-Linux version 4.19 (openawdl@awdl-lab) #1}" ;;
    "settings get global wifi_on") printf '%s\n' "${FAKE_WIFI_ON:-1}" ;;
    "cmd wifi status")
        if [ "${FAKE_WIFI_ON:-1}" = 1 ]; then echo "Wi-Fi is enabled"; else echo "Wi-Fi is disabled"; fi ;;
    "cmd wifi get-country-code") echo US ;;
    "cmd wifi set-wifi-enabled disabled"|"cmd wifi set-wifi-enabled enabled") : ;;
    "cat /sys/module/wlan/parameters/awdl_start_variant") echo 2 ;;
    "cat /sys/module/wlan/parameters/awdl_node_mac_is_monitor") echo 1 ;;
    "cat /sys/module/wlan/parameters/awdl_vdev_mac_xor") echo 1 ;;
    "cat /sys/module/wlan/parameters/awdl_monitor_local_mac") echo 1 ;;
    "cat /sys/module/wlan/parameters/con_mode") echo "${FAKE_CONMODE:-0}" ;;
    "cat /sys/class/net/"*"/address") printf '%s\n' "${FAKE_MAC:-02:11:22:33:44:55}" ;;
    "echo 4 > "*"con_mode") : ;;
    "echo 0 > "*"con_mode") : ;;
    "echo "*"> /sys/module/wlan/parameters/"*) : ;;
    "ip link set "*"up") : ;;
    "ip -6 addr show dev awdl0")
        printf '2: awdl0: <POINTOPOINT,UP> mtu 1450\n'
        printf '    inet6 fe80::1111:22ff:fe33:4455/64 scope link\n' ;;
    "ip -6 neigh show dev awdl0")
        printf 'fe80::aaaa:bbff:fecc:ddee dev awdl0 lladdr 00:11:22:33:44:55 PERMANENT\n' ;;
    "ip link show awdl0")
        [ "${FAKE_AWDL0:-0}" = 1 ] && exit 0
        printf 'Device "awdl0" does not exist.\n' >&2
        exit 1 ;;
    "ip -6 rule show")
        [ "${FAKE_RULE_4900:-0}" = 1 ] && echo "4900: from all to fe80::1/128 lookup 100"
        exit 0 ;;
    "ip -6 route show table 100")
        [ "${FAKE_TABLE100:-0}" = 1 ] && echo "fe80::/64 dev awdl0 metric 1024"
        exit 0 ;;
    "ls -1 /data/local/tmp")
        printf 'ounpu-keep\nhk-dsu-keep\n'
        [ "${FAKE_LEFTOVER:-0}" = 1 ] && printf 'awdl-lab\n' ;;
    "rm -f "*|"rm "*)
        : ;;
    "dmesg")
        if [ -n "${FAKE_DMESG:-}" ]; then printf '%s\n' "$FAKE_DMESG"; fi ;;
    "pidof awdl-lab") echo 4242 ;;
    "cat /proc/4242/stat /proc/4242/status")
        echo "4242 (awdl-lab) S 1 4242 4242 0 -1 4194560 100 0 0 0 10 5 0 0 20 0 1 0"
        echo "Name:\tawdl-lab"
        echo "VmRSS:\t  2600 kB" ;;
    *"tcp-bench recv"*)
        printf '{"role":"recv","bind_if":"awdl0","bytes":1024,"setup_ms":1.0,"transfer_ms":2.0,"goodput_mbps":4.0,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n' ;;
    *"tcp-bench send"*)
        if [ "${FAKE_REMOTE_SEND_FAIL:-0}" = 1 ]; then
            printf '{"role":"send","ok":false,"sha256_match":false,"error":"fake phone send failure"}\n'
            exit 1
        fi
        printf '{"role":"send","bind_if":"awdl0","bytes":1024,"setup_ms":2.0,"transfer_ms":3.0,"goodput_mbps":2.7,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n' ;;
    *"ping6 "*) sh "$(dirname "$0")/ping6" "$@" ;;
    *"mon-session"*)
        printf 'RESULT mon-session\n'
        printf 'mon-session exit 0\n' ;;
    *"set-channel"*) : ;;
    *"awdl-lab status"*) echo "wlan1 up type=MONITOR" ;;
    *) : ;;
esac
exit 0
FAKE
chmod +x "$tmp/bin/adb"

session_log=$tmp/session-fixture.log
cat > "$session_log" <<'LOG'
rx: 10 frames, 0 without radiotap, 0 truncated, 0 of our own, 0 AWDL frames not given to the node (timestamp quarantined), 0 node inputs clamped to keep time monotonic
netif: tap rx 10 tx 5, non-ipv6 0 runt 0 tx_full 0 tx_error 0 tx_too_big 0 peer_errors 0; outbound 0 delivered 0
tx: queued to driver 10 {'data': 10}, errors 0 {}, data frames not sent 0, held 0 dropped 0
tx submit: 10 attempts, 0 failed (0%)
timing: TX send minus decision: n=5 median=1 p95=2 p99=2 max=2 us
timing: timer lateness: n=1 median=1 p95=1 p99=1 max=1 us
RESULT monitor: 10 AWDL frames from 1 transmitters
LOG

run_bench() { # [NAME=value ...] -- bench args...
    envs=
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
        envs="$envs $1"
        shift
    done
    [ $# -gt 0 ] && shift
    rm -rf "$tmp/captures"
    mkdir -p "$tmp/captures"
    : > "$log"
    : > "$lab_log"
    # shellcheck disable=SC2086
    set +e
    out=$(env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_LAB_LOG="$lab_log" \
        AWDL_CAPTURES="$tmp/captures" AWDL_LAB_HOST="$tmp/bin/fake-lab" \
        AWDL_HOST_ADDR=fe80::aaaa:bbff:fecc:ddee MONITOR_SKIP_BUILD=1 \
        BENCH_SKIP_MONITOR=1 BENCH_SESSION_LOG="$session_log" \
        BENCH_CHECK_CLEANUP=1 REPS=1 SIZES="1024 2048" PING_COUNT=2 RUN_TIMEOUT=5 START_WAIT=5 \
        SAMPLE_INTERVAL=0 BASE_PORT=19300 $envs \
        sh "$bench" 0123abcd 5745 10 2>&1)
    st=$?
    set -e
}
fail() { echo "FAIL: $*" >&2; printf '%s\n' "$out"; exit 1; }
expect_status() { [ "$st" -eq "$1" ] || fail "$2: exit $st, wanted $1"; }
expect_text() { printf '%s\n' "$out" | grep -q "$1" || fail "$2: missing '$1'"; }
latest_run_dir() { ls -d "$tmp/captures"/phase6/bench-* 2>/dev/null | tail -n1; }

# 1. Wrong serial: refuse before any state change.
run_bench FAKE_SERIAL=deadbeef --
expect_status 2 "wrong ro.serialno"
expect_text "ro.serialno" "wrong ro.serialno"
if grep -q 'tcp-bench' "$log"; then fail "benchmarked a device with the wrong serial"; fi
if grep -q 'ip link show awdl0' "$log"; then fail "sent cleanup commands to an unverified device"; fi

# 2. Wrong model: refuse too.
run_bench FAKE_MODEL=Pixel --
expect_status 2 "wrong model"
expect_text "ro.product.model" "wrong model"

# 3. Happy path: 2 sizes x 2 directions x 1 rep, summary and clean cleanup.
run_bench --
expect_status 0 "happy path"
run_dir=$(latest_run_dir)
[ -n "$run_dir" ] || fail "no run directory"
[ "$(grep -c '"dir"' "$run_dir/results.jsonl")" -eq 4 ] || fail "expected 4 runs"
grep -q 'awdl0 absent | ok' "$run_dir/summary.md" || fail "summary lacks cleanup"
grep -q '| phone2mac | 1 KiB | 1/1 |' "$run_dir/summary.md" || fail "summary lacks goodput row"
grep -q 'RESULT monitor' "$run_dir/summary.md" || fail "summary lacks the session counters"
grep -q 'no awdl files left | ok' "$run_dir/summary.md" || fail "summary lacks file cleanup"
grep -q 'tcp-bench recv' "$lab_log" || fail "host receiver was not run"
grep -q 'tcp-bench send' "$lab_log" || fail "host sender was not run"
grep -q '^pacing=1$' "$run_dir/meta.txt" || fail "meta lacks the pacing mode"
grep -q '^pace_budget=default$' "$run_dir/meta.txt" || fail "meta lacks the pace budget"
grep -q '^pace_backpressure=1$' "$run_dir/meta.txt" || fail "meta lacks the backpressure knob"

# 3b. BENCH_RUN_DIR places the run where the pacing matrix expects it, and
# the pacing configuration reaches meta.txt.
fixed=$tmp/fixed-run
run_bench BENCH_RUN_DIR="$fixed" PACE_BUDGET=12 PACE_BACKPRESSURE=0 --
expect_status 0 "fixed run directory"
[ -f "$fixed/results.jsonl" ] || fail "BENCH_RUN_DIR was ignored"
[ "$(grep -c '"dir"' "$fixed/results.jsonl")" -eq 4 ] || fail "fixed run lost results"
grep -q '^pace_budget=12$' "$fixed/meta.txt" || fail "meta lost the pace budget"
grep -q '^pace_backpressure=0$' "$fixed/meta.txt" || fail "meta lost backpressure"
grep -q 'ping6 -c 2' "$log" || fail "phone ping6 was not run"

# 4. A failing phone sender stops at the first run and keeps the failure.
run_bench FAKE_REMOTE_SEND_FAIL=1 --
expect_status 1 "failing tcp-bench"
expect_text "FAILED: phone2mac 1024" "failing tcp-bench"
run_dir=$(latest_run_dir)
[ "$(grep -c '"dir"' "$run_dir/results.jsonl")" -eq 1 ] || fail "did not stop at the failed run"
grep -q '"ok":false' "$run_dir/results.jsonl" || fail "failed run is not recorded"
grep -q 'fake phone send failure' "$run_dir/summary.md" || fail "summary hides the failure"

# 5. A cleanup failure is reported even when every transfer worked.
run_bench FAKE_AWDL0=1 FAKE_RULE_4900=1 FAKE_TABLE100=1 FAKE_CONMODE=4 \
    FAKE_LEFTOVER=1 FAKE_WIFI_ON=0 --
expect_status 3 "cleanup failure"
expect_text "CLEANUP FAILED: awdl0 absent" "cleanup failure"
run_dir=$(latest_run_dir)
grep -q 'FAIL|awdl0 absent' "$run_dir/cleanup.txt" || fail "cleanup did not record awdl0"
grep -q 'FAIL|table 100 empty' "$run_dir/cleanup.txt" || fail "cleanup did not record table 100"
grep -q 'FAIL|con_mode 0' "$run_dir/cleanup.txt" || fail "cleanup did not record con_mode"
grep -q 'FAIL|no awdl files left' "$run_dir/cleanup.txt" || fail "cleanup did not record leftovers"
grep -q '\*\*FAIL\*\*' "$run_dir/summary.md" || fail "summary does not show cleanup failure"

# 6. Default mode starts monitor.sh (through the same fake adb), then uses
#    its session log and exit status.
set +e
env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_LAB_LOG="$lab_log" \
    AWDL_CAPTURES="$tmp/captures" AWDL_LAB_HOST="$tmp/bin/fake-lab" \
    AWDL_HOST_ADDR=fe80::aaaa:bbff:fecc:ddee MONITOR_SKIP_BUILD=1 \
    REPS=1 SIZES="1024" PING_COUNT=1 RUN_TIMEOUT=5 START_WAIT=5 \
    SAMPLE_INTERVAL=0 BASE_PORT=19400 \
    sh "$bench" 0123abcd 5745 10 > "$tmp/default.out" 2>&1
st=$?
set -e
out=$(cat "$tmp/default.out")
expect_status 0 "default monitor.start"
run_dir=$(latest_run_dir)
grep -q 'mon-session' "$log" || fail "monitor.sh did not run a session"
[ -f "$run_dir/session.log" ] || fail "session log was not kept"
[ "$(cat "$run_dir/session.rc")" = 0 ] || fail "session status was not kept"
[ "$(grep -c '"dir"' "$run_dir/results.jsonl")" -eq 2 ] || fail "default mode did not finish its matrix"

echo "test-bench: all cases passed"
