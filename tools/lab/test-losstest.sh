#!/bin/sh
# Regression tests for losstest.sh with a fake adb (and a fake host awdl-lab).
# No phone, NDK or cargo: MONITOR_SKIP_BUILD=1 and every cell is one second.
#
#   sh tools/lab/test-losstest.sh
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
losstest=$here/losstest.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-losstest.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/captures"
log=$tmp/adb.log
lab_log=$tmp/lab.log
: > "$log"
: > "$lab_log"

# Timing is not under test.
cat > "$tmp/bin/sleep" <<'STUB'
#!/bin/sh
# A tiny real sleep: the load-start wait is a bounded loop, and a no-op sleep
# would spin through it before the background load ever runs.
exec /bin/sleep 0.01
STUB

# Host awdl-lab stand-in: one JSON line per role.
cat > "$tmp/bin/fake-lab" <<'FAKELAB'
#!/bin/sh
log=${FAKE_LAB_LOG:-/dev/null}
printf '%s\n' "$*" >> "$log"
case " $* " in
    *" tcp-bench recv "*)
        printf '{"role":"recv","bind_if":"awdl0","bytes":1024,"setup_ms":1.0,"transfer_ms":2.0,"goodput_mbps":4.0,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n'
        exit 0 ;;
    *" tcp-bench send "*)
        printf '{"role":"send","bind_if":"awdl0","bytes":1024,"setup_ms":2.0,"transfer_ms":3.0,"goodput_mbps":2.7,"sha256_match":true,"peer_verified":true,"ok":true,"error":null}\n'
        exit 0 ;;
esac
exit 0
FAKELAB

# Host and phone ping stand-in: two replies, matching the trace fixture.
cat > "$tmp/bin/ping6" <<'FAKEPING'
#!/bin/sh
printf 'PING6(56=40+8+8 bytes) fe80::1 --> fe80::2\n'
printf '16 bytes from fe80::1%%awdl0, icmp_seq=0 hlim=64 time=1.5 ms\n'
printf '16 bytes from fe80::1%%awdl0, icmp_seq=1 hlim=64 time=2.5 ms\n'
printf '2 packets transmitted, 2 packets received, 0.0%% packet loss\n'
exit 0
FAKEPING

cat > "$tmp/trace.txt" <<'TRACE'
ev=start t=0 freq=5745 pace=8 data=1 tx=1 own=02:11:22:33:44:55
ev=rx t=1000 k=req d=in id=4660 seq=0 len=64 tx=02:aa:bb:cc:dd:ee sctrl=1 retry=0 amsdu=0 tsft=1 tmap=1000
ev=deliver t=1100 k=req d=in id=4660 seq=0 len=64 r=ok
ev=tap_read t=1200 k=rep d=out id=4660 seq=0 len=64
ev=tx t=1200 k=rep d=out id=4660 seq=0 len=64 at=1200 wait=0 path=pace
ev=sub t=1200 k=rep d=out id=4660 seq=0 len=64 ok=1
ev=rx t=2000 k=req d=in id=4660 seq=1 len=64 tx=02:aa:bb:cc:dd:ee sctrl=2 retry=0 amsdu=0 tsft=2 tmap=2000
ev=deliver t=2100 k=req d=in id=4660 seq=1 len=64 r=ok
ev=tap_read t=2200 k=rep d=out id=4660 seq=1 len=64
ev=tx t=2200 k=rep d=out id=4660 seq=1 len=64 at=2200 wait=0 path=pace
ev=sub t=2200 k=rep d=out id=4660 seq=1 len=64 ok=1
ev=end t=3000 rx=2 deliver=2 tx_attempts=2 tx_errors=0 held_dropped=0
TRACE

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
if [ "${1:-}" = pull ]; then
    if [ -n "${FAKE_TRACE_FILE:-}" ]; then cp "$FAKE_TRACE_FILE" "$3"; fi
    exit 0
fi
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
    "cat /sys/class/net/"*"/statistics/"*) printf '0\n0\n0\n' ;;
    "echo 4 > "*"con_mode") : ;;
    "echo 0 > "*"con_mode") : ;;
    "echo "*"> /sys/module/wlan/parameters/"*) : ;;
    "ip link set "*"up") : ;;
    "ip -6 addr show dev awdl0")
        [ -f "${FAKE_STATE:-/dev/null}/mon-session" ] || exit 1
        printf '2: awdl0: <POINTOPOINT,UP> mtu 1450\n'
        printf '    inet6 fe80::1111:22ff:fe33:4455/64 scope link\n' ;;
    "ip -6 neigh show dev awdl0")
        [ -f "${FAKE_STATE:-/dev/null}/mon-session" ] || exit 1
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
    "ls -1 "*)
        if [ "${FAKE_TRACE_LEFT:-0}" = 1 ]; then printf '%s\n' "$cmd"; exit 0; fi
        exit 1 ;;
    "rm -f "*|"rm "*) : ;;
    "dmesg")
        if [ -n "${FAKE_DMESG:-}" ]; then printf '%s\n' "$FAKE_DMESG"; fi ;;
    *"tcp-bench recv"*)
        printf '{"role":"recv","bind_if":"awdl0","bytes":1024,"ok":true,"sha256_match":true}\n' ;;
    *"tcp-bench send"*)
        printf '{"role":"send","bind_if":"awdl0","bytes":1024,"ok":true,"sha256_match":true}\n' ;;
    *"ping6 "*) sh "$(dirname "$0")/ping6" "$@" ;;
    *"mon-session"*)
        [ -n "${FAKE_STATE:-}" ] && : > "$FAKE_STATE/mon-session"
        printf 'RESULT mon-session\n'
        printf 'mon-session exit %s\n' "${FAKE_SESSION_EXIT:-0}" ;;
    *"set-channel"*) : ;;
    *"netif-cleanup"*) : ;;
    *"awdl-lab status"*) echo "wlan1 up type=MONITOR" ;;
    *) : ;;
esac
exit 0
FAKE
chmod +x "$tmp/bin/adb" "$tmp/bin/fake-lab" "$tmp/bin/ping6" "$tmp/bin/sleep"

fail() {
    echo "FAIL: $*" >&2
    printf '%s\n' "$out"
    [ -f "$log" ] && { echo "--- adb log:"; cat "$log"; }
    cell_log=$(ls -d "$tmp"/captures/phase7/losstest-*/*/session.log 2>/dev/null | head -n1)
    [ -n "$cell_log" ] && { echo "--- session log ($cell_log):"; cat "$cell_log"; }
    exit 1
}
expect_status() { [ "$st" -eq "$1" ] || fail "$2: exit $st, wanted $1"; }
expect_text() { printf '%s\n' "$out" | grep -q "$1" || fail "$2: missing '$1'"; }
latest_run() { ls -d "$tmp/captures"/phase7/losstest-* 2>/dev/null | tail -n1; }

run_loss() { # [NAME=value ...] -- losstest args...
    envs=
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
        envs="$envs $1"
        shift
    done
    [ $# -gt 0 ] && shift
    rm -rf "$tmp/captures" "$tmp/state"
    mkdir -p "$tmp/captures" "$tmp/state"
    : > "$log"
    : > "$lab_log"
    # shellcheck disable=SC2086
    set +e
    out=$(env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_LAB_LOG="$lab_log" \
        FAKE_STATE="$tmp/state" \
        AWDL_CAPTURES="$tmp/captures" AWDL_LAB_HOST="$tmp/bin/fake-lab" \
        MONITOR_SKIP_BUILD=1 MAC_LOG=0 PLAN_ONLY=0 \
        MATRIX=quick PACING_LIST=1 LOAD_LIST=idle DURATIONS=1 \
        PING_COUNT=2 START_MARGIN=1 INTERVALS=1 PAYLOADS=56 KEEPALIVE_LIST=0 \
        FAKE_TRACE_FILE="$tmp/trace.txt" $envs \
        sh "$losstest" 0123abcd 5745 2>&1)
    st=$?
    set -e
}

# 1. PLAN_ONLY expands the matrix and never touches adb.
plan() { # MATRIX extra-env...
    matrix_name=$1
    shift
    set +e
    out=$(env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" PLAN_ONLY=1 MATRIX="$matrix_name" \
        "$@" sh "$losstest" 0123abcd 5745 2>&1)
    st=$?
    set -e
}
plan quick PACING_LIST="1 0" LOAD_LIST="idle loaded" DURATIONS=60 KEEPALIVE_LIST=0
expect_status 0 "quick plan"
expect_text "4 cell(s)" "quick plan"
if grep -q 'mon-session' "$log"; then fail "plan touched the device"; fi

plan full PACING_LIST="1 0" LOAD_LIST="idle loaded" DURATIONS="60 300" \
    INTERVALS="1 0.2" PAYLOADS="56 1000" KEEPALIVE_LIST=0
expect_status 0 "full plan"
expect_text "32 cell(s)" "full plan"

plan quick PACING_LIST="1 0" LOAD_LIST="idle loaded" DURATIONS=60 \
    KEEPALIVE_LIST="0 100"
expect_status 0 "keepalive plan"
expect_text "8 cell(s)" "keepalive plan"
expect_text "keepalive=0ms" "keepalive plan"
expect_text "keepalive=100ms" "keepalive plan"

# 2. Wrong serial: refuse before any state change.
run_loss FAKE_SERIAL=deadbeef --
expect_status 2 "wrong ro.serialno"
expect_text "ro.serialno" "wrong ro.serialno"
if grep -q 'mon-session' "$log"; then fail "ran a session with the wrong serial"; fi

# 3. Happy path: session, both pings, trace pull, correlator and cleanup.
run_loss --
expect_status 0 "happy path"
run_dir=$(latest_run)
[ -n "$run_dir" ] || fail "no run directory"
cell=$(find "$run_dir" -maxdepth 1 -type d -name 'd1-*' | head -n1)
[ -n "$cell" ] || fail "no cell directory"
[ -s "$cell/icmp-trace.txt" ] || fail "trace was not pulled"
grep -q 'per-stage loss' "$cell/analysis.txt" || fail "analysis missing"
grep -q 'Mac->phone' "$cell/analysis.txt" || fail "analysis lacks the forward direction"
grep -q -- '--trace-icmp' "$log" || fail "monitor.sh was not given --trace-icmp"
grep -q 'ping6 -c 2' "$log" || fail "phone ping6 was not run"
grep -q 'ok|awdl0 absent' "$run_dir/cleanup.txt" || fail "cleanup did not check awdl0"
grep -q 'ok|trace removed' "$run_dir/cleanup.txt" || fail "cleanup did not check the trace"
grep -q 'per-stage loss' "$run_dir/matrix.txt" || fail "matrix summary missing"

# 4. Loaded: a concurrent tcp-bench stream is started (host sends, phone receives).
run_loss LOAD_LIST=loaded LOAD_DIR=mac2phone --
expect_status 0 "loaded cell"
grep -q 'tcp-bench send' "$lab_log" || fail "host sender was not run for the load"
grep -q 'tcp-bench recv' "$log" || fail "phone receiver was not run for the load"

# 5. A failing session fails the run, after restore. Let it end by itself so
#    the status is not replaced by this script's SIGTERM.
run_loss FAKE_SESSION_EXIT=7 MONITOR_STOP=0 --
expect_status 7 "failing monitor session"
expect_text "monitor session exited 7" "failing monitor session"

# 6. A leftover trace file is a cleanup failure (exit 3).
run_loss FAKE_TRACE_LEFT=1 --
expect_status 3 "leftover trace"
expect_text "CLEANUP FAILED: trace removed" "leftover trace"

# 7. Keepalive reaches monitor.sh and meta.txt; 0 is off.
run_loss KEEPALIVE_LIST=100 --
expect_status 0 "keepalive run"
run_dir=$(latest_run)
grep -q -- '--keepalive-ms 100' "$log" || fail "KEEPALIVE_MS did not reach monitor.sh"
kcell=$(find "$run_dir" -maxdepth 1 -type d -name '*-k100' | head -n1)
[ -n "$kcell" ] || fail "cell name has no -k100"
grep -q 'keepalive_ms=100' "$kcell/meta.txt" || fail "meta.txt lacks keepalive_ms"

# 8. Pacing off reaches the session as --no-pacing (and no budget).
run_loss PACING_LIST=0 --
expect_status 0 "pacing off"
grep -q -- '--no-pacing' "$log" || fail "PACING=0 did not reach monitor.sh"
if grep -q -- '--pace-budget' "$log"; then fail "PACING=0 was given a budget"; fi

echo "test-losstest: all cases passed"
