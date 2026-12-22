#!/bin/sh
# Regression tests for monitor.sh with a fake adb on PATH. No phone, NDK or
# cargo is needed: MONITOR_SKIP_BUILD=1 skips the builds and the push. The
# fake device logs every adb call so the test can check what was restored.
#
#   sh tools/lab/test-monitor.sh
set -eu

here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
monitor=$here/monitor.sh
tmp=$(mktemp -d "${TMPDIR:-/tmp}/test-monitor.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
log=$tmp/adb.log
: > "$log"
dmesg_dir=$tmp/dmesg
mkdir "$dmesg_dir"

# Start a case: fresh adb log and a fresh, empty fake dmesg (one file per
# dmesg call: $dmesg_dir/1, /2, ...; the call counter is reset per run).
begin() {
    : > "$log"
    rm -rf "$dmesg_dir"
    mkdir "$dmesg_dir"
}
dmesg_at() { # N LINE... -- fake dmesg output for call N
    n=$1; shift
    printf '%s\n' "$@" > "$dmesg_dir/$n"
}

# Timing is not under test; keep the regression test fast.
cat > "$tmp/bin/sleep" <<'STUB'
#!/bin/sh
exit 0
STUB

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
    "cat /proc/version") printf '%s\n' "${FAKE_VERSION:-Linux version 4.19.325-cip135-st19-perf-g2fbe35cee4e6 (openawdl@awdl-lab) #1 SMP PREEMPT}" ;;
    "settings get global wifi_on") printf '%s\n' "${FAKE_WIFI_ON:-1}" ;;
    "cmd wifi status")
        if [ "${FAKE_WIFI_ON:-1}" = 1 ]; then echo "Wi-Fi is enabled"; else echo "Wi-Fi is disabled"; fi ;;
    "cmd wifi get-country-code") echo "US" ;;
    "cmd wifi set-wifi-enabled disabled"|"cmd wifi set-wifi-enabled enabled") : ;;
    "cat /sys/module/wlan/parameters/awdl_start_variant") printf '%s\n' "${FAKE_START_VARIANT:-2}" ;;
    "cat /sys/module/wlan/parameters/awdl_node_mac_is_monitor") printf '%s\n' "${FAKE_NODE:-1}" ;;
    "cat /sys/module/wlan/parameters/awdl_vdev_mac_xor") printf '%s\n' "${FAKE_XOR:-1}" ;;
    "cat /sys/module/wlan/parameters/awdl_monitor_local_mac")
        if [ "${FAKE_LOCAL_PARAM:-1}" = absent ]; then exit 1; fi
        printf '%s\n' "${FAKE_LOCAL_PARAM:-1}" ;;
    "cat /sys/module/wlan/parameters/con_mode") echo 0 ;;
    "cat /sys/class/net/"*"/address") printf '%s\n' "${FAKE_MAC:-02:11:22:33:44:55}" ;;
    "echo 4 > "*"con_mode") exit "${FAKE_CONMODE4_EXIT:-0}" ;;
    "echo 0 > "*"con_mode") exit "${FAKE_CONMODE0_EXIT:-0}" ;;
    "dmesg")
        # One scripted output per dmesg call; FAKE_FAULT appears from call 2.
        n=0
        if [ -n "${FAKE_DMESG_DIR:-}" ]; then
            mkdir -p "$FAKE_DMESG_DIR" 2>/dev/null || :
            if [ -f "$FAKE_DMESG_DIR/calls" ]; then n=$(cat "$FAKE_DMESG_DIR/calls"); fi
            n=$((n + 1))
            printf '%s\n' "$n" > "$FAKE_DMESG_DIR/calls"
            if [ -f "$FAKE_DMESG_DIR/$n" ]; then cat "$FAKE_DMESG_DIR/$n"; fi
        fi
        if [ -n "${FAKE_FAULT:-}" ] && [ "$n" -gt 1 ]; then printf '%s\n' "$FAKE_FAULT"; fi ;;
    *"mon-session"*)
        printf 'RESULT mon-session\n'
        printf 'mon-session exit %s\n' "${FAKE_SESSION_EXIT:-0}" ;;
    *"set-channel"*) exit "${FAKE_SETCHANNEL_EXIT:-0}" ;;
    *"netif-cleanup"*) exit "${FAKE_NETIF_CLEANUP_EXIT:-0}" ;;
    *"awdl-lab status"*) echo "wlan1 up type=MONITOR" ;;
    *) : ;;
esac
exit 0
FAKE
chmod +x "$tmp/bin/adb" "$tmp/bin/sleep"

fail() { echo "FAIL: $*" >&2; exit 1; }
show() { printf '%s\n' "$out"; }

# run_monitor [NAME=value ...] -- monitor args...
# Runs monitor.sh with the fake adb; sets $out and $st.
run_monitor() {
    envs=
    while [ $# -gt 0 ] && [ "$1" != -- ]; do
        envs="$envs $1"
        shift
    done
    [ $# -gt 0 ] && shift
    rm -f "$dmesg_dir/calls"
    # shellcheck disable=SC2086
    set +e
    out=$(env PATH="$tmp/bin:$PATH" FAKE_LOG="$log" FAKE_DMESG_DIR="$dmesg_dir" MONITOR_SKIP_BUILD=1 $envs sh "$monitor" "$@" 2>&1)
    st=$?
    set -e
}

expect_status() { [ "$st" -eq "$1" ] || { show; fail "$2: exit $st, wanted $1"; }; }
expect_text() { printf '%s\n' "$out" | grep -q "$1" || { show; fail "$2: missing '$1'"; }; }

begin
run_monitor FAKE_SERIAL=deadbeef -- 0123abcd 5745 60 node
expect_status 2 "wrong ro.serialno"
expect_text "ro.serialno" "wrong ro.serialno"

begin
run_monitor FAKE_MODEL=Pixel -- 0123abcd 5745 60 node
expect_status 2 "wrong model"
expect_text "ro.product.model" "wrong model"

begin
run_monitor -- 0123abcd 5745 abc node
expect_status 2 "non-numeric SECONDS"
expect_text "SECONDS" "non-numeric SECONDS"

begin
run_monitor START_VARIANT=3 -- 0123abcd 5745 60 node
expect_status 2 "bad START_VARIANT"
expect_text "START_VARIANT" "bad START_VARIANT"

begin
run_monitor -- 0123abcd 100 60 node
expect_status 2 "out-of-range FREQ_MHZ"
expect_text "FREQ_MHZ" "out-of-range FREQ_MHZ"

begin
run_monitor NODE_MAC_IS_MONITOR=1 FAKE_XOR=0 FAKE_NODE=0 -- 0123abcd 5745 60 node
expect_status 2 "node=1 with xor=0"
expect_text "awdl_vdev_mac_xor" "node=1 with xor=0"

# The parameter's new default is 1, so an unset override still refuses xor=0.
begin
run_monitor FAKE_XOR=0 FAKE_NODE=1 -- 0123abcd 5745 60 node
expect_status 2 "effective node=1 with xor=0"
expect_text "awdl_vdev_mac_xor" "effective node=1 with xor=0"

# Locally administered bit: 0x02 of the first octet.
[ "$(MONITOR_CHECK_LOCAL_MAC=00:11:22:33:44:55 sh "$monitor")" = global ] || fail "00:.. is global"
[ "$(MONITOR_CHECK_LOCAL_MAC=02:11:22:33:44:55 sh "$monitor")" = local ] || fail "02:.. is local"
[ "$(MONITOR_CHECK_LOCAL_MAC=9e:11:22:33:44:55 sh "$monitor")" = local ] || fail "9e:.. is local"
[ "$(MONITOR_CHECK_LOCAL_MAC=9c:11:22:33:44:55 sh "$monitor")" = global ] || fail "9c:.. is global"

# A globally administered monitor MAC with LOCAL_MAC=1 fails before the session.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_MAC=9c:11:22:33:44:55 -- 0123abcd 5745 1 node
expect_status 1 "global monitor MAC"
expect_text "FAILED: monitor MAC is globally administered" "global monitor MAC"
if grep -q 'mon-session' "$log"; then fail "ran a session with a global MAC"; fi

# An old kernel without awdl_monitor_local_mac is refused unless LOCAL_MAC=0.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_LOCAL_PARAM=absent -- 0123abcd 5745 1 node
expect_status 2 "kernel without awdl_monitor_local_mac"

# A TX mode on a stock/unpatched kernel is refused before any state change.
begin
run_monitor FAKE_VERSION=stock-kernel-4.19.325 \
    -- 0123abcd 5745 1 node-tx
expect_status 2 "unpatched kernel with a TX mode"
expect_text "openawdl@awdl-lab" "unpatched kernel message"
if grep -q 'set-wifi-enabled disabled' "$log"; then fail "changed state before refusing an unpatched kernel"; fi
if grep -q 'echo .* > /sys/module/wlan/parameters/' "$log"; then fail "wrote a kernel parameter before refusing an unpatched kernel"; fi

# Wi-Fi on: restore re-enables it and restores the awdl_* values; the
# kernel parameter is set before con_mode 4 and the MAC checked after.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_MAC=9e:11:22:33:44:55 -- 0123abcd 5745 1 node
expect_status 0 "successful node session"
expect_text "monitor MAC: locally administered (..:55)" "monitor MAC message"
[ "$(awk '/awdl_monitor_local_mac/ && /echo 1/ { print NR; exit }' "$log")" -lt "$(awk '/echo 4 > .*con_mode/ { print NR; exit }' "$log")" ] || fail "awdl_monitor_local_mac not set before con_mode 4"
if grep -q 'ip link set dev .* address' "$log"; then fail "changed the MAC from userspace"; fi
grep -q 'set-wifi-enabled disabled' "$log" || fail "did not disable Wi-Fi"
grep -q 'set-wifi-enabled enabled' "$log" || fail "did not re-enable Wi-Fi that was on"
[ "$(awk '/set-wifi-enabled/ { last = $NF } END { print last }' "$log")" = enabled ] || fail "Wi-Fi was not last enabled"
grep -q 'echo 1 > /sys/module/wlan/parameters/awdl_vdev_mac_xor' "$log" || fail "did not restore awdl_vdev_mac_xor"
grep -q 'echo 1 > /sys/module/wlan/parameters/awdl_node_mac_is_monitor' "$log" || fail "did not restore awdl_node_mac_is_monitor"
grep -q 'echo 2 > /sys/module/wlan/parameters/awdl_start_variant' "$log" || fail "did not restore awdl_start_variant"
[ "$(grep -c 'echo 1 > /sys/module/wlan/parameters/awdl_monitor_local_mac' "$log")" -eq 2 ] || fail "did not set and restore awdl_monitor_local_mac"
[ "$(grep -c 'echo 0 > /sys/module/wlan/parameters/con_mode' "$log")" -eq 1 ] || fail "restore ran more than once"
grep -q 'awdl-lab netif-cleanup --state-dir /data/local/tmp/openawdl' "$log" || fail "restore did not use journal recovery in the state dir"
if grep -q -- '--sweep-signature' "$log"; then fail "signature sweep is on by default"; fi

# Wi-Fi off: restore must leave it off.
begin
run_monitor FAKE_WIFI_ON=0 -- 0123abcd 5745 1 node
expect_status 0 "successful node session with Wi-Fi off"
grep -q 'set-wifi-enabled disabled' "$log" || fail "did not disable Wi-Fi"
if grep -q 'set-wifi-enabled enabled' "$log"; then fail "re-enabled Wi-Fi that was off"; fi
[ "$(awk '/set-wifi-enabled/ { last = $NF } END { print last }' "$log")" = disabled ] || fail "Wi-Fi was not left disabled"

# A failing mon-session makes monitor.sh exit with its status, after restore.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_SESSION_EXIT=7 -- 0123abcd 5745 60 node
expect_status 7 "failing mon-session"
expect_text "FAILED: mon-session exit 7" "failing mon-session"
grep -q 'set-wifi-enabled enabled' "$log" || fail "did not restore Wi-Fi after failure"

# A firmware fault line after the session stops the run (empty start log).
begin
dmesg_at 2 '[ 12.300000] wlan: firmware recovery started'
run_monitor FAKE_WIFI_ON=1 -- 0123abcd 5745 60 node
expect_status 1 "firmware fault"
expect_text "STOP: firmware/kernel fault:" "firmware fault"

# Ring-buffer rollover: the cursor line (110.0) is gone from the second read;
# only timestamp comparison still selects the new fault (111.0, 112.0).
begin
dmesg_at 1 '[ 100.000000] old line one' '[ 110.000000] old line two (cursor)'
dmesg_at 2 '[ 111.000000] new line after rollover' '[ 112.000000] wlan: firmware recovery started'
run_monitor -- 0123abcd 5745 60 node
expect_status 1 "kernel log rollover"
expect_text "STOP: firmware/kernel fault:.*firmware recovery" "kernel log rollover fault"

# A failing hardware command (set con_mode 4) fails the run.
begin
run_monitor FAKE_CONMODE4_EXIT=1 -- 0123abcd 5745 1 node
expect_status 1 "con_mode 4 command failure"
expect_text "FAILED: set con_mode 4" "con_mode 4 command failure"

# A failed restore is a failure even when the run itself succeeded: exit 3.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_CONMODE0_EXIT=1 -- 0123abcd 5745 1 node
expect_status 3 "cleanup failure"
expect_text "RESTORE FAILED: con_mode 0 failed" "cleanup failure"

# ... but an earlier failure keeps its own code.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_SESSION_EXIT=7 FAKE_CONMODE0_EXIT=1 -- 0123abcd 5745 1 node
expect_status 7 "cleanup failure keeps the original code"
expect_text "RESTORE FAILED: con_mode 0 failed" "cleanup failure keeps the original code"

# A failed netif sweep is a restore failure: a killed session's rules would
# otherwise outlive the run unnoticed.
begin
run_monitor FAKE_WIFI_ON=1 FAKE_NETIF_CLEANUP_EXIT=1 -- 0123abcd 5745 1 node
expect_status 3 "netif cleanup failure"
expect_text "RESTORE FAILED: netif-cleanup" "netif cleanup failure"

# The journal lives in STATE_DIR and recovery uses it; the signature sweep is
# only added when explicitly requested as the emergency fallback.
begin
run_monitor STATE_DIR=/data/local/tmp/other -- 0123abcd 5745 1 node
expect_status 0 "custom state dir session"
grep -q 'netif-cleanup --state-dir /data/local/tmp/other' "$log" || fail "STATE_DIR did not reach netif-cleanup"
begin
run_monitor NETIF_SWEEP_SIGNATURE=1 -- 0123abcd 5745 1 node
expect_status 0 "emergency signature sweep"
grep -q 'netif-cleanup --state-dir /data/local/tmp/openawdl --sweep-signature' "$log" || fail "NETIF_SWEEP_SIGNATURE did not reach netif-cleanup"

# --netif passes the state dir so the session holds the lock and writes the
# journal in the same place recovery reads.
begin
run_monitor NETIF=1 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with netif"
grep -q -- 'mon-session .*--netif --state-dir /data/local/tmp/openawdl' "$log" || fail "--netif did not pass the state dir"

# A fault logged during teardown (con_mode 0) fails the run even when every
# restore command succeeded. Call 3 is the teardown cursor, call 4 is after.
begin
dmesg_at 3 '[ 100.000000] before teardown'
dmesg_at 4 '[ 101.000000] awdl-mon-tx: close: leaked 2 never-completed TX buffers (no DMA fence), vdev 3 (was started)'
run_monitor -- 0123abcd 5745 1 node
expect_status 3 "teardown fault"
expect_text "RESTORE FAILED: teardown:.*leaked" "teardown fault"

# Node TX with data: the pacing knobs reach mon-session; A/B needs the
# baseline (--no-pacing) and an explicit budget.
begin
run_monitor -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data session"
if grep -q -- '--no-pacing' "$log"; then fail "pacing was disabled by default"; fi

begin
run_monitor PACING=0 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data without pacing"
grep -q -- 'mon-session .*--data --no-pacing' "$log" || fail "PACING=0 did not pass --no-pacing"

begin
run_monitor PACE_BUDGET=2 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with a budget"
grep -q -- 'mon-session .*--data --pace-budget 2' "$log" || fail "PACE_BUDGET did not reach mon-session"

begin
run_monitor PACING=0 PACE_BUDGET=2 -- 0123abcd 5745 1 node-tx-data
expect_status 2 "PACING=0 with a budget is refused"

# The ICMP trace knob reaches mon-session; it is off by default.
begin
run_monitor -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data without a trace"
if grep -q -- '--trace-icmp' "$log"; then fail "trace was on by default"; fi

begin
run_monitor TRACE_ICMP=/data/local/tmp/icmp-trace.txt -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with an ICMP trace"
grep -q -- 'mon-session .*--trace-icmp /data/local/tmp/icmp-trace.txt' "$log" ||
    fail "TRACE_ICMP did not reach mon-session"

# The keepalive knob reaches mon-session only when nonzero; 0 is off.
begin
run_monitor KEEPALIVE_MS=100 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with keepalive"
grep -q -- 'mon-session .*--keepalive-ms 100' "$log" ||
    fail "KEEPALIVE_MS did not reach mon-session"

begin
run_monitor KEEPALIVE_MS=0 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "keepalive off"
if grep -q -- '--keepalive-ms' "$log"; then fail "KEEPALIVE_MS=0 passed the flag"; fi

begin
run_monitor KEEPALIVE_MS=5 -- 0123abcd 5745 1 node-tx-data
expect_status 2 "keepalive below 10"
expect_text "KEEPALIVE_MS" "keepalive below 10"

begin
run_monitor PACE_AIRTIME_US=4000 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with an airtime budget"
grep -q -- 'mon-session .*--data --pace-airtime 4000' "$log" ||
    fail "PACE_AIRTIME_US did not reach mon-session"

begin
run_monitor PACE_BUDGET=2 PACE_AIRTIME_US=4000 -- 0123abcd 5745 1 node-tx-data
expect_status 2 "frame and airtime budgets together are refused"

begin
run_monitor PACE_BACKPRESSURE=0 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data without read backpressure"
grep -q -- 'mon-session .*--data --no-backpressure' "$log" ||
    fail "PACE_BACKPRESSURE=0 did not reach mon-session"

begin
run_monitor PACE_LEGACY=1 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with the legacy pacer"
grep -q -- 'mon-session .*--data --pace-legacy' "$log" ||
    fail "PACE_LEGACY did not reach mon-session"

begin
run_monitor PACE_AIMD=1 -- 0123abcd 5745 1 node-tx-data
expect_status 0 "node-tx-data with AIMD"
grep -q -- 'mon-session .*--data --pace-aimd' "$log" ||
    fail "PACE_AIMD did not reach mon-session"

begin
run_monitor PACING=0 PACE_AIMD=1 -- 0123abcd 5745 1 node-tx-data
expect_status 2 "PACING=0 with AIMD is refused"

# same-cycles: CYCLES node-tx-data sessions on one channel, no switch to
# ALT_FREQ; each mon-session re-creates the helper via set-channel.
begin
run_monitor CYCLES=2 -- 0123abcd 5745 1 same-cycles
expect_status 0 "same-cycles session"
[ "$(grep -c 'mon-session' "$log")" -eq 2 ] || fail "same-cycles did not run CYCLES sessions"
if grep -q 'set-channel.*--freq 5180' "$log"; then fail "same-cycles changed channel"; fi
[ "$(grep -c -- '--data' "$log")" -eq 2 ] || fail "same-cycles did not send data frames"

# cycles still alternates: cycle 2 moves to ALT_FREQ before its session.
begin
run_monitor CYCLES=2 ALT_FREQ=5180 -- 0123abcd 5745 1 cycles
expect_status 0 "cycles session"
grep -q 'set-channel --ifname wlan1 --freq 5180' "$log" || fail "cycles did not switch channel"
[ "$(grep -c 'mon-session' "$log")" -eq 2 ] || fail "cycles did not run CYCLES sessions"

echo "test-monitor: all cases passed"
