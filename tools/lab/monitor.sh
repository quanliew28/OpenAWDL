#!/bin/sh
# Monitor-mode capture on a rooted qcacld device (tested: Poco F3), then a
# summary of the AWDL frames in it. CHANGES DEVICE STATE while it runs:
# Android Wi-Fi off, driver restarted in global monitor mode (con_mode=4).
# Wi-Fi and the awdl_* module parameters are restored on exit, also on
# failure/INT/TERM.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/lab/monitor.sh SERIAL FREQ_MHZ SECONDS [MODE]
#
# MODE: capture (default; tcpdump, then a summary on the host),
#       node    (an owly-awdl node fed from the monitor interface, RX only),
#       node-tx (the same node also transmits action frames; kernel patch 0002),
#       node-tx-data (also its data frames; patch 0002 with the data path),
#       cycles  (CYCLES short node-tx-data sessions in one driver session,
#                each re-creating the helper vdev; every other one first
#                moves to $ALT_FREQ (default 5180) to time a channel change),
#       same-cycles (CYCLES node-tx-data sessions on one channel, no channel
#                change; each run re-creates the helper via set-channel).
# chanswitch: set-channel only, alternating with $ALT_FREQ (a control).
# Kernel log lines of the TX helper (awdl-mon-tx) are printed on exit, and a
# teardown fault during con_mode 0 (leak, recovery, BUG/WARNING/CFI) fails it.
#
# Knobs: START_VARIANT (awdl_start_variant, default 2),
#        NODE_MAC_IS_MONITOR (overrides awdl_node_mac_is_monitor, whose
#        kernel default is 1),
#        ALT_FREQ (5180), CYCLES (10), SWITCHES (6),
#        SWITCH_SPACING (chanswitch pause, default SECONDS),
#        CYCLE_GAP (cycles pause after set-channel, default 0),
#        LOCAL_MAC (awdl_monitor_local_mac, default 1: the kernel creates
#        the monitor interface, whose MAC is the node's on-air address,
#        with a locally administered MAC; checked after con_mode 4),
#        DEFER_TIMER_TX=1 (node-tx-data: --defer-timer-tx, an experiment),
#        NETIF=1 (node-tx-data: --netif, the TAP link awdl0),
#        STATE_DIR (session lock and ownership journal, default
#        /data/local/tmp/openawdl),
#        NETIF_SWEEP_SIGNATURE=1 (restore: add --sweep-signature, the explicit
#        emergency fallback that also removes table-100 objects by signature),
#        PACING=0 (node-tx-data: --no-pacing, the uncapped baseline for A/B),
#        PACE_BUDGET=N (node-tx-data: --pace-budget N, data frames per 16 TU
#        window; the tool's default is 12),
#        TRACE_ICMP=FILE (node-tx-data: --trace-icmp FILE, the opt-in ICMPv6
#        stage trace; the file stays on the device for the caller to pull),
#        PACE_AIRTIME_US=N (node-tx-data: --pace-airtime N, an estimated
#        airtime budget per 16 TU window instead of a frame budget),
#        PACE_BACKPRESSURE=0 (node-tx-data: --no-backpressure, read the TAP
#        even above the pacer's high watermark; the default pauses reads),
#        PACE_LEGACY=1 (node-tx-data: --pace-legacy, the old queue-order pacer
#        with no read pause and no window-tail check, as an A/B control),
#        PACE_AIMD=1 (node-tx-data: --pace-aimd, adapt the budget from the
#        lagging aggregate sysfs tx_errors delta; default off),
#        KEEPALIVE_MS=N (node-tx-data: --keepalive-ms N, send a small unicast
#        echo to the first valid peer every N ms; default off, 10..1000),
#        PRESENCE=share (node-tx-data: --presence share, advertise only the
#        sync master's slots on our channel; experiment, default fixed).
# The restore path runs `awdl-lab netif-cleanup`, which replays the ownership
# journal and removes only entries whose exact live object still matches.
# SIGKILL closes the TAP (address, neighbours and route go with it) but not
# the table-100 rules; the journal finds them, a signature never could.
# MONITOR_SKIP_BUILD=1 skips the cargo builds and adb push (tests only).
# MONITOR_CHECK_LOCAL_MAC=aa:bb:cc:dd:ee:ff prints local/global and exits
# (used by test-monitor.sh; it touches no device).
#
# The capture is kept outside the repo (raw captures are not committed):
# $AWDL_CAPTURES (default ~/openawdl-captures).
set -eu

# Succeeds when a MAC (aa:bb:..) has the locally administered bit (0x02 of
# the first octet) set.
is_local_mac() {
    o1=${1%%:*}
    case $o1 in [0-9a-fA-F][0-9a-fA-F]) ;; *) return 1 ;; esac
    [ $((0x$o1 & 2)) -ne 0 ]
}
if [ -n "${MONITOR_CHECK_LOCAL_MAC:-}" ]; then
    if is_local_mac "$MONITOR_CHECK_LOCAL_MAC"; then echo local; else echo global; fi
    exit 0
fi

usage="usage: monitor.sh SERIAL FREQ_MHZ SECONDS [MODE]"
serial=${1:?$usage}
freq=${2:?$usage}
seconds=${3:?$usage}
mode=${4:-capture}
case $mode in capture|node|node-tx|node-tx-data|cycles|same-cycles|chanswitch) ;; *) echo "unknown mode $mode" >&2; exit 2 ;; esac

alt_freq=${ALT_FREQ:-5180}
cycles=${CYCLES:-10}
switches=${SWITCHES:-6}
switch_spacing=${SWITCH_SPACING:-$seconds}
cycle_gap=${CYCLE_GAP:-0}
local_mac=${LOCAL_MAC:-1}
state_dir=${STATE_DIR:-/data/local/tmp/openawdl}
captures=${AWDL_CAPTURES:-$HOME/openawdl-captures}

# Kernel-log cursor and restore bookkeeping. Set before any trap so an early
# failure cannot trip set -u inside restore().
kernel_cursor=
kernel_have=0
restore_done=
restore_failed=

die() { echo "refusing: $*" >&2; exit 2; }
fail() { echo "FAILED: $*" >&2; exit 1; }

# dmesg timestamps ("[ 1234.567890]") are seconds since boot and monotonic.
# Using the last one at start as a cursor survives the ring buffer rolling
# over: if that line is gone, every retained line has a greater timestamp and
# is selected. An empty start log is have=0, which selects every later line.
last_ts() {
    awk '
        /^\[/ {
            t = $0
            sub(/^\[[[:space:]]*/, "", t)
            sub(/\].*/, "", t)
            if (t ~ /^[0-9]+\.[0-9]+$/) last = t
        }
        END { if (last != "") print last }
    '
}
new_lines() { # CURSOR HAVE; dmesg on stdin, prints only newer records
    awk -v c="$1" -v have="$2" '
        {
            t = $0
            sub(/^\[[[:space:]]*/, "", t)
            sub(/\].*/, "", t)
            if (t ~ /^[0-9]+\.[0-9]+$/) {
                seen = 0
                if (have == 0 || t + 0 > c + 0) { print; seen = 1 }
            } else if (have == 0 || seen) {
                print
            }
        }'
}
is_uint() { case ${1:-} in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
check_uint() { # name value min max
    is_uint "$2" || die "$1 must be an integer, got '$2'"
    [ ${#2} -le 6 ] || die "$1 must be $3..$4, got $2"
    { [ "$2" -ge "$3" ] && [ "$2" -le "$4" ]; } || die "$1 must be $3..$4, got $2"
}
check_uint FREQ_MHZ "$freq" 2400 7125
check_uint SECONDS "$seconds" 1 86400
check_uint ALT_FREQ "$alt_freq" 2400 7125
check_uint CYCLES "$cycles" 1 1000
check_uint SWITCHES "$switches" 1 1000
check_uint SWITCH_SPACING "$switch_spacing" 0 86400
check_uint CYCLE_GAP "$cycle_gap" 0 86400
check_uint LOCAL_MAC "$local_mac" 0 1
[ -z "${START_VARIANT:-}" ] || check_uint START_VARIANT "$START_VARIANT" 0 2
[ -z "${NODE_MAC_IS_MONITOR:-}" ] || check_uint NODE_MAC_IS_MONITOR "$NODE_MAC_IS_MONITOR" 0 1
[ -z "${PACING:-}" ] || check_uint PACING "$PACING" 0 1
[ -z "${KEEPALIVE_MS:-}" ] || check_uint KEEPALIVE_MS "$KEEPALIVE_MS" 0 1000
if [ -n "${KEEPALIVE_MS:-}" ] && [ "$KEEPALIVE_MS" != 0 ] && [ "$KEEPALIVE_MS" -lt 10 ]; then
    die "KEEPALIVE_MS must be 0 (off) or 10..1000, got $KEEPALIVE_MS"
fi
[ -z "${PACE_BUDGET:-}" ] || check_uint PACE_BUDGET "$PACE_BUDGET" 1 1024
[ -z "${PACE_AIRTIME_US:-}" ] || check_uint PACE_AIRTIME_US "$PACE_AIRTIME_US" 1 16384
[ -z "${PACE_BACKPRESSURE:-}" ] || check_uint PACE_BACKPRESSURE "$PACE_BACKPRESSURE" 0 1
[ -z "${PACE_LEGACY:-}" ] || check_uint PACE_LEGACY "$PACE_LEGACY" 0 1
[ -z "${PACE_AIMD:-}" ] || check_uint PACE_AIMD "$PACE_AIMD" 0 1
case ${PRESENCE:-fixed} in fixed|share) ;; *) die "PRESENCE must be fixed or share" ;; esac
if [ "${PACING:-1}" = 0 ]; then
    [ -z "${PACE_BUDGET:-}" ] || die "PACING=0 and PACE_BUDGET are mutually exclusive"
    [ -z "${PACE_AIRTIME_US:-}" ] || die "PACING=0 and PACE_AIRTIME_US are mutually exclusive"
    [ -z "${PACE_BACKPRESSURE:-}" ] || die "PACING=0 and PACE_BACKPRESSURE are mutually exclusive"
    [ -z "${PACE_LEGACY:-}" ] || die "PACING=0 and PACE_LEGACY are mutually exclusive"
    [ -z "${PACE_AIMD:-}" ] || die "PACING=0 and PACE_AIMD are mutually exclusive"
fi
if [ -n "${PACE_BUDGET:-}" ] && [ -n "${PACE_AIRTIME_US:-}" ]; then
    die "PACE_BUDGET and PACE_AIRTIME_US are mutually exclusive"
fi
if [ "${PACE_LEGACY:-0}" = 1 ] && [ -n "${PACE_AIRTIME_US:-}" ]; then
    die "PACE_LEGACY is frame-based; PACE_AIRTIME_US conflicts"
fi

if ! adb devices -l | awk -v s="$serial" '$1 == s && $2 == "device" && / usb:/ { found = 1 } END { exit !found }'; then
    echo "refusing: $serial is not attached over USB (adb devices -l)" >&2
    exit 2
fi

dev() { adb -s "$serial" shell su -c "'$*'"; }

if ! got_serial=$(dev "getprop ro.serialno" 2>/dev/null); then
    die "cannot read ro.serialno from $serial"
fi
got_serial=$(printf '%s' "$got_serial" | tr -d '\r\n ')
[ "$got_serial" = "$serial" ] || die "ro.serialno is '$got_serial', expected '$serial'"

expect_model=${EXPECT_MODEL:-M2012K11AG}
if ! got_model=$(dev "getprop ro.product.model" 2>/dev/null); then
    die "cannot read ro.product.model from $serial"
fi
got_model=$(printf '%s' "$got_model" | tr -d '\r\n ')
[ "$got_model" = "$expect_model" ] || die "ro.product.model is '$got_model', expected '$expect_model' (override with EXPECT_MODEL)"

# A TX mode writes frames through kernel patch 0002. build.sh pins the release
# string in .scmversion, so refuse a stock/unpatched kernel before any state
# change rather than discovering it when no frame is sent.
case $mode in
    node-tx|node-tx-data|cycles|same-cycles)
        if ! got_version=$(dev "cat /proc/version" 2>/dev/null); then
            die "cannot read /proc/version from $serial"
        fi
        case $got_version in
            *openawdl@awdl-lab*) ;;
            *) die "$mode needs the patched kernel: /proc/version lacks openawdl@awdl-lab" ;;
        esac ;;
esac

# Remember Wi-Fi before touching it: restore must leave a disabled radio off.
wifi_was=
if s=$(dev "settings get global wifi_on" 2>/dev/null); then
    case $(printf '%s' "$s" | tr -d '\r\n ') in
        1) wifi_was=1 ;;
        0) wifi_was=0 ;;
    esac
fi
if [ -z "$wifi_was" ]; then
    if s=$(dev "cmd wifi status" 2>/dev/null); then
        case $s in
            *disabled*) wifi_was=0 ;;
            *enabled*) wifi_was=1 ;;
        esac
    fi
fi
[ -n "$wifi_was" ] || die "cannot determine Android Wi-Fi state; refusing to run blind"

param_dir=/sys/module/wlan/parameters
read_param() {
    if v=$(dev "cat $1" 2>/dev/null); then
        printf '%s' "$v" | tr -d '\r\n '
    else
        printf '@absent'
    fi
}
orig_start_variant=$(read_param "$param_dir/awdl_start_variant")
orig_local_mac=$(read_param "$param_dir/awdl_monitor_local_mac")
orig_node_mac=$(read_param "$param_dir/awdl_node_mac_is_monitor")
orig_vdev_xor=$(read_param "$param_dir/awdl_vdev_mac_xor")

# The env var overrides the module parameter; the patched kernel defaults to
# 1 when the parameter is absent. Two firmware vdevs with the same MAC crash
# the driver, so refuse xor=0 with an effective node=1.
effective_node=${NODE_MAC_IS_MONITOR:-$orig_node_mac}
case $effective_node in @absent) effective_node=1 ;; esac
if [ "$effective_node" = 1 ] && [ "$orig_vdev_xor" != @absent ] && [ "$orig_vdev_xor" = 0 ]; then
    die "awdl_node_mac_is_monitor=1 with awdl_vdev_mac_xor=0 duplicates the monitor MAC in two vdevs"
fi

cd "$(dirname "$0")/../.."
lab=/data/local/tmp/awdl-lab
pcap=/data/local/tmp/awdl-monitor.pcap
param=$param_dir/con_mode
if [ "${MONITOR_SKIP_BUILD:-0}" = 1 ]; then
    echo "build/push skipped (MONITOR_SKIP_BUILD=1)"
else
    ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an NDK r26+ directory}
    bin=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -n1)
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android${ANDROID_API:-30}-clang"
    # awdl-lab links awdl-airdrop (the app backend), whose TLS stack builds C.
    export CC_aarch64_linux_android="$bin/aarch64-linux-android${ANDROID_API:-30}-clang"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    cargo build -q --release --target aarch64-linux-android -p awdl-lab
    cargo build -q --release -p awdl-lab
    adb -s "$serial" push target/aarch64-linux-android/release/awdl-lab "$lab" >/dev/null
fi

restore_fail() {
    restore_failed=1
    echo "RESTORE FAILED: $*" >&2
}

restore() {
    if [ -n "$restore_done" ]; then return 0; fi
    restore_done=1

    # A cursor just before con_mode 0 scopes the teardown-fault check to the
    # helper's destruction. If dmesg cannot be read here, fall back to the
    # start cursor and scan the whole run (already-free of faults).
    restore_cursor=$kernel_cursor
    restore_have=$kernel_have
    if d=$(dev "dmesg" 2>/dev/null); then
        restore_cursor=$(printf '%s\n' "$d" | last_ts)
        restore_have=0
        if [ -n "$restore_cursor" ]; then restore_have=1; fi
    else
        restore_fail "dmesg (cannot read the teardown cursor)"
    fi

    echo "restore: con_mode 0, original awdl params"
    dev "echo 0 > $param" 2>/dev/null || restore_fail "con_mode 0 failed"
    [ "$orig_vdev_xor" = @absent ] || dev "echo $orig_vdev_xor > $param_dir/awdl_vdev_mac_xor" 2>/dev/null || restore_fail "awdl_vdev_mac_xor failed"
    [ "$orig_node_mac" = @absent ] || dev "echo $orig_node_mac > $param_dir/awdl_node_mac_is_monitor" 2>/dev/null || restore_fail "awdl_node_mac_is_monitor failed"
    [ "$orig_start_variant" = @absent ] || dev "echo $orig_start_variant > $param_dir/awdl_start_variant" 2>/dev/null || restore_fail "awdl_start_variant failed"
    [ "$orig_local_mac" = @absent ] || dev "echo $orig_local_mac > $param_dir/awdl_monitor_local_mac" 2>/dev/null || restore_fail "awdl_monitor_local_mac failed"
    sleep 3

    # SIGKILL closes the TAP (and with it the address, neighbours and route)
    # but not the table-100 rules: replay the ownership journal and remove
    # only entries whose exact live object still matches. This is idempotent;
    # it refuses if awdl0 still exists (a live session).
    sweep=
    [ "${NETIF_SWEEP_SIGNATURE:-0}" = 1 ] && sweep=" --sweep-signature"
    if ! cleanup_out=$(dev "$lab netif-cleanup --state-dir $state_dir$sweep" 2>&1); then
        restore_fail "netif-cleanup: $(printf '%s' "$cleanup_out" | tr -d '\r')"
    fi

    # Kernel patch 0002 logs the helper vdev's life and TX counters. Print the
    # interesting lines, then fail on faults logged while the helper was torn
    # down (con_mode 0): a leak, a recovery or BUG/WARNING/CFI means restore
    # left the driver in a bad state even if every command succeeded. Do this
    # before re-enabling Wi-Fi so its own log lines are not in scope.
    if ! d=$(dev "dmesg" 2>/dev/null); then
        restore_fail "dmesg (cannot check teardown faults)"
    else
        printf '%s\n' "$d" | new_lines "$kernel_cursor" "$kernel_have" |
            grep -E 'awdl-mon-tx|CFI|Kernel panic|BUG:|WARNING:' |
            sed -E 's/([0-9a-f]{2}:){5}([0-9a-f]{2})/..:\2/g' || :
        teardown=$(printf '%s\n' "$d" | new_lines "$restore_cursor" "$restore_have" |
            grep -E 'recovery|SSR|Kernel panic|CFI failure|BUG:|WARNING:.*(qcacld|qca-wifi|cnss|wlan)|awdl-mon-tx: .*(leaked|recovery|not completed|not ready|unavailable)|monitor vdev up event time out|Set channel failed' |
            head -n 1)
        if [ -n "$teardown" ]; then
            restore_fail "teardown: $teardown"
        fi
    fi

    if [ "$wifi_was" = 1 ]; then
        adb -s "$serial" shell cmd wifi set-wifi-enabled enabled >/dev/null 2>&1 || restore_fail "Wi-Fi enable failed"
    fi
    dev "rm -f $lab $pcap" >/dev/null 2>&1 || restore_fail "removing $lab/$pcap failed"
    return 0
}

finish() {
    rc=$1
    restore
    # A failed restore is itself a failure: keep the run's code if it already
    # failed, else report 3.
    if [ -n "$restore_failed" ] && [ "$rc" -eq 0 ]; then
        rc=3
    fi
    exit "$rc"
}
trap 'finish $?' EXIT
trap 'finish 130' INT
trap 'finish 143' TERM

if ! dmesg_at_start=$(dev "dmesg" 2>/dev/null); then
    fail "dmesg (cannot read the kernel log for the fault cursor)"
fi
kernel_cursor=$(printf '%s\n' "$dmesg_at_start" | last_ts)
if [ -n "$kernel_cursor" ]; then kernel_have=1; fi

check_faults() {
    if ! dmesg_now=$(dev "dmesg" 2>/dev/null); then
        fail "dmesg"
    fi
    new=$(printf '%s\n' "$dmesg_now" | new_lines "$kernel_cursor" "$kernel_have")
    line=$(printf '%s\n' "$new" | grep -E 'recovery|SSR|Kernel panic|CFI failure|BUG:|WARNING:.*(qcacld|qca-wifi|cnss|wlan)|awdl-mon-tx: .*(recovery|leaked|not completed|not ready|unavailable)|monitor vdev up event time out|Set channel failed' | head -n 1)
    if [ -n "$line" ]; then
        echo "STOP: firmware/kernel fault: $line" >&2
        exit 1
    fi
}

run_session() { # extra args; filter=yes prints only the interesting lines
    if ! raw=$(dev "RUST_BACKTRACE=1 $lab mon-session --ifname $ifname --freq $freq --seconds $seconds $1 2>&1; echo \"mon-session exit \$?\""); then
        fail "mon-session (adb)"
    fi
    if [ "$2" = filter ]; then
        printf '%s\n' "$raw" | grep -E "RESULT|^tx:|master error\\| radio-txdelay|peer (up|down)" || :
    else
        printf '%s\n' "$raw"
    fi
    code=$(printf '%s\n' "$raw" | tr -d '\r' | sed -n 's/^mon-session exit \([0-9][0-9]*\)$/\1/p' | tail -n 1)
    [ -n "$code" ] || fail "mon-session (no exit status)"
    if [ "$code" -ne 0 ]; then
        echo "FAILED: mon-session exit $code" >&2
        exit "$code"
    fi
    check_faults
}

# Experiment knobs of kernel patch 0002, if set.
[ -z "${START_VARIANT:-}" ] || dev "echo $START_VARIANT > $param_dir/awdl_start_variant" || fail "set awdl_start_variant=$START_VARIANT"
[ -z "${NODE_MAC_IS_MONITOR:-}" ] || dev "echo $NODE_MAC_IS_MONITOR > $param_dir/awdl_node_mac_is_monitor" || fail "set awdl_node_mac_is_monitor=$NODE_MAC_IS_MONITOR"
# Read when the monitor adapter is created (con_mode 4 below).
if [ "$orig_local_mac" = @absent ]; then
    [ "$local_mac" = 0 ] || die "kernel lacks awdl_monitor_local_mac (old patch 0002); set LOCAL_MAC=0 to run anyway"
else
    dev "echo $local_mac > $param_dir/awdl_monitor_local_mac" || fail "set awdl_monitor_local_mac=$local_mac"
fi

# In global monitor mode Android does not set the country: the driver falls
# back to a default (seen: CN). Take Android's and hand it to the driver.
cc=$(adb -s "$serial" shell cmd wifi get-country-code 2>/dev/null | tr -d '\r' | grep -oE '[A-Z]{2}$') || cc=
[ -n "$cc" ] || die "no country code from Android"
echo "country: $cc"

echo "Wi-Fi off, con_mode 4"
adb -s "$serial" shell cmd wifi set-wifi-enabled disabled >/dev/null || fail "cmd wifi set-wifi-enabled disabled"
sleep 4
dev "echo 4 > $param" || fail "set con_mode 4"
sleep 4
now=$(dev "cat $param" 2>/dev/null) || fail "read con_mode"
echo "con_mode now: $now"
dev "$lab set-country --alpha2 $cc" || fail "set-country $cc"
# The driver recreates the monitor interface after a country change.
ifname=; tries=0
while [ -z "$ifname" ] && [ "$tries" -lt 20 ]; do
    sleep 1
    out=$(dev "$lab status" 2>/dev/null) || fail "awdl-lab status"
    ifname=$(printf '%s\n' "$out" | tr -d '\r' | awk '$3 == "type=MONITOR" { print $1; exit }')
    tries=$((tries + 1))
done
[ -n "$ifname" ] || fail "no MONITOR interface appeared"
dev "$lab status" || fail "awdl-lab status"
addr=$(dev "cat /sys/class/net/$ifname/address" 2>/dev/null) || fail "read $ifname MAC"
addr=$(printf '%s' "$addr" | tr -d '\r\n ')
case $addr in ??:??:??:??:??:??) ;; *) fail "read $ifname MAC" ;; esac
if is_local_mac "$addr"; then
    echo "monitor MAC: locally administered (..:${addr##*:})"
elif [ "$local_mac" = 1 ]; then
    fail "monitor MAC is globally administered although awdl_monitor_local_mac=1"
else
    echo "monitor MAC: globally administered (LOCAL_MAC=0)"
fi
dev "ip link set $ifname up" || fail "ip link set $ifname up"
if [ "$mode" = chanswitch ]; then
    # Channel changes only, no session: $freq and $ALT_FREQ alternately,
    # SWITCHES times (default 6), SWITCH_SPACING apart (default $SECONDS).
    n=$switches; alt=$alt_freq; i=1
    while [ "$i" -le "$n" ]; do
        f=$freq; [ $((i % 2)) = 0 ] && f=$alt
        echo "switch $i/$n to $f"
        dev "$lab set-channel --ifname $ifname --freq $f" || fail "set-channel --freq $f"
        check_faults
        [ "$i" -ge "$n" ] || sleep "$switch_spacing"
        i=$((i + 1))
    done
    exit 0
fi
if [ "$mode" = same-cycles ]; then
    # CYCLES node-tx-data sessions on one channel: no channel change. Each
    # mon-session calls set-channel, which re-creates the TX helper; a clean
    # loop isolates helper create/delete from channel switching.
    n=$cycles; i=1
    while [ "$i" -le "$n" ]; do
        echo "same-channel cycle $i/$n"
        run_session "--tx --name awdl-lab --data" filter
        [ "$cycle_gap" = 0 ] || sleep "$cycle_gap"
        i=$((i + 1))
    done
    exit 0
fi
if [ "$mode" = cycles ]; then
    n=$cycles; alt=$alt_freq; i=1
    while [ "$i" -le "$n" ]; do
        echo "cycle $i/$n"
        if [ $((i % 2)) = 0 ]; then
            dev "$lab set-channel --ifname $ifname --freq $alt" || fail "set-channel --freq $alt"
            [ "$cycle_gap" = 0 ] || sleep "$cycle_gap"
        fi
        run_session "--tx --name awdl-lab --data" filter
        i=$((i + 1))
    done
    exit 0
fi
if [ "$mode" != capture ]; then
    tx=""
    [ "$mode" = node-tx ] && tx="--tx --name awdl-lab"
    [ "$mode" = node-tx-data ] && tx="--tx --name awdl-lab --data"
    [ "$mode" = node-tx-data ] && [ "${DEFER_TIMER_TX:-0}" = 1 ] && tx="$tx --defer-timer-tx"
    [ "$mode" = node-tx-data ] && [ "${NETIF:-0}" = 1 ] && tx="$tx --netif --state-dir $state_dir"
    [ "$mode" = node-tx-data ] && [ "${PACING:-1}" = 0 ] && tx="$tx --no-pacing"
    [ "$mode" = node-tx-data ] && [ -n "${PACE_BUDGET:-}" ] && tx="$tx --pace-budget $PACE_BUDGET"
    [ "$mode" = node-tx-data ] && [ -n "${TRACE_ICMP:-}" ] && tx="$tx --trace-icmp $TRACE_ICMP"
    [ "$mode" = node-tx-data ] && [ -n "${KEEPALIVE_MS:-}" ] && [ "$KEEPALIVE_MS" != 0 ] && tx="$tx --keepalive-ms $KEEPALIVE_MS"
    [ "$mode" = node-tx-data ] && [ -n "${PACE_AIRTIME_US:-}" ] && tx="$tx --pace-airtime $PACE_AIRTIME_US"
    [ "$mode" = node-tx-data ] && [ "${PACE_BACKPRESSURE:-1}" = 0 ] && tx="$tx --no-backpressure"
    [ "$mode" = node-tx-data ] && [ "${PACE_LEGACY:-0}" = 1 ] && tx="$tx --pace-legacy"
    [ "$mode" = node-tx-data ] && [ "${PACE_AIMD:-0}" = 1 ] && tx="$tx --pace-aimd"
    [ "$mode" = node-tx-data ] && [ "${PRESENCE:-fixed}" = share ] && tx="$tx --presence share"
    run_session "$tx" all
    exit 0
fi
dev "$lab set-channel --ifname $ifname --freq $freq" || fail "set-channel --freq $freq"
check_faults
echo "capturing $seconds s on $ifname ($freq MHz)"
if ! raw=$(dev "timeout $seconds tcpdump -i $ifname -s 0 -w $pcap 2>&1; echo \"tcpdump exit \$?\""); then
    fail "tcpdump (adb)"
fi
printf '%s\n' "$raw" | grep -v '^tcpdump exit ' | tail -n 2 || :
code=$(printf '%s\n' "$raw" | tr -d '\r' | sed -n 's/^tcpdump exit \([0-9][0-9]*\)$/\1/p' | tail -n 1)
[ -n "$code" ] || fail "tcpdump (no exit status)"
case $code in 0|124) ;; *) fail "tcpdump exit $code" ;; esac
check_faults

mkdir -p "$captures"
out="$captures/monitor-$freq-$(date +%Y%m%d-%H%M%S).pcap"
adb -s "$serial" pull "$pcap" "$out" >/dev/null || fail "adb pull $pcap"
echo "capture: $out"
target/release/awdl-lab pcap --file "$out" --examples "${AWDL_EXAMPLES:-15}" || fail "awdl-lab pcap"
