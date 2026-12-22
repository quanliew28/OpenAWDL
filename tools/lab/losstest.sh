#!/bin/sh
# Localise the asymmetric ICMPv6 loss (Mac->phone vs phone->Mac) with the
# opt-in stage trace. One `node-tx-data` monitor session per matrix cell,
# ping both directions with the same payload/interval, an optional
# concurrent `tcp-bench` stream, then the trace and ping output are joined
# by tools/lab/icmp_trace.py.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/lab/losstest.sh SERIAL FREQ_MHZ
#
# CHANGES DEVICE STATE: every cell starts `NETIF=1 monitor.sh ... node-tx-data`
# (Wi-Fi off, con_mode 4), stops it with SIGTERM when the pings finish, and
# monitor.sh restores the device. The trace file stays on the device until
# this script pulls and removes it.
#
# Matrix knobs (space-separated lists; the cross product is run):
#   MATRIX=quick (default) or full. quick screens PACING x LOAD at one
#   interval/payload/duration; full is the whole controlled matrix:
#   PACING_LIST="1 0" LOAD_LIST="idle loaded"
#   INTERVALS="1 0.2" PAYLOADS="56 1000" DURATIONS="60 300"
#   KEEPALIVE_LIST="0 100 50 20" (0 = off; cell names get -kN).
#   Override any list directly; DURATION is the quick duration (60).
# Other knobs: PING_COUNT (default DURATION/interval, at least 5),
#   START_MARGIN (40 s added after both pings, which run one after the
#   other; the session is 2*DURATION + START_MARGIN),
#   PACE_BUDGET (12), LOAD_DIR (mac2phone; or phone2mac), LOAD_SIZE
#   (10 MiB), LOAD_TIMEOUT (30 s), SEED (1), BASE_PORT (9300),
#   MAC_LOG (1: `log stream` the Mac's AWDL lines into each cell),
#   TRACE_PHONE (/data/local/tmp/icmp-trace.txt),
#   AWDL_CAPTURES (~/openawdl-captures),
#   MONITOR_SKIP_BUILD=1, AWDL_LAB_HOST, PLAN_ONLY=1 (print the cells and
#   exit without touching a device; used by test-losstest.sh).
#
# A ping loss is data, not a harness failure. The script exits nonzero only
# when a session, a trace pull, the correlator or the restore failed.
set -eu

usage="usage: losstest.sh SERIAL FREQ_MHZ"
serial=${1:?$usage}
freq=${2:?$usage}

matrix=${MATRIX:-quick}
duration=${DURATION:-60}
start_margin=${START_MARGIN:-40}
ping_count=${PING_COUNT:-}
pace_budget=${PACE_BUDGET:-12}
load_dir=${LOAD_DIR:-mac2phone}
load_size=${LOAD_SIZE:-10485760}
load_timeout=${LOAD_TIMEOUT:-30}
seed=${SEED:-1}
base_port=${BASE_PORT:-9300}
mac_log=${MAC_LOG:-1}
monitor_stop=${MONITOR_STOP:-1}
trace_phone=${TRACE_PHONE:-/data/local/tmp/icmp-trace.txt}
captures=${AWDL_CAPTURES:-$HOME/openawdl-captures}
host_lab=${AWDL_LAB_HOST:-}
remote=/data/local/tmp/awdl-lab
plan_only=${PLAN_ONLY:-0}
keepalive_list=${KEEPALIVE_LIST:-0}

case $matrix in
    quick)
        pacing_list=${PACING_LIST:-"1 0"}
        load_list=${LOAD_LIST:-"idle loaded"}
        intervals=${INTERVALS:-1}
        payloads=${PAYLOADS:-56}
        durations=${DURATIONS:-$duration}
        ;;
    full)
        pacing_list=${PACING_LIST:-"1 0"}
        load_list=${LOAD_LIST:-"idle loaded"}
        intervals=${INTERVALS:-"1 0.2"}
        payloads=${PAYLOADS:-"56 1000"}
        durations=${DURATIONS:-"60 300"}
        ;;
    *) echo "unknown MATRIX $matrix (quick or full)" >&2; exit 2 ;;
esac

die() { echo "refusing: $*" >&2; exit 2; }
fail() { echo "FAILED: $*" >&2; exit 1; }
is_uint() { case ${1:-} in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
check_uint() { # name value min max
    is_uint "$2" || die "$1 must be an integer, got '$2'"
    { [ "$2" -ge "$3" ] && [ "$2" -le "$4" ]; } || die "$1 must be $3..$4, got $2"
}
check_uint FREQ_MHZ "$freq" 2400 7125
check_uint DURATION "$duration" 1 3600
check_uint START_MARGIN "$start_margin" 0 3600
check_uint PACE_BUDGET "$pace_budget" 1 1024
check_uint LOAD_SIZE "$load_size" 1 1073741824
check_uint LOAD_TIMEOUT "$load_timeout" 1 3600
check_uint SEED "$seed" 0 4294967295
check_uint BASE_PORT "$base_port" 1024 60000
[ -z "$ping_count" ] || check_uint PING_COUNT "$ping_count" 1 10000
check_uint MONITOR_STOP "$monitor_stop" 0 1
case $load_dir in mac2phone|phone2mac) ;; *) die "LOAD_DIR must be mac2phone or phone2mac" ;; esac

# The matrix, expanded once so PLAN_ONLY and the run use exactly the same
# cells and the loop is not a pipeline (the exit status must survive).
plan=$(mktemp "${TMPDIR:-/tmp}/losstest-plan.XXXXXX")
trap 'rm -f "$plan"' EXIT
for d in $durations; do
    check_uint DURATION "$d" 1 3600
    for pacing in $pacing_list; do
        case $pacing in 0|1) ;; *) die "PACING_LIST entries must be 0 or 1" ;; esac
        for load in $load_list; do
            case $load in idle|loaded) ;; *) die "LOAD_LIST entries must be idle or loaded" ;; esac
            for interval in $intervals; do
                case $interval in
                    ''|*[!0-9.]*) die "INTERVALS entries must be numbers, got '$interval'" ;;
                esac
                for payload in $payloads; do
                    check_uint PAYLOAD "$payload" 1 65535
                    for keepalive in $keepalive_list; do
                        check_uint KEEPALIVE_MS "$keepalive" 0 1000
                        if [ "$keepalive" != 0 ] && [ "$keepalive" -lt 10 ]; then
                            die "KEEPALIVE_LIST entries must be 0 (off) or 10..1000"
                        fi
                        printf '%s %s %s %s %s %s\n' \
                            "$d" "$pacing" "$load" "$interval" "$payload" "$keepalive"
                    done
                done
            done
        done
    done
done > "$plan"
cells=$(wc -l < "$plan" | tr -d ' ')
[ "$cells" -gt 0 ] || die "the matrix is empty"

if [ "$plan_only" = 1 ]; then
    echo "losstest plan: $cells cell(s)"
    while read -r d pacing load interval payload keepalive; do
        echo "cell duration=${d}s pacing=$pacing load=$load interval=${interval}s payload=${payload}B keepalive=${keepalive}ms"
    done < "$plan"
    exit 0
fi

cd "$(dirname "$0")/../.."
stamp=$(date +%Y%m%d-%H%M%S)
run_root=$captures/phase7/losstest-$stamp
mkdir -p "$run_root"
log=$run_root/losstest.log
matrix_out=$run_root/matrix.txt
: > "$log"
: > "$matrix_out"

log() {
    printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$log"
}

# --- device identity, before any state change (same rules as bench.sh) ---
if ! adb devices -l | awk -v s="$serial" '$1 == s && $2 == "device" && / usb:/ { found = 1 } END { exit !found }'; then
    die "$serial is not attached over USB (adb devices -l)"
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
[ "$got_model" = "$expect_model" ] ||
    die "ro.product.model is '$got_model', expected '$expect_model' (override with EXPECT_MODEL)"
if ! got_version=$(dev "cat /proc/version" 2>/dev/null); then
    die "cannot read /proc/version from $serial"
fi
case $got_version in
    *openawdl@awdl-lab*) ;;
    *) die "losstest needs the patched kernel: /proc/version lacks openawdl@awdl-lab" ;;
esac
s=$(dev "settings get global wifi_on" 2>/dev/null || :)
wifi_was=$(printf '%s' "$s" | tr -d '\r\n ')

# --- build once; each cell pushes (monitor.sh is told not to) ---
lab_built=
if [ "${MONITOR_SKIP_BUILD:-0}" = 1 ]; then
    log "build/push skipped (MONITOR_SKIP_BUILD=1)"
else
    ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an NDK r26+ directory}
    bin=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -n1)
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android${ANDROID_API:-30}-clang"
    # awdl-lab links awdl-airdrop (the app backend), whose TLS stack builds C.
    export CC_aarch64_linux_android="$bin/aarch64-linux-android${ANDROID_API:-30}-clang"
    export AR_aarch64_linux_android="$bin/llvm-ar"
    cargo build -q --release --target aarch64-linux-android -p awdl-lab
    cargo build -q --release -p awdl-lab
    lab_built=target/aarch64-linux-android/release/awdl-lab
    host_lab=${host_lab:-target/release/awdl-lab}
fi
[ -n "$host_lab" ] || host_lab=target/release/awdl-lab
[ -x "$host_lab" ] || fail "$host_lab is not executable (build with cargo, or set AWDL_LAB_HOST)"

phone_addr() {
    dev "ip -6 addr show dev awdl0" 2>/dev/null |
        awk '/inet6 fe80/ { sub(/\/.*/, "", $2); print $2; exit }'
}
peer_addr() {
    dev "ip -6 neigh show dev awdl0" 2>/dev/null |
        awk '$1 ~ /^fe80:/ && /PERMANENT/ { print $1; exit }'
}
mon_if() {
    dev "$remote status" 2>/dev/null |
        tr -d '\r' | awk '$3 == "type=MONITOR" { print $1; exit }'
}

monitor_pid=
load_pid=
load_stop=
mac_log_pid=
phone=
peer=
mon_ifname=
cleanup_failed=

stop_load() {
    if [ -n "$load_pid" ]; then
        [ -z "$load_stop" ] || : > "$load_stop"
        # The loop's current tcp-bench child is not killed by killing the
        # subshell; take it and the subshell down together.
        if command -v pkill >/dev/null 2>&1; then
            pkill -P "$load_pid" 2>/dev/null || :
        fi
        kill "$load_pid" 2>/dev/null || :
        wait "$load_pid" 2>/dev/null || :
        load_pid=
    fi
}
stop_mac_log() {
    if [ -n "$mac_log_pid" ]; then
        kill "$mac_log_pid" 2>/dev/null || :
        wait "$mac_log_pid" 2>/dev/null || :
        mac_log_pid=
    fi
}
stop_monitor() {
    if [ -n "$monitor_pid" ]; then
        kill -TERM "$monitor_pid" 2>/dev/null || :
        wait "$monitor_pid" 2>/dev/null || :
        monitor_pid=
    fi
}
finish() {
    rc=$1
    trap - EXIT INT TERM
    set +e
    stop_load
    stop_mac_log
    stop_monitor
    log "captures: $run_root"
    exit "$rc"
}
trap 'finish $?' EXIT
trap 'finish 130' INT
trap 'finish 143' TERM

start_load() { # cell_dir
    load_stop=$1/load.stop
    rm -f "$load_stop" "$1/load.active"
    ( run_load "$1" ) &
    load_pid=$!
    # Let one transfer start before the pings, so "loaded" is not a race with
    # the first connect. A slow or failing stream is logged, not fatal.
    waited=0
    while [ ! -f "$1/load.active" ] && [ "$waited" -lt "$load_timeout" ]; do
        kill -0 "$load_pid" 2>/dev/null || break
        sleep 1
        waited=$((waited + 1))
    done
    [ -f "$1/load.active" ] || log "WARNING: the load stream did not start within ${load_timeout}s"
}

run_load() { # cell_dir
    set +e
    dir=$1
    n=0
    port=$base_port
    while [ ! -f "$dir/load.stop" ]; do
        n=$((n + 1))
        port=$((port + 1))
        case $load_dir in
            mac2phone)
                adb -s "$serial" shell su -c \
                    "'$remote tcp-bench recv --bind-if awdl0 --port $port --timeout $load_timeout'" \
                    > "$dir/load-$n.recv.json" 2>&1 &
                rp=$!
                sleep 1
                "$host_lab" tcp-bench send --bind-if awdl0 --to "$phone%awdl0" --port "$port" \
                    --size "$load_size" --seed "$seed" --timeout "$load_timeout" \
                    > "$dir/load-$n.send.json" 2>&1
                wait "$rp" 2>/dev/null
                : > "$dir/load.active"
                ;;
            phone2mac)
                "$host_lab" tcp-bench recv --bind-if awdl0 --port "$port" --timeout "$load_timeout" \
                    > "$dir/load-$n.recv.json" 2>&1 &
                rp=$!
                sleep 1
                dev "$remote tcp-bench send --bind-if awdl0 --to $peer%awdl0 --port $port \
                    --size $load_size --seed $seed --timeout $load_timeout" \
                    > "$dir/load-$n.send.json" 2>&1
                wait "$rp" 2>/dev/null
                : > "$dir/load.active"
                ;;
        esac
        sleep 0.2
    done
    set -e
}

start_mac_log() { # cell_dir
    [ "$mac_log" = 1 ] || return 0
    [ -x /usr/bin/log ] || { log "WARNING: /usr/bin/log not found; no Mac AWDL log"; return 0; }
    /usr/bin/log stream --level debug \
        --predicate 'process == "kernel" AND eventMessage CONTAINS "awdl"' \
        > "$1/mac-log.txt" 2>&1 &
    mac_log_pid=$!
}

kernel_snapshot() { # cell_dir tag
    {
        printf 'ifname=%s\n' "${mon_ifname:-unknown}"
        if [ -n "$mon_ifname" ]; then
            dev "cat /sys/class/net/$mon_ifname/statistics/tx_errors \
                /sys/class/net/$mon_ifname/statistics/tx_dropped \
                /sys/class/net/$mon_ifname/statistics/tx_packets" 2>/dev/null ||
                echo unreadable
        fi
        dev "dmesg" 2>/dev/null | grep -E 'awdl-mon-tx|no_ack|busy|discard|tx_errors' ||
            :
    } > "$1/kernel-$2.txt"
}

cleanup_bad() {
    cleanup_failed=1
    printf 'FAIL|%s|%s\n' "$1" "${2:-}" >> "$run_root/cleanup.txt"
    log "CLEANUP FAILED: $1 ${2:-}"
}
cleanup_ok() {
    printf 'ok|%s|%s\n' "$1" "${2:-}" >> "$run_root/cleanup.txt"
    log "cleanup ok: $1 ${2:-}"
}
cleanup_checks() {
    if dev "ip link show awdl0" >/dev/null 2>&1; then
        cleanup_bad "awdl0 absent" "interface still exists"
    else
        cleanup_ok "awdl0 absent"
    fi
    if dev "ip -6 rule show" 2>/dev/null | grep -q '4900'; then
        cleanup_bad "no pref-4900 rules" "a rule is still installed"
    else
        cleanup_ok "no pref-4900 rules"
    fi
    if [ -n "$(dev "ip -6 route show table 100" 2>/dev/null | tr -d '[:space:]')" ]; then
        cleanup_bad "table 100 empty" "routes still present"
    else
        cleanup_ok "table 100 empty"
    fi
    conmode=$(dev "cat /sys/module/wlan/parameters/con_mode" 2>/dev/null | tr -d '\r\n ')
    if [ "$conmode" = 0 ]; then
        cleanup_ok "con_mode 0"
    else
        cleanup_bad "con_mode 0" "con_mode is '${conmode:-unreadable}'"
    fi
    wifi_now=$(dev "settings get global wifi_on" 2>/dev/null | tr -d '\r\n ')
    if [ -z "$wifi_was" ]; then
        cleanup_bad "Wi-Fi restored" "initial state unknown"
    elif [ "$wifi_now" = "$wifi_was" ]; then
        cleanup_ok "Wi-Fi restored" "wifi_on=$wifi_now"
    else
        cleanup_bad "Wi-Fi restored" "was '$wifi_was', now '${wifi_now:-unreadable}'"
    fi
    if dev "ls -1 $trace_phone" >/dev/null 2>&1; then
        cleanup_bad "trace removed" "the phone trace file is still there"
    else
        cleanup_ok "trace removed"
    fi
}

# One cell: start the session, run the load and both pings, stop early,
# pull the trace, correlate.
run_cell() { # duration pacing load interval payload keepalive cell_dir
    d=$1 pacing=$2 load=$3 interval=$4 payload=$5 keepalive=$6 dir=$7
    mkdir -p "$dir"
    if [ -n "$ping_count" ]; then
        count=$ping_count
    else
        count=$(awk -v d="$d" -v i="$interval" 'BEGIN { n = int(d / i); if (n < 5) n = 5; print n }')
    fi
    # Two pings run one after the other, so the session must outlast both.
    # The old `d + margin` cut the control ping off at 100 s for a 60 s
    # cell (its last 23 requests got "Network is unreachable").
    session_seconds=$((2 * d + start_margin))
    {
        printf 'duration_s=%s\npacing=%s\nload=%s\ninterval_s=%s\npayload_b=%s\ncount=%s\n' \
            "$d" "$pacing" "$load" "$interval" "$payload" "$count"
        printf 'load_dir=%s\nload_size=%s\npace_budget=%s\nkeepalive_ms=%s\n' \
            "$load_dir" "$load_size" "$pace_budget" "$keepalive"
    } > "$dir/meta.txt"

    log "cell $dir: duration=${d}s pacing=$pacing load=$load interval=${interval}s payload=${payload}B keepalive=${keepalive}ms count=$count"
    if [ "$pacing" = 1 ]; then
        pacing_env="PACING=1 PACE_BUDGET=$pace_budget"
    else
        pacing_env="PACING=0"
    fi
    # monitor.sh's restore deletes the device binary after every session, so
    # each cell pushes it again (when this run built it).
    if [ -n "$lab_built" ]; then
        adb -s "$serial" push "$lab_built" "$remote" >/dev/null || fail "adb push $remote"
    fi
    # Start monitor.sh itself (not a wrapper subshell) so SIGTERM reaches its
    # trap and the device is restored.
    # shellcheck disable=SC2086
    env NETIF=1 MONITOR_SKIP_BUILD=1 $pacing_env TRACE_ICMP="$trace_phone" KEEPALIVE_MS="$keepalive" \
        sh tools/lab/monitor.sh "$serial" "$freq" "$session_seconds" node-tx-data \
        > "$dir/session.log" 2>&1 &
    monitor_pid=$!

    deadline=$(($(date +%s) + start_margin + 30))
    phone=
    while :; do
        phone=$(phone_addr)
        [ -n "$phone" ] && break
        [ "$(date +%s)" -lt "$deadline" ] || fail "awdl0 did not appear"
        sleep 1
    done
    deadline=$(($(date +%s) + start_margin + 30))
    peer=
    while :; do
        peer=$(peer_addr)
        [ -n "$peer" ] && break
        [ "$(date +%s)" -lt "$deadline" ] || fail "the phone has no permanent neighbour on awdl0"
        sleep 1
    done
    mon_ifname=$(mon_if)
    log "  phone=$phone mac=$peer monitor_if=${mon_ifname:-unknown}"

    kernel_snapshot "$dir" before
    start_mac_log "$dir"
    if [ "$load" = loaded ]; then
        start_load "$dir"
    fi

    log "  ping6 Mac->phone: $count x ${payload}B every ${interval}s"
    set +e
    ping6 -c "$count" -i "$interval" -s "$payload" "$phone%awdl0" \
        > "$dir/ping-mac2phone.txt" 2>&1
    mac_rc=$?
    log "    exit $mac_rc"
    log "  ping6 phone->Mac: $count x ${payload}B every ${interval}s"
    dev "ping6 -c $count -i $interval -s $payload $peer%awdl0" \
        > "$dir/ping-phone2mac.txt" 2>&1
    phone_rc=$?
    if [ "$phone_rc" -ne 0 ] && [ "$interval" != 1 ]; then
        # Android toybox ping6 may accept only whole seconds for -i; the
        # forward direction (the one with the loss) keeps the requested rate.
        log "    phone ping6 rejected -i $interval (exit $phone_rc); retrying at 1 s"
        dev "ping6 -c $count -i 1 -s $payload $peer%awdl0" \
            > "$dir/ping-phone2mac.txt" 2>&1
        phone_rc=$?
    fi
    log "    exit $phone_rc"
    set -e

    stop_load
    stop_mac_log
    kernel_snapshot "$dir" after

    # Stop the session early (its trap restores the device) and keep its
    # status: the trace is flushed per line, so nothing is lost. A session
    # that ended by itself is waited for as it is.
    if [ "$monitor_stop" = 1 ]; then
        kill -TERM "$monitor_pid" 2>/dev/null || :
    fi
    set +e
    wait "$monitor_pid"
    session_rc=$?
    set -e
    monitor_pid=
    echo "$session_rc" > "$dir/session.rc"
    # We stopped it with SIGTERM, so monitor.sh's trap exits 143 (or 130 on
    # INT) after restoring; that is the clean early stop this script wants.
    case $session_rc in
        0|130|143) ;;
        *)
            log "FAILED: monitor session exited $session_rc (see $dir/session.log)"
            exit "$session_rc"
            ;;
    esac

    set +e
    adb -s "$serial" pull "$trace_phone" "$dir/icmp-trace.txt" > "$dir/pull.log" 2>&1
    pull_rc=$?
    set -e
    if [ "$pull_rc" -ne 0 ]; then
        log "WARNING: could not pull $trace_phone; leaving it on the device (see $dir/pull.log)"
    else
        dev "rm -f $trace_phone" >/dev/null 2>&1 || :
    fi

    if [ -s "$dir/icmp-trace.txt" ]; then
        set +e
        python3 -I tools/lab/icmp_trace.py --trace "$dir/icmp-trace.txt" \
            --ping "$dir/ping-mac2phone.txt" --ping-reverse "$dir/ping-phone2mac.txt" \
            > "$dir/analysis.txt" 2> "$dir/analysis.err"
        analysis_rc=$?
        set -e
        [ "$analysis_rc" = 0 ] || fail "icmp_trace.py failed (see $dir/analysis.err)"
        if [ -s "$dir/mac-log.txt" ]; then
            set +e
            python3 -I tools/lab/mac_awdl_log.py --phase --log "$dir/mac-log.txt" \
                --trace "$dir/icmp-trace.txt" --ping "$dir/ping-mac2phone.txt" \
                > "$dir/mac-analysis.txt" 2> "$dir/mac-analysis.err"
            mac_rc=$?
            set -e
            if [ "$mac_rc" = 0 ]; then
                log "  mac log analysis: $dir/mac-analysis.txt"
            else
                log "WARNING: mac_awdl_log.py failed (see $dir/mac-analysis.err)"
            fi
        fi
    else
        log "WARNING: no trace file; ping output kept only"
        : > "$dir/analysis.txt"
    fi

    {
        printf 'cell=%s\n' "$dir"
        printf 'mac2phone=%s\n' "$(tail -n 1 "$dir/ping-mac2phone.txt" 2>/dev/null || :)"
        printf 'phone2mac=%s\n' "$(tail -n 1 "$dir/ping-phone2mac.txt" 2>/dev/null || :)"
        grep -A 12 'per-stage loss:' "$dir/analysis.txt" 2>/dev/null || :
    } >> "$matrix_out"
    printf '\n' >> "$matrix_out"
    cleanup_checks
}

# The plan is read on fd 3 and each cell gets /dev/null as stdin: `adb shell`
# reads stdin, and on fd 0 it would swallow the rest of the plan.
while read -r d pacing load interval payload keepalive <&3; do
    cell=$run_root/d${d}-p${pacing}-${load}-i${interval}-b${payload}-k${keepalive}
    run_cell "$d" "$pacing" "$load" "$interval" "$payload" "$keepalive" "$cell" < /dev/null
done 3< "$plan"

if [ -n "$cleanup_failed" ]; then
    log "FAILED: cleanup checks failed (see $run_root/cleanup.txt)"
    exit 3
fi
log "matrix done: $cells cell(s); results in $run_root"
