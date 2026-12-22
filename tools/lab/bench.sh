#!/bin/sh
# TCP/IPv6 benchmark over the phone's TAP `awdl0`: one `node-tx-data` monitor
# session, a `tcp-bench` transfer for both directions at several sizes, ping6
# both ways, phone CPU/RSS samples, then the session counters and cleanup.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/lab/bench.sh SERIAL FREQ_MHZ SECONDS
#
# SECONDS is the monitor session's length. It must outlast the benchmarks
# (roughly 6 minutes for the default sizes at ~0.2-0.3 MB/s); 600 is a good
# first choice. `BENCH_SKIP_MONITOR=1 BENCH_SESSION_LOG=FILE` instead
# benchmarks while a session someone else started runs.
#
# CHANGES DEVICE STATE: bench.sh starts `NETIF=1 monitor.sh ... node-tx-data`
# (Wi-Fi off, con_mode 4) unless BENCH_SKIP_MONITOR=1. monitor.sh restores the
# device when the session ends; this script stops at the first failure, keeps
# the raw evidence, waits for that restore, and then checks it.
#
# Knobs: REPS (3), SIZES (1024 102400 1048576 2097152 10485760),
#        SEED (1), PING_COUNT (30), PING_INTERVAL (0.2), RUN_TIMEOUT (120 s
#        per transfer), START_WAIT (90 s), SAMPLE_INTERVAL (5 s; 0 disables),
#        BASE_PORT (9200), AWDL_CAPTURES (default
#        ~/openawdl-captures), AWDL_LAB_HOST (host
#        binary), AWDL_HOST_ADDR (skip Mac-side discovery; tests).
# Pacing knobs are passed through to monitor.sh's node-tx-data session:
# PACING=0, PACE_BUDGET=N, PACE_AIRTIME_US=N, PACE_BACKPRESSURE=0,
# PACE_LEGACY=1, PACE_AIMD=1 (see monitor.sh). BENCH_RUN_DIR overrides the
# output directory; bench-pacing.sh uses one per configuration.
# BENCH_CHECK_CLEANUP=1 checks cleanup even in external-session mode;
# BENCH_SESSION_RC is that session's exit status; BENCH_STOP_SESSION=1
# stops the session on a failure and BENCH_STOP_SESSION=always also after a
# successful run (SIGTERM to the phone's awdl-lab, then monitor.sh restores),
# instead of waiting for the session's full SECONDS. MONITOR_SKIP_BUILD=1 skips cargo build and adb push
# (tests and reruns).
#
# Raw output goes to $AWDL_CAPTURES/phase6/bench-<stamp>/ and stays out of
# git. Only the sanitised summary.md/summary.csv should be copied to
# research/evidence/. For the Phase 7 pacing matrix (budgets 4/8/12/16,
# PACING=0, legacy) use tools/lab/bench-pacing.sh, which calls this once per
# configuration and writes one comparison table.
set -eu

usage="usage: bench.sh SERIAL FREQ_MHZ SECONDS"
serial=${1:?$usage}
freq=${2:?$usage}
seconds=${3:?$usage}

reps=${REPS:-3}
sizes=${SIZES:-"1024 102400 1048576 2097152 10485760"}
seed=${SEED:-1}
ping_count=${PING_COUNT:-30}
ping_interval=${PING_INTERVAL:-0.2}
run_timeout=${RUN_TIMEOUT:-120}
start_wait=${START_WAIT:-90}
sample_interval=${SAMPLE_INTERVAL:-5}
base_port=${BASE_PORT:-9200}
captures=${AWDL_CAPTURES:-$HOME/openawdl-captures}
skip_build=${MONITOR_SKIP_BUILD:-0}
skip_monitor=${BENCH_SKIP_MONITOR:-0}
host_lab=${AWDL_LAB_HOST:-}
remote=/data/local/tmp/awdl-lab

die() {
    echo "refusing: $*" >&2
    exit 2
}
fail() {
    echo "FAILED: $*" >&2
    exit 1
}
is_uint() { case ${1:-} in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
check_uint() { # name value min max
    is_uint "$2" || die "$1 must be an integer, got '$2'"
    { [ "$2" -ge "$3" ] && [ "$2" -le "$4" ]; } || die "$1 must be $3..$4, got $2"
}
check_uint FREQ_MHZ "$freq" 2400 7125
check_uint SECONDS "$seconds" 1 86400
check_uint REPS "$reps" 1 100
check_uint SEED "$seed" 0 4294967295
check_uint PING_COUNT "$ping_count" 1 10000
check_uint RUN_TIMEOUT "$run_timeout" 1 3600
check_uint START_WAIT "$start_wait" 1 3600
check_uint SAMPLE_INTERVAL "$sample_interval" 0 3600
check_uint BASE_PORT "$base_port" 1024 60000
for size in $sizes; do
    check_uint SIZE "$size" 1 1073741824
done

cd "$(dirname "$0")/../.."
stamp=$(date +%Y%m%d-%H%M%S)
run_dir=${BENCH_RUN_DIR:-$captures/phase6/bench-$stamp}
mkdir -p "$run_dir/runs"
bench_log=$run_dir/bench.log
results=$run_dir/results.jsonl
: > "$results"
: > "$run_dir/cleanup.txt"

log() {
    printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$bench_log"
}

# Set only once the attached device is proven to be ours; until then the
# exit trap must not send it cleanup commands.
identity_ok=
wifi_was=
monitor_pid=
sampler_pid=
recv_pid=
cleanup_failed=

restore_notes() {
    {
        printf 'mode=%s\n' "$([ "$skip_monitor" = 1 ] && echo external || echo started)"
        printf 'serial=%s\n' "$serial"
        printf 'freq_mhz=%s\n' "$freq"
        printf 'session_seconds=%s\n' "$seconds"
        printf 'reps=%s\n' "$reps"
        printf 'sizes=%s\n' "$(printf '%s' "$sizes" | tr ' ' ',')"
        printf 'seed=%s\n' "$seed"
        printf 'ping_count=%s\n' "$ping_count"
        printf 'ping_interval=%s\n' "$ping_interval"
        printf 'host=%s\n' "$(uname -srm 2>/dev/null || echo unknown)"
        printf 'date=%s\n' "$stamp"
        printf 'pacing=%s\n' "${PACING:-1}"
        printf 'pace_budget=%s\n' "${PACE_BUDGET:-default}"
        printf 'pace_airtime_us=%s\n' "${PACE_AIRTIME_US:-}"
        printf 'pace_backpressure=%s\n' "${PACE_BACKPRESSURE:-1}"
        printf 'pace_legacy=%s\n' "${PACE_LEGACY:-0}"
        printf 'pace_aimd=%s\n' "${PACE_AIMD:-0}"
    } > "$run_dir/meta.txt"
}

# The phone's own link-local address on the TAP.
phone_addr() {
    dev "ip -6 addr show dev awdl0" 2>/dev/null |
        awk '/inet6 fe80/ { sub(/\/.*/, "", $2); print $2; exit }'
}

# The Mac's permanent neighbour entry, installed by owly-awdl on the phone.
peer_addr() {
    dev "ip -6 neigh show dev awdl0" 2>/dev/null |
        awk '$1 ~ /^fe80:/ && /PERMANENT/ { print $1; exit }'
}

host_addr() {
    if [ -n "${AWDL_HOST_ADDR:-}" ]; then
        printf '%s' "$AWDL_HOST_ADDR"
        return
    fi
    ifconfig awdl0 2>/dev/null |
        awk '/inet6 fe80/ { sub(/%.*/, "", $2); print $2; exit }'
}

# One phone CPU/RSS sample every SAMPLE_INTERVAL seconds: /proc stat's
# utime+stime (clock ticks, 100 Hz on Android) and status's VmRSS.
sample_phone() {
    samples=$run_dir/phone-samples.tsv
    printf 'unix_s\tutime\tstime\trss_kb\n' > "$samples"
    while :; do
        pid=$(dev "pidof awdl-lab" 2>/dev/null | tr -d '\r' | awk '{ print $1; exit }')
        if [ -n "$pid" ]; then
            info=$(dev "cat /proc/$pid/stat /proc/$pid/status" 2>/dev/null) || info=
            ticks=$(printf '%s\n' "$info" | awk 'NR == 1 { print $14, $15 }')
            rss=$(printf '%s\n' "$info" | awk '/^VmRSS:/ { print $2; exit }')
            if [ -n "$ticks" ]; then
                printf '%s\t%s\t%s\t%s\n' \
                    "$(date +%s)" "${ticks%% *}" "${ticks##* }" "${rss:-0}" >> "$samples"
            fi
        fi
        sleep "$sample_interval"
    done
}

collect_kernel() {
    if dmesg_now=$(dev "dmesg" 2>/dev/null); then
        printf '%s\n' "$dmesg_now" |
            grep -E 'awdl-mon-tx: vdev' > "$run_dir/kernel-tx.txt" || :
    else
        : > "$run_dir/kernel-tx.txt"
    fi
}

cleanup_ok() {
    printf 'ok|%s|%s\n' "$1" "${2:-}" >> "$run_dir/cleanup.txt"
    log "cleanup ok: $1 ${2:-}"
}

cleanup_bad() {
    printf 'FAIL|%s|%s\n' "$1" "${2:-}" >> "$run_dir/cleanup.txt"
    cleanup_failed=1
    log "CLEANUP FAILED: $1 ${2:-}"
}

cleanup_checks() {
    if [ -z "$identity_ok" ]; then
        printf 'skipped|identity|device not verified, no adb cleanup commands sent\n' \
            >> "$run_dir/cleanup.txt"
        return
    fi
    # Our binary is safe to unlink even if an external session still runs.
    adb -s "$serial" shell rm -f "$remote" >/dev/null 2>&1 || :

    # An external session is still restoring (or still running) when bench.sh
    # exits, so its cleanup cannot be judged here unless asked explicitly.
    if [ "$skip_monitor" = 1 ] && [ "${BENCH_CHECK_CLEANUP:-0}" != 1 ]; then
        printf 'skipped|cleanup|BENCH_SKIP_MONITOR=1: the external session owns cleanup\n' \
            >> "$run_dir/cleanup.txt"
        log "cleanup not checked: external session (set BENCH_CHECK_CLEANUP=1 to check)"
        return
    fi

    if dev "ip link show awdl0" >/dev/null 2>&1; then
        cleanup_bad "awdl0 absent" "interface still exists"
    else
        cleanup_ok "awdl0 absent"
    fi

    if rules=$(dev "ip -6 rule show" 2>/dev/null); then
        if printf '%s\n' "$rules" | grep -q '4900'; then
            cleanup_bad "no pref-4900 rules" "a rule is still installed"
        else
            cleanup_ok "no pref-4900 rules"
        fi
    else
        cleanup_bad "no pref-4900 rules" "cannot read rules"
    fi

    if routes=$(dev "ip -6 route show table 100" 2>/dev/null); then
        if [ -n "$(printf '%s' "$routes" | tr -d '[:space:]')" ]; then
            cleanup_bad "table 100 empty" "routes still present"
        else
            cleanup_ok "table 100 empty"
        fi
    else
        cleanup_bad "table 100 empty" "cannot read table 100"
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

    if files=$(dev "ls -1 /data/local/tmp" 2>/dev/null); then
        left=$(printf '%s\n' "$files" | grep -E '^awdl-' || :)
        if [ -n "$left" ]; then
            cleanup_bad "no awdl files left" "$(printf '%s' "$left" | tr '\n' ' ')"
        else
            cleanup_ok "no awdl files left"
        fi
    else
        cleanup_bad "no awdl files left" "cannot list /data/local/tmp"
    fi
}

summarise() {
    if ! command -v python3 >/dev/null 2>&1; then
        log "WARNING: python3 not found; raw evidence only"
        return 1
    fi
    if python3 -I tools/lab/bench_summarise.py "$run_dir" --out "$run_dir" \
        >> "$bench_log" 2>&1; then
        log "summary: $run_dir/summary.md"
    else
        log "WARNING: summariser failed (see bench.log); raw evidence kept"
        return 1
    fi
}

finish() {
    rc=$1
    trap - EXIT INT TERM
    set +e
    if [ -n "$sampler_pid" ]; then
        kill "$sampler_pid" 2>/dev/null
        wait "$sampler_pid" 2>/dev/null
        sampler_pid=
    fi
    if [ -n "$recv_pid" ]; then
        kill "$recv_pid" 2>/dev/null
        wait "$recv_pid" 2>/dev/null
        recv_pid=
    fi
    if [ -n "$monitor_pid" ]; then
        stop=${BENCH_STOP_SESSION:-0}
        if [ "$stop" = always ] || { [ "$rc" -ne 0 ] && [ "$stop" = 1 ]; }; then
            # monitor.sh's shell defers its TERM trap while its foreground
            # `adb shell` runs, so stop the session on the phone: awdl-lab's
            # own SIGTERM path leaves in order, then monitor.sh restores.
            log "stopping the monitor session; monitor.sh then restores the device"
            stopped_session=1
            # Only the phone's process: monitor_pid is the wrapper that writes
            # session.rc, and signalling it would skip the restore's wait.
            dev "kill -TERM \$(pidof awdl-lab)" >/dev/null 2>&1 || :
        else
            log "waiting for the monitor session to end; it restores the device"
        fi
        wait "$monitor_pid"
        monitor_pid=
    fi
    if [ -f "$run_dir/session.rc" ]; then
        session_rc=$(cat "$run_dir/session.rc")
        # A session this script stopped exits through monitor.sh's TERM/INT
        # trap after restoring: 143 or 130 is then the clean outcome.
        if [ "${stopped_session:-0}" = 1 ] && { [ "$session_rc" = 143 ] || [ "$session_rc" = 130 ]; }; then
            session_rc=0
        fi
        if [ "$session_rc" != 0 ]; then
            log "FAILED: monitor session exited $session_rc (see session.log)"
            [ "$rc" -ne 0 ] || rc=1
        fi
    elif [ "$skip_monitor" = 0 ] && [ -z "$identity_ok" ]; then
        :
    elif [ "$skip_monitor" = 0 ]; then
        log "FAILED: monitor session did not write an exit status"
        [ "$rc" -ne 0 ] || rc=1
    fi
    if [ -n "$identity_ok" ]; then
        collect_kernel
        cleanup_checks
        if [ -n "$cleanup_failed" ] && [ "$rc" -eq 0 ]; then
            rc=3
        fi
        if ! summarise && [ "$rc" -eq 0 ]; then
            rc=3
        fi
    fi
    log "captures: $run_dir"
    exit "$rc"
}
trap 'finish $?' EXIT
trap 'finish 130' INT
trap 'finish 143' TERM

restore_notes
log "bench: serial=$serial freq=$freq session=$seconds s reps=$reps sizes='$sizes' seed=$seed"

# --- device identity, before any state change (same rules as monitor.sh) ---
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
identity_ok=1
printf 'model=%s\n' "$got_model" >> "$run_dir/meta.txt"

if [ "$skip_monitor" = 0 ]; then
    if ! got_version=$(dev "cat /proc/version" 2>/dev/null); then
        die "cannot read /proc/version from $serial"
    fi
    case $got_version in
        *openawdl@awdl-lab*) ;;
        *) die "node-tx-data needs the patched kernel: /proc/version lacks openawdl@awdl-lab" ;;
    esac
fi

s=$(dev "settings get global wifi_on" 2>/dev/null || :)
wifi_was=$(printf '%s' "$s" | tr -d '\r\n ')
printf 'wifi_was=%s\n' "$wifi_was" >> "$run_dir/meta.txt"

# --- build and push (monitor.sh is told not to repeat it) ---
if [ "$skip_build" = 1 ]; then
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
    adb -s "$serial" push target/aarch64-linux-android/release/awdl-lab "$remote" >/dev/null ||
        fail "adb push $remote"
    host_lab=${host_lab:-target/release/awdl-lab}
fi
[ -n "$host_lab" ] || host_lab=target/release/awdl-lab
[ -x "$host_lab" ] || fail "$host_lab is not executable (build with cargo, or set AWDL_LAB_HOST)"

# --- start the session (or use an external one) ---
monitor=tools/lab/monitor.sh
if [ "$skip_monitor" = 1 ]; then
    src=${BENCH_SESSION_LOG:?BENCH_SKIP_MONITOR=1 needs BENCH_SESSION_LOG}
    [ -f "$src" ] || die "$src: no such session log"
    cp "$src" "$run_dir/session.log"
    printf '%s\n' "${BENCH_SESSION_RC:-0}" > "$run_dir/session.rc"
    log "using the external session log $src"
else
    log "starting monitor.sh $serial $freq $seconds node-tx-data (NETIF=1)"
    (
        NETIF=1 MONITOR_SKIP_BUILD=1 sh "$monitor" "$serial" "$freq" "$seconds" node-tx-data \
            > "$run_dir/session.log" 2>&1
        echo $? > "$run_dir/session.rc"
    ) &
    monitor_pid=$!
fi

# --- discover the two link-local addresses ---
deadline=$(($(date +%s) + start_wait))
phone=
while :; do
    phone=$(phone_addr)
    [ -n "$phone" ] && break
    if [ -n "$monitor_pid" ] && ! kill -0 "$monitor_pid" 2>/dev/null; then
        fail "the monitor session ended before awdl0 appeared (see session.log)"
    fi
    [ "$(date +%s)" -lt "$deadline" ] || fail "awdl0 did not appear within ${start_wait}s"
    sleep 1
done
log "phone link-local: $phone"

deadline=$(($(date +%s) + start_wait))
peer=
while :; do
    peer=$(peer_addr)
    [ -n "$peer" ] && break
    [ "$(date +%s)" -lt "$deadline" ] || fail "the phone has no permanent neighbour on awdl0 within ${start_wait}s"
    sleep 1
done
log "Mac link-local (from the phone's neighbour table): $peer"

mac_addr=$(host_addr)
if [ -z "$mac_addr" ]; then
    mac_addr=$peer
    log "WARNING: no Mac awdl0 address from ifconfig; using the phone's view $peer"
fi
log "Mac link-local: $mac_addr"
printf 'phone_addr=%s\nmac_addr=%s\n' "$phone" "$mac_addr" >> "$run_dir/meta.txt"

# --- samples ---
if [ "$sample_interval" -gt 0 ]; then
    sample_phone &
    sampler_pid=$!
fi

# --- tcp-bench matrix ---
port=$base_port
start_receiver() { # direction port out err
    case $1 in
        phone2mac)
            "$host_lab" tcp-bench recv --bind-if awdl0 --port "$2" --timeout "$run_timeout" \
                > "$3" 2> "$4" &
            recv_pid=$!
            ;;
        mac2phone)
            adb -s "$serial" shell su -c \
                "'$remote tcp-bench recv --bind-if awdl0 --port $2 --timeout $run_timeout'" \
                > "$3" 2> "$4" &
            recv_pid=$!
            ;;
    esac
}

run_sender() { # direction port size out err
    case $1 in
        phone2mac)
            dev "$remote tcp-bench send --bind-if awdl0 --to $peer%awdl0 --port $2 \
                --size $3 --seed $seed --timeout $run_timeout" > "$4" 2> "$5"
            ;;
        mac2phone)
            "$host_lab" tcp-bench send --bind-if awdl0 --to "$phone%awdl0" --port "$2" \
                --size "$3" --seed "$seed" --timeout "$run_timeout" > "$4" 2> "$5"
            ;;
    esac
}

for direction in phone2mac mac2phone; do
    for size in $sizes; do
        rep=1
        while [ "$rep" -le "$reps" ]; do
            p=$((port + 1))
            port=$p
            base=$run_dir/runs/$direction-$size-$rep
            log "bench $direction size=$size rep=$rep/$reps port=$p"
            start_receiver "$direction" "$p" "$base.recv.json" "$base.recv.err"
            sleep 1
            set +e
            run_sender "$direction" "$p" "$size" "$base.send.json" "$base.send.err"
            send_rc=$?
            wait "$recv_pid"
            recv_rc=$?
            recv_pid=
            set -e
            send_json=$(cat "$base.send.json" 2>/dev/null || :)
            recv_json=$(cat "$base.recv.json" 2>/dev/null || :)
            [ -n "$send_json" ] || send_json=null
            [ -n "$recv_json" ] || recv_json=null
            printf '{"dir":"%s","size":%s,"rep":%s,"send_rc":%s,"recv_rc":%s,"sender":%s,"receiver":%s}\n' \
                "$direction" "$size" "$rep" "$send_rc" "$recv_rc" "$send_json" "$recv_json" >> "$results"
            if [ "$send_rc" -ne 0 ] || [ "$recv_rc" -ne 0 ]; then
                fail "$direction $size rep $rep: sender exit $send_rc, receiver exit $recv_rc (runs/$direction-$size-$rep.*)"
            fi
            case $send_json$recv_json in
                *'"ok":true'*'"ok":true'*) ;;
                *) fail "$direction $size rep $rep: a side did not report ok (see $results)" ;;
            esac
            case $send_json$recv_json in
                *'"sha256_match":true'*'"sha256_match":true'*) ;;
                *) fail "$direction $size rep $rep: SHA-256 mismatch" ;;
            esac
            rep=$((rep + 1))
        done
    done
done

# --- ping6 both ways (loss is data, not a harness failure) ---
log "ping6 phone->Mac: $ping_count packets"
set +e
dev "ping6 -c $ping_count -i $ping_interval -W 2 $peer%awdl0" \
    > "$run_dir/ping-phone2mac.txt" 2>&1
log "  exit $?"
set -e
log "ping6 Mac->phone: $ping_count packets"
set +e
ping6 -c "$ping_count" -i "$ping_interval" "$phone%awdl0" \
    > "$run_dir/ping-mac2phone.txt" 2>&1
log "  exit $?"
set -e

log "benchmarks done"
# `finish` waits for the session's own end, so its summary counters are the
# ones the monitor prints during restore.
