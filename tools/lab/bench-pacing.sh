#!/bin/sh
# Pacing matrix over the TCP benchmark: run `bench.sh` once per pace
# configuration, then write one comparison table.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/lab/bench-pacing.sh SERIAL FREQ_MHZ SECONDS
#
# Configurations (all on by default, sizes 1 MiB and 10 MiB, 3 reps):
#   bp4 bp8 bp12 bp16   frame budget with read-side backpressure on
#   off                 PACING=0, the uncapped baseline
#   legacy8             the old queue-order pacer, no backpressure, budget 8
# CONFIGS limits the list (for example CONFIGS="bp8 off"). Each session is
# stopped as soon as its benchmarks finish (BENCH_STOP_SESSION=always), so
# SECONDS is only an upper bound.
# Set MATRIX_CONTINUE=1 to keep going after a failed configuration; by
# default the matrix stops at the first hard failure (a failed device restore
# makes later numbers meaningless). A cleanup/summarise warning (exit 3) does
# not stop it.
#
# Pacing knobs are the ones monitor.sh documents; this script sets them per
# configuration. Other knobs (SEED, PING_COUNT, AWDL_CAPTURES, ...) are
# inherited by bench.sh. Raw output stays under
# $AWDL_CAPTURES/phase7/pacing-<stamp>/<config>/ and only the sanitised
# compare.md/compare.csv should be copied to research/evidence/.
#
# Stop rule for raising the budget: stop when a higher budget's kernel
# `busy`/`no_ack` or ping loss rises materially (for example busy or no_ack
# more than about 25% above the previous budget, or loss more than 5
# percentage points) without a matching goodput gain; keep the lowest budget
# that reaches the best goodput with busy/no_ack flat. bench_summarise.py
# prints the per-config numbers used for that call.
set -eu

usage="usage: bench-pacing.sh SERIAL FREQ_MHZ SECONDS"
serial=${1:?$usage}
freq=${2:?$usage}
seconds=${3:?$usage}

captures=${AWDL_CAPTURES:-$HOME/openawdl-captures}
sizes=${SIZES:-"1048576 10485760"}
reps=${REPS:-3}
export SIZES="$sizes" REPS="$reps"

cd "$(dirname "$0")/../.."
stamp=$(date +%Y%m%d-%H%M%S)
parent=$captures/phase7/pacing-$stamp
mkdir -p "$parent"
bench=tools/lab/bench.sh

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }

configs=${CONFIGS:-"bp4 bp8 bp12 bp16 off legacy8"}
failed=
for cfg in $configs; do
    envs=
    case $cfg in
        bp4) envs="PACE_BUDGET=4" ;;
        bp8) envs="PACE_BUDGET=8" ;;
        bp12) envs="PACE_BUDGET=12" ;;
        bp16) envs="PACE_BUDGET=16" ;;
        off) envs="PACING=0" ;;
        legacy8) envs="PACE_LEGACY=1 PACE_BUDGET=8 PACE_BACKPRESSURE=0" ;;
        *) log "internal: unknown config $cfg"; exit 2 ;;
    esac
    log "config $cfg ($envs): sizes '$sizes', reps $reps"
    mkdir -p "$parent/$cfg"
    set +e
    env $envs BENCH_RUN_DIR="$parent/$cfg" BENCH_STOP_SESSION="${BENCH_STOP_SESSION:-always}" sh "$bench" "$serial" "$freq" "$seconds"
    rc=$?
    set -e
    printf '%s\n' "$rc" > "$parent/$cfg/bench.rc"
    case $rc in
        0|3) log "config $cfg done (exit $rc)" ;;
        *)
            log "config $cfg FAILED (exit $rc); see $parent/$cfg/bench.log"
            failed=$cfg
            [ "${MATRIX_CONTINUE:-0}" = 1 ] || break
            ;;
    esac
done

log "writing the comparison table"
if ! python3 -I tools/lab/bench_summarise.py --compare "$parent"; then
    log "WARNING: comparison summariser failed; raw evidence kept"
    [ -n "$failed" ] || failed=summarise
fi
log "comparison: $parent/compare.md"
[ -z "$failed" ] || exit 1
