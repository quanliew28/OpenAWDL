#!/bin/sh
# Build awdl-probe for Android, run it on one device as the shell user, and
# remove it again. The only change to the device is a temporary file in
# /data/local/tmp, deleted on exit.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/device-probe/run.sh SERIAL [awdl-probe args...]
#
# Default args: --json report. Output goes to stdout.
# AWDL_PROBE_SU=1 runs the probe through `su -c` (rooted devices). The probe
# stays read-only; root only lets it read more.
set -eu

serial=${1:?usage: run.sh SERIAL [awdl-probe args...]}
shift
[ $# -gt 0 ] || set -- --json report

ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an NDK r26+ directory}
api=${ANDROID_API:-30}
bin=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -n1)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android$api-clang"

cd "$(dirname "$0")/../.."
cargo build --release --target aarch64-linux-android -p awdl-probe >&2

remote=/data/local/tmp/awdl-probe
adb -s "$serial" push target/aarch64-linux-android/release/awdl-probe "$remote" >&2
trap 'adb -s "$serial" shell rm -f "$remote" >&2' EXIT
if [ "${AWDL_PROBE_SU:-0}" = 1 ]; then
    adb -s "$serial" shell su -c "'$remote $*'"
else
    adb -s "$serial" shell "$remote" "$@"
fi
