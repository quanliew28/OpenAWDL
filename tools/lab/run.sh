#!/bin/sh
# Build awdl-lab for Android, run one command on a rooted device as root, and
# remove the binary again. Unlike tools/device-probe, the commands CHANGE
# device state (interfaces, IBSS, frame TX): use only on a device whose owner
# approved active tests, and finish every session with `teardown`.
#
#   ANDROID_NDK_HOME=/path/to/ndk tools/lab/run.sh SERIAL awdl-lab-args...
#
# The serial must be attached over USB: the tests drop the device's Wi-Fi,
# which would cut a wireless adb session mid-test.
set -eu

serial=${1:?usage: run.sh SERIAL awdl-lab-args...}
shift
[ $# -gt 0 ] || { echo "usage: run.sh SERIAL awdl-lab-args..." >&2; exit 2; }

if ! adb devices -l | awk -v s="$serial" '$1 == s && $2 == "device" && / usb:/ { found = 1 } END { exit !found }'; then
    echo "refusing: $serial is not attached over USB (adb devices -l)" >&2
    exit 2
fi

ndk=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to an NDK r26+ directory}
api=${ANDROID_API:-30}
bin=$(ls -d "$ndk"/toolchains/llvm/prebuilt/*/bin | head -n1)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android$api-clang"

cd "$(dirname "$0")/../.."
cargo build --release --target aarch64-linux-android -p awdl-lab >&2

remote=/data/local/tmp/awdl-lab
adb -s "$serial" push target/aarch64-linux-android/release/awdl-lab "$remote" >&2
trap 'adb -s "$serial" shell rm -f "$remote" >&2' EXIT
adb -s "$serial" shell su -c "'$remote $*'"
