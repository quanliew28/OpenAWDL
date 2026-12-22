#!/bin/sh
# Build the Poco F3 (alioth) PixelOS kernel with the AWDL patch, in Docker,
# and write a boot image with only the kernel replaced.
#
#   kernel/poco-f3/build.sh SERIAL
#
# Needs: Docker, adb, a rooted device (Magisk's magiskboot repacks the boot
# image on the device, keeping its ramdisk). Nothing is flashed: boot the
# result with `fastboot boot out/boot-awdl.img`. AWDL_DEBUG=1 also applies
# debug/*.patch (RX-path logging) and writes out/boot-awdl-debug.img.
# BUILD_ONLY=1 compiles out/Image from the saved out/device.config without
# touching the device (no config read, no boot-image repack).
#
# Source: PixelOS-Devices/android_kernel_xiaomi_sm8250 at $COMMIT, the
# commit the device's running kernel reports. The config is the device's own
# /proc/config.gz plus CONFIG_CFG80211_AWDL_MGMT_TX=y. .scmversion keeps the
# version string (and module vermagic) identical; /proc/version says
# "openawdl@awdl-lab" so the patched kernel can be told apart.
set -eu
set -o pipefail

serial=${1:?usage: build.sh SERIAL}
COMMIT=2fbe35cee4e6dffb4f64dc4a08a7a70255fe333e
REPO=https://github.com/PixelOS-Devices/android_kernel_xiaomi_sm8250
here=$(cd "$(dirname "$0")" && pwd)
out="$here/out"
debug=${AWDL_DEBUG:-0}
build_only=${BUILD_ONLY:-0}
name=boot-awdl; [ "$debug" = 1 ] && name=boot-awdl-debug
mkdir -p "$out"

docker build -q -t openawdl-kbuild "$here" >/dev/null
docker volume create poco-kernel >/dev/null

if [ "$build_only" != 1 ]; then
    adb -s "$serial" shell su -c "'zcat /proc/config.gz'" > "$out/device.config"
fi
grep -q '^CONFIG_CFG80211=y' "$out/device.config"

docker run --rm -v poco-kernel:/src -v "$here":/work -e COMMIT="$COMMIT" -e REPO="$REPO" -e DEBUG="$debug" \
    openawdl-kbuild bash -euc '
    if [ ! -d /src/k/.git ]; then
        git init -q /src/k && git -C /src/k remote add origin "$REPO"
    fi
    cd /src/k
    git cat-file -e "$COMMIT^{commit}" 2>/dev/null || git fetch -q --depth 1 origin "$COMMIT"
    git checkout -q -f "$COMMIT" && git clean -qfdx -e out/
    patches=$(ls /work/*.patch); [ "$DEBUG" = 1 ] && patches="$patches $(ls /work/debug/*.patch)"
    for p in $patches; do git apply --index "$p"; echo "applied $(basename "$p")"; done
    echo "-g$(echo "$COMMIT" | cut -c1-12)" > .scmversion

    mkdir -p out
    cp /work/out/device.config out/.config
    scripts/config --file out/.config --enable CFG80211_AWDL_MGMT_TX --enable QCACLD_AWDL_MON_TX
    M="make -s -j$(nproc) O=out ARCH=arm64 CC=clang HOSTCC=clang HOSTCXX=clang++
       LD=ld.lld HOSTLD=ld.lld AR=llvm-ar NM=llvm-nm
       OBJCOPY=llvm-objcopy OBJDUMP=llvm-objdump STRIP=llvm-strip
       CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_ARM32=arm-linux-gnueabi-
       CLANG_TRIPLE=aarch64-linux-gnu-
       KBUILD_BUILD_USER=openawdl KBUILD_BUILD_HOST=awdl-lab"
    $M olddefconfig
    grep -q "^CONFIG_CFG80211_AWDL_MGMT_TX=y" out/.config
    grep -q "^CONFIG_QCACLD_AWDL_MON_TX=y" out/.config
    diff <(grep "^CONFIG_" /work/out/device.config | grep -v CC_VERSION_TEXT | sort) \
         <(grep "^CONFIG_" out/.config | grep -v CC_VERSION_TEXT | sort) || true
    if ! $M Image > out/make.log 2>&1; then
        grep -nE "error|Error" out/make.log | head -30; tail -20 out/make.log; exit 1
    fi
    grep -ciE "warning" out/make.log | sed "s/^/compiler warnings: /"
    cp out/arch/arm64/boot/Image /work/out/Image
    echo "kernel release: $(cat out/include/config/kernel.release)"
' 2>&1 | sed 's/^/  /'

if [ "$build_only" = 1 ]; then
    shasum -a 256 "$out/Image"
    exit 0
fi

# Repack on the device with its own magiskboot (keeps Magisk in the ramdisk).
tmp=/data/local/tmp/awdl-boot
adb -s "$serial" shell su -c "'rm -rf $tmp; mkdir $tmp; dd if=/dev/block/by-name/boot\$(getprop ro.boot.slot_suffix) of=$tmp/boot.img bs=4M 2>/dev/null'"
adb -s "$serial" push "$out/Image" /data/local/tmp/awdl-Image >/dev/null
adb -s "$serial" shell su -c "'cd $tmp && /data/adb/magisk/magiskboot unpack boot.img >/dev/null 2>&1 && mv /data/local/tmp/awdl-Image kernel && /data/adb/magisk/magiskboot repack boot.img /data/local/tmp/$name.img 2>&1 | tail -3 && chmod 644 /data/local/tmp/$name.img'"
adb -s "$serial" pull /data/local/tmp/$name.img "$out/$name.img" >/dev/null
adb -s "$serial" shell su -c "'rm -rf $tmp /data/local/tmp/$name.img /data/local/tmp/awdl-Image'"
shasum -a 256 "$out/Image" "$out/$name.img"
echo "boot it once (nothing flashed): fastboot boot $out/$name.img"
