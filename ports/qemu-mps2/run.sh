#!/bin/bash
# Build the firmware for a milestone and assert the guest marker under QEMU.
# Run from ports/qemu-mps2/ (after `bash fetch-deps.sh`).
#
#   M=1 bash run.sh   (default)  -> /hello                 -> "lxp-m1-ok"
#   M=2 bash run.sh              -> /init execs /child     -> "lxp-m2-ok"
#   M=3 bash run.sh              -> /bin/busybox echo ...  -> "lxp-m3-ok"
#   M=7 bash run.sh              -> hard-float /fpcheck     -> "lxp-m7-ok"
#   M=9 bash run.sh              -> nice-weighted workers   -> "lxp-m9-ok"
#   M=10 bash run.sh             -> wakeup latency, shares  -> "lxp-m10-ok"
#
# Static-fixture milestones embed a small cpio in flash (pinned guest/rootfs.cpio; CI needs only
# arm-none-eabi-gcc + qemu). M3 XIPs a big dynamic-FDPIC busybox cpio from PSRAM
# @0x60000000 via `-device loader`; M3_CPIO points at it (default: the pinned
# guest/rootfs_m3.cpio). Use REGEN_GUEST=demo for a temporary M1 or M2 archive.
# REGEN_GUEST=1 rebuilds the pinned flash fixture. Both modes and M7/M8 need FDCC.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
FDCC="${FDCC:-}"
QEMU="${QEMU:-/usr/bin/qemu-system-arm}"

# Force the AN500's Cortex-M7 to its real 16 MPU regions. QEMU modelled the AN500 M7 with the
# CPU default of 8 regions until the fix in qemu 10.0.3 ("Configure the AN500 CPU with 16 MPU
# regions"); on an older QEMU (Ubuntu 24.04 ships 8.2) the FreeRTOS ARM_CM4_MPU port sees a
# count != configTOTAL_MPU_REGIONS(16), SILENTLY skips MPU setup, and every guest HardFaults at
# scheduler start. This -global overrides the CPU default so the emulation matches real hardware;
# it is a no-op on QEMU >=10.0.3, which already configures 16.
QEMU_MPU="-global cortex-m7-arm-cpu.pmsav7-dregion=16"

M="${M:-1}"
capture=0
if (( $# )); then
    if [[ $# != 1 || $1 != --capture || $M != app ]]; then
        echo "usage: bash run.sh [--capture] (--capture requires M=app)" >&2
        exit 2
    fi
    capture=1
fi
case "$M" in
    1) MARK="lxp-m1-ok" ;;
    2) MARK="lxp-m2-ok" ;;
    3) MARK="lxp-m3-ok" ;;
    4) MARK="lxp-m4-ok" ;;
    5) MARK="lxp-m5-ok" ;;
    6) MARK="lxp-m6-ok" ;;
    7) MARK="lxp-m7-ok" ;;
    8) MARK="lxp-m8-ok" ;;
    9) MARK="lxp-m9-ok" ;;
    10) MARK="lxp-m10-ok" ;;
    app)
        MARK="${EXPECT:-}"
        if [[ $capture == 0 && ( -z "$MARK" || "$MARK" == *$'\n'* ) ]]; then
            echo "M=app needs one nonempty line in EXPECT" >&2
            exit 2
        fi
        if [ ! -f "${M3_CPIO:-}" ]; then
            echo "M=app needs M3_CPIO pointing to an archive with /bin/app" >&2
            exit 2
        fi ;;
    *) echo "unknown milestone M=$M (use 1..10 or app)"; exit 2 ;;
esac

REUSE_APP="${REUSE_APP-0}"
case "$REUSE_APP" in
    0) ;;
    1) [ "$M" = app ] || { echo "REUSE_APP=1 requires M=app" >&2; exit 2; } ;;
    *) echo "unknown REUSE_APP=$REUSE_APP (use 0 or 1)" >&2; exit 2 ;;
esac

REGEN_GUEST="${REGEN_GUEST:-0}"
case "$REGEN_GUEST" in
    0|1) ;;
    demo)
        case "$M" in
            1) GUESTS="hello" ;;
            2) GUESTS="init child" ;;
            *) echo "REGEN_GUEST=demo supports only M=1 and M=2" >&2; exit 2 ;;
        esac ;;
    *) echo "unknown REGEN_GUEST=$REGEN_GUEST (use 0, demo or 1)" >&2; exit 2 ;;
esac

mkdir -p build
LOG="$HERE/build/m$M.log"
rc=0

if [ "$M" != 3 ] && [ "$M" != 6 ] && [ "$M" != app ]; then
    # ---- flash-embedded fixture --------------------------------------------
    CPIO_IMAGE="guest/rootfs.cpio"
    if [ "$M" = 7 ]; then
        [ -x "$FDCC" ] || { echo "M7 needs an FDPIC gcc: set FDCC=/path/to/arm-buildroot-uclinuxfdpiceabi-gcc"; exit 1; }
        M7_ROOT="$HERE/build/m7-root"
        rm -rf "$M7_ROOT"
        mkdir -p "$M7_ROOT"
        "$FDCC" -mfdpic -static -nostdlib -Os -ffreestanding -e _start -Iguest \
            -mcpu=cortex-m7 -mthumb -mfpu=fpv5-sp-d16 -mfloat-abi=hard \
            -o "$M7_ROOT/fpcheck" guest/fpcheck.c
        ( cd "$M7_ROOT" && printf '%s\n' fpcheck | cpio -o -H newc 2>/dev/null > ../m7-rootfs.cpio )
        CPIO_IMAGE="$HERE/build/m7-rootfs.cpio"
    elif [ "$M" = 8 ]; then
        # vfork + failed-exec regression: built standalone at run time (soft-float, like the
        # pinned fixture guests) so CI needs only the FDPIC gcc, no fixture regeneration.
        [ -x "$FDCC" ] || { echo "M8 needs an FDPIC gcc: set FDCC=/path/to/arm-buildroot-uclinuxfdpiceabi-gcc"; exit 1; }
        M8_ROOT="$HERE/build/m8-root"
        rm -rf "$M8_ROOT"; mkdir -p "$M8_ROOT"
        "$FDCC" -mfdpic -static -nostdlib -Os -ffreestanding -e _start -Iguest \
            -mcpu=cortex-m7 -mthumb -o "$M8_ROOT/vforkx" guest/vforkx.c
        ( cd "$M8_ROOT" && printf '%s\n' vforkx | cpio -o -H newc 2>/dev/null > ../m8-rootfs.cpio )
        CPIO_IMAGE="$HERE/build/m8-rootfs.cpio"
    elif [ "$REGEN_GUEST" != 0 ]; then
        [ -x "$FDCC" ] || { echo "REGEN_GUEST=$REGEN_GUEST needs an FDPIC gcc: set FDCC=/path/to/arm-buildroot-uclinuxfdpiceabi-gcc" >&2; exit 1; }
        if [ "$REGEN_GUEST" = demo ]; then
            WORK="$HERE/build"
            CPIO_IMAGE="build/rootfs.cpio"
        else
            WORK="$HERE/guest"
            GUESTS="hello init child syscheck spin futex schedtest wakelat"
        fi
        ( cd guest
          rm -rf "$WORK/root" && mkdir "$WORK/root"
          for g in $GUESTS; do
              "$FDCC" -mfdpic -static -nostdlib -Os -ffreestanding -e _start -I. -o "$WORK/$g.elf" "$g.c"
              cp "$WORK/$g.elf" "$WORK/root/$g"
          done
          cd "$WORK/root" && printf '%s\n' $GUESTS | cpio -o -H newc 2>/dev/null > ../rootfs.cpio )
        echo "built $CPIO_IMAGE ($GUESTS)"
    fi
    [ -f "$CPIO_IMAGE" ] || { echo "missing pinned fixture $CPIO_IMAGE (run REGEN_GUEST=1)"; exit 1; }

    # Embed the cpio as a flash blob, aligned to >=4 so the XIP'd FDPIC ELF (Thumb text +
    # word literals) lands word-aligned — an unaligned blob -> misaligned Thumb -> fault.
    { echo "/* generated from $CPIO_IMAGE — do not edit */"
      xxd -i "$CPIO_IMAGE" | sed 's/unsigned char .*\[\]/const unsigned char rootfs_cpio[] __attribute__((aligned(16)))/; s/unsigned int .*_len/const unsigned int rootfs_cpio_len/'
    } > rootfs_cpio.h

    MILESTONE="$M" bash build.sh > build.log 2>&1 || { echo "BUILD FAILED"; grep -iE 'error|undefined|will not fit' build.log | head; exit 1; }

    # M9 sleeps 2000 guest ticks while its workers spin. QEMU delivers SysTick more slowly
    # while a guest runs a tight loop, and how much slower moves with code layout (90 to 500
    # ticks/s observed), so M9 gets the time for 2000 of the slowest ticks; M10 needs ~1300.
    RUN_TIMEOUT=10
    [ "$M" = 9 ] && RUN_TIMEOUT=90
    [ "$M" = 10 ] && RUN_TIMEOUT=90
    echo "=== M$M QEMU run ==="
    timeout "${TIMEOUT:-$RUN_TIMEOUT}" "$QEMU" -M mps2-an500 -m 16 -nographic -no-reboot $QEMU_MPU \
        -semihosting-config enable=on -kernel firmware.elf > "$LOG" 2>&1 || rc=$?
else
    # Dynamic FDPIC guests run from PSRAM.
    if [ "$M" = app ]; then
        MILESTONE=11
        LOG="$HERE/build/app.log"
        echo "app rootfs: $M3_CPIO"
        BANNER="app QEMU run (/bin/app from PSRAM)"
    else
        MILESTONE="$M"
        M3_CPIO="${M3_CPIO:-$HERE/guest/rootfs_m3.cpio}"
        [ -f "$M3_CPIO" ] || { echo "missing M3 rootfs cpio: $M3_CPIO (build it: bash guest/mkrootfs_m3.sh)"; exit 1; }
        echo "M3 rootfs: $M3_CPIO ($(stat -c %s "$M3_CPIO") bytes)"
        BANNER="M$M QEMU run (dynamic-FDPIC busybox from PSRAM)"
    fi

    KERNEL=firmware.elf
    if [ "$REUSE_APP" = 1 ]; then
        KERNEL=build/app.elf
        if [ ! -f "$KERNEL" ]; then
            echo "missing $KERNEL (run M=app without REUSE_APP first)" >&2
            exit 1
        fi
    else
        MILESTONE="$MILESTONE" bash build.sh > build.log 2>&1 || { echo "BUILD FAILED"; grep -iE 'error|undefined|will not fit' build.log | head; exit 1; }
        if [ "$M" = app ]; then
            cp firmware.elf build/app.elf
        fi
    fi

    echo "=== $BANNER ==="
    timeout "${TIMEOUT:-30}" "$QEMU" -M mps2-an500 -m 16 -nographic -no-reboot $QEMU_MPU \
        -semihosting-config enable=on -kernel "$KERNEL" \
        -device "loader,file=$M3_CPIO,addr=0x60000000,force-raw=on" > "$LOG" 2>&1 || rc=$?
fi

cat "$LOG"
if (( capture && rc == 0 )); then
    exit 0
fi
echo "=== verdict ==="
if [ "$rc" -ne 0 ]; then
    echo "FAIL: QEMU run exited with status $rc"
    exit "$rc"
fi
if [ "$M" = 10 ]; then
    grep -Exq "$MARK late=[0-9]+ spin=[0-9]+ call=[0-9]+ trips=[0-9]+ share=[0-9]+/[0-9]+" "$LOG"
else
    grep -Fxq -- "$MARK" "$LOG"
fi || { echo "FAIL: missing $MARK result line"; exit 1; }
echo "PASS: $MARK"
