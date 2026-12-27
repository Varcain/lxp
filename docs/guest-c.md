# Run a C program with libc

Complete the [QEMU setup](../ports/qemu-mps2/README.md) through
`bash fetch-deps.sh` and install `cpio`. The firmware uses `arm-none-eabi-gcc`.
The guest needs a Linux FDPIC compiler.

## Get the guest compiler

If you lack `arm-buildroot-uclinuxfdpiceabi-gcc`, run this in
[Buildroot](https://github.com/Varcain/buildroot) at the
[BusyBox revision](../ports/qemu-mps2/guest/SOURCES.md) `885aeaf`.
The unused LVBench package requires a local path.

```sh
make overtos_fdpic_defconfig && make OVERTOS_LVBENCH_SITE="$PWD" toolchain
```

## Build and run

In `ports/qemu-mps2`, set `FDCC` below. This packages your program with
the M3 loader and libc. `M=app` runs `/bin/app` with only `argv[0]` (`app`).
To include an input file, see [Replay sensor samples](replay.md).

```sh
(
set -e
FDCC=/path/to/buildroot/output/host/bin/arm-buildroot-uclinuxfdpiceabi-gcc
work=$(mktemp -d)
(cd "$work" && cpio -id bin lib 'lib/*') < guest/rootfs_m3.cpio
cat > "$work/demo.c" <<'EOF'
#include <stdio.h>

int main(void)
{
	printf("Temperature: %d C\n", 21);
	return 0;
}
EOF
"$FDCC" -mfdpic -Os "$work/demo.c" -o "$work/bin/app"
(cd "$work" && find bin lib | cpio -o -H newc > demo.cpio)
M=app M3_CPIO="$work/demo.cpio" EXPECT='Temperature: 21 C' bash run.sh
)
```

`PASS: Temperature: 21 C` requires a clean QEMU exit and an exact match
for one nonempty `EXPECT` line in `build/app.log`. To skip output checks,
omit `EXPECT` and use `bash run.sh --capture`. Each run replaces the log.

- Set `TIMEOUT=120` to extend QEMU's 30-second limit.
- For guest-only changes, rerun the block with `REUSE_APP=1` before
  `M=app`. This trusts `build/app.elf` without checking for changes.
  Omit it after another demo or changes to firmware, configuration or tools.

## Files and clocks

The archive is read-only. `fopen("/weather.csv", "a")` creates a new file
in RAM until restart. The parent directory must exist.

Measure elapsed time with `clock_gettime(CLOCK_MONOTONIC, &ts)`. QEMU MPS2
uptime advances in 1 ms ticks even though `clock_getres()` reports 1 ns.

LXP has no RTC. Set the shared wall clock at each host startup with
`clock_settime(CLOCK_REALTIME, &ts)` in a guest with effective UID 0. See the
[initial time](syscall-compat.md) under `clock_gettime`.
