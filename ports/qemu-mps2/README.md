# Run LXP on FreeRTOS in QEMU

Install Bash, Git, GNU `timeout` and `stat`, `xxd`, and QEMU with the
`mps2-an500` Cortex-M7 board. The firmware needs `arm-none-eabi-gcc`
with Newlib's `nano.specs` and `nosys.specs`.

From the repository root, run the smallest guest first.

```sh
cd ports/qemu-mps2
bash fetch-deps.sh
M=1 bash run.sh
```

Look for `PASS: lxp-m1-ok` on the last line. The first setup fetches
FreeRTOS-Kernel V11.1.0 into `vendor/`. The build applies the LXP MPU patch.
Set `ARMCC` or `QEMU` to override `arm-none-eabi-gcc` on your path or
`/usr/bin/qemu-system-arm`.

## Choose a test

Change `M` in the last command. It defaults to 1. CI runs M1 through M6.
Each demo prints `lxp-m<N>-ok`, where `<N>` is the test number. Only M7
and M8 need extra tools for a default run. They build temporary archives
with `cpio` and an FDPIC GCC whose full path you supply in `FDCC`.

| M | What the guest checks | Archive |
|---|---|---|
| 1 | `/hello` writes to the console and exits | Flash |
| 2 | `/init` runs `/child` and checks the pipe byte and exit status | Flash |
| 3 | Dynamically linked BusyBox runs `echo` | PSRAM |
| 4 | `/syscheck` tests SVC registers, `statx`, `vfork` and reaping a signalled child | Flash |
| 5 | `/futex` tests a timed wait and a wake between threads | Flash |
| 6 | BusyBox `sh -c` checks `TERM`, `HOME`, `PATH` and a positive `slots_total` with Hush `read` | PSRAM |
| 7 | `/fpcheck` checks hard-float state across deferred and blocking calls | Temporary flash |
| 8 | `/vforkx` reaps status 127 after `execve` fails | Temporary flash |
| 9 | `/schedtest` checks weighted CPU shares under native preemption | Flash |
| 10 | `/wakelat` checks pipe wake latency and scheduling fairness | Flash |

See [Run a C program with libc](../../docs/guest-c.md) for the FDPIC compiler
and a standalone program with `main` and `printf`.

## Edit M1 or M2

Install `cpio` and set `FDCC` to the full path of your guest compiler.
After each edit, run the matching command from `ports/qemu-mps2`.
Each builds only that demo in a temporary archive, leaving the tracked
archives unchanged.

```sh
export FDCC=/path/to/buildroot/output/host/bin/arm-buildroot-uclinuxfdpiceabi-gcc
REGEN_GUEST=demo M=1 bash run.sh
REGEN_GUEST=demo M=2 bash run.sh
```

For **M1**, insert this before the marker write in `guest/hello.c`’s `_start`.
Expect `Hello!` followed by `lxp-m1-ok` in `build/m1.log`.

```c
static const char message[] = "Hello!\n";
if (sys_write(1, message, sizeof message - 1) != (long)(sizeof message - 1))
	sys_exit(1);
```

For more system calls, replace both local definitions of `sys_write` and
`sys_exit` with `#include "lxpsys.h"`. Keep `_start`.

For **M2**, change `"K"` in `guest/child.c` and `'K'` in `guest/init.c` to the
same byte. The child writes it to inherited descriptor 4. The parent
prints `lxp-m2-ok` after checking the byte, PID and exit code 7 (raw
`wait4` status `7 << 8`). It closes its own write end before reading so
a child that exits without writing produces EOF.

### Check MPU isolation in QEMU

Optionally run `arm-none-eabi-nm firmware.elf | grep g_prog_regions` after
M2. The parent uses that base and the child starts 256 KiB later. Adjust
both addresses below if the base differs from `0x20080000`.

In `guest/child.c`, insert `(void)*(volatile unsigned char *)0x200c0000UL;`
after the write. Rebuild M2 and expect `PASS: lxp-m2-ok`. Then read
`0x20080000` instead and replace `(((status >> 8) & 0xff) == 7)` in
`guest/init.c` with `(status == 11)`. A pass now confirms a fault
(raw `SIGSEGV` status 11, shell status 139). Undo the edits when done.

## Change the guest archive

- Flash uses `guest/rootfs.cpio`. **Save any local archive changes first.**
  `REGEN_GUEST=1 bash run.sh` rebuilds all eight flash guests with `FDCC`
  and `cpio`, overwrites this tracked archive and runs M1.
- PSRAM starts at `0x60000000`. Set `M3_CPIO` to supply the required archive
  for `M=app` or override `guest/rootfs_m3.cpio` for M3 and M6. Both demos
  still launch `/bin/busybox` with the arguments in `boot.c`. Use an
  uncompressed `newc` archive with at most 12 MiB, 512 entries and
  24 KiB of name storage.

See [guest sources, licenses and rebuild instructions](guest/SOURCES.md).

## Diagnose a failure

Check `build.log` for `LINK rc=0`, then read the QEMU log (for example,
`build/m1.log`). Save both before the next build clears `build/` and
overwrites `build.log`. QEMU must exit with status zero. The marker must
fill a line by itself in M1 through M9. M10 appends metrics on that line.

- If the run times out (status 124), try `TIMEOUT=120`. QEMU gets
  10 seconds by default, 30 for M3, M6 and `M=app`, or 90 for M9 and M10.
- `lxp-m9-share-ok` means the workers passed the CPU share check.
  The coordinator in `boot.c` also requires a zero guest exit status and
  at least 1,000 native wakeups before it prints `lxp-m9-ok`.
- Firmware checks for 16 regions before starting
  the scheduler. If launching QEMU directly, include the option used by
  `run.sh`, `-global cortex-m7-arm-cpu.pmsav7-dregion=16`.
- For `INVSTATE` at guest entry, check that the entry address has bit 0
  set for Thumb. Code runs in place, so keep the ELF text and literal
  pools word-aligned. The script aligns `rootfs_cpio` to 16 bytes.
