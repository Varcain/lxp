# lxp QEMU harness — Arm MPS2-AN500 (Cortex-M7) on FreeRTOS

A standalone, end-to-end test harness that runs the lxp Linux personality under
`qemu-system-arm -M mps2-an500`. It builds the same production
`ports/freertos/lxp_freertos_port.c` used by consumers: each guest process is a
restricted FreeRTOS task whose Linux syscalls trap through `SVC_Handler`.

The harness lives entirely under `ports/` and pulls in **no** `src/`/`include/`
dependency on any OS, so `scripts/check-decoupled.sh` still passes.

## Layout

| file | role |
|------|------|
| `fetch-deps.sh` | clones FreeRTOS-Kernel into `vendor/` (gitignored — never committed) |
| `engine.c` | supplies QEMU storage, memory policy, time, entropy and statistics through `g_lxp_freertos_port_config` |
| `../freertos/lxp_freertos_port.c` | shared production task, SVC, fault-containment, park/resume and MPU implementation |
| `boot.c` | reset/vectors, semihosting console + exit, tick clock, coordinator task that calls `lxp_run()` |
| `board/FreeRTOSConfig.h`, `board/mps2_an500.ld` | board config + link map |
| `build.sh` | applies the LXP kernel patch and cross-compiles the module, shared port, FreeRTOS and harness into `firmware.elf` |
| `run.sh` | selects a milestone (`M=1`/`M=2`), (re)generates the embedded cpio, builds, runs QEMU, asserts the marker |
| `guest/lxpsys.h` | shared FDPIC syscall shims (inline `svc`, no libc, no GOT dependency) |
| `guest/hello.c` | the M1 guest (static FDPIC: `write` + `exit_group`) |
| `guest/init.c` | the M2 parent (`pipe` + `vfork` + `execve(/child)` + `wait4`, verifies the round trip) |
| `guest/child.c` | the M2 exec'd child (writes a byte to the inherited pipe end, exits with a code) |
| `guest/syscheck.c` | the M4 conformance guest (resume-register ABI, 32-bit r0, statx via svc6, fork/kill/wait4) |
| `guest/spin.c` | the M4 helper — blocks forever so the parent can kill a live process |
| `guest/fpcheck.c` | the M7 hard-float guest (all VFP registers + FPSCR across deferred/blocking syscalls) |
| `guest/schedtest.c` | the M9 nice-weighted CPU workers (with a 1 kHz higher-priority native preemptor) |
| `guest/wakelat.c` | the M10 wakeup-latency and syscall-heavy share guest |
| `guest/rootfs.cpio` | **M1/M2 pinned fixture** — the built hand-written guests (embedded in flash) |
| `guest/mkrootfs_m3.sh` | rebuilds the minimal busybox rootfs from a Buildroot FDPIC target tree |
| `guest/rootfs_m3.cpio` | **M3 pinned fixture** — minimal dynamic-FDPIC busybox (busybox + ld.so + libc, ~620 KiB) |
| `guest/SOURCES.md` | contents, licenses and corresponding source of both pinned fixtures |
| `guest/buildroot/` | the Buildroot defconfig and BusyBox config the M3 fixture was built with |

## Prerequisites

- `qemu-system-arm` (mps2-an500 machine)
- `arm-none-eabi-gcc` (bare-metal, for the firmware)
- **only for M7, M8 and `REGEN_GUEST=1`:** a uClinux FDPIC toolchain
  (`arm-buildroot-uclinuxfdpiceabi-gcc`) to compile guests from `guest/*.c`

Tool paths come from the environment: `ARMCC` (default: `arm-none-eabi-gcc` on `PATH`),
`QEMU` (default: `/usr/bin/qemu-system-arm`) and `FDCC` (no default; required only for the
guest-compiling milestones above). `guest/mkrootfs_m3.sh` requires `BR_TARGET`, a Buildroot
FDPIC `output/target` tree.

## Usage

```sh
bash fetch-deps.sh          # once — vendors FreeRTOS-Kernel
M=1 bash run.sh             # M1: /hello             -> asserts "lxp-m1-ok"  (default M=1)
M=2 bash run.sh             # M2: /init execs /child -> asserts "lxp-m2-ok"
M=3 bash run.sh             # M3: /bin/busybox echo  -> asserts "lxp-m3-ok"  (busybox from PSRAM)
M=4 bash run.sh             # M4: /syscheck          -> asserts "lxp-m4-ok"  (syscall conformance)
M=7 bash run.sh             # M7: hard-float /fpcheck -> asserts "lxp-m7-ok" (needs FDPIC gcc)
M=9 bash run.sh             # M9: weighted CPU guests under native preemption -> "lxp-m9-ok"
M=10 bash run.sh            # M10: wakeup latency beside a spinning peer -> "lxp-m10-ok"
REGEN_GUEST=1 bash run.sh   # rebuild guest/rootfs.cpio from guest/*.c first (needs FDPIC gcc)
```

`run.sh` exits 0 and prints `PASS: lxp-m<N>-ok` on success. M1/M2 embed a small cpio in
flash; M3 XIPs `guest/rootfs_m3.cpio` from PSRAM `@0x60000000` (QEMU `-device loader`).
Point `M3_CPIO=...` at a full Buildroot `output/images/rootfs.cpio` to run the complete
rootfs (~11 MiB) instead of the minimal fixture.

## Milestones

- **M1** — static-FDPIC `hello` (`write`+`exit`) end-to-end. **Done.**
- **M2** — `pipe` + `vfork` + `execve` + `wait4` across slots (multi-slot spawn_launch +
  spawn_resume, pipe IPC, reaped exit status). **Done.**
- **M3a** — dynamic-FDPIC busybox: `ld-uClibc.so.0` + `libuClibc` loaded/relocated, libc
  mmap'd into the PSRAM `dyn_pool`, cpio XIP'd from PSRAM. The loader milestone is complete;
  current builds run it under the M3b isolation below.
- **M3b** — unprivileged guests + per-slot MPU (W^X) via the ARM_CM4_MPU port. All three
  milestones run unprivileged; a stray access faults MemManage (contained as SIGSEGV).
- **M4** — syscall conformance on the true SVC path. `/syscheck` drives exactly what host
  cmocka (`tests/suites/test_syscall_conformance.c`) cannot reach: the `lxp_dispatch`
  resume-register ABI (r1-r3 survive the trap — the class of the M2 wait4 bug), the 32-bit-r0
  truncation, the `-errno` sign through the real frame, the >4-arg (svc6) struct-returning
  marshalling (`statx`), and the run-loop-intercepted `fork`/`kill`/`wait4` (execs `/spin`,
  signals it with SIGTERM, reaps a WIFSIGNALED child). The host suite owns value/errno/struct
  correctness under ASan/UBSan; M4 owns the execution-fidelity residual. **Done.**
- **M7** — hard-float FDPIC execution. `/fpcheck` verifies VFP argument codegen, all
  `s0-s31` registers and FPSCR across both the deferred coordinator and a blocking
  saved-frame resume of the persistent guest task. It is generated on demand because
  the normal pinned fixture deliberately remains soft-float. **Done.**
- **M9** — proportional guest scheduling under native preemption. `/schedtest`
  runs identical co-resident `CLONE_VM` workers at nice -20 and nice +19 while a
  higher-priority native task wakes at 1 kHz. It requires forward progress from
  both workers, a bounded 8:1–40:1 work ratio, and at least 1,000 native wakeups
  during the two-second window. This catches equal-priority ready-list rotation
  bypassing the LXP weighted gate. A one-off high-water probe measured the
  selector at 33 words under this stress; its production stack retains 128 words
  (512 bytes), nearly four times that peak. **Done.**
- **M10** — a guest resumed from park preempts an equal-weight peer. `/wakelat`
  times a pipe read woken by a writer that then spins for 50 ticks (at most 3
  ticks late, not a 10-tick quantum), and compares a pure spinner with a worker
  that makes a deferred syscall after every block (within 3:1 either way, so
  per-guest quantum accounting survives the frequent resumes). Beside that
  worker, 100 pipe round trips with an echo worker must take at most 400
  ticks. Last, three spinners beside a 1 ms sleep loop must each get at least
  a third of the largest share. **Done.**

## Gotchas (learned the hard way)

- **Thumb entry bit.** Cortex-M is Thumb-only. The guest entry PC handed to
  `prog_tramp`'s `bx` must have bit 0 set, else the core switches to ARM state →
  `INVSTATE` UsageFault. The loader's launch contract supplies the tagged entry,
  and the shared port preserves it through park/resume.
- **cpio alignment.** The embedded cpio blob is XIP'd in place, so the FDPIC ELF's
  Thumb text and its word literal pools must be word-aligned. An unaligned blob
  lands `_start` on an odd byte → misaligned Thumb → `INVSTATE`/`NOCP`. `run.sh`
  aligns the generated `rootfs_cpio[]` to 16.
- **MPU region count.** `configTOTAL_MPU_REGIONS` must equal the hardware MPU region
  count (QEMU's an500 CM7 reports 16) or the ARM_CM4_MPU port SILENTLY skips all MPU
  setup and then HardFaults at scheduler start.
- **CM4_MPU + softfp, not CM3_MPU.** A dynamic M3 guest needs 4 per-task MPU regions
  (program + dyn_pool + two cpio windows); CM3_MPU exposes only 3, so the port is
  ARM_CM4_MPU. Its context switch has VFP save/restore asm, so the firmware is built
  `-mfloat-abi=softfp` (link-compatible with soft-float guests). Those guests leave
  FPCA clear; M7 deliberately activates it and exercises LXP's optional VFP context path.
- **Syscall resume preserves r1-r3.** The Linux syscall ABI preserves r1-r14 (only r0
  is the return). A parking syscall that resumes must restore r1-r3, or a guest that
  reuses an arg register after the call reads garbage (this manifested as `wait4`
  intermittently taking WNOHANG). The module captures them (`lxp_resume_ctx`); the
  restore in `prog_tramp` stages `ctx.pc` 8 bytes below sp so it can't clobber the
  descriptor's own `ctx.r3` (`stash_desc` leaves that gap).
