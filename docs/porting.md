# Port LXP to an RTOS

If you use an existing port, start with [board integration](port-ownership.md)
and the [FreeRTOS](../ports/freertos/README.md), [NuttX](../ports/nuttx/README.md)
or [Zephyr](../ports/zephyr/README.md) guide.

## Size the board memory

Each Cortex-M image needs a private program region and a pool, even
for static binaries. Supply both in `g_lxp_<rtos>_port_config.common`
(see `include/lxp/ports/cortex_m.h`). The RTOS port points
`g_lxp_cortex_m_port_common` at this field.

| QEMU storage in `ports/qemu-mps2/engine.c` | Defaults in `include/lxp/lxp_config.h` |
| --- | --- |
| `LXP_NREG` × `LXP_PROG_REGION_SIZE` | 8 × 256 KiB = 2 MiB SRAM |
| `LXP_NREG` × `LXP_DYN_POOL_SIZE` | 8 × 512 KiB = 4 MiB PSRAM |

- Size `LXP_NREG` for concurrent images. Allow extra task slots in
  `LXP_NSLOT` for `vfork` and provide one exec capture per slot.
- Allow room in each program region for writable data, the guest stack
  and any copied text. A static image also takes `LXP_PROG_ARENA_SIZE`
  (96 KiB by default) from that region. A dynamic image uses its pool
  for the heap and writable shared library data.
- Align each region and pool to its own power-of-two size and keep the
  arrays disjoint. For portability, align the base of `.common.dynamic_pools`
  to `LXP_DYN_POOL_SIZE` even if every pool is smaller.
- To save RAM, list pool sizes in `.common.pool_classes` in strictly
  decreasing order, each between 32 bytes and `LXP_DYN_POOL_SIZE`.
  Set `.common.pool_class_count` to the number of classes. Use positive
  counts totaling `LXP_NREG` and reserve the sum of size × count across
  classes.

Budget separately for alignment gaps, exec captures, LXP and RTOS state,
host stacks and the rootfs. Check the linker map against your budget.

### Fit the M3 BusyBox demo in 768 KiB of SRAM

This limits linked SRAM only for `/bin/busybox echo lxp-m3-ok` on
[QEMU](../ports/qemu-mps2/README.md). Firmware stays in flash and the rootfs
in external PSRAM. Insert these lines before `LXPFLAGS=` in
`ports/qemu-mps2/build.sh`.

```sh
FLAGS="$FLAGS -DLXP_NREG=1 -DLXP_NSLOT=2"
FLAGS="$FLAGS -DLXP_PROG_REGION_SIZE=0x20000u -DLXP_DYN_POOL_SIZE=0x40000u"
```

From `ports/qemu-mps2`, edit `board/mps2_an500.ld` and run M3.

1. Set the `RAM` length to `768K`.
2. Insert `*(.bss.g_prog_regions)` before `*(.bss*)` to avoid padding
   that can push the stack into the pool.
3. In `.lxp_regions`, replace `ALIGN(0x40000)` with `ALIGN(8)`.
4. Place `.psram` at `0x20080000` with `> RAM` and keep `NOLOAD`.

```sh
M=3 bash run.sh
arm-none-eabi-nm -S firmware.elf | grep -E 'g_prog_regions|__msp_top|g_dyn_pools'
```

Expect `PASS: lxp-m3-ok`. Verify that `__msp_top` is below `g_dyn_pools`
at `0x20080000`. Undo both file edits before running other demos.

## Write a new RTOS port

Start with one unprivileged task that writes to the console and exits.
Then run a parent that waits for a child. The second test exercises the
handoff between the guest's SVC handler and the coordinator.

- In `ports/<rtos>/`, define `const lxp_os_ops_t g_lxp_host_engine` and
  handle guest `svc #0` and faults. Keep native RTOS headers here.
- In `include/lxp/ports/<rtos>.h`, declare `lxp_<rtos>_port_config_t`.
  The [embedding system](port-ownership.md) supplies board settings in
  `g_lxp_<rtos>_port_config` and passes the engine through `lxp_providers_t.os`.
- Compile the port with the core, coordinator, port support and enabled
  optional groups in `cmake/lxp_sources.cmake`. Use the same feature and
  sizing definitions throughout. Use LXP’s `include/` and keep `src/` private.
  Run `scripts/check-decoupled.sh` to catch references to consumers.

## Pass startup validation

Check these four groups in `include/lxp/lxp_port.h`. If the table fails
`lxp_os_ops_valid()`, `lxp_run()` returns `LXP_ERR_INVALID_PARAM`.

- `core` needs `crit_enter` and `crit_exit` to mask guest SVC, and
  `event_post` and `event_wait` to wake the coordinator. A post before a
  wait must still wake it. Round positive waits up to whole ticks.
- `task` needs all launch, park, resume and abort operations described
  below. Optional `guest_stack_usage` reports aggregate used and total
  bytes through two output pointers.
- `memory` must return storage from `region` for every region and
  `exec_capture` for every slot before `prepare`. Supply the memory
  contract, its validator and executable publication. Add `exec_stage`
  for `LXP_ENABLE_NETFS_EXEC`. The generic interface only needs the
  `dyn_pool` callback for dynamic binaries. The shared Cortex-M validator
  always checks pool storage.
- `services` needs `random_fill` and both monotonic clocks, `time_us` and
  `time_ns`. Both clocks must work without blocking in SVC.

The optional `core.prepare` can install handlers and enable MemManage,
BusFault and UsageFault in SHCSR. Pair it with `teardown` to undo even a
partially failed setup. After setup, `memory.validate_memory_contract`
must check `cpu_memory_contract` against live hardware before LXP loads
an image.

### Reuse the Cortex-M setup

Compile `ports/common/lxp_cortex_m_port.c`. Put `lxp_cortex_m_port_common_t`
first in the configuration type as `.common`. Define the pointer to
that field in the new port.

In `prepare`, check `lxp_cortex_m_port_config_valid()`, then call
`lxp_cortex_m_port_cache_prepare()` and `lxp_cortex_m_port_host_prepare()`.
The shared code also checks pools, `mem_stats` and `system_version`.
If pool sizes vary, program each region with its own pool size.

## Launch the first task

1. Make copied text visible to instruction fetch in
   `memory.publish_executable` before task creation. Even a coherent CPU
   needs an explicit implementation that validates the range.
2. In `task.spawn_launch(slot, ridx, launch)`, record the slot generation
   before any call that could schedule the task. A guest can trap before
   that call returns.
3. Build the MPU profile from `lxp_slot_memory_policy()`. Limit access to
   the guest's program region, pool, shared read-only text and device
   grants. Cache the profile with `lxp_memory_policy_make_key()` and
   rebuild when `lxp_memory_policy_matches_key()` fails.
4. Read back the programmed MPU. Use `lxp_cortex_m_mpu_snapshot_region_holds()`
   with the effective check for mappings that must win over overlapping
   regions. Start the task unprivileged with the launch registers.

## Handle the first syscall

Check `lxp_trap_active()` and identify the guest slot from the running
task. Forward other SVCs to the RTOS. Verify the active MPU profile
before dispatch. On mismatch, report `LXP_CORTEX_M_MPU_PROFILE_FAULT`
and redirect the guest to the park entry without executing the syscall.

Build a `struct lxp_frame` (`lxp_seam.h`) from `r0` through `r15` and `xpsr`.
For `r13`, recover the pre-exception SP by adding 32 bytes to the stacked
frame address, another 72 for an extended FP frame and 4 if xPSR bit 9
indicates alignment padding.

Call `lxp_dispatch_slot(slot, &frame)` and write back the registers and
flags. Include `r4` through `r11`. In particular, `rt_sigreturn` restores
the interrupted code's FDPIC GOT pointer in `r9`.

For an extended frame, use `lxp_cortex_m_fp_capture()` before dispatch
to force the lazy save, then `lxp_cortex_m_fp_writeback()` afterward.
Both cover `s0` through `s31` and FPSCR. See
`ports/common/lxp_cortex_m_context.h`.

## Block and resume the parent

1. In SVC, `task.park_prepare(slot, ctx)` returns a guest-readable token,
   possibly NULL. LXP redirects the frame to guest-executable
   `task.park_entry(token)` with the token in `r0`.
2. From the coordinator, `task.park_slot(slot)` blocks the existing task.
3. In `task.spawn_resume`, use `LXP_SPAWN_RESUME_PARKED` to restore the
   same task's saved context, condition flags and syscall result in `r0`.
   A fork child uses `LXP_SPAWN_RESUME_START` and gets a new task.
   Publish its generation before scheduling it too.

Reject stale slot generations on park, resume and abort. Return success
only after the transition completes. On failure preserve the prior state
or leave no task after a failed creation. Make `task.abort_slot`
idempotent so cleanup can safely retry.

## Check guest scheduling

The three Cortex-M ports give guests one native priority. Each guest
keeps the time used from its weighted quantum across parks and
preemptions. Host work pauses the count.

A waking guest takes the turn from a peer of equal or lower weight.
The last guest preempted gets the turn back first unless its quantum
expired. On expiry, a guest yields to another runnable guest if there
is one.

Work between samples can go uncharged. Even a deferred syscall that
completes immediately counts as a wakeup.

## Contain a guest fault

Confirm the fault came from guest Thread mode. Send privileged and
handler faults to the RTOS fatal path, even when a guest task is current.
Before using any VFP instruction, prevent a pending lazy save from
writing to an invalid guest stack.

Read the fault status and address using `include/lxp/arch/cortex_m_scb.h`.
Report them with `lxp_slot_report_memory_fault()` and clear the status.
Include PC and LR only from a valid frame. Never read or reuse a frame
after a failed stack save. For a guest killed by `SIGSEGV`, the parent
gets raw `wait4` status 11 and the shell reports 139.

- FreeRTOS builds a replacement frame on the trampoline stack to enter
  the park routine safely.
- Zephyr can abort the faulting thread. Its single reason code can hide
  a simultaneous stacking error, so PC and LR are best effort. It uses
  MMFAR for data access violations and BFAR for precise bus errors.
  The [Zephyr port](../ports/zephyr/README.md) also handles explicit
  rejection of a guest's native syscall before Zephyr builds a synthetic
  frame. It reports SIGSEGV without an address, PC or LR.

## Verify the port

After [QEMU setup](../ports/qemu-mps2/README.md), run the FreeRTOS
reference from `ports/qemu-mps2`.

```sh
M=1 bash run.sh  # PASS: lxp-m1-ok
M=2 bash run.sh  # PASS: lxp-m2-ok
```

Repeat both cases on your port. Check console output and exit first,
then the pipe byte and child status across `vfork`, `exec` and wait.
Host tests alone do not exercise the port.

With a target rootfs, check the following on hardware. QEMU omits caches
and accepts some MPU configurations that silicon rejects.

- Check executable publication, cache coherence and effective MPU regions.
- Run BusyBox shell pipelines, 100 fork/exec cycles and Ctrl-C.
- Have a child read outside its MPU mappings. Check for `SIGSEGV` and
  confirm the shell can still run another command.
- Pass a kernel-only address as the output buffer to `uname`. Expect
  `EFAULT` and verify that the buffer is unchanged.
- On hard-float builds, use M7's `fpcheck` for blocking syscalls. Also
  verify that VFP registers survive a signal handler that uses them.
