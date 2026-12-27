# NuttX Cortex-M port

Enable `CONFIG_BUILD_FLAT` and disable `CONFIG_ARM_MPU` so LXP can program
the MPU. Enable `CONFIG_DRIVERS_NOTE`, `CONFIG_SCHED_INSTRUMENTATION_SWITCH`
and `CONFIG_SIG_SIGSTOP_ACTION`. Set a positive `CONFIG_RR_INTERVAL` for
native round robin.

## Check NuttX internals on upgrade

- Check exception chaining to `arm_svcall` and `arm_hardfault`. NuttX
  saves the end of the hardware frame in `REG_SP`. When stacked xPSR bit 9
  is set, the pre-exception SP is one word higher. Place rebuilt frames
  below any padding and derive bit 9 from the destination SP. Changing
  `REG_SP` alone does not move the hardware frame. With `CONFIG_ARCH_FPU`,
  NuttX also saves the full floating-point state in the exception context.
- Verify that `nxsched_suspend`, `g_stoppedtasks` and
  `nxsched_add_readytorun` still support parking and resuming a task.
- Check the scheduler note driver. On a switch to a guest, the resume
  hook restores its remaining weighted slice and installs its MPU
  profile as needed.
- Check ready-list order and the TCB fields `flink`, `blink`, `task_state`
  and `sched_priority`. Calling `nxsched_set_param` with the same priority
  must move a ready task behind its peers. Round robin must rotate and
  rearm the slice on the expiring tick before watchdog timers run.

## Configure the host

Follow “Reuse the Cortex-M setup” and “Check guest scheduling” in the
[porting guide](../../docs/porting.md). Define one constant
`g_lxp_nuttx_port_config` from `include/lxp/ports/nuttx.h`.

- Supply `common.thread_list` for host threads. LXP appends guests.
- Set a nonzero `guest_priority`, describe the static MPU regions and
  set trusted TCB bounds covering the port's task array.
- Reserve a native stack of at least 1 KiB per slot outside all guest
  mappings. NuttX keeps trusted TLS data there. The guest runs on its
  own stack.

## Guest scheduling

Native `SCHED_RR` rotates guests when their slices expire. When a waking
guest takes the turn, the port calls `nxsched_set_param` on each guest
ahead of it, moving them to the back in order.
