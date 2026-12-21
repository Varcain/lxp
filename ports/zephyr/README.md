# Zephyr Cortex-M port

Enable `CONFIG_USERSPACE`, `CONFIG_EXCEPTION_DUMP_HOOK_ONLY` and
`CONFIG_EXTRA_EXCEPTION_INFO`. Disable `CONFIG_USE_SWITCH`,
`CONFIG_SIMPLIFIED_EXCEPTION_CODES` and `CONFIG_TIMESLICING`.

Pass both flags to the linker through the compiler driver.

- `-Wl,--wrap=z_do_kernel_oops` intercepts an unprivileged guest's
  `svc #0` on Zephyr's software-fault path. Other oops calls go to Zephyr.
- `-Wl,--wrap=arch_syscall_oops` lets LXP contain an explicit rejection
  of a guest's native Zephyr syscall. Other privileged faults remain fatal.

On upgrade, compare Cortex-M `svc.S` and `userspace.S` with Zephyr 4.4.
The rejection wrapper expects privileged Thread mode on PSP and a frame
two words below the privileged stack top. If Zephyr has already recorded
`syscall_frame`, it must match that address.

## Configure the host

Follow “Reuse the Cortex-M setup” and “Check guest scheduling” in the
[porting guide](../../docs/porting.md). Define one constant
`g_lxp_zephyr_port_config` from `include/lxp/ports/zephyr.h`.

- Supply `common.thread_list` and `random_fill`.
- Set a nonzero `guest_quantum_ms` and choose priorities so that
  `quantum_priority < guest_priority < CONFIG_NUM_PREEMPT_PRIORITIES`.
- Leave `rootfs_partition_enabled` off for a static XIP mapping.
  Otherwise provide the base and size for the rootfs domain partition.

## Guest scheduling

A 1 ms timer samples the running guest. When its weighted quantum expires,
a worker thread moves it to the back of the queue. Rotating `K_USER`
threads in the timer interrupt could race the exception save.

A pending rotation still moves an expired guest to the back even if
another guest wakes first.
