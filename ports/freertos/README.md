# FreeRTOS MPU port

Use FreeRTOS-Kernel V11.1.0 with the GCC `ARM_CM4_MPU` port and MPU wrappers.
Before compiling, apply
`patches/0001-arm-cm4-mpu-drop-global-user-peripheral-map.patch`.
On upgrade, check that the global unprivileged peripheral mapping is gone
and that both first-task startup and PendSV restore the extra per-task MPU
descriptor.

Build `ports/freertos/lxp_freertos_port.c` and
`ports/common/lxp_cortex_m_port.c` alongside the kernel and LXP. CMake's
`lxp::lxp` omits both. Use consistent LXP feature and size settings throughout.

## Wire the exception vectors

LXP supplies `SVC_Handler`, `MemManage_Handler`, `BusFault_Handler` and
`UsageFault_Handler`. The board supplies `HardFault_Handler`. Route PendSV
and SysTick to FreeRTOS.

Remove any alias from `vPortSVCHandler` to `SVC_Handler`. LXP handles all
Thread-mode SVCs from an active guest, including FreeRTOS numbers, and
forwards everything else to `vPortSVCHandler`, including scheduler startup.

FreeRTOS expects its own SVC vector. Set `configCHECK_HANDLER_INSTALLATION`
to `0` in `FreeRTOSConfig.h` and verify PendSV manually because this
disables both checks.

## Configure the host

[Size the guest memory](../../docs/porting.md) and define one constant
`g_lxp_freertos_port_config` from `include/lxp/ports/freertos.h` in board
code. See `ports/qemu-mps2/engine.c` and `ports/qemu-mps2/board/mps2_an500.ld`.
The port defines `g_lxp_host_engine` and `g_lxp_cortex_m_port_common`.

- Supply `random_fill` and describe the rootfs MPU regions.
- Set `idle < guest_priority < scheduler_priority <= coordinator priority`.
  The [QEMU example](../qemu-mps2/README.md) puts guests one level above
  idle and the selector two levels above idle.
- Implement `tick_subscribe` and `tick_unsubscribe` for one SysTick
  subscriber. Synchronize both with SysTick. A busy hook makes preparation
  fail with `LXP_ERR_BUSY`. No callback may run after unsubscribe returns.

## Check the MPU budget

Match `configTOTAL_MPU_REGIONS` to the CPU. The patched port reserves
four regions. Check `portNUM_CONFIGURABLE_REGIONS` in `portmacro.h` for
three slots (program, pool and copied text even when executing in place)
plus one per rootfs window (up to two).

QEMU reserves two PSRAM windows even for M1, requiring five slots.
An eight-region MPU leaves only four. Set `.rootfs_region_count = 0`
only if the global flash mapping lets guests read the entire rootfs
and execute its code.

Give each rootfs window a power-of-two size of at least 32 bytes and
align its base to that size. Preparation rejects invalid windows or
insufficient slots with `LXP_ERR_INVALID_PARAM`.

## Guest scheduling

FreeRTOS advances its ready-list cursor even with time slicing off.
LXP keeps one guest runnable at a time. SysTick charges its weighted
quantum and wakes a privileged selector to rotate guests in task context.
The selector picks the most recently preempted waiting guest. If none
was preempted, it scans for a runnable guest in slot order, starting
after the current slot and wrapping around.
Slot generation checks keep delayed rotations from affecting a replacement
task.

The selector uses `GUEST_SCHED_STACK_WORDS` (128). Each guest trampoline
uses `TRAMP_STACK_WORDS` (192). Teardown withdraws the callback before
deleting the selector. Its static wake semaphore survives across runs.
