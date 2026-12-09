# NuttX Cortex-M port

This directory owns the reusable NuttX mechanism required to run LXP guests:
native task creation, SVCall and fault interposition, stopped-task parking and
resume, scheduler-note runtime hooks, and PMSAv7 MPU profile installation.

The embedding product supplies one immutable `lxp_nuttx_port_config_t`. It
contains physical storage placement, static MPU regions and memory attributes,
trusted TCB bounds, native priority, time/thread/memory providers, version
text, optional accounting callbacks, and the live memory-contract validator.
The part every Cortex-M port shares is its `.common` member
(`lxp_cortex_m_port_common_t`, `include/lxp/ports/cortex_m.h`), served by
`ports/common/lxp_cortex_m_port.c`, which a build selecting this port compiles
beside `lxp_nuttx_port.c`. No oveRTOS board or application symbols are
referenced by the port.

The port deliberately has five NuttX-internal dependencies because the public
NuttX API cannot express the required operations: `arm_svcall`,
`arm_hardfault`, `nxsched_suspend`/`nxsched_add_readytorun` with
`g_stoppedtasks`, the scheduler note-driver interface, and the scheduling that
guest turns rely on: the ready-to-run list order and its `flink`, `blink`,
`task_state` and `sched_priority` fields, `nxsched_set_param` at the same
priority moving a ready task behind its equal-priority peers, and native round
robin rotating and re-arming the slice on the expiring tick before watchdog
timers run. They are isolated in
this file and guarded by the production build and hardware tests. A NuttX
upgrade that changes these interfaces must be qualified here rather than
worked around in the consuming application.

Guests share one native priority under `SCHED_RR`. Each guest keeps the ticks
it has used of its weighted quantum across parks and preemptions; the count
pauses while host work runs and is loaded into the native slice at every switch
to the guest, so native round robin rotates it when the quantum is used up. A
guest resumed from park (a wakeup or a deferred syscall) takes the head of the
guest queue from a guest of no greater weight: the port re-sets the same
priority on each guest queued ahead of it (`nxsched_set_param`), which NuttX
implements as a move behind equal-priority peers, so the guest preempted last
runs next. Finding those guests reads the ready-to-run links at the guest
priority. The limits are those of the FreeRTOS port: a guest that wakes and
parks again within one tick is never charged, and a deferred syscall that
completes at once counts as a wakeup.
