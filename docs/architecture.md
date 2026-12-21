# LXP architecture

## Follow a read on an empty pipe

A guest calls `read(fd, buf, 1)` while a writer still has the pipe open.

1. The guest executes `svc #0`. In `src/run/lxp_trap.c`, the trap checks
   the syscall flags. Only calls marked `LXP_SYS_FAST` can take the inline
   table path. For `read`, `defer_syscall()` saves the request, parks the
   guest and wakes the coordinator.
2. In `src/run/lxp_primary.c`, `LXP_EV_DEFER` leads to
   `lxp_execute_deferred()` in `src/lxp_run.c`. It checks the slot
   generation, establishes the guest memory view and calls `lxp_syscall()`
   with the saved registers.
3. Find `LXP_NR_read` in `src/lxp_syscall.c`. Its flags cap the byte
   count for pipes. In `src/sys/lxp_sys_fd.c`, `lxp_sys_read()` calls
   `sys_read()`, which checks the descriptor, destination buffer and
   access mode before calling the file's `read` operation.
4. In `src/fs/lxp_pipe.c`, `pipe_read()` returns `-LXP_EAGAIN` for
   `O_NONBLOCK`. For a blocking read, `lxp_wait_park()` records
   `LXP_WAIT_PIPE` and returns zero internally. The wait record tells
   the coordinator to keep the reader parked.
5. In `src/run/lxp_blocked.c`, `lxp_blocked_retry_pipe()` retries the
   read. If a byte arrives, the reader resumes with a count of one.
   If the last writer closes while the pipe is empty, the guest gets
   zero (EOF).

In `tests/suites/test_coord_lifecycle.c`, `park_ready_pipe_read()` calls
the dispatcher directly, checks the wait record and writes one byte.

## Source map

| Where | What to look for |
| --- | --- |
| `include/lxp/` | [Host APIs and providers](port-ownership.md), RTOS callbacks, configuration, observations and debugger records |
| `include/uapi/lxp/` | LXP extensions that guest programs can include |
| `src/` | Loader, arena, rootfs bootstrap, provider wrappers, syscall dispatch and run loop |
| `src/run/` | Traps, process launch, waits, signal delivery and diagnostics |
| `src/sys/`, `src/fs/` | Syscall handlers, descriptor operations, path resolution and filesystems |
| `src/proc/`, `src/signal/` | Process state, exec staging, procfs and signal policy |
| `src/net/`, `src/netfs/`, `src/pty/`, `src/dev/` | Sockets, 9P, pseudo-terminals and devices |
| `ports/freertos/`, `ports/nuttx/`, `ports/zephyr/` | [RTOS ports](porting.md) with shared Cortex-M services in `ports/common/` |
| `ports/posix/` | [Host socket provider](../ports/posix/README.md) |
| `ports/qemu-mps2/` | [Example firmware](../ports/qemu-mps2/README.md) using the FreeRTOS port |

## Inspect a running guest

Start with `g_lxp_rt` in `src/run/lxp_runtime_store.h`. Each slot holds
the process, saved registers and deferred request. Check the generation
when following a slot across events because another task can reuse it.
The [guest limits](guest-limits.md) explain how tasks share memory and
how LXP picks a program region.

For provider failures, trace `lxp_err_t` to a negated Linux errno in
`src/lxp_errno.c`. Sockets have their own timeout mapping.

To [extend LXP](extending.md), register new source files in
`cmake/lxp_sources.cmake`. CMake checks the inventory during configuration.
