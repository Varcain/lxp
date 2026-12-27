# Port ownership

| Where | What to implement |
| --- | --- |
| LXP | Linux system calls, process and device behavior, and reusable [RTOS port](porting.md) code for tasks, traps and MPU setup. |
| Host | Board memory layout, HAL adapters, feature and size settings, rootfs selection, priorities and watchdog policy. |
| Application | The workload, such as a benchmark that generates input and reports results. |

Keep RTOS headers and configuration out of `src/` and `include/`.
Code in `ports/` can use its RTOS directly. Pass board resources through
configuration and callbacks. Neither the core nor a port may depend on
oveRTOS. Run `scripts/check-decoupled.sh` to check these boundaries.

## Choose a launch API

On [FreeRTOS](../ports/freertos/README.md), call either API from a privileged
coordinator task. Zero-initialize configuration structures. Supply the OS
port in `lxp_providers_t.os` and provider tables for enabled features.

### Start from a newc CPIO archive

Pass the [QEMU M1](../ports/qemu-mps2/README.md) archive
`ports/qemu-mps2/guest/rootfs.cpio`, its byte length and a console writer.
With networking, host-backed filesystems and block devices disabled,
expect `/hello` to print `lxp-m1-ok` and exit with status 0.

```c
#include "lxp/lxp_host.h"

int run_hello(const void *image, size_t size, lxp_write_fn write)
{
    static lxp_file_t files[8];
    static char names[256];
    const lxp_host_config_t config = {
        .providers.os = &g_lxp_host_engine,
        .rootfs_image = image,
        .rootfs_image_size = size,
        .rootfs_storage = files,
        .rootfs_capacity = sizeof(files) / sizeof(files[0]),
        .rootfs_name_storage = names,
        .rootfs_name_capacity = sizeof(names),
    };
    lxp_host_t host;
    int rc = lxp_host_init_cpio(&host, &config);
    if (rc != LXP_OK)
        return rc;

    const lxp_launch_config_t launch = {.console.write = write};
    const char *argv[] = {"hello", NULL};
    return lxp_host_run(&host, &launch, "/hello", 1, argv);
}
```

The writer gets a null context, fd 1 or 2, a buffer and a byte count.
Bound its runtime and return the bytes written or a negative Linux errno.
Without `console.read`, stdin returns EOF.

For a different archive, size `files` in entries and `names` in bytes
for all absolute paths including their terminating nulls.
The parser preserves each entry's 32-bit UID and GID and rejects malformed
owner fields. These fields add eight bytes per `lxp_file_t`. Rebuild LXP
and all callers together and resize any fixed byte buffers for the table.
For hand-built tables, zero-initialize entries for root ownership.

Initialization calls the port's optional `rootfs_window` hook before
reading the archive, then parses it without heap allocation. If it returns
`LXP_ERR_INVALID_PARAM`, check the configuration, archive and both capacities.

For repeated launches, initialize the opaque host once outside
the function and pass it to each `lxp_host_run()` without copying it. Keep
the image, both buffers, provider tables and any native interface alive
for the host's lifetime. LXP copies the optional 9P settings.

### Start from a parsed image

Call `lxp_run()` directly with `lxp_run_config_t` from
`include/lxp/lxp_run.h`. Pass the file table, entry count, trusted
contiguous image and image size. LXP checks that each file's data lies
inside the image. Keep the table, names, image and providers alive until
the call returns.

See `ports/qemu-mps2/boot.c` for a coordinator that calls
`lxp_cpio_to_rootfs()` and `lxp_run()` with a semihosting console.

Both APIs share one runtime and active provider tables. Finish each run
before starting another, even on a different host. Keep launch callbacks
and their contexts valid through return. The result is PID 1's exit
status, zero on system halt, or a negative LXP error.

## Connect providers

Provider headers below are in `include/lxp/`.

### Readiness and teardown

Network, filesystem and block providers receive a callback and context
in `run_begin()`. Use them to wake the coordinator when work may be ready.
Keep I/O callbacks bounded so other guests can make progress.
LXP retries the waiting guest's operation. If setup fails, leave prior
state unchanged. LXP calls `run_end()` only for providers that started
successfully, even if the program failed to load. Stop all callbacks
before `run_end()` returns.

### Filesystems and raw media

- `lxp_fs_ops.h` covers writable files. With no medium, let `run_begin()`
  succeed and return `LXP_ERR_NOT_REGISTERED` from individual operations.
- With `LXP_ENABLE_BLOCK`, `lxp_block_ops.h` backs `/dev/mmcblk0` and
  its MBR partitions (`p1`–`p4`). Check `/proc/partitions` for available views.
  LXP shares one lease from first to last guest reader or takes an exclusive
  writer lease. The host arbitrates with native callers, tracks card changes
  and supplies DMA-safe buffers. Deny all raw writes, including native ones,
  while a filesystem is mounted on the medium.
- For asynchronous I/O, return `LXP_ERR_WOULD_BLOCK` and signal readiness
  when LXP can collect the result. See `lxp_async_gate.h` for matching
  completions to requests across cancellation and slot reuse.

### Networking

Bring up the native interface, wait for an address and handle rollback
and shutdown in the host. LXP binds the optional interface for `eth0`
queries and `/proc/net` and clears it and the optional 9P mount at teardown.

Every opened or accepted socket must enter nonblocking mode before LXP
exposes it to a guest. A blocking call stalls the coordinator. In
`lxp_net_ops_t` (`lxp_net_ops.h`), set `capabilities` to
`LXP_NET_CAP_SOCKET_READY_EVENT` if the native stack can signal readiness.
Subscribe only while the provider owns native sockets. Zero selects polling.

### Console

The host manages the UART, receive queue, echo and output processing.
Pass CR through unchanged. When a read returns one byte and `ICRNL` is
enabled, LXP converts CR to LF.

For input events, supply `read`, nonblocking `poll`, `subscribe` and `unsubscribe`
in `lxp_console_t` (`lxp_program.h`). A failed subscription aborts launch
with `LXP_ERR_NOT_SUPPORTED`. Only a successful subscription gets an
`unsubscribe()`. Stop callbacks before it returns. Omit both subscription
hooks for bounded polling.

For binary input, use a raw UART without echo or translation, one reader
and an empty queue. Console descriptors share settings. Wait to send until
the guest saves them and clears `ICRNL` and `ISIG` with `tcsetattr()`.
Otherwise `ISIG` can consume signal bytes between reads. Handle short reads
until the frame is complete, EOF or error. Restore settings on every exit.

### Display and touch

Use `lxp_display_ops.h` for framebuffer memory, cache maintenance, panel
updates, DMA2D execution and touch hardware. LXP groups dirty rectangles,
schedules presentation and translates touch events. It validates DMA2D
requests and skips `/dev/dma2d` if initialization fails. LXP deinitializes
each successfully initialized touch provider before withdrawing its table.

## Monitor a run

During a run, sample `lxp_run_health()` from `lxp_run.h`. While `active`,
compare successive `coord_iters` values for inequality to allow for wrap.
The counter tracks coordinator progress. A guest can still be stuck.

After `lxp_host_run()` returns, call `lxp_host_observe()` from
`lxp_observe.h` for diagnostics, object sizes and optional latency and
guest stack measurements. An active run returns `LXP_ERR_BUSY`.
