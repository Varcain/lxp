# Extend LXP

## Add a syscall

1. Look up the ARM EABI number in `scripts/syscalls/arm-eabi.tbl`.
   Use plain decimal in `src/lxp_linux_uapi.h`, as in `#define LXP_NR_read 3`.
2. Add or update the entry in `scripts/syscalls/dispositions.tsv`.
   Separate the name, disposition and note with tabs. Use a dispatch
   table row for `implemented`, `benign-stub` (an inert answer) or
   `refused-eopnotsupp`. Omit the row for `run-loop-handled` and
   `deliberately-enosys`.
3. For a table entry, declare
   `long lxp_sys_<name>(lxp_proc_t *proc, const long a[6])` in
   `src/sys/lxp_sys.h` and implement it in `src/sys/lxp_sys_<area>.c`.
   Return the result or a negated Linux errno. Use the copy and string
   helpers in `src/lxp_guest.h`. Validate the full range and direction
   before handing a guest buffer to another operation.
4. Add `[LXP_NR_<name>] = {lxp_sys_<name>, flags}` to `g_lxp_sys_table`
   in `src/lxp_syscall.c`. Raise `LXP_SYS_TABLE_SIZE` for a row above
   `LXP_NR_faccessat2`.

Use `0` for ordinary deferred calls or combine flags from `src/lxp_syscall.h`
as [read](architecture.md) does with `LXP_SYS_CLAMP_A2 | LXP_SYS_WHOLE_FILE`.

| Flag | Effect |
| --- | --- |
| `LXP_SYS_CLAMP_A1` | Cap `a[1]` at `LXP_SYSCALL_QUANTUM_BYTES`. |
| `LXP_SYS_CLAMP_A2` | Apply the same cap to `a[2]`. |
| `LXP_SYS_CLAMP_A2_FILE` | Cap `a[2]` at `LXP_SYSCALL_FILE_QUANTUM_BYTES`. |
| `LXP_SYS_WHOLE_FILE` | Skip clamps when `a[0]` names a rootfs or tmpfs file or an enabled block device. |
| `LXP_SYS_FAST` | Allow inline trap execution. Require constant time, no blocking and no provider calls. |
| `LXP_SYS_QUIET_ENOSYS` | Suppress the host's `on_enosys` hook for an expected feature probe. |

Test success and guest-visible errors in `tests/suites/test_syscall_conformance.c`
or the subsystem suite. From the repository root, regenerate the
[syscall matrix](syscall-compat.md) and check the change.

```sh
scripts/syscalls/check-syscalls.sh --emit-matrix > docs/syscall-compat.md
scripts/syscalls/check-syscalls.sh
scripts/check-guest-memory.sh
```

## Add a descriptor kind

1. Define `LXP_FD_<KIND>` in `src/proc/lxp_proc.h`. Keep
   `LXP_FD_KIND_COUNT` in `src/fs/lxp_vfs.h` one past the highest kind.
2. Define a `const lxp_file_ops_t` in the owning subsystem. Check the
   defaults in `lxp_vfs.h` before leaving a method empty. For example,
   missing `pread` gives `-ESPIPE` and missing `poll` means always ready.
3. Register the operations in `g_lxp_file_ops` in `src/fs/lxp_vfs.c`
   under the kind's feature gate. Pass the open flags to `lxp_fd_open()`
   or `lxp_fd_install()` to record access mode, nonblocking and close-on-exec.
4. Honor `O_NONBLOCK` in the handler. For blocking operations, follow
   the [pipe example](architecture.md) to record a wait and retry it.
   Implement `poll` if readiness can change.

## Add a device

Use `src/dev/lxp_dev_fb.c` as an example. Define a `struct lxp_dev_ops`
and register the node with `lxp_dev_register()` in
`lxp_dev_autoreg_<class>()`. Declare and call that function under the
same feature gate in `src/dev/lxp_dev.c` from `lxp_dev_autoreg_all()`.
Access hardware through a [provider](port-ownership.md).

Return `-LXP_EAGAIN` when a read or write would block. The device layer
parks and retries unless `O_NONBLOCK` is set. Block devices ignore that flag.

For a new optional device, follow `DEV_FB` in these files.

- Add the feature with owner `DEV` in `cmake/lxp_features.cmake`.
  Set its default and check the dependency in `include/lxp/lxp_config.h`.
- Add `LXP_<GATE>_SOURCES` to `cmake/lxp_sources.cmake` and include it in
  `LXP_OPTIONAL_SOURCES`.
- Enable it in the `all` build in `.github/workflows/ci.yml` and test
  it separately where possible. Run `scripts/check-features.sh`.

Put guest ioctl numbers and structures in `include/uapi/lxp/` and run
`scripts/check-header-contract.sh` to check C99 compatibility.

## Add a mount backend

1. Define a `const lxp_mount_ops_t` with `open` and either `stat` or
   `stat_park` for deferred results. Check `src/fs/lxp_mount.h` for
   optional operations and set `name_errno` for unsupported name changes.
   Use a descriptor kind for files the backend opens.
2. Add the mountpoint function and operations to `g_mounts` in
   `src/fs/lxp_mount.c`. Return `NULL` from the function when unmounted.
   The longest matching mountpoint wins, with ties going to the first
   entry. If `holds` rejects a path, lookup tries a shorter match.
3. Add routing cases to `tests/suites/test_path_routing.c`. Cover paths
   inside and outside the mount and names it passes to the parent.
