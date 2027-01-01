# Guest limits

Build for ARM FDPIC so LXP can place program segments at available physical
addresses. Processes can execute the same read-only code directly from the
root filesystem. Each process image has its own writable data and global
offset table (GOT). It also has an arena, a fixed area of RAM for
anonymous mappings and private file copies.

## What changes after fork?

`fork` and `vfork` suspend the caller while the child borrows its memory
until `exec` succeeds or the child exits. Normally LXP saves the parent's
writable data, active stack and used arena, then restores them before the
parent resumes.

If another live task shares that memory, LXP skips the snapshot. Restoring
it would undo the other task's work. The child's writes persist too.
Keep the path to `exec` short and avoid changing shared state.

`clone(CLONE_VM)` lets both tasks run on separate stacks in the same
address space. The child remains a separate waitable process unless
`CLONE_THREAD` puts it in the caller's thread group.

## Who can raise the DATA limit?

The initial process starts with real, effective and saved UIDs and GIDs
of zero and no supplementary groups. Threads in a group share these IDs,
the supplementary list and both DATA limits. Each new process inherits
its own copy, even with `CLONE_VM`. Successful `exec` preserves the limits,
supplementary groups and real and effective IDs, then copies each
effective ID to its saved ID. Executable mode bits never grant privilege.

The bFLT and FDPIC startup vectors record the real and effective IDs
in `AT_UID`, `AT_EUID`, `AT_GID` and `AT_EGID`. `AT_SECURE` is one if the
real and effective UIDs or GIDs differ, zero otherwise. Changing IDs
later leaves this snapshot intact until the next successful `exec`.

Only effective UID zero may replace or clear the supplementary groups.
`setgroups32` accepts up to four GIDs, sorts them and retains duplicates.
Changing the primary GID leaves this list alone. uClibc's `initgroups`
includes the primary GID in the list.

Only a caller with effective UID zero may raise the hard `RLIMIT_DATA`
limit. Any caller may lower it and adjust the soft limit up to the hard
limit. To cap future requests, set both limits at a pool size boundary
and set the supplementary groups and GIDs before calling `setuid32` as
root with a nonzero UID. Changing only the effective UID can leave a way
to restore root. The stock root login can still raise the hard limit.

The ceiling applies to future pool requests. It does not resize a running
process or replace a reserved snapshot.

Only effective UID zero may mount, remount or unmount filesystems,
including the synthetic `/proc` mount. Other callers get `EPERM`.
A parked request checks privilege again on retry. Cancellation cannot
undo work the provider already performed. Global `sync` returns success
for everyone and flushes open provider files only for effective UID zero.

Using an open FAT, 9P or raw block descriptor requires effective UID
zero, even after duplication or inheritance. Other callers can still
close or replace it. Reads, writes and duplication return `EBADF`,
`poll` reports `POLLNVAL` and `ioctl` returns `ENOTTY`. A privilege drop
also stops a parked FAT mapping, 9P request or block operation on retry.
Block transfers return the number of bytes already moved, or `EBADF`
if none were moved. Cancellation cannot revoke an existing mapping or
undo work the provider already performed.

New tmpfs files, directories and symlinks record the creator's effective
UID and GID. A tmpfs `link` creates an independent copy owned by the caller.
Path and descriptor stat calls report these IDs across credential changes
and renames. An open descriptor retains them after unlink. The read-only
rootfs reports the UID and GID stored in the archive. A synthetic root
directory for an archive without a "." entry belongs to UID and GID zero.

The creation mask defaults to 0022 and is shared with `CLONE_FS`.
New tmpfs regular files and directories use the requested rwx bits
minus the mask. Directories also retain the requested sticky bit.
Reopening or truncating a file leaves its mode unchanged. Symlinks use
0777 and independent link copies keep the source rwx bits.

On tmpfs, `chmod`, `fchmodat` and `fchmod` require an effective
UID of zero or the file owner's UID. They set rwx and the directory sticky
bit without applying the creation mask. Set-ID bits are ignored.
Path calls follow the final symlink. An open descriptor keeps its original
node even after unlink and accepts mode changes even if opened read-only.
Rootfs mode changes return `EROFS`. For root, terminal setup,
existing synthetic names and writable hostfs targets accept mode changes
without storing them.

On tmpfs, `chown32` follows final symlinks and `fchown32` uses the open
node, including read-only descriptors and unlinked files. Effective UID
zero may set either ID. Owners may repeat their UID and retain their GID
or select their effective or a supplementary GID. Each all-ones ID leaves
that field unchanged. Both omitted IDs still require a valid target.
A rejected request leaves both IDs intact. Rootfs and external mounts
do not support ownership changes. Root setup of consoles and live PTY
slaves succeeds without storing ownership.

On rootfs and tmpfs, `access`, `faccessat` and `faccessat2` follow the final
symlink and check the target using real IDs. `faccessat2` accepts
`AT_EACCESS` to select effective IDs and rejects other flags with `EINVAL`.
The owner bits apply to the owner. For other callers, the group bits apply
if the file's GID matches their primary GID or a supplementary group.
Everyone else uses the other bits. UID zero bypasses these checks except
that a regular file needs an execute bit for `X_OK`. Rootfs files remain
read-only and `O_CREAT` cannot replace an existing rootfs name.

Opening an existing local file checks effective IDs. `O_TRUNC` also
requires write permission, even on a read-only open. A new file's mode
applies to subsequent opens. Credential changes leave the rights of
open local files intact.

Creating or removing a local name requires write and search permission
on its parent directory using effective IDs. Rename checks both parents.
In a sticky directory, only UID zero, the directory owner or the entry
owner can remove or replace that entry. A copy made by `link` also
requires read permission on the source itself, including when the bytes
copied are a symlink's target string.

Guest `execve` checks effective IDs on rootfs and tmpfs programs and
scripts, including rootfs re-execution via `/proc/self/exe`. Script
interpreters and dynamic loaders must also be executable regular files
on rootfs. Execute permission alone suffices, and even root needs at
least one execute bit.

Local path lookup requires search permission on each known directory
before consuming a component, including `.` and `..`. Relative lookups
start at the cwd or supplied directory descriptor. The same IDs apply
through final symlink chains, including for `F_OK`. Other operations use
effective IDs. `chdir` also requires search on its destination. Guest
execution checks the parents of the saved image and interpreters too.
Flat archive tables may omit directory entries. These checks do not
provide cross-user isolation.

Guest paths follow local tmpfs and rootfs directory links before looking
up or creating a child. Relative targets start in the link's directory.
A following `..` applies to the target. Each path normalization allows
eight parent link expansions and counts the remaining path against
`LXP_PATH_MAX`. The final name follows the syscall's own symlink rules.
If expansion would cross into another mount, the original path spelling
still selects the namespace. Archive-only launch and interpreter lookups
do not expand parent links.

Guest path lookup on FAT and 9P requires effective UID zero, including
the mount point itself, followed links and directories traversed before
`..`. Otherwise lookup returns `EACCES`. The real UID must also be zero
for `access`, `faccessat` and `faccessat2` without `AT_EACCESS`, even for
`F_OK`. The same UID checks apply to opening raw disks and partitions
and probing them with the access calls. Device listings and path stat
remain visible. Archive-only lookups continue to use local permissions.

Under `/proc/<pid>`, `status` lists real, effective, saved and filesystem
IDs (the effective IDs again), plus supplementary groups. Path stat reports
the task's current effective UID and GID for its directory and files.
Open descriptors retain their original owners and generated contents even
after credential changes or task exit. Native threads and synthetic entries
report root ownership.

## Why can a launch fail with free RAM?

LXP preallocates `LXP_NSLOT` task slots and `LXP_NREG` program regions.
Each region can have a separate pool of RAM for a dynamically linked
program's arena. The first program gets the smallest pool.
For later allocations the soft `RLIMIT_DATA` selects the smallest pool
size that meets the limit, capped at the largest size even for an
unlimited request. If that class is full, LXP returns `ENOMEM` even if
another class has space.

To change the snapshot pool size, set the limit before `fork`. The spare comes
from the inherited class and must accommodate the parent's dynamic pool.
The child reuses that region at `exec` even if it changes its limit.
Without a snapshot, `exec` must reserve a free region under the current
limit before releasing the old one. Even a lone process can hit `ENOMEM`.

- `sysinfo` and `free` estimate available capacity when pool sizes differ.
  For exact free and total counts, read `/proc/lxp_resources` or the
  `Lxp*` fields in `/proc/meminfo`.
- In `/proc/<pid>/stat` and `status`, VSZ includes the program region
  and arena. A static program's arena sits inside the region and counts
  once. RSS and VmHWM add current and peak arena usage respectively to
  the portion outside the arena. Tasks sharing memory report the same
  values.

## Memory mappings and stacks

- Arena mappings have 16-byte alignment. `mmap2` ignores address hints
  including `MAP_FIXED` and returns `ENOMEM` when the arena fills.
  A failed `brk` leaves the break unchanged.
- Pass the original address and length to `munmap`. A partial unmap fails
  with `EINVAL`. Direct read-only rootfs and device mappings refer to their
  backing memory and unmapping them does nothing.
- `mprotect` succeeds without changing page permissions. Size the fixed
  stack for the deepest call chain plus signal handlers. Overflow can
  corrupt the heap without a fault.

## Who can send signals?

For `kill`, `tkill` and `tgkill`, a task can signal itself. To signal
another task, the sender needs effective UID zero or a real or effective
UID matching the target's real or saved UID. This check also applies to
signal zero and `SIGCONT`. Only effective UID zero can request shutdown
by sending `SIGUSR1`, `SIGUSR2` or `SIGTERM` to PID 1.

## Signal handlers

Handlers use the interrupted stack. LXP switches r9 to the handler's GOT
and restores it on signal return. The host saves up to
`LXP_SIGNAL_NEST_MAX` contexts per thread (default two). Exceeding that
depth terminates the guest with `SIGSEGV`.

With `SA_SIGINFO`, a handler receives the signal number and pointers to
an ARM `siginfo_t` and `ucontext_t` valid during that handler. Repeated
signals coalesce and keep the first pending source. User signals report
the sender's process ID and real UID at send time. Kernel signals report
UID zero. Child notifications and `waitid` report the child ID, event
code, status and real UID at exit, stop or continue. A later UID change
leaves that report intact, even when a wait selects a stopped child by
its current process group. LXP does not queue real-time signals or write
signal information for `rt_sigtimedwait`.

The context shows the saved mask, core registers and Cortex-M xPSR at
the return or restart point. The floating-point extension area is zero.
Edits to the snapshot have no effect on signal return, which uses the
host's saved state. LXP keeps one restorer per handler style, as used
by uClibc. Custom per-signal restorers within a style are unsupported.

Installing a caught `SA_SIGINFO` action reserves 752 guest arena bytes
per nesting level for each task sharing the dispositions. At the default
depth this costs 1,520 bytes per task including the allocator header,
plus up to 16 bytes of unused tail space. Installation or cloning can
fail with `ENOMEM`. Each reservation lasts until exec or exit, even if
the handler is removed. If a vfork restore invalidates a surviving
task's reservation, delivery without a new reservation raises `SIGSEGV`.

After a handler leaves via `longjmp`, LXP discards its saved context on
signal delivery at or above the interrupted stack pointer, or on signal
return above it. Avoid switching stacks or taking a nested signal during
a syscall at the handler's exact entry stack pointer. Both cases are
unsupported, as is `sigaltstack`.

## Short reads and writes

Check the byte count and retry the remainder of a stream transfer.
`include/lxp/lxp_config.h` sets two limits.

| Operation | Default limit | Setting |
| --- | --- | --- |
| Byte streams | 4 KiB | `LXP_SYSCALL_QUANTUM_BYTES` |
| Positioned I/O on devices, host files and `/proc` | 64 KiB | `LXP_SYSCALL_FILE_QUANTUM_BYTES` |

For `read`, `write`, `pread64` and `pwrite64`, these limits do not apply
to rootfs files, tmpfs files or block devices. Block devices can park
the caller between chunks.

`writev` uses the byte stream limit except on tmpfs. For devices,
including block devices, it writes at most one nonempty segment per call.

## Guest delays and host scheduling

The coordinator handles one event at a time. A large fork snapshot or a
slow host callback can delay other guests' system calls. Higher-priority
host tasks can preempt the coordinator. Use `LXP_ENABLE_LATENCY=1` and the
API in `include/lxp/lxp_observe.h` to track guest delays.
Measure wakeup latency in the host task separately.

Bound callback times and supply trustworthy random bytes through
`random_fill` in `include/lxp/lxp_port.h`. LXP needs them at launch
for `AT_RANDOM` and at runtime for `getrandom` and the random devices.
See [port ownership](port-ownership.md) for network, filesystem and
block provider requirements.
