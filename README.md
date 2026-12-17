# lxp — a Linux personality for MMU-less microcontrollers

`lxp` runs real, unmodified Linux userspace — busybox, dropbear, curl, LVGL apps — on an
ARM Cortex-M with **no MMU**, as a portable library on top of any RTOS or bare metal. It
presents a Linux/uClinux ABI (a ~130-call syscall core, an FDPIC ELF loader, `/proc`, `/dev`,
pipes, ptys, signals, `fork`/`exec`/`wait`, and optional socket, filesystem, and raw-block
bridges) with **zero dependency on any host OS in its core** — the host fills in a few
function-pointer structs and calls `lxp_run()`. Host-specific headers and mechanisms are
confined to optional code under `ports/`; see [Port ownership](docs/port-ownership.md).

## Linux without a memory unit

A normal Linux leans on the MMU for nearly everything a process expects: private virtual
address spaces, binaries linked to fixed addresses, copy-on-write `fork`, demand-paged
`mmap`, a hardware user/kernel boundary. A Cortex-M has none of it — one flat physical
address space, no virtual memory, no page faults. `lxp` provides the personality anyway, by
replacing each MMU trick with something that works when every process shares one address
space:

- **FDPIC binaries + a per-process GOT as the MMU substitute.** With no MMU to map a program
  to its linked address, guests are FDPIC (function-descriptor PIC) ELFs — fully relocatable,
  each segment placed anywhere and reached through a per-process GOT, which supplies the
  position bias page tables otherwise would. So one read-only copy of each program and shared
  library (busybox, `libc.so`, `ld.so`) lives in the rootfs backing store (internal flash,
  external QSPI NOR, or emulator PSRAM) and is executed in place by every process; only writable
  data, the GOT, and the heap are per-process in RAM.
- **The loader does the kernel's job.** There's no `binfmt_elf_fdpic` in a kernel underneath,
  so lxp's loader is it — it places the segments, self-applies the `R_ARM_RELATIVE` fixups,
  and builds the FUNCDESC `{func, GOT}` descriptors into each process's GOT, then hands
  dynamic executables to a stock `ld.so` for the rest.
- **`fork`/`vfork`/`clone` without copy-on-write.** You can't cheaply duplicate an address
  space that everyone shares, so the process model is cooperative: `fork`/`vfork` suspend the
  parent while the child runs in its memory — snapshotting the parent's writable data and
  restoring it around the window, so a child that scribbles shared state before `exec` can't
  corrupt it (unless a thread shares that memory: then the child's writes stay, as on Linux)
  — while `clone(CLONE_VM)` co-runs as a thread. Enough for shells, pipelines, and daemons.
- **Deterministic spawning, no fragmentation.** Process slots and their program regions are
  carved upfront into fixed, statically-sized pools (`LXP_NSLOT` slots over `LXP_NREG`
  regions) — no heap, no buddy allocator. A spawn claims a free slot and region in bounded
  time; it never fragments and never fails partway for want of a contiguous block. Process
  count and RAM footprint are fixed at compile time. Linux `sysinfo`/`free` report the
  remaining effective guest capacity (approximate when pool sizes differ), while
  `/proc/lxp_resources` and the `Lxp*` fields in `/proc/meminfo` expose exact free/total slot
  and region counts. Unlike NOMMU Linux (RSS 0),
  `/proc/<pid>/stat` and `status` report as VSZ the region plus a dynamic program's arena (a
  static program's arena lies inside the region and counts once); RSS and VmHWM count the
  arena's used and peak bytes instead of its capacity, so `ps` and `top` are meaningful;
  threads sharing an address space show the same values.
- **`mmap` + `brk` over a bounded arena.** There is no page cache or demand paging: writable
  mappings are copied eagerly into a fixed region, while read-only rootfs text can execute
  in place. A full arena returns `ENOMEM` synchronously (no overcommit, no OOM killer). The
  stack is a fixed slice of that region: W^X stops a stray *execute*, but a stack that grows
  into the heap corrupts rather than page-faults. Arena block links are never guest-controlled,
  and `munmap` reclaims memory only for an exact live extent recorded in privileged metadata.
  Arena mappings (anonymous maps and private file copies) are 16-byte aligned, not page
  aligned: each block's header sits just before its data, so page alignment would about double
  the cost of every 4 KiB malloc heap grow. Unmapping one needs its exact address and
  length; a partial unmap fails with `EINVAL`. Read-only rootfs maps and device maps point at
  their backing memory. uClibc's NOMMU malloc, its loader and LinuxThreads do not rely on
  page-aligned mappings.
- **Software-checked user pointers.** With no hardware user/kernel split, every syscall
  validates guest pointers against the program's region bounds; on target the Cortex-M MPU
  adds per-task W^X isolation, so guests still run unprivileged.
- **Bounded syscall top halves.** The SVC handler executes only an explicit set of
  constant-time ordinary calls plus the bounded trap-control paths that must edit the exception
  frame. Every other (including every newly added) syscall snapshots its register metadata into
  one fixed mailbox per process slot, parks that guest, and runs from the preemptible coordinator
  task. Distinct slots can queue independently; generation tokens discard stale work after
  `exec`, exit, or slot reuse. Guest-controlled byte I/O returns legal short results at
  `LXP_SYSCALL_QUANTUM_BYTES`, bounding external I/O, and positioned I/O on devices, hostfs and
  `/proc` at `LXP_SYSCALL_FILE_QUANTUM_BYTES`. Rootfs and tmpfs files transfer whole, as on Linux:
  that copy is bounded by the file or the tmpfs pool, as a private `mmap2` of it already is. Host
  callbacks must also return in a host-defined finite interval; a callback that blocks forever
  stalls all deferred guest syscalls, though higher-priority host RT tasks remain preemptive.
- **A long coordinator hold, a short host stall.** Those two are separate bounds, and only the
  second is a real-time claim. One event is one dispatch, and dispatches are not equal: on a
  216 MHz STM32F746, `getpid` is microseconds while `fork` copies the parent's live data —
  program data, active stack and the used span of its arena — instead of sharing it
  copy-on-write, through a mapping the coordinator sees uncached; with the whole pool in use
  that is ~105 ms. That hold is accepted, because it is not what the host waits on: the run
  loop takes its one critical section only to claim an event (a bounded scan of the slot
  flags) and does the work outside it, so a top-priority host task still wakes within ~14 µs of
  its deadline (~284 µs worst over seven runs). The cost lands on guests instead — the
  coordinator serves one event at a time, so a syscall published while a `fork` is in flight
  waits behind it. Build with `LXP_ENABLE_LATENCY=1` to measure both; hosts read them through
  `include/lxp/lxp_observe.h`.
- **Entropy is a host trust boundary.** `getrandom`, `/dev/random`, `/dev/urandom`, and each
  process's `AT_RANDOM` stack-canary seed use the host's `random_fill` operation. The core has
  no time-seeded fallback: a port without a trustworthy provider returns an error and cannot
  launch a guest with a predictable canary. Production providers must bound their own runtime;
  the bundled deterministic QEMU provider is explicitly development-only.
- **Even signals swap the GOT.** A handler is itself a `{entry, GOT}` descriptor that may live
  in a different module (say libpthread) than the interrupted code, so delivery dereferences
  it and swaps r9 to the handler's GOT, restoring it at `sigreturn`. The handler runs on the
  guest's own stack, but the interrupted context is saved host-side. A handler may leave by
  `longjmp`: its saved context is dropped once the thread takes a signal at or above the stack
  pointer the handler interrupted, or returns from a signal above it. The rule relies on
  `sigaltstack` not being implemented, so a handler always runs on the stack it interrupted;
  alternate signal stacks would have to compare against the handler's entry stack pointer
  instead. A handler that switches stacks, or that issues a syscall at exactly its entry stack
  pointer and takes a nested signal there, is not supported.

Guest-facing structs use fixed-width types, so the 32-bit-target ABI is byte-identical on a
64-bit host — the whole syscall layer is unit-tested natively, no emulator required.

## Using it

A host implements the port interface in `include/lxp/lxp_port.h` — OS ops (program-memory
placement, task spawn, run-loop event wait/post, monotonic time, trustworthy entropy) plus
optional network, display, writable-filesystem, and raw-block providers. The low-level entry
remains available for integrations that already own a parsed rootfs:

```c
const lxp_providers_t providers = {
	.os = &os_ops, .net = &net_ops, .display = &display_ops, .fs = &fs_ops, .block = &block_ops,
};
int rc = lxp_run(&providers, &run_cfg, "/sbin/init", argc, argv);
```

For CPIO-backed systems, prefer the zero-heap host facade in `include/lxp/lxp_host.h`.
`lxp_host_init_cpio()` publishes an external-memory window before its first read, parses the
archive once into caller-owned fixed storage, and captures the provider bundle.
`lxp_host_run()` then accepts only per-launch console/diagnostic/display policy and supplies
the immutable provider and rootfs contract itself. One host may be reused for sequential
launches; the global NOMMU coordinator deliberately does not support concurrent runs.

Serialized asynchronous providers can use the zero-heap gate in
`include/lxp/lxp_async_gate.h`. It correlates completion with both a
generation-qualified guest owner and a provider operation tag. Cancellation
and worker completion use one atomic transition, so an interrupted request
cannot publish a completion after its slot identity has been reused.

The block provider is independent of the filesystem provider. With
`LXP_ENABLE_BLOCK=1`, it exposes a Linux block class at `/dev/mmcblk0`, bounded
DOS/MBR primary-partition views at `/dev/mmcblk0p1`…`p4`, geometry and partition-reread
ioctls, durable sync, and true 64-bit positioned I/O. `/proc/partitions` lists the
available block devices and partitions. With block support disabled, it contains
only the table header.

The filesystem provider's mount lifecycle arbitrates raw writable leases.
Ports must not allow a mounted filesystem and a writable raw user to own
the same medium concurrently.
Filesystem and block providers receive separate readiness callbacks in their
`run_begin()` operations. An asynchronous provider invokes the appropriate callback after
a parked request may be collected and withdraws it before `run_end()` returns; neither
provider links back to a process-global coordinator wake symbol.

The network provider also has a run-scoped lifecycle. LXP owns guest handles,
park/retry state, deadlines, and coordinator wakeup; the host owns native socket
storage and stack callbacks. A provider advertising
`LXP_NET_CAP_SOCKET_READY_EVENT` receives an explicit callback in
`run_begin()` and invokes it when readiness may have changed. All native sockets
must accept nonblocking mode before they are exposed to the guest, keeping every
provider call bounded while LXP implements blocking semantics by parking only
that guest.

Feature gates and sizing knobs live in `include/lxp/lxp_config.h`, set on the command line or
via a drop-in `lxp_config_user.h`.

## Building and testing

- **Standalone** (bundled POSIX port): `cmake -S . -B build -DLXP_PORT_POSIX=ON && cmake --build build`
- **Host unit tests** (cmocka, fetched at configure time): `cmake -S . -B build -DLXP_BUILD_TESTS=ON && cmake --build build --target lxp_tests && ctest --test-dir build -L lxp` — the OS-agnostic sources drive `lxp_syscall()` and the arena directly on x86-64, no emulator.
- **QEMU end-to-end** (Cortex-M7): `ports/qemu-mps2/` runs static and dynamic (busybox) FDPIC guests on `qemu-system-arm -M mps2-an500` under FreeRTOS, unprivileged behind the MPU — see its README.
- **Port ownership**: [docs/port-ownership.md](docs/port-ownership.md) defines which integration code belongs in lxp and which remains owned by a consuming host or board.
- **Porting**: [docs/porting.md](docs/porting.md) walks through writing a port for another RTOS.

## License

GPL-3.0-or-later.
