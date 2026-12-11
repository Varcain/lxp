/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Compile-time configuration: feature gates plus sizing/placement knobs. A
 * consumer sets these three ways (highest wins):
 *
 *   1. -DLXP_ENABLE_NET=1 … on the compiler command line (standalone CMake
 *      exposes supported gates as options).
 *   2. A drop-in "lxp_config_user.h" anywhere on the include path (picked up
 *      automatically below).
 *   3. Otherwise the safe defaults here apply — smallest footprint, so a missing
 *      knob degrades capacity, never correctness.
 */

#ifndef LXP_CONFIG_H
#define LXP_CONFIG_H

#if defined(__has_include)
#if __has_include("lxp_config_user.h")
#include "lxp_config_user.h"
#endif
#endif

/* ---- feature gates -----------------------------------------------------------
 * The module gates with #if LXP_ENABLE_X (VALUE-based, not presence-based): every
 * gate is defined here — to 0 (off) by default — and the code tests its VALUE. So
 * -DLXP_ENABLE_NET=1 enables and -DLXP_ENABLE_NET=0 (or leaving it unset) disables.
 * There is no footgun where "-DLXP_ENABLE_NET=0" still enables the subsystem. The
 * core (the personality itself + the FDPIC loader) is always built and has no gate;
 * the optional subsystems are OPT-IN — a consumer sets the ones it wants to 1
 * through CMake, lxp_config_user.h, or the compiler command line. */
/* Optional subsystems — default OFF; a consumer sets the ones it wants to 1. */
#ifndef LXP_ENABLE_NET
#define LXP_ENABLE_NET 0
#endif
#ifndef LXP_ENABLE_NETFS
#define LXP_ENABLE_NETFS 0 /* needs NET */
#endif
#ifndef LXP_ENABLE_NETFS_EXEC
#define LXP_ENABLE_NETFS_EXEC 0 /* needs NETFS */
#endif
#ifndef LXP_ENABLE_PTY
#define LXP_ENABLE_PTY 0
#endif
#ifndef LXP_ENABLE_FS
#define LXP_ENABLE_FS 0
#endif
#ifndef LXP_ENABLE_BLOCK
#define LXP_ENABLE_BLOCK 0 /* needs DEV + a raw block-media provider */
#endif
#ifndef LXP_ENABLE_DEV
#define LXP_ENABLE_DEV 0
#endif
#ifndef LXP_ENABLE_DEV_FB
#define LXP_ENABLE_DEV_FB 0 /* needs DEV + a display-ops port */
#endif
#ifndef LXP_ENABLE_DEV_DMA2D
#define LXP_ENABLE_DEV_DMA2D 0 /* needs DEV + a display-ops dma2d_submit op */
#endif
#ifndef LXP_ENABLE_DEV_INPUT
#define LXP_ENABLE_DEV_INPUT 0 /* needs DEV */
#endif
#ifndef LXP_ENABLE_DEV_INPUT_TESTPAD
#define LXP_ENABLE_DEV_INPUT_TESTPAD 0 /* needs DEV_INPUT */
#endif
#ifndef LXP_ENABLE_TOUCH
#define LXP_ENABLE_TOUCH 0
#endif
#ifndef LXP_ENABLE_RT_METRICS
#define LXP_ENABLE_RT_METRICS 0
#endif
#if LXP_ENABLE_RT_METRICS != 0 && LXP_ENABLE_RT_METRICS != 1
#error "LXP_ENABLE_RT_METRICS must be 0 or 1"
#endif
#ifndef LXP_ENABLE_LATENCY
#define LXP_ENABLE_LATENCY 0 /* coordinator service/wake latency histograms */
#endif
#if LXP_ENABLE_LATENCY != 0 && LXP_ENABLE_LATENCY != 1
#error "LXP_ENABLE_LATENCY must be 0 or 1"
#endif

/* Reject partial subsystems at their public boundary. Silently compiling an
 * enabled child against a disabled owner produces either link failures or a
 * firmware whose advertised feature cannot work. */
#if LXP_ENABLE_NETFS && !LXP_ENABLE_NET
#error "LXP_ENABLE_NETFS requires LXP_ENABLE_NET"
#endif
#if LXP_ENABLE_NETFS_EXEC && !LXP_ENABLE_NETFS
#error "LXP_ENABLE_NETFS_EXEC requires LXP_ENABLE_NETFS"
#endif
#if LXP_ENABLE_BLOCK && !LXP_ENABLE_DEV
#error "LXP_ENABLE_BLOCK requires LXP_ENABLE_DEV"
#endif
#if LXP_ENABLE_DEV_FB && !LXP_ENABLE_DEV
#error "LXP_ENABLE_DEV_FB requires LXP_ENABLE_DEV"
#endif
#if LXP_ENABLE_DEV_DMA2D && !LXP_ENABLE_DEV
#error "LXP_ENABLE_DEV_DMA2D requires LXP_ENABLE_DEV"
#endif
#if LXP_ENABLE_DEV_INPUT && !LXP_ENABLE_DEV
#error "LXP_ENABLE_DEV_INPUT requires LXP_ENABLE_DEV"
#endif
#if LXP_ENABLE_DEV_INPUT_TESTPAD && !LXP_ENABLE_DEV_INPUT
#error "LXP_ENABLE_DEV_INPUT_TESTPAD requires LXP_ENABLE_DEV_INPUT"
#endif
#if LXP_ENABLE_TOUCH && !LXP_ENABLE_DEV_INPUT
#error "LXP_ENABLE_TOUCH requires LXP_ENABLE_DEV_INPUT"
#endif

/* Preserve a guest's complete single-precision VFP context across the native
 * park/resume handoff. This is needed for hard-float (and any VFP-using) guests
 * because a deferred syscall does not return through the original exception
 * frame. Keep it opt-in: soft-float guests pay no per-slot RAM cost and ports
 * without an FPU do not acquire VFP instructions. */
#ifndef LXP_ENABLE_FPU_CONTEXT
#define LXP_ENABLE_FPU_CONTEXT 0
#endif
#if LXP_ENABLE_FPU_CONTEXT != 0 && LXP_ENABLE_FPU_CONTEXT != 1
#error "LXP_ENABLE_FPU_CONTEXT must be 0 or 1"
#endif

/* Host-owned signal contexts retained per guest thread. Different signals may
 * interrupt an active handler, so one save area is not sufficient. Keep the
 * default at two levels: it covers one nested handler while adding about 2.3K
 * across twelve slots when full VFP state is enabled.
 * A target with more deterministic RAM may raise this bound. Exceeding it
 * terminates only the affected guest instead of overwriting an older frame. */
#ifndef LXP_SIGNAL_NEST_MAX
#define LXP_SIGNAL_NEST_MAX 2
#endif
#if LXP_SIGNAL_NEST_MAX < 1
#error "LXP_SIGNAL_NEST_MAX must be at least 1"
#endif
#if LXP_SIGNAL_NEST_MAX > 255
#error "LXP_SIGNAL_NEST_MAX must fit the signal-stack depth field"
#endif

/* ---- sizing / placement knobs ---------------------------------------------- */
/* Per-process program region: a dynamic FDPIC proc XIPs its text from the rootfs,
 * so the region holds only the main exec's RW + ld.so RW + stack. 256K is the
 * default; targets with more RAM may raise it. */
#ifndef LXP_PROG_REGION_SIZE
#define LXP_PROG_REGION_SIZE 0x40000u /* 256K */
#endif
#if LXP_PROG_REGION_SIZE < 64u || \
	(LXP_PROG_REGION_SIZE & (LXP_PROG_REGION_SIZE - 1u)) != 0u
#error "LXP_PROG_REGION_SIZE must be a power of two of at least 64 bytes"
#endif
#ifndef LXP_PROG_ARENA_SIZE
#define LXP_PROG_ARENA_SIZE 0x18000u /* 96K program heap */
#endif
/* A dynamic proc's shared arena: every loaded .so's RW segment + brk/mmap heap. With
 * pool classes (lxp/ports/cortex_m.h) it must be at least the largest pool; keep it
 * equal, because it sizes every arena's mapping table below. */
#ifndef LXP_DYN_POOL_SIZE
#define LXP_DYN_POOL_SIZE 0x80000u /* 512K */
#endif
/* Maximum simultaneously-live arena-backed mmap extents per arena.  uClibc's
 * NOMMU malloc grows its heap one 4 KiB mmap at a time, so the default is one
 * record per 4 KiB page of the larger arena (dynamic pool or static program
 * heap): arena bytes, not the table, are the normal allocation limit.  The
 * table lives in the privileged arena control block (not in guest-writable
 * arena memory), so munmap can require an exact live address/length pair. */
#ifndef LXP_ARENA_MAX_MAPPINGS
#define LXP_ARENA_MAX_MAPPINGS                                                                 \
	((LXP_DYN_POOL_SIZE > LXP_PROG_ARENA_SIZE ? LXP_DYN_POOL_SIZE : LXP_PROG_ARENA_SIZE) / \
	 4096u)
#endif
/* Maximum guest-controlled payload handled by one syscall dispatch quantum.
 * Byte-stream interfaces may legally return a short read/write; libc retries
 * the remainder. Keeping this finite prevents one hostile request from
 * monopolising the privileged deferred-syscall coordinator. */
#ifndef LXP_SYSCALL_QUANTUM_BYTES
#define LXP_SYSCALL_QUANTUM_BYTES 4096u
#endif
/* pread/pwrite quantum for devices, hostfs and /proc. Rootfs and tmpfs files
 * are exempt from both quanta: an in-memory copy transfers whole, as Linux
 * regular files do (uClibc's FDPIC loader needs one pread to complete). Block
 * devices are exempt too: they park per bounded chunk until the full count. */
#ifndef LXP_SYSCALL_FILE_QUANTUM_BYTES
#define LXP_SYSCALL_FILE_QUANTUM_BYTES 65536u
#endif
/* Fixed writev/sendmsg vector fan-out bound. Consumers may lower this when a
 * smaller metadata-walk budget is preferable to Linux's usual IOV_MAX. */
#ifndef LXP_SYSCALL_MAX_IOV
#define LXP_SYSCALL_MAX_IOV 1024
#endif
#if LXP_SYSCALL_QUANTUM_BYTES < 1
#error "LXP_SYSCALL_QUANTUM_BYTES must be positive"
#endif
#if LXP_SYSCALL_FILE_QUANTUM_BYTES < 1
#error "LXP_SYSCALL_FILE_QUANTUM_BYTES must be positive"
#endif
#if LXP_SYSCALL_MAX_IOV < 1 || LXP_SYSCALL_MAX_IOV > 1024
#error "LXP_SYSCALL_MAX_IOV must be in [1, 1024]"
#endif
/* Max program images live at once (init + login shell + concurrent jobs). */
#ifndef LXP_NREG
#define LXP_NREG 8
#endif
/* NREG + transient vfork-window slots. */
#ifndef LXP_NSLOT
#define LXP_NSLOT (LXP_NREG + 4)
#endif
/* A thread_list snapshot (lxp_os_ops_t) holds every guest task plus this many host
 * threads: LXP_MAX_KTHREAD entries in all. */
#ifndef LXP_HOST_THREAD_ALLOWANCE
#define LXP_HOST_THREAD_ALLOWANCE 16
#endif
#define LXP_MAX_KTHREAD (LXP_NSLOT + LXP_HOST_THREAD_ALLOWANCE)
/* Host-filesystem open-handle ceiling. This is independent of Linux fd aliases:
 * dup/fork share one open-file description and therefore one provider handle. */
#ifndef LXP_NHOSTFS_OPEN
#define LXP_NHOSTFS_OPEN 16
#endif
#if LXP_NHOSTFS_OPEN < 1
#error "LXP_NHOSTFS_OPEN must be positive"
#endif
/* Volatile writable filesystem capacity. The pool is bounded and never uses
 * the host heap. A consumer may optionally define LXP_WFS_POOL_BASE to a
 * suitably reserved, writable address; otherwise the module owns an array
 * placed through LXP_FAR_BSS. */
#ifndef LXP_WFS_POOL
#define LXP_WFS_POOL (64u * 1024u)
#endif
#if LXP_WFS_POOL < 512u || (LXP_WFS_POOL & 15u) != 0u
#error "LXP_WFS_POOL must be at least 512 bytes and 16-byte aligned"
#endif
/* Pipe pool: count + per-pipe ring size. Defaults are the safe minimum; an SSH
 * session running pipelines needs about 12 pipes, and LXP_FAR_BSS can place a
 * larger pool in external RAM. */
#ifndef LXP_NPIPE
#define LXP_NPIPE 4
#endif
#ifndef LXP_PIPE_BUF
#define LXP_PIPE_BUF 4096
#endif
/* Per-direction pty ring size. */
#ifndef LXP_PTY_BUF
#define LXP_PTY_BUF 1024
#endif
/* Console typeahead: bytes the coordinator reads while checking for ^C/^Z when no
 * guest is reading the console. They wait here for the next console read; when the
 * queue is full the check stops reading, leaving input with the host transport. */
#ifndef LXP_CONSOLE_TYPEAHEAD
#define LXP_CONSOLE_TYPEAHEAD 64
#endif
#if LXP_CONSOLE_TYPEAHEAD < 1 || LXP_CONSOLE_TYPEAHEAD > 4096
#error "LXP_CONSOLE_TYPEAHEAD must be in [1, 4096]"
#endif

/* ---- per-process and interface bounds ------------------------------------------ */
/* Open file descriptors per process. A fork-per-connection server (httpd) holds the
 * std streams, the listener and the accepted client in each process. */
#ifndef LXP_MAX_FDS
#define LXP_MAX_FDS 32
#endif
#if LXP_MAX_FDS < 3 || LXP_MAX_FDS > 1024
#error "LXP_MAX_FDS must be in [3, 1024]"
#endif
/* Advisory locks (fcntl record locks and flock) held at once, system-wide (32 bytes
 * each); a full table fails a new lock with ENOLCK. An sqlite connection holds at most
 * three record locks. */
#ifndef LXP_MAX_LOCKS
#define LXP_MAX_LOCKS 16
#endif
#if LXP_MAX_LOCKS < 1 || LXP_MAX_LOCKS > 1024
#error "LXP_MAX_LOCKS must be in [1, 1024]"
#endif
/* Longest absolute, normalized path the personality resolves, NUL included. */
#ifndef LXP_PATH_MAX
#define LXP_PATH_MAX 256
#endif
#if LXP_PATH_MAX < 64 || LXP_PATH_MAX > 4096
#error "LXP_PATH_MAX must be in [64, 4096]"
#endif
/* Exited children a process can hold for wait4() (a pipeline forks several). */
#ifndef LXP_MAX_CHILD
#define LXP_MAX_CHILD 8
#endif
#if LXP_MAX_CHILD < 1 || LXP_MAX_CHILD > 255
#error "LXP_MAX_CHILD must be in [1, 255]"
#endif
/* Shared process objects (mm, fd tables, signal handlers, thread groups) per kind. A
 * thread shares its creator's, so every live task needs at most one of each. */
#ifndef LXP_RESOURCE_POOL_COUNT
#define LXP_RESOURCE_POOL_COUNT LXP_NSLOT
#endif
#if LXP_RESOURCE_POOL_COUNT < LXP_NSLOT
#error "LXP_RESOURCE_POOL_COUNT must cover every live task (at least LXP_NSLOT)"
#endif
/* An execve() capture per slot: argv/envp entries cost two bytes each, the string
 * buffers their full width. Together the buffers hold POSIX's minimum ARG_MAX (4096
 * bytes); less breaks NOMMU shells, which re-execute themselves with every shell
 * variable as an argument. */
#ifndef LXP_EXEC_MAXARGS
#define LXP_EXEC_MAXARGS 64
#endif
#ifndef LXP_EXEC_ARGBUF
#define LXP_EXEC_ARGBUF 3072
#endif
#ifndef LXP_EXEC_MAXENVS
#define LXP_EXEC_MAXENVS 32
#endif
#ifndef LXP_EXEC_ENVBUF
#define LXP_EXEC_ENVBUF 1024
#endif
/* Sockets open at once across all processes (listeners and clients). A network
 * provider sizes its handle pool to match. */
#ifndef LXP_NSOCK
#define LXP_NSOCK 24
#endif
#if LXP_NSOCK < 1 || LXP_NSOCK > 1024
#error "LXP_NSOCK must be in [1, 1024]"
#endif
/* Room for the 9P mount's strings, NUL included; the host copies them into these. */
#ifndef LXP_NETFS_MOUNTPOINT_CAP
#define LXP_NETFS_MOUNTPOINT_CAP 64u
#endif
#ifndef LXP_NETFS_ANAME_CAP
#define LXP_NETFS_ANAME_CAP 96u
#endif
#ifndef LXP_NETFS_UNAME_CAP
#define LXP_NETFS_UNAME_CAP 32u
#endif
#if LXP_NETFS_MOUNTPOINT_CAP < 2u || LXP_NETFS_ANAME_CAP < 2u || LXP_NETFS_UNAME_CAP < 2u
#error "each LXP_NETFS_*_CAP must hold at least one character and its NUL"
#endif

/* Section attribute for large "far" pools such as the pipe rings, e.g.
 * __attribute__((section(".sdram_bss"))) to place them in external RAM. Empty
 * default => ordinary .bss. */
#ifndef LXP_FAR_BSS
#define LXP_FAR_BSS
#endif

/* The input section holding the signal-save stacks (g_lxp_sig_save), so a host linker
 * script can place them by name, e.g. in tightly coupled memory. The .bss. prefix keeps
 * them zero-filled NOLOAD storage wherever no script names the section. */
#ifndef LXP_SIGNAL_STATE_SECTION
#define LXP_SIGNAL_STATE_SECTION ".bss.lxp_signal_state"
#endif

#endif /* LXP_CONFIG_H */
