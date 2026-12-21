/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 */

#ifndef LXP_RUN_H
#define LXP_RUN_H

#include "lxp/lxp_display_ops.h"
#include "lxp/lxp_exec.h"
#include "lxp/lxp_fs_ops.h"
#include "lxp/lxp_block_ops.h"
#include "lxp/lxp_net_ops.h"
#include "lxp/lxp_netfs_config.h"
#include "lxp/lxp_port.h"
#include "lxp/lxp_program.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Immutable termination record passed to @c lxp_launch_config.on_guest_exit in
 * coordinator task context. The record and its @c comm string are valid
 * only for the duration of the callback. */
typedef struct lxp_guest_exit_info {
	int slot;
	int pid;
	int ppid;
	int status;
	const char *comm;
	uint8_t reason; /**< @c LXP_EXIT_REASON_* */
	uint8_t signal;
	uint16_t _pad;
	uint32_t detail;   /**< Port-defined status, e.g. Cortex-M CFSR. */
	uintptr_t address; /**< Port-defined fault address, or 0 when unavailable. */
	uintptr_t pc;	   /**< Faulting PC, or 0 when unavailable. */
	uintptr_t lr;	   /**< Faulting LR, or 0 when unavailable. */
	/** Rootfs file whose data holds @c pc / @c lr (text executes in place), or NULL.
	 * Valid for the whole run. */
	const char *pc_path;
	const char *lr_path;
	uintptr_t pc_offset; /**< Byte offset of @c pc in @c pc_path. */
	uintptr_t lr_offset; /**< Byte offset of @c lr in @c lr_path. */
} lxp_guest_exit_info_t;

/** Run-scoped process-exit notification. @p ctx is copied from the launch
 * configuration and remains owned by the caller. */
typedef void (*lxp_guest_exit_fn)(void *ctx, const lxp_guest_exit_info_t *info);

/** Host-owned formatter for the optional real-time diagnostic proc node.
 * The callback must not block or mutate the measured interval. It returns the
 * number of bytes placed in @p buf, or a negative value when unavailable. */
typedef long (*lxp_rt_scope_read_fn)(void *ctx, char *buf, size_t cap);

/**
 * @file
 * @defgroup lxp_run Linux personality runner
 * @brief Run a Linux program with host-supplied services.
 *
 * Use lxp_run() with a parsed file table. For a newc CPIO archive,
 * call @ref lxp_host_init_cpio once and @ref lxp_host_run for each launch.
 * @{
 */

/** Console, environment and diagnostics for one launch. Zero-initialize
 * for defaults. All diagnostic callbacks are optional. Keep callback
 * contexts alive until the run returns. */
typedef struct lxp_launch_config {
	lxp_console_t console;	    /**< The terminal behind fds 0-2 and /dev/console. */
	/** Report unimplemented syscalls except quiet probes. This can run
	 * in the trap handler or the coordinator, so it must never block. */
	void (*on_enosys)(long nr);
	/** NULL-terminated environment for PID 1. NULL means empty. Supply at
	 * most @c LXP_EXEC_MAXENVS entries. The strings and arguments must fit
	 * on the startup stack. Children inherit the environment on fork and
	 * replace it on execve. */
	const char *const *env;
	/** Optional process-exit diagnostic. Called once per terminated guest from the
	 * privileged coordinator task, after all fault/exit metadata is stable and
	 * before the slot is reused. It must return within a host-defined finite bound. */
	lxp_guest_exit_fn on_guest_exit;
	void *guest_exit_ctx; /**< Opaque, passed to @p on_guest_exit. */
	/** Optional host real-time snapshot exposed verbatim as /proc/rt_scope. */
	lxp_rt_scope_read_fn rt_scope_read;
	void *rt_scope_ctx; /**< Opaque, passed to @p rt_scope_read. */
	lxp_identity_t identity; /**< Host, framebuffer and input names the guest sees. */
	/** A guest mmap of @p len bytes did not fit its pool of @p pool bytes
	 * (@p used in use). Called from the coordinator task, once per process image.
	 * @p comm is valid only for the duration of the callback. */
	void (*on_alloc_fail)(int pid, const char *comm, size_t len, size_t pool, size_t used);
	/** An exec or vfork by @p pid was refused because no slot of its class
	 * (a pool of @p pool bytes) was free. Called from the coordinator task.
	 * @p comm is valid only for the duration of the callback. */
	void (*on_no_slot)(int pid, const char *comm, size_t pool);
} lxp_launch_config_t;

/** Zero-initialize before setting the rootfs and launch options.
 * New optional fields go at the end and default to zero. Keep the table,
 * pathnames and image alive and unchanged until lxp_run() returns. */
typedef struct lxp_run_config {
	const lxp_file_t *rootfs; /**< Parsed (read-only) rootfs table. */
	int rootfs_count;	      /**< Entry count in @p rootfs. */
	/** Trusted contiguous image that owns every @p rootfs data extent. Required.
	 * Dynamic FDPIC text executes in place from this window, so the core validates
	 * every table entry before publishing the window to an MPU seam. */
	const void *rootfs_image;
	size_t rootfs_image_size;
	/** Run-scoped interface used by eth0 ioctls and /proc/net. NULL leaves
	 * interface reporting unavailable without changing socket availability. */
	lxp_netif_t netif;
	/** Optional run-scoped 9P mount. LXP copies it before initiating the
	 * connection; NULL disables netfs for this run. */
	const lxp_netfs_config_t *netfs_config;
	lxp_launch_config_t launch; /**< The console and policy of this launch. */
} lxp_run_config_t;

/** Keep provider tables alive until lxp_run() returns. LXP ignores
 * providers for features disabled at build time. */
typedef struct lxp_providers {
	/** Required OS port. See @ref lxp_os_ops_t for the callback groups. */
	const lxp_os_ops_t *os;
	const lxp_net_ops_t *net;         /**< Sockets (LXP_ENABLE_NET). */
	const lxp_display_ops_t *display; /**< Framebuffer, DMA2D, touch (LXP_ENABLE_DEV_*). */
	const lxp_fs_ops_t *fs;           /**< Writable filesystem (LXP_ENABLE_FS). */
	const lxp_block_ops_t *block;     /**< Raw block media (LXP_ENABLE_BLOCK). */
} lxp_providers_t;

/** Run @p path as PID 1 using @p providers and the rootfs in @p run_config.
 *
 * Supply at least one argument. The executable sees @c argv[0] as its
 * name. For example, to start the BusyBox shell, use
 * @code
 * const char *args[] = { "sh", NULL };
 * int status = lxp_run(providers, run_config, "/bin/busybox", 1, args);
 * @endcode
 * Supply a regular executable or a script. For a script, LXP builds
 * the interpreter arguments from the shebang, script path and remaining
 * arguments. It follows symlinks for both the program and its interpreter.
 *
 * Run one launch at a time. LXP sets up the providers and OS port, drives
 * the guest tasks and cleans up before returning.
 *
 * @return The nonnegative exit status of PID 1, zero on system halt, or a
 * negative error.
 * @retval LXP_ERR_INVALID_PARAM Invalid arguments or configuration.
 * @retval LXP_ERR_NOT_FOUND Missing program or interpreter.
 * @retval LXP_ERR_NOT_SUPPORTED Console subscription refused or unsupported executable.
 * @retval LXP_ERR_NO_MEMORY Insufficient memory to launch the program.
 * @retval LXP_ERR_TIMEOUT All processes remain blocked with no way to wake them.
 * @par Other errors
 * LXP passes through errors from provider setup, port preparation,
 * memory validation and program launch.
 */
int lxp_run(const lxp_providers_t *providers, const lxp_run_config_t *run_config,
	    const char *path, int argc, const char *const argv[]);

/** Watchdog snapshot of coordinator progress. A guest can stall while
 * the coordinator continues to run.
 *
 * Compare successive @c coord_iters samples only while @c active is set
 * in the same run. A change indicates progress. Test for inequality
 * because the counter wraps. Allow for idle event waits and host callbacks
 * before treating an unchanged count as a stall.
 */
typedef struct lxp_run_health {
	uint32_t coord_iters; /**< coordinator dispatch-loop iterations (free-running) */
	int active;	      /**< nonzero while lxp_run() is driving a guest */
} lxp_run_health_t;

/** Snapshot coordinator liveness into @p out (ignored if NULL). */
void lxp_run_health(lxp_run_health_t *out);

/**
 * Return a lock-free scheduling weight from 1 to 40 (nice 19 to -20).
 * An invalid or non-runnable slot returns zero.
 *
 * Ports may use this only to divide time among guests in their
 * existing best-effort RTOS class. It is never an RTOS priority and must not
 * let a guest outrank the coordinator, service workers, or real-time tasks.
 */
uint32_t lxp_guest_sched_weight(int slot);

/** @} */

#ifdef __cplusplus
}
#endif

#endif /* LXP_RUN_H */
