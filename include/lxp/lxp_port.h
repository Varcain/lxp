/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * The OS / engine port for the Linux personality. A host (any RTOS or
 * bare-metal) implements this process-model substrate; the independent network
 * and display providers live in lxp_net_ops.h and lxp_display_ops.h.
 *
 * The module is single-instance (one run at a time). The ops are plain vtables
 * with no per-call context pointer: a port keeps whatever state it needs in its
 * own file-scope storage, exactly as an embedded host naturally would.
 */

#ifndef LXP_PORT_H
#define LXP_PORT_H

#include <stddef.h>
#include <stdint.h>

#include "lxp/lxp_identity.h"
#include "lxp/lxp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Incomplete types owned by the module's own headers (run config / saved
 * register context). The port only ever passes pointers to these. */
typedef struct lxp_run_config lxp_run_config_t; /* full def in lxp_run.h     */
typedef struct lxp_exec_capture lxp_exec_capture_t; /* full definition in lxp_exec.h */
struct lxp_resume_ctx;                          /* full definition in lxp_seam.h */

/* Device-mmap attribute selectors for lxp_os_ops.map_device. */
#define LXP_MAP_NC 0u  /**< Non-cacheable. */
#define LXP_MAP_WT 1u  /**< Write-through. */
#define LXP_MAP_DEV 2u /**< Device / strongly-ordered. */

/**
 * Ordinary CPU-access coherency contract for guest program/dynamic pools.
 *
 * This deliberately excludes framebuffer, peripheral, and DMA ownership
 * transfers: those remain explicit device capabilities with their own memory
 * attributes and maintenance boundaries.
 */
typedef enum lxp_cpu_memory_model {
	/** The host D-cache is disabled while the personality runs. */
	LXP_CPU_MEM_UNCACHED = 1,
	/** Guest and privileged coordinator use matching cacheable Normal-memory
	 * attributes on one coherent CPU cache. */
	LXP_CPU_MEM_COHERENT_SAME_ATTRS = 2,
} lxp_cpu_memory_model_t;

/** Portable Normal-memory attribute classes used by the CPU-memory contract.
 * Device, framebuffer, and DMA mappings are deliberately not represented:
 * their ownership transfers remain explicit port operations. */
typedef enum lxp_cpu_memory_attrs {
	LXP_CPU_MEM_ATTR_NORMAL_NC_NSH = 1,
	LXP_CPU_MEM_ATTR_NORMAL_WBWA_NSH = 2,
} lxp_cpu_memory_attrs_t;

#define LXP_CPU_MEMORY_DCACHE_ENABLED (1u << 0)
#define LXP_CPU_MEMORY_ICACHE_ENABLED (1u << 1)
#define LXP_CPU_MEMORY_KNOWN_FLAGS \
	(LXP_CPU_MEMORY_DCACHE_ENABLED | LXP_CPU_MEMORY_ICACHE_ENABLED)

/**
 * Declaration of the CPU-side memory assumptions shared by the personality
 * core and its engine port.
 *
 * Geometry is zero for a disabled cache. An enabled cache supplies power-of-2
 * line sizes and complete L1 capacities in bytes. The port validates this
 * immutable declaration against live hardware and MPU state after prepare().
 */
typedef struct lxp_cpu_memory_contract {
	lxp_cpu_memory_model_t model;
	lxp_cpu_memory_attrs_t normal_attrs;
	uint32_t flags;
	uint32_t dcache_line_size;
	uint32_t icache_line_size;
	uint32_t dcache_size;
	uint32_t icache_size;
} lxp_cpu_memory_contract_t;

/* Opaque host critical-section state. Ports which use irq-save primitives
 * return the native key through this value; ports with internally nested
 * critical sections may return zero. */
typedef uintptr_t lxp_critical_token_t;

/**
 * Complete Cortex-M state and executable-publication boundary for a fresh
 * guest image. The personality core derives this once from its private loader
 * result; ports translate it into their native initial task frame without
 * knowing the ELF/FDPIC representation.
 *
 * r[0..15] names r0..r15 (sp/lr/pc are r[13]/r[14]/r[15]). A non-zero
 * copied_text_size identifies the lower, read/execute half of the program
 * region which must be made visible to instruction fetch before the task
 * becomes runnable. The upper half remains writable and execute-never. Both
 * copied-text fields are zero for ordinary execute-in-place images.
 */
typedef struct lxp_guest_launch {
	uint32_t r[16];
	uint32_t xpsr;
	uintptr_t copied_text_base;
	size_t copied_text_size;
} lxp_guest_launch_t;

/** Native action requested through spawn_resume(). A captured Linux context
 * either starts a new host task (fork/vfork child) or resumes the persistent
 * task previously blocked by park_slot(). Ports must not infer this distinction
 * from a mutable runnable flag or native handle. */
typedef enum lxp_spawn_resume_mode {
	LXP_SPAWN_RESUME_START = 1,
	LXP_SPAWN_RESUME_PARKED = 2,
} lxp_spawn_resume_mode_t;

/** Fail-closed overlap check for validating host-owned memory ranges. */
static inline int lxp_range_overlaps(uintptr_t first_base, size_t first_size,
				     uintptr_t second_base, size_t second_size)
{
	if (first_size == 0u || second_size == 0u || first_base > UINTPTR_MAX - first_size ||
	    second_base > UINTPTR_MAX - second_size)
		return 1;
	return first_base < second_base + second_size && second_base < first_base + first_size;
}

/* ─────────────────────────────────────────────────────────────────────────
 * OS / engine port — the process-model substrate, grouped by role: the run
 * loop's own machinery, guest tasks, guest memory, and host services.
 * Optional entries are marked; NULL makes that feature quietly degrade.
 * ───────────────────────────────────────────────────────────────────────── */

/** The run loop's machinery: per-run bring-up, the coordinator critical section
 *  and its wakeup. */
typedef struct lxp_os_core_ops {
	/* Optional per-run bring-up / teardown, invoked by lxp_run() around the run
	 * loop. A host homes its engine-specific setup here — create the coordinator
	 * semaphore, enable Bus/UsageFault, program the MPU, attach the svc IRQ — and its
	 * restore in teardown. NULL => skipped. Once prepare() is entered, teardown()
	 * runs exactly once even when prepare() returns an error, so prepare() may
	 * acquire resources incrementally and rely on teardown() to roll back its
	 * completed steps. prepare() returns LXP_OK or an lxp_err_t naming the cause,
	 * which lxp_run() then returns. */
	int (*prepare)(void);
	void (*teardown)(void);
	/* Coordinator critical section: mask the program svc exception. The token
	 * belongs to this enter/exit pair and must not be retained by the core. */
	lxp_critical_token_t (*crit_enter)(void);
	void (*crit_exit)(lxp_critical_token_t token);
	/* Run-loop wakeup: dispatch posts when a program parks; the coordinator
	 * blocks in event_wait (ms timeout for sleeper deadlines / snapshot).
	 * The event latches: a post made while the coordinator is not waiting
	 * makes its next event_wait return at once.
	 * Round ms up to whole ticks: ms > 0 must block (never a zero-tick poll),
	 * or the coordinator spins. A wake up to one tick early is fine; the loop
	 * re-reads the clock. */
	void (*event_post)(void);
	void (*event_wait)(unsigned ms);
} lxp_os_core_ops_t;

/** Guest tasks: create, resume, park and abort the native task behind a slot. */
typedef struct lxp_os_task_ops {
	/* Host task transitions are generation checked and synchronous. The engine
	 * records the slot reference's generation when it creates a task and rejects
	 * park/resume/abort requests for another slot incarnation. Return LXP_OK
	 * only after the host transition has committed; a negative result leaves the
	 * prior host state intact (or, for a failed create, leaves no task). The
	 * core publishes the generation-qualified runnable capability before either
	 * spawn callback; a port must likewise publish its native generation before
	 * an API which can schedule the new task. */
	int (*spawn_launch)(lxp_slot_ref_t slot, int ridx, const lxp_guest_launch_t *launch);
	int (*spawn_resume)(lxp_slot_ref_t slot, int ridx, lxp_spawn_resume_mode_t mode,
			    const struct lxp_resume_ctx *c, long r0val);
	int (*abort_slot)(lxp_slot_ref_t slot);
	/* Persistent parked-task handoff. park_entry is the engine-owned,
	 * guest-executable target installed in the parked exception frame.
	 * park_prepare runs in the guest's svc exception and may return an opaque,
	 * guest-readable token which LXP passes to park_entry in r0 (NULL is valid
	 * for a native saved-frame restore). park_slot then blocks the existing RTOS
	 * task from coordinator context; a later
	 * spawn_resume(..., LXP_SPAWN_RESUME_PARKED, ...) restores and resumes that
	 * same task. A captured fork child instead uses
	 * LXP_SPAWN_RESUME_START. Both callbacks are required: deleting and
	 * recreating a task on every blocking syscall is not a supported lifecycle. */
	void (*park_entry)(void *token);
	void *(*park_prepare)(lxp_slot_ref_t slot, const struct lxp_resume_ctx *c);
	int (*park_slot)(lxp_slot_ref_t slot);
	/* Optional aggregate native stack high-water mark across guest tasks.
	 * Both values are bytes. Return LXP_OK only when used <= size and the
	 * measurement is meaningful; a NULL callback makes it unavailable. This
	 * keeps engine-specific task introspection behind the port contract. */
	int (*guest_stack_usage)(size_t *used, size_t *size);
} lxp_os_task_ops_t;

/** Guest memory: the storage the engine owns, how guests see it, and the
 *  cache and MPU contract that keeps the coordinator's view coherent. */
typedef struct lxp_os_memory_ops {
	/* The engine owns prog_regions[]; return region `ridx`'s base. */
	uint8_t *(*region)(int ridx);
	/* FDPIC dynamic-linking scratch pool for region `ridx` (ld.so mmaps libc
	 * here). NULL => dynamic execs can't launch on that engine. */
	uint8_t *(*dyn_pool)(int ridx, size_t *size);
	/* Privileged cold storage for slot `sidx`'s transient execve argv/env
	 * capture. Required by the coordinator; ports may place it in external RAM. */
	lxp_exec_capture_t *(*exec_capture)(int sidx);
	/* Staging buffer for fetching a remote exec image. NULL => no remote exec. */
	uint8_t *(*exec_stage)(size_t *cap);
	/* Map [addr,addr+size) RW into slot sidx's view with attrs (LXP_MAP_*).
	 * Grant no byte outside that range; fail if the MPU cannot express it
	 * exactly. NULL => a device mmap returns -ENODEV. */
	int (*map_device)(int sidx, uintptr_t addr, size_t size, unsigned attrs);
	/* Publish loader-written RAM text to instruction fetch while the
	 * generation-qualified address-space lease is still exclusively owned by
	 * the image transaction. The core validates [base, base+len) against that
	 * address space and calls this exactly once for a non-empty copied-text
	 * extent, before publishing the process or creating a native task.
	 *
	 * Every port must provide this operation. A machine which is genuinely
	 * instruction/data coherent may implement an explicit validated no-op;
	 * absence is never interpreted as coherence. Ordinary CPU data and
	 * DMA/device ownership are outside this operation's contract. */
	int (*publish_executable)(lxp_region_ref_t address_space, uintptr_t base,
				  size_t len);
	/* Give the coordinator a coherent (cacheable) view of guest region `ridx`
	 * (its program region + dyn_pool) before it services that guest's DEFERRED
	 * syscalls / parked-op retries, so the coordinator's reads and writes of the
	 * guest's buffers are coherent with the guest's own cached view (no per-call
	 * clean/invalidate needed). Only the single active region need be mapped; the
	 * coordinator services one slot at a time. On a host whose coordinator already
	 * shares the guest's cacheable mapping this is a no-op (NULL). */
	void (*coord_map)(int ridx);
	/* Tell the engine where the (XIP) rootfs image lives, for PC discrimination. */
	void (*rootfs_window)(const void *base, size_t len);
	/* Guest-memory cache maintenance (NULL => no-op; a coherent host needs none). */
	void (*cache_clean)(const void *base, size_t len);
	void (*cache_invalidate)(const void *base, size_t len);
	/* Immutable CPU-memory declaration plus its
	 * live-hardware validator. lxp_run() first checks the portable contract,
	 * then invokes validate_memory_contract after prepare() has installed the
	 * port's MPU/cache state and before any guest image is loaded. A mismatch
	 * fails the run closed. The declaration must remain valid for the run. */
	const lxp_cpu_memory_contract_t *cpu_memory_contract;
	int (*validate_memory_contract)(const lxp_cpu_memory_contract_t *declared);
} lxp_os_memory_ops_t;

/** Host services the guest-visible system reports. */
typedef struct lxp_os_services {
	/* Monotonic clock (required). *out = microseconds / nanoseconds since boot.
	 * Called from the coordinator task and from the trap top half (the SVC
	 * exception: fast clock syscalls, futex timeouts, latency stamps), so both
	 * must be bounded, non-blocking, ISR-safe and monotonic in either context. */
	int (*time_us)(uint64_t *out);
	int (*time_ns)(uint64_t *out);
	/* Host kernel-thread snapshot for the ps/top /proc view. NULL => omitted. */
	int (*thread_list)(struct lxp_thread_info *out, size_t max, size_t *n);
	/* Host system-heap snapshot for sysinfo(2) and /proc/meminfo. NULL reports
	 * zero memory rather than inventing a fixed total. */
	int (*mem_stats)(struct lxp_mem_stats *out);
	/* Immutable host identity for the utsname.version field and /proc/version,
	 * e.g. "Zephyr 4.4.0 ove-1a2b3c4 lxp-5d6e7f8". The returned string must
	 * remain valid for the run; lxp truncates it to Linux's 64-byte field. */
	const char *(*system_version)(void);
	/* Fill every byte in [buf, buf+len) from a host entropy source. The callback
	 * runs on the privileged coordinator task, must have a finite host-defined
	 * deadline, and returns LXP_OK only when the entire buffer is valid. A port
	 * without trustworthy entropy leaves this NULL; the guest then fails closed
	 * instead of receiving a predictable in-core fallback. */
	int (*random_fill)(void *buf, size_t len);
} lxp_os_services_t;

typedef struct lxp_os_ops {
	lxp_os_core_ops_t core;
	lxp_os_task_ops_t task;
	lxp_os_memory_ops_t memory;
	lxp_os_services_t services;
} lxp_os_ops_t;

/** The engine table of the one OS port linked into the image. The port defines it; the
 *  embedding system passes it as lxp_providers_t.os. */
extern const lxp_os_ops_t g_lxp_host_engine;

#ifdef __cplusplus
}
#endif

#endif /* LXP_PORT_H */
