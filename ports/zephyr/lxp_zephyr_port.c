/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of lxp.
 *
 * Production Zephyr Cortex-M port for the Linux personality. The engine-neutral
 * run loop, syscall dispatch and signal delivery live in src/. This file owns
 * Zephyr's native K_USER threads, memory domains, software-fault interposition,
 * parking, weighted guest rotation and fault containment.
 *
 * Each program runs as an UNPRIVILEGED K_USER thread in its own k_mem_domain, while
 * the privileged coordinator stays in the default domain and can reload any slot.
 * The guest handoff bypasses Zephyr libc/TLS, so a domain contains only the
 * program's mutable state, dynamic arena, optional copied-text RX half, and
 * an optional non-static rootfs. Static-XIP rootfs mappings need no partition.
 * Both forms also consume Zephyr's implicit K_USER stack region. The resume
 * context stays in the guest's own writable half and costs no partition. The
 * program's svc #0 is an unprivileged fault routed by Zephyr to z_do_kernel_oops,
 * which we --wrap.
 */

#include <zephyr/kernel.h>
#include <zephyr/app_memory/app_memdomain.h>
#include <zephyr/arch/exception.h>
#include <zephyr/init.h>
#include <zephyr/sys/printk.h>
#include <stddef.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#include "lxp/arch/cortex_m_cache.h"
#include "lxp/arch/cortex_m_mpu.h"
#include "lxp/arch/cortex_m_scb.h"
#include "lxp/lxp_exec.h"
#include "lxp/lxp_run.h"
#include "lxp/lxp_rt_metrics.h"
#include "lxp/lxp_seam.h"
#include "lxp/ports/zephyr.h"

#include "../common/lxp_cortex_m_context.h"
#include "../common/lxp_cortex_m_port.h"

#include "lxp_zephyr_fault.h"

#define PORT_CONFIG g_lxp_zephyr_port_config
#define prog_regions ((uint8_t (*)[LXP_PROG_REGION_SIZE])(void *)PORT_CONFIG.common.program_regions)

BUILD_ASSERT(IS_ENABLED(CONFIG_USERSPACE),
	     "the Zephyr Linux personality requires unprivileged user threads");
BUILD_ASSERT(!IS_ENABLED(CONFIG_USE_SWITCH),
	     "the Zephyr Linux personality owns the initial Cortex-M exception frame");
BUILD_ASSERT(IS_ENABLED(CONFIG_EXCEPTION_DUMP_HOOK_ONLY),
	     "the Linux personality needs selective exception-dump routing");

BUILD_ASSERT(IS_ENABLED(CONFIG_EXTRA_EXCEPTION_INFO) &&
		     !IS_ENABLED(CONFIG_SIMPLIFIED_EXCEPTION_CODES),
	     "guest fault containment needs EXC_RETURN and distinct ARM reasons");

/* Per-process MPU domain. A privileged native entry performs Zephyr's thread
 * startup, then drops directly into the guest. Guest execution consequently
 * needs only its program, dynamic arena, and optional rootfs partitions; no
 * Zephyr libc or malloc partition is exposed. */
static struct k_mem_partition g_rootfs_partition;
struct zephyr_lxp_region {
	struct k_mem_partition program;
	struct k_mem_partition dynamic;
	struct k_mem_partition executable;
	lxp_memory_policy_key_t policy;
	uint8_t initialized;
	uint8_t policy_valid;
};
/* Keep kernel objects in a native array so Zephyr can describe it compactly. */
static struct k_mem_domain g_domains[LXP_NREG];
static struct zephyr_lxp_region g_regions[LXP_NREG];

/* Zephyr's standard user-RW attribute supplies the native dynamic mappings.
 * The consumer must map the same physical storage coherently for privileged
 * coordinator access; PMSAv7 builds verify the configured TEXSCB value against
 * the live guest profile before every first SVC after a policy change. */
struct zephyr_lxp_slot {
	k_tid_t tid;
	uint32_t generation;
	lxp_memory_policy_key_t policy;
	uint32_t turn_ms;   /* guest ms used of the current LXP quantum */
	uint32_t queue_seq; /* order in the guest ready queue, oldest first */
	uint8_t live_validated;
	uint8_t policy_valid;
};
static struct zephyr_lxp_slot g_slots[LXP_NSLOT];
/* Zephyr owns the opaque thread and stack storage; the seam owns g_slots. */
static struct k_thread g_thread_storage[LXP_NSLOT];
K_THREAD_STACK_ARRAY_DEFINE(g_tramp_stacks, LXP_NSLOT, 1024);
static void zephyr_park_entry(void *token);
static int zephyr_validate_active_profile(int sidx);

static lxp_slot_ref_t task_slot_ref(int slot)
{
	return lxp_slot_ref(slot,
			    slot >= 0 && slot < LXP_NSLOT ? g_slots[slot].generation : 0);
}

static int current_slot(void)
{
	/*
	 * The Linux handoff intentionally bypasses z_thread_entry(), so the
	 * CONFIG_CURRENT_THREAD_USE_TLS cache read by k_current_get() is not
	 * initialized for guest threads.  Use Zephyr's scheduler-owned _current
	 * in exception handlers and privileged syscall code.
	 */
	k_tid_t t = _current;
	for (int i = 0; i < LXP_NSLOT; i++)
		if (g_slots[i].tid == t && lxp_slot_ref_is_runnable(task_slot_ref(i)))
			return i;
	return -1;
}

/* CONFIG_TIMESLICING stays disabled: Zephyr 4.4's per-CPU slice timeout can
 * reinsert a zero-delta timeout when persistent guests suspend frequently.
 * This seam-owned 1 ms sampler accounts only guest threads. Rotation is
 * deferred to a native thread: suspending and resuming the interrupted K_USER
 * thread directly from timer ISR context can race the architecture's exception
 * save and eventually leave an invalid PSP/ready-queue state.
 *
 * Each slot counts the ms it has used of its quantum and keeps that count when
 * it parks or is preempted, or while host work runs. Guests share one native
 * priority and Zephyr runs them in FIFO order; queue_seq mirrors that order. A
 * guest resumed from park takes the head from a guest of no greater weight, the
 * rest keep their order, so the latest guest so preempted runs next; a guest
 * whose quantum has just expired still goes last through its pending rotation.
 * Sampling misses a guest that wakes and parks again within the same 1 ms. */
static struct k_timer g_guest_quantum_timer;
K_SEM_DEFINE(g_guest_quantum_sem, 0, 1);
/* This seam worker always runs in supervisor mode. A userspace-capable stack
 * makes Zephyr reserve a second CONFIG_PRIVILEGED_STACK_SIZE allocation that
 * can never be used and needlessly consumes the constrained internal SRAM. */
K_KERNEL_STACK_DEFINE(g_guest_quantum_stack, 1024);
static struct k_thread g_guest_quantum_thread;
static k_tid_t g_guest_quantum_tid;
static uint32_t g_queue_seq;
static int g_guest_quantum_target = -1;
static uint32_t g_guest_quantum_generation;
static uint8_t g_guest_quantum_stop;
static uint8_t g_guest_quantum_timer_started;

static void zephyr_guest_quantum_tick(struct k_timer *timer)
{
	(void)timer;
	int current = current_slot();
	if (!lxp_trap_active() || current < 0)
		return;
	uint32_t weight = lxp_guest_sched_weight(current);
	uint32_t quantum_ms = (PORT_CONFIG.guest_quantum_ms * weight + 19u) / 20u;
	if (quantum_ms == 0u)
		quantum_ms = 1u;
	if (++g_slots[current].turn_ms < quantum_ms)
		return;
	g_slots[current].turn_ms = 0;

	for (int s = 0; s < LXP_NSLOT; s++) {
		if (s == current || !g_slots[s].tid || lxp_guest_sched_weight(s) == 0u)
			continue;
		g_guest_quantum_target = current;
		g_guest_quantum_generation = g_slots[current].generation;
		k_sem_give(&g_guest_quantum_sem);
		return;
	}
}

/* Thread context with IRQs locked, so no guest is mid exception save. */
static void zephyr_guest_requeue(int s)
{
	k_thread_suspend(g_slots[s].tid);
	k_thread_resume(g_slots[s].tid);
	g_slots[s].queue_seq = ++g_queue_seq;
}

/* The ready guest queued longest ahead of `before`, ignoring `ignore`. */
static int zephyr_guest_oldest(int ignore, uint32_t before)
{
	int best = -1;
	for (int s = 0; s < LXP_NSLOT; s++) {
		if (s == ignore || !g_slots[s].tid || !lxp_slot_ref_is_runnable(task_slot_ref(s)) ||
		    (int32_t)(g_slots[s].queue_seq - before) >= 0)
			continue;
		if (best < 0 || (int32_t)(g_slots[s].queue_seq - g_slots[best].queue_seq) < 0)
			best = s;
	}
	return best;
}

/* Coordinator, IRQs locked: move the just-resumed guest to the queue head. A
 * head whose quantum has just expired still has its rotation pending, so the
 * quantum worker moves it last, and a waker on the same tick cannot hand it a
 * fresh quantum. */
static void zephyr_guest_take_turn(int sidx)
{
	uint32_t mine = g_slots[sidx].queue_seq;
	int cur = zephyr_guest_oldest(sidx, mine);
	if (cur < 0 || lxp_guest_sched_weight(sidx) < lxp_guest_sched_weight(cur))
		return;
	for (int s = cur; s >= 0; s = zephyr_guest_oldest(sidx, mine))
		zephyr_guest_requeue(s);
}

static void zephyr_guest_quantum_worker(void *unused1, void *unused2, void *unused3)
{
	ARG_UNUSED(unused1);
	ARG_UNUSED(unused2);
	ARG_UNUSED(unused3);
	for (;;) {
		k_sem_take(&g_guest_quantum_sem, K_FOREVER);
		/* Keep the target's LXP lifecycle state and Zephyr ready-queue move
		 * indivisible. A higher-priority coordinator may otherwise park the
		 * target between the check and resume, which would wake a blocked
		 * syscall guest behind the coordinator's back. */
		unsigned int key = irq_lock();
		if (g_guest_quantum_stop) {
			irq_unlock(key);
			return;
		}
		int target = g_guest_quantum_target;
		uint32_t generation = g_guest_quantum_generation;
		g_guest_quantum_target = -1;
		if (target >= 0 && target < LXP_NSLOT && g_slots[target].tid &&
		    g_slots[target].generation == generation &&
		    lxp_slot_ref_is_runnable(task_slot_ref(target))) {
			for (int s = 0; s < LXP_NSLOT; s++) {
				if (s == target || !g_slots[s].tid ||
				    lxp_guest_sched_weight(s) == 0u)
					continue;
				/* In thread context these public APIs requeue an inactive
				 * peer without touching an in-flight exception save. The
				 * outer IRQ lock defers the resulting context switch until
				 * both operations and the lifecycle check are complete. */
				zephyr_guest_requeue(target);
				break;
			}
		}
		irq_unlock(key);
	}
}

/* The early dump hook has no reason or frame. Drop formatting only for a
 * possible guest fault. The fatal handler verifies the remaining evidence. */
static volatile uint32_t g_guest_fault_dump_lines;

static int guest_fault_slot(uint32_t icsr)
{
	if (!lxp_trap_active() ||
	    !lxp_zephyr_guest_vector(__get_CONTROL(), icsr, LXP_CORTEX_M_SCB_HFSR,
				     IS_ENABLED(CONFIG_ARM_SECURE_FIRMWARE)))
		return -1;
	return current_slot();
}

static void lxp_exception_dump(const char *format, va_list args)
{
	if (guest_fault_slot(LXP_CORTEX_M_SCB_ICSR) >= 0) {
		g_guest_fault_dump_lines++;
		return;
	}
	vprintk(format, args);
}

static void lxp_exception_drain(bool flush)
{
	ARG_UNUSED(flush);
	/* vprintk is synchronous; discarded guest output has nothing to drain. */
}

static int lxp_exception_dump_init(void)
{
	arch_exception_set_dump_hook(lxp_exception_dump, lxp_exception_drain);
	return 0;
}
/* Install immediately after Zephyr establishes C runtime state so faults from
 * later kernel/driver initialization are forwarded too, not silently dropped
 * by CONFIG_EXCEPTION_DUMP_HOOK_ONLY before main starts. */
SYS_INIT(lxp_exception_dump_init, PRE_KERNEL_1, 0);

#if LXP_ENABLE_RT_METRICS
/* The coordinator is the sole critical-metric writer. Window switching uses
 * the same single-core handoff as the common SVC accumulator. */
static volatile uint32_t g_critical_metrics_active;
static lxp_zephyr_critical_metrics_t g_critical_metrics_window[2];
static volatile uint32_t g_critical_metrics_total_seq;
static lxp_zephyr_critical_metrics_t g_critical_metrics_total;

static void critical_metrics_add(lxp_zephyr_critical_metrics_t *metrics, uint32_t cycles)
{
	if (cycles > metrics->max_cycles)
		metrics->max_cycles = cycles;
	metrics->sections++;
	metrics->total_cycles += cycles;
}

static void critical_metrics_record(uint32_t cycles)
{
	uint32_t active = g_critical_metrics_active;
	critical_metrics_add(&g_critical_metrics_window[active], cycles);

	g_critical_metrics_total_seq++;
	__asm__ volatile("" ::: "memory");
	critical_metrics_add(&g_critical_metrics_total, cycles);
	__asm__ volatile("" ::: "memory");
	g_critical_metrics_total_seq++;
}

void lxp_zephyr_critical_metrics_take(lxp_zephyr_critical_metrics_t *window,
				      lxp_zephyr_critical_metrics_t *total)
{
	uint32_t old_active = g_critical_metrics_active;
	g_critical_metrics_active = old_active ^ 1u;
	__asm__ volatile("" ::: "memory");

	*window = g_critical_metrics_window[old_active];
	g_critical_metrics_window[old_active] = (lxp_zephyr_critical_metrics_t){0};

	uint32_t before;
	uint32_t after;
	do {
		before = g_critical_metrics_total_seq;
		__asm__ volatile("" ::: "memory");
		*total = g_critical_metrics_total;
		__asm__ volatile("" ::: "memory");
		after = g_critical_metrics_total_seq;
	} while (before != after || (after & 1u) != 0u);
}

#else
void lxp_zephyr_critical_metrics_take(lxp_zephyr_critical_metrics_t *window,
				      lxp_zephyr_critical_metrics_t *total)
{
	if (window)
		*window = (lxp_zephyr_critical_metrics_t){0};
	if (total)
		*total = (lxp_zephyr_critical_metrics_t){0};
}
#endif /* LXP_ENABLE_RT_METRICS */

/* ---- the Linux SVC seam ---------------------------------------------------- */
extern void __real_z_do_kernel_oops(const struct arch_esf *esf, _callee_saved_t *callee,
				    uint32_t exc_return);

static __attribute__((noinline, used)) void
lxp_zephyr_kernel_oops_c(const struct arch_esf *esf, _callee_saved_t *callee, uint32_t exc_return)
{
	if (lxp_trap_active()) {
		const uint16_t *svc = (const uint16_t *)(esf->basic.pc - 2);
		if ((*svc & 0xff00u) == 0xdf00u && (*svc & 0x00ffu) == 0x00u) {
			int sidx = current_slot();
			if (sidx >= 0) {
				if (!zephyr_validate_active_profile(sidx)) {
					lxp_guest_fault_t fault = {
						.detail = LXP_CORTEX_M_MPU_PROFILE_FAULT,
						.address = 0u,
					};
					(void)lxp_slot_report_memory_fault(task_slot_ref(sidx),
									   &fault);
					((struct arch_esf *)esf)->basic.pc =
						(uint32_t)(uintptr_t)&zephyr_park_entry & ~1u;
					((struct arch_esf *)esf)->basic.xpsr |= (1u << 24);
					return;
				}
#if LXP_ENABLE_RT_METRICS
				uint32_t syscall = callee->v4;
				uint32_t svc_start_cycles = k_cycle_get_32();
#endif
				struct arch_esf *e = (struct arch_esf *)esf;
				struct lxp_frame f;
				f.r[0] = esf->basic.r0;
				f.r[1] = esf->basic.r1;
				f.r[2] = esf->basic.r2;
				f.r[3] = esf->basic.r3;
				f.r[4] = callee->v1;
				f.r[5] = callee->v2;
				f.r[6] = callee->v3;
				f.r[7] = callee->v4;
				f.r[8] = callee->v5;
				f.r[9] = callee->v6;
				f.r[10] = callee->v7;
				f.r[11] = callee->v8;
				f.r[12] = esf->basic.ip;
				uint32_t fp_bytes = 0;
#if LXP_ENABLE_FPU_CONTEXT
				/* Hard-float guest: with CONFIG_FPU_SHARING and lazy stacking,
				 * an extended exception frame (EXC_RETURN bit 4 == 0) carries
				 * s0-s15 and FPSCR in esf->fpu; s16-s31 are live in the FPU. */
				static struct lxp_fp_context
					fpctx; /* off the deep fault-path stack */
				memset(&fpctx, 0, sizeof(fpctx));
				f.fp = &fpctx;
				if ((exc_return & (1u << 4)) == 0) {
					lxp_cortex_m_fp_capture(&fpctx, esf->fpu.s,
								&esf->fpu.fpscr);
					fp_bytes = LXP_CORTEX_M_FP_FRAME_BYTES;
				}
#endif
				/* callee->psp points at the HW-stacked frame (8 words, +18 for an extended
				 * FP frame); the pre-svc SP is past it (+4 if the stacker 8-byte-aligned). */
				f.r[13] = callee->psp + 32u + fp_bytes +
					  ((esf->basic.xpsr & (1u << 9)) ? 4u : 0u);
				f.r[14] = esf->basic.lr;
				f.r[15] = esf->basic.pc;
				f.xpsr = esf->basic.xpsr;

				(void)lxp_dispatch_slot(task_slot_ref(sidx), &f);

				e->basic.r0 = f.r[0];
				e->basic.r1 = f.r[1];
				e->basic.r2 = f.r[2];
				e->basic.r3 = f.r[3];
				e->basic.ip = f.r[12];
				e->basic.lr = f.r[14];
				e->basic.pc = f.r[15];
				e->basic.xpsr = f.xpsr;
				/* rt_sigreturn restores r9 from the interrupted FDPIC module
				 * after the handler ran with its own GOT. Write every
				 * callee-saved register back to Zephyr's software copy; the
				 * assembly wrapper below reloads that copy into the live
				 * registers before svc.S performs exception return. */
				callee->v1 = f.r[4];
				callee->v2 = f.r[5];
				callee->v3 = f.r[6];
				callee->v4 = f.r[7];
				callee->v5 = f.r[8];
				callee->v6 = f.r[9];
				callee->v7 = f.r[10];
				callee->v8 = f.r[11];
#if LXP_ENABLE_FPU_CONTEXT
				if ((exc_return & (1u << 4)) == 0)
					lxp_cortex_m_fp_writeback(&fpctx, e->fpu.s, &e->fpu.fpscr);
#endif
#if LXP_ENABLE_RT_METRICS
				uint32_t svc_cycles = k_cycle_get_32() - svc_start_cycles;
				lxp_rt_svc_metrics_record(syscall, svc_cycles);
#endif
				return;
			}
		}
	}
	__real_z_do_kernel_oops(esf, callee, exc_return);
}

/* Zephyr's Cortex-M svc.S builds a temporary _callee_saved_t for
 * z_do_kernel_oops(), then drops it by moving MSP instead of popping r4-r11.
 * That is normally correct because the kernel's oops handler treats the copy as
 * diagnostic-only, but LXP rt_sigreturn must change r9 (the FDPIC GOT). Preserve
 * the pointer across the C helper and explicitly reload the possibly modified
 * copy before returning to svc.S. The two-word push keeps the public C call
 * 8-byte stack aligned. */
_Static_assert(offsetof(_callee_saved_t, v1) == 0u, "callee r4 offset");
_Static_assert(offsetof(_callee_saved_t, v8) == 7u * sizeof(uint32_t), "callee r11 offset");

__attribute__((naked)) void __wrap_z_do_kernel_oops(const struct arch_esf *esf,
						    _callee_saved_t *callee, uint32_t exc_return)
{
	__asm__ volatile("push {r1, lr}\n"
			 "bl lxp_zephyr_kernel_oops_c\n"
			 "pop {r1, lr}\n"
			 "ldmia r1, {r4-r11}\n"
			 "bx lr\n");
}

/* ---- thread entry trampoline ----------------------------------------------- */
#define LXP_ZEPHYR_ENTRY_FRAME_HEADROOM \
	ROUND_UP(sizeof(struct arch_esf) + 2u * sizeof(uint32_t), 8u)

/* The final handoff changes PSP before it has loaded r1-r3 from the saved
 * context. An interrupt in that short window stacks one basic or extended FP
 * exception frame below the Linux SP. The trampoline also pushes its target PC
 * and that 4-byte adjustment can make exception entry add an alignment word.
 * Keep the saved context below all three pieces of architecture-owned stack. */
_Static_assert(LXP_ZEPHYR_ENTRY_FRAME_HEADROOM >= sizeof(struct arch_esf) + 2u * sizeof(uint32_t),
	       "entry headroom must hold trampoline and aligned exception frames");

static struct lxp_resume_ctx *zephyr_guest_resume_slot(uint32_t sp)
{
	uintptr_t context_top = ROUND_DOWN((uintptr_t)sp - LXP_ZEPHYR_ENTRY_FRAME_HEADROOM, 8u);

	return (struct lxp_resume_ctx *)(context_top - sizeof(struct lxp_resume_ctx));
}

/* Resume a program at a captured Linux context: r0 is the resume value, r1 the
 * context. This is deliberately naked so no compiler prologue touches the active
 * stack during the privilege/PSP handoff. */
__attribute__((naked, noreturn)) static void resume_tramp(void *r0val, void *ctx, void *unused)
{
	__asm__ volatile("mov   r3, r1\n" LXP_CORTEX_M_RESUME_FROM_R3);
}

/* K_USER creation allocates Zephyr's privileged stack and constructs the
 * initial exception frame, but its standard user entry runs z_thread_entry
 * after dropping privilege. z_thread_entry reads z_arm_tls_ptr and therefore
 * requires z_libc_partition in every guest domain.
 *
 * Linux guests own their libc/TLS and never return through z_thread_entry.
 * Replace only the initial frame PC with this privileged handoff, retain
 * Zephyr's K_USER stack setup, then drop directly into the naked Linux-context
 * trampoline. PSP must move into the guest's reserved exception-frame
 * headroom while this shim is still privileged. Dropping privilege first
 * leaves a short interval where an interrupt tries to stack onto Zephyr's
 * privileged-only startup stack and raises MSTKERR. An interrupt after the PSP
 * move is safe: the saved context sits below the complete basic/extended frame
 * headroom reserved by zephyr_guest_resume_slot(). */
__attribute__((naked, noreturn)) static void zephyr_guest_arch_enter(void *r0val, void *ctx)
{
	__asm__ volatile("ldr r2, [r1, #40]\n" /* ctx.sp */
			 "msr psp, r2\n"
			 "mrs r2, control\n"
			 "orr r2, r2, #1\n"
			 "dsb 0xf\n"
			 "msr control, r2\n"
			 "isb 0xf\n"
			 "b resume_tramp\n");
}

FUNC_NORETURN static void zephyr_guest_initial_enter(k_thread_entry_t ignored, void *r0val,
						     void *ctx, void *unused)
{
	ARG_UNUSED(ignored);
	ARG_UNUSED(unused);
	_current->arch.mode |= CONTROL_nPRIV_Msk;
	zephyr_guest_arch_enter(r0val, ctx);
	CODE_UNREACHABLE;
}

static void zephyr_guest_patch_initial_frame(struct k_thread *thread)
{
	struct arch_esf *esf = (struct arch_esf *)(uintptr_t)thread->callee_saved.psp;
	esf->basic.r15 = (uintptr_t)zephyr_guest_initial_enter & ~1u;
}

static void *zephyr_park_prepare(lxp_slot_ref_t slot, const struct lxp_resume_ctx *ctx)
{
	int sidx = slot.index;
	uint32_t generation = slot.generation;
	ARG_UNUSED(ctx);
	if (sidx < 0 || sidx >= LXP_NSLOT || !g_slots[sidx].tid ||
	    g_slots[sidx].generation != generation)
		return NULL;
	/* PendSV retains the exact svc exception frame and callee-saved
	 * registers in the parked k_thread. spawn_resume rewrites that existing
	 * native frame before returning the thread to the ready queue. */
	return NULL;
}

/* SVC #0 returns a parked guest here without changing PSP. The coordinator is
 * higher priority and suspends it at the pending exception return. Keeping the
 * trampoline naked guarantees the saved native frame remains at the captured
 * PSP; spawn_resume replaces that frame before the thread can execute again. */
static void __attribute__((naked)) zephyr_park_entry(void *token __attribute__((unused)))
{
	__asm__ volatile("1: b 1b\n");
}

/* (Re)build region ridx's MPU domain (W^X text/data split) only when the
 * address-space/device/execute policy changed. Per-slot keys are retained
 * separately because several CLONE_VM threads may bind the same native domain. */
static int setup_domain(int sidx, uint32_t generation, int ridx)
{
	lxp_memory_policy_t policy;
	lxp_slot_ref_t slot = lxp_slot_ref(sidx, generation);
	if (lxp_slot_memory_policy(slot, &policy) != LXP_OK ||
	    lxp_memory_policy_validate(&policy) != LXP_OK || policy.address_space.index != ridx ||
	    policy.device_count != 0)
		return -1;
	struct zephyr_lxp_region *state = &g_regions[ridx];
	if (state->policy_valid &&
	    lxp_memory_policy_address_space_matches_key(&policy, &state->policy)) {
		g_slots[sidx].policy = lxp_memory_policy_make_key(&policy);
		g_slots[sidx].policy_valid = 1u;
		g_slots[sidx].live_validated = 0u;
		return 0;
	}
	uint8_t *region = prog_regions[ridx];
	size_t dyn_size = 0;
	uint8_t *dyn_pool = lxp_cortex_m_port_dyn_pool(ridx, &dyn_size);
	if (state->initialized) {
		k_mem_domain_remove_partition(&g_domains[ridx], &state->program);
		k_mem_domain_remove_partition(&g_domains[ridx], &state->dynamic);
		if (state->executable.size != 0u)
			k_mem_domain_remove_partition(&g_domains[ridx], &state->executable);
	}
	/* XIP programs use the full program region as RW+XN. Copied-text programs
	 * use two disjoint halves: lower RO+X text and upper RW+XN load state,
	 * descriptors, and Linux stack. */
	state->program.start = (uintptr_t)region;
	state->program.size = LXP_PROG_REGION_SIZE;
	state->program.attr = K_MEM_PARTITION_P_RW_U_RW;
	state->dynamic.start = (uintptr_t)dyn_pool;
	state->dynamic.size = dyn_size;
	state->dynamic.attr = K_MEM_PARTITION_P_RW_U_RW;
	memset(&state->executable, 0, sizeof(state->executable));
	if (policy.copied_text_executable) {
		if (policy.copied_text_base != (uintptr_t)region ||
		    policy.copied_text_size != LXP_PROG_REGION_SIZE / 2u)
			return -1;
		state->executable.start = policy.copied_text_base;
		state->executable.size = policy.copied_text_size;
		state->executable.attr = K_MEM_PARTITION_P_RX_U_RX;
		state->program.start += policy.copied_text_size;
		state->program.size -= policy.copied_text_size;
	}
	if (!state->initialized) {
		if (!PORT_CONFIG.rootfs_partition_enabled) {
			/* The guest starts in a privileged shim and drops directly into the
		 * personality trampoline, so no Zephyr libc/TLS code executes in
		 * user mode. All three available partitions therefore belong to the
		 * guest: program RW+XN, dynamic RW+XN, copied text RO+X. */
			if (k_mem_domain_init(&g_domains[ridx], 0, NULL) != 0)
				return -1;
		} else {
			/* A consumer-loaded rootfs needs one shared RX partition. Zephyr libc
			 * and malloc remain absent for the same direct-entry reason. */
			struct k_mem_partition *base[] = {&g_rootfs_partition};
			if (k_mem_domain_init(&g_domains[ridx], ARRAY_SIZE(base), base) != 0)
				return -1;
		}
		state->initialized = 1;
	}
	k_mem_partition_attr_t expected_rw = K_MEM_PARTITION_P_RW_U_RW;
	if (state->program.start != (uintptr_t)prog_regions[ridx] + policy.copied_text_size ||
	    state->program.size != LXP_PROG_REGION_SIZE - policy.copied_text_size ||
	    memcmp(&state->program.attr, &expected_rw, sizeof(expected_rw)) != 0 ||
	    state->dynamic.start != (uintptr_t)dyn_pool || state->dynamic.size != dyn_size ||
	    memcmp(&state->dynamic.attr, &expected_rw, sizeof(expected_rw)) != 0)
		return -1;
	if (k_mem_domain_add_partition(&g_domains[ridx], &state->program) != 0)
		return -1;
	if (k_mem_domain_add_partition(&g_domains[ridx], &state->dynamic) != 0) {
		k_mem_domain_remove_partition(&g_domains[ridx], &state->program);
		return -1;
	}
	if (state->executable.size != 0u &&
	    k_mem_domain_add_partition(&g_domains[ridx], &state->executable) != 0) {
		k_mem_domain_remove_partition(&g_domains[ridx], &state->dynamic);
		k_mem_domain_remove_partition(&g_domains[ridx], &state->program);
		return -1;
	}
	state->policy = lxp_memory_policy_make_key(&policy);
	state->policy_valid = 1u;
	for (int i = 0; i < LXP_NSLOT; i++)
		if (g_slots[i].policy_valid && g_slots[i].policy.address_space.index == ridx)
			g_slots[i].live_validated = 0u;
	g_slots[sidx].policy = lxp_memory_policy_make_key(&policy);
	g_slots[sidx].policy_valid = 1u;
	g_slots[sidx].live_validated = 0u;
	return 0;
}

static int zephyr_bind_prepared_domain(int sidx, uint32_t generation, int ridx)
{
	lxp_memory_policy_t policy;
	lxp_slot_ref_t slot = lxp_slot_ref(sidx, generation);
	if (lxp_slot_memory_policy(slot, &policy) != LXP_OK ||
	    lxp_memory_policy_validate(&policy) != LXP_OK || policy.address_space.index != ridx ||
	    policy.device_count != 0 || !g_regions[ridx].policy_valid ||
	    !lxp_memory_policy_address_space_matches_key(&policy, &g_regions[ridx].policy))
		return -1;
	g_slots[sidx].policy = lxp_memory_policy_make_key(&policy);
	g_slots[sidx].policy_valid = 1u;
	g_slots[sidx].live_validated = 0u;
	return 0;
}

static int zephyr_validate_active_profile(int sidx)
{
	if (sidx < 0 || sidx >= LXP_NSLOT || !g_slots[sidx].policy_valid)
		return 0;
	lxp_slot_ref_t slot = task_slot_ref(sidx);
	const lxp_memory_policy_key_t *key = &g_slots[sidx].policy;
	if (!lxp_slot_ref_equal(key->slot, slot) || key->address_space.index < 0 ||
	    key->address_space.index >= LXP_NREG)
		return 0;
	if (g_slots[sidx].live_validated)
		return 1;

	int ridx = key->address_space.index;
	const struct zephyr_lxp_region *state = &g_regions[ridx];
	if (!state->policy_valid || !lxp_memory_policy_key_same_view(key, &state->policy))
		return 0;
	uintptr_t expected_program_base = (uintptr_t)prog_regions[ridx];
	size_t expected_program_size = LXP_PROG_REGION_SIZE;
	size_t dyn_size = 0;
	uint8_t *dyn_pool = lxp_cortex_m_port_dyn_pool(ridx, &dyn_size);
	if (key->copied_text_executable) {
		expected_program_base += key->copied_text_size;
		expected_program_size -= key->copied_text_size;
	}
	k_mem_partition_attr_t expected_rw = K_MEM_PARTITION_P_RW_U_RW;
	if (state->program.start != expected_program_base ||
	    state->program.size != expected_program_size ||
	    memcmp(&state->program.attr, &expected_rw, sizeof(expected_rw)) != 0 ||
	    state->dynamic.start != (uintptr_t)dyn_pool || state->dynamic.size != dyn_size ||
	    memcmp(&state->dynamic.attr, &expected_rw, sizeof(expected_rw)) != 0 ||
	    (key->copied_text_executable && (state->executable.start != key->copied_text_base ||
					     state->executable.size != key->copied_text_size)))
		return 0;

#if defined(CONFIG_MPU_REQUIRES_POWER_OF_TWO_ALIGNMENT)
	struct lxp_cortex_m_mpu_snapshot snapshot;
	if (lxp_cortex_m_mpu_snapshot_read(&snapshot) != 0 ||
	    (snapshot.ctrl & (LXP_CORTEX_M_MPU_CTRL_ENABLE | LXP_CORTEX_M_MPU_CTRL_PRIVDEFENA)) !=
		    (LXP_CORTEX_M_MPU_CTRL_ENABLE | LXP_CORTEX_M_MPU_CTRL_PRIVDEFENA))
		return 0;
	const struct lxp_cortex_m_mpu_expectation program = {
		.base = state->program.start,
		.size = state->program.size,
		.texscb = PORT_CONFIG.common.guest_memory_texscb,
		.access = 3u,
		.execute_never = 1u,
	};
	const struct lxp_cortex_m_mpu_expectation dynamic = {
		.base = state->dynamic.start,
		.size = state->dynamic.size,
		.texscb = PORT_CONFIG.common.guest_memory_texscb,
		.access = 3u,
		.execute_never = 1u,
	};
	if (!lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &program) ||
	    !lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &dynamic))
		return 0;
	if (key->copied_text_executable) {
		const struct lxp_cortex_m_mpu_expectation executable = {
			.base = state->executable.start,
			.size = state->executable.size,
			.texscb = PORT_CONFIG.common.guest_memory_texscb,
			.access = 6u,
			.execute_never = 0u,
		};
		if (!lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &executable))
			return 0;
	}
#endif
	g_slots[sidx].live_validated = 1u;
	return 1;
}

/* ---- the vtable: Zephyr task spawn ----------------------------------------- */
static int zephyr_random_fill(void *buf, size_t len)
{
	return PORT_CONFIG.random_fill ? PORT_CONFIG.random_fill(buf, len) : LXP_ERR_NOT_SUPPORTED;
}


static int zephyr_spawn_launch(lxp_slot_ref_t slot, int ridx, const lxp_guest_launch_t *launch)
{
	int sidx = slot.index;
	uint32_t generation = slot.generation;
	if (sidx < 0 || sidx >= LXP_NSLOT || generation == 0 || !launch || g_slots[sidx].tid)
		return -1;
	if (setup_domain(sidx, generation, ridx) != 0) {
		printk("[lxp] zephyr domain setup failed slot=%d region=%d\n", sidx, ridx);
		return -1;
	}
	/* Reuse the complete-context trampoline for every image. The core owns
	 * FDPIC register semantics; this seam only translates the launch record
	 * into Zephyr's native task entry. */
	struct lxp_resume_ctx *resume = zephyr_guest_resume_slot(launch->r[13]);
	lxp_resume_ctx_from_launch(resume, launch);
	g_slots[sidx].tid = k_thread_create(&g_thread_storage[sidx], g_tramp_stacks[sidx],
					    K_THREAD_STACK_SIZEOF(g_tramp_stacks[sidx]),
					    resume_tramp, (void *)(uintptr_t)launch->r[0], resume,
					    NULL, PORT_CONFIG.guest_priority, K_USER, K_FOREVER);
	zephyr_guest_patch_initial_frame(g_slots[sidx].tid);
	{ /* Diagnostic task name; CPU attribution uses the native thread identity. */
		char nm[6];
		lxp_slot_name(nm, sidx);
		k_thread_name_set(g_slots[sidx].tid, nm);
	}
	if (k_mem_domain_add_thread(&g_domains[ridx], g_slots[sidx].tid) != 0) {
		printk("[lxp] zephyr domain bind failed slot=%d region=%d\n", sidx, ridx);
		k_thread_abort(g_slots[sidx].tid);
		g_slots[sidx].tid = NULL;
		return -1;
	}
	g_slots[sidx].generation = generation;
	g_slots[sidx].turn_ms = 0;
	g_slots[sidx].queue_seq = ++g_queue_seq;
	k_thread_start(g_slots[sidx].tid);
	return 0;
}

static int zephyr_spawn_resume(lxp_slot_ref_t slot, int ridx, lxp_spawn_resume_mode_t mode,
			       const struct lxp_resume_ctx *ctx, long r0val)
{
	int sidx = slot.index;
	uint32_t generation = slot.generation;
	if (sidx < 0 || sidx >= LXP_NSLOT || generation == 0)
		return -1;
	if (mode == LXP_SPAWN_RESUME_PARKED) {
		if (!g_slots[sidx].tid || g_slots[sidx].generation != generation)
			return -1;
		lxp_memory_policy_t policy;
		if (!g_slots[sidx].policy_valid ||
		    lxp_slot_memory_policy(task_slot_ref(sidx), &policy) != LXP_OK ||
		    !lxp_memory_policy_matches_key(&policy, &g_slots[sidx].policy))
			return -1;
		/* PendSV saved the svc frame that lxp_park_frame redirected to the naked
		 * the park entry. Reuse that exact native frame: deriving a new PSP
		 * from the Linux SP loses Zephyr's exception-alignment/lazy-FP
		 * invariants, while resuming through another user exception can try
	 * to preserve stale privileged lazy-FP state under the guest MPU. */
		struct k_thread *thread = &g_thread_storage[sidx];
		struct arch_esf *esf = (struct arch_esf *)(uintptr_t)thread->callee_saved.psp;
		esf->basic.r0 = (uint32_t)r0val;
		esf->basic.r1 = ctx->r1;
		esf->basic.r2 = ctx->r2;
		esf->basic.r3 = ctx->r3;
		esf->basic.r12 = ctx->r12;
		esf->basic.r14 = ctx->lr;
		esf->basic.r15 = ctx->pc & ~1u;
		esf->basic.xpsr = ctx->xpsr | (1u << 24);
		thread->callee_saved.v1 = ctx->r4_11[0];
		thread->callee_saved.v2 = ctx->r4_11[1];
		thread->callee_saved.v3 = ctx->r4_11[2];
		thread->callee_saved.v4 = ctx->r4_11[3];
		thread->callee_saved.v5 = ctx->r4_11[4];
		thread->callee_saved.v6 = ctx->r4_11[5];
		thread->callee_saved.v7 = ctx->r4_11[6];
		thread->callee_saved.v8 = ctx->r4_11[7];
#if LXP_ENABLE_FPU_CONTEXT
		if ((thread->arch.mode_exc_return & (1u << 4)) == 0) {
			for (int i = 0; i < 16; i++)
				esf->fpu.s[i] = ctx->fp.s[i];
			esf->fpu.fpscr = ctx->fp.fpscr;
			memcpy(&thread->arch.preempt_float, &ctx->fp.s[16],
			       sizeof(thread->arch.preempt_float));
		}
#endif
		g_slots[sidx].live_validated = 0u;
		unsigned int key = irq_lock();
		k_thread_resume(g_slots[sidx].tid);
		g_slots[sidx].queue_seq = ++g_queue_seq;
		zephyr_guest_take_turn(sidx);
		irq_unlock(key);
		return 0;
	}
	if (mode != LXP_SPAWN_RESUME_START || g_slots[sidx].tid)
		return -1;
	if (zephyr_bind_prepared_domain(sidx, generation, ridx) != 0)
		return -1;
	/* Stash the resume ctx in the program's OWN user-RW region below the
	 * architecture exception-frame headroom, so resume_tramp can read it
	 * without another MPU partition. AN521 already uses stack plus four domain
	 * partitions; STM32F746 uses stack plus three. A separate shared partition
	 * would exceed the AN521 dynamic-region budget and drop executable kernel
	 * text. */
	struct lxp_resume_ctx *resume = zephyr_guest_resume_slot(ctx->sp);
	*resume = *ctx;
	g_slots[sidx].tid = k_thread_create(&g_thread_storage[sidx], g_tramp_stacks[sidx],
					    K_THREAD_STACK_SIZEOF(g_tramp_stacks[sidx]),
					    resume_tramp, (void *)r0val, resume, NULL,
					    PORT_CONFIG.guest_priority, K_USER, K_FOREVER);
	zephyr_guest_patch_initial_frame(g_slots[sidx].tid);
	{ /* Diagnostic task name; CPU attribution uses the native thread identity. */
		char nm[6];
		lxp_slot_name(nm, sidx);
		k_thread_name_set(g_slots[sidx].tid, nm);
	}
	if (k_mem_domain_add_thread(&g_domains[ridx], g_slots[sidx].tid) != 0) {
		k_thread_abort(g_slots[sidx].tid);
		g_slots[sidx].tid = NULL;
		return -1;
	}
	g_slots[sidx].generation = generation;
	g_slots[sidx].turn_ms = 0;
	g_slots[sidx].queue_seq = ++g_queue_seq;
	k_thread_start(g_slots[sidx].tid);
	return 0;
}

/* Coordinator critical section: irq_lock masks SVCall (the program svc is an
 * exception, so k_sched_lock would NOT exclude it). Held only for the brief
 * proc-table flag snapshot — never across abort/spawn (which may yield). */
#if LXP_ENABLE_RT_METRICS
static uint32_t g_crit_start_cycles;
#endif
static lxp_critical_token_t zephyr_crit_enter(void)
{
	unsigned int key = irq_lock();
#if LXP_ENABLE_RT_METRICS
	g_crit_start_cycles = k_cycle_get_32();
#endif
	return (lxp_critical_token_t)key;
}
static void zephyr_crit_exit(lxp_critical_token_t token)
{
#if LXP_ENABLE_RT_METRICS
	uint32_t elapsed = k_cycle_get_32() - g_crit_start_cycles;
#endif
	irq_unlock((unsigned int)token);
#if LXP_ENABLE_RT_METRICS
	/* Keep the measurement update outside the interval being measured. */
	critical_metrics_record(elapsed);
#endif
}

/* Event wakeup: the dispatch (fault/exception context) gives this when a program parks; the
 * coordinator takes it instead of busy-polling. ISR-safe k_sem_give. */
K_SEM_DEFINE(g_lxp_ev, 0, 1);
static void zephyr_event_post(void)
{
	k_sem_give(&g_lxp_ev);
	/* The give readies the higher-priority coordinator, but a program svc reaches us via the
	 * kernel-oops path (svc.S .L_oops returns with `pop {r0,pc}`, bypassing z_arm_int_exit),
	 * so nothing pends PendSV — the just-parked K_USER program keeps busy-spinning in
	 * the park entry until its timeslice expires (~tens of ms), which is the entire cause
	 * of the multi-ms pipe/spawn latency. Pend PendSV ourselves so the coordinator is switched
	 * in on exception return, exactly as z_arm_exc_exit would for a real ISR. A rare no-op
	 * self-switch (nothing higher became ready) is harmless. In thread context (the
	 * coordinator's own cross-kill post) k_sem_give already reschedules, so skip. */
	if (k_is_in_isr()) {
		/* Writing the whole word is the documented idiom: the other writable ICSR
		 * bits are write-1-to-act, so the zeros are no-ops. Zephyr's own
		 * z_arm_exc_exit does `SCB->ICSR = SCB_ICSR_PENDSVSET_Msk`. */
		LXP_CORTEX_M_SCB_ICSR = LXP_CORTEX_M_SCB_ICSR_PENDSVSET;
	}
}
static void zephyr_event_wait(unsigned ms)
{
	k_sem_take(&g_lxp_ev, K_MSEC(ms));
}

/* Host-SRAM, non-static post-mortem record. Fault context only copies registers;
 * formatting remains in the coordinator's bounded on_guest_exit callback. */
volatile lxp_zephyr_fault_diag_t g_lxp_zephyr_fault_diag[LXP_NSLOT];
static uint32_t g_guest_fault_dump_consumed;

static bool guest_fault_reason(unsigned vector, unsigned reason)
{
	if (vector == LXP_SVCALL)
		return reason == K_ERR_KERNEL_OOPS || reason == K_ERR_STACK_CHK_FAIL;
	if (reason == K_ERR_STACK_CHK_FAIL)
		return true;

	/* HardFault can carry an escalated configurable fault or SVC. */
	bool hard = vector == LXP_HARDFAULT;
	if (reason == K_ERR_KERNEL_OOPS)
		return hard;
	if (reason >= K_ERR_ARM_MEM_GENERIC && reason <= K_ERR_ARM_MEM_FP_LAZY_STATE_PRESERVATION)
		return hard || vector == LXP_MEMMANAGE;
	if (reason >= K_ERR_ARM_BUS_GENERIC && reason <= K_ERR_ARM_BUS_FP_LAZY_STATE_PRESERVATION)
		return hard || vector == LXP_BUSFAULT;
	if (reason >= K_ERR_ARM_USAGE_GENERIC && reason <= K_ERR_ARM_USAGE_UNDEFINED_INSTRUCTION)
		return hard || vector == LXP_USAGEFAULT;
	return IS_ENABLED(CONFIG_ARM_SECURE_FIRMWARE) && (hard || vector == LXP_SECUREFAULT) &&
	       reason >= K_ERR_ARM_SECURE_GENERIC && reason <= K_ERR_ARM_SECURE_LAZY_STATE_ERROR;
}

/* Zephyr has cleared CFSR. The reason identifies an unreliable stacked PC/LR. */
static bool fault_has_registers(unsigned reason)
{
	return reason != K_ERR_ARM_MEM_STACKING && reason != K_ERR_ARM_MEM_UNSTACKING &&
	       reason != K_ERR_ARM_MEM_FP_LAZY_STATE_PRESERVATION &&
	       reason != K_ERR_ARM_BUS_STACKING && reason != K_ERR_ARM_BUS_UNSTACKING &&
	       reason != K_ERR_ARM_BUS_FP_LAZY_STATE_PRESERVATION &&
	       reason != K_ERR_ARM_USAGE_STACK_OVERFLOW &&
	       reason != K_ERR_ARM_SECURE_LAZY_STATE_PRESERVATION &&
	       reason != K_ERR_ARM_SECURE_LAZY_STATE_ERROR && reason != K_ERR_STACK_CHK_FAIL;
}

/* A guest can be current during privileged startup or inside an ISR. Return
 * for Zephyr to abort just that thread only on a proven user-mode fault. */
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	uint32_t icsr = LXP_CORTEX_M_SCB_ICSR;
	int sidx = guest_fault_slot(icsr);
	uint32_t suppressed = g_guest_fault_dump_lines - g_guest_fault_dump_consumed;
	uint32_t exc_return = esf ? esf->extra_info.exc_return : 0;
	bool registers = esf && fault_has_registers(reason);
	if (sidx < 0 || !esf || !lxp_zephyr_guest_frame(exc_return, esf->basic.xpsr) ||
	    !guest_fault_reason(icsr & SCB_ICSR_VECTACTIVE_Msk, reason)) {
		if (suppressed)
			printk("fatal reason=%u pc=%08x exc_return=%08x icsr=%08x cfsr=%08x "
			       "hfsr=%08x suppressed=%u\n",
			       reason, registers ? esf->basic.pc : 0u, exc_return, icsr,
			       LXP_CORTEX_M_SCB_CFSR, LXP_CORTEX_M_SCB_HFSR, suppressed);
		k_fatal_halt(reason);
		return;
	}

	volatile lxp_zephyr_fault_diag_t *diag = &g_lxp_zephyr_fault_diag[sidx];
	diag->count++;
	diag->reason = reason;
	diag->cfsr = LXP_CORTEX_M_SCB_CFSR & 0x03ffffffu;
	diag->hfsr = LXP_CORTEX_M_SCB_HFSR;
	diag->mmfar = LXP_CORTEX_M_SCB_MMFAR;
	diag->bfar = LXP_CORTEX_M_SCB_BFAR;
	diag->pc = registers ? esf->basic.pc : 0u;
	diag->suppressed_dump_lines = suppressed;
	g_guest_fault_dump_consumed = g_guest_fault_dump_lines;

	lxp_guest_fault_t fault = {
		.detail = diag->cfsr ? diag->cfsr : reason,
		/* Zephyr cleared CFSR. Use the reason to select the fault address. */
		.address = reason == K_ERR_ARM_MEM_DATA_ACCESS	      ? diag->mmfar
			   : reason == K_ERR_ARM_BUS_PRECISE_DATA_BUS ? diag->bfar
								      : 0u,
	};
	if (registers) {
		fault.pc = esf->basic.pc;
		fault.lr = esf->basic.lr;
	}
	(void)lxp_slot_report_memory_fault(task_slot_ref(sidx), &fault);
}

static int zephyr_abort_slot(lxp_slot_ref_t slot)
{
	int sidx = slot.index;
	uint32_t generation = slot.generation;
	if (sidx < 0 || sidx >= LXP_NSLOT)
		return -1;
	if (g_slots[sidx].tid && g_slots[sidx].generation != generation)
		return -1;
	if (g_slots[sidx].tid)
		k_thread_abort(g_slots[sidx].tid);
	g_slots[sidx].tid = NULL;
	g_slots[sidx].generation = 0;
	g_slots[sidx].policy_valid = 0;
	g_slots[sidx].live_validated = 0;
	return 0;
}

FUNC_NORETURN void __real_arch_syscall_oops(void *ssf);

/* Native syscall validation runs in privileged Thread mode on PSP. Only
 * this explicit rejection path can attribute its synthetic oops to a guest. */
FUNC_NORETURN void __wrap_arch_syscall_oops(void *ssf)
{
	if (!k_can_yield())
		__real_arch_syscall_oops(ssf);

	unsigned int key = irq_lock();
	k_tid_t thread = _current;
	int sidx = lxp_trap_active() ? current_slot() : -1;
	if (sidx < 0 ||
	    !lxp_zephyr_syscall_frame(__get_CONTROL(), thread->arch.priv_stack_end, (uintptr_t)ssf,
				      (uintptr_t)thread->syscall_frame)) {
		irq_unlock(key);
		__real_arch_syscall_oops(ssf);
	}

	/* Publish before the coordinator can wake and retire this slot. */
	volatile lxp_zephyr_fault_diag_t *diag = &g_lxp_zephyr_fault_diag[sidx];
	*diag = (lxp_zephyr_fault_diag_t){.count = diag->count + 1, .reason = K_ERR_KERNEL_OOPS};
	lxp_guest_fault_t fault = {.detail = K_ERR_KERNEL_OOPS};
	int rc = lxp_slot_report_memory_fault(task_slot_ref(sidx), &fault);
	irq_unlock(key);
	if (rc == LXP_OK)
		k_thread_abort(thread);
	k_fatal_halt(K_ERR_KERNEL_OOPS);
}

static int zephyr_park_slot(lxp_slot_ref_t slot)
{
	int sidx = slot.index;
	uint32_t generation = slot.generation;
	if (sidx < 0 || sidx >= LXP_NSLOT || !lxp_slot_ref_is_runnable(task_slot_ref(sidx)) ||
	    !g_slots[sidx].tid || g_slots[sidx].generation != generation)
		return -1;
	k_thread_suspend(g_slots[sidx].tid);
	return 0;
}

static int32_t slot_for_thread(uintptr_t identity)
{
	for (int s = 0; s < LXP_NSLOT; s++)
		if (identity == (uintptr_t)g_slots[s].tid)
			return s;
	return LXP_THREAD_SLOT_NONE;
}

static int lxp_seam_thread_list(struct lxp_thread_info *out, size_t max_count, size_t *actual_count)
{
	return PORT_CONFIG.common.thread_list
		       ? PORT_CONFIG.common.thread_list(out, max_count, actual_count,
							slot_for_thread)
		       : LXP_ERR_NOT_SUPPORTED;
}

static int zephyr_port_config_valid(void)
{
	const uintptr_t programs = (uintptr_t)PORT_CONFIG.common.program_regions;
	const uintptr_t pools = (uintptr_t)PORT_CONFIG.common.dynamic_pools;
	const size_t program_bytes = (size_t)LXP_NREG * LXP_PROG_REGION_SIZE;
	if (!lxp_cortex_m_port_config_valid() || PORT_CONFIG.guest_quantum_ms == 0u ||
	    PORT_CONFIG.quantum_priority >= PORT_CONFIG.guest_priority ||
	    PORT_CONFIG.guest_priority >= CONFIG_NUM_PREEMPT_PRIORITIES ||
	    PORT_CONFIG.quantum_priority >= CONFIG_NUM_PREEMPT_PRIORITIES ||
	    !PORT_CONFIG.common.thread_list || !PORT_CONFIG.random_fill ||
	    (PORT_CONFIG.rootfs_partition_enabled &&
	     (lxp_range_overlaps(PORT_CONFIG.rootfs_base, PORT_CONFIG.rootfs_size, programs,
				 program_bytes) ||
	      lxp_range_overlaps(PORT_CONFIG.rootfs_base, PORT_CONFIG.rootfs_size, pools,
				 lxp_cortex_m_pool_bytes(&PORT_CONFIG.common)))))
		return 0;
#if defined(CONFIG_MPU_REQUIRES_POWER_OF_TWO_ALIGNMENT)
	if ((programs & (LXP_PROG_REGION_SIZE - 1u)) != 0u ||
	    (pools & (LXP_DYN_POOL_SIZE - 1u)) != 0u ||
	    (PORT_CONFIG.rootfs_partition_enabled &&
	     ((PORT_CONFIG.rootfs_size & (PORT_CONFIG.rootfs_size - 1u)) != 0u ||
	      (PORT_CONFIG.rootfs_base & (PORT_CONFIG.rootfs_size - 1u)) != 0u)))
		return 0;
#else
	if ((programs & 31u) != 0u || (pools & 31u) != 0u)
		return 0;
#endif
	return !PORT_CONFIG.rootfs_partition_enabled ||
	       (PORT_CONFIG.rootfs_base != 0u && PORT_CONFIG.rootfs_size >= 32u &&
		(PORT_CONFIG.rootfs_base & 31u) == 0u && (PORT_CONFIG.rootfs_size & 31u) == 0u);
}

static int zephyr_prepare(void)
{
	if (!zephyr_port_config_valid())
		return LXP_ERR_INVALID_PARAM;
	int rc = lxp_cortex_m_port_cache_prepare();
	if (rc != LXP_OK)
		return rc;
	rc = lxp_cortex_m_port_host_prepare();
	if (rc != LXP_OK)
		return rc;
	if (PORT_CONFIG.rootfs_partition_enabled) {
		g_rootfs_partition.start = PORT_CONFIG.rootfs_base;
		g_rootfs_partition.size = PORT_CONFIG.rootfs_size;
		g_rootfs_partition.attr = K_MEM_PARTITION_P_RX_U_RX;
	}
	for (int r = 0; r < LXP_NREG; r++)
		g_regions[r].policy_valid = 0;
	for (int s = 0; s < LXP_NSLOT; s++)
		g_slots[s].policy_valid = 0;
	g_guest_quantum_target = -1;
	g_guest_quantum_generation = 0u;
	g_guest_quantum_stop = 0u;
	k_sem_reset(&g_guest_quantum_sem);
	g_guest_quantum_tid = k_thread_create(&g_guest_quantum_thread, g_guest_quantum_stack,
					      K_KERNEL_STACK_SIZEOF(g_guest_quantum_stack),
					      zephyr_guest_quantum_worker, NULL, NULL, NULL,
					      PORT_CONFIG.quantum_priority, 0, K_NO_WAIT);
	k_thread_name_set(g_guest_quantum_tid, "lxp-q");
	k_timer_init(&g_guest_quantum_timer, zephyr_guest_quantum_tick, NULL);
	k_timer_start(&g_guest_quantum_timer, K_MSEC(1), K_MSEC(1));
	g_guest_quantum_timer_started = 1u;
	return LXP_OK;
}

static void zephyr_teardown(void)
{
	if (g_guest_quantum_timer_started) {
		k_timer_stop(&g_guest_quantum_timer);
		g_guest_quantum_timer_started = 0u;
	}
	if (g_guest_quantum_tid) {
		g_guest_quantum_stop = 1u;
		k_sem_give(&g_guest_quantum_sem);
		(void)k_thread_join(g_guest_quantum_tid, K_FOREVER);
		g_guest_quantum_tid = NULL;
	}
	g_guest_quantum_target = -1;
}


const lxp_cortex_m_port_common_t *const g_lxp_cortex_m_port_common = &PORT_CONFIG.common;

const lxp_os_ops_t g_lxp_host_engine = {
	.core =
		{
			.prepare = zephyr_prepare,
			.teardown = zephyr_teardown,
			.crit_enter = zephyr_crit_enter,
			.crit_exit = zephyr_crit_exit,
			.event_post = zephyr_event_post,
			.event_wait = zephyr_event_wait,
		},
	.task =
		{
			.spawn_launch = zephyr_spawn_launch,
			.spawn_resume = zephyr_spawn_resume,
			.abort_slot = zephyr_abort_slot,
			.park_entry = zephyr_park_entry,
			.park_prepare = zephyr_park_prepare,
			.park_slot = zephyr_park_slot,
		},
	.memory =
		{
			.region = lxp_cortex_m_port_region,
			.dyn_pool = lxp_cortex_m_port_dyn_pool,
			.exec_capture = lxp_cortex_m_port_exec_capture,
#if LXP_ENABLE_NETFS_EXEC
			.exec_stage = lxp_cortex_m_port_exec_stage,
#endif
			.publish_executable = lxp_cortex_m_port_publish_executable,
			.cpu_memory_contract = &PORT_CONFIG.common.cpu_memory_contract,
			.validate_memory_contract = lxp_cortex_m_port_validate_memory_contract,
		},
	.services =
		{
			.time_us = lxp_cortex_m_port_time_us,
			.time_ns = lxp_cortex_m_port_time_ns,
			.thread_list = lxp_seam_thread_list,
			.mem_stats = lxp_cortex_m_port_mem_stats,
			.system_version = lxp_cortex_m_port_system_version,
			.random_fill = zephyr_random_fill,
		},
};

/* The public lxp_run() now lives in the module (src/lxp_run.c). */
