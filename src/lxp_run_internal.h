/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Private coordinator internals shared between the run loop (src/lxp_run.c) and the
 * signal-delivery TU (src/lxp_signal.c): a couple of coordinator primitives + the
 * per-slot signal-save state. NOT part of the public include/ API.
 */
#ifndef LXP_RUN_INTERNAL_H
#define LXP_RUN_INTERNAL_H

#include <stdint.h>

#include "lxp/lxp_seam.h" /* struct lxp_frame, LXP_NSLOT */
#include "proc/lxp_proc.h" /* lxp_proc_t, LXP_SIG_* */
#include "signal/lxp_signal_policy.h"

/* ARM siginfo_t followed by ucontext_t, one guest record per nesting level. */
#define LXP_SIG_SNAPSHOT_SIZE (128u + 624u)

/* Context saved at signal delivery and restored at rt_sigreturn. */
struct sig_save_s {
	/* r7 too: the sa_restorer stub loads rt_sigreturn's number into it. */
	uint32_t r0, r1, r2, r3, r7, r9, r12, lr, pc, xpsr;
	uint32_t sp;	     /* the interrupted SP, which is also the handler's entry SP */
	uint64_t saved_mask; /* mask restored when this specific handler returns */
#if LXP_ENABLE_FPU_CONTEXT
	/* A signal handler may freely use VFP registers. Preserve the interrupted
	 * state separately so rt_sigreturn can restore it exactly. */
	struct lxp_fp_context fp;
#endif
};

/* Each guest slot owns a bounded LIFO. A process may have several slots through
 * clone(), and each thread can receive a different signal while a handler is
 * active. Keeping the stack in host memory prevents guest stack corruption from
 * altering a future rt_sigreturn. */
struct sig_save_stack_s {
	struct sig_save_s frame[LXP_SIGNAL_NEST_MAX];
	uint8_t depth;
};
extern struct sig_save_stack_s g_lxp_sig_save[LXP_NSLOT];

enum lxp_signal_action {
	LXP_SIGNAL_INVALID,
	LXP_SIGNAL_IGNORE,
	LXP_SIGNAL_STOP,
	LXP_SIGNAL_TERMINATE,
	LXP_SIGNAL_HANDLER,
};

struct lxp_signal_delivery {
	uintptr_t entry;
	uintptr_t restorer;
	uint32_t got;
	struct sig_save_s *save;
};

/* ---- coordinator primitives (lxp_run.c) ------------------------------------ */
int lxp_slot_of(const lxp_proc_t *p); /* slot index of proc in the private runtime table */
void lxp_park_frame(struct lxp_frame *f,
		lxp_proc_t *proc); /* park + publish this slot to the coordinator */

/* ---- signal delivery (lxp_signal.c) ---------------------------------------- */
int lxp_resolve_handler(const lxp_proc_t *proc, int sig, uintptr_t *entry, uint32_t *got,
		    uintptr_t *restorer);
struct sig_save_s *lxp_sig_save_push(lxp_proc_t *proc, int sig, uint32_t sp);
enum lxp_signal_action lxp_signal_prepare(lxp_proc_t *proc, int sig, uint32_t sp,
					  struct lxp_signal_delivery *delivery);
int lxp_sig_snapshot(lxp_proc_t *proc, int sig, const struct sig_save_s *sv,
		     const uint32_t r4_11[8], uint32_t *r1, uint32_t *r2);
enum lxp_signal_action lxp_deliver_signal(struct lxp_frame *f, lxp_proc_t *proc, int sig, long ret);
/* 1 if the default stop @p sig is dropped: @p proc's group is orphaned (lxp_signal_route.c). */
int lxp_stop_discarded(const lxp_proc_t *proc, int sig);
/* True only when the interrupted frame is live again. */
int lxp_sig_restore(struct lxp_frame *f, lxp_proc_t *proc);

#endif /* LXP_RUN_INTERNAL_H */
