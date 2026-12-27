/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Signal delivery over the uniform svc frame: resolve an FDPIC handler descriptor,
 * push a handler frame (saving the interrupted context per slot), and restore it at
 * rt_sigreturn. Driven by the run loop's dispatch + event loop (lxp_run.c) via the
 * coordinator primitives in lxp_run_internal.h; lxp_deliver_signal_parked (the parked-proc
 * variant, which resumes via the engine) stays with the coordinator. Which signal is
 * delivered, and what its disposition means, is policy (signal/lxp_signal_policy.c).
 */
#include <string.h>

#include "lxp_internal.h"
#include "lxp_run_internal.h"
#include "signal/lxp_signal_policy.h"

#include "lxp_guest.h"
#include "proc/lxp_proc.h"
#include "lxp/lxp_seam.h"

/* ---- signal delivery (over the uniform frame) ------------------------------ */
/* Resolve a handler + restorer for delivery. FDPIC: sa_handler/sa_restorer are function DESCRIPTORS
 * {entry, GOT} — deref, since the handler may live in a different module (e.g. libpthread) than the
 * interrupted code and needs its own r9=GOT. Non-FDPIC (e.g. the posix host test): raw entries, no
 * GOT change. */
int lxp_resolve_handler(const lxp_proc_t *proc, int sig, uintptr_t *entry, uint32_t *got,
		    uintptr_t *restorer)
{
	uintptr_t h = lxp_sig_handler_get(proc, sig);
	uintptr_t r = lxp_sig_restorer_get(proc, sig);
	if (proc->is_fdpic) {
		uint32_t descriptor[2];
		uint32_t restore_entry;
		if (lxp_copy_from_guest(proc, descriptor, h, sizeof(descriptor)) != 0 ||
		    lxp_guest_get_u32(proc, r, &restore_entry) != 0)
			return -LXP_EFAULT;
		*entry = descriptor[0];
		*got = descriptor[1];
		*restorer = restore_entry;
	} else {
		*entry = h;
		*got = 0;
		*restorer = r;
	}
	return 0;
}

/* Reserve the next host-owned signal frame and install the handler mask. For a
 * signal that interrupts a masked wait, the frame must restore the mask from
 * before the wait. Consume that association here so a nested signal restores
 * only its own entry mask. */
struct sig_save_s *lxp_sig_save_push(lxp_proc_t *proc, int sig, uint32_t sp)
{
	int slot = lxp_slot_of(proc);
	if (slot < 0 || slot >= LXP_NSLOT)
		return NULL;
	struct sig_save_stack_s *stack = &g_lxp_sig_save[slot];
	/* A handler left by longjmp never reaches rt_sigreturn. It ran below the SP
	 * it interrupted, so a signal taken at or above that SP finds its frame dead. */
	while (stack->depth && stack->frame[stack->depth - 1u].sp <= sp)
		stack->depth--;
	if (stack->depth >= LXP_SIGNAL_NEST_MAX)
		return NULL;

	struct sig_save_s *sv = &stack->frame[stack->depth++];
	sv->sp = sp;
	if (proc->sigsuspend_active) {
		sv->saved_mask = proc->sigsuspend_saved_mask;
		proc->sigsuspend_active = 0;
	} else {
		sv->saved_mask = proc->sig_blocked;
	}
	/* Extend the active mask, which may be a temporary wait mask. */
	proc->sig_blocked |= proc->sighand->mask[sig] | lxp_sig_bit(sig);
	return sv;
}

/* Resolve one disposition before choosing the live-frame or parked-frame
 * delivery mechanism. This is the sole owner of ignore/default/handler-fault
 * semantics; callers retain only their different host-context transitions. */
enum lxp_signal_action lxp_signal_prepare(lxp_proc_t *proc, int sig, uint32_t sp,
					  struct lxp_signal_delivery *delivery)
{
	if (!proc || !delivery || sig < 1 || sig >= LXP_NSIG)
		return LXP_SIGNAL_INVALID;
	if (lxp_sig_stops_proc(proc, sig))
		return lxp_stop_discarded(proc, sig) ? LXP_SIGNAL_IGNORE : LXP_SIGNAL_STOP;
	if (lxp_sig_swallowed(proc, sig))
		return LXP_SIGNAL_IGNORE;

	uintptr_t handler = lxp_sig_handler_get(proc, sig);
	if (handler == LXP_SIG_DFL) {
		lxp_signal_terminate(proc, sig, LXP_EXIT_REASON_SIGNAL, 0, 0);
		return LXP_SIGNAL_TERMINATE;
	}
	if (lxp_resolve_handler(proc, sig, &delivery->entry, &delivery->got, &delivery->restorer) !=
	    0) {
		lxp_signal_terminate(proc, LXP_SIGSEGV, LXP_EXIT_REASON_MEMORY_FAULT, 0, handler);
		return LXP_SIGNAL_TERMINATE;
	}
	delivery->save = lxp_sig_save_push(proc, sig, sp);
	if (!delivery->save) {
		lxp_signal_terminate(proc, LXP_SIGSEGV, LXP_EXIT_REASON_SIGNAL_DEPTH, 0, 0);
		return LXP_SIGNAL_TERMINATE;
	}
	return LXP_SIGNAL_HANDLER;
}

/* ARM uClibc layout. Only the host-owned frame participates in sigreturn. */
struct arm_signal_snapshot {
	struct lxp_child_info info;
	uint8_t padding[LXP_SIGINFO_SIZE - sizeof(struct lxp_child_info)];
	struct {
		uint32_t flags, link, stack_sp, stack_flags, stack_size;
		uint32_t trap, error, oldmask, r[16], xpsr, fault_address;
		uint64_t mask;
		uint32_t regspace[128];
	} uc;
};
_Static_assert(offsetof(struct arm_signal_snapshot, uc) == 128, "ARM siginfo");
_Static_assert(offsetof(struct arm_signal_snapshot, uc.r) == 128 + 32, "ARM mcontext");
_Static_assert(offsetof(struct arm_signal_snapshot, uc.mask) == 128 + 104, "ARM uc_sigmask");
_Static_assert(sizeof(struct arm_signal_snapshot) == LXP_SIG_SNAPSHOT_SIZE, "ARM signal ABI");

int lxp_sig_snapshot(lxp_proc_t *proc, int sig, const struct sig_save_s *sv,
		     const uint32_t r4_11[8], uint32_t *r1, uint32_t *r2)
{
	if (!lxp_sig_has_info(proc, sig))
		return 0;
	const struct sig_save_stack_s *stack = &g_lxp_sig_save[lxp_slot_of(proc)];
	struct arm_signal_snapshot *snapshot = (void *)proc->sig_snapshots;
	if (snapshot)
		snapshot += stack->depth - 1u;
	if (!snapshot || !lxp_guest_access_ok(proc, snapshot, sizeof(*snapshot), 1)) {
		lxp_signal_terminate(proc, LXP_SIGSEGV, LXP_EXIT_REASON_MEMORY_FAULT, 0,
				     (uintptr_t)snapshot);
		return -LXP_EFAULT;
	}

	struct lxp_signal_source source = lxp_signal_sources(proc)->taken;
	memset(snapshot, 0, sizeof(*snapshot));
	snapshot->info.signo = sig;
	snapshot->info.code = source.code;
	snapshot->info.pid = source.pid;
	snapshot->info.uid = source.uid;
	snapshot->info.status = source.status;
	snapshot->uc.stack_flags = 2; /* SS_DISABLE */
	snapshot->uc.oldmask = (uint32_t)sv->saved_mask;
	snapshot->uc.mask = sv->saved_mask;
	uint32_t *r = snapshot->uc.r;
	r[0] = sv->r0;
	r[1] = sv->r1;
	r[2] = sv->r2;
	r[3] = sv->r3;
	memcpy(r + 4, r4_11, 8 * sizeof(*r));
	r[12] = sv->r12;
	r[13] = sv->sp;
	r[14] = sv->lr;
	r[15] = sv->pc & ~1u;
	snapshot->uc.xpsr = sv->xpsr;
	*r1 = (uint32_t)(uintptr_t)snapshot;
	*r2 = (uint32_t)(uintptr_t)&snapshot->uc;
	return 0;
}

/* Deliver signal `sig` to `proc`; `ret` is the interrupted syscall's result
 * (0 for a kill/tkill, -EINTR for a console-interrupted read). */
enum lxp_signal_action lxp_deliver_signal(struct lxp_frame *f, lxp_proc_t *proc, int sig, long ret)
{
	if (!proc || sig < 1 || sig >= LXP_NSIG) {
		f->r[0] = (uint32_t)-LXP_EINVAL;
		return LXP_SIGNAL_INVALID;
	}
	/* A handler automatically blocks its own signal unless userspace requested
	 * re-entry. The personality does not model SA_NODEFER, so a self-kill from
	 * inside that handler must remain pending rather than recursively deliver. */
	if (lxp_sig_blocked(proc, sig)) {
		lxp_signal_latch(proc, sig);
		f->r[0] = (uint32_t)ret;
		return LXP_SIGNAL_IGNORE;
	}
	struct lxp_signal_delivery delivery;
	enum lxp_signal_action action = lxp_signal_prepare(proc, sig, f->r[13], &delivery);
	/* Job-control stop taken by a running proc at a syscall boundary. Save the
	 * completed syscall result, redirect this frame to the persistent park entry,
	 * and publish a typed stop event; the coordinator owns the native suspend and
	 * later resumes this exact context on SIGCONT. */
	if (action == LXP_SIGNAL_STOP) {
		proc->stopped = 1;
		proc->continued = 0;
		proc->stop_kind = LXP_STOP_READY;
		proc->stop_sig = (uint8_t)sig;
		proc->stop_r0 = ret;
		lxp_park_frame(f, proc);
		return action;
	}
	if (action == LXP_SIGNAL_IGNORE) {
		f->r[0] = (uint32_t)
			ret; /* SIG_IGN, or a default-ignore signal (SIGCHLD/SIGCONT/...) */
		return action;
	}
	if (action == LXP_SIGNAL_TERMINATE) {
		lxp_park_frame(f, proc); /* the coordinator reaps it */
		return action;
	}
	if (action != LXP_SIGNAL_HANDLER) {
		f->r[0] = (uint32_t)-LXP_EINVAL;
		return action;
	}
	struct sig_save_s *sv = delivery.save;
	sv->r0 = (uint32_t)ret;
	sv->r1 = f->r[1];
	sv->r2 = f->r[2];
	sv->r3 = f->r[3];
	sv->r7 = f->r[7];
	sv->r9 =
		f->r[9]; /* FDPIC GOT of the interrupted code — clobbered below, restored at sigreturn */
	sv->r12 = f->r[12];
	sv->lr = f->r[14];
	sv->pc = f->r[15];
	sv->xpsr = f->xpsr;
#if LXP_ENABLE_FPU_CONTEXT
	if (f->fp)
		sv->fp = *f->fp;
	else
		sv->fp.active = 0;
#endif
	if (lxp_sig_snapshot(proc, sig, sv, &f->r[4], &f->r[1], &f->r[2]) != 0) {
		lxp_park_frame(f, proc);
		return LXP_SIGNAL_TERMINATE;
	}
	if (proc->is_fdpic)
		f->r[9] = delivery.got;	   /* FDPIC: r9 = the handler's own GOT */
	f->r[15] = delivery.entry & ~1u;   /* pc -> handler entry (Thumb via xPSR.T) */
	f->r[0] = (uint32_t)sig;	   /* r0 = signo */
	f->r[14] = delivery.restorer | 1u; /* lr -> sa_restorer */
	f->xpsr |= (1u << 24);
	return action;
}

/* rt_sigreturn: restore the context saved at delivery. */
int lxp_sig_restore(struct lxp_frame *f, lxp_proc_t *proc)
{
	int slot = lxp_slot_of(proc);
	if (slot < 0 || slot >= LXP_NSLOT)
		return 0;
	struct sig_save_stack_s *stack = &g_lxp_sig_save[slot];
	/* The restorer runs at its handler's entry SP; frames below that SP belong
	 * to nested handlers that were left by longjmp. */
	while (stack->depth && stack->frame[stack->depth - 1u].sp < f->r[13])
		stack->depth--;
	if (stack->depth == 0) {
		lxp_signal_terminate(proc, LXP_SIGSEGV, LXP_EXIT_REASON_SIGNAL_DEPTH, 0, 0);
		lxp_park_frame(f, proc);
		return 0;
	}
	struct sig_save_s *sv = &stack->frame[stack->depth - 1u];
	proc->sig_blocked =
		sv->saved_mask; /* undo the handler self-block (+ any handler-local mask) */
	f->r[0] = sv->r0;
	f->r[1] = sv->r1;
	f->r[2] = sv->r2;
	f->r[3] = sv->r3;
	f->r[7] = sv->r7; /* the restorer loaded rt_sigreturn's number */
	f->r[9] =
		sv->r9; /* FDPIC GOT: the handler ran with its own r9; restore the interrupted code's */
	f->r[12] = sv->r12;
	f->r[14] = sv->lr;
	f->r[15] = sv->pc & ~1u;
	f->xpsr = sv->xpsr;
#if LXP_ENABLE_FPU_CONTEXT
	if (f->fp)
		*f->fp = sv->fp;
#endif
	stack->depth--;
	return 1;
}
