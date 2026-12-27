/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Where a signal goes: latching it on the processes a kill(2) or a terminal names, and
 * delivering one to a process parked in the coordinator (the LinuxThreads restart).
 */
#include "lxp_internal.h"
#include "lxp_run_internal.h"
#include "run/lxp_coordinator.h"
#include "run/lxp_runtime_store.h"

/* Only coordinator callers need to exclude SVC while changing pending bits
 * and their sources. The SVC paths already run uninterrupted. */
void lxp_signal_post(lxp_proc_t *proc, int sig, struct lxp_signal_source source)
{
	lxp_critical_token_t token = g_lxp_os_ops->core.crit_enter();
	lxp_signal_latch_from(proc, sig, source);
	g_lxp_os_ops->core.crit_exit(token);
}

int lxp_signal_take_parked(lxp_proc_t *proc, int sig)
{
	if (!sig)
		sig = lxp_pending_deliverable(proc);
	if (!sig)
		return 0;
	lxp_critical_token_t token = g_lxp_os_ops->core.crit_enter();
	int taken = lxp_signal_take(proc, sig);
	g_lxp_os_ops->core.crit_exit(token);
	return taken;
}

static int may_signal(const struct lxp_ids *from, const struct lxp_ids *to)
{
	return from->effective == 0 || from->real == to->real || from->real == to->saved ||
	       from->effective == to->real || from->effective == to->saved;
}

int lxp_signal_send(const lxp_proc_t *sender, int pid, int pgid, int sig, int code)
{
	int recipients = 0, error = -LXP_ESRCH;
	for (int s = 0; s < LXP_NSLOT; s++) {
		lxp_proc_t *p = &g_lxp_rt.slots[s].proc;
		if (!p->alive || p == sender || p->pid <= 1)
			continue;
		if (pid > 0 ? p->pid != pid : pgid > 0 && (!p->group || p->group->pgid != pgid))
			continue;
		if (sender) {
			if (!p->group)
				continue;
			if (!sender->group || !may_signal(&sender->group->uid, &p->group->uid)) {
				error = -LXP_EPERM;
				continue;
			}
		}
		recipients++;
		if (!sig)
			continue;
		if (sender)
			lxp_signal_latch_from(p, sig, lxp_user_source(sender, code));
		else
			lxp_signal_post(p, sig, (struct lxp_signal_source){.code = code});
	}
	/* Wake the coordinator now so it delivers the signal at once (the LinuxThreads
	 * restart) instead of at its next poll: otherwise every thread wakeup costs up to one
	 * event_wait timeout. */
	if (sig && recipients && g_lxp_os_ops && g_lxp_os_ops->core.event_post)
		g_lxp_os_ops->core.event_post();
	if (!sender)
		return recipients;
	return recipients ? 0 : error;
}

/* Another guest's kill in SVC can update even a parked task's pending mask. */
static void discard_pending(lxp_proc_t *proc, int sig)
{
	lxp_critical_token_t token = g_lxp_os_ops->core.crit_enter();
	lxp_signal_discard(proc, sig);
	g_lxp_os_ops->core.crit_exit(token);
}

void lxp_signal_discard_group(lxp_proc_t *proc, int sig)
{
	if (!g_lxp_os_ops) {
		lxp_signal_discard(proc, sig);
		return;
	}
	discard_pending(proc, sig);
	if (!proc->group)
		return;
	for (int s = 0; s < LXP_NSLOT; s++) {
		lxp_proc_t *peer = &g_lxp_rt.slots[s].proc;
		if (peer->alive && peer != proc && peer->group == proc->group)
			discard_pending(peer, sig);
	}
}

/* The process group of the live thread group @p tgid, or 0 if there is none. */
static int tgid_pgid(int tgid)
{
	for (int s = 0; s < LXP_NSLOT; s++) {
		const lxp_proc_t *p = &g_lxp_rt.slots[s].proc;
		if (p->alive && p->group && p->group->tgid == tgid)
			return p->group->pgid;
	}
	return 0;
}

/* Linux drops a default SIGTSTP/SIGTTIN/SIGTTOU in an orphaned process group. LXP has no
 * sessions, so any parent other than init that is outside the group holds it. */
int lxp_stop_discarded(const lxp_proc_t *proc, int sig)
{
	if (sig == LXP_SIGSTOP || !proc->group)
		return 0;
	int pgid = proc->group->pgid;
	for (int s = 0; s < LXP_NSLOT; s++) {
		const lxp_proc_t *p = &g_lxp_rt.slots[s].proc;
		if (p->alive && p->group && p->group->pgid == pgid && p->group->ppid > 1 &&
		    tgid_pgid(p->group->ppid) != pgid)
			return 0;
	}
	return 1;
}

int lxp_signal_process_group(int pgid, int sig)
{
	if (pgid <= 0 || sig <= 0 || sig >= LXP_NSIG)
		return 0;
	return lxp_signal_send(NULL, 0, pgid, sig, LXP_SI_KERNEL);
}

/* The parked task has no live trap frame. Save its captured context and the
 * syscall result for sigreturn unless an interrupted wait will restart. */
void lxp_deliver_signal_parked(int slot, lxp_proc_t *proc, int sig, long ret, int restartable)
{
	struct lxp_signal_delivery delivery;
	enum lxp_signal_action action =
		lxp_signal_prepare(proc, sig, g_lxp_rt.slots[slot].resume.sp, &delivery);
	if (action == LXP_SIGNAL_IGNORE) {
		(void)lxp_coordinator_complete_slot(
			lxp_slot_ref_at(slot),
			ret); /* IGN or default-ignore (SIGCHLD/SIGCONT/...) */
		return;
	}
	/* A deferred completion is itself a signal-delivery boundary and the native
	 * task is already parked. Retain its result and let SIGCONT resume it. */
	if (action == LXP_SIGNAL_STOP) {
		proc->stopped = 1;
		proc->continued = 0;
		proc->stop_kind = LXP_STOP_PARKED;
		proc->stop_sig = (uint8_t)sig;
		proc->stop_r0 = 0;
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), ret);
		lxp_notify_parent_stopped(proc->group->ppid, proc->pid, sig, proc->group->adopted,
					  proc->group->exit_signal != LXP_SIGCHLD);
		return;
	}
	if (action == LXP_SIGNAL_TERMINATE) {
		lxp_primary_slot_mark(slot);
		return;
	}
	if (action != LXP_SIGNAL_HANDLER)
		return;
	struct lxp_resume_ctx *resume = &g_lxp_rt.slots[slot].resume;
	struct sig_save_s *sv = delivery.save;
	sv->r0 = (uint32_t)ret;
	sv->r1 = resume->r1;
	sv->r2 = resume->r2;
	sv->r3 = resume->r3;
	sv->r7 = resume->r4_11[3];
	sv->r9 = resume->r4_11[5]; /* the parked code's FDPIC GOT; overwritten below (r9) */
	sv->r12 = resume->r12;
	sv->lr = resume->lr;
	sv->pc = resume->pc;
	sv->xpsr = resume->xpsr | (1u << 24); /* preserve APSR flags + Thumb */
	if (restartable && lxp_sig_restarts(proc, sig)) {
		/* SA_RESTART: the handler returns into the 2-byte svc with the call's first
		 * argument back in r0 (r1-r3 and r7 come from the frame, r4-r6 are preserved
		 * by the handler), so the call is issued again. */
		sv->r0 = g_lxp_rt.slots[slot].syscall_r0;
		sv->pc = resume->pc - 2u;
	}
#if LXP_ENABLE_FPU_CONTEXT
	sv->fp = resume->fp;
#endif
	if (lxp_sig_snapshot(proc, sig, sv, resume->r4_11, &resume->r1, &resume->r2) != 0) {
		lxp_primary_slot_mark(slot);
		return;
	}
	/* Reuse the slot ctx as the handler-entry frame; sp + r4-r11 stay = the thread's, except r9
	 * (the handler's own GOT for FDPIC: lxp_resolve_handler derefs the {entry,GOT} funcdescs,
	 * and the restart handler lives in libpthread, a different module than the interrupted
	 * libc). */
	if (proc->is_fdpic)
		resume->r4_11[5] = delivery.got;      /* r9 = handler's GOT */
	resume->lr = delivery.restorer | 1u;	      /* return -> sa_restorer entry -> sigreturn */
	resume->pc = delivery.entry | 1u;	      /* enter the handler (Thumb) */
	lxp_coordinator_resume_slot(slot, proc->mm->region.index, resume, sig); /* r0 = signo */
}

/* A completed call can enter a handler before the guest runs again. Keep the
 * real result for sigreturn or, if already stopped, for continuation. */
void lxp_complete_parked_call(lxp_slot_ref_t ref, long result)
{
	if (!lxp_slot_ref_is_current(ref) || lxp_slot_host_state(ref.index) != SLOT_PARKED)
		return;
	lxp_proc_t *proc = lxp_slot_proc(ref.index);
	if (proc->intent.kind == LXP_INTENT_EXIT)
		return;
	int sig;
	while (!proc->stopped && (sig = lxp_signal_take_parked(proc, 0)) != 0) {
		if (lxp_sig_swallowed(proc, sig) ||
		    (lxp_sig_stops_proc(proc, sig) && lxp_stop_discarded(proc, sig)))
			continue;
		lxp_guest_view_t view;
		int rc = lxp_coordinator_guest_view_begin(ref.index, &view);
		if (rc != LXP_OK) {
			lxp_guest_view_failure(ref.index, rc);
			return;
		}
		lxp_deliver_signal_parked(ref.index, proc, sig, result, 0);
		lxp_guest_view_end(&view);
		return;
	}
	(void)lxp_coordinator_complete_slot(ref, result);
}
