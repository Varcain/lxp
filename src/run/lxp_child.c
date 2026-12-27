/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Parent-visible child events: complete an eligible wait4 or retain one
 * bounded status record and notify the parent with the child's exit signal.
 */

#include <string.h>

#include "run/lxp_coordinator.h"

#include "lxp_internal.h"
#include "lxp_run_internal.h"

struct lxp_child_event {
	int pid;
	int pgid;
	int value;
	uint8_t kind;
	uint8_t notify;
	uint8_t adopted;
	uint8_t clone;
};

static int child_wait_accepts(const lxp_proc_t *proc, const struct lxp_child_event *event)
{
	return proc->wait.kind == LXP_WAIT_CHILD &&
	       lxp_wait_sees(&proc->wait.data.child, event->pid, event->pgid, event->clone) &&
	       (event->kind == LXP_CHILD_EXITED ||
		(proc->wait.data.child.options &
		 (event->kind == LXP_CHILD_STOPPED ? LXP_WUNTRACED : LXP_WCONTINUED)));
}

static lxp_proc_t *parent_task_for_child(int ppid, const struct lxp_child_event *event)
{
	lxp_proc_t *fallback = NULL;
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (!proc || !proc->alive || !proc->group || proc->group->tgid != ppid)
			continue;
		if (!fallback)
			fallback = proc;
		if (child_wait_accepts(proc, event))
			return proc;
	}
	return fallback;
}

static int child_wait_status(const struct lxp_child_event *event)
{
	if (event->kind == LXP_CHILD_CONTINUED)
		return LXP_WSTATUS_CONTINUED;
	return event->kind == LXP_CHILD_STOPPED ? lxp_encode_wstopped(event->value) : event->value;
}

/* The parent can enter another syscall as soon as it resumes. Deliver a pending
 * notification over the completed pid, using the parent's image for FDPIC. */
void lxp_complete_child_pid(lxp_slot_ref_t ref, int pid, int notify)
{
	if (!lxp_slot_ref_is_current(ref) || lxp_slot_host_state(ref.index) != SLOT_PARKED)
		return;
	lxp_proc_t *parent = lxp_slot_proc(ref.index);
	if (parent->intent.kind == LXP_INTENT_EXIT)
		return;
	while (!parent->stopped && (parent->pending_sigs & lxp_sig_bit(notify)) &&
	       !lxp_sig_blocked(parent, notify)) {
		int sig = lxp_pending_take(parent);
		if (!sig)
			break;
		if (lxp_sig_swallowed(parent, sig))
			continue;
		lxp_guest_view_t view;
		int rc = lxp_coordinator_guest_view_begin(ref.index, &view);
		if (rc != LXP_OK) {
			lxp_guest_view_failure(ref.index, rc);
			return;
		}
		lxp_deliver_signal_parked(ref.index, parent, sig, pid);
		lxp_guest_view_end(&view);
		return;
	}
	(void)lxp_coordinator_complete_slot(ref, pid);
}

static void child_wait_finish(lxp_proc_t *parent, const struct lxp_child_event *event, int notify)
{
	int slot = lxp_slot_of(parent);
	uintptr_t status = parent->wait.data.child.status;
	(void)lxp_wait_complete(parent, LXP_WAIT_CHILD);
	if (lxp_coordinator_park_slot(slot) != LXP_OK)
		return;
	if (!event) {
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), -LXP_ECHILD);
		return;
	}
	if (status) {
		/* wait4 validated this output before parking, in the parent's mapping. */
		lxp_coord_map(parent->mm->region.index);
		int value = child_wait_status(event);
		memcpy((void *)status, &value, sizeof(value));
	}
	if (notify)
		lxp_signal_latch(parent, notify);
	lxp_complete_child_pid(lxp_slot_ref_at(slot), event->pid, notify);
}

/* Linux wakes every wait4 of the parent's thread group on a child's exit: each that has
 * no waitable child left fails with ECHILD. */
static void child_waiters_echild(int ppid)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (proc && proc->alive && proc->group && proc->group->tgid == ppid &&
		    proc->wait.kind == LXP_WAIT_CHILD &&
		    !lxp_child_waitable(proc, &proc->wait.data.child))
			child_wait_finish(proc, NULL, 0);
	}
}

/* As Linux's do_notify_parent_cldstop(): a stop or continue sends no SIGCHLD to a
 * parent that ignores SIGCHLD or set SA_NOCLDSTOP; wait4 still sees it. */
static int child_event_notifies(const lxp_proc_t *parent, const struct lxp_child_event *event)
{
	return event->notify && (event->kind == LXP_CHILD_EXITED ||
				 (lxp_sig_handler_get(parent, LXP_SIGCHLD) != LXP_SIG_IGN &&
				  !lxp_sig_nocldstop(parent)));
}

/* Returns 1 when a parked wait4 took the event. */
static int child_event_publish(int ppid, const struct lxp_child_event *event)
{
	lxp_proc_t *parent = parent_task_for_child(ppid, event);
	if (!parent)
		return 0;
	/* An adopted child is reaped here: init only gets SIGCHLD, so orphans never use
	 * its bounded child budget or crowd out its own children's records. */
	if (event->adopted) {
		if (child_event_notifies(parent, event))
			lxp_signal_latch(parent, event->notify);
		return 0;
	}
	if (event->kind == LXP_CHILD_EXITED && parent->group->live_children > 0)
		parent->group->live_children--;

	/* As Linux's do_notify_parent(): a SIGCHLD child of a parent that ignores SIGCHLD
	 * or set SA_NOCLDWAIT leaves no zombie, and a blocked wait4 fails with ECHILD once
	 * no waitable child is left. Only SA_NOCLDWAIT still sends SIGCHLD. */
	uintptr_t handler = lxp_sig_handler_get(parent, LXP_SIGCHLD);
	if (event->kind == LXP_CHILD_EXITED && (!event->clone || event->notify == LXP_SIGCHLD) &&
	    (handler == LXP_SIG_IGN || lxp_sig_nocldwait(parent))) {
		child_waiters_echild(ppid);
		if (event->notify && handler != LXP_SIG_IGN)
			lxp_signal_latch(parent, event->notify);
		return 0;
	}

	if (child_wait_accepts(parent, event)) {
		int notify = child_event_notifies(parent, event) ? event->notify : 0;
		child_wait_finish(parent, event, notify);
		if (event->kind == LXP_CHILD_EXITED)
			child_waiters_echild(ppid);
		return 1;
	}

	/* A continue stays in the child (lxp_notify_parent_continued) and is never queued. */
	if (event->kind != LXP_CHILD_CONTINUED && parent->group->child_count >= 0 &&
	    parent->group->child_count < LXP_MAX_CHILD) {
		int index = parent->group->child_count++;
		parent->group->child_pid[index] = event->pid;
		parent->group->child_pgid[index] = event->pgid;
		parent->group->child_status[index] = event->value;
		parent->group->child_kind[index] = event->kind;
		parent->group->child_clone[index] = event->clone;
	}
	if (child_event_notifies(parent, event))
		lxp_signal_latch(parent, event->notify);
	/* After exec, a child may no longer match a parked __WCLONE wait. */
	if (event->kind == LXP_CHILD_EXITED)
		child_waiters_echild(ppid);
	return 0;
}

void lxp_reap_to_parent(int ppid, int cpid, int pgid, int status, int exit_signal, int adopted,
			int clone)
{
	const struct lxp_child_event event = {
		.pid = cpid,
		.pgid = pgid,
		.value = status,
		.kind = LXP_CHILD_EXITED,
		.notify = (uint8_t)exit_signal,
		.adopted = adopted != 0,
		.clone = clone != 0,
	};
	(void)child_event_publish(ppid, &event);
}

/* Linux hands a dead process's children to init: their getppid() then reads 1, which
 * LinuxThreads' manager thread waits for before it stops the threads of a dead main
 * thread. Init gets SIGCHLD for their stops and exits but no wait4 record, whatever
 * exit signal the child was cloned with. */
void lxp_reparent_children(int ppid)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (!proc || !proc->alive || !proc->group || proc->group->ppid != ppid)
			continue;
		proc->group->ppid = 1;
		proc->group->adopted = 1;
		proc->group->exit_signal = LXP_SIGCHLD;
	}
}

/* A stopped child can change groups before its parent collects the stop. */
int lxp_child_pgid(int ppid, int pid)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		const lxp_proc_t *p = lxp_slot_proc(slot);
		if (p && p->alive && p->pid == pid && p->group && p->group->ppid == ppid)
			return p->group->pgid;
	}
	return 0;
}

void lxp_notify_parent_stopped(int ppid, int cpid, int stopsig, int adopted, int clone)
{
	const struct lxp_child_event event = {
		.pid = cpid,
		.pgid = lxp_child_pgid(ppid, cpid),
		.value = stopsig,
		.kind = LXP_CHILD_STOPPED,
		.notify = LXP_SIGCHLD,
		.adopted = adopted != 0,
		.clone = clone != 0,
	};
	(void)child_event_publish(ppid, &event);
}

/* Linux keeps one stop state per child, cleared by SIGCONT or death: drop the stop
 * notice the parent has not collected. The kind check keeps a reused pid's exit. */
void lxp_child_stop_cleared(const lxp_proc_t *child)
{
	const struct lxp_child_event event = {
		.pid = child->pid, .pgid = child->group->pgid, .kind = LXP_CHILD_STOPPED};
	lxp_proc_t *parent = parent_task_for_child(child->group->ppid, &event);
	if (!parent)
		return;
	lxp_thread_group_t *group = parent->group;
	for (int i = 0; i < group->child_count; i++) {
		if (group->child_kind[i] == LXP_CHILD_STOPPED &&
		    group->child_pid[i] == child->pid) {
			lxp_child_record_drop(group, i);
			return;
		}
	}
}

/* Linux keeps one continued state per child, which a new stop or wait4(WCONTINUED)
 * clears: it costs no child record, so a parent that never asks pays nothing. */
void lxp_notify_parent_continued(lxp_proc_t *child)
{
	const struct lxp_child_event event = {
		.pid = child->pid,
		.pgid = child->group->pgid,
		.kind = LXP_CHILD_CONTINUED,
		.notify = LXP_SIGCHLD,
		.adopted = child->group->adopted,
		.clone = child->group->exit_signal != LXP_SIGCHLD,
	};
	child->continued = !child_event_publish(child->group->ppid, &event);
}

int lxp_child_take_continued(const lxp_proc_t *parent, const struct lxp_child_wait *wait)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *p = lxp_slot_proc(slot);
		if (p && p->alive && p->continued && p->group &&
		    p->group->ppid == parent->group->tgid && !p->group->adopted &&
		    lxp_wait_sees(wait, p->pid, p->group->pgid,
				  p->group->exit_signal != LXP_SIGCHLD)) {
			p->continued = 0;
			return p->pid;
		}
	}
	return 0;
}

int lxp_child_setpgid(const lxp_proc_t *parent, int pid, int pgid)
{
	/* Any live member identifies the process, even after its leader exits. */
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		const lxp_proc_t *p = lxp_slot_proc(slot);
		if (!p || !p->alive || !p->group)
			continue;
		if (p->group->tgid != pid) {
			if (p->pid == pid)
				return -LXP_EINVAL;
			continue;
		}
		if (p->group->ppid != parent->group->tgid)
			return -LXP_ESRCH;
		if (p->group->execd)
			return -LXP_EACCES;
		p->group->pgid = pgid;
		return 0;
	}
	return -LXP_ESRCH;
}

int lxp_child_waitable(const lxp_proc_t *parent, const struct lxp_child_wait *wait)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		const lxp_proc_t *p = lxp_slot_proc(slot);
		if (p && p->alive && p->group && p->group->ppid == parent->group->tgid &&
		    !p->group->adopted &&
		    lxp_wait_sees(wait, p->group->tgid, p->group->pgid,
				  p->group->exit_signal != LXP_SIGCHLD))
			return 1;
	}
	return 0;
}
