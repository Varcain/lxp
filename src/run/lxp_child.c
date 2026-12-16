/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Parent-visible child events: complete an eligible wait4 or retain one
 * bounded status record and notify the parent with the child's exit signal.
 */

#include "run/lxp_coordinator.h"

#include "lxp_internal.h"
#include "lxp_run_internal.h"

struct lxp_child_event {
	int pid;
	int value;
	uint8_t kind;
	uint8_t notify;
	uint8_t adopted;
	uint8_t clone;
};

static int child_wait_accepts(const lxp_proc_t *proc, const struct lxp_child_event *event)
{
	return proc->wait.kind == LXP_WAIT_CHILD &&
	       (proc->wait.data.child.pid <= 0 || proc->wait.data.child.pid == event->pid) &&
	       lxp_wait_sees((unsigned)proc->wait.data.child.options, event->clone) &&
	       (event->kind != LXP_CHILD_STOPPED ||
		(proc->wait.data.child.options & LXP_WUNTRACED));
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
	return event->kind == LXP_CHILD_STOPPED ? lxp_encode_wstopped(event->value) : event->value;
}

static void child_wait_finish(lxp_proc_t *parent, long result)
{
	int slot = lxp_slot_of(parent);
	(void)lxp_wait_complete(parent, LXP_WAIT_CHILD);
	lxp_coordinator_park_slot(slot);
	(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), result);
}

/* Linux wakes every wait4 of the parent's thread group on a child's exit: each that has
 * no waitable child left fails with ECHILD. */
static void child_waiters_echild(int ppid)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (proc && proc->alive && proc->group && proc->group->tgid == ppid &&
		    proc->wait.kind == LXP_WAIT_CHILD &&
		    !lxp_child_waitable(proc, proc->wait.data.child.pid,
					(unsigned)proc->wait.data.child.options))
			child_wait_finish(proc, -LXP_ECHILD);
	}
}

static void child_event_publish(int ppid, const struct lxp_child_event *event)
{
	lxp_proc_t *parent = parent_task_for_child(ppid, event);
	if (!parent)
		return;
	/* An adopted child is reaped here: init only gets SIGCHLD, so orphans never use
	 * its bounded child budget or crowd out its own children's records. */
	if (event->adopted) {
		if (event->notify)
			lxp_signal_latch(parent, event->notify);
		return;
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
		return;
	}

	if (child_wait_accepts(parent, event)) {
		if (parent->wait.data.child.status)
			*(int *)(uintptr_t)parent->wait.data.child.status =
				child_wait_status(event);
		child_wait_finish(parent, event->pid);
		if (event->kind == LXP_CHILD_EXITED)
			child_waiters_echild(ppid);
		return;
	}

	if (parent->group->child_count >= 0 && parent->group->child_count < LXP_MAX_CHILD) {
		int index = parent->group->child_count++;
		parent->group->child_pid[index] = event->pid;
		parent->group->child_status[index] = event->value;
		parent->group->child_kind[index] = event->kind;
		parent->group->child_clone[index] = event->clone;
	}
	if (event->notify)
		lxp_signal_latch(parent, event->notify);
}

void lxp_reap_to_parent(int ppid, int cpid, int status, int exit_signal, int adopted, int clone)
{
	const struct lxp_child_event event = {
		.pid = cpid,
		.value = status,
		.kind = LXP_CHILD_EXITED,
		.notify = (uint8_t)exit_signal,
		.adopted = adopted != 0,
		.clone = clone != 0,
	};
	child_event_publish(ppid, &event);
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

void lxp_notify_parent_stopped(int ppid, int cpid, int stopsig, int adopted, int clone)
{
	const struct lxp_child_event event = {
		.pid = cpid,
		.value = stopsig,
		.kind = LXP_CHILD_STOPPED,
		.notify = LXP_SIGCHLD,
		.adopted = adopted != 0,
		.clone = clone != 0,
	};
	child_event_publish(ppid, &event);
}

/* Linux keeps one stop state per child, cleared by SIGCONT or death: drop the stop
 * notice the parent has not collected. The kind check keeps a reused pid's exit. */
void lxp_child_stop_cleared(const lxp_proc_t *child)
{
	const struct lxp_child_event event = {.pid = child->pid, .kind = LXP_CHILD_STOPPED};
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

int lxp_child_waitable(const lxp_proc_t *parent, int pid, unsigned options)
{
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		const lxp_proc_t *p = lxp_slot_proc(slot);
		if (p && p->alive && p->group && p->group->ppid == parent->group->tgid &&
		    !p->group->adopted && (pid <= 0 || p->group->tgid == pid) &&
		    lxp_wait_sees(options, p->group->exit_signal != LXP_SIGCHLD))
			return 1;
	}
	return 0;
}
