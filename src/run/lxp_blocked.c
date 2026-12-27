/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Private blocked-operation retry, timeout, and signal module.
 */

#include "run/lxp_coordinator.h"
#include "run/lxp_runtime_store.h"
#include "lxp_internal.h"
#include "lxp_run_internal.h"
#include "lxp/lxp_run.h"
#include "lxp_syscall.h"
#include "fs/lxp_poll.h"
#include "fs/lxp_tty.h"
#if LXP_ENABLE_DEV
#include "dev/lxp_dev.h"
#endif
#if LXP_ENABLE_NET
#include "net/lxp_net.h"
#endif
#if LXP_ENABLE_NETFS
#include "netfs/lxp_netfs.h"
#endif
#if LXP_ENABLE_FS
#include "fs/lxp_hostfs.h"
#endif
#if LXP_ENABLE_PTY
#include "pty/lxp_pty.h"
#endif

enum lxp_service_class {
	LXP_SERVICE_FS = 0,
	LXP_SERVICE_SOCKET,
	LXP_SERVICE_CONSOLE,
	LXP_SERVICE_ORDINARY,
	LXP_SERVICE_COUNT,
};

#define LXP_SERVICE_AGING_US 20000ull

/* Four FS, three socket, two console and one ordinary opportunity per cycle.
 * Aging can override the sequence once a class has waited for 20 ms. */
static const uint8_t g_service_schedule[] = {
	LXP_SERVICE_FS,	     LXP_SERVICE_FS,	   LXP_SERVICE_FS,     LXP_SERVICE_FS,
	LXP_SERVICE_SOCKET,  LXP_SERVICE_SOCKET,   LXP_SERVICE_SOCKET, LXP_SERVICE_CONSOLE,
	LXP_SERVICE_CONSOLE, LXP_SERVICE_ORDINARY,
};
_Static_assert(LXP_SERVICE_COUNT == LXP_SERVICE_CLASSES, "size lxp_service_fairness per class");

void lxp_blocked_fair_reset(void)
{
	g_lxp_rt.service.cursor = 0;
	for (int i = 0; i < LXP_SERVICE_COUNT; i++)
		g_lxp_rt.service.slot_cursor[i] = 0;
#if LXP_ENABLE_FS
	(void)lxp_fs_completion_hint_take();
#endif
}

static int lxp_wait_service_class(lxp_wait_kind_t kind)
{
	switch (kind) {
	case LXP_WAIT_HOSTFS:
		return LXP_SERVICE_FS;
	case LXP_WAIT_SOCKET:
	case LXP_WAIT_POLL:
		return LXP_SERVICE_SOCKET;
	case LXP_WAIT_CONSOLE:
		return LXP_SERVICE_CONSOLE;
	case LXP_WAIT_TIMER:
	case LXP_WAIT_FUTEX:
	case LXP_WAIT_PIPE:
	case LXP_WAIT_DEVICE:
	case LXP_WAIT_NETFS:
	case LXP_WAIT_PTY:
		return LXP_SERVICE_ORDINARY;
	default:
		return -1;
	}
}

int lxp_blocked_service_select(const uint8_t pending[LXP_SERVICE_CLASSES],
			       const uint64_t oldest[LXP_SERVICE_CLASSES], uint64_t now)
{
#if LXP_ENABLE_FS
	/* A filesystem kick means the serialized native request has completed,
	 * unlike the generic presence of a parked request. Consume that one-shot
	 * readiness before weighted pending-class arbitration so the wake cannot
	 * be spent probing an unrelated, still-blocked socket or console. A scan
	 * whose turn an expired sleep, futex wait or poll took re-arms the hint. */
	if (pending[LXP_SERVICE_FS] && lxp_fs_completion_hint_take())
		return LXP_SERVICE_FS;
#endif
	uint8_t aged[LXP_SERVICE_COUNT] = {0};
	int any_aged = 0;
	for (int cls = 0; cls < LXP_SERVICE_COUNT; cls++) {
		if (pending[cls] && oldest[cls] <= now &&
		    now - oldest[cls] >= LXP_SERVICE_AGING_US) {
			aged[cls] = 1;
			any_aged = 1;
		}
	}

	struct lxp_service_fairness *fair = &g_lxp_rt.service;
	for (size_t i = 0; i < sizeof(g_service_schedule); i++) {
		int cls = g_service_schedule[fair->cursor];
		fair->cursor = (uint8_t)((fair->cursor + 1u) % sizeof(g_service_schedule));
		if ((any_aged ? aged[cls] : pending[cls]))
			return cls;
	}
	return -1;
}

static uint32_t lxp_blocked_wait_policy(lxp_wait_kind_t kind)
{
	switch (kind) {
	case LXP_WAIT_PIPE:
	case LXP_WAIT_DEVICE:
	case LXP_WAIT_NETFS:
	case LXP_WAIT_PTY:
		return LXP_BLOCKED_WAIT_POLL;
	case LXP_WAIT_CONSOLE:
		return LXP_BLOCKED_WAIT_CONSOLE;
	case LXP_WAIT_SOCKET:
	case LXP_WAIT_POLL: /* readiness is posted: writes, input and the net provider */
		return LXP_BLOCKED_WAIT_SOCKET;
	case LXP_WAIT_NONE:
	case LXP_WAIT_TIMER:
	case LXP_WAIT_FUTEX: /* FUTEX_WAKE and signals post; a timed wait's deadline is noted */
	case LXP_WAIT_CHILD:
	case LXP_WAIT_HOSTFS:
	case LXP_WAIT_SIGSUSPEND:
	case LXP_WAIT_COUNT:
	default:
		return 0;
	}
}

static void lxp_blocked_note_deadline(struct lxp_blocked_scan *scan, uint64_t deadline)
{
	if (deadline && deadline < scan->next_deadline_us)
		scan->next_deadline_us = deadline;
}

static int is_sigtimedwait(const lxp_proc_t *proc)
{
	return proc->wait.kind == LXP_WAIT_SIGSUSPEND && proc->wait.op == LXP_SIGW_TIMED;
}

static uint64_t sigtimedwait_set(const lxp_proc_t *proc)
{
	return is_sigtimedwait(proc) ? proc->wait.data.signal.set : 0;
}

static int lxp_blocked_pending_fatal(const lxp_proc_t *proc)
{
	for (int sig = 1; sig < LXP_NSIG; sig++) {
		if (!(proc->pending_sigs & lxp_sig_bit(sig)) || lxp_sig_blocked(proc, sig) ||
		    (sigtimedwait_set(proc) & lxp_sig_bit(sig)))
			continue;
		if (sig == LXP_SIGKILL || (lxp_sig_handler_get(proc, sig) == LXP_SIG_DFL &&
					   !lxp_sig_default_ignore(sig) && !lxp_sig_is_stop(sig)))
			return sig;
	}
	return 0;
}

static void lxp_blocked_clear_stop(lxp_proc_t *proc)
{
	lxp_child_stop_cleared(proc);
	proc->resume_pending = 0;
	proc->stopped = 0;
	proc->stop_kind = LXP_STOP_NONE;
	proc->stop_sig = 0;
	proc->stop_r0 = 0;
}

/* A caught handler with SA_RESTART can reissue an untimed futex wait. A timed wait
 * returns EINTR so the original timeout is never started over. */
static long lxp_blocked_interrupted_result(const lxp_wait_t *wait)
{
	switch (wait->kind) {
	case LXP_WAIT_FUTEX:
		if (wait->data.futex.woken)
			return 0; /* WAKE already counted this waiter */
		return wait->data.futex.deadline_us ? -LXP_EINTR : -LXP_ERESTARTSYS;
	case LXP_WAIT_CHILD:
	case LXP_WAIT_PIPE:
	case LXP_WAIT_CONSOLE:
	case LXP_WAIT_DEVICE:
	case LXP_WAIT_SOCKET:
	case LXP_WAIT_NETFS:
	case LXP_WAIT_HOSTFS:
	case LXP_WAIT_PTY:
		return -LXP_ERESTARTSYS;
	default:
		return -LXP_EINTR;
	}
}

static void lxp_blocked_interrupt_wait(lxp_proc_t *proc)
{
	lxp_wait_kind_t kind = proc->wait.kind;
#if LXP_ENABLE_DEV
	if (kind == LXP_WAIT_DEVICE)
		lxp_dev_cancel(proc);
#endif
#if LXP_ENABLE_NETFS
	if (kind == LXP_WAIT_NETFS)
		lxp_netfs_cancel(proc);
#endif
#if LXP_ENABLE_FS
	if (kind == LXP_WAIT_HOSTFS)
		lxp_hostfs_cancel(proc);
#endif
	(void)lxp_wait_interrupt(proc, kind);
}

/* A filesystem or raw-block request may have completed its native side effect
 * before its asynchronous completion becomes visible here. Interrupting a
 * caught signal at that point would discard the result and let libc retry
 * against an already-advanced file or mutated medium. Keep the handler pending
 * until the request completes instead. Default/fatal dispositions are not
 * deferred, so a wedged medium cannot make a task unkillable. */
static int lxp_blocked_defer_stateful_signal(const lxp_proc_t *proc, int sig)
{
	int stateful = proc->wait.kind == LXP_WAIT_HOSTFS;
#if LXP_ENABLE_DEV
	stateful = stateful || lxp_dev_defer_caught_signal(proc);
#endif
	if (!stateful)
		return 0;
	uintptr_t handler = lxp_sig_handler_get(proc, sig);
	return handler != LXP_SIG_DFL && handler != LXP_SIG_IGN;
}

static int lxp_blocked_handle_stopped(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (!proc->stopped)
		return 0;
	scan->any_busy = 1;

	/* Only SIGKILL can terminate a stopped task. On continuation, resolve fatal
	 * signals before resuming the guest or entering a SIGCONT handler. */
	int pending = (proc->pending_sigs & lxp_sig_bit(LXP_SIGCONT)) != 0;
	int fatal = 0;
	if (proc->pending_sigs & lxp_sig_bit(LXP_SIGKILL))
		fatal = LXP_SIGKILL;
	else if (pending || proc->resume_pending)
		fatal = lxp_blocked_pending_fatal(proc);
	if (fatal) {
		lxp_signal_take_parked(proc, fatal);
		lxp_blocked_clear_stop(proc);
		if (fatal != LXP_SIGKILL)
			lxp_notify_parent_continued(proc);
		lxp_signal_terminate(proc, fatal, LXP_EXIT_REASON_SIGNAL, 0, 0);
		lxp_primary_slot_mark(slot);
		scan->progress = 1;
		return 1;
	}

	if (pending || proc->resume_pending) {
		int ready = proc->stop_kind == LXP_STOP_READY;
		int typed_wait = proc->wait.kind != LXP_WAIT_NONE;
		long stop_r0 = proc->stop_r0;
		/* Let the signal scan commit a ready match before delivering CONT. */
		int match = (sigtimedwait_set(proc) & proc->pending_sigs) != 0;
		int caught = pending && !match && !lxp_sig_swallowed(proc, LXP_SIGCONT);
		int blocked = caught && lxp_sig_blocked(proc, LXP_SIGCONT);
		int defer_stateful = caught && !blocked && typed_wait &&
				     lxp_blocked_defer_stateful_signal(proc, LXP_SIGCONT);
		int can_deliver = caught && !blocked && (ready || typed_wait) && !defer_stateful;
		if (pending && !match && (!caught || can_deliver) &&
		    !lxp_signal_take_parked(proc, LXP_SIGCONT))
			return 1;
		lxp_blocked_clear_stop(proc);
		lxp_notify_parent_continued(proc);
		if (can_deliver) {
			/* The wait4 handoff may have mapped the parent over this view. */
			lxp_coord_map(proc->mm->region.index);
			long ret = stop_r0;
			if (!ready) {
				ret = lxp_blocked_interrupted_result(&proc->wait);
				lxp_blocked_interrupt_wait(proc);
			}
			lxp_deliver_signal_parked(slot, proc, LXP_SIGCONT, ret);
		} else if (ready) {
			/* Continuation itself is unconditional. A blocked caught
			 * SIGCONT remains pending for delivery after userspace
			 * unmasks it, but cannot keep this task stopped. */
			(void)lxp_coordinator_resume_slot(slot, proc->mm->region.index,
						      lxp_slot_resume_view(lxp_slot_ref_at(slot)),
						      stop_r0);
		}
		/* A non-ready task without a typed wait is parked by another
		 * lifecycle owner (notably a vfork child). Do not violate that
		 * suspension to enter a handler; leave a caught SIGCONT pending
		 * until the owner resumes the task. */
		scan->progress = 1;
		return 1;
	}

	return 1;
}

/* A synchronous match commits the return value. Deliver any remaining
 * actionable signal over it before the guest can run again. */
static void complete_sigtimedwait(int slot, lxp_proc_t *proc, int match)
{
	(void)lxp_wait_complete(proc, LXP_WAIT_SIGSUSPEND);
	int sig;
	while ((sig = lxp_signal_take_parked(proc, 0)) != 0) {
		if (lxp_sig_swallowed(proc, sig) ||
		    (lxp_sig_stops_proc(proc, sig) && lxp_stop_discarded(proc, sig)))
			continue;
		lxp_deliver_signal_parked(slot, proc, sig, match);
		return;
	}
	(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), match);
}

static int lxp_blocked_handle_signal(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	/* Each discard clears a bit. Reach the first actionable signal before retrying the wait. */
	while (!lxp_slot_runnable_load(slot)) {
		int sig = lxp_pending_deliverable(proc);
		if (is_sigtimedwait(proc)) {
			/* Uncatchable signals own the task before synchronous selection. */
			if (proc->pending_sigs & lxp_sig_bit(LXP_SIGKILL))
				sig = LXP_SIGKILL;
			else if (proc->pending_sigs & lxp_sig_bit(LXP_SIGSTOP))
				sig = LXP_SIGSTOP;
			else {
				int match =
					lxp_signal_take_matching(proc, proc->wait.data.signal.set);
				if (match) {
					complete_sigtimedwait(slot, proc, match);
					scan->progress = 1;
					return 1;
				}
			}
		}
		if (!sig)
			return 0;
		if (lxp_sig_stops_proc(proc, sig)) {
			if (!lxp_signal_take_parked(proc, sig))
				continue;
			if (lxp_stop_discarded(proc, sig)) {
				if (proc->wait.kind == LXP_WAIT_NONE)
					return 0;
				continue;
			}
			proc->stopped = 1;
			proc->continued = 0;
			proc->stop_kind = LXP_STOP_PARKED;
			proc->stop_sig = (uint8_t)sig;
			proc->stop_r0 = 0;
			lxp_notify_parent_stopped(proc->group->ppid, proc->pid, sig,
						  proc->group->adopted,
						  proc->group->exit_signal != LXP_SIGCHLD);
			scan->progress = 1;
			return 1;
		}
		if (proc->wait.kind == LXP_WAIT_NONE)
			return 0;
		if (lxp_blocked_defer_stateful_signal(proc, sig)) {
			/* A held handler must not hide a fatal signal. */
			sig = lxp_blocked_pending_fatal(proc);
			if (!sig)
				return 0;
		}
		if (!lxp_signal_take_parked(proc, sig))
			continue;
		if (lxp_sig_swallowed(proc, sig))
			continue;
		long ret = lxp_blocked_interrupted_result(&proc->wait);
		lxp_blocked_interrupt_wait(proc);
		lxp_deliver_signal_parked(slot, proc, sig, ret);
		scan->progress = 1;
		return 0;
	}
	return 0;
}

static void lxp_blocked_retry_timer(int slot, lxp_proc_t *proc,
				    uint64_t now, struct lxp_blocked_scan *scan)
{
	int signals = is_sigtimedwait(proc);
	if ((!signals && proc->wait.kind != LXP_WAIT_TIMER) || lxp_slot_runnable_load(slot))
		return;
	scan->any_busy = 1;
	uint64_t deadline = signals ? proc->wait.data.signal.deadline_us
				    : proc->wait.data.timer.deadline_us;
	if (signals && !deadline)
		return;
	if (now >= deadline) {
		(void)lxp_wait_timeout(proc, proc->wait.kind);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot),
						    signals ? -LXP_EAGAIN : 0);
		scan->progress = 1;
	} else {
		lxp_blocked_note_deadline(scan, deadline);
	}
}

static void lxp_blocked_retry_futex(int slot, lxp_proc_t *proc,
				    uint64_t now, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_FUTEX || lxp_slot_runnable_load(slot))
		return;
	scan->any_busy = 1;
	uint64_t deadline = proc->wait.data.futex.deadline_us;
	if (proc->wait.data.futex.woken) {
		(void)lxp_wait_complete(proc, LXP_WAIT_FUTEX);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), 0);
		scan->progress = 1;
	} else if (deadline && now >= deadline) {
		(void)lxp_wait_timeout(proc, LXP_WAIT_FUTEX);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), -LXP_ETIMEDOUT);
		scan->progress = 1;
	} else {
		lxp_blocked_note_deadline(scan, deadline);
	}
}

static void lxp_blocked_retry_pipe(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_PIPE || lxp_slot_runnable_load(slot))
		return;
	long rc = lxp_pipe_retry(proc);
	if (rc == -LXP_EAGAIN)
		return;
	(void)lxp_wait_complete(proc, LXP_WAIT_PIPE);
	if (rc == -LXP_EPIPE && lxp_sig_handler_get(proc, LXP_SIGPIPE) != LXP_SIG_IGN) {
		lxp_signal_terminate(proc, LXP_SIGPIPE, LXP_EXIT_REASON_SIGNAL, 0, 0);
		lxp_primary_slot_mark(slot);
	} else {
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
	}
	scan->progress = 1;
}

#if LXP_ENABLE_DEV
static void lxp_blocked_retry_device(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_DEVICE || lxp_slot_runnable_load(slot))
		return;
	if (proc->wait.op == LXP_DEVW_MMAP) {
		uintptr_t buffer = proc->wait.data.io.buffer;
		size_t length = proc->wait.data.io.length;
		unsigned attrs = (unsigned)proc->wait.data.io.command;
		int map = lxp_device_map_index(proc, buffer, length);
		long rc = map;
		if (map >= 0) {
			int mapped = lxp_coordinator_map_mm_range(proc->mm, buffer, length, attrs);
			rc = mapped == 0 ? (long)buffer : mapped;
		}
		if (rc >= 0) {
			proc->mm->dev_map_lo[map] = buffer;
			proc->mm->dev_map_hi[map] = buffer + length;
			proc->mm->dev_map_attrs[map] = attrs;
			if (++proc->mm->device_generation == 0)
				proc->mm->device_generation = 1u;
		}
		(void)lxp_wait_complete(proc, LXP_WAIT_DEVICE);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
		scan->progress = 1;
		return;
	}
	long rc = lxp_dev_retry(proc);
	if (rc != -LXP_EAGAIN) {
		(void)lxp_wait_complete(proc, LXP_WAIT_DEVICE);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
		scan->progress = 1;
	}
}
#endif

#if LXP_ENABLE_FS
static void lxp_blocked_retry_hostfs(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_HOSTFS || lxp_slot_runnable_load(slot))
		return;
	scan->any_busy = 1;
	lxp_wait_t saved = proc->wait;
	long rc = lxp_syscall(proc, (long)saved.data.hostfs.nr, (long)saved.data.hostfs.args[0],
			      (long)saved.data.hostfs.args[1], (long)saved.data.hostfs.args[2],
			      (long)saved.data.hostfs.args[3], (long)saved.data.hostfs.args[4],
			      (long)saved.data.hostfs.args[5]);
	if (rc == -LXP_EAGAIN && proc->wait.kind == LXP_WAIT_HOSTFS)
		return;
	/* A replay that routed to another wait (such as netfs) transfers wait
	 * ownership: keep the slot parked and mark progress so the next scan
	 * picks up the new wait policy. */
	if (proc->wait.kind != LXP_WAIT_NONE && proc->wait.kind != LXP_WAIT_HOSTFS) {
		scan->progress = 1;
		return;
	}
	/* An error before the provider (e.g. a sibling closed the fd) leaves its
	 * request uncollected; release it. No-op once collected. */
	lxp_hostfs_cancel(proc);
	(void)lxp_wait_complete(proc, LXP_WAIT_HOSTFS);
	int sig = lxp_signal_take_parked(proc, 0);
	if (sig) {
		lxp_deliver_signal_parked(slot, proc, sig, rc);
	} else {
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
	}
	scan->progress = 1;
}
#endif

#if LXP_ENABLE_NET
static void lxp_blocked_retry_socket(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_SOCKET || lxp_slot_runnable_load(slot))
		return;
	long rc = lxp_sock_retry(proc);
	if (rc != -LXP_EAGAIN) {
		(void)lxp_wait_complete(proc, LXP_WAIT_SOCKET);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
		scan->progress = 1;
	}
}
#endif

static void lxp_blocked_retry_poll(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_POLL || lxp_slot_runnable_load(slot))
		return;
	/* A signal may arrive between the signal scan and an evented retry.
	 * Give it a scan before an expired poll can restore the old mask. */
	if (proc->sigsuspend_active && lxp_pending_deliverable(proc)) {
		scan->progress = 1;
		return;
	}
	long rc = lxp_poll_retry(proc);
	if (rc != -LXP_EAGAIN) {
		(void)lxp_wait_complete(proc, LXP_WAIT_POLL);
		int sig = 0;
		if (proc->sigsuspend_active) {
			proc->sig_blocked = proc->sigsuspend_saved_mask;
			proc->sigsuspend_active = 0;
			sig = lxp_signal_take_parked(proc, 0);
		}
		if (sig)
			lxp_deliver_signal_parked(slot, proc, sig, rc);
		else
			(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
		scan->progress = 1;
	}
}

/* A poll timeout is a deadline like a sleep's: note it so the coordinator wakes
 * on time instead of at its socket tick, and answer an expired one outside the
 * fairness schedule. */
static void lxp_blocked_poll_deadline(int slot, lxp_proc_t *proc, uint64_t now,
				      struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_POLL || lxp_slot_runnable_load(slot))
		return;
	/* A masked poll can sleep solely for a signal or its timeout. */
	if (proc->sigsuspend_active)
		scan->any_busy = 1;
	uint64_t deadline = proc->wait.data.poll.deadline_us;
	if (deadline == UINT64_MAX)
		return;
	if (now >= deadline)
		lxp_blocked_retry_poll(slot, proc, scan);
	else
		lxp_blocked_note_deadline(scan, deadline);
}

#if LXP_ENABLE_NETFS
void lxp_blocked_complete_netfs_retry(int slot, lxp_proc_t *proc, long rc,
				      struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind == LXP_WAIT_NETFS)
		(void)lxp_wait_complete(proc, LXP_WAIT_NETFS);
	if (proc->intent.kind == LXP_INTENT_EXEC) {
		/*
		 * Unlike a normal execve, a remote exec publishes its intent from
		 * the coordinator after the 9P fetch completes. There is no
		 * returning SVC path to mark the slot, so expose the new primary
		 * event here.
		 */
		lxp_primary_slot_mark(slot);
	} else {
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
	}
	scan->progress = 1;
}

static void lxp_blocked_retry_netfs(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_NETFS || lxp_slot_runnable_load(slot))
		return;
	long rc = lxp_netfs_retry(proc);
	if (rc == -LXP_EAGAIN)
		return;
	lxp_blocked_complete_netfs_retry(slot, proc, rc, scan);
}
#endif

#if LXP_ENABLE_PTY
static void lxp_blocked_retry_pty(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_PTY || lxp_slot_runnable_load(slot))
		return;
	long rc = lxp_pty_retry(proc);
	if (rc != -LXP_EAGAIN) {
		(void)lxp_wait_complete(proc, LXP_WAIT_PTY);
		(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
		scan->progress = 1;
	}
}
#endif

/* Returns nonzero when ^Z kept this slot in its console wait and the caller
 * must skip the rest of this slot's retry policy. */
static int lxp_blocked_retry_console(int slot, lxp_proc_t *proc, struct lxp_blocked_scan *scan)
{
	if (proc->wait.kind != LXP_WAIT_CONSOLE || lxp_slot_runnable_load(slot) ||
	    !proc->console_poll || !lxp_console_input_ready(proc))
		return 0;

	uintptr_t buffer = proc->wait.data.io.buffer;
	size_t length = proc->wait.data.io.length;
	long rc = lxp_console_read(proc, 0, (void *)buffer, length);
	uint8_t ch = rc == 1 ? ((const volatile uint8_t *)(uintptr_t)buffer)[0] : 0;
	int sig = rc == 1 ? lxp_tty_signal_for(lxp_console_tty(), ch) : 0;
	if (sig == LXP_SIGTSTP) {
		lxp_console_signal_fg(sig);
		scan->progress = 1;
		return 1;
	}
	if (sig == LXP_SIGINT) {
		lxp_console_signal_fg(sig);
		rc = -LXP_EINTR;
	}
	(void)lxp_wait_complete(proc, LXP_WAIT_CONSOLE);
	(void)lxp_coordinator_complete_slot(lxp_slot_ref_at(slot), rc);
	scan->progress = 1;
	return 0;
}

/* Socket, poll and console readiness is announced by a coordinator post, not a
 * short tick, and a post brings one scan; pipe and pty peers run their writes,
 * reads and closes on the coordinator, which scans after them. While that scan
 * has no progress, retry these waits outside the selected class too, one
 * completion at most. The main pass handles signals first. Stopped and
 * exiting tasks stay parked. */
static void lxp_blocked_retry_evented(int selected, struct lxp_blocked_scan *scan)
{
	for (int slot = 0; slot < LXP_NSLOT && !scan->progress; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		lxp_wait_kind_t kind = proc->wait.kind;
		int cls = lxp_wait_service_class(kind);
		if (!proc->alive || proc->stopped || lxp_slot_runnable_load(slot) ||
		    proc->intent.kind == LXP_INTENT_EXIT || cls == selected ||
		    (cls != LXP_SERVICE_SOCKET && cls != LXP_SERVICE_CONSOLE &&
		     kind != LXP_WAIT_PIPE && kind != LXP_WAIT_PTY))
			continue;
		lxp_guest_view_t view;
		int rc = lxp_coordinator_guest_view_begin(slot, &view);
		if (rc != LXP_OK) {
			lxp_guest_view_failure(slot, rc);
			scan->progress = 1;
			continue;
		}
#if LXP_ENABLE_NET
		lxp_blocked_retry_socket(slot, proc, scan);
#endif
		lxp_blocked_retry_poll(slot, proc, scan);
		(void)lxp_blocked_retry_console(slot, proc, scan);
		lxp_blocked_retry_pipe(slot, proc, scan);
#if LXP_ENABLE_PTY
		lxp_blocked_retry_pty(slot, proc, scan);
#endif
		lxp_guest_view_end(&view);
	}
}

struct lxp_blocked_scan lxp_scan_blocked(uint64_t now)
{
	struct lxp_blocked_scan scan = {
		.next_deadline_us = UINT64_MAX,
	};
	uint8_t pending[LXP_SERVICE_COUNT] = {0};
	uint64_t oldest[LXP_SERVICE_COUNT];
	for (int cls = 0; cls < LXP_SERVICE_COUNT; cls++)
		oldest[cls] = UINT64_MAX;
	for (int slot = 0; slot < LXP_NSLOT; slot++) {
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (!proc->alive || lxp_slot_runnable_load(slot))
			continue;
		int cls = lxp_wait_service_class(proc->wait.kind);
		if (cls < 0)
			continue;
		uint64_t since = proc->wait.enqueued_us ? proc->wait.enqueued_us : now;
		pending[cls] = 1;
		if (since < oldest[cls])
			oldest[cls] = since;
	}
	/* Classify input under the wait masks before signals, deadlines or retries.
	 * Report progress only after service arbitration has had its usual turn. */
	int interrupted = lxp_console_poll_interrupts();
	int selected = lxp_blocked_service_select(pending, oldest, now);
	uint8_t *slot_cursor = g_lxp_rt.service.slot_cursor;
	int start_slot = selected >= 0 ? slot_cursor[selected] : 0;
#if LXP_ENABLE_FS
	int took_turn = 0;
#endif

	for (int pass = 0; pass < LXP_NSLOT; pass++) {
		int slot = (start_slot + pass) % LXP_NSLOT;
		lxp_proc_t *proc = lxp_slot_proc(slot);
		if (!proc->alive)
			continue;
		scan.any_alive = 1;
		lxp_guest_view_t view;
		int view_active = 0;
		if (!lxp_slot_runnable_load(slot)) {
			/* A rescan before the primary exit must not publish a stop. */
			if (proc->intent.kind == LXP_INTENT_EXIT)
				continue;
			int rc = lxp_coordinator_guest_view_begin(slot, &view);
			if (rc != LXP_OK) {
				lxp_guest_view_failure(slot, rc);
				scan.progress = 1;
				continue;
			}
			view_active = 1;
		}
		if (lxp_blocked_handle_stopped(slot, proc, &scan)) {
			if (view_active)
				lxp_guest_view_end(&view);
			continue;
		}
		if (lxp_slot_runnable_load(slot))
			scan.any_busy = 1;
		scan.wait_policy |= lxp_blocked_wait_policy(proc->wait.kind);

		/* A running process takes SIGALRM at its next syscall boundary; an armed
		 * alarm will wake a parked one, so it is not idle-stuck. An interval timer
		 * re-arms from its previous expiry, keeping its phase; missed periods are
		 * skipped with one SIGALRM, like Linux's hrtimer_forward(). */
		if (proc->alarm_deadline_us) {
			scan.any_busy = 1;
			if (now >= proc->alarm_deadline_us) {
				uint64_t interval = proc->alarm_interval_us;
				uint64_t next = interval ? proc->alarm_deadline_us + interval : 0;
				if (next && next <= now)
					next += (now - next) / interval * interval + interval;
				lxp_signal_post(proc, LXP_SIGALRM,
						(struct lxp_signal_source){.code = LXP_SI_KERNEL});
				proc->alarm_deadline_us = next;
			}
			lxp_blocked_note_deadline(&scan, proc->alarm_deadline_us);
		}
		if (lxp_blocked_handle_signal(slot, proc, &scan)) {
			if (view_active)
				lxp_guest_view_end(&view);
			continue;
		}
		/* An expired sleep or poll or a woken/timed-out futex wait is a cheap resume, so
		 * it is not subject to the fairness schedule. This also notes pending deadlines,
		 * which are complete only for a scan without progress (the only case the
		 * coordinator reads them). */
		if (!scan.progress) {
			lxp_blocked_retry_timer(slot, proc, now, &scan);
			lxp_blocked_retry_futex(slot, proc, now, &scan);
			lxp_blocked_poll_deadline(slot, proc, now, &scan);
#if LXP_ENABLE_FS
			took_turn = scan.progress;
#endif
		}
		if (!scan.progress && lxp_wait_service_class(proc->wait.kind) == selected) {
			lxp_blocked_retry_pipe(slot, proc, &scan);
#if LXP_ENABLE_DEV
			lxp_blocked_retry_device(slot, proc, &scan);
#endif
#if LXP_ENABLE_NET
			lxp_blocked_retry_socket(slot, proc, &scan);
#endif
			lxp_blocked_retry_poll(slot, proc, &scan);
#if LXP_ENABLE_NETFS
			lxp_blocked_retry_netfs(slot, proc, &scan);
#endif
#if LXP_ENABLE_FS
			lxp_blocked_retry_hostfs(slot, proc, &scan);
#endif
#if LXP_ENABLE_PTY
			lxp_blocked_retry_pty(slot, proc, &scan);
#endif
			(void)lxp_blocked_retry_console(slot, proc, &scan);
			if (scan.progress)
				slot_cursor[selected] = (uint8_t)((slot + 1) % LXP_NSLOT);
		}
		if (view_active)
			lxp_guest_view_end(&view);
	}
	if (selected >= 0 && !scan.progress)
		slot_cursor[selected] = (uint8_t)((start_slot + 1) % LXP_NSLOT);
	lxp_blocked_retry_evented(selected, &scan);
#if LXP_ENABLE_FS
	if (took_turn && selected == LXP_SERVICE_FS)
		lxp_fs_completion_ready(NULL); /* give the filesystem back its turn */
#endif

	if (interrupted)
		scan.progress = 1;
	return scan;
}
