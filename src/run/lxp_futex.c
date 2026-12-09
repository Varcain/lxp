/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * futex(2) for co-running CLONE_VM threads: waits park in the coordinator and wakes mark
 * the matching waiters for it to resume.
 */
#include "lxp_guest.h"
#include "lxp_internal.h"
#include "lxp_provider.h"
#include "lxp_run_internal.h"
#include "run/lxp_coordinator.h"
#include "run/lxp_runtime_store.h"

/* Another live thread shares this proc's address space (a co-running CLONE_VM thread or its
 * creator) — the only case where a parked FUTEX_WAIT could ever be woken. Without one, an
 * untimed wait would deadlock, so the futex handler returns -EAGAIN instead of parking. */
int lxp_futex_has_corunner(const lxp_proc_t *proc)
{
	if (!proc || !proc->mm)
		return 0;
	/* A suspended vfork parent shares our region but is frozen until we exec/exit, so it can
	 * never FUTEX_WAKE us — exclude it (proc->vfork_parent.index), or a vfork child's libc
	 * futex would park forever instead of failing with -EAGAIN and making progress. */
	int vp = proc->vfork_parent.index;
	for (int s = 0; s < LXP_NSLOT; s++) {
		const lxp_proc_t *q = &g_lxp_rt.slots[s].proc;
		if (q != proc && q->alive && q->mm == proc->mm && s != vp)
			return 1;
	}
	return 0;
}

/* futex(2): a uaddr-keyed wait/wake over the shared region of co-running threads. FUTEX_WAIT
 * parks the caller when *uaddr still equals the expected value AND it has a timeout or a
 * co-runner exists to wake it (else -EAGAIN); FUTEX_WAKE marks up to `val` matching waiters and asks the coordinator to
 * resume them (with 0). Other ops fail with -ENOSYS. Intercepted here (not in the dispatch
 * switch) because the wake path needs the coordinator's proc table + event_post. */
void lxp_futex(struct lxp_frame *f, lxp_proc_t *proc, int is_time64)
{
	uintptr_t uaddr = (uintptr_t)f->r[0];
	/* Linux's FUTEX_CMD_MASK: strip only FUTEX_PRIVATE_FLAG (128) and FUTEX_CLOCK_REALTIME
	 * (256), so any other high bit leaves an unknown op. */
	int op = (int)(f->r[1] & ~(128u | 256u));
	uint32_t val = (uint32_t)f->r[2];

	if ((f->r[1] & 256u) && op != 9) { /* as Linux: CLOCK_REALTIME only with WAIT_BITSET */
		f->r[0] = (uint32_t)-LXP_ENOSYS;
		return;
	}

	if (op == 0 || op == 9) { /* FUTEX_WAIT / FUTEX_WAIT_BITSET */
		/* Optional timeout (arg4), read and checked first as on Linux: FUTEX_WAIT is
		 * relative, FUTEX_WAIT_BITSET absolute (against our monotonic clock; a
		 * CLOCK_REALTIME absolute is approximated). Without it the wait is infinite. */
		uintptr_t utimeout = (uintptr_t)f->r[3];
		int64_t sec = 0, nsec = 0;
		if (utimeout) {
			if (is_time64) {
				int64_t t[2];
				if (lxp_copy_from_guest(proc, t, utimeout, sizeof(t)) != 0) {
					f->r[0] = (uint32_t)-LXP_EFAULT;
					return;
				}
				sec = t[0];
				nsec = t[1];
			} else {
				int32_t t[2];
				if (lxp_copy_from_guest(proc, t, utimeout, sizeof(t)) != 0) {
					f->r[0] = (uint32_t)-LXP_EFAULT;
					return;
				}
				sec = t[0];
				nsec = t[1];
			}
			if (sec < 0 || nsec < 0 || nsec >= 1000000000) {
				f->r[0] = (uint32_t)-LXP_EINVAL;
				return;
			}
		}
		uint32_t observed;
		if (lxp_guest_get_u32(proc, uaddr, &observed) != 0) {
			f->r[0] = (uint32_t)-LXP_EFAULT;
			return;
		}
		if (observed != val) {
			f->r[0] = (uint32_t)-LXP_EAGAIN; /* value already moved: do not sleep */
			return;
		}
		if (!utimeout && !lxp_futex_has_corunner(proc)) {
			/* untimed and single-threaded: retry the userspace lock */
			f->r[0] = (uint32_t)-LXP_EAGAIN;
			return;
		}
		/* A timed wait parks even alone: the coordinator resumes it with -ETIMEDOUT at
		 * the deadline, or a signal interrupts it. A deadline already reached (a zero
		 * relative or past absolute timeout) times out at once. */
		uint64_t deadline = 0;
		if (utimeout) {
			uint64_t now = 0;
			lxp_time_us(&now);
			uint64_t ts_us = (uint64_t)sec * 1000000ull + (uint64_t)nsec / 1000ull;
			deadline = (op == 0) ? now + ts_us : ts_us;
			if (deadline <= now) {
				f->r[0] = (uint32_t)-LXP_ETIMEDOUT;
				return;
			}
		}
		lxp_wait_t wait = {
			.kind = LXP_WAIT_FUTEX,
			.data.futex.uaddr = uaddr,
			.data.futex.deadline_us = deadline,
		};
		if (lxp_wait_begin(proc, &wait) != 0) {
			f->r[0] = (uint32_t)-LXP_EAGAIN;
			return;
		}
		/* the coordinator parks us; FUTEX_WAKE / timeout resumes us */
		lxp_park_frame(f, proc);
		return;
	}
	if (op == 1 || op == 10) { /* FUTEX_WAKE / FUTEX_WAKE_BITSET */
		uint32_t woken = 0;
		for (int s = 0; s < LXP_NSLOT && woken < val; s++) {
			lxp_proc_t *q = &g_lxp_rt.slots[s].proc;
			/* !woken: a waiter already marked by an earlier WAKE (not yet resumed by
			 * the coordinator) must not be woken — or counted — twice. */
			if (q->alive && q->wait.kind == LXP_WAIT_FUTEX &&
			    !q->wait.data.futex.woken && q->wait.data.futex.uaddr == uaddr) {
				q->wait.data.futex.woken = 1;
				woken++;
			}
		}
		if (woken && g_lxp_os_ops && g_lxp_os_ops->core.event_post)
			g_lxp_os_ops->core.event_post();
		f->r[0] = woken;
		return;
	}
	/* REQUEUE, WAKE_OP and the PI ops are not implemented. Success would lose
	 * their wakeups or grant a lock; -ENOSYS makes libc fall back. */
	f->r[0] = (uint32_t)-LXP_ENOSYS;
}
