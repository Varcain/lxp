/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Signal syscalls: dispositions, the blocked mask, sigsuspend and
 * sigtimedwait. Delivery itself is the coordinator's (src/lxp_signal.c).
 */
#include "sys/lxp_sys.h"
#include "lxp_guest.h"
#include "lxp_internal.h"
#include "lxp_provider.h"
#include "signal/lxp_signal_policy.h"
#include "lxp_linux_uapi.h"

long lxp_sys_rt_sigaction(lxp_proc_t *proc, const long a[6])
{
	/* Record the per-signal disposition; the engine seam delivers it.
	 * struct sigaction: sa_handler@0, sa_flags@4, sa_restorer@8, sa_mask@12. */
	int sig = (int)a[0];
	if (sig < 1 || sig >= LXP_NSIG || a[3] != 8)
		return -LXP_EINVAL;
	uintptr_t uact = (uintptr_t)a[1], uoact = (uintptr_t)a[2];
	/* Read the new action before writing the old one: the guest may pass one struct
	 * as both. */
	uint32_t act[5];
	if (uact && lxp_copy_from_guest(proc, act, uact, sizeof(act)) != 0)
		return -LXP_EFAULT;
	/* As on Linux, SIGKILL and SIGSTOP keep their default action; only reading it is allowed. */
	if (uact && (sig == LXP_SIGKILL || sig == LXP_SIGSTOP))
		return -LXP_EINVAL;
	if (uoact && !lxp_guest_access_ok(proc, (void *)uoact, sizeof(act), 1))
		return -LXP_EFAULT;
	int info = uact && (act[1] & LXP_SA_SIGINFO);
	if (info && act[0] > LXP_SIG_IGN && lxp_signal_reserve_snapshots(proc) != LXP_OK)
		return -LXP_ENOMEM;
	if (uoact) {
		uintptr_t restorer = lxp_sig_restorer_get(proc, sig);
		uint32_t oflags =
			(lxp_sig_has_info(proc, sig) ? LXP_SA_SIGINFO : 0u) |
			(lxp_sig_restarts(proc, sig) ? LXP_SA_RESTART : 0u) |
			(restorer ? LXP_SA_RESTORER : 0u) |
			(sig == LXP_SIGCHLD && lxp_sig_nocldwait(proc) ? LXP_SA_NOCLDWAIT : 0u) |
			(sig == LXP_SIGCHLD && lxp_sig_nocldstop(proc) ? LXP_SA_NOCLDSTOP : 0u);
		uint64_t mask = proc->sighand->mask[sig];
		const uint32_t old[5] = {(uint32_t)lxp_sig_handler_get(proc, sig), oflags,
					 (uint32_t)restorer, (uint32_t)mask,
					 (uint32_t)(mask >> 32)};
		if (lxp_copy_to_guest(proc, uoact, old, sizeof(old)) != 0)
			return -LXP_EFAULT;
	}
	if (uact) {
		/* A sibling can deliver inline from SVC using this shared table. */
		int lock = g_lxp_os_ops && g_lxp_os_ops->core.crit_enter;
		lxp_critical_token_t token = lock ? g_lxp_os_ops->core.crit_enter() : 0;
		proc->sighand->handler[sig] = act[0];
		uint64_t mask = act[3] | ((uint64_t)act[4] << 32);
		proc->sighand->mask[sig] = mask &
					   ~(lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP));
		if (act[0] > LXP_SIG_IGN) {
			if (info)
				proc->sighand->info_restorer = act[2];
			else
				proc->sighand->restorer = act[2];
		}
		if (info)
			proc->sighand->siginfo |= lxp_sig_bit(sig);
		else
			proc->sighand->siginfo &= ~lxp_sig_bit(sig);
		if (act[1] & LXP_SA_RESTART)
			proc->sighand->restart |= lxp_sig_bit(sig);
		else
			proc->sighand->restart &= ~lxp_sig_bit(sig);
		if (sig == LXP_SIGCHLD) {
			proc->sighand->nocldwait = (act[1] & LXP_SA_NOCLDWAIT) != 0;
			proc->sighand->nocldstop = (act[1] & LXP_SA_NOCLDSTOP) != 0;
		}
		if (lock)
			g_lxp_os_ops->core.crit_exit(token);
		if (lxp_sig_swallowed(proc, sig))
			lxp_signal_discard_group(proc, sig);
	}
	return 0;
}

/* (how, set, oldset, sigsetsize) */
long lxp_sys_rt_sigprocmask(lxp_proc_t *proc, const long a[6])
{
	int how = (int)a[0];
	uintptr_t uset = (uintptr_t)a[1];
	uintptr_t uold = (uintptr_t)a[2];
	size_t sz = (size_t)a[3]; /* bytes of the guest sigset_t (8 for the 64-bit mask) */
	if (sz > 8)
		return -LXP_EINVAL;
	if (uset && !lxp_guest_access_ok(proc, (void *)uset, sz, 0))
		return -LXP_EFAULT;
	if (uold && !lxp_guest_access_ok(proc, (void *)uold, sz, 1))
		return -LXP_EFAULT;
	/* Read the new set BEFORE writing oldset — the guest may alias them, the legal
	 * sigprocmask(SIG_SETMASK, &m, &m) swap — and validate `how` up front so an invalid
	 * value has no side effects. */
	uint64_t nv = 0;
	if (uset) {
		if (how != LXP_SIG_BLOCK && how != LXP_SIG_UNBLOCK &&
		    how != LXP_SIG_SETMASK)
			return -LXP_EINVAL;
		uint32_t w[2] = {0, 0};
		if (lxp_copy_from_guest(proc, w, uset, sz) != 0)
			return -LXP_EFAULT;
		if (sz >= 4)
			nv |= (uint64_t)w[0];
		if (sz >= 8)
			nv |= (uint64_t)w[1] << 32;
	}
	uint64_t old = proc->sig_blocked;
	if (uold) { /* report the previous mask, low word then high, within sigsetsize */
		const uint32_t ow[2] = {(uint32_t)old, (uint32_t)(old >> 32)};
		size_t n = sz >= 8 ? 8u : sz >= 4 ? 4u : 0u;
		if (n && lxp_copy_to_guest(proc, uold, ow, n) != 0)
			return -LXP_EFAULT;
	}
	if (uset) {
		proc->sig_blocked = how == LXP_SIG_BLOCK     ? old | nv
				    : how == LXP_SIG_UNBLOCK ? old & ~nv
							     : nv; /* LXP_SIG_SETMASK */
		/* SIGKILL and SIGSTOP can never be blocked. */
		proc->sig_blocked &= ~(lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP));
	}
	return 0;
}

/* ARM kernel sigset_t is two words. SIGKILL and SIGSTOP are never blockable. */
int lxp_wait_mask_read(const lxp_proc_t *proc, uintptr_t uset, size_t size, uint64_t *mask)
{
	uint32_t w[2];
	if (size != sizeof(w))
		return -LXP_EINVAL;
	if (!uset || lxp_copy_from_guest(proc, w, uset, sizeof(w)) != 0)
		return -LXP_EFAULT;
	*mask = (uint64_t)w[0] | ((uint64_t)w[1] << 32);
	*mask &= ~(lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP));
	return 0;
}

void lxp_wait_mask_install(lxp_proc_t *proc, uint64_t mask)
{
	proc->sigsuspend_saved_mask = proc->sig_blocked;
	proc->sig_blocked = mask;
	proc->sigsuspend_active = 1;
}

/* (unewset, sigsetsize) */
long lxp_sys_rt_sigsuspend(lxp_proc_t *proc, const long a[6])
{
	/* Install the wait mask (LinuxThreads unblocks its restart signal only here) and park as
	 * pause() does, even with a signal already pending: the parked-signal scan gives Linux's
	 * outcome. An ignored or dropped signal keeps the wait, a stop keeps it across SIGCONT,
	 * and a caught one returns -EINTR through a handler frame that restores the prior mask. */
	uint64_t mask;
	int rc = lxp_wait_mask_read(proc, (uintptr_t)a[0], (size_t)a[1], &mask);
	if (rc)
		return rc;
	lxp_wait_t wait = {.kind = LXP_WAIT_SIGSUSPEND};
	if (lxp_wait_begin(proc, &wait) != 0)
		return -LXP_EAGAIN;
	lxp_wait_mask_install(proc, mask);
	return -LXP_EINTR;
}

/* () -- sleep until a signal runs a handler or ends the process. The coordinator's
 * parked-signal scan decides, so an ignored, blocked or stop signal keeps the wait as on
 * Linux; a handler makes the call return -EINTR. */
long lxp_sys_pause(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	lxp_wait_t wait = {.kind = LXP_WAIT_SIGSUSPEND};
	return lxp_wait_begin(proc, &wait) != 0 ? -LXP_EAGAIN : -LXP_EINTR;
}

/* A kill in SVC can update even a parked task's pending mask. */
int lxp_signal_take_matching(lxp_proc_t *proc, uint64_t set)
{
	int lock = g_lxp_os_ops && g_lxp_os_ops->core.crit_enter;
	lxp_critical_token_t token = lock ? g_lxp_os_ops->core.crit_enter() : 0;
	uint64_t ready = proc->pending_sigs & set;
	if (ready)
		proc->pending_sigs &= ~(ready & -ready);
	if (lock)
		g_lxp_os_ops->core.crit_exit(token);
	return ready ? __builtin_ctzll(ready) + 1 : 0;
}

/* (set, info, timeout, sigsetsize) */
long lxp_sys_rt_sigtimedwait_time64(lxp_proc_t *proc, const long a[6])
{
	uint64_t set;
	int rc = lxp_wait_mask_read(proc, (uintptr_t)a[0], (size_t)a[3], &set);
	if (rc)
		return rc;
	int64_t ts[2];
	if (a[2]) {
		if (lxp_guest_get_timespec64(proc, (uintptr_t)a[2], ts) != 0)
			return -LXP_EFAULT;
		if (ts[0] < 0 || ts[1] < 0 || ts[1] >= 1000000000)
			return -LXP_EINVAL;
	}

	/* Only the signal number is returned. siginfo output is not implemented. */
	int sig = lxp_signal_take_matching(proc, set);
	if (sig)
		return sig;
	if (a[2] && !ts[0] && !ts[1])
		return -LXP_EAGAIN;
	lxp_wait_t wait = {
		.kind = LXP_WAIT_SIGSUSPEND,
		.op = LXP_SIGW_TIMED,
		.data.signal.set = set,
		.data.signal.deadline_us = a[2] ? lxp_relative_deadline_us(ts) : 0,
	};
	return lxp_wait_park(proc, &wait);
}
