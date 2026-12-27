/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Process and system syscalls: exit, identity, niceness,
 * process groups and sessions, resource limits, sysinfo, uname, getrandom, reboot and
 * child waits.
 */
#include "sys/lxp_sys.h"
#include "lxp_guest.h"
#include "lxp_internal.h"
#include "lxp_provider.h"
#include "lxp_linux_uapi.h"
#include <string.h>

/* reboot(2)/poweroff requests. Kept outside the coordinator so isolated syscall tests
 * do not need the run loop; accessors keep this policy out of the public RTOS seam. */
static uint8_t g_halt_requested;

void lxp_request_halt(void)
{
	g_halt_requested = 1;
}

void lxp_reset_halt_request(void)
{
	g_halt_requested = 0;
}

int lxp_halt_requested(void)
{
	return g_halt_requested != 0;
}

static long sys_exit(lxp_proc_t *p, int status, int group)
{
	(void)lxp_intent_exit(p, group);
	p->exit_status = status & 0xff;
	if (group && p->group) {
		p->group->exiting = 1;
		p->group->exit_status = p->exit_status;
	}
	p->exit_reason = LXP_EXIT_REASON_NORMAL;
	p->exit_signal = 0;
	p->exit_detail = 0;
	p->exit_address = 0;
	p->exit_pc = 0;
	p->exit_lr = 0;
	return 0;
}

/* Fill a guest buffer through the active host entropy provider. The port contract
 * is all-or-error: it returns LXP_OK only after writing every requested byte.
 * Missing entropy is ENOSYS for getrandom(2), but an already-open random device
 * reports EIO. A transient non-blocking provider maps to EAGAIN. */
long lxp_random_fill_guest(void *buf, size_t count, int unavailable_errno)
{
	if (count == 0u)
		return 0;
	/* The host can write through an uncached alias while the first/last cache
	 * line contains unrelated dirty guest bytes.  Publish those complete lines
	 * before the write so the post-write invalidate cannot discard adjacent
	 * guest data. */
	lxp_cache_clean(buf, count);
	int r = lxp_random_fill(buf, count);
	if (r == LXP_OK) {
		/* A Cortex-M host may write through a privileged uncached view while the
		 * guest maps the same RAM cacheable. Drop stale guest lines before resume. */
		lxp_cache_invalidate(buf, count);
		return (long)count;
	}
	if (r == LXP_ERR_WOULD_BLOCK)
		return -LXP_EAGAIN;
	if (r == LXP_ERR_NOT_SUPPORTED || r == LXP_ERR_NOT_REGISTERED)
		return -unavailable_errno;
	return -LXP_EIO;
}

/* getrandom: validate Linux flags and fill from the host entropy provider. */
static long sys_getrandom(lxp_proc_t *p, void *buf, size_t count, unsigned flags)
{
	const unsigned valid = LXP_GRND_NONBLOCK | LXP_GRND_RANDOM | LXP_GRND_INSECURE;
	if ((flags & ~valid) != 0u || (flags & (LXP_GRND_RANDOM | LXP_GRND_INSECURE)) ==
					      (LXP_GRND_RANDOM | LXP_GRND_INSECURE))
		return -LXP_EINVAL;
	if (count == 0u)
		return 0;
	if (!lxp_guest_access_ok(p, buf, count, 1))
		return -LXP_EFAULT;
	return lxp_random_fill_guest(buf, count, LXP_ENOSYS);
}

long lxp_sys_exit(lxp_proc_t *proc, const long a[6])
{
	return sys_exit(proc, (int)a[0], 0);
}

long lxp_sys_exit_group(lxp_proc_t *proc, const long a[6])
{
	return sys_exit(proc, (int)a[0], 1);
}

/* ---- libc-init / identity stubs: enough for a static uClibc program to start ---- */

long lxp_sys_getpid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return proc->group ? proc->group->tgid : proc->pid;
}

long lxp_sys_getppid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return proc->group ? proc->group->ppid : 0;
}

long lxp_sys_gettid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return proc->pid;
}

static int has_id(const struct lxp_ids *ids, uint32_t id)
{
	return id == ids->real || id == ids->effective || id == ids->saved;
}

static long set_id(struct lxp_ids *ids, int root, uint32_t id)
{
	if (id == UINT32_MAX)
		return -LXP_EINVAL;
	if (root)
		*ids = (struct lxp_ids){id, id, id};
	else if (id == ids->real || id == ids->saved)
		ids->effective = id;
	else
		return -LXP_EPERM;
	return 0;
}

static long set_reid(struct lxp_ids *ids, int root, uint32_t real, uint32_t effective)
{
	if (!root && real != UINT32_MAX && real != ids->real && real != ids->effective)
		return -LXP_EPERM;
	if (!root && effective != UINT32_MAX && !has_id(ids, effective))
		return -LXP_EPERM;
	if (effective != UINT32_MAX)
		ids->effective = effective;
	if (real != UINT32_MAX || (effective != UINT32_MAX && effective != ids->real))
		ids->saved = ids->effective;
	if (real != UINT32_MAX)
		ids->real = real;
	return 0;
}

static long set_resid(struct lxp_ids *ids, int root, uint32_t real, uint32_t effective,
		      uint32_t saved)
{
	if (!root && ((real != UINT32_MAX && !has_id(ids, real)) ||
		      (effective != UINT32_MAX && !has_id(ids, effective)) ||
		      (saved != UINT32_MAX && !has_id(ids, saved))))
		return -LXP_EPERM;
	if (real != UINT32_MAX)
		ids->real = real;
	if (effective != UINT32_MAX)
		ids->effective = effective;
	if (saved != UINT32_MAX)
		ids->saved = saved;
	return 0;
}

/* SVC permission checks can interrupt a deferred UID change. Publish the entire tuple
 * together so neither sender nor target exposes a partially changed identity. */
static long publish_uid(lxp_proc_t *proc, struct lxp_ids uid, long result)
{
	if (result)
		return result;
	int lock = g_lxp_os_ops && g_lxp_os_ops->core.crit_enter;
	lxp_critical_token_t token = lock ? g_lxp_os_ops->core.crit_enter() : 0;
	proc->group->uid = uid;
	if (lock)
		g_lxp_os_ops->core.crit_exit(token);
	return 0;
}

long lxp_sys_setuid(lxp_proc_t *proc, const long a[6])
{
	struct lxp_ids uid = proc->group->uid;
	long result = set_id(&uid, uid.effective == 0, (uint32_t)a[0]);
	return publish_uid(proc, uid, result);
}

long lxp_sys_setreuid(lxp_proc_t *proc, const long a[6])
{
	struct lxp_ids uid = proc->group->uid;
	long result = set_reid(&uid, uid.effective == 0, (uint32_t)a[0], (uint32_t)a[1]);
	return publish_uid(proc, uid, result);
}

long lxp_sys_setresuid(lxp_proc_t *proc, const long a[6])
{
	struct lxp_ids uid = proc->group->uid;
	long result =
		set_resid(&uid, uid.effective == 0, (uint32_t)a[0], (uint32_t)a[1], (uint32_t)a[2]);
	return publish_uid(proc, uid, result);
}

long lxp_sys_getuid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return (long)proc->group->uid.real;
}

long lxp_sys_geteuid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return (long)proc->group->uid.effective;
}

long lxp_sys_setgid(lxp_proc_t *proc, const long a[6])
{
	return set_id(&proc->group->gid, proc->group->uid.effective == 0, (uint32_t)a[0]);
}

long lxp_sys_setregid(lxp_proc_t *proc, const long a[6])
{
	return set_reid(&proc->group->gid, proc->group->uid.effective == 0, (uint32_t)a[0],
			(uint32_t)a[1]);
}

long lxp_sys_setresgid(lxp_proc_t *proc, const long a[6])
{
	return set_resid(&proc->group->gid, proc->group->uid.effective == 0, (uint32_t)a[0],
			 (uint32_t)a[1], (uint32_t)a[2]);
}

long lxp_sys_getgid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return (long)proc->group->gid.real;
}

long lxp_sys_getegid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return (long)proc->group->gid.effective;
}

static long get_resid(lxp_proc_t *proc, const long a[6], const struct lxp_ids *ids)
{
	const uint32_t values[] = {ids->real, ids->effective, ids->saved};
	for (int i = 0; i < 3; i++)
		if (!a[i] ||
		    !lxp_guest_access_ok(proc, (void *)(uintptr_t)a[i], sizeof(uint32_t), 1))
			return -LXP_EFAULT;
	for (int i = 0; i < 3; i++)
		if (lxp_guest_put_u32(proc, (uintptr_t)a[i], values[i]) != 0)
			return -LXP_EFAULT;
	return 0;
}

long lxp_sys_getresuid(lxp_proc_t *proc, const long a[6])
{
	return get_resid(proc, a, &proc->group->uid);
}

long lxp_sys_getresgid(lxp_proc_t *proc, const long a[6])
{
	return get_resid(proc, a, &proc->group->gid);
}

long lxp_sys_setgroups(lxp_proc_t *proc, const long a[6])
{
	lxp_thread_group_t *group = proc->group;
	if (group->uid.effective != 0)
		return -LXP_EPERM;
	uint32_t n = (uint32_t)a[0];
	if (n > LXP_MAX_GROUPS)
		return -LXP_EINVAL;
	uint32_t gids[LXP_MAX_GROUPS];
	size_t bytes = n * sizeof(*gids);
	if (n && (!a[1] || lxp_copy_from_guest(proc, gids, (uintptr_t)a[1], bytes) != 0))
		return -LXP_EFAULT;
	/* Sort the staged list, retaining duplicates, before replacing the old list. */
	for (uint32_t i = 0; i < n; i++) {
		uint32_t gid = gids[i];
		if (gid == UINT32_MAX)
			return -LXP_EINVAL;
		uint32_t j = i;
		while (j && gids[j - 1] > gid) {
			gids[j] = gids[j - 1];
			j--;
		}
		gids[j] = gid;
	}
	memcpy(group->groups, gids, bytes);
	group->ngroups = n;
	return 0;
}

long lxp_sys_getgroups(lxp_proc_t *proc, const long a[6])
{
	const lxp_thread_group_t *group = proc->group;
	int32_t capacity = (int32_t)a[0];
	uint32_t n = group->ngroups;
	if (capacity < 0 || (capacity && (uint32_t)capacity < n))
		return -LXP_EINVAL;
	if (capacity && n &&
	    (!a[1] ||
	     lxp_copy_to_guest(proc, (uintptr_t)a[1], group->groups, n * sizeof(uint32_t)) != 0))
		return -LXP_EFAULT;
	return (long)n;
}

long lxp_sys_nice(lxp_proc_t *proc, const long a[6])
{
	if ((int32_t)a[0] < 0 && proc->group->uid.effective != 0)
		return -LXP_EPERM;
	int64_t requested = (int64_t)lxp_proc_nice_get(proc) + (int32_t)a[0];
	lxp_proc_nice_set(proc, requested < -20	 ? -20
				: requested > 19 ? 19
						 : (int)requested);
	/* Linux's raw nice(2) syscall returns zero on success. Returning the
	 * resulting negative nice value would cross the -errno ABI boundary and
	 * make libc report a successful priority raise as an error. */
	return 0;
}

/* (policy): the Linux priority range; only the real-time policies have one. */
static long sched_prio_bound(int policy, long rt)
{
	if (policy == LXP_SCHED_FIFO || policy == LXP_SCHED_RR)
		return rt;
	if (policy == LXP_SCHED_OTHER || policy == LXP_SCHED_BATCH || policy == LXP_SCHED_IDLE ||
	    policy == LXP_SCHED_DEADLINE)
		return 0;
	return -LXP_EINVAL;
}

long lxp_sys_sched_get_priority_max(lxp_proc_t *proc, const long a[6])
{
	(void)proc;
	return sched_prio_bound((int)a[0], 99);
}

long lxp_sys_sched_get_priority_min(lxp_proc_t *proc, const long a[6])
{
	(void)proc;
	return sched_prio_bound((int)a[0], 1);
}

/* set the file-creation mask, return the previous (per-proc, inherited) */
long lxp_sys_umask(lxp_proc_t *proc, const long a[6])
{
	int old = proc->fs_context->umask;
	proc->fs_context->umask = (unsigned short)(a[0] & 0777);
	return old;
}

/* (pid, pgid) — job control: put a process into a group */
long lxp_sys_setpgid(lxp_proc_t *proc, const long a[6])
{
	int pid = (int)a[0], pgid = (int)a[1];
	if (pid == 0)
		pid = proc->group->tgid;
	if (pgid == 0)
		pgid = pid;
	if (pgid < 0)
		return -LXP_EINVAL;
	if (pid != proc->group->tgid)
		return lxp_child_setpgid(proc, pid, pgid);
	proc->group->pgid = pgid;
	return 0;
}

/* shell job control: the caller's process group */
long lxp_sys_getpgrp(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return proc->group->pgid;
}

/* Use the caller's task ID as the group ID. Sessions are not tracked. */
long lxp_sys_setsid(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	proc->group->pgid = proc->pid;
	return proc->pid;
}

/* Process-control and fs-mode setup, accepted and inert: prctl; sched_yield (a hint —
 * host preemption/admission owns fairness); fchmod/fchown32/chown32 (modes and
 * ownership are not tracked: login chmods the tty, dropbear chowns the pty over SSH).
 * CPU privilege remains engine-enforced (nPRIV/user). */
long lxp_sys_inert(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	(void)proc;
	return 0;
}

/* The limits LXP really has: the fd table, the process's fixed stack (it cannot grow) and
 * the task slots. RLIMIT_DATA is stored per thread group (fork copies it, exec keeps it) and
 * selects future pools. The rest read RLIM_INFINITY. */
static void rlimit_get(const lxp_proc_t *proc, uint32_t resource, uint64_t lim[2])
{
	uint64_t v = UINT64_MAX; /* RLIM64_INFINITY */
	switch (resource) {
	case 2: /* RLIMIT_DATA */
		lim[0] = proc->group->rlim_data[0];
		lim[1] = proc->group->rlim_data[1];
		return;
	case 3: /* RLIMIT_STACK */
		if (proc->mm && proc->stack_lo && proc->mm->region_hi > proc->stack_lo)
			v = proc->mm->region_hi - proc->stack_lo;
		break;
	case 6: /* RLIMIT_NPROC */
		v = LXP_NSLOT;
		break;
	case 7: /* RLIMIT_NOFILE */
		v = LXP_MAX_FDS;
		break;
	}
	lim[0] = lim[1] = v; /* rlim_cur, rlim_max */
}

/* (pid, resource, new_limit, old_limit) — for the caller only (0, its tgid or tid). A new
 * RLIMIT_DATA is stored; new values for the other limits are accepted (inert). getty/login
 * and dropbear query RLIMIT_NOFILE etc.; hush's ulimit sets through here. */
long lxp_sys_prlimit64(lxp_proc_t *proc, const long a[6])
{
	const uint32_t resource = (uint32_t)a[1];
	if (resource >= 16u) /* RLIM_NLIMITS */
		return -LXP_EINVAL;
	if ((int)a[0] != 0 && (int)a[0] != proc->group->tgid && (int)a[0] != proc->pid)
		return -LXP_EPERM;
	uint64_t lim[2];
	const uintptr_t unew = resource == 2 ? (uintptr_t)a[2] : 0;
	if (unew) { /* read new before old is written: they may alias */
		if (lxp_copy_from_guest(proc, lim, unew, sizeof(lim)) != 0)
			return -LXP_EFAULT;
		if (lim[0] > lim[1])
			return -LXP_EINVAL;
		if (proc->group->uid.effective != 0 && lim[1] > proc->group->rlim_data[1])
			return -LXP_EPERM;
	}
	uintptr_t uold = (uintptr_t)a[3];
	if (uold) {
		uint64_t old[2];
		rlimit_get(proc, resource, old);
		if (lxp_copy_to_guest(proc, uold, old, sizeof(old)) != 0)
			return -LXP_EFAULT;
	}
	if (unew) {
		proc->group->rlim_data[0] = lim[0];
		proc->group->rlim_data[1] = lim[1];
	}
	return 0;
}

/* (resource, rlim) — getrlimit with 32-bit fields: uClibc's sysconf(_SC_OPEN_MAX),
 * sysconf(_SC_ARG_MAX) and getdtablesize() call it. Same limits as prlimit64; like Linux,
 * a value that does not fit reads RLIM_INFINITY (~0UL). */
long lxp_sys_ugetrlimit(lxp_proc_t *proc, const long a[6])
{
	if ((uint32_t)a[0] >= 16u) /* RLIM_NLIMITS */
		return -LXP_EINVAL;
	uint64_t v[2];
	rlimit_get(proc, (uint32_t)a[0], v);
	const uint32_t lim[2] = {v[0] > UINT32_MAX ? UINT32_MAX : (uint32_t)v[0],
				 v[1] > UINT32_MAX ? UINT32_MAX : (uint32_t)v[1]};
	return lxp_copy_to_guest(proc, (uintptr_t)a[1], lim, sizeof(lim)) != 0 ? -LXP_EFAULT : 0;
}

/* uptime + ram totals (uptime/free read this) */
long lxp_sys_sysinfo(lxp_proc_t *proc, const long a[6])
{
	struct lxp_sysinfo {
		int32_t uptime;
		uint32_t loads[3];
		uint32_t totalram, freeram, sharedram, bufferram, totalswap, freeswap;
		uint16_t procs, pad;
		uint32_t totalhigh, freehigh, mem_unit;
		char _f[8];
	} info;
	LXP_STATIC_ASSERT(sizeof(struct lxp_sysinfo) == 64, "sysinfo ABI size drifted");
	struct lxp_sysinfo *si = &info;
	memset(si, 0, sizeof(*si));
	uint64_t ns = 0;
	lxp_time_ns(&ns);
	si->uptime = (int32_t)(ns / 1000000000ull);
	struct lxp_resource_stats resources;
	lxp_get_resource_stats(&resources);
	/* ARM's sysinfo fields are 32-bit. Pick the smallest power-of-two
	 * byte unit that represents the guest capacity. freeram is the
	 * effective capacity remaining after both slot and region limits. */
	uint64_t largest = resources.total_bytes > resources.available_bytes
				   ? resources.total_bytes
				   : resources.available_bytes;
	uint32_t unit = 1;
	while (largest / unit > UINT32_MAX && unit <= UINT32_MAX / 2u)
		unit *= 2u;
	uint64_t total_units = resources.total_bytes / unit;
	uint64_t free_units = resources.available_bytes / unit;
	si->totalram = (uint32_t)(total_units > UINT32_MAX ? UINT32_MAX : total_units);
	si->freeram = (uint32_t)(free_units > UINT32_MAX ? UINT32_MAX : free_units);
	si->mem_unit = unit;
	/* The coordinator contributes its aggregate without exposing the
	 * writable process table to syscall subsystems. Direct host tests
	 * have no coordinator, so retain one for the caller. */
	unsigned live = resources.processes;
	si->procs = (uint16_t)(live > UINT16_MAX ? UINT16_MAX : (live ? live : 1u));
	return lxp_copy_to_guest(proc, (uintptr_t)a[0], si, sizeof(*si)) != 0 ? -LXP_EFAULT : 0;
}

long lxp_sys_uname(lxp_proc_t *proc, const long a[6])
{
	/* struct utsname: 6 fixed 65-byte fields (sysname, nodename, release,
	 * version, machine, domainname). The shell reads these at startup. */
	const lxp_identity_t id = lxp_identity();
	const char *const f[6] = {"Linux",  id.nodename, "6.1.0", lxp_system_version(),
				  "armv7l", "(none)"};
	char u[6 * 65];
	memset(u, 0, sizeof(u));
	for (int i = 0; i < 6; i++) {
		size_t l = 0;
		while (l < 64 && f[i][l])
			l++;
		memcpy(u + i * 65, f[i], l);
	}
	return lxp_copy_to_guest(proc, (uintptr_t)a[0], u, sizeof(u)) != 0 ? -LXP_EFAULT : 0;
}

/* (buf, count, flags) */
long lxp_sys_getrandom(lxp_proc_t *proc, const long a[6])
{
	return sys_getrandom(proc, (void *)(uintptr_t)a[0], (size_t)a[1], (unsigned)a[2]);
}

/* reboot(magic1, magic2, cmd, arg) — cmd is a2 */
long lxp_sys_reboot(lxp_proc_t *proc, const long a[6])
{
	if (!proc->group || proc->group->uid.effective != 0)
		return -LXP_EPERM;
	unsigned cmd = (unsigned)a[2];
	/* Only an actual halt/poweroff/restart stops the system; init calls
	 * reboot(CAD_OFF=0) at startup to disable Ctrl-Alt-Del — a no-op here. */
	if (cmd == 0x01234567u /* RESTART */ || cmd == 0xcdef0123u /* HALT */ ||
	    cmd == 0x4321fedcu /* POWER_OFF */ || cmd == 0xa1b2c3d4u /* RESTART2 */) {
		lxp_request_halt();
		(void)lxp_intent_exit(proc, 0);
		proc->exit_status = 0;
		proc->exit_reason = LXP_EXIT_REASON_NORMAL;
	}
	return 0;
}

struct lxp_child_info lxp_make_child_info(int pid, uint32_t uid, int kind, int value)
{
	struct lxp_child_info info = {.signo = LXP_SIGCHLD, .pid = pid, .uid = uid};
	if (kind == LXP_CHILD_STOPPED) {
		info.code = LXP_CLD_STOPPED;
		info.status = value;
	} else if (kind == LXP_CHILD_CONTINUED) {
		info.code = LXP_CLD_CONTINUED;
		info.status = LXP_SIGCONT;
	} else if (value & 0x7f) {
		info.code = LXP_CLD_KILLED;
		info.status = value & 0x7f;
	} else {
		info.code = LXP_CLD_EXITED;
		info.status = (value >> 8) & 0xff;
	}
	return info;
}

int lxp_child_wait_status(int kind, int value)
{
	if (kind == LXP_CHILD_CONTINUED)
		return LXP_WSTATUS_CONTINUED;
	return kind == LXP_CHILD_STOPPED ? lxp_encode_wstopped(value) : value;
}

static int child_result(lxp_proc_t *proc, const struct lxp_child_wait *wait, int pid, uint32_t uid,
			int kind, int value)
{
	if (wait->waitid) {
		struct lxp_child_info info = {0};
		if (pid)
			info = lxp_make_child_info(pid, uid, kind, value);
		return wait->status ? lxp_copy_to_guest(proc, wait->status, &info, sizeof(info))
				    : 0;
	}
	if (pid && wait->status)
		(void)lxp_guest_put_u32(proc, wait->status, lxp_child_wait_status(kind, value));
	return pid;
}

static long wait_child(lxp_proc_t *proc, struct lxp_child_wait child)
{
	size_t size = child.waitid ? LXP_SIGINFO_SIZE : sizeof(int);
	if (child.status && !lxp_guest_access_ok(proc, (void *)child.status, size, 1))
		return -LXP_EFAULT;
	lxp_thread_group_t *group = proc->group;
	if (!group)
		return -LXP_ECHILD;
	/* Queued records take precedence over overflow stops and continues in slot order. */
	for (int i = 0; i < group->child_count; i++) {
		int kind = group->child_kind[i];
		if (!lxp_wait_selects(&child, kind))
			continue;
		int pid = group->child_pid[i];
		int pgid = group->child_pgid[i];
		if (kind == LXP_CHILD_STOPPED && child.pgid)
			pgid = lxp_child_pgid(group->tgid, pid);
		if (!lxp_wait_sees(&child, pid, pgid, group->child_clone[i]))
			continue;
		uint32_t uid = group->child_uid[i];
		int code = group->child_status[i];
		if (!(child.options & LXP_WNOWAIT))
			lxp_child_record_drop(group, i);
		return child_result(proc, &child, pid, uid, kind, code);
	}
	if (child.options & (LXP_WSTOPPED | LXP_WCONTINUED)) {
		int kind, value;
		uint32_t uid;
		int pid = lxp_child_take_live(proc, &child, &kind, &value, &uid);
		if (pid)
			return child_result(proc, &child, pid, uid, kind, value);
	}
	if (!lxp_child_waitable(proc, &child))
		return -LXP_ECHILD;
	if (child.options & LXP_WNOHANG)
		return child_result(proc, &child, 0, 0, 0, 0);
	lxp_wait_t wait = {
		.kind = LXP_WAIT_CHILD,
		.data.child = child,
	};
	return lxp_wait_park(proc, &wait);
}

#define WAIT_FLAGS \
	(LXP_WNOHANG | LXP_WUNTRACED | LXP_WCONTINUED | LXP_WNOTHREAD | LXP_WALL | LXP_WCLONE)

long lxp_sys_wait4(lxp_proc_t *proc, const long a[6])
{
	int options = (int)a[2];
	if ((uint32_t)options & ~WAIT_FLAGS)
		return -LXP_EINVAL;
	int wpid = (int)a[0];
	if (wpid == INT32_MIN)
		return -LXP_ESRCH;
	struct lxp_child_wait child = {
		.pid = wpid > 0 ? wpid : 0,
		.pgid = wpid == 0 && proc->group ? proc->group->pgid : (wpid < -1 ? -wpid : 0),
		.options = options,
		.status = (uintptr_t)a[1],
	};
	return wait_child(proc, child);
}

long lxp_sys_waitid(lxp_proc_t *proc, const long a[6])
{
	int type = (int)a[0], id = (int)a[1], options = (int)a[3];
	if (a[4] || ((uint32_t)options & ~(WAIT_FLAGS | LXP_WEXITED | LXP_WNOWAIT)) ||
	    !(options & (LXP_WEXITED | LXP_WSTOPPED | LXP_WCONTINUED)))
		return -LXP_EINVAL;
	struct lxp_child_wait child = {
		.options = options,
		.waitid = 1,
		.status = (uintptr_t)a[2],
	};
	switch (type) {
	case LXP_P_ALL:
		break;
	case LXP_P_PID:
		if (id <= 0)
			return -LXP_EINVAL;
		child.pid = id;
		break;
	case LXP_P_PGID:
		if (id < 0)
			return -LXP_EINVAL;
		child.pgid = id == 0 && proc->group ? proc->group->pgid : id;
		break;
	default:
		return -LXP_EINVAL;
	}
	return wait_child(proc, child);
}

long lxp_sys_set_tid_address(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	return proc->pid; /* the caller's tid */
}

long lxp_sys_set_robust_list(lxp_proc_t *proc, const long a[6])
{
	(void)a;
	(void)proc;
	return 0;
}
