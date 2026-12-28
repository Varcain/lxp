/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Time syscalls: clocks, gettimeofday, the sleeps (a timer wait the coordinator
 * resumes), the real-time interval timer behind alarm(), and times().
 */
#include "sys/lxp_sys.h"
#include "lxp_guest.h"
#include "lxp_internal.h"
#include "lxp_linux_uapi.h"

/* There is no RTC: the wall clock starts at a fixed base epoch (~2026-06-23) + uptime and
 * moves when clock_settime or settimeofday sets it. The offset lasts as long as the host,
 * like tmpfs. */
#define LXP_BOOT_EPOCH_NS (1782172800ll * 1000000000ll)
#define LXP_NS_PER_SEC 1000000000ll

/* Use modulo 2^64 arithmetic so the offset can represent wall time minus a larger uptime. */
static uint64_t g_realtime_offset_ns = LXP_BOOT_EPOCH_NS;

static uint64_t uptime_ns(void)
{
	uint64_t ns = 0;
	lxp_time_ns(&ns);
	return ns;
}

/* Read clock @p clockid: 0, or -EINVAL for an id LXP does not serve: the alarm clocks 8 and 9
 * (no RTC), unassigned ids and the negative CPU-clock encodings. REALTIME(0),
 * REALTIME_COARSE(5) and TAI(11, no leap offset) read the wall clock; MONOTONIC(1), the
 * CPU-time clocks (2, 3), MONOTONIC_RAW(4), MONOTONIC_COARSE(6) and
 * BOOTTIME(7) read uptime. */
static long now_sec_nsec(int clockid, uint64_t *sec, uint32_t *nsec)
{
	uint64_t ns = uptime_ns();
	if (clockid == 0 || clockid == 5 || clockid == 11)
		ns += g_realtime_offset_ns;
	else if (clockid < 1 || clockid > 7)
		return -LXP_EINVAL;
	*sec = ns / LXP_NS_PER_SEC;
	*nsec = (uint32_t)(ns % LXP_NS_PER_SEC);
	return 0;
}

static int can_set_realtime(const lxp_proc_t *proc)
{
	return proc->group && proc->group->uid.effective == 0;
}

/* Validate the time before checking permission to change the shared wall clock. */
static long set_realtime(const lxp_proc_t *proc, int64_t sec, int64_t nsec)
{
	if (sec < 0 || sec > INT64_MAX / LXP_NS_PER_SEC - 1 || nsec < 0 || nsec >= LXP_NS_PER_SEC)
		return -LXP_EINVAL;
	if (!can_set_realtime(proc))
		return -LXP_EPERM;
	g_realtime_offset_ns = (uint64_t)(sec * LXP_NS_PER_SEC + nsec) - uptime_ns();
	return 0;
}

uint64_t lxp_relative_deadline_us(const int64_t ts[2])
{
	/* Round up to microseconds. Leave room for the coordinator's ms rounding. */
	uint64_t now_us = 0;
	lxp_time_us(&now_us);
	uint64_t fraction = (uint64_t)(ts[1] + 999) / 1000;
	uint64_t deadline = INT64_MAX;
	if (now_us <= deadline - fraction &&
	    (uint64_t)ts[0] <= (deadline - fraction - now_us) / 1000000)
		deadline = now_us + (uint64_t)ts[0] * 1000000 + fraction;
	return deadline;
}

/* Sample a supported clock once. Zero means the target has already been reached. */
uint64_t lxp_absolute_deadline_us(int clockid, const int64_t ts[2])
{
	uint64_t sec;
	uint32_t nsec;
	if (now_sec_nsec(clockid, &sec, &nsec) != 0)
		return 0;
	int64_t remaining[2] = {ts[0] - (int64_t)sec, ts[1] - nsec};
	if (remaining[1] < 0) {
		remaining[0]--;
		remaining[1] += LXP_NS_PER_SEC;
	}
	if (remaining[0] < 0 || (remaining[0] == 0 && remaining[1] == 0))
		return 0;
	return lxp_relative_deadline_us(remaining);
}

static long sleep_for(lxp_proc_t *proc, int clockid, int flags, uintptr_t reqp, int time64)
{
	if (clockid == -6) /* uClibc encodes CLOCK_PROCESS_CPUTIME_ID this way */
		clockid = 2;
	if (clockid >= 3 && clockid <= 6)
		return -LXP_EOPNOTSUPP;
	if (clockid < 0 || (clockid > 9 && clockid != 11))
		return -LXP_EINVAL;

	int64_t ts[2];
	if (time64) {
		if (lxp_guest_get_timespec64(proc, reqp, ts) != 0)
			return -LXP_EFAULT;
	} else {
		int32_t t[2];
		if (lxp_copy_from_guest(proc, t, reqp, sizeof(t)) != 0)
			return -LXP_EFAULT;
		ts[0] = t[0];
		ts[1] = t[1];
	}
	if (ts[0] < 0 || ts[1] < 0 || ts[1] >= LXP_NS_PER_SEC)
		return -LXP_EINVAL;
	if (clockid == 8 || clockid == 9) /* no RTC for alarm clocks */
		return -LXP_EOPNOTSUPP;

	uint64_t deadline;
	if (flags & 1) { /* TIMER_ABSTIME */
		deadline = lxp_absolute_deadline_us(clockid, ts);
		if (!deadline)
			return 0;
	} else {
		deadline = lxp_relative_deadline_us(ts);
	}

	lxp_wait_t wait = {
		.kind = LXP_WAIT_TIMER,
		.data.timer.deadline_us = deadline,
	};
	return lxp_wait_park(proc, &wait);
}

/* (clockid, struct timespec*) — 32-bit time_t */
long lxp_sys_clock_gettime(lxp_proc_t *proc, const long a[6])
{
	uint64_t sec;
	uint32_t nsec;
	if (now_sec_nsec((int)a[0], &sec, &nsec) != 0)
		return -LXP_EINVAL;
	const int32_t ts[2] = {(int32_t)sec, (int32_t)nsec};
	return lxp_copy_to_guest(proc, (uintptr_t)a[1], ts, sizeof(ts)) != 0 ? -LXP_EFAULT : 0;
}

/* (clockid, struct __kernel_timespec*) — 64-bit */
long lxp_sys_clock_gettime64(lxp_proc_t *proc, const long a[6])
{
	uint64_t sec;
	uint32_t nsec;
	if (now_sec_nsec((int)a[0], &sec, &nsec) != 0)
		return -LXP_EINVAL;
	const int64_t ts[2] = {(int64_t)sec, (int64_t)nsec};
	return lxp_copy_to_guest(proc, (uintptr_t)a[1], ts, sizeof(ts)) != 0 ? -LXP_EFAULT : 0;
}

/* (clockid, struct timespec*) — 32-bit time_t. Every served clock reports 1 ns, the
 * Linux high-resolution answer; a NULL res only checks the id. */
long lxp_sys_clock_getres(lxp_proc_t *proc, const long a[6])
{
	uint64_t sec;
	uint32_t nsec;
	if (now_sec_nsec((int)a[0], &sec, &nsec) != 0)
		return -LXP_EINVAL;
	const int32_t res[2] = {0, 1};
	if (a[1] && lxp_copy_to_guest(proc, (uintptr_t)a[1], res, sizeof(res)) != 0)
		return -LXP_EFAULT;
	return 0;
}

/* (clockid, struct __kernel_timespec*) — 64-bit */
long lxp_sys_clock_getres_time64(lxp_proc_t *proc, const long a[6])
{
	uint64_t sec;
	uint32_t nsec;
	if (now_sec_nsec((int)a[0], &sec, &nsec) != 0)
		return -LXP_EINVAL;
	const int64_t res[2] = {0, 1};
	if (a[1] && lxp_copy_to_guest(proc, (uintptr_t)a[1], res, sizeof(res)) != 0)
		return -LXP_EFAULT;
	return 0;
}

/* (struct timeval*, tz) */
long lxp_sys_gettimeofday(lxp_proc_t *proc, const long a[6])
{
	uint64_t sec;
	uint32_t nsec;
	(void)now_sec_nsec(0, &sec, &nsec);
	const int32_t tv[2] = {(int32_t)sec, (int32_t)(nsec / 1000u)};
	return lxp_copy_to_guest(proc, (uintptr_t)a[0], tv, sizeof(tv)) != 0 ? -LXP_EFAULT : 0;
}

/* (clockid, const struct timespec*) — 32-bit time_t. Only CLOCK_REALTIME is settable. */
long lxp_sys_clock_settime(lxp_proc_t *proc, const long a[6])
{
	int32_t ts[2];
	if ((int)a[0] != 0)
		return -LXP_EINVAL;
	if (lxp_copy_from_guest(proc, ts, (uintptr_t)a[1], sizeof(ts)) != 0)
		return -LXP_EFAULT;
	return set_realtime(proc, ts[0], ts[1]);
}

/* (clockid, const struct __kernel_timespec*) — 64-bit */
long lxp_sys_clock_settime64(lxp_proc_t *proc, const long a[6])
{
	int64_t ts[2];
	if ((int)a[0] != 0)
		return -LXP_EINVAL;
	if (lxp_guest_get_timespec64(proc, (uintptr_t)a[1], ts) != 0)
		return -LXP_EFAULT;
	return set_realtime(proc, ts[0], ts[1]);
}

/* (const struct timeval*, const struct timezone*). The timezone is accepted and ignored. */
long lxp_sys_settimeofday(lxp_proc_t *proc, const long a[6])
{
	int32_t tv[2];
	if (!a[0])
		return can_set_realtime(proc) ? 0 : -LXP_EPERM;
	if (lxp_copy_from_guest(proc, tv, (uintptr_t)a[0], sizeof(tv)) != 0)
		return -LXP_EFAULT;
	if (tv[1] < 0 || tv[1] >= 1000000)
		return -LXP_EINVAL;
	return set_realtime(proc, tv[0], (int64_t)tv[1] * 1000);
}

/* (req, rem) */
long lxp_sys_nanosleep(lxp_proc_t *proc, const long a[6])
{
	return sleep_for(proc, 1, 0, (uintptr_t)a[0], 0);
}

/* (clockid, flags, req, rem) */
long lxp_sys_clock_nanosleep(lxp_proc_t *proc, const long a[6])
{
	return sleep_for(proc, (int)a[0], (int)a[1], (uintptr_t)a[2], 0);
}

long lxp_sys_clock_nanosleep_time64(lxp_proc_t *proc, const long a[6])
{
	return sleep_for(proc, (int)a[0], (int)a[1], (uintptr_t)a[2], 1);
}

/* (which, new, old) — ITIMER_REAL -> SIGALRM (alarm()) */
long lxp_sys_setitimer(lxp_proc_t *proc, const long a[6])
{
	int which = (int)a[0];
	const void *unew = (const void *)(uintptr_t)a[1];
	void *uold = (void *)(uintptr_t)a[2];
	if (which != LXP_ITIMER_REAL)
		return 0; /* only the real-time timer (login timeout, ping interval) */
	/* struct itimerval { timeval it_interval; timeval it_value; }; ARM32 long=4,
	 * so it is 4 x u32: [interval_sec, interval_usec, value_sec, value_usec]. */
	uint64_t now = 0;
	lxp_time_us(&now);
	if (uold) {
		uint32_t ov[4] = {0, 0, 0, 0};
		uint64_t rem = (proc->alarm_deadline_us && proc->alarm_deadline_us > now)
				       ? proc->alarm_deadline_us - now
				       : 0;
		ov[0] = (uint32_t)(proc->alarm_interval_us / 1000000u);
		ov[1] = (uint32_t)(proc->alarm_interval_us % 1000000u);
		ov[2] = (uint32_t)(rem / 1000000u);
		ov[3] = (uint32_t)(rem % 1000000u);
		if (lxp_copy_to_guest(proc, (uintptr_t)uold, ov, sizeof(ov)) != 0)
			return -LXP_EFAULT;
	}
	if (!unew)
		return 0;
	uint32_t nv[4];
	if (lxp_copy_from_guest(proc, nv, (uintptr_t)unew, sizeof(nv)) != 0)
		return -LXP_EFAULT;
	proc->alarm_interval_us = (uint64_t)nv[0] * 1000000u + nv[1];
	uint64_t val_us = (uint64_t)nv[2] * 1000000u + nv[3];
	proc->alarm_deadline_us = val_us ? now + val_us : 0; /* it_value 0 disarms */
	return 0;
}

/* ARM EABI has two time32 timevals and fourteen signed long counters. */
long lxp_sys_getrusage(lxp_proc_t *proc, const long a[6])
{
	if (a[0] != 0) /* RUSAGE_SELF */
		return -LXP_EINVAL;
	uint64_t us = proc->mm->cpu_us;
	const uint64_t max_us = (uint64_t)INT32_MAX * 1000000u + 999999u;
	if (us > max_us)
		us = max_us;
	int32_t usage[18] = {(int32_t)(us / 1000000u), (int32_t)(us % 1000000u)};
	return lxp_copy_to_guest(proc, (uintptr_t)a[1], usage, sizeof(usage));
}

/* Return uptime ticks. Only tms_utime measures guest CPU, also at 100 Hz. */
long lxp_sys_times(lxp_proc_t *proc, const long a[6])
{
	uint64_t us = 0;
	lxp_time_us(&us);
	long ticks = (long)(us / 10000u); /* CLK_TCK = 100 */
	if (a[0]) {
		const uint32_t tms[4] = {(uint32_t)(proc->mm->cpu_us / 10000u), 0, 0, 0};
		if (lxp_copy_to_guest(proc, (uintptr_t)a[0], tms, sizeof(tms)) != 0)
			return -LXP_EFAULT;
	}
	return ticks;
}
