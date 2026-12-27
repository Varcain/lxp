/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Readiness over a descriptor set, through each kind's poll file operation. A call
 * that finds nothing ready parks the task in LXP_WAIT_POLL. Readiness is announced by
 * a coordinator post (writes run on the coordinator, input kicks it, the net provider
 * posts), and the scan that follows re-checks the set; the coordinator also wakes at
 * the timeout to answer it.
 */
#include "fs/lxp_poll.h"

#include "fs/lxp_vfs.h"
#include "lxp_guest.h"
#include "lxp_internal.h"
#include "lxp_linux_uapi.h"
#include "sys/lxp_sys.h"

#define LXP_SEL_MAXFDS 32 /* select() handles one 32-bit fd_set word */
#define LXP_POLL_EVENTS (LXP_POLLIN | LXP_POLLOUT)

enum poll_mode { POLL_NORMAL, POLL_MASKED, POLL_SELECT };

static int console_input(lxp_proc_t *p, const lxp_ofd_t *s, short events, int *tty_input)
{
	if (!(events & LXP_POLLIN) || (s->file_idx != 0 && s->file_idx != 2))
		return lxp_console_input_ready(p);
	if (*tty_input < 0)
		*tty_input = lxp_console_poll_ready(p);
	return *tty_input;
}

/* A blocking poll lets the caller block in read(). Without a hook, short
 * read_key probes (e.g. after ESC) stay idle and longer probes report input.
 * Masked ppoll waits for actual input where possible so signals can interrupt it. */
static unsigned console_events(lxp_proc_t *p, const lxp_ofd_t *s, short events,
			       const long *probe_tmo, enum poll_mode mode, int *tty_input)
{
	if (mode == POLL_SELECT) {
		/* Only input depends on a key. Stateless devices discard writes. */
		unsigned ready = 0;
		if ((events & LXP_POLLIN) &&
		    (!p->console_poll || console_input(p, s, events, tty_input)))
			ready |= LXP_POLLIN;
		if (s->file_idx != 0 && lxp_vfs_writable(s) && (s->file_idx >= 3 || p->write_fn))
			ready |= LXP_POLLOUT;
		return ready;
	}
	int masked_ppoll = mode == POLL_MASKED;
	if (masked_ppoll && s->file_idx != 0 && s->file_idx != 2)
		return LXP_POLL_EVENTS; /* Output consoles and stateless devices never wait for a key. */
	if (probe_tmo && *probe_tmo < 0 && !masked_ppoll)
		return LXP_POLL_EVENTS;
	int input;
	if (p->console_poll)
		input = console_input(p, s, events, tty_input);
	else if (!probe_tmo)
		input = !masked_ppoll; /* A short no-hook probe stays idle on retry. */
	else
		input = *probe_tmo < 0 || *probe_tmo > 100;
	if (input)
		return LXP_POLL_EVENTS;
	/* getty's read/write console can still accept output while input is idle. */
	return masked_ppoll && s->file_idx == 2 ? LXP_POLLOUT : 0u;
}

/* Whether waiting can make @p s ready: a kind with a poll operation, or the console
 * when a console_poll hook reports its input. */
static int poll_waitable(lxp_proc_t *p, const lxp_ofd_t *s)
{
	if (s->kind == LXP_FD_CONSOLE)
		return p->console_poll != NULL;
	const lxp_file_ops_t *ops = lxp_vfs_ops(s);
	return ops && ops->poll;
}

/* Fill each entry's revents and return how many have any. A kind without a poll
 * operation (a regular file) is always ready; a descriptor that is not open is
 * POLLNVAL and a negative one is skipped. Sets *@p waitable when some entry that
 * is not ready yet could become ready. */
static int poll_scan(lxp_proc_t *p, lxp_pollfd *pf, unsigned n, const long *probe_tmo,
		     int *waitable, enum poll_mode mode)
{
	int ready = 0;
	int tty_input = -1; /* All aliases share one input probe per scan. */
	for (unsigned i = 0; i < n; i++) {
		pf[i].revents = 0;
		if (pf[i].fd < 0)
			continue;
		lxp_ofd_t *s = lxp_fd_description(p, pf[i].fd);
		if (!s) {
			pf[i].revents = LXP_POLLNVAL;
			ready++;
			continue;
		}
		unsigned mask;
		if (s->kind == LXP_FD_CONSOLE) {
			mask = console_events(p, s, pf[i].events, probe_tmo, mode, &tty_input);
		} else {
			const lxp_file_ops_t *ops = lxp_vfs_ops(s);
			mask = ops && ops->poll ? ops->poll(p, s) : LXP_POLL_EVENTS;
		}
		pf[i].revents = (short)(pf[i].events & mask & LXP_POLL_EVENTS);
		if (pf[i].revents)
			ready++;
		else if (waitable && poll_waitable(p, s))
			*waitable = 1;
	}
	return ready;
}

static long poll_park(lxp_proc_t *p, lxp_wait_t *wait, long tmo_ms, const uint64_t *mask)
{
	wait->kind = LXP_WAIT_POLL;
	wait->data.poll.deadline_us = UINT64_MAX; /* a negative timeout blocks */
	if (tmo_ms >= 0) {
		uint64_t now_us = 0;
		lxp_time_us(&now_us);
		wait->data.poll.deadline_us = now_us + (uint64_t)tmo_ms * 1000ull;
	}
	if (lxp_wait_begin(p, wait) != 0)
		return -LXP_EAGAIN;
	if (mask)
		lxp_wait_mask_install(p, *mask);
	return 0;
}

static int poll_timed_out(const lxp_proc_t *p)
{
	if (p->wait.data.poll.deadline_us == UINT64_MAX)
		return 0;
	uint64_t now_us = 0;
	lxp_time_us(&now_us);
	return now_us >= p->wait.data.poll.deadline_us;
}

/* Even a zero timeout can take a pending signal if no fd is ready. Let the
 * parked scan decide whether it is caught, ignored, or stops the task. */
static int poll_may_wait(const lxp_proc_t *p, long tmo_ms, const uint64_t *mask)
{
	return tmo_ms != 0 || (mask && (p->pending_sigs & ~*mask));
}

/* ---- poll / ppoll ---------------------------------------------------------- */

/* A guest timespec in ms for poll_park: rounded up, as Linux never ends a timed wait
 * early, and clamped to the int32 range so a huge tv_sec cannot wrap into a short
 * timeout. A negative result keeps each caller's meaning. */
static long ts_to_ms(const int64_t ts[2])
{
	const int64_t max_s = INT32_MAX / 1000 + 1;
	int64_t s = ts[0] > max_s ? max_s : ts[0] < -max_s ? -max_s : ts[0];
	int64_t ms = s * 1000 + ts[1] / 1000000 + (ts[1] % 1000000 > 0);
	return ms > INT32_MAX ? INT32_MAX : ms < INT32_MIN ? INT32_MIN : (long)ms;
}

/* poll (@p nr LXP_NR_poll: @p a2 = timeout ms) or ppoll (@p a2 = struct timespec *,
 * NULL = block) over the pollfd array @p a0 of @p a1 entries. Returns the ready
 * count, 0 at the timeout, a negated errno, or 0 after parking in LXP_WAIT_POLL. */
static long poll_entry(lxp_proc_t *p, long nr, long a0, long a1, long a2, const uint64_t *mask)
{
	uintptr_t upfds = (uintptr_t)a0;
	unsigned nfds = (unsigned)a1;
	if (nfds > LXP_MAX_FDS)
		return -LXP_EINVAL;
	long tmo_ms = -1; /* ppoll(NULL): block */
	if (nr == LXP_NR_poll) {
		tmo_ms = (long)(int32_t)a2;
	} else if (a2) {
		int64_t ts[2]; /* {tv_sec, tv_nsec} */
		if (lxp_guest_get_timespec64(p, (uintptr_t)a2, ts) != 0)
			return -LXP_EFAULT;
		tmo_ms = ts_to_ms(ts);
	}
	lxp_pollfd pf[LXP_MAX_FDS];
	size_t bytes = (size_t)nfds * sizeof(pf[0]);
	if (nfds && lxp_copy_from_guest(p, pf, upfds, bytes) != 0)
		return -LXP_EFAULT;
	int waitable = 0;
	int ready = poll_scan(p, pf, nfds, &tmo_ms, &waitable, mask ? POLL_MASKED : POLL_NORMAL);
	if (nfds && lxp_copy_to_guest(p, upfds, pf, bytes) != 0)
		return -LXP_EFAULT;
	if (ready > 0 || !poll_may_wait(p, tmo_ms, mask))
		return ready;
	if (waitable || mask) {
		lxp_wait_t wait = {
			.data.poll.pollfds = upfds,
			.data.poll.nfds = (int)nfds,
		};
		return poll_park(p, &wait, tmo_ms, mask);
	}
	/* Nothing in the set can become ready (an empty set, or a read_key probe of a
	 * console without a console_poll hook). With the UART console sleep out the
	 * timeout; otherwise answer at once. */
	if (p->console_poll && tmo_ms > 0) {
		uint64_t now_us = 0;
		lxp_time_us(&now_us);
		lxp_wait_t wait = {
			.kind = LXP_WAIT_TIMER,
			.data.timer.deadline_us = now_us + (uint64_t)tmo_ms * 1000ull,
		};
		if (lxp_wait_begin(p, &wait) != 0)
			return -LXP_EAGAIN;
	}
	return 0;
}

static long poll_retry(lxp_proc_t *p)
{
	uintptr_t upfds = p->wait.data.poll.pollfds;
	unsigned nfds = (unsigned)p->wait.data.poll.nfds;
	lxp_pollfd pf[LXP_MAX_FDS];
	size_t bytes = (size_t)nfds * sizeof(pf[0]);
	if (nfds && lxp_copy_from_guest(p, pf, upfds, bytes) != 0)
		return -LXP_EFAULT;
	int ready = poll_scan(p, pf, nfds, NULL, NULL,
			      p->sigsuspend_active ? POLL_MASKED : POLL_NORMAL);
	if (ready == 0 && !poll_timed_out(p))
		return -LXP_EAGAIN;
	if (nfds && lxp_copy_to_guest(p, upfds, pf, bytes) != 0)
		return -LXP_EFAULT;
	return ready;
}

long lxp_sys_poll(lxp_proc_t *proc, const long a[6])
{
	return poll_entry(proc, LXP_NR_poll, a[0], a[1], a[2], NULL);
}

long lxp_sys_ppoll_time64(lxp_proc_t *proc, const long a[6])
{
	uint64_t mask;
	if (a[3]) {
		int rc = lxp_wait_mask_read(proc, (uintptr_t)a[3], (size_t)a[4], &mask);
		if (rc)
			return rc;
	}
	return poll_entry(proc, LXP_NR_ppoll_time64, a[0], a[1], a[2], a[3] ? &mask : NULL);
}

/* ---- pselect6: select() over the poll scan --------------------------------- */

/* The first fd_set word of @p uset, or 0 for an absent set. */
static int sel_load(lxp_proc_t *p, uintptr_t uset, uint32_t *word)
{
	*word = 0;
	return uset ? lxp_guest_get_u32(p, uset, word) : 0;
}

/* Build pollfds from the wait's fd_sets: the count, or -EFAULT. */
static int sel_build(lxp_proc_t *p, const lxp_wait_t *wait, lxp_pollfd *pf)
{
	uint32_t r, w;
	if (sel_load(p, wait->data.poll.readfds, &r) != 0 ||
	    sel_load(p, wait->data.poll.writefds, &w) != 0)
		return -LXP_EFAULT;
	int n = 0;
	for (int fd = 0; fd < wait->data.poll.nfds; fd++) {
		short events = (short)((((r >> fd) & 1u) ? LXP_POLLIN : 0) |
				       (((w >> fd) & 1u) ? LXP_POLLOUT : 0));
		if (events) {
			pf[n].fd = fd;
			pf[n].events = events;
			pf[n].revents = 0;
			n++;
		}
	}
	return n;
}

/* Write the ready fds back into the caller's fd_sets and return select()'s count
 * (a fd ready for both read and write counts twice). exceptfds is cleared: there
 * is no out-of-band data on this tier. */
static long sel_writeback(lxp_proc_t *p, const lxp_wait_t *wait, const lxp_pollfd *pf, int n)
{
	uint32_t r = 0, w = 0;
	long ready = 0;
	for (int i = 0; i < n; i++) {
		uint32_t bit = 1u << pf[i].fd;
		if (pf[i].revents & LXP_POLLIN) {
			r |= bit;
			ready++;
		}
		if (pf[i].revents & LXP_POLLOUT) {
			w |= bit;
			ready++;
		}
	}
	if ((wait->data.poll.readfds && lxp_guest_put_u32(p, wait->data.poll.readfds, r) != 0) ||
	    (wait->data.poll.writefds && lxp_guest_put_u32(p, wait->data.poll.writefds, w) != 0) ||
	    (wait->data.poll.exceptfds && lxp_guest_put_u32(p, wait->data.poll.exceptfds, 0) != 0))
		return -LXP_EFAULT;
	return ready;
}

/* Scan a select set: the count written back, -EBADF for a set bit naming no open
 * descriptor, or -EAGAIN when nothing is ready and the caller can wait. */
static long sel_scan(lxp_proc_t *p, const lxp_wait_t *wait, const long *tmo_ms,
		     const uint64_t *mask)
{
	lxp_pollfd pf[LXP_SEL_MAXFDS];
	int n = sel_build(p, wait, pf);
	if (n < 0)
		return n;
	int ready = poll_scan(p, pf, (unsigned)n, NULL, NULL, POLL_SELECT);
	for (int i = 0; i < n; i++)
		if (pf[i].revents & LXP_POLLNVAL)
			return -LXP_EBADF;
	if (ready == 0 && (tmo_ms ? poll_may_wait(p, *tmo_ms, mask) : !poll_timed_out(p)))
		return -LXP_EAGAIN;
	return sel_writeback(p, wait, pf, n);
}

/* pselect6 over one fd_set word (fds below 32). */
static long pselect6_entry(lxp_proc_t *p, int nfds, uintptr_t urfds, uintptr_t uwfds,
			   uintptr_t uefds, uintptr_t utimeout, const uint64_t *mask)
{
	if (nfds < 0)
		return -LXP_EINVAL;
	if (nfds > LXP_SEL_MAXFDS)
		nfds = LXP_SEL_MAXFDS; /* one fd_set word; higher fds are not selectable here */
	long tmo_ms = -1; /* NULL timeout: block */
	if (utimeout) {
		int64_t ts[2]; /* time64: {tv_sec, tv_nsec} */
		if (lxp_guest_get_timespec64(p, utimeout, ts) != 0)
			return -LXP_EFAULT;
		long ms = ts_to_ms(ts);
		tmo_ms = ms < 0 ? 0 : ms;
	}
	lxp_wait_t wait = {
		.flags = 1, /* select: re-derive the set from the fd_sets on each scan */
		.data.poll.nfds = nfds,
		.data.poll.readfds = urfds,
		.data.poll.writefds = uwfds,
		.data.poll.exceptfds = uefds,
	};
	long rc = sel_scan(p, &wait, &tmo_ms, mask);
	if (rc != -LXP_EAGAIN)
		return rc;
	return poll_park(p, &wait, tmo_ms, mask);
}

/* (nfds, readfds, writefds, exceptfds, timeout, sigmask) */
long lxp_sys_pselect6_time64(lxp_proc_t *proc, const long a[6])
{
	uint32_t pair[2] = {0}; /* ARM {sigset_t *, size_t} */
	uint64_t mask;
	if (a[5] && lxp_copy_from_guest(proc, pair, (uintptr_t)a[5], sizeof(pair)) != 0)
		return -LXP_EFAULT;
	if (pair[0]) {
		int rc = lxp_wait_mask_read(proc, pair[0], pair[1], &mask);
		if (rc)
			return rc;
	}
	return pselect6_entry(proc, (int)a[0], (uintptr_t)a[1], (uintptr_t)a[2], (uintptr_t)a[3],
			      (uintptr_t)a[4], pair[0] ? &mask : NULL);
}

long lxp_poll_retry(lxp_proc_t *p)
{
	if (!p || p->wait.kind != LXP_WAIT_POLL)
		return -LXP_EINVAL;
	if (p->wait.flags & 1u)
		return sel_scan(p, &p->wait, NULL, NULL);
	return poll_retry(p);
}
