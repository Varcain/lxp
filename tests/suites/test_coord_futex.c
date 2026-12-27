/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Coordinator tests for futex waits, FUTEX_WAKE bookkeeping and signal delivery.
 */
#include <setjmp.h> /* cmocka ordering */
#include <stdarg.h>
#include <string.h>

#include <cmocka.h>

#include "lxp_run_internal.h"
#include "lxp_syscall.h"
#include "signal/lxp_signal_policy.h"
#include "sys/lxp_sys.h"
#include "../framework/lxp_coord_fixture.h"
#include "../framework/lxp_lowbuf.h"
#include "../framework/lxp_mock_engine.h"

/* ---- futex: FUTEX_WAKE bookkeeping ------------------------------------------ */
/* FUTEX_WAKE marks up to `val` waiters queued on the same uaddr (and no others). The
 * addresses here are only compared, never dereferenced, so plain integers stand in for the
 * 32-bit guest pointers (the deref path is covered on-target by the M5 QEMU guest). */
static void test_futex_wake_marks_waiters(void **state)
{
	(void)state;
	const uint32_t uaddr = 0x2000, other = 0x3000;
	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.slots[1].proc.wait.kind = LXP_WAIT_FUTEX;
	g_lxp_rt.slots[1].proc.wait.data.futex.uaddr = uaddr;
	g_lxp_rt.slots[2].proc.alive = 1;
	g_lxp_rt.slots[2].proc.wait.kind = LXP_WAIT_FUTEX;
	g_lxp_rt.slots[2].proc.wait.data.futex.uaddr = uaddr;
	g_lxp_rt.slots[3].proc.alive = 1;
	g_lxp_rt.slots[3].proc.wait.kind = LXP_WAIT_FUTEX;
	g_lxp_rt.slots[3].proc.wait.data.futex.uaddr = other;

	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[0] = uaddr;
	f.r[1] = 1; /* FUTEX_WAKE */
	f.r[2] = 1; /* wake at most one */
	lxp_futex(&f, &g_lxp_rt.slots[0].proc, 0);

	assert_int_equal(f.r[0], 1); /* reported one woken */
	/* the wake posts, so the coordinator need not poll futex waits */
	assert_int_equal(g_mock.event_posts, 1);
	assert_int_equal(g_lxp_rt.slots[1].proc.wait.data.futex.woken +
				 g_lxp_rt.slots[2].proc.wait.data.futex.woken,
			 1);
	assert_int_equal(g_lxp_rt.slots[3].proc.wait.data.futex.woken, 0);

	/* A second WAKE(all) picks up the remaining waiter on uaddr, still not the other. */
	memset(&f, 0, sizeof(f));
	f.r[0] = uaddr;
	f.r[1] = 1;
	f.r[2] = 0x7fffffff;
	lxp_futex(&f, &g_lxp_rt.slots[0].proc, 0);
	assert_int_equal(f.r[0], 1); /* the one still-parked waiter */
	assert_int_equal(g_lxp_rt.slots[1].proc.wait.data.futex.woken, 1);
	assert_int_equal(g_lxp_rt.slots[2].proc.wait.data.futex.woken, 1);
	assert_int_equal(g_lxp_rt.slots[3].proc.wait.data.futex.woken, 0);
}

/* Ops LXP does not implement (FD, REQUEUE, CMP_REQUEUE, WAKE_OP, the PI ops, unknown, other
 * high bits, CLOCK_REALTIME on anything but WAIT_BITSET) must fail with -ENOSYS and leave a
 * parked waiter alone; WAKE_BITSET still wakes it and WAIT_BITSET still accepts
 * CLOCK_REALTIME. */
static void test_futex_unsupported_ops_enosys(void **state)
{
	(void)state;
	const uint32_t uaddr = 0x2000;
	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.slots[1].proc.wait.kind = LXP_WAIT_FUTEX;
	g_lxp_rt.slots[1].proc.wait.data.futex.uaddr = uaddr;

	/* FD .. LOCK_PI2 and an unknown op; WAKE and WAKE_BITSET with bit 9 set; WAIT, WAKE and
	 * WAKE_BITSET with CLOCK_REALTIME. */
	static const int ops[] = {2,  3,  4,  5,     6,	    7,	   8,	  11,
				  12, 13, 14, 0x201, 0x20a, 0x100, 0x101, 0x10a};
	struct lxp_frame f;
	for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
		memset(&f, 0, sizeof(f));
		f.r[0] = uaddr;
		f.r[1] = (uint32_t)ops[i] | 128; /* FUTEX_PRIVATE_FLAG */
		f.r[2] = 1;
		f.r[3] = 0x7fffffff; /* val2 / nr_requeue */
		f.r[4] = uaddr;	     /* uaddr2: requeue onto the same address */
		lxp_futex(&f, &g_lxp_rt.slots[0].proc, 0);
		assert_int_equal((int32_t)f.r[0], -LXP_ENOSYS);
		assert_int_equal(g_lxp_rt.slots[1].proc.wait.data.futex.woken, 0);
		assert_int_equal(g_lxp_rt.slots[1].proc.wait.data.futex.uaddr, uaddr);
	}

	memset(&f, 0, sizeof(f));
	f.r[0] = uaddr;
	f.r[1] = 10 | 128; /* FUTEX_WAKE_BITSET | FUTEX_PRIVATE_FLAG */
	f.r[2] = 1;
	f.r[5] = 0xffffffff; /* FUTEX_BITSET_MATCH_ANY */
	lxp_futex(&f, &g_lxp_rt.slots[0].proc, 0);
	assert_int_equal(f.r[0], 1);
	assert_int_equal(g_lxp_rt.slots[1].proc.wait.data.futex.woken, 1);

	/* WAIT_BITSET | CLOCK_REALTIME reaches the wait path: the NULL uaddr faults. */
	memset(&f, 0, sizeof(f));
	f.r[1] = 9 | 128 | 256;
	lxp_futex(&f, &g_lxp_rt.slots[0].proc, 0);
	assert_int_equal((int32_t)f.r[0], -LXP_EFAULT);
}

/* A running slot 0 whose guest memory is a zeroed low-4 GiB buffer, so the 32-bit frame
 * registers can carry its addresses. Returns the buffer as words. */
static uint32_t *futex_guest(lxp_proc_t **pp)
{
	static lxp_lowbuf_t buf;
	if (!buf.base)
		buf = lxp_lowbuf_map(64);
	if (!buf.base || (uint64_t)(uintptr_t)buf.base + buf.cap - 1 > UINT32_MAX)
		skip();
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->mm->region_lo = (uintptr_t)buf.base;
	p->mm->region_hi = (uintptr_t)buf.base + buf.cap;
	memset(buf.base, 0, buf.cap);
	*pp = p;
	return (uint32_t *)(void *)buf.base;
}

/* FUTEX_WAIT (op 0) or FUTEX_WAIT_BITSET (op 9) on @p word for value 5 with timeout @p ts. */
static long futex_wait(lxp_proc_t *p, int op, uint32_t *word, const void *ts, int is_time64)
{
	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[0] = (uint32_t)(uintptr_t)word;
	f.r[1] = (uint32_t)op | 128; /* FUTEX_PRIVATE_FLAG */
	f.r[2] = 5;
	f.r[3] = (uint32_t)(uintptr_t)ts;
	f.r[5] = 0xffffffff; /* FUTEX_BITSET_MATCH_ANY */
	lxp_futex(&f, p, is_time64);
	return p->wait.kind == LXP_WAIT_FUTEX ? 1 : (long)(int32_t)f.r[0];
}

/* A reached deadline or a bad timespec answers at once, and the value check still wins. */
static void test_futex_wait_alone_without_parking(void **state)
{
	(void)state;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	int32_t *ts = (int32_t *)(m + 4);
	m[0] = 5;
	ts[1] = 0; /* zero relative timeout */
	assert_int_equal(futex_wait(p, 0, m, ts, 0), -LXP_ETIMEDOUT);
	ts[1] = 1000; /* absolute 1 us: the mock clock's now */
	assert_int_equal(futex_wait(p, 9, m, ts, 0), -LXP_ETIMEDOUT);
	ts[1] = 0; /* absolute 0: long past, not "no timeout" */
	assert_int_equal(futex_wait(p, 9, m, ts, 0), -LXP_ETIMEDOUT);
	m[0] = 6; /* the value check comes before the timeout */
	assert_int_equal(futex_wait(p, 0, m, ts, 0), -LXP_EAGAIN);
	ts[1] = 1000000000; /* an invalid timeout is refused first, as on Linux */
	assert_int_equal(futex_wait(p, 0, m, ts, 0), -LXP_EINVAL);
	ts[0] = -1;
	ts[1] = 0;
	assert_int_equal(futex_wait(p, 0, m, ts, 0), -LXP_EINVAL);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
}

static void test_futex_realtime_expired(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	int32_t *ts = (int32_t *)(m + 4);
	assert_int_equal(lxp_sys_clock_gettime(p, (long[6]){0, (long)ts}), 0);
	assert_int_equal(futex_wait(p, 9 | 256, m, ts, 0), -LXP_EAGAIN);
	m[0] = 5;
	assert_int_equal(futex_wait(p, 9 | 256, m, ts, 0), -LXP_ETIMEDOUT);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
}

static void test_futex_realtime_deadline(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	m[0] = 5;
	const long saved[6] = {0, (long)(m + 8)};
	assert_int_equal(lxp_sys_clock_gettime64(p, saved), 0);
	int64_t *ts = (int64_t *)(m + 4);
	ts[0] = 100;
	ts[1] = 950000000;
	assert_int_equal(lxp_sys_clock_settime64(p, (long[6]){0, (long)ts}), 0);
	ts[0] = 101;
	ts[1] = 50000001; /* 100 ms + 1 ns ahead, rounded up to 100001 us */
	long result = futex_wait(p, 9 | 256, m, ts, 1);
	assert_int_equal(lxp_sys_clock_settime64(p, saved), 0);
	assert_int_equal(result, 1);
	assert_int_equal(p->wait.data.futex.deadline_us, 100002);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	assert_false(lxp_scan_blocked(100001).progress);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_true(lxp_scan_blocked(100002).progress);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, -LXP_ETIMEDOUT);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
}

static void test_futex_realtime_saturates(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	m[0] = 5;
	int64_t *ts = (int64_t *)(m + 4);
	ts[0] = INT64_C(1) << 58; /* wraps to zero if converted directly to us */
	assert_int_equal(futex_wait(p, 9 | 256, m, ts, 1), 1);
	assert_int_equal(p->wait.data.futex.deadline_us, INT64_MAX);
}

/* A single-threaded timed wait parks until its deadline and then returns -ETIMEDOUT
 * (rather than -EAGAIN at once, which made a timed semaphore wait spin). */
static void test_futex_timed_wait_alone_times_out(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	int32_t *ts = (int32_t *)(m + 4);
	m[0] = 5;
	ts[1] = 200000000; /* 200 ms */
	assert_int_equal(futex_wait(p, 0, m, ts, 0), 1);
	assert_int_equal(p->wait.data.futex.deadline_us, 1 + 200000); /* the mock clock reads 1 */
	/* the coordinator parks the slot when it reaps the park event */
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	struct lxp_blocked_scan s = lxp_scan_blocked(200000);
	assert_false(s.progress);
	assert_int_equal(s.next_deadline_us, 200001); /* the coordinator wakes on time */
	assert_int_equal(lxp_coordinator_wait_timeout(s.wait_policy, 0, 0), 50);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_true(lxp_scan_blocked(200001).progress);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, -LXP_ETIMEDOUT);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
}

/* An untimed wait parks even with no other thread in its address space, as on Linux: a lock
 * whose owner died sleeps until a FUTEX_WAKE or a signal instead of spinning on -EAGAIN. */
static void test_futex_untimed_wait_alone_parks(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	m[0] = 5;
	assert_int_equal(futex_wait(p, 0, m, NULL, 0), 1);
	assert_int_equal(p->wait.data.futex.deadline_us, 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	struct lxp_blocked_scan s = lxp_scan_blocked(UINT64_C(1) << 40);
	assert_false(s.progress); /* no deadline to reach */
	assert_true(s.any_busy);  /* still a busy run for the idle watchdog */
	/* WAKE and signals post, so the coordinator sleeps its full timeout */
	assert_int_equal(lxp_coordinator_wait_timeout(s.wait_policy, 0, 0), 50);
	assert_int_equal(g_mock.resume_calls, 0);
	int posts = g_mock.event_posts;
	p->pid = 2; /* kill(2) never targets init */
	/* still killable, and the kill wakes the coordinator */
	assert_int_equal(lxp_signal_send(NULL, 2, 0, LXP_SIGINT, LXP_SI_KERNEL), 1);
	assert_int_equal(g_mock.event_posts, posts + 1);
	assert_true(lxp_scan_blocked(UINT64_C(1) << 40).progress);
	assert_int_equal(p->intent.kind, LXP_INTENT_EXIT);
}

/* futex_time64 keeps only the low 32 bits of tv_nsec, as Linux does for a 32-bit task: a
 * libc timespec with a 64-bit time_t has padding there that may hold garbage. */
static void test_futex_time64_ignores_nsec_padding(void **state)
{
	(void)state;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	int64_t *ts = (int64_t *)(void *)(m + 4);
	m[0] = 5;
	ts[1] = 0xffffffff; /* a zero high word: the low word is -1, out of range */
	assert_int_equal(futex_wait(p, 0, m, ts, 1), -LXP_EINVAL);
	ts[1] = (int64_t)(0xdeadbeefull << 32 | 200000000u);
	assert_int_equal(futex_wait(p, 0, m, ts, 1), 1);
	assert_int_equal(p->wait.data.futex.deadline_us, 1 + 200000);
}

/* futex(2) @p op on @p word with value @p val, trapped as a guest svc; returns r0 after it. */
static long trap_futex(lxp_proc_t *p, int op, uint32_t *word, uint32_t val, struct lxp_frame *f)
{
	memset(f, 0, sizeof(*f));
	f->r[7] = LXP_NR_futex;
	f->r[0] = (uint32_t)(uintptr_t)word;
	f->r[1] = (uint32_t)op | 128; /* FUTEX_PRIVATE_FLAG */
	f->r[2] = val;
	lxp_trap_dispatch(f, p);
	return (int32_t)f->r[0];
}

/* A wait whose value already moved returns -EAGAIN without parking, so a retry loop re-enters
 * only futex: a latched SIGINT must still be taken there. */
static void test_futex_without_park_takes_pending_signal(void **state)
{
	(void)state;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	struct lxp_frame f;
	m[0] = 6;
	lxp_signal_latch(p, LXP_SIGINT);
	(void)trap_futex(p, 0, m, 5, &f);
	assert_int_equal(p->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(p->exit_status, 128 + LXP_SIGINT);
	assert_int_equal(p->pending_sigs, 0);
	assert_int_equal(g_mock.park_prepare_calls, 1); /* parked for the coordinator's reap */
}

/* A caught signal enters its handler with the call's own result saved (-EAGAIN, WAKE's woken
 * count); a wait that parks leaves the signal pending for the coordinator. */
static void test_futex_without_park_runs_handler_with_result(void **state)
{
	(void)state;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	struct lxp_frame f;
	p->sighand->handler[LXP_SIGUSR1] = 0x1234u;
	p->sighand->restorer = 0x5678u;
	m[0] = 6;
	lxp_signal_latch(p, LXP_SIGUSR1);
	assert_int_equal(trap_futex(p, 0, m, 5, &f), LXP_SIGUSR1);
	assert_int_equal(f.r[15], 0x1234u);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, (uint32_t)-LXP_EAGAIN);

	p->sig_blocked = 0; /* unblock SIGUSR1 again, as the handler's sigreturn would */
	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.slots[1].proc.wait.kind = LXP_WAIT_FUTEX;
	g_lxp_rt.slots[1].proc.wait.data.futex.uaddr = (uintptr_t)m;
	lxp_signal_latch(p, LXP_SIGUSR1);
	assert_int_equal(trap_futex(p, 1, m, 1, &f), LXP_SIGUSR1); /* FUTEX_WAKE one */
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 1);

	p->sig_blocked = 0;
	m[0] = 5; /* the wait now parks */
	lxp_signal_latch(p, LXP_SIGUSR1);
	(void)trap_futex(p, 0, m, 5, &f);
	assert_int_equal(p->wait.kind, LXP_WAIT_FUTEX);
	assert_true(p->pending_sigs & lxp_sig_bit(LXP_SIGUSR1));
	assert_int_not_equal(f.r[15], 0x1234u);
}

/* Interrupt a trapped WAIT, or a time64 WAIT_BITSET for the stopped SIGCONT path. */
static void interrupt_futex(int sig, int restart, int timed, int wake)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_proc_t *p;
	uint32_t *m = futex_guest(&p);
	m[0] = 5;
	m[4] = 1; /* timeout in seconds */
	p->sighand->handler[sig] = 0x1234u;
	p->sighand->restorer = 0x5678u;
	if (restart)
		p->sighand->restart |= lxp_sig_bit(sig);

	uint32_t addr = (uint32_t)(uintptr_t)m;
	uint32_t op = sig == LXP_SIGCONT ? 9 | 128 : 128;
	uint32_t nr = sig == LXP_SIGCONT ? LXP_NR_futex_time64 : LXP_NR_futex;
	struct lxp_frame f = {0};
	f.r[0] = addr;
	f.r[1] = op;
	f.r[2] = 5;
	f.r[3] = timed ? (uint32_t)(uintptr_t)(m + 4) : 0;
	f.r[5] = 0xffffffff;
	f.r[7] = nr;
	f.r[15] = 0x2220u;
	lxp_trap_dispatch(&f, p);
	assert_int_equal(p->wait.kind, LXP_WAIT_FUTEX);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	if (sig == LXP_SIGCONT) {
		lxp_signal_latch(p, LXP_SIGSTOP);
		assert_true(lxp_scan_blocked(1).progress);
		assert_true(p->stopped);
	}
	if (wake) {
		struct lxp_frame w = {.r = {addr, 1 | 128, 1}};
		lxp_futex(&w, &g_lxp_rt.slots[1].proc, 0);
		assert_int_equal(w.r[0], 1);
	}
	lxp_signal_latch(p, sig);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, sig);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	const struct sig_save_s *sv = &g_lxp_sig_save[0].frame[0];
	if (wake || timed || !restart) {
		assert_int_equal((int32_t)sv->r0, wake ? 0 : -LXP_EINTR);
		assert_int_equal(sv->pc, 0x2221u);
	} else {
		assert_int_equal(sv->r0, addr);
		assert_int_equal(sv->r1, op);
		assert_int_equal(sv->r2, 5);
		assert_int_equal(sv->r3, 0);
		assert_int_equal(g_lxp_rt.slots[0].resume.r4_11[1], 0xffffffffu);
		assert_int_equal(sv->r7, nr);
		assert_int_equal(sv->pc, 0x221fu);
	}
}

static void test_futex_restart(void **state)
{
	(void)state;
	interrupt_futex(LXP_SIGUSR1, 1, 0, 0);
}

static void test_futex_restart_after_stop(void **state)
{
	(void)state;
	interrupt_futex(LXP_SIGCONT, 1, 0, 0);
}

static void test_futex_interrupt_without_restart(void **state)
{
	(void)state;
	interrupt_futex(LXP_SIGUSR1, 0, 0, 0);
}

static void test_futex_interrupt_with_timeout(void **state)
{
	(void)state;
	interrupt_futex(LXP_SIGUSR1, 1, 1, 0);
}

static void test_futex_interrupt_after_wake(void **state)
{
	(void)state;
	interrupt_futex(LXP_SIGUSR1, 1, 0, 1);
}

int test_coord_futex_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_futex_restart, reset_state),
		cmocka_unit_test_setup(test_futex_restart_after_stop, reset_state),
		cmocka_unit_test_setup(test_futex_interrupt_without_restart, reset_state),
		cmocka_unit_test_setup(test_futex_interrupt_with_timeout, reset_state),
		cmocka_unit_test_setup(test_futex_interrupt_after_wake, reset_state),
		cmocka_unit_test_setup(test_futex_wake_marks_waiters, reset_state),
		cmocka_unit_test_setup(test_futex_unsupported_ops_enosys, reset_state),
		cmocka_unit_test_setup(test_futex_wait_alone_without_parking, reset_state),
		cmocka_unit_test_setup(test_futex_realtime_expired, reset_state),
		cmocka_unit_test_setup(test_futex_realtime_deadline, reset_state),
		cmocka_unit_test_setup(test_futex_realtime_saturates, reset_state),
		cmocka_unit_test_setup(test_futex_timed_wait_alone_times_out, reset_state),
		cmocka_unit_test_setup(test_futex_untimed_wait_alone_parks, reset_state),
		cmocka_unit_test_setup(test_futex_time64_ignores_nsec_padding, reset_state),
		cmocka_unit_test_setup(test_futex_without_park_takes_pending_signal, reset_state),
		cmocka_unit_test_setup(test_futex_without_park_runs_handler_with_result,
				       reset_state),
	};
	return cmocka_run_group_tests_name("coordinator: futex", tests, NULL, NULL);
}
