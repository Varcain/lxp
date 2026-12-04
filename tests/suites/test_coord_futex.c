/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Coordinator tests for futex co-runner detection and FUTEX_WAKE bookkeeping.
 */
#include <setjmp.h> /* cmocka ordering */
#include <stdarg.h>
#include <string.h>

#include <cmocka.h>

#include "../framework/lxp_coord_fixture.h"
#include "../framework/lxp_mock_engine.h"

/* ---- futex: co-runner gate + FUTEX_WAKE bookkeeping ------------------------- */
/* lxp_futex_has_corunner: a FUTEX_WAIT only parks when another live thread shares the region
 * (else nobody could ever wake it). */
static void test_futex_has_corunner(void **state)
{
	(void)state;
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.mm->region.index = 2;
	assert_false(lxp_futex_has_corunner(&g_lxp_rt.slots[0].proc)); /* alone in region 2 */

	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.slots[1].proc.mm->region.index = 3;
	/* a live proc, but a different region */
	assert_false(lxp_futex_has_corunner(&g_lxp_rt.slots[0].proc));

	lxp_proc_mm_put(&g_lxp_rt.slots[2].proc);
	assert_int_equal(lxp_proc_mm_fork(&g_lxp_rt.slots[2].proc, &g_lxp_rt.slots[0].proc,
					  LXP_CLONE_VM),
			 0);
	g_lxp_rt.slots[2].proc.alive = 1;
	/* a co-runner shares the mm */
	assert_true(lxp_futex_has_corunner(&g_lxp_rt.slots[0].proc));

	g_lxp_rt.slots[2].proc.alive = 0;
	/* it exited -> no longer a co-runner */
	assert_false(lxp_futex_has_corunner(&g_lxp_rt.slots[0].proc));
}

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

int test_coord_futex_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_futex_has_corunner, reset_state),
		cmocka_unit_test_setup(test_futex_wake_marks_waiters, reset_state),
		cmocka_unit_test_setup(test_futex_unsupported_ops_enosys, reset_state),
	};
	return cmocka_run_group_tests_name("coordinator: futex", tests, NULL, NULL);
}
