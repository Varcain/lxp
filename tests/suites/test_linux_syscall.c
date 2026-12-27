/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Linux personality syscall-dispatch tests: drive lxp_syscall() directly
 * (no hardware SVC) against an arena-backed process context, checking the
 * core syscall set against the Linux behaviour guests expect.
 */

#include "../framework/lxp_test.h"
#include "lxp_arena.h"
#include "lxp_bootstrap_internal.h"
#include "lxp_guest.h"
#include "lxp_syscall.h"
#include "fs/lxp_pipe.h"
#include "fs/lxp_stat.h"
#include "fs/lxp_tmpfs.h"
#include "fs/lxp_tty.h"
#include "proc/lxp_exec_stage.h"
#include "../framework/lxp_mock_fdpic.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>

extern size_t g_lxp_test_cache_clean_calls;
extern const void *g_lxp_test_cache_clean_base;
extern size_t g_lxp_test_cache_clean_len;

/* The exec capture stores uint16_t offsets into its own backing buffer rather
 * than pointers, so resolve one to compare its text. */
#define EXEC_ARG(p, j) ((p).exec_capture->argv_buf + (p).exec_capture->argv[j])
#define EXEC_ENV(p, j) ((p).exec_capture->env_buf + (p).exec_capture->env[j])

/* Captures fd 1/2 output so writes can be asserted by value. */
static char g_cap[256];
static size_t g_cap_len;

static long cap_write(void *ctx, int fd, const void *buf, size_t len)
{
	(void)ctx;
	(void)fd;
	if (g_cap_len + len > sizeof(g_cap))
		len = sizeof(g_cap) - g_cap_len;
	memcpy(g_cap + g_cap_len, buf, len);
	g_cap_len += len;
	return (long)len;
}

static uint8_t g_pool[8192] __attribute__((aligned(16)));

static void setup_proc(lxp_proc_t *p, lxp_arena_t *arena)
{
	assert_int_equal(lxp_arena_init(arena, g_pool, sizeof(g_pool)), LXP_OK);
	assert_int_equal(lxp_test_proc_init(p, arena, 4096), LXP_OK);
	/* The host test uses ordinary host buffers, not a bounded program region, so give this proc an
	 * all-permitting access_ok range (NULL is still rejected via region_lo=1). On-target the run loop
	 * restricts region_lo/hi to the real image region. */
	p->mm->region_lo = 1;
	p->mm->region_hi = UINTPTR_MAX;
	p->mm->pool_lo = p->mm->pool_hi = 0;
	p->write_fn = cap_write;
	g_cap_len = 0;
	g_lxp_test_cache_clean_calls = 0;
	g_lxp_test_cache_clean_base = NULL;
	g_lxp_test_cache_clean_len = 0;
}

/* prlimit64(pid, RLIMIT_DATA, set, get) */
static long data_limit(lxp_proc_t *p, long pid, const uint64_t *set, uint64_t *get)
{
	return lxp_syscall(p, LXP_NR_prlimit64, pid, 2, (long)(uintptr_t)set, (long)(uintptr_t)get,
			   0, 0);
}

static void assert_uids(lxp_proc_t *p, uint32_t real, uint32_t effective, uint32_t saved)
{
	uint32_t ids[3] = {UINT32_MAX, UINT32_MAX, UINT32_MAX};
	assert_int_equal(lxp_syscall(p, LXP_NR_getresuid32, (long)ids, (long)(ids + 1),
				     (long)(ids + 2), 0, 0, 0),
			 0);
	assert_int_equal(ids[0], real);
	assert_int_equal(ids[1], effective);
	assert_int_equal(ids[2], saved);
	assert_int_equal((uint32_t)lxp_syscall(p, LXP_NR_getuid32, 0, 0, 0, 0, 0, 0), real);
	assert_int_equal((uint32_t)lxp_syscall(p, LXP_NR_geteuid32, 0, 0, 0, 0, 0, 0), effective);
}

static void assert_gids(lxp_proc_t *p, uint32_t real, uint32_t effective, uint32_t saved)
{
	uint32_t ids[3] = {UINT32_MAX, UINT32_MAX, UINT32_MAX};
	assert_int_equal(lxp_syscall(p, LXP_NR_getresgid32, (long)ids, (long)(ids + 1),
				     (long)(ids + 2), 0, 0, 0),
			 0);
	assert_int_equal(ids[0], real);
	assert_int_equal(ids[1], effective);
	assert_int_equal(ids[2], saved);
	assert_int_equal((uint32_t)lxp_syscall(p, LXP_NR_getgid32, 0, 0, 0, 0, 0, 0), real);
	assert_int_equal((uint32_t)lxp_syscall(p, LXP_NR_getegid32, 0, 0, 0, 0, 0, 0), effective);
}

static void test_lnx_gid_sessions(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup_proc(&p, &arena);
	/* Root login initializes supplementary groups before dropping IDs. */
	uint32_t groups[] = {0, 10};
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 2, (long)groups, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgid32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 0, 0, 0, 0, 0, 0), 0);
	assert_gids(&p, 0, 0, 0);
	uint32_t got[2];
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 2, (long)got, 0, 0, 0, 0), 2);
	assert_memory_equal(got, groups, sizeof(groups));

	/* Dropbear checks public keys under temporary effective IDs. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, -1, 1001, -1, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, -1, 1000, -1, 0, 0, 0), 0);
	assert_gids(&p, 0, 1001, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, -1, 0, -1, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, -1, 0, -1, 0, 0, 0), 0);

	/* Dropbear retains the utmp GID for later effective switches. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgid32, 1001, 0, 0, 0, 0, 0), 0);
	assert_gids(&p, 1001, 1001, 1001);
	groups[0] = 1001;
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 2, (long)groups, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, -1, -1, 43, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 1000, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, -1, 43, -1, 0, 0, 0), 0);
	assert_gids(&p, 1001, 43, 43);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, -1, 1001, -1, 0, 0, 0), 0);
	assert_gids(&p, 1001, 1001, 43);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 2, (long)got, 0, 0, 0, 0), 2);
	assert_true(got[0] == 10 && got[1] == 1001);

	lxp_thread_group_t *group = p.group;
	lxp_proc_child_discard(&p);
	assert_int_equal(lxp_proc_init(&p, &arena, 0), 0);
	assert_ptr_equal(p.group, group);
	p.mm->region_lo = 1;
	p.mm->region_hi = UINTPTR_MAX;
	assert_gids(&p, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 0, 0, 0, 0, 0, 0), 0);
}

static void test_lnx_groups(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup_proc(&p, &arena);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, 1000, 0, 0, 0, 0, 0), 0);
	uint32_t groups[] = {0x80000001, 10, 0, 10, 12};
	const uint32_t sorted[] = {0, 10, 10, 0x80000001};
	uint32_t got[5] = {0, 0, 0, 0, 123};
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 4, (long)groups, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 0, -1, 0, 0, 0, 0), 4);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 3, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, -1, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 4, (long)got, 0, 0, 0, 0), 4);
	assert_memory_equal(got, sorted, sizeof(sorted));
	for (long bad = -1; bad <= 0; bad++) {
		assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 4, bad, 0, 0, 0, 0),
				 -LXP_EFAULT);
		assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 4, bad, 0, 0, 0, 0),
				 -LXP_EFAULT);
	}
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 5, (long)groups, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, -1, 0, 0, 0, 0, 0), -LXP_EINVAL);
	groups[0] = 1;
	groups[3] = UINT32_MAX;
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 4, (long)groups, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, 0, 1000, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgid32, 1, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setregid32, 1, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, 1, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_gids(&p, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 0, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 5, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 1, 0, 0, 0, 0, 0), -LXP_EPERM);
	memset(got, 0, sizeof(sorted));
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 5, (long)got, 0, 0, 0, 0), 4);
	assert_memory_equal(got, sorted, sizeof(sorted));
	assert_int_equal(got[4], 123);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgroups32, 0, -1, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getgroups32, 1, 0, 0, 0, 0, 0), 0);
}

static void test_lnx_uid_data(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup_proc(&p, &arena);
	const uint64_t cap[] = {524288, 524288};
	uint64_t raise[] = {524288, 2097152}, got[] = {1, 2};
	assert_int_equal(data_limit(&p, 0, cap, NULL), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 1000, 0, 0, 0, 0, 0), 0);
	assert_int_equal(data_limit(&p, 0, raise, got), -LXP_EPERM);
	assert_true(got[0] == 1 && got[1] == 2);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 0, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_uids(&p, 1000, 1000, 1000);
	raise[1] = cap[1] + (1ull << 32);
	assert_int_equal(data_limit(&p, 0, raise, raise), -LXP_EPERM);
	assert_true(raise[0] == cap[0] && raise[1] == cap[1] + (1ull << 32));
	uint64_t *fault = (uint64_t *)UINTPTR_MAX;
	raise[1] = UINT64_MAX;
	assert_int_equal(data_limit(&p, 0, raise, fault), -LXP_EPERM);
	raise[0] = 1000001;
	raise[1] = 1000000;
	assert_int_equal(data_limit(&p, 0, raise, NULL), -LXP_EINVAL);
	uint64_t lower[] = {0, 262144};
	assert_int_equal(data_limit(&p, 0, lower, fault), -LXP_EFAULT);
	assert_int_equal(data_limit(&p, 0, lower, lower), 0);
	assert_memory_equal(lower, cap, sizeof(cap));
	assert_int_equal(data_limit(&p, 0, NULL, got), 0);
	assert_true(got[0] == 0 && got[1] == 262144);
	const uint64_t soft[] = {262144, 262144};
	assert_int_equal(data_limit(&p, 0, soft, NULL), 0);
	assert_int_equal(data_limit(&p, 0, NULL, got), 0);
	assert_memory_equal(got, soft, sizeof(soft));

	/* A recycled group starts as root and may drop privilege temporarily. */
	lxp_thread_group_t *group = p.group;
	lxp_proc_child_discard(&p);
	assert_int_equal(lxp_proc_init(&p, &arena, 0), 0);
	assert_ptr_equal(p.group, group);
	p.mm->region_lo = 1;
	p.mm->region_hi = UINTPTR_MAX;
	assert_uids(&p, 0, 0, 0);
	assert_int_equal(data_limit(&p, 0, cap, NULL), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, -1, 1000, -1, 0, 0, 0), 0);
	assert_int_equal(data_limit(&p, 0, soft, NULL), 0);
	assert_int_equal(data_limit(&p, 0, cap, NULL), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setreuid32, 1000, -1, 0, 0, 0, 0), 0);
	assert_int_equal(data_limit(&p, 0, cap, NULL), 0);
}

static void test_lnx_id_rules(void **state)
{
	(void)state;
	/* Each case starts with distinct real, effective and saved IDs (11, 22, 33). */
	static const struct {
		long nr, gid_nr, a, b, c, rc;
		uint32_t real, effective, saved;
	} cases[] = {
		{LXP_NR_setuid32, LXP_NR_setgid32, -1, 0, 0, -LXP_EINVAL, 11, 22, 33},
		{LXP_NR_setuid32, LXP_NR_setgid32, 22, 0, 0, -LXP_EPERM, 11, 22, 33},
		{LXP_NR_setuid32, LXP_NR_setgid32, 33, 0, 0, 0, 11, 33, 33},
		{LXP_NR_setreuid32, LXP_NR_setregid32, 33, -1, 0, -LXP_EPERM, 11, 22, 33},
		{LXP_NR_setreuid32, LXP_NR_setregid32, -1, 11, 0, 0, 11, 11, 33},
		{LXP_NR_setreuid32, LXP_NR_setregid32, 11, -1, 0, 0, 11, 22, 22},
		{LXP_NR_setreuid32, LXP_NR_setregid32, -1, 22, 0, 0, 11, 22, 22},
		{LXP_NR_setreuid32, LXP_NR_setregid32, 22, 33, 0, 0, 22, 33, 33},
		{LXP_NR_setreuid32, LXP_NR_setregid32, 22, 44, 0, -LXP_EPERM, 11, 22, 33},
		{LXP_NR_setresuid32, LXP_NR_setresgid32, 22, 33, 11, 0, 22, 33, 11},
		{LXP_NR_setresuid32, LXP_NR_setresgid32, 22, 33, 44, -LXP_EPERM, 11, 22, 33},
		{LXP_NR_setresuid32, LXP_NR_setresgid32, UINT32_MAX, -1, 11, 0, 11, 22, 11},
	};
	lxp_proc_t p;
	lxp_arena_t arena;
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		setup_proc(&p, &arena);
		assert_int_equal(lxp_syscall(&p, LXP_NR_setresgid32, 11, 22, 33, 0, 0, 0), 0);
		assert_int_equal(lxp_syscall(&p, LXP_NR_setresuid32, 11, 22, 33, 0, 0, 0), 0);
		assert_int_equal(lxp_syscall(&p, cases[i].gid_nr, cases[i].a, cases[i].b,
					     cases[i].c, 0, 0, 0),
				 cases[i].rc);
		assert_gids(&p, cases[i].real, cases[i].effective, cases[i].saved);
		assert_int_equal(lxp_syscall(&p, cases[i].nr, cases[i].a, cases[i].b, cases[i].c, 0,
					     0, 0),
				 cases[i].rc);
		assert_uids(&p, cases[i].real, cases[i].effective, cases[i].saved);
		lxp_proc_child_discard(&p);
	}
	setup_proc(&p, &arena);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgid32, UINT32_MAX, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_gids(&p, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setgid32, -LXP_ENOSYS, 0, 0, 0, 0, 0), 0);
	assert_gids(&p, (uint32_t)-LXP_ENOSYS, (uint32_t)-LXP_ENOSYS, (uint32_t)-LXP_ENOSYS);
	assert_true(lxp_syscall_flags(LXP_NR_getgid32) & LXP_SYS_QUIET_ENOSYS);
	assert_true(lxp_syscall_flags(LXP_NR_getegid32) & LXP_SYS_QUIET_ENOSYS);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, UINT32_MAX, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_uids(&p, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setuid32, -LXP_ENOSYS, 0, 0, 0, 0, 0), 0);
	assert_uids(&p, (uint32_t)-LXP_ENOSYS, (uint32_t)-LXP_ENOSYS, (uint32_t)-LXP_ENOSYS);
	assert_true(lxp_syscall_flags(LXP_NR_getuid32) & LXP_SYS_QUIET_ENOSYS);
	assert_true(lxp_syscall_flags(LXP_NR_geteuid32) & LXP_SYS_QUIET_ENOSYS);
	uint32_t ids[] = {1, 2};
	for (long bad = -1; bad <= 0; bad++) {
		assert_int_equal(lxp_syscall(&p, LXP_NR_getresuid32, (long)ids, (long)(ids + 1),
					     bad, 0, 0, 0),
				 -LXP_EFAULT);
		assert_true(ids[0] == 1 && ids[1] == 2);
		assert_int_equal(lxp_syscall(&p, LXP_NR_getresgid32, (long)ids, (long)(ids + 1),
					     bad, 0, 0, 0),
				 -LXP_EFAULT);
		assert_true(ids[0] == 1 && ids[1] == 2);
	}
}

static void test_lnx_write(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	long r = lxp_syscall(&p, LXP_NR_write, 1, (long)(uintptr_t)"hello", 5, 0, 0, 0);
	assert_int_equal(r, 5);
	assert_int_equal((int)g_cap_len, 5);
	assert_memory_equal(g_cap, "hello", 5);
	assert_int_equal(g_lxp_test_cache_clean_calls, 1);
	assert_ptr_equal(g_lxp_test_cache_clean_base, "hello");
	assert_int_equal(g_lxp_test_cache_clean_len, 5);

	/* A bad fd is rejected. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, 7, (long)(uintptr_t)"x", 1, 0, 0, 0),
			 -LXP_EBADF);
}

static void test_lnx_niceness(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	assert_int_equal(lxp_proc_nice_get(&p), 0);
	assert_int_equal(lxp_nice_weight(0), 20);
	assert_int_equal(lxp_nice_weight(-20), 40);
	assert_int_equal(lxp_nice_weight(19), 1);
	/* nice(2) moves the value by its increment, clamped to [-20, 19]; get/setpriority
	 * are answered by the coordinator (test_coord_lifecycle.c). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, -7, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_proc_nice_get(&p), -7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, 50, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_proc_nice_get(&p), 19);
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, INT32_MIN, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_proc_nice_get(&p), -20);

	p.group->uid.effective = 10;
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, -1, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_proc_nice_get(&p), -20);
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, 20, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, INT32_MIN, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(lxp_proc_nice_get(&p), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_nice, INT32_MAX, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_proc_nice_get(&p), 19);
}

/* The syscalls that may run in the trap's top half: exactly this set. */
static void test_lnx_fast_syscalls(void **state)
{
	(void)state;
	static const long fast[] = {
		LXP_NR_exit,
		LXP_NR_exit_group,
		LXP_NR_getpid,
		LXP_NR_getppid,
		LXP_NR_gettid,
		LXP_NR_prctl,
		LXP_NR_sched_yield,
		LXP_NR_nice,
		LXP_NR_setpgid,
		LXP_NR_getpgrp,
		LXP_NR_setsid,
		LXP_NR_fchmod,
		LXP_NR_fchown32,
		LXP_NR_set_tid_address,
		LXP_NR_set_robust_list,
		LXP_NR_mprotect,
		LXP_NR_reboot,
		LXP_NR_clock_gettime,
		LXP_NR_clock_gettime64,
		LXP_NR_gettimeofday,
		LXP_NR_clock_getres,
		LXP_NR_clock_getres_time64,
		LXP_NR_sched_get_priority_max,
		LXP_NR_sched_get_priority_min,
	};
	for (long nr = -1; nr < 512; nr++) {
		int expected = 0;
		for (size_t i = 0; i < sizeof(fast) / sizeof(fast[0]); i++)
			expected |= fast[i] == nr;
		assert_int_equal((lxp_syscall_flags(nr) & LXP_SYS_FAST) != 0, expected);
	}
}

static void test_lnx_writev(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	lxp_iovec iov[2] = {
		{(void *)"foo", 3},
		{(void *)"bar!", 4},
	};
	long r = lxp_syscall(&p, LXP_NR_writev, 2, (long)(uintptr_t)iov, 2, 0, 0, 0);
	assert_int_equal(r, 7);
	assert_int_equal((int)g_cap_len, 7);
	assert_memory_equal(g_cap, "foobar!", 7);
	/* One clean publishes the iovec descriptors; sys_write() publishes both payloads. */
	assert_int_equal(g_lxp_test_cache_clean_calls, 3);
	assert_ptr_equal(g_lxp_test_cache_clean_base, "bar!");
	assert_int_equal(g_lxp_test_cache_clean_len, 4);
}

static void test_lnx_brk(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	/* brk(0) reports the current break without moving it. */
	long base = lxp_syscall(&p, LXP_NR_brk, 0, 0, 0, 0, 0, 0);
	assert_int_equal((uintptr_t)base, p.mm->brk_base);

	/* A valid grow moves the break and returns the new value. */
	long grown = lxp_syscall(&p, LXP_NR_brk, base + 100, 0, 0, 0, 0, 0);
	assert_int_equal(grown, base + 100);
	assert_int_equal(p.mm->brk_cur, (uintptr_t)base + 100);

	/* A request beyond the arena reservation leaves the break unchanged. */
	long over = lxp_syscall(&p, LXP_NR_brk, (long)(p.mm->brk_max + 4096), 0, 0, 0, 0, 0);
	assert_int_equal(over, base + 100);
}

static void test_lnx_mmap(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	/* Anonymous mmap returns usable, zeroed memory from the arena. */
	long m = lxp_syscall(&p, LXP_NR_mmap2, 0, 256, 0x3 /*PROT_RW*/, LXP_MAP_ANONYMOUS, -1, 0);
	assert_true(m > 0);
	uint8_t *mem = (uint8_t *)(uintptr_t)m;
	for (int i = 0; i < 256; i++)
		assert_int_equal(mem[i], 0);
	mem[0] = 0xab; /* and it is writable */
	assert_int_equal(mem[0], 0xab);

	/* Only the exact live mmap extent can be reclaimed. Interior pointers,
	 * mismatched lengths and the untracked brk reservation fail closed. */
	size_t mapped_used = lxp_arena_used(&arena);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, m + 16, 240, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, m, 255, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, (long)p.mm->brk_base, 4096, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_arena_used(&arena), mapped_used);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, m, 256, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, m, 256, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_munmap, m, 0, 0, 0, 0, 0), -LXP_EINVAL);

	/* A file-backed mapping reads the fd's bytes into the block (ld.so loads .so segments
	 * this way on NOMMU); an unopened fd is rejected without leaking its provisional block. */
	size_t before_failed_map = lxp_arena_used(&arena);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mmap2, 0, 256, 0x3, 0, 3, 0), -LXP_EBADF);
	assert_int_equal(lxp_arena_used(&arena), before_failed_map);

	/* Exhausting the arena yields -ENOMEM rather than a crash. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_mmap2, 0, 1 << 20, 0x3, LXP_MAP_ANONYMOUS, -1, 0),
			 -LXP_ENOMEM);
}

static void test_lnx_init_stubs(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	assert_int_equal(lxp_syscall(&p, LXP_NR_getpid, 0, 0, 0, 0, 0, 0), 1);	/* pid */
	assert_int_equal(lxp_syscall(&p, LXP_NR_getppid, 0, 0, 0, 0, 0, 0), 0); /* ppid */
	/* wait4: -ECHILD with no child; reaps queued zombies oldest-first (FIFO),
	 * so a pipeline's two children both get reaped. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, 0, 0, 0, 0), -LXP_ECHILD);
	p.group->child_pid[0] = 2;
	p.group->child_status[0] = 7 << 8;
	p.group->child_pid[1] = 3;
	p.group->child_status[1] = 0;
	p.group->child_count = 2;
	int wstatus = -1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, (long)(uintptr_t)&wstatus, 0, 0, 0, 0),
			 2);
	assert_int_equal(wstatus, 7 << 8); /* first child: WEXITSTATUS == 7 */
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, 0, 0, 0, 0), 3); /* second */
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, 0, 0, 0, 0), -LXP_ECHILD);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getuid32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getegid32, 0, 0, 0, 0, 0, 0), 0);
	/* Console fds are ttys: TCGETS fills a canonical termios (so isatty → the
	 * shell goes interactive); a non-open fd is not a tty. */
	lxp_termios tio;
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TCGETS, (long)(uintptr_t)&tio, 0, 0, 0), 0);
	assert_true((tio.c_lflag & LXP_ICANON) != 0);
	assert_true((tio.c_lflag & LXP_ECHO) != 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 7, LXP_TCGETS, (long)(uintptr_t)&tio, 0, 0,
				     0),
			 -LXP_ENOTTY);
	lxp_winsize ws;
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_ioctl, 1, LXP_TIOCGWINSZ, (long)(uintptr_t)&ws, 0, 0, 0), 0);
	assert_int_equal(ws.ws_col, 80);
	/* fcntl F_DUPFD duplicates stdin to the lowest free fd >= arg; a too-high
	 * arg has no slot (the shell then retries low for its interactive fd). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, 0, LXP_F_DUPFD, 3, 0, 0, 0), 3);
	/* A too-high arg (the shell asks for >=255) falls back to the lowest free fd. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, 0, LXP_F_DUPFD, 255, 0, 0, 0), 4);
	/* A blocking poll (timeout < 0) reports the console ready; the caller then
	 * blocks in read() for the real byte. */
	lxp_pollfd pfd = {.fd = 0, .events = LXP_POLLIN, .revents = 0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)&pfd, 1, -1, 0, 0, 0), 1);
	assert_int_equal(pfd.revents, LXP_POLLIN);
	/* A short finite poll is a "is input pending right now?" probe (vi's repaint
	 * gate / read_key's ESC-sequence timeout). With no read-ahead we honestly
	 * report not-ready so a lone ESC stays ESC and vi repaints while inserting. */
	pfd.revents = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)&pfd, 1, 50, 0, 0, 0), 0);
	assert_int_equal(pfd.revents, 0);
	/* Thread-bookkeeping stubs succeed so libc startup proceeds. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_set_tid_address, 0, 0, 0, 0, 0, 0), 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_set_robust_list, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, 0, 0, 0, 0, 0, 0), 0);
	/* A thread reports its task id through gettid and its group id through getpid. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_gettid, 0, 0, 0, 0, 0, 0), 1);
	p.pid = 7;
	p.group->tgid = 3;
	assert_int_equal(lxp_syscall(&p, LXP_NR_gettid, 0, 0, 0, 0, 0, 0), 7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getpid, 0, 0, 0, 0, 0, 0), 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_prctl, 0, 0, 0, 0, 0, 0), 0);
	/* rt_sigaction records the per-signal disposition (sa_handler@0, sa_restorer@8)
	 * for the engine seam to deliver; the old disposition is reported via oact. */
	uint32_t act[5] = {0x1234, 0, 0x5678, 0}, oact[5] = {0xff, 0, 0xff, 0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigaction, LXP_SIGINT, (long)(uintptr_t)act,
				     (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_int_equal((uint32_t)p.sighand->handler[LXP_SIGINT], 0x1234);
	assert_int_equal((uint32_t)p.sighand->restorer, 0x5678);
	assert_int_equal(oact[0], LXP_SIG_DFL); /* was unset (default) */
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigaction, 99, (long)(uintptr_t)act, 0, 8, 0, 0),
			 -LXP_EINVAL);
	/* getcwd writes "/" and returns its length incl. NUL; -ERANGE if too small. */
	char cwd[8] = {0};
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_getcwd, (long)(uintptr_t)cwd, sizeof(cwd), 0, 0, 0, 0), 2);
	assert_string_equal(cwd, "/");
	assert_int_equal(lxp_syscall(&p, LXP_NR_getcwd, (long)(uintptr_t)cwd, 1, 0, 0, 0, 0),
			 -LXP_ERANGE);
}

/* The console is a tty: TCGETS returns what TCSETS set (so a program restoring saved
 * settings restores its own), TIOCSWINSZ sticks, and a new tty starts from the cooked
 * defaults with ^C and ^Z. */
static void test_lnx_console_termios_roundtrip(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_tty_init(lxp_console_tty());

	lxp_termios tio;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TCGETS, (long)(uintptr_t)&tio, 0, 0,
				     0),
			 0);
	assert_int_equal(tio.c_cc[LXP_VINTR], 3);
	assert_int_equal(tio.c_cc[LXP_VSUSP], 26);
	tio.c_lflag &= ~(LXP_ICANON | LXP_ECHO | LXP_ISIG);
	tio.c_cc[LXP_VMIN] = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TCSETSW, (long)(uintptr_t)&tio, 0,
				     0, 0),
			 0);
	lxp_termios got;
	memset(&got, 0xa5, sizeof(got));
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 1, LXP_TCGETS, (long)(uintptr_t)&got, 0, 0,
				     0),
			 0);
	assert_memory_equal(&got, &tio, sizeof(tio));

	lxp_winsize ws = {.ws_row = 50, .ws_col = 132};
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 1, LXP_TIOCSWINSZ, (long)(uintptr_t)&ws, 0,
				     0, 0),
			 0);
	lxp_winsize wgot = {0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TIOCGWINSZ, (long)(uintptr_t)&wgot,
				     0, 0, 0),
			 0);
	assert_int_equal(wgot.ws_row, 50);
	assert_int_equal(wgot.ws_col, 132);

	/* Before a tcsetpgrp the caller is reported as the foreground group. */
	uint32_t pgrp = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TIOCGPGRP, (long)(uintptr_t)&pgrp, 0,
				     0, 0),
			 0);
	assert_int_equal(pgrp, (uint32_t)p.pid);
	pgrp = 9;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, 0, LXP_TIOCSPGRP, (long)(uintptr_t)&pgrp, 0,
				     0, 0),
			 0);
	assert_int_equal(lxp_console_tty()->fg_pgrp, 9);
	lxp_tty_init(lxp_console_tty());
}

static void assert_stack_aux(const uintptr_t *aux, uint32_t uid, uint32_t euid, uint32_t gid,
			     uint32_t egid, int secure)
{
	assert_int_equal(aux[0], LXP_AT_PAGESZ);
	assert_int_equal(aux[1], 4096);
	assert_int_equal(aux[2], LXP_AT_RANDOM);
	assert_non_null((void *)aux[3]);
	for (int i = 0; i < 16; i++)
		assert_int_equal(((const uint8_t *)aux[3])[i], (uint8_t)(0xa5u ^ (uint8_t)i));

	const uintptr_t ids[] = {11, uid, 12, euid, 13, gid, 14, egid, 23, (uintptr_t)secure, 0, 0};
	for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
		assert_int_equal(aux[4 + i], ids[i]);
}

static void test_lnx_stack_bounds(void **state)
{
	(void)state;
	static uint8_t stk[512] __attribute__((aligned(8)));
	const char *const argv[] = {"x", NULL};
	for (int fdpic = 0; fdpic <= 1; fdpic++) {
		/* One string, 16 random bytes, argv and empty envp, 8 or 13 auxv pairs. */
		size_t bytes = 2 + 16 + (fdpic ? 4 + 26 : 6 + 16) * sizeof(uintptr_t);
		assert_null(lxp_setup_stack(stk, bytes - 1, 1, argv, NULL, fdpic, 0, 0, 0, 0));
		uintptr_t *sp = lxp_setup_stack(stk, bytes, 1, argv, NULL, fdpic, 0, 0, 0, 0);
		assert_ptr_equal(sp, stk);
		assert_stack_aux(sp + (fdpic ? 14 : 6), 0, 0, 0, 0, 0);
	}
}

static void test_lnx_stack_ids(void **state)
{
	(void)state;
	static uint8_t stk[512] __attribute__((aligned(8)));
	const char *const argv[] = {"x", NULL};
	for (int fdpic = 0; fdpic <= 1; fdpic++) {
		for (int mask = 0; mask < 4; mask++) {
			uint32_t euid = (mask & 1) ? 1001 : 1000;
			uint32_t egid = (mask & 2) ? 2001 : 2000;
			lxp_thread_group_t group = {
				.uid = {1000, euid, 0},
				.gid = {2000, egid, 0},
			};
			uintptr_t *sp = lxp_setup_group_stack(stk, sizeof(stk), 1, argv, NULL,
							      fdpic, 0, 0, 0, 0, &group);
			assert_non_null(sp);
			assert_int_equal((uintptr_t)sp & 7u, 0);
			assert_stack_aux(sp + (fdpic ? 14 : 6), 1000, euid, 2000, egid, mask != 0);
		}
	}
}

static void test_lnx_setup_stack(void **state)
{
	(void)state;
	static uint8_t stk[512] __attribute__((aligned(8)));
	const char *const argv[] = {"/bin/app", "arg1", NULL};
	const char *const envp[] = {"PATH=/bin", "HOME=/", NULL};

	/* uClinux/bFLT layout: sp[0]=argc, sp[1]=argv ptr, sp[2]=envp ptr. */
	uintptr_t *sp = lxp_setup_stack(stk, sizeof(stk), 2, argv, envp, 0, 0, 0, 0, 0);
	assert_non_null(sp);
	assert_int_equal((uintptr_t)sp & 7u, 0); /* SP is 8-aligned */

	assert_int_equal((int)sp[0], 2); /* argc */
	char *const *av = (char *const *)sp[1];
	assert_string_equal(av[0], "/bin/app");
	assert_string_equal(av[1], "arg1");
	assert_null((void *)av[2]); /* argv terminator */
	char *const *ev = (char *const *)sp[2];
	assert_string_equal(ev[0], "PATH=/bin");
	assert_string_equal(ev[1], "HOME=/");
	assert_null((void *)ev[2]); /* envp terminator */

	/* auxv follows the envp array's NULL (envc=2 -> at ev[3]). */
	const uintptr_t *aux = (const uintptr_t *)&ev[3];
	assert_stack_aux(aux, 0, 0, 0, 0, 0);

	/* FDPIC inline layout: sp -> argc, argv[] inline, NULL, envp[] inline, NULL, auxv.
	 * The crt reads envp as &argv[argc+1], so the env must be laid out here too. */
	uintptr_t *fsp = lxp_setup_stack(stk, sizeof(stk), 2, argv, envp, 1, 0, 0, 0, 0);
	assert_non_null(fsp);
	assert_int_equal((int)fsp[0], 2); /* argc */
	assert_string_equal((char *)fsp[1], "/bin/app");
	assert_string_equal((char *)fsp[2], "arg1");
	assert_null((void *)fsp[3]); /* argv terminator */
	assert_string_equal((char *)fsp[4], "PATH=/bin");
	assert_string_equal((char *)fsp[5], "HOME=/");
	assert_null((void *)fsp[6]);	       /* envp terminator */
	assert_int_equal(fsp[7], LXP_AT_PHDR); /* auxv begins right after the envp NULL */

	assert_stack_aux(fsp + 17, 0, 0, 0, 0, 0);

	/* A NULL environment is accepted (empty envp). */
	uintptr_t *sp2 = lxp_setup_stack(stk, sizeof(stk), 1, argv, NULL, 0, 0, 0, 0, 0);
	assert_non_null(sp2);
	assert_int_equal((int)sp2[0], 1);
	char *const *av2 = (char *const *)sp2[1];
	assert_string_equal(av2[0], "/bin/app");
	assert_null((void *)av2[1]); /* argv terminator */
	char *const *ev2 = (char *const *)sp2[2];
	assert_null((void *)ev2[0]); /* empty envp */

	/* Process creation fails closed rather than installing a predictable canary. */
	g_lxp_test_random_result = LXP_ERR_NOT_SUPPORTED;
	assert_null(lxp_setup_stack(stk, sizeof(stk), 1, argv, NULL, 0, 0, 0, 0, 0));
	g_lxp_test_random_result = LXP_OK;
}

/* The largest vectors execve captures reach the new stack intact: every argument and
 * variable, in order, with argv's strings below envp's; a stack too small for them fails
 * closed instead of writing below its floor. */
static void test_lnx_setup_stack_full_vectors(void **state)
{
	(void)state;
	static uint8_t stk[LXP_EXEC_ARGBUF + LXP_EXEC_ENVBUF + 1024] __attribute__((aligned(8)));
	static char big[LXP_EXEC_ARGBUF - LXP_EXEC_MAXARGS * 2];
	static char names[LXP_EXEC_MAXENVS][8];
	const char *argv[LXP_EXEC_MAXARGS + 1];
	const char *envp[LXP_EXEC_MAXENVS + 1];
	memset(big, 'a', sizeof(big) - 1);
	big[sizeof(big) - 1] = '\0';
	argv[0] = big;
	for (int i = 1; i < LXP_EXEC_MAXARGS; i++)
		argv[i] = "b";
	argv[LXP_EXEC_MAXARGS] = NULL;
	for (int i = 0; i < LXP_EXEC_MAXENVS; i++) {
		snprintf(names[i], sizeof(names[i]), "V%d=%d", i, i);
		envp[i] = names[i];
	}
	envp[LXP_EXEC_MAXENVS] = NULL;

	uintptr_t *sp = lxp_setup_stack(stk, sizeof(stk), LXP_EXEC_MAXARGS, argv, envp, 1, 0, 0,
					0, 0);
	assert_non_null(sp);
	assert_int_equal((int)sp[0], LXP_EXEC_MAXARGS);
	for (int i = 0; i < LXP_EXEC_MAXARGS; i++)
		assert_string_equal((char *)sp[1 + i], argv[i]);
	assert_null((void *)sp[1 + LXP_EXEC_MAXARGS]);
	const uintptr_t *ev = &sp[2 + LXP_EXEC_MAXARGS];
	for (int i = 0; i < LXP_EXEC_MAXENVS; i++)
		assert_string_equal((char *)ev[i], envp[i]);
	assert_null((void *)ev[LXP_EXEC_MAXENVS]);
	assert_true(sp[1 + LXP_EXEC_MAXARGS - 1] < ev[0]);
	assert_true(ev[LXP_EXEC_MAXENVS - 1] < (uintptr_t)stk + sizeof(stk));

	assert_null(lxp_setup_stack(stk, sizeof(big), LXP_EXEC_MAXARGS, argv, envp, 1, 0, 0, 0,
				    0));
	assert_null(lxp_setup_stack(stk, sizeof(stk), LXP_EXEC_MAXARGS + 1, argv, envp, 1, 0, 0,
				    0, 0));
}

/* Mirrors the kernel struct stat64 prefix through st_size (offset 48). */
struct test_kstat64 {
	uint64_t st_dev;
	uint8_t __pad0[4];
	uint32_t __st_ino;
	uint32_t st_mode;
	uint32_t st_nlink;
	uint32_t st_uid;
	uint32_t st_gid;
	uint64_t st_rdev;
	uint8_t __pad3[4];
	int64_t st_size;
	uint8_t __tail[64];
};

static const uint8_t k_motd[] = "Welcome to oveRTOS\n"; /* 19 bytes + NUL */
static const uint8_t k_elf[] = {0x7f, 'E', 'L', 'F'};
static const uint8_t k_script[] = "#!/bin/sh -e\necho script\n";
static const lxp_file_t k_rootfs[] = {
	{"/", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc/motd", k_motd, sizeof(k_motd) - 1, 0, 0, 0},
	{"/bin", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/bin/sh", k_elf, sizeof(k_elf), LXP_S_IFREG | 0755u, 0, 0},
	{"/bin/script", k_script, sizeof(k_script) - 1, LXP_S_IFREG | 0755u, 0, 0},
	{"/tmp", NULL, 0, LXP_S_IFDIR, 0, 0},
};
#define K_ROOTFS_N ((int)(sizeof(k_rootfs) / sizeof(k_rootfs[0])))

/* A rootfs shaped like the real Buildroot one, which k_rootfs above is not:
 * there /bin/sh is a RELATIVE symlink to busybox rather than a regular file, and
 * the script lives two directories down. Buildroot installs every applet that
 * way, so an interpreter reached through a symlink is the normal case on target,
 * not an exotic one — and nothing covered it. */
static const uint8_t k_bb_elf[] = {0x7f, 'E', 'L', 'F'};
static const uint8_t k_rcs[] = "#!/bin/sh\necho rcS\n";
static const lxp_file_t k_lnkfs[] = {
	{"/", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/bin", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/bin/busybox", k_bb_elf, sizeof(k_bb_elf), LXP_S_IFREG | 0755u, 0, 0},
	{"/bin/sh", (const uint8_t *)"busybox", 7, LXP_S_IFLNK, 0, 0},
	{"/etc", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc/init.d", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc/init.d/rcS", k_rcs, sizeof(k_rcs) - 1, LXP_S_IFREG | 0755u, 0, 0},
};
#define K_LNKFS_N ((int)(sizeof(k_lnkfs) / sizeof(k_lnkfs[0])))

/* fcntl(F_GETFL) must report a truthful access mode: uClibc's fdopen() checks the
 * FILE* mode against it, so a writable fd answering O_RDONLY fails
 * fdopen(fd, "w") with EINVAL. That is what broke dropbearkey's .pub write on
 * target while the key itself generated fine. */
static void test_lnx_fcntl_getfl_access_mode(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	/* A writable tmpfs fd must not claim to be read-only. */
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/k.pub",
			      LXP_O_RDWR | LXP_O_CREAT, 0644, 0, 0);
	assert_true(fd >= 0);
	long fl = lxp_syscall(&p, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0);
	assert_true(fl >= 0);
	assert_int_not_equal(fl & LXP_O_ACCMODE, LXP_O_RDONLY);

	/* A read-only rootfs fd may. */
	long rfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
			       LXP_O_RDONLY, 0, 0, 0);
	assert_true(rfd >= 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, rfd, LXP_F_GETFL, 0, 0, 0, 0) &
				 LXP_O_ACCMODE,
			 LXP_O_RDONLY);
}

/* Two guests can be parked with an exec request pending at the same time — a
 * pipeline forks several — so the capture is per-proc rather than one global
 * staging buffer. Nothing pinned that: with a shared buffer both procs would
 * still pass every single-proc test and only corrupt each other under
 * concurrency, where it reads as a random wrong-program launch. */
static void test_lnx_exec_capture_is_per_proc(void **state)
{
	(void)state;
	lxp_arena_t arena_a, arena_b;
	lxp_proc_t a, b;
	setup_proc(&a, &arena_a);
	setup_proc(&b, &arena_b);
	lxp_proc_set_rootfs(&a, k_rootfs, K_ROOTFS_N);
	lxp_proc_set_rootfs(&b, k_rootfs, K_ROOTFS_N);

	char *const argv_a[] = {"aaa", "a1", NULL};
	char *const envp_a[] = {"A=1", NULL};
	char *const argv_b[] = {"bbb", "b1", "b2", NULL};
	char *const envp_b[] = {"B=2", NULL};

	/* Interleave: b's capture must not disturb a's already-pending one. */
	assert_int_equal(lxp_syscall(&a, LXP_NR_execve, (long)(uintptr_t)"/bin/sh",
				     (long)(uintptr_t)argv_a, (long)(uintptr_t)envp_a, 0, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(&b, LXP_NR_execve, (long)(uintptr_t)"/bin/sh",
				     (long)(uintptr_t)argv_b, (long)(uintptr_t)envp_b, 0, 0, 0),
			 0);

	assert_int_equal(a.intent.kind, LXP_INTENT_EXEC);
	assert_int_equal(b.intent.kind, LXP_INTENT_EXEC);
	assert_int_equal(a.exec_capture->argc, 2);
	assert_int_equal(b.exec_capture->argc, 3);
	assert_string_equal(EXEC_ARG(a, 0), "aaa");
	assert_string_equal(EXEC_ARG(a, 1), "a1");
	assert_string_equal(EXEC_ARG(b, 0), "bbb");
	assert_string_equal(EXEC_ARG(b, 2), "b2");
	assert_int_equal(a.exec_capture->envc, 1);
	assert_int_equal(b.exec_capture->envc, 1);
	assert_string_equal(EXEC_ENV(a, 0), "A=1");
	assert_string_equal(EXEC_ENV(b, 0), "B=2");

	/* The buffers are distinct storage, not two views of one staging area. */
	assert_ptr_not_equal(a.exec_capture->argv_buf, b.exec_capture->argv_buf);
	assert_ptr_not_equal(a.exec_capture->env_buf, b.exec_capture->env_buf);
}

/* Exec a #! script whose interpreter is a symlink — BusyBox init running
 * /etc/init.d/rcS, which fails on target with ENOENT. */
static void test_lnx_exec_script_symlink_interp(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_lnkfs, K_LNKFS_N);

	/* setup_proc leaves an all-permitting access_ok range, and that is exactly
	 * what hid this bug: on target the #! interpreter path is a kernel stack
	 * buffer OUTSIDE the guest's region, so lxp_resolve_path()'s user-pointer guard
	 * rejected it and every interpreter script died with ENOENT. A test with no
	 * region bound can never see that. So give this proc a real one — argv and
	 * the strings it points at laid out in one blob, the way a guest's are —
	 * and nothing the kernel owns may be passed off as guest memory. */
	static struct {
		char *vec[2];
		char path[32];
	} gmem;
	memcpy(gmem.path, "/etc/init.d/rcS", sizeof("/etc/init.d/rcS"));
	gmem.vec[0] = gmem.path;
	gmem.vec[1] = NULL;
	p.mm->region_lo = (uintptr_t)&gmem;
	p.mm->region_hi = p.mm->region_lo + sizeof(gmem);

	long rc = lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)gmem.path,
			      (long)(uintptr_t)gmem.vec, 0, 0, 0, 0);
	assert_int_equal(rc, 0);
	/* Re-targeted at the interpreter's target, not the script. */
	assert_int_equal(p.intent.kind, LXP_INTENT_EXEC);
	assert_string_equal(k_lnkfs[p.intent.data.exec.file_idx].path, "/bin/busybox");
	assert_int_equal(p.exec_capture->argc, 2);
	assert_string_equal(EXEC_ARG(p, 0), "/bin/sh");
	assert_string_equal(EXEC_ARG(p, 1), "/etc/init.d/rcS");
}

static void test_lnx_file(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	const long motd_len = (long)(sizeof(k_motd) - 1);

	/* open a rootfs file -> a fresh (>= 3) fd. */
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
			      LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);

	/* sequential read + short read + EOF. */
	char buf[32];
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 7, 0, 0, 0), 7);
	assert_memory_equal(buf, "Welcome", 7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, sizeof(buf), 0, 0,
				     0),
			 motd_len - 7);
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, sizeof(buf), 0, 0, 0), 0);

	/* lseek SET / END. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 7, 0, 0, 0), 7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), motd_len);

	/* fstat64: a regular file with the right size. */
	struct test_kstat64 st;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)&st, 0, 0, 0, 0), 0);
	assert_int_equal(st.st_mode & 0xf000u, LXP_S_IFREG);
	assert_int_equal((long)st.st_size, motd_len);

	/* close -> the fd is no longer valid. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 1, 0, 0, 0),
			 -LXP_EBADF);

	/* errors: missing path, write attempt on the read-only fs. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/nope",
				     LXP_O_RDONLY, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
				     1 /* O_WRONLY */, 0, 0, 0),
			 -LXP_EROFS);

	/* fstat64 on a standard stream reports a character device. */
	struct test_kstat64 st2;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, 1, (long)(uintptr_t)&st2, 0, 0, 0, 0), 0);
	assert_int_equal(st2.st_mode & 0xf000u, LXP_S_IFCHR);
}

static void test_dup_and_fork_share_file_offset(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
			      LXP_O_RDONLY, 0, 0, 0);
	long alias = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(fd >= 3 && alias >= 3);
	char buf[8];
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 7, 0, 0, 0), 7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, alias, (long)(uintptr_t)buf, 3, 0, 0, 0), 3);
	assert_memory_equal(buf, " to", 3);

	lxp_proc_t child = p;
	assert_int_equal(lxp_fd_fork_inherit(&child), 0);
	assert_int_equal(lxp_syscall(&child, LXP_NR_read, fd, (long)(uintptr_t)buf, 3, 0, 0, 0), 3);
	assert_memory_equal(buf, " ov", 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, alias, (long)(uintptr_t)buf, 4, 0, 0, 0), 4);
	assert_memory_equal(buf, "eRTO", 4);
	lxp_fd_close_all(&child);
	lxp_fd_close_all(&p);
}

/* ARM struct flock64 (commands 12-14). */
struct t_flock64 {
	int16_t l_type, l_whence;
	uint32_t pad;
	int64_t l_start, l_len;
	int32_t l_pid, pad2;
};

static long lk(lxp_proc_t *p, long fd, int cmd, int type, int64_t start, int64_t len,
	       struct t_flock64 *out)
{
	struct t_flock64 l = {.l_type = (int16_t)type, .l_start = start, .l_len = len};
	long rc = lxp_syscall(p, LXP_NR_fcntl64, fd, cmd, (long)(uintptr_t)&l, 0, 0, 0);
	if (out)
		*out = l;
	return rc;
}

/* Record locks between descriptor tables, as Linux answers the same steps: conflicts,
 * F_GETLK reports, a split unlock, merging, release at any close of the file and at
 * exit; a forked table inherits none, a table shared by CLONE_FILES owns them all. */
static void test_record_locks(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
	p.group->tgid = 10;
	static const char lk_path[] = "/tmp/lk";
	const long path = (long)(uintptr_t)lk_path;
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, path, LXP_O_RDWR | LXP_O_CREAT, 0644,
			      0, 0);
	assert_true(fd >= 3);
	lxp_proc_t c = p, t = p;
	assert_int_equal(lxp_proc_resources_fork(&c, &p, 0), 0);
	assert_int_equal(lxp_proc_group_fork(&c, &p, 0, 20), 0);
	assert_int_equal(lxp_proc_resources_fork(&t, &p, LXP_CLONE_FILES), 0);
	assert_int_equal(lxp_proc_group_fork(&t, &p, 0, 30), 0);
	struct t_flock64 r;

	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, 0, 10, NULL), 0);
	assert_int_equal(lk(&c, fd, LXP_F_GETLK64, LXP_F_RDLCK, 5, 1, &r), 0);
	assert_int_equal(r.l_type, LXP_F_WRLCK);
	assert_int_equal(r.l_start, 0);
	assert_int_equal(r.l_len, 10);
	assert_int_equal(r.l_pid, 10);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_RDLCK, 5, 1, NULL), -LXP_EAGAIN);
	assert_int_equal(lk(&c, fd, LXP_F_SETLKW64, LXP_F_RDLCK, 5, 1, NULL), -LXP_EAGAIN);
	assert_int_equal(lk(&p, fd, LXP_F_GETLK64, LXP_F_WRLCK, 0, 0, &r), 0); /* own lock */
	assert_int_equal(r.l_type, LXP_F_UNLCK);
	assert_int_equal(lk(&t, fd, LXP_F_GETLK64, LXP_F_WRLCK, 0, 0, &r), 0); /* shared table */
	assert_int_equal(r.l_type, LXP_F_UNLCK);
	lxp_proc_resources_put(&t);
	lxp_proc_group_put(&t);

	/* Unlocking the middle leaves both ends; the child's lock fills the hole. */
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_UNLCK, 3, 1, NULL), 0);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_WRLCK, 3, 1, NULL), 0);
	assert_int_equal(lk(&c, fd, LXP_F_GETLK64, LXP_F_RDLCK, 8, 1, &r), 0);
	assert_int_equal(r.l_start, 4);
	assert_int_equal(r.l_len, 6);
	assert_int_equal(lk(&c, fd, LXP_F_GETLK64, LXP_F_RDLCK, 2, 1, &r), 0);
	assert_int_equal(r.l_start, 0);
	assert_int_equal(r.l_len, 3);
	assert_int_equal(lk(&p, fd, LXP_F_GETLK64, LXP_F_RDLCK, 3, 1, &r), 0);
	assert_int_equal(r.l_pid, 20);

	/* Same-type neighbours merge: one report covers both; a downgrade splits by type. */
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_WRLCK, 20, 5, NULL), 0);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_WRLCK, 25, 5, NULL), 0);
	assert_int_equal(lk(&p, fd, LXP_F_GETLK64, LXP_F_RDLCK, 22, 0, &r), 0);
	assert_int_equal(r.l_start, 20);
	assert_int_equal(r.l_len, 10);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_RDLCK, 24, 2, NULL), 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_RDLCK, 24, 2, NULL), 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_RDLCK, 23, 2, NULL), -LXP_EAGAIN);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_UNLCK, 24, 2, NULL), 0);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_WRLCK, 40, -5, NULL), 0); /* [35, 39] */
	assert_int_equal(lk(&p, fd, LXP_F_GETLK64, LXP_F_RDLCK, 30, 0, &r), 0);
	assert_int_equal(r.l_start, 35);
	assert_int_equal(r.l_len, 5);

	/* The 32-bit struct flock: l_pid at offset 12; EOVERFLOW for a lock whose end, or
	 * start, lies past 2 GiB. */
	int32_t s[4] = {LXP_F_WRLCK, 3, 1, 0}; /* l_type, l_whence 0; l_start 3, l_len 1 */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, 5, (long)(uintptr_t)s, 0, 0, 0), 0);
	assert_int_equal(s[2], 1);
	assert_int_equal(s[3], 20);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_RDLCK, 0x7ffffff0, 0x20, NULL), 0);
	s[1] = 0x7ffffff0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, 5, (long)(uintptr_t)s, 0, 0, 0),
			 -LXP_EOVERFLOW);
	assert_int_equal(lk(&c, fd, LXP_F_SETLK64, LXP_F_WRLCK, 0x80000000LL, 0, NULL), 0);
	s[0] = LXP_F_RDLCK;
	s[1] = 0x7fffffff; /* to end of file */
	s[2] = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, 5, (long)(uintptr_t)s, 0, 0, 0),
			 -LXP_EOVERFLOW);

	long fd2 = lxp_syscall(&c, LXP_NR_openat, LXP_AT_FDCWD, path, LXP_O_RDWR, 0, 0, 0);
	assert_int_equal(lxp_syscall(&c, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lk(&c, fd2, LXP_F_SETLK64, LXP_F_WRLCK, 0, 1, NULL), -LXP_EAGAIN);
	assert_int_equal(lk(&p, fd, LXP_F_GETLK64, LXP_F_WRLCK, 3, 1, &r), 0); /* its own: gone */
	assert_int_equal(r.l_type, LXP_F_UNLCK);

	/* Any close of the file by the owning table releases all its locks there. */
	long dup = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, dup, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lk(&c, fd2, LXP_F_SETLK64, LXP_F_WRLCK, 0, 1, NULL), 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, 0, 1, NULL), -LXP_EAGAIN);

	/* The table's end (exit) releases the child's locks. */
	lxp_proc_resources_put(&c);
	lxp_proc_group_put(&c);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, 0, 0, NULL), 0);

	/* A full table: a lock that merges still fits, one needing a slot fails with ENOLCK
	 * and changes nothing. */
	assert_int_equal(lxp_proc_resources_fork(&c, &p, 0), 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_UNLCK, 0, 0, NULL), 0);
	/* uClibc's lockf64(F_LOCK) passes a struct flock64 to command 7, read as a struct
	 * flock as on Linux: the lock runs from the offset to end of file. */
	struct t_flock64 f7 = {.l_type = LXP_F_WRLCK, .l_whence = LXP_SEEK_CUR, .l_len = 5};
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 7, LXP_SEEK_SET, 0, 0, 0), 7);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, 7, (long)(uintptr_t)&f7, 0, 0, 0), 0);
	assert_int_equal(lk(&c, fd, LXP_F_GETLK64, LXP_F_RDLCK, 0, 0, &r), 0);
	assert_int_equal(r.l_start, 7);
	assert_int_equal(r.l_len, 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_UNLCK, 0, 0, NULL), 0);
	for (int i = 0; i < LXP_MAX_LOCKS; i++)
		assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, 2 * i, 1, NULL), 0);
	const int64_t top = 2 * LXP_MAX_LOCKS;
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, top, 1, NULL), -LXP_ENOLCK);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, 1, 1, NULL), 0); /* [0, 2] */
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_WRLCK, top, 1, NULL), 0);
	assert_int_equal(lk(&p, fd, LXP_F_SETLK64, LXP_F_UNLCK, 1, 1, NULL), -LXP_ENOLCK);
	assert_int_equal(lk(&c, fd, LXP_F_GETLK64, LXP_F_RDLCK, 1, 1, &r), 0);
	assert_int_equal(r.l_start, 0);
	assert_int_equal(r.l_len, 3);
	lxp_proc_resources_put(&c);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
}

static long fl(lxp_proc_t *p, long fd, int op)
{
	return lxp_syscall(p, LXP_NR_flock, fd, op, 0, 0, 0, 0);
}

/* flock: owned by the open file description, so a dup'd or forked descriptor shares
 * the lock and only the description's last close drops it; a conversion drops the old
 * lock first; nothing waits; record locks are independent. */
static void test_flock_locks(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
	static const char path[] = "/tmp/fl";
	const long o = (long)(uintptr_t)path;
	long a = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, o, LXP_O_RDWR | LXP_O_CREAT, 0644, 0,
			     0);
	long b = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, o, LXP_O_RDONLY, 0, 0, 0);
	assert_true(a >= 3 && b >= 3);
	assert_int_equal(fl(&p, a, LXP_LOCK_EX), 0);
	assert_int_equal(fl(&p, b, LXP_LOCK_SH | LXP_LOCK_NB), -LXP_EAGAIN);
	assert_int_equal(fl(&p, b, LXP_LOCK_SH), -LXP_EAGAIN); /* does not wait */
	assert_int_equal(lk(&p, a, LXP_F_SETLK64, LXP_F_WRLCK, 0, 0, NULL), 0);
	lxp_proc_t c = p;
	assert_int_equal(lxp_proc_resources_fork(&c, &p, 0), 0);
	assert_int_equal(fl(&c, b, LXP_LOCK_SH | LXP_LOCK_NB), -LXP_EAGAIN);

	long d = lxp_syscall(&p, LXP_NR_dup, a, 0, 0, 0, 0, 0);
	assert_int_equal(fl(&c, a, LXP_LOCK_EX | LXP_LOCK_NB), 0); /* the shared description */
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, a, 0, 0, 0, 0, 0), 0);
	lxp_proc_resources_put(&c);
	assert_int_equal(fl(&p, b, LXP_LOCK_SH | LXP_LOCK_NB), -LXP_EAGAIN);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, d, 0, 0, 0, 0, 0), 0); /* the last */
	assert_int_equal(fl(&p, b, LXP_LOCK_SH | LXP_LOCK_NB), 0);

	long e = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, o, LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(fl(&p, e, LXP_LOCK_SH), 0);
	assert_int_equal(fl(&p, b, LXP_LOCK_EX | LXP_LOCK_NB), -LXP_EAGAIN);
	assert_int_equal(fl(&p, e, LXP_LOCK_EX | LXP_LOCK_NB), 0); /* b's SH is gone */
	assert_int_equal(fl(&p, e, LXP_LOCK_UN), 0);
	assert_int_equal(fl(&p, b, LXP_LOCK_EX), 0);

	assert_int_equal(fl(&p, b, LXP_LOCK_SH | LXP_LOCK_UN), -LXP_EINVAL);
	assert_int_equal(fl(&p, 99, 0), -LXP_EINVAL);
	assert_int_equal(fl(&p, 99, LXP_LOCK_UN), -LXP_EBADF);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, b, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, e, 0, 0, 0, 0, 0), 0);
}

static void test_clone_resource_sharing_flags(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t parent;
	const int sig = 10;
	setup_proc(&parent, &arena);
	strcpy(parent.fs_context->cwd, "/parent");
	parent.sighand->handler[sig] = 0x1234;

	lxp_proc_t shared = parent;
	assert_int_equal(lxp_proc_resources_fork(&shared, &parent,
						 LXP_CLONE_FILES | LXP_CLONE_FS |
							 LXP_CLONE_SIGHAND),
			 0);
	assert_ptr_equal(shared.files, parent.files);
	assert_ptr_equal(shared.fs_context, parent.fs_context);
	assert_ptr_equal(shared.sighand, parent.sighand);
	assert_int_equal(lxp_syscall(&shared, LXP_NR_umask, 010077, 0, 0, 0, 0, 0), 0022);
	strcpy(shared.fs_context->cwd, "/shared");
	shared.sighand->handler[sig] = 0x5678;
	shared.sighand->mask[sig] = lxp_sig_bit(64);
	assert_int_equal(parent.sighand->mask[sig], lxp_sig_bit(64));
	assert_string_equal(parent.fs_context->cwd, "/shared");
	assert_int_equal(parent.sighand->handler[sig], 0x5678);
	assert_int_equal(lxp_fd_close(&shared, 0), 0);
	assert_int_equal(lxp_fd_kind(&parent, 0), LXP_FD_FREE);
	lxp_proc_resources_put(&shared);
	assert_int_equal(parent.files->refs, 1);

	lxp_proc_t copied = parent;
	parent.sighand->nocldwait = 1;
	parent.sighand->nocldstop = 1;
	assert_int_equal(lxp_proc_resources_fork(&copied, &parent, 0), 0);
	assert_true(copied.sighand->nocldwait);
	assert_true(copied.sighand->nocldstop);
	assert_ptr_not_equal(copied.files, parent.files);
	assert_ptr_not_equal(copied.fs_context, parent.fs_context);
	assert_ptr_not_equal(copied.sighand, parent.sighand);
	assert_int_equal(lxp_syscall(&copied, LXP_NR_umask, 0002, 0, 0, 0, 0, 0), 0077);
	assert_int_equal(lxp_syscall(&parent, LXP_NR_umask, 0022, 0, 0, 0, 0, 0), 0077);
	strcpy(copied.fs_context->cwd, "/private");
	copied.sighand->handler[sig] = 0x9abc;
	assert_int_equal(copied.sighand->mask[sig], lxp_sig_bit(64));
	copied.sighand->mask[sig] = 0;
	assert_int_equal(parent.sighand->mask[sig], lxp_sig_bit(64));
	assert_string_equal(parent.fs_context->cwd, "/shared");
	assert_int_equal(parent.sighand->handler[sig], 0x5678);
	assert_int_equal(lxp_fd_close(&copied, 1), 0);
	assert_int_equal(lxp_fd_kind(&parent, 1), LXP_FD_CONSOLE);

	lxp_proc_t shared_mm = parent;
	assert_int_equal(lxp_proc_mm_fork(&shared_mm, &parent, LXP_CLONE_VM), 0);
	assert_ptr_equal(shared_mm.mm, parent.mm);
	shared_mm.mm->brk_cur += 16;
	assert_int_equal(parent.mm->brk_cur, shared_mm.mm->brk_cur);
	lxp_proc_mm_put(&shared_mm);

	lxp_proc_t copied_mm = parent;
	assert_int_equal(lxp_proc_mm_fork(&copied_mm, &parent, 0), 0);
	assert_ptr_not_equal(copied_mm.mm, parent.mm);
	uintptr_t parent_brk = parent.mm->brk_cur;
	copied_mm.mm->brk_cur += 16;
	assert_int_equal(parent.mm->brk_cur, parent_brk);
	lxp_proc_mm_put(&copied_mm);

	parent.group->tgid = 10;
	parent.group->ppid = 2;
	parent.group->pgid = 7;
	parent.group->live_children = 1;
	const uint64_t data[2] = {0x80000u, 0x200000u};
	uint64_t got[2] = {0, 0};
	assert_int_equal(data_limit(&parent, 0, data, NULL), 0);
	lxp_proc_t thread_group = parent;
	assert_int_equal(lxp_proc_group_fork(&thread_group, &parent, LXP_CLONE_THREAD, 11), 0);
	assert_ptr_equal(thread_group.group, parent.group);
	thread_group.group->pgid = 8;
	assert_int_equal(parent.group->pgid, 8);
	const uint64_t shared_data[2] = {0x40000u, 0x200000u};
	thread_group.pid = 11;
	assert_int_equal(data_limit(&thread_group, 11, shared_data, NULL), 0); /* own tid */
	assert_int_equal(data_limit(&thread_group, 10, NULL, got), 0);	       /* its tgid */
	assert_int_equal(data_limit(&parent, 0, NULL, got), 0);
	assert_true(got[0] == 0x40000u && got[1] == 0x200000u);
	lxp_proc_group_put(&thread_group);

	lxp_proc_t child_group = parent;
	assert_int_equal(lxp_proc_group_fork(&child_group, &parent, 0, 20), 0);
	assert_ptr_not_equal(child_group.group, parent.group);
	assert_int_equal(child_group.group->tgid, 20);
	assert_int_equal(child_group.group->ppid, 10);
	assert_int_equal(child_group.group->pgid, 8);
	assert_int_equal(child_group.group->live_children, 0);
	assert_int_equal(child_group.group->child_count, 0);
	assert_int_equal(data_limit(&child_group, 0, NULL, got), 0); /* inherited */
	assert_true(got[0] == 0x40000u && got[1] == 0x200000u);
	const uint64_t child_data[2] = {0x100000u, UINT64_MAX};
	assert_int_equal(data_limit(&child_group, 0, child_data, NULL), 0);
	assert_int_equal(data_limit(&parent, 0, NULL, got), 0);
	assert_true(got[0] == 0x40000u && got[1] == 0x200000u);
	lxp_proc_group_put(&child_group);

	lxp_proc_resources_put(&copied);
	lxp_proc_resources_put(&parent);
	lxp_proc_mm_put(&parent);
	lxp_proc_group_put(&parent);
}

static void test_eventfd_alias_survives_peer_close(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	long fd = lxp_syscall(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
	long alias = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(fd >= 3 && alias >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, alias, 0, 0, 0, 0, 0), 0);
	uint64_t one = 1, value = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)&one, sizeof(one), 0, 0,
				     0),
			 sizeof(one));
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)&value, sizeof(value), 0,
				     0, 0),
			 sizeof(value));
	assert_int_equal(value, 1);
}

static void test_maximum_descriptor_aliases_keep_last_reference_live(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
			      LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	while (lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0) >= 0)
		;

	lxp_proc_t children[LXP_NSLOT - 1];
	for (int i = 0; i < LXP_NSLOT - 1; i++) {
		children[i] = p;
		assert_int_equal(lxp_fd_fork_inherit(&children[i]), 0);
	}
	lxp_fd_close_all(&p);
	for (int i = 0; i < LXP_NSLOT - 2; i++)
		lxp_fd_close_all(&children[i]);

	char byte = 0;
	assert_int_equal(lxp_syscall(&children[LXP_NSLOT - 2], LXP_NR_read, fd,
				     (long)(uintptr_t)&byte, 1, 0, 0, 0),
			 1);
	assert_int_equal(byte, 'W');
	lxp_fd_close_all(&children[LXP_NSLOT - 2]);
}

static long ap_open(lxp_proc_t *p, long flags)
{
	return lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/tmp/ap.txt", flags,
			   0644, 0, 0);
}

static long ap_write(lxp_proc_t *p, long fd, const char *s)
{
	return lxp_syscall(p, LXP_NR_write, fd, (long)(uintptr_t)s, (long)strlen(s), 0, 0, 0);
}

static void ap_expect(lxp_proc_t *p, const char *want)
{
	char buf[32] = {0};
	long fd = ap_open(p, LXP_O_RDONLY);
	assert_true(fd >= 3);
	lxp_syscall(p, LXP_NR_read, fd, (long)(uintptr_t)buf, sizeof(buf) - 1, 0, 0, 0);
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	assert_string_equal(buf, want);
}

/* O_APPEND is a status flag: F_GETFL reports it, F_SETFL sets and clears it, and
 * every write on it (after a seek, and a positioned one) lands at end of file. */
static void tmpfs_append_flag(lxp_proc_t *p)
{
	long fd = ap_open(p, LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC);
	assert_int_equal(ap_write(p, fd, "hello"), 5);
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* uClibc's fdopen(fd, "a") sets O_APPEND on a descriptor opened without it. */
	fd = ap_open(p, LXP_O_WRONLY);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, fd, LXP_F_SETFL, LXP_O_APPEND, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_WRONLY | LXP_O_APPEND);
	assert_int_equal(ap_write(p, fd, "!"), 1);
	ap_expect(p, "hello!");
	assert_int_equal(lxp_syscall(p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(ap_write(p, fd, "?"), 1);
	assert_int_equal(lxp_syscall(p, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 7);
	assert_int_equal(lxp_syscall(p, LXP_NR_pwrite64, fd, (long)(uintptr_t) "#", 1, 0, 0, 0), 1);
	ap_expect(p, "hello!?#");
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, fd, LXP_F_SETFL, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(ap_write(p, fd, "H"), 1);
	ap_expect(p, "Hello!?#");
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* fopen("a+"): O_APPEND reported, reads start at offset 0. */
	char head[4] = {0};
	fd = ap_open(p, LXP_O_RDWR | LXP_O_APPEND);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDWR | LXP_O_APPEND);
	assert_int_equal(lxp_syscall(p, LXP_NR_read, fd, (long)(uintptr_t)head, 3, 0, 0, 0), 3);
	assert_string_equal(head, "Hel");
	assert_int_equal(ap_write(p, fd, ""), 0); /* an empty write moves no offset */
	assert_int_equal(lxp_syscall(p, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 3);
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* Two `>> log` writers (two O_APPEND descriptions) must not overwrite each other. */
static void tmpfs_two_appenders(lxp_proc_t *p)
{
	long fd = ap_open(p, LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC);
	assert_int_equal(ap_write(p, fd, "hello"), 5);
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	long a = ap_open(p, LXP_O_WRONLY | LXP_O_APPEND);
	long b = ap_open(p, LXP_O_WRONLY | LXP_O_APPEND);
	assert_int_equal(ap_write(p, a, "A"), 1);
	assert_int_equal(ap_write(p, b, "B"), 1);
	ap_expect(p, "helloAB");
	lxp_syscall(p, LXP_NR_close, a, 0, 0, 0, 0, 0);
	lxp_syscall(p, LXP_NR_close, b, 0, 0, 0, 0, 0);
}

/* Writable tmpfs overlay: O_CREAT makes a file, O_APPEND extends it, reads see it. */
static void test_lnx_tmpfs(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	/* O_CREAT|O_WRONLY|O_TRUNC creates a fresh writable file; write "hello". */
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/t.txt",
			      LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)"hello", 5, 0, 0, 0),
			 5);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);

	/* Re-open O_APPEND: the write lands at end-of-file, so "!" extends it. */
	fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/t.txt",
			 LXP_O_WRONLY | LXP_O_APPEND, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)"!", 1, 0, 0, 0), 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);

	/* Read it back: "hello!" (a tmpfs file shadows the read-only rootfs). */
	fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/t.txt",
			 LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	char buf[16];
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, sizeof(buf), 0, 0, 0), 6);
	assert_memory_equal(buf, "hello!", 6);

	/* fstat64: a regular file sized 6. */
	struct test_kstat64 st;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)&st, 0, 0, 0, 0), 0);
	assert_int_equal(st.st_mode & 0xf000u, LXP_S_IFREG);
	assert_int_equal((long)st.st_size, 6);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);

	/* Reading a non-existent path without O_CREAT does NOT create it. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				     (long)(uintptr_t)"/tmp/missing", LXP_O_RDONLY, 0, 0, 0),
			 -LXP_ENOENT);

	/* Sharing this proc: the host test helper has a fixed number of proc slots. */
	tmpfs_two_appenders(&p);
	tmpfs_append_flag(&p);
}

/* Unlinking a closed file returns its bytes to the pool: `cp` of a large file into /tmp
 * followed by `rm` must leave room for the next file and for a symlink. */
static void test_lnx_tmpfs_unlink_reclaims_bytes(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	static char chunk[4096];
	memset(chunk, 'x', sizeof(chunk));
	const size_t total = 3u * LXP_WFS_POOL / 4u; /* most of the pool, as a big cp does */
	for (int round = 0; round < 3; round++) {
		long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/big",
				      LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
		assert_true(fd >= 3);
		for (size_t done = 0; done < total; done += sizeof(chunk)) {
			size_t n = total - done < sizeof(chunk) ? total - done : sizeof(chunk);
			assert_int_equal(lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)chunk,
						     (long)n, 0, 0, 0),
					 (long)n);
		}
		assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
		assert_int_equal(lxp_syscall(&p, LXP_NR_unlinkat, LXP_AT_FDCWD,
					     (long)(uintptr_t)"/tmp/big", 0, 0, 0, 0),
				 0);
		assert_int_equal(lxp_syscall(&p, LXP_NR_symlinkat, (long)(uintptr_t)"/etc/passwd",
					     LXP_AT_FDCWD, (long)(uintptr_t)"/tmp/link", 0, 0, 0),
				 0);
		assert_int_equal(lxp_syscall(&p, LXP_NR_unlinkat, LXP_AT_FDCWD,
					     (long)(uintptr_t)"/tmp/link", 0, 0, 0, 0),
				 0);
	}
}

/* A new name needs an existing directory above it, as on Linux: every create call fails
 * with ENOENT under a missing parent, ENOTDIR under a file and ELOOP under a symlink loop,
 * makes nothing, and follows a symlinked parent to the directory it names. */
static const lxp_file_t k_parent_fs[] = {
	{"/", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc/motd", k_motd, sizeof(k_motd) - 1, 0, 0, 0},
	{"/tmp", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/var", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/var/tmp", (const uint8_t *)"../tmp", 6, LXP_S_IFLNK, 0, 0},	 /* to a rootfs dir */
	{"/var/run", (const uint8_t *)"/tmp/run", 8, LXP_S_IFLNK, 0, 0}, /* to a tmpfs dir */
	{"/var/file", (const uint8_t *)"/etc/motd", 9, LXP_S_IFLNK, 0, 0},
	{"/var/dang", (const uint8_t *)"/nothere", 8, LXP_S_IFLNK, 0, 0},
	{"/var/loop", (const uint8_t *)"/var/loop", 9, LXP_S_IFLNK, 0, 0},
};

static void create_ok(lxp_proc_t *p, const char *path)
{
	long fd = lxp_syscall(p, LXP_NR_open, (long)(uintptr_t)path, LXP_O_WRONLY | LXP_O_CREAT,
			      0644, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
}

static void test_lnx_tmpfs_create_needs_parent(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_parent_fs, (int)(sizeof(k_parent_fs) / sizeof(k_parent_fs[0])));
#define S(x) ((long)(uintptr_t)(x))
	/* The tmpfs is shared by every test: each name made here is removed again. */
	create_ok(&p, "/etc/new"); /* a rootfs directory takes new names */
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S("/etc/new"), 0, 0, 0, 0, 0), 0);
	create_ok(&p, "/var/tmp/new"); /* rootfs link to a rootfs directory */
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S("/var/tmp/new"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mkdir, S("/tmp/run"), 0755, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mkdir, S("/var/run/sub"), 0755, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rmdir, S("/var/run/sub"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_symlink, S("/tmp/run"), S("/tmp/l"), 0, 0, 0, 0),
			 0);
	create_ok(&p, "/tmp/l/new"); /* tmpfs link to a tmpfs directory */
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S("/tmp/l/new"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S("/tmp/l"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rmdir, S("/tmp/run"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mkdir, S("/tmp/a"), 0755, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mkdir, S("/tmp/a/b"), 0755, 0, 0, 0, 0), 0);
	create_ok(&p, "/tmp/a/b/f");

	static const struct {
		const char *path;
		long err;
	} bad[] = {
		{"/nodir/x", -LXP_ENOENT},	{"/nodir/sub/x", -LXP_ENOENT},
		{"/etc/motd/x", -LXP_ENOTDIR},	{"/etc/motd/sub/x", -LXP_ENOTDIR},
		{"/tmp/a/b/f/x", -LXP_ENOTDIR}, {"/var/file/x", -LXP_ENOTDIR},
		{"/var/dang/x", -LXP_ENOENT},	{"/var/loop/x", -LXP_ELOOP},
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		const char *path = bad[i].path;
		long err = bad[i].err;
		assert_int_equal(lxp_syscall(&p, LXP_NR_open, S(path), LXP_O_WRONLY | LXP_O_CREAT,
					     0644, 0, 0, 0),
				 err);
		assert_int_equal(lxp_syscall(&p, LXP_NR_mkdir, S(path), 0755, 0, 0, 0, 0), err);
		assert_int_equal(
			lxp_syscall(&p, LXP_NR_symlink, S("/etc/motd"), S(path), 0, 0, 0, 0), err);
		assert_int_equal(lxp_syscall(&p, LXP_NR_link, S("/etc/motd"), S(path), 0, 0, 0, 0),
				 err);
		assert_int_equal(
			lxp_syscall(&p, LXP_NR_rename, S("/tmp/a/b/f"), S(path), 0, 0, 0, 0), err);
	}
	/* link looks the old name up first. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_link, S("/none"), S("/etc/motd/x"), 0, 0, 0, 0),
			 -LXP_ENOENT);
	uint8_t st[104];
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, S("/nodir"), S(st), 0, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S("/tmp/a/b/f"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rmdir, S("/tmp/a/b"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rmdir, S("/tmp/a"), 0, 0, 0, 0, 0), 0);
#undef S
}

static long create_fd(lxp_proc_t *p, const char *path)
{
	return lxp_syscall(p, LXP_NR_open, (long)(uintptr_t)path, LXP_O_WRONLY | LXP_O_CREAT, 0644,
			   0, 0, 0);
}

static void test_lnx_tmpfs_failed_open_preserves_files(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
#define S(x) ((long)(uintptr_t)(x))
	const char *keep = "/tmp/keep", *fresh = "/tmp/fresh";
	int flags = LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC;
	long fd = lxp_syscall(&p, LXP_NR_open, S(keep), LXP_O_CREAT | LXP_O_RDWR, 0644, 0, 0, 0);
	long written = ap_write(&p, fd, "keep");

	/* Fill only the descriptor table, leaving room for new tmpfs nodes. */
	long dup = 0;
	for (int i = 0; i < LXP_MAX_FDS && dup >= 0; i++)
		dup = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	long create = lxp_syscall(&p, LXP_NR_open, S(fresh), flags, 0644, 0, 0, 0);
	long trunc = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, S(keep), flags, 0644, 0, 0);
	long missing = lxp_syscall(&p, LXP_NR_unlink, S(fresh), 0, 0, 0, 0, 0);
	char buf[4];
	long before = lxp_syscall(&p, LXP_NR_pread64, fd, S(buf), sizeof(buf), 0, 0, 0);

	/* Retry without O_CREAT to check that the original name survived too. */
	lxp_fd_close(&p, 0);
	long retry = lxp_syscall(&p, LXP_NR_open, S(keep), LXP_O_WRONLY | LXP_O_TRUNC, 0, 0, 0, 0);
	char byte;
	long after = lxp_syscall(&p, LXP_NR_pread64, fd, S(&byte), 1, 0, 0, 0);
	lxp_fd_close_all(&p);
	long removed = lxp_syscall(&p, LXP_NR_unlink, S(keep), 0, 0, 0, 0, 0);
#undef S
	assert_int_equal(written, 4);
	assert_int_equal(dup, -LXP_EMFILE);
	assert_int_equal(create, -LXP_EMFILE);
	assert_int_equal(trunc, -LXP_EMFILE);
	assert_int_equal(missing, -LXP_ENOENT);
	assert_int_equal(before, 4);
	assert_memory_equal(buf, "keep", 4);
	assert_int_equal(retry, 0);
	assert_int_equal(after, 0);
	assert_int_equal(removed, 0);
}

static long resize_file(lxp_proc_t *p, long fd, long size)
{
	return lxp_syscall(p, LXP_NR_ftruncate64, fd, 0, size, 0, 0, 0);
}

static void test_lnx_tmpfs_statfs(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
#define S(x) ((long)(uintptr_t)(x))
#define STATFS(nr, arg, st) lxp_syscall(&p, LXP_NR_##nr, arg, sizeof(st), S(&(st)), 0, 0, 0)
	struct lxp_statfs64 root, tmp, empty, written, dir_stat, file_stat, shrunk, held, after;
	/* Start with an implicit root, then install the image containing /tmp. */
	assert_int_equal(STATFS(statfs64, S("/"), root), 0);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
	assert_int_equal(STATFS(statfs64, S("/tmp"), tmp), 0);
	long dir = lxp_syscall(&p, LXP_NR_open, S("/tmp"), LXP_O_RDONLY, 0, 0, 0, 0);
	const char *path = "/tmp/capacity";
	long fd = create_fd(&p, path);
	assert_int_equal(STATFS(statfs64, S(path), empty), 0);
	assert_int_equal(ap_write(&p, fd, "ab"), 2);
	assert_int_equal(STATFS(statfs64, S("/"), written), 0);
	assert_int_equal(STATFS(fstatfs64, dir, dir_stat), 0);
	assert_int_equal(STATFS(fstatfs64, fd, file_stat), 0);
	assert_int_equal(resize_file(&p, fd, 1), 0);
	assert_int_equal(STATFS(statfs64, S(path), shrunk), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, S(path), 0, 0, 0, 0, 0), 0);
	assert_int_equal(STATFS(statfs64, S(path), after), -LXP_ENOENT);
	assert_int_equal(STATFS(fstatfs64, fd, held), 0);
	lxp_fd_close_all(&p);
	assert_int_equal(STATFS(statfs64, S("/tmp"), after), 0);
#undef STATFS
#undef S
	assert_int_equal(root.f_type, LXP_TMPFS_MAGIC);
	assert_int_equal(root.f_bsize, LXP_ARENA_ALIGN);
	assert_int_equal(root.f_frsize, root.f_bsize);
	assert_int_equal(root.f_blocks * root.f_frsize, LXP_WFS_POOL);
	assert_int_equal(root.f_files, LXP_NWNODE);
	assert_memory_equal(&root, &tmp, sizeof(root));
	assert_int_equal(empty.f_ffree, root.f_ffree - 1);
	assert_int_equal(empty.f_bfree, root.f_bfree);
	/* A small write reserves 256 bytes plus an aligned arena header. */
	assert_int_equal((empty.f_bfree - written.f_bfree) * root.f_frsize, 256 + LXP_ARENA_ALIGN);
	assert_int_equal(written.f_bavail, written.f_bfree);
	assert_memory_equal(&written, &dir_stat, sizeof(written));
	assert_memory_equal(&written, &file_stat, sizeof(written));
	assert_int_equal(shrunk.f_bfree, empty.f_bfree - 2);
	assert_int_equal(shrunk.f_ffree, empty.f_ffree);
	assert_memory_equal(&shrunk, &held, sizeof(shrunk));
	assert_memory_equal(&root, &after, sizeof(root));
}

/* The same competing allocation must fit after truncation, before final close. */
static void check_tmpfs_shrink(int reopen)
{
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
#define S(x) ((long)(uintptr_t)(x))
	const char *path = "/tmp/shrink", *other = "/tmp/other";
	long size = LXP_WFS_POOL * 3 / 4;
	long a = lxp_syscall(&p, LXP_NR_open, S(path), LXP_O_CREAT | LXP_O_RDWR, 0644, 0, 0, 0);
	long b = create_fd(&p, other);
	long grow = resize_file(&p, a, size);
	long written = ap_write(&p, a, "keepdrop");
	long before = resize_file(&p, b, size);
	long trunc = 0;
	if (reopen)
		trunc = lxp_syscall(&p, LXP_NR_open, S(path), LXP_O_WRONLY | LXP_O_TRUNC, 0, 0, 0,
				    0);
	long removed = lxp_syscall(&p, LXP_NR_unlink, S(path), 0, 0, 0, 0, 0);
	if (!reopen)
		trunc = resize_file(&p, a, 4);
	long retry = resize_file(&p, b, size);
	long offset = lxp_syscall(&p, LXP_NR_lseek, a, 0, LXP_SEEK_CUR, 0, 0, 0);
	long empty = ap_write(&p, a, "");
	long end = lxp_syscall(&p, LXP_NR_lseek, a, 0, LXP_SEEK_END, 0, 0, 0);
	char buf[8];
	long regrow = resize_file(&p, a, sizeof(buf));
	long read = lxp_syscall(&p, LXP_NR_pread64, a, S(buf), sizeof(buf), 0, 0, 0);
	lxp_fd_close_all(&p);
	long cleanup = lxp_syscall(&p, LXP_NR_unlink, S(other), 0, 0, 0, 0, 0);
#undef S
	assert_int_equal(grow, 0);
	assert_int_equal(written, 8);
	assert_int_equal(before, -LXP_EFBIG);
	assert_true(reopen ? trunc >= 3 : trunc == 0);
	assert_int_equal(removed, 0);
	assert_int_equal(cleanup, 0);
	assert_int_equal(retry, 0);
	assert_int_equal(offset, 8);
	assert_int_equal(empty, 0);
	assert_int_equal(end, reopen ? 0 : 4);
	assert_int_equal(regrow, 0);
	assert_int_equal(read, sizeof(buf));
	char expected[8] = {0};
	if (!reopen)
		memcpy(expected, "keep", 4);
	assert_memory_equal(buf, expected, sizeof(buf));
}

static void test_lnx_tmpfs_open_trunc_reclaims_bytes(void **state)
{
	(void)state;
	check_tmpfs_shrink(1);
}

static void test_lnx_tmpfs_ftruncate_reclaims_bytes(void **state)
{
	(void)state;
	check_tmpfs_shrink(0);
}

/* A full tmpfs is ENOSPC, as on Linux, whether it ran out of bytes or of nodes: not
 * EFBIG (a file-size limit) or EMFILE (the descriptor table). Everything made here is
 * removed before the checks, so a failure cannot leave the shared tmpfs full. */
static void test_lnx_tmpfs_full_is_enospc(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
#define S(x) ((long)(uintptr_t)(x))
	static char chunk[1024];
	long fd = create_fd(&p, "/tmp/fill");
	long wr = 0;
	for (size_t i = 0; i < LXP_WFS_POOL / sizeof(chunk) + 2 && wr >= 0; i++) /* past the pool */
		wr = lxp_syscall(&p, LXP_NR_write, fd, S(chunk), sizeof(chunk), 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	int bad = lxp_syscall(&p, LXP_NR_unlink, S("/tmp/fill"), 0, 0, 0, 0, 0) != 0;

	/* Each descriptor is closed again, so only the node table can run out. */
	char name[32];
	long nfd = 0;
	int n = 0;
	for (; n < 1000; n++) {
		snprintf(name, sizeof(name), "/tmp/n%d", n);
		if ((nfd = create_fd(&p, name)) < 0)
			break;
		lxp_syscall(&p, LXP_NR_close, nfd, 0, 0, 0, 0, 0);
	}
	struct lxp_statfs64 st;
	long stat_rc = lxp_syscall(&p, LXP_NR_statfs64, S("/tmp"), sizeof(st), S(&st), 0, 0, 0);
	while (n-- > 0) {
		snprintf(name, sizeof(name), "/tmp/n%d", n);
		bad |= lxp_syscall(&p, LXP_NR_unlink, S(name), 0, 0, 0, 0, 0) != 0;
	}
	assert_true(fd >= 3);
	assert_int_equal(wr, -LXP_ENOSPC);
	assert_int_equal(nfd, -LXP_ENOSPC);
	assert_int_equal(stat_rc, 0);
	assert_int_equal(st.f_ffree, 0);
	assert_false(bad);
#undef S
}

/* unlink removes the name but an existing open-file description keeps the
 * inode and bytes alive. SQLite opens and immediately unlinks temp databases. */
static void test_lnx_tmpfs_unlink_open(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	const char *path = "/tmp/unlinked.db";
	long oldfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				 (long)(uintptr_t)path,
				 LXP_O_RDWR | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(oldfd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, oldfd,
				     (long)(uintptr_t)"old", 3, 0, 0, 0), 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, (long)(uintptr_t)path,
				     0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				     (long)(uintptr_t)path, LXP_O_RDONLY, 0, 0, 0),
			 -LXP_ENOENT);

	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, oldfd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	char old[3];
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, oldfd,
				     (long)(uintptr_t)old, sizeof(old), 0, 0, 0), 3);
	assert_memory_equal(old, "old", 3);

	/* Reusing the pathname creates a distinct live node. Closing the old,
	 * unlinked fd must not reclaim the replacement. */
	long newfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				 (long)(uintptr_t)path,
				 LXP_O_RDWR | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(newfd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, newfd,
				     (long)(uintptr_t)"new", 3, 0, 0, 0), 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, oldfd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, newfd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	char fresh[3];
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, newfd,
				     (long)(uintptr_t)fresh, sizeof(fresh), 0, 0, 0), 3);
	assert_memory_equal(fresh, "new", 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, newfd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_unlink, (long)(uintptr_t)path,
				     0, 0, 0, 0, 0), 0);
}

/* Search a getdents64 buffer for an entry by name; returns its d_type or -1. */
static int dirents_find(const uint8_t *buf, long len, const char *name)
{
	long off = 0;
	while (off + 19 <= len) {
		uint16_t reclen;
		memcpy(&reclen, buf + off + 16, sizeof(reclen));
		if (reclen == 0)
			break;
		uint8_t type = buf[off + 18];
		if (strcmp((const char *)(buf + off + 19), name) == 0)
			return type;
		off += reclen;
	}
	return -1;
}

static void test_lnx_getdents(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	uint8_t dbuf[256];

	/* "/etc" lists one regular file: motd. */
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc",
			      LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	long n = lxp_syscall(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0,
			     0);
	assert_true(n > 0);
	assert_int_equal(dirents_find(dbuf, n, "motd"), LXP_DT_REG);
	/* A second call drains the directory (returns 0). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, sizeof(dbuf),
				     0, 0, 0),
			 0);
	/* read() on a directory is -EISDIR. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)dbuf, 4, 0, 0, 0),
			 -LXP_EISDIR);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* "/" lists the subdirectories etc and bin. */
	fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/", LXP_O_RDONLY, 0, 0,
			 0);
	n = lxp_syscall(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
	assert_int_equal(dirents_find(dbuf, n, "etc"), LXP_DT_DIR);
	assert_int_equal(dirents_find(dbuf, n, "bin"), LXP_DT_DIR);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* getdents64 on a regular file is -ENOTDIR. */
	fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/etc/motd",
			 LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, sizeof(dbuf),
				     0, 0, 0),
			 -LXP_ENOTDIR);
}

static void test_lnx_execve(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);

	/* execve captures the request for the engine: which program + argv. */
	char *const argv[] = {"prog", "x", NULL};
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/bin/sh",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 0);
	assert_int_equal(p.intent.kind, LXP_INTENT_EXEC);
	assert_string_equal(k_rootfs[p.intent.data.exec.file_idx].path, "/bin/sh");
	assert_int_equal(p.exec_capture->argc, 2);
	assert_string_equal(EXEC_ARG(p, 0), "prog");
	assert_string_equal(EXEC_ARG(p, 1), "x");
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* A script rewrites the bounded snapshot in place without revisiting guest argv. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/bin/script",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 0);
	assert_int_equal(p.exec_capture->argc, 4);
	assert_string_equal(EXEC_ARG(p, 0), "/bin/sh");
	assert_string_equal(EXEC_ARG(p, 1), "-e");
	assert_string_equal(EXEC_ARG(p, 2), "/bin/script");
	assert_string_equal(EXEC_ARG(p, 3), "x");
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* execve also captures the environment (a2 = envp) for the relaunch to re-emit. */
	char *const envp[] = {"PATH=/bin:/sbin", "TERM=vt100", NULL};
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/bin/sh",
				     (long)(uintptr_t)argv, (long)(uintptr_t)envp, 0, 0, 0),
			 0);
	assert_int_equal(p.exec_capture->envc, 2);
	assert_string_equal(EXEC_ENV(p, 0), "PATH=/bin:/sbin");
	assert_string_equal(EXEC_ENV(p, 1), "TERM=vt100");
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* A NULL envp captures an empty environment (the new image starts with none). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/bin/sh",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 0);
	assert_int_equal(p.exec_capture->envc, 0);
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* A mode-zero rootfs entry defaults to 0644, even for re-exec. */
	p.exec_file_idx = 2; /* /etc/motd */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t) "/proc/self/exe",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 -LXP_EACCES);

	/* A missing path is -ENOENT; exec'ing a directory is -EACCES. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/nope",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t)"/etc",
				     (long)(uintptr_t)argv, 0, 0, 0, 0),
			 -LXP_EACCES);
}

/* Linux opens a dynamic program's interpreter before the exec's point of no return,
 * so a missing one fails execve with the caller's close-on-exec fds still open. */
static void test_lnx_exec_checks_interpreter(void **state)
{
	(void)state;
	static uint8_t dyn[LXP_MOCK_FDPIC_DYN_SIZE], dflt[LXP_MOCK_FDPIC_DYN_SIZE];
	static uint8_t stat[LXP_MOCK_FDPIC_DYN_SIZE], ld[LXP_MOCK_FDPIC_SIZE];
	lxp_mock_fdpic_dynamic(dyn, "/lib/ld-x.so", 1);
	lxp_mock_fdpic_dynamic(dflt, NULL, 1);
	lxp_mock_fdpic_dynamic(stat, "/lib/ld-x.so", 0);
	lxp_mock_fdpic(ld);
	static const uint8_t to_bad[] = "ld-bad.so", to_real[] = "ld-real.so";
	static const uint8_t to_loop[] = "loop", to_ldx[] = "ld-x.so", script[] = "#!/bin/dyn\n";
	/* Each case renames one of fs[6..9] to /lib/ld-x.so. */
	lxp_file_t fs[] = {
		{"/bin/dyn", dyn, sizeof(dyn), LXP_S_IFREG | 0755u, 0, 0},
		{"/bin/dflt", dflt, sizeof(dflt), LXP_S_IFREG | 0755u, 0, 0},
		{"/bin/stat", stat, sizeof(stat), LXP_S_IFREG | 0755u, 0, 0},
		{"/lib/ld-real.so", ld, sizeof(ld), LXP_S_IFREG | 0755u, 0, 0},
		{"/lib/ld-bad.so", k_elf, sizeof(k_elf), LXP_S_IFREG | 0755u, 0, 0},
		{.path = "/lib", .mode = LXP_S_IFDIR | 0755u},
		{.path = "/lib/ld-x.so", .mode = LXP_S_IFDIR},
		{.path = "/lib/unused", .data = to_bad, .size = 9, .mode = LXP_S_IFLNK},
		{.path = "/lib/unused", .data = to_real, .size = 10, .mode = LXP_S_IFLNK},
		{.path = "/lib/unused", .data = to_loop, .size = 4, .mode = LXP_S_IFLNK},
		{.path = "/lib/loop", .data = to_ldx, .size = 7, .mode = LXP_S_IFLNK},
		{"/bin/script", script, sizeof(script) - 1, LXP_S_IFREG | 0755u, 0, 0},
	};
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, fs, (int)(sizeof(fs) / sizeof(fs[0])));
	int pfd[2];
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_pipe2, (long)(uintptr_t)pfd, LXP_O_CLOEXEC, 0, 0, 0, 0), 0);
	char *const argv[] = {"dyn", NULL};
	const long vec = (long)(uintptr_t)argv;
	const long dyn_path = (long)(uintptr_t) "/bin/dyn",
		   dflt_path = (long)(uintptr_t) "/bin/dflt";

	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_EACCES);
	fs[6].path = "/lib/unused";
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_ENOENT);
	assert_int_equal(p.intent.kind, LXP_INTENT_NONE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, pfd[1], LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
	/* Naming no interpreter means the default one, which is missing too. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dflt_path, vec, 0, 0, 0, 0), -LXP_ENOENT);
	/* A #! script is checked against the program it runs. */
	fs[0].mode = LXP_S_IFREG | 0644u;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t) "/bin/script", vec, 0, 0,
				     0, 0),
			 -LXP_EACCES);
	fs[0].mode = LXP_S_IFREG | 0755u;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t) "/bin/script", vec, 0, 0,
				     0, 0),
			 -LXP_ENOENT);
	fs[9].path = "/lib/ld-x.so"; /* a two-link loop through /lib/loop */
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_ELOOP);
	fs[9].path = "/lib/unused";
	fs[7].path = "/lib/ld-x.so";
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_ELIBBAD);
	/* A static program never loads the interpreter it names. */
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t) "/bin/stat", vec, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);
	/* Symlinks to a loadable interpreter, as on target. */
	fs[7].path = "/lib/unused";
	fs[8].path = "/lib/ld-x.so";
	fs[3].mode = LXP_S_IFREG | 0644u;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_EACCES);
	fs[3].mode = LXP_S_IFREG | 0010u;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);
	fs[8].path = "/lib/ld-uClibc.so.0";
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dflt_path, vec, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* Real root cannot lend an owner the other execute bit at any exec step. */
	p.group->uid.effective = 0x10001;
	p.group->uid.saved = 7;
	p.exec_file_idx = LXP_EXEC_STAGED;
	const long self = (long)(uintptr_t) "/proc/self/exe";
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, self, vec, 0, 0, 0, 0), -LXP_ENOENT);
	p.exec_file_idx = 0;
	fs[3].mode = LXP_S_IFREG | 0755u;
	const long script_path = (long)(uintptr_t) "/bin/script";
	const struct {
		long path;
		int denied;
	} cases[] = {
		{dyn_path, 0}, {self, 0},	 {script_path, 11}, {script_path, 0},
		{dyn_path, 3}, {script_path, 3}, {dflt_path, 3},
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		long path = cases[i].path;
		fs[8].path = path == dflt_path ? "/lib/ld-uClibc.so.0" : "/lib/ld-x.so";
		lxp_file_t *target = &fs[cases[i].denied];
		target->uid = p.group->uid.effective;
		target->mode = LXP_S_IFREG | 0001u;
		assert_int_equal(lxp_syscall(&p, LXP_NR_execve, path, vec, 0, 0, 0, 0),
				 -LXP_EACCES);
		assert_int_equal(p.intent.kind, LXP_INTENT_NONE);
		assert_int_equal(p.exec_file_idx, 0);
		assert_uids(&p, 0, 0x10001, 7);
		assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, pfd[1], LXP_F_GETFD, 0, 0, 0, 0),
				 LXP_FD_CLOEXEC);
		if (path == script_path && cases[i].denied != 3)
			assert_string_equal(EXEC_ARG(p, 0), "dyn");
		target->uid = 0;
		target->mode = LXP_S_IFREG | 0755u;
	}

	/* Search applies to the saved image, the script interpreter and the loader. */
	fs[8].path = "/lib/ld-x.so";
	fs[5].mode = LXP_S_IFDIR;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_EACCES);
	fs[5].path = "/hidden";
	static const uint8_t indirect[] = "/hidden/../lib/ld-real.so";
	fs[8].data = indirect;
	fs[8].size = sizeof(indirect) - 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dyn_path, vec, 0, 0, 0, 0), -LXP_EACCES);
	fs[8].data = to_real;
	fs[8].size = sizeof(to_real) - 1;
	fs[5].path = "/bin";
	fs[11].path = "/script";
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, self, vec, 0, 0, 0, 0), -LXP_EACCES);
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, (long)(uintptr_t) "/script", vec, 0, 0, 0,
				     0),
			 -LXP_EACCES);
	assert_int_equal(p.intent.kind, LXP_INTENT_NONE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, pfd[1], LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
	fs[5].path = "/lib";
	fs[5].mode = LXP_S_IFDIR | 0755u;

	/* A supplementary group grants execute-only access to the default loader. */
	fs[8].path = "/lib/ld-uClibc.so.0";
	fs[3].mode = LXP_S_IFREG | 0010u;
	fs[3].gid = p.group->groups[0] = 0x20002;
	p.group->ngroups = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dflt_path, vec, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);

	/* A second data segment may abut PT_DYNAMIC, but cannot cover part of it. */
	for (int needed = 0; needed <= 1; needed++) {
		lxp_mock_fdpic_dynamic(dflt, NULL, needed);
		lxp_mock_fdpic_put(dflt, 44, 4, 2);
		memcpy(dflt + 148, dflt + 84, 32);
		lxp_mock_fdpic_put(dflt, 156, 0x1010, 4);
		assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dflt_path, vec, 0, 0, 0, 0), 0);
		assert_int_equal(lxp_intent_complete(&p, LXP_INTENT_EXEC), 0);
		lxp_mock_fdpic_put(dflt, 156, 0x1008, 4);
		assert_int_equal(lxp_syscall(&p, LXP_NR_execve, dflt_path, vec, 0, 0, 0, 0),
				 -LXP_ENOEXEC);
		assert_int_equal(p.intent.kind, LXP_INTENT_NONE);
		assert_int_equal(p.exec_file_idx, 0);
		assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, pfd[1], LXP_F_GETFD, 0, 0, 0, 0),
				 LXP_FD_CLOEXEC);
	}
	(void)lxp_syscall(&p, LXP_NR_close, pfd[0], 0, 0, 0, 0, 0);
	(void)lxp_syscall(&p, LXP_NR_close, pfd[1], 0, 0, 0, 0, 0);
}

static void test_lnx_exit_and_unknown(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	assert_int_equal(p.intent.kind, LXP_INTENT_NONE);
	lxp_syscall(&p, LXP_NR_exit_group, 42, 0, 0, 0, 0, 0);
	assert_int_equal(p.intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(p.exit_status, 42);

	/* Unimplemented syscalls report -ENOSYS rather than crashing. */
	assert_int_equal(lxp_syscall(&p, 999, 0, 0, 0, 0, 0, 0), -LXP_ENOSYS);
}

/* Emit one newc CPIO entry into buf at off; returns the new offset. */
static size_t cpio_emit(uint8_t *buf, size_t off, const char *name, uint32_t mode, const char *data,
			uint32_t fsize)
{
	uint32_t nsize = (uint32_t)strlen(name) + 1;
	uint32_t f[13] = {1, mode, 0, 0, 1, 0, fsize, 0, 0, 0, 0, nsize, 0};
	char tmp[9];
	memcpy(buf + off, "070701", 6);
	off += 6;
	for (int i = 0; i < 13; i++) {
		snprintf(tmp, sizeof(tmp), "%08x", f[i]);
		memcpy(buf + off, tmp, 8);
		off += 8;
	}
	memcpy(buf + off, name, nsize);
	off += nsize;
	while (off & 3u)
		buf[off++] = 0;
	if (fsize) {
		memcpy(buf + off, data, fsize);
		off += fsize;
		while (off & 3u)
			buf[off++] = 0;
	}
	return off;
}

static void test_lnx_cpio(void **state)
{
	(void)state;
	static uint8_t cpio[640];
	size_t off = 0;
	off = cpio_emit(cpio, off, ".", LXP_S_IFDIR | 0755, NULL, 0);
	memcpy(cpio + 22, "0000003300000044", 16);
	off = cpio_emit(cpio, off, "etc", LXP_S_IFDIR | 0755, NULL, 0);
	size_t file = off;
	off = cpio_emit(cpio, off, "etc/motd", LXP_S_IFREG | 0644, "hi\n", 3);
	memcpy(cpio + file + 22, "89abCDeF76543210", 16);
	size_t link = off;
	off = cpio_emit(cpio, off, "link", LXP_S_IFLNK | 0777, "etc/motd", 8);
	memcpy(cpio + link + 22, "0000001100000022", 16);
	off = cpio_emit(cpio, off, "TRAILER!!!", 0, NULL, 0);

	static lxp_file_t tbl[8];
	static char nbuf[sizeof("/") + sizeof("/etc") + sizeof("/etc/motd") + sizeof("/link")];
	assert_int_equal(lxp_cpio_to_rootfs(cpio, off, tbl, 8, nbuf, sizeof(nbuf) - 1), -1);
	memset(tbl, 0xff, sizeof(tbl));
	int n = lxp_cpio_to_rootfs(cpio, off, tbl, 8, nbuf, sizeof(nbuf));
	assert_int_equal(n, 4); /* TRAILER stops the parse */
	assert_string_equal(tbl[0].path, "/");
	assert_true((tbl[0].mode & LXP_S_IFMT) == LXP_S_IFDIR);
	assert_string_equal(tbl[2].path, "/etc/motd");
	assert_int_equal((int)tbl[2].size, 3);
	assert_memory_equal(tbl[2].data, "hi\n", 3);
	assert_true((tbl[2].mode & LXP_S_IFMT) == LXP_S_IFREG);

	/* The parsed table drives the VFS: open + read the file. */
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, tbl, n);
#define S(x) ((long)(uintptr_t)(x))
	struct lxp_kstat64 st;
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, S("/link"), S(&st), 0, 0, 0, 0), 0);
	assert_int_equal(st.st_uid, 0x89abcdefu);
	assert_int_equal(st.st_gid, 0x76543210u);
	assert_int_equal(st.st_ino, LXP_INO_ROOTFS + 2);
	struct lxp_statx sx;
	assert_int_equal(lxp_syscall(&p, LXP_NR_statx, LXP_AT_FDCWD, S("/link"),
				     LXP_AT_SYMLINK_NOFOLLOW, LXP_STATX_BASIC_STATS, S(&sx), 0),
			 0);
	assert_int_equal(sx.stx_uid, 0x11);
	assert_int_equal(sx.stx_gid, 0x22);
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, S("/"), S(&st), 0, 0, 0, 0), 0);
	assert_int_equal(st.st_uid, 0x33);
	assert_int_equal(st.st_gid, 0x44);
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, S("/etc"), S(&st), 0, 0, 0, 0), 0);
	assert_int_equal(st.st_uid, 0);
	assert_int_equal(st.st_gid, 0);
	long fd = lxp_syscall(&p, LXP_NR_open, S("/link"), 0, 0, 0, 0, 0);
	assert_true(fd >= 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, S(&st), 0, 0, 0, 0), 0);
	assert_int_equal(st.st_uid, 0x89abcdefu);
	assert_int_equal(st.st_gid, 0x76543210u);
	assert_int_equal(st.st_ino, LXP_INO_ROOTFS + 2);
	char b[8] = {0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, S(b), 8, 0, 0, 0), 3);
	assert_memory_equal(b, "hi\n", 3);
#undef S
}

static void test_lnx_cpio_invalid_owner(void **state)
{
	(void)state;
	uint8_t cpio[128];
	lxp_file_t entry;
	char name[8];
	size_t len = cpio_emit(cpio, 0, "empty", 0, NULL, 0);
	cpio[22] = 'g';
	assert_int_equal(lxp_cpio_to_rootfs(cpio, len, &entry, 1, name, sizeof(name)), -1);
	cpio[22] = '0';
	cpio[37] = '/';
	assert_int_equal(lxp_cpio_to_rootfs(cpio, len, &entry, 1, name, sizeof(name)), -1);
}

/* access_ok: good / out-of-range / boundary / overflow, against a bounded region. */
static void test_lnx_user_ok(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	/* Bound the proc to a concrete host buffer so access_ok has a real [lo,hi) to police. */
	static char rgn[4096] __attribute__((aligned(16)));
	uintptr_t lo = (uintptr_t)rgn, hi = lo + sizeof(rgn);
	p.mm->region_lo = lo;
	p.mm->region_hi = hi;
	p.mm->pool_lo = p.mm->pool_hi = 0;

	/* good: wholly inside, both read and write */
	assert_true(lxp_guest_access_ok(&p, rgn, sizeof(rgn), 0));
	assert_true(lxp_guest_access_ok(&p, rgn, sizeof(rgn), 1));
	assert_true(lxp_guest_access_ok(&p, rgn + 100, 1, 1));
	/* zero length dereferences nothing → always ok, even for a wild pointer */
	assert_true(lxp_guest_access_ok(&p, (void *)0x20000000u, 0, 1));
	/* NULL and out-of-region are rejected */
	assert_false(lxp_guest_access_ok(&p, NULL, 1, 0));
	assert_false(lxp_guest_access_ok(&p, (void *)(lo - 1), 1, 0));
	assert_false(lxp_guest_access_ok(&p, (void *)hi, 1, 1));
	assert_false(lxp_guest_access_ok(&p, (void *)(hi + 4096), 8, 1));
	assert_false(lxp_guest_access_ok(&p, (void *)0x20000000u, 64, 1)); /* a "kernel" pointer */
	/* boundary: the last byte is in range; a run ending one past hi is not */
	assert_true(lxp_guest_access_ok(&p, (void *)(hi - 1), 1, 1));
	assert_false(lxp_guest_access_ok(&p, (void *)(hi - 1), 2, 1));
	assert_true(lxp_guest_access_ok(&p, (void *)lo, hi - lo, 0));	 /* exactly fills the region */
	assert_false(lxp_guest_access_ok(&p, (void *)lo, (hi - lo) + 1, 0)); /* one byte past the end */
	/* overflow: ptr+len must not wrap the address space into a "valid" range */
	assert_false(lxp_guest_access_ok(&p, (void *)(UINTPTR_MAX - 8), 64, 0));
	assert_false(lxp_guest_access_ok(&p, (void *)(hi - 4), SIZE_MAX, 1));

	/* a separate dynamic-pool range is honoured too */
	static char pool[512] __attribute__((aligned(16)));
	p.mm->pool_lo = (uintptr_t)pool;
	p.mm->pool_hi = (uintptr_t)pool + sizeof(pool);
	assert_true(lxp_guest_access_ok(&p, pool, sizeof(pool), 1));
	assert_false(lxp_guest_access_ok(&p, pool, sizeof(pool) + 1, 1));
}

/* lxp_guest_strnlen: terminated / unterminated-runs-off-the-end / at-edge / max-bounded. */
static void test_lnx_user_strnlen(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	static char rgn[256] __attribute__((aligned(16)));
	uintptr_t lo = (uintptr_t)rgn, hi = lo + sizeof(rgn);
	p.mm->region_lo = lo;
	p.mm->region_hi = hi;
	p.mm->pool_lo = p.mm->pool_hi = 0;

	/* terminated inside the region → its length */
	memset(rgn, 'x', sizeof(rgn));
	memcpy(rgn + 10, "hello", 6); /* copies the trailing NUL too */
	assert_int_equal(lxp_guest_strnlen(&p, rgn + 10, 256), 5);

	/* a start pointer outside every range → EFAULT */
	assert_int_equal(lxp_guest_strnlen(&p, (const char *)0x20000000u, 256), -LXP_EFAULT);

	/* unterminated: no NUL before the region end → EFAULT (must not walk past hi) */
	memset(rgn, 'A', sizeof(rgn));
	assert_int_equal(lxp_guest_strnlen(&p, rgn, 256), -LXP_EFAULT);
	assert_int_equal(lxp_guest_strnlen(&p, rgn + 250, 256), -LXP_EFAULT);

	/* at-edge: the NUL is the very last byte of the region → still OK */
	memset(rgn, 'B', sizeof(rgn));
	rgn[255] = '\0';
	assert_int_equal(lxp_guest_strnlen(&p, rgn + 250, 256), 5); /* B B B B B \0 */

	/* bounded by max: no NUL within `max` (though one exists later) → EFAULT */
	memset(rgn, 'C', sizeof(rgn));
	rgn[100] = '\0';
	assert_int_equal(lxp_guest_strnlen(&p, rgn, 10), -LXP_EFAULT);
}

static void test_guest_view_rejects_stale_dispatch(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	uint8_t region[32] = {0};
	p.mm->region_lo = (uintptr_t)region;
	p.mm->region_hi = (uintptr_t)region + sizeof(region);
	p.mm->region = (lxp_region_ref_t){.index = 2, .generation = 11};
	uint32_t slot_generation = 7;
	lxp_slot_ref_t slot = {.index = 1, .generation = slot_generation};
	lxp_guest_view_t view;

	lxp_slot_ref_t stale_slot = {.index = slot.index, .generation = slot.generation - 1};
	assert_int_equal(lxp_guest_view_begin(&p, stale_slot, &slot_generation,
					      LXP_GUEST_READ_WRITE, &view),
			 -LXP_ESRCH);
	assert_null(p.guest_view);

	assert_int_equal(lxp_guest_view_begin(&p, slot, &slot_generation,
					      LXP_GUEST_READ_WRITE, &view),
			 LXP_OK);
	assert_true(lxp_guest_view_is_current(&view));
	assert_int_equal(lxp_guest_put_u32(&p, (uintptr_t)region, 0x12345678u), 0);
	uint32_t value = 0;
	assert_int_equal(lxp_guest_get_u32(&p, (uintptr_t)region, &value), 0);
	assert_int_equal(value, 0x12345678u);
	assert_int_equal(lxp_guest_view_begin(&p, slot, &slot_generation,
					      LXP_GUEST_READ_WRITE, &view),
			 -LXP_EINVAL);

	slot_generation++;
	assert_false(lxp_guest_view_is_current(&view));
	assert_int_equal(lxp_guest_get_u32(&p, (uintptr_t)region, &value), -LXP_EFAULT);
	slot_generation = slot.generation;
	p.mm->region.generation++;
	assert_false(lxp_guest_view_is_current(&view));
	assert_int_equal(lxp_guest_put_u32(&p, (uintptr_t)region, 0), -LXP_EFAULT);

	lxp_guest_view_end(&view);
	lxp_guest_view_end(&view); /* idempotent revocation */
	assert_null(p.guest_view);

	assert_int_equal(lxp_guest_view_begin(&p, slot, &slot_generation, LXP_GUEST_WRITE, &view),
			 LXP_OK);
	assert_int_equal(lxp_guest_strnlen(&p, (const char *)region, sizeof(region)),
			 -LXP_EFAULT);
	lxp_guest_view_end(&view);
}

/* rt_sigprocmask maintains a real per-proc blocked mask: block/unblock/setmask, the old
 * mask reported through oldset, and SIGKILL/SIGSTOP that can never be blocked. */
static void test_lnx_sigprocmask(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	/* Block SIGTERM (15) + SIGINT (2); the previous mask was empty. */
	uint32_t set[2] = {(1u << (15 - 1)) | (1u << (2 - 1)), 0};
	uint32_t old[2] = {0xdead, 0xbeef};
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_BLOCK, (long)(uintptr_t)set,
				     (long)(uintptr_t)old, 8, 0, 0),
			 0);
	assert_int_equal(old[0], 0);
	assert_int_equal(old[1], 0);
	assert_true(lxp_sig_blocked(&p, LXP_SIGTERM));
	assert_true(lxp_sig_blocked(&p, LXP_SIGINT));
	assert_false(lxp_sig_blocked(&p, LXP_SIGCHLD));

	/* A NULL set just reports the current mask through oldset. */
	memset(old, 0, sizeof(old));
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_SETMASK, 0,
				     (long)(uintptr_t)old, 8, 0, 0),
			 0);
	assert_int_equal(old[0], (1u << (15 - 1)) | (1u << (2 - 1)));

	/* Unblock SIGINT only. */
	uint32_t clr[2] = {(1u << (2 - 1)), 0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_UNBLOCK,
				     (long)(uintptr_t)clr, 0, 8, 0, 0),
			 0);
	assert_true(lxp_sig_blocked(&p, LXP_SIGTERM));
	assert_false(lxp_sig_blocked(&p, LXP_SIGINT));

	/* SIG_SETMASK to "block everything" still cannot block SIGKILL/SIGSTOP. */
	uint32_t all[2] = {0xffffffffu, 0xffffffffu};
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_SETMASK,
				     (long)(uintptr_t)all, 0, 8, 0, 0),
			 0);
	assert_false(lxp_sig_blocked(&p, LXP_SIGKILL));
	assert_false(lxp_sig_blocked(&p, LXP_SIGSTOP));
	assert_true(lxp_sig_blocked(&p, LXP_SIGTERM));

	/* set and oldset may alias — the legal sigprocmask(SIG_SETMASK, &m, &m) swap. The new
	 * mask must be read before the old is written into the shared buffer. */
	uint32_t m[2] = {(1u << (15 - 1)), 0}; /* start blocked on SIGTERM */
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_SETMASK, (long)(uintptr_t)m,
				     0, 8, 0, 0),
			 0);
	m[0] = (1u << (2 - 1)); /* swap to SIGINT, with oldset aliasing set */
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_SETMASK, (long)(uintptr_t)m,
				     (long)(uintptr_t)m, 8, 0, 0),
			 0);
	assert_true(lxp_sig_blocked(&p, LXP_SIGINT)); /* the new mask took effect (not clobbered) */
	assert_false(lxp_sig_blocked(&p, LXP_SIGTERM)); /* replaced, not merged */
	assert_int_equal(m[0], (1u << (15 - 1)));	/* oldset reports the prior {SIGTERM} */

	/* Bad `how` and an oversized sigsetsize are both -EINVAL. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, 99, (long)(uintptr_t)all, 0, 8, 0,
				     0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_rt_sigprocmask, LXP_SIG_SETMASK, 0, 0, 16, 0, 0),
			 -LXP_EINVAL);
}

/* prlimit64 reports the limits LXP has (fd table, the process's stack, task slots) and
 * RLIM_INFINITY for the ones it does not enforce, not the old blanket 1024. */
static void test_lnx_prlimit_values(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	p.stack_lo = UINTPTR_MAX - 0x6000u; /* a 24K stack below region_hi */

	static const struct {
		long resource;
		uint64_t value;
	} want[] = {
		{0 /*CPU*/, UINT64_MAX},     {1 /*FSIZE*/, UINT64_MAX},	  {2 /*DATA*/, UINT64_MAX},
		{3 /*STACK*/, 0x6000u},	     {4 /*CORE*/, UINT64_MAX},	  {6 /*NPROC*/, LXP_NSLOT},
		{7 /*NOFILE*/, LXP_MAX_FDS}, {8 /*MEMLOCK*/, UINT64_MAX}, {9 /*AS*/, UINT64_MAX},
		{15 /*RTTIME*/, UINT64_MAX},
	};
	for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
		uint64_t lim[2] = {0, 0};
		assert_int_equal(lxp_syscall(&p, LXP_NR_prlimit64, 0, want[i].resource, 0,
					     (long)(uintptr_t)lim, 0, 0),
				 0);
		assert_true(lim[0] == want[i].value); /* rlim_cur */
		assert_true(lim[1] == want[i].value); /* rlim_max */
	}

	uint64_t lim[2] = {0, 0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_prlimit64, 0, 16, 0, (long)(uintptr_t)lim, 0, 0),
			 -LXP_EINVAL);
}

/* getrlimit (ugetrlimit) writes prlimit64's limits as two 32-bit words, RLIM_INFINITY as ~0UL. */
static void test_lnx_ugetrlimit(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	p.stack_lo = UINTPTR_MAX - 0x6000u;

	uint32_t lim[3] = {0, 0, 0xa5a5a5a5u};
	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 7 /*RLIMIT_NOFILE*/,
				     (long)(uintptr_t)lim, 0, 0, 0, 0),
			 0);
	assert_int_equal(lim[0], LXP_MAX_FDS);
	assert_int_equal(lim[1], LXP_MAX_FDS);
	assert_int_equal(lim[2], 0xa5a5a5a5u);

	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 3 /*RLIMIT_STACK*/,
				     (long)(uintptr_t)lim, 0, 0, 0, 0),
			 0);
	assert_int_equal(lim[0], 0x6000u);
	assert_int_equal(lim[1], 0x6000u);
	assert_int_equal(lim[2], 0xa5a5a5a5u);

	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 1 /*RLIMIT_FSIZE*/,
				     (long)(uintptr_t)lim, 0, 0, 0, 0),
			 0);
	assert_int_equal(lim[0], 0xffffffffu);
	assert_int_equal(lim[1], 0xffffffffu);
	assert_int_equal(lim[2], 0xa5a5a5a5u);

	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 16, (long)(uintptr_t)lim, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, -1, (long)(uintptr_t)lim, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 7, 0, 0, 0, 0, 0), -LXP_EFAULT);
}

/* RLIMIT_DATA reads back what was set, through prlimit64 (new read before old is written,
 * so they may alias) and getrlimit (clamped to 32 bits); setting NOFILE changes neither
 * NOFILE nor DATA. */
static void test_lnx_prlimit_data_round_trip(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	const uint64_t set[2] = {0x100000u, UINT64_MAX};
	uint64_t got[2] = {0, 0};
	assert_int_equal(data_limit(&p, 0, set, NULL), 0);
	assert_int_equal(data_limit(&p, p.group->tgid, NULL, got), 0);
	assert_true(got[0] == 0x100000u && got[1] == UINT64_MAX);

	uint32_t got32[2] = {0, 0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 2, (long)(uintptr_t)got32, 0, 0, 0, 0),
			 0);
	assert_int_equal(got32[0], 0x100000u);
	assert_int_equal(got32[1], 0xffffffffu);

	uint64_t io[2] = {0x80000u, 0x200000u};
	assert_int_equal(data_limit(&p, 0, io, io), 0);
	assert_true(io[0] == 0x100000u && io[1] == UINT64_MAX); /* the old limit */
	assert_int_equal(data_limit(&p, 0, NULL, got), 0);
	assert_true(got[0] == 0x80000u && got[1] == 0x200000u);

	const uint64_t raise[2] = {0x400000u, UINT64_MAX}; /* raising hard is allowed */
	assert_int_equal(data_limit(&p, 0, raise, NULL), 0);
	assert_int_equal(data_limit(&p, 0, NULL, got), 0);
	assert_true(got[0] == 0x400000u && got[1] == UINT64_MAX);

	const uint64_t nofile[2] = {1, 1};
	assert_int_equal(lxp_syscall(&p, LXP_NR_prlimit64, 0, 7 /*NOFILE*/, (long)(uintptr_t)nofile,
				     (long)(uintptr_t)got, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_prlimit64, 0, 7, 0, (long)(uintptr_t)got, 0, 0), 0);
	assert_true(got[0] == LXP_MAX_FDS && got[1] == LXP_MAX_FDS);
	assert_int_equal(data_limit(&p, 0, NULL, got), 0); /* DATA untouched by the NOFILE set */
	assert_true(got[0] == 0x400000u && got[1] == UINT64_MAX);

	const uint64_t big[2] = {0x100000000ull, UINT64_MAX}; /* 4 GiB reads as ~0UL in 32 bits */
	assert_int_equal(data_limit(&p, 0, big, NULL), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ugetrlimit, 2, (long)(uintptr_t)got32, 0, 0, 0, 0),
			 0);
	assert_int_equal(got32[0], 0xffffffffu);
}

/* A soft limit above the hard one, or a faulting new pointer, is refused and leaves the
 * limit and the old buffer unchanged. */
static void test_lnx_prlimit_data_soft_above_hard(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	const uint64_t set[2] = {0x80000u, 0x200000u};
	const uint64_t bad[2] = {0x300000u, 0x200000u};
	uint64_t got[2] = {7, 7};
	assert_int_equal(data_limit(&p, 0, set, NULL), 0);
	assert_int_equal(data_limit(&p, 0, bad, got), -LXP_EINVAL);
	assert_true(got[0] == 7 && got[1] == 7);
	const uint64_t *fault = (const uint64_t *)(UINTPTR_MAX - 8);
	assert_int_equal(data_limit(&p, 0, fault, NULL), -LXP_EFAULT);
	assert_int_equal(data_limit(&p, 0, NULL, got), 0);
	assert_true(got[0] == 0x80000u && got[1] == 0x200000u);
}

/* prlimit64 acts on the caller only: another pid is refused. */
static void test_lnx_prlimit_foreign_pid(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);

	uint64_t got[2] = {0, 0};
	assert_int_equal(data_limit(&p, p.group->tgid + 1, NULL, got), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_prlimit64, p.group->tgid + 1, 7, 0,
				     (long)(uintptr_t)got, 0, 0),
			 -LXP_EPERM);
}

/* pause() publishes a signal wait and answers -EINTR (the scan delivers the signal). */
static void test_lnx_pause_parks(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	assert_int_equal(lxp_syscall(&p, LXP_NR_pause, 0, 0, 0, 0, 0, 0), -LXP_EINTR);
	assert_int_equal(p.wait.kind, LXP_WAIT_SIGSUSPEND);
}

/* readlink("/proc/self/exe") returns the running program's path (exec_file_idx), not ENOENT. */
static void test_lnx_readlink_self_exe(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	lxp_proc_set_rootfs(&p, k_rootfs, K_ROOTFS_N);
	p.exec_file_idx = 4; /* k_rootfs[4] = "/bin/sh" */

	char buf[64];
	long n = lxp_syscall(&p, LXP_NR_readlink, (long)(uintptr_t)"/proc/self/exe",
			     (long)(uintptr_t)buf, sizeof(buf), 0, 0, 0);
	assert_true(n > 0);
	assert_int_equal((int)n, (int)strlen("/bin/sh"));
	buf[n] = '\0';
	assert_string_equal(buf, "/bin/sh");
}

static void test_lnx_wait4_options(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup_proc(&p, &arena);

	const int unknown = 0x10000;
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, unknown, 0, 0, 0), -LXP_EINVAL);
	/* WEXITED and WNOWAIT belong to waitid. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, 4, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, 0x01000000, 0, 0, 0), -LXP_EINVAL);
	/* All six Linux wait4 bits, sign-extended on a 64-bit host. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, (int)0xe000000b, 0, 0, 0),
			 -LXP_ECHILD);

	p.group->child_pid[0] = 7;
	p.group->child_status[0] = 3 << 8;
	p.group->child_count = 1;
	int status = -1;
	const long out = (long)(uintptr_t)&status;
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, -1, unknown, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, -1, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, out, unknown | LXP_WNOHANG, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(status, -1);
	assert_int_equal(p.group->child_count, 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, out, 0, 0, 0, 0), 7);
	assert_int_equal(status, 3 << 8);

	p.group->live_children = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, unknown, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_wait4, -1, 0, LXP_WNOHANG, 0, 0, 0), 0);
}

/* wait4 reports a job-control STOPPED child only when WUNTRACED is set, and leaves the
 * child alive (only the notice is consumed) — how the shell learns a job was Ctrl+Z'd. */
static void test_lnx_wait4_wuntraced_stopped(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup_proc(&p, &arena);
	/* One live child with a queued STOPPED notification (status = the stop signal). */
	p.group->live_children = 1;
	p.group->child_pid[0] = 7;
	p.group->child_status[0] = LXP_SIGTSTP;
	p.group->child_kind[0] = LXP_CHILD_STOPPED;
	p.group->child_count = 1;

	/* Without WUNTRACED the stop is not reported; the child is still live, so wait4 blocks
	 * (returns 0 with a CHILD wait) and the notice stays queued. */
	int status = -1;
	long r = lxp_syscall(&p, LXP_NR_wait4, -1, (long)(uintptr_t)&status, 0, 0, 0, 0);
	assert_int_equal(r, 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(p.group->child_count, 1);

	/* With WUNTRACED it is reported as WIFSTOPPED(SIGTSTP); the child stays alive. */
	(void)lxp_wait_cancel(&p);
	status = -1;
	r = lxp_syscall(&p, LXP_NR_wait4, -1, (long)(uintptr_t)&status, LXP_WUNTRACED, 0, 0, 0);
	assert_int_equal(r, 7);
	assert_int_equal(status, ((LXP_SIGTSTP & 0xff) << 8) | 0x7f); /* WIFSTOPPED */
	assert_int_equal(p.group->child_count, 0);		      /* notice consumed */
	assert_int_equal(p.group->live_children, 1);		      /* child is still alive */
}

/* socketpair(AF_UNIX, SOCK_STREAM): two connected ends, each readable from the other,
 * with pipe-like poll, blocking, EOF and EPIPE; other domains and types are refused. */
static void test_lnx_socketpair(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup_proc(&p, &arena);
	int sv[2];
	const long usv = (long)(uintptr_t)sv;
	assert_int_equal(lxp_syscall(&p, LXP_NR_socketpair, 2 /*AF_INET*/, 1, 0, usv, 0, 0),
			 -LXP_EAFNOSUPPORT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_socketpair, 1, 2 /*DGRAM*/, 0, usv, 0, 0),
			 -LXP_EOPNOTSUPP);
	assert_int_equal(lxp_syscall(&p, LXP_NR_socketpair, 1, 1, 6, usv, 0, 0),
			 -LXP_EPROTONOSUPPORT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_socketpair, 1, 1, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_socketpair, 1, 1 | LXP_O_CLOEXEC, 0, usv, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, sv[0], LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);

	struct {
		int32_t fd;
		int16_t events, revents;
	} pfd[2] = {{sv[0], LXP_POLLIN | LXP_POLLOUT, 0}, {sv[1], LXP_POLLIN | LXP_POLLOUT, 0}};
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)pfd, 2, 0, 0, 0, 0), 2);
	assert_int_equal(pfd[0].revents, LXP_POLLOUT); /* writable, nothing to read */
	assert_int_equal(pfd[1].revents, LXP_POLLOUT);

	char buf[8] = {0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, sv[0], (long)(uintptr_t) "ab", 2, 0, 0, 0),
			 2);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, sv[1], (long)(uintptr_t) "z", 1, 0, 0, 0),
			 1);
	pfd[0].revents = pfd[1].revents = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)pfd, 2, 0, 0, 0, 0), 2);
	assert_int_equal(pfd[1].revents, LXP_POLLIN | LXP_POLLOUT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, sv[1], (long)(uintptr_t)buf, 8, 0, 0, 0), 2);
	assert_memory_equal(buf, "ab", 2);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, sv[0], (long)(uintptr_t)buf, 8, 0, 0, 0), 1);
	assert_int_equal(buf[0], 'z');

	/* An empty end blocks, or answers EAGAIN once O_NONBLOCK is set. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, sv[1], (long)(uintptr_t)buf, 8, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_PIPE);
	assert_int_equal(lxp_wait_cancel(&p), 0);
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_fcntl64, sv[1], LXP_F_SETFL, LXP_O_NONBLOCK, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, sv[1], (long)(uintptr_t)buf, 8, 0, 0, 0),
			 -LXP_EAGAIN);

	/* A full direction stops reporting POLLOUT on the writing end only. */
	static char fill[64];
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_fcntl64, sv[0], LXP_F_SETFL, LXP_O_NONBLOCK, 0, 0, 0), 0);
	while (lxp_syscall(&p, LXP_NR_write, sv[0], (long)(uintptr_t)fill, 64, 0, 0, 0) > 0)
		;
	pfd[0].revents = pfd[1].revents = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)pfd, 2, 0, 0, 0, 0), 1);
	assert_int_equal(pfd[0].revents, 0);
	assert_int_equal(pfd[1].revents, LXP_POLLIN | LXP_POLLOUT);
	while (lxp_syscall(&p, LXP_NR_read, sv[1], (long)(uintptr_t)fill, 64, 0, 0, 0) > 0)
		;

	/* Closing one end: the other reads EOF and its writes are a broken pipe. */
	p.sighand->handler[LXP_SIGPIPE] = LXP_SIG_IGN;
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, sv[0], 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, sv[1], (long)(uintptr_t)buf, 8, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, sv[1], (long)(uintptr_t) "x", 1, 0, 0, 0),
			 -LXP_EPIPE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, sv[1], 0, 0, 0, 0, 0), 0);

	/* Both pipes went back to the pool: every slot can be claimed again. */
	for (int i = 0; i < LXP_NPIPE; i++)
		assert_true(lxp_pipe_alloc() >= 0);
	assert_int_equal(lxp_pipe_alloc(), -1);
	lxp_pipe_runtime_reset();
}

int test_linux_syscall_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_lnx_wait4_options),
		cmocka_unit_test(test_lnx_wait4_wuntraced_stopped),
		cmocka_unit_test(test_lnx_prlimit_values),
		cmocka_unit_test(test_lnx_ugetrlimit),
		cmocka_unit_test(test_lnx_prlimit_data_round_trip),
		cmocka_unit_test(test_lnx_prlimit_data_soft_above_hard),
		cmocka_unit_test(test_lnx_prlimit_foreign_pid),
		cmocka_unit_test(test_lnx_pause_parks),
		cmocka_unit_test(test_lnx_readlink_self_exe),
		cmocka_unit_test(test_lnx_sigprocmask),
		cmocka_unit_test(test_lnx_write),
		cmocka_unit_test(test_lnx_niceness),
		cmocka_unit_test(test_lnx_fast_syscalls),
		cmocka_unit_test(test_lnx_gid_sessions),
		cmocka_unit_test(test_lnx_groups),
		cmocka_unit_test(test_lnx_uid_data),
		cmocka_unit_test(test_lnx_id_rules),
		cmocka_unit_test(test_lnx_writev),
		cmocka_unit_test(test_lnx_brk),
		cmocka_unit_test(test_lnx_mmap),
		cmocka_unit_test(test_lnx_init_stubs),
		cmocka_unit_test(test_lnx_console_termios_roundtrip),
		cmocka_unit_test(test_lnx_stack_bounds),
		cmocka_unit_test(test_lnx_stack_ids),
		cmocka_unit_test(test_lnx_setup_stack),
		cmocka_unit_test(test_lnx_setup_stack_full_vectors),
		cmocka_unit_test(test_lnx_file),
		cmocka_unit_test(test_dup_and_fork_share_file_offset),
		cmocka_unit_test(test_record_locks),
		cmocka_unit_test(test_flock_locks),
		cmocka_unit_test(test_clone_resource_sharing_flags),
		cmocka_unit_test(test_eventfd_alias_survives_peer_close),
		cmocka_unit_test(test_maximum_descriptor_aliases_keep_last_reference_live),
		cmocka_unit_test(test_lnx_exec_script_symlink_interp),
		cmocka_unit_test(test_lnx_exec_capture_is_per_proc),
		cmocka_unit_test(test_lnx_fcntl_getfl_access_mode),
		cmocka_unit_test(test_lnx_tmpfs),
		cmocka_unit_test(test_lnx_tmpfs_unlink_reclaims_bytes),
		cmocka_unit_test(test_lnx_tmpfs_unlink_open),
		cmocka_unit_test(test_lnx_tmpfs_create_needs_parent),
		cmocka_unit_test(test_lnx_tmpfs_failed_open_preserves_files),
		cmocka_unit_test(test_lnx_tmpfs_statfs),
		cmocka_unit_test(test_lnx_tmpfs_open_trunc_reclaims_bytes),
		cmocka_unit_test(test_lnx_tmpfs_ftruncate_reclaims_bytes),
		cmocka_unit_test(test_lnx_tmpfs_full_is_enospc),
		cmocka_unit_test(test_lnx_getdents),
		cmocka_unit_test(test_lnx_execve),
		cmocka_unit_test(test_lnx_exec_checks_interpreter),
		cmocka_unit_test(test_lnx_exit_and_unknown),
		cmocka_unit_test(test_lnx_cpio),
		cmocka_unit_test(test_lnx_cpio_invalid_owner),
		cmocka_unit_test(test_lnx_socketpair),
		cmocka_unit_test(test_lnx_user_ok),
		cmocka_unit_test(test_lnx_user_strnlen),
		cmocka_unit_test(test_guest_view_rejects_stale_dispatch),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
