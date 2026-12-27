/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Coordinator tests for fork, exec and exit: child construction, the fork, exec and image
 * transactions and their failpoints, region references and vfork snapshots, device maps,
 * thread-group exit and reaping.
 */
#include <setjmp.h> /* cmocka ordering */
#include <stdarg.h>
#include <string.h>

#include <cmocka.h>

#include "lxp_internal.h"
#include "lxp_run_internal.h"
#include "lxp_stats.h"
#include "lxp_syscall.h"
#include "proc/lxp_procfs.h"
#include "run/lxp_fork_private.h"
#include "../framework/lxp_coord_fixture.h"
#include "../framework/lxp_mock_engine.h"

static lxp_region_ref_t make_address_space_region(int region, int slot)
{
	lxp_slot_ref_t owner = lxp_slot_ref_at(slot);
	lxp_region_ref_t ref = lxp_region_reserve(region, owner);
	assert_int_equal(ref.index, region);
	assert_int_equal(lxp_region_commit_address_space(ref, owner), LXP_OK);
	return ref;
}

static long child_test_write(void *ctx, int fd, const void *buf, size_t len)
{
	(void)ctx;
	(void)fd;
	(void)buf;
	return (long)len;
}

static long child_test_read(void *ctx, int fd, void *buf, size_t len)
{
	(void)ctx;
	(void)fd;
	(void)buf;
	return (long)len;
}

static int child_test_poll(void *ctx)
{
	return ctx != NULL;
}

static void prepare_child_test_parent(lxp_proc_t *parent)
{
	static const lxp_file_t rootfs[] = {
		{.path = "/bin/parent"},
	};
	parent->write_fn = child_test_write;
	parent->read_fn = child_test_read;
	parent->console_poll = child_test_poll;
	parent->io_ctx = parent;
	parent->fs = rootfs;
	parent->fs_count = 1;
	memcpy(parent->comm, "parent-image", sizeof("parent-image"));
	parent->sig_blocked = UINT64_C(0x1122334455667788);
	lxp_proc_nice_set(parent, -9);
	parent->exec_file_idx = 17;
	parent->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	parent->is_fdpic = 1;

	/* Poison every non-inherited family. A constructor that starts copying the
	 * whole task again makes this table fail immediately. */
	parent->intent.kind = LXP_INTENT_FORK;
	parent->intent.data.fork.flags = UINT32_MAX;
	parent->intent.data.fork.child_stack = 0x1234u;
	parent->exit_status = 23;
	parent->stopped = 1;
	parent->stop_kind = LXP_STOP_PARKED;
	parent->pending_sigs = UINT64_C(0xff);
	parent->sigsuspend_saved_mask = UINT64_C(0xa5);
	parent->sigsuspend_active = 1;
	parent->wait.kind = LXP_WAIT_NETFS;
	parent->wait.op = 2;
	parent->wait.data.io.request = 7;
	parent->alarm_deadline_us = 123;
	parent->alarm_interval_us = 456;
}

static void assert_child_local_state(const lxp_proc_t *child, int child_pid)
{
	assert_int_equal(child->pid, child_pid);
	assert_ptr_equal(child->write_fn, child_test_write);
	assert_ptr_equal(child->read_fn, child_test_read);
	assert_ptr_equal(child->console_poll, child_test_poll);
	assert_non_null(child->io_ctx);
	assert_non_null(child->fs);
	assert_int_equal(child->fs_count, 1);
	assert_string_equal(child->comm, "parent-image");
	assert_int_equal(child->sig_blocked, UINT64_C(0x1122334455667788));
	assert_int_equal(lxp_proc_nice_get(child), -9);
	assert_int_equal(child->exec_file_idx, 17);
	assert_int_equal(child->stack_lo, (uintptr_t)g_mock_regions[0] + 128u);
	assert_int_equal(child->is_fdpic, 1);

	assert_false(child->alive);
	assert_int_equal(child->intent.kind, LXP_INTENT_NONE);
	assert_false(child->stopped);
	assert_false(child->pending_sigs);
	assert_false(child->sigsuspend_active);
	assert_int_equal(child->wait.kind, LXP_WAIT_NONE);
	assert_false(child->alarm_deadline_us);
	assert_false(child->alarm_interval_us);
	assert_int_equal(child->vfork_parent.index, -1);
	assert_int_equal(child->snapshot.index, -1);
}

static void seed_identity(lxp_proc_t *p)
{
	assert_int_equal(lxp_syscall(p, LXP_NR_setresgid32, 44, 55, 66, 0, 0, 0), 0);
	p->group->ngroups = 2;
	p->group->groups[0] = 10;
	p->group->groups[1] = 44;
	assert_int_equal(lxp_syscall(p, LXP_NR_setresuid32, 11, 22, 33, 0, 0, 0), 0);
	p->group->rlim_data[0] = 128;
	p->group->rlim_data[1] = 256;
}

static void check_identity(lxp_proc_t *p, long effective, long egid)
{
	assert_int_equal(lxp_syscall(p, LXP_NR_getuid32, 0, 0, 0, 0, 0, 0), 11);
	assert_int_equal(lxp_syscall(p, LXP_NR_geteuid32, 0, 0, 0, 0, 0, 0), effective);
	assert_int_equal(lxp_syscall(p, LXP_NR_getgid32, 0, 0, 0, 0, 0, 0), 44);
	assert_int_equal(lxp_syscall(p, LXP_NR_getegid32, 0, 0, 0, 0, 0, 0), egid);
	assert_int_equal(p->group->ngroups, 2);
	assert_true(p->group->groups[0] == 10 && p->group->groups[1] == 44);
	assert_true(p->group->rlim_data[0] == 128 && p->group->rlim_data[1] == 256);
}

static void test_child_constructors_cover_clone_flag_matrix(void **state)
{
	(void)state;
	static const uint32_t flag_bits[] = {
		LXP_CLONE_VM, LXP_CLONE_FILES, LXP_CLONE_FS, LXP_CLONE_SIGHAND, LXP_CLONE_THREAD,
	};

	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	prepare_child_test_parent(parent);
	seed_identity(parent);
	parent->native_cpu_us = 500;
	parent->mm->cpu_us = 800;
	unsigned valid_cases = 0;
	for (unsigned mask = 0; mask < (1u << 5); mask++) {
		uint32_t flags = 0;
		for (unsigned bit = 0; bit < 5; bit++)
			if (mask & (1u << bit))
				flags |= flag_bits[bit];
		if (((flags & LXP_CLONE_SIGHAND) && !(flags & LXP_CLONE_VM)) ||
		    ((flags & LXP_CLONE_THREAD) && (flags & (LXP_CLONE_VM | LXP_CLONE_SIGHAND)) !=
							   (LXP_CLONE_VM | LXP_CLONE_SIGHAND)))
			continue;
		valid_cases++;
		uint16_t mm_refs = parent->mm->refs;
		uint16_t files_refs = parent->files->refs;
		uint16_t fs_refs = parent->fs_context->refs;
		uint16_t sighand_refs = parent->sighand->refs;
		uint16_t group_refs = parent->group->refs;
		lxp_proc_t child;
		memset(&child, 0xa5, sizeof(child));

		int child_pid = 100 + (int)mask;
		int rc = (flags & LXP_CLONE_THREAD)
				 ? lxp_proc_init_thread_child(&child, parent, flags, child_pid)
				 : lxp_proc_init_process_child(&child, parent, flags, child_pid);
		assert_int_equal(rc, 0);
		assert_child_local_state(&child, child_pid);
		assert_int_equal(child.native_cpu_us, 0);
		assert_int_equal(child.mm->cpu_us, flags & LXP_CLONE_VM ? 800 : 0);
		assert_int_equal(child.mm == parent->mm, (flags & LXP_CLONE_VM) != 0);
		assert_int_equal(child.files == parent->files, (flags & LXP_CLONE_FILES) != 0);
		assert_int_equal(child.fs_context == parent->fs_context,
				 (flags & LXP_CLONE_FS) != 0);
		assert_int_equal(child.sighand == parent->sighand,
				 (flags & LXP_CLONE_SIGHAND) != 0);
		assert_int_equal(child.group == parent->group, (flags & LXP_CLONE_THREAD) != 0);
		check_identity(&child, 22, 55);
		assert_int_equal(lxp_syscall(&child, LXP_NR_setresuid32, -1, 33, 22, 0, 0, 0), 0);
		assert_int_equal(lxp_syscall(&child, LXP_NR_setresgid32, -1, 66, 55, 0, 0, 0), 0);
		int shared = (flags & LXP_CLONE_THREAD) != 0;
		check_identity(parent, shared ? 33 : 22, shared ? 66 : 55);
		assert_int_equal(lxp_syscall(parent, LXP_NR_setresgid32, -1, 55, 66, 0, 0, 0), 0);
		assert_int_equal(lxp_syscall(parent, LXP_NR_setresuid32, -1, 22, 33, 0, 0, 0), 0);
		if (!(flags & LXP_CLONE_THREAD)) {
			assert_int_equal(child.group->tgid, child_pid);
			assert_int_equal(child.group->ppid, parent->group->tgid);
			assert_int_equal(child.group->pgid, parent->group->pgid);
		}

		lxp_proc_child_discard(&child);
		assert_null(child.mm);
		assert_null(child.files);
		assert_null(child.fs_context);
		assert_null(child.sighand);
		assert_null(child.group);
		assert_int_equal(parent->mm->refs, mm_refs);
		assert_int_equal(parent->files->refs, files_refs);
		assert_int_equal(parent->fs_context->refs, fs_refs);
		assert_int_equal(parent->sighand->refs, sighand_refs);
		assert_int_equal(parent->group->refs, group_refs);
	}
	assert_int_equal(valid_cases, 16);
}

static void assert_failed_child_is_empty(const lxp_proc_t *child)
{
	assert_null(child->mm);
	assert_null(child->files);
	assert_null(child->fs_context);
	assert_null(child->sighand);
	assert_null(child->group);
	assert_false(child->alive);
	assert_int_equal(child->vfork_parent.index, -1);
	assert_int_equal(child->snapshot.index, -1);
}

static void test_child_constructor_rolls_back_each_acquisition(void **state)
{
	(void)state;
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	prepare_child_test_parent(parent);
	const uint32_t all_shared = LXP_CLONE_VM | LXP_CLONE_FILES | LXP_CLONE_FS |
				    LXP_CLONE_SIGHAND | LXP_CLONE_THREAD;
	lxp_proc_t child;

#define EXPECT_STAGE_FAILURE(member, flags)                                              \
	do {                                                                             \
		uint16_t saved = parent->member->refs;                                   \
		uint16_t mm_refs = parent->mm->refs;                                     \
		uint16_t files_refs = parent->files->refs;                               \
		uint16_t fs_refs = parent->fs_context->refs;                             \
		uint16_t sighand_refs = parent->sighand->refs;                           \
		uint16_t group_refs = parent->group->refs;                               \
		parent->member->refs = UINT16_MAX;                                       \
		memset(&child, 0, sizeof(child));                                        \
		assert_int_equal(lxp_proc_init_thread_child(&child, parent, flags, 200), \
				 -LXP_EAGAIN);                                           \
		assert_failed_child_is_empty(&child);                                    \
		parent->member->refs = saved;                                            \
		assert_int_equal(parent->mm->refs, mm_refs);                             \
		assert_int_equal(parent->files->refs, files_refs);                       \
		assert_int_equal(parent->fs_context->refs, fs_refs);                     \
		assert_int_equal(parent->sighand->refs, sighand_refs);                   \
		assert_int_equal(parent->group->refs, group_refs);                       \
	} while (0)

	EXPECT_STAGE_FAILURE(mm, all_shared);
	EXPECT_STAGE_FAILURE(files, all_shared);
	EXPECT_STAGE_FAILURE(fs_context, all_shared);
	EXPECT_STAGE_FAILURE(sighand, all_shared);
	EXPECT_STAGE_FAILURE(group, all_shared);
#undef EXPECT_STAGE_FAILURE

	memset(&child, 0, sizeof(child));
	assert_int_equal(lxp_proc_init_process_child(&child, parent, LXP_CLONE_SIGHAND, 201),
			 -LXP_EINVAL);
	assert_int_equal(lxp_proc_init_process_child(&child, parent, LXP_CLONE_THREAD, 201),
			 -LXP_EINVAL);
	assert_int_equal(lxp_proc_init_thread_child(&child, parent, LXP_CLONE_THREAD, 201),
			 -LXP_EINVAL);
}

static void test_fork_build_abort_restores_world(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->mm->region_lo = (uintptr_t)g_mock_regions[0];
	parent->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	parent->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	g_lxp_rt.slots[0].resume.sp = (uintptr_t)g_mock_regions[0] + 192u;
	lxp_proc_child_discard(&g_lxp_rt.slots[1].proc);

	/* Region acquisition failure must not touch the destination or parent. */
	g_lxp_rt.regions[0].refs = LXP_NSLOT;
	struct fork_txn tx;
	assert_int_equal(lxp_fork_txn_prepare(&tx, 0, 1, 0, 2), -LXP_EAGAIN);
	lxp_fork_txn_abort(&tx);
	assert_int_equal(g_lxp_rt.regions[0].refs, LXP_NSLOT);
	assert_failed_child_is_empty(&g_lxp_rt.slots[1].proc);
	g_lxp_rt.regions[0].refs = 1;

	/* A failed native-map restore releases every constructor acquisition. */
	uint16_t mm_refs = parent->mm->refs;
	uint16_t files_refs = parent->files->refs;
	uint16_t fs_refs = parent->fs_context->refs;
	uint16_t sighand_refs = parent->sighand->refs;
	uint16_t group_refs = parent->group->refs;
	parent->mm->dev_map_lo[0] = 0x1000u;
	parent->mm->dev_map_hi[0] = 0x1100u;
	parent->mm->dev_map_attrs[0] = LXP_MAP_NC;
	g_mock.map_fail_slot = 1;
	assert_int_equal(lxp_fork_txn_prepare(&tx, 0, 1, 0, 2), -LXP_ENOMEM);
	lxp_fork_txn_abort(&tx);
	assert_int_equal(g_lxp_rt.regions[0].refs, 1);
	assert_int_equal(parent->mm->refs, mm_refs);
	assert_int_equal(parent->files->refs, files_refs);
	assert_int_equal(parent->fs_context->refs, fs_refs);
	assert_int_equal(parent->sighand->refs, sighand_refs);
	assert_int_equal(parent->group->refs, group_refs);
	assert_failed_child_is_empty(&g_lxp_rt.slots[1].proc);

	/* Snapshot exhaustion happens after publication preparation and child
	 * accounting; the same abort reverses both. */
	assert_int_equal(lxp_fork_txn_prepare(&tx, 0, 1, 0, 2), LXP_OK);
	assert_int_equal(lxp_fork_txn_count_child(&tx), LXP_OK);
	for (int r = 1; r < LXP_NREG; r++)
		assert_int_equal(lxp_region_reserve(r, lxp_slot_ref_at(0)).index, r);
	lxp_region_ref_t snapshot =
		lxp_vfork_snapshot(parent, tx.child_ref, g_lxp_rt.slots[0].resume.sp);
	assert_int_equal(snapshot.index, -1);
	lxp_fork_txn_abort(&tx);
	assert_int_equal(parent->group->live_children, 0);
	assert_int_equal(g_lxp_rt.regions[0].refs, 1);
	assert_failed_child_is_empty(&g_lxp_rt.slots[1].proc);
	for (int r = 1; r < LXP_NREG; r++)
		assert_int_equal(lxp_region_put(lxp_region_ref_at(r)), LXP_OK);
	lxp_diag_error_t error;
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

static void test_fork_transaction_failpoints_restore_world(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->mm->region_lo = (uintptr_t)g_mock_regions[0];
	parent->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	parent->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	uintptr_t parent_sp = (uintptr_t)g_mock_regions[0] + 192u;
	lxp_proc_child_discard(&g_lxp_rt.slots[1].proc);
	lxp_diag_error_t error;

	const enum lxp_lifecycle_failpoint prepare_points[] = {
		LXP_FAIL_FORK_REGION_ACQUIRED,
		LXP_FAIL_FORK_CHILD_PREPARED,
		LXP_FAIL_FORK_MAPS_PREPARED,
	};
	for (size_t i = 0; i < sizeof(prepare_points) / sizeof(prepare_points[0]); i++) {
		struct fork_txn tx;
		g_lxp_lifecycle_failpoint = prepare_points[i];
		assert_true(lxp_fork_txn_prepare(&tx, 0, 1, 0, 2) < 0);
		lxp_fork_txn_abort(&tx);
		lxp_fork_txn_abort(&tx); /* idempotent */
		assert_int_equal(parent->group->live_children, 0);
		assert_int_equal(g_lxp_rt.regions[0].refs, 1);
		assert_failed_child_is_empty(&g_lxp_rt.slots[1].proc);
		assert_int_equal(lxp_validate_world(&error), LXP_OK);
	}

	/* Child accounting, snapshot ownership, and publication are later
	 * boundaries of the same transaction and must converge on the same state. */
	for (enum lxp_lifecycle_failpoint point = LXP_FAIL_FORK_CHILD_COUNTED;
	     point <= LXP_FAIL_FORK_PUBLISHED; point++) {
		struct fork_txn tx;
		assert_int_equal(lxp_fork_txn_prepare(&tx, 0, 1, 0, 2), LXP_OK);
		g_lxp_lifecycle_failpoint = point;
		int rc = lxp_fork_txn_count_child(&tx);
		if (point >= LXP_FAIL_FORK_SNAPSHOT_ACQUIRED && rc == LXP_OK) {
			tx.child->vfork_parent = tx.parent_ref;
			rc = lxp_fork_txn_snapshot(&tx, parent_sp);
		}
		if (point == LXP_FAIL_FORK_PUBLISHED && rc == LXP_OK)
			rc = lxp_fork_txn_publish(&tx);
		assert_true(rc < 0);
		lxp_fork_txn_abort(&tx);
		lxp_fork_txn_abort(&tx);
		assert_int_equal(parent->group->live_children, 0);
		assert_int_equal(g_lxp_rt.regions[0].refs, 1);
		for (int r = 1; r < LXP_NREG; r++)
			assert_int_equal(g_lxp_rt.regions[r].refs, 0);
		assert_failed_child_is_empty(&g_lxp_rt.slots[1].proc);
		assert_int_equal(lxp_validate_world(&error), LXP_OK);
	}
}

static void coord_w16(uint8_t *p, uint16_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
}

static void coord_w32(uint8_t *p, uint32_t value)
{
	for (int i = 0; i < 4; i++)
		p[i] = (uint8_t)(value >> (8 * i));
}

static size_t build_coord_fdpic(uint8_t image[128])
{
	memset(image, 0, 128);
	image[0] = 0x7f;
	image[1] = 'E';
	image[2] = 'L';
	image[3] = 'F';
	image[4] = 1;
	image[7] = 65;
	coord_w16(image + 16, 3);
	coord_w16(image + 18, 40);
	coord_w32(image + 28, 52);
	coord_w16(image + 42, 32);
	coord_w16(image + 44, 2);
	uint8_t *text = image + 52;
	coord_w32(text, 1);
	coord_w32(text + 16, 16);
	coord_w32(text + 20, 16);
	coord_w32(text + 24, 1);
	uint8_t *data = image + 84;
	coord_w32(data, 1);
	coord_w32(data + 4, 116);
	coord_w32(data + 8, 0x1000);
	coord_w32(data + 16, 8);
	coord_w32(data + 20, 16);
	coord_w32(data + 24, 6);
	return 128;
}

static void test_exec_precommit_failpoints_preserve_old_image(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *old = &g_lxp_rt.slots[0].proc;
	seed_identity(old);
	lxp_mm_t *mm = old->mm;
	lxp_files_t *files = old->files;
	lxp_fs_context_t *fs = old->fs_context;
	lxp_sighand_t *sighand = old->sighand;
	lxp_thread_group_t *group = old->group;
	uint32_t generation = lxp_slot_generation(0);
	uint8_t image[128];
	size_t image_size = build_coord_fdpic(image);
	lxp_diag_error_t error;

	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, image_size, 0), LXP_OK);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_REGION_ACQUIRED;
	assert_true(lxp_exec_txn_reserve(&tx) < 0);
	lxp_exec_txn_abort(&tx, -LXP_ENOMEM, LXP_EXIT_REASON_EXEC_RESOURCE);
	lxp_exec_txn_abort(&tx, -LXP_ENOMEM, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_RUNNING);
	assert_int_equal(lxp_slot_generation(0), generation);
	assert_ptr_equal(old->mm, mm);
	assert_ptr_equal(old->files, files);
	assert_ptr_equal(old->fs_context, fs);
	assert_ptr_equal(old->sighand, sighand);
	assert_ptr_equal(old->group, group);
	check_identity(old, 22, 55);
	assert_int_equal(old->group->uid.saved, 33);
	assert_int_equal(old->group->gid.saved, 66);
	assert_true(old->alive);
	assert_int_equal(lxp_validate_world(&error), LXP_OK);

	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_exec_txn_init(&tx, 0);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_IMAGE_VALIDATED;
	assert_true(lxp_exec_txn_validate_image(&tx, image, image_size, 0) < 0);
	lxp_exec_txn_abort(&tx, -LXP_ENOEXEC, LXP_EXIT_REASON_EXEC_LOAD);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_RUNNING);
	assert_int_equal(lxp_slot_generation(0), generation);
	assert_ptr_equal(old->mm, mm);
	assert_ptr_equal(old->files, files);
	assert_ptr_equal(old->fs_context, fs);
	assert_ptr_equal(old->sighand, sighand);
	assert_ptr_equal(old->group, group);
	check_identity(old, 22, 55);
	assert_int_equal(old->group->uid.saved, 33);
	assert_int_equal(old->group->gid.saved, 66);
	assert_true(old->alive);
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

/* An image that can never load is refused as ENOEXEC even when no program
 * region is free: exec must not report resource pressure for a bad image. */
static void test_exec_rejects_unloadable_image_without_free_region(void **state)
{
	(void)state;
	for (int s = 0; s < LXP_NREG; s++)
		make_valid_running_slot(s, s);
	for (int r = 0; r < LXP_NREG; r++)
		assert_false(lxp_region_free(r));

	static const uint8_t passwd[] = "root:x:0:0:root:/root:/bin/sh\n";
	const lxp_file_t rootfs[] = {{"/etc/passwd", passwd, sizeof(passwd) - 1, 0100644, 0, 0}};
	lxp_run_config_t cfg = {.rootfs = rootfs, .rootfs_count = 1};
	g_lxp_rt.cfg = &cfg;
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	memset(&g_mock_exec_captures[0], 0, sizeof(g_mock_exec_captures[0]));
	lxp_proc_bind_exec_capture(proc, &g_mock_exec_captures[0]);
	proc->exec_file_idx = 0;
	assert_int_equal(lxp_intent_begin(proc, &(lxp_intent_t){.kind = LXP_INTENT_EXEC}), 0);
	lxp_mm_t *mm = proc->mm;

	lxp_handle_exec(0);

	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, -LXP_ENOEXEC);
	assert_true(proc->alive);
	assert_ptr_equal(proc->mm, mm);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_RUNNING);
	lxp_diag_error_t error;
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

static void test_exec_stale_snapshot_contains_vfork_pair(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->mm->region_lo = (uintptr_t)g_mock_regions[0];
	parent->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	parent->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	uintptr_t parent_sp = (uintptr_t)g_mock_regions[0] + 192u;
	lxp_proc_child_discard(&g_lxp_rt.slots[1].proc);

	struct fork_txn fork;
	assert_int_equal(lxp_fork_txn_prepare(&fork, 0, 1, 0, 2), LXP_OK);
	assert_int_equal(lxp_fork_txn_count_child(&fork), LXP_OK);
	fork.child->vfork_parent = fork.parent_ref;
	assert_int_equal(g_lxp_lifecycle_failpoint, LXP_FAIL_NONE);
	assert_true(lxp_slot_ref_is_current(fork.parent_ref));
	assert_true(lxp_region_free(1));
	assert_int_equal(lxp_fork_txn_snapshot(&fork, parent_sp), LXP_OK);
	int snapshot_region = fork.child->snapshot.index;
	assert_int_equal(lxp_fork_txn_publish(&fork), LXP_OK);
	assert_int_equal(lxp_fork_txn_commit(&fork), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	g_lxp_rt.slots[1].host_state = SLOT_RUNNING;
	g_lxp_rt.slots[1].runnable = 1;

	/* Corrupt only the child's stored capability. The guarded reservation is
	 * still valid and must be released by containment without copying it. */
	g_lxp_rt.slots[1].proc.snapshot.generation++;
	uint8_t image[128];
	struct exec_txn exec;
	lxp_exec_txn_init(&exec, 1);
	assert_int_equal(lxp_exec_txn_validate_image(&exec, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&exec), -LXP_EIO);
	assert_true(exec.terminal);
	lxp_exec_txn_abort(&exec, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);

	assert_int_equal(parent->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(parent->exit_reason, LXP_EXIT_REASON_STATE_CORRUPTION);
	assert_int_equal(g_lxp_rt.slots[1].proc.intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(g_lxp_rt.slots[1].proc.exit_reason, LXP_EXIT_REASON_STATE_CORRUPTION);
	assert_int_equal(g_lxp_rt.slots[1].proc.snapshot.index, -1);
	assert_int_equal(g_lxp_rt.slots[1].proc.vfork_parent.index, -1);
	assert_int_equal(g_lxp_rt.regions[snapshot_region].refs, 0);
	lxp_diag_error_t error;
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

/* Slot @p parent vforks child @p pid into slot @p child, which overwrites the shared data
 * byte 5. */
static void vfork_child(int parent, int child, int pid)
{
	lxp_proc_child_discard(&g_lxp_rt.slots[child].proc);
	struct fork_txn fork;
	assert_int_equal(lxp_fork_txn_prepare(&fork, parent, child, LXP_SIGCHLD, pid), LXP_OK);
	assert_int_equal(lxp_fork_txn_count_child(&fork), LXP_OK);
	fork.child->vfork_parent = fork.parent_ref;
	assert_int_equal(lxp_fork_txn_snapshot(&fork, (uintptr_t)g_mock_regions[0] + 192u), LXP_OK);
	assert_int_equal(lxp_fork_txn_publish(&fork), LXP_OK);
	assert_int_equal(lxp_fork_txn_commit(&fork), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(parent), LXP_OK);
	g_lxp_rt.slots[child].host_state = SLOT_RUNNING;
	g_lxp_rt.slots[child].runnable = 1;
	g_mock_regions[0][5] = 0xee;
}

/* Parent slot 0 suspended in vfork() with one other live child; the vfork child, pid 2,
 * runs in slot 1 and has overwritten a byte of the parent's data. Slot 2 runs pid 3: with
 * @p peer, that other child, a LinuxThreads-style clone sharing the parent's memory;
 * otherwise an unrelated process. */
static void make_vfork_pair(int peer)
{
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->mm->region_lo = (uintptr_t)g_mock_regions[0];
	parent->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	parent->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	parent->mm->is_dynamic = 1;
	assert_int_equal(lxp_arena_init(&g_lxp_rt.arenas[0], g_mock_dyn_pools[0],
					sizeof(g_mock_dyn_pools[0])),
			 LXP_OK);
	struct fork_txn fork;
	if (peer) {
		lxp_proc_child_discard(&g_lxp_rt.slots[2].proc);
		assert_int_equal(lxp_fork_txn_prepare(&fork, 0, 2,
						      LXP_CLONE_VM | LXP_CLONE_FS |
							      LXP_CLONE_FILES | LXP_CLONE_SIGHAND,
						      3),
				 LXP_OK);
		assert_int_equal(lxp_fork_txn_count_child(&fork), LXP_OK);
		assert_int_equal(lxp_fork_txn_publish(&fork), LXP_OK);
		assert_int_equal(lxp_fork_txn_commit(&fork), LXP_OK);
		g_lxp_rt.slots[2].host_state = SLOT_RUNNING;
		g_lxp_rt.slots[2].runnable = 1;
	} else {
		make_valid_running_slot(2, 2); /* an unrelated process */
		g_lxp_rt.slots[2].proc.pid = 3;
		parent->group->live_children++;
	}
	g_mock_regions[0][5] = 0x11;
	seed_identity(parent);
	vfork_child(0, 1, 2);
	assert_int_equal(parent->group->live_children, 2);
	g_mock.resume_calls = 0;
}

/* Default SIGCHLD disposition leaves the status for the parent's next wait4. */
static void assert_vfork_parent_reaped_127(uint8_t data)
{
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, 2);
	assert_false(parent->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(parent->group->child_count, 1);
	assert_int_equal(parent->group->child_pid[0], 2);
	assert_int_equal(parent->group->child_status[0], 127 << 8);
	assert_int_equal(parent->group->live_children, 1);
	assert_int_equal(g_mock_regions[0][5], data);
	assert_false(g_lxp_rt.slots[1].proc.alive);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void reserve_vfork_exec(struct exec_txn *tx, uint8_t image[128])
{
	lxp_exec_txn_init(tx, 1);
	assert_int_equal(lxp_exec_txn_validate_image(tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(tx), LXP_OK);
}

static void fail_vfork_child_exec(void)
{
	uint8_t image[128];
	struct exec_txn tx;
	reserve_vfork_exec(&tx, image);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_COMMITTED;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
}

/* A shell's "command not found": the vfork child calls _exit(127) before exec. */
static void exit_slot_127(int slot)
{
	lxp_proc_t *child = &g_lxp_rt.slots[slot].proc;
	assert_int_equal(lxp_intent_exit(child, 1), LXP_OK);
	child->exit_status = 127;
	lxp_primary_slot_clear(slot);
	(void)lxp_handle_exit(slot);
}

static void exit_vfork_child_127(void)
{
	exit_slot_127(1);
}

/* The child's writes to the parent's data are undone before the parent resumes. */
static void test_vfork_child_exec_failure_after_commit_resumes_parent(void **state)
{
	(void)state;
	make_vfork_pair(0);
	fail_vfork_child_exec();
	assert_vfork_parent_reaped_127(0x11);
}

static void test_vfork_child_exit_before_exec_resumes_parent(void **state)
{
	(void)state;
	make_vfork_pair(0);
	lxp_proc_t *child = &g_lxp_rt.slots[1].proc;
	check_identity(child, 22, 55);
	assert_int_equal(lxp_syscall(child, LXP_NR_setgid32, 66, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(child, LXP_NR_setuid32, 33, 0, 0, 0, 0, 0), 0);
	check_identity(&g_lxp_rt.slots[0].proc, 22, 55);
	exit_vfork_child_127();
	assert_vfork_parent_reaped_127(0x11);
}

/* A peer sharing the parent's memory runs through the vfork window, so a restore would
 * revert its writes and rewind the arena under the block it took (a later allocation
 * would hand it out again). As on Linux, nothing is restored: the child's write stays. */
static void check_vfork_beside_mm_peer(void (*end_child)(void))
{
	make_vfork_pair(1);
	uint8_t *peer_block = lxp_arena_alloc(&g_lxp_rt.arenas[0], 32);
	assert_non_null(peer_block);
	end_child();
	assert_ptr_not_equal(lxp_arena_alloc(&g_lxp_rt.arenas[0], 32), peer_block);
	assert_vfork_parent_reaped_127(0xee);
}

static void test_vfork_beside_mm_peer_exec_failure_keeps_memory(void **state)
{
	(void)state;
	check_vfork_beside_mm_peer(fail_vfork_child_exec);
}

static void test_vfork_beside_mm_peer_exit_keeps_memory(void **state)
{
	(void)state;
	check_vfork_beside_mm_peer(exit_vfork_child_127);
}

/* The peer exits during the window: still nothing is restored, and the parent's next
 * vfork, now alone in its memory, is restored again. */
static void test_vfork_mm_peer_exit_in_window(void **state)
{
	(void)state;
	make_vfork_pair(1);
	assert_int_equal(lxp_intent_exit(&g_lxp_rt.slots[2].proc, 0), LXP_OK);
	lxp_primary_slot_clear(2);
	(void)lxp_handle_exit(2);
	assert_int_equal(g_mock.resume_calls, 0);
	exit_vfork_child_127();
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 2);
	assert_int_equal(g_mock_regions[0][5], 0xee);

	g_mock_regions[0][5] = 0x11;
	vfork_child(0, 1, 4);
	fail_vfork_child_exec();
	assert_int_equal(g_mock.resume_calls, 2);
	assert_int_equal(g_mock.resume_r0, 4);
	assert_int_equal(g_mock_regions[0][5], 0x11);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* The shared-mode child vforks again: the grandchild borrows the memory the peer runs in,
 * so it takes no snapshot of its own and its exit leaves the peer's block allocated. */
static void test_vfork_nested_in_shared_window_keeps_memory(void **state)
{
	(void)state;
	make_vfork_pair(1);
	vfork_child(1, 3, 5);
	uint8_t *peer_block = lxp_arena_alloc(&g_lxp_rt.arenas[0], 32);
	assert_non_null(peer_block);
	g_mock_regions[0][5] = 0x11;
	exit_slot_127(3);
	assert_ptr_not_equal(lxp_arena_alloc(&g_lxp_rt.arenas[0], 32), peer_block);
	assert_int_equal(g_mock_regions[0][5], 0x11);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 1);
	assert_int_equal(g_mock.resume_r0, 5);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* A successful exec of a shared-mode child leaves its slot's flag set; the new image,
 * alone in its memory, still snapshots its own vfork. */
static void test_vfork_after_shared_exec_keeps_snapshot(void **state)
{
	(void)state;
	g_lxp_rt.vfork_guard[0].shared = 1; /* as a successful shared exec into slot 0 leaves it */
	make_vfork_pair(0);
	assert_int_not_equal(g_lxp_rt.slots[1].proc.snapshot.index, -1);
	exit_vfork_child_127();
	assert_vfork_parent_reaped_127(0x11);
}

/* A snapshotted vfork whose snapshot capability is lost is contained, not taken for a
 * vfork that shares the parent's memory. */
static void test_vfork_lost_snapshot_is_contained_at_exec_commit(void **state)
{
	(void)state;
	make_vfork_pair(0);
	g_lxp_rt.slots[1].proc.snapshot = lxp_region_ref_none();
	uint8_t image[128];
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 1);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	assert_int_equal(lxp_exec_txn_commit(&tx), -LXP_EIO);
	assert_true(tx.terminal);
	assert_int_equal(g_lxp_rt.slots[0].proc.exit_reason, LXP_EXIT_REASON_STATE_CORRUPTION);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* An exec that fails after its commit point ends only the transitioning process; its
 * child (slot 2) keeps running and goes to init. The exec runs in a non-leader thread of
 * a process init (slot 1) adopted, so init gets SIGCHLD but no exit record. */
static void test_exec_commit_failure_contains_only_transitioning_guest(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	make_valid_running_slot(2, 2);
	lxp_slot_ref_t unrelated = lxp_slot_ref_at(2);
	lxp_proc_t *init = &g_lxp_rt.slots[1].proc;
	init->pid = init->group->tgid = 1;
	g_lxp_rt.slots[0].proc.pid = 11;
	g_lxp_rt.slots[0].proc.group->tgid = 10;
	g_lxp_rt.slots[0].proc.group->ppid = 1;
	g_lxp_rt.slots[0].proc.group->adopted = 1;
	g_lxp_rt.slots[2].proc.group->ppid = 10;
	uint8_t image[128];
	size_t image_size = build_coord_fdpic(image);
	lxp_diag_error_t error;

	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, image_size, 0), LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_COMMITTED;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);

	assert_false(g_lxp_rt.slots[0].proc.alive);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_DEAD);
	assert_true(lxp_slot_ref_is_current(unrelated));
	assert_int_equal(g_lxp_rt.slots[2].host_state, SLOT_RUNNING);
	assert_true(g_lxp_rt.slots[2].runnable);
	assert_int_equal(g_lxp_rt.regions[2].refs, 1);
	assert_int_equal(g_lxp_rt.slots[2].proc.group->ppid, 1);
	assert_true(g_lxp_rt.slots[2].proc.group->adopted);
	assert_true(init->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(init->group->child_count, 0);
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

/* Process 10, a child of process 5 (slot 0) that has another live child, runs its
 * leader in slot 1 and thread 11 in slot 2. */
static void make_threaded_child(void)
{
	for (int s = 0; s < 3; s++)
		make_valid_running_slot(s, s);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc, *leader = &g_lxp_rt.slots[1].proc;
	lxp_proc_t *thread = &g_lxp_rt.slots[2].proc;
	parent->pid = parent->group->tgid = 5;
	parent->group->live_children = 2;
	leader->pid = leader->group->tgid = 10;
	leader->group->ppid = 5;
	leader->group->uid.real = 702;
	lxp_proc_group_put(thread);
	assert_int_equal(lxp_proc_group_fork(thread, leader, LXP_CLONE_THREAD, 11), 0);
	thread->pid = 11;
}

static void exec_fails_after_commit(int slot)
{
	uint8_t image[128];
	assert_int_equal(lxp_coordinator_park_slot(slot), LXP_OK);
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, slot);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_COMMITTED;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
}

/* Process 5 gets one SIGCHLD and one 127 record, for process 10. */
static void assert_threaded_child_reaped_127(void)
{
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	assert_int_equal(lxp_pending_take(parent), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(parent)->taken.uid, 702);
	assert_int_equal(parent->group->child_count, 1);
	assert_int_equal(parent->group->child_pid[0], 10);
	assert_int_equal(parent->group->child_status[0], 127 << 8);
	assert_int_equal(parent->group->live_children, 1);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* An exec that fails after its commit stopped a peer thread: the process ends, and is
 * reported, only when that peer's exit is reaped too. */
static void check_threaded_exec_failure(int exec_slot, int peer_slot)
{
	make_threaded_child();
	exec_fails_after_commit(exec_slot);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	assert_false(parent->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(parent->group->child_count, 0);
	assert_int_equal(g_lxp_rt.slots[peer_slot].proc.intent.kind, LXP_INTENT_EXIT);
	lxp_primary_slot_clear(peer_slot);
	(void)lxp_handle_exit(peer_slot);
	assert_threaded_child_reaped_127();
}

static void test_thread_exec_failure_reports_process_once(void **state)
{
	(void)state;
	check_threaded_exec_failure(2, 1);
}

static void test_leader_exec_failure_reports_process_once(void **state)
{
	(void)state;
	check_threaded_exec_failure(1, 2);
}

/* The leader is gone (a thread exit); the last thread's failed exec ends process 10. */
static void test_last_thread_exec_failure_reports_tgid(void **state)
{
	(void)state;
	make_threaded_child();
	assert_int_equal(lxp_intent_exit(&g_lxp_rt.slots[1].proc, 0), LXP_OK);
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
	exec_fails_after_commit(2);
	assert_threaded_child_reaped_127();
}

static void test_image_publish_failpoints_release_every_owner(void **state)
{
	(void)state;
	const enum lxp_lifecycle_failpoint points[] = {
		LXP_FAIL_EXEC_IMAGE_PREPARED,
		LXP_FAIL_EXEC_PUBLISHED,
		LXP_FAIL_EXEC_NATIVE_STARTED,
		LXP_FAIL_EXEC_REGION_COMMITTED,
	};
	lxp_diag_error_t error;
	for (size_t i = 0; i < sizeof(points) / sizeof(points[0]); i++) {
		struct image_txn tx;
		prepare_mock_image_txn(&tx, 1, 1);
		g_lxp_lifecycle_failpoint = points[i];
		int rc;
		if (points[i] == LXP_FAIL_EXEC_IMAGE_PREPARED)
			rc = lxp_lifecycle_failpoint_hit(points[i]) ? -LXP_EIO : LXP_OK;
		else {
			rc = lxp_image_txn_publish(&tx);
			if (rc == LXP_OK)
				rc = lxp_image_txn_start(&tx);
		}
		assert_true(rc < 0);
		assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);
		assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);
		assert_false(g_lxp_rt.slots[1].proc.alive);
		assert_int_equal(g_lxp_rt.regions[1].refs, 0);
		assert_int_equal(lxp_validate_world(&error), LXP_OK);
	}
}

static void test_image_start_preserves_executable_extent_and_rolls_back_spawn_failure(void **state)
{
	(void)state;
	struct image_txn tx;
	prepare_mock_image_txn(&tx, 1, 1);
	tx.proc.mm->copied_text_executable = 1u;
	tx.launch.copied_text_base = (uintptr_t)&g_mock_regions[1][0];
	tx.launch.copied_text_size = LXP_PROG_REGION_SIZE / 2u;
	tx.proc.mm->copied_text_base = tx.launch.copied_text_base;
	tx.proc.mm->copied_text_size = tx.launch.copied_text_size;

	assert_int_equal(lxp_image_txn_publish(&tx), LXP_OK);
	assert_int_equal(g_mock.publish_executable_calls, 1);
	assert_true(lxp_region_ref_equal(g_mock.publish_address_space, tx.region));
	assert_int_equal(g_mock.publish_base, tx.launch.copied_text_base);
	assert_int_equal(g_mock.publish_size, tx.launch.copied_text_size);
	assert_false(g_mock.publish_observed_alive);
	assert_true(lxp_image_txn_publish(&tx) < 0);
	assert_int_equal(g_mock.publish_executable_calls, 1);
	assert_int_equal(lxp_image_txn_start(&tx), LXP_OK);
	assert_int_equal(g_mock.launch_calls, 1);
	assert_int_equal(g_mock.launch.copied_text_base, tx.launch.copied_text_base);
	assert_int_equal(g_mock.launch.copied_text_size, tx.launch.copied_text_size);
	assert_true(g_mock.launch_observed_runnable);
	assert_int_equal(g_mock.launch_observed_host_state, SLOT_STARTING);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);

	prepare_mock_image_txn(&tx, 1, 1);
	g_mock.launch_failures = 1;
	assert_int_equal(lxp_image_txn_publish(&tx), LXP_OK);
	assert_true(lxp_image_txn_start(&tx) < 0);
	assert_false(tx.native_started);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);
	assert_false(g_lxp_rt.slots[1].proc.alive);
	assert_int_equal(g_lxp_rt.regions[1].refs, 0);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_image_start_marks_xip_launch_with_empty_executable_extent(void **state)
{
	(void)state;
	struct image_txn tx;
	prepare_mock_image_txn(&tx, 1, 1);

	assert_int_equal(lxp_image_txn_publish(&tx), LXP_OK);
	assert_int_equal(g_mock.publish_executable_calls, 0);
	assert_int_equal(lxp_image_txn_start(&tx), LXP_OK);
	assert_int_equal(g_mock.launch_calls, 1);
	assert_int_equal(g_mock.launch.copied_text_base, 0);
	assert_int_equal(g_mock.launch.copied_text_size, 0);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_image_publication_rejects_invalid_extent_generation_and_port_failure(void **state)
{
	(void)state;
	struct image_txn tx;
	const uintptr_t region_lo = (uintptr_t)&g_mock_regions[1][0];

	prepare_mock_image_txn(&tx, 1, 1);
	tx.proc.mm->copied_text_executable = 1u;
	tx.launch.copied_text_base = region_lo + LXP_PROG_REGION_SIZE;
	tx.launch.copied_text_size = 1u;
	tx.proc.mm->copied_text_base = tx.launch.copied_text_base;
	tx.proc.mm->copied_text_size = tx.launch.copied_text_size;
	assert_true(lxp_image_txn_publish(&tx) < 0);
	assert_int_equal(g_mock.publish_executable_calls, 0);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);

	prepare_mock_image_txn(&tx, 1, 1);
	tx.launch.copied_text_base = region_lo;
	tx.launch.copied_text_size = LXP_PROG_REGION_SIZE / 2u;
	assert_true(lxp_image_txn_publish(&tx) < 0);
	assert_int_equal(g_mock.publish_executable_calls, 0);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);

	prepare_mock_image_txn(&tx, 1, 1);
	tx.proc.mm->copied_text_executable = 1u;
	tx.launch.copied_text_base = region_lo;
	tx.launch.copied_text_size = LXP_PROG_REGION_SIZE / 2u;
	tx.proc.mm->copied_text_base = tx.launch.copied_text_base;
	tx.proc.mm->copied_text_size = tx.launch.copied_text_size;
	lxp_region_ref_t current_region = tx.region;
	tx.region.generation++;
	assert_true(lxp_image_txn_publish(&tx) < 0);
	assert_int_equal(g_mock.publish_executable_calls, 0);
	tx.region = current_region;
	tx.proc.mm->region = current_region;
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);

	prepare_mock_image_txn(&tx, 1, 1);
	tx.proc.mm->copied_text_executable = 1u;
	tx.launch.copied_text_base = region_lo;
	tx.launch.copied_text_size = LXP_PROG_REGION_SIZE / 2u;
	tx.proc.mm->copied_text_base = tx.launch.copied_text_base;
	tx.proc.mm->copied_text_size = tx.launch.copied_text_size;
	g_mock.publish_result = LXP_ERR_IO; /* the engine reports lxp_err_t */
	assert_int_equal(lxp_image_txn_publish(&tx), -LXP_EIO);
	assert_int_equal(g_mock.publish_executable_calls, 1);
	assert_false(tx.executable_published);
	assert_false(tx.published);
	assert_int_equal(g_mock.launch_calls, 0);
	assert_int_equal(lxp_image_txn_abort(&tx), LXP_OK);
	assert_false(g_lxp_rt.slots[1].proc.alive);
	assert_int_equal(g_lxp_rt.regions[1].refs, 0);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_fork_resume_clone_owns_context_mutation(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	memset(&g_lxp_rt.slots[0].resume, 0x5a, sizeof(g_lxp_rt.slots[0].resume));
	g_lxp_rt.slots[0].resume.sp = 0x1000u;
	lxp_slot_ref_t parent = lxp_slot_ref_at(0);
	lxp_deferred_slot_reassign(1);
	lxp_slot_ref_t child = lxp_slot_ref_at(1);

	struct lxp_resume_ctx expected = g_lxp_rt.slots[0].resume;
	expected.sp = 0x2000u;
	assert_int_equal(lxp_slot_resume_clone_for_fork(child, parent, expected.sp), LXP_OK);
	assert_memory_equal(&g_lxp_rt.slots[1].resume, &expected, sizeof(expected));

	lxp_deferred_slot_reassign(1);
	memset(&g_lxp_rt.slots[1].resume, 0xa5, sizeof(g_lxp_rt.slots[1].resume));
	struct lxp_resume_ctx unchanged = g_lxp_rt.slots[1].resume;
	assert_int_equal(lxp_slot_resume_clone_for_fork(child, parent, 0x3000u), -LXP_ESRCH);
	assert_memory_equal(&g_lxp_rt.slots[1].resume, &unchanged, sizeof(unchanged));

	child = lxp_slot_ref_at(1);
	lxp_deferred_slot_reassign(0);
	assert_int_equal(lxp_slot_resume_clone_for_fork(child, parent, 0x3000u), -LXP_ESRCH);
	assert_memory_equal(&g_lxp_rt.slots[1].resume, &unchanged, sizeof(unchanged));

	parent = lxp_slot_ref_at(0);
	g_lxp_rt.slots[1].proc.alive = 1;
	assert_int_equal(lxp_slot_resume_clone_for_fork(child, parent, 0x3000u), -LXP_ESRCH);
	assert_memory_equal(&g_lxp_rt.slots[1].resume, &unchanged, sizeof(unchanged));
}

static void test_region_references_reject_reuse_and_skip_zero(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_slot_ref_t owner = lxp_slot_ref_at(0);
	lxp_region_ref_t stale = lxp_region_reserve(1, owner);
	assert_int_equal(stale.index, 1);
	assert_int_equal(lxp_region_release_if_owned(stale, owner), LXP_OK);

	lxp_region_ref_t current = lxp_region_reserve(1, owner);
	assert_int_equal(current.index, 1);
	assert_true(current.generation != stale.generation);
	assert_int_equal(lxp_region_put(stale), -1);
	assert_int_equal(lxp_region_release_if_owned(stale, owner), -1);
	assert_int_equal(g_lxp_rt.regions[1].refs, 1);
	assert_int_equal(lxp_region_release_if_owned(current, owner), LXP_OK);

	g_lxp_rt.regions[1].generation = UINT32_MAX;
	current = lxp_region_reserve(1, owner);
	assert_int_equal(current.generation, 1);
	assert_int_equal(lxp_region_release_if_owned(current, owner), LXP_OK);
}

/* ---- wait-status encoding --------------------------------------------------- */
static void test_encode_wstatus(void **state)
{
	(void)state;
	/* Normal exit: WIFEXITED, code in bits 8-15, whatever the code. */
	assert_int_equal(lxp_encode_wstatus(0, 0), 0);
	assert_int_equal(lxp_encode_wstatus(42, 0), 42 << 8);
	assert_int_equal(lxp_encode_wstatus(143, 0), 143 << 8);
	assert_int_equal(lxp_encode_wstatus(255, 0), 255 << 8);
	/* Signal death: WIFSIGNALED, signal in the low 7 bits. */
	assert_int_equal(lxp_encode_wstatus(128 + 9, LXP_SIGKILL), LXP_SIGKILL);
	assert_int_equal(lxp_encode_wstatus(128 + 33, 33), 33);
}

/* ---- lxp_reap_to_parent: parent blocked in wait4 -------------------------------- */
static void test_reap_wakes_blocking_parent(void **state)
{
	(void)state;
	int status = -1;
	/* slot 0 = parent pid 1, blocked in wait4 for any child, with one live child. */
	make_valid_running_slot(0, 0);
	g_lxp_rt.slots[0].proc.group->live_children = 1;
	set_child_wait(&g_lxp_rt.slots[0].proc, -1, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	g_mock.coord_map_region = -1;

	lxp_reap_to_parent(/*ppid*/ 1, /*cpid*/ 7, 1, 0, /*status*/ 42 << 8, LXP_SIGCHLD, 0, 0);

	/* Resumed once, returning the reaped pid; *status = WIFEXITED(42); child accounted. */
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, 7);
	assert_int_equal(status, 42 << 8);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.pending_sigs, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 0); /* woken, not queued */
	assert_int_equal(g_mock.abort_calls, 0); /* g_lxp_rt.slots[0].runnable==0: no spin thread */
}

static void test_reap_wakes_waiter_in_parent_thread_group(void **state)
{
	(void)state;
	int status = -1;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 10;
	g_lxp_rt.slots[0].proc.group->tgid = 10;
	lxp_proc_group_put(&g_lxp_rt.slots[1].proc);
	assert_int_equal(lxp_proc_group_fork(&g_lxp_rt.slots[1].proc, &g_lxp_rt.slots[0].proc,
					     LXP_CLONE_THREAD, 11),
			 0);
	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.slots[1].proc.pid = 11;
	g_lxp_rt.slots[1].proc.group->live_children = 1;
	set_child_wait(&g_lxp_rt.slots[1].proc, -1, 0, &status);
	g_lxp_rt.slots[1].host_state = SLOT_PARKED;
	g_lxp_rt.slots[1].proc.sig_blocked = lxp_sig_bit(LXP_SIGCHLD);

	lxp_reap_to_parent(10, 17, 1, 0, 9 << 8, LXP_SIGCHLD, 0, 0);

	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 1);
	assert_int_equal(g_mock.resume_r0, 17);
	assert_int_equal(g_lxp_rt.slots[0].proc.pending_sigs, 0);
	lxp_proc_t *waiter = &g_lxp_rt.slots[1].proc;
	assert_int_equal(waiter->pending_sigs, lxp_sig_bit(LXP_SIGCHLD));
	waiter->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(waiter), LXP_SIGCHLD);
	assert_int_equal(lxp_pending_take(waiter), 0);
	assert_int_equal(status, 9 << 8);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 0);
}

/* Tasks 10 and 11 of one thread group wait4 for child 17, task 12 for any child, and
 * child 18 lives on. */
static void park_group_child_waiters(int status[3])
{
	for (int s = 0; s < 4; s++)
		lxp_deferred_slot_reassign(s);
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc;
	leader->alive = 1;
	leader->pid = 10;
	leader->group->tgid = 10;
	leader->group->live_children = 2;
	for (int s = 1; s < 3; s++) {
		lxp_proc_t *task = &g_lxp_rt.slots[s].proc;
		lxp_proc_group_put(task);
		assert_int_equal(lxp_proc_group_fork(task, leader, LXP_CLONE_THREAD, 10 + s), 0);
		task->alive = 1;
		task->pid = 10 + s;
	}
	lxp_proc_t *child = &g_lxp_rt.slots[3].proc;
	child->alive = 1;
	child->pid = 18;
	child->group->tgid = 18;
	child->group->ppid = 10;
	child->group->exit_signal = LXP_SIGCHLD;
	for (int s = 0; s < 3; s++) {
		set_child_wait(&g_lxp_rt.slots[s].proc, s < 2 ? 17 : -1, 0, &status[s]);
		g_lxp_rt.slots[s].host_state = SLOT_PARKED;
	}
}

/* As on Linux, the waiter that reaps child 17 gets its pid and the other gets ECHILD;
 * task 12, which child 18 still serves, stays parked. */
static void test_reap_fails_childless_group_waiters(void **state)
{
	(void)state;
	int status[3] = {-1, -1, -1};
	park_group_child_waiters(status);
	g_lxp_rt.slots[1].proc.sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	lxp_reap_to_parent(10, 17, 1, 0, 9 << 8, LXP_SIGCHLD, 0, 0);
	assert_int_equal(g_mock.resume_calls, 2);
	assert_int_equal(g_mock.resume_order[0], 0);
	assert_int_equal(g_mock.resume_results[0], 17);
	assert_int_equal(g_mock.resume_order[1], 1);
	assert_int_equal(g_mock.resume_results[1], -LXP_ECHILD);
	assert_int_equal(g_lxp_rt.slots[1].proc.pending_sigs, 0);
	assert_int_equal(g_lxp_rt.slots[2].proc.wait.kind, LXP_WAIT_CHILD);
}

/* Under SIG_IGN child 17 leaves no zombie: both of its waiters get ECHILD. */
static void test_auto_reap_fails_childless_group_waiters(void **state)
{
	(void)state;
	int status[3] = {-1, -1, -1};
	park_group_child_waiters(status);
	g_lxp_rt.slots[0].proc.sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	lxp_reap_to_parent(10, 17, 1, 0, 9 << 8, LXP_SIGCHLD, 0, 0);
	assert_int_equal(g_mock.resume_calls, 2);
	assert_int_equal(g_mock.resume_results[0], -LXP_ECHILD);
	assert_int_equal(g_mock.resume_results[1], -LXP_ECHILD);
	assert_int_equal(g_lxp_rt.slots[2].proc.wait.kind, LXP_WAIT_CHILD);
}

/* A signal-killed child wakes the waiter with its WIFSIGNALED status word. */
static void test_reap_signaled_child_status(void **state)
{
	(void)state;
	int status = -1;
	lxp_deferred_slot_reassign(0);
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->live_children = 1;
	set_child_wait(&g_lxp_rt.slots[0].proc, -1, 0, &status);
	g_lxp_rt.slots[0].runnable = 1; /* coordinator has not yet suspended the parked waiter */
	g_lxp_rt.slots[0].host_state = SLOT_RUNNING;

	lxp_reap_to_parent(1, 7, 1, 0, LXP_SIGTERM, LXP_SIGCHLD, 0, 0);

	assert_int_equal(status, 15); /* low 7 bits = the signal */
	assert_int_equal(g_mock.park_calls, 1);
	assert_int_equal(g_mock.park_sidx, 0);
	assert_int_equal(g_mock.abort_calls, 0);
	assert_int_equal(g_mock.resume_calls, 1);
}

/* Park pid 1 in wait4 for its child pid 2 (slot 1); return the child. */
static lxp_proc_t *park_parent_on_child(int *status)
{
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc, *child = &g_lxp_rt.slots[1].proc;
	child->group->ppid = parent->group->tgid;
	child->group->exit_signal = LXP_SIGCHLD;
	parent->group->live_children = 1;
	set_child_wait(parent, -1, 0, status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	return child;
}

static void reap_child(void)
{
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
}

/* exit(143) is a normal exit whose code happens to be 128 + SIGTERM. */
static void test_exit_code_above_128_is_wifexited(void **state)
{
	(void)state;
	int status = -1;
	lxp_proc_t *child = park_parent_on_child(&status);
	(void)lxp_syscall(child, LXP_NR_exit_group, 143, 0, 0, 0, 0, 0);
	reap_child();
	assert_int_equal(status, 143 << 8);
}

/* A signal death reports the signal, real-time ones included. */
static void test_signal_death_is_wifsignaled(void **state)
{
	(void)state;
	int status = -1;
	lxp_proc_t *child = park_parent_on_child(&status);
	lxp_signal_terminate(child, LXP_SIGTERM, LXP_EXIT_REASON_SIGNAL, 0, 0);
	reap_child();
	assert_int_equal(status, LXP_SIGTERM);
}

static void test_realtime_signal_death_is_wifsignaled(void **state)
{
	(void)state;
	int status = -1;
	lxp_proc_t *child = park_parent_on_child(&status);
	lxp_signal_terminate(child, 33, LXP_EXIT_REASON_SIGNAL, 0, 0);
	reap_child();
	assert_int_equal(status, 33);
}

/* A wait4 targeting a specific other pid is NOT woken by an unrelated child. */
static void test_reap_specific_pid_not_woken(void **state)
{
	(void)state;
	int status = -1;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *child = &g_lxp_rt.slots[1].proc;
	child->pid = 9;
	child->group->tgid = 9;
	child->group->ppid = 1;
	child->group->exit_signal = LXP_SIGCHLD;
	g_lxp_rt.slots[0].proc.group->live_children = 2;
	set_child_wait(&g_lxp_rt.slots[0].proc, 9, 0, &status);

	lxp_reap_to_parent(1, 7, 1, 0, 0, LXP_SIGCHLD, 0, 0); /* pid 7 exits, not 9 */

	/* Not resumed; the zombie is queued and SIGCHLD raised; still one live child left. */
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 1);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_pid[0], 7);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children, 1);
	assert_true((g_lxp_rt.slots[0].proc.pending_sigs & lxp_sig_bit(LXP_SIGCHLD)) != 0);
}

/* When the last task of a process exits, its children (and their threads) go to init:
 * getppid() reads 1. A thread's exit hands over nothing, and children of other processes
 * keep their parent. Init gets SIGCHLD for an adopted child's exit but no record. */
static void test_process_death_hands_children_to_init(void **state)
{
	(void)state;
	for (int s = 0; s < 6; s++)
		make_valid_running_slot(s, s);
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc, *thread = &g_lxp_rt.slots[1].proc;
	lxp_proc_t *init = &g_lxp_rt.slots[2].proc, *child = &g_lxp_rt.slots[3].proc;
	lxp_proc_t *child_thread = &g_lxp_rt.slots[4].proc, *other = &g_lxp_rt.slots[5].proc;
	init->pid = init->group->tgid = 1;
	init->group->live_children = 1; /* the leader */
	leader->pid = leader->group->tgid = 10;
	leader->group->ppid = 1;
	lxp_proc_group_put(thread);
	/* A thread shares its process's exit signal; its own clone byte is unused. */
	assert_int_equal(lxp_proc_group_fork(thread, leader, LXP_CLONE_THREAD | 33, 11), 0);
	assert_int_equal(leader->group->exit_signal, LXP_SIGCHLD);
	thread->pid = 11;
	child->pid = child->group->tgid = 12;
	child->group->ppid = 10;
	lxp_proc_group_put(child_thread);
	assert_int_equal(lxp_proc_group_fork(child_thread, child, LXP_CLONE_THREAD, 13), 0);
	child_thread->pid = 13;
	other->pid = other->group->tgid = 14;
	other->group->ppid = 7;

	assert_int_equal(lxp_intent_exit(thread, 1), LXP_OK);
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
	assert_int_equal(child->group->ppid, 10); /* the leader still runs */

	lxp_primary_slot_clear(0);
	(void)lxp_handle_exit(0);
	assert_int_equal(child->group->ppid, 1); /* what getppid() returns */
	assert_int_equal(child_thread->group->ppid, 1);
	assert_int_equal(other->group->ppid, 7);
	assert_int_equal(init->group->child_count, 1); /* the leader's own exit record */
	assert_int_equal(init->group->child_pid[0], 10);
	assert_int_equal(init->group->live_children, 0);

	init->pending_sigs = 0;
	assert_int_equal(lxp_intent_exit(child, 1), LXP_OK);
	lxp_primary_slot_clear(3);
	(void)lxp_handle_exit(3);
	lxp_primary_slot_clear(4);
	(void)lxp_handle_exit(4);
	assert_false(child_thread->alive);
	assert_true(init->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(init->group->child_count, 1);
	assert_int_equal(init->group->live_children, 0);
}

/* Adopted orphans never use init's bounded child budget: init can still fork, and its
 * own child's exit record is queued however many orphans exit first. */
static void test_adopted_children_keep_init_child_budget(void **state)
{
	(void)state;
	lxp_proc_t *init = &g_lxp_rt.slots[0].proc;
	init->alive = 1;
	init->pid = init->group->tgid = 1;
	init->group->live_children = 1; /* getty, pid 5 */

	/* More background jobs of a dead shell than init has child records. */
	for (int s = 1; s <= LXP_MAX_CHILD + 1; s++) {
		lxp_proc_t *orphan = &g_lxp_rt.slots[s].proc;
		orphan->alive = 1;
		orphan->pid = orphan->group->tgid = 100 + s;
		orphan->group->ppid = 20;
	}
	lxp_reparent_children(20);
	assert_int_equal(init->group->live_children, 1);
	assert_true(lxp_fork_capacity_available(init));

	for (int s = 1; s <= LXP_MAX_CHILD + 1; s++) {
		lxp_proc_t *orphan = &g_lxp_rt.slots[s].proc;
		lxp_reap_to_parent(1, orphan->pid, 1, 0, 0, LXP_SIGCHLD, orphan->group->adopted, 0);
	}
	assert_int_equal(init->group->child_count, 0);
	assert_int_equal(init->group->live_children, 1);
	lxp_reap_to_parent(1, 5, 1, 0, 0, LXP_SIGCHLD, 0, 0);
	assert_int_equal(init->group->child_count, 1);
	assert_int_equal(init->group->child_pid[0], 5);
	assert_int_equal(init->group->live_children, 0);
}

/* Give @p slot's address space a mock region so it can clone CLONE_VM children. */
static void make_clone_parent(int slot, int region)
{
	make_valid_running_slot(slot, region);
	lxp_proc_t *proc = &g_lxp_rt.slots[slot].proc;
	proc->mm->region_lo = (uintptr_t)g_mock_regions[region];
	proc->mm->region_hi = (uintptr_t)g_mock_regions[region] + sizeof(g_mock_regions[region]);
	g_lxp_rt.slots[slot].resume.sp = (uintptr_t)g_mock_regions[region] + 256u;
}

/* A LinuxThreads-style clone of @p parent_slot plus @p flags (the exit signal in the low
 * byte, or CLONE_THREAD); returns the child's slot. */
static int clone_thread_like(int parent_slot, uint32_t flags, int pid)
{
	g_lxp_rt.slots[parent_slot].proc.intent = (lxp_intent_t){
		.kind = LXP_INTENT_FORK,
		.data.fork.flags = LXP_CLONE_VM | LXP_CLONE_FS | LXP_CLONE_FILES |
				   LXP_CLONE_SIGHAND | flags,
		.data.fork.child_stack = g_lxp_rt.slots[parent_slot].resume.sp - 64u,
	};
	int next_pid = pid;
	lxp_handle_fork(parent_slot, &next_pid);
	assert_int_equal(next_pid, pid + 1);
	for (int s = 0; s < LXP_NSLOT; s++)
		if (g_lxp_rt.slots[s].proc.alive && g_lxp_rt.slots[s].proc.pid == pid)
			return s;
	fail();
	return -1;
}

static void assert_proc_comm(lxp_proc_t *reader, const char *path, const char *want)
{
	char buf[32];
	long n = lxp_proc_gen(path, reader, buf, sizeof(buf));
	assert_int_equal(n, strlen(want));
	assert_memory_equal(buf, want, n);
}

static void check_clone_snapshot(int full)
{
	make_clone_parent(1, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[1].proc;
	strcpy(parent->comm, "shell");
	lxp_stats_reset();
	lxp_diag_refresh();
	lxp_stats_charge(2, 10);
	lxp_stats_charge(2, 70);
	lxp_stats_set_cpu(100, 200);
	/* Leave either one free row for the child or none. */
	for (int i = 0; i < LXP_MAX_PENT - 2 + full; i++)
		assert_int_equal(lxp_stats_add(LXP_KPID_BASE + i, 0, 0, "native", 'S', 42, 0, 1),
				 LXP_OK);

	parent->intent = (lxp_intent_t){
		.kind = LXP_INTENT_FORK,
		.data.fork.flags = LXP_CLONE_VM | LXP_SIGCHLD,
		.data.fork.child_stack = g_lxp_rt.slots[1].resume.sp - 64u,
	};
	int next_pid = 20;
	(void)lxp_handle_primary_event(1, LXP_EV_FORK, &next_pid);
	assert_int_equal(next_pid, 21);
	assert_proc_comm(parent, "/proc/20/comm", "shell\n");
	assert_int_equal(lxp_pent_find(20)->ppid, 2);
	assert_int_equal(lxp_pent_find(2)->cpu_us, 60);
	if (!full) {
		uint64_t idle, busy;
		lxp_cpu_totals(&idle, &busy);
		assert_int_equal(idle, 100);
		assert_int_equal(busy, 200);
		assert_int_equal(lxp_pent_count(), LXP_MAX_PENT);
		assert_int_equal(lxp_pent_find(LXP_KPID_BASE)->cpu_us, 42);
	}
}

static void test_clone_updates_snapshot(void **state)
{
	(void)state;
	check_clone_snapshot(0);
}

static void test_clone_refreshes_full_snapshot(void **state)
{
	(void)state;
	check_clone_snapshot(1);
}

static struct lxp_thread_info cpu_rows[2];
static int cpu_list_result;

static int cpu_list(struct lxp_thread_info *out, size_t max, size_t *n)
{
	assert_true(max >= 2);
	memcpy(out, cpu_rows, sizeof(cpu_rows));
	*n = 2;
	return cpu_list_result;
}

static void test_shared_cpu_usage(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int child = clone_thread_like(0, LXP_SIGCHLD, 20);
	lxp_mm_t *mm = g_lxp_rt.slots[0].proc.mm;
	static lxp_os_ops_t ops;
	ops = g_mock_eng;
	ops.services.thread_list = cpu_list;
	lxp_os_publish(&ops);
	cpu_rows[0] = (struct lxp_thread_info){.lxp_slot = 0, .state_times.running_us = 900};
	cpu_rows[1] = (struct lxp_thread_info){.lxp_slot = child,
					       .valid_fields = LXP_THREAD_INFO_VALID_RUNNING_TIME,
					       .state_times.running_us = 200};
	cpu_list_result = LXP_ERR_QUEUE_FULL;
	g_mock.abort_fail_slot = child;
	g_mock.abort_failures = 4;
	lxp_coordinator_exit_slot(child, 0, 0, 0, 0);
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 200);
	cpu_rows[0].valid_fields = LXP_THREAD_INFO_VALID_RUNNING_TIME;
	cpu_rows[0].state_times.running_us = 100;
	cpu_list_result = LXP_OK;
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 300);
	cpu_rows[1].state_times.running_us = 0;
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 300);
	cpu_list_result = LXP_ERR_NOT_SUPPORTED;
	cpu_rows[1].state_times.running_us = 999;
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 300);
	cpu_list_result = LXP_OK;
	cpu_rows[1].state_times.running_us = 250;
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 350);

	assert_int_equal(clone_thread_like(0, LXP_SIGCHLD, 21), child);
	cpu_rows[1].state_times.running_us = 30;
	lxp_coordinator_exit_slot(child, 0, 0, 0, 0);
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_int_equal(mm->cpu_us, 380);
}

static void test_exit_updates_snapshot_after_abort_succeeds(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int child = clone_thread_like(0, LXP_SIGCHLD, 20);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	lxp_stats_reset();
	lxp_diag_refresh();
	g_mock.abort_fail_slot = child;
	g_mock.abort_failures = 1;
	lxp_coordinator_exit_slot(child, 0, 0, 0, 0);
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_non_null(lxp_pent_find(20));
	assert_true(lxp_proc_mode("/proc/20", parent));
	(void)lxp_handle_primary_event(child, LXP_EV_EXIT, NULL);
	assert_null(lxp_pent_find(20));
	assert_false(lxp_proc_mode("/proc/20", parent));
}

/* Clone two children of slot 0 from @p next_pid. ps and /proc number kernel threads
 * from LXP_KPID_BASE, so no child may take a pid in their range. */
static void assert_clones_skip_kernel_pids(int next_pid, int want_last_pid)
{
	make_clone_parent(0, 0);
	for (int i = 0; i < 2; i++) {
		g_lxp_rt.slots[0].proc.intent = (lxp_intent_t){
			.kind = LXP_INTENT_FORK,
			.data.fork.flags = LXP_CLONE_VM | LXP_CLONE_FS | LXP_CLONE_FILES |
					   LXP_CLONE_SIGHAND | LXP_SIGCHLD,
			.data.fork.child_stack = g_lxp_rt.slots[0].resume.sp - 64u,
		};
		lxp_handle_fork(0, &next_pid);
	}
	int last_pid = 0;
	for (int s = 0; s < LXP_NSLOT; s++) {
		int pid = g_lxp_rt.slots[s].proc.alive ? g_lxp_rt.slots[s].proc.pid : 0;
		assert_false(pid >= LXP_KPID_BASE && pid <= LXP_KPID_BASE + LXP_MAX_KTHREAD);
		if (pid > last_pid)
			last_pid = pid;
	}
	assert_int_equal(last_pid, want_last_pid);
	assert_int_equal(next_pid, want_last_pid + 1);
}

static void test_fork_skips_kernel_pids(void **state)
{
	(void)state;
	assert_clones_skip_kernel_pids(LXP_KPID_BASE - 1, LXP_KPID_BASE + LXP_MAX_KTHREAD + 1);
}

/* The last kernel pid is the thread-overflow marker row. */
static void test_fork_skips_kernel_overflow_pid(void **state)
{
	(void)state;
	assert_clones_skip_kernel_pids(LXP_KPID_BASE + LXP_MAX_KTHREAD,
				       LXP_KPID_BASE + LXP_MAX_KTHREAD + 2);
}

/* Guest shells fork through vfork. Its snapshot fails on a 64-bit host, whose mock
 * regions lie beyond the 32-bit saved sp, but the pid must skip the range either way. */
static void test_vfork_skips_kernel_pids(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	g_lxp_rt.slots[0].proc.stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	g_lxp_rt.slots[0].proc.intent = (lxp_intent_t){
		.kind = LXP_INTENT_FORK,
		.data.fork.flags = LXP_SIGCHLD,
	};
	int next_pid = LXP_KPID_BASE;
	lxp_handle_fork(0, &next_pid);
	assert_true(next_pid > LXP_KPID_BASE + LXP_MAX_KTHREAD);
	for (int s = 0; s < LXP_NSLOT; s++) {
		int pid = g_lxp_rt.slots[s].proc.alive ? g_lxp_rt.slots[s].proc.pid : 0;
		assert_false(pid >= LXP_KPID_BASE && pid <= LXP_KPID_BASE + LXP_MAX_KTHREAD);
	}
}

/* LinuxThreads' manager blocks SIGCHLD and learns of a thread's death only through the
 * thread's exit signal (clone's low byte); the manager itself is cloned with none. */
static void test_clone_exit_signal_reaches_parent(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *main_thread = &g_lxp_rt.slots[0].proc;
	int m = clone_thread_like(0, 0, 20);
	lxp_proc_t *manager = &g_lxp_rt.slots[m].proc;
	int t = clone_thread_like(m, 33, 21);
	lxp_proc_t *thread = &g_lxp_rt.slots[t].proc;

	lxp_signal_terminate(thread, LXP_SIGABRT, LXP_EXIT_REASON_SIGNAL, 0, 0);
	lxp_primary_slot_clear(t);
	(void)lxp_handle_exit(t);
	assert_int_equal(manager->group->child_count, 1);
	assert_int_equal(manager->group->child_status[0], LXP_SIGABRT);
	assert_true(manager->pending_sigs & lxp_sig_bit(33));
	assert_false(manager->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));

	main_thread->pending_sigs = 0;
	assert_int_equal(lxp_intent_exit(manager, 1), LXP_OK);
	lxp_primary_slot_clear(m);
	(void)lxp_handle_exit(m);
	assert_int_equal(main_thread->group->child_count, 1);
	assert_int_equal(main_thread->pending_sigs, 0);
}

static long wait_nohang(lxp_proc_t *proc, int pid, unsigned options)
{
	return lxp_syscall(proc, LXP_NR_wait4, pid, 0, (long)(options | LXP_WNOHANG), 0, 0, 0);
}

static void exit_slot(int slot, int code)
{
	(void)lxp_syscall(&g_lxp_rt.slots[slot].proc, LXP_NR_exit_group, code, 0, 0, 0, 0, 0);
	lxp_primary_slot_clear(slot);
	(void)lxp_handle_exit(slot);
}

static void test_setpgid_after_child_exec(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc, *child = &g_lxp_rt.slots[1].proc;
	child->group->ppid = parent->group->tgid;
	assert_int_equal(lxp_syscall(parent, LXP_NR_setpgid, 2, 1, 0, 0, 0, 0), 0);
	lxp_signal_latch_from(child, 64,
			      (struct lxp_signal_source){.pid = 76543, .uid = 0x81234567u});

	uint8_t image[128];
	struct exec_txn tx;
	assert_int_equal(lxp_coordinator_park_slot(1), LXP_OK);
	lxp_exec_txn_init(&tx, 1);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	assert_int_equal(lxp_exec_txn_commit(&tx), LXP_OK);
	lxp_image_txn_init(&tx.image, 1, tx.region, tx.new_ref);
	tx.image_initialized = 1;
	assert_int_equal(lxp_proc_init(&tx.image.proc, &g_mock_arenas[1], 0), 0);
	tx.image.proc.mm->region = tx.region;
	tx.image.proc.pid = tx.pid;
	tx.image.proc.alive = 1;
	tx.image.prepared = 1;
	tx.phase = EXEC_TXN_IMAGE_READY;
	lxp_exec_txn_adopt_old_resources(&tx);
	assert_int_equal(lxp_image_txn_publish(&tx.image), LXP_OK);
	assert_int_equal(lxp_image_txn_start(&tx.image), LXP_OK);
	assert_int_equal(lxp_pending_take(child), 64);
	assert_int_equal(lxp_signal_sources(child)->taken.pid, 76543);
	assert_int_equal(lxp_signal_sources(child)->taken.uid, 0x81234567u);

	assert_int_equal(lxp_syscall(parent, LXP_NR_setpgid, 2, 0, 0, 0, 0, 0), -LXP_EACCES);
	assert_int_equal(child->group->pgid, 1);
	assert_int_equal(lxp_syscall(child, LXP_NR_setpgid, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(child->group->pgid, 2);

	/* A fresh child of the new image can still be moved. */
	make_valid_running_slot(2, 1);
	lxp_proc_t *grandchild = &g_lxp_rt.slots[2].proc;
	lxp_proc_group_put(grandchild);
	assert_int_equal(lxp_proc_group_fork(grandchild, child, LXP_SIGCHLD, 3), 0);
	assert_int_equal(lxp_syscall(child, LXP_NR_setpgid, 3, 0, 0, 0, 0, 0), 0);
	assert_int_equal(grandchild->group->pgid, 3);
}

/* A parent's exec commit marks its children, not its grandchildren, as outliving it. */
static void test_exec_commit_marks_only_children(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int m = clone_thread_like(0, 0, 20);
	int t = clone_thread_like(m, 33, 21);
	uint8_t image[128];
	struct exec_txn tx;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	assert_int_equal(lxp_exec_txn_commit(&tx), LXP_OK);
	assert_true(g_lxp_rt.slots[m].proc.group->parent_execd);
	assert_false(g_lxp_rt.slots[t].proc.group->parent_execd);
}

/* A parent that exec'd since the clone gets SIGCHLD for the child's exit, as Linux's
 * do_notify_parent(), but the child stays a clone child for wait4. */
static void test_clone_exit_after_parent_exec_is_sigchld(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	int m = clone_thread_like(0, 0, 20);
	g_lxp_rt.slots[m].proc.group->parent_execd = 1; /* as the parent's exec commit leaves it */
	exit_slot(m, 1);
	assert_int_equal(parent->pending_sigs, lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(wait_nohang(parent, -1, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(parent, -1, LXP_WCLONE), 20);
}

/* wait4 sees a child cloned with an exit signal other than SIGCHLD (LinuxThreads' manager)
 * only with __WCLONE, any other child only without it, and both with __WALL. With no such
 * child, or for a pid that is not one, it fails with ECHILD instead of waiting. */
static void test_wait_selects_clone_children(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *main_thread = &g_lxp_rt.slots[0].proc;
	int m = clone_thread_like(0, 0, 20);
	(void)clone_thread_like(m, 33, 21); /* the manager's child */

	assert_int_equal(wait_nohang(main_thread, -1, 0), -LXP_ECHILD);
	assert_int_equal(lxp_syscall(main_thread, LXP_NR_wait4, -1, 0, 0, 0, 0, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(main_thread, 20, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(main_thread, -1, LXP_WCLONE), 0);
	assert_int_equal(wait_nohang(main_thread, 20, LXP_WCLONE), 0);
	assert_int_equal(wait_nohang(main_thread, -1, LXP_WALL), 0);
	assert_int_equal(wait_nohang(main_thread, 21, LXP_WALL), -LXP_ECHILD);

	(void)clone_thread_like(0, LXP_SIGCHLD, 22);
	assert_int_equal(wait_nohang(main_thread, -1, 0), 0);
	assert_int_equal(wait_nohang(main_thread, 22, LXP_WCLONE), -LXP_ECHILD);

	/* A stop notice follows the same rule. */
	lxp_deliver_signal_parked(m, &g_lxp_rt.slots[m].proc, LXP_SIGSTOP, 0, 0);
	assert_int_equal(main_thread->group->child_count, 1);
	assert_int_equal(wait_nohang(main_thread, -1, LXP_WUNTRACED), 0);
	assert_int_equal(wait_nohang(main_thread, -1, LXP_WUNTRACED | LXP_WCLONE), 20);
}

/* An exited clone child stays queued past a wait4 without __WCLONE, which reaps the
 * other children around it. */
static void test_wait_reaps_clone_zombie_only_with_wclone(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *main_thread = &g_lxp_rt.slots[0].proc;
	exit_slot(clone_thread_like(0, LXP_SIGCHLD, 21), 1);
	exit_slot(clone_thread_like(0, 0, 20), 2);
	exit_slot(clone_thread_like(0, LXP_SIGCHLD, 22), 3);
	assert_int_equal(main_thread->group->child_count, 3);

	assert_int_equal(wait_nohang(main_thread, -1, 0), 21);
	assert_int_equal(wait_nohang(main_thread, -1, 0), 22);
	assert_int_equal(wait_nohang(main_thread, -1, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(main_thread, 20, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(main_thread, -1, LXP_WALL), 20);
	assert_int_equal(main_thread->group->child_count, 0);
}

/* A parent blocked in wait4 is woken only by the exit of a child its options select. */
static void test_blocked_wait_ignores_clone_child_exit(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *main_thread = &g_lxp_rt.slots[0].proc;
	int m = clone_thread_like(0, 0, 20);
	int c = clone_thread_like(0, LXP_SIGCHLD, 21);
	int status = -1;
	set_child_wait(main_thread, -1, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);

	exit_slot(m, 1);
	assert_int_equal(main_thread->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(main_thread->group->child_count, 1);
	exit_slot(c, 2);
	assert_int_equal(main_thread->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(status, 2 << 8);
}

/* After child 20 execs, clone child 21 still serves an any-clone wait but not
 * the other thread's wait for 20. */
static void test_clone_waiters_after_child_exec(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int thread = clone_thread_like(0, LXP_CLONE_THREAD, 11);
	int child = clone_thread_like(0, 0, 20);
	int sibling = clone_thread_like(0, 0, 21);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *peer = &g_lxp_rt.slots[thread].proc;
	int resumes = g_mock.resume_calls;
	set_child_wait(parent, -1, LXP_WCLONE, NULL);
	set_child_wait(peer, 20, LXP_WCLONE, NULL);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(thread), LXP_OK);

	g_lxp_rt.slots[child].proc.group->exit_signal = LXP_SIGCHLD;
	exit_slot(child, 1);
	assert_int_equal(parent->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(peer->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_calls, resumes + 1);
	assert_int_equal(g_mock.resume_sidx, thread);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	assert_int_equal(wait_nohang(peer, 20, 0), 20);
	exit_slot(sibling, 2);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, 21);
}

/* A parent ignoring SIGCHLD leaves no zombies, so it forks past the child budget (BusyBox
 * httpd); a clone child, with another exit signal, still leaves its record unless the
 * parent exec'd since, which makes it signal SIGCHLD. */
static void test_ignored_sigchld_leaves_no_zombies(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	for (int i = 0; i <= LXP_MAX_CHILD; i++)
		exit_slot(clone_thread_like(0, LXP_SIGCHLD, 21 + i), 0);
	assert_int_equal(parent->group->child_count, 0);
	assert_false(parent->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(wait_nohang(parent, -1, 0), -LXP_ECHILD);
	exit_slot(clone_thread_like(0, 33, 300), 0);
	assert_int_equal(wait_nohang(parent, -1, LXP_WCLONE), 300);
	int m = clone_thread_like(0, 0, 301);
	g_lxp_rt.slots[m].proc.group->parent_execd = 1;
	exit_slot(m, 0);
	assert_int_equal(wait_nohang(parent, -1, LXP_WALL), -LXP_ECHILD);
}

/* Its blocked wait4 sleeps until the last child exits, then fails with ECHILD. */
static void test_ignored_sigchld_wait_ends_in_echild(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	int a = clone_thread_like(0, LXP_SIGCHLD, 21);
	int b = clone_thread_like(0, LXP_SIGCHLD, 22);
	int status = -1;
	set_child_wait(parent, -1, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	exit_slot(a, 1);
	assert_int_equal(parent->wait.kind, LXP_WAIT_CHILD);
	exit_slot(b, 2);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	assert_int_equal(status, -1);
}

/* SA_NOCLDWAIT with a handler also leaves no zombie, but SIGCHLD is still sent. */
static void test_nocldwait_leaves_no_zombie_but_signals(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = 0x1001;
	parent->sighand->nocldwait = 1;
	exit_slot(clone_thread_like(0, LXP_SIGCHLD, 21), 0);
	assert_int_equal(parent->group->child_count, 0);
	assert_true(parent->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(wait_nohang(parent, -1, 0), -LXP_ECHILD);
	assert_int_equal(lxp_pending_take(parent), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 21);
}

/* Explicit SIG_IGN auto-reaps the vfork child without notification. */
static void test_ignored_sigchld_reaps_vfork_child_before_exec(void **state)
{
	(void)state;
	make_vfork_pair(0);
	g_lxp_rt.slots[0].proc.sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	exit_vfork_child_127();
	assert_int_equal(g_lxp_rt.slots[0].proc.pending_sigs, 0);
	assert_int_equal(g_mock.resume_r0, 2);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 0);
}

/* Under SIG_IGN a stop is still reported, and a blocked wait4 ends in ECHILD once no
 * child its own pid and options select is left, even with a clone child alive. */
static void test_ignored_sigchld_keeps_stops_and_wait_filters(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	int a = clone_thread_like(0, LXP_SIGCHLD, 21);
	int b = clone_thread_like(0, LXP_SIGCHLD, 22);
	(void)clone_thread_like(0, 0, 23);
	lxp_notify_parent_stopped(parent->group->tgid, 22, 0, LXP_SIGTSTP, 0, 0);
	assert_int_equal(wait_nohang(parent, -1, LXP_WUNTRACED), 22);
	int status = -1;
	set_child_wait(parent, 21, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	exit_slot(a, 1);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	set_child_wait(parent, -1, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	exit_slot(b, 2);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
}

/* Park @p slot in a timer wait, as a sleeping thread. */
static lxp_proc_t *park_sleeping(int slot)
{
	lxp_proc_t *proc = &g_lxp_rt.slots[slot].proc;
	lxp_wait_t wait = {.kind = LXP_WAIT_TIMER, .data.timer.deadline_us = 1000};
	assert_int_equal(lxp_wait_begin(proc, &wait), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(slot), LXP_OK);
	return proc;
}

static void scan_signal(lxp_proc_t *proc, int sig)
{
	lxp_signal_latch(proc, sig);
	assert_true(lxp_scan_blocked(1).progress);
}

static void install_fdpic_handler(int slot, int sig, uint32_t entry)
{
	lxp_proc_t *proc = &g_lxp_rt.slots[slot].proc;
	uint32_t descriptors[] = {entry, entry + 0x100, 0x5678};
	memcpy(g_mock_regions[slot], descriptors, sizeof(descriptors));
	proc->mm->region_lo = (uintptr_t)g_mock_regions[slot];
	proc->mm->region_hi = proc->mm->region_lo + sizeof(g_mock_regions[slot]);
	proc->is_fdpic = 1;
	proc->sighand->handler[sig] = proc->mm->region_lo;
	proc->sighand->restorer = proc->mm->region_lo + 8;
}

static void test_clone_pending_handler(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = lxp_slot_proc(0);
	install_fdpic_handler(0, LXP_SIGWINCH, 0x1234);
	lxp_signal_latch(parent, LXP_SIGCHLD);
	lxp_signal_latch(parent, LXP_SIGTSTP);
	lxp_signal_latch(parent, LXP_SIGWINCH);
	int child = clone_thread_like(0, LXP_SIGCHLD, 21);
	assert_int_equal(g_mock.resume_calls, 2);
	assert_int_equal(g_mock.resume_order[0], 0);
	assert_int_equal(g_mock.resume_results[0], LXP_SIGWINCH);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 21);
	assert_int_equal(parent->pending_sigs, 0);
	assert_null(parent->guest_view);
	assert_int_equal(g_mock.resume_order[1], child);
	assert_int_equal(g_mock.resume_results[1], 0);
	assert_int_equal(g_lxp_sig_save[child].depth, 0);
}

static void test_fork_error_pending_handler(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = lxp_slot_proc(0);
	install_fdpic_handler(0, LXP_SIGUSR1, 0x1234);
	lxp_signal_latch(parent, LXP_SIGUSR1);
	parent->intent.kind = LXP_INTENT_FORK;
	g_lxp_lifecycle_failpoint = LXP_FAIL_FORK_REGION_ACQUIRED;
	int pid = 21;
	lxp_handle_fork(0, &pid);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_ENOMEM);
}

static void test_nocldwait_pending_handler(void **state)
{
	(void)state;
	int status = -1;
	park_parent_on_child(&status);
	lxp_proc_t *parent = lxp_slot_proc(0);
	install_fdpic_handler(0, LXP_SIGCHLD, 0x1234);
	parent->sighand->nocldwait = 1;
	lxp_slot_proc(1)->group->uid.real = 0xfedcba98u;
	exit_slot_127(1);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCHLD);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_ECHILD);
	assert_int_equal(lxp_signal_sources(parent)->taken.status, 127);
	assert_int_equal(lxp_signal_sources(parent)->taken.uid, 0xfedcba98u);
	assert_int_equal(parent->pending_sigs, 0);
	assert_int_equal(status, -1);
}

static void test_silent_wait_pending_handler(void **state)
{
	(void)state;
	int status = -1;
	park_parent_on_child(&status);
	lxp_proc_t *parent = lxp_slot_proc(0);
	parent->wait.data.child.options = LXP_WUNTRACED;
	parent->sighand->nocldstop = 1;
	install_fdpic_handler(0, LXP_SIGUSR1, 0x1234);
	lxp_signal_latch(parent, LXP_SIGUSR1);
	lxp_notify_parent_stopped(1, 2, 0, LXP_SIGSTOP, 0, 0);
	assert_int_equal(status, lxp_encode_wstopped(LXP_SIGSTOP));
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 2);
	assert_int_equal(parent->pending_sigs, 0);
}

static void check_direct_wait_handler(int options, int expected, int child_sig)
{
	int *status = (int *)(g_mock_regions[0] + 16);
	lxp_proc_t *child = park_parent_on_child(status);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->wait.data.child.options = options;
	parent->sig_blocked = lxp_sig_bit(LXP_SIGUSR1);
	parent->sighand->restart = lxp_sig_bit(LXP_SIGCHLD);
	install_fdpic_handler(0, LXP_SIGCHLD, 0x1234);
	g_lxp_rt.slots[0].resume.pc = 0x2000;
	g_mock.coord_map_region = -1;
	if (options == LXP_WCONTINUED) {
		install_fdpic_handler(1, child_sig, 0x3456);
		if (child_sig == LXP_SIGCONT)
			child->sighand->handler[LXP_SIGUSR1] = child->mm->region_lo;
		lxp_signal_latch(child, LXP_SIGUSR1);
		assert_int_equal(lxp_coordinator_park_slot(1), LXP_OK);
		child->stopped = 1;
		child->stop_kind = LXP_STOP_READY;
		child->stop_r0 = 42;
		scan_signal(child, LXP_SIGCONT);
		assert_false(child->continued);
		assert_int_equal(g_mock.resume_calls, 2);
		assert_int_equal(g_mock.resume_results[1], child_sig);
		assert_int_equal(child->pending_sigs,
				 child_sig == LXP_SIGCONT ? lxp_sig_bit(LXP_SIGUSR1) : 0);
		assert_int_equal(g_lxp_rt.slots[1].resume.r4_11[5], 0x3556);
		assert_int_equal(g_lxp_rt.slots[1].resume.pc, 0x3457);
		assert_int_equal(g_lxp_sig_save[1].frame[0].r0, 42);
		assert_int_equal(g_mock.coord_map_region, 1);
		assert_null(child->guest_view);
	} else {
		if (options == LXP_WUNTRACED)
			lxp_notify_parent_stopped(1, 2, 0, LXP_SIGSTOP, 0, 0);
		else
			lxp_reap_to_parent(1, 2, 1, 0, 7 << 8, LXP_SIGCHLD, 0, 0);
		assert_int_equal(g_mock.resume_calls, 1);
	}
	assert_int_equal(*status, expected);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(parent->group->child_count, 0);
	assert_int_equal(parent->group->live_children, options != 0);
	assert_int_equal(g_mock.resume_order[0], 0);
	assert_int_equal(g_mock.resume_results[0], LXP_SIGCHLD);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235);
	assert_int_equal(g_lxp_rt.slots[0].resume.r4_11[5], 0x1334);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal(parent->pending_sigs, 0);
	assert_null(parent->guest_view);
	struct lxp_frame frame = {0};
	lxp_sig_restore(&frame, parent);
	assert_int_equal(frame.r[0], 2);
	assert_int_equal(frame.r[15], 0x2000);
	assert_int_equal(parent->sig_blocked, lxp_sig_bit(LXP_SIGUSR1));
}

static void test_wait_handler_on_exit(void **state)
{
	(void)state;
	check_direct_wait_handler(0, 7 << 8, 0);
}

static void test_wait_handler_on_stop(void **state)
{
	(void)state;
	check_direct_wait_handler(LXP_WUNTRACED, lxp_encode_wstopped(LXP_SIGSTOP), 0);
}

static void test_wait_handler_on_continue(void **state)
{
	(void)state;
	check_direct_wait_handler(LXP_WCONTINUED, 0xffff, LXP_SIGCONT);
}

static void test_wait_handler_on_default_continue(void **state)
{
	(void)state;
	check_direct_wait_handler(LXP_WCONTINUED, 0xffff, LXP_SIGUSR1);
}

static void test_wait_suppressed_job_notification(void **state)
{
	(void)state;
	int status = -1;
	lxp_proc_t *child = park_parent_on_child(&status);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = 0x1235;
	parent->sighand->nocldstop = 1;
	parent->wait.data.child.options = LXP_WUNTRACED;
	lxp_notify_parent_stopped(1, 2, 0, LXP_SIGSTOP, 0, 0);
	assert_int_equal(g_mock.resume_r0, 2);
	assert_int_equal(status, lxp_encode_wstopped(LXP_SIGSTOP));
	assert_int_equal(parent->pending_sigs, 0);

	parent->sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	parent->sighand->nocldstop = 0;
	parent->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	set_child_wait(parent, -1, LXP_WCONTINUED, &status);
	lxp_notify_parent_continued(child);
	assert_int_equal(g_mock.resume_r0, 2);
	assert_int_equal(status, 0xffff);
	assert_int_equal(parent->pending_sigs, 0);
}

static void test_wait_clone_notification(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sig_blocked = lxp_sig_bit(LXP_SIGUSR1);
	parent->group->live_children = 2;
	const int signals[] = {0, LXP_SIGUSR1};
	for (int i = 0; i < 2; i++) {
		set_child_wait(parent, -1, LXP_WCLONE, NULL);
		lxp_reap_to_parent(1, 7 + i, 1, 0, 0, signals[i], 0, 1);
		assert_int_equal(g_mock.resume_r0, 7 + i);
		assert_int_equal(parent->pending_sigs, lxp_sig_bit(signals[i]));
	}
	parent->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(parent), LXP_SIGUSR1);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 8);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, 1);
}

static void kill_slot(int slot)
{
	scan_signal(&g_lxp_rt.slots[slot].proc, LXP_SIGKILL);
	lxp_primary_slot_clear(slot);
	(void)lxp_handle_exit(slot);
}

/* LinuxThreads' manager never waits with WUNTRACED. A thread stopped and continued any
 * number of times must leave it free to clone and to collect the thread's exit. */
static void test_continued_thread_leaves_manager_budget(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int m = clone_thread_like(0, 0, 20);
	lxp_proc_t *manager = &g_lxp_rt.slots[m].proc;
	int t = clone_thread_like(m, 33, 21);
	lxp_proc_t *thread = park_sleeping(t);

	for (int i = 0; i <= LXP_MAX_CHILD; i++) {
		scan_signal(thread, LXP_SIGSTOP);
		assert_true(thread->stopped);
		scan_signal(thread, LXP_SIGCONT);
		assert_false(thread->stopped);
	}
	assert_int_equal(manager->group->child_count, 0);
	(void)clone_thread_like(m, 33, 22);
	kill_slot(t);
	assert_int_equal(wait_nohang(manager, -1, LXP_WCLONE), 21);
}

/* A job-control parent collects each stop once. A stop it did not collect before the
 * child continued or died is gone, as on Linux; other children's records stay. */
static void test_stop_report_follows_child_state(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *shell = &g_lxp_rt.slots[0].proc;
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *job = park_sleeping(j);
	int o = clone_thread_like(0, LXP_SIGCHLD, 22);
	lxp_proc_t *other = park_sleeping(o);

	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 21);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 0);
	scan_signal(job, LXP_SIGCONT);

	scan_signal(other, LXP_SIGSTOP);
	scan_signal(job, LXP_SIGSTOP);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 22);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 0);

	scan_signal(job, LXP_SIGSTOP);
	kill_slot(o); /* its exit queues behind the stop, which the continue drops */
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(shell->group->child_status[0], LXP_SIGKILL);
	assert_int_equal(wait_nohang(shell, -1, 0), 22);

	scan_signal(job, LXP_SIGSTOP);
	kill_slot(j);
	assert_int_equal(wait_nohang(shell, 21, LXP_WUNTRACED), 21); /* its exit only */
	assert_int_equal(wait_nohang(shell, 21, LXP_WUNTRACED), -LXP_ECHILD);
}

/* A shell in slot 0 with a sleeping job, pid 21. */
static lxp_proc_t *shell_with_job(lxp_proc_t **job)
{
	make_clone_parent(0, 0);
	*job = park_sleeping(clone_thread_like(0, LXP_SIGCHLD, 21));
	return &g_lxp_rt.slots[0].proc;
}

static long wait_id(lxp_proc_t *p, int type, int id, long out, int options)
{
	return lxp_syscall(p, LXP_NR_waitid, type, id, out, options, 0, 0);
}

static void check_child_info(long out, int code, int pid, int status, uint32_t uid)
{
	const uint32_t expected[] = {pid ? LXP_SIGCHLD : 0, 0, code, pid, uid, status};
	assert_memory_equal((void *)out, expected, sizeof(expected));
	assert_int_equal(((uint8_t *)out)[24], 0xab);
}

static void test_waitid_queued(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	long out = (long)p->mm->region_lo + 1;
	memset((void *)out, 0xab, 128);
	int child = clone_thread_like(0, LXP_SIGCHLD, 21);
	assert_int_equal(wait_id(p, LXP_P_PGID, 1, out, LXP_WEXITED | LXP_WNOHANG), 0);
	check_child_info(out, 0, 0, 0, 0);
	p->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	lxp_slot_proc(child)->group->uid = (struct lxp_ids){0xabcdef01u, 42, 43};
	exit_slot(child, 253);
	assert_int_equal(wait_id(p, LXP_P_PID, 0, out, LXP_WEXITED), -LXP_EINVAL);
	assert_int_equal(wait_id(p, LXP_P_PGID, -1, out, LXP_WEXITED), -LXP_EINVAL);
	assert_int_equal(wait_id(p, 3, 21, out, LXP_WEXITED), -LXP_EINVAL);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WNOHANG), -LXP_EINVAL);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WEXITED | 0x10000), -LXP_EINVAL);
	assert_int_equal(lxp_syscall(p, LXP_NR_waitid, LXP_P_ALL, 0, out, LXP_WEXITED, out, 0),
			 -LXP_EINVAL);
	long short_buf = (long)p->mm->region_hi - 127;
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, short_buf, LXP_WEXITED), -LXP_EFAULT);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WSTOPPED), -LXP_ECHILD);
	assert_int_equal(wait_id(p, LXP_P_PID, 22, out, LXP_WEXITED), -LXP_ECHILD);
	child = clone_thread_like(0, LXP_SIGCHLD, 24);
	lxp_slot_proc(child)->group->uid.real = 702;
	exit_slot(child, 7);
	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WEXITED | LXP_WNOWAIT), 0);
	check_child_info(out, 1, 21, 253, 0xabcdef01u);
	assert_int_equal(wait_id(p, LXP_P_PGID, 1, out, LXP_WEXITED), 0);
	check_child_info(out, 1, 21, 253, 0xabcdef01u);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WEXITED), 0);
	check_child_info(out, 1, 24, 7, 702);
	p->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(p), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(p)->taken.uid, 0xabcdef01u);
	assert_int_equal(wait_nohang(p, -1, 0), -LXP_ECHILD);
	lxp_reap_to_parent(1, 22, 1, 703, LXP_SIGKILL, 0, 0, 1);
	assert_int_equal(wait_id(p, LXP_P_ALL, -1, out, LXP_WEXITED), -LXP_ECHILD);
	assert_int_equal(wait_id(p, LXP_P_ALL, -1, out, (int)(LXP_WEXITED | LXP_WCLONE)), 0);
	check_child_info(out, 2, 22, LXP_SIGKILL, 703);
	lxp_reap_to_parent(1, 23, 1, 0, 0, LXP_SIGCHLD, 0, 0);
	assert_int_equal(wait_id(p, LXP_P_PID, 23, 0, LXP_WEXITED), 0);
	assert_int_equal(p->group->child_count, 0);
}

static void test_waitid_parked(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *p = shell_with_job(&job);
	long out = (long)p->mm->region_lo + 16;
	memset((void *)out, 0xab, 128);
	p->sighand->nocldstop = 1;
	assert_int_equal(wait_id(p, LXP_P_PGID, 0, out, LXP_WSTOPPED), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	p->group->pgid = 2;
	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(g_mock.resume_r0, 0);
	check_child_info(out, 5, 21, LXP_SIGSTOP, 0);
	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WCONTINUED), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(g_mock.resume_r0, 0);
	check_child_info(out, 6, 21, LXP_SIGCONT, 0);
	assert_false(job->continued);
	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WSTOPPED), 0);
	check_child_info(out, 5, 21, LXP_SIGSTOP, 0);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WCONTINUED), 0);
	check_child_info(out, 6, 21, LXP_SIGCONT, 0);
	assert_false(job->continued);

	install_fdpic_handler(0, LXP_SIGUSR1, 0x3456);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WEXITED), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(p, LXP_SIGUSR1);
	struct lxp_frame frame = {0};
	lxp_sig_restore(&frame, p);
	assert_int_equal((int32_t)frame.r[0], -LXP_EINTR);
	check_child_info(out, 6, 21, LXP_SIGCONT, 0);

	install_fdpic_handler(0, LXP_SIGCHLD, 0x1234);
	assert_int_equal(wait_id(p, LXP_P_ALL, -1, out, LXP_WEXITED), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_reap_to_parent(1, 21, 1, 0, 7 << 8, LXP_SIGCHLD, 0, 0);
	check_child_info(out, 1, 21, 7, 0);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.status, 7);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCHLD);
	lxp_sig_restore(&frame, p);
	assert_int_equal(frame.r[0], 0);
}

static void check_peek(lxp_proc_t *p, long out, int options, int code, int value, uint32_t uid)
{
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	check_child_info(out, code, 21, value, uid);
	for (int i = 0; i < 2; i++) {
		memset((void *)out, 0xab, 128);
		assert_int_equal(
			wait_id(p, LXP_P_PID, 21, out, options | LXP_WNOWAIT | LXP_WNOHANG), 0);
		check_child_info(out, code, 21, value, uid);
		assert_int_equal(p->group->child_count, options != LXP_WCONTINUED);
		assert_int_equal(p->group->live_children, options != LXP_WEXITED);
		assert_int_equal(p->pending_sigs, 0);
	}
}

static void test_waitid_peek(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *p = shell_with_job(&job);
	long out = (long)p->mm->region_lo + 16;
	memset((void *)out, 0xab, 128);
	int *status = (int *)(out + 128);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WNOWAIT), -LXP_EINVAL);
	assert_int_equal(wait_nohang(p, -1, LXP_WNOWAIT), -LXP_EINVAL);
	p->sighand->nocldstop = 1;
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, out, LXP_WSTOPPED | 0x01000000), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	job->group->uid.real = 701;
	scan_signal(job, LXP_SIGSTOP);
	job->group->uid.real = 702;
	assert_int_equal(g_mock.resume_r0, 0);
	check_peek(p, out, LXP_WSTOPPED, 5, LXP_SIGSTOP, 701);
	assert_int_equal(lxp_syscall(p, LXP_NR_wait4, 21, (long)status, LXP_WUNTRACED, 0, 0, 0),
			 21);
	assert_int_equal(*status, (LXP_SIGSTOP << 8) | 0x7f);
	assert_int_equal(wait_nohang(p, 21, LXP_WUNTRACED), 0);

	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WCONTINUED | LXP_WNOWAIT), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(job, LXP_SIGCONT);
	job->group->uid.real = 703;
	assert_int_equal(g_mock.resume_r0, 0);
	check_peek(p, out, LXP_WCONTINUED, 6, LXP_SIGCONT, 702);
	assert_true(job->continued);
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, 0, LXP_WCONTINUED), 0);
	assert_false(job->continued);
	assert_int_equal(wait_nohang(p, 21, LXP_WCONTINUED), 0);

	install_fdpic_handler(0, LXP_SIGCHLD, 0x1234);
	assert_int_equal(wait_id(p, LXP_P_PID, 21, out, LXP_WEXITED | LXP_WNOWAIT), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	exit_slot(lxp_slot_of(job), 37);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 21);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, 1);
	assert_int_equal(lxp_signal_sources(p)->taken.status, 37);
	assert_int_equal(lxp_signal_sources(p)->taken.uid, 703);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCHLD);
	struct lxp_frame frame = {0};
	lxp_sig_restore(&frame, p);
	assert_int_equal(frame.r[0], 0);
	check_peek(p, out, LXP_WEXITED, 1, 37, 703);
	assert_int_equal(lxp_syscall(p, LXP_NR_wait4, 21, (long)status, 0, 0, 0, 0), 21);
	assert_int_equal(*status, 37 << 8);
	assert_int_equal(wait_nohang(p, 21, 0), -LXP_ECHILD);
}

static void test_waitid_group_peek(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int slots[4] = {0};
	for (int i = 1; i < 4; i++)
		slots[i] = clone_thread_like(0, LXP_CLONE_THREAD, 10 + i);
	int child = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	long out = (long)parent->mm->region_lo;
	memset((void *)out, 0xab, 256);
	for (int i = 0; i < 4; i++) {
		lxp_proc_t *p = &g_lxp_rt.slots[slots[i]].proc;
		p->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
		if (i == 0 || i == 3)
			assert_int_equal(lxp_syscall(p, LXP_NR_wait4, 21, 0, 0, 0, 0, 0), 0);
		else
			assert_int_equal(wait_id(p, LXP_P_ALL, 0, out + (i - 1) * 128,
						 LXP_WEXITED | LXP_WNOWAIT),
					 0);
		assert_int_equal(lxp_coordinator_park_slot(slots[i]), LXP_OK);
	}
	g_mock.resume_calls = 0;
	lxp_slot_proc(child)->group->uid.real = 701;
	exit_slot(child, 42);
	assert_int_equal(g_mock.resume_calls, 4);
	assert_int_equal(g_mock.resume_results[0], 0);
	assert_int_equal(g_mock.resume_results[1], 0);
	assert_int_equal(g_mock.resume_order[2], 0);
	assert_int_equal(g_mock.resume_results[2], 21);
	assert_int_equal(g_mock.resume_results[3], -LXP_ECHILD);
	check_child_info(out, 1, 21, 42, 701);
	check_child_info(out + 128, 1, 21, 42, 701);
	int signals = 0;
	for (int i = 0; i < 4; i++)
		signals +=
			!!(g_lxp_rt.slots[slots[i]].proc.pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(signals, 1);
	assert_int_equal(parent->group->child_count, 0);
	assert_int_equal(wait_nohang(parent, 21, 0), -LXP_ECHILD);
}

static void test_waitid_unselected_exit(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int child = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	assert_int_equal(wait_id(p, LXP_P_ALL, 0, 0, LXP_WSTOPPED | LXP_WCONTINUED), 0);
	assert_int_equal(p->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	exit_slot(child, 42);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	assert_int_equal(wait_nohang(p, -1, 0), 21);
}

static void test_wait_group_selection(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	int *status = (int *)parent->mm->region_lo;
	*status = -1;
	assert_int_equal(parent->group->pgid, 1);
	int child = clone_thread_like(0, LXP_SIGCHLD, 21);
	assert_int_equal(lxp_child_setpgid(parent, 21, 21), 0);
	assert_int_equal(lxp_syscall(parent, LXP_NR_wait4, 0, (long)status, LXP_WNOHANG, 0, 0, 0),
			 -LXP_ECHILD);
	assert_int_equal(wait_nohang(parent, -22, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(parent, -21, 0), 0);
	exit_slot(child, 9);
	exit_slot(clone_thread_like(0, LXP_SIGCHLD, 22), 2);
	exit_slot(clone_thread_like(0, 0, 23), 3);
	assert_int_equal(wait_nohang(parent, INT32_MIN, 4), -LXP_EINVAL);
	assert_int_equal(wait_nohang(parent, INT32_MIN, 0), -LXP_ESRCH);
	assert_int_equal(wait_nohang(parent, 0, 0), 22);
	assert_int_equal(wait_nohang(parent, -21, LXP_WCLONE), -LXP_ECHILD);
	assert_int_equal(*status, -1);
	assert_int_equal(lxp_syscall(parent, LXP_NR_wait4, -21, (long)status, 0, 0, 0, 0), 21);
	assert_int_equal(*status, 9 << 8);
	assert_int_equal(wait_nohang(parent, 0, LXP_WCLONE), 23);
}

static void test_parked_wait_keeps_group(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int thread = clone_thread_like(0, LXP_CLONE_THREAD, 11);
	int match = clone_thread_like(0, LXP_SIGCHLD, 21);
	int other = clone_thread_like(0, LXP_SIGCHLD, 22);
	(void)clone_thread_like(0, LXP_SIGCHLD, 23);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *peer = &g_lxp_rt.slots[thread].proc;
	int *status = (int *)parent->mm->region_lo;
	*status = -1;
	assert_int_equal(lxp_child_setpgid(parent, 22, 22), 0);
	assert_int_equal(lxp_child_setpgid(parent, 23, 22), 0);
	assert_int_equal(lxp_syscall(parent, LXP_NR_wait4, 0, (long)status, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	assert_int_equal(lxp_syscall(peer, LXP_NR_wait4, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_coordinator_park_slot(thread), LXP_OK);
	peer->group->pgid = 22;
	exit_slot(other, 2);
	assert_int_equal(parent->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(*status, -1);
	exit_slot(match, 1);
	assert_int_equal(*status, 1 << 8);
	assert_int_equal(peer->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_sidx, thread);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	assert_int_equal(wait_nohang(peer, 0, 0), 22);
}

static void test_wait_job_group(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	lxp_proc_t *other = park_sleeping(clone_thread_like(0, LXP_SIGCHLD, 22));
	int *status = (int *)shell->mm->region_lo;
	assert_int_equal(lxp_child_setpgid(shell, 22, 22), 0);
	assert_int_equal(lxp_syscall(shell, LXP_NR_wait4, 0, (long)status, LXP_WUNTRACED, 0, 0, 0),
			 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(other, LXP_SIGSTOP);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(g_mock.resume_r0, 21);
	assert_int_equal(*status, lxp_encode_wstopped(LXP_SIGSTOP));
	assert_int_equal(lxp_child_setpgid(shell, 22, 23), 0);
	assert_int_equal(wait_nohang(shell, -22, LXP_WUNTRACED), -LXP_ECHILD);
	assert_int_equal(wait_nohang(shell, -23, LXP_WUNTRACED), 22);
	assert_int_equal(
		lxp_syscall(shell, LXP_NR_wait4, -23, (long)status, LXP_WCONTINUED, 0, 0, 0), 0);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
	scan_signal(other, LXP_SIGCONT);
	assert_int_equal(g_mock.resume_r0, 22);
	assert_int_equal(*status, 0xffff);
	assert_int_equal(wait_nohang(shell, -23, LXP_WCONTINUED), 0);
	assert_int_equal(wait_nohang(shell, 0, LXP_WCONTINUED), 21);
}

/* SIGCHLD announces a continue and wait4(WCONTINUED) reports it once, as 0xffff, to a
 * call whose pid and options select the child. Continues nobody collects cost no child
 * record or fork budget. */
static void test_wait_reports_continue_once(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	for (int i = 0; i <= LXP_MAX_CHILD; i++) {
		job->group->uid.real = 701;
		scan_signal(job, LXP_SIGSTOP);
		assert_int_equal(lxp_pending_take(shell), LXP_SIGCHLD);
		assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, 5);
		assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.status, LXP_SIGSTOP);
		assert_int_equal(lxp_signal_sources(shell)->taken.uid, 701);
		job->group->uid.real = 702;
		scan_signal(job, LXP_SIGCONT);
		assert_true(shell->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
		assert_int_equal(lxp_pending_take(shell), LXP_SIGCHLD);
		assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, 6);
		assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.status, LXP_SIGCONT);
		assert_int_equal(lxp_signal_sources(shell)->taken.uid, 702);
	}
	assert_int_equal(shell->group->child_count, 0);
	assert_true(lxp_fork_capacity_available(shell));
	assert_int_equal(wait_nohang(shell, 22, LXP_WCONTINUED), -LXP_ECHILD);
	assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED | LXP_WCLONE), -LXP_ECHILD);
	job->group->adopted = 1;
	assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED), -LXP_ECHILD);
	job->group->adopted = 0;
	int *status = (int *)(uintptr_t)shell->mm->region_lo;
	assert_int_equal(lxp_syscall(shell, LXP_NR_wait4, -1, (long)(uintptr_t)status,
				     LXP_WNOHANG | LXP_WUNTRACED | LXP_WCONTINUED, 0, 0, 0),
			 21);
	assert_int_equal(*status, 0xffff);
	assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED), 0);
}

/* A continue completes a parked wait4 only when it passed WCONTINUED, and a clone
 * child's only with __WCLONE; killing a stopped child is no continue. */
static void test_continue_wakes_only_wcontinued_wait(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	lxp_proc_t *clone = park_sleeping(clone_thread_like(0, 0, 22));
	int status = -1;
	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 21);
	set_child_wait(shell, -1, LXP_WUNTRACED, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(status, -1);
	scan_signal(job, LXP_SIGSTOP);
	assert_int_equal(status, lxp_encode_wstopped(LXP_SIGSTOP));

	set_child_wait(shell, -1, LXP_WCONTINUED, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(clone, LXP_SIGSTOP);
	scan_signal(clone, LXP_SIGCONT);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(shell->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, 21);
	assert_int_equal(status, 0xffff);
	assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED), 0);

	scan_signal(job, LXP_SIGSTOP);
	set_child_wait(shell, -1, LXP_WCONTINUED, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	scan_signal(job, LXP_SIGKILL);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
}

/* SIGCHLD ignored, or SA_NOCLDSTOP, silences a child's stop and continue; wait4 still
 * reports both, and SA_NOCLDSTOP keeps the exit's SIGCHLD. */
static void test_nocldstop_silences_stop_and_continue(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *shell = &g_lxp_rt.slots[0].proc;
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *job = park_sleeping(j);
	uint32_t *act = (uint32_t *)(uintptr_t)shell->mm->region_lo;
	const uint32_t handler[] = {LXP_SIG_IGN, 0x1001};
	const uint32_t flags[] = {0, LXP_SA_NOCLDSTOP};
	for (int i = 0; i < 2; i++) {
		act[0] = handler[i];
		act[1] = flags[i];
		act[2] = act[3] = act[4] = 0;
		assert_int_equal(lxp_syscall(shell, LXP_NR_rt_sigaction, LXP_SIGCHLD,
					     (long)(uintptr_t)act, 0, 8, 0, 0),
				 0);
		shell->pending_sigs = 0;
		scan_signal(job, LXP_SIGSTOP);
		assert_int_equal(shell->pending_sigs, 0);
		assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED), 21);
		scan_signal(job, LXP_SIGCONT);
		assert_int_equal(shell->pending_sigs, 0);
		assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED), 21);
	}
	kill_slot(j);
	assert_true(shell->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
}

/* Stop @p slot's running task at a syscall boundary through the primary stop event. */
static void stop_at_boundary(int slot)
{
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	lxp_signal_latch(&g_lxp_rt.slots[slot].proc, LXP_SIGSTOP);
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(slot), &frame), LXP_OK);
	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	assert_int_equal(claimed.slot, slot);
	assert_int_equal(claimed.type, LXP_EV_STOP);
	int next_pid = 99;
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, &next_pid);
}

static void install_action(lxp_proc_t *proc, int sig, uint32_t handler)
{
	uint32_t *act = (uint32_t *)(uintptr_t)proc->mm->region_lo;
	act[0] = handler;
	act[1] = act[3] = act[4] = 0;
	act[2] = 0x2001;
	assert_int_equal(
		lxp_syscall(proc, LXP_NR_rt_sigaction, sig, (long)(uintptr_t)act, 0, 8, 0, 0), 0);
}

static void test_stopped_term_waits_for_continue(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	install_action(job, LXP_SIGCONT, 0x1001);
	scan_signal(job, LXP_SIGSTOP);
	int status = -1;
	set_child_wait(shell, 21, LXP_WCONTINUED, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	g_mock.resume_calls = 0;
	lxp_signal_latch(job, LXP_SIGTERM);
	for (int i = 0; i < 2; i++) {
		struct lxp_blocked_scan scan = lxp_scan_blocked(1);
		assert_true(scan.any_busy);
		assert_false(scan.progress);
		assert_true(job->stopped);
		assert_true(job->pending_sigs & lxp_sig_bit(LXP_SIGTERM));
		assert_int_equal(job->intent.kind, LXP_INTENT_NONE);
		assert_int_equal(job->wait.kind, LXP_WAIT_TIMER);
		assert_int_equal(shell->group->child_count, 1);
		assert_int_equal(shell->group->child_kind[0], LXP_CHILD_STOPPED);
		assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
		assert_int_equal(g_mock.resume_calls, 0);
	}

	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, 21);
	assert_int_equal(status, 0xffff);
	assert_int_equal(shell->group->child_count, 0);
	assert_false(job->stopped);
	assert_false(job->continued);
	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	assert_int_equal(claimed.slot, 1);
	assert_int_equal(claimed.type, LXP_EV_EXIT);
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, NULL);
	assert_int_equal(shell->group->child_count, 1);
	assert_int_equal(shell->group->child_status[0], LXP_SIGTERM);
}

static void test_stopped_kill_precedes_int_and_continue(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *job = &g_lxp_rt.slots[j].proc;
	stop_at_boundary(j);
	g_mock.resume_calls = 0;
	lxp_signal_latch(job, LXP_SIGINT);
	lxp_signal_latch(job, LXP_SIGKILL);
	scan_signal(job, LXP_SIGCONT);
	assert_int_equal(job->exit_signal, LXP_SIGKILL);
	assert_false(job->continued);
	assert_int_equal(g_mock.resume_calls, 0);
}

static void test_stopped_term_on_retained_continue(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *job = &g_lxp_rt.slots[j].proc;
	stop_at_boundary(j);
	job->sig_blocked = lxp_sig_bit(LXP_SIGTERM);
	lxp_signal_latch(job, LXP_SIGTERM);
	scan_signal(job, LXP_SIGCONT);
	assert_false(job->stopped);
	assert_true(job->pending_sigs & lxp_sig_bit(LXP_SIGTERM));

	stop_at_boundary(j);
	g_mock.resume_calls = 0;
	job->sig_blocked = 0;
	lxp_signal_latch(job, LXP_SIGCONT);
	lxp_signal_discard(job, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_true(job->continued);
	assert_int_equal(job->exit_signal, LXP_SIGTERM);
	assert_int_equal(g_mock.resume_calls, 0);
}

static void test_ignore_pending_in_thread_group(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *caller = &g_lxp_rt.slots[clone_thread_like(0, LXP_CLONE_THREAD, 11)].proc;
	lxp_proc_t *other = &g_lxp_rt.slots[clone_thread_like(0, 0, 20)].proc;
	assert_ptr_equal(other->sighand, caller->sighand);
	install_action(caller, LXP_SIGWINCH, 0x1001);
	uint64_t keep = lxp_sig_bit(64);
	uint64_t pending = keep | lxp_sig_bit(LXP_SIGWINCH);
	leader->sig_blocked = lxp_sig_bit(LXP_SIGWINCH);
	leader->pending_sigs = caller->pending_sigs = other->pending_sigs = pending;
	install_action(caller, LXP_SIGWINCH, LXP_SIG_DFL);
	assert_int_equal(leader->pending_sigs, keep);
	assert_int_equal(caller->pending_sigs, keep);
	assert_int_equal(other->pending_sigs, pending);
	lxp_signal_latch(leader, LXP_SIGWINCH);
	assert_int_equal(lxp_syscall(caller, LXP_NR_rt_sigaction, LXP_SIGWINCH, 0,
				     (long)caller->mm->region_lo, 8, 0, 0),
			 0);
	assert_int_equal(leader->pending_sigs, pending);
	install_action(caller, LXP_SIGWINCH, LXP_SIG_DFL);
	assert_int_equal(leader->pending_sigs, keep);
}

static void test_discarded_cont_resumes_without_handler(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *caller = &g_lxp_rt.slots[0].proc;
	int t = clone_thread_like(0, LXP_CLONE_THREAD, 11);
	lxp_proc_t *peer = &g_lxp_rt.slots[t].proc;
	stop_at_boundary(t);
	g_mock.resume_calls = 0;
	install_action(caller, LXP_SIGCONT, LXP_SIG_IGN);
	(void)lxp_scan_blocked(1);
	assert_true(peer->stopped);
	lxp_signal_latch(peer, LXP_SIGCONT);
	install_action(caller, LXP_SIGCONT, LXP_SIG_DFL);
	install_action(caller, LXP_SIGCONT, 0x1001);
	assert_true(lxp_scan_blocked(1).progress);
	assert_false(peer->stopped);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, peer->pid);
	assert_int_equal(peer->pending_sigs, 0);

	stop_at_boundary(t);
	lxp_signal_latch(peer, LXP_SIGCONT);
	install_action(caller, LXP_SIGCONT, LXP_SIG_IGN);
	lxp_signal_latch(peer, LXP_SIGSTOP);
	(void)lxp_scan_blocked(1);
	assert_true(peer->stopped);
	install_action(caller, LXP_SIGCONT, 0x1001);
	scan_signal(peer, LXP_SIGCONT);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCONT);
}

/* A new stop replaces a continue the parent has not collected, on every path a stop
 * takes: in a parked wait (21), at a syscall boundary (22) and at a deferred
 * completion (23). */
static void test_new_stop_drops_uncollected_continue(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	int r = clone_thread_like(0, LXP_SIGCHLD, 22);
	int d = clone_thread_like(0, LXP_SIGCHLD, 23);
	lxp_proc_t *deferred = &g_lxp_rt.slots[d].proc;

	scan_signal(job, LXP_SIGSTOP);
	scan_signal(job, LXP_SIGCONT);
	scan_signal(job, LXP_SIGSTOP);
	stop_at_boundary(r);
	scan_signal(&g_lxp_rt.slots[r].proc, LXP_SIGCONT);
	stop_at_boundary(r);
	assert_int_equal(lxp_coordinator_park_slot(d), LXP_OK);
	lxp_deliver_signal_parked(d, deferred, LXP_SIGSTOP, 0, 0);
	scan_signal(deferred, LXP_SIGCONT);
	assert_int_equal(lxp_coordinator_park_slot(d), LXP_OK);
	lxp_deliver_signal_parked(d, deferred, LXP_SIGSTOP, 0, 0);

	assert_int_equal(wait_nohang(shell, -1, LXP_WCONTINUED), 0);
	for (int pid = 21; pid <= 23; pid++)
		assert_int_equal(wait_nohang(shell, pid, LXP_WUNTRACED | LXP_WCONTINUED), pid);
	assert_int_equal(wait_nohang(shell, -1, LXP_WUNTRACED | LXP_WCONTINUED), 0);
}

/* A stopped task killed by another path than a fatal signal, here a corruption kill,
 * leaves its exit and not its stop, even when that exit fills the parent's queue. */
static void corrupt_kill(int slot)
{
	lxp_guest_view_failure(slot, -LXP_EFAULT);
	lxp_primary_slot_clear(slot);
	(void)lxp_handle_exit(slot);
}

static void test_corruption_kill_drops_stop_report(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_thread_group_t *group = g_lxp_rt.slots[0].proc.group;
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	scan_signal(park_sleeping(j), LXP_SIGSTOP);
	corrupt_kill(j);
	assert_int_equal(group->child_count, 1);
	assert_int_equal(group->child_kind[0], LXP_CHILD_EXITED);
}

static void test_full_queue_keeps_exit_of_stopped_child(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_thread_group_t *group = g_lxp_rt.slots[0].proc.group;
	int last = 0;
	for (int i = 0; i < LXP_MAX_CHILD; i++) {
		last = clone_thread_like(0, LXP_SIGCHLD, 21 + i);
		if (i < LXP_MAX_CHILD - 1)
			exit_slot(last, i);
	}
	scan_signal(park_sleeping(last), LXP_SIGSTOP);
	corrupt_kill(last);
	assert_int_equal(group->child_count, LXP_MAX_CHILD);
	assert_int_equal(group->child_pid[LXP_MAX_CHILD - 1], 21 + LXP_MAX_CHILD - 1);
	assert_int_equal(group->child_kind[LXP_MAX_CHILD - 1], LXP_CHILD_EXITED);
}

/* Two stops in one group compete with another group's reserved exit record. */
static lxp_proc_t *fill_child_queue(int exit_first)
{
	make_clone_parent(0, 0);
	for (int i = 0; i < LXP_MAX_CHILD - 2; i++)
		exit_slot(clone_thread_like(0, LXP_SIGCHLD, 100 + i), i);
	int leader = clone_thread_like(0, LXP_SIGCHLD, 21);
	int other = clone_thread_like(0, LXP_SIGCHLD, 23);
	int peer = clone_thread_like(leader, LXP_CLONE_THREAD, 22);
	lxp_slot_proc(leader)->group->uid.real = 701;
	scan_signal(park_sleeping(leader), LXP_SIGSTOP);
	if (exit_first)
		exit_slot(other, 7);
	lxp_proc_t *thread = park_sleeping(peer);
	thread->group->uid.real = 702;
	scan_signal(thread, LXP_SIGSTOP);
	thread->group->uid.real = 703;
	if (!exit_first)
		exit_slot(other, 7);
	return thread;
}

static void check_full_child_queue(int exit_first)
{
	(void)fill_child_queue(exit_first);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	long out = (long)p->mm->region_lo + 16;
	assert_int_equal(p->group->live_children, 1);
	assert_int_equal(lxp_syscall(p, LXP_NR_wait4, 23, out, LXP_WNOHANG, 0, 0, 0), 23);
	assert_int_equal(*(int *)out, 7 << 8);
	assert_int_equal(wait_nohang(p, 23, 0), -LXP_ECHILD);
	memset((void *)out, 0xab, 128);
	for (int i = 0; i < 2; i++) {
		assert_int_equal(wait_id(p, LXP_P_PID, 22, out,
					 LXP_WSTOPPED | LXP_WNOWAIT | LXP_WNOHANG),
				 0);
		check_child_info(out, 5, 22, LXP_SIGSTOP, 702);
	}
	for (int i = 0; i < LXP_MAX_CHILD - 2; i++)
		assert_int_equal(wait_nohang(p, -1, LXP_WUNTRACED), 100 + i);
	assert_int_equal(wait_nohang(p, -1, LXP_WUNTRACED), 21);
	assert_int_equal(wait_nohang(p, -1, LXP_WUNTRACED), 22);
	assert_int_equal(wait_nohang(p, -1, LXP_WUNTRACED), 0);
}

static void test_exit_after_thread_stops(void **state)
{
	(void)state;
	check_full_child_queue(0);
}

static void test_thread_stop_after_exit(void **state)
{
	(void)state;
	check_full_child_queue(1);
}

static void test_resume_clears_overflow_stop(void **state)
{
	(void)state;
	lxp_proc_t *peer = fill_child_queue(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	assert_int_equal(wait_nohang(p, 22, LXP_WUNTRACED | LXP_WCLONE), -LXP_ECHILD);
	assert_int_equal(lxp_syscall(p, LXP_NR_setpgid, 21, 43, 0, 0, 0, 0), 0);
	assert_int_equal(wait_nohang(p, 21, LXP_WUNTRACED), 21);
	long out = (long)p->mm->region_lo + 16;
	memset((void *)out, 0xab, 128);
	assert_int_equal(wait_id(p, LXP_P_PGID, 43, out, LXP_WSTOPPED | LXP_WNOWAIT | LXP_WNOHANG),
			 0);
	check_child_info(out, 5, 22, LXP_SIGSTOP, 702);
	scan_signal(peer, LXP_SIGCONT);
	assert_int_equal(wait_nohang(p, 22, LXP_WUNTRACED), -LXP_ECHILD);
	assert_int_equal(wait_nohang(p, 22, LXP_WCONTINUED), 22);
}

/* A failed host abort leaves the task alive and stopped: its stop stays until the
 * retried exit commits. */
static void test_failed_abort_keeps_stop_report(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_thread_group_t *group = g_lxp_rt.slots[0].proc.group;
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	scan_signal(park_sleeping(j), LXP_SIGSTOP);
	g_mock.abort_failures = 1;
	g_mock.abort_fail_slot = j;
	corrupt_kill(j);
	assert_int_equal(group->child_count, 1);
	assert_int_equal(group->child_kind[0], LXP_CHILD_STOPPED);
	lxp_primary_slot_clear(j);
	(void)lxp_handle_exit(j);
	assert_int_equal(group->child_count, 1);
	assert_int_equal(group->child_kind[0], LXP_CHILD_EXITED);
}

/* A second scan before the exit runs must not announce a stop. */
static void test_stop_after_kill_leaves_only_exit(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_proc_t *shell = &g_lxp_rt.slots[0].proc;
	int j = clone_thread_like(0, LXP_SIGCHLD, 21);
	lxp_proc_t *job = park_sleeping(j);
	scan_signal(job, LXP_SIGKILL);
	lxp_signal_latch(job, LXP_SIGSTOP);
	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_int_equal(shell->group->child_count, 0);
	assert_false(shell->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_false(job->stopped);
	assert_false(scan.progress);

	lxp_primary_slot_clear(j);
	(void)lxp_handle_exit(j);
	assert_int_equal(shell->group->child_count, 1);
	assert_int_equal(shell->group->child_kind[0], LXP_CHILD_EXITED);
	assert_int_equal(shell->group->child_status[0], LXP_SIGKILL);
}

static void test_stop_after_kill_keeps_parent_waiting(void **state)
{
	(void)state;
	lxp_proc_t *job;
	lxp_proc_t *shell = shell_with_job(&job);
	assert_ptr_equal(job, &g_lxp_rt.slots[1].proc);
	int status = -1;
	set_child_wait(shell, 21, LXP_WUNTRACED, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(job, LXP_SIGSTOP);
	scan_signal(job, LXP_SIGKILL);
	assert_int_equal(job->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(job->exit_signal, LXP_SIGKILL);
	assert_true(lxp_primary_slot_pending(1));

	(void)lxp_scan_blocked(1);
	assert_int_equal(status, -1);
	assert_int_equal(shell->wait.kind, LXP_WAIT_CHILD);
	assert_false(job->stopped);

	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	assert_int_equal(claimed.slot, 1);
	assert_int_equal(claimed.type, LXP_EV_EXIT);
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, NULL);
	assert_int_equal(shell->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_r0, 21);
	assert_int_equal(status, LXP_SIGKILL);
	assert_int_equal(shell->group->child_count, 0);
}

/* A stopped CLONE_THREAD thread dies with its group: its stop goes with it. */
static void test_group_exit_drops_stopped_thread_report(void **state)
{
	(void)state;
	make_clone_parent(0, 0);
	lxp_thread_group_t *group = g_lxp_rt.slots[0].proc.group;
	int c = clone_thread_like(0, LXP_SIGCHLD, 21);
	int t = clone_thread_like(c, LXP_CLONE_THREAD, 22);
	scan_signal(park_sleeping(t), LXP_SIGSTOP);
	exit_slot(c, 3);
	lxp_primary_slot_clear(t);
	(void)lxp_handle_exit(t);
	assert_int_equal(group->child_count, 1);
	assert_int_equal(group->child_pid[0], 21);
	assert_int_equal(group->child_kind[0], LXP_CHILD_EXITED);
}

/* Init adopts a child whatever its exit signal and gets SIGCHLD for it. */
static void test_adopted_clone_child_raises_sigchld_in_init(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *init = &g_lxp_rt.slots[0].proc;
	make_clone_parent(1, 1);
	lxp_proc_t *main_thread = &g_lxp_rt.slots[1].proc;
	main_thread->group->ppid = 1;
	init->group->live_children = 1;
	int m = clone_thread_like(1, 0, 20);
	lxp_proc_t *manager = &g_lxp_rt.slots[m].proc;
	int main_pid = main_thread->pid;

	assert_int_equal(lxp_intent_exit(main_thread, 0), LXP_OK);
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
	assert_true(manager->group->adopted);
	assert_int_equal(wait_nohang(init, -1, LXP_WALL), main_pid);
	assert_int_equal(wait_nohang(init, -1, LXP_WALL), -LXP_ECHILD); /* not the orphan */

	init->pending_sigs = 0;
	manager->group->uid.real = 705;
	assert_int_equal(lxp_intent_exit(manager, 0), LXP_OK);
	lxp_primary_slot_clear(m);
	(void)lxp_handle_exit(m);
	assert_true(init->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(lxp_pending_take(init), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(init)->taken.pid, 20);
	assert_int_equal(lxp_signal_sources(init)->taken.uid, 705);
}

/* exec resets the exit signal to SIGCHLD, as Linux does; a failure after the commit
 * point notifies the parent with it. */
static void test_exec_resets_exit_signal(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc, *child = &g_lxp_rt.slots[1].proc;
	child->group->ppid = parent->group->tgid;
	child->group->exit_signal = 33;
	child->group->pgid = 23;
	child->group->uid.real = 0xfedcba98u;
	parent->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	parent->group->live_children = 1;
	assert_int_equal(lxp_syscall(parent, LXP_NR_wait4, -1, 0, LXP_WCLONE, 0, 0, 0), 0);
	assert_int_equal(parent->wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	uint8_t image[128];
	size_t image_size = build_coord_fdpic(image);

	assert_int_equal(lxp_coordinator_park_slot(1), LXP_OK);
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 1);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, image_size, 0), LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	g_lxp_lifecycle_failpoint = LXP_FAIL_EXEC_COMMITTED;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	assert_int_equal(tx.saved_group->exit_signal, LXP_SIGCHLD);
	assert_int_equal(parent->wait.kind, LXP_WAIT_CHILD);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);

	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, -LXP_ECHILD);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(parent->group->live_children, 0);
	assert_true(parent->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
	assert_false(parent->pending_sigs & lxp_sig_bit(33));
	parent->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(parent), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(parent)->taken.status, 127);
	assert_int_equal(lxp_signal_sources(parent)->taken.uid, 0xfedcba98u);
	assert_int_equal(parent->group->child_count, 1);
	assert_int_equal(parent->group->child_status[0], 127 << 8);
	assert_int_equal(wait_nohang(parent, -1, LXP_WCLONE), -LXP_ECHILD);
	assert_int_equal(wait_nohang(parent, -22, 0), -LXP_ECHILD);
	assert_int_equal(wait_nohang(parent, -23, 0), 2);
	assert_int_equal(wait_nohang(parent, -1, 0), -LXP_ECHILD);
}

/* exec keeps ignored signals ignored (SIGHUP for nohup, SIGCHLD too) and resets
 * caught ones to SIG_DFL without SA_RESTART or a restorer; the blocked mask and
 * pending signals survive. Linux does the same. */
static void test_exec_keeps_ignored_signals_and_pending_set(void **state)
{
	(void)state;
	const int sighup = 1;
	make_valid_running_slot(0, 0);
	lxp_proc_t *old = &g_lxp_rt.slots[0].proc;
	seed_identity(old);
	old->sighand->handler[sighup] = LXP_SIG_IGN;
	old->sighand->mask[sighup] = lxp_sig_bit(64);
	old->sighand->mask[LXP_SIGINT] = lxp_sig_bit(LXP_SIGUSR2);
	old->sighand->handler[LXP_SIGCHLD] = LXP_SIG_IGN;
	old->sighand->handler[LXP_SIGINT] = 0x1001;
	old->sighand->restorer = 0x2001;
	old->sighand->restart = lxp_sig_bit(sighup) | lxp_sig_bit(LXP_SIGINT);
	old->sig_blocked = lxp_sig_bit(LXP_SIGUSR1);
	old->pending_sigs = lxp_sig_bit(LXP_SIGUSR1);
	old->continued = 1;
	old->job_uid = 704;
	old->native_cpu_us = 100;
	old->mm->cpu_us = 300;
	uint8_t image[128];

	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	assert_int_equal(lxp_exec_txn_commit(&tx), LXP_OK);
	lxp_image_txn_init(&tx.image, 0, tx.region, tx.new_ref);
	tx.image_initialized = 1;
	assert_int_equal(lxp_proc_init(&tx.image.proc, &g_mock_arenas[0], 0), 0);
	tx.image.proc.mm->region = tx.region;
	tx.image.prepared = 1;
	tx.phase = EXEC_TXN_IMAGE_READY;
	lxp_exec_txn_adopt_old_resources(&tx);

	lxp_proc_t *proc = &tx.image.proc;
	check_identity(proc, 22, 55);
	assert_int_equal(proc->group->uid.saved, 22);
	assert_int_equal(proc->group->gid.saved, 55);
	assert_int_equal(lxp_syscall(proc, LXP_NR_setuid32, 33, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(proc->native_cpu_us, 0);
	assert_int_equal(proc->mm->cpu_us, 300);
	assert_int_equal(lxp_sig_handler_get(proc, sighup), LXP_SIG_IGN);
	assert_int_equal(proc->sighand->mask[sighup], 0);
	assert_int_equal(proc->sighand->mask[LXP_SIGINT], 0);
	assert_int_equal(lxp_sig_handler_get(proc, LXP_SIGCHLD), LXP_SIG_IGN);
	assert_int_equal(lxp_sig_handler_get(proc, LXP_SIGINT), LXP_SIG_DFL);
	assert_int_equal(lxp_sig_restorer_get(proc, LXP_SIGINT), 0);
	assert_int_equal(proc->sighand->restart, 0);
	assert_int_equal(proc->sig_blocked, lxp_sig_bit(LXP_SIGUSR1));
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGUSR1));
	assert_true(proc->continued);
	assert_int_equal(proc->job_uid, 704);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_LOAD);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* fork() and vfork() are clone(SIGCHLD). */
static void test_fork_and_vfork_request_sigchld(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	const long nrs[] = {LXP_NR_fork, LXP_NR_vfork};
	for (size_t i = 0; i < sizeof(nrs) / sizeof(nrs[0]); i++) {
		struct lxp_frame frame;
		memset(&frame, 0, sizeof(frame));
		frame.r[7] = (uint32_t)nrs[i];
		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
		assert_int_equal(proc->intent.kind, LXP_INTENT_FORK);
		assert_int_equal(proc->intent.data.fork.flags & 0xffu, LXP_SIGCHLD);
		assert_int_equal(lxp_intent_complete(proc, LXP_INTENT_FORK), 0);
	}
}

/* ---- lxp_reap_to_parent: parent not waiting → zombie queued + SIGCHLD ----------- */
static void test_reap_queues_zombie(void **state)
{
	(void)state;
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->live_children = 1;
	/* No CHILD wait: the parent is off in select()/poll(), not blocking in wait4. */

	lxp_reap_to_parent(1, 7, 1, 0, 3 << 8, LXP_SIGCHLD, 0, 0);

	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 1);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_pid[0], 7);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_status[0], 3 << 8);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children, 0);
	assert_true((g_lxp_rt.slots[0].proc.pending_sigs & lxp_sig_bit(LXP_SIGCHLD)) != 0);
}

/* Resolve the handler from the restored image and return from it to the child pid. */
static void check_vfork_notification(void (*end_child)(void), int nocldwait)
{
	uint32_t descriptors[] = {0x1234, 0xabcd, 0x5678};
	memcpy(g_mock_regions[0] + 16, descriptors, sizeof(descriptors));
	make_vfork_pair(0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->is_fdpic = 1;
	parent->sighand->handler[LXP_SIGCHLD] = (uintptr_t)g_mock_regions[0] + 16;
	parent->sighand->restorer = (uintptr_t)g_mock_regions[0] + 24;
	parent->sighand->nocldwait = nocldwait;
	memset(g_mock_regions[0] + 16, 0, sizeof(descriptors));
	g_mock.coord_map_region = -1;
	g_lxp_rt.slots[0].resume.pc = 0x2000;
	end_child();
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 0);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCHLD);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_null(parent->guest_view);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235);
	assert_int_equal(g_lxp_rt.slots[0].resume.r4_11[5], 0xabcd);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal(parent->pending_sigs, 0);
	struct lxp_frame frame = {0};
	lxp_sig_restore(&frame, parent);
	assert_int_equal(frame.r[0], 2);
	assert_int_equal(frame.r[15], 0x2000);
	assert_int_equal(parent->sig_blocked, 0);
	assert_int_equal(parent->group->live_children, 1);
	if (!nocldwait) {
		assert_int_equal(parent->group->child_status[0], 127 << 8);
		assert_int_equal(wait_nohang(parent, 2, 0), 2);
	}
	assert_int_equal(wait_nohang(parent, 2, 0), -LXP_ECHILD);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_vfork_exit_delivers_sigchld(void **state)
{
	(void)state;
	check_vfork_notification(exit_vfork_child_127, 0);
	reset_state(NULL);
	check_vfork_notification(exit_vfork_child_127, 1);
}

static void test_vfork_pending_handler(void **state)
{
	(void)state;
	make_vfork_pair(0);
	lxp_proc_t *parent = lxp_slot_proc(0);
	parent->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	parent->sighand->handler[LXP_SIGUSR1] = 0x1235;
	parent->sighand->restorer = 0x5679;
	lxp_signal_latch(parent, LXP_SIGUSR1);
	exit_vfork_child_127();
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 2);
	assert_int_equal(parent->pending_sigs, lxp_sig_bit(LXP_SIGCHLD));
}

static void test_vfork_exec_rejection_keeps_parent_suspended(void **state)
{
	(void)state;
	make_vfork_pair(0);
	assert_int_equal(lxp_coordinator_park_slot(1), LXP_OK);
	struct exec_txn tx;
	uint8_t image[128];
	reserve_vfork_exec(&tx, image);
	lxp_proc_t *child = lxp_slot_proc(1);
	child->sighand->handler[LXP_SIGUSR1] = 0x1235;
	child->sighand->restorer = 0x5679;
	lxp_signal_latch(child, LXP_SIGUSR1);
	lxp_exec_txn_abort(&tx, -LXP_ENOEXEC, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_sidx, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal((int32_t)g_lxp_sig_save[1].frame[0].r0, -LXP_ENOEXEC);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_int_equal(g_lxp_rt.slots[0].proc.pending_sigs, 0);
}

static void test_vfork_exit_does_not_resume_exiting_parent(void **state)
{
	(void)state;
	make_vfork_pair(0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->sighand->handler[LXP_SIGCHLD] = 0x1234;
	assert_int_equal(lxp_intent_exit(parent, 0), LXP_OK);
	exit_vfork_child_127();
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

static void retry_vfork_child_exec_abort(void)
{
	struct exec_txn tx;
	uint8_t image[128];
	reserve_vfork_exec(&tx, image);
	g_mock.abort_fail_slot = 1;
	g_mock.abort_failures = 2;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.pending_sigs, 0);
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
}

#define SNAPSHOT_BYTES (752u * LXP_SIGNAL_NEST_MAX)
#define SNAPSHOT_CHARGE (SNAPSHOT_BYTES + 16u)

static uint8_t *signal_pool(int region, size_t *size)
{
	static uint8_t pools[LXP_NREG][4 * SNAPSHOT_CHARGE] __attribute__((aligned(16)));
	if (size)
		*size = sizeof(pools[region]);
	return pools[region];
}

static lxp_proc_t *signal_parent(void)
{
	static lxp_os_ops_t ops;
	ops = g_mock_eng;
	ops.memory.dyn_pool = signal_pool;
	lxp_os_publish(&ops);
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = lxp_slot_proc(0);
	parent->mm->region_lo = (uintptr_t)g_mock_regions[0];
	parent->mm->region_hi = parent->mm->region_lo + sizeof(g_mock_regions[0]);
	parent->stack_lo = parent->mm->region_lo + 128;
	parent->mm->is_dynamic = 1;
	parent->mm->arena = lxp_region_arena(0);
	size_t size;
	uint8_t *pool = signal_pool(0, &size);
	assert_int_equal(lxp_arena_init(parent->mm->arena, pool, size), LXP_OK);
	g_mock.coord_map_region = -1;
	assert_int_equal(lxp_signal_reserve_snapshots(parent), LXP_OK);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_non_null(parent->sig_snapshots);
	assert_int_equal((uintptr_t)parent->sig_snapshots % 8, 0);
	return parent;
}

static lxp_proc_t *signal_clone(int parent, int slot, unsigned flags)
{
	struct fork_txn tx;
	lxp_proc_child_discard(lxp_slot_proc(slot));
	assert_int_equal(lxp_fork_txn_prepare(&tx, parent, slot, LXP_CLONE_VM | flags, slot + 1),
			 LXP_OK);
	assert_null(tx.child->sig_snapshots);
	assert_int_equal(lxp_fork_txn_count_child(&tx), LXP_OK);
	assert_int_equal(lxp_fork_txn_publish(&tx), LXP_OK);
	assert_int_equal(lxp_fork_txn_commit(&tx), LXP_OK);
	g_lxp_rt.slots[slot].host_state = SLOT_RUNNING;
	g_lxp_rt.slots[slot].runnable = 1;
	return tx.child;
}

static void test_signal_source_reuse(void **state)
{
	(void)state;
	lxp_proc_t *parent = signal_parent();
	lxp_signal_latch_from(parent, 64, (struct lxp_signal_source){.uid = 123});
	lxp_signal_latch_from(lxp_slot_proc(1), 64, (struct lxp_signal_source){.uid = 456});
	lxp_proc_t *child = signal_clone(0, 1, 0);
	assert_int_equal(child->pending_sigs, 0);
	lxp_signal_latch(child, 64);
	assert_int_equal(lxp_pending_take(child), 64);
	assert_int_equal(lxp_signal_sources(child)->taken.uid, 0);
	assert_int_equal(lxp_pending_take(parent), 64);
	assert_int_equal(lxp_signal_sources(parent)->taken.uid, 123);
}

static void test_signal_snapshot_peers(void **state)
{
	(void)state;
	lxp_proc_t *parent = signal_parent();
	lxp_arena_t *arena = parent->mm->arena;
	uint8_t *kept = parent->sig_snapshots;
	assert_false(lxp_arena_free_tracked(arena, kept, SNAPSHOT_BYTES));
	lxp_proc_t *a = signal_clone(0, 1, LXP_CLONE_SIGHAND);
	lxp_proc_t *b = signal_clone(0, 2, LXP_CLONE_SIGHAND);
	parent->sighand->siginfo = lxp_sig_bit(LXP_SIGINT); /* SIG_DFL */
	lxp_proc_t *other = signal_clone(0, 3, 0);
	assert_int_equal(lxp_arena_used(arena), SNAPSHOT_CHARGE);

	/* Leave room for just one peer, then retry with room for both. */
	void *filler = lxp_arena_alloc(arena, 2 * SNAPSHOT_CHARGE - 16u);
	assert_non_null(filler);
	assert_int_equal(lxp_signal_reserve_snapshots(a), -LXP_ENOMEM);
	assert_ptr_equal(parent->sig_snapshots, kept);
	assert_null(a->sig_snapshots);
	assert_null(b->sig_snapshots);
	assert_int_equal(lxp_arena_used(arena), 3 * SNAPSHOT_CHARGE);
	lxp_arena_free(arena, filler);
	assert_int_equal(lxp_signal_reserve_snapshots(a), LXP_OK);
	assert_non_null(a->sig_snapshots);
	assert_non_null(b->sig_snapshots);
	assert_ptr_not_equal(a->sig_snapshots, b->sig_snapshots);
	assert_ptr_not_equal(a->sig_snapshots, kept);
	assert_null(other->sig_snapshots);
	uint8_t *first = a->sig_snapshots;
	assert_int_equal(lxp_signal_reserve_snapshots(parent), LXP_OK);
	assert_ptr_equal(a->sig_snapshots, first);
	assert_int_equal(lxp_arena_used(arena), 3 * SNAPSHOT_CHARGE);
	g_mock.coord_map_region = -1;
	exit_slot_127(1);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_null(a->sig_snapshots);
	assert_int_equal(lxp_arena_used(arena), 2 * SNAPSHOT_CHARGE);
}

static void test_signal_snapshot_fork_abort(void **state)
{
	(void)state;
	lxp_proc_t *parent = signal_parent();
	parent->sighand->handler[LXP_SIGUSR1] = 0x301;
	parent->sighand->siginfo = lxp_sig_bit(LXP_SIGUSR1);
	parent->sighand->info_restorer = 0x401;
	struct fork_txn tx;
	lxp_proc_child_discard(lxp_slot_proc(1));
	assert_int_equal(lxp_fork_txn_prepare(&tx, 0, 1, LXP_CLONE_VM, 2), LXP_OK);
	g_lxp_lifecycle_failpoint = LXP_FAIL_FORK_PUBLISHED;
	g_mock.coord_map_region = -1;
	assert_int_equal(lxp_fork_txn_publish(&tx), -LXP_ENOMEM);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_non_null(tx.child->sig_snapshots);
	assert_int_equal(lxp_sig_restorer_get(tx.child, LXP_SIGUSR1), 0x401);
	assert_ptr_not_equal(parent->sig_snapshots, tx.child->sig_snapshots);
	g_mock.coord_map_region = -1;
	lxp_fork_txn_abort(&tx);
	assert_int_equal(g_mock.coord_map_region, 0);
	assert_null(tx.child->sig_snapshots);
	assert_int_equal(lxp_arena_used(parent->mm->arena), SNAPSHOT_CHARGE);
}

static void test_signal_snapshot_vfork(void **state)
{
	(void)state;
	for (int shared = 0; shared <= 1; shared++) {
		for (int exec = 0; exec <= 1; exec++) {
			reset_state(NULL);
			lxp_proc_t *parent = signal_parent();
			parent->sighand->handler[LXP_SIGUSR1] = 0x301;
			parent->sighand->siginfo = lxp_sig_bit(LXP_SIGUSR1);
			if (shared)
				assert_non_null(
					signal_clone(0, 2, LXP_CLONE_SIGHAND)->sig_snapshots);
			size_t used = lxp_arena_used(parent->mm->arena);
			parent->sig_snapshots[0] = 42;
			vfork_child(0, 1, 2);
			lxp_proc_t *child = lxp_slot_proc(1);
			assert_non_null(child->sig_snapshots);
			assert_int_equal(child->sighand->siginfo, parent->sighand->siginfo);
			assert_int_equal(lxp_arena_used(parent->mm->arena), used + SNAPSHOT_CHARGE);
			if (!shared)
				parent->sig_snapshots[0] = 0;
			if (exec)
				fail_vfork_child_exec();
			else
				exit_vfork_child_127();
			assert_null(child->sig_snapshots);
			assert_int_equal(parent->sig_snapshots[0], 42);
			assert_int_equal(lxp_arena_used(parent->mm->arena), used);
		}
	}
}

static void test_signal_snapshot_vfork_retry(void **state)
{
	(void)state;
	lxp_proc_t *parent = signal_parent();
	parent->sighand->handler[LXP_SIGUSR1] = 0x301;
	parent->sighand->siginfo = lxp_sig_bit(LXP_SIGUSR1);
	vfork_child(0, 1, 2);
	lxp_proc_t *child = lxp_slot_proc(1);
	uint8_t *kept = child->sig_snapshots;
	assert_non_null(kept);
	struct exec_txn tx;
	uint8_t image[128];
	assert_int_equal(lxp_coordinator_park_slot(1), LXP_OK);
	reserve_vfork_exec(&tx, image);
	lxp_exec_txn_abort(&tx, -LXP_ENOEXEC, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_ptr_equal(child->sig_snapshots, kept);

	lxp_proc_t *peer = signal_clone(1, 2, LXP_CLONE_SIGHAND);
	assert_non_null(peer->sig_snapshots);
	/* A descendant can borrow the same arena with a distinct logical mm. */
	vfork_child(2, 3, 4);
	assert_non_null(lxp_slot_proc(3)->sig_snapshots);
	reserve_vfork_exec(&tx, image);
	g_mock.abort_fail_slot = 1;
	g_mock.abort_failures = 2;
	assert_true(lxp_exec_txn_commit(&tx) < 0);
	assert_null(child->sig_snapshots);
	assert_null(peer->sig_snapshots);
	assert_null(lxp_slot_proc(3)->sig_snapshots);
	assert_non_null(parent->sig_snapshots);
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_ptr_equal(lxp_arena_alloc(parent->mm->arena, SNAPSHOT_BYTES), kept);
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
	exit_slot_127(3);
	/* The surviving peer must not write through its rewound reservation. */
	struct lxp_frame frame = {0};
	lxp_deliver_signal(&frame, peer, LXP_SIGUSR1, 0);
	assert_int_equal(peer->exit_signal, LXP_SIGSEGV);
	assert_int_equal(peer->exit_reason, LXP_EXIT_REASON_MEMORY_FAULT);
	lxp_primary_slot_clear(2);
	(void)lxp_handle_exit(2);
	assert_int_equal(lxp_arena_used(parent->mm->arena), 2 * SNAPSHOT_CHARGE);
}

static void test_vfork_committed_failure_delivers_sigchld(void **state)
{
	(void)state;
	check_vfork_notification(fail_vfork_child_exec, 0);
	reset_state(NULL);
	check_vfork_notification(retry_vfork_child_exec_abort, 0);
}

static void check_blocked_vfork_notification(void (*end_child)(void), int sig, int expected)
{
	make_vfork_pair(0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	g_lxp_rt.slots[1].proc.group->exit_signal = sig;
	parent->sig_blocked = lxp_sig_bit(expected);
	end_child();
	assert_int_equal(g_mock.resume_r0, 2);
	assert_int_equal(parent->pending_sigs, lxp_sig_bit(expected));
	assert_int_equal(wait_nohang(parent, 2, expected == LXP_SIGCHLD ? 0 : LXP_WCLONE), 2);
}

static void test_vfork_exit_keeps_clone_notification(void **state)
{
	(void)state;
	check_blocked_vfork_notification(exit_vfork_child_127, 0, 0);
	reset_state(NULL);
	check_blocked_vfork_notification(exit_vfork_child_127, LXP_SIGUSR1, LXP_SIGUSR1);
	reset_state(NULL);
	check_blocked_vfork_notification(exit_vfork_child_127, LXP_SIGCHLD, LXP_SIGCHLD);
}

static void test_vfork_committed_failure_resets_clone_notification(void **state)
{
	(void)state;
	check_blocked_vfork_notification(fail_vfork_child_exec, 0, LXP_SIGCHLD);
}

/* The zombie queue is bounded (LXP_MAX_CHILD): an overflow is dropped, not overrun. */
static void test_reap_zombie_queue_full(void **state)
{
	(void)state;
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->live_children = LXP_MAX_CHILD + 1;
	g_lxp_rt.slots[0].proc.group->child_count = LXP_MAX_CHILD; /* already full */

	lxp_reap_to_parent(1, 99, 1, 0, 0, LXP_SIGCHLD, 0, 0);

	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count,
			 LXP_MAX_CHILD); /* clamped, no overrun */
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children,
			 LXP_MAX_CHILD); /* still decremented */
}

/* An exit reported for a parent that no longer exists is a safe no-op. */
static void test_reap_unknown_parent(void **state)
{
	(void)state;
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;

	lxp_reap_to_parent(/*ppid*/ 42, 7, 1, 0, 0, LXP_SIGCHLD, 0, 0); /* no proc has pid 42 */

	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_mock.abort_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 0);
}

static void test_fork_capacity_accounts_live_and_zombie_children(void **state)
{
	(void)state;
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	assert_true(lxp_fork_capacity_available(p));
	p->group->child_count = LXP_MAX_CHILD - 1;
	assert_true(lxp_fork_capacity_available(p));
	p->group->live_children = 1;
	assert_false(lxp_fork_capacity_available(p));
	p->group->child_count = 0;
	p->group->live_children = LXP_MAX_CHILD;
	assert_false(lxp_fork_capacity_available(p));
	p->group->live_children = -1;
	assert_false(lxp_fork_capacity_available(p));
}

static void test_vfork_snapshot_publishes_cacheable_destination(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	p->mm->is_dynamic = 1;
	uintptr_t sp = (uintptr_t)g_mock_regions[0] + 192u;
	for (size_t i = 0; i < 128u; i++)
		g_mock_regions[0][i] = (uint8_t)(i ^ 0x5au);
	memset(&g_mock_regions[0][128], 0xee, 64u); /* unused stack reservation: not copied */
	for (size_t i = 192u; i < sizeof(g_mock_regions[0]); i++)
		g_mock_regions[0][i] = (uint8_t)(i ^ 0x3cu);
	for (size_t i = 0; i < sizeof(g_mock_dyn_pools[0]); i++)
		g_mock_dyn_pools[0][i] = (uint8_t)(i ^ 0xa5u);
	lxp_region_ref_t snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), sp);
	assert_int_equal(snapshot.index, 1);
	assert_memory_equal(g_mock_regions[1], g_mock_regions[0], 128u);
	assert_memory_equal(&g_mock_regions[1][192], &g_mock_regions[0][192], 64u);
	for (size_t i = 128u; i < 192u; i++)
		assert_int_equal(g_mock_regions[1][i], 0); /* inactive stack was not copied */
	assert_memory_equal(g_mock_dyn_pools[1], g_mock_dyn_pools[0], sizeof(g_mock_dyn_pools[0]));
	assert_int_equal(g_mock.cache_clean_calls, 6);
	assert_ptr_equal(g_mock.cache_clean_base[0], g_mock_regions[0]);
	assert_ptr_equal(g_mock.cache_clean_base[1], g_mock_regions[1]);
	assert_ptr_equal(g_mock.cache_clean_base[2], &g_mock_regions[0][192]);
	assert_ptr_equal(g_mock.cache_clean_base[3], &g_mock_regions[1][192]);
	assert_ptr_equal(g_mock.cache_clean_base[4], g_mock_dyn_pools[0]);
	assert_ptr_equal(g_mock.cache_clean_base[5], g_mock_dyn_pools[1]);
	assert_int_equal(g_mock.cache_clean_len[0], 128u);
	assert_int_equal(g_mock.cache_clean_len[1], 128u);
	assert_int_equal(g_mock.cache_clean_len[2], 64u);
	assert_int_equal(g_mock.cache_clean_len[3], 64u);
	assert_int_equal(g_mock.cache_clean_len[4], sizeof(g_mock_dyn_pools[0]));
	assert_int_equal(g_mock.cache_clean_len[5], sizeof(g_mock_dyn_pools[1]));
	assert_int_equal(g_mock.cache_invalidate_calls, 3);
	assert_ptr_equal(g_mock.cache_invalidate_base[0], g_mock_regions[1]);
	assert_ptr_equal(g_mock.cache_invalidate_base[1], &g_mock_regions[1][192]);
	assert_ptr_equal(g_mock.cache_invalidate_base[2], g_mock_dyn_pools[1]);
	assert_int_equal(g_mock.cache_invalidate_len[0], 128u);
	assert_int_equal(g_mock.cache_invalidate_len[1], 64u);
	assert_int_equal(g_mock.cache_invalidate_len[2], sizeof(g_mock_dyn_pools[1]));
}

static void test_vfork_restore_publishes_cacheable_parent(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	p->mm->is_dynamic = 1;
	uintptr_t sp = (uintptr_t)g_mock_regions[0] + 192u;
	for (size_t i = 0; i < 128u; i++)
		g_mock_regions[1][i] = (uint8_t)(i ^ 0x5au);
	for (size_t i = 192u; i < sizeof(g_mock_regions[1]); i++)
		g_mock_regions[1][i] = (uint8_t)(i ^ 0x3cu);
	for (size_t i = 0; i < sizeof(g_mock_dyn_pools[1]); i++)
		g_mock_dyn_pools[1][i] = (uint8_t)(i ^ 0xa5u);
	memset(g_mock_regions[0], 0xcc, 128u);
	memset(&g_mock_regions[0][192], 0xbb, 64u);
	memset(g_mock_dyn_pools[0], 0xdd, sizeof(g_mock_dyn_pools[0]));

	lxp_slot_ref_t child = lxp_slot_ref_at(1);
	lxp_region_ref_t snapshot = lxp_region_reserve(1, child);
	g_lxp_rt.slots[1].proc.alive = 1;
	g_lxp_rt.vfork_guard[1].parent = lxp_slot_ref_at(0);
	g_lxp_rt.vfork_guard[1].parent_region = p->mm->region;
	g_lxp_rt.vfork_guard[1].snapshot = snapshot;
	g_lxp_rt.vfork_guard[1].pool_len = sizeof(g_mock_dyn_pools[0]);
	assert_int_equal(lxp_vfork_restore(p, snapshot, child, sp), 0);

	assert_memory_equal(g_mock_regions[0], g_mock_regions[1], 128u);
	assert_memory_equal(&g_mock_regions[0][192], &g_mock_regions[1][192], 64u);
	assert_memory_equal(g_mock_dyn_pools[0], g_mock_dyn_pools[1], sizeof(g_mock_dyn_pools[0]));
	assert_int_equal(g_mock.cache_clean_calls, 3);
	assert_ptr_equal(g_mock.cache_clean_base[0], g_mock_regions[0]);
	assert_ptr_equal(g_mock.cache_clean_base[1], &g_mock_regions[0][192]);
	assert_ptr_equal(g_mock.cache_clean_base[2], g_mock_dyn_pools[0]);
	assert_int_equal(g_mock.cache_invalidate_calls, 6);
	assert_ptr_equal(g_mock.cache_invalidate_base[0], g_mock_regions[0]);
	assert_ptr_equal(g_mock.cache_invalidate_base[1], g_mock_regions[0]);
	assert_ptr_equal(g_mock.cache_invalidate_base[2], &g_mock_regions[0][192]);
	assert_ptr_equal(g_mock.cache_invalidate_base[3], &g_mock_regions[0][192]);
	assert_ptr_equal(g_mock.cache_invalidate_base[4], g_mock_dyn_pools[0]);
	assert_ptr_equal(g_mock.cache_invalidate_base[5], g_mock_dyn_pools[0]);
}

/* vfork saves and restores only the parent arena's blocks and headers. The
 * child's allocations past them land in the parent's free tail and vanish. */
static void test_vfork_copies_only_the_parent_arena_span(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	p->mm->is_dynamic = 1;
	uintptr_t sp = (uintptr_t)g_mock_regions[0] + 192u;
	lxp_arena_t *arena = &g_lxp_rt.arenas[0];
	assert_int_equal(lxp_arena_init(arena, g_mock_dyn_pools[0], sizeof(g_mock_dyn_pools[0])),
			 LXP_OK);
	uint8_t *hole = lxp_arena_alloc(arena, 16);
	uint8_t *kept = lxp_arena_alloc(arena, 32);
	assert_non_null(hole);
	assert_non_null(kept);
	lxp_arena_free(arena, hole); /* a free hole inside the span */
	memset(kept, 0x11, 32);
	size_t used = lxp_arena_used(arena);
	size_t span = (size_t)(kept + 32 - g_mock_dyn_pools[0]) + 16u; /* + trailing header */
	assert_true(span < sizeof(g_mock_dyn_pools[0]));
	memset(g_mock_dyn_pools[1], 0xee, sizeof(g_mock_dyn_pools[1]));

	lxp_slot_ref_t child = lxp_slot_ref_at(1);
	g_lxp_rt.slots[1].proc.alive = 1;
	lxp_region_ref_t snapshot = lxp_vfork_snapshot(p, child, sp);
	assert_int_equal(snapshot.index, 1);
	assert_memory_equal(g_mock_dyn_pools[1], g_mock_dyn_pools[0], span);
	for (size_t i = span; i < sizeof(g_mock_dyn_pools[1]); i++)
		assert_int_equal(g_mock_dyn_pools[1][i], 0xee);
	/* The whole pool is cleaned before its headers are walked, then the span is copied. */
	assert_int_equal(g_mock.cache_clean_calls, 7);
	assert_ptr_equal(g_mock.cache_clean_base[4], g_mock_dyn_pools[0]);
	assert_int_equal(g_mock.cache_clean_len[4], sizeof(g_mock_dyn_pools[0]));
	assert_ptr_equal(g_mock.cache_clean_base[5], g_mock_dyn_pools[0]);
	assert_int_equal(g_mock.cache_clean_len[5], span);

	/* The child fills the hole, splits the free tail and scribbles everywhere. */
	uint8_t *c1 = lxp_arena_alloc(arena, 16);
	uint8_t *c2 = lxp_arena_alloc(arena, 64);
	assert_ptr_equal(c1, hole);
	assert_non_null(c2);
	memset(c1, 0x22, 16);
	memset(kept, 0x33, 32);
	memset(c2, 0x44, 64);
	g_mock.cache_clean_calls = 0;
	assert_int_equal(lxp_vfork_restore(p, snapshot, child, sp), 0);

	assert_int_equal(g_mock.cache_clean_len[2], span);
	for (size_t i = 0; i < 32u; i++)
		assert_int_equal(kept[i], 0x11);
	assert_int_equal(c2[0], 0x44); /* past the span: left as the child wrote it */
	assert_int_equal(lxp_arena_used(arena), used);
	assert_ptr_equal(lxp_arena_alloc(arena, 16), hole);
	assert_ptr_equal(lxp_arena_alloc(arena, 64), c2);
}

/* The coordinator may write arena headers through a cacheable view that its walk does not
 * see. The pool is cleaned before the walk, so a stale trailing header cannot cut the span
 * short of live heap. */
static void test_vfork_cleans_the_pool_before_walking_it(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	p->mm->is_dynamic = 1;
	lxp_arena_t *arena = &g_lxp_rt.arenas[0];
	assert_int_equal(lxp_arena_init(arena, g_mock_dyn_pools[0], sizeof(g_mock_dyn_pools[0])),
			 LXP_OK);
	uint8_t *old = lxp_arena_alloc(arena, 32);
	static uint8_t stale[sizeof(g_mock_dyn_pools[0])], live[sizeof(g_mock_dyn_pools[0])];
	memcpy(stale, g_mock_dyn_pools[0], sizeof(stale)); /* [old][free tail] */
	uint8_t *kept = lxp_arena_alloc(arena, 32);
	lxp_arena_free(arena, old); /* same used count: the stale layout still validates */
	memset(kept, 0x11, 32);
	memcpy(live, g_mock_dyn_pools[0], sizeof(live));
	memcpy(g_mock_dyn_pools[0], stale, sizeof(stale));
	g_mock.dirty_dst = g_mock_dyn_pools[0];
	g_mock.dirty_src = live;
	g_mock.dirty_len = sizeof(live);

	lxp_region_ref_t snapshot =
		lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[0] + 192u);
	assert_int_equal(snapshot.index, 1);
	size_t span = (size_t)(kept + 32 - g_mock_dyn_pools[0]) + 16u;
	assert_int_equal(g_lxp_rt.vfork_guard[1].pool_len, span);
	assert_memory_equal(&g_mock_dyn_pools[1][kept - g_mock_dyn_pools[0]], kept, 32);
}

static void test_vfork_snapshot_refuses_no_spare_region(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	for (int r = 1; r < LXP_NREG; r++)
		(void)lxp_region_reserve(r, lxp_slot_ref_at(0));

	assert_int_equal(lxp_vfork_snapshot(p, lxp_slot_ref_at(1),
					    (uintptr_t)g_mock_regions[0] + 192u)
				 .index,
			 -1);
	assert_int_equal(g_mock.cache_clean_calls, 0);
	assert_int_equal(g_lxp_rt.vfork_guard[1].snapshot.index, -1);
}

static void test_vfork_restore_rejects_recycled_snapshot(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_deferred_slot_reassign(2);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	uintptr_t sp = (uintptr_t)g_mock_regions[0] + 192u;
	g_lxp_rt.slots[1].proc.alive = 1;
	lxp_slot_ref_t child = lxp_slot_ref_at(1);
	lxp_region_ref_t snapshot = lxp_vfork_snapshot(p, child, sp);
	assert_int_equal(snapshot.index, 1);
	memset(g_mock_regions[0], 0x5a, sizeof(g_mock_regions[0]));
	assert_int_equal(lxp_region_release_if_owned(snapshot, child), LXP_OK);
	(void)lxp_region_reserve(1, lxp_slot_ref_at(2)); /* same index, new reservation */

	assert_int_equal(lxp_vfork_restore(p, snapshot, child, sp), -1);
	for (size_t i = 0; i < sizeof(g_mock_regions[0]); i++)
		assert_int_equal(g_mock_regions[0][i], 0x5a);
}

static void test_vfork_restore_rejects_recycled_parent(void **state)
{
	(void)state;
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->mm->region = make_address_space_region(0, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[0] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	uintptr_t sp = (uintptr_t)g_mock_regions[0] + 192u;
	g_lxp_rt.slots[1].proc.alive = 1;
	lxp_slot_ref_t child = lxp_slot_ref_at(1);
	lxp_region_ref_t snapshot = lxp_vfork_snapshot(p, child, sp);
	assert_int_equal(snapshot.index, 1);
	memset(g_mock_regions[0], 0xa5, sizeof(g_mock_regions[0]));
	lxp_deferred_slot_reassign(0); /* same slot, different process incarnation */

	assert_int_equal(lxp_vfork_restore(p, snapshot, child, sp), -1);
	for (size_t i = 0; i < sizeof(g_mock_regions[0]); i++)
		assert_int_equal(g_mock_regions[0][i], 0xa5);
}

/* ---- lxp_region_free: references, leases, and liveness all gate reuse ----------- */
static void test_region_free(void **state)
{
	(void)state;
	/* All regions unreferenced and no live proc → every region is free. */
	assert_true(lxp_region_free(0));
	assert_true(lxp_region_free(1));

	/* A transaction-leased region is not free. */
	g_lxp_rt.regions[1].lease_owner = (lxp_slot_ref_t){.index = 3, .generation = 1};
	assert_false(lxp_region_free(1));
	g_lxp_rt.regions[1].lease_owner = lxp_slot_ref_none();

	/* Accounting says free, but a live proc still runs there: the
	 * anti-trample guard must fail closed. */
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.mm->region.index = 2;
	assert_false(lxp_region_free(2));

	/* A dead proc's stale region entry does not hold the region. */
	g_lxp_rt.slots[0].proc.alive = 0;
	assert_true(lxp_region_free(2));
}

static void test_shared_region_lives_until_last_task_reference(void **state)
{
	(void)state;
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *thread = &g_lxp_rt.slots[1].proc;

	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_region_ref_t region = lxp_region_reserve(2, lxp_slot_ref_at(0));
	assert_int_equal(region.index, 2);
	assert_int_equal(lxp_region_commit_address_space(region, lxp_slot_ref_at(0)), LXP_OK);
	leader->alive = 1;
	leader->mm->region = region;
	assert_int_equal(lxp_region_get(region), 0);
	lxp_proc_mm_put(thread);
	assert_int_equal(lxp_proc_mm_fork(thread, leader, LXP_CLONE_VM), 0);
	thread->alive = 1;
	assert_ptr_equal(thread->mm, leader->mm);
	g_lxp_rt.slots[0].host_state = SLOT_PARKED;
	g_lxp_rt.slots[1].host_state = SLOT_PARKED;
	lxp_diag_error_t error;
	assert_int_equal(lxp_validate_world(&error), LXP_OK);

	lxp_region_mm_put(leader);
	leader->alive = 0;
	g_lxp_rt.slots[0].host_state = SLOT_FREE;
	assert_int_equal(g_lxp_rt.regions[2].refs, 1);
	assert_int_equal(g_lxp_rt.regions[2].lease_owner.index, -1);
	assert_false(lxp_region_free(2));
	assert_int_equal(lxp_validate_world(&error), LXP_OK);

	lxp_region_mm_put(thread);
	thread->alive = 0;
	g_lxp_rt.slots[1].host_state = SLOT_FREE;
	assert_int_equal(g_lxp_rt.regions[2].refs, 0);
	assert_int_equal(g_lxp_rt.regions[2].lease_owner.index, -1);
	assert_true(lxp_region_free(2));
	assert_int_equal(lxp_validate_world(&error), LXP_OK);
}

static void test_thread_group_exit_marks_every_peer(void **state)
{
	(void)state;
	for (int s = 0; s < 3; s++) {
		g_lxp_rt.slots[s].proc.alive = 1;
		g_lxp_rt.slots[s].proc.pid = 10 + s;
		g_lxp_rt.slots[s].proc.group->tgid = s < 2 ? 10 : 12;
	}
	lxp_proc_group_put(&g_lxp_rt.slots[1].proc);
	assert_int_equal(lxp_proc_group_fork(&g_lxp_rt.slots[1].proc, &g_lxp_rt.slots[0].proc,
					     LXP_CLONE_THREAD, 11),
			 0);

	assert_int_equal(lxp_thread_group_live_count(g_lxp_rt.slots[0].proc.group), 2);
	lxp_thread_group_request_exit(1, 37);
	assert_int_equal(g_lxp_rt.slots[0].proc.intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(g_lxp_rt.slots[1].proc.intent.kind, LXP_INTENT_EXIT);
	assert_true(g_lxp_rt.slots[0].proc.intent.data.exit.group);
	assert_int_equal(g_lxp_rt.slots[0].proc.exit_status, 37);
	assert_int_equal(g_lxp_rt.slots[2].proc.intent.kind, LXP_INTENT_NONE);
}

/* Group exit and CLONE_VM must compose: the first reaped thread drops exactly
 * one address-space reference and the region remains unavailable until its
 * final peer commits exit. */
static void test_group_exit_releases_shared_address_space_last(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *thread = &g_lxp_rt.slots[1].proc;
	leader->pid = 10;
	leader->group->tgid = 10;
	thread->pid = 11;

	lxp_region_mm_put(thread);
	assert_int_equal(lxp_region_get(leader->mm->region), LXP_OK);
	assert_int_equal(lxp_proc_mm_fork(thread, leader, LXP_CLONE_VM), 0);
	lxp_proc_group_put(thread);
	assert_int_equal(lxp_proc_group_fork(thread, leader, LXP_CLONE_THREAD, 11), 0);
	assert_ptr_equal(thread->mm, leader->mm);
	assert_ptr_equal(thread->group, leader->group);
	assert_int_equal(g_lxp_rt.regions[0].refs, 2);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);

	assert_int_equal(lxp_intent_exit(thread, 1), LXP_OK);
	thread->exit_status = 37;
	lxp_primary_slot_clear(1);
	(void)lxp_handle_exit(1);
	assert_false(thread->alive);
	assert_true(leader->alive);
	assert_int_equal(leader->intent.kind, LXP_INTENT_EXIT);
	assert_true(leader->intent.data.exit.group);
	assert_int_equal(g_lxp_rt.regions[0].refs, 1);
	assert_false(lxp_region_free(0));
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);

	lxp_primary_slot_clear(0);
	(void)lxp_handle_exit(0);
	assert_false(leader->alive);
	assert_int_equal(g_lxp_rt.regions[0].refs, 0);
	assert_true(lxp_region_free(0));
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_exec_stops_only_thread_group_peers(void **state)
{
	(void)state;
	for (int s = 0; s < 3; s++) {
		g_lxp_rt.slots[s].proc.alive = 1;
		g_lxp_rt.slots[s].proc.pid = 10 + s;
		g_lxp_rt.slots[s].proc.group->tgid = s < 2 ? 10 : 12;
		g_lxp_rt.slots[s].runnable = 1;
		g_lxp_rt.slots[s].host_state = SLOT_RUNNING;
	}
	lxp_proc_group_put(&g_lxp_rt.slots[1].proc);
	assert_int_equal(lxp_proc_group_fork(&g_lxp_rt.slots[1].proc, &g_lxp_rt.slots[0].proc,
					     LXP_CLONE_THREAD, 11),
			 0);

	lxp_thread_group_stop_exec_peers(0, 127);
	assert_int_equal(g_mock.abort_calls, 1);
	assert_int_equal(g_lxp_rt.slots[1].proc.intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(g_lxp_rt.slots[1].proc.exit_status, 127);
	assert_int_equal(g_lxp_rt.slots[1].runnable, 0);
	assert_int_equal(g_lxp_rt.slots[0].proc.intent.kind, LXP_INTENT_NONE);
	assert_int_equal(g_lxp_rt.slots[2].proc.intent.kind, LXP_INTENT_NONE);
}

/* ---- device mappings: each process owns two independently tracked ranges --- */
static void test_device_map_index_tracks_both_ranges(void **state)
{
	(void)state;
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;

	assert_int_equal(lxp_device_map_index(p, 0x1000u, 0x100u), 0);
	p->mm->dev_map_lo[0] = 0x1000u;
	p->mm->dev_map_hi[0] = 0x1100u;
	assert_int_equal(lxp_device_map_index(p, 0x1000u, 0x200u), 0);

	assert_int_equal(lxp_device_map_index(p, 0x2000u, 0x100u), 1);
	p->mm->dev_map_lo[1] = 0x2000u;
	p->mm->dev_map_hi[1] = 0x2100u;
	assert_int_equal(lxp_device_map_index(p, 0x3000u, 0x100u), -LXP_ENOMEM);

	assert_int_equal(lxp_device_map_index(p, 0x3000u, 0), -LXP_EINVAL);
	assert_int_equal(lxp_device_map_index(p, UINTPTR_MAX - 7u, 8u), -LXP_EINVAL);
}

static void test_device_maps_follow_shared_address_space(void **state)
{
	(void)state;
	lxp_proc_t *leader = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *thread = &g_lxp_rt.slots[1].proc;
	leader->alive = 1;
	thread->alive = 1;
	lxp_proc_mm_put(thread);
	assert_int_equal(lxp_proc_mm_fork(thread, leader, LXP_CLONE_VM), 0);

	leader->mm->dev_map_lo[0] = 0x1000u;
	leader->mm->dev_map_hi[0] = 0x1100u;
	leader->mm->dev_map_attrs[0] = LXP_MAP_WT;

	/* A newly-created engine task reconstructs every inherited logical map. */
	assert_int_equal(lxp_coordinator_restore_mm_maps(1, thread->mm), 0);
	assert_int_equal(g_mock.map_calls, 2);
	assert_int_equal(g_mock.map_sidx[0], 1);
	assert_int_equal(g_mock.map_size[0], 0);
	assert_int_equal(g_mock.map_addr[1], 0x1000u);
	assert_int_equal(g_mock.map_size[1], 0x100u);
	assert_int_equal(g_mock.map_attrs[1], LXP_MAP_WT);

	/* A partial peer update rolls every task back to the committed mm. */
	g_mock.map_calls = 0;
	g_mock.map_fail_slot = 1;
	assert_int_equal(lxp_coordinator_map_mm_range(leader->mm, 0x2000u, 0x80u, LXP_MAP_NC),
			 -LXP_ENOMEM);
	assert_int_equal(g_mock.map_calls, 6);
	assert_int_equal(g_mock.map_sidx[0], 0);
	assert_int_equal(g_mock.map_sidx[1], 1);
	assert_int_equal(g_mock.map_size[2], 0);
	assert_int_equal(g_mock.map_addr[3], 0x1000u);
	assert_int_equal(g_mock.map_size[4], 0);
	assert_int_equal(g_mock.map_addr[5], 0x1000u);
	assert_int_equal(leader->mm->dev_map_lo[1], 0);

	/* Once every task accepts it, the caller can commit the logical range. */
	g_mock.map_calls = 0;
	assert_int_equal(
		lxp_coordinator_map_mm_range(leader->mm, 0x2000u, 0x80u, LXP_MAP_NC), 0);
	assert_int_equal(g_mock.map_calls, 2);
	assert_int_equal(g_mock.map_sidx[0], 0);
	assert_int_equal(g_mock.map_sidx[1], 1);
}

/*
 * A remote exec creates its EXEC intent in the coordinator only after the 9P
 * fetch completes. It has no SVC return path to publish that primary event.
 */
static void test_netfs_exec_completion_publishes_primary_event(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	p->intent.kind = LXP_INTENT_EXEC;
	struct lxp_blocked_scan scan = {0};

	assert_false(lxp_primary_slot_pending(0));
	lxp_blocked_complete_netfs_retry(0, p, 0, &scan);

	assert_true(scan.progress);
	assert_true(lxp_primary_slot_pending(0));
	assert_int_equal(lxp_claim_slot_event(0), LXP_EV_EXEC);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* exec's commit changes the slot incarnation. A deferred event captured before
 * that boundary must be rejected even if it becomes visible after commit. */
static void test_exec_commit_discards_older_deferred_request(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	struct lxp_frame frame;
	memset(&frame, 0, sizeof(frame));
	frame.r[7] = 999;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_READY);
	lxp_slot_ref_t stale_owner = g_lxp_rt.slots[0].deferred.owner;

	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	uint8_t image[128];
	struct exec_txn tx;
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	assert_int_equal(lxp_exec_txn_reserve(&tx), LXP_OK);
	assert_int_equal(lxp_exec_txn_commit(&tx), LXP_OK);
	assert_false(lxp_slot_ref_equal(stale_owner, lxp_slot_ref_at(0)));
	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);

	g_lxp_rt.slots[0].deferred.owner = stale_owner;
	lxp_deferred_state_store(0, DEFER_READY);
	int resumes = g_mock.resume_calls;
	int aborts = g_mock.abort_calls;
	lxp_execute_deferred(0);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	assert_int_equal(g_mock.resume_calls, resumes);
	assert_int_equal(g_mock.abort_calls, aborts);

	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* Regions 0-1 report 256-byte pools, regions 2-7 128-byte ones. */
static void mixed_pools(void)
{
	for (int r = 0; r < LXP_NREG; r++)
		g_mock.pool_size[r] = r < 2 ? 256u : 128u;
}

/* The region slot 0's exec reserves with soft RLIMIT_DATA @p soft, or the error. */
static int exec_region_for(uint64_t soft)
{
	g_lxp_rt.slots[0].proc.group->rlim_data[0] = soft;
	uint8_t image[128];
	struct exec_txn tx;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_exec_txn_init(&tx, 0);
	assert_int_equal(lxp_exec_txn_validate_image(&tx, image, build_coord_fdpic(image), 0),
			 LXP_OK);
	int rc = lxp_exec_txn_reserve(&tx);
	int region = rc == LXP_OK ? tx.region.index : rc;
	lxp_exec_txn_abort(&tx, -LXP_EIO, LXP_EXIT_REASON_EXEC_RESOURCE);
	return region;
}

/* exec takes the first free region of the smallest pool that holds the soft limit (the
 * largest pool when none does) and never falls back to another size. */
static void test_exec_reserves_a_region_of_the_limit_class(void **state)
{
	(void)state;
	mixed_pools();
	make_valid_running_slot(0, 2);
	assert_int_equal(exec_region_for(128), 3);
	assert_int_equal(exec_region_for(200), 0);
	assert_int_equal(exec_region_for(UINT64_MAX), 0);
	make_valid_running_slot(8, 0);
	make_valid_running_slot(9, 1);
	assert_int_equal(exec_region_for(256), -LXP_ENOMEM); /* small regions are free */
	assert_int_equal(exec_region_for(0), 3);
}

static void test_exec_refuses_a_full_small_class(void **state)
{
	(void)state;
	mixed_pools();
	make_valid_running_slot(0, 2);
	for (int s = 3; s < LXP_NREG; s++)
		make_valid_running_slot(s, s);
	assert_int_equal(exec_region_for(128), -LXP_ENOMEM); /* big regions are free */
	assert_int_equal(exec_region_for(256), 0);
}

static int g_no_slot_calls, g_no_slot_pid;
static const char *g_no_slot_comm;
static size_t g_no_slot_pool;

static void capture_no_slot(int pid, const char *comm, size_t pool)
{
	g_no_slot_calls++;
	g_no_slot_pid = pid;
	g_no_slot_comm = comm;
	g_no_slot_pool = pool;
}

static const lxp_run_config_t g_no_slot_cfg = {.launch.on_no_slot = capture_no_slot};

/* Only an exec that finds its class full is reported, with the class pool size. */
static void test_exec_reports_a_full_class(void **state)
{
	(void)state;
	mixed_pools();
	make_valid_running_slot(0, 2);
	make_valid_running_slot(8, 0);
	strcpy(g_lxp_rt.slots[0].proc.comm, "sh");
	g_lxp_rt.cfg = &g_no_slot_cfg;
	g_no_slot_calls = 0;
	assert_int_equal(exec_region_for(128), 3);
	assert_int_equal(g_no_slot_calls, 0);
	make_valid_running_slot(9, 1);
	g_lxp_rt.cfg = &(const lxp_run_config_t){0};
	assert_int_equal(exec_region_for(200), -LXP_ENOMEM); /* no hook: silent */
	g_lxp_rt.cfg = &g_no_slot_cfg;
	assert_int_equal(exec_region_for(200), -LXP_ENOMEM);
	assert_int_equal(g_no_slot_calls, 1);
	assert_int_equal(g_no_slot_pid, 1);
	assert_string_equal(g_no_slot_comm, "sh");
	assert_int_equal(g_no_slot_pool, 256);
	g_lxp_rt.cfg = NULL;
	assert_int_equal(exec_region_for(256), -LXP_ENOMEM);
	assert_int_equal(g_no_slot_calls, 1);
}

static void check_exec_name(int idx, const char *path, const char *arg0, const char *want)
{
	static uint8_t image[128];
	build_coord_fdpic(image);
	static const lxp_file_t rootfs[] = {
		{.path = "/bin/busybox", .data = image, .size = sizeof(image), .mode = 0100755},
		{.path = "/bin/other", .data = image, .size = sizeof(image), .mode = 0100755},
	};
	lxp_run_config_t cfg = {.rootfs = rootfs, .rootfs_count = 2};
	reset_state(NULL);
	g_lxp_rt.cfg = &cfg;
	make_clone_parent(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	lxp_proc_set_rootfs(p, rootfs, 2);
	lxp_proc_bind_exec_capture(p, &g_mock_exec_captures[0]);
	p->exec_file_idx = idx;
	char *mem = (char *)g_mock_regions[0];
	strcpy(mem, path);
	char **argv = (char **)(void *)(mem + 64);
	argv[0] = strcpy(mem + 32, arg0);
	argv[1] = NULL;
	assert_int_equal(lxp_syscall(p, LXP_NR_execve, (long)(uintptr_t)mem, (long)(uintptr_t)argv,
				     0, 0, 0, 0),
			 0);
	(void)lxp_handle_primary_event(0, LXP_EV_EXEC, NULL);
	assert_int_equal(g_mock.launch_calls, 1);
	assert_true(p->alive);
	assert_int_equal(p->exec_file_idx, idx);
	/* With no environment the sole argv string ends at the top of the guest stack. */
	assert_string_equal((const char *)p->mm->region_hi - strlen(arg0) - 1, arg0);
	assert_string_equal(p->comm, want);
	char buf[32];
	size_t n = strlen(want) + 1;
	assert_int_equal(lxp_proc_gen("/proc/1/cmdline", p, buf, sizeof(buf)), n);
	assert_memory_equal(buf, want, n);
	assert_int_equal(lxp_proc_gen("/proc/1/comm", p, buf, sizeof(buf)), n);
	assert_memory_equal(buf, want, n - 1);
	assert_int_equal(buf[n - 1], '\n');
}

static void test_busybox_reexec_name(void **state)
{
	(void)state;
	check_exec_name(1, "/proc/self/exe", "\xe8ttpd", "\xe8ttpd");
	check_exec_name(0, "/bin/busybox", "\xe8ttpd", "\xe8ttpd");
	check_exec_name(0, "/proc/self/exe", "httpd", "httpd");
	check_exec_name(0, "/proc/self/exe", "\xafusr/\xc3\xa9", "\xc3\xa9");
	check_exec_name(0, "/proc/self/exe", "\xe8ttpd", "httpd");
	check_exec_name(0, "/proc/self/exe", "\xadlong-applet-name", "long-applet-nam");
	check_exec_name(0, "/proc/self/exe", "\xadhttpd", "httpd");
	check_exec_name(0, "/proc/self/exe", "\xafhttpd", "httpd");
}

/* As on Linux, an exec refused before its commit leaves the caller's close-on-exec fds,
 * shared fd table and /proc/self/exe alone; a commit closes those fds in a private table. */
static void test_refused_exec_keeps_the_caller_intact(void **state)
{
	(void)state;
	static uint8_t image[128];
	build_coord_fdpic(image);
	static const lxp_file_t rootfs[] = {
		{.path = "/bin/sh", .data = image, .size = sizeof(image), .mode = 0100755},
		{.path = "/bin/big", .data = image, .size = sizeof(image), .mode = 0100755},
	};
	lxp_run_config_t cfg = {.rootfs = rootfs, .rootfs_count = 2};
	g_lxp_rt.cfg = &cfg;
	mixed_pools();
	make_clone_parent(0, 2);
	make_valid_running_slot(8, 0);
	make_valid_running_slot(9, 1); /* the 256-byte class is full */
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	lxp_proc_set_rootfs(p, rootfs, 2);
	memset(&g_mock_exec_captures[0], 0, sizeof(g_mock_exec_captures[0]));
	lxp_proc_bind_exec_capture(p, &g_mock_exec_captures[0]);
	p->exec_file_idx = 0;
	p->group->rlim_data[0] = 200;
	char *mem = (char *)g_mock_regions[2];
	strcpy(mem, "/bin/big");
	char **argv = (char **)(void *)(mem + 64);
	argv[0] = mem;
	argv[1] = NULL;
	long cfd = lxp_syscall(p, LXP_NR_eventfd2, 0, LXP_EFD_CLOEXEC, 0, 0, 0, 0);
	long nfd = lxp_syscall(p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
	assert_true(cfd >= 0 && nfd >= 0);
	lxp_proc_t *peer = &g_lxp_rt.slots[clone_thread_like(0, 0, 20)].proc;
	strcpy(p->comm, "sh");
	lxp_stats_reset();
	lxp_diag_refresh();

	assert_int_equal(lxp_syscall(p, LXP_NR_execve, (long)(uintptr_t)mem, (long)(uintptr_t)argv,
				     0, 0, 0, 0),
			 0);
	(void)lxp_handle_primary_event(0, LXP_EV_EXEC, NULL);
	assert_proc_comm(peer, "/proc/1/comm", "sh\n");
	assert_int_equal(g_mock.resume_r0, -LXP_ENOMEM);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
	assert_int_equal(p->exec_file_idx, 0);
	assert_ptr_equal(p->files, peer->files);

	/* A small limit finds a free region and the exec commits. */
	p->group->rlim_data[0] = 128;
	assert_int_equal(lxp_syscall(p, LXP_NR_execve, (long)(uintptr_t)mem, (long)(uintptr_t)argv,
				     0, 0, 0, 0),
			 0);
	(void)lxp_handle_primary_event(0, LXP_EV_EXEC, NULL);
	assert_proc_comm(peer, "/proc/1/comm", "big\n");
	p = &g_lxp_rt.slots[0].proc;
	assert_true(p->alive);
	assert_int_equal(p->exec_file_idx, 1);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(lxp_syscall(p, LXP_NR_fcntl64, nfd, LXP_F_GETFD, 0, 0, 0, 0), 0);
	/* The clone that shared the table keeps its own close-on-exec descriptor. */
	assert_int_equal(lxp_syscall(peer, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
}

/* With one pool size every limit takes the first free region, as before classes. */
static void test_exec_single_pool_size_takes_first_free_region(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	assert_int_equal(exec_region_for(0), 1);
	assert_int_equal(exec_region_for(10u * sizeof(g_mock_dyn_pools[0])), 1);
	assert_int_equal(exec_region_for(UINT64_MAX), 1);
}

static lxp_proc_t *vfork_parent_in(int region, uint64_t soft)
{
	lxp_deferred_slot_reassign(0);
	lxp_deferred_slot_reassign(1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->group->rlim_data[0] = soft;
	p->mm->region = make_address_space_region(region, 0);
	p->stack_lo = (uintptr_t)g_mock_regions[region] + 128u;
	p->mm->region_hi = (uintptr_t)g_mock_regions[region] + sizeof(g_mock_regions[region]);
	p->mm->is_dynamic = 1;
	assert_int_equal(lxp_arena_init(&g_lxp_rt.arenas[region], g_mock_dyn_pools[region],
					g_mock.pool_size[region]),
			 LXP_OK);
	g_lxp_rt.slots[1].proc.alive = 1;
	return p;
}

/* The vfork spare comes from the inherited limit's class and must hold the parent's pool:
 * a big-pool parent with a small limit is refused before anything is copied. */
static void test_vfork_spare_follows_the_limit_class(void **state)
{
	(void)state;
	mixed_pools();
	lxp_proc_t *p = vfork_parent_in(2, 128);
	lxp_region_ref_t snapshot =
		lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[2] + 192u);
	assert_int_equal(snapshot.index, 3);

	reset_state(NULL);
	mixed_pools();
	p = vfork_parent_in(0, 128);
	memset(g_mock_regions[2], 0xee, sizeof(g_mock_regions[2]));
	memset(g_mock_dyn_pools[2], 0xee, sizeof(g_mock_dyn_pools[2]));
	snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[0] + 192u);
	assert_int_equal(snapshot.index, -1);
	assert_int_equal(g_mock.cache_clean_calls, 0);
	assert_int_equal(g_lxp_rt.vfork_guard[1].snapshot.index, -1);
	for (int r = 1; r < LXP_NREG; r++)
		assert_true(lxp_region_free(r));
	for (size_t i = 0; i < sizeof(g_mock_dyn_pools[2]); i++)
		assert_true(g_mock_regions[2][i] == 0xee && g_mock_dyn_pools[2][i] == 0xee);

	/* A full class is reported; a spare too small for the pool is not. */
	reset_state(NULL);
	mixed_pools();
	p = vfork_parent_in(2, 200);
	make_valid_running_slot(8, 0);
	make_valid_running_slot(9, 1);
	p->pid = 7;
	strcpy(p->comm, "sh");
	g_lxp_rt.cfg = &g_no_slot_cfg;
	g_no_slot_calls = 0;
	snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[2] + 192u);
	assert_int_equal(snapshot.index, -1);
	assert_int_equal(g_no_slot_calls, 1);
	assert_int_equal(g_no_slot_pid, 7);
	assert_string_equal(g_no_slot_comm, "sh");
	assert_int_equal(g_no_slot_pool, 256);
	reset_state(NULL);
	mixed_pools();
	p = vfork_parent_in(0, 128);
	g_lxp_rt.cfg = &g_no_slot_cfg;
	snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[0] + 192u);
	assert_int_equal(snapshot.index, -1);
	assert_int_equal(g_no_slot_calls, 1);
	g_lxp_rt.cfg = NULL;

	/* A small parent whose limit selects the big pool gets a big spare. */
	reset_state(NULL);
	mixed_pools();
	p = vfork_parent_in(2, 200);
	snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[2] + 192u);
	assert_int_equal(snapshot.index, 0);

	/* A static parent copies no pool, so a small spare is enough. */
	reset_state(NULL);
	mixed_pools();
	p = vfork_parent_in(0, 128);
	p->mm->is_dynamic = 0;
	snapshot = lxp_vfork_snapshot(p, lxp_slot_ref_at(1), (uintptr_t)g_mock_regions[0] + 192u);
	assert_int_equal(snapshot.index, 2);
}

static uint8_t g_init_region[LXP_PROG_REGION_SIZE] __attribute__((aligned(256)));
static uint8_t *init_region(int ridx)
{
	(void)ridx;
	return g_init_region;
}

/* Launch the initial image through the real loader, its region standing in for every
 * program region, on the mock engine with @p dyn_pool. */
static const lxp_proc_t *launch_initial(uint8_t *(*dyn_pool)(int, size_t *))
{
	static lxp_os_ops_t ops;
	ops = g_mock_eng;
	ops.memory.region = init_region;
	ops.memory.dyn_pool = dyn_pool;
	lxp_os_publish(&ops);
	static const lxp_run_config_t cfg;
	g_lxp_rt.cfg = &cfg;
	lxp_proc_child_discard(&g_lxp_rt.slots[0].proc);
	lxp_deferred_slot_reassign(0);
	uint8_t image[128];
	const char *const argv[] = {"init", NULL};
	const char *const envp[] = {NULL};
	assert_int_equal(lxp_image_launch(0, lxp_slot_ref_at(0), image, build_coord_fdpic(image), 1,
					  0, 1, argv, envp, 0),
			 LXP_OK);
	return &g_lxp_rt.slots[0].proc;
}

/* The initial image's soft RLIMIT_DATA defaults to the smallest pool (hard unlimited),
 * so it starts in the first small region. Without dynamic pools it stays unlimited. */
static void test_initial_image_takes_a_small_region(void **state)
{
	(void)state;
	mixed_pools();
	const lxp_proc_t *init = launch_initial(g_mock_eng.memory.dyn_pool);
	assert_int_equal(init->mm->region.index, 2);
	assert_true(init->group->rlim_data[0] == 128u && init->group->rlim_data[1] == UINT64_MAX);

	reset_state(NULL);
	init = launch_initial(NULL);
	assert_int_equal(init->mm->region.index, 0);
	assert_true(init->group->rlim_data[0] == UINT64_MAX);
	lxp_os_publish(&g_mock_eng);
}

int test_coord_fork_exec_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_child_constructors_cover_clone_flag_matrix,
				       reset_state),
		cmocka_unit_test_setup(test_child_constructor_rolls_back_each_acquisition,
				       reset_state),
		cmocka_unit_test_setup(test_fork_build_abort_restores_world, reset_state),
		cmocka_unit_test_setup(test_fork_transaction_failpoints_restore_world, reset_state),
		cmocka_unit_test_setup(test_exec_precommit_failpoints_preserve_old_image,
				       reset_state),
		cmocka_unit_test_setup(test_exec_rejects_unloadable_image_without_free_region,
				       reset_state),
		cmocka_unit_test_setup(test_exec_stale_snapshot_contains_vfork_pair, reset_state),
		cmocka_unit_test_setup(test_signal_source_reuse, reset_state),
		cmocka_unit_test_setup(test_signal_snapshot_peers, reset_state),
		cmocka_unit_test_setup(test_signal_snapshot_fork_abort, reset_state),
		cmocka_unit_test_setup(test_signal_snapshot_vfork, reset_state),
		cmocka_unit_test_setup(test_signal_snapshot_vfork_retry, reset_state),
		cmocka_unit_test_setup(test_vfork_child_exec_failure_after_commit_resumes_parent,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_child_exit_before_exec_resumes_parent,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_beside_mm_peer_exec_failure_keeps_memory,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_beside_mm_peer_exit_keeps_memory, reset_state),
		cmocka_unit_test_setup(test_vfork_mm_peer_exit_in_window, reset_state),
		cmocka_unit_test_setup(test_vfork_nested_in_shared_window_keeps_memory,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_after_shared_exec_keeps_snapshot, reset_state),
		cmocka_unit_test_setup(test_vfork_lost_snapshot_is_contained_at_exec_commit,
				       reset_state),
		cmocka_unit_test_setup(test_exec_commit_failure_contains_only_transitioning_guest,
				       reset_state),
		cmocka_unit_test_setup(test_thread_exec_failure_reports_process_once, reset_state),
		cmocka_unit_test_setup(test_leader_exec_failure_reports_process_once, reset_state),
		cmocka_unit_test_setup(test_last_thread_exec_failure_reports_tgid, reset_state),
		cmocka_unit_test_setup(test_image_publish_failpoints_release_every_owner,
				       reset_state),
		cmocka_unit_test_setup(
			test_image_start_preserves_executable_extent_and_rolls_back_spawn_failure,
			reset_state),
		cmocka_unit_test_setup(
			test_image_start_marks_xip_launch_with_empty_executable_extent,
			reset_state),
		cmocka_unit_test_setup(
			test_image_publication_rejects_invalid_extent_generation_and_port_failure,
			reset_state),
		cmocka_unit_test_setup(test_fork_resume_clone_owns_context_mutation, reset_state),
		cmocka_unit_test_setup(test_region_references_reject_reuse_and_skip_zero,
				       reset_state),
		cmocka_unit_test_setup(test_encode_wstatus, reset_state),
		cmocka_unit_test_setup(test_netfs_exec_completion_publishes_primary_event,
				       reset_state),
		cmocka_unit_test_setup(test_exec_commit_discards_older_deferred_request,
				       reset_state),
		cmocka_unit_test_setup(test_clone_pending_handler, reset_state),
		cmocka_unit_test_setup(test_fork_error_pending_handler, reset_state),
		cmocka_unit_test_setup(test_nocldwait_pending_handler, reset_state),
		cmocka_unit_test_setup(test_silent_wait_pending_handler, reset_state),
		cmocka_unit_test_setup(test_vfork_pending_handler, reset_state),
		cmocka_unit_test_setup(test_wait_handler_on_exit, reset_state),
		cmocka_unit_test_setup(test_wait_handler_on_stop, reset_state),
		cmocka_unit_test_setup(test_wait_handler_on_continue, reset_state),
		cmocka_unit_test_setup(test_wait_handler_on_default_continue, reset_state),
		cmocka_unit_test_setup(test_wait_clone_notification, reset_state),
		cmocka_unit_test_setup(test_wait_suppressed_job_notification, reset_state),
		cmocka_unit_test_setup(test_reap_wakes_blocking_parent, reset_state),
		cmocka_unit_test_setup(test_reap_wakes_waiter_in_parent_thread_group, reset_state),
		cmocka_unit_test_setup(test_reap_fails_childless_group_waiters, reset_state),
		cmocka_unit_test_setup(test_auto_reap_fails_childless_group_waiters, reset_state),
		cmocka_unit_test_setup(test_reap_signaled_child_status, reset_state),
		cmocka_unit_test_setup(test_exit_code_above_128_is_wifexited, reset_state),
		cmocka_unit_test_setup(test_signal_death_is_wifsignaled, reset_state),
		cmocka_unit_test_setup(test_realtime_signal_death_is_wifsignaled, reset_state),
		cmocka_unit_test_setup(test_reap_specific_pid_not_woken, reset_state),
		cmocka_unit_test_setup(test_process_death_hands_children_to_init, reset_state),
		cmocka_unit_test_setup(test_adopted_children_keep_init_child_budget, reset_state),
		cmocka_unit_test_setup(test_clone_exit_signal_reaches_parent, reset_state),
		cmocka_unit_test_setup(test_setpgid_after_child_exec, reset_state),
		cmocka_unit_test_setup(test_exec_commit_marks_only_children, reset_state),
		cmocka_unit_test_setup(test_clone_exit_after_parent_exec_is_sigchld, reset_state),
		cmocka_unit_test_setup(test_wait_selects_clone_children, reset_state),
		cmocka_unit_test_setup(test_wait_reaps_clone_zombie_only_with_wclone, reset_state),
		cmocka_unit_test_setup(test_blocked_wait_ignores_clone_child_exit, reset_state),
		cmocka_unit_test_setup(test_clone_waiters_after_child_exec, reset_state),
		cmocka_unit_test_setup(test_ignored_sigchld_leaves_no_zombies, reset_state),
		cmocka_unit_test_setup(test_ignored_sigchld_wait_ends_in_echild, reset_state),
		cmocka_unit_test_setup(test_nocldwait_leaves_no_zombie_but_signals, reset_state),
		cmocka_unit_test_setup(test_ignored_sigchld_reaps_vfork_child_before_exec,
				       reset_state),
		cmocka_unit_test_setup(test_ignored_sigchld_keeps_stops_and_wait_filters,
				       reset_state),
		cmocka_unit_test_setup(test_continued_thread_leaves_manager_budget, reset_state),
		cmocka_unit_test_setup(test_stop_report_follows_child_state, reset_state),
		cmocka_unit_test_setup(test_waitid_queued, reset_state),
		cmocka_unit_test_setup(test_waitid_parked, reset_state),
		cmocka_unit_test_setup(test_waitid_peek, reset_state),
		cmocka_unit_test_setup(test_waitid_group_peek, reset_state),
		cmocka_unit_test_setup(test_waitid_unselected_exit, reset_state),
		cmocka_unit_test_setup(test_wait_group_selection, reset_state),
		cmocka_unit_test_setup(test_parked_wait_keeps_group, reset_state),
		cmocka_unit_test_setup(test_wait_job_group, reset_state),
		cmocka_unit_test_setup(test_wait_reports_continue_once, reset_state),
		cmocka_unit_test_setup(test_continue_wakes_only_wcontinued_wait, reset_state),
		cmocka_unit_test_setup(test_nocldstop_silences_stop_and_continue, reset_state),
		cmocka_unit_test_setup(test_stopped_term_waits_for_continue, reset_state),
		cmocka_unit_test_setup(test_stopped_kill_precedes_int_and_continue, reset_state),
		cmocka_unit_test_setup(test_stopped_term_on_retained_continue, reset_state),
		cmocka_unit_test_setup(test_ignore_pending_in_thread_group, reset_state),
		cmocka_unit_test_setup(test_discarded_cont_resumes_without_handler, reset_state),
		cmocka_unit_test_setup(test_new_stop_drops_uncollected_continue, reset_state),
		cmocka_unit_test_setup(test_corruption_kill_drops_stop_report, reset_state),
		cmocka_unit_test_setup(test_exit_after_thread_stops, reset_state),
		cmocka_unit_test_setup(test_thread_stop_after_exit, reset_state),
		cmocka_unit_test_setup(test_resume_clears_overflow_stop, reset_state),
		cmocka_unit_test_setup(test_full_queue_keeps_exit_of_stopped_child, reset_state),
		cmocka_unit_test_setup(test_group_exit_drops_stopped_thread_report, reset_state),
		cmocka_unit_test_setup(test_failed_abort_keeps_stop_report, reset_state),
		cmocka_unit_test_setup(test_stop_after_kill_leaves_only_exit, reset_state),
		cmocka_unit_test_setup(test_stop_after_kill_keeps_parent_waiting, reset_state),
		cmocka_unit_test_setup(test_fork_skips_kernel_pids, reset_state),
		cmocka_unit_test_setup(test_fork_skips_kernel_overflow_pid, reset_state),
		cmocka_unit_test_setup(test_vfork_skips_kernel_pids, reset_state),
		cmocka_unit_test_setup(test_adopted_clone_child_raises_sigchld_in_init,
				       reset_state),
		cmocka_unit_test_setup(test_fork_and_vfork_request_sigchld, reset_state),
		cmocka_unit_test_setup(test_exec_resets_exit_signal, reset_state),
		cmocka_unit_test_setup(test_exec_keeps_ignored_signals_and_pending_set,
				       reset_state),
		cmocka_unit_test_setup(test_reap_queues_zombie, reset_state),
		cmocka_unit_test_setup(test_vfork_exit_delivers_sigchld, reset_state),
		cmocka_unit_test_setup(test_vfork_exec_rejection_keeps_parent_suspended,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_exit_does_not_resume_exiting_parent, reset_state),
		cmocka_unit_test_setup(test_vfork_committed_failure_delivers_sigchld, reset_state),
		cmocka_unit_test_setup(test_vfork_exit_keeps_clone_notification, reset_state),
		cmocka_unit_test_setup(test_vfork_committed_failure_resets_clone_notification,
				       reset_state),
		cmocka_unit_test_setup(test_reap_zombie_queue_full, reset_state),
		cmocka_unit_test_setup(test_reap_unknown_parent, reset_state),
		cmocka_unit_test_setup(test_fork_capacity_accounts_live_and_zombie_children,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_snapshot_publishes_cacheable_destination,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_restore_publishes_cacheable_parent, reset_state),
		cmocka_unit_test_setup(test_vfork_copies_only_the_parent_arena_span, reset_state),
		cmocka_unit_test_setup(test_vfork_cleans_the_pool_before_walking_it, reset_state),
		cmocka_unit_test_setup(test_vfork_snapshot_refuses_no_spare_region, reset_state),
		cmocka_unit_test_setup(test_exec_reserves_a_region_of_the_limit_class, reset_state),
		cmocka_unit_test_setup(test_exec_refuses_a_full_small_class, reset_state),
		cmocka_unit_test_setup(test_exec_reports_a_full_class, reset_state),
		cmocka_unit_test_setup(test_clone_updates_snapshot, reset_state),
		cmocka_unit_test_setup(test_clone_refreshes_full_snapshot, reset_state),
		cmocka_unit_test_setup(test_shared_cpu_usage, reset_state),
		cmocka_unit_test_setup(test_exit_updates_snapshot_after_abort_succeeds,
				       reset_state),
		cmocka_unit_test(test_busybox_reexec_name),
		cmocka_unit_test_setup(test_refused_exec_keeps_the_caller_intact, reset_state),
		cmocka_unit_test_setup(test_exec_single_pool_size_takes_first_free_region,
				       reset_state),
		cmocka_unit_test_setup(test_vfork_spare_follows_the_limit_class, reset_state),
		cmocka_unit_test_setup(test_initial_image_takes_a_small_region, reset_state),
		cmocka_unit_test_setup(test_vfork_restore_rejects_recycled_snapshot, reset_state),
		cmocka_unit_test_setup(test_vfork_restore_rejects_recycled_parent, reset_state),
		cmocka_unit_test_setup(test_region_free, reset_state),
		cmocka_unit_test_setup(test_shared_region_lives_until_last_task_reference,
				       reset_state),
		cmocka_unit_test_setup(test_thread_group_exit_marks_every_peer, reset_state),
		cmocka_unit_test_setup(test_group_exit_releases_shared_address_space_last,
				       reset_state),
		cmocka_unit_test_setup(test_exec_stops_only_thread_group_peers, reset_state),
		cmocka_unit_test_setup(test_device_map_index_tracks_both_ranges, reset_state),
		cmocka_unit_test_setup(test_device_maps_follow_shared_address_space, reset_state),
	};
	return cmocka_run_group_tests_name("coordinator: fork/exec/exit", tests, NULL, NULL);
}
