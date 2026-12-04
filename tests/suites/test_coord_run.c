/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Coordinator tests for the run entry: provider and configuration validation, memory-policy
 * snapshots, initial launch and host-service routing.
 */
#include <setjmp.h> /* cmocka ordering */
#include <stdarg.h>
#include <string.h>

#include <cmocka.h>

#include "lxp_internal.h"
#include "run/lxp_initial.h"
#include "run/lxp_validate.h"
#include "../framework/lxp_coord_fixture.h"
#include "../framework/lxp_mock_engine.h"
#include "../framework/lxp_lowbuf.h"

static void test_memory_policy_snapshot_and_key_track_every_generation(void **state)
{
	(void)state;
	make_valid_running_slot(0, 2);
	lxp_slot_ref_t slot = lxp_slot_ref_at(0);
	lxp_mm_t *mm = g_lxp_rt.slots[0].proc.mm;
	mm->device_generation = 7u;
	mm->exec_generation = 11u;
	mm->copied_text_executable = 1u;
	mm->region_lo = 0x20000000u;
	mm->region_hi = 0x20040000u;
	mm->copied_text_base = 0x20000000u;
	mm->copied_text_size = LXP_PROG_REGION_SIZE / 2u;
	mm->dev_map_lo[0] = 0x40001000u;
	mm->dev_map_hi[0] = 0x40002000u;
	mm->dev_map_attrs[0] = LXP_MAP_DEV;

	lxp_memory_policy_t policy;
	assert_int_equal(lxp_slot_memory_policy(slot, &policy), LXP_OK);
	assert_true(lxp_slot_ref_equal(policy.slot, slot));
	assert_true(lxp_region_ref_equal(policy.address_space, mm->region));
	assert_int_equal(policy.device_generation, 7u);
	assert_int_equal(policy.exec_generation, 11u);
	assert_int_equal(policy.copied_text_executable, 1u);
	assert_int_equal(policy.copied_text_base, 0x20000000u);
	assert_int_equal(policy.copied_text_size, LXP_PROG_REGION_SIZE / 2u);
	assert_int_equal(policy.device_count, 1u);
	assert_int_equal(policy.devices[0].base, 0x40001000u);
	assert_int_equal(policy.devices[0].size, 0x1000u);
	assert_int_equal(policy.devices[0].attrs, LXP_MAP_DEV);
	assert_int_equal(lxp_memory_policy_validate(&policy), LXP_OK);

	lxp_memory_policy_key_t key = lxp_memory_policy_make_key(&policy);
	assert_true(lxp_memory_policy_matches_key(&policy, &key));
	mm->device_generation++;
	assert_int_equal(lxp_slot_memory_policy(slot, &policy), LXP_OK);
	assert_false(lxp_memory_policy_matches_key(&policy, &key));
	assert_true(lxp_memory_policy_address_space_matches_key(&policy, &key) == 0);

	lxp_slot_ref_t stale = slot;
	lxp_deferred_slot_reassign(0);
	assert_int_equal(lxp_slot_memory_policy(stale, &policy), LXP_ERR_NOT_FOUND);
}

static void test_memory_policy_validator_rejects_noncanonical_snapshots(void **state)
{
	(void)state;
	make_valid_running_slot(0, 2);
	lxp_slot_ref_t slot = lxp_slot_ref_at(0);
	lxp_mm_t *mm = g_lxp_rt.slots[0].proc.mm;
	mm->device_generation = 7u;
	mm->exec_generation = 11u;
	mm->dev_map_lo[0] = 0x40001000u;
	mm->dev_map_hi[0] = 0x40002000u;
	mm->dev_map_attrs[0] = LXP_MAP_DEV;

	lxp_memory_policy_t canonical;
	assert_int_equal(lxp_slot_memory_policy(slot, &canonical), LXP_OK);

	lxp_memory_policy_t invalid = canonical;
	invalid.slot.generation = 0;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	lxp_memory_policy_key_t invalid_key = lxp_memory_policy_make_key(&invalid);
	lxp_memory_policy_key_t empty_key = {0};
	assert_memory_equal(&invalid_key, &empty_key, sizeof(invalid_key));
	invalid = canonical;
	invalid.address_space.index = LXP_NREG;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.device_generation = 0;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.copied_text_executable = 2u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.copied_text_executable = 1u;
	invalid.copied_text_base = 0x20000000u;
	invalid.copied_text_size = LXP_PROG_REGION_SIZE / 4u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.copied_text_size = 0x18000u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.copied_text_base++;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.copied_text_base = 0x20000000u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.device_count = LXP_MEMORY_DEVICE_MAX + 1u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.devices[0].size = 0;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.devices[0].base = UINTPTR_MAX - 1u;
	invalid.devices[0].size = 4u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.devices[0].attrs = LXP_MAP_DEV + 1u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
	invalid = canonical;
	invalid.devices[1].size = 1u;
	assert_int_equal(lxp_memory_policy_validate(&invalid), LXP_ERR_INVALID_PARAM);
}

static void test_memory_policy_keys_compare_every_field(void **state)
{
	(void)state;
	const lxp_memory_policy_key_t base = {
		.slot = {.index = 1, .generation = 3u},
		.address_space = {.index = 2, .generation = 5u},
		.device_generation = 7u,
		.exec_generation = 11u,
		.copied_text_base = 0x20000000u,
		.copied_text_size = LXP_PROG_REGION_SIZE / 2u,
		.copied_text_executable = 1u,
	};
	lxp_memory_policy_key_t other = base;
	assert_true(lxp_memory_policy_key_equal(&base, &other));
	assert_true(lxp_memory_policy_key_same_view(&base, &other));

	/* Another slot holding the same view: the same view, not the same key. */
	other.slot.generation++;
	assert_false(lxp_memory_policy_key_equal(&base, &other));
	assert_true(lxp_memory_policy_key_same_view(&base, &other));

	for (int field = 0; field < 7; field++) {
		other = base;
		switch (field) {
		case 0: other.address_space.index++; break;
		case 1: other.address_space.generation++; break;
		case 2: other.device_generation++; break;
		case 3: other.exec_generation++; break;
		case 4: other.copied_text_base += 32u; break;
		case 5: other.copied_text_size -= 32u; break;
		default: other.copied_text_executable = 0u; break;
		}
		assert_false(lxp_memory_policy_key_same_view(&base, &other));
		assert_false(lxp_memory_policy_key_equal(&base, &other));
	}
}

static void test_system_version_routes_to_engine(void **state)
{
	(void)state;
	assert_string_equal(lxp_system_version(), "MockRTOS 9.8.7 ove-fedcba9 lxp-7654321");
	lxp_os_publish(NULL);
	assert_string_equal(lxp_system_version(), "lxp");
}

static void test_port_abi_and_required_ops_are_validated(void **state)
{
	(void)state;
	assert_true(lxp_os_ops_valid(&g_mock_eng));
	assert_true(lxp_net_ops_valid(g_test_net_ops));

	lxp_net_ops_t net_ops = *g_test_net_ops;
	net_ops.run_begin = NULL;
	assert_false(lxp_net_ops_valid(&net_ops));
	net_ops = *g_test_net_ops;
	net_ops.capabilities = LXP_NET_CAP_SOCKET_READY_EVENT << 1;
	assert_false(lxp_net_ops_valid(&net_ops));

	lxp_os_ops_t ops = g_mock_eng;
	ops.services.random_fill = NULL;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	ops.task.park_entry = NULL;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	ops.memory.publish_executable = NULL;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	ops.memory.cpu_memory_contract = NULL;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	lxp_cpu_memory_contract_t invalid_contract = g_mock_memory_contract;
	invalid_contract.model = (lxp_cpu_memory_model_t)99;
	ops.memory.cpu_memory_contract = &invalid_contract;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	invalid_contract = g_mock_memory_contract;
	invalid_contract.normal_attrs = LXP_CPU_MEM_ATTR_NORMAL_WBWA_NSH;
	ops.memory.cpu_memory_contract = &invalid_contract;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	invalid_contract = g_mock_memory_contract;
	invalid_contract.flags = 1u << 31;
	ops.memory.cpu_memory_contract = &invalid_contract;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	invalid_contract = g_mock_memory_contract;
	invalid_contract.flags = LXP_CPU_MEMORY_ICACHE_ENABLED;
	invalid_contract.icache_line_size = 24u;
	invalid_contract.icache_size = 16u * 1024u;
	ops.memory.cpu_memory_contract = &invalid_contract;
	assert_false(lxp_os_ops_valid(&ops));
	ops = g_mock_eng;
	ops.memory.validate_memory_contract = NULL;
	assert_false(lxp_os_ops_valid(&ops));
}

static void test_failed_prepare_is_rolled_back(void **state)
{
	(void)state;
	uint8_t image[1] = {0};
	const lxp_file_t files[] = {
		{.path = "/init", .data = image, .size = sizeof(image), .mode = LXP_S_IFREG | 0755},
	};
	const lxp_run_config_t cfg = {
		.rootfs = files,
		.rootfs_count = 1,
		.rootfs_image = image,
		.rootfs_image_size = sizeof(image),
	};
	const char *const argv[] = {"init", NULL};
	lxp_net_ops_t net_ops = *g_test_net_ops;
	net_ops.run_begin = mock_net_begin;
	net_ops.run_end = mock_net_end;
	const lxp_providers_t providers = {.os = &g_mock_eng, .net = &net_ops,
					   .fs = &g_mock_fs_ops};
	lxp_net_ops_t invalid_net_ops = net_ops;
	invalid_net_ops.run_end = NULL;
	lxp_providers_t invalid = providers;
	invalid.net = &invalid_net_ops;
	assert_int_equal(lxp_run(&invalid, &cfg, "/init", 1, argv), LXP_ERR_INVALID_PARAM);
	assert_int_equal(g_mock.net_begin_calls, 0);
	assert_int_equal(g_mock.prepare_calls, 0);

	g_mock.prepare_result = LXP_ERR_IO;
	g_mock.net_ready_fire_in_prepare = 1;
	g_mock.fs_ready_fire_in_prepare = 1;
	assert_int_equal(lxp_run(&providers, &cfg, "/init", 1, argv), LXP_ERR_IO);
	assert_int_equal(g_mock.net_begin_calls, 1);
	assert_int_equal(g_mock.net_end_calls, 1);
	assert_int_equal(g_mock.fs_begin_calls, 1);
	assert_int_equal(g_mock.fs_end_calls, 1);
	assert_int_equal(g_mock.prepare_calls, 1);
	assert_int_equal(g_mock.teardown_calls, 1);
	assert_int_equal(g_mock.event_posts, 2);
	assert_null(g_mock.net_ready);
	assert_null(g_mock.net_ready_context);
	assert_null(g_mock.fs_ready);
	assert_null(g_mock.fs_ready_context);
	assert_null(g_lxp_os_ops);
	assert_null(g_lxp_rt.cfg);
	assert_null(g_lxp_rt.rootfs_lo);
	assert_null(g_lxp_rt.rootfs_hi);
	assert_null(g_lxp_net_ops);

	/* A rejected provider acquisition never starts host preparation or releases
	 * an already-active provider state through run_end(). */
	g_mock.net_begin_result = LXP_ERR_WOULD_BLOCK;
	assert_int_equal(lxp_run(&providers, &cfg, "/init", 1, argv), LXP_ERR_WOULD_BLOCK);
	assert_int_equal(g_mock.net_begin_calls, 2);
	assert_int_equal(g_mock.net_end_calls, 1);
	assert_int_equal(g_mock.prepare_calls, 1);
	assert_int_equal(g_mock.teardown_calls, 1);
	assert_null(g_lxp_net_ops);
}

static void test_run_reports_why_launch_failed(void **state)
{
	(void)state;
	uint8_t image[1] = {0};
	const lxp_file_t files[] = {
		{.path = "/init", .data = image, .size = sizeof(image), .mode = LXP_S_IFREG | 0755},
	};
	const lxp_run_config_t cfg = {
		.rootfs = files,
		.rootfs_count = 1,
		.rootfs_image = image,
		.rootfs_image_size = sizeof(image),
	};
	const char *const argv[] = {"init", NULL};
	lxp_net_ops_t net_ops = *g_test_net_ops;
	net_ops.run_begin = mock_net_begin;
	net_ops.run_end = mock_net_end;
	const lxp_providers_t providers = {.os = &g_mock_eng, .net = &net_ops,
					   .fs = &g_mock_fs_ops};

	assert_int_equal(lxp_run(&providers, &cfg, "/init", 0, argv), LXP_ERR_INVALID_PARAM);
	assert_int_equal(lxp_run(&providers, &cfg, "/missing", 1, argv), LXP_ERR_NOT_FOUND);
	/* One byte is not an executable. */
	assert_int_equal(lxp_run(&providers, &cfg, "/init", 1, argv), LXP_ERR_NOT_SUPPORTED);
	assert_int_equal(g_mock.teardown_calls, 2);
}

/* The guest-visible names come from the run's launch policy, each defaulting on its own. */
static void test_launch_identity_defaults_each_name(void **state)
{
	(void)state;
	g_lxp_rt.cfg = NULL;
	lxp_identity_t id = lxp_identity();
	assert_string_equal(id.nodename, "lxp");
	assert_string_equal(id.fb_id, "lxpfb");
	assert_string_equal(id.input_name, "lxp-touch");

	const lxp_run_config_t cfg = {
		.launch.identity = {.nodename = "board", .input_name = "panel"},
	};
	g_lxp_rt.cfg = &cfg;
	id = lxp_identity();
	assert_string_equal(id.nodename, "board");
	assert_string_equal(id.fb_id, "lxpfb");
	assert_string_equal(id.input_name, "panel");
	g_lxp_rt.cfg = NULL;
}

static void test_initial_launch_resolves_scripts_and_symlinks(void **state)
{
	(void)state;
	static const uint8_t busybox[] = {0x7f, 'E', 'L', 'F'};
	static const uint8_t shell_link[] = "busybox";
	static const uint8_t script[] = "#!/bin/sh -e\nexec ignored\n";
	static const uint8_t malformed[] = "#!  \n";
	const lxp_file_t files[] = {
		{.path = "/bin/busybox",
		 .data = busybox,
		 .size = sizeof(busybox),
		 .mode = LXP_S_IFREG | 0755},
		{.path = "/bin/sh",
		 .data = shell_link,
		 .size = sizeof(shell_link) - 1u,
		 .mode = LXP_S_IFLNK | 0777},
		{.path = "/usr/libexec/guest",
		 .data = script,
		 .size = sizeof(script) - 1u,
		 .mode = LXP_S_IFREG | 0755},
		{.path = "/usr/libexec/bad",
		 .data = malformed,
		 .size = sizeof(malformed) - 1u,
		 .mode = LXP_S_IFREG | 0755},
	};
	const lxp_run_config_t cfg = {
		.rootfs = files,
		.rootfs_count = (int)(sizeof(files) / sizeof(files[0])),
	};
	const char *const script_argv[] = {"guest", "boot", "verbose", NULL};
	struct lxp_initial_image image;
	assert_int_equal(lxp_initial_resolve(&cfg, "/usr/libexec/guest", 3, script_argv, &image),
			 0);
	assert_ptr_equal(image.data, busybox);
	assert_int_equal(image.size, sizeof(busybox));
	assert_int_equal(image.file_index, 0);
	assert_int_equal(image.argc, 5);
	assert_string_equal(image.argv[0], "/bin/sh");
	assert_string_equal(image.argv[1], "-e");
	assert_string_equal(image.argv[2], "/usr/libexec/guest");
	assert_string_equal(image.argv[3], "boot");
	assert_string_equal(image.argv[4], "verbose");
	assert_null(image.argv[5]);

	const char *const direct_argv[] = {"sh", NULL};
	assert_int_equal(lxp_initial_resolve(&cfg, "/bin/sh", 1, direct_argv, &image), 0);
	assert_ptr_equal(image.data, busybox);
	assert_int_equal(image.file_index, 0);
	assert_int_equal(image.argc, 1);
	assert_string_equal(image.argv[0], "sh");
	assert_int_equal(lxp_initial_resolve(&cfg, "/usr/libexec/bad", 1, direct_argv, &image),
			 -LXP_ENOEXEC);
	assert_int_equal(lxp_initial_resolve(&cfg, "/missing", 1, direct_argv, &image),
			 -LXP_ENOENT);
}

static void test_rootfs_requires_one_explicit_trusted_window(void **state)
{
	(void)state;
	uint8_t image[16] = {0};
	lxp_file_t files[] = {
		{.path = "/", .data = NULL, .size = 0, .mode = LXP_S_IFDIR | 0755},
		{.path = "/init", .data = image + 4, .size = 4, .mode = LXP_S_IFREG | 0755},
	};
	lxp_run_config_t cfg = {
		.rootfs = files,
		.rootfs_count = 2,
		.rootfs_image = image,
		.rootfs_image_size = sizeof(image),
	};
	assert_true(lxp_run_config_valid(&cfg));

	cfg.rootfs_image = image + 8;
	cfg.rootfs_image_size = 8;
	assert_false(lxp_run_config_valid(&cfg));
	cfg.rootfs_image = NULL;
	assert_false(lxp_run_config_valid(&cfg));
}

/* Storage sync may enter an SD/FAT provider and therefore must never execute
 * in the constant-time SVC top half, even when the current fd is an inert one. */
static void test_storage_sync_is_deferred(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	struct lxp_frame frame;
	memset(&frame, 0, sizeof(frame));
	frame.r[0] = 1; /* stdout: valid, with no persistent backing in this fixture */
	frame.r[7] = LXP_NR_fsync;

	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_READY);
	assert_int_equal(g_mock.event_posts, 1);
	lxp_execute_deferred(0);
	assert_int_equal(g_mock.resume_r0, 0);
}

/* A clock read is answered in the SVC top half: no deferral or coordinator
 * wake-up, the result lands in guest memory, and a pointer outside the guest
 * view fails with -EFAULT without touching memory. */
static void test_clock_read_is_fast(void **state)
{
	(void)state;
	/* The trap passes registers as int32_t, so the guest buffer must sit in the
	 * low 2 GiB; it ends at a guard page, so any write past the view faults. */
	lxp_lowbuf_t low = lxp_lowbuf_map(2 * sizeof(int64_t));
	if (!low.base)
		skip();
	if ((uintptr_t)low.base + low.cap > INT32_MAX) {
		munmap(low.base, low.cap + (size_t)sysconf(_SC_PAGESIZE));
		skip();
	}
	int64_t *guest_ts = (int64_t *)(void *)(low.base + low.cap) - 2;
	make_valid_running_slot(0, 0);
	lxp_mm_t *mm = g_lxp_rt.slots[0].proc.mm;
	mm->region_lo = (uintptr_t)low.base;
	mm->region_hi = (uintptr_t)(low.base + low.cap);
	struct lxp_frame frame;
	memset(&frame, 0, sizeof(frame));
	frame.r[0] = 1; /* CLOCK_MONOTONIC */
	frame.r[1] = (uint32_t)(uintptr_t)guest_ts;
	frame.r[7] = LXP_NR_clock_gettime64;
	guest_ts[0] = guest_ts[1] = -1;

	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	assert_int_equal(g_mock.event_posts, 0);
	assert_int_equal(frame.r[0], 0);
	assert_int_equal(guest_ts[0], 0); /* the mock clock reads 1 ns */
	assert_int_equal(guest_ts[1], 1);

	frame.r[0] = 1;
	frame.r[1] = (uint32_t)(uintptr_t)(guest_ts + 1); /* runs past region_hi */
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	assert_int_equal((int32_t)frame.r[0], -LXP_EFAULT);
	assert_int_equal(guest_ts[1], 1);
	munmap(low.base, low.cap + (size_t)sysconf(_SC_PAGESIZE));
}

/* Run one scheduler call on slot 0 and check it was answered in the top half. */
static int32_t sched_trap(long nr, uint32_t a0, uint32_t a1, uint32_t a2)
{
	struct lxp_frame frame;
	memset(&frame, 0, sizeof(frame));
	frame.r[0] = a0;
	frame.r[1] = a1;
	frame.r[2] = a2;
	frame.r[7] = (uint32_t)nr;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	return (int32_t)frame.r[0];
}

/* The LinuxThreads manager asks for its creator's policy and priority, and a new
 * thread sets SCHED_OTHER priority 0 on itself: every task is SCHED_OTHER at
 * priority 0, answered inline without waking the coordinator. */
static void test_sched_calls_answer_inline(void **state)
{
	(void)state;
	lxp_lowbuf_t low = lxp_lowbuf_map(sizeof(int32_t));
	if (!low.base)
		skip();
	if ((uintptr_t)low.base + low.cap > INT32_MAX) {
		munmap(low.base, low.cap + (size_t)sysconf(_SC_PAGESIZE));
		skip();
	}
	int32_t *prm = (int32_t *)(void *)(low.base + low.cap) - 1;
	uint32_t gp = (uint32_t)(uintptr_t)prm;
	make_valid_running_slot(0, 0); /* the caller, pid 1 */
	make_valid_running_slot(1, 1); /* another task, pid 2 */
	lxp_mm_t *mm = g_lxp_rt.slots[0].proc.mm;
	mm->region_lo = (uintptr_t)low.base;
	mm->region_hi = (uintptr_t)(low.base + low.cap);

	assert_int_equal(sched_trap(LXP_NR_sched_getscheduler, 2, 0, 0), LXP_SCHED_OTHER);
	*prm = -1;
	assert_int_equal(sched_trap(LXP_NR_sched_getparam, 2, gp, 0), 0);
	assert_int_equal(*prm, 0);
	*prm = 0;
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 2, LXP_SCHED_OTHER, gp), 0);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0,
				    LXP_SCHED_OTHER | LXP_SCHED_RESET_ON_FORK, gp),
			 0);
	assert_int_equal(sched_trap(LXP_NR_sched_setparam, 0, gp, 0), 0);
	*prm = 10;
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, LXP_SCHED_FIFO, gp), -LXP_EPERM);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, LXP_SCHED_OTHER, gp),
			 -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_setparam, 0, gp, 0), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_getscheduler, 99, 0, 0), -LXP_ESRCH);
	/* Linux's order: a bad param faults before the pid lookup, which precedes the
	 * policy check; only priorities 1..99 of SCHED_FIFO/SCHED_RR reach EPERM. */
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 99, LXP_SCHED_OTHER, gp + 4),
			 -LXP_EFAULT);
	*prm = 0;
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 99, 4, gp), -LXP_ESRCH);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 99, -1, gp), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, LXP_SCHED_FIFO, gp), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, 4, gp), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, LXP_SCHED_OTHER, 0), -LXP_EINVAL);
	*prm = 100;
	assert_int_equal(sched_trap(LXP_NR_sched_setscheduler, 0, LXP_SCHED_RR, gp), -LXP_EINVAL);
	g_lxp_rt.slots[1].proc.group->tgid = 1; /* a second thread (tid 2) of pid 1 */
	assert_int_equal(sched_trap(LXP_NR_sched_getscheduler, 2, 0, 0), LXP_SCHED_OTHER);
	g_lxp_rt.slots[1].proc.alive = 0; /* an exited task is gone */
	assert_int_equal(sched_trap(LXP_NR_sched_getscheduler, 2, 0, 0), -LXP_ESRCH);
	assert_int_equal(sched_trap(LXP_NR_sched_getscheduler, (uint32_t)-1, 0, 0), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_getparam, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(sched_trap(LXP_NR_sched_getparam, 0, gp + 4, 0), -LXP_EFAULT);
	assert_int_equal(sched_trap(LXP_NR_sched_setparam, 0, gp + 4, 0), -LXP_EFAULT);
	assert_int_equal(g_mock.event_posts, 0);
	munmap(low.base, low.cap + (size_t)sysconf(_SC_PAGESIZE));
}

int test_coord_run_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_memory_policy_snapshot_and_key_track_every_generation,
				       reset_state),
		cmocka_unit_test_setup(test_memory_policy_validator_rejects_noncanonical_snapshots,
				       reset_state),
		cmocka_unit_test_setup(test_memory_policy_keys_compare_every_field, reset_state),
		cmocka_unit_test_setup(test_system_version_routes_to_engine, reset_state),
		cmocka_unit_test_setup(test_port_abi_and_required_ops_are_validated, reset_state),
		cmocka_unit_test_setup(test_failed_prepare_is_rolled_back, reset_state),
		cmocka_unit_test_setup(test_run_reports_why_launch_failed, reset_state),
		cmocka_unit_test_setup(test_launch_identity_defaults_each_name, reset_state),
		cmocka_unit_test_setup(test_initial_launch_resolves_scripts_and_symlinks,
				       reset_state),
		cmocka_unit_test_setup(test_rootfs_requires_one_explicit_trusted_window,
				       reset_state),
		cmocka_unit_test_setup(test_storage_sync_is_deferred, reset_state),
		cmocka_unit_test_setup(test_clock_read_is_fast, reset_state),
		cmocka_unit_test_setup(test_sched_calls_answer_inline, reset_state),
	};
	return cmocka_run_group_tests_name("coordinator: run entry", tests, NULL, NULL);
}
