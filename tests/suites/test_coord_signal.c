/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Coordinator tests for signals and job control: pending-signal selection, stop and continue,
 * SIGKILL, caught SIGCONT across parked waits, process groups and stop notification.
 */
#include <setjmp.h> /* cmocka ordering */
#include <stdarg.h>
#include <string.h>

#include <cmocka.h>

#include "dev/lxp_dev.h"
#include "fs/lxp_tty.h"
#if LXP_ENABLE_FS
#include "fs/lxp_hostfs.h"
#endif
#include "lxp/lxp_async_gate.h"
#include "lxp_internal.h"
#include "lxp_provider.h"
#include "lxp_run_internal.h"
#include "lxp_syscall.h"
#if LXP_ENABLE_NETFS
#include "netfs/lxp_netfs.h"
#endif
#include "../framework/lxp_coord_fixture.h"
#include "../framework/lxp_lowbuf.h"
#include "../framework/lxp_mock_engine.h"

static void test_stopped_wait_completion_is_retained_until_sigcont(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	int status = -1;
	make_valid_running_slot(0, 0);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	parent->pid = 1;
	parent->group->tgid = 1;
	parent->group->live_children = 1;
	set_child_wait(parent, -1, 0, &status);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	parent->stopped = 1;
	parent->stop_kind = LXP_STOP_PARKED;
	parent->stop_sig = LXP_SIGSTOP;

	lxp_reap_to_parent(/*ppid*/ 1, /*cpid*/ 7, 1, 0, /*status*/ 42 << 8, LXP_SIGCHLD, 0, 0);

	assert_true(parent->stopped);
	assert_int_equal(parent->stop_kind, LXP_STOP_READY);
	assert_int_equal(parent->stop_r0, 7);
	assert_int_equal(parent->pending_sigs, lxp_sig_bit(LXP_SIGCHLD));
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
	assert_int_equal(parent->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(status, 42 << 8);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_false(g_lxp_rt.slots[0].runnable);
	assert_int_equal(g_mock.resume_calls, 0);

	lxp_signal_latch(parent, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_false(parent->stopped);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 7);
}

/* lxp_pending_deliverable returns the lowest-numbered UNBLOCKED pending signal and leaves blocked
 * ones set — so the mask is honored (a blocked signal is deferred, #4) and no pending signal is
 * lost to a single slot when another arrives (#5). SIGKILL/SIGSTOP are never blocked. */
static void test_pending_deliverable(void **state)
{
	(void)state;
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->sig_blocked = lxp_sig_bit(LXP_SIGTERM); /* SIGTERM blocked, SIGINT not */
	p->pending_sigs = lxp_sig_bit(LXP_SIGTERM) | lxp_sig_bit(LXP_SIGINT);
	assert_int_equal(lxp_pending_deliverable(p), LXP_SIGINT); /* skips the blocked SIGTERM */

	p->pending_sigs &= ~lxp_sig_bit(LXP_SIGINT); /* consume SIGINT */
	assert_int_equal(lxp_pending_deliverable(p), 0); /* SIGTERM still blocked -> nothing */
	assert_true(p->pending_sigs & lxp_sig_bit(LXP_SIGTERM)); /* ...but not lost */
	p->sig_blocked = 0;
	/* unblocked -> now deliverable */
	assert_int_equal(lxp_pending_deliverable(p), LXP_SIGTERM);

	p->sig_blocked = (uint64_t)-1; /* even a full mask cannot block SIGKILL */
	p->pending_sigs = lxp_sig_bit(LXP_SIGKILL);
	assert_int_equal(lxp_pending_deliverable(p), LXP_SIGKILL);

	p->pending_sigs = 0;
	assert_int_equal(lxp_pending_deliverable(p), 0); /* empty set */
}

static void test_deferred_completion_takes_pending_stop_without_resume(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->pid = 7;
	struct lxp_frame frame = {0};
	frame.r[7] = 999;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_int_equal(lxp_deferred_state_load(0), DEFER_READY);
	lxp_signal_latch(proc, LXP_SIGSTOP);

	lxp_execute_deferred(0);

	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	assert_true(proc->stopped);
	assert_int_equal(proc->stop_kind, LXP_STOP_READY);
	assert_int_equal(proc->stop_sig, LXP_SIGSTOP);
	assert_int_equal(proc->stop_r0, -LXP_ENOSYS);
	assert_false(proc->pending_sigs & lxp_sig_bit(LXP_SIGSTOP));
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_false(g_lxp_rt.slots[0].runnable);
	assert_int_equal(g_mock.resume_calls, 0);

	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_false(proc->stopped);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, -LXP_ENOSYS);
}

/* A deliverable signal queued before resource acquisition cancels deferred work.
 * Default SIGTERM kills the guest without ever executing or resuming its syscall. */
static void test_deferred_signal_cancels_before_execute(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[7] = 999;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &f), LXP_OK);
	p->pending_sigs = lxp_sig_bit(LXP_SIGTERM);

	lxp_execute_deferred(0);

	assert_int_equal(lxp_deferred_state_load(0), DEFER_IDLE);
	assert_int_equal(g_mock.park_calls, 1);
	assert_int_equal(g_mock.abort_calls, 0);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(p->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(p->exit_status, 128 + LXP_SIGTERM);
}

/* A signal owns cancellation of an in-flight netfs wait before the generic
 * retry pass sees it. The late transport reply is covered by the netfs suite;
 * this crossing proves the coordinator cannot resume a killed guest first. */
static void test_signal_interrupts_blocked_netfs_before_retry(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	assert_int_equal(lxp_wait_begin(p,
					&(lxp_wait_t){
						.kind = LXP_WAIT_NETFS,
						.data.io.request = -1,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	p->pending_sigs = lxp_sig_bit(LXP_SIGTERM);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);

	assert_true(scan.progress);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(p->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(p->exit_status, 128 + LXP_SIGTERM);
	assert_true(lxp_primary_slot_pending(0));
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* A caught signal must not turn an already-submitted host-FS operation into an
 * at-most-once violation. Its completion result is retained in the signal
 * return frame, then the handler runs; libc resumes with that result rather
 * than retrying an operation whose native cursor may already have advanced. */
static void test_caught_signal_waits_for_hostfs_completion(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGALRM] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	g_lxp_rt.slots[0].resume.pc = 0x2221u;
	assert_int_equal(lxp_wait_begin(proc,
					&(lxp_wait_t){
						.kind = LXP_WAIT_HOSTFS,
						.data.hostfs.nr = 999,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGALRM);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);

	assert_true(scan.progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_false(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGALRM);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_ENOSYS);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221u);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

/* Slot 0 in a /data wait that never completes (pause's retry keeps the wait, as an
 * in-flight request's does), with a caught SIGINT held for it. */
static lxp_proc_t *park_wedged_hostfs_with_held_sigint(void)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGINT] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	assert_int_equal(lxp_wait_begin(proc, &(lxp_wait_t){.kind = LXP_WAIT_HOSTFS,
							    .data.hostfs.nr = LXP_NR_pause}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGINT);
	(void)lxp_scan_blocked(1);
	assert_int_equal(proc->wait.kind, LXP_WAIT_HOSTFS);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGINT));
	return proc;
}

static void test_held_caught_signal_stays_held(void **state)
{
	(void)state;
	lxp_proc_t *proc = park_wedged_hostfs_with_held_sigint();
	(void)lxp_scan_blocked(2);
	assert_int_equal(proc->wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(proc->intent.kind, LXP_INTENT_NONE);
	assert_int_equal(g_mock.resume_calls, 0);
}

/* A held handler must not make a task on a wedged medium unkillable. */
static void assert_fatal_escapes_held_signal(int fatal)
{
	lxp_proc_t *proc = park_wedged_hostfs_with_held_sigint();
	lxp_signal_latch(proc, fatal);
	struct lxp_blocked_scan scan = lxp_scan_blocked(2);
	assert_int_equal(proc->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(proc->exit_signal, fatal);
	assert_true(scan.progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE); /* interrupted: request released */
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGINT)); /* still held */
}

static void test_sigkill_escapes_held_caught_signal(void **state)
{
	(void)state;
	assert_fatal_escapes_held_signal(LXP_SIGKILL);
}

static void test_default_sigterm_escapes_held_caught_signal(void **state)
{
	(void)state;
	assert_fatal_escapes_held_signal(LXP_SIGTERM);
}

#if LXP_ENABLE_FS
/* A /data provider reduced to the one async gate its requests share. */
static lxp_async_gate_t g_fs_gate;
static void fs_gate_owner(uint64_t owner)
{
	lxp_async_gate_select(&g_fs_gate, owner);
}
static void fs_gate_cancel(uint64_t owner)
{
	if (lxp_async_gate_cancel(&g_fs_gate, owner) == LXP_ASYNC_GATE_CANCEL_COMPLETE)
		lxp_async_gate_dropped(&g_fs_gate);
}
static const lxp_fs_ops_t g_fs_gate_ops = {.request_owner = fs_gate_owner,
					   .request_cancel = fs_gate_cancel};

/* Park slot 0 in a /data pread64 whose request completed but is not yet collected. The
 * fd is not open, as after a sibling thread closed it. */
static lxp_proc_t *park_uncollected_hostfs_read(void)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	lxp_providers_publish(NULL, NULL, &g_fs_gate_ops, NULL);
	lxp_async_gate_init(&g_fs_gate);
	lxp_async_gate_select(&g_fs_gate, 1u);
	assert_int_equal(lxp_async_gate_enter(&g_fs_gate, 7u), LXP_ASYNC_GATE_SUBMIT);
	assert_int_equal(lxp_async_gate_complete(&g_fs_gate), LXP_ASYNC_GATE_WAKE);
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	lxp_wait_t wait = {
		.kind = LXP_WAIT_HOSTFS, .data.hostfs.nr = LXP_NR_pread64, .data.hostfs.owner = 1u};
	wait.data.hostfs.args[0] = 60;
	assert_int_equal(lxp_wait_begin(proc, &wait), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	return proc;
}

/* Another owner's /data call can start: the ended wait released the gate. */
static void assert_fs_gate_released(void)
{
	lxp_async_gate_select(&g_fs_gate, 2u);
	assert_int_equal(lxp_async_gate_enter(&g_fs_gate, 7u), LXP_ASYNC_GATE_SUBMIT);
	lxp_providers_clear();
}

static void test_hostfs_retry_error_releases_request(void **state)
{
	(void)state;
	lxp_proc_t *proc = park_uncollected_hostfs_read();
	lxp_fs_completion_ready(&g_mock_eng);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(g_mock.resume_r0, -LXP_EBADF);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_fs_gate_released();
}

static void test_hostfs_stopped_term_preserves_wait(void **state)
{
	(void)state;
	lxp_proc_t *proc = park_uncollected_hostfs_read();
	lxp_signal_latch(proc, LXP_SIGSTOP);
	assert_true(lxp_scan_blocked(1).progress);
	lxp_signal_latch(proc, LXP_SIGTERM);
	assert_false(lxp_scan_blocked(1).progress);
	assert_true(proc->stopped);
	assert_int_equal(proc->wait.kind, LXP_WAIT_HOSTFS);
	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->exit_signal, LXP_SIGTERM);
	assert_int_equal(g_mock.resume_calls, 0);
	(void)lxp_handle_exit(0);
	assert_fs_gate_released();
}

/* SIGKILL to a task stopped in a /data wait (^Z, then kill -9). */
static void test_hostfs_wait_exit_releases_request(void **state)
{
	(void)state;
	lxp_proc_t *proc = park_uncollected_hostfs_read();
	proc->stopped = 1;
	proc->stop_kind = LXP_STOP_PARKED;
	proc->stop_sig = LXP_SIGTSTP;
	lxp_signal_latch(proc, LXP_SIGKILL);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->intent.kind, LXP_INTENT_EXIT);
	(void)lxp_handle_exit(0);
	assert_fs_gate_released();
}

#if LXP_ENABLE_NETFS
static int g_netfs_sock_dummy;
static uint8_t g_netfs_last_tx;
static uint32_t g_netfs_newfid;
static int g_netfs_eof;
static int g_netfs_delay_attach;
static int g_netfs_getattr_failures;

static int mock_netfs_sock_open(lxp_af_t af, lxp_sock_type_t type, int proto, lxp_socket_t *out)
{
	(void)af;
	(void)type;
	(void)proto;
	*out = (lxp_socket_t)&g_netfs_sock_dummy;
	return LXP_OK;
}

static void mock_netfs_sock_close(lxp_socket_t s)
{
	(void)s;
}

static int mock_netfs_sock_connect(lxp_socket_t s, const lxp_sockaddr_t *a, uint64_t timeout_ns)
{
	(void)s;
	(void)a;
	(void)timeout_ns;
	return LXP_OK;
}

static int mock_netfs_sock_set_nonblock(lxp_socket_t s, int nb)
{
	(void)s;
	(void)nb;
	return LXP_OK;
}

static int mock_netfs_sock_send(lxp_socket_t s, const void *d, size_t n, size_t *sent)
{
	(void)s;
	const uint8_t *msg = d;
	if (g_netfs_getattr_failures) {
		assert_int_equal(n, 19);
		assert_int_equal(msg[4], 24); /* Tlgetattr */
		*sent = 0;
		return --g_netfs_getattr_failures ? LXP_ERR_TIMEOUT : LXP_ERR_IO;
	}
	if (n >= 5)
		g_netfs_last_tx = msg[4];
	if (n >= 15 && msg[4] == 110) /* Twalk: header, fid, newfid */
		g_netfs_newfid = msg[11] | (uint32_t)msg[12] << 8 | (uint32_t)msg[13] << 16 |
				 (uint32_t)msg[14] << 24;
	*sent = n;
	return LXP_OK;
}

static int mock_netfs_sock_recv(lxp_socket_t s, void *b, size_t n, size_t *got, uint64_t timeout_ns)
{
	static const uint8_t rversion[21] = {
		21, 0, 0,   0,	 101, 0xff, 0xff, 0x00, 0x08, 0,   0,
		8,  0, '9', 'P', '2', '0',  '0',  '0',	'.',  'L',
	};
	static const uint8_t rattach[20] = {
		20, 0, 0, 0, 105, 1, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
	};
	static const uint8_t rwalk[22] = {
		22, 0, 0, 0, 111, 1, 0, 1, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
	};
	static const uint8_t rlgetattr[104] = {
		[0] = 104, [4] = 25, [5] = 1, [20] = 2, [28] = 0xa4, [29] = 0x81,
	};
	static const uint8_t rlopen[24] = {
		24, 0, 0, 0, 13, 1, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	};
	(void)s;
	(void)timeout_ns;
	const uint8_t *reply = NULL;
	size_t len = 0;
	switch (g_netfs_last_tx) {
	case 100: /* Tversion */
		reply = rversion;
		len = sizeof(rversion);
		break;
	case 104: /* Tattach */
		if (g_netfs_delay_attach) {
			g_netfs_delay_attach = 0;
			return LXP_ERR_TIMEOUT;
		}
		reply = rattach;
		len = sizeof(rattach);
		break;
	case 110: /* Twalk */
		if (g_netfs_eof) {
			g_netfs_eof = 0;
			g_netfs_last_tx = 0;
			*got = 0;
			return LXP_OK;
		}
		reply = rwalk;
		len = sizeof(rwalk);
		break;
	case 24: /* Tlgetattr */
		reply = rlgetattr;
		len = sizeof(rlgetattr);
		break;
	case 12: /* Tlopen */
		reply = rlopen;
		len = sizeof(rlopen);
		break;
	default:
		return LXP_ERR_TIMEOUT;
	}
	g_netfs_last_tx = 0;
	assert_true(len <= n);
	memcpy(b, reply, len);
	*got = len;
	return LXP_OK;
}

static const lxp_net_ops_t g_mock_netfs_net_ops = {
	.sock_open = mock_netfs_sock_open,
	.sock_close = mock_netfs_sock_close,
	.sock_connect = mock_netfs_sock_connect,
	.sock_set_nonblock = mock_netfs_sock_set_nonblock,
	.sock_send = mock_netfs_sock_send,
	.sock_recv = mock_netfs_sock_recv,
};

static int fs_redirect_open(const char *path, unsigned flags, int require_dir,
			    lxp_fs_open_result_t *out)
{
	(void)path;
	(void)flags;
	(void)require_dir;
	(void)out;
	(void)lxp_async_gate_enter(&g_fs_gate, 1u);
	return LXP_ERR_WOULD_BLOCK;
}

static int fs_redirect_unmount(void)
{
	return LXP_OK;
}

static const lxp_fs_ops_t g_fs_redirect_ops = {
	.request_owner = fs_gate_owner,
	.request_cancel = fs_gate_cancel,
	.unmount = fs_redirect_unmount,
	.object_open = fs_redirect_open,
};

static void init_mock_netfs(void)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	g_netfs_last_tx = 0;
	g_netfs_newfid = 0;
	g_netfs_getattr_failures = 0;
	g_netfs_delay_attach = 0;
	g_netfs_eof = 0;
	lxp_async_gate_init(&g_fs_gate);
	lxp_providers_publish(&g_mock_netfs_net_ops, NULL, &g_fs_redirect_ops, NULL);
	const lxp_netfs_config_t netfs_cfg = {
		.mountpoint = "/mnt/pi",
		.server_ip = {127, 0, 0, 1},
		.port = 564,
	};
	assert_int_equal(lxp_netfs_init(&netfs_cfg), LXP_OK);
}

static lxp_proc_t *park_netfs_open(int slot)
{
	make_valid_running_slot(slot, slot);
	lxp_proc_t *proc = &g_lxp_rt.slots[slot].proc;
	lxp_guest_view_t view;
	assert_int_equal(lxp_coordinator_guest_view_begin(slot, &view), LXP_OK);
	assert_int_equal(lxp_netfs_open(proc, "/mnt/pi/file", LXP_O_RDONLY), 0);
	lxp_guest_view_end(&view);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NETFS);
	assert_true(proc->wait.data.io.request >= 0);
	assert_int_equal(lxp_coordinator_park_slot(slot), LXP_OK);
	return proc;
}

static void handle_netfs_owner_exit(void)
{
	unsigned cursor = 0;
	struct lxp_claimed_event event = lxp_coordinator_claim_event(&cursor);
	assert_int_equal(event.type, LXP_EV_EXIT);
	assert_int_equal(event.slot, 1);
	(void)lxp_handle_exit(event.slot);
}

static void check_stopped_netfs_exit(int inflight)
{
	init_mock_netfs();
	lxp_proc_t *owner = park_netfs_open(1);
	int request = owner->wait.data.io.request;
	int oi = owner->wait.data.io.object;
	if (inflight) {
		(void)lxp_scan_blocked(1);
		assert_int_equal(g_netfs_last_tx, 110); /* Twalk awaiting Rwalk */
	}

	lxp_signal_latch(owner, LXP_SIGSTOP);
	assert_true(lxp_scan_blocked(2).progress);
	assert_int_equal(owner->stop_kind, LXP_STOP_PARKED);
	lxp_signal_latch(owner, LXP_SIGKILL);
	assert_true(lxp_scan_blocked(3).progress);
	assert_int_equal(owner->intent.kind, LXP_INTENT_EXIT);
	if (inflight) {
		g_mock.abort_failures = 1;
		handle_netfs_owner_exit();
		assert_true(owner->alive);
		assert_int_equal(owner->wait.kind, LXP_WAIT_NETFS);
		assert_int_equal(owner->wait.data.io.request, request);
	}
	handle_netfs_owner_exit();
	assert_false(owner->alive);
	assert_int_equal(g_mock.resume_calls, 0);

	lxp_proc_t *peer = park_netfs_open(0);
	int peer_oi = peer->wait.data.io.object;
	for (uint64_t t = 4; t <= 12 && !g_mock.resume_calls; t++)
		(void)lxp_scan_blocked(t);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 3);
	assert_int_equal(peer->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(lxp_fd_kind(peer, 3), LXP_FD_NET);
	if (inflight)
		assert_int_equal(lxp_netfs_fstat(oi, NULL, NULL, NULL, NULL), -1);
	else
		assert_int_equal(peer_oi, oi);
	assert_int_equal(lxp_syscall(peer, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	lxp_netfs_shutdown();
	lxp_providers_clear();
}

static void test_queued_netfs_owner_exit(void **state)
{
	(void)state;
	check_stopped_netfs_exit(0);
}

static void test_inflight_netfs_owner_exit(void **state)
{
	(void)state;
	check_stopped_netfs_exit(1);
}

static int complete_mock_open(lxp_proc_t *p, int fd)
{
	assert_int_equal(lxp_netfs_open(p, "/mnt/pi/file", LXP_O_RDONLY), 0);
	int oi = p->wait.data.io.object;
	long rc = -LXP_EAGAIN;
	for (int i = 0; i < 10 && rc == -LXP_EAGAIN; i++)
		rc = lxp_netfs_retry(p);
	assert_int_equal(rc, fd);
	assert_int_equal(lxp_wait_complete(p, LXP_WAIT_NETFS), 0);
	return oi;
}

static void test_netfs_disconnect_discards_queued_clunk(void **state)
{
	(void)state;
	init_mock_netfs();
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	lxp_guest_view_t view;
	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
	complete_mock_open(p, 3);
	uint32_t old_fid = g_netfs_newfid;
	assert_true(old_fid > 0);
	assert_int_equal(lxp_syscall(p, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	assert_true(lxp_netfs_busy());

	/* Guest work runs ahead of the queued Tclunk. Drop the connection mid-walk. */
	assert_int_equal(lxp_netfs_open(p, "/mnt/pi/file", LXP_O_RDONLY), 0);
	assert_int_equal(lxp_netfs_retry(p), -LXP_EAGAIN);
	assert_int_equal(g_netfs_last_tx, 110);
	assert_int_not_equal(g_netfs_newfid, old_fid);
	g_netfs_eof = 1;
	assert_int_equal(lxp_netfs_retry(p), -LXP_EIO);
	assert_int_equal(lxp_wait_complete(p, LXP_WAIT_NETFS), 0);

	/* Queue the replacement before Rattach so it reuses the fid first. */
	g_netfs_delay_attach = 1;
	lxp_netfs_tick(3000000);
	assert_int_equal(g_netfs_last_tx, 104);
	complete_mock_open(p, 3);
	assert_int_equal(g_netfs_newfid, old_fid);
	assert_int_equal(g_netfs_last_tx, 0);
	assert_false(lxp_netfs_busy());

	assert_int_equal(lxp_syscall(p, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	assert_true(lxp_netfs_busy());
	lxp_netfs_tick(3000001);
	assert_int_equal(g_netfs_last_tx, 120); /* Tclunk for the live close */
	lxp_guest_view_end(&view);
	lxp_netfs_shutdown();
	lxp_providers_clear();
}

static void check_netfs_disconnect_temp_fid(int op)
{
	init_mock_netfs();
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *owner = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *peer = &g_lxp_rt.slots[1].proc;
	lxp_guest_view_t view;
	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
#if LXP_ENABLE_NETFS_EXEC
	if (op == LXP_NETFSW_EXECFETCH)
		assert_int_equal(lxp_netfs_exec_fetch(owner, "/mnt/pi/file"), 0);
	else
#endif
		assert_int_equal(lxp_netfs_access(owner, "/mnt/pi/file", 0), 0);
	assert_int_equal(owner->wait.kind, LXP_WAIT_NETFS);
	assert_int_equal(owner->wait.op, op);
	int request = owner->wait.data.io.request;
	assert_true(request >= 0);
	assert_int_equal(lxp_netfs_retry(owner), -LXP_EAGAIN);
	assert_int_equal(g_netfs_last_tx, 110); /* Twalk */
	uint32_t fid = g_netfs_newfid;
	assert_true(fid > 0);
	g_netfs_getattr_failures = 2;
	assert_int_equal(lxp_netfs_retry(owner), -LXP_EAGAIN);
	assert_int_equal(g_netfs_getattr_failures, 1);
	lxp_guest_view_end(&view);

	/* The peer flushes the pending send and reconnects before the owner retries. */
	assert_int_equal(lxp_coordinator_guest_view_begin(1, &view), LXP_OK);
	assert_int_equal(lxp_netfs_open(peer, "/mnt/pi/file", LXP_O_RDONLY), 0);
	assert_int_equal(lxp_netfs_retry(peer), -LXP_EIO);
	assert_int_equal(lxp_wait_complete(peer, LXP_WAIT_NETFS), 0);
	lxp_netfs_tick(3000000);
	complete_mock_open(peer, 3);
	assert_int_equal(g_netfs_newfid, fid);
	assert_false(lxp_netfs_busy());
	lxp_guest_view_end(&view);

	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
	assert_int_equal(owner->wait.data.io.request, request);
	lxp_netfs_cancel(owner);
	assert_int_equal(owner->wait.data.io.request, -1);
	assert_int_equal(lxp_wait_interrupt(owner, LXP_WAIT_NETFS), 0);
	assert_false(lxp_netfs_busy()); /* No Tclunk for the peer's fid. */
	lxp_guest_view_end(&view);

	assert_int_equal(lxp_coordinator_guest_view_begin(1, &view), LXP_OK);
	complete_mock_open(peer, 4);
	assert_true(g_netfs_newfid > 0);
	assert_int_not_equal(g_netfs_newfid, fid);
	assert_int_equal(lxp_syscall(peer, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	assert_true(lxp_netfs_busy());
	assert_int_equal(lxp_syscall(peer, LXP_NR_close, 4, 0, 0, 0, 0, 0), 0);
	lxp_guest_view_end(&view);
	lxp_netfs_shutdown();
	lxp_providers_clear();
}

static void test_netfs_disconnect_stat_fid(void **state)
{
	(void)state;
	check_netfs_disconnect_temp_fid(LXP_NETFSW_STAT);
}

#if LXP_ENABLE_NETFS_EXEC
static void test_netfs_disconnect_exec_fid(void **state)
{
	(void)state;
	check_netfs_disconnect_temp_fid(LXP_NETFSW_EXECFETCH);
}
#endif

static void test_netfs_disconnect_releases_pending_opens(void **state)
{
	(void)state;
	init_mock_netfs();
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *peer = &g_lxp_rt.slots[1].proc;
	lxp_guest_view_t view;
	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
	int installed = complete_mock_open(p, 3);
	uint32_t old_fid = g_netfs_newfid;
	assert_true(old_fid > 0);
	assert_int_equal(lxp_netfs_open(p, "/mnt/pi/file", LXP_O_RDONLY), 0);
	int detached = p->wait.data.io.object;
	assert_int_equal(lxp_netfs_retry(p), -LXP_EAGAIN);
	assert_int_equal(g_netfs_last_tx, 110); /* Twalk awaiting Rwalk */
	lxp_netfs_cancel(p);
	assert_int_equal(lxp_wait_interrupt(p, LXP_WAIT_NETFS), 0);
	assert_int_equal(lxp_netfs_fstat(detached, NULL, NULL, NULL, NULL), 0);
	lxp_guest_view_end(&view);

	/* Leave one failed wait uncollected until its reservation is reused. */
	assert_int_equal(lxp_coordinator_guest_view_begin(1, &view), LXP_OK);
	assert_int_equal(lxp_netfs_open(peer, "/mnt/pi/file", LXP_O_RDONLY), 0);
	int pending = peer->wait.data.io.object;
	lxp_guest_view_end(&view);

	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
	assert_int_equal(lxp_netfs_open(p, "/mnt/pi/file", LXP_O_RDONLY), 0);
	int failed = p->wait.data.io.object;
	g_netfs_eof = 1;
	assert_int_equal(lxp_netfs_retry(p), -LXP_EIO);
	assert_int_equal(lxp_wait_complete(p, LXP_WAIT_NETFS), 0);
	assert_int_equal(lxp_netfs_fstat(detached, NULL, NULL, NULL, NULL), -1);
	assert_int_equal(lxp_netfs_fstat(pending, NULL, NULL, NULL, NULL), -1);
	assert_int_equal(lxp_netfs_fstat(failed, NULL, NULL, NULL, NULL), -1);
	assert_int_equal(lxp_fd_kind(p, 3), LXP_FD_NET);
	assert_int_equal(lxp_netfs_fstat(installed, NULL, NULL, NULL, NULL), 0);
	assert_int_equal(lxp_netfs_read(p, installed, NULL, 0), -LXP_ESTALE);
	lxp_netfs_tick(3000000); /* Advance past the reconnect backoff. */
	assert_int_equal(complete_mock_open(p, 4), detached);
	uint32_t first_fid = g_netfs_newfid;
	assert_int_equal(first_fid, old_fid);
	assert_int_equal(complete_mock_open(p, 5), pending);
	uint32_t second_fid = g_netfs_newfid;
	assert_true(second_fid > 0);
	assert_int_not_equal(second_fid, first_fid);
	lxp_guest_view_end(&view);

	assert_int_equal(lxp_coordinator_guest_view_begin(1, &view), LXP_OK);
	lxp_netfs_cancel(peer);
	assert_int_equal(lxp_wait_interrupt(peer, LXP_WAIT_NETFS), 0);
	lxp_guest_view_end(&view);
	assert_int_equal(lxp_netfs_fstat(pending, NULL, NULL, NULL, NULL), 0);

	/* Closing the stale fd frees its slot, but fd 4 now owns its fid. */
	assert_int_equal(lxp_coordinator_guest_view_begin(0, &view), LXP_OK);
	assert_int_equal(lxp_syscall(p, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_netfs_fstat(installed, NULL, NULL, NULL, NULL), -1);
	assert_false(lxp_netfs_busy());
	assert_int_equal(complete_mock_open(p, 3), installed);
	assert_true(g_netfs_newfid > 0);
	assert_int_not_equal(g_netfs_newfid, first_fid);
	assert_int_not_equal(g_netfs_newfid, second_fid);
	for (int fd = 3; fd <= 5; fd++)
		assert_int_equal(lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_true(lxp_netfs_busy()); /* Live closes queue Tclunk. */
	lxp_guest_view_end(&view);
	lxp_netfs_shutdown();
	lxp_providers_clear();
}

/* When a parked hostfs open replays into netfs after a path redirect, wait
 * ownership transfers to netfs without resuming the guest with a false fd 0;
 * netfs then delivers the real descriptor once its 9P open completes. */
static void test_hostfs_open_replay_handoff_to_netfs(void **state)
{
	(void)state;
	init_mock_netfs();

	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->mm->region_lo = (uintptr_t)g_mock_regions[0];
	proc->mm->region_hi = proc->mm->region_lo + sizeof(g_mock_regions[0]);
	char *p_link = (char *)g_mock_regions[0];
	char *p_host = p_link + 32;
	char *p_net = p_link + 64;
	strcpy(p_link, "/link");
	strcpy(p_host, "/data/hello");
	strcpy(p_net, "/mnt/pi/file");

	assert_int_not_equal(lxp_fd_kind(proc, 0), LXP_FD_FREE);
	assert_int_equal(lxp_fd_kind(proc, 3), LXP_FD_FREE);
	assert_int_equal(lxp_syscall(proc, LXP_NR_symlink, (long)(uintptr_t)p_host,
				     (long)(uintptr_t)p_link, 0, 0, 0, 0),
			 0);

	long rc = lxp_syscall(proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)p_link,
			      LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(proc->wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(proc->wait.data.hostfs.open_fd, 4);
	assert_int_equal(lxp_hostfs_unmount(NULL, "/data"), -LXP_EBUSY);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);

	/* Redirect /link to netfs while slot 0 is parked, then complete the hostfs gate. */
	make_valid_running_slot(1, 1);
	lxp_proc_t *peer = &g_lxp_rt.slots[1].proc;
	peer->mm->region_lo = (uintptr_t)g_mock_regions[1];
	peer->mm->region_hi = peer->mm->region_lo + sizeof(g_mock_regions[1]);
	char *q_link = (char *)g_mock_regions[1];
	char *q_net = q_link + 32;
	strcpy(q_link, "/link");
	strcpy(q_net, "/mnt/pi/file");
	assert_int_equal(lxp_syscall(peer, LXP_NR_unlink, (long)(uintptr_t)q_link, 0, 0, 0, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(peer, LXP_NR_symlink, (long)(uintptr_t)q_net,
				     (long)(uintptr_t)q_link, 0, 0, 0, 0),
			 0);
	assert_int_equal(lxp_async_gate_complete(&g_fs_gate), LXP_ASYNC_GATE_WAKE);

	lxp_fs_completion_ready(&g_mock_eng);
	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_false(g_lxp_rt.slots[0].runnable);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NETFS);
	assert_int_equal(lxp_fd_kind(proc, 3), LXP_FD_FREE);
	assert_int_equal(lxp_hostfs_unmount(NULL, "/data"), 0);
	lxp_async_gate_select(&g_fs_gate, 99u);
	assert_int_equal(lxp_async_gate_enter(&g_fs_gate, 1u), LXP_ASYNC_GATE_SUBMIT);

	/* Netfs owns completion and resumes slot 0 exactly once with the real fd 3. */
	for (uint64_t t = 2; t <= 10 && g_mock.resume_calls == 0; t++)
		(void)lxp_scan_blocked(t);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 3);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_true(g_lxp_rt.slots[0].runnable);
	assert_int_equal(lxp_fd_kind(proc, 3), LXP_FD_NET);

	assert_int_equal(lxp_syscall(proc, LXP_NR_close, 3, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(peer, LXP_NR_unlink, (long)(uintptr_t)q_link, 0, 0, 0, 0, 0),
			 0);
	lxp_netfs_shutdown();
	lxp_hostfs_runtime_reset();
	lxp_providers_clear();
}
#endif
#endif

#if LXP_ENABLE_DEV
static int g_dev_ready;
static int g_dev_cancels;
static long pending_dev_read(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, void *buf,
			     size_t len)
{
	(void)d;
	(void)o;
	(void)p;
	(void)buf;
	return g_dev_ready ? (long)len : -LXP_EAGAIN;
}
static void pending_dev_cancel(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p)
{
	(void)d;
	(void)o;
	(void)p;
	g_dev_cancels++;
}
static const struct lxp_dev_ops g_pending_dev_ops = {.read = pending_dev_read,
						     .cancel = pending_dev_cancel};

static int park_device_read(unsigned mode)
{
	static char buf[4];
	g_dev_ready = 0;
	g_lxp_rt.cfg = &g_mock_cfg;
	const struct lxp_dev dev = {
		.path = "/dev/pending", .ops = &g_pending_dev_ops, .mode = mode};
	assert_int_equal(lxp_dev_register(&dev), 0);
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	long oi = lxp_dev_open_new(proc, lxp_dev_lookup("/dev/pending"), LXP_O_RDONLY);
	assert_true(oi >= 0);
	assert_int_equal(lxp_dev_read(proc, (int)oi, buf, sizeof(buf)), 0);
	assert_int_equal(proc->wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	return (int)oi;
}

static void check_raw_read_result(int result)
{
	int oi = park_device_read(LXP_S_IFBLK);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGUSR1] = 0x1234;
	proc->sighand->restorer = 0x5678;
	proc->sighand->restart = lxp_sig_bit(LXP_SIGUSR1);
	g_lxp_rt.slots[0].resume.pc = 0x2221;
	g_lxp_rt.slots[0].resume.r4_11[3] = LXP_NR_read;
	lxp_signal_latch(proc, LXP_SIGUSR1);
	(void)lxp_scan_blocked(1);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(proc->wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGUSR1));

	if (result < 0)
		lxp_dev_close(oi);
	else
		g_dev_ready = 1;
	assert_true(lxp_scan_blocked(1).progress);
	if (result >= 0)
		lxp_dev_close(oi);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, result);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(proc->pending_sigs, 0);
	assert_null(proc->guest_view);
}

static void test_raw_read_handler(void **state)
{
	(void)state;
	check_raw_read_result(4);
}

static void test_raw_read_closed_handler(void **state)
{
	(void)state;
	check_raw_read_result(-LXP_EBADF);
}

/* SIGKILL to a task stopped in a device wait (^Z, then kill -9). */
static void test_device_wait_exit_cancels_request(void **state)
{
	(void)state;
	int oi = park_device_read(0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->stopped = 1;
	proc->stop_kind = LXP_STOP_PARKED;
	proc->stop_sig = LXP_SIGTSTP;
	lxp_signal_latch(proc, LXP_SIGKILL);
	g_dev_cancels = 0;
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->intent.kind, LXP_INTENT_EXIT);
	(void)lxp_handle_exit(0);
	assert_int_equal(g_dev_cancels, 1);
	lxp_dev_close((int)oi);
}
#endif

/* kill(-pgid)/kill(0) target a PROCESS GROUP, not every proc — the fix for `kill %job` (and
 * fg's SIGCONT) no longer nuking unrelated daemons like inetd. */
static void test_kill_targets_process_group(void **state)
{
	(void)state;
	/* pid / pgid layout: init(1,1) shell(2,2) cmd1(3,3) cmd2(4,3 — cmd1's group) inetd(5,5) */
	const int pid[5] = {1, 2, 3, 4, 5};
	const int pgid[5] = {1, 2, 3, 3, 5};
	for (int i = 0; i < 5; i++) {
		g_lxp_rt.slots[i].proc.alive = 1;
		g_lxp_rt.slots[i].proc.pid = pid[i];
		g_lxp_rt.slots[i].proc.group->pgid = pgid[i];
	}
	lxp_proc_t *shell = &g_lxp_rt.slots[1].proc; /* the sender */
	const uint64_t bit = lxp_sig_bit(LXP_SIGTERM);

	/* shell: kill(-3, SIGTERM) -> process group 3 = {cmd1 pid3, cmd2 pid4} only. */
	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = (uint32_t)(-3); /* target = -pgid */
	f.r[1] = LXP_SIGTERM;
	lxp_trap_dispatch(&f, shell);
	assert_int_equal((int32_t)f.r[0], 0);		      /* a target was found */
	assert_true(g_lxp_rt.slots[2].proc.pending_sigs & bit);  /* cmd1 (pgid 3) */
	assert_true(g_lxp_rt.slots[3].proc.pending_sigs & bit);  /* cmd2 (pgid 3) */
	assert_false(g_lxp_rt.slots[0].proc.pending_sigs & bit); /* init untouched */
	assert_false(g_lxp_rt.slots[1].proc.pending_sigs & bit); /* the sender itself */
	assert_false(g_lxp_rt.slots[4].proc.pending_sigs &
		     bit); /* inetd (pgid 5) — the old broadcast bug */

	/* kill(0, SIGTERM) targets the SENDER's own group (pgid 2); put inetd in it. */
	for (int i = 0; i < 5; i++)
		g_lxp_rt.slots[i].proc.pending_sigs = 0;
	g_lxp_rt.slots[4].proc.group->pgid = 2;
	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = 0; /* caller's process group */
	f.r[1] = LXP_SIGTERM;
	lxp_trap_dispatch(&f, shell);
	assert_true(g_lxp_rt.slots[4].proc.pending_sigs & bit);  /* the group peer */
	assert_false(g_lxp_rt.slots[2].proc.pending_sigs & bit); /* pgid 3, not in group 2 */
}

/* A group target includes the caller when it is in that group: `sh -c 'kill 0'` running alone
 * in its job's group must signal itself, not fail with ESRCH. Signal 0 to oneself succeeds. */
static void test_kill_group_includes_caller(void **state)
{
	(void)state;
	/* init(1,1) and a lone shell(2,2): no other process shares the shell's group. */
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->pgid = 1;
	lxp_proc_t *shell = &g_lxp_rt.slots[1].proc;
	shell->alive = 1;
	shell->pid = 2;
	shell->group->pgid = 2;

	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = 0; /* kill(0, 0): probe the caller's own group */
	f.r[1] = 0;
	lxp_trap_dispatch(&f, shell);
	assert_int_equal((int32_t)f.r[0], 0);

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = 2; /* kill(getpid(), 0) */
	f.r[1] = 0;
	lxp_trap_dispatch(&f, shell);
	assert_int_equal((int32_t)f.r[0], 0);

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = (uint32_t)-1; /* the broadcast leaves the caller out; only init is left */
	f.r[1] = LXP_SIGTERM;
	lxp_trap_dispatch(&f, shell);
	assert_int_equal((int32_t)f.r[0], -LXP_ESRCH);
	assert_int_equal(shell->exit_status, 0);

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_kill;
	f.r[0] = 0; /* kill(0, SIGTERM) with the default action terminates the caller */
	f.r[1] = LXP_SIGTERM;
	lxp_trap_dispatch(&f, shell);
	assert_int_equal(shell->exit_status, 128 + LXP_SIGTERM);
	assert_false(g_lxp_rt.slots[0].proc.pending_sigs & lxp_sig_bit(LXP_SIGTERM));
}

static long trap_call(lxp_proc_t *caller, long nr, long a0, long a1, long a2)
{
	struct lxp_frame f;
	memset(&f, 0, sizeof(f));
	f.r[7] = (uint32_t)nr;
	f.r[0] = (uint32_t)a0;
	f.r[1] = (uint32_t)a1;
	f.r[2] = (uint32_t)a2;
	lxp_trap_dispatch(&f, caller);
	return (int32_t)f.r[0];
}

/* Three running tasks, pids 1..3; returns the caller, pid 2. */
static lxp_proc_t *three_tasks(void)
{
	for (int s = 0; s < 3; s++)
		make_valid_running_slot(s, s);
	return &g_lxp_rt.slots[1].proc;
}

static void test_signal_uid_checks(void **state)
{
	(void)state;
	lxp_proc_t *sender = three_tasks(), *target = &g_lxp_rt.slots[2].proc;
	sender->group->uid = (struct lxp_ids){10, 11, 12};
	/* Neither the sender's saved ID nor the target's effective ID counts. */
	target->group->uid = (struct lxp_ids){12, 10, 13};
	target->stopped = 1;
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, 0, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, LXP_SIGCONT, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_tkill, 3, LXP_SIGKILL, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_tgkill, 3, 3, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_tgkill, 4, 3, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, LXP_NSIG, 0), -LXP_EINVAL);
	assert_true(target->stopped);
	for (uint32_t id = 10; id <= 11; id++) {
		target->group->uid = (struct lxp_ids){id, 14, 13};
		assert_int_equal(trap_call(sender, LXP_NR_kill, 3, 0, 0), 0);
		target->group->uid = (struct lxp_ids){13, 14, id};
		assert_int_equal(trap_call(sender, LXP_NR_tkill, 3, 0, 0), 0);
	}
	assert_int_equal(g_mock.event_posts, 0);
	assert_int_equal(target->pending_sigs, 0);
	assert_int_equal(trap_call(sender, LXP_NR_tgkill, 3, 3, LXP_SIGCONT), 0);
	assert_true(target->pending_sigs & lxp_sig_bit(LXP_SIGCONT));
	sender->group->uid.effective = 0;
	target->group->uid.saved = 13;
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, LXP_SIGINT, 0), 0);
	assert_true(target->pending_sigs & lxp_sig_bit(LXP_SIGINT));
	lxp_proc_group_put(target);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, LXP_SIGINT, 0), -LXP_ESRCH);
}

static void test_signal_group_permissions(void **state)
{
	(void)state;
	lxp_proc_t *sender = three_tasks(), *denied = &g_lxp_rt.slots[2].proc;
	sender->group->uid = (struct lxp_ids){10, 11, 12};
	sender->group->pgid = 2;
	denied->group->pgid = 3;
	assert_int_equal(trap_call(sender, LXP_NR_kill, -3, LXP_SIGINT, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, -1, 0, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, -4, 0, 0), -LXP_ESRCH);
	/* Inline self delivery succeeds even when every other member is denied. */
	denied->group->pgid = 2;
	sender->sig_blocked = lxp_sig_bit(LXP_SIGINT);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 0, LXP_SIGINT, 0), 0);
	assert_int_equal(sender->pending_sigs, sender->sig_blocked);
	assert_int_equal(g_mock.event_posts, 0);

	lxp_proc_t *peer = &g_lxp_rt.slots[3].proc;
	peer->alive = 1;
	peer->pid = 4;
	peer->group->uid.real = 11;
	peer->group->pgid = denied->group->pgid = 3;
	assert_int_equal(trap_call(sender, LXP_NR_kill, -3, LXP_SIGUSR1, 0), 0);
	assert_int_equal(trap_call(sender, LXP_NR_kill, -1, LXP_SIGUSR2, 0), 0);
	assert_int_equal(peer->pending_sigs, lxp_sig_bit(LXP_SIGUSR1) | lxp_sig_bit(LXP_SIGUSR2));
	assert_int_equal(denied->pending_sigs, 0);
	assert_int_equal(lxp_signal_process_group(3, LXP_SIGINT), 2);
	assert_true(denied->pending_sigs & lxp_sig_bit(LXP_SIGINT));
}

static void test_shutdown_permissions(void **state)
{
	(void)state;
	lxp_proc_t *sender = three_tasks();
	lxp_reset_halt_request();
	sender->group->uid = (struct lxp_ids){0, 11, 0};
	assert_int_equal(trap_call(sender, LXP_NR_kill, 1, LXP_SIGUSR1, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 1, LXP_SIGUSR2, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 1, LXP_SIGTERM, 0), -LXP_EPERM);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 1, 0, 0), -LXP_ESRCH);
	assert_false(lxp_halt_requested());
	sender->group->uid.effective = 0;
	assert_int_equal(trap_call(sender, LXP_NR_kill, 1, LXP_SIGTERM, 0), 0);
	assert_true(lxp_halt_requested());
	lxp_reset_halt_request();
}

static void test_reboot_permissions(void **state)
{
	(void)state;
	lxp_proc_t *sender = three_tasks();
	lxp_reset_halt_request();
	sender->group->uid = (struct lxp_ids){0, 11, 0};
	assert_int_equal(trap_call(sender, LXP_NR_reboot, 0, 0, 0x01234567), -LXP_EPERM);
	assert_false(lxp_halt_requested());
	assert_int_equal(sender->intent.kind, LXP_INTENT_NONE);
	sender->group->uid.effective = 0;
	trap_call(sender, LXP_NR_reboot, 0, 0, 0x01234567);
	assert_true(lxp_halt_requested());
	assert_int_equal(sender->intent.kind, LXP_INTENT_EXIT);
	lxp_reset_halt_request();
}

static void test_signal_sources(void **state)
{
	(void)state;
	lxp_proc_t *sender = three_tasks(), *target = &g_lxp_rt.slots[2].proc;
	struct lxp_signal_source *taken = &lxp_signal_sources(target)->taken;
	sender->group->tgid = 70001;
	sender->group->uid.real = 0xabcdef01u;
	target->sig_blocked = lxp_sig_bit(LXP_SIGCHLD) | lxp_sig_bit(64);
	assert_int_equal(trap_call(sender, LXP_NR_kill, 3, LXP_SIGCHLD, 0), 0);
	assert_int_equal(trap_call(sender, LXP_NR_tgkill, 3, 3, 64), 0);
	assert_int_equal(trap_call(target, LXP_NR_tkill, 3, LXP_SIGCHLD, 0), 0);
	sender->alive = 0;
	sender->group->tgid = 9;
	sender->group->uid.real = 10;
	assert_int_equal(lxp_pending_take(target), 0);
	target->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(target), LXP_SIGCHLD);
	/* A second arrival before handler entry must leave the snapshot intact. */
	lxp_reap_to_parent(3, 42, 3, 0, LXP_SIGTERM, LXP_SIGCHLD, 0, 0);
	assert_int_equal(taken->pid, 70001);
	assert_int_equal(taken->uid, 0xabcdef01u);
	assert_int_equal(taken->code, 0);
	assert_int_equal(taken->status, 0);
	assert_int_equal(lxp_pending_take(target), LXP_SIGCHLD);
	assert_int_equal(taken->pid, 42);
	assert_int_equal(taken->code, 2);
	assert_int_equal(taken->status, LXP_SIGTERM);
	assert_int_equal(lxp_pending_take(target), 64);
	assert_int_equal(taken->pid, 70001);
	assert_int_equal(taken->uid, 0xabcdef01u);
	assert_int_equal(taken->code, -6);

	target->sig_blocked = lxp_sig_bit(LXP_SIGCHLD);
	assert_int_equal(trap_call(target, LXP_NR_tkill, 3, LXP_SIGCHLD, 0), 0);
	/* Keep SIGINT pending while inspecting the coalesced SIGCHLD source. */
	target->sig_blocked = lxp_sig_bit(LXP_SIGINT);
	lxp_signal_latch(target, LXP_SIGINT);
	assert_int_equal(trap_call(target, LXP_NR_kill, 3, LXP_SIGCHLD, 0), 0);
	assert_int_equal(taken->pid, 3);
	assert_int_equal(taken->code, -6);
	assert_int_equal(target->pending_sigs, lxp_sig_bit(LXP_SIGINT));
	lxp_signal_discard(target, LXP_SIGINT);
	target->sig_blocked = 0;
	assert_int_equal(trap_call(target, LXP_NR_kill, 3, LXP_SIGCHLD, 0), 0);
	assert_int_equal(taken->pid, 3);
	assert_int_equal(taken->code, 0);
	assert_int_equal(trap_call(target, LXP_NR_kill, 3, 0, 0), 0);
	assert_int_equal(target->pending_sigs, 0);
	target->sig_blocked = lxp_sig_bit(LXP_SIGINT);
	assert_int_equal(trap_call(target, LXP_NR_tkill, 3, LXP_SIGINT, 0), 0);
	target->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(target), LXP_SIGINT);
	assert_int_equal(taken->pid, 3);
	assert_int_equal(taken->code, -6);
}

static void test_signal_source_bounds(void **state)
{
	(void)state;
	lxp_proc_t outside = {0};
	assert_null(lxp_signal_sources(&outside));
	lxp_proc_t *p = lxp_slot_proc(LXP_NSLOT - 1);
	struct lxp_signal_sources *sources = lxp_signal_sources(p);
	struct lxp_signal_source source = {.uid = 123};
	lxp_signal_latch_from(p, 0, source);
	lxp_signal_latch_from(p, LXP_NSIG, source);
	assert_int_equal(p->pending_sigs, 0);
	lxp_signal_latch_from(p, 1, source);
	assert_int_equal(lxp_pending_take(p), 1);
	assert_int_equal(sources->taken.uid, 123);
	reset_state(NULL);
	assert_int_equal(sources->taken.uid, 0);
	assert_int_equal(sources->uid[0], 0);
}

/* tkill signals the task with that tid, not the caller. */
static void test_tkill_targets_tid(void **state)
{
	(void)state;
	lxp_proc_t *caller = three_tasks(), *target = &g_lxp_rt.slots[2].proc;
	const uint64_t bit = lxp_sig_bit(LXP_SIGUSR1);
	assert_int_equal(trap_call(caller, LXP_NR_tkill, 3, LXP_SIGUSR1, 0), 0);
	assert_true(target->pending_sigs & bit);
	assert_false(caller->pending_sigs & bit);
	assert_int_not_equal(caller->intent.kind, LXP_INTENT_EXIT);
}

static void test_tkill_rejects_bad_tid(void **state)
{
	(void)state;
	lxp_proc_t *caller = three_tasks();
	assert_int_equal(trap_call(caller, LXP_NR_tgkill, 7, 3, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(caller, LXP_NR_tkill, 99, 0, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(caller, LXP_NR_tkill, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(caller, LXP_NR_tkill, 3, LXP_NSIG, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(caller, LXP_NR_tgkill, 0, 3, 0), -LXP_EINVAL);
}

/* A task signalling itself (LinuxThreads raise()) still takes the signal inline. */
static void test_tkill_self_is_inline(void **state)
{
	(void)state;
	lxp_proc_t *caller = three_tasks();
	assert_int_equal(trap_call(caller, LXP_NR_tkill, 2, 0, 0), 0);
	trap_call(caller, LXP_NR_tkill, 2, LXP_SIGUSR1, 0);
	assert_int_equal(caller->exit_status, 128 + LXP_SIGUSR1);
	assert_false(caller->pending_sigs & lxp_sig_bit(LXP_SIGUSR1));
}

/* tgkill names one thread of a group: the non-leader, not its leader. */
static void test_tgkill_targets_thread_in_group(void **state)
{
	(void)state;
	for (int s = 0; s < 3; s++)
		make_valid_running_slot(s, s);
	lxp_proc_t *caller = &g_lxp_rt.slots[0].proc, *leader = &g_lxp_rt.slots[1].proc;
	lxp_proc_t *thread = &g_lxp_rt.slots[2].proc;
	caller->pid = caller->group->tgid = 5;
	leader->pid = leader->group->tgid = 10;
	lxp_proc_group_put(thread);
	assert_int_equal(lxp_proc_group_fork(thread, leader, LXP_CLONE_THREAD, 11), 0);
	thread->pid = 11;
	const uint64_t bit = lxp_sig_bit(LXP_SIGUSR1);
	assert_int_equal(trap_call(caller, LXP_NR_tgkill, 10, 11, LXP_SIGUSR1), 0);
	assert_true(thread->pending_sigs & bit);
	assert_false(leader->pending_sigs & bit);
	assert_false(caller->pending_sigs & bit);
	/* The thread's own tid is not its group's id. */
	assert_int_equal(trap_call(caller, LXP_NR_tgkill, 11, 11, LXP_SIGUSR1), -LXP_ESRCH);
	/* set_tid_address reports the caller's own tid. */
	assert_int_equal(lxp_syscall(thread, LXP_NR_set_tid_address, 0, 0, 0, 0, 0, 0), 11);
}

static void test_setpgid_validates_group(void **state)
{
	(void)state;
	lxp_proc_t *caller = three_tasks(), *peer = &g_lxp_rt.slots[2].proc;
	caller->group->pgid = 42;
	peer->group->pgid = 43;

	assert_int_equal(trap_call(caller, LXP_NR_setpgid, 0, -1, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(caller, LXP_NR_getpgrp, 0, 0, 0), 42);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, caller->pid, INT32_MIN, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(caller, LXP_NR_getpgrp, 0, 0, 0), 42);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, peer->pid, -1, 0), -LXP_EINVAL);
	assert_int_equal(caller->group->pgid, 42);
	assert_int_equal(peer->group->pgid, 43);

	assert_int_equal(trap_call(caller, LXP_NR_setpgid, peer->pid, 44, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, -1, 0, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, -1, 1, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, 99, 0, 0), -LXP_ESRCH);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, 99, -1, 0), -LXP_EINVAL);
	assert_int_equal(caller->group->pgid, 42);
	assert_int_equal(peer->group->pgid, 43);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, 0, 0, 0), 0);
	assert_int_equal(caller->group->pgid, caller->pid);
	assert_int_equal(trap_call(caller, LXP_NR_setpgid, caller->pid, INT32_MAX, 0), 0);
	assert_int_equal(caller->group->pgid, INT32_MAX);
}

static void test_setpgid_from_nonleader(void **state)
{
	(void)state;
	lxp_proc_t *leader = three_tasks(), *thread = &g_lxp_rt.slots[2].proc;
	lxp_proc_group_put(thread);
	assert_int_equal(lxp_proc_group_fork(thread, leader, LXP_CLONE_THREAD, 3), 0);

	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 0, 0, 0), 0);
	assert_int_equal(trap_call(leader, LXP_NR_getpgrp, 0, 0, 0), 2);
	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 2, 42, 0), 0);
	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 3, 0, 0), -LXP_EINVAL);
	assert_int_equal(trap_call(leader, LXP_NR_getpgrp, 0, 0, 0), 42);
}

static void test_setpgid_child_from_parent_thread(void **state)
{
	(void)state;
	lxp_proc_t *thread = three_tasks(), *parent = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *child = &g_lxp_rt.slots[2].proc;
	lxp_proc_group_put(thread);
	assert_int_equal(lxp_proc_group_fork(thread, parent, LXP_CLONE_THREAD, 2), 0);
	lxp_proc_group_put(child);
	assert_int_equal(lxp_proc_group_fork(child, thread, LXP_SIGCHLD, 3), 0);
	child->group->parent_execd = 1;

	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 3, 0, 0), 0);
	assert_int_equal(child->group->pgid, 3);
	assert_int_equal(parent->group->pgid, 1);
	/* Only a nonleader survives in the child process. */
	child->pid = 4;
	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 4, 1, 0), -LXP_EINVAL);
	assert_int_equal(child->group->pgid, 3);
	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 3, 1, 0), 0);
	assert_int_equal(child->group->pgid, 1);
	child->alive = 0;
	assert_int_equal(trap_call(thread, LXP_NR_setpgid, 3, 0, 0), -LXP_ESRCH);
	assert_int_equal(child->group->pgid, 1);
}

/* setpgid(0,pgid)/getpgrp track a real per-proc group; setsid makes the caller a leader. */
static void test_setpgid_getpgrp_track_group(void **state)
{
	(void)state;
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->alive = 1;
	p->pid = p->group->tgid = 7;
	p->group->pgid = 7;
	struct lxp_frame f;

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_getpgrp;
	lxp_trap_dispatch(&f, p);
	assert_int_equal((int32_t)f.r[0], 7); /* getpgrp -> current group */

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_setpgid;
	f.r[0] = 0;  /* self */
	f.r[1] = 42; /* pgid */
	lxp_trap_dispatch(&f, p);
	assert_int_equal((int32_t)f.r[0], 0);
	assert_int_equal(p->group->pgid, 42); /* setpgid(0,42) joined group 42 */

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_getpgrp;
	lxp_trap_dispatch(&f, p);
	assert_int_equal((int32_t)f.r[0], 42); /* getpgrp reflects it */

	memset(&f, 0, sizeof(f));
	f.r[7] = LXP_NR_setsid;
	lxp_trap_dispatch(&f, p);
	assert_int_equal((int32_t)f.r[0], 7); /* setsid -> pgid = pid */
	assert_int_equal(p->group->pgid, 7);
}

static void test_running_stop_parks_at_boundary_and_continues(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->pid = 7;
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	proc->pending_sigs = lxp_sig_bit(LXP_SIGSTOP);

	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_true(proc->stopped);
	assert_int_equal(proc->stop_kind, LXP_STOP_READY);
	assert_int_equal(proc->stop_sig, LXP_SIGSTOP);
	assert_int_equal(proc->stop_r0, proc->pid);
	assert_int_equal(g_mock.park_prepare_calls, 1);
	assert_true(lxp_primary_slot_pending(0));

	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	assert_int_equal(claimed.slot, 0);
	assert_int_equal(claimed.type, LXP_EV_STOP);
	lxp_signal_latch(proc, LXP_SIGSTOP);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	lxp_signal_latch(proc, LXP_SIGCONT);
	/* The primary event has been claimed, but the native task is still running. */
	(void)lxp_scan_blocked(1);
	assert_true(proc->stopped);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGCONT));
	assert_int_equal(g_mock.resume_calls, 0);
	int next_pid = 8;
	struct lxp_primary_result primary = lxp_handle_primary_event(
		claimed.slot, claimed.type, &next_pid);
	assert_int_equal(primary.flow, LXP_PRIMARY_HANDLED);
	assert_int_equal(g_mock.park_calls, 1);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_false(g_lxp_rt.slots[0].runnable);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_int_equal(proc->stop_kind, LXP_STOP_NONE);
	assert_int_equal(proc->stop_sig, 0);
	assert_int_equal(proc->stop_r0, 0);
	assert_int_equal(proc->pending_sigs, 0);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, proc->pid);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_RUNNING);
	assert_true(g_lxp_rt.slots[0].runnable);
	assert_int_equal(lxp_validate_world(NULL), LXP_OK);
}

static void test_stop_continue_publication_preserves_generation_order(void **state)
{
	(void)state;
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;

	lxp_signal_latch(proc, LXP_SIGCONT);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGTSTP));

	proc->pending_sigs = 0;
	lxp_signal_latch(proc, LXP_SIGSTOP);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGCONT));

	proc->pending_sigs = lxp_sig_bit(LXP_SIGKILL);
	lxp_signal_latch(proc, LXP_SIGSTOP);
	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGCONT));
}

static void test_caught_sigcont_runs_after_boundary_resume(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->pid = 7;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	frame.r[14] = 0xaaaau;
	frame.r[15] = 0x1110u;
	frame.xpsr = 1u << 24;
	lxp_signal_latch(proc, LXP_SIGSTOP);

	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	int next_pid = 8;
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, &next_pid);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);

	lxp_signal_latch(proc, LXP_SIGCONT);
	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCONT);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u);
	assert_int_equal(g_lxp_rt.slots[0].resume.lr, 0x5679u);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, proc->pid);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x1111u);
	assert_int_equal(g_lxp_sig_save[0].frame[0].lr, 0xaaaau);
}

static void test_caught_sigcont_interrupts_parked_wait(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	g_lxp_rt.slots[0].resume.pc = 0x2221u;
	assert_int_equal(lxp_wait_begin(proc,
					&(lxp_wait_t){
						.kind = LXP_WAIT_TIMER,
						.data.timer.deadline_us = 1000,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGSTOP);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_true(proc->stopped);
	assert_int_equal(proc->stop_kind, LXP_STOP_PARKED);
	assert_int_equal(g_mock.resume_calls, 0);

	lxp_signal_latch_from(proc, LXP_SIGCONT, (struct lxp_signal_source){.pid = 42});
	scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 42);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCONT);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221u);
}

/* Park slot 0 in a @p kind wait whose svc (issued with r0 = 5) sits before pc 0x2221, latch
 * a caught SIGCHLD whose handler has SA_RESTART when @p restart, and run the blocked scan:
 * the handler is entered with the interrupted call's return frame saved. */
static void interrupt_parked_wait(lxp_wait_kind_t kind, int restart)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGCHLD] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	if (restart)
		proc->sighand->restart |= lxp_sig_bit(LXP_SIGCHLD);
	g_lxp_rt.slots[0].resume.pc = 0x2221u;
	g_lxp_rt.slots[0].resume.r4_11[3] = LXP_NR_read; /* r7: the syscall number */
	g_lxp_rt.slots[0].syscall_r0 = 5u;
	lxp_wait_t wait = {.kind = kind};
	if (kind == LXP_WAIT_TIMER)
		wait.data.timer.deadline_us = 1000;
	assert_int_equal(lxp_wait_begin(proc, &wait), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGCHLD);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u); /* in the handler */
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
}

/* With SA_RESTART, the handler returns into the svc of an interrupted read with its first
 * argument, so the read is issued again (Linux restarts it); a shell reading a command
 * substitution's output is not cut short by the child's SIGCHLD. */
static void test_sa_restart_reissues_an_interrupted_read(void **state)
{
	(void)state;
	interrupt_parked_wait(LXP_WAIT_PIPE, 1);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 5u);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x221fu);
	/* The restorer clobbers r7, so the frame carries the number the svc needs. */
	assert_int_equal(g_lxp_sig_save[0].frame[0].r7, LXP_NR_read);
}

static void test_interrupted_read_without_sa_restart_is_eintr(void **state)
{
	(void)state;
	interrupt_parked_wait(LXP_WAIT_PIPE, 0);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221u);
}

/* A sleep, like poll and sigsuspend, returns EINTR whatever the handler's flags. */
static void test_sa_restart_does_not_restart_a_sleep(void **state)
{
	(void)state;
	interrupt_parked_wait(LXP_WAIT_TIMER, 1);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221u);
}

static void test_blocked_caught_sigcont_resumes_boundary_but_stays_pending(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->pid = 7;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGCONT);
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	frame.r[15] = 0x1110u;
	frame.xpsr = 1u << 24;
	lxp_signal_latch(proc, LXP_SIGSTOP);

	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	unsigned cursor = 0;
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	int next_pid = 8;
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, &next_pid);
	lxp_signal_latch(proc, LXP_SIGCONT);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGCONT));
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, proc->pid);
	assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1111u);
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

/* A valid GID can have the same bits as Linux's internal restart code. */
static void check_completed_gid(void **state, int restart)
{
	for (int stopped = 0; stopped <= 1; stopped++) {
		reset_state(state);
		g_lxp_rt.cfg = &g_mock_cfg;
		make_valid_running_slot(0, 0);
		lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
		assert_int_equal(lxp_syscall(proc, LXP_NR_setgid32, -512, 0, 0, 0, 0, 0), 0);
		int32_t result = (int32_t)lxp_syscall(proc, LXP_NR_getgid32, 0, 0, 0, 0, 0, 0);
		assert_int_equal(result, -512);
		int sig = stopped ? LXP_SIGCONT : LXP_SIGUSR1;
		proc->sighand->handler[sig] = 0x1234;
		proc->sighand->restorer = 0x5678;
		if (restart)
			proc->sighand->restart = lxp_sig_bit(sig);
		assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
		g_lxp_rt.slots[0].resume.pc = 0x2221;
		lxp_signal_latch(proc, stopped ? LXP_SIGSTOP : sig);
		lxp_complete_parked_call(lxp_slot_ref_at(0), result);
		if (stopped) {
			assert_true(proc->stopped);
			assert_int_equal(proc->stop_r0, result);
			lxp_signal_latch(proc, sig);
			assert_true(lxp_scan_blocked(1).progress);
		}
		assert_int_equal(g_mock.resume_r0, sig);
		assert_int_equal(g_lxp_sig_save[0].depth, 1);
		assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2221);
		assert_int_equal(g_lxp_sig_save[0].frame[0].r0, (uint32_t)result);
	}
}

static void test_completed_gid(void **state)
{
	check_completed_gid(state, 0);
}

static void test_completed_gid_sa_restart(void **state)
{
	check_completed_gid(state, 1);
}

static void test_masked_cont_delivers_other_signal(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234;
	proc->sighand->handler[LXP_SIGINT] = LXP_SIG_IGN;
	proc->sighand->handler[LXP_SIGUSR1] = 0x3456;
	proc->sighand->restorer = 0x5678;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGCONT);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	proc->stopped = 1;
	proc->stop_kind = LXP_STOP_READY;
	proc->stop_r0 = 7;
	lxp_signal_latch(proc, LXP_SIGINT);
	lxp_signal_latch_from(proc, LXP_SIGUSR1, (struct lxp_signal_source){.pid = 42});
	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_false(proc->stopped);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGCONT));
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 42);
	assert_int_equal(g_lxp_sig_save[0].frame[0].r0, 7);
}

static void test_blocked_caught_sigcont_keeps_parked_wait(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234u;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGCONT);
	assert_int_equal(lxp_wait_begin(proc,
					&(lxp_wait_t){
						.kind = LXP_WAIT_TIMER,
						.data.timer.deadline_us = 1000,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGSTOP);
	assert_true(lxp_scan_blocked(1).progress);
	assert_true(proc->stopped);

	lxp_signal_latch(proc, LXP_SIGCONT);
	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGCONT));
	assert_int_equal(proc->wait.kind, LXP_WAIT_TIMER);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

static void test_caught_sigcont_does_not_resume_vfork_owned_park(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGCONT] = 0x1234u;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	proc->stopped = 1;
	proc->stop_kind = LXP_STOP_PARKED;
	proc->stop_sig = LXP_SIGSTOP;
	lxp_signal_latch(proc, LXP_SIGCONT);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGCONT));
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_false(g_lxp_rt.slots[0].runnable);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

static void test_stopped_vfork_parent_release_waits_for_sigcont(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	make_valid_running_slot(1, 1);
	lxp_proc_t *parent = &g_lxp_rt.slots[0].proc;
	lxp_proc_t *child = &g_lxp_rt.slots[1].proc;
	parent->pid = 1;
	parent->group->tgid = 1;
	parent->group->live_children = 1;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	parent->stopped = 1;
	parent->stop_kind = LXP_STOP_PARKED;
	parent->stop_sig = LXP_SIGSTOP;

	child->pid = 7;
	child->group->tgid = 7;
	child->group->ppid = 1;
	child->vfork_parent = lxp_slot_ref_at(0);
	child->exit_status = 0;
	assert_int_equal(lxp_intent_exit(child, 0), LXP_OK);
	assert_int_equal(lxp_coordinator_resume_slot(0, parent->mm->region.index,
						 lxp_slot_resume_view(lxp_slot_ref_at(0)), 7),
			 -LXP_EAGAIN);
	assert_int_equal(g_mock.resume_calls, 0);

	(void)lxp_handle_exit(1);

	assert_false(child->alive);
	assert_true(parent->stopped);
	assert_int_equal(parent->stop_kind, LXP_STOP_READY);
	assert_int_equal(parent->stop_r0, 7);
	assert_int_equal(g_lxp_rt.slots[0].host_state, SLOT_PARKED);
	assert_false(g_lxp_rt.slots[0].runnable);
	assert_int_equal(g_mock.resume_calls, 0);

	lxp_signal_latch(parent, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_false(parent->stopped);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 7);
}

static void test_sigkill_wins_over_sigcont_for_stopped_task(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	proc->stopped = 1;
	proc->stop_kind = LXP_STOP_READY;
	proc->stop_sig = LXP_SIGSTOP;
	proc->stop_r0 = 17;
	lxp_signal_latch(proc, LXP_SIGCONT);
	lxp_signal_latch(proc, LXP_SIGKILL);

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_true(scan.progress);
	assert_false(proc->stopped);
	assert_int_equal(proc->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(proc->exit_status, 128 + LXP_SIGKILL);
	assert_int_equal(proc->exit_signal, LXP_SIGKILL);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_true(lxp_primary_slot_pending(0));
}

/* The stop-signal predicate: SIGSTOP always stops (uncatchable); SIGTSTP/TTIN/TTOU stop
 * only at their default disposition (a caught one runs the handler). */
static void test_sig_stops_proc_predicate(void **state)
{
	(void)state;
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	static lxp_sighand_t sighand;
	memset(&sighand, 0, sizeof(sighand));
	sighand.refs = 1;
	p->sighand = &sighand;
	p->sighand->handler[LXP_SIGTSTP] = LXP_SIG_DFL;
	assert_true(lxp_sig_is_stop(LXP_SIGTSTP));
	assert_true(lxp_sig_is_stop(LXP_SIGSTOP));
	assert_false(lxp_sig_is_stop(LXP_SIGINT));
	assert_true(lxp_sig_stops_proc(p, LXP_SIGTSTP)); /* SIG_DFL → stops */
	p->sighand->handler[LXP_SIGTSTP] = 0x1000;   /* a caught handler → runs it, no stop */
	assert_false(lxp_sig_stops_proc(p, LXP_SIGTSTP));
	p->sighand->handler[LXP_SIGSTOP] = 0x1000; /* SIGSTOP is uncatchable → always stops */
	assert_true(lxp_sig_stops_proc(p, LXP_SIGSTOP));
	assert_false(lxp_sig_stops_proc(p, LXP_SIGINT)); /* not a stop signal */
}

/* A stopped child wakes a parent blocked in wait4(WUNTRACED) with a WIFSTOPPED status and,
 * unlike an exit, leaves live_children intact (the child is still alive). */
static void test_stop_notify_wakes_wuntraced_waiter(void **state)
{
	(void)state;
	int status = -1;
	lxp_deferred_slot_reassign(0);
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->live_children = 1;
	set_child_wait(&g_lxp_rt.slots[0].proc, -1, LXP_WUNTRACED, &status);
	g_lxp_rt.slots[0].host_state = SLOT_PARKED;

	lxp_notify_parent_stopped(/*ppid*/ 1, /*cpid*/ 7, 0, LXP_SIGTSTP, 0, 0);

	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, 7);
	assert_int_equal(status, ((LXP_SIGTSTP & 0xff) << 8) | 0x7f); /* WIFSTOPPED */
	assert_int_equal(g_lxp_rt.slots[0].proc.wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children,
			 1); /* NOT decremented — the child lives */
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 0);
}

/* A stopped child whose parent is NOT waiting (or waits without WUNTRACED) queues a STOPPED
 * notice + raises SIGCHLD, again without touching live_children. */
static void test_stop_notify_queues_without_wuntraced(void **state)
{
	(void)state;
	/* Parent blocked in wait4 but WITHOUT WUNTRACED → cannot take the stop → queue it. */
	g_lxp_rt.slots[0].proc.alive = 1;
	g_lxp_rt.slots[0].proc.pid = 1;
	g_lxp_rt.slots[0].proc.group->live_children = 1;
	set_child_wait(&g_lxp_rt.slots[0].proc, -1, 0, NULL);

	lxp_notify_parent_stopped(/*ppid*/ 1, /*cpid*/ 7, 0, LXP_SIGTSTP, 0, 0);

	assert_int_equal(g_mock.resume_calls, 0); /* the waiter is not woken */
	assert_int_equal(g_lxp_rt.slots[0].proc.wait.kind, LXP_WAIT_CHILD);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_count, 1);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_pid[0], 7);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_status[0], LXP_SIGTSTP);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->child_kind[0], LXP_CHILD_STOPPED);
	assert_int_equal(g_lxp_rt.slots[0].proc.group->live_children, 1); /* NOT decremented */
	assert_true(g_lxp_rt.slots[0].proc.pending_sigs & lxp_sig_bit(LXP_SIGCHLD));
}

/* Make slot 0 a running orphan (pid 7) that init (slot 1) has adopted. */
static lxp_proc_t *adopted_orphan(lxp_proc_t **init)
{
	assert_int_equal(reset_state(NULL), 0);
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	*init = &g_lxp_rt.slots[1].proc;
	(*init)->alive = 1;
	(*init)->pid = (*init)->group->tgid = 1;
	proc->pid = proc->group->tgid = 7;
	proc->group->ppid = 20;
	proc->group->uid.real = 701;
	lxp_reparent_children(20);
	return proc;
}

static void assert_stop_only_signals_init(const lxp_proc_t *proc, lxp_proc_t *init)
{
	assert_true(proc->stopped);
	assert_int_equal(init->group->child_count, 0);
	assert_int_equal(lxp_pending_take(init), LXP_SIGCHLD);
	assert_int_equal(lxp_signal_sources(init)->taken.uid, 701);
}

/* An adopted child's stop only raises SIGCHLD in init, on every path a stop takes. Init
 * waits without WUNTRACED, so a queued STOPPED record would hold a queue entry until the
 * child continues or dies. */
static void test_adopted_child_stop_only_signals_init(void **state)
{
	(void)state;
	lxp_proc_t *init;
	int next_pid = 8;
	unsigned cursor = 0;

	/* At a syscall boundary: the primary stop event. */
	lxp_proc_t *proc = adopted_orphan(&init);
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	proc->pending_sigs = lxp_sig_bit(LXP_SIGSTOP);
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	proc->group->uid.real = 702; /* A peer changed IDs before publication. */
	struct lxp_claimed_event claimed = lxp_coordinator_claim_event(&cursor);
	(void)lxp_handle_primary_event(claimed.slot, claimed.type, &next_pid);
	assert_stop_only_signals_init(proc, init);

	/* At a deferred syscall's completion. */
	proc = adopted_orphan(&init);
	frame = (struct lxp_frame){0};
	frame.r[7] = 999;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGSTOP);
	lxp_execute_deferred(0);
	assert_stop_only_signals_init(proc, init);

	/* In a parked wait: the blocked scan. */
	proc = adopted_orphan(&init);
	assert_int_equal(lxp_wait_begin(proc,
					&(lxp_wait_t){
						.kind = LXP_WAIT_TIMER,
						.data.timer.deadline_us = 1000,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGSTOP);
	assert_true(lxp_scan_blocked(1).progress);
	assert_stop_only_signals_init(proc, init);
	/* Init's SA_NOCLDSTOP silences the continue. */
	init->sighand->nocldstop = 1;
	init->pending_sigs = 0;
	lxp_signal_latch(proc, LXP_SIGCONT);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(init->pending_sigs, 0);
}

/* Make @p slot a live, runnable process @p pid with the given parent and group. */
static lxp_proc_t *group_member(int slot, int pid, int ppid, int pgid)
{
	make_valid_running_slot(slot, slot);
	lxp_proc_t *p = &g_lxp_rt.slots[slot].proc;
	p->pid = p->group->tgid = pid;
	p->group->ppid = ppid;
	p->group->pgid = pgid;
	return p;
}

/* A threaded program exec'd by the login shell: group 7's leader is init's child and its
 * LinuxThreads manager (pid 8) the leader's, so the group is orphaned. */
static lxp_proc_t *orphaned_group(lxp_proc_t **init)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	*init = group_member(1, 1, 0, 1);
	(void)group_member(2, 8, 7, 7);
	return group_member(0, 7, 1, 7);
}

/* A default SIGTSTP, SIGTTIN or SIGTTOU in an orphaned group is dropped at a syscall boundary
 * and on a kill of itself; SIGSTOP still stops. */
static void test_orphaned_group_ignores_stop_at_boundary(void **state)
{
	(void)state;
	lxp_proc_t *init;
	lxp_proc_t *proc = orphaned_group(&init);
	const int sigs[] = {LXP_SIGTSTP, LXP_SIGTTIN, LXP_SIGTTOU, LXP_SIGSTOP};
	for (int i = 0; i < 4; i++) {
		struct lxp_frame frame = {0};
		frame.r[7] = LXP_NR_gettid;
		lxp_signal_latch(proc, sigs[i]);
		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
		assert_int_equal(proc->stopped, sigs[i] == LXP_SIGSTOP);
		assert_int_equal(proc->pending_sigs, 0);
		assert_int_not_equal(proc->intent.kind, LXP_INTENT_EXIT);
		if (sigs[i] != LXP_SIGSTOP)
			assert_int_equal(frame.r[0], 7);
		if (i == 0) {
			assert_int_equal(trap_call(proc, LXP_NR_kill, 7, LXP_SIGTSTP, 0), 0);
			assert_false(proc->stopped);
		}
	}
}

/* A dropped stop leaves a parked wait running. A parent in another group holds the group,
 * whether it is the receiver's own (a one-process job) or another member's. */
static void test_orphaned_group_ignores_stop_in_wait(void **state)
{
	(void)state;
	lxp_proc_t *init;
	lxp_proc_t *proc = orphaned_group(&init);
	lxp_wait_t wait = {.kind = LXP_WAIT_TIMER, .data.timer.deadline_us = 1000};
	assert_int_equal(lxp_wait_begin(proc, &wait), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_false(scan.progress);
	assert_false(proc->stopped);
	assert_int_equal(proc->pending_sigs, 0);
	assert_int_equal(proc->wait.kind, LXP_WAIT_TIMER);
	assert_int_equal(scan.next_deadline_us, 1000);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_false(init->pending_sigs & lxp_sig_bit(LXP_SIGCHLD));

	(void)group_member(3, 5, 1, 5); /* the job's shell */
	proc->group->ppid = 5;
	lxp_signal_latch(proc, LXP_SIGTSTP);
	assert_true(lxp_scan_blocked(1).progress);
	assert_true(proc->stopped);
	lxp_signal_latch(proc, LXP_SIGCONT);
	(void)lxp_scan_blocked(1);
	assert_false(proc->stopped);

	proc->group->ppid = 1;
	(void)group_member(4, 9, 5, 7);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	assert_true(lxp_scan_blocked(1).progress);
	assert_true(proc->stopped);
	assert_int_equal(proc->stop_sig, LXP_SIGTSTP);
}

/* pause() parks until a signal runs a handler: an ignored SIGCHLD keeps it waiting, a
 * caught SIGALRM enters the handler, the call returns -EINTR and the handler's return
 * restores the caller's own mask. */
static void test_pause_waits_for_a_caught_signal(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGUSR2);
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_pause;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_signal_latch(proc, LXP_SIGCHLD); /* SIG_DFL: ignored */
	lxp_execute_deferred(0);
	assert_int_equal(proc->wait.kind, LXP_WAIT_SIGSUSPEND);
	assert_false(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_SIGSUSPEND);
	assert_int_equal(g_mock.resume_calls, 0);

	proc->sighand->handler[LXP_SIGALRM] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	lxp_signal_latch(proc, LXP_SIGALRM);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGALRM);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].saved_mask, lxp_sig_bit(LXP_SIGUSR2));
	assert_int_equal(proc->sigsuspend_active, 0);
}

#define RESTART_SIG 32 /* LinuxThreads' restart signal, __SIGRTMIN */

/* An ignored signal and a dropped stop must not let an expired timer beat a handler. */
static void test_pending_handler_precedes_timer_expiry(void **state)
{
	(void)state;
	lxp_proc_t *init;
	lxp_proc_t *proc = orphaned_group(&init);
	lxp_wait_t wait = {.kind = LXP_WAIT_TIMER, .data.timer.deadline_us = 1000};
	assert_int_equal(lxp_wait_begin(proc, &wait), LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	proc->sighand->handler[RESTART_SIG] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGUSR1);
	lxp_signal_latch(proc, LXP_SIGUSR1);
	lxp_signal_latch(proc, LXP_SIGCHLD);
	lxp_signal_latch(proc, LXP_SIGTSTP);
	lxp_signal_latch(proc, RESTART_SIG);
	lxp_signal_latch(proc, 64);

	assert_true(lxp_scan_blocked(1000).progress);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, RESTART_SIG);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, 128);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(proc->pending_sigs, lxp_sig_bit(LXP_SIGUSR1) | lxp_sig_bit(64));
}

/* Running slot 0 with a handler for @p sig. */
static lxp_proc_t *catching_task(int sig)
{
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[sig] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	return proc;
}

static void test_live_completion_delivers_pending(void **state)
{
	const struct {
		int nr, a0, a1, result;
	} cases[] = {
		{LXP_NR_getpriority, 0, 0, 20},
		{LXP_NR_setpriority, 3, 0, -LXP_EINVAL},
		{LXP_NR_sched_getscheduler, 0, 0, 0},
		{LXP_NR_sched_getscheduler, 99, 0, -LXP_ESRCH},
		{LXP_NR_kill, 2, LXP_SIGUSR1, 0},
		{LXP_NR_tkill, 2, LXP_SIGUSR1, 0},
		{LXP_NR_tgkill, 99, 2, -LXP_ESRCH},
		{LXP_NR_clone, LXP_CLONE_SIGHAND, 0, -LXP_EINVAL},
		{LXP_NR_kill, 1, 0, 0},
		{LXP_NR_tkill, 1, LXP_SIGCHLD, 0},
		{LXP_NR_tkill, 1, LXP_SIGALRM, 0},
		{LXP_NR_futex, 0, 1, 0},
		{LXP_NR_getpid, 0, 0, 1},
	};
	for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		reset_state(state);
		lxp_proc_t *p = catching_task(64);
		make_valid_running_slot(1, 1);
		p->sig_blocked = lxp_sig_bit(LXP_SIGALRM);
		lxp_signal_latch(p, LXP_SIGALRM);
		lxp_signal_latch(p, LXP_SIGCHLD);
		lxp_signal_latch(p, LXP_SIGTSTP);
		lxp_signal_latch_from(p, 64, (struct lxp_signal_source){.pid = 72});
		struct lxp_frame f = {0};
		f.r[0] = cases[i].a0;
		f.r[1] = cases[i].a1;
		f.r[7] = cases[i].nr;
		f.r[15] = 0x2220;
		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &f), LXP_OK);
		assert_int_equal(f.r[15], 0x1234);
		assert_int_equal(f.r[0], 64);
		assert_int_equal(g_lxp_sig_save[0].depth, 1);
		assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, cases[i].result);
		assert_int_equal(g_lxp_sig_save[0].frame[0].pc, 0x2220);
		assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 72);
		assert_int_equal(p->pending_sigs, lxp_sig_bit(LXP_SIGALRM));
		if (cases[i].a1 == LXP_SIGUSR1)
			assert_int_equal(g_lxp_rt.slots[1].proc.pending_sigs,
					 lxp_sig_bit(LXP_SIGUSR1));
	}
}

static void test_live_self_first(void **state)
{
	reset_state(state);
	lxp_proc_t *p = catching_task(LXP_SIGUSR2);
	p->sighand->handler[LXP_SIGUSR1] = 0x4320;
	lxp_signal_latch(p, LXP_SIGUSR1);
	struct lxp_frame f = {0};
	f.r[0] = p->pid;
	f.r[1] = LXP_SIGUSR2;
	f.r[7] = LXP_NR_tkill;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &f), LXP_OK);
	assert_int_equal(f.r[0], LXP_SIGUSR2);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.code, LXP_SI_TKILL);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal(lxp_pending_deliverable(p), LXP_SIGUSR1);
}

static void test_live_sigreturn_delivers_unblocked(void **state)
{
	const uint32_t calls[] = {LXP_NR_sigreturn, LXP_NR_rt_sigreturn};
	for (unsigned i = 0; i < 2; i++) {
		reset_state(state);
		lxp_proc_t *p = catching_task(LXP_SIGUSR2);
		p->sighand->handler[LXP_SIGUSR1] = 0x4320;
		p->sighand->mask[LXP_SIGUSR2] = lxp_sig_bit(LXP_SIGUSR1);
		p->sig_blocked = lxp_sig_bit(LXP_SIGALRM);
		struct lxp_frame f = {0};
		f.r[7] = LXP_NR_getpriority;
		f.r[9] = 0x6780;
		f.r[13] = 0x20008000;
		f.r[15] = 0x2220;
		f.xpsr = 0x81000000;
		lxp_deliver_signal(&f, p, LXP_SIGUSR2, -LXP_ESRCH);
		lxp_signal_latch(p, LXP_SIGUSR1);
		assert_int_equal(lxp_pending_deliverable(p), 0);
		f.r[7] = calls[i];
		f.r[9] = f.xpsr = 0;
		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &f), LXP_OK);
		assert_int_equal(f.r[15], 0x4320);
		assert_int_equal(f.r[0], LXP_SIGUSR1);
		assert_int_equal(g_lxp_sig_save[0].depth, 1);
		assert_int_equal(p->sig_blocked,
				 lxp_sig_bit(LXP_SIGALRM) | lxp_sig_bit(LXP_SIGUSR1));
		f.r[7] = calls[i];
		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &f), LXP_OK);
		assert_int_equal(g_lxp_sig_save[0].depth, 0);
		assert_int_equal(p->sig_blocked, lxp_sig_bit(LXP_SIGALRM));
		assert_int_equal((int32_t)f.r[0], -LXP_ESRCH);
		assert_int_equal(f.r[7], LXP_NR_getpriority);
		assert_int_equal(f.r[9], 0x6780);
		assert_int_equal(f.r[15], 0x2220);
		assert_int_equal(f.xpsr, 0x81000000);
	}
}

static void test_action_mask_during_nested_delivery(void **state)
{
	(void)state;
	lxp_proc_t *p = catching_task(LXP_SIGUSR2);
	p->mm->region_lo = (uintptr_t)g_mock_regions[0];
	p->mm->region_hi = p->mm->region_lo + sizeof(g_mock_regions[0]);
	uint32_t *act = (uint32_t *)(void *)g_mock_regions[0];
	act[0] = 0x1234;
	act[1] = 0;
	act[2] = 0x5678;
	act[3] = lxp_sig_bit(LXP_SIGUSR2);
	act[4] = 0x80000000u;
	assert_int_equal(
		lxp_syscall(p, LXP_NR_rt_sigaction, LXP_SIGUSR1, (uintptr_t)act, 0, 8, 0, 0), 0);
	p->sighand->handler[LXP_SIGINT] = 0x2345;
	p->sig_blocked = lxp_sig_bit(LXP_SIGALRM);
	uint64_t outer = p->sig_blocked | lxp_sig_bit(LXP_SIGUSR1) | lxp_sig_bit(LXP_SIGUSR2) |
			 lxp_sig_bit(64);
	struct lxp_frame f = {0};
	f.r[13] = 0x20001000;
	lxp_deliver_signal(&f, p, LXP_SIGUSR1, 0);
	assert_int_equal(p->sig_blocked, outer);
	f.r[13] -= 256;
	lxp_deliver_signal(&f, p, LXP_SIGUSR2, 0);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
	assert_int_equal(p->pending_sigs, lxp_sig_bit(LXP_SIGUSR2));
	lxp_deliver_signal(&f, p, LXP_SIGINT, 0);
	assert_int_equal(p->sig_blocked, outer | lxp_sig_bit(LXP_SIGINT));
	lxp_sig_restore(&f, p);
	assert_int_equal(p->sig_blocked, outer);
	assert_int_equal(lxp_pending_deliverable(p), 0);
	f.r[13] += 256;
	lxp_sig_restore(&f, p);
	assert_int_equal(p->sig_blocked, lxp_sig_bit(LXP_SIGALRM));
	assert_int_equal(lxp_pending_deliverable(p), LXP_SIGUSR2);
}

struct poll_args {
	uint32_t act[5];
	uint64_t mask;
	uint32_t pair[2];
	int64_t timeout[2];
	lxp_pollfd fd;
	uint32_t readfds;
	uint64_t one;
};

static struct poll_args *poll_memory(lxp_proc_t *p)
{
	static lxp_lowbuf_t buf;
	if (!buf.base)
		buf = lxp_lowbuf_map(sizeof(struct poll_args));
	if (!buf.base || (uint64_t)(uintptr_t)buf.base + buf.cap - 1 > UINT32_MAX)
		skip();
	p->mm->region_lo = (uintptr_t)buf.base;
	p->mm->region_hi = (uintptr_t)buf.base + buf.cap;
	struct poll_args *a = (void *)buf.base;
	*a = (struct poll_args){.pair = {(uintptr_t)&a->mask, 8}, .one = 1};
	return a;
}

static void trap_poll(struct poll_args *a, int select, int zero)
{
	struct lxp_frame frame = {0};
	uint32_t ts = zero ? (uintptr_t)a->timeout : 0;
	if (select) {
		frame.r[7] = LXP_NR_pselect6_time64;
		frame.r[0] = a->fd.fd + 1;
		frame.r[1] = (uintptr_t)&a->readfds;
		frame.r[4] = ts;
		frame.r[5] = (uintptr_t)a->pair;
	} else {
		frame.r[7] = LXP_NR_ppoll_time64;
		frame.r[0] = (uintptr_t)&a->fd;
		frame.r[1] = 1;
		frame.r[2] = ts;
		frame.r[3] = (uintptr_t)&a->mask;
		frame.r[4] = 8;
	}
	frame.r[15] = 0x2220;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_execute_deferred(0);
}

static struct poll_args *console_poll_task(lxp_proc_t **task)
{
	static const lxp_run_config_t cfg = {
		.launch.console = {.read = script_console_read, .poll = script_console_poll},
	};
	reset_state(NULL);
	lxp_proc_t *p = catching_task(LXP_SIGINT);
	g_lxp_rt.cfg = &cfg;
	p->pid = p->group->tgid = p->group->pgid = lxp_console_tty()->fg_pgrp = 2;
	p->read_fn = script_console_read;
	p->console_poll = script_console_poll;
	p->sig_blocked = lxp_sig_bit(LXP_SIGINT) | lxp_sig_bit(LXP_SIGUSR1);
	struct poll_args *a = poll_memory(p);
	a->fd = (lxp_pollfd){0, LXP_POLLIN, 0};
	a->readfds = 1;
	console_script(NULL, 0);
	*task = p;
	return a;
}

static void check_console_interrupt(int select, int entry, int expired)
{
	lxp_proc_t *p;
	struct poll_args *a = console_poll_task(&p);
	uint64_t old = p->sig_blocked;
	if (entry)
		console_script("\003", 1);
	trap_poll(a, select, entry);
	if (!entry) {
		assert_int_equal(p->wait.kind, LXP_WAIT_POLL);
		if (expired)
			p->wait.data.poll.deadline_us = 0;
		console_script("\003", 1);
	}
	(void)lxp_scan_blocked(1);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGINT);
	assert_int_equal(g_console_script.pos, 1);
	assert_false(lxp_console_input_ready(p));
	assert_int_equal(p->pending_sigs, 0);
	struct lxp_frame f = {0};
	lxp_sig_restore(&f, p);
	assert_int_equal((int32_t)f.r[0], -LXP_EINTR);
	assert_int_equal(p->sig_blocked, old);
	assert_false(p->sigsuspend_active);
}

static void test_console_interrupt_at_entry(void **state)
{
	(void)state;
	check_console_interrupt(1, 1, 0);
	check_console_interrupt(0, 1, 0);
}

static void test_console_interrupt_while_parked(void **state)
{
	(void)state;
	for (int select = 0; select <= 1; select++) {
		check_console_interrupt(select, 0, 0);
		check_console_interrupt(select, 0, 1);
	}
}

static void test_console_poll_blocked_or_raw(void **state)
{
	(void)state;
	for (int select = 0; select <= 1; select++) {
		for (int raw = 0; raw <= 1; raw++) {
			lxp_proc_t *p;
			struct poll_args *a = console_poll_task(&p);
			uint64_t old = p->sig_blocked;
			if (raw)
				lxp_console_tty()->termios.c_lflag &= ~LXP_ISIG;
			else
				a->mask = lxp_sig_bit(LXP_SIGINT);
			trap_poll(a, select, 0);
			console_script("\003\003k", raw ? 1 : 3);
			for (int i = 1; !raw && i <= 2; i++) {
				assert_true(lxp_scan_blocked(1).progress);
				assert_int_equal(g_console_script.pos, i);
				assert_int_equal(g_mock.resume_calls, 0);
				assert_int_equal(p->pending_sigs, a->mask);
				assert_int_equal(p->sig_blocked, a->mask);
			}
			assert_true(lxp_scan_blocked(1).progress);
			assert_int_equal(g_mock.resume_calls, 1);
			assert_int_equal(g_mock.resume_r0, 1);
			assert_int_equal(p->sig_blocked, old);
			assert_int_equal(p->pending_sigs, a->mask);
			uint8_t ch;
			assert_int_equal(lxp_console_read(p, 0, &ch, 1), 1);
			assert_int_equal(ch, raw ? 3 : 'k');
			assert_false(lxp_console_input_ready(p));
		}
	}
}

static void test_poll_mask_exposes_pending_signal(void **state)
{
	(void)state;
	for (int select = 0; select <= 1; select++) {
		/* A zero-time probe with or without readiness, then a later signal. */
		for (int scenario = 0; scenario < 3; scenario++) {
			int ready = scenario == 1;
			int later = scenario == 2;
			reset_state(NULL);
			lxp_proc_t *p = catching_task(RESTART_SIG);
			struct poll_args *a = poll_memory(p);
			int fd = lxp_syscall(p, LXP_NR_eventfd2, ready, 0, 0, 0, 0, 0);
			assert_true(fd >= 0 && fd < 32);
			a->fd = (lxp_pollfd){fd, LXP_POLLIN, 0};
			a->readfds = 1u << fd;
			a->mask = lxp_sig_bit(64) | lxp_sig_bit(LXP_SIGUSR1);
			a->act[0] = 0x1234;
			a->act[1] = LXP_SA_RESTART;
			a->act[2] = 0x5678;
			a->act[3] = lxp_sig_bit(LXP_SIGUSR2);
			assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, RESTART_SIG,
						     (uintptr_t)a->act, 0, 8, 0, 0),
					 0);
			uint64_t old = lxp_sig_bit(RESTART_SIG) | lxp_sig_bit(LXP_SIGCHLD);
			p->sig_blocked = old;
			if (!later)
				p->pending_sigs = old;
			trap_poll(a, select, !later);
			if (later) {
				assert_false(lxp_scan_blocked(1).progress);
				lxp_signal_latch(p, RESTART_SIG);
			}
			assert_int_equal(a->readfds, 1u << fd);
			if (ready) {
				assert_int_equal(g_mock.resume_r0, 1);
				assert_int_equal(p->pending_sigs, old);
			} else {
				assert_true(lxp_scan_blocked(UINT64_MAX).progress);
				assert_int_equal(g_mock.resume_r0, RESTART_SIG);
				assert_int_equal(p->sig_blocked, a->mask |
									 lxp_sig_bit(RESTART_SIG) |
									 lxp_sig_bit(LXP_SIGUSR2));
				struct lxp_frame f = {0};
				lxp_sig_restore(&f, p);
				assert_int_equal((int32_t)f.r[0], -LXP_EINTR);
				assert_int_equal(f.r[15], 0x2220);
			}
			assert_int_equal(p->sig_blocked, old);
			assert_false(p->sigsuspend_active);
			assert_int_equal(g_mock.resume_calls, 1);
			assert_int_equal(lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
		}
	}
}

static void test_poll_mask_restored_on_completion(void **state)
{
	(void)state;
	for (int select = 0; select <= 1; select++) {
		const int results[] = {0, 1, -LXP_EFAULT};
		for (unsigned i = 0; i < 3; i++) {
			reset_state(NULL);
			lxp_proc_t *p = catching_task(LXP_SIGUSR1);
			struct poll_args *a = poll_memory(p);
			int fd = lxp_syscall(p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
			assert_true(fd >= 0 && fd < 32);
			a->fd = (lxp_pollfd){fd, LXP_POLLIN, 0};
			a->readfds = 1u << fd;
			uint64_t blocked = lxp_sig_bit(LXP_SIGUSR1) | lxp_sig_bit(64);
			a->mask = blocked | lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP);
			p->sig_blocked = lxp_sig_bit(LXP_SIGUSR2);
			trap_poll(a, select, 0);
			a->mask = 0;
			lxp_signal_latch(p, LXP_SIGUSR1);
			assert_false(lxp_scan_blocked(1).progress);
			assert_int_equal(p->sig_blocked, blocked);
			assert_int_equal(p->wait.kind, LXP_WAIT_POLL);
			if (results[i] == 0)
				p->wait.data.poll.deadline_us = 0;
			else if (results[i] == 1)
				assert_int_equal(lxp_syscall(p, LXP_NR_write, fd,
							     (uintptr_t)&a->one, 8, 0, 0, 0),
						 8);
			else
				p->mm->region_hi = (uintptr_t)&a->fd;
			assert_true(lxp_scan_blocked(1).progress);
			assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
			assert_false(p->sigsuspend_active);
			assert_int_equal(g_mock.resume_r0, LXP_SIGUSR1);
			assert_int_equal(p->sig_blocked,
					 lxp_sig_bit(LXP_SIGUSR1) | lxp_sig_bit(LXP_SIGUSR2));
			assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, results[i]);
			assert_int_equal(g_lxp_sig_save[0].frame[0].saved_mask,
					 lxp_sig_bit(LXP_SIGUSR2));
			if (results[i] >= 0)
				assert_int_equal(select ? a->readfds : (unsigned)a->fd.revents,
						 results[i] ? (select ? 1u << fd : LXP_POLLIN) : 0);
			assert_int_equal(lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
		}
	}
}

/* Slot 0's @p proc, blocking @p blocked with @p sig pending, traps rt_sigsuspend(&empty)
 * and the coordinator runs it. The wait mask sits in a low-4 GiB buffer so the 32-bit
 * frame register can carry its address. */
static void sigsuspend_with_pending(lxp_proc_t *proc, int sig, uint64_t blocked)
{
	static lxp_lowbuf_t buf;
	if (!buf.base)
		buf = lxp_lowbuf_map(64);
	if (!buf.base || (uint64_t)(uintptr_t)buf.base + buf.cap - 1 > UINT32_MAX)
		skip();
	proc->mm->region_lo = (uintptr_t)buf.base;
	proc->mm->region_hi = (uintptr_t)buf.base + buf.cap;
	memset(buf.base, 0, buf.cap);
	proc->sig_blocked = blocked;
	lxp_signal_latch(proc, sig);
	struct lxp_frame frame = {0};
	frame.r[0] = (uint32_t)(uintptr_t)buf.base;
	frame.r[1] = 8;
	frame.r[7] = LXP_NR_rt_sigsuspend;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_execute_deferred(0);
}

/* The call ends in @p sig's handler with -EINTR as its result, and the handler's frame
 * restores @p blocked. */
static void assert_sigsuspend_handler(lxp_proc_t *proc, int sig, uint64_t blocked)
{
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(proc->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, sig);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].saved_mask, blocked);
	assert_int_equal(proc->sigsuspend_active, 0);
}

static lxp_proc_t *start_sigtimedwait(uint64_t set, uint64_t blocked, int64_t nsec)
{
	static lxp_lowbuf_t buf;
	if (!buf.base)
		buf = lxp_lowbuf_map(64);
	if (!buf.base || (uint64_t)(uintptr_t)buf.base + buf.cap - 1 > UINT32_MAX)
		skip();
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->mm->region_lo = (uintptr_t)buf.base;
	p->mm->region_hi = (uintptr_t)buf.base + buf.cap;
	p->sig_blocked = blocked;
	uint64_t args[] = {set, 0, (uint64_t)nsec};
	memcpy(buf.base, args, sizeof(args));
	struct lxp_frame frame = {0};
	frame.r[0] = (uint32_t)(uintptr_t)buf.base;
	frame.r[2] = nsec < 0 ? 0 : frame.r[0] + 8;
	frame.r[3] = 8;
	frame.r[7] = LXP_NR_rt_sigtimedwait_time64;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_execute_deferred(0);
	memset(buf.base, 0, sizeof(args));
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(p->wait.kind, LXP_WAIT_SIGSUSPEND);
	return p;
}

static void test_sigtimedwait_child(void **state)
{
	(void)state;
	uint64_t blocked = lxp_sig_bit(LXP_SIGCHLD) | lxp_sig_bit(LXP_SIGUSR1);
	lxp_proc_t *p = start_sigtimedwait(lxp_sig_bit(LXP_SIGCHLD), blocked, -1);
	p->group->tgid = 1;
	p->group->live_children = 1;
	lxp_signal_latch(p, LXP_SIGUSR1);
	struct lxp_blocked_scan scan = lxp_scan_blocked(INT64_MAX);
	assert_false(scan.progress);
	assert_true(scan.any_busy);
	assert_int_equal(scan.next_deadline_us, UINT64_MAX);
	assert_int_equal(scan.wait_policy, 0);
	lxp_reap_to_parent(1, 7, 1, 0, 42 << 8, LXP_SIGCHLD, 0, 0);
	assert_true(lxp_scan_blocked(INT64_MAX).progress);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, LXP_SIGCHLD);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(p->pending_sigs, lxp_sig_bit(LXP_SIGUSR1));
	assert_int_equal(p->sig_blocked, blocked);
	assert_int_equal(p->group->child_status[0], 42 << 8);
}

static void test_sigtimedwait_deadline(void **state)
{
	for (int alarm = 0; alarm <= 1; alarm++) {
		reset_state(state);
		uint64_t before;
		lxp_time_us(&before);
		lxp_proc_t *p = start_sigtimedwait(lxp_sig_bit(LXP_SIGALRM), 0, 150000001);
		p->sighand->handler[LXP_SIGALRM] = 0x1234;
		struct lxp_blocked_scan scan = lxp_scan_blocked(1);
		uint64_t deadline = scan.next_deadline_us;
		assert_true(deadline >= before + 150001);
		assert_true(deadline <= p->wait.enqueued_us + 150001);
		if (alarm)
			p->alarm_deadline_us = deadline;
		scan = lxp_scan_blocked(deadline - 1);
		assert_false(scan.progress);
		assert_true(scan.any_busy);
		assert_int_equal(scan.next_deadline_us, deadline);
		assert_true(lxp_scan_blocked(deadline).progress);
		assert_int_equal(g_mock.resume_calls, 1);
		assert_int_equal(g_mock.resume_r0, alarm ? LXP_SIGALRM : -LXP_EAGAIN);
		assert_int_equal(g_lxp_sig_save[0].depth, 0);
		assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	}
}

static void test_sigtimedwait_interrupted(void **state)
{
	(void)state;
	uint64_t blocked = lxp_sig_bit(LXP_SIGUSR1);
	lxp_proc_t *p = start_sigtimedwait(0, blocked, -1);
	p->sighand->handler[LXP_SIGINT] = 0x1234;
	p->sighand->restorer = 0x5678;
	p->sighand->restart = lxp_sig_bit(LXP_SIGINT);
	lxp_signal_latch(p, LXP_SIGINT);
	assert_sigsuspend_handler(p, LXP_SIGINT, blocked);
}

static void test_sigtimedwait_match_and_fatal(void **state)
{
	(void)state;
	uint64_t wanted = lxp_sig_bit(LXP_SIGUSR1);
	lxp_proc_t *p = start_sigtimedwait(wanted, wanted, -1);
	p->sighand->handler[LXP_SIGINT] = LXP_SIG_IGN;
	lxp_signal_latch(p, LXP_SIGINT);
	lxp_signal_latch(p, LXP_SIGUSR1);
	lxp_signal_latch(p, LXP_SIGTERM);
	assert_true(lxp_scan_blocked(1).progress);
	assert_int_equal(g_mock.resume_calls, 0);
	assert_int_equal(p->exit_signal, LXP_SIGTERM);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	assert_int_equal(p->pending_sigs, 0);
}

static void check_sigtimedwait_handler(int caught, int match)
{
	uint64_t wanted = lxp_sig_bit(LXP_SIGUSR1);
	uint64_t blocked = wanted | lxp_sig_bit(LXP_SIGUSR2);
	lxp_proc_t *p = start_sigtimedwait(wanted, blocked, -1);
	p->sighand->handler[caught] = 0x1234;
	p->sighand->restorer = 0x5678;
	if (caught == LXP_SIGCONT) {
		lxp_signal_latch(p, LXP_SIGSTOP);
		assert_true(lxp_scan_blocked(1).progress);
		assert_true(p->stopped);
	}
	if (match)
		lxp_signal_latch(p, LXP_SIGUSR1);
	lxp_signal_latch(p, LXP_SIGUSR2);
	lxp_signal_latch_from(p, caught, (struct lxp_signal_source){.pid = 72});
	assert_true(lxp_scan_blocked(2).progress);
	assert_false(p->stopped);
	if (!g_mock.resume_calls)
		assert_true(lxp_scan_blocked(3).progress);
	assert_int_equal(g_mock.resume_calls, 1);
	assert_int_equal(g_mock.resume_r0, caught);
	assert_int_equal(lxp_signal_sources(lxp_slot_proc(0))->taken.pid, 72);
	assert_int_equal((int32_t)g_lxp_sig_save[0].frame[0].r0, match ? LXP_SIGUSR1 : -LXP_EINTR);
	assert_int_equal(g_lxp_sig_save[0].frame[0].saved_mask, blocked);
	assert_int_equal(p->pending_sigs, lxp_sig_bit(LXP_SIGUSR2));
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
}

static void test_sigtimedwait_match_and_handler(void **state)
{
	(void)state;
	check_sigtimedwait_handler(LXP_SIGINT, 1);
}

static void test_sigtimedwait_cont_handler(void **state)
{
	check_sigtimedwait_handler(LXP_SIGCONT, 1);
	reset_state(state);
	check_sigtimedwait_handler(LXP_SIGCONT, 0);
}

static void test_sigtimedwait_stopped(void **state)
{
	const int wanted[] = {LXP_SIGCONT, LXP_SIGTERM};
	for (int i = 0; i < 2; i++) {
		reset_state(state);
		lxp_proc_t *p = start_sigtimedwait(lxp_sig_bit(wanted[i]), 0, -1);
		lxp_signal_latch(p, LXP_SIGSTOP);
		if (wanted[i] == LXP_SIGTERM)
			lxp_signal_latch(p, LXP_SIGTERM);
		assert_true(lxp_scan_blocked(1).progress);
		assert_true(p->stopped);
		lxp_signal_latch(p, LXP_SIGCONT);
		assert_true(lxp_scan_blocked(2).progress);
		assert_false(p->stopped);
		assert_true(lxp_scan_blocked(3).progress);
		assert_int_equal(g_mock.resume_calls, 1);
		assert_int_equal(g_mock.resume_r0, wanted[i]);
		assert_int_equal(g_lxp_sig_save[0].depth, 0);
	}
}

/* LinuxThreads' suspend with a default-ignored SIGCHLD, or a SIG_IGN signal, pending ahead
 * of its restart signal: the ignored one is discarded and the call keeps waiting with its
 * mask until the restart's handler runs, whose frame blocks the restart again. */
static void test_sigsuspend_waits_past_an_ignored_signal(void **state)
{
	(void)state;
	const int sigs[] = {LXP_SIGCHLD, LXP_SIGUSR2};
	for (int i = 0; i < 2; i++) {
		reset_state(NULL);
		lxp_proc_t *proc = catching_task(RESTART_SIG);
		proc->sighand->handler[LXP_SIGUSR2] = LXP_SIG_IGN;
		uint64_t blocked = lxp_sig_bit(RESTART_SIG) | lxp_sig_bit(sigs[i]);
		lxp_signal_latch(proc, RESTART_SIG);
		sigsuspend_with_pending(proc, sigs[i], blocked);
		assert_int_equal(g_mock.resume_calls, 0);
		assert_int_equal(proc->wait.kind, LXP_WAIT_SIGSUSPEND);
		assert_int_equal(proc->sig_blocked, 0);
		assert_sigsuspend_handler(proc, RESTART_SIG, blocked);
	}
}

/* A pending SIGTSTP that an orphaned group drops leaves the call waiting; one that stops
 * the task leaves it waiting again after SIGCONT, with the wait mask still installed. */
static void test_sigsuspend_waits_past_a_stop(void **state)
{
	(void)state;
	for (int held = 0; held < 2; held++) {
		reset_state(NULL);
		lxp_proc_t *init;
		lxp_proc_t *proc = orphaned_group(&init);
		if (held) {
			(void)group_member(3, 5, 1, 5); /* the job's shell */
			proc->group->ppid = 5;
		}
		sigsuspend_with_pending(proc, LXP_SIGTSTP, lxp_sig_bit(LXP_SIGTSTP));
		(void)lxp_scan_blocked(1);
		assert_int_equal(proc->stopped, held);
		lxp_signal_latch(proc, LXP_SIGCONT);
		(void)lxp_scan_blocked(1);
		assert_false(proc->stopped);
		assert_int_equal(g_mock.resume_calls, 0);
		assert_int_equal(proc->wait.kind, LXP_WAIT_SIGSUSPEND);
		assert_int_equal(proc->sig_blocked, 0);
	}
}

/* hush's wait: sigsuspend(oldset) from a block-all mask with an ignored SIGTSTP pending (^Z
 * during `wait`), then its own sigprocmask(SIG_SETMASK, &oldset). However the call ended, a handler taken later at a
 * syscall boundary must restore the mask in force then, not the block-all one. */
static void test_sigsuspend_leaves_no_mask_for_a_later_handler(void **state)
{
	(void)state;
	lxp_proc_t *proc = catching_task(LXP_SIGINT);
	proc->sighand->handler[LXP_SIGTSTP] = LXP_SIG_IGN;
	uint64_t all = ~(lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP));
	sigsuspend_with_pending(proc, LXP_SIGTSTP, all);
	if (proc->wait.kind == LXP_WAIT_SIGSUSPEND) { /* only a handler ends it */
		lxp_signal_latch(proc, LXP_SIGINT);
		assert_sigsuspend_handler(proc, LXP_SIGINT, all);
		g_lxp_sig_save[0].depth = 0; /* the handler returned */
	}
	proc->sig_blocked = 0;
	struct lxp_frame f = {0};
	f.r[13] = 0x20001000u;
	lxp_deliver_signal(&f, proc, LXP_SIGINT, 0);
	assert_int_equal(g_lxp_sig_save[0].frame[0].saved_mask, 0);
}

/* A caught signal already pending still ends the call in its handler. */
static void test_sigsuspend_runs_a_pending_caught_signal(void **state)
{
	(void)state;
	lxp_proc_t *proc = catching_task(LXP_SIGALRM);
	uint64_t blocked = lxp_sig_bit(LXP_SIGALRM) | lxp_sig_bit(LXP_SIGUSR2);
	sigsuspend_with_pending(proc, LXP_SIGALRM, blocked);
	assert_sigsuspend_handler(proc, LXP_SIGALRM, blocked);
}

/* A default-fatal signal pending at entry ends the call by terminating the task. */
static void test_sigsuspend_ends_in_a_pending_fatal_signal(void **state)
{
	(void)state;
	lxp_proc_t *proc = catching_task(LXP_SIGALRM);
	sigsuspend_with_pending(proc, LXP_SIGTERM, lxp_sig_bit(LXP_SIGTERM));
	(void)lxp_scan_blocked(1);
	assert_int_equal(proc->intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(proc->exit_signal, LXP_SIGTERM);
	assert_int_equal(g_mock.resume_calls, 0);
}

/* An alarm reaches a task that never parks: the scan latches SIGALRM on the running task,
 * whose next syscall takes it, and wakes the coordinator for the next expiry. */
static void test_alarm_reaches_a_running_task(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGALRM] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	proc->alarm_deadline_us = 100;
	proc->alarm_interval_us = 10;

	assert_int_equal(lxp_scan_blocked(50).next_deadline_us, 100);
	assert_false(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	assert_int_equal(lxp_scan_blocked(100).next_deadline_us, 110);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));

	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_gettid;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	assert_false(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	assert_int_equal(frame.r[0], LXP_SIGALRM);
	assert_int_equal(frame.r[15], 0x1234u);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);
}

/* An interval timer re-arms from its previous expiry, not from the late scan that saw it,
 * and a scan after missed periods latches one SIGALRM and re-arms at the next boundary. */
static void test_interval_alarm_keeps_its_phase(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGALRM] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	proc->alarm_deadline_us = 100;
	proc->alarm_interval_us = 10;

	assert_int_equal(lxp_scan_blocked(103).next_deadline_us, 110);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	proc->pending_sigs = 0;

	assert_int_equal(lxp_scan_blocked(135).next_deadline_us, 140);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	proc->pending_sigs = 0;
	assert_int_equal(lxp_scan_blocked(136).next_deadline_us, 140);
	assert_false(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));

	/* A scan exactly on the next boundary counts that period as expired too. */
	assert_int_equal(lxp_scan_blocked(150).next_deadline_us, 160);
	assert_int_equal(proc->alarm_deadline_us, 160);

	/* A one-shot alarm fires once, late, and disarms. */
	proc->pending_sigs = 0;
	proc->alarm_interval_us = 0;
	lxp_scan_blocked(175);
	assert_true(proc->pending_sigs & lxp_sig_bit(LXP_SIGALRM));
	assert_int_equal(proc->alarm_deadline_us, 0);
}

/* alarm(N); pause(); with nothing else alive: the armed alarm keeps the idle watchdog
 * from ending the run before the alarm fires. */
static void test_armed_alarm_keeps_a_paused_run_busy(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	struct lxp_frame frame = {0};
	frame.r[7] = LXP_NR_pause;
	assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(0), &frame), LXP_OK);
	lxp_execute_deferred(0);
	assert_int_equal(proc->wait.kind, LXP_WAIT_SIGSUSPEND);
	proc->alarm_deadline_us = 10000000;

	struct lxp_blocked_scan scan = lxp_scan_blocked(1);
	assert_false(scan.progress);
	assert_true(scan.any_busy);
	assert_int_equal(scan.next_deadline_us, 10000000);
}

static long set_action(lxp_proc_t *p, int sig, uint32_t *act, uint32_t *old)
{
	return lxp_syscall(p, LXP_NR_rt_sigaction, sig, (uintptr_t)act, (uintptr_t)old, 8, 0, 0);
}

static void test_siginfo_actions(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = lxp_slot_proc(0);
	uint32_t act[5] = {0x101, 0, 0x201};
	p->mm->region_lo = (uintptr_t)act;
	p->mm->region_hi = (uintptr_t)act + sizeof(act);
	assert_int_equal(set_action(p, LXP_SIGINT, act, NULL), 0);
	assert_int_equal(set_action(p, LXP_SIGUSR1, act, NULL), 0);
	act[1] = LXP_SA_SIGINFO;
	act[2] = 0;
	for (uint32_t h = LXP_SIG_DFL; h <= LXP_SIG_IGN; h++) {
		act[0] = h;
		assert_int_equal(set_action(p, LXP_SIGUSR2, act, NULL), 0);
		assert_int_equal(set_action(p, LXP_SIGUSR2, NULL, act), 0);
		assert_int_equal(act[0], h);
		assert_true(act[1] & LXP_SA_SIGINFO);
		assert_null(p->sig_snapshots);
	}
	act[0] = 0x301;
	act[2] = 0x401;
	assert_int_equal(set_action(p, LXP_SIGINT, act, act + 1), -LXP_EFAULT);
	assert_int_equal(set_action(p, LXP_SIGINT, act, act), -LXP_ENOMEM);
	assert_int_equal(act[0], 0x301);
	assert_int_equal(p->sighand->handler[LXP_SIGINT], 0x101);
	assert_null(p->sig_snapshots);

	_Alignas(16) uint8_t pool[LXP_SIG_SNAPSHOT_SIZE * LXP_SIGNAL_NEST_MAX + 64];
	assert_int_equal(lxp_arena_init(p->mm->arena, pool, sizeof(pool)), LXP_OK);
	p->mm->pool_lo = (uintptr_t)pool;
	p->mm->pool_hi = (uintptr_t)pool + sizeof(pool);
	assert_int_equal(set_action(p, LXP_SIGINT, act, act), 0);
	assert_int_equal(act[0], 0x101);
	assert_int_equal(act[2], 0x201);
	assert_non_null(p->sig_snapshots);
	act[0] = LXP_SIG_DFL;
	act[2] = 0;
	assert_int_equal(set_action(p, LXP_SIGUSR2, act, NULL), 0);
	act[1] = LXP_SA_SIGINFO;
	assert_int_equal(set_action(p, LXP_SIGUSR2, act, NULL), 0);
	assert_int_equal(set_action(p, LXP_SIGUSR1, NULL, act), 0);
	assert_int_equal(act[2], 0x201);
	assert_false(act[1] & LXP_SA_SIGINFO);
	struct lxp_frame f = {.r = {[1] = 11, [2] = 22, [13] = 4096}};
	lxp_deliver_signal(&f, p, LXP_SIGUSR1, 0);
	assert_int_equal(f.r[14], 0x201);
	assert_int_equal(f.r[1], 11);
	assert_int_equal(f.r[2], 22);
	lxp_sig_restore(&f, p);

	p->group->tgid = 72;
	p->group->uid.real = 0x87654321u;
	p->sig_blocked = lxp_sig_bit(LXP_SIGINT);
	assert_int_equal(trap_call(p, LXP_NR_tkill, p->pid, LXP_SIGINT, 0), 0);
	p->sig_blocked = 0;
	assert_int_equal(lxp_pending_take(p), LXP_SIGINT);
	lxp_signal_latch(p, LXP_SIGINT);
	lxp_deliver_signal(&f, p, LXP_SIGINT, -LXP_EINTR);
	int32_t *info = (void *)p->sig_snapshots;
	assert_int_equal(f.r[14], 0x401);
	assert_int_equal(f.r[1], (uint32_t)(uintptr_t)info);
	assert_int_equal(f.r[2], f.r[1] + 128);
	assert_int_equal(info[2], LXP_SI_TKILL);
	assert_int_equal(info[3], 72);
	assert_int_equal((uint32_t)info[4], 0x87654321u);
	assert_int_equal(info[40], -LXP_EINTR);
	lxp_sig_restore(&f, p);
	assert_int_equal(lxp_pending_take(p), LXP_SIGINT);
	lxp_deliver_signal(&f, p, LXP_SIGINT, -LXP_EINTR);
	assert_int_equal(info[2], LXP_SI_KERNEL);
	assert_int_equal(info[4], 0);
	assert_int_equal(set_action(p, LXP_SIGINT, act, act), 0);
	assert_true(act[1] & LXP_SA_SIGINFO);
	assert_int_equal(act[0], 0x301);
	assert_int_equal(act[2], 0x401);
	assert_false(lxp_sig_has_info(p, LXP_SIGINT));
	lxp_sig_restore(&f, p);
	assert_int_equal(f.r[1], 11);
	assert_int_equal(f.r[2], 22);
}

static void test_siginfo_restart(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = lxp_slot_proc(0);
	_Alignas(8) uint32_t words[752 / 4];
	memset(words, 0xff, sizeof(words));
	p->sig_snapshots = (void *)words;
	p->mm->region_lo = (uintptr_t)words;
	p->mm->region_hi = (uintptr_t)words + sizeof(words);
	p->sighand->handler[LXP_SIGCHLD] = 0x101;
	p->sighand->siginfo = p->sighand->restart = lxp_sig_bit(LXP_SIGCHLD);
	uint64_t saved = lxp_sig_bit(64) | lxp_sig_bit(LXP_SIGINT);
	p->sigsuspend_saved_mask = saved;
	p->sigsuspend_active = 1;
	struct lxp_resume_ctx *r = &g_lxp_rt.slots[0].resume;
	*r = (struct lxp_resume_ctx){
		.r1 = 11, .r2 = 22, .r4_11 = {[5] = 99}, .sp = 4096, .pc = 0x203};
	g_lxp_rt.slots[0].syscall_r0 = 42;
	lxp_reap_to_parent(1, 47, 1, 0xfedcba98u, 123 << 8, LXP_SIGCHLD, 0, 0);
	assert_int_equal(lxp_pending_take(p), LXP_SIGCHLD);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
	lxp_deliver_signal_parked(0, p, LXP_SIGCHLD, -LXP_EINTR, 1);
	assert_int_equal(r->r1, (uint32_t)(uintptr_t)words);
	assert_int_equal(r->r2, r->r1 + 128);
	const uint32_t expected[752 / 4] = {LXP_SIGCHLD,
					    0,
					    LXP_CLD_EXITED,
					    47,
					    0xfedcba98u,
					    123,
					    [35] = 2,
					    [39] = (uint32_t)saved,
					    42,
					    11,
					    22,
					    [49] = 99,
					    [53] = 4096,
					    [55] = 0x200,
					    1u << 24,
					    [58] = (uint32_t)saved,
					    saved >> 32};
	assert_memory_equal(words, expected, sizeof(words));
	memset(words, 0, sizeof(words));
	struct lxp_frame f = {.r = {[13] = 4096}};
	lxp_sig_restore(&f, p);
	assert_int_equal(f.r[0], 42);
	assert_int_equal(f.r[9], 99);
	assert_int_equal(f.r[15], 0x200);
	assert_int_equal(p->sig_blocked, saved);
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

static void test_siginfo_storage_fault(void **state)
{
	(void)state;
	for (int parked = 0; parked <= 1; parked++) {
		reset_state(NULL);
		make_valid_running_slot(0, 0);
		lxp_proc_t *p = lxp_slot_proc(0);
		p->sighand->handler[LXP_SIGINT] = 0x101;
		p->sighand->siginfo = lxp_sig_bit(LXP_SIGINT);
		if (parked) {
			assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
			lxp_deliver_signal_parked(0, p, LXP_SIGINT, 0, 0);
			assert_true(lxp_primary_slot_pending(0));
			assert_int_equal(g_mock.resume_calls, 0);
		} else {
			_Alignas(8) uint8_t buffer[752] = {42};
			p->sig_snapshots = buffer;
			p->mm->region_lo = (uintptr_t)buffer;
			p->mm->region_hi = (uintptr_t)buffer + sizeof(buffer) - 1;
			struct lxp_frame f = {0};
			lxp_deliver_signal(&f, p, LXP_SIGINT, 0);
			assert_int_equal(buffer[0], 42);
			assert_true(lxp_primary_slot_pending(0));
		}
		assert_int_equal(p->exit_signal, LXP_SIGSEGV);
		assert_int_equal(p->exit_reason, LXP_EXIT_REASON_MEMORY_FAULT);
	}
}

/* SIGKILL and SIGSTOP cannot be caught or ignored: rt_sigaction refuses a new action for
 * them without touching the table, but still reports their default one. */
static void test_sigaction_refuses_sigkill_and_sigstop(void **state)
{
	(void)state;
	make_valid_running_slot(0, 0);
	lxp_proc_t *p = &g_lxp_rt.slots[0].proc;
	p->mm->region_lo = (uintptr_t)g_mock_regions[0];
	p->mm->region_hi = (uintptr_t)g_mock_regions[0] + sizeof(g_mock_regions[0]);
	uint32_t *act = (uint32_t *)(void *)g_mock_regions[0];
	uint32_t *oact = act + 5;
	act[3] = act[4] = 0;
	p->sighand->restorer = 0x9999u;

	const int sigs[] = {LXP_SIGKILL, LXP_SIGSTOP, LXP_SIGKILL};
	const uint32_t handlers[] = {0x1234u, LXP_SIG_IGN, LXP_SIG_DFL};
	for (int i = 0; i < 3; i++) {
		act[0] = handlers[i];
		act[1] = LXP_SA_RESTART;
		act[2] = 0x5678u;
		oact[0] = 0xffu;
		assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, sigs[i], (long)(uintptr_t)act,
					     (long)(uintptr_t)oact, 8, 0, 0),
				 -LXP_EINVAL);
		assert_int_equal(p->sighand->handler[sigs[i]], LXP_SIG_DFL);
		assert_int_equal(p->sighand->restorer, 0x9999u);
		assert_false(p->sighand->restart & lxp_sig_bit(sigs[i]));
		assert_int_equal(oact[0], 0xffu); /* not written on failure */
		assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, sigs[i], 0,
					     (long)(uintptr_t)oact, 8, 0, 0),
				 0);
		assert_int_equal(oact[0], LXP_SIG_DFL);
	}

	/* As on Linux: a bad act faults first, and the refusal precedes a bad oact. */
	assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, LXP_SIGKILL, 0x10, 0, 8, 0, 0),
			 -LXP_EFAULT);
	assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, LXP_SIGKILL, (long)(uintptr_t)act,
				     0x10, 8, 0, 0),
			 -LXP_EINVAL);
	act[0] = 0x1234u; /* an ordinary signal still installs */
	assert_int_equal(lxp_syscall(p, LXP_NR_rt_sigaction, LXP_SIGTERM, (long)(uintptr_t)act, 0,
				     8, 0, 0),
			 0);
	assert_int_equal(p->sighand->handler[LXP_SIGTERM], 0x1234u);
}

/* Park slot 0 in a timed wait whose svc runs at @p sp. */
static void park_timer_wait_at(lxp_proc_t *proc, uint32_t sp)
{
	g_lxp_rt.slots[0].resume.sp = sp;
	g_lxp_rt.slots[0].resume.pc = 0x2221u;
	assert_int_equal(lxp_wait_begin(proc,
					&(lxp_wait_t){
						.kind = LXP_WAIT_TIMER,
						.data.timer.deadline_us = 300000000u,
					}),
			 LXP_OK);
	assert_int_equal(lxp_coordinator_park_slot(0), LXP_OK);
}

/* A LinuxThreads timed wait leaves the restart handler by siglongjmp and parks
 * again at the same stack pointer. Repeated early wakes must not run out of
 * signal frames, while a handler that parks deeper keeps the outer frame. */
static void test_parked_longjmp_frames_do_not_accumulate(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGUSR1] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	for (unsigned i = 0; i < LXP_SIGNAL_NEST_MAX + 2u; i++) {
		park_timer_wait_at(proc, 0x20008000u);
		lxp_signal_latch(proc, LXP_SIGUSR1);
		struct lxp_blocked_scan scan = lxp_scan_blocked(1);
		assert_true(scan.progress);
		assert_int_equal(proc->intent.kind, LXP_INTENT_NONE);
		assert_int_equal(g_lxp_rt.slots[0].resume.pc, 0x1235u); /* in the handler */
		proc->sig_blocked = 0; /* siglongjmp restored the mask */
	}
	assert_int_equal(g_lxp_sig_save[0].depth, 1);

	proc->sighand->handler[LXP_SIGUSR2] = 0x4444u;
	proc->sig_blocked = lxp_sig_bit(LXP_SIGUSR1);
	park_timer_wait_at(proc, 0x20007f00u);
	lxp_signal_latch(proc, LXP_SIGUSR2);
	(void)lxp_scan_blocked(1);
	assert_int_equal(g_lxp_sig_save[0].depth, 2);
}

static void test_invalid_sigreturn_parks_for_exit(void **state)
{
	const uint32_t calls[] = {LXP_NR_sigreturn, LXP_NR_rt_sigreturn};
	for (unsigned i = 0; i < 2; i++) {
		reset_state(state);
		g_lxp_rt.cfg = &g_mock_cfg;
		make_valid_running_slot(1, 1);
		struct lxp_frame f = {0};
		f.r[7] = calls[i];
		f.r[13] = 0x20008000u;
		f.r[15] = 0x2220u;
		lxp_signal_latch(&g_lxp_rt.slots[1].proc, LXP_SIGUSR1);
		if (calls[i] == LXP_NR_rt_sigreturn) {
			/* A longjmp left the only saved frame below the current SP. */
			g_lxp_sig_save[1].depth = 1;
			g_lxp_sig_save[1].frame[0].sp = f.r[13] - 0x100u;
		}

		assert_int_equal(lxp_dispatch_slot(lxp_slot_ref_at(1), &f), LXP_OK);
		assert_int_equal(g_lxp_sig_save[1].depth, 0);
		assert_int_equal(g_lxp_rt.slots[1].proc.exit_signal, LXP_SIGSEGV);
		assert_int_equal(g_lxp_rt.slots[1].proc.pending_sigs, lxp_sig_bit(LXP_SIGUSR1));
		assert_int_equal(f.r[15], (uint32_t)(uintptr_t)g_lxp_os_ops->task.park_entry & ~1u);
		unsigned cursor = 0;
		struct lxp_claimed_event event = lxp_coordinator_claim_event(&cursor);
		assert_int_equal(event.slot, 1);
		assert_int_equal(event.type, LXP_EV_EXIT);
	}
}

/* The handler entered from a parked wait returns at the parked stack pointer,
 * and rt_sigreturn restores the parked context. */
static void test_parked_handler_returns_to_parked_context(void **state)
{
	(void)state;
	g_lxp_rt.cfg = &g_mock_cfg;
	make_valid_running_slot(0, 0);
	lxp_proc_t *proc = &g_lxp_rt.slots[0].proc;
	proc->sighand->handler[LXP_SIGUSR1] = 0x1234u;
	proc->sighand->restorer = 0x5678u;
	park_timer_wait_at(proc, 0x20008000u);
	lxp_signal_latch(proc, LXP_SIGUSR1);
	(void)lxp_scan_blocked(1);
	assert_int_equal(g_lxp_sig_save[0].depth, 1);

	struct lxp_frame f = {0};
	f.r[13] = 0x20008000u;
	lxp_sig_restore(&f, proc);
	assert_int_equal(f.r[15], 0x2220u); /* the parked pc, Thumb bit cleared */
	assert_int_equal(g_lxp_sig_save[0].depth, 0);
}

int test_coord_signal_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup(test_kill_targets_process_group, reset_state),
		cmocka_unit_test_setup(test_kill_group_includes_caller, reset_state),
		cmocka_unit_test_setup(test_siginfo_actions, reset_state),
		cmocka_unit_test_setup(test_siginfo_restart, reset_state),
		cmocka_unit_test_setup(test_siginfo_storage_fault, reset_state),
		cmocka_unit_test_setup(test_signal_uid_checks, reset_state),
		cmocka_unit_test_setup(test_signal_group_permissions, reset_state),
		cmocka_unit_test_setup(test_shutdown_permissions, reset_state),
		cmocka_unit_test_setup(test_reboot_permissions, reset_state),
		cmocka_unit_test_setup(test_signal_sources, reset_state),
		cmocka_unit_test_setup(test_signal_source_bounds, reset_state),
		cmocka_unit_test_setup(test_tkill_targets_tid, reset_state),
		cmocka_unit_test_setup(test_tkill_rejects_bad_tid, reset_state),
		cmocka_unit_test_setup(test_tkill_self_is_inline, reset_state),
		cmocka_unit_test_setup(test_tgkill_targets_thread_in_group, reset_state),
		cmocka_unit_test_setup(test_setpgid_validates_group, reset_state),
		cmocka_unit_test_setup(test_setpgid_from_nonleader, reset_state),
		cmocka_unit_test_setup(test_setpgid_child_from_parent_thread, reset_state),
		cmocka_unit_test_setup(test_setpgid_getpgrp_track_group, reset_state),
		cmocka_unit_test_setup(test_running_stop_parks_at_boundary_and_continues,
				       reset_state),
		cmocka_unit_test_setup(test_stop_continue_publication_preserves_generation_order,
				       reset_state),
		cmocka_unit_test_setup(test_caught_sigcont_runs_after_boundary_resume, reset_state),
		cmocka_unit_test_setup(test_caught_sigcont_interrupts_parked_wait, reset_state),
		cmocka_unit_test_setup(test_sa_restart_reissues_an_interrupted_read, reset_state),
		cmocka_unit_test_setup(test_interrupted_read_without_sa_restart_is_eintr,
				       reset_state),
		cmocka_unit_test_setup(test_sa_restart_does_not_restart_a_sleep, reset_state),
		cmocka_unit_test_setup(test_parked_longjmp_frames_do_not_accumulate, reset_state),
		cmocka_unit_test(test_live_completion_delivers_pending),
		cmocka_unit_test(test_live_self_first),
		cmocka_unit_test(test_live_sigreturn_delivers_unblocked),
		cmocka_unit_test(test_invalid_sigreturn_parks_for_exit),
		cmocka_unit_test_setup(test_parked_handler_returns_to_parked_context, reset_state),
		cmocka_unit_test_setup(
			test_blocked_caught_sigcont_resumes_boundary_but_stays_pending,
			reset_state),
		cmocka_unit_test_setup(test_completed_gid, reset_state),
		cmocka_unit_test_setup(test_completed_gid_sa_restart, reset_state),
		cmocka_unit_test_setup(test_masked_cont_delivers_other_signal, reset_state),
		cmocka_unit_test_setup(test_blocked_caught_sigcont_keeps_parked_wait, reset_state),
		cmocka_unit_test_setup(test_caught_sigcont_does_not_resume_vfork_owned_park,
				       reset_state),
		cmocka_unit_test_setup(test_stopped_vfork_parent_release_waits_for_sigcont,
				       reset_state),
		cmocka_unit_test_setup(test_sigkill_wins_over_sigcont_for_stopped_task,
				       reset_state),
		cmocka_unit_test_setup(test_sig_stops_proc_predicate, reset_state),
		cmocka_unit_test_setup(test_stop_notify_wakes_wuntraced_waiter, reset_state),
		cmocka_unit_test_setup(test_stop_notify_queues_without_wuntraced, reset_state),
		cmocka_unit_test_setup(test_adopted_child_stop_only_signals_init, reset_state),
		cmocka_unit_test_setup(test_orphaned_group_ignores_stop_at_boundary, reset_state),
		cmocka_unit_test_setup(test_orphaned_group_ignores_stop_in_wait, reset_state),
		cmocka_unit_test_setup(test_pause_waits_for_a_caught_signal, reset_state),
		cmocka_unit_test_setup(test_pending_handler_precedes_timer_expiry, reset_state),
		cmocka_unit_test_setup(test_action_mask_during_nested_delivery, reset_state),
		cmocka_unit_test_setup(test_console_interrupt_at_entry, reset_state),
		cmocka_unit_test_setup(test_console_interrupt_while_parked, reset_state),
		cmocka_unit_test_setup(test_console_poll_blocked_or_raw, reset_state),
		cmocka_unit_test_setup(test_poll_mask_exposes_pending_signal, reset_state),
		cmocka_unit_test_setup(test_poll_mask_restored_on_completion, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_child, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_deadline, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_interrupted, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_match_and_fatal, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_match_and_handler, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_cont_handler, reset_state),
		cmocka_unit_test_setup(test_sigtimedwait_stopped, reset_state),
		cmocka_unit_test_setup(test_sigsuspend_waits_past_an_ignored_signal, reset_state),
		cmocka_unit_test_setup(test_sigsuspend_waits_past_a_stop, reset_state),
		cmocka_unit_test_setup(test_sigsuspend_leaves_no_mask_for_a_later_handler,
				       reset_state),
		cmocka_unit_test_setup(test_sigsuspend_runs_a_pending_caught_signal, reset_state),
		cmocka_unit_test_setup(test_sigsuspend_ends_in_a_pending_fatal_signal, reset_state),
		cmocka_unit_test_setup(test_alarm_reaches_a_running_task, reset_state),
		cmocka_unit_test_setup(test_interval_alarm_keeps_its_phase, reset_state),
		cmocka_unit_test_setup(test_armed_alarm_keeps_a_paused_run_busy, reset_state),
		cmocka_unit_test_setup(test_deferred_completion_takes_pending_stop_without_resume,
				       reset_state),
		cmocka_unit_test_setup(test_deferred_signal_cancels_before_execute, reset_state),
		cmocka_unit_test_setup(test_signal_interrupts_blocked_netfs_before_retry,
				       reset_state),
		cmocka_unit_test_setup(test_caught_signal_waits_for_hostfs_completion, reset_state),
		cmocka_unit_test_setup(test_held_caught_signal_stays_held, reset_state),
		cmocka_unit_test_setup(test_sigkill_escapes_held_caught_signal, reset_state),
		cmocka_unit_test_setup(test_default_sigterm_escapes_held_caught_signal,
				       reset_state),
#if LXP_ENABLE_FS
		cmocka_unit_test_setup(test_hostfs_retry_error_releases_request, reset_state),
		cmocka_unit_test_setup(test_hostfs_stopped_term_preserves_wait, reset_state),
		cmocka_unit_test_setup(test_hostfs_wait_exit_releases_request, reset_state),
#if LXP_ENABLE_NETFS
		cmocka_unit_test_setup(test_queued_netfs_owner_exit, reset_state),
		cmocka_unit_test_setup(test_inflight_netfs_owner_exit, reset_state),
		cmocka_unit_test_setup(test_netfs_disconnect_discards_queued_clunk, reset_state),
		cmocka_unit_test_setup(test_netfs_disconnect_stat_fid, reset_state),
#if LXP_ENABLE_NETFS_EXEC
		cmocka_unit_test_setup(test_netfs_disconnect_exec_fid, reset_state),
#endif
		cmocka_unit_test_setup(test_netfs_disconnect_releases_pending_opens, reset_state),
		cmocka_unit_test_setup(test_hostfs_open_replay_handoff_to_netfs, reset_state),
#endif
#endif
#if LXP_ENABLE_DEV
		cmocka_unit_test_setup(test_raw_read_handler, reset_state),
		cmocka_unit_test_setup(test_raw_read_closed_handler, reset_state),
		cmocka_unit_test_setup(test_device_wait_exit_cancels_request, reset_state),
#endif
		cmocka_unit_test_setup(test_pending_deliverable, reset_state),
		cmocka_unit_test_setup(test_sigaction_refuses_sigkill_and_sigstop, reset_state),
		cmocka_unit_test_setup(test_stopped_wait_completion_is_retained_until_sigcont,
				       reset_state),
	};
	return cmocka_run_group_tests_name("coordinator: signals", tests, NULL, NULL);
}
