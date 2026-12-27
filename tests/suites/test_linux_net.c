/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Linux personality socket-layer tests: drive lxp_syscall() (no hardware
 * SVC, no run loop) against a real host loopback listener to check the
 * FD_SOCKET routing — socket/connect/send/recv/close, sockaddr + errno
 * translation, the deferred (park + coordinator-retry) path, O_NONBLOCK, and
 * fd refcounting across dup. The backing ove_socket is the POSIX backend, so
 * this is a hermetic loopback integration test (as test_net_loopback.c is).
 */

#include "../framework/lxp_test.h"
#include "../framework/lxp_stat_view.h"
#include "lxp_arena.h"
#include "net/lxp_net.h"
#include "lxp_syscall.h"
#include "lxp_provider.h"
#include "fs/lxp_poll.h"
#include "lxp/ports/posix.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint8_t g_pool[8192] __attribute__((aligned(16)));
static const lxp_net_ops_t *g_probe_net_ops;
static unsigned g_probe_nonblock_failures;
static unsigned g_probe_closes;

static int probe_set_nonblock(lxp_socket_t socket, int nonblock)
{
	if (g_probe_nonblock_failures > 0) {
		g_probe_nonblock_failures--;
		return LXP_ERR_NOT_SUPPORTED;
	}
	return g_probe_net_ops->sock_set_nonblock(socket, nonblock);
}

static void probe_close(lxp_socket_t socket)
{
	g_probe_closes++;
	g_probe_net_ops->sock_close(socket);
}

static void publish_net(const lxp_net_ops_t *net_ops)
{
	lxp_providers_publish(net_ops,
#if LXP_ENABLE_DEV
			      g_lxp_display_ops,
#else
			      NULL,
#endif
#if LXP_ENABLE_FS
			      g_lxp_fs_ops,
#else
			      NULL,
#endif
#if LXP_ENABLE_BLOCK
			      g_lxp_block_ops
#else
			      NULL
#endif
	);
}

static void setup(lxp_proc_t *p, lxp_arena_t *arena)
{
	assert_int_equal(lxp_arena_init(arena, g_pool, sizeof(g_pool)), LXP_OK);
	assert_int_equal(lxp_proc_init(p, arena, 4096), 0);
	/* All-permitting access_ok range except NULL (region_lo = 1) — a NULL user
	 * pointer still fails lxp_guest_access_ok → -EFAULT. Matches the dev/syscall harnesses. */
	p->mm->region_lo = 1;
	p->mm->region_hi = UINTPTR_MAX;
	p->mm->pool_lo = p->mm->pool_hi = 0;
}

/* Drive a syscall and, if it parked on the socket layer or in a poll, pump the
 * coordinator retry the run loop would run. Returns the completed result. */
static long call_pump(lxp_proc_t *p, long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
	long r = lxp_syscall(p, nr, a0, a1, a2, a3, a4, a5);
	lxp_wait_kind_t kind = p->wait.kind;
	if (kind != LXP_WAIT_SOCKET && kind != LXP_WAIT_POLL)
		return r;
	for (int i = 0; i < 4000; i++) {
		long rr = kind == LXP_WAIT_POLL ? lxp_poll_retry(p) : lxp_sock_retry(p);
		if (rr != -LXP_EAGAIN) {
			(void)lxp_wait_complete(p, kind);
			return rr;
		}
		struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000}; /* 0.5 ms */
		nanosleep(&ts, NULL);
	}
	(void)lxp_wait_cancel(p);
	return -LXP_EAGAIN;
}

/* A blocking POSIX loopback listener; the guest connects to it. Returns the
 * listening fd and writes the bound port. */
static int host_listen(int *port)
{
	int ls = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(ls >= 0);
	int one = 1;
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = 0; /* ephemeral */
	assert_int_equal(bind(ls, (struct sockaddr *)&sa, sizeof(sa)), 0);
	assert_int_equal(listen(ls, 1), 0);
	socklen_t sl = sizeof(sa);
	assert_int_equal(getsockname(ls, (struct sockaddr *)&sa, &sl), 0);
	*port = ntohs(sa.sin_port);
	return ls;
}

/* getsockopt(SOL_SOCKET, SO_TYPE) on guest @p fd. */
static int sock_type(lxp_proc_t *p, long fd)
{
	int v = -1;
	uint32_t len = sizeof(v);
	assert_int_equal(lxp_syscall(p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_TYPE,
				     (long)(uintptr_t)&v, (long)(uintptr_t)&len, 0),
			 0);
	assert_int_equal(len, sizeof(v));
	return v;
}

static void guest_addr(lxp_sockaddr_in *a, int port)
{
	memset(a, 0, sizeof(*a));
	a->sin_family = LXP_AF_INET;
	a->sin_port = htons((uint16_t)port); /* network order, as a guest passes */
	a->sin_addr = htonl(INADDR_LOOPBACK);
}

/* ---- tests ----------------------------------------------------------------- */

/* SO_TYPE reports the socket(2) type without the SOCK_NONBLOCK / SOCK_CLOEXEC bits;
 * the same option number at another level is not SO_TYPE. */
static void test_net_so_type(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long st = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET,
			      LXP_SOCK_STREAM | LXP_SOCK_NONBLOCK | LXP_SOCK_CLOEXEC, 0, 0, 0, 0);
	assert_true(st >= 3);
	assert_int_equal(sock_type(&p, st), LXP_SOCK_STREAM);
	long dg = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(dg >= 3);
	assert_int_equal(sock_type(&p, dg), LXP_SOCK_DGRAM);

	int v = -1;
	uint32_t len = 8;
	for (int i = 0; i < 2; i++) {
		int level = i ? LXP_SOL_SOCKET : LXP_IPPROTO_TCP;
		int name = i ? 999 : LXP_SO_TYPE;
		assert_int_equal(lxp_syscall(&p, LXP_NR_getsockopt, st, level, name, (long)&v,
					     (long)&len, 0),
				 -LXP_ENOPROTOOPT);
		assert_int_equal(v, -1);
		assert_int_equal(len, 8);
	}

	lxp_syscall(&p, LXP_NR_close, dg, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, st, 0, 0, 0, 0, 0);
}

static void test_net_getsockopt_lengths(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);

	int type = LXP_SOCK_STREAM;
	for (uint32_t cap = 0; cap <= 8; cap++) {
		uint32_t len = cap;
		uint32_t copied = cap < sizeof(type) ? cap : sizeof(type);
		unsigned char buf[8], expected[8];
		memset(buf, 0xa5, sizeof(buf));
		memset(expected, 0xa5, sizeof(expected));
		memcpy(expected, &type, copied);
		assert_int_equal(lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_TYPE,
					     cap ? (long)buf : 0, (long)&len, 0),
				 0);
		assert_int_equal(len, copied);
		assert_memory_equal(buf, expected, sizeof(buf));
	}
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static long guest_tcp_info(lxp_proc_t *p, long fd, void *buf, uint32_t *len)
{
	return lxp_syscall(p, LXP_NR_getsockopt, fd, LXP_IPPROTO_TCP, LXP_TCP_INFO, (long)buf,
			   (long)len, 0);
}

static int info_result;
static unsigned info_calls;
static lxp_tcp_info_t info_sample;

static int probe_tcp_info(lxp_socket_t s, lxp_tcp_info_t *info)
{
	(void)s;
	info_calls++;
	*info = info_sample;
	return info_result;
}

static void test_net_tcp_info(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	long dg = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3 && dg >= 3);
	const lxp_net_ops_t *ops = g_lxp_net_ops;
	static lxp_net_ops_t probe;
	probe = *ops;
	probe.sock_tcp_info = probe_tcp_info;
	publish_net(&probe);
	info_sample = (lxp_tcp_info_t){.state = 1,
				       .snd_mss = 1460,
				       .pmtu = 1500,
				       .rtt_us = 100000,
				       .rttvar_us = 150,
				       .snd_cwnd = 12,
				       .total_retrans = 42,
				       .reord_seen = 37,
				       .snd_wnd = 123456};
	info_result = LXP_OK;
	unsigned char buf[302], expected[302];
	uint32_t words[70] = {[16 / 4] = 1460, [60 / 4] = 1500,	  [68 / 4] = 100000,
			      [72 / 4] = 150,  [80 / 4] = 12,	  [100 / 4] = 42,
			      [220 / 4] = 37,  [228 / 4] = 123456};
	((unsigned char *)words)[0] = 1;
	for (uint32_t cap = 0; cap <= 300; cap++) {
		uint32_t len = cap, n = cap < 280 ? cap : 280;
		memset(buf, 0xa5, sizeof(buf));
		memset(expected, 0xa5, sizeof(expected));
		memcpy(expected + 1, words, n);
		assert_int_equal(guest_tcp_info(&p, fd, cap ? buf + 1 : NULL, &len), 0);
		assert_int_equal(len, n);
		assert_memory_equal(buf, expected, sizeof(buf));
	}

	memset(buf, 0xa5, sizeof(buf));
	memcpy(expected, buf, sizeof(buf));
	info_calls = 0;
	uint32_t len = UINT32_MAX;
	assert_int_equal(guest_tcp_info(&p, fd, buf, &len), -LXP_EINVAL);
	assert_int_equal(len, UINT32_MAX);
	len = 300;
	assert_int_equal(guest_tcp_info(&p, dg, buf, &len), -LXP_ENOPROTOOPT);
	assert_int_equal(guest_tcp_info(&p, fd, buf, NULL), -LXP_EFAULT);
	assert_int_equal(guest_tcp_info(&p, fd, NULL, &len), -LXP_EFAULT);
	assert_int_equal(guest_tcp_info(&p, fd, (void *)(UINTPTR_MAX - 100), &len), -LXP_EFAULT);
	assert_int_equal(info_calls, 0);
	info_result = LXP_ERR_PERMISSION;
	assert_int_equal(guest_tcp_info(&p, fd, buf, &len), -LXP_EACCES);
	assert_int_equal(len, 300);
	assert_memory_equal(buf, expected, sizeof(buf));

	memset(expected, 0, 280);
	for (int i = 0; i < 3; i++) {
		probe.sock_tcp_info = i == 0 ? NULL : probe_tcp_info;
		info_result = i == 1 ? LXP_ERR_NOT_SUPPORTED : LXP_OK;
		if (i == 2) {
			info_sample = (lxp_tcp_info_t){.snd_mss = 900};
			memcpy(expected + 16, &info_sample.snd_mss, 4);
		}
		memset(buf, 0xa5, sizeof(buf));
		len = 300;
		assert_int_equal(guest_tcp_info(&p, fd, buf, &len), 0);
		assert_int_equal(len, 280);
		assert_memory_equal(buf, expected, sizeof(buf));
	}
	publish_net(ops);
	lxp_syscall(&p, LXP_NR_close, dg, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static long guest_maxseg(lxp_proc_t *p, long fd, void *buf, uint32_t *len)
{
	return lxp_syscall(p, LXP_NR_getsockopt, fd, LXP_IPPROTO_TCP, LXP_TCP_MAXSEG, (long)buf,
			   (long)len, 0);
}

static void test_net_tcp_maxseg(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	long dg = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3 && dg >= 3);
	const lxp_net_ops_t *ops = g_lxp_net_ops;
	static lxp_net_ops_t probe;
	probe = *ops;
	probe.sock_tcp_info = probe_tcp_info;
	publish_net(&probe);
	info_sample = (lxp_tcp_info_t){.snd_mss = 1478};
	info_result = LXP_OK;
	const uint32_t caps[] = {4, 0, 1, 2, 3, 5, INT32_MAX};
	for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
		uint32_t len = caps[i], n = len < 4 ? len : 4;
		unsigned char buf[8], expected[8];
		memset(buf, 0xa5, sizeof(buf));
		memcpy(expected, buf, sizeof(buf));
		memcpy(expected + 1, &info_sample.snd_mss, n);
		info_calls = 0;
		assert_int_equal(guest_maxseg(&p, fd, len ? buf + 1 : NULL, &len), 0);
		assert_int_equal(info_calls, 1);
		assert_int_equal(len, n);
		assert_memory_equal(buf, expected, sizeof(buf));
	}

	int32_t val = -1;
	uint32_t len = 0x80000000u;
	info_calls = 0;
	assert_int_equal(guest_maxseg(&p, fd, &val, &len), -LXP_EINVAL);
	assert_int_equal(len, 0x80000000u);
	len = 8;
	assert_int_equal(guest_maxseg(&p, fd, &val, NULL), -LXP_EFAULT);
	assert_int_equal(guest_maxseg(&p, fd, NULL, &len), -LXP_EFAULT);
	assert_int_equal(guest_maxseg(&p, fd, (void *)(UINTPTR_MAX - 2), &len), -LXP_EFAULT);
	assert_int_equal(guest_maxseg(&p, dg, &val, &len), -LXP_ENOPROTOOPT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_TCP_MAXSEG,
				     (long)&val, (long)&len, 0),
			 -LXP_ENOPROTOOPT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_IPPROTO_TCP, LXP_TCP_MAXSEG,
				     (long)&val, sizeof(val), 0),
			 -LXP_ENOPROTOOPT);
	assert_int_equal(info_calls, 0);
	assert_int_equal(val, -1);
	assert_int_equal(len, 8);

	const struct {
		int result;
		uint32_t mss;
		long rc;
	} cases[] = {
		{LXP_OK, 0, -LXP_ENOPROTOOPT},
		{LXP_ERR_NOT_SUPPORTED, 1460, -LXP_ENOPROTOOPT},
		{LXP_ERR_EOF, 1460, -LXP_EIO},
		{LXP_ERR_PERMISSION, 1460, -LXP_EACCES},
		{LXP_OK, 0x80000000u, -LXP_EIO},
		{LXP_OK, INT32_MAX, 0},
		{LXP_OK, 1, 0},
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		info_result = cases[i].result;
		info_sample.snd_mss = cases[i].mss;
		len = 8;
		val = -1;
		assert_int_equal(guest_maxseg(&p, fd, &val, &len), cases[i].rc);
		assert_int_equal(val, cases[i].rc ? -1 : (int32_t)cases[i].mss);
		assert_int_equal(len, cases[i].rc ? 8 : 4);
	}
	probe.sock_tcp_info = NULL;
	len = 8;
	val = -1;
	assert_int_equal(guest_maxseg(&p, fd, &val, &len), -LXP_ENOPROTOOPT);
	assert_int_equal(len, 8);
	assert_int_equal(val, -1);
	publish_net(ops);
	lxp_syscall(&p, LXP_NR_close, dg, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static int guest_buffer(lxp_proc_t *p, long fd, int name)
{
	int size = 0;
	uint32_t len = 8;
	assert_int_equal(lxp_syscall(p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, name, (long)&size,
				     (long)&len, 0),
			 0);
	assert_int_equal(len, sizeof(size));
	assert_true(size > 0);
	return size;
}

static void test_net_buffers(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	for (int udp = 0; udp <= 1; udp++) {
		int type = udp ? LXP_SOCK_DGRAM : LXP_SOCK_STREAM;
		long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, type, 0, 0, 0, 0);
		long peer = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, type, 0, 0, 0, 0);
		int ref = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
		assert_true(fd >= 3 && peer >= 3 && ref >= 0);
		for (int tx = 0; tx <= 1; tx++) {
			int name = tx ? LXP_SO_SNDBUF : LXP_SO_RCVBUF;
			int native = tx ? SO_SNDBUF : SO_RCVBUF;
			int other = tx ? LXP_SO_RCVBUF : LXP_SO_SNDBUF;
			int before = guest_buffer(&p, fd, name);
			int unchanged = guest_buffer(&p, fd, other);
			int val = tx ? 4096 : 8192;
			socklen_t len = sizeof(val);
			assert_int_equal(setsockopt(ref, SOL_SOCKET, native, &val, len), 0);
			assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET,
						     name, (long)&val, len, 0),
					 0);
			assert_int_equal(getsockopt(ref, SOL_SOCKET, native, &val, &len), 0);
			assert_int_equal(guest_buffer(&p, fd, name), val);
			assert_int_equal(guest_buffer(&p, fd, other), unchanged);
			assert_int_equal(guest_buffer(&p, peer, name), before);
		}
		close(ref);
		lxp_syscall(&p, LXP_NR_close, peer, 0, 0, 0, 0, 0);
		lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	}
}

static void test_net_buffer_errors(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	int val = 1;
	long v = (long)&val;
	for (int len = 3; len >= -1; len--)
		assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET,
					     LXP_SO_SNDBUF, v, len, 0),
				 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET, LXP_SO_SNDBUF, 0, 4,
				     0),
			 -LXP_EFAULT);
	for (val = -1; val <= 0; val++)
		assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET,
					     LXP_SO_SNDBUF, v, 4, 0),
				 -LXP_EINVAL);

	const lxp_net_ops_t *ops = g_lxp_net_ops;
	lxp_net_ops_t legacy = *ops;
	legacy.sock_buffer = NULL;
	publish_net(&legacy);
	uint32_t len = 8;
	long get = lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_SNDBUF, v,
			       (long)&len, 0);
	long set = lxp_syscall(&p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET, LXP_SO_SNDBUF, v, 4, 0);
	publish_net(ops);
	assert_int_equal(get, -LXP_ENOPROTOOPT);
	assert_int_equal(set, -LXP_ENOPROTOOPT);
	assert_int_equal(val, 1);
	assert_int_equal(len, 8);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static long set_reuse(lxp_proc_t *p, long fd, int val)
{
	return lxp_syscall(p, LXP_NR_setsockopt, fd, LXP_SOL_SOCKET, LXP_SO_REUSEADDR, (long)&val,
			   sizeof(val), 0);
}

static int probe_reuse(lxp_socket_t s, int enabled)
{
	(void)s;
	return enabled == 1 ? LXP_ERR_PERMISSION : LXP_ERR_EOF;
}

static void test_net_reuse_errors(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	const lxp_net_ops_t *ops = g_lxp_net_ops;
	lxp_net_ops_t probe = *ops;
	probe.sock_set_reuseaddr = NULL;
	publish_net(&probe);
	long absent = set_reuse(&p, fd, 1);
	probe.sock_set_reuseaddr = probe_reuse;
	long on = set_reuse(&p, fd, -2);
	long off = set_reuse(&p, fd, 0);
	publish_net(ops);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	assert_int_equal(absent, -LXP_ENOPROTOOPT);
	assert_int_equal(on, -LXP_EACCES);
	assert_int_equal(off, -LXP_EIO);
}

static void test_net_reuseaddr(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	long peer = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3 && peer >= 3);
	lxp_sockaddr_in dst;
	guest_addr(&dst, 0);
	unsigned len = sizeof(dst);
	assert_int_equal(set_reuse(&p, fd, -1), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, fd, (long)&dst, len, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockname, fd, (long)&dst, (long)&len, 0, 0, 0),
			 0);
	assert_int_equal(set_reuse(&p, peer, 1), 0);
	assert_int_equal(set_reuse(&p, peer, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, peer, (long)&dst, len, 0, 0, 0),
			 -LXP_EADDRINUSE);
	assert_int_equal(set_reuse(&p, peer, 1), 0);
	long result = lxp_syscall(&p, LXP_NR_bind, peer, (long)&dst, len, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, peer, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	assert_int_equal(result, 0);
}

static void test_net_setsockopt(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long st = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	long dg = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(st >= 3 && dg >= 3);

	int one = 1;
	long v = (long)&one;
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET, 999, v, 4, 0),
			 -LXP_ENOPROTOOPT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET, LXP_SO_TYPE, v, 4,
				     0),
			 -LXP_ENOPROTOOPT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_IPPROTO_TCP, LXP_TCP_NODELAY, v,
				     4, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, dg, LXP_IPPROTO_TCP, LXP_TCP_NODELAY, v,
				     4, 0),
			 -LXP_ENOPROTOOPT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, dg, LXP_SOL_SOCKET, LXP_SO_BROADCAST, v,
				     4, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET, LXP_SO_BROADCAST, v,
				     4, 0),
			 -LXP_ENOPROTOOPT);
	for (int len = -1; len < 4; len++)
		assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET,
					     LXP_SO_REUSEADDR, v, len, 0),
				 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET, LXP_SO_REUSEADDR, 0,
				     4, 0),
			 -LXP_EFAULT);
	p.mm->region_hi = (uintptr_t)&one + sizeof(one);
	assert_int_equal(lxp_syscall(&p, LXP_NR_setsockopt, st, LXP_SOL_SOCKET, LXP_SO_REUSEADDR, v,
				     8, 0),
			 0);
	assert_int_equal(one, 1);

	lxp_syscall(&p, LXP_NR_close, dg, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, st, 0, 0, 0, 0, 0);
}

static void test_net_socket_open_stat(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_SOCKET);

	/* fstat reports a socket. */
	struct {
		uint64_t st_dev;
		uint8_t pad0[4];
		uint32_t __ino;
		uint32_t st_mode;
		uint8_t rest[96];
	} st;
	memset(&st, 0, sizeof(st));
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)&st, 0, 0, 0, 0), 0);
	assert_int_equal(st.st_mode & LXP_S_IFMT, LXP_S_IFSOCK);
	/* SOCK_CLOEXEC marks the new descriptor close-on-exec. */
	long cfd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM | LXP_SOCK_CLOEXEC,
			       0, 0, 0, 0);
	assert_true(cfd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, cfd, 0, 0, 0, 0, 0), 0);

	/* statx on the descriptor reports the same. */
	uint8_t sx[256] = {0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_statx, fd, (long)(uintptr_t)"", LXP_AT_EMPTY_PATH, 0,
				     (long)(uintptr_t)sx, 0),
			 0);
	assert_int_equal(lxp_view_statx(sx).mode, st.st_mode);

	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_FREE);

	/* An unsupported family is rejected with the Linux errno. (SOCK_RAW is now
	 * supported for ping — see test_net_raw_socket.) */
	assert_int_equal(lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET6, LXP_SOCK_STREAM, 0, 0, 0, 0),
			 -LXP_EAFNOSUPPORT);
}

/* LXP's park/retry model is safe only while every native socket is
 * nonblocking. A provider failure must close the native handle and leave both
 * the socket and fd pools reusable rather than publishing a blocking socket. */
static void test_net_open_rejects_blocking_provider(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	g_probe_net_ops = g_lxp_net_ops;
	lxp_net_ops_t probe = *g_probe_net_ops;
	probe.sock_set_nonblock = probe_set_nonblock;
	probe.sock_close = probe_close;
	g_probe_nonblock_failures = LXP_NSOCK + 1u;
	g_probe_closes = 0;
	publish_net(&probe);

	for (unsigned i = 0; i < LXP_NSOCK + 1u; i++)
		assert_int_equal(lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0,
					     0, 0),
				 -LXP_EOPNOTSUPP);
	assert_int_equal(g_probe_closes, LXP_NSOCK + 1u);

	/* More failures than the pool depth followed by a successful open prove
	 * that neither side leaked a slot. */
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_probe_closes, LXP_NSOCK + 2u);
	publish_net(g_probe_net_ops);
}

/* Provider results a refused connect can produce: some stacks (lwIP) report the RST that
 * answers the SYN as a reset. Linux reports ECONNREFUSED, so the guest must see that. */
static int g_probe_connect_result;
static int g_probe_error;
static unsigned g_error_reads;

static int probe_connect(lxp_socket_t socket, const lxp_sockaddr_t *addr, uint64_t timeout_ns)
{
	(void)socket;
	(void)addr;
	(void)timeout_ns;
	return g_probe_connect_result;
}

static int probe_poll(lxp_socket_t socket, unsigned events, unsigned *revents,
		      uint64_t timeout_ns)
{
	(void)socket;
	(void)events;
	(void)timeout_ns;
	*revents = LXP_SOCK_POLLERR | LXP_SOCK_POLLHUP;
	return LXP_OK;
}

static int probe_get_error(lxp_socket_t socket)
{
	(void)socket;
	g_error_reads++;
	return g_probe_error;
}

static void test_net_connect_reset_is_refused(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	g_probe_net_ops = g_lxp_net_ops;
	lxp_net_ops_t probe = *g_probe_net_ops;
	probe.sock_connect = probe_connect;
	probe.sock_poll = probe_poll;
	probe.sock_get_error = probe_get_error;
	publish_net(&probe);
	lxp_sockaddr_in a;
	guest_addr(&a, 9);

	/* The connect fails at once with a reset. */
	g_probe_connect_result = LXP_ERR_NET_RESET;
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0,
				     0),
			 -LXP_ECONNREFUSED);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);

	/* A non-blocking connect is in progress, then the reset arrives: the next connect
	 * call and SO_ERROR both report the refusal. */
	g_probe_connect_result = LXP_ERR_TIMEOUT;
	g_probe_error = LXP_ERR_NET_RESET;
	fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM | LXP_SOCK_NONBLOCK, 0, 0,
			 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0,
				     0),
			 -LXP_EINPROGRESS);
	int err = 0;
	uint32_t len = UINT32_MAX;
	g_error_reads = 0;
	long negative = lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_ERROR,
				    (long)&err, (long)&len, 0);
	publish_net(g_probe_net_ops);
	assert_int_equal(negative, -LXP_EINVAL);
	assert_int_equal(len, UINT32_MAX);
	assert_int_equal(err, 0);
	assert_int_equal(g_error_reads, 0);
	publish_net(&probe);
	len = sizeof(err);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_ERROR, -1,
				     (long)&len, 0),
			 -LXP_EFAULT);
	assert_int_equal(g_error_reads, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockopt, fd, LXP_SOL_SOCKET, LXP_SO_ERROR,
				     (long)(uintptr_t)&err, (long)(uintptr_t)&len, 0),
			 0);
	assert_int_equal(err, LXP_ECONNREFUSED);
	assert_int_equal(g_error_reads, 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0,
				     0),
			 -LXP_ECONNREFUSED);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	publish_net(g_probe_net_ops);
}

static void test_net_connect_errors(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	/* connect on a non-socket fd (stdout) → ENOTSOCK. */
	lxp_sockaddr_in a;
	guest_addr(&a, 9);
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, 1, (long)(uintptr_t)&a, sizeof(a), 0, 0,
				     0),
			 -LXP_ENOTSOCK);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);

	/* NULL address → EFAULT (lxp_guest_access_ok rejects). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, fd, 0, sizeof(a), 0, 0, 0), -LXP_EFAULT);

	/* Wrong address family in the sockaddr → EAFNOSUPPORT. */
	lxp_sockaddr_in a6 = a;
	a6.sin_family = LXP_AF_INET6;
	assert_int_equal(lxp_syscall(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a6, sizeof(a6), 0, 0,
				     0),
			 -LXP_EAFNOSUPPORT);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void test_net_bind_address_not_available(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3);

	/* TEST-NET-1 is not assigned to a host interface. The provider must
	 * preserve EADDRNOTAVAIL instead of collapsing it to EOPNOTSUPP. */
	lxp_sockaddr_in a;
	memset(&a, 0, sizeof(a));
	a.sin_family = LXP_AF_INET;
	a.sin_port = 0;
	a.sin_addr = htonl(0xc0000201u);
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0),
			 -LXP_EADDRNOTAVAIL);

	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
}

static void test_net_loopback_roundtrip(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	int port = 0;
	int ls = host_listen(&port);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);

	lxp_sockaddr_in a;
	guest_addr(&a, port);
	long cr = call_pump(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0);
	assert_int_equal(cr, 0);

	int conn = accept(ls, NULL, NULL);
	assert_true(conn >= 0);

	/* guest send → host recv. */
	long sr = call_pump(&p, LXP_NR_send, fd, (long)(uintptr_t)"hello", 5, 0, 0, 0);
	assert_int_equal(sr, 5);
	char hbuf[16] = {0};
	assert_int_equal((int)recv(conn, hbuf, sizeof(hbuf), 0), 5);
	assert_memory_equal(hbuf, "hello", 5);

	/* host send → guest recv (via read(2), which routes to the socket too). */
	assert_int_equal((int)send(conn, "world", 5, 0), 5);
	char gbuf[16] = {0};
	long rr = call_pump(&p, LXP_NR_read, fd, (long)(uintptr_t)gbuf, sizeof(gbuf), 0, 0, 0);
	assert_int_equal(rr, 5);
	assert_memory_equal(gbuf, "world", 5);

	/* getpeername reports the host's loopback address. */
	lxp_sockaddr_in pa;
	uint32_t palen = sizeof(pa);
	memset(&pa, 0, sizeof(pa));
	assert_int_equal(lxp_syscall(&p, LXP_NR_getpeername, fd, (long)(uintptr_t)&pa,
				     (long)(uintptr_t)&palen, 0, 0, 0),
			 0);
	assert_int_equal(pa.sin_family, LXP_AF_INET);
	assert_int_equal(pa.sin_addr, htonl(INADDR_LOOPBACK));
	assert_int_equal(ntohs(pa.sin_port), port);

	/* host closes → guest recv returns 0 (EOF). */
	close(conn);
	long er = call_pump(&p, LXP_NR_recv, fd, (long)(uintptr_t)gbuf, sizeof(gbuf), 0, 0, 0);
	assert_int_equal(er, 0);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	close(ls);
}

static void test_net_nonblock(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	int port = 0;
	int ls = host_listen(&port);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM | LXP_SOCK_NONBLOCK,
			      0, 0, 0, 0);
	assert_true(fd >= 3);

	lxp_sockaddr_in a;
	guest_addr(&a, port);
	long cr = call_pump(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0);
	/* A non-blocking connect either completes at once (loopback) or returns
	 * EINPROGRESS — never parks. */
	assert_true(cr == 0 || cr == -LXP_EINPROGRESS);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	int conn = accept(ls, NULL, NULL);
	assert_true(conn >= 0);

	/* A non-blocking recv with no data pending returns EAGAIN, does not park. */
	char gbuf[8];
	long rr = lxp_syscall(&p, LXP_NR_recv, fd, (long)(uintptr_t)gbuf, sizeof(gbuf), 0, 0, 0);
	assert_int_equal(rr, -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	close(conn);
	close(ls);
}

static void test_net_dup_close(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	long fd2 = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(fd2 >= 3 && fd2 != fd);
	assert_int_equal(lxp_fd_kind(&p, fd2), LXP_FD_SOCKET);
	assert_int_equal(lxp_fd_backing(&p, fd2), lxp_fd_backing(&p, fd)); /* share the open */

	/* Closing one dup keeps the open alive; closing the last frees it. Then a
	 * fresh socket reuses the pool slot (no leak). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd2, 0, 0, 0, 0, 0), 0);

	/* Generic descriptor teardown releases any still-open sockets. */
	for (int i = 0; i < 4; i++) {
		long f = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
		assert_true(f >= 3);
	}
	lxp_fd_close_all(&p);
	/* After release, all pool slots are free again: 16 fresh sockets must open. */
	int opened = 0;
	for (int i = 0; i < 16; i++) {
		long f = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
		if (f >= 3)
			opened++;
	}
	assert_true(opened >= 8); /* bounded by the fd table (16), not a leak */
	lxp_fd_close_all(&p);
}

/* poll(2) on a socket must block until the fd is readable (or the timeout) — the
 * uClibc DNS resolver does poll(POLLIN) then recv(MSG_DONTWAIT), so a poll that
 * returned early/late would break name resolution. Exercises the LXP_WAIT_POLL park
 * + lxp_poll_retry re-scan for both the timeout and the readiness-wake paths. */
static void test_net_poll(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	int port = 0;
	int ls = host_listen(&port);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	lxp_sockaddr_in a;
	guest_addr(&a, port);
	assert_int_equal(call_pump(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0),
			 0);
	int conn = accept(ls, NULL, NULL);
	assert_true(conn >= 0);

	/* Timeout: nothing readable, poll(POLLIN, 120 ms) parks in LXP_WAIT_POLL, the
	 * coordinator retry re-scans until the deadline, then poll returns 0. */
	lxp_pollfd pf;
	memset(&pf, 0, sizeof(pf));
	pf.fd = (int)fd;
	pf.events = LXP_POLLIN;
	assert_int_equal(call_pump(&p, LXP_NR_poll, (long)(uintptr_t)&pf, 1, 120, 0, 0, 0), 0);
	assert_int_equal(pf.revents, 0);

	/* Readiness wake: host sends, poll(POLLIN) reports the socket readable. */
	assert_int_equal((int)send(conn, "x", 1, 0), 1);
	pf.revents = 0;
	assert_int_equal(call_pump(&p, LXP_NR_poll, (long)(uintptr_t)&pf, 1, 1000, 0, 0, 0), 1);
	assert_true((pf.revents & LXP_POLLIN) != 0);

	close(conn);
	close(ls);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* ifconfig(2) ioctls: a SIOC* on a socket fd routes to the interface-config bridge and
 * marshals struct ifreq. Uses the posix backend's synthetic interface view (deterministic
 * MAC + flags), so the address-independent gets/sets are asserted here. */
static void test_net_ifconfig(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	lxp_sock_run_begin(lxp_posix_netif());

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3);

	lxp_ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "eth0");

	/* SIOCGIFFLAGS: posix reports an up, running, broadcast interface. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, LXP_SIOCGIFFLAGS, (long)(uintptr_t)&ifr,
				     0, 0, 0),
			 0);
	assert_true(ifr.ifr_ifru.ifru_flags & LXP_IFF_UP);
	assert_true(ifr.ifr_ifru.ifru_flags & LXP_IFF_RUNNING);
	assert_true(ifr.ifr_ifru.ifru_flags & LXP_IFF_BROADCAST);

	/* SIOCGIFHWADDR: sockaddr{ARPHRD_ETHER, MAC}; posix synth = 02:00:00:DE:AD:01. */
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "eth0");
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, LXP_SIOCGIFHWADDR, (long)(uintptr_t)&ifr,
				     0, 0, 0),
			 0);
	assert_int_equal(ifr.ifr_ifru.ifru_raw[0], LXP_ARPHRD_ETHER);
	assert_int_equal(ifr.ifr_ifru.ifru_raw[2], 0x02);
	assert_int_equal(ifr.ifr_ifru.ifru_raw[7], 0x01);

	/* SIOCSIFADDR / SIOCSIFFLAGS: accepted (host owns addressing). */
	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, "eth0");
	ifr.ifr_ifru.ifru_addr.sin_family = LXP_AF_INET;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, LXP_SIOCSIFADDR, (long)(uintptr_t)&ifr,
				     0, 0, 0),
			 0);
	ifr.ifr_ifru.ifru_flags = LXP_IFF_UP;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, LXP_SIOCSIFFLAGS, (long)(uintptr_t)&ifr,
				     0, 0, 0),
			 0);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	lxp_sock_run_end();
	assert_int_equal(lxp_sock_ifsnapshot(NULL, NULL, NULL, NULL, NULL), -1);
}

/* socket(AF_INET, SOCK_RAW, IPPROTO_ICMP): busybox ping's socket. The bridge must route
 * it to the raw open path (not reject it as EPROTONOSUPPORT). Opening a raw socket needs
 * CAP_NET_RAW, so on an unprivileged host it fails with a permission error — that still
 * proves the routing (the error is not EPROTONOSUPPORT). */
static void test_net_raw_socket(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_RAW, LXP_IPPROTO_ICMP, 0, 0,
			      0);
	assert_true(fd != -LXP_EPROTONOSUPPORT);
	if (fd >= 3) {
		assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_SOCKET);
		lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	}
}

/* Exercise plain accept with a queued client and accept4 with an empty listener. */
static void test_net_server_accept(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long ls = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(ls >= 3);
	lxp_sockaddr_in a;
	guest_addr(&a, 0); /* bind to an ephemeral loopback port */
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, ls, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_listen, ls, 8, 0, 0, 0, 0), 0);

	lxp_sockaddr_in bound;
	uint32_t blen = sizeof(bound);
	memset(&bound, 0, sizeof(bound));
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockname, ls, (long)(uintptr_t)&bound,
				     (long)(uintptr_t)&blen, 0, 0, 0),
			 0);
	int port = ntohs(bound.sin_port);
	assert_true(port > 0);

	int hc = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(hc >= 0);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = htons((uint16_t)port);
	assert_int_equal(connect(hc, (struct sockaddr *)&sa, sizeof(sa)), 0);

	lxp_sockaddr_in pa;
	uint32_t palen = sizeof(pa);
	memset(&pa, 0, sizeof(pa));
	long cfd = call_pump(&p, LXP_NR_accept, ls, (long)(uintptr_t)&pa, (long)(uintptr_t)&palen,
			     0, 0, 0);
	assert_true(cfd >= 3);
	assert_int_equal(lxp_fd_kind(&p, cfd), LXP_FD_SOCKET);
	assert_int_equal(pa.sin_family, LXP_AF_INET);
	assert_int_equal(sock_type(&p, ls), LXP_SOCK_STREAM);
	assert_int_equal(sock_type(&p, cfd), LXP_SOCK_STREAM);

	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, cfd, LXP_F_GETFL, 0, 0, 0, 0), LXP_O_RDWR);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0), 0);
	guest_buffer(&p, cfd, LXP_SO_RCVBUF);
#ifdef __linux__
	uint32_t info[70], len = sizeof(info);
	assert_int_equal(guest_tcp_info(&p, cfd, info, &len), 0);
	assert_int_equal(len, sizeof(info));
	assert_int_equal(((unsigned char *)info)[0], 1); /* ESTABLISHED */
	assert_true(info[16 / 4] > 0 && info[80 / 4] > 0);
	int32_t mss = -1;
	len = sizeof(mss);
	assert_int_equal(guest_maxseg(&p, cfd, &mss, &len), 0);
	assert_int_equal(len, sizeof(mss));
	assert_int_equal(mss, info[16 / 4]);
#endif
	/* host -> guest over the accepted fd */
	assert_int_equal((int)send(hc, "ping", 4, 0), 4);
	char gbuf[16] = {0};
	long rr = call_pump(&p, LXP_NR_recv, cfd, (long)(uintptr_t)gbuf, sizeof(gbuf), 0, 0, 0);
	assert_int_equal(rr, 4);
	assert_memory_equal(gbuf, "ping", 4);

	/* guest -> host over the accepted fd */
	long sr = call_pump(&p, LXP_NR_send, cfd, (long)(uintptr_t)"pong", 4, 0, 0, 0);
	assert_int_equal(sr, 4);
	char hbuf[16] = {0};
	assert_int_equal((int)recv(hc, hbuf, sizeof(hbuf), 0), 4);
	assert_memory_equal(hbuf, "pong", 4);

	close(hc);
	lxp_syscall(&p, LXP_NR_close, cfd, 0, 0, 0, 0, 0);

	/* SOCK_NONBLOCK applies to the child. The blocking listener still parks. */
	int flags = LXP_SOCK_NONBLOCK | LXP_SOCK_CLOEXEC;
	assert_int_equal(lxp_syscall(&p, LXP_NR_accept4, ls, 0, 0, flags, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_SOCKET);
	assert_int_equal(lxp_sock_retry(&p), -LXP_EAGAIN);

	hc = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(hc >= 0);
	assert_int_equal(connect(hc, (struct sockaddr *)&sa, sizeof(sa)), 0);
	cfd = lxp_sock_retry(&p);
	assert_true(cfd >= 3);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_SOCKET), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, cfd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDWR | LXP_O_NONBLOCK);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, cfd, LXP_F_GETFD, 0, 0, 0, 0),
			 LXP_FD_CLOEXEC);
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, cfd, (long)(uintptr_t)gbuf, sizeof(gbuf), 0,
				     0, 0),
			 -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	close(hc);
	lxp_syscall(&p, LXP_NR_close, cfd, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, ls, 0, 0, 0, 0, 0);
}

/* Accepted handles have the same invariant as socket(2) handles. Exercise
 * more failures than the pool depth, then accept successfully to prove that a
 * failed nonblocking transition closes and unpublishes each native child. */
static void test_net_accept_rejects_blocking_provider(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long ls = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(ls >= 3);
	lxp_sockaddr_in a;
	guest_addr(&a, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, ls, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_listen, ls, 8, 0, 0, 0, 0), 0);
	lxp_sockaddr_in bound;
	uint32_t blen = sizeof(bound);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockname, ls, (long)(uintptr_t)&bound,
				     (long)(uintptr_t)&blen, 0, 0, 0),
			 0);

	g_probe_net_ops = g_lxp_net_ops;
	lxp_net_ops_t probe = *g_probe_net_ops;
	probe.sock_set_nonblock = probe_set_nonblock;
	probe.sock_close = probe_close;
	g_probe_nonblock_failures = LXP_NSOCK + 1u;
	g_probe_closes = 0;
	publish_net(&probe);

	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port = bound.sin_port;
	for (unsigned i = 0; i < LXP_NSOCK + 1u; i++) {
		int host = socket(AF_INET, SOCK_STREAM, 0);
		assert_true(host >= 0);
		assert_int_equal(connect(host, (struct sockaddr *)&sa, sizeof(sa)), 0);
		assert_int_equal(call_pump(&p, LXP_NR_accept, ls, 0, 0, 0, 0, 0), -LXP_EOPNOTSUPP);
		close(host);
	}
	assert_int_equal(g_probe_closes, LXP_NSOCK + 1u);
	publish_net(g_probe_net_ops);

	int host = socket(AF_INET, SOCK_STREAM, 0);
	assert_true(host >= 0);
	assert_int_equal(connect(host, (struct sockaddr *)&sa, sizeof(sa)), 0);
	long accepted = call_pump(&p, LXP_NR_accept, ls, 0, 0, 0, 0, 0);
	assert_true(accepted >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, accepted, 0, 0, 0, 0, 0), 0);
	close(host);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, ls, 0, 0, 0, 0, 0), 0);
}

/* sendmsg gathers a multi-segment iovec into the stream; recvmsg scatters a read into
 * the first segment. Ancillary data is never produced (msg_controllen/msg_flags cleared). */
static void test_net_sendmsg_recvmsg(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	int port = 0;
	int ls = host_listen(&port);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_STREAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	lxp_sockaddr_in a;
	guest_addr(&a, port);
	assert_int_equal(call_pump(&p, LXP_NR_connect, fd, (long)(uintptr_t)&a, sizeof(a), 0, 0, 0),
			 0);
	int conn = accept(ls, NULL, NULL);
	assert_true(conn >= 0);

	/* guest sendmsg (two segments "hel" + "lo") → host recv "hello". */
	char s0[] = "hel", s1[] = "lo";
	lxp_iovec siov[2] = {{s0, 3}, {s1, 2}};
	lxp_msghdr sm;
	memset(&sm, 0, sizeof(sm));
	sm.msg_iov = siov;
	sm.msg_iovlen = 2;
	long sr = call_pump(&p, LXP_NR_sendmsg, fd, (long)(uintptr_t)&sm, 0, 0, 0, 0);
	assert_int_equal(sr, 5);
	char hbuf[16] = {0};
	assert_int_equal((int)recv(conn, hbuf, sizeof(hbuf), 0), 5);
	assert_memory_equal(hbuf, "hello", 5);

	/* host send → guest recvmsg into the first segment; ancillary fields are cleared. */
	assert_int_equal((int)send(conn, "world", 5, 0), 5);
	char gbuf[16] = {0};
	lxp_iovec riov = {gbuf, sizeof(gbuf)};
	lxp_msghdr rm;
	memset(&rm, 0, sizeof(rm));
	rm.msg_iov = &riov;
	rm.msg_iovlen = 1;
	rm.msg_controllen = 123; /* must be zeroed by recvmsg */
	rm.msg_flags = 456;	 /* must be zeroed by recvmsg */
	long rr = call_pump(&p, LXP_NR_recvmsg, fd, (long)(uintptr_t)&rm, 0, 0, 0, 0);
	assert_int_equal(rr, 5);
	assert_memory_equal(gbuf, "world", 5);
	assert_int_equal(rm.msg_controllen, 0);
	assert_int_equal(rm.msg_flags, 0);

	/* A bad msghdr pointer → -EFAULT; a non-socket fd → -ENOTSOCK. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvmsg, fd, 0, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(lxp_syscall(&p, LXP_NR_sendmsg, 1, (long)(uintptr_t)&sm, 0, 0, 0, 0),
			 -LXP_ENOTSOCK);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	close(conn);
	close(ls);
}

/* A multi-segment sendmsg on a DATAGRAM socket must be gathered into ONE datagram, not sent
 * as one packet per segment (which would corrupt message boundaries). */
static void test_net_sendmsg_dgram(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	/* Host UDP listener on an ephemeral loopback port. */
	int hs = socket(AF_INET, SOCK_DGRAM, 0);
	assert_true(hs >= 0);
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert_int_equal(bind(hs, (struct sockaddr *)&sa, sizeof(sa)), 0);
	socklen_t sl = sizeof(sa);
	assert_int_equal(getsockname(hs, (struct sockaddr *)&sa, &sl), 0);

	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	lxp_sockaddr_in dst;
	guest_addr(&dst, ntohs(sa.sin_port));
	char s0[] = "hel", s1[] = "lo";
	lxp_iovec iov[2] = {{s0, 3}, {s1, 2}};
	lxp_msghdr sm;
	memset(&sm, 0, sizeof(sm));
	sm.msg_name = &dst;
	sm.msg_namelen = sizeof(dst);
	sm.msg_iov = iov;
	sm.msg_iovlen = 2;
	long sr = call_pump(&p, LXP_NR_sendmsg, fd, (long)(uintptr_t)&sm, 0, 0, 0, 0);
	assert_int_equal(sr, 5);

	/* One 5-byte datagram "hello" arrives — with per-segment fragmentation the first recv
	 * would return only "hel" (3 bytes). */
	char buf[64] = {0};
	assert_int_equal((int)recv(hs, buf, sizeof(buf), 0), 5);
	assert_memory_equal(buf, "hello", 5);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	close(hs);
}

#ifdef __linux__
static void test_net_udp_peek(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = lxp_syscall(&p, LXP_NR_socket, LXP_AF_INET, LXP_SOCK_DGRAM, 0, 0, 0, 0);
	assert_true(fd >= 3);
	lxp_sockaddr_in dst, src;
	guest_addr(&dst, 0);
	unsigned len = sizeof(dst);
	assert_int_equal(lxp_syscall(&p, LXP_NR_bind, fd, (long)&dst, len, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_getsockname, fd, (long)&dst, (long)&len, 0, 0, 0),
			 0);
	int hs = socket(AF_INET, SOCK_DGRAM, 0);
	assert_true(hs >= 0);
	struct sockaddr_in sa = {.sin_family = AF_INET,
				 .sin_port = dst.sin_port,
				 .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	assert_int_equal(connect(hs, (struct sockaddr *)&sa, sizeof(sa)), 0);
	socklen_t sl = sizeof(sa);
	assert_int_equal(getsockname(hs, (struct sockaddr *)&sa, &sl), 0);
	assert_int_equal(send(hs, "hello", 5, 0), 5);
	assert_int_equal(send(hs, "xy", 2, 0), 2);

	char buf[6] = {0};
	int peek = MSG_PEEK | MSG_DONTWAIT;
	const lxp_net_ops_t *ops = g_lxp_net_ops;
	lxp_net_ops_t legacy = *ops;
	legacy.sock_recv_dgram = NULL;
	publish_net(&legacy);
	long unsupported = lxp_syscall(&p, LXP_NR_recv, fd, (long)buf, 1, peek, 0, 0);
	publish_net(ops);
	assert_int_equal(unsupported, -LXP_EOPNOTSUPP);
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, fd, (long)buf, 1, peek, 0, 0), 1);
	assert_int_equal(buf[0], 'h');
	buf[0] = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, fd, (long)buf, 1, peek | MSG_TRUNC, 0, 0), 5);
	assert_memory_equal(buf, "h", 2);
	lxp_pollfd pf = {.fd = (int)fd, .events = LXP_POLLIN};
	assert_int_equal(lxp_syscall(&p, LXP_NR_poll, (long)&pf, 1, 0, 0, 0, 0), 1);
	assert_true(pf.revents & LXP_POLLIN);
	lxp_iovec iov = {buf, sizeof(buf)};
	lxp_msghdr m = {
		.msg_name = &src, .msg_namelen = sizeof(src), .msg_iov = &iov, .msg_iovlen = 1};
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvmsg, fd, (long)&m, MSG_DONTWAIT, 0, 0, 0), 5);
	assert_memory_equal(buf, "hello", 5);
	assert_int_equal(m.msg_flags, 0);
	assert_int_equal(src.sin_port, sa.sin_port);

	iov.iov_len = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvmsg, fd, (long)&m, peek, 0, 0, 0), 1);
	assert_int_equal(m.msg_flags, MSG_TRUNC);
	assert_memory_equal(buf, "xe", 2);
	src.sin_port = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvfrom, fd, (long)buf, 1, MSG_TRUNC, (long)&src,
				     (long)&len),
			 2);
	assert_int_equal(src.sin_port, sa.sin_port);
	assert_memory_equal(buf, "xe", 2);
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, fd, (long)buf, 1, peek, 0, 0), -LXP_EAGAIN);

	src.sin_port = 0;
	/* A guest header can be unaligned, including across a parked receive. */
	_Alignas(lxp_msghdr) unsigned char storage[sizeof(m) + 1];
	unsigned char *header = storage + 1;
	m.msg_namelen = sizeof(src) - 1;
	memcpy(header, &m, sizeof(m));
	lxp_syscall(&p, LXP_NR_recvmsg, fd, (long)header, MSG_PEEK | MSG_TRUNC, 0, 0, 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_SOCKET);
	assert_int_equal(send(hs, "abc", 3, 0), 3);
	assert_int_equal(lxp_sock_retry(&p), 3);
	(void)lxp_wait_complete(&p, LXP_WAIT_SOCKET);
	memcpy(&m, header, sizeof(m));
	assert_int_equal(m.msg_namelen, sizeof(src));
	assert_int_equal(src.sin_port, sa.sin_port);
	assert_int_equal(m.msg_flags, MSG_TRUNC);
	assert_memory_equal(buf, "ae", 2);

	m.msg_iovlen = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvmsg, fd, (long)&m, peek | MSG_TRUNC, 0, 0, 0),
			 3);
	assert_int_equal(m.msg_flags, MSG_TRUNC);
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, fd, 0, 0, MSG_DONTWAIT, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_recv, fd, 0, 0, peek, 0, 0), -LXP_EAGAIN);
	assert_int_equal(send(hs, "", 0, 0), 0);
	src.sin_port = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_recvmsg, fd, (long)&m, MSG_DONTWAIT, 0, 0, 0), 0);
	assert_int_equal(m.msg_flags, 0);
	assert_int_equal(src.sin_port, sa.sin_port);
	close(hs);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}
#endif

int test_linux_net_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_net_socket_open_stat),
		cmocka_unit_test(test_net_open_rejects_blocking_provider),
		cmocka_unit_test(test_net_connect_errors),
		cmocka_unit_test(test_net_connect_reset_is_refused),
		cmocka_unit_test(test_net_bind_address_not_available),
		cmocka_unit_test(test_net_loopback_roundtrip),
		cmocka_unit_test(test_net_sendmsg_recvmsg),
#ifdef __linux__
		cmocka_unit_test(test_net_udp_peek),
#endif
		cmocka_unit_test(test_net_sendmsg_dgram),
		cmocka_unit_test(test_net_nonblock),
		cmocka_unit_test(test_net_dup_close),
		cmocka_unit_test(test_net_poll),
		cmocka_unit_test(test_net_ifconfig),
		cmocka_unit_test(test_net_raw_socket),
		cmocka_unit_test(test_net_server_accept),
		cmocka_unit_test(test_net_so_type),
		cmocka_unit_test(test_net_getsockopt_lengths),
		cmocka_unit_test(test_net_tcp_info),
		cmocka_unit_test(test_net_tcp_maxseg),
		cmocka_unit_test(test_net_setsockopt),
		cmocka_unit_test(test_net_reuse_errors),
		cmocka_unit_test(test_net_reuseaddr),
		cmocka_unit_test(test_net_buffers),
		cmocka_unit_test(test_net_buffer_errors),
		cmocka_unit_test(test_net_accept_rejects_blocking_provider),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
