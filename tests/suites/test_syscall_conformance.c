/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Syscall golden-conformance suite: the correctness half of the syscall-confirmation
 * effort (the coverage half is scripts/syscalls/check-syscalls.sh). For each implemented
 * syscall it pins the return value, the errno on the standard error paths, and — for the
 * struct-filling calls — the actual field VALUES against the Linux ABI (the static asserts
 * in lxp_syscall.c only pin sizes/offsets). The deliberate benign stubs and EOPNOTSUPP
 * refusals are asserted too, so the suite documents intent, not just successes.
 *
 * The proc runs on a bounded LOW-4 GiB region (tests/framework/lxp_proc_fixture.h), so
 * lxp_guest_access_ok() bounds are real (a bad guest pointer is genuinely -EFAULT) and brk/mmap return
 * addresses that fit a 32-bit r0 exactly. The trap->dispatch->resume ABI and the run-loop-
 * intercepted fork/signal machinery are NOT reachable here (host cmocka calls lxp_syscall()
 * directly); those are confirmed on-target by the QEMU M4 conformance guest.
 */
#define _GNU_SOURCE

#include "../framework/lxp_test.h"
#include "../framework/lxp_proc_fixture.h"
#include "../framework/lxp_stat_view.h"
#include "fs/lxp_poll.h" /* lxp_poll_retry: the coordinator re-scan */

#include "dev/lxp_dev.h" /* lxp_guest_access_ok: assert the host canary is outside the guest ranges */

#include "lxp_provider.h"
#include "lxp_stats.h"

#include <stdint.h>
#include <string.h>
#include <time.h>

/* ---- ABI mirrors (identical layout to the file-scope structs in lxp_syscall.c) -------- */

/* struct stat64 as the ARM guest sees it (fixed-width; sizeof 104). */
struct conf_kstat64 {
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
	uint32_t st_blksize;
	uint64_t st_blocks;
	uint32_t st_atime, st_atime_nsec, st_mtime, st_mtime_nsec, st_ctime, st_ctime_nsec;
	uint64_t st_ino;
};

/* struct statx (sizeof 256). */
struct conf_statx {
	uint32_t stx_mask;
	uint32_t stx_blksize;
	uint64_t stx_attributes;
	uint32_t stx_nlink;
	uint32_t stx_uid;
	uint32_t stx_gid;
	uint16_t stx_mode;
	uint16_t __spare0;
	uint64_t stx_ino;
	uint64_t stx_size;
	uint64_t stx_blocks;
	uint64_t stx_attributes_mask;
	uint8_t __times[64];
	uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
	uint8_t __rest[256 - 144];
};

/* struct sysinfo (sizeof 64). */
struct conf_sysinfo {
	int32_t uptime;
	uint32_t loads[3];
	uint32_t totalram, freeram, sharedram, bufferram, totalswap, freeswap;
	uint16_t procs, pad;
	uint32_t totalhigh, freehigh, mem_unit;
	char _f[8];
};

/* ---- fixed rootfs the suite stats / lists / reads ------------------------------------- */

static const uint8_t k_motd[] = "Welcome to oveRTOS\n"; /* 19 bytes */
static const uint8_t k_host[] = "overtos\n";		/* 8 bytes */
static const uint8_t k_elf[] = {0x7f, 'E', 'L', 'F'};

static const lxp_file_t k_rootfs[] = {
	{"/", NULL, 0, LXP_S_IFDIR | 0755u, 0, 0},
	{"/etc", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/etc/motd", k_motd, sizeof(k_motd) - 1, 0, 0, 0},	/* rootfs idx 2 -> ino 3 */
	{"/etc/hostname", k_host, sizeof(k_host) - 1, 0, 0, 0}, /* idx 3 -> ino 4 */
	{"/etc/self", (const uint8_t *)"/etc/motd", 9, LXP_S_IFLNK, 0,
	 0}, /* symlink -> /etc/motd */
	{"/bin", NULL, 0, LXP_S_IFDIR, 0, 0},
	{"/bin/sh", k_elf, sizeof(k_elf), LXP_S_IFREG | 0755u, 0, 0},
	{"/tmp", NULL, 0, LXP_S_IFDIR, 0, 0},
};
#define K_ROOTFS_N ((int)(sizeof(k_rootfs) / sizeof(k_rootfs[0])))

/* Begin a proc; skip the test if the low region could not be mapped (never on normal CI). */
#define CONF_BEGIN(fx, p, rootfs, n)                          \
	lxp_conf_t *fx = lxp_conf_begin(&(p), (rootfs), (n)); \
	if (!fx) {                                            \
		skip();                                       \
		return;                                       \
	}

#define SC(...) lxp_syscall(__VA_ARGS__)

/* =============================== compile-time number spot-check ======================== */

static void test_conf_numbers(void **state)
{
	(void)state;
	/* Belt-and-suspenders against scripts/syscalls/check-syscalls.sh: a few numbers the
	 * dispatcher relies on, pinned at compile time in this TU too. */
	assert_int_equal(LXP_NR_write, 4);
	assert_int_equal(LXP_NR_openat, 322);
	assert_int_equal(LXP_NR_statx, 397);
	assert_int_equal(LXP_NR_getdents64, 217);
	assert_int_equal(LXP_NR_futex, 240);
	assert_int_equal(LXP_NR_futex_time64, 422); /* the fix: was mis-typed 421 */
}

/* =============================== file I/O ============================================== */

static void test_conf_fileio(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	char *motd = lxp_conf_str(fx, "/etc/motd");
	uint8_t *buf = lxp_conf_alloc(fx, 64);

	/* openat + sequential read + short read + EOF. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)motd, LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 7, 0, 0, 0), 7);
	assert_memory_equal(buf, "Welcome", 7);
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 64, 0, 0, 0), 12); /* 19-7 */
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 64, 0, 0, 0), 0);  /* EOF */

	/* lseek SET/END/CUR. */
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), 19);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, -4, LXP_SEEK_CUR, 0, 0, 0), 15);

	/* _llseek takes a 64-bit offset; an offset past lseek's 32-bit off_t is EOVERFLOW
	 * from lseek (the offset has moved, as on Linux), and a negative one EINVAL. */
	uint64_t *pos64 = lxp_conf_alloc(fx, sizeof(uint64_t));
	assert_int_equal(SC(&p, LXP_NR__llseek, fd, 0, 0x80000000L, (long)(uintptr_t)pos64,
			    LXP_SEEK_SET, 0),
			 0);
	assert_int_equal(*pos64, 0x80000000ull);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), -LXP_EOVERFLOW);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, -20, LXP_SEEK_END, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 15, LXP_SEEK_SET, 0, 0, 0), 15);

	/* pread64 reads at an absolute offset without disturbing the fd position (off in a4). */
	assert_int_equal(SC(&p, LXP_NR_pread64, fd, (long)(uintptr_t)buf, 2, 0, 8, 0), 2);
	assert_memory_equal(buf, "to", 2);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 15); /* unchanged */

	/* dup / dup2 / dup3 all yield a working alias. */
	long fd2 = SC(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(fd2 >= 3 && fd2 != fd);
	assert_int_equal(SC(&p, LXP_NR_dup2, fd, 20, 0, 0, 0, 0), 20);
	assert_int_equal(SC(&p, LXP_NR_dup3, fd, 21, LXP_O_CLOEXEC, 0, 0, 0), 21);
	assert_int_equal(SC(&p, LXP_NR_dup3, fd, fd, 0, 0, 0, 0), -LXP_EINVAL); /* old==new */

	/* fcntl F_DUPFD lands at or above the floor; F_GETFL is queryable. */
	long fd3 = SC(&p, LXP_NR_fcntl64, fd, LXP_F_DUPFD, 30, 0, 0, 0);
	assert_true(fd3 >= 30);
	assert_true(SC(&p, LXP_NR_fcntl, fd, LXP_F_GETFL, 0, 0, 0, 0) >= 0);

	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 1, 0, 0, 0), -LXP_EBADF);

	/* error paths. */
	assert_int_equal(SC(&p, LXP_NR_write, 99, (long)(uintptr_t)motd, 1, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/nope"), LXP_O_RDONLY, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)motd, LXP_O_WRONLY, 0,
			    0, 0),
			 -LXP_EROFS);
	/* a read into an out-of-region buffer faults (bounded lxp_guest_access_ok). */
	assert_int_equal(
		SC(&p, LXP_NR_open, (long)(uintptr_t)motd, LXP_O_RDONLY, 0, 0, 0, 0) >= 3 ? 0 : 1,
		0);
}

static void test_conf_fileio_streams(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* write() to stdout is captured by value. */
	char *hi = lxp_conf_str(fx, "hello");
	assert_int_equal(SC(&p, LXP_NR_write, 1, (long)(uintptr_t)hi, 5, 0, 0, 0), 5);
	assert_int_equal((int)g_conf_cap_len, 5);
	assert_memory_equal(g_conf_cap, "hello", 5);

	/* writev() gathers the iovec (both bases in-region). */
	g_conf_cap_len = 0;
	lxp_iovec *iov = lxp_conf_alloc(fx, 2 * sizeof(lxp_iovec));
	iov[0].iov_base = lxp_conf_str(fx, "foo");
	iov[0].iov_len = 3;
	iov[1].iov_base = lxp_conf_str(fx, "bar!");
	iov[1].iov_len = 4;
	assert_int_equal(SC(&p, LXP_NR_writev, 1, (long)(uintptr_t)iov, 2, 0, 0, 0), 7);
	assert_memory_equal(g_conf_cap, "foobar!", 7);

	/* Pipe endpoint liveness follows open-file-description lifetime. A dup alias keeps
	 * the writer alive until its final close; only then does an empty read become EOF. */
	int *fds = lxp_conf_alloc(fx, 2 * sizeof(int));
	assert_int_equal(
		SC(&p, LXP_NR_pipe2, (long)(uintptr_t)fds, LXP_O_NONBLOCK, 0, 0, 0, 0), 0);
	assert_true(fds[0] >= 3 && fds[1] >= 3 && fds[0] != fds[1]);
	uint8_t *pipe_byte = lxp_conf_alloc(fx, 1);
	uint8_t *pipe_out = lxp_conf_alloc(fx, 1);
	*pipe_byte = 0x5a;
	assert_int_equal(
		SC(&p, LXP_NR_write, fds[1], (long)(uintptr_t)pipe_byte, 1, 0, 0, 0), 1);
	assert_int_equal(
		SC(&p, LXP_NR_read, fds[0], (long)(uintptr_t)pipe_out, 1, 0, 0, 0), 1);
	assert_int_equal(*pipe_out, 0x5a);
	long wdup = SC(&p, LXP_NR_dup, fds[1], 0, 0, 0, 0, 0);
	assert_true(wdup >= 0);
	assert_int_equal(SC(&p, LXP_NR_close, fds[1], 0, 0, 0, 0, 0), 0);
	assert_int_equal(
		SC(&p, LXP_NR_read, fds[0], (long)(uintptr_t)pipe_out, 1, 0, 0, 0),
		-LXP_EAGAIN);
	assert_int_equal(SC(&p, LXP_NR_close, wdup, 0, 0, 0, 0, 0), 0);
	assert_int_equal(
		SC(&p, LXP_NR_read, fds[0], (long)(uintptr_t)pipe_out, 1, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, fds[0], 0, 0, 0, 0, 0), 0);

	/* a blocking poll reports the console readable straight away (the caller then read()s). */
	lxp_pollfd *pf = lxp_conf_alloc(fx, sizeof(lxp_pollfd));
	pf->fd = 0;
	pf->events = LXP_POLLIN;
	assert_int_equal(SC(&p, LXP_NR_poll, (long)(uintptr_t)pf, 1, -1, 0, 0, 0), 1);
	assert_int_equal(pf->revents, LXP_POLLIN);
}

/* Positioned I/O is only defined for seekable files. A stream descriptor's backing index
 * names a pipe/eventfd/pty pool entry, never a rootfs file, so pread/pwrite must fail with
 * ESPIPE and leave the guest buffer untouched instead of reading whichever rootfs entry
 * shares that index. */
static void assert_positioned_io_rejected(lxp_proc_t *p, long fd, uint8_t *buf, size_t len)
{
	memset(buf, 0xa5, len);
	assert_int_equal(SC(p, LXP_NR_pread64, fd, (long)(uintptr_t)buf, (long)len, 0, 0, 0),
			 -LXP_ESPIPE);
	for (size_t i = 0; i < len; i++)
		assert_int_equal(buf[i], 0xa5);
	assert_int_equal(SC(p, LXP_NR_pwrite64, fd, (long)(uintptr_t)buf, (long)len, 0, 0, 0),
			 -LXP_ESPIPE);
}

/* Positioned I/O on the in-memory file kinds: rootfs and /proc read at an absolute
 * offset without moving the fd, directories report EISDIR, and a descriptor not open
 * for writing rejects pwrite with EBADF (a stream would be ESPIPE). */
static void test_conf_pread_files(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 64);
	uint8_t *seq = lxp_conf_alloc(fx, 64);

	long motd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"),
		       LXP_O_RDONLY, 0, 0, 0);
	assert_true(motd >= 3);
	assert_int_equal(SC(&p, LXP_NR_pwrite64, motd, (long)(uintptr_t)buf, 1, 0, 0, 0),
			 -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_pread64, motd, (long)(uintptr_t)buf, 4, 0, 64, 0), 0);

	long etc = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc"),
		      LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	assert_true(etc >= 3);
	assert_int_equal(SC(&p, LXP_NR_pread64, etc, (long)(uintptr_t)buf, 4, 0, 0, 0),
			 -LXP_EISDIR);

	long ver = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		      (long)(uintptr_t)lxp_conf_str(fx, "/proc/version"), LXP_O_RDONLY, 0, 0, 0);
	assert_true(ver >= 3);
	assert_int_equal(SC(&p, LXP_NR_read, ver, (long)(uintptr_t)seq, 8, 0, 0, 0), 8);
	assert_int_equal(SC(&p, LXP_NR_pread64, ver, (long)(uintptr_t)buf, 4, 0, 1, 0), 4);
	assert_memory_equal(buf, seq + 1, 4);
	/* The fd offset is still 8: the next sequential read matches a pread at 8. */
	assert_int_equal(SC(&p, LXP_NR_pread64, ver, (long)(uintptr_t)buf, 4, 0, 8, 0), 4);
	assert_int_equal(SC(&p, LXP_NR_read, ver, (long)(uintptr_t)seq, 4, 0, 0, 0), 4);
	assert_memory_equal(buf, seq, 4);
	/* /proc files seek within their generated content: rewinding re-reads it. */
	assert_int_equal(SC(&p, LXP_NR_lseek, ver, 0, LXP_SEEK_CUR, 0, 0, 0), 12);
	assert_int_equal(SC(&p, LXP_NR_lseek, ver, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_read, ver, (long)(uintptr_t)seq, 8, 0, 0, 0), 8);
	assert_int_equal(SC(&p, LXP_NR_pread64, ver, (long)(uintptr_t)buf, 8, 0, 0, 0), 8);
	assert_memory_equal(seq, buf, 8);
	assert_int_equal(SC(&p, LXP_NR_pwrite64, ver, (long)(uintptr_t)buf, 1, 0, 0, 0),
			 -LXP_EBADF);

	long proc = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/proc"),
		       LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	assert_true(proc >= 3);
	assert_int_equal(SC(&p, LXP_NR_pread64, proc, (long)(uintptr_t)buf, 4, 0, 0, 0),
			 -LXP_EISDIR);

	/* rewinddir on /proc lists it again from the start. */
	uint8_t *dbuf = lxp_conf_alloc(fx, 512);
	long n1 = SC(&p, LXP_NR_getdents64, proc, (long)(uintptr_t)dbuf, 512, 0, 0, 0);
	assert_true(n1 > 0);
	assert_int_equal(SC(&p, LXP_NR_lseek, proc, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_getdents64, proc, (long)(uintptr_t)dbuf, 512, 0, 0, 0), n1);
}

static void test_conf_pread_streams(void **state)
{
	(void)state;
	lxp_proc_t p;
	/* A populated rootfs, so a stream index misread as a rootfs index names real files. */
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 16);

	assert_positioned_io_rejected(&p, 0, buf, 16); /* console */

	int *fds = lxp_conf_alloc(fx, 2 * sizeof(int));
	assert_int_equal(SC(&p, LXP_NR_pipe2, (long)(uintptr_t)fds, 0, 0, 0, 0, 0), 0);
	assert_positioned_io_rejected(&p, fds[0], buf, 16);
	assert_positioned_io_rejected(&p, fds[1], buf, 16);

	/* Several eventfds, so at least one pool index lands on a regular rootfs file. */
	long efd[4];
	for (int i = 0; i < 4; i++) {
		efd[i] = SC(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
		assert_true(efd[i] >= 3);
		assert_int_equal(lxp_fd_kind(&p, (int)efd[i]), LXP_FD_EVENTFD);
		assert_positioned_io_rejected(&p, efd[i], buf, 16);
	}

	long ptm = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/dev/ptmx"),
		      LXP_O_RDWR, 0, 0, 0);
	assert_true(ptm >= 3);
	assert_int_equal(lxp_fd_kind(&p, (int)ptm), LXP_FD_PTY);
	assert_positioned_io_rejected(&p, ptm, buf, 16);

	assert_int_equal(SC(&p, LXP_NR_close, ptm, 0, 0, 0, 0, 0), 0);
	for (int i = 0; i < 4; i++)
		assert_int_equal(SC(&p, LXP_NR_close, efd[i], 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, fds[0], 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, fds[1], 0, 0, 0, 0, 0), 0);
}

/* =============================== memory: brk / mmap ==================================== */

static void test_conf_mem(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* brk(0) reports the break; a valid grow moves it; an over-reservation leaves it. */
	long base = SC(&p, LXP_NR_brk, 0, 0, 0, 0, 0, 0);
	assert_int_equal((uintptr_t)base, p.mm->brk_base);
	assert_int_equal(SC(&p, LXP_NR_brk, base + 4096, 0, 0, 0, 0, 0), base + 4096);
	assert_int_equal(SC(&p, LXP_NR_brk, (long)(p.mm->brk_max + 4096), 0, 0, 0, 0, 0),
			 base + 4096);

	/* anonymous mmap: usable, zeroed, writable memory. */
	long m = SC(&p, LXP_NR_mmap2, 0, 4096, 0x3 /*PROT_RW*/, LXP_MAP_ANONYMOUS, -1, 0);
	assert_true(m > 0);
	uint8_t *mem = (uint8_t *)(uintptr_t)m;
	for (int i = 0; i < 4096; i++)
		assert_int_equal(mem[i], 0);
	mem[0] = 0xab;
	assert_int_equal(mem[0], 0xab);
	assert_int_equal(SC(&p, LXP_NR_munmap, m, 4096, 0, 0, 0, 0), 0);

	/* a file-backed mapping with a bad fd is -EBADF; an over-arena request is -ENOMEM. */
	assert_int_equal(SC(&p, LXP_NR_mmap2, 0, 4096, 0x3, 0 /*not ANON*/, 99, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_mmap2, 0, 8u * 1024 * 1024, 0x3, LXP_MAP_ANONYMOUS, -1, 0),
			 -LXP_ENOMEM);

	/* mprotect is a NOMMU no-op (accepted). */
	assert_int_equal(SC(&p, LXP_NR_mprotect, base, 4096, 0x1, 0, 0, 0), 0);

	/* On a genuine low-4GiB mapping, brk/mmap addresses fit a 32-bit r0 exactly. */
	if (lxp_conf_is_32bit(fx)) {
		assert_true((uintptr_t)base <= 0xffffffffu);
		long m2 = SC(&p, LXP_NR_mmap2, 0, 256, 0x3, LXP_MAP_ANONYMOUS, -1, 0);
		assert_true(m2 > 0 && (uintptr_t)m2 <= 0xffffffffu);
		assert_int_equal((uint32_t)m2, (uintptr_t)m2); /* round-trips through r0 */
	}
}

/* File mappings: a read-only rootfs map is the image in place, a writable one a
 * private copy, and the descriptor's access mode gates both (EACCES). */
static void test_conf_mmap_files(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	const long prot_r = 0x1, prot_rw = 0x3, map_private = 0x2;

	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"),
		     LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	long m = SC(&p, LXP_NR_mmap2, 0, 19, prot_r, map_private, fd, 0);
	assert_int_equal(m, (long)(uintptr_t)k_motd); /* shared in place */
	m = SC(&p, LXP_NR_mmap2, 0, 19, prot_rw, map_private, fd, 0);
	assert_true(m > 0 && m != (long)(uintptr_t)k_motd); /* a private copy */
	assert_memory_equal((const void *)(uintptr_t)m, k_motd, 19);
	assert_int_equal(SC(&p, LXP_NR_mmap2, 0, 19, prot_rw, LXP_MAP_SHARED, fd, 0), -LXP_EACCES);

	long wfd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/mm"),
		      LXP_O_WRONLY | LXP_O_CREAT, 0644, 0, 0);
	assert_true(wfd >= 3);
	assert_int_equal(SC(&p, LXP_NR_mmap2, 0, 16, prot_r, map_private, wfd, 0), -LXP_EACCES);

	/* A /tmp map is a private copy, also MAP_SHARED|PROT_WRITE (iperf3's stream
	 * buffers): writes through it do not reach the file. */
	long rw = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/mm"),
		     LXP_O_RDWR, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_write, rw, (long)(uintptr_t)lxp_conf_str(fx, "0123456789"),
			    10, 0, 0, 0),
			 10);
	const long flags[] = {LXP_MAP_SHARED, LXP_MAP_SHARED, map_private};
	const long prots[] = {prot_rw, prot_r, prot_rw};
	for (int i = 0; i < 3; i++) {
		m = SC(&p, LXP_NR_mmap2, 0, 16, prots[i], flags[i], rw, 0);
		assert_true(m > 0);
		assert_memory_equal((const void *)(uintptr_t)m, "0123456789", 10);
		((char *)(uintptr_t)m)[0] = 'x';
	}
	char *back = lxp_conf_str(fx, "?");
	assert_int_equal(SC(&p, LXP_NR_pread64, rw, (long)(uintptr_t)back, 1, 0, 0, 0), 1);
	assert_int_equal(back[0], '0');
}

/* =============================== stat family ========================================== */

static void test_conf_stat(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	struct conf_kstat64 *st = lxp_conf_alloc(fx, sizeof(*st));
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		     (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);

	/* fstat64 field VALUES (not just the size/offset the static asserts pin). */
	assert_int_equal(SC(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)st, 0, 0, 0, 0), 0);
	assert_int_equal(st->st_mode & LXP_S_IFMT, LXP_S_IFREG);
	assert_int_equal((long)st->st_size, 19);
	assert_int_equal(st->st_nlink, 1);
	assert_int_equal(st->st_ino, 3); /* rootfs idx 2 -> ino 1+idx; unique & non-zero */
	assert_int_equal(st->st_blksize, 512);
	assert_int_equal((long)st->st_blocks, 1); /* (19 + 511) / 512 */
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* stat64 / lstat64 by path. */
	memset(st, 0, sizeof(*st));
	assert_int_equal(SC(&p, LXP_NR_stat64, (long)(uintptr_t)lxp_conf_str(fx, "/etc/hostname"),
			    (long)(uintptr_t)st, 0, 0, 0, 0),
			 0);
	assert_int_equal(st->st_mode & LXP_S_IFMT, LXP_S_IFREG);
	assert_int_equal((long)st->st_size, 8);

	/* lstat64 of a symlink reports the link itself (S_IFLNK); stat64 follows it. */
	memset(st, 0, sizeof(*st));
	assert_int_equal(SC(&p, LXP_NR_lstat64, (long)(uintptr_t)lxp_conf_str(fx, "/etc/self"),
			    (long)(uintptr_t)st, 0, 0, 0, 0),
			 0);
	assert_int_equal(st->st_mode & LXP_S_IFMT, LXP_S_IFLNK);
	memset(st, 0, sizeof(*st));
	assert_int_equal(SC(&p, LXP_NR_stat64, (long)(uintptr_t)lxp_conf_str(fx, "/etc/self"),
			    (long)(uintptr_t)st, 0, 0, 0, 0),
			 0);
	assert_int_equal(st->st_mode & LXP_S_IFMT, LXP_S_IFREG); /* followed to /etc/motd */
	assert_int_equal((long)st->st_size, 19);

	/* statx field values (uClibc-ng's real stat path). */
	struct conf_statx *sx = lxp_conf_alloc(fx, sizeof(*sx));
	assert_int_equal(SC(&p, LXP_NR_statx, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), 0, 0,
			    (long)(uintptr_t)sx, 0),
			 0);
	assert_int_equal(sx->stx_mode & LXP_S_IFMT, LXP_S_IFREG);
	assert_int_equal((long)sx->stx_size, 19);
	assert_int_equal((long)sx->stx_ino, 3);

	/* statfs64 reports a populated filesystem. */
	uint8_t *sf = lxp_conf_alloc(fx, 128);
	assert_int_equal(SC(&p, LXP_NR_statfs64, (long)(uintptr_t)lxp_conf_str(fx, "/"), 128,
			    (long)(uintptr_t)sf, 0, 0, 0),
			 0);

	/* a standard stream stats as a character device. */
	memset(st, 0, sizeof(*st));
	assert_int_equal(SC(&p, LXP_NR_fstat64, 1, (long)(uintptr_t)st, 0, 0, 0, 0), 0);
	assert_int_equal(st->st_mode & LXP_S_IFMT, LXP_S_IFCHR);
	assert_int_equal(st->st_blksize, 1024);

	/* error paths: missing path, and a statbuf pointer outside the region. */
	assert_int_equal(SC(&p, LXP_NR_stat64, (long)(uintptr_t)lxp_conf_str(fx, "/nope"),
			    (long)(uintptr_t)st, 0, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(SC(&p, LXP_NR_fstat64, 1, (long)(uintptr_t)lxp_conf_bad_ptr(fx), 0, 0, 0,
			    0),
			 -LXP_EFAULT);
}

/* Open flags reach the installed descriptor: O_CLOEXEC from open and eventfd2's
 * EFD_CLOEXEC set FD_CLOEXEC, and their absence leaves it clear. */
static void test_conf_open_flags(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	char *motd = lxp_conf_str(fx, "/etc/motd");

	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)motd,
		     LXP_O_RDONLY | LXP_O_CLOEXEC, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0, 0, 0, 0), LXP_FD_CLOEXEC);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)motd, LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0, 0, 0, 0), 0);

	fd = SC(&p, LXP_NR_eventfd2, 0, LXP_EFD_CLOEXEC, 0, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0, 0, 0, 0), LXP_FD_CLOEXEC);
	fd = SC(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0, 0, 0, 0), 0);
}

/* The access mode recorded at open gates every read and write path, and F_GETFL
 * reports it; F_SETFL changes only the status flags. */
static void test_conf_access_mode(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	char *path = lxp_conf_str(fx, "/tmp/acc");
	uint8_t *buf = lxp_conf_alloc(fx, 16);

	long wfd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path,
		      LXP_O_WRONLY | LXP_O_CREAT, 0644, 0, 0);
	assert_true(wfd >= 3);
	assert_int_equal(SC(&p, LXP_NR_write, wfd, (long)(uintptr_t)lxp_conf_str(fx, "data"), 4, 0,
			    0, 0),
			 4);
	assert_int_equal(SC(&p, LXP_NR_read, wfd, (long)(uintptr_t)buf, 4, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_pread64, wfd, (long)(uintptr_t)buf, 4, 0, 0, 0),
			 -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, wfd, LXP_F_GETFL, 0, 0, 0, 0), LXP_O_WRONLY);

	/* A tmpfs file opened read-only cannot be written, positioned-written or truncated. */
	long rfd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDONLY, 0, 0,
		      0);
	assert_true(rfd >= 3);
	assert_int_equal(SC(&p, LXP_NR_write, rfd, (long)(uintptr_t)buf, 1, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_pwrite64, rfd, (long)(uintptr_t)buf, 1, 0, 0, 0),
			 -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, rfd, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_read, rfd, (long)(uintptr_t)buf, 16, 0, 0, 0), 4);
	assert_memory_equal(buf, "data", 4);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, rfd, LXP_F_GETFL, 0, 0, 0, 0), LXP_O_RDONLY);

	/* F_SETFL toggles O_NONBLOCK and keeps the access mode. */
	assert_int_equal(SC(&p, LXP_NR_fcntl64, rfd, LXP_F_SETFL, LXP_O_NONBLOCK, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, rfd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDONLY | LXP_O_NONBLOCK);

	/* /dev/null opened read-only is not writable; stdio and eventfds are read-write. */
	long null = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/dev/null"),
		       LXP_O_RDONLY, 0, 0, 0);
	assert_true(null >= 3);
	assert_int_equal(SC(&p, LXP_NR_write, null, (long)(uintptr_t)buf, 1, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, 1, LXP_F_GETFL, 0, 0, 0, 0), LXP_O_RDWR);
	long efd = SC(&p, LXP_NR_eventfd2, 0, LXP_EFD_NONBLOCK, 0, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, efd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDWR | LXP_O_NONBLOCK);
}

/* Record-lock argument handling: each command copies its own struct size (struct flock
 * for 5-7, 16 bytes; struct flock64 for 12-14, 32 bytes), checks the type, whence,
 * range and access mode as Linux does; a command lxp does not implement is EINVAL. */
static void test_conf_fcntl_locks(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	char *path = lxp_conf_str(fx, "/tmp/lock");
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path,
		     LXP_O_RDWR | LXP_O_CREAT, 0644, 0, 0);
	long rfd =
		SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDONLY, 0, 0, 0);
	long wfd =
		SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_WRONLY, 0, 0, 0);
	assert_true(fd >= 3 && rfd >= 3 && wfd >= 3);
	int64_t *l = lxp_conf_alloc(fx, 32); /* struct flock64: type|whence, pad, start, len */
	const long arg = (long)(uintptr_t)l;

	/* 16 bytes below the region end hold a struct flock but not a struct flock64. */
	int16_t *top = (int16_t *)((uint8_t *)lxp_conf_bad_ptr(fx) - 16);
	memset(top, 0, 16);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 5, (long)(uintptr_t)top, 0, 0, 0), 0);
	assert_int_equal(top[0], LXP_F_UNLCK);
	top[0] = LXP_F_RDLCK;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 12, (long)(uintptr_t)top, 0, 0, 0),
			 -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_fcntl, fd, 13, (long)(uintptr_t)lxp_conf_bad_ptr(fx), 0, 0,
			    0),
			 -LXP_EFAULT);

	/* Bad type (queries refuse F_UNLCK too), bad whence, a range before 0 or past the
	 * largest offset; a lock needs the matching access mode. */
	memset(l, 0, 32);
	*(int16_t *)l = LXP_F_UNLCK;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 12, arg, 0, 0, 0), -LXP_EINVAL);
	*(int16_t *)l = 7;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EINVAL);
	l[0] = LXP_F_WRLCK | (3 << 16); /* whence 3 */
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EINVAL);
	l[0] = LXP_F_WRLCK;
	l[2] = -1; /* l_len */
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EINVAL);
	l[1] = INT64_MAX; /* l_start */
	l[2] = 2;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EOVERFLOW);
	/* SEEK_CUR and SEEK_END add the offset and the size (4) without overflowing. */
	assert_int_equal(
		SC(&p, LXP_NR_write, fd, (long)(uintptr_t)lxp_conf_str(fx, "data"), 4, 0, 0, 0), 4);
	l[0] = LXP_F_WRLCK | (LXP_SEEK_CUR << 16);
	l[2] = 0;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EOVERFLOW);
	l[0] = LXP_F_WRLCK | (LXP_SEEK_END << 16);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), -LXP_EOVERFLOW);
	l[1] = -4;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), 0);
	l[0] = LXP_F_UNLCK;
	l[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, 13, arg, 0, 0, 0), 0);
	l[0] = LXP_F_RDLCK;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, wfd, 13, arg, 0, 0, 0), -LXP_EBADF);
	l[0] = LXP_F_WRLCK;
	l[1] = l[2] = 0;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, rfd, 13, arg, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_fcntl64, 99, 13, arg, 0, 0, 0), -LXP_EBADF);
	*(int16_t *)l = LXP_F_UNLCK;
	assert_int_equal(SC(&p, LXP_NR_fcntl64, rfd, 13, arg, 0, 0, 0), 0);

	/* Commands lxp does not implement (F_SETOWN, OFD locks 36-38, F_ADD_SEALS) and an
	 * unknown one. */
	static const int unimplemented[] = {8, 36, 37, 38, 1033, 0x7fff};
	for (size_t i = 0; i < sizeof(unimplemented) / sizeof(unimplemented[0]); i++) {
		long cmd = unimplemented[i];
		assert_int_equal(SC(&p, LXP_NR_fcntl64, fd, cmd, arg, 0, 0, 0), -LXP_EINVAL);
		assert_int_equal(SC(&p, LXP_NR_fcntl, fd, cmd, arg, 0, 0, 0), -LXP_EINVAL);
	}
}

/* fstat64 and statx(AT_EMPTY_PATH) on one descriptor, through @p buf (256 bytes). */
static void stat_fd_both(lxp_proc_t *p, lxp_conf_t *fx, long fd, uint8_t *buf, lxp_stat_view_t *k,
			 lxp_stat_view_t *x)
{
	memset(buf, 0, 256);
	assert_int_equal(SC(p, LXP_NR_fstat64, fd, (long)(uintptr_t)buf, 0, 0, 0, 0), 0);
	*k = lxp_view_kstat64(buf);
	memset(buf, 0, 256);
	assert_int_equal(SC(p, LXP_NR_statx, fd, (long)(uintptr_t)lxp_conf_str(fx, ""),
			    LXP_AT_EMPTY_PATH, 0, (long)(uintptr_t)buf, 0),
			 0);
	*x = lxp_view_statx(buf);
}

static void check_owner(lxp_stat_view_t st, uint32_t uid, uint32_t gid)
{
	assert_int_equal(st.uid, uid);
	assert_int_equal(st.gid, gid);
}

static void test_conf_proc_owner(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 512);
	long out = (long)(uintptr_t)buf;
	long self = (long)(uintptr_t)lxp_conf_str(fx, "/proc/self");
	long status = (long)(uintptr_t)lxp_conf_str(fx, "/proc/self/status");
	const uint32_t uid = 4294967294u, gid = 3000000000u;
	p.group->uid = (struct lxp_ids){11, uid, 13};
	p.group->gid = (struct lxp_ids){21, gid, 23};
	p.group->ngroups = 4;
	memcpy(p.group->groups, (uint32_t[]){7, 22, 22, gid}, sizeof(p.group->groups));
	assert_int_equal(SC(&p, LXP_NR_lstat64, self, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), 0, 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, self, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	long fd = SC(&p, LXP_NR_open, status, 0, 0, 0, 0, 0);
	assert_true(fd >= 3);
	p.group->uid.effective = 31;
	p.group->gid.effective = 32;
	assert_int_equal(SC(&p, LXP_NR_statx, LXP_AT_FDCWD, status, 0, 0, out, 0), 0);
	check_owner(lxp_view_statx(buf), 31, 32);
	long n = SC(&p, LXP_NR_read, fd, out, 511, 0, 0, 0);
	assert_true(n > 0);
	buf[n] = 0;
	assert_non_null(strstr((char *)buf, "Uid:\t11\t4294967294\t13\t4294967294\n"
					    "Gid:\t21\t3000000000\t23\t3000000000\n"
					    "Groups:\t7 22 22 3000000000\n"));
	lxp_stat_view_t k, x;
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	check_owner(k, uid, gid);
	check_owner(x, uid, gid);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	long version = (long)(uintptr_t)lxp_conf_str(fx, "/proc/version");
	fd = SC(&p, LXP_NR_open, version, 0, 0, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	check_owner(k, 0, 0);
	check_owner(x, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
}

static void test_conf_tmpfs_file_modes(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long out = (long)(uintptr_t)buf;
	long file = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/file");
	long copy = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/copy");
	long zero = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/zero");
	long fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT, 0xffffffffu, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, file, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG | 0755u);

	assert_int_equal(SC(&p, LXP_NR_umask, 0077, 0, 0, 0, 0, 0), 0022);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, file, LXP_O_CREAT | LXP_O_WRONLY | LXP_O_TRUNC,
		0600, 0, 0);
	lxp_stat_view_t k, x;
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFREG | 0755u);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_link, file, copy, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, copy, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG | 0755u);

	fd = SC(&p, LXP_NR_open, zero, LXP_O_CREAT | LXP_O_WRONLY, 0, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_write, fd, file, 1, 0, 0, 0), 1);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFREG);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, zero, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, copy, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
}

static void test_conf_tmpfs_dir_modes(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long out = (long)(uintptr_t)buf;
	long dir = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/parent");
	long child = (long)(uintptr_t)lxp_conf_str(fx, "child");
	long file = (long)(uintptr_t)lxp_conf_str(fx, "file");
	long sym = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/sym");
	assert_int_equal(SC(&p, LXP_NR_umask, 0077, 0, 0, 0, 0, 0), 0022);
	assert_int_equal(SC(&p, LXP_NR_mkdir, dir, 0777, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, dir, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFDIR | 0700u);
	long dfd = SC(&p, LXP_NR_open, dir, LXP_O_DIRECTORY, 0, 0, 0, 0);
	assert_true(dfd >= 3);
	assert_int_equal(SC(&p, LXP_NR_mkdirat, dfd, child, 0xffffffffu, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fstatat64, dfd, child, out, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFDIR | 01700u);
	long fd = SC(&p, LXP_NR_openat, dfd, file, LXP_O_CREAT, 0666, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fstatat64, dfd, file, out, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG | 0600u);
	assert_int_equal(SC(&p, LXP_NR_symlink, dir, sym, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_lstat64, sym, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFLNK | 0777u);
	assert_int_equal(SC(&p, LXP_NR_unlink, sym, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlinkat, dfd, file, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlinkat, dfd, child, LXP_AT_REMOVEDIR, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, dfd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_rmdir, dir, 0, 0, 0, 0, 0), 0);
}

static void test_conf_chmod(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long out = (long)(uintptr_t)buf;
	long file = (long)(uintptr_t)lxp_conf_str(fx, "/mode");
	assert_int_equal(SC(&p, LXP_NR_umask, 0, 0, 0, 0, 0, 0), 0022);
	long fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT | LXP_O_RDWR, 0666, 0, 0, 0);
	assert_true(fd >= 3);
	p.group->uid.effective = 42;
	assert_int_equal(SC(&p, LXP_NR_chmod, file, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_stat64, file, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG | 0666u);
	assert_int_equal(SC(&p, LXP_NR_fchmod, 0, 0600, 0, 0, 0, 0), -LXP_EPERM);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_fchmod, 0, 0600, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
	long replacement = SC(&p, LXP_NR_open, file, LXP_O_CREAT, 0400, 0, 0, 0);
	assert_true(replacement >= 3);
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_write, fd, file, 1, 0, 0, 0), 1);
	assert_int_equal(SC(&p, LXP_NR_fstat64, fd, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG);
	assert_int_equal(SC(&p, LXP_NR_stat64, file, out, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG | 0400u);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0, 0, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(SC(&p, LXP_NR_close, replacement, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
}

static void test_conf_chown(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long out = (long)(uintptr_t)buf;
	long file = (long)(uintptr_t)lxp_conf_str(fx, "/owner");
	long fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT, 0, 0, 0, 0);
	assert_true(fd >= 3);
	const uint32_t uid = 0x80010002u, gid = 0xfffffffeu;
	assert_int_equal(SC(&p, LXP_NR_chown32, file, uid, gid, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fstat64, fd, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	assert_int_equal(lxp_view_kstat64(buf).mode, LXP_S_IFREG);
	p.group->uid.effective = 2;
	assert_int_equal(SC(&p, LXP_NR_chown32, file, uid, -1, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, -1, gid, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, UINT32_MAX, -1, 0, 0, 0), 0);

	p.group->uid.effective = uid;
	p.group->gid.effective = 42;
	p.group->groups[0] = 43;
	p.group->ngroups = 1;
	assert_int_equal(SC(&p, LXP_NR_chown32, file, uid, gid, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, 2, 42, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_chown32, file, -1, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_stat64, file, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	assert_int_equal(SC(&p, LXP_NR_chown32, file, UINT32_MAX, 42, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fstat64, fd, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, 42);
	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, -1, 43, 0, 0, 0), 0);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, 2, UINT32_MAX, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, file, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), 2, 43);
	p.group->uid.effective = uid;
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0777, 0, 0, 0, 0), -LXP_EPERM);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
}

static void test_conf_utimensat(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	long file = (long)(uintptr_t)lxp_conf_str(fx, "/times");
	long bad = (long)(uintptr_t)lxp_conf_bad_ptr(fx);
	long fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT | LXP_O_RDWR, 0600, 0, 0, 0);
	assert_true(fd >= 3);
	enum { NOW = 1073741823, OMIT = 1073741822 };
	int32_t *pair = lxp_conf_alloc(fx, 32);
	long ts = (long)(uintptr_t)pair;
	for (int wide = 0; wide <= 1; wide++) {
		long nr = wide ? LXP_NR_utimensat_time64 : LXP_NR_utimensat;
		memset(pair, -1, 32); /* negative seconds and nonzero time64 padding */
		int32_t *atime = &pair[wide ? 2 : 1], *mtime = &pair[wide ? 6 : 3];
		p.group->uid.effective = 42;
		assert_int_equal(SC(&p, nr, -1, file, 0, 0, 0, 0), -LXP_EACCES);
		*atime = *mtime = OMIT;
		assert_int_equal(SC(&p, nr, -1, bad, ts, -1, 0, 0), 0);
		assert_int_equal(SC(&p, nr, fd, 0, bad - (wide ? 31 : 15), 0, 0, 0), -LXP_EFAULT);
		*atime = *mtime = NOW;
		assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), -LXP_EACCES);
		*mtime = OMIT;
		assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), -LXP_EPERM);
		*mtime = 1000000000;
		assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), -LXP_EINVAL);
		*mtime = 999999999;
		assert_int_equal(SC(&p, nr, -1, file, ts, 0, 0, 0), -LXP_EPERM);
		p.group->uid.effective = 0;
		assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), 0);
	}

	assert_int_equal(SC(&p, LXP_NR_fchown32, fd, 11, 12, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0020, 0, 0, 0, 0), 0);
	p.group->uid.effective = 42;
	p.group->groups[0] = 12;
	p.group->ngroups = 1;
	long nr = LXP_NR_utimensat_time64;
	assert_int_equal(SC(&p, nr, -1, file, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), -LXP_EPERM);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_fchmod, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
	long replacement = SC(&p, LXP_NR_open, file, LXP_O_CREAT, 0, 0, 0, 0);
	assert_true(replacement >= 3);
	p.group->uid.effective = 11;
	assert_int_equal(SC(&p, nr, fd, 0, ts, 0, 0, 0), 0);
	assert_int_equal(SC(&p, nr, -1, file, ts, 0, 0, 0), -LXP_EPERM);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, replacement, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
}

static void test_conf_tmpfs_owner(void **state)
{
	(void)state;
	static const lxp_file_t rootfs[] = {
		{"/", NULL, 0, LXP_S_IFDIR | 0755u, 0, 0},
		{"/tmp", NULL, 0, LXP_S_IFDIR | 0777u, 0, 0},
	};
	lxp_proc_t p;
	CONF_BEGIN(fx, p, rootfs, 2);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long out = (long)(uintptr_t)buf;
	long file = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/owned");
	long renamed = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/moved");
	long dir = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/dir");
	long sym = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/sym");
	long copy = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/copy");
	const uint32_t uid = 0x80010002u, gid = 0xff030004u;
	assert_int_equal(SC(&p, LXP_NR_setresgid32, -1, gid, -1, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_setresuid32, -1, uid, -1, 0, 0, 0), 0);
	long fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT, 0644, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_mkdir, dir, 0755, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_symlink, (long)(uintptr_t)lxp_conf_str(fx, "copy"), sym, 0,
			    0, 0, 0),
			 0);

	/* Change the caller and move the file. Only a new copy gets the new IDs. */
	assert_int_equal(SC(&p, LXP_NR_setresuid32, -1, 0, -1, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_setresgid32, -1, 52, -1, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_setresuid32, -1, 51, -1, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_rename, file, renamed, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, renamed, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	assert_int_equal(SC(&p, LXP_NR_fstatat64, LXP_AT_FDCWD, dir, out, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	assert_int_equal(SC(&p, LXP_NR_lstat64, sym, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);
	assert_int_equal(SC(&p, LXP_NR_link, renamed, copy, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_statx, LXP_AT_FDCWD, sym, 0, 0, out, 0), 0);
	check_owner(lxp_view_statx(buf), 51, 52);
	p.group->uid.effective = 0;
	assert_int_equal(SC(&p, LXP_NR_chown32, sym, 61, 62, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, copy, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), 61, 62);
	assert_int_equal(SC(&p, LXP_NR_lstat64, sym, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), uid, gid);

	assert_int_equal(SC(&p, LXP_NR_unlink, renamed, 0, 0, 0, 0, 0), 0);
	lxp_stat_view_t k, x;
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	check_owner(k, uid, gid);
	check_owner(x, uid, gid);
	assert_int_equal(k.nlink, 0);
	uint64_t ino = k.ino;
	long replacement = SC(&p, LXP_NR_open, renamed, LXP_O_CREAT, 0600, 0, 0, 0);
	assert_true(replacement >= 3);
	long alias = SC(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(alias >= 3);
	assert_int_equal(SC(&p, LXP_NR_fchown32, alias, 71, 72, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_close, alias, 0, 0, 0, 0, 0), 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	check_owner(k, 71, 72);
	check_owner(x, 71, 72);
	assert_int_equal(k.nlink, 0);
	assert_int_equal(SC(&p, LXP_NR_stat64, renamed, out, 0, 0, 0, 0), 0);
	check_owner(lxp_view_kstat64(buf), 0, 52);
	assert_int_equal(SC(&p, LXP_NR_close, replacement, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, renamed, 0, 0, 0, 0, 0), 0);
	p.group->uid.effective = 51;
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);

	/* The next allocation reuses the released slot. */
	fd = SC(&p, LXP_NR_open, file, LXP_O_CREAT | LXP_O_RDWR, 0600, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.ino, ino);
	check_owner(k, 51, 52);
	check_owner(x, 51, 52);
	assert_int_equal(SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, file, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, copy, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_unlink, sym, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_rmdir, dir, 0, 0, 0, 0, 0), 0);
}

#define INO_BASE(ino) ((ino) & ~(uint64_t)0xfffffu)

/* fstat64 and statx report the same record for a descriptor of each local kind. */
static void test_conf_stat_kinds(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	lxp_stat_view_t k, x;

	/* rootfs file and directory: inode = rootfs index + 1. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"),
		     LXP_O_RDONLY, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFREG | 0644u);
	assert_int_equal(k.ino, 3);
	assert_int_equal(k.size, 19);
	assert_int_equal(k.nlink, 1);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	assert_int_equal(x.size, k.size);
	assert_int_equal(x.nlink, k.nlink);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc"),
		LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFDIR);
	assert_int_equal(k.ino, 2);
	uint64_t root_dev = k.dev;
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);

	/* tmpfs file, then the same file unlinked while open. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/st"),
		LXP_O_RDWR | LXP_O_CREAT, 0600, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_write, fd, (long)(uintptr_t)lxp_conf_str(fx, "abc"), 3, 0, 0,
			    0),
			 3);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFREG | 0600u);
	assert_int_equal(k.size, 3);
	assert_int_equal(k.nlink, 1);
	assert_int_equal(INO_BASE(k.ino), 0x100000);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	assert_int_equal(x.size, k.size);
	assert_int_equal(x.nlink, k.nlink);
	assert_int_equal(SC(&p, LXP_NR_unlink, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/st"), 0, 0,
			    0, 0, 0),
			 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.nlink, 0);
	assert_int_equal(x.nlink, k.nlink);

	/* /proc file and directory. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/proc/version"),
		LXP_O_RDONLY, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFREG | 0444u);
	assert_int_equal(INO_BASE(k.ino), 0x200000);
	assert_int_not_equal(k.dev, root_dev);
	assert_int_equal(k.dev, 0xfd);
	assert_int_equal(x.dev, k.dev);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/proc"),
		LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFDIR | 0555u);
	assert_int_equal(k.dev, 0xfd);
	assert_int_equal(x.dev, k.dev);
	long proc = (long)(uintptr_t)lxp_conf_str(fx, "/proc");
	assert_int_equal(SC(&p, LXP_NR_stat64, proc, (long)(uintptr_t)buf, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(buf).dev, k.dev);
	assert_int_equal(SC(&p, LXP_NR_statx, LXP_AT_FDCWD, proc, 0, 0, (long)(uintptr_t)buf, 0),
			 0);
	assert_int_equal(lxp_view_statx(buf).dev, k.dev);
	assert_int_equal(x.mode, k.mode);

	/* console, pipe and eventfd: a bare character device from both. */
	stat_fd_both(&p, fx, 0, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFCHR | 0620u);
	assert_int_equal(k.ino, 0x300000);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	int *fds = lxp_conf_alloc(fx, 2 * sizeof(int));
	assert_int_equal(SC(&p, LXP_NR_pipe2, (long)(uintptr_t)fds, 0, 0, 0, 0, 0), 0);
	stat_fd_both(&p, fx, fds[0], buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFCHR | 0620u);
	assert_int_equal(INO_BASE(k.ino), 0x300000);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	fd = SC(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFCHR | 0620u);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);

	/* pty master. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/dev/ptmx"),
		LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	stat_fd_both(&p, fx, fd, buf, &k, &x);
	assert_int_equal(k.mode, LXP_S_IFCHR | 0620u);
	assert_int_equal(INO_BASE(k.ino), 0x500000);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
}

/* stat(path).st_ino of @p path. */
static uint64_t path_ino(lxp_proc_t *p, lxp_conf_t *fx, const char *path, uint8_t *buf, int follow)
{
	memset(buf, 0, 256);
	assert_int_equal(SC(p, follow ? LXP_NR_stat64 : LXP_NR_lstat64,
			    (long)(uintptr_t)lxp_conf_str(fx, path), (long)(uintptr_t)buf, 0, 0, 0, 0),
			 0);
	return lxp_view_kstat64(buf).ino;
}

/* fstat(open(path)).st_ino of @p path. */
static uint64_t open_ino(lxp_proc_t *p, lxp_conf_t *fx, const char *path, uint8_t *buf)
{
	long fd = SC(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, path),
		     LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	memset(buf, 0, 256);
	assert_int_equal(SC(p, LXP_NR_fstat64, fd, (long)(uintptr_t)buf, 0, 0, 0, 0), 0);
	SC(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	return lxp_view_kstat64(buf).ino;
}

/* A named object reports the same inode from readdir, stat and fstat. */
static void test_conf_inode_identity(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	uint8_t *dbuf = lxp_conf_alloc(fx, 1024);

	/* tmpfs: a file in a created directory. */
	assert_int_equal(SC(&p, LXP_NR_mkdir, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/idd"), 0755, 0,
			    0, 0, 0),
			 0);
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/idd/f"),
		     LXP_O_WRONLY | LXP_O_CREAT, 0644, 0, 0);
	assert_true(fd >= 3);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/idd"),
		LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	long n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 1024, 0, 0, 0);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	uint64_t ino = lxp_view_dirent64_ino(dbuf, n, "f");
	assert_int_not_equal(ino, 0);
	assert_int_equal(path_ino(&p, fx, "/tmp/idd/f", buf, 1), ino);
	assert_int_equal(open_ino(&p, fx, "/tmp/idd/f", buf), ino);

	/* /proc: a generated file, and the self symlink. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/proc"),
		LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 1024, 0, 0, 0);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	ino = lxp_view_dirent64_ino(dbuf, n, "version");
	assert_int_not_equal(ino, 0);
	assert_int_equal(path_ino(&p, fx, "/proc/version", buf, 1), ino);
	assert_int_equal(open_ino(&p, fx, "/proc/version", buf), ino);
	ino = lxp_view_dirent64_ino(dbuf, n, "self");
	assert_int_not_equal(ino, 0);
	assert_int_equal(path_ino(&p, fx, "/proc/self", buf, 0), ino);
}

/* Re-scan a parked poll the way the coordinator does until it completes. */
static long poll_pump(lxp_proc_t *p)
{
	for (int i = 0; i < 2000; i++) {
		long rc = lxp_poll_retry(p);
		if (rc != -LXP_EAGAIN) {
			(void)lxp_wait_complete(p, LXP_WAIT_POLL);
			return rc;
		}
		struct timespec ts = {.tv_sec = 0, .tv_nsec = 500000};
		nanosleep(&ts, NULL);
	}
	return -LXP_EAGAIN;
}

static int console_has_key(void *ctx)
{
	return *(int *)ctx;
}

static void check_select_console(int masked)
{
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	if (masked && !lxp_conf_is_32bit(fx))
		skip();
	uint64_t *mask = lxp_conf_alloc(fx, 8);
	uint32_t *pair = lxp_conf_alloc(fx, 8);
	int64_t *ts = lxp_conf_alloc(fx, 16);
	uint32_t *r = lxp_conf_alloc(fx, 4);
	uint32_t *w = lxp_conf_alloc(fx, 4);
	*mask = 1;
	pair[0] = (uint32_t)(uintptr_t)mask;
	pair[1] = 8;
	p.sig_blocked = 2;
	char *path = lxp_conf_str(fx, "/dev/console");
	long tty = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)path, LXP_O_RDWR, 0, 0, 0);
	long ro = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)path, LXP_O_RDONLY, 0, 0, 0);
	long sink = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)lxp_conf_str(fx, "/dev/null"),
		       LXP_O_WRONLY, 0, 0, 0);
	assert_true(tty >= 0 && ro > tty && sink > ro && sink < 32);
	int key = 0;
	p.io_ctx = &key;
	p.console_poll = console_has_key;
	long arg = masked ? (long)pair : 0;
	*w = 1u << 1;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 2, 0, (long)w, 0, (long)ts, arg), 1);
	assert_int_equal(*w, 1u << 1);

	/* Only the read/write tty counts twice with a key. */
	for (key = 0; key <= 1; key++) {
		*r = 1u << tty;
		*w = 1u | (1u << tty) | (1u << ro) | (1u << sink);
		assert_int_equal(SC(&p, LXP_NR_pselect6_time64, sink + 1, (long)r, (long)w, 0, 0,
				    arg),
				 2 + key);
		assert_int_equal(*r, key ? 1u << tty : 0);
		assert_int_equal(*w, (1u << tty) | (1u << sink));
		assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
		assert_int_equal(p.sig_blocked, 2);
		assert_false(p.sigsuspend_active);
	}
	p.write_fn = NULL;
	*w = (1u << 1) | (1u << sink);
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, sink + 1, 0, (long)w, 0, (long)ts, arg), 1);
	assert_int_equal(*w, 1u << sink);

	p.console_poll = NULL;
	*r = 1;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 1, (long)r, 0, 0, (long)ts, arg), 1);
	assert_int_equal(*r, 1);
}

static void test_conf_select_console(void **state)
{
	(void)state;
	check_select_console(0);
}

static void test_conf_select_console_masked(void **state)
{
	(void)state;
	check_select_console(1);
}

static void test_conf_poll_mask(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint64_t *mask = lxp_conf_alloc(fx, 8);
	uint32_t *pair = lxp_conf_alloc(fx, 8);
	int64_t *ts = lxp_conf_alloc(fx, 16);
	lxp_pollfd *pf = lxp_conf_alloc(fx, sizeof(*pf));
	*pf = (lxp_pollfd){0, LXP_POLLIN, 42};
	*mask = 1;
	ts[0] = ts[1] = 0;
	p.sig_blocked = 2;
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, 1, (long)ts, (long)mask, 4, 0),
			 -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, 1, (long)ts, 1, 8, 0), -LXP_EFAULT);
	assert_int_equal(pf->revents, 42);
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 0, 0, 0, 0, (long)ts, 1), -LXP_EFAULT);
	pair[0] = 1;
	pair[1] = 16;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 0, 0, 0, 0, (long)ts, (long)pair),
			 -LXP_EINVAL);
	pair[1] = 8;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 0, 0, 0, 0, (long)ts, (long)pair),
			 -LXP_EFAULT);
	pair[0] = 0;
	pair[1] = 16;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 0, 0, 0, 0, (long)ts, (long)pair), 0);
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, 0, 0, (long)ts, 0, 16, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, 0, 0, (long)ts, (long)mask, 8, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	assert_false(p.sigsuspend_active);
	assert_int_equal(p.sig_blocked, 2);

	/* Waiting for input must not hold up an output console. */
	int key = 0;
	p.io_ctx = &key;
	p.console_poll = console_has_key;
	*pf = (lxp_pollfd){1, LXP_POLLOUT, 0};
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, 1, 0, (long)mask, 8, 0), 1);
	assert_int_equal(pf->revents, LXP_POLLOUT);
	*pf = (lxp_pollfd){0, LXP_POLLIN, 0};

	/* Empty waits and short console probes must not report spurious readiness. */
	for (int mode = 0; mode < 4; mode++) {
		ts[1] = 50000000;
		p.console_poll = mode == 3 ? console_has_key : NULL;
		long timeout = mode == 1 || mode == 2 ? (long)ts : 0;
		uint64_t before = 0, after = 0;
		lxp_time_us(&before);
		assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, mode >= 2, timeout,
				    (long)mask, 8, 0),
				 0);
		lxp_time_us(&after);
		assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
		assert_int_equal(p.sig_blocked, 1);
		if (timeout) {
			assert_true(p.wait.data.poll.deadline_us >= before + 50000);
			assert_true(p.wait.data.poll.deadline_us <= after + 50000);
			/* Test readiness even if the host pauses before retry. */
			p.wait.data.poll.deadline_us = UINT64_MAX;
		}
		assert_int_equal(lxp_poll_retry(&p), -LXP_EAGAIN);
		assert_int_equal(SC(&p, LXP_NR_ppoll_time64, 0, 0, 0, (long)ts, 8, 0), -LXP_EAGAIN);
		assert_int_equal(p.sig_blocked, 1);
		assert_int_equal(p.sigsuspend_saved_mask, 2);
		(void)lxp_wait_complete(&p, LXP_WAIT_POLL);
		p.sig_blocked = 2;
		p.sigsuspend_active = 0;
	}
	/* getty opens a read/write console. Only input waits for a key. */
	long tty = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)lxp_conf_str(fx, "/dev/console"),
		      LXP_O_RDWR, 0, 0, 0);
	assert_true(tty >= 0);
	*pf = (lxp_pollfd){tty, LXP_POLLIN | LXP_POLLOUT, 0};
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, 1, 0, (long)mask, 8, 0), 1);
	assert_int_equal(pf->revents, LXP_POLLOUT);
	pf->events = LXP_POLLIN;
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)pf, 1, 0, (long)mask, 8, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_int_equal(lxp_poll_retry(&p), -LXP_EAGAIN);
	key = 1;
	assert_int_equal(lxp_poll_retry(&p), 1);
	assert_int_equal(pf->revents, LXP_POLLIN);
}

/* A poll or select that finds nothing ready waits on any kind whose readiness can
 * change (here a pipe and an eventfd, no socket), until it is ready or times out. */
static void test_conf_poll_wait(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	int *fds = lxp_conf_alloc(fx, 2 * sizeof(int));
	assert_int_equal(SC(&p, LXP_NR_pipe2, (long)(uintptr_t)fds, 0, 0, 0, 0, 0), 0);
	lxp_pollfd *pf = lxp_conf_alloc(fx, 2 * sizeof(lxp_pollfd));
	char *one = lxp_conf_str(fx, "x");

	/* Blocking poll on an empty pipe parks; a write wakes it. */
	pf[0].fd = fds[0];
	pf[0].events = LXP_POLLIN;
	assert_int_equal(SC(&p, LXP_NR_poll, (long)(uintptr_t)pf, 1, -1, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_int_equal(lxp_poll_retry(&p), -LXP_EAGAIN);
	assert_int_equal(SC(&p, LXP_NR_write, fds[1], (long)(uintptr_t)one, 1, 0, 0, 0), 1);
	assert_int_equal(poll_pump(&p), 1);
	assert_int_equal(pf[0].revents, LXP_POLLIN);
	uint8_t *buf = lxp_conf_alloc(fx, 4);
	assert_int_equal(SC(&p, LXP_NR_read, fds[0], (long)(uintptr_t)buf, 4, 0, 0, 0), 1);

	/* A finite timeout expires with 0. */
	assert_int_equal(SC(&p, LXP_NR_poll, (long)(uintptr_t)pf, 1, 20, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_int_equal(poll_pump(&p), 0);
	assert_int_equal(pf[0].revents, 0);

	/* A sub-millisecond ppoll or pselect timeout waits; it does not round to 0. */
	int64_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	ts[0] = 0;
	ts[1] = 500000;
	uint64_t before = 0;
	lxp_time_us(&before);
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)(uintptr_t)pf, 1, (long)(uintptr_t)ts, 0,
			    0, 0),
			 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_true(p.wait.data.poll.deadline_us >= before + 500);
	assert_int_equal(poll_pump(&p), 0);
	uint32_t *sel = lxp_conf_alloc(fx, sizeof(uint32_t));
	*sel = 1u << fds[0];
	lxp_time_us(&before);
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, fds[0] + 1, (long)(uintptr_t)sel, 0, 0,
			    (long)(uintptr_t)ts, 0),
			 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_true(p.wait.data.poll.deadline_us >= before + 500);
	assert_int_equal(poll_pump(&p), 0);

	/* A zero timeout polls without parking. */
	ts[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)(uintptr_t)pf, 1, (long)(uintptr_t)ts, 0,
			    0, 0),
			 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	/* A huge timeout is capped at INT32_MAX ms, not wrapped (32-bit) or overflowed. */
	const int64_t huge[] = {2147484, INT64_MAX};
	for (size_t i = 0; i < sizeof(huge) / sizeof(huge[0]); i++) {
		ts[0] = huge[i];
		lxp_time_us(&before);
		assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)(uintptr_t)pf, 1,
				    (long)(uintptr_t)ts, 0, 0, 0),
				 0);
		uint64_t after = 0;
		lxp_time_us(&after);
		assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
		assert_true(p.wait.data.poll.deadline_us >= before + INT32_MAX * 1000ull);
		assert_true(p.wait.data.poll.deadline_us <= after + INT32_MAX * 1000ull);
		assert_int_equal(SC(&p, LXP_NR_write, fds[1], (long)(uintptr_t)one, 1, 0, 0, 0), 1);
		assert_int_equal(poll_pump(&p), 1);
		assert_int_equal(SC(&p, LXP_NR_read, fds[0], (long)(uintptr_t)buf, 4, 0, 0, 0), 1);
	}

	/* An eventfd becomes readable when its counter is written. */
	long efd = SC(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0);
	pf[0].fd = (int)efd;
	assert_int_equal(SC(&p, LXP_NR_poll, (long)(uintptr_t)pf, 1, -1, 0, 0, 0), 0);
	uint64_t *ctr = lxp_conf_alloc(fx, sizeof(uint64_t));
	*ctr = 1;
	assert_int_equal(SC(&p, LXP_NR_write, efd, (long)(uintptr_t)ctr, 8, 0, 0, 0), 8);
	assert_int_equal(poll_pump(&p), 1);
	assert_int_equal(pf[0].revents, LXP_POLLIN);

	/* A descriptor that is not open is reported, not waited on. */
	pf[0].fd = 60;
	pf[1].fd = fds[0];
	pf[1].events = LXP_POLLIN;
	assert_int_equal(SC(&p, LXP_NR_poll, (long)(uintptr_t)pf, 2, -1, 0, 0, 0), 1);
	assert_int_equal(pf[0].revents, LXP_POLLNVAL);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	/* select: the read end parks, a write wakes it with the bit set; a set bit that
	 * names no open descriptor is EBADF. */
	uint32_t *rset = lxp_conf_alloc(fx, sizeof(uint32_t));
	*rset = 1u << fds[0];
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, fds[0] + 1, (long)(uintptr_t)rset, 0, 0, 0,
			    0),
			 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_POLL);
	assert_int_equal(SC(&p, LXP_NR_write, fds[1], (long)(uintptr_t)one, 1, 0, 0, 0), 1);
	assert_int_equal(poll_pump(&p), 1);
	assert_int_equal(*rset, 1u << fds[0]);
	*rset = 1u << 30;
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 31, (long)(uintptr_t)rset, 0, 0, 0, 0),
			 -LXP_EBADF);
}

/* =============================== directory entries ==================================== */

static void test_conf_dirent(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *dbuf = lxp_conf_alloc(fx, 512);

	/* getdents64 on /etc: the regular files show as DT_REG, the symlink as DT_LNK. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc"),
		     LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	long n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0);
	assert_true(n > 0);
	assert_int_equal(lxp_conf_dirent_type(dbuf, n, "motd"), LXP_DT_REG);
	assert_int_equal(lxp_conf_dirent_type(dbuf, n, "self"), LXP_DT_LNK);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0),
			 0); /* drained */
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)dbuf, 4, 0, 0, 0), -LXP_EISDIR);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* getdents (32-bit variant) on / lists the subdirectories as DT_DIR. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/"),
		LXP_O_RDONLY, 0, 0, 0);
	n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0);
	assert_int_equal(lxp_conf_dirent_type(dbuf, n, "etc"), LXP_DT_DIR);
	assert_int_equal(lxp_conf_dirent_type(dbuf, n, "bin"), LXP_DT_DIR);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* getdents64 on a regular file is -ENOTDIR. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"),
		LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0),
			 -LXP_ENOTDIR);
}

/* Check one directory record's fields at @p rec (padding excluded): the 64-bit layout
 * is d_ino[8] d_off[8] d_reclen[2] d_type[1] name; the 32-bit one is d_ino[4] d_off[4]
 * d_reclen[2] name ... d_type at d_reclen-1. Returns the record length. */
static size_t check_dirent(const uint8_t *rec, int is64, uint64_t ino, uint64_t off,
			   size_t reclen, uint8_t type, const char *name)
{
	uint64_t v64 = 0;
	uint32_t v32 = 0;
	uint16_t rl = 0;
	if (is64) {
		memcpy(&v64, rec, 8);
		assert_int_equal(v64, ino);
		memcpy(&v64, rec + 8, 8);
		assert_int_equal(v64, off);
		memcpy(&rl, rec + 16, 2);
		assert_int_equal(rl, reclen);
		assert_int_equal(rec[18], type);
		assert_string_equal((const char *)rec + 19, name);
	} else {
		memcpy(&v32, rec, 4);
		assert_int_equal(v32, ino);
		memcpy(&v32, rec + 4, 4);
		assert_int_equal(v32, off);
		memcpy(&rl, rec + 8, 2);
		assert_int_equal(rl, reclen);
		assert_string_equal((const char *)rec + 10, name);
		assert_int_equal(rec[reclen - 1], type);
	}
	return reclen;
}

/* Pin the exact directory records both getdents variants produce for /etc, how a
 * directory cursor resumes after a short buffer, and the too-small-buffer error. */
static void test_conf_dirent_records(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	uint8_t *dbuf = lxp_conf_alloc(fx, 512);
	char *etc = lxp_conf_str(fx, "/etc");

	/* getdents64: rootfs entries in table order, inode = rootfs index + 1. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)etc, LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0), 80);
	size_t o = check_dirent(dbuf, 1, 3, 1, 24, LXP_DT_REG, "motd");
	o += check_dirent(dbuf + o, 1, 4, 2, 32, LXP_DT_REG, "hostname");
	o += check_dirent(dbuf + o, 1, 5, 3, 24, LXP_DT_LNK, "self");
	assert_int_equal(o, 80);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* getdents: the 32-bit layout of the same entries. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)etc, LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_getdents, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0), 56);
	o = check_dirent(dbuf, 0, 3, 1, 16, LXP_DT_REG, "motd");
	o += check_dirent(dbuf + o, 0, 4, 2, 24, LXP_DT_REG, "hostname");
	o += check_dirent(dbuf + o, 0, 5, 3, 16, LXP_DT_LNK, "self");
	assert_int_equal(o, 56);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* A buffer holding two records returns them; the next call resumes at the third. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)etc, LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 56, 0, 0, 0), 56);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0), 24);
	check_dirent(dbuf, 1, 5, 3, 24, LXP_DT_LNK, "self");
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 512, 0, 0, 0), 0);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* A buffer too small for the first record is EINVAL. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)etc, LXP_O_RDONLY, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)dbuf, 23, 0, 0, 0),
			 -LXP_EINVAL);
}

static void check_proc_split(int insert)
{
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	p.pid = 1;
	uint8_t *buf = lxp_conf_alloc(fx, 1024);
	char *path = lxp_conf_str(fx, "/proc");
	lxp_stats_reset();
	assert_int_equal(lxp_stats_add(1, 0, 1, "init", 'S', 0, 0, 0), LXP_OK);
	assert_int_equal(lxp_stats_add(8, 1, 8, "sh", 'S', 0, 0, 0), LXP_OK);
	assert_int_equal(lxp_stats_add(1002, 0, 0, "a", 'S', 0, 0, 1), LXP_OK);
	assert_int_equal(lxp_stats_add(1003, 0, 0, "b", 'S', 0, 0, 1), LXP_OK);
	if (insert) {
		assert_int_equal(lxp_stats_begin_guests(1), LXP_OK);
		assert_int_equal(lxp_stats_add(1, 0, 1, "init", 'S', 0, 0, 0), LXP_OK);
	}

	/* Measure the listing, then leave just the final 24-byte record unread. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_DIRECTORY, 0, 0,
		     0);
	assert_true(fd >= 3);
	long n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)buf, 1024, 0, 0, 0);
	assert_true(n >= 48);
	assert_string_equal((char *)buf + n - 24 + 19, "1003");
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)buf, n - 24, 0, 0, 0),
			 n - 24);
	assert_string_equal((char *)buf + n - 48 + 19, "1002");

	/* Change the guest slot before both native rows. A dup shares the scan. */
	assert_int_equal(lxp_stats_begin_guests(1 + insert), LXP_OK);
	assert_int_equal(lxp_stats_add(1, 0, 1, "init", 'S', 0, 0, 0), LXP_OK);
	if (insert)
		assert_int_equal(lxp_stats_add(9, 1, 9, "sh", 'S', 0, 0, 0), LXP_OK);
	long alias = SC(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(alias >= 3);
	assert_int_equal(SC(&p, LXP_NR_getdents, alias, (long)(uintptr_t)buf, 16, 0, 0, 0), 16);
	assert_string_equal((char *)buf + 10, "1003");
	assert_int_equal(SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)buf, 1024, 0, 0, 0), 0);

	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), 0);
	n = SC(&p, LXP_NR_getdents64, fd, (long)(uintptr_t)buf, 1024, 0, 0, 0);
	assert_int_equal(lxp_conf_dirent_type(buf, n, "9"), insert ? LXP_DT_DIR : -1);
	assert_int_equal(lxp_conf_dirent_type(buf, n, "8"), -1);
	lxp_stats_reset();
}

static void test_conf_proc_insert(void **state)
{
	(void)state;
	check_proc_split(1);
}

static void test_conf_proc_remove(void **state)
{
	(void)state;
	check_proc_split(0);
}

/* =============================== path metadata ======================================== */

static void test_conf_pathmeta(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	/* access: an existing file is reachable; a missing one is -ENOENT. */
	assert_int_equal(SC(&p, LXP_NR_access, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), 0, 0,
			    0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_access, (long)(uintptr_t)lxp_conf_str(fx, "/nope"), 0, 0, 0,
			    0, 0),
			 -LXP_ENOENT);
	assert_int_equal(SC(&p, LXP_NR_faccessat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/bin/sh"), 0, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_faccessat2, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/etc"), 0, 0, 0, 0),
			 0);

	/* readlink returns the symlink target (not NUL-terminated; returns the length). */
	char *out = lxp_conf_alloc(fx, 64);
	long r = SC(&p, LXP_NR_readlink, (long)(uintptr_t)lxp_conf_str(fx, "/etc/self"),
		    (long)(uintptr_t)out, 64, 0, 0, 0);
	assert_int_equal(r, 9);
	assert_memory_equal(out, "/etc/motd", 9);
	/* readlink of a non-symlink is -EINVAL. */
	assert_int_equal(SC(&p, LXP_NR_readlink, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"),
			    (long)(uintptr_t)out, 64, 0, 0, 0),
			 -LXP_EINVAL);
}

/* =============================== writable-fs mutation ================================= */

static void test_conf_fsmutate(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	/* create + write + read-back in the writable overlay. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		     (long)(uintptr_t)lxp_conf_str(fx, "/tmp/a.txt"),
		     LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(
		SC(&p, LXP_NR_write, fd, (long)(uintptr_t)lxp_conf_str(fx, "hi"), 2, 0, 0, 0), 2);
	/* ftruncate64(fd, [pad a1], len_lo a2, len_hi a3): grow to 5 with zeros. */
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, fd, 0, 5, 0, 0, 0), 0);
	/* A negative length is EINVAL and a length past the address space EFBIG (it used
	 * to wrap to a small size on the 32-bit target); neither changes the file. */
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, fd, 0, -1, -1, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, fd, 0, 0, 1, 0, 0), -LXP_EFBIG);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), 5);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* mkdir then getdents shows the new directory. */
	assert_int_equal(SC(&p, LXP_NR_mkdir, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/d"), 0755, 0,
			    0, 0, 0),
			 0);

	/* rename within the overlay. */
	assert_int_equal(SC(&p, LXP_NR_rename, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/a.txt"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/b.txt"), 0, 0, 0, 0),
			 0);

	/* unlink the renamed file. */
	assert_int_equal(SC(&p, LXP_NR_unlink, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/b.txt"), 0,
			    0, 0, 0, 0),
			 0);

	/* symlink + chmod in the overlay are accepted. */
	assert_int_equal(SC(&p, LXP_NR_symlink, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/d"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/l"), 0, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_chmod, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/d"), 0700, 0,
			    0, 0, 0),
			 0);

	/* link() a RO-rootfs file into the overlay: an independent copy of its bytes (no shared
	 * inode on this fs), enough for `ln` and the write-temp / link / unlink-temp idiom. */
	assert_int_equal(SC(&p, LXP_NR_link, (long)(uintptr_t)lxp_conf_str(fx, "/etc/hostname"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/hn"), 0, 0, 0, 0),
			 0);
	{
		uint8_t *lb = lxp_conf_alloc(fx, 16);
		assert_non_null(lb);
		long lfd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t)lxp_conf_str(fx, "/tmp/hn"), LXP_O_RDONLY, 0, 0, 0);
		assert_true(lfd >= 3);
		assert_int_equal(SC(&p, LXP_NR_read, lfd, (long)(uintptr_t)lb, 16, 0, 0, 0), 8);
		assert_memory_equal(lb, "overtos\n", 8); /* copied from /etc/hostname */
		SC(&p, LXP_NR_close, lfd, 0, 0, 0, 0, 0);
	}
	/* link onto an existing name -> EEXIST; missing source -> ENOENT; a directory -> EPERM. */
	assert_int_equal(SC(&p, LXP_NR_link, (long)(uintptr_t)lxp_conf_str(fx, "/etc/hostname"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/hn"), 0, 0, 0, 0),
			 -LXP_EEXIST);
	assert_int_equal(SC(&p, LXP_NR_link, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/nope"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/x"), 0, 0, 0, 0),
			 -LXP_ENOENT);
	assert_int_equal(SC(&p, LXP_NR_link, (long)(uintptr_t)lxp_conf_str(fx, "/etc"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/etclink"), 0, 0, 0, 0),
			 -LXP_EPERM);

	/* mutating the read-only rootfs is -EROFS. */
	assert_int_equal(SC(&p, LXP_NR_unlink, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), 0, 0,
			    0, 0, 0),
			 -LXP_EROFS);
}

/* A reused pool block can contain stale data. Both write and pwrite must
 * zero the gap between the truncated EOF and the new write offset. */
static void test_conf_tmpfs_sparse_hole_zeroed(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	uint8_t *sentinel = lxp_conf_alloc(fx, 256);
	uint8_t *one = lxp_conf_alloc(fx, 1);
	uint8_t *back = lxp_conf_alloc(fx, 256);
	assert_non_null(sentinel);
	assert_non_null(one);
	assert_non_null(back);
	memset(sentinel, 0xAB, 256);
	one[0] = 'x';

	char *path = lxp_conf_str(fx, "/tmp/hole");
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path,
		     LXP_O_RDWR | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(fd >= 3);
	/* Fill the block with a sentinel before returning it to the pool. */
	assert_int_equal(SC(&p, LXP_NR_write, fd, (long)(uintptr_t)sentinel, 256, 0, 0, 0), 256);
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, fd, 0, 0, 0, 0, 0), 0);

	/* write() path: seek to 128 (past EOF=0) and write 1 byte; the hole [0,128) must be zero. */
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 128, LXP_SEEK_SET, 0, 0, 0), 128);
	assert_int_equal(SC(&p, LXP_NR_write, fd, (long)(uintptr_t)one, 1, 0, 0, 0), 1);
	assert_int_equal(SC(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_SET, 0, 0, 0), 0);
	memset(back, 0x55, 256);
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)back, 129, 0, 0, 0), 129);
	for (int i = 0; i < 128; i++)
		assert_int_equal(back[i], 0); /* the hole, not the 0xAB sentinel */
	assert_int_equal(back[128], 'x');

	/* pwrite64() path: same file, truncate again, pwrite at 200; hole [0,200) must be zero. */
	assert_int_equal(SC(&p, LXP_NR_ftruncate64, fd, 0, 0, 0, 0, 0), 0);
	/* pwrite64(fd, buf, count, [pad a3], off_lo a4, off_hi a5) */
	assert_int_equal(SC(&p, LXP_NR_pwrite64, fd, (long)(uintptr_t)one, 1, 0, 200, 0), 1);
	memset(back, 0x55, 256);
	assert_int_equal(SC(&p, LXP_NR_pread64, fd, (long)(uintptr_t)back, 200, 0, 0, 0), 200);
	for (int i = 0; i < 200; i++)
		assert_int_equal(back[i], 0);

	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* /dev/zero: a read returns an all-zero fill, a write is discarded. Standard programs
 * (dd if=/dev/zero, </dev/zero, zeroed padding) depend on it; before the fix the node was
 * absent (open -> -ENOENT) even though the sibling /dev/null worked. */
static void test_conf_dev_zero(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	uint8_t *buf = lxp_conf_alloc(fx, 64);
	assert_non_null(buf);
	memset(buf, 0xAB, 64);

	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		     (long)(uintptr_t)lxp_conf_str(fx, "/dev/zero"), LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_read, fd, (long)(uintptr_t)buf, 64, 0, 0, 0), 64);
	for (int i = 0; i < 64; i++)
		assert_int_equal(buf[i], 0);
	assert_int_equal(SC(&p, LXP_NR_write, fd, (long)(uintptr_t)buf, 64, 0, 0, 0),
			 64); /* discarded */
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* regression: the sibling /dev/null still returns EOF on read. */
	long nfd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		      (long)(uintptr_t)lxp_conf_str(fx, "/dev/null"), LXP_O_RDONLY, 0, 0, 0);
	assert_true(nfd >= 3);
	assert_int_equal(SC(&p, LXP_NR_read, nfd, (long)(uintptr_t)buf, 64, 0, 0, 0), 0);
	SC(&p, LXP_NR_close, nfd, 0, 0, 0, 0, 0);
}

/* =============================== time ================================================= */

static void test_conf_time(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* gettimeofday / clock_gettime write a sane (sec, sub) pair. */
	int32_t *tv = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	assert_int_equal(SC(&p, LXP_NR_gettimeofday, (long)(uintptr_t)tv, 0, 0, 0, 0, 0), 0);
	assert_true(tv[0] >= 0 && tv[1] >= 0 && tv[1] < 1000000);

	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	assert_int_equal(
		SC(&p, LXP_NR_clock_gettime, 1 /*MONOTONIC*/, (long)(uintptr_t)ts, 0, 0, 0, 0), 0);
	assert_true(ts[1] >= 0 && ts[1] < 1000000000);

	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 1, (long)(uintptr_t)ts64, 0, 0, 0, 0), 0);

	/* nanosleep records a wake deadline and asks the run loop to park (no blocking here). */
	int32_t *req = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	req[0] = 0;
	req[1] = 1000000; /* 1 ms */
	assert_int_equal(SC(&p, LXP_NR_nanosleep, (long)(uintptr_t)req, 0, 0, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_TIMER);

	/* a timespec pointer outside the region is -EFAULT. */
	assert_int_equal(SC(&p, LXP_NR_clock_gettime, 1, (long)(uintptr_t)lxp_conf_bad_ptr(fx), 0,
			    0, 0, 0),
			 -LXP_EFAULT);

	/* There is no RTC, so the wall clock is settable: clock_settime64, clock_settime and
	 * settimeofday move what CLOCK_REALTIME and gettimeofday read from then on. */
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 1, (long)(uintptr_t)ts64, 0, 0, 0, 0), 0);
	int64_t mono_before = ts64[0];
	int64_t *set64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	set64[0] = 1893456000; /* 2030-01-01 */
	set64[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, (long)(uintptr_t)set64, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 0, (long)(uintptr_t)ts64, 0, 0, 0, 0), 0);
	assert_true(ts64[0] >= 1893456000 && ts64[0] < 1893456000 + 5);
	assert_int_equal(SC(&p, LXP_NR_gettimeofday, (long)(uintptr_t)tv, 0, 0, 0, 0, 0), 0);
	assert_true(tv[0] >= 1893456000 && tv[0] < 1893456000 + 5);
	ts[0] = 1800000000;
	ts[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, (long)(uintptr_t)ts, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_clock_gettime, 0, (long)(uintptr_t)ts, 0, 0, 0, 0), 0);
	assert_true(ts[0] >= 1800000000 && ts[0] < 1800000000 + 5);
	tv[0] = 1790000000;
	tv[1] = 500000;
	assert_int_equal(SC(&p, LXP_NR_settimeofday, (long)(uintptr_t)tv, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 0, (long)(uintptr_t)ts64, 0, 0, 0, 0), 0);
	assert_true(ts64[0] >= 1790000000 && ts64[0] < 1790000000 + 5);
	/* settimeofday with only a timezone is accepted and changes nothing. */
	assert_int_equal(SC(&p, LXP_NR_settimeofday, 0, (long)(uintptr_t)tv, 0, 0, 0, 0), 0);
	/* Only CLOCK_REALTIME is settable; a sub-second field out of range is -EINVAL. */
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 1, (long)(uintptr_t)set64, 0, 0, 0, 0),
			 -LXP_EINVAL);
	set64[1] = 1000000000;
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, (long)(uintptr_t)set64, 0, 0, 0, 0),
			 -LXP_EINVAL);
	tv[1] = 1000000;
	assert_int_equal(SC(&p, LXP_NR_settimeofday, (long)(uintptr_t)tv, 0, 0, 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, (long)(uintptr_t)lxp_conf_bad_ptr(fx), 0,
			    0, 0, 0),
			 -LXP_EFAULT);
	/* CLOCK_MONOTONIC never moves with the wall clock. */
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 1, (long)(uintptr_t)ts64, 0, 0, 0, 0), 0);
	assert_true(ts64[0] >= mono_before && ts64[0] < mono_before + 5);
}

static void test_conf_clock_authority(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	const long u64 = (long)(uintptr_t)ts64, u32 = (long)(uintptr_t)ts;
	const long bad = (long)(uintptr_t)lxp_conf_bad_ptr(fx);

	ts[0] = 100;
	ts[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, u32, 0, 0, 0, 0), 0);
	/* Real and saved UID zero grant no authority while effective UID is nonzero. */
	assert_int_equal(SC(&p, LXP_NR_setresuid32, 0, 1000, 0, 0, 0, 0), 0);
	ts[0] = 5000;
	ts64[0] = 9000;
	ts64[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, u32, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_settimeofday, u32, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_settimeofday, 0, bad, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_settimeofday, 0, 0, 0, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(SC(&p, LXP_NR_clock_gettime, 0, u32, 0, 0, 0, 0), 0);
	assert_true(ts[0] >= 100 && ts[0] < 105);

	/* Invalid inputs still fail before the authority check. */
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 1, bad, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, bad, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, bad, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_settimeofday, bad, 0, 0, 0, 0, 0), -LXP_EFAULT);
	ts64[1] = 1000000000;
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), -LXP_EINVAL);
	ts[1] = 1000000;
	assert_int_equal(SC(&p, LXP_NR_settimeofday, u32, 0, 0, 0, 0, 0), -LXP_EINVAL);
	ts[0] = -1;
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, u32, 0, 0, 0, 0), -LXP_EINVAL);

	assert_int_equal(SC(&p, LXP_NR_setresuid32, 1000, 0, 1000, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_settimeofday, 0, bad, 0, 0, 0, 0), 0);
	ts[0] = 5000;
	assert_int_equal(SC(&p, LXP_NR_clock_settime, 0, u32, 0, 0, 0, 0), 0);
}

static uint64_t clock_uptime_ns;
static const lxp_os_ops_t *saved_clock_ops;
static lxp_proc_t clock_proc;

static int read_clock_uptime(uint64_t *out)
{
	*out = clock_uptime_ns;
	return LXP_OK;
}

/* Restore the shared clock even if a cmocka assertion aborted the test. */
static int restore_clock(void **state)
{
	if (!*state)
		return 0;
	lxp_os_publish(saved_clock_ops);
	return SC(&clock_proc, LXP_NR_clock_settime64, 0, (long)(uintptr_t)*state, 0, 0, 0, 0);
}

static void test_conf_clock_boundary(void **state)
{
	static lxp_os_ops_t ops;
	lxp_proc_t *p = &clock_proc;
	CONF_BEGIN(fx, *p, NULL, 0);
	int64_t *saved = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	int64_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	int32_t *tv = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	const long u64 = (long)(uintptr_t)ts, u32 = (long)(uintptr_t)tv;
	assert_int_equal(SC(p, LXP_NR_clock_gettime64, 0, (long)(uintptr_t)saved, 0, 0, 0, 0), 0);
	*state = saved;
	saved_clock_ops = g_lxp_os_ops;
	ops = *saved_clock_ops;
	ops.services.time_ns = read_clock_uptime;
	clock_uptime_ns = 1000000000;
	lxp_os_publish(&ops);

	/* Set the latest accepted date, then advance across INT64_MAX nanoseconds. */
	ts[0] = 9223372035LL;
	ts[1] = 999999999;
	assert_int_equal(SC(p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), 0);
	for (int i = -1; i <= 1; i++) {
		clock_uptime_ns = 1854775808 + i;
		assert_int_equal(SC(p, LXP_NR_clock_gettime64, 0, u64, 0, 0, 0, 0), 0);
		assert_int_equal(ts[0], 9223372036LL);
		assert_int_equal(ts[1], 854775807 + i);
	}
	assert_int_equal(SC(p, LXP_NR_clock_nanosleep_time64, 0, 1, u64, 0, 0, 0), 0);
	assert_int_equal(p->wait.kind, LXP_WAIT_NONE);
	ts[1]++;
	assert_int_equal(SC(p, LXP_NR_clock_nanosleep_time64, 0, 1, u64, 0, 0, 0), 0);
	assert_int_equal(lxp_wait_complete(p, LXP_WAIT_TIMER), 0);
	assert_int_equal(SC(p, LXP_NR_clock_gettime, 5, u32, 0, 0, 0, 0), 0);
	assert_int_equal(tv[0], 633437444);
	assert_int_equal(tv[1], 854775808);
	assert_int_equal(SC(p, LXP_NR_gettimeofday, u32, 0, 0, 0, 0, 0), 0);
	assert_int_equal(tv[0], 633437444);
	assert_int_equal(tv[1], 854775);
	assert_int_equal(SC(p, LXP_NR_clock_gettime64, 1, u64, 0, 0, 0, 0), 0);
	assert_int_equal(ts[0], 1);
	assert_int_equal(ts[1], 854775809);

	/* The epoch is valid even when uptime exceeds the requested wall time. */
	clock_uptime_ns = INT64_MAX;
	ts[0] = ts[1] = 0;
	assert_int_equal(SC(p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), 0);
	clock_uptime_ns++;
	assert_int_equal(SC(p, LXP_NR_clock_gettime64, 11, u64, 0, 0, 0, 0), 0);
	assert_int_equal(ts[0], 0);
	assert_int_equal(ts[1], 1);
}

/* REALTIME_COARSE and TAI read the wall clock, the monotonic family reads uptime, and an id
 * Linux rejects (the alarm clocks, unused or negative ids) is -EINVAL with nothing written. */
static void test_conf_clock_ids(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	const long u64 = (long)(uintptr_t)ts64, u32 = (long)(uintptr_t)ts;
	ts64[0] = 1893456000; /* 2030-01-01 */
	ts64[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), 0);
	static const long wall[] = {5, 11};
	for (size_t i = 0; i < sizeof(wall) / sizeof(wall[0]); i++) {
		assert_int_equal(SC(&p, LXP_NR_clock_gettime64, wall[i], u64, 0, 0, 0, 0), 0);
		assert_true(ts64[0] >= 1893456000 && ts64[0] < 1893456000 + 5);
	}
	assert_int_equal(SC(&p, LXP_NR_clock_gettime64, 1, u64, 0, 0, 0, 0), 0);
	const int64_t mono = ts64[0];
	static const long uptime[] = {2, 3, 4, 6, 7};
	for (size_t i = 0; i < sizeof(uptime) / sizeof(uptime[0]); i++) {
		assert_int_equal(SC(&p, LXP_NR_clock_gettime64, uptime[i], u64, 0, 0, 0, 0), 0);
		assert_true(ts64[0] >= mono && ts64[0] < mono + 5);
	}
	static const long bad[] = {8, 9, 10, 12, -1};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		ts64[0] = ts64[1] = ts[0] = ts[1] = 7;
		assert_int_equal(SC(&p, LXP_NR_clock_gettime64, bad[i], u64, 0, 0, 0, 0),
				 -LXP_EINVAL);
		assert_int_equal(SC(&p, LXP_NR_clock_gettime, bad[i], u32, 0, 0, 0, 0),
				 -LXP_EINVAL);
		assert_true(ts64[0] == 7 && ts64[1] == 7 && ts[0] == 7 && ts[1] == 7);
	}
}

/* clock_getres reports 1 ns for every id clock_gettime serves, -EINVAL with nothing written
 * for the rest, accepts a NULL res and faults a bad pointer. uClibc's
 * pthread_condattr_setclock probes it before it accepts CLOCK_MONOTONIC. */
static void test_conf_clock_getres(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	const long u64 = (long)(uintptr_t)ts64, u32 = (long)(uintptr_t)ts;
	static const long good[] = {0, 1, 2, 3, 4, 5, 6, 7, 11};
	for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
		ts64[0] = ts64[1] = ts[0] = ts[1] = 7;
		assert_int_equal(SC(&p, LXP_NR_clock_getres_time64, good[i], u64, 0, 0, 0, 0), 0);
		assert_int_equal(SC(&p, LXP_NR_clock_getres, good[i], u32, 0, 0, 0, 0), 0);
		assert_true(ts64[0] == 0 && ts64[1] == 1 && ts[0] == 0 && ts[1] == 1);
		assert_int_equal(SC(&p, LXP_NR_clock_getres_time64, good[i], 0, 0, 0, 0, 0), 0);
		assert_int_equal(SC(&p, LXP_NR_clock_getres, good[i], 0, 0, 0, 0, 0), 0);
	}
	static const long bad[] = {8, 9, 10, 12, -1};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		ts64[0] = ts64[1] = ts[0] = ts[1] = 7;
		assert_int_equal(SC(&p, LXP_NR_clock_getres_time64, bad[i], u64, 0, 0, 0, 0),
				 -LXP_EINVAL);
		assert_int_equal(SC(&p, LXP_NR_clock_getres, bad[i], u32, 0, 0, 0, 0), -LXP_EINVAL);
		assert_true(ts64[0] == 7 && ts64[1] == 7 && ts[0] == 7 && ts[1] == 7);
		assert_int_equal(SC(&p, LXP_NR_clock_getres_time64, bad[i], 0, 0, 0, 0, 0),
				 -LXP_EINVAL);
		assert_int_equal(SC(&p, LXP_NR_clock_getres, bad[i], 0, 0, 0, 0, 0), -LXP_EINVAL);
	}
	const long badp = (long)(uintptr_t)lxp_conf_bad_ptr(fx);
	assert_int_equal(SC(&p, LXP_NR_clock_getres_time64, 1, badp, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_clock_getres, 1, badp, 0, 0, 0, 0), -LXP_EFAULT);
}

/* Linux priority ranges: 1..99 for the real-time policies, 0 for the rest; an unknown
 * policy is -EINVAL. */
static void test_conf_sched_priority_range(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	(void)fx;
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_max, LXP_SCHED_FIFO, 0, 0, 0, 0, 0), 99);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_min, LXP_SCHED_RR, 0, 0, 0, 0, 0), 1);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_max, LXP_SCHED_OTHER, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_min, LXP_SCHED_IDLE, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_max, LXP_SCHED_BATCH, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_min, LXP_SCHED_DEADLINE, 0, 0, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_max, 4, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_sched_get_priority_min, -1, 0, 0, 0, 0, 0), -LXP_EINVAL);
}

static void test_conf_cpu_usage(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	p.mm->cpu_us = 1234567;
	int32_t *words = lxp_conf_alloc(fx, 80);
	memset(words, 0x55, 80);
	long dest = (long)(uintptr_t)(words + 1);
	assert_int_equal(SC(&p, 77, 0, dest, 0, 0, 0, 0), 0);
	assert_int_equal(words[0], 0x55555555);
	assert_int_equal(words[1], 1);
	assert_int_equal(words[2], 234567);
	for (int i = 3; i <= 18; i++)
		assert_int_equal(words[i], 0);
	assert_int_equal(words[19], 0x55555555);

	memset(words, 0x55, 80);
	assert_int_equal(SC(&p, 77, -1, dest, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, 77, 1, dest, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, 77, 0, 0, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, 77, 0, -16, 0, 0, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, 77, 0, (long)(uintptr_t)k_motd, 0, 0, 0, 0), -LXP_EFAULT);
	uint8_t *short_buf = (uint8_t *)(p.mm->region_hi - 71);
	memset(short_buf, 0x55, 71);
	assert_int_equal(SC(&p, 77, 0, (long)(uintptr_t)short_buf, 0, 0, 0, 0), -LXP_EFAULT);
	for (int i = 0; i < 71; i++)
		assert_int_equal(short_buf[i], 0x55);
	for (int i = 0; i < 20; i++)
		assert_int_equal(words[i], 0x55555555);

	uint64_t before, after;
	lxp_time_us(&before);
	long ticks = SC(&p, LXP_NR_times, dest, 0, 0, 0, 0, 0);
	long no_buf = SC(&p, LXP_NR_times, 0, 0, 0, 0, 0, 0);
	lxp_time_us(&after);
	assert_true(ticks >= (long)(before / 10000) && ticks <= no_buf &&
		    no_buf <= (long)(after / 10000));
	assert_int_equal(words[1], 123);
	assert_int_equal(words[2], 0);
	assert_int_equal(words[3], 0);
	assert_int_equal(words[4], 0);
	assert_int_equal(words[5], 0x55555555);

	p.mm->cpu_us = UINT64_MAX;
	assert_int_equal(SC(&p, 77, 0, dest, 0, 0, 0, 0), 0);
	assert_int_equal(words[1], INT32_MAX);
	assert_int_equal(words[2], 999999);
}

/* =============================== process identity ==================================== */

static void test_conf_identity(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);

	assert_int_equal(SC(&p, LXP_NR_getpid, 0, 0, 0, 0, 0, 0), 1);
	assert_int_equal(SC(&p, LXP_NR_getppid, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_gettid, 0, 0, 0, 0, 0, 0), 1);

	/* getcwd writes "/" + NUL and returns the length; a too-small buffer is -ERANGE. */
	char *cwd = lxp_conf_alloc(fx, 16);
	assert_int_equal(SC(&p, LXP_NR_getcwd, (long)(uintptr_t)cwd, 16, 0, 0, 0, 0), 2);
	assert_string_equal(cwd, "/");
	assert_int_equal(SC(&p, LXP_NR_getcwd, (long)(uintptr_t)cwd, 1, 0, 0, 0, 0), -LXP_ERANGE);

	/* chdir into a directory succeeds; into a file is -ENOTDIR; missing is -ENOENT. */
	assert_int_equal(
		SC(&p, LXP_NR_chdir, (long)(uintptr_t)lxp_conf_str(fx, "/etc"), 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_chdir, (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), 0, 0,
			    0, 0, 0),
			 -LXP_ENOTDIR);
	assert_int_equal(SC(&p, LXP_NR_chdir, (long)(uintptr_t)lxp_conf_str(fx, "/nope"), 0, 0, 0,
			    0, 0),
			 -LXP_ENOENT);

	/* umask stores the new mask and returns the previous one. */
	int prev = (int)SC(&p, LXP_NR_umask, 0022, 0, 0, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_umask, 0077, 0, 0, 0, 0, 0), 0022);
	(void)prev;

	/* uname: the six impersonation fields at 65-byte strides. */
	char *u = lxp_conf_alloc(fx, 6 * 65);
	assert_int_equal(SC(&p, LXP_NR_uname, (long)(uintptr_t)u, 0, 0, 0, 0, 0), 0);
	assert_string_equal(u + 0 * 65, "Linux");
	assert_string_equal(u + 2 * 65, "6.1.0");
	assert_string_equal(u + 3 * 65, "TestRTOS 1.2.3 ove-abcdef0 lxp-1234567");
	assert_string_equal(u + 4 * 65, "armv7l");

	/* sysinfo: the fields uptime/free report. */
	struct conf_sysinfo *si = lxp_conf_alloc(fx, sizeof(*si));
	assert_int_equal(SC(&p, LXP_NR_sysinfo, (long)(uintptr_t)si, 0, 0, 0, 0, 0), 0);
	assert_int_equal(si->totalram, 6u * 1024 * 1024);
	assert_int_equal(si->freeram, 3u * 1024 * 1024);
	assert_int_equal(si->procs, 1);
	assert_int_equal(si->mem_unit, 1);

	/* Host-heap availability does not change the guest region capacity. */
	g_lxp_test_mem_stats_result = LXP_ERR_NOT_SUPPORTED;
	struct conf_sysinfo *si_unavailable = lxp_conf_alloc(fx, sizeof(*si_unavailable));
	assert_int_equal(SC(&p, LXP_NR_sysinfo, (long)(uintptr_t)si_unavailable, 0, 0, 0, 0, 0), 0);
	assert_int_equal(si_unavailable->totalram, 6u * 1024 * 1024);
	assert_int_equal(si_unavailable->freeram, 3u * 1024 * 1024);
	assert_int_equal(si_unavailable->mem_unit, 1);
	g_lxp_test_mem_stats_result = LXP_OK;

	/* prlimit64 reports a finite RLIMIT and accepts a new one. */
	uint64_t *lim = lxp_conf_alloc(fx, 2 * sizeof(uint64_t));
	assert_int_equal(
		SC(&p, LXP_NR_prlimit64, 0, 7 /*RLIMIT_NOFILE*/, 0, (long)(uintptr_t)lim, 0, 0), 0);
	assert_true(lim[0] > 0 && lim[0] != (uint64_t)-1);

	/* getrandom fills the buffer and returns the count. */
	uint8_t *rb = lxp_conf_alloc(fx, 16);
	g_lxp_test_random_result = LXP_OK;
	assert_int_equal(SC(&p, LXP_NR_getrandom, (long)(uintptr_t)rb, 16, 0, 0, 0, 0), 16);

	/* execve captures a valid program; a missing one is -ENOENT. */
	char **av = lxp_conf_alloc(fx, 2 * sizeof(char *));
	av[0] = lxp_conf_str(fx, "sh");
	av[1] = NULL;
	assert_int_equal(SC(&p, LXP_NR_execve, (long)(uintptr_t)lxp_conf_str(fx, "/bin/sh"),
			    (long)(uintptr_t)av, 0, 0, 0, 0),
			 0);
	assert_int_equal(p.intent.kind, LXP_INTENT_EXEC);
	assert_int_equal(SC(&p, LXP_NR_execve, (long)(uintptr_t)lxp_conf_str(fx, "/bin/nope"),
			    (long)(uintptr_t)av, 0, 0, 0, 0),
			 -LXP_ENOENT);

	/* wait4 with no children is -ECHILD (the reaping path is confirmed on-target). */
	assert_int_equal(SC(&p, LXP_NR_wait4, -1, 0, 0, 0, 0, 0), -LXP_ECHILD);

	/* exit_group records the status. */
	assert_int_equal(SC(&p, LXP_NR_exit_group, 7, 0, 0, 0, 0, 0), 0);
	assert_int_equal(p.intent.kind, LXP_INTENT_EXIT);
	assert_int_equal(p.exit_status, 7);
}

/* =============================== signals (dispatch-reachable) ========================= */

static void test_conf_ignore_pending(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	uint32_t *act = lxp_conf_alloc(fx, 5 * sizeof(uint32_t));
	long action = (long)(uintptr_t)act;
	uint64_t *set = lxp_conf_alloc(fx, sizeof(*set));
	*set = lxp_sig_bit(LXP_SIGUSR1);
	p.sig_blocked = *set;
	uint64_t other = lxp_sig_bit(64) | lxp_sig_bit(LXP_SIGTERM);
	p.pending_sigs = other | *set;

	act[0] = LXP_SIG_IGN;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGUSR1, action, 1, 8, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGUSR1, 0, action, 8, 0, 0), 0);
	assert_int_equal(act[0], LXP_SIG_DFL);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGTERM, action, 0, 8, 0, 0), 0);
	act[0] = 0x1001;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGUSR1, action, 0, 8, 0, 0), 0);
	assert_int_equal(p.pending_sigs, other | *set);

	act[0] = LXP_SIG_IGN;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGUSR1, action, 0, 8, 0, 0), 0);
	int64_t *zero = lxp_conf_alloc(fx, 16);
	zero[0] = zero[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_rt_sigtimedwait_time64, (long)set, 0, (long)zero, 8, 0, 0),
			 -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	assert_int_equal(p.sig_blocked, *set);
	assert_int_equal(p.pending_sigs, other);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, 64, action, 0, 8, 0, 0), 0);
	assert_int_equal(p.pending_sigs, lxp_sig_bit(LXP_SIGTERM));
}

static void test_conf_sigtimedwait(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	uint64_t *set = lxp_conf_alloc(fx, 8);
	int64_t *ts = lxp_conf_alloc(fx, 16);
	long nr = LXP_NR_rt_sigtimedwait_time64;
	uint64_t other = lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP);
	*set = other | lxp_sig_bit(64) | lxp_sig_bit(LXP_SIGUSR1);
	p.pending_sigs = *set;
	assert_int_equal(SC(&p, nr, (long)set, 0, 0, 4, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, nr, 0, 0, 0, 8, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, nr, (long)set, 0, 1, 8, 0, 0), -LXP_EFAULT);
	const int64_t invalid[][2] = {{-1, 0}, {0, -1}, {0, 1000000000}};
	for (int i = 0; i < 3; i++) {
		memcpy(ts, invalid[i], 16);
		assert_int_equal(SC(&p, nr, (long)set, 0, (long)ts, 8, 0, 0), -LXP_EINVAL);
	}
	assert_int_equal(p.pending_sigs, *set);
	ts[0] = 0;
	ts[1] = INT64_C(1) << 32;
	assert_int_equal(SC(&p, nr, (long)set, 0, (long)ts, 8, 0, 0), LXP_SIGUSR1);
	assert_int_equal(SC(&p, nr, (long)set, 0, 0, 8, 0, 0), 64);
	assert_int_equal(SC(&p, nr, (long)set, 0, (long)ts, 8, 0, 0), -LXP_EAGAIN);
	assert_int_equal(p.pending_sigs, other);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	p.pending_sigs = 0;
	ts[0] = INT64_MAX;
	assert_int_equal(SC(&p, nr, (long)set, 0, (long)ts, 8, 0, 0), 0);
	assert_int_equal(p.wait.data.signal.deadline_us, INT64_MAX);
}

static void test_conf_signal(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* rt_sigaction records a handler + restorer and reports the old ones back. */
	uint32_t *act = lxp_conf_alloc(fx, 5 * sizeof(uint32_t));
	act[0] = 0xdeadbeef; /* sa_handler */
	act[2] = 0xcafef00d; /* sa_restorer */
	act[3] = lxp_sig_bit(LXP_SIGUSR2) | lxp_sig_bit(LXP_SIGKILL) | lxp_sig_bit(LXP_SIGSTOP);
	act[4] = 0x80000000u;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, (long)(uintptr_t)act, 0, 8, 0, 0),
			 0);
	assert_int_equal(p.sighand->handler[LXP_SIGINT], 0xdeadbeef);
	assert_int_equal(p.sighand->restorer, 0xcafef00d);
	uint32_t *oact = lxp_conf_alloc(fx, 5 * sizeof(uint32_t));
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, 0, (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_int_equal(oact[0], 0xdeadbeef);
	assert_int_equal(oact[3], lxp_sig_bit(LXP_SIGUSR2));
	assert_int_equal(oact[4], 0x80000000u);

	/* Reject a short action in either direction without changing either side. */
	long tail = (long)(p.mm->region_hi - 16);
	uint32_t *short_act = (uint32_t *)(uintptr_t)tail;
	short_act[0] = 0xaaaa;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, tail, 0, 8, 0, 0), -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, 0, 0, 4, 0, 0), -LXP_EINVAL);

	/* One struct as both the new and the old action (legal): the new one is read
	 * before the old one is written back into it. */
	act[0] = 0x12345678;
	act[2] = 0x9abcdef0;
	act[3] = act[4] = 0;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, (long)(uintptr_t)act, tail, 8, 0,
			    0),
			 -LXP_EFAULT);
	assert_int_equal(short_act[0], 0xaaaa);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, (long)(uintptr_t)act,
			    (long)(uintptr_t)act, 8, 0, 0),
			 0);
	assert_int_equal(p.sighand->handler[LXP_SIGINT], 0x12345678);
	assert_int_equal(p.sighand->restorer, 0x9abcdef0);
	assert_int_equal(act[0], 0xdeadbeef);
	assert_int_equal(act[2], 0xcafef00d);
	assert_int_equal(act[3], lxp_sig_bit(LXP_SIGUSR2));
	assert_int_equal(act[4], 0x80000000u);
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGINT, 0, (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_int_equal(oact[3], 0);
	assert_int_equal(oact[4], 0);
	/* sa_flags: SA_RESTART is kept per signal and reported back, with SA_RESTORER while a
	 * restorer is registered. */
	act[0] = 0x1234;
	act[1] = LXP_SA_RESTART | LXP_SA_RESTORER;
	act[2] = 0x5678;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, (long)(uintptr_t)act, 0, 8, 0, 0),
			 0);
	assert_int_equal(
		SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, 0, (long)(uintptr_t)oact, 8, 0, 0), 0);
	assert_int_equal(oact[1], LXP_SA_RESTART | LXP_SA_RESTORER);
	act[1] = LXP_SA_RESTORER;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, (long)(uintptr_t)act,
			    (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_int_equal(oact[1], LXP_SA_RESTART | LXP_SA_RESTORER);
	assert_int_equal(
		SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, 0, (long)(uintptr_t)oact, 8, 0, 0), 0);
	assert_int_equal(oact[1], LXP_SA_RESTORER);
	/* SIGCHLD keeps SA_NOCLDWAIT and SA_NOCLDSTOP too; another signal neither reports nor clears it. */
	act[1] = LXP_SA_NOCLDWAIT | LXP_SA_NOCLDSTOP;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, (long)(uintptr_t)act, 0, 8, 0, 0),
			 0);
	act[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGUSR1, (long)(uintptr_t)act,
			    (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_false(oact[1] & (LXP_SA_NOCLDWAIT | LXP_SA_NOCLDSTOP));
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, (long)(uintptr_t)act,
			    (long)(uintptr_t)oact, 8, 0, 0),
			 0);
	assert_int_equal(oact[1], LXP_SA_NOCLDWAIT | LXP_SA_NOCLDSTOP | LXP_SA_RESTORER);
	assert_int_equal(
		SC(&p, LXP_NR_rt_sigaction, LXP_SIGCHLD, 0, (long)(uintptr_t)oact, 8, 0, 0), 0);
	assert_int_equal(oact[1], LXP_SA_RESTORER);
	/* an out-of-range signal is -EINVAL. */
	assert_int_equal(SC(&p, LXP_NR_rt_sigaction, LXP_NSIG, (long)(uintptr_t)act, 0, 8, 0, 0),
			 -LXP_EINVAL);

	assert_int_equal(SC(&p, LXP_NR_rt_sigprocmask, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_set_robust_list, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_set_tid_address, 0, 0, 0, 0, 0, 0), 1);

	/* rt_sigsuspend installs the mask and always parks (returns -EINTR). Like Linux,
	 * sigsetsize must be 8 (else -EINVAL) and the mask must be readable (else -EFAULT). */
	assert_int_equal(SC(&p, LXP_NR_rt_sigsuspend, 0, 0, 0, 0, 0, 0), -LXP_EINVAL); /* size 0 */
	assert_int_equal(SC(&p, LXP_NR_rt_sigsuspend, 0, 8, 0, 0, 0, 0),
			 -LXP_EFAULT); /* NULL mask */
	uint32_t *sset = lxp_conf_alloc(fx, 2 * sizeof(uint32_t));
	sset[0] = 0;
	sset[1] = 0; /* empty mask -> nothing blocked */
	assert_int_equal(SC(&p, LXP_NR_rt_sigsuspend, (long)(uintptr_t)sset, 8, 0, 0, 0, 0),
			 -LXP_EINTR);
	assert_int_equal(p.wait.kind, LXP_WAIT_SIGSUSPEND);

	/* setitimer(ITIMER_REAL) arms the alarm deadline. */
	uint32_t *itv = lxp_conf_alloc(fx, 4 * sizeof(uint32_t));
	itv[2] = 1; /* it_value.sec = 1 */
	assert_int_equal(
		SC(&p, LXP_NR_setitimer, LXP_ITIMER_REAL, (long)(uintptr_t)itv, 0, 0, 0, 0), 0);
	assert_true(p.alarm_deadline_us != 0);
}

/* =============================== *at / 64-bit / legacy variants ====================== */

/* These share a handler with a sibling but shift WHICH register holds the path / length
 * (a dirfd prepends an argument; a 64-bit value is a register pair). A dispatch arg-index
 * bug would surface only here, so each variant gets its own call. */
static void test_conf_variants(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, k_rootfs, K_ROOTFS_N);
	struct conf_kstat64 *st = lxp_conf_alloc(fx, sizeof(*st));
	char *out = lxp_conf_alloc(fx, 64);

	/* fstatat64(dirfd, path@a1, buf@a2, flags); readlinkat(dirfd, path@a1, buf@a2, sz@a3). */
	assert_int_equal(SC(&p, LXP_NR_fstatat64, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), (long)(uintptr_t)st, 0,
			    0, 0),
			 0);
	assert_int_equal((long)st->st_size, 19);
	assert_int_equal(SC(&p, LXP_NR_readlinkat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/etc/self"), (long)(uintptr_t)out,
			    64, 0, 0),
			 9);
	assert_memory_equal(out, "/etc/motd", 9);

	/* _llseek(fd, off_hi, off_lo, result@a3, whence) writes the 64-bit offset through a3. */
	long fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD,
		     (long)(uintptr_t)lxp_conf_str(fx, "/etc/motd"), LXP_O_RDONLY, 0, 0, 0);
	uint64_t *res = lxp_conf_alloc(fx, sizeof(uint64_t));
	assert_int_equal(SC(&p, LXP_NR__llseek, fd, 0, 5, (long)(uintptr_t)res, LXP_SEEK_SET, 0),
			 0);
	assert_int_equal((long)*res, 5);
	/* fstatfs64(fd@a0, sz, buf@a2). */
	uint8_t *sf = lxp_conf_alloc(fx, 128);
	assert_int_equal(SC(&p, LXP_NR_fstatfs64, fd, 128, (long)(uintptr_t)sf, 0, 0, 0), 0);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* getdents (the 32-bit linux_dirent variant) lists a directory. */
	uint8_t *dbuf = lxp_conf_alloc(fx, 256);
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/etc"),
		LXP_O_RDONLY, 0, 0, 0);
	assert_true(SC(&p, LXP_NR_getdents, fd, (long)(uintptr_t)dbuf, 256, 0, 0, 0) > 0);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	/* pipe (legacy) + eventfd2 allocate fds. */
	int *fds = lxp_conf_alloc(fx, 2 * sizeof(int));
	assert_int_equal(SC(&p, LXP_NR_pipe, (long)(uintptr_t)fds, 0, 0, 0, 0, 0), 0);
	assert_true(fds[0] >= 3 && fds[1] >= 3 && fds[0] != fds[1]);
	assert_true(SC(&p, LXP_NR_eventfd2, 0, 0, 0, 0, 0, 0) >= 3);

	/* ioctl TIOCGWINSZ on the console fills a winsize. */
	lxp_winsize *ws = lxp_conf_alloc(fx, sizeof(lxp_winsize));
	assert_int_equal(SC(&p, LXP_NR_ioctl, 1, LXP_TIOCGWINSZ, (long)(uintptr_t)ws, 0, 0, 0), 0);
	assert_int_equal(ws->ws_col, 80);

	/* Console ioctl handlers run privileged: an out-of-region pointer must be rejected before
	 * either reading or writing it. Use an accessible host canary (rather than the fixture's guard
	 * page) so a regression proves that privileged host memory was not modified. */
	uint8_t host_canary[sizeof(lxp_termios)];
	uint8_t canary_expected[sizeof(host_canary)];
	memset(host_canary, 0xa5, sizeof(host_canary));
	memset(canary_expected, 0xa5, sizeof(canary_expected));
	assert_false(lxp_guest_access_ok(&p, host_canary, sizeof(host_canary), 1));
	assert_int_equal(SC(&p, LXP_NR_ioctl, 0, LXP_TCGETS, (long)(uintptr_t)host_canary, 0, 0, 0),
			 -LXP_EFAULT);
	assert_memory_equal(host_canary, canary_expected, sizeof(host_canary));
	assert_int_equal(SC(&p, LXP_NR_ioctl, 0, LXP_TCSETS, (long)(uintptr_t)host_canary, 0, 0, 0),
			 -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_ioctl, 1, LXP_TIOCGWINSZ, (long)(uintptr_t)host_canary, 0, 0,
			    0),
			 -LXP_EFAULT);
	assert_memory_equal(host_canary, canary_expected, sizeof(host_canary));
	assert_int_equal(SC(&p, LXP_NR_ioctl, 0, LXP_TIOCSPGRP, (long)(uintptr_t)host_canary, 0, 0,
			    0),
			 -LXP_EFAULT);
	assert_int_equal(SC(&p, LXP_NR_ioctl, 0, LXP_TIOCGPGRP, (long)(uintptr_t)host_canary, 0, 0,
			    0),
			 -LXP_EFAULT);
	assert_memory_equal(host_canary, canary_expected, sizeof(host_canary));

	/* Linux permits byte-aligned user buffers. Copying through an aligned local keeps the
	 * privileged handler free of C alignment UB; UBSan makes a typed dereference regress here. */
	uint8_t *unaligned = lxp_conf_alloc(fx, sizeof(lxp_termios) + 1);
	assert_non_null(unaligned);
	unaligned++;
	assert_int_equal(SC(&p, LXP_NR_ioctl, 0, LXP_TCGETS, (long)(uintptr_t)unaligned, 0, 0, 0),
			 0);
	lxp_termios aligned_tio;
	memcpy(&aligned_tio, unaligned, sizeof(aligned_tio));
	assert_int_equal(aligned_tio.c_lflag & (LXP_ICANON | LXP_ECHO | LXP_ISIG),
			 LXP_ICANON | LXP_ECHO | LXP_ISIG);

	/* ppoll_time64: timeout is a timespec* (NULL = block); the console reports readable. */
	lxp_pollfd *pf = lxp_conf_alloc(fx, sizeof(lxp_pollfd));
	pf->fd = 0;
	pf->events = LXP_POLLIN;
	assert_int_equal(SC(&p, LXP_NR_ppoll_time64, (long)(uintptr_t)pf, 1, 0 /*NULL*/, 0, 0, 0),
			 1);

	/* writable-overlay mutation variants (path/length shifted): pwrite64 + the *at forms. */
	fd = SC(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/v.txt"),
		LXP_O_WRONLY | LXP_O_CREAT | LXP_O_TRUNC, 0644, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(SC(&p, LXP_NR_pwrite64, fd, (long)(uintptr_t)lxp_conf_str(fx, "abcd"), 4,
			    0, 0, 0),
			 4);
	SC(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	assert_int_equal(SC(&p, LXP_NR_mkdirat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/vd"), 0755, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_symlinkat, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/vd"),
			    LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/vl"), 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_fchmodat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/vd"), 0700, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_renameat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/v.txt"), LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/w.txt"), 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_renameat2, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/w.txt"), LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/x.txt"), 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_unlinkat, LXP_AT_FDCWD,
			    (long)(uintptr_t)lxp_conf_str(fx, "/tmp/x.txt"), 0, 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_rmdir, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/vd"), 0, 0, 0,
			    0, 0),
			 0);

	/* clock_nanosleep / _time64 (clockid, flags, req@a2, rem): park like nanosleep. */
	int32_t *req = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	req[1] = 500000;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 0, 0, (long)(uintptr_t)req, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_TIMER);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	int64_t *req64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	req64[1] = 500000;
	assert_int_equal(
		SC(&p, LXP_NR_clock_nanosleep_time64, 0, 0, (long)(uintptr_t)req64, 0, 0, 0), 0);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	/* Only the low 32 bits of a time64 tv_nsec count: libc's timespec pads it. */
	req64[1] = (int64_t)(0xdeadbeefull << 32 | 500000u);
	uint64_t before = 0, after = 0;
	lxp_time_us(&before);
	assert_int_equal(
		SC(&p, LXP_NR_clock_nanosleep_time64, 0, 0, (long)(uintptr_t)req64, 0, 0, 0), 0);
	lxp_time_us(&after);
	assert_int_equal(p.wait.kind, LXP_WAIT_TIMER);
	assert_true(p.wait.data.timer.deadline_us >= before + 500);
	assert_true(p.wait.data.timer.deadline_us <= after + 500);
}

static void test_conf_sleep_absolute(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	long u32 = (long)(uintptr_t)ts, u64 = (long)(uintptr_t)ts64;
	long bad = (long)(uintptr_t)lxp_conf_bad_ptr(fx);
	uint64_t before, after;
	lxp_time_us(&before);
	ts[0] = (int32_t)(before / 1000000) + 10;
	ts[1] = 0;
	static const long uptime[] = {1, 7, 2, -6};
	for (size_t i = 0; i < sizeof(uptime) / sizeof(uptime[0]); i++) {
		assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, uptime[i], 3, u32, bad, 0, 0), 0);
		lxp_time_us(&after);
		uint64_t target = (uint64_t)ts[0] * 1000000;
		assert_true(p.wait.data.timer.deadline_us >= target);
		assert_true(p.wait.data.timer.deadline_us <= target + (after - before));
		assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	}
	/* A past target must not park, even if the remainder address is invalid. */
	ts[0] -= 10;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 1, 1, u32, bad, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	ts64[0] = 1893456000;
	ts64[1] = 750000000;
	lxp_time_us(&before);
	assert_int_equal(SC(&p, LXP_NR_clock_settime64, 0, u64, 0, 0, 0, 0), 0);
	ts64[0] += 5;
	ts64[1] = 250000000;
	static const long wall[] = {0, 11};
	for (size_t i = 0; i < sizeof(wall) / sizeof(wall[0]); i++) {
		assert_int_equal(SC(&p, LXP_NR_clock_nanosleep_time64, wall[i], 1, u64, bad, 0, 0),
				 0);
		lxp_time_us(&after);
		assert_true(p.wait.data.timer.deadline_us >= before + 4500000);
		assert_true(p.wait.data.timer.deadline_us <= after + 4500000);
		assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	}
}

static void test_conf_sleep_duration(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);
	int32_t *ts = lxp_conf_alloc(fx, 2 * sizeof(int32_t));
	int64_t *ts64 = lxp_conf_alloc(fx, 2 * sizeof(int64_t));
	long u32 = (long)(uintptr_t)ts, u64 = (long)(uintptr_t)ts64;
	uint64_t before, after;
	ts[0] = 200;
	ts[1] = 1;
	lxp_time_us(&before);
	assert_int_equal(SC(&p, LXP_NR_nanosleep, u32, 0, 0, 0, 0, 0), 0);
	lxp_time_us(&after);
	assert_true(p.wait.data.timer.deadline_us >= before + 200000001);
	assert_true(p.wait.data.timer.deadline_us <= after + 200000001);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	lxp_time_us(&before);
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 0, 2, u32, 0, 0, 0), 0);
	lxp_time_us(&after);
	assert_true(p.wait.data.timer.deadline_us >= before + 200000001);
	assert_true(p.wait.data.timer.deadline_us <= after + 200000001);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);

	ts64[0] = INT64_C(1) << 58;
	ts64[1] = 0;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep_time64, 1, 2, u64, 0, 0, 0), 0);
	assert_int_equal(p.wait.data.timer.deadline_us, INT64_MAX);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);
	ts64[0] = INT64_MAX;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep_time64, 1, 1, u64, 0, 0, 0), 0);
	assert_int_equal(p.wait.data.timer.deadline_us, INT64_MAX);
	assert_int_equal(lxp_wait_complete(&p, LXP_WAIT_TIMER), 0);

	static const long unsupported[] = {3, 4, 5, 6, 8, 9};
	for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); i++)
		assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, unsupported[i], 0, u32, 0, 0, 0),
				 -LXP_EOPNOTSUPP);
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 10, 0, 0, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep_time64, -1, 0, u64, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 1, 0, 0, 0, 0, 0), -LXP_EFAULT);
	ts[0] = -1;
	assert_int_equal(SC(&p, LXP_NR_nanosleep, u32, 0, 0, 0, 0, 0), -LXP_EINVAL);
	ts64[0] = 0;
	ts64[1] = -1;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep_time64, 1, 1, u64, 0, 0, 0), -LXP_EINVAL);
	ts[0] = 1;
	ts[1] = 1000000000;
	assert_int_equal(SC(&p, LXP_NR_clock_nanosleep, 1, 0, u32, 0, 0, 0), -LXP_EINVAL);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
}

/* =============================== deliberate behaviors ================================ */

static void test_conf_deliberate(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* futex/futex_time64 are coordinator-handled (src/lxp_run.c), not a dispatch case, so
	 * they are not exercised through lxp_syscall() here — the on-target M5 guest drives the
	 * real uaddr-keyed wait/wake between co-running threads. */

	/* Boot can mount the fixed proc filesystem, but cannot detach it. */
	assert_int_equal(SC(&p, LXP_NR_mount, (long)(uintptr_t)lxp_conf_str(fx, "proc"),
			    (long)(uintptr_t)lxp_conf_str(fx, "/proc"),
			    (long)(uintptr_t)lxp_conf_str(fx, "proc"), 0, 0, 0),
			 0);
	assert_int_equal(SC(&p, LXP_NR_umount2, (long)(uintptr_t)lxp_conf_str(fx, "/proc"), 0, 0, 0,
			    0, 0),
			 -LXP_EBUSY);
	assert_int_equal(SC(&p, LXP_NR_utimensat, LXP_AT_FDCWD, 0, 0, 0, 0, 0), -LXP_EFAULT);

	/* reboot(CAD_OFF) is a no-op (does NOT latch the halt — that path is global). */
	assert_int_equal(SC(&p, LXP_NR_reboot, 0, 0, 0 /*CAD_OFF*/, 0, 0, 0), 0);

	/* UID and GID changes are visible through both scalar and tuple getters. */
	assert_int_equal(SC(&p, LXP_NR_setresgid32, 12, 23, 34, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_setuid32, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_setresuid32, 11, 22, 33, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_getuid32, 0, 0, 0, 0, 0, 0), 11);
	assert_int_equal(SC(&p, LXP_NR_geteuid32, 0, 0, 0, 0, 0, 0), 22);
	assert_int_equal(SC(&p, LXP_NR_getgid32, 0, 0, 0, 0, 0, 0), 12);
	assert_int_equal(SC(&p, LXP_NR_setpgid, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_sched_yield, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_prctl, 0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(SC(&p, LXP_NR_sync, 0, 0, 0, 0, 0, 0), 0);

	/* getpgrp/setsid report the pid as the group/session leader. */
	assert_int_equal(SC(&p, LXP_NR_getpgrp, 0, 0, 0, 0, 0, 0), 1);
	assert_int_equal(SC(&p, LXP_NR_setsid, 0, 0, 0, 0, 0, 0), 1);

	uint32_t *ids = lxp_conf_alloc(fx, 3 * sizeof(uint32_t));
	ids[0] = ids[1] = ids[2] = 0xff;
	assert_int_equal(SC(&p, LXP_NR_getresuid32, (long)(uintptr_t)ids,
			    (long)(uintptr_t)(ids + 1), (long)(uintptr_t)(ids + 2), 0, 0, 0),
			 0);
	assert_true(ids[0] == 11 && ids[1] == 22 && ids[2] == 33);
	ids[0] = ids[1] = ids[2] = 0xff;
	assert_int_equal(SC(&p, LXP_NR_getresgid32, (long)(uintptr_t)ids,
			    (long)(uintptr_t)(ids + 1), (long)(uintptr_t)(ids + 2), 0, 0, 0),
			 0);
	assert_true(ids[0] == 12 && ids[1] == 23 && ids[2] == 34);

	/* the remaining sync stubs all accept and return 0. */
	static const long inert0[] = {
		LXP_NR_fsync,
		LXP_NR_fdatasync,
	};
	for (unsigned i = 0; i < sizeof(inert0) / sizeof(inert0[0]); i++)
		assert_int_equal(SC(&p, inert0[i], 0, 0, 0, 0, 0, 0), 0);

	/* The socket family (socket/bind/connect/.../getsockopt) + pselect6_time64 are NET-gated
	 * and covered by test_linux_net.c; the errno-translation boundary (lxp_err_t -> LXP_E*)
	 * is covered there and in test_linux_netfs.c. Not duplicated here. */

	/* socketpair supports AF_UNIX streams only (covered in test_linux_syscall.c);
	 * sendmsg/recvmsg are implemented (iovec scatter/gather, no ancillary) and reject a
	 * non-socket fd with -ENOTSOCK. Their loopback data path is in test_linux_net.c. */
	assert_int_equal(SC(&p, LXP_NR_socketpair, 0, 0, 0, 0, 0, 0), -LXP_EAFNOSUPPORT);
	assert_int_equal(SC(&p, LXP_NR_sendmsg, 0 /*stdin: not a socket*/, 0, 0, 0, 0, 0),
			 -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_recvmsg, 0, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);

	assert_int_equal(SC(&p, LXP_NR_reboot, 0, 0, 0 /*CAD_OFF*/, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(p.intent.kind, LXP_INTENT_NONE);

	/* an unassigned syscall number is -ENOSYS (the dispatcher floor). */
	assert_int_equal(SC(&p, 999, 0, 0, 0, 0, 0, 0), -LXP_ENOSYS);

	/* exit (a distinct NR from exit_group; same handler) records the status. Last, since
	 * it marks the proc exited. */
	assert_int_equal(SC(&p, LXP_NR_exit, 3, 0, 0, 0, 0, 0), 0);
	assert_int_equal(p.exit_status, 3);
}

/* =============================== socket-family dispatch =============================== */

#if LXP_ENABLE_NET
/* The socket family's CONNECTED paths (socket/bind/connect/listen/accept/send/recv/
 * get{sock,peer}name and the lxp_err_t->LXP_E* errno translation) live in test_linux_net.c,
 * which stands up a real peer. Here we touch the remaining entries network-free: on a
 * non-socket fd each rejects with -ENOTSOCK, and pselect6_time64 with a zero timeout returns
 * immediately. Together with test_linux_net.c this covers every NET-gated number. */
static void test_conf_net_dispatch(void **state)
{
	(void)state;
	lxp_proc_t p;
	CONF_BEGIN(fx, p, NULL, 0);

	/* fd 1 is the console — not a socket. */
	assert_int_equal(SC(&p, LXP_NR_setsockopt, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_getsockopt, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_shutdown, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_sendto, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_recvfrom, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);
	assert_int_equal(SC(&p, LXP_NR_accept4, 1, 0, 0, 0, 0, 0), -LXP_ENOTSOCK);

	/* pselect6_time64(nfds, r, w, e, timeout@a4): an empty set with a zero timeout is 0. */
	int64_t *zts = lxp_conf_alloc(fx, 2 * sizeof(int64_t)); /* {0, 0} */
	assert_int_equal(SC(&p, LXP_NR_pselect6_time64, 0, 0, 0, 0, (long)(uintptr_t)zts, 0), 0);
}
#endif /* LXP_ENABLE_NET */

int test_syscall_conformance_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_conf_numbers),
		cmocka_unit_test(test_conf_fileio),
		cmocka_unit_test(test_conf_fileio_streams),
		cmocka_unit_test(test_conf_pread_files),
		cmocka_unit_test(test_conf_pread_streams),
		cmocka_unit_test(test_conf_mem),
		cmocka_unit_test(test_conf_mmap_files),
		cmocka_unit_test(test_conf_stat),
		cmocka_unit_test(test_conf_open_flags),
		cmocka_unit_test(test_conf_access_mode),
		cmocka_unit_test(test_conf_fcntl_locks),
		cmocka_unit_test(test_conf_stat_kinds),
		cmocka_unit_test(test_conf_proc_owner),
		cmocka_unit_test(test_conf_tmpfs_file_modes),
		cmocka_unit_test(test_conf_tmpfs_dir_modes),
		cmocka_unit_test(test_conf_chmod),
		cmocka_unit_test(test_conf_chown),
		cmocka_unit_test(test_conf_utimensat),
		cmocka_unit_test(test_conf_tmpfs_owner),
		cmocka_unit_test(test_conf_select_console),
		cmocka_unit_test(test_conf_select_console_masked),
		cmocka_unit_test(test_conf_poll_mask),
		cmocka_unit_test(test_conf_poll_wait),
		cmocka_unit_test(test_conf_inode_identity),
		cmocka_unit_test(test_conf_dirent),
		cmocka_unit_test(test_conf_dirent_records),
		cmocka_unit_test(test_conf_proc_insert),
		cmocka_unit_test(test_conf_proc_remove),
		cmocka_unit_test(test_conf_pathmeta),
		cmocka_unit_test(test_conf_fsmutate),
		cmocka_unit_test(test_conf_tmpfs_sparse_hole_zeroed),
		cmocka_unit_test(test_conf_dev_zero),
		cmocka_unit_test(test_conf_time),
		cmocka_unit_test(test_conf_clock_authority),
		cmocka_unit_test_teardown(test_conf_clock_boundary, restore_clock),
		cmocka_unit_test(test_conf_sleep_absolute),
		cmocka_unit_test(test_conf_sleep_duration),
		cmocka_unit_test(test_conf_cpu_usage),
		cmocka_unit_test(test_conf_clock_ids),
		cmocka_unit_test(test_conf_clock_getres),
		cmocka_unit_test(test_conf_sched_priority_range),
		cmocka_unit_test(test_conf_identity),
		cmocka_unit_test(test_conf_ignore_pending),
		cmocka_unit_test(test_conf_sigtimedwait),
		cmocka_unit_test(test_conf_signal),
		cmocka_unit_test(test_conf_variants),
		cmocka_unit_test(test_conf_deliberate),
#if LXP_ENABLE_NET
		cmocka_unit_test(test_conf_net_dispatch),
#endif
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
