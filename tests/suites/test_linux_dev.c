/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Linux personality /dev device-layer tests: register a mock character device
 * and drive lxp_syscall() (no hardware SVC, no run loop) to check the
 * FD_DEV routing — open/read/write/ioctl/poll/lseek/close, stat + getdents,
 * fd refcounting across dup, and the deferred (block + coordinator-retry) path.
 */

#include "../framework/lxp_test.h"
#include "../framework/lxp_lowbuf.h"
#include "../framework/lxp_stat_view.h"
#include "lxp_arena.h"
#include "lxp/lxp_block_ops.h"
#include "dev/lxp_dev.h"
#include "lxp/lxp_display_ops.h"
#include "lxp/lxp_port.h" /* LXP_MAP_NC */
#include "lxp_syscall.h"
#include "../../src/dev/lxp_uapi.h" /* struct lxp_dma2d_submit + LXP_DMA2D_* */
#include "../../src/lxp_provider.h"

#include <stdint.h>
#include <string.h>

/* access_ok — non-static in ove_linux_syscall.c so a device ioctl handler can
 * validate its user pointer (the confused-deputy guard). */
int lxp_guest_access_ok(const lxp_proc_t *p, const void *ptr, size_t len, int write);

/* The evdev class registers /dev/input/event0 (LXP_ENABLE_DEV_INPUT); not in the public
 * header (it is called from lxp_dev_autoreg_all on target). Declared here to test its ioctls. */
void lxp_dev_autoreg_input(void);

/* The framebuffer class registers /dev/fb0 over the stub's mock display. The stub records the
 * last coalesced present rectangle so a suite can assert the dirty-region math. */
void lxp_dev_autoreg_fb(void);
extern int g_mock_fb_present_x, g_mock_fb_present_y, g_mock_fb_present_w, g_mock_fb_present_h;
extern int g_mock_fb_present_calls;
extern void *g_mock_fb_buffer;

/* The DMA2D accelerator class registers /dev/dma2d over the stub's mock dma2d_submit,
 * which records the last (already-validated) op so a suite can assert forwarding. */
void lxp_dev_autoreg_dma2d(void);
void lxp_dev_autoreg_block(void);
extern lxp_dma2d_op_t g_mock_dma2d_op;
extern int g_mock_dma2d_calls, g_mock_dma2d_result;
/* Matched by type 'D' + nr 1/2; the handler ignores _IOC_SIZE/dir. */
#define TEST_DMA2D_SUBMIT ((0x44ul << 8) | 1ul)
#define TEST_FBIO_DMA2D_BLIT 0x46f0ul

/* The evdev feeder: pushes one touch (4 events) into the shared input ring. */
void lxp_input_report_touch(int x, int y, int pressed);

/* EVIOCGNAME(len) on ARM: _IOC(_IOC_READ, 'E', 0x06, len) — size in bits 16..29. */
#define EVIOCGNAME_CMD(len) (0x80000000ul | ((unsigned long)(len) << 16) | 0x4506ul)
#define EVIOCGABS_CMD(axis) ((0x45ul << 8) | (LXP_EVIOCGABS_BASE + (axis)))
/* EVIOCGBIT(ev, len): _IOC(_IOC_READ, 'E', 0x20 + ev, len). */
#define EVIOCGBIT_CMD(ev, len) \
	(0x80000000ul | ((unsigned long)(len) << 16) | 0x4500ul | (LXP_EVIOCGBIT_BASE + (ev)))

/* ---- a mock character device ----------------------------------------------- */
#define MOCK_IOC_GET 0x1001ul /* read g_mock_val into *arg */
#define MOCK_IOC_SET 0x1002ul /* write *arg into g_mock_val */

static uint8_t g_mock_rbuf[64]; /* bytes a read() returns */
static size_t g_mock_rlen;
static uint8_t g_mock_wbuf[64]; /* bytes the last write() captured */
static size_t g_mock_wlen;
static int g_mock_block;    /* while set, read() returns -EAGAIN (would block) */
static int g_mock_released; /* count of ops->release calls */
static int g_mock_opened;   /* count of ops->open calls */
static uint32_t g_mock_val; /* the MOCK_IOC_GET/SET register */

static long mock_open(struct lxp_dev *d, struct lxp_dev_open *o, int flags)
{
	(void)d;
	(void)o;
	(void)flags;
	g_mock_opened++;
	return 0;
}

static long mock_release(struct lxp_dev *d, struct lxp_dev_open *o)
{
	(void)d;
	(void)o;
	g_mock_released++;
	return 0;
}

static long mock_read(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, void *buf,
		      size_t len)
{
	(void)d;
	(void)o;
	(void)p;
	if (g_mock_block)
		return -LXP_EAGAIN; /* would block → the core parks the caller */
	size_t n = g_mock_rlen < len ? g_mock_rlen : len;
	memcpy(buf, g_mock_rbuf, n);
	return (long)n;
}

static long mock_write(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, const void *buf,
		       size_t len)
{
	(void)d;
	(void)o;
	(void)p;
	size_t n = len < sizeof(g_mock_wbuf) ? len : sizeof(g_mock_wbuf);
	memcpy(g_mock_wbuf, buf, n);
	g_mock_wlen = n;
	return (long)len;
}

static long mock_ioctl(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, unsigned long cmd,
		       unsigned long arg)
{
	(void)d;
	(void)o;
	if (cmd == MOCK_IOC_GET) {
		if (!lxp_guest_access_ok(p, (void *)arg, sizeof(uint32_t), 1)) /* kernel writes *arg */
			return -LXP_EFAULT;
		*(uint32_t *)arg = g_mock_val;
		return 0;
	}
	if (cmd == MOCK_IOC_SET) {
		if (!lxp_guest_access_ok(p, (const void *)arg, sizeof(uint32_t), 0)) /* kernel reads *arg */
			return -LXP_EFAULT;
		g_mock_val = *(const uint32_t *)arg;
		return 0;
	}
	return -LXP_ENOTTY; /* unknown command */
}

static unsigned mock_poll(struct lxp_dev *d, struct lxp_dev_open *o)
{
	(void)d;
	(void)o;
	return LXP_POLLIN | LXP_POLLOUT;
}

/* mmap(2): hand back a fixed "device buffer" + a cache-attr hint, rejecting a
 * request past the device extent — the shape the /dev/fb0 driver's op has. */
static uint8_t g_mock_fb[256];
static long mock_mmap(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, size_t len,
		      uint32_t pgoff, uintptr_t *phys, unsigned *attrs)
{
	(void)o;
	(void)p;
	if (pgoff != 0 || len > d->size)
		return -LXP_EINVAL;
	*phys = (uintptr_t)g_mock_fb;
	*attrs = LXP_MAP_NC;
	return 0;
}

static const struct lxp_dev_ops mock_ops = {
	.open = mock_open,
	.release = mock_release,
	.read = mock_read,
	.write = mock_write,
	.ioctl = mock_ioctl,
	.poll = mock_poll,
	.mmap = mock_mmap,
};

static const struct lxp_dev mock_dev = {
	.path = "/dev/mock",
	.ops = &mock_ops,
	.major = 42,
	.minor = 7,
	.size = 256, /* a seekable extent (like a framebuffer smem_len) */
};

static uint8_t g_pool[8192] __attribute__((aligned(16)));

/* A rootfs with just a /dev directory so getdents has a directory fd to list. */
static const lxp_file_t g_fs[] = {
	{.path = "/dev", .data = NULL, .size = 0, .mode = LXP_S_IFDIR | 0755u},
};

static void setup(lxp_proc_t *p, lxp_arena_t *arena)
{
	assert_int_equal(lxp_arena_init(arena, g_pool, sizeof(g_pool)), LXP_OK);
	assert_int_equal(lxp_proc_init(p, arena, 4096), 0);
	/* All-permitting access_ok range except NULL (region_lo = 1), matching the
	 * syscall-suite harness; a NULL ioctl arg still fails lxp_guest_access_ok → -EFAULT. */
	p->mm->region_lo = 1;
	p->mm->region_hi = UINTPTR_MAX;
	p->mm->pool_lo = p->mm->pool_hi = 0;
	lxp_proc_set_rootfs(p, g_fs, 1);
	g_mock_rlen = g_mock_wlen = 0;
	g_mock_block = g_mock_released = g_mock_opened = 0;
	g_mock_val = 0;
	assert_int_equal(lxp_dev_register(&mock_dev), 0); /* idempotent across tests */
}

static long dev_open(lxp_proc_t *p, int flags)
{
	return lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/mock", flags, 0,
			   0, 0);
}

/* ---- tests ----------------------------------------------------------------- */
static void test_dev_open_close(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3); /* a fresh fd past the std streams */
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_DEV);
	assert_int_equal(g_mock_opened, 1);

	/* Opening a non-registered /dev path falls through to ENOENT. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/nope",
				     LXP_O_RDWR, 0, 0, 0),
			 -LXP_ENOENT);

	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_mock_released, 1);
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_FREE);
}

static void test_dev_read_write(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);

	/* write routes to the driver, which captures the bytes. */
	long w = lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)"abcd", 4, 0, 0, 0);
	assert_int_equal(w, 4);
	assert_int_equal((int)g_mock_wlen, 4);
	assert_memory_equal(g_mock_wbuf, "abcd", 4);

	/* read returns the driver's canned bytes. */
	memcpy(g_mock_rbuf, "XY", 2);
	g_mock_rlen = 2;
	char rb[8] = {0};
	long r = lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)rb, sizeof(rb), 0, 0, 0);
	assert_int_equal(r, 2);
	assert_memory_equal(rb, "XY", 2);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void test_dev_ioctl(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);

	/* SET then GET round-trips the register through the driver. */
	uint32_t v = 0xdeadbeef;
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_ioctl, fd, MOCK_IOC_SET, (long)(uintptr_t)&v, 0, 0, 0), 0);
	uint32_t out = 0;
	assert_int_equal(
		lxp_syscall(&p, LXP_NR_ioctl, fd, MOCK_IOC_GET, (long)(uintptr_t)&out, 0, 0, 0), 0);
	assert_int_equal(out, 0xdeadbeef);

	/* An unknown command → -ENOTTY (not the console gate's blanket reject). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, 0x9999, 0, 0, 0, 0), -LXP_ENOTTY);

	/* A bad user pointer (NULL) is rejected by the handler's lxp_guest_access_ok → -EFAULT. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, MOCK_IOC_GET, 0, 0, 0, 0), -LXP_EFAULT);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* EVIOCGNAME must honor the buffer length encoded in the ioctl command (_IOC_SIZE), copying
 * at most that many bytes — like the real kernel's min(len, strlen+1). Before the fix it
 * always copied the full 14-byte name, scribbling past a smaller caller buffer. */
static void test_dev_input_eviocgname_size(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_input(); /* registers /dev/input/event0 (idempotent) */

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/input/event0",
			      LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);

	/* EVIOCGNAME(8): an 8-byte buffer — the handler must not write past byte 8. */
	char nm[16];
	memset(nm, 0x7f, sizeof(nm));
	long r = lxp_syscall(&p, LXP_NR_ioctl, fd, (long)EVIOCGNAME_CMD(8), (long)(uintptr_t)nm, 0,
			     0, 0);
	assert_true(r >= 0 && r <= 8);
	assert_int_equal((uint8_t)nm[8],
			 0x7f); /* untouched (pre-fix: 14 bytes copied -> clobbered) */

	/* EVIOCGNAME(64): a large buffer receives the full NUL-terminated name. */
	memset(nm, 0x7f, sizeof(nm));
	r = lxp_syscall(&p, LXP_NR_ioctl, fd, (long)EVIOCGNAME_CMD(64), (long)(uintptr_t)nm, 0, 0,
			0);
	assert_true(r > 0);
	assert_string_equal(nm, "lxp-touch");

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* EVIOCGBIT reports a single-touch panel: SYN/KEY/ABS events, BTN_TOUCH, ABS_X and ABS_Y.
 * Qt's evdevtouch reads these to pick its single-touch mode and the axes it scales.
 * Each bitmap has the kernel's 32-bit length and fills at most the caller's buffer. */
static long eviocgbit(lxp_proc_t *p, long fd, unsigned ev, size_t len, uint8_t bits[128])
{
	memset(bits, 0x7f, 128);
	return lxp_syscall(p, LXP_NR_ioctl, fd, (long)EVIOCGBIT_CMD(ev, len), (long)(uintptr_t)bits,
			   0, 0, 0);
}

static void test_dev_input_eviocgbit(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_input();

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t) "/dev/input/event0", LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	uint8_t bits[128], want[96] = {0};

	assert_int_equal(eviocgbit(&p, fd, 0, sizeof(bits), bits), 4);
	want[0] = 0x0b; /* EV_SYN, EV_KEY, EV_ABS */
	assert_memory_equal(bits, want, 4);
	assert_int_equal(bits[4], 0x7f);

	assert_int_equal(eviocgbit(&p, fd, LXP_EV_KEY, sizeof(bits), bits), 96);
	memset(want, 0, sizeof(want));
	want[LXP_BTN_TOUCH / 8] = 1u << (LXP_BTN_TOUCH % 8); /* byte 41: 0x04 */
	assert_memory_equal(bits, want, 96);
	assert_int_equal(bits[96], 0x7f);

	/* ABS_X and ABS_Y only: no ABS_MT_POSITION_X, or Qt picks multi-touch mode. */
	assert_int_equal(eviocgbit(&p, fd, LXP_EV_ABS, 12, bits), 8);
	memset(want, 0, sizeof(want));
	want[0] = 0x03;
	assert_memory_equal(bits, want, 8);
	assert_int_equal(bits[8], 0x7f);

	assert_int_equal(eviocgbit(&p, fd, LXP_EV_ABS, 2, bits), 2);
	assert_int_equal(bits[0], 0x03);
	assert_int_equal(bits[1], 0);
	assert_int_equal(bits[2], 0x7f); /* the caller's 2-byte buffer is not overrun */

	assert_int_equal(eviocgbit(&p, fd, 0x02 /* EV_REL */, sizeof(bits), bits), 4);
	memset(want, 0, sizeof(want));
	assert_memory_equal(bits, want, 4);
	assert_int_equal(bits[4], 0x7f);

	assert_int_equal(eviocgbit(&p, fd, 0x15 /* EV_FF */, sizeof(bits), bits), 16);
	assert_memory_equal(bits, want, 16);
	assert_int_equal(bits[16], 0x7f);

	assert_int_equal(eviocgbit(&p, fd, 0x14 /* EV_REP */, sizeof(bits), bits), -LXP_EINVAL);
	assert_int_equal(bits[0], 0x7f);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void input_extent(lxp_proc_t *p, int *max_x, int *max_y)
{
	long fd = lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t)"/dev/input/event0", LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3);
	struct lxp_input_absinfo info;
	assert_int_equal(lxp_syscall(p, LXP_NR_ioctl, fd, EVIOCGABS_CMD(LXP_ABS_X),
				     (long)(uintptr_t)&info, 0, 0, 0),
			 0);
	*max_x = info.maximum;
	assert_int_equal(lxp_syscall(p, LXP_NR_ioctl, fd, EVIOCGABS_CMD(LXP_ABS_Y),
				     (long)(uintptr_t)&info, 0, 0, 0),
			 0);
	*max_y = info.maximum;
	lxp_syscall(p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* Touch reports in framebuffer pixels: the extent is the run's framebuffer size, and
 * 480x272 for a run without one. */
static void test_dev_input_extent_follows_the_framebuffer(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	int max_x = 0, max_y = 0;
	lxp_dev_autoreg_fb(); /* the stub's 64x64 panel */
	lxp_dev_autoreg_input();
	input_extent(&p, &max_x, &max_y);
	assert_int_equal(max_x, 63);
	assert_int_equal(max_y, 63);

	const lxp_display_ops_t *saved = g_lxp_display_ops;
	const lxp_display_ops_t no_panel = {0};
	lxp_providers_publish(g_lxp_net_ops, &no_panel, g_lxp_fs_ops, g_lxp_block_ops);
	lxp_dev_autoreg_fb();
	lxp_dev_autoreg_input();
	input_extent(&p, &max_x, &max_y);
	assert_int_equal(max_x, 479);
	assert_int_equal(max_y, 271);

	lxp_providers_publish(g_lxp_net_ops, saved, g_lxp_fs_ops, g_lxp_block_ops);
	lxp_dev_autoreg_fb();
}

/* When the reader falls more than a ring behind, the dropped events must be flagged with a
 * SYN_DROPPED record so an evdev client discards its stale state and resyncs. Before the fix
 * the overrun set an internal flag that was never read — events vanished silently. */
static void test_dev_input_syn_dropped_on_overrun(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_input();

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/input/event0",
			      LXP_O_RDONLY, 0, 0, 0);
	assert_true(fd >= 3); /* opens at the live head, so only the pushes below count */

	/* Overflow the 64-slot ring behind this reader: 17 touches = 68 events > 64. */
	for (int i = 0; i < 17; i++)
		lxp_input_report_touch(i, i, 1);

	uint8_t evs[128];
	memset(evs, 0xee, sizeof(evs));
	long r = lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)evs, sizeof(evs), 0, 0, 0);
	assert_true(r >= 16); /* at least one 16-byte input_event */
	/* input_event layout: sec[0..4] usec[4..8] type[8..10] code[10..12] value[12..16].
	 * The first record must be SYN_DROPPED: type = EV_SYN(0), code = SYN_DROPPED(3). */
	assert_int_equal(evs[8], 0);
	assert_int_equal(evs[9], 0);
	assert_int_equal(evs[10], 3);
	assert_int_equal(evs[11], 0);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* Guest test tools may inject a canonical touch report by writing the normal
 * ARM32 input_event layout to event0.  The report is validated as a whole, then
 * re-timestamped and queued exactly like a physical FT5336 report. */
static void test_dev_input_write_injects_touch(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_input();

	long rfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
			       (long)(uintptr_t)"/dev/input/event0", LXP_O_RDONLY | LXP_O_NONBLOCK,
			       0, 0, 0);
	long wfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
			       (long)(uintptr_t)"/dev/input/event0", LXP_O_WRONLY, 0, 0, 0);
	assert_true(rfd >= 3);
	assert_true(wfd >= 3);

	struct lxp_input_event report[4];
	memset(report, 0, sizeof(report));
	report[0].type = LXP_EV_ABS;
	report[0].code = LXP_ABS_X;
	report[0].value = 23; /* inside the stub's 64x64 panel */
	report[1].type = LXP_EV_ABS;
	report[1].code = LXP_ABS_Y;
	report[1].value = 45;
	report[2].type = LXP_EV_KEY;
	report[2].code = LXP_BTN_TOUCH;
	report[2].value = 1;
	report[3].type = LXP_EV_SYN;
	report[3].code = LXP_SYN_REPORT;

	assert_int_equal(lxp_syscall(&p, LXP_NR_write, wfd, (long)(uintptr_t)report, sizeof(report),
				     0, 0, 0),
			 sizeof(report));

	struct lxp_input_event out[4];
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, rfd, (long)(uintptr_t)out, sizeof(out), 0, 0,
				     0),
			 sizeof(out));
	assert_int_equal(out[0].type, LXP_EV_ABS);
	assert_int_equal(out[0].code, LXP_ABS_X);
	assert_int_equal(out[0].value, 23);
	assert_int_equal(out[1].type, LXP_EV_ABS);
	assert_int_equal(out[1].code, LXP_ABS_Y);
	assert_int_equal(out[1].value, 45);
	assert_int_equal(out[2].type, LXP_EV_KEY);
	assert_int_equal(out[2].code, LXP_BTN_TOUCH);
	assert_int_equal(out[2].value, 1);
	assert_int_equal(out[3].type, LXP_EV_SYN);
	assert_int_equal(out[3].code, LXP_SYN_REPORT);

	/* A partial report is rejected without appending anything to the ring. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, wfd, (long)(uintptr_t)report,
				     sizeof(report) - sizeof(report[0]), 0, 0, 0),
			 -LXP_EINVAL);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, rfd, (long)(uintptr_t)out, sizeof(out), 0, 0,
				     0),
			 -LXP_EAGAIN);

	lxp_syscall(&p, LXP_NR_close, rfd, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, wfd, 0, 0, 0, 0, 0);
}

/* A device fd must honor its open access mode: writing an O_RDONLY fd (or reading an O_WRONLY
 * one) is -EBADF, like Linux. Before the fix any device fd was both readable and writable
 * regardless of how it was opened (e.g. write to an O_RDONLY /dev/fb0 scribbled the panel). */
static void test_dev_accmode_enforced(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	char b[4] = {0};
	g_mock_rbuf[0] = 'x';
	g_mock_rlen = 1;

	/* O_RDONLY: read ok, write -> EBADF. */
	long rfd = dev_open(&p, LXP_O_RDONLY);
	assert_true(rfd >= 3);
	assert_true(lxp_syscall(&p, LXP_NR_read, rfd, (long)(uintptr_t)b, 1, 0, 0, 0) >= 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, rfd, (long)(uintptr_t)"z", 1, 0, 0, 0),
			 -LXP_EBADF);

	/* O_WRONLY: write ok, read -> EBADF. */
	long wfd = dev_open(&p, LXP_O_WRONLY);
	assert_true(wfd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, wfd, (long)(uintptr_t)"z", 1, 0, 0, 0), 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, wfd, (long)(uintptr_t)b, 1, 0, 0, 0),
			 -LXP_EBADF);

	/* O_RDWR: both directions allowed. */
	long rwfd = dev_open(&p, LXP_O_RDWR);
	assert_true(rwfd >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, rwfd, (long)(uintptr_t)"z", 1, 0, 0, 0), 1);
	assert_true(lxp_syscall(&p, LXP_NR_read, rwfd, (long)(uintptr_t)b, 1, 0, 0, 0) >= 0);

	lxp_syscall(&p, LXP_NR_close, rfd, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, wfd, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, rwfd, 0, 0, 0, 0, 0);
}

/* fb_write's present must cover every row the write touched. A write that starts mid-row and
 * crosses a row boundary spans two rows; before the fix the height was ceil(n/stride), which
 * dropped the second row (a stale scanline on a port that uploads only the dirty rect). */
static void test_dev_fb_present_spans_crossed_rows(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_fb(); /* /dev/fb0 over the stub's 64x64 RGB565 mock (stride 128) */

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/fb0",
			      LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);

	static uint8_t px[64];
	memset(px, 0xa5, sizeof(px));
	g_mock_fb_present_calls = 0;
	/* pwrite64(fd, buf, count=50, [pad a3], off_lo=100, off_hi=0): bytes [100,150) with
	 * stride 128 touch row 0 ([0,128)) and row 1 ([128,256)). */
	long w = lxp_syscall(&p, LXP_NR_pwrite64, fd, (long)(uintptr_t)px, 50, 0, 100, 0);
	assert_int_equal(w, 50);
	assert_int_equal(g_mock_fb_present_calls, 0); /* coalesced until the display tick */
	/* The first tick schedules the present; a tick at that time runs it. */
	lxp_dev_tick(lxp_dev_tick(33000));
	assert_int_equal(g_mock_fb_present_calls, 1);
	assert_int_equal(g_mock_fb_present_y, 0); /* first touched row */
	assert_int_equal(g_mock_fb_present_h, 2); /* rows 0 and 1 (pre-fix: only 1) */

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

/* A redraw is presented once, 16 ms after its first write, and the tick asks the
 * coordinator to wake for it. A program drawing every 31 ms gets every frame shown. */
static void test_dev_fb_presents_each_redraw_once(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_fb();
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/dev/fb0",
			      LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	static uint8_t row[128];
	g_mock_fb_present_calls = 0;
	assert_true(lxp_dev_tick(1000) == UINT64_MAX); /* nothing drawn: no wake */

	for (uint64_t t = 1000; t < 1000 + 4 * 31000; t += 31000) {
		int presented = g_mock_fb_present_calls;
		for (long y = 0; y < 4; y++) { /* a burst of row writes */
			assert_int_equal(lxp_syscall(&p, LXP_NR_pwrite64, fd, (long)(uintptr_t)row,
						     sizeof(row), 0, y * 128, 0),
					 (long)sizeof(row));
			assert_true(lxp_dev_tick(t + (uint64_t)y * 100) == t + 16000);
		}
		assert_true(lxp_dev_tick(t + 15999) == t + 16000);
		assert_int_equal(g_mock_fb_present_calls, presented);
		assert_true(lxp_dev_tick(t + 16000) == UINT64_MAX);
		assert_int_equal(g_mock_fb_present_calls, presented + 1);
		assert_int_equal(g_mock_fb_present_h, 4);
	}
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

#if LXP_ENABLE_TOUCH
static int g_touch_pressed;
static int touch_init(void)
{
	return 0;
}
static int touch_read(int *x, int *y, int *pressed)
{
	*x = 10;
	*y = 20;
	*pressed = g_touch_pressed;
	return 0;
}
static void touch_deinit(void)
{
}

static const lxp_display_ops_t *g_saved_display;

static int touch_teardown(void **state)
{
	(void)state;
	lxp_dev_run_end();
	lxp_providers_publish(g_lxp_net_ops, g_saved_display, g_lxp_fs_ops, g_lxp_block_ops);
	lxp_dev_run_begin();
	return 0;
}

/* A held touch is sampled every 16 ms even when nothing else wakes the
 * coordinator; a released panel asks for no wakeups. */
static void test_dev_touch_held_is_sampled_on_time(void **state)
{
	(void)state;
	static const lxp_touch_ops_t touch = {touch_init, touch_read, touch_deinit};
	static lxp_display_ops_t with_touch = {.touch = &touch};
	g_saved_display = g_lxp_display_ops;
	with_touch.fb = g_saved_display->fb;
	lxp_providers_publish(g_lxp_net_ops, &with_touch, g_lxp_fs_ops, g_lxp_block_ops);
	lxp_dev_run_begin();
	lxp_dev_autoreg_fb();
	lxp_dev_autoreg_input();

	g_touch_pressed = 0;
	assert_true(lxp_dev_tick(100000) == UINT64_MAX);
	g_touch_pressed = 1;
	assert_true(lxp_dev_tick(200000) == 216000);
	assert_true(lxp_dev_tick(210000) == 216000);
	g_touch_pressed = 0;
	assert_true(lxp_dev_tick(216000) == UINT64_MAX); /* the release is the last sample */
}
#endif

/* The DMA2D fb-blit ioctl offloads a rectangular framebuffer update: the coordinator
 * validates the guest source rect + fb bounds, then issues one M2M DMA2D copy to the
 * fb it owns (replacing the per-scanline pwrite storm) and refreshes the panel. */
static void test_dev_fb_dma2d_blit(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	lxp_dev_autoreg_fb(); /* 64x64 RGB565 mock fb, stride 128 */
	lxp_dev_autoreg_dma2d();
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/fb0",
			      LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);

	static uint16_t src[16 * 8]; /* w=16 h=8, tight source stride 32 bytes */
	for (int i = 0; i < 16 * 8; i++)
		src[i] = (uint16_t)i;
	struct lxp_fb_blit b;
	b.src = (uint32_t)(uintptr_t)src;
	b.src_stride = 16 * 2;
	b.x = 4;
	b.y = 6;
	b.w = 16;
	b.h = 8;
	long a = (long)(uintptr_t)&b;

	g_mock_dma2d_calls = 0;
	g_mock_fb_present_calls = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, a, 0, 0, 0), 0);
	assert_int_equal(g_mock_dma2d_calls, 1);
	assert_int_equal(g_mock_dma2d_op.mode, LXP_DMA2D_M2M);
	assert_int_equal(g_mock_dma2d_op.w, 16);
	assert_int_equal(g_mock_dma2d_op.h, 8);
	assert_int_equal((uint32_t)g_mock_dma2d_op.fg_addr, (uint32_t)(uintptr_t)src);
	assert_int_equal(g_mock_dma2d_op.fg_offset, 0);	       /* 32/2 - 16 */
	assert_int_equal(g_mock_dma2d_op.out_offset, 64 - 16); /* fb stride 128/2 - 16 */
	assert_int_equal(g_mock_fb_present_calls, 0);
	lxp_dev_tick(lxp_dev_tick(33000));
	assert_int_equal(g_mock_fb_present_calls, 1);
	assert_int_equal(g_mock_fb_present_w, 16);

	/* Rejections — none reach DMA2D. */
	g_mock_dma2d_calls = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, 0, 0, 0, 0),
			 -LXP_EFAULT); /* NULL descriptor */
	b.x = 60;		       /* x+w = 76 > fb width 64 */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	b.x = 4;
	b.w = 0; /* empty rect */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	b.w = 16;
	b.src = 0; /* NULL source → EFAULT (region_lo rejects addr 0) */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, a, 0, 0, 0),
			 -LXP_EFAULT);
	/* Include address zero so only the span length disqualifies this 4 GiB source. */
	p.mm->region_lo = 0;
	b.h = 2;
	b.src_stride = UINT32_MAX - 31; /* one stride plus 32 pixel bytes equals 2^32 */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT, a, 0, 0, 0),
			 -LXP_EFAULT);
	p.mm->region_lo = 1;
	assert_int_equal(g_mock_dma2d_calls, 0);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void test_dev_fb_blit_fallback(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	uint8_t expected[64 * 128];
	lxp_lowbuf_t low = lxp_lowbuf_map(sizeof(expected) + 16);
	if (!low.base)
		skip();
	if ((uint64_t)(uintptr_t)low.base + low.cap - 1 > UINT32_MAX) {
		munmap(low.base, low.cap + sysconf(_SC_PAGESIZE));
		skip();
	}
	uint8_t *fb = low.base;
	uint8_t *src = fb + sizeof(expected) + 1;
	for (int i = 0; i < 10; i++)
		src[i] = (uint8_t)(i + 1);

	lxp_dev_autoreg_fb();
	long rw = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)"/dev/fb0", LXP_O_RDWR,
			      0, 0, 0);
	long ro = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)"/dev/fb0", LXP_O_RDONLY,
			      0, 0, 0);
	long mode3 = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)"/dev/fb0", 3, 0, 0, 0);
	assert_true(rw >= 3 && ro >= 3 && mode3 >= 3);
	const lxp_display_ops_t *display = g_lxp_display_ops;
	const lxp_display_ops_t no_dma = {.fb = display->fb};
	void *saved_fb = g_mock_fb_buffer;
	const uint32_t addr = (uint32_t)(uintptr_t)src;
	const uint32_t dst = (uint32_t)(uintptr_t)fb + 2 * 128 + 4;
	const struct {
		const lxp_display_ops_t *display;
		int submit_result, calls;
		long fd;
		uint32_t src, x, w;
		long result;
	} cases[] = {
		{display, LXP_ERR_NOT_SUPPORTED, 1, rw, addr, 2, 2, 0},
		{&no_dma, 0, 0, rw, addr, 2, 2, 0},
		{display, LXP_ERR_TIMEOUT, 1, rw, addr, 2, 2, -LXP_EIO},
		{display, 0, 0, rw, addr, 0xfffffff0, 32, -LXP_EINVAL},
		{display, 0, 0, rw, UINT32_MAX - 5, 2, 2, -LXP_EFAULT},
		{display, 0, 0, rw, dst - 2, 2, 2, -LXP_EINVAL},
		{display, 0, 0, ro, addr, 2, 2, -LXP_EBADF},
		{display, 0, 0, mode3, addr, 2, 2, -LXP_EBADF},
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		struct lxp_fb_blit b = {.src = cases[i].src, .src_stride = cases[i].w * 2 + 2,
					.x = cases[i].x, .y = 2, .w = cases[i].w, .h = 2};
		memset(fb, 0xa5, sizeof(expected));
		memset(expected, 0xa5, sizeof(expected));
		if (cases[i].result == 0) {
			memcpy(expected + 2 * 128 + 4, src, 4);
			memcpy(expected + 3 * 128 + 4, src + 6, 4);
		}
		g_mock_dma2d_calls = g_mock_fb_present_calls = 0;
		g_mock_dma2d_result = cases[i].submit_result;
		g_mock_fb_buffer = fb;
		lxp_providers_publish(g_lxp_net_ops, cases[i].display, g_lxp_fs_ops,
				      g_lxp_block_ops);
		lxp_dev_autoreg_fb();
		long rc = lxp_syscall(&p, LXP_NR_ioctl, cases[i].fd, TEST_FBIO_DMA2D_BLIT,
				      (long)&b, 0, 0, 0);
		int before_tick = g_mock_fb_present_calls;
		lxp_dev_tick(lxp_dev_tick(33000));
		lxp_providers_publish(g_lxp_net_ops, display, g_lxp_fs_ops, g_lxp_block_ops);
		g_mock_fb_buffer = saved_fb;
		g_mock_dma2d_result = 0;

		assert_int_equal(rc, cases[i].result);
		assert_int_equal(g_mock_dma2d_calls, cases[i].calls);
		assert_memory_equal(fb, expected, sizeof(expected));
		assert_int_equal(before_tick, 0);
		assert_int_equal(g_mock_fb_present_calls, rc == 0);
		if (rc == 0) {
			assert_int_equal(g_mock_fb_present_x, b.x);
			assert_int_equal(g_mock_fb_present_y, b.y);
			assert_int_equal(g_mock_fb_present_w, b.w);
			assert_int_equal(g_mock_fb_present_h, b.h);
		}
	}
	lxp_syscall(&p, LXP_NR_close, rw, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, ro, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, mode3, 0, 0, 0, 0, 0);
	munmap(low.base, low.cap + sysconf(_SC_PAGESIZE));
}

/* pwrite, pread and the CPU blit copy exact bytes for every destination/source alignment
 * and short length, and touch nothing outside the copied span. */
static void test_dev_fb_copy_alignments(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	enum { FB = 64 * 128 };
	static uint8_t expected[FB];
	lxp_lowbuf_t low = lxp_lowbuf_map(FB + 64);
	if (!low.base)
		skip();
	if ((uint64_t)(uintptr_t)low.base + low.cap - 1 > UINT32_MAX) {
		munmap(low.base, low.cap + sysconf(_SC_PAGESIZE));
		skip();
	}
	uint8_t *fb = low.base, *src = fb + FB, *back = src + 40;
	for (int i = 0; i < 40; i++)
		src[i] = (uint8_t)(i + 1);
	void *saved_fb = g_mock_fb_buffer;
	g_mock_fb_buffer = fb;
	lxp_dev_autoreg_fb();
	long fd =
		lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)"/dev/fb0", LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	for (unsigned d = 0; d < 4; d += 2)
		for (unsigned s = 0; s < 4; s++)
			for (unsigned n = 0; n <= 10; n += 2) {
				const uint8_t *from = src + s;
				memset(fb, 0xa5, FB);
				memset(expected, 0xa5, FB);
				memcpy(expected + 256 + d, from, n);
				assert_int_equal(lxp_syscall(&p, LXP_NR_pwrite64, fd, (long)from, n,
							     0, 256 + d, 0),
						 n);
				assert_memory_equal(fb, expected, FB);

				memset(back, 0x5a, 16);
				assert_int_equal(lxp_syscall(&p, LXP_NR_pread64, fd,
							     (long)(back + s), n, 0, 256 + d, 0),
						 n);
				memset(expected, 0x5a, 16);
				memcpy(expected + s, from, n);
				assert_memory_equal(back, expected, 16);
				if (n == 0)
					continue; /* a zero-width blit is rejected */

				/* x = 3 puts the row at 2 mod 4; the 22-byte source stride flips
				 * the second row's source alignment by 2. */
				uint32_t x = 2 + d / 2;
				struct lxp_fb_blit b = {.src = (uint32_t)(uintptr_t)from,
							.src_stride = 22,
							.x = x,
							.y = 2,
							.w = n / 2,
							.h = 2};
				memset(fb, 0xa5, FB);
				memset(expected, 0xa5, FB);
				memcpy(expected + 2 * 128 + 2 * x, from, n);
				memcpy(expected + 3 * 128 + 2 * x, from + 22, n);
				g_mock_dma2d_result = LXP_ERR_NOT_SUPPORTED; /* the CPU copy */
				long rc = lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_FBIO_DMA2D_BLIT,
						      (long)&b, 0, 0, 0);
				g_mock_dma2d_result = 0;
				assert_int_equal(rc, 0);
				assert_memory_equal(fb, expected, FB);
			}
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	g_mock_fb_buffer = saved_fb;
	munmap(low.base, low.cap + sysconf(_SC_PAGESIZE));
}

/* mmap(2) of a device buffer: sys_mmap2 routes a /dev fd with an .mmap op to it, which
 * PARKS on DEVW_MMAP — the run-loop coordinator (not present in this unit test) would then
 * install the MPU region + resume with r0 = the mapped address. Assert the deferral state the
 * coordinator consumes (typed device wait payload), and that a request past the device
 * extent is rejected by the driver op without parking. */
static void test_dev_mmap(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);
	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);

	/* MAP_SHARED (0x1), NOT MAP_ANONYMOUS, PROT_READ|WRITE (0x3) — the fbdev shape. */
	long r = lxp_syscall(&p, LXP_NR_mmap2, 0, 256, 0x3, 0x1, fd, 0);
	assert_int_equal(r, 0); /* parked, not an immediate return */
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(p.wait.op, LXP_DEVW_MMAP);
	assert_int_equal(p.wait.data.io.buffer, (uintptr_t)g_mock_fb);
	assert_int_equal(p.wait.data.io.length, 256);
	assert_int_equal(p.wait.data.io.command, LXP_MAP_NC);

	/* A length past the device extent is rejected by the driver op — no park. */
	(void)lxp_wait_cancel(&p);
	long r2 = lxp_syscall(&p, LXP_NR_mmap2, 0, 512, 0x3, 0x1, fd, 0);
	assert_int_equal(r2, -LXP_EINVAL);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void test_dev_stat_lseek_poll(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);

	/* fstat: a character device with the driver's (major,minor) in st_rdev. */
	struct {
		uint64_t st_dev;
		uint8_t pad0[4];
		uint32_t __ino;
		uint32_t st_mode;
		uint32_t st_nlink;
		uint32_t st_uid, st_gid;
		uint64_t st_rdev;
		uint8_t rest[80];
	} st;
	memset(&st, 0, sizeof(st));
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)&st, 0, 0, 0, 0), 0);
	assert_int_equal(st.st_mode & LXP_S_IFMT, LXP_S_IFCHR);
	assert_int_equal((int)st.st_rdev, (42 << 8) | 7);

	/* stat-by-path recognises the device node too. */
	memset(&st, 0, sizeof(st));
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, (long)(uintptr_t)"/dev/mock",
				     (long)(uintptr_t)&st, 0, 0, 0, 0),
			 0);
	assert_int_equal(st.st_mode & LXP_S_IFMT, LXP_S_IFCHR);

	/* lseek within the device's fixed extent (size 256). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 10, LXP_SEEK_SET, 0, 0, 0), 10);
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), 256);
	assert_int_equal(lxp_syscall(&p, LXP_NR_lseek, fd, 300, LXP_SEEK_SET, 0, 0, 0),
			 -LXP_EINVAL); /* past the extent */

	/* poll reports the driver's readiness bits. */
	lxp_pollfd pfd = {.fd = (int)fd, .events = LXP_POLLIN | LXP_POLLOUT};
	long pr = lxp_syscall(&p, LXP_NR_poll, (long)(uintptr_t)&pfd, 1, 0, 0, 0, 0);
	assert_int_equal(pr, 1);
	assert_int_equal(pfd.revents & (LXP_POLLIN | LXP_POLLOUT), LXP_POLLIN | LXP_POLLOUT);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
}

static void test_dev_deferred_block(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);

	/* A blocking read parks the proc in a typed device wait. */
	g_mock_block = 1;
	char rb[8] = {0};
	long r = lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)rb, sizeof(rb), 0, 0, 0);
	assert_int_equal(r, 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);

	/* Still blocked → the coordinator's retry reports -EAGAIN (stay parked). */
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);

	/* Data arrives → the retry completes with the bytes (the run loop then resumes). */
	memcpy(g_mock_rbuf, "ok", 2);
	g_mock_rlen = 2;
	g_mock_block = 0;
	assert_int_equal(lxp_dev_retry(&p), 2);
	assert_memory_equal(rb, "ok", 2);

	/* O_NONBLOCK does NOT park — it returns -EAGAIN straight to the program. */
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	long fd2 = dev_open(&p, LXP_O_RDWR | LXP_O_NONBLOCK);
	assert_true(fd2 >= 3);
	g_mock_block = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd2, (long)(uintptr_t)rb, sizeof(rb), 0, 0,
				     0),
			 -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	/* F_SETFL(O_NONBLOCK) makes the blocking fd non-blocking and leaves it writable. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, LXP_F_SETFL, LXP_O_NONBLOCK, 0, 0, 0),
			 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)rb, sizeof(rb), 0, 0, 0),
			 -LXP_EAGAIN);
	assert_int_equal(lxp_syscall(&p, LXP_NR_write, fd, (long)(uintptr_t)"w", 1, 0, 0, 0), 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDWR | LXP_O_NONBLOCK);

	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);
	lxp_syscall(&p, LXP_NR_close, fd2, 0, 0, 0, 0, 0);
}

static void test_dev_dup_refcount(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	long fd = dev_open(&p, LXP_O_RDWR);
	assert_true(fd >= 3);
	long fd2 = lxp_syscall(&p, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(fd2 >= 3 && fd2 != fd);
	assert_int_equal(lxp_fd_kind(&p, fd2), LXP_FD_DEV);
	assert_int_equal(lxp_fd_backing(&p, fd2), lxp_fd_backing(&p, fd)); /* share the open */

	/* Closing one dup keeps the open alive (refs 2 → 1, no release). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_mock_released, 0);
	/* Closing the last reference releases it. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd2, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_mock_released, 1);
}

static void test_dev_getdents(void **state)
{
	(void)state;
	lxp_arena_t arena;
	lxp_proc_t p;
	setup(&p, &arena);

	/* Open /dev as a directory and list it — the mock device appears as DT_CHR. */
	long dfd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev",
			       LXP_O_RDONLY, 0, 0, 0);
	assert_true(dfd >= 3);

	uint8_t buf[256];
	long n =
		lxp_syscall(&p, LXP_NR_getdents64, dfd, (long)(uintptr_t)buf, sizeof(buf), 0, 0, 0);
	assert_true(n > 0);

	int found = 0;
	for (long off = 0; off < n;) {
		/* linux_dirent64: d_ino(8) d_off(8) d_reclen(2) d_type(1) d_name[] */
		uint16_t reclen;
		memcpy(&reclen, buf + off + 16, sizeof(reclen));
		uint8_t d_type = buf[off + 18];
		const char *name = (const char *)(buf + off + 19);
		if (strcmp(name, "mock") == 0) {
			found = 1;
			assert_int_equal(d_type, LXP_DT_CHR);
		}
		assert_true(reclen > 0);
		off += reclen;
	}
	assert_true(found);

	/* The listed inode is the one stat and fstat report. */
	uint64_t ino = lxp_view_dirent64_ino(buf, n, "mock");
	uint8_t st[104] = {0};
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, (long)(uintptr_t)"/dev/mock",
				     (long)(uintptr_t)st, 0, 0, 0, 0),
			 0);
	assert_int_equal(lxp_view_kstat64(st).ino, ino);
	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/mock",
			      LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	memset(st, 0, sizeof(st));
	assert_int_equal(lxp_syscall(&p, LXP_NR_fstat64, fd, (long)(uintptr_t)st, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(st).ino, ino);
	lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0);

	lxp_syscall(&p, LXP_NR_close, dfd, 0, 0, 0, 0, 0);
}

static long dma2d_open(lxp_proc_t *p)
{
	return lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/dev/dma2d",
			   LXP_O_RDWR, 0, 0, 0);
}

/* A valid solid fill reaches the display port with the fields the guest submitted.
 * region_lo=1..MAX permits any nonzero plane address; the mock never derefs it. */
static void test_dev_dma2d_submit_ok(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	lxp_dev_autoreg_dma2d();
	long fd = dma2d_open(&p);
	assert_true(fd >= 0);
	g_mock_dma2d_calls = 0;
	struct lxp_dma2d_submit d;
	memset(&d, 0, sizeof(d));
	d.mode = LXP_DMA2D_R2M;
	d.w = 8;
	d.h = 8;
	d.output_address = 0x1000;
	d.output_cf = LXP_DMA2D_CF_RGB565;
	d.reg_to_mem_color = 0xf800; /* red */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, (long)(uintptr_t)&d,
				     0, 0, 0),
			 0);
	assert_int_equal(g_mock_dma2d_calls, 1);
	assert_int_equal(g_mock_dma2d_op.mode, LXP_DMA2D_R2M);
	assert_int_equal(g_mock_dma2d_op.w, 8);
	assert_int_equal(g_mock_dma2d_op.h, 8);
	assert_int_equal((uint32_t)g_mock_dma2d_op.out_addr, 0x1000u);
}

/* Every malformed descriptor is rejected BEFORE any address reaches the hardware —
 * the confused-deputy guard (a DMA engine must never be handed guest garbage). */
static void test_dev_dma2d_rejects_bad_descriptor(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	lxp_dev_autoreg_dma2d();
	long fd = dma2d_open(&p);
	assert_true(fd >= 0);
	struct lxp_dma2d_submit d;
	long a = (long)(uintptr_t)&d;

	/* NULL descriptor pointer → EFAULT (region_lo=1 rejects addr 0). */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, 0, 0, 0, 0),
			 -LXP_EFAULT);

#define BASE()                                     \
	do {                                       \
		memset(&d, 0, sizeof(d));          \
		d.mode = LXP_DMA2D_R2M;            \
		d.w = 8;                           \
		d.h = 8;                           \
		d.output_address = 0x1000;         \
		d.output_cf = LXP_DMA2D_CF_RGB565; \
	} while (0)

	/* NULL plane address → EFAULT (lxp_guest_access_ok IS applied to the plane, not just the desc). */
	BASE();
	d.output_address = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EFAULT);
	/* illegal mode / output colour format → EINVAL. */
	BASE();
	d.mode = 99;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	BASE();
	d.output_cf = 99;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	/* oversized dimension / span → EINVAL (bounds the arithmetic below uint64 overflow). */
	BASE();
	d.w = 5000;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	BASE();
	d.w = 4096;
	d.h = 4096;
	d.output_cf = LXP_DMA2D_CF_ARGB8888; /* ~64 MB > DMA2D_MAX_SPAN */
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EINVAL);
	/* a blit with an illegal fg colour format → EINVAL (the fg plane is validated too). */
	BASE();
	d.mode = LXP_DMA2D_M2M;
	d.fg_address = 0x2000;
	d.fg_cf = 99;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_DMA2D_SUBMIT, a, 0, 0, 0),
			 -LXP_EINVAL);
#undef BASE
}

static int g_tick_dedup_calls;

static uint64_t dedup_tick(uint64_t now_us)
{
	(void)now_us;
	g_tick_dedup_calls++;
	return UINT64_MAX;
}

static void test_dev_tick_registration_is_idempotent(void **state)
{
	(void)state;
	g_tick_dedup_calls = 0;
	lxp_dev_tick_register(dedup_tick);
	lxp_dev_tick_register(dedup_tick);
	lxp_dev_tick(123);
	assert_int_equal(g_tick_dedup_calls, 1);
}

static void test_dev_run_lifecycle_clears_ticks_not_static_nodes(void **state)
{
	(void)state;
	assert_true(lxp_dev_lookup("/dev/mock") >= 0);
	g_tick_dedup_calls = 0;
	lxp_dev_tick_register(dedup_tick);
	lxp_dev_run_end();
	lxp_dev_run_begin();
	lxp_dev_tick(456);
	assert_int_equal(g_tick_dedup_calls, 0);
	assert_true(lxp_dev_lookup("/dev/mock") >= 0);
}

/* ---- raw block class ------------------------------------------------------ */
#define TEST_BLKRRPART 0x125ful
#define TEST_BLKGETSIZE 0x1260ul
#define TEST_BLKSSZGET 0x1268ul
#define TEST_BLKGETSIZE64 0x80041272ul

static uint8_t g_block_mbr[512];
static uint64_t g_block_last_offset;
static size_t g_block_last_count;
static unsigned g_block_write_opens;
static unsigned g_block_read_open_calls;
static unsigned g_block_read_close_calls;

static int fake_block_info(lxp_block_info_t *info)
{
	memset(info, 0, sizeof(*info));
	info->block_count = UINT64_C(16777216); /* 8 GiB: exercises high offset words. */
	info->logical_block_size = 512;
	info->erase_block_size = 512;
	info->flags = LXP_BLOCK_F_REMOVABLE | LXP_BLOCK_F_MEDIA_PRESENT;
	return LXP_OK;
}

static int fake_block_open(unsigned flags)
{
	if (flags & LXP_BLOCK_OPEN_WRITE)
		g_block_write_opens++;
	else
		g_block_read_open_calls++;
	return LXP_OK;
}

static void fake_block_close(unsigned flags)
{
	if ((flags & LXP_BLOCK_OPEN_WRITE) && g_block_write_opens)
		g_block_write_opens--;
	else if ((flags & LXP_BLOCK_OPEN_WRITE) == 0u)
		g_block_read_close_calls++;
}

static int g_block_read_pending; /* while set, a read stays in flight */

static int fake_block_read(uint64_t offset, void *buf, size_t count, size_t *done)
{
	if (g_block_read_pending)
		return LXP_ERR_WOULD_BLOCK;
	g_block_last_offset = offset;
	g_block_last_count = count;
	memset(buf, 0, count);
	if (offset < sizeof(g_block_mbr)) {
		size_t n = sizeof(g_block_mbr) - (size_t)offset;
		if (n > count)
			n = count;
		memcpy(buf, g_block_mbr + offset, n);
	}
	*done = count;
	return LXP_OK;
}

static int fake_block_write(uint64_t offset, const void *buf, size_t count, size_t *done)
{
	(void)buf;
	g_block_last_offset = offset;
	g_block_last_count = count;
	*done = count;
	return LXP_OK;
}

static int g_block_sync_pending; /* while set, a flush stays in flight */
static unsigned g_block_syncs, g_block_cancels;
static uint64_t g_block_owner, g_block_cancel_owner;

static int fake_block_sync(void)
{
	g_block_syncs++;
	return g_block_sync_pending ? LXP_ERR_WOULD_BLOCK : LXP_OK;
}

static void fake_block_owner(uint64_t owner)
{
	g_block_owner = owner;
}

static void fake_block_cancel(uint64_t owner)
{
	g_block_cancel_owner = owner;
	g_block_cancels++;
}

static const lxp_block_ops_t g_fake_block_ops = {
	.request_owner = fake_block_owner,
	.request_cancel = fake_block_cancel,
	.get_info = fake_block_info,
	.open = fake_block_open,
	.close = fake_block_close,
	.read = fake_block_read,
	.write = fake_block_write,
	.sync = fake_block_sync,
};

static void put_le32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

/* An MBR with one FAT32 partition: 4096 blocks from block 2048. */
static void set_one_partition_mbr(void)
{
	memset(g_block_mbr, 0, sizeof(g_block_mbr));
	g_block_mbr[510] = 0x55;
	g_block_mbr[511] = 0xaa;
	g_block_mbr[446 + 4] = 0x0c; /* FAT32 LBA */
	put_le32(&g_block_mbr[446 + 8], 2048);
	put_le32(&g_block_mbr[446 + 12], 4096);
}

static void test_dev_block_geometry_partitions_and_64bit_io(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	const lxp_net_ops_t *saved_net = g_lxp_net_ops;
	const lxp_display_ops_t *saved_display = g_lxp_display_ops;
	const lxp_fs_ops_t *saved_fs = g_lxp_fs_ops;

	set_one_partition_mbr();
	g_block_sync_pending = 0;
	g_block_write_opens = 0;
	g_block_read_open_calls = 0;
	g_block_read_close_calls = 0;
	lxp_providers_publish(saved_net, saved_display, saved_fs, &g_fake_block_ops);
	lxp_dev_autoreg_block();

	p.group->uid.effective = 1000;
	long disk = (long)(uintptr_t) "/dev/mmcblk0";
	long part = (long)(uintptr_t) "/dev/mmcblk0p1";
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, disk, LXP_O_RDONLY, 0, 0, 0),
			 -LXP_EACCES);
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD, part, LXP_O_RDWR, 0, 0, 0),
			 -LXP_EACCES);
	assert_int_equal(g_block_read_open_calls, 0u);
	assert_int_equal(g_block_write_opens, 0u);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	long mock = dev_open(&p, LXP_O_RDWR);
	assert_true(mock >= 3);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, mock, 0, 0, 0, 0, 0), 0);
	p.group->uid.effective = 0;

	/* Linux owns per-open accounting. The provider sees one aggregate read
	 * lease, while a writer remains exclusive across all partition views. */
	long reader0 = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				   (long)(uintptr_t)"/dev/mmcblk0", LXP_O_RDONLY, 0, 0, 0);
	long reader1 = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				   (long)(uintptr_t)"/dev/mmcblk0p1", LXP_O_RDONLY, 0, 0, 0);
	assert_true(reader0 >= 3);
	assert_true(reader1 >= 3);
	assert_int_equal(g_block_read_open_calls, 1u);
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				     (long)(uintptr_t)"/dev/mmcblk0", LXP_O_RDWR, 0, 0, 0),
			 -LXP_EBUSY);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, reader0, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_block_read_close_calls, 0u);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, reader1, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_block_read_close_calls, 1u);

	uint32_t mode = 0;
	uint64_t rdev = 0;
	assert_true(lxp_dev_stat_path("/dev/mmcblk0", &mode, &rdev) >= 0);
	assert_int_equal(mode & LXP_S_IFMT, LXP_S_IFBLK);
	assert_int_equal(rdev, (179u << 8));
	assert_true(lxp_dev_stat_path("/dev/mmcblk0p1", &mode, &rdev) >= 0);
	assert_int_equal(rdev, (179u << 8) | 1u);
	assert_int_equal(lxp_dev_stat_path("/dev/mmcblk0p2", &mode, &rdev), -1);
	long proc_fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				   (long)(uintptr_t)"/proc/partitions", LXP_O_RDONLY, 0, 0, 0);
	assert_true(proc_fd >= 3);
	char partitions[256] = {0};
	long proc_len = lxp_syscall(&p, LXP_NR_read, proc_fd, (long)(uintptr_t)partitions,
				    sizeof(partitions) - 1u, 0, 0, 0);
	assert_true(proc_len > 0);
	assert_non_null(strstr(partitions, "mmcblk0p1"));
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, proc_fd, 0, 0, 0, 0, 0), 0);

	long fd = lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t)"/dev/mmcblk0", LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 3);
	assert_int_equal(g_block_write_opens, 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_openat, LXP_AT_FDCWD,
				     (long)(uintptr_t)"/dev/mmcblk0", LXP_O_RDONLY, 0, 0, 0),
			 -LXP_EBUSY);
	uint32_t sector_size = 0, sectors32 = 0;
	uint64_t bytes = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_BLKSSZGET,
				     (long)(uintptr_t)&sector_size, 0, 0, 0), 0);
	assert_int_equal(sector_size, 512);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_BLKGETSIZE,
				     (long)(uintptr_t)&sectors32, 0, 0, 0), 0);
	assert_int_equal(sectors32, 16777216u);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_BLKGETSIZE64,
				     (long)(uintptr_t)&bytes, 0, 0, 0), 0);
	assert_int_equal(bytes, UINT64_C(8589934592));

	uint64_t seek_result = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR__llseek, fd, 1, 64,
				     (long)(uintptr_t)&seek_result, LXP_SEEK_SET, 0), 0);
	assert_int_equal(seek_result, UINT64_C(4294967360));
	uint8_t byte = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_pread64, fd, (long)(uintptr_t)&byte, 1, 0,
				     128, 1), 1);
	assert_int_equal(g_block_last_offset, UINT64_C(4294967424));
	assert_int_equal(g_block_last_count, 1);
	assert_int_equal(lxp_syscall(&p, LXP_NR_fsync, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_BLKRRPART, 0, 0, 0, 0), 0);
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_FREE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, fd, TEST_BLKSSZGET,
				     (long)(uintptr_t)&sector_size, 0, 0, 0),
			 -LXP_ENOTTY);
	assert_int_equal(lxp_syscall(&p, LXP_NR_pread64, fd, (long)(uintptr_t)&byte, 1, 0, 0, 0),
			 -LXP_EBADF);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_block_write_opens, 0);
	lxp_providers_publish(saved_net, saved_display, saved_fs, NULL);
	lxp_proc_resources_put(&p);
	lxp_proc_mm_put(&p);
	lxp_proc_group_put(&p);
}

static long block_open_path(lxp_proc_t *p, const char *path)
{
	return lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDONLY, 0,
			   0, 0);
}

static void test_dev_block_access(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	lxp_providers_publish(g_lxp_net_ops, g_lxp_display_ops, g_lxp_fs_ops, &g_fake_block_ops);
	set_one_partition_mbr();
	lxp_dev_autoreg_block();
	long path = (long)(uintptr_t) "/dev/mmcblk0p1";
	uint8_t st[128];
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_syscall(&p, LXP_NR_stat64, path, (long)(uintptr_t)st, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(st).mode, LXP_S_IFBLK | 0600u);
	assert_int_equal(lxp_syscall(&p, LXP_NR_access, path, 0, 0, 0, 0, 0), -LXP_EACCES);
	assert_int_equal(lxp_syscall(&p, LXP_NR_faccessat, -1, path, 4, 0, 0, 0), -LXP_EACCES);
	assert_int_equal(lxp_syscall(&p, LXP_NR_faccessat2, -1, path, 2, LXP_AT_EACCESS, 0, 0),
			 -LXP_EACCES);
	p.group->uid.effective = 0;
	p.group->uid.real = 1000;
	assert_int_equal(lxp_syscall(&p, LXP_NR_faccessat2, -1, path, 0, 0, 0, 0), -LXP_EACCES);
	assert_int_equal(lxp_syscall(&p, LXP_NR_faccessat2, -1, path, 6, LXP_AT_EACCESS, 0, 0), 0);
	p.group->uid.real = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_access, path, 1, 0, 0, 0, 0), -LXP_EACCES);
	lxp_providers_publish(g_lxp_net_ops, g_lxp_display_ops, g_lxp_fs_ops, NULL);
	lxp_proc_resources_put(&p);
	lxp_proc_mm_put(&p);
	lxp_proc_group_put(&p);
}

/* A parked block request holds the provider's request slot (shared with /data
 * on oveRTOS) until it is collected or cancelled: every way out of the wait
 * that does not collect it must cancel it. */
static void test_dev_block_wait_releases_request(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	const lxp_display_ops_t *saved_display = g_lxp_display_ops;
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, &g_fake_block_ops);
	set_one_partition_mbr();
	lxp_dev_autoreg_block();
	g_block_cancels = 0;
	long disk = block_open_path(&p, "/dev/mmcblk0");
	assert_true(disk >= 3);

	/* BLKRRPART parks on the flush; a retry that is still pending keeps it. */
	g_block_sync_pending = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, disk, TEST_BLKRRPART, 0, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	assert_int_equal(g_block_cancels, 0u);

	/* A partition opened meanwhile ends the retry with EBUSY: that releases the
	 * request and the reread claim, so a later BLKRRPART can run. */
	long part = block_open_path(&p, "/dev/mmcblk0p1");
	assert_true(part >= 3);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EBUSY);
	assert_int_equal(g_block_cancels, 1u);
	assert_int_equal(g_block_cancel_owner, g_block_owner);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, part, 0, 0, 0, 0, 0), 0);
	long disk2 = block_open_path(&p, "/dev/mmcblk0");
	g_block_sync_pending = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, disk2, TEST_BLKRRPART, 0, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);

	/* Losing privilege while parked releases the reread claim without another flush. */
	g_block_sync_pending = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, disk, TEST_BLKRRPART, 0, 0, 0, 0), 0);
	unsigned syncs = g_block_syncs;
	g_block_sync_pending = 0;
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_dev_retry(&p), -LXP_EBADF);
	assert_int_equal(g_block_syncs, syncs);
	assert_int_equal(g_block_cancels, 2u);
	assert_int_equal(g_block_cancel_owner, g_block_owner);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	p.group->uid.effective = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, disk2, TEST_BLKRRPART, 0, 0, 0, 0), 0);

	/* A signal after a sibling closed the descriptor still cancels by owner. */
	g_block_sync_pending = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_ioctl, disk2, TEST_BLKRRPART, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, disk2, 0, 0, 0, 0, 0), 0);
	lxp_dev_cancel(&p);
	assert_int_equal(g_block_cancels, 3u);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);

	g_block_sync_pending = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, disk, 0, 0, 0, 0, 0), 0);
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, NULL);
	lxp_proc_resources_put(&p);
	lxp_proc_mm_put(&p);
	lxp_proc_group_put(&p);
}

/* A device without an mmap op is ENODEV, as on Linux NOMMU: no arena copy and no
 * read parked to fill one (the block read and the empty input ring would park). */
static void test_dev_mmap_without_op_is_enodev(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	const lxp_display_ops_t *saved_display = g_lxp_display_ops;
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, &g_fake_block_ops);
	set_one_partition_mbr();
	lxp_dev_autoreg_block();
	lxp_dev_autoreg_input();
	long disk = block_open_path(&p, "/dev/mmcblk0");
	long input = block_open_path(&p, "/dev/input/event0");
	assert_true(disk >= 3 && input >= 3);
	size_t used = lxp_arena_used(&arena);
	g_block_read_pending = 1;
	for (int i = 0; i < 2; i++) {
		long fd = i ? input : disk;
		assert_int_equal(lxp_syscall(&p, LXP_NR_mmap2, 0, 4096, 0x1, 0x2, fd, 0),
				 -LXP_ENODEV);
		assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
		assert_int_equal(lxp_arena_used(&arena), used);
	}
	g_block_read_pending = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, input, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, disk, 0, 0, 0, 0, 0), 0);
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, NULL);
	lxp_proc_resources_put(&p);
	lxp_proc_mm_put(&p);
	lxp_proc_group_put(&p);
}

/* A sibling's early answer on the same descriptor releases only its own wait:
 * the BLKRRPART claimant keeps its claim and does not flush again. */
static void test_dev_block_sibling_answer_keeps_reread_claim(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	const lxp_display_ops_t *saved_display = g_lxp_display_ops;
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, &g_fake_block_ops);
	set_one_partition_mbr();
	lxp_dev_autoreg_block();
	long oi = lxp_dev_open_new(&p, lxp_dev_lookup("/dev/mmcblk0"), LXP_O_RDONLY);
	assert_true(oi >= 0);

	/* The claimant flushed and parks on the MBR read. */
	g_block_syncs = g_block_cancels = 0;
	g_block_sync_pending = 0;
	g_block_read_pending = 1;
	assert_int_equal(lxp_dev_ioctl(&p, (int)oi, TEST_BLKRRPART, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(g_block_syncs, 1u);

	/* A sibling cannot join the claim through the same descriptor; parked in
	 * read(fd), it gets EOF once the shared cursor is at the end. */
	static lxp_proc_t sibling;
	static uint8_t buf[16];
	memset(&sibling, 0, sizeof(sibling));
	sibling.pid = p.pid + 1;
	sibling.group = p.group;
	assert_int_equal(lxp_dev_ioctl(&sibling, (int)oi, TEST_BLKRRPART, 0), -LXP_EBUSY);
	sibling.wait = (lxp_wait_t){.kind = LXP_WAIT_DEVICE, .op = LXP_DEVW_READ};
	sibling.wait.data.io.object = (int)oi;
	sibling.wait.data.io.buffer = (uintptr_t)buf;
	sibling.wait.data.io.length = sizeof(buf);
	uint64_t pos = 0;
	assert_int_equal(lxp_dev_llseek((int)oi, 0, LXP_SEEK_END, &pos), 0);
	assert_int_equal(lxp_dev_retry(&sibling), 0);
	assert_int_equal(g_block_cancels, 1u);

	g_block_read_pending = 0;
	assert_int_equal(lxp_dev_retry(&p), 0);
	assert_int_equal(g_block_syncs, 1u);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	lxp_dev_close((int)oi);
	lxp_providers_publish(g_lxp_net_ops, saved_display, g_lxp_fs_ops, NULL);
	lxp_proc_resources_put(&p);
	lxp_proc_mm_put(&p);
	lxp_proc_group_put(&p);
}

/* An asynchronous provider: each chunk of at most 4 KiB parks once, and the
 * retry must repeat the same arguments to collect it. */
static struct {
	int pending;
	uint64_t offset;
	size_t count;
	unsigned chunks;     /* chunks completed */
	unsigned fail_at;    /* the chunk that fails with EIO, 0 = none */
	unsigned short_at;   /* the chunk that moves only 1536 bytes, 0 = none */
	unsigned mismatches; /* oversized calls, retries with other arguments, bad data */
} g_async;

static uint8_t disk_byte(uint64_t offset)
{
	return (uint8_t)(offset * 7u + (offset >> 12));
}

static int async_chunk(uint64_t offset, size_t *count)
{
	if (*count > 4096u)
		g_async.mismatches++;
	if (!g_async.pending) {
		g_async.pending = 1;
		g_async.offset = offset;
		g_async.count = *count;
		return LXP_ERR_WOULD_BLOCK;
	}
	g_async.pending = 0;
	if (offset != g_async.offset || *count != g_async.count)
		g_async.mismatches++;
	if (++g_async.chunks == g_async.short_at)
		*count = 1536u;
	return g_async.chunks == g_async.fail_at ? LXP_ERR_IO : LXP_OK;
}

static int async_block_read(uint64_t offset, void *buf, size_t count, size_t *done)
{
	*done = 0;
	int rc = async_chunk(offset, &count);
	if (rc != LXP_OK)
		return rc;
	for (size_t i = 0; i < count; i++)
		((uint8_t *)buf)[i] = disk_byte(offset + i);
	*done = count;
	return LXP_OK;
}

static int async_block_write(uint64_t offset, const void *buf, size_t count, size_t *done)
{
	*done = 0;
	int rc = async_chunk(offset, &count);
	if (rc != LXP_OK)
		return rc;
	for (size_t i = 0; i < count; i++)
		if (((const uint8_t *)buf)[i] != disk_byte(offset + i))
			g_async.mismatches++;
	*done = count;
	return LXP_OK;
}

static void async_block_cancel(uint64_t owner)
{
	g_async.pending = 0;
	fake_block_cancel(owner);
}

static const lxp_block_ops_t g_async_block_ops = {
	.request_owner = fake_block_owner,
	.request_cancel = async_block_cancel,
	.get_info = fake_block_info,
	.open = fake_block_open,
	.close = fake_block_close,
	.read = async_block_read,
	.write = async_block_write,
	.sync = fake_block_sync,
};

#define P1_BASE (UINT64_C(2048) * 512u) /* set_one_partition_mbr: 2 MiB from here */
#define P1_SIZE (4096u * 512u)

static uint8_t g_big[1u << 20];

/* Retry a parked call to its answer, as the coordinator does. */
static long block_finish(lxp_proc_t *p, long first)
{
	if (p->wait.kind != LXP_WAIT_DEVICE)
		return first;
	long r = -LXP_EAGAIN;
	for (int i = 0; i < 1000 && r == -LXP_EAGAIN; i++)
		r = lxp_dev_retry(p);
	(void)lxp_wait_complete(p, LXP_WAIT_DEVICE);
	return r;
}

static long block_io(lxp_proc_t *p, long nr, long fd, size_t count, uint64_t off)
{
	return block_finish(p, lxp_syscall(p, nr, fd, (long)(uintptr_t)g_big, (long)count, 0,
					   (long)(uint32_t)off, (long)(off >> 32)));
}

static int big_matches(uint64_t offset, size_t count)
{
	for (size_t i = 0; i < count; i++)
		if (g_big[i] != disk_byte(offset + i))
			return 0;
	return 1;
}

static long block_async_setup(lxp_proc_t *p, lxp_arena_t *arena)
{
	setup(p, arena);
	set_one_partition_mbr();
	lxp_providers_publish(g_lxp_net_ops, g_lxp_display_ops, g_lxp_fs_ops, &g_fake_block_ops);
	lxp_dev_autoreg_block(); /* the MBR scan reads synchronously */
	lxp_providers_publish(g_lxp_net_ops, g_lxp_display_ops, g_lxp_fs_ops, &g_async_block_ops);
	memset(&g_async, 0, sizeof(g_async));
	g_block_cancels = g_block_write_opens = 0;
	static const char path[] = "/dev/mmcblk0p1";
	return lxp_syscall(p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDWR, 0, 0,
			   0);
}

static void block_async_teardown(lxp_proc_t *p)
{
	lxp_providers_publish(g_lxp_net_ops, g_lxp_display_ops, g_lxp_fs_ops, NULL);
	lxp_proc_resources_put(p);
	lxp_proc_mm_put(p);
	lxp_proc_group_put(p);
}

/* Linux block devices move the full count; the provider moves 4 KiB per call. */
static void test_dev_block_full_count(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	long fd = block_async_setup(&p, &arena);
	assert_true(fd >= 3);

	p.group->uid.effective = 1000;
	assert_int_equal(block_io(&p, LXP_NR_read, fd, 65536u, 0), -LXP_EBADF);
	assert_int_equal(g_async.chunks, 0u);
	p.group->uid.effective = 0;
	memset(g_big, 0, sizeof(g_big));
	assert_int_equal(block_io(&p, LXP_NR_read, fd, 65536u, 0), 65536);
	assert_true(big_matches(P1_BASE, 65536u));
	assert_int_equal(g_async.chunks, 16u);
	memset(g_big, 0, sizeof(g_big));
	assert_int_equal(block_io(&p, LXP_NR_read, fd, sizeof(g_big), 0), (long)sizeof(g_big));
	assert_true(big_matches(P1_BASE + 65536u, sizeof(g_big)));
	assert_int_equal(g_async.chunks, 16u + 256u);

	/* Positioned I/O at an unaligned offset leaves the cursor alone. */
	memset(g_big, 0, sizeof(g_big));
	assert_int_equal(block_io(&p, LXP_NR_pread64, fd, 65536u, 100), 65536);
	assert_true(big_matches(P1_BASE + 100u, 65536u));
	for (size_t i = 0; i < sizeof(g_big); i++)
		g_big[i] = disk_byte(P1_BASE + 300000u + i);
	assert_int_equal(block_io(&p, LXP_NR_pwrite64, fd, sizeof(g_big), 300000u),
			 (long)sizeof(g_big));
	for (size_t i = 0; i < 65536u; i++)
		g_big[i] = disk_byte(P1_BASE + 65536u + sizeof(g_big) + i);
	assert_int_equal(block_io(&p, LXP_NR_write, fd, 65536u, 0), 65536);
	assert_int_equal(g_async.mismatches, 0u);

	/* The end of the device shortens the count. */
	memset(g_big, 0, sizeof(g_big));
	assert_int_equal(block_io(&p, LXP_NR_pread64, fd, 65536u, P1_SIZE - 6000u), 6000);
	assert_true(big_matches(P1_BASE + P1_SIZE - 6000u, 6000u));

	/* A short chunk mid-device: the next one starts where it ended. */
	unsigned chunks = g_async.chunks;
	g_async.short_at = chunks + 2u;
	memset(g_big, 0, sizeof(g_big));
	assert_int_equal(block_io(&p, LXP_NR_pread64, fd, 65536u, 0), 65536);
	assert_true(big_matches(P1_BASE, 65536u));
	assert_int_equal(g_async.chunks, chunks + 17u);

	/* An error after two chunks returns their bytes; on the first, the error. */
	g_async.fail_at = g_async.chunks + 3u;
	assert_int_equal(block_io(&p, LXP_NR_pread64, fd, 65536u, 0), 8192);
	g_async.fail_at = g_async.chunks + 1u;
	assert_int_equal(block_io(&p, LXP_NR_pread64, fd, 65536u, 0), -LXP_EIO);
	assert_int_equal(g_async.mismatches, 0u);

	/* Linux ignores O_NONBLOCK on a block device: the read parks to completion. */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, fd, LXP_F_SETFL, LXP_O_NONBLOCK, 0, 0, 0),
			 0);
	long r = lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)g_big, 8192, 0, 0, 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(block_finish(&p, r), 8192);
	assert_int_equal(g_async.pending, 0);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	block_async_teardown(&p);
}

/* A transfer in progress holds caught signals; exit or a sibling's close ends it
 * by cancelling the in-flight chunk by owner, keeping the bytes already moved. */
static void test_dev_block_full_count_cancel(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	long fd = block_async_setup(&p, &arena);
	assert_true(fd >= 3);
	unsigned closes = g_block_read_close_calls;

	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)g_big, 65536, 0, 0, 0),
			 0);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	assert_int_equal(lxp_dev_defer_caught_signal(&p), 1);
	lxp_dev_cancel(&p); /* exit or a fatal signal */
	assert_int_equal(g_block_cancels, 1u);
	assert_int_equal(g_block_cancel_owner, g_block_owner);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);

	assert_int_equal(
		lxp_syscall(&p, LXP_NR_pread64, fd, (long)(uintptr_t)g_big, 65536, 0, 0, 0), 0);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_dev_defer_caught_signal(&p), 1);
	assert_int_equal(g_block_read_close_calls, closes); /* a writable open */
	assert_int_equal(g_block_write_opens, 0u);
	assert_int_equal(lxp_dev_retry(&p), 8192);
	assert_int_equal(g_block_cancels, 2u);
	assert_int_equal(g_async.pending, 0);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	block_async_teardown(&p);
}

static void test_dev_block_retry_uid_drop(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	long fd = block_async_setup(&p, &arena);
	assert_true(fd >= 3);
	memset(g_big, 0xaa, 8192);
	assert_int_equal(lxp_syscall(&p, LXP_NR_read, fd, (long)(uintptr_t)g_big, 8192, 0, 0, 0),
			 0);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EAGAIN);
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_dev_retry(&p), 4096);
	assert_true(big_matches(P1_BASE, 4096));
	assert_int_equal(g_big[4096], 0xaa);
	assert_int_equal(g_async.pending, 0);
	assert_int_equal(g_block_cancels, 1u);
	assert_int_equal(g_block_cancel_owner, g_block_owner);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);

	p.group->uid.effective = 0;
	assert_int_equal(lxp_syscall(&p, LXP_NR_pread64, fd, (long)(uintptr_t)g_big, 4096, 0, 0, 0),
			 0);
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_dev_retry(&p), -LXP_EBADF);
	assert_int_equal(g_async.chunks, 1u);
	assert_int_equal(g_block_cancels, 2u);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);

	/* A sibling replaces the open slot with a character device during fsync. */
	p.group->uid.effective = 0;
	g_block_sync_pending = 1;
	assert_int_equal(lxp_syscall(&p, LXP_NR_fsync, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	assert_int_equal(lxp_syscall(&p, LXP_NR_close, fd, 0, 0, 0, 0, 0), 0);
	assert_int_equal(g_block_write_opens, 0u);
	p.group->uid.effective = 1000;
	long oi = lxp_dev_open_new(&p, lxp_dev_lookup("/dev/mock"), LXP_O_RDONLY);
	assert_int_equal(oi, p.wait.data.io.object);
	assert_int_equal(lxp_dev_retry(&p), -LXP_EBADF);
	assert_int_equal(g_block_cancels, 3u);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	g_block_sync_pending = 0;

	/* The reverse replacement must not route a pending character read to disk. */
	g_mock_block = 1;
	assert_int_equal(lxp_dev_read(&p, (int)oi, g_big, 4096), 0);
	assert_int_equal(p.wait.kind, LXP_WAIT_DEVICE);
	lxp_dev_close((int)oi);
	p.group->uid.effective = 0;
	oi = lxp_dev_open_new(&p, lxp_dev_lookup("/dev/mmcblk0"), LXP_O_RDONLY);
	assert_int_equal(oi, p.wait.data.io.object);
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_dev_retry(&p), -LXP_EBADF);
	assert_int_equal(g_async.pending, 0);
	(void)lxp_wait_complete(&p, LXP_WAIT_DEVICE);
	lxp_dev_close((int)oi);
	block_async_teardown(&p);
}

int test_linux_dev_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_dev_open_close),
		cmocka_unit_test(test_dev_read_write),
		cmocka_unit_test(test_dev_ioctl),
		cmocka_unit_test(test_dev_input_eviocgname_size),
		cmocka_unit_test(test_dev_input_eviocgbit),
		cmocka_unit_test(test_dev_input_extent_follows_the_framebuffer),
		cmocka_unit_test(test_dev_input_syn_dropped_on_overrun),
		cmocka_unit_test(test_dev_input_write_injects_touch),
		cmocka_unit_test(test_dev_accmode_enforced),
		cmocka_unit_test(test_dev_fb_present_spans_crossed_rows),
		cmocka_unit_test(test_dev_fb_dma2d_blit),
		cmocka_unit_test(test_dev_fb_blit_fallback),
		cmocka_unit_test(test_dev_fb_copy_alignments),
		cmocka_unit_test(test_dev_mmap),
		cmocka_unit_test(test_dev_stat_lseek_poll),
		cmocka_unit_test(test_dev_deferred_block),
		cmocka_unit_test(test_dev_dup_refcount),
		cmocka_unit_test(test_dev_getdents),
		cmocka_unit_test(test_dev_dma2d_submit_ok),
		cmocka_unit_test(test_dev_dma2d_rejects_bad_descriptor),
		cmocka_unit_test(test_dev_fb_presents_each_redraw_once),
#if LXP_ENABLE_TOUCH
		cmocka_unit_test_teardown(test_dev_touch_held_is_sampled_on_time, touch_teardown),
#endif
		cmocka_unit_test(test_dev_tick_registration_is_idempotent),
		cmocka_unit_test(test_dev_block_access),
		cmocka_unit_test(test_dev_block_retry_uid_drop),
		cmocka_unit_test(test_dev_block_geometry_partitions_and_64bit_io),
		cmocka_unit_test(test_dev_block_wait_releases_request),
		cmocka_unit_test(test_dev_mmap_without_op_is_enodev),
		cmocka_unit_test(test_dev_block_sibling_answer_keeps_reread_claim),
		cmocka_unit_test(test_dev_block_full_count),
		cmocka_unit_test(test_dev_block_full_count_cancel),
		cmocka_unit_test(test_dev_run_lifecycle_clears_ticks_not_static_nodes),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
