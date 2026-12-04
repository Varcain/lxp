/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * /dev/input/event0 evdev touch class for the Linux personality. A single-touch
 * stream (ABS_X, ABS_Y, BTN_TOUCH, SYN_REPORT) fed by an engine-neutral feeder
 * (lxp_input_report_touch) — from the FT5336 driver on real hardware, or the
 * synthetic testpad injector on QEMU. Readers (LVGL's lv_evdev, Qt's evdevtouch,
 * evtest) read the raw events and query the device with the EVIOCG* ioctls below.
 */

#include "lxp/lxp_config.h"

#if LXP_ENABLE_DEV_INPUT

#include "dev/lxp_dev.h"
#include "lxp/lxp_types.h"
#include "lxp/lxp_display_ops.h"
#include "proc/lxp_proc.h"
#include "lxp_uapi.h"
#include "lxp_internal.h"
#include "lxp_provider.h"

#include <string.h>

#define LXP_DEFAULT_DISPLAY_WIDTH 480
#define LXP_DEFAULT_DISPLAY_HEIGHT 272

/* The touch extent: the run's framebuffer size, set when the device registers. */
static int g_disp_w = LXP_DEFAULT_DISPLAY_WIDTH;
static int g_disp_h = LXP_DEFAULT_DISPLAY_HEIGHT;

/* A shared monotonic event ring; each open() tracks its own tail cursor. */
#define LXP_IN_RING 64
static struct lxp_input_event g_in_ring[LXP_IN_RING];
static uint32_t g_in_head; /* total events ever produced (slot = head % RING) */
static uint64_t g_touch_last_us;
static int g_touch_last_pressed;
static int g_touch_ready;
#if LXP_ENABLE_DEV_INPUT_TESTPAD
static uint64_t g_testpad_t0;
static uint64_t g_testpad_last_us;
#endif

static void ring_push(uint16_t type, uint16_t code, int32_t value)
{
	uint64_t us = 0;
	lxp_time_us(&us);
	struct lxp_input_event *e = &g_in_ring[g_in_head % LXP_IN_RING];
	e->sec = (uint32_t)(us / 1000000u);
	e->usec = (uint32_t)(us % 1000000u);
	e->type = type;
	e->code = code;
	e->value = value;
	g_in_head++;
}

/* Engine-neutral feeder: one single-touch report → 4 events + wake a blocked reader. */
void lxp_input_report_touch(int x, int y, int pressed)
{
	if (x < 0)
		x = 0;
	if (y < 0)
		y = 0;
	if (x >= g_disp_w)
		x = g_disp_w - 1;
	if (y >= g_disp_h)
		y = g_disp_h - 1;
	ring_push(LXP_EV_ABS, LXP_ABS_X, x);
	ring_push(LXP_EV_ABS, LXP_ABS_Y, y);
	ring_push(LXP_EV_KEY, LXP_BTN_TOUCH, pressed ? 1 : 0);
	ring_push(LXP_EV_SYN, LXP_SYN_REPORT, 0);
	lxp_dev_kick(); /* resume a parked reader promptly */
}

static long in_read(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, void *buf,
		    size_t len)
{
	(void)d;
	uint32_t tail = o->u.input.tail;
	/* Overflow: the reader fell more than a ring behind → drop to the oldest kept
	 * event and arm a SYN_DROPPED, emitted below so the client discards its state. */
	if (g_in_head - tail > LXP_IN_RING) {
		tail = g_in_head - LXP_IN_RING;
		o->u.input.tail = tail;
		o->u.input.overrun = 1;
	}
	if (!o->u.input.overrun && tail == g_in_head)
		return -LXP_EAGAIN; /* empty → O_NONBLOCK returns EAGAIN, else park */

	size_t nmax = len / sizeof(struct lxp_input_event);
	if (nmax == 0)
		return -LXP_EINVAL;
	size_t n = 0; /* records written (a leading SYN_DROPPED plus events) */

	/* A pending overrun emits exactly one SYN_DROPPED, ahead of the resumed stream, so an
	 * evdev client (evtest/libevdev, LVGL press tracking) resyncs instead of acting on a
	 * partial report (e.g. a lost BTN_TOUCH release → a stuck pointer). */
	if (o->u.input.overrun) {
		uint64_t us = 0;
		lxp_time_us(&us);
		const struct lxp_input_event dropped = {
			.sec = (uint32_t)(us / 1000000u),
			.usec = (uint32_t)(us % 1000000u),
			.type = LXP_EV_SYN,
			.code = LXP_SYN_DROPPED,
			.value = 0,
		};
		if (lxp_copy_to_guest(p, (uintptr_t)buf, &dropped, sizeof(dropped)) != 0)
			return -LXP_EFAULT;
		n = 1;
		o->u.input.overrun = 0;
	}

	size_t avail = g_in_head - tail;
	size_t nev = 0; /* events consumed from the ring (advances the tail cursor) */
	while (n < nmax && nev < avail) {
		const struct lxp_input_event *event =
			&g_in_ring[(tail + nev) % LXP_IN_RING];
		if (lxp_copy_to_guest(p, (uintptr_t)buf + n * sizeof(*event), event,
				      sizeof(*event)) != 0)
			return -LXP_EFAULT;
		n++;
		nev++;
	}
	o->u.input.tail = tail + nev;
	return (long)(n * sizeof(struct lxp_input_event));
}

/* Inject one complete single-touch report through the evdev fd.  This is an
 * explicit guest-userspace test seam: it feeds the personality's input ring,
 * not the host RTOS or the physical controller.  Requiring one canonical,
 * self-contained report makes each write atomic and prevents malformed or
 * interleaved writers from leaving a stuck partial touch state. */
static long in_write(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p,
		     const void *buf, size_t len)
{
	(void)d;
	(void)o;
	struct lxp_input_event e[4];

	if (len != 4u * sizeof(*e))
		return -LXP_EINVAL;
	if (lxp_copy_from_guest(p, e, (uintptr_t)buf, sizeof(e)) != 0)
		return -LXP_EFAULT;
	if (e[0].type != LXP_EV_ABS || e[0].code != LXP_ABS_X ||
	    e[1].type != LXP_EV_ABS || e[1].code != LXP_ABS_Y ||
	    e[2].type != LXP_EV_KEY || e[2].code != LXP_BTN_TOUCH ||
	    (e[2].value != 0 && e[2].value != 1) ||
	    e[3].type != LXP_EV_SYN || e[3].code != LXP_SYN_REPORT)
		return -LXP_EINVAL;

	lxp_input_report_touch(e[0].value, e[1].value, e[2].value);
	return (long)len;
}

static unsigned in_poll(struct lxp_dev *d, struct lxp_dev_open *o)
{
	(void)d;
	return (o->u.input.tail != g_in_head) ? LXP_POLLIN : 0;
}

static long in_open(struct lxp_dev *d, struct lxp_dev_open *o, int flags)
{
	(void)d;
	(void)flags;
	o->u.input.tail = g_in_head; /* start at the live head — no stale backlog */
	o->u.input.overrun = 0;
	return 0;
}

static long in_ioctl(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p,
		     unsigned long cmd, unsigned long arg)
{
	(void)d;
	(void)o;
	/* Device queries for evtest / evread, Qt and LVGL's evdev auto-detection. */
	if (cmd == LXP_EVIOCGVERSION) {
		return lxp_guest_put_u32(p, (uintptr_t)arg, 0x010001); /* EV_VERSION */
	}
	if (cmd == LXP_EVIOCGID) {
		const struct lxp_input_id id = {
			.bustype = LXP_BUS_I2C,
			.vendor = 1,
			.product = 1,
			.version = 1,
		};
		return lxp_copy_to_guest(p, (uintptr_t)arg, &id, sizeof(id));
	}
	if (cmd == LXP_EVIOCGRAB)
		return 0; /* single reader — grab is a no-op */
	/* EVIOCGABS(ABS_X/ABS_Y): report the panel extent so a calibrated reader scales. */
	if (LXP_EVIOC_TYPE(cmd) == LXP_EVIOC_E) {
		unsigned nr = LXP_EVIOC_NR(cmd);
		if (nr == LXP_EVIOCGABS_BASE + LXP_ABS_X ||
		    nr == LXP_EVIOCGABS_BASE + LXP_ABS_Y) {
			struct lxp_input_absinfo info = {0};
			info.maximum = (nr == LXP_EVIOCGABS_BASE + LXP_ABS_X)
					       ? g_disp_w - 1
					       : g_disp_h - 1;
			return lxp_copy_to_guest(p, (uintptr_t)arg, &info, sizeof(info));
		}
		/* EVIOCGBIT: the event types, keys and axes this panel reports, so a client
		 * (Qt's evdevtouch, lv_evdev, device discovery) knows it is a single-touch
		 * screen. Bitmap lengths are the kernel's on a 32-bit ABI; like the kernel,
		 * a type without a bitmap is -EINVAL. */
		if (nr >= LXP_EVIOCGBIT_BASE && nr < LXP_EVIOCGABS_BASE) {
			uint8_t bits[96] = {0};
			size_t size;
			switch (nr - LXP_EVIOCGBIT_BASE) {
			case 0: /* the event types */
				size = 4;
				bits[0] = (1u << LXP_EV_SYN) | (1u << LXP_EV_KEY) |
					  (1u << LXP_EV_ABS);
				break;
			case LXP_EV_KEY:
				size = sizeof(bits);
				bits[LXP_BTN_TOUCH / 8u] = 1u << (LXP_BTN_TOUCH % 8u);
				break;
			case LXP_EV_ABS:
				size = 8;
				bits[0] = (1u << LXP_ABS_X) | (1u << LXP_ABS_Y);
				break;
			case 0x15: /* EV_FF */
				size = 16;
				break;
			case 0x02: /* EV_REL */
			case 0x04: /* EV_MSC */
			case 0x05: /* EV_SW */
			case 0x11: /* EV_LED */
			case 0x12: /* EV_SND */
				size = 4;
				break;
			default:
				return -LXP_EINVAL;
			}
			/* Like the kernel, fill at most the caller's buffer and return the count. */
			size_t want = LXP_EVIOC_SIZE(cmd);
			if (want > size)
				want = size;
			if (want == 0)
				return 0;
			return lxp_copy_to_guest(p, (uintptr_t)arg, bits, want) == 0 ? (long)want
										     : -LXP_EFAULT;
		}
		if (nr == LXP_EVIOCGNAME_NR) {
			const char *name = lxp_identity().input_name;
			/* Honor the caller's buffer length (the kernel copies min(len, strlen+1));
			 * copying the whole name into a smaller buffer corrupts adjacent memory. */
			size_t want = LXP_EVIOC_SIZE(cmd);
			if (want > strlen(name) + 1u)
				want = strlen(name) + 1u;
			if (want == 0)
				return 0;
			return lxp_copy_to_guest(p, (uintptr_t)arg, name, want) == 0
				       ? (long)want
				       : -LXP_EFAULT;
		}
	}
	return -LXP_ENOTTY;
}

static const struct lxp_dev_ops in_ops = {
	.open = in_open,
	.read = in_read,
	.write = in_write,
	.ioctl = in_ioctl,
	.poll = in_poll,
};

/* ---- QEMU synthetic testpad: replay a canned gesture from the tick ---------- */
#if LXP_ENABLE_DEV_INPUT_TESTPAD
static uint64_t testpad_tick(uint64_t now_us)
{
	/* A slow diagonal drag across the panel, then release, looping — deterministic
	 * input with no host channel (proves the evdev path + drives LVGL's pointer). */
	if (g_testpad_t0 == 0)
		g_testpad_t0 = now_us;
	if (now_us - g_testpad_last_us < 100000u)
		return UINT64_MAX; /* one report per 100 ms step */
	g_testpad_last_us = now_us;
	uint64_t phase = ((now_us - g_testpad_t0) / 100000u) % 12u; /* 100 ms steps, 1.2 s cycle */
	int x = (int)(phase * g_disp_w / 12u);
	int y = (int)(phase * g_disp_h / 12u);
	lxp_input_report_touch(x, y, phase != 11);
	return UINT64_MAX;
}
#endif

#if LXP_ENABLE_TOUCH
/* Poll the touch provider (~60 Hz) and report the primary touch. While it is
 * pressed, ask to run again on time so a drag is sampled at 60 Hz when idle. */
static uint64_t touch_provider_tick(uint64_t now_us)
{
	if (now_us - g_touch_last_us < 16000u)
		return g_touch_last_pressed ? g_touch_last_us + 16000u : UINT64_MAX;
	g_touch_last_us = now_us;
	int x, y, pressed;
	if (g_lxp_display_ops->touch->read(&x, &y, &pressed) == 0) {
		if (pressed || g_touch_last_pressed)
			lxp_input_report_touch(x, y, pressed);
		g_touch_last_pressed = pressed;
	}
	return g_touch_last_pressed ? now_us + 16000u : UINT64_MAX;
}
#endif

void lxp_dev_autoreg_input(void)
{
	memset(g_in_ring, 0, sizeof(g_in_ring));
	g_in_head = 0;
	g_touch_last_us = 0;
	g_touch_last_pressed = 0;
	g_touch_ready = 0;
	g_disp_w = LXP_DEFAULT_DISPLAY_WIDTH;
	g_disp_h = LXP_DEFAULT_DISPLAY_HEIGHT;
#if LXP_ENABLE_DEV_FB
	(void)lxp_dev_fb_extent(&g_disp_w, &g_disp_h);
#endif
#if LXP_ENABLE_DEV_INPUT_TESTPAD
	g_testpad_t0 = 0;
	g_testpad_last_us = 0;
#endif
	struct lxp_dev dev = {
		.path = "/dev/input/event0",
		.ops = &in_ops,
		.major = 13,
		.minor = 64,
		.size = 0, /* not seekable */
	};
	if (lxp_dev_register(&dev) != 0)
		return;
	/* Prefer the touch provider when its panel is present; the synthetic testpad is the
	 * fallback for QEMU (no touch HW) or a panel that does not probe. Registering
	 * both would let two sources drive one /dev/input/event0 — garbage. */
#if LXP_ENABLE_TOUCH
	const lxp_touch_ops_t *touch = g_lxp_display_ops ? g_lxp_display_ops->touch : NULL;
	if (touch && touch->init() == 0) {
		lxp_dev_tick_register(touch_provider_tick);
		g_touch_ready = 1;
	}
#endif
#if LXP_ENABLE_DEV_INPUT_TESTPAD
	if (!g_touch_ready)
		lxp_dev_tick_register(testpad_tick); /* QEMU synthetic gestures */
#endif
}

void lxp_dev_input_run_end(void)
{
#if LXP_ENABLE_TOUCH
	if (g_touch_ready && g_lxp_display_ops && g_lxp_display_ops->touch)
		g_lxp_display_ops->touch->deinit();
#endif
	g_touch_ready = 0;
	g_touch_last_pressed = 0;
}

#endif /* LXP_ENABLE_DEV_INPUT */
