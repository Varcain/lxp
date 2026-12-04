/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * /dev/fb0 framebuffer class driver: exposes the display provider as a Linux fbdev so
 * a stock LVGL fbdev program (lv_linux_fbdev, LV_LINUX_FBDEV_MMAP=0) can render
 * under the personality — FBIOGET_*SCREENINFO to size the panel, then pwrite()
 * scanlines. Writes copy into the provider buffer with aligned 16/32-bit accesses only
 * (some host mappings are Device-typed outside a program region, so an unaligned
 * access would UsageFault); the run-loop tick presents.
 */

#include "lxp/lxp_config.h"

#if LXP_ENABLE_DEV_FB

#include "lxp/lxp_port.h"
#include "dev/lxp_dev.h"
#include "lxp/lxp_display_ops.h"
#include "proc/lxp_proc.h"
#include "lxp/lxp_types.h"
#include "lxp_uapi.h"
#include "lxp_internal.h"
#include "lxp_provider.h"

#include <string.h>

static lxp_fb_info_t g_fbinfo;
static uint64_t g_fb_present_due_us; /* 0: no present scheduled */
static int g_fb_dirty;
static int g_fb_dirty_x0, g_fb_dirty_y0, g_fb_dirty_x1, g_fb_dirty_y1;

static void fb_mark_dirty(int x, int y, int w, int h)
{
	if (w <= 0 || h <= 0)
		return;
	if (!g_fb_dirty) {
		g_fb_dirty_x0 = x;
		g_fb_dirty_y0 = y;
		g_fb_dirty_x1 = x + w;
		g_fb_dirty_y1 = y + h;
		g_fb_dirty = 1;
		return;
	}
	if (x < g_fb_dirty_x0)
		g_fb_dirty_x0 = x;
	if (y < g_fb_dirty_y0)
		g_fb_dirty_y0 = y;
	if (x + w > g_fb_dirty_x1)
		g_fb_dirty_x1 = x + w;
	if (y + h > g_fb_dirty_y1)
		g_fb_dirty_y1 = y + h;
}

/* Copy `len` bytes with aligned 16/32-bit accesses only: words when both ends share
 * their alignment mod 4, else halfwords when both are even (RGB565 pixels at even byte
 * offsets), else byte-by-byte. Never memcpy, which may access unaligned words. */
static void fb_copy(uint8_t *dst, const uint8_t *src, size_t len)
{
	if ((((uintptr_t)dst | (uintptr_t)src | len) & 1u) != 0) {
		for (size_t i = 0; i < len; i++)
			dst[i] = src[i];
		return;
	}
	uint16_t *d = (uint16_t *)dst;
	const uint16_t *s = (const uint16_t *)src;
	if ((((uintptr_t)dst ^ (uintptr_t)src) & 3u) == 0) {
		if (((uintptr_t)d & 2u) && len) {
			*d++ = *s++;
			len -= 2;
		}
		uint32_t *dw = (uint32_t *)d;
		const uint32_t *sw = (const uint32_t *)s;
		for (; len >= 4; len -= 4)
			*dw++ = *sw++;
		d = (uint16_t *)dw;
		s = (const uint16_t *)sw;
	}
	for (; len; len -= 2)
		*d++ = *s++;
}

static long fb_read(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, void *buf,
		    size_t len)
{
	uint8_t *fb = g_lxp_display_ops->fb->get_buffer();
	if (!fb || o->pos >= d->size)
		return 0; /* EOF at/after the buffer end */
	size_t n = d->size - o->pos;
	if (n > len)
		n = len;
	if (!lxp_guest_access_ok(p, buf, n, 1))
		return -LXP_EFAULT;
	fb_copy(buf, fb + o->pos, n);
	o->pos += (uint32_t)n;
	return (long)n;
}

static long fb_write(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p,
		     const void *buf, size_t len)
{
	uint8_t *fb = g_lxp_display_ops->fb->get_buffer();
	if (!fb || o->pos >= d->size)
		return -LXP_EFBIG; /* a write past the framebuffer end */
	size_t n = d->size - o->pos;
	if (n > len)
		n = len;
	if (!lxp_guest_access_ok(p, buf, n, 0))
		return -LXP_EFAULT;
	fb_copy(fb + o->pos, buf, n);
	/* Flush every row [pos, pos+n) touched. The row count must include the intra-row start
	 * offset — ceil(n/stride) undercounts by a row when the write starts mid-row and crosses
	 * a boundary, leaving that last row stale on a port that uploads only the given rect. */
	uint32_t stride = g_fbinfo.stride_bytes;
	int y0 = (int)(o->pos / stride);
	int rows = (int)((o->pos % stride + n + stride - 1) / stride);
	fb_mark_dirty(0, y0, g_fbinfo.width, rows);
	o->pos += (uint32_t)n;
	return (long)n;
}

static void fill_vinfo(struct lxp_fb_var_screeninfo *v)
{
	memset(v, 0, sizeof(*v));
	v->xres = v->xres_virtual = g_fbinfo.width;
	v->yres = v->yres_virtual = g_fbinfo.height;
	v->bits_per_pixel = 16;
	/* RGB565 channel positions. */
	v->red.offset = 11;
	v->red.length = 5;
	v->green.offset = 5;
	v->green.length = 6;
	v->blue.offset = 0;
	v->blue.length = 5;
}

static void fill_finfo(struct lxp_fb_fix_screeninfo *f)
{
	memset(f, 0, sizeof(*f));
	const char *id = lxp_identity().fb_id;
	size_t len = strlen(id);
	memcpy(f->id, id, len < sizeof(f->id) ? len : sizeof(f->id) - 1u); /* keeps a NUL */
	f->smem_start = (uint32_t)(uintptr_t)g_lxp_display_ops->fb->get_buffer();
	f->smem_len = g_fbinfo.smem_len;
	f->type = LXP_FB_TYPE_PACKED_PIXELS;
	f->visual = LXP_FB_VISUAL_TRUECOLOR;
	f->line_length = g_fbinfo.stride_bytes;
}

static long fb_ioctl(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p,
		     unsigned long cmd, unsigned long arg)
{
	(void)d;
	switch (cmd) {
	case LXP_FBIOGET_VSCREENINFO: {
		struct lxp_fb_var_screeninfo v;
		fill_vinfo(&v);
		return lxp_copy_to_guest(p, (uintptr_t)arg, &v, sizeof(v));
	}
	case LXP_FBIOGET_FSCREENINFO: {
		struct lxp_fb_fix_screeninfo f;
		fill_finfo(&f);
		return lxp_copy_to_guest(p, (uintptr_t)arg, &f, sizeof(f));
	}
	case LXP_FBIOPUT_VSCREENINFO: {
		/* Accept iff the requested geometry matches ours (busybox fbset / LVGL's
		 * force-refresh do GET-modify-PUT); we run a single fixed mode. */
		struct lxp_fb_var_screeninfo v;
		if (lxp_copy_from_guest(p, &v, (uintptr_t)arg, sizeof(v)) != 0)
			return -LXP_EFAULT;
		if (v.xres != g_fbinfo.width || v.yres != g_fbinfo.height ||
		    v.bits_per_pixel != 16)
			return -LXP_EINVAL;
		return 0;
	}
	case LXP_FBIOBLANK:
		return 0; /* no power management; always on */
	case LXP_FBIOPAN_DISPLAY:
		return -LXP_EINVAL; /* no hardware panning */
	case LXP_FBIO_DMA2D_BLIT: {
		/* Validate both spans before submitting the copy. Use the CPU if DMA2D is
		 * absent or unsupported. Other submit failures may leave DMA running. */
		int mode = o->oflags & LXP_O_ACCMODE;
		if (mode != LXP_O_WRONLY && mode != LXP_O_RDWR)
			return -LXP_EBADF;
		struct lxp_fb_blit b;
		if (lxp_copy_from_guest(p, &b, (uintptr_t)arg, sizeof(b)) != 0)
			return -LXP_EFAULT;
		const uint32_t bpp = 2; /* RGB565 framebuffer (see fill_vinfo) */
		if (!b.w || b.w > g_fbinfo.width || b.x > g_fbinfo.width - b.w ||
		    !b.h || b.h > g_fbinfo.height || b.y > g_fbinfo.height - b.h ||
		    (b.src_stride & 1u) || b.src_stride < b.w * bpp)
			return -LXP_EINVAL;
		uint32_t row_bytes = b.w * bpp;
		uint64_t src_span = (uint64_t)(b.h - 1) * b.src_stride + row_bytes;
		const uint8_t *src = (const uint8_t *)(uintptr_t)b.src;
		if (src_span > UINT32_MAX || b.src + src_span - 1 > UINT32_MAX ||
		    !lxp_guest_access_ok(p, src, (size_t)src_span, 0))
			return -LXP_EFAULT;
		uint8_t *fb = g_lxp_display_ops->fb->get_buffer();
		if (!fb)
			return -LXP_EIO;
		uint32_t fb_stride = g_fbinfo.stride_bytes;
		uint8_t *dst = fb + (b.y * fb_stride + b.x * bpp);
		uint64_t dst_end = (uint64_t)(uintptr_t)dst + (b.h - 1) * fb_stride + row_bytes;
		if (b.src < dst_end && (uintptr_t)dst < b.src + src_span)
			return -LXP_EINVAL;

		int result = LXP_ERR_NOT_SUPPORTED;
		if (g_lxp_display_ops->dma2d) {
			lxp_dma2d_op_t op = {
				.mode = LXP_DMA2D_M2M,
				.w = b.w,
				.h = b.h,
				.out_addr = (uintptr_t)dst,
				.out_offset = fb_stride / bpp - b.w,
				.out_cf = LXP_DMA2D_CF_RGB565,
				.fg_addr = b.src,
				.fg_offset = b.src_stride / bpp - b.w,
				.fg_cf = LXP_DMA2D_CF_RGB565,
			};
			result = g_lxp_display_ops->dma2d->submit(&op);
		}
		if (result == LXP_ERR_NOT_SUPPORTED) {
			for (uint32_t r = 0; r < b.h; r++)
				fb_copy(dst + r * fb_stride, src + r * b.src_stride, row_bytes);
		} else if (result != LXP_OK) {
			return -LXP_EIO;
		}
		fb_mark_dirty((int)b.x, (int)b.y, (int)b.w, (int)b.h);
		return 0;
	}
	default:
		return -LXP_ENOTTY;
	}
}

static unsigned fb_poll(struct lxp_dev *d, struct lxp_dev_open *o)
{
	(void)d;
	(void)o;
	return LXP_POLLOUT; /* always writable, never readable-blocking */
}

/* mmap(2): hand the guest the framebuffer itself, so a stock LVGL fbdev program
 * with LV_LINUX_FBDEV_MMAP=1 writes pixels straight into it — replacing ~272 per-row
 * pwrite syscalls/frame with a userspace memcpy. Normal-NC: the guest's stores reach
 * SDRAM directly for the LTDC's continuous scanout, with no cache maintenance. The
 * run-loop coordinator installs the actual MPU region (eng->memory.map_device). */
static long fb_mmap(struct lxp_dev *d, struct lxp_dev_open *o, lxp_proc_t *p, size_t len,
		    uint32_t pgoff, uintptr_t *phys, unsigned *attrs)
{
	(void)o;
	(void)p;
	uint8_t *fb = g_lxp_display_ops->fb->get_buffer();
	if (!fb || pgoff != 0 || len > d->size)
		return -LXP_EINVAL;
	*phys = (uintptr_t)fb;
	*attrs = LXP_MAP_NC;
	return 0;
}

static const struct lxp_dev_ops fb_ops = {
	.read = fb_read,
	.write = fb_write,
	.ioctl = fb_ioctl,
	.poll = fb_poll,
	.mmap = fb_mmap,
};

/* Present 16 ms after the first write since the last present, like Linux fbdev
 * deferred I/O: a redraw's writes land in one present, and every frame of a
 * program drawing up to 60 times a second is shown. Runs on the coordinator. */
#define FB_PRESENT_DELAY_US 16000ull

static uint64_t fb_tick(uint64_t now_us)
{
	if (!g_fb_dirty)
		return UINT64_MAX;
	if (!g_fb_present_due_us)
		g_fb_present_due_us = now_us + FB_PRESENT_DELAY_US;
	if (now_us < g_fb_present_due_us)
		return g_fb_present_due_us;
	g_fb_present_due_us = 0;
	int x = g_fb_dirty_x0;
	int y = g_fb_dirty_y0;
	int w = g_fb_dirty_x1 - x;
	int h = g_fb_dirty_y1 - y;
	g_fb_dirty = 0;
	g_lxp_display_ops->fb->present(x, y, w, h);
	return UINT64_MAX;
}

int lxp_dev_fb_extent(int *width, int *height)
{
	if (g_fbinfo.width == 0u || g_fbinfo.height == 0u)
		return -1;
	*width = g_fbinfo.width;
	*height = g_fbinfo.height;
	return 0;
}

void lxp_dev_autoreg_fb(void)
{
	memset(&g_fbinfo, 0, sizeof(g_fbinfo));
	g_fb_present_due_us = 0;
	g_fb_dirty = 0;
	if (!g_lxp_display_ops || !g_lxp_display_ops->fb || g_lxp_display_ops->fb->init() != 0)
		return; /* no display on this board (e.g. an521) → /dev/fb0 absent */
	if (g_lxp_display_ops->fb->get_info(&g_fbinfo) != 0)
		return;
	struct lxp_dev dev = {
		.path = "/dev/fb0",
		.ops = &fb_ops,
		.major = 29,
		.minor = 0,
		.size = g_fbinfo.smem_len,
	};
	if (lxp_dev_register(&dev) == 0)
		lxp_dev_tick_register(fb_tick);
}

#endif /* LXP_ENABLE_DEV_FB */
