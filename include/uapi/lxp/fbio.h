/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Guest ABI: the LXP framebuffer extension ioctl on /dev/fb0. Not a Linux uapi; a
 * guest program built against LXP includes this header instead of copying it. It
 * needs only <stdint.h>, so any C99 guest toolchain can use it.
 */
#ifndef LXP_UAPI_FBIO_H
#define LXP_UAPI_FBIO_H

#include <stdint.h>

/* Copy a framebuffer rectangle in one ioctl, using the CPU if acceleration is unavailable.
 * Source and destination spans must not overlap (EINVAL). EIO means the blit failed.
 * If the accelerator reported the failure, its transfer may still be active. The guest
 * must wait for that transfer to complete before reusing either span. */
#define LXP_FBIO_DMA2D_BLIT 0x46f0ul

struct lxp_fb_blit {
	uint32_t src;	     /* guest address of the source pixels (rect top-left)   */
	uint32_t src_stride; /* bytes per source row                                 */
	uint32_t x, y;	     /* destination top-left in the framebuffer (pixels)     */
	uint32_t w, h;	     /* rectangle size (pixels); RGB565, matches the fb      */
};

#endif /* LXP_UAPI_FBIO_H */
