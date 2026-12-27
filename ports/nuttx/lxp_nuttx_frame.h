/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef LXP_NUTTX_FRAME_H
#define LXP_NUTTX_FRAME_H

#include <stdint.h>

#define LXP_NUTTX_STACKALIGN (1u << 9)

/* NuttX REG_SP points just past the hardware frame, below any alignment word. */
static inline uint32_t lxp_nuttx_guest_sp(uint32_t frame_end, uint32_t xpsr)
{
	return frame_end + ((xpsr & LXP_NUTTX_STACKALIGN) ? 4u : 0u);
}

static inline uint32_t lxp_nuttx_frame_end(uint32_t sp)
{
	return sp & ~7u;
}

static inline uint32_t lxp_nuttx_frame_xpsr(uint32_t sp, uint32_t xpsr)
{
	return (xpsr & ~LXP_NUTTX_STACKALIGN) | (1u << 24) |
	       ((sp & 4u) ? LXP_NUTTX_STACKALIGN : 0u);
}

#endif
