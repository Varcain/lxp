/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef LXP_ZEPHYR_FAULT_H
#define LXP_ZEPHYR_FAULT_H

#include <stdbool.h>
#include <stdint.h>

/* Cortex-M exception numbers from ICSR.VECTACTIVE. */
enum {
	LXP_HARDFAULT = 3,
	LXP_MEMMANAGE = 4,
	LXP_BUSFAULT = 5,
	LXP_USAGEFAULT = 6,
	LXP_SECUREFAULT = 7,
	LXP_SVCALL = 11,
};

static inline unsigned lxp_zephyr_guest_vector(uint32_t control, uint32_t icsr, uint32_t hfsr,
					       bool secure)
{
	/* CONTROL.nPRIV describes the interrupted thread even in Handler mode.
	 * RETTOBASE excludes faults inside another handler. */
	if (!(control & 1u) || !(icsr & (1u << 11)))
		return 0;

	unsigned vector = icsr & 0x1ffu;
	switch (vector) {
	case LXP_HARDFAULT:
		/* Reject vector-table reads and debug events. */
		return (hfsr & ((1u << 1) | (1u << 31))) ? 0 : vector;
	case LXP_SECUREFAULT:
		return secure ? vector : 0;
	case LXP_MEMMANAGE:
	case LXP_BUSFAULT:
	case LXP_USAGEFAULT:
	case LXP_SVCALL:
		return vector;
	default:
		return 0;
	}
}

static inline bool lxp_zephyr_guest_frame(uint32_t exc_return, uint32_t xpsr)
{
	/* Same-state Thread/PSP return, basic or extended FP frame, stacked IPSR zero. */
	return (exc_return | (1u << 4)) == 0xfffffffdu && !(xpsr & 0x1ffu);
}

/* Zephyr 4.4 Cortex-M svc.S leaves two words at the privileged stack
 * top. Direct syscall rejection can precede recording syscall_frame. */
static inline bool lxp_zephyr_syscall_frame(uint32_t control, uintptr_t top, uintptr_t ssf,
					    uintptr_t recorded)
{
	return (control & 3u) == 2u && top > 8u && ssf == top - 8u &&
	       (!recorded || recorded == ssf);
}

#endif
