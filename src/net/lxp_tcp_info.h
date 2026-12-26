/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef LXP_TCP_INFO_H
#define LXP_TCP_INFO_H

#include <stdint.h>
#include <stddef.h>

/* Linux tcp_info prefix and extensions used by the ARM guest. Unreported
 * fields occupy explicit gaps. Older kernels and callers use shorter prefixes. */
struct lxp_linux_tcp_info {
	uint8_t state;
	uint8_t gap1[15];
	uint32_t snd_mss;
	uint8_t gap2[40];
	uint32_t pmtu;
	uint8_t gap3[4];
	uint32_t rtt, rttvar;
	uint8_t gap4[4];
	uint32_t snd_cwnd;
	uint8_t gap5[16];
	uint32_t total_retrans;
	uint8_t gap6[116];
	uint32_t reord_seen;
	uint8_t gap7[4];
	uint32_t snd_wnd;
	uint8_t tail[48];
};

_Static_assert(offsetof(struct lxp_linux_tcp_info, snd_mss) == 16, "snd_mss");
_Static_assert(offsetof(struct lxp_linux_tcp_info, pmtu) == 60, "pmtu");
_Static_assert(offsetof(struct lxp_linux_tcp_info, rtt) == 68, "rtt");
_Static_assert(offsetof(struct lxp_linux_tcp_info, rttvar) == 72, "rttvar");
_Static_assert(offsetof(struct lxp_linux_tcp_info, snd_cwnd) == 80, "snd_cwnd");
_Static_assert(offsetof(struct lxp_linux_tcp_info, total_retrans) == 100, "total_retrans");
_Static_assert(offsetof(struct lxp_linux_tcp_info, reord_seen) == 220, "reord_seen");
_Static_assert(offsetof(struct lxp_linux_tcp_info, snd_wnd) == 228, "snd_wnd");
_Static_assert(sizeof(struct lxp_linux_tcp_info) == 280, "tcp_info");

#endif
