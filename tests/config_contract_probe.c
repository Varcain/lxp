/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "lxp/lxp_config.h"

/* At the default sizes the dynamic pool is the larger arena, so the mapping
 * table must cover each of its 4 KiB pages. */
_Static_assert(LXP_ARENA_MAX_MAPPINGS == LXP_DYN_POOL_SIZE / 4096u,
	       "the default mapping table must cover the default dynamic pool");

int main(void)
{
	return 0;
}
