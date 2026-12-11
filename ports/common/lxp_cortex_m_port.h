/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Services shared by LXP's Cortex-M OS ports: the engine operations that only
 * read the common configuration, and the checks of that configuration. A port
 * binds the operations directly in its lxp_os_ops_t, calls the checks from its
 * prepare(), and defines g_lxp_cortex_m_port_common. Private to the ports.
 */

#ifndef LXP_CORTEX_M_PORT_H
#define LXP_CORTEX_M_PORT_H

#include <stddef.h>
#include <stdint.h>

#include "lxp/lxp_config.h"
#include "lxp/ports/cortex_m.h"

/* The `.common` of the one port linked into the image; the port defines it. */
extern const lxp_cortex_m_port_common_t *const g_lxp_cortex_m_port_common;

/* Region @p ridx's dynamic pool in @p c and its size: the pool classes carved in order
 * from dynamic_pools, or base + ridx * LXP_DYN_POOL_SIZE without a class table. */
static inline uint8_t *lxp_cortex_m_pool_at(const lxp_cortex_m_port_common_t *c, int ridx,
					    size_t *size)
{
	uint8_t *base = c->dynamic_pools;
	size_t pool = LXP_DYN_POOL_SIZE, index = (size_t)ridx;
	for (size_t i = 0; i < c->pool_class_count; i++) {
		pool = c->pool_classes[i].size;
		if (index < c->pool_classes[i].count)
			break;
		base += pool * c->pool_classes[i].count;
		index -= c->pool_classes[i].count;
	}
	if (size)
		*size = pool;
	return base + index * pool;
}

/* Total bytes of @p c's dynamic pools: the sum of the class table, or
 * LXP_NREG * LXP_DYN_POOL_SIZE without one. */
static inline size_t lxp_cortex_m_pool_bytes(const lxp_cortex_m_port_common_t *c)
{
	size_t bytes = c->pool_class_count ? 0u : (size_t)LXP_NREG * LXP_DYN_POOL_SIZE;
	for (size_t i = 0; i < c->pool_class_count; i++)
		bytes += c->pool_classes[i].size * c->pool_classes[i].count;
	return bytes;
}

/* 1 when @p c's dynamic pools are laid out validly, else 0. A class table must list
 * power-of-two sizes from 32 bytes to LXP_DYN_POOL_SIZE, strictly decreasing, with
 * non-zero counts summing to LXP_NREG, on a base aligned to the first size. Without
 * a table the stride must be LXP_DYN_POOL_SIZE and the count at least LXP_NREG. Either
 * way the pools must not overlap the program regions. */
static inline int lxp_cortex_m_pools_valid(const lxp_cortex_m_port_common_t *c)
{
	if (c->pool_class_count) {
		if (!c->pool_classes)
			return 0;
		size_t regions = 0, previous = SIZE_MAX;
		for (size_t i = 0; i < c->pool_class_count; i++) {
			size_t size = c->pool_classes[i].size, count = c->pool_classes[i].count;
			if (size < 32u || size > LXP_DYN_POOL_SIZE || (size & (size - 1u)) != 0u ||
			    size >= previous || count == 0u || count > LXP_NREG)
				return 0;
			previous = size;
			regions += count;
		}
		if (regions != LXP_NREG ||
		    ((uintptr_t)c->dynamic_pools & (c->pool_classes[0].size - 1u)) != 0u)
			return 0;
	} else if (c->dynamic_pool_stride != LXP_DYN_POOL_SIZE ||
		   c->dynamic_pool_count < LXP_NREG) {
		return 0;
	}
	return c->dynamic_pools &&
	       !lxp_range_overlaps((uintptr_t)c->program_regions,
				   (size_t)LXP_NREG * LXP_PROG_REGION_SIZE,
				   (uintptr_t)c->dynamic_pools, lxp_cortex_m_pool_bytes(c));
}

/* 1 when the common configuration is complete and consistent, else 0. */
int lxp_cortex_m_port_config_valid(void);
/* Read the cache geometry: LXP_OK, or LXP_ERR_NOT_SUPPORTED for a cache hierarchy
 * the port cannot maintain. */
int lxp_cortex_m_port_cache_prepare(void);
/* Run the host's prepare hook, if it has one. */
int lxp_cortex_m_port_host_prepare(void);

/* lxp_os_ops_t operations. */
uint8_t *lxp_cortex_m_port_region(int ridx);
uint8_t *lxp_cortex_m_port_dyn_pool(int ridx, size_t *size);
lxp_exec_capture_t *lxp_cortex_m_port_exec_capture(int sidx);
#if LXP_ENABLE_NETFS_EXEC
uint8_t *lxp_cortex_m_port_exec_stage(size_t *cap);
#endif
int lxp_cortex_m_port_time_us(uint64_t *out);
int lxp_cortex_m_port_time_ns(uint64_t *out);
int lxp_cortex_m_port_mem_stats(struct lxp_mem_stats *out);
const char *lxp_cortex_m_port_system_version(void);
int lxp_cortex_m_port_publish_executable(lxp_region_ref_t address_space, uintptr_t base,
					 size_t len);
int lxp_cortex_m_port_validate_memory_contract(const lxp_cpu_memory_contract_t *declared);

#endif /* LXP_CORTEX_M_PORT_H */
