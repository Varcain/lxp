/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Host tests for pure Cortex-M port calculations.
 */

#include "../framework/lxp_test.h"

#include "lxp/arch/cortex_m_cache.h"
#include "lxp/arch/cortex_m_mpu.h"
#include "lxp/arch/cortex_m_scb.h"
#include "../../ports/common/lxp_cortex_m_port.h"
#include "../../ports/nuttx/lxp_nuttx_frame.h"
#include "../../ports/zephyr/lxp_zephyr_fault.h"

static void test_nuttx_exception_stack(void **state)
{
	(void)state;
	const uint32_t end = 0x20001000u, align = 1u << 9, flags = 0xa0000400u;
	const uint32_t thumb = flags | (1u << 24);
	assert_int_equal(lxp_nuttx_guest_sp(end, thumb), end);
	assert_int_equal(lxp_nuttx_guest_sp(end, thumb | align), end + 4);
	/* A clone can switch to a stack with the opposite alignment. */
	for (uint32_t pad = 0; pad <= 4; pad += 4) {
		uint32_t sp = end + pad;
		uint32_t xpsr = lxp_nuttx_frame_xpsr(sp, pad ? flags : flags | align);
		assert_int_equal(xpsr, pad ? thumb | align : thumb);
		assert_int_equal(lxp_nuttx_frame_end(sp), end);
		assert_int_equal(lxp_nuttx_guest_sp(lxp_nuttx_frame_end(sp), xpsr), sp);
	}
}

static void test_zephyr_fault_origin(void **state)
{
	(void)state;
	const uint32_t base = 1u << 11;
	const unsigned candidates[] = {3, 4, 5, 6, 11};
	for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
		unsigned vector = candidates[i];
		assert_int_equal(lxp_zephyr_guest_vector(1, base | vector, 0, false), vector);
		/* Privileged guest startup and a nested fault inside a handler. */
		assert_false(lxp_zephyr_guest_vector(2, base | vector, 0, false));
		assert_false(lxp_zephyr_guest_vector(1, vector, 0, false));
	}

	const unsigned other[] = {0, 2, 7, 12, 14, 15, 16, 260};
	for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++)
		assert_false(lxp_zephyr_guest_vector(1, base | other[i], 0, false));
	assert_int_equal(lxp_zephyr_guest_vector(1, base | 7, 0, true), 7);
	assert_false(lxp_zephyr_guest_vector(1, base | 3, 2, false));
	assert_false(lxp_zephyr_guest_vector(1, base | 3, 0x80000000u, false));
	assert_int_equal(lxp_zephyr_guest_vector(1, base | 3, 0x40000000u, false), 3);
}

static void test_zephyr_fault_frame(void **state)
{
	(void)state;
	assert_true(lxp_zephyr_guest_frame(0xfffffffdu, 0x01000000u));
	assert_true(lxp_zephyr_guest_frame(0xffffffedu, 0x01000000u));
	assert_false(lxp_zephyr_guest_frame(0xfffffffdu, 11));	/* stacked SVCall */
	assert_false(lxp_zephyr_guest_frame(0xfffffffdu, 256)); /* stacked IRQ */
	assert_false(lxp_zephyr_guest_frame(0xfffffff9u, 0));	/* Thread/MSP */
	assert_false(lxp_zephyr_guest_frame(0xfffffff5u, 0));	/* Handler */
	assert_false(lxp_zephyr_guest_frame(0xffffffffu, 0));	/* reserved bit */
	assert_false(lxp_zephyr_guest_frame(0xfdu, 0));
	assert_false(lxp_zephyr_guest_frame(0, 0));
}

static void test_zephyr_native_syscall_frame(void **state)
{
	(void)state;
	const uintptr_t top = 0x20001000u, ssf = top - 8u;
	assert_true(lxp_zephyr_syscall_frame(2, top, ssf, 0));
	assert_true(lxp_zephyr_syscall_frame(6, top, ssf, ssf)); /* FP active */
	assert_false(lxp_zephyr_syscall_frame(0, top, ssf, 0));	 /* MSP */
	assert_false(lxp_zephyr_syscall_frame(3, top, ssf, 0));	 /* unprivileged */
	assert_false(lxp_zephyr_syscall_frame(2, top, 0, 0));
	assert_false(lxp_zephyr_syscall_frame(2, top, ssf + 4, ssf + 4));
	assert_false(lxp_zephyr_syscall_frame(2, top, ssf, ssf - 4));
	assert_false(lxp_zephyr_syscall_frame(2, 8, 0, 0));
}

static uint32_t ccsidr(size_t line_size, size_t ways, size_t sets)
{
	unsigned line_field = 0u;
	for (size_t n = line_size; n > 16u; n >>= 1u)
		line_field++;
	return (uint32_t)line_field | ((uint32_t)(ways - 1u) << 3) |
	       ((uint32_t)(sets - 1u) << 13);
}

static void test_cache_shapes(void **state)
{
	(void)state;
	struct lxp_cortex_m_cache_shape shape;

	assert_int_equal(lxp_cortex_m_cache_shape_decode(ccsidr(32u, 4u, 32u), &shape), 0);
	assert_int_equal(shape.line_size, 32u);
	assert_int_equal(shape.ways, 4u);
	assert_int_equal(shape.sets, 32u);
	assert_int_equal(shape.size, 4u * 1024u);

	assert_int_equal(lxp_cortex_m_cache_shape_decode(ccsidr(32u, 2u, 64u), &shape), 0);
	assert_int_equal(shape.line_size, 32u);
	assert_int_equal(shape.ways, 2u);
	assert_int_equal(shape.sets, 64u);
	assert_int_equal(shape.size, 4u * 1024u);

	assert_int_equal(lxp_cortex_m_cache_shape_decode(ccsidr(16u, 1u, 1u), &shape), 0);
	assert_int_equal(shape.line_size, 16u);
	assert_int_equal(shape.size, 16u);
	assert_int_equal(lxp_cortex_m_cache_shape_decode(ccsidr(64u, 8u, 64u), &shape), 0);
	assert_int_equal(shape.line_size, 64u);
	assert_int_equal(shape.size, 32u * 1024u);
	assert_int_equal(lxp_cortex_m_cache_shape_decode(0u, NULL), -1);
}

static void test_line_span_rounds_outward(void **state)
{
	(void)state;
	struct lxp_cortex_m_cache_line_span span;

	assert_int_equal(lxp_cortex_m_cache_line_span(0x1003u, 64u, 32u, &span), 0);
	assert_int_equal(span.first, 0x1000u);
	assert_int_equal(span.count, 3u);
	assert_int_equal(lxp_cortex_m_cache_line_span(0x1000u, 32u, 32u, &span), 0);
	assert_int_equal(span.first, 0x1000u);
	assert_int_equal(span.count, 1u);
}

static void test_line_span_rejects_invalid_ranges(void **state)
{
	(void)state;
	struct lxp_cortex_m_cache_line_span span;

	assert_int_equal(lxp_cortex_m_cache_line_span(0u, 0u, 32u, &span), -1);
	assert_int_equal(lxp_cortex_m_cache_line_span(0u, 1u, 0u, &span), -1);
	assert_int_equal(lxp_cortex_m_cache_line_span(0u, 1u, 24u, &span), -1);
	assert_int_equal(lxp_cortex_m_cache_line_span(UINTPTR_MAX - 7u, 10u, 32u, &span), -1);
	assert_int_equal(lxp_cortex_m_cache_line_span(0u, 1u, 32u, NULL), -1);
}

static uint32_t rasr(unsigned log2_size, uint8_t subregions, uint8_t texscb, uint8_t access,
		     uint8_t execute_never)
{
	return 1u | ((log2_size - 1u) << 1) | ((uint32_t)subregions << 8) |
	       ((uint32_t)texscb << 16) | ((uint32_t)access << 24) |
	       ((uint32_t)execute_never << 28);
}

static void test_mpu_region_decode_and_match(void **state)
{
	(void)state;
	struct lxp_cortex_m_mpu_region region;

	assert_int_equal(lxp_cortex_m_mpu_region_decode(
				  0xc0000001u, rasr(23u, 1u, 0x0bu, 1u, 1u), &region),
			 0);
	assert_int_equal(region.base, 0xc0000000u);
	assert_int_equal(region.size, 8u * 1024u * 1024u);
	assert_int_equal(region.subregion_disable, 1u);
	assert_int_equal(region.texscb, 0x0bu);
	assert_int_equal(region.access, 1u);
	assert_int_equal(region.execute_never, 1u);
	assert_true(lxp_cortex_m_mpu_region_matches(
		&region, 0xc0000000u, 8u * 1024u * 1024u, 1u, 0x0bu, 1u, 1u));
	assert_false(lxp_cortex_m_mpu_region_matches(
		&region, 0xc0000000u, 8u * 1024u * 1024u, 0u, 0x0bu, 1u, 1u));
}

static void test_mpu_subregion_ranges(void **state)
{
	(void)state;
	struct lxp_cortex_m_mpu_region region;
	assert_int_equal(lxp_cortex_m_mpu_region_decode(
				  0xc0000000u, rasr(23u, 1u, 0x0bu, 1u, 1u), &region),
			 0);

	assert_false(lxp_cortex_m_mpu_region_contains(&region, 0xc0000000u, 0x1000u));
	assert_false(lxp_cortex_m_mpu_region_overlaps_enabled(&region, 0xc0000000u, 0x100000u));
	assert_true(lxp_cortex_m_mpu_region_contains(&region, 0xc0100000u, 0x700000u));
	assert_true(lxp_cortex_m_mpu_region_overlaps_enabled(&region, 0xc00ff000u, 0x2000u));
	assert_false(lxp_cortex_m_mpu_region_contains(&region, 0xc00ff000u, 0x2000u));
}

static void test_mpu_rejects_invalid_descriptors_and_ranges(void **state)
{
	(void)state;
	struct lxp_cortex_m_mpu_region region;
	assert_int_equal(lxp_cortex_m_mpu_region_decode(0u, 1u | (3u << 1), &region), -1);
	assert_int_equal(lxp_cortex_m_mpu_region_decode(0u, 0u, &region), 0);
	assert_false(lxp_cortex_m_mpu_region_contains(&region, 0u, 1u));
	assert_int_equal(lxp_cortex_m_mpu_region_decode(0u, 0u, NULL), -1);
}

static void test_mpu_effective_mapping_rejects_higher_overlay(void **state)
{
	(void)state;
	const struct lxp_cortex_m_mpu_expectation expected = {
		.base = 0xc0100000u,
		.size = 256u * 1024u,
		.texscb = 0x0bu,
		.access = 3u,
		.execute_never = 1u,
	};
	struct lxp_cortex_m_mpu_snapshot snapshot = {
		.ctrl = LXP_CORTEX_M_MPU_CTRL_ENABLE | LXP_CORTEX_M_MPU_CTRL_PRIVDEFENA,
		.count = 8u,
	};
	assert_int_equal(lxp_cortex_m_mpu_region_decode(
				  0xc0100000u, rasr(18u, 0u, 0x0bu, 3u, 1u),
				  &snapshot.regions[2]),
			 0);
	assert_true(lxp_cortex_m_mpu_descriptor_matches(
		0xc0100000u, rasr(18u, 0u, 0x0bu, 3u, 1u), &expected));
	assert_true(lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &expected));

	/* A higher-numbered stale region wins even while region 2 is correct. */
	assert_int_equal(lxp_cortex_m_mpu_region_decode(
				  0xc0100000u, rasr(18u, 0u, 0x08u, 3u, 1u),
				  &snapshot.regions[5]),
			 0);
	assert_false(lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &expected));
	snapshot.regions[5].enabled = 0u;
	assert_true(lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, &expected));
	assert_false(lxp_cortex_m_mpu_snapshot_effective_matches(NULL, &expected));
	assert_false(lxp_cortex_m_mpu_snapshot_effective_matches(&snapshot, NULL));
}

/* The fault address comes from the register CFSR vouches for, MMFAR first. */
static void test_mpu_snapshot_region_holds_what_was_programmed(void **state)
{
	(void)state;
	const uint32_t base = 0xc0100000u;
	const uint32_t pool = rasr(18u, 0u, 0x0bu, 3u, 1u);
	struct lxp_cortex_m_mpu_snapshot snapshot = {
		.ctrl = LXP_CORTEX_M_MPU_CTRL_ENABLE,
		.count = 8u,
	};
	assert_int_equal(lxp_cortex_m_mpu_region_decode(base, pool, &snapshot.regions[2]), 0);
	assert_true(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 2u, base, pool, 1));

	/* Other attributes, or another region number, are not what was programmed. */
	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 2u, base,
							    rasr(18u, 0u, 0x08u, 3u, 1u), 0));
	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 3u, base, pool, 0));

	/* A disabled descriptor requires the live region to be disabled. */
	assert_true(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 3u, 0u, 0u, 0));
	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 2u, 0u, 0u, 0));

	/* A higher-numbered overlay leaves region 2 in place but no longer effective. */
	assert_int_equal(lxp_cortex_m_mpu_region_decode(base, rasr(18u, 0u, 0x08u, 3u, 1u),
							&snapshot.regions[5]),
			 0);
	assert_true(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 2u, base, pool, 0));
	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 2u, base, pool, 1));

	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(&snapshot, 8u, 0u, 0u, 0));
	assert_false(lxp_cortex_m_mpu_snapshot_region_holds(NULL, 2u, base, pool, 0));
}

static void test_scb_fault_address_follows_cfsr(void **state)
{
	(void)state;
	struct lxp_cortex_m_fault_status s = {.mmfar = 0x20001000u, .bfar = 0x40000000u};
	assert_int_equal(lxp_cortex_m_fault_address(&s), 0u);
	s.cfsr = LXP_CORTEX_M_SCB_CFSR_BFARVALID;
	assert_int_equal(lxp_cortex_m_fault_address(&s), 0x40000000u);
	s.cfsr |= LXP_CORTEX_M_SCB_CFSR_MMARVALID;
	assert_int_equal(lxp_cortex_m_fault_address(&s), 0x20001000u);
}

/* Every encodable size round-trips through the decoder with its attributes intact. */
static void test_mpu_rasr_encodes_what_decode_reads(void **state)
{
	(void)state;
	for (unsigned log2 = 5u; log2 <= 32u; log2++) {
		uint64_t size = UINT64_C(1) << log2;
		struct lxp_cortex_m_mpu_region r;
		assert_int_equal(lxp_cortex_m_mpu_rasr_size(size), 1u | ((log2 - 1u) << 1));
		uint32_t rasr = lxp_cortex_m_mpu_rasr(size, 3u, 0x0bu, 1, 0x81u);
		assert_int_equal(lxp_cortex_m_mpu_region_decode(0u, rasr, &r), 0);
		assert_true(r.enabled);
		assert_true(r.size == size);
		assert_int_equal(r.access, 3u);
		assert_int_equal(r.texscb, 0x0bu);
		assert_int_equal(r.execute_never, 1u);
		assert_int_equal(r.subregion_disable, 0x81u);
	}
	assert_int_equal(lxp_cortex_m_mpu_rasr(16u, 3u, 0u, 0, 0u), 0u);
	assert_int_equal(lxp_cortex_m_mpu_rasr(48u, 3u, 0u, 0, 0u), 0u);
	assert_int_equal(lxp_cortex_m_mpu_rasr(UINT64_C(1) << 33, 3u, 0u, 0, 0u), 0u);
	assert_int_equal(lxp_cortex_m_mpu_rasr_size(16u), 0u);
	assert_int_equal(lxp_cortex_m_mpu_rasr_size(48u), 0u);
	assert_int_equal(lxp_cortex_m_mpu_rasr_size(UINT64_C(1) << 33), 0u);
	/* A 256 KiB read/write normal-memory region, bit by bit. */
	assert_int_equal(lxp_cortex_m_mpu_rasr(0x40000u, 3u, 0x06u, 0, 0u),
			 1u | (17u << 1) | (0x06u << 16) | (3u << 24));
}

/* A device mapping is one region over exactly the requested range, or refused. */
static void test_mpu_region_exact_refuses_rounding(void **state)
{
	(void)state;
	assert_true(lxp_cortex_m_mpu_region_exact(0x20000000u, 32u));
	assert_true(lxp_cortex_m_mpu_region_exact(0xc0000000u, 0x40000u));
	/* Not a power of two, an unaligned base, and below the 32-byte minimum. */
	assert_false(lxp_cortex_m_mpu_region_exact(0xc0000000u, 261120u));
	assert_false(lxp_cortex_m_mpu_region_exact(0x20000020u, 64u));
	assert_false(lxp_cortex_m_mpu_region_exact(0x20000000u, 16u));
	assert_false(lxp_cortex_m_mpu_region_exact(0x20000000u, 0u));
}

#define BIG_POOL LXP_DYN_POOL_SIZE
#define SMALL_POOL (LXP_DYN_POOL_SIZE / 4u)
#define POOL_BASE 0x20000000u

static lxp_cortex_m_port_common_t pool_config(const lxp_cortex_m_pool_class_t *classes, size_t n,
					      uintptr_t base)
{
	return (lxp_cortex_m_port_common_t){
		.program_regions = (uint8_t *)(uintptr_t)0x10000000u,
		.dynamic_pools = (uint8_t *)base,
		.pool_classes = classes,
		.pool_class_count = n,
	};
}

/* One big pool then small ones, or two mid-size pools then small ones: each region's pool
 * follows the previous, aligned to its own size. */
static void test_pool_classes_carve_largest_first(void **state)
{
	(void)state;
	const lxp_cortex_m_pool_class_t classes[] = {{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}};
	lxp_cortex_m_port_common_t c = pool_config(classes, 2, POOL_BASE);
	assert_true(lxp_cortex_m_pools_valid(&c));
	for (int r = 0; r < LXP_NREG; r++) {
		size_t size = 0;
		uintptr_t at = (uintptr_t)lxp_cortex_m_pool_at(&c, r, &size);
		assert_int_equal(at,
				 r == 0 ? POOL_BASE : POOL_BASE + BIG_POOL + (r - 1) * SMALL_POOL);
		assert_int_equal(size, r == 0 ? BIG_POOL : SMALL_POOL);
		assert_int_equal(at & (size - 1u), 0);
	}
	/* The table's window ends just below the programs; LXP_NREG big pools would not. */
	c = pool_config(classes, 2, 0x10000000u - 3u * BIG_POOL);
	assert_true(lxp_cortex_m_pools_valid(&c));

	const lxp_cortex_m_pool_class_t mid[] = {{2u * SMALL_POOL, 2}, {SMALL_POOL, LXP_NREG - 2}};
	c = pool_config(mid, 2, POOL_BASE);
	assert_true(lxp_cortex_m_pools_valid(&c));
	size_t size = 0;
	assert_int_equal((uintptr_t)lxp_cortex_m_pool_at(&c, 2, &size),
			 POOL_BASE + 4u * SMALL_POOL);
	assert_int_equal(size, SMALL_POOL);
}

static void test_pool_classes_reject_bad_tables(void **state)
{
	(void)state;
	static const struct {
		lxp_cortex_m_pool_class_t classes[2];
		uintptr_t base;
	} bad[] = {
		{{{SMALL_POOL, LXP_NREG - 1}, {BIG_POOL, 1}}, POOL_BASE},      /* ascending */
		{{{SMALL_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}}, POOL_BASE},    /* equal sizes */
		{{{BIG_POOL, 1}, {3u * SMALL_POOL, LXP_NREG - 1}}, POOL_BASE}, /* not pow2 */
		{{{BIG_POOL, 1}, {16u, LXP_NREG - 1}}, POOL_BASE},	       /* below 32 */
		{{{2u * BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}}, POOL_BASE}, /* too big */
		{{{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 2}}, POOL_BASE},      /* too few */
		{{{BIG_POOL, 0}, {SMALL_POOL, LXP_NREG}}, POOL_BASE},	       /* zero count */
		{{{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}},
		 POOL_BASE + SMALL_POOL},				    /* misaligned */
		{{{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}}, 0x10000000u}, /* on the programs */
		{{{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}},
		 0x10000000u - 2u * BIG_POOL}, /* tail on the programs */
		{{{BIG_POOL, SIZE_MAX}, {SMALL_POOL, LXP_NREG + 1}}, POOL_BASE}, /* count wraps */
		{{{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}}, 0u},		 /* no pools */
	};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		lxp_cortex_m_port_common_t c = pool_config(bad[i].classes, 2, bad[i].base);
		if (lxp_cortex_m_pools_valid(&c))
			fail_msg("bad table %zu accepted", i);
	}
	lxp_cortex_m_port_common_t null_table = pool_config(NULL, 2, POOL_BASE);
	assert_false(lxp_cortex_m_pools_valid(&null_table));
}

/* Without a class table the pools keep the fixed LXP_DYN_POOL_SIZE layout and checks;
 * a 32-byte-aligned base stays accepted. */
static void test_pools_without_classes_keep_the_fixed_layout(void **state)
{
	(void)state;
	lxp_cortex_m_port_common_t c = pool_config(NULL, 0, POOL_BASE + 32u);
	c.dynamic_pool_stride = LXP_DYN_POOL_SIZE;
	c.dynamic_pool_count = LXP_NREG;
	assert_true(lxp_cortex_m_pools_valid(&c));
	for (int r = 0; r < LXP_NREG; r++) {
		size_t size = 0;
		assert_int_equal((uintptr_t)lxp_cortex_m_pool_at(&c, r, &size),
				 POOL_BASE + 32u + (size_t)r * LXP_DYN_POOL_SIZE);
		assert_int_equal(size, LXP_DYN_POOL_SIZE);
	}
	c.dynamic_pool_count = LXP_NREG - 1;
	assert_false(lxp_cortex_m_pools_valid(&c));
	c.dynamic_pool_count = LXP_NREG;
	c.dynamic_pool_stride = SMALL_POOL;
	assert_false(lxp_cortex_m_pools_valid(&c));
}

/* The pool total is the table's sum, which ports use to contain the pools in their window;
 * without a table it stays LXP_NREG uniform pools. */
static void test_pool_bytes_sum_the_classes(void **state)
{
	(void)state;
	lxp_cortex_m_port_common_t c = pool_config(NULL, 0, POOL_BASE);
	assert_int_equal(lxp_cortex_m_pool_bytes(&c), (size_t)LXP_NREG * LXP_DYN_POOL_SIZE);

	const lxp_cortex_m_pool_class_t two[] = {{BIG_POOL, 1}, {SMALL_POOL, LXP_NREG - 1}};
	c = pool_config(two, 2, POOL_BASE);
	assert_int_equal(lxp_cortex_m_pool_bytes(&c), BIG_POOL + (LXP_NREG - 1) * SMALL_POOL);

	const lxp_cortex_m_pool_class_t three[] = {
		{BIG_POOL, 1}, {2u * SMALL_POOL, 2}, {SMALL_POOL, LXP_NREG - 3}};
	c = pool_config(three, 3, POOL_BASE);
	assert_int_equal(lxp_cortex_m_pool_bytes(&c),
			 BIG_POOL + 4u * SMALL_POOL + (LXP_NREG - 3) * SMALL_POOL);
	/* The total ends where the last region's pool ends. */
	size_t size = 0;
	uintptr_t last = (uintptr_t)lxp_cortex_m_pool_at(&c, LXP_NREG - 1, &size);
	assert_int_equal(last + size, POOL_BASE + lxp_cortex_m_pool_bytes(&c));
}

int test_cortex_m_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_nuttx_exception_stack),
		cmocka_unit_test(test_zephyr_fault_origin),
		cmocka_unit_test(test_zephyr_fault_frame),
		cmocka_unit_test(test_zephyr_native_syscall_frame),
		cmocka_unit_test(test_cache_shapes),
		cmocka_unit_test(test_line_span_rounds_outward),
		cmocka_unit_test(test_line_span_rejects_invalid_ranges),
		cmocka_unit_test(test_mpu_region_decode_and_match),
		cmocka_unit_test(test_mpu_subregion_ranges),
		cmocka_unit_test(test_mpu_rejects_invalid_descriptors_and_ranges),
		cmocka_unit_test(test_mpu_effective_mapping_rejects_higher_overlay),
		cmocka_unit_test(test_scb_fault_address_follows_cfsr),
		cmocka_unit_test(test_mpu_rasr_encodes_what_decode_reads),
		cmocka_unit_test(test_mpu_snapshot_region_holds_what_was_programmed),
		cmocka_unit_test(test_mpu_region_exact_refuses_rounding),
		cmocka_unit_test(test_pool_classes_carve_largest_first),
		cmocka_unit_test(test_pool_classes_reject_bad_tables),
		cmocka_unit_test(test_pools_without_classes_keep_the_fixed_layout),
		cmocka_unit_test(test_pool_bytes_sum_the_classes),
	};
	return cmocka_run_group_tests(tests, NULL, NULL);
}
