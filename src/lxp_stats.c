/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Unified process/CPU snapshot for ps/top — see lxp_stats.h.
 */

#include <string.h>

#include "lxp_stats.h"

static struct lxp_pentry g_pent[LXP_MAX_PENT];
static int g_npent;
static uint64_t g_idle_us;
static uint64_t g_busy_us;

/* Stable name->pid registry for kernel threads (so top's deltas key consistently). */
static struct {
	char name[24];
	int pid;
} g_kreg[LXP_MAX_KTHREAD];
static int g_nkreg;

/* Per-Linux-pid accumulated CPU. Exec replaces the slot's native task and resets
 * its RTOS runtime counter, so cumulative CPU is kept as accumulated time plus a
 * per-native-incarnation baseline. */
static struct {
	int pid;
	uint64_t accum_us;
	uint64_t baseline_us;
} g_pc[LXP_MAX_PENT];

/* Idle-thread names differ per engine: "idle"/"idle 00" (Zephyr), "IDLE"
 * (FreeRTOS), "Idle Task"/"CPU0 IDLE" (NuttX). Match "idle" case-insensitively. */
static int name_has_idle(const char *n)
{
	for (; n[0]; n++)
		if ((n[0] | 0x20) == 'i' && (n[1] | 0x20) == 'd' && (n[2] | 0x20) == 'l' &&
		    (n[3] | 0x20) == 'e')
			return 1;
	return 0;
}

int lxp_stats_classify(const char *name)
{
	if (!name)
		return 0;
	if (name_has_idle(name))
		return 1;
	return 0;
}

int lxp_kpid_for(const char *name)
{
	for (int i = 0; i < g_nkreg; i++)
		if (strcmp(g_kreg[i].name, name) == 0)
			return g_kreg[i].pid;
	if (g_nkreg >= LXP_MAX_KTHREAD)
		return -1;
	int idx = g_nkreg++;
	size_t m = strlen(name);
	if (m >= sizeof(g_kreg[idx].name))
		m = sizeof(g_kreg[idx].name) - 1;
	memcpy(g_kreg[idx].name, name, m);
	g_kreg[idx].name[m] = '\0';
	g_kreg[idx].pid = LXP_KPID_BASE + idx;
	return g_kreg[idx].pid;
}

void lxp_stats_reset(void)
{
	memset(g_pent, 0, sizeof(g_pent));
	memset(g_pc, 0, sizeof(g_pc));
	memset(g_kreg, 0, sizeof(g_kreg));
	g_npent = 0;
	g_nkreg = 0;
	g_idle_us = 0;
	g_busy_us = 0;
}

void lxp_stats_prune(void)
{
	for (int k = 0; k < LXP_MAX_PENT; k++) {
		if (g_pc[k].pid == 0)
			continue;

		int live = 0;
		for (int i = 0; i < g_npent; i++) {
			if (g_pent[i].live && !g_pent[i].is_kernel &&
			    g_pent[i].pid == g_pc[k].pid) {
				live = 1;
				break;
			}
		}
		if (!live)
			memset(&g_pc[k], 0, sizeof(g_pc[k]));
	}
}

void lxp_stats_begin(void)
{
	for (int i = 0; i < g_npent; i++)
		g_pent[i].live = 0;
}

int lxp_stats_begin_guests(int guests)
{
	int available = LXP_MAX_PENT;
	for (int i = 0; i < g_npent; i++)
		if (g_pent[i].live && g_pent[i].is_kernel)
			available--;
	if (guests > available)
		return LXP_ERR_QUEUE_FULL;

	for (int i = 0; i < g_npent; i++)
		if (!g_pent[i].is_kernel)
			g_pent[i].live = 0;
	return LXP_OK;
}

int lxp_stats_add(int pid, int ppid, int pgid, const char *comm, char state, uint64_t cpu_us,
		  int nice, int is_kernel)
{
	int slot = -1, stale_slot = -1;
	for (int i = 0; i < g_npent; i++) {
		if (g_pent[i].pid == pid) {
			slot = i;
			break;
		}
		if (!g_pent[i].live && stale_slot < 0)
			stale_slot = i;
	}
	if (slot < 0) {
		if (stale_slot >= 0)
			slot = stale_slot;
		else if (g_npent < LXP_MAX_PENT)
			slot = g_npent++;
		else
			return LXP_ERR_QUEUE_FULL;
	}
	struct lxp_pentry *e = &g_pent[slot];
	e->pid = pid;
	e->ppid = ppid;
	e->pgid = pgid;
	size_t m = comm ? strlen(comm) : 0;
	if (m >= sizeof(e->comm))
		m = sizeof(e->comm) - 1;
	if (comm)
		memcpy(e->comm, comm, m);
	e->comm[m] = '\0';
	e->state = state;
	e->cpu_us = cpu_us;
	e->nice = nice;
	e->is_kernel = is_kernel;
	e->live = 1;
	e->vsz = e->rss = e->hwm = 0; /* a reused stale entry keeps none of its old values */
	return LXP_OK;
}

void lxp_stats_set_mem(int pid, size_t vsz, size_t rss, size_t hwm)
{
	for (int i = 0; i < g_npent; i++) {
		if (g_pent[i].live && g_pent[i].pid == pid) {
			g_pent[i].vsz = vsz;
			g_pent[i].rss = rss;
			g_pent[i].hwm = hwm;
			return;
		}
	}
}

uint64_t lxp_stats_charge(int pid, uint64_t thread_running_us)
{
	int slot = -1, free_slot = -1;
	for (int k = 0; k < LXP_MAX_PENT; k++) {
		if (g_pc[k].pid == pid) {
			slot = k;
			break;
		}
		if (g_pc[k].pid == 0 && free_slot < 0)
			free_slot = k;
	}
	if (slot < 0 && free_slot >= 0) {
		slot = free_slot;
		g_pc[slot].pid = pid;
		g_pc[slot].accum_us = 0;
		g_pc[slot].baseline_us = thread_running_us; /* first delta is 0 */
	}
	if (slot < 0)
		return 0;
	if (thread_running_us >= g_pc[slot].baseline_us)
		g_pc[slot].accum_us += thread_running_us - g_pc[slot].baseline_us;
	/* A reset native counter starts a new delta without reducing accumulated CPU. */
	g_pc[slot].baseline_us = thread_running_us;
	return g_pc[slot].accum_us;
}

uint64_t lxp_proc_cpu_us(int pid)
{
	for (int k = 0; k < LXP_MAX_PENT; k++)
		if (g_pc[k].pid == pid)
			return g_pc[k].accum_us;
	return 0;
}

void lxp_stats_set_cpu(uint64_t idle_us, uint64_t busy_us)
{
	g_idle_us = idle_us;
	g_busy_us = busy_us;
}

int lxp_pent_count(void)
{
	int c = 0;
	for (int i = 0; i < g_npent; i++)
		if (g_pent[i].live)
			c++;
	return c;
}

const struct lxp_pentry *lxp_pent_at(int i)
{
	int c = 0;
	for (int k = 0; k < g_npent; k++)
		if (g_pent[k].live && c++ == i)
			return &g_pent[k];
	return NULL;
}

const struct lxp_pentry *lxp_pent_find(int pid)
{
	for (int k = 0; k < g_npent; k++)
		if (g_pent[k].live && g_pent[k].pid == pid)
			return &g_pent[k];
	return NULL;
}

void lxp_cpu_totals(uint64_t *idle_us, uint64_t *busy_us)
{
	if (idle_us)
		*idle_us = g_idle_us;
	if (busy_us)
		*busy_us = g_busy_us;
}
