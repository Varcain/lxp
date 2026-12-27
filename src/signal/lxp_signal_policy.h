/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Per-process signal policy (src/signal/lxp_signal_policy.c).
 */
#ifndef LXP_SIGNAL_POLICY_H
#define LXP_SIGNAL_POLICY_H

#include <stdint.h>

#include "proc/lxp_proc.h"

int lxp_signal_reserve_snapshots(lxp_proc_t *proc);

struct lxp_signal_source {
	int32_t pid;
	uint32_t uid;
	int16_t code;
	uint8_t status;
};

static inline struct lxp_signal_source lxp_user_source(const lxp_proc_t *sender, int code)
{
	return (struct lxp_signal_source){.pid = sender->group ? sender->group->tgid : sender->pid,
					  .uid = sender->group ? sender->group->uid.real : 0,
					  .code = code};
}

/* A pending bit owns its entry. Slot storage survives same-slot exec and is
 * never cloned with a signal frame or copied into a transient image. */
struct lxp_signal_sources {
	int32_t pid[LXP_NSIG - 1];
	uint32_t uid[LXP_NSIG - 1];
	uint8_t code[LXP_NSIG - 1];
	uint8_t status[LXP_NSIG - 1];
	struct lxp_signal_source taken;
};
struct lxp_signal_sources *lxp_signal_sources(const lxp_proc_t *proc);
void lxp_signal_latch_from(lxp_proc_t *proc, int sig, struct lxp_signal_source source);
int lxp_signal_take(lxp_proc_t *proc, int sig);

/* The lowest-numbered pending signal @p proc does not block, or 0; lxp_pending_take() also
 * clears it. */
int lxp_pending_deliverable(const lxp_proc_t *proc);
int lxp_pending_take(lxp_proc_t *proc);

/* SIG_DFL of @p sig never terminates (SIGCHLD, SIGCONT, SIGURG, SIGWINCH). */
int lxp_sig_default_ignore(int sig);
/* @p sig is ignored by @p proc: SIG_IGN, or SIG_DFL of a default-ignore signal. */
int lxp_sig_swallowed(const lxp_proc_t *proc, int sig);
/* A job-control stop signal (SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU). */
int lxp_sig_is_stop(int sig);
/* Delivering @p sig would stop @p proc rather than run a handler or be ignored. */
int lxp_sig_stops_proc(const lxp_proc_t *proc, int sig);

void lxp_signal_discard(lxp_proc_t *proc, int sig);
/* Mark @p sig pending on @p proc, keeping the last of SIGCONT and a stop signal. */
void lxp_signal_latch(lxp_proc_t *proc, int sig);
/* End @p proc by @p sig: ask for its exit and record status 128+sig with @p reason and,
 * for a fault, the port's @p detail and @p address. */
void lxp_signal_terminate(lxp_proc_t *proc, int sig, uint8_t reason, uint32_t detail,
			  uintptr_t address);

#endif /* LXP_SIGNAL_POLICY_H */
