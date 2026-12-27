/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Private coordinator exit/reap handler.
 */

#include "run/lxp_coordinator.h"
#include "lxp_internal.h"
#include "lxp_run_internal.h"
#if LXP_ENABLE_FS
#include "fs/lxp_hostfs.h"
#endif
#if LXP_ENABLE_NETFS
#include "netfs/lxp_netfs.h"
#endif
#if LXP_ENABLE_DEV
#include "dev/lxp_dev.h"
#endif

void lxp_coordinator_exit_slot(int slot, int group, int status, uint8_t reason, uint32_t detail)
{
	lxp_proc_t *proc = lxp_slot_proc(slot);
	proc->exit_status = status;
	proc->exit_reason = reason;
	proc->exit_signal = 0;
	proc->exit_detail = detail;
	proc->exit_address = 0;
	proc->exit_pc = 0;
	proc->exit_lr = 0;
	(void)lxp_intent_exit(proc, group);
	lxp_primary_slot_mark(slot);
}

struct lxp_exit_result lxp_handle_exit(int slot)
{
	struct lxp_exit_result result = {0};
	lxp_proc_t *proc = lxp_slot_proc(slot);
	lxp_slot_ref_t exiting_ref = lxp_slot_ref_at(slot);
	if (proc->intent.data.exit.group)
		lxp_thread_group_request_exit(slot, proc->exit_status);

	/* Host termination is the commit point. Keep every Linux reference intact
	 * and retry the exit event if the RTOS did not stop the task. */
	if (lxp_coordinator_abort_slot(slot) != LXP_OK) {
		lxp_primary_slot_mark(slot);
		return result;
	}

	/* Release any request the dead task can no longer collect. */
#if LXP_ENABLE_FS
	lxp_hostfs_cancel(proc);
#endif
#if LXP_ENABLE_NETFS
	lxp_netfs_cancel_owner(proc, exiting_ref);
#endif
#if LXP_ENABLE_DEV
	lxp_dev_cancel(proc);
#endif
	/* Death ends a stop: drop a stop notice the parent has not collected. */
	if (proc->stopped)
		lxp_child_stop_cleared(proc);
	lxp_thread_group_t *group = proc->group;
	int pid = proc->pid;
	int tgid = group->tgid;
	int status = proc->exit_status;
	int term_sig = proc->exit_signal;
	int ppid = group->ppid;
	int adopted = group->adopted;
	int exit_signal = group->exit_signal;
	/* Linux's do_notify_parent(): a parent that exec'd since the clone gets SIGCHLD. */
	int notify = exit_signal != LXP_SIGCHLD && group->parent_execd ? LXP_SIGCHLD : exit_signal;
	lxp_slot_ref_t parent_ref = proc->vfork_parent;
	int parent_slot = parent_ref.index;
	lxp_proc_resources_put(proc);
	if (g_lxp_os_ops->memory.map_device)
		(void)g_lxp_os_ops->memory.map_device(slot, 0, 0, 0);
	g_lxp_sig_save[slot].depth = 0;

	if (lxp_slot_ref_is_current(parent_ref) && proc->snapshot.index >= 0) {
		/* A vfork child died before exec: undo its writes to the shared
		 * address space before resuming the parent. */
		if (lxp_vfork_restore(lxp_slot_proc(parent_slot), proc->snapshot, exiting_ref,
				  lxp_slot_resume_view(parent_ref)->sp) != 0) {
			lxp_vfork_contain_stale(exiting_ref, proc);
			parent_slot = -1;
			status = proc->exit_status;
			term_sig = proc->exit_signal;
		} else {
			(void)lxp_region_release_if_owned(proc->snapshot, exiting_ref);
		}
	}

	lxp_notify_guest_exit(slot, proc);
	lxp_region_mm_put(proc);
	proc->alive = 0;
	lxp_slot_debug_clear(slot);
	lxp_slot_runnable_store(slot, 0);
	lxp_deferred_slot_reassign(slot);
	int group_is_dead = lxp_thread_group_live_count(group) == 0;
	if (tgid == 1 && group_is_dead) {
		lxp_proc_group_put(proc);
		result.stop_coordinator = 1;
		result.status = status;
		return result;
	}

	if (parent_slot >= 0 && lxp_slot_ref_is_current(parent_ref))
		(void)lxp_coordinator_complete_slot(parent_ref, pid);
	if (group_is_dead) {
		lxp_reap_to_parent(ppid, tgid, group->pgid, lxp_encode_wstatus(status, term_sig),
				   lxp_slot_ref_is_current(parent_ref) ? 0 : notify, adopted,
				   exit_signal != LXP_SIGCHLD);
		lxp_reparent_children(tgid);
	}
	lxp_proc_group_put(proc);
	return result;
}
