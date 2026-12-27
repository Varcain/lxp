/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Private coordinator exec handler.
 */

#include <string.h>

#include "fs/lxp_fd_private.h"
#include "lxp_internal.h"
#include "proc/lxp_exec_stage.h"
#include "run/lxp_exec_private.h"
#include "run/lxp_runtime_store.h"

void lxp_exec_txn_init(struct exec_txn *tx, int slot)
{
	memset(tx, 0, sizeof(*tx));
	tx->phase = EXEC_TXN_EMPTY;
	tx->slot = slot;
	tx->old = lxp_slot_proc(slot);
	tx->old_ref = lxp_slot_ref_at(slot);
	tx->parent_ref = tx->old->vfork_parent;
	tx->pid = tx->old->pid;
	tx->tgid = tx->old->group->tgid;
	tx->uid = tx->old->group->uid.real;
	tx->pgid = tx->old->group->pgid;
	tx->group = tx->old->group;
	tx->ppid = tx->old->group->ppid;
	tx->adopted = tx->old->group->adopted;
	memcpy(tx->comm, tx->old->comm, sizeof(tx->comm));
	tx->region = lxp_region_ref_none();
	tx->new_ref = lxp_slot_ref_none();
}

/* Validate the image before reserving anything, so an image that can never load
 * fails with ENOEXEC regardless of region pressure. */
int lxp_exec_txn_validate_image(struct exec_txn *tx, const uint8_t *image,
						 size_t image_size, int remote_exec)
{
	if (tx->phase != EXEC_TXN_EMPTY || !image)
		return -LXP_ENOEXEC;
	if (lxp_loader_validate_fdpic(image, image_size, LXP_PROG_REGION_SIZE, remote_exec) !=
	    LXP_OK)
		return -LXP_ENOEXEC;
	tx->phase = EXEC_TXN_VALIDATED;
	return lxp_lifecycle_failpoint_hit(LXP_FAIL_EXEC_IMAGE_VALIDATED) ? -LXP_ENOEXEC : LXP_OK;
}

int lxp_exec_txn_reserve(struct exec_txn *tx)
{
	if (tx->phase != EXEC_TXN_VALIDATED || !lxp_slot_ref_is_current(tx->old_ref))
		return -LXP_EINVAL;

	if (tx->old->snapshot.index >= 0) {
		int ridx = tx->old->snapshot.index;
		tx->region = tx->old->snapshot;
		if (ridx >= LXP_NREG ||
		    !lxp_region_lease_matches(tx->region, tx->old_ref, 1)) {
			/* The child may already have dirtied its parent's shared
			 * image. A stale snapshot cannot be retried as a guest-visible
			 * exec error because the parent would remain parked with no
			 * trustworthy restore source. */
			lxp_vfork_contain_stale(tx->old_ref, tx->old);
			tx->terminal = 1;
			return -LXP_EIO;
		}
		tx->uses_snapshot = 1;
	} else {
		int ridx = lxp_region_pick(tx->group->rlim_data[0]);
		if (ridx < 0) {
			lxp_coordinator_report_no_slot(tx->old, tx->group->rlim_data[0]);
			return -LXP_ENOMEM;
		}
		tx->region = lxp_region_reserve(ridx, tx->old_ref);
		if (tx->region.index < 0)
			return -LXP_ENOMEM;
	}
	tx->region_acquired = 1;
	tx->phase = EXEC_TXN_RESERVED;
	return lxp_lifecycle_failpoint_hit(LXP_FAIL_EXEC_REGION_ACQUIRED) ? -LXP_ENOMEM : LXP_OK;
}

/* Transfer the old image's process objects to the transaction after its native
 * task has stopped. No later path may release them through tx->old. */
static void exec_txn_detach_old(struct exec_txn *tx)
{
	if (tx->old_detached)
		return;
	lxp_proc_t *old = tx->old;
	tx->saved_files = old->files;
	tx->saved_fs = old->fs_context;
	tx->old_sighand = old->sighand;
	tx->saved_group = old->group;
	tx->saved_mask = old->sig_blocked;
	tx->saved_pending = old->pending_sigs;
	tx->saved_cpu_us = old->mm->cpu_us;
	tx->saved_continued = old->continued;
	tx->saved_job_uid = old->job_uid;
	tx->saved_nice = lxp_proc_nice_get(old);
	old->files = NULL;
	old->fs_context = NULL;
	old->sighand = NULL;
	old->group = NULL;
	lxp_region_mm_put(old);
	old->snapshot = lxp_region_ref_none();
	old->alive = 0;
	lxp_slot_runnable_store(tx->slot, 0);
	tx->old_detached = 1;
}

int lxp_exec_txn_commit(struct exec_txn *tx)
{
	if (tx->phase != EXEC_TXN_RESERVED)
		return -LXP_EINVAL;

	/* Everything below is the image-replacement commit boundary. Failures no
	 * longer return to the old program; they contain this guest instead. */
	tx->phase = EXEC_TXN_COMMITTED;
	tx->old->group->execd = 1;
	tx->old->group->exit_signal = LXP_SIGCHLD; /* as Linux's de_thread() */
	/* The children now report SIGCHLD, as Linux's self_exec_id check makes them. */
	for (int s = 0; s < LXP_NSLOT; s++) {
		lxp_proc_t *child = lxp_slot_proc(s);
		if (child && child->alive && child->group && child->group->ppid == tx->tgid)
			child->group->parent_execd = 1;
	}
	if (tx->parent_ref.index >= 0 && g_lxp_rt.vfork_guard[tx->slot].shared) {
		tx->parent_restored = 1; /* the child borrowed the memory: nothing to restore */
	} else if (tx->parent_ref.index >= 0) {
		const struct lxp_resume_ctx *parent_resume =
			lxp_slot_resume_view(tx->parent_ref);
		if (!parent_resume || tx->old->snapshot.index < 0 ||
		    lxp_vfork_restore(lxp_slot_proc(tx->parent_ref.index), tx->old->snapshot,
				  tx->old_ref, parent_resume->sp) != 0) {
			lxp_vfork_contain_stale(tx->old_ref, tx->old);
			tx->terminal = 1;
			return -LXP_EIO;
		}
		tx->parent_restored = 1;
		/* Keep the parent identity on the process until publish succeeds. If a
		 * native abort fails, the ordinary exit handler can still resume it. */
		tx->old->snapshot = lxp_region_ref_none();
	}

	if (lxp_thread_group_stop_exec_peers(tx->slot, 127) != LXP_OK)
		return -LXP_EAGAIN;
	if (lxp_coordinator_abort_slot(tx->slot) != LXP_OK)
		return -LXP_EAGAIN;

	/* execve gets a private descriptor table and applies close-on-exec only
	 * after the old native task is gone. Before this commit, every failure left
	 * the descriptor table and old image untouched. */
	if (lxp_proc_files_unshare(tx->old) != 0)
		return -LXP_ENOMEM;
	lxp_fd_close_on_exec(tx->old);

	exec_txn_detach_old(tx);
	lxp_deferred_slot_reassign(tx->slot);
	tx->slot_reassigned = 1;
	tx->new_ref = lxp_slot_ref_at(tx->slot);
	if (lxp_region_lease_reassign(tx->region, tx->old_ref, tx->new_ref) != LXP_OK)
		return -LXP_EIO;
	if (g_lxp_os_ops->memory.map_device)
		(void)g_lxp_os_ops->memory.map_device(tx->slot, 0, 0, 0);
	return lxp_lifecycle_failpoint_hit(LXP_FAIL_EXEC_COMMITTED) ? -LXP_EIO : LXP_OK;
}

void lxp_exec_txn_adopt_old_resources(struct exec_txn *tx)
{
	lxp_proc_t *image = &tx->image.proc;
	lxp_sighand_t *fresh_sighand = image->sighand;
	image->sighand = NULL;
	lxp_proc_resources_put(image); /* discard fresh files + fs */
	image->sighand = fresh_sighand;
	lxp_proc_group_put(image); /* preserve the old thread-group identity */

	image->files = tx->saved_files;
	image->fs_context = tx->saved_fs;
	image->group = tx->saved_group;
	image->group->uid.saved = image->group->uid.effective;
	image->group->gid.saved = image->group->gid.effective;
	image->sig_blocked = tx->saved_mask;
	image->pending_sigs = tx->saved_pending;
	image->mm->cpu_us = tx->saved_cpu_us;
	image->continued = tx->saved_continued;
	image->job_uid = tx->saved_job_uid;
	/* As Linux, caught signals reset to SIG_DFL but ignored ones stay ignored
	 * (nohup), all without flags or restorer: the fresh table has none. */
	for (int sig = 1; sig < LXP_NSIG; sig++)
		if (tx->old_sighand && tx->old_sighand->handler[sig] == LXP_SIG_IGN)
			fresh_sighand->handler[sig] = LXP_SIG_IGN;
	lxp_proc_nice_set(image, tx->saved_nice);
	image->exec_file_idx = tx->image_index;
	image->vfork_parent = tx->parent_ref;
	tx->saved_files = NULL;
	tx->saved_fs = NULL;
	tx->saved_group = NULL;

	lxp_proc_t discarded = {.sighand = tx->old_sighand};
	lxp_proc_resources_put(&discarded);
	tx->old_sighand = NULL;
}

static void exec_txn_release_saved(struct exec_txn *tx)
{
	lxp_proc_t saved = {
		.files = tx->saved_files,
		.fs_context = tx->saved_fs,
		.sighand = tx->old_sighand,
		.group = tx->saved_group,
	};
	lxp_proc_resources_put(&saved);
	lxp_proc_group_put(&saved);
	tx->saved_files = NULL;
	tx->saved_fs = NULL;
	tx->old_sighand = NULL;
	tx->saved_group = NULL;
}

static void exec_txn_resume_parent(struct exec_txn *tx)
{
	if (!tx->parent_restored || tx->parent_resumed || !lxp_slot_ref_is_current(tx->parent_ref))
		return;
	lxp_complete_parked_call(tx->parent_ref, tx->pid);
	tx->parent_resumed = 1;
}

static void exec_txn_report_failure(struct exec_txn *tx, int reason)
{
	lxp_thread_group_t group = {.ppid = tx->ppid};
	lxp_proc_t report = {
		.pid = tx->pid,
		.group = &group,
		.exit_status = 127,
		.exit_reason = (uint8_t)reason,
	};
	memcpy(report.comm, tx->comm, sizeof(report.comm));
	lxp_notify_guest_exit(tx->slot, &report);
	/* Peers stopped at the commit report the process exit as the last one goes. */
	int group_is_dead = lxp_thread_group_live_count(tx->group) == 0;
	if (group_is_dead)
		lxp_reap_to_parent(tx->ppid, tx->tgid, tx->pgid, tx->uid,
				   lxp_encode_wstatus(127, 0), LXP_SIGCHLD, tx->adopted,
				   0); /* exec reset the exit signal */
	exec_txn_resume_parent(tx);
}

/*
 * Abort is safe to call more than once. Before commit it releases only the
 * prepared region and resumes the intact old image. After commit it first
 * proves the native task stopped, then releases whichever side still owns the
 * staged image and process resources.
 */
void lxp_exec_txn_abort(struct exec_txn *tx, long error, int reason)
{
	if (!tx || tx->phase == EXEC_TXN_ABORTED || tx->phase == EXEC_TXN_FINISHED ||
	    tx->terminal)
		return;

	if (tx->phase < EXEC_TXN_COMMITTED) {
		if (tx->region_acquired && !tx->uses_snapshot)
			(void)lxp_region_release_if_owned(tx->region, tx->old_ref);
		tx->region_acquired = 0;
		tx->phase = EXEC_TXN_ABORTED;
		lxp_complete_parked_call(tx->old_ref, error);
		return;
	}

	if (!tx->old_detached) {
		if (lxp_coordinator_abort_slot(tx->slot) != LXP_OK) {
			/* The old process still owns every released-state candidate.
			 * Keep it intact for the ordinary exit retry. */
			if (tx->region_acquired)
				(void)lxp_region_release_if_owned(tx->region, tx->old_ref);
			return;
		}
		exec_txn_detach_old(tx);
	}
	if (!tx->slot_reassigned) {
		lxp_deferred_slot_reassign(tx->slot);
		tx->slot_reassigned = 1;
		tx->new_ref = lxp_slot_ref_at(tx->slot);
		if (tx->region_acquired)
			(void)lxp_region_lease_reassign(tx->region, tx->old_ref, tx->new_ref);
	}

	if (tx->image_initialized) {
		if (lxp_image_txn_abort(&tx->image) != LXP_OK)
			return; /* published slot still owns every resource */
	} else if (tx->region_acquired &&
		   lxp_region_lease_matches(tx->region, tx->new_ref, 1)) {
		(void)lxp_region_release_if_owned(tx->region, tx->new_ref);
	}
	exec_txn_release_saved(tx);
	exec_txn_report_failure(tx, reason);
	lxp_reparent_children(tx->tgid); /* the failed image ended its thread group */
	lxp_slot_proc_reset(tx->slot);
	lxp_slot_runnable_store(tx->slot, 0);
	lxp_primary_slot_clear(tx->slot);
	lxp_vfork_guard_reset(tx->slot);
	tx->region_acquired = 0;
	tx->phase = EXEC_TXN_ABORTED;
}

void lxp_handle_exec(int slot)
{
	const lxp_run_config_t *cfg = g_lxp_rt.cfg;
	lxp_proc_t *proc = lxp_slot_proc(slot);

	/* Freeze the old image before reading its trusted capture. */
	if (lxp_coordinator_park_slot(slot) != LXP_OK)
		return;
	int image_index = proc->intent.data.exec.file_idx;
	uint8_t busybox_reexec = proc->intent.data.exec.busybox_reexec;
	(void)lxp_intent_complete(proc, LXP_INTENT_EXEC);
	lxp_exec_capture_t *capture = proc->exec_capture;
	if (!capture) {
		lxp_coordinator_exit_slot(slot, 0, 127, LXP_EXIT_REASON_STATE_CORRUPTION, 0);
		return;
	}

	int argc = capture->argc;
	int envc = capture->envc;
	struct lxp_exec_scratch *scratch = &g_lxp_rt.exec;
	lxp_capture_vec(scratch->argv, capture->argv_buf, capture->argv, argc);
	lxp_capture_vec(scratch->envp, capture->env_buf, capture->env, envc);

	struct exec_txn tx;
	lxp_exec_txn_init(&tx, slot);
	tx.image_index = image_index;
	const uint8_t *image = NULL;
	size_t image_size = 0;
	int remote_exec = 0; /* a staged copy: its text is loaded into the region, not mapped */
	if (tx.image_index == LXP_EXEC_STAGED) {
		/* Read synchronously below; the exec intent completed above, so the staging
		 * buffer is free for the next exec once this commit returns. */
		image = lxp_exec_stage_image(&image_size);
		remote_exec = 1;
	} else if (tx.image_index >= 0 && tx.image_index < cfg->rootfs_count) {
		image = cfg->rootfs[tx.image_index].data;
		image_size = cfg->rootfs[tx.image_index].size;
	}

	int rc = lxp_exec_txn_validate_image(&tx, image, image_size, remote_exec);
	if (rc == LXP_OK)
		rc = lxp_exec_txn_reserve(&tx);
	if (rc != LXP_OK) {
		lxp_exec_txn_abort(&tx, rc, LXP_EXIT_REASON_EXEC_RESOURCE);
		return;
	}

	rc = lxp_exec_txn_commit(&tx);
	if (rc != LXP_OK) {
		lxp_exec_txn_abort(&tx, rc, LXP_EXIT_REASON_EXEC_RESOURCE);
		return;
	}

	lxp_image_txn_init(&tx.image, slot, tx.region, tx.new_ref);
	tx.image_initialized = 1;
	tx.image.busybox_reexec = busybox_reexec;
	rc = lxp_image_txn_prepare(&tx.image, image, image_size, tx.pid, tx.ppid, argc,
				   scratch->argv, scratch->envp, remote_exec, tx.saved_group);
	if (rc == LXP_OK && lxp_lifecycle_failpoint_hit(LXP_FAIL_EXEC_IMAGE_PREPARED))
		rc = -LXP_EIO;
	if (rc != LXP_OK) {
		lxp_exec_txn_abort(&tx, rc, LXP_EXIT_REASON_EXEC_LOAD);
		return;
	}
	tx.phase = EXEC_TXN_IMAGE_READY;
	lxp_exec_txn_adopt_old_resources(&tx);

	rc = lxp_image_txn_publish(&tx.image);
	if (rc != LXP_OK) {
		lxp_exec_txn_abort(&tx, rc, LXP_EXIT_REASON_EXEC_LOAD);
		return;
	}
	tx.phase = EXEC_TXN_PUBLISHED;
	rc = lxp_image_txn_start(&tx.image);
	if (rc != LXP_OK) {
		lxp_exec_txn_abort(&tx, rc, LXP_EXIT_REASON_EXEC_LOAD);
		return;
	}

	exec_txn_resume_parent(&tx);
	lxp_slot_proc(slot)->vfork_parent = lxp_slot_ref_none();
	tx.phase = EXEC_TXN_FINISHED;
}
