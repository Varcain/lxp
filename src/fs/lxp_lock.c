/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Advisory locks in one bounded table. As on Linux, a record lock (fcntl) belongs to a
 * descriptor table (threads sharing one share its locks) and is dropped when that
 * table closes any descriptor of the file; a flock lock belongs to an open file
 * description and is dropped at its last close. The two kinds never conflict. Nothing
 * waits: a conflicting F_SETLKW, or flock without LOCK_NB, fails with EAGAIN.
 */
#include "fs/lxp_lock.h"
#include "fs/lxp_stat.h"
#include "fs/lxp_vfs.h"
#include "lxp_guest.h"
#include "lxp_linux_uapi.h"
#if LXP_ENABLE_FS
#include "fs/lxp_hostfs.h"
#endif
#if LXP_ENABLE_NETFS
#include "netfs/lxp_netfs.h"
#endif

#include <string.h>

#define LOCK_EOF INT64_MAX

struct lxp_lock {
	int64_t start, end; /* inclusive; end LOCK_EOF reaches past any end of file */
	const void *owner;  /* the lxp_files_t, or the lxp_ofd_t of a flock; NULL = free */
	uint32_t id;	    /* the file, within its descriptor kind */
	int32_t pid;	    /* reported by F_GETLK */
	uint8_t kind, type, flock;
};

static struct lxp_lock g_locks[LXP_MAX_LOCKS];

/* The same for every open of one file: the open-pool slot of /data and remote files
 * differs per open, so those use their inode. */
static uint32_t lock_file(const lxp_ofd_t *f)
{
#if LXP_ENABLE_FS
	if (f->kind == LXP_FD_HOSTFS)
		return lxp_hostfs_inode(f->file_idx);
#endif
#if LXP_ENABLE_NETFS
	if (f->kind == LXP_FD_NET) {
		uint64_t ino = 0;
		(void)lxp_netfs_fstat(f->file_idx, NULL, NULL, NULL, &ino);
		return (uint32_t)ino;
	}
#endif
	return (uint32_t)f->file_idx;
}

/* Whether @p l is a lock on @p req's file, and (mine) held by @p req's owner. */
static int lock_on(const struct lxp_lock *l, const struct lxp_lock *req, int mine)
{
	return l->owner && l->kind == req->kind && l->id == req->id && l->flock == req->flock &&
	       (l->owner == req->owner) == mine;
}

static struct lxp_lock *lock_conflict(const struct lxp_lock *req)
{
	for (int i = 0; i < LXP_MAX_LOCKS; i++) {
		struct lxp_lock *l = &g_locks[i];
		if (lock_on(l, req, 0) && l->start <= req->end && req->start <= l->end &&
		    (l->type == LXP_F_WRLCK || req->type == LXP_F_WRLCK))
			return l;
	}
	return NULL;
}

static struct lxp_lock *lock_slot(void)
{
	for (int i = 0; i < LXP_MAX_LOCKS; i++)
		if (!g_locks[i].owner)
			return &g_locks[i];
	return NULL;
}

/* Make @p req the owner's lock over its range (F_UNLCK: no lock there), as Linux's
 * posix_lock_inode() does: overlapped locks are cut back or split, and a lock of the
 * same type that overlaps or adjoins merges into the new one. The slots needed are
 * counted first, so -ENOLCK leaves the table unchanged. */
static long lock_apply(struct lxp_lock *req)
{
	int avail = 0, split = 0;
	for (int i = 0; i < LXP_MAX_LOCKS; i++) {
		struct lxp_lock *l = &g_locks[i];
		if (lock_on(l, req, 1) && req->type != LXP_F_UNLCK && l->type == req->type &&
		    l->end >= req->start - 1 &&
		    (req->end == LOCK_EOF || l->start <= req->end + 1)) {
			req->start = l->start < req->start ? l->start : req->start;
			req->end = l->end > req->end ? l->end : req->end;
		}
	}
	for (int i = 0; i < LXP_MAX_LOCKS; i++) {
		struct lxp_lock *l = &g_locks[i];
		if (!l->owner ||
		    (lock_on(l, req, 1) && l->start >= req->start && l->end <= req->end))
			avail++;
		else if (lock_on(l, req, 1) && l->start < req->start && l->end > req->end)
			split = 1;
	}
	if (avail < split + (req->type != LXP_F_UNLCK))
		return -LXP_ENOLCK;
	for (int i = 0; i < LXP_MAX_LOCKS; i++) {
		struct lxp_lock *l = &g_locks[i];
		if (!lock_on(l, req, 1) || l->end < req->start || l->start > req->end)
			continue;
		if (l->start >= req->start && l->end <= req->end) {
			l->owner = NULL;
		} else if (l->start < req->start && l->end > req->end) {
			struct lxp_lock *right = lock_slot();
			*right = *l;
			right->start = req->end + 1;
			l->end = req->start - 1;
		} else if (l->start < req->start) {
			l->end = req->start - 1;
		} else {
			l->start = req->end + 1;
		}
	}
	if (req->type != LXP_F_UNLCK)
		*lock_slot() = *req;
	return 0;
}

/* The byte range of @p whence/@p start/@p len on @p f, as flock64_to_posix_lock(). A
 * provider's lseek/fstat may park; nothing has changed yet, so the call replays. */
static long lock_range(lxp_proc_t *p, lxp_ofd_t *f, int whence, int64_t start, int64_t len,
		       struct lxp_lock *req)
{
	const lxp_file_ops_t *ops = lxp_vfs_ops(f);
	int64_t base = 0;
	if (whence == LXP_SEEK_CUR) {
		base = ops && ops->lseek ? ops->lseek(p, f, 0, LXP_SEEK_CUR) : (int64_t)f->offset;
	} else if (whence == LXP_SEEK_END) {
		struct lxp_stat st = {0};
		base = ops && ops->fstat ? ops->fstat(p, f, &st) : 0;
		base = base < 0 ? base : (int64_t)st.size;
	} else if (whence != LXP_SEEK_SET) {
		return -LXP_EINVAL;
	}
	if (base < 0)
		return (long)base;
	if (start > LOCK_EOF - base)
		return -LXP_EOVERFLOW;
	start += base;
	if (start < 0)
		return -LXP_EINVAL;
	req->start = start;
	req->end = LOCK_EOF;
	if (len > 0) {
		if (len - 1 > LOCK_EOF - start)
			return -LXP_EOVERFLOW;
		req->end = start + len - 1;
	} else if (len < 0) {
		if (start + len < 0)
			return -LXP_EINVAL;
		req->end = start - 1;
		req->start = start + len;
	}
	return 0;
}

/* The guest's struct flock (commands 5-7) and struct flock64 (12-14). As on Linux,
 * command 7 reads a struct flock even when uClibc's lockf64(F_LOCK) passes a zeroed
 * struct flock64: the lock then runs from the offset to end of file. */
union lock_arg {
	struct {
		int16_t type, whence;
		int32_t start, len, pid;
	} s;
	struct {
		int16_t type, whence;
		int32_t pad;
		int64_t start, len;
		int32_t pid, pad2;
	} l;
};

long lxp_lock_fcntl(lxp_proc_t *p, lxp_ofd_t *f, int cmd, uintptr_t arg)
{
	int small = cmd == LXP_F_GETLK || cmd == LXP_F_SETLK || cmd == LXP_F_SETLKW;
	int get = cmd == LXP_F_GETLK || cmd == LXP_F_GETLK64;
	size_t size = small ? sizeof(((union lock_arg *)0)->s) : sizeof(union lock_arg);
	union lock_arg a;
	if (lxp_copy_from_guest(p, &a, arg, size) != 0)
		return -LXP_EFAULT;
	int type = a.s.type;
	if (type != LXP_F_RDLCK && type != LXP_F_WRLCK && (get || type != LXP_F_UNLCK))
		return -LXP_EINVAL;
	struct lxp_lock req = {
		.owner = p->files,
		.id = lock_file(f),
		.pid = p->group ? p->group->tgid : p->pid,
		.kind = f->kind,
		.type = (uint8_t)type,
	};
	long rc = lock_range(p, f, a.s.whence, small ? a.s.start : a.l.start,
			     small ? a.s.len : a.l.len, &req);
	if (rc < 0)
		return rc;
	/* A replay that no longer parks on /data: a conflict's EAGAIN below is the answer, so
	 * end the wait (the run loop would otherwise replay again), releasing a provider
	 * request the replay did not collect (its descriptor was replaced, say). */
	if (p->wait.kind == LXP_WAIT_HOSTFS) {
#if LXP_ENABLE_FS
		lxp_hostfs_cancel(p);
#endif
		(void)lxp_wait_complete(p, LXP_WAIT_HOSTFS);
	}
	if (!get) {
		if ((type == LXP_F_RDLCK && !lxp_vfs_readable(f)) ||
		    (type == LXP_F_WRLCK && !lxp_vfs_writable(f)))
			return -LXP_EBADF;
		if (type != LXP_F_UNLCK && lock_conflict(&req))
			return -LXP_EAGAIN;
		return lock_apply(&req);
	}
	const struct lxp_lock *c = lock_conflict(&req);
	a.s.type = c ? c->type : LXP_F_UNLCK;
	if (c) {
		int64_t clen = c->end == LOCK_EOF ? 0 : c->end - c->start + 1;
		a.s.whence = LXP_SEEK_SET;
		if (!small) {
			a.l.start = c->start;
			a.l.len = clen;
			a.l.pid = c->pid;
		} else if (c->start > INT32_MAX || (c->end != LOCK_EOF && c->end > INT32_MAX)) {
			return -LXP_EOVERFLOW;
		} else {
			a.s.start = (int32_t)c->start;
			a.s.len = (int32_t)clen;
			a.s.pid = c->pid;
		}
	}
	return lxp_copy_to_guest(p, arg, &a, size) != 0 ? -LXP_EFAULT : 0;
}

/* As flock_lock_inode(): a held lock of the same type stays; one of the other type is
 * dropped before the new one is tried, so a failed conversion leaves none. */
long lxp_lock_flock(const lxp_ofd_t *f, int op)
{
	struct lxp_lock req = {
		.end = LOCK_EOF,
		.owner = f,
		.id = lock_file(f),
		.kind = f->kind,
		.type = op == LXP_LOCK_SH ? LXP_F_RDLCK : LXP_F_WRLCK,
		.flock = 1,
	};
	for (int i = 0; i < LXP_MAX_LOCKS; i++) {
		if (lock_on(&g_locks[i], &req, 1)) {
			if (op != LXP_LOCK_UN && g_locks[i].type == req.type)
				return 0;
			g_locks[i].owner = NULL;
		}
	}
	if (op == LXP_LOCK_UN)
		return 0;
	if (lock_conflict(&req))
		return -LXP_EAGAIN;
	struct lxp_lock *slot = lock_slot();
	if (!slot)
		return -LXP_ENOLCK;
	*slot = req;
	return 0;
}

void lxp_lock_close(const lxp_files_t *files, const lxp_ofd_t *f, int last)
{
	struct lxp_lock rec = {.owner = files, .id = lock_file(f), .kind = f->kind};
	struct lxp_lock fl = rec;
	fl.owner = f;
	fl.flock = 1;
	for (int i = 0; i < LXP_MAX_LOCKS; i++)
		if (lock_on(&g_locks[i], &rec, 1) || (last && lock_on(&g_locks[i], &fl, 1)))
			g_locks[i].owner = NULL;
}

void lxp_lock_reset(void)
{
	memset(g_locks, 0, sizeof(g_locks));
}
