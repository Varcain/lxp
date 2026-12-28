/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * The root mount: the writable tmpfs overlay over the read-only rootfs. A tmpfs node
 * shadows the rootfs entry of the same name and new names are created in tmpfs, but a
 * name the rootfs image holds is never written (EROFS).
 */
#include "fs/lxp_mount.h"

#include "fs/lxp_path.h"
#include "fs/lxp_tmpfs.h"
#include "lxp_internal.h"
#include "lxp_linux_uapi.h"
#include "sys/lxp_sys.h"

#include <string.h>

static int is_dir(uint32_t mode)
{
	return (mode & LXP_S_IFMT) == LXP_S_IFDIR;
}

/* Only the immediate parent needs write permission. If it is missing, keep looking
 * for a non-directory ancestor to distinguish ENOTDIR from ENOENT. */
static long parent_check(lxp_proc_t *p, const char *path, int victim)
{
	char dir[LXP_PATH_MAX];
	char real[LXP_PATH_MAX];
	struct lxp_stat st;
	int missing = 0;
	if (strlen(path) >= sizeof(dir))
		return -LXP_ENAMETOOLONG;
	strcpy(dir, path);
	for (;;) {
		char *slash = strrchr(dir, '/');
		if (!slash)
			return -LXP_ENOENT;
		if (slash == dir)
			dir[1] = '\0'; /* check "/" itself */
		else
			*slash = '\0';
		strcpy(real, dir);
		long rc = lxp_mount_follow(p, real, 1);
		if (rc < 0)
			return rc;
		const lxp_mount_ops_t *m = lxp_mount_of(p, real);
		/* A local spelling can lead to a provider through a parent link. */
		if (m != &lxp_overlay_mount_ops && p->group->uid.effective)
			return -LXP_EACCES;
		rc = m->stat ? m->stat(p, real, 1, &st) : -LXP_ENOENT;
		if (rc == 0)
			break;
		/* A parked provider can replay only one stat per operation. */
		if (m != &lxp_overlay_mount_ops || rc != -LXP_ENOENT || slash == dir)
			return rc;
		missing = 1;
	}
	if ((st.mode & LXP_S_IFMT) == LXP_S_IFLNK)
		return -LXP_ELOOP;
	if (!is_dir(st.mode))
		return -LXP_ENOTDIR;
	if (missing)
		return -LXP_ENOENT;
	if (!lxp_overlay_permitted(p, st.mode, st.uid, st.gid, 3, 1))
		return -LXP_EACCES;
	uint32_t uid = p->group->uid.effective;
	if (victim >= 0 && (st.mode & 01000u) && uid && uid != st.uid &&
	    uid != lxp_wnode_at(victim)->uid)
		return -LXP_EPERM;
	return 0;
}

static int overlay_create(lxp_proc_t *p, const char *path, uint32_t mode)
{
	int wi = lxp_wfs_create(path, mode);
	if (wi >= 0) {
		lxp_wnode_t *node = lxp_wnode_at(wi);
		node->uid = p->group->uid.effective;
		node->gid = p->group->gid.effective;
	}
	return wi;
}

int lxp_in_group(const lxp_thread_group_t *group, uint32_t gid, int effective)
{
	if ((effective ? group->gid.effective : group->gid.real) == gid)
		return 1;
	for (uint32_t i = 0; i < group->ngroups; i++)
		if (group->groups[i] == gid)
			return 1;
	return 0;
}

int lxp_overlay_permitted(const lxp_proc_t *p, uint32_t mode, uint32_t uid, uint32_t gid,
			  uint32_t requested, int effective)
{
	const lxp_thread_group_t *group = p->group;
	uint32_t user = effective ? group->uid.effective : group->uid.real;
	if (user == 0)
		return !(requested & 1u) || is_dir(mode) ||
		       ((mode & LXP_S_IFMT) == LXP_S_IFREG && (mode & 0111u));

	if (user == uid)
		mode >>= 6;
	else if (lxp_in_group(group, gid, effective))
		mode >>= 3;
	return (mode & requested) == requested;
}

static long overlay_open(lxp_proc_t *p, const char *path, int flags, uint32_t create_mode)
{
	int access = flags & LXP_O_ACCMODE;
	if (access == 3 || ((flags & LXP_O_DIRECTORY) && (flags & LXP_O_CREAT)))
		return -LXP_EINVAL;
	uint32_t requested = access == LXP_O_RDONLY ? 4u : access == LXP_O_WRONLY ? 2u : 6u;
	if (flags & LXP_O_TRUNC)
		requested |= 2u;
	int modifying = (requested & 2u) || (flags & LXP_O_CREAT);
	int wi = lxp_wfs_find(path);
	int creating = wi < 0;
	if (creating) {
		int fi = lxp_fs_lookup(p, path);
		if (fi >= 0) {
			fi = lxp_fs_follow(p, fi, 1);
			if (fi < 0)
				return fi;
			const lxp_file_t *f = &p->fs[fi];
			uint32_t mode = lxp_file_mode(f);
			if ((mode & LXP_S_IFMT) == LXP_S_IFLNK)
				return -LXP_ELOOP;
			if ((flags & LXP_O_DIRECTORY) && !is_dir(mode))
				return -LXP_ENOTDIR;
			/* O_CREAT cannot replace a name held by the image. */
			if (modifying)
				return is_dir(mode) ? -LXP_EISDIR : -LXP_EROFS;
			if (!lxp_overlay_permitted(p, mode, f->uid, f->gid, requested, 1))
				return -LXP_EACCES;
			return lxp_sys_fd_alloc(p, LXP_FD_FILE, fi, 0, flags);
		}
		if (!(flags & LXP_O_CREAT))
			return -LXP_ENOENT;
		long rc = parent_check(p, path, -1);
		if (rc < 0)
			return rc;
		create_mode &= 0777u & ~p->fs_context->umask;
		wi = overlay_create(p, path, LXP_S_IFREG | create_mode);
		if (wi < 0)
			return -LXP_ENOSPC;
	} else {
		const lxp_wnode_t *node = lxp_wnode_at(wi);
		if ((node->mode & LXP_S_IFMT) == LXP_S_IFLNK)
			return -LXP_ELOOP;
		if ((flags & LXP_O_DIRECTORY) && !is_dir(node->mode))
			return -LXP_ENOTDIR;
		if (modifying && is_dir(node->mode))
			return -LXP_EISDIR;
		if (!lxp_overlay_permitted(p, node->mode, node->uid, node->gid, requested, 1))
			return -LXP_EACCES;
	}
	int fd = lxp_sys_fd_alloc(p, LXP_FD_TMPFS, wi, 0, flags);
	if (fd < 0) {
		if (creating)
			lxp_wfs_free(wi);
		return fd;
	}
	if (flags & LXP_O_TRUNC)
		lxp_wfs_shrink(wi, 0);
	return fd;
}

static long overlay_stat_ids(lxp_proc_t *p, const char *path, int follow, struct lxp_stat *st,
			     int effective)
{
	int wi = lxp_wfs_find(path);
	if (wi >= 0) {
		lxp_wfs_stat(wi, st);
		return 0;
	}
	int fi = lxp_fs_lookup(p, path);
	if (fi >= 0 && follow)
		fi = lxp_fs_follow(p, fi, effective);
	if (fi == -LXP_EACCES)
		return fi;
	if (fi >= 0) {
		const lxp_file_t *f = &p->fs[fi];
		lxp_stat_init(st, LXP_INO_ROOTFS + (uint32_t)fi, lxp_file_mode(f), f->size);
		st->uid = f->uid;
		st->gid = f->gid;
		return 0;
	}
	if (path[0] == '/' && path[1] == '\0') {
		/* An image without a "." entry: the root, numbered after the rootfs entries. */
		lxp_stat_init(st, LXP_INO_ROOTFS + (uint32_t)p->fs_count, LXP_S_IFDIR | 0755u, 0);
		return 0;
	}
	return -LXP_ENOENT;
}

static long overlay_stat(lxp_proc_t *p, const char *path, int follow, struct lxp_stat *st)
{
	return overlay_stat_ids(p, path, follow, st, 1);
}

static long overlay_statfs(lxp_proc_t *p, const char *path, struct lxp_statfs64 *st)
{
	struct lxp_stat unused;
	long rc = overlay_stat(p, path, 1, &unused);
	if (rc < 0)
		return rc;
	lxp_wfs_statfs(st);
	return 0;
}

static int overlay_exists(lxp_proc_t *p, const char *path)
{
	struct lxp_stat st;
	return overlay_stat(p, path, 0, &st) == 0;
}

static long overlay_mkdir(lxp_proc_t *p, const char *path, uint32_t mode)
{
	if (overlay_exists(p, path))
		return -LXP_EEXIST;
	long rc = parent_check(p, path, -1);
	if (rc < 0)
		return rc;
	mode &= 01777u & ~p->fs_context->umask;
	return overlay_create(p, path, LXP_S_IFDIR | mode) < 0 ? -LXP_ENOSPC : 0;
}

/* unlink (dir = 0) or rmdir (dir = 1) of a tmpfs node; rootfs entries stay. */
static long overlay_remove(lxp_proc_t *p, const char *path, int dir)
{
	int wi = lxp_wfs_find(path);
	if (wi < 0)
		return lxp_fs_lookup(p, path) >= 0 ? -LXP_EROFS : -LXP_ENOENT;
	int node_is_dir = is_dir(lxp_wnode_at(wi)->mode);
	if (dir && !node_is_dir)
		return -LXP_ENOTDIR;
	if (!dir && node_is_dir)
		return -LXP_EISDIR;
	if (p->group->uid.effective) {
		long rc = parent_check(p, path, wi);
		if (rc < 0)
			return rc;
	}
	for (int j = 0; node_is_dir && j < LXP_NWNODE; j++)
		if (lxp_wnode_at(j)->used && lxp_path_child_name(path, lxp_wnode_at(j)->path))
			return -LXP_ENOTEMPTY;
	lxp_wfs_free(wi); /* reclaim the node and its pool bytes */
	return 0;
}

static long overlay_symlink(lxp_proc_t *p, const char *target, size_t target_len,
			    const char *path)
{
	if (overlay_exists(p, path))
		return -LXP_EEXIST;
	long rc = parent_check(p, path, -1);
	if (rc < 0)
		return rc;
	int wi = overlay_create(p, path, LXP_S_IFLNK | 0777u);
	if (wi < 0)
		return -LXP_ENOSPC;
	if (lxp_wfs_reserve(wi, target_len) < 0) {
		lxp_wfs_free(wi); /* roll back the just-created node (its data is still NULL) */
		return -LXP_ENOSPC;
	}
	memcpy(lxp_wnode_at(wi)->data, target, target_len);
	lxp_wnode_at(wi)->size = target_len;
	return 0;
}

/*
 * link(from, to): tmpfs has no shared-inode / link-count model (st_nlink is always 1), so
 * a true hard link is not representable. The call makes @p to an independent copy of
 * @p from's current bytes -- enough for `ln a b` and the write-temp / link / unlink-temp
 * idiom (dropbear host keys, mkstemp-based writers, editors). @p from may be a rootfs or
 * tmpfs file; a directory is EPERM, as on Linux, and a trailing symlink is not followed.
 */
static long overlay_link(lxp_proc_t *p, const char *from, const char *to)
{
	if (overlay_exists(p, to))
		return -LXP_EEXIST;
	const uint8_t *src;
	size_t len;
	uint32_t mode, uid, gid;
	int wi = lxp_wfs_find(from);
	if (wi >= 0) {
		const lxp_wnode_t *node = lxp_wnode_at(wi);
		src = node->data;
		len = node->size;
		mode = node->mode;
		uid = node->uid;
		gid = node->gid;
	} else {
		int fi = lxp_fs_lookup(p, from);
		if (fi < 0)
			return -LXP_ENOENT;
		const lxp_file_t *file = &p->fs[fi];
		src = file->data;
		len = file->size;
		mode = lxp_file_mode(file);
		uid = file->uid;
		gid = file->gid;
	}
	long rc = parent_check(p, to, -1);
	if (rc < 0)
		return rc;
	if (is_dir(mode))
		return -LXP_EPERM;
	if (!lxp_overlay_permitted(p, mode, uid, gid, 4, 1))
		return -LXP_EACCES;
	int ni = overlay_create(p, to, LXP_S_IFREG | (mode & 0777u));
	if (ni < 0)
		return -LXP_ENOSPC;
	if (len > 0) {
		if (lxp_wfs_reserve(ni, len) < 0) {
			lxp_wfs_free(ni);
			return -LXP_ENOSPC;
		}
		/* the arena never moves the source block */
		memcpy(lxp_wnode_at(ni)->data, src, len);
		lxp_wnode_at(ni)->size = len;
	}
	return 0;
}

static long overlay_rename(lxp_proc_t *p, const char *from, const char *to)
{
	int wi = lxp_wfs_find(from);
	if (wi < 0)
		return lxp_fs_lookup(p, from) >= 0 ? -LXP_EROFS : -LXP_ENOENT;
	int di = lxp_wfs_find(to);
	if (di == wi)
		return 0;
	if (di < 0 && lxp_fs_lookup(p, to) >= 0)
		return -LXP_EROFS; /* it would replace a name the rootfs holds */
	if (p->group->uid.effective) {
		long rc = parent_check(p, from, wi);
		if (rc < 0)
			return rc;
	}
	/* Only the destination lookup may issue a provider stat during replay. */
	long rc = parent_check(p, to, di);
	if (rc < 0)
		return rc;
	return lxp_wfs_rename(wi, to);
}

static int overlay_mutable_node(lxp_proc_t *p, const char *path)
{
	int wi = lxp_wfs_find(path);
	if (wi >= 0 && (lxp_wnode_at(wi)->mode & LXP_S_IFMT) != LXP_S_IFLNK)
		return wi;
	struct lxp_stat st;
	long rc = overlay_stat(p, path, 1, &st);
	if (rc < 0)
		return rc;
	return (st.mode & LXP_S_IFMT) == LXP_S_IFLNK ? -LXP_ELOOP : -LXP_EROFS;
}

static long overlay_chmod(lxp_proc_t *p, const char *path, uint32_t mode)
{
	int wi = overlay_mutable_node(p, path);
	return wi < 0 ? wi : lxp_wfs_chmod(p, wi, mode);
}

static long overlay_chown(lxp_proc_t *p, const char *path, uint32_t uid, uint32_t gid)
{
	int wi = overlay_mutable_node(p, path);
	return wi < 0 ? wi : lxp_wfs_chown(p, wi, uid, gid);
}

/* Times are not tracked, but the existence check must be honest: `touch` probes with
 * utimensat first and only creates the file on ENOENT. */
static long overlay_utimens(lxp_proc_t *p, const char *path)
{
	return overlay_exists(p, path) ? 0 : -LXP_ENOENT;
}

/* The target of a tmpfs or rootfs symlink. */
static long overlay_readlink(lxp_proc_t *p, const char *path, char *out, size_t cap)
{
	uint32_t mode;
	const uint8_t *data;
	size_t size;
	int wi = lxp_wfs_find(path);
	if (wi >= 0) {
		mode = lxp_wnode_at(wi)->mode;
		data = lxp_wnode_at(wi)->data;
		size = lxp_wnode_at(wi)->size;
	} else {
		int fi = lxp_fs_lookup(p, path);
		if (fi < 0)
			return overlay_exists(p, path) ? -LXP_EINVAL : -LXP_ENOENT;
		mode = lxp_file_mode(&p->fs[fi]);
		data = p->fs[fi].data;
		size = p->fs[fi].size;
	}
	if ((mode & LXP_S_IFMT) != LXP_S_IFLNK || !data)
		return -LXP_EINVAL;
	size_t n = size < cap ? size : cap;
	memcpy(out, data, n);
	return (long)n;
}

long lxp_overlay_foreign_link(lxp_proc_t *p, const char *path, char *out, size_t cap, int effective)
{
	int wi = lxp_wfs_find(path);
	if (wi >= 0) {
		if ((lxp_wnode_at(wi)->mode & LXP_S_IFMT) != LXP_S_IFLNK)
			return 0;
	} else {
		int fi = lxp_fs_lookup(p, path);
		if (fi < 0 || (lxp_file_mode(&p->fs[fi]) & LXP_S_IFMT) != LXP_S_IFLNK)
			return 0;
		fi = lxp_fs_follow(p, fi, effective);
		if (fi != -LXP_ENOENT)
			return fi < 0 ? fi : 0; /* stays in the rootfs or denied */
	}
	long n = overlay_readlink(p, path, out, cap);
	return n > 0 ? n : 0;
}

/* A rootfs file cannot be written, but a directory can take new names. */
long lxp_overlay_access(lxp_proc_t *p, const char *path, int mode, int effective)
{
	struct lxp_stat st;
	long rc = overlay_stat_ids(p, path, 1, &st, effective);
	if (rc < 0)
		return rc;
	if ((st.mode & LXP_S_IFMT) == LXP_S_IFLNK)
		return -LXP_ELOOP;
	if ((mode & 2) && lxp_wfs_find(path) < 0 && !is_dir(st.mode))
		return -LXP_EROFS;
	return lxp_overlay_permitted(p, st.mode, st.uid, st.gid, mode, effective) ? 0 : -LXP_EACCES;
}

/* A rootfs symlink is followed, and the cwd names the directory it leads to: paths do
 * not resolve symlinks in their leading components, so the link's own name would not
 * work as a base for relative paths. */
static long overlay_chdir(lxp_proc_t *p, const char *path)
{
	struct lxp_stat st;
	long rc = overlay_stat(p, path, 1, &st);
	if (rc < 0)
		return rc;
	if (!is_dir(st.mode))
		return -LXP_ENOTDIR;
	if (!lxp_overlay_permitted(p, st.mode, st.uid, st.gid, 1, 1))
		return -LXP_EACCES;
	const char *dir = path;
	if (lxp_wfs_find(path) < 0) {
		int fi = lxp_fs_follow(p, lxp_fs_lookup(p, path), 1);
		if (fi >= 0)
			dir = p->fs[fi].path;
	}
	if (strlen(dir) >= sizeof(p->fs_context->cwd))
		return -LXP_ENAMETOOLONG;
	strcpy(p->fs_context->cwd, dir);
	return 0;
}

int lxp_rootfs_executable(const lxp_proc_t *p, const lxp_file_t *file)
{
	uint32_t mode = lxp_file_mode(file);
	return (mode & LXP_S_IFMT) == LXP_S_IFREG &&
	       lxp_overlay_permitted(p, mode, file->uid, file->gid, 1, 1);
}

/* A rootfs program is loaded in place; a tmpfs one is copied out first. */
static long overlay_exec(lxp_proc_t *p, const char *path, const uint8_t **data, size_t *size,
			 int *rootfs_index)
{
	int wi = lxp_wfs_find(path);
	if (wi >= 0) {
		const lxp_wnode_t *node = lxp_wnode_at(wi);
		if ((node->mode & LXP_S_IFMT) != LXP_S_IFREG ||
		    !lxp_overlay_permitted(p, node->mode, node->uid, node->gid, 1, 1))
			return -LXP_EACCES;
		*data = node->data;
		*size = node->size;
		*rootfs_index = -1;
		return 0;
	}
	/* Follow symlinks, e.g. /bin/echo -> busybox (Buildroot installs applets as symlinks). */
	int fi = lxp_fs_follow(p, lxp_fs_lookup(p, path), 1);
	if (fi < 0)
		return fi;
	if (!lxp_rootfs_executable(p, &p->fs[fi]))
		return -LXP_EACCES;
	*data = p->fs[fi].data;
	*size = p->fs[fi].size;
	*rootfs_index = fi;
	return 0;
}

const lxp_mount_ops_t lxp_overlay_mount_ops = {
	.open = overlay_open,
	.stat = overlay_stat,
	.statfs = overlay_statfs,
	.mkdir = overlay_mkdir,
	.remove = overlay_remove,
	.symlink = overlay_symlink,
	.link = overlay_link,
	.rename = overlay_rename,
	.chmod = overlay_chmod,
	.chown = overlay_chown,
	.utimens = overlay_utimens,
	.readlink = overlay_readlink,
	.chdir = overlay_chdir,
	.exec = overlay_exec,
	.magic = LXP_TMPFS_MAGIC,
	.name_errno = LXP_EROFS,
};
