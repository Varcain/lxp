/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Path resolution: normalize "." / ".." / duplicate slashes, resolve a user path
 * against the process cwd to an absolute path, and look a path up in the read-only
 * cpio rootfs. The dispatcher calls lxp_resolve_path()
 * and lxp_fs_lookup() (see fs/lxp_path.h).
 */
#include "fs/lxp_path.h"

#include "fs/lxp_mount.h"
#include "fs/lxp_tmpfs.h"
#include "fs/lxp_vfs.h"
#include "lxp_internal.h" /* lxp_guest_strnlen, lxp_file_mode */
#include "lxp_linux_uapi.h"
#include "proc/lxp_proc.h"

#include <string.h>

/* External mounts require effective root even for real-ID access probes.
 * Only searched directories need a local mode check. */
static int walk_permitted(const struct lxp_walk *walk, const char *path, int search)
{
	const lxp_proc_t *p = walk->proc;
	int effective = walk->effective;
	if (!p || lxp_proc_storage_root(p, effective))
		return 1;
	if (!p->group)
		return 0;
	if (!walk->archive) {
		const lxp_mount_ops_t *m = lxp_mount_of(p, path);
#if LXP_ENABLE_FS
		if (m == &lxp_hostfs_mount_ops)
			return 0;
#endif
#if LXP_ENABLE_NETFS
		if (m == &lxp_netfs_mount_ops)
			return 0;
#endif
		if (m != &lxp_overlay_mount_ops)
			return 1;
	}
	if (!search || (!effective && !p->group->uid.real))
		return 1;
	/* Flat rootfs tables may omit directories. Check known entries only. */
	if (!walk->archive) {
		int wi = lxp_wfs_find(path);
		if (wi >= 0) {
			const lxp_wnode_t *n = lxp_wnode_at(wi);
			return (n->mode & LXP_S_IFMT) != LXP_S_IFDIR ||
			       lxp_overlay_permitted(p, n->mode, n->uid, n->gid, 1, effective);
		}
	}
	int fi = lxp_fs_lookup(p, path);
	if (fi < 0)
		return 1;
	const lxp_file_t *f = &p->fs[fi];
	uint32_t mode = lxp_file_mode(f);
	return (mode & LXP_S_IFMT) != LXP_S_IFDIR ||
	       lxp_overlay_permitted(p, mode, f->uid, f->gid, 1, effective);
}

/* Link targets are counted bytes. Save only the unconsumed suffix for each
 * expansion, without allocating a path buffer per hop. */
struct path_part {
	const char *data;
	size_t len;
};

static long parent_link(const lxp_proc_t *p, const char *path, struct path_part *target)
{
	int wi = lxp_wfs_find(path);
	if (wi >= 0) {
		const lxp_wnode_t *n = lxp_wnode_at(wi);
		uint32_t kind = n->mode & LXP_S_IFMT;
		if (kind != LXP_S_IFLNK)
			return kind != LXP_S_IFDIR ? -LXP_ENOTDIR : 0;
		*target = (struct path_part){(const char *)n->data, n->size};
	} else {
		int fi = lxp_fs_lookup(p, path);
		if (fi < 0) {
			/* A flat archive can omit a directory if it lists a descendant. */
			for (int i = 0; i < p->fs_count; i++)
				if (lxp_path_under(p->fs[i].path, path))
					return 0;
			return -LXP_ENOENT;
		}
		uint32_t kind = lxp_file_mode(&p->fs[fi]) & LXP_S_IFMT;
		if (kind != LXP_S_IFLNK)
			return kind != LXP_S_IFDIR ? -LXP_ENOTDIR : 0;
		*target = (struct path_part){(const char *)p->fs[fi].data, p->fs[fi].size};
	}
	return 1;
}

/* The prefix before start is an already held cwd, dirfd or link directory.
 * Return 1 to repeat the original lexical walk across a mount boundary. */
static long walk_path(const struct lxp_walk *walk, const char *in, size_t start, char *out,
		      size_t outlen, int expand)
{
	struct path_part pending[LXP_SYMLOOP_MAX];
	int depth = 0, hops = 0;
	long invalid_parent = 0;
	size_t ol = 0, remaining = 0;
	out[0] = '\0';
	const char *s = in, *end = in + strlen(in);
	for (;;) {
		while (s < end && *s == '/')
			s++;
		if (s == end) {
			if (!depth)
				break;
			struct path_part part = pending[--depth];
			s = part.data;
			end = s + part.len;
			remaining -= part.len;
			continue;
		}
		int search = depth || (size_t)(s - in) >= start;
		if (search && !walk_permitted(walk, ol ? out : "/", 1))
			return -LXP_EACCES;
		const char *seg = s;
		while (s < end && *s != '/') {
			if (!*s)
				return -LXP_ENOENT;
			s++;
		}
		size_t seglen = (size_t)(s - seg);
		if (seglen == 1 && seg[0] == '.') {
			continue; /* "." → current dir */
		}
		if (seglen == 2 && seg[0] == '.' && seg[1] == '.') {
			while (ol > 0 && out[ol - 1] != '/') /* drop last component */
				ol--;
			if (ol > 0)
				ol--; /* drop the separating '/' */
			out[ol] = '\0';
			continue;
		}
		if (ol + 1 + seglen >= outlen)
			return -LXP_ENAMETOOLONG;
		size_t parent = ol;
		out[ol++] = '/';
		memcpy(out + ol, seg, seglen);
		ol += seglen;
		out[ol] = '\0';
		if (!expand || !search)
			continue;
		if (lxp_mount_of(walk->proc, out) != &lxp_overlay_mount_ops) {
			if (hops)
				return walk_permitted(walk, out, 0) ? 1 : -LXP_EACCES;
			continue;
		}
		/* Leave the last name for the syscall's own follow policy. */
		const char *next = s;
		while (next < end && *next == '/')
			next++;
		struct path_part target;
		if (!depth && next == end) {
			if (hops && s < end &&
			    parent_link(walk->proc, out, &target) == -LXP_ENOTDIR)
				return invalid_parent ? invalid_parent : -LXP_ENOTDIR;
			continue;
		}
		long rc = parent_link(walk->proc, out, &target);
		if (rc <= 0) {
			/* Ordinary lexical paths can omit parents. A local alias must
			 * not make an invalid prefix disappear through "..". */
			if (!invalid_parent)
				invalid_parent = rc;
			continue;
		}
		if (!target.data || !target.len)
			return -LXP_ENOENT;
		if (hops++ == LXP_SYMLOOP_MAX)
			return -LXP_ELOOP;
		pending[depth++] = (struct path_part){s, (size_t)(end - s)};
		remaining += (size_t)(end - s);
		int absolute = target.data[0] == '/';
		ol = absolute ? 0 : parent;
		out[ol] = '\0';
		if (target.len >= LXP_PATH_MAX ||
		    ol + !absolute + target.len + remaining >= LXP_PATH_MAX)
			return -LXP_ENAMETOOLONG;
		s = target.data;
		end = s + target.len;
	}
	if (hops && invalid_parent)
		return invalid_parent;
	if (ol == 0) { /* everything collapsed away → root */
		out[0] = '/';
		out[1] = '\0';
	}
	return walk_permitted(walk, out, 0) ? 0 : -LXP_EACCES;
}

static long normalize_abs(const struct lxp_walk *walk, const char *in, size_t start, char *out,
			  size_t outlen)
{
	if (outlen < 2)
		return -LXP_ENAMETOOLONG;
	long rc = walk_path(walk, in, start, out, outlen, !walk->archive);
	/* Provider-backed parents retain the supplied spelling. Only the existing
	 * parent check may issue a provider stat during a replay. */
	return rc == 1 ? walk_path(walk, in, start, out, outlen, 0) : rc;
}

/* Join a relative @p in onto the absolute @p base (an absolute @p in ignores it) and
 * normalize into out[outlen]. */
static long resolve_from(const struct lxp_walk *walk, const char *base, const char *in, char *out,
			 size_t outlen, int *dots)
{
	char joined[LXP_PATH_MAX];
	size_t jl = 0;
	if (in[0] != '/') { /* prefix the base (which is absolute + normalized) */
		for (const char *c = base; *c; c++) {
			if (jl + 2 >= sizeof(joined))
				return -LXP_ENAMETOOLONG;
			joined[jl++] = *c;
		}
		joined[jl++] = '/';
	}
	size_t start = jl;
	for (const char *c = in; *c; c++) {
		if (jl + 1 >= sizeof(joined))
			return -LXP_ENAMETOOLONG;
		joined[jl++] = *c;
	}
	joined[jl] = '\0';
	long rc = normalize_abs(walk, joined, start, out, outlen);
	if (rc == 0 && dots) {
		/* Inspect the same guest name we copied for normalization. */
		while (jl > start && joined[jl - 1] == '/')
			jl--;
		joined[jl] = '\0';
		const char *base_name = strrchr(joined, '/');
		base_name = base_name ? base_name + 1 : joined;
		*dots = !strcmp(base_name, ".") ? 1 : !strcmp(base_name, "..") ? 2 : 0;
	}
	return rc;
}

long lxp_resolve_path(lxp_proc_t *p, const char *in, char *out, size_t outlen)
{
	return lxp_resolve_path_at(p, LXP_AT_FDCWD, in, out, outlen, 1);
}

long lxp_resolve_path_at(lxp_proc_t *p, int dirfd, const char *in, char *out, size_t outlen,
			 int effective)
{
	return lxp_resolve_name_at(p, dirfd, in, out, outlen, effective, NULL);
}

long lxp_resolve_name_at(lxp_proc_t *p, int dirfd, const char *in, char *out, size_t outlen,
			 int effective, int *dots)
{
	if (lxp_guest_strnlen(p, in, LXP_PATH_MAX) < 0)
		return -LXP_EFAULT;
	struct lxp_walk walk = {p, effective, 0};
	if (dirfd == LXP_AT_FDCWD || in[0] == '/')
		return resolve_from(&walk, p->fs_context->cwd, in, out, outlen, dots);
	/* resolve_from copies the base before writing the normalized path. */
	long rc = lxp_vfs_dir_path(p, dirfd, out, outlen);
	return rc < 0 ? rc : resolve_from(&walk, out, in, out, outlen, dots);
}

long lxp_resolve_path_trusted(const lxp_proc_t *p, const char *in, char *out, size_t outlen)
{
	/* No lxp_guest_strnlen() here, and that is the point: `in` is a string the kernel
	 * copied out of a file's own bytes, so it does not live in the guest's
	 * region and lxp_resolve_path()'s pointer guard rejects it with -EFAULT — which
	 * the #! path reported as ENOENT, making every interpreter script
	 * unrunnable on target. There is no pointer to validate here, only content. */
	if (!in || in[0] != '/')
		return -LXP_EINVAL;
	return normalize_abs(&(struct lxp_walk){p, 1, 1}, in, 0, out, outlen);
}

/* Find the rootfs index for an absolute path in (fs,count), or -1. */
static int fsx_lookup(const lxp_file_t *fs, int count, const char *abspath)
{
	for (int i = 0; i < count; i++)
		if (strcmp(fs[i].path, abspath) == 0)
			return i;
	return -1;
}

long lxp_path_link_target(const struct lxp_walk *walk, const char *link, const char *target,
			  size_t len, char *out, size_t outlen)
{
	char raw[LXP_PATH_MAX];
	size_t rl = 0;
	if (len == 0 || target[0] != '/') { /* relative to the link's own directory */
		const char *base = strrchr(link, '/');
		rl = base ? (size_t)(base - link + 1) : 0;
		if (rl >= sizeof(raw))
			return -LXP_ENAMETOOLONG;
		memcpy(raw, link, rl);
	}
	if (rl + len >= sizeof(raw))
		return -LXP_ENAMETOOLONG;
	memcpy(raw + rl, target, len);
	raw[rl + len] = '\0';
	return normalize_abs(walk, raw, rl, out, outlen);
}

/*
 * Follow symlinks from rootfs index `idx` (up to LXP_SYMLOOP_MAX hops), each target
 * normalized against the link's own directory (so e.g. /sbin/init -> ../bin/busybox
 * resolves to /bin/busybox). Returns the final non-symlink index, -EACCES or -1.
 */
static int fsx_follow(const struct lxp_walk *walk, const lxp_file_t *fs, int count, int idx,
		      char *abs)
{
	for (int hop = 0; hop < LXP_SYMLOOP_MAX && idx >= 0; hop++) {
		const lxp_file_t *lnk = &fs[idx];
		if ((lxp_file_mode(lnk) & LXP_S_IFMT) != LXP_S_IFLNK)
			return idx;
		const char *tgt = (const char *)lnk->data;
		size_t tl = lnk->size;
		if (!tgt || tl == 0)
			return -1;
		long rc = lxp_path_link_target(walk, lnk->path, tgt, tl, abs, LXP_PATH_MAX);
		if (rc < 0)
			return rc == -LXP_EACCES ? -LXP_EACCES : -1;
		idx = fsx_lookup(fs, count, abs);
	}
	return idx;
}

/* Find the rootfs index for an absolute path, or -1. */
int lxp_fs_lookup(const lxp_proc_t *p, const char *abspath)
{
	return fsx_lookup(p->fs, p->fs_count, abspath);
}

int lxp_fs_follow(const lxp_proc_t *p, int idx, int effective)
{
	char abs[LXP_PATH_MAX];
	int fi = fsx_follow(&(struct lxp_walk){p, effective, 1}, p->fs, p->fs_count, idx, abs);
	return fi == -1 ? -LXP_ENOENT : fi;
}

/* PT_INTERP must still match the raw name used when committing the image. */
int lxp_fs_interpreter(const lxp_proc_t *p, const char *path, int script)
{
	char abs[LXP_PATH_MAX];
	long rc = lxp_resolve_path_trusted(p, path, abs, sizeof(abs));
	if (rc < 0)
		return rc == -LXP_EACCES ? -LXP_EACCES : -LXP_ENOENT;
	int idx = lxp_fs_lookup(p, script ? abs : path);
	int fi = fsx_follow(&(struct lxp_walk){p, 1, 1}, p->fs, p->fs_count, idx, abs);
	return fi == -1 ? -LXP_ENOENT : fi;
}

/*
 * Resolve an absolute path through (fs,count), following symlinks, to its target file's
 * bytes. Public so the run loop can locate the FDPIC interpreter (ld.so) at launch, before
 * a proc (and its fd table) exists. Returns 0 + sets data/len, or -ENOENT.
 */
long lxp_rootfs_resolve(const lxp_file_t *fs, int count, const char *abspath,
			    const uint8_t **data, size_t *len)
{
	int idx = lxp_rootfs_resolve_index(fs, count, abspath);
	if (idx < 0)
		return -LXP_ENOENT;
	if (data)
		*data = fs[idx].data;
	if (len)
		*len = fs[idx].size;
	return 0;
}

int lxp_rootfs_resolve_index(const lxp_file_t *fs, int count, const char *abspath)
{
	if (!fs || count < 0 || !abspath)
		return -1;
	char abs[LXP_PATH_MAX];
	return fsx_follow(&(struct lxp_walk){NULL, 1, 1}, fs, count, fsx_lookup(fs, count, abspath),
			  abs);
}

size_t lxp_path_under(const char *path, const char *prefix)
{
	size_t n = strlen(prefix);
	if (n == 1 && prefix[0] == '/')
		return path[0] == '/' ? 1u : 0u;
	if (n == 0 || strncmp(path, prefix, n) != 0)
		return 0;
	return path[n] == '\0' || path[n] == '/' ? n : 0u;
}

const char *lxp_path_child_name(const char *dir, const char *path)
{
	if (dir[0] == '/' && dir[1] == 0) { /* root */
		if (path[0] != '/' || path[1] == 0)
			return NULL;
		return strchr(path + 1, '/') ? NULL : path + 1;
	}
	size_t dl = strlen(dir);
	if (strncmp(path, dir, dl) != 0 || path[dl] != '/')
		return NULL;
	const char *name = path + dl + 1;
	return (*name && !strchr(name, '/')) ? name : NULL;
}

uint32_t lxp_path_hash(uint32_t hash, const char *text)
{
	for (const unsigned char *c = (const unsigned char *)text; *c; c++) {
		hash ^= *c;
		hash *= 16777619u;
	}
	return hash;
}
