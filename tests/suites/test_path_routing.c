/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Golden path routing: which namespace answers each path-name syscall, pinned per path
 * so a change to the routing shows up as a changed cell. Every cell runs one syscall
 * against a fresh world:
 *   rootfs  /, /bin, /bin/busybox, /bin/sh -> busybox, /etc, /etc/hosts, /etclink -> etc,
 *           and the empty mount-point directories /dev, /proc, /tmp, /data, /mnt, /mnt/pi
 *   tmpfs   /tmp/w (file) and /tmp/wd (directory)
 *   hostfs  a fake provider at /data holding the file /f and the directory /d
 *   netfs   configured at /mnt/pi with no server, so a call that reaches it parks
 *   /dev    the built-in console and pty nodes plus a registered /dev/rtest
 * A cell is 0 or the negated errno the call returned, or the namespace that served it
 * (for open, stat and the calls that create or remove a name).
 */
#include "../framework/lxp_test.h"
#include "../framework/lxp_mock_fdpic.h"
#include "../framework/lxp_proc_fixture.h"
#include "../framework/lxp_stat_view.h"

#include "dev/lxp_dev.h"
#include "fs/lxp_stat.h"
#include "fs/lxp_tmpfs.h"
#include "lxp/lxp_fs_ops.h"
#include "lxp_guest.h"
#include "lxp_provider.h"
#include "netfs/lxp_netfs.h"
#include "proc/lxp_exec_stage.h"
#include "pty/lxp_pty.h"

#include <stdio.h>
#include <string.h>

enum {
	ROOT = 1000, /* read-only rootfs */
	TMP,	     /* writable tmpfs overlay */
	PROC,	     /* synthetic /proc */
	CONS,	     /* console, null and random nodes */
	PTY,	     /* pseudo-terminal nodes */
	DEV,	     /* registered character device */
	HOST,	     /* hostfs provider at /data */
	NET,	     /* netfs at /mnt/pi: the call parked on a 9P request */
	SKIP,	     /* not exercised here */
};
#define E(name) (-LXP_E##name)

/* ---- fake hostfs volume ----------------------------------------------------- */

static char g_host_op[96]; /* the last mutation the provider performed */
static int g_host_handle;
static int g_host_stats;
static int g_host_requests;

static uint8_t host_type(const char *path)
{
	if (strcmp(path, "/") == 0 || strcmp(path, "/d") == 0)
		return LXP_FS_TYPE_DIR;
	if (strcmp(path, "/f") == 0)
		return LXP_FS_TYPE_FILE;
	return LXP_FS_TYPE_UNKNOWN;
}

static void host_record(const char *op, const char *path)
{
	snprintf(g_host_op, sizeof(g_host_op), "%s %s", op, path);
}

static void host_request_owner(uint64_t owner)
{
	(void)owner;
	g_host_requests++;
}

static int host_is_mounted(void)
{
	return 1;
}

static int host_volume_stat(lxp_fs_volume_stat_t *out)
{
	memset(out, 0, sizeof(*out));
	out->blocks = 64u;
	out->block_size = 512u;
	out->fragment_size = 512u;
	out->name_max = 255u;
	return LXP_OK;
}

static int host_object_open(const char *path, unsigned flags, int require_dir,
			    lxp_fs_open_result_t *out)
{
	memset(out, 0, sizeof(*out));
	uint8_t type = host_type(path);
	if (type == LXP_FS_TYPE_UNKNOWN) {
		if (!(flags & LXP_FS_O_CREATE))
			return LXP_ERR_NOT_FOUND;
		type = LXP_FS_TYPE_FILE;
	}
	if (type == LXP_FS_TYPE_DIR) {
		if (!require_dir && (flags & (LXP_FS_O_WRITE | LXP_FS_O_CREATE | LXP_FS_O_TRUNC)))
			return LXP_ERR_IS_DIR;
		out->handle.dir = (lxp_fs_dir_t)&g_host_handle;
	} else {
		if (require_dir)
			return LXP_ERR_NOT_DIR;
		out->handle.file = (lxp_fs_file_t)&g_host_handle;
	}
	out->type = type;
	return LXP_OK;
}

static int host_file_close(lxp_fs_file_t file)
{
	(void)file;
	return LXP_OK;
}

static int host_dir_close(lxp_fs_dir_t dir)
{
	(void)dir;
	return LXP_OK;
}

static int host_path_stat(const char *path, lxp_fs_stat_t *out)
{
	memset(out, 0, sizeof(*out));
	g_host_stats++;
	out->type = host_type(path);
	return out->type == LXP_FS_TYPE_UNKNOWN ? LXP_ERR_NOT_FOUND : LXP_OK;
}

static int host_mkdir(const char *path)
{
	if (host_type(path) != LXP_FS_TYPE_UNKNOWN)
		return LXP_ERR_ALREADY_EXISTS;
	host_record("mkdir", path);
	return LXP_OK;
}

static int host_rmdir(const char *path)
{
	uint8_t type = host_type(path);
	if (type == LXP_FS_TYPE_UNKNOWN)
		return LXP_ERR_NOT_FOUND;
	if (type != LXP_FS_TYPE_DIR)
		return LXP_ERR_NOT_DIR;
	host_record("rmdir", path);
	return LXP_OK;
}

static int host_unlink(const char *path)
{
	uint8_t type = host_type(path);
	if (type == LXP_FS_TYPE_UNKNOWN)
		return LXP_ERR_NOT_FOUND;
	if (type == LXP_FS_TYPE_DIR)
		return LXP_ERR_IS_DIR;
	host_record("unlink", path);
	return LXP_OK;
}

static int host_rename(const char *old_path, const char *new_path)
{
	(void)new_path;
	if (host_type(old_path) == LXP_FS_TYPE_UNKNOWN)
		return LXP_ERR_NOT_FOUND;
	host_record("rename", old_path);
	return LXP_OK;
}

static const lxp_fs_ops_t g_host_ops = {
	.request_owner = host_request_owner,
	.is_mounted = host_is_mounted,
	.volume_stat = host_volume_stat,
	.object_open = host_object_open,
	.file_close = host_file_close,
	.dir_close = host_dir_close,
	.path_stat = host_path_stat,
	.path_mkdir = host_mkdir,
	.path_rmdir = host_rmdir,
	.path_unlink = host_unlink,
	.path_rename = host_rename,
};

/* ---- the world -------------------------------------------------------------- */

static const struct lxp_dev_ops g_rtest_ops = {0};
static const struct lxp_dev g_rtest = {.path = "/dev/rtest", .ops = &g_rtest_ops, .major = 10};

static const uint8_t g_busybox[] = "BB";
static const uint8_t g_hosts[] = "127.0.0.1 localhost\n";

#define ROOTFS_FILE(p, d, m) {.path = (p), .data = (d), .size = sizeof(d) - 1u, .mode = (m)}
#define ROOTFS_DIR(p) {.path = (p), .mode = LXP_S_IFDIR | 0755u}
#define ROOTFS_LINK(p, t)                                                                          \
	{.path = (p), .data = (const uint8_t *)(t), .size = sizeof(t) - 1u,                        \
	 .mode = LXP_S_IFLNK | 0777u}

static const lxp_file_t g_rootfs[] = {
	ROOTFS_DIR("/"),
	{.path = "/closed", .mode = LXP_S_IFDIR | 0010u, .gid = 42},
	ROOTFS_LINK("/closed/x", "/etc/hosts"),
	ROOTFS_LINK("/chain", "closed/x"),
	ROOTFS_LINK("/escape", "closed/../etc/hosts"),
	{.path = "/closed/pass", .mode = LXP_S_IFDIR | 0711u},
	ROOTFS_LINK("/closed/pass/x", "file"),
	ROOTFS_FILE("/closed/pass/file", g_hosts, LXP_S_IFREG | 0644u),
	ROOTFS_DIR("/bin"),
	ROOTFS_FILE("/bin/busybox", g_busybox, LXP_S_IFREG | 0755u),
	ROOTFS_LINK("/bin/sh", "busybox"),
	ROOTFS_DIR("/data"),
	ROOTFS_LINK("/archived", "/data"),
	ROOTFS_DIR("/dev"),
	ROOTFS_DIR("/dev/pts"),
	ROOTFS_DIR("/etc"),
	ROOTFS_FILE("/etc/hosts", g_hosts, LXP_S_IFREG | 0644u),
	ROOTFS_LINK("/etclink", "etc"),
	ROOTFS_LINK("/hosts", "etc/hosts"),
	{.path = "/etc/private", .mode = LXP_S_IFREG | 0047u, .uid = 0x10001, .gid = 0x20002},
	ROOTFS_LINK("/private", "etc/private"),
	ROOTFS_LINK("/etc/tmplink", "../tmp/target"),
	ROOTFS_DIR("/mnt"),
	ROOTFS_DIR("/mnt/pi"),
	ROOTFS_DIR("/proc"),
	ROOTFS_DIR("/tmp"),
};

/* One process for every cell: the fixture keys its exec capture by the proc's address. */
static lxp_proc_t g_proc;
static const lxp_net_ops_t *g_saved_net;
static const lxp_display_ops_t *g_saved_display;
static const lxp_block_ops_t *g_saved_block;

static long call5(lxp_proc_t *p, long nr, long a0, long a1, long a2, long a3, long a4)
{
	uint32_t generation = 1;
	lxp_guest_view_t view;
	lxp_slot_ref_t owner = {.index = 0, .generation = 1};
	assert_int_equal(lxp_guest_view_begin(p, owner, &generation, LXP_GUEST_READ_WRITE, &view),
			 LXP_OK);
	long result = lxp_syscall(p, nr, a0, a1, a2, a3, a4, 0);
	lxp_guest_view_end(&view);
	return result;
}

static long call(lxp_proc_t *p, long nr, long a0, long a1, long a2, long a3)
{
	return call5(p, nr, a0, a1, a2, a3, 0);
}

static lxp_conf_t *world_begin(lxp_proc_t *p)
{
	lxp_proc_runtime_reset();
	lxp_fd_runtime_reset();
	lxp_pty_runtime_reset();
	lxp_conf_t *fx = lxp_conf_begin(p, g_rootfs, (int)(sizeof(g_rootfs) / sizeof(g_rootfs[0])));
	if (!fx)
		return NULL;
	p->mm->region = (lxp_region_ref_t){.index = 0, .generation = 1};
	for (int i = 0; i < LXP_NWNODE; i++)
		if (lxp_wnode_at(i)->used)
			lxp_wfs_free(i);
	assert_true(lxp_wfs_create("/tmp/w", LXP_S_IFREG | 0644u) >= 0);
	assert_true(lxp_wfs_create("/tmp/wd", LXP_S_IFDIR | 0755u) >= 0);
	g_host_op[0] = '\0';
	return fx;
}

static void world_end(lxp_proc_t *p)
{
	if (p->wait.kind == LXP_WAIT_NETFS) {
		uint32_t generation = 1;
		lxp_guest_view_t view;
		lxp_slot_ref_t owner = {.index = 0, .generation = 1};
		assert_int_equal(lxp_guest_view_begin(p, owner, &generation, LXP_GUEST_READ_WRITE,
						      &view),
				 LXP_OK);
		lxp_netfs_cancel(p);
		lxp_guest_view_end(&view);
		(void)lxp_wait_cancel(p);
	}
}

/* ---- outcomes --------------------------------------------------------------- */

static long open_outcome(lxp_proc_t *p, long fd)
{
	if (p->wait.kind == LXP_WAIT_NETFS)
		return NET;
	if (fd < 0)
		return fd;
	long route;
	switch (lxp_fd_kind(p, (int)fd)) {
	case LXP_FD_FILE:
		route = ROOT;
		break;
	case LXP_FD_TMPFS:
		route = TMP;
		break;
	case LXP_FD_PROC:
		route = PROC;
		break;
	case LXP_FD_CONSOLE:
		route = CONS;
		break;
	case LXP_FD_PTY:
		route = PTY;
		break;
	case LXP_FD_DEV:
		route = DEV;
		break;
	case LXP_FD_HOSTFS:
		route = HOST;
		break;
	default:
		route = 0;
		break;
	}
	assert_int_equal(call(p, LXP_NR_close, fd, 0, 0, 0), 0);
	return route;
}

static long stat_outcome(lxp_proc_t *p, long rc, const uint8_t *statbuf)
{
	if (p->wait.kind == LXP_WAIT_NETFS)
		return NET;
	if (rc < 0)
		return rc;
	uint64_t ino = lxp_view_kstat64(statbuf).ino;
	if (ino >= LXP_INO_HOSTFS)
		return HOST;
	if (ino >= LXP_INO_DEV)
		return DEV;
	if (ino >= LXP_INO_PROC)
		return PROC;
	if (ino >= LXP_INO_TMPFS)
		return TMP;
	return ROOT;
}

/* A create or remove that succeeded: the host provider logged it, or it was tmpfs. */
static long name_outcome(long rc)
{
	if (rc < 0)
		return rc;
	return g_host_op[0] ? HOST : TMP;
}

enum op {
	OP_OPEN,
	OP_CREAT,
	OP_STAT,
	OP_LSTAT,
	OP_MKDIR,
	OP_UNLINK,
	OP_RMDIR,
	OP_SYMLINK,
	OP_CHMOD,
	OP_UTIMENS,
	OP_STATFS,
	OP_READLINK,
	OP_ACCESS,
	OP_ACCESS_W,
	OP_ACCESS_X,
	OP_CHDIR,
	OP_EXEC,
	OP_RENAME,
	OP_LINK,
};

static const char *const g_op_name[] = {
	"open",    "creat",  "stat",     "lstat",  "mkdir", "unlink", "rmdir",  "symlink", "chmod",
	"utimens", "statfs", "readlink", "access", "w_ok",  "x_ok",   "chdir",  "exec",
	"rename",  "link",
};

static long run_op(lxp_proc_t *p, lxp_conf_t *fx, enum op op, const char *path, const char *path2)
{
	long gp = (long)(uintptr_t)lxp_conf_str(fx, path);
	long gp2 = path2 ? (long)(uintptr_t)lxp_conf_str(fx, path2) : 0;
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	long b = (long)(uintptr_t)buf;
	long rc;
	switch (op) {
	case OP_OPEN:
		return open_outcome(p, call(p, LXP_NR_openat, LXP_AT_FDCWD, gp, LXP_O_RDONLY, 0));
	case OP_CREAT:
		return open_outcome(p, call(p, LXP_NR_openat, LXP_AT_FDCWD, gp,
					    LXP_O_WRONLY | LXP_O_CREAT, 0644));
	case OP_STAT:
		return stat_outcome(p, call(p, LXP_NR_stat64, gp, b, 0, 0), buf);
	case OP_LSTAT:
		return stat_outcome(p, call(p, LXP_NR_lstat64, gp, b, 0, 0), buf);
	case OP_MKDIR:
		return name_outcome(call(p, LXP_NR_mkdir, gp, 0755, 0, 0));
	case OP_UNLINK:
		return name_outcome(call(p, LXP_NR_unlink, gp, 0, 0, 0));
	case OP_RMDIR:
		return name_outcome(call(p, LXP_NR_rmdir, gp, 0, 0, 0));
	case OP_SYMLINK:
		return name_outcome(
			call(p, LXP_NR_symlink, (long)(uintptr_t)lxp_conf_str(fx, "x"), gp, 0, 0));
	case OP_CHMOD:
		return call(p, LXP_NR_chmod, gp, 0600, 0, 0);
	case OP_UTIMENS:
		return call(p, LXP_NR_utimensat, LXP_AT_FDCWD, gp, 0, 0);
	case OP_STATFS:
		rc = call(p, LXP_NR_statfs64, gp, (long)sizeof(struct lxp_statfs64), b, 0);
		if (rc < 0)
			return rc;
		switch (lxp_view_u32(buf, 0)) {
		case LXP_MSDOS_SUPER_MAGIC:
			return HOST;
		case LXP_PROC_SUPER_MAGIC:
			return PROC;
		case LXP_V9FS_MAGIC:
			return NET;
		case LXP_TMPFS_MAGIC:
			return TMP;
		default:
			return 0;
		}
	case OP_READLINK:
		return call(p, LXP_NR_readlink, gp, b, 64, 0);
	case OP_ACCESS:
	case OP_ACCESS_W:
	case OP_ACCESS_X:
		rc = op == OP_ACCESS_W ? 2 : op == OP_ACCESS_X ? 1 : 0; /* W_OK, X_OK, F_OK */
		rc = call(p, LXP_NR_access, gp, rc, 0, 0);
		return p->wait.kind == LXP_WAIT_NETFS ? NET : rc;
	case OP_CHDIR:
		rc = call(p, LXP_NR_chdir, gp, 0, 0, 0);
		return p->wait.kind == LXP_WAIT_NETFS ? NET : rc;
	case OP_EXEC:
		rc = call(p, LXP_NR_execve, gp, 0, 0, 0);
		return p->wait.kind == LXP_WAIT_NETFS ? NET : rc;
	case OP_RENAME:
		rc = name_outcome(call(p, LXP_NR_rename, gp, gp2, 0, 0));
		if (rc == TMP)
			assert_true(lxp_wfs_find(path2) >= 0);
		return rc;
	case OP_LINK:
		rc = name_outcome(call(p, LXP_NR_link, gp, gp2, 0, 0));
		if (rc == TMP)
			assert_true(lxp_wfs_find(path2) >= 0);
		return rc;
	}
	return 0;
}

static void outcome_text(long v, char *out, size_t n)
{
	static const char *const route[] = {"ROOT", "TMP",  "PROC", "CONS", "PTY",
					    "DEV",  "HOST", "NET",  "SKIP"};
	if (v >= ROOT && v <= SKIP)
		snprintf(out, n, "%s", route[v - ROOT]);
	else
		snprintf(out, n, "%ld", v);
}

/* Run one cell on a fresh world; report a mismatch without stopping the table. */
static int check(enum op op, const char *path, const char *path2, long expect)
{
	if (expect == SKIP)
		return 0;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long got = run_op(&g_proc, fx, op, path, path2);
	world_end(&g_proc);
	if (got == expect)
		return 0;
	char want_text[16], got_text[16];
	outcome_text(expect, want_text, sizeof(want_text));
	outcome_text(got, got_text, sizeof(got_text));
	print_message("  %s %s%s%s: expected %s, got %s\n", g_op_name[op], path, path2 ? " " : "",
		      path2 ? path2 : "", want_text, got_text);
	return 1;
}

/* ---- the tables ------------------------------------------------------------- */

struct row4 {
	const char *path;
	long cell[4];
};

struct row6 {
	const char *path;
	long cell[6];
};

struct row7 {
	const char *path;
	long cell[7];
};

struct pair {
	const char *from;
	const char *to;
	long expect;
};

/* open(O_RDONLY), open(O_WRONLY | O_CREAT), stat, lstat. */
static const struct row4 g_open_stat[] = {
	/* path         open      creat     stat      lstat */
	{"/",          {ROOT,     E(ISDIR), ROOT,     ROOT}},
	{"/proc",      {PROC,     E(ISDIR), PROC,     PROC}},
	{"/proc/self", {E(NOENT), E(ACCES), PROC,     PROC}},
	{"/proc/stat", {PROC,     E(ACCES), PROC,     PROC}},
	{"/proc/nope", {E(NOENT), E(ACCES), E(NOENT), E(NOENT)}},
	{"/data",      {HOST,     E(ISDIR), HOST,     HOST}},
	{"/data/f",    {HOST,     HOST,     HOST,     HOST}},
	{"/data/nope", {E(NOENT), HOST,     E(NOENT), E(NOENT)}},
	{"/dev",       {ROOT,     E(ISDIR), ROOT,     ROOT}},
	{"/dev/null",  {CONS,     CONS,     DEV,      DEV}},
	{"/dev/ptmx",  {PTY,      PTY,      DEV,      DEV}},
	{"/dev/rtest", {DEV,      DEV,      DEV,      DEV}},
	{"/mnt/pi",    {NET,      E(ROFS),  NET,      NET}},
	{"/mnt/pi/f",  {NET,      E(ROFS),  NET,      NET}},
	{"/tmp/w",     {TMP,      TMP,      TMP,      TMP}},
	{"/tmp/wd",    {TMP,      E(ISDIR), TMP,      TMP}},
	{"/etc/hosts", {ROOT,     E(ROFS),  ROOT,     ROOT}},
	{"/bin/sh",    {ROOT,     E(ROFS),  ROOT,     ROOT}},
	{"/etclink",   {ROOT,     E(ISDIR), ROOT,     ROOT}},
	{"/nope",      {E(NOENT), TMP,      E(NOENT), E(NOENT)}},
};

/* mkdir, unlink, rmdir, symlink (as the link name), chmod, utimensat, statfs. */
static const struct row7 g_names[] = {
	/* path         mkdir     unlink    rmdir      symlink       chmod     utimens   statfs */
	{"/",          {E(EXIST), E(ROFS),  E(ROFS),   E(EXIST),     E(ROFS),  E(ROFS),  TMP}},
	{"/proc",      {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        PROC}},
	{"/proc/self", {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        PROC}},
	{"/proc/stat", {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        PROC}},
	{"/proc/nope", {E(PERM),  E(NOENT), E(NOENT),  E(PERM),      E(NOENT), E(NOENT), E(NOENT)}},
	{"/data",      {E(EXIST), E(BUSY),  E(BUSY),   E(OPNOTSUPP), 0,        0,        HOST}},
	{"/data/f",    {E(EXIST), HOST,     E(NOTDIR), E(OPNOTSUPP), 0,        0,        HOST}},
	{"/data/nope", {HOST,     E(NOENT), E(NOENT),  E(OPNOTSUPP), E(NOENT), E(NOENT), HOST}},
	{"/dev",       {E(EXIST), E(ROFS),  E(ROFS),   E(EXIST),     E(ROFS),  E(ROFS),  TMP}},
	{"/dev/null",  {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        TMP}},
	{"/dev/ptmx",  {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        TMP}},
	{"/dev/rtest", {E(EXIST), E(PERM),  E(PERM),   E(EXIST),     0,        0,        TMP}},
	{"/mnt/pi",    {E(ROFS),  E(ROFS),  E(ROFS),   E(ROFS),      E(ROFS),  E(ROFS),  NET}},
	{"/mnt/pi/f",  {E(ROFS),  E(ROFS),  E(ROFS),   E(ROFS),      E(ROFS),  E(ROFS),  NET}},
	{"/tmp/w",     {E(EXIST), TMP,      E(NOTDIR), E(EXIST),     0,        0,        TMP}},
	{"/tmp/wd",    {E(EXIST), E(ISDIR), TMP,       E(EXIST),     0,        0,        TMP}},
	{"/etc/hosts", {E(EXIST), E(ROFS),  E(ROFS),   E(EXIST),     E(ROFS),  E(ROFS),  TMP}},
	{"/bin/sh",    {E(EXIST), E(ROFS),  E(ROFS),   E(EXIST),     E(ROFS),  E(ROFS),  TMP}},
	{"/etclink",   {E(EXIST), E(ROFS),  E(ROFS),   E(EXIST),     E(ROFS),  E(ROFS),  TMP}},
	{"/nope",      {TMP,      E(NOENT), E(NOENT),  TMP,          E(NOENT), E(NOENT), E(NOENT)}},
};

/* readlink (the returned length), access (F_OK, W_OK, X_OK), chdir, execve. */
static const struct row6 g_lookup[] = {
	/* path         readlink  access    w_ok      x_ok      chdir      exec */
	{"/",          {E(INVAL), 0,        0,        0,        0,         E(ACCES)}},
	{"/proc",      {E(INVAL), 0,        E(ACCES), 0,        0,         E(ACCES)}},
	{"/proc/self", {1,        0,        E(ACCES), 0,        0,         E(ACCES)}},
	{"/proc/stat", {E(INVAL), 0,        E(ACCES), E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/proc/nope", {E(NOENT), E(NOENT), E(NOENT), E(NOENT), E(NOENT),  E(NOENT)}},
	{"/data",      {E(INVAL), 0,        0,        0,        0,         E(ACCES)}},
	{"/data/f",    {E(INVAL), 0,        0,        E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/data/nope", {E(NOENT), E(NOENT), E(NOENT), E(NOENT), E(NOENT),  E(NOENT)}},
	{"/dev",       {E(INVAL), 0,        0,        0,        0,         E(ACCES)}},
	{"/dev/null",  {E(INVAL), 0,        0,        E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/dev/ptmx",  {E(INVAL), 0,        0,        E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/dev/rtest", {E(INVAL), 0,        0,        E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/mnt/pi",    {E(INVAL), NET,      E(ROFS),  NET,      NET,       NET}},
	{"/mnt/pi/f",  {E(INVAL), NET,      E(ROFS),  NET,      NET,       NET}},
	{"/tmp/w",     {E(INVAL), 0,        0,        E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/tmp/wd",    {E(INVAL), 0,        0,        0,        0,         E(ACCES)}},
	{"/etc/hosts", {E(INVAL), 0,        E(ROFS),  E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/hosts",     {9,        0,        E(ROFS),  E(ACCES), E(NOTDIR), E(ACCES)}},
	{"/bin/sh",    {7,        0,        E(ROFS),  0,        E(NOTDIR), SKIP}},
	{"/etclink",   {3,        0,        0,        0,        0,         E(ACCES)}},
	{"/nope",      {E(NOENT), E(NOENT), E(NOENT), E(NOENT), E(NOENT),  E(NOENT)}},
};

static const struct pair g_renames[] = {
	{"/tmp/w", "/tmp/w2", TMP},
	{"/tmp/w", "/data/x", E(XDEV)},
	{"/data/f", "/data/g", HOST},
	{"/data/f", "/tmp/x", E(XDEV)},
	{"/etc/hosts", "/tmp/x", E(ROFS)},
	{"/nope", "/tmp/x", E(NOENT)},
	{"/proc/stat", "/tmp/x", E(XDEV)},
	{"/mnt/pi/f", "/tmp/x", E(XDEV)},
	{"/tmp/w", "/proc/x", E(XDEV)},
	{"/tmp/w", "/mnt/pi/x", E(XDEV)},
	{"/tmp/w", "/dev/null", E(XDEV)},
	{"/tmp/w", "/etc/hosts", E(ROFS)},
};

static const struct pair g_links[] = {
	{"/tmp/w", "/tmp/w2", TMP},
	{"/etc/hosts", "/tmp/p", TMP},
	{"/data/f", "/data/g", E(OPNOTSUPP)},
	{"/data/f", "/tmp/x", E(XDEV)},
	{"/tmp/wd", "/tmp/x", E(PERM)},
	{"/tmp/w", "/etc/hosts", E(EXIST)},
	{"/mnt/pi/f", "/tmp/x", E(XDEV)},
	{"/tmp/w", "/proc/x", E(XDEV)},
	{"/tmp/w", "/mnt/pi/x", E(XDEV)},
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static void test_route_open_and_stat(void **state)
{
	(void)state;
	static const enum op ops[] = {OP_OPEN, OP_CREAT, OP_STAT, OP_LSTAT};
	int bad = 0;
	for (size_t r = 0; r < COUNT(g_open_stat); r++)
		for (size_t c = 0; c < COUNT(ops); c++)
			bad += check(ops[c], g_open_stat[r].path, NULL, g_open_stat[r].cell[c]);
	assert_int_equal(bad, 0);
}

static void test_route_namespace_operations(void **state)
{
	(void)state;
	static const enum op ops[] = {OP_MKDIR, OP_UNLINK,  OP_RMDIR, OP_SYMLINK,
				      OP_CHMOD, OP_UTIMENS, OP_STATFS};
	int bad = 0;
	for (size_t r = 0; r < COUNT(g_names); r++)
		for (size_t c = 0; c < COUNT(ops); c++)
			bad += check(ops[c], g_names[r].path, NULL, g_names[r].cell[c]);
	for (size_t i = 0; i < COUNT(g_renames); i++)
		bad += check(OP_RENAME, g_renames[i].from, g_renames[i].to, g_renames[i].expect);
	for (size_t i = 0; i < COUNT(g_links); i++)
		bad += check(OP_LINK, g_links[i].from, g_links[i].to, g_links[i].expect);
	assert_int_equal(bad, 0);
}

static void test_route_lookups(void **state)
{
	(void)state;
	static const enum op ops[] = {OP_READLINK, OP_ACCESS, OP_ACCESS_W,
				      OP_ACCESS_X, OP_CHDIR,  OP_EXEC};
	int bad = 0;
	for (size_t r = 0; r < COUNT(g_lookup); r++)
		for (size_t c = 0; c < COUNT(ops); c++)
			bad += check(ops[c], g_lookup[r].path, NULL, g_lookup[r].cell[c]);
	assert_int_equal(bad, 0);
}

/* The built-in /dev nodes stat as character devices with Linux's numbers, and a pts
 * node reports the inode its open slave descriptor does. */
static void test_dev_nodes_stat_as_devices(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	uint8_t *buf = lxp_conf_alloc(fx, 128);
	uint32_t *ptn = lxp_conf_alloc(fx, sizeof(*ptn));
	long b = (long)(uintptr_t)buf;

	long null_path = (long)(uintptr_t)lxp_conf_str(fx, "/dev/null");
	assert_int_equal(call(&g_proc, LXP_NR_stat64, null_path, b, 0, 0), 0);
	lxp_stat_view_t null_node = lxp_view_kstat64(buf);
	assert_int_equal(null_node.mode, LXP_S_IFCHR | 0666u);
	assert_int_equal(null_node.rdev, (1u << 8) | 3u);

	long master = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD,
			   (long)(uintptr_t)lxp_conf_str(fx, "/dev/ptmx"), LXP_O_RDWR, 0);
	assert_true(master >= 0);
	long ptn_arg = (long)(uintptr_t)ptn;
	assert_int_equal(call(&g_proc, LXP_NR_ioctl, master, (long)LXP_TIOCGPTN, ptn_arg, 0), 0);
	char name[24];
	snprintf(name, sizeof(name), "/dev/pts/%u", *ptn);
	long pts = (long)(uintptr_t)lxp_conf_str(fx, name);
	assert_int_equal(call(&g_proc, LXP_NR_stat64, pts, b, 0, 0), 0);
	lxp_stat_view_t by_path = lxp_view_kstat64(buf);
	assert_int_equal(by_path.rdev, (136u << 8) | *ptn);
	long slave = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD, pts, LXP_O_RDWR, 0);
	assert_true(slave >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_fstat64, slave, b, 0, 0), 0);
	lxp_stat_view_t by_fd = lxp_view_kstat64(buf);
	assert_int_equal(by_fd.ino, by_path.ino);
	assert_int_equal(by_fd.mode, by_path.mode);

	assert_int_equal(call(&g_proc, LXP_NR_close, slave, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, master, 0, 0, 0), 0);
	world_end(&g_proc);
}

/* /dev/pts lists each live pty slave by the inode stat reports for it: ttyname(3) scans
 * that listing for the fd's device, so a slave missing from it has no name. */
static void test_pts_directory_lists_slaves(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	uint8_t *buf = lxp_conf_alloc(fx, 256);
	uint32_t *ptn = lxp_conf_alloc(fx, sizeof(*ptn));
	long master = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD,
			   (long)(uintptr_t)lxp_conf_str(fx, "/dev/ptmx"), LXP_O_RDWR, 0);
	assert_true(master >= 0);
	assert_int_equal(
		call(&g_proc, LXP_NR_ioctl, master, (long)LXP_TIOCGPTN, (long)(uintptr_t)ptn, 0), 0);
	char num[12];
	snprintf(num, sizeof(num), "%u", *ptn);
	char name[24];
	snprintf(name, sizeof(name), "/dev/pts/%u", *ptn);
	assert_int_equal(call(&g_proc, LXP_NR_stat64, (long)(uintptr_t)lxp_conf_str(fx, name),
			      (long)(uintptr_t)buf, 0, 0),
			 0);
	uint64_t ino = lxp_view_kstat64(buf).ino;

	long dir = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD,
			(long)(uintptr_t)lxp_conf_str(fx, "/dev/pts"),
			LXP_O_RDONLY | LXP_O_DIRECTORY, 0);
	assert_true(dir >= 0);
	long n = call(&g_proc, LXP_NR_getdents64, dir, (long)(uintptr_t)buf, 256, 0);
	assert_true(n > 0);
	assert_int_equal(lxp_view_dirent64_ino(buf, n, num), ino);

	assert_int_equal(call(&g_proc, LXP_NR_close, dir, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, master, 0, 0, 0), 0);
	world_end(&g_proc);
}

/* Make a tmpfs symlink @p link -> @p target. */
static void tmpfs_symlink(lxp_conf_t *fx, const char *target, const char *link)
{
	assert_int_equal(call(&g_proc, LXP_NR_symlink, (long)(uintptr_t)lxp_conf_str(fx, target),
			      (long)(uintptr_t)lxp_conf_str(fx, link), 0, 0),
			 0);
}

/* Open @p path read-only and read it into @p buf: the byte count, or a negated errno. */
static long read_path(lxp_conf_t *fx, const char *path, int flags, char *buf, size_t cap)
{
	long fd = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, path),
		       LXP_O_RDONLY | flags, 0);
	if (fd < 0)
		return fd;
	long n = call(&g_proc, LXP_NR_read, fd, (long)(uintptr_t)buf, (long)cap, 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, fd, 0, 0, 0), 0);
	return n;
}

/* A symlink the overlay holds in tmpfs, or a rootfs one that leads out of the rootfs, is
 * followed by open, stat, access and chdir like any other: the link's own name only shows
 * through lstat, readlink and O_NOFOLLOW. */
static void test_tmpfs_symlinks_are_followed(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	char *buf = lxp_conf_alloc(fx, 64);
	uint8_t *st = lxp_conf_alloc(fx, 128);
	tmpfs_symlink(fx, "/etc/hosts", "/tmp/l");
	assert_int_equal(read_path(fx, "/tmp/l", 0, buf, 64), (long)sizeof(g_hosts) - 1);
	assert_memory_equal(buf, g_hosts, sizeof(g_hosts) - 1);
	assert_int_equal(call(&g_proc, LXP_NR_stat64, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/l"),
			      (long)(uintptr_t)st, 0, 0),
			 0);
	assert_int_equal(lxp_view_kstat64(st).mode & LXP_S_IFMT, LXP_S_IFREG);
	assert_int_equal(call(&g_proc, LXP_NR_lstat64, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/l"),
			      (long)(uintptr_t)st, 0, 0),
			 0);
	assert_int_equal(lxp_view_kstat64(st).mode & LXP_S_IFMT, LXP_S_IFLNK);
	/* A relative target resolves against the link's directory. */
	tmpfs_symlink(fx, "../etc", "/tmp/e");
	assert_int_equal(call(&g_proc, LXP_NR_access, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/e"),
			      0, 0, 0),
			 0);
	assert_int_equal(call(&g_proc, LXP_NR_chdir, (long)(uintptr_t)lxp_conf_str(fx, "/tmp/e"),
			      0, 0, 0),
			 0);
	assert_string_equal(g_proc.fs_context->cwd, "/etc");
	/* A rootfs link into tmpfs reaches the tmpfs file. */
	long fd = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD,
		       (long)(uintptr_t)lxp_conf_str(fx, "/tmp/target"), LXP_O_WRONLY | LXP_O_CREAT,
		       0644);
	assert_true(fd >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_write, fd, (long)(uintptr_t)lxp_conf_str(fx, "hi"), 2,
			      0),
			 2);
	assert_int_equal(call(&g_proc, LXP_NR_close, fd, 0, 0, 0), 0);
	assert_int_equal(read_path(fx, "/etc/tmplink", 0, buf, 64), 2);
	/* O_NOFOLLOW does not follow; a loop ends in ELOOP. */
	assert_int_equal(read_path(fx, "/tmp/l", LXP_O_NOFOLLOW, buf, 64), -LXP_ELOOP);
	tmpfs_symlink(fx, "/tmp/b", "/tmp/a");
	tmpfs_symlink(fx, "/tmp/a", "/tmp/b");
	assert_int_equal(read_path(fx, "/tmp/a", 0, buf, 64), -LXP_ELOOP);
	world_end(&g_proc);
}

/* chdir through a rootfs symlink lands where it leads, so relative paths resolve from the
 * real directory. */
static void test_chdir_follows_symlinks(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long link = (long)(uintptr_t)lxp_conf_str(fx, "/etclink");
	assert_int_equal(call(&g_proc, LXP_NR_chdir, link, 0, 0, 0), 0);
	assert_string_equal(g_proc.fs_context->cwd, "/etc");
	long hosts = (long)(uintptr_t)lxp_conf_str(fx, "hosts");
	long fd = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD, hosts, LXP_O_RDONLY, 0);
	assert_true(fd >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, fd, 0, 0, 0), 0);
	world_end(&g_proc);
}

/* A program stored in tmpfs is checked and copied into the exec staging buffer by execve.
 * The buffer then belongs to that exec until the coordinator's commit takes the image, so
 * another staged exec meanwhile is EAGAIN. */
static void test_exec_from_tmpfs(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	g_proc.alive = 1; /* a process calling execve is running */
	uint8_t prog[LXP_MOCK_FDPIC_DYN_SIZE];
	lxp_mock_fdpic_dynamic(prog, NULL, 0);
	int wi = lxp_wfs_create("/tmp/prog", LXP_S_IFREG | 0644u);
	assert_true(wi >= 0);
	assert_int_equal(lxp_wfs_reserve(wi, sizeof(prog)), 0);
	memcpy(lxp_wnode_at(wi)->data, prog, sizeof(prog));
	lxp_wnode_at(wi)->size = sizeof(prog);

	long text = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/w");
	assert_int_equal(call(&g_proc, LXP_NR_chmod, text, 0700, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_execve, text, 0, 0, 0), E(NOEXEC));

	long path = (long)(uintptr_t)lxp_conf_str(fx, "/tmp/prog");
	assert_int_equal(call(&g_proc, LXP_NR_execve, path, 0, 0, 0), E(ACCES));
	assert_int_equal(g_proc.intent.kind, LXP_INTENT_NONE);
	assert_int_equal(call(&g_proc, LXP_NR_chmod, path, 0001, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_access, path, 1, 0, 0), 0);

	/* A staged image has room for only one executable PT_LOAD. */
	uint8_t *file = lxp_wnode_at(wi)->data;
	memcpy(file + 148, file + 52, 32);
	lxp_mock_fdpic_put(file, 152, 180, 4);	  /* file offset */
	lxp_mock_fdpic_put(file, 156, 0x2000, 4); /* vaddr */
	lxp_mock_fdpic_put(file, 44, 4, 2);	  /* phnum */
	assert_int_equal(call(&g_proc, LXP_NR_execve, path, 0, 0, 0), E(NOEXEC));
	assert_int_equal(g_proc.intent.kind, LXP_INTENT_NONE);
	size_t size = 0;
	assert_null(lxp_exec_stage_image(&size));

	memcpy(file, prog, sizeof(prog));
	assert_int_equal(call(&g_proc, LXP_NR_execve, path, 0, 0, 0), 0);
	assert_int_equal(g_proc.intent.kind, LXP_INTENT_EXEC);
	assert_int_equal(g_proc.intent.data.exec.file_idx, LXP_EXEC_STAGED);
	const uint8_t *image = lxp_exec_stage_image(&size);
	assert_int_equal(size, sizeof(prog));
	assert_memory_equal(image, prog, sizeof(prog));

	lxp_proc_t other;
	memset(&other, 0, sizeof(other));
	uint8_t *stage;
	size_t cap;
	assert_int_equal(lxp_exec_stage_claim(&other, &stage, &cap), -LXP_EAGAIN);
	assert_int_equal(lxp_intent_complete(&g_proc, LXP_INTENT_EXEC), 0); /* the commit */
	assert_int_equal(lxp_exec_stage_claim(&other, &stage, &cap), 0);

	/* Effective group membership excludes the other execute bit. */
	g_proc.group->uid.effective = 1;
	g_proc.group->gid.effective = lxp_wnode_at(wi)->gid = 0x20002;
	assert_int_equal(call(&g_proc, LXP_NR_execve, path, 0, 0, 0), E(ACCES));
	assert_int_equal(g_proc.intent.kind, LXP_INTENT_NONE);
	assert_null(lxp_exec_stage_image(&size));
	lxp_wnode_at(wi)->mode = LXP_S_IFREG | 0010u;
	assert_int_equal(call(&g_proc, LXP_NR_execve, path, 0, 0, 0), 0);
	image = lxp_exec_stage_image(&size);
	assert_int_equal(size, sizeof(prog));
	assert_memory_equal(image, prog, sizeof(prog));
	assert_int_equal(lxp_intent_complete(&g_proc, LXP_INTENT_EXEC), 0);
	g_proc.alive = 0;
	world_end(&g_proc);
}

static long open_path(lxp_conf_t *fx, const char *path, int flags)
{
	return call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)lxp_conf_str(fx, path),
		    flags, 0);
}

static long str(lxp_conf_t *fx, const char *text)
{
	return (long)(uintptr_t)lxp_conf_str(fx, text);
}

static void check_alias_file(lxp_conf_t *fx, const char *create, const char *lookup,
			     const char *data)
{
	char *buf = lxp_conf_alloc(fx, 8);
	uint8_t *st = lxp_conf_alloc(fx, 128);
	long b = (long)(uintptr_t)st;
	long fd = call(&g_proc, LXP_NR_openat, LXP_AT_FDCWD, str(fx, create),
		       LXP_O_WRONLY | LXP_O_CREAT, 0644);
	assert_true(fd >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_write, fd, str(fx, data), 4, 0), 4);
	assert_int_equal(call(&g_proc, LXP_NR_close, fd, 0, 0, 0), 0);
	assert_int_equal(read_path(fx, lookup, LXP_O_NOFOLLOW, buf, 8), 4);
	assert_memory_equal(buf, data, 4);
	assert_int_equal(call(&g_proc, LXP_NR_stat64, str(fx, create), b, 0, 0), 0);
	uint64_t ino = lxp_view_kstat64(st).ino;
	assert_int_equal(call(&g_proc, LXP_NR_stat64, str(fx, lookup), b, 0, 0), 0);
	assert_int_equal(lxp_view_kstat64(st).ino, ino);
	assert_true(lxp_wfs_find("/tmp/wd/note") >= 0);
	assert_true(lxp_wfs_find("/tmp/view/note") < 0);
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, lookup, NULL), TMP);
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, create, NULL), E(NOENT));
}

static void test_lookup_through_parent_link(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "wd", "/tmp/view");
	check_alias_file(fx, "/tmp/wd/note", "/tmp/view/note", "sage");
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/wd/sub", NULL), TMP);
	tmpfs_symlink(fx, "/etc/hosts", "/tmp/wd/sub/l");
	char *buf = lxp_conf_alloc(fx, 64);
	assert_int_equal(read_path(fx, "/tmp/view/sub/l", LXP_O_NOFOLLOW, buf, 64), E(LOOP));
	assert_int_equal(read_path(fx, "/tmp/view/sub/l", 0, buf, 64), (long)sizeof(g_hosts) - 1);
	assert_memory_equal(buf, g_hosts, sizeof(g_hosts) - 1);
	tmpfs_symlink(fx, "view/sub/l", "/tmp/leaf");
	assert_int_equal(read_path(fx, "/tmp/leaf", 0, buf, 64), (long)sizeof(g_hosts) - 1);
	world_end(&g_proc);
}

static void test_create_through_parent_link(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "wd", "/tmp/view");
	check_alias_file(fx, "/tmp/view/note", "/tmp/wd/note", "mint");
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/view/sub", NULL), TMP);
	tmpfs_symlink(fx, "/tmp/wd/sub", "/tmp/deep");
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/deep/../x", NULL), TMP);
	assert_true(lxp_wfs_find("/tmp/wd/x") >= 0);
	assert_true(lxp_wfs_find("/tmp/x") < 0);
	world_end(&g_proc);
}

static void test_missing_link_target_before_dotdot(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "wd/missing", "/tmp/view");
	int note = lxp_wfs_create("/tmp/wd/note", LXP_S_IFREG | 0644u);
	assert_true(note >= 0);
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/view/../note", NULL), E(NOENT));
	assert_int_equal(lxp_wfs_find("/tmp/wd/note"), note);
	/* A flat archive can supply a child without an explicit parent entry. */
	static const lxp_file_t flat[] = {
		ROOTFS_LINK("/alias", "implicit"),
		ROOTFS_FILE("/implicit/file", g_hosts, LXP_S_IFREG | 0644u),
	};
	lxp_proc_set_rootfs(&g_proc, flat, 2);
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, "/alias/file", NULL), ROOT);
	world_end(&g_proc);
}

static void check_invalid_parent(const char *path, long error)
{
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "wd", "/tmp/view");
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/wd/f", NULL), TMP);
	int note = lxp_wfs_create("/tmp/wd/note", LXP_S_IFREG | 0644u);
	assert_true(note >= 0);
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, path, NULL), error);
	assert_int_equal(lxp_wfs_find("/tmp/wd/note"), note);
	world_end(&g_proc);
}

static void test_file_below_link_before_dotdot(void **state)
{
	(void)state;
	check_invalid_parent("/tmp/view/f/../note", E(NOTDIR));
}

static void test_missing_before_parent_link(void **state)
{
	(void)state;
	check_invalid_parent("/tmp/missing/../view/note", E(NOENT));
}

static void test_file_before_parent_link(void **state)
{
	(void)state;
	check_invalid_parent("/tmp/w/../view/note", E(NOTDIR));
}

static void test_file_below_link_with_slash(void **state)
{
	(void)state;
	check_invalid_parent("/tmp/view/note/", E(NOTDIR));
}

static void test_link_terminal_dots(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "wd", "/tmp/view");
	int dir = lxp_wfs_find("/tmp/wd");
	int alias = lxp_wfs_find("/tmp/view");
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, "/tmp/view/.", NULL), TMP);
	assert_int_equal(run_op(&g_proc, fx, OP_RMDIR, "/tmp/view/.", NULL), E(INVAL));
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/view/sub", NULL), TMP);
	const char *up = "/tmp/view/sub/..";
	assert_int_equal(run_op(&g_proc, fx, OP_RMDIR, up, NULL), E(NOTEMPTY));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, up, "/tmp/moved"), E(BUSY));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/wd", "/tmp/view/.//"), E(BUSY));
	assert_int_equal(lxp_wfs_find("/tmp/wd"), dir);
	assert_int_equal(lxp_wfs_find("/tmp/view"), alias);
	world_end(&g_proc);
}

static void test_parent_link_limits(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "loop", "/tmp/loop");
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, "/tmp/loop/note", NULL), E(LOOP));
	/* Expanding v to wd puts the terminating NUL one byte past the limit. */
	tmpfs_symlink(fx, "wd", "/tmp/v");
	char path[LXP_PATH_MAX];
	memset(path, 'x', sizeof(path));
	memcpy(path, "/tmp/v/", 7);
	path[sizeof(path) - 1] = '\0';
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, path, NULL), E(NAMETOOLONG));
	assert_true(lxp_wfs_find(path) < 0);
	path[sizeof(path) - 2] = '\0';
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, path, NULL), TMP);
	world_end(&g_proc);
}

static void test_chmod_targets(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long dir = open_path(fx, "/tmp/wd", LXP_O_DIRECTORY);
	long archive = open_path(fx, "/bin/sh", 0);
	long host = open_path(fx, "/data/f", 0);
	assert_true(dir >= 0 && archive >= 0 && host >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, host, 0600, 0, 0), 0);
	assert_true(open_path(fx, "/dev/ptmx", LXP_O_RDWR) >= 0);
	long slave = open_path(fx, "/dev/pts/0", LXP_O_RDWR);
	assert_true(slave >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, slave, 0620, 0, 0), 0);
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/dev/pts/0", NULL), 0);
	tmpfs_symlink(fx, "../w", "/tmp/wd/link");
	tmpfs_symlink(fx, "missing", "/tmp/broken");
	tmpfs_symlink(fx, "loop", "/tmp/loop");
	tmpfs_symlink(fx, "/data/f", "/tmp/host");
	long link = str(fx, "link");
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, archive, 0, 0, 0), E(ROFS));
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, archive, link, 0, 0), E(NOTDIR));
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, -1, link, 0, 0), E(BADF));
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, dir, str(fx, ""), 0, 0), E(NOENT));
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, dir, 0, 0, 0), E(FAULT));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/tmp/broken", NULL), E(NOENT));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/tmp/loop", NULL), E(LOOP));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/tmp/host", NULL), 0);

	lxp_wnode_t *file = lxp_wnode_at(lxp_wfs_find("/tmp/w"));
	lxp_wnode_t *parent = lxp_wnode_at(lxp_wfs_find("/tmp/wd"));
	file->uid = 0x10001;
	g_proc.fs_context->umask = 0777;
	g_proc.group->uid.effective = 1;
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, dir, link, 0, 0), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/tmp/host", NULL), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, host, 0, 0, 0), E(BADF));
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, slave, 0, 0, 0), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/dev/pts/0", NULL), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/chain", NULL), E(ACCES));
	g_proc.group->uid.effective = file->uid;
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, dir, link, 0, -1), 0);
	assert_int_equal(file->mode, LXP_S_IFREG);
	assert_int_equal(lxp_wnode_at(lxp_wfs_find("/tmp/wd/link"))->mode, LXP_S_IFLNK | 0777u);
	assert_int_equal(call(&g_proc, LXP_NR_fchmodat, -1, str(fx, "/tmp/w"), 07777, 0), 0);
	assert_int_equal(file->mode, LXP_S_IFREG | 0777u);
	parent->uid = file->uid;
	assert_int_equal(call(&g_proc, LXP_NR_fchmod, dir, 07777, 0, 0), 0);
	assert_int_equal(parent->mode, LXP_S_IFDIR | 01777u);
	g_proc.group->uid.effective = 0;
	assert_int_equal(run_op(&g_proc, fx, OP_CHMOD, "/tmp/wd", NULL), 0);
	assert_int_equal(parent->mode, LXP_S_IFDIR | 0600u);
	assert_int_equal(call(&g_proc, LXP_NR_close, host, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, dir, 0, 0, 0), 0);
	world_end(&g_proc);
}

static void test_chown_targets(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long archive = open_path(fx, "/bin/sh", 0);
	long host = open_path(fx, "/data/f", 0);
	assert_true(archive >= 0 && host >= 0);
	tmpfs_symlink(fx, "missing", "/tmp/broken");
	tmpfs_symlink(fx, "loop", "/tmp/loop");
	tmpfs_symlink(fx, "/data/f", "/tmp/host");
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, -1, -1, -1, 0), E(BADF));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, archive, -1, -1, 0), E(ROFS));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, 0, -1, -1, 0), E(FAULT));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, ""), -1, -1, 0), E(NOENT));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/tmp/broken"), -1, -1, 0),
			 E(NOENT));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/tmp/loop"), 1, 2, 0), E(LOOP));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/"), -1, -1, 0), E(ROFS));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/bin/sh"), 1, 2, 0), E(ROFS));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/tmp/host"), 1, 2, 0), E(ROFS));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, host, 1, 2, 0), E(ROFS));
	lxp_wnode_t *dir = lxp_wnode_at(lxp_wfs_find("/tmp/wd"));
	dir->mode = LXP_S_IFDIR | 01777u;
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/tmp/wd"), 1, 2, 0), 0);
	assert_int_equal(dir->uid, 1);
	assert_int_equal(dir->gid, 2);
	assert_int_equal(dir->mode, LXP_S_IFDIR | 01777u);
	g_proc.group->uid.effective = 1;
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/chain"), -1, -1, 0), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/tmp/host"), 1, 2, 0), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, host, 1, 2, 0), E(BADF));
	g_proc.group->uid.effective = 0;
	assert_int_equal(call(&g_proc, LXP_NR_close, host, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, host, -1, -1, 0), E(BADF));
	assert_int_equal(call(&g_proc, LXP_NR_close, archive, 0, 0, 0), 0);
	world_end(&g_proc);
}

static void test_utimensat_targets(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long nr = LXP_NR_utimensat;
	long archive = open_path(fx, "/bin/sh", 0);
	long host = open_path(fx, "/data/f", 0);
	assert_true(archive >= 0 && host >= 0);
	tmpfs_symlink(fx, "missing", "/tmp/broken");
	tmpfs_symlink(fx, "loop", "/tmp/loop");
	tmpfs_symlink(fx, "/data/f", "/tmp/host");
	long broken = str(fx, "/tmp/broken"), empty = str(fx, "");
	assert_int_equal(call(&g_proc, nr, -1, 0, 0, 0), E(BADF));
	assert_int_equal(call(&g_proc, nr, host, 0, 0, LXP_AT_EMPTY_PATH), E(INVAL));
	assert_int_equal(call(&g_proc, nr, host, empty, 0, 0), E(NOENT));
	assert_int_equal(call(&g_proc, nr, host, empty, 0, LXP_AT_EMPTY_PATH), 0);
	assert_int_equal(call(&g_proc, nr, archive, 0, 0, 0), E(ROFS));
	assert_int_equal(call(&g_proc, nr, archive, str(fx, "w"), 0, 0), E(NOTDIR));
	assert_int_equal(call(&g_proc, nr, -1, broken, 0, -1), E(INVAL));
	assert_int_equal(call(&g_proc, nr, -1, broken, 0, LXP_AT_EMPTY_PATH), E(NOENT));
	assert_int_equal(call(&g_proc, nr, -1, broken, 0, LXP_AT_SYMLINK_NOFOLLOW), 0);
	assert_int_equal(call(&g_proc, nr, -1, str(fx, "/tmp/loop"), 0, 0), E(LOOP));
	g_proc.group->uid.effective = 1;
	assert_int_equal(call(&g_proc, nr, -1, str(fx, "/tmp/host"), 0, 0), E(ACCES));
	assert_int_equal(call(&g_proc, nr, host, 0, 0, 0), E(BADF));
	assert_int_equal(call(&g_proc, nr, -1, str(fx, "/dev/null"), 0, 0), E(PERM));
	g_proc.group->uid.effective = 0;
	assert_int_equal(call(&g_proc, LXP_NR_close, host, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, archive, 0, 0, 0), 0);
	world_end(&g_proc);
}

static void test_chown_terminals(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long master = open_path(fx, "/dev/ptmx", LXP_O_RDWR);
	long slave = open_path(fx, "/dev/pts/0", LXP_O_RDWR);
	long path = str(fx, "/dev/pts/0");
	long nullfd = open_path(fx, "/dev/null", 0);
	assert_true(master >= 0 && slave >= 0 && nullfd >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/dev/console"), 1, 2, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, 0, 1, 2, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_chown32, path, 1, 2, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, slave, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, master, 1, 2, 0), E(PERM));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, nullfd, 1, 2, 0), E(PERM));
	assert_int_equal(call(&g_proc, LXP_NR_chown32, str(fx, "/dev/null"), 1, 2, 0), E(PERM));
	g_proc.group->uid.effective = 1;
	assert_int_equal(call(&g_proc, LXP_NR_chown32, path, 0, 0, 0), E(PERM));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, slave, 0, 0, 0), E(PERM));
	assert_int_equal(call(&g_proc, LXP_NR_fchown32, 0, 0, 0, 0), E(PERM));
	g_proc.group->uid.effective = 0;
	assert_int_equal(call(&g_proc, LXP_NR_close, slave, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_close, master, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_chown32, path, 0, 0, 0), E(NOENT));
	assert_int_equal(call(&g_proc, LXP_NR_close, nullfd, 0, 0, 0), 0);
	world_end(&g_proc);
}

static void test_external_paths(void **state)
{
	(void)state;
	const char *paths[] = {"/data", "/data/f", "/mnt/pi", "/mnt/pi/f"};
	for (size_t i = 0; i < COUNT(paths); i++) {
		const char *path = paths[i];
		for (enum op op = OP_OPEN; op <= OP_LINK; op++) {
			lxp_conf_t *fx = world_begin(&g_proc);
			assert_non_null(fx);
			g_proc.group->uid.real = g_proc.group->uid.effective = 1;
			g_host_requests = 0;
			assert_int_equal(run_op(&g_proc, fx, op, path, "/tmp/new"), E(ACCES));
			if (op == OP_LINK || op == OP_RENAME)
				assert_int_equal(run_op(&g_proc, fx, op, "/tmp/w", path), E(ACCES));
			if (op == OP_OPEN)
				assert_int_equal(open_path(fx, path, LXP_O_NOFOLLOW), E(ACCES));
			if (op == OP_LSTAT)
				assert_int_equal(call5(&g_proc, LXP_NR_statx, LXP_AT_FDCWD,
						       str(fx, path), LXP_AT_SYMLINK_NOFOLLOW, 0,
						       (long)(uintptr_t)lxp_conf_alloc(fx, 256)),
						 E(ACCES));
			assert_int_equal(g_host_requests, 0);
			assert_int_equal(g_host_op[0], 0);
			assert_int_equal(g_proc.wait.kind, LXP_WAIT_NONE);
			assert_int_equal(g_proc.intent.kind, LXP_INTENT_NONE);
			assert_string_equal(g_proc.fs_context->cwd, "/");
			world_end(&g_proc);
		}
	}
}

static void test_external_exec_busy(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	lxp_proc_t other = {.alive = 1,
			    .intent.kind = LXP_INTENT_EXEC,
			    .intent.data.exec.file_idx = LXP_EXEC_STAGED};
	uint8_t *stage;
	size_t cap;
	assert_int_equal(lxp_exec_stage_claim(&other, &stage, &cap), 0);
	g_proc.group->uid.effective = 1;
	long rc = run_op(&g_proc, fx, OP_EXEC, "/mnt/pi/f", NULL);
	lxp_exec_stage_reset();
	world_end(&g_proc);
	assert_int_equal(rc, E(ACCES));
}

static void test_external_walk(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "/data", "/tmp/fat");
	tmpfs_symlink(fx, "fat", "/tmp/link");
	tmpfs_symlink(fx, "/mnt/pi", "/tmp/net");
	tmpfs_symlink(fx, "/mnt/pi/../local", "/tmp/escape");
	assert_int_equal(run_op(&g_proc, fx, OP_CHDIR, "/data", NULL), 0);
	g_proc.group->uid.effective = 1;
	g_host_requests = 0;
	const char *paths[] = {"../etc/hosts", "/data/../etc/hosts", "/tmp/link", "/tmp/net",
			       "/tmp/escape"};
	for (size_t i = 0; i < COUNT(paths); i++)
		assert_int_equal(open_path(fx, paths[i], 0), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_LSTAT, "/tmp/fat", NULL), TMP);
	assert_int_equal(run_op(&g_proc, fx, OP_READLINK, "/tmp/fat", NULL), 5);
	assert_int_equal(open_path(fx, "/tmp/fat", LXP_O_NOFOLLOW), E(LOOP));
	assert_int_equal(open_path(fx, "/data2", 0), E(NOENT));
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, "/etc/hosts", NULL), ROOT);
	assert_int_equal(run_op(&g_proc, fx, OP_STAT, "/archived", NULL), ROOT);
	assert_int_equal(g_host_requests, 0);
	world_end(&g_proc);
}

static void test_external_access_ids(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "/data", "/tmp/link");
	long paths[] = {str(fx, "/data"), str(fx, "/tmp/link")};
	for (size_t i = 0; i < COUNT(paths); i++) {
		long path = paths[i];
		lxp_thread_group_t *group = g_proc.group;
		for (int uid = 0; uid <= 1; uid++) {
			group->uid.real = uid;
			group->uid.effective = 1 - uid;
			g_host_requests = 0;
			assert_int_equal(call(&g_proc, LXP_NR_access, path, 0, 0, 0), E(ACCES));
			assert_int_equal(call(&g_proc, LXP_NR_faccessat, -1, path, 0, 0), E(ACCES));
			assert_int_equal(call(&g_proc, LXP_NR_faccessat2, -1, path, 0, 0),
					 E(ACCES));
			assert_int_equal(g_host_requests, 0);
			assert_int_equal(call(&g_proc, LXP_NR_faccessat2, -1, path, 0,
					      LXP_AT_EACCESS),
					 uid ? 0 : E(ACCES));
		}
	}
	world_end(&g_proc);
}

static void test_directory_search(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	lxp_wnode_at(lxp_wfs_find("/tmp/wd"))->mode = LXP_S_IFDIR;
	tmpfs_symlink(fx, "wd/../w", "/tmp/alias");
	assert_int_equal(run_op(&g_proc, fx, OP_CHDIR, "/tmp/wd", NULL), 0);
	g_proc.group->uid.effective = 1;
	long buf = (long)(uintptr_t)lxp_conf_alloc(fx, 256);
	assert_int_equal(call(&g_proc, LXP_NR_stat64, str(fx, "/closed"), buf, 0, 0), 0);
	const char *paths[] = {"/closed/x",  "/closed/missing", "/closed/.", "/closed/../etc",
			       "/tmp/alias", "/escape",		"/chain",    "../w"};
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
		assert_int_equal(call(&g_proc, LXP_NR_stat64, str(fx, paths[i]), buf, 0, 0),
				 E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_CHDIR, "/closed", NULL), E(ACCES));
	assert_string_equal(g_proc.fs_context->cwd, "/tmp/wd");
	assert_int_equal(run_op(&g_proc, fx, OP_STATFS, "/chain", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_READLINK, "/closed/x", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_READLINK, "/chain", NULL), 8);
	assert_int_equal(open_path(fx, "/chain", LXP_O_NOFOLLOW), E(LOOP));
	assert_int_equal(open_path(fx, "/chain", 0), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/w", "/tmp/wd/new"), E(ACCES));
	assert_true(lxp_wfs_find("/tmp/w") >= 0);
	assert_int_equal(g_host_op[0], 0);
	static const lxp_file_t restricted[] = {
		{.path = "/", .mode = LXP_S_IFDIR | 0700u},
		ROOTFS_DIR("/etc"),
	};
	lxp_proc_set_rootfs(&g_proc, restricted, 2);
	assert_int_equal(open_path(fx, "/etc", 0), E(ACCES));
	world_end(&g_proc);
}

static void test_search_base_and_ids(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long dir = open_path(fx, "/closed", 0);
	assert_true(dir >= 0);
	assert_int_equal(run_op(&g_proc, fx, OP_CHDIR, "/closed/pass", NULL), 0);
	long alias = str(fx, "/chain");
	lxp_thread_group_t *group = g_proc.group;
	group->uid.real = 1;
	assert_int_equal(call(&g_proc, LXP_NR_access, alias, 0, 0, 0), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, alias, 0, LXP_AT_EACCESS), 0);
	group->uid.real = 0;
	group->uid.effective = 1;
	assert_int_equal(call(&g_proc, LXP_NR_access, alias, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, alias, 0, LXP_AT_EACCESS), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_openat, dir, str(fx, "../etc/hosts"), 0, 0),
			 E(ACCES));
	assert_true(call(&g_proc, LXP_NR_openat, dir, str(fx, "/etc/hosts"), 0, 0) >= 0);
	assert_true(open_path(fx, "x", 0) >= 0);
	group->groups[0] = 42;
	group->ngroups = 1;
	assert_int_equal(run_op(&g_proc, fx, OP_CHDIR, "/closed", NULL), 0);
	assert_true(open_path(fx, "x", 0) >= 0);
	world_end(&g_proc);
}

static void test_root_parent_stat(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	tmpfs_symlink(fx, "/data/d", "/tmp/alias");
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/alias/a", NULL), TMP);
	/* A parked provider can replay one lookup, for the destination parent. */
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/alias/a", "/missing/b"), E(NOENT));
	g_host_stats = 0;
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/alias/a", "/tmp/alias/b"), TMP);
	assert_int_equal(g_host_stats, 1);
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/alias/b", NULL), TMP);
	assert_int_equal(g_host_stats, 1);

	tmpfs_symlink(fx, "/data/missing", "/tmp/alias/inner");
	int wi = lxp_wfs_find("/tmp/w");
	g_host_stats = 0;
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/w", "/tmp/alias/inner/b"), E(NOENT));
	assert_int_equal(lxp_wfs_find("/tmp/w"), wi);
	assert_true(lxp_wfs_find("/tmp/alias/inner/b") < 0);
	assert_int_equal(g_host_stats, 1);
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/w/missing/b", NULL), E(NOTDIR));
	world_end(&g_proc);
}

static void test_parent_permissions(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	int file = lxp_wfs_find("/tmp/w"), dir = lxp_wfs_find("/tmp/wd");
	lxp_wnode_t *parent = lxp_wnode_at(dir);
	tmpfs_symlink(fx, "wd", "/tmp/alias");
	tmpfs_symlink(fx, "/data/d", "/tmp/external");
	g_proc.group->uid.effective = 1;
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/new", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/new", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_SYMLINK, "/tmp/new", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_LINK, "/etc/hosts", "/tmp/new"), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/w", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_RMDIR, "/tmp/wd", NULL), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/w", "/tmp/w"), TMP);
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/missing/new", NULL), E(NOENT));
	g_host_requests = 0;
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/external/new", NULL), E(ACCES));
	assert_int_equal(g_host_requests, 0);
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/alias/new", NULL), E(ACCES));
	parent->mode = LXP_S_IFDIR | 0722u;
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/alias/new", NULL), E(ACCES));
	parent->mode = LXP_S_IFDIR | 0730u;
	parent->gid = 42;
	g_proc.group->groups[0] = 42;
	g_proc.group->ngroups = 1;
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/wd/a", NULL), TMP);
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/w", "/tmp/wd/b"), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/wd/a", "/tmp/new"), E(ACCES));
	assert_int_equal(lxp_wfs_find("/tmp/w"), file);
	assert_int_equal(lxp_wfs_find("/tmp/wd"), dir);
	assert_true(lxp_wfs_find("/tmp/wd/a") >= 0);
	assert_true(lxp_wfs_find("/tmp/wd/b") < 0);
	assert_true(lxp_wfs_find("/tmp/new") < 0);
	world_end(&g_proc);
}

static void test_sticky_parent(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	lxp_wnode_t *parent = lxp_wnode_at(lxp_wfs_find("/tmp/wd"));
	parent->mode = LXP_S_IFDIR | 01777u;
	parent->uid = 2;
	g_proc.group->uid.effective = 1;
	tmpfs_symlink(fx, "mine", "/tmp/wd/theirs");
	assert_int_equal(run_op(&g_proc, fx, OP_MKDIR, "/tmp/wd/empty", NULL), TMP);
	g_proc.group->uid.effective = 0x10001;
	assert_int_equal(run_op(&g_proc, fx, OP_CREAT, "/tmp/wd/mine", NULL), TMP);
	int mine = lxp_wfs_find("/tmp/wd/mine"), theirs = lxp_wfs_find("/tmp/wd/theirs");
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/wd/theirs", NULL), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_RMDIR, "/tmp/wd/empty", NULL), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/wd/theirs", "/tmp/wd/new"), E(PERM));
	assert_int_equal(run_op(&g_proc, fx, OP_RENAME, "/tmp/wd/mine", "/tmp/wd/theirs"), E(PERM));
	assert_int_equal(lxp_wfs_find("/tmp/wd/mine"), mine);
	assert_int_equal(lxp_wfs_find("/tmp/wd/theirs"), theirs);
	assert_memory_equal(lxp_wnode_at(theirs)->data, "mine", 4);
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/wd/mine", NULL), TMP);
	g_proc.group->uid.effective = 2;
	assert_int_equal(run_op(&g_proc, fx, OP_RMDIR, "/tmp/wd/empty", NULL), TMP);
	g_proc.group->uid.effective = 0;
	assert_int_equal(run_op(&g_proc, fx, OP_UNLINK, "/tmp/wd/theirs", NULL), TMP);
	world_end(&g_proc);
}

static void test_link_source_read(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	lxp_wnode_at(lxp_wfs_find("/tmp/wd"))->mode = LXP_S_IFDIR | 0777u;
	int wi = lxp_wfs_find("/tmp/w");
	lxp_wnode_t *file = lxp_wnode_at(wi);
	file->mode = LXP_S_IFREG | 0600u;
	assert_int_equal(lxp_wfs_reserve(wi, 6), 0);
	memcpy(file->data, "secret", 6);
	file->size = 6;
	g_proc.group->uid.effective = 0x10001;
	struct lxp_statfs64 before, after;
	lxp_wfs_statfs(&before);
	assert_int_equal(run_op(&g_proc, fx, OP_LINK, "/tmp/w", "/tmp/wd/new"), E(ACCES));
	assert_int_equal(run_op(&g_proc, fx, OP_LINK, "/etc/private", "/tmp/wd/new"), E(ACCES));
	assert_true(lxp_wfs_find("/tmp/wd/new") < 0);
	lxp_wfs_statfs(&after);
	assert_int_equal(after.f_ffree, before.f_ffree);
	assert_int_equal(after.f_bfree, before.f_bfree);
	assert_int_equal(run_op(&g_proc, fx, OP_LINK, "/etc/hosts", "/tmp/wd/new"), TMP);
	assert_memory_equal(lxp_wnode_at(lxp_wfs_find("/tmp/wd/new"))->data, g_hosts,
			    sizeof(g_hosts) - 1);
	assert_int_equal(run_op(&g_proc, fx, OP_LINK, "/private", "/tmp/wd/alias"), TMP);
	assert_memory_equal(lxp_wnode_at(lxp_wfs_find("/tmp/wd/alias"))->data, "etc/private", 11);
	world_end(&g_proc);
}

static void test_access_ids(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long dir = open_path(fx, "/etc", LXP_O_RDONLY);
	assert_true(dir >= 0);
	long name = str(fx, "private"), link = str(fx, "/private");
	lxp_thread_group_t *group = g_proc.group;
	group->uid.effective = 0x10001;
	group->gid.effective = 0x20002;
	/* Real root can read, but the effective owner cannot borrow group rights. */
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 4, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat, dir, name, 4, LXP_AT_EACCESS), 0);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, name, 4, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, name, 4, LXP_AT_EACCESS), E(ACCES));
	assert_int_equal(open_path(fx, "/private", LXP_O_RDONLY), E(ACCES));
	group->uid.real = 0x10001;
	group->uid.effective = 0;
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 0, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 4, 0, 0), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, name, 4, LXP_AT_EACCESS), 0);
	assert_true(open_path(fx, "/private", LXP_O_RDONLY) >= 0);

	/* Primary and supplementary groups take precedence over other. */
	group->uid.real = group->uid.effective = 1;
	group->gid.real = 2;
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 5, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, dir, name, 5, LXP_AT_EACCESS), E(ACCES));
	group->groups[0] = 3;
	group->groups[1] = 0x20002;
	group->ngroups = 2;
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 4, 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_access, link, 5, 0, 0), E(ACCES));
	assert_int_equal(call(&g_proc, LXP_NR_access, str(fx, "/etclink"), 2, 0, 0), E(ACCES));
	world_end(&g_proc);
}

static void test_access_flags(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long cwd = LXP_AT_FDCWD, path = str(fx, "/etc");
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, cwd, path, 0, LXP_AT_EMPTY_PATH),
			 E(INVAL));
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, cwd, path, 0, LXP_AT_SYMLINK_NOFOLLOW),
			 E(INVAL));
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, cwd, path, 8, 0), E(INVAL));
	assert_int_equal(call(&g_proc, LXP_NR_access, str(fx, ""), 0, 0, 0), E(NOENT));
	assert_int_equal(call(&g_proc, LXP_NR_access, 0, 0, 0, 0), E(FAULT));
	assert_int_equal(open_path(fx, "/etc/hosts", LXP_O_TRUNC), E(ROFS));
	assert_int_equal(open_path(fx, "/tmp/wd", LXP_O_TRUNC), E(ISDIR));
	assert_int_equal(open_path(fx, "/tmp/w", LXP_O_ACCMODE), E(INVAL));
	world_end(&g_proc);
}

static void test_directory_only_open(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long writer = open_path(fx, "/tmp/w", LXP_O_WRONLY);
	assert_true(writer >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_write, writer, str(fx, "abc"), 3, 0), 3);
	assert_int_equal(
		call(&g_proc, LXP_NR_symlink, str(fx, "/tmp/w"), str(fx, "/tmp/link"), 0, 0), 0);
	const lxp_wnode_t *node = lxp_wnode_at(lxp_wfs_find("/tmp/w"));
	long result = open_path(fx, "/tmp/link", LXP_O_DIRECTORY | LXP_O_TRUNC);
	assert_int_equal(node->size, 3);
	assert_memory_equal(node->data, "abc", 3);
	assert_int_equal(node->open_refs, 1);
	assert_int_equal(result, E(NOTDIR));
	assert_int_equal(open_path(fx, "/hosts", LXP_O_DIRECTORY), E(NOTDIR));
	assert_int_equal(open_path(fx, "/tmp/new", LXP_O_DIRECTORY | LXP_O_CREAT), E(INVAL));
	assert_true(lxp_wfs_find("/tmp/new") < 0);
	assert_int_equal(open_path(fx, "/tmp/wd", LXP_O_DIRECTORY), writer + 1);
	assert_true(open_path(fx, "/etclink", LXP_O_DIRECTORY) >= 0);
	world_end(&g_proc);
}

static void test_open_permissions(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	long path = str(fx, "/tmp/w"), link = str(fx, "/tmp/link");
	assert_int_equal(call(&g_proc, LXP_NR_symlink, path, link, 0, 0), 0);
	long writer = open_path(fx, "/tmp/w", LXP_O_WRONLY);
	assert_true(writer >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_write, writer, str(fx, "abc"), 3, 0), 3);
	lxp_wnode_t *node = lxp_wnode_at(lxp_wfs_find("/tmp/w"));
	/* Primary group zero has only read permission, even though other can write. */
	node->mode = LXP_S_IFREG | 0646u;
	g_proc.group->uid.effective = 1;
	assert_int_equal(call(&g_proc, LXP_NR_faccessat2, LXP_AT_FDCWD, link, 2, LXP_AT_EACCESS),
			 E(ACCES));
	const int denied[] = {LXP_O_WRONLY, LXP_O_RDWR, LXP_O_TRUNC, LXP_O_CREAT | LXP_O_TRUNC,
			      LXP_O_WRONLY | LXP_O_CREAT};
	for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++)
		assert_int_equal(call(&g_proc, LXP_NR_open, link, denied[i], 0777, 0), E(ACCES));
	assert_int_equal(node->size, 3);
	assert_memory_equal(node->data, "abc", 3);
	assert_int_equal(node->open_refs, 1);
	long reader = open_path(fx, "/tmp/w", LXP_O_RDONLY | LXP_O_CREAT);
	assert_int_equal(reader, writer + 1);
	assert_int_equal(node->mode, LXP_S_IFREG | 0646u);
	assert_int_equal(call(&g_proc, LXP_NR_ftruncate64, writer, 0, 2, 0), 0);
	assert_int_equal(node->size, 2);
	g_proc.group->uid.effective = 0;
	reader = open_path(fx, "/tmp/w", LXP_O_RDONLY | LXP_O_TRUNC);
	assert_true(reader >= 0);
	assert_int_equal(node->size, 0);
	assert_int_equal(call(&g_proc, LXP_NR_ftruncate64, reader, 0, 0, 0), E(INVAL));

	lxp_wnode_at(lxp_wfs_find("/tmp/wd"))->uid = 1;
	g_proc.group->uid.effective = 1;
	assert_true(open_path(fx, "/tmp/wd/zero", LXP_O_CREAT | LXP_O_RDWR) >= 0);
	assert_int_equal(open_path(fx, "/tmp/wd/zero", LXP_O_RDONLY), E(ACCES));
	world_end(&g_proc);
}

/* The *at() calls resolve a relative path from the directory open on dirfd: a rootfs,
 * tmpfs or /proc directory. An absolute path ignores dirfd; a file is ENOTDIR, a closed
 * descriptor EBADF, a hostfs directory EOPNOTSUPP and an unlinked one ENOENT. */
static void test_at_calls_resolve_from_dirfd(void **state)
{
	(void)state;
	lxp_conf_t *fx = world_begin(&g_proc);
	assert_non_null(fx);
	uint8_t *buf = lxp_conf_alloc(fx, 128);
	long b = (long)(uintptr_t)buf;
	long etc = open_path(fx, "/etc", LXP_O_RDONLY);
	long bin = open_path(fx, "/bin", LXP_O_RDONLY);
	long proc = open_path(fx, "/proc", LXP_O_RDONLY);
	long tmp = open_path(fx, "/tmp", LXP_O_RDONLY);
	long wd = open_path(fx, "/tmp/wd", LXP_O_RDONLY);
	assert_true(etc >= 0 && bin >= 0 && proc >= 0 && tmp >= 0 && wd >= 0);

	long fd = call(&g_proc, LXP_NR_openat, etc, str(fx, "hosts"), LXP_O_RDONLY, 0);
	assert_true(fd >= 0);
	assert_int_equal(lxp_fd_kind(&g_proc, (int)fd), LXP_FD_FILE);
	assert_int_equal(call(&g_proc, LXP_NR_fstatat64, etc, str(fx, "hosts"), b, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_readlinkat, bin, str(fx, "sh"), b, 64), 7);
	assert_int_equal(call(&g_proc, LXP_NR_faccessat, proc, str(fx, "stat"), 0, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_mkdirat, wd, str(fx, "x"), 0755, 0), 0);
	assert_true(lxp_wfs_find("/tmp/wd/x") >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_unlinkat, wd, str(fx, "x"), LXP_AT_REMOVEDIR, 0), 0);
	assert_int_equal(call(&g_proc, LXP_NR_renameat, tmp, str(fx, "w"), wd, str(fx, "moved")),
			 0);
	assert_true(lxp_wfs_find("/tmp/wd/moved") >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_symlinkat, str(fx, "t"), wd, str(fx, "l"), 0), 0);
	assert_true(lxp_wfs_find("/tmp/wd/l") >= 0);

	assert_int_equal(call(&g_proc, LXP_NR_openat, fd, str(fx, "x"), LXP_O_RDONLY, 0),
			 -LXP_ENOTDIR);
	assert_int_equal(call(&g_proc, LXP_NR_openat, 29, str(fx, "hosts"), LXP_O_RDONLY, 0),
			 -LXP_EBADF);
	long abs_fd = call(&g_proc, LXP_NR_openat, 29, str(fx, "/etc/hosts"), LXP_O_RDONLY, 0);
	assert_true(abs_fd >= 0);
	long data = open_path(fx, "/data", LXP_O_RDONLY);
	assert_true(data >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_openat, data, str(fx, "f"), LXP_O_RDONLY, 0),
			 -LXP_EOPNOTSUPP);
	assert_int_equal(call(&g_proc, LXP_NR_mkdir, str(fx, "/tmp/gone"), 0755, 0, 0), 0);
	long gone = open_path(fx, "/tmp/gone", LXP_O_RDONLY);
	assert_true(gone >= 0);
	assert_int_equal(call(&g_proc, LXP_NR_rmdir, str(fx, "/tmp/gone"), 0, 0, 0), 0);
	long create = LXP_O_WRONLY | LXP_O_CREAT;
	assert_int_equal(call(&g_proc, LXP_NR_openat, gone, str(fx, "x"), create, 0644),
			 -LXP_ENOENT);

	const long fds[] = {etc, bin, proc, tmp, wd, fd, abs_fd, data, gone};
	for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
		assert_int_equal(call(&g_proc, LXP_NR_close, fds[i], 0, 0, 0), 0);
	world_end(&g_proc);
}

static int group_setup(void **state)
{
	(void)state;
	g_saved_net = g_lxp_net_ops;
	g_saved_display = g_lxp_display_ops;
	g_saved_block = g_lxp_block_ops;
	lxp_providers_publish(g_saved_net, g_saved_display, &g_host_ops, g_saved_block);
	if (lxp_dev_register(&g_rtest) != 0)
		return -1;
	const lxp_netfs_config_t netfs = {
		.mountpoint = "/mnt/pi",
		.server_ip = {127, 0, 0, 1},
		.port = 9,
		.aname = "/",
		.uname = "root",
	};
	return lxp_netfs_init(&netfs) == LXP_OK ? 0 : -1;
}

static int group_teardown(void **state)
{
	(void)state;
	lxp_netfs_shutdown();
	lxp_conf_release(&g_conf);
	lxp_fd_runtime_reset();
	lxp_providers_publish(g_saved_net, g_saved_display, NULL, g_saved_block);
	return 0;
}

int test_path_routing_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_route_open_and_stat),
		cmocka_unit_test(test_route_namespace_operations),
		cmocka_unit_test(test_route_lookups),
		cmocka_unit_test(test_dev_nodes_stat_as_devices),
		cmocka_unit_test(test_pts_directory_lists_slaves),
		cmocka_unit_test(test_chdir_follows_symlinks),
		cmocka_unit_test(test_tmpfs_symlinks_are_followed),
		cmocka_unit_test(test_exec_from_tmpfs),
		cmocka_unit_test(test_lookup_through_parent_link),
		cmocka_unit_test(test_create_through_parent_link),
		cmocka_unit_test(test_missing_link_target_before_dotdot),
		cmocka_unit_test(test_file_below_link_before_dotdot),
		cmocka_unit_test(test_missing_before_parent_link),
		cmocka_unit_test(test_file_before_parent_link),
		cmocka_unit_test(test_file_below_link_with_slash),
		cmocka_unit_test(test_link_terminal_dots),
		cmocka_unit_test(test_parent_link_limits),
		cmocka_unit_test(test_chmod_targets),
		cmocka_unit_test(test_chown_targets),
		cmocka_unit_test(test_utimensat_targets),
		cmocka_unit_test(test_chown_terminals),
		cmocka_unit_test(test_external_paths),
		cmocka_unit_test(test_external_exec_busy),
		cmocka_unit_test(test_external_walk),
		cmocka_unit_test(test_external_access_ids),
		cmocka_unit_test(test_directory_search),
		cmocka_unit_test(test_search_base_and_ids),
		cmocka_unit_test(test_root_parent_stat),
		cmocka_unit_test(test_parent_permissions),
		cmocka_unit_test(test_sticky_parent),
		cmocka_unit_test(test_link_source_read),
		cmocka_unit_test(test_access_ids),
		cmocka_unit_test(test_access_flags),
		cmocka_unit_test(test_directory_only_open),
		cmocka_unit_test(test_open_permissions),
		cmocka_unit_test(test_at_calls_resolve_from_dirfd),
	};
	return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
