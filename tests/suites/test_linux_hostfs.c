/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Linux personality host-filesystem tests. A bounded in-process provider
 * verifies /data routing, opaque-handle lifetime, file operations, stat/chdir,
 * and lossless directory paging without depending on a host filesystem.
 */
#include "../framework/lxp_test.h"
#include "../framework/lxp_stat_view.h"

#include "lxp/lxp_fs_ops.h"
#include "lxp/lxp_block_ops.h"
#include "lxp_guest.h"
#include "lxp_syscall.h"
#include "fs/lxp_hostfs.h"
#include "fs/lxp_fd_private.h"
#include "lxp_provider.h"
#include "proc/lxp_procfs.h"

#include <string.h>

struct fake_file {
	size_t position;
};

struct fake_dir {
	size_t position;
};

static struct fake_file g_file;
static struct fake_dir g_dir;
static char g_content[65536];
static size_t g_content_len;
static char g_open_path[LXP_FS_NAME_MAX];
static unsigned g_open_flags;
static unsigned g_open_calls;
static int g_open_parks;
static unsigned g_mount_calls;
static int g_mount_parks;
static unsigned g_unmount_calls;
static int g_unmount_parks;
static unsigned g_close_count;
static unsigned g_sync_count;
static int g_seek_extends_file;
static char g_mutation[16];
static char g_mutation_path[LXP_FS_NAME_MAX];
static char g_rename_new_path[LXP_FS_NAME_MAX];
static uint64_t g_request_owner;
static uint64_t g_cancelled_owner;
static int g_async_once;
static int g_async_pending;
static int g_async_ready;
static int g_async_each;	/* every provider call parks once */
static size_t g_chunk_cap;	/* provider bytes per call, as the 4 KiB adapter; 0 = no cap */
static int g_stat_in_flight;	/* path_stat answers WOULD_BLOCK */
static size_t g_provider_count; /* the count of the last file_read/file_write */
static lxp_proc_t *g_fast_call_proc;
static const lxp_net_ops_t *g_saved_net;
static const lxp_display_ops_t *g_saved_display;
static const lxp_block_ops_t *g_saved_block;

void lxp_dev_autoreg_block(void);

static int fake_block_info(lxp_block_info_t *out)
{
	memset(out, 0, sizeof(*out));
	out->block_count = 4096u;
	out->logical_block_size = 512u;
	out->erase_block_size = 512u;
	out->flags = LXP_BLOCK_F_REMOVABLE | LXP_BLOCK_F_MEDIA_PRESENT;
	out->generation = 1u;
	return LXP_OK;
}

static int fake_block_read(uint64_t offset, void *buf, size_t count, size_t *done)
{
	(void)offset;
	memset(buf, 0, count);
	*done = count;
	return LXP_OK;
}

static const lxp_block_ops_t g_fake_block_ops = {
	.get_info = fake_block_info,
	.read = fake_block_read,
};

static int fake_run_begin(lxp_fs_ready_fn ready, const void *context)
{
	(void)ready;
	(void)context;
	return LXP_OK;
}
static int fake_mount(const lxp_fs_mount_spec_t *spec)
{
	(void)spec;
	g_mount_calls++;
	if (g_mount_parks) {
		g_mount_parks--;
		return LXP_ERR_WOULD_BLOCK;
	}
	return LXP_OK;
}
static int fake_unmount(void)
{
	g_unmount_calls++;
	if (g_unmount_parks) {
		g_unmount_parks--;
		return LXP_ERR_WOULD_BLOCK;
	}
	return LXP_OK;
}
static int fake_is_mounted(void)
{
	return 1;
}

static int fake_volume_stat(lxp_fs_volume_stat_t *out)
{
	memset(out, 0, sizeof(*out));
	out->blocks = 1000u;
	out->blocks_free = 375u;
	out->blocks_available = 360u;
	out->files = 200u;
	out->files_free = 123u;
	out->block_size = 512u;
	out->fragment_size = 32768u;
	out->name_max = 255u;
	return LXP_OK;
}

static void fake_run_end(void)
{
}

static void fake_request_owner(uint64_t owner)
{
	g_request_owner = owner;
}

static void fake_request_cancel(uint64_t owner)
{
	g_cancelled_owner = owner;
	if (owner == g_request_owner)
		g_async_pending = 0;
}

static int fake_path_stat(const char *path, lxp_fs_stat_t *out)
{
	if (g_stat_in_flight)
		return LXP_ERR_WOULD_BLOCK;
	memset(out, 0, sizeof(*out));
	if (strcmp(path, "/") == 0 || strcmp(path, "/sub") == 0) {
		out->type = LXP_FS_TYPE_DIR;
		return LXP_OK;
	}
	if (strcmp(path, "/hello.txt") == 0) {
		out->type = LXP_FS_TYPE_FILE;
		out->size = g_content_len;
		out->mtime_sec = 123;
		return LXP_OK;
	}
	if (strcmp(path, "/hello.txt/x") == 0)
		return LXP_ERR_NOT_DIR;
	return LXP_ERR_NOT_FOUND;
}

static int fake_file_open(const char *path, unsigned flags, lxp_fs_file_t *out)
{
	if (strcmp(path, "/hello.txt") != 0)
		return LXP_ERR_NOT_FOUND;
	strcpy(g_open_path, path);
	g_open_flags = flags;
	g_file.position = (flags & LXP_FS_O_APPEND) ? g_content_len : 0;
	*out = (lxp_fs_file_t)&g_file;
	return LXP_OK;
}

static int fake_dir_open(const char *path, lxp_fs_dir_t *out);

static int fake_object_open(const char *path, unsigned flags, int require_dir,
			    lxp_fs_open_result_t *out)
{
	g_open_calls++;
	if (g_open_parks) {
		g_open_parks--;
		return LXP_ERR_WOULD_BLOCK;
	}
	memset(out, 0, sizeof(*out));
	if (strcmp(path, "/") == 0 || strcmp(path, "/sub") == 0) {
		if (require_dir == 0 && ((flags & LXP_FS_O_WRITE) != 0 ||
					 (flags & (LXP_FS_O_CREATE | LXP_FS_O_TRUNC)) != 0))
			return LXP_ERR_IS_DIR;
		int rc = fake_dir_open(path, &out->handle.dir);
		if (rc == LXP_OK)
			out->type = LXP_FS_TYPE_DIR;
		return rc;
	}
	if (require_dir)
		return LXP_ERR_NOT_DIR;
	int rc = fake_file_open(path, flags, &out->handle.file);
	if (rc == LXP_OK)
		out->type = LXP_FS_TYPE_FILE;
	return rc;
}

static int fake_file_close(lxp_fs_file_t file)
{
	assert_ptr_equal(file, &g_file);
	g_close_count++;
	return LXP_OK;
}

static int fake_file_read(lxp_fs_file_t file, void *buf, size_t count, size_t *bytes_read)
{
	g_provider_count = count;
	if (g_chunk_cap && count > g_chunk_cap)
		count = g_chunk_cap;
	if (g_async_pending && !g_async_ready)
		return LXP_ERR_WOULD_BLOCK;
	if (g_async_once) {
		g_async_once = 0;
		g_async_pending = 1;
		/* Another guest's fast syscall while this provider call is in flight. */
		if (g_fast_call_proc) {
			long pid = lxp_syscall(g_fast_call_proc, LXP_NR_getpid, 0, 0, 0, 0, 0, 0);
			assert_int_equal(pid, g_fast_call_proc->pid);
		}
		return LXP_ERR_WOULD_BLOCK;
	}
	g_async_pending = 0;
	g_async_once = g_async_each;
	struct fake_file *f = (struct fake_file *)file;
	size_t left = f->position < g_content_len ? g_content_len - f->position : 0;
	size_t done = count < left ? count : left;
	memcpy(buf, g_content + f->position, done);
	f->position += done;
	*bytes_read = done;
	return done ? LXP_OK : LXP_ERR_EOF;
}

static int fake_file_write(lxp_fs_file_t file, const void *buf, size_t count, size_t *bytes_written)
{
	g_provider_count = count;
	struct fake_file *f = (struct fake_file *)file;
	if (count > sizeof(g_content) - f->position)
		return LXP_ERR_NO_SPACE;
	memcpy(g_content + f->position, buf, count);
	f->position += count;
	if (f->position > g_content_len)
		g_content_len = f->position;
	*bytes_written = count;
	return LXP_OK;
}

static int fake_file_seek(lxp_fs_file_t file, int64_t offset, int whence, uint64_t *new_offset)
{
	struct fake_file *f = (struct fake_file *)file;
	int64_t base = whence == LXP_FS_SEEK_SET   ? 0
		       : whence == LXP_FS_SEEK_CUR ? (int64_t)f->position
						   : (int64_t)g_content_len;
	if (whence < LXP_FS_SEEK_SET || whence > LXP_FS_SEEK_END || base + offset < 0)
		return LXP_ERR_INVALID_PARAM;
	if ((uint64_t)(base + offset) > g_content_len) {
		if (!g_seek_extends_file)
			return LXP_ERR_INVALID_PARAM;
		memset(g_content + g_content_len, 0xa5, (size_t)(base + offset) - g_content_len);
		g_content_len = (size_t)(base + offset);
	}
	f->position = (size_t)(base + offset);
	*new_offset = f->position;
	return LXP_OK;
}

static int fake_file_stat(lxp_fs_file_t file, lxp_fs_stat_t *out)
{
	(void)file;
	return fake_path_stat("/hello.txt", out);
}

static int fake_file_truncate(lxp_fs_file_t file, uint64_t length)
{
	(void)file;
	if (length > sizeof(g_content))
		return LXP_ERR_NO_SPACE;
	if (length > g_content_len)
		memset(g_content + g_content_len, 0, (size_t)length - g_content_len);
	g_content_len = (size_t)length;
	return LXP_OK;
}

static int fake_file_sync(lxp_fs_file_t file)
{
	(void)file;
	g_sync_count++;
	return LXP_OK;
}

static int fake_file_pread(lxp_fs_file_t file, void *buf, size_t count, uint64_t offset,
			   size_t *bytes_read)
{
	struct fake_file *f = (struct fake_file *)file;
	size_t saved = f->position;
	if (offset > g_content_len) {
		*bytes_read = 0;
		return LXP_ERR_EOF;
	}
	f->position = (size_t)offset;
	int rc = fake_file_read(file, buf, count, bytes_read);
	f->position = saved;
	return rc;
}

static int fake_file_pwrite(lxp_fs_file_t file, const void *buf, size_t count, uint64_t offset,
			    size_t *bytes_written)
{
	struct fake_file *f = (struct fake_file *)file;
	size_t saved = f->position;
	if (offset > g_content_len) {
		int rc = fake_file_truncate(file, offset);
		if (rc != LXP_OK)
			return rc;
	}
	f->position = (size_t)offset;
	int rc = fake_file_write(file, buf, count, bytes_written);
	f->position = saved;
	return rc;
}

static int fake_dir_open(const char *path, lxp_fs_dir_t *out)
{
	if (strcmp(path, "/") != 0)
		return LXP_ERR_NOT_FOUND;
	g_dir.position = 0;
	*out = (lxp_fs_dir_t)&g_dir;
	return LXP_OK;
}

static int fake_dir_read(lxp_fs_dir_t dir, lxp_fs_dirent_t *entry)
{
	struct fake_dir *d = (struct fake_dir *)dir;
	memset(entry, 0, sizeof(*entry));
	if (d->position == 0) {
		strcpy(entry->name, "hello.txt");
		entry->type = LXP_FS_TYPE_FILE;
		entry->size = g_content_len;
	} else if (d->position == 1) {
		strcpy(entry->name, "sub");
		entry->type = LXP_FS_TYPE_DIR;
	} else {
		return LXP_ERR_EOF;
	}
	d->position++;
	return LXP_OK;
}

static int fake_dir_close(lxp_fs_dir_t dir)
{
	assert_ptr_equal(dir, &g_dir);
	g_close_count++;
	return LXP_OK;
}

static int fake_mutation(const char *operation, const char *path)
{
	strcpy(g_mutation, operation);
	strcpy(g_mutation_path, path);
	return LXP_OK;
}

static int fake_mkdir(const char *path)
{
	return fake_mutation("mkdir", path);
}

static int fake_rmdir(const char *path)
{
	return fake_mutation("rmdir", path);
}

static int fake_unlink(const char *path)
{
	return fake_mutation("unlink", path);
}

static int fake_rename(const char *old_path, const char *new_path)
{
	fake_mutation("rename", old_path);
	strcpy(g_rename_new_path, new_path);
	return LXP_OK;
}

static int fake_metrics(lxp_fs_metrics_t *out)
{
	memset(out, 0, sizeof(*out));
	out->requests_submitted = 17;
	out->requests_completed = 16;
	out->requests_failed = 2;
	out->bytes_read = 4096;
	out->bytes_written = 2048;
	out->queue_wait_us_total = 120;
	out->queue_wait_us_max = 45;
	out->service_us_total = 800;
	out->service_us_max = 210;
	out->budget_overruns = 3;
	out->media_available = 1;
	out->media_read_commands = 22;
	out->media_write_commands = 11;
	out->media_read_blocks = 32;
	out->media_write_blocks = 16;
	out->media_multiblock_commands = 4;
	out->media_completion_wait_us_total = 900;
	out->media_completion_wait_us_max = 90;
	out->media_ready_wait_us_total = 700;
	out->media_ready_wait_us_max = 80;
	out->media_errors = 2;
	out->media_recoveries = 1;
	out->pending = 1;
	out->queue_depth_max = 1;
	return LXP_OK;
}

static const lxp_fs_ops_t g_fake_ops = {
	.run_begin = fake_run_begin,
	.run_end = fake_run_end,
	.request_owner = fake_request_owner,
	.request_cancel = fake_request_cancel,
	.mount = fake_mount,
	.unmount = fake_unmount,
	.is_mounted = fake_is_mounted,
	.volume_stat = fake_volume_stat,
	.file_open = fake_file_open,
	.object_open = fake_object_open,
	.file_close = fake_file_close,
	.file_read = fake_file_read,
	.file_write = fake_file_write,
	.file_seek = fake_file_seek,
	.file_stat = fake_file_stat,
	.file_truncate = fake_file_truncate,
	.file_sync = fake_file_sync,
	.file_pread = fake_file_pread,
	.file_pwrite = fake_file_pwrite,
	.dir_open = fake_dir_open,
	.dir_read = fake_dir_read,
	.dir_close = fake_dir_close,
	.path_stat = fake_path_stat,
	.path_mkdir = fake_mkdir,
	.path_rmdir = fake_rmdir,
	.path_unlink = fake_unlink,
	.path_rename = fake_rename,
	.metrics = fake_metrics,
};

static uint8_t g_pool[128 * 1024] __attribute__((aligned(16)));
static const lxp_file_t g_rootfs[] = {
	{.path = "/", .mode = LXP_S_IFDIR | 0755u},
	{.path = "/mnt", .mode = LXP_S_IFDIR | 0755u},
	{.path = "/data", .mode = LXP_S_IFDIR | 0755u},
	{.path = "/tmp", .mode = LXP_S_IFDIR | 0755u},
};

static void setup(lxp_proc_t *proc, lxp_arena_t *arena)
{
	assert_int_equal(lxp_arena_init(arena, g_pool, sizeof(g_pool)), LXP_OK);
	assert_int_equal(lxp_test_proc_init(proc, arena, 4096), LXP_OK);
	proc->mm->region_lo = 1;
	proc->mm->region_hi = UINTPTR_MAX;
	proc->mm->pool_lo = proc->mm->pool_hi = 0;
	lxp_proc_set_rootfs(proc, g_rootfs, sizeof(g_rootfs) / sizeof(g_rootfs[0]));
	memcpy(g_content, "hello", 5);
	g_content_len = 5;
	g_open_path[0] = '\0';
	g_open_flags = 0;
	g_open_calls = 0;
	g_open_parks = 0;
	g_mount_calls = 0;
	g_mount_parks = 0;
	g_unmount_calls = 0;
	g_unmount_parks = 0;
	g_close_count = 0;
	g_sync_count = 0;
	g_seek_extends_file = 0;
	g_mutation[0] = '\0';
	g_mutation_path[0] = '\0';
	g_rename_new_path[0] = '\0';
	g_request_owner = 0;
	g_cancelled_owner = 0;
	g_async_once = 0;
	g_async_pending = 0;
	g_async_ready = 0;
	g_async_each = 0;
	g_chunk_cap = 0;
	g_stat_in_flight = 0;
	g_fast_call_proc = NULL;
}

static long call(lxp_proc_t *proc, long nr, long a0, long a1, long a2)
{
	return lxp_syscall(proc, nr, a0, a1, a2, 0, 0, 0);
}

static int contains_dirent64(const uint8_t *buf, size_t len, const char *name)
{
	size_t offset = 0;
	while (offset + 19u <= len) {
		uint16_t reclen;
		memcpy(&reclen, buf + offset + 16u, sizeof(reclen));
		if (reclen < 20u || offset + reclen > len)
			return 0;
		if (strcmp((const char *)buf + offset + 19u, name) == 0)
			return 1;
		offset += reclen;
	}
	return 0;
}

static void test_hostfs_file_lifetime_and_io(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 3);
	assert_int_equal(lxp_fd_kind(&proc, (int)fd), LXP_FD_HOSTFS);
	assert_string_equal(g_open_path, "/hello.txt");
	assert_true((g_open_flags & LXP_FS_O_READ) != 0);

	char out[8] = {0};
	assert_int_equal(call(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 0), 0);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 5, 0, 0, 0), 5);
	assert_memory_equal(out, "hello", 5);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 0, LXP_SEEK_END, 0, 0, 0), 5);

	long alias = lxp_syscall(&proc, LXP_NR_dup, fd, 0, 0, 0, 0, 0);
	assert_true(alias >= 0);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
	assert_int_equal(g_close_count, 0);
	assert_int_equal(call(&proc, LXP_NR_close, alias, 0, 0), 0);
	assert_int_equal(g_close_count, 1);
}

static void test_hostfs_write_stat_and_chdir(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long fd = lxp_syscall(&proc, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t)"/data/hello.txt", LXP_O_RDWR | LXP_O_APPEND, 0, 0,
			      0);
	assert_true(fd >= 0);
	assert_true((g_open_flags & (LXP_FS_O_READ | LXP_FS_O_WRITE | LXP_FS_O_APPEND)) ==
		    (LXP_FS_O_READ | LXP_FS_O_WRITE | LXP_FS_O_APPEND));
	assert_int_equal(lxp_syscall(&proc, LXP_NR_write, fd, (long)(uintptr_t)"!", 1, 0, 0, 0), 1);
	/* The provider fixed O_APPEND at open, so F_SETFL cannot clear it. */
	assert_int_equal(lxp_syscall(&proc, LXP_NR_fcntl64, fd, LXP_F_SETFL, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_RDWR | LXP_O_APPEND);

	uint8_t statbuf[104] = {0};
	assert_int_equal(
		lxp_syscall(&proc, LXP_NR_fstat64, fd, (long)(uintptr_t)statbuf, 0, 0, 0, 0), 0);
	uint32_t mode;
	int64_t size;
	memcpy(&mode, statbuf + 16, sizeof(mode));
	memcpy(&size, statbuf + 48, sizeof(size));
	assert_int_equal(mode & LXP_S_IFMT, LXP_S_IFREG);
	assert_int_equal(size, 6);
	/* A hostfs write may park, and its retry covers one buffer: writev stops
	 * after the first segment rather than submitting the next one. */
	lxp_iovec iov[2] = {{.iov_base = (void *)"ab", .iov_len = 2},
			    {.iov_base = (void *)"cd", .iov_len = 2}};
	assert_int_equal(lxp_syscall(&proc, LXP_NR_writev, fd, (long)(uintptr_t)iov, 2, 0, 0, 0),
			 2);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);

	assert_int_equal(call(&proc, LXP_NR_chdir, (long)(uintptr_t)"/data/sub", 0, 0), 0);
	assert_string_equal(proc.fs_context->cwd, "/data/sub");
	assert_int_equal(call(&proc, LXP_NR_access, (long)(uintptr_t)"/data/hello.txt", 0, 0), 0);
}

/* Unlike rootfs and tmpfs files, a hostfs file keeps the byte quantum: the
 * provider never sees a larger read or write. */
static void test_hostfs_io_stays_clamped(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	static uint8_t buf[LXP_SYSCALL_QUANTUM_BYTES + 1u];
	long fd = lxp_syscall(&proc, LXP_NR_openat, LXP_AT_FDCWD,
			      (long)(uintptr_t) "/data/hello.txt", LXP_O_RDWR, 0, 0, 0);
	assert_true(fd >= 0);
	assert_int_equal(call(&proc, LXP_NR_read, fd, (long)(uintptr_t)buf, sizeof(buf)), 5);
	assert_int_equal(g_provider_count, LXP_SYSCALL_QUANTUM_BYTES);
	(void)call(&proc, LXP_NR_write, fd, (long)(uintptr_t)buf, sizeof(buf));
	assert_int_equal(g_provider_count, LXP_SYSCALL_QUANTUM_BYTES);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

/* fstat64 and statx(AT_EMPTY_PATH) on one hostfs descriptor. */
static void test_hostfs_stat_fd_both(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 0);
	uint8_t buf[256] = {0};
	assert_int_equal(call(&proc, LXP_NR_fstat64, fd, (long)(uintptr_t)buf, 0), 0);
	lxp_stat_view_t k = lxp_view_kstat64(buf);
	memset(buf, 0, sizeof(buf));
	assert_int_equal(lxp_syscall(&proc, LXP_NR_statx, fd, (long)(uintptr_t)"", LXP_AT_EMPTY_PATH,
				     0, (long)(uintptr_t)buf, 0),
			 0);
	lxp_stat_view_t x = lxp_view_statx(buf);

	assert_int_equal(k.mode, LXP_S_IFREG | 0666u);
	assert_int_equal(k.dev, (uint64_t)LXP_HOSTFS_DEV_MAJOR << 8);
	assert_int_equal(k.mtime, 123);
	assert_int_equal(x.mode, k.mode);
	assert_int_equal(x.ino, k.ino);
	assert_int_equal(x.size, k.size);
	assert_int_equal(x.dev, k.dev);
	assert_int_equal(x.mtime, k.mtime);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static void test_hostfs_inode_is_stable_across_open_slots(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long first = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
			  LXP_O_RDONLY);
	long second = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
			   LXP_O_RDONLY);
	assert_true(first >= 0);
	assert_true(second >= 0);

	uint8_t path_stat[104] = {0};
	uint8_t first_stat[104] = {0};
	uint8_t second_stat[104] = {0};
	assert_int_equal(call(&proc, LXP_NR_stat64, (long)(uintptr_t)"/data/hello.txt",
			      (long)(uintptr_t)path_stat, 0),
			 0);
	assert_int_equal(call(&proc, LXP_NR_fstat64, first, (long)(uintptr_t)first_stat, 0), 0);
	assert_int_equal(call(&proc, LXP_NR_fstat64, second, (long)(uintptr_t)second_stat, 0), 0);

	uint64_t path_inode;
	uint64_t first_inode;
	uint64_t second_inode;
	uint64_t path_device;
	uint64_t first_device;
	memcpy(&path_inode, path_stat + 96, sizeof(path_inode));
	memcpy(&first_inode, first_stat + 96, sizeof(first_inode));
	memcpy(&second_inode, second_stat + 96, sizeof(second_inode));
	memcpy(&path_device, path_stat, sizeof(path_device));
	memcpy(&first_device, first_stat, sizeof(first_device));
	assert_true(path_inode != 0);
	assert_int_equal(first_inode, path_inode);
	assert_int_equal(second_inode, path_inode);
	assert_int_equal(path_device, (179u << 8));
	assert_int_equal(first_device, path_device);

	assert_int_equal(call(&proc, LXP_NR_close, first, 0, 0), 0);
	assert_int_equal(call(&proc, LXP_NR_close, second, 0, 0), 0);
}

static void test_hostfs_volume_stats_and_syncfs(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	struct statfs_probe {
		uint32_t type;
		uint32_t block_size;
		uint64_t blocks;
		uint64_t blocks_free;
		uint64_t blocks_available;
		uint64_t files;
		uint64_t files_free;
		uint32_t fsid[2];
		uint32_t name_max;
		uint32_t fragment_size;
		uint32_t flags;
		uint32_t spare[4];
	} stat;

	memset(&stat, 0, sizeof(stat));
	assert_int_equal(call(&proc, LXP_NR_statfs64, (long)(uintptr_t)"/data", sizeof(stat),
			      (long)(uintptr_t)&stat),
			 0);
	assert_int_equal(stat.type, 0x4d44u);
	assert_int_equal(stat.block_size, 512u);
	assert_int_equal(stat.fragment_size, 32768u);
	assert_int_equal(stat.blocks, 1000u);
	assert_int_equal(stat.blocks_free, 375u);
	assert_int_equal(stat.blocks_available, 360u);
	assert_int_equal(stat.files, 200u);
	assert_int_equal(stat.files_free, 123u);
	assert_int_equal(stat.name_max, 255u);
	assert_int_equal(stat.flags, 0x0eu);

	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDWR);
	assert_true(fd >= 0);
	memset(&stat, 0, sizeof(stat));
	assert_int_equal(call(&proc, LXP_NR_fstatfs64, fd, sizeof(stat), (long)(uintptr_t)&stat),
			 0);
	assert_int_equal(stat.blocks_available, 360u);
	assert_int_equal(call(&proc, LXP_NR_fstatfs64, 99, sizeof(stat), (long)(uintptr_t)&stat),
			 -LXP_EBADF);
	assert_int_equal(call(&proc, LXP_NR_syncfs, fd, 0, 0), 0);
	assert_int_equal(g_sync_count, 1u);
	assert_int_equal(call(&proc, LXP_NR_syncfs, 99, 0, 0), -LXP_EBADF);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static void test_hostfs_directory_paging_and_mount_boundary(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long dfd = lxp_syscall(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data",
			       LXP_O_RDONLY | LXP_O_DIRECTORY, 0, 0, 0);
	assert_true(dfd >= 0);
	uint8_t first[32] = {0}, second[32] = {0};
	long n1 = lxp_syscall(&proc, LXP_NR_getdents64, dfd, (long)(uintptr_t)first, sizeof(first),
			      0, 0, 0);
	long n2 = lxp_syscall(&proc, LXP_NR_getdents64, dfd, (long)(uintptr_t)second,
			      sizeof(second), 0, 0, 0);
	assert_true(n1 > 0);
	assert_true(n2 > 0);
	assert_true(contains_dirent64(first, (size_t)n1, "hello.txt"));
	assert_true(contains_dirent64(second, (size_t)n2, "sub"));
	/* Each listed inode is the one stat reports for that path. */
	uint8_t st[104] = {0};
	assert_int_equal(call(&proc, LXP_NR_stat64, (long)(uintptr_t)"/data/hello.txt",
			      (long)(uintptr_t)st, 0),
			 0);
	assert_int_equal(lxp_view_dirent64_ino(first, n1, "hello.txt"), lxp_view_kstat64(st).ino);
	assert_int_equal(call(&proc, LXP_NR_stat64, (long)(uintptr_t)"/data/sub", (long)(uintptr_t)st,
			      0),
			 0);
	assert_int_equal(lxp_view_dirent64_ino(second, n2, "sub"), lxp_view_kstat64(st).ino);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_getdents64, dfd, (long)(uintptr_t)second,
				     sizeof(second), 0, 0, 0),
			 0);
	assert_int_equal(call(&proc, LXP_NR_close, dfd, 0, 0), 0);

	/* /database is not under the mount and must not reach the provider. */
	g_open_path[0] = '\0';
	long local = lxp_syscall(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/database",
				 LXP_O_CREAT | LXP_O_RDWR, 0, 0, 0);
	assert_true(local >= 0);
	assert_int_equal(lxp_fd_kind(&proc, (int)local), LXP_FD_TMPFS);
	assert_string_equal(g_open_path, "");
	assert_int_equal(call(&proc, LXP_NR_close, local, 0, 0), 0);
}

static void test_hostfs_positioned_io_truncate_and_sync(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDWR);
	assert_true(fd >= 0);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 2, LXP_SEEK_SET, 0, 0, 0), 2);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_pwrite64, fd, (long)(uintptr_t)"A", 1, 0, 1, 0),
			 1);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 2);

	char out[6] = {0};
	assert_int_equal(lxp_syscall(&proc, LXP_NR_pread64, fd, (long)(uintptr_t)out, 5, 0, 0, 0),
			 5);
	assert_memory_equal(out, "hAllo", 5);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 2);

	/* Positioned writes must grow a zero-filled hole even when an embedded
	 * provider rejects seeking beyond EOF. Simulate that provider policy. */
	assert_int_equal(fake_file_truncate((lxp_fs_file_t)&g_file, 3), LXP_OK);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_pwrite64, fd, (long)(uintptr_t)"Z", 1, 0, 6, 0),
			 1);
	assert_int_equal(g_content_len, 7);
	assert_memory_equal(g_content, "hAl\0\0\0Z", 7);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 2);
	/* A provider whose seek primitive extends writable files must never see
	 * the beyond-EOF pread probe. */
	g_seek_extends_file = 1;
	assert_int_equal(lxp_syscall(&proc, LXP_NR_pread64, fd, (long)(uintptr_t)out, 1, 0, 20, 0),
			 0);
	assert_int_equal(g_content_len, 7);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_lseek, fd, 0, LXP_SEEK_CUR, 0, 0, 0), 2);

	/* ARM ftruncate64 aligns the 64-bit length to a2/a3. */
	assert_int_equal(lxp_syscall(&proc, LXP_NR_ftruncate64, fd, 0, 3, 0, 0, 0), 0);
	assert_int_equal(g_content_len, 3);
	assert_int_equal(call(&proc, LXP_NR_fsync, fd, 0, 0), 0);
	assert_int_equal(call(&proc, LXP_NR_fdatasync, fd, 0, 0), 0);
	assert_int_equal(g_sync_count, 2);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static void test_hostfs_mutations_and_cross_mount_errors(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	assert_int_equal(call(&proc, LXP_NR_mkdir, (long)(uintptr_t)"/data/new", 0755, 0), 0);
	assert_string_equal(g_mutation, "mkdir");
	assert_string_equal(g_mutation_path, "/new");
	assert_int_equal(call(&proc, LXP_NR_rmdir, (long)(uintptr_t)"/data/new", 0, 0), 0);
	assert_string_equal(g_mutation, "rmdir");
	assert_int_equal(call(&proc, LXP_NR_unlink, (long)(uintptr_t)"/data/old", 0, 0), 0);
	assert_string_equal(g_mutation, "unlink");
	assert_string_equal(g_mutation_path, "/old");

	assert_int_equal(lxp_syscall(&proc, LXP_NR_rename, (long)(uintptr_t)"/data/old",
				     (long)(uintptr_t)"/data/new", 0, 0, 0, 0),
			 0);
	assert_string_equal(g_mutation, "rename");
	assert_string_equal(g_mutation_path, "/old");
	assert_string_equal(g_rename_new_path, "/new");
	assert_int_equal(lxp_syscall(&proc, LXP_NR_rename, (long)(uintptr_t)"/data/old",
				     (long)(uintptr_t)"/tmp/new", 0, 0, 0, 0),
			 -LXP_EXDEV);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_renameat2, LXP_AT_FDCWD,
				     (long)(uintptr_t)"/data/old", LXP_AT_FDCWD,
				     (long)(uintptr_t)"/data/new", 1, 0),
			 -LXP_EINVAL);

	assert_int_equal(lxp_syscall(&proc, LXP_NR_link, (long)(uintptr_t)"/data/old",
				     (long)(uintptr_t)"/tmp/new", 0, 0, 0, 0),
			 -LXP_EXDEV);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_link, (long)(uintptr_t)"/data/old",
				     (long)(uintptr_t)"/data/new", 0, 0, 0, 0),
			 -LXP_EOPNOTSUPP);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_symlink, (long)(uintptr_t)"target",
				     (long)(uintptr_t)"/data/link", 0, 0, 0, 0),
			 -LXP_EOPNOTSUPP);
	/* The mount root is an existing directory: mkdir must report EEXIST so
	 * mkdir -p can safely walk through it. Destructive mutations stay busy. */
	assert_int_equal(call(&proc, LXP_NR_mkdir, (long)(uintptr_t)"/data", 0755, 0), -LXP_EEXIST);
}

static void test_hostfs_access_modes(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);

	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_WRONLY);
	assert_true(fd >= 0);
	char byte = 0;
	assert_int_equal(call(&proc, LXP_NR_read, fd, (long)(uintptr_t)&byte, 1), -LXP_EBADF);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_fcntl64, fd, LXP_F_GETFL, 0, 0, 0, 0),
			 LXP_O_WRONLY);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);

	fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		  LXP_O_RDONLY);
	assert_true(fd >= 0);
	assert_int_equal(call(&proc, LXP_NR_write, fd, (long)(uintptr_t)"x", 1), -LXP_EBADF);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static void test_hostfs_metrics_proc(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	char out[1024];
	setup(&proc, &arena);

	long len = lxp_proc_gen("/proc/lxp_fs", &proc, out, sizeof(out) - 1u);
	assert_true(len > 0);
	out[len] = '\0';
	assert_non_null(strstr(out, "provider_available 1\n"));
	assert_non_null(strstr(out, "requests_submitted 17\n"));
	assert_non_null(strstr(out, "requests_completed 16\n"));
	assert_non_null(strstr(out, "requests_failed 2\n"));
	assert_non_null(strstr(out, "pending 1\n"));
	assert_non_null(strstr(out, "bytes_read 4096\n"));
	assert_non_null(strstr(out, "service_us_max 210\n"));
	assert_non_null(strstr(out, "budget_overruns 3\n"));
	assert_non_null(strstr(out, "media_available 1\n"));
	assert_non_null(strstr(out, "media_read_commands 22\n"));
	assert_non_null(strstr(out, "media_write_commands 11\n"));
	assert_non_null(strstr(out, "media_multiblock_commands 4\n"));
	assert_non_null(strstr(out, "media_completion_wait_us_max 90\n"));
	assert_non_null(strstr(out, "media_ready_wait_us_max 80\n"));
	assert_non_null(strstr(out, "media_errors 2\n"));
	assert_non_null(strstr(out, "media_recoveries 1\n"));
}

static void test_hostfs_async_wait_is_generation_owned(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	proc.pid = 42;
	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 0);

	g_async_once = 1;
	char out[6] = {0};
	long rc = call(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 5);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(proc.wait.kind, LXP_WAIT_HOSTFS);
	assert_true(proc.wait.data.hostfs.owner != 0);
	assert_int_equal(proc.wait.data.hostfs.owner, g_request_owner);

	g_async_ready = 1;
	rc = call(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 5);
	assert_int_equal(rc, 5);
	assert_memory_equal(out, "hello", 5);
	assert_int_equal(lxp_wait_complete(&proc, LXP_WAIT_HOSTFS), LXP_OK);

	g_async_once = 1;
	g_async_ready = 0;
	rc = call(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 1);
	assert_int_equal(rc, -LXP_EAGAIN);
	uint64_t owner = proc.wait.data.hostfs.owner;
	lxp_hostfs_cancel(&proc);
	assert_int_equal(g_cancelled_owner, owner);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

/* A fast syscall that runs while the coordinator is inside the provider must not
 * replace the blocked call's snapshot, or the read would get no wait to resume. */
static void test_hostfs_fast_call_keeps_blocked_snapshot(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_proc_t other = {.pid = 43};
	lxp_arena_t arena;
	setup(&proc, &arena);
	proc.pid = 42;
	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 0);

	g_async_once = 1;
	g_fast_call_proc = &other;
	char out[6] = {0};
	long rc = call(&proc, LXP_NR_read, fd, (long)(uintptr_t)out, 5);
	lxp_wait_t wait = proc.wait;
	lxp_hostfs_cancel(&proc);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(wait.data.hostfs.nr, LXP_NR_read);
	assert_int_equal(wait.data.hostfs.args[0], fd);
}

enum { MM_PROT_R = 0x1, MM_PROT_RW = 0x3, MM_PRIVATE = 0x2 };

/* Re-run a parked call as the coordinator does, then end its wait the same way. */
static long rerun_parked(lxp_proc_t *proc, long rc, int max_parks)
{
	while (rc == -LXP_EAGAIN && proc->wait.kind == LXP_WAIT_HOSTFS) {
		assert_true(max_parks-- > 0);
		const intptr_t *a = proc->wait.data.hostfs.args;
		rc = lxp_syscall(proc, (long)proc->wait.data.hostfs.nr, (long)a[0], (long)a[1],
				 (long)a[2], (long)a[3], (long)a[4], (long)a[5]);
	}
	lxp_hostfs_cancel(proc);
	(void)lxp_wait_complete(proc, LXP_WAIT_HOSTFS);
	return rc;
}

static void fill_fds(lxp_proc_t *proc)
{
	for (int fd = 3; fd < LXP_MAX_FDS; fd++)
		assert_int_equal(call(proc, LXP_NR_dup, 1, 0, 0), fd);
	assert_int_equal(call(proc, LXP_NR_dup, 1, 0, 0), -LXP_EMFILE);
}

static void test_hostfs_open_full_table(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	fill_fds(&p);
	long path = (long)(uintptr_t) "/data/hello.txt";
	long create = LXP_O_WRONLY | LXP_O_CREAT;
	long trunc = LXP_O_WRONLY | LXP_O_TRUNC;
	assert_int_equal(call(&p, LXP_NR_open, path, create, 0644), -LXP_EMFILE);
	assert_int_equal(call(&p, LXP_NR_openat, LXP_AT_FDCWD, path, trunc), -LXP_EMFILE);
	assert_int_equal(g_open_calls, 0);
	assert_int_equal(g_close_count, 0);

	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(call(&p, LXP_NR_open, path, create, 0644), 0);
	assert_int_equal(g_open_flags, LXP_FS_O_WRITE | LXP_FS_O_CREATE);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(call(&p, LXP_NR_openat, LXP_AT_FDCWD, path, trunc), 0);
	assert_int_equal(g_open_flags, LXP_FS_O_WRITE | LXP_FS_O_TRUNC);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(g_close_count, 2);
	lxp_proc_resources_put(&p);
}

static void test_hostfs_parked_open(void **state)
{
	(void)state;
	lxp_proc_t p, peer;
	lxp_arena_t arena;
	setup(&p, &arena);
	p.pid = 42;
	fill_fds(&p);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	peer = p;
	peer.pid = 43;
	assert_int_equal(lxp_proc_resources_fork(&peer, &p, LXP_CLONE_FILES), 0);

	long path = (long)(uintptr_t) "/data/hello.txt";
	g_open_parks = 2;
	long rc = call(&p, LXP_NR_openat, LXP_AT_FDCWD, path, LXP_O_WRONLY | LXP_O_TRUNC);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(call(&peer, LXP_NR_dup, 1, 0, 0), -LXP_EMFILE);
	assert_int_equal(call(&peer, LXP_NR_close, 0, 0, 0), -LXP_EBADF);
	assert_int_equal(call(&peer, LXP_NR_dup2, 1, 0, 0), -LXP_EBUSY);
	assert_int_equal(lxp_hostfs_sync_all(), 0);
	assert_int_equal(g_sync_count, 0);
	assert_int_equal(lxp_proc_files_unshare(&peer), 0);
	assert_int_equal(call(&peer, LXP_NR_dup, 1, 0, 0), 0);
	assert_int_equal(rerun_parked(&p, rc, 2), 0);
	assert_int_equal(g_open_calls, 3);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(g_close_count, 1);
	lxp_proc_resources_put(&peer);
	lxp_proc_resources_put(&p);
}

static void test_parked_open_loses_privilege(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	fill_fds(&p);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	long path = (long)(uintptr_t) "/data/hello.txt";
	g_open_parks = 1;
	long rc = call(&p, LXP_NR_open, path, 0, 0);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_HOSTFS);
	uint64_t owner = g_request_owner;
	assert_true(owner != 0);
	p.group->uid.effective = 1;
	rc = rerun_parked(&p, rc, 1);
	if (rc >= 0)
		call(&p, LXP_NR_close, rc, 0, 0);
	assert_int_equal(rc, -LXP_EACCES);
	assert_int_equal(g_open_calls, 1);
	assert_int_equal(g_cancelled_owner, owner);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	p.group->uid.effective = 0;
	assert_int_equal(call(&p, LXP_NR_open, path, 0, 0), 0);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	lxp_proc_resources_put(&p);
}

static void test_hostfs_open_cleanup(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	fill_fds(&p);
	assert_int_equal(call(&p, LXP_NR_close, 0, 0, 0), 0);
	long missing = (long)(uintptr_t) "/data/missing";
	for (int i = 0; i <= LXP_NHOSTFS_OPEN; i++) {
		g_open_parks = 1;
		assert_int_equal(call(&p, LXP_NR_open, missing, 0, 0), -LXP_EAGAIN);
		assert_int_equal(call(&p, LXP_NR_dup, 1, 0, 0), -LXP_EMFILE);
		lxp_hostfs_cancel(&p);
		(void)lxp_wait_complete(&p, LXP_WAIT_HOSTFS);
		assert_int_equal(call(&p, LXP_NR_open, missing, 0, 0), -LXP_ENOENT);
	}
	assert_int_equal(call(&p, LXP_NR_dup, 1, 0, 0), 0);
	assert_int_equal(g_close_count, 0);
	lxp_proc_resources_put(&p);
}

enum { MOUNT_RDONLY = 0x1, MOUNT_REMOUNT = 0x20 };

static void test_hostfs_unmount_with_reserved_open(void **state)
{
	(void)state;
	lxp_proc_t a, b;
	lxp_arena_t arena;
	setup(&a, &arena);
	a.pid = 42;
	b = a;
	b.pid = 43;
	assert_int_equal(lxp_proc_resources_fork(&b, &a, 0), 0);
	fill_fds(&b);
	assert_int_equal(call(&b, LXP_NR_close, 0, 0, 0), 0);

	/* Initial unmount and read-only remount reject a reserved open without entering
	 * the unmount provider. */
	g_open_parks = 1;
	long b_rc = call(&b, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
			 LXP_O_RDWR);
	assert_int_equal(b_rc, -LXP_EAGAIN);
	assert_int_equal(b.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(call(&a, LXP_NR_umount2, (long)(uintptr_t) "/data", 0, 0), -LXP_EBUSY);
	assert_int_equal(g_unmount_calls, 0);
	assert_int_equal(lxp_syscall(&a, LXP_NR_mount, 0, (long)(uintptr_t) "/data",
				     (long)(uintptr_t) "vfat", MOUNT_REMOUNT | MOUNT_RDONLY, 0, 0),
			 -LXP_EBUSY);
	assert_int_equal(lxp_hostfs_is_read_only(), 0);
	lxp_hostfs_cancel(&b);
	(void)lxp_wait_complete(&b, LXP_WAIT_HOSTFS);
	assert_int_equal(g_close_count, 0);

	/* A later open reservation must not turn a parked unmount replay into EBUSY. */
	assert_int_equal(lxp_syscall(&a, LXP_NR_mount, (long)(uintptr_t) "/dev/mmcblk0",
				     (long)(uintptr_t) "/mnt", (long)(uintptr_t) "vfat",
				     MOUNT_RDONLY, 0, 0),
			 0);
	assert_string_equal(lxp_hostfs_mount_path(), "/mnt");
	assert_int_equal(lxp_hostfs_is_read_only(), 1);

	g_unmount_parks = 1;
	long a_rc = call(&a, LXP_NR_umount2, (long)(uintptr_t) "/mnt", 0, 0);
	assert_int_equal(a_rc, -LXP_EAGAIN);
	assert_int_equal(a.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(g_unmount_calls, 1);

	g_open_parks = 1;
	b_rc = call(&b, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/mnt/hello.txt",
		    LXP_O_RDONLY);
	assert_int_equal(b_rc, -LXP_EAGAIN);
	assert_int_equal(b.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(call(&b, LXP_NR_dup, 1, 0, 0), -LXP_EMFILE);

	assert_int_equal(rerun_parked(&a, a_rc, 1), 0);
	assert_int_equal(g_unmount_calls, 2);
	assert_string_equal(lxp_hostfs_mount_path(), "/data");
	assert_string_equal(lxp_hostfs_mount_source(), "/dev/mmcblk0");
	assert_int_equal(lxp_hostfs_is_read_only(), 0);

	/* The blocked open replays cleanly, releases fd 0 and its slot without closing
	 * a provider handle, and subsequent open/unmount work. */
	assert_int_equal(rerun_parked(&b, b_rc, 1), -LXP_ENOENT);
	assert_int_equal(g_close_count, 0);
	assert_int_equal(call(&b, LXP_NR_dup, 1, 0, 0), 0);
	assert_int_equal(call(&b, LXP_NR_close, 0, 0, 0), 0);
	long reopened = call(&b, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
			     LXP_O_RDONLY);
	assert_int_equal(reopened, 0);
	assert_int_equal(call(&b, LXP_NR_close, reopened, 0, 0), 0);
	assert_int_equal(g_close_count, 1);
	assert_int_equal(call(&a, LXP_NR_umount2, (long)(uintptr_t) "/data", 0, 0), 0);

	/* If the replay reroutes to an existing rootfs directory (the unmounted mountpoint
	 * itself), release the hostfs reservation first so the fallback open gets fd 0. */
	assert_int_equal(lxp_syscall(&a, LXP_NR_mount, (long)(uintptr_t) "/dev/mmcblk0",
				     (long)(uintptr_t) "/mnt", (long)(uintptr_t) "vfat",
				     MOUNT_RDONLY, 0, 0),
			 0);
	g_unmount_calls = 0;
	g_unmount_parks = 1;
	a_rc = call(&a, LXP_NR_umount2, (long)(uintptr_t) "/mnt", 0, 0);
	assert_int_equal(a_rc, -LXP_EAGAIN);
	assert_int_equal(a.wait.kind, LXP_WAIT_HOSTFS);
	g_open_parks = 1;
	b_rc = call(&b, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/mnt",
		    LXP_O_RDONLY | LXP_O_DIRECTORY);
	assert_int_equal(b_rc, -LXP_EAGAIN);
	assert_int_equal(b.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(call(&b, LXP_NR_dup, 1, 0, 0), -LXP_EMFILE);
	unsigned open_calls_before = g_open_calls;
	unsigned close_count_before = g_close_count;
	assert_int_equal(rerun_parked(&a, a_rc, 1), 0);
	assert_string_equal(lxp_hostfs_mount_path(), "/data");
	assert_string_equal(lxp_hostfs_mount_source(), "/dev/mmcblk0");
	assert_int_equal(lxp_hostfs_is_read_only(), 0);
	assert_int_equal(rerun_parked(&b, b_rc, 1), 0);
	assert_int_equal(lxp_fd_kind(&b, 0), LXP_FD_FILE);
	uint8_t st[104] = {0};
	assert_int_equal(call(&b, LXP_NR_fstat64, 0, (long)(uintptr_t)st, 0), 0);
	assert_int_equal(lxp_view_kstat64(st).mode & LXP_S_IFMT, LXP_S_IFDIR);
	assert_int_equal(g_open_calls, open_calls_before);
	assert_int_equal(g_close_count, close_count_before);
	assert_int_equal(call(&b, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(g_close_count, close_count_before);
	assert_int_equal(call(&b, LXP_NR_dup, 1, 0, 0), 0);
	assert_int_equal(call(&b, LXP_NR_close, 0, 0, 0), 0);
	assert_int_equal(call(&a, LXP_NR_umount2, (long)(uintptr_t) "/data", 0, 0), 0);

	/* A live open handle still causes a parked unmount retry to return EBUSY. */
	assert_int_equal(lxp_syscall(&a, LXP_NR_mount, (long)(uintptr_t) "/dev/mmcblk0",
				     (long)(uintptr_t) "/mnt", (long)(uintptr_t) "vfat",
				     MOUNT_RDONLY, 0, 0),
			 0);
	g_unmount_calls = 0;
	g_unmount_parks = 1;
	a_rc = call(&a, LXP_NR_umount2, (long)(uintptr_t) "/mnt", 0, 0);
	assert_int_equal(a_rc, -LXP_EAGAIN);
	assert_int_equal(a.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(g_unmount_calls, 1);
	long live = call(&b, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/mnt/hello.txt",
			 LXP_O_RDONLY);
	assert_int_equal(live, 0);
	assert_int_equal(rerun_parked(&a, a_rc, 1), -LXP_EBUSY);
	assert_int_equal(g_unmount_calls, 1);
	assert_string_equal(lxp_hostfs_mount_path(), "/mnt");
	assert_int_equal(lxp_hostfs_is_read_only(), 1);
	assert_int_equal(call(&b, LXP_NR_close, live, 0, 0), 0);
	assert_int_equal(g_close_count, 2);
	assert_int_equal(call(&a, LXP_NR_umount2, (long)(uintptr_t) "/mnt", 0, 0), 0);
	assert_string_equal(lxp_hostfs_mount_path(), "/data");
	assert_int_equal(lxp_hostfs_is_read_only(), 0);
	lxp_proc_resources_put(&b);
	lxp_proc_resources_put(&a);
}

static long mmap_data(lxp_proc_t *proc, size_t len, long prot, long flags, long fd)
{
	return lxp_syscall(proc, LXP_NR_mmap2, 0, (long)len, prot, flags, fd, 0);
}

/* A private map of a /data file holds the whole file however many 4 KiB provider
 * chunks and parks it takes, with a zero tail and no arena block left behind. */
static void test_hostfs_mmap_fills_across_parks(void **state)
{
	(void)state;
	static const size_t sizes[] = {10 * 1024, 64 * 1024};
	for (size_t t = 0; t < 2; t++) {
		lxp_proc_t proc;
		lxp_arena_t arena;
		setup(&proc, &arena);
		proc.pid = 42;
		size_t size = sizes[t], len = size + 4096;
		for (size_t i = 0; i < size; i++)
			g_content[i] = (char)(i * 7 + i / 4096 + 1);
		g_content_len = size;
		long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD,
			       (long)(uintptr_t) "/data/hello.txt", LXP_O_RDONLY);
		assert_true(fd >= 0);
		size_t used = lxp_arena_used(&arena);
		g_chunk_cap = 4096;
		g_async_ready = g_async_each = g_async_once = 1;

		long m = mmap_data(&proc, len, MM_PROT_R, MM_PRIVATE, fd);
		assert_int_equal(m, -LXP_EAGAIN);
		m = rerun_parked(&proc, m, 40);
		assert_true(m > 0);
		assert_memory_equal((const void *)(uintptr_t)m, g_content, size);
		for (size_t i = size; i < len; i++)
			assert_int_equal(((const uint8_t *)(uintptr_t)m)[i], 0);
		assert_int_equal(lxp_syscall(&proc, LXP_NR_munmap, m, (long)len, 0, 0, 0, 0), 0);
		assert_int_equal(lxp_arena_used(&arena), used);
		assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
	}
}

static void test_hostfs_inherited_descriptors(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	long fd = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
		       LXP_O_RDWR | LXP_O_CLOEXEC);
	assert_true(fd >= 3);
	long alias = call(&p, LXP_NR_dup, fd, 0, 0);
	assert_true(alias >= 3);
	long dir = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data", LXP_O_RDONLY);
	assert_true(dir >= 3);
	uint8_t buf[128] = {0};
	long arg = (long)(uintptr_t)buf;
	lxp_thread_group_t *group = p.group;
	p.group = NULL;
	assert_null(lxp_fd_description(&p, fd));
	assert_true(lxp_fd_backing(&p, fd) >= 0);
	p.group = group;
	p.group->uid.effective = 1000;
	assert_int_equal(lxp_fd_kind(&p, fd), LXP_FD_FREE);
	assert_int_equal(call(&p, LXP_NR_read, alias, arg, 1), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_write, fd, arg, 1), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_dup, fd, 0, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_dup2, fd, fd, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_fcntl64, fd, LXP_F_GETFD, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_flock, fd, LXP_LOCK_EX, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_fstat64, fd, arg, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_syncfs, fd, 0, 0), -LXP_EBADF);
	assert_int_equal(call(&p, LXP_NR_getdents64, dir, arg, sizeof(buf)), -LXP_EBADF);
	assert_int_equal(mmap_data(&p, 4096, MM_PROT_R, MM_PRIVATE, fd), -LXP_EBADF);
	struct lxp_pollfd pf = {.fd = fd, .events = LXP_POLLIN};
	assert_int_equal(call(&p, LXP_NR_poll, (long)(uintptr_t)&pf, 1, 0), 1);
	assert_int_equal(pf.revents, LXP_POLLNVAL);
	assert_int_equal(g_sync_count, 0);
	assert_int_equal(call(&p, LXP_NR_close, dir, 0, 0), 0);
	lxp_fd_close_on_exec(&p);
	assert_int_equal(call(&p, LXP_NR_close, fd, 0, 0), -LXP_EBADF);
	p.group->uid.effective = 0;
	assert_int_equal(call(&p, LXP_NR_read, alias, arg, 5), 5);
	assert_memory_equal(buf, "hello", 5);
	p.group->uid.effective = 1000;
	assert_int_equal(call(&p, LXP_NR_dup2, 1, alias, 0), alias);
	assert_int_equal(g_close_count, 2);
	assert_int_equal(call(&p, LXP_NR_close, alias, 0, 0), 0);
}

static void test_hostfs_mmap_privilege_drop(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	p.pid = 42;
	long local = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/tmp/local",
			  LXP_O_RDWR | LXP_O_CREAT);
	assert_true(local >= 3);
	long fd = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 3);
	size_t used = lxp_arena_used(&arena);
	g_chunk_cap = 2;
	g_async_ready = g_async_each = 1;
	for (int replace = 0; replace <= 1; replace++) {
		g_cancelled_owner = 0;
		g_async_once = 1;
		assert_int_equal(mmap_data(&p, 4096, MM_PROT_R, MM_PRIVATE, fd), -LXP_EAGAIN);
		long m = mmap_data(&p, 4096, MM_PROT_R, MM_PRIVATE, fd);
		assert_int_equal(m, -LXP_EAGAIN);
		assert_true(p.wait.data.hostfs.done > 0);
		uint64_t owner = p.wait.data.hostfs.owner;
		p.group->uid.effective = 1000;
		if (replace)
			assert_int_equal(call(&p, LXP_NR_dup2, local, fd, 0), fd);
		assert_int_equal(rerun_parked(&p, m, 4), -LXP_EBADF);
		assert_int_equal(g_cancelled_owner, owner);
		assert_int_equal(lxp_arena_used(&arena), used);
		p.group->uid.effective = 0;
	}
	assert_int_equal(call(&p, LXP_NR_close, fd, 0, 0), 0);
	assert_int_equal(call(&p, LXP_NR_close, local, 0, 0), 0);
}

/* A fill interrupted while parked (fatal signal or exit) frees its block; the
 * restarted call starts over and maps the whole file. */
static void test_hostfs_mmap_interrupted_fill(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	proc.pid = 42;
	for (size_t i = 0; i < 10 * 1024; i++)
		g_content[i] = (char)(i * 3 + 5);
	g_content_len = 10 * 1024;
	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
		       LXP_O_RDONLY);
	assert_true(fd >= 0);
	size_t used = lxp_arena_used(&arena);
	g_chunk_cap = 4096;
	g_async_ready = g_async_each = g_async_once = 1;

	long m = mmap_data(&proc, 12 * 1024, MM_PROT_R, MM_PRIVATE, fd);
	for (int i = 0; i < 2; i++) { /* each re-run moves a chunk and parks on the next */
		assert_int_equal(m, -LXP_EAGAIN);
		const intptr_t *a = proc.wait.data.hostfs.args;
		m = lxp_syscall(&proc, LXP_NR_mmap2, (long)a[0], (long)a[1], (long)a[2], (long)a[3],
				(long)a[4], (long)a[5]);
	}
	assert_int_equal(m, -LXP_EAGAIN);
	assert_true(proc.wait.data.hostfs.done > 0);
	lxp_hostfs_cancel(&proc); /* as an interrupt or exit does */
	assert_int_equal(lxp_wait_interrupt(&proc, LXP_WAIT_HOSTFS), 0);
	assert_int_equal(lxp_arena_used(&arena), used);

	m = rerun_parked(&proc, mmap_data(&proc, 12 * 1024, MM_PROT_R, MM_PRIVATE, fd), 40);
	assert_true(m > 0);
	assert_memory_equal((const void *)(uintptr_t)m, g_content, 10 * 1024);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_munmap, m, 12 * 1024, 0, 0, 0, 0), 0);
	assert_int_equal(lxp_arena_used(&arena), used);

	/* A page offset past 4 GiB is a 64-bit file offset: past EOF, all zero. */
	m = lxp_syscall(&proc, LXP_NR_mmap2, 0, 4096, MM_PROT_R, MM_PRIVATE, fd, 0x100001);
	m = rerun_parked(&proc, m, 4);
	assert_true(m > 0);
	for (size_t i = 0; i < 4096; i++)
		assert_int_equal(((const uint8_t *)(uintptr_t)m)[i], 0);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_munmap, m, 4096, 0, 0, 0, 0), 0);

	/* A sibling closes the fd while the fill is parked: the retry fails with EBADF
	 * and frees the block. */
	m = mmap_data(&proc, 12 * 1024, MM_PROT_R, MM_PRIVATE, fd);
	assert_int_equal(m, -LXP_EAGAIN);
	const intptr_t *a = proc.wait.data.hostfs.args;
	m = lxp_syscall(&proc, LXP_NR_mmap2, (long)a[0], (long)a[1], (long)a[2], (long)a[3],
			(long)a[4], (long)a[5]);
	assert_int_equal(m, -LXP_EAGAIN);
	assert_true(proc.wait.data.hostfs.map != 0);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
	assert_int_equal(rerun_parked(&proc, m, 4), -LXP_EBADF);
	assert_int_equal(lxp_arena_used(&arena), used);
}

/* A copy cannot write back to /data, so a shared writable map of it is ENODEV, as on
 * Linux NOMMU; a shared read-only or private writable map is a copy. */
static void test_hostfs_mmap_shared_write_is_enodev(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	proc.pid = 42;
	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
		       LXP_O_RDWR);
	assert_true(fd >= 0);
	size_t used = lxp_arena_used(&arena);
	assert_int_equal(mmap_data(&proc, 4096, MM_PROT_RW, LXP_MAP_SHARED, fd), -LXP_ENODEV);
	assert_int_equal(lxp_arena_used(&arena), used);
	assert_int_equal(proc.wait.kind, LXP_WAIT_NONE);
	long m = mmap_data(&proc, 4096, MM_PROT_R, LXP_MAP_SHARED, fd);
	assert_true(m > 0);
	assert_memory_equal((const void *)(uintptr_t)m, "hello", 5);
	m = mmap_data(&proc, 4096, MM_PROT_RW, MM_PRIVATE, fd);
	assert_true(m > 0);
	((char *)(uintptr_t)m)[0] = 'j';
	assert_memory_equal(g_content, "hello", 5);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static long readlink_data(lxp_proc_t *proc, const char *path)
{
	char out[16];
	return lxp_syscall(proc, LXP_NR_readlinkat, LXP_AT_FDCWD, (long)(uintptr_t)path,
			   (long)(uintptr_t)out, sizeof(out), 0, 0);
}

/* /data has no symlinks: readlink is EINVAL for a file and otherwise the stat's own
 * error, so a retry while the stat is still in flight stays parked instead of failing. */
static void test_hostfs_readlink_keeps_stat_errors(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	proc.pid = 42;
	assert_int_equal(readlink_data(&proc, "/data/hello.txt"), -LXP_EINVAL);
	assert_int_equal(readlink_data(&proc, "/data/missing"), -LXP_ENOENT);
	assert_int_equal(readlink_data(&proc, "/data/hello.txt/x"), -LXP_ENOTDIR);

	g_stat_in_flight = 1;
	assert_int_equal(readlink_data(&proc, "/data/hello.txt"), -LXP_EAGAIN);
	assert_int_equal(proc.wait.kind, LXP_WAIT_HOSTFS);
	assert_int_equal(readlink_data(&proc, "/data/hello.txt"), -LXP_EAGAIN);
	g_stat_in_flight = 0;
	assert_int_equal(readlink_data(&proc, "/data/hello.txt"), -LXP_EINVAL);
	assert_int_equal(lxp_wait_complete(&proc, LXP_WAIT_HOSTFS), LXP_OK);
}

static void test_global_sync_requires_effective_root(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	setup(&proc, &arena);
	long fd = call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t) "/data/hello.txt",
		       LXP_O_RDWR);
	assert_true(fd >= 0);
	lxp_thread_group_t *group = proc.group;
	proc.group->uid.effective = 1000;
	assert_int_equal(call(&proc, LXP_NR_sync, 0, 0, 0), 0);
	proc.group = NULL;
	assert_int_equal(call(&proc, LXP_NR_sync, 0, 0, 0), 0);
	assert_int_equal(g_sync_count, 0u);
	proc.group = group;
	proc.group->uid.effective = 0;
	assert_int_equal(call(&proc, LXP_NR_sync, 0, 0, 0), 0);
	assert_int_equal(g_sync_count, 1u);
	assert_int_equal(call(&proc, LXP_NR_close, fd, 0, 0), 0);
}

static void test_mount_requires_effective_root(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);
	long proc = (long)(uintptr_t) "/proc";
	long data = (long)(uintptr_t) "/data";
	long source = (long)(uintptr_t) "/dev/mmcblk0";
	long target = (long)(uintptr_t) "/mnt";
	long type = (long)(uintptr_t) "vfat";

	assert_int_equal(call(&p, LXP_NR_mount, 0, proc, (long)(uintptr_t) "proc"), 0);
	assert_int_equal(call(&p, LXP_NR_umount2, proc, 0, 0), -LXP_EBUSY);
	p.group->uid.effective = 1000;
	assert_int_equal(call(&p, LXP_NR_mount, 0, proc, (long)(uintptr_t) "proc"), -LXP_EPERM);
	assert_int_equal(call(&p, LXP_NR_umount2, proc, 0, 0), -LXP_EPERM);
	assert_int_equal(call(&p, LXP_NR_mount, source, target, type), -LXP_EPERM);
	assert_int_equal(lxp_syscall(&p, LXP_NR_mount, 0, data, type, MOUNT_REMOUNT | MOUNT_RDONLY,
				     0, 0),
			 -LXP_EPERM);
	assert_int_equal(call(&p, LXP_NR_umount2, data, 0, 0), -LXP_EPERM);
	assert_int_equal(g_mount_calls, 0);
	assert_int_equal(g_unmount_calls, 0);
	assert_string_equal(lxp_hostfs_mount_path(), "/data");
	assert_false(lxp_hostfs_is_read_only());
	p.group = NULL;
	assert_int_equal(call(&p, LXP_NR_mount, 0, 0, 0), -LXP_EPERM);
	assert_int_equal(call(&p, LXP_NR_umount2, 0, 0, 0), -LXP_EPERM);
}

static void test_parked_mount_loses_privilege(void **state)
{
	(void)state;
	lxp_proc_t p;
	lxp_arena_t arena;
	setup(&p, &arena);

	/* The provider received the original request before a sibling dropped privilege. */
	g_mount_parks = 1;
	long rc = lxp_syscall(&p, LXP_NR_mount, (long)(uintptr_t) "/dev/mmcblk0",
			      (long)(uintptr_t) "/mnt", (long)(uintptr_t) "vfat", MOUNT_RDONLY, 0,
			      0);
	assert_int_equal(rc, -LXP_EAGAIN);
	assert_int_equal(p.wait.kind, LXP_WAIT_HOSTFS);
	uint64_t owner = g_request_owner;
	assert_true(owner != 0);
	p.group->uid.effective = 1000;
	assert_int_equal(rerun_parked(&p, rc, 1), -LXP_EPERM);
	assert_int_equal(g_cancelled_owner, owner);
	assert_int_equal(p.wait.kind, LXP_WAIT_NONE);
	assert_int_equal(g_mount_calls, 1);
	assert_string_equal(lxp_hostfs_mount_path(), "/data");
	assert_false(lxp_hostfs_is_read_only());
}

static void test_mount_semantics_read_only_and_proc_reporting(void **state)
{
	(void)state;
	lxp_proc_t proc;
	lxp_arena_t arena;
	char out[512];
	setup(&proc, &arena);

	assert_int_equal(lxp_syscall(&proc, LXP_NR_mount, (long)(uintptr_t)"/dev/mmcblk0",
				     (long)(uintptr_t)"/mnt", (long)(uintptr_t)"ext2", 0, 0, 0),
			 -LXP_ENODEV);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_mount, (long)(uintptr_t)"/dev/mmcblk0",
				     (long)(uintptr_t)"/mnt", (long)(uintptr_t)"vfat", 0,
				     (long)(uintptr_t)"uid=0", 0),
			 -LXP_EOPNOTSUPP);
	/* /dev (like /proc and the netfs mount) cannot be covered by another mount. */
	assert_int_equal(lxp_syscall(&proc, LXP_NR_mount, (long)(uintptr_t)"/dev/mmcblk0",
				     (long)(uintptr_t)"/dev", (long)(uintptr_t)"vfat", 0, 0, 0),
			 -LXP_EBUSY);
	assert_int_equal(lxp_syscall(&proc, LXP_NR_mount, (long)(uintptr_t)"/dev/mmcblk0",
				     (long)(uintptr_t)"/mnt", (long)(uintptr_t)"vfat", 0,
				     (long)(uintptr_t)"ro,noexec", 0),
			 0);
	assert_string_equal(lxp_hostfs_mount_path(), "/mnt");
	assert_true(lxp_hostfs_is_read_only());
	proc.group->uid.effective = 1;
	long access = call(&proc, LXP_NR_access, (long)(uintptr_t) "/mnt", 0, 0);
	assert_int_equal(call(&proc, LXP_NR_access, (long)(uintptr_t) "/data", 0, 0), 0);
	proc.group->uid.effective = 0;
	assert_int_equal(call(&proc, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)"/mnt/hello.txt",
			      LXP_O_WRONLY),
			 -LXP_EROFS);
	assert_int_equal(call(&proc, LXP_NR_access, (long)(uintptr_t)"/mnt/hello.txt", 2, 0),
			 -LXP_EROFS);
	assert_int_equal(call(&proc, LXP_NR_access, (long)(uintptr_t)"/mnt/hello.txt", 1, 0),
			 -LXP_EACCES);

	long len = lxp_proc_gen("/proc/mounts", &proc, out, sizeof(out) - 1u);
	assert_true(len > 0);
	out[len] = '\0';
	assert_non_null(strstr(out, "/dev/mmcblk0 /mnt vfat ro,nosuid,nodev,noexec 0 0\n"));
	len = lxp_proc_gen("/proc/filesystems", &proc, out, sizeof(out) - 1u);
	assert_true(len > 0);
	out[len] = '\0';
	assert_non_null(strstr(out, "\tvfat\n"));

	assert_int_equal(call(&proc, LXP_NR_umount2, (long)(uintptr_t)"/mnt", 0, 0), 0);
	assert_int_equal(access, -LXP_EACCES);
}

/* A /data record lock whose SEEK_END range parks on the provider stat: the replay that
 * meets a conflict ends the wait and returns EAGAIN. Closing the holder's last
 * descriptor releases its lock while the open slot still names the file. */
static void test_hostfs_record_lock_replay_and_close(void **state)
{
	(void)state;
	lxp_proc_t p, q;
	lxp_arena_t arena;
	setup(&p, &arena);
	static const char path[] = "/data/hello.txt";
	long fd = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDWR);
	q = p;
	assert_int_equal(lxp_proc_resources_fork(&q, &p, 0), 0);
	/* Not shared with q, so its close is the last. */
	long own = call(&p, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)path, LXP_O_RDWR);
	assert_true(fd >= 0 && own >= 0);
	int64_t held[4] = {LXP_F_WRLCK, 0, 1, 0}; /* struct flock64: byte 0 */
	assert_int_equal(lxp_syscall(&p, LXP_NR_fcntl64, own, LXP_F_SETLK64, (long)(uintptr_t)held,
				     0, 0, 0),
			 0);
	int64_t m[4] = {LXP_F_WRLCK | (LXP_SEEK_END << 16), -5, 1, 0}; /* byte 0 of 5 */
	const long arg = (long)(uintptr_t)m;
	g_stat_in_flight = 1;
	assert_int_equal(lxp_syscall(&q, LXP_NR_fcntl64, fd, LXP_F_SETLK64, arg, 0, 0, 0),
			 -LXP_EAGAIN);
	assert_int_equal(q.wait.kind, LXP_WAIT_HOSTFS);
	g_stat_in_flight = 0;
	assert_int_equal(lxp_syscall(&q, LXP_NR_fcntl64, fd, LXP_F_SETLK64, arg, 0, 0, 0),
			 -LXP_EAGAIN);
	assert_int_equal(q.wait.kind, LXP_WAIT_NONE);

	assert_int_equal(call(&p, LXP_NR_close, own, 0, 0), 0);
	assert_int_equal(lxp_syscall(&q, LXP_NR_fcntl64, fd, LXP_F_SETLK64, arg, 0, 0, 0), 0);

	/* Parked again, then the descriptor is replaced by a tmpfs file: the replay locks
	 * that without collecting the stat, and its request is cancelled. */
	g_stat_in_flight = 1;
	assert_int_equal(lxp_syscall(&q, LXP_NR_fcntl64, fd, LXP_F_SETLK64, arg, 0, 0, 0),
			 -LXP_EAGAIN);
	uint64_t owner = q.wait.data.hostfs.owner;
	static const char tmp[] = "/tmp/lk";
	long t = lxp_syscall(&q, LXP_NR_openat, LXP_AT_FDCWD, (long)(uintptr_t)tmp,
			     LXP_O_RDWR | LXP_O_CREAT, 0644, 0, 0);
	assert_int_equal(call(&q, LXP_NR_write, t, (long)(uintptr_t)path, 5), 5); /* size 5 */
	assert_int_equal(lxp_syscall(&q, LXP_NR_dup2, t, fd, 0, 0, 0, 0), fd);
	g_stat_in_flight = 0;
	g_cancelled_owner = 0;
	assert_int_equal(lxp_syscall(&q, LXP_NR_fcntl64, fd, LXP_F_SETLK64, arg, 0, 0, 0), 0);
	if (q.wait.kind == LXP_WAIT_HOSTFS) /* as the run loop's replay does */
		lxp_hostfs_cancel(&q);
	assert_true(owner != 0 && g_cancelled_owner == owner);
	lxp_proc_resources_put(&q);
	assert_int_equal(call(&p, LXP_NR_close, fd, 0, 0), 0);
}

static int group_setup(void **state)
{
	(void)state;
	g_saved_net = g_lxp_net_ops;
	g_saved_display = g_lxp_display_ops;
	g_saved_block = g_lxp_block_ops;
	lxp_providers_publish(g_saved_net, g_saved_display, &g_fake_ops, &g_fake_block_ops);
	lxp_dev_autoreg_block();
	return 0;
}

static int group_teardown(void **state)
{
	(void)state;
	lxp_fd_runtime_reset();
	lxp_providers_publish(g_saved_net, g_saved_display, NULL, g_saved_block);
	return 0;
}

int test_linux_hostfs_run(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_hostfs_file_lifetime_and_io),
		cmocka_unit_test(test_hostfs_write_stat_and_chdir),
		cmocka_unit_test(test_hostfs_io_stays_clamped),
		cmocka_unit_test(test_hostfs_stat_fd_both),
		cmocka_unit_test(test_hostfs_inode_is_stable_across_open_slots),
		cmocka_unit_test(test_hostfs_volume_stats_and_syncfs),
		cmocka_unit_test(test_hostfs_directory_paging_and_mount_boundary),
		cmocka_unit_test(test_hostfs_positioned_io_truncate_and_sync),
		cmocka_unit_test(test_hostfs_mutations_and_cross_mount_errors),
		cmocka_unit_test(test_hostfs_access_modes),
		cmocka_unit_test(test_hostfs_metrics_proc),
		cmocka_unit_test(test_hostfs_async_wait_is_generation_owned),
		cmocka_unit_test(test_hostfs_fast_call_keeps_blocked_snapshot),
		cmocka_unit_test(test_hostfs_open_full_table),
		cmocka_unit_test(test_hostfs_parked_open),
		cmocka_unit_test(test_parked_open_loses_privilege),
		cmocka_unit_test(test_hostfs_open_cleanup),
		cmocka_unit_test(test_hostfs_unmount_with_reserved_open),
		cmocka_unit_test(test_hostfs_mmap_fills_across_parks),
		cmocka_unit_test(test_hostfs_inherited_descriptors),
		cmocka_unit_test(test_hostfs_mmap_privilege_drop),
		cmocka_unit_test(test_hostfs_mmap_interrupted_fill),
		cmocka_unit_test(test_hostfs_mmap_shared_write_is_enodev),
		cmocka_unit_test(test_hostfs_readlink_keeps_stat_errors),
		cmocka_unit_test(test_mount_semantics_read_only_and_proc_reporting),
		cmocka_unit_test(test_hostfs_record_lock_replay_and_close),
		cmocka_unit_test(test_global_sync_requires_effective_root),
		cmocka_unit_test(test_mount_requires_effective_root),
		cmocka_unit_test(test_parked_mount_loses_privilege),
	};
	return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
