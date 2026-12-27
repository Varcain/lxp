/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Private interface of the synthetic /proc filesystem (src/proc/lxp_procfs.c): the
 * content generator used by the path syscalls and the FD_PROC descriptors.
 */
#ifndef LXP_PROC_PROCFS_H
#define LXP_PROC_PROCFS_H

#include <stddef.h>

#include "proc/lxp_proc.h"

/* True iff `abs` names something under /proc (which shadows the rootfs). */
int lxp_proc_is(const char *abs);

/* The stat mode of /proc node `abs` (S_IFREG/S_IFDIR/S_IFLNK | perms), or 0 if absent. */
uint32_t lxp_proc_mode(const char *abs, const lxp_proc_t *p);

/* Generate the read-only content of the /proc file `abs` into buf[cap]; returns the
 * byte count or a negative errno. */
long lxp_proc_gen(const char *abs, const lxp_proc_t *p, char *buf, size_t cap);

/* --- helpers the dispatcher's /proc getdents/readlink glue also uses --------- */

/* If `abs` is /proc/<pid> or /proc/<pid>/<file>, return the pid and set *file to the
 * trailing component (NULL for the dir itself); 0 if `abs` is not a /proc/<pid> path. */
int lxp_proc_pid(const char *abs, const lxp_proc_t *p, const char **file);

/* True iff `pid` is a live/known process (pid 1, self, or a ps/top snapshot entry). */
int lxp_proc_pid_known(const lxp_proc_t *p, int pid);

/* The inode of /proc node `abs` (from its path, so stat, fstat and readdir agree),
 * and of entry `name` of /proc directory `dir`. */
uint32_t lxp_procfs_inode(const char *abs);
uint32_t lxp_procfs_child_inode(const char *dir, const char *name);

/* Ordered numeric names for this open /proc root, valid until rewind or close. */
int lxp_procfs_pids(const lxp_proc_t *p, const lxp_ofd_t *s, const int **pids);

/* NULL-terminated list of top-level /proc file names (for the /proc dir listing). */
extern const char *const g_lxp_proc_files[];

/* Open /proc node `abs` (already resolved): a generated-content file fd, or a
 * directory fd for getdents. Returns the fd or a negative errno. */
long lxp_procfs_open(lxp_proc_t *p, const char *abs, int flags);
/* Free every generated-content slot (run teardown: no descriptor survives it). */
void lxp_procfs_runtime_reset(void);

#endif /* LXP_PROC_PROCFS_H */
