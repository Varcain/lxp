/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 */
#ifndef LXP_FS_LOCK_H
#define LXP_FS_LOCK_H

#include "proc/lxp_proc.h"

/** fcntl F_GETLK/F_SETLK/F_SETLKW (commands 5-7, struct flock) and their 64-bit forms
 *  (struct flock64) on @p f with the guest struct at @p arg: 0 or a negated errno. */
long lxp_lock_fcntl(lxp_proc_t *p, lxp_ofd_t *f, int cmd, uintptr_t arg);
/** A descriptor of @p files referring to @p f closes: drop that table's record locks
 *  on the file. Call before the description's last close frees its backing object. */
void lxp_lock_close(const lxp_files_t *files, const lxp_ofd_t *f);
/** Forget every lock (runtime reset). */
void lxp_lock_reset(void);

#endif /* LXP_FS_LOCK_H */
