/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef LXP_BOOTSTRAP_INTERNAL_H
#define LXP_BOOTSTRAP_INTERNAL_H

#include "lxp/lxp_bootstrap.h"
#include "proc/lxp_proc.h"

/* NULL group selects the initial root identity. */
void *lxp_setup_group_stack(void *stack, size_t stack_size, int argc, const char *const argv[],
			    const char *const envp[], int fdpic, uintptr_t phdr, int phnum,
			    uintptr_t entry, uintptr_t at_base, const lxp_thread_group_t *group);

#endif
