/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Immutable rootfs ingestion and initial guest-stack construction.
 */

#include "lxp_bootstrap_internal.h"

#include <string.h>

#include "lxp/lxp_types.h"

static uint32_t cpio_hex(const char *s, int *invalid)
{
	uint32_t value = 0;
	for (int i = 0; i < 8; i++) {
		char c = s[i];
		uint32_t digit = (c >= '0' && c <= '9')	  ? (uint32_t)(c - '0')
				 : (c >= 'a' && c <= 'f') ? (uint32_t)(c - 'a' + 10)
				 : (c >= 'A' && c <= 'F') ? (uint32_t)(c - 'A' + 10)
							  : 16u;
		if (digit == 16u) {
			if (invalid)
				*invalid = 1;
			digit = 0;
		}
		value = (value << 4) | digit;
	}
	return value;
}

int lxp_cpio_to_rootfs(const uint8_t *cpio, size_t len, lxp_file_t *out, int max,
		       char *namebuf, size_t namebuf_len)
{
	if (!cpio || !out || !namebuf)
		return -1;

	size_t pos = 0;
	size_t namebuf_used = 0;
	int count = 0;
	while (pos + 110 <= len) {
		const char *header = (const char *)(cpio + pos);
		if (memcmp(header, "070701", 6) != 0)
			return -1;
		uint32_t mode = cpio_hex(header + 14, NULL);
		uint32_t file_size = cpio_hex(header + 54, NULL);
		uint32_t name_size = cpio_hex(header + 94, NULL);
		if (pos + 110 + name_size > len)
			return -1;
		const char *name = header + 110;
		if (name_size == 0 || name[name_size - 1] != '\0')
			return -1;
		if (strcmp(name, "TRAILER!!!") == 0)
			break;

		/* Never turn a malformed owner into a valid ID such as root. */
		int invalid = 0;
		uint32_t uid = cpio_hex(header + 22, &invalid);
		uint32_t gid = cpio_hex(header + 30, &invalid);
		if (invalid)
			return -1;

		size_t data_offset = (pos + 110 + name_size + 3u) & ~(size_t)3u;
		if (file_size && data_offset + file_size > len)
			return -1;
		if (count >= max)
			return -1;

		const char *relative = name;
		if (relative[0] == '.' && relative[1] == '/')
			relative += 2;
		else if (relative[0] == '.' && relative[1] == '\0')
			relative++;
		size_t path_len = strlen(relative);
		if (namebuf_used + 2 + path_len > namebuf_len)
			return -1;

		char *path = namebuf + namebuf_used;
		path[0] = '/';
		memcpy(path + 1, relative, path_len + 1);
		namebuf_used += 2 + path_len;
		out[count].path = path;
		out[count].data = file_size ? cpio + data_offset : NULL;
		out[count].size = file_size;
		out[count].mode = mode;
		out[count].uid = uid;
		out[count].gid = gid;
		count++;
		pos = (data_offset + file_size + 3u) & ~(size_t)3u;
	}
	return count;
}

/* Copy @p vec's strings upward from @p at; return the first byte past them. */
static uint8_t *copy_strings(uint8_t *at, const char *const vec[], int count)
{
	for (int i = 0; i < count; i++) {
		size_t n = strlen(vec[i]) + 1;
		memcpy(at, vec[i], n);
		at += n;
	}
	return at;
}

/* Store the addresses of the @p count strings laid out from @p at into @p out. */
static void point_strings(uintptr_t *out, const uint8_t *at, int count)
{
	for (int i = 0; i < count; i++) {
		out[i] = (uintptr_t)at;
		at += strlen((const char *)at) + 1;
	}
}

void *lxp_setup_stack(void *stack, size_t stack_size, int argc,
		      const char *const argv[], const char *const envp[], int fdpic,
		      uintptr_t phdr, int phnum, uintptr_t entry, uintptr_t at_base)
{
	return lxp_setup_group_stack(stack, stack_size, argc, argv, envp, fdpic, phdr, phnum, entry,
				     at_base, NULL);
}

void *lxp_setup_group_stack(void *stack, size_t stack_size, int argc, const char *const argv[],
			    const char *const envp[], int fdpic, uintptr_t phdr, int phnum,
			    uintptr_t entry, uintptr_t at_base, const lxp_thread_group_t *group)
{
	if (!stack || !argv || argc < 0 || argc > LXP_EXEC_MAXARGS)
		return NULL;

	int envc = 0;
	while (envp && envp[envc])
		envc++;
	if (envc > LXP_EXEC_MAXENVS)
		return NULL;

	/* The strings go at the top, argv's below envp's, as on Linux. */
	size_t bytes = 0;
	for (int i = 0; i < argc; i++)
		bytes += strlen(argv[i]) + 1;
	for (int i = 0; i < envc; i++)
		bytes += strlen(envp[i]) + 1;
	/* bFLT adds argv/envp pointers. FDPIC adds five ELF auxv pairs
	 * before the eight pairs common to both formats. */
	size_t words =
		(fdpic ? 1u : 3u) + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (fdpic ? 13u : 8u);
	size_t fixed = words * sizeof(uintptr_t) + 16;
	if (bytes > stack_size || fixed > stack_size - bytes)
		return NULL;
	uint8_t *args = (uint8_t *)stack + (stack_size - bytes);
	uintptr_t base = (uintptr_t)(args - fixed) & ~(uintptr_t)7;
	if (base < (uintptr_t)stack)
		return NULL;

	uint8_t *envs = copy_strings(args, argv, argc);
	(void)copy_strings(envs, envp, envc);

	/* AT_RANDOM must fail closed when the host lacks trustworthy entropy. */
	uint8_t *random = args - 16;
	if (lxp_random_fill(random, 16u) != LXP_OK)
		return NULL;

	uintptr_t *header = (uintptr_t *)base;
	uintptr_t *argv_array = header + (fdpic ? 1 : 3);
	uintptr_t *envp_array = argv_array + (size_t)argc + 1;
	uintptr_t *auxv = envp_array + (size_t)envc + 1;
	header[0] = (uintptr_t)argc;
	if (!fdpic) {
		header[1] = (uintptr_t)argv_array;
		header[2] = (uintptr_t)envp_array;
	}
	point_strings(argv_array, args, argc);
	argv_array[argc] = 0;
	point_strings(envp_array, envs, envc);
	envp_array[envc] = 0;
	if (fdpic) {
		*auxv++ = LXP_AT_PHDR;
		*auxv++ = phdr;
		*auxv++ = LXP_AT_PHENT;
		*auxv++ = 32;
		*auxv++ = LXP_AT_PHNUM;
		*auxv++ = (uintptr_t)phnum;
		*auxv++ = LXP_AT_BASE;
		*auxv++ = at_base;
		*auxv++ = LXP_AT_ENTRY;
		*auxv++ = entry;
	}
	*auxv++ = LXP_AT_PAGESZ;
	*auxv++ = 4096;
	*auxv++ = LXP_AT_RANDOM;
	*auxv++ = (uintptr_t)random;
	*auxv++ = LXP_AT_UID;
	*auxv++ = group ? group->uid.real : 0;
	*auxv++ = LXP_AT_EUID;
	*auxv++ = group ? group->uid.effective : 0;
	*auxv++ = LXP_AT_GID;
	*auxv++ = group ? group->gid.real : 0;
	*auxv++ = LXP_AT_EGID;
	*auxv++ = group ? group->gid.effective : 0;
	*auxv++ = LXP_AT_SECURE;
	*auxv++ = group && (group->uid.real != group->uid.effective ||
			    group->gid.real != group->gid.effective);
	*auxv++ = LXP_AT_NULL;
	*auxv = 0;
	return header;
}
