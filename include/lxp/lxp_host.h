/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Reusable host composition and immutable rootfs bootstrap.
 */

#ifndef LXP_HOST_H
#define LXP_HOST_H

#include <stddef.h>
#include <stdint.h>

#include "lxp/lxp_run.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Zero-initialize this configuration before setting the providers and archive.
 *
 * Supply a newc CPIO image, space for the file table in @c rootfs_storage
 * and space for normalized absolute paths in @c rootfs_name_storage.
 * Keep the image, both buffers and referenced providers alive and unchanged
 * for the lifetime of the initialized host. LXP copies the 9P settings.
 */
typedef struct lxp_host_config {
	lxp_providers_t providers; /**< The services every run of this host uses. */
	const void *rootfs_image;
	size_t rootfs_image_size;
	lxp_file_t *rootfs_storage;
	int rootfs_capacity;
	char *rootfs_name_storage;
	size_t rootfs_name_capacity;
	/** Optional native interface exposed as eth0 for this host's runs. */
	lxp_netif_t netif;
	/** Optional 9P mount topology. All strings are copied into the host. */
	const lxp_netfs_config_t *netfs_config;
} lxp_host_config_t;

/** Size of the opaque host record in pointer-width words. */
#define LXP_HOST_STORAGE_WORDS 72u

/** Caller-owned storage for a reusable host. Do not inspect or copy it.
 * Serialize all launches, even across different hosts. */
typedef struct lxp_host {
	uintptr_t _storage[LXP_HOST_STORAGE_WORDS];
} lxp_host_t;

/** Parse the archive into the supplied buffers without heap allocation.
 *
 * If supplied, the port's @c rootfs_window hook runs before the first
 * archive read and again during launch. LXP checks the full provider
 * tables at launch.
 *
 * @return @c LXP_OK on success or @c LXP_ERR_INVALID_PARAM for invalid
 * inputs, a malformed or empty archive, or insufficient table or path space.
 */
int lxp_host_init_cpio(lxp_host_t *host, const lxp_host_config_t *config);

/** Run @p path as PID 1 using the initialized host. Pass NULL for
 * @p launch_config to select the same defaults as a zeroed configuration.
 *
 * @return The result of lxp_run() or @c LXP_ERR_INVALID_PARAM if the
 * host is uninitialized.
 */
int lxp_host_run(const lxp_host_t *host, const lxp_launch_config_t *launch_config, const char *path,
		 int argc, const char *const argv[]);

#ifdef __cplusplus
}
#endif

#endif /* LXP_HOST_H */
