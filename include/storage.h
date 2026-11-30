/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Storages: the names they go by
 */

#ifndef _STORAGE_H
#define _STORAGE_H

#ifdef __cplusplus
extern "C" {
#endif

/* name limit of a storage (MTD device, partition, disk) and of an fstype */
#define STORAGE_NAME_MAX	32
#define STORAGE_FSTYPE_MAX	16

/* "/dev/" + name: enough for any storage path, no size arithmetic needed */
#define STORAGE_DEV_PREFIX		"/dev/"
#define STORAGE_DEV_PATH_MAX	(sizeof(STORAGE_DEV_PREFIX) + STORAGE_NAME_MAX)

#ifdef __cplusplus
}
#endif

#endif /* _STORAGE_H */
