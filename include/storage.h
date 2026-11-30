/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Storages: the names they go by, and what a raw window under /dev answers
 * beyond read and write
 */

#ifndef _STORAGE_H
#define _STORAGE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

/* name limit of a storage (MTD device, partition, disk) and of an fstype */
#define STORAGE_NAME_MAX	32
#define STORAGE_FSTYPE_MAX	16

/* "/dev/" + name: enough for any storage path, no size arithmetic needed */
#define STORAGE_DEV_PREFIX		"/dev/"
#define STORAGE_DEV_PATH_MAX	(sizeof(STORAGE_DEV_PREFIX) + STORAGE_NAME_MAX)

/*
 * The geometry of a node: @erasesize is 0 on a disk, @writesize the smallest
 * run a write moves (1 on NOR).
 */
struct storage_info {
	uint64_t size;
	uint64_t erasesize;
	uint64_t writesize;
};

/*
 * A byte range: erase takes both ends on erase block boundaries (@length 0
 * means to the end); a lock query takes any non-empty range.
 */
struct storage_range {
	uint64_t offset;
	uint64_t length;
};

/*
 * ERASE takes a struct storage_range and needs a write-open node; a NOR bit
 * only goes 1 -> 0, so erase before writing again. A disk answers -ENOTSUP.
 *
 * ISLOCKED takes a struct storage_range and answers 1 when the medium refuses
 * the whole of it, 0 when some can still be written. A read-open node may ask;
 * an empty or out-of-range range is -EINVAL.
 */
#define STORAGE_CMD_ERASE	0x570001
#define STORAGE_CMD_INFO	0x570002
#define STORAGE_CMD_ISLOCKED	0x570003

#ifdef __cplusplus
}
#endif

#endif /* _STORAGE_H */
