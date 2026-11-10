/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * File system statistics: what statfs() fills in
 *
 * Shared by the kernel and the applications, like <dirent.h>: a file
 * system reports its numbers through struct statfs and the framework
 * copies them out unchanged.
 */

#ifndef _STATFS_H
#define _STATFS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

struct statfs {
	uint64_t f_bsize;	/* block size, in bytes */
	uint64_t f_blocks;	/* total data blocks in the file system */
	uint64_t f_bfree;	/* free blocks in the file system */
};

int statfs(const char *path, struct statfs *st);

#ifdef __cplusplus
}
#endif

#endif /* _STATFS_H */
