/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Storages as device nodes
 */

#ifndef _VOLUME_DEV_H
#define _VOLUME_DEV_H

#ifdef __cplusplus
extern "C" {
#endif

/* publish one storage as /dev/<name>, disk or MTD, whole or partition */
#if defined(CONFIG_FS_VOLUME_DEV)

int volume_dev_add_bdev(const char *name);
int volume_dev_add_mtd(const char *name);
int volume_dev_sync(void);

#else

static inline int volume_dev_add_bdev(const char *name)
{
	return 0;
}

static inline int volume_dev_add_mtd(const char *name)
{
	return 0;
}

static inline int volume_dev_sync(void)
{
	return 0;
}

#endif /* CONFIG_FS_VOLUME_DEV */

#ifdef __cplusplus
}
#endif

#endif /* _VOLUME_DEV_H */
