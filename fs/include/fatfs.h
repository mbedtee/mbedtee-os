/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FAT FS mount/umount
 */

#ifndef _FATFS_H
#define _FATFS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <fs.h>

int fat_mount(struct file_system *fs);
int fat_umount(struct file_system *fs);

/*
 * Write a fresh FAT12/16/32 volume onto @vol, which @name identifies in the
 * log. A volume that already holds bytes is refused with -EEXIST.
 */
int fat_format(struct fs_volume *vol, const char *name);

/*
 * Push every cached sector to the volume, and the volume to its medium, under
 * the lock every operation of this mount takes.
 */
int fat_flush(struct file_system *fs);

#ifdef __cplusplus
}
#endif

#endif
