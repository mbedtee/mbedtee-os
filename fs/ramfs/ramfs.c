// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * root RAMFS @ "/" (based on FATFS)
 */

#include <fs.h>
#include <fatfs.h>
#include <trace.h>
#include <init.h>

static struct file_system ramfs_root = {
	.name = "ramfs",
	.flags = FS_SRC_RAM | FS_PROC_PREFIX,
	.mnt = {.path = "/"},
	.mount = fat_mount,
	.umount = fat_umount,
};

static void __init ramfs_root_init(void)
{
	ramfs_root.mnt.addr = (void *)__ramfs_start();
	ramfs_root.mnt.size = __ramfs_size();

	assert(fs_mount(&ramfs_root) == 0);
}
EARLY_INIT_ROOT(ramfs_root_init);
