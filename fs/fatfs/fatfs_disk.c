// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * FATFS volumes on the storages the framework offers, each mounted at the
 * name that storage is known by: /blk<i> or /cblk<i>
 *
 * How many storages there are and what they are called is the volume
 * layer's business: this file never names one, only how a storage is
 * mounted. fs_volume_mount_all() runs that for every storage there is.
 */

#include <fs.h>
#include <fatfs.h>
#include <init.h>
#include <volume.h>

#define DATA_RO		(IS_ENABLED(CONFIG_FATFS_DISK_RO) ? FS_RO : 0)
#define DATA_FLAGS	(FS_SRC_BDEV | FS_PROC_PREFIX | FS_OPTIONAL | DATA_RO)

/*
 * fat_mount() for a storage. The framework has opened the volume for this
 * mount already, so a device that holds no file system is given one here and
 * read again: a fresh disk needs no preparation on the host side. Anything
 * else keeps the bytes it carries, which fat_format() refuses to overwrite
 * anyway.
 */
static int fatfs_disk_mount(struct file_system *fs)
{
	int ret = 0;

	ret = fat_mount(fs);
	if (ret == 0)
		return 0;

	/* only "there is no file system here" is answered with a new one: a
	 * volume that could not be read, or a window that could not be had, is
	 * a failure to report, not a blank device */
	if (ret != -EINVAL)
		return ret;

	/* a read-only mount writes nothing, a fresh volume least of all */
	if (!IS_ENABLED(CONFIG_FATFS_DISK_FORMAT) || (fs->flags & FS_RO))
		return ret;

	ret = fat_format(&fs->mnt.vol, fs->mnt.dev);
	if (ret != 0)
		return ret;

	return fat_mount(fs);
}

/*
 * A plain FAT mount that brings up the storage it is given; what makes it
 * the disk mount is the policy above, so the framework only has to say
 * which storage and where.
 */
static const struct file_system fatfs_disk_fs = {
	.name = "fatfs",
	.flags = DATA_FLAGS,
	.mount = fatfs_disk_mount,
	.umount = fat_umount,
	.flush = fat_flush,
};

/*
 * Every storage the framework offers gets a mount, so a board that carries
 * none still boots: it just has no volume.
 */
static void __init fatfs_data_init(void)
{
	/* a caller may bring this type up by name, at a point of its choosing */
	fs_type_register(&fatfs_disk_fs);

	fs_volume_mount_all(&fatfs_disk_fs);
}

/* the devices only exist once every driver has probed */
MODULE_INIT_POST(fatfs_data_init);
