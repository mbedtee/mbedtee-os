/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * The mount table, for a process that may change it
 */

#ifndef _SYS_MOUNT_H
#define _SYS_MOUNT_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Mount the file system type @fstype on the storage @dev at @path. @dev names
 * an MTD partition or a block device; @path is absolute and may be missing:
 * the mount makes the directory, and taking the mount down removes it again.
 * Both are the caller's strings only for the length of the call: the mount
 * keeps copies.
 *
 * Only a privileged process may ask, and only a type that lives on a named
 * storage can be asked for: the RAM images and the mounts the subsystems make
 * for themselves are not a caller's to place.
 */
int mount(const char *fstype, const char *dev, const char *path);

/*
 * Take down the mount at @path. Only a privileged process may ask, and only
 * the mount that sits at that path is taken: a directory inside a mount is
 * not a mount point. A mount still in use answers -EBUSY, which is the one
 * failure that leaves it mounted.
 */
int umount(const char *path);

#ifdef __cplusplus
}
#endif

#endif /* _SYS_MOUNT_H */
