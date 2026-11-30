// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * The mount table, from a syscall: every name is copied out of user space
 * first, because a mount keeps its names.
 */

#include <errno.h>
#include <fs.h>
#include <file.h>
#include <storage.h>
#include <uaccess.h>
#include <poll.h>

#include "fops.h"

long do_syscall_mount(const char *ufstype, const char *udev, const char *upath)
{
	char fstype[STORAGE_FSTYPE_MAX];
	char dev[STORAGE_DEV_PATH_MAX];
	char path[FS_PATH_MAX];
	long ret = -1;

	ret = strncpy_from_user(fstype, ufstype, sizeof(fstype));
	if (ret < 0)
		return ret;
	if (ret == sizeof(fstype))
		return -ENAMETOOLONG;

	if (!udev)
		return -EINVAL;

	ret = strncpy_from_user(dev, udev, sizeof(dev));
	if (ret < 0)
		return ret;
	if (ret == sizeof(dev))
		return -ENAMETOOLONG;

	ret = strncpy_from_user(path, upath, sizeof(path));
	if (ret < 0)
		return ret;
	if (ret == sizeof(path))
		return -ENAMETOOLONG;

	return sys_mount(fstype, dev, path);
}

long do_syscall_umount(const char *name)
{
	char path[FS_PATH_MAX];
	long ret = -1;

	ret = strncpy_from_user(path, name, sizeof(path));
	if (ret < 0)
		return ret;
	if (ret == sizeof(path))
		return -ENAMETOOLONG;

	return sys_umount(path);
}
