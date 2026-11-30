// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * The mount table, user space side
 */

#include <errno.h>
#include <syscall.h>
#include <sys/mount.h>

int mount(const char *fstype, const char *dev, const char *path)
{
	int ret = -1;

	ret = syscall3(SYSCALL_MOUNT, fstype, dev, path);

	errno = syscall_errno(ret);
	return syscall_retval(ret);
}

int umount(const char *path)
{
	int ret = -1;

	ret = syscall1(SYSCALL_UMOUNT, path);

	errno = syscall_errno(ret);
	return syscall_retval(ret);
}
