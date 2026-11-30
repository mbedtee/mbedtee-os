// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Mounting and unmounting by name, for a privileged caller
 *
 * The boot mounts are each file system's own business; here the caller names
 * type, storage and point, so the type registry below holds only the types
 * that live on a named storage.
 */

#include <errno.h>
#include <string.h>
#include <kmalloc.h>
#include <trace.h>
#include <fs.h>
#include <storage.h>
#include <strmisc.h>

/* how many file system types the registry can hold */
#define FS_TYPE_MAX		8

static const struct file_system *fs_types[FS_TYPE_MAX];
static int fs_type_nr;
static SPIN_LOCK(__fs_type_lock);

/* make @tmpl a type a caller can mount by name: "littlefs", "fatfs" */
void fs_type_register(const struct file_system *tmpl)
{
	unsigned long flags = 0;

	assert(tmpl && tmpl->name);
	assert(strlen(tmpl->name) < STORAGE_FSTYPE_MAX);
	assert(fs_type_nr < FS_TYPE_MAX);
	/* a type a caller can name has to live on a storage it can name */
	assert((fs_source(tmpl) == FS_SRC_BDEV) ||
		(fs_source(tmpl) == FS_SRC_MTD));

	spin_lock_irqsave(&__fs_type_lock, flags);
	fs_types[fs_type_nr++] = tmpl;
	spin_unlock_irqrestore(&__fs_type_lock, flags);
}

/* the template a type name stands for, NULL when there is no such type */
static const struct file_system *fs_type_get(const char *name)
{
	const struct file_system *tmpl = NULL;
	unsigned long flags = 0;
	int i = 0;

	if (!name || !name[0])
		return NULL;

	spin_lock_irqsave(&__fs_type_lock, flags);
	for (i = 0; i < fs_type_nr; i++) {
		if (strcmp(fs_types[i]->name, name) == 0) {
			tmpl = fs_types[i];
			break;
		}
	}
	spin_unlock_irqrestore(&__fs_type_lock, flags);

	return tmpl;
}

/* "/dev/tstore" names the node "tstore": the name the volume layer knows */
static int mount_dev_name(const char *dev, char *buf, size_t len)
{
	size_t n = 0;

	if (strncmp(dev, STORAGE_DEV_PREFIX,
			sizeof(STORAGE_DEV_PREFIX) - 1) != 0)
		return -EINVAL;

	dev += sizeof(STORAGE_DEV_PREFIX) - 1;
	n = strlen(dev);
	if ((n == 0) || (n >= len) || strchr(dev, '/'))
		return -EINVAL;

	memcpy(buf, dev, n + 1);

	return 0;
}

/* "/tstore//" -> "/tstore" in place: every spelling of a point must match */
static int mount_point_trim(char *path)
{
	size_t n = 0;

	if (path[0] != '/')
		return -EINVAL;

	strtrim_unused(path);

	for (n = strlen(path); (n > 1) && (path[n - 1] == '/'); n--)
		path[n - 1] = '\0';

	return 0;
}

/*
 * Mount @fstype on @dev at @path: the storage as /dev shows it, and an
 * absolute point the mount may create. Both names are copied.
 *
 *	sys_mount("littlefs", "/dev/tstore", "/tstore");
 */
int sys_mount(const char *fstype, const char *dev, const char *path)
{
	const struct file_system *tmpl = NULL;
	struct file_system *fs = NULL;
	char *buf = NULL;
	size_t off = 0, len = 0;
	int ret = 0;

	tmpl = fs_type_get(fstype);
	if (!tmpl) {
		ret = -ENODEV;
		goto out;
	}

	if (!dev || !path) {
		ret = -EINVAL;
		goto out;
	}

	/*
	 * Mount and both names in one allocation: the point is trimmed in
	 * place, saving a stack copy (one page on a 32-bit target).
	 */
	len = strlen(path) + strlen(dev) + 2;

	buf = kmalloc(len);
	fs = kmalloc(sizeof(*fs));
	if (!buf || !fs) {
		ret = -ENOMEM;
		goto out;
	}

	strlcpy(buf, path, len);

	ret = mount_point_trim(buf);
	if (ret != 0)
		goto out;

	off = strlen(buf) + 1;

	ret = mount_dev_name(dev, buf + off, len - off);
	if (ret != 0)
		goto out;

	/* the copy a mount makes of a template, plus where it goes */
	*fs = *tmpl;
	fs->mnt.path = buf;
	fs->mnt.dev = buf + off;
	fs->flags |= FS_MNT_ALLOC;

	ret = fs_mount(fs);
	if (ret == 0)
		return 0;
out:
	kfree(buf);
	kfree(fs);

	return ret;
}

/*
 * Take down the mount at exactly @path; -EBUSY is the only answer worth
 * retrying, -EINVAL means it is not a caller's to place.
 *
 *	sys_umount("/tstore");
 */
int sys_umount(const char *path)
{
	char point[FS_PATH_MAX];
	uint8_t src = FS_SRC_NONE;
	struct file_system *fs = NULL;
	int ret = 0;

	if (!path)
		return -EINVAL;

	if (strlcpy(point, path, sizeof(point)) >= sizeof(point))
		return -ENAMETOOLONG;

	ret = mount_point_trim(point);
	if (ret != 0)
		return ret;

	/* the hold is what keeps the mount alive until fs_umount() takes it */
	fs = fs_get_exact(point);
	if (!fs) {
		ret = -ENOENT;
		goto out;
	}

	src = fs_source(fs);
	if ((src != FS_SRC_MTD) && (src != FS_SRC_BDEV)) {
		ret = -EINVAL;
		goto out;
	}

	ret = fs_umount(fs);

	/*
	 * -EBUSY is the only answer that changed nothing, so the hold is
	 * still ours to give back; every other answer took the mount, and the
	 * hold, with it.
	 */
	if (ret == -EBUSY)
		goto out;

	return ret;

out:
	fs_put(fs);
	return ret;
}
