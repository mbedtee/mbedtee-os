// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS backend on a local volume
 *
 * The files are littlefs files under the "tstore" partition: /ts/a/b is
 * /tstore/a/b, the encrypted bytes never leave the TEE, and this layer only
 * names the path - the VFS does the rest.
 *
 * A handle is a kernel-opened file, shared by every process that names the
 * path, because REEFS caches the inode. The locks are reefs.c's (mount,
 * inode, volume), so the descent cannot close on itself.
 */

#include <stdbool.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>

#include <fs.h>
#include <kmalloc.h>

#include <reefs_backend.h>

/* the volume the device tree labels "tstore", the TEE's own, not the REE's */
#define REEFS_LFS_VOLUME	"/tstore"

struct reefs_file {
	struct file *filp;
};

/*
 * The volume REEFS is made of, held once the mount is there: the hold is what
 * keeps sys_umount("/tstore") answering -EBUSY for as long as REEFS lives,
 * because taking that mount down would leave /ts with nothing under it.
 */
static struct file_system *reefs_lfs_vol;

static bool reefs_lfs_ready(void)
{
	struct file_system *fs = NULL;

	if (reefs_lfs_vol)
		return true;

	fs = fs_get(REEFS_LFS_VOLUME);
	if (!fs)
		return false;

	/* the volume itself, not a folder in the mount above it */
	if (strcmp(fs->mnt.path, REEFS_LFS_VOLUME) != 0) {
		fs_put(fs);
		return false;
	}

	reefs_lfs_vol = fs;

	return true;
}

/*
 * @path in the volume, allocated: a file operation runs on a one-page kernel
 * stack on a 32-bit target.
 */
static int reefs_lfs_kpath(const char *path, char **kpath)
{
	int n = 0;
	char *buf = NULL;
	size_t size = sizeof(REEFS_LFS_VOLUME) + strlen(path) + 1;

	buf = kmalloc(size);
	if (!buf)
		return -ENOMEM;

	n = snprintf(buf, size, "%s/%s", REEFS_LFS_VOLUME, path);
	if ((n < 0) || ((size_t)n >= size)) {
		kfree(buf);
		return -ENAMETOOLONG;
	}

	*kpath = buf;

	return 0;
}

static int reefs_lfs_open(struct reefs_file **fp, const char *path, int flags)
{
	char *kpath = NULL;
	struct reefs_file *f = NULL;
	int ret = 0;

	ret = reefs_lfs_kpath(path, &kpath);
	if (ret != 0)
		return ret;

	f = kmalloc(sizeof(*f));
	if (!f) {
		kfree(kpath);
		return -ENOMEM;
	}

	ret = filp_open(&f->filp, kpath, flags, 0600);

	kfree(kpath);

	if (ret != 0) {
		kfree(f);
		return ret;
	}

	*fp = f;

	return 0;
}

static int reefs_lfs_close(struct reefs_file *f)
{
	int ret = 0;

	ret = file_put(f->filp);
	kfree(f);

	return ret;
}

static ssize_t reefs_lfs_pread(struct reefs_file *f, void *buff,
		size_t len, off_t off)
{
	char *buf = buff;
	size_t done = 0;
	ssize_t ret = 0;

	while (done < len) {
		ret = f->filp->fops->pread(f->filp, buf + done,
			len - done, off + done);
		if (ret <= 0)
			break;

		done += ret;
	}

	if ((done == 0) && (ret < 0))
		return ret;

	return done;
}

static ssize_t reefs_lfs_pwrite(struct reefs_file *f, const void *buff,
		size_t len, off_t off)
{
	const char *buf = buff;
	size_t done = 0;
	ssize_t ret = 0;

	while (done < len) {
		ret = f->filp->fops->pwrite(f->filp, buf + done,
			len - done, off + done);
		if (ret <= 0)
			break;

		done += ret;
	}

	if ((done == 0) && (ret < 0))
		return ret;

	return done;
}

static int reefs_lfs_ftruncate(struct reefs_file *f, off_t len)
{
	return f->filp->fops->ftruncate(f->filp, len);
}

/* the VFS fsync: littlefs commits the file and its metadata here */
static int reefs_lfs_fsync(struct reefs_file *f)
{
	return f->filp->fops->fsync(f->filp);
}

static int reefs_lfs_opendir(struct reefs_file **fp, const char *path)
{
	/* a directory is only ever read, whatever the caller asked for */
	return reefs_lfs_open(fp, path, O_RDONLY | O_DIRECTORY);
}

static ssize_t reefs_lfs_readdir(struct reefs_file *f, struct dirent *d,
		size_t cnt, off_t *pos)
{
	ssize_t ret = 0;

	ret = f->filp->fops->readdir(f->filp, d, cnt);

	/* the volume leaves the directory at the entry the batch stopped at */
	if (ret > 0)
		*pos = f->filp->pos;

	return ret;
}

static int reefs_lfs_seekdir(struct reefs_file *f, off_t off)
{
	off_t ret = 0;

	ret = f->filp->fops->lseek(f->filp, off, SEEK_SET);

	return (ret < 0) ? ret : 0;
}

static int reefs_lfs_fstat(struct reefs_file *f, struct stat *st)
{
	return f->filp->fops->fstat(f->filp, st);
}

static int reefs_lfs_unlink(const char *path)
{
	char *kpath = NULL;
	int ret = 0;

	ret = reefs_lfs_kpath(path, &kpath);
	if (ret != 0)
		return ret;

	ret = sys_unlink(kpath);

	kfree(kpath);
	return ret;
}

static int reefs_lfs_rename(const char *oldpath, const char *newpath)
{
	char *kold = NULL, *knew = NULL;
	int ret = 0;

	ret = reefs_lfs_kpath(oldpath, &kold);
	if (ret != 0)
		return ret;

	ret = reefs_lfs_kpath(newpath, &knew);
	if (ret != 0) {
		kfree(kold);
		return ret;
	}

	ret = sys_rename(kold, knew);

	kfree(knew);
	kfree(kold);
	return ret;
}

static int reefs_lfs_mkdir(const char *path, mode_t mode)
{
	char *kpath = NULL;
	int ret = 0;

	ret = reefs_lfs_kpath(path, &kpath);
	if (ret != 0)
		return ret;

	ret = sys_mkdir(kpath, mode);

	kfree(kpath);
	return ret;
}

static int reefs_lfs_rmdir(const char *path)
{
	char *kpath = NULL;
	int ret = 0;

	ret = reefs_lfs_kpath(path, &kpath);
	if (ret != 0)
		return ret;

	ret = sys_rmdir(kpath);

	kfree(kpath);
	return ret;
}

const struct reefs_backend_ops reefs_backend = {
	.name = "lfs",
	.ready = reefs_lfs_ready,
	.open = reefs_lfs_open,
	.close = reefs_lfs_close,
	.pread = reefs_lfs_pread,
	.pwrite = reefs_lfs_pwrite,
	.ftruncate = reefs_lfs_ftruncate,
	.fsync = reefs_lfs_fsync,
	.opendir = reefs_lfs_opendir,
	.closedir = reefs_lfs_close,
	.readdir = reefs_lfs_readdir,
	.seekdir = reefs_lfs_seekdir,
	.fstat = reefs_lfs_fstat,
	.unlink = reefs_lfs_unlink,
	.rename = reefs_lfs_rename,
	.mkdir = reefs_lfs_mkdir,
	.rmdir = reefs_lfs_rmdir,
};
