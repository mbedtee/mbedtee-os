// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Storage as device nodes
 *
 * A node forwards to a volume, so dd can dump or restore a medium without a
 * file system. A NOR write is not an erase: erase first, never write a
 * mounted flash, and leave this off in production.
 *
 *	dd if=/dev/tstore of=/backup bs=4096 count=1
 */

#include <device.h>
#include <errno.h>
#include <fcntl.h>
#include <kmalloc.h>
#include <list.h>
#include <mutex.h>
#include <power.h>
#include <stdio.h>
#include <string.h>
#include <trace.h>
#include <uaccess.h>

#include <storage.h>
#include <volume.h>
#include <volume_dev.h>

/* what one open holds: a volume, its lock, and the access it was given */
struct volume_open {
	struct fs_volume vol;
	struct mutex lock;
	struct list_head node;
	bool write;
};

/* every open node, so a suspend can push its cached block out */
static LIST_HEAD(volume_opens);
static DECLARE_MUTEX(volume_opens_lock);

struct volume_node {
	struct device dev;
	int (*make)(struct fs_volume *vol, const char *name, bool write);
	char name[STORAGE_NAME_MAX];
	char path[STORAGE_DEV_PATH_MAX];
};

static int volume_node_bdev(struct fs_volume *vol, const char *name, bool write)
{
	return fs_volume_bdev(vol, name, write);
}

static int volume_node_mtd(struct fs_volume *vol, const char *name, bool write)
{
	return fs_volume_mtd(vol, name, write);
}

static int volume_node_open(struct file *f, mode_t mode, void *arg)
{
	struct volume_node *n = container_of(f->dev, struct volume_node, dev);
	struct volume_open *o = NULL;
	bool write = (f->flags & O_ACCMODE) != O_RDONLY;
	int ret = 0;

	o = kzalloc(sizeof(*o));
	if (!o)
		return -ENOMEM;

	ret = n->make(&o->vol, n->name, write);
	if (ret != 0) {
		kfree(o);
		return ret;
	}

	/* a write open on a medium that cannot take it: no node at all */
	if (write && !o->vol.writable) {
		fs_volume_destroy(&o->vol);
		kfree(o);
		return -EACCES;
	}

	mutex_init(&o->lock);
	o->write = write;

	mutex_lock(&volume_opens_lock);
	list_add_tail(&o->node, &volume_opens);
	mutex_unlock(&volume_opens_lock);

	f->priv = o;
	f->pos = 0;

	return 0;
}

static int volume_node_close(struct file *f)
{
	struct volume_open *o = f->priv;
	int ret = 0;

	if (!o)
		return 0;

	f->priv = NULL;

	/*
	 * Flush before leaving the list, under the suspend walk's lock: a
	 * suspend that missed the close must not cut power first.
	 */
	mutex_lock(&volume_opens_lock);
	mutex_lock(&o->lock);
	ret = fs_volume_sync(&o->vol);
	mutex_unlock(&o->lock);
	list_del(&o->node);
	mutex_unlock(&volume_opens_lock);

	/* the volume lets the device go; a failed flush is still reported */
	fs_volume_destroy(&o->vol);
	mutex_destroy(&o->lock);
	kfree(o);

	return ret;
}

/* the bytes of one transfer, never past the end of the storage */
static size_t volume_node_len(const struct fs_volume *vol, off_t pos,
		size_t cnt)
{
	if ((uint64_t)pos >= vol->capacity)
		return 0;

	if ((uint64_t)pos + cnt > vol->capacity)
		return vol->capacity - (uint64_t)pos;

	return cnt;
}

struct volume_xfer {
	struct fs_volume *vol;
	off_t pos;
	bool write;
};

static ssize_t volume_xfer_chunk(void *ctx, void *buf, size_t len)
{
	struct volume_xfer *x = ctx;
	int ret = 0;

	if (x->write)
		ret = fs_volume_write(x->vol, x->pos, buf, len);
	else
		ret = fs_volume_read(x->vol, x->pos, buf, len);

	if (ret != 0)
		return ret;

	x->pos += len;
	return (ssize_t)len;
}

/* one transfer through the volume, with the node's cache lock held */
static ssize_t volume_node_xfer(struct file *f, void *buf, size_t cnt,
		bool write)
{
	struct volume_open *o = f->priv;
	struct volume_xfer x = {0};
	size_t len = 0;
	ssize_t ret = 0;

	len = volume_node_len(&o->vol, f->pos, cnt);
	if (len == 0)
		return 0;

	mutex_lock(&o->lock);
	x.vol = &o->vol;
	x.pos = f->pos;
	x.write = write;
	if (write)
		ret = xfer_from_caller(buf, len, volume_xfer_chunk, &x);
	else
		ret = xfer_to_caller(buf, len, volume_xfer_chunk, &x);
	mutex_unlock(&o->lock);

	if (ret > 0)
		f->pos += ret;

	return ret;
}

static ssize_t volume_node_read(struct file *f, void *buf, size_t cnt)
{
	return volume_node_xfer(f, buf, cnt, false);
}

static ssize_t volume_node_write(struct file *f, const void *buf, size_t cnt)
{
	return volume_node_xfer(f, (void *)buf, cnt, true);
}

/* fsync() and an O_SYNC write on a node mean what they mean on a file */
static int volume_node_fsync(struct file *f)
{
	struct volume_open *o = f->priv;
	int ret = 0;

	mutex_lock(&o->lock);
	ret = fs_volume_sync(&o->vol);
	mutex_unlock(&o->lock);

	return ret;
}

static off_t volume_node_lseek(struct file *f, off_t off, int whence)
{
	struct volume_open *o = f->priv;
	uint64_t pos = 0;

	/*
	 * Unsigned sums: a negative offset walks below zero and is refused
	 * by the capacity check; @f->pos never wraps either.
	 */
	switch (whence) {
	case SEEK_SET:
		pos = off;
		break;
	case SEEK_CUR:
		pos = (uint64_t)f->pos + off;
		break;
	case SEEK_END:
		pos = o->vol.capacity + off;
		break;
	default:
		return -EINVAL;
	}

	if (pos > o->vol.capacity)
		return -EINVAL;

	f->pos = (off_t)pos;

	return (off_t)pos;
}

static int volume_node_fstat(struct file *f, struct stat *st)
{
	struct volume_open *o = f->priv;

	if (!st)
		return -EINVAL;

	memset(st, 0, sizeof(*st));
	/* a storage node reads and seeks like a block device */
	st->st_mode = S_IFBLK;
	st->st_size = o->vol.capacity;
	st->st_blksize = o->vol.blksize;

	return 0;
}

/*
 * Erase a range: the one thing a flash needs that a write cannot do. The
 * request comes from the node's user, so its structure is copied in.
 */
static int volume_node_ioctl(struct file *f, int cmd, unsigned long arg)
{
	struct volume_open *o = f->priv;
	struct storage_info info;
	struct storage_range e;
	int ret = 0;

	switch (cmd) {
	case STORAGE_CMD_INFO:
		/* the geometry a write or an erase has to line up with */
		memset(&info, 0, sizeof(info));
		info.size = o->vol.capacity;
		info.erasesize = o->vol.erasesize;
		info.writesize = o->vol.blksize;

		if (copy_to_user((void *)arg, &info, sizeof(info)) != 0)
			return -EFAULT;

		return 0;

	case STORAGE_CMD_ERASE:
		/* only a node opened for writing may erase */
		if (!o->write)
			return -EPERM;

		if (copy_from_user(&e, (void *)arg, sizeof(e)) != 0)
			return -EFAULT;

		if (e.length == 0)
			e.length = o->vol.capacity - e.offset;

		mutex_lock(&o->lock);
		ret = fs_volume_erase(&o->vol, e.offset, e.length);
		mutex_unlock(&o->lock);

		return ret;

	case STORAGE_CMD_ISLOCKED:
		/* the state of the part is a read, whatever the node took */
		if (copy_from_user(&e, (void *)arg, sizeof(e)) != 0)
			return -EFAULT;

		mutex_lock(&o->lock);
		ret = fs_volume_is_locked(&o->vol, e.offset, e.length);
		mutex_unlock(&o->lock);

		return ret;

	default:
		return -ENOTTY;
	}
}

/* live in the sleepable suspend phase; a close waits for this walk */
static int volume_dev_suspend(void *data)
{
	struct volume_open *o = NULL;
	int ret = 0, err = 0;

	mutex_lock(&volume_opens_lock);
	list_for_each_entry(o, &volume_opens, node) {
		mutex_lock(&o->lock);
		err = fs_volume_sync(&o->vol);
		mutex_unlock(&o->lock);

		if ((err != 0) && (ret == 0))
			ret = err;
	}
	mutex_unlock(&volume_opens_lock);

	return ret;
}
DECLARE_POWER_SLEEP(volume_dev, volume_dev_suspend, NULL, NULL);

static const struct file_operations volume_node_fops = {
	.open = volume_node_open,
	.close = volume_node_close,
	.read = volume_node_read,
	.write = volume_node_write,
	.fsync = volume_node_fsync,
	.lseek = volume_node_lseek,
	.fstat = volume_node_fstat,
	.ioctl = volume_node_ioctl,
};

static int volume_node_add(const char *name,
		int (*make)(struct fs_volume *vol, const char *name, bool write))
{
	struct volume_node *n = NULL;
	int ret = 0;

	if (!name || !name[0])
		return -EINVAL;

	if (strlen(name) >= STORAGE_NAME_MAX)
		return -ENAMETOOLONG;

	n = kzalloc(sizeof(*n));
	if (!n)
		return -ENOMEM;

	n->make = make;
	strlcpy(n->name, name, sizeof(n->name));
	snprintf(n->path, sizeof(n->path), STORAGE_DEV_PREFIX "%s", name);
	n->dev.path = n->path;
	n->dev.fops = &volume_node_fops;

	ret = device_register(&n->dev);
	if (ret != 0) {
		/* a device is published once: nothing takes it back */
		kfree(n);
		return ret;
	}

	return 0;
}

int volume_dev_add_bdev(const char *name)
{
	return volume_node_add(name, volume_node_bdev);
}

int volume_dev_add_mtd(const char *name)
{
	return volume_node_add(name, volume_node_mtd);
}
