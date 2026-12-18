// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * debugfs (based on TMPFS)
 */

#include <of.h>
#include <fs.h>
#include <tfs.h>
#include <vma.h>
#include <trace.h>
#include <init.h>
#include <timer.h>
#include <ktime.h>
#include <strmisc.h>
#include <uaccess.h>
#include <process.h>
#include <vmalloc.h>
#include <mqueue.h>
#include <signal.h>
#include <syscall.h>
#include <kmalloc.h>

#include <debugfs.h>

static struct tfs debugfs_tfs;

static struct tfs_node *debugfs_alloc_node(void)
{
	struct debugfs_fnode *d = kzalloc(sizeof(*d));

	if (!d)
		return NULL;

	return &d->node;
}

static void debugfs_free_node(struct tfs_node *n)
{
	struct debugfs_fnode *d = debugfs_fnode_of(n);

	kfree(d);
}

static int debugfs_buf_alloc(struct debugfs_file *d)
{
	kvfree(d->buf);

	/* target might be growing..., so add a page-size */
	d->size = d->required + PAGE_SIZE;
	d->cnt = d->required = 0;
	d->buf = kmalloc(d->size);

	if (!d->buf)
		d->buf = vmalloc(d->size);

	return d->buf ? 0 : -ENOMEM;
}

static void debugfs_buf_free(struct debugfs_file *d)
{
	d->pos = 0;
	d->cnt = 0;
	d->required = 0;

	kvfree(d->buf);
	d->buf = NULL;
}

static int debugfs_open(struct file *f, mode_t, void *)
{
	int ret = -1;
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = NULL;
	struct debugfs_file *df = NULL;
	struct debugfs_fnode *dn = NULL;

	if (f->flags & O_CREAT)
		return -EINVAL;

	df = kzalloc(sizeof(*df));
	if (!df)
		return -ENOMEM;

	tfs_lock(fs);

	ret = tfs_open(f);
	if (ret != 0)
		goto out;

	n = f->fs_priv;
	if (n->attr & TFS_ATTR_ARC) {
		dn = debugfs_fnode_of(n);
		if (dn->fops->open) {
			ret = dn->fops->open(df);
			if (ret != 0)
				goto out;
		}
	}

	f->priv = df;
	ret = 0;

out:
	tfs_unlock(fs);
	if (ret != 0) {
		tfs_put_node(fs, n);
		kfree(df);
	}
	return ret;
}

static int debugfs_close(struct file *f)
{
	struct debugfs_file *df = f->priv;
	struct tfs_node *n = f->fs_priv;
	struct debugfs_fnode *dn = NULL;
	struct tfs *fs = file2tfs(f);

	if (n->attr & TFS_ATTR_ARC) {
		dn = debugfs_fnode_of(n);
		if (dn->fops->close)
			dn->fops->close(df);
	}

	tfs_lock(fs);
	debugfs_buf_free(df);
	tfs_put_node(fs, n);
	tfs_unlock(fs);

	kfree(df);
	return 0;
}

/*
 * Unlink @n and, for a directory, everything below it. A node holds one
 * reference for its directory entry and the caller one for the lookup: this
 * drops the entry reference, the caller drops the lookup one.
 */
static void debugfs_remove_node(struct tfs *fs, struct tfs_node *n)
{
	struct tfs_node *child = NULL, *tmp = NULL;

	if (n->attr & TFS_ATTR_ARC) {
		list_del(&n->node);
		tfs_put_node(fs, n);
		return;
	}

	list_for_each_entry_safe(child, tmp, &n->nodes, node)
		debugfs_remove_node(fs, child);

	list_del(&n->node);
	tfs_put_node(fs, n);
}

int debugfs_remove(const char *path)
{
	struct tfs_node *n = NULL;
	struct tfs *fs = &debugfs_tfs;

	tfs_lock(fs);

	n = tfs_get_node(fs, path);
	if (!n) {
		tfs_unlock(fs);
		return -ENOENT;
	}

	debugfs_remove_node(fs, n);
	tfs_put_node(fs, n);

	tfs_unlock(fs);
	return 0;
}

int debugfs_create(const char *path,
	const struct debugfs_fops *fops)
{
	int ret = -1;
	struct tfs_node *n = NULL;
	struct debugfs_fnode *dn = NULL;
	struct tfs *fs = &debugfs_tfs;

	if (fspath_isdir(path))
		return -EISDIR;

	tfs_lock(fs);

	ret = tfs_make_node(fs, path, &n, false);
	if (ret != 0)
		goto out;

	dn = debugfs_fnode_of(n);

	dn->fops = fops;

	ret = 0;

out:
	tfs_unlock(fs);
	return ret;
}

int debugfs_create_dir(const char *path)
{
	int ret = -1;
	struct tfs_node *n = NULL;
	struct tfs *fs = &debugfs_tfs;

	tfs_lock(fs);

	ret = tfs_make_node(fs, path, &n, true);

	tfs_unlock(fs);
	return ret;
}

void debugfs_printf(struct debugfs_file *d, const char *fmt, ...)
{
	int len = 0;
	va_list ap;

	va_start(ap, fmt);
	len = vsnprintf(d->buf + d->cnt,
		d->size - d->cnt, fmt, ap);
	va_end(ap);

	/* discard error */
	if (len < 0)
		len = 0;

	d->required += len;

	/* add 1 byte for the terminal null byte */
	if (d->cnt + len + 1 < d->size) {
		d->cnt += len;
		return;
	}

	/* the buffer is full: the next read regenerates into a larger one */
	d->cnt = d->size;
}

static ssize_t debugfs_read(struct file *f, void *buf, size_t cnt)
{
	ssize_t ret = 0;
	struct debugfs_file *d = f->priv;
	struct tfs_node *n = f->fs_priv;
	struct debugfs_fnode *dn = debugfs_fnode_of(n);

	if (!buf)
		return -EINVAL;

	tfs_lock_node(n);

	if (d->cnt == 0) {
		/*
		 * Content already fully generated once: report EOF
		 * instead of regenerating forever (cat would never end).
		 * No buffer is needed on this path.
		 */
		if (d->eof)
			goto out;

		if (!d->buf) {
			ret = debugfs_buf_alloc(d);
			if (ret != 0)
				goto out;
		}

		do {
			ret = dn->fops->read(d);
			if (ret != 0)
				goto out;

			/* the generator did not fill the buffer: it is done */
			if (d->size != d->cnt) {
				/*
				 * count the terminal null byte as content:
				 * it lets userspace see the end of the data
				 */
				d->cnt++;
				break;
			}

			ret = debugfs_buf_alloc(d);
			if (ret != 0)
				goto out;
		} while (1);

		d->eof = 1;
	}

	ret = min(cnt, d->cnt);

	if (copy_to_caller(buf, d->buf + d->pos, ret) != 0) {
		ret = -EFAULT;
		goto out;
	}

	d->cnt -= ret;
	d->pos += ret;

	if (d->cnt == 0)
		debugfs_buf_free(d);

out:
	if (ret < 0)
		debugfs_buf_free(d);
	else
		tfs_update_time(&n->atime, NULL, NULL);

	tfs_unlock_node(n);
	return ret;
}

static ssize_t debugfs_write(struct file *f, const void *buf, size_t cnt)
{
	ssize_t ret = 0;
	struct debugfs_file *d = f->priv;
	struct tfs_node *n = f->fs_priv;
	struct debugfs_fnode *dn = debugfs_fnode_of(n);
	char kbuf[256];

	if (!buf)
		return -EINVAL;

	if (!dn->fops->write)
		return -ENXIO;

	if (cnt >= sizeof(kbuf))
		return -E2BIG;

	if (copy_from_caller(kbuf, buf, cnt) != 0)
		return -EFAULT;

	kbuf[cnt] = 0;

	tfs_lock_node(n);

	ret = dn->fops->write(d, kbuf, cnt);

	tfs_update_time(NULL, &n->mtime, &n->ctime);

	tfs_unlock_node(n);

	return ret;
}

static int debugfs_fstat(struct file *f, struct stat *st)
{
	struct debugfs_file *df = f->priv;
	struct tfs_node *n = f->fs_priv;

	if (!st)
		return -EINVAL;

	tfs_lock_node(n);

	st->st_blksize = PAGE_SIZE;
	st->st_blocks = df->cnt;
	st->st_size = df->cnt;
	tfs_fill_stat(n, st);

	tfs_unlock_node(n);
	return 0;
}

static const struct file_operations debugfs_fnode_ops = {
	.open = debugfs_open,
	.close = debugfs_close,
	.read = debugfs_read,
	.write = debugfs_write,

	.fstat = debugfs_fstat,
	.readdir = tfs_readdir,
	.lseek = tfs_seekdir
};

static struct tfs debugfs_tfs = {
	.alloc = debugfs_alloc_node,
	.free = debugfs_free_node
};

static struct file_system debugfs_fs = {
	/* based on the tmpfs */
	.name = "dbgfs",
	.mnt = {.path = "/debug"},
	TFS_FS_OPS(&debugfs_fnode_ops, &debugfs_tfs),
};

static void __init debugfs_init(void)
{
	fs_mount(&debugfs_fs);
}
EARLY_INIT_ARCH(debugfs_init);
