// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * basic node operations of tmpfs
 */

#include <of.h>
#include <fs.h>
#include <vma.h>
#include <trace.h>
#include <init.h>
#include <timer.h>
#include <ktime.h>
#include <strmisc.h>
#include <thread.h>
#include <kmalloc.h>

#include <tfs.h>

static struct tfs_node *__tfs_lookup_node(struct tfs_node *dir,
	const char *name)
{
	struct tfs_node *n = NULL;

	list_for_each_entry(n, &dir->nodes, node) {
		if (!strcmp(n->name, name))
			return n;
	}

	return NULL;
}

/*
 * Link @n into @dir. The index orders the entries and readdir() hands it out as
 * a position, so it has to be free and the list has to stay sorted by it.
 *
 * The last entry carries the highest index, so the next one is one more than
 * that and costs nothing: that is what a create normally does. Only once the
 * counter has reached its top is there no next index; then the first one
 * nothing holds is taken instead, so a directory that runs long enough reuses
 * the numbers of the entries it removed instead of failing for good.
 */
static void tfs_link_node(struct tfs_node *dir, struct tfs_node *n)
{
	struct tfs_node *t = NULL;
	unsigned long idx = 0;

	t = list_last_entry_or_null(&dir->nodes, struct tfs_node, node);

	/* the entry after the last one */
	if (!t || (t->idx < ULONG_MAX)) {
		n->idx = t ? t->idx + 1 : 0;
		list_add_tail(&n->node, &dir->nodes);
		return;
	}

	/* the counter is spent: the first free index, the list stays sorted */
	list_for_each_entry(t, &dir->nodes, node) {
		if (t->idx != idx)
			break;

		idx++;
	}

	n->idx = idx;
	list_add_tail(&n->node, &t->node);
}

static int tfs_init_node(
	struct tfs_node *dir,
	struct tfs_node *n,
	const char *name)
{
	struct process *proc = current->proc;
	int namel = strlen(name) + 1;

	n->refc = 1;
	n->parent = dir;
	n->owner = proc->c;

	INIT_LIST_HEAD(&n->nodes);
	mutex_init(&n->lock);

	n->name = kmalloc(namel);
	if (!n->name)
		return -ENOMEM;

	strlcpy(n->name, name, namel);

	dir->refc++;
	fs_update_time(&n->atime, &n->mtime, &n->ctime);
	tfs_link_node(dir, n);

	return 0;
}

void tfs_put_node(struct tfs *fs, struct tfs_node *n)
{
	struct tfs_node *dir = NULL;

	if (!n || (n == fs->root))
		return;

	if (--n->refc != 0)
		return;

	list_del(&n->node);
	dir = n->parent;

	mutex_destroy(&n->lock);
	kfree(n->name);
	fs->free(n);

	while (dir && (dir != fs->root)) {
		n = dir->parent;
		if (--dir->refc != 0)
			break;

		list_del(&dir->node);
		mutex_destroy(&dir->lock);
		kfree(dir->name);
		fs->free(dir);
		dir = n;
	}
}

/* drop the reference held by n's directory entry */
static void __tfs_del_node(struct tfs *fs, struct tfs_node *n)
{
	list_del(&n->node);
	tfs_put_node(fs, n);
}

struct tfs_node *tfs_get_node(struct tfs *fs, const char *p)
{
	int len = 0;
	char name[FS_NAME_MAX];
	struct tfs_node *n = fs->root;

	while (*p == '/')
		p++;

	for (;;) {
		if (*p && *p != '/') {
			/* leave room for the terminating NUL */
			if (len >= FS_NAME_MAX - 1) {
				n = NULL;
				break;
			}
			name[len++] = *p++;
		} else {
			if (len == 0)
				break;
			name[len] = 0;
			n = __tfs_lookup_node(n, name);
			if (!n)
				break;
			while (*p == '/')
				p++;
			if (*p == '\0')
				break;
			len = 0;
		}
	}

	if (n)
		n->refc++;

	return n;
}

int tfs_make_node(struct tfs *fs,
	const char *p, struct tfs_node **ppn, bool make_dir)
{
	bool isfinal = false;
	int len = 0, ret = -1;
	char name[FS_NAME_MAX];
	struct tfs_node *dir = fs->root, *n = NULL;

	while (*p == '/')
		p++;

	for (;;) {
		if (*p && *p != '/') {
			/* leave room for the terminating NUL */
			if (len >= FS_NAME_MAX - 1) {
				ret = -ENAMETOOLONG;
				goto out;
			}
			name[len++] = *p++;
		} else {
			if (len == 0) {
				ret = -EINVAL;
				goto out;
			}
			name[len] = 0;

			while (*p == '/')
				p++;

			isfinal = (*p == 0);

			n = __tfs_lookup_node(dir, name);

			if (!n && !isfinal) {
				ret = -ENOENT;
				goto out;
			}
			if (n && isfinal) {
				ret = -EEXIST;
				goto out;
			}

			if (isfinal) {
				if (!(dir->attr & TFS_ATTR_DIR)) {
					ret = -ENOTDIR;
					goto out;
				}

				ret = tfs_check(dir);
				if (ret != 0)
					goto out;

				n = fs->alloc();
				if (!n) {
					ret = -ENOMEM;
					goto out;
				}

				ret = tfs_init_node(dir, n, name);
				if (ret != 0) {
					fs->free(n);
					goto out;
				}

				n->attr = make_dir ? TFS_ATTR_DIR : TFS_ATTR_ARC;
				break;
			}

			if (n->attr & TFS_ATTR_DIR) {
				ret = tfs_check(n);
				if (ret != 0)
					goto out;
			}

			dir = n;
			len = 0;
		}
	}

	ret = 0;
	*ppn = n;

out:
	return ret;
}

static ssize_t __tfs_readdir(struct tfs_node *dir, off_t *pos,
	struct dirent *d, size_t count)
{
	off_t offset = *pos;
	size_t init_cnt = count;
	int err = 0;
	uint8_t type = 0;
	uint64_t next_off = 0;
	struct tfs_node *n = NULL, *last = NULL;

	if (!d)
		return -EINVAL;

	last = list_last_entry_or_null(&dir->nodes, struct tfs_node, node);
	if (!last || last->idx < offset)
		return 0;

	list_for_each_entry(n, &dir->nodes, node) {
		if (n->idx >= offset)
			break;
	}

	while (n && (&n->node != &dir->nodes)) {
		type = (n->attr & TFS_ATTR_ARC) ? DT_REG : DT_DIR;
		next_off = (n != last) ? list_next_entry(n, node)->idx : LONG_MAX;

		err = fs_format_dirent(&d, &count, n->name, type, next_off);
		if (err < 0) {
			if (init_cnt == count)
				return err;
			break;
		}

		*pos = next_off;
		if (n == last)
			break;
		n = list_next_entry(n, node);
	}

	return init_cnt - count;
}

static off_t __tfs_seekdir(struct tfs_node *dir, off_t *pos,
	off_t off, int whence)
{
	struct tfs_node *n = NULL;
	int ret = -EINVAL, ops = 0;

	ops = (whence != SEEK_SET) ? *pos : off;

	list_for_each_entry(n, &dir->nodes, node) {
		if (n->idx >= ops)
			break;
	}

	if (!n || (&n->node == &dir->nodes))
		goto out;

	if (whence == SEEK_SET)
		goto outset;
	else if (whence == SEEK_CUR) {
		while (off != 0 && (&n->node != &dir->nodes)) {
			if (off < 0) {
				n = list_prev_entry(n, node);
				off++;
			} else {
				n = list_next_entry(n, node);
				off--;
			}
		}
	} else if (whence == SEEK_END) {
		while (off < 0 && (&n->node != &dir->nodes)) {
			n = list_prev_entry(n, node);
			off++;
		}
	}

	if (off != 0)
		goto out;

outset:
	*pos = n->idx;
	ret = n->idx;
out:
	return ret;
}

int tfs_check(struct tfs_node *n)
{
	struct process *proc = current->proc;

	/* privileged process always has the permission */
	if (proc->c->privilege)
		return 0;

	/* root directory is visible to all */
	if (!n->owner)
		return 0;

	if (proc->c == n->owner)
		return 0;

	/* non-privileged proc can't access the file created by privileged process */
	if (n->owner->privilege)
		goto err;

	/*
	 * check if current TA has permission
	 * to access the target TA's file
	 */
	if (strstr_token(proc->c->ipc_acl, n->owner->name, ','))
		return 0;

err:
	EMSG("%s: no IPC permission for the files of %s\n",
		proc->c->name, n->owner->name);
	return -EACCES;
}

int tfs_umount(struct file_system *pfs)
{
	struct tfs *fs = pfs->priv;

	mutex_destroy(&fs->lock);
	mutex_destroy(&fs->root->lock);

	fs->free(fs->root);

	return 0;
}

int tfs_mount(struct file_system *pfs)
{
	struct tfs *fs = pfs->priv;
	const char *rootdir = "/";

	mutex_init(&fs->lock);

	fs->root = fs->alloc();
	if (!fs->root)
		return -ENOMEM;

	fs->root->name = (char *)rootdir;
	fs->root->refc = 1;
	fs->root->parent = NULL;
	fs->root->attr |= TFS_ATTR_DIR | TFS_ATTR_VOL | TFS_ATTR_RO;
	mutex_init(&fs->root->lock);
	INIT_LIST_HEAD(&fs->root->node);
	INIT_LIST_HEAD(&fs->root->nodes);
	fs_update_time(&fs->root->atime,
		&fs->root->mtime, &fs->root->ctime);

	pfs->priv = fs;

	return 0;
}

static int __tfs_unlink(struct tfs *fs, const char *path)
{
	int ret = -1;
	struct tfs_node *n = NULL;

	if (!path)
		return -EINVAL;

	n = tfs_get_node(fs, path);
	if (!n) {
		ret = -ENOENT;
		goto out;
	}

	if (n->attr & TFS_ATTR_DIR) {
		ret = -EISDIR;
		goto out;
	}

	if (fspath_isdir(path)) {
		ret = -ENOTDIR;
		goto out;
	}

	ret = tfs_check(n);
	if (ret != 0)
		goto out;

	__tfs_del_node(fs, n);

out:
	tfs_put_node(fs, n);
	return ret;
}

static int __tfs_rmdir(struct tfs *fs, const char *path)
{
	int ret = -1;
	struct tfs_node *n = NULL;

	if (!path)
		return -EINVAL;

	n = tfs_get_node(fs, path);
	if (!n) {
		ret = -ENOENT;
		goto out;
	}

	if (!(n->attr & TFS_ATTR_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}

	/* check current DIR empty or not */
	if (!list_empty(&n->nodes)) {
		ret = -ENOTEMPTY;
		goto out;
	}

	/* mount point is not removable */
	if (n->attr & TFS_ATTR_VOL) {
		ret = -EBUSY;
		goto out;
	}

	ret = tfs_check(n);
	if (ret != 0)
		goto out;

	__tfs_del_node(fs, n);

out:
	tfs_put_node(fs, n);
	return ret;
}

static int __tfs_rename(struct tfs *fs, const char *oldpath,
	const char *newpath)
{
	int ret = -1, name_l = 0;
	struct tfs_node *oldn = NULL, *newn = NULL;
	struct tfs_node *dir = NULL, *n = NULL;
	struct tfs_node *old_parent = NULL;
	char *newname = NULL, *namebuf = NULL;
	char npath[FS_PATH_MAX];

	if (!newpath || !oldpath)
		return -EINVAL;

	oldn = tfs_get_node(fs, oldpath);
	if (!oldn) {
		ret = -ENOENT;
		goto out;
	}

	/* mount point not to be renamed */
	if (oldn->attr & TFS_ATTR_VOL) {
		ret = -EBUSY;
		goto out;
	}

	if ((oldn->attr & TFS_ATTR_DIR) &&
		(oldn->attr & TFS_ATTR_RO)) {
		ret = -EACCES;
		goto out;
	}

	/* the owner of the entry decides, as it does for unlink and rmdir */
	ret = tfs_check(oldn);
	if (ret != 0)
		goto out;

	/* the directory that will hold the new name */
	strlcpy(npath, newpath, sizeof(npath));
	dir = tfs_get_node(fs, fs_dirname(npath));
	if (!dir) {
		ret = -ENOENT;
		goto out;
	}

	if (!(dir->attr & TFS_ATTR_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}

	ret = tfs_check(dir);
	if (ret != 0)
		goto out;

	/*
	 * POSIX: Cannot rename to a subdirectory of itself
	 */
	n = dir;
	while (n != fs->root) {
		if (n == oldn) {
			ret = -EINVAL;
			goto out;
		}
		n = n->parent;
	}

	if (fspath_isdir(newpath) && !(oldn->attr & TFS_ATTR_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}

	/* an entry may already sit at the new name, and it has to go */
	newn = tfs_get_node(fs, newpath);
	if (newn) {
		if (newn == oldn) {
			ret = 0;
			goto out;
		}

		/* POSIX: Cannot rename file over directory or vice versa */
		if ((oldn->attr & TFS_ATTR_DIR) != (newn->attr & TFS_ATTR_DIR)) {
			ret = (newn->attr & TFS_ATTR_DIR) ? -EISDIR : -ENOTDIR;
			goto out;
		}

		/* POSIX: If both are directories, target must be empty */
		if ((newn->attr & TFS_ATTR_DIR) && !list_empty(&newn->nodes)) {
			ret = -ENOTEMPTY;
			goto out;
		}

		/* mount point cannot be overwritten */
		if (newn->attr & TFS_ATTR_VOL) {
			ret = -EBUSY;
			goto out;
		}

		ret = tfs_check(newn);
		if (ret != 0)
			goto out;

		/* the new name is free now */
		__tfs_del_node(fs, newn);
		tfs_put_node(fs, newn);
		newn = NULL;
	}

	/* Allocate new name */
	strlcpy(npath, newpath, sizeof(npath));
	newname = basename(npath);
	if (fspath_isroot(newname)) {
		ret = -EINVAL;
		goto out;
	}

	name_l = strlen(newname) + 1;
	namebuf = kmalloc(name_l);
	if (!namebuf) {
		ret = -ENOMEM;
		goto out;
	}

	strlcpy(namebuf, newname, name_l);

	/* Perform the rename */
	kfree(oldn->name);
	oldn->name = namebuf;

	old_parent = oldn->parent;
	if (old_parent != dir) {
		/* Detach from old directory list and attach to destination */
		list_del(&oldn->node);
		old_parent->refc--;

		tfs_link_node(dir, oldn);

		oldn->parent = dir;
		dir->refc++;
	}

	fs_update_time(NULL, NULL, &oldn->ctime);

	ret = 0;

out:
	tfs_put_node(fs, dir);
	tfs_put_node(fs, oldn);
	/* the target lookup, when the rename did not take it over */
	tfs_put_node(fs, newn);
	return ret;
}
/*
 * Common open() checks, shared by all tfs-backed pseudo filesystems.
 * The caller must hold fs->lock.
 */
static int __tfs_open_node(struct file *f, struct tfs_node *n)
{
	int flags = f->flags;
	bool want_dir = fs_opendir_requested(f);
	int ret = 0;

	/* O_CREAT | O_EXCL: the entry must not exist, but it does */
	if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
		return -EEXIST;

	if (n->attr & TFS_ATTR_DIR) {
		ret = fs_opendir_prepare(f);
		if (ret != 0)
			return ret;
	} else if (want_dir)
		return -ENOTDIR;

	ret = tfs_check(n);
	if (ret == 0)
		f->fs_priv = n;

	return ret;
}

/*
 * Common create() path for the tfs-backed pseudo filesystems.
 * The caller must hold fs->lock.
 */
int tfs_create(struct file *f)
{
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = NULL;
	int flags = f->flags;
	int ret = 0;

	if (!(flags & O_CREAT))
		return -ENOENT;

	if (fspath_isdir(f->path))
		return -EISDIR;

	if (flags & O_DIRECTORY)
		return -ENOTDIR;

	ret = tfs_make_node(fs, f->path, &n, false);
	if (ret != 0)
		return ret;

	/* the directory holds one reference, the open holds another */
	n->refc++;
	f->fs_priv = n;

	return 0;
}

int tfs_open(struct file *f)
{
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = NULL;
	int ret = 0;

	n = tfs_get_node(fs, f->path);
	if (!n)
		return -ENOENT;

	ret = __tfs_open_node(f, n);
	if (ret != 0)
		tfs_put_node(fs, n);

	return ret;
}

int tfs_close(struct file *f)
{
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = f->fs_priv;

	tfs_lock(fs);
	tfs_put_node(fs, n);
	tfs_unlock(fs);

	return 0;
}

int tfs_unlink(struct file_system *pfs, const char *path)
{
	struct tfs *fs = pfs->priv;
	int ret = -1;

	tfs_lock(fs);
	ret = __tfs_unlink(fs, path);
	tfs_unlock(fs);

	return ret;
}

int tfs_mkdir(struct file_system *pfs, const char *path, mode_t mode)
{
	struct tfs *fs = pfs->priv;
	struct tfs_node *n = NULL;
	int ret = -1;

	tfs_lock(fs);
	ret = tfs_make_node(fs, path, &n, true);
	tfs_unlock(fs);

	return ret;
}

int tfs_rmdir(struct file_system *pfs, const char *path)
{
	struct tfs *fs = pfs->priv;
	int ret = -1;

	tfs_lock(fs);
	ret = __tfs_rmdir(fs, path);
	tfs_unlock(fs);

	return ret;
}

int tfs_rename(struct file_system *pfs, const char *oldpath,
	const char *newpath)
{
	struct tfs *fs = pfs->priv;
	int ret = -1;

	tfs_lock(fs);
	ret = __tfs_rename(fs, oldpath, newpath);
	tfs_unlock(fs);

	return ret;
}

off_t tfs_seekdir(struct file *f, off_t off, int whence)
{
	off_t ret = -EINVAL;
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = f->fs_priv;

	tfs_lock(fs);
	ret = __tfs_seekdir(n, &f->pos, off, whence);
	tfs_unlock(fs);

	return ret;
}

ssize_t tfs_readdir(struct file *f, struct dirent *d, size_t cnt)
{
	ssize_t ret = -1;
	struct tfs *fs = file2tfs(f);
	struct tfs_node *n = f->fs_priv;

	if (!d)
		return -EINVAL;

	tfs_lock(fs);
	ret = __tfs_readdir(n, &f->pos, d, cnt);
	tfs_unlock(fs);

	return ret;
}

void tfs_fill_stat(struct tfs_node *n, struct stat *st)
{
	if (n->attr & TFS_ATTR_DIR)
		st->st_mode = S_IFDIR;
	else
		st->st_mode = S_IFREG;

	st->st_atime = n->atime;
	st->st_mtime = n->mtime;
	st->st_ctime = n->ctime;
}