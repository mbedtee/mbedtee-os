// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FS framework
 */

#include <fs.h>
#include <fatfs.h>
#include <thread.h>
#include <debugfs.h>
#include <strmisc.h>
#include <kmalloc.h>
#include <volume_dev.h>

static SPIN_LOCK(__fslock);
static LIST_HEAD(__fslist);

/*
 * Serializes table changes against walks that cannot hold the spinlock
 * (the suspend flush, the per-process folders).
 */
static DECLARE_MUTEX(__fsmount_lock);

/*
 * create "<mnt>/<name>" below a mount point. @path is the caller's
 * scratch buffer: this runs while a mount is being set up, and another
 * FS_PATH_MAX buffer on that stack does not fit a 32-bit kernel (usually 4KB).
 */
int fs_mkdir_at(const char *mnt, const char *name, char *path, size_t len)
{
	int n = snprintf(path, len, "%s/%s", mnt, name);

	if ((n < 0) || ((size_t)n >= len))
		return -ENAMETOOLONG;

	return sys_mkdir(path, 0700);
}

/*
 * Every mount with FS_PROC_PREFIX gives a non-privileged process a folder of
 * its own, named after it: this makes the one @name needs in every such mount,
 * so the path fs_getpath() builds for it is a path that exists.
 */
void fs_mkdir_proc(const char *name)
{
	struct file_system *fs = NULL, *_fs = NULL;
	char *path = NULL;

	if (!name)
		return;

	path = kmalloc(FS_PATH_MAX);
	if (!path)
		return;

	mutex_lock(&__fsmount_lock);
	list_for_each_entry_safe(fs, _fs, &__fslist, node) {
		if (!(fs->flags & FS_PROC_PREFIX))
			continue;

		fs_mkdir_at(fs->mnt.path, name, path, FS_PATH_MAX);
	}
	mutex_unlock(&__fsmount_lock);

	kfree(path);
}

/* the plain path helpers are the default, a FS only overrides them */
static void fs_default_ops(struct file_system *fs)
{
	if (!fs->getpath)
		fs->getpath = fs_getpath;
	if (!fs->putpath)
		fs->putpath = fs_putpath;
}

/*
 * Land on a real directory, creating it (and marking it for the teardown)
 * when missing.
 */
static int fs_mount_point(struct file_system *fs, bool *made)
{
	struct stat st;
	int ret = 0;

	/* the root is the tree every other path is resolved through */
	if (fspath_isroot(fs->mnt.path))
		return 0;

	ret = sys_mkdir(fs->mnt.path, 0700);
	if (ret == 0) {
		*made = true;
		return 0;
	}

	if (ret != -EEXIST)
		return ret;

	ret = sys_stat(fs->mnt.path, &st);
	if (ret != 0)
		return ret;

	return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
}

/*
 * Two mounts cannot share a point, nor a storage: each would keep its own
 * idea of what is on it. Caller holds the table lock.
 */
static int fs_conflict_locked(const struct file_system *fs)
{
	uint8_t src = fs_source(fs);
	struct file_system *curr = NULL;

	list_for_each_entry(curr, &__fslist, node) {
		if (strcmp(curr->mnt.path, fs->mnt.path) == 0)
			return -EEXIST;

		if (((src == FS_SRC_MTD) || (src == FS_SRC_BDEV)) &&
			(fs_source(curr) == src) && curr->mnt.dev &&
			(strcmp(curr->mnt.dev, fs->mnt.dev) == 0))
			return -EBUSY;
	}

	return 0;
}

int fs_mount(struct file_system *fs)
{
	int ret = 0;
	unsigned long flags = 0;
	bool made = false;

	if (!fs)
		return -EINVAL;

	fs_default_ops(fs);

	/* the table stays still for every step of a mount, not just the link */
	mutex_lock(&__fsmount_lock);

	spin_lock_irqsave(&__fslock, flags);
	ret = fs_conflict_locked(fs);
	spin_unlock_irqrestore(&__fslock, flags);

	if (ret != 0)
		goto out;

	ret = fs_volume_setup(fs);
	if (ret != 0)
		goto out;

	if (fs->mount) {
		ret = fs_mount_point(fs, &made);
		if (ret != 0) {
			if (!(fs->flags & FS_OPTIONAL))
				EMSG("mount point %s @ %s failed: %d\n",
					fs->name, fs->mnt.path, ret);
			fs_volume_destroy(&fs->mnt.vol);
			goto out;
		}

		ret = fs->mount(fs);
		if (ret != 0) {
			if (!(fs->flags & FS_OPTIONAL))
				EMSG("mount %s @ %s failed\n",
					fs->name, fs->mnt.path);
			/*
			 * Drop the point this mount made: a path with no file
			 * system behind it has to stay absent.
			 */
			if (made)
				sys_rmdir(fs->mnt.path);
			fs_volume_destroy(&fs->mnt.vol);
			goto out;
		}

		/* the point is this mount's to remove, not somebody else's */
		if (made)
			fs->flags |= FS_MNT_MADE;
	}

	/* nothing else changes the table while this holds, so no second look */
	spin_lock_irqsave(&__fslock, flags);
	list_add_tail(&fs->node, &__fslist);
	spin_unlock_irqrestore(&__fslock, flags);

	/* every non privileged process gets its own folder in this mount */
	if ((IS_ENABLED(CONFIG_USER)) &&
		(fs->flags & FS_PROC_PREFIX))
		process_handle_fs(fs->mnt.path);

out:
	mutex_unlock(&__fsmount_lock);

	return ret;
}

int fs_mount_alloc(const struct file_system *tmpl, char *path,
	const char *dev, bool ro)
{
	struct file_system *fs = NULL;
	int ret = 0;

	if (!tmpl || !path)
		return -EINVAL;

	fs = kmalloc(sizeof(*fs));
	if (!fs)
		return -ENOMEM;

	*fs = *tmpl;
	fs->mnt.path = path;
	fs->mnt.dev = dev;
	fs->flags |= FS_MNT_ALLOC;
	if (ro)
		fs->flags |= FS_RO;

	ret = fs_mount(fs);
	if (ret != 0) {
		kfree(fs);
		return ret;
	}

	return 0;
}

/*
 * Take down what fs_mount() built: flush, umount, volume, point, memory.
 */
static int fs_teardown(struct file_system *fs)
{
	const char *path = fs->mnt.path;
	int flushed = 0, synced = 0;
	int ret = 0;

	/* cached bytes first, the volume with them, then the FS state */
	if (fs->flush)
		flushed = fs->flush(fs);

	if (fs->umount)
		ret = fs->umount(fs);

	/* whatever the umount wrote still sits in the volume */
	synced = fs_volume_sync(&fs->mnt.vol);
	fs_volume_destroy(&fs->mnt.vol);

	/* only a point this mount made goes away with it */
	if (fs->flags & FS_MNT_MADE)
		sys_rmdir(path);

	if (fs->flags & FS_MNT_ALLOC) {
		kfree((char *)path);
		kfree(fs);
	}

	if (ret == 0)
		ret = flushed;

	if (ret == 0)
		ret = synced;

	return ret;
}

/*
 * Take @fs off the table; it goes when it has no other holder and nothing
 * is mounted below it.
 */
static int fs_detach_locked(struct file_system *fs)
{
	struct file_system *curr = NULL;
	size_t len = strlen(fs->mnt.path);

	if (fs->refc != 1)
		return -EBUSY;

	/* a mount below this one has to go first */
	list_for_each_entry(curr, &__fslist, node) {
		if ((curr != fs) &&
			(strncmp(curr->mnt.path, fs->mnt.path, len) == 0) &&
			(curr->mnt.path[len] == '/'))
			return -EBUSY;
	}

	fs->refc = 0;
	list_del(&fs->node);

	return 0;
}

/*
 * How much of @path the mount point covers; 0 when it is not below it
 * ("/blk10" is not inside "/blk1").
 */
static size_t fs_path_match(const char *path, const char *mnt)
{
	size_t mnt_len = strlen(mnt);
	size_t cmp_len = fspath_mount_len(path, mnt);

	/* a relative path skips the mount point's leading '/' */
	mnt += mnt_len - cmp_len;

	if (cmp_len == 0)
		return 0;

	if (strncmp(path, mnt, cmp_len) != 0)
		return 0;

	/* the boundary is a separator, or the path ends there */
	if ((path[cmp_len] == '\0') || (path[cmp_len] == '/') ||
		(mnt[cmp_len - 1] == '/'))
		return cmp_len;

	return 0;
}

/* the mount that @path lands in, the longest prefix winning */
static struct file_system *fs_of(const char *path)
{
	struct file_system *fs = NULL, *best_match = NULL;
	size_t best_len = 0, match_len = 0;

	if (!path)
		return NULL;

	list_for_each_entry(fs, &__fslist, node) {
		/*
		 * Longest prefix wins: with "/" and "/cblk0" mounted,
		 * "/cblk0/file" matches "/cblk0", not "/".
		 */
		match_len = fs_path_match(path, fs->mnt.path);
		if (match_len > best_len) {
			best_len = match_len;
			best_match = fs;
		}
	}

	/* a relative path belongs to the first mount, the root */
	if (!best_match && (path[0] != '/'))
		best_match = list_first_entry_or_null(&__fslist,
				struct file_system, node);

	return best_match;
}

/*
 * The deepest mount @path falls under, with one hold taken on it, or NULL
 * when there is no mount at all. While it is held it cannot be taken down.
 */
struct file_system *fs_get(const char *path)
{
	unsigned long flags = 0;
	struct file_system *fs = NULL;

	if (!path)
		return NULL;

	spin_lock_irqsave(&__fslock, flags);
	fs = fs_of(path);
	if (fs)
		fs->refc++;
	spin_unlock_irqrestore(&__fslock, flags);

	return fs;
}

/* the mount at exactly @path, not the deepest mount @path falls under */
struct file_system *fs_get_exact(const char *path)
{
	unsigned long flags = 0;
	struct file_system *fs = NULL;
	bool found = false;

	if (!path)
		return NULL;

	spin_lock_irqsave(&__fslock, flags);
	list_for_each_entry(fs, &__fslist, node) {
		if (strcmp(fs->mnt.path, path) == 0) {
			fs->refc++;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&__fslock, flags);

	return found ? fs : NULL;
}

/* drop the hold fs_get() took; nothing is unmounted when it reaches zero */
void fs_put(struct file_system *fs)
{
	unsigned long flags = 0;

	if (fs) {
		spin_lock_irqsave(&__fslock, flags);
		assert(fs->refc > 0);
		fs->refc--;
		spin_unlock_irqrestore(&__fslock, flags);
	}
}

struct file_system *fs_get_writable(const char *path)
{
	struct file_system *fs = NULL;
	int ret = 0;

	fs = fs_get(path);
	if (!fs)
		return ERR_PTR(-ENOENT);

	ret = fs_chk_writable(fs);
	if (ret != 0) {
		fs_put(fs);
		return ERR_PTR(ret);
	}

	return fs;
}

int fs_umount(struct file_system *fs)
{
	unsigned long flags = 0;
	int ret = 0;

	if (!fs)
		return -EINVAL;

	/* every other path is resolved through the root, so it never goes */
	if (fspath_isroot(fs->mnt.path))
		return -EBUSY;

	/* the unmount is one table change, like the mount it undoes */
	mutex_lock(&__fsmount_lock);
	spin_lock_irqsave(&__fslock, flags);
	ret = fs_detach_locked(fs);
	spin_unlock_irqrestore(&__fslock, flags);

	/*
	 * Keep the table still until storage and point are gone: a mount
	 * that slipped in could open the same device again.
	 */
	if (ret == 0)
		ret = fs_teardown(fs);

	mutex_unlock(&__fsmount_lock);

	return ret;
}

int fs_getpath(struct file_path *p)
{
	char *dst = NULL, *ptr = NULL, *end = NULL;
	struct process *proc = current->proc;
	struct file_system *fs = p->fs;
	size_t mnt_len = strlen(fs->mnt.path);
	size_t prefix_len = 0;
	size_t alloc_len = 0;
	const char *suffix = NULL;
	int ret = 0;

	FMSG("getpath %s\n", p->path);

	/*
	 * Only a mount with FS_PROC_PREFIX carries the name, and
	 * fs_mkdir_proc() makes exactly that folder: the path a process
	 * resolves and the folder that exists answer to the same flag.
	 */
	if ((fs->flags & FS_PROC_PREFIX) && !proc->c->privilege)
		prefix_len = strlen(proc->c->name);

	/*
	 * Calculate suffix: the path relative to the mount point.
	 * For "/ts/file" on mount "/ts", suffix is "/file".
	 */
	suffix = fspath_of(fs, p->path);

	/* Calculate allocation size conservatively */
	alloc_len = strlen(p->path) + prefix_len + mnt_len + 4;
	if (alloc_len >= FS_PATH_MAX)
		return -ENAMETOOLONG;

	dst = kmalloc(alloc_len);
	if (!dst)
		return -ENOMEM;

	ptr = dst;
	end = dst + alloc_len;

	/* 1. Mount point (e.g. "/ts" or "/") */
	ptr += strlcpy(ptr, fs->mnt.path, end - ptr);

	/* 2. Prefix for non-privileged processes */
	if (prefix_len) {
		/* Add separator between mount point and prefix if needed */
		if (ptr > dst && *(ptr - 1) != '/' && ptr < end)
			*ptr++ = '/';
		ptr += strlcpy(ptr, proc->c->name, end - ptr);
	}

	/* 3. Suffix - normalize to avoid double slashes */
	if (ptr > dst && *(ptr - 1) != '/' && suffix[0] != '/' && suffix[0] != '\0') {
		if (ptr < end)
			*ptr++ = '/';
	} else if (ptr > dst && *(ptr - 1) == '/' && suffix[0] == '/') {
		suffix++;
	}
	strlcpy(ptr, suffix, end - ptr);

	ret = path_normalize(dst);
	if (ret != 0) {
		kfree(dst);
		return ret;
	}

	FMSG("path %s\n\n", dst);
	p->path = dst;
	return 0;
}

void fs_putpath(struct file_path *p)
{
	kfree(p->path);
}

/*
 * Last mounted first, like the device walk that follows. A FS with a cache
 * flushes it and the volume under its own lock; one without leaves the
 * volume to the framework; one with no volume at all commits through its
 * own flush. Open raw storage windows hold separate volumes, so they follow.
 */
static int fs_flush_mounts(void)
{
	struct file_system *fs = NULL;
	int ret = 0, err = 0;

	mutex_lock(&__fsmount_lock);

	list_for_each_entry_reverse(fs, &__fslist, node) {
		if (fs->flush)
			err = fs->flush(fs);
		else
			err = fs_volume_sync(&fs->mnt.vol);

		if (err != 0) {
			EMSG("%s: flush failed, %d\n", fs->mnt.path, err);
			if (ret == 0)
				ret = err;
		}
	}

	mutex_unlock(&__fsmount_lock);

	err = volume_dev_sync();
	if (err != 0) {
		EMSG("volume_dev: flush failed, %d\n", err);
		if (ret == 0)
			ret = err;
	}

	return ret;
}

int fs_sync(void)
{
	return fs_flush_mounts();
}

void fs_suspend(void)
{
	fs_flush_mounts();
}

#define FS_DEBUGFS_MAX	16

static int fs_debugfs_info(struct debugfs_file *d)
{
	/* name, mount point, mode, total, free, RAM image; '-' when absent */
	struct file_system *pinned[FS_DEBUGFS_MAX];
	struct file_system *fs = NULL;
	struct statfs st;
	char totsz[16], freesz[16], addr[24];
	unsigned long flags = 0;
	bool more = false;
	int n = 0, i = 0;

	/*
	 * statfs may sleep, so the mounts are pinned under the lock and the
	 * hooks run without it; umount() refuses a mount that has a reference.
	 */
	spin_lock_irqsave(&__fslock, flags);
	list_for_each_entry(fs, &__fslist, node) {
		if ((size_t)n == ARRAY_SIZE(pinned)) {
			more = true;
			break;
		}

		fs->refc++;
		pinned[n++] = fs;
	}
	spin_unlock_irqrestore(&__fslock, flags);

	for (i = 0; i < n; i++) {
		memset(&st, 0, sizeof(st));

		fs = pinned[i];

		if (fs->statfs && (fs->statfs(fs, &st) == 0)) {
			snprintf(totsz, sizeof(totsz), "%08llx",
				(unsigned long long)(st.f_blocks * st.f_bsize));
			snprintf(freesz, sizeof(freesz), "%08llx",
				(unsigned long long)(st.f_bfree * st.f_bsize));
		} else {
			strlcpy(totsz, "-", sizeof(totsz));
			strlcpy(freesz, "-", sizeof(freesz));
		}

		if (fs_source(fs) == FS_SRC_RAM)
			snprintf(addr, sizeof(addr), "%p", fs->mnt.addr);
		else
			strlcpy(addr, "-", sizeof(addr));

		debugfs_printf(d, "%-10s%-8s%-4s%-9s%-9s%s\n", fs->name,
			fs->mnt.path, (fs->flags & FS_RO) ? "ro" : "rw",
			totsz, freesz, addr);
	}

	/* FS_DEBUGFS_MAX entries at most, say when one was left out */
	if (more)
		debugfs_printf(d, "(more than %d mounts)\n", n);

	for (i = 0; i < n; i++)
		fs_put(pinned[i]);

	return 0;
}

static const struct debugfs_fops fs_debugfs_ops = {
	.read = fs_debugfs_info,
	.write = NULL,
};

static void __init fs_debugfs_init(void)
{
	debugfs_create("/mount", &fs_debugfs_ops);
}
MODULE_INIT(fs_debugfs_init);
