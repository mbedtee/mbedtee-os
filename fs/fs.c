// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FS framework
 */

#include <fs.h>
#include <fatfs.h>
#include <thread.h>
#include <debugfs.h>
#include <kmalloc.h>

static SPIN_LOCK(__fslock);
static LIST_HEAD(__fslist);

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

	list_for_each_entry_safe(fs, _fs, &__fslist, node) {
		if (!(fs->flags & FS_PROC_PREFIX))
			continue;
		fs_mkdir_at(fs->mnt.path, name, path, FS_PATH_MAX);
	}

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

int fs_mount(struct file_system *fs)
{
	int ret = 0;
	unsigned long flags = 0;
	struct file_system *curr = NULL;
	bool made = false;

	fs_default_ops(fs);

	/* one mount per point */
	spin_lock_irqsave(&__fslock, flags);
	list_for_each_entry(curr, &__fslist, node) {
		if (strcmp(curr->mnt.path, fs->mnt.path) == 0) {
			spin_unlock_irqrestore(&__fslock, flags);
			return -EEXIST;
		}
	}
	spin_unlock_irqrestore(&__fslock, flags);

	ret = fs_volume_setup(fs);
	if (ret != 0)
		return ret;

	if (fs->mount) {
		made = (sys_mkdir(fs->mnt.path, 0700) == 0);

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
			return ret;
		}
	}

	spin_lock_irqsave(&__fslock, flags);
	/* another mount may have taken the point while this one was set up */
	list_for_each_entry(curr, &__fslist, node) {
		if (strcmp(curr->mnt.path, fs->mnt.path) == 0) {
			spin_unlock_irqrestore(&__fslock, flags);
			/* the mount succeeded, so take it down again */
			if (fs->umount)
				fs->umount(fs);
			fs_volume_destroy(&fs->mnt.vol);
			return -EEXIST;
		}
	}
	list_add_tail(&fs->node, &__fslist);
	spin_unlock_irqrestore(&__fslock, flags);

	/* every non privileged process gets its own folder in this mount */
	if ((IS_ENABLED(CONFIG_USER)) &&
		(fs->flags & FS_PROC_PREFIX))
		process_handle_fs(fs->mnt.path);

	return 0;
}

int fs_umount(struct file_system *fs)
{
	int ret = -EINVAL;
	unsigned long flags = 0;
	const char *path = NULL;
	int synced = 0;
	int (*umount_fn)(struct file_system *fs) = NULL;

	if (fs) {
		spin_lock_irqsave(&__fslock, flags);
		if (fs->refc == 0) {
			path = fs->mnt.path;
			list_del(&fs->node);
			umount_fn = fs->umount;
			ret = 0;
		} else {
			ret = -EBUSY;
		}
		spin_unlock_irqrestore(&__fslock, flags);
	}

	if (ret != 0)
		return ret;

	/* cached bytes first, then the FS state, then the volume */
	if (fs->flush)
		fs->flush(fs);

	/* the FS gets to say what its own teardown found */
	if (umount_fn)
		ret = umount_fn(fs);

	synced = fs_volume_sync(&fs->mnt.vol);
	fs_volume_destroy(&fs->mnt.vol);
	sys_rmdir(path);

	return ret != 0 ? ret : synced;
}

/*
 * Does @path land inside the FS mounted at @mnt, and how much of it does the
 * mount point cover? 0 when @path is not below @mnt at all.
 *
 * A bare prefix is not enough, "/blk10" is not inside "/blk1".
 */
static size_t fs_path_match(const char *path, const char *mnt)
{
	size_t mnt_len = strlen(mnt);
	size_t cmp_len = mnt_len;

	/* a relative path skips the mount point's leading '/' */
	if ((path[0] != '/') && (mnt_len > 0) && (mnt[0] == '/')) {
		mnt++;
		cmp_len--;
	}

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

int fs_getpath(struct file_path *p)
{
	char *dst = NULL, *ptr = NULL, *end = NULL;
	struct process *proc = current->proc;
	struct file_system *fs = p->fs;
	size_t mnt_len = strlen(fs->mnt.path);
	size_t prefix_len = 0;
	size_t alloc_len = 0;
	const char *suffix = NULL;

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
	 * For "/ree/file" on mount "/ree", suffix is "/file".
	 */
	suffix = p->path + mnt_len;
	if (p->path[0] != '/' && mnt_len > 0)
		suffix--;

	/* Calculate allocation size conservatively */
	alloc_len = strlen(p->path) + prefix_len + mnt_len + 4;
	if (alloc_len >= FS_PATH_MAX)
		return -ENAMETOOLONG;

	dst = kmalloc(alloc_len);
	if (!dst)
		return -ENOMEM;

	ptr = dst;
	end = dst + alloc_len;

	/* 1. Mount point (e.g. "/ree" or "/") */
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

	FMSG("path %s\n\n", dst);
	p->path = dst;
	return 0;
}

void fs_putpath(struct file_path *p)
{
	kfree(p->path);
}

/*
 * Prepare every mount for a system suspend.
 *
 * Per mount: the FS pushes its own caches out and drops them, then the
 * framework flushes the volume. This runs before the drivers are quiesced,
 * and because the caches are dropped, resuming needs nothing from the FS.
 */
void fs_suspend(void)
{
	struct file_system *fs = NULL;

	list_for_each_entry_reverse(fs, &__fslist, node) {
		if (fs->flush)
			fs->flush(fs);

		if (fs_volume_sync(&fs->mnt.vol) != 0)
			EMSG("%s: volume flush failed\n", fs->mnt.path);
	}
}

#define FS_DEBUGFS_MAX	16

/* left align @s in a field of @width; the kernel printf has no '%-Ns' */
static size_t fs_list_field(char *buf, size_t size, size_t used,
		const char *s, size_t width)
{
	size_t len = strlen(s);
	size_t i = 0;

	for (i = 0; (i < len) || (i < width); i++) {
		if (used + 1 >= size)
			break;

		buf[used++] = (i < len) ? s[i] : ' ';
	}

	buf[used] = '\0';

	return used;
}

static int fs_debugfs_info(struct debugfs_file *d)
{
	/* name, mount point, mode, total, free, RAM image; '-' when absent */
	struct file_system *pinned[FS_DEBUGFS_MAX];
	struct file_system *fs = NULL;
	struct statfs st;
	char line[160], totsz[16], freesz[16], addr[24];
	unsigned long flags = 0;
	size_t used = 0;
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

		used = 0;
		used = fs_list_field(line, sizeof(line), used, fs->name, 8);
		used = fs_list_field(line, sizeof(line), used, fs->mnt.path, 8);
		used = fs_list_field(line, sizeof(line), used,
			(fs->flags & FS_RO) ? "ro" : "rw", 4);
		used = fs_list_field(line, sizeof(line), used, totsz, 9);
		used = fs_list_field(line, sizeof(line), used, freesz, 9);
		fs_list_field(line, sizeof(line), used, addr, 0);

		debugfs_printf(d, "%s\n", line);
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
