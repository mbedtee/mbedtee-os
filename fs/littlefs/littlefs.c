// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * littlefs on an MTD volume: fs_volume_{read,write,erase,sync} only.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <fs.h>
#include <trace.h>
#include <kmalloc.h>
#include <mutex.h>
#include <page.h>
#include <uaccess.h>
#include <init.h>

#include <lfs.h>

#define LITTLEFS_READ_SIZE		16
#define LITTLEFS_PROG_SIZE		16
#define LITTLEFS_RNM_DIR		"/.lfs-rnm"
#define LITTLEFS_ASIDE_LEN		(sizeof(LITTLEFS_RNM_DIR) + 16)

/* littlefs needs both sizes to divide the cache (built with -DLFS_NO_ASSERT) */
_Static_assert((CONFIG_LITTLEFS_CACHE_SIZE % LITTLEFS_READ_SIZE) == 0,
	"LITTLEFS_CACHE_SIZE must be a multiple of the read size");
_Static_assert((CONFIG_LITTLEFS_CACHE_SIZE % LITTLEFS_PROG_SIZE) == 0,
	"LITTLEFS_CACHE_SIZE must be a multiple of the program size");
_Static_assert(CONFIG_LITTLEFS_CACHE_SIZE >=
	LITTLEFS_READ_SIZE + LITTLEFS_PROG_SIZE,
	"LITTLEFS_CACHE_SIZE must hold one read and one program");
_Static_assert((CONFIG_LITTLEFS_LOOKAHEAD_SIZE % 8) == 0,
	"LITTLEFS_LOOKAHEAD_SIZE must be a multiple of eight");

/*
 * littlefs hands back its own codes from every entry point. Map them by
 * name: three of the numbers are not this libc's errno (36 is EIDRM here,
 * 39 EL3HLT, 84 ELIBBAD), and an unknown code becomes EIO so no number
 * from lfs.c can ever reach a caller as some other errno's meaning.
 */
static int littlefs_err(int ret)
{
	switch (ret) {
	case LFS_ERR_IO:
		return -EIO;
	case LFS_ERR_CORRUPT:
		return -EIO;
	case LFS_ERR_NOENT:
		return -ENOENT;
	case LFS_ERR_EXIST:
		return -EEXIST;
	case LFS_ERR_NOTDIR:
		return -ENOTDIR;
	case LFS_ERR_ISDIR:
		return -EISDIR;
	case LFS_ERR_NOTEMPTY:
		return -ENOTEMPTY;
	case LFS_ERR_BADF:
		return -EBADF;
	case LFS_ERR_FBIG:
		return -EFBIG;
	case LFS_ERR_INVAL:
		return -EINVAL;
	case LFS_ERR_NOSPC:
		return -ENOSPC;
	case LFS_ERR_NOMEM:
		return -ENOMEM;
	case LFS_ERR_NOATTR:
		return -ENODATA;
	case LFS_ERR_NAMETOOLONG:
		return -ENAMETOOLONG;
	default:
		/* a count or offset passes; an error it has no errno for is EIO */
		return (ret < 0) ? -EIO : ret;
	}
}

/*
 * Every lfs entry point the adapter calls goes through the fence above, so a
 * call added later cannot forget it. The parenthesised name is not followed
 * by '(' so it still reaches the real function, not this macro again.
 */
#define lfs_stat(...)							\
	littlefs_err((lfs_stat)(__VA_ARGS__))
#define lfs_mount(...)							\
	littlefs_err((lfs_mount)(__VA_ARGS__))
#define lfs_format(...)							\
	littlefs_err((lfs_format)(__VA_ARGS__))
#define lfs_unmount(...)						\
	littlefs_err((lfs_unmount)(__VA_ARGS__))
#define lfs_fs_size(...)						\
	littlefs_err((lfs_fs_size)(__VA_ARGS__))
#define lfs_file_open(...)						\
	littlefs_err((lfs_file_open)(__VA_ARGS__))
#define lfs_file_close(...)						\
	littlefs_err((lfs_file_close)(__VA_ARGS__))
#define lfs_file_sync(...)						\
	littlefs_err((lfs_file_sync)(__VA_ARGS__))
#define lfs_file_seek(...)						\
	littlefs_err((lfs_file_seek)(__VA_ARGS__))
#define lfs_file_read(...)						\
	littlefs_err((lfs_file_read)(__VA_ARGS__))
#define lfs_file_write(...)						\
	littlefs_err((lfs_file_write)(__VA_ARGS__))
#define lfs_file_truncate(...)						\
	littlefs_err((lfs_file_truncate)(__VA_ARGS__))
#define lfs_dir_open(...)						\
	littlefs_err((lfs_dir_open)(__VA_ARGS__))
#define lfs_dir_close(...)						\
	littlefs_err((lfs_dir_close)(__VA_ARGS__))
#define lfs_dir_read(...)						\
	littlefs_err((lfs_dir_read)(__VA_ARGS__))
#define lfs_dir_seek(...)						\
	littlefs_err((lfs_dir_seek)(__VA_ARGS__))
#define lfs_mkdir(...)							\
	littlefs_err((lfs_mkdir)(__VA_ARGS__))
#define lfs_remove(...)							\
	littlefs_err((lfs_remove)(__VA_ARGS__))
#define lfs_rename(...)							\
	littlefs_err((lfs_rename)(__VA_ARGS__))

struct littlefs {
	struct lfs lfs;
	struct lfs_config cfg;
	struct fs_volume *vol;
	struct mutex lock;
	struct list_head open_handles;
	unsigned int rename_seq;
	/* bumped by every write, truncate, create, rename and removal */
	unsigned int write_gen;
	/* the block last read, whole: it serves the tags inside it; one is enough */
	uint8_t *cache;
	lfs_block_t cache_block;
	bool cache_valid;
	bool rnm_dir;
};

struct littlefs_handle {
	struct list_head node;
	char *path;
	bool is_dir;
	/* the change count this handle was opened, or last refreshed, at */
	unsigned int gen;
	/* a failed op left the lfs position over bytes it did not report */
	bool drifted;
	lfs_soff_t cursor;
	union {
		struct {
			/* lfs links handles by address: swap slots, never move */
			lfs_file_t slot[2];
			lfs_file_t *live;
		} file;
		lfs_dir_t dir;
	};
};

struct littlefs_path_update {
	struct littlefs_handle *handle;
	char *path;
};

struct littlefs_path_updates {
	struct littlefs_path_update *items;
	size_t count;
};

static struct littlefs *file2littlefs(struct file *f)
{
	return f->fs->priv;
}

/* the VFS mount root is the empty path; littlefs spells it "/" */
static const char *littlefs_path(const char *path)
{
	return (path && path[0]) ? path : "/";
}

static bool littlefs_is_parked(const char *path)
{
	return strncmp(path, LITTLEFS_RNM_DIR "/",
			sizeof(LITTLEFS_RNM_DIR)) == 0;
}

/* what the volume holds may have changed: every opener has to look again */
static void littlefs_touched(struct littlefs *lfs)
{
	lfs->write_gen++;
}

/* refuse values that would wrap before littlefs sees them */
static bool littlefs_off_valid(off_t off)
{
	return (off >= INT_MIN) && (off <= INT_MAX);
}

/* what a path names now: an LFS_TYPE_*, zero for absent, or an error */
static int littlefs_entry_type(struct littlefs *lfs, const char *path)
{
	struct lfs_info info;
	int ret = 0;

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&lfs->lfs, path, &info);
	if (ret == LFS_ERR_NOENT)
		return 0;
	if (ret != 0)
		return ret;

	return info.type;
}

/* an error may follow a completed first commit: probe the names */
static int littlefs_rename_one(struct littlefs *lfs, const char *from,
		const char *to, bool to_absent, bool *moved)
{
	int ret = 0, from_type = 0, to_type = 0, rm = 0;

	*moved = false;
	ret = lfs_rename(&lfs->lfs, from, to);
	if (ret == 0) {
		*moved = true;
		return 0;
	}

	to_type = littlefs_entry_type(lfs, to);
	if (to_type <= 0)
		return ret;

	from_type = littlefs_entry_type(lfs, from);
	if (from_type < 0)
		return ret;

	if (to_absent || (from_type == 0)) {
		if (from_type > 0) {
			/*
			 * The destination copy is complete but the source
			 * entry stayed: put the destination back as it was
			 * and let the caller keep the source path.  Removing
			 * the source instead would report a move that the
			 * old name contradicts.
			 */
			rm = lfs_remove(&lfs->lfs, to);
			if ((rm != 0) && (rm != LFS_ERR_NOENT)) {
				WMSG("littlefs: %s -> %s: undo %s: %d\n",
					from, to, to, rm);
				return rm;
			}
			return ret;
		}
		*moved = true;
		WMSG("littlefs: %s -> %s moved despite %d\n", from, to, ret);
		return 0;
	}

	return ret;
}

static int littlefs_read_cb(const struct lfs_config *c, lfs_block_t block,
		lfs_off_t off, void *buffer, lfs_size_t size)
{
	struct littlefs *lfs = c->context;
	uint64_t base = (uint64_t)block * c->block_size;
	int ret = 0;

	/* without the block cache the medium is read as it is asked for */
	if (!lfs->cache)
		return fs_volume_read(lfs->vol, base + off, buffer, size);

	if (!lfs->cache_valid || (lfs->cache_block != block)) {
		ret = fs_volume_read(lfs->vol, base, lfs->cache,
			c->block_size);
		if (ret != 0) {
			lfs->cache_valid = false;
			return ret;
		}

		lfs->cache_block = block;
		lfs->cache_valid = true;
	}

	memcpy(buffer, lfs->cache + off, size);

	return 0;
}

static int littlefs_prog_cb(const struct lfs_config *c, lfs_block_t block,
		lfs_off_t off, const void *buffer, lfs_size_t size)
{
	struct littlefs *lfs = c->context;
	uint64_t pos = (uint64_t)block * c->block_size + off;

	/* the cached copy of this block is older than what is being written */
	if (lfs->cache_valid && (lfs->cache_block == block))
		lfs->cache_valid = false;

	return fs_volume_write(lfs->vol, pos, buffer, size);
}

static int littlefs_erase_cb(const struct lfs_config *c, lfs_block_t block)
{
	struct littlefs *lfs = c->context;
	uint64_t pos = (uint64_t)block * c->block_size;

	if (lfs->cache_valid && (lfs->cache_block == block))
		lfs->cache_valid = false;

	return fs_volume_erase(lfs->vol, pos, c->block_size);
}

static int littlefs_sync_cb(const struct lfs_config *c)
{
	struct littlefs *lfs = c->context;

	return fs_volume_sync(lfs->vol);
}

/* blank: every byte reads back as erased; scanned in page-sized chunks */
#define LITTLEFS_BLANK_SMALL	512

static bool littlefs_blank_scan(struct littlefs *lfs, uint8_t *buf, size_t len)
{
	int ret = 0;
	uint64_t off = 0;
	size_t i = 0, n = 0;

	while (off < lfs->vol->capacity) {
		n = (lfs->vol->capacity - off) < len ?
			(lfs->vol->capacity - off) : len;

		ret = fs_volume_read(lfs->vol, off, buf, n);
		if (ret != 0)
			return false;

		for (i = 0; i < n; i++) {
			if (buf[i] != 0xff)
				return false;
		}

		off += n;
	}

	return true;
}

static bool littlefs_blank_small(struct littlefs *lfs)
{
	uint8_t buf[LITTLEFS_BLANK_SMALL];

	return littlefs_blank_scan(lfs, buf, sizeof(buf));
}

static bool littlefs_blank(struct littlefs *lfs)
{
	uint8_t *buf = NULL;
	bool blank = false;

	buf = kmalloc(PAGE_SIZE);
	if (!buf)
		return littlefs_blank_small(lfs);

	blank = littlefs_blank_scan(lfs, buf, PAGE_SIZE);

	kfree(buf);
	return blank;
}

static bool littlefs_path_is_open(struct littlefs *lfs, const char *path);

/*
 * Remove every parked entry that no handle points at.  At mount nothing is
 * open, so that is every entry; while running it reclaims what a close that
 * could not remove its entry, or a failed park, left behind.  @drop_dir also
 * retires the directory when it ends up empty.
 */
static void littlefs_rnm_clear(struct littlefs *lfs, bool drop_dir)
{
	struct lfs_info info;
	lfs_dir_t dir;
	char path[LITTLEFS_ASIDE_LEN + LFS_NAME_MAX];
	int ret = 0;

	ret = lfs_dir_open(&lfs->lfs, &dir, LITTLEFS_RNM_DIR);
	if (ret != 0) {
		if (ret == LFS_ERR_NOENT)
			lfs->rnm_dir = false;
		return;
	}

	lfs->rnm_dir = true;
	while (lfs_dir_read(&lfs->lfs, &dir, &info) > 0) {
		if (info.type != LFS_TYPE_REG)
			continue;

		snprintf(path, sizeof(path), LITTLEFS_RNM_DIR "/%s",
			info.name);
		if (littlefs_path_is_open(lfs, path))
			continue;

		lfs_remove(&lfs->lfs, path);
	}

	lfs_dir_close(&lfs->lfs, &dir);

	if (drop_dir && (lfs_remove(&lfs->lfs, LITTLEFS_RNM_DIR) == 0))
		lfs->rnm_dir = false;
}

static int littlefs_mount(struct file_system *fs)
{
	int ret = 0;
	struct littlefs *lfs = NULL;
	uint32_t block_size = 0, block_count = 0;

	/* littlefs lives on erase blocks, and only a flash volume has them */
	if (fs->mnt.vol.erasesize == 0)
		return -EINVAL;

	block_size = fs->mnt.vol.erasesize;
	block_count = fs->mnt.vol.capacity / block_size;

	if (block_count < 2)
		return -EINVAL;

	if (block_size % CONFIG_LITTLEFS_CACHE_SIZE)
		return -EINVAL;

	lfs = kzalloc(sizeof(*lfs));
	if (!lfs)
		return -ENOMEM;

	lfs->vol = &fs->mnt.vol;
	mutex_init(&lfs->lock);
	INIT_LIST_HEAD(&lfs->open_handles);

	lfs->cfg.context = lfs;
	lfs->cfg.read = littlefs_read_cb;
	lfs->cfg.prog = littlefs_prog_cb;
	lfs->cfg.erase = littlefs_erase_cb;
	lfs->cfg.sync = littlefs_sync_cb;
	lfs->cfg.read_size = LITTLEFS_READ_SIZE;
	lfs->cfg.prog_size = LITTLEFS_PROG_SIZE;
	lfs->cfg.block_size = block_size;
	lfs->cfg.block_count = block_count;
	lfs->cfg.cache_size = CONFIG_LITTLEFS_CACHE_SIZE;
	lfs->cfg.lookahead_size = CONFIG_LITTLEFS_LOOKAHEAD_SIZE;
	lfs->cfg.block_cycles = CONFIG_LITTLEFS_BLOCK_CYCLES;

	/* a mount without the block cache still works, just reads more */
	lfs->cache = kmalloc(block_size);

	ret = lfs_mount(&lfs->lfs, &lfs->cfg);

	/*
	 * A blank partition is ours to format; anything else is reported.
	 * A read-only mount never formats: the format could not complete,
	 * and the bytes are in any case not this mount's to replace.
	 */
	if ((ret != 0) && IS_ENABLED(CONFIG_LITTLEFS_FORMAT) &&
			fs->mnt.vol.writable && littlefs_blank(lfs)) {
		IMSG("littlefs: %s is blank, formatting\n", fs->mnt.path);

		ret = lfs_format(&lfs->lfs, &lfs->cfg);
		if (ret == 0)
			ret = lfs_mount(&lfs->lfs, &lfs->cfg);
	}

	if (ret != 0) {
		mutex_destroy(&lfs->lock);
		kfree(lfs->cache);
		kfree(lfs);
		return ret;
	}

	fs->priv = lfs;

	/* a parked file is a crash remain, removed when the volume is ours */
	if (fs->mnt.vol.writable)
		littlefs_rnm_clear(lfs, true);

	IMSG("littlefs: %s, %lu blocks of %lu bytes\n",
		fs->mnt.path, (unsigned long)block_count,
		(unsigned long)block_size);

	return 0;
}

static int littlefs_umount(struct file_system *fs)
{
	int ret = 0;
	struct littlefs *lfs = fs->priv;

	if (!lfs)
		return 0;

	mutex_lock(&lfs->lock);
	ret = lfs_unmount(&lfs->lfs);
	mutex_unlock(&lfs->lock);

	mutex_destroy(&lfs->lock);
	kfree(lfs->cache);
	kfree(lfs);
	fs->priv = NULL;

	return ret;
}

static int littlefs_statfs(struct file_system *fs, struct statfs *st)
{
	struct littlefs *lfs = fs->priv;
	lfs_ssize_t used = 0;

	if (!lfs)
		return -ENODEV;

	/* the geometry is fixed at mount */
	st->f_bsize = lfs->cfg.block_size;
	st->f_blocks = lfs->cfg.block_count;

	/*
	 * Taken under the lock on every call, so a busy mount cannot answer
	 * with a number from long ago. lfs_fs_size() is the only free-block
	 * counter littlefs has; the per-entry tag scan is what it costs, and a
	 * tree walk of our own pays that scan twice.
	 */
	mutex_lock(&lfs->lock);
	used = lfs_fs_size(&lfs->lfs);
	mutex_unlock(&lfs->lock);

	if (used < 0)
		return used;

	/* an open file with uncommitted writes is counted: free comes out
	 * short, never past the volume */
	if ((lfs_size_t)used < st->f_blocks)
		st->f_bfree = st->f_blocks - (lfs_size_t)used;
	else
		st->f_bfree = 0;

	return 0;
}

/* @open adds the one-shot flags; a reopen only repeats access and append */
static int littlefs_flags(struct file *f, bool open)
{
	int flags = 0;

	switch (f->flags & O_ACCMODE) {
	case O_RDONLY:
		flags = LFS_O_RDONLY;
		break;
	case O_WRONLY:
		flags = LFS_O_WRONLY;
		break;
	default:
		flags = LFS_O_RDWR;
		break;
	}

	if (f->flags & O_APPEND)
		flags |= LFS_O_APPEND;

	if (open) {
		if (f->flags & O_CREAT)
			flags |= LFS_O_CREAT;
		if (f->flags & O_EXCL)
			flags |= LFS_O_EXCL;
		if (f->flags & O_TRUNC)
			flags |= LFS_O_TRUNC;
	}

	return flags;
}

/*
 * Uncommitted bytes are invisible to another handle, so a write to a path
 * another handle holds is committed at once.
 */
static bool littlefs_path_shared(struct littlefs *lfs,
		const struct littlefs_handle *self)
{
	struct littlefs_handle *h = NULL;

	list_for_each_entry(h, &lfs->open_handles, node) {
		if ((h == self) || h->is_dir)
			continue;

		if (strcmp(h->path, self->path) == 0)
			return true;
	}

	return false;
}

static int littlefs_sync_path(struct littlefs *lfs, const char *path)
{
	struct littlefs_handle *h = NULL;
	int ret = 0, err = 0;

	list_for_each_entry(h, &lfs->open_handles, node) {
		if (h->is_dir || (strcmp(h->path, path) != 0))
			continue;

		err = lfs_file_sync(&lfs->lfs, h->file.live);
		if ((err != 0) && (ret == 0))
			ret = err;
	}

	return ret;
}

/* open the file @h stands for, and let a truncation reach the volume */
static int littlefs_file_open(struct littlefs *lfs, struct file *f,
		struct littlefs_handle *h, const char *path)
{
	int ret = 0;

	h->file.live = &h->file.slot[0];

	ret = lfs_file_open(&lfs->lfs, h->file.live, path,
		littlefs_flags(f, true));

	/* make O_TRUNC visible now; a failed sync must close the lfs handle */
	if ((ret == 0) && (f->flags & O_TRUNC)) {
		ret = lfs_file_sync(&lfs->lfs, h->file.live);
		if (ret != 0)
			lfs_file_close(&lfs->lfs, h->file.live);
	}

	/* an open that created or emptied the file changed the volume */
	if ((ret == 0) && (f->flags & (O_TRUNC | O_CREAT)))
		littlefs_touched(lfs);

	return ret;
}

static int littlefs_open(struct file *f, mode_t mode, void *arg)
{
	int ret = 0;
	bool is_dir = false;
	size_t pathlen = 0;
	struct lfs_info info;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = NULL;
	const char *path = littlefs_path(f->path);

	h = kzalloc(sizeof(*h));
	if (!h)
		return -ENOMEM;

	pathlen = strlen(path) + 1;
	h->path = kmalloc(pathlen);
	if (!h->path) {
		kfree(h);
		return -ENOMEM;
	}
	memcpy(h->path, path, pathlen);

	mutex_lock(&lfs->lock);

	/* a handle already open here holds bytes this one has to see */
	ret = littlefs_sync_path(lfs, path);
	if (ret != 0)
		goto out;

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&lfs->lfs, path, &info);
	if ((ret != 0) && (ret != LFS_ERR_NOENT))
		goto out;

	is_dir = (ret == 0) && (info.type == LFS_TYPE_DIR);

	/* a directory is reached read only, and its entry has to exist */
	if (is_dir && ((f->flags & O_ACCMODE) != O_RDONLY)) {
		ret = -EISDIR;
		goto out;
	}

	/* the caller may ask for a directory and nothing else */
	if (!is_dir && (f->flags & O_DIRECTORY)) {
		ret = -ENOTDIR;
		goto out;
	}

	h->is_dir = is_dir;
	if (is_dir)
		ret = lfs_dir_open(&lfs->lfs, &h->dir, path);
	else
		ret = littlefs_file_open(lfs, f, h, path);

	if (ret == 0) {
		if (is_dir)
			f->flags |= O_DIRECTORY;
		h->gen = lfs->write_gen;
		list_add_tail(&h->node, &lfs->open_handles);
	}

out:
	mutex_unlock(&lfs->lock);

	if (ret != 0) {
		kfree(h->path);
		kfree(h);
		return ret;
	}

	f->priv = h;

	return 0;
}

/* is @path still the name of an open handle? caller holds lfs->lock */
static bool littlefs_path_is_open(struct littlefs *lfs, const char *path)
{
	struct littlefs_handle *h = NULL;

	list_for_each_entry(h, &lfs->open_handles, node) {
		if (strcmp(h->path, path) == 0)
			return true;
	}

	return false;
}

static int littlefs_close(struct file *f)
{
	int ret = 0, rm = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h)
		return -EBADF;

	mutex_lock(&lfs->lock);
	list_del(&h->node);
	if (h->is_dir)
		ret = lfs_dir_close(&lfs->lfs, &h->dir);
	else
		ret = lfs_file_close(&lfs->lfs, h->file.live);

	if (littlefs_is_parked(h->path) &&
			!littlefs_path_is_open(lfs, h->path)) {
		rm = lfs_remove(&lfs->lfs, h->path);
		if ((ret == 0) && (rm != 0) && (rm != LFS_ERR_NOENT))
			ret = rm;
		if (lfs->rnm_dir && (rm == 0)) {
			rm = lfs_remove(&lfs->lfs, LITTLEFS_RNM_DIR);
			if (rm == 0)
				lfs->rnm_dir = false;
		}
	}
	mutex_unlock(&lfs->lock);

	kfree(h->path);
	kfree(h);
	f->priv = NULL;

	return ret;
}

/* reopen into the spare slot; the old handle survives a failed open */
static int littlefs_reopen(struct littlefs *lfs, struct file *f,
		struct littlefs_handle *h, lfs_soff_t pos, bool seek)
{
	lfs_file_t *old = h->file.live;
	lfs_file_t *slot = (old == &h->file.slot[0]) ?
		&h->file.slot[1] : &h->file.slot[0];
	int ret = 0;

	ret = lfs_file_open(&lfs->lfs, slot, h->path,
		littlefs_flags(f, false));
	if (ret != 0)
		return ret;

	if (seek) {
		ret = lfs_file_seek(&lfs->lfs, slot, pos, LFS_SEEK_SET);
		if (ret < 0) {
			lfs_file_close(&lfs->lfs, slot);
			return ret;
		}
	}

	h->file.live = slot;
	lfs_file_close(&lfs->lfs, old);

	return 0;
}

/* a seek back would flush and hit the same error: reopen instead */
static int littlefs_rewind(struct littlefs *lfs, struct file *f,
		struct littlefs_handle *h)
{
	int ret = 0;

	if (!h->drifted)
		return 0;

	/* the failed call may have left the position alone */
	if (lfs_file_tell(&lfs->lfs, h->file.live) == h->cursor) {
		h->drifted = false;
		return 0;
	}

	ret = littlefs_reopen(lfs, f, h, h->cursor, true);
	if (ret == 0)
		h->drifted = false;

	return ret;
}

/* the handle's cached size/block map is stale after another writer */
static int littlefs_refresh(struct littlefs *lfs, struct file *f,
		struct littlefs_handle *h)
{
	lfs_soff_t pos = 0;
	struct lfs_info info;
	int ret = 0;

	if (h->gen == lfs->write_gen)
		return 0;

	/* the reopen below drops this object: commit what it still holds */
	if ((f->flags & O_ACCMODE) != O_RDONLY) {
		ret = lfs_file_sync(&lfs->lfs, h->file.live);
		if (ret != 0)
			return ret;
	}

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&lfs->lfs, h->path, &info);
	if ((ret != 0) || (info.type != LFS_TYPE_REG)) {
		/* unlinked: this handle is the only way to the bytes */
		h->gen = lfs->write_gen;
		return 0;
	}

	pos = lfs_file_tell(&lfs->lfs, h->file.live);
	if (pos < 0)
		return pos;

	ret = littlefs_reopen(lfs, f, h, pos, true);
	if (ret == 0)
		h->gen = lfs->write_gen;

	return ret;
}

struct littlefs_buf {
	struct littlefs *littlefs;
	struct lfs_file *file;
};

static ssize_t littlefs_read_chunk(void *ctx, void *buf, size_t len)
{
	struct littlefs_buf *b = ctx;

	return lfs_file_read(&b->littlefs->lfs, b->file, buf, len);
}

static ssize_t littlefs_write_chunk(void *ctx, void *buf, size_t len)
{
	struct littlefs_buf *b = ctx;

	return lfs_file_write(&b->littlefs->lfs, b->file, buf, len);
}

/* @at: read at @off and restore the cursor; otherwise read at the cursor */
static ssize_t littlefs_read_at(struct file *f, void *buf, size_t cnt,
		off_t off, bool at)
{
	lfs_ssize_t ret = 0;
	lfs_soff_t saved = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_buf b = {0};

	if (!h)
		return -EBADF;
	if (h->is_dir)
		return -EISDIR;
	if (at && !littlefs_off_valid(off))
		return -EINVAL;

	/* a zero-length read has nothing to refresh or move */
	if (cnt == 0)
		return 0;

	/* littlefs counts in 32 bits, a larger read would truncate */
	if (cnt > INT_MAX)
		cnt = INT_MAX;

	mutex_lock(&lfs->lock);

	ret = littlefs_rewind(lfs, f, h);
	if (ret != 0)
		goto out;

	/* another handle may have changed the file: see what it left */
	ret = littlefs_refresh(lfs, f, h);
	if (ret != 0)
		goto out;

	saved = lfs_file_tell(&lfs->lfs, h->file.live);

	if (at) {
		ret = lfs_file_seek(&lfs->lfs, h->file.live, off, LFS_SEEK_SET);
		if (ret < 0)
			goto out;
	}

	b.littlefs = lfs;
	b.file = h->file.live;
	ret = xfer_to_caller(buf, cnt, littlefs_read_chunk, &b);

	if (ret < 0) {
		h->drifted = true;
		h->cursor = saved;
	}

	if (at)
		lfs_file_seek(&lfs->lfs, h->file.live, saved, LFS_SEEK_SET);

out:
	mutex_unlock(&lfs->lock);

	return ret;
}

static ssize_t littlefs_read(struct file *f, void *buf, size_t cnt)
{
	return littlefs_read_at(f, buf, cnt, 0, false);
}

static ssize_t littlefs_pread(struct file *f, void *buf, size_t cnt, off_t off)
{
	return littlefs_read_at(f, buf, cnt, off, true);
}

/*
 * @at: write at @off and restore the cursor; otherwise write at the cursor.
 * A writer never refreshes (that would sync what it holds); an O_APPEND
 * handle only reopens to pick up another writer's growth.
 */
static ssize_t littlefs_write_at(struct file *f, const void *buf, size_t cnt,
		off_t off, bool at)
{
	lfs_ssize_t ret = 0, written = 0, err = 0;
	lfs_soff_t saved = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_buf b = {0};

	if (!h)
		return -EBADF;
	if (h->is_dir)
		return -EISDIR;
	if (at && !littlefs_off_valid(off))
		return -EINVAL;

	/* a zero-length write has nothing to reopen or commit */
	if (cnt == 0)
		return 0;

	/* littlefs counts in 32 bits, a larger write would truncate */
	if (cnt > INT_MAX)
		cnt = INT_MAX;

	mutex_lock(&lfs->lock);

	ret = littlefs_rewind(lfs, f, h);
	if (ret != 0)
		goto out;

	/* another O_APPEND writer may have grown the file */
	if (!at && (f->flags & O_APPEND)) {
		ret = littlefs_reopen(lfs, f, h, 0, false);
		if (ret != 0)
			goto out;
	}

	saved = lfs_file_tell(&lfs->lfs, h->file.live);

	if (at) {
		ret = lfs_file_seek(&lfs->lfs, h->file.live, off, LFS_SEEK_SET);
		if (ret < 0)
			goto out;
	}

	b.littlefs = lfs;
	b.file = h->file.live;
	written = xfer_from_caller(buf, cnt, littlefs_write_chunk, &b);
	if (written < 0) {
		h->drifted = true;
		h->cursor = saved;
		ret = written;
	} else {
		littlefs_touched(lfs);
		h->gen = lfs->write_gen;

		/* another handle can only see committed bytes */
		ret = written;
		if (littlefs_path_shared(lfs, h)) {
			err = lfs_file_sync(&lfs->lfs, h->file.live);
			if (err != 0)
				ret = err;
		}
	}

	if (at)
		lfs_file_seek(&lfs->lfs, h->file.live, saved, LFS_SEEK_SET);

out:
	mutex_unlock(&lfs->lock);

	return ret;
}

static ssize_t littlefs_pwrite(struct file *f, const void *buf, size_t cnt,
		off_t off)
{
	return littlefs_write_at(f, buf, cnt, off, true);
}

static ssize_t littlefs_write(struct file *f, const void *buf, size_t cnt)
{
	return littlefs_write_at(f, buf, cnt, 0, false);
}

static off_t littlefs_lseek(struct file *f, off_t offset, int whence)
{
	lfs_soff_t ret = 0;
	int lfs_whence = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h)
		return -EBADF;

	if (!littlefs_off_valid(offset))
		return -EINVAL;

	if (h->is_dir) {
		off_t target = 0;

		if (whence == SEEK_SET)
			target = offset;
		else if (whence == SEEK_CUR)
			target = f->pos + offset;
		else
			return -EINVAL;

		if (target < 0)
			return -EINVAL;

		mutex_lock(&lfs->lock);
		ret = lfs_dir_seek(&lfs->lfs, &h->dir, target);
		mutex_unlock(&lfs->lock);

		if (ret != 0)
			return ret;

		f->pos = target;

		return target;
	}

	switch (whence) {
	case SEEK_SET:
		lfs_whence = LFS_SEEK_SET;
		break;
	case SEEK_CUR:
		lfs_whence = LFS_SEEK_CUR;
		break;
	case SEEK_END:
		lfs_whence = LFS_SEEK_END;
		break;
	default:
		return -EINVAL;
	}

	mutex_lock(&lfs->lock);
	ret = littlefs_rewind(lfs, f, h);
	if (ret == 0)
		ret = lfs_file_seek(&lfs->lfs, h->file.live, offset, lfs_whence);
	mutex_unlock(&lfs->lock);

	return ret;
}

static int littlefs_fsync(struct file *f)
{
	int ret = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h || h->is_dir)
		return -EBADF;

	mutex_lock(&lfs->lock);
	ret = lfs_file_sync(&lfs->lfs, h->file.live);
	mutex_unlock(&lfs->lock);

	return ret;
}

/* suspend has no descriptor to call fsync on */
static int littlefs_flush(struct file_system *fs)
{
	struct littlefs *lfs = fs->priv;
	struct littlefs_handle *h = NULL;
	int ret = 0, err = 0;

	if (!lfs)
		return 0;

	mutex_lock(&lfs->lock);
	list_for_each_entry(h, &lfs->open_handles, node) {
		if (h->is_dir)
			continue;

		err = lfs_file_sync(&lfs->lfs, h->file.live);
		if ((err != 0) && (ret == 0))
			ret = err;
	}

	/* the volume stays under the same lock: no write can slip in between */
	err = fs_volume_sync(lfs->vol);
	if ((err != 0) && (ret == 0))
		ret = err;
	mutex_unlock(&lfs->lock);

	return ret;
}

static int littlefs_ftruncate(struct file *f, off_t length)
{
	int ret = 0;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h || h->is_dir)
		return -EBADF;

	if (!littlefs_off_valid(length))
		return -EINVAL;

	mutex_lock(&lfs->lock);
	ret = lfs_file_truncate(&lfs->lfs, h->file.live, length);
	if (ret == 0) {
		littlefs_touched(lfs);
		h->gen = lfs->write_gen;

		/* another handle can only see committed bytes */
		if (littlefs_path_shared(lfs, h))
			ret = lfs_file_sync(&lfs->lfs, h->file.live);
	}
	mutex_unlock(&lfs->lock);

	return ret;
}

static int littlefs_fstat(struct file *f, struct stat *st)
{
	int ret = 0;
	struct lfs_info info;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!st)
		return -EINVAL;

	mutex_lock(&lfs->lock);

	if (h && h->is_dir) {
		memset(&info, 0, sizeof(info));
		ret = lfs_stat(&lfs->lfs, h->path, &info);
		if (ret == 0) {
			st->st_mode = S_IFDIR;
			st->st_size = 0;
			st->st_blocks = 1;
		}
	} else if (h) {
		/* another handle may have moved the file on: catch up first */
		ret = littlefs_refresh(lfs, f, h);
		if (ret == 0)
			ret = lfs_file_size(&lfs->lfs, h->file.live);

		if (ret >= 0) {
			st->st_mode = S_IFREG;
			st->st_size = ret;
			st->st_blocks = (ret + lfs->cfg.block_size - 1) /
				lfs->cfg.block_size;
			ret = 0;
		}
	} else {
		ret = -EBADF;
	}

	mutex_unlock(&lfs->lock);

	if (ret == 0)
		st->st_blksize = lfs->cfg.block_size;

	return ret;
}

static ssize_t littlefs_readdir(struct file *f, struct dirent *d, size_t cnt)
{
	int ret = 0;
	size_t init_cnt = cnt;
	uint8_t type = 0;
	lfs_soff_t off = 0;
	struct lfs_info info;
	struct littlefs *lfs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h || !h->is_dir)
		return -ENOTDIR;
	if (!d)
		return -EINVAL;

	mutex_lock(&lfs->lock);

	while ((ret = lfs_dir_read(&lfs->lfs, &h->dir, &info)) > 0) {
		if ((strcmp(info.name, ".") == 0) ||
				(strcmp(info.name, "..") == 0))
			continue;

		type = info.type == LFS_TYPE_DIR ? DT_DIR : DT_REG;
		off = lfs_dir_tell(&lfs->lfs, &h->dir);
		if (off < 0) {
			ret = off;
			break;
		}

		ret = fs_format_dirent(&d, &cnt, info.name, type, off);
		if (ret < 0) {
			/* rewind to the entry that did not fit */
			lfs_dir_seek(&lfs->lfs, &h->dir, f->pos);
			break;
		}

		f->pos = off;
	}

	mutex_unlock(&lfs->lock);

	if ((ret < 0) && (init_cnt == cnt))
		return ret;

	return init_cnt - cnt;
}

static int littlefs_mkdir(struct file_system *fs, const char *path, mode_t mode)
{
	int ret = 0;
	struct littlefs *lfs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&lfs->lock);
	ret = lfs_mkdir(&lfs->lfs, path);
	if (ret == 0)
		littlefs_touched(lfs);
	mutex_unlock(&lfs->lock);

	return ret;
}

static int littlefs_rmdir(struct file_system *fs, const char *path)
{
	int ret = 0;
	struct lfs_info info;
	struct littlefs *lfs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&lfs->lock);
	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&lfs->lfs, path, &info);
	if (ret == 0 && info.type != LFS_TYPE_DIR)
		ret = -ENOTDIR;
	else if (ret == 0)
		ret = lfs_remove(&lfs->lfs, path);

	if (ret == 0)
		littlefs_touched(lfs);
	mutex_unlock(&lfs->lock);

	return ret;
}

/* does @path name @old or anything below it? */
static bool littlefs_path_under(const char *path, const char *old,
		size_t oldlen)
{
	return (strncmp(path, old, oldlen) == 0) &&
		((path[oldlen] == '\0') || (path[oldlen] == '/'));
}

static void littlefs_abort_paths(struct littlefs_path_updates *updates)
{
	size_t i = 0;

	for (i = 0; i < updates->count; i++)
		kfree(updates->items[i].path);
	kfree(updates->items);
	updates->items = NULL;
	updates->count = 0;
}

static void littlefs_commit_paths(struct littlefs_path_updates *updates)
{
	size_t i = 0;

	for (i = 0; i < updates->count; i++) {
		kfree(updates->items[i].handle->path);
		updates->items[i].handle->path = updates->items[i].path;
		updates->items[i].path = NULL;
	}

	kfree(updates->items);
	updates->items = NULL;
	updates->count = 0;
}

/* allocate every new path before lfs_rename() touches the entry */
static int littlefs_prepare_paths(struct littlefs *lfs,
		const char *oldpath, const char *newpath,
		struct littlefs_path_updates *updates)
{
	size_t oldlen = strlen(oldpath);
	size_t newlen = strlen(newpath);
	struct littlefs_handle *h = NULL;
	size_t count = 0, i = 0;

	updates->items = NULL;
	updates->count = 0;

	list_for_each_entry(h, &lfs->open_handles, node) {
		if (littlefs_path_under(h->path, oldpath, oldlen))
			count++;
	}

	if (count == 0)
		return 0;

	if (count > (size_t)-1 / sizeof(*updates->items))
		return -ENOMEM;

	updates->items = kzalloc(count * sizeof(*updates->items));
	if (!updates->items)
		return -ENOMEM;

	updates->count = count;
	list_for_each_entry(h, &lfs->open_handles, node) {
		size_t pathlen = 0, taillen = 0;
		char *copy = NULL;

		if (!littlefs_path_under(h->path, oldpath, oldlen))
			continue;

		pathlen = strlen(h->path);
		taillen = pathlen - oldlen;
		copy = kmalloc(newlen + taillen + 1);
		if (!copy) {
			littlefs_abort_paths(updates);
			return -ENOMEM;
		}

		memcpy(copy, newpath, newlen);
		memcpy(copy + newlen, h->path + oldlen, taillen);
		copy[newlen + taillen] = 0;

		updates->items[i].handle = h;
		updates->items[i].path = copy;
		i++;
	}

	return 0;
}

/*
 * lfs_rename() wants the exact entry name: return @path as it stands, or a
 * copy without the trailing separators in @copy.
 */
static const char *littlefs_trim_path(const char *path, char **copy)
{
	size_t len = strlen(path);
	size_t exact = len;

	*copy = NULL;
	while ((len > 1) && (path[len - 1] == '/'))
		len--;

	if (len == exact)
		return path;

	*copy = kmalloc(len + 1);
	if (!*copy)
		return NULL;

	memcpy(*copy, path, len);
	(*copy)[len] = 0;

	return *copy;
}

static char *littlefs_aside_path(struct littlefs *lfs)
{
	struct lfs_info info;
	char *aside = kmalloc(LITTLEFS_ASIDE_LEN);
	unsigned int i = 0;
	int ret = 0;

	if (!aside)
		return NULL;

	if (lfs->rnm_dir)
		littlefs_rnm_clear(lfs, false);

	if (!lfs->rnm_dir) {
		ret = lfs_mkdir(&lfs->lfs, LITTLEFS_RNM_DIR);
		if ((ret != 0) && (ret != LFS_ERR_EXIST)) {
			kfree(aside);
			return NULL;
		}
		lfs->rnm_dir = true;
	}

	for (i = 0; i < 128; i++) {
		snprintf(aside, LITTLEFS_ASIDE_LEN, LITTLEFS_RNM_DIR "/%u",
			lfs->rename_seq++);
		if (lfs_stat(&lfs->lfs, aside, &info) == LFS_ERR_NOENT)
			return aside;
	}

	kfree(aside);
	return NULL;
}

/* one rename with every handle that reaches it pointed at the new name */
static int littlefs_move(struct littlefs *lfs, const char *old,
		const char *new, bool dest_exists)
{
	struct littlefs_path_updates updates = {0};
	bool moved = false;
	int ret = 0;

	/* the entry is about to move: what a handle holds has to be in it */
	ret = littlefs_sync_path(lfs, old);
	if (ret != 0)
		return ret;

	ret = littlefs_prepare_paths(lfs, old, new, &updates);
	if (ret != 0)
		return ret;

	ret = littlefs_rename_one(lfs, old, new, !dest_exists, &moved);
	if (!moved) {
		littlefs_abort_paths(&updates);
		return ret;
	}

	littlefs_commit_paths(&updates);

	return 0;
}

/*
 * Unlink of an open file: park the entry in the aside directory and point the
 * open handles at it, so the last close removes it. Removing it now would
 * free its blocks under the open handle.
 */
static int littlefs_remove_open(struct littlefs *lfs, const char *path)
{
	char *aside = littlefs_aside_path(lfs);
	int ret = 0;

	if (!aside)
		return -ENOMEM;

	ret = littlefs_move(lfs, path, aside, false);

	kfree(aside);
	return ret;
}

static int littlefs_unlink(struct file_system *fs, const char *path)
{
	int ret = 0;
	struct lfs_info info;
	struct littlefs *lfs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&lfs->lock);
	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&lfs->lfs, path, &info);
	if (ret == 0 && info.type == LFS_TYPE_DIR)
		ret = -EISDIR;
	else if (ret == 0 && littlefs_path_is_open(lfs, path))
		ret = littlefs_remove_open(lfs, path);
	else if (ret == 0)
		ret = lfs_remove(&lfs->lfs, path);

	if (ret == 0)
		littlefs_touched(lfs);
	mutex_unlock(&lfs->lock);

	return ret;
}

/* park an open destination in LITTLEFS_RNM_DIR, then move source over it */
static int littlefs_replace_open(struct littlefs *lfs, const char *old,
		const char *new)
{
	struct littlefs_path_updates target = {0};
	struct littlefs_path_updates source = {0};
	bool target_moved = false, source_moved = false, restored = false;
	int ret = 0, rollback = 0, rm = 0, type = 0;
	char *aside = littlefs_aside_path(lfs);

	if (!aside)
		return -ENOMEM;

	ret = littlefs_prepare_paths(lfs, new, aside, &target);
	if (ret != 0)
		goto out;
	ret = littlefs_prepare_paths(lfs, old, new, &source);
	if (ret != 0)
		goto out;

	ret = littlefs_rename_one(lfs, new, aside, true, &target_moved);
	if (!target_moved)
		goto out;

	/* a failed lfs_rename may have left @new behind as a duplicate */
	type = littlefs_entry_type(lfs, new);
	if (type != 0) {
		rm = (type > 0) ? lfs_remove(&lfs->lfs, new) : type;
		if ((rm != 0) && (rm != LFS_ERR_NOENT)) {
			littlefs_commit_paths(&target);
			/* the path moved without a reopen: refresh next use */
			littlefs_touched(lfs);
			ret = rm;
			goto out;
		}
	}

	ret = littlefs_rename_one(lfs, old, new, true, &source_moved);
	if (!source_moved) {
		littlefs_abort_paths(&source);
		rollback = littlefs_rename_one(lfs, aside, new, true, &restored);
		type = littlefs_entry_type(lfs, aside);
		if (restored) {
			if (type > 0)
				lfs_remove(&lfs->lfs, aside);
			littlefs_abort_paths(&target);
		} else if (type > 0) {
			littlefs_commit_paths(&target);
			/* the path moved without a reopen: refresh next use */
			littlefs_touched(lfs);
			WMSG("littlefs: rollback %s -> %s: %d\n",
				aside, new, rollback);
		}
		goto out;
	}

	littlefs_commit_paths(&source);
	littlefs_commit_paths(&target);

	if (!littlefs_path_is_open(lfs, aside))
		lfs_remove(&lfs->lfs, aside);

out:
	littlefs_abort_paths(&target);
	littlefs_abort_paths(&source);
	kfree(aside);

	return ret;
}

static int littlefs_rename(struct file_system *fs, const char *oldpath,
		const char *newpath)
{
	int ret = 0;
	bool dest_exists = false;
	const char *old = NULL, *new = NULL;
	char *old_copy = NULL, *new_copy = NULL;
	struct littlefs *lfs = fs->priv;
	struct lfs_info sinfo, dinfo;

	old = littlefs_trim_path(littlefs_path(oldpath), &old_copy);
	if (!old) {
		ret = -ENOMEM;
		goto out;
	}

	new = littlefs_trim_path(littlefs_path(newpath), &new_copy);
	if (!new) {
		ret = -ENOMEM;
		goto out;
	}

	mutex_lock(&lfs->lock);

	/* one entry spelled with and without its trailing separator */
	if (strcmp(old, new) == 0)
		goto unlock;

	memset(&sinfo, 0, sizeof(sinfo));
	memset(&dinfo, 0, sizeof(dinfo));

	ret = lfs_stat(&lfs->lfs, old, &sinfo);
	if (ret != 0)
		goto unlock;

	ret = lfs_stat(&lfs->lfs, new, &dinfo);
	if (ret == 0)
		dest_exists = true;
	else if (ret == LFS_ERR_NOENT)
		ret = 0;

	/* only an open regular destination needs parking */
	if ((ret != 0) || (sinfo.type != LFS_TYPE_REG) ||
			(dinfo.type != LFS_TYPE_REG) ||
			!littlefs_path_is_open(lfs, new))
		ret = littlefs_move(lfs, old, new, dest_exists);
	else
		ret = littlefs_replace_open(lfs, old, new);

	if (ret == 0)
		littlefs_touched(lfs);

unlock:
	mutex_unlock(&lfs->lock);

out:
	kfree(old_copy);
	kfree(new_copy);

	return ret;
}

static const struct file_operations littlefs_ops = {
	.open = littlefs_open,
	.close = littlefs_close,
	.read = littlefs_read,
	.write = littlefs_write,
	.pread = littlefs_pread,
	.pwrite = littlefs_pwrite,
	.lseek = littlefs_lseek,
	.fsync = littlefs_fsync,
	.ftruncate = littlefs_ftruncate,
	.fstat = littlefs_fstat,
	.rename = littlefs_rename,
	.unlink = littlefs_unlink,
	.readdir = littlefs_readdir,
	.mkdir = littlefs_mkdir,
	.rmdir = littlefs_rmdir,
};

/*
 * Each process gets its own folder, added by the syscall path (fs_getpath())
 * only: a kernel open (filp_open -> fspath_of()) never prefixes, which is how
 * REEFS reaches the bytes it owns under /tstore.
 */
static struct file_system littlefs_mtd_fs = {
	.name = "littlefs",
	.flags = FS_SRC_MTD | FS_PROC_PREFIX | FS_OPTIONAL,
	.fops = &littlefs_ops,
	.mount = littlefs_mount,
	.umount = littlefs_umount,
	.flush = littlefs_flush,
	.statfs = littlefs_statfs,
};

void littlefs_mount_all(void)
{
	fs_volume_mount_all(&littlefs_mtd_fs);
}

static void __init littlefs_mount_post(void)
{
	fs_type_register(&littlefs_mtd_fs);

	littlefs_mount_all();
}
MODULE_INIT_POST(littlefs_mount_post);
