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
#include <init.h>
#include <thread.h>
#include <thread_info.h>
#include <uaccess.h>

#include <lfs.h>

#define LITTLEFS_READ_SIZE		16
#define LITTLEFS_PROG_SIZE		16
#define LITTLEFS_RNM_DIR		"/.lfs-rnm"
#define LITTLEFS_ASIDE_LEN		(sizeof(LITTLEFS_RNM_DIR) + 16)
#define LITTLEFS_ZERO_CHUNK		256
#define LITTLEFS_CACHE_SLOTS	4
#define LITTLEFS_ATTR_TIME		0x54

/* a TA write leaves 1/20 of the volume free, a kernel one 8 blocks: a
 * delete or rename can then always commit (littlefs issue #1080) */
#define LITTLEFS_RESERVE_MIN	8u
#define LITTLEFS_RESERVE_DIV	20u
#define LITTLEFS_NEED_META		2
#define LITTLEFS_NEED_MKDIR		6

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
#define lfs_getattr(...)						\
	littlefs_err((lfs_getattr)(__VA_ARGS__))
#define lfs_setattr(...)						\
	littlefs_err((lfs_setattr)(__VA_ARGS__))
#define lfs_file_opencfg(...)					\
	littlefs_err((lfs_file_opencfg)(__VA_ARGS__))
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
#define lfs_file_size(...)						\
	littlefs_err((lfs_file_size)(__VA_ARGS__))
#define lfs_file_truncate(...)					\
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
	/* recent blocks read whole: serves tags and CTZ pointers in one read */
	uint8_t *cache;
	lfs_block_t cache_block[LITTLEFS_CACHE_SLOTS];
	bool cache_valid[LITTLEFS_CACHE_SLOTS];
	bool rnm_dir;
	bool free_upper_valid;
	uint32_t reserve;
	lfs_ssize_t free_est;
	lfs_ssize_t free_upper;
};

struct littlefs_time {
	uint64_t mtime;
	uint64_t ctime;
};

struct littlefs_file {
	lfs_file_t handle;
	struct lfs_file_config cfg;
	struct lfs_attr attr;
	struct littlefs_time time;
	bool time_valid;
};

struct littlefs_handle {
	struct list_head node;
	char *path;
	bool is_dir;
	/* another handle changed the same path and this one must reopen */
	bool stale;
	/* a failed op left the lfs position over bytes it did not report */
	bool drifted;
	lfs_soff_t cursor;
	union {
		struct {
			/* lfs links handles by address: swap slots, never move */
			struct littlefs_file slot[2];
			struct littlefs_file *live;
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

/* internal files sit at the mount root or directly in its ':' namespace */
static bool littlefs_meta_path(const char *path)
{
	const char *slash = NULL;

	if ((path[0] != '/') || (path[1] != ':'))
		return false;
	slash = strchr(path + 2, '/');

	return !slash || (slash[1] == ':');
}

/* another handle changed @path: only its openers have to look again */
static void littlefs_mark_path(struct littlefs *littlefs, const char *path,
		const struct littlefs_handle *self)
{
	struct littlefs_handle *h = NULL;

	list_for_each_entry(h, &littlefs->open_handles, node) {
		if ((h == self) || h->is_dir)
			continue;
		if (strcmp(h->path, path) == 0)
			h->stale = true;
	}
}

/* refuse values that would wrap before littlefs sees them */
static bool littlefs_off_valid(off_t off)
{
	return (off >= INT_MIN) && (off <= INT_MAX);
}

/* extend a file in chunks; lfs_file_write() fills holes one byte at a time */
static int littlefs_zero_fill(struct littlefs *littlefs, lfs_file_t *file,
		off_t count)
{
	static const uint8_t zeros[LITTLEFS_ZERO_CHUNK];
	lfs_ssize_t ret = 0;
	size_t chunk = 0;

	while (count > 0) {
		chunk = count > LITTLEFS_ZERO_CHUNK ?
			LITTLEFS_ZERO_CHUNK : (size_t)count;
		ret = lfs_file_write(&littlefs->lfs, file, zeros, chunk);
		if (ret <= 0)
			return (ret < 0) ? (int)ret : -EIO;
		count -= ret;
	}

	return 0;
}

/* what a path names now: an LFS_TYPE_*, zero for absent, or an error */
static int littlefs_entry_type(struct littlefs *littlefs, const char *path)
{
	struct lfs_info info;
	int ret = 0;

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&littlefs->lfs, path, &info);
	if (ret == LFS_ERR_NOENT)
		return 0;
	if (ret != 0)
		return ret;

	return info.type;
}

/* an error may follow a completed first commit: probe the names */
static int littlefs_rename_one(struct littlefs *littlefs, const char *from,
		const char *to, bool to_absent, bool *moved)
{
	int ret = 0, from_type = 0, to_type = 0, rm = 0;

	*moved = false;
	ret = lfs_rename(&littlefs->lfs, from, to);
	if (ret == 0) {
		*moved = true;
		return 0;
	}

	to_type = littlefs_entry_type(littlefs, to);
	if (to_type <= 0)
		return ret;

	from_type = littlefs_entry_type(littlefs, from);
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
			rm = lfs_remove(&littlefs->lfs, to);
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
	struct littlefs *littlefs = c->context;
	uint64_t base = (uint64_t)block * c->block_size;
	uint32_t slot = block % LITTLEFS_CACHE_SLOTS;
	uint8_t *line = NULL;
	int ret = 0;

	/* without the block cache the medium is read as it is asked for */
	if (!littlefs->cache)
		return fs_volume_read(littlefs->vol, base + off, buffer, size);

	line = littlefs->cache + (size_t)slot * c->block_size;
	if (!littlefs->cache_valid[slot] || (littlefs->cache_block[slot] != block)) {
		ret = fs_volume_read(littlefs->vol, base, line,
			c->block_size);
		if (ret != 0) {
			littlefs->cache_valid[slot] = false;
			return ret;
		}

		littlefs->cache_block[slot] = block;
		littlefs->cache_valid[slot] = true;
	}

	memcpy(buffer, line + off, size);

	return 0;
}

static int littlefs_prog_cb(const struct lfs_config *c, lfs_block_t block,
		lfs_off_t off, const void *buffer, lfs_size_t size)
{
	struct littlefs *littlefs = c->context;
	uint64_t pos = (uint64_t)block * c->block_size + off;
	uint32_t slot = block % LITTLEFS_CACHE_SLOTS;
	int ret = 0;

	ret = fs_volume_write(littlefs->vol, pos, buffer, size);
	if (littlefs->cache && littlefs->cache_valid[slot] &&
	    (littlefs->cache_block[slot] == block)) {
		if (ret == 0)
			memcpy(littlefs->cache + (size_t)slot * c->block_size + off,
				buffer, size);
		else
			littlefs->cache_valid[slot] = false;
	}

	return ret;
}

static int littlefs_erase_cb(const struct lfs_config *c, lfs_block_t block)
{
	struct littlefs *littlefs = c->context;
	uint64_t pos = (uint64_t)block * c->block_size;
	uint32_t slot = block % LITTLEFS_CACHE_SLOTS;

	if (littlefs->cache && littlefs->cache_valid[slot] &&
	    (littlefs->cache_block[slot] == block))
		littlefs->cache_valid[slot] = false;

	return fs_volume_erase(littlefs->vol, pos, c->block_size);
}

static int littlefs_sync_cb(const struct lfs_config *c)
{
	struct littlefs *littlefs = c->context;

	return fs_volume_sync(littlefs->vol);
}

static bool littlefs_privileged(void)
{
	struct thread *th = get_current();
	struct process *proc = th ? th->proc : NULL;

	return proc && proc->c && proc->c->privilege;
}

/* file offset where the CTZ block holding @pos starts (littlefs ctz_index) */
static uint64_t littlefs_ctz_start(const struct littlefs *littlefs, uint64_t pos)
{
	uint64_t b = littlefs->cfg.block_size - 8;
	uint64_t i = pos / b;

	if (i == 0)
		return 0;
	i = (pos - 4 * ((uint64_t)lfs_popc((uint32_t)(i - 1)) + 2)) / b;
	return b * i + 4 * lfs_popc((uint32_t)i);
}

static uint32_t littlefs_need_range(const struct littlefs *littlefs,
		uint64_t branch, uint64_t end)
{
	uint64_t span = 0, start = 0, blocks = 0;
	uint32_t denom = littlefs->cfg.block_size;

	if (denom > 8)
		denom -= 8;
	else
		denom = 1;

	if (end <= branch)
		return LITTLEFS_NEED_META;
	if (branch > 0)
		start = littlefs_ctz_start(littlefs, branch - 1);
	span = end - start;
	blocks = fs_nrblocks(span, denom);
	if (blocks > UINT32_MAX - LITTLEFS_NEED_META)
		return UINT32_MAX;
	return (uint32_t)blocks + LITTLEFS_NEED_META;
}

static uint32_t littlefs_write_need(const struct littlefs *littlefs, off_t pos,
		off_t size, size_t cnt)
{
	uint64_t p = (pos > 0) ? (uint64_t)pos : 0;
	uint64_t s = (size > 0) ? (uint64_t)size : 0;

	return littlefs_need_range(littlefs, min(p, s), max(p + cnt, s));
}

static bool littlefs_reserve_short(lfs_ssize_t est, uint32_t line,
		uint32_t need)
{
	if ((est < 0) || ((uint32_t)est < line))
		return true;
	return ((uint32_t)est - line) < need;
}

static int littlefs_reserve_measure(struct littlefs *littlefs)
{
	lfs_ssize_t used = lfs_fs_size(&littlefs->lfs);

	if (used < 0)
		return used;
	littlefs->free_est = ((lfs_size_t)used >= littlefs->cfg.block_count) ? 0 :
		littlefs->cfg.block_count - (lfs_size_t)used;
	littlefs->free_upper = littlefs->free_est;
	littlefs->free_upper_valid = true;
	return 0;
}

static int littlefs_reserve_take(struct littlefs *littlefs, uint32_t need)
{
	uint32_t line = littlefs_privileged() ?
		LITTLEFS_RESERVE_MIN : littlefs->reserve;
	int ret = 0;

	if (littlefs_reserve_short(littlefs->free_est, line, need)) {
		/* without a free nothing can have restored the reserve */
		if (littlefs->free_upper_valid &&
		    littlefs_reserve_short(littlefs->free_upper, line, need))
			return -ENOSPC;
		ret = littlefs_reserve_measure(littlefs);
		if (ret != 0)
			return ret;
		if (littlefs_reserve_short(littlefs->free_est, line, need))
			return -ENOSPC;
	}

	littlefs->free_est -= (lfs_ssize_t)need;
	return 0;
}

/* a change that can free blocks makes the last measurement stale */
static void littlefs_reserve_changed(struct littlefs *littlefs)
{
	littlefs->free_upper_valid = false;
}

/* count metadata allocations that must go through even near the reserve */
static void littlefs_reserve_note(struct littlefs *littlefs, uint32_t need)
{
	lfs_ssize_t est = littlefs->free_est;

	if (est < 0)
		return;
	est -= need;
	littlefs->free_est = (est < 0) ? 0 : est;
}

static int littlefs_time_load(struct littlefs *littlefs, const char *path,
		struct littlefs_time *t)
{
	int ret = 0;

	ret = lfs_getattr(&littlefs->lfs, path, LITTLEFS_ATTR_TIME, t, sizeof(*t));
	if (ret == -ENODATA) {
		memset(t, 0, sizeof(*t));
		return 0;
	}
	return (ret < 0) ? ret : 0;
}

static void littlefs_time_save(struct littlefs *littlefs, const char *path,
		const struct littlefs_time *t)
{
	int ret = 0;

	ret = lfs_setattr(&littlefs->lfs, path, LITTLEFS_ATTR_TIME, t, sizeof(*t));
	if (ret == 0)
		littlefs_reserve_note(littlefs, LITTLEFS_NEED_META);
	else
		WMSG("littlefs: timestamp %s: %d\n", path, ret);
}

/*
 * @set_mtime: start both times now; otherwise keep mtime and move ctime.
 */
static void littlefs_time_update(struct littlefs *littlefs, const char *path,
		bool set_mtime)
{
	struct littlefs_time t;
	int ret = 0;

	if (set_mtime) {
		t.mtime = fs_now();
		t.ctime = t.mtime;
	} else {
		ret = littlefs_time_load(littlefs, path, &t);
		if (ret != 0) {
			WMSG("littlefs: timestamp %s: %d\n", path, ret);
			return;
		}
		t.ctime = fs_now();
	}

	littlefs_time_save(littlefs, path, &t);
}

/* the root is made by format, not mkdir: give it a time at the first mount */
static void littlefs_time_root_init(struct littlefs *littlefs)
{
	struct littlefs_time t;

	if ((littlefs_time_load(littlefs, "/", &t) == 0) && (t.mtime == 0))
		littlefs_time_update(littlefs, "/", true);
}

/* blank: every byte reads back as erased; scanned in page-sized chunks */
#define LITTLEFS_BLANK_SMALL	512

static bool littlefs_blank_scan(struct littlefs *littlefs, uint8_t *buf, size_t len)
{
	int ret = 0;
	uint64_t off = 0;
	size_t i = 0, n = 0;

	while (off < littlefs->vol->capacity) {
		n = (littlefs->vol->capacity - off) < len ?
			(littlefs->vol->capacity - off) : len;

		ret = fs_volume_read(littlefs->vol, off, buf, n);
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

static bool littlefs_blank_small(struct littlefs *littlefs)
{
	uint8_t buf[LITTLEFS_BLANK_SMALL];

	return littlefs_blank_scan(littlefs, buf, sizeof(buf));
}

static bool littlefs_blank(struct littlefs *littlefs)
{
	uint8_t *buf = NULL;
	bool blank = false;

	buf = kmalloc(PAGE_SIZE);
	if (!buf)
		return littlefs_blank_small(littlefs);

	blank = littlefs_blank_scan(littlefs, buf, PAGE_SIZE);

	kfree(buf);
	return blank;
}

static bool littlefs_path_is_open(struct littlefs *littlefs, const char *path);

/*
 * Remove every parked entry that no handle points at.  At mount nothing is
 * open, so that is every entry; while running it reclaims what a close that
 * could not remove its entry, or a failed park, left behind.  @drop_dir also
 * retires the directory when it ends up empty.
 */
static void littlefs_rnm_clear(struct littlefs *littlefs, bool drop_dir)
{
	struct lfs_info *info = kmalloc(sizeof(*info));
	char *path = kmalloc(LITTLEFS_ASIDE_LEN + LFS_NAME_MAX);
	lfs_dir_t dir;
	int ret = 0;

	if (!info || !path)
		goto out;

	ret = lfs_dir_open(&littlefs->lfs, &dir, LITTLEFS_RNM_DIR);
	if (ret != 0) {
		if (ret == LFS_ERR_NOENT)
			littlefs->rnm_dir = false;
		goto out;
	}

	littlefs->rnm_dir = true;
	littlefs_reserve_changed(littlefs);
	while (lfs_dir_read(&littlefs->lfs, &dir, info) > 0) {
		if (info->type != LFS_TYPE_REG)
			continue;

		snprintf(path, LITTLEFS_ASIDE_LEN + LFS_NAME_MAX,
			LITTLEFS_RNM_DIR "/%s", info->name);
		if (littlefs_path_is_open(littlefs, path))
			continue;

		lfs_remove(&littlefs->lfs, path);
	}

	lfs_dir_close(&littlefs->lfs, &dir);

	if (drop_dir && (lfs_remove(&littlefs->lfs, LITTLEFS_RNM_DIR) == 0))
		littlefs->rnm_dir = false;

out:
	kfree(path);
	kfree(info);
}

static int littlefs_mount(struct file_system *fs)
{
	int ret = 0;
	struct littlefs *littlefs = NULL;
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

	littlefs = kzalloc(sizeof(*littlefs));
	if (!littlefs)
		return -ENOMEM;

	littlefs->vol = &fs->mnt.vol;
	mutex_init(&littlefs->lock);
	INIT_LIST_HEAD(&littlefs->open_handles);
	littlefs->reserve = max(block_count / LITTLEFS_RESERVE_DIV,
			(uint32_t)LITTLEFS_RESERVE_MIN);
	littlefs->reserve = min(littlefs->reserve, block_count / 2);
	littlefs->free_est = -1;
	littlefs->free_upper = -1;

	littlefs->cfg.context = littlefs;
	littlefs->cfg.read = littlefs_read_cb;
	littlefs->cfg.prog = littlefs_prog_cb;
	littlefs->cfg.erase = littlefs_erase_cb;
	littlefs->cfg.sync = littlefs_sync_cb;
	littlefs->cfg.read_size = LITTLEFS_READ_SIZE;
	littlefs->cfg.prog_size = LITTLEFS_PROG_SIZE;
	littlefs->cfg.block_size = block_size;
	littlefs->cfg.block_count = block_count;
	littlefs->cfg.cache_size = CONFIG_LITTLEFS_CACHE_SIZE;
	littlefs->cfg.lookahead_size = CONFIG_LITTLEFS_LOOKAHEAD_SIZE;
	littlefs->cfg.block_cycles = CONFIG_LITTLEFS_BLOCK_CYCLES;

	/* a mount without the block cache still works, just reads more */
	littlefs->cache = kmalloc(block_size * LITTLEFS_CACHE_SLOTS);

	ret = lfs_mount(&littlefs->lfs, &littlefs->cfg);

	/*
	 * A blank partition is ours to format; anything else is reported.
	 * A read-only mount never formats: the format could not complete,
	 * and the bytes are in any case not this mount's to replace.
	 */
	if ((ret != 0) && IS_ENABLED(CONFIG_LITTLEFS_FORMAT) &&
			fs->mnt.vol.writable && littlefs_blank(littlefs)) {
		IMSG("littlefs: %s is blank, formatting\n", fs->mnt.path);

		ret = lfs_format(&littlefs->lfs, &littlefs->cfg);
		if (ret == 0)
			ret = lfs_mount(&littlefs->lfs, &littlefs->cfg);
	}

	if (ret != 0) {
		mutex_destroy(&littlefs->lock);
		kfree(littlefs->cache);
		kfree(littlefs);
		return ret;
	}

	fs->priv = littlefs;

	/* a parked file is a crash remain, removed when the volume is ours */
	if (fs->mnt.vol.writable) {
		littlefs_time_root_init(littlefs);
		littlefs_rnm_clear(littlefs, true);
	}

	IMSG("littlefs: %s, %lu blocks of %lu bytes\n",
		fs->mnt.path, (unsigned long)block_count,
		(unsigned long)block_size);

	return 0;
}

static int littlefs_umount(struct file_system *fs)
{
	int ret = 0;
	struct littlefs *littlefs = fs->priv;

	if (!littlefs)
		return 0;

	mutex_lock(&littlefs->lock);
	ret = lfs_unmount(&littlefs->lfs);
	mutex_unlock(&littlefs->lock);

	mutex_destroy(&littlefs->lock);
	kfree(littlefs->cache);
	kfree(littlefs);
	fs->priv = NULL;

	return ret;
}

static int littlefs_statfs(struct file_system *fs, struct statfs *st)
{
	struct littlefs *littlefs = fs->priv;
	lfs_ssize_t used = 0;

	if (!littlefs)
		return -ENODEV;

	/* the geometry is fixed at mount */
	st->f_bsize = littlefs->cfg.block_size;
	st->f_blocks = littlefs->cfg.block_count;

	/*
	 * Taken under the lock on every call, so a busy mount cannot answer
	 * with a number from long ago. lfs_fs_size() is the only free-block
	 * counter littlefs has; the per-entry tag scan is what it costs, and a
	 * tree walk of our own pays that scan twice.
	 */
	mutex_lock(&littlefs->lock);
	used = lfs_fs_size(&littlefs->lfs);
	mutex_unlock(&littlefs->lock);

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
static bool littlefs_path_shared(struct littlefs *littlefs,
		const struct littlefs_handle *self)
{
	struct littlefs_handle *h = NULL;

	list_for_each_entry(h, &littlefs->open_handles, node) {
		if ((h == self) || h->is_dir)
			continue;

		if (strcmp(h->path, self->path) == 0)
			return true;
	}

	return false;
}

/* prepare one of the two lfs file slots and its timestamp attribute */
static void littlefs_file_slot_init(struct littlefs_file *lf)
{
	lf->cfg.buffer = NULL;
	lf->cfg.attrs = &lf->attr;
	lf->cfg.attr_count = 0;
	lf->attr.type = LITTLEFS_ATTR_TIME;
	lf->attr.buffer = &lf->time;
	lf->attr.size = sizeof(lf->time);
	lf->time_valid = false;
}

static void littlefs_file_touch(struct littlefs_file *lf)
{
	uint64_t now = fs_now();

	lf->time.mtime = now;
	lf->time.ctime = now;
	lf->time_valid = true;
}

/* a successful sync commits any pending timestamp attribute too */
static int littlefs_file_sync(struct littlefs *littlefs, struct littlefs_file *lf)
{
	int ret = 0;

	ret = lfs_file_sync(&littlefs->lfs, &lf->handle);
	if (ret == 0)
		lf->cfg.attr_count = 0;

	return ret;
}

static int littlefs_sync_files(struct littlefs *littlefs, const char *path)
{
	struct littlefs_handle *h = NULL;
	int ret = 0, err = 0;

	list_for_each_entry(h, &littlefs->open_handles, node) {
		if (h->is_dir || (path && (strcmp(h->path, path) != 0)))
			continue;

		err = littlefs_file_sync(littlefs, h->file.live);
		if ((err != 0) && (ret == 0))
			ret = err;
	}

	return ret;
}

/* open the file @h stands for, and let a truncation reach the volume */
static int littlefs_file_open(struct littlefs *littlefs, struct file *f,
		struct littlefs_handle *h, const char *path, bool created)
{
	struct littlefs_file *lf = &h->file.slot[0];
	bool writable = false;
	bool truncate = (f->flags & O_TRUNC) != 0;
	int flags = 0;
	int ret = 0;

	h->file.live = lf;
	littlefs_file_slot_init(lf);
	flags = littlefs_flags(f, true);
	writable = (flags & LFS_O_WRONLY) == LFS_O_WRONLY;

	if (created) {
		littlefs_file_touch(lf);
		if (writable)
			lf->cfg.attr_count = 1;
	}

	ret = lfs_file_opencfg(&littlefs->lfs, &lf->handle, path, flags, &lf->cfg);
	if (ret != 0)
		return ret;

	/* make O_TRUNC visible now; a failed sync must close the lfs handle */
	if (truncate) {
		littlefs_file_touch(lf);
		lf->cfg.attr_count = 1;
		ret = littlefs_file_sync(littlefs, lf);
		if (ret != 0) {
			lfs_file_close(&littlefs->lfs, &lf->handle);
			return ret;
		}
	}

	if (created && !writable)
		littlefs_time_save(littlefs, path, &lf->time);

	if (truncate)
		littlefs_mark_path(littlefs, path, NULL);

	return 0;
}

static int littlefs_open(struct file *f, mode_t mode, void *arg)
{
	int ret = 0;
	bool is_dir = false;
	bool created = false;
	size_t pathlen = 0;
	struct lfs_info info;
	struct littlefs *littlefs = file2littlefs(f);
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

	mutex_lock(&littlefs->lock);

	/* a handle already open here holds bytes this one has to see */
	ret = littlefs_sync_files(littlefs, path);
	if (ret != 0)
		goto out;

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&littlefs->lfs, path, &info);
	if ((ret != 0) && (ret != LFS_ERR_NOENT))
		goto out;

	is_dir = (ret == 0) && (info.type == LFS_TYPE_DIR);

	/* a directory is reached read only, and its entry has to exist */
	if (is_dir) {
		ret = fs_opendir_prepare(f);
		if (ret != 0)
			goto out;
	}

	/* the caller may ask for a directory and nothing else */
	if (!is_dir && fs_opendir_requested(f)) {
		ret = (ret == LFS_ERR_NOENT) ? -ENOENT : -ENOTDIR;
		goto out;
	}

	if (!is_dir && (ret == LFS_ERR_NOENT) && (f->flags & O_CREAT)) {
		created = true;
		if (littlefs_meta_path(path))
			littlefs_reserve_note(littlefs, LITTLEFS_NEED_META);
		else {
			ret = littlefs_reserve_take(littlefs, LITTLEFS_NEED_META);
			if (ret != 0)
				goto out;
		}
	}

	h->is_dir = is_dir;
	if (is_dir)
		ret = lfs_dir_open(&littlefs->lfs, &h->dir, path);
	else
		ret = littlefs_file_open(littlefs, f, h, path, created);

	if (ret == 0) {
		if (!is_dir && (f->flags & O_TRUNC))
			littlefs_reserve_changed(littlefs);
		h->stale = false;
		list_add_tail(&h->node, &littlefs->open_handles);
	}

out:
	mutex_unlock(&littlefs->lock);

	if (ret != 0) {
		kfree(h->path);
		kfree(h);
		return ret;
	}

	f->priv = h;

	return 0;
}

/* is @path still the name of an open handle? caller holds littlefs->lock */
static bool littlefs_path_is_open(struct littlefs *littlefs, const char *path)
{
	struct littlefs_handle *h = NULL;

	list_for_each_entry(h, &littlefs->open_handles, node) {
		if (strcmp(h->path, path) == 0)
			return true;
	}

	return false;
}

static int littlefs_close(struct file *f)
{
	int ret = 0, rm = 0;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;

	if (!h)
		return -EBADF;

	mutex_lock(&littlefs->lock);
	list_del(&h->node);
	if (h->is_dir) {
		ret = lfs_dir_close(&littlefs->lfs, &h->dir);
	} else {
		lf = h->file.live;
		ret = lfs_file_close(&littlefs->lfs, &lf->handle);
	}

	if (littlefs_is_parked(h->path) &&
			!littlefs_path_is_open(littlefs, h->path)) {
		littlefs_reserve_changed(littlefs);
		rm = lfs_remove(&littlefs->lfs, h->path);
		if ((ret == 0) && (rm != 0) && (rm != LFS_ERR_NOENT))
			ret = rm;
		if (littlefs->rnm_dir && (rm == 0)) {
			rm = lfs_remove(&littlefs->lfs, LITTLEFS_RNM_DIR);
			if (rm == 0)
				littlefs->rnm_dir = false;
		}
	}
	mutex_unlock(&littlefs->lock);

	kfree(h->path);
	kfree(h);
	f->priv = NULL;

	return ret;
}

/* reopen into the spare slot; the old handle survives a failed open */
static int littlefs_reopen(struct littlefs *littlefs, struct file *f,
		struct littlefs_handle *h, lfs_soff_t pos, bool seek)
{
	struct littlefs_file *old = h->file.live;
	struct littlefs_file *slot = NULL;
	int ret = 0;

	slot = (old == &h->file.slot[0]) ? &h->file.slot[1] :
		&h->file.slot[0];
	littlefs_file_slot_init(slot);
	ret = lfs_file_opencfg(&littlefs->lfs, &slot->handle, h->path,
		littlefs_flags(f, false), &slot->cfg);
	if (ret != 0)
		return ret;

	if (seek) {
		ret = lfs_file_seek(&littlefs->lfs, &slot->handle, pos, LFS_SEEK_SET);
		if (ret < 0) {
			lfs_file_close(&littlefs->lfs, &slot->handle);
			return ret;
		}
	}

	h->file.live = slot;
	lfs_file_close(&littlefs->lfs, &old->handle);

	return 0;
}

/* a seek back would flush and hit the same error: reopen instead */
static int littlefs_rewind(struct littlefs *littlefs, struct file *f,
		struct littlefs_handle *h)
{
	int ret = 0;

	if (!h->drifted)
		return 0;

	/* the failed call may have left the position alone */
	if (lfs_file_tell(&littlefs->lfs, &h->file.live->handle) == h->cursor) {
		h->drifted = false;
		return 0;
	}

	ret = littlefs_reopen(littlefs, f, h, h->cursor, true);
	if (ret == 0)
		h->drifted = false;

	return ret;
}

/* the handle's cached size/block map is stale after another writer */
static int littlefs_refresh(struct littlefs *littlefs, struct file *f,
		struct littlefs_handle *h)
{
	lfs_soff_t pos = 0;
	struct lfs_info info;
	int ret = 0;

	if (!h->stale)
		return 0;

	/* the reopen below drops this object: commit what it still holds */
	if ((f->flags & O_ACCMODE) != O_RDONLY) {
		ret = littlefs_file_sync(littlefs, h->file.live);
		if (ret != 0)
			return ret;
	}

	memset(&info, 0, sizeof(info));
	ret = lfs_stat(&littlefs->lfs, h->path, &info);
	if ((ret != 0) || (info.type != LFS_TYPE_REG)) {
		/* unlinked: this handle is the only way to the bytes */
		h->stale = false;
		return 0;
	}

	pos = lfs_file_tell(&littlefs->lfs, &h->file.live->handle);
	if (pos < 0)
		return pos;

	ret = littlefs_reopen(littlefs, f, h, pos, true);
	if (ret == 0)
		h->stale = false;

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
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;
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

	mutex_lock(&littlefs->lock);

	ret = littlefs_rewind(littlefs, f, h);
	if (ret != 0)
		goto out;

	/* another handle may have changed the file: see what it left */
	ret = littlefs_refresh(littlefs, f, h);
	if (ret != 0)
		goto out;

	lf = h->file.live;
	saved = lfs_file_tell(&littlefs->lfs, &lf->handle);

	if (at) {
		ret = lfs_file_seek(&littlefs->lfs, &lf->handle, off, LFS_SEEK_SET);
		if (ret < 0)
			goto out;
	}

	b.littlefs = littlefs;
	b.file = &lf->handle;
	ret = xfer_to_caller(buf, cnt, littlefs_read_chunk, &b);

	if (ret < 0) {
		h->drifted = true;
		h->cursor = saved;
	}

	if (at)
		lfs_file_seek(&littlefs->lfs, &lf->handle, saved, LFS_SEEK_SET);

out:
	mutex_unlock(&littlefs->lock);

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
 * An O_APPEND write moves to the end after refresh picked up another
 * writer's growth.
 */
static ssize_t littlefs_write_at(struct file *f, const void *buf, size_t cnt,
		off_t off, bool at)
{
	lfs_ssize_t ret = 0, written = 0, err = 0;
	lfs_soff_t saved = 0, size = 0;
	off_t pos = 0;
	uint32_t need = 0;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;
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

	mutex_lock(&littlefs->lock);

	ret = littlefs_rewind(littlefs, f, h);
	if (ret != 0)
		goto out;

	ret = littlefs_refresh(littlefs, f, h);
	if (ret != 0)
		goto out;

	lf = h->file.live;
	saved = lfs_file_tell(&littlefs->lfs, &lf->handle);
	size = lfs_file_size(&littlefs->lfs, &lf->handle);
	if (size < 0) {
		ret = size;
		goto out;
	}

	pos = at ? off : ((f->flags & O_APPEND) ? size : saved);
	need = littlefs_write_need(littlefs, pos, size, cnt);
	if (littlefs_meta_path(h->path))
		littlefs_reserve_note(littlefs, need);
	else {
		ret = littlefs_reserve_take(littlefs, need);
		if (ret != 0)
			goto out;
	}

	if (at) {
		if (off > size) {
			ret = lfs_file_seek(&littlefs->lfs, &lf->handle,
					size, LFS_SEEK_SET);
			if (ret < 0)
				goto out;
			ret = littlefs_zero_fill(littlefs, &lf->handle,
					off - size);
			if (ret != 0) {
				h->drifted = true;
				h->cursor = saved;
				goto out;
			}
		} else {
			ret = lfs_file_seek(&littlefs->lfs, &lf->handle,
					off, LFS_SEEK_SET);
			if (ret < 0)
				goto out;
		}
	} else if (f->flags & O_APPEND) {
		ret = lfs_file_seek(&littlefs->lfs, &lf->handle,
				size, LFS_SEEK_SET);
		if (ret < 0)
			goto out;
	} else if (saved > size) {
		ret = lfs_file_seek(&littlefs->lfs, &lf->handle,
				size, LFS_SEEK_SET);
		if (ret < 0)
			goto out;
		ret = littlefs_zero_fill(littlefs, &lf->handle, saved - size);
		if (ret != 0) {
			h->drifted = true;
			h->cursor = saved;
			goto out;
		}
	}

	b.littlefs = littlefs;
	b.file = &lf->handle;
	written = xfer_from_caller(buf, cnt, littlefs_write_chunk, &b);
	if (written < 0) {
		h->drifted = true;
		h->cursor = saved;
		ret = written;
	} else {
		if (written > 0) {
			littlefs_file_touch(lf);
			lf->cfg.attr_count = 1;
		}
		littlefs_mark_path(littlefs, h->path, h);
		h->stale = false;

		/* another handle can only see committed bytes */
		ret = written;
		if (littlefs_path_shared(littlefs, h)) {
			err = littlefs_file_sync(littlefs, lf);
			if (err != 0)
				ret = err;
		}
	}

	if (at)
		lfs_file_seek(&littlefs->lfs, &lf->handle, saved, LFS_SEEK_SET);

out:
	mutex_unlock(&littlefs->lock);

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
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;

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

		mutex_lock(&littlefs->lock);
		ret = lfs_dir_seek(&littlefs->lfs, &h->dir, target);
		mutex_unlock(&littlefs->lock);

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

	mutex_lock(&littlefs->lock);
	ret = littlefs_rewind(littlefs, f, h);
	if (ret == 0)
		ret = littlefs_refresh(littlefs, f, h);
	if (ret == 0) {
		lf = h->file.live;
		ret = lfs_file_seek(&littlefs->lfs, &lf->handle, offset,
			lfs_whence);
	}
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_fsync(struct file *f)
{
	int ret = 0;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;

	if (!h)
		return -EBADF;

	mutex_lock(&littlefs->lock);
	if (h->is_dir) {
		/* metadata is committed by mkdir/rename/rmdir; drain the volume */
		ret = fs_volume_sync(littlefs->vol);
	} else {
		ret = littlefs_refresh(littlefs, f, h);
		if (ret == 0) {
			lf = h->file.live;
			ret = littlefs_file_sync(littlefs, lf);
		}
	}
	mutex_unlock(&littlefs->lock);

	return ret;
}

/* suspend has no descriptor to call fsync on */
static int littlefs_flush(struct file_system *fs)
{
	struct littlefs *littlefs = fs->priv;
	int ret = 0, err = 0;

	if (!littlefs)
		return 0;

	mutex_lock(&littlefs->lock);
	ret = littlefs_sync_files(littlefs, NULL);

	/* the volume stays under the same lock: no write can slip in between */
	err = fs_volume_sync(littlefs->vol);
	if ((err != 0) && (ret == 0))
		ret = err;
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_ftruncate(struct file *f, off_t length)
{
	int ret = 0;
	lfs_soff_t size = 0;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;

	if (!h || h->is_dir)
		return -EBADF;

	if (!littlefs_off_valid(length))
		return -EINVAL;

	mutex_lock(&littlefs->lock);
	ret = littlefs_refresh(littlefs, f, h);
	if (ret == 0) {
		lf = h->file.live;
		size = lfs_file_size(&littlefs->lfs, &lf->handle);
		if (size < 0)
			ret = size;
		else if (length > size)
			ret = littlefs_reserve_take(littlefs,
				littlefs_need_range(littlefs, (uint64_t)size,
					(uint64_t)length));
	}
	if (ret == 0)
		ret = lfs_file_truncate(&littlefs->lfs, &lf->handle, length);
	if (ret == 0) {
		if (length != size) {
			littlefs_file_touch(lf);
			lf->cfg.attr_count = 1;
		}
		if (length < size)
			littlefs_reserve_changed(littlefs);
		littlefs_mark_path(littlefs, h->path, h);
		h->stale = false;

		/* another handle can only see committed bytes */
		if (littlefs_path_shared(littlefs, h))
			ret = littlefs_file_sync(littlefs, lf);
	}
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_getattr(struct file *f, uint8_t type, void *buf,
		size_t len)
{
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	int ret = 0;

	if (!h || h->is_dir)
		return -EBADF;
	if (!buf || (len > LFS_ATTR_MAX))
		return -EINVAL;

	mutex_lock(&littlefs->lock);
	ret = lfs_getattr(&littlefs->lfs, h->path, type, buf, len);
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_setattr(struct file *f, uint8_t type, const void *buf,
		size_t len)
{
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	int ret = 0;

	if (!h || h->is_dir)
		return -EBADF;
	if (!buf || (len > LFS_ATTR_MAX))
		return -EINVAL;

	mutex_lock(&littlefs->lock);
	ret = lfs_setattr(&littlefs->lfs, h->path, type, buf, len);
	if (ret == 0)
		littlefs_reserve_note(littlefs, LITTLEFS_NEED_META);
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_fstat(struct file *f, struct stat *st)
{
	int ret = 0;
	lfs_ssize_t size = 0;
	struct littlefs_time t;
	struct lfs_info info;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;
	struct littlefs_file *lf = NULL;

	if (!st)
		return -EINVAL;

	mutex_lock(&littlefs->lock);

	if (h && h->is_dir) {
		memset(&info, 0, sizeof(info));
		ret = lfs_stat(&littlefs->lfs, h->path, &info);
		if (ret == 0) {
			st->st_mode = S_IFDIR;
			st->st_size = 0;
			st->st_blocks = 1;
			ret = littlefs_time_load(littlefs, h->path, &t);
			if (ret == 0) {
				st->st_mtime = t.mtime;
				st->st_ctime = t.ctime;
			}
		}
	} else if (h) {
		/* another handle may have moved the file on: catch up first */
		ret = littlefs_refresh(littlefs, f, h);
		if (ret == 0) {
			lf = h->file.live;
			size = lfs_file_size(&littlefs->lfs, &lf->handle);
			if (size < 0)
				ret = size;
			else {
				st->st_mode = S_IFREG;
				st->st_size = size;
				st->st_blocks = fs_nrblocks(size,
					littlefs->cfg.block_size);
				if (!lf->time_valid) {
					ret = littlefs_time_load(littlefs,
						h->path, &lf->time);
					if (ret == 0)
						lf->time_valid = true;
				}
				if (ret == 0) {
					st->st_mtime = lf->time.mtime;
					st->st_ctime = lf->time.ctime;
				}
			}
		}
	} else {
		ret = -EBADF;
	}

	mutex_unlock(&littlefs->lock);

	if (ret == 0)
		st->st_blksize = littlefs->cfg.block_size;

	return ret;
}

static ssize_t littlefs_readdir(struct file *f, struct dirent *d, size_t cnt)
{
	int ret = 0;
	size_t init_cnt = cnt;
	uint8_t type = 0;
	lfs_soff_t off = 0;
	struct lfs_info info;
	struct littlefs *littlefs = file2littlefs(f);
	struct littlefs_handle *h = f->priv;

	if (!h || !h->is_dir)
		return -ENOTDIR;
	if (!d)
		return -EINVAL;

	mutex_lock(&littlefs->lock);

	while ((ret = lfs_dir_read(&littlefs->lfs, &h->dir, &info)) > 0) {
		if ((strcmp(info.name, ".") == 0) ||
				(strcmp(info.name, "..") == 0))
			continue;

		type = info.type == LFS_TYPE_DIR ? DT_DIR : DT_REG;
		off = lfs_dir_tell(&littlefs->lfs, &h->dir);
		if (off < 0) {
			ret = off;
			break;
		}

		ret = fs_format_dirent(&d, &cnt, info.name, type, off);
		if (ret < 0) {
			/* rewind to the entry that did not fit */
			lfs_dir_seek(&littlefs->lfs, &h->dir, f->pos);
			break;
		}

		f->pos = off;
	}

	mutex_unlock(&littlefs->lock);

	if ((ret < 0) && (init_cnt == cnt))
		return ret;

	return init_cnt - cnt;
}

static int littlefs_mkdir(struct file_system *fs, const char *path, mode_t mode)
{
	int ret = 0, type = 0;
	struct littlefs *littlefs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&littlefs->lock);
	type = littlefs_entry_type(littlefs, path);
	if (type < 0) {
		ret = type;
	} else if (type != 0) {
		ret = LFS_ERR_EXIST;
	} else {
		if (littlefs_meta_path(path)) {
			littlefs_reserve_note(littlefs, LITTLEFS_NEED_META);
			ret = 0;
		} else {
			ret = littlefs_reserve_take(littlefs, LITTLEFS_NEED_MKDIR);
		}
		if (ret == 0)
			ret = lfs_mkdir(&littlefs->lfs, path);
		if (ret == 0)
			littlefs_time_update(littlefs, path, true);
	}
	mutex_unlock(&littlefs->lock);

	return ret;
}

static int littlefs_rmdir(struct file_system *fs, const char *path)
{
	int ret = 0, type = 0;
	struct littlefs *littlefs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&littlefs->lock);
	type = littlefs_entry_type(littlefs, path);
	if (type < 0)
		ret = type;
	else if (type == 0)
		ret = -ENOENT;
	else if (type != LFS_TYPE_DIR)
		ret = -ENOTDIR;
	else
		ret = lfs_remove(&littlefs->lfs, path);
	if (ret == 0)
		littlefs_reserve_changed(littlefs);

	mutex_unlock(&littlefs->lock);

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
	struct littlefs_handle *h = NULL;
	size_t i = 0;

	for (i = 0; i < updates->count; i++) {
		h = updates->items[i].handle;
		kfree(h->path);
		h->path = updates->items[i].path;
		h->stale = true;
		updates->items[i].path = NULL;
	}

	kfree(updates->items);
	updates->items = NULL;
	updates->count = 0;
}

/* allocate every new path before lfs_rename() touches the entry */
static int littlefs_prepare_paths(struct littlefs *littlefs,
		const char *oldpath, const char *newpath,
		struct littlefs_path_updates *updates)
{
	size_t oldlen = strlen(oldpath);
	size_t newlen = strlen(newpath);
	struct littlefs_handle *h = NULL;
	size_t count = 0, i = 0;

	updates->items = NULL;
	updates->count = 0;
	list_for_each_entry(h, &littlefs->open_handles, node) {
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
	list_for_each_entry(h, &littlefs->open_handles, node) {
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
	size_t exact = strlen(path);
	size_t len = fspath_trimmed_len(path);

	*copy = NULL;
	if (len == exact)
		return path;

	*copy = kmalloc(len + 1);
	if (!*copy)
		return NULL;

	memcpy(*copy, path, len);
	(*copy)[len] = 0;

	return *copy;
}

static char *littlefs_aside_path(struct littlefs *littlefs)
{
	struct lfs_info *info = kmalloc(sizeof(*info));
	char *aside = kmalloc(LITTLEFS_ASIDE_LEN);
	unsigned int i = 0;
	int ret = 0;

	if (!info || !aside)
		goto err;

	if (littlefs->rnm_dir)
		littlefs_rnm_clear(littlefs, false);

	if (!littlefs->rnm_dir) {
		ret = lfs_mkdir(&littlefs->lfs, LITTLEFS_RNM_DIR);
		if ((ret != 0) && (ret != LFS_ERR_EXIST))
			goto err;
		littlefs->rnm_dir = true;
	}

	for (i = 0; i < 128; i++) {
		snprintf(aside, LITTLEFS_ASIDE_LEN, LITTLEFS_RNM_DIR "/%u",
			littlefs->rename_seq++);
		if (lfs_stat(&littlefs->lfs, aside, info) == LFS_ERR_NOENT) {
			kfree(info);
			return aside;
		}
	}

err:
	kfree(aside);
	kfree(info);
	return NULL;
}

/* one rename with every handle that reaches it pointed at the new name */
static int littlefs_move(struct littlefs *littlefs, const char *old,
		const char *new, bool dest_exists)
{
	struct littlefs_path_updates updates = {0};
	bool moved = false;
	int ret = 0;

	/* the entry is about to move: what a handle holds has to be in it */
	ret = littlefs_sync_files(littlefs, old);
	if (ret != 0)
		return ret;

	ret = littlefs_prepare_paths(littlefs, old, new, &updates);
	if (ret != 0)
		return ret;

	ret = littlefs_rename_one(littlefs, old, new, !dest_exists, &moved);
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
static int littlefs_remove_open(struct littlefs *littlefs, const char *path)
{
	char *aside = littlefs_aside_path(littlefs);
	int ret = 0;

	if (!aside)
		return -ENOMEM;

	ret = littlefs_move(littlefs, path, aside, false);

	kfree(aside);
	return ret;
}

static int littlefs_unlink(struct file_system *fs, const char *path)
{
	int ret = 0, type = 0;
	struct littlefs *littlefs = fs->priv;

	path = littlefs_path(path);

	mutex_lock(&littlefs->lock);
	type = littlefs_entry_type(littlefs, path);
	if (type < 0)
		ret = type;
	else if (type == 0)
		ret = -ENOENT;
	else if (type == LFS_TYPE_DIR)
		ret = -EISDIR;
	else if (littlefs_path_is_open(littlefs, path))
		ret = littlefs_remove_open(littlefs, path);
	else
		ret = lfs_remove(&littlefs->lfs, path);
	if (ret == 0)
		littlefs_reserve_changed(littlefs);

	mutex_unlock(&littlefs->lock);

	return ret;
}

/* park an open destination in LITTLEFS_RNM_DIR, then move source over it */
static int littlefs_replace_open(struct littlefs *littlefs, const char *old,
		const char *new)
{
	struct littlefs_path_updates target = {0};
	struct littlefs_path_updates source = {0};
	bool target_moved = false, source_moved = false, restored = false;
	int ret = 0, rollback = 0, rm = 0, type = 0;
	char *aside = littlefs_aside_path(littlefs);

	if (!aside)
		return -ENOMEM;

	ret = littlefs_prepare_paths(littlefs, new, aside, &target);
	if (ret != 0)
		goto out;
	ret = littlefs_prepare_paths(littlefs, old, new, &source);
	if (ret != 0)
		goto out;

	ret = littlefs_rename_one(littlefs, new, aside, true, &target_moved);
	if (!target_moved)
		goto out;

	/* a failed lfs_rename may have left @new behind as a duplicate */
	type = littlefs_entry_type(littlefs, new);
	if (type != 0) {
		rm = (type > 0) ? lfs_remove(&littlefs->lfs, new) : type;
		if ((rm != 0) && (rm != LFS_ERR_NOENT)) {
			littlefs_commit_paths(&target);
			ret = rm;
			goto out;
		}
	}

	ret = littlefs_rename_one(littlefs, old, new, true, &source_moved);
	if (!source_moved) {
		littlefs_abort_paths(&source);
		rollback = littlefs_rename_one(littlefs, aside, new, true, &restored);
		type = littlefs_entry_type(littlefs, aside);
		if (restored) {
			if (type > 0)
				lfs_remove(&littlefs->lfs, aside);
			littlefs_abort_paths(&target);
		} else if (type > 0) {
			littlefs_commit_paths(&target);
			WMSG("littlefs: rollback %s -> %s: %d\n",
				aside, new, rollback);
		}
		goto out;
	}

	littlefs_commit_paths(&source);
	littlefs_commit_paths(&target);

	if (!littlefs_path_is_open(littlefs, aside))
		lfs_remove(&littlefs->lfs, aside);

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
	bool old_is_reg = false;
	bool new_is_reg = false;
	const char *old = NULL, *new = NULL;
	char *old_copy = NULL, *new_copy = NULL;
	struct littlefs *littlefs = fs->priv;
	struct lfs_info *info = kmalloc(sizeof(*info));

	if (!info)
		return -ENOMEM;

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

	mutex_lock(&littlefs->lock);

	/* one entry spelled with and without its trailing separator */
	if (strcmp(old, new) == 0)
		goto unlock;

	ret = lfs_stat(&littlefs->lfs, old, info);
	if (ret != 0)
		goto unlock;
	old_is_reg = (info->type == LFS_TYPE_REG);

	ret = lfs_stat(&littlefs->lfs, new, info);
	if (ret == 0) {
		dest_exists = true;
		new_is_reg = (info->type == LFS_TYPE_REG);
	} else if (ret == LFS_ERR_NOENT) {
		ret = 0;
	} else {
		goto unlock;
	}

	/* only an open regular destination needs parking */
	littlefs_reserve_note(littlefs, LITTLEFS_NEED_META);
	littlefs_reserve_changed(littlefs);
	if (!dest_exists || !old_is_reg || !new_is_reg ||
			!littlefs_path_is_open(littlefs, new))
		ret = littlefs_move(littlefs, old, new, dest_exists);
	else
		ret = littlefs_replace_open(littlefs, old, new);
	if (ret == 0)
		littlefs_time_update(littlefs, new, false);

unlock:
	mutex_unlock(&littlefs->lock);

out:
	kfree(info);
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
	.getattr = littlefs_getattr,
	.setattr = littlefs_setattr,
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
