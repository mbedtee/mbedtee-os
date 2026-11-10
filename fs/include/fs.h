/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FS framework
 */

#ifndef _FS_H
#define _FS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <errno.h>
#include <string.h>

#include <trace.h>
#include <buddy.h>
#include <mutex.h>
#include <list.h>
#include <file.h>
#include <ktime.h>
#include <defs.h>
#include <dirent.h>
#include <statfs.h>

/*
 * FS_PATH_MAX holds a whole path, mount point and separators included,
 * FS_NAME_MAX a single name component. The path limit leaves room for the
 * longest legal name below a mount point, and is a multiple of 8 so a
 * buffer of it is not padded.
 */
#define FS_PATH_MAX			(384u)
#define FS_NAME_MAX			(256u)

#include <volume.h>

/*
 * Everything a mount declares about itself is one flag word:
 *
 *   low bits   where the bytes come from, FS_SRC_*
 *   high bits  what the framework has to do for it, FS_*
 */
#define FS_SRC_MASK		0x7u
#define FS_SRC_NONE		0	/* the FS brings its own storage */
#define FS_SRC_RAM		1	/* a plain image in memory */
#define FS_SRC_BDEV		2	/* a block device */

#define FS_PROC_PREFIX	(1u << 8)	/* each process gets its own folder */
#define FS_RO			(1u << 9)	/* mount it read only */
/* absence is expected, so a failed mount is not worth a message */
#define FS_OPTIONAL		(1u << 10)

/*
 * The mount point and, once fs_mount() ran, the volume behind it. The union
 * holds what the mount declared: fs_volume_setup() builds the volume from
 * them, and the storage owner keeps reading them (@addr, @dev). The volume,
 * not the file system, owns the latched write-back error.
 */
struct fs_mnt {
	const char *path;	/* mount point */

	/* filled in by fs_mount(), the bytes every FS reads through */
	struct fs_volume vol;

	union {
		struct {
			void *addr;	/* FS_SRC_RAM: the image */
			size_t size;
		};
		struct {
			const char *dev; /* FS_SRC_BDEV: device name */
			uint64_t off;
		};
	};
};

struct file_system {
	/* instance label, for display only */
	const char *name;

	/* what this mount declared, FS_SRC_* | FS_* */
	uint16_t flags;

	/* mount point, volume and the parameters it was built from */
	struct fs_mnt mnt;

	/* FS private data: a sub-FS, a device, whatever it needs */
	void *priv;

	/* FS entry in the system list */
	struct list_head node;
	/* what can be done with a file of this FS */
	const struct file_operations *fops;

	/* FS reference counter */
	int refc;

	/* FS specific callbacks */
	int (*mount)(struct file_system *fs);
	int (*umount)(struct file_system *fs);
	/*
	 * Push this FS's own caches to the volume and drop them; the
	 * framework flushes the volume itself. It cannot fail: a failed
	 * write-back is recorded on the volume and reported from there.
	 */
	void (*flush)(struct file_system *fs);
	/* total and free space on the mount, for statfs() */
	int (*statfs)(struct file_system *fs, struct statfs *st);
	int (*getpath)(struct file_path *path);
	void (*putpath)(struct file_path *path);
};

/* the storage a mount declared, from its flag word */
static inline uint8_t fs_source(const struct file_system *fs)
{
	return fs->flags & FS_SRC_MASK;
}

/*
 * A read-only mount refuses every change before the FS ever sees it, and
 * every layer asks this one helper, so FS_RO can only mean one thing:
 * 0 means the change may go ahead. A file with no filesystem behind it (a
 * pipe, an eventfd, a socket) has nothing to protect and always passes.
 *
 * The framework guards what is writable by definition: open with a write
 * intent (and the write, pwrite and truncate behind that descriptor),
 * rename, unlink, mkdir, rmdir and PROT_WRITE mappings. An ioctl is not,
 * since only the FS knows which of its commands mutate.
 */
static inline int fs_chk_writable(struct file_system *fs)
{
	if (!fs)
		return 0;

	return (fs->flags & FS_RO) ? -EROFS : 0;
}

/* the path as the FS sees it, with the mount point taken off */
static inline const char *fspath_of(
	struct file_system *fs, const char *path)
{
	if (*path != '/')
		path--;

	return path + strlen(fs->mnt.path);
}

/* a path that ends with '/', or is empty, names a directory */
static inline int fspath_isdir(const char *path)
{
	int l = strnlen(path, FS_PATH_MAX);

	return !l || (path[l - 1] == '/');
}

/* the directory part of @path, cut in place; "/" when there is none */
static inline char *fs_dirname(char *path)
{
	int i = 0;
	unsigned int l = 0;

	if (!path || *path == 0)
		return NULL;

	l = strlen(path);

	while (l && (path[l - 1] == '/')) {
		path[l - 1] = 0;
		l--;
	}

	for (i = l - 1; i >= 0; i--) {
		if (path[i] == '/') {
			path[i] = 0;
			break;
		}
	}

	return (i < 0 || *path == 0) ? "/" : path;
}

/*
 * Format one directory entry into a readdir() buffer: the record is rounded up
 * to a long so the next one starts aligned, and the caller's pointer and count
 * are moved past it. Returns the record length, or -ENOSPC when @buflen cannot
 * take it.
 */
static inline ssize_t fs_format_dirent(
	struct dirent **d_ptr, size_t *buflen,
	const char *name, uint8_t type, uint64_t off)
{
	struct dirent *d = *d_ptr;
	size_t name_len = strlen(name);
	size_t reclen = sizeof(struct dirent) + name_len + 1;

	reclen = roundup(reclen, sizeof(long));

	if (reclen > *buflen)
		return -ENOSPC;

	d->d_off = off;
	d->d_reclen = reclen;
	d->d_type = type;
	memcpy(d->d_name, name, name_len);
	d->d_name[name_len] = 0;

	*d_ptr = (struct dirent *)((char *)d + reclen);
	*buflen -= reclen;
	return reclen;
}

/* set every timestamp given to the current time */
static inline void fs_update_time(time_t *atime,
	time_t *mtime, time_t *ctime)
{
	time_t tsec = 0;

	get_systime(&tsec, NULL);

	if (atime)
		*atime = tsec;
	if (mtime)
		*mtime = tsec;
	if (ctime)
		*ctime = tsec;
}

void fs_mkdir_proc(const char *name);
int fs_mkdir_at(const char *mnt, const char *name, char *path, size_t len);

int alloc_kpath(const char *src, struct file_path *p);
int alloc_path(const char *src, struct file_path *p);
void free_path(struct file_path *p);

/* mount / unmount the known FS */
int fs_mount(struct file_system *fs);
int fs_umount(struct file_system *fs);

/* common FS path handling  */
int fs_getpath(struct file_path *path);
void fs_putpath(struct file_path *path);

/* flush every mount and the volume behind it, for a system suspend */
void fs_suspend(void);

/* reference counter will be increased / decreased */
struct file_system *fs_get(const char *path);
void fs_put(struct file_system *fs);

#ifdef __cplusplus
}
#endif

#endif
