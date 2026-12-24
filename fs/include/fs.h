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
#define FS_SRC_MTD		3	/* an MTD device or partition */

#define FS_PROC_PREFIX	(1u << 8)	/* each process gets its own folder */
#define FS_RO			(1u << 9)	/* mount it read only */
#define FS_OPTIONAL		(1u << 10)	/* absent is possible */

/* the framework allocated mount and path; the teardown frees both */
#define FS_MNT_ALLOC	(1u << 11)

/* fs_mount() made the directory, so the teardown removes it */
#define FS_MNT_MADE		(1u << 12)

/*
 * The mount point and, once mounted, the volume behind it. The union is what
 * the mount declared; @dev is never freed on its own.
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
		const char *dev;	/* FS_SRC_BDEV/MTD: device name */
	};
};

struct file_system {
	/*
	 * The type name: the fstype a storage carries, the name sys_mount()
	 * takes, and the label a debug dump shows.
	 */
	const char *name;

	/* mount point, volume and the parameters it was built from */
	struct fs_mnt mnt;

	/* FS private data: a sub-FS, a device, whatever it needs */
	void *priv;

	/* FS entry in the system list */
	struct list_head node;
	/* what can be done with a file of this FS */
	const struct file_operations *fops;

	/* holders using the mount; the table keeps it alive, not this count */
	int refc;
	/* what this mount declared, FS_SRC_* | FS_* */
	uint16_t flags;

	/* FS specific callbacks */
	int (*mount)(struct file_system *fs);
	int (*umount)(struct file_system *fs);
	/*
	 * Push caches and volume out under the FS lock, so no write slips
	 * between the two halves. Leave it out when the volume caches nothing
	 * (RAM, MTD): the framework then syncs the volume. A mount with no
	 * volume of its own (REEFS) commits through this hook.
	 */
	int (*flush)(struct file_system *fs);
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

/* mount-path bytes to skip: a relative path skips its leading '/' */
static inline size_t fspath_mount_len(const char *path, const char *mnt)
{
	size_t len = strlen(mnt);

	if ((*path != '/') && (len > 0) && (mnt[0] == '/'))
		len--;
	return len;
}

/* the path as the FS sees it, with the mount point taken off */
static inline const char *fspath_of(
	struct file_system *fs, const char *path)
{
	return path + fspath_mount_len(path, fs->mnt.path);
}

/* "" or "/": the file system root itself */
static inline bool fspath_isroot(const char *path)
{
	return !path || (path[0] == '\0') ||
		((path[0] == '/') && (path[1] == '\0'));
}

/* path length without the trailing slash: "/a/" -> 2 */
static inline size_t fspath_trimmed_len(const char *path)
{
	size_t len = strlen(path);

	if ((len > 1) && (path[len - 1] == '/'))
		len--;
	return len;
}

/* a path that ends with '/', or is empty, names a directory */
static inline int fspath_isdir(const char *path)
{
	int l = strnlen(path, FS_PATH_MAX);

	return !l || (path[l - 1] == '/');
}

/* validate a directory's open flags and mark the descriptor O_DIRECTORY */
static inline int fs_opendir_prepare(struct file *f)
{
	if (f->flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND))
		return -EISDIR;

	f->flags |= O_DIRECTORY;

	return 0;
}

/* a trailing slash or O_DIRECTORY asks the open for a directory */
static inline bool fs_opendir_requested(const struct file *f)
{
	return fspath_isdir(f->path) || (f->flags & O_DIRECTORY);
}

/* blocks of @blksize bytes that hold @size bytes: ceil(size / blksize) */
static inline uint64_t fs_nrblocks(uint64_t size, uint32_t blksize)
{
	return (size / blksize) + ((size % blksize) != 0);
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

/* current wall-clock time in epoch seconds */
static inline time_t fs_now(void)
{
	time_t tsec = 0;

	get_systime(&tsec, NULL);
	return tsec;
}

/* set every timestamp given to the current time */
static inline void fs_update_time(time_t *atime,
	time_t *mtime, time_t *ctime)
{
	time_t tsec = fs_now();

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

/* mount @fs at the point it names */
int fs_mount(struct file_system *fs);

/*
 * Mount a heap copy of @tmpl at @path; @path stays owned by the mount and is
 * freed with it. On failure the caller keeps @path.
 */
int fs_mount_alloc(const struct file_system *tmpl, char *path,
	const char *dev, bool ro);

/*
 * Take @fs down: hooks, volume, point and memory. The caller holds the only
 * reference and the call consumes it; -EBUSY changes nothing.
 */
int fs_umount(struct file_system *fs);

/* a type a caller may name at run time; storage-backed types only */
void fs_type_register(const struct file_system *tmpl);

/* common FS path handling  */
int fs_getpath(struct file_path *path);
void fs_putpath(struct file_path *path);

/* flush every mount and open raw storage window; return the first error */
int fs_sync(void);

/* push every mount out for a system suspend; the table cannot change */
void fs_suspend(void);

/* reference counter will be increased / decreased */
struct file_system *fs_get(const char *path);

/*
 * The mount @path belongs to, held for the caller, when it allows changes:
 * ERR_PTR(-ENOENT) when there is none, ERR_PTR(-EROFS) when read-only.
 */
struct file_system *fs_get_writable(const char *path);

/* the mount at exactly @path, unlike fs_get() which takes the deepest */
struct file_system *fs_get_exact(const char *path);

void fs_put(struct file_system *fs);

#ifdef __cplusplus
}
#endif

#endif
