// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS backend: where the encrypted files live - the REE over RPC, or a
 * local littlefs over the VFS. One backend is compiled, by REEFS_BACKEND_*.
 */

#ifndef _REEFS_BACKEND_H
#define _REEFS_BACKEND_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include <fs.h>

/*
 * First path component of backend-private objects. No process name can
 * start with ':'.
 */
#define REEFS_BACKEND_NAMESPACE	":reefs"

/* fixed header layout shared by both backends */
#define REEFS_HDR_SIZE		192
#define REEFS_HDR_SLOTS		2

/*
 * The handle, opaque to REEFS: a local volume keeps a kernel file, the RPC
 * backend the daemon's descriptor.
 */
struct reefs_file;

/*
 * Every path is the path of a file inside the REEFS mount, with the mount
 * point taken off: what the VFS hands a file system in the first place. The
 * mount root is empty or "/"; a path below it starts with '/'.
 */
struct reefs_backend_ops {
	/* what the files sit on, for display only */
	const char *name;

	/* first payload byte in a backend file */
	off_t data_offset;

	/*
	 * Can the store answer yet? The REE answers once its daemon runs, a
	 * local volume once it is mounted: reefs_init() probes this until
	 * it holds.
	 */
	bool (*ready)(void);

	/* the handle comes back in @fp; only close() lets it go */
	int (*open)(struct reefs_file **fp, const char *path, int flags);
	int (*close)(struct reefs_file *f);

	/* @len bytes at the absolute offset @off, a short count is an error */
	ssize_t (*pread)(struct reefs_file *f, void *buff, size_t len, off_t off);
	ssize_t (*pwrite)(struct reefs_file *f, const void *buff, size_t len,
			off_t off);
	int (*ftruncate)(struct reefs_file *f, off_t len);

	/* the two header slots: in the file for RPC, as attributes for LFS */
	ssize_t (*read_hdr)(struct reefs_file *f, uint32_t slot, void *buf,
			size_t len);
	int (*write_hdr)(struct reefs_file *f, uint32_t slot, const void *buf,
			size_t len);

	int (*fsync)(struct reefs_file *f);

	int (*opendir)(struct reefs_file **fp, const char *path);
	int (*closedir)(struct reefs_file *f);
	/* fill @d with at most @cnt bytes; @pos is the cursor in and out */
	ssize_t (*readdir)(struct reefs_file *f, struct dirent *d, size_t cnt,
			off_t *pos);
	int (*seekdir)(struct reefs_file *f, off_t off);
	int (*fstat)(struct reefs_file *f, struct stat *st);

	/* the path operations, on the path inside the mount */
	int (*unlink)(const char *path);
	int (*rename)(const char *oldpath, const char *newpath);
	int (*mkdir)(const char *path, mode_t mode);
	int (*rmdir)(const char *path);
};

/* the backend this build compiled; exactly one exists */
extern const struct reefs_backend_ops reefs_backend;

static inline bool reefs_backend_ready(void)
{
	return reefs_backend.ready();
}

static inline int reefs_backend_open(struct reefs_file **fp,
	const char *path, int flags)
{
	return reefs_backend.open(fp, path, flags);
}

static inline int reefs_backend_close(struct reefs_file *f)
{
	return reefs_backend.close(f);
}

static inline ssize_t reefs_backend_pread(struct reefs_file *f, void *buff,
	size_t len, off_t off)
{
	return reefs_backend.pread(f, buff, len, off);
}

static inline ssize_t reefs_backend_pwrite(struct reefs_file *f,
	const void *buff, size_t len, off_t off)
{
	return reefs_backend.pwrite(f, buff, len, off);
}

static inline int reefs_backend_ftruncate(struct reefs_file *f, off_t len)
{
	return reefs_backend.ftruncate(f, len);
}

static inline ssize_t reefs_backend_read_hdr(struct reefs_file *f,
	uint32_t slot, void *buf, size_t len)
{
	return reefs_backend.read_hdr(f, slot, buf, len);
}

static inline int reefs_backend_write_hdr(struct reefs_file *f,
	uint32_t slot, const void *buf, size_t len)
{
	return reefs_backend.write_hdr(f, slot, buf, len);
}

static inline int reefs_backend_fsync(struct reefs_file *f)
{
	return reefs_backend.fsync(f);
}

static inline int reefs_backend_opendir(struct reefs_file **fp,
	const char *path)
{
	return reefs_backend.opendir(fp, path);
}

static inline int reefs_backend_closedir(struct reefs_file *f)
{
	return reefs_backend.closedir(f);
}

static inline ssize_t reefs_backend_readdir(struct reefs_file *f,
	struct dirent *d, size_t cnt, off_t *pos)
{
	return reefs_backend.readdir(f, d, cnt, pos);
}

static inline int reefs_backend_seekdir(struct reefs_file *f, off_t off)
{
	return reefs_backend.seekdir(f, off);
}

static inline int reefs_backend_fstat(struct reefs_file *f, struct stat *st)
{
	return reefs_backend.fstat(f, st);
}

static inline int reefs_backend_unlink(const char *path)
{
	return reefs_backend.unlink(path);
}

static inline int reefs_backend_rename(const char *oldpath,
	const char *newpath)
{
	return reefs_backend.rename(oldpath, newpath);
}

static inline int reefs_backend_mkdir(const char *path, mode_t mode)
{
	return reefs_backend.mkdir(path, mode);
}

static inline int reefs_backend_rmdir(const char *path)
{
	return reefs_backend.rmdir(path);
}

#ifdef __cplusplus
}
#endif

#endif
