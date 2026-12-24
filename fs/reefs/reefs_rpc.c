// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS RPC layer
 */

#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>

#include <fs.h>
#include <defs.h>
#include <kmalloc.h>
#include <rpc.h>
#include <rpc/reefs.h>
#include <reefs_backend.h>

#include "reefs_rpc_priv.h"

/*
 * The daemon's descriptor: meaningless here, only handed back to the REE.
 */
struct reefs_file {
	int fd;
};

static int reefs_flags_to_rpc(int flags)
{
	int rpc_flags = 0;

	if ((flags & O_ACCMODE) == O_RDONLY)
		rpc_flags |= REEFS_O_RDONLY;
	else if ((flags & O_ACCMODE) == O_WRONLY)
		rpc_flags |= REEFS_O_WRONLY;
	else if ((flags & O_ACCMODE) == O_RDWR)
		rpc_flags |= REEFS_O_RDWR;

	if (flags & O_CREAT)
		rpc_flags |= REEFS_O_CREAT;
	if (flags & O_EXCL)
		rpc_flags |= REEFS_O_EXCL;
	if (flags & O_TRUNC)
		rpc_flags |= REEFS_O_TRUNC;
	if (flags & O_APPEND)
		rpc_flags |= REEFS_O_APPEND;

	return rpc_flags;
}

/* take one daemon fd as a handle */
static int reefs_rpc_open_handle(struct reefs_file **fp, const char *path,
	int open_op, int rpc_flags)
{
	struct reefs_file *f = NULL;
	int fd = 0;

	f = kmalloc(sizeof(*f));
	if (!f)
		return -ENOMEM;

	fd = reefs_rpc_path_call(open_op, rpc_flags, path);
	if (fd < 0) {
		kfree(f);
		return fd;
	}

	f->fd = fd;
	*fp = f;

	return 0;
}

static int reefs_rpc_close_handle(struct reefs_file *f, int close_op)
{
	int ret = reefs_rpc_fd_call(close_op, f->fd);

	kfree(f);
	return ret;
}

static int reefs_rpc_open(struct reefs_file **fp, const char *path, int flags)
{
	return reefs_rpc_open_handle(fp, path, REEFS_OPEN,
		reefs_flags_to_rpc(flags));
}

static int reefs_rpc_close(struct reefs_file *f)
{
	return reefs_rpc_close_handle(f, REEFS_CLOSE);
}

static int reefs_rpc_ftruncate(struct reefs_file *f, off_t len)
{
	struct reefs_cmd cmd = {0};

	cmd.hdr.op = REEFS_TRUNC;
	cmd.fd = f->fd;
	cmd.len = len;

	return reefs_rpc_call(&cmd, sizeof(cmd));
}

static int reefs_rpc_fsync(struct reefs_file *f)
{
	return reefs_rpc_fd_call(REEFS_FSYNC, f->fd);
}

static int reefs_rpc_unlink(const char *path)
{
	return reefs_rpc_path_call(REEFS_UNLINK, 0, path);
}

static int reefs_rpc_rename(const char *oldpath, const char *newpath)
{
	size_t oldl = strnlen(oldpath, FS_PATH_MAX - 1) + 1;
	size_t newl = strnlen(newpath, FS_PATH_MAX - 1) + 1;
	size_t length = oldl + newl + sizeof(struct reefs_cmd);
	struct reefs_cmd *cmd = NULL;
	int ret = -1;

	cmd = rpc_shm_alloc(length);
	if (!cmd)
		return -ENOMEM;

	cmd->hdr.op = REEFS_RENAME;
	strlcpy(cmd->data, oldpath, oldl);
	strlcpy(cmd->data + oldl, newpath, newl);

	ret = reefs_rpc_call(cmd, length);

	rpc_shm_free(cmd);
	return ret;
}

static int reefs_rpc_mkdir(const char *path, mode_t mode)
{
	return reefs_rpc_path_call(REEFS_MKDIR, mode, path);
}

static int reefs_rpc_closedir(struct reefs_file *f)
{
	return reefs_rpc_close_handle(f, REEFS_CLOSEDIR);
}

static int reefs_rpc_opendir(struct reefs_file **fp, const char *path)
{
	return reefs_rpc_open_handle(fp, path, REEFS_OPENDIR, 0);
}

static int reefs_rpc_seekdir(struct reefs_file *f, off_t off)
{
	struct reefs_cmd cmd = {0};

	cmd.hdr.op = REEFS_SEEKDIR;
	cmd.fd = f->fd;
	cmd.len = off;

	return reefs_rpc_call(&cmd, sizeof(cmd));
}

/*
 * Copy the fixed header of one wire record into @r, check its length and
 * NUL-terminated name, and advance @off. @name points into @buf for the
 * caller to copy immediately; @name_len counts the NUL. A bad name whose
 * record length is valid is skipped; false means the remaining bytes cannot
 * be walked safely.
 */
static bool reefs_rpc_dirent_at(const char *buf, size_t len, size_t *off,
		struct reefs_dirent *r, const char **name, size_t *name_len)
{
	const char *p = NULL;
	size_t fixed = offsetof(struct reefs_dirent, d_name);
	size_t n = 0;

	while (*off < len && len - *off > fixed) {
		p = buf + *off;
		memcpy(r, p, fixed);
		if (r->d_reclen <= fixed || r->d_reclen > len - *off)
			return false;

		n = strnlen(p + fixed, r->d_reclen - fixed);
		if (n == r->d_reclen - fixed) {
			*off += r->d_reclen;
			continue;
		}

		*name = p + fixed;
		*name_len = n + 1;
		*off += r->d_reclen;
		return true;
	}
	return false;
}

/*
 * A batch of entries, keeping the reclen the daemon gave each: the batch
 * fits the caller's buffer, and the daemon owns its cursor - the one record
 * that did not fit is the record it hands out again. A malformed tail is
 * dropped: the daemon already advanced past this batch, so returning the
 * records parsed before it lets the next call make progress; with none
 * parsed the malformed reply is an error.
 */
static ssize_t reefs_rpc_readdir(struct reefs_file *f, struct dirent *d,
		size_t cnt, off_t *pos)
{
	ssize_t ret = 0, got = 0;
	size_t length = 0;
	struct reefs_cmd *cmd = NULL;
	struct dirent *e = d;
	struct reefs_dirent r = {0};
	const char *name = NULL;
	size_t left = cnt, used = 0, off = 0, n = 0;
	off_t resume = *pos;

	/* the daemon cannot be handed more bytes than the caller's word holds */
	length = cnt + sizeof(struct reefs_cmd);
	if (length < cnt)
		return -EINVAL;

	cmd = rpc_shm_alloc(length);
	if (!cmd)
		return -ENOMEM;

	cmd->hdr.op = REEFS_READDIR;
	cmd->fd = f->fd;
	cmd->len = cnt;

	got = reefs_rpc_call(cmd, length);
	if (got < 0) {
		ret = got;
		goto out;
	}

	/* the supp cannot answer with more than it was given room for */
	if (got > cnt) {
		ret = -E2BIG;
		goto out;
	}

	while (off < got) {
		if (!reefs_rpc_dirent_at((const char *)cmd->data, got, &off,
					&r, &name, &n) ||
		    r.d_reclen > left)
			break;

		e->d_off = r.d_off;
		e->d_reclen = r.d_reclen;
		e->d_type = r.d_type;
		memcpy(e->d_name, name, n);
		e->d_name[n - 1] = '\0';

		used += r.d_reclen;
		left -= r.d_reclen;
		e = (struct dirent *)((char *)e + r.d_reclen);
		resume = r.d_off;
	}

	if ((used == 0) && (got != 0)) {
		ret = -EIO;
		goto out;
	}

	ret = used;
	*pos = resume;

out:
	rpc_shm_free(cmd);
	return ret;
}

static int reefs_rpc_rmdir(const char *path)
{
	return reefs_rpc_path_call(REEFS_RMDIR, 0, path);
}

static ssize_t reefs_rpc_pread(struct reefs_file *f, void *buff, size_t len,
		off_t off)
{
	return reefs_rpc_io(f->fd, false, buff, len, off);
}

static ssize_t reefs_rpc_pwrite(struct reefs_file *f, const void *buff,
		size_t len, off_t off)
{
	return reefs_rpc_io(f->fd, true, (void *)buff, len, off);
}

static int reefs_rpc_hdr_off(uint32_t slot, size_t len, off_t *off)
{
	if ((slot >= REEFS_HDR_SLOTS) || (len != REEFS_HDR_SIZE))
		return -EINVAL;

	*off = (off_t)slot * REEFS_HDR_SIZE;

	return 0;
}

static ssize_t reefs_rpc_read_hdr(struct reefs_file *f, uint32_t slot,
		void *buf, size_t len)
{
	off_t off = 0;
	int ret = reefs_rpc_hdr_off(slot, len, &off);

	if (ret != 0)
		return ret;

	return reefs_rpc_pread(f, buf, len, off);
}

static int reefs_rpc_write_hdr(struct reefs_file *f, uint32_t slot,
		const void *buf, size_t len)
{
	off_t off = 0;
	ssize_t n = 0;
	int ret = reefs_rpc_hdr_off(slot, len, &off);

	if (ret != 0)
		return ret;

	n = reefs_rpc_pwrite(f, buf, len, off);

	return (n == (ssize_t)len) ? 0 : ((n < 0) ? n : -EIO);
}

static int reefs_rpc_dirstat(struct reefs_file *f, struct stat *st)
{
	int ret = -1;
	size_t length = sizeof(struct reefs_stat) + sizeof(struct reefs_cmd);
	struct reefs_cmd *cmd = NULL;
	struct reefs_stat rsp;

	cmd = rpc_shm_alloc(length);
	if (!cmd)
		return -ENOMEM;

	cmd->hdr.op = REEFS_FSTAT;
	cmd->fd = f->fd;
	cmd->flags = REEFS_O_DIRECTORY;

	ret = reefs_rpc_call(cmd, length);
	if (ret == 0) {
		memcpy(&rsp, cmd->data, sizeof(rsp));
		st->st_size = rsp.rst_size;
		/* the daemon's directory times are untrusted REE time */
		st->st_atime = rsp.rst_atime;
		st->st_mtime = rsp.rst_mtime;
		st->st_ctime = rsp.rst_ctime;
	}

	rpc_shm_free(cmd);
	return ret;
}

static bool reefs_rpc_ready(void)
{
	return rpc_test_callee();
}

/* the RPC backend: every call above, with the path REEFS holds */
const struct reefs_backend_ops reefs_backend = {
	.name = "rpc",
	.data_offset = REEFS_HDR_SLOTS * REEFS_HDR_SIZE,
	.ready = reefs_rpc_ready,
	.open = reefs_rpc_open,
	.close = reefs_rpc_close,
	.pread = reefs_rpc_pread,
	.pwrite = reefs_rpc_pwrite,
	.ftruncate = reefs_rpc_ftruncate,
	.read_hdr = reefs_rpc_read_hdr,
	.write_hdr = reefs_rpc_write_hdr,
	.fsync = reefs_rpc_fsync,
	.opendir = reefs_rpc_opendir,
	.closedir = reefs_rpc_closedir,
	.readdir = reefs_rpc_readdir,
	.seekdir = reefs_rpc_seekdir,
	.fstat = reefs_rpc_dirstat,
	.unlink = reefs_rpc_unlink,
	.rename = reefs_rpc_rename,
	.mkdir = reefs_rpc_mkdir,
	.rmdir = reefs_rpc_rmdir,
};
