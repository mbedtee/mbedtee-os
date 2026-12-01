// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS RPC layer
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/syslimits.h>

#include <fs.h>
#include <defs.h>
#include <kmalloc.h>
#include <page.h>
#include <rpc.h>
#include <rpc/reefs.h>
#include <trace.h>
#include <reefs_rpc.h>
#include <reefs_backend.h>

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

static int reefs_rpc_call(struct reefs_cmd *cmd, size_t size)
{
	int ret = -1;

	ret = rpc_call_sync(MBEDTEE_RPC_REEFS, cmd, size);
	if (ret != 0)
		return ret;

	return mbedtee_rpc_gp_to_errno(cmd->hdr.ret);
}

/*
 * Run one command whose argument is a path: it travels as a NUL-terminated
 * string right behind the header. @flags carries what the operation makes of
 * it: the open flags or the mkdir mode.
 */
static int reefs_rpc_path_call(int op, int flags, const char *path)
{
	size_t pathl = strnlen(path, FS_PATH_MAX - 1) + 1;
	size_t length = pathl + sizeof(struct reefs_cmd);
	struct reefs_cmd *cmd = NULL;
	int ret = -1;

	cmd = rpc_shm_alloc(length);
	if (!cmd)
		return -ENOMEM;

	cmd->hdr.op = op;
	cmd->flags = flags;
	strlcpy(cmd->data, path, pathl);

	ret = reefs_rpc_call(cmd, length);

	rpc_shm_free(cmd);
	return ret;
}

/* a handle of the daemon, told to go away */
static int reefs_rpc_fd_call(int op, int fd)
{
	struct reefs_cmd cmd = {0};

	cmd.hdr.op = op;
	cmd.fd = fd;

	return reefs_rpc_call(&cmd, sizeof(cmd));
}

static int reefs_rpc_open(struct reefs_file **fp, const char *path, int flags)
{
	struct reefs_file *f = NULL;
	int ret = 0;

	ret = reefs_rpc_path_call(REEFS_OPEN, reefs_flags_to_rpc(flags), path);
	if (ret < 0)
		return ret;

	f = kmalloc(sizeof(*f));
	if (!f) {
		reefs_rpc_fd_call(REEFS_CLOSE, ret);
		return -ENOMEM;
	}

	f->fd = ret;
	*fp = f;

	return 0;
}

static int reefs_rpc_close(struct reefs_file *f)
{
	int ret = 0;

	ret = reefs_rpc_fd_call(REEFS_CLOSE, f->fd);
	kfree(f);

	return ret;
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
	int ret = 0;

	ret = reefs_rpc_fd_call(REEFS_CLOSEDIR, f->fd);
	kfree(f);

	return ret;
}

/* a directory is a handle of the daemon like a file, and taken the same way */
static int reefs_rpc_opendir(struct reefs_file **fp, const char *path)
{
	struct reefs_file *f = NULL;
	int ret = 0;

	ret = reefs_rpc_path_call(REEFS_OPENDIR, 0, path);
	if (ret < 0)
		return ret;

	f = kmalloc(sizeof(*f));
	if (!f) {
		reefs_rpc_fd_call(REEFS_CLOSEDIR, ret);
		return -ENOMEM;
	}

	f->fd = ret;
	*fp = f;

	return 0;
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
 * One record at @off: a whole fixed part and a name that ends inside it;
 * @off moves past it. @name_len comes back with the NUL counted.
 */
static const struct reefs_dirent *reefs_rpc_dirent_at(const char *buf,
		size_t len, size_t *off, size_t *name_len)
{
	const struct reefs_dirent *r = NULL;
	size_t fixed = offsetof(struct reefs_dirent, d_name);
	size_t room = 0, n = 0;

	if (*off >= len)
		return NULL;

	room = len - *off;
	r = (const struct reefs_dirent *)(buf + *off);

	if ((r->d_reclen <= fixed) || (r->d_reclen > room))
		return NULL;

	n = strnlen(r->d_name, r->d_reclen - fixed);
	if (n == (r->d_reclen - fixed))
		return NULL;

	*name_len = n + 1;
	*off += r->d_reclen;

	return r;
}

/*
 * A batch of entries, keeping the reclen the daemon gave each: the batch
 * fits the caller's buffer, and the daemon owns its cursor - the one record
 * that did not fit is the record it hands out again.
 */
static ssize_t reefs_rpc_readdir(struct reefs_file *f, struct dirent *d,
		size_t cnt, off_t *pos)
{
	ssize_t ret = 0, got = 0;
	size_t length = 0;
	struct reefs_cmd *cmd = NULL;
	struct dirent *e = d;
	size_t left = cnt, used = 0, off = 0, n = 0;
	off_t resume = *pos;
	const struct reefs_dirent *r = NULL;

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
		r = reefs_rpc_dirent_at(cmd->data, got, &off, &n);
		if (!r || (r->d_reclen > left)) {
			ret = -E2BIG;
			break;
		}

		e->d_off = r->d_off;
		e->d_reclen = r->d_reclen;
		e->d_type = r->d_type;
		memcpy(e->d_name, r->d_name, n);

		used += r->d_reclen;
		left -= r->d_reclen;
		e = (struct dirent *)((char *)e + r->d_reclen);
		resume = r->d_off;
	}

	if (ret == 0)
		ret = used;

out:
	*pos = resume;
	rpc_shm_free(cmd);

	return ret;
}

static int reefs_rpc_rmdir(const char *path)
{
	return reefs_rpc_path_call(REEFS_RMDIR, 0, path);
}

/*
 * One batched read or write; the allocation arrives zeroed, so a read never
 * hands the REE what the previous caller left there.
 */
static ssize_t reefs_rpc_io(struct reefs_file *f, bool write, void *buff,
		size_t len, off_t off)
{
	ssize_t ret = -1;
	size_t length = len + sizeof(struct reefs_cmd);
	struct reefs_cmd *cmd = NULL;

	/* a zero length transfer moves nothing and is a success */
	if (len == 0)
		return 0;

	if (length < len)
		return -EINVAL;

	/*
	 * The offset travels in an int-sized word, and would come back as
	 * some other byte of the file if it did not fit.
	 */
	if ((off < 0) || (off > INT_MAX))
		return -EINVAL;

	cmd = rpc_shm_alloc(length);
	if (!cmd)
		return -ENOMEM;

	cmd->hdr.op = write ? REEFS_PWRITE : REEFS_PREAD;
	cmd->fd = f->fd;
	cmd->len = len;
	cmd->flags = off;

	if (write)
		memcpy(cmd->data, buff, len);

	ret = reefs_rpc_call(cmd, length);
	if (ret < 0)
		goto out;

	/* the daemon cannot answer with more than it was given room for */
	if (ret > len) {
		ret = -E2BIG;
		goto out;
	}

	if (write) {
		/* a write that moved nothing had nowhere to put it */
		if (ret == 0)
			ret = -ENOSPC;
	} else {
		memcpy(buff, cmd->data, ret);
	}

out:
	rpc_shm_free(cmd);
	return ret;
}

static ssize_t reefs_rpc_pread(struct reefs_file *f, void *buff, size_t len,
		off_t off)
{
	return reefs_rpc_io(f, false, buff, len, off);
}

static ssize_t reefs_rpc_pwrite(struct reefs_file *f, const void *buff,
		size_t len, off_t off)
{
	return reefs_rpc_io(f, true, (void *)buff, len, off);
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

/*
 * One RPC is one message, limited by the supp shared-memory size
 */
#define REEFS_RPC_IO_CHUNK	(PAGE_SIZE * 7)

/*
 * Read a whole file in one go, for the TA image pull. -EAGAIN when the
 * callee is not up (the boot caller retries); a short read is returned as
 * the count it was.
 */
ssize_t reefs_rpc_read_file(const char *path, void *buff, size_t len)
{
	char *buf = buff;
	struct reefs_file *f = NULL;
	size_t done = 0, cnt = 0;
	ssize_t ret = 0;

	/* say so before allocating a command for a callee that is not up */
	if (!rpc_test_callee())
		return -EAGAIN;

	ret = reefs_rpc_open(&f, path, O_RDONLY);
	if (ret != 0)
		return ret;

	while (done < len) {
		cnt = min(len - done, (size_t)REEFS_RPC_IO_CHUNK);
		ret = reefs_rpc_pread(f, buf + done, cnt, done);
		if (ret <= 0)
			break;

		done += ret;
	}

	reefs_rpc_close(f);

	return done;
}

/* the RPC backend: every call above, with the path REEFS holds */
const struct reefs_backend_ops reefs_backend = {
	.name = "rpc",
	.ready = reefs_rpc_ready,
	.open = reefs_rpc_open,
	.close = reefs_rpc_close,
	.pread = reefs_rpc_pread,
	.pwrite = reefs_rpc_pwrite,
	.ftruncate = reefs_rpc_ftruncate,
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
