// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS raw RPC file commands
 */

#include <errno.h>
#include <limits.h>
#include <string.h>

#include <fs.h>
#include <page.h>
#include <rpc.h>
#include <rpc/reefs.h>
#include <reefs_rpc.h>

#include "reefs_rpc_priv.h"

/* One RPC is one message, limited by the supp shared-memory size */
#define REEFS_RPC_IO_CHUNK	(PAGE_SIZE * 7)

int reefs_rpc_call(struct reefs_cmd *cmd, size_t size)
{
	int ret = rpc_call_sync(MBEDTEE_RPC_REEFS, cmd, size);

	if (ret != 0)
		return ret;

	return mbedtee_rpc_gp_to_errno(cmd->hdr.ret);
}

/*
 * Run one command whose argument is a path: it travels as a NUL-terminated
 * string right behind the header. @flags carries what the operation makes of
 * it: the open flags or the mkdir mode.
 */
int reefs_rpc_path_call(int op, int flags, const char *path)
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
int reefs_rpc_fd_call(int op, int fd)
{
	struct reefs_cmd cmd = {0};

	cmd.hdr.op = op;
	cmd.fd = fd;

	return reefs_rpc_call(&cmd, sizeof(cmd));
}

/*
 * One batched read or write; the allocation arrives zeroed, so a read never
 * hands the REE what the previous caller left there.
 */
ssize_t reefs_rpc_io(int fd, bool write, void *buff, size_t len, off_t off)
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
	cmd->fd = fd;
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

/*
 * Read a whole file in one go, for the TA image pull. -EAGAIN when the
 * callee is not up (the boot caller retries); a short read is returned as
 * the count it was.
 */
ssize_t reefs_rpc_read_file(const char *path, void *buff, size_t len)
{
	char *buf = buff;
	size_t done = 0, cnt = 0;
	ssize_t ret = 0;
	int fd = 0;

	/* say so before allocating a command for a callee that is not up */
	if (!rpc_test_callee())
		return -EAGAIN;

	fd = reefs_rpc_path_call(REEFS_OPEN, REEFS_O_RDONLY, path);
	if (fd < 0)
		return fd;

	while (done < len) {
		cnt = len - done;
		if (cnt > REEFS_RPC_IO_CHUNK)
			cnt = REEFS_RPC_IO_CHUNK;
		ret = reefs_rpc_io(fd, false, buf + done, cnt, done);
		if (ret <= 0)
			break;

		done += ret;
	}

	reefs_rpc_fd_call(REEFS_CLOSE, fd);

	return done;
}
