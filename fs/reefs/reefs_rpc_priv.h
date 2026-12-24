/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS raw RPC command helpers
 */

#ifndef _REEFS_RPC_PRIV_H
#define _REEFS_RPC_PRIV_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <rpc/reefs.h>

#ifdef __cplusplus
extern "C" {
#endif

int reefs_rpc_call(struct reefs_cmd *cmd, size_t size);
int reefs_rpc_path_call(int op, int flags, const char *path);
int reefs_rpc_fd_call(int op, int fd);
ssize_t reefs_rpc_io(int fd, bool write, void *buff, size_t len, off_t off);

#ifdef __cplusplus
}
#endif

#endif
