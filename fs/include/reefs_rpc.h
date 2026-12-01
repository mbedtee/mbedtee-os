/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REE file store, answered by the RPC backend only
 */

#ifndef _REEFS_RPC_H
#define _REEFS_RPC_H

#ifdef __cplusplus
extern "C" {
#endif

#include <fs.h>

ssize_t reefs_rpc_read_file(const char *path, void *buff, size_t len);

#ifdef __cplusplus
}
#endif

#endif
