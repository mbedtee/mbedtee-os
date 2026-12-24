/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Raw REE file access over REEFS RPC
 */

#ifndef _REEFS_RPC_H
#define _REEFS_RPC_H

#ifdef __cplusplus
extern "C" {
#endif

#include <fs.h>

#define REEFS_TA_IMAGE_NAME "ta.ramfs"

ssize_t reefs_rpc_read_file(const char *path, void *buff, size_t len);

#ifdef __cplusplus
}
#endif

#endif
