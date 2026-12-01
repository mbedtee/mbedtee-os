# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
#
# littlefs v2.11.3, BSD-3-Clause, https://github.com/littlefs-project/littlefs

fs-littlefs-$(CONFIG_LITTLEFS) += lfs.o lfs_util.o littlefs.o
fs-littlefs-cflags-y += -DLFS_MALLOC=kmalloc -DLFS_FREE=kfree
fs-littlefs-cflags-y += -DLFS_NO_ASSERT
fs-littlefs-cflags-y += -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR
fs-littlefs-cflags-y += -include $(TOP_DIR)/fs/littlefs/lfs_mbedtee.h
