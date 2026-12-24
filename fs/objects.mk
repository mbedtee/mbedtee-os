# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>

fs-cflags-y +=

fs-$(CONFIG_FS) += fs.o file.o dirent.o mount.o volume.o
fs-$(CONFIG_FS_VOLUME_DEV) += volume_dev.o
fs-$(CONFIG_FATFS) += fatfs/fatfs.o fatfs/fatfs_io.o fatfs/fatfs_format.o
fs-$(CONFIG_FATFS_DISK) += fatfs/fatfs_disk.o
fs-$(CONFIG_DEVFS) += devfs/devfs.o
fs-$(CONFIG_RAMFS) += ramfs/ramfs.o
fs-$(CONFIG_REEFS) += reefs/reefs.o
fs-$(CONFIG_RPC) += reefs/reefs_rpc_file.o
fs-$(CONFIG_REEFS_BACKEND_RPC) += reefs/reefs_rpc.o
fs-$(CONFIG_REEFS_BACKEND_LFS) += reefs/reefs_lfs.o
fs-$(CONFIG_REEFS_ANTIROLLBACK_RPMB) += reefs/reefs_rpmb.o
fs-$(CONFIG_RPMBFS) += rpmbfs/rpmbfs.o

# the TA images come out of the REE over RPC
ifeq ($(CONFIG_RPC)$(CONFIG_REE),yy)
fs-$(CONFIG_RAMFS) += ramfs/ramfs_ta.o
endif

fs-$(CONFIG_TMPFS) += tmpfs/tfs.o

fs-$(CONFIG_DEBUGFS) += debugfs/debugfs.o
