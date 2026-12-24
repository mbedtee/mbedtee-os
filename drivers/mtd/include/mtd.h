/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Memory Technology Device (MTD) framework
 *
 * MTD is byte addressable storage with erase blocks, not a block device.
 * A NOR flash cannot be written in place without erasing first, so it does
 * not fit the block layer's read/modify/write contract.
 */

#ifndef _MTD_H
#define _MTD_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <list.h>
#include <mutex.h>
#include <storage.h>

/*
 * The driver grants MTD_WRITEABLE; "read-only" on the flash or partition node
 * clears it, and writes then answer -EROFS. "fstype" names the file system the
 * boot mount takes; "locked" claims the part already refuses writes, is
 * verified at boot, and a storage that fails is not published at all.
 */
#define MTD_WRITEABLE		(1u << 0)

struct mtd_info;

struct mtd_operations {
	int (*read)(struct mtd_info *mtd, uint64_t from, void *buf, size_t len);
	int (*write)(struct mtd_info *mtd, uint64_t to, const void *buf,
			size_t len);
	/* @addr and @len are erase block aligned */
	int (*erase)(struct mtd_info *mtd, uint64_t addr, size_t len);
	int (*sync)(struct mtd_info *mtd);
	/*
	 * 1 when all of the range is protected, 2 when part of it is, 0 when
	 * none is, or a negative errno.
	 */
	int (*is_locked)(struct mtd_info *mtd, uint64_t from, size_t len);
};

struct mtd_info {
	char name[STORAGE_NAME_MAX];
	/* the file system the board wants here at boot; empty when it says
	 * nothing, and then only sys_mount() can mount it */
	char fstype[STORAGE_FSTYPE_MAX];

	const struct mtd_operations *ops;
	void *priv;

	/* a partition points at its master and is addressed from @offset */
	struct mtd_info *master;
	uint64_t offset;

	/* only a master carries one; a partition takes its master's */
	struct mutex lock;
	struct list_head node;

	uint32_t flags;		/* MTD_* */
	/* the smallest run a program moves on its own, 1 on NOR; nothing
	 * above splits a write for the driver */
	uint32_t writesize;
	uint32_t erasesize;	/* smallest erase block, power of two */
	uint64_t size;		/* bytes in this device or partition */

	/* a writer owns its address range; readers may share it */
	int writers;
	int readers;
};

/* A writer excludes overlapping users; readers may join. */
int mtd_open(struct mtd_info *mtd, bool write);
void mtd_close(struct mtd_info *mtd, bool write);

/*
 * Publish @mtd and, when @dn is given, what the node says about it and the
 * partitions under its "fixed-partitions" container.
 */
int mtd_device_register(struct mtd_info *mtd, struct device_node *dn);

/*
 * The published devices, in registration order: a storage lives as long as
 * the image, so a pointer taken here stays good. mtd_has_partitions() keeps
 * a master from being mounted as if it were one partition.
 */
struct mtd_info *mtd_by_name(const char *name);
struct mtd_info *mtd_next(struct mtd_info *from);
bool mtd_has_partitions(const struct mtd_info *master);

int mtd_read(struct mtd_info *mtd, uint64_t from, void *buf, size_t len);
int mtd_write(struct mtd_info *mtd, uint64_t to, const void *buf,
		size_t len);
int mtd_erase(struct mtd_info *mtd, uint64_t addr, size_t len);
int mtd_sync(struct mtd_info *mtd);
/*
 * 1 when the medium refuses the whole range, 0 when some of it can still be
 * written, or a negative errno. Reads the status register, writes nothing.
 */
int mtd_is_locked(struct mtd_info *mtd, uint64_t from, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _MTD_H */
