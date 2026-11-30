// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Block device layer: the registry, the open rule and the requests above it
 */

#include <block.h>
#include <errno.h>
#include <stdio.h>
#include <trace.h>
#include <string.h>
#include <spinlock.h>

#include <volume_dev.h>

static LIST_HEAD(__blkdevs);
static SPIN_LOCK(__blklock);

/*
 * The number the next disk gets. It only counts up: blkdev_register() hands a
 * name out once, never reuses one.
 */
static unsigned int blkdev_index;

/* the device that carries @name, if one is registered */
static struct block_device *blkdev_find(const char *name)
{
	struct block_device *bd = NULL;

	list_for_each_entry(bd, &__blkdevs, node) {
		if (strcmp(bd->name, name) == 0)
			return bd;
	}

	return NULL;
}

/*
 * With the key material only an encrypted device is opened: a disk is
 * reachable through its device, or not at all.
 */
static bool blkdev_hidden(const struct block_device *bd)
{
	return IS_ENABLED(CONFIG_BLK_CRYPTO) && !bd->disk;
}

int blkdev_register(struct block_device *bd)
{
	int ret = 0;
	unsigned long flags = 0;

	if (!bd || !bd->ops)
		return -EINVAL;

	if (!bd->ops->read || !bd->ops->write)
		return -EINVAL;

	if (!bd->blk_size || (bd->blk_size & (bd->blk_size - 1)) ||
			(bd->blk_size < BLK_SECTOR_SIZE))
		return -EINVAL;

	/*
	 * A device that holds no block has nothing to keep a volume in and no
	 * superblock to read: it is not a disk, and naming it would only put it
	 * in front of a mount that cannot use it.
	 */
	if (!bd->nr_blocks)
		return -EINVAL;

	/*
	 * A driver says what it is, not what it is called: the bus names every
	 * disk it is given, so the order the disks appear in is the order
	 * their names count up in, and no driver keeps a counter of its own.
	 * The encrypted device arrives already named, after the disk it is
	 * built on.
	 */
	if (!bd->disk)
		snprintf(bd->name, BLK_NAME_MAX, "blk%u", blkdev_index++);

	if (!bd->name[0])
		return -EINVAL;

	/*
	 * The layer works the shift out from the block size: a driver reports
	 * the size the device works in, and nothing else about the geometry.
	 */
	bd->blk_shift = BLK_SECTOR_SHIFT;
	while ((1u << bd->blk_shift) < bd->blk_size)
		bd->blk_shift++;

	mutex_init(&bd->lock);
	bd->writers = 0;
	bd->readers = 0;
	/* a device stacked on a read-only disk inherits the limit */
	if (bd->disk)
		bd->read_only |= bd->disk->read_only;

	spin_lock_irqsave(&__blklock, flags);
	if (blkdev_find(bd->name)) {
		ret = -EEXIST;
	} else {
		list_add_tail(&bd->node, &__blkdevs);
	}
	spin_unlock_irqrestore(&__blklock, flags);

	if (ret != 0)
		return ret;

	/* uint32_t is unsigned int on one arch and unsigned long on the other,
	 * so say what the format needs instead of guessing */
	IMSG("%s: %llu blocks @ %u bytes\n", bd->name,
		(unsigned long long)bd->nr_blocks,
		(unsigned int)bd->blk_size);

	/*
	 * Build the encrypted device now, before any mount can run: a mount
	 * walk that finds the disk without its encrypted face skips it.
	 */
	if (!bd->disk)
		blk_crypto_attach(bd);

	/*
	 * Publish the node last, as the device ended up; a hidden disk gets
	 * none, and a node that cannot be made is not a disk that failed.
	 */
	if (!blkdev_hidden(bd) && (volume_dev_add_bdev(bd->name) != 0))
		WMSG("%s: no node under /dev\n", bd->name);

	return 0;
}

struct block_device *blkdev_first(void)
{
	return list_first_entry_or_null(&__blkdevs, struct block_device, node);
}

struct block_device *blkdev_next(struct block_device *bd)
{
	if (!bd || (bd->node.next == &__blkdevs))
		return NULL;

	return list_entry(bd->node.next, struct block_device, node);
}

struct block_device *blkdev_open(const char *name, bool write)
{
	struct block_device *bd = NULL;
	unsigned long flags = 0;

	if (!name)
		return NULL;

	spin_lock_irqsave(&__blklock, flags);
	bd = blkdev_find(name);

	if (bd && blkdev_hidden(bd))
		bd = NULL;

	/* a writer takes the device alone; a reader may join anyone */
	if (bd && write && (bd->writers || bd->readers))
		bd = NULL;

	if (bd) {
		if (write)
			bd->writers++;
		else
			bd->readers++;
	}

	spin_unlock_irqrestore(&__blklock, flags);

	return bd;
}

void blkdev_put(struct block_device *bd, bool write)
{
	unsigned long flags = 0;

	if (!bd)
		return;

	spin_lock_irqsave(&__blklock, flags);
	if (write) {
		if (bd->writers > 0)
			bd->writers--;
	} else if (bd->readers > 0) {
		bd->readers--;
	}
	spin_unlock_irqrestore(&__blklock, flags);
}

/* the request lies inside the device: at least one block, all of them there */
static inline bool blk_in_range(const struct block_device *bd, uint64_t lba,
		size_t nblk)
{
	return (nblk != 0) && (lba < bd->nr_blocks) &&
		(nblk <= bd->nr_blocks - lba);
}

int blk_read(struct block_device *bd, uint64_t lba, void *buf, size_t nblk)
{
	int ret = 0;

	if (!buf)
		return -EINVAL;

	if (!bd || !bd->ops)
		return -ENODEV;

	if (!blk_in_range(bd, lba, nblk))
		return -EINVAL;

	mutex_lock(&bd->lock);
	ret = bd->ops->read(bd, lba, buf, nblk);
	mutex_unlock(&bd->lock);

	return ret;
}

int blk_write(struct block_device *bd, uint64_t lba, const void *buf,
		size_t nblk)
{
	int ret = 0;

	if (!buf)
		return -EINVAL;

	if (!bd || !bd->ops)
		return -ENODEV;

	if (!blk_in_range(bd, lba, nblk))
		return -EINVAL;

	mutex_lock(&bd->lock);
	ret = bd->ops->write(bd, lba, buf, nblk);
	mutex_unlock(&bd->lock);

	return ret;
}

int blk_flush(struct block_device *bd)
{
	int ret = 0;

	if (!bd || !bd->ops)
		return -ENODEV;

	if (!bd->ops->flush)
		return 0;

	mutex_lock(&bd->lock);
	ret = bd->ops->flush(bd);
	mutex_unlock(&bd->lock);

	return ret;
}
