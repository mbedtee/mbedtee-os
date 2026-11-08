/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Block device layer
 */

#ifndef _BLOCK_H
#define _BLOCK_H

#ifdef __cplusplus
extern "C" {
#endif

#include <list.h>
#include <mutex.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

struct block_device;

/*
 * The smallest block a device may work in. A device reports its own block
 * size in these units, and the layer works the shift out from it.
 */
#define BLK_SECTOR_SHIFT	9
#define BLK_SECTOR_SIZE		(1u << BLK_SECTOR_SHIFT)

/* room for "blk<digits>", and for the name of an encrypted device */
#define BLK_NAME_MAX		16u

/*
 * All offsets and counts are in blk_size units.
 * The callbacks run in thread context and may sleep.
 */
struct block_operations {
	int (*read)(struct block_device *bd, uint64_t lba,
			void *buf, size_t nblk);
	int (*write)(struct block_device *bd, uint64_t lba,
			const void *buf, size_t nblk);
	/* a device with no write cache behind it leaves this NULL */
	int (*flush)(struct block_device *bd);
};

struct block_device {
	/*
	 * The bus names a disk "blk<N>" in the order the disks register, and
	 * the encrypted device made for a disk carries that name with a 'c' in
	 * front. Those two are the only places that write a device name.
	 */
	char name[BLK_NAME_MAX];

	/* the driver sets the block size and the count in those units, the
	 * layer works the shift out of the size */
	uint32_t blk_size;
	uint32_t blk_shift;
	uint64_t nr_blocks;

	const struct block_operations *ops;
	void *priv;

	/*
	 * The disk an encrypted device is built on, NULL for a plain one. The
	 * bus knows an encrypted device by this, and refuses the disk itself to
	 * every opener, so the bytes below have no second user.
	 */
	struct block_device *disk;

	/* serializes the requests of the only opener */
	struct mutex lock;
	/* how many callers hold it open, one at most */
	int open_cnt;

	struct list_head node;
};

/*
 * Publish a device. The bus gives a disk its name and, in a build with the
 * key material, builds the encrypted device that goes with it, so a disk is
 * never openable in the clear. The encrypted device arrives already named
 * and is only made by blk_crypto_attach().
 *
 * A device is published once and stays: the names only count up and there is
 * no unregister. A name is an identity here, part of the key an encrypted
 * volume is derived with, so a device that went away and came back under
 * another name would no longer open its own volume. A device that can come
 * and go needs an identity that is not its position, and that is a different
 * bus than this one.
 */
int blkdev_register(struct block_device *bd);

/*
 * Every registered device, in registration order, encrypted devices
 * included: a consumer lists the devices that exist instead of guessing
 * their names. Devices are only ever added, so the walk needs no lock.
 */
struct block_device *blkdev_first(void);
struct block_device *blkdev_next(struct block_device *bd);

#define for_each_blkdev(bd) \
	for (bd = blkdev_first(); bd; bd = blkdev_next(bd))

/* true for the encrypted device, false for a plain disk */
static inline bool blkdev_is_encrypted(const struct block_device *bd)
{
	return bd->disk != NULL;
}

/*
 * One opener at a time: a file system mount owns the device. A disk that has
 * an encrypted device is opened through it only. Return NULL when the device
 * is missing, refused (a disk that is not wrapped, in a build that wraps
 * every disk), or already opened.
 */
struct block_device *blkdev_open(const char *name);
void blkdev_put(struct block_device *bd);

int blk_read(struct block_device *bd, uint64_t lba, void *buf, size_t nblk);
int blk_write(struct block_device *bd, uint64_t lba, const void *buf,
		size_t nblk);
int blk_flush(struct block_device *bd);

/*
 * Give a disk its encrypted device. The bus does this as the disk registers,
 * so it exists before any mount can ask for it, and the mount sees one device
 * per disk either way: the encrypted one in a build with the key material,
 * the disk itself in one without. It carries the name of its disk with a 'c'
 * in front, and that name is part of the key derivation: an image made under
 * one name does not open under another, and a volume cannot be moved to a
 * different name on the same machine.
 *
 * A disk that could not be wrapped stays registered and stays unopenable;
 * this reports why.
 */
#if defined(CONFIG_BLK_CRYPTO)
int blk_crypto_attach(struct block_device *disk);
#else
static inline int blk_crypto_attach(struct block_device *disk)
{
	return 0;
}
#endif

#ifdef __cplusplus
}
#endif

#endif
