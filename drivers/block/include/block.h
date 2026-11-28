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
	uint32_t blk_shift;
	uint64_t nr_blocks;
	uint32_t blk_size;

	/* the medium itself refuses writes, whatever the opener asks */
	bool read_only;

	const struct block_operations *ops;
	void *priv;

	/* the disk an encrypted device is built on, NULL for a plain one */
	struct block_device *disk;

	/* serializes the requests of every opener */
	struct mutex lock;
	/* a writer owns the device; readers may share it */
	int writers;
	int readers;

	struct list_head node;
};

/*
 * Publish a device, once and for good: a name is part of the key an encrypted
 * volume derives, so a device that came back under another name would no
 * longer open its own volume. The encrypted device is built by
 * blk_crypto_attach().
 */
int blkdev_register(struct block_device *bd);

/*
 * Every registered device, in registration order, encrypted ones included;
 * devices are only added, so the walk needs no lock.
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
 * Take the device: a writer takes the writer slot alone, a reader may join.
 * A disk with an encrypted device is opened through it only. NULL when the
 * device is missing, hidden or taken for writing.
 */
struct block_device *blkdev_open(const char *name, bool write);
void blkdev_put(struct block_device *bd, bool write);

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
