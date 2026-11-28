// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * virtio-blk
 *
 * One request is in flight at a time: the block layer serializes the
 * callers and the ring only ever holds a single descriptor chain.
 * Requests are bounced through a private buffer, so a caller may pass any
 * buffer without worrying about alignment or cache upkeep.
 */

#include <of.h>
#include <stdio.h>
#include <trace.h>
#include <cache.h>
#include <errno.h>
#include <block.h>
#include <driver.h>
#include <kmalloc.h>
#include <virtio.h>

/* struct virtio_blk_config: capacity, size_max, seg_max, geometry, blk_size */
#define VBLK_CFG_BLK_SIZE		20

#define VBLK_QUEUE_NUM			8
/* the only queue of the device */
#define VBLK_QUEUE_INDEX		0

/* feature bits */
#define VIRTIO_BLK_F_RO			5
#define VIRTIO_BLK_F_BLK_SIZE		6
#define VIRTIO_BLK_F_FLUSH		9

/* everything the driver knows how to use, the rest stays off */
#define VBLK_FEATURES			((1u << VIRTIO_BLK_F_FLUSH) | \
					(1u << VIRTIO_BLK_F_RO) | \
					(1u << VIRTIO_BLK_F_BLK_SIZE))

/* block request types */
#define VIRTIO_BLK_T_IN			0
#define VIRTIO_BLK_T_OUT		1
#define VIRTIO_BLK_T_FLUSH		4

/* what the driver keeps behind the rings of its queue: the request, the
 * status byte, then the bounce buffer on a cache line of its own */
#define VBLK_OFF_STATUS			(sizeof(struct virtio_blk_req))
#define VBLK_OFF_BOUNCE			64
#define VBLK_BOUNCE_SIZE		4096
#define VBLK_MAX_SECTORS		(VBLK_BOUNCE_SIZE >> BLK_SECTOR_SHIFT)

struct virtio_blk_req {
	uint32_t type;
	uint32_t reserved;
	uint64_t sector;
} __attribute__((packed));

/* the status byte has to stay clear of the bounce buffer */
_Static_assert(VBLK_OFF_STATUS < VBLK_OFF_BOUNCE,
	"the status byte runs into the bounce buffer");

struct vblk {
	struct block_device bd;
	struct virtio_device *vdev;
	struct virtqueue vq;

	struct virtio_blk_req *req;
	uint8_t *status;
	uint8_t *bounce;

	uint32_t len;		/* payload of the request in flight */
	bool ro;		/* the device announced VIRTIO_BLK_F_RO */
	bool flush;		/* the device announced VIRTIO_BLK_F_FLUSH */
};

static void vblk_chain(struct vblk *v, uint32_t type, uint64_t sector,
		unsigned long buf_pa, uint32_t len)
{
	struct virtq_desc *desc = v->vq.desc;

	v->req->type = type;
	v->req->reserved = 0;
	v->req->sector = sector;
	v->status[0] = 0xff;

	desc[0].addr = v->vq.tail_pa;
	desc[0].len = sizeof(struct virtio_blk_req);
	desc[0].flags = VIRTQ_DESC_F_NEXT;
	desc[0].next = 1;

	desc[1].addr = buf_pa;
	desc[1].len = len;
	desc[1].flags = VIRTQ_DESC_F_NEXT;
	if (type == VIRTIO_BLK_T_IN)
		desc[1].flags |= VIRTQ_DESC_F_WRITE;
	desc[1].next = 2;

	/* a flush carries no data, the header links straight to the status */
	if (!len)
		desc[0].next = 2;

	desc[2].addr = v->vq.tail_pa + VBLK_OFF_STATUS;
	desc[2].len = 1;
	desc[2].flags = VIRTQ_DESC_F_WRITE;
	desc[2].next = 0;

	v->len = len;
}

/*
 * Push everything the device has to see before the index moves: the request
 * header, the status byte and the bounce buffer.
 *
 * Both directions need a clean: a dirty line over an address the device
 * touches can be evicted mid-transfer and overwrite what it fetched or
 * wrote. That is why the bounce buffer is flushed for a read as well.
 */
static int vblk_kick(struct vblk *v)
{
	int ret = 0;

	flush_cache(v->req, sizeof(struct virtio_blk_req));
	flush_cache(v->status, sizeof(v->status[0]));
	if (v->len)
		flush_cache(v->bounce, v->len);

	ret = virtqueue_kick(&v->vq, 3);
	if (ret != 0)
		return ret;

	/*
	 * The status byte is written by the device, and the hand-over may have
	 * left its line in the cache, so drop it before it is looked at.
	 */
	invalidate_cache(v->status, sizeof(v->status[0]));

	return v->status[0] ? -EIO : 0;
}

/* @off and @len are in bytes; many "blocks" may follow one request */
static int vblk_transfer(struct vblk *v, uint32_t type, uint64_t off,
		void *buf, size_t len)
{
	int ret = 0;
	size_t done = 0, chunk = 0;
	size_t max = (size_t)VBLK_MAX_SECTORS << BLK_SECTOR_SHIFT;
	uint32_t bytes = 0;
	uint8_t *data = buf;
	unsigned long bounce_pa = v->vq.tail_pa + VBLK_OFF_BOUNCE;

	while (done < len) {
		chunk = len - done;
		if (chunk > max)
			chunk = max;

		bytes = chunk;

		if (type == VIRTIO_BLK_T_OUT)
			memcpy(v->bounce, data + done, bytes);

		vblk_chain(v, type, (off + done) >> BLK_SECTOR_SHIFT,
			bounce_pa, bytes);

		ret = vblk_kick(v);
		if (ret != 0)
			break;

		if (type == VIRTIO_BLK_T_IN) {
			invalidate_cache(v->bounce, bytes);
			memcpy(data + done, v->bounce, bytes);
		}

		done += chunk;
	}

	return ret;
}

static int vblk_read(struct block_device *bd, uint64_t lba, void *buf,
			size_t nblk)
{
	return vblk_transfer(bd->priv, VIRTIO_BLK_T_IN, lba << bd->blk_shift,
			buf, nblk << bd->blk_shift);
}

static int vblk_write(struct block_device *bd, uint64_t lba,
			const void *buf, size_t nblk)
{
	struct vblk *v = bd->priv;

	/* having accepted VIRTIO_BLK_F_RO, the driver must not send a write */
	if (bd->read_only)
		return -EROFS;

	return vblk_transfer(v, VIRTIO_BLK_T_OUT, lba << bd->blk_shift,
			(void *)buf, nblk << bd->blk_shift);
}

static int vblk_flush(struct block_device *bd)
{
	struct vblk *v = bd->priv;

	/* a device that never announced a cache has nothing to push out */
	if (!v->flush)
		return 0;

	vblk_chain(v, VIRTIO_BLK_T_FLUSH, 0,
		v->vq.tail_pa + VBLK_OFF_BOUNCE, 0);

	return vblk_kick(v);
}

static const struct block_operations vblk_ops = {
	.read = vblk_read,
	.write = vblk_write,
	.flush = vblk_flush,
};

static int __init vblk_probe(struct device *dev)
{
	int ret = 0;
	struct vblk *v = NULL;
	struct device_node *dn = NULL;
	uint32_t features = 0, blk_size = 0;
	uint64_t capacity = 0;

	dn = container_of(dev, struct device_node, dev);

	v = kzalloc(sizeof(struct vblk));
	if (!v)
		return -ENOMEM;

	/* one request at a time, so one queue is all this driver needs */
	v->vdev = virtio_mmio_probe(dn, VIRTIO_ID_BLOCK, VBLK_FEATURES, 1);
	if (!v->vdev) {
		ret = -ENODEV;
		goto err_free;
	}

	v->vdev->name = "virtio-blk";

	ret = virtqueue_setup(&v->vq, v->vdev, VBLK_QUEUE_INDEX,
			VBLK_QUEUE_NUM);
	if (ret != 0)
		goto err_dev;

	/* request, status and bounce buffer have to fit what is left */
	if (VBLK_OFF_BOUNCE + VBLK_BOUNCE_SIZE > v->vq.tail_size) {
		ret = -ENOMEM;
		goto err_queue;
	}

	v->req = (struct virtio_blk_req *)v->vq.tail;
	v->status = (uint8_t *)v->vq.tail + VBLK_OFF_STATUS;
	v->bounce = (uint8_t *)v->vq.tail + VBLK_OFF_BOUNCE;

	/*
	 * Reading the device configuration space belongs to the setup phase,
	 * which the handshake puts before DRIVER_OK: everything the device is
	 * asked for is asked while it is still holding still, and DRIVER_OK is
	 * the last thing written.
	 */
	capacity = virtio_config_read(v->vdev, 0);
	capacity |= (uint64_t)virtio_config_read(v->vdev, 4) << 32;
	if (!capacity) {
		ret = -ENODEV;
		goto err_queue;
	}

	/*
	 * The capacity is always counted in 512-byte sectors, the block size
	 * the device works in is not: a 4 KB drive reports 4096 here and the
	 * block layer then never hands down a partial block. A device that
	 * names anything else usable keeps the sector size it starts with.
	 */
	features = v->vdev->features;
	blk_size = BLK_SECTOR_SIZE;
	if (features & (1u << VIRTIO_BLK_F_BLK_SIZE)) {
		blk_size = virtio_config_read(v->vdev, VBLK_CFG_BLK_SIZE);
		if (blk_size < BLK_SECTOR_SIZE ||
				(blk_size & (blk_size - 1)))
			blk_size = BLK_SECTOR_SIZE;

		/*
		 * One request carries at most the bounce buffer, so a device
		 * whose block is larger than that cannot be driven here: it
		 * would have to be asked for a part of a block.
		 */
		if (blk_size > VBLK_BOUNCE_SIZE) {
			ret = -ENOTSUP;
			goto err_queue;
		}
	}

	/* the bus gives it a name, and works the shift out, as it registers */
	v->bd.blk_size = blk_size;
	v->bd.nr_blocks = capacity / (blk_size >> BLK_SECTOR_SHIFT);
	v->ro = !!(features & (1u << VIRTIO_BLK_F_RO));
	v->flush = !!(features & (1u << VIRTIO_BLK_F_FLUSH));

	v->bd.ops = &vblk_ops;
	v->bd.priv = v;

	/* queue, geometry and callbacks are in place, the device may run */
	virtio_ready(v->vdev);

	/*
	 * Nothing may find the device before the driver behind it is whole:
	 * the queue and its interrupt are in place, so the name is the last
	 * thing to publish.
	 */
	ret = blkdev_register(&v->bd);
	if (ret != 0)
		goto err_queue;

	dev_set_drvdata(dev, v);

	IMSG("virtio-blk %s: %llu blocks of %u bytes%s\n", v->bd.name,
		(unsigned long long)v->bd.nr_blocks,
		(unsigned int)v->bd.blk_size, v->ro ? " (read-only)" : "");

	return 0;

err_queue:
	virtio_mmio_fail(v->vdev);
	virtqueue_free(&v->vq);
err_dev:
	virtio_mmio_free(v->vdev);
err_free:
	kfree(v);
	return ret;
}

static const struct of_device_id vblk_ids[] = {
	{.name = "virtio-blk", .compat = "virtio,mmio"},
	{},
};

static const struct device_driver blk_virtio_driver = {
	.name = "virtio-blk",
	.probe = vblk_probe,
	.of_match_table = vblk_ids,
};

module_late(blk_virtio_driver);
