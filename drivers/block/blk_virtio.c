// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * virtio-blk
 *
 * One request in flight; the data goes straight into the caller's buffer
 * when it lies in the linear map, and through a private page otherwise
 * (user memory, vmalloc).
 */

#include <of.h>
#include <stdio.h>
#include <trace.h>
#include <cache.h>
#include <errno.h>
#include <kvma.h>
#include <block.h>
#include <driver.h>
#include <kmalloc.h>
#include <vma.h>
#include <virtio.h>

/* struct virtio_blk_config: capacity, size_max, seg_max, geometry, blk_size */
#define VBLK_CFG_SIZE_MAX		8
#define VBLK_CFG_BLK_SIZE		20

#define VBLK_QUEUE_NUM			8
/* the only queue of the device */
#define VBLK_QUEUE_INDEX		0

/* feature bits */
#define VIRTIO_BLK_F_SIZE_MAX		1
#define VIRTIO_BLK_F_RO			5
#define VIRTIO_BLK_F_BLK_SIZE		6
#define VIRTIO_BLK_F_FLUSH		9

/* everything the driver knows how to use, the rest stays off */
#define VBLK_FEATURES			((1u << VIRTIO_BLK_F_FLUSH) | \
					(1u << VIRTIO_BLK_F_RO) | \
					(1u << VIRTIO_BLK_F_BLK_SIZE) | \
					(1u << VIRTIO_BLK_F_SIZE_MAX))

/* block request types */
#define VIRTIO_BLK_T_IN			0
#define VIRTIO_BLK_T_OUT		1
#define VIRTIO_BLK_T_FLUSH		4

/* what the driver keeps behind the rings of its queue: the request, the
 * status byte, then the bounce buffer on a cache line of its own */
#define VBLK_OFF_STATUS			(sizeof(struct virtio_blk_req))
#define VBLK_OFF_BOUNCE			64
#define VBLK_BOUNCE_SIZE		4096
/* what one request carries when the device names no limit */
#define VBLK_MAX_SECTORS		256

struct virtio_blk_req {
	uint32_t type;
	uint32_t reserved;
	uint64_t sector;
} __attribute__((packed));

/* the status byte has to stay clear of the bounce buffer */
_Static_assert(VBLK_OFF_STATUS < VBLK_OFF_BOUNCE,
	"the status byte runs into the bounce buffer");

/* where the data of a request is, and what the device is handed for it */
struct vblk_io {
	void *va;		/* what the cache upkeep runs on */
	unsigned long pa;	/* what the descriptor points at */
	size_t len;		/* zero when the request carries no data */
};

struct vblk {
	struct block_device bd;
	struct virtio_device *vdev;
	struct virtqueue vq;

	struct virtio_blk_req *req;
	uint8_t *status;
	uint8_t *bounce;

	size_t max_xfer;	/* the most one request may carry, in bytes */

	bool flush;		/* the device announced VIRTIO_BLK_F_FLUSH */
};

/* a buffer the device can be pointed at as it stands: the linear map only */
static bool vblk_dma_addressable(const void *buf)
{
	if ((unsigned long)buf < USER_VA_TOP)
		return false;

	/* memory vmalloc handed out is scattered over the physical memory */
	return !kvma_contains(buf);
}

/* the buffer the driver falls back to when it cannot point the device at one */
static void vblk_io_bounce(struct vblk *v, size_t len, struct vblk_io *io)
{
	io->va = v->bounce;
	io->pa = v->vq.tail_pa + VBLK_OFF_BOUNCE;
	io->len = len;
}

static void vblk_chain(struct vblk *v, uint32_t type, uint64_t sector,
		const struct vblk_io *io)
{
	struct virtq_desc *desc = v->vq.desc;
	unsigned int data = (io->len != 0) ? 1 : 0;

	v->req->type = type;
	v->req->reserved = 0;
	v->req->sector = sector;
	v->status[0] = 0xff;

	desc[0].addr = v->vq.tail_pa;
	desc[0].len = sizeof(struct virtio_blk_req);
	desc[0].flags = VIRTQ_DESC_F_NEXT;
	desc[0].next = 1;

	/* a flush carries no data, so the header links straight to the status */
	if (data) {
		desc[1].addr = io->pa;
		desc[1].len = io->len;
		desc[1].flags = VIRTQ_DESC_F_NEXT;
		if (type == VIRTIO_BLK_T_IN)
			desc[1].flags |= VIRTQ_DESC_F_WRITE;
		desc[1].next = 2;
	}

	desc[1 + data].addr = v->vq.tail_pa + VBLK_OFF_STATUS;
	desc[1 + data].len = 1;
	desc[1 + data].flags = VIRTQ_DESC_F_WRITE;
	desc[1 + data].next = 0;
}

/*
 * Flush everything the device must see before the index moves. Both
 * directions need it: a dirty line evicted mid-transfer would overwrite what
 * it fetched or wrote, so a read flushes the buffer as well.
 */
static int vblk_kick(struct vblk *v, const struct vblk_io *io)
{
	int ret = 0;

	flush_cache(v->req, sizeof(struct virtio_blk_req));
	flush_cache(v->status, sizeof(v->status[0]));
	if (io->len)
		flush_cache(io->va, io->len);

	ret = virtqueue_kick(&v->vq, io->len ? 3 : 2);
	if (ret != 0)
		return ret;

	/*
	 * The status byte was written by the device: drop its line before
	 * reading it, and the data lines the same way.
	 */
	invalidate_cache(v->status, sizeof(v->status[0]));
	if (io->len)
		invalidate_cache(io->va, io->len);

	return v->status[0] ? -EIO : 0;
}

/* @off and @len are in bytes; many "blocks" may follow one request */
static int vblk_transfer(struct vblk *v, uint32_t type, uint64_t off,
		void *buf, size_t len)
{
	int ret = 0, direct = 0;
	size_t done = 0, chunk = 0;
	uint8_t *data = buf;
	struct vblk_io io;

	/* a length that is not whole sectors cannot be expressed: refuse it */
	if (len & (BLK_SECTOR_SIZE - 1))
		return -EINVAL;

	while (done < len) {
		direct = vblk_dma_addressable(data + done);
		chunk = len - done;

		/*
		 * At most what the device allows; a buffer it cannot be
		 * pointed at stops at the end of the bounce buffer.
		 */
		if (chunk > v->max_xfer)
			chunk = v->max_xfer;

		if (!direct && (chunk > VBLK_BOUNCE_SIZE))
			chunk = VBLK_BOUNCE_SIZE;

		if (direct) {
			io.va = data + done;
			io.pa = virt_to_phys(data + done);
			io.len = chunk;
		} else {
			if (type == VIRTIO_BLK_T_OUT)
				memcpy(v->bounce, data + done, chunk);

			vblk_io_bounce(v, chunk, &io);
		}

		vblk_chain(v, type, (off + done) >> BLK_SECTOR_SHIFT, &io);
		ret = vblk_kick(v, &io);
		if (ret != 0)
			break;

		if (!direct && (type == VIRTIO_BLK_T_IN))
			memcpy(data + done, v->bounce, chunk);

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
	struct vblk_io io = {.len = 0};

	/* a device that never announced a cache has nothing to push out */
	if (!v->flush)
		return 0;

	vblk_chain(v, VIRTIO_BLK_T_FLUSH, 0, &io);

	return vblk_kick(v, &io);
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
	uint32_t features = 0, blk_size = 0, size_max = 0;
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
		 * A block larger than the bounce buffer would have to be
		 * asked for a part of a block: not supported.
		 */
		if (blk_size > VBLK_BOUNCE_SIZE) {
			ret = -ENOTSUP;
			goto err_queue;
		}
	}

	/* what the device names, or the conservative default */
	v->max_xfer = (size_t)VBLK_MAX_SECTORS << BLK_SECTOR_SHIFT;
	if (features & (1u << VIRTIO_BLK_F_SIZE_MAX)) {
		size_max = virtio_config_read(v->vdev, VBLK_CFG_SIZE_MAX);
		if (size_max >= blk_size)
			v->max_xfer = size_max & ~(blk_size - 1);
	}

	/* the bus gives it a name, and works the shift out, as it registers */
	v->bd.blk_size = blk_size;
	v->bd.nr_blocks = capacity / (blk_size >> BLK_SECTOR_SHIFT);
	v->bd.read_only = !!(features & (1u << VIRTIO_BLK_F_RO));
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
		(unsigned int)v->bd.blk_size,
		v->bd.read_only ? " (read-only)" : "");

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
