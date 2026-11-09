// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * virtio-rng
 *
 * The host fills the buffer the driver hands it, and those bytes are what
 * /dev/urandom returns: the device is the source, and nothing is mixed into
 * it. A request the device cannot serve is an error.
 *
 * A host that is not trusted with the TEE's randomness should not hand this
 * device out at all.
 */

#include <of.h>
#include <string.h>
#include <rng.h>
#include <trace.h>
#include <cache.h>
#include <errno.h>
#include <mutex.h>
#include <driver.h>
#include <kmalloc.h>
#include <virtio.h>

#define VRNG_QUEUE_NUM			8
#define VRNG_QUEUE_INDEX		0
#define VRNG_CHUNK				1024U

struct vrng {
	struct rng_struct rng;
	struct virtio_device *vdev;
	struct virtqueue vq;
	struct mutex lock;
	uint8_t *buf;
	size_t data_avail;	/* bytes in @buf still to hand out */
	size_t data_idx;	/* offset of the first one */
};

/*
 * Ask for a full chunk whatever the caller wanted: the device may fill in
 * units of its own (the FVP entropy model works in 64-bit words) and the
 * used length it reports is what it wrote. The surplus is kept for the
 * next read.
 */
static int vrng_fill(struct vrng *r)
{
	struct virtq_desc *desc = r->vq.desc;
	uint32_t used = 0;
	int ret = 0;

	desc[0].addr = r->vq.tail_pa;
	desc[0].len = VRNG_CHUNK;
	desc[0].flags = VIRTQ_DESC_F_WRITE;
	desc[0].next = 0;

	flush_cache(r->buf, VRNG_CHUNK);

	ret = virtqueue_kick(&r->vq, 1);
	if (ret != 0)
		return ret;

	invalidate_cache(r->buf, VRNG_CHUNK);

	used = virtqueue_used_len(&r->vq);
	if (used == 0 || used > VRNG_CHUNK) {
		EMSG("%s: used length %u, %u offered\n",
			r->vdev->name, (unsigned int)used, VRNG_CHUNK);
		return -EIO;
	}

	r->data_idx = 0;
	r->data_avail = used;

	return 0;
}

static ssize_t vrng_read(const struct rng_struct *p, void *buf, size_t count)
{
	struct vrng *r = p->priv;
	size_t n = 0, chunk = 0;
	uint8_t *out = buf;
	int ret = 0;

	/* /dev/urandom has many readers, the queue holds one request */
	mutex_lock(&r->lock);

	while (n < count) {
		/*
		 * A request the device cannot serve is an error; a read that
		 * got part of what it asked for returns that count, and the
		 * next read asks for the rest.
		 */
		if (r->data_avail == 0) {
			ret = vrng_fill(r);
			if (ret != 0)
				break;
		}

		chunk = min(count - n, r->data_avail);
		memcpy(out + n, r->buf + r->data_idx, chunk);
		r->data_idx += chunk;
		r->data_avail -= chunk;
		n += chunk;
	}

	mutex_unlock(&r->lock);

	return n != 0 ? n : ret;
}

static int __init vrng_probe(struct device *dev)
{
	struct device_node *dn = container_of(dev, struct device_node, dev);
	struct vrng *r = NULL;
	int ret = -1;

	r = kzalloc(sizeof(struct vrng));
	if (!r)
		return -ENOMEM;

	r->vdev = virtio_mmio_probe(dn, VIRTIO_ID_RNG, 0, 1);
	if (!r->vdev) {
		ret = -ENODEV;
		goto err_free;
	}

	r->vdev->name = "virtio-rng";

	mutex_init(&r->lock);

	ret = virtqueue_setup(&r->vq, r->vdev, VRNG_QUEUE_INDEX,
			VRNG_QUEUE_NUM);
	if (ret != 0)
		goto err_dev;

	/* the staging buffer lives in what the rings leave behind */
	if (VRNG_CHUNK > r->vq.tail_size) {
		ret = -ENOMEM;
		goto err_queue;
	}

	/* the only queue is in place, the device may run */
	virtio_ready(r->vdev);

	r->buf = r->vq.tail;

	r->rng.name = "virtio-rng";
	r->rng.read = vrng_read;
	r->rng.priv = r;

	rng_register(&r->rng);

	dev_set_drvdata(dev, r);

	IMSG("virtio-rng: /dev/urandom now comes from the device\n");

	return 0;

err_queue:
	virtqueue_free(&r->vq);
err_dev:
	virtio_mmio_free(r->vdev);
err_free:
	kfree(r);
	return ret;
}

static const struct of_device_id vrng_ids[] = {
	{.name = "virtio-rng", .compat = "virtio,mmio"},
	{},
};

static const struct device_driver rng_virtio_driver = {
	.name = "virtio-rng",
	.probe = vrng_probe,
	.of_match_table = vrng_ids,
};

module_late(rng_virtio_driver);
