// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * virtio-mmio transport: the registers, the ring and the completion wait.
 *
 * Both the modern (version 2) and the legacy (version 1) layout are handled
 * here, so a device driver never has to know which one the host offered.
 *
 * One request is in flight per queue: the drivers above serialize their
 * callers and the ring only ever holds a single descriptor chain.
 */

#include <io.h>
#include <of.h>
#include <defs.h>
#include <mmu.h>
#include <page.h>
#include <kmap.h>
#include <wait.h>
#include <delay.h>
#include <trace.h>
#include <cache.h>
#include <errno.h>
#include <kmalloc.h>
#include <interrupt.h>
#include <virtio.h>
#include <power.h>

/* every device the transport bound, re-armed from here after a resume */
static LIST_HEAD(__virtio_devs);

/* requests handed to a device and not completed yet, and the suspend flag */
static struct atomic_num __virtio_inflight = ATOMIC_INIT(0);
static struct atomic_num __virtio_frozen = ATOMIC_INIT(0);
static DECLARE_DEFAULT_WAITQ(__virtio_idle);

#define VIRTIO_DRAIN_TIMEOUT_USECS	10000000

/* virtio-mmio registers */
#define VIRTIO_MMIO_MAGIC_VALUE		    0x000
#define VIRTIO_MMIO_VERSION		        0x004
#define VIRTIO_MMIO_DEVICE_ID		    0x008
#define VIRTIO_MMIO_DEVICE_FEATURES	    0x010
#define VIRTIO_MMIO_DEVICE_FEAT_SEL	    0x014
#define VIRTIO_MMIO_DRIVER_FEATURES	    0x020
#define VIRTIO_MMIO_DRIVER_FEAT_SEL	    0x024
#define VIRTIO_MMIO_GUEST_PAGE_SIZE	    0x028
#define VIRTIO_MMIO_QUEUE_SEL		    0x030
#define VIRTIO_MMIO_QUEUE_NUM_MAX	    0x034
#define VIRTIO_MMIO_QUEUE_NUM		    0x038
#define VIRTIO_MMIO_QUEUE_ALIGN		    0x03c
#define VIRTIO_MMIO_QUEUE_PFN		    0x040
#define VIRTIO_MMIO_QUEUE_READY		    0x044
#define VIRTIO_MMIO_QUEUE_NOTIFY	    0x050
#define VIRTIO_MMIO_INTERRUPT_STATUS	0x060
#define VIRTIO_MMIO_INTERRUPT_ACK	    0x064

/* interrupt status bits */
#define VIRTIO_MMIO_INT_VRING		    0x1
#define VIRTIO_MMIO_INT_CONFIG		    0x2
#define VIRTIO_MMIO_STATUS		        0x070
#define VIRTIO_MMIO_QUEUE_DESC_LOW	    0x080
#define VIRTIO_MMIO_QUEUE_DESC_HIGH	    0x084
#define VIRTIO_MMIO_QUEUE_DRIVER_LOW	0x090
#define VIRTIO_MMIO_QUEUE_DRIVER_HIGH	0x094
#define VIRTIO_MMIO_QUEUE_DEVICE_LOW	0x0a0
#define VIRTIO_MMIO_QUEUE_DEVICE_HIGH	0x0a4
#define VIRTIO_MMIO_CONFIG		        0x100

#define VIRTIO_MAGIC_VALUE		        0x74726976
#define VIRTIO_VERSION_LEGACY		    1
#define VIRTIO_VERSION_MODERN		    2

#define VIRTIO_STATUS_ACKNOWLEDGE	    0x01
#define VIRTIO_STATUS_DRIVER		    0x02
#define VIRTIO_STATUS_DRIVER_OK		    0x04
#define VIRTIO_STATUS_FEATURES_OK	    0x08
#define VIRTIO_STATUS_FAILED		    0x80

/*
 * Private area: the rings and whatever the driver keeps next to them.
 *
 * The legacy transport rounds the end of the available ring up to
 * QueueAlign to find the used ring, so keep the used ring on that
 * boundary. Modern mode is told the used address explicitly, so the
 * same layout serves both.
 */
#define VIRTQ_AREA_SIZE			12288
#define VIRTQ_AREA_ALIGN		4096
#define VIRTQ_TAIL_ALIGN		64
#define VIRTQ_PFN_SHIFT			12
#define VIRTQ_OFF_DESC			0
#define VIRTQ_OFF_USED			VIRTQ_AREA_ALIGN

/*
 * The used ring sits a page in, and the descriptor table is what fits below
 * it. The available ring is not placed here: the legacy device puts it right
 * behind as many descriptors as the queue has, so its offset follows the
 * queue length.
 */
#define VIRTQ_DESC_MAX			8

/*
 * Nothing bounds the latency of a request: a busy queue or a host that has
 * paged the device model out can hold a completion for seconds. So the wait
 * only catches a device that is really gone; it is repeated before the ring
 * is written off, and every expiry is logged, so a soak that shows slow
 * requests and no failures reads as a loaded host, not a broken driver.
 */
#define VIRTQ_TIMEOUT_USECS		10000000
#define VIRTQ_TIMEOUT_TRIES		6

static inline uint32_t virtio_read(struct virtio_device *vdev,
		unsigned int off)
{
	return ioread32((uint8_t *)vdev->base + off);
}

static inline uint8_t virtio_read8(struct virtio_device *vdev,
		unsigned int off)
{
	return ioread8((uint8_t *)vdev->base + off);
}

static inline void virtio_write(struct virtio_device *vdev,
		unsigned int off, uint32_t val)
{
	iowrite32(val, (uint8_t *)vdev->base + off);
}

/*
 * The queue takes a 64-bit address in a low/high register pair. Go through
 * a uint64_t so a 32-bit build never shifts an unsigned long by 32.
 */
static inline void virtio_write_pa(struct virtio_device *vdev,
		unsigned int lo_reg, unsigned int hi_reg, uint64_t pa)
{
	virtio_write(vdev, lo_reg, (uint32_t)pa);
	virtio_write(vdev, hi_reg, (uint32_t)(pa >> 32));
}

/*
 * Take the device off a queue, so that it stops reading and writing the ring
 * before the memory behind it is given back. Legacy stops on a cleared page
 * number, the modern transport on the ready bit.
 */
static void virtqueue_deactivate(struct virtio_device *vdev, uint16_t index)
{
	virtio_write(vdev, VIRTIO_MMIO_QUEUE_SEL, index);
	if (vdev->legacy)
		virtio_write(vdev, VIRTIO_MMIO_QUEUE_PFN, 0);
	else
		virtio_write(vdev, VIRTIO_MMIO_QUEUE_READY, 0);
}

static inline void virtio_status_add(struct virtio_device *vdev, uint32_t bits)
{
	/*
	 * The status is one byte wide, and the rest of the word is the
	 * device's: only the byte is written back, the way the reference
	 * driver does it.
	 */
	virtio_write(vdev, VIRTIO_MMIO_STATUS,
		(virtio_read(vdev, VIRTIO_MMIO_STATUS) | bits) & 0xff);
}

/*
 * Hand the ring to the device: the three addresses, the length and the ready
 * bit. Called at setup and again after a reset; a queue that was written off
 * stays off.
 */
static void virtqueue_program(struct virtqueue *vq)
{
	struct virtio_device *vdev = vq->vdev;
	uint32_t avail = 0;

	if (vq->failed)
		return;

	/* the device starts from index zero after a reset: rewind with it */
	vq->avail->idx = 0;
	vq->used->idx = 0;
	vq->last_used = 0;
	flush_cache(vq->raw, VIRTQ_AREA_SIZE);

	virtio_write(vdev, VIRTIO_MMIO_QUEUE_SEL, vq->index);
	virtio_write(vdev, VIRTIO_MMIO_QUEUE_NUM, vq->num);

	if (vdev->legacy) {
		virtio_write(vdev, VIRTIO_MMIO_GUEST_PAGE_SIZE,
			VIRTQ_AREA_ALIGN);
		virtio_write(vdev, VIRTIO_MMIO_QUEUE_ALIGN, VIRTQ_AREA_ALIGN);
		virtio_write(vdev, VIRTIO_MMIO_QUEUE_PFN,
			(uint32_t)(vq->pa >> VIRTQ_PFN_SHIFT));
		return;
	}

	/* the device puts the available ring right behind the descriptors */
	avail = VIRTQ_OFF_DESC + vq->num * sizeof(struct virtq_desc);

	virtio_write_pa(vdev, VIRTIO_MMIO_QUEUE_DESC_LOW,
		VIRTIO_MMIO_QUEUE_DESC_HIGH, (uint64_t)vq->pa + VIRTQ_OFF_DESC);
	virtio_write_pa(vdev, VIRTIO_MMIO_QUEUE_DRIVER_LOW,
		VIRTIO_MMIO_QUEUE_DRIVER_HIGH, (uint64_t)vq->pa + avail);
	virtio_write_pa(vdev, VIRTIO_MMIO_QUEUE_DEVICE_LOW,
		VIRTIO_MMIO_QUEUE_DEVICE_HIGH, (uint64_t)vq->pa + VIRTQ_OFF_USED);

	virtio_write(vdev, VIRTIO_MMIO_QUEUE_READY, 1);
}

/*
 * The used index is the only thing read back, and the area is cacheable, so
 * the device view is refreshed explicitly.
 */
static bool virtqueue_done(struct virtqueue *vq)
{
	invalidate_cache(vq->used,
		sizeof(vq->used->flags) + sizeof(vq->used->idx));

	return vq->used->idx != vq->last_used;
}

static void virtqueue_irq(void *data)
{
	struct virtqueue *vq = data;

	/* the completion is in the used ring, the caller looks at it there */
	wakeup(&vq->wq);
}

/* the request this queue waits for is over */
static inline bool virtqueue_settled(struct virtqueue *vq)
{
	return virtqueue_done(vq);
}

/*
 * One line for the whole device, and the status word behind it does not say
 * which queue moved, so the transport acts as its own interrupt controller:
 * one child per queue, and a completion is offered to all of them -- the one
 * that did not move finds its used index unchanged and sleeps again.
 *
 * A driver that wants the config change bit has to read the config here: the
 * acknowledge below clears that bit with everything else.
 */
static void virtio_mmio_irq(void *data)
{
	struct virtio_device *vdev = data;
	uint32_t status = 0;
	unsigned int i = 0;

	status = virtio_read(vdev, VIRTIO_MMIO_INTERRUPT_STATUS);
	if (!status)
		return;

	/* the device holds the line until what it raised is acknowledged */
	virtio_write(vdev, VIRTIO_MMIO_INTERRUPT_ACK, status);

	/*
	 * Only the ring bit means a queue moved. A configuration change is not
	 * something this driver follows, so waking the queues for it would be a
	 * wakeup with nothing behind it.
	 */
	if (!(status & VIRTIO_MMIO_INT_VRING))
		return;

	for (i = 0; i < vdev->nr_queues; i++)
		irq_generic_invoke(vdev->ic, i);
}

/* the queues are enabled for as long as the device runs: nothing to mask */
static const struct irq_controller_ops virtio_mmio_ic_ops = {
	.name = "virtio-mmio",
};

static int virtio_negotiate(struct virtio_device *vdev, uint32_t features)
{
	uint32_t features_lo = 0, features_hi = 0;
	uint32_t driver_lo = 0, driver_hi = 0;
	uint32_t status = 0;

	virtio_write(vdev, VIRTIO_MMIO_STATUS, 0);
	udelay(10);
	virtio_status_add(vdev, VIRTIO_STATUS_ACKNOWLEDGE);
	virtio_status_add(vdev, VIRTIO_STATUS_DRIVER);

	if (vdev->legacy) {
		/*
		 * Each of the two feature words has a selector of its own: 0x14
		 * picks the half that the device features are read from, 0x24
		 * the half that the driver features are written to. Both are
		 * pointed at their low half first, because a device that comes
		 * up with a selector already at one answers with the high word,
		 * which on a legacy device is all zero.
		 */
		virtio_write(vdev, VIRTIO_MMIO_DEVICE_FEAT_SEL, 0);
		features_lo = virtio_read(vdev, VIRTIO_MMIO_DEVICE_FEATURES);
		driver_lo = features_lo & features;
		virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEAT_SEL, 0);
		virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEATURES, driver_lo);

		/* the legacy transport has no FEATURES_OK handshake */
		vdev->features = driver_lo;
		return 0;
	}

	virtio_write(vdev, VIRTIO_MMIO_DEVICE_FEAT_SEL, 0);
	features_lo = virtio_read(vdev, VIRTIO_MMIO_DEVICE_FEATURES);
	virtio_write(vdev, VIRTIO_MMIO_DEVICE_FEAT_SEL, 1);
	features_hi = virtio_read(vdev, VIRTIO_MMIO_DEVICE_FEATURES);

	/* the modern transport is only usable with VERSION_1 */
	if (!(features_hi & (1u << (VIRTIO_F_VERSION_1 - 32))))
		return -ENODEV;

	driver_lo = features_lo & features;
	driver_hi = 1u << (VIRTIO_F_VERSION_1 - 32);

	virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEAT_SEL, 0);
	virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEATURES, driver_lo);
	virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEAT_SEL, 1);
	virtio_write(vdev, VIRTIO_MMIO_DRIVER_FEATURES, driver_hi);

	virtio_status_add(vdev, VIRTIO_STATUS_FEATURES_OK);

	status = virtio_read(vdev, VIRTIO_MMIO_STATUS);
	if (!(status & VIRTIO_STATUS_FEATURES_OK))
		return -ENODEV;

	vdev->features = driver_lo;

	return 0;
}

struct virtio_device *virtio_mmio_probe(struct device_node *dn,
		uint32_t devid, uint32_t features, unsigned int nr_queues)
{
	struct virtio_device *vdev = NULL;
	uint32_t magic = 0, version = 0, id = 0;
	int ret = 0;

	/* a device with no queue would never raise the line */
	if (nr_queues == 0 || nr_queues > VIRTIO_MAX_QUEUES)
		return NULL;

	vdev = kzalloc(sizeof(struct virtio_device));
	if (!vdev)
		return NULL;

	/* the node names it until the driver gives it a shorter label */
	vdev->name = dn->id.name;
	vdev->nr_queues = nr_queues;
	vdev->base = of_iomap(dn, 0);
	if (!vdev->base)
		goto err_free;

	magic = virtio_read(vdev, VIRTIO_MMIO_MAGIC_VALUE);
	version = virtio_read(vdev, VIRTIO_MMIO_VERSION);
	id = virtio_read(vdev, VIRTIO_MMIO_DEVICE_ID);

	/*
	 * The transport answers even with nothing behind it, so the magic
	 * has to be checked before anything else is believed.
	 */
	if (magic != VIRTIO_MAGIC_VALUE || id != devid)
		goto err_iounmap;

	if (version != VIRTIO_VERSION_LEGACY &&
		version != VIRTIO_VERSION_MODERN)
		goto err_iounmap;

	vdev->legacy = (version == VIRTIO_VERSION_LEGACY);

	if (virtio_negotiate(vdev, features) != 0) {
		/* we are the driver by now, and it did not come up */
		virtio_mmio_fail(vdev);
		goto err_iounmap;
	}

	/*
	 * The line is taken last: a node that turns out to hold something
	 * else, or a device that will not come up, must not leave an
	 * interrupt behind.
	 */
	vdev->ic = irq_create_controller(dn, nr_queues, &virtio_mmio_ic_ops,
			vdev);
	if (!vdev->ic)
		goto err_iounmap;

	ret = irq_chained_register(vdev->ic, 0, virtio_mmio_irq, vdev);
	if (ret < 0)
		goto err_controller;

	vdev->irq = ret;

	/* what the driver set up, replayed when the device is re-armed */
	list_add_tail(&vdev->node, &__virtio_devs);

	return vdev;

err_controller:
	irq_remove_controller(vdev->ic);
err_iounmap:
	iounmap(vdev->base);
err_free:
	kfree(vdev);
	return NULL;
}

void virtio_mmio_fail(struct virtio_device *vdev)
{
	virtio_write(vdev, VIRTIO_MMIO_STATUS, VIRTIO_STATUS_FAILED);
}

void virtio_mmio_free(struct virtio_device *vdev)
{
	if (!vdev)
		return;

	/* a device that is gone must not be re-armed on the next resume */
	list_del(&vdev->node);

	/*
	 * The queues have to be gone by now: a child that outlives its
	 * controller would leave a desc behind, and the core says so.
	 */
	if (vdev->irq) {
		irq_unregister(vdev->irq);
		vdev->irq = 0;
	}

	if (vdev->ic) {
		irq_remove_controller(vdev->ic);
		vdev->ic = NULL;
	}

	if (vdev->base)
		iounmap(vdev->base);

	kfree(vdev);
}

static uint32_t virtqueue_tail_offset(uint16_t num)
{
	uint32_t used = 0;

	used = sizeof(struct virtq_used) +
		num * sizeof(struct virtq_used_elem) + sizeof(uint16_t);

	return VIRTQ_OFF_USED + roundup(used, VIRTQ_TAIL_ALIGN);
}

int virtqueue_setup(struct virtqueue *vq, struct virtio_device *vdev,
		unsigned int index, uint16_t num)
{
	uint32_t qmax = 0, tail = 0, avail = 0;
	int ret = 0;

	/*
	 * The rings sit in one block with the used ring a page in, so a queue
	 * longer than VIRTQ_DESC_MAX would run into it. The length is also what
	 * the ring indexes wrap on and what the spec asks to be a power of two;
	 * zero would be a division of it.
	 */
	if (!num || (num & (num - 1)) || (num > VIRTQ_DESC_MAX))
		return -EINVAL;

	/* the driver said at probe time how many queues it drives */
	if (index >= vdev->nr_queues)
		return -EINVAL;

	vq->vdev = vdev;
	vq->index = index;
	vq->num = num;
	vq->failed = false;
	waitqueue_init(&vq->wq);

	virtio_write(vdev, VIRTIO_MMIO_QUEUE_SEL, index);

	qmax = virtio_read(vdev, VIRTIO_MMIO_QUEUE_NUM_MAX);
	if (qmax < num)
		return -ENODEV;

	/*
	 * Larger than the slab classes, so this comes from the page allocator
	 * and is already page aligned, which the queue needs.
	 */
	vq->raw = kzalloc(VIRTQ_AREA_SIZE);
	if (!vq->raw)
		return -ENOMEM;

	vq->pa = virt_to_phys(vq->raw);
	vq->desc = (struct virtq_desc *)((uint8_t *)vq->raw + VIRTQ_OFF_DESC);

	/* the device puts the available ring right behind the descriptors */
	avail = VIRTQ_OFF_DESC + num * sizeof(struct virtq_desc);
	vq->avail = (struct virtq_avail *)((uint8_t *)vq->raw + avail);
	vq->used = (struct virtq_used *)((uint8_t *)vq->raw + VIRTQ_OFF_USED);

	tail = virtqueue_tail_offset(num);
	if (tail >= VIRTQ_AREA_SIZE) {
		ret = -ENOMEM;
		goto err_area;
	}

	vq->tail = (uint8_t *)vq->raw + tail;
	vq->tail_pa = vq->pa + tail;
	vq->tail_size = VIRTQ_AREA_SIZE - tail;

	/*
	 * The CPU works on the memory where the allocator put it and the
	 * device gets the physical address; every hand-over in between is
	 * covered by flush_cache()/invalidate_cache(). Mapping the same page a
	 * second time would only add a cache alias: on ARMv7 the two virtual
	 * addresses keep separate lines for one physical page, and a late
	 * write back of one alias then overwrites what the device put there
	 * through the other.
	 */

	if (vdev->legacy) {
		/*
		 * One page-aligned contiguous ring, named to the device by a 32
		 * bit page number. A ring that does not fit in the first 4 GB
		 * cannot be named, and a truncated page number would have the
		 * device read and write memory that is not the queue.
		 */
		if (((uint64_t)vq->pa >> VIRTQ_PFN_SHIFT) >> 32) {
			ret = -ENOTSUP;
			goto err_area;
		}
	}

	virtqueue_program(vq);

	/* the transport hands this ring back to the device on resume */
	vdev->vqs[index] = vq;

	/*
	 * The wait has to be in place before the device may run the queue, and
	 * a driver that hands it over before that would let a completion
	 * arrive with nobody to wake. DRIVER_OK, which is what starts the
	 * device, comes later still: virtio_ready().
	 */
	ret = irq_register_simple(vdev->ic, index, virtqueue_irq, vq);
	if (ret < 0) {
		/*
		 * The device is already told to run on this ring, so it has to
		 * be stopped before the memory goes away.
		 */
		virtqueue_deactivate(vdev, index);
		goto err_area;
	}

	vq->irq = ret;

	return 0;

err_area:
	kfree(vq->raw);
	vq->raw = NULL;
	return ret;
}

void virtqueue_free(struct virtqueue *vq)
{
	struct virtio_device *vdev = vq->vdev;

	if (vq->irq) {
		irq_unregister(vq->irq);
		vq->irq = 0;
	}

	/* the ring goes away, so the transport must not program it again */
	if (vdev && vq->index < vdev->nr_queues && vdev->vqs[vq->index] == vq)
		vdev->vqs[vq->index] = NULL;

	/*
	 * The ring goes away, so the device has to be taken off it first: one
	 * still pointed at it would keep writing completions into memory that
	 * no longer belongs to the queue.
	 */
	if (vdev)
		virtqueue_deactivate(vdev, vq->index);

	kfree(vq->raw);
	vq->raw = NULL;
}

void virtio_ready(struct virtio_device *vdev)
{
	if (!vdev || vdev->ready)
		return;

	vdev->ready = true;
	virtio_status_add(vdev, VIRTIO_STATUS_DRIVER_OK);
}

int virtqueue_kick(struct virtqueue *vq, unsigned int ndesc)
{
	long ret = 0;
	int tries = 0;

	/*
	 * A request that timed out is still in the ring: the device owns those
	 * descriptors until it completes them, so the queue cannot be reused.
	 * Refuse every later request rather than guess what the device did
	 * with the bytes.
	 */
	if (vq->failed)
		return -EIO;

	/* a device the driver has not released yet does not run its queues */
	if (!vq->vdev->ready)
		return -ENODEV;

	/*
	 * Count first, then look at the flag: the suspend sets the flag and
	 * then counts, so whichever runs second sees the other.
	 */
	atomic_inc(&__virtio_inflight);

	/* the machine is going down: refuse rather than lose the request */
	if (atomic_read(&__virtio_frozen) != 0) {
		atomic_dec(&__virtio_inflight);
		return -EBUSY;
	}

	/* publish the descriptors, then the available entry */
	vq->avail->ring[vq->avail->idx % vq->num] = 0;
	flush_cache(vq->desc, sizeof(struct virtq_desc) * ndesc);
	flush_cache(vq->avail, sizeof(struct virtq_avail) +
		(vq->num + 1) * sizeof(uint16_t));
	wmb();
	vq->avail->idx++;
	flush_cache(vq->avail, sizeof(struct virtq_avail) +
		(vq->num + 1) * sizeof(uint16_t));

	virtio_write(vq->vdev, VIRTIO_MMIO_QUEUE_NOTIFY, vq->index);

	/*
	 * A request cannot be cancelled, so the wait is not interruptible: a
	 * pending signal must not leave a request behind in the ring. A device
	 * that is merely slow is not a dead one, and a caller that gave up
	 * while the request was still in the ring could never use the device
	 * again, so the wait is repeated before the ring is written off.
	 */
	for (tries = 0; tries < VIRTQ_TIMEOUT_TRIES; tries++) {
		ret = wait_event_timeout(&vq->wq, virtqueue_settled(vq),
				VIRTQ_TIMEOUT_USECS);
		if (ret != 0)
			break;

		WMSG("%s: request slow, try %d/%d\n", vq->vdev->name,
				tries + 1, VIRTQ_TIMEOUT_TRIES);
	}

	if (ret == 0) {
		vq->failed = true;
		EMSG("%s: request timed out\n", vq->vdev->name);

		if (atomic_dec_return(&__virtio_inflight) == 0)
			wakeup(&__virtio_idle);

		return -ETIMEDOUT;
	}

	vq->last_used = vq->used->idx;

	if (atomic_dec_return(&__virtio_inflight) == 0)
		wakeup(&__virtio_idle);

	return 0;
}

uint32_t virtqueue_used_len(struct virtqueue *vq)
{
	struct virtq_used_elem *e = NULL;

	/*
	 * The used index is 16 bits and wraps, and the slot one below a wrapped
	 * index is the last of the ring: the cast keeps that sum unsigned, or
	 * the ring would be read an entry before its start.
	 */
	e = &vq->used->ring[(uint16_t)(vq->last_used - 1) % vq->num];

	/* the device wrote this, the line may still hold the old index */
	invalidate_cache(e, sizeof(*e));

	return e->len;
}

uint32_t virtio_config_read(struct virtio_device *vdev, unsigned int off)
{
	uint32_t val = 0;
	unsigned int i = 0;

	/*
	 * A legacy transport is not required to do anything wider than byte
	 * accesses to the device configuration space, and the virtio block
	 * device of the VE FVP does not: it answers a word read with a bus
	 * error, which reaches the driver as a synchronous external abort. So
	 * the word is put together a byte at a time, which costs nothing at
	 * the two places the configuration is read.
	 */
	if (vdev->legacy) {
		for (i = 0; i < sizeof(val); i++)
			val |= (uint32_t)virtio_read8(vdev,
				VIRTIO_MMIO_CONFIG + off + i) << (8 * i);

		return val;
	}

	return virtio_read(vdev, VIRTIO_MMIO_CONFIG + off);
}

/*
 * The walk runs with the IRQs off in this thread and past the point where
 * the peers were parked, so a request in flight may never be completed (its
 * interrupt can no longer be taken). Give it a window to finish anyway and go
 * on afterwards: the devices are reset either way, the count is only what
 * tells whether the suspend cost somebody a request.
 */
static void virtio_io_freeze(void)
{
	int left = 0;

	atomic_set(&__virtio_frozen, 1);

	left = atomic_read(&__virtio_inflight);
	IMSG("virtio: freeze, %d request(s) in flight\n", left);

	if (left != 0) {
		wait_event_timeout(&__virtio_idle,
				atomic_read(&__virtio_inflight) == 0,
				VIRTIO_DRAIN_TIMEOUT_USECS);

		left = atomic_read(&__virtio_inflight);
		if (left != 0)
			EMSG("virtio: %d request(s) still in flight\n", left);
		else
			IMSG("virtio: drained\n");
	}
}

static void virtio_io_thaw(void)
{
	atomic_set(&__virtio_frozen, 0);
}

/*
 * The transport knows how a device is programmed, so the whole of virtio
 * rides the suspend here and no driver has to know about the reset.
 *
 * The drain below waits on a queue, so this has to run while the caller is
 * still a live entity: it is declared after the scheduler in .power, which
 * makes it the first of the two on the way down.
 */
static int virtio_suspend(void *data)
{
	struct virtio_device *vdev = NULL;

	/* nothing may be in a ring before the devices are put back in reset */
	virtio_io_freeze();

	list_for_each_entry(vdev, &__virtio_devs, node) {
		vdev->ready = false;
		virtio_write(vdev, VIRTIO_MMIO_STATUS, 0);
	}

	return 0;
}

/* the device answers in its reset state: negotiate and re-arm it from DRAM */
static int virtio_resume(void *data)
{
	struct virtio_device *vdev = NULL;
	unsigned int i = 0;

	list_for_each_entry(vdev, &__virtio_devs, node) {
		vdev->ready = false;

		if (virtio_negotiate(vdev, vdev->features) != 0) {
			EMSG("virtio %s: came back unusable\n", vdev->name);
			virtio_mmio_fail(vdev);
			continue;
		}

		for (i = 0; i < vdev->nr_queues; i++) {
			if (vdev->vqs[i])
				virtqueue_program(vdev->vqs[i]);
		}

		virtio_ready(vdev);
	}

	/* the devices answer again */
	virtio_io_thaw();

	return 0;
}

DECLARE_POWER(virtio, virtio_suspend, virtio_resume, NULL);
