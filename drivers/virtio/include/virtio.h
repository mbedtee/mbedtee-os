/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * virtio-mmio transport
 */

#ifndef _VIRTIO_H
#define _VIRTIO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <wait.h>
#include <list.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

struct device_node;
struct irq_controller;

/* the queues one device may hand to the transport */
#define VIRTIO_MAX_QUEUES		4

/* the device IDs a driver here speaks */
#define VIRTIO_ID_BLOCK			2
#define VIRTIO_ID_RNG			4

/* feature bits from 32 up live in the second word */
#define VIRTIO_F_VERSION_1		32

/* descriptor flags */
#define VIRTQ_DESC_F_NEXT		0x01
#define VIRTQ_DESC_F_WRITE		0x02

struct virtq_desc {
	uint64_t addr;
	uint32_t len;
	uint16_t flags;
	uint16_t next;
};

/*
 * The rings live in one page aligned block per queue. The transport sizes
 * them from the queue length and hands the driver what is left over, so
 * neither side has to know an offset of the other.
 */
struct virtq_avail {
	uint16_t flags;
	uint16_t idx;
	uint16_t ring[];
};

struct virtq_used_elem {
	uint32_t id;
	uint32_t len;
};

struct virtq_used {
	uint16_t flags;
	uint16_t idx;
	struct virtq_used_elem ring[];
};

struct virtio_device {
	/* who owns the queue in a message: the node, or what the driver set */
	const char *name;
	void *base;
	uint32_t features;	/* what the device and the driver agreed on */
	bool legacy;
	bool ready;		/* DRIVER_OK is written, the queue may run */

	/*
	 * The device raises one line for all of its queues, so the transport
	 * demultiplexes it into one child interrupt per queue and is the
	 * interrupt controller of its own queues.
	 */
	struct irq_controller *ic;
	unsigned int irq;	/* that line, as the core knows it */
	unsigned int nr_queues;

	/* what the driver set up, replayed after the reset of a suspend */
	struct virtqueue *vqs[VIRTIO_MAX_QUEUES];
	struct list_head node;	/* the transport's registry */
};

struct virtqueue {
	struct virtio_device *vdev;
	struct virtq_desc *desc;
	struct virtq_avail *avail;
	struct virtq_used *used;
	void *raw;		/* the private area, rings included */
	void *tail;		/* what the rings leave to the driver */
	size_t tail_size;	/* how many bytes @tail holds */
	unsigned long pa;
	unsigned long tail_pa;
	uint16_t index;		/* which queue of the device this is */
	uint16_t num;
	uint16_t last_used;
	unsigned int irq;
	bool failed;		/* a request timed out, the ring is unusable */
	struct waitqueue wq;
};

/*
 * Bind the virtio-mmio transport at @dn when it carries a device of type
 * @devid; @features is what the driver asks for, and it runs with whatever
 * part of that the device offers. NULL when it is not one, or when it would
 * not come up.
 *
 * @nr_queues is how many queues the driver drives: each of them gets its own
 * interrupt, and asking for a queue beyond that count is refused.
 */
struct virtio_device *virtio_mmio_probe(struct device_node *dn,
		uint32_t devid, uint32_t features, unsigned int nr_queues);

/* the device answered but cannot be used: park it, as the spec asks */
void virtio_mmio_fail(struct virtio_device *vdev);
void virtio_mmio_free(struct virtio_device *vdev);

int virtqueue_setup(struct virtqueue *vq, struct virtio_device *vdev,
		unsigned int index, uint16_t num);
void virtqueue_free(struct virtqueue *vq);

/*
 * Tell the device every queue it was given is set up, which is what starts
 * it. A driver calls it once, after the last virtqueue_setup(); a request
 * handed to a device that was never released is refused.
 */
void virtio_ready(struct virtio_device *vdev);

/*
 * Hand the chain that starts at descriptor 0 over and wait for the used
 * ring. @ndesc is the length of the chain, so the right part of it is
 * flushed. The buffers the descriptors point at are the driver's to flush,
 * the rings are done here.
 */
int virtqueue_kick(struct virtqueue *vq, unsigned int ndesc);

/*
 * How much the device wrote into the request that just completed. A request
 * the device only reads leaves it at zero, so it says nothing about how much
 * of an outgoing buffer was taken.
 */
uint32_t virtqueue_used_len(struct virtqueue *vq);

uint32_t virtio_config_read(struct virtio_device *vdev, unsigned int off);

#ifdef __cplusplus
}
#endif

#endif
