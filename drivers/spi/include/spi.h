/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * SPI controller and device framework
 */

#ifndef _SPI_H
#define _SPI_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <list.h>
#include <mutex.h>

struct device_node;
struct spi_controller;

/*
 * One half- or full-duplex buffer pair; chip select stays asserted until the
 * whole message is done. @tx_nbits/@rx_nbits: 1 (or 0) single, 4 quad. Dual
 * is named but not driven: asking for it is refused.
 */
struct spi_transfer {
	const void *tx_buf;	/* bytes to send, NULL sends 0xff */
	void *rx_buf;		/* bytes received, NULL discards them */
	size_t len;
	unsigned int tx_nbits;
	unsigned int rx_nbits;
};

#define SPI_NBITS_SINGLE	1
#define SPI_NBITS_DUAL		2
#define SPI_NBITS_QUAD		4

/* what a controller can drive, one bit per direction and width */
#define SPI_CAP_RX_DUAL		(1u << 0)
#define SPI_CAP_RX_QUAD		(1u << 1)
#define SPI_CAP_TX_DUAL		(1u << 2)
#define SPI_CAP_TX_QUAD		(1u << 3)

/*
 * One flash command for a controller engine: opcode, address, dummy clocks,
 * then the data. A transfer list cannot express the width change between
 * address and data.
 */
struct spi_flash_read {
	uint8_t opcode;
	uint32_t addr;
	unsigned int alen;	/* address bytes, 0 when the command has none */
	unsigned int dummy;	/* clock cycles between address and data */
	void *buf;
	size_t len;
	unsigned int nbits;	/* data lines: 1, 2 or 4 */
};

struct spi_device {
	struct spi_controller *ctrl;
	unsigned int cs;
	unsigned int max_speed_hz;
	unsigned int mode;
	/* the widths this device is wired for, from the device tree */
	unsigned int tx_nbits;
	unsigned int rx_nbits;

	/* one device on the controller's list, for the sleepable resume */
	struct list_head node;
	/* called after a suspend may have cut the power; may sleep */
	int (*resume)(struct spi_device *spi);
};

struct spi_controller_ops {
	/* apply the device clock, mode and chip select before a message */
	int (*setup)(struct spi_controller *ctrl, struct spi_device *spi);
	/* assert or release the chip select line of @spi */
	int (*set_cs)(struct spi_controller *ctrl, struct spi_device *spi,
			bool enable);
	/* shift one transfer out and in, chip select is already asserted */
	int (*transfer_one)(struct spi_controller *ctrl,
			struct spi_device *spi,
			const struct spi_transfer *xfer);
	/* NULL when every command goes through transfer_one() */
	int (*flash_read)(struct spi_controller *ctrl,
			struct spi_device *spi,
			const struct spi_flash_read *r);
	/* put the controller back after it lost power, before a message */
	int (*resume)(struct spi_controller *ctrl);
};

struct spi_controller {
	const char *name;
	struct device_node *dn;
	const struct spi_controller_ops *ops;
	void *priv;

	/* one message at a time, the controller owns the bus */
	struct mutex lock;
	struct list_head node;
	/* every device on this controller, in probe order */
	struct list_head devices;

	unsigned int num_cs;
	/* SPI_CAP_*, what the data lines can do */
	unsigned int caps;
};

/* same bit layout as the usual SPI mode word */
#define SPI_MODE_CPHA		(1u << 0)
#define SPI_MODE_CPOL		(1u << 1)
#define SPI_MODE_CS_HIGH	(1u << 2)
#define SPI_MODE_LSB_FIRST	(1u << 3)

int spi_register_controller(struct spi_controller *ctrl);
struct spi_controller *spi_controller_get(struct device_node *dn);

void spi_device_init(struct spi_device *spi, struct spi_controller *ctrl,
		unsigned int cs);
void spi_device_add(struct spi_device *spi);
int spi_device_setup(struct spi_device *spi);

/* can this device read with @nbits data lines through the flash engine? */
bool spi_can_flash_read(struct spi_device *spi, unsigned int nbits);

/* can this device shift data out on @nbits lines? */
bool spi_can_wide_write(struct spi_device *spi, unsigned int nbits);

/* run one flash command through the engine, chip select handled here */
int spi_flash_read(struct spi_device *spi, const struct spi_flash_read *r);

/*
 * Run a message as one chip select window. @xfers may be NULL only when
 * @n is zero. Return 0 or the first negative errno.
 */
int spi_sync(struct spi_device *spi, const struct spi_transfer *xfers,
		unsigned int n);

#ifdef __cplusplus
}
#endif

#endif /* _SPI_H */
