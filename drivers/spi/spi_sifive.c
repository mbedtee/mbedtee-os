// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * SiFive SPI controller (PIO, one line per command, four for quad data)
 *
 * The FIFO is used the way mainline does: fill a batch, wait once, drain it.
 * The direct-map flash path is left alone (read-only, not modelled in QEMU).
 */

#include <io.h>
#include <of.h>
#include <errno.h>
#include <trace.h>
#include <driver.h>
#include <kmalloc.h>
#include <interrupt.h>
#include <wait.h>

#include <spi.h>

#define SPI_SIFIVE_SCKDIV		0x00
#define SPI_SIFIVE_SCKMODE		0x04
#define SPI_SIFIVE_CSID			0x10
#define SPI_SIFIVE_CSDEF		0x14
#define SPI_SIFIVE_CSMODE		0x18
#define SPI_SIFIVE_DELAY0		0x28
#define SPI_SIFIVE_DELAY1		0x2c
#define SPI_SIFIVE_FMT			0x40
#define SPI_SIFIVE_TXDATA		0x48
#define SPI_SIFIVE_RXDATA		0x4c
#define SPI_SIFIVE_TXMARK		0x50
#define SPI_SIFIVE_RXMARK		0x54
#define SPI_SIFIVE_FCTRL		0x60
#define SPI_SIFIVE_FFMT			0x64
#define SPI_SIFIVE_IE			0x70
#define SPI_SIFIVE_IP			0x74

#define SPI_SIFIVE_TXMARK_VALUE		1
#define SPI_SIFIVE_RXMARK_VALUE		0
/* frames the controller buffers in each direction; mainline's default */
#define SPI_SIFIVE_FIFO_DEPTH		8
/* spin budget before sleeping, then the wall-clock cap; both in microseconds */
#define SPI_SIFIVE_SPIN			1000
#define SPI_SIFIVE_TIMEOUT		10000000

#define SPI_SIFIVE_SCKDIV_MASK		0xfff
#define SPI_SIFIVE_CSMODE_AUTO		0
#define SPI_SIFIVE_CSMODE_HOLD		2
#define SPI_SIFIVE_FMT_PROTO_SINGLE	0
#define SPI_SIFIVE_FMT_PROTO_QUAD	2
#define SPI_SIFIVE_FMT_ENDIAN		(1u << 2)
#define SPI_SIFIVE_FMT_DIR		(1u << 3)
#define SPI_SIFIVE_FMT_LEN(x)		((unsigned int)(x) << 16)
#define SPI_SIFIVE_TXDATA_FULL		(1u << 31)
#define SPI_SIFIVE_RXDATA_EMPTY		(1u << 31)
#define SPI_SIFIVE_IP_TXWM		(1u << 0)
#define SPI_SIFIVE_IP_RXWM		(1u << 1)

struct spi_sifive {
	void *base;
	unsigned long clock_hz;
	unsigned int fifo_depth;
	int irq;
	/* what the handler saw, for the waiter to look at */
	unsigned int ip;
	struct waitqueue wq;
	struct spi_controller ctrl;
};

static inline unsigned int spi_sifive_read(struct spi_sifive *spi,
		unsigned int off)
{
	return ioread32(spi->base + off);
}

static inline void spi_sifive_write(struct spi_sifive *spi, unsigned int off,
		unsigned int val)
{
	iowrite32(val, spi->base + off);
}

static void spi_sifive_set_div(struct spi_sifive *spi, unsigned int speed_hz)
{
	unsigned long div = 0;

	if (speed_hz == 0)
		speed_hz = 1000000;

	/*
	 * f_sck = f_in / (2 * (div + 1)): round the divider up, never down.
	 * (f_in - 1) / period + 1 is the ceiling, and cannot overflow.
	 */
	if (spi->clock_hz > (unsigned long)speed_hz * 2)
		div = (spi->clock_hz - 1) / ((unsigned long)speed_hz * 2);

	if (div > SPI_SIFIVE_SCKDIV_MASK)
		div = SPI_SIFIVE_SCKDIV_MASK;

	spi_sifive_write(spi, SPI_SIFIVE_SCKDIV, div);
}

/* one interrupt per frame either way; the waiter re-arms what it needs */
static void spi_sifive_irq(void *data)
{
	struct spi_sifive *ss = data;
	unsigned int ip = spi_sifive_read(ss, SPI_SIFIVE_IP);

	if (!(ip & (SPI_SIFIVE_IP_TXWM | SPI_SIFIVE_IP_RXWM)))
		return;

	spi_sifive_write(ss, SPI_SIFIVE_IE, 0);
	ss->ip = ip;
	wakeup(&ss->wq);
}

/* look first, then arm the interrupt and sleep; re-read once after arming */
static int spi_sifive_wait(struct spi_sifive *ss, unsigned int bit)
{
	unsigned int spin = SPI_SIFIVE_SPIN;
	unsigned int ip = 0;

	while (spin-- != 0) {
		if (spi_sifive_read(ss, SPI_SIFIVE_IP) & bit)
			return 0;
	}

	ss->ip = 0;
	spi_sifive_write(ss, SPI_SIFIVE_IE,
		bit & (SPI_SIFIVE_IP_TXWM | SPI_SIFIVE_IP_RXWM));

	ip = spi_sifive_read(ss, SPI_SIFIVE_IP);
	if (ip & bit) {
		spi_sifive_write(ss, SPI_SIFIVE_IE, 0);
		return 0;
	}

	if (wait_event_timeout(&ss->wq, ss->ip & bit, SPI_SIFIVE_TIMEOUT) == 0) {
		spi_sifive_write(ss, SPI_SIFIVE_IE, 0);
		return -ETIMEDOUT;
	}

	return 0;
}

static void spi_sifive_tx(struct spi_sifive *ss, uint8_t tx)
{
	spi_sifive_write(ss, SPI_SIFIVE_TXDATA, tx);
}

static int spi_sifive_rx(struct spi_sifive *ss, uint8_t *rx)
{
	unsigned int val = spi_sifive_read(ss, SPI_SIFIVE_RXDATA);

	if (val & SPI_SIFIVE_RXDATA_EMPTY)
		return -EIO;

	*rx = val & 0xff;

	return 0;
}

/*
 * Fill a batch, wait once, drain it. TXWM is "FIFO empty", so a send-only
 * batch has left the controller when the wait returns - which is what lets
 * flash_read() switch width before the data phase. A NULL @tx sends 0xff.
 */
static int spi_sifive_xfer(struct spi_sifive *ss, const uint8_t *tx,
		uint8_t *rx, size_t len)
{
	size_t done = 0;
	int ret = 0;

	while (done < len) {
		size_t n = len - done;
		size_t i = 0;

		if (n > ss->fifo_depth)
			n = ss->fifo_depth;

		for (i = 0; i < n; i++)
			spi_sifive_tx(ss, tx ? tx[done + i] : 0xff);

		if (!rx) {
			ret = spi_sifive_wait(ss, SPI_SIFIVE_IP_TXWM);
			if (ret != 0)
				return ret;

			done += n;
			continue;
		}

		/* the watermark says this batch has arrived whole */
		spi_sifive_write(ss, SPI_SIFIVE_RXMARK, n - 1);

		ret = spi_sifive_wait(ss, SPI_SIFIVE_IP_RXWM);
		if (ret != 0)
			return ret;

		for (i = 0; i < n; i++) {
			ret = spi_sifive_rx(ss, &rx[done + i]);
			if (ret != 0)
				return ret;
		}

		done += n;
	}

	return 0;
}

/* the parts of the controller every transfer relies on, restored on resume */
static void spi_sifive_hw_init(struct spi_sifive *ss)
{
	/* all ones: a released chip select sits high, and HOLD pulls it low */
	spi_sifive_write(ss, SPI_SIFIVE_CSDEF,
		(1u << ss->ctrl.num_cs) - 1);

	spi_sifive_write(ss, SPI_SIFIVE_IE, 0);
	spi_sifive_write(ss, SPI_SIFIVE_TXMARK, SPI_SIFIVE_TXMARK_VALUE);
	spi_sifive_write(ss, SPI_SIFIVE_RXMARK, SPI_SIFIVE_RXMARK_VALUE);
	spi_sifive_write(ss, SPI_SIFIVE_DELAY0, 0);
	spi_sifive_write(ss, SPI_SIFIVE_DELAY1, 0);
	spi_sifive_write(ss, SPI_SIFIVE_FCTRL, 0);
	spi_sifive_write(ss, SPI_SIFIVE_FFMT, 0);
}

static int spi_sifive_resume(struct spi_controller *ctrl)
{
	struct spi_sifive *ss = ctrl->priv;

	spi_sifive_hw_init(ss);

	return 0;
}

static int spi_sifive_setup(struct spi_controller *ctrl,
		struct spi_device *spi)
{
	struct spi_sifive *ss = ctrl->priv;
	unsigned int fmt = 0;

	spi_sifive_write(ss, SPI_SIFIVE_CSID, spi->cs);
	spi_sifive_write(ss, SPI_SIFIVE_SCKMODE, spi->mode &
		(SPI_MODE_CPHA | SPI_MODE_CPOL));
	spi_sifive_set_div(ss, spi->max_speed_hz);

	/* 8-bit frames, MSB first, single-bit protocol by default */
	fmt = SPI_SIFIVE_FMT_LEN(8) | SPI_SIFIVE_FMT_PROTO_SINGLE;

	if (spi->mode & SPI_MODE_LSB_FIRST)
		fmt |= SPI_SIFIVE_FMT_ENDIAN;

	spi_sifive_write(ss, SPI_SIFIVE_FMT, fmt);

	return 0;
}

static int spi_sifive_set_cs(struct spi_controller *ctrl,
		struct spi_device *spi, bool enable)
{
	struct spi_sifive *ss = ctrl->priv;

	/* HOLD selects the line too, so CSID is written first in setup() */
	if (spi->mode & SPI_MODE_CS_HIGH)
		enable = !enable;

	spi_sifive_write(ss, SPI_SIFIVE_CSMODE,
		enable ? SPI_SIFIVE_CSMODE_HOLD : SPI_SIFIVE_CSMODE_AUTO);

	return 0;
}

static int spi_sifive_transfer_one(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_transfer *xfer)
{
	struct spi_sifive *ss = ctrl->priv;
	const uint8_t *tx = xfer->tx_buf;
	uint8_t *rx = xfer->rx_buf;
	unsigned int fmt = 0, proto = SPI_SIFIVE_FMT_PROTO_SINGLE;

	if ((xfer->tx_nbits == SPI_NBITS_QUAD) ||
			(xfer->rx_nbits == SPI_NBITS_QUAD))
		proto = SPI_SIFIVE_FMT_PROTO_QUAD;

	fmt = SPI_SIFIVE_FMT_LEN(8) | proto;
	if (spi->mode & SPI_MODE_LSB_FIRST)
		fmt |= SPI_SIFIVE_FMT_ENDIAN;
	if (!rx)
		fmt |= SPI_SIFIVE_FMT_DIR;
	spi_sifive_write(ss, SPI_SIFIVE_FMT, fmt);

	return spi_sifive_xfer(ss, tx, rx, xfer->len);
}

/* width comes from FMT: the switch is one register write with CS held */
static int spi_sifive_flash_read(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_flash_read *r)
{
	struct spi_sifive *ss = ctrl->priv;
	unsigned int op_fmt = SPI_SIFIVE_FMT_LEN(8) |
		SPI_SIFIVE_FMT_PROTO_SINGLE | SPI_SIFIVE_FMT_DIR;
	unsigned int data_fmt = SPI_SIFIVE_FMT_LEN(8) |
		SPI_SIFIVE_FMT_PROTO_QUAD;
	uint8_t *buf = r->buf;
	uint8_t hdr[1 + 4];
	size_t i = 0;
	int ret = 0;

	if (r->nbits != SPI_NBITS_QUAD)
		return -ENOTSUP;
	if ((r->alen != 3) && (r->alen != 4))
		return -ENOTSUP;

	/* the dummy clocks are whole eight-bit frames on the one line */
	if ((r->dummy % 8) != 0)
		return -ENOTSUP;

	if (spi->mode & SPI_MODE_LSB_FIRST) {
		op_fmt |= SPI_SIFIVE_FMT_ENDIAN;
		data_fmt |= SPI_SIFIVE_FMT_ENDIAN;
	}

	/* opcode and address leave together, one whole line each */
	hdr[0] = r->opcode;
	for (i = 0; i < r->alen; i++)
		hdr[1 + i] = r->addr >> (8 * (r->alen - 1 - i));

	spi_sifive_write(ss, SPI_SIFIVE_FMT, op_fmt);

	ret = spi_sifive_xfer(ss, hdr, NULL, 1 + r->alen);
	if (ret != 0)
		return ret;

	if (r->dummy != 0) {
		ret = spi_sifive_xfer(ss, NULL, NULL, r->dummy / 8);
		if (ret != 0)
			return ret;
	}

	spi_sifive_write(ss, SPI_SIFIVE_FMT, data_fmt);

	return spi_sifive_xfer(ss, NULL, buf, r->len);
}

static const struct spi_controller_ops spi_sifive_ops = {
	.setup = spi_sifive_setup,
	.set_cs = spi_sifive_set_cs,
	.transfer_one = spi_sifive_transfer_one,
	.flash_read = spi_sifive_flash_read,
	.resume = spi_sifive_resume,
};

static int __init spi_sifive_probe(struct device *dev)
{
	int ret = 0;
	unsigned int num_cs = 1, clock_hz = 33333333;
	struct device_node *dn = container_of(dev, struct device_node, dev);
	struct spi_sifive *ss = NULL;

	ss = kzalloc(sizeof(*ss));
	if (!ss)
		return -ENOMEM;

	ss->base = of_iomap(dn, 0);
	if (!ss->base) {
		ret = -ENODEV;
		goto err_free;
	}

	ss->fifo_depth = SPI_SIFIVE_FIFO_DEPTH;
	of_property_read_u32(dn, "sifive,fifo-depth", &ss->fifo_depth);
	if ((ss->fifo_depth == 0) || (ss->fifo_depth > 64))
		ss->fifo_depth = SPI_SIFIVE_FIFO_DEPTH;

	of_property_read_u32(dn, "num-cs", &num_cs);
	of_property_read_u32(dn, "clock-frequency", &clock_hz);

	if ((num_cs == 0) || (num_cs > 31))
		num_cs = 1;

	ss->clock_hz = clock_hz;
	ss->ctrl.name = "sifive-spi";
	ss->ctrl.dn = dn;
	ss->ctrl.ops = &spi_sifive_ops;
	ss->ctrl.num_cs = num_cs;
	ss->ctrl.caps = SPI_CAP_RX_QUAD | SPI_CAP_TX_QUAD;
	ss->ctrl.priv = ss;

	spi_sifive_hw_init(ss);

	waitqueue_init(&ss->wq);
	ss->irq = irq_register(dn, spi_sifive_irq, ss);
	if (ss->irq < 0) {
		ret = ss->irq;
		goto err_free;
	}

	ret = spi_register_controller(&ss->ctrl);
	if (ret != 0)
		goto err_free;

	dev_set_drvdata(dev, ss);

	return 0;

err_free:
	/* IRQ 0 is never allocated, so zero means registration did not happen */
	if (ss->irq > 0)
		irq_unregister(ss->irq);
	kfree(ss);
	return ret;
}

static const struct of_device_id spi_sifive_ids[] = {
	{.name = "spi", .compat = "sifive,spi0"},
	{},
};

static const struct device_driver spi_sifive_driver = {
	.name = "sifive-spi",
	.probe = spi_sifive_probe,
	.of_match_table = spi_sifive_ids,
};

module_driver(spi_sifive_driver);
