// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * ASPEED SMC flash controller, user mode
 *
 * The window becomes a byte pipe: the driver sends the opcode, address and
 * data itself, so the controller never has to know the part.
 */

#include <of.h>
#include <io.h>
#include <errno.h>
#include <string.h>
#include <driver.h>
#include <kmalloc.h>
#include <init.h>

#include <spi.h>

/* the SMC register bank, one per controller */
#define SMC_CONF			0x00
#define SMC_CONF_ENABLE_W0		16
#define SMC_CONF_FLASH_TYPE0		0
#define SMC_CONF_FLASH_TYPE_MASK	0x3
#define SMC_CONF_FLASH_TYPE_SPI	0x2
/* 4-byte address mode: two bits per CS, written shifted by the CS number */
#define SMC_CE_CTRL			0x04
#define SMC_CE_CTRL_EXTENDED		0x11
#define SMC_CTRL0			0x10
#define SMC_CTRL_CE_STOP_ACTIVE	(1u << 2)
#define SMC_CTRL_USERMODE		0x3
#define SMC_CTRL_FREADMODE		0x1
#define SMC_CTRL_CLOCK_SHIFT		8
#define SMC_CTRL_DUMMY_LOW_SHIFT	6
#define SMC_CTRL_DUMMY_LOW_MASK	0x3
#define SMC_CTRL_DUMMY_HIGH_SHIFT	14
#define SMC_CTRL_CMD_SHIFT		16
#define SMC_CTRL_CMD_MASK		0xff
/* bits 30:28 pick the data width (0 one, bit 29 two, bit 30 four) */
#define SMC_CTRL_IO_MODE_MASK		(0x7u << 28)
#define SMC_CTRL_IO_QUAD_DATA		(1u << 30)

/* the window of one chip select; the next one starts 128 MiB higher */
#define SMC_CS_STRIDE			0x08000000u

/* a CS slot in the window, 1 MiB units: start in [11:4], end in [27:20] */
#define SMC_SEG_ADDR0			0x30
#define SMC_SEG_ADDR_MASK		0x0ff00000u
#define SMC_SEG_ADDR_SHIFT		16

/* the HCLK divisor in CEx is a mask, not a number: index 0 is HCLK/1 */
static const uint8_t smc_clock_masks[16] = {
	15, 7, 14, 6, 13, 5, 12, 4, 11, 3, 10, 2, 9, 1, 8, 0
};

struct spi_aspeed {
	void *base;
	void *window;
	unsigned int clock_hz;
	struct spi_controller ctrl;
};

static int spi_aspeed_setup(struct spi_controller *ctrl,
		struct spi_device *spi)
{
	struct spi_aspeed *smc = ctrl->priv;
	unsigned int conf = 0, ctrl_val = 0;
	unsigned int seg = 0;
	unsigned int div = 0;
	uint64_t start = 0, end = 0;

	/* this driver only drives the plain 8-bit mode 0 protocol */
	if (spi->mode & (SPI_MODE_CPHA | SPI_MODE_CPOL | SPI_MODE_LSB_FIRST))
		return -ENOTSUP;

	if (spi->max_speed_hz == 0)
		return -EINVAL;

	div = (smc->clock_hz + spi->max_speed_hz - 1) / spi->max_speed_hz;
	if (div < 1)
		div = 1;
	if (div > 16)
		div = 16;

	conf = ioread32(smc->base + SMC_CONF);
	conf &= ~(SMC_CONF_FLASH_TYPE_MASK <<
		(SMC_CONF_FLASH_TYPE0 + 2 * spi->cs));
	conf |= SMC_CONF_FLASH_TYPE_SPI <<
		(SMC_CONF_FLASH_TYPE0 + 2 * spi->cs);
	conf |= 1u << (SMC_CONF_ENABLE_W0 + spi->cs);
	iowrite32(conf, smc->base + SMC_CONF);

	/* configured but not selected: chip select stays released */
	ctrl_val = smc_clock_masks[div - 1] << SMC_CTRL_CLOCK_SHIFT;
	ctrl_val |= SMC_CTRL_USERMODE | SMC_CTRL_CE_STOP_ACTIVE;
	iowrite32(ctrl_val, smc->base + SMC_CTRL0 + 4 * spi->cs);

	/*
	 * The window needs its slot per CS; the byte pipe ignores the
	 * address, so this only matters for the fast-read path.
	 */
	start = (uint64_t)spi->cs * SMC_CS_STRIDE;
	end = start + SMC_CS_STRIDE - 1;
	seg = ((start & SMC_SEG_ADDR_MASK) >> SMC_SEG_ADDR_SHIFT) |
		(end & SMC_SEG_ADDR_MASK);
	iowrite32(seg, smc->base + SMC_SEG_ADDR0 + 4 * spi->cs);

	return 0;
}

static int spi_aspeed_set_cs(struct spi_controller *ctrl,
		struct spi_device *spi, bool enable)
{
	struct spi_aspeed *smc = ctrl->priv;
	unsigned int reg = SMC_CTRL0 + 4 * spi->cs;
	unsigned int ctrl_val = 0;

	ctrl_val = ioread32(smc->base + reg);

	/* user mode holds the chip select until the stop bit is set */
	ctrl_val |= SMC_CTRL_USERMODE;
	if (enable)
		ctrl_val &= ~SMC_CTRL_CE_STOP_ACTIVE;
	else
		ctrl_val |= SMC_CTRL_CE_STOP_ACTIVE;

	iowrite32(ctrl_val, smc->base + reg);

	return 0;
}

static int spi_aspeed_transfer_one(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_transfer *xfer)
{
	struct spi_aspeed *smc = ctrl->priv;
	unsigned int reg = SMC_CTRL0 + 4 * spi->cs;
	unsigned int ctrl_val = 0;
	unsigned int wide = 0;
	uint8_t *win = smc->window;
	const uint8_t *tx = xfer->tx_buf;
	uint8_t *rx = xfer->rx_buf;
	size_t i = 0;
	uint32_t word = 0;

	/* the window takes or gives one byte per access, never both */
	if (tx && rx)
		return -ENOTSUP;

	/* the width is picked per transfer while user mode holds the CS */
	if ((xfer->tx_nbits == SPI_NBITS_QUAD) ||
			(xfer->rx_nbits == SPI_NBITS_QUAD))
		wide = SMC_CTRL_IO_QUAD_DATA;

	ctrl_val = ioread32(smc->base + reg);
	ctrl_val &= ~SMC_CTRL_IO_MODE_MASK;
	ctrl_val |= wide;
	iowrite32(ctrl_val, smc->base + reg);

	win += (uint64_t)spi->cs * SMC_CS_STRIDE;

	/* 4-byte accesses: the buffer side must be aligned, the window side is */
	if (tx) {
		while ((i + 4 <= xfer->len) && !((uintptr_t)(tx + i) & 3)) {
			memcpy(&word, tx + i, sizeof(word));
			iowrite32(word, win);
			i += 4;
		}

		for (; i < xfer->len; i++)
			iowrite8(tx[i], win);
	} else {
		while ((i + 4 <= xfer->len) && !((uintptr_t)(rx + i) & 3)) {
			word = ioread32(win);
			memcpy(rx + i, &word, sizeof(word));
			i += 4;
		}

		for (; i < xfer->len; i++)
			rx[i] = ioread8(win);
	}

	return 0;
}

/*
 * A wide read uses fast-read mode: opcode, address length and dummy count
 * come from the controller's registers, and the window answers. Only the
 * data phase is wide.
 */
static int spi_aspeed_flash_read(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_flash_read *r)
{
	struct spi_aspeed *smc = ctrl->priv;
	unsigned int reg = SMC_CTRL0 + 4 * spi->cs;
	unsigned int ctrl_val = 0, ce = 0, dummy = 0;
	const uint8_t *win = smc->window;
	uint8_t *rx = r->buf;
	size_t i = 0;
	uint32_t word = 0;

	if ((r->alen != 3) && (r->alen != 4))
		return -ENOTSUP;
	if (r->nbits != SPI_NBITS_QUAD)
		return -ENOTSUP;

	/* the dummy field counts eight-clock units, seven at most */
	if ((r->dummy % 8) != 0)
		return -ENOTSUP;
	dummy = r->dummy / 8;
	if (dummy > 7)
		return -ENOTSUP;

	/* the opcode goes out on one line, then the window answers on four */
	ctrl_val = ioread32(smc->base + reg);
	ctrl_val &= ~(SMC_CTRL_USERMODE |
		(SMC_CTRL_CMD_MASK << SMC_CTRL_CMD_SHIFT) |
		(SMC_CTRL_DUMMY_LOW_MASK << SMC_CTRL_DUMMY_LOW_SHIFT) |
		(1u << SMC_CTRL_DUMMY_HIGH_SHIFT) |
		SMC_CTRL_IO_MODE_MASK);
	ctrl_val |= SMC_CTRL_FREADMODE;
	ctrl_val |= r->opcode << SMC_CTRL_CMD_SHIFT;
	ctrl_val |= (dummy & SMC_CTRL_DUMMY_LOW_MASK) <<
		SMC_CTRL_DUMMY_LOW_SHIFT;
	ctrl_val |= ((dummy >> 2) & 1u) << SMC_CTRL_DUMMY_HIGH_SHIFT;
	ctrl_val |= SMC_CTRL_IO_QUAD_DATA;
	iowrite32(ctrl_val, smc->base + reg);

	ce = ioread32(smc->base + SMC_CE_CTRL);
	if (r->alen == 4)
		ce |= SMC_CE_CTRL_EXTENDED << spi->cs;
	else
		ce &= ~(SMC_CE_CTRL_EXTENDED << spi->cs);
	iowrite32(ce, smc->base + SMC_CE_CTRL);

	win += (uint64_t)spi->cs * SMC_CS_STRIDE + r->addr;

	/*
	 * A 32-bit access needs both sides aligned.
	 */
	if ((((uintptr_t)win | (uintptr_t)rx) & 3) == 0) {
		while (i + 4 <= r->len) {
			word = ioread32(win + i);
			memcpy(rx + i, &word, sizeof(word));
			i += 4;
		}
	}

	for (; i < r->len; i++)
		rx[i] = ioread8(win + i);

	return 0;
}

/* no resume: setup() rewrites CONF, CTRL and the segment on every message */
static const struct spi_controller_ops spi_aspeed_ops = {
	.setup = spi_aspeed_setup,
	.set_cs = spi_aspeed_set_cs,
	.transfer_one = spi_aspeed_transfer_one,
	.flash_read = spi_aspeed_flash_read,
};

static int __init spi_aspeed_probe(struct device *dev)
{
	int ret = 0;
	unsigned int num_cs = 1;
	unsigned int clock_hz = 200000000;
	struct device_node *dn = container_of(dev, struct device_node, dev);
	struct spi_aspeed *smc = NULL;

	smc = kzalloc(sizeof(*smc));
	if (!smc)
		return -ENOMEM;

	smc->base = of_iomap(dn, 0);
	smc->window = of_iomap(dn, 1);
	if (!smc->base || !smc->window) {
		ret = -ENODEV;
		goto err_free;
	}

	of_property_read_u32(dn, "num-cs", &num_cs);
	of_property_read_u32(dn, "clock-frequency", &clock_hz);

	if ((num_cs == 0) || (num_cs > 4))
		num_cs = 1;

	smc->clock_hz = clock_hz;
	smc->ctrl.name = "aspeed-smc";
	smc->ctrl.dn = dn;
	smc->ctrl.ops = &spi_aspeed_ops;
	smc->ctrl.num_cs = num_cs;
	smc->ctrl.caps = SPI_CAP_RX_QUAD | SPI_CAP_TX_QUAD;
	smc->ctrl.priv = smc;

	ret = spi_register_controller(&smc->ctrl);
	if (ret != 0)
		goto err_free;

	dev_set_drvdata(dev, smc);

	return 0;

err_free:
	kfree(smc);
	return ret;
}

static const struct of_device_id spi_aspeed_ids[] = {
	{.name = "spi", .compat = "aspeed,ast2600-fmc"},
	{.name = "spi", .compat = "aspeed,ast2600-spi"},
	{},
};

static const struct device_driver spi_aspeed_driver = {
	.name = "aspeed-smc",
	.probe = spi_aspeed_probe,
	.of_match_table = spi_aspeed_ids,
};

module_driver(spi_aspeed_driver);
