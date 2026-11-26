// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * SPI controller and device framework
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <trace.h>
#include <power.h>

#include <spi.h>

static LIST_HEAD(spi_controllers);
static DECLARE_MUTEX(spi_controllers_lock);

int spi_register_controller(struct spi_controller *ctrl)
{
	if (!ctrl || !ctrl->ops || !ctrl->ops->transfer_one)
		return -EINVAL;

	if (ctrl->num_cs == 0)
		ctrl->num_cs = 1;

	INIT_LIST_HEAD(&ctrl->devices);
	mutex_init(&ctrl->lock);

	mutex_lock(&spi_controllers_lock);
	list_add_tail(&ctrl->node, &spi_controllers);
	mutex_unlock(&spi_controllers_lock);

	IMSG("spi: %s registered, %u chip select%s\n",
		ctrl->name ? ctrl->name : "controller", ctrl->num_cs,
		ctrl->num_cs == 1 ? "" : "s");

	return 0;
}

struct spi_controller *spi_controller_get(struct device_node *dn)
{
	struct spi_controller *ctrl = NULL;

	if (!dn)
		return NULL;

	mutex_lock(&spi_controllers_lock);
	list_for_each_entry(ctrl, &spi_controllers, node) {
		if (ctrl->dn == dn) {
			mutex_unlock(&spi_controllers_lock);
			return ctrl;
		}
	}
	mutex_unlock(&spi_controllers_lock);

	return NULL;
}

/* sleepable resume: a device may move bytes while it restores itself */
static int spi_resume_all(void *data)
{
	struct spi_controller *ctrl = NULL;
	struct spi_device *spi = NULL;
	int ret = 0, err = 0;

	list_for_each_entry(ctrl, &spi_controllers, node) {
		if (ctrl->ops->resume) {
			err = ctrl->ops->resume(ctrl);
			if (err != 0 && ret == 0)
				ret = err;
		}

		list_for_each_entry(spi, &ctrl->devices, node) {
			if (!spi->resume)
				continue;
			err = spi->resume(spi);
			if (err != 0 && ret == 0)
				ret = err;
		}
	}

	return ret;
}
DECLARE_POWER_SLEEP(spi, NULL, spi_resume_all, NULL);

void spi_device_init(struct spi_device *spi, struct spi_controller *ctrl,
		unsigned int cs)
{
	if (!spi)
		return;

	memset(spi, 0, sizeof(*spi));
	spi->ctrl = ctrl;
	spi->cs = cs;
	spi->max_speed_hz = 1000000;
	spi->mode = 0;
	spi->tx_nbits = SPI_NBITS_SINGLE;
	spi->rx_nbits = SPI_NBITS_SINGLE;

	INIT_LIST_HEAD(&spi->node);
}

/* boot probe is the only publisher, so resume walks a fixed list */
void spi_device_add(struct spi_device *spi)
{
	if (!spi || !spi->ctrl || !list_empty(&spi->node))
		return;

	list_add_tail(&spi->node, &spi->ctrl->devices);
}

/* one direction and width against what the controller and the board can do */
static int spi_width_check(unsigned int caps, unsigned int wired,
		unsigned int nbits, unsigned int quad)
{
	switch (nbits) {
	case 0:
	case SPI_NBITS_SINGLE:
		return 0;
	case SPI_NBITS_QUAD:
		if (!(caps & quad))
			return -ENOTSUP;
		return (wired >= SPI_NBITS_QUAD) ? 0 : -ENOTSUP;
	default:
		return -EINVAL;
	}
}

static int spi_transfer_check(struct spi_device *spi,
		const struct spi_transfer *xfer)
{
	struct spi_controller *ctrl = spi->ctrl;
	int ret = 0;

	ret = spi_width_check(ctrl->caps, spi->tx_nbits, xfer->tx_nbits,
			SPI_CAP_TX_QUAD);
	if (ret != 0)
		return ret;

	return spi_width_check(ctrl->caps, spi->rx_nbits, xfer->rx_nbits,
			SPI_CAP_RX_QUAD);
}

bool spi_can_flash_read(struct spi_device *spi, unsigned int nbits)
{
	if (!spi || !spi->ctrl || !spi->ctrl->ops)
		return false;

	if (!spi->ctrl->ops->flash_read)
		return false;

	return spi_width_check(spi->ctrl->caps, spi->rx_nbits, nbits,
			SPI_CAP_RX_QUAD) == 0;
}

bool spi_can_wide_write(struct spi_device *spi, unsigned int nbits)
{
	if (!spi || !spi->ctrl || !spi->ctrl->ops)
		return false;

	return spi_width_check(spi->ctrl->caps, spi->tx_nbits, nbits,
			SPI_CAP_TX_QUAD) == 0;
}

/* take the bus for one message; 0 means @ctrl->lock is held */
static int spi_message_begin(struct spi_controller *ctrl,
		struct spi_device *spi)
{
	int ret = 0;

	mutex_lock(&ctrl->lock);

	ret = spi_device_setup(spi);
	if (ret != 0) {
		mutex_unlock(&ctrl->lock);
		return ret;
	}

	if (ctrl->ops->set_cs) {
		ret = ctrl->ops->set_cs(ctrl, spi, true);
		if (ret != 0)
			mutex_unlock(&ctrl->lock);
	}

	return ret;
}

/* release the chip select, keep the first error, and give the bus back */
static int spi_message_end(struct spi_controller *ctrl,
		struct spi_device *spi, int ret)
{
	int cs_ret = 0;

	if (ctrl->ops->set_cs) {
		cs_ret = ctrl->ops->set_cs(ctrl, spi, false);
		if (ret == 0)
			ret = cs_ret;
	}

	mutex_unlock(&ctrl->lock);

	return ret;
}

int spi_flash_read(struct spi_device *spi, const struct spi_flash_read *r)
{
	struct spi_controller *ctrl = NULL;
	int ret = 0;

	if (!spi || !spi->ctrl || !r)
		return -EINVAL;

	ctrl = spi->ctrl;
	if (!spi_can_flash_read(spi, r->nbits))
		return -ENOTSUP;

	ret = spi_message_begin(ctrl, spi);
	if (ret != 0)
		return ret;

	ret = ctrl->ops->flash_read(ctrl, spi, r);

	return spi_message_end(ctrl, spi, ret);
}

int spi_device_setup(struct spi_device *spi)
{
	if (!spi || !spi->ctrl || !spi->ctrl->ops)
		return -EINVAL;

	if (spi->cs >= spi->ctrl->num_cs)
		return -EINVAL;

	if (!spi->ctrl->ops->setup)
		return 0;

	return spi->ctrl->ops->setup(spi->ctrl, spi);
}

int spi_sync(struct spi_device *spi, const struct spi_transfer *xfers,
		unsigned int n)
{
	unsigned int i = 0;
	struct spi_controller *ctrl = NULL;
	int ret = 0;

	if (!spi || !spi->ctrl || !spi->ctrl->ops)
		return -EINVAL;

	if (!xfers && n != 0)
		return -EINVAL;

	ctrl = spi->ctrl;

	ret = spi_message_begin(ctrl, spi);
	if (ret != 0)
		return ret;

	for (i = 0; i < n; i++) {
		ret = spi_transfer_check(spi, &xfers[i]);
		if (ret != 0)
			break;

		ret = ctrl->ops->transfer_one(ctrl, spi, &xfers[i]);
		if (ret != 0)
			break;
	}

	return spi_message_end(ctrl, spi, ret);
}
