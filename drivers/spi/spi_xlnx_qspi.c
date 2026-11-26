// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Xilinx ZynqMP QSPI, generic FIFO mode
 *
 * Every generic FIFO entry names one phase of a command - lines and length -
 * so one chip-select window can send the address on one line and read the
 * data back on four, or keep every phase on one line.
 */

#include <errno.h>
#include <string.h>
#include <of.h>
#include <io.h>
#include <driver.h>
#include <kmalloc.h>
#include <kvma.h>
#include <page.h>
#include <init.h>
#include <interrupt.h>
#include <cache.h>
#include <delay.h>
#include <mmu.h>
#include <wait.h>
#include <spi.h>

/* the generic FIFO register set */
#define XLNX_GQSPI_CNFG			0x100
#define XLNX_GQSPI_ISR			0x104
#define XLNX_GQSPI_IER			0x108
#define XLNX_GQSPI_IDR			0x10c
#define XLNX_GQSPI_EN			0x114
#define XLNX_GQSPI_TXD			0x11c
#define XLNX_GQSPI_RXD			0x120
#define XLNX_GQSPI_TX_THRESH		0x128
#define XLNX_GQSPI_RX_THRESH		0x12c
#define XLNX_GQSPI_GEN_FIFO		0x140
#define XLNX_GQSPI_SEL			0x144
#define XLNX_GQSPI_FIFO_CTRL		0x14c
#define XLNX_GQSPI_GF_THRESH		0x150

/* the destination engine above the controller, same register window */
#define XLNX_GQSPI_DMA_ADDR		0x800
#define XLNX_GQSPI_DMA_SIZE		0x804
#define XLNX_GQSPI_DMA_STATUS		0x808
#define XLNX_GQSPI_DMA_INT_STATUS	0x814
#define XLNX_GQSPI_DMA_ADDR_MSB		0x828

#define XLNX_DMA_STATUS_BUSY		(1u << 0)
#define XLNX_DMA_INT_DONE		(1u << 1)
#define XLNX_DMA_ADDR_MASK		0xfffffffc
#define XLNX_DMA_SIZE_MASK		0x1ffffffc
#define XLNX_DMA_ADDR_MSB_MASK		0x1ffff
/* a whole word per transfer, and a run long enough to be worth it */
#define XLNX_DMA_MIN_LEN		8
/* a transfer never spans more pages than this before falling back */
#define XLNX_DMA_MAX_PAGES		4

#define XLNX_SEL_GQSPI			0x1
#define XLNX_ENABLE			0x1
#define XLNX_IDR_ALL			0xfbe
#define XLNX_FIFO_RESET_ALL		0x7
#define XLNX_TX_THRESHOLD		32
/*
 * The fill the receive status rises at, drained a quarter at a time: Linux
 * programs 32 and drains 128 bytes per rise, so the field counts words; a
 * quarter is also safe if it counts bytes.
 */
#define XLNX_RX_THRESHOLD		32
#define XLNX_RX_BURST			(XLNX_RX_THRESHOLD / 4)	/* words */
/* the fill in bytes, which a phase has to reach for a burst to start */
#define XLNX_RX_FILL			(XLNX_RX_THRESHOLD * 4)
/* a fill of one word: what a tail, and an idle controller, wait for */
#define XLNX_RX_THRESHOLD_TAIL		1
#define XLNX_GF_THRESHOLD		0x10

/* configuration: one start per script, little endian, divisor in [5:3] */
#define XLNX_CNFG_MODE_IO		0x00000000
#define XLNX_CNFG_MODE_DMA		0x80000000
#define XLNX_CNFG_ENDIAN		(1u << 26)
#define XLNX_CNFG_MANUAL_START		(1u << 29)
#define XLNX_CNFG_START			(1u << 28)
#define XLNX_CNFG_WP_HOLD		(1u << 19)
#define XLNX_CNFG_CLK_PHA		(1u << 2)
#define XLNX_CNFG_CLK_POL		(1u << 1)
#define XLNX_CNFG_BAUD_SHIFT		3
#define XLNX_CNFG_BAUD_MAX		7

/* interrupt status */
#define XLNX_ISR_TX_FULL		(1u << 3)
#define XLNX_ISR_TX_NOT_FULL		(1u << 2)
#define XLNX_ISR_RX_NOT_EMPTY		(1u << 4)
#define XLNX_ISR_GEN_FIFO_EMPTY		(1u << 7)
#define XLNX_ISR_TX_EMPTY		(1u << 8)

/* the interrupt that ends a wait is the one the waiter asked for */
#define XLNX_ISR_WAKE			(XLNX_ISR_TX_NOT_FULL |		\
					XLNX_ISR_RX_NOT_EMPTY |		\
					XLNX_ISR_GEN_FIFO_EMPTY |	\
					XLNX_ISR_TX_EMPTY)

/* one generic FIFO entry */
#define XLNX_ENT_LEN_MASK		0xff
#define XLNX_ENT_DATA_XFER		(1u << 8)
#define XLNX_ENT_EXP			(1u << 9)
#define XLNX_ENT_MODE_SINGLE		(1u << 10)
#define XLNX_ENT_MODE_QUAD		(3u << 10)
#define XLNX_ENT_CS0			(1u << 12)
#define XLNX_ENT_CS1			(1u << 13)
#define XLNX_ENT_BUS0			(1u << 14)
#define XLNX_ENT_BUS1			(1u << 15)
#define XLNX_ENT_TX			(1u << 16)
#define XLNX_ENT_RX			(1u << 17)
#define XLNX_ENT_CS_SETUP		0x4
#define XLNX_ENT_CS_HOLD		0x3

/* spin budget before sleeping, then the wall-clock cap; both in microseconds */
#define XLNX_SPIN			1000
#define XLNX_TIMEOUT			10000000
/* the nap between two looks at the engine, in microseconds */
#define XLNX_DMA_POLL			200

struct spi_xlnx {
	void *base;
	unsigned int clock_hz;
	unsigned int config;	/* CNFG as written, without the start bit */
	int irq;
	/* what the handler saw, for the waiter to look at */
	unsigned int isr;
	struct waitqueue wq;
	struct spi_controller ctrl;
};

static inline unsigned int xlnx_read(struct spi_xlnx *qspi,
		unsigned int off)
{
	return ioread32(qspi->base + off);
}

static inline void xlnx_write(struct spi_xlnx *qspi, unsigned int off,
		unsigned int val)
{
	iowrite32(val, qspi->base + off);
}

static unsigned int xlnx_nbits_mode(unsigned int nbits)
{
	if (nbits == SPI_NBITS_QUAD)
		return XLNX_ENT_MODE_QUAD;

	return XLNX_ENT_MODE_SINGLE;
}

/*
 * The engine has two chip selects and two buses: CS0/BUS0 are the lower
 * pair, CS1/BUS1 the upper one.
 */
static unsigned int xlnx_target(unsigned int cs)
{
	return (cs == 0) ? (XLNX_ENT_CS0 | XLNX_ENT_BUS0) :
		(XLNX_ENT_CS1 | XLNX_ENT_BUS1);
}

/*
 * One entry covers at most 255 bytes, so a longer phase is described by one
 * entry per set bit above that, plus the remainder.
 */
static void xlnx_phase(struct spi_xlnx *qspi, unsigned int entry, size_t len)
{
	unsigned int rest = len >> 8;
	unsigned int exponent = 8;

	while (rest != 0) {
		if (rest & 1)
			xlnx_write(qspi, XLNX_GQSPI_GEN_FIFO,
				entry | XLNX_ENT_EXP | exponent);
		rest >>= 1;
		exponent++;
	}

	if ((len & XLNX_ENT_LEN_MASK) != 0)
		xlnx_write(qspi, XLNX_GQSPI_GEN_FIFO,
			entry | (len & XLNX_ENT_LEN_MASK));
}

static void xlnx_start(struct spi_xlnx *qspi)
{
	xlnx_write(qspi, XLNX_GQSPI_CNFG, qspi->config | XLNX_CNFG_START);
}

/* the receive engine collects the bytes instead of the FIFO */
static void xlnx_start_dma(struct spi_xlnx *qspi)
{
	xlnx_write(qspi, XLNX_GQSPI_CNFG, qspi->config | XLNX_CNFG_MODE_DMA |
		XLNX_CNFG_START);
}

static void xlnx_stop_dma(struct spi_xlnx *qspi)
{
	xlnx_write(qspi, XLNX_GQSPI_CNFG, qspi->config | XLNX_CNFG_MODE_IO);
}

/*
 * Mask only the bits seen, so a bit that sets right after still raises the
 * line; the snapshot keeps what earlier runs saw, for a two-bit wait.
 */
static void xlnx_irq(void *data)
{
	struct spi_xlnx *qspi = data;
	unsigned int isr = xlnx_read(qspi, XLNX_GQSPI_ISR);

	if (!(isr & XLNX_ISR_WAKE))
		return;

	xlnx_write(qspi, XLNX_GQSPI_IDR, isr & XLNX_ISR_WAKE);
	qspi->isr |= isr;
	wakeup(&qspi->wq);
}

/*
 * Look at the status for a while, then arm @bits and sleep; read once more
 * after arming, since @bits may have come true in between.
 */
static int xlnx_wait(struct spi_xlnx *qspi, unsigned int bits, bool all)
{
	unsigned int spin = XLNX_SPIN;
	unsigned int isr = 0;
	bool met = false;
	int ret = 0;

	while (spin-- != 0) {
		isr = xlnx_read(qspi, XLNX_GQSPI_ISR);
		met = all ? ((isr & bits) == bits) : ((isr & bits) != 0);
		if (met)
			return 0;
	}

	qspi->isr = 0;
	xlnx_write(qspi, XLNX_GQSPI_IER, bits);

	isr = xlnx_read(qspi, XLNX_GQSPI_ISR);
	if (all ? ((isr & bits) == bits) : ((isr & bits) != 0)) {
		xlnx_write(qspi, XLNX_GQSPI_IDR, bits);
		return 0;
	}

	ret = wait_event_timeout(&qspi->wq,
		all ? ((qspi->isr & bits) == bits) : ((qspi->isr & bits) != 0),
		XLNX_TIMEOUT);
	xlnx_write(qspi, XLNX_GQSPI_IDR, bits);

	return (ret == 0) ? -ETIMEDOUT : 0;
}

/* the script is over when it has no phase left and nothing is queued */
static int xlnx_wait_idle(struct spi_xlnx *qspi)
{
	return xlnx_wait(qspi, XLNX_ISR_GEN_FIFO_EMPTY | XLNX_ISR_TX_EMPTY,
		true);
}

/* whole words in, padded at the tail; a threshold batch per TX_NOT_FULL */
static int xlnx_send(struct spi_xlnx *qspi, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t off = 0, i = 0, k = 0, n = 0;
	uint32_t word = 0;
	uint8_t byte = 0;
	int ret = 0;

	while (off < len) {
		if (!(xlnx_read(qspi, XLNX_GQSPI_ISR) &
				XLNX_ISR_TX_NOT_FULL)) {
			ret = xlnx_wait(qspi, XLNX_ISR_TX_NOT_FULL, false);
			if (ret != 0)
				return ret;
		}

		n = len - off;
		if (n > XLNX_TX_THRESHOLD * 4)
			n = XLNX_TX_THRESHOLD * 4;

		for (i = 0; i < n; i += 4) {
			word = 0;
			for (k = 0; k < 4; k++) {
				byte = ((off + i + k) < len) ?
					p[off + i + k] : 0xff;
				word |= (uint32_t)byte << (8 * k);
			}

			xlnx_write(qspi, XLNX_GQSPI_TXD, word);
		}

		off += n;
	}

	return 0;
}

/*
 * Words come back in clock order, a short tail at the bottom of its word. A
 * rise means a fill is in the FIFO, so a quarter of it is drained per look;
 * the tail and short phases go a word at a time.
 */
static int xlnx_recv(struct spi_xlnx *qspi, void *buf, size_t len)
{
	uint8_t *p = buf;
	size_t done = 0, i = 0, k = 0;
	unsigned int words = XLNX_RX_THRESHOLD_TAIL;
	uint32_t word = 0;
	bool burst = false;
	int ret = 0;

	burst = (len >= XLNX_RX_FILL);
	if (burst) {
		words = XLNX_RX_BURST;
		xlnx_write(qspi, XLNX_GQSPI_RX_THRESH, XLNX_RX_THRESHOLD);
	}

	while (done < len) {
		if (burst && ((len - done) < XLNX_RX_FILL)) {
			burst = false;
			words = XLNX_RX_THRESHOLD_TAIL;
			xlnx_write(qspi, XLNX_GQSPI_RX_THRESH,
				XLNX_RX_THRESHOLD_TAIL);
		}

		if (!(xlnx_read(qspi, XLNX_GQSPI_ISR) &
				XLNX_ISR_RX_NOT_EMPTY)) {
			ret = xlnx_wait(qspi, XLNX_ISR_RX_NOT_EMPTY, false);
			if (ret != 0)
				return ret;

			if (!(xlnx_read(qspi, XLNX_GQSPI_ISR) &
					XLNX_ISR_RX_NOT_EMPTY))
				return -ETIMEDOUT;
		}

		for (i = 0; (i < words) && (done < len); i++) {
			word = xlnx_read(qspi, XLNX_GQSPI_RXD);

			for (k = 0; (k < 4) && ((done + k) < len); k++)
				p[done + k] = word >> (8 * k);
			done += k;
		}
	}

	return xlnx_wait_idle(qspi);
}

static void xlnx_config(struct spi_xlnx *qspi, unsigned int speed_hz,
		unsigned int mode)
{
	unsigned int config = 0, baud = 0;

	/* f_sck = f_ref / (2 << baud): the fastest step within the limit */
	while ((baud < XLNX_CNFG_BAUD_MAX) &&
			((qspi->clock_hz / (2u << baud)) > speed_hz))
		baud++;

	config = XLNX_CNFG_MANUAL_START | XLNX_CNFG_WP_HOLD |
		(baud << XLNX_CNFG_BAUD_SHIFT);

	if (mode & SPI_MODE_CPHA)
		config |= XLNX_CNFG_CLK_PHA;
	if (mode & SPI_MODE_CPOL)
		config |= XLNX_CNFG_CLK_POL;

	qspi->config = config;
	xlnx_write(qspi, XLNX_GQSPI_CNFG, config);
}

/* the generic FIFO personality, no interrupts, empty FIFOs */
static void xlnx_hw_init(struct spi_xlnx *qspi)
{
	xlnx_write(qspi, XLNX_GQSPI_SEL, XLNX_SEL_GQSPI);
	xlnx_write(qspi, XLNX_GQSPI_EN, 0);
	xlnx_write(qspi, XLNX_GQSPI_IDR, XLNX_IDR_ALL);
	xlnx_config(qspi, 1000000, 0);
	xlnx_write(qspi, XLNX_GQSPI_FIFO_CTRL, XLNX_FIFO_RESET_ALL);
	xlnx_write(qspi, XLNX_GQSPI_TX_THRESH, XLNX_TX_THRESHOLD);
	xlnx_write(qspi, XLNX_GQSPI_RX_THRESH, XLNX_RX_THRESHOLD_TAIL);
	xlnx_write(qspi, XLNX_GQSPI_GF_THRESH, XLNX_GF_THRESHOLD);
	xlnx_write(qspi, XLNX_GQSPI_EN, XLNX_ENABLE);
}

static int xlnx_resume(struct spi_controller *ctrl)
{
	struct spi_xlnx *qspi = ctrl->priv;

	xlnx_hw_init(qspi);

	return 0;
}

static int xlnx_setup(struct spi_controller *ctrl, struct spi_device *spi)
{
	struct spi_xlnx *qspi = ctrl->priv;

	if (spi->max_speed_hz == 0)
		return -EINVAL;

	xlnx_config(qspi, spi->max_speed_hz, spi->mode);

	return 0;
}

/* the CS entry stays latched, which keeps the line asserted across phases */
static int xlnx_set_cs(struct spi_controller *ctrl, struct spi_device *spi,
		bool enable)
{
	struct spi_xlnx *qspi = ctrl->priv;
	unsigned int entry = XLNX_ENT_MODE_SINGLE;

	if (enable)
		entry |= xlnx_target(spi->cs) | XLNX_ENT_CS_SETUP;
	else
		entry |= XLNX_ENT_CS_HOLD;

	xlnx_write(qspi, XLNX_GQSPI_GEN_FIFO, entry);
	xlnx_start(qspi);

	return xlnx_wait_idle(qspi);
}

static int xlnx_transfer_one(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_transfer *xfer)
{
	struct spi_xlnx *qspi = ctrl->priv;
	unsigned int entry = XLNX_ENT_DATA_XFER | xlnx_target(spi->cs);
	int ret = 0;

	if (xfer->len == 0)
		return 0;

	/* one direction per phase here: a duplex transfer would lose rx */
	if (xfer->tx_buf && xfer->rx_buf)
		return -ENOTSUP;

	if (xfer->tx_buf) {
		entry |= XLNX_ENT_TX | xlnx_nbits_mode(xfer->tx_nbits);
		xlnx_phase(qspi, entry, xfer->len);
		xlnx_start(qspi);

		ret = xlnx_send(qspi, xfer->tx_buf, xfer->len);
		if (ret != 0)
			return ret;

		return xlnx_wait_idle(qspi);
	}

	entry |= XLNX_ENT_RX | xlnx_nbits_mode(xfer->rx_nbits);
	xlnx_phase(qspi, entry, xfer->len);
	xlnx_start(qspi);

	return xlnx_recv(qspi, xfer->rx_buf, xfer->len);
}

/*
 * Where the engine may write: one physically contiguous run. A linear-map
 * buffer is ready as it stands; a user buffer is pinned and taken when its
 * pages happen to be laid out that way.
 */
struct xlnx_dma_rx {
	unsigned long pa;
	struct page *pages[XLNX_DMA_MAX_PAGES];
	unsigned int nr_pages;
};

static void xlnx_dma_release(struct xlnx_dma_rx *d)
{
	if (d->nr_pages != 0)
		unpin_user_pages(d->pages, d->nr_pages);
	d->nr_pages = 0;
}

static bool xlnx_dma_setup(const struct spi_flash_read *r,
		struct xlnx_dma_rx *d)
{
	unsigned long va = (unsigned long)r->buf;
	unsigned long start = 0, run = 0;
	unsigned int i = 0, want = 0, pinned = 0;

	d->nr_pages = 0;

	if (r->len < XLNX_DMA_MIN_LEN)
		return false;
	if ((r->len & 3) != 0)
		return false;
	if ((va & 3) != 0)
		return false;

	if (va >= USER_VA_TOP) {
		/* vmalloc memory is scattered over the physical memory */
		if (kvma_contains(r->buf))
			return false;

		d->pa = virt_to_phys(r->buf);
		return true;
	}

	/* the buffer is in a user page table: pin what it covers */
	start = va & PAGE_MASK;
	want = ((va + r->len - 1) >> PAGE_SHIFT) - (va >> PAGE_SHIFT) + 1;
	if (want > XLNX_DMA_MAX_PAGES)
		return false;

	pinned = pin_user_pages(start, want, d->pages);
	if (pinned != want)
		goto err;

	/* one run or nothing: the engine walks the addresses itself */
	for (i = 0; i < want; i++) {
		if (i == 0) {
			run = page_to_phys(d->pages[0]);
			continue;
		}

		if (page_to_phys(d->pages[i]) != (run + (i << PAGE_SHIFT)))
			goto err;
	}

	d->nr_pages = want;
	d->pa = run + (va & ~PAGE_MASK);

	return true;

err:
	/* a short pin left the pages it did not reach untouched */
	if (pinned != 0)
		unpin_user_pages(d->pages, pinned);
	return false;
}

static void xlnx_dma_arm(struct spi_xlnx *qspi, unsigned long pa, size_t len)
{
	xlnx_write(qspi, XLNX_GQSPI_DMA_ADDR, pa & XLNX_DMA_ADDR_MASK);
	xlnx_write(qspi, XLNX_GQSPI_DMA_ADDR_MSB, (pa >> 32) &
		XLNX_DMA_ADDR_MSB_MASK);
	xlnx_write(qspi, XLNX_GQSPI_DMA_INT_STATUS, XLNX_DMA_INT_DONE);
	xlnx_write(qspi, XLNX_GQSPI_DMA_SIZE, len & XLNX_DMA_SIZE_MASK);
}

/* disarm the engine and drop what it left in the FIFOs */
static void xlnx_dma_abort(struct spi_xlnx *qspi)
{
	xlnx_stop_dma(qspi);
	xlnx_write(qspi, XLNX_GQSPI_DMA_INT_STATUS, XLNX_DMA_INT_DONE);
	xlnx_write(qspi, XLNX_GQSPI_FIFO_CTRL, XLNX_FIFO_RESET_ALL);
}

/* no interrupt is wired here: look for a while, then poll with a short nap */
static int xlnx_dma_wait(struct spi_xlnx *qspi)
{
	uint64_t start = read_cycles();
	unsigned int spin = XLNX_SPIN;

	while (spin-- != 0) {
		if (!(xlnx_read(qspi, XLNX_GQSPI_DMA_STATUS) &
				XLNX_DMA_STATUS_BUSY))
			return 0;
	}

	while (cycles_to_usecs(sub_cycles(read_cycles(), start)) <
			XLNX_TIMEOUT) {
		udelay(XLNX_DMA_POLL);

		if (!(xlnx_read(qspi, XLNX_GQSPI_DMA_STATUS) &
				XLNX_DMA_STATUS_BUSY))
			return 0;
	}

	return -ETIMEDOUT;
}

/*
 * Send one read command. @want_dma asks the engine to collect the bytes into
 * the destination; @used_dma tells the caller whether it took the job.
 */
static int xlnx_flash_read_once(struct spi_xlnx *qspi,
		const struct spi_flash_read *r, const uint8_t *hdr,
		size_t hlen, unsigned int base, bool want_dma, bool *used_dma)
{
	unsigned int mode = xlnx_nbits_mode(r->nbits);
	struct xlnx_dma_rx dma;
	bool dma_used = false;
	int ret = 0;

	*used_dma = false;

	xlnx_phase(qspi, XLNX_ENT_DATA_XFER | base | XLNX_ENT_TX |
		XLNX_ENT_MODE_SINGLE, hlen);

	/* a phase with neither direction is the dummy clock count */
	if (r->dummy != 0)
		xlnx_write(qspi, XLNX_GQSPI_GEN_FIFO, XLNX_ENT_DATA_XFER |
			base | mode | r->dummy);

	xlnx_phase(qspi, XLNX_ENT_DATA_XFER | base | XLNX_ENT_RX | mode,
		r->len);

	if (want_dma)
		dma_used = xlnx_dma_setup(r, &dma);

	if (dma_used) {
		/* clean the range first: a dirty line evicted mid-write lands on it */
		flush_cache(r->buf, r->len);
		xlnx_dma_arm(qspi, dma.pa, r->len);
		xlnx_start_dma(qspi);
	} else {
		xlnx_start(qspi);
	}

	*used_dma = dma_used;

	ret = xlnx_send(qspi, hdr, hlen);
	if (ret != 0)
		goto out;

	/* no engine: drain as the bytes arrive, or the phase never runs out */
	if (!dma_used) {
		ret = xlnx_recv(qspi, r->buf, r->len);
		goto out;
	}

	ret = xlnx_wait_idle(qspi);
	if (ret != 0)
		goto out;

	/* the engine finishes its last write within a memory access */
	ret = xlnx_dma_wait(qspi);

	/* the bytes arrived behind the cache's back */
	invalidate_cache(r->buf, r->len);

out:
	if (dma_used) {
		xlnx_stop_dma(qspi);
		xlnx_dma_release(&dma);
	}

	return ret;
}

/* an engine that stopped short costs speed, not data: resend via the FIFO */
static int xlnx_flash_read(struct spi_controller *ctrl,
		struct spi_device *spi, const struct spi_flash_read *r)
{
	struct spi_xlnx *qspi = ctrl->priv;
	uint8_t hdr[5];
	size_t i = 0;
	bool used_dma = false;
	int ret = 0;

	if (r->nbits != SPI_NBITS_QUAD)
		return -ENOTSUP;
	if ((r->alen != 3) && (r->alen != 4))
		return -ENOTSUP;

	hdr[0] = r->opcode;
	for (i = 0; i < r->alen; i++)
		hdr[1 + i] = r->addr >> (8 * (r->alen - 1 - i));

	ret = xlnx_flash_read_once(qspi, r, hdr, 1 + r->alen,
			xlnx_target(spi->cs), true, &used_dma);
	if ((ret == 0) || !used_dma)
		return ret;

	WMSG("%s: dma read stopped short (%d), sending it again line by line\n",
		qspi->ctrl.name, ret);
	xlnx_dma_abort(qspi);

	return xlnx_flash_read_once(qspi, r, hdr, 1 + r->alen,
			xlnx_target(spi->cs), false, &used_dma);
}

static const struct spi_controller_ops xlnx_ops = {
	.setup = xlnx_setup,
	.set_cs = xlnx_set_cs,
	.transfer_one = xlnx_transfer_one,
	.flash_read = xlnx_flash_read,
	.resume = xlnx_resume,
};

static int __init xlnx_probe(struct device *dev)
{
	int ret = 0;
	unsigned int num_cs = 1;
	unsigned int clock_hz = 125000000;
	struct device_node *dn = container_of(dev, struct device_node, dev);
	struct spi_xlnx *qspi = NULL;

	qspi = kzalloc(sizeof(*qspi));
	if (!qspi)
		return -ENOMEM;

	qspi->base = of_iomap(dn, 0);
	if (!qspi->base) {
		ret = -ENODEV;
		goto err_free;
	}

	of_property_read_u32(dn, "num-cs", &num_cs);
	of_property_read_u32(dn, "clock-frequency", &clock_hz);

	if ((num_cs == 0) || (num_cs > 2))
		num_cs = 1;

	qspi->clock_hz = clock_hz;
	qspi->ctrl.name = "zynqmp-qspi";
	qspi->ctrl.dn = dn;
	qspi->ctrl.ops = &xlnx_ops;
	qspi->ctrl.num_cs = num_cs;
	qspi->ctrl.caps = SPI_CAP_RX_QUAD | SPI_CAP_TX_QUAD;
	qspi->ctrl.priv = qspi;

	xlnx_hw_init(qspi);

	waitqueue_init(&qspi->wq);
	qspi->irq = irq_register(dn, xlnx_irq, qspi);
	if (qspi->irq < 0) {
		ret = qspi->irq;
		goto err_free;
	}

	ret = spi_register_controller(&qspi->ctrl);
	if (ret != 0)
		goto err_free;

	dev_set_drvdata(dev, qspi);

	return 0;

err_free:
	/* IRQ 0 is never allocated, so zero means registration did not happen */
	if (qspi->irq > 0)
		irq_unregister(qspi->irq);
	kfree(qspi);
	return ret;
}

static const struct of_device_id xlnx_ids[] = {
	{.name = "spi", .compat = "xlnx,zynqmp-qspi-1.0"},
	/* the name this tree's first zcu102 node used */
	{.name = "spi", .compat = "xlnx,zynqmp-qspi"},
	{},
};

static const struct device_driver xlnx_driver = {
	.name = "zynqmp-qspi",
	.probe = xlnx_probe,
	.of_match_table = xlnx_ids,
};

module_driver(xlnx_driver);
