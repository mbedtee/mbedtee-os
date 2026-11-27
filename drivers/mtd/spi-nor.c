// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * JEDEC SPI-NOR flash driver
 *
 * SFDP, or a small ID table, supplies the geometry of the part.
 */

#include <of.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <delay.h>
#include <sleep.h>
#include <timer.h>
#include <trace.h>
#include <kmalloc.h>
#include <init.h>

#include <spi-nor.h>

#define SPI_NOR_CMD_WREN		0x06
#define SPI_NOR_CMD_RDSR		0x05
#define SPI_NOR_CMD_RDSR2		0x35
#define SPI_NOR_CMD_WRSR2		0x31
/* Micron enhanced volatile configuration register, quad enable bit 7 */
#define SPI_NOR_CMD_REVCR		0x65
#define SPI_NOR_CMD_WEVCR		0x61
#define SPI_NOR_CMD_READ		0x03
#define SPI_NOR_CMD_READ4		0x13
#define SPI_NOR_CMD_FAST_READ		0x0b
#define SPI_NOR_CMD_FAST_READ4		0x0c
#define SPI_NOR_CMD_PP			0x02
#define SPI_NOR_CMD_PP4			0x12
#define SPI_NOR_CMD_QPP			0x32
#define SPI_NOR_CMD_QPP4		0x34
#define SPI_NOR_CMD_ERASE_4K		0x20
#define SPI_NOR_CMD_ERASE4_4K		0x21
#define SPI_NOR_CMD_ERASE_32K		0x52
#define SPI_NOR_CMD_ERASE4_32K		0x5c
#define SPI_NOR_CMD_ERASE_64K		0xd8
#define SPI_NOR_CMD_ERASE4_64K		0xdc
#define SPI_NOR_CMD_RDID		0x9f
/* 4-byte address mode: the part keeps its 3-byte opcodes from here on */
#define SPI_NOR_CMD_EN4B		0xb7

#define SPI_NOR_SR_WIP			(1u << 0)

/* one read command covers at most this much, so a longer read is several */
#define SPI_NOR_READ_CHUNK		4096
/*
 * A program or an erase is declared stuck after these; the wait looks at 10 us
 * while the answer may still come within one (a page program does), then naps
 * 250 us - a sleep costs a few hundred microseconds whatever is asked for, so
 * the boundary is chosen by the operation mix and the nap by that cost.
 * Measured overshoot: 2-3 us spinning, 200 us napping.
 */
#define SPI_NOR_PROG_TIMEOUT_US		(1000 * 1000)
#define SPI_NOR_ERASE_TIMEOUT_US	(5000 * 1000)
#define SPI_NOR_POLL_US			10
#define SPI_NOR_SPIN_US			1000
#define SPI_NOR_SLEEP_US		250

/* clock cycles between the address and the data of a 1-1-4 read */
#define SPI_NOR_QUAD_DUMMY		8

static const struct spi_nor_info spi_nor_ids[] = {
	{
		.name = "is25wp256",
		.id = {0x9d, 0x70, 0x19},
		.size = 32 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_HAS_SFDP |
			SPI_NOR_QUAD_READ | SPI_NOR_QUAD_WRITE,
		/* status register bit 6 */
		.qe_read = SPI_NOR_CMD_RDSR,
		.qe_write = 0x01,
		.qe_bit = 0x40,
		/* same register: BP0 at bit 2, four bits, top window, no TB */
		.protection = {
			.rdsr = SPI_NOR_CMD_RDSR,
			.bp_shift = 2,
			.bp_bits = 4,
			.sector_shift = 16,
		},
	},
	{
		.name = "w25q512jv",
		.id = {0xef, 0x40, 0x20},
		.size = 64 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_HAS_SFDP |
			SPI_NOR_QUAD_READ | SPI_NOR_QUAD_WRITE,
		/* status register 2 bit 1 */
		.qe_read = SPI_NOR_CMD_RDSR2,
		.qe_write = SPI_NOR_CMD_WRSR2,
		.qe_bit = 0x02,
	},
	{
		.name = "w25q256",
		.id = {0xef, 0x40, 0x19},
		.size = 32 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		/*
		 * ef 40 19 is the JV and the FV: only the JV takes the
		 * 4-byte set (BFPT JESD216A); the other gets 4-byte address
		 * mode. Linux tells them apart the same way.
		 */
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_4B_IF_JESD216A |
			SPI_NOR_EN4B | SPI_NOR_HAS_SFDP |
			SPI_NOR_QUAD_READ | SPI_NOR_QUAD_WRITE,
		/* status register 2 bit 1 */
		.qe_read = SPI_NOR_CMD_RDSR2,
		.qe_write = SPI_NOR_CMD_WRSR2,
		.qe_bit = 0x02,
	},
	{
		/* the E revision has no 4-byte opcodes, the F shares its ID */
		.name = "mx25l25635e",
		.id = {0xc2, 0x20, 0x19},
		.size = 32 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_32K |
			SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_4B_IF_JESD216A |
			SPI_NOR_EN4B | SPI_NOR_HAS_SFDP |
			SPI_NOR_QUAD_READ | SPI_NOR_QUAD_WRITE,
		/* status register bit 6 */
		.qe_read = SPI_NOR_CMD_RDSR,
		.qe_write = 0x01,
		.qe_bit = 0x40,
	},
	{
		.name = "n25q256a",
		.id = {0x20, 0xba, 0x19},
		.size = 32 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_HAS_SFDP,
	},
	{
		.name = "n25q512a11",
		.id = {0x20, 0xbb, 0x20},
		.size = 64 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_QUAD_READ |
			SPI_NOR_QUAD_WRITE,
		/* enhanced volatile configuration register bit 7, low */
		.qe_read = SPI_NOR_CMD_REVCR,
		.qe_write = SPI_NOR_CMD_WEVCR,
		.qe_bit = 0x80,
		.qe_low = true,
	},
	{
		.name = "n25q512a",
		.id = {0x20, 0xba, 0x20},
		.size = 64 * 1024 * 1024,
		.page_size = 256,
		.erasesize = 4096,
		.erase_flags = SPI_NOR_ERASE_4K | SPI_NOR_ERASE_64K,
		.flags = SPI_NOR_4B_OPCODES | SPI_NOR_HAS_SFDP |
			SPI_NOR_QUAD_READ | SPI_NOR_QUAD_WRITE,
		/* enhanced volatile configuration register bit 7, low */
		.qe_read = SPI_NOR_CMD_REVCR,
		.qe_write = SPI_NOR_CMD_WEVCR,
		.qe_bit = 0x80,
		.qe_low = true,
	},
	{ }
};

static const struct spi_nor_info spi_nor_generic = {
	.name = "spi-nor",
	.size = 0,
	.page_size = SPI_NOR_DEFAULT_PAGE_SIZE,
	.erasesize = 0,
	.erase_flags = 0,
	.flags = SPI_NOR_HAS_SFDP,
};

static int spi_nor_cmd(struct spi_nor *nor, uint8_t cmd)
{
	struct spi_transfer xfer = {0};

	xfer.tx_buf = &cmd;
	xfer.rx_buf = NULL;
	xfer.len = 1;

	return spi_sync(&nor->spi, &xfer, 1);
}

static int spi_nor_read_reg(struct spi_nor *nor, uint8_t cmd, uint8_t *val)
{
	struct spi_transfer xfers[2] = {0};

	xfers[0].tx_buf = &cmd;
	xfers[0].rx_buf = NULL;
	xfers[0].len = 1;

	xfers[1].tx_buf = NULL;
	xfers[1].rx_buf = val;
	xfers[1].len = 1;

	return spi_sync(&nor->spi, xfers, 2);
}

static int spi_nor_write_enable(struct spi_nor *nor)
{
	return spi_nor_cmd(nor, SPI_NOR_CMD_WREN);
}

/* wait for the part to settle, within @timeout_us of wall clock */
static int spi_nor_wait_ready(struct spi_nor *nor, unsigned long timeout_us)
{
	uint64_t start = read_cycles();
	unsigned long elapsed = 0;
	uint8_t sr = 0;
	int ret = 0;

	for (;;) {
		ret = spi_nor_read_reg(nor, SPI_NOR_CMD_RDSR, &sr);
		if (ret != 0)
			return ret;

		if (!(sr & SPI_NOR_SR_WIP))
			return 0;

		elapsed = cycles_to_usecs(sub_cycles(read_cycles(), start));
		if (elapsed >= timeout_us)
			return -ETIMEDOUT;

		if (elapsed < SPI_NOR_SPIN_US)
			udelay(SPI_NOR_POLL_US);
		else
			usleep(SPI_NOR_SLEEP_US);
	}
}

/* write one status or config register byte, then let the part settle */
static int spi_nor_write_reg(struct spi_nor *nor, uint8_t cmd, uint8_t val)
{
	int ret = 0;
	uint8_t buf[2];
	struct spi_transfer xfer = {0};

	ret = spi_nor_write_enable(nor);
	if (ret != 0)
		return ret;

	buf[0] = cmd;
	buf[1] = val;

	xfer.tx_buf = buf;
	xfer.rx_buf = NULL;
	xfer.len = sizeof(buf);

	ret = spi_sync(&nor->spi, &xfer, 1);
	if (ret != 0)
		return ret;

	return spi_nor_wait_ready(nor, SPI_NOR_PROG_TIMEOUT_US);
}

/*
 * Turn the four data lines on. Some parts lose the bit across a power cut,
 * so it is written again after a resume.
 */
static int spi_nor_enable_quad(struct spi_nor *nor)
{
	int ret = 0;
	uint8_t val = 0, want = 0;
	const struct spi_nor_info *info = nor->info;

	if (!info->qe_read || !info->qe_write || !info->qe_bit)
		return -ENOTSUP;

	ret = spi_nor_read_reg(nor, info->qe_read, &val);
	if (ret != 0)
		return ret;

	/* an active-low enable is already on when the bit reads zero */
	if (info->qe_low)
		want = val & ~info->qe_bit;
	else
		want = val | info->qe_bit;

	if (want == val)
		return 0;

	ret = spi_nor_write_reg(nor, info->qe_write, want);
	if (ret != 0)
		return ret;

	val = 0;
	ret = spi_nor_read_reg(nor, info->qe_read, &val);
	if (ret != 0)
		return ret;

	return (val == want) ? 0 : -EIO;
}

/*
 * After a power cut single-line commands work, but quad must be enabled
 * again before the next 1-1-4 access.
 */
static int spi_nor_resume(struct spi_device *spi)
{
	struct spi_nor *nor = container_of(spi, struct spi_nor, spi);
	int ret = 0;

	/* a power cut drops the part back to three address bytes */
	if (nor->addr4 && !nor->op4) {
		ret = spi_nor_cmd(nor, SPI_NOR_CMD_EN4B);
		if (ret != 0)
			WMSG("%s did not re-enter 4-byte mode: %d\n",
				nor->info->name, ret);
	}

	if (!nor->quad)
		return 0;

	ret = spi_nor_wait_ready(nor, SPI_NOR_PROG_TIMEOUT_US);
	if (ret == 0)
		ret = spi_nor_enable_quad(nor);

	if (ret != 0) {
		WMSG("%s stays on one data line: %d\n",
			nor->info->name, ret);
		nor->quad = false;
		nor->quad_wr = false;
	}

	return 0;
}

static int spi_nor_read_id(struct spi_nor *nor, uint8_t *id)
{
	struct spi_transfer xfers[2] = {0};
	uint8_t cmd = SPI_NOR_CMD_RDID;

	xfers[0].tx_buf = &cmd;
	xfers[0].rx_buf = NULL;
	xfers[0].len = 1;

	xfers[1].tx_buf = NULL;
	xfers[1].rx_buf = id;
	xfers[1].len = SPI_NOR_MAX_ID_LEN;

	return spi_sync(&nor->spi, xfers, 2);
}

static unsigned int spi_nor_addr_len(const struct spi_nor *nor)
{
	return nor->addr4 ? 4 : 3;
}

static void spi_nor_set_addr(uint8_t *p, uint32_t addr, unsigned int len)
{
	if (len == 4)
		p[0] = addr >> 24;

	p[len - 3] = addr >> 16;
	p[len - 2] = addr >> 8;
	p[len - 1] = addr;
}

/* the 4-byte twin of a standard erase opcode, 0 for any other geometry */
static uint8_t spi_nor_erase4_opcode(uint32_t size)
{
	switch (size) {
	case 4096:
		return SPI_NOR_CMD_ERASE4_4K;
	case 32768:
		return SPI_NOR_CMD_ERASE4_32K;
	case 65536:
		return SPI_NOR_CMD_ERASE4_64K;
	default:
		return 0;
	}
}

/* one erase geometry; a repeated size keeps the first opcode */
void spi_nor_erase_add(struct spi_nor *nor, uint32_t size, uint8_t opcode)
{
	unsigned int i = 0;

	if (!size || (size & (size - 1)) || (nor->n_erase >=
			SPI_NOR_MAX_ERASE_TYPES))
		return;

	for (i = 0; i < nor->n_erase; i++) {
		if (nor->erase[i].size == size)
			return;
	}

	nor->erase[nor->n_erase].size = size;
	nor->erase[nor->n_erase].opcode = opcode;
	nor->erase[nor->n_erase].opcode4 = spi_nor_erase4_opcode(size);
	nor->n_erase++;
}

/* what the JEDEC table says, used when the part has no usable SFDP */
static void spi_nor_erase_defaults(struct spi_nor *nor)
{
	const struct spi_nor_info *info = nor->info;

	nor->n_erase = 0;
	if (info->erase_flags & SPI_NOR_ERASE_4K)
		spi_nor_erase_add(nor, 4096, SPI_NOR_CMD_ERASE_4K);
	if (info->erase_flags & SPI_NOR_ERASE_32K)
		spi_nor_erase_add(nor, 32768, SPI_NOR_CMD_ERASE_32K);
	if (info->erase_flags & SPI_NOR_ERASE_64K)
		spi_nor_erase_add(nor, 65536, SPI_NOR_CMD_ERASE_64K);
}

/* one chunk on four lines, or -ENOTSUP when the controller cannot reach it */
static int spi_nor_read_quad(struct spi_nor *nor, uint64_t from, void *buf,
		size_t len)
{
	struct spi_flash_read r;

	if (nor->op4 && !nor->read_opcode4)
		return -ENOTSUP;

	r.opcode = nor->op4 ? nor->read_opcode4 : nor->read_opcode;
	r.addr = from;
	r.alen = spi_nor_addr_len(nor);
	r.dummy = nor->read_dummy;
	r.buf = buf;
	r.len = len;
	r.nbits = SPI_NBITS_QUAD;

	return spi_flash_read(&nor->spi, &r);
}

/* one chunk on one line */
static int spi_nor_read_single(struct spi_nor *nor, uint64_t from, void *buf,
		size_t len)
{
	struct spi_transfer xfers[2] = {0};
	unsigned int alen = spi_nor_addr_len(nor);
	uint8_t hdr[5];

	hdr[0] = nor->op4 ? SPI_NOR_CMD_READ4 : SPI_NOR_CMD_READ;
	spi_nor_set_addr(hdr + 1, from, alen);

	xfers[0].tx_buf = hdr;
	xfers[0].rx_buf = NULL;
	xfers[0].len = 1 + alen;

	xfers[1].tx_buf = NULL;
	xfers[1].rx_buf = buf;
	xfers[1].len = len;

	return spi_sync(&nor->spi, xfers, 2);
}

/* one chunk on one line, with the dummy byte the fast read wants */
static int spi_nor_read_fast(struct spi_nor *nor, uint64_t from, void *buf,
		size_t len)
{
	struct spi_transfer xfers[2] = {0};
	unsigned int alen = spi_nor_addr_len(nor);
	uint8_t hdr[6];

	hdr[0] = nor->op4 ? SPI_NOR_CMD_FAST_READ4 : SPI_NOR_CMD_FAST_READ;
	spi_nor_set_addr(hdr + 1, from, alen);
	hdr[1 + alen] = 0xff;

	xfers[0].tx_buf = hdr;
	xfers[0].rx_buf = NULL;
	xfers[0].len = 2 + alen;

	xfers[1].tx_buf = NULL;
	xfers[1].rx_buf = buf;
	xfers[1].len = len;

	return spi_sync(&nor->spi, xfers, 2);
}

static int spi_nor_read(struct spi_nor *nor, uint64_t from, void *buf,
		size_t len)
{
	int ret = 0;
	uint8_t *p = buf;

	while (len != 0) {
		size_t chunk = len < SPI_NOR_READ_CHUNK ? len : SPI_NOR_READ_CHUNK;

		if (!nor->quad) {
			ret = spi_nor_read_single(nor, from, p, chunk);
		} else {
			ret = spi_nor_read_quad(nor, from, p, chunk);

			/*
			 * A controller may refuse a command it cannot put
			 * on the bus; the part still answers a fast read on
			 * one line.
			 */
			if (ret == -ENOTSUP)
				ret = spi_nor_read_fast(nor, from, p, chunk);
		}

		if (ret != 0)
			return ret;

		p += chunk;
		from += chunk;
		len -= chunk;
	}

	return 0;
}

static int spi_nor_write(struct spi_nor *nor, uint64_t to, const void *buf,
		size_t len)
{
	int ret = 0;
	const uint8_t *p = buf;
	unsigned int alen = spi_nor_addr_len(nor);

	while (len != 0) {
		size_t page_off = to & (nor->page_size - 1);
		size_t chunk = nor->page_size - page_off;
		struct spi_transfer xfers[2] = {0};
		uint8_t *w = nor->wbuf;

		if (chunk > len)
			chunk = len;

		if (nor->quad_wr) {
			w[0] = nor->op4 ? SPI_NOR_CMD_QPP4 : SPI_NOR_CMD_QPP;
			spi_nor_set_addr(w + 1, to, alen);

			/* the address on one line, then the page on four */
			xfers[0].tx_buf = w;
			xfers[0].len = 1 + alen;
			xfers[1].tx_buf = p;
			xfers[1].len = chunk;
			xfers[1].tx_nbits = SPI_NBITS_QUAD;
		} else {
			w[0] = nor->op4 ? SPI_NOR_CMD_PP4 : SPI_NOR_CMD_PP;
			spi_nor_set_addr(w + 1, to, alen);
			memcpy(w + 1 + alen, p, chunk);

			xfers[0].tx_buf = w;
			xfers[0].len = 1 + alen + chunk;
		}

		ret = spi_nor_write_enable(nor);
		if (ret != 0)
			return ret;

		ret = spi_sync(&nor->spi, xfers, nor->quad_wr ? 2 : 1);
		if (ret != 0)
			return ret;

		ret = spi_nor_wait_ready(nor, SPI_NOR_PROG_TIMEOUT_US);
		if (ret != 0)
			return ret;

		p += chunk;
		to += chunk;
		len -= chunk;
	}

	return 0;
}

static int spi_nor_erase(struct spi_nor *nor, uint64_t addr, size_t len)
{
	int ret = 0;
	uint8_t hdr[5];
	size_t step = 0;
	uint8_t cmd = 0, opcode = 0;
	const struct spi_nor_erase_type *e = NULL;
	struct spi_transfer xfer = {0};
	unsigned int alen = spi_nor_addr_len(nor);
	unsigned int i = 0;

	while (len != 0) {
		/* the largest geometry this part offers and this run allows */
		step = 0;
		cmd = 0;
		for (i = 0; i < nor->n_erase; i++) {
			e = &nor->erase[i];
			opcode = nor->op4 ? e->opcode4 : e->opcode;

			if (!opcode || (addr & (e->size - 1)) ||
					(len < e->size))
				continue;

			if (e->size > step) {
				step = e->size;
				cmd = opcode;
			}
		}

		if (step == 0)
			return -ENOTSUP;

		hdr[0] = cmd;
		spi_nor_set_addr(hdr + 1, addr, alen);

		ret = spi_nor_write_enable(nor);
		if (ret != 0)
			return ret;

		memset(&xfer, 0, sizeof(xfer));
		xfer.tx_buf = hdr;
		xfer.rx_buf = NULL;
		xfer.len = 1 + alen;

		ret = spi_sync(&nor->spi, &xfer, 1);
		if (ret != 0)
			return ret;

		ret = spi_nor_wait_ready(nor, SPI_NOR_ERASE_TIMEOUT_US);
		if (ret != 0)
			return ret;

		addr += step;
		len -= step;
	}

	return 0;
}

static int spi_nor_mtd_read(struct mtd_info *mtd, uint64_t from, void *buf,
		size_t len)
{
	struct spi_nor *nor = mtd->priv;

	return spi_nor_read(nor, from, buf, len);
}

static int spi_nor_mtd_write(struct mtd_info *mtd, uint64_t to,
		const void *buf, size_t len)
{
	struct spi_nor *nor = mtd->priv;

	return spi_nor_write(nor, to, buf, len);
}

static int spi_nor_mtd_erase(struct mtd_info *mtd, uint64_t addr, size_t len)
{
	struct spi_nor *nor = mtd->priv;

	return spi_nor_erase(nor, addr, len);
}

static int spi_nor_mtd_sync(struct mtd_info *mtd)
{
	struct spi_nor *nor = mtd->priv;

	/* what waits here is a program: an erase has already settled */
	return spi_nor_wait_ready(nor, SPI_NOR_PROG_TIMEOUT_US);
}

/* the protection window the part reports: where it starts, how big, which end */
static int spi_nor_protected_window(struct spi_nor *nor, uint64_t *from,
		size_t *len, bool *bottom)
{
	const struct spi_nor_protection *pr = &nor->info->protection;
	uint64_t sector = 1ull << pr->sector_shift;
	uint32_t nsec = 0;
	uint8_t sr = 0, bp = 0;
	int ret = 0;

	if (!pr->bp_bits || !pr->sector_shift)
		return -ENOTSUP;

	ret = spi_nor_read_reg(nor, pr->rdsr, &sr);
	if (ret != 0)
		return ret;

	*from = 0;
	*len = 0;
	*bottom = pr->tb_bit && (sr & (1u << pr->tb_bit));

	bp = (sr >> pr->bp_shift) & ((1u << pr->bp_bits) - 1);
	if (bp == 0)
		return 0;

	/* a value the part cannot hold protects everything it has */
	if ((bp - 1) >= 32 - pr->sector_shift) {
		*len = nor->mtd.size;
		return 0;
	}

	nsec = 1u << (bp - 1);
	*len = (size_t)(nsec * sector);
	if (*len > nor->mtd.size)
		*len = nor->mtd.size;

	if (!*bottom)
		*from = nor->mtd.size - *len;

	return 0;
}

static int spi_nor_mtd_is_locked(struct mtd_info *mtd, uint64_t from,
		size_t len)
{
	uint64_t win_from = 0;
	size_t win_len = 0;
	bool bottom = false;
	int ret = 0;

	ret = spi_nor_protected_window(mtd->priv, &win_from, &win_len,
		&bottom);
	if (ret != 0)
		return ret;

	if ((win_len == 0) || (from >= win_from + win_len) ||
			(win_from >= from + len))
		return 0;

	/* 1 for all of the range, 2 for the part of it inside the window */
	return (from >= win_from) && (from + len <= win_from + win_len) ? 1 : 2;
}

static const struct mtd_operations spi_nor_mtd_ops = {
	.read = spi_nor_mtd_read,
	.write = spi_nor_mtd_write,
	.erase = spi_nor_mtd_erase,
	.sync = spi_nor_mtd_sync,
	.is_locked = spi_nor_mtd_is_locked,
};

static int spi_nor_probe(struct device_node *dn)
{
	int ret = 0;
	uint8_t id[SPI_NOR_MAX_ID_LEN];
	unsigned long cs = 0;
	size_t cs_size = 0;
	unsigned int speed = 1000000;
	struct spi_controller *ctrl = NULL;
	const struct spi_nor_info *info = NULL;
	struct spi_nor *nor = NULL;
	static unsigned int index;

	ctrl = spi_controller_get(dn->parent);
	if (!ctrl)
		return -ENODEV;

	ret = of_parse_io_resource(dn, 0, &cs, &cs_size);
	if (ret != 0)
		return ret;

	of_property_read_u32(dn, "spi-max-frequency", &speed);

	nor = kzalloc(sizeof(*nor));
	if (!nor)
		return -ENOMEM;

	spi_device_init(&nor->spi, ctrl, cs);
	nor->spi.max_speed_hz = speed;
	nor->spi.resume = spi_nor_resume;

	/* what a 1-1-4 read uses until SFDP says otherwise */
	nor->read_opcode = SPI_NOR_CMD_READ_1_1_4;
	nor->read_opcode4 = SPI_NOR_CMD_READ4_1_1_4;
	nor->read_dummy = SPI_NOR_QUAD_DUMMY;

	/* the bus the board wired, which is what the part may use */
	nor->spi.rx_nbits = SPI_NBITS_SINGLE;
	of_property_read_u32(dn, "spi-rx-bus-width", &nor->spi.rx_nbits);
	if ((nor->spi.rx_nbits != SPI_NBITS_SINGLE) &&
			(nor->spi.rx_nbits != SPI_NBITS_QUAD)) {
		WMSG("%u data lines is not a width\n",
			nor->spi.rx_nbits);
		nor->spi.rx_nbits = SPI_NBITS_SINGLE;
	}

	nor->spi.tx_nbits = SPI_NBITS_SINGLE;
	of_property_read_u32(dn, "spi-tx-bus-width", &nor->spi.tx_nbits);
	if ((nor->spi.tx_nbits != SPI_NBITS_SINGLE) &&
			(nor->spi.tx_nbits != SPI_NBITS_QUAD)) {
		WMSG("%u tx data lines is not a width\n",
			nor->spi.tx_nbits);
		nor->spi.tx_nbits = SPI_NBITS_SINGLE;
	}

	/*
	 * A board can rule out the wide read a part offers: either the part
	 * itself or the way it is wired makes that mode unusable. no-1-1-4
	 * is the property Linux uses for it.
	 */
	if (of_property_read_bool(dn, "no-1-1-4") &&
			(nor->spi.rx_nbits == SPI_NBITS_QUAD)) {
		IMSG("1-1-4 ruled out by the device tree\n");
		nor->spi.rx_nbits = SPI_NBITS_SINGLE;
	}

	ret = spi_device_setup(&nor->spi);
	if (ret != 0)
		goto err_free;

	ret = spi_nor_read_id(nor, id);
	if (ret != 0)
		goto err_free;

	for (info = spi_nor_ids; info->name; info++) {
		if (memcmp(info->id, id, sizeof(id)) == 0)
			break;
	}

	if (!info->name) {
		WMSG("unknown JEDEC ID %02x %02x %02x, trying SFDP\n",
			(unsigned int)id[0], (unsigned int)id[1],
			(unsigned int)id[2]);
		info = &spi_nor_generic;
	}

	nor->info = info;
	nor->page_size = info->page_size;
	nor->mtd.size = info->size;
	nor->mtd.erasesize = info->erasesize;
	nor->mtd.flags = MTD_WRITEABLE;
	spi_nor_erase_defaults(nor);

	if (info->flags & SPI_NOR_HAS_SFDP) {
		ret = spi_nor_sfdp_init(nor);
		if (ret != 0) {
			WMSG("SFDP unavailable for %s: %d\n",
				info->name, ret);

			/* the table is the fallback, restore what it said */
			nor->page_size = info->page_size;
			nor->mtd.size = info->size;
			nor->mtd.erasesize = info->erasesize;
			nor->mtd.flags = MTD_WRITEABLE;
			spi_nor_erase_defaults(nor);
		}
	}

	if (!nor->mtd.size || !nor->mtd.erasesize || nor->n_erase == 0) {
		ret = -ENODEV;
		goto err_free;
	}

	/*
	 * Past 16 MiB an address is four bytes: a known 4-byte opcode set is
	 * sent those opcodes, a 3-byte-only part is switched to 4-byte address
	 * mode. SFDP names the width, not the opcode, so an unknown part is
	 * refused rather than sent something it may ignore.
	 */
	nor->op4 = (info->flags & SPI_NOR_4B_OPCODES) &&
		((nor->mtd.size > 16 * 1024 * 1024) ||
			nor->sfdp_4b_only);

	/* the ID that names two revisions: only the JESD216A one has them */
	if ((info->flags & SPI_NOR_4B_IF_JESD216A) &&
			(nor->sfdp_minor != SPI_NOR_JESD216A_MINOR))
		nor->op4 = false;

	nor->addr4 = nor->op4;

	if ((nor->mtd.size > 16 * 1024 * 1024) && !nor->addr4) {
		if (!(info->flags & SPI_NOR_EN4B)) {
			WMSG("%s needs 4-byte addressing, no 4-byte opcodes\n",
				info->name);
			ret = -ENOTSUP;
			goto err_free;
		}

		/*
		 * The bare EN4B, which the Winbond and Macronix parts take;
		 * Micron/ST want a write enable first, Spansion a bank write.
		 */
		ret = spi_nor_cmd(nor, SPI_NOR_CMD_EN4B);
		if (ret != 0) {
			WMSG("%s did not enter 4-byte mode: %d\n",
				info->name, ret);
			goto err_free;
		}

		nor->addr4 = true;
	}

	if (!nor->page_size)
		nor->page_size = SPI_NOR_DEFAULT_PAGE_SIZE;

	nor->wbuf = kmalloc(nor->page_size + 5);
	if (!nor->wbuf) {
		ret = -ENOMEM;
		goto err_free;
	}

	/*
	 * Quad needs all three to agree: board wired, controller drives and
	 * runs the whole command, part reads that way.
	 */
	if ((nor->spi.rx_nbits == SPI_NBITS_QUAD) &&
			spi_can_flash_read(&nor->spi, SPI_NBITS_QUAD) &&
			((info->flags & SPI_NOR_QUAD_READ) || nor->sfdp_quad)) {
		ret = spi_nor_enable_quad(nor);
		if (ret == 0)
			nor->quad = true;
		else
			WMSG("%s stays on one data line: %d\n",
				info->name, ret);
	}

	/* a part with four lines on takes its page program on four as well */
	nor->quad_wr = nor->quad &&
		(info->flags & SPI_NOR_QUAD_WRITE) &&
		spi_can_wide_write(&nor->spi, SPI_NBITS_QUAD);

	snprintf(nor->mtd.name, sizeof(nor->mtd.name), "spi-nor%u", index++);
	nor->mtd.writesize = 1;
	nor->mtd.ops = &spi_nor_mtd_ops;
	nor->mtd.priv = nor;

	/*
	 * Whether it may be written and what it holds are both on the node;
	 * the MTD layer reads them while it registers.
	 */
	ret = mtd_device_register(&nor->mtd, dn);
	if (ret != 0)
		goto err_wbuf;

	/*
	 * Short lines, one subject each, e.g.
	 *
	 *   n25q512a11 20bb20, 65536 KiB
	 *   4B opcodes, 4 lines rw
	 *   read 6b/6c, 8 dummy
	 */
	IMSG("%s %02x%02x%02x, %llu KiB\n", info->name,
		(unsigned int)id[0], (unsigned int)id[1],
		(unsigned int)id[2],
		(unsigned long long)(nor->mtd.size >> 10));

	IMSG("%s%u line%s%s\n",
		nor->addr4 ? (nor->op4 ? "4B opcodes, " : "4B address, ") : "",
		nor->quad ? SPI_NBITS_QUAD : SPI_NBITS_SINGLE,
		nor->quad ? "s" : "", nor->quad_wr ? " rw" : "");

	if (nor->quad)
		IMSG("read %02x/%02x, %u dummy clocks\n",
			(unsigned int)nor->read_opcode,
			(unsigned int)nor->read_opcode4,
			(unsigned int)nor->read_dummy);

	/* only a fully probed device is visible to the resume walk */
	spi_device_add(&nor->spi);

	return 0;

err_wbuf:
	kfree(nor->wbuf);
err_free:
	kfree(nor);
	return ret;
}

/* controllers register in MODULE_INIT; this late pass probes before the mounts */
static void __init spi_nor_init(void)
{
	int ret = 0;
	struct device_node *dn = NULL;

	for_each_compatible_node(dn, "jedec,spi-nor") {
		ret = spi_nor_probe(dn);
		if (ret != 0)
			WMSG("spi-nor: probe failed: %d\n", ret);
	}
}
MODULE_INIT_LATE(spi_nor_init);
