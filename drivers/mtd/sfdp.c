// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * JESD216 SFDP table: only the Basic Flash Parameter Table (density, page
 * size, erase types).
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <trace.h>
#include <spi-nor.h>

#define SFDP_SIGNATURE			"SFDP"
#define SFDP_HEADER_LEN			8
#define SFDP_PARAM_HEADER_LEN		8
#define SFDP_BFPT_ID			0
#define SFDP_BFPT_MIN_DWORDS		9
#define SFDP_BFPT_MAX_DWORDS		16

#define SFDP_CMD_READ			0x5a
#define SFDP_DUMMY_BYTES		1

struct sfdp_header {
	uint8_t signature[4];
	uint8_t minor;
	uint8_t major;
	uint8_t nph;
	uint8_t access;
};

struct sfdp_param_header {
	uint8_t id;
	uint8_t minor;
	uint8_t major;
	uint8_t length;
	uint8_t ptp[3];
};

static uint32_t sfdp_dword(const uint8_t *buf, unsigned int idx)
{
	const uint8_t *p = buf + idx * 4;

	return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int sfdp_read(struct spi_nor *nor, uint32_t addr, void *buf, size_t len)
{
	uint8_t cmd[4 + SFDP_DUMMY_BYTES];
	struct spi_transfer xfers[2] = {0};

	cmd[0] = SFDP_CMD_READ;
	cmd[1] = addr >> 16;
	cmd[2] = addr >> 8;
	cmd[3] = addr;
	cmd[4] = 0;

	xfers[0].tx_buf = cmd;
	xfers[0].rx_buf = NULL;
	xfers[0].len = sizeof(cmd);

	xfers[1].tx_buf = NULL;
	xfers[1].rx_buf = buf;
	xfers[1].len = len;

	return spi_sync(&nor->spi, xfers, 2);
}

int spi_nor_sfdp_init(struct spi_nor *nor)
{
	int ret = 0;
	unsigned int i = 0, nr_dwords = 0;
	unsigned int addr_bytes = 0;
	uint32_t ptp = 0, density = 0, read = 0;
	uint8_t opcode = 0;
	uint8_t raw[SFDP_HEADER_LEN];
	uint8_t bfpt[SFDP_BFPT_MAX_DWORDS * 4];
	struct sfdp_header *hdr = (struct sfdp_header *)raw;
	struct sfdp_param_header bfpt_hdr = {0};
	bool have_bfpt = false;

	if (!nor)
		return -EINVAL;

	memset(raw, 0, sizeof(raw));

	ret = sfdp_read(nor, 0, raw, SFDP_HEADER_LEN);
	if (ret != 0)
		return ret;

	if (memcmp(hdr->signature, SFDP_SIGNATURE, 4) != 0)
		return -ENODEV;

	/* @nph counts the headers after the first (JESD216): nph + 1 in all */
	for (i = 0; i <= hdr->nph; i++) {
		uint8_t ph_raw[SFDP_PARAM_HEADER_LEN];
		struct sfdp_param_header *ph = (void *)ph_raw;
		size_t off = SFDP_HEADER_LEN + i * SFDP_PARAM_HEADER_LEN;

		ret = sfdp_read(nor, off, ph_raw, sizeof(ph_raw));
		if (ret != 0)
			return ret;

		if (ph->id == SFDP_BFPT_ID) {
			memcpy(&bfpt_hdr, ph, sizeof(bfpt_hdr));
			have_bfpt = true;
			break;
		}
	}

	if (!have_bfpt)
		return -ENODEV;

	nor->sfdp_minor = bfpt_hdr.minor;

	if (bfpt_hdr.length < SFDP_BFPT_MIN_DWORDS)
		return -EINVAL;

	nr_dwords = bfpt_hdr.length;
	if (nr_dwords > SFDP_BFPT_MAX_DWORDS)
		nr_dwords = SFDP_BFPT_MAX_DWORDS;

	ptp = bfpt_hdr.ptp[0] |
		(bfpt_hdr.ptp[1] << 8) |
		(bfpt_hdr.ptp[2] << 16);

	memset(bfpt, 0, sizeof(bfpt));
	ret = sfdp_read(nor, ptp, bfpt, nr_dwords * 4);
	if (ret != 0)
		return ret;

	density = sfdp_dword(bfpt, 1);
	if (density & (1u << 31)) {
		unsigned int bits = density & ~(1u << 31);

		if (bits > 63)
			return -EINVAL;

		nor->mtd.size = (1ull << bits) >> 3;
	} else {
		nor->mtd.size = ((uint64_t)density + 1) >> 3;
	}

	nor->page_size = 1u << ((sfdp_dword(bfpt, 10) >> 4) & 0xf);
	if (nor->page_size < 2 || nor->page_size > 4096)
		nor->page_size = SPI_NOR_DEFAULT_PAGE_SIZE;

	nor->mtd.erasesize = 0;
	nor->n_erase = 0;

	for (i = 0; i < 4; i++) {
		uint32_t dword = sfdp_dword(bfpt, 7 + i / 2);
		uint16_t half = (i & 1) ? (dword >> 16) : (dword & 0xffff);
		unsigned int exp = half & 0xff;
		uint8_t opcode = half >> 8;
		uint32_t erase_size = 0;

		if (exp < 8 || exp > 30)
			continue;

		erase_size = 1u << exp;
		spi_nor_erase_add(nor, erase_size, opcode);

		if (!nor->mtd.erasesize || erase_size < nor->mtd.erasesize)
			nor->mtd.erasesize = erase_size;
	}

	if (!nor->mtd.erasesize || nor->n_erase == 0)
		return -EINVAL;

	/* BFPT DWORD 1 bits 18:17: 0 = 3-byte only, 1 = 3 or 4, 2 = 4 only */
	addr_bytes = (sfdp_dword(bfpt, 0) >> 17) & 0x3;
	nor->sfdp_4b_only = (addr_bytes == 2);

	/* BFPT DWORD 1 bit 22: the part reads with a 1-1-4 opcode */
	nor->sfdp_quad = !!(sfdp_dword(bfpt, 0) & (1u << 22));

	/*
	 * BFPT DWORD 3: 1-1-4 opcode in 31:24, wait states in 20:16, mode
	 * clocks in 23:21; the two counts add up to the dummy cycles.
	 */
	read = sfdp_dword(bfpt, 2);
	opcode = read >> 24;
	if (opcode != 0) {
		nor->read_opcode = opcode;
		nor->read_dummy = ((read >> 16) & 0x1f) +
			((read >> 21) & 0x7);

		if (opcode == SPI_NOR_CMD_READ_1_1_4)
			nor->read_opcode4 = SPI_NOR_CMD_READ4_1_1_4;
		else if (opcode == SPI_NOR_CMD_READ_1_1_4_IO)
			nor->read_opcode4 = SPI_NOR_CMD_READ4_1_1_4_IO;
		else
			nor->read_opcode4 = 0;
	}

	IMSG("SFDP %u.%u, %llu KiB, page %lu, erase %lu\n",
		(unsigned int)hdr->major, (unsigned int)hdr->minor,
		(unsigned long long)(nor->mtd.size >> 10),
		(unsigned long)nor->page_size,
		(unsigned long)nor->mtd.erasesize);

	return 0;
}
