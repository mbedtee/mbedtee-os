/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * JEDEC SPI-NOR flash
 */

#ifndef _SPI_NOR_H
#define _SPI_NOR_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stdbool.h>
#include <spi.h>
#include <mtd.h>

#define SPI_NOR_MAX_ID_LEN		3
#define SPI_NOR_DEFAULT_PAGE_SIZE	256
#define SPI_NOR_MAX_ERASE_TYPES		4

/* the part takes 4-byte address opcodes */
#define SPI_NOR_4B_OPCODES		(1u << 0)
/* the part provides a JESD216 SFDP table */
#define SPI_NOR_HAS_SFDP		(1u << 1)
/* the part reads 1-1-4: command and address on one line, data on four */
#define SPI_NOR_QUAD_READ		(1u << 2)
/* the part takes a 1-1-4 page program */
#define SPI_NOR_QUAD_WRITE		(1u << 3)
/* no 4-byte opcodes: EN4B switches the part to 4-byte addresses */
#define SPI_NOR_EN4B			(1u << 4)
/* only the JESD216A revision of this ID takes the 4-byte opcode set */
#define SPI_NOR_4B_IF_JESD216A		(1u << 5)

/* the BFPT revision whose parts take the 4-byte opcode set */
#define SPI_NOR_JESD216A_MINOR		5

/*
 * The erase geometries a JEDEC table entry names, which seed the erase list
 * when the part has no usable SFDP. The list itself is what an erase uses;
 * these bits only describe the table.
 */
#define SPI_NOR_ERASE_4K		(1u << 0)
#define SPI_NOR_ERASE_32K		(1u << 1)
#define SPI_NOR_ERASE_64K		(1u << 2)

/* Fast Read Quad Output, with a 3-byte and a 4-byte address */
#define SPI_NOR_CMD_READ_1_1_4		0x6b
#define SPI_NOR_CMD_READ4_1_1_4		0x6c
/* Fast Read Quad I/O, for a part whose SFDP names it instead */
#define SPI_NOR_CMD_READ_1_1_4_IO	0xeb
#define SPI_NOR_CMD_READ4_1_1_4_IO	0xec

/*
 * How a part spells block protection: BP0..BPn as one contiguous field of the
 * status register, and one window of 2^(bp - 1) sectors of 1 << @sector_shift
 * bytes at an end of the part. A part that keeps a BP bit or its top/bottom
 * bit in another register has no recipe here and answers -ENOTSUP: add a
 * shape when such a part arrives. Nothing writes the register.
 */
struct spi_nor_protection {
	uint8_t rdsr;		/* the status register that holds BP0 */
	uint8_t bp_shift;	/* bit of BP0 */
	uint8_t bp_bits;	/* how many BP bits, 0 = cannot report */
	uint8_t tb_bit;		/* top/bottom bit, 0 = the window is at the top */
	uint8_t sector_shift;	/* protection sector, 16 is 64 KiB */
};

struct spi_nor_info {
	const char *name;
	uint32_t size;
	uint32_t page_size;
	uint32_t erasesize;
	uint32_t erase_flags;	/* SPI_NOR_ERASE_*: the SFDP fallback */
	uint32_t flags;

	/* the JEDEC ID the table is matched by */
	uint8_t id[SPI_NOR_MAX_ID_LEN];
	/*
	 * How the part turns its four data lines on; all zero when unknown,
	 * and then they stay off. A few parts enable on a cleared bit.
	 */
	uint8_t qe_read;	/* read the register, e.g. 0x35 */
	uint8_t qe_write;	/* write it, e.g. 0x31 */
	uint8_t qe_bit;		/* the quad enable bit in it */
	bool qe_low;		/* the part enables on a cleared bit */

	/* how its protected window is read, when it has one */
	struct spi_nor_protection protection;
};

/* one erase type, opcode included so SFDP decides what to send */
struct spi_nor_erase_type {
	uint32_t size;
	uint8_t opcode;		/* with a 3-byte address */
	uint8_t opcode4;	/* with a 4-byte address, 0 when none exists */
};

struct spi_nor {
	struct spi_device spi;
	struct mtd_info mtd;
	const struct spi_nor_info *info;

	uint32_t page_size;
	uint8_t *wbuf;		/* one page plus the program header */
	struct spi_nor_erase_type erase[SPI_NOR_MAX_ERASE_TYPES];
	unsigned int n_erase;
	/* how a 1-1-4 read goes out: SFDP refines the table default */
	uint8_t read_opcode;
	uint8_t read_opcode4;	/* 4-byte twin, 0 when the part has none */
	uint8_t read_dummy;	/* clock cycles between address and data */
	bool addr4;		/* an address is four bytes */
	bool op4;		/* ...and the opcode set has a 4-byte twin */
	uint8_t sfdp_minor;	/* BFPT revision, 0 without SFDP */
	bool sfdp_4b_only;	/* SFDP allows only 4-byte addressing */
	bool sfdp_quad;		/* SFDP says 1-1-4 reads are supported */
	bool quad;		/* reads go out with four data lines */
	bool quad_wr;		/* page programs go in with four data lines */
};

int spi_nor_sfdp_init(struct spi_nor *nor);
void spi_nor_erase_add(struct spi_nor *nor, uint32_t size, uint8_t opcode);

#ifdef __cplusplus
}
#endif

#endif /* _SPI_NOR_H */
