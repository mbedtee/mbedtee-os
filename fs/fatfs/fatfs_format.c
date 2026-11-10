// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Create a FAT volume on a blank store
 *
 * A store the TEE owns cannot be formatted on the host: the bytes have to go
 * through whatever sits between the file system and the media, and an
 * encrypted device only lets the disk it is built on write them. This writes
 * the volume mkfs.vfat would, with the cluster size the FAT variant wants.
 *
 * Only a store whose boot sector holds nothing is touched -- every file
 * system marks itself there, and calling somebody else's data junk is not a
 * mount's call.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/types.h>
#include <fs.h>
#include <fatfs.h>
#include <prng.h>
#include <trace.h>

#include "fatfs_priv.h"

#define FMT_SSIZE               512
#define FMT_NFATS               2
#define FMT_RESVD               1       /* FAT12/16: the boot sector */
#define FMT_RESVD32             32
#define FMT_RDIR_ENTS           512
#define FMT_MEDIA               0xF8
#define FMT_ROOT_CLUSTER        2
#define FMT_SEC_PER_TRK         63
#define FMT_NUM_HEADS           255
#define FMT_BKBOOT_SEC          6

/* up to here a 16-bit FAT still covers the volume with sane clusters */
#define FMT_FAT16_MAX_SEC       (512ULL * 1024 * 1024 / FMT_SSIZE)

/* the cluster sizes worth trying, the preferred one first */
static const uint8_t fmt_csize[] = {8, 4, 2, 1, 16, 32, 64, 128};

/* the volume a format is about to write, worked out before a sector changes */
struct fmt_layout {
	int fmt;		/* FAT12, FAT16 or FAT32 */
	uint32_t total_sec;	/* sectors the volume has */
	uint32_t resvd;		/* sectors in front of the first FAT */
	uint32_t rdir_sec;	/* sectors the root directory area takes */
	uint32_t rdir_ents;	/* entries that area holds, 0 on FAT32 */
	uint32_t csize;		/* sectors per cluster */
	uint32_t fsize;		/* sectors per FAT copy */
	uint32_t nr_clst;	/* clusters the data region holds */
	uint32_t data_sec;	/* sectors the data region has */
};

/* bytes one FAT entry takes, rounded to whole entries */
static uint32_t fmt_fat_bytes(int fmt, uint32_t nr_clst)
{
	switch (fmt) {
	case FAT12:
		return ((nr_clst + 2) * 3 + 1) / 2;
	case FAT16:
		return (nr_clst + 2) * 2;
	default:
		return (nr_clst + 2) * 4;
	}
}

/*
 * The FAT takes space that depends on its own size, so the cluster count is
 * solved instead of computed: start with one sector of FAT, count what that
 * leaves, and grow until the size found fits the space it was given.
 *
 * Growing only is what makes it terminate: the map is not monotone, so a
 * round that comes back smaller than the one before it is the answer, not a
 * reason to go around again -- with the same bytes a small volume can hand
 * back 3, then 2, then 3 for ever.
 */
static int fmt_calc(struct fmt_layout *layout, uint32_t csize)
{
	uint32_t fsize = 1, prev = 0, sys_sec = 0, bytes = 0;

	for (;;) {
		prev = fsize;
		sys_sec = layout->resvd + FMT_NFATS * prev + layout->rdir_sec;
		if (sys_sec >= layout->total_sec)
			return -ENOSPC;

		layout->data_sec = layout->total_sec - sys_sec;
		layout->nr_clst = layout->data_sec / csize;
		if (layout->nr_clst < 1)
			return -ENOSPC;

		bytes = fmt_fat_bytes(layout->fmt, layout->nr_clst);
		fsize = bytes / FMT_SSIZE + (bytes % FMT_SSIZE ? 1 : 0);

		if (fsize <= prev)
			break;
	}

	layout->fsize = prev;
	layout->csize = csize;

	return 0;
}

static int fmt_choose(struct fmt_layout *layout, uint64_t capacity)
{
	uint64_t total_sec = capacity / FMT_SSIZE;
	uint32_t i = 0;

	if ((total_sec < 64) || (total_sec > 0xFFFFFFFFULL))
		return -ENOSPC;

	memset(layout, 0, sizeof(*layout));

	layout->total_sec = total_sec;

	/*
	 * A 16-bit FAT covers a volume of this size with clusters no larger
	 * than 16 KiB; past that the 32-bit one takes over, the same place
	 * mkfs.vfat draws the line.
	 */
	if (total_sec <= FMT_FAT16_MAX_SEC) {
		layout->fmt = FAT16;
		layout->resvd = FMT_RESVD;
		layout->rdir_ents = FMT_RDIR_ENTS;
		layout->rdir_sec = FMT_RDIR_ENTS * 32 / FMT_SSIZE;

		/* the cluster count has to stay inside what 16 bits can name */
		for (i = 0; i < sizeof(fmt_csize) / sizeof(fmt_csize[0]); i++) {
			if (fmt_calc(layout, fmt_csize[i]) != 0)
				continue;
			if ((layout->nr_clst < FAT12_CLUSTER) ||
					(layout->nr_clst > 0xFFFF - 2))
				continue;
			return 0;
		}

		/* too small for a FAT16, but a 12-bit one still fits */
		layout->fmt = FAT12;
		if ((fmt_calc(layout, 1) == 0) &&
				(layout->nr_clst < FAT12_CLUSTER))
			return 0;
	}

	/* a FAT32 keeps its root directory in a cluster chain */
	layout->fmt = FAT32;
	layout->resvd = FMT_RESVD32;
	layout->rdir_ents = 0;
	layout->rdir_sec = 0;

	for (i = 0; i < sizeof(fmt_csize) / sizeof(fmt_csize[0]); i++) {
		if (fmt_csize[i] < 8)
			continue;
		if (fmt_calc(layout, fmt_csize[i]) != 0)
			continue;
		if (layout->nr_clst < 0x0FFFFFF5)
			return 0;
	}

	return -ENOTSUP;
}

static bool fmt_blank(const uint8_t *buf, size_t len)
{
	size_t i = 0;

	for (i = 0; i < len; i++) {
		if (buf[i] != 0)
			return false;
	}

	return true;
}

static int fmt_zero(struct fs_volume *vol, uint64_t off, uint32_t nsec)
{
	uint8_t zero[FMT_SSIZE];
	uint32_t i = 0;
	int ret = 0;

	memset(zero, 0, sizeof(zero));

	for (i = 0; i < nsec; i++) {
		ret = vol->ops->write(vol, off + (uint64_t)i * FMT_SSIZE,
				zero, sizeof(zero));
		if (ret != 0)
			return ret;
	}

	return 0;
}

/* the first sector of a FAT: the reserved entries, and cluster 2's for FAT32 */
static void fmt_fat0(const struct fmt_layout *layout, uint8_t *fat)
{
	memset(fat, 0, FMT_SSIZE);

	switch (layout->fmt) {
	case FAT12:
		fat[0] = FMT_MEDIA;
		fat[1] = 0xFF;
		fat[2] = 0xFF;
		break;
	case FAT16:
		store16h(0xFF00 | FMT_MEDIA, fat);
		store16h(0xFFFF, fat + 2);
		break;
	default:
		store32h(0x0FFFFF00 | FMT_MEDIA, fat);
		store32h(0x0FFFFFFF, fat + 4);
		/* cluster 2 holds the root directory of a FAT32 */
		store32h(0x0FFFFFFF, fat + 8);
		break;
	}
}

/* the FSInfo sector: its two signatures and the two hints a mount reads */
static void fmt_fsinfo(const struct fmt_layout *layout, uint8_t *fsi)
{
	memset(fsi, 0, FMT_SSIZE);

	store32h(0x41615252, fsi + FSI_LEADSIG);
	store32h(0x61417272, fsi + FSI_STRUCSIG);
	store32h(layout->nr_clst - 1, fsi + FSI_FREE_CLST);
	store32h(FMT_ROOT_CLUSTER, fsi + FSI_LAST_CLST);
	fsi[FMT_SSIZE - 2] = 0x55;
	fsi[FMT_SSIZE - 1] = 0xAA;
}

/* the boot sector: the BPB, the extended BPB of this variant, its signature */
static void fmt_boot(const struct fmt_layout *layout, uint8_t *bs,
	uint32_t volid)
{
	memset(bs, 0, FMT_SSIZE);

	bs[BS_JMPBOOT] = 0xEB;
	bs[BS_JMPBOOT + 1] = 0x3C;
	bs[BS_JMPBOOT + 2] = 0x90;
	memcpy(bs + BS_OEMNAME, "MBEDTEE ", 8);

	store16h(FMT_SSIZE, bs + BPB_BYTSPERSEC);
	store8h(layout->csize, bs + BPB_SECPERCLUS);
	store16h(layout->resvd, bs + BPB_RSVDSECCNT);
	store8h(FMT_NFATS, bs + BPB_NUMFATS);
	store16h(layout->rdir_ents, bs + BPB_ROOTENTCNT);
	store16h(layout->total_sec < 0x10000 ? layout->total_sec : 0,
			bs + BPB_TOTSEC16);
	store8h(FMT_MEDIA, bs + BPB_MEDIA);
	store16h(layout->fmt == FAT32 ? 0 : layout->fsize, bs + BPB_FATSZ16);
	store16h(FMT_SEC_PER_TRK, bs + BPB_SECPERTRK);
	store16h(FMT_NUM_HEADS, bs + BPB_NUMHEADS);
	store32h(0, bs + BPB_HIDDSEC);
	store32h(layout->total_sec >= 0x10000 ? layout->total_sec : 0,
			bs + BPB_TOTSEC32);

	if (layout->fmt == FAT32) {
		store32h(layout->fsize, bs + BPB_FATSZ32);
		store16h(0, bs + BPB_EXTFLAGS32);
		store16h(0, bs + BPB_FSVER32);
		store32h(FMT_ROOT_CLUSTER, bs + BPB_ROOTCLUS32);
		store16h(FSI_SECBASE, bs + BPB_FSINFO32);
		store16h(FMT_BKBOOT_SEC, bs + BPB_BKBOOTSEC32);
		store8h(0x80, bs + BS_DRVNUM32);
		store8h(0x29, bs + BS_BOOTSIG32);
		store32h(volid, bs + BS_VOLID32);
		memcpy(bs + BS_VOLLAB32, "MBEDTEE    ", 11);
		memcpy(bs + BS_FILSYSTYPE32, "FAT32   ", 8);
	} else {
		store8h(0x80, bs + BS_DRVNUM);
		store8h(0x29, bs + BS_BOOTSIGEXT);
		store32h(volid, bs + BS_VOLID);
		memcpy(bs + BS_VOLLAB, "MBEDTEE    ", 11);
		memcpy(bs + BS_FILSYSTYPE,
				layout->fmt == FAT12 ? "FAT12   " : "FAT16   ",
				8);
	}

	bs[BS_BOOTSIG] = 0x55;
	bs[BS_BOOTSIG + 1] = 0xAA;
}

int fat_format(struct fs_volume *vol, const char *name)
{
	struct fmt_layout layout;
	uint8_t sec[FMT_SSIZE];
	uint64_t off = 0;
	uint32_t i = 0, volid = 0;
	int ret = 0;

	if (!vol || !name || !vol->ops || !vol->ops->write || !vol->ops->read)
		return -EINVAL;

	ret = fmt_choose(&layout, vol->capacity);
	if (ret != 0) {
		EMSG("%s: no FAT layout for %llu bytes, %d\n", name,
				(unsigned long long)vol->capacity, ret);
		return ret;
	}

	/* nothing of somebody else's may be in the way */
	ret = vol->ops->read(vol, 0, sec, sizeof(sec));
	if (ret != 0)
		return ret;

	if (!fmt_blank(sec, sizeof(sec))) {
		EMSG("%s: holds bytes, not formatting it\n", name);
		return -EEXIST;
	}

	if (prng(&volid, sizeof(volid)) != (ssize_t)sizeof(volid))
		return -EIO;

	/* every FAT copy: its first sector, then the sectors with no entry */
	fmt_fat0(&layout, sec);
	for (i = 0; i < FMT_NFATS; i++) {
		off = (uint64_t)(layout.resvd + i * layout.fsize) * FMT_SSIZE;

		ret = vol->ops->write(vol, off, sec, sizeof(sec));
		if (ret != 0)
			return ret;

		ret = fmt_zero(vol, off + FMT_SSIZE, layout.fsize - 1);
		if (ret != 0)
			return ret;
	}

	/*
	 * The root directory sits right behind the FATs, and for a FAT32 that
	 * is the same sector cluster 2 starts on.
	 */
	off = (uint64_t)(layout.resvd + FMT_NFATS * layout.fsize) * FMT_SSIZE;
	ret = fmt_zero(vol, off, layout.fmt == FAT32 ? layout.csize
			: layout.rdir_sec);
	if (ret != 0)
		return ret;

	if (layout.fmt == FAT32) {
		fmt_fsinfo(&layout, sec);
		/* the FSInfo sector, and its twin in the backup area */
		for (i = 0; i < 2; i++) {
			off = (uint64_t)(i ? FMT_BKBOOT_SEC + 1 : FSI_SECBASE) *
					FMT_SSIZE;
			ret = vol->ops->write(vol, off, sec, sizeof(sec));
			if (ret != 0)
				return ret;
		}
	}

	/*
	 * The boot sector goes in last: a format that dies half way through
	 * must not leave a volume that looks finished.
	 */
	fmt_boot(&layout, sec, volid);

	if (layout.fmt == FAT32) {
		ret = vol->ops->write(vol, (uint64_t)FMT_BKBOOT_SEC * FMT_SSIZE,
				sec, sizeof(sec));
		if (ret != 0)
			return ret;
	}

	ret = vol->ops->write(vol, 0, sec, sizeof(sec));
	if (ret != 0)
		return ret;

	if (vol->ops->sync) {
		ret = vol->ops->sync(vol);
		if (ret != 0)
			return ret;
	}

	/* the geometry, the same way bcr_format() names the blocks it made */
	IMSG("%s: formatted, %u clusters of %u bytes\n", name,
			(unsigned int)layout.nr_clst,
			(unsigned int)layout.csize * FMT_SSIZE);

	return 0;
}
