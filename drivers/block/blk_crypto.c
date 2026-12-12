// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Encrypted block device: one AES-GCM record per block
 *
 * This device owns a plain one and is opened in its place, so the bytes
 * underneath never reach a file system. Every block is authenticated and
 * encrypted on its own, which means a block can be rewritten without
 * touching its neighbours:
 *
 *   disk block 0                          the superblock
 *   disk block 1 + g * (recs + 1) + i     data block g * recs + i
 *   disk block 1 + g * (recs + 1) + recs  the records of group g
 *
 * A record is the write counter of its block followed by the GCM tag. The
 * counter goes into the IV, so rewriting a block never repeats a nonce,
 * and it travels with the tag, so no other storage is needed for it.
 *
 * The superblock holds the salt and the geometry of the volume and nothing
 * else. It carries no mac: its bytes are part of the key derivation, so a
 * header that was edited after the volume was made derives another key and
 * every block stops authenticating.
 *
 * What this gives is confidentiality and tamper detection. It does not
 * give freshness: a block and its record can be rolled back together to
 * an older pair and still verify. Keeping a monotonic counter outside the
 * device (RPMB, OTP) is what it would take, and that is a property of the
 * volume on top, not of a block device.
 */

#include <block.h>
#include <defs.h>
#include <errno.h>
#include <kmalloc.h>
#include <mbedcrypto/gcm.h>
#include <mbedcrypto/types.h>
#include <mutex.h>
#include <otp_huk.h>
#include <prng.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <trace.h>

/* the superblock, little endian, the first block of the device */
#define BCR_MAGIC               "MBTEEBLK"
#define BCR_MAGIC_SIZE          8
#define BCR_CIPHER_AES_GCM      1

#define BCR_SB_CIPHER           8       /* the cipher, BCR_CIPHER_* (DWORD) */
#define BCR_SB_KEYBITS          12      /* key size in bits (DWORD) */
#define BCR_SB_BLKSIZE          16      /* bytes per block (DWORD) */
#define BCR_SB_RECSIZE          20      /* bytes per record (DWORD) */
#define BCR_SB_DATABLKS         24      /* data blocks the volume has (QWORD) */
#define BCR_SB_GROUPS           32      /* groups the volume has (QWORD) */
#define BCR_SB_SALT             40      /* the salt, BCR_SALT_SIZE bytes */

/*
 * Everything between the magic and the salt goes into the key derivation:
 * a header that says anything else than it did when the volume was made
 * derives a different key, so it opens nothing. That is what makes the
 * header self authenticating without a mac of its own.
 */
#define BCR_SB_DOMAIN           BCR_SB_CIPHER
#define BCR_SB_DOMAIN_SIZE      (BCR_SB_SALT - BCR_SB_DOMAIN)

#define BCR_SALT_SIZE           32
#define BCR_TAG_SIZE            16
#define BCR_IV_SIZE             16
#define BCR_AAD_SIZE            8
#define BCR_KEY_MAX             32

/* the two sizes the record format and the loader accept */
#if defined(CONFIG_BLK_CRYPTO_KEY_BITS_256)
#define BCR_KEY_BITS            256
#else
#define BCR_KEY_BITS            128
#endif

/* the write counter in front of the tag, and the tag itself */
#define BCR_REC_SIZE            24

/*
 * Blocks moved by one request: a 512-byte group is 21 data blocks plus its
 * tag, so a whole group is one request. The 10.5 KiB scratch comes as four
 * pages; 16 blocks measured slower (1.68s vs 1.28s per 4 MiB).
 */
#define BCR_IO_BLOCKS           21

/*
 * The device name is part of the key, so a volume stays where it was made.
 * The prefix plus that name is what an image made when only one such device
 * existed was derived under, so those keep opening.
 */
#define BCR_INFO_PREFIX         "mbedtee-blk-data/"
#define BCR_NAME_MAX            BLK_NAME_MAX

struct bcr_sb {
	uint32_t cipher;
	uint32_t keybits;
	uint32_t blk_size;
	uint32_t rec_size;
	uint64_t data_blocks;
	uint64_t groups;
	uint8_t salt[BCR_SALT_SIZE];
};

struct blk_crypto {
	struct block_device bd;		/* the encrypted device callers open */
	struct block_device *disk;	/* the disk it is built on, for good */

	/*
	 * One context: it carries the state of the message in flight, so a
	 * second would only be needed if a read and a write could overlap.
	 * They cannot: every call arrives through blk_read()/blk_write()/
	 * blk_flush() on this device, and those hold bd->lock for the whole
	 * transfer. gcm_process() resets the message state on entry, so one
	 * context serves both directions.
	 */
	struct mbedcrypto_aes_gcm_ctx gcm;

	uint32_t recs;                  /* records in one tag block */
	/* one tag block, read back from the media on a group change */
	uint8_t *tag;
	uint64_t tag_group;		/* the group whose records @tag holds */
	bool tag_valid;		/* @tag was read in and is not stale */
	bool tag_dirty;		/* @tag changed and has to go out */

	/*
	 * The write path encrypts and the read path stages here, one run of
	 * blocks at a time: the caller's buffer is const on the way in.
	 */
	uint8_t *scratch;
};

/* what the attach path holds, so two callers cannot build one device twice */
static DECLARE_MUTEX(bcr_attach_lock);

/* ---- records ----------------------------------------------------- */

/* the first disk block of group @g: block 0 is the superblock */
static inline uint64_t bcr_group0(struct blk_crypto *c, uint64_t g)
{
	return 1 + g * (c->recs + 1);
}

/* where data block @lba lives on the disk */
static inline uint64_t bcr_data_lba(struct blk_crypto *c, uint64_t lba)
{
	return bcr_group0(c, lba / c->recs) + lba % c->recs;
}

/* where the tag block of group @g lives */
static inline uint64_t bcr_tag_lba(struct blk_crypto *c, uint64_t g)
{
	return bcr_group0(c, g) + c->recs;
}

/* the record of data block @lba, inside the tag block of its group */
static inline uint8_t *bcr_rec(struct blk_crypto *c, uint64_t lba)
{
	return c->tag + (lba % c->recs) * BCR_REC_SIZE;
}

/*
 * How many blocks one request to the disk may carry: the run has to stop
 * at the group end, because the tag block sits between two groups, and at
 * BCR_IO_BLOCKS, which is what the scratch buffer holds.
 */
static inline size_t bcr_run(struct blk_crypto *c, uint64_t lba, size_t nblk)
{
	size_t run = c->recs - (lba % c->recs);

	if (run > nblk)
		run = nblk;
	if (run > BCR_IO_BLOCKS)
		run = BCR_IO_BLOCKS;

	return run;
}

/*
 * GCM takes a nonce that must never repeat under one key, and additional
 * data that is authenticated but not encrypted. Neither is stored: both
 * are rebuilt from the block address and from the record of that block.
 *
 *   IV  = le64(lba) || le64(write counter)
 *   AAD = le64(lba)
 *
 * The counter is the one the block's record carries and every write of the
 * block bumps it, so (lba, counter) never comes back for the life of the
 * volume and no keystream is ever reused. It also means a record put back
 * to an older value no longer opens the block it describes.
 *
 * The AAD repeats the block address. The block is then bound to its place
 * twice over, once through the nonce and once through what GCM hashes, so
 * a block copied to another offset, or a tag block moved to another group,
 * fails to verify even if the nonce construction above were wrong.
 */
static inline void bcr_iv(uint8_t iv[BCR_IV_SIZE], uint64_t lba, uint64_t ctr)
{
	store64h(lba, iv);
	store64h(ctr, iv + 8);
}

static int bcr_tag_writeback(struct blk_crypto *c)
{
	int ret = 0;

	if (!c->tag_valid || !c->tag_dirty)
		return 0;

	ret = blk_write(c->disk, bcr_tag_lba(c, c->tag_group), c->tag, 1);
	if (ret != 0) {
		/*
		 * The block was already written, so the counters in hand are
		 * the ones that read it back: keep them, a later write-back may
		 * still put them on the media.
		 */
		return ret;
	}

	c->tag_dirty = false;

	return 0;
}

static int bcr_tag_load(struct blk_crypto *c, uint64_t g)
{
	int ret = 0;

	if (c->tag_valid && (c->tag_group == g))
		return 0;

	ret = bcr_tag_writeback(c);
	if (ret != 0)
		return ret;

	c->tag_valid = false;

	ret = blk_read(c->disk, bcr_tag_lba(c, g), c->tag, 1);
	if (ret != 0)
		return ret;

	c->tag_group = g;
	c->tag_valid = true;

	return 0;
}

/* ---- the device -------------------------------------------------- */

static int bcr_read(struct block_device *bd, uint64_t lba, void *buf,
		size_t nblk)
{
	struct blk_crypto *c = bd->priv;
	uint8_t iv[BCR_IV_SIZE] = {0};
	uint8_t aad[BCR_AAD_SIZE] = {0};
	uint8_t *rec = NULL, *p = buf, *src = NULL;
	size_t run = 0, i = 0;
	int ret = 0;

	while (nblk != 0) {
		run = bcr_run(c, lba, nblk);

		ret = bcr_tag_load(c, lba / c->recs);
		if (ret != 0)
			return ret;

		/* the blocks of a run are next to each other on the media */
		ret = blk_read(c->disk, bcr_data_lba(c, lba), c->scratch,
				run);
		if (ret != 0)
			return ret;

		for (i = 0; i < run; i++, p += bd->blk_size) {
			rec = bcr_rec(c, lba + i);
			src = c->scratch + i * bd->blk_size;

			/*
			 * A record that was never written holds no counter
			 * and no tag, and the block under it holds nothing
			 * either: that is a blank device, and a block of a
			 * blank device reads as zeros. A record damaged in
			 * any other way still has to authenticate, so
			 * zeroing a tag block alone does not turn
			 * somebody's bytes into zeros.
			 */
			if ((load64h(rec) == 0) &&
				mbedcrypto_ct_is_zero(rec + 8, BCR_TAG_SIZE) &&
				mbedcrypto_ct_is_zero(src, bd->blk_size)) {
				memset(p, 0, bd->blk_size);
				continue;
			}

			bcr_iv(iv, lba + i, load64h(rec));
			store64h(lba + i, aad);

			/* a record that does not verify is a failure, not data */
			ret = mbedcrypto_aes_gcm_decrypt(&c->gcm, iv,
					sizeof(iv), aad, sizeof(aad), src,
					bd->blk_size, p, rec + 8,
					BCR_TAG_SIZE);
			if (ret != 0) {
				EMSG("%s: block %llu fails authentication\n",
					bd->name,
					(unsigned long long)(lba + i));
				return -EBADMSG;
			}
		}

		lba += run;
		nblk -= run;
	}

	return 0;
}

static int bcr_write(struct block_device *bd, uint64_t lba, const void *buf,
		size_t nblk)
{
	struct blk_crypto *c = bd->priv;
	uint8_t iv[BCR_IV_SIZE] = {0};
	uint8_t aad[BCR_AAD_SIZE] = {0};
	uint8_t tags[BCR_IO_BLOCKS][BCR_TAG_SIZE];
	uint8_t *rec = NULL, *dst = NULL;
	const uint8_t *p = buf;
	uint64_t ctr = 0;
	size_t run = 0, i = 0;
	int ret = 0, terr = 0;

	while (nblk != 0) {
		run = bcr_run(c, lba, nblk);

		ret = bcr_tag_load(c, lba / c->recs);
		if (ret != 0)
			goto out;

		/* the whole run is sealed before it is stored */
		for (i = 0; i < run; i++) {
			rec = bcr_rec(c, lba + i);
			ctr = load64h(rec) + 1;
			bcr_iv(iv, lba + i, ctr);
			store64h(lba + i, aad);

			dst = c->scratch + i * bd->blk_size;
			ret = mbedcrypto_aes_gcm_encrypt(&c->gcm, iv,
					sizeof(iv), aad, sizeof(aad),
					p + i * bd->blk_size, bd->blk_size,
					dst, tags[i], sizeof(tags[i]));
			if (ret != 0)
				goto out;
		}

		ret = blk_write(c->disk, bcr_data_lba(c, lba), c->scratch,
				run);
		if (ret != 0)
			goto out;

		/*
		 * Only now is the run on the media with these counters, so only
		 * now may the records say so. A tag that is lost here costs the
		 * blocks of the run, never the bytes of another one.
		 */
		for (i = 0; i < run; i++) {
			rec = bcr_rec(c, lba + i);
			ctr = load64h(rec) + 1;
			store64h(ctr, rec);
			memcpy(rec + 8, tags[i], sizeof(tags[i]));
			c->tag_dirty = true;
		}

		lba += run;
		nblk -= run;
		p += run * bd->blk_size;
	}

out:
	/*
	 * The records go down with the data, not at some later flush: a block
	 * whose tag never reached the media is a block that no longer opens.
	 * That holds for the runs of a failed call too -- their data already
	 * carries the new counters, so the records of every run that reached
	 * the media are written here, not only the ones of a clean call.
	 */
	terr = bcr_tag_writeback(c);
	if (ret == 0)
		ret = terr;

	return ret;
}

static int bcr_flush(struct block_device *bd)
{
	struct blk_crypto *c = bd->priv;
	int ret = 0;

	/* the data is on the media as it is written, the records follow it */
	ret = bcr_tag_writeback(c);
	if (ret != 0)
		return ret;

	return blk_flush(c->disk);
}

static const struct block_operations bcr_ops = {
	.read = bcr_read,
	.write = bcr_write,
	.flush = bcr_flush,
};

/* ---- the superblock ---------------------------------------------- */

static void bcr_encode(const struct bcr_sb *s, uint8_t *buf, uint32_t blk_size)
{
	memset(buf, 0, blk_size);

	memcpy(buf, BCR_MAGIC, BCR_MAGIC_SIZE);
	store32h(s->cipher, buf + BCR_SB_CIPHER);
	store32h(s->keybits, buf + BCR_SB_KEYBITS);
	store32h(s->blk_size, buf + BCR_SB_BLKSIZE);
	store32h(s->rec_size, buf + BCR_SB_RECSIZE);
	store64h(s->data_blocks, buf + BCR_SB_DATABLKS);
	store64h(s->groups, buf + BCR_SB_GROUPS);
	memcpy(buf + BCR_SB_SALT, s->salt, sizeof(s->salt));
}

static void bcr_decode(struct bcr_sb *s, const uint8_t *buf)
{
	s->cipher = load32h((void *)(buf + BCR_SB_CIPHER));
	s->keybits = load32h((void *)(buf + BCR_SB_KEYBITS));
	s->blk_size = load32h((void *)(buf + BCR_SB_BLKSIZE));
	s->rec_size = load32h((void *)(buf + BCR_SB_RECSIZE));
	s->data_blocks = load64h((void *)(buf + BCR_SB_DATABLKS));
	s->groups = load64h((void *)(buf + BCR_SB_GROUPS));
	memcpy(s->salt, buf + BCR_SB_SALT, sizeof(s->salt));
}

/*
 * One key, from the HUK, the salt of this volume and the header that
 * describes it. The header bytes travel in the HKDF info, so a field that
 * was changed after the volume was made moves the key and every block
 * stops authenticating, rather than a mac check having to notice it first.
 */
static int bcr_key(const struct bcr_sb *s, const char *name,
		const uint8_t *domain, uint8_t *key, size_t key_len)
{
	uint8_t info[sizeof(BCR_INFO_PREFIX) - 1 + BCR_NAME_MAX +
			BCR_SB_DOMAIN_SIZE];
	size_t plen = sizeof(BCR_INFO_PREFIX) - 1;
	size_t nlen = strlen(name);

	if (plen + nlen + BCR_SB_DOMAIN_SIZE > sizeof(info))
		return -EINVAL;

	memcpy(info, BCR_INFO_PREFIX, plen);
	memcpy(info + plen, name, nlen);
	memcpy(info + plen + nlen, domain, BCR_SB_DOMAIN_SIZE);

	return otp_huk_derive(info, plen + nlen + BCR_SB_DOMAIN_SIZE,
			s->salt, sizeof(s->salt), key, key_len);
}

static int bcr_load(struct blk_crypto *c, const uint8_t *buf)
{
	struct bcr_sb s;
	uint8_t key[BCR_KEY_MAX] = {0};
	size_t key_len = 0;
	int ret = 0;

	bcr_decode(&s, buf);

	if ((s.cipher != BCR_CIPHER_AES_GCM) || (s.rec_size != BCR_REC_SIZE)) {
		EMSG("%s: volume cipher %u record %u is not supported\n",
				c->disk->name, (unsigned int)s.cipher,
				(unsigned int)s.rec_size);
		return -ENOTSUP;
	}

	if (s.blk_size != c->disk->blk_size) {
		EMSG("%s: volume was made for %u byte blocks\n",
				c->disk->name, (unsigned int)s.blk_size);
		return -EINVAL;
	}

	if ((s.keybits != 128) && (s.keybits != 256)) {
		EMSG("%s: unsupported key size %u\n", c->disk->name,
				(unsigned int)s.keybits);
		return -EINVAL;
	}

	c->bd.nr_blocks = s.data_blocks;

	/*
	 * The records of every group have to live inside the device. Bounding
	 * the group count by division keeps a header that names an impossible
	 * one from multiplying its way past the check.
	 */
	if (!s.groups ||
			s.groups > (c->disk->nr_blocks - 1) / (c->recs + 1) ||
			s.data_blocks != s.groups * c->recs) {
		EMSG("%s: volume does not fit the device\n", c->disk->name);
		return -EINVAL;
	}

	key_len = s.keybits / 8;
	ret = bcr_key(&s, c->bd.name, buf + BCR_SB_DOMAIN, key, key_len);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_setkey(&c->gcm, key, s.keybits);
	mbedcrypto_zeroize(key, sizeof(key));
	if (ret != 0)
		return ret;

	IMSG("%s: %llu blocks, aes-%u-gcm\n", c->bd.name,
			(unsigned long long)c->bd.nr_blocks,
			(unsigned int)s.keybits);

	return 0;
}

static int bcr_format(struct blk_crypto *c, uint8_t *sb)
{
	struct bcr_sb s;
	int ret = 0;

	memset(&s, 0, sizeof(s));
	s.cipher = BCR_CIPHER_AES_GCM;
	s.keybits = BCR_KEY_BITS;
	s.blk_size = c->disk->blk_size;
	s.rec_size = BCR_REC_SIZE;
	s.groups = (c->disk->nr_blocks - 1) / (c->recs + 1);
	s.data_blocks = s.groups * c->recs;

	/* a disk that cannot hold one whole group has no room for a volume */
	if (!s.groups)
		return -ENOSPC;

	if (prng(s.salt, sizeof(s.salt)) != (ssize_t)sizeof(s.salt))
		return -EIO;

	bcr_encode(&s, sb, c->disk->blk_size);

	ret = blk_write(c->disk, 0, sb, 1);
	if (ret == 0)
		ret = blk_flush(c->disk);
	if (ret != 0)
		return ret;

	IMSG("%s: formatted, %llu blocks\n", c->bd.name,
			(unsigned long long)s.data_blocks);

	/* and let the mount path judge what was just written */
	return bcr_load(c, sb);
}

/* ---- the registry entry ------------------------------------------ */

static int bcr_create(struct block_device *disk)
{
	struct blk_crypto *c = NULL;
	int ret = 0;

	c = kzalloc(sizeof(*c));
	if (!c)
		return -ENOMEM;

	/*
	 * The encrypted device is named after its disk, with a 'c' in front:
	 * the bus makes up the name of a disk and this is the only place one is
	 * derived from another. Everything above asks the bus for a device and
	 * reads the name it was given.
	 */
	c->bd.name[0] = 'c';
	strlcpy(&c->bd.name[1], disk->name, sizeof(c->bd.name) - 1);

	c->disk = disk;
	c->bd.disk = disk;
	c->bd.blk_size = disk->blk_size;
	c->bd.ops = &bcr_ops;
	c->bd.priv = c;

	/* the records one block carries: the unit the layout counts in */
	c->recs = disk->blk_size / BCR_REC_SIZE;

	c->tag = kmalloc(disk->blk_size);
	c->scratch = kmalloc(disk->blk_size * BCR_IO_BLOCKS);
	if (!c->tag || !c->scratch) {
		ret = -ENOMEM;
		goto err;
	}

	/*
	 * The superblock block is read and made in the scratch buffer: it holds
	 * a whole run of blocks and nothing has been staged into it yet.
	 */
	ret = blk_read(disk, 0, c->scratch, 1);
	if (ret != 0)
		goto err;

	if (memcmp(c->scratch, BCR_MAGIC, BCR_MAGIC_SIZE) == 0)
		ret = bcr_load(c, c->scratch);
	else if (mbedcrypto_ct_is_zero(c->scratch, disk->blk_size))
		ret = bcr_format(c, c->scratch);
	else {
		/*
		 * The usual cause is a host made image: an encrypted build
		 * can only take a device that holds nothing at all, because
		 * the host has no key to write one.
		 */
		EMSG("%s: no encrypted volume, blank device required\n",
				disk->name);
		ret = -EINVAL;
	}

	if (ret != 0)
		goto err;

	/*
	 * Registering it completes the pair: bd.disk is what tells the bus this
	 * is the face of the disk, and blkdev_open() then refuses the disk
	 * itself, so the bytes below are reachable through here only.
	 */
	ret = blkdev_register(&c->bd);
	if (ret != 0)
		goto err;

	return 0;

err:
	kfree(c->scratch);
	kfree(c->tag);
	kfree(c);

	return ret;
}

int blk_crypto_attach(struct block_device *disk)
{
	int ret = 0;

	if (!disk)
		return -EINVAL;

	mutex_lock(&bcr_attach_lock);

	/* one encrypted device per disk: the bus calls this as it registers */
	ret = bcr_create(disk);
	if (ret != 0)
		EMSG("%s: no encrypted device, %d\n", disk->name, ret);

	mutex_unlock(&bcr_attach_lock);

	return ret;
}
