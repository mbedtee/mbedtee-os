// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * RPMB Secure File System
 */

#include <fs.h>
#include <init.h>
#include <trace.h>
#include <errno.h>
#include <fcntl.h>
#include <mutex.h>
#include <kmalloc.h>
#include <string.h>
#include <thread.h>
#include <prng.h>
#include <uaccess.h>
#include <bitops.h>
#include <defs.h>
#include <ktime.h>

#include <mbedtee_memcmp.h>
#include <mbedcrypto/hkdf.h>
#include <mbedcrypto/gcm.h>
#include <rpc/rpmb.h>
#include <rpc.h>
#include <otp_huk.h>

/* #define RPMB_FS_DEBUG_INTEGRITY */

/*
 * RPMB Response Results: the codes a request can come back with, as the RPMB
 * spec numbers them. A driver only acts on some of them, but all of them are
 * what the device can report.
 */
#define RPMB_RES_OK					0x0000
#define RPMB_RES_GENERAL_FAILURE	0x0001
#define RPMB_RES_AUTH_FAILURE		0x0002
#define RPMB_RES_COUNTER_FAILURE	0x0003
#define RPMB_RES_ADDR_FAILURE		0x0004
#define RPMB_RES_WRITE_FAILURE		0x0005
#define RPMB_RES_READ_FAILURE		0x0006
#define RPMB_RES_NO_KEY				0x0007

/* FS Constants */
#define RPMB_BLOCK_SIZE		256
#define RPMB_BLOCK_TAG		16
#define RPMB_BLOCK_NONCE	12
#define RPMB_BLOCK_PAYLOAD	(RPMB_BLOCK_SIZE - RPMB_BLOCK_TAG - \
				 RPMB_BLOCK_NONCE)

/*
 * The bytes of a frame that its MAC covers: the data, nonce, counter, address,
 * block count, result and request/response fields, which the spec puts in the
 * tail of the frame. 284 bytes, taken from the layout rather than typed in.
 */
#define RPMB_MAC_PROTECT_SIZE	(sizeof(struct rpmb_frame) - \
				 offsetof(struct rpmb_frame, data))

/* 256-byte FAT entry: name[168], encrypted fields and tag, then plaintext nonce. */
#define RPMB_MAX_FILENAME	168
#define RPMB_FAT_START		0

#ifndef CONFIG_RPMB_FS_MAX_FILES
#define CONFIG_RPMB_FS_MAX_FILES 128
#endif

#ifndef CONFIG_RPMB_FS_CACHE_ENTRIES
#define CONFIG_RPMB_FS_CACHE_ENTRIES 128
#endif

/*
 * RPMB Read/Write Batch Sizes:
 * - CONFIG_RPMB_FS_READ_BATCH: Max blocks per read (1-32)
 * - CONFIG_RPMB_FS_WRITE_BATCH: Max blocks per write (1-32)
 *
 * Batch MAC: a read batch carries its one valid MAC on the last frame, a
 * write batch a MAC over every frame of it.
 */
#if !defined(CONFIG_RPMB_FS_READ_BATCH)
#define CONFIG_RPMB_FS_READ_BATCH 32 /* Default: 8KB batches */
#endif

#if !defined(CONFIG_RPMB_FS_WRITE_BATCH)
#define CONFIG_RPMB_FS_WRITE_BATCH 32 /* Default: 8KB batches */
#endif

#define RPMB_FAT_ENTRIES		CONFIG_RPMB_FS_MAX_FILES
#define RPMB_READ_BATCH			CONFIG_RPMB_FS_READ_BATCH
#define RPMB_WRITE_BATCH		CONFIG_RPMB_FS_WRITE_BATCH
#define RPMB_FAT_CACHED			CONFIG_RPMB_FS_CACHE_ENTRIES

#define RPMB_MAX_BLOCKS			65536 /* 16MB Limit (eMMC 5.0/5.1) */

#define RPMB_ENT_EMPTY			0
#define RPMB_ENT_FILE			1
#define RPMB_ENT_DIR			2

#define RPMB_ROOT_IDX (-1)
#define IS_ROOT_IDX(idx) ((idx) == RPMB_ROOT_IDX)

/*
 * RPMB Key (Derived from HUK)
 */
static unsigned char rpmb_key[32];

/*
 * FAT Encryption Key and IV (Derived from HUK)
 */
static unsigned char rpmb_fat_key[16];
static unsigned char rpmb_fat_iv[16];

/* REE-reported batch limits, clamped in rpmb_fs_init_bitmap(). */
static uint32_t rpmb_read_batch_limit = RPMB_READ_BATCH;
static uint32_t rpmb_write_batch_limit = RPMB_WRITE_BATCH;

static int rpmb_rpc_call(struct rpmb_cmd *cmd, size_t size)
{
	int ret = -1;

	ret = rpc_call_sync(MBEDTEE_RPC_RPMB, cmd, size);
	if (ret != 0)
		return ret;

	return mbedtee_rpc_gp_to_errno(cmd->hdr.ret);
}

/* On-disk FAT Entry (256 bytes) */
struct rpmb_fat_entry {
	char filename[RPMB_MAX_FILENAME]; /* 168 bytes */
	uint8_t fek[16];     /* 16 bytes, File Encryption Key (AES-128) */
	uint8_t iv[16];      /* 16 bytes, Base IV for file */
	uint32_t unique_id;  /* 4 bytes, Generation ID */
	uint32_t start_addr; /* 4 bytes, Block index */
	uint32_t size;       /* 4 bytes, File size */
	uint32_t flags;      /* 4 bytes, 1 = Valid */
	uint32_t atime;      /* 4 bytes, Last access (seconds) */
	uint32_t mtime;      /* 4 bytes, Last modification (seconds) */
	uint32_t ctime;      /* 4 bytes, Last status change (seconds) */
	uint8_t tag[16];     /* 16 bytes, GCM tag for FAT entry */
	uint8_t nonce[RPMB_BLOCK_NONCE];
} __attribute__((packed));

/* In-memory FS State */
struct rpmb_fs {
	struct mutex mlock;
	/*
	 * FAT Cache: Significant performance improvement
	 * Cache size determined by RPMB_FAT_CACHED compile-time constant
	 */
	struct rpmb_fat_entry *fat_cache;

	uint32_t write_counter;
	uint32_t unique_id_gen;
	unsigned long *bitmap;

	/* how many blocks the RPMB partition holds */
	uint32_t total_blkcnt;
	bool counter_dirty;
	/* Idle (free) block count, reported by statfs */
	uint32_t idle_blkcnt;

	/* Timestamp of the root directory, which has no FAT entry */
	uint32_t root_time;

	struct list_head open_files;

	/* Cached FAT GCM context */
	struct mbedcrypto_aes_gcm_ctx fat_ctx;
};

/* File Handle */
struct rpmb_file {
	struct list_head node;
	int refc;

	int type;
	int fat_idx;
	int deleted;  /* Set when unlinked but still open (POSIX semantics) */

	/*
	 * Zero-copy pointer to fat_cache[fat_idx] when cache enabled.
	 * Falls back to entry_local when cache disabled or unavailable.
	 */
	struct rpmb_fat_entry *entry;
	struct rpmb_fat_entry entry_local;  /* the entry, when no cache slot */

	/* Cached File GCM context */
	struct mbedcrypto_aes_gcm_ctx gcm_ctx;
};

/*
 * On-disk data block structure
 */
struct rpmb_data_block {
	uint8_t payload[RPMB_BLOCK_PAYLOAD];
	uint8_t tag[RPMB_BLOCK_TAG];
	uint8_t nonce[RPMB_BLOCK_NONCE];
} __attribute__((packed));

_Static_assert(sizeof(struct rpmb_fat_entry) == RPMB_BLOCK_SIZE,
	"rpmb_fat_entry is 256 bytes");
_Static_assert(sizeof(struct rpmb_data_block) == RPMB_BLOCK_SIZE,
	"rpmb_data_block is 256 bytes");

/* Checkpoint helpers for write rollback */
struct rpmb_write_checkpoint {
	uint32_t start_addr;
	uint32_t size;
	uint32_t atime;
	uint32_t mtime;
	uint32_t ctime;
	off_t pos;
};

/*
 * What a write or a truncate took on the media, and what it replaces: the
 * blocks are the change's own until its FAT entry is committed, and the extent
 * they replaced is the file system's to reuse only after that.
 */
struct rpmb_write_extent {
	uint32_t alloc_start;	/* first block the change took */
	uint32_t alloc_count;	/* how many; 0 when it took none */
	uint32_t old_start;	/* the extent they replace, relocation only */
};

/*
 * FAT Entry Iterator - eliminates repeated two-phase (cache + RPMB) traversal
 *
 * Callback return values:
 *   > 0: Stop iteration and return this value (found/success)
 *   = 0: Continue to next entry
 *   < 0: Stop iteration and return this error code
 */
struct fat_iter_ctx {
	const char *name;                    /* name to match */
	size_t len;                          /* name length (for prefix match) */
	const char *newname;                 /* rename: what the prefix becomes */
	int skip_idx;                        /* index to skip (-1 = none) */
	struct rpmb_fat_entry *out;          /* output entry */
	uint32_t counter;                    /* generic counter */
	/* readdir: the buffer the entries go into, and the one that did not
	 * fit there -- the call after it starts at that entry */
	struct dirent **d;
	size_t *cnt;
	int stop_idx;
};

typedef int (*fat_entry_callback)(struct rpmb_fs *fs, int idx,
				  const struct rpmb_fat_entry *entry,
				  struct fat_iter_ctx *ctx);

static inline struct rpmb_fs *file2rpmb(struct file *f)
{
	return f->fs->priv;
}

static inline void rpmb_save_checkpoint(
	struct rpmb_write_checkpoint *cp,
	struct rpmb_fat_entry *entry, off_t file_pos)
{
	cp->start_addr = entry->start_addr;
	cp->size = entry->size;
	cp->atime = entry->atime;
	cp->mtime = entry->mtime;
	cp->ctime = entry->ctime;
	cp->pos = file_pos;
}

static inline void rpmb_restore_checkpoint(
	const struct rpmb_write_checkpoint *cp,
	struct rpmb_fat_entry *entry, off_t *file_pos)
{
	entry->start_addr = cp->start_addr;
	entry->size = cp->size;
	entry->atime = cp->atime;
	entry->mtime = cp->mtime;
	entry->ctime = cp->ctime;

	if (file_pos)
		*file_pos = cp->pos;
}

/*
 * Seconds for the on-disk timestamp fields. They hold 32 bits of epoch
 * seconds; unlike time_t this keeps the FAT entry the same size on 32-bit
 * and 64-bit builds.
 */
static uint32_t rpmb_now(void)
{
	return (uint32_t)fs_now();
}

/*
 * Refresh the timestamps the caller wants with the current time. Read
 * access leaves atime alone, so a read never costs an RPMB write.
 */
static void rpmb_update_time(struct rpmb_fat_entry *entry,
	bool atime, bool mtime, bool ctime)
{
	uint32_t now = rpmb_now();

	if (atime)
		entry->atime = now;
	if (mtime)
		entry->mtime = now;
	if (ctime)
		entry->ctime = now;
}

static inline uint32_t rpmb_blocks_for_size(uint32_t size)
{
	return fs_nrblocks(size, RPMB_BLOCK_PAYLOAD);
}

static void rpmb_mix_nonce(unsigned char iv[RPMB_BLOCK_NONCE],
	const unsigned char *base_iv,
	const unsigned char nonce[RPMB_BLOCK_NONCE])
{
	int i = 0;

	for (i = 0; i < RPMB_BLOCK_NONCE; i++)
		iv[i] = base_iv[i] ^ nonce[i];
}

static int rpmb_generate_keys(void)
{
	int ret = 0;

	/*
	 * Use a fixed salt to avoid NULL salt weakness in HKDF.
	 * Ideally this should be a device-specific random value
	 * persisted in OTP or similar.
	 */
	const unsigned char salt[] = "mbedtee-rpmb-salt";

	/* Derive RPMB Key */
	ret = otp_huk_derive("RPMB", 4, salt, sizeof(salt),
			rpmb_key, sizeof(rpmb_key));
	if (ret != 0) {
		EMSG("Failed to derive RPMB key (ret=%d)\n", ret);
		return -EPERM;
	}

	/* Derive FAT Key */
	ret = otp_huk_derive("Secure Storage", 14, salt, sizeof(salt),
			rpmb_fat_key, sizeof(rpmb_fat_key));
	if (ret != 0) {
		EMSG("Failed to derive FAT key (ret=%d)\n", ret);
		return -EPERM;
	}

	/* Derive FAT IV */
	ret = otp_huk_derive("FAT IV", 6, salt, sizeof(salt),
			rpmb_fat_iv, sizeof(rpmb_fat_iv));
	if (ret != 0) {
		EMSG("Failed to derive FAT IV (ret=%d)\n", ret);
		return -EPERM;
	}

	return 0;
}

/* AES-GCM encrypt FAT entry in-place */
static int rpmb_fat_encrypt(struct rpmb_fs *fs, uint32_t idx,
	struct rpmb_fat_entry *entry)
{
	unsigned char iv[RPMB_BLOCK_NONCE];
	unsigned char aad[4];
	size_t tag_offset = offsetof(struct rpmb_fat_entry, tag);
	int ret = 0;

	prng(entry->nonce, sizeof(entry->nonce));
	rpmb_mix_nonce(iv, rpmb_fat_iv, entry->nonce);
	store32h(idx, aad);

	ret = mbedcrypto_aes_gcm_encrypt(&fs->fat_ctx,
			iv, sizeof(iv), aad, sizeof(aad),
			(unsigned char *)entry, tag_offset,
			(unsigned char *)entry,
			entry->tag, RPMB_BLOCK_TAG);

	return (ret == 0) ? 0 : -EIO;
}

/* AES-GCM decrypt FAT entry with tag verification */
static int rpmb_fat_decrypt(struct rpmb_fs *fs, uint32_t idx,
	const struct rpmb_fat_entry *encrypted_entry,
	struct rpmb_fat_entry *decrypted_entry)
{
	unsigned char iv[RPMB_BLOCK_NONCE];
	unsigned char aad[4];
	size_t tag_offset = offsetof(struct rpmb_fat_entry, tag);
	int ret = 0;

	rpmb_mix_nonce(iv, rpmb_fat_iv, encrypted_entry->nonce);
	store32h(idx, aad);

	memset(decrypted_entry, 0, sizeof(*decrypted_entry));

	ret = mbedcrypto_aes_gcm_decrypt(&fs->fat_ctx,
			iv, sizeof(iv), aad, sizeof(aad),
			(const unsigned char *)encrypted_entry, tag_offset,
			(unsigned char *)decrypted_entry,
			encrypted_entry->tag, RPMB_BLOCK_TAG);
	if (ret != 0)
		return -EBADMSG;

	memcpy(decrypted_entry->nonce, encrypted_entry->nonce,
	       sizeof(decrypted_entry->nonce));
	return 0;
}

/*
 * AES-GCM Encryption for file data block
 */
static int rpmb_file_encrypt_block(struct rpmb_file *rf,
	uint32_t block_addr, const uint8_t *plaintext,
	size_t len, struct rpmb_data_block *out)
{
	unsigned char iv[RPMB_BLOCK_NONCE];
	unsigned char aad[8];
	int ret = 0;

	if (len > RPMB_BLOCK_PAYLOAD)
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	prng(out->nonce, sizeof(out->nonce));
	rpmb_mix_nonce(iv, rf->entry->iv, out->nonce);
	store32h(rf->entry->unique_id, aad);
	store32h(block_addr, aad + 4);

	ret = mbedcrypto_aes_gcm_encrypt(&rf->gcm_ctx,
			iv, sizeof(iv), aad, sizeof(aad),
			plaintext, len,
			out->payload,
			out->tag, RPMB_BLOCK_TAG);

	return (ret == 0) ? 0 : -EIO;
}

/*
 * AES-GCM Decryption for file data block
 */
static int rpmb_file_decrypt_block(struct rpmb_file *rf,
	uint32_t block_addr, const struct rpmb_data_block *in,
	uint8_t *plaintext, size_t len)
{
	unsigned char iv[RPMB_BLOCK_NONCE];
	unsigned char aad[8];
	int ret = 0;

	if (len > RPMB_BLOCK_PAYLOAD)
		return -EINVAL;

	rpmb_mix_nonce(iv, rf->entry->iv, in->nonce);
	store32h(rf->entry->unique_id, aad);
	store32h(block_addr, aad + 4);

	ret = mbedcrypto_aes_gcm_decrypt(&rf->gcm_ctx,
			iv, sizeof(iv), aad, sizeof(aad),
			in->payload, len,
			plaintext,
			in->tag, RPMB_BLOCK_TAG);
	if (ret != 0)
		DMSG("GCM auth failed: mbedcrypto ret=%d\n", ret);

	return (ret == 0) ? 0 : -EBADMSG;
}

/*
 * HMAC-SHA256 over the protected bytes of every frame in a batch.
 * The protected region is data(256) + nonce(16) + counter(4) + addr(2) +
 * block_count(2) + result(2) + req_resp(2).
 */
static int rpmb_hmac_frames(const unsigned char *key,
	const struct rpmb_frame *frames, size_t nframes,
	unsigned char mac[32])
{
	struct mbedcrypto_hmac_sha256_ctx ctx;
	size_t i = 0;
	int ret = 0;

	if (!key || !frames || (nframes == 0) || !mac)
		return -EINVAL;

	ret = mbedcrypto_hmac_sha256_init(&ctx, key, 32);
	if (ret != 0)
		return ret;

	for (i = 0; i < nframes; i++) {
		ret = mbedcrypto_hmac_sha256_update(&ctx,
				frames[i].data, RPMB_MAC_PROTECT_SIZE);
		if (ret != 0)
			goto out;
	}

	ret = mbedcrypto_hmac_sha256_final(&ctx, mac);

out:
	mbedcrypto_hmac_sha256_cleanup(&ctx);
	return ret;
}

static int rpmb_calc_mac(const unsigned char *key, struct rpmb_frame *frame)
{
	int ret = rpmb_hmac_frames(key, frame, 1, frame->key_mac);

	return ret ? -EACCES : 0;
}

/* Get RPMB device info from hardware */
static int rpmb_get_dev_info(struct rpmb_dev_info *info)
{
	union {
		struct rpmb_cmd cmd;
		uint8_t raw[sizeof(struct rpmb_cmd) + sizeof(struct rpmb_dev_info)];
	} u = {0};
	struct rpmb_cmd *cmd = &u.cmd;
	size_t size = sizeof(u);
	int ret = -1;

	if (!info)
		return -EINVAL;

	cmd->hdr.op = RPMB_GET_DEV_INFO;
	cmd->nframes = 0;

	ret = rpmb_rpc_call(cmd, size);
	if (ret != 0)
		return ret;

	memcpy(info, cmd->frames, sizeof(*info));
	DMSG("RPMB: blocks=%u, rel_wr_sec_c=%u\n",
		info->total_blocks, info->rel_wr_sec_c);

	return ret;
}

/* Query the write counter, keeping RPMB_RES_NO_KEY visible to the caller. */
static int rpmb_query_counter(uint32_t *counter, uint16_t *result)
{
	struct {
		union {
			struct rpmb_cmd cmd;
			uint8_t raw[sizeof(struct rpmb_cmd) + sizeof(struct rpmb_frame)];
		} u;
		unsigned char mac[32];
		unsigned char nonce[16];
	} *cctx;
	struct rpmb_cmd *cmd = NULL;
	struct rpmb_frame *frame = NULL;
	size_t size = sizeof(struct rpmb_cmd) + sizeof(struct rpmb_frame);
	int ret = -1;

	if (!counter || !result)
		return -EINVAL;

	cctx = kzalloc(sizeof(*cctx));
	if (!cctx)
		return -ENOMEM;

	cmd = &cctx->u.cmd;
	frame = cmd->frames;

	cmd->hdr.op = RPMB_EXEC;
	cmd->nframes = 1;

	frame->req_resp = cpu_to_be16(RPMB_REQ_WCOUNTER);
	prng(cctx->nonce, sizeof(cctx->nonce));
	memcpy(frame->nonce, cctx->nonce, sizeof(cctx->nonce));

	ret = rpmb_rpc_call(cmd, size);
	if (ret != 0)
		goto out;

	*result = be16_to_cpu(frame->result);
	if (*result != RPMB_RES_OK) {
		ret = 0;
		goto out;
	}

	/* Verify MAC */
	memcpy(cctx->mac, frame->key_mac, 32);
	ret = rpmb_calc_mac(rpmb_key, frame);
	if (ret != 0)
		goto out;

	if (mbedtee_memcmp(cctx->mac, frame->key_mac, 32) != 0) {
		EMSG("MAC verification failed\n");
		ret = -EBADMSG;
		goto out;
	}

	/* Verify Nonce to prevent replay attacks */
	if (mbedtee_memcmp(cctx->nonce, frame->nonce, 16) != 0) {
		ret = -EBADMSG;
		goto out;
	}

	*counter = be32_to_cpu(frame->write_counter);
	ret = 0;

out:
	kfree(cctx);
	return ret;
}

static int rpmb_get_counter(uint32_t *counter)
{
	uint16_t result = 0;
	int ret = 0;

	ret = rpmb_query_counter(counter, &result);
	if (ret != 0)
		return ret;

	return (result == RPMB_RES_OK) ? 0 : -EIO;
}

/* A failed write may have advanced the counter; re-read before next write. */
static int rpmb_sync_counter(struct rpmb_fs *fs)
{
	uint32_t counter = 0;
	int ret = 0;

	if (!fs->counter_dirty)
		return 0;

	ret = rpmb_get_counter(&counter);
	if (ret != 0)
		return ret;

	fs->write_counter = counter;
	fs->counter_dirty = false;
	return 0;
}

/*
 * Verify the MAC of a batch read: the RPMB spec puts the only valid one on the
 * last frame, and it covers every frame of the batch.
 */
static int rpmb_verify_batch_mac(const unsigned char *key,
	const struct rpmb_frame *frames, size_t nframes,
	const unsigned char *nonce)
{
	unsigned char mac[32];
	int ret = 0;

	ret = rpmb_hmac_frames(key, frames, nframes, mac);
	if (ret != 0)
		return ret;

	if (mbedtee_memcmp(mac, frames[nframes - 1].key_mac,
			sizeof(mac)) != 0) {
		EMSG("Batch MAC verification failed for %zu blocks\n", nframes);
		return -EBADMSG;
	}

	if (mbedtee_memcmp(nonce, frames[nframes - 1].nonce, 16) != 0) {
		EMSG("Nonce verification failed\n");
		return -EBADMSG;
	}

	return 0;
}

/*
 * Read RPMB frames into a secure buffer with batch processing and TOCTOU protection.
 *
 * SECURITY: This function copies frames from RPC shm to secure memory before
 * MAC verification to prevent TOCTOU attacks. REE cannot modify data during
 * or after MAC verification.
 *
 * OPTIMIZATION: Caller allocates rpmb_frame buffer, we copy directly to it,
 * eliminating the need to extract data field separately.
 *
 * @addr:   Starting block address
 */
static int rpmb_read_frames(unsigned int addr,
	struct rpmb_frame *frames, size_t count)
{
	int ret = -1;
	struct rpmb_cmd *cmd = NULL;
	unsigned char nonce[16] = {0};
	size_t batch = 0, processed = 0;
	size_t cmd_size = 0, i = 0;

	if (!frames || count == 0)
		return -EINVAL;

	/* Process in batches, capped by the validated device limit. */
	while (processed < count) {
		batch = min(count - processed, (size_t)rpmb_read_batch_limit);

		/* Allocate RPC shared memory for this batch */
		cmd_size = sizeof(struct rpmb_cmd) + batch * sizeof(struct rpmb_frame);
		cmd = rpc_shm_alloc(cmd_size);
		if (!cmd)
			return -ENOMEM;

		memset(cmd, 0, cmd_size);
		prng(nonce, sizeof(nonce));

		cmd->hdr.op = RPMB_EXEC;
		cmd->nframes = batch;

		/* Setup read request in first frame */
		cmd->frames[0].req_resp = cpu_to_be16(RPMB_REQ_READ);
		cmd->frames[0].addr = cpu_to_be16(addr + processed);
		cmd->frames[0].block_count = cpu_to_be16(batch);
		memcpy(cmd->frames[0].nonce, nonce, sizeof(nonce));

		/* Execute RPC call */
		ret = rpmb_rpc_call(cmd, cmd_size);

		if (ret != 0) {
			rpc_shm_free(cmd);
			return ret;
		}

		/* Copy frames before inspecting them: REE may change shm. */
		for (i = 0; i < batch; i++)
			memcpy(&frames[processed + i], &cmd->frames[i], sizeof(struct rpmb_frame));

		rpc_shm_free(cmd);
		cmd = NULL;

		/* Check result code in last frame after the private copy */
		if (be16_to_cpu(frames[processed + batch - 1].result) != RPMB_RES_OK)
			return -EIO;

		/* Verify batch MAC using frames in caller's secure buffer */
		ret = rpmb_verify_batch_mac(rpmb_key, &frames[processed], batch, nonce);
		if (ret != 0)
			return ret;

		processed += batch;
	}

	return 0;
}

/*
 * Calculate MAC for batch write following RPMB spec.
 * For N-block write, MAC is calculated over all frames' protected data,
 * and placed in the last frame's key_mac field.
 */
static int rpmb_calc_batch_write_mac(const unsigned char *key,
	struct rpmb_frame *frames, size_t nframes)
{
	unsigned char mac[32];
	int ret = 0;

	ret = rpmb_hmac_frames(key, frames, nframes, mac);
	if (ret != 0)
		return ret;

	memcpy(frames[nframes - 1].key_mac, mac, sizeof(mac));

	DMSG("RPMB batch MAC: nframes=%zu, mac=%02x%02x%02x%02x...%02x%02x%02x%02x\n",
	     nframes, mac[0], mac[1], mac[2], mac[3],
	     mac[28], mac[29], mac[30], mac[31]);

	return 0;
}

static int rpmb_write_data(unsigned int addr, const void *data,
	size_t count, struct rpmb_fs *fs)
{
	int ret = -1;
	int cret = 0;
	struct rpmb_cmd *cmd = NULL;
	struct rpmb_frame *resp = NULL;
	unsigned char mac[32] = {0};
	size_t i = 0, batch = 0;
	size_t processed = 0, cmd_size = 0;
	bool retry = false;

	resp = kmalloc(sizeof(*resp));
	if (!resp)
		return -ENOMEM;

	ret = rpmb_sync_counter(fs);
	if (ret != 0)
		goto out;

	while (processed < count) {
		/* Batch size capped by the validated device limit. */
		batch = count - processed;
		if (batch > rpmb_write_batch_limit)
			batch = rpmb_write_batch_limit;

		cmd_size = sizeof(struct rpmb_cmd) + batch * sizeof(struct rpmb_frame);
		cmd = rpc_shm_alloc(cmd_size);
		if (!cmd) {
			ret = -ENOMEM;
			goto out;
		}

retry_batch:
		memset(cmd, 0, cmd_size);
		cmd->hdr.op = RPMB_EXEC;
		cmd->nframes = batch;

		/* Fill all frames with data and metadata */
		for (i = 0; i < batch; i++) {
			cmd->frames[i].req_resp = cpu_to_be16(RPMB_REQ_WRITE);
			cmd->frames[i].addr = cpu_to_be16(addr + processed + i);
			cmd->frames[i].block_count = cpu_to_be16(batch);
			cmd->frames[i].write_counter =
				cpu_to_be32(fs->write_counter);
			memcpy(cmd->frames[i].data,
				(uint8_t *)data + (processed + i) * RPMB_BLOCK_SIZE,
				RPMB_BLOCK_SIZE);
		}

		/* Calculate batch MAC covering all frames */
		ret = rpmb_calc_batch_write_mac(rpmb_key, cmd->frames, batch);
		if (ret != 0)
			goto out;

		/* The device may have advanced its counter even on failure. */
		fs->counter_dirty = true;
		ret = rpmb_rpc_call(cmd, cmd_size);
		if (ret != 0)
			goto out;

		/* Inspect a private copy the REE cannot change after RPC. */
		memcpy(resp, &cmd->frames[0], sizeof(*resp));

		/* one frame answers a write, its result covers the batch */
		if (be16_to_cpu(resp->result) != RPMB_RES_OK) {
			EMSG("RPMB Write failed: result=0x%04x counter=%d\n",
				be16_to_cpu(resp->result),
				(int)be32_to_cpu(resp->write_counter));
			if (be16_to_cpu(resp->result) == RPMB_RES_COUNTER_FAILURE ||
			    be16_to_cpu(resp->result) == RPMB_RES_WRITE_FAILURE) {
				if (!retry) {
					WMSG("RPMB Write Counter Mismatch, resyncing...\n");
					cret = rpmb_sync_counter(fs);
					if (cret != 0) {
						ret = cret;
						goto out;
					}
					retry = true;
					goto retry_batch;
				}
			}
			ret = -EIO;
			goto out;
		}

		/* Verify Response MAC (single frame response) */
		memcpy(mac, resp->key_mac, 32);
		ret = rpmb_calc_mac(rpmb_key, resp);
		if (ret != 0)
			goto out;

		if (mbedtee_memcmp(mac, resp->key_mac, 32) != 0) {
			ret = -EBADMSG;
			goto out;
		}

		if (be32_to_cpu(resp->write_counter) != fs->write_counter + 1) {
			EMSG("Counter mismatch: expected %d+1, got %d\n",
				(int)fs->write_counter,
				(int)be32_to_cpu(resp->write_counter));
			ret = -EBADMSG;
			goto out;
		}

		fs->write_counter = be32_to_cpu(resp->write_counter);
		fs->counter_dirty = false;
		rpc_shm_free(cmd);
		cmd = NULL;
		processed += batch;
		retry = false;
	}

	ret = 0;

out:
	rpc_shm_free(cmd);
	kfree(resp);
	return ret;
}

/* Flush pending batch write and reset batch_count */
static inline int rpmb_flush_batch(uint32_t start_addr,
	struct rpmb_data_block *batch, uint32_t *batch_count,
	struct rpmb_fs *fs)
{
	int ret = 0;

	if (*batch_count == 0)
		return 0;

	ret = rpmb_write_data(start_addr, batch, *batch_count, fs);
	if (ret != 0) {
		EMSG("RPMB write failed, ret %d\n", ret);
		return ret;
	}

	*batch_count = 0;
	return 0;
}

/* Zero the tail of the last existing block (partial hole RMW). */
static int rpmb_fill_hole_in_block(struct rpmb_file *rf,
	uint32_t block_addr, size_t hole_start,
	size_t hole_end, struct rpmb_fs *fs)
{
	struct rpmb_frame *frame = NULL;
	uint8_t plaintext[RPMB_BLOCK_PAYLOAD];
	int ret = 0;

	if (hole_start >= hole_end || hole_end > RPMB_BLOCK_PAYLOAD)
		return 0;

	frame = kmalloc(sizeof(*frame));
	if (!frame)
		return -ENOMEM;

	ret = rpmb_read_frames(block_addr, frame, 1);
	if (ret != 0)
		goto out;

	ret = rpmb_file_decrypt_block(rf, block_addr,
			(struct rpmb_data_block *)frame->data,
			plaintext, RPMB_BLOCK_PAYLOAD);
	if (ret != 0)
		goto out;

	memset(plaintext + hole_start, 0, hole_end - hole_start);
	ret = rpmb_file_encrypt_block(rf, block_addr, plaintext,
			RPMB_BLOCK_PAYLOAD,
			(struct rpmb_data_block *)frame->data);
	if (ret != 0)
		goto out;

	ret = rpmb_write_data(block_addr, frame->data, 1, fs);

out:
	mbedcrypto_zeroize(plaintext, sizeof(plaintext));
	kfree(frame);
	return ret;
}

/*
 * Fill multiple consecutive hole blocks with zeros in batch
 * (POSIX sparse file support)
 */
static int rpmb_fill_holes_batch(struct rpmb_file *rf,
	uint32_t start_block, uint32_t count, struct rpmb_fs *fs)
{
	unsigned char zeros[RPMB_BLOCK_PAYLOAD];
	struct rpmb_data_block *batch = NULL;
	uint32_t max_batch = RPMB_WRITE_BATCH, batch_count = 0, i = 0;
	int ret = 0;

	if (count == 0)
		return 0;

	memset(zeros, 0, sizeof(zeros));

	if (count < max_batch)
		max_batch = count;

	batch = kmalloc(max_batch * sizeof(struct rpmb_data_block));
	if (!batch && max_batch > 1) {
		max_batch = 1;
		batch = kmalloc(sizeof(struct rpmb_data_block));
	}
	if (!batch)
		return -ENOMEM;

	for (i = 0; i < count; i++) {
		ret = rpmb_file_encrypt_block(rf, start_block + i, zeros,
						RPMB_BLOCK_PAYLOAD, &batch[batch_count]);
		if (ret != 0)
			goto out;

		batch_count++;

		/* Flush when batch full or last block */
		if (batch_count >= max_batch || i == count - 1) {
			ret = rpmb_flush_batch(start_block + i - batch_count + 1,
					       batch, &batch_count, fs);
			if (ret != 0)
				goto out;
		}
	}

out:
	kfree(batch);
	return ret;
}

/*
 * Fill hole range [old_size, new_size) with zeros
 * (partial tail + complete blocks)
 */
static int rpmb_fill_hole_range(struct rpmb_file *rf,
	uint32_t base_addr, uint32_t old_size, uint32_t new_size,
	struct rpmb_fs *fs)
{
	/*
	 * Fill the logical gap [old_size, new_size) with zeros.
	 *
	 * IMPORTANT:
	 * - There can be a hole that stays within the last existing block
	 *   (e.g. lseek beyond EOF then write in same block).
	 * - For security and to keep future extensions deterministic, we
	 *   zero the entire tail of the last existing block from old EOF to
	 *   end-of-block.
	 * - Any blocks beyond the old EOF block are newly allocated and can
	 *   be initialized by writing encrypted-zero blocks directly.
	 */
	uint32_t old_blocks = 0, eof_tail_off = 0;
	uint32_t first_new_block = 0, last_full_new_block = 0;
	uint32_t full_new_blocks = 0, last_partial_new_block = 0;
	bool has_partial_new_block = false;
	int ret = 0;

	DMSG("FILL_HOLE: base_addr=%d old_size=%d new_size=%d\n",
		(int)base_addr, (int)old_size, (int)new_size);

	if (new_size <= old_size)
		return 0;

	old_blocks = rpmb_blocks_for_size(old_size);
	eof_tail_off = old_size % RPMB_BLOCK_PAYLOAD;

	/* Step 1: Zero tail in the last existing block (covers same-block holes too). */
	if (old_blocks > 0 && eof_tail_off != 0) {
		uint32_t last_old_block = old_blocks - 1;

		ret = rpmb_fill_hole_in_block(rf, base_addr + last_old_block,
					      eof_tail_off, RPMB_BLOCK_PAYLOAD,
					      fs);
		if (ret != 0)
			return ret;
	}

	/* Step 2: Initialize new blocks beyond old EOF with encrypted zeros. */
	first_new_block = old_blocks;
	if (new_size % RPMB_BLOCK_PAYLOAD) {
		has_partial_new_block = true;
		last_partial_new_block = new_size / RPMB_BLOCK_PAYLOAD;
		/* Blocks [first_new_block, last_partial_new_block) are full new blocks. */
		last_full_new_block = last_partial_new_block;
	} else {
		has_partial_new_block = false;
		/* new_size ends on boundary, blocks [first_new_block, new_size/blk) are full. */
		last_full_new_block = new_size / RPMB_BLOCK_PAYLOAD;
	}

	if (last_full_new_block > first_new_block) {
		full_new_blocks = last_full_new_block - first_new_block;
		ret = rpmb_fill_holes_batch(rf, base_addr + first_new_block,
					    full_new_blocks, fs);
		if (ret != 0)
			return ret;
	}

	/* Step 3: If new_size ends inside a new block, initialize that block too. */
	if (has_partial_new_block && last_partial_new_block >= first_new_block) {
		ret = rpmb_fill_holes_batch(rf, base_addr + last_partial_new_block,
					    1, fs);
	}

	return ret;
}

/* Program RPMB authentication key */
#if defined(CONFIG_RPMB_FS_PROVISION_KEY)
static int rpmb_program_key(void)
{
	int ret = -1;
	size_t size = sizeof(struct rpmb_cmd) + sizeof(struct rpmb_frame);
	union {
		struct rpmb_cmd cmd;
		uint8_t raw[sizeof(struct rpmb_cmd) + sizeof(struct rpmb_frame)];
	} u;
	struct rpmb_cmd *cmd = &u.cmd;
	struct rpmb_frame *frame = cmd->frames;

	memset(&u, 0, sizeof(u));
	cmd->hdr.op = RPMB_EXEC;
	cmd->nframes = 1;

	frame->req_resp = cpu_to_be16(RPMB_REQ_KEY);
	memcpy(frame->key_mac, rpmb_key, sizeof(rpmb_key));

	ret = rpmb_rpc_call(cmd, size);

	if (ret != 0)
		goto out;

	if (be16_to_cpu(frame->result) != RPMB_RES_OK)
		ret = -EPERM;
	else
		ret = 0;

out:
	mbedcrypto_zeroize(&u, sizeof(u));
	return ret;
}

/* Factory-only: program the key when the device reports none installed. */
static int rpmb_provision_key(void)
{
	uint32_t counter = 0;
	uint16_t result = 0;
	int ret = 0;

	ret = rpmb_query_counter(&counter, &result);
	if (ret != 0)
		return ret;

	if (result == RPMB_RES_OK)
		return 0;

	if (result != RPMB_RES_NO_KEY)
		return -EIO;

	return rpmb_program_key();
}
#endif

/*
 * Caller holds fs->mlock.
 *
 * An open handle outside the FAT cache keeps its own copy of the entry. A
 * successful FAT write has to refresh that copy as well, or fstat() and a
 * later write keep working on the fields as they were at open time.
 */
static void rpmb_refresh_open_entry(struct rpmb_fs *fs, int idx,
	const struct rpmb_fat_entry *entry)
{
	struct rpmb_file *rf;

	list_for_each_entry(rf, &fs->open_files, node) {
		if ((rf->fat_idx == idx) && (rf->entry != entry))
			memcpy(rf->entry, entry, sizeof(*entry));
	}
}

static int rpmb_fs_write_fat_entry(struct rpmb_fs *fs,
	int idx, const struct rpmb_fat_entry *entry)
{
	struct rpmb_fat_entry block;
	int ret = 0;

	if (idx < 0 || idx >= RPMB_FAT_ENTRIES)
		return -EINVAL;

	/* Copy entry and encrypt */
	memcpy(&block, entry, sizeof(block));

	ret = rpmb_fat_encrypt(fs, idx, &block);
	if (ret != 0)
		goto out;

	ret = rpmb_write_data(RPMB_FAT_START + idx, &block, 1, fs);

	/* Write-through: the cache and every open handle. */
	if (ret == 0) {
		if (fs->fat_cache && idx < RPMB_FAT_CACHED &&
		    &fs->fat_cache[idx] != entry)
			memcpy(&fs->fat_cache[idx], entry, sizeof(*entry));
		rpmb_refresh_open_entry(fs, idx, entry);
	}

out:
	mbedcrypto_zeroize(&block, sizeof(block));
	return ret;
}

static uint32_t rpmb_batch_limit(uint32_t reported, uint32_t max)
{
	if (reported == 0)
		return 1;
	return min(reported, max);
}

static int rpmb_fs_init_bitmap(struct rpmb_fs *fs)
{
	int ret = 0;
	struct rpmb_dev_info dev_info = {0};

	if (fs->bitmap)
		return 0;

	/* Get device info including total blocks and reliable write sector count */
	ret = rpmb_get_dev_info(&dev_info);
	if (ret != 0) {
		WMSG("Failed to get RPMB device info - ret %d\n", ret);
		return ret;
	}

	if (dev_info.total_blocks < RPMB_FAT_ENTRIES) {
		EMSG("RPMB size too small (%d blocks), min %d required\n",
			(int)dev_info.total_blocks, RPMB_FAT_ENTRIES);
		return -ENOSPC;
	}

	/* Sanity check: limit to 16MB (RPMB_MAX_BLOCKS) to prevent memory DoS */
	if (dev_info.total_blocks > RPMB_MAX_BLOCKS) {
		WMSG("RPMB size too large (%d blocks), clamping to 16MB\n",
			(int)dev_info.total_blocks);
		dev_info.total_blocks = RPMB_MAX_BLOCKS;
	}

	fs->bitmap = bitmap_zalloc(dev_info.total_blocks);
	if (!fs->bitmap)
		return -ENOMEM;

	/* Reserve FAT blocks (0 ~ RPMB_FAT_ENTRIES - 1) */
	bitmap_set(fs->bitmap, RPMB_FAT_START, RPMB_FAT_ENTRIES);

	/* Save device capabilities to fs struct */
	fs->total_blkcnt = dev_info.total_blocks;

	/* REE-provided limits bound the RPC batch, never above Kconfig. */
	rpmb_write_batch_limit = rpmb_batch_limit(dev_info.max_wr_blkcnt,
			RPMB_WRITE_BATCH);
	rpmb_read_batch_limit = rpmb_batch_limit(dev_info.max_rd_blkcnt,
			RPMB_READ_BATCH);

	/* Initialize idle_blkcnt (total - FAT reserved blocks) */
	fs->idle_blkcnt = fs->total_blkcnt - RPMB_FAT_ENTRIES;

	return 0;
}

/* Allocate contiguous blocks from bitmap */
static int rpmb_fs_alloc_blocks(struct rpmb_fs *fs, uint32_t count,
	uint32_t start_hint, uint32_t *out_start)
{
	unsigned int start = 0;

	if (count == 0 || count > fs->total_blkcnt - RPMB_FAT_ENTRIES)
		return -ENOSPC;

	if (start_hint >= fs->total_blkcnt)
		start_hint = RPMB_FAT_ENTRIES;

	start = bitmap_next_zero_area(fs->bitmap, fs->total_blkcnt,
		start_hint, count);

	if (start >= fs->total_blkcnt)
		return -ENOSPC;

	bitmap_set(fs->bitmap, start, count);
	fs->idle_blkcnt -= count;
	*out_start = start;
	return 0;
}

static void rpmb_fs_free_blocks(struct rpmb_fs *fs,
	uint32_t start, uint32_t count)
{
	if (count == 0)
		return;
	if (start < RPMB_FAT_ENTRIES)
		return;
	if (start >= fs->total_blkcnt)
		return;
	if (start + count < start)
		return;
	if (start + count > fs->total_blkcnt)
		return;

	bitmap_clear(fs->bitmap, start, count);
	fs->idle_blkcnt += count;
}

/*
 * Relocate file blocks to a new location (common for write and truncate)
 */
static int rpmb_relocate_file_blocks(struct rpmb_file *rf,
	struct rpmb_fs *fs, uint32_t old_start, uint32_t new_start,
	uint32_t old_blocks, struct rpmb_data_block *batch_blocks,
	uint32_t max_batch_blocks)
{
	uint8_t decrypted[RPMB_BLOCK_PAYLOAD];
	int ret = 0;
	struct rpmb_frame *old_frames = NULL;
	struct rpmb_data_block *wrbatch = NULL;
	struct rpmb_data_block *heap_batch = NULL;
	struct rpmb_data_block *encrypted_block = NULL, *out_block = NULL;
	uint32_t read_batch_max = 0, write_batch_max = 0;
	uint32_t remaining = old_blocks, batch_count = 0;
	uint32_t i = 0, batch_start_addr = 0;
	bool use_inline = false;
	bool is_last = false;

	read_batch_max = min(old_blocks, (uint32_t)RPMB_READ_BATCH);
	old_frames = kmalloc(read_batch_max * sizeof(struct rpmb_frame));
	if (!old_frames && read_batch_max > 1) {
		read_batch_max = 1;
		old_frames = kmalloc(sizeof(struct rpmb_frame));
		use_inline = true;
	}
	if (!old_frames)
		return -ENOMEM;

	write_batch_max = min(old_blocks, (uint32_t)RPMB_WRITE_BATCH);
	if (batch_blocks && max_batch_blocks > 0) {
		wrbatch = batch_blocks;
		write_batch_max = min(write_batch_max, max_batch_blocks);
	} else {
		heap_batch = kmalloc(write_batch_max * sizeof(*heap_batch));
		wrbatch = heap_batch;
	}
	if (!wrbatch) {
		write_batch_max = 1;
		use_inline = true;
	}

	/* read + relocate all existing blocks */
	while (remaining) {
		uint32_t read_batch = min(remaining, read_batch_max);

		ret = rpmb_read_frames(old_start, old_frames, read_batch);
		if (ret != 0) {
			EMSG("RPMB Relocation: Batch read failed %d\n", ret);
			goto out;
		}

		for (i = 0; i < read_batch; i++) {
			is_last = (remaining == read_batch) && (i == read_batch - 1);

			encrypted_block = (struct rpmb_data_block *)old_frames[i].data;

			/* Decrypt from old address */
			ret = rpmb_file_decrypt_block(rf, old_start + i, encrypted_block,
					      decrypted, RPMB_BLOCK_PAYLOAD);
			if (ret != 0)
				goto out;

			if (use_inline) {
				out_block = (struct rpmb_data_block *)old_frames[i].data;
				ret = rpmb_file_encrypt_block(rf, new_start + i, decrypted,
					      RPMB_BLOCK_PAYLOAD, out_block);
				if (ret != 0)
					goto out;
				ret = rpmb_write_data(new_start + i, out_block, 1, fs);
				if (ret != 0)
					goto out;
			} else {
				/* Re-encrypt for new address */
				ret = rpmb_file_encrypt_block(rf, new_start + i, decrypted,
					      RPMB_BLOCK_PAYLOAD, &wrbatch[batch_count]);
				if (ret != 0)
					goto out;

				if (batch_count == 0)
					batch_start_addr = new_start + i;
				batch_count++;

				/* Flush batch if full or last block */
				if (batch_count >= write_batch_max || is_last) {
					ret = rpmb_flush_batch(batch_start_addr, wrbatch,
							       &batch_count, fs);
					if (ret != 0)
						goto out;
				}
			}
		}

		remaining -= read_batch;
		old_start += read_batch;
		new_start += read_batch;
	}

out:
	kfree(heap_batch);
	kfree(old_frames);
	mbedcrypto_zeroize(decrypted, sizeof(decrypted));
	return ret;
}

/*
 * Block allocation helper - handles new/extend/relocate scenarios
 *
 * @rf: File handle (for relocation)
 * @fs: Filesystem context
 * @new_blocks: Target block count
 * @force_relocate: Force CoW relocation (e.g., non-atomic overwrite)
 * @batch_blocks: Optional batch buffer for relocation (can be NULL)
 * @max_batch: How many blocks that buffer holds
 * @ext: [out] what was taken, and what it replaces
 *
 * Returns 0 on success, negative error on failure.
 * Caller must free @ext->old_start after the FAT commit, if it is not 0.
 */
static int rpmb_alloc_or_extend(struct rpmb_file *rf, struct rpmb_fs *fs,
	uint32_t new_blocks, bool force_relocate,
	struct rpmb_data_block *batch_buf, uint32_t max_batch,
	struct rpmb_write_extent *ext)
{
	struct rpmb_fat_entry *entry = rf->entry;
	uint32_t old_blocks = rpmb_blocks_for_size(entry->size);
	uint32_t start = 0, new_start = 0, got_start = 0;
	uint32_t needed = 0, next_start = 0;
	int ret = 0;

	memset(ext, 0, sizeof(*ext));

	if (new_blocks == 0)
		return 0;

	if (old_blocks == 0) {
		/* New file: allocate initial extent */
		ret = rpmb_fs_alloc_blocks(fs, new_blocks, 0, &start);
		if (ret != 0)
			return ret;
		entry->start_addr = start;
		ext->alloc_start = start;
		ext->alloc_count = new_blocks;
		return 0;
	}

	/* Try in-place contiguous extension (only if not forcing relocation) */
	if (!force_relocate && new_blocks > old_blocks) {
		needed = new_blocks - old_blocks;
		next_start = entry->start_addr + old_blocks;
		ret = rpmb_fs_alloc_blocks(fs, needed, next_start, &got_start);
		if (ret == 0 && got_start == next_start) {
			/* Extended in-place */
			ext->alloc_start = next_start;
			ext->alloc_count = needed;
			return 0;
		}
		/* Allocation succeeded but not contiguous - free and try relocate */
		if (ret == 0)
			rpmb_fs_free_blocks(fs, got_start, needed);
	}

	/* Relocate: alloc new extent, copy old data, update entry */
	if (force_relocate || new_blocks > old_blocks) {
		uint32_t orig_start = entry->start_addr;

		ret = rpmb_fs_alloc_blocks(fs, new_blocks, 0, &new_start);
		if (ret != 0)
			return ret;

		ret = rpmb_relocate_file_blocks(rf, fs, orig_start,
				new_start, old_blocks, batch_buf, max_batch);
		if (ret != 0) {
			rpmb_fs_free_blocks(fs, new_start, new_blocks);
			return ret;
		}

		entry->start_addr = new_start;
		ext->alloc_start = new_start;
		ext->alloc_count = new_blocks;
		ext->old_start = orig_start;  /* Caller frees after FAT commit */
	}

	return 0;
}

/*
 * Give up on a change that did not reach its FAT commit: the blocks it took go
 * back to the free pool, and the entry returns to the state the checkpoint
 * holds. Nothing calls this after a commit -- the blocks are the file's then,
 * and the media carries the new entry.
 */
static void rpmb_write_abort(struct rpmb_fs *fs,
	struct rpmb_fat_entry *entry, off_t *pos,
	const struct rpmb_write_checkpoint *cp,
	const struct rpmb_write_extent *ext)
{
	if (ext->alloc_count > 0)
		rpmb_fs_free_blocks(fs, ext->alloc_start, ext->alloc_count);

	rpmb_restore_checkpoint(cp, entry, pos);
}

static int rpmb_for_each_fat_entry(struct rpmb_fs *fs, int start_idx,
				   fat_entry_callback callback,
				   struct fat_iter_ctx *ctx)
{
	struct rpmb_fat_entry entry;
	struct rpmb_frame *frames = NULL;
	const struct rpmb_fat_entry *enc;
	int i, j, max_batch, ret = 0;
	int batch = 0;

	/* Phase 1: cached entries */
	if (fs->fat_cache && start_idx < RPMB_FAT_CACHED) {
		for (i = start_idx; i < RPMB_FAT_CACHED; i++) {
			ret = callback(fs, i, &fs->fat_cache[i], ctx);
			if (ret != 0)
				return ret;
		}
		start_idx = RPMB_FAT_CACHED;
	}

	if (start_idx >= RPMB_FAT_ENTRIES)
		return 0;

	/* Phase 2: uncached entries with batch read */
	max_batch = RPMB_READ_BATCH;
	frames = kmalloc(max_batch * sizeof(*frames));
	if (!frames && max_batch > 1) {
		max_batch = 1;
		frames = kmalloc(sizeof(*frames));
	}
	if (!frames)
		return -ENOMEM;

	for (i = start_idx; i < RPMB_FAT_ENTRIES; i += max_batch) {
		batch = min(max_batch, RPMB_FAT_ENTRIES - i);

		ret = rpmb_read_frames(RPMB_FAT_START + i, frames, batch);
		if (ret != 0)
			goto out;

		for (j = 0; j < batch; j++) {
			enc = (const struct rpmb_fat_entry *)frames[j].data;
			ret = rpmb_fat_decrypt(fs, i + j, enc, &entry);
			if (ret != 0)
				continue;  /* skip corrupted entries */

			ret = callback(fs, i + j, &entry, ctx);
			if (ret != 0)
				goto out;
		}
	}

	ret = 0;
out:
	mbedcrypto_zeroize(&entry, sizeof(entry));
	kfree(frames);
	return ret;
}

/* Is @entry a child path directly under the directory @parent? */
static bool rpmb_is_child(const struct rpmb_fat_entry *entry,
	const char *parent, size_t len)
{
	return (len < RPMB_MAX_FILENAME) &&
		(strncmp(entry->filename, parent, len) == 0) &&
		(entry->filename[len] == '/');
}

/* FAT iteration callbacks using unified fat_iter_ctx */
static int dir_empty_cb(struct rpmb_fs *fs, int idx,
			const struct rpmb_fat_entry *entry,
			struct fat_iter_ctx *ctx)
{
	if (idx == ctx->skip_idx || entry->flags == RPMB_ENT_EMPTY)
		return 0;
	if (rpmb_is_child(entry, ctx->name, ctx->len))
		return -ENOTEMPTY;
	return 0;
}

static int rpmb_fs_is_dir_empty(struct rpmb_fs *fs,
	const char *dirname, int skip_idx)
{
	struct fat_iter_ctx ctx = {
		.name = dirname, .len = strlen(dirname), .skip_idx = skip_idx
	};
	return rpmb_for_each_fat_entry(fs, 0, dir_empty_cb, &ctx);
}

/* Does the child path still fit once @old_len prefix becomes @newname? */
static bool rpmb_child_fits(const struct rpmb_fat_entry *entry,
	size_t old_len, const char *newname)
{
	return strlen(newname) + strlen(entry->filename + old_len) <
		RPMB_MAX_FILENAME;
}

/* Move the child entry @entry, which sits at @idx, under @newname and write
 * it: the new path is what the write puts on the media, so the caller's copy
 * only carries it once the write succeeded.
 */
static int rpmb_rename_child_entry(struct rpmb_fs *fs, int idx,
	struct rpmb_fat_entry *entry, size_t old_len, const char *newname)
{
	size_t head_len = strlen(newname);
	size_t tail_len = strlen(entry->filename + old_len) + 1;

	if (!rpmb_child_fits(entry, old_len, newname))
		return -ENAMETOOLONG;

	memmove(entry->filename + head_len, entry->filename + old_len,
		tail_len);
	memcpy(entry->filename, newname, head_len);
	rpmb_update_time(entry, false, false, true);

	return rpmb_fs_write_fat_entry(fs, idx, entry);
}

static int rename_child_len_cb(struct rpmb_fs *fs, int idx,
			const struct rpmb_fat_entry *entry,
			struct fat_iter_ctx *ctx)
{
	if (entry->flags == RPMB_ENT_EMPTY ||
	    !rpmb_is_child(entry, ctx->name, ctx->len))
		return 0;

	return rpmb_child_fits(entry, ctx->len, ctx->newname) ?
		0 : -ENAMETOOLONG;
}

/* Check every child path fits before the directory entry or a child changes */
static int rpmb_fs_check_dir_children(struct rpmb_fs *fs,
	const char *oldname, const char *newname)
{
	struct fat_iter_ctx ctx = {
		.name = oldname, .newname = newname, .len = strlen(oldname)
	};

	return rpmb_for_each_fat_entry(fs, 0, rename_child_len_cb, &ctx);
}

/* Rename every entry under @oldname, for the rename of the directory itself */
static int rename_child_cb(struct rpmb_fs *fs, int idx,
			const struct rpmb_fat_entry *entry,
			struct fat_iter_ctx *ctx)
{
	struct rpmb_fat_entry copy;

	if (entry->flags == RPMB_ENT_EMPTY ||
	    !rpmb_is_child(entry, ctx->name, ctx->len))
		return 0;

	copy = *entry;
	return rpmb_rename_child_entry(fs, idx, &copy, ctx->len, ctx->newname);
}

/*
 * Rename all files/subdirectories within a directory
 * Used when renaming a directory to update all child paths
 * Returns 0 on success, negative error code otherwise
 */
static int rpmb_fs_rename_dir_children(struct rpmb_fs *fs,
	const char *oldname, const char *newname)
{
	struct fat_iter_ctx ctx = {
		.name = oldname, .newname = newname, .len = strlen(oldname)
	};

	return rpmb_for_each_fat_entry(fs, 0, rename_child_cb, &ctx);
}

static void rpmb_rollback_dir_rename(struct rpmb_fs *fs, int old_idx,
	const struct rpmb_fat_entry *old_entry, const char *oldname,
	const char *newname)
{
	if (rpmb_fs_rename_dir_children(fs, newname, oldname) != 0)
		EMSG("RPMB rename: failed to roll back directory children\n");

	if (rpmb_fs_write_fat_entry(fs, old_idx, old_entry) != 0)
		EMSG("RPMB rename: failed to restore source entry\n");
}

static void rpmb_rename_restore_target(struct rpmb_fs *fs, int idx,
	const struct rpmb_fat_entry *entry, struct rpmb_file *target_rf)
{
	if (rpmb_fs_write_fat_entry(fs, idx, entry) != 0) {
		EMSG("RPMB rename: failed to restore target entry\n");
		return;
	}

	if (target_rf) {
		target_rf->deleted = 0;
		memcpy(target_rf->entry, entry, sizeof(*target_rf->entry));
	}
}

/*
 * A slot whose name was cleared but which was never marked empty is a deferred
 * delete that did not finish: the write that would have emptied it failed, or a
 * reset came before the last close. Nothing names it any more, so the slot goes
 * back -- best effort, a slot that cannot be written keeps its blocks. Freeing
 * them is not needed anyway: the scan has not counted them yet, and not
 * counting them is the same thing.
 */
static void rpmb_fs_reclaim_slot(struct rpmb_fs *fs, int idx,
	struct rpmb_fat_entry *entry)
{
	struct rpmb_fat_entry empty = {0};

	if ((entry->flags == RPMB_ENT_EMPTY) || (entry->filename[0] != 0))
		return;

	empty.flags = RPMB_ENT_EMPTY;

	if (rpmb_fs_write_fat_entry(fs, idx, &empty) == 0)
		memcpy(entry, &empty, sizeof(*entry));
}

static int rpmb_fs_scan(struct rpmb_fs *fs)
{
	struct rpmb_frame *frames = NULL;
	struct rpmb_fat_entry entry;
	int i, j, max_batch, ret = 0;
	uint32_t num_blocks = 0;
	const struct rpmb_fat_entry *enc = NULL;
	int idx = 0;
	unsigned long next_set = 0;

	ret = rpmb_fs_init_bitmap(fs);
	if (ret != 0)
		return ret;

	/* Allocate FAT cache (significant performance improvement) */
	if (!fs->fat_cache && RPMB_FAT_CACHED) {
		fs->fat_cache = kzalloc(RPMB_FAT_CACHED * sizeof(struct rpmb_fat_entry));
		if (!fs->fat_cache) {
			EMSG("Failed to allocate FAT cache (%zu bytes)\n",
			     RPMB_FAT_CACHED * sizeof(struct rpmb_fat_entry));
			return -ENOMEM;
		}
	}

	/* Allocate batch buffer for scanning FAT */
	frames = kmalloc(RPMB_READ_BATCH * sizeof(struct rpmb_frame));
	if (!frames) {
		ret = -ENOMEM;
		goto out;
	}

	/* Scan FAT in batches to build bitmap and cache */
	for (i = 0; i < RPMB_FAT_ENTRIES; i += RPMB_READ_BATCH) {
		max_batch = min(RPMB_FAT_ENTRIES - i, RPMB_READ_BATCH);

		ret = rpmb_read_frames(RPMB_FAT_START + i, frames, max_batch);
		if (ret != 0)
			goto out;

		for (j = 0; j < max_batch; j++) {
			enc = (const struct rpmb_fat_entry *)frames[j].data;
			idx = i + j;

			/* a block never written does not authenticate: it is an empty slot */
			ret = rpmb_fat_decrypt(fs, idx, enc, &entry);
			if (ret != 0)
				continue;

			rpmb_fs_reclaim_slot(fs, idx, &entry);

			/* Track highest unique_id */
			if (entry.unique_id > fs->unique_id_gen)
				fs->unique_id_gen = entry.unique_id;

			/* Mark file blocks in bitmap */
			if (entry.flags == RPMB_ENT_FILE) {
				num_blocks = rpmb_blocks_for_size(entry.size);
				if (num_blocks > 0) {
					if (entry.start_addr >= RPMB_FAT_ENTRIES &&
					    entry.start_addr < fs->total_blkcnt &&
					    num_blocks <= fs->total_blkcnt - entry.start_addr) {
						/* Check for overlap */
						next_set = bitmap_next_one(fs->bitmap,
							entry.start_addr + num_blocks, entry.start_addr);
						if (next_set < entry.start_addr + num_blocks) {
							EMSG("RPMB FS Corrupted: Overlapping blocks @ %s\n",
							     entry.filename);
						}
						bitmap_set(fs->bitmap, entry.start_addr, num_blocks);
						fs->idle_blkcnt -= num_blocks;
					} else {
						EMSG("RPMB FS Corrupted: File %s out of bounds\n",
						     entry.filename);
					}
				}
			}

			/* Copy to FAT cache */
			if (fs->fat_cache && idx < RPMB_FAT_CACHED)
				memcpy(&fs->fat_cache[idx], &entry, sizeof(entry));
		}
	}

	DMSG("RPMB init: total_blkcnt=%d, idle_blkcnt=%d\n",
	     (int)fs->total_blkcnt, (int)fs->idle_blkcnt);

	ret = 0;  /* Success */

out:
	mbedcrypto_zeroize(&entry, sizeof(entry));
	kfree(frames);

	if (ret == 0 && fs->fat_cache)
		IMSG("FAT cache initialized: %d entries (%zu bytes)\n",
			(int)RPMB_FAT_CACHED, RPMB_FAT_CACHED * sizeof(struct rpmb_fat_entry));

	return ret;
}

static int find_file_cb(struct rpmb_fs *fs, int idx,
			const struct rpmb_fat_entry *entry,
			struct fat_iter_ctx *ctx)
{
	if (entry->flags != RPMB_ENT_EMPTY &&
	    strncmp(entry->filename, ctx->name, RPMB_MAX_FILENAME) == 0) {
		if (ctx->out)
			memcpy(ctx->out, entry, sizeof(*ctx->out));
		return idx + 1;  /* Return idx+1 to distinguish from 0 */
	}
	return 0;
}

static int rpmb_fs_find_file(struct rpmb_fs *fs, const char *name,
			struct rpmb_fat_entry *out_entry)
{
	struct fat_iter_ctx ctx = { .name = name, .out = out_entry };
	int ret = rpmb_for_each_fat_entry(fs, 0, find_file_cb, &ctx);

	return ret > 0 ? ret - 1 : (ret < 0 ? ret : -ENOENT);
}

static int alloc_file_cb(struct rpmb_fs *fs, int idx,
			 const struct rpmb_fat_entry *entry,
			 struct fat_iter_ctx *ctx)
{
	return entry->flags == RPMB_ENT_EMPTY ? idx + 1 : 0;
}

static int rpmb_fs_alloc_file(struct rpmb_fs *fs)
{
	int ret = rpmb_for_each_fat_entry(fs, 0, alloc_file_cb, NULL);

	return ret > 0 ? ret - 1 : (ret < 0 ? ret : -ENOSPC);
}

/*
 * Check single FAT entry integrity (helper for rpmb_fs_integrity_check)
 */
static inline int rpmb_check_entry_integrity(
	struct rpmb_fs *fs, size_t idx,
	struct rpmb_fat_entry *entry, uint32_t *used_blocks)
{
#if defined(RPMB_FS_DEBUG_INTEGRITY)
	struct rpmb_frame *frames = NULL;
	struct rpmb_data_block *encrypted;
	uint8_t plaintext[RPMB_BLOCK_PAYLOAD];
	uint32_t blk = 0, num_blocks = 0;
	int ret = 0, error_count = 0;
	struct rpmb_file rf_temp = {0};
	struct rpmb_fat_entry entry_copy;

	if (entry->flags == RPMB_ENT_EMPTY)
		return 0;

	/* Basic validation */
	if (entry->flags != RPMB_ENT_FILE && entry->flags != RPMB_ENT_DIR) {
		EMSG("[%zu] Invalid flags: %d (name=%s)\n",
			idx, (int)entry->flags, entry->filename);
		return 1;
	}

	if (entry->flags == RPMB_ENT_DIR && \
		strlen(entry->filename) == 0) {
		EMSG("[%zu] Invalid dir name\n", idx);
		return 1;
	}

	/* Only files have blocks */
	if (entry->flags != RPMB_ENT_FILE)
		return 0;

	num_blocks = rpmb_blocks_for_size(entry->size);
	*used_blocks += num_blocks;

	if (num_blocks == 0)
		return 0;

	/* Check start_addr valid */
	if (entry->start_addr < RPMB_FAT_ENTRIES) {
		EMSG("[%zu] Invalid start_addr=%d (name=%s size=%d)\n",
		     idx, (int)entry->start_addr, entry->filename, (int)entry->size);
		return 1;
	}

	/* Check bitmap consistency */
	for (blk = 0; blk < num_blocks; blk++) {
		if (!bitmap_bit_isset(fs->bitmap, entry->start_addr + blk)) {
			EMSG("[%zu] Block %d not in bitmap (name=%s)\n",
			     idx, (int)(entry->start_addr + blk), entry->filename);
			error_count++;
			break;
		}
	}

	/* Read and verify GCM for all blocks */
	frames = kmalloc(num_blocks * sizeof(struct rpmb_frame));
	if (!frames) {
		EMSG("[%zu] Cannot alloc frames for integrity check\n", idx);
		return error_count > 0 ? error_count : 0;
	}

	ret = rpmb_read_frames(entry->start_addr, frames, num_blocks);
	if (ret != 0) {
		EMSG("[%zu] Read frames failed: %d (name=%s)\n",
			idx, ret, entry->filename);
		kfree(frames);
		return error_count + 1;
	}

	/* Try to decrypt each block (validates GCM auth) */
	for (blk = 0; blk < num_blocks; blk++) {
		encrypted = (struct rpmb_data_block *)frames[blk].data;

		/* Build minimal rpmb_file for decrypt */
		memset(&rf_temp, 0, sizeof(rf_temp));
		memcpy(&entry_copy, entry, sizeof(entry_copy));
		rf_temp.entry = &entry_copy;

		ret = mbedcrypto_aes_gcm_setkey(&rf_temp.gcm_ctx,
					 entry->fek, 128);
		if (ret != 0) {
			EMSG("[%zu] GCM setkey failed: %d (name=%s)\n",
				idx, ret, entry->filename);
			error_count++;
			mbedcrypto_aes_gcm_cleanup(&rf_temp.gcm_ctx);
			break;
		}

		ret = rpmb_file_decrypt_block(&rf_temp, entry->start_addr + blk,
					      encrypted, plaintext, RPMB_BLOCK_PAYLOAD);
		mbedcrypto_aes_gcm_cleanup(&rf_temp.gcm_ctx);

		if (ret != 0) {
			EMSG("[%zu] GCM auth FAILED at block %d (name=%s addr=%d)\n",
			     idx, (int)blk, entry->filename,
			     (int)(entry->start_addr + blk));
			EMSG("     fek=%02x%02x... iv=%02x%02x... uid=%08x\n",
			     entry->fek[0], entry->fek[1], entry->iv[0], entry->iv[1],
			     (unsigned int)entry->unique_id);
			error_count++;
			break;
		}
	}

	kfree(frames);
	mbedcrypto_zeroize(plaintext, sizeof(plaintext));
	return error_count;
#else
	return 0;
#endif
}

/*
 * RPMB Filesystem Integrity Check (Debug/Diagnostic)
 */
#if defined(RPMB_FS_DEBUG_INTEGRITY)
static int integrity_cb(struct rpmb_fs *fs, int idx,
			const struct rpmb_fat_entry *entry,
			struct fat_iter_ctx *ctx)
{
	/* counter = error_count, skip_idx reused as used_blocks accumulator */
	ctx->counter += rpmb_check_entry_integrity(fs, idx,
		(struct rpmb_fat_entry *)entry, (uint32_t *)&ctx->skip_idx);
	return 0;
}
#endif

static void rpmb_fs_integrity_check(struct rpmb_fs *fs, const char *caller)
{
#if defined(RPMB_FS_DEBUG_INTEGRITY)
	struct fat_iter_ctx ctx = {0};  /* counter=errors, skip_idx=used_blocks */

	IMSG("=== RPMB Integrity Check: %s ===\n", caller);
	rpmb_for_each_fat_entry(fs, 0, integrity_cb, &ctx);

	if (ctx.counter > 0)
		EMSG("=== Integrity Check FAILED: %d errors (used_blocks=%d) ===\n",
			(int)ctx.counter, ctx.skip_idx);
	else
		IMSG("=== Integrity Check PASSED (used_blocks=%d) ===\n", ctx.skip_idx);
#endif
}

/* Truncate file to size 0 and free old blocks */
static int rpmb_truncate_file(struct rpmb_fs *fs,
	int fat_idx, struct rpmb_fat_entry *entry)
{
	int ret = 0;
	uint32_t num_blocks = 0;
	struct rpmb_write_checkpoint cp;
	num_blocks = rpmb_blocks_for_size(entry->size);

	rpmb_save_checkpoint(&cp, entry, 0);

	/* O_TRUNC: discard old data without CoW */
	entry->size = 0;
	entry->start_addr = 0;
	rpmb_update_time(entry, false, true, true);

	/*
	 * The entry reaches the media and the cache in one call, so neither can
	 * be left naming blocks the other does not know about.
	 */
	ret = rpmb_fs_write_fat_entry(fs, fat_idx, entry);
	if (ret != 0) {
		/* FAT update failed - restore in-memory state */
		rpmb_restore_checkpoint(&cp, entry, NULL);
		return ret;
	}

	/* Success: free old blocks */
	rpmb_fs_free_blocks(fs, cp.start_addr, num_blocks);
	return 0;
}

/*
 * Helper: Normalize path name for RPMBFS lookup
 * - Strips leading '/'
 * - Strips trailing '/' (unless root)
 */
static int rpmb_normalize_path(const char *path, char *buf, size_t bufsize)
{
	size_t len = 0;

	if (*path == '/')
		path++;

	len = strlen(path);
	if (len > 0 && path[len - 1] == '/')
		len--;

	if (len >= bufsize)
		return -ENAMETOOLONG;

	memcpy(buf, path, len);
	buf[len] = '\0';
	return 0;
}

static int rpmb_lock_path(struct rpmb_fs *fs, const char *path, char *name,
	size_t size)
{
	int ret = rpmb_normalize_path(path, name, size);

	if (ret != 0)
		return ret;
	return mutex_lock_interruptible(&fs->mlock);
}

/*
 * Helper: Allocate/Initialize a rpmb_file structure
 * FAT: Uses cache pointer when available, falls back to entry_local otherwise.
 */
static void rpmb_entry_init(struct rpmb_fs *fs,
	struct rpmb_fat_entry *entry, const char *name, uint32_t flags)
{
	memset(entry, 0, sizeof(*entry));
	strlcpy(entry->filename, name, RPMB_MAX_FILENAME);
	entry->flags = flags;
	entry->unique_id = ++fs->unique_id_gen;
	rpmb_update_time(entry, true, true, true);
}

static struct rpmb_file *rpmb_file_init(struct rpmb_fs *fs,
	int fat_idx, struct rpmb_fat_entry *entry, int type)
{
	struct rpmb_file *rf = kzalloc(sizeof(*rf));

	if (!rf)
		return NULL;

	rf->refc = 1;
	rf->type = type;
	rf->fat_idx = fat_idx;

	/*
	 * Use zero-copy pointer to cache when available.
	 * Fall back to entry_local when cache disabled or file outside cache range.
	 */
	if (fs->fat_cache && fat_idx >= 0 && fat_idx < RPMB_FAT_CACHED) {
		/* Entry is in the cache, just point to it */
		rf->entry = &fs->fat_cache[fat_idx];
	} else {
		/* Fallback: copy to entry_local and point to it */
		if (entry)
			memcpy(&rf->entry_local, entry, sizeof(rf->entry_local));
		rf->entry = &rf->entry_local;
	}

	/* The root directory has no FAT entry: report the time it was mounted */
	if (IS_ROOT_IDX(fat_idx)) {
		rf->entry->atime = fs->root_time;
		rf->entry->mtime = fs->root_time;
		rf->entry->ctime = fs->root_time;
	}

	INIT_LIST_HEAD(&rf->node);
	return rf;
}

static struct rpmb_file *rpmb_find_open_name(struct rpmb_fs *fs,
	const char *name)
{
	struct rpmb_file *rf = NULL;

	list_for_each_entry(rf, &fs->open_files, node) {
		if (strncmp(rf->entry->filename, name, RPMB_MAX_FILENAME) == 0)
			return rf;
	}

	return NULL;
}

static struct rpmb_file *rpmb_find_open_index(struct rpmb_fs *fs, int fat_idx)
{
	struct rpmb_file *rf = NULL;

	list_for_each_entry(rf, &fs->open_files, node) {
		if (rf->fat_idx == fat_idx)
			return rf;
	}

	return NULL;
}

/*
 * Helper to process and format a RPMB FAT entry into dirent
 * Handles directory path filtering and calls fs_format_dirent
 *
 * Returns: Number of bytes written (>0) on success
 *          0 if entry should be skipped
 *          -ENOSPC if buffer is full
 */
static inline ssize_t rpmb_fill_dirent(
	const struct rpmb_fat_entry *entry,
	const char *dir_name, size_t dir_len,
	struct dirent **d_ptr, size_t *buflen,
	uint64_t off)
{
	const char *sub_name;
	uint8_t type = 0;

	if (entry->flags == RPMB_ENT_EMPTY ||
		entry->filename[0] == 0)
		return 0;

	/* Filter entries based on directory path */
	if (dir_len > 0) {
		if (!rpmb_is_child(entry, dir_name, dir_len))
			return 0;
		sub_name = entry->filename + dir_len + 1;
	} else {
		sub_name = entry->filename;
	}

	/* Skip entry if it equals the directory name */
	if (*sub_name == 0)
		return 0;

	/* Skip subdirectories */
	if (strchr(sub_name, '/'))
		return 0;

	type = (entry->flags == RPMB_ENT_DIR) ? DT_DIR : DT_REG;
	return fs_format_dirent(d_ptr, buflen, sub_name, type, off);
}

static int rpmb_opendir(struct rpmb_fs *fs, struct file *f, const char *name)
{
	struct rpmb_file *rf = NULL;
	struct rpmb_fat_entry entry;
	int idx = 0, ret = 0;

	if (fspath_isroot(name)) {
		ret = fs_opendir_prepare(f);
		if (ret != 0)
			return ret;
		/* Root has no FAT entry (fat_idx = RPMB_ROOT_IDX) */
		rf = rpmb_file_init(fs, RPMB_ROOT_IDX, NULL, DT_DIR);
		if (!rf)
			return -ENOMEM;
		f->priv = rf;
		return 0;
	}

	rf = rpmb_find_open_name(fs, name);
	if (rf) {
		if (rf->type != DT_DIR)
			return -ENOTDIR;
		ret = fs_opendir_prepare(f);
		if (ret != 0)
			return ret;
		rf->refc++;
		f->priv = rf;
		return 0;
	}

	idx = rpmb_fs_find_file(fs, name, &entry);
	if (idx < 0)
		return -ENOENT;

	if (entry.flags != RPMB_ENT_DIR)
		return -ENOTDIR;
	ret = fs_opendir_prepare(f);
	if (ret != 0)
		return ret;

	rf = rpmb_file_init(fs, idx, &entry, DT_DIR);
	if (!rf)
		return -ENOMEM;

	/* Track open objects (used for path reuse and deferred deletion semantics) */
	list_add(&rf->node, &fs->open_files);

	f->priv = rf;
	return 0;
}

static int rpmb_open_existing(struct rpmb_fs *fs, struct file *f,
	int fat_idx, struct rpmb_fat_entry *entry, bool is_dir)
{
	int ret = 0;

	if (is_dir)
		return -EISDIR;

	if ((f->flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL))
		return -EEXIST;

	if (f->flags & O_TRUNC) {
		ret = rpmb_truncate_file(fs, fat_idx, entry);
		if (ret != 0)
			return ret;
	}

	return 0;
}

static int rpmb_openfile(struct rpmb_fs *fs, struct file *f, const char *name)
{
	struct rpmb_file *rf = NULL;
	int ret = 0, idx = -1, allocated_idx = -1;
	struct rpmb_fat_entry entry;

	if (fspath_isroot(name))
		return -EISDIR;

	rf = rpmb_find_open_name(fs, name);
	if (rf) {
		ret = rpmb_open_existing(fs, f, rf->fat_idx, rf->entry,
			rf->type == DT_DIR);
		if (ret != 0)
			return ret;
		rf->refc++;
		f->priv = rf;
		return 0;
	}

	idx = rpmb_fs_find_file(fs, name, &entry);
	if (idx < 0) {
		if (!(f->flags & O_CREAT))
			return -ENOENT;

		idx = rpmb_fs_alloc_file(fs);
		if (idx < 0)
			return idx;

		allocated_idx = idx;
		rpmb_entry_init(fs, &entry, name, RPMB_ENT_FILE);
		/* Generate per-file FEK and IV */
		prng(entry.fek, sizeof(entry.fek));
		prng(entry.iv, sizeof(entry.iv));
	} else {
		ret = rpmb_open_existing(fs, f, idx, &entry,
			entry.flags == RPMB_ENT_DIR);
		if (ret != 0)
			return ret;
	}

	rf = rpmb_file_init(fs, idx, &entry, DT_REG);
	if (!rf)
		return -ENOMEM;

	/* Initialize GCM context with file's encryption key */
	ret = mbedcrypto_aes_gcm_setkey(&rf->gcm_ctx, entry.fek, 128);
	if (ret != 0) {
		mbedcrypto_aes_gcm_cleanup(&rf->gcm_ctx);
		kfree(rf);
		return ret;
	}
	if (allocated_idx >= 0) {
		ret = rpmb_fs_write_fat_entry(fs, allocated_idx, &entry);
		if (ret != 0) {
			mbedcrypto_aes_gcm_cleanup(&rf->gcm_ctx);
			kfree(rf);
			return ret;
		}
		rpmb_fs_integrity_check(fs, "rpmb_open(create)");
	}

	/* Track open objects (used for path reuse and deferred deletion semantics) */
	list_add(&rf->node, &fs->open_files);

	f->priv = rf;
	return 0;
}

static int rpmb_open(struct file *f, mode_t mode, void *arg)
{
	struct rpmb_fs *fs = file2rpmb(f);
	char name[RPMB_MAX_FILENAME];
	int ret = 0;

	/* Normalize path: strip leading and trailing slashes */
	ret = rpmb_lock_path(fs, f->path, name, sizeof(name));
	if (ret != 0)
		return ret;

	DMSG("opening %s flags %x\n", name, f->flags);

	if (fs_opendir_requested(f))
		ret = rpmb_opendir(fs, f, name);
	else {
		ret = rpmb_openfile(fs, f, name);
		if (ret == -EISDIR)
			ret = rpmb_opendir(fs, f, name);
	}

	mutex_unlock(&fs->mlock);
	return ret;
}

/*
 * Drop the last reference to @rf: a delete that was waiting for it is finished
 * here, then the handle goes. Caller holds fs->mlock.
 */
static int rpmb_put_handle(struct rpmb_fs *fs, struct rpmb_file *rf)
{
	int ret = 0;

	list_del(&rf->node);

	if (rf->type == DT_REG)
		mbedcrypto_aes_gcm_cleanup(&rf->gcm_ctx);

	/* POSIX deferred deletion: mark EMPTY (+ free blocks for files) */
	if (rf->deleted && (rf->fat_idx >= 0)) {
		/* the write empties the entry, so take the extent first */
		struct rpmb_fat_entry empty = {0};
		uint32_t start_addr = rf->entry->start_addr;
		uint32_t num_blocks = rpmb_blocks_for_size(rf->entry->size);

		empty.flags = RPMB_ENT_EMPTY;

		ret = rpmb_fs_write_fat_entry(fs, rf->fat_idx, &empty);
		if (ret == 0) {
			if (rf->type == DT_REG)
				rpmb_fs_free_blocks(fs, start_addr, num_blocks);
			rpmb_fs_integrity_check(fs,
				"rpmb_put_handle(deferred_delete)");
		}
	}

	/* Securely clear key material */
	mbedcrypto_zeroize(rf, sizeof(*rf));
	kfree(rf);

	return ret;
}

static int rpmb_close(struct file *f)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	int ret = 0;

	if (rf) {
		/*
		 * The VFS drops the file whatever this returns, so the lock
		 * cannot be given up here: a close that walked away would leave
		 * its @rf on the open list for good. A delete this close had to
		 * finish still reports what it could not write.
		 */
		mutex_lock(&fs->mlock);

		if (--rf->refc == 0)
			ret = rpmb_put_handle(fs, rf);

		mutex_unlock(&fs->mlock);
	}

	return ret;
}

static ssize_t rpmb_read_at(struct file *f, void *buf, size_t cnt, off_t *pos)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	struct rpmb_fat_entry *entry = NULL;
	struct rpmb_frame *frames = NULL;
	struct rpmb_data_block *encrypted_block = NULL;
	uint8_t plaintext[RPMB_BLOCK_PAYLOAD];
	uint32_t blk_idx = 0, start_blk = 0, end_blk = 0;
	size_t i = 0, read_sz = 0;
	size_t byte_off = 0, copy_sz = 0;
	size_t total_blocks = 0, max_batch = 0, cur_batch = 0;
	int ret = 0;

	if (cnt == 0)
		return 0;

	ret = mutex_lock_interruptible(&fs->mlock);
	if (ret != 0)
		return ret;

	entry = rf->entry;

	DMSG("READ: pos=%d rdbytes=%zu filesz=%d\n",
		(int)(*pos), cnt, (int)entry->size);

	if (entry->flags != RPMB_ENT_FILE) {
		mutex_unlock(&fs->mlock);
		return -EBADF;
	}

	if ((*pos) + cnt < (*pos)) {
		mutex_unlock(&fs->mlock);
		return -EINVAL;
	}

	if ((*pos) >= entry->size) {
		mutex_unlock(&fs->mlock);
		return 0;
	}

	if (cnt > entry->size - (*pos))
		cnt = entry->size - (*pos);

	/*
	 * Optimize: Batch read RPMB frames to reduce RPC calls
	 * Allocate rpmb_frame buffer (larger but eliminates extra copy)
	 */
	start_blk = (*pos) / RPMB_BLOCK_PAYLOAD;
	end_blk = ((*pos) + cnt - 1) / RPMB_BLOCK_PAYLOAD;
	total_blocks = end_blk - start_blk + 1;

	/* Allocate buffer for batched RPMB frames (includes encrypted data + MAC info) */
	max_batch = min(total_blocks, (size_t)RPMB_READ_BATCH);
	frames = kmalloc(max_batch * sizeof(struct rpmb_frame));
	if (!frames && max_batch > 1) {
		max_batch = 1;
		frames = kmalloc(sizeof(struct rpmb_frame));
	}
	if (!frames) {
		mutex_unlock(&fs->mlock);
		return -ENOMEM;
	}

	while (read_sz < cnt) {
		cur_batch = min((size_t)(end_blk - start_blk + 1), max_batch);

		/* Batch read all frames (handles TOCTOU internally, no extra copy) */
		ret = rpmb_read_frames(entry->start_addr + start_blk, frames, cur_batch);
		if (ret != 0) {
			EMSG("READ: batch read failed ret=%d\n", ret);
			goto out;
		}

		/* Decrypt and copy each block */
		for (i = 0; i < cur_batch && read_sz < cnt; i++) {
			blk_idx = start_blk + i;

			/* Calculate offset and copy size for this block */
			byte_off = ((*pos) + read_sz) % RPMB_BLOCK_PAYLOAD;
			copy_sz = RPMB_BLOCK_PAYLOAD - byte_off;
			if (copy_sz > cnt - read_sz)
				copy_sz = cnt - read_sz;

			/* Point to encrypted data in frame (frame.data contains rpmb_data_block) */
			encrypted_block = (struct rpmb_data_block *)frames[i].data;
			ret = rpmb_file_decrypt_block(rf, entry->start_addr + blk_idx,
						  encrypted_block, plaintext, RPMB_BLOCK_PAYLOAD);
			if (ret != 0) {
				EMSG("READ: decrypt failed ret=%d\n", ret);
				goto out;
			}

			/* Copy decrypted data to user buffer */
			if (copy_to_caller(buf + read_sz,
				plaintext + byte_off, copy_sz) != 0) {
				ret = -EFAULT;
				goto out;
			}
			read_sz += copy_sz;
		}

		start_blk += cur_batch;
	}

out:
	kfree(frames);
	mbedcrypto_zeroize(plaintext, sizeof(plaintext));

	/* what the call reports is what the cursor moved, error or not */
	if (read_sz > 0) {
		*pos += read_sz;
		ret = read_sz;
	}

	DMSG("READ: returned %d bytes, new pos=%d\n", (int)ret, (int)(*pos));
	mutex_unlock(&fs->mlock);
	return ret;
}

static ssize_t rpmb_write_at(struct file *f, const void *buf, size_t cnt,
	off_t *pos, bool append)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	struct rpmb_fat_entry *entry = NULL;
	struct rpmb_data_block *encrypted_block = NULL;
	uint32_t blk_idx = 0, batch_start_idx = 0;
	uint32_t new_size = 0, new_blocks = 0, old_blocks = 0;
	size_t byte_off = 0, copy_sz = 0;
	uint32_t max_batch_blocks = RPMB_WRITE_BATCH, batch_count = 0;
	size_t write_end = 0, written_sz = 0;
	bool committed = false, force_relocate = false;
	struct rpmb_write_extent ext = {0};
	int ret = 0;
	struct rpmb_write_checkpoint checkpoint = {0};
	struct rpmb_data_block *batch_blocks = NULL;
	struct rpmb_frame *frame = NULL;
	uint8_t decrypted[RPMB_BLOCK_PAYLOAD];

	if (cnt == 0)
		return 0;

	frame = kmalloc(sizeof(*frame));
	if (!frame)
		return -ENOMEM;

	ret = mutex_lock_interruptible(&fs->mlock);
	if (ret != 0) {
		kfree(frame);
		return ret;
	}

	entry = rf->entry;

	/*
	 * Every error path below restores this checkpoint, so it is taken
	 * before anything can fail: a write that is refused has to leave
	 * the entry as it was found, not as zeros.
	 */
	rpmb_save_checkpoint(&checkpoint, entry, (*pos));

	if (entry->flags != RPMB_ENT_FILE) {
		ret = -EBADF;
		goto out;
	}

	/* Handle O_APPEND: always write to end of file */
	if (append && (f->flags & O_APPEND))
		*pos = entry->size;

	if (*pos < 0 || cnt > UINT32_MAX ||
	    (uint64_t)*pos > UINT32_MAX - cnt) {
		ret = -EFBIG;
		goto out;
	}

	DMSG("WRITE: pos=%d wrbytes=%zu filesz=%d\n",
		(int)(*pos), cnt, (int)entry->size);

	write_end = (size_t)(*pos) + cnt;
	new_size = (write_end > entry->size) ? (uint32_t)write_end :
		entry->size;

	/* Calculate old_blocks (preserve during CoW) and new_blocks (final size) */
	old_blocks = rpmb_blocks_for_size(entry->size);
	new_blocks = rpmb_blocks_for_size(new_size);
	if (new_blocks > fs->total_blkcnt - RPMB_FAT_ENTRIES) {
		ret = -ENOSPC;
		goto out;
	}

	/* A write that overwrites bytes before the end of the file is CoW. */
	force_relocate = ((*pos) < entry->size);

	/* Allocate batch buffer early for potential reuse in CoW */
	batch_blocks = kmalloc(max_batch_blocks * sizeof(*batch_blocks));
	if (!batch_blocks && max_batch_blocks > 1) {
		max_batch_blocks = 1;
		batch_blocks = kmalloc(sizeof(*batch_blocks));
	}
	if (!batch_blocks) {
		ret = -ENOMEM;
		goto out;
	}

	/* Allocate, extend or relocate the blocks the new size needs */
	ret = rpmb_alloc_or_extend(rf, fs, new_blocks, force_relocate,
			batch_blocks, max_batch_blocks, &ext);
	if (ret != 0)
		goto out;

	/* Fill sparse file hole [checkpoint.size, (*pos)) with zeros */
	if ((*pos) > checkpoint.size) {
		ret = rpmb_fill_hole_range(rf, entry->start_addr,
				checkpoint.size, (*pos), fs);
		if (ret != 0)
			goto out;
	}

	/* RMW loop: batch buffer already allocated early (reused by CoW if needed) */
	while (written_sz < cnt) {
		blk_idx = ((*pos) + written_sz) / RPMB_BLOCK_PAYLOAD;
		byte_off = ((*pos) + written_sz) % RPMB_BLOCK_PAYLOAD;
		copy_sz = RPMB_BLOCK_PAYLOAD - byte_off;
		if (copy_sz > cnt - written_sz)
			copy_sz = cnt - written_sz;

		/* Read-Modify-Write for partial block */
		if (byte_off != 0 || copy_sz != RPMB_BLOCK_PAYLOAD) {
			/* Flush pending batch before RMW */
			ret = rpmb_flush_batch(entry->start_addr + batch_start_idx,
					       batch_blocks, &batch_count, fs);
			if (ret != 0)
				goto out;

			if (blk_idx < old_blocks) {
				/* Block exists: read for RMW */
				ret = rpmb_read_frames(entry->start_addr + blk_idx, frame, 1);
				if (ret != 0)
					goto out;
				encrypted_block = (struct rpmb_data_block *)frame->data;
				ret = rpmb_file_decrypt_block(rf, entry->start_addr + blk_idx,
							encrypted_block, decrypted, RPMB_BLOCK_PAYLOAD);
				if (ret != 0)
					goto out;
			} else {
				/* Block doesn't exist: zero-init */
				memset(decrypted, 0, RPMB_BLOCK_PAYLOAD);
			}
			if (copy_from_caller(decrypted + byte_off,
				(uint8_t *)buf + written_sz, copy_sz) != 0) {
				ret = -EFAULT;
				goto out;
			}
		} else {
			/* Full block: direct copy */
			if (copy_from_caller(decrypted,
				(uint8_t *)buf + written_sz,
				RPMB_BLOCK_PAYLOAD) != 0) {
				ret = -EFAULT;
				goto out;
			}
		}

		/* Encrypt block into batch buffer */
		ret = rpmb_file_encrypt_block(rf, entry->start_addr + blk_idx,
				decrypted, RPMB_BLOCK_PAYLOAD, &batch_blocks[batch_count]);
		if (ret != 0)
			goto out;

		if (batch_count == 0)
			batch_start_idx = blk_idx;
		batch_count++;

		/* Flush if buffer full or last block */
		if (batch_count >= max_batch_blocks || written_sz + copy_sz >= cnt) {
			ret = rpmb_flush_batch(entry->start_addr + batch_start_idx,
					  batch_blocks, &batch_count, fs);
			if (ret != 0)
				goto out;
		}

		written_sz += copy_sz;
	}

	/* Update file metadata */
	(*pos) += written_sz;
	if ((*pos) > entry->size)
		entry->size = (*pos);
	rpmb_update_time(entry, false, true, true);

	/* Single atomic FAT write */
	ret = rpmb_fs_write_fat_entry(fs, rf->fat_idx, entry);
	if (ret != 0) {
		/* FAT commit failed: the abort at the end rolls the write back */
		EMSG("RPMB Write: FAT commit failed %d\n", ret);
		ret = -EIO;
		goto out;
	}

	/* the commit landed, so the extent it replaced is free to reuse */
	committed = true;
	if (ext.old_start != 0 && ext.old_start != entry->start_addr)
		rpmb_fs_free_blocks(fs, ext.old_start, old_blocks);

	ret = written_sz;

out:
	kfree(batch_blocks);

	/* a write that stopped below its commit leaves nothing behind */
	if (ret < 0 && !committed)
		rpmb_write_abort(fs, entry, pos, &checkpoint, &ext);

	mbedcrypto_zeroize(decrypted, sizeof(decrypted));

	rpmb_fs_integrity_check(fs, "rpmb_write");
	mutex_unlock(&fs->mlock);
	kfree(frame);
	return ret;
}

static ssize_t rpmb_read(struct file *f, void *buf, size_t cnt)
{
	return rpmb_read_at(f, buf, cnt, &f->pos);
}

static ssize_t rpmb_pread(struct file *f, void *buf, size_t cnt, off_t off)
{
	off_t pos = off;

	return rpmb_read_at(f, buf, cnt, &pos);
}

static ssize_t rpmb_write(struct file *f, const void *buf, size_t cnt)
{
	return rpmb_write_at(f, buf, cnt, &f->pos, true);
}

static ssize_t rpmb_pwrite(struct file *f, const void *buf, size_t cnt,
	off_t off)
{
	off_t pos = off;

	return rpmb_write_at(f, buf, cnt, &pos, false);
}

static int rpmb_ftruncate(struct file *f, off_t length)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	struct rpmb_fat_entry *entry = NULL;
	uint32_t old_blocks = 0, new_blocks = 0, new_length = 0;
	struct rpmb_write_extent ext = {0};
	struct rpmb_write_checkpoint checkpoint = {0};
	int ret = 0;
	bool committed = false;

	if (length < 0)
		return -EINVAL;
	if ((uint64_t)length > UINT32_MAX)
		return -EFBIG;
	new_length = length;

	ret = mutex_lock_interruptible(&fs->mlock);
	if (ret != 0)
		return ret;

	entry = rf->entry;

	/*
	 * The rollback below restores this checkpoint, so it is taken before
	 * anything can fail: a truncate that is refused has to leave the entry
	 * as it was found, not as zeros.
	 */
	rpmb_save_checkpoint(&checkpoint, entry, 0);

	if (entry->flags != RPMB_ENT_FILE) {
		ret = -EBADF;
		goto out;
	}

	if (new_length == entry->size) {
		ret = 0;
		goto out;
	}

	/* Calculate blocks using payload size */
	old_blocks = rpmb_blocks_for_size(entry->size);
	new_blocks = rpmb_blocks_for_size(new_length);
	if (new_blocks > fs->total_blkcnt - RPMB_FAT_ENTRIES) {
		ret = -EFBIG;
		goto out;
	}

	if (new_blocks > old_blocks) {
		/* Expansion: use unified helper for alloc/extend/relocate */
		ret = rpmb_alloc_or_extend(rf, fs, new_blocks,
			false, NULL, 0, &ext);
		if (ret != 0)
			goto out;
	}

	if (new_length > entry->size) {
		/* Zero-fill logical gap [old_size, new_length) for POSIX semantics */
		ret = rpmb_fill_hole_range(rf, entry->start_addr,
				checkpoint.size, new_length, fs);
		if (ret != 0)
			goto out;
	}
	/* Shrink case: defer free until after FAT update */

	entry->size = new_length;
	rpmb_update_time(entry, false, true, true);
	ret = rpmb_fs_write_fat_entry(fs, rf->fat_idx, entry);
	if (ret != 0)
		goto out;

	committed = true;

	/* Commit success: free old blocks if relocated and/or tail blocks if shrunk */
	if (ext.old_start != 0 && ext.old_start != entry->start_addr)
		rpmb_fs_free_blocks(fs, ext.old_start, old_blocks);
	if (new_blocks < old_blocks)
		rpmb_fs_free_blocks(fs, entry->start_addr + new_blocks,
				    old_blocks - new_blocks);

out:
	/* a truncate that stopped below its commit leaves nothing behind */
	if (ret < 0 && !committed)
		rpmb_write_abort(fs, entry, NULL, &checkpoint, &ext);
	rpmb_fs_integrity_check(fs, "rpmb_ftruncate");
	mutex_unlock(&fs->mlock);
	return ret;
}

static off_t rpmb_lseek(struct file *f, off_t offset, int whence)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	struct rpmb_fat_entry *entry;
	off_t ret = -1;

	if (mutex_lock_interruptible(&fs->mlock) != 0)
		return -EINTR;

	entry = rf->entry;

	if (entry->flags == RPMB_ENT_EMPTY &&
		!IS_ROOT_IDX(rf->fat_idx)) {
		ret = -EBADF;
		goto out;
	}

	/* Directories: only SEEK_SET allowed (for seekdir/rewinddir) */
	if (rf->type == DT_DIR) {
		if (whence != SEEK_SET) {
			ret = -EINVAL;
			goto out;
		}
		/* Allow setting position for readdir traversal */
		ret = offset;
		goto check_pos;
	}

	switch (whence) {
	case SEEK_SET:
		ret = offset;
		break;
	case SEEK_CUR:
		ret = f->pos + offset;
		break;
	case SEEK_END:
		ret = entry->size + offset;
		break;
	default:
		ret = -EINVAL;
		goto out;
	}

check_pos:
	/* Allow seeking beyond EOF for files; validate directory position */
	if (ret < 0) {
		ret = -EINVAL;
		goto out;
	}

	/* For directories, validate position is within FAT entry range */
	if (rf->type == DT_DIR && ret > RPMB_FAT_ENTRIES) {
		ret = -EINVAL;
		goto out;
	}

	f->pos = ret;

out:
	mutex_unlock(&fs->mlock);
	return ret;
}

static int rpmb_fstat(struct file *f, struct stat *st)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	struct rpmb_fat_entry *entry = NULL;

	if (mutex_lock_interruptible(&fs->mlock) != 0)
		return -EINTR;

	entry = rf->entry;

	memset(st, 0, sizeof(*st));
	st->st_blksize = RPMB_BLOCK_PAYLOAD;

	if (rf->type != DT_DIR) {
		st->st_mode = S_IFREG;
		st->st_size = entry->size;
		st->st_blocks = rpmb_blocks_for_size(entry->size);
	} else {
		st->st_mode = S_IFDIR;
		st->st_blocks = 1;
		st->st_size = 0;
	}

	st->st_atime = entry->atime;
	st->st_mtime = entry->mtime;
	st->st_ctime = entry->ctime;

	mutex_unlock(&fs->mlock);
	return 0;
}

static int rpmb_rename(struct file_system *pfs,
	const char *oldpath, const char *newpath)
{
	struct rpmb_fs *fs = pfs->priv;
	int old_idx = -1, new_idx = -1, ret = 0;
	uint32_t target_start_addr = 0;
	uint32_t target_blocks = 0;
	bool target_isdir = false;
	bool target_has_open_refs = false;
	struct rpmb_file *target_rf = NULL;
	bool old_path_isdir = false;
	bool new_path_isdir = false;
	size_t old_len = 0;
	struct {
		char oldname[RPMB_MAX_FILENAME];
		char newname[RPMB_MAX_FILENAME];
		struct rpmb_fat_entry old_entry;
		struct rpmb_fat_entry old_entry_orig;
		struct rpmb_fat_entry new_entry;
		struct rpmb_fat_entry target_entry_orig;
	} *ctx;

	if (!oldpath || !newpath)
		return -EINVAL;

	old_path_isdir = fspath_isdir(oldpath);
	new_path_isdir = fspath_isdir(newpath);

	ctx = kmalloc(sizeof(*ctx));
	if (!ctx)
		return -ENOMEM;

	ret = rpmb_normalize_path(oldpath, ctx->oldname, sizeof(ctx->oldname));
	if (ret != 0)
		goto free_ctx;

	ret = rpmb_normalize_path(newpath, ctx->newname, sizeof(ctx->newname));
	if (ret != 0)
		goto free_ctx;

	ret = mutex_lock_interruptible(&fs->mlock);
	if (ret != 0)
		goto free_ctx;

	if (fspath_isroot(ctx->oldname) || fspath_isroot(ctx->newname)) {
		ret = -EINVAL;
		goto out;
	}

	DMSG("rename %s -> %s\n", ctx->oldname, ctx->newname);

	old_idx = rpmb_fs_find_file(fs, ctx->oldname, &ctx->old_entry);
	if (old_idx < 0) {
		ret = -ENOENT;
		goto out;
	}
	ctx->old_entry_orig = ctx->old_entry;

	/* POSIX: a path ending with '/' has to name a directory */
	if (old_path_isdir && (ctx->old_entry.flags != RPMB_ENT_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}
	if (new_path_isdir && (ctx->old_entry.flags != RPMB_ENT_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}

	/* A directory cannot be renamed below itself. */
	old_len = strlen(ctx->oldname);
	if ((ctx->old_entry.flags == RPMB_ENT_DIR) &&
	    (strncmp(ctx->newname, ctx->oldname, old_len) == 0) &&
	    (ctx->newname[old_len] == '/')) {
		ret = -EINVAL;
		goto out;
	}

	if (ctx->old_entry.flags == RPMB_ENT_DIR) {
		ret = rpmb_fs_check_dir_children(fs, ctx->oldname,
			ctx->newname);
		if (ret != 0)
			goto out;
	}

	/* Now check if target exists */
	new_idx = rpmb_fs_find_file(fs, ctx->newname, &ctx->new_entry);
	if (new_idx >= 0) {
		if (new_idx == old_idx) {
			ret = 0;
			goto out;
		}

		target_start_addr = ctx->new_entry.start_addr;
		target_blocks = rpmb_blocks_for_size(ctx->new_entry.size);
		target_isdir = ctx->new_entry.flags == RPMB_ENT_DIR;

		ctx->target_entry_orig = ctx->new_entry;

		/* POSIX: Cannot rename file over directory or vice versa */
		if (ctx->old_entry.flags != ctx->new_entry.flags) {
			ret = target_isdir ? -EISDIR : -ENOTDIR;
			goto out;
		}

		/* POSIX: If both are directories, target must be empty */
		if (target_isdir) {
			ret = rpmb_fs_is_dir_empty(fs, ctx->newname, new_idx);
			if (ret != 0)
				goto out;  /* Not empty or error */
		}

		/*
		 * If target is open, defer deletion: unlink it (clear name) but keep flags.
		 * Actual deletion (mark EMPTY + free blocks) must happen on last close.
		 */
		target_rf = rpmb_find_open_index(fs, new_idx);
		target_has_open_refs = target_rf != NULL;

		/* Step 1: Delete target path entry */
		ctx->new_entry.filename[0] = 0;
		if (!target_has_open_refs)
			ctx->new_entry.flags = RPMB_ENT_EMPTY;
		ret = rpmb_fs_write_fat_entry(fs, new_idx, &ctx->new_entry);
		if (ret != 0)
			goto out;

		if (target_has_open_refs && target_rf)
			target_rf->deleted = 1;

		/* Step 2: Rename source entry */
		strlcpy(ctx->old_entry.filename, ctx->newname, RPMB_MAX_FILENAME);
		rpmb_update_time(&ctx->old_entry, false, false, true);
		ret = rpmb_fs_write_fat_entry(fs, old_idx, &ctx->old_entry);
		if (ret != 0) {
			EMSG("RPMB rename: source rename failed after target deleted\n");
			rpmb_rename_restore_target(fs, new_idx,
				&ctx->target_entry_orig, target_rf);
			goto out;
		}

		/*
		 * Free blocks of the overwritten file.
		 * If target was open, freeing is deferred until close.
		 */
		if (!target_has_open_refs && !target_isdir)
			rpmb_fs_free_blocks(fs, target_start_addr, target_blocks);

		/* Step 3: If source is a directory, rename all children */
		if (ctx->old_entry.flags == RPMB_ENT_DIR) {
			ret = rpmb_fs_rename_dir_children(fs, ctx->oldname,
				ctx->newname);
			if (ret != 0) {
				EMSG("RPMB rename: failed to rename directory children\n");
				rpmb_rollback_dir_rename(fs, old_idx,
					&ctx->old_entry_orig, ctx->oldname,
					ctx->newname);
				rpmb_rename_restore_target(fs, new_idx,
					&ctx->target_entry_orig, target_rf);
				goto out;
			}
		}
		goto out;
	}

	/* Simple rename (target does not exist) */
	strlcpy(ctx->old_entry.filename, ctx->newname, RPMB_MAX_FILENAME);
	rpmb_update_time(&ctx->old_entry, false, false, true);
	ret = rpmb_fs_write_fat_entry(fs, old_idx, &ctx->old_entry);

	/* If source is a directory, rename all children (regardless of cache location) */
	if (ret == 0 && ctx->old_entry.flags == RPMB_ENT_DIR) {
		ret = rpmb_fs_rename_dir_children(fs, ctx->oldname, ctx->newname);
		if (ret != 0) {
			EMSG("RPMB rename: failed to rename directory children\n");
			rpmb_rollback_dir_rename(fs, old_idx,
				&ctx->old_entry_orig, ctx->oldname,
				ctx->newname);
			goto out;
		}
	}

out:
	rpmb_fs_integrity_check(fs, "rpmb_rename");
	mutex_unlock(&fs->mlock);
free_ctx:
	kfree(ctx);
	return ret;
}

static int rpmb_unlink(struct file_system *pfs, const char *path)
{
	struct rpmb_fs *fs = pfs->priv;
	struct rpmb_fat_entry entry;
	char name[RPMB_MAX_FILENAME];
	int idx = -1, ret = 0;
	uint32_t start_addr = 0;
	uint32_t num_blocks = 0;
	struct rpmb_file *rf = NULL;
	int has_open_refs = 0;

	ret = rpmb_lock_path(fs, path, name, sizeof(name));
	if (ret != 0)
		return ret;

	if (fspath_isroot(name)) {
		ret = -EISDIR;
		goto out;
	}

	DMSG("unlinking %s\n", name);

	idx = rpmb_fs_find_file(fs, name, &entry);
	if (idx < 0) {
		ret = -ENOENT;
		goto out;
	}

	DMSG("found idx=%d %s\n", idx, entry.filename);

	if (entry.flags == RPMB_ENT_DIR) {
		ret = -EISDIR;
		goto out;
	}

	if (fspath_isdir(path)) {
		ret = -ENOTDIR;
		goto out;
	}

	/*
	 * POSIX semantics: Check if file is currently open.
	 * If open, mark as deleted but defer actual deletion until close.
	 * Prevent new opens by clearing the pathname in FAT.
	 */
	rf = rpmb_find_open_index(fs, idx);
	if (rf && rf->type == DT_REG)
		has_open_refs = 1;

	entry.filename[0] = 0;

	if (has_open_refs) {
		/* Open fds exist: clear filename, keep flags=FILE */
		ret = rpmb_fs_write_fat_entry(fs, idx, &entry);
		if (ret == 0 && rf)
			rf->deleted = 1;
	} else {
		/*
		 * No open references:
		 * - Mark entry as EMPTY (FAT slot becomes reusable)
		 * - Free blocks immediately
		 */
		entry.flags = RPMB_ENT_EMPTY;
		start_addr = entry.start_addr;
		num_blocks = rpmb_blocks_for_size(entry.size);
		ret = rpmb_fs_write_fat_entry(fs, idx, &entry);
		if (ret == 0)
			rpmb_fs_free_blocks(fs, start_addr, num_blocks);
	}

out:
	rpmb_fs_integrity_check(fs, "rpmb_unlink");
	mutex_unlock(&fs->mlock);
	return ret;
}

static int rpmb_mkdir(struct file_system *pfs, const char *path, mode_t mode)
{
	struct rpmb_fs *fs = pfs->priv;
	struct rpmb_fat_entry entry;
	char name[RPMB_MAX_FILENAME];
	int idx = -1, ret = 0;

	ret = rpmb_lock_path(fs, path, name, sizeof(name));
	if (ret != 0)
		return ret;

	if (fspath_isroot(name)) {
		ret = -EINVAL;
		goto out;
	}

	idx = rpmb_fs_find_file(fs, name, NULL);
	if (idx >= 0) {
		ret = -EEXIST;
		goto out;
	}

	idx = rpmb_fs_alloc_file(fs);
	if (idx < 0) {
		ret = idx;
		goto out;
	}

	rpmb_entry_init(fs, &entry, name, RPMB_ENT_DIR);

	ret = rpmb_fs_write_fat_entry(fs, idx, &entry);

out:
	rpmb_fs_integrity_check(fs, "rpmb_mkdir");
	mutex_unlock(&fs->mlock);
	return ret;
}

static int rpmb_rmdir(struct file_system *pfs, const char *path)
{
	struct rpmb_fs *fs = pfs->priv;
	struct rpmb_fat_entry entry;
	char name[RPMB_MAX_FILENAME];
	int idx = -1, ret = 0;
	int has_open_refs = 0;
	struct rpmb_file *open_rf = NULL;

	ret = rpmb_lock_path(fs, path, name, sizeof(name));
	if (ret != 0)
		return ret;

	/* Root directory cannot be removed */
	if (fspath_isroot(name)) {
		ret = -EBUSY;
		goto out;
	}

	DMSG("rmdir %s\n", name);

	idx = rpmb_fs_find_file(fs, name, &entry);
	if (idx < 0) {
		ret = -ENOENT;
		goto out;
	}

	if (entry.flags != RPMB_ENT_DIR) {
		ret = -ENOTDIR;
		goto out;
	}

	/* Check if directory is empty */
	ret = rpmb_fs_is_dir_empty(fs, name, idx);
	if (ret != 0)
		goto out;

	/*
	 * POSIX allows rmdir on open directories.
	 * If directory is open, it remains accessible until close.
	 * New lookups must fail immediately.
	 */
	open_rf = rpmb_find_open_index(fs, idx);
	if (open_rf && open_rf->type == DT_DIR)
		has_open_refs = 1;

	entry.filename[0] = 0;
	if (has_open_refs) {
		/* Defer deletion until last close: keep flags=DIR but remove pathname */
		ret = rpmb_fs_write_fat_entry(fs, idx, &entry);
		if (ret == 0 && open_rf)
			open_rf->deleted = 1;
	} else {
		entry.flags = RPMB_ENT_EMPTY;
		ret = rpmb_fs_write_fat_entry(fs, idx, &entry);
	}

out:
	rpmb_fs_integrity_check(fs, "rpmb_rmdir");
	mutex_unlock(&fs->mlock);
	return ret;
}

/* readdir: format the entry if it belongs to the directory, stop when full */
static int rpmb_readdir_cb(struct rpmb_fs *fs, int idx,
	const struct rpmb_fat_entry *entry, struct fat_iter_ctx *ctx)
{
	int err = rpmb_fill_dirent(entry, ctx->name, ctx->len,
			ctx->d, ctx->cnt, idx + 1);

	if (err < 0) {
		/* the buffer is full: the next call starts at this entry */
		ctx->stop_idx = idx;
		return err;
	}

	ctx->counter += err;
	/* where a call that stops before the end has to resume */
	ctx->stop_idx = idx + 1;

	return 0;
}

/*
 * Fill @d with the entries the directory still holds, from where the last call
 * stopped, in at most @cnt bytes: the bytes filled, 0 at the end.
 */
static ssize_t rpmb_readdir(struct file *f, struct dirent *d, size_t cnt)
{
	struct rpmb_fs *fs = file2rpmb(f);
	struct rpmb_file *rf = f->priv;
	char dir_name[RPMB_MAX_FILENAME];
	struct fat_iter_ctx ctx = {0};
	int err = 0;

	if (rf->type != DT_DIR)
		return -ENOTDIR;

	if (mutex_lock_interruptible(&fs->mlock) != 0)
		return -EINTR;

	if (IS_ROOT_IDX(rf->fat_idx)) {
		dir_name[0] = '\0';
	} else {
		strlcpy(dir_name, rf->entry->filename, sizeof(dir_name));
		if (dir_name[0] == '\0') {
			mutex_unlock(&fs->mlock);
			return 0;
		}
	}

	ctx.name = dir_name;
	ctx.len = strlen(dir_name);
	ctx.d = &d;
	ctx.cnt = &cnt;
	ctx.stop_idx = f->pos;

	err = rpmb_for_each_fat_entry(fs, f->pos, rpmb_readdir_cb, &ctx);

	/* a call that stopped early leaves the next entry to start from */
	if (err == 0)
		f->pos = RPMB_FAT_ENTRIES;
	else
		f->pos = ctx.stop_idx;

	mutex_unlock(&fs->mlock);

	/* nothing filled: the failure, or 0 at the end */
	return (ctx.counter != 0) ? ctx.counter : err;
}

static int rpmb_statfs(struct file_system *pfs, struct statfs *st)
{
	struct rpmb_fs *fs = pfs->priv;

	st->f_bsize = RPMB_BLOCK_SIZE;
	st->f_blocks = fs->total_blkcnt;
	st->f_bfree = fs->idle_blkcnt;

	return 0;
}

static const struct file_operations rpmb_fops = {
	.open = rpmb_open,
	.close = rpmb_close,
	.read = rpmb_read,
	.write = rpmb_write,
	.pread = rpmb_pread,
	.pwrite = rpmb_pwrite,
	.unlink = rpmb_unlink,
	.readdir = rpmb_readdir,
	.mkdir = rpmb_mkdir,
	.rmdir = rpmb_rmdir,
	.lseek = rpmb_lseek,
	.ftruncate = rpmb_ftruncate,
	.fstat = rpmb_fstat,
	.rename = rpmb_rename,
};

int rpmb_mount(struct file_system *pfs)
{
	int ret = 0;
	struct rpmb_fs *fs = NULL;

	fs = kzalloc(sizeof(struct rpmb_fs));
	if (!fs)
		return -ENOMEM;

	mutex_init(&fs->mlock);
	INIT_LIST_HEAD(&fs->open_files);

	/* Initialize FAT GCM context */
	if (mbedcrypto_aes_gcm_setkey(&fs->fat_ctx,
			       rpmb_fat_key, 128) != 0) {
		EMSG("Failed to set FAT GCM key\n");
		ret = -EINVAL;
		goto out;
	}

	pfs->fops = &rpmb_fops;
	pfs->priv = fs;
	pfs->statfs = rpmb_statfs;

#if defined(CONFIG_RPMB_FS_PROVISION_KEY)
	ret = rpmb_provision_key();
	if (ret != 0) {
		EMSG("RPMB key provisioning failed: %d\n", ret);
		goto out;
	}
#endif

	/*
	 * The partition is never pre-formatted: a block that was never written
	 * does not authenticate, so rpmb_fs_scan() leaves it an empty slot. An
	 * entry only takes a slot when the create path writes it, which is what
	 * keeps the mount cheap.
	 */
	ret = rpmb_get_counter(&fs->write_counter);
	if (ret != 0) {
		EMSG("Failed to get RPMB write counter: %d\n", ret);
		goto out;
	}

	ret = rpmb_fs_scan(fs);
	if (ret != 0) {
		EMSG("Failed to scan RPMB filesystem: %d\n", ret);
		goto out;
	}

	fs->root_time = rpmb_now();
	return 0;

out:
	pfs->priv = NULL;
	mbedcrypto_zeroize(fs->fat_cache,
			RPMB_FAT_CACHED * sizeof(struct rpmb_fat_entry));
	kfree(fs->fat_cache);
	bitmap_free(fs->bitmap);
	mbedcrypto_aes_gcm_cleanup(&fs->fat_ctx);
	mutex_destroy(&fs->mlock);
	kfree(fs);
	return ret;
}

int rpmb_umount(struct file_system *pfs)
{
	struct rpmb_fs *fs = pfs->priv;
	struct rpmb_file *rf = NULL, *next = NULL;

	/* nothing may reach the state below once it is gone */
	pfs->fops = NULL;
	pfs->priv = NULL;

	/*
	 * A close that was interrupted leaves its handle on the list, and the
	 * mount goes away with it: finish what it was holding, so a pending
	 * delete does not sit on the media until the next mount reclaims it.
	 */
	mutex_lock(&fs->mlock);
	list_for_each_entry_safe(rf, next, &fs->open_files, node)
		rpmb_put_handle(fs, rf);
	mutex_unlock(&fs->mlock);

	mutex_destroy(&fs->mlock);

	mbedcrypto_aes_gcm_cleanup(&fs->fat_ctx);

	mbedcrypto_zeroize(fs->fat_cache,
			RPMB_FAT_CACHED * sizeof(struct rpmb_fat_entry));
	kfree(fs->fat_cache);
	bitmap_free(fs->bitmap);
	kfree(fs);
	return 0;
}

static struct file_system rpmb_fs = {
	.name = "rpmb",
	.flags = FS_PROC_PREFIX,
	.mnt = {.path = "/rpmb"},
	.mount = rpmb_mount,
	.umount = rpmb_umount,
};

static void rpmb_probe_work(struct work *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, w);
	struct rpmb_dev_info dev_info = {0};

	if (rpc_test_callee() && (rpmb_get_dev_info(&dev_info) == 0)) {
		IMSG("RPMB FS: %u blocks, rel_wr=%u frames\n",
			dev_info.total_blocks, dev_info.rel_wr_sec_c);

		if (rpmb_generate_keys() == 0)
			fs_mount(&rpmb_fs);

		kfree(dw);
	} else {
		schedule_delayed_work(dw, 200000);
	}
}

static void __init rpmb_init(void)
{
	struct delayed_work *dw = NULL;

	BUILD_ERROR_ON(RPMB_FAT_CACHED > RPMB_FAT_ENTRIES);
	BUILD_ERROR_ON(sizeof(struct rpmb_fat_entry) != RPMB_BLOCK_SIZE);
	BUILD_ERROR_ON(sizeof(struct rpmb_data_block) != RPMB_BLOCK_SIZE);
	/* everything before the tag, timestamps included, is authenticated */
	BUILD_ERROR_ON(offsetof(struct rpmb_fat_entry, tag) !=
		       RPMB_BLOCK_SIZE - RPMB_BLOCK_TAG - RPMB_BLOCK_NONCE);

#if defined(CONFIG_ARM)
	if (!is_security_extn_ena())
		return;
#endif

	dw = kmalloc(sizeof(*dw));
	if (!dw)
		return;

	INIT_DELAYED_WORK(dw, rpmb_probe_work);
	schedule_delayed_work(dw, 550000);
}
MODULE_INIT_LATE(rpmb_init);
