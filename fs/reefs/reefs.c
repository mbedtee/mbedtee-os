// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS (TEE to access REE file system)
 *
 * The files at /ts: REEFS encrypts and lays them out, a backend moves the
 * bytes - over RPC to the REE daemon, or through the VFS into littlefs.
 *
 *   sys_* -> file.c -> reefs.c -> reefs_backend ops
 *                                  |- rpc: the REE daemon
 *                                  \- lfs: filp_open -> littlefs
 */

#include <fs.h>
#include <init.h>
#include <trace.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <prng.h>
#include <ktime.h>
#include <thread.h>
#include <list.h>
#include <kmalloc.h>
#include <string.h>
#include <strmisc.h>
#include <uaccess.h>

#include <mbedtee_memcmp.h>
#include <mbedcrypto.h>
#include <mbedcrypto/sha256.h>

#include <reefs_backend.h>
#include <otp_huk.h>
#include <reefs_rpc.h>

#include "reefs_rpmb.h"

/* Two block slots keep the 2 GiB RPC offset limit below 1000 MiB payload. */
#define REEFS_MAX_FILE_SIZE (1000 * 1024 * 1024)
#define REEFS_MAX_HOLE_SIZE (1024 * 1024) /* 1MB */
#define REEFS_BLOCK_TAG		16
#define REEFS_BLOCK_PAYLOAD	2048
#define REEFS_BLOCK_ENTRY_SIZE	13
#define REEFS_BLOCK_SLOTS	2
#define REEFS_BLOCK_TABLE_SLOTS	2
/* Root-level internal name; object IDs cannot contain ':'. */
#define REEFS_BLOCK_TABLE_PREFIX ":"
#define REEFS_BLOCK_TABLE_NAME_LEN \
	(sizeof(REEFS_BLOCK_TABLE_PREFIX) - 1 + 64 + 2)
#define REEFS_BLOCK_TABLE_PATH_LEN \
	(1 + REEFS_BLOCK_TABLE_NAME_LEN + 1)
#define REEFS_JOURNAL_FILE	":journal"
#define REEFS_JOURNAL_PATH	"/:journal"
#define REEFS_JOURNAL_MAGIC	0x4A4C5247u
#define REEFS_JOURNAL_CREATE	1
#define REEFS_JOURNAL_UNLINK	2
#define REEFS_JOURNAL_RENAME	3
#define REEFS_JOURNAL_OBJ_NONE		0
#define REEFS_JOURNAL_OBJ_FILE		1
#define REEFS_JOURNAL_OBJ_DIR		2
#define REEFS_JOURNAL_OBJ_INVALID	3
#define REEFS_JOURNAL_NONCE	12
#define REEFS_JOURNAL_TAG	16

struct reefs_journal_plain {
	uint32_t magic;
	uint32_t op;
	uint8_t obj_type;
	uint8_t reserved[3];
	uint64_t version;
	unsigned char file_id[16];
	char path1[FS_PATH_MAX];
	char path2[FS_PATH_MAX];
};

struct reefs_journal_disk {
	unsigned char nonce[REEFS_JOURNAL_NONCE];
	unsigned char data[sizeof(struct reefs_journal_plain)];
	unsigned char tag[REEFS_JOURNAL_TAG];
};

struct reefs_journal {
	struct reefs_journal_plain plain;
	struct reefs_journal_disk disk;
	struct mbedcrypto_aes_gcm_ctx gcm;
};

/* the REE side comes up long after the TEE: probe it until it answers */
#define REEFS_PROBE_RETRY_US	(500 * 1000)

/*
 * Two header slots and two slots per block: a new block and its table are
 * written before the header that selects them, so a crash keeps the old view.
 */
struct reefs_block {
	unsigned char tag[REEFS_BLOCK_TAG];
	unsigned char payload[REEFS_BLOCK_PAYLOAD];
};

/* One entry per logical block: its GCM nonce and physical block slot. */
struct reefs_block_entry {
	unsigned char nonce[12];
	unsigned char block_slot;
};

struct reefs_inode {
	struct list_head node;
	struct mutex lock;
	char *path;
	struct reefs_file *reefd;
	struct reefs_block_entry *block_table;
	unsigned char *block_dirty;
	uint64_t block_count;
	uint64_t block_cap;
	uint32_t hdr_slot;
	bool block_table_dirty;
	int refcnt;
	bool in_list;
	bool dirty;
	bool rpmb_dirty;
	bool unlinked;
	struct reefs_hdr hdr;
	struct mbedcrypto_aes_gcm_ctx gcm_ctx;
};

_Static_assert(sizeof(struct reefs_hdr) == REEFS_HDR_SIZE,
	"reefs_hdr size mismatch");
_Static_assert(sizeof(struct reefs_block) == REEFS_BLOCK_TAG +
	REEFS_BLOCK_PAYLOAD, "reefs_block size mismatch");
_Static_assert(sizeof(struct reefs_block_entry) == REEFS_BLOCK_ENTRY_SIZE,
	"reefs_block_entry is 13 bytes");

_Static_assert(REEFS_HDR_SLOTS * REEFS_HDR_SIZE +
	((REEFS_MAX_FILE_SIZE + REEFS_BLOCK_PAYLOAD - 1) /
	 REEFS_BLOCK_PAYLOAD) * REEFS_BLOCK_SLOTS *
	sizeof(struct reefs_block) <= INT_MAX,
	"REEFS file must fit the RPC int offset limit");

struct reefs_fdesc {
	struct reefs_inode *inode;
	/* the backend handle a directory descriptor reads through */
	struct reefs_file *reefd;
	/* file type, REG or DIR ? */
	int type;
};

struct reefs {
	struct mutex mlock;
	struct mutex ns_lock;
	struct list_head inodes;
	/* a namespace transaction is on disk and must not be overwritten */
	bool journal_pending;
};

struct reefs_rename_dir {
	struct list_head node;
	char *oldpath;
	char *newpath;
};

struct reefs_obj_id {
	uint8_t type;
	unsigned char file_id[16];
	uint64_t version;
};

static inline off_t reefs_block_pos(uint64_t index, uint32_t slot)
{
	return reefs_backend.data_offset +
		(off_t)(index * REEFS_BLOCK_SLOTS + slot) *
		(off_t)sizeof(struct reefs_block);
}

static inline bool reefs_block_is_dirty(const struct reefs_inode *inode,
	uint64_t index)
{
	return (inode->block_dirty[index >> 3] & (1u << (index & 7))) != 0;
}

static inline void reefs_block_set_dirty(struct reefs_inode *inode,
	uint64_t index)
{
	inode->block_dirty[index >> 3] |= (unsigned char)(1u << (index & 7));
}

static inline void reefs_block_clear_dirty(struct reefs_inode *inode,
	uint64_t index)
{
	inode->block_dirty[index >> 3] &= (unsigned char)~(1u << (index & 7));
}

static unsigned char reefs_root_key[16];

static int reefs_generate_keys(void)
{
	int ret = -1;
	const unsigned char salt[] = "mbedtee-reefs-salt";

	ret = otp_huk_derive("REEFS-KEY", 9, salt, sizeof(salt),
			reefs_root_key, sizeof(reefs_root_key));
	if (ret != 0) {
		EMSG("Failed to derive REEFS key (ret=%d)\n", ret);
		return -EPERM;
	}

	return 0;
}

static inline struct reefs *file2reefs(struct file *f)
{
	return f->fs->priv;
}

static const char *reefs_path_sep(const char *path)
{
	size_t len = strlen(path);

	return (len > 0 && path[len - 1] == '/') ? "" : "/";
}

static void reefs_path_hash(const char *path, unsigned char out[32])
{
	mbedcrypto_sha256_digest((const uint8_t *)path,
			fspath_trimmed_len(path), out, 0);
}

static bool reefs_hdr_path_matches(const struct reefs_hdr *hdr,
	const char *path)
{
	unsigned char hash[32];

	reefs_path_hash(path, hash);
	return mbedtee_memcmp(hdr->path_hash, hash, sizeof(hash)) == 0;
}

static int reefs_block_table_file_path(const char *path, uint32_t slot,
	char *name)
{
	unsigned char digest[32];
	size_t pos = 0;

	if (slot >= REEFS_BLOCK_TABLE_SLOTS)
		return -EINVAL;

	reefs_path_hash(path, digest);
	name[pos++] = '/';
	memcpy(name + pos, REEFS_BLOCK_TABLE_PREFIX,
		sizeof(REEFS_BLOCK_TABLE_PREFIX) - 1);
	pos += sizeof(REEFS_BLOCK_TABLE_PREFIX) - 1;
	bin_to_hex(name + pos, digest, sizeof(digest));
	pos += sizeof(digest) * 2;
	name[pos++] = '-';
	name[pos++] = '0' + slot;
	name[pos] = '\0';

	return 0;
}

static bool reefs_block_table_name_len(const char *name, size_t len)
{
	size_t prefix = sizeof(REEFS_BLOCK_TABLE_PREFIX) - 1;
	size_t i = 0;

	if (len != REEFS_BLOCK_TABLE_NAME_LEN)
		return false;
	if (strncmp(name, REEFS_BLOCK_TABLE_PREFIX, prefix) != 0)
		return false;
	for (i = prefix; i < prefix + 64; i++) {
		if (!((name[i] >= '0' && name[i] <= '9') ||
		      (name[i] >= 'a' && name[i] <= 'f')))
			return false;
	}
	return (name[len - 2] == '-') &&
		(name[len - 1] == '0' || name[len - 1] == '1');
}

static bool reefs_journal_name_len(const char *name, size_t len)
{
	return (len == sizeof(REEFS_JOURNAL_FILE) - 1) &&
		(strncmp(name, REEFS_JOURNAL_FILE, len) == 0);
}

static bool reefs_name_is_internal(const char *name, size_t len, bool root)
{
	if (reefs_block_table_name_len(name, len) ||
	    reefs_journal_name_len(name, len))
		return true;

	return IS_ENABLED(CONFIG_REEFS_BACKEND_RPC) && root &&
		(len == sizeof(REEFS_TA_IMAGE_NAME) - 1) &&
		(strncmp(name, REEFS_TA_IMAGE_NAME, len) == 0);
}

static bool reefs_path_is_internal_file(const char *path)
{
	const char *end = path + fspath_trimmed_len(path);
	const char *base = end;
	bool root = false;

	while (base > path && base[-1] != '/')
		base--;
	root = (base == path) ||
		((base == path + 1) && (path[0] == '/'));

	return reefs_name_is_internal(base, end - base, root);
}

static int reefs_block_table_grow(struct reefs_inode *inode, uint64_t count)
{
	struct reefs_block_entry *table = NULL;
	unsigned char *dirty = NULL;
	uint64_t cap = inode->block_cap ? inode->block_cap : 16;
	size_t dirty_bytes = 0, old_bytes = 0;

	if (count <= inode->block_cap)
		return 0;
	if (count > fs_nrblocks(REEFS_MAX_FILE_SIZE, REEFS_BLOCK_PAYLOAD))
		return -EFBIG;

	while (cap < count)
		cap *= 2;
	table = kmalloc(cap * REEFS_BLOCK_ENTRY_SIZE);
	if (!table)
		return -ENOMEM;
	dirty_bytes = (cap + 7) / 8;
	dirty = kmalloc(dirty_bytes);
	if (!dirty) {
		kfree(table);
		return -ENOMEM;
	}
	memset(dirty, 0, dirty_bytes);
	if (inode->block_table) {
		memcpy(table, inode->block_table,
			inode->block_count * REEFS_BLOCK_ENTRY_SIZE);
		if (inode->block_dirty) {
			old_bytes = (inode->block_cap + 7) / 8;
			memcpy(dirty, inode->block_dirty, old_bytes);
		}
	}
	kfree(inode->block_table);
	kfree(inode->block_dirty);
	inode->block_table = table;
	inode->block_dirty = dirty;
	inode->block_cap = cap;
	return 0;
}

static int reefs_block_table_open(const char *path, uint32_t slot, int flags,
		struct reefs_file **fp)
{
	char table_path[REEFS_BLOCK_TABLE_PATH_LEN];
	int ret = reefs_block_table_file_path(path, slot, table_path);

	if (ret != 0)
		return ret;

	return reefs_backend_open(fp, table_path, flags);
}

static int reefs_block_table_flush(struct reefs_inode *inode,
	uint32_t *table_slot)
{
	struct reefs_file *table_file = NULL;
	size_t len = inode->block_count * REEFS_BLOCK_ENTRY_SIZE;
	uint32_t target = 0;
	ssize_t n = 0;
	int ret = 0;

	if (inode->hdr.block_table_slot >= REEFS_BLOCK_TABLE_SLOTS)
		return -EBADMSG;
	if (inode->unlinked || !inode->block_table_dirty) {
		*table_slot = inode->hdr.block_table_slot;
		return 0;
	}

	target = (inode->hdr.block_table_slot + 1) %
		REEFS_BLOCK_TABLE_SLOTS;
	ret = reefs_block_table_open(inode->path, target,
			O_RDWR | O_CREAT | O_TRUNC, &table_file);
	if (ret != 0)
		return ret;

	n = reefs_backend_pwrite(table_file, inode->block_table, len, 0);
	if (n != (ssize_t)len) {
		ret = (n < 0) ? n : -EIO;
		goto out;
	}
	ret = reefs_backend_fsync(table_file);
	if (ret != 0)
		goto out;

	*table_slot = target;

out:
	reefs_backend_close(table_file);
	return ret;
}

static int reefs_block_table_unlink(const char *path)
{
	char table_path[REEFS_BLOCK_TABLE_PATH_LEN];
	uint32_t slot = 0;
	int ret = 0, err = 0;

	for (slot = 0; slot < REEFS_BLOCK_TABLE_SLOTS; slot++) {
		err = reefs_block_table_file_path(path, slot, table_path);
		if (err == 0)
			err = reefs_backend_unlink(table_path);
		if (err != 0 && err != -ENOENT && ret == 0)
			ret = err;
	}
	return ret;
}

static int reefs_block_table_rename(const char *oldpath, const char *newpath)
{
	char old_table[REEFS_BLOCK_TABLE_PATH_LEN];
	char new_table[REEFS_BLOCK_TABLE_PATH_LEN];
	uint32_t slot = 0;
	int ret = 0, err = 0;

	for (slot = 0; slot < REEFS_BLOCK_TABLE_SLOTS; slot++) {
		err = reefs_block_table_file_path(oldpath, slot, old_table);
		if (err != 0) {
			if (ret == 0)
				ret = err;
			continue;
		}
		err = reefs_block_table_file_path(newpath, slot, new_table);
		if (err == 0)
			err = reefs_backend_rename(old_table, new_table);
		if (err != 0 && err != -ENOENT && ret == 0)
			ret = err;
	}
	return ret;
}

/* Move the block-table sidecars and RPMB mirror with their file. */
static int reefs_move_sidecars(const char *oldpath, const char *newpath)
{
	int ret = reefs_block_table_rename(oldpath, newpath);

	if (ret == 0)
		ret = reefs_rpmb_rename(oldpath, newpath);
	return ret;
}

/* Root-level internal file names; object IDs cannot contain ':'. */
static const unsigned char reefs_journal_aad[4] = { 'R', 'J', 'N', 'L' };

static int reefs_journal_crypt(struct reefs_journal *j, bool encrypt)
{
	int ret = mbedcrypto_aes_gcm_setkey(&j->gcm, reefs_root_key, 128);

	if (ret != 0)
		return ret;
	if (encrypt)
		return mbedcrypto_aes_gcm_encrypt(&j->gcm, j->disk.nonce,
				sizeof(j->disk.nonce), reefs_journal_aad,
				sizeof(reefs_journal_aad),
				(const unsigned char *)&j->plain,
				sizeof(j->plain), j->disk.data, j->disk.tag,
				sizeof(j->disk.tag));
	return mbedcrypto_aes_gcm_decrypt(&j->gcm, j->disk.nonce,
			sizeof(j->disk.nonce), reefs_journal_aad,
			sizeof(reefs_journal_aad),
			(const unsigned char *)j->disk.data,
			sizeof(j->disk.data), (unsigned char *)&j->plain,
			j->disk.tag, sizeof(j->disk.tag));
}

static void reefs_journal_free(struct reefs_journal *j)
{
	mbedcrypto_aes_gcm_cleanup(&j->gcm);
	mbedcrypto_zeroize(j, sizeof(*j));
	kfree(j);
}

static int reefs_journal_clear(struct reefs *fs)
{
	struct reefs_file *rf = NULL;
	int ret = 0;

	ret = reefs_backend_open(&rf, REEFS_JOURNAL_PATH, O_RDWR);
	if (ret == -ENOENT) {
		fs->journal_pending = false;
		return 0;
	}
	if (ret != 0) {
		fs->journal_pending = true;
		return ret;
	}
	ret = reefs_backend_ftruncate(rf, 0);
	if (ret == 0)
		ret = reefs_backend_fsync(rf);
	reefs_backend_close(rf);
	fs->journal_pending = (ret != 0);
	return ret;
}

static int reefs_journal_write(struct reefs *fs, uint32_t op,
	const char *path1, const char *path2, uint8_t obj_type,
	const unsigned char *file_id, uint64_t version)
{
	struct reefs_journal *j = NULL;
	struct reefs_file *rf = NULL;
	ssize_t n = 0;
	bool touched = false;
	int ret = 0;

	if (fs->journal_pending)
		return -EIO;
	if (!path1 || strlen(path1) >= FS_PATH_MAX)
		return -ENAMETOOLONG;
	if (path2 && strlen(path2) >= FS_PATH_MAX)
		return -ENAMETOOLONG;

	j = kzalloc(sizeof(*j));
	if (!j)
		return -ENOMEM;

	j->plain.magic = REEFS_JOURNAL_MAGIC;
	j->plain.op = op;
	j->plain.obj_type = obj_type;
	j->plain.version = version;
	if (file_id && obj_type == REEFS_JOURNAL_OBJ_FILE)
		memcpy(j->plain.file_id, file_id,
				sizeof(j->plain.file_id));
	strlcpy(j->plain.path1, path1, sizeof(j->plain.path1));
	if (path2)
		strlcpy(j->plain.path2, path2, sizeof(j->plain.path2));

	prng(j->disk.nonce, sizeof(j->disk.nonce));
	ret = reefs_journal_crypt(j, true);
	if (ret != 0)
		goto out;

	ret = reefs_backend_open(&rf, REEFS_JOURNAL_PATH,
			O_RDWR | O_CREAT | O_TRUNC);
	if (ret != 0)
		goto out;
	touched = true;
	n = reefs_backend_pwrite(rf, &j->disk, sizeof(j->disk), 0);
	if (n != sizeof(j->disk)) {
		ret = (n < 0) ? n : -EIO;
		goto out;
	}
	ret = reefs_backend_fsync(rf);
	if (ret != 0)
		goto out;
	ret = 0;

out:
	if (rf)
		reefs_backend_close(rf);
	if (ret != 0 && touched) {
		if (reefs_journal_clear(fs) != 0)
			fs->journal_pending = true;
	}
	reefs_journal_free(j);
	return ret;
}

/* Returns 1 with a pending operation, 0 with none, or a negative error. */
static int reefs_journal_read(struct reefs *fs,
	struct reefs_journal_plain *out)
{
	struct reefs_journal *j = NULL;
	struct reefs_file *rf = NULL;
	ssize_t n = 0;
	int ret = 0;

	j = kzalloc(sizeof(*j));
	if (!j)
		return -ENOMEM;

	ret = reefs_backend_open(&rf, REEFS_JOURNAL_PATH, O_RDONLY);
	if (ret != 0) {
		if (ret == -ENOENT)
			ret = 0;
		goto out;
	}
	n = reefs_backend_pread(rf, &j->disk, sizeof(j->disk), 0);
	reefs_backend_close(rf);
	rf = NULL;
	if (n < 0) {
		ret = n;
		goto out;
	}
	if (n == 0) {
		ret = 0;
		goto out;
	}
	if (n != sizeof(j->disk))
		goto clear;

	ret = reefs_journal_crypt(j, false);
	if (ret != 0)
		goto clear;

	if (j->plain.magic != REEFS_JOURNAL_MAGIC ||
	    j->plain.op < REEFS_JOURNAL_CREATE ||
	    j->plain.op > REEFS_JOURNAL_RENAME ||
	    j->plain.obj_type > REEFS_JOURNAL_OBJ_INVALID ||
	    j->plain.path1[0] != '/' ||
	    !memchr(j->plain.path1, '\0', sizeof(j->plain.path1)))
		goto clear;
	if (j->plain.op == REEFS_JOURNAL_RENAME) {
		if (j->plain.path2[0] != '/' ||
		    !memchr(j->plain.path2, '\0', sizeof(j->plain.path2)))
			goto clear;
	}

	memcpy(out, &j->plain, sizeof(*out));
	ret = 1;
	goto out;

clear:
	ret = (reefs_journal_clear(fs) == 0) ? 0 : -EIO;
	goto out;

out:
	reefs_journal_free(j);
	return ret;
}

static int reefs_remove_files(const char *path)
{
	int ret = 0, err = 0;

	err = reefs_backend_unlink(path);
	if (err != 0 && err != -ENOENT)
		ret = err;
	err = reefs_block_table_unlink(path);
	if (err != 0 && ret == 0)
		ret = err;
	err = reefs_rpmb_unlink(path);
	if (err != 0 && ret == 0)
		ret = err;
	return ret;
}

/*
 * Update file timestamps: a create sets all three, a write bumps mtime and
 * ctime.
 */
static void reefs_update_time(struct reefs_hdr *hdr, bool all)
{
	time_t tsec = fs_now();

	if (all)
		hdr->atime = tsec;
	hdr->mtime = tsec;
	hdr->ctime = tsec;
}

#define REEFS_HDR_AAD_RAW_LEN	offsetof(struct reefs_hdr, nonce)
#define REEFS_HDR_AAD_SIZE	(REEFS_HDR_AAD_RAW_LEN + \
	sizeof(((struct reefs_hdr *)0)->root))

_Static_assert(REEFS_HDR_AAD_RAW_LEN == 112 && REEFS_HDR_AAD_SIZE == 144,
	"reefs_hdr AAD layout");

static int reefs_gcm_crypt(struct mbedcrypto_aes_gcm_ctx *gcm, int mode,
	const unsigned char *nonce, size_t nonce_len,
	const unsigned char *aad, size_t aad_len,
	unsigned char *data, size_t len, unsigned char tag[16])
{
	size_t olen = 0;
	int ret = 0;

	ret = mbedcrypto_aes_gcm_start(gcm, mode, nonce, nonce_len);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_update_aad(gcm, aad, aad_len);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_update(gcm, data, len, data, &olen);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_final(gcm, tag, 16);
	return ret;
}

static void reefs_fill_hdr(struct reefs_hdr *hdr, const char *path,
	const unsigned char *file_id)
{
	struct process *proc = current->proc;

	memset(hdr, 0, sizeof(*hdr));
	hdr->magic = REEFS_HDR_MAGIC;
	reefs_update_time(hdr, true);
	if (proc->c->privilege)
		prng(hdr->uuid, sizeof(hdr->uuid));
	else
		memcpy(hdr->uuid, &proc->c->uuid, sizeof(hdr->uuid));
	memcpy(hdr->file_id, file_id, sizeof(hdr->file_id));
	prng(hdr->nonce, sizeof(hdr->nonce));
	prng(hdr->key, sizeof(hdr->key));

	reefs_path_hash(path, hdr->path_hash);
	mbedcrypto_sha256_digest(NULL, 0, hdr->root, 0);
}

static int reefs_crypt_hdr(struct reefs_hdr *hdr, int mode)
{
	struct mbedcrypto_aes_gcm_ctx gcm;
	unsigned char tag[16] = {0};
	size_t olen = 0;
	int ret = 0;

	ret = mbedcrypto_aes_gcm_setkey(&gcm, reefs_root_key, 128);
	if (ret != 0)
		goto out;
	ret = mbedcrypto_aes_gcm_start(&gcm, mode, hdr->nonce,
			sizeof(hdr->nonce));
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_update_aad(&gcm, (unsigned char *)hdr,
				REEFS_HDR_AAD_RAW_LEN);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_update_aad(&gcm, hdr->root,
				sizeof(hdr->root));
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_update(&gcm, hdr->key,
				sizeof(hdr->key), hdr->key, &olen);
	if (ret == 0)
		ret = mbedcrypto_aes_gcm_final(&gcm, tag, sizeof(tag));
	if (ret != 0)
		goto out;

	if (mode == MBEDCRYPTO_AES_DECRYPT) {
		if (mbedtee_memcmp(tag, hdr->tag, sizeof(hdr->tag)) != 0) {
			mbedcrypto_zeroize(hdr->key, sizeof(hdr->key));
			ret = -EBADMSG;
		}
	} else {
		memcpy(hdr->tag, tag, sizeof(hdr->tag));
	}

out:
	mbedcrypto_aes_gcm_cleanup(&gcm);
	mbedcrypto_zeroize(tag, sizeof(tag));
	return ret;
}

/* Verify a plain header read back from RPMB without changing its key. */
static int reefs_verify_hdr_tag(const struct reefs_hdr *hdr)
{
	struct reefs_hdr ehdr;
	int ret = 0;

	memcpy(&ehdr, hdr, sizeof(ehdr));
	ret = reefs_crypt_hdr(&ehdr, MBEDCRYPTO_AES_ENCRYPT);
	if (ret == 0 &&
	    mbedtee_memcmp(ehdr.tag, hdr->tag, sizeof(hdr->tag)) != 0)
		ret = -EBADMSG;
	mbedcrypto_zeroize(&ehdr, sizeof(ehdr));
	return ret;
}

static void reefs_put_block(struct reefs_block *block)
{
	mbedcrypto_zeroize(block, sizeof(*block));
	kfree(block);
}

/* Encrypt a copy of @hdr to @slot and return the media tag in @hdr. */
static int reefs_write_hdr_slot(struct reefs_file *rf, struct reefs_hdr *hdr,
	uint32_t slot)
{
	struct reefs_hdr ehdr;
	int ret = -1;

	if (slot >= REEFS_HDR_SLOTS)
		return -EINVAL;
	memcpy(&ehdr, hdr, sizeof(ehdr));
	ret = reefs_crypt_hdr(&ehdr, MBEDCRYPTO_AES_ENCRYPT);
	if (ret != 0)
		goto out;

	ret = reefs_backend_write_hdr(rf, slot, &ehdr, sizeof(ehdr));
	if (ret != 0) {
		EMSG("write hdr ret=%d\n", ret);
		goto out;
	}

	ret = reefs_backend_fsync(rf);
	if (ret != 0) {
		EMSG("hdr fsync failed %d\n", ret);
		goto out;
	}

	memcpy(hdr->tag, ehdr.tag, sizeof(hdr->tag));
	ret = 0;

out:
	mbedcrypto_zeroize(&ehdr, sizeof(ehdr));
	return ret;
}

/*
 * Create the REE file, which must not exist yet, and write the header that
 * carries its key. The payload starts empty. The handle comes back in @rfp.
 */
static int reefs_create_hdr(struct file *f, struct reefs_hdr *hdr,
		struct reefs_file **rfp)
{
	struct reefs *fs = file2reefs(f);
	unsigned char file_id[16];
	int ret = -1, jret = 0;
	int flags = (f->flags & ~(O_ACCMODE | O_APPEND)) |
		O_RDWR | O_CREAT | O_TRUNC | O_EXCL;
	struct reefs_file *rf = NULL;

	prng(file_id, sizeof(file_id));
	ret = reefs_journal_write(fs, REEFS_JOURNAL_CREATE, f->path, NULL,
			REEFS_JOURNAL_OBJ_FILE, file_id, 0);
	if (ret != 0)
		return ret;

	ret = reefs_backend_open(&rf, f->path, flags);
	if (ret != 0) {
		jret = reefs_journal_clear(fs);
		return (jret != 0) ? jret : ret;
	}

	/* the path was free: a mirror or table for it is from a file now gone */
	reefs_block_table_unlink(f->path);
	reefs_rpmb_unlink(f->path);

	reefs_fill_hdr(hdr, f->path, file_id);

	ret = reefs_write_hdr_slot(rf, hdr, 0);
	if (ret != 0)
		goto out;

	/* A new file must not be openable without its anti-rollback baseline. */
	ret = reefs_rpmb_store_hdr(f->path, hdr);
	if (ret != 0) {
		EMSG("create: RPMB baseline failed %d\n", ret);
		goto out;
	}

	/* The name becomes valid only once the whole file is committed. */
	ret = reefs_journal_clear(fs);
	if (ret != 0)
		goto out;

	*rfp = rf;
	return 0;

out:
	reefs_backend_close(rf);
	jret = reefs_remove_files(f->path);
	if (jret == 0) {
		jret = reefs_journal_clear(fs);
		if (ret == 0 && jret != 0)
			ret = jret;
	} else {
		fs->journal_pending = true;
		if (ret == 0)
			ret = jret;
	}
	return ret;
}

/*
 * Persist @hdr with its version bumped; the caller's copy takes the new
 * version, table slot and tag only when the media accepted them.
 */
static int reefs_update_hdr(struct reefs_file *rf, struct reefs_hdr *hdr,
	uint32_t *hdr_slot, uint32_t block_table_slot)
{
	struct reefs_hdr nhdr;
	uint32_t target = 0;
	int ret = -1;

	if (block_table_slot >= REEFS_BLOCK_TABLE_SLOTS)
		return -EINVAL;
	if (*hdr_slot < REEFS_HDR_SLOTS)
		target = (*hdr_slot + 1) % REEFS_HDR_SLOTS;
	memcpy(&nhdr, hdr, sizeof(nhdr));
	nhdr.version++;
	nhdr.block_table_slot = block_table_slot;
	prng(nhdr.nonce, sizeof(nhdr.nonce));

	ret = reefs_write_hdr_slot(rf, &nhdr, target);
	if (ret != 0)
		goto out;

	hdr->version = nhdr.version;
	hdr->block_table_slot = nhdr.block_table_slot;
	memcpy(hdr->nonce, nhdr.nonce, sizeof(hdr->nonce));
	memcpy(hdr->tag, nhdr.tag, sizeof(hdr->tag));
	*hdr_slot = target;
	ret = 0;

out:
	mbedcrypto_zeroize(&nhdr, sizeof(nhdr));
	return ret;
}

static int reefs_read_hdr_slot(struct reefs_file *rf, uint32_t slot,
		struct reefs_hdr *hdr)
{
	ssize_t rdbytes = 0;

	rdbytes = reefs_backend_read_hdr(rf, slot, hdr, sizeof(*hdr));
	if (rdbytes == 0 || rdbytes == -ENOENT || rdbytes == -ENODATA)
		return -ENODATA;
	if (rdbytes != sizeof(*hdr))
		return (rdbytes < 0) ? rdbytes : -EIO;
	if (hdr->magic != REEFS_HDR_MAGIC)
		return -EBADMSG;

	return reefs_crypt_hdr(hdr, MBEDCRYPTO_AES_DECRYPT);
}

/* Read both header slots and keep the newest valid one. */
static int reefs_read_hdr(struct reefs_file *rf, struct reefs_hdr *hdr,
		uint32_t *hdr_slot)
{
	struct reefs_hdr alt;
	int ret0 = 0, ret1 = 0;
	int ret = 0;
	int pick = -1;

	ret0 = reefs_read_hdr_slot(rf, 0, hdr);
	ret1 = reefs_read_hdr_slot(rf, 1, &alt);
	if (ret0 == 0 && ret1 == 0) {
		if (hdr->version > alt.version)
			pick = 0;
		else if (alt.version > hdr->version)
			pick = 1;
		else if (mbedtee_memcmp(hdr, &alt, sizeof(*hdr)) == 0)
			pick = 0;
		else
			ret = -EBADMSG;
	} else if (ret0 == 0) {
		pick = 0;
	} else if (ret1 == 0) {
		pick = 1;
	} else if (ret0 == -ENODATA && ret1 == -ENODATA) {
		ret = -ENODATA;
	} else if (ret0 == -ENODATA) {
		ret = ret1;
	} else if (ret1 == -ENODATA) {
		ret = ret0;
	} else {
		DMSG("read_hdr: no valid slot (%d, %d)\n", ret0, ret1);
		ret = ret0;
	}

	if (pick == 1) {
		memcpy(hdr, &alt, sizeof(*hdr));
		*hdr_slot = 1;
	} else if (pick == 0) {
		*hdr_slot = 0;
	}

	mbedcrypto_zeroize(&alt, sizeof(alt));
	return ret;
}

/* Classify a path and, for an intact file, return the header's identity. */
static int reefs_path_identity(const char *path, struct reefs_obj_id *id)
{
	struct reefs_file *rf = NULL;
	struct reefs_hdr hdr = {0};
	uint32_t hdr_slot = 0;
	int ret = 0, open_ret = 0, rd = 0;

	memset(id, 0, sizeof(*id));
	ret = reefs_backend_open(&rf, path, O_RDONLY);
	if (ret == 0) {
		rd = reefs_read_hdr(rf, &hdr, &hdr_slot);
		if (rd == 0) {
			id->type = REEFS_JOURNAL_OBJ_FILE;
			memcpy(id->file_id, hdr.file_id, 16);
			id->version = hdr.version;
		}
		mbedcrypto_zeroize(&hdr, sizeof(hdr));
		reefs_backend_close(rf);
		if (rd == 0)
			return 0;
		if (rd == -ENOMEM)
			return -ENOMEM;
	} else {
		if (ret == -ENOMEM)
			return -ENOMEM;
		open_ret = ret;
	}

	/* Some backends open a directory as a file; the header read fails. */
	ret = reefs_backend_opendir(&rf, path);
	if (ret == 0) {
		reefs_backend_closedir(rf);
		id->type = REEFS_JOURNAL_OBJ_DIR;
		return 0;
	}
	if (ret == -ENOMEM)
		return -ENOMEM;
	if (open_ret != -ENOENT || ret != -ENOENT)
		id->type = REEFS_JOURNAL_OBJ_INVALID;
	return 0;
}

/*
 * Root the current block table and persist the header. A failed write keeps
 * the table dirty; an unlinked inode has no name to persist.
 */
static int reefs_commit_hdr(struct reefs_inode *inode,
	uint32_t block_table_slot)
{
	unsigned char old_root[sizeof(inode->hdr.root)];
	uint64_t blocks = fs_nrblocks(inode->hdr.length, REEFS_BLOCK_PAYLOAD);
	int ret = 0;

	memcpy(old_root, inode->hdr.root, sizeof(old_root));
	mbedcrypto_sha256_digest((const uint8_t *)inode->block_table,
			blocks * REEFS_BLOCK_ENTRY_SIZE, inode->hdr.root, 0);
	if (!inode->unlinked) {
		ret = reefs_update_hdr(inode->reefd, &inode->hdr,
				&inode->hdr_slot, block_table_slot);
		if (ret != 0) {
			memcpy(inode->hdr.root, old_root, sizeof(old_root));
			return ret;
		}
	}

	inode->block_table_dirty = false;
	inode->block_count = blocks;
	inode->dirty = false;
	inode->rpmb_dirty = !inode->unlinked;
	if (inode->block_dirty) {
		memset(inode->block_dirty, 0,
			(inode->block_cap + 7) / 8);
	}
	return 0;
}

/*
 * Flush blocks, then the block table, then the header that selects it; a
 * clean file still needs the backend fsync.
 */
static int reefs_commit_file(struct reefs_inode *inode)
{
	uint64_t blocks = fs_nrblocks(inode->hdr.length, REEFS_BLOCK_PAYLOAD);
	uint32_t block_table_slot = inode->hdr.block_table_slot;
	int ret = 0;

	if (!inode->dirty && !inode->block_table_dirty)
		return reefs_backend_fsync(inode->reefd);

	if (blocks > inode->block_count)
		return -EIO;
	ret = reefs_backend_fsync(inode->reefd);
	if (ret != 0)
		return ret;
	ret = reefs_block_table_flush(inode, &block_table_slot);
	if (ret != 0)
		return ret;
	ret = reefs_commit_hdr(inode, block_table_slot);
	if (ret != 0) {
		EMSG("commit_file: update_hdr failed %d\n", ret);
		return ret;
	}

	return 0;
}

struct reefs_truncate_save {
	uint64_t length;
	uint64_t mtime;
	uint64_t ctime;
	unsigned char root[32];
};

static int reefs_restore_truncate(struct reefs_inode *inode,
	const struct reefs_truncate_save *old, uint64_t old_count)
{
	int ret = 0;

	inode->hdr.length = old->length;
	inode->hdr.mtime = old->mtime;
	inode->hdr.ctime = old->ctime;
	memcpy(inode->hdr.root, old->root, sizeof(inode->hdr.root));
	inode->block_count = old_count;
	inode->block_table_dirty = false;
	inode->dirty = false;
	ret = reefs_update_hdr(inode->reefd, &inode->hdr, &inode->hdr_slot,
			inode->hdr.block_table_slot);
	if (ret == 0)
		inode->rpmb_dirty = true;
	return ret;
}

/*
 * Shrink to @length: pending data is committed first, then the shorter
 * header is written before the backend truncate drops the bytes.
 */
static int reefs_truncate_inode(struct reefs_inode *inode, uint64_t length)
{
	struct reefs_truncate_save old;
	struct reefs_hdr *hdr = &inode->hdr;
	uint64_t blocks = 0, old_count = 0;
	uint32_t slot = 0;
	off_t end = 0;
	int ret = 0;

	if (length >= hdr->length)
		return -EINVAL;
	if (inode->dirty || inode->block_table_dirty) {
		ret = reefs_commit_file(inode);
		if (ret != 0)
			return ret;
	}

	old.length = hdr->length;
	old.mtime = hdr->mtime;
	old.ctime = hdr->ctime;
	memcpy(old.root, hdr->root, sizeof(old.root));
	old_count = inode->block_count;

	blocks = fs_nrblocks(length, REEFS_BLOCK_PAYLOAD);
	if (blocks != 0) {
		if (blocks > old_count) {
			ret = -EIO;
			goto out;
		}
		slot = inode->block_table[blocks - 1].block_slot;
		if (slot >= REEFS_BLOCK_SLOTS) {
			ret = -EBADMSG;
			goto out;
		}
		end = reefs_block_pos(blocks - 1, slot) +
			sizeof(struct reefs_block);
	} else {
		end = reefs_backend.data_offset;
	}

	hdr->length = length;
	reefs_update_time(hdr, false);
	ret = reefs_commit_hdr(inode, hdr->block_table_slot);
	if (ret != 0) {
		hdr->length = old.length;
		hdr->mtime = old.mtime;
		hdr->ctime = old.ctime;
		memcpy(hdr->root, old.root, sizeof(hdr->root));
		goto out;
	}
	ret = reefs_backend_ftruncate(inode->reefd, end);
	if (ret != 0 &&
	    reefs_restore_truncate(inode, &old, old_count) != 0)
		EMSG("reefs: truncate rollback failed\n");

out:
	return ret;
}

/* Drop the payload, leaving the backend file empty or header-only. */
static int reefs_truncate_hdr(struct reefs_inode *inode)
{
	if (inode->hdr.length == 0)
		return reefs_backend_ftruncate(inode->reefd,
				reefs_backend.data_offset);
	return reefs_truncate_inode(inode, 0);
}

/*
 * Flush the file, then its RPMB copy. A failed copy stays owed in
 * @rpmb_dirty; a mirror may only carry a header the file already holds.
 */
static int reefs_flush_inode(struct reefs_inode *inode)
{
	int ret = 0;

	ret = reefs_commit_file(inode);
	if (ret != 0)
		return ret;

	if (!inode->rpmb_dirty || inode->unlinked)
		return 0;

	ret = reefs_rpmb_store_hdr(inode->path, &inode->hdr);
	inode->rpmb_dirty = (ret != 0);

	return ret;
}

/*
 * fsync() for a file pushes the header and its RPMB copy; a directory has
 * no header, so its backend entries are flushed.
 */
static int reefs_fsync(struct file *f)
{
	int ret = 0;
	struct reefs_fdesc *fdesc = f->priv;

	if (!fdesc)
		return -EBADF;

	/* a directory has no header: its entries are the backend's to flush */
	if (!fdesc->inode) {
		if (!fdesc->reefd)
			return 0;

		return reefs_backend_fsync(fdesc->reefd);
	}

	if (mutex_lock_interruptible(&fdesc->inode->lock) != 0)
		return -EINTR;

	ret = reefs_flush_inode(fdesc->inode);

	mutex_unlock(&fdesc->inode->lock);

	return ret;
}

/* caller holds fs->mlock */
static struct reefs_inode *reefs_find_inode(struct reefs *fs, const char *path)
{
	struct reefs_inode *inode = NULL;

	list_for_each_entry(inode, &fs->inodes, node) {
		if (strcmp(inode->path, path) == 0)
			return inode;
	}

	return NULL;
}

static struct reefs_inode *reefs_get_inode(struct reefs *fs, const char *path)
{
	struct reefs_inode *inode = NULL;

	mutex_lock(&fs->mlock);
	inode = reefs_find_inode(fs, path);
	if (inode)
		inode->refcnt++;
	mutex_unlock(&fs->mlock);
	return inode;
}

/* drop a lookup reference without flushing or freeing the inode */
static void reefs_inode_unref(struct reefs *fs, struct reefs_inode *inode)
{
	mutex_lock(&fs->mlock);
	inode->refcnt--;
	mutex_unlock(&fs->mlock);
}

static void reefs_inode_cleanup(struct reefs_inode *inode)
{
	mbedcrypto_aes_gcm_cleanup(&inode->gcm_ctx);
	mbedcrypto_zeroize(&inode->hdr, sizeof(inode->hdr));
	kfree(inode->block_dirty);
	kfree(inode->block_table);
	kfree(inode->path);
	kfree(inode);
}

/* The inode owns @rf from the call on, whether it fails or not. */
static int reefs_inode_create(const char *path, struct reefs_file *rf,
	const struct reefs_hdr *hdr, uint32_t hdr_slot,
	struct reefs_inode **out)
{
	struct reefs_inode *inode = NULL;
	struct reefs_file *table_file = NULL;
	uint64_t blocks = 0;
	unsigned char root[32];
	int ret = 0;

	*out = NULL;

	inode = kzalloc(sizeof(*inode));
	if (!inode) {
		reefs_backend_close(rf);
		return -ENOMEM;
	}

	inode->path = kmalloc(strlen(path) + 1);
	if (!inode->path) {
		reefs_backend_close(rf);
		kfree(inode);
		return -ENOMEM;
	}
	strcpy(inode->path, path);

	inode->reefd = rf;
	inode->refcnt = 1;
	inode->hdr_slot = hdr_slot;
	memcpy(&inode->hdr, hdr, sizeof(inode->hdr));
	if (hdr->block_table_slot >= REEFS_BLOCK_TABLE_SLOTS ||
	    hdr_slot >= REEFS_HDR_SLOTS || hdr->length > REEFS_MAX_FILE_SIZE) {
		ret = -EBADMSG;
		goto err;
	}

	ret = mbedcrypto_aes_gcm_setkey(&inode->gcm_ctx, hdr->key, 128);
	if (ret != 0)
		goto err;

	blocks = fs_nrblocks(hdr->length, REEFS_BLOCK_PAYLOAD);
	if (blocks != 0) {
		ret = reefs_block_table_open(path, hdr->block_table_slot,
				O_RDONLY, &table_file);
		if (ret != 0)
			goto err;
		inode->block_table = kmalloc(blocks *
				REEFS_BLOCK_ENTRY_SIZE);
		if (!inode->block_table) {
			ret = -ENOMEM;
			goto err;
		}
		inode->block_dirty = kzalloc((blocks + 7) / 8);
		if (!inode->block_dirty) {
			ret = -ENOMEM;
			goto err;
		}
		ret = reefs_backend_pread(table_file, inode->block_table,
				blocks * REEFS_BLOCK_ENTRY_SIZE, 0);
		reefs_backend_close(table_file);
		table_file = NULL;
		if (ret != (ssize_t)(blocks * REEFS_BLOCK_ENTRY_SIZE)) {
			ret = (ret < 0) ? ret : -EIO;
			goto err;
		}
		inode->block_count = blocks;
		inode->block_cap = blocks;
	}

	mbedcrypto_sha256_digest((const uint8_t *)inode->block_table,
			blocks * REEFS_BLOCK_ENTRY_SIZE, root, 0);
	if (mbedtee_memcmp(root, hdr->root, sizeof(root)) != 0) {
		ret = -EBADMSG;
		goto err;
	}

	mutex_init(&inode->lock);
	*out = inode;
	return 0;

err:
	if (table_file)
		reefs_backend_close(table_file);
	reefs_backend_close(rf);
	reefs_inode_cleanup(inode);
	return ret;
}

static int reefs_free_inode(struct reefs_inode *inode)
{
	int ret = 0;

	ret = reefs_backend_close(inode->reefd);
	mutex_destroy(&inode->lock);
	reefs_inode_cleanup(inode);
	return ret;
}

static int reefs_put_inode(struct reefs *fs, struct reefs_inode *inode)
{
	bool last = false;
	bool free_now = false;
	int ret = 0;

	mutex_lock(&fs->mlock);
	if (--inode->refcnt == 0)
		last = true;
	mutex_unlock(&fs->mlock);

	if (!last)
		return 0;

	mutex_lock(&inode->lock);
	if (!inode->unlinked)
		ret = reefs_flush_inode(inode);

	if (ret == 0) {
		mutex_lock(&fs->mlock);
		if (inode->refcnt == 0) {
			if (inode->in_list) {
				list_del(&inode->node);
				inode->in_list = false;
			}
			free_now = true;
		}
		mutex_unlock(&fs->mlock);
	}
	mutex_unlock(&inode->lock);

	if (free_now)
		ret = reefs_free_inode(inode);

	return ret;
}

/* Suspend has no volume to sync, so each cached inode reaches the medium. */
static int reefs_flush(struct file_system *pfs)
{
	struct reefs *fs = pfs->priv;
	struct reefs_inode **list = NULL;
	struct reefs_inode *inode = NULL;
	size_t count = 0, i = 0;
	bool free_now = false;
	int err = 0, ret = 0;

	mutex_lock(&fs->mlock);
	list_for_each_entry(inode, &fs->inodes, node)
		count++;
	if (count == 0) {
		mutex_unlock(&fs->mlock);
		return 0;
	}
	list = kzalloc(count * sizeof(*list));
	if (!list) {
		mutex_unlock(&fs->mlock);
		return -ENOMEM;
	}
	list_for_each_entry(inode, &fs->inodes, node) {
		inode->refcnt++;
		list[i++] = inode;
	}
	mutex_unlock(&fs->mlock);

	for (i = 0; i < count; i++) {
		free_now = false;
		inode = list[i];
		mutex_lock(&inode->lock);
		err = reefs_flush_inode(inode);
		mutex_unlock(&inode->lock);

		mutex_lock(&fs->mlock);
		inode->refcnt--;
		if (inode->refcnt == 0 && err == 0) {
			if (inode->in_list) {
				list_del(&inode->node);
				inode->in_list = false;
			}
			free_now = true;
		}
		mutex_unlock(&fs->mlock);

		if (free_now)
			err = reefs_free_inode(inode);
		if (err != 0 && ret == 0)
			ret = err;
	}

	kfree(list);
	return ret;
}

static int reefs_crypt_block(uint64_t block_index, struct reefs_inode *inode,
	struct reefs_block *block, const unsigned char nonce[12], int mode)
{
	unsigned char aad[24];
	unsigned char tag[16];
	int ret = 0;

	memcpy(aad, inode->hdr.file_id, sizeof(inode->hdr.file_id));
	store64h(block_index, aad + 16);

	ret = reefs_gcm_crypt(&inode->gcm_ctx, mode, nonce, 12, aad,
			sizeof(aad), block->payload, sizeof(block->payload),
			tag);
	if (ret != 0)
		return ret;

	if (mode == MBEDCRYPTO_AES_DECRYPT) {
		if (mbedtee_memcmp(tag, block->tag, sizeof(block->tag)) != 0)
			return -EBADMSG;
	} else {
		memcpy(block->tag, tag, sizeof(block->tag));
	}

	return 0;
}

static int reefs_read_block(struct reefs_fdesc *fdesc,
	uint64_t block_index, struct reefs_block *block)
{
	struct reefs_block_entry *entry = NULL;
	ssize_t ret = 0;

	if (!fdesc->inode)
		return -EINVAL;
	if (block_index >= fdesc->inode->block_count)
		return -EBADMSG;
	entry = &fdesc->inode->block_table[block_index];
	if (entry->block_slot >= REEFS_BLOCK_SLOTS)
		return -EBADMSG;

	ret = reefs_backend_pread(fdesc->inode->reefd, block,
			sizeof(*block),
			reefs_block_pos(block_index, entry->block_slot));
	if (ret != sizeof(*block)) {
		EMSG("pread ret=%d expect=%d\n", (int)ret, (int)sizeof(*block));
		return (ret < 0) ? ret : -EIO;
	}

	return reefs_crypt_block(block_index, fdesc->inode, block,
			entry->nonce, MBEDCRYPTO_AES_DECRYPT);
}

static int reefs_write_block(struct reefs_fdesc *fdesc,
	uint64_t block_index, struct reefs_block *block)
{
	struct reefs_inode *inode = fdesc->inode;
	struct reefs_block_entry *entry = NULL;
	unsigned char old_nonce[sizeof(entry->nonce)];
	uint32_t slot = 0, old_slot = 0;
	bool was_dirty = false;
	bool new_slot = false;
	int ret = 0;

	if (!inode)
		return -EINVAL;

	ret = reefs_block_table_grow(inode, block_index + 1);
	if (ret != 0)
		return ret;
	entry = &inode->block_table[block_index];

	was_dirty = reefs_block_is_dirty(inode, block_index);
	memcpy(old_nonce, entry->nonce, sizeof(old_nonce));
	old_slot = entry->block_slot;
	if (was_dirty) {
		if (entry->block_slot >= REEFS_BLOCK_SLOTS)
			return -EBADMSG;
		slot = entry->block_slot;
	} else if (block_index < inode->block_count) {
		if (entry->block_slot >= REEFS_BLOCK_SLOTS)
			return -EBADMSG;
		slot = old_slot ^ 1;
		entry->block_slot = slot;
		reefs_block_set_dirty(inode, block_index);
		new_slot = true;
	} else {
		slot = 0;
		entry->block_slot = slot;
		reefs_block_set_dirty(inode, block_index);
		new_slot = true;
	}

	prng(entry->nonce, sizeof(entry->nonce));
	ret = reefs_crypt_block(block_index, inode, block, entry->nonce,
			MBEDCRYPTO_AES_ENCRYPT);
	if (ret != 0)
		goto fail;

	ret = reefs_backend_pwrite(inode->reefd, block, sizeof(*block),
			reefs_block_pos(block_index, slot));
	if (ret != sizeof(*block)) {
		EMSG("pwrite ret=%d expect=%d\n", ret, (int)sizeof(*block));
		ret = (ret < 0) ? ret : -EIO;
		goto fail;
	}

	if (block_index + 1 > inode->block_count)
		inode->block_count = block_index + 1;
	inode->block_table_dirty = true;
	return 0;

fail:
	memcpy(entry->nonce, old_nonce, sizeof(old_nonce));
	entry->block_slot = old_slot;
	if (new_slot)
		reefs_block_clear_dirty(inode, block_index);
	return ret;
}

static int reefs_verify_header_path(const char *path,
	const struct reefs_hdr *hdr)
{
	if (hdr->magic != REEFS_HDR_MAGIC)
		return -ENOTSUP;
	if (hdr->block_table_slot >= REEFS_BLOCK_TABLE_SLOTS)
		return -EBADMSG;
	if (hdr->length > REEFS_MAX_FILE_SIZE)
		return -EFBIG;

	if (!reefs_hdr_path_matches(hdr, path))
		return -EACCES;

	return 0;
}

static int reefs_verify_header_binding(const char *path,
	const struct reefs_hdr *hdr)
{
	struct process *proc = current->proc;

	if (!proc->c->privilege &&
	    mbedtee_memcmp(hdr->uuid, &proc->c->uuid, sizeof(hdr->uuid)) != 0)
		return -EACCES;
	return reefs_verify_header_path(path, hdr);
}

/*
 * Rebind a file header to @path, optionally moving its sidecars/mirror from
 * @oldpath first. A file already bound to @path, or to neither name, is
 * left alone so stale recovery cannot touch another file.
 */
static int reefs_rebind_path(const char *oldpath, const char *path,
	bool move_sidecars)
{
	struct reefs_file *rf = NULL;
	struct reefs_hdr hdr;
	uint32_t hdr_slot = 0;
	int ret = 0;

	ret = reefs_backend_open(&rf, path, O_RDWR);
	if (ret != 0) {
		if (move_sidecars && ret == -ENOENT)
			return 0;
		return ret;
	}

	ret = reefs_read_hdr(rf, &hdr, &hdr_slot);
	if (ret != 0) {
		if (move_sidecars && ret != -ENOMEM)
			ret = 0;
		goto out;
	}

	/* A retried recovery may already have moved the header to @path. */
	if (reefs_hdr_path_matches(&hdr, path)) {
		ret = reefs_rpmb_store_hdr(path, &hdr);
		goto out;
	}
	if (move_sidecars) {
		if (!reefs_hdr_path_matches(&hdr, oldpath)) {
			ret = 0;
			goto out;
		}
		ret = reefs_move_sidecars(oldpath, path);
		if (ret != 0)
			goto out;
	}

	/* Only the file that was bound to the old name may move. */
	ret = reefs_verify_header_path(oldpath, &hdr);
	if (ret != 0)
		goto out;
	reefs_path_hash(path, hdr.path_hash);
	ret = reefs_update_hdr(rf, &hdr, &hdr_slot, hdr.block_table_slot);
	if (ret == 0)
		ret = reefs_rpmb_store_hdr(path, &hdr);

out:
	mbedcrypto_zeroize(&hdr, sizeof(hdr));
	reefs_backend_close(rf);
	return ret;
}

static struct reefs_rename_dir *reefs_rename_dir_alloc(const char *oldpath,
	const char *newpath)
{
	struct reefs_rename_dir *dir = NULL;
	char *buf = NULL;
	size_t oldlen = 0, newlen = 0;

	if (!oldpath || !newpath)
		return NULL;
	oldlen = strlen(oldpath);
	newlen = strlen(newpath);
	if (oldlen >= FS_PATH_MAX || newlen >= FS_PATH_MAX)
		return NULL;

	dir = kmalloc(sizeof(*dir) + oldlen + 1 + newlen + 1);
	if (!dir)
		return NULL;

	buf = (char *)(dir + 1);
	dir->oldpath = buf;
	memcpy(buf, oldpath, oldlen + 1);
	buf += oldlen + 1;
	dir->newpath = buf;
	memcpy(buf, newpath, newlen + 1);

	oldlen = fspath_trimmed_len(dir->oldpath);
	newlen = fspath_trimmed_len(dir->newpath);
	dir->oldpath[oldlen] = '\0';
	dir->newpath[newlen] = '\0';

	INIT_LIST_HEAD(&dir->node);
	return dir;
}

static int reefs_rename_cached_inode(struct reefs *fs,
	struct reefs_inode *inode, const char *oldpath, const char *newpath)
{
	char *copy = NULL;
	size_t len = strlen(newpath);
	bool same = false;
	int ret = 0;

	same = (strcmp(inode->path, newpath) == 0);
	if (!same) {
		copy = kmalloc(len + 1);
		if (!copy)
			return -ENOMEM;
		memcpy(copy, newpath, len + 1);
	}

	mutex_lock(&inode->lock);
	ret = reefs_move_sidecars(oldpath, newpath);
	if (ret == 0) {
		if (!reefs_hdr_path_matches(&inode->hdr, newpath)) {
			reefs_path_hash(newpath, inode->hdr.path_hash);
			inode->dirty = true;
		}
		if (!same) {
			mutex_lock(&fs->mlock);
			kfree(inode->path);
			inode->path = copy;
			copy = NULL;
			mutex_unlock(&fs->mlock);
		}
		ret = reefs_flush_inode(inode);
	}
	mutex_unlock(&inode->lock);
	kfree(copy);
	return ret;
}

static int reefs_rename_dir_entries(struct reefs_file *dir,
	struct list_head *work, const struct reefs_rename_dir *item,
	char *paths, char *buf)
{
	struct reefs_rename_dir *child = NULL;
	struct dirent *e = NULL;
	off_t pos = 0;
	ssize_t n = 0;
	size_t off = 0, reclen = 0, fixed = offsetof(struct dirent, d_name);
	bool root = fspath_isroot(item->oldpath);
	int on = 0, nn = 0;

	for (;;) {
		n = reefs_backend_readdir(dir, (struct dirent *)buf,
				PAGE_SIZE, &pos);
		if (n <= 0)
			return (n < 0) ? n : 0;
		for (off = 0; off < (size_t)n; off += reclen) {
			e = (struct dirent *)(buf + off);
			reclen = e->d_reclen;
			if (reclen < fixed || off + reclen > (size_t)n)
				return -EIO;
			if (strcmp(e->d_name, ".") == 0 ||
			    strcmp(e->d_name, "..") == 0 ||
			    reefs_name_is_internal(e->d_name,
				    strlen(e->d_name), root))
				continue;
			on = snprintf(paths, FS_PATH_MAX, "%s%s%s",
					item->oldpath,
					reefs_path_sep(item->oldpath),
					e->d_name);
			nn = snprintf(paths + FS_PATH_MAX, FS_PATH_MAX,
					"%s%s%s", item->newpath,
					reefs_path_sep(item->newpath),
					e->d_name);
			if (on < 0 || (size_t)on >= FS_PATH_MAX ||
			    nn < 0 || (size_t)nn >= FS_PATH_MAX)
				return -ENAMETOOLONG;
			child = reefs_rename_dir_alloc(paths,
					paths + FS_PATH_MAX);
			if (!child)
				return -ENOMEM;
			list_add_tail(&child->node, work);
		}
	}
}

/* Move sidecars/mirrors and rebind path hashes below @root. */
static int reefs_rename_paths(struct reefs *fs, struct reefs_rename_dir *root)
{
	struct list_head work;
	struct reefs_rename_dir *item = NULL, *next = NULL;
	struct reefs_file *dir = NULL;
	struct reefs_inode *inode = NULL;
	char *paths = NULL;
	char *buf = NULL;
	int ret = 0;

	INIT_LIST_HEAD(&work);
	list_add_tail(&root->node, &work);

	while (!list_empty(&work)) {
		item = list_first_entry(&work, struct reefs_rename_dir, node);
		list_del(&item->node);
		if (strcmp(item->oldpath, item->newpath) == 0) {
			kfree(item);
			continue;
		}

		inode = reefs_get_inode(fs, item->oldpath);
		if (!inode)
			inode = reefs_get_inode(fs, item->newpath);
		if (inode) {
			ret = reefs_rename_cached_inode(fs, inode,
					item->oldpath, item->newpath);
			reefs_inode_unref(fs, inode);
			inode = NULL;
			kfree(item);
			if (ret != 0)
				goto out;
			continue;
		}

		ret = reefs_backend_opendir(&dir, item->newpath);
		if (ret != 0) {
			if (ret != -ENOTDIR) {
				kfree(item);
				goto out;
			}
			ret = reefs_rebind_path(item->oldpath,
					item->newpath, true);
			kfree(item);
			if (ret != 0)
				goto out;
			continue;
		}

		if (!paths) {
			paths = kmalloc(2 * FS_PATH_MAX);
			buf = kmalloc(PAGE_SIZE);
		}
		if (!paths || !buf) {
			ret = -ENOMEM;
			reefs_backend_closedir(dir);
			dir = NULL;
			kfree(item);
			goto out;
		}

		ret = reefs_rename_dir_entries(dir, &work, item, paths, buf);
		reefs_backend_closedir(dir);
		dir = NULL;
		kfree(item);
		if (ret != 0)
			goto out;
	}

out:
	if (dir)
		reefs_backend_closedir(dir);
	kfree(paths);
	kfree(buf);
	list_for_each_entry_safe(item, next, &work, node) {
		list_del(&item->node);
		kfree(item);
	}
	return ret;
}

static bool reefs_journal_file_matches(const struct reefs_journal_plain *j,
	const struct reefs_obj_id *id, bool check_version)
{
	return id->type == REEFS_JOURNAL_OBJ_FILE &&
		j->obj_type == REEFS_JOURNAL_OBJ_FILE &&
		mbedtee_memcmp(id->file_id, j->file_id, 16) == 0 &&
		(!check_version || id->version == j->version);
}

static int reefs_recover_journal(struct reefs *fs)
{
	struct reefs_journal_plain *j = NULL;
	struct reefs_rename_dir *root = NULL;
	struct reefs_obj_id cur;
	struct reefs_obj_id dst;
	bool finish = false;
	int ret = 0;

	j = kzalloc(sizeof(*j));
	if (!j)
		return -ENOMEM;
	ret = reefs_journal_read(fs, j);
	if (ret < 0)
		goto out;
	if (ret == 0) {
		fs->journal_pending = false;
		goto out;
	}

	ret = reefs_path_identity(j->path1, &cur);
	if (ret != 0)
		goto out;

	if (j->op == REEFS_JOURNAL_CREATE) {
		if (cur.type == REEFS_JOURNAL_OBJ_FILE) {
			if (j->obj_type == REEFS_JOURNAL_OBJ_FILE &&
			    mbedtee_memcmp(cur.file_id, j->file_id,
					16) == 0)
				ret = reefs_rebind_path(j->path1,
						j->path1, false);
		} else if (cur.type != REEFS_JOURNAL_OBJ_DIR) {
			ret = reefs_remove_files(j->path1);
		}
		goto clear;
	}

	if (j->op == REEFS_JOURNAL_UNLINK) {
		if (cur.type == REEFS_JOURNAL_OBJ_NONE ||
		    reefs_journal_file_matches(j, &cur, true))
			ret = reefs_remove_files(j->path1);
		goto clear;
	}

	if (j->op != REEFS_JOURNAL_RENAME)
		goto clear;

	if (reefs_journal_file_matches(j, &cur, true)) {
		ret = reefs_path_identity(j->path2, &dst);
		if (ret != 0)
			goto out;
		if (dst.type != REEFS_JOURNAL_OBJ_NONE)
			goto clear;
		ret = reefs_backend_rename(j->path1, j->path2);
		if (ret == -ENOENT)
			ret = 0;
		else
			finish = (ret == 0);
	} else if (cur.type == REEFS_JOURNAL_OBJ_NONE &&
		   (j->obj_type == REEFS_JOURNAL_OBJ_FILE ||
		    j->obj_type == REEFS_JOURNAL_OBJ_DIR)) {
		ret = reefs_path_identity(j->path2, &dst);
		if (ret != 0)
			goto out;
		if (j->obj_type == REEFS_JOURNAL_OBJ_FILE)
			finish = dst.type == REEFS_JOURNAL_OBJ_FILE &&
				mbedtee_memcmp(dst.file_id, j->file_id,
					16) == 0;
		else
			finish = dst.type == REEFS_JOURNAL_OBJ_DIR;
	}
	if (finish) {
		root = reefs_rename_dir_alloc(j->path1, j->path2);
		if (!root)
			ret = -ENOMEM;
		else
			ret = reefs_rename_paths(fs, root);
	}

clear:
	if (ret == 0)
		ret = reefs_journal_clear(fs);
out:
	kfree(j);
	return ret;
}

static void reefs_ns_unlock(struct reefs *fs)
{
	mutex_unlock(&fs->ns_lock);
}

/*
 * Finish a pending namespace transaction and keep ns_lock held for the
 * namespace change that follows.
 */
static int reefs_ns_lock(struct reefs *fs)
{
	int ret = mutex_lock_interruptible(&fs->ns_lock);

	if (ret != 0)
		return ret;
	if (fs->journal_pending)
		ret = reefs_recover_journal(fs);
	if (ret == 0 && fs->journal_pending)
		ret = -EIO;
	if (ret != 0)
		reefs_ns_unlock(fs);
	return ret;
}

static int reefs_open_file_handle(struct file *f, struct reefs_hdr *hdr,
	struct reefs_file **rfp, uint32_t *hdr_slot, bool *created)
{
	struct reefs_file *rf = NULL;
	int flags = f->flags;
	int retry = 0;
	int ret = 0;

retry:
	ret = reefs_backend_open(&rf, f->path, O_RDWR);
	if (ret < 0) {
		if (ret != -ENOENT || !(flags & O_CREAT))
			return ret;
		ret = reefs_create_hdr(f, hdr, &rf);
		if (ret < 0) {
			if (ret == -EEXIST && !(flags & O_EXCL) &&
			    retry++ < 3)
				goto retry;
			return ret;
		}
		*hdr_slot = 0;
		*created = true;
		*rfp = rf;
		return 0;
	}

	if (flags & O_EXCL) {
		reefs_backend_close(rf);
		return -EEXIST;
	}

	ret = reefs_read_hdr(rf, hdr, hdr_slot);
	if (ret < 0) {
		if (ret == -EISDIR) {
			reefs_backend_close(rf);
			return ret;
		}
		/* An empty file is a create that never landed its header. */
		if (ret == -ENODATA && (flags & O_CREAT)) {
			reefs_backend_close(rf);
			ret = reefs_backend_unlink(f->path);
			if (ret < 0)
				return ret;
			ret = reefs_create_hdr(f, hdr, &rf);
			if (ret < 0)
				return ret;
			*hdr_slot = 0;
			*created = true;
			*rfp = rf;
			return 0;
		}
		if (reefs_rpmb_load_hdr(f->path, hdr) < 0) {
			DMSG("REEFS header recovery failed for %s\n", f->path);
		} else {
			ret = reefs_verify_hdr_tag(hdr);
			if (ret == 0)
				ret = reefs_verify_header_binding(f->path, hdr);
			if (ret == 0) {
				WMSG("REEFS recovered header from RPMB: %s\n",
					f->path);
				*hdr_slot = 0;
				ret = reefs_update_hdr(rf, hdr, hdr_slot,
						hdr->block_table_slot);
			}
		}
		if (ret < 0) {
			reefs_backend_close(rf);
			return ret;
		}
	} else {
		ret = reefs_verify_header_binding(f->path, hdr);
		if (ret == 0)
			ret = reefs_rpmb_verify_hdr(f->path, hdr);
		if (ret != 0) {
			reefs_backend_close(rf);
			return ret;
		}
	}

	*rfp = rf;
	return 0;
}

static int reefs_truncate_locked(struct reefs_inode *inode)
{
	int ret = mutex_lock_interruptible(&inode->lock);

	if (ret == 0) {
		ret = reefs_truncate_hdr(inode);
		mutex_unlock(&inode->lock);
	}
	return ret;
}

static int reefs_openfile(struct reefs *fs, struct file *f)
{
	struct reefs_fdesc *fdesc = NULL;
	struct reefs_hdr hdr = {0};
	struct reefs_inode *inode = NULL;
	struct reefs_file *rf = NULL;
	uint32_t hdr_slot = 0;
	int flags = f->flags;
	bool created = false;
	int ret = 0;

	inode = reefs_get_inode(fs, f->path);
	if (inode)
		goto have_inode;

	ret = reefs_ns_lock(fs);
	if (ret != 0)
		return ret;

	inode = reefs_get_inode(fs, f->path);
	if (inode) {
		reefs_ns_unlock(fs);
		goto have_inode;
	}

	ret = reefs_open_file_handle(f, &hdr, &rf, &hdr_slot, &created);
	if (ret != 0)
		goto unlock;

	ret = reefs_inode_create(f->path, rf, &hdr, hdr_slot, &inode);
	rf = NULL;
	mbedcrypto_zeroize(&hdr, sizeof(hdr));
	if (ret != 0) {
		if (created)
			reefs_remove_files(f->path);
		goto unlock;
	}

	if (!created && (flags & O_TRUNC)) {
		ret = reefs_truncate_locked(inode);
		if (ret != 0) {
			reefs_free_inode(inode);
			goto unlock;
		}
	}
	flags &= ~O_TRUNC;

	mutex_lock(&fs->mlock);
	list_add_tail(&inode->node, &fs->inodes);
	inode->in_list = true;
	mutex_unlock(&fs->mlock);
	reefs_ns_unlock(fs);

have_inode:
	if ((flags & O_EXCL) && !created) {
		reefs_put_inode(fs, inode);
		return -EEXIST;
	}
	if (flags & O_TRUNC) {
		/* every open descriptor shares this inode and its header */
		ret = reefs_truncate_locked(inode);
		if (ret != 0) {
			reefs_put_inode(fs, inode);
			return ret;
		}
	}

	fdesc = kzalloc(sizeof(struct reefs_fdesc));
	if (!fdesc) {
		reefs_put_inode(fs, inode);
		return -ENOMEM;
	}

	fdesc->inode = inode;
	fdesc->type = DT_REG;
	f->priv = fdesc;
	return 0;

unlock:
	reefs_ns_unlock(fs);
	mbedcrypto_zeroize(&hdr, sizeof(hdr));
	return ret;
}

static int reefs_opendir(struct reefs *fs, struct file *f)
{
	struct reefs_fdesc *fdesc = NULL;
	struct reefs_file *rf = NULL;
	int ret = 0;

	ret = reefs_backend_opendir(&rf, f->path);
	if (ret != 0)
		return ret;

	ret = fs_opendir_prepare(f);
	if (ret != 0) {
		reefs_backend_closedir(rf);
		return ret;
	}

	fdesc = kzalloc(sizeof(struct reefs_fdesc));
	if (!fdesc) {
		reefs_backend_closedir(rf);
		return -ENOMEM;
	}

	fdesc->reefd = rf;
	fdesc->type = DT_DIR;
	f->priv = fdesc;
	return 0;
}

static int reefs_open(struct file *f, mode_t mode, void *arg)
{
	int ret = 0;
	struct reefs *fs = file2reefs(f);

	if (reefs_path_is_internal_file(f->path))
		return -ENOENT;

	if (fs->journal_pending) {
		ret = reefs_ns_lock(fs);
		if (ret != 0)
			return ret;
		reefs_ns_unlock(fs);
	}

	if (fs_opendir_requested(f))
		return reefs_opendir(fs, f);

	ret = reefs_openfile(fs, f);

	/* opening a directory as a file retries as a directory */
	if (ret == -EISDIR && reefs_opendir(fs, f) == 0)
		ret = 0;

	return ret;
}

static int reefs_close(struct file *f)
{
	struct reefs *fs = file2reefs(f);
	struct reefs_fdesc *fdesc = f->priv;
	int ret = 0;

	if (!fdesc)
		return -EBADF;

	/* VFS drops @f on any return; release @fdesc and report close error. */
	f->priv = NULL;
	if (fdesc->type == DT_DIR)
		ret = reefs_backend_closedir(fdesc->reefd);
	else if (fdesc->inode)
		ret = reefs_put_inode(fs, fdesc->inode);

	kfree(fdesc);

	return ret;
}

static int reefs_fdesc_file(struct file *f, struct reefs_fdesc **pfdesc)
{
	struct reefs_fdesc *fdesc = f->priv;

	if (!fdesc)
		return -EBADF;
	if (fdesc->type == DT_DIR)
		return -EISDIR;
	if (!fdesc->inode)
		return -EBADF;

	*pfdesc = fdesc;
	return 0;
}

static ssize_t reefs_read_at(struct file *f, void *buf, size_t cnt, off_t *pos)
{
	ssize_t ret = -1;
	uint64_t block_index = 0;
	size_t block_len = 0;
	size_t offset = 0, rdbytes = 0, residue = 0;
	struct reefs_fdesc *fdesc = NULL;
	struct reefs_hdr *hdr = NULL;
	struct reefs_block *block = NULL;

	if (cnt == 0)
		return 0;

	ret = reefs_fdesc_file(f, &fdesc);
	if (ret != 0)
		return ret;

	if (!buf)
		return -EINVAL;

	block = kmalloc(sizeof(struct reefs_block));
	if (!block)
		return -ENOMEM;

	if (mutex_lock_interruptible(&fdesc->inode->lock) != 0) {
		kfree(block);
		return -EINTR;
	}

	hdr = &fdesc->inode->hdr;

	if ((uint64_t)*pos >= hdr->length) {
		ret = 0;  /* EOF - return 0, not error */
		goto out;
	}

	cnt = min(hdr->length - (uint64_t)*pos, (uint64_t)cnt);
	block_len = sizeof(block->payload);
	block_index = (uint64_t)*pos / block_len;
	residue = (uint64_t)*pos % block_len;

	while (offset < cnt) {
		ret = reefs_read_block(fdesc, block_index, block);
		if (ret < 0) {
			if (offset != 0)
				ret = offset;
			goto out;
		}
		rdbytes = min(cnt - offset, block_len - residue);
		if (copy_to_caller(buf + offset, &block->payload[residue],
			rdbytes) != 0) {
			ret = (offset != 0) ? (ssize_t)offset : -EFAULT;
			goto out;
		}
		offset += rdbytes;
		*pos += rdbytes;
		block_index++;
		residue = 0;
	}

	ret = offset;

out:
	/* Deliberately do not update atime on read; writes bump mtime/ctime. */
	mutex_unlock(&fdesc->inode->lock);
	reefs_put_block(block);
	return ret;
}

static ssize_t reefs_read(struct file *f, void *buf, size_t cnt)
{
	return reefs_read_at(f, buf, cnt, &f->pos);
}

static ssize_t reefs_pread(struct file *f, void *buf, size_t cnt, off_t off)
{
	off_t pos = off;

	return reefs_read_at(f, buf, cnt, &pos);
}

static int reefs_fill_seekhole(
	struct reefs_fdesc *fdesc,
	struct reefs_block *block,
	off_t start, off_t end)
{
	int ret = -1;
	uint64_t block_index = 0, blocks = 0;
	size_t block_len = sizeof(block->payload);
	size_t residue = (uint64_t)start % block_len;

	if (!fdesc->inode)
		return -EINVAL;

	block_index = (uint64_t)start / block_len;
	blocks = fs_nrblocks((uint64_t)end, REEFS_BLOCK_PAYLOAD);

	/*
	 * The block that holds the first hole byte still carries the bytes
	 * before it: read it and zero only the part the hole covers.
	 */
	if (residue != 0) {
		ret = reefs_read_block(fdesc, block_index, block);
		if (ret < 0)
			return ret;
		memset(&block->payload[residue], 0, block_len - residue);
		ret = reefs_write_block(fdesc, block_index, block);
		if (ret < 0)
			return ret;
		block_index++;
	}

	while (block_index < blocks) {
		memset(&block->payload, 0, sizeof(block->payload));
		ret = reefs_write_block(fdesc, block_index, block);
		if (ret < 0)
			return ret;
		block_index++;
	}

	return 0;
}

static ssize_t reefs_write_at(struct file *f, const void *buf, size_t cnt,
	off_t *pos, bool append)
{
	ssize_t ret = -1;
	uint64_t block_index = 0, old_blocks = 0;
	size_t residue = 0, block_len = 0;
	size_t offset = 0, wrbytes = 0;
	struct reefs_fdesc *fdesc = NULL;
	struct reefs_hdr *hdr = NULL;
	struct reefs_block *block = NULL;

	if (cnt == 0)
		return 0;

	ret = reefs_fdesc_file(f, &fdesc);
	if (ret != 0)
		return ret;

	if (!buf)
		return -EINVAL;

	if (cnt > REEFS_MAX_FILE_SIZE)
		return -EFBIG;

	block = kmalloc(sizeof(struct reefs_block));
	if (!block)
		return -ENOMEM;

	if (mutex_lock_interruptible(&fdesc->inode->lock) != 0) {
		kfree(block);
		return -EINTR;
	}

	hdr = &fdesc->inode->hdr;

	if (append && (f->flags & O_APPEND))
		*pos = hdr->length;

	if ((uint64_t)*pos + cnt > REEFS_MAX_FILE_SIZE) {
		ret = -EFBIG;
		goto out;
	}

	/* fill the seek hole */
	if ((uint64_t)*pos > hdr->length) {
		if ((uint64_t)*pos - hdr->length > REEFS_MAX_HOLE_SIZE) {
			ret = -EFBIG;
			goto out;
		}
		ret = reefs_fill_seekhole(fdesc, block, hdr->length, *pos);
		if (ret < 0)
			goto out;
	}

	block_len = sizeof(block->payload);
	block_index = (uint64_t)*pos / block_len;
	residue = (uint64_t)*pos % block_len;
	old_blocks = fs_nrblocks(hdr->length, REEFS_BLOCK_PAYLOAD);

	while (offset < cnt) {
		wrbytes = min(cnt - offset, block_len - residue);

		/* Only a partial rewrite needs the old block's bytes. */
		if (block_index < old_blocks) {
			if ((residue != 0) || (wrbytes != block_len)) {
				ret = reefs_read_block(fdesc, block_index, block);
				if (ret < 0)
					goto out;
			}
		} else {
			memset(block->payload, 0, sizeof(block->payload));
		}

		if (copy_from_caller(&block->payload[residue], buf + offset,
			wrbytes) != 0) {
			ret = (offset != 0) ? (ssize_t)offset : -EFAULT;
			goto out;
		}

		ret = reefs_write_block(fdesc, block_index, block);
		if (ret < 0)
			goto out;
		offset += wrbytes;
		block_index++;
		residue = 0;
	}

out:
	/* what reached the media is what the call reports */
	if (offset != 0) {
		if ((uint64_t)*pos + offset > hdr->length)
			hdr->length = *pos + offset;
		reefs_update_time(hdr, false);
		fdesc->inode->dirty = true;
		*pos += offset;
		ret = offset;
	}
	mutex_unlock(&fdesc->inode->lock);
	reefs_put_block(block);
	return ret;
}

static ssize_t reefs_write(struct file *f, const void *buf, size_t cnt)
{
	return reefs_write_at(f, buf, cnt, &f->pos, true);
}

static ssize_t reefs_pwrite(struct file *f, const void *buf, size_t cnt,
	off_t off)
{
	off_t pos = off;

	return reefs_write_at(f, buf, cnt, &pos, false);
}

static off_t reefs_lseek(struct file *f, off_t offset, int whence)
{
	off_t ret = -1;
	int64_t target = 0;
	struct reefs_fdesc *fdesc = f->priv;
	struct reefs_hdr *hdr = NULL;

	if (!fdesc)
		return -EBADF;

	if (fdesc->type == DT_DIR) {
		if (whence == SEEK_SET) {
			target = offset;
		} else if (whence == SEEK_CUR) {
			if (__builtin_add_overflow((int64_t)f->pos,
					(int64_t)offset, &target))
				return -EINVAL;
		} else {
			return -EINVAL;
		}

		if ((target < 0) || (target > LONG_MAX))
			return -EINVAL;

		/* a directory position is an opaque backend cookie */
		ret = reefs_backend_seekdir(fdesc->reefd, (off_t)target);
		if (ret == 0) {
			f->pos = (off_t)target;
			return (off_t)target;
		}
		return ret;
	}

	ret = reefs_fdesc_file(f, &fdesc);
	if (ret != 0)
		return ret;

	if (mutex_lock_interruptible(&fdesc->inode->lock) != 0)
		return -EINTR;

	hdr = &fdesc->inode->hdr;

	if (whence == SEEK_SET) {
		target = offset;
	} else if (whence == SEEK_CUR) {
		if (__builtin_add_overflow((int64_t)f->pos, (int64_t)offset,
				&target)) {
			ret = -EINVAL;
			goto out;
		}
	} else if (whence == SEEK_END) {
		if (__builtin_add_overflow((int64_t)hdr->length,
				(int64_t)offset, &target)) {
			ret = -EINVAL;
			goto out;
		}
	} else {
		ret = -EINVAL;
		goto out;
	}

	if (target < 0) {
		ret = -EINVAL;
		goto out;
	}

	if ((uint64_t)target > REEFS_MAX_FILE_SIZE) {
		ret = -EFBIG;
		goto out;
	}

	f->pos = (off_t)target;
	ret = (off_t)target;

out:
	mutex_unlock(&fdesc->inode->lock);
	return ret;
}

static int reefs_ftruncate(struct file *f, off_t length)
{
	int ret = -1;
	struct reefs_fdesc *fdesc = NULL;
	struct reefs_hdr *hdr = NULL;
	struct reefs_block *block = NULL;

	if (length < 0 || length > REEFS_MAX_FILE_SIZE)
		return -EFBIG;

	ret = reefs_fdesc_file(f, &fdesc);
	if (ret != 0)
		return ret;

	if (mutex_lock_interruptible(&fdesc->inode->lock) != 0)
		return -EINTR;

	hdr = &fdesc->inode->hdr;

	if (hdr->length == (uint64_t)length)
		ret = 0;
	else if (hdr->length > (uint64_t)length)
		ret = reefs_truncate_inode(fdesc->inode, (uint64_t)length);
	else {
		block = kmalloc(sizeof(struct reefs_block));
		if (!block) {
			ret = -ENOMEM;
			goto out;
		}
		ret = reefs_fill_seekhole(fdesc, block, hdr->length, length);
		if (ret < 0)
			goto out;

		/* grow: the zero blocks first, the length that names them later */
		hdr->length = length;
		reefs_update_time(hdr, false);
		fdesc->inode->dirty = true;
		ret = 0;
	}

out:
	mutex_unlock(&fdesc->inode->lock);
	reefs_put_block(block);
	return ret;
}

static int reefs_fstat(struct file *f, struct stat *st)
{
	int ret = 0;
	struct reefs_fdesc *fdesc = f->priv;
	struct reefs_hdr *hdr = NULL;

	if (!fdesc)
		return -EBADF;

	if (!st)
		return -EINVAL;

	if (fdesc->type == DT_DIR) {
		st->st_mode = S_IFDIR;
		st->st_blocks = 1;
		st->st_blksize = sizeof(((struct reefs_block *)0)->payload);

		ret = reefs_backend_fstat(fdesc->reefd, st);
	} else {
		ret = reefs_fdesc_file(f, &fdesc);
		if (ret != 0)
			return ret;

		if (mutex_lock_interruptible(&fdesc->inode->lock) != 0)
			return -EINTR;

		hdr = &fdesc->inode->hdr;
		st->st_size = hdr->length;
		st->st_blksize = sizeof(((struct reefs_block *)0)->payload);
		st->st_blocks = fs_nrblocks(hdr->length, st->st_blksize);
		st->st_mode = S_IFREG;
		st->st_atime = hdr->atime;
		st->st_mtime = hdr->mtime;
		st->st_ctime = hdr->ctime;

		mutex_unlock(&fdesc->inode->lock);
	}

	return ret;
}

static int reefs_rename(struct file_system *pfs,
	const char *oldpath, const char *newpath)
{
	struct reefs *fs = pfs->priv;
	struct reefs_inode *dest = NULL;
	struct reefs_rename_dir *root = NULL;
	struct reefs_obj_id id;
	int ret = 0, jret = 0;

	if (!newpath || !oldpath)
		return -EINVAL;
	if (reefs_path_is_internal_file(oldpath) ||
	    reefs_path_is_internal_file(newpath))
		return -EACCES;

	root = reefs_rename_dir_alloc(oldpath, newpath);
	if (!root)
		return -ENOMEM;

	ret = reefs_ns_lock(fs);
	if (ret != 0) {
		kfree(root);
		return ret;
	}

	ret = reefs_path_identity(root->oldpath, &id);
	if (ret != 0)
		goto out;

	ret = reefs_journal_write(fs, REEFS_JOURNAL_RENAME,
			root->oldpath, root->newpath, id.type, id.file_id,
			id.version);
	if (ret != 0)
		goto out;

	ret = reefs_backend_rename(root->oldpath, root->newpath);
	if (ret != 0) {
		jret = reefs_journal_clear(fs);
		if (jret != 0)
			ret = jret;
		goto out;
	}

	if (strcmp(root->oldpath, root->newpath) != 0) {
		mutex_lock(&fs->mlock);
		dest = reefs_find_inode(fs, root->newpath);
		if (dest) {
			dest->refcnt++;
			dest->unlinked = true;
			if (dest->in_list) {
				list_del(&dest->node);
				dest->in_list = false;
			}
		}
		mutex_unlock(&fs->mlock);
		if (dest)
			reefs_put_inode(fs, dest);
	}

	ret = reefs_rename_paths(fs, root);
	root = NULL;
	if (ret != 0)
		fs->journal_pending = true;
	else
		ret = reefs_journal_clear(fs);

out:
	reefs_ns_unlock(fs);
	kfree(root);
	return ret;
}

static int reefs_lock_path(struct reefs *fs, const char *path)
{
	if (!path)
		return -EINVAL;
	if (reefs_path_is_internal_file(path))
		return -EACCES;

	return reefs_ns_lock(fs);
}

static int reefs_unlink(struct file_system *pfs, const char *path)
{
	struct reefs *fs = pfs->priv;
	struct reefs_inode *inode = NULL;
	struct reefs_obj_id id;
	bool only_ref = false;
	bool main_done = false;
	int ret = 0, jret = 0, put_ret = 0;

	ret = reefs_lock_path(fs, path);
	if (ret != 0)
		return ret;

	ret = reefs_path_identity(path, &id);
	if (ret != 0)
		goto out;

	ret = reefs_journal_write(fs, REEFS_JOURNAL_UNLINK, path, NULL,
			id.type, id.file_id, id.version);
	if (ret != 0)
		goto out;

	mutex_lock(&fs->mlock);
	inode = reefs_find_inode(fs, path);
	if (inode)
		inode->refcnt++;
	mutex_unlock(&fs->mlock);

	if (inode) {
		only_ref = (inode->refcnt == 1);
		ret = mutex_lock_interruptible(&inode->lock);
		if (ret == 0 && only_ref) {
			/* Flush before unlink so the entry is removed, not parked. */
			ret = reefs_flush_inode(inode);
			if (ret != 0)
				mutex_unlock(&inode->lock);
		}
		if (ret != 0) {
			reefs_inode_unref(fs, inode);
			inode = NULL;
			goto clear_journal;
		}

		mutex_lock(&fs->mlock);
		if (inode->in_list) {
			list_del(&inode->node);
			inode->in_list = false;
		}
		inode->unlinked = true;
		mutex_unlock(&fs->mlock);
		mutex_unlock(&inode->lock);
		if (only_ref) {
			reefs_put_inode(fs, inode);
			inode = NULL;
		}
	}

	ret = reefs_backend_unlink(path);
	if (ret == 0) {
		main_done = true;
		ret = reefs_block_table_unlink(path);
		if (ret == 0)
			ret = reefs_rpmb_unlink(path);
	} else if (inode) {
		mutex_lock(&fs->mlock);
		inode->unlinked = false;
		if (!inode->in_list) {
			list_add_tail(&inode->node, &fs->inodes);
			inode->in_list = true;
		}
		mutex_unlock(&fs->mlock);
	}

	if (inode) {
		put_ret = reefs_put_inode(fs, inode);
		if (ret == 0)
			ret = put_ret;
	}

	if (main_done && ret != 0) {
		fs->journal_pending = true;
		goto out;
	}

clear_journal:
	jret = reefs_journal_clear(fs);
	if (ret == 0)
		ret = jret;
out:
	reefs_ns_unlock(fs);
	return ret;
}

static ssize_t reefs_readdir(struct file *f,
	struct dirent *d, size_t cnt)
{
	struct reefs_fdesc *fdesc = f->priv;
	struct dirent *e = NULL;
	const char *name_end = NULL;
	ssize_t n = 0;
	size_t reclen = 0;
	bool internal_file = false;
	bool root_dir = fspath_isroot(f->path);
	size_t off = 0, used = 0, fixed = offsetof(struct dirent, d_name);

	if (!fdesc)
		return -EBADF;

	if (fdesc->type != DT_DIR)
		return -ENOTDIR;

	if (!d && cnt != 0)
		return -EINVAL;

	for (;;) {
		n = reefs_backend_readdir(fdesc->reefd, d, cnt, &f->pos);
		if (n <= 0)
			return n;

		used = 0;
		off = 0;
		/* Internal files must not appear in /ts. */
		while (off < (size_t)n) {
			e = (struct dirent *)((char *)d + off);
			reclen = e->d_reclen;
			if (reclen < fixed || off + reclen > (size_t)n)
				return -EIO;
			name_end = memchr(e->d_name, '\0', reclen - fixed);
			if (!name_end)
				return -EIO;
			internal_file = reefs_name_is_internal(e->d_name,
					name_end - e->d_name, root_dir);
			if (!internal_file) {
				if (used != off)
					memmove((char *)d + used, e, reclen);
				used += reclen;
			}
			off += reclen;
		}

		if (used != 0)
			return used;
	}
}

static int reefs_mkdir(struct file_system *pfs,
	const char *path, mode_t mode)
{
	struct reefs *fs = pfs->priv;
	int ret = 0;

	ret = reefs_lock_path(fs, path);
	if (ret != 0)
		return ret;
	ret = reefs_backend_mkdir(path, mode);
	reefs_ns_unlock(fs);
	return ret;
}

static int reefs_rmdir(struct file_system *pfs, const char *path)
{
	struct reefs *fs = pfs->priv;
	int ret = 0;

	ret = reefs_lock_path(fs, path);
	if (ret != 0)
		return ret;
	ret = reefs_backend_rmdir(path);
	reefs_ns_unlock(fs);
	return ret;
}

static const struct file_operations reefs_fops = {
	.open = reefs_open,
	.close = reefs_close,
	.read = reefs_read,
	.write = reefs_write,
	.pread = reefs_pread,
	.pwrite = reefs_pwrite,
	.mmap = NULL,
	.ioctl = NULL,
	.poll = NULL,

	.lseek = reefs_lseek,
	.ftruncate = reefs_ftruncate,
	.fstat = reefs_fstat,
	.fsync = reefs_fsync,
	.rename = reefs_rename,
	.unlink = reefs_unlink,

	.mkdir = reefs_mkdir,
	.readdir = reefs_readdir,
	.rmdir = reefs_rmdir,
};

int reefs_mount(struct file_system *pfs)
{
	struct reefs *fs = NULL;
	int ret = 0;

	fs = kzalloc(sizeof(struct reefs));
	if (!fs)
		return -ENOMEM;

	mutex_init(&fs->mlock);
	mutex_init(&fs->ns_lock);
	INIT_LIST_HEAD(&fs->inodes);
	pfs->fops = &reefs_fops;
	pfs->priv = fs;

	IMSG("reefs: files in the %s store\n", reefs_backend.name);

	/* Initialize RPMB anti-rollback protection */
	reefs_rpmb_init();

	ret = reefs_recover_journal(fs);
	if (ret != 0) {
		EMSG("reefs: journal recovery failed %d\n", ret);
		pfs->fops = NULL;
		pfs->priv = NULL;
		mutex_destroy(&fs->mlock);
		mutex_destroy(&fs->ns_lock);
		kfree(fs);
		return ret;
	}

	return 0;
}

int reefs_umount(struct file_system *pfs)
{
	struct reefs *fs = pfs->priv;
	struct reefs_inode *inode, *next;

	pfs->fops = NULL;
	pfs->priv = NULL;

	list_for_each_entry_safe(inode, next, &fs->inodes, node) {
		EMSG("reefs_umount: inode %s still active (ref=%d)\n",
			inode->path, inode->refcnt);
		list_del(&inode->node);
		inode->in_list = false;
		reefs_free_inode(inode);
	}

	mutex_destroy(&fs->mlock);
	mutex_destroy(&fs->ns_lock);

	kfree(fs);
	return 0;
}

static struct file_system reefs_fs = {
	.name = "reefs",
	.flags = FS_PROC_PREFIX,
	.mnt = {.path = "/ts"},
	.mount = reefs_mount,
	.umount = reefs_umount,
	.flush = reefs_flush,
};

static void __reefs_init(struct work *w)
{
	struct delayed_work *dw = container_of(w, struct delayed_work, w);

	if (reefs_backend_ready() && (reefs_rpmb_ready() == 0)) {
		if (reefs_generate_keys() == 0)
			fs_mount(&reefs_fs);
		kfree(dw);
	} else {
		schedule_delayed_work(dw, REEFS_PROBE_RETRY_US);
	}
}

static void __init reefs_init(void)
{
	struct delayed_work *dw = NULL;

#if defined(CONFIG_ARM)
	if (!is_security_extn_ena())
		return;
#endif

	dw = kmalloc(sizeof(*dw));
	if (!dw)
		return;

	INIT_DELAYED_WORK(dw, __reefs_init);
	schedule_delayed_work(dw, REEFS_PROBE_RETRY_US);
}

MODULE_INIT_LATE(reefs_init);
