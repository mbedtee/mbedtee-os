/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS Anti-Rollback Protection via RPMB
 *
 * Design: Each REEFS file's header is mirrored to RPMB.
 *
 * On file open: compare identity and the whole header with the RPMB baseline
 * On file write: update both REE and RPMB headers
 * On file delete: remove RPMB mirror
 *
 * This provides hardware-backed anti-rollback protection:
 * - RPMB writes are protected by hardware write counter
 * - Attacker cannot replace the REE file with an older or different header
 *   because the RPMB baseline still holds the authenticated one
 *
 * Recovery: If REE header is corrupted, RPMB header can be
 * used to recover the file's encryption key.
 */

#ifndef _REEFS_RPMB_H
#define _REEFS_RPMB_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#define REEFS_HDR_MAGIC		0x31465352u	/* "RFS1" */

/*
 * REEFS header, authenticated as one GCM record. file_id binds data blocks;
 * path_hash binds the current path; root authenticates the block table.
 */
struct reefs_hdr {
	uint32_t magic;
	uint32_t block_table_slot;
	uint64_t length;
	uint64_t version;
	uint64_t atime;
	uint64_t mtime;
	uint64_t ctime;
	/* GCM aad (APP uuid) */
	unsigned char uuid[16];
	/* immutable identity of this file */
	unsigned char file_id[16];
	/* SHA-256 of the REEFS path inside the mount */
	unsigned char path_hash[32];
	/* unique nonce for this header encryption */
	unsigned char nonce[16];
	/* SHA-256 root over the block table entries (nonce and block slot) */
	unsigned char root[32];
	/* GCM tag of the authenticated fields and key */
	unsigned char tag[16];
	/* file key, encrypted in place */
	unsigned char key[16];
};

#if defined(CONFIG_REEFS_ANTIROLLBACK_RPMB)

/*
 * Initialize RPMB protection
 * Called during REEFS mount
 */
int reefs_rpmb_init(void);

/* Return 0 when the RPMB filesystem is mounted at /rpmb. */
int reefs_rpmb_ready(void);

/*
 * Store header to RPMB after successful write
 * Called after reefs_update_hdr()
 */
int reefs_rpmb_store_hdr(const char *path, const struct reefs_hdr *hdr);

/*
 * Load header from RPMB (for recovery)
 * Returns 0 on success, -ENOENT if no RPMB record exists
 */
int reefs_rpmb_load_hdr(const char *path, struct reefs_hdr *hdr);

/*
 * Verify REE header against RPMB mirror
 * Returns 0 if OK, -EBADMSG if rollback detected
 * Called after reefs_read_hdr()
 */
int reefs_rpmb_verify_hdr(const char *path, const struct reefs_hdr *hdr);

/*
 * Unlink RPMB mirror on file deletion
 * Called on unlink
 */
int reefs_rpmb_unlink(const char *path);

/*
 * Rename RPMB mirror
 * Called on rename
 */
int reefs_rpmb_rename(const char *oldpath, const char *newpath);

#else /* !CONFIG_REEFS_ANTIROLLBACK_RPMB */

static inline int reefs_rpmb_init(void) { return 0; }
static inline int reefs_rpmb_ready(void) { return 0; }
static inline int reefs_rpmb_store_hdr(const char *p, const struct reefs_hdr *h)
{ return 0; }
static inline int reefs_rpmb_load_hdr(const char *p, struct reefs_hdr *h)
{ return -ENOENT; }
static inline int reefs_rpmb_verify_hdr(const char *p, const struct reefs_hdr *h)
{ return 0; }
static inline int reefs_rpmb_unlink(const char *p) { return 0; }
static inline int reefs_rpmb_rename(const char *o, const char *n) { return 0; }
#endif /* CONFIG_REEFS_ANTIROLLBACK_RPMB */

#ifdef __cplusplus
}
#endif
#endif /* _REEFS_RPMB_H */
