// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * REEFS Anti-Rollback Protection via RPMB
 */

#include <fs.h>
#include <file.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <trace.h>
#include <string.h>
#include <strmisc.h>

#include <mbedcrypto/sha256.h>
#include <mbedtee_memcmp.h>

#include <reefs_backend.h>

#include "reefs_rpmb.h"

#if defined(CONFIG_REEFS_ANTIROLLBACK_RPMB)

/* RPMBFS keeps a 168-byte filename buffer, including the terminator. */
#define REEFS_RPMB_FILENAME_MAX 167
#define REEFS_RPMB_PREFIX	REEFS_BACKEND_NAMESPACE "/"
#define RPMB_PATH_MAX (sizeof("/rpmb/") + REEFS_RPMB_FILENAME_MAX)

static int reefs_rpmb_check_mount(void)
{
	struct file_system *fs = fs_get_exact("/rpmb");

	if (!fs)
		return -ENODEV;
	fs_put(fs);
	return 0;
}

int reefs_rpmb_ready(void)
{
	return reefs_rpmb_check_mount();
}

/* Use a SHA-256 name when the REEFS path cannot fit RPMBFS's filename limit. */
static int reefs_rpmb_path(char *out, size_t outlen, const char *reefs_path)
{
	const char *rel = reefs_path;
	unsigned char digest[32];
	char hex[65];
	int ret = 0;
	size_t rel_len = 0;

	if (*rel == '/')
		rel++;
	rel_len = strlen(rel);
	if (rel_len > 0 && rel[rel_len - 1] == '/')
		rel_len--;

	if (sizeof(REEFS_RPMB_PREFIX) - 1 + rel_len <= REEFS_RPMB_FILENAME_MAX) {
		ret = snprintf(out, outlen, "/rpmb/" REEFS_RPMB_PREFIX "%.*s",
				(int)rel_len, rel);
		if (ret < 0 || (size_t)ret >= outlen)
			return -ENAMETOOLONG;
		DMSG("reefs_rpmb_path %s\n", out);
		return 0;
	}

	mbedcrypto_sha256_digest((const uint8_t *)rel, rel_len, digest, 0);
	bin_to_hex(hex, digest, sizeof(digest));

	ret = snprintf(out, outlen, "/rpmb/" REEFS_RPMB_PREFIX "%s", hex);
	if (ret < 0 || (size_t)ret >= outlen)
		return -ENAMETOOLONG;

	DMSG("reefs_rpmb_path %s\n", out);
	return 0;
}

static int reefs_rpmb_target(const char *path, char *out, size_t outlen)
{
	int ret = reefs_rpmb_check_mount();

	if (ret != 0)
		return ret;

	return reefs_rpmb_path(out, outlen, path);
}

/*
 * Nothing to set up: each access opens its mirror through the fs layer.
 * Mounting reefs calls this once to say the mirror is in use.
 */
int reefs_rpmb_init(void)
{
	IMSG("REEFS RPMB anti-rollback initialized\n");
	return 0;
}

/*
 * Load header from RPMB for recovery.
 * Called when REE header is corrupted or unreadable.
 */
int reefs_rpmb_load_hdr(const char *path, struct reefs_hdr *hdr)
{
	char rpmb_path[RPMB_PATH_MAX];
	int fd = 0, ret = 0;
	ssize_t n = 0;

	ret = reefs_rpmb_target(path, rpmb_path, sizeof(rpmb_path));
	if (ret != 0)
		return ret;

	fd = sys_open(rpmb_path, O_RDONLY);
	if (fd < 0)
		return fd;

	n = sys_read(fd, hdr, sizeof(struct reefs_hdr));
	sys_close(fd);

	if (n != sizeof(struct reefs_hdr)) {
		EMSG("RPMB load failed for %s: %zd\n", rpmb_path, n);
		return (n < 0) ? n : -EIO;
	}

	IMSG("RPMB header loaded for recovery: %s\n", path);
	return 0;
}

/*
 * Write header to RPMB using pre-built rpmb_path.
 * Opens without O_TRUNC so that if sys_write fails (e.g. ENOMEM),
 * the old RPMB record is preserved rather than destroyed.
 */
static int reefs_rpmb_write_hdr(const char *rpmb_path,
	const struct reefs_hdr *hdr)
{
	int fd = 0;
	ssize_t n = 0;

	fd = sys_open(rpmb_path, O_WRONLY | O_CREAT, 0600);
	if (fd < 0) {
		EMSG("RPMB open failed for %s: %d\n", rpmb_path, fd);
		return fd;
	}

	n = sys_write(fd, hdr, sizeof(struct reefs_hdr));

	sys_close(fd);

	if (n != sizeof(struct reefs_hdr)) {
		EMSG("RPMB write failed for %s: %zd\n", rpmb_path, n);
		return (n < 0) ? n : -EIO;
	}

	return 0;
}

/*
 * Store full header to RPMB after successful write.
 * This enables both anti-rollback protection and potential recovery.
 */
int reefs_rpmb_store_hdr(const char *path, const struct reefs_hdr *hdr)
{
	char rpmb_path[RPMB_PATH_MAX];
	int ret = 0;

	ret = reefs_rpmb_target(path, rpmb_path, sizeof(rpmb_path));
	if (ret != 0)
		return ret;

	return reefs_rpmb_write_hdr(rpmb_path, hdr);
}

/*
 * Verify REE header against RPMB mirror
 * Returns 0 if OK, -EBADMSG if rollback detected
 */
int reefs_rpmb_verify_hdr(const char *path, const struct reefs_hdr *hdr)
{
	char rpmb_path[RPMB_PATH_MAX];
	struct reefs_hdr rpmb_hdr;
	int fd = 0, ret = 0;
	ssize_t n = 0;

	ret = reefs_rpmb_target(path, rpmb_path, sizeof(rpmb_path));
	if (ret != 0)
		return ret;

	fd = sys_open(rpmb_path, O_RDONLY);
	if (fd < 0) {
		if (fd == -ENOENT) {
			EMSG("REEFS RPMB mirror missing for %s\n", path);
			return -ENOENT;
		}
		return fd;
	}

	n = sys_read(fd, &rpmb_hdr, sizeof(rpmb_hdr));
	sys_close(fd);
	if (n < 0) {
		EMSG("RPMB read error for %s: %zd\n", rpmb_path, n);
		ret = n;
		goto out;
	}

	if (n != sizeof(rpmb_hdr)) {
		EMSG("RPMB record corrupted for %s (read %zd != %zu)\n",
			rpmb_path, n, sizeof(rpmb_hdr));
		ret = -EBADMSG;
		goto out;
	}

	if (mbedtee_memcmp(hdr->file_id, rpmb_hdr.file_id,
			sizeof(hdr->file_id)) != 0 ||
	    mbedtee_memcmp(hdr->path_hash, rpmb_hdr.path_hash,
			sizeof(hdr->path_hash)) != 0) {
		EMSG("REEFS RPMB identity mismatch for %s\n", path);
		ret = -EBADMSG;
		goto out;
	}

	/* Anti-rollback check: REE version must not be less than RPMB version */
	if (hdr->version < rpmb_hdr.version) {
		EMSG("REEFS rollback detected: %s version %llu < RPMB %llu\n",
			path, (unsigned long long)hdr->version,
			(unsigned long long)rpmb_hdr.version);
		ret = -EBADMSG;
		goto out;
	}

	/* Same version: every authenticated field must match. */
	if (hdr->version == rpmb_hdr.version) {
		if (mbedtee_memcmp(hdr, &rpmb_hdr, sizeof(*hdr)) != 0) {
			EMSG("REEFS RPMB header mismatch for %s\n", path);
			ret = -EBADMSG;
		}
		goto out;
	}

	/* A newer authenticated header whose mirror missed a crash. */
	DMSG("REEFS version advanced: %s version %llu > RPMB %llu, syncing\n",
		path, (unsigned long long)hdr->version,
		(unsigned long long)rpmb_hdr.version);
	ret = reefs_rpmb_write_hdr(rpmb_path, hdr);

out:
	mbedcrypto_zeroize(&rpmb_hdr, sizeof(rpmb_hdr));
	return ret;
}

/*
 * Unlink RPMB mirror on file deletion
 */
int reefs_rpmb_unlink(const char *path)
{
	int ret = 0;
	char rpmb_path[RPMB_PATH_MAX];

	ret = reefs_rpmb_target(path, rpmb_path, sizeof(rpmb_path));
	if (ret != 0)
		return ret;

	ret = sys_unlink(rpmb_path);
	if (ret < 0 && ret != -ENOENT) {
		EMSG("RPMB unlink failed for %s: %d\n", rpmb_path, ret);
		return ret;
	}

	return 0;
}

/*
 * Rename RPMB mirror
 */
int reefs_rpmb_rename(const char *oldpath, const char *newpath)
{
	int ret = 0;
	char old_rpmb[RPMB_PATH_MAX];
	char new_rpmb[RPMB_PATH_MAX];

	ret = reefs_rpmb_target(oldpath, old_rpmb, sizeof(old_rpmb));
	if (ret != 0)
		return ret;

	ret = reefs_rpmb_target(newpath, new_rpmb, sizeof(new_rpmb));
	if (ret != 0)
		return ret;

	ret = sys_rename(old_rpmb, new_rpmb);
	if (ret < 0 && ret != -ENOENT) {
		EMSG("RPMB rename failed %s -> %s: %d\n", old_rpmb, new_rpmb, ret);
		return ret;
	}

	return 0;
}

#endif
