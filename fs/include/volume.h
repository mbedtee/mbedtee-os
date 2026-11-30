/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Volumes: the storage a file system lives on
 */

#ifndef _VOLUME_H
#define _VOLUME_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/*
 * A volume is byte-addressable storage: RAM, a block device, an encrypted
 * wrapper, an MTD device. A file system works on one through these calls.
 *
 * Nothing here is locked or range-checked: the one mount that owns the volume
 * serializes its calls, and fs_volume_read() and friends have already checked
 * @capacity.
 */
struct fs_volume;

struct fs_volume_ops {
	int (*read)(struct fs_volume *vol, uint64_t off, void *buf, size_t len);
	int (*write)(struct fs_volume *vol, uint64_t off, const void *buf,
			size_t len);
	/* erase a run of erase blocks, for a flash file system */
	int (*erase)(struct fs_volume *vol, uint64_t off, size_t len);
	/* hardware block protection, read only; NULL when there is none */
	int (*is_locked)(struct fs_volume *vol, uint64_t off, size_t len);
	int (*sync)(struct fs_volume *vol);
	/* release what the constructor below allocated, may be NULL */
	void (*destroy)(struct fs_volume *vol);
};

struct fs_volume {
	const struct fs_volume_ops *ops;
	void *ctx;		/* private to the backend */
	uint64_t capacity;	/* bytes */
	uint32_t erasesize;	/* smallest erase block, 0 when not flash */
	uint32_t blksize;	/* the unit the storage moves, for display */
	bool writable;		/* a write here is not refused as read-only */
	int err;		/* first write-back error, reported once */
};

/*
 * A write-back that failed is a property of the volume, not of the FS that
 * noticed it: the first one is kept, so umount, suspend or fsync can report
 * it whatever file system is on top.
 *
 * The window that failed is still marked clean, so the medium can be left
 * behind what the FS believes it has; that gap needs journalling, not a flag.
 */
static inline void fs_volume_set_err(struct fs_volume *vol, int err)
{
	if (vol && (err < 0) && (vol->err == 0))
		vol->err = err;
}

/*
 * The error the volume recorded, cleared as it is taken, so one failure is
 * reported by exactly one caller: the innermost one that has a value to
 * return. @fallback is what a caller above that one has to go on.
 */
static inline int fs_volume_take_err(struct fs_volume *vol, int fallback)
{
	int err = vol ? vol->err : 0;

	if (vol)
		vol->err = 0;

	return err != 0 ? err : fallback;
}

/*
 * The constructors fill in a volume the caller owns; fs_volume_destroy()
 * undoes any of them. @write asks for the writer/reader slot on a disk, or
 * for a writable flash; a volume nobody asked to write refuses writes.
 */
int fs_volume_ram(struct fs_volume *vol, void *addr, size_t size, bool write);
int fs_volume_bdev(struct fs_volume *vol, const char *name, bool write);
int fs_volume_mtd(struct fs_volume *vol, const char *name, bool write);
void fs_volume_destroy(struct fs_volume *vol);

int fs_volume_read(struct fs_volume *vol, uint64_t off, void *buf, size_t len);
int fs_volume_write(struct fs_volume *vol, uint64_t off, const void *buf,
		size_t len);

/* erase a run of erase blocks from a flash backed volume */
int fs_volume_erase(struct fs_volume *vol, uint64_t off, size_t len);

/* 1 when the medium refuses the whole range, 0 when some can be written */
int fs_volume_is_locked(struct fs_volume *vol, uint64_t off, size_t len);

/* flush the backend and report a latched error once */
int fs_volume_sync(struct fs_volume *vol);

struct file_system;

/*
 * Build the volume a mount declared: the source in its flags picks the
 * constructor and the parameters come from the mount itself, so neither the
 * framework nor a file system has to know which storages exist. A medium that
 * cannot take a write makes the mount read-only, whoever asked for it.
 */
int fs_volume_setup(struct file_system *fs);

/*
 * Mount @tmpl once per storage this build offers, at /<name>: each copy gets
 * that mount point and device filled in, the callbacks and flags come from
 * @tmpl.
 *
 * Which storages there are, and that a build with the key material offers the
 * encrypted device instead of the disk, is decided in volume.c. A storage
 * that fails is reported and the rest still get theirs.
 */
void fs_volume_mount_all(const struct file_system *tmpl);

#ifdef __cplusplus
}
#endif

#endif /* _VOLUME_H */
