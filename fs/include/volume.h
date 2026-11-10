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
 * A volume is byte addressable storage: a RAM image, a block device, an
 * encrypted wrapper around either. A file system works on one through these
 * calls and knows nothing else about it.
 *
 * Nothing here is locked: a volume belongs to the one mount that owns it,
 * and that mount serializes its calls. That is what lets a backend keep
 * state between them, one cached block or one staged record.
 */
struct fs_volume;

struct fs_volume_ops {
	int (*read)(struct fs_volume *vol, uint64_t off, void *buf, size_t len);
	int (*write)(struct fs_volume *vol, uint64_t off, const void *buf,
			size_t len);
	int (*sync)(struct fs_volume *vol);
	/* release what the constructor below allocated, may be NULL */
	void (*destroy)(struct fs_volume *vol);
};

struct fs_volume {
	const struct fs_volume_ops *ops;
	void *ctx;		/* private to the backend */
	uint64_t capacity;	/* bytes */
	uint64_t off;		/* where the volume starts in the backend */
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
 * Both constructors fill in a volume the caller owns. The RAM one needs only
 * the image; the block one also needs a live device and the heap for its
 * cached block. Return 0 or a negative errno, and fs_volume_destroy() undoes
 * either. There is no get to pair with: a volume is not reference counted.
 */
int fs_volume_ram(struct fs_volume *vol, void *addr, size_t size);
int fs_volume_bdev(struct fs_volume *vol, const char *name, uint64_t off);
void fs_volume_destroy(struct fs_volume *vol);

/*
 * Flush the backend and report what went wrong, including an error a file
 * system recorded earlier. Taking it is what keeps one failure from being
 * logged twice.
 */
int fs_volume_sync(struct fs_volume *vol);

struct file_system;

/*
 * Build the volume a mount declared: the source in its flags picks the
 * constructor and the parameters come from the mount itself, so neither the
 * framework nor a file system has to know which storages exist.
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
