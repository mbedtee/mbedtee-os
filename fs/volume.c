// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Volumes: one byte-addressable interface over RAM, a block device or MTD.
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <kmalloc.h>
#include <trace.h>
#include <volume.h>
#include <fs.h>

#if defined(CONFIG_BLK)
#include <block.h>
#endif

#if defined(CONFIG_MTD)
#include <mtd.h>
#endif

/* every transfer has to stay inside the volume */
static inline bool vol_in_range(const struct fs_volume *vol, uint64_t off,
		size_t len)
{
	return (off <= vol->capacity) && (len <= vol->capacity - off);
}

/* ---- a plain image in RAM ----------------------------------------- */

static int ram_vol_read(struct fs_volume *vol, uint64_t off, void *buf,
		size_t len)
{
	memcpy(buf, (char *)vol->ctx + off, len);

	return 0;
}

static int ram_vol_write(struct fs_volume *vol, uint64_t off,
		const void *buf, size_t len)
{
	memcpy((char *)vol->ctx + off, buf, len);

	return 0;
}

/* a RAM image is its own storage, there is nothing to push out */
static const struct fs_volume_ops ram_volume_ops = {
	.read = ram_vol_read,
	.write = ram_vol_write,
};

int fs_volume_ram(struct fs_volume *vol, void *addr, size_t size, bool write)
{
	if (!vol || !addr || !size)
		return -EINVAL;

	memset(vol, 0, sizeof(*vol));

	vol->ops = &ram_volume_ops;
	vol->ctx = addr;
	vol->capacity = size;
	vol->erasesize = 0;
	vol->blksize = 1;
	vol->writable = write;

	return 0;
}

/* ---- a block device ----------------------------------------------- */

#if defined(CONFIG_BLK)

/*
 * The device hands out blocks, usually bigger than a FAT sector, so one block
 * is kept aside: a run of sector sized accesses inside it then costs one read
 * and one write instead of a read-modify-write per sector.
 */
struct blk_volume {
	struct block_device *bd;
	char *cache;		/* the one block below, also the RMW buffer */
	uint64_t cache_lba;
	bool cache_valid;
	bool cache_dirty;
	bool holds_reader;	/* opened with the reader slot */
};

static int blk_vol_flush_block(struct blk_volume *bvol)
{
	int ret = 0;

	if (!bvol->cache_dirty)
		return 0;

	ret = blk_write(bvol->bd, bvol->cache_lba, bvol->cache, 1);
	if (ret != 0) {
		/*
		 * The bytes are gone: do not hand the stale block out again
		 * and do not try to write this buffer a second time. The error
		 * itself is reported once, by whoever asked for the flush.
		 */
		bvol->cache_valid = false;
		bvol->cache_dirty = false;
		return ret;
	}

	bvol->cache_dirty = false;

	return 0;
}

/* make @lba the cached block, writing back what was there before */
static int blk_vol_load(struct blk_volume *bvol, uint64_t lba)
{
	int ret = 0;

	if (bvol->cache_valid && (bvol->cache_lba == lba))
		return 0;

	ret = blk_vol_flush_block(bvol);
	if (ret != 0)
		return ret;

	bvol->cache_valid = false;

	ret = blk_read(bvol->bd, lba, bvol->cache, 1);
	if (ret != 0)
		return ret;

	bvol->cache_lba = lba;
	bvol->cache_valid = true;

	return 0;
}

/* transfer @len bytes at @pos, split at block boundaries when needed */
static int blk_vol_xfer(struct blk_volume *bvol, uint64_t pos, char *buf,
		size_t len, bool write)
{
	struct block_device *bd = bvol->bd;
	size_t mask = bd->blk_size - 1;
	size_t chunk = 0, done = 0;
	int ret = 0;

	if (len == 0)
		return 0;

	/* whole blocks: write back the cache and pass the request through */
	if (((pos | len) & mask) == 0) {
		uint64_t lba = pos >> bd->blk_shift;
		uint64_t nblk = len >> bd->blk_shift;

		ret = blk_vol_flush_block(bvol);
		if (ret != 0)
			return ret;

		/*
		 * The request bypassed the cache; the flush above put back
		 * whatever was dirty, so dropping the copy loses nothing.
		 */
		if (bvol->cache_valid && (bvol->cache_lba >= lba) &&
				(bvol->cache_lba - lba < nblk))
			bvol->cache_valid = false;

		if (write)
			return blk_write(bd, lba, buf, nblk);

		return blk_read(bd, lba, buf, nblk);
	}

	while (done < len) {
		uint64_t lba = (pos + done) >> bd->blk_shift;
		size_t boff = (pos + done) & mask;
		size_t room = bd->blk_size - boff;

		chunk = (len - done < room) ? (len - done) : room;

		ret = blk_vol_load(bvol, lba);
		if (ret != 0)
			return ret;

		if (write) {
			memcpy(bvol->cache + boff, buf + done, chunk);
			bvol->cache_dirty = true;
		} else {
			memcpy(buf + done, bvol->cache + boff, chunk);
		}

		done += chunk;
	}

	return 0;
}

static int blk_vol_read(struct fs_volume *vol, uint64_t off, void *buf,
		size_t len)
{
	return blk_vol_xfer(vol->ctx, off, buf, len, false);
}

static int blk_vol_write(struct fs_volume *vol, uint64_t off,
		const void *buf, size_t len)
{
	return blk_vol_xfer(vol->ctx, off, (char *)buf, len, true);
}

static int blk_vol_sync(struct fs_volume *vol)
{
	struct blk_volume *bvol = vol->ctx;
	int ret = 0;

	ret = blk_vol_flush_block(bvol);
	if (ret != 0)
		return ret;

	return blk_flush(bvol->bd);
}

static void blk_vol_destroy(struct fs_volume *vol)
{
	struct blk_volume *bvol = vol->ctx;

	if (!bvol)
		return;

	/* the volume goes away, give the device its cached block */
	blk_vol_flush_block(bvol);
	kfree(bvol->cache);
	/* give the device back the slot this volume took */
	blkdev_put(bvol->bd, !bvol->holds_reader);
	kfree(bvol);

	vol->ctx = NULL;
}

static const struct fs_volume_ops blk_volume_ops = {
	.read = blk_vol_read,
	.write = blk_vol_write,
	.sync = blk_vol_sync,
	.destroy = blk_vol_destroy,
};

int fs_volume_bdev(struct fs_volume *vol, const char *name, bool write)
{
	struct block_device *bd = NULL;
	struct blk_volume *bvol = NULL;
	uint64_t capacity = 0;

	if (!vol || !name)
		return -EINVAL;

	bd = blkdev_open(name, write);
	if (!bd)
		return -ENODEV;

	capacity = (uint64_t)bd->nr_blocks << bd->blk_shift;

	bvol = kzalloc(sizeof(struct blk_volume));
	if (!bvol) {
		blkdev_put(bd, write);
		return -ENOMEM;
	}

	bvol->cache = kmalloc(bd->blk_size);
	if (!bvol->cache) {
		kfree(bvol);
		blkdev_put(bd, write);
		return -ENOMEM;
	}

	bvol->bd = bd;
	bvol->holds_reader = !write;

	/* nothing of the previous volume may survive, @vol belongs to us */
	memset(vol, 0, sizeof(*vol));

	vol->ops = &blk_volume_ops;
	vol->ctx = bvol;
	vol->capacity = capacity;
	vol->erasesize = 0;
	vol->blksize = bd->blk_size;
	/* a device that announced read-only stays one for a write open */
	vol->writable = write && !bd->read_only;

	return 0;
}

#else /* !CONFIG_BLK */

int fs_volume_bdev(struct fs_volume *vol, const char *name, bool write)
{
	return -ENODEV;
}

#endif /* CONFIG_BLK */

#if defined(CONFIG_BLK) || defined(CONFIG_MTD)
/*
 * One mount of @tmpl, named after the storage, with mount and path on the
 * heap (FS_MNT_ALLOC). @ro mounts read-only.
 */
static int fs_volume_mount_storage(const struct file_system *tmpl,
		const char *name, bool ro)
{
	struct file_system *fs = NULL;
	char *dir = NULL;
	size_t len = 0;
	int ret = 0;

	/* the mount point is the storage name with a '/' in front of it */
	len = strlen(name) + 2;
	dir = kmalloc(len);
	fs = kmalloc(sizeof(*fs));
	if (!dir || !fs) {
		ret = -ENOMEM;
		goto out;
	}

	snprintf(dir, len, "/%s", name);

	/* the copy brings the callbacks and the flags, the rest is here */
	*fs = *tmpl;
	fs->mnt.path = dir;
	fs->mnt.dev = name;
	fs->flags |= FS_MNT_ALLOC;
	if (ro)
		fs->flags |= FS_RO;

	ret = fs_mount(fs);
	if (ret == 0)
		return 0;

out:
	kfree(fs);
	kfree(dir);

	return ret;
}
#endif /* CONFIG_BLK || CONFIG_MTD */

/*
 * Walk the storages of the kind this build offers; each file system type
 * answers which of them are its own.
 */
#if defined(CONFIG_BLK)
static void fs_volume_mount_bdevs(const struct file_system *tmpl)
{
	struct block_device *bd = NULL;
	int ret = 0;

	for_each_blkdev(bd) {
		/* a mount uses the encrypted device when there is a key */
		if (blkdev_is_encrypted(bd) != IS_ENABLED(CONFIG_BLK_CRYPTO))
			continue;

		ret = fs_volume_mount_storage(tmpl, bd->name, bd->read_only);
		if (ret != 0)
			WMSG("/%s not mounted: %d\n", bd->name, ret);
	}
}
#else
static void fs_volume_mount_bdevs(const struct file_system *tmpl) {}
#endif

#if defined(CONFIG_MTD)
static void fs_volume_mount_mtds(const struct file_system *tmpl)
{
	struct mtd_info *mtd = NULL;
	int ret = 0;

	for (mtd = mtd_next(NULL); mtd; mtd = mtd_next(mtd)) {
		/*
		 * A partition is a mount. A master is a mount only when it
		 * has no partitions (a flash that the device tree exposes
		 * as one whole device).
		 */
		if (!mtd->master && mtd_has_partitions(mtd))
			continue;

		/*
		 * What a storage holds is the board's, spelled in its fstype
		 * property. Trying every file system in turn would say the
		 * same thing with a WMSG per mismatch.
		 */
		if (!mtd->fstype[0] || (strcmp(mtd->fstype, tmpl->name) != 0))
			continue;

		/* a medium that cannot be written is mounted read-only */
		ret = fs_volume_mount_storage(tmpl, mtd->name,
				!(mtd->flags & MTD_WRITEABLE));
		if (ret != 0)
			WMSG("/%s not mounted: %d\n", mtd->name, ret);
	}
}
#else
static void fs_volume_mount_mtds(const struct file_system *tmpl) {}
#endif

void fs_volume_mount_all(const struct file_system *tmpl)
{
	if (!tmpl || !tmpl->mount)
		return;

	switch (fs_source(tmpl)) {
	case FS_SRC_BDEV:
		fs_volume_mount_bdevs(tmpl);
		break;

	case FS_SRC_MTD:
		fs_volume_mount_mtds(tmpl);
		break;

	default:
		break;
	}
}

/* ---- an MTD device or partition ----------------------------------- */

#if defined(CONFIG_MTD)

static int mtd_vol_read(struct fs_volume *vol, uint64_t off, void *buf,
		size_t len)
{
	return mtd_read(vol->ctx, off, buf, len);
}

static int mtd_vol_write(struct fs_volume *vol, uint64_t off,
		const void *buf, size_t len)
{
	return mtd_write(vol->ctx, off, buf, len);
}

static int mtd_vol_erase(struct fs_volume *vol, uint64_t off, size_t len)
{
	return mtd_erase(vol->ctx, off, len);
}

static int mtd_vol_is_locked(struct fs_volume *vol, uint64_t off, size_t len)
{
	return mtd_is_locked(vol->ctx, off, len);
}

static int mtd_vol_sync(struct fs_volume *vol)
{
	return mtd_sync(vol->ctx);
}

static const struct fs_volume_ops mtd_volume_ops = {
	.read = mtd_vol_read,
	.write = mtd_vol_write,
	.erase = mtd_vol_erase,
	.is_locked = mtd_vol_is_locked,
	.sync = mtd_vol_sync,
};

int fs_volume_mtd(struct fs_volume *vol, const char *name, bool write)
{
	struct mtd_info *mtd = NULL;

	if (!vol || !name)
		return -EINVAL;

	mtd = mtd_by_name(name);
	if (!mtd)
		return -ENODEV;

	memset(vol, 0, sizeof(*vol));

	/*
	 * An MTD device lives for good, so the volume borrows it: there is
	 * nothing to allocate and nothing to release.
	 */
	vol->ops = &mtd_volume_ops;
	vol->ctx = mtd;
	vol->capacity = mtd->size;
	vol->erasesize = mtd->erasesize;
	vol->blksize = mtd->writesize;
	vol->writable = write && (mtd->flags & MTD_WRITEABLE);

	return 0;
}

#else /* !CONFIG_MTD */

int fs_volume_mtd(struct fs_volume *vol, const char *name, bool write)
{
	return -ENODEV;
}

#endif /* CONFIG_MTD */

void fs_volume_destroy(struct fs_volume *vol)
{
	if (!vol || !vol->ops)
		return;

	if (vol->ops->destroy)
		vol->ops->destroy(vol);

	memset(vol, 0, sizeof(*vol));
}

int fs_volume_setup(struct file_system *fs)
{
	int ret = 0;

	if (!fs)
		return -EINVAL;

	/* what the mount asked for; the medium has its say below */
	switch (fs_source(fs)) {
	case FS_SRC_RAM:
		ret = fs_volume_ram(&fs->mnt.vol, fs->mnt.addr, fs->mnt.size,
				!(fs->flags & FS_RO));
		break;

	case FS_SRC_BDEV:
		ret = fs_volume_bdev(&fs->mnt.vol, fs->mnt.dev,
				!(fs->flags & FS_RO));
		break;

	case FS_SRC_MTD:
		ret = fs_volume_mtd(&fs->mnt.vol, fs->mnt.dev,
				!(fs->flags & FS_RO));
		break;

	case FS_SRC_NONE:
		break;

	default:
		return -EINVAL;
	}

	/*
	 * The medium has the last word: a read-only disk or a protected
	 * partition makes the mount read-only however the caller asked.
	 */
	if ((ret == 0) && (fs_source(fs) != FS_SRC_NONE) &&
			!fs->mnt.vol.writable)
		fs->flags |= FS_RO;

	return ret;
}

int fs_volume_sync(struct fs_volume *vol)
{
	int latched = 0, synced = 0;

	if (!vol)
		return -EINVAL;

	/* an earlier write-back error outranks the one this flush hit */
	latched = fs_volume_take_err(vol, 0);

	if (vol->ops && vol->ops->sync)
		synced = vol->ops->sync(vol);

	return latched ? latched : synced;
}

int fs_volume_read(struct fs_volume *vol, uint64_t off, void *buf, size_t len)
{
	if (!vol || !vol->ops || !vol->ops->read)
		return -EINVAL;

	if (!vol_in_range(vol, off, len))
		return -EINVAL;

	return vol->ops->read(vol, off, buf, len);
}

int fs_volume_write(struct fs_volume *vol, uint64_t off, const void *buf,
		size_t len)
{
	if (!vol || !vol->ops || !vol->ops->write)
		return -EINVAL;

	/* one place answers for every backend: a reader cannot write */
	if (!vol->writable)
		return -EROFS;

	if (!vol_in_range(vol, off, len))
		return -EINVAL;

	return vol->ops->write(vol, off, buf, len);
}

int fs_volume_erase(struct fs_volume *vol, uint64_t off, size_t len)
{
	if (!vol || !vol->ops)
		return -EINVAL;

	/* a block device has nothing to erase */
	if (!vol->ops->erase)
		return -ENOTSUP;

	if (!vol->writable)
		return -EROFS;

	if (!vol_in_range(vol, off, len))
		return -EINVAL;

	return vol->ops->erase(vol, off, len);
}

int fs_volume_is_locked(struct fs_volume *vol, uint64_t off, size_t len)
{
	if (!vol || !vol->ops)
		return -EINVAL;

	if (!vol->ops->is_locked)
		return -ENOTSUP;

	if (!vol_in_range(vol, off, len))
		return -EINVAL;

	return vol->ops->is_locked(vol, off, len);
}
