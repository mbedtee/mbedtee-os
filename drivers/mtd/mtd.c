// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * MTD framework: registration, partitions and bounds checking
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <trace.h>
#include <debugfs.h>
#include <init.h>
#include <kmalloc.h>
#include <of.h>

#include <mtd.h>
#include <volume_dev.h>

static LIST_HEAD(mtd_list);
static DECLARE_MUTEX(mtd_list_lock);

static inline bool mtd_in_range(const struct mtd_info *mtd, uint64_t from,
		size_t len)
{
	return (from <= mtd->size) && (len <= mtd->size - from);
}

static struct mtd_info *mtd_master_of(struct mtd_info *mtd)
{
	return mtd->master ? mtd->master : mtd;
}

static bool mtd_ranges_overlap(struct mtd_info *a, struct mtd_info *b)
{
	return (mtd_master_of(a) == mtd_master_of(b)) &&
		(a->offset < b->offset + b->size) &&
		(b->offset < a->offset + a->size);
}

int mtd_open(struct mtd_info *mtd, bool write)
{
	struct mtd_info *curr = NULL;

	if (!mtd)
		return -EINVAL;

	mutex_lock(&mtd_list_lock);
	if (write) {
		list_for_each_entry(curr, &mtd_list, node) {
			if (mtd_ranges_overlap(curr, mtd) &&
			    (curr->writers || curr->readers)) {
				mutex_unlock(&mtd_list_lock);
				return -EBUSY;
			}
		}
		mtd->writers++;
	} else {
		mtd->readers++;
	}
	mutex_unlock(&mtd_list_lock);

	return 0;
}

void mtd_close(struct mtd_info *mtd, bool write)
{
	if (!mtd)
		return;

	mutex_lock(&mtd_list_lock);
	if (write && mtd->writers > 0)
		mtd->writers--;
	else if (!write && mtd->readers > 0)
		mtd->readers--;
	mutex_unlock(&mtd_list_lock);
}

/* 1 all protected, 2 part of it, 0 none, or a negative errno */
static int mtd_locked(struct mtd_info *mtd, uint64_t from, size_t len)
{
	struct mtd_info *root = NULL;
	int ret = 0;

	if (!mtd || !mtd->ops)
		return -EINVAL;

	if (!mtd_in_range(mtd, from, len))
		return -EINVAL;

	if (len == 0)
		return -EINVAL;

	root = mtd_master_of(mtd);
	if (!root->ops || !root->ops->is_locked)
		return -ENOTSUP;

	mutex_lock(&root->lock);
	ret = root->ops->is_locked(root, mtd->offset + from, len);
	mutex_unlock(&root->lock);

	return ret;
}

/* add @mtd to the list and publish it; @mtd is final by this point */
static int mtd_publish(struct mtd_info *mtd, bool locked)
{
	struct mtd_info *other = NULL;
	bool all = false;

	if (!mtd->name[0] || !mtd->size || !mtd->ops)
		return -EINVAL;

	if (!mtd->erasesize || (mtd->erasesize & (mtd->erasesize - 1)))
		return -EINVAL;

	if (mtd->writesize == 0)
		mtd->writesize = 1;

	mtd->writers = 0;
	mtd->readers = 0;

	/*
	 * A partition is addressed through its master's lock; only a whole
	 * device gets one of its own, and is asked as a whole.
	 */
	if (!mtd->master) {
		mutex_init(&mtd->lock);

		all = (mtd_locked(mtd, 0, mtd->size) == 1);
	}

	/* a device that is not protected is not published at all */
	if (locked && !all) {
		EMSG("%s: not locked as the board requires\n", mtd->name);
		return -EPERM;
	}

	mutex_lock(&mtd_list_lock);

	list_for_each_entry(other, &mtd_list, node) {
		if (strcmp(other->name, mtd->name) == 0) {
			mutex_unlock(&mtd_list_lock);
			return -EEXIST;
		}
	}

	list_add_tail(&mtd->node, &mtd_list);
	mutex_unlock(&mtd_list_lock);

	IMSG("mtd: %s, %llu KiB, erase %lu, write %lu%s\n", mtd->name,
		(unsigned long long)(mtd->size >> 10),
		(unsigned long)mtd->erasesize,
		(unsigned long)mtd->writesize,
		mtd->master ? " (partition)" : "");

	/* a node that cannot be made is not a device that failed */
	if (volume_dev_add_mtd(mtd->name) != 0)
		WMSG("%s: no node under /dev\n", mtd->name);

	return 0;
}

/*
 * One partition with the numbers already known: @fstype names the board's
 * file system, @read_only clears MTD_WRITEABLE, @locked requires the medium
 * to refuse writes. The master has to be registered first.
 */
static int mtd_add_partition(struct mtd_info *master, const char *name,
		uint64_t offset, uint64_t size, const char *fstype,
		bool read_only, bool locked)
{
	int ret = 0;
	int prot = 0;
	struct mtd_info *part = NULL;

	/* a partition with no size is not one: reg = <0x0 0x0> goes nowhere */
	if (!size)
		return -EINVAL;

	/* the label becomes the mount point, a cut label would be a trap */
	if (!name[0] || strchr(name, '/') || (strcmp(name, ".") == 0) ||
			(strcmp(name, "..") == 0))
		return -EINVAL;

	if (strlen(name) >= sizeof(master->name))
		return -ENAMETOOLONG;

	if (fstype && (strlen(fstype) >= sizeof(master->fstype)))
		return -ENAMETOOLONG;

	if (master->master)
		return -EINVAL;

	if ((offset & (master->erasesize - 1)) ||
			(size & (master->erasesize - 1)))
		return -EINVAL;

	if ((offset > master->size) || (size > master->size - offset))
		return -EINVAL;

	prot = mtd_locked(master, offset, size);
	/* a partition the board requires to be locked must already be so */
	if (locked && (prot != 1)) {
		EMSG("%s: not locked as the board requires\n", name);
		return -EPERM;
	}

	part = kzalloc(sizeof(*part));
	if (!part)
		return -ENOMEM;

	strlcpy(part->name, name, sizeof(part->name));
	if (fstype)
		strlcpy(part->fstype, fstype, sizeof(part->fstype));
	part->size = size;
	part->writesize = master->writesize;
	part->erasesize = master->erasesize;
	part->flags = master->flags;

	/*
	 * A protected window makes the partition read-only too: its writes
	 * would be dropped silently, and one that only reaches into the
	 * window counts as well - part of it cannot carry a file system.
	 */
	if (read_only || (prot >= 1))
		part->flags &= ~MTD_WRITEABLE;

	part->ops = master->ops;
	part->master = master;
	part->offset = offset;

	ret = mtd_publish(part, false);
	if (ret != 0) {
		kfree(part);
		return ret;
	}

	return 0;
}

/* the properties of one storage node, and whether the board locks it */
static int mtd_props_from_node(struct mtd_info *mtd, struct device_node *dn,
		bool *locked)
{
	const char *fstype = of_get_property(dn, "fstype", NULL);

	if (fstype && (strlen(fstype) >= sizeof(mtd->fstype)))
		return -ENAMETOOLONG;

	if (fstype)
		strlcpy(mtd->fstype, fstype, sizeof(mtd->fstype));

	if (of_property_read_bool(dn, "read-only"))
		mtd->flags &= ~MTD_WRITEABLE;

	/* "locked" is only claimed here; mtd_publish() checks it */
	*locked = of_property_read_bool(dn, "locked");
	if (*locked)
		mtd->flags &= ~MTD_WRITEABLE;

	return 0;
}

/* the children of @dn as partitions of @master */
static void mtd_add_partitions(struct mtd_info *master, struct device_node *dn)
{
	int ret = 0;
	struct device_node *part = NULL;
	const char *label = NULL;
	const char *fstype = NULL;

	/*
	 * The partitions sit in a container of their own,
	 *
	 *	flash@0 {
	 *		partitions {
	 *			compatible = "fixed-partitions";
	 *			partition@0 { label = "..."; reg = <...>; };
	 *		};
	 *	};
	 *
	 * A flash that lists them as its own children (the older shape) is
	 * taken as well.
	 */
	for_each_compatible_child_of_node(dn, part, "fixed-partitions")
		break;

	if (part)
		dn = part;

	for_each_child_of_node(dn, part) {
		unsigned long offset = 0;
		size_t size = 0;

		label = of_get_property(part, "label", NULL);
		if (!label || !label[0])
			continue;

		ret = of_parse_io_resource(part, 0, &offset, &size);
		if (ret != 0) {
			WMSG("%s: partition %s has no valid reg\n",
				master->name, label);
			continue;
		}

		fstype = of_get_property(part, "fstype", NULL);

		ret = mtd_add_partition(master, label, offset, size, fstype,
			of_property_read_bool(part, "read-only"),
			of_property_read_bool(part, "locked"));
		if (ret != 0)
			WMSG("%s: partition %s rejected: %d\n",
				master->name, label, ret);
	}
}

int mtd_device_register(struct mtd_info *mtd, struct device_node *dn)
{
	int ret = 0;
	bool locked = false;

	if (!mtd)
		return -EINVAL;

	/*
	 * Board properties go in before publishing, so nothing outside sees
	 * a half-configured device.
	 */
	if (dn) {
		ret = mtd_props_from_node(mtd, dn, &locked);
		if (ret != 0)
			return ret;
	}

	ret = mtd_publish(mtd, locked);
	if (ret != 0)
		return ret;

	if (dn)
		mtd_add_partitions(mtd, dn);

	/*
	 * The part's own protection comes last, after the partitions took
	 * their own view of it.
	 */
	if (mtd_locked(mtd, 0, mtd->size) >= 1)
		mtd->flags &= ~MTD_WRITEABLE;

	return 0;
}

struct mtd_info *mtd_by_name(const char *name)
{
	struct mtd_info *mtd = NULL;

	if (!name)
		return NULL;

	mutex_lock(&mtd_list_lock);

	list_for_each_entry(mtd, &mtd_list, node) {
		if (strcmp(mtd->name, name) == 0) {
			mutex_unlock(&mtd_list_lock);
			return mtd;
		}
	}

	mutex_unlock(&mtd_list_lock);

	return NULL;
}

struct mtd_info *mtd_next(struct mtd_info *from)
{
	bool found = !from;
	struct mtd_info *mtd = NULL;

	mutex_lock(&mtd_list_lock);

	list_for_each_entry(mtd, &mtd_list, node) {
		if (found) {
			mutex_unlock(&mtd_list_lock);
			return mtd;
		}

		if (mtd == from)
			found = true;
	}

	mutex_unlock(&mtd_list_lock);

	return NULL;
}

bool mtd_has_partitions(const struct mtd_info *master)
{
	bool found = false;
	struct mtd_info *mtd = NULL;

	if (!master)
		return false;

	mutex_lock(&mtd_list_lock);
	list_for_each_entry(mtd, &mtd_list, node) {
		if (mtd->master == master) {
			found = true;
			break;
		}
	}
	mutex_unlock(&mtd_list_lock);

	return found;
}

int mtd_read(struct mtd_info *mtd, uint64_t from, void *buf, size_t len)
{
	int ret = 0;
	struct mtd_info *root = NULL;

	if (!mtd || !mtd->ops || !mtd->ops->read)
		return -EINVAL;

	if (!buf && len)
		return -EINVAL;

	if (!mtd_in_range(mtd, from, len))
		return -EINVAL;

	if (len == 0)
		return 0;

	root = mtd_master_of(mtd);

	mutex_lock(&root->lock);
	ret = root->ops->read(root, mtd->offset + from, buf, len);
	mutex_unlock(&root->lock);

	return ret;
}

int mtd_write(struct mtd_info *mtd, uint64_t to, const void *buf,
		size_t len)
{
	int ret = 0;
	struct mtd_info *root = NULL;

	if (!mtd || !mtd->ops || !mtd->ops->write)
		return -EINVAL;

	if (!(mtd->flags & MTD_WRITEABLE))
		return -EROFS;

	if (!buf && len)
		return -EINVAL;

	if (!mtd_in_range(mtd, to, len))
		return -EINVAL;

	if (len == 0)
		return 0;

	root = mtd_master_of(mtd);

	mutex_lock(&root->lock);
	ret = root->ops->write(root, mtd->offset + to, buf, len);
	mutex_unlock(&root->lock);

	return ret;
}

int mtd_erase(struct mtd_info *mtd, uint64_t addr, size_t len)
{
	int ret = 0;
	struct mtd_info *root = NULL;

	if (!mtd || !mtd->ops || !mtd->ops->erase)
		return -EINVAL;

	if (!(mtd->flags & MTD_WRITEABLE))
		return -EROFS;

	if ((addr & (mtd->erasesize - 1)) || (len & (mtd->erasesize - 1)))
		return -EINVAL;

	if (!mtd_in_range(mtd, addr, len))
		return -EINVAL;

	if (len == 0)
		return 0;

	root = mtd_master_of(mtd);

	mutex_lock(&root->lock);
	ret = root->ops->erase(root, mtd->offset + addr, len);
	mutex_unlock(&root->lock);

	return ret;
}

int mtd_sync(struct mtd_info *mtd)
{
	int ret = 0;
	struct mtd_info *root = NULL;

	if (!mtd)
		return -EINVAL;

	root = mtd_master_of(mtd);
	if (!root->ops || !root->ops->sync)
		return 0;

	mutex_lock(&root->lock);
	ret = root->ops->sync(root);
	mutex_unlock(&root->lock);

	return ret;
}

/* whether the medium refuses the whole of a range, as mtd.h describes */
int mtd_is_locked(struct mtd_info *mtd, uint64_t from, size_t len)
{
	int ret = mtd_locked(mtd, from, len);

	if (ret < 0)
		return ret;

	/* only a range that is protected as a whole is locked */
	return (ret == 1);
}

#if defined(CONFIG_DEBUGFS)

/*
 * One row per storage, in the shape the mount table uses: fixed-width
 * columns, the device a partition lives on spelled out with its offset.
 * A partition shows the erase block of its master, because they share it.
 */
static int mtd_debugfs_read(struct debugfs_file *d)
{
	struct mtd_info *mtd = NULL;
	char size[32], dev[STORAGE_NAME_MAX + 24];

	debugfs_printf(d, "%-12s%11s %6s %5s %-4s %-9s%s\n", "Name", "Size",
		"Erase", "Write", "Mode", "Fstype", "Device");

	mutex_lock(&mtd_list_lock);

	list_for_each_entry(mtd, &mtd_list, node) {
		snprintf(size, sizeof(size), "%llu KiB",
			(unsigned long long)(mtd->size >> 10));

		if (mtd->master)
			snprintf(dev, sizeof(dev), "%s@0x%llx",
				mtd->master->name, (unsigned long long)mtd->offset);
		else
			strlcpy(dev, "-", sizeof(dev));

		debugfs_printf(d, "%-12s%11s %6lu %5lu %-4s %-9s%s\n",
			mtd->name, size, (unsigned long)mtd->erasesize,
			(unsigned long)mtd->writesize,
			(mtd->flags & MTD_WRITEABLE) ? "rw" : "ro",
			mtd->fstype[0] ? mtd->fstype : "-", dev);
	}

	mutex_unlock(&mtd_list_lock);

	return 0;
}

static const struct debugfs_fops mtd_debugfs_ops = {
	.read = mtd_debugfs_read,
};

static void __init mtd_debugfs_init(void)
{
	debugfs_create("/mtd", &mtd_debugfs_ops);
}
MODULE_INIT_POST(mtd_debugfs_init);

#endif /* CONFIG_DEBUGFS */
