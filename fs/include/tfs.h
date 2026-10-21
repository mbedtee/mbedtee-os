/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * TMPFS
 */

#ifndef _TMP_FS_H
#define _TMP_FS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <fs.h>

#define TFS_ATTR_RO			0x01
#define TFS_ATTR_VOL		0x08
#define TFS_ATTR_DIR		0x10
#define TFS_ATTR_ARC		0x20

#define tfs_lock(fs) mutex_lock(&((fs)->lock))
#define tfs_unlock(fs) mutex_unlock(&((fs)->lock))

#define tfs_lock_node(n) mutex_lock(&((n)->lock))
#define tfs_unlock_node(n) mutex_unlock(&((n)->lock))

/*
 * Each file or directory's information structure
 */
struct tfs_node {
	/* current reference counter */
	int refc;
	short attr;
	/* idx @ its directory */
	unsigned long idx;

	/* head of its nodes (for directory only) */
	struct list_head nodes;
	/* node in its directory */
	struct list_head node;
	/* @ which directory */
	struct tfs_node *parent;

	/* name of this node */
	char *name;

	struct mutex lock;

	/* information of the owner */
	struct process_config *owner;

	time_t atime; /* time of last access */
	time_t mtime; /* time of last modification */
	time_t ctime; /* time of last status change */
};

struct tfs {
	/* node allocation for each fs instance */
	struct tfs_node *(*alloc)(void);
	void (*free)(struct tfs_node *n);

	struct mutex lock;

	struct tfs_node *root;
};

struct tfs_node *tfs_get_node(struct tfs *fs, const char *p);
void tfs_put_node(struct tfs *fs, struct tfs_node *n);
int tfs_make_node(struct tfs *fs, const char *p,
	struct tfs_node **ppn, int isdir);

/*
 * Open paths for the tfs-backed pseudo filesystems.
 * The caller must hold fs->lock.
 *
 * tfs_open()   looks f->path up, -ENOENT if it does not exist
 * tfs_create() creates f->path and opens it
 */
int tfs_open(struct file *f);
int tfs_create(struct file *f);

/*
 * Standard file_operations for the tfs-backed pseudo filesystems.
 * They take fs->lock internally.
 */
int tfs_close(struct file *f);
int tfs_unlink(struct file_system *pfs, const char *path);
int tfs_mkdir(struct file_system *pfs, const char *path, mode_t mode);
int tfs_rmdir(struct file_system *pfs, const char *path);
int tfs_rename(struct file_system *pfs, const char *oldpath,
	const char *newpath);
off_t tfs_seekdir(struct file *f, off_t off, int whence);
ssize_t tfs_readdir(struct file *f, struct dirent *d, size_t cnt);

/* fill the stat fields shared by all tfs-backed fstat() implementations */
void tfs_fill_stat(struct tfs_node *n, struct stat *st);

/*
 * IPC ownership check applied to every node access:
 * only the owner, a privileged process, or a peer granted in the
 * owner's ipc_acl may pass.
 */
int tfs_check(struct tfs_node *n);

int tfs_mount(struct file_system *fs);
int tfs_umount(struct file_system *fs);

/* path handling for the private per-process namespace */
int tfs_getpath(struct file_path *p);
void tfs_putpath(struct file_path *p);

/*
 * Everything a tfs-backed filesystem installs in struct file_system:
 *
 *	static struct tfs xxx_tfs = {...};
 *	static const struct file_operations xxx_fops = {...};
 *	static struct file_system xxx_fs = {
 *		.name = "xxx",
 *		.mnt = {...},
 *		TFS_FS_OPS(&xxx_fops, &xxx_tfs),
 *	};
 */
#define TFS_FS_OPS(_fops, _tfs)		\
	.mount = tfs_mount,			\
	.umount = tfs_umount,			\
	.getpath = tfs_getpath,			\
	.putpath = tfs_putpath,			\
	.fops = (_fops),			\
	.priv = (_tfs)

static inline struct tfs *file2tfs(struct file *f)
{
	return f->fs->priv;
}

#define tfs_update_time fs_update_time

#ifdef __cplusplus
}
#endif

#endif
