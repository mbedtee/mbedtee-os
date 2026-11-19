// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * SHM (POSIX shared memory) based on tmpfs
 */

#include <of.h>
#include <fs.h>
#include <vma.h>
#include <trace.h>
#include <init.h>
#include <uaccess.h>
#include <strmisc.h>
#include <kmalloc.h>
#include <page_scatter.h>

#include <tfs.h>

/*
 * shm file node based on tmpfs
 * lifecycle: create -> unlink
 */
struct shm_fnode {
	struct tfs_node node; /* tfs node */
	struct list_head pages; /* page list */
	size_t filesize;	/* real size */
	size_t nr_pages; /* page aligned size */

	struct mem_account *acct;
	/*
	 * Resume hint for sequential I/O: the page holding hint_off, so a
	 * forward read/write does not walk the list from the head every time.
	 * It must be cleared whenever pages are freed; the readers also reject
	 * an offset past nr_pages as a second line of defence.
	 */
	struct scatter_page *hint_page;
	size_t hint_off;
};

#define shm_fnode_of(n) container_of(n, struct shm_fnode, node)

static void shm_trunc_node(struct shm_fnode *fn)
{
	pages_list_free(&fn->pages, fn->nr_pages);
	mem_acct_uncharge(fn->acct, fn->nr_pages);
	fn->filesize = 0;
	fn->nr_pages = 0;
	fn->hint_page = NULL;
}

/*
 * O_TRUNC on an already existing file: drop the pages under the node
 * lock so that it cannot interleave with read/write/ftruncate.
 */
static void shm_trunc_on_open(struct file *f)
{
	int flags = f->flags;
	struct tfs_node *n = f->fs_priv;

	if (!(flags & O_ACCMODE) || !(flags & O_TRUNC))
		return;

	tfs_lock_node(n);
	shm_trunc_node(shm_fnode_of(n));
	tfs_update_time(NULL, &n->mtime, &n->ctime);
	tfs_unlock_node(n);
}

static struct tfs_node *shm_alloc_node(void)
{
	struct shm_fnode *fn = kzalloc(sizeof(*fn));

	if (!fn)
		return NULL;

	INIT_LIST_HEAD(&fn->pages);
	fn->acct = mem_acct_get(current->proc->acct);

	/* the object itself is a page of kernel memory, kept until it goes */
	if (mem_acct_charge(fn->acct, 1) != 0) {
		mem_acct_put(fn->acct);
		kfree(fn);
		return NULL;
	}

	return &fn->node;
}

static void shm_free_node(struct tfs_node *n)
{
	struct shm_fnode *fn = shm_fnode_of(n);

	shm_trunc_node(fn);
	mem_acct_uncharge(fn->acct, 1);
	mem_acct_put(fn->acct);
	kfree(fn);
}

static int shm_do_open(struct file *f, mode_t, void *)
{
	int ret = -1;
	struct tfs *fs = file2tfs(f);

	tfs_lock(fs);

	ret = tfs_open(f);
	if (ret == -ENOENT)
		ret = tfs_create(f);
	else if (ret == 0)
		shm_trunc_on_open(f);

	tfs_unlock(fs);
	return ret;
}

static ssize_t shm_read_at(struct file *f, void *buf, size_t cnt, off_t *pos)
{
	struct tfs_node *n = f->fs_priv;
	struct shm_fnode *fn = shm_fnode_of(n);
	struct scatter_page *sp = NULL;
	off_t rd_off = 0, pgoff = 0;
	size_t rd_bytes = 0, unalign = 0, remain = 0, cp_bytes = 0;
	void *va = NULL;

	if (cnt == 0)
		return 0;

	if (!buf)
		return -EINVAL;

	tfs_lock_node(n);

	if (fn->filesize <= (size_t)(*pos))
		goto out;

	remain = min(fn->filesize - (size_t)(*pos), cnt);
	if (remain == 0)
		goto out;

	sp = fn->hint_page;
	pgoff = fn->hint_off;
	if (!sp || (*pos) < pgoff || pgoff >= fn->nr_pages * PAGE_SIZE) {
		sp = list_first_entry_or_null(&fn->pages,
			struct scatter_page, node);
		pgoff = 0;
	}

	for (; sp && (&sp->node != &fn->pages); sp = list_next_entry(sp, node)) {
		pgoff += PAGE_SIZE;
		if (pgoff <= (*pos))
			continue;

		unalign = (*pos) % PAGE_SIZE;
		rd_bytes = min((size_t)PAGE_SIZE - unalign, remain);

		va = page_address(sp->page);

		cp_bytes = copy_to_user(buf + rd_off, va + unalign, rd_bytes);

		if (cp_bytes != 0) {
			if (rd_off == 0)
				rd_off = -EFAULT;
			goto out;
		}

		remain -= rd_bytes;
		rd_off += rd_bytes;
		(*pos) += rd_bytes;

		fn->hint_page = sp;
		fn->hint_off = pgoff - PAGE_SIZE;

		if (remain == 0)
			break;
	}

out:
	if (rd_off > 0)
		tfs_update_time(&n->atime, NULL, NULL);
	tfs_unlock_node(n);
	return rd_off;
}

static ssize_t shm_read(struct file *f, void *buf, size_t cnt)
{
	return shm_read_at(f, buf, cnt, &f->pos);
}

static ssize_t shm_pread(struct file *f, void *buf, size_t cnt, off_t off)
{
	off_t pos = off;

	return shm_read_at(f, buf, cnt, &pos);
}

/*
 * A growing file's gap reads as zeros: the page that holds @from is the last
 * one the file has, and a shrink keeps it whole, so its tail may still hold
 * what the smaller size cut away. Zero the part the gap exposes; the pages
 * past it are new and come zeroed.
 */
static void shm_zero_gap(struct shm_fnode *fn, size_t from, size_t to)
{
	struct scatter_page *sp = NULL;
	size_t start = from % PAGE_SIZE;
	size_t end = 0;

	if ((start == 0) || (to <= from))
		return;

	sp = list_last_entry(&fn->pages, struct scatter_page, node);

	end = to - (from - start);
	if (end > PAGE_SIZE)
		end = PAGE_SIZE;

	memset(page_address(sp->page) + start, 0, end - start);
}

static ssize_t shm_write_at(struct file *f, const void *buf, size_t cnt,
	off_t *pos, bool append)
{
	ssize_t ret = -1;
	struct tfs_node *n = f->fs_priv;
	struct shm_fnode *fn = shm_fnode_of(n);
	struct scatter_page *sp = NULL;
	off_t wr_off = 0, pgoff = 0;
	size_t wr_bytes = 0, cp_bytes = 0;
	size_t unalign = 0, remain = 0;
	size_t newpages = 0, total = 0;
	size_t keep = 0, spare = 0;
	void *va = NULL;

	if (cnt == 0)
		return 0;

	if (!buf)
		return -EINVAL;

	tfs_lock_node(n);

	if (append && (f->flags & O_APPEND))
		*pos = fn->filesize;

	/* the gap a write past the end opens reads as zeros */
	if ((*pos) > fn->filesize)
		shm_zero_gap(fn, fn->filesize, (*pos));

	/* allocate pages to cover [0, (*pos) + cnt] */
	total = roundup((*pos) + cnt, PAGE_SIZE) >> PAGE_SHIFT;
	/* the file's pages are never mapped on its behalf, so it pays for them */
	if (total > fn->nr_pages) {
		newpages = total - fn->nr_pages;

		ret = mem_acct_charge(fn->acct, newpages);
		if (ret != 0) {
			tfs_unlock_node(n);
			return ret;
		}

		ret = pages_list_alloc(&fn->pages, newpages);
		if (ret != 0) {
			mem_acct_uncharge(fn->acct, newpages);
			tfs_unlock_node(n);
			return ret;
		}
		fn->nr_pages += newpages;
	}

	remain = cnt;

	sp = fn->hint_page;
	pgoff = fn->hint_off;
	if (!sp || (*pos) < pgoff || pgoff >= fn->nr_pages * PAGE_SIZE) {
		sp = list_first_entry_or_null(&fn->pages,
			struct scatter_page, node);
		pgoff = 0;
	}

	for (; sp && (&sp->node != &fn->pages); sp = list_next_entry(sp, node)) {
		pgoff += PAGE_SIZE;
		if (pgoff <= (*pos))
			continue;

		unalign = (*pos) % PAGE_SIZE;
		wr_bytes = min((size_t)PAGE_SIZE - unalign, remain);

		va = page_address(sp->page);

		cp_bytes = copy_from_user(va + unalign, buf + wr_off, wr_bytes);

		if (cp_bytes != 0) {
			if (wr_off == 0)
				wr_off = -EFAULT;
			goto out;
		}

		remain -= wr_bytes;
		wr_off += wr_bytes;
		(*pos) += wr_bytes;

		fn->hint_page = sp;
		fn->hint_off = pgoff - PAGE_SIZE;

		if (remain == 0)
			break;
	}

out:
	if (wr_off > 0) {
		if (fn->filesize < (*pos))
			fn->filesize = (*pos);

		tfs_update_time(NULL, &n->mtime, &n->ctime);
	}

	/* the file keeps the pages its size names, whatever got as far */
	keep = roundup(fn->filesize, PAGE_SIZE) >> PAGE_SHIFT;
	if (fn->nr_pages > keep) {
		spare = fn->nr_pages - keep;
		pages_list_free(&fn->pages, spare);
		mem_acct_uncharge(fn->acct, spare);
		fn->nr_pages = keep;
		fn->hint_page = NULL;
	}
	tfs_unlock_node(n);
	return wr_off;
}

static ssize_t shm_write(struct file *f, const void *buf, size_t cnt)
{
	return shm_write_at(f, buf, cnt, &f->pos, true);
}

static ssize_t shm_pwrite(struct file *f, const void *buf, size_t cnt, off_t off)
{
	off_t pos = off;

	return shm_write_at(f, buf, cnt, &pos, false);
}

static void shm_munmap(struct vm_struct *vm)
{
	vm->private_data = NULL;
	vm->vm_ops = NULL;
}

static int shm_fault(struct vm_struct *vm,
	struct vm_fault *vf)
{
	struct tfs_node *n = NULL;
	struct shm_fnode *fn = NULL;
	struct scatter_page *sp = NULL;
	struct page *p = NULL;
	off_t pos = 0;

	if (!vm->vm_ops || !vm->private_data)
		return -EFAULT;

	n = vm->private_data;
	fn = shm_fnode_of(n);

	tfs_lock_node(n);

	if (vf->offset < (fn->nr_pages << PAGE_SHIFT)) {
		if (vf->offset > (fn->nr_pages << (PAGE_SHIFT - 1))) {
			pos = (fn->nr_pages << PAGE_SHIFT);
			list_for_each_entry_reverse(sp, &fn->pages, node) {
				pos -= PAGE_SIZE;
				if (pos == vf->offset) {
					p = sp->page;
					break;
				}
			}
		} else {
			list_for_each_entry(sp, &fn->pages, node) {
				if (pos == vf->offset) {
					p = sp->page;
					break;
				}
				pos += PAGE_SIZE;
			}
		}
	}

	vf->page = p;

	tfs_unlock_node(n);

	return p ? 0 : -EFAULT;
}

static const struct vm_operations shm_vm_ops = {
	.fault = shm_fault,
	.munmap = shm_munmap,
};

static int shm_mmap(struct file *f, struct vm_struct *vm)
{
	vm->vm_ops = &shm_vm_ops;
	vm->private_data = f->fs_priv;

	return 0;
}

static off_t shm_lseek(struct file *f, off_t off, int whence)
{
	off_t ret = -1;
	struct tfs_node *n = f->fs_priv;
	struct shm_fnode *fn = shm_fnode_of(n);

	if (n->attr & TFS_ATTR_DIR)
		return tfs_seekdir(f, off, whence);

	tfs_lock_node(n);

	if (!(n->attr & TFS_ATTR_ARC)) {
		ret = -EBADF;
		goto out;
	}

	if (whence == SEEK_CUR) {
		off += f->pos;
	} else if (whence == SEEK_END) {
		off += fn->filesize;
	} else if (whence != SEEK_SET) {
		ret = -EINVAL;
		goto out;
	}

	if ((ret = off) < 0) {
		ret = -EINVAL;
		goto out;
	}

	f->pos = ret;

out:
	tfs_unlock_node(n);
	return ret;
}

static int shm_ftruncate(struct file *f, off_t length)
{
	int ret = -1;
	struct tfs_node *n = f->fs_priv;
	struct shm_fnode *fn = shm_fnode_of(n);
	size_t needed = 0;

	if (n->attr & TFS_ATTR_DIR)
		return -EISDIR;

	if (length < 0)
		return -EFBIG;

	tfs_lock_node(n);

	needed = roundup(length, PAGE_SIZE) >> PAGE_SHIFT;

	if (length <= fn->filesize) {
		/* shrink pages */
		fn->filesize = length;
		if (fn->nr_pages > needed) {
			pages_list_free(&fn->pages, fn->nr_pages - needed);
			mem_acct_uncharge(fn->acct, fn->nr_pages - needed);
			fn->nr_pages = needed;
			fn->hint_page = NULL;
		}
	} else {
		/* the gap reads as zeros before the size names it */
		shm_zero_gap(fn, fn->filesize, length);

		/* extend pages */
		if (needed > fn->nr_pages) {
			ret = mem_acct_charge(fn->acct, needed - fn->nr_pages);
			if (ret != 0)
				goto out;

			ret = pages_list_alloc(&fn->pages,
					needed - fn->nr_pages);
			if (ret != 0) {
				mem_acct_uncharge(fn->acct, needed - fn->nr_pages);
				goto out;
			}
			fn->nr_pages = needed;
		}
		fn->filesize = length;
	}

	tfs_update_time(NULL, &n->mtime, &n->ctime);
	ret = 0;

out:
	tfs_unlock_node(n);
	return ret;
}

static int shm_fstat(struct file *f, struct stat *st)
{
	struct tfs_node *n = f->fs_priv;
	struct shm_fnode *fn = shm_fnode_of(n);

	if (!st)
		return -EINVAL;

	tfs_lock_node(n);

	if (n->attr & TFS_ATTR_DIR) {
		st->st_blocks = 1;
		st->st_size = 0;
		st->st_blksize = PAGE_SIZE;
	} else {
		st->st_blocks = fn->nr_pages;
		st->st_size = fn->filesize;
		st->st_blksize = PAGE_SIZE;
	}

	tfs_fill_stat(n, st);

	tfs_unlock_node(n);
	return 0;
}

static const struct file_operations shm_fops = {
	.open = shm_do_open,
	.close = tfs_close,
	.read = shm_read,
	.write = shm_write,
	.pread = shm_pread,
	.pwrite = shm_pwrite,
	.mmap = shm_mmap,

	.lseek = shm_lseek,
	.ftruncate = shm_ftruncate,
	.fstat = shm_fstat,
	.rename = tfs_rename,
	.unlink = tfs_unlink,

	.readdir = tfs_readdir,
	.mkdir = tfs_mkdir,
	.rmdir = tfs_rmdir,
};

/* based on the tmpfs */
static struct tfs shm_tfs = {
	.alloc = shm_alloc_node,
	.free = shm_free_node,
};

static struct file_system shm_fs = {
	/* based on the tmpfs */
	.name = "shm",
	.mnt = {.path = "/shm"},
	TFS_FS_OPS(&shm_fops, &shm_tfs),
};

static void __init shm_init(void)
{
	assert(fs_mount(&shm_fs) == 0);
}

MODULE_INIT_CORE(shm_init);
