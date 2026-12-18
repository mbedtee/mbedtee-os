// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * epoll interface
 */

#include <file.h>
#include <errno.h>
#include <kmalloc.h>
#include <uaccess.h>
#include <init.h>
#include <sys/poll.h>

#include <tfs.h>
#include <epoll.h>

#define DEFAULT_EPOLLMASK (EPOLLIN | EPOLLOUT | EPOLLRDNORM | EPOLLWRNORM)

static const struct file_operations epoll_fops;

struct epoll_fnode {
	struct tfs_node node;
	/* ready list for xfer */
	struct list_head rdlist;
	struct waitqueue wq;
	/* rbtree root */
	struct rb_node *fds;
	int refc;
	/* lock for the ready list only */
	struct spinlock lock;
};

struct epoll_item {
	/* node @ fds */
	struct rb_node node;
	/* node @ rdlist */
	struct list_head rdnode;
	/*
	 * wait queue nodes' list on this item
	 * queued by - epoll_waitq_enqueue()
 	 * protected by epoll_item->lock
	 */
	struct list_head wqnlist;
	/* @ which epoll file */
	struct epoll_fnode *epfn;
	/* @ which process */
	struct process *proc;
	/* cleanup callback called @ fdesc close */
	struct fdesc_atclose fdatc;

	/* corresponding file */
	struct file *file;

	struct epoll_event event;

	/* corresponding file's FD */
	int fd;

	struct spinlock lock;
};

struct epoll_queue {
	struct poll_table pt;
	struct epoll_item *ei;
	int errcode;
};

struct epoll_queue_node {
	struct waitqueue_node wqn;
	/* node @ wqnlist */
	struct list_head node;
};

#define epoll_fnode_of(n) container_of(n, struct epoll_fnode, node)

static inline intptr_t epi_rbfind_cmp(
	const void *fd, const struct rb_node *ref)
{
	int dst_fd = (intptr_t)fd;
	struct epoll_item *ei = rb_entry_of(ref, struct epoll_item, node);
	int ref_fd = ei->fd;

	return dst_fd < ref_fd ? -1 :
		   dst_fd > ref_fd ? 1 : 0;
}

static inline intptr_t epi_rbadd_cmp(
	const struct rb_node *n, const struct rb_node *ref)
{
	struct epoll_item *ei = rb_entry_of(n, struct epoll_item, node);
	struct epoll_item *ei_ref = rb_entry_of(ref, struct epoll_item, node);

	return ei->fd < ei_ref->fd ? -1 :
		   ei->fd > ei_ref->fd ? 1 : 0;
}

static inline struct epoll_item *epoll_find(
	struct epoll_fnode *epfn, intptr_t fd)
{
	return rb_entry(rb_find((void *)fd, epfn->fds,
		epi_rbfind_cmp), struct epoll_item, node);
}

static inline void epoll_rbadd(
	struct epoll_fnode *epfn, struct epoll_item *ei)
{
	epfn->refc++;
	rb_add(&ei->node, &epfn->fds, epi_rbadd_cmp);
}

static int epoll_item_poll(struct epoll_item *ei,
	struct poll_table *pt)
{
	int mask = DEFAULT_EPOLLMASK;
	struct file *f = ei->file;

	if (f->fops->poll)
		mask = f->fops->poll(f, pt);

	mask &= ei->event.events | EPOLLERR | EPOLLHUP;

	return mask;
}

static void epoll_wake(struct waitqueue_node *n)
{
	struct epoll_item *ei = n->priv;
	struct epoll_fnode *epfn = ei->epfn;
	unsigned long flags = 0;

	spin_lock_irqsave(&epfn->lock, flags);

	if (ei->event.events & ~EPOLLHIGHMASK) {
		if (list_empty(&ei->rdnode))
			list_add_tail(&ei->rdnode, &epfn->rdlist);

		wakeup(&epfn->wq);
	}

	spin_unlock_irqrestore(&epfn->lock, flags);
}

static void epoll_waitq_enqueue(struct file *filp,
	struct waitqueue *wq, struct poll_table *p)
{
	unsigned long flags = 0;
	struct epoll_queue *epq = container_of(p, struct epoll_queue, pt);
	struct epoll_item *ei = epq->ei;
	struct epoll_queue_node *eqn = NULL;

	eqn = kmalloc(sizeof(*eqn));
	if (!eqn) {
		epq->errcode = -ENOMEM;
		return;
	}

	spin_lock_irqsave(&ei->lock, flags);

	list_add_tail(&eqn->node, &ei->wqnlist);

	/* assert(filp == ei->fdesc->file); */

	spin_lock(&wq->lock);

	waitqueue_node_enqueue(wq, &eqn->wqn, epoll_wake, ei);

	spin_unlock(&wq->lock);

	spin_unlock_irqrestore(&ei->lock, flags);
}

static void epoll_waitq_dequeue(struct epoll_item *ei)
{
	unsigned long flags = 0;
	struct epoll_queue_node *n = NULL, *_n = NULL;
	LIST_HEAD(tmp);

	spin_lock_irqsave(&ei->lock, flags);
	list_splice_init(&ei->wqnlist, &tmp);
	spin_unlock_irqrestore(&ei->lock, flags);

	list_for_each_entry_safe(n, _n, &tmp, node) {
		list_del(&n->node);
		waitqueue_node_del_release(&n->wqn);
		kfree(n);
	}
}

static void epoll_rditem_dequeue(struct epoll_fnode *epfn,
	struct epoll_item *ei)
{
	unsigned long flags = 0;

	spin_lock_irqsave(&epfn->lock, flags);
	list_del(&ei->rdnode);
	spin_unlock_irqrestore(&epfn->lock, flags);
}

static void epoll_rditem_enqueue(struct epoll_fnode *epfn,
	struct epoll_item *ei)
{
	unsigned long flags = 0;

	spin_lock_irqsave(&epfn->lock, flags);
	if (list_empty(&ei->rdnode)) {
		list_add_tail(&ei->rdnode, &epfn->rdlist);
		wakeup(&epfn->wq);
	}
	spin_unlock_irqrestore(&epfn->lock, flags);
}

static void __epoll_del(struct epoll_fnode *epfn,
	struct epoll_item *ei)
{
	epoll_waitq_dequeue(ei);

	epoll_rditem_dequeue(epfn, ei);

	rb_del(&ei->node, &epfn->fds);

	file_put(ei->file);

	--epfn->refc;

	ei->epfn = NULL;
	ei->proc = NULL;
	ei->fd = -1;

	kfree(ei);
}

static int epoll_del(struct epoll_fnode *epfn,
	struct epoll_item *ei)
{
	if (fdesc_unregister_atclose(ei->proc, &ei->fdatc))
		__epoll_del(epfn, ei);

	return 0;
}

static void epoll_fdatc(struct fdesc_atclose *p)
{
	bool to_free = false;
	struct epoll_item *ei = container_of(p, struct epoll_item, fdatc);
	struct epoll_fnode *epfn = ei->epfn;

	tfs_lock_node(&epfn->node);

	__epoll_del(epfn, ei);

	to_free = (epfn->refc == 0);

	tfs_unlock_node(&epfn->node);

	if (to_free) {
		wakeup(&epfn->wq);
		waitqueue_flush(&epfn->wq);
		kfree(epfn);
	}
}

static int epoll_add(struct epoll_fnode *epfn,
	struct file_desc *d, struct epoll_event *evt)
{
	struct epoll_item *ei = NULL;
	struct epoll_queue epq;
	int revents = 0;

	if (!evt)
		return -EINVAL;

	if (!file_can_poll(d->file))
		return -EPERM;

	/* an instance watches at most as many fds as a process may hold */
	if (epfn->refc >= PROCESS_FD_MAX)
		return -ENOSPC;

	ei = kmalloc(sizeof(*ei));
	if (!ei)
		return -ENOMEM;

	ei->fd = d->fd;
	ei->file = d->file;
	ei->epfn = epfn;
	ei->event = *evt;
	ei->proc = current->proc;
	INIT_LIST_HEAD(&ei->rdnode);
	INIT_LIST_HEAD(&ei->wqnlist);
	rb_node_init(&ei->node);
	spin_lock_init(&ei->lock);

	file_get(ei->file);
	epoll_rbadd(epfn, ei);

	epq.ei = ei;
	epq.errcode = 0;
	epq.pt.waitfn = epoll_waitq_enqueue;
	revents = epoll_item_poll(ei, &epq.pt);

	if (epq.errcode != 0) {
		__epoll_del(epfn, ei);
		return epq.errcode;
	}

	if (revents != 0)
		epoll_rditem_enqueue(epfn, ei);

	fdesc_register_atclose(d, &ei->fdatc, epoll_fdatc);

	return 0;
}

static int epoll_modify(struct epoll_fnode *epfn,
	struct epoll_item *ei, const struct epoll_event *evt)
{
	struct poll_table pt = {NULL};

	if (!evt)
		return -EINVAL;

	ei->event = *evt;

	if (epoll_item_poll(ei, &pt))
		epoll_rditem_enqueue(epfn, ei);

	return 0;
}

int epoll_create(int size)
{
	int ret = -1;
	char path[64];

	if (size <= 0)
		return -EINVAL;

	do {
		if (snprintf(path, sizeof(path), "/epoll/%04d_%08d", current_id, rand()) >= sizeof(path))
			return -EFAULT;
		ret = sys_open(path, O_RDWR | O_CREAT | O_EXCL);
	} while (ret == -EEXIST);

	return ret;
}

int epoll_ctl(int epfd, int op, int fd,
	struct epoll_event *event)
{
	int ret = -1;
	struct tfs_node *n = NULL;
	struct epoll_fnode *epfn = NULL;
	struct epoll_item *ei = NULL;
	struct file_desc *epd = NULL, *dst = NULL;

	epd = fdesc_get(epfd);
	if (!epd)
		return -EBADF;

	if (epd->file->fops != &epoll_fops) {
		ret = -EINVAL;
		goto out;
	}

	/* get the target file descriptor */
	dst = fdesc_get(fd);
	if (!dst) {
		ret = -EBADF;
		goto out;
	}

	if (dst->file->fops == &epoll_fops) {
		ret = -EINVAL;
		goto out;
	}

	n = epd->file->fs_priv;
	epfn = epoll_fnode_of(n);

	tfs_lock_node(n);

	ei = epoll_find(epfn, fd);

	switch (op) {
	case EPOLL_CTL_ADD:
		ret = !ei ? epoll_add(epfn, dst, event) : -EEXIST;
		break;
	case EPOLL_CTL_DEL:
		ret = ei ? epoll_del(epfn, ei) : -ENOENT;
		break;
	case EPOLL_CTL_MOD:
		ret = ei ? epoll_modify(epfn, ei, event) : -ENOENT;
		break;
	default:
		ret = -EINVAL;
		break;
	}

	tfs_unlock_node(n);

out:
	fdesc_put(dst);
	fdesc_put(epd);
	return ret;
}

static int epoll_xfer_events(struct epoll_fnode *epfn,
	struct epoll_event *events, int maxevents)
{
	int revents = 0, nrevents = 0;
	struct poll_table pt = {NULL};
	unsigned long flags = 0;
	struct epoll_item *ei = NULL, *_ei = NULL;
	LIST_HEAD(rdlist);	/* ready list */

	/* use the temporary ready list */
	spin_lock_irqsave(&epfn->lock, flags);
	list_splice_init(&epfn->rdlist, &rdlist);
	spin_unlock_irqrestore(&epfn->lock, flags);

	list_for_each_entry_safe(ei, _ei, &rdlist, rdnode) {
		if (nrevents >= maxevents)
			break;

		list_del(&ei->rdnode);

		revents = epoll_item_poll(ei, &pt);
		if (revents == 0)
			continue;

		if (copy_to_caller(&events[nrevents].events, &revents,
			sizeof(events[nrevents].events)) != 0 ||
			copy_to_caller(&events[nrevents].data, &ei->event.data,
				sizeof(ei->event.data)) != 0) {
			list_add(&ei->rdnode, &rdlist);
			if (nrevents == 0)
				nrevents = -EFAULT;
			break;
		}

		if (ei->event.events & EPOLLONESHOT) {
			ei->event.events &= EPOLLHIGHMASK;
		} else if (!(ei->event.events & EPOLLET)) {
			spin_lock_irqsave(&epfn->lock, flags);
			list_add_tail(&ei->rdnode, &epfn->rdlist);
			spin_unlock_irqrestore(&epfn->lock, flags);
		}
		nrevents++;
	}

	spin_lock_irqsave(&epfn->lock, flags);
	list_splice(&rdlist, &epfn->rdlist);
	spin_unlock_irqrestore(&epfn->lock, flags);

	return nrevents;
}

int epoll_wait(int epfd, struct epoll_event *events,
		       int maxevents, int timemsecs)
{
	int ret = -1;
	long wret = 0;
	struct file_desc *epd = NULL;
	struct tfs_node *n = NULL;
	struct epoll_fnode *epfn = NULL;
	uint64_t timeusecs = (uint64_t)timemsecs * 1000;

	if (maxevents <= 0 || maxevents > EPOLL_MAXEVENTS)
		return -EINVAL;

	epd = fdesc_get(epfd);
	if (!epd)
		return -EBADF;

	if (epd->file->fops != &epoll_fops) {
		ret = -EINVAL;
		goto outf;
	}

	n = epd->file->fs_priv;
	epfn = epoll_fnode_of(n);

	tfs_lock_node(n);

	while (1) {
		ret = epoll_xfer_events(epfn, events, maxevents);
		if (ret != 0)
			break;

		if (timeusecs == 0) {
			ret = 0;
			break;
		}

		tfs_unlock_node(n);

		wret = wait_event_timeout_interruptible(&epfn->wq,
				!list_empty(&epfn->rdlist), timeusecs);

		tfs_lock_node(n);

		if (wret == -EINTR) {
			ret = -EINTR;
			break;
		}
		if (wret == 0)
			timeusecs = 0;
		else if (timemsecs == -1)
			timeusecs = INT_MAX;
	}

	tfs_unlock_node(n);

outf:
	fdesc_put(epd);
	return ret;
}

static struct tfs_node *epoll_alloc_node(void)
{
	struct epoll_fnode *epfn = kzalloc(sizeof(*epfn));

	if (!epfn)
		return NULL;

	epfn->refc = 1;
	INIT_LIST_HEAD(&epfn->rdlist);
	waitqueue_init(&epfn->wq);
	spin_lock_init(&epfn->lock);

	return &epfn->node;
}

static void epoll_free_node(struct tfs_node *n)
{
	struct epoll_item *ei = NULL, *_ei = NULL;
	struct epoll_fnode *epfn = epoll_fnode_of(n);
	bool to_free = false;

	tfs_lock_node(&epfn->node);

	/* DO NOT force to delete, may have race condition @ epoll_fdatc */
	rb_for_each_entry_safe_postorder(ei, _ei, epfn->fds, node)
		epoll_del(epfn, ei);

	to_free = (--epfn->refc == 0);

	tfs_unlock_node(&epfn->node);

	if (to_free) {
		wakeup(&epfn->wq);
		waitqueue_flush(&epfn->wq);
		kfree(epfn);
	}
}

static int epoll_open(struct file *f, mode_t, void *)
{
	int ret = -1;
	struct tfs *fs = file2tfs(f);

	tfs_lock(fs);

	ret = tfs_open(f);
	if (ret == -ENOENT)
		ret = tfs_create(f);

	tfs_unlock(fs);
	return ret;
}

static int epoll_close(struct file *f)
{
	struct tfs_node *n = f->fs_priv;
	struct tfs *fs = file2tfs(f);

	tfs_lock(fs);
	tfs_put_node(fs, n); /* close */
	tfs_put_node(fs, n); /* unlink */
	tfs_unlock(fs);

	return 0;
}

static int epoll_fstat(struct file *f, struct stat *st)
{
	struct tfs_node *n = f->fs_priv;

	if (!st)
		return -EINVAL;

	tfs_lock_node(n);

	st->st_size = 0;
	st->st_blksize = PAGE_SIZE;
	st->st_blocks = 0;
	tfs_fill_stat(n, st);

	tfs_unlock_node(n);
	return 0;
}

static const struct file_operations epoll_fops = {
	.open = epoll_open,
	.close = epoll_close,
	.poll = NULL,
	.lseek = tfs_seekdir,
	.readdir = tfs_readdir,
	.fstat = epoll_fstat,
	.unlink = tfs_unlink
};

/* based on the tmpfs */
static struct tfs epoll_tfs = {
	.alloc = epoll_alloc_node,
	.free = epoll_free_node,
};

static struct file_system epoll_fs = {
	/* based on the tmpfs */
	.name = "epoll",
	.mnt = {.path = "/epoll"},
	TFS_FS_OPS(&epoll_fops, &epoll_tfs),
};

static void __init epoll_fs_init(void)
{
	assert(fs_mount(&epoll_fs) == 0);
}

MODULE_INIT_LATE(epoll_fs_init);
