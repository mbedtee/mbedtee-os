// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * POSIX Message Queue (based on TMPFS)
 */

#include <of.h>
#include <fs.h>
#include <tfs.h>
#include <vma.h>
#include <init.h>
#include <timer.h>
#include <ktime.h>
#include <trace.h>
#include <mqueue.h>
#include <signal.h>
#include <strmisc.h>
#include <uaccess.h>
#include <process.h>
#include <kmalloc.h>
#include <syscall.h>

#include <__pthread.h>
#include <sys/pthread.h>

/* default attributes */
#define MQ_DFT_MSGMAX		(1024)
#define MQ_DFT_MSGSIZEMAX	(65536)

/* Max attributes */
#define MQ_MSGMAX			(32768)
#define MQ_MSGSIZEMAX		(1048576)

#define MSGQ_FS_MOUNT "/msgq"

static int msgq_path_of(char *out, size_t outlen, const char *name)
{
	size_t len = 0;

	if (!out || outlen == 0 || !name)
		return -EINVAL;

	/*
	 * glibc convention: name has no leading '/'; single component that
	 * fits (over-long must fail here, else the fs lookup degrades it to
	 * ENOENT).
	 */
	while (name[len] && name[len] != '/') {
		if (len >= FS_NAME_MAX - 1)
			return -ENAMETOOLONG;
		len++;
	}

	if (len == 0 || name[len] == '/')
		return -EINVAL;

	if (snprintf(out, outlen, "%s/%s", MSGQ_FS_MOUNT, name) >= (int)outlen)
		return -ENAMETOOLONG;

	return 0;
}

static const struct file_operations msgq_fops;

struct msgq_fnode {
	struct tfs_node node;
	struct mq_attr attr;
	struct list_head msgs;
	struct list_head fds;
	/* the budget of the process that created the queue */
	struct mem_account *acct;
	struct waitqueue wq_wr;
	struct waitqueue wq_rd;
	struct sigevent evp;
	pthread_attr_t evpattr;
	pid_t evppid;
	bool evpset;
	int evp_err;
};

#define msgq_fnode_of(n) container_of(n, struct msgq_fnode, node)

struct msg_block {
	struct msg_block *next;
};

struct msg {
	struct list_head node;
	struct msg_block *blks;
	size_t size;
	unsigned int prio;
};

struct msgq_fd {
	struct list_head node;
	struct file *file;
	pid_t owner_pid;
};

static struct tfs_node *msgq_alloc_node(void)
{
	struct msgq_fnode *msgn = kzalloc(sizeof(*msgn));

	if (!msgn)
		return NULL;

	INIT_LIST_HEAD(&msgn->msgs);
	INIT_LIST_HEAD(&msgn->fds);
	waitqueue_init(&msgn->wq_rd);
	waitqueue_init(&msgn->wq_wr);
	msgn->acct = mem_acct_get(current->proc->acct);

	/* the object itself is a page of kernel memory, kept until it goes */
	if (mem_acct_charge(msgn->acct, 1) != 0) {
		mem_acct_put(msgn->acct);
		kfree(msgn);
		return NULL;
	}

	return &msgn->node;
}

static void msgq_free_msg(struct mem_account *acct, struct msg *m)
{
	struct msg_block *mb = NULL, *next = NULL;
	size_t pages = 0;

	if (!m)
		return;

	/* one page was charged for the head, and one for every block */
	pages = 1;
	mb = m->blks;
	kfree(m);

	while (mb) {
		next = mb->next;
		kfree(mb);
		mb = next;
		pages++;
	}

	mem_acct_uncharge(acct, pages);
}

static void msgq_free_node(struct tfs_node *n)
{
	struct msg *m = NULL, *_m = NULL;
	struct msgq_fd *f = NULL, *_f = NULL;
	struct msgq_fnode *msgn = msgq_fnode_of(n);

	list_for_each_entry_safe(m, _m, &msgn->msgs, node) {
		list_del(&m->node);
		msgq_free_msg(msgn->acct, m);
	}

	list_for_each_entry_safe(f, _f, &msgn->fds, node) {
		list_del(&f->node);
		file_put(f->file);
		kfree(f);
	}

	mem_acct_uncharge(msgn->acct, 1);
	mem_acct_put(msgn->acct);
	kfree(msgn);
}

static int msgq_open(struct file *f,
	mode_t, struct mq_attr *attr)
{
	int ret = -1;
	struct msgq_fnode *msgn = NULL;
	struct tfs *fs = file2tfs(f);

	tfs_lock(fs);

	ret = tfs_open(f);
	if (ret == -ENOENT) {
		/* attr only matters on create; an existing queue ignores it */
		if ((f->flags & O_CREAT) && attr &&
			((attr->mq_maxmsg > MQ_MSGMAX) ||
			(attr->mq_msgsize > MQ_MSGSIZEMAX) ||
			(attr->mq_maxmsg <= 0) ||
			(attr->mq_msgsize <= 0))) {
			ret = -EINVAL;
			goto out;
		}

		ret = tfs_create(f);
		if (ret != 0)
			goto out;

		msgn = msgq_fnode_of(f->fs_priv);
		if (attr) {
			msgn->attr.mq_maxmsg = attr->mq_maxmsg;
			msgn->attr.mq_msgsize = attr->mq_msgsize;
		} else {
			msgn->attr.mq_maxmsg = MQ_DFT_MSGMAX;
			msgn->attr.mq_msgsize = MQ_DFT_MSGSIZEMAX;
		}
	}

out:
	tfs_unlock(fs);
	return ret;
}

mqd_t mq_open(const char *name, int oflag, ...)
{
	int ret = -1;
	mode_t mode = 0;
	struct mq_attr *attr = NULL;
	char path[FS_PATH_MAX];
	va_list ap;

	ret = msgq_path_of(path, sizeof(path), name);
	if (ret != 0)
		return ret;

	if (oflag & O_CREAT) {
		va_start(ap, oflag);
		mode = va_arg(ap, mode_t);
		attr = va_arg(ap, struct mq_attr *);
		va_end(ap);
	}

	return sys_open(path, oflag, mode, attr);
}

int mq_unlink(const char *name)
{
	int ret = -1;
	char path[FS_PATH_MAX];

	ret = msgq_path_of(path, sizeof(path), name);
	if (ret != 0)
		return ret;

	return sys_unlink(path);
}

static void evp_notify(struct msgq_fnode *msgn)
{
	int ret = -1;
	struct process *proc = NULL;

	/* SIGEV_NONE: the registration is consumed with no delivery */
	if (msgn->evp.sigev_notify == SIGEV_NONE)
		return;

	proc = process_get(msgn->evppid);
	if (!proc)
		return;

	if (msgn->evp.sigev_notify == SIGEV_THREAD) {
		ret = pthread_kcreate(proc, &msgn->evpattr,
			(pthread_func_t)msgn->evp.sigev_notify_function,
			msgn->evp.sigev_value.sival_ptr);
		if (ret > 0) {
			sched_ready(ret);
		} else {
			msgn->evp_err = ret;
			msgn->evpset = false;
		}
	} else {
		ret = sigenqueue(msgn->evppid, msgn->evp.sigev_signo,
			SI_MESGQ, msgn->evp.sigev_value, false);
		if (ret < 0) {
			msgn->evp_err = ret;
			msgn->evpset = false;
		}
	}

	process_put(proc);
}


static struct msg *msgq_alloc_msg(struct mem_account *acct, size_t msg_len)
{
	struct msg *m = NULL;
	struct msg_block *mb = NULL, **prev = NULL;
	size_t nrbytes = 0;

	/* the head of a message is one page of pool, charged as it is taken */
	if (mem_acct_charge(acct, 1) != 0)
		return NULL;

	nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*m));
	m = kmalloc(nrbytes + sizeof(*m));
	if (!m) {
		mem_acct_uncharge(acct, 1);
		return NULL;
	}

	m->blks = NULL;
	prev = &m->blks;
	msg_len -= nrbytes;

	while (msg_len != 0) {
		if (mem_acct_charge(acct, 1) != 0)
			goto out;

		nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*mb));
		mb = kmalloc(nrbytes + sizeof(*mb));
		if (!mb) {
			mem_acct_uncharge(acct, 1);
			goto out;
		}
		mb->next = NULL;
		*prev = mb;
		prev = &mb->next;
		msg_len -= nrbytes;
	}

	return m;

out:
	msgq_free_msg(acct, m);
	return NULL;
}

static int msgq_write_msg(struct msg *m,
	const char *msg_ptr, size_t msg_len)
{
	size_t nrbytes = 0;
	struct msg_block *mb = NULL;

	nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*m));
	if (copy_from_caller(m + 1, msg_ptr, nrbytes) != 0)
		return -EFAULT;

	mb = m->blks;
	msg_len -= nrbytes;
	msg_ptr += nrbytes;

	while (mb) {
		nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*mb));
		if (copy_from_caller(mb + 1, msg_ptr, nrbytes) != 0)
			return -EFAULT;

		mb = mb->next;
		msg_len -= nrbytes;
		msg_ptr += nrbytes;
	}

	return 0;
}

static void msgq_insert_msg(struct msg *m,
	struct msgq_fnode *msgn)
{
	unsigned int prio = m->prio;
	struct msg *curr = NULL;

	msgn->attr.mq_curmsgs++;

	list_for_each_entry_reverse(curr, &msgn->msgs, node) {
		if (prio <= curr->prio) {
			list_add(&m->node, &curr->node);
			return;
		}
	}

	list_add(&m->node, &msgn->msgs);
}

static int mq_wr_wait(struct msgq_fnode *msgn,
	const struct timespec *abstime)
{
	int ret = 0;
	long wret = 0;
	uint64_t timeout = 0;

	wakeup(&msgn->wq_rd);

	/*
	 * if abstime == NULL, then wait infinitely
	 */
	if (abstime) {
		ret = abstime2usecs(abstime, &timeout);
		if (ret != 0)
			return ret;
		do {
			tfs_unlock_node(&msgn->node);
			wret = wait_timeout_interruptible(&msgn->wq_wr, timeout);
			tfs_lock_node(&msgn->node);

			if (wret < 0 && (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg))
				return wret;

			/* recalculate remaining timeout for retry */
			if (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg) {
				ret = abstime2usecs(abstime, &timeout);
				if (ret != 0)
					return -ETIMEDOUT;
			}
		} while (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg);
	} else {
		do {
			tfs_unlock_node(&msgn->node);
			wret = wait_interruptible(&msgn->wq_wr);
			tfs_lock_node(&msgn->node);
			if (wret == -EINTR && (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg))
				return -EINTR;
		} while (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg);
	}

	return 0;
}

int mq_timedsend(mqd_t mqdes, const char *msg_ptr, size_t msg_len,
		unsigned int msg_prio, const struct timespec *abstime)
{
	int ret = -1;
	struct file_desc *d = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;
	struct msg *m = NULL;

	if (msg_prio >= MQ_PRIO_MAX)
		return -EINVAL;

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		ret = -EBADF;
		goto outf;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	if (msg_len > msgn->attr.mq_msgsize) {
		ret = -EMSGSIZE;
		goto outf;
	}

	m = msgq_alloc_msg(msgn->acct, msg_len);
	if (!m) {
		ret = -ENOMEM;
		goto outf;
	}

	m->prio = msg_prio;
	m->size = msg_len;
	if (msgq_write_msg(m, msg_ptr, msg_len) != 0) {
		msgq_free_msg(msgn->acct, m);
		ret = -EFAULT;
		goto outf;
	}

	tfs_lock_node(n);

	if (msgn->attr.mq_curmsgs == msgn->attr.mq_maxmsg) {
		if (d->file->flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		} else {
			ret = mq_wr_wait(msgn, abstime);
			if (ret != 0)
				goto out;
		}
	}

	msgq_insert_msg(m, msgn);
	tfs_update_time(NULL, &n->mtime, &n->ctime);
	ret = 0;

	if (msgn->evpset && (msgn->attr.mq_curmsgs == 1) &&
		(list_empty(&msgn->wq_rd.list))) {
		msgn->evpset = false;
		evp_notify(msgn);
	}

out:
	tfs_unlock_node(n);
	wakeup(&msgn->wq_rd);
	if (ret != 0)
		msgq_free_msg(msgn->acct, m);
outf:
	fdesc_put(d);
	return ret;
}

static int mq_rd_wait(struct msgq_fnode *msgn,
	const struct timespec *abstime)
{
	int ret = 0;
	long wret = 0;
	uint64_t timeout = 0;

	wakeup(&msgn->wq_wr);

	/*
	 * if abstime == NULL,
	 * then wait infinitely
	 */
	if (abstime) {
		ret = abstime2usecs(abstime, &timeout);
		if (ret != 0)
			return ret;
		do {
			tfs_unlock_node(&msgn->node);
			wret = wait_timeout_interruptible(&msgn->wq_rd, timeout);
			tfs_lock_node(&msgn->node);

			if (wret < 0 && (msgn->attr.mq_curmsgs == 0))
				return wret;

			/* recalculate remaining timeout for retry */
			if (msgn->attr.mq_curmsgs == 0) {
				ret = abstime2usecs(abstime, &timeout);
				if (ret != 0)
					return -ETIMEDOUT;
			}
		} while (msgn->attr.mq_curmsgs == 0);
	} else {
		do {
			tfs_unlock_node(&msgn->node);
			wret = wait_interruptible(&msgn->wq_rd);
			tfs_lock_node(&msgn->node);
			if (wret == -EINTR && (msgn->attr.mq_curmsgs == 0))
				return -EINTR;
		} while (msgn->attr.mq_curmsgs == 0);
	}

	return 0;
}

static int msgq_read_msg(struct msg *m,
	char *msg_ptr, size_t msg_len)
{
	size_t nrbytes = 0;
	struct msg_block *mb = NULL;

	nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*m));
	if (copy_to_caller(msg_ptr, m + 1, nrbytes) != 0)
		return -EFAULT;

	mb = m->blks;
	msg_len -= nrbytes;
	msg_ptr += nrbytes;

	while (mb) {
		nrbytes = min(msg_len, (size_t)PAGE_SIZE - sizeof(*mb));
		if (copy_to_caller(msg_ptr, mb + 1, nrbytes) != 0)
			return -EFAULT;

		mb = mb->next;
		msg_len -= nrbytes;
		msg_ptr += nrbytes;
	}

	return 0;
}

ssize_t mq_timedreceive(mqd_t mqdes, char *msg_ptr,
	size_t msg_len, unsigned int *msg_prio,
	const struct timespec *abstime)
{
	ssize_t ret = -1;
	struct file_desc *d = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;
	struct msg *m = NULL;

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		ret = -EBADF;
		goto outf;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	/* short buffer ? */
	if (msg_len < msgn->attr.mq_msgsize) {
		ret = -EMSGSIZE;
		goto outf;
	}

	tfs_lock_node(n);

	if (msgn->attr.mq_curmsgs == 0) {
		if (d->file->flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		} else {
			ret = mq_rd_wait(msgn, abstime);
			if (ret != 0)
				goto out;
		}
	}

	m = list_first_entry(&msgn->msgs, struct msg, node);

	list_del(&m->node);
	msgn->attr.mq_curmsgs--;
	tfs_update_time(&n->atime, NULL, &n->ctime);
	tfs_unlock_node(n);

	if (msgq_read_msg(m, msg_ptr, m->size) != 0)
		ret = -EFAULT;
	else if (msg_prio &&
		copy_to_caller(msg_prio, &m->prio, sizeof(m->prio)) != 0)
		ret = -EFAULT;
	else
		ret = m->size;
	msgq_free_msg(msgn->acct, m);
	goto outw;

out:
	tfs_unlock_node(n);
outw:
	wakeup(&msgn->wq_wr);
outf:
	fdesc_put(d);
	return ret;
}

int mq_send(mqd_t mqdes, const char *msg_ptr,
	size_t msg_len, unsigned int msg_prio)
{
	return mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, NULL);
}

int mq_notify(mqd_t mqdes, const struct sigevent *evp)
{
	int ret = -1;
	struct file_desc *d = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;
	struct thread *curr = current;
	DECLARE_DETACHED_PTHREAD_ATTR(dattr);

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		ret = -EBADF;
		goto outf;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	tfs_lock_node(n);

	if (msgn->evpset && evp) {
		ret = -EBUSY;
		goto out;
	}
	if (msgn->evp_err != 0 && !msgn->evpset && evp) {
		ret = msgn->evp_err;
		msgn->evp_err = 0;
		goto out;
	}

	if (evp) {
		memcpy(&msgn->evp, evp, sizeof(msgn->evp));

		if (msgn->evp.sigev_notify == SIGEV_THREAD) {
			if (msgn->evp.sigev_notify_attributes) {
				memcpy(&msgn->evpattr, msgn->evp.sigev_notify_attributes,
					sizeof(msgn->evpattr));
			} else {
				memcpy(&msgn->evpattr, &dattr, sizeof(msgn->evpattr));
			}
			if (msgn->evpattr.inheritsched == PTHREAD_INHERIT_SCHED) {
				msgn->evpattr.schedpolicy = curr->tuser->policy;
				msgn->evpattr.contentionscope = curr->tuser->scope;
				msgn->evpattr.schedparam.sched_priority = curr->tuser->priority;
			}
			msgn->evpattr.detachstate = PTHREAD_CREATE_DETACHED;
		} else if (msgn->evp.sigev_notify == SIGEV_SIGNAL) {
			if (msgn->evp.sigev_signo < 1 || msgn->evp.sigev_signo >= NSIG) {
				ret = -EINVAL;
				goto out;
			}
		} else if (msgn->evp.sigev_notify == SIGEV_NONE) {
			/* null notification: registered, nothing is sent */
		} else {
			ret = -EINVAL;
			goto out;
		}
		msgn->evpset = true;
		msgn->evppid = curr->proc->id;
	} else {
		/* cancel is idempotent: POSIX allows EINVAL, 0 is the useful answer */
		msgn->evpset = false;
	}

	ret = 0;

out:
	tfs_unlock_node(n);
outf:
	fdesc_put(d);
	return ret;
}

int mq_send_fd(mqd_t mqdes, int fd)
{
	int ret = -1;
	struct file *f = NULL;
	struct file_desc *d = NULL, *src = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;
	struct msgq_fd *m = NULL;

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		ret = -EBADF;
		goto outf;
	}

	m = kmalloc(sizeof(*m));
	if (!m) {
		ret = -ENOMEM;
		goto outf;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	src = fdesc_get(fd);
	if (!src) {
		ret = -EINVAL;
		goto outf;
	}

	f = src->file;

	file_get(f);

	fdesc_put(src);

	tfs_lock_node(n);
	m->file = f;
	m->owner_pid = current->proc->id;
	list_add_tail(&m->node, &msgn->fds);
	tfs_update_time(NULL, &n->mtime, &n->ctime);
	tfs_unlock_node(n);

	wakeup(&msgn->wq_rd);
	ret = 0;

outf:
	if (ret != 0)
		kfree(m);
	fdesc_put(d);
	return ret;
}

static int mq_waitfd(struct msgq_fnode *msgn)
{
	long notif = 0;

	wakeup(&msgn->wq_wr);

	do {
		tfs_unlock_node(&msgn->node);
		notif = wait_interruptible(&msgn->wq_rd);
		tfs_lock_node(&msgn->node);
		if (notif == -EINTR)
			return -EINTR;
		if (list_empty(&msgn->fds) && notif < 0)
			return notif;
	} while (list_empty(&msgn->fds));

	return 0;
}

static int mq_fd_security_check(struct file *p)
{
	struct process *proc = NULL;

	/* only for device type */
	if (!p->dev)
		return 0;

	proc = current->proc;

	/*
	 * permission permitted
	 */
	if (strstr_token(proc->c->dev_acl, p->path, ','))
		return 0;

	return -EACCES;
}

int mq_receive_fd(mqd_t mqdes, int *pfd)
{
	int ret = -1;
	struct file_desc *d = NULL, *dst = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;
	struct msgq_fd *m = NULL;

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		ret = -EBADF;
		goto outf;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	tfs_lock_node(n);

	if (list_empty(&msgn->fds)) {
		if (d->file->flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		} else {
			ret = mq_waitfd(msgn);
			if (ret != 0)
				goto out;
		}
	}

	m = list_first_entry(&msgn->fds, struct msgq_fd, node);

	ret = mq_fd_security_check(m->file);
	if (ret != 0)
		goto out;

	ret = fdesc_dup(m->file, &dst);
	if (ret != 0)
		goto out;

	list_del(&m->node);
	file_put(m->file);
	kfree(m);
	tfs_update_time(&n->atime, NULL, &n->ctime);

	*pfd = dst->fd;
	ret = 0;

out:
	tfs_unlock_node(n);
outf:
	fdesc_put(d);
	return ret;
}

int mq_setattr(mqd_t mqdes, const struct mq_attr *mqstat,
	struct mq_attr *omqstat)
{
	struct file_desc *d = NULL;
	struct tfs_node *n = NULL;
	struct msgq_fnode *msgn = NULL;

	if (mqstat && (mqstat->mq_flags & (~O_NONBLOCK)))
		return -EINVAL;

	d = fdesc_get(mqdes);
	if (!d)
		return -EBADF;

	if (d->file->fops != &msgq_fops) {
		fdesc_put(d);
		return -EBADF;
	}

	n = d->file->fs_priv;
	msgn = msgq_fnode_of(n);

	if (omqstat) {
		memcpy(omqstat, &msgn->attr, sizeof(*omqstat));
		omqstat->mq_flags = d->file->flags & O_NONBLOCK;
	}

	if (mqstat) {
		tfs_lock_node(n);

		if (mqstat->mq_flags & O_NONBLOCK)
			d->file->flags |= O_NONBLOCK;
		else
			d->file->flags &= ~O_NONBLOCK;

		tfs_update_time(&n->atime, NULL,
			&n->ctime);

		tfs_unlock_node(n);
	}

	fdesc_put(d);
	return 0;
}

int mq_getattr(mqd_t mqdes, struct mq_attr *mqstat)
{
	return mq_setattr(mqdes, NULL, mqstat);
}

static ssize_t msgq_read(struct file *f, void *buf, size_t cnt)
{
	size_t l = 0;
	struct tfs_node *n = f->fs_priv;
	struct msgq_fnode *msgn = msgq_fnode_of(n);
	char info[128];

	if (!buf)
		return -EINVAL;

	tfs_lock_node(n);

	l = snprintf(info, sizeof(info), "MaxMsgs: %ld MaxMsgSize: %ld CurMsgs: %ld\n",
		msgn->attr.mq_maxmsg, msgn->attr.mq_msgsize, msgn->attr.mq_curmsgs);

	tfs_update_time(&n->atime, NULL, NULL);

	tfs_unlock_node(n);

	if (l >= cnt)
		return -EMSGSIZE;

	if (copy_to_caller(buf, info, l + 1) != 0)
		return -EFAULT;

	return l + 1;
}

static int msgq_fstat(struct file *f, struct stat *st)
{
	struct tfs_node *n = f->fs_priv;
	struct msgq_fnode *msgn = msgq_fnode_of(n);

	if (!st)
		return -EINVAL;

	tfs_lock_node(n);

	st->st_size = msgn->attr.mq_curmsgs;
	st->st_blksize = PAGE_SIZE;
	st->st_blocks = 0;
	tfs_fill_stat(n, st);

	tfs_unlock_node(n);
	return 0;
}

static const struct file_operations msgq_fops = {
	.open = (void *)msgq_open,
	.close = tfs_close,
	.read = msgq_read,

	.fstat = msgq_fstat,
	.unlink = tfs_unlink,
	.readdir = tfs_readdir,
	.lseek = tfs_seekdir
};

static struct tfs msgq_tfs = {
	.alloc = msgq_alloc_node,
	.free = msgq_free_node
};

static struct file_system msgq_fs = {
	/* based on the tmpfs */
	.name = "msgq",
	.mnt = {.path = MSGQ_FS_MOUNT},
	TFS_FS_OPS(&msgq_fops, &msgq_tfs),
};

static void msgq_cleanup_walk(struct tfs_node *dir, pid_t owner,
	struct list_head *tofree)
{
	struct tfs_node *n = NULL, *next = NULL;
	struct msgq_fnode *msgn = NULL;
	struct msgq_fd *f = NULL, *fn = NULL;
	bool removed = false;

	list_for_each_entry_safe(n, next, &dir->nodes, node) {
		if (n->attr & TFS_ATTR_DIR) {
			msgq_cleanup_walk(n, owner, tofree);
			continue;
		}

		msgn = msgq_fnode_of(n);
		tfs_lock_node(n);
		removed = false;
		list_for_each_entry_safe(f, fn, &msgn->fds, node) {
			if (f->owner_pid == owner) {
				list_move_tail(&f->node, tofree);
				removed = true;
			}
		}
		if (removed)
			wakeup_notify(&msgn->wq_rd, -EOWNERDEAD);
		tfs_unlock_node(n);
	}
}

static void msgq_cleanup_fds(struct process *proc)
{
	struct msgq_fd *f = NULL, *fn = NULL;
	LIST_HEAD(tofree);
	pid_t pid = 0;

	if (!proc)
		return;

	pid = proc->id;

	tfs_lock(&msgq_tfs);
	msgq_cleanup_walk(msgq_tfs.root, pid, &tofree);
	tfs_unlock(&msgq_tfs);

	list_for_each_entry_safe(f, fn, &tofree, node) {
		list_del(&f->node);
		file_put(f->file);
		kfree(f);
	}
}
DECLARE_CLEANUP(msgq_cleanup_fds);

static void __init msgq_init(void)
{
	assert(fs_mount(&msgq_fs) == 0);
}

MODULE_INIT_CORE(msgq_init);
