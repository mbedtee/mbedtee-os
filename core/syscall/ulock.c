// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * syscall for user-mutex wait/wakeup
 */

#include <errno.h>
#include <trace.h>
#include <atomic.h>
#include <strings.h>
#include <wait.h>
#include <kmalloc.h>
#include <uaccess.h>
#include <thread.h>
#include <thread_info.h>
#include <sched.h>
#include <mutex.h>
#include <__pthread.h>

#include "ulock.h"

struct ulock_wait {
	struct atomic_num *l;
	void *key;
};

static int __writer_locked(struct thread *curr,
	struct ulock_wait *uw, pid_t *owner)
{
	int val = 0, wrval = 0;
	struct atomic_num *l = uw->l;

	do {
		if (atomic_compare_set(l, &val, PTHREAD_LOCK_WRLOCK))
			return true;

		/*
		 * val isn't 0, so increase the number of waiters and go
	 	 * to sleep.
		 * Reaching here means the lock may be held by another
		 * writer or by readers, but the condition may change at
		 * this critical moment, so make sure of it.
		 */
		while (val != 0) {
			if (!(val & PTHREAD_LOCK_WAITER)) {
				wrval = val | PTHREAD_LOCK_WAITER;
				if (!atomic_compare_set(l, &val, wrval))
					continue;
			}

			/* raise even when another waiter set the bit first,
			 * or a later higher one waits behind a low owner */
			if (*owner) {
				sched_set_wait_owner(curr->sched, *owner);
				sched_inherit_prio(curr->sched, *owner);
				*owner = 0;
			}

			return false;
		}
	} while (val == 0);

	return false;
}

static int __reader_locked(struct ulock_wait *uw)
{
	int val = 0, rdval = 0;
	struct atomic_num *l = uw->l;

	while ((val & PTHREAD_LOCK_WRLOCK) == 0) {
		rdval = (val + PTHREAD_LOCK_READER) | PTHREAD_LOCK_RDLOCK;
		if (atomic_compare_set(l, &val, rdval))
			return true;

		/*
		 * Reaching here means the lock may be held by a writer,
		 * so increase the number of waiters and prepare to wait.
		 * The condition may change at this critical moment, so
		 * make sure of it.
		 */
		while (val & PTHREAD_LOCK_WRLOCK) {
			if (val & PTHREAD_LOCK_WAITER)
				return false;

			rdval = val | PTHREAD_LOCK_WAITER;
			if (atomic_compare_set(l, &val, rdval))
				return false;
		}
	}

	return false;
}

static int __wait_writer_lock(struct thread *t,
	struct ulock_wait *uw, pid_t *owner, uint64_t usecs)
{
	int ret = 0;
	long remain = 0;
	struct waitqueue *wq = &t->proc->wq;

	__pthread_leave_critical(t->tuser);

	/*
	 * if timeout == 0, then wait infinitely
	 */
	if (usecs == 0) {
		ret = wait_event_priv_interruptible(wq,
				__writer_locked(t, uw, owner), uw->key);
		ret = (ret != -EINTR) ? 0 : ret;
	} else {
		remain = wait_event_timeout_priv_interruptible(wq,
				__writer_locked(t, uw, owner), usecs, uw->key);
		ret = (remain > 0) ? 0 : (remain == 0) ? -ETIMEDOUT : remain;
	}

	sched_set_wait_owner(t->sched, 0);

	__pthread_enter_critical(t->tuser);

	return ret;
}

static int __wait_reader_lock(struct thread *t,
	struct ulock_wait *uw, uint64_t usecs)
{
	int ret = 0;
	long remain = 0;
	struct waitqueue *wq = &t->proc->wq;

	__pthread_leave_critical(t->tuser);

	/*
	 * if timeout == 0, then wait infinitely
	 */
	if (usecs == 0) {
		ret = wait_event_priv_interruptible(wq,
				__reader_locked(uw), uw->key);
		ret = (ret != -EINTR) ? 0 : ret;
	} else {
		remain = wait_event_timeout_priv_interruptible(wq,
				__reader_locked(uw), usecs, uw->key);
		ret = (remain > 0) ? 0 : (remain == 0) ? -ETIMEDOUT : remain;
	}

	__pthread_enter_critical(t->tuser);

	return ret;
}

/*
 * reader waiting
 */
long do_syscall_wait_rdlock(struct thread_ctx *regs)
{
	uint32_t *ulock = (void *)regs->r[ARG_REG + 1];
	long timeout = regs->r[ARG_REG + 2];
	struct ulock_wait uw = {0};
	unsigned long pa = 0;
	long ret = 0;

	if ((long)ulock & (sizeof(uint32_t) - 1))
		return -EFAULT;

	if (pin_user_pages(ulock, 1, PG_RW, true, &pa) != 0)
		return -EFAULT;

	uw.l = (struct atomic_num *)((char *)phys_to_virt(pa) +
		((unsigned long)ulock & ~PAGE_MASK));
	uw.key = ulock;

	local_irq_disable();

	ret = __wait_reader_lock(current, &uw, timeout);

	unpin_user_pages(&pa, 1);
	return ret;
}

/*
 * writer waiting
 */
long do_syscall_wait_wrlock(struct thread_ctx *regs)
{
	uint32_t *ulock = (void *)regs->r[ARG_REG + 1];
	pid_t owner = regs->r[ARG_REG + 2];
	long timeout = regs->r[ARG_REG + 3];
	struct ulock_wait uw = {0};
	unsigned long pa = 0;
	long ret = 0;

	if ((long)ulock & (sizeof(uint32_t) - 1))
		return -EFAULT;

	if (pin_user_pages(ulock, 1, PG_RW, true, &pa) != 0)
		return -EFAULT;

	uw.l = (struct atomic_num *)((char *)phys_to_virt(pa) +
		((unsigned long)ulock & ~PAGE_MASK));
	uw.key = ulock;

	local_irq_disable();

	ret = __wait_writer_lock(current, &uw, &owner, timeout);

	unpin_user_pages(&pa, 1);
	return ret;
}

long do_syscall_wake_lock(struct thread_ctx *regs)
{
	void *ulock = (void *)regs->r[ARG_REG + 1];
	long floor = regs->r[ARG_REG + 2];

	/* a negative floor keeps the one the kernel already knows */
	if ((floor > SCHED_PRIO_MAX) ||
		((floor > SCHED_PRIO_USER_MAX) && !current->proc->c->privilege))
		return -EINVAL;

	if (ulock) {
		if (!user_range_ok(ulock, sizeof(uint32_t)))
			return -EFAULT;
		__wakeup(&current->proc->wq, ulock);
	}

	if (floor >= 0)
		mutex_apply_floor(current, floor);

	return 0;
}
