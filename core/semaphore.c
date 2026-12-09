// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Semaphore implementation
 */

#include <defs.h>
#include <errno.h>
#include <trace.h>
#include <lockdep.h>
#include <interrupt.h>
#include <ksemaphore.h>

void sema_init(struct semaphore *s, unsigned int limit)
{
	if (!s || limit == 0)
		return;

	s->limit = limit;
	s->lock = LOCKVAL_INIT(limit);
	spin_lock_init(&s->slock);
	waitqueue_init(&s->wq);
}

void down(struct semaphore *s)
{
	unsigned long flags = 0;

	if (!s)
		return;

	spin_lock_irqsave(&s->slock, flags);

	do {
		if (smp_load_acquire(&s->lock.val) == 0) {
			spin_unlock(&s->slock);
			wait_event(&s->wq, smp_load_acquire(&s->lock.val) > 0);
			spin_lock(&s->slock);
		}
	} while (arch_semaphore_acquire(&s->lock));

	spin_unlock_irqrestore(&s->slock, flags);
}

int down_interruptible(struct semaphore *s)
{
	unsigned long flags = 0;
	long wret = 0;

	if (!s)
		return -EINVAL;

	spin_lock_irqsave(&s->slock, flags);

	do {
		if (smp_load_acquire(&s->lock.val) == 0) {
			spin_unlock(&s->slock);
			wret = wait_event_interruptible(&s->wq,
				smp_load_acquire(&s->lock.val) > 0);
			spin_lock(&s->slock);

			if (wret == -EINTR && smp_load_acquire(&s->lock.val) == 0) {
				spin_unlock_irqrestore(&s->slock, flags);
				return -EINTR;
			}
		}
	} while (arch_semaphore_acquire(&s->lock));

	spin_unlock_irqrestore(&s->slock, flags);
	return 0;
}

void up(struct semaphore *s)
{
	unsigned long flags = 0;

	if (!s)
		return;

	spin_lock_irqsave(&s->slock, flags);

	while (arch_semaphore_release(&s->lock, &s->limit))
		;

	wakeup(&s->wq);

	spin_unlock_irqrestore(&s->slock, flags);
}

/*
 * down_trylock - try to acquire the semaphore, without waiting
 * @sem: the semaphore to be acquired
 *
 * Returns 0 if the semaphore has been acquired successfully
 * or 1 if it cannot be acquired.
 */
int down_trylock(struct semaphore *s)
{
	unsigned long flags = 0;
	int ret = 1;

	if (!s)
		return -EINVAL;

	spin_lock_irqsave(&s->slock, flags);

	if (smp_load_acquire(&s->lock.val) != 0 &&
		likely(arch_semaphore_acquire(&s->lock) == 0))
		ret = 0;

	spin_unlock_irqrestore(&s->slock, flags);

	return ret;
}
