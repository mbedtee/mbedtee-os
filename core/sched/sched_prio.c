// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * handling the priority of the threads
 */

#include <defs.h>
#include <sched.h>
#include "sched_priv.h"
#include "sched_list.h"

#define SCHED_PI_DEPTH	8

int sched_prio(void *s)
{
	struct sched *sp = s;

	if (!sp)
		return 0;

	return max(sp->prio, sp->priority);
}

/*
 * @prio comes back as the value @id now runs at, which is what the
 * next hop inherits.
 */
static pid_t sched_raise_one(pid_t id, int *prio)
{
	unsigned long flags = 0;
	struct sched_priv *sp = NULL;
	struct sched *dst = NULL;
	pid_t next = 0;

	dst = sched_get_lock(id, &flags);
	if (!dst)
		return 0;

	sp = dst->sp;
	spin_lock(&sp->lock);

	if (*prio < dst->priority)
		*prio = dst->priority;
	if (*prio > dst->prio)
		sched_change_prio(sp, dst, *prio);

	/* a thread that woke has its wait_owner cleared: stop the chain */
	if (dst->state == SCHED_WAITING)
		next = dst->wait_owner;

	spin_unlock(&sp->lock);
	sched_put_lock(dst, flags);

	return next;
}

int sched_boost_prio(pid_t id, int prio)
{
	int depth = 0;

	/* the depth limit stops a cycle in the lock graph */
	while (id && (depth++ < SCHED_PI_DEPTH))
		id = sched_raise_one(id, &prio);

	return 0;
}

void sched_set_wait_owner(void *s, pid_t id)
{
	struct sched *sp = s;

	if (sp)
		sp->wait_owner = id;
}

/*
 * Two floors meet here: one only user space knows, one only the
 * kernel.  The larger wins, so neither party can lower the other.
 */
int sched_apply_floor(pid_t id, int user_floor, int kernel_floor)
{
	unsigned long flags = 0;
	struct sched_priv *sp = NULL;
	struct sched *dst = NULL;
	int floor = 0;

	dst = sched_get_lock(id, &flags);
	if (!dst)
		return -ESRCH;

	sp = dst->sp;
	spin_lock(&sp->lock);

	if (user_floor >= 0)
		dst->user_floor = user_floor;

	floor = kernel_floor;
	if (dst->user_floor > floor)
		floor = dst->user_floor;
	if (floor < dst->priority)
		floor = dst->priority;

	if (floor != dst->prio)
		sched_change_prio(sp, dst, floor);

	spin_unlock(&sp->lock);

	sched_put_lock(dst, flags);

	return 0;
}

int sched_inherit_prio(void *s, pid_t id)
{
	unsigned long flags = 0;
	struct sched_priv *sp = NULL;
	struct sched *dst = NULL;
	struct sched *src = s;
	pid_t next = 0;
	int src_prio = 0;

	if (!src)
		return -EINVAL;

	dst = sched_get_lock(id, &flags);
	if (!dst)
		return -ESRCH;

	src_prio = sched_prio(src);

	/* check the userspace thread permission */
	if (src->thread->proc != kproc() &&
		src->thread->proc != dst->thread->proc)
		goto out;

	sp = dst->sp;
	spin_lock(&sp->lock);

	/* kept for the drops the library does on its own locks */
	if (src_prio > dst->user_floor)
		dst->user_floor = src_prio;

	if (src_prio < dst->priority)
		src_prio = dst->priority;
	if (src_prio > dst->prio)
		sched_change_prio(sp, dst, src_prio);

	/* the owner may itself be blocked on another lock */
	if (dst->state == SCHED_WAITING)
		next = dst->wait_owner;

	spin_unlock(&sp->lock);

out:
	sched_put_lock(dst, flags);

	if (next)
		sched_boost_prio(next, src_prio);

	return 0;
}
