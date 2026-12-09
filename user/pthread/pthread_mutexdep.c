// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * pthread mutex dependences
 */

#include <sched.h>
#include <stdio.h>
#include <stdbool.h>
#include <errno.h>
#include <string.h>
#include <limits.h>

#include "pthread_auxiliary.h"
#include "pthread_waitdep.h"
#include "pthread_lockdep.h"
#include "pthread_mutexdep.h"
#include "pthread_wait.h"
#include "pthread_time.h"

static const DECLARE_DEFAULT_PTHREAD_MUTEX_ATTR(local_mattr);

int	__pthread_mutex_init(struct __pthread_mutex *m,
	const pthread_mutexattr_t *attr)
{
	if (!m)
		return EINVAL;

	if (attr) {
		if (!attr->is_initialized)
			return EINVAL;
		if (MUTEX_INVALID_PSHARE(attr->process_shared))
			return EINVAL;
		if (MUTEX_INVALID_PRIOCEILING(attr->prio_ceiling))
			return EINVAL;
		if (MUTEX_INVALID_PROTOCOL(attr->protocol))
			return EINVAL;
		if (MUTEX_INVALID_TYPE(attr->type))
			return EINVAL;
	}

	memcpy(&m->attr, attr ? attr : &local_mattr,
		sizeof(pthread_mutexattr_t));

	if (!attr)
		m->attr.prio_ceiling = sched_get_priority_max(SCHED_RR);

	m->rc = 0;
	m->owner = 0;
	m->state = MUTEX_STATE_NORMAL;
	m->lock = 0;
	m->floor = 0;

	return 0;
}

int	__pthread_mutex_destroy(struct __pthread_mutex *m)
{
	return 0;
}

static int __pthread_held_floor(struct __pthread *self)
{
	struct __pthread_mutex *n = NULL;
	int floor = 0;

	list_for_each_entry(n, &pthread_aux(self)->mutexes, node)
		if (n->floor > floor)
			floor = n->floor;

	return floor;
}

void __pthread_mutex_set_floor(struct __pthread *self)
{
	int floor = __pthread_held_floor(self);

	if (floor <= self->priority)
		return;

	__pthread_wakeup_lock(NULL, 0, floor);
}

/* a plain store could lose the higher of two waiters */
static void __pthread_mutex_record_floor(struct __pthread_mutex *m,
	struct __pthread *self)
{
	int me = max(self->prio_eff, self->priority);
	int old = __atomic_load_n(&m->floor, __ATOMIC_RELAXED);

	while (me > old) {
		if (__atomic_compare_exchange_n(&m->floor, &old, me, 1,
				__ATOMIC_RELAXED, __ATOMIC_RELAXED))
			break;
	}
}

static inline int __pthread_mutex_post_lock(struct __pthread_mutex *m,
	struct __pthread *self, int protocol, int prio_ceiling)
{
	m->rc++;
	m->owner = self->pthread;
	m->state = MUTEX_STATE_NORMAL;
	list_add_tail(&m->node, &pthread_aux(self)->mutexes);

	if (protocol == PTHREAD_PRIO_PROTECT)
		m->floor = prio_ceiling;

	/* the winner of a wakeup may not be the highest waiter */
	if (m->floor != 0)
		__pthread_mutex_set_floor(self);

	return 0;
}

int	__pthread_mutex_trylock(struct __pthread_mutex *m)
{
	uint32_t val = 0;
	struct __pthread *self = __pthread_self;
	int protocol = -1;
	int prio_ceiling = -1;
	int type = -1;
	int ret = 0;

	if (!m)
		return EINVAL;

	protocol = m->attr.protocol;
	type = m->attr.type;
	prio_ceiling = m->attr.prio_ceiling;

	if ((protocol == PTHREAD_PRIO_PROTECT) &&
		(self->prio_eff > prio_ceiling))
		return EINVAL;

	__pthread_enter_critical(self);

	if (__atomic_compare_exchange_n(&m->lock, &val,
		PTHREAD_LOCK_WRLOCK, 1, __ATOMIC_SEQ_CST,
		__ATOMIC_RELAXED))
		goto locked;

	if (m->owner == self->pthread) {
		if (type == PTHREAD_MUTEX_RECURSIVE) {
			if (m->rc == UINT32_MAX) {
				ret = EAGAIN;
				goto out;
			}
			m->rc++;
			goto out;
		}

		if (type == PTHREAD_MUTEX_ERRORCHECK) {
			ret = EDEADLK;
			goto out;
		}
	}

	ret = EBUSY;
	goto out;

locked:
	return __pthread_mutex_post_lock(m, self, protocol, prio_ceiling);

out:
	__pthread_leave_critical(self);
	return ret;
}

int __pthread_mutex_lock(struct __pthread_mutex *m)
{
	uint32_t val = 0;
	struct __pthread *self = __pthread_self;
	int protocol = -1;
	int prio_ceiling = -1;
	int type = -1;
	int ret = 0;

	if (!m)
		return EINVAL;

	protocol = m->attr.protocol;
	type = m->attr.type;
	prio_ceiling = m->attr.prio_ceiling;

	if ((protocol == PTHREAD_PRIO_PROTECT) &&
		(self->prio_eff > prio_ceiling))
		return EINVAL;

	__pthread_enter_critical(self);

	while (val == 0) {
		if (__atomic_compare_exchange_n(&m->lock, &val,
			PTHREAD_LOCK_WRLOCK, 0, __ATOMIC_ACQUIRE,
			__ATOMIC_RELAXED))
			goto locked;

		/*
		 * val isn't 0, increase the nr of waiter, goto wait.
		 * runs here, means the lock is possibly held by other
		 * writer or readers, but condition maybe change at this
		 * critical moment, just make sure of it
		 */
		val = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
		if (val != 0) {
			if (m->owner == self->pthread) {
				if (type == PTHREAD_MUTEX_RECURSIVE) {
					if (m->rc == UINT32_MAX) {
						ret = EAGAIN;
						goto out;
					}
					m->rc++;
					goto out;
				}

				if (type == PTHREAD_MUTEX_ERRORCHECK) {
					ret = EDEADLK;
					goto out;
				}
			}

			/*
			 * PTHREAD_PRIO_INHERIT try to give a more higher
			 * priority to let the original owner run ASAP
			 */
			if (protocol == PTHREAD_PRIO_INHERIT)
				__pthread_mutex_record_floor(m, self);

			ret = __pthread_wait_wrlock(&m->lock,
					(protocol == PTHREAD_PRIO_INHERIT) ?
						tid_of(m->owner) : 0);
			if (ret == 0)
				goto locked;

			if (ret != EINTR)
				goto out;

			/* EINTR: reset val for CAS retry */
			val = 0;
		}
	}

locked:
	return __pthread_mutex_post_lock(m, self, protocol, prio_ceiling);

out:
	__pthread_leave_critical(self);
	return ret;
}

int	__pthread_mutex_timedlock(struct __pthread_mutex *m,
	const struct timespec *abstime)
{
	uint32_t val = 0;
	struct __pthread *self = __pthread_self;
	int protocol = -1;
	int prio_ceiling = -1;
	int type = -1;
	int ret = 0;
	long usecs = 0;

	if (!m)
		return EINVAL;

	protocol = m->attr.protocol;
	type = m->attr.type;
	prio_ceiling = m->attr.prio_ceiling;

	if ((protocol == PTHREAD_PRIO_PROTECT) &&
		(self->prio_eff > prio_ceiling))
		return EINVAL;

	__pthread_enter_critical(self);

	while (val == 0) {
		if (__atomic_compare_exchange_n(&m->lock, &val,
			PTHREAD_LOCK_WRLOCK, 0, __ATOMIC_ACQUIRE,
			__ATOMIC_RELAXED))
			goto locked;

		/*
		 * val isn't 0, increase the nr of waiter, goto wait.
		 * runs here, means the lock is possibly held by other
		 * writer or readers, but condition maybe change at this
		 * critical moment, just make sure of it
		 */
		val = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
		if (val != 0) {
			if (m->owner == self->pthread) {
				if (type == PTHREAD_MUTEX_RECURSIVE) {
					if (m->rc == UINT32_MAX) {
						ret = EAGAIN;
						goto out;
					}
					m->rc++;
					goto out;
				}

				if (type == PTHREAD_MUTEX_ERRORCHECK) {
					ret = EDEADLK;
					goto out;
				}
			}

			ret = __pthread_time2usecs(abstime, &usecs);
			if (ret != 0)
				goto out;

			/*
			 * PTHREAD_PRIO_INHERIT try to give a more higher
			 * priority to let the original owner run ASAP
			 */
			if (protocol == PTHREAD_PRIO_INHERIT)
				__pthread_mutex_record_floor(m, self);

			ret = __pthread_timedwait_wrlock(&m->lock,
						(protocol == PTHREAD_PRIO_INHERIT) ?
							tid_of(m->owner) : 0, usecs);
			if (ret == 0)
				goto locked;

			if (ret != EINTR)
				goto out;

			/* EINTR: reset val, time2usecs will recompute */
			val = 0;
		}
	}

locked:
	return __pthread_mutex_post_lock(m, self, protocol, prio_ceiling);

out:
	__pthread_leave_critical(self);
	return ret;
}

int	__pthread_mutex_unlock(struct __pthread_mutex *m)
{
	uint32_t val = 0;
	uint32_t waiters = 0;
	int handoff = 0;
	int floor = 0;
	struct __pthread *self = __pthread_self;

	if (!m || (m->rc == 0))
		return EPERM;

	if (m->owner != self->pthread)
		return EPERM;

	val = __atomic_load_n(&m->lock, __ATOMIC_RELAXED);
	if ((val & PTHREAD_LOCK_WRLOCK) != PTHREAD_LOCK_WRLOCK)
		return EINVAL;

	if (--m->rc == 0) {
		m->owner = 0;
		list_del(&m->node);
		val = __atomic_exchange_n(&m->lock, 0, __ATOMIC_RELEASE);
		waiters = val & PTHREAD_LOCK_WAITER;

		/* keep it for the thread that wins the wakeup */
		handoff = m->floor;
		if (waiters == 0)
			m->floor = 0;

		floor = __pthread_held_floor(self);

		/* the wakeup is needed anyway; send the floor only if boosted */
		if ((waiters != 0) || (handoff != 0) || (floor != 0))
			__pthread_wakeup_lock(&m->lock, waiters, floor);

		__pthread_leave_critical(self);
	}

	return 0;
}
