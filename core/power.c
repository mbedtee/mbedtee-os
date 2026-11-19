// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * System power management
 * Suspend to RAM, and the resume path back from it
 */

#include <wait.h>
#include <sched.h>
#include <assert.h>
#include <kthread.h>
#include <device.h>
#include <console.h>
#include <spinlock.h>
#include <interrupt.h>
#include <trace.h>
#include <power.h>
#include <cpu-power.h>

/* set by power_suspend(), consumed by the first power_resume() after the reset */
static int warmboot;

/* the thread that runs the sleepable part of a suspend, re-armed on resume */
static pid_t suspend_tid;

/*
 * Invoke one declaration, either its suspend or its resume callback.
 * A declaration may only provide one of the two directions.
 */
static void power_call(struct power_declaration *op, bool resume)
{
	int (*fn)(void *data) = resume ? op->resume : op->suspend;

	if (!fn)
		return;

	IMSG("%s\n", op->name);
	if (fn(op->data) != 0)
		EMSG("%s error\n", op->name);
}

/* resume runs forward, suspend backward; sleepable declarations are a phase */
static void power_walk(bool resume, bool sleepable)
{
	struct power_declaration *op = NULL;
	struct power_declaration *start = (void *)__power_start();
	struct power_declaration *end = (void *)__power_end();

	if (resume) {
		for (op = start; op < end; op++) {
			if (op->sleepable != sleepable)
				continue;
			power_call(op, true);
		}
	} else {
		for (op = end - 1; op >= start; op--) {
			if (op->sleepable != sleepable)
				continue;
			power_call(op, false);
		}
	}
}

/*
 * The resume kthread: power_resume() runs in a boot context that its
 * schedule() abandons, so the blocking resume work runs here.
 */
static long post_resume(void *arg)
{
	/*
	 * IRQs stay off for the whole walk, like in the boot context this
	 * thread replaces: a request that has to wait yields the cpu, and the
	 * thread that runs meanwhile takes the interrupts.
	 */
	local_irq_disable();

	/*
	 * The sleepable phase: platform, irq controller and scheduler are
	 * back; storage comes up before the devices that may use it.
	 */
	power_walk(true, true);

	device_resume_all();

	/* the secondaries the TEE owns are cold again after the reset */
	cpu_power_resume();

	IMSG("warm boot: resuming after reset\n");

	return 0;
}

/*
 * The suspend kthread. It never returns: the scheduler callback parks it
 * and power_resume() re-arms it for the next request.
 */
static long post_suspend(void *arg)
{
	/* see post_resume(): the walk yields instead of re-enabling them */
	local_irq_disable();

	/*
	 * The flush issues requests of its own, and a completion landing on a
	 * cpu parked below would never be answered.
	 */
	fs_suspend();

	/* devices are still up here: a callback may issue I/O */
	power_walk(false, true);

	/* park the secondaries while the IPIs and the tick are still alive */
	cpu_power_suspend();

	device_suspend_all();

	/* current is gone after sched_power_suspend(): nothing below may sleep */
	power_walk(false, false);

	/* no way back: a PMU that refuses is a platform bug */
	power_down();

	panic("power down failed\n");
}

int power_suspend(void)
{
	pid_t id = suspend_tid;
	struct sched_param p = {.sched_priority = SCHED_PRIO_MAX};
	unsigned long flags = 0;

	/* no PMU, no power down: refuse before touching any state */
	if (!power_down)
		return -ENOSYS;

	if (warmboot)
		return -EBUSY;

	/* the whole request is critical: per-cpu base, scheduler, CPU handover */
	local_irq_save(flags);

	/* created on the first request, then reused and re-armed on resume */
	if (!id) {
		id = kthread_create_on(post_suspend, NULL, percpu_id(), "suspend");
		if (id < 0) {
			local_irq_restore(flags);
			return id;
		}
		sched_setscheduler(id, SCHED_FIFO, &p);
		suspend_tid = id;
	}

	warmboot = true;

	/* an interrupt hands its frame over and never returns */
	if (in_interrupt()) {
		if (sched_switch_to(id) != 0) {
			warmboot = false;
			local_irq_restore(flags);
			return -EINVAL;
		}

		/* not reached: the exception return runs the suspend thread */
		return 0;
	}

	if (!sched_ready(id)) {
		warmboot = false;
		local_irq_restore(flags);
		return -EINVAL;
	}

	/* returns once this thread is scheduled again, the suspend may still run */
	schedule();

	local_irq_restore(flags);

	return 0;
}

void power_resume(void)
{
	pid_t id = -1;
	struct sched_param p = {.sched_priority = SCHED_PRIO_MAX};

	if (!warmboot)
		return;

	local_irq_disable();

	warmboot = false;

	/* the walk below prints on it, so bring the console back first */
	console_resume();

	power_walk(true, false);

	/* warmboot implies a suspend thread was created and parked */
	if (sched_entry_init(suspend_tid, post_suspend, NULL, NULL) != 0)
		EMSG("failed to re-arm the suspend thread\n");

	id = kthread_run_on(post_resume, NULL, percpu_id(), "resume");

	assert(id > 0);

	/* set to top priority */
	sched_setscheduler(id, SCHED_FIFO, &p);

	/* never return */
	schedule();
}
