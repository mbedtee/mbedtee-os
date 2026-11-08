// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * System power management
 * Suspend to RAM, and the resume path back from it
 */

#include <wait.h>
#include <sched.h>
#include <kthread.h>
#include <device.h>
#include <spinlock.h>
#include <trace.h>
#include <power.h>

/* set by power_suspend(), consumed by the first power_resume() after the reset */
static int warmboot;

/*
 * Invoke one declaration, either its suspend or its resume callback.
 * A declaration may only provide one of the two directions.
 */
static void str_call(struct power_declaration *op, bool resume)
{
	int (*fn)(void *data) = resume ? op->resume : op->suspend;

	if (!fn)
		return;

	IMSG("%s\n", op->name);
	if (fn(op->data) != 0)
		EMSG("%s error\n", op->name);
}

/*
 * Walk the registered declarations, in the resume order or - when asked for
 * a suspend - in the exact reverse order, so that resume always unwinds what
 * suspend did the other way around.
 */
static void str_walk(bool resume)
{
	struct power_declaration *op = NULL;
	struct power_declaration *start = (void *)__power_start();
	struct power_declaration *end = (void *)__power_end();

	if (resume) {
		for (op = start; op < end; op++)
			str_call(op, true);
	} else {
		for (op = end - 1; op >= start; op--)
			str_call(op, false);
	}
}

/*
 * The resume kthread. There is nothing to rebuild: fs_suspend() pushed the
 * caches out before the rails went down, and suspend to RAM keeps memory.
 *
 * It exists for the switch: power_resume() runs in a boot context whose
 * sched entity is already cleared, so its schedule() abandons that context.
 * This thread, created at top priority, is the first the scheduler runs and
 * the only place where resume work that may block can be done.
 */
static long str_post_resume(void *arg)
{
	return 0;
}

int power_suspend(void)
{
	int ret = 0;

	/*
	 * Cutting the rails is the very last step of a system suspend, and only
	 * the PMU can do it. A platform without one cannot power down at all,
	 * and quiescing every driver anyway would leave the TEE dead while the
	 * REE keeps running, so refuse before touching any state.
	 */
	if (!power_down)
		return -ENOSYS;

	warmboot = true;

	/*
	 * Flush the file systems while the storage still answers, then quiesce
	 * the devices that back them, then the platform as a whole.
	 */
	fs_suspend();
	device_suspend_all();

	str_walk(false);

	ret = power_down();

	/*
	 * Only reached when the PMU refused to power down, it never returns on
	 * success. Undo the quiesce, the REE keeps running.
	 */
	if (ret == 0)
		ret = -EIO;

	EMSG("power down failed: %d\n", ret);

	str_walk(true);
	device_resume_all();

	warmboot = false;

	return ret;
}

void power_resume(void)
{
	pid_t id = -1;
	struct sched_param p = {.sched_priority = SCHED_PRIO_MAX};

	if (!warmboot)
		return;

	warmboot = false;

	str_walk(true);
	device_resume_all();

	id = kthread_run(str_post_resume, NULL, "resume");
	assert(id > 0);

	/* set to top priority */
	sched_setscheduler(id, SCHED_FIFO, &p);

	/* never return */
	schedule();
}
