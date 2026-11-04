// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 */

#include <of.h>
#include <power.h>
#include <kmap.h>
#include <timer.h>
#include <trace.h>
#include <delay.h>
#include <tevent.h>
#include <interrupt.h>

struct arch_timer *ticktimer;

static LIST_HEAD(timers);

/*
 * Time is the system counter converted once, never accumulated: the counter is
 * shared by every CPU (ARM generic timer, ARM global timer, RISC-V mtime), so
 * two CPUs reading the same value get the same time and no conversion error
 * can build up.  read_cycles() stays the raw counter - that is the domain of
 * the compare register (trigger_next()) and the seed source of prng().
 */
void read_time(struct timespec *val)
{
	struct arch_timer *t = ticktimer;
	struct timespec now;
	uint64_t cycles = 0;
	uint64_t secs = 0;

	if (!t) {
		if (val)
			timespecclear(val);
		return;
	}

	cycles = t->read_cycles();

	/*
	 * cycles_to_time() amplifies by (1 << 20), so converting a counter wider
	 * than max_cycles (about 4.9 hours of uptime) would overflow 64 bits.
	 * Past that point split the whole seconds out and convert the remainder.
	 */
	if (likely(cycles <= t->max_cycles)) {
		cycles_to_time(cycles, &now);
	} else {
		secs = cycles / t->frq;
		cycles_to_time(cycles - secs * t->frq, &now);
		now.tv_sec = secs;
	}

	if (val)
		*val = now;
}

static int timer_suspend(void *data)
{
	struct arch_timer *t = NULL;

	list_for_each_entry(t, &timers, node)
		t->disable(t);

	return 0;
}

static int timer_resume(void *data)
{
	struct arch_timer *t = NULL;

	list_for_each_entry(t, &timers, node)
		t->enable(t);

	trigger_next(usecs_to_cycles(10));

	return 0;
}
DECLARE_POWER_CORE(timer, timer_suspend, timer_resume, NULL);

/*
 * For CPU Hot-Plug (percpu)
 * Force turn off the percpu ticktimer or other percpu timers
 */
void timer_down(void)
{
	timer_suspend(NULL);
}

/*
 * percpu init/enable the ticktimer or other timers
 */
void timer_init(void)
{
	struct arch_timer *t = ticktimer;

	if (!ticktimer)
		EMSG("no ticktimer - check defconfig/dts\n");

	/*
	 * every registered timer provides the tick of the calling CPU:
	 * all supported timer blocks expose a per-CPU comparator or a
	 * per-CPU interrupt bank (the ARM global timer, despite its name,
	 * only shares the counter), so there is no shared tick source to
	 * skip here.
	 */
	list_for_each_entry(t, &timers, node)
		t->enable(t);
}

static void __init timer_calc_const(struct arch_timer *t)
{
	t->cycles_per_msecs = t->frq / 1000UL;
	t->cycles_per_usecs = t->cycles_per_msecs / 1000UL;

	/*
	 * From frq directly: cycles_per_usecs is already truncated (62 for a
	 * 62.5 MHz counter), and deriving this from it would shorten every
	 * sub-second interval by that ratio.
	 */
	t->cycles_per_nsecs = (1ULL << 20) * t->frq / NANOSECS_PER_SEC;

	t->nsecs_per_cycles = (1ULL << 20) * NANOSECS_PER_SEC / t->frq;

	t->usecs_per_cycles = (1ULL << 20) / t->cycles_per_usecs;

	/* largest counter value cycles_to_nsecs() converts without overflow */
	t->max_cycles = ((uint64_t)-1) / t->nsecs_per_cycles;
}

static int __init timer_parse_dts(struct device_node *dn,
	struct arch_timer *t)
{
	int ret = -1;

	t->dn = dn;

	ret = of_property_read_u32(dn, "clock-frequency", &t->frq);
	if (ret != 0) {
		EMSG("clock-frequency not found @ %s\n", dn->id.name);
		return ret;
	}

	t->base = of_iomap(dn, 0);

	/* the FRQ shall always fast than 1Mega-Hz */
	if (t->frq < MICROSECS_PER_SEC) {
		EMSG("clk frequency not support\n");
		return -ENOTSUP;
	}

	return 0;
}

/*
 * Parse the DT node into t and install its callbacks.
 */
int __init timer_register_default(struct device_node *dn, struct arch_timer *t,
	const struct timer_ops *ops)
{
	int ret = 0;

	ret = timer_parse_dts(dn, t);
	if (ret != 0)
		return ret;

	t->enable = ops->enable;
	t->disable = ops->disable;
	t->read_cycles = ops->read_cycles;
	t->trigger_next = ops->trigger_next;

	dev_set_drvdata(&dn->dev, t);

	return 0;
}

/*
 * parse the DTS, init the timer callbacks
 */
void __init timer_early_init(void)
{
	int ret = -1;
	struct of_compat_init *start = NULL;
	struct of_compat_init *end = NULL;
	struct of_compat_init *oci = NULL;
	struct device_node *dn = NULL;
	struct arch_timer *t = NULL;

	start = __timer_init_start();
	end = __timer_init_end();

	for (oci = start; oci < end; oci++) {
		dn = of_find_compatible_node(NULL, oci->compat);
		if (!dn)
			continue;

		ret = oci->init(dn);
		if (ret != 0) {
			EMSG("failed to initialize %s - %d\n", oci->compat, ret);
			continue;
		}

		/* the driver handed its descriptor over via dev_set_drvdata() */
		t = dev_get_drvdata(&dn->dev);
		list_add_tail(&t->node, &timers);

		timer_calc_const(t);

		/* acts as system's ticktimer */
		set_ticktimer(t);
	}
}
