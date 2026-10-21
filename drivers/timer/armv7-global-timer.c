// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * AArch32@ARMV7-A Global Timer
 *
 * The name only refers to the counter: the 64-bit free running counter
 * (and its TIMER_ENABLE bit) are shared by the whole cluster, while the
 * comparator value, the auto-increment value, the comparator/IRQ enable
 * bits and the interrupt status are banked per processor. The interrupt
 * is a PPI, so every processor that enables it gets its own copy.
 *
 * That is exactly what a per-CPU tick needs: enable() and
 * trigger_next() are called once per CPU and always touch that CPU's
 * own bank of the shared counter.
 */

#include <io.h>
#include <of.h>
#include <power.h>
#include <kmap.h>
#include <timer.h>
#include <trace.h>
#include <tevent.h>
#include <interrupt.h>

#define GLOBAL_TIMER_COUNTER0      (0x200)
#define GLOBAL_TIMER_COUNTER1      (0x204)
#define GLOBAL_TIMER_CTRL          (0x208)
#define GLOBAL_TIMER_STATUS        (0x20C)
#define GLOBAL_TIMER_COMPAT0       (0x210)
#define GLOBAL_TIMER_COMPAT1       (0x214)
#define GLOBAL_TIMER_PERIODIC      (0x218)

#define SCU_NSAC_CTRL (0x54)

#define GLOBAL_TIMER_AUTO_INC   (8)
#define GLOBAL_TIMER_ENABLE     (7) /* enable with int */
#define GLOBAL_TIMER_DISABLE    (0)
#define GLOBAL_TIMER_MASK_INT   (1) /* enable without int */

static struct arch_timer armv7_timer = {0};

static inline void reg_write(uint32_t val, uint32_t offset)
{
	iowrite32(val, armv7_timer.base + offset);
}

static inline uint32_t reg_read(uint32_t offset)
{
	return ioread32(armv7_timer.base + offset);
}

static uint64_t armv7_read_cycles(void)
{
	uint32_t v1 = 0, v0 = 0;

	do {
		v1 = reg_read(GLOBAL_TIMER_COUNTER1);
		v0 = reg_read(GLOBAL_TIMER_COUNTER0);
	} while (v1 != reg_read(GLOBAL_TIMER_COUNTER1));

	return ((uint64_t)v1 << 32) | v0;
}

static void armv7_trigger_next(uint64_t cycles)
{
	uint64_t val = cycles + armv7_read_cycles();

	reg_write(GLOBAL_TIMER_MASK_INT, GLOBAL_TIMER_CTRL);

	reg_write(-1ul, GLOBAL_TIMER_COMPAT1);
	reg_write(val, GLOBAL_TIMER_COMPAT0);
	reg_write(val >> 32, GLOBAL_TIMER_COMPAT1);
	reg_write(cycles, GLOBAL_TIMER_PERIODIC);

	reg_write(GLOBAL_TIMER_ENABLE | GLOBAL_TIMER_AUTO_INC, GLOBAL_TIMER_CTRL);
}

static void armv7_timer_isr(void *data)
{
	if (reg_read(GLOBAL_TIMER_STATUS) == 0)
		return;

	reg_write(1, GLOBAL_TIMER_STATUS);
	tevent_isr();
}

static void armv7_timer_enable(struct arch_timer *t)
{
	reg_write(GLOBAL_TIMER_DISABLE, GLOBAL_TIMER_CTRL);
	reg_write(-1ul, GLOBAL_TIMER_COMPAT0);
	reg_write(-1ul, GLOBAL_TIMER_COMPAT1);
	reg_write(GLOBAL_TIMER_ENABLE, GLOBAL_TIMER_CTRL);

	/*
	 * disable NS access to private/global timers
	 */
	reg_write(0x000, SCU_NSAC_CTRL);

	/*
	 * Register the timer INT
	 */
	t->irq = irq_register(t->dn, armv7_timer_isr, t);

	IMSG("TimerFRQ: %ld.%02ldMhz irq: %d\n", t->frq / MICROSECS_PER_SEC,
		(t->frq % MICROSECS_PER_SEC) * 100 / MICROSECS_PER_SEC, t->irq);
}

static void armv7_timer_disable(struct arch_timer *t)
{
	/*
	 * Counter will be off if disable global-timer
	 *
		reg_write(GLOBAL_TIMER_DISABLE, GLOBAL_TIMER_CTRL);
	 */

	/*
	 * Unregister the timer INT
	 */
	irq_unregister(t->irq);
}

static const struct timer_ops armv7_timer_ops = {
	.enable = armv7_timer_enable,
	.disable = armv7_timer_disable,
	.read_cycles = armv7_read_cycles,
	.trigger_next = armv7_trigger_next,
};

static int __init armv7_timer_init(struct device_node *dn)
{
	return timer_register_default(dn, &armv7_timer, &armv7_timer_ops);
}
DECLARE_TIMER(armv7_timer, "arm,armv7-global-timer", armv7_timer_init);
