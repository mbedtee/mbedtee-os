// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2022 Xing Loong <xing.xl.loong@gmail.com>
 * RISCV Timer
 */

#include <of.h>
#include <io.h>
#include <power.h>
#include <timer.h>
#include <kmap.h>
#include <trace.h>
#include <tevent.h>
#include <interrupt.h>

static struct arch_timer riscv_timer = {0};

/*
 * if Sstc does not present, forward the requests to M-Mode Timer.
 * mtime_addr: direct address of the mtime register
 * mtimecmp_base: base address of the mtimecmp[hart] array
 *
 * CLINT layout: mtime@base+0x7ff8, mtimecmp[hart]@base+hart*8
 * PLMT layout:  mtime@base+0,      mtimecmp[hart]@base+8+hart*8
 */
static uintptr_t mtime_addr;
static uintptr_t mtimecmp_base;

static uint64_t riscv_read_cycles(void)
{
	if (sstc_supported()) {
#if defined(CONFIG_64BIT)
		return read_csr(CSR_TIME);
#else
		uint32_t v1 = 0, v0 = 0;

		do {
			v1 = read_csr(CSR_TIMEH);
			v0 = read_csr(CSR_TIME);
		} while (v1 != read_csr(CSR_TIMEH));

		return ((uint64_t)v1 << 32) | v0;
#endif
	} else {
		return ecall(ECALL_RDTIME, 0, 0, mtime_addr);
	}
}

static void riscv_trigger_next(uint64_t cycles)
{
	uint64_t val = riscv_read_cycles() + cycles;

	if (sstc_supported()) {
#if defined(CONFIG_64BIT)
		write_csr(CSR_STIMECMP, val);
#else
		uint32_t hi = val >> 32;
		uint32_t lo = val;

		write_csr(CSR_STIMECMPH, -1ul);
		write_csr(CSR_STIMECMP, lo);
		write_csr(CSR_STIMECMPH, hi);
#endif
	} else {
#if defined(CONFIG_64BIT)
		ecall(ECALL_WRTIME, val, 0, mtimecmp_base);
#else
		ecall(ECALL_WRTIME, val, val >> 32, mtimecmp_base);
#endif
	}
}

static void riscv_timer_isr(void *data)
{
	tevent_isr();
}

static void riscv_timer_enable(struct arch_timer *t)
{
	/*
	 * Register the timer INT
	 */
	t->irq = irq_register(t->dn, riscv_timer_isr, t);

	IMSG("TimerFRQ: %ld.%02ldMhz irq: %d Sstc: %d\n",
		t->frq / MICROSECS_PER_SEC,	(t->frq % MICROSECS_PER_SEC) * 100
		/ MICROSECS_PER_SEC, t->irq, sstc_supported());
}

static void riscv_timer_disable(struct arch_timer *t)
{
	/*
	 * Unregister the timer INT
	 */
	irq_unregister(t->irq);
}

static const struct timer_ops riscv_timer_ops = {
	.enable = riscv_timer_enable,
	.disable = riscv_timer_disable,
	.read_cycles = riscv_read_cycles,
	.trigger_next = riscv_trigger_next,
};

static int __init riscv_timer_init(struct device_node *dn)
{
	struct device_node *clint = NULL;
	struct arch_timer *t = &riscv_timer;
	int ret = 0;

	ret = timer_register_default(dn, t, &riscv_timer_ops);
	if (ret != 0)
		return ret;

	/*
	 * if Sstc extension does not present, just get the
	 * M-Mode timer base address for forwarding
	 * the timer functions to M-Mode.
	 *
	 * CLINT: mtime@base+0x7ff8, mtimecmp[hart]@base+0
	 * PLMT:  mtime@base+0,      mtimecmp[hart]@base+8
	 */
	if (!sstc_supported()) {
		clint = of_find_compatible_node(NULL, "riscv,clint-timer");
		if (clint) {
			of_parse_io_resource(clint, 0,
				(unsigned long *)&t->base, NULL);
			of_property_read_u32(clint, "clock-frequency",
				&t->frq);
			mtime_addr = (uintptr_t)t->base + 0x7ff8;
			mtimecmp_base = (uintptr_t)t->base;
		} else {
			clint = of_find_compatible_node(NULL,
				"andes,plmt-timer");
			if (!clint)
				return -ENXIO;
			of_parse_io_resource(clint, 0,
				(unsigned long *)&t->base, NULL);
			of_property_read_u32(clint, "clock-frequency",
				&t->frq);
			mtime_addr = (uintptr_t)t->base;
			mtimecmp_base = (uintptr_t)t->base + 8;
		}
	}

	return 0;
}
DECLARE_TIMER(riscv_timer, "riscv,timer", riscv_timer_init);
