// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * QEMU xlnx-zcu102 Cortex-A53x4 - Secondary CPUs PowerUp/PowerDown
 */

#include <io.h>
#include <of.h>
#include <mem.h>
#include <mmu.h>
#include <cpu.h>
#include <kmap.h>
#include <trace.h>
#include <delay.h>
#include <timer.h>
#include <driver.h>
#include <cacheops.h>
#include <secondary-cpu.h>

#include <cpu-power.h>

#if CONFIG_NR_CPUS > 1

static void *base_power;

#define CPU_MPID(x) (((unsigned long)(x) << 40) | mpid_of(x))

static int aarch64_cpu_up(unsigned int cpu)
{
	unsigned int intime = 10000;

	iowrite32(ioread32(base_power) & ~(BIT(cpu)), base_power);

	cpu_power_id = CPU_MPID(cpu);

	do {
		asm volatile("sev" : : : "memory", "cc");

		/*
		 * #cpu_power_id may be updated by a peer CPU,
		 * make sure it is up to date for the current CPU
		 */
		smp_mb();

		if (cpu_power_id != CPU_MPID(cpu))
			break;

		udelay(5);
	} while (--intime != 0);

	if (cpu_power_id == CPU_MPID(cpu) || intime == 0)
		return -1;

	return 0;
}

static void aarch64_cpu_down(unsigned int cpu)
{
	udelay(5000);

	/*
	 * xlnx-zcu102 has the Power Control of Processor on/off
	 * Just powered it off, no need to use Monitor/WFE to simulate the procedure
	 */
	iowrite32(ioread32(base_power) | BIT(cpu), base_power);
}

/*
 * runs on the processor to be powered off
 */
static void aarch64_cpu_die(void)
{
	smc_call(2, 0, 0, 0);
}

static const struct cpu_pm_ops aarch64_pm_ops = {
	.cpu_up = aarch64_cpu_up,
	.cpu_down = aarch64_cpu_down,
	.cpu_die = aarch64_cpu_die
};

static int __init cpu_power_probe(struct device *dev)
{
	struct device_node *dn = NULL;

	cpu_pm_register(&aarch64_pm_ops);

	dn = container_of(dev, struct device_node, dev);

	IMSG("init %s\n", dn->id.compat);

	base_power = of_iomap(dn, 0);
	if (!base_power) {
		WMSG("cpu-power dts\n");
		return -EINVAL;
	}

	/* set the trampoline */
	memcpy(phys_to_virt(0x00000200), secondary_trampoline, 24);
	iowritel(PA_OFFSET, phys_to_virt(0x00000210));

	return 0;
}

static const struct of_device_id cpu_power_desc[] = {
	{.name = "cpu-power", .compat = "module,cpu-power"},
	{},
};

static const struct device_driver of_cpu_power = {
	.name = "cpu-power-ctrl",
	.probe = cpu_power_probe,
	.of_match_table = cpu_power_desc,
};

module_arch(of_cpu_power);

#endif
