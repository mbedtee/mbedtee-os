/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Platform CPU power: turning secondary CPUs on and off (hotplug).
 *
 * This is not the SoC power management entry - a system suspend is driven
 * by the power management framework in core/power.c, which owns the final
 * power-down step.
 */

#ifndef _CPU_POWER_H
#define _CPU_POWER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <percpu.h>
#include <affinity.h>

/*
 * the arch/platform specific cpu-power ops
 */
struct cpu_pm_ops {
	int (*cpu_up)(unsigned int cpu);
	void (*cpu_down)(unsigned int cpu);
	void (*cpu_die)(void);
};

void cpu_pm_register(const struct cpu_pm_ops *ops);

#if CONFIG_NR_CPUS > 1
extern unsigned long secondary_entry;

void cpu_die(void);
void cpu_down(unsigned int cpu);
int cpu_up(unsigned int cpu, unsigned long pa);

/*
 * Bring every secondary up: the cold boot and the warm boot both go through
 * here. Calling it is what makes the TEE the owner of the CPUs.
 */
void cpu_up_all(void);

/*
 * Park the secondaries before the SoC goes down and power them up again on
 * the way back; both are a no-op when a REE owns them.
 */
int cpu_power_suspend(void);
int cpu_power_resume(void);

#else

#define cpu_down(...) do {} while (0)
#define cpu_die(...) do {} while (0)
static inline void cpu_up_all(void) {}
static inline int cpu_power_suspend(void) { return 0; }
static inline int cpu_power_resume(void) { return 0; }
static inline int cpu_up(unsigned int cpu, unsigned long pa) {	return -1; }

#endif

/*
 * specify the hartid/mpid to be powered on
 */
extern unsigned long cpu_power_id;

/*
 * successfully powered on a cpu
 * runs on the current processor which is powered on
 */
static inline void cpu_set_online(void)
{
	cpu_affinity_set(cpus_online, percpu_id());
}

/*
 * error happened during cpu_up(), e.g. ENOMEM
 * runs on the current processor to be powered on
 */
static inline void cpu_set_error(void)
{
	cpu_affinity_set(cpus_error, percpu_id());
	cpu_die();
}

static inline bool cpu_online(unsigned int cpu)
{
	if (!VALID_CPUID(cpu))
		return false;

	return cpu_affinity_isset(cpus_online, cpu);
}

static inline bool cpu_error(unsigned int cpu)
{
	if (!VALID_CPUID(cpu))
		return false;

	return cpu_affinity_isset(cpus_error, cpu);
}

static inline void cpu_clear_online(void)
{
	cpu_affinity_clear(cpus_online, percpu_id());
}

static inline void cpu_clear_error(unsigned int cpu)
{
	if (VALID_CPUID(cpu))
		cpu_affinity_clear(cpus_error, cpu);
}

#ifdef __cplusplus
}
#endif

#endif
