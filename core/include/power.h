/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * System power management
 * Suspend to RAM, and the resume path back from it
 */

#ifndef _POWER_H
#define _POWER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <list.h>
#include <stdbool.h>

struct device;

/*
 * The very last step of a system suspend: hand the SoC over to the PMU so
 * that it can cut the power rails. It does not return when it succeeded,
 * the SoC comes back through the warm-boot path in main().
 *
 * The symbol is weak on purpose: no platform provides a PMU driver yet, so
 * a NULL address means "this platform cannot power down" and lets
 * power_suspend() refuse the operation before touching any state.
 */
extern __weak_symbol int power_down(void);

/*
 * Power operations for the modularized devices
 */
struct power_operations {
	int (*suspend)(struct device *dev);
	int (*resume)(struct device *dev);
};

/*
 * Power operations for the non-modularized parts
 */
struct power_declaration {
	const char *name;
	int (*suspend)(void *data);
	int (*resume)(void *data);
	/* passed to both callbacks, link-time constant (e.g. &my_desc) */
	void *data;
	/* run in a context where the callback may sleep */
	bool sleepable;
};

/*
 * Priority is decreased on RESUME.
 * Priority is increased on SUSPEND.
 *
 * Power registration for the non-modularized parts,
 * for the modules which are registered by module_system()
 * or module_driver() etc. shall not call these declarations.
 */
#define DECLARE_POWER_ROOT(id, susfn, resfn, ptr)                       \
	static const struct power_declaration __powerroot_##id              \
	__section(".power_root") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_POWER_ARCH(id, susfn, resfn, ptr)                       \
	static const struct power_declaration __powerarch_##id              \
	__section(".power_arch") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_POWER_CORE(id, susfn, resfn, ptr)                       \
	static const struct power_declaration __powercore_##id              \
	__section(".power_core") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_POWER_SYS(id, susfn, resfn, ptr)                        \
	static const struct power_declaration __powersys_##id               \
	__section(".power_sys") __used                                      \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_POWER(id, susfn, resfn, ptr)                            \
	static const struct power_declaration __power_##id                  \
	__section(".power_normal") __used                                   \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_POWER_LATE(id, susfn, resfn, ptr)                       \
	static const struct power_declaration __powerlate_##id              \
	__section(".power_late") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

/*
 * Sleepable declarations form a separate phase in the same priorities. Resume:
 * after the normal walk, before the devices. Suspend: before the devices are
 * parked. They may issue I/O and block.
 */
#define DECLARE_POWER_SLEEP_ROOT(id, susfn, resfn, ptr)                 \
	static const struct power_declaration __powersleeproot_##id         \
	__section(".power_root") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

#define DECLARE_POWER_SLEEP_ARCH(id, susfn, resfn, ptr)                 \
	static const struct power_declaration __powersleeparch_##id         \
	__section(".power_arch") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

#define DECLARE_POWER_SLEEP_CORE(id, susfn, resfn, ptr)                 \
	static const struct power_declaration __powersleepcore_##id         \
	__section(".power_core") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

#define DECLARE_POWER_SLEEP_SYS(id, susfn, resfn, ptr)                  \
	static const struct power_declaration __powersleepsys_##id          \
	__section(".power_sys") __used                                      \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

#define DECLARE_POWER_SLEEP(id, susfn, resfn, ptr)                      \
	static const struct power_declaration __powersleep_##id             \
	__section(".power_normal") __used                                   \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

#define DECLARE_POWER_SLEEP_LATE(id, susfn, resfn, ptr)                 \
	static const struct power_declaration __powersleeplate_##id         \
	__section(".power_late") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn),              \
	   .data = (ptr), .sleepable = true}

/*
 * Suspend entry: flush the file systems, quiesce the devices and the
 * declarations, then let the PMU cut the rails. It runs in its own thread, so
 * both contexts are allowed: an interrupt hands its frame over and never
 * returns, a thread returns 0 as soon as it is scheduled again.
 *
 * -ENOSYS without a PMU, -EBUSY when one is already running, -EINVAL when the
 * suspend thread is unusable, panic when the PMU refuses. The caller must have
 * quiesced its I/O: the transport cannot wait for a request once the peers are
 * parked.
 */
int power_suspend(void);

/*
 * Resume entry, called from main() on the CPU that saw the warm-boot flag.
 * It resumes the declarations and hands the CPU to the resume kthread,
 * which resumes the devices: it never returns.
 */
void power_resume(void);

#ifdef __cplusplus
}
#endif
#endif
