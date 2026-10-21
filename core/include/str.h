/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Suspend to RAM
 * Suspend/Resume framework
 */

#ifndef _STR_H
#define _STR_H

#ifdef __cplusplus
extern "C" {
#endif

#include <list.h>

struct device;

/*
 * The very last step of a system suspend: hand the SoC over to the PMU so
 * that it can cut the power rails. It does not return when it succeeded,
 * the SoC comes back through the warm-boot path in main().
 *
 * The symbol is weak on purpose: no platform provides a PMU driver yet, so
 * a NULL address means "this platform cannot power down" and lets
 * str_suspend() refuse the operation before touching any state.
 */
extern int power_down(void) __attribute__((weak));

/*
 * STR ops structrue for the modularized devices
 */
struct str_operations {
	int (*suspend)(struct device *dev);
	int (*resume)(struct device *dev);
};

/*
 * STR ops structrue for the non-modularized parts
 */
struct str_declaration {
	const char *name;
	int (*suspend)(void *data);
	int (*resume)(void *data);
	void *data;
};

/*
 * Priority is decreased on RESUME.
 * Priority is increased on SUSPEND.
 *
 * STR registration for the non-modularized parts,
 * for the modules which are registered by module_system()
 * or module_driver() etc. shall not call these declarations.
 */
#define DECLARE_STR_ROOT(id, susfn, resfn, ptr)                         \
	static const struct str_declaration __strroot_##id                  \
	__section(".str_root") __used                                       \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_STR_ARCH(id, susfn, resfn, ptr)                         \
	static const struct str_declaration __strarch_##id                  \
	__section(".str_arch") __used                                       \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_STR_CORE(id, susfn, resfn, ptr)                         \
	static const struct str_declaration __strcore_##id                  \
	__section(".str_core") __used                                       \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_STR_SYS(id, susfn, resfn, ptr)                          \
	static const struct str_declaration __strsys_##id                   \
	__section(".str_sys") __used                                        \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_STR(id, susfn, resfn, ptr)                              \
	static const struct str_declaration __str_##id                      \
	__section(".str_normal") __used                                     \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

#define DECLARE_STR_LATE(id, susfn, resfn, ptr)                         \
	static const struct str_declaration __strlate_##id                  \
	__section(".str_late") __used                                       \
	= {.name = #id, .suspend = (susfn), .resume = (resfn), .data = (ptr)}

/*
 * Suspend entry
 *
 * Suspends the devices and then the registered modules, and finally asks
 * the PMU to cut the power rails. On success it does not return, the SoC
 * comes back through the warm-boot path in main().
 *
 * An error is returned only when the platform cannot power down or the
 * PMU refused; in that case everything has been resumed again and the TEE
 * is fully alive.
 */
int str_suspend(void);

/*
 * Resume all the registered modules
 *
 * Called from main() on the CPU that observed the warm-boot flag. It does
 * not return either, the resume finishes in the resume kthread.
 */
void str_resume(void);

#ifdef __cplusplus
}
#endif
#endif
