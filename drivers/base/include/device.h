/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Device Register Framework
 */

#ifndef _DEVICE_H
#define _DEVICE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <fs.h>
#include <power.h>
#include <init.h>
#include <list.h>
#include <stdint.h>

#define DEV_MAX_NAME (64u)

struct device {
	const char *path;
	const struct file_operations *fops;
	const struct power_operations *sops;

	const struct device_driver *driver;
	void *driver_data;
	void *fs_data;

	/* link in __devlist, the order device_suspend_all() walks back */
	struct list_head node;
};

int device_register(struct device *dev);
int device_unregister(struct device *dev);

static inline void dev_set_drvdata(
	struct device *dev, void *data)
{
	dev->driver_data = data;
}

static inline void *dev_get_drvdata(
	struct device *dev)
{
	return dev->driver_data;
}

void early_init(void);
void percpu_init(void);
void modules_init(void);

/*
 * Power transitions for every registered device: down in reverse
 * registration order, up in registration order. A driver asks for them with
 * struct power_operations.
 */
void device_suspend_all(void);
void device_resume_all(void);

#ifdef __cplusplus
}
#endif

#endif
