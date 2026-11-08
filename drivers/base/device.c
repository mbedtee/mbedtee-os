// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Device Register/Unregister
 */

#include <trace.h>
#include <driver.h>
#include <strmisc.h>
#include <sections.h>
#include <list.h>
#include <mutex.h>

#include <devfs.h>

/* every registered device, in registration order */
static LIST_HEAD(__devlist);
static DECLARE_MUTEX(__devlock);

/*
 * Quiesce every registered device, last one first: a device that depends on
 * another was registered after it.
 *
 * The callbacks run under __devlock, which keeps the list still while it is
 * walked. It is a mutex because a callback may sleep, so a callback must not
 * call device_register() or device_unregister().
 */
void device_suspend_all(void)
{
	struct device *dev = NULL;
	int ret = 0;

	mutex_lock(&__devlock);

	list_for_each_entry_reverse(dev, &__devlist, node) {
		if (!dev->sops || !dev->sops->suspend)
			continue;

		IMSG("suspend %s\n", dev->path);
		ret = dev->sops->suspend(dev);
		if (ret != 0)
			EMSG("suspend %s error\n", dev->path);
	}

	mutex_unlock(&__devlock);
}

/* the same walk in the opposite direction, see device_suspend_all() */
void device_resume_all(void)
{
	struct device *dev = NULL;
	int ret = 0;

	mutex_lock(&__devlock);

	list_for_each_entry(dev, &__devlist, node) {
		if (!dev->sops || !dev->sops->resume)
			continue;

		IMSG("resume %s\n", dev->path);
		ret = dev->sops->resume(dev);
		if (ret != 0)
			EMSG("resume %s error\n", dev->path);
	}

	mutex_unlock(&__devlock);
}

int device_register(struct device *dev)
{
	int ret = -EINVAL;
	struct file_system *fs = NULL;

	if (!dev || !dev->fops || !dev->path)
		return -EINVAL;

	fs = fs_get(dev->path);
	if (!fs)
		return -ENODEV;

	ret = devfs_create(fs, dev);
	if (ret == 0) {
		mutex_lock(&__devlock);
		list_add_tail(&dev->node, &__devlist);
		mutex_unlock(&__devlock);
	}

	fs_put(fs);
	return ret;
}

int device_unregister(struct device *dev)
{
	struct file_system *fs = NULL;

	if (!dev)
		return -EINVAL;

	mutex_lock(&__devlock);
	if (dev->node.next)
		list_del(&dev->node);
	mutex_unlock(&__devlock);

	fs = fs_get(dev->path);
	if (!fs)
		return -ENODEV;

	devfs_remove(fs, dev);

	fs_put(fs);
	return 0;
}

/* run every entry of a linker section that the *_INIT macros filled */
static int init_run(unsigned long start, unsigned long end)
{
	init_func_t func = NULL;
	unsigned long ptr = 0;
	int cnt = 0;

	for (ptr = start; ptr < end; ptr += sizeof(init_func_t)) {
		func = *(init_func_t *)ptr;
		if (!func)
			continue;

		func();
		cnt++;
	}

	return cnt;
}

void modules_init(void)
{
	IMSG("initialized %d modules!\n",
		init_run(__mod_init_start(), __mod_init_end()));
}

void early_init(void)
{
	IMSG("initialized %d modules!\n",
		init_run(__early_init_start(), __early_init_end()));
}

void percpu_init(void)
{
	IMSG("initialized %d modules!\n",
		init_run(__percpu_init_start(), __percpu_init_end()));
}
