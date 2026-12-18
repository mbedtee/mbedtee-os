// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * RNG framework
 */

#include <io.h>
#include <of.h>
#include <rng.h>
#include <power.h>
#include <list.h>
#include <sched.h>
#include <trace.h>
#include <uaccess.h>
#include <driver.h>

static struct {
	const struct rng_struct *rng;
	struct device dev;
} rng_desc = {NULL};

void rng_register(const struct rng_struct *r)
{
	rng_desc.rng = r;
}

static const struct rng_struct *rng_current(void)
{
	return rng_desc.rng;
}

static int rng_open(struct file *f, mode_t mode, void *arg)
{
	const struct rng_struct *p = rng_current();

	if (!p)
		return -ENODEV;

	if (f->flags & O_ACCMODE)
		return -EACCES;

	f->priv = (void *)p;

	return 0;
}

static int rng_close(struct file *f)
{
	if (!f->priv)
		return -ENODEV;

	f->priv = NULL;
	return 0;
}

static ssize_t rng_read_chunk(void *ctx, void *buf, size_t len)
{
	const struct rng_struct *p = ctx;

	return p->read(p, buf, len);
}

static ssize_t rng_read(struct file *f,
	void *buf, size_t count)
{
	const struct rng_struct *p = f->priv;

	if (!p)
		return -ENODEV;

	if (!buf)
		return -EINVAL;

	return xfer_to_caller(buf, count, rng_read_chunk, (void *)p);
}

static int rng_suspend(struct device *dev)
{
	const struct rng_struct *p = rng_current();

	if (!p)
		return -ENODEV;

	/* both callbacks are optional: nothing to quiesce is not an error */
	if (p->suspend)
		p->suspend(p);

	return 0;
}

static int rng_resume(struct device *dev)
{
	const struct rng_struct *p = rng_current();

	if (!p)
		return -ENODEV;

	if (p->resume)
		p->resume(p);

	return 0;
}

static const struct file_operations rng_fops = {
	.open = rng_open,
	.close = rng_close,
	.read = rng_read,
};

static const struct power_operations rng_str = {
	.suspend = rng_suspend,
	.resume = rng_resume,
};

static void __init rng_init(void)
{
	struct device *dev = &rng_desc.dev;

	dev->fops = &rng_fops;
	dev->sops = &rng_str;
	dev->path = "/dev/urandom";

	device_register(dev);
}

MODULE_INIT_SYS(rng_init);
