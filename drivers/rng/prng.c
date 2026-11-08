// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Pseudo RNG
 */

#include <io.h>
#include <of.h>
#include <rng.h>
#include <build.h>
#include <prng.h>
#include <sched.h>
#include <trace.h>
#include <driver.h>
#include <timer.h>
#include <thread.h>

static uint64_t _seed;

/*
 * A full period ring needs a multiplier of 1 modulo 4, so the salt is put in
 * that class: the build time keeps two images from starting on the same
 * stream, and the low bits of the state keep their whole period. A salt of 3
 * modulo 4 was measured to break the poker test in about 9 blocks of 10.
 */
#define PRNG_SALT	(((0x7B4C7A4F5B2AE62DULL + BUILD_TIME_SEC) & ~3ULL) | 1ULL)

int rand(void)
{
	const uint64_t salt = PRNG_SALT;

	_seed = _seed * (salt + (uintptr_t)current) + 1442695040888963407ULL;

	return (_seed >> 32) & RAND_MAX;
}

ssize_t prng(void *buf, size_t count)
{
	size_t n = 0, ops = 0;
	const uint64_t salt = PRNG_SALT;
	uint64_t seed = 0, out;
	unsigned long flags = 0;

	local_irq_save(flags);

	seed = _seed + (read_cycles() + (percpu_id() << 16));

	while (n < count) {
		seed = seed * (salt + (uintptr_t)current) + 1442695040888963407ULL;
		out = seed ^ (seed >> 32);
		out = (out * salt) ^ (out >> 32);
		ops = min(count - n, sizeof(out));
		memcpy(buf + n, &out, ops);
		n += ops;
	}

	_seed = seed;

	local_irq_restore(flags);

	return n;
}

static ssize_t prng_read(const struct rng_struct *p,
	void *buf, size_t count)
{
	return prng(buf, count);
}

/*
 * The whole state is the one variable above, which a suspended machine keeps:
 * there is nothing to save or restore, but the hooks have to be there or the
 * power walk reports the device as one that cannot suspend.
 */
static void prng_suspend(const struct rng_struct *p)
{
}

static void prng_resume(const struct rng_struct *p)
{
}

static const struct rng_struct prng_struct = {
	.name = "PRNG",
	.read = prng_read,
	.suspend = prng_suspend,
	.resume = prng_resume,
};

static void __init prng_init(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	_seed = ((uint64_t)ts.tv_nsec << BITS_PER_INT) + ts.tv_sec;
	_seed -= (uintptr_t)&_seed;

	rng_register(&prng_struct);
}

EARLY_INIT(prng_init);
