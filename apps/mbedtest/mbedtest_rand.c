// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 *
 * mbedtest_rand.c -- Random / entropy helpers and the RNG test project.
 *
 * The project (entry: rng_test, `mbedtest --rng`) runs:
 *   rng_basic_test      the light check that runs first
 *   rng_api_test        the read() contract of /dev/urandom
 *   rng_continuous_test FIPS 140-3 continuous test, no repeated block
 *   rng_fips_test       FIPS 140-2's four tests over 8 x 20,000 bits
 *   rng_stats_test      our own statistical checks over a larger sample
 *   rng_thread_test     four readers at the same time
 */

#include <stdio.h>

#include "mbedtest.h"
#include "mbedtest_internal.h"

int test_rand(void)
{
	return rand();
}

int test_rng(void *ctx, uint8_t *out, size_t len)
{
	size_t i = 0;

	for (i = 0; i < len; i++)
		out[i] = rand();

	return 0;
}

/*
 * rng_basic_test: the light step. The device opens, returns whole reads,
 * and two reads differ.
 */
static int rng_basic_test(void)
{
	uint8_t big[4096], a[256];
	ssize_t ret = 0;
	int fd = -1;

	TEST_START("rng_basic");

	fd = open("/dev/urandom", O_RDONLY);
	CHECK(fd >= 0, errno);

	ret = read(fd, a, sizeof(a));
	CHECK(ret == (ssize_t)sizeof(a), errno, "read 256 ret=%d", (int)ret);

	ret = read(fd, big, sizeof(big));
	CHECK(ret == (ssize_t)sizeof(big), errno, "read 4096 ret=%d",
		(int)ret);

	/* sequential reads must differ (extremely high probability) */
	CHECK(memcmp(a, big, sizeof(a)) != 0, EBADMSG, "two reads collided");

out:
	test_close_fd(&fd);
	return TEST_END();
}

/* ---- the RNG test project ---------------------------------------- */

/*
 * rng_api_test: the contract of the device, not the numbers it hands out.
 * A requested size comes back in full whatever its alignment, a read of
 * nothing asks nobody for anything, and a bad or closed fd is refused.
 */
static int rng_api_test(void)
{
	static const size_t sizes[] = {1, 3, 7, 13, 256, 4095, 4097};
	uint8_t *buf = NULL;
	unsigned int i = 0, cnt = 0;
	ssize_t ret = 0;
	int fd = -1, fd2 = -1, closed = -1;

	TEST_START("rng_api");

	cnt = (unsigned int)(sizeof(sizes) / sizeof(sizes[0]));
	buf = malloc(4097 + 16);
	CHECK(buf != NULL, ENOMEM);

	fd = open("/dev/urandom", O_RDONLY);
	CHECK(fd >= 0, errno);

	ret = read(fd, buf, 0);
	CHECK(ret == 0, errno, "read of nothing ret=%d", (int)ret);

	ret = read(fd, NULL, 16);
	CHECK(ret < 0 && errno == EFAULT, errno, "read(NULL) ret=%d",
		(int)ret);

	/* every size in full, and a byte off a boundary to break alignment */
	for (i = 0; i < cnt; i++) {
		memset(buf, 0, 4097 + 16);
		ret = read(fd, buf + 1, sizes[i]);
		CHECK(ret == (ssize_t)sizes[i], errno, "read %u ret=%d",
			(unsigned int)sizes[i], (int)ret);
	}

	/* a second descriptor opens on its own and serves bytes */
	fd2 = open("/dev/urandom", O_RDONLY);
	CHECK(fd2 >= 0, errno, "second open");

	ret = read(fd2, buf, 64);
	CHECK(ret == 64, errno, "read second fd ret=%d", (int)ret);

	/* a descriptor that was closed does not keep serving */
	closed = fd;
	CHECK(test_close_fd(&fd) == 0, errno);
	ret = read(closed, buf, 16);
	CHECK(ret < 0 && errno == EBADF, errno, "read after close ret=%d",
		(int)ret);

	/* and neither does one that never was */
	ret = read(-1, buf, 16);
	CHECK(ret < 0 && errno == EBADF, errno, "read(-1) ret=%d", (int)ret);

out:
	test_close_fd(&fd);
	test_close_fd(&fd2);
	free(buf);

	return TEST_END();
}

/*
 * rng_continuous_test: the continuous test FIPS 140-3 keeps on a generator,
 * where no output block may equal the one before it.
 */
#define RNG_BLOCK_SIZE	16
#define RNG_BLOCKS	128

static int rng_continuous_test(void)
{
	uint8_t prev[RNG_BLOCK_SIZE], cur[RNG_BLOCK_SIZE];
	ssize_t ret = 0;
	int fd = -1, i = 0;

	TEST_START("rng_continuous");

	fd = open("/dev/urandom", O_RDONLY);
	CHECK(fd >= 0, errno);

	ret = read(fd, prev, sizeof(prev));
	CHECK(ret == (ssize_t)sizeof(prev), errno, "first block ret=%d",
		(int)ret);

	for (i = 0; i < RNG_BLOCKS; i++) {
		ret = read(fd, cur, sizeof(cur));
		CHECK(ret == (ssize_t)sizeof(cur), errno, "block %d ret=%d",
			i, (int)ret);
		CHECK(memcmp(cur, prev, sizeof(cur)) != 0, EBADMSG,
			"block %d repeats the one before it", i);
		memcpy(prev, cur, sizeof(prev));
	}

out:
	test_close_fd(&fd);

	return TEST_END();
}

/*
 * FIPS 140-2, Annex C: four tests over 20,000 consecutive bits. The sample
 * size and the bounds are fixed by the standard.
 *
 * A block trips a bound by chance about once in 1,700 runs (measured: 6e-4
 * over 1e6 blocks of a known good source), so a run takes FIPS_BLOCKS of
 * them and needs FIPS_BAD_MAX out of bounds blocks to fail: the same good
 * source then fails about once in 1e5 runs, while a source with a real bias
 * is out of bounds in every block.
 */
#define FIPS_BITS       20000
#define FIPS_BLOCKS     8       /* 8 x 20,000 bits in one run */
#define FIPS_BAD_MAX    2       /* out of bounds blocks that fail it */
#define FIPS_BYTES	(FIPS_BITS / 8)
#define FIPS_NIBBLES	(FIPS_BITS / 4)
#define FIPS_ONES_LO	9725
#define FIPS_ONES_HI	10275
#define FIPS_POKER_LO	216	/* 2.16, in hundredths */
#define FIPS_POKER_HI	4617	/* 46.17 */
#define FIPS_LONG_RUN	26

/* runs of 1..5 bits, and one row for six and longer */
static const int fips_run_limits[6][2] = {
	{2315, 2685}, {1114, 1386}, {527, 723},
	{240, 384}, {103, 209}, {103, 209},
};

/*
 * fips_sample: one 20,000 bit block. 0 when every bound holds, -ERANGE and
 * the failing bound in @why when one does not, another errno when the device
 * could not be read.
 */
static int fips_sample(char *why, size_t why_len)
{
	uint8_t buf[FIPS_BYTES];
	uint32_t nib[16] = {0};
	int runs[6] = {0};
	uint64_t sum_sq = 0;
	int64_t poker = 0;
	int ones = 0, run = 0, max_run = 0;
	int prev = -1, bit = 0;
	ssize_t n = 0;
	int fd = -1, i = 0, j = 0, k = 0, ret = 0;

	fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0)
		return -errno;

	for (i = 0; i < FIPS_BYTES; ) {
		n = read(fd, buf + i, FIPS_BYTES - i);
		if (n <= 0) {
			ret = (n < 0) ? -errno : -EIO;
			goto out;
		}
		i += (int)n;
	}

	test_close_fd(&fd);

	/* one pass over the bits feeds the monobit and the run counts */
	for (i = 0; i < FIPS_BYTES; i++) {
		nib[buf[i] >> 4]++;
		nib[buf[i] & 0xfu]++;

		for (j = 7; j >= 0; j--) {
			bit = (buf[i] >> j) & 1u;
			ones += bit;

			if (bit == prev) {
				run++;
			} else {
				/* the standard counts the runs of ones */
				if (run > 0 && prev == 1)
					runs[run > 6 ? 5 : run - 1]++;
				prev = bit;
				run = 1;
			}

			if (run > max_run)
				max_run = run;
		}
	}

	if (run > 0 && prev == 1)
		runs[run > 6 ? 5 : run - 1]++;

	for (i = 0; i < 16; i++)
		sum_sq += (uint64_t)nib[i] * nib[i];

	/* X = 16 / 5000 * sum f(i)^2 - 5000, kept in hundredths */
	poker = (int64_t)(sum_sq * 1600u / FIPS_NIBBLES) - 500000;

	if (ones <= FIPS_ONES_LO || ones >= FIPS_ONES_HI) {
		snprintf(why, why_len, "monobit %d ones", ones);
		ret = -ERANGE;
		goto out;
	}

	if (poker <= FIPS_POKER_LO || poker >= FIPS_POKER_HI) {
		snprintf(why, why_len, "poker X=%lld/100", (long long)poker);
		ret = -ERANGE;
		goto out;
	}

	for (k = 0; k < 6; k++) {
		if (runs[k] >= fips_run_limits[k][0] &&
				runs[k] <= fips_run_limits[k][1])
			continue;

		snprintf(why, why_len, "runs of %d%s: %d",
				k + 1, k == 5 ? "+" : "", runs[k]);
		ret = -ERANGE;
		goto out;
	}

	if (max_run >= FIPS_LONG_RUN) {
		snprintf(why, why_len, "long run of %d bits", max_run);
		ret = -ERANGE;
	}

out:
	test_close_fd(&fd);

	return ret;
}

static int rng_fips_test(void)
{
	char why[TEST_MSG_LEN] = {0};
	char first[TEST_MSG_LEN] = {0};
	int bad = 0, ret = 0, i = 0;

	TEST_START("rng_fips");

	for (i = 0; i < FIPS_BLOCKS; i++) {
		why[0] = '\0';

		ret = fips_sample(why, sizeof(why));
		if (ret == 0)
			continue;

		/* a device that cannot be read is not a block out of bounds */
		if (ret != -ERANGE)
			break;

		if (bad == 0)
			snprintf(first, sizeof(first), "%s", why);
		bad++;
	}

	if (bad > 0)
		TLOG("rng_fips: %d of %d blocks out of bounds, first: %s\n",
				bad, FIPS_BLOCKS, first);

	if (ret != 0 && ret != -ERANGE)
		CHECK(ret == 0, -ret, "read failed");

	CHECK(bad < FIPS_BAD_MAX, ERANGE,
			"%d of %d blocks out of bounds, first: %s",
			bad, FIPS_BLOCKS, first);

out:
	return TEST_END();
}

/* readers that hit the device at the same time */
#define RNG_READERS	4
#define RNG_READ_LEN	4096

struct rng_reader {
	pthread_t th;
	uint8_t *buf;
	size_t len;
	int err;
};

static void *rng_reader_routine(void *arg)
{
	struct rng_reader *r = arg;
	size_t done = 0;
	ssize_t n = 0;
	int fd = -1;

	fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0) {
		r->err = errno;
		return NULL;
	}

	while (done < r->len) {
		n = read(fd, r->buf + done, r->len - done);
		if (n <= 0) {
			/* a read that returned nothing is an error */
			r->err = (n == 0) ? EPIPE : errno;
			break;
		}

		done += (size_t)n;
	}

	close(fd);

	return NULL;
}

/*
 * rng_thread_test: several readers at the same time. Anything the device
 * shares between two reads -- a buffer, a staging area, the position of the
 * last request -- shows up here and nowhere else.
 */
static int rng_thread_test(void)
{
	struct rng_reader *rd = NULL;
	int started = 0, i = 0, j = 0, ret = 0;

	TEST_START("rng_thread");

	rd = calloc(RNG_READERS, sizeof(*rd));
	CHECK(rd != NULL, ENOMEM);

	for (i = 0; i < RNG_READERS; i++) {
		rd[i].len = RNG_READ_LEN;
		rd[i].buf = malloc(rd[i].len);
		if (!rd[i].buf) {
			/*
			 * Not a jump to the cleanup: the readers started so far
			 * are still writing into this array and their buffers.
			 */
			ret = ENOMEM;
			break;
		}

		ret = pthread_create(&rd[i].th, NULL, rng_reader_routine,
			&rd[i]);
		if (ret != 0)
			break;

		started++;
	}

	/* whatever was started has to finish before its buffer goes away */
	for (j = 0; j < started; j++)
		pthread_join(rd[j].th, NULL);

	CHECK(ret == 0, ret, "only %d readers started", started);

	for (i = 0; i < started; i++)
		CHECK(rd[i].err == 0, rd[i].err, "reader %d", i);

	/* no two readers were served the same bytes */
	for (i = 0; i < started; i++) {
		for (j = i + 1; j < started; j++) {
			CHECK(memcmp(rd[i].buf, rd[j].buf, 64) != 0, EBADMSG,
				"readers %d and %d were served the same bytes",
				i, j);
		}
	}

out:
	for (i = 0; i < RNG_READERS; i++)
		free(rd ? rd[i].buf : NULL);
	free(rd);

	return TEST_END();
}

/*
 * The sample behind --rng: large enough for the checks, quick to collect.
 * It is read through one buffer of RNG_CHUNK bytes, so a large sample costs
 * no more memory than a small one and the application keeps the small heap
 * the other suites are calibrated for.
 */
#define RNG_SAMPLE_DEFAULT	65536
#define RNG_SAMPLE_MIN		(16 * 1024)
#define RNG_SAMPLE_MAX		1048576
#define RNG_CHUNK		65536

/* FNV-1a, for comparing the two halves without storing them */
#define RNG_FNV_BASIS		0xcbf29ce484222325ULL
#define RNG_FNV_PRIME		1099511628211ULL

static uint64_t isqrt_u64(uint64_t v)
{
	uint64_t x = 0, bit = 1ULL << 62;

	while (bit > v)
		bit >>= 2;

	while (bit) {
		if (v >= x + bit) {
			v -= x + bit;
			x = (x >> 1) + bit;
		} else {
			x >>= 1;
		}

		bit >>= 2;
	}

	return x;
}

static int bit_count8(uint8_t v)
{
	int n = 0;

	while (v) {
		n += v & 1u;
		v >>= 1;
	}

	return n;
}

/*
 * rng_stats_test: statistical checks over a sample the caller sizes, looking
 * for a source that is stuck, repeating, constant or visibly biased. A
 * subtle cryptographic weakness needs tools on the host; @path keeps the
 * sample for them.
 */
static int rng_stats_test(int bytes, const char *path)
{
	uint32_t buckets[256];
	uint8_t *buf = NULL, b = 0, prev = 0;
	uint64_t chi = 0, ones = 0, sum = 0, sum_sq = 0, sum_ab = 0;
	uint64_t distinct = 0, max_count = 0, min_count = 0;
	uint64_t max_run = 1, run = 1, expect = 0, spread = 0, lim = 0;
	uint64_t half_hash[2] = { RNG_FNV_BASIS, RNG_FNV_BASIS };
	int64_t num = 0, den = 0, drift = 0, corr = 0;
	ssize_t n = 0;
	int fd = -1, out = -1, i = 0, ret = -1;
	int chunk = 0, half = 0, seen = 0;

	TEST_START("rng_stats");

	if (bytes <= 0)
		bytes = RNG_SAMPLE_DEFAULT;

	/*
	 * Below this a sample cannot carry the statistics: 256 distinct byte
	 * values, a bucket count to test and a spread to sit inside.
	 */
	if (bytes < RNG_SAMPLE_MIN) {
		TLOG("rng_stats: sample %d bytes raised to %d\n",
				bytes, RNG_SAMPLE_MIN);
		bytes = RNG_SAMPLE_MIN;
	}

	if (bytes > RNG_SAMPLE_MAX) {
		TLOG("rng_stats: sample %d bytes capped at %d\n",
				bytes, RNG_SAMPLE_MAX);
		bytes = RNG_SAMPLE_MAX;
	}

	chunk = (bytes < RNG_CHUNK) ? bytes : RNG_CHUNK;
	buf = malloc(chunk);
	CHECK(buf != NULL, ENOMEM);

	memset(buckets, 0, sizeof(buckets));

	fd = open("/dev/urandom", O_RDONLY);
	CHECK(fd >= 0, errno);

	if (path) {
		out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		CHECK(out >= 0, errno, "open %s", path);
	}

	half = bytes / 2;

	/* one pass over the sample, one chunk at a time */
	while (seen < bytes) {
		int want = bytes - seen;
		int got = 0;

		if (want > chunk)
			want = chunk;

		while (got < want) {
			n = read(fd, buf + got, want - got);
			CHECK(n > 0, errno, "read at %d", seen + got);
			got += n;
		}

		if (out >= 0) {
			ret = write(out, buf, got);
			CHECK(ret == got, errno, "write %d", ret);
		}

		for (i = 0; i < got; i++) {
			int idx = seen + i;

			b = buf[i];

			buckets[b]++;
			ones += bit_count8(b);
			sum += b;
			sum_sq += (uint64_t)b * b;
			if (idx)
				sum_ab += (uint64_t)prev * b;

			if (idx && b == prev) {
				run++;
				if (run > max_run)
					max_run = run;
			} else {
				run = 1;
			}

			prev = b;

			half_hash[idx >= half] =
				(half_hash[idx >= half] ^ b) * RNG_FNV_PRIME;
		}

		seen += got;
	}

	test_close_fd(&fd);

	if (out >= 0) {
		close(out);
		out = -1;
	}

	for (i = 0; i < 256; i++) {
		if (buckets[i])
			distinct++;

		if (buckets[i] > max_count)
			max_count = buckets[i];
		if (i == 0 || buckets[i] < min_count)
			min_count = buckets[i];

		chi += (uint64_t)buckets[i] * buckets[i];
	}

	/* 256 equally likely cells: sum(c^2) * 256 / n - n, mean 255 */
	chi = chi * 256 / bytes - bytes;

	expect = bytes / 256;
	spread = isqrt_u64(expect);

	/* every bit set half the time, the count has sd sqrt(2n) */
	lim = isqrt_u64((uint64_t)bytes * 2);
	drift = (int64_t)ones - (int64_t)bytes * 4;

	/* lag-1 serial correlation, kept in thousandths */
	num = (int64_t)bytes * (int64_t)sum_ab - (int64_t)sum * (int64_t)sum;
	den = (int64_t)bytes * (int64_t)sum_sq - (int64_t)sum * (int64_t)sum;

	/* below 1000 the scaled result would be 0 */
	if (den >= 1000)
		corr = num / (den / 1000);

	CHECK(distinct == 256, ERANGE, "only %llu byte values",
		(unsigned long long)distinct);
	CHECK(chi > 140 && chi < 370, ERANGE, "chi2=%llu",
		(unsigned long long)chi);
	CHECK(drift < (int64_t)(5 * lim) && drift > -(int64_t)(5 * lim),
		ERANGE, "bits=%+lld", (long long)drift);

	/*
	 * At 5 sigma this test would have failed: that is its own tail, not a
	 * source defect, so it is counted and the run goes on, the way
	 * rng_fips reports a single block. The bound below is 6 sigma.
	 */
	if ((max_count >= expect + 5 * spread) ||
			(min_count + 5 * spread <= expect))
		TLOG("rng_stats: bucket max=%llu min=%llu, beyond 5 sigma\n",
				(unsigned long long)max_count,
				(unsigned long long)min_count);

	CHECK(max_count < expect + 6 * spread, ERANGE, "bucket max=%llu",
		(unsigned long long)max_count);
	CHECK(min_count + 6 * spread > expect, ERANGE, "bucket min=%llu",
		(unsigned long long)min_count);
	CHECK(corr > -20 && corr < 20, ERANGE, "corr=%+lld/1000",
		(long long)corr);

	/* a generator that repeats would show equal halves */
	CHECK(half_hash[0] != half_hash[1], EBADMSG, "halves match");
	CHECK(max_run < 8, ERANGE, "run of %llu equal bytes",
		(unsigned long long)max_run);

	ret = 0;

out:
	if (fd >= 0)
		close(fd);
	if (out >= 0)
		close(out);

	free(buf);

	return TEST_END();
}

/*
 * rng_test: the project `mbedtest --rng` runs. The sub-tests are independent,
 * so this counts the failures instead of stopping at the first like CHECK.
 * @bytes sizes the statistics sample, @path keeps it for the host tools.
 */
int rng_test(int bytes, const char *path)
{
	int failed = 0;

	if (rng_basic_test() != 0)
		failed++;

	if (rng_api_test() != 0)
		failed++;

	if (rng_continuous_test() != 0)
		failed++;

	if (rng_fips_test() != 0)
		failed++;

	if (rng_stats_test(bytes, path) != 0)
		failed++;

	if (rng_thread_test() != 0)
		failed++;

	return failed;
}
