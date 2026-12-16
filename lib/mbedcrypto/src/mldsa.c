// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * ML-DSA signature verification (FIPS 204)
 *
 * Independent implementation of the FIPS 204 verification algorithms:
 * Algorithms 3, 8, 21, 23, 27, 28, 29, 30, 36, 40, 41 and 42.  One
 * arithmetic core serves ML-DSA-44, ML-DSA-65 and ML-DSA-87; the
 * parameter set is selected at run time.
 *
 * Only public data is handled here.  Signing and key generation are
 * outside the TEE.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mbedcrypto/mldsa.h>
#include <mbedcrypto/sha3.h>

#define MLDSA_N			256
#define MLDSA_Q			8380417
#define MLDSA_D			13
#define MLDSA_QINV		58728449
#define MLDSA_MAX_K		8
#define MLDSA_MAX_L		7
#define MLDSA_MAX_CTILDE	64
#define MLDSA_POLYT1_BYTES	320
#define MLDSA_POLYW1_MAX_BYTES	192
#define MLDSA_UNIFORM_BLOCK	168
#define MLDSA_CHALLENGE_BLOCK	136
#define MLDSA_NTT_SCALE		41978

/* FIPS 204 Section 4 parameter sets. */
struct mldsa_params {
	uint8_t k;
	uint8_t l;
	uint8_t ctilde_bytes;
	uint8_t omega;
	uint8_t tau;
	uint16_t beta;
	uint16_t pk_bytes;
	uint16_t sig_bytes;
	uint16_t polyz_bytes;
	uint8_t polyw1_bytes;
	int32_t gamma1;
	int32_t gamma2;
};

static const struct mldsa_params mldsa_params_44 = {
	.k = 4,
	.l = 4,
	.ctilde_bytes = 32,
	.omega = 80,
	.tau = 39,
	.beta = 78,
	.pk_bytes = MBEDCRYPTO_MLDSA44_PUBLIC_KEY_SIZE,
	.sig_bytes = MBEDCRYPTO_MLDSA44_SIGNATURE_SIZE,
	.polyz_bytes = 576,
	.polyw1_bytes = 192,
	.gamma1 = 1 << 17,
	.gamma2 = (MLDSA_Q - 1) / 88,
};

static const struct mldsa_params mldsa_params_65 = {
	.k = 6,
	.l = 5,
	.ctilde_bytes = 48,
	.omega = 55,
	.tau = 49,
	.beta = 196,
	.pk_bytes = MBEDCRYPTO_MLDSA65_PUBLIC_KEY_SIZE,
	.sig_bytes = MBEDCRYPTO_MLDSA65_SIGNATURE_SIZE,
	.polyz_bytes = 640,
	.polyw1_bytes = 128,
	.gamma1 = 1 << 19,
	.gamma2 = (MLDSA_Q - 1) / 32,
};

static const struct mldsa_params mldsa_params_87 = {
	.k = 8,
	.l = 7,
	.ctilde_bytes = 64,
	.omega = 75,
	.tau = 60,
	.beta = 120,
	.pk_bytes = MBEDCRYPTO_MLDSA87_PUBLIC_KEY_SIZE,
	.sig_bytes = MBEDCRYPTO_MLDSA87_SIGNATURE_SIZE,
	.polyz_bytes = 640,
	.polyw1_bytes = 128,
	.gamma1 = 1 << 19,
	.gamma2 = (MLDSA_Q - 1) / 32,
};

struct mldsa_poly {
	int32_t c[MLDSA_N];
};

/* One matrix element and one t1 element at a time: A is regenerated
 * from rho for each row, so the K x L matrix is never stored. */
struct mldsa_workspace {
	struct mldsa_poly z[MLDSA_MAX_L];
	struct mldsa_poly a;
	struct mldsa_poly t1;
	struct mldsa_poly w;
	struct mldsa_poly challenge;
	int64_t acc[MLDSA_N];
	uint8_t hint[MLDSA_MAX_K * MLDSA_N];
	uint8_t w1_buf[MLDSA_POLYW1_MAX_BYTES];
	uint8_t rho[32];
	uint8_t mu[64];
	uint8_t c[MLDSA_MAX_CTILDE];
	uint8_t c2[MLDSA_MAX_CTILDE];
};

static const struct mldsa_params *mldsa_params_for(int alg)
{
	switch (alg) {
	case MBEDCRYPTO_MLDSA_44:
		return &mldsa_params_44;
	case MBEDCRYPTO_MLDSA_65:
		return &mldsa_params_65;
	case MBEDCRYPTO_MLDSA_87:
		return &mldsa_params_87;
	default:
		return NULL;
	}
}

/* ------------------------------------------------------------------ */
/*  Modular arithmetic                                                 */
/* ------------------------------------------------------------------ */

static int32_t mldsa_montgomery_reduce(int64_t a)
{
	int32_t t = (int32_t)((int64_t)(int32_t)a * MLDSA_QINV);

	return (int32_t)((a - (int64_t)t * MLDSA_Q) >> 32);
}

static int32_t mldsa_reduce32(int32_t a)
{
	int32_t t = (a + (1 << 22)) >> 23;

	return a - t * MLDSA_Q;
}

static int32_t mldsa_caddq(int32_t a)
{
	return a + ((a >> 31) & MLDSA_Q);
}

/*
 * zetas[i] = 1753^bitrev8(i) mod q, in Montgomery form (times 2^32).
 * Generated from the FIPS 204 Section 7.5 definition; zetas[0] is
 * unused by the butterflies below.
 */
static const int32_t mldsa_zetas[MLDSA_N] = {
	0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468,
	1826347, 2353451, -359251, -2091905, 3119733, -2884855, 3111497,
	2680103, 2725464, 1024112, -1079900, 3585928, -549488, -1119584,
	2619752, -2108549, -2118186, -3859737, -1399561, -3277672, 1757237,
	-19422, 4010497, 280005, 2706023, 95776, 3077325, 3530437, -1661693,
	-3592148, -2537516, 3915439, -3861115, -3043716, 3574422, -2867647,
	3539968, -300467, 2348700, -539299, -1699267, -1643818, 3505694,
	-3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354,
	954230, 3881043, 3900724, -2556880, 2071892, -2797779, -3930395,
	-1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221,
	-1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928,
	126922, 3412210, -983419, 2147896, 2715295, -2967645, -3693493,
	-411027, -2477047, -671102, -1228525, -22981, -1308169, -381987,
	1349076, 1852771, -1430430, -3343383, 264944, 508951, 3097992,
	44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064,
	-3249728, 2389356, -210977, 759969, -1316856, 189548, -3553272,
	3159746, -1851402, -2409325, -177440, 1315589, 1341330, 1285669,
	-1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961,
	2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433,
	-3562462, 266997, 2434439, -1235728, 3513181, -3520352, -3759364,
	-1197226, -3193378, 900702, 1859098, 909542, 819034, 495491,
	-1613174, -43260, -522500, -655327, -3122442, 2031748, 3207046,
	-3556995, -525098, -768622, -3595838, 342297, 286988, -2437823,
	4108315, 3437287, -3342277, 1735879, 203044, 2842341, 2691481,
	-2590150, 1265009, 4055324, 1247620, 2486353, 1595974, -3767016,
	1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970,
	-1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115,
	-1962642, -1279661, 1917081, -2546312, -1374803, 1500165, 777191,
	2235880, 3406031, -542412, -2831860, -1671176, -1846953, -2584293,
	-3724270, 594136, -3776993, -2013608, 2432395, 2454455, -164721,
	1957272, 3369112, 185531, -1207385, -3183426, 162844, 1616392,
	3014001, 810149, 1652634, -3694233, -1799107, -3038916, 3523897,
	3866901, 269760, 2213111, -975884, 1717735, 472078, -426683,
	1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893,
	-2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842,
	-3545687, -554416, 3919660, -48306, -1362209, 3937738, 1400424,
	-846154, 1976782,
};

/* FIPS 204 Algorithm 41: NTT in place. */
static void mldsa_ntt(int32_t a[MLDSA_N])
{
	unsigned int len = 0, start = 0, j = 0, m = 0;
	int32_t z = 0, t = 0;

	for (len = 128; len >= 1; len >>= 1) {
		for (start = 0; start < MLDSA_N; start += 2 * len) {
			z = mldsa_zetas[++m];
			for (j = start; j < start + len; j++) {
				t = mldsa_montgomery_reduce(
					(int64_t)z * a[j + len]);
				a[j + len] = a[j] - t;
				a[j] = a[j] + t;
			}
		}
	}
}

/* FIPS 204 Algorithm 42: NTT^-1 and multiplication by 2^32. */
static void mldsa_invntt(int32_t a[MLDSA_N])
{
	unsigned int len = 0, start = 0, j = 0, m = MLDSA_N;
	int32_t z = 0, t = 0;

	for (len = 1; len < MLDSA_N; len <<= 1) {
		for (start = 0; start < MLDSA_N; start += 2 * len) {
			z = -mldsa_zetas[--m];
			for (j = start; j < start + len; j++) {
				t = a[j];
				a[j] = t + a[j + len];
				a[j + len] = t - a[j + len];
				a[j + len] = mldsa_montgomery_reduce(
					(int64_t)z * a[j + len]);
			}
		}
	}

	/* 41978 = 2^32 * 2^32 * 256^-1 mod q. */
	for (j = 0; j < MLDSA_N; j++)
		a[j] = mldsa_montgomery_reduce(
			(int64_t)a[j] * MLDSA_NTT_SCALE);
}

/* FIPS 204 Algorithm 36: Decompose. */
static int32_t mldsa_decompose(int32_t *a0, int32_t a, int32_t gamma2)
{
	int32_t alpha = 2 * gamma2;
	int32_t r0 = a % alpha;
	int32_t r1 = 0;

	if (r0 > gamma2)
		r0 -= alpha;
	if (a - r0 == MLDSA_Q - 1) {
		r1 = 0;
		r0 -= 1;
	} else {
		r1 = (a - r0) / alpha;
	}

	*a0 = r0;
	return r1;
}

/* FIPS 204 Algorithm 40: UseHint. */
static int32_t mldsa_use_hint(int32_t a, unsigned int hint, int32_t gamma2)
{
	int32_t a0 = 0;
	int32_t a1 = mldsa_decompose(&a0, a, gamma2);
	int32_t m = (MLDSA_Q - 1) / (2 * gamma2);

	if (hint == 0)
		return a1;
	if (a0 > 0)
		return (a1 + 1) % m;
	return (a1 - 1 + m) % m;
}

/* ------------------------------------------------------------------ */
/*  Polynomial operations                                              */
/* ------------------------------------------------------------------ */

static void mldsa_poly_reduce(struct mldsa_poly *p)
{
	unsigned int i = 0;

	for (i = 0; i < MLDSA_N; i++)
		p->c[i] = mldsa_reduce32(p->c[i]);
}

static void mldsa_poly_caddq(struct mldsa_poly *p)
{
	unsigned int i = 0;

	for (i = 0; i < MLDSA_N; i++)
		p->c[i] = mldsa_caddq(p->c[i]);
}

static void mldsa_poly_shiftl(struct mldsa_poly *p)
{
	unsigned int i = 0;

	for (i = 0; i < MLDSA_N; i++)
		p->c[i] <<= MLDSA_D;
}

static void mldsa_poly_invntt(struct mldsa_poly *p)
{
	mldsa_invntt(p->c);
}

static int mldsa_poly_chknorm(const struct mldsa_poly *p, int32_t bound)
{
	unsigned int i = 0;

	/* FIPS 204 requires the norm to be strictly below the bound. */
	for (i = 0; i < MLDSA_N; i++) {
		if (p->c[i] >= bound || p->c[i] <= -bound)
			return 1;
	}

	return 0;
}

/* ------------------------------------------------------------------ */
/*  Sampling                                                           */
/* ------------------------------------------------------------------ */

static unsigned int mldsa_rej_uniform(int32_t *out, unsigned int len,
		const uint8_t *buf, unsigned int buflen)
{
	unsigned int ctr = 0, pos = 0;
	uint32_t t = 0;

	while (ctr < len && pos + 3 <= buflen) {
		t = buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16);
		pos += 3;
		t &= 0x7FFFFF;
		if (t < MLDSA_Q)
			out[ctr++] = (int32_t)t;
	}

	return ctr;
}

/* FIPS 204 Algorithm 30: RejNTTPoly. */
static __attribute__((noinline)) void mldsa_sample_uniform(
		struct mldsa_poly *p, const uint8_t rho[32], uint16_t nonce)
{
	/*
	 * The squeeze block is a multiple of three, so a sample never
	 * straddles two blocks and no bytes have to be carried over.
	 */
	uint8_t buf[MLDSA_UNIFORM_BLOCK];
	uint8_t nonce_le[2];
	struct mbedcrypto_sha3_ctx state;
	unsigned int ctr = 0;

	nonce_le[0] = (uint8_t)nonce;
	nonce_le[1] = (uint8_t)(nonce >> 8);

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE128);
	mbedcrypto_sha3_update(&state, rho, 32);
	mbedcrypto_sha3_update(&state, nonce_le, 2);

	do {
		mbedcrypto_sha3_squeeze(&state, buf, sizeof(buf));
		ctr += mldsa_rej_uniform(p->c + ctr, MLDSA_N - ctr, buf,
			sizeof(buf));
	} while (ctr < MLDSA_N);

	mbedcrypto_sha3_cleanup(&state);
}

/* FIPS 204 Algorithm 29: SampleInBall. */
static __attribute__((noinline)) void mldsa_sample_challenge(
		struct mldsa_poly *p, const uint8_t *seed,
		unsigned int seed_len, unsigned int tau)
{
	uint8_t buf[MLDSA_CHALLENGE_BLOCK];
	struct mbedcrypto_sha3_ctx state;
	uint64_t signs = 0;
	unsigned int i = 0, b = 0, pos = 0;

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, seed, seed_len);
	mbedcrypto_sha3_squeeze(&state, buf, sizeof(buf));

	for (i = 0; i < 8; i++)
		signs |= (uint64_t)buf[i] << (8 * i);
	pos = 8;

	for (i = 0; i < MLDSA_N; i++)
		p->c[i] = 0;
	for (i = MLDSA_N - tau; i < MLDSA_N; i++) {
		do {
			if (pos >= sizeof(buf)) {
				mbedcrypto_sha3_squeeze(&state, buf,
					sizeof(buf));
				pos = 0;
			}
			b = buf[pos++];
		} while (b > i);
		p->c[i] = p->c[b];
		p->c[b] = 1 - 2 * (int32_t)(signs & 1);
		signs >>= 1;
	}

	mbedcrypto_sha3_cleanup(&state);
}

/* ------------------------------------------------------------------ */
/*  Encoding                                                           */
/* ------------------------------------------------------------------ */

/* FIPS 204 Algorithm 23: pkDecode, one t1 element at a time. */
static void mldsa_decode_t1(struct mldsa_poly *t, const uint8_t *p)
{
	unsigned int j = 0;

	for (j = 0; j < MLDSA_N / 4; j++) {
		t->c[4 * j + 0] = (p[5 * j + 0] | (p[5 * j + 1] << 8)) & 0x3FF;
		t->c[4 * j + 1] = ((p[5 * j + 1] >> 2) |
				   (p[5 * j + 2] << 6)) & 0x3FF;
		t->c[4 * j + 2] = ((p[5 * j + 2] >> 4) |
				   (p[5 * j + 3] << 4)) & 0x3FF;
		t->c[4 * j + 3] = ((p[5 * j + 3] >> 6) |
				   (p[5 * j + 4] << 2)) & 0x3FF;
	}
}

/* FIPS 204 Algorithm 27: sigDecode, z part. */
static int mldsa_decode_z(struct mldsa_poly *z, const uint8_t *sig,
		const struct mldsa_params *params)
{
	const uint8_t *a = sig, *p = NULL;
	struct mldsa_poly *poly = NULL;
	unsigned int i = 0, j = 0;
	int32_t bound = params->gamma1 - params->beta;
	int32_t c0 = 0, c1 = 0, c2 = 0, c3 = 0;

	for (i = 0; i < params->l; i++) {
		p = a + i * params->polyz_bytes;
		poly = &z[i];

		/* ML-DSA-44 uses 18-bit z; 65 and 87 use 20-bit z. */
		if (params->gamma1 == (1 << 17)) {
			for (j = 0; j < MLDSA_N / 4; j++) {
				c0 = (p[9 * j + 0] |
				      (p[9 * j + 1] << 8) |
				      (p[9 * j + 2] << 16)) & 0x3FFFF;
				c1 = ((p[9 * j + 2] >> 2) |
				      (p[9 * j + 3] << 6) |
				      (p[9 * j + 4] << 14)) & 0x3FFFF;
				c2 = ((p[9 * j + 4] >> 4) |
				      (p[9 * j + 5] << 4) |
				      (p[9 * j + 6] << 12)) & 0x3FFFF;
				c3 = ((p[9 * j + 6] >> 6) |
				      (p[9 * j + 7] << 2) |
				      (p[9 * j + 8] << 10)) & 0x3FFFF;

				poly->c[4 * j + 0] = params->gamma1 - c0;
				poly->c[4 * j + 1] = params->gamma1 - c1;
				poly->c[4 * j + 2] = params->gamma1 - c2;
				poly->c[4 * j + 3] = params->gamma1 - c3;
			}
		} else {
			for (j = 0; j < MLDSA_N / 2; j++) {
				c0 = (p[5 * j + 0] |
				      (p[5 * j + 1] << 8) |
				      (p[5 * j + 2] << 16)) & 0xFFFFF;
				c1 = ((p[5 * j + 2] >> 4) |
				      (p[5 * j + 3] << 4) |
				      (p[5 * j + 4] << 12));

				poly->c[2 * j + 0] = params->gamma1 - c0;
				poly->c[2 * j + 1] = params->gamma1 - c1;
			}
		}

		if (mldsa_poly_chknorm(poly, bound))
			return -1;
	}

	return 0;
}

/* FIPS 204 Algorithm 21: HintBitUnpack. */
static int mldsa_decode_hint(uint8_t *hint, const uint8_t *sig,
		const struct mldsa_params *params)
{
	unsigned int i = 0, j = 0, k = 0;

	memset(hint, 0, params->k * MLDSA_N);

	for (i = 0; i < params->k; i++) {
		if (sig[params->omega + i] < k ||
		    sig[params->omega + i] > params->omega)
			return -1;

		for (j = k; j < sig[params->omega + i]; j++) {
			if (j > k && sig[j] <= sig[j - 1])
				return -1;
			hint[i * MLDSA_N + sig[j]] = 1;
		}

		k = sig[params->omega + i];
	}

	for (j = k; j < params->omega; j++) {
		if (sig[j] != 0)
			return -1;
	}

	return 0;
}

/* FIPS 204 Algorithm 27: sigDecode. */
static int mldsa_decode_sig(uint8_t *c, struct mldsa_poly *z, uint8_t *hint,
		const uint8_t *sig, const struct mldsa_params *params)
{
	const uint8_t *p = sig;

	memcpy(c, p, params->ctilde_bytes);
	p += params->ctilde_bytes;

	if (mldsa_decode_z(z, p, params) != 0)
		return -1;
	p += params->l * params->polyz_bytes;

	if (mldsa_decode_hint(hint, p, params) != 0)
		return -1;

	return 0;
}

/* FIPS 204 Algorithm 28: w1Encode, one element at a time. */
static void mldsa_encode_w1(uint8_t *out, const struct mldsa_poly *w1,
		const struct mldsa_params *params)
{
	unsigned int j = 0;

	/* ML-DSA-44 uses 6-bit w1; 65 and 87 use 4-bit w1. */
	if (params->gamma2 == (MLDSA_Q - 1) / 88) {
		for (j = 0; j < MLDSA_N / 4; j++) {
			out[3 * j + 0] = (uint8_t)
				(w1->c[4 * j + 0] | (w1->c[4 * j + 1] << 6));
			out[3 * j + 1] = (uint8_t)
				((w1->c[4 * j + 1] >> 2) |
				 (w1->c[4 * j + 2] << 4));
			out[3 * j + 2] = (uint8_t)
				((w1->c[4 * j + 2] >> 4) |
				 (w1->c[4 * j + 3] << 2));
		}
	} else {
		for (j = 0; j < MLDSA_N / 2; j++)
			out[j] = (uint8_t)
				(w1->c[2 * j + 0] | (w1->c[2 * j + 1] << 4));
	}
}

/* FIPS 204 Algorithm 40: UseHint over one element. */
static void mldsa_use_hint_poly(struct mldsa_poly *w, const uint8_t *hint,
		int32_t gamma2)
{
	unsigned int i = 0;

	for (i = 0; i < MLDSA_N; i++)
		w->c[i] = mldsa_use_hint(w->c[i], hint[i], gamma2);
}

/* ------------------------------------------------------------------ */
/*  Verification                                                       */
/* ------------------------------------------------------------------ */

/*
 * w = A[i] * z - c * t1[i] * 2^d for one row.  A[i][j] is sampled and
 * used once; NTT outputs stay below 12q, so |acc| < 228 q^2, under the
 * q * 2^31 bound of montgomery_reduce().
 */
static void mldsa_row_accumulate(struct mldsa_workspace *ws,
		const struct mldsa_params *params, unsigned int row)
{
	unsigned int i = 0, j = 0;

	for (i = 0; i < MLDSA_N; i++)
		ws->acc[i] = 0;

	for (j = 0; j < params->l; j++) {
		mldsa_sample_uniform(&ws->a, ws->rho,
			(uint16_t)((row << 8) + j));
		for (i = 0; i < MLDSA_N; i++)
			ws->acc[i] += (int64_t)ws->a.c[i] * ws->z[j].c[i];
	}

	for (i = 0; i < MLDSA_N; i++) {
		ws->acc[i] -= (int64_t)ws->challenge.c[i] * ws->t1.c[i];
		ws->w.c[i] = mldsa_montgomery_reduce(ws->acc[i]);
	}
}

/* FIPS 204 Algorithm 3: ML-DSA.Verify. */
int mbedcrypto_mldsa_verify(int alg, const uint8_t *sig, size_t siglen,
		const uint8_t *msg, size_t msglen,
		const uint8_t *ctx, size_t ctxlen,
		const uint8_t *pk, size_t pklen)
{
	const struct mldsa_params *params = mldsa_params_for(alg);
	struct mldsa_workspace *ws = NULL;
	struct mbedcrypto_sha3_ctx state;
	const uint8_t *t1_encoded = NULL;
	uint8_t pre[2 + MBEDCRYPTO_MLDSA_CONTEXT_MAX];
	unsigned int i = 0;
	int ret = -EBADMSG;

	if (!params)
		return -EINVAL;
	if (!sig || !pk)
		return -EINVAL;
	if (msglen != 0 && !msg)
		return -EINVAL;
	if (ctxlen != 0 && !ctx)
		return -EINVAL;
	if (ctxlen > MBEDCRYPTO_MLDSA_CONTEXT_MAX)
		return -EINVAL;
	if (siglen != params->sig_bytes || pklen != params->pk_bytes)
		return -EINVAL;

	ws = malloc(sizeof(*ws));
	if (!ws)
		return -ENOMEM;

	pre[0] = 0;
	pre[1] = (uint8_t)ctxlen;
	if (ctxlen != 0)
		memcpy(pre + 2, ctx, ctxlen);

	memcpy(ws->rho, pk, 32);
	if (mldsa_decode_sig(ws->c, ws->z, ws->hint, sig, params) != 0)
		goto out;

	/* tr = SHAKE256(pk, 64) */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, pk, params->pk_bytes);
	mbedcrypto_sha3_final(&state, ws->mu, 64);
	mbedcrypto_sha3_cleanup(&state);

	/* mu = SHAKE256(tr || 0x00 || ctxlen || ctx || msg, 64) */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, ws->mu, 64);
	mbedcrypto_sha3_update(&state, pre, 2 + ctxlen);
	if (msglen != 0)
		mbedcrypto_sha3_update(&state, msg, msglen);
	mbedcrypto_sha3_final(&state, ws->mu, 64);
	mbedcrypto_sha3_cleanup(&state);

	mldsa_sample_challenge(&ws->challenge, ws->c,
		params->ctilde_bytes, params->tau);
	mldsa_ntt(ws->challenge.c);

	for (i = 0; i < params->l; i++)
		mldsa_ntt(ws->z[i].c);

	/* c2 = SHAKE256(mu || w1Encode(w1'), ctilde_bytes); each w1'
	 * element is hashed before the next row starts. */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, ws->mu, 64);

	t1_encoded = pk + 32;
	for (i = 0; i < params->k; i++) {
		mldsa_decode_t1(&ws->t1, t1_encoded);
		t1_encoded += MLDSA_POLYT1_BYTES;
		mldsa_poly_shiftl(&ws->t1);
		mldsa_ntt(ws->t1.c);

		mldsa_row_accumulate(ws, params, i);

		mldsa_poly_reduce(&ws->w);
		mldsa_poly_invntt(&ws->w);
		mldsa_poly_caddq(&ws->w);
		mldsa_use_hint_poly(&ws->w, &ws->hint[i * MLDSA_N],
			params->gamma2);

		mldsa_encode_w1(ws->w1_buf, &ws->w, params);
		mbedcrypto_sha3_update(&state, ws->w1_buf,
			params->polyw1_bytes);
	}

	mbedcrypto_sha3_final(&state, ws->c2, params->ctilde_bytes);
	mbedcrypto_sha3_cleanup(&state);

	if (mbedcrypto_ct_memcmp(ws->c, ws->c2, params->ctilde_bytes) == 0)
		ret = 0;

out:
	mbedcrypto_zeroize(ws, sizeof(*ws));
	free(ws);
	return ret;
}
