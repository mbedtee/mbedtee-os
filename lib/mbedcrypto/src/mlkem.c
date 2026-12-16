// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * ML-KEM (FIPS 203)
 *
 * Independent implementation of the FIPS 203 algorithms: K-PKE.Decrypt,
 * K-PKE.Encrypt, ML-KEM.Decaps, and with CONFIG_MBEDCRYPTO_MLKEM_FULL
 * also K-PKE.KeyGen, ML-KEM.KeyGen and ML-KEM.Encaps.  One arithmetic
 * core serves ML-KEM-512, ML-KEM-768 and ML-KEM-1024; the parameter set
 * is selected at run time.
 *
 * Written from the standard.  The byte formats (what ByteEncode12 puts
 * where, how a ciphertext splits into u and v) were checked against the
 * public-domain pq-crystals reference implementation; no code from it
 * is used here.
 *
 * Decapsulation re-encrypts the message it just decrypted, so both
 * halves of K-PKE live here.  The decrypted message and the coins
 * derived from it are secret: they are wiped before this file returns,
 * and the only decision taken on them is the final constant-time
 * choice between the two candidate keys.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <mbedcrypto/mlkem.h>
#include <mbedcrypto/sha3.h>

#define MLKEM_N			256
#define MLKEM_Q			3329
#define MLKEM_QINV		(-3327)	/* q^-1 mod 2^16 */
#define MLKEM_SEED_SIZE		32
#define MLKEM_MAX_K		4
#define MLKEM_MAX_CT		MBEDCRYPTO_MLKEM1024_CIPHERTEXT_SIZE
#define MLKEM_XOF_BLOCK		168
#define MLKEM_POLY_BYTES		384

/* FIPS 203 Section 8 parameter sets. */
struct mlkem_params {
	uint8_t k;
	uint8_t eta1;
	uint8_t du;
	uint8_t dv;
	uint16_t ct_bytes;
	uint16_t dk_bytes;
};

static const struct mlkem_params mlkem_params_512 = {
	.k = 2,
	.eta1 = 3,
	.du = 10,
	.dv = 4,
	.ct_bytes = MBEDCRYPTO_MLKEM512_CIPHERTEXT_SIZE,
	.dk_bytes = MBEDCRYPTO_MLKEM512_DECAPSULATION_KEY_SIZE,
};

static const struct mlkem_params mlkem_params_768 = {
	.k = 3,
	.eta1 = 2,
	.du = 10,
	.dv = 4,
	.ct_bytes = MBEDCRYPTO_MLKEM768_CIPHERTEXT_SIZE,
	.dk_bytes = MBEDCRYPTO_MLKEM768_DECAPSULATION_KEY_SIZE,
};

static const struct mlkem_params mlkem_params_1024 = {
	.k = 4,
	.eta1 = 2,
	.du = 11,
	.dv = 5,
	.ct_bytes = MBEDCRYPTO_MLKEM1024_CIPHERTEXT_SIZE,
	.dk_bytes = MBEDCRYPTO_MLKEM1024_DECAPSULATION_KEY_SIZE,
};

static const struct mlkem_params *mlkem_params_for(int alg)
{
	switch (alg) {
	case MBEDCRYPTO_MLKEM_512:
		return &mlkem_params_512;
	case MBEDCRYPTO_MLKEM_768:
		return &mlkem_params_768;
	case MBEDCRYPTO_MLKEM_1024:
		return &mlkem_params_1024;
	default:
		return NULL;
	}
}

/* y is the k-vector (s_hat in keygen, y_hat in encrypt); acc, tmp, a
 * and mu are single polynomials with a role per operation. */
struct mlkem_workspace {
	int16_t y[MLKEM_MAX_K][MLKEM_N];
	int16_t acc[MLKEM_N];
	int16_t tmp[MLKEM_N];
	int16_t a[MLKEM_N];
	int16_t mu[MLKEM_N];
	uint8_t noise[64 * 3];
	uint8_t ct[MLKEM_MAX_CT];
	uint8_t msg[MLKEM_SEED_SIZE];
	uint8_t kr[2 * MLKEM_SEED_SIZE];
	uint8_t kbar[MLKEM_SEED_SIZE];
};

/* ------------------------------------------------------------------ */
/*  Arithmetic modulo q                                                */
/* ------------------------------------------------------------------ */

/*
 * Twiddle factors for the 7-layer transform, in Montgomery form with
 * R = 2^16: zeta[i] = 17^bitrev7(i) * R mod q, centred.
 */
static const int16_t mlkem_zetas[128] = {
	-1044, -758, -359, -1517, 1493, 1422, 287, 202,
	-171, 622, 1577, 182, 962, -1202, -1474, 1468,
	573, -1325, 264, 383, -829, 1458, -1602, -130,
	-681, 1017, 732, 608, -1542, 411, -205, -1571,
	1223, 652, -552, 1015, -1293, 1491, -282, -1544,
	516, -8, -320, -666, -1618, -1162, 126, 1469,
	-853, -90, -271, 830, 107, -1421, -247, -951,
	-398, 961, -1508, -725, 448, -1065, 677, -1275,
	-1103, 430, 555, 843, -1251, 871, 1550, 105,
	422, 587, 177, -235, -291, -460, 1574, 1653,
	-246, 778, 1159, -147, -777, 1483, -602, 1119,
	-1590, 644, -872, 349, 418, 329, -156, -75,
	817, 1097, 603, 610, 1322, -1285, -1465, 384,
	-1215, -136, 1218, -1335, -874, 220, -1187, -1659,
	-1185, -1530, -1278, 794, -1510, -854, -870, 478,
	-108, -308, 996, 991, 958, -1460, 1522, 1628,
};

/* a * R^-1 mod q, for |a| <= q * 2^15. */
static int16_t mlkem_montgomery_reduce(int32_t a)
{
	int16_t t = (int16_t)((int16_t)a * MLKEM_QINV);

	return (int16_t)((a - (int32_t)t * MLKEM_Q) >> 16);
}

/* Centred remainder for |a| < 2^15: the result is within (q - 1) / 2. */
static int16_t mlkem_barrett_reduce(int16_t a)
{
	const int16_t v = (int16_t)(((1L << 26) + MLKEM_Q / 2) / MLKEM_Q);
	int16_t t = (int16_t)(((int32_t)v * a + (1L << 25)) >> 26);

	t = (int16_t)(t * MLKEM_Q);

	return (int16_t)(a - t);
}

static int16_t mlkem_fqmul(int16_t a, int16_t b)
{
	return mlkem_montgomery_reduce((int32_t)a * b);
}

/* FIPS 203 Algorithm 9: NTT in place, then a Barrett reduction. */
static void mlkem_ntt(int16_t *r)
{
	unsigned int len = 0, start = 0, j = 0, k = 1, i = 0;
	int16_t t = 0, zeta = 0;

	for (len = 128; len >= 2; len >>= 1) {
		for (start = 0; start < MLKEM_N; start = j + len) {
			zeta = mlkem_zetas[k++];
			for (j = start; j < start + len; j++) {
				t = mlkem_fqmul(zeta, r[j + len]);
				r[j + len] = (int16_t)(r[j] - t);
				r[j] = (int16_t)(r[j] + t);
			}
		}
	}

	for (i = 0; i < MLKEM_N; i++)
		r[i] = mlkem_barrett_reduce(r[i]);
}

/* FIPS 203 Algorithm 10: NTT^-1 and multiplication by 2^16. */
static void mlkem_invntt(int16_t *r)
{
	const int16_t f = 1441;	/* 2^25 mod q: 1/128 and one R at once */
	unsigned int len = 0, start = 0, j = 0;
	int k = 127;
	int16_t t = 0, zeta = 0;

	for (len = 2; len <= 128; len <<= 1) {
		for (start = 0; start < MLKEM_N; start = j + len) {
			zeta = mlkem_zetas[k--];
			for (j = start; j < start + len; j++) {
				t = r[j];
				r[j] = mlkem_barrett_reduce(t + r[j + len]);
				r[j + len] = (int16_t)(r[j + len] - t);
				r[j + len] = mlkem_fqmul(zeta, r[j + len]);
			}
		}
	}

	for (j = 0; j < MLKEM_N; j++)
		r[j] = mlkem_fqmul(r[j], f);
}

/* FIPS 203 Algorithm 11: BaseCaseMultiply, two coefficients at a time. */
static void mlkem_basemul2(int16_t *r, const int16_t *a, const int16_t *b,
		int16_t zeta)
{
	r[0] = mlkem_fqmul(a[1], b[1]);
	r[0] = (int16_t)(mlkem_fqmul(r[0], zeta) + mlkem_fqmul(a[0], b[0]));
	r[1] = (int16_t)(mlkem_fqmul(a[0], b[1]) + mlkem_fqmul(a[1], b[0]));
}

/* FIPS 203 Algorithm 12: MultiplyNTTs. */
static void mlkem_basemul(int16_t *r, const int16_t *a, const int16_t *b)
{
	unsigned int i = 0;

	for (i = 0; i < MLKEM_N / 4; i++) {
		mlkem_basemul2(&r[4 * i], &a[4 * i], &b[4 * i],
			mlkem_zetas[64 + i]);
		mlkem_basemul2(&r[4 * i + 2], &a[4 * i + 2], &b[4 * i + 2],
			(int16_t)-mlkem_zetas[64 + i]);
	}
}

static void mlkem_poly_reduce(int16_t *r)
{
	unsigned int i = 0;

	for (i = 0; i < MLKEM_N; i++)
		r[i] = mlkem_barrett_reduce(r[i]);
}

/* Centred representative to the range [0, q). */
static int16_t mlkem_freeze(int16_t a)
{
	int16_t t = mlkem_barrett_reduce(a);

	return (int16_t)(t + ((t >> 15) & MLKEM_Q));
}

static int16_t mlkem_compress(int16_t a, unsigned int d)
{
	uint32_t t = (uint32_t)mlkem_freeze(a) << d;

	return (int16_t)(((t + MLKEM_Q / 2) / MLKEM_Q) & ((1u << d) - 1));
}

static int16_t mlkem_decompress(int16_t a, unsigned int d)
{
	uint32_t t = (uint32_t)a * MLKEM_Q + (1u << (d - 1));

	return (int16_t)(t >> d);
}

/* ------------------------------------------------------------------ */
/*  Bit packing                                                        */
/* ------------------------------------------------------------------ */

/* FIPS 203 ByteEncode_d: d bits per coefficient, low bits first. */
static void mlkem_pack(uint8_t *out, const int16_t *c, unsigned int d)
{
	uint32_t acc = 0;
	unsigned int bits = 0, i = 0;
	size_t pos = 0;

	for (i = 0; i < MLKEM_N; i++) {
		acc |= (uint32_t)c[i] << bits;
		bits += d;
		while (bits >= 8) {
			out[pos++] = (uint8_t)acc;
			acc >>= 8;
			bits -= 8;
		}
	}
}

static void mlkem_unpack(int16_t *c, const uint8_t *in, unsigned int d)
{
	uint32_t acc = 0;
	unsigned int bits = 0, i = 0;
	size_t pos = 0;

	for (i = 0; i < MLKEM_N; i++) {
		while (bits < d) {
			acc |= (uint32_t)in[pos++] << bits;
			bits += 8;
		}
		c[i] = (int16_t)(acc & ((1u << d) - 1));
		acc >>= d;
		bits -= d;
	}
}

/* ------------------------------------------------------------------ */
/*  Sampling                                                           */
/* ------------------------------------------------------------------ */

static unsigned int mlkem_rej_uniform(int16_t *out, unsigned int len,
		const uint8_t *buf, unsigned int buflen)
{
	unsigned int ctr = 0, pos = 0;
	uint16_t v0 = 0, v1 = 0;

	while (ctr < len && pos + 3 <= buflen) {
		v0 = (uint16_t)((buf[pos] | (buf[pos + 1] << 8)) & 0xFFF);
		v1 = (uint16_t)(((buf[pos + 1] >> 4) | (buf[pos + 2] << 4)) &
			0xFFF);
		pos += 3;

		if (v0 < MLKEM_Q)
			out[ctr++] = (int16_t)v0;
		if (ctr < len && v1 < MLKEM_Q)
			out[ctr++] = (int16_t)v1;
	}

	return ctr;
}

/*
 * SampleNTT(rho || x || y), FIPS 203 Algorithm 13.  The squeeze block
 * is a multiple of three, so a 12-bit sample never straddles two
 * blocks and no bytes have to be carried over.
 */
static void mlkem_sample_ntt(int16_t *out, const uint8_t rho[MLKEM_SEED_SIZE],
		uint8_t x, uint8_t y)
{
	uint8_t buf[MLKEM_XOF_BLOCK];
	uint8_t suffix[2];
	struct mbedcrypto_sha3_ctx state;
	unsigned int ctr = 0;

	suffix[0] = x;
	suffix[1] = y;

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE128);
	mbedcrypto_sha3_update(&state, rho, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_update(&state, suffix, sizeof(suffix));

	do {
		mbedcrypto_sha3_squeeze(&state, buf, sizeof(buf));
		ctr += mlkem_rej_uniform(out + ctr, MLKEM_N - ctr, buf,
			sizeof(buf));
	} while (ctr < MLKEM_N);

	mbedcrypto_sha3_cleanup(&state);
}

static void mlkem_cbd2(int16_t *r, const uint8_t *buf)
{
	uint32_t t = 0, d = 0;
	unsigned int i = 0, j = 0;

	for (i = 0; i < MLKEM_N / 8; i++) {
		t = (uint32_t)buf[4 * i] |
		    ((uint32_t)buf[4 * i + 1] << 8) |
		    ((uint32_t)buf[4 * i + 2] << 16) |
		    ((uint32_t)buf[4 * i + 3] << 24);
		d = t & 0x55555555u;
		d += (t >> 1) & 0x55555555u;
		for (j = 0; j < 8; j++)
			r[8 * i + j] = (int16_t)((d >> (4 * j)) & 3) -
				       (int16_t)((d >> (4 * j + 2)) & 3);
	}
}

static void mlkem_cbd3(int16_t *r, const uint8_t *buf)
{
	uint32_t t = 0, d = 0;
	unsigned int i = 0, j = 0;

	for (i = 0; i < MLKEM_N / 4; i++) {
		t = (uint32_t)buf[3 * i] |
		    ((uint32_t)buf[3 * i + 1] << 8) |
		    ((uint32_t)buf[3 * i + 2] << 16);
		d = t & 0x249249u;
		d += (t >> 1) & 0x249249u;
		d += (t >> 2) & 0x249249u;
		for (j = 0; j < 4; j++)
			r[4 * i + j] = (int16_t)((d >> (6 * j)) & 7) -
				       (int16_t)((d >> (6 * j + 3)) & 7);
	}
}

/* SamplePolyCBD from PRF(seed, nonce), FIPS 203 Algorithm 14. */
static void mlkem_noise(struct mlkem_workspace *ws, int16_t *r,
		const uint8_t seed[MLKEM_SEED_SIZE], uint8_t nonce,
		unsigned int eta)
{
	struct mbedcrypto_sha3_ctx state;

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, seed, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_update(&state, &nonce, 1);
	mbedcrypto_sha3_squeeze(&state, ws->noise, 64 * eta);
	mbedcrypto_sha3_cleanup(&state);

	if (eta == 3)
		mlkem_cbd3(r, ws->noise);
	else
		mlkem_cbd2(r, ws->noise);
}

/* ------------------------------------------------------------------ */
/*  K-PKE                                                              */
/* ------------------------------------------------------------------ */

/* FIPS 203 Algorithm 6: K-PKE.Decrypt. */
static void mlkem_kpke_decrypt(struct mlkem_workspace *ws,
		const struct mlkem_params *params, const uint8_t *ct,
		const uint8_t *dk_pke, uint8_t *msg)
{
	const uint8_t *v_in = ct + params->k * 32 * params->du;
	unsigned int i = 0, j = 0;

	memset(ws->acc, 0, sizeof(ws->acc));

	for (i = 0; i < params->k; i++) {
		mlkem_unpack(ws->tmp, ct + i * 32 * params->du, params->du);
		for (j = 0; j < MLKEM_N; j++)
			ws->tmp[j] = mlkem_decompress(ws->tmp[j],
				params->du);
		mlkem_ntt(ws->tmp);

		mlkem_unpack(ws->a, dk_pke + i * MLKEM_POLY_BYTES, 12);
		/* mu is free until v is read, so it holds the product. */
		mlkem_basemul(ws->mu, ws->a, ws->tmp);
		for (j = 0; j < MLKEM_N; j++)
			ws->acc[j] = (int16_t)(ws->acc[j] + ws->mu[j]);
	}

	mlkem_poly_reduce(ws->acc);
	mlkem_invntt(ws->acc);

	mlkem_unpack(ws->mu, v_in, params->dv);
	for (j = 0; j < MLKEM_N; j++)
		ws->mu[j] = mlkem_decompress(ws->mu[j], params->dv);

	for (j = 0; j < MLKEM_N; j++)
		ws->tmp[j] = (int16_t)(ws->mu[j] - ws->acc[j]);
	mlkem_poly_reduce(ws->tmp);

	for (j = 0; j < MLKEM_N; j++)
		ws->tmp[j] = mlkem_compress(ws->tmp[j], 1);
	mlkem_pack(msg, ws->tmp, 1);
}

/* FIPS 203 Algorithm 5: K-PKE.Encrypt. */
static void mlkem_kpke_encrypt(struct mlkem_workspace *ws,
		const struct mlkem_params *params, const uint8_t *ek,
		const uint8_t *msg, const uint8_t *coins, uint8_t *out)
{
	const uint8_t *rho = ek + params->k * MLKEM_POLY_BYTES;
	uint8_t *pos = out;
	unsigned int i = 0, j = 0, n = 0;

	for (j = 0; j < params->k; j++) {
		mlkem_noise(ws, ws->y[j], coins, (uint8_t)j, params->eta1);
		mlkem_ntt(ws->y[j]);
	}

	mlkem_unpack(ws->mu, msg, 1);
	for (j = 0; j < MLKEM_N; j++)
		ws->mu[j] = mlkem_decompress(ws->mu[j], 1);

	/* u = A^T y + e1, one row at a time; SampleNTT is already in the
	 * NTT domain. */
	for (i = 0; i < params->k; i++) {
		memset(ws->acc, 0, sizeof(ws->acc));
		for (j = 0; j < params->k; j++) {
			mlkem_sample_ntt(ws->a, rho, (uint8_t)i, (uint8_t)j);
			mlkem_basemul(ws->tmp, ws->a, ws->y[j]);
			for (n = 0; n < MLKEM_N; n++)
				ws->acc[n] = (int16_t)(ws->acc[n] +
					ws->tmp[n]);
		}
		mlkem_poly_reduce(ws->acc);
		mlkem_invntt(ws->acc);

		mlkem_noise(ws, ws->tmp, coins, (uint8_t)(params->k + i), 2);
		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = (int16_t)(ws->acc[n] + ws->tmp[n]);
		mlkem_poly_reduce(ws->acc);

		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = mlkem_compress(ws->acc[n], params->du);
		mlkem_pack(pos, ws->acc, params->du);
		pos += 32 * params->du;
	}

	/* v = t^T y + e2 + Decompress_1(m) */
	memset(ws->acc, 0, sizeof(ws->acc));
	for (j = 0; j < params->k; j++) {
		mlkem_unpack(ws->tmp, ek + j * MLKEM_POLY_BYTES, 12);
		mlkem_basemul(ws->a, ws->tmp, ws->y[j]);
		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = (int16_t)(ws->acc[n] + ws->a[n]);
	}
	mlkem_poly_reduce(ws->acc);
	mlkem_invntt(ws->acc);

	mlkem_noise(ws, ws->tmp, coins, (uint8_t)(2 * params->k), 2);
	for (n = 0; n < MLKEM_N; n++)
		ws->acc[n] = (int16_t)(ws->acc[n] + ws->tmp[n] + ws->mu[n]);
	mlkem_poly_reduce(ws->acc);

	for (n = 0; n < MLKEM_N; n++)
		ws->acc[n] = mlkem_compress(ws->acc[n], params->dv);
	mlkem_pack(pos, ws->acc, params->dv);
}

/* FIPS 203 Algorithm 18: ML-KEM.Decaps. */
int mbedcrypto_mlkem_decaps(int alg, uint8_t *ss,
		const uint8_t *ct, size_t ctlen,
		const uint8_t *dk, size_t dklen)
{
	const struct mlkem_params *params = mlkem_params_for(alg);
	struct mlkem_workspace *ws = NULL;
	struct mbedcrypto_sha3_ctx state;
	const uint8_t *ek = NULL, *h = NULL, *z = NULL;
	uint8_t hcheck[MLKEM_SEED_SIZE];
	uint8_t mask = 0;

	if (!params || !ss || !ct || !dk)
		return -EINVAL;
	if (ctlen != params->ct_bytes || dklen != params->dk_bytes)
		return -EINVAL;

	/* dk = dk_pke || ek || H(ek) || z, FIPS 203 Section 7.1. */
	ek = dk + params->k * MLKEM_POLY_BYTES;
	h = ek + params->k * MLKEM_POLY_BYTES + MLKEM_SEED_SIZE;
	z = h + MLKEM_SEED_SIZE;

	/* FIPS 203 Section 7.3 hash check: a key whose h is not H(ek)
	 * cannot have produced this pair, so say so instead of answering
	 * with a key derived from a broken one. */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_256);
	mbedcrypto_sha3_update(&state, ek,
		params->k * MLKEM_POLY_BYTES + MLKEM_SEED_SIZE);
	mbedcrypto_sha3_final(&state, hcheck, sizeof(hcheck));
	mbedcrypto_sha3_cleanup(&state);
	if (mbedcrypto_ct_memcmp(hcheck, h, MLKEM_SEED_SIZE) != 0)
		return -EINVAL;

	ws = malloc(sizeof(*ws));
	if (!ws)
		return -ENOMEM;

	mlkem_kpke_decrypt(ws, params, ct, dk, ws->msg);

	/* (K', r') = G(m' || H(ek)) */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_512);
	mbedcrypto_sha3_update(&state, ws->msg, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_update(&state, h, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_final(&state, ws->kr, sizeof(ws->kr));
	mbedcrypto_sha3_cleanup(&state);

	mlkem_kpke_encrypt(ws, params, ek, ws->msg,
		ws->kr + MLKEM_SEED_SIZE, ws->ct);

	/* K_bar = J(z || ct): the key a ciphertext that does not round
	 * trip is answered with, so that no caller can tell the two apart. */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHAKE256);
	mbedcrypto_sha3_update(&state, z, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_update(&state, ct, ctlen);
	mbedcrypto_sha3_final(&state, ws->kbar, sizeof(ws->kbar));
	mbedcrypto_sha3_cleanup(&state);

	mask = (uint8_t)(0u - (unsigned int)
		(mbedcrypto_ct_memcmp(ws->ct, ct, ctlen) != 0));
	mbedcrypto_ct_cond_select(ss, ws->kr, ws->kbar, MLKEM_SEED_SIZE, mask);

	mbedcrypto_zeroize(ws, sizeof(*ws));
	free(ws);

	return 0;
}

size_t mbedcrypto_mlkem_ek_size(int alg)
{
	const struct mlkem_params *params = mlkem_params_for(alg);

	return params ? (size_t)params->k * MLKEM_POLY_BYTES +
		MLKEM_SEED_SIZE : 0;
}

size_t mbedcrypto_mlkem_dk_size(int alg)
{
	const struct mlkem_params *params = mlkem_params_for(alg);

	return params ? params->dk_bytes : 0;
}

size_t mbedcrypto_mlkem_ct_size(int alg)
{
	const struct mlkem_params *params = mlkem_params_for(alg);

	return params ? params->ct_bytes : 0;
}

#if defined(CONFIG_MBEDCRYPTO_MLKEM_FULL)

/* R^2 mod q with R = 2^16: montgomery_reduce(x * this) returns x * R. */
#define MLKEM_MONT_R2	((int32_t)((1ULL << 32) % MLKEM_Q))

/* FIPS 203 Algorithm 16 (K-PKE.KeyGen) and Algorithm 17 (ML-KEM.KeyGen). */
int mbedcrypto_mlkem_keygen(int alg, uint8_t *ek, uint8_t *dk,
		const uint8_t d[MLKEM_SEED_SIZE],
		const uint8_t z[MLKEM_SEED_SIZE])
{
	const struct mlkem_params *params = mlkem_params_for(alg);
	struct mlkem_workspace *ws = NULL;
	struct mbedcrypto_sha3_ctx state;
	uint8_t seed[MLKEM_SEED_SIZE + 1];
	uint8_t g[2 * MLKEM_SEED_SIZE];
	const uint8_t *rho = NULL, *sigma = NULL;
	unsigned int i = 0, j = 0, n = 0;
	size_t ek_bytes = 0;

	if (!params || !ek || !dk || !d || !z)
		return -EINVAL;

	ws = malloc(sizeof(*ws));
	if (!ws)
		return -ENOMEM;

	ek_bytes = (size_t)params->k * MLKEM_POLY_BYTES + MLKEM_SEED_SIZE;

	/* (rho, sigma) = G(d || k) */
	memcpy(seed, d, MLKEM_SEED_SIZE);
	seed[MLKEM_SEED_SIZE] = params->k;
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_512);
	mbedcrypto_sha3_update(&state, seed, sizeof(seed));
	mbedcrypto_sha3_final(&state, g, sizeof(g));
	mbedcrypto_sha3_cleanup(&state);
	rho = g;
	sigma = g + MLKEM_SEED_SIZE;

	/* s_hat[i] = NTT(CBD_eta1(PRF(sigma, i))) */
	for (i = 0; i < params->k; i++) {
		mlkem_noise(ws, ws->y[i], sigma, (uint8_t)i, params->eta1);
		mlkem_ntt(ws->y[i]);
	}

	/* t_hat = A s_hat + e_hat, one row at a time */
	for (i = 0; i < params->k; i++) {
		memset(ws->acc, 0, sizeof(ws->acc));
		for (j = 0; j < params->k; j++) {
			mlkem_sample_ntt(ws->a, rho, (uint8_t)j, (uint8_t)i);
			mlkem_basemul(ws->tmp, ws->a, ws->y[j]);
			for (n = 0; n < MLKEM_N; n++)
				ws->acc[n] = (int16_t)(ws->acc[n] +
					ws->tmp[n]);
		}
		mlkem_poly_reduce(ws->acc);
		/* MultiplyNTTs carries an R^-1; restore the plain product
		 * for the addition and the encoding below. */
		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = mlkem_montgomery_reduce(
				(int32_t)ws->acc[n] * MLKEM_MONT_R2);

		mlkem_noise(ws, ws->tmp, sigma, (uint8_t)(params->k + i),
			params->eta1);
		mlkem_ntt(ws->tmp);
		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = (int16_t)(ws->acc[n] + ws->tmp[n]);
		mlkem_poly_reduce(ws->acc);

		for (n = 0; n < MLKEM_N; n++)
			ws->acc[n] = mlkem_freeze(ws->acc[n]);
		mlkem_pack(ek + i * MLKEM_POLY_BYTES, ws->acc, 12);
	}
	memcpy(ek + params->k * MLKEM_POLY_BYTES, rho, MLKEM_SEED_SIZE);

	for (i = 0; i < params->k; i++) {
		for (n = 0; n < MLKEM_N; n++)
			ws->y[i][n] = mlkem_freeze(ws->y[i][n]);
		mlkem_pack(dk + i * MLKEM_POLY_BYTES, ws->y[i], 12);
	}

	/* dk = dk_pke || ek || H(ek) || z */
	memcpy(dk + params->k * MLKEM_POLY_BYTES, ek, ek_bytes);

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_256);
	mbedcrypto_sha3_update(&state, ek, ek_bytes);
	mbedcrypto_sha3_final(&state,
		dk + params->k * MLKEM_POLY_BYTES + ek_bytes,
		MLKEM_SEED_SIZE);
	mbedcrypto_sha3_cleanup(&state);

	memcpy(dk + params->dk_bytes - MLKEM_SEED_SIZE, z, MLKEM_SEED_SIZE);

	mbedcrypto_zeroize(ws, sizeof(*ws));
	free(ws);
	mbedcrypto_zeroize(seed, sizeof(seed));
	mbedcrypto_zeroize(g, sizeof(g));

	return 0;
}

/* FIPS 203 Section 7.2 modulus check on the packed t_hat of ek. */
static int mlkem_ek_check(const uint8_t *ek, size_t len)
{
	size_t i = 0;
	uint16_t c0 = 0, c1 = 0;

	for (i = 0; i < len; i += 3) {
		c0 = (uint16_t)(ek[i] | ((ek[i + 1] & 0x0f) << 8));
		c1 = (uint16_t)((ek[i + 1] >> 4) | (ek[i + 2] << 4));
		if (c0 >= MLKEM_Q || c1 >= MLKEM_Q)
			return -1;
	}

	return 0;
}

/* FIPS 203 Algorithm 20: ML-KEM.Encaps. */
int mbedcrypto_mlkem_encaps(int alg, uint8_t *ss, uint8_t *ct,
		const uint8_t *ek, size_t eklen,
		const uint8_t m[MLKEM_SEED_SIZE])
{
	const struct mlkem_params *params = mlkem_params_for(alg);
	struct mlkem_workspace *ws = NULL;
	struct mbedcrypto_sha3_ctx state;
	uint8_t h[MLKEM_SEED_SIZE];
	uint8_t kr[2 * MLKEM_SEED_SIZE];

	if (!params || !ss || !ct || !ek || !m)
		return -EINVAL;
	if (eklen != (size_t)params->k * MLKEM_POLY_BYTES + MLKEM_SEED_SIZE)
		return -EINVAL;
	if (mlkem_ek_check(ek, (size_t)params->k * MLKEM_POLY_BYTES) != 0)
		return -EINVAL;

	ws = malloc(sizeof(*ws));
	if (!ws)
		return -ENOMEM;

	/* (K, r) = G(m || H(ek)) */
	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_256);
	mbedcrypto_sha3_update(&state, ek, eklen);
	mbedcrypto_sha3_final(&state, h, sizeof(h));
	mbedcrypto_sha3_cleanup(&state);

	mbedcrypto_sha3_init(&state);
	mbedcrypto_sha3_start(&state, MBEDCRYPTO_SHA3_512);
	mbedcrypto_sha3_update(&state, m, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_update(&state, h, MLKEM_SEED_SIZE);
	mbedcrypto_sha3_final(&state, kr, sizeof(kr));
	mbedcrypto_sha3_cleanup(&state);

	mlkem_kpke_encrypt(ws, params, ek, m, kr + MLKEM_SEED_SIZE, ct);
	memcpy(ss, kr, MLKEM_SEED_SIZE);

	mbedcrypto_zeroize(ws, sizeof(*ws));
	free(ws);
	mbedcrypto_zeroize(kr, sizeof(kr));

	return 0;
}

#endif /* CONFIG_MBEDCRYPTO_MLKEM_FULL */
