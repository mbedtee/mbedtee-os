/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * ML-KEM (FIPS 203)
 *
 * Supports ML-KEM-512, ML-KEM-768 and ML-KEM-1024.  Decapsulation is
 * always available; CONFIG_MBEDCRYPTO_MLKEM_FULL adds key generation
 * and encapsulation for the host signing tool.
 */

#ifndef _MBEDCRYPTO_MLKEM_H
#define _MBEDCRYPTO_MLKEM_H

#include <mbedcrypto/types.h>

#define MBEDCRYPTO_MLKEM512_CIPHERTEXT_SIZE  768
#define MBEDCRYPTO_MLKEM768_CIPHERTEXT_SIZE  1088
#define MBEDCRYPTO_MLKEM1024_CIPHERTEXT_SIZE 1568
#define MBEDCRYPTO_MLKEM512_ENCAPSULATION_KEY_SIZE  800
#define MBEDCRYPTO_MLKEM768_ENCAPSULATION_KEY_SIZE  1184
#define MBEDCRYPTO_MLKEM1024_ENCAPSULATION_KEY_SIZE 1568
#define MBEDCRYPTO_MLKEM512_DECAPSULATION_KEY_SIZE  1632
#define MBEDCRYPTO_MLKEM768_DECAPSULATION_KEY_SIZE  2400
#define MBEDCRYPTO_MLKEM1024_DECAPSULATION_KEY_SIZE 3168
#define MBEDCRYPTO_MLKEM_SHARED_KEY_SIZE     32
#define MBEDCRYPTO_MLKEM_SEED_SIZE           32

#define MBEDCRYPTO_MLKEM_512  512
#define MBEDCRYPTO_MLKEM_768  768
#define MBEDCRYPTO_MLKEM_1024 1024

#if defined(CONFIG_MBEDCRYPTO_MLKEM)

/*
 * Decapsulate ct with dk and write the shared key to ss.
 *
 * alg is MBEDCRYPTO_MLKEM_512, MBEDCRYPTO_MLKEM_768 or
 * MBEDCRYPTO_MLKEM_1024; dk is the FIPS 203 decapsulation key.  Returns
 * 0 on success, -EINVAL for an unknown alg, a length that does not fit
 * the set, or a dk whose stored H(ek) is not the hash of its own ek,
 * and -ENOMEM if the workspace cannot be allocated.  A ct that does
 * not re-encrypt to itself still returns 0: FIPS 203 derives the key
 * from dk and ct, and the caller sees it only when that key fails to
 * open the data.
 */
int mbedcrypto_mlkem_decaps(int alg, uint8_t *ss,
		const uint8_t *ct, size_t ctlen,
		const uint8_t *dk, size_t dklen);

/*
 * Byte lengths of the three objects for a parameter set, and the shared
 * key length is MBEDCRYPTO_MLKEM_SHARED_KEY_SIZE for all of them.
 * Unknown parameter set: 0.
 */
size_t mbedcrypto_mlkem_ek_size(int alg);
size_t mbedcrypto_mlkem_dk_size(int alg);
size_t mbedcrypto_mlkem_ct_size(int alg);

#if defined(CONFIG_MBEDCRYPTO_MLKEM_FULL)

/*
 * Key generation and encapsulation.  Both take the randomness from the
 * caller, so nothing here needs an RNG.
 *
 * keygen writes ek (k*384+32 bytes) and dk (dk_bytes); d and z are the
 * two 32-byte seeds FIPS 203 names d and z.  encaps writes ss (32
 * bytes) and ct (ct_bytes) for the given public key and m; it rejects
 * an ek of wrong length or with a 12-bit coefficient >= q (FIPS 203
 * Section 7.2).  Return 0, -EINVAL or -ENOMEM.
 */
int mbedcrypto_mlkem_keygen(int alg, uint8_t *ek, uint8_t *dk,
		const uint8_t d[MBEDCRYPTO_MLKEM_SEED_SIZE],
		const uint8_t z[MBEDCRYPTO_MLKEM_SEED_SIZE]);
int mbedcrypto_mlkem_encaps(int alg, uint8_t *ss, uint8_t *ct,
		const uint8_t *ek, size_t eklen,
		const uint8_t m[MBEDCRYPTO_MLKEM_SEED_SIZE]);

#else /* !CONFIG_MBEDCRYPTO_MLKEM_FULL */

static inline int mbedcrypto_mlkem_keygen(int alg, uint8_t *ek,
		uint8_t *dk,
		const uint8_t d[MBEDCRYPTO_MLKEM_SEED_SIZE],
		const uint8_t z[MBEDCRYPTO_MLKEM_SEED_SIZE])
{
	return -ENOTSUP;
}
static inline int mbedcrypto_mlkem_encaps(int alg, uint8_t *ss,
		uint8_t *ct, const uint8_t *ek, size_t eklen,
		const uint8_t m[MBEDCRYPTO_MLKEM_SEED_SIZE])
{
	return -ENOTSUP;
}

#endif /* CONFIG_MBEDCRYPTO_MLKEM_FULL */

#else /* !CONFIG_MBEDCRYPTO_MLKEM */

static inline int mbedcrypto_mlkem_decaps(int alg, uint8_t *ss,
		const uint8_t *ct, size_t ctlen,
		const uint8_t *dk, size_t dklen)
{
	return -ENOTSUP;
}
static inline size_t mbedcrypto_mlkem_ek_size(int alg)
{
	return 0;
}
static inline size_t mbedcrypto_mlkem_dk_size(int alg)
{
	return 0;
}
static inline size_t mbedcrypto_mlkem_ct_size(int alg)
{
	return 0;
}
static inline int mbedcrypto_mlkem_keygen(int alg, uint8_t *ek,
		uint8_t *dk,
		const uint8_t d[MBEDCRYPTO_MLKEM_SEED_SIZE],
		const uint8_t z[MBEDCRYPTO_MLKEM_SEED_SIZE])
{
	return -ENOTSUP;
}
static inline int mbedcrypto_mlkem_encaps(int alg, uint8_t *ss,
		uint8_t *ct, const uint8_t *ek, size_t eklen,
		const uint8_t m[MBEDCRYPTO_MLKEM_SEED_SIZE])
{
	return -ENOTSUP;
}

#endif /* CONFIG_MBEDCRYPTO_MLKEM */

#endif /* _MBEDCRYPTO_MLKEM_H */
