/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * ML-DSA signature verification (FIPS 204)
 *
 * Supports ML-DSA-44, ML-DSA-65 and ML-DSA-87.  Verification only:
 * the signer runs outside the TEE and uses a separate implementation.
 * The verifier handles public data only.
 */

#ifndef _MBEDCRYPTO_MLDSA_H
#define _MBEDCRYPTO_MLDSA_H

#include <mbedcrypto/types.h>

#define MBEDCRYPTO_MLDSA44_PUBLIC_KEY_SIZE 1312
#define MBEDCRYPTO_MLDSA44_SIGNATURE_SIZE  2420
#define MBEDCRYPTO_MLDSA65_PUBLIC_KEY_SIZE 1952
#define MBEDCRYPTO_MLDSA65_SIGNATURE_SIZE  3309
#define MBEDCRYPTO_MLDSA87_PUBLIC_KEY_SIZE 2592
#define MBEDCRYPTO_MLDSA87_SIGNATURE_SIZE  4627
#define MBEDCRYPTO_MLDSA_CONTEXT_MAX       255

#define MBEDCRYPTO_MLDSA_44 44
#define MBEDCRYPTO_MLDSA_65 65
#define MBEDCRYPTO_MLDSA_87 87

#if defined(CONFIG_MBEDCRYPTO_MLDSA)

/*
 * Verify an ML-DSA signature with the given parameter set.
 *
 * alg is MBEDCRYPTO_MLDSA_44, MBEDCRYPTO_MLDSA_65 or MBEDCRYPTO_MLDSA_87.
 * ctx/ctxlen is the FIPS 204 context string; an empty context is
 * ctx = NULL, ctxlen = 0.
 *
 * Returns 0 on a valid signature, -EBADMSG on an invalid one,
 * -EINVAL for a bad parameter or length, -ENOMEM if the workspace
 * cannot be allocated.
 */
int mbedcrypto_mldsa_verify(int alg, const uint8_t *sig, size_t siglen,
		const uint8_t *msg, size_t msglen,
		const uint8_t *ctx, size_t ctxlen,
		const uint8_t *pk, size_t pklen);

#else /* !CONFIG_MBEDCRYPTO_MLDSA */

static inline int mbedcrypto_mldsa_verify(int alg, const uint8_t *sig,
		size_t siglen, const uint8_t *msg, size_t msglen,
		const uint8_t *ctx, size_t ctxlen,
		const uint8_t *pk, size_t pklen)
{
	return -ENOTSUP;
}

#endif /* CONFIG_MBEDCRYPTO_MLDSA */

#endif /* _MBEDCRYPTO_MLDSA_H */
