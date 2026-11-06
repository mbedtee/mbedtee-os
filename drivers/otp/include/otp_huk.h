/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 */

#ifndef _OTP_HUK_H
#define _OTP_HUK_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>
#include <stdint.h>

/*
 * Derive @out_len bytes for @label from the hardware unique key.
 *
 * @label separates the users of the key: two labels give unrelated keys, so
 * a module that sees only its own output cannot derive another's. @salt is
 * per volume randomness kept with the volume (NULL: the label alone).
 *
 * The root stays in the OTP layer: a weak hook that no header declares
 * reads it, and it is wiped before this returns.
 */
int otp_huk_derive(const void *label, size_t label_len,
		const void *salt, size_t salt_len,
		uint8_t *out, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* _OTP_HUK_H */
