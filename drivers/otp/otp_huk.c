// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <trace.h>
#include <otp_huk.h>

#if defined(CONFIG_KERNEL_MBEDCRYPTO)
#include <mbedcrypto/hkdf.h>
#endif

/* the root secret every derivation starts from */
#define OTP_HUK_SIZE		32

/*
 * The root secret of this device, from an OTP block, a PUF or a secure
 * element. A port overrides this symbol; no header declares it, on purpose,
 * so no driver and no file system can reach the root by including one.
 *
 * The default refuses rather than inventing a secret: a build that forgot
 * the port loses /ts, /rpmb and the FAT volumes.
 */
__weak_symbol int otp_huk_root(uint8_t *key, size_t size)
{
#if defined(CONFIG_OTP_HUK_TEST)
	/* development only: the same bytes on every device */
	static const uint8_t test_key[] = {
		0x9a, 0x4f, 0x2c, 0x8d, 0x1e, 0x5b, 0x73, 0x6a,
		0x0f, 0xe2, 0x91, 0x3c, 0x4d, 0x88, 0x76, 0x54,
		0x2b, 0x1a, 0x09, 0xf8, 0xe7, 0xd6, 0xc5, 0xb4,
		0xa3, 0x92, 0x81, 0x70, 0x6f, 0x5e, 0x4d, 0x3c
	};
	static bool warned = false;

	/* every subsystem derives its key at boot, say it once */
	if (!warned) {
		warned = true;
		WMSG("WARNING: built with the test HUK, do not ship this\n");
	}

	if (size > sizeof(test_key))
		size = sizeof(test_key);

	memcpy(key, test_key, size);

	return 0;
#else
	return -ENODEV;
#endif
}

int otp_huk_derive(const void *label, size_t label_len,
		const void *salt, size_t salt_len,
		uint8_t *out, size_t out_len)
{
#if defined(CONFIG_KERNEL_MBEDCRYPTO)
	uint8_t huk[OTP_HUK_SIZE];
	int ret = 0;

	if (!label || !label_len || !out || !out_len ||
			(out_len > OTP_HUK_SIZE))
		return -EINVAL;

	ret = otp_huk_root(huk, sizeof(huk));
	if (ret != 0) {
		EMSG("no hardware unique key, %d\n", ret);
		return ret;
	}

	ret = mbedcrypto_hkdf_derive(salt, salt_len, huk, sizeof(huk),
			label, label_len, out, out_len);

	mbedcrypto_zeroize(huk, sizeof(huk));

	return ret;
#else
	return -ENOTSUP;
#endif
}
