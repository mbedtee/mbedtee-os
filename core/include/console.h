/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Early console interface
 */

#ifndef _CONSOLE_H
#define _CONSOLE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>

#include <generated/autoconf.h>

/*
 * The early console writes straight to the hardware: no lock, no file,
 * so it stays usable from oops/assert context and before the filesystem
 * exists. It is provided by the UART module when that module is built
 * in, and by a no-op fallback in core otherwise.
 */
void console_init(void);
void console_puts(const char *str, size_t cnt);

/*
 * The hardware may have been reset: bring it back before the first message of
 * a resume, which is earlier than the device walk reaches the port.
 */
void console_resume(void);

#ifdef __cplusplus
}
#endif

#endif
