/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * Terminal requests
 */

#ifndef _TTY_H
#define _TTY_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * What isatty() asks the device, like TCGETS in Linux: the driver answers, not
 * the mode bits, so a redirected node says no. No argument, changes nothing.
 */
#define TTY_CMD_ISATTY		0x540001

#ifdef __cplusplus
}
#endif

#endif /* _TTY_H */
