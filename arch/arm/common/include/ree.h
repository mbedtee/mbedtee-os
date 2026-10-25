/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * for AArch32@ARMV7-A:
 * init the REE's(Linux's) context
 */

#ifndef _REE_CLIENT_H
#define _REE_CLIENT_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct percpu;

void setup_ree(void);

/*
 * setup_ree() writes the REE context at the end of the boot, so a real entry
 * point is what tells that the other world can be entered. Before that there
 * is nothing a world switch could return to.
 */
bool ree_context_ready(struct percpu *pc);

#ifdef __cplusplus
}
#endif

#endif
