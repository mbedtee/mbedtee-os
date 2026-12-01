/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * littlefs kernel adaptation: allocator and the "current" identifier
 */

#ifndef _LFS_MBEDTEE_H
#define _LFS_MBEDTEE_H

#include <kmalloc.h>

/* littlefs uses the name "current" for a block index */
#ifdef current
#undef current
#endif

#endif /* _LFS_MBEDTEE_H */
