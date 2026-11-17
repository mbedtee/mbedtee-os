/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Kernel VMA management
 */

#ifndef _KVMA_H
#define _KVMA_H

#ifdef __cplusplus
extern "C" {
#endif

#include <vma.h>

#if defined(CONFIG_MMU)
/*
 * allocate contiguous kernel virtual space
 */
void *kvma_alloc(size_t size);

/*
 * free the contiguous kernel virtual space
 */
void kvma_free(void *va);

/*
 * return the num of bytes held by 'va' (aligned power of 2)
 */
size_t kvma_sizeof(void *va);

/* an address from the kernel VA window: a range check, not a lookup */
static inline bool kvma_contains(const void *va)
{
	unsigned long addr = (unsigned long)va;

	return (addr >= KERN_VMA_START) &&
		(addr - KERN_VMA_START) < KERN_VMA_SIZE;
}

void kvma_info(struct debugfs_file *d);

#else

static inline void *kvma_alloc(size_t size) {return NULL; }
static inline void kvma_free(void *va) {}
static inline size_t kvma_sizeof(void *va) {return 0; }
static inline bool kvma_contains(const void *va) {return false; }
static inline void kvma_info(struct debugfs_file *d) {}

#endif

#ifdef __cplusplus
}
#endif
#endif
