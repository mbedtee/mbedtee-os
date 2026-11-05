/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * kernel memory management
 */

#ifndef _MEM_H
#define _MEM_H

#ifdef __cplusplus
extern "C" {
#endif

#include <defs.h>
#include <stddef.h>
#include <errno.h>
#include <atomic.h>

#define MEM_TYPE_RESERVED	0
#define MEM_TYPE_COMBO		1
#define MEM_TYPE_HEAP		2
#define MEM_TYPE_FS			3

/*
 *  This structure has information about the
 *  memory regions in the secure world
 */
struct mem_region {
	struct mem_region *next;
	unsigned char type;
	unsigned long start;
	unsigned long size;
};

extern size_t mem_size;
extern unsigned long mem_base;

/* a limit that refuses nothing */
#define MEM_ACCT_UNLIMITED	0xffffffffU

/*
 * An account of pages: how many a holder may hold (limit), how many it holds
 * now (pages). Refcounted, because an object can outlive the process that made
 * it: both sides charge and refund the same account, so no owner is looked up
 * and no page goes back to the wrong one.
 *
 * Two kinds of page are charged, never the same one twice:
 *
 *  - a page mapped into a process: map() charges it to the owner of the page
 *    table, unmap() gives it back. Do not charge what you also map.
 *  - a page a module keeps outside any address space: a pipe ring, a message,
 *    a kernel stack, the pages of a shared file, the node behind a name. The
 *    module charges it where it takes it and refunds it where it is freed.
 *
 * Bookkeeping smaller than a page is not charged when a count bounds it: a
 * descriptor, a thread, a timer. An object whose count nothing else bounds -
 * a name in a tmpfs, a semaphore handle - is charged a page instead, which is
 * what its creator may hold of them.
 */
struct mem_account {
	/* the holder, plus every object that points at this account */
	struct atomic_num refc;
	/* pages charged against it right now */
	struct atomic_num pages;
	/* pages it took to exist; counted, but outside the budget */
	unsigned int base;
	/* pages it may hold in all; MEM_ACCT_UNLIMITED if never refused */
	unsigned int limit;
};

/* page counts, not addresses: this keeps the account at 16 bytes */
_Static_assert(sizeof(struct mem_account) == 16,
	"mem_account must stay 16 bytes");

struct mem_account *mem_acct_alloc(unsigned int limit);
struct mem_account *mem_acct_get(struct mem_account *acct);
void mem_acct_put(struct mem_account *acct);

/*
 * Charge @pages to @acct, or give them back.
 */
static inline int mem_acct_charge(struct mem_account *acct, unsigned int pages)
{
	int held = atomic_add_return(&acct->pages, pages);

	if (held > acct->limit) {
		atomic_sub(&acct->pages, pages);
		return -ENOMEM;
	}

	return 0;
}

/*
 * Turn the quota into a budget: what the account holds right now is what the
 * holder took to exist, counted but left outside the budget, so the refund at
 * teardown cancels it there. A process is built with no limit - its image
 * cannot be refused - so this is called once the image is in place, and the
 * base never changes while the process is listed.
 */
static inline void mem_acct_set_budget(struct mem_account *acct, unsigned int pages)
{
	acct->base = atomic_read(&acct->pages);
	acct->limit = acct->base + pages;
}

static inline void mem_acct_uncharge(struct mem_account *acct, unsigned int pages)
{
	/* a refund for a page never charged cannot leave it negative */
	if (atomic_sub_return(&acct->pages, pages) < 0)
		atomic_set(&acct->pages, 0);
}

void mem_init(void);
void mem_info(void);
int map_kern(void);
int mem_early_init(void);

int mem_register(int type, unsigned long pa, size_t size);

int mem_in_secure(unsigned long pa);
int mem_overlap_secure(unsigned long pa, size_t size);

#ifdef __cplusplus
}
#endif
#endif
