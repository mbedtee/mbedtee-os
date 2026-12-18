/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * page operations
 */

#ifndef _PAGE_H
#define _PAGE_H

#include <defs.h>

/*
 * the page mapping's access permission
 */
#define PG_NONE    (0x00u)    /* meaning-less */
#define PG_RO      (0x01u)    /* read-only */
#define PG_RW      (0x03u)    /* read-write */
#define PG_DMA     (0x0100u)  /* non-cacheable mapping */
#define PG_EXEC    (0x0200u)  /* Executable */
#define PG_ZERO    (0x0400u)  /* memset to 0 after mapped */

/*
 * page size
 */
#define PAGE_SHIFT              12
#define PAGE_SIZE               (UL(1) << PAGE_SHIFT)
#define PAGE_MASK				((unsigned long)(~(PAGE_SIZE - 1)))

/*
 * aligned on a page boundary
 */
#define page_aligned(x)	(((unsigned long)(x) & (~PAGE_MASK)) == 0)

#if !defined(__ASSEMBLY__)

#ifdef __cplusplus
extern "C" {
#endif

#include <mmu.h>
#include <stdbool.h>
#include <atomic.h>
#include <debugfs.h>

struct page {
	/* reference counter of this page */
	struct atomic_num refc;
};

/*
 * get the kernel virtual address
 */
void *page_address(struct page *p);

/*
 * initialize page allocator
 */
int page_pool_add(unsigned long start, unsigned long size);

/*
 * map one page to va
 * get this page
 */
int page_map(struct page *p, struct pt_struct *pt,
	void *va, unsigned long flags);

/*
 * unmap one page from va
 * put this page
 */
void page_unmap(struct page *p, struct pt_struct *pt,
	void *va);

/*
 * allocate one page
 */
struct page *page_alloc(void);

/*
 * allocate batch pages into pages[]
 */
int pages_batch_alloc(struct page **pages, size_t num);

/*
 * free one page
 */
void page_free(struct page *p);

/*
 * increase the page reference count
 */
void page_get(struct page *p);

/*
 * decrease the page reference count
 * free it if reference count equal to zero
 */
void page_put(struct page *p);

#if defined(CONFIG_USER)
/*
 * Pin the pages covering [@addr, @addr + @nr_pages * PAGE_SIZE).
 * @addr is rounded down to a page boundary. With @fault_in, fault in a
 * missing lazy VMA page before retrying; vm_fault() may sleep. Without
 * @fault_in only present pages are pinned and the call does not sleep.
 * On success stores one physical address per entry in @pages. Pool pages
 * hold a page reference; a mapping from outside the page pools must stay
 * mapped by its owner while pinned. On failure releases what it pinned
 * and clears @pages.
 */
int pin_user_pages(const void *addr, size_t nr_pages, int prot,
	bool fault_in, unsigned long *pages);

void unpin_user_pages(unsigned long *pages, size_t nr_pages);
#endif

/*
 * allocate 'num' of contiguous pages, 'num' shall be power of 2
 * return the kernel virtual address
 */
void *pages_alloc_continuous(unsigned long flags, unsigned long num);

/*
 * free contiguous pages, start from 'va'
 */
void pages_free_continuous(void *va);

size_t pages_sizeof(struct page *p);

/*
 * page to physical address
 */
unsigned long page_to_phys(struct page *p);

/*
 * physical address to page, or NULL when no page pool covers it
 */
struct page *phys_to_page(unsigned long pa);

#define virt_to_page(va) phys_to_page(virt_to_phys(va))
#define page_to_virt(pg) phys_to_virt(page_to_phys(pg))

size_t nr_free_pages(void);

size_t nr_continuous_free_pages(void);

void page_info(struct debugfs_file *d);

#ifdef __cplusplus
}
#endif

#endif /* !__ASSEMBLY__ */

#endif /* _PAGE_H */
