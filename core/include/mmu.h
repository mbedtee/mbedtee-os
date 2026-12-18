/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * common MMU definitions
 */

#ifndef _MMU_H
#define _MMU_H

#include <map.h>

#if !defined(__ASSEMBLY__)

#ifdef __cplusplus
extern "C" {
#endif

#include <mem.h>
#include <init.h>
#include <list.h>
#include <stddef.h>
#include <spinlock.h>

#define user_addr(addr)  (((unsigned long)(addr)) < USER_VA_TOP)
#define address_ok(addr) ((addr) && user_addr(addr))

#define size_ok(addr, size) (((unsigned long)(addr)) <= \
		((unsigned long)(addr)) + (unsigned long)(size))

/*
 * shall within the pre-defined user range
 */
#define user_range_ok(addr, size) (address_ok((unsigned long)(addr)) && \
	address_ok((unsigned long)(addr) + (unsigned long)(size)) && \
	size_ok(addr, size))

struct process;

/*
 * page table struct
 */
struct pt_struct {
	/* page table directories */
	void *ptds;
	/* pt lock */
	struct spinlock lock;
	/* Address Space ID */
	unsigned short asid;

	/* @ which process */
	struct process *proc;

	/*
	 * for AArch32@ARMV7-A / RISCV-Sv32-Sv39 only
	 *
	 * reference counter of each ptd,
	 * each ptd has (#PTES_PER_PTD) PTEs
	 */
	void *refc;
};

/*
 * Map the @pa to @va under @pt
 */
int map(struct pt_struct *pt, unsigned long pa, void *va,
			unsigned long size, unsigned long flags);

/*
 * Unmap the @va under @pt
 */
void unmap(struct pt_struct *pt, void *va, unsigned long size);


/*
 * Convert a virtual address in @pt to its physical address. Returns 0 when
 * the address is not mapped by a page-level entry.
 */
unsigned long user_virt_to_phys(struct pt_struct *pt, void *va);

/*
 * alloc user page table
 */
int alloc_pt(struct process *proc);

/*
 * free user page table
 */
void free_pt(struct pt_struct *pt);

/*
 * Size of 1 MMU Section or Superpage.
 */
unsigned long mmu_section_size(void);

/*
 * setup page table for early init
 */
int __init map_early(unsigned long pa,	size_t size, unsigned long flags);

/*
 * setup and enable the MMU
 */
void __init mmu_init(void);

void __init mmu_init_kpt(struct pt_struct *pt);

/*
 * Translate one page-level mapping under @pt. The caller holds pt->lock.
 * With @prot != PG_NONE, require the mapping to grant @prot and reject a
 * mapping that is not user accessible.
 */
int arch_page_phys(struct pt_struct *pt, unsigned long va, int prot,
	unsigned long *pa);

/*
 * access ok() checks if the user
 * address range is accessible or not
 * according to the expected access flags
 */
int access_user_ok(const void *addr, size_t size, int prot);

/*
 * access ok() checks if the kernel
 * address range is accessible or not
 * according to the expected access flags
 */
int access_kern_ok(const void *addr, size_t size, int prot);

#ifdef __cplusplus
}
#endif

#endif /* !__ASSEMBLY__ */

#endif /* _MMU_H */
