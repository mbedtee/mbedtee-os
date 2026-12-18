// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * page map operations
 */

#include <mmu.h>
#include <page.h>
#include <errno.h>

/*
 * map one page to va
 * get this page
 */
int page_map(struct page *p, struct pt_struct *pt,
	void *va, unsigned long flags)
{
	int ret = -ENOMEM;

	if (!p || !pt || !va)
		return -EINVAL;

	if ((unsigned long)va & (~PAGE_MASK))
		return -EINVAL;

	page_get(p);

	ret = map(pt, page_to_phys(p), va, PAGE_SIZE, flags);
	if (ret != 0) {
		DMSG("map %p@%p error %d\n", p, va, ret);
		page_put(p);
	}

	return ret;
}

/*
 * unmap one page from va
 * put this page
 */
void page_unmap(struct page *p, struct pt_struct *pt, void *va)
{
	if (!p || !pt || !va)
		return;

	if ((unsigned long)va & (~PAGE_MASK))
		return;

	unmap(pt, va, PAGE_SIZE);
	page_put(p);
}

/*
 * Convert a virtual address in @pt to its physical address. Returns 0 when
 * the address is not mapped by a page-level entry.
 */
unsigned long user_virt_to_phys(struct pt_struct *pt, void *va)
{
	unsigned long flags = 0;
	unsigned long pa = 0;

	if (!pt)
		return 0;

	spin_lock_irqsave(&pt->lock, flags);
	if (arch_page_phys(pt, (unsigned long)va & PAGE_MASK,
		PG_NONE, &pa) != 0)
		pa = 0;
	spin_unlock_irqrestore(&pt->lock, flags);

	return pa ? (pa | ((unsigned long)va & ~PAGE_MASK)) : 0;
}
