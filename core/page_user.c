// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * User page pinning and unpinning
 */

#include <errno.h>
#include <mmu.h>
#include <page.h>
#include <thread.h>
#include <sys/mmap.h>

void unpin_user_pages(unsigned long *pages, size_t nr_pages)
{
	struct page *p = NULL;
	size_t i = 0;

	if (!pages)
		return;

	for (i = 0; i < nr_pages; i++) {
		if (pages[i] == 0)
			continue;

		p = phys_to_page(pages[i]);
		if (p)
			page_put(p);
	}
}

static int try_pin_user_page(unsigned long va, int prot,
	unsigned long *pa_out)
{
	struct pt_struct *pt = current->proc->pt;
	struct page *p = NULL;
	unsigned long pa = 0, flags = 0;
	int ret = 0;

	spin_lock_irqsave(&pt->lock, flags);
	ret = arch_page_phys(pt, va, prot, &pa);
	if (ret == 0) {
		p = phys_to_page(pa);
		if (p)
			page_get(p);
	}
	spin_unlock_irqrestore(&pt->lock, flags);

	/* a non-pool page is accessed through the direct map */
	if ((ret == 0) && !p &&
		!access_kern_ok(phys_to_virt(pa), PAGE_SIZE, prot))
		ret = -EFAULT;

	if (ret == 0)
		*pa_out = pa;

	return ret;
}

int pin_user_pages(const void *addr, size_t nr_pages, int prot,
	bool fault_in, unsigned long *pages)
{
	unsigned long start = (unsigned long)addr & PAGE_MASK;
	unsigned long va = 0;
	size_t i = 0, size = 0;
	int ret = 0;

	if (nr_pages == 0)
		return 0;

	if (!addr || !pages)
		return -EFAULT;

	if (nr_pages > (USER_VA_TOP >> PAGE_SHIFT))
		return -EFAULT;

	size = nr_pages << PAGE_SHIFT;
	if (!user_range_ok((void *)start, size - 1))
		return -EFAULT;

	for (i = 0; i < nr_pages; i++) {
		va = start + (i << PAGE_SHIFT);
		ret = try_pin_user_page(va, prot, &pages[i]);
		if ((ret != 0) && fault_in) {
			ret = vm_fault(current->proc, (void *)va, prot);
			if ((ret != 0) && (ret != -EEXIST))
				ret = -EFAULT;
			else
				ret = try_pin_user_page(va, prot,
					&pages[i]);
		}
		if (ret != 0) {
			unpin_user_pages(pages, i);
			for (i = 0; i < nr_pages; i++)
				pages[i] = 0;
			return ret;
		}
	}

	return 0;
}
