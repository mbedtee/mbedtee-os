// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * User memory access through pinned pages
 */

#include <errno.h>
#include <string.h>
#include <uaccess.h>
#include <page.h>
#include <sys/mmap.h>

int uaccess_check(const void *addr, size_t len, int prot)
{
	unsigned long va = 0, end = 0, end_addr = 0;
	size_t page_len = 0;
	int ret = 0;

	if (!user_range_ok(addr, len))
		return -EFAULT;

	if (len == 0)
		return 0;

	if (access_user_ok(addr, len, prot))
		return 0;

	va = (unsigned long)addr & PAGE_MASK;
	end_addr = (unsigned long)addr + len;
	end = (end_addr + PAGE_SIZE - 1) & PAGE_MASK;

	while (va < end) {
		page_len = min(PAGE_SIZE, end_addr - va);
		if (!access_user_ok((void *)va, page_len, prot)) {
			ret = vm_fault(current->proc, (void *)va, prot);
			if ((ret != 0) && (ret != -EEXIST))
				return -EFAULT;
			if (!access_user_ok((void *)va, page_len, prot))
				return -EFAULT;
		}
		va += PAGE_SIZE;
	}

	return 0;
}

static ssize_t copy_from_user_chunk(void *ctx, void *buf, size_t len)
{
	void **kern = ctx;

	memcpy(*kern, buf, len);
	*kern = (char *)*kern + len;
	return len;
}

static ssize_t copy_to_user_chunk(void *ctx, void *buf, size_t len)
{
	void **kern = ctx;

	memcpy(buf, *kern, len);
	*kern = (char *)*kern + len;
	return len;
}

static ssize_t uaccess_io_common(const void *buf, size_t len, int prot,
	bool fault_in, bool allow_kernel, xfer_func fn, void *ctx)
{
	unsigned long uva = (unsigned long)buf;
	unsigned long pa = 0;
	size_t done = 0, off = 0, chunk = 0;
	ssize_t ret = 0;

	if (len == 0)
		return 0;

	if (!buf || !fn)
		return -EINVAL;

	if (allow_kernel && !user_addr(buf)) {
		ret = fn(ctx, (void *)buf, len);
		if ((ret > 0) && ((size_t)ret > len))
			return -EIO;
		return ret;
	}

	if (!user_range_ok(buf, len))
		return -EFAULT;

	while (done < len) {
		off = (uva + done) & ~PAGE_MASK;
		chunk = min(len - done, (size_t)PAGE_SIZE - off);

		if (pin_user_pages((void *)(uva + done), 1, prot,
			fault_in, &pa) != 0)
			return done ? done : -EFAULT;

		ret = fn(ctx, phys_to_virt(pa) + off, chunk);
		unpin_user_pages(&pa, 1);
		if (ret < 0)
			return done ? done : ret;

		if ((size_t)ret > chunk)
			return -EIO;

		done += ret;
		if ((size_t)ret < chunk)
			break;
	}

	return done;
}

static int copy_user_common(void *kern, const void *user, size_t n,
	bool fault_in, int prot, bool to_user)
{
	ssize_t ret = 0;

	if (n == 0)
		return 0;

	if (!kern || !user)
		return -EFAULT;

	if (to_user)
		ret = uaccess_io_common(user, n, prot, fault_in, false,
			copy_to_user_chunk, &kern);
	else
		ret = uaccess_io_common(user, n, prot, fault_in, false,
			copy_from_user_chunk, &kern);

	return (ret == (ssize_t)n) ? 0 : -EFAULT;
}

int copy_from_user(void *to, const void *from, size_t n)
{
	return copy_user_common(to, from, n, true, PG_RO, false);
}

int copy_to_user(void *to, const void *from, size_t n)
{
	return copy_user_common((void *)from, to, n, true, PG_RW, true);
}

int copy_from_caller(void *to, const void *from, size_t n)
{
	if (n == 0)
		return 0;

	if (!user_addr(from)) {
		if (!to || !from)
			return -EFAULT;

		memcpy(to, from, n);
		return 0;
	}

	return copy_user_common(to, from, n, false, PG_RO, false);
}

int copy_to_caller(void *to, const void *from, size_t n)
{
	if (n == 0)
		return 0;

	if (!user_addr(to)) {
		if (!to || !from)
			return -EFAULT;

		memcpy(to, from, n);
		return 0;
	}

	return copy_user_common((void *)from, to, n, false, PG_RW, true);
}

ssize_t xfer_to_caller(void *buf, size_t len,
	xfer_func fn, void *ctx)
{
	return uaccess_io_common(buf, len, PG_RW, false, true, fn, ctx);
}

ssize_t xfer_from_caller(const void *buf, size_t len,
	xfer_func fn, void *ctx)
{
	return uaccess_io_common(buf, len, PG_RO, false, true, fn, ctx);
}

long strnlen_user(const char *src, long cnt)
{
	unsigned long va = 0, pa = 0;
	long pos = 0, n = 0, ops = 0, off = 0;

	if (cnt <= 0)
		return 0;

	if (!src)
		return -EFAULT;

	while (pos < cnt) {
		if (!user_range_ok(src + pos, 1))
			return -EFAULT;

		va = (unsigned long)src + pos;
		off = va & ~PAGE_MASK;
		ops = min(cnt - pos, (long)PAGE_SIZE - off);

		if (pin_user_pages((void *)va, 1, PG_RO, true, &pa) != 0)
			return -EFAULT;

		n = strnlen(phys_to_virt(pa) + off, ops);
		unpin_user_pages(&pa, 1);
		pos += n;
		if (n < ops)
			break;
	}

	return pos;
}

long strncpy_from_user(char *dst, const char *src, long cnt)
{
	unsigned long va = 0, pa = 0;
	long pos = 0, n = 0, ops = 0, off = 0;

	if (cnt <= 0)
		return 0;

	if (!dst || !src)
		return -EFAULT;

	while (pos < cnt) {
		if (!user_range_ok(src + pos, 1))
			return -EFAULT;

		va = (unsigned long)src + pos;
		off = va & ~PAGE_MASK;
		ops = min(cnt - pos, (long)PAGE_SIZE - off);

		if (pin_user_pages((void *)va, 1, PG_RO, true, &pa) != 0)
			return -EFAULT;

		n = strnlen(phys_to_virt(pa) + off, ops);
		memcpy(dst + pos, phys_to_virt(pa) + off, n);
		unpin_user_pages(&pa, 1);
		pos += n;
		if (n < ops) {
			dst[pos] = 0;
			return pos;
		}
	}

	return pos;
}
