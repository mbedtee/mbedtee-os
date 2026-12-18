/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Define the user<->kernel memory_copy functions
 */

#ifndef _UACCESS_H
#define _UACCESS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <mmu.h>
#include <page.h>
#include <stdbool.h>
#include <string.h>
#include <thread.h>

/*
 * Consume @len bytes at @buf and return bytes consumed (0..@len), 0 to
 * stop, or a negative error. Returning more than @len is invalid and fails
 * the call with -EIO. @buf is either a kernel pointer or the direct-map
 * address of one pinned user page.
 */
typedef ssize_t (*xfer_func)(void *ctx, void *buf, size_t len);

#if defined(CONFIG_USER)
/*
 * Fault [@addr, @addr + @len) in and check @prot before a fops copy or a
 * side effect. It does not pin pages; the caller-copy helpers take their
 * own pin. May sleep when it has to fault a page in.
 */
int uaccess_check(const void *addr, size_t len, int prot);

/*
 * Copy to or from user memory, faulting lazy VMA pages in through
 * vm_fault(). These copies may sleep, so callers must not hold a lock that
 * a page fault can need.
 */
int copy_from_user(void *to, const void *from, size_t n);
int copy_to_user(void *to, const void *from, size_t n);

/*
 * Copy a fops buffer to or from its caller. A kernel address is copied
 * directly; a user address is pinned without faulting because syscall
 * entry already ran uaccess_check(). A missing page returns -EFAULT and
 * these helpers never sleep, so they are safe under fops locks.
 */
int copy_from_caller(void *to, const void *from, size_t n);
int copy_to_caller(void *to, const void *from, size_t n);

/*
 * Run @fn over @buf in page-sized chunks. A kernel address is passed
 * through in one call; user memory is pinned page by page and passed as a
 * direct-map address. The caller has already validated user pages, so
 * these wrappers never fault pages in or sleep; @fn may do either.
 * xfer_to_caller writes into the caller buffer; xfer_from_caller reads from
 * it. Use copy_from/to_caller for an existing kernel buffer; use these when
 * the producer or consumer needs the buffer itself. A short or zero result
 * from @fn ends the loop and returns the total bytes consumed; a negative
 * result returns the bytes already consumed, or the error when none were.
 */
ssize_t xfer_to_caller(void *buf, size_t len,
	xfer_func fn, void *ctx);
ssize_t xfer_from_caller(const void *buf, size_t len,
	xfer_func fn, void *ctx);

/*
 * excluding the terminating null byte ('\0')
 */
long strnlen_user(const char *src, long cnt);

/*
 * Copy at most @cnt bytes of @src and stop after the terminating null byte.
 * If no null byte is found in @cnt bytes, @dst is not terminated.
 */
long strncpy_from_user(char *dst, const char *src, long cnt);

#define put_user(v, ptr)									\
({															\
	__typeof__(*(ptr)) __val = (v);							\
	(copy_to_user((ptr), &__val, sizeof(__val)) != 0) ?		\
		-EFAULT : 0;										\
})

#define get_user(v, ptr)									\
({															\
	int __perror = 0;										\
	__typeof__(*(ptr)) __val = (__typeof__(*(ptr)))0;		\
	if (copy_from_user(&__val, (ptr), sizeof(__val)) != 0)	\
		__perror = -EFAULT;									\
	else													\
		v = __val;											\
	__perror;												\
})

#else

/*
 * Without CONFIG_USER there is no user address space: drivers and file
 * systems pass kernel buffers, so the caller helpers are plain copies.
 */
static inline int copy_from_caller(void *to, const void *from, size_t n)
{
	if (n == 0)
		return 0;

	if (!to || !from)
		return -EFAULT;

	memcpy(to, from, n);
	return 0;
}

static inline int copy_to_caller(void *to, const void *from, size_t n)
{
	if (n == 0)
		return 0;

	if (!to || !from)
		return -EFAULT;

	memcpy(to, from, n);
	return 0;
}

static inline ssize_t xfer_from_caller(const void *buf, size_t len,
	xfer_func fn, void *ctx)
{
	ssize_t ret = 0;

	if (len == 0)
		return 0;

	if (!buf || !fn)
		return -EINVAL;

	ret = fn(ctx, (void *)buf, len);
	if ((ret > 0) && ((size_t)ret > len))
		return -EIO;

	return ret;
}

static inline ssize_t xfer_to_caller(void *buf, size_t len,
	xfer_func fn, void *ctx)
{
	return xfer_from_caller(buf, len, fn, ctx);
}

#endif

#ifdef __cplusplus
}
#endif
#endif
