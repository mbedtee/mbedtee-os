// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * String functions
 */

#include <cpu.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <kmath.h>

/*
 * strcmp() - Compare two NUL-terminated strings.
 *
 * Return: <0, 0, >0 depending on lexical order.
 * Corner cases/constraints:
 * - Inputs must be valid pointers to NUL-terminated strings.
 * - Comparison is performed byte-wise as unsigned char.
 */
int strcmp(const char *s1, const char *s2)
{
	unsigned char c = 0;

	while (((c = *s1) != 0) && (c == (unsigned char)*s2)) {
		s1++;
		s2++;
	}

	return c - (unsigned char)*s2;
}

/*
 * strncmp() - Compare at most n bytes of two strings.
 *
 * Return: <0, 0, >0.
 * Corner cases/constraints:
 * - If n == 0, returns 0.
 * - Stops early at NUL in either string.
 * - Inputs must be valid pointers; behavior is undefined for non-accessible memory.
 */
int strncmp(const char *s1, const char *s2, size_t n)
{
	unsigned char c = 0;

	if (n == 0)
		return 0;

	while (n-- && ((c = *s1) == (unsigned char)*s2)) {
		if (n == 0 || c == 0)
			return 0;
		s1++;
		s2++;
	}

	return c - (unsigned char)*s2;
}

/*
 * strlen() - Compute string length.
 *
 * Return: number of bytes before the first '\0' (excluding terminator).
 * Corner cases/constraints:
 * - Input must be a valid pointer to a NUL-terminated string.
 */
size_t strlen(const char *s)
{
	const char *sc = NULL;

	for (sc = s; *sc; ++sc)
		;

	return sc - s;
}

/*
 * strnlen() - Compute string length, bounded by n.
 *
 * Return: min(strlen(s), n).
 * Corner cases/constraints:
 * - Safe for non-terminated buffers only up to n bytes.
 * - Input must be a valid pointer to at least n readable bytes.
 */
size_t strnlen(const char *s, size_t n)
{
	const char *str = NULL;

	for (str = s; ((*str) && (n--)); ++str)
		;

	return str - s;
}

/*
 * strcpy() - Copy a NUL-terminated string.
 *
 * Return: dst.
 * Corner cases/constraints:
 * - dst must have enough space for src including the trailing '\0'.
 * - src must be NUL-terminated.
 * - Overlapping src/dst is undefined; use memmove() for overlap.
 */
char *strcpy(char *dst, const char *src)
{
	char *tmp = dst;

	while ((*dst++ = *src++))
		;

	return tmp;
}

/*
 * stpcpy() - Copy string and return pointer to the final '\0'.
 *
 * Return: pointer to the terminating '\0' in dst.
 * Corner cases/constraints: same as strcpy().
 */
char *stpcpy(char *dst, const char *src)
{
	while ((*dst++ = *src++))
		;

	return --dst;
}

/*
 * strlcpy() - Bounded string copy.
 *
 * Return: strlen(src) (excluding '\0'), regardless of truncation.
 * Corner cases/constraints:
 * - If n > 0, dst is always NUL-terminated.
 * - If n == 0, no bytes are written to dst.
 * - Overlapping src/dst is undefined.
 */
size_t strlcpy(char *dst, const char *src, size_t n)
{
	char *d = dst;
	const char *s = src;

	if (n != 0) {
		while (--n && (*d++ = *s++))
			;
		if (n == 0)
			*d = 0;
	}

	if (n == 0) {
		while (*s++)
			;
	}

	return s - src - 1;
}

/*
 * strncpy() - Copy up to n bytes from src to dst.
 *
 * Return: dst.
 * Corner cases/constraints:
 * - If src is shorter than n, the remainder is padded with '\0'.
 * - If src length >= n, dst will NOT be NUL-terminated.
 * - Overlapping src/dst is undefined.
 */
char *strncpy(char *dst, const char *src, size_t n)
{
	char *d = dst;
	const char *s = src;

	while (n != 0) {
		n--;
		*d = *s++;
		if (*d++ == 0)
			break;
	}

	while (n-- > 0)
		*d++ = 0;

	return dst;
}

/*
 * strcasecmp() - Case-insensitive string compare (ASCII).
 *
 * Return: <0, 0, >0.
 * Corner cases/constraints:
 * - Uses tolower() on unsigned char values.
 * - Locale-specific rules are not supported; ASCII semantics only.
 */
int strcasecmp(const char *s1, const char *s2)
{
	int c = 0;
	int c1 = 0;
	int c2 = 0;

	for (;;) {
		c1 = tolower((unsigned char)*s1++);
		c2 = tolower((unsigned char)*s2++);

		c = c1 - c2;
		if ((c != 0) || (c2 == 0))
			break;
	}

	return c;
}

/*
 * strncasecmp() - Case-insensitive bounded compare (ASCII).
 *
 * Return: <0, 0, >0.
 * Corner cases/constraints:
 * - Compares up to n bytes or until NUL.
 * - Locale-specific rules are not supported.
 */
int strncasecmp(const char *s1, const char *s2, size_t n)
{
	int c = 0;
	int c1 = 0;
	int c2 = 0;

	for ( ; n != 0; n--) {
		c1 = tolower((unsigned char)*s1++);
		c2 = tolower((unsigned char)*s2++);

		c = c1 - c2;
		if ((c != 0) || (c2 == 0))
			break;
	}

	return c;
}

/*
 * strcat() - Append src to dst.
 *
 * Return: dst.
 * Corner cases/constraints:
 * - dst must be NUL-terminated and have enough capacity for the result.
 * - Overlapping src/dst is undefined.
 */
char *strcat(char *dst, const char *src)
{
	char *d = dst;

	for (; *dst; ++dst)
		;

	while ((*dst++ = *src++))
		;

	return d;
}

/*
 * strlcat() - Bounded string append.
 *
 * Return: initial strlen(dst) + strlen(src) (excluding '\0').
 * Corner cases/constraints:
 * - If cnt == 0, no writes occur and return is strlen(src) + cnt (per implementation).
 * - If dst is not NUL-terminated within cnt, no bytes are appended.
 * - If cnt > 0, ensures dst is NUL-terminated.
 */
size_t strlcat(char *dst, const char *src, size_t cnt)
{
	char *d = dst;
	const char *s = src;
	size_t n = cnt, oridlen = 0, left = 0;

	while (n && *d) {
		n--;
		d++;
	}

	oridlen = cnt - n;
	left = cnt - oridlen;
	if (left == 0) {
		while (*s) {
			s++;
			oridlen++;
		}
		return oridlen;
	}

	while (--left && *s)
		*d++ = *s++;

	if (left == 0) {
		while (*s)
			s++;
	}

	*d = 0;

	return oridlen + (s - src);
}

/*
 * strncat() - Append at most n bytes of src to dst.
 *
 * Return: dst.
 * Corner cases/constraints:
 * - Always writes a terminating '\0' (if dst is writable).
 * - dst must be NUL-terminated and have enough space.
 * - Overlapping src/dst is undefined.
 */
char *strncat(char *dst, const char *src, size_t n)
{
	char *d = dst;
	const char *s = src;

	if (n != 0) {
		while (*d)
			d++;
		do {
			*d = *s++;
			if (*d == 0)
				break;
			d++;
		} while (--n != 0);

		*d = 0;
	}

	return dst;
}

/*
 * strpbrk() - Find first char in s1 that is present in s2.
 *
 * Return: pointer into s1, or NULL if not found.
 * Corner cases/constraints:
 * - If s2 is empty, returns NULL.
 * - Inputs must be NUL-terminated.
 */
char *strpbrk(const char *s1, const char *s2)
{
	char *ptr1 = NULL, *ptr2 = NULL;

	if (*s2 == 0)
		return NULL;

	ptr1 = (char *)s1;

	while (*ptr1 != 0) {
		ptr2 = (char *)s2;

		while (*ptr2 != 0) {
			if (*ptr1 == *ptr2)
				return ptr1;

			ptr2++;
		}
		ptr1++;
	}

	return NULL;
}

/*
 * strchr() - Locate the first occurrence of c in s (including '\0').
 *
 * Return: pointer to the match, or NULL if not found.
 * Corner cases/constraints:
 * - If c == '\0', returns pointer to string terminator.
 */
char *strchr(const char *s, int c)
{
	char *ptr = (char *)s;

	while (*ptr != (char)c) {
		if (*ptr == 0)
			return NULL;

		ptr++;
	}

	return ptr;
}

/*
 * strchrnul() - Locate c in s; if not found, return pointer to terminating '\0'.
 *
 * Return: pointer to match or to NUL terminator.
 */
char *strchrnul(const char *s, int c)
{
	char *ptr = (char *)s;

	while (*ptr != (char)c) {
		if (*ptr == 0)
			return ptr;

		ptr++;
	}

	return ptr;
}

/*
 * strspn() - Length of the initial segment of s made up only of accept.
 *
 * Return: number of leading bytes in s that are in accept.
 */
size_t strspn(const char *s, const char *accept)
{
	size_t n = 0;

	while (s[n] && strchr(accept, s[n]))
		n++;

	return n;
}

/*
 * strcspn() - Length of the initial segment of s made up only of bytes not
 * in reject.
 *
 * Return: number of leading bytes in s that are not in reject.
 */
size_t strcspn(const char *s, const char *reject)
{
	size_t n = 0;

	while (s[n] && !strchr(reject, s[n]))
		n++;

	return n;
}

/*
 * strrchr() - Locate the last occurrence of c in s.
 *
 * Return: pointer to the last match, or NULL if not found.
 * Corner cases/constraints:
 * - If c == '\0', returns pointer to string terminator.
 */
char *strrchr(const char *s, int c)
{
	char *ls = (char *)s;

	while (*ls)
		ls++;

	while ((ls != s) && ((char)c != *ls))
		ls--;

	if ((char)c == *ls)
		return ls;

	return NULL;
}

const char _ctype_[1 + 256] = {
	0,
	_C, _C, _C, _C, _C, _C, _C, _C, _C, _C|_S, _C|_S, _C|_S, _C|_S, _C|_S, _C, _C,
	_C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C, _C,
	_S|_B, _P, _P,	_P, _P, _P, _P, _P, _P, _P, _P, _P, _P, _P, _P, _P,
	_N, _N, _N, _N, _N, _N, _N, _N, _N, _N, _P, _P, _P, _P, _P, _P,
	_P, _U|_X, _U|_X, _U|_X, _U|_X, _U|_X, _U|_X, _U, _U, _U, _U, _U, _U, _U, _U, _U,
	_U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _U, _P, _P, _P, _P, _P,
	_P, _L|_X, _L|_X, _L|_X, _L|_X, _L|_X, _L|_X, _L, _L, _L, _L, _L, _L, _L, _L, _L,
	_L, _L, _L, _L, _L, _L, _L, _L, _L, _L, _L, _P, _P, _P, _P, _C,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};

/*
 * Field flags of a printf style conversion, following C99.  PFLAG_ZERO is
 * ignored for a left aligned field and for a field with an explicit
 * precision, exactly like a hosted C library does.
 */
#define PFLAG_LEFT	(1 << 0)	/* '-' */
#define PFLAG_PLUS	(1 << 1)	/* '+' */
#define PFLAG_SPACE	(1 << 2)	/* ' ' */
#define PFLAG_HASH	(1 << 3)	/* '#' */
#define PFLAG_ZERO	(1 << 4)	/* '0' */

/* Length modifiers, PLEN_INT covers the unmodified int/unsigned int case */
#define PLEN_INT	0
#define PLEN_CHAR	1		/* hh */
#define PLEN_SHORT	2		/* h */
#define PLEN_LONG	3		/* l */
#define PLEN_LLONG	4		/* ll */
#define PLEN_SIZE	5		/* z */
#define PLEN_PTRDIFF	6	/* t */
#define PLEN_INTMAX	7		/* j */

/*
 * fetch_unsigned() - Read the unsigned integer argument selected by @plen.
 *
 * Return: the argument zero extended to 64 bits.
 * Corner cases/constraints:
 * - 'hh' and 'h' arguments are promoted to int by the caller, so they are
 *   read as int and then truncated back to the smaller type.
 */
static uint64_t fetch_unsigned(va_list *args, int plen)
{
	switch (plen) {
	case PLEN_CHAR:
		return (unsigned char)va_arg(*args, int);
	case PLEN_SHORT:
		return (unsigned short)va_arg(*args, int);
	case PLEN_LONG:
		return va_arg(*args, unsigned long);
	case PLEN_LLONG:
		return va_arg(*args, unsigned long long);
	case PLEN_SIZE:
		return va_arg(*args, size_t);
	case PLEN_PTRDIFF:
		return va_arg(*args, ptrdiff_t);
	case PLEN_INTMAX:
		return va_arg(*args, uintmax_t);
	default:
		return va_arg(*args, unsigned int);
	}
}

/*
 * fetch_signed() - Read the signed integer argument selected by @plen.
 *
 * Return: the argument sign extended to 64 bits.
 * Corner cases/constraints:
 * - %z takes an ssize_t, which is int on the ILP32 targets and long on the
 *   LP64 ones, hence the size check instead of a fixed type.
 */
static int64_t fetch_signed(va_list *args, int plen)
{
	switch (plen) {
	case PLEN_CHAR:
		return (signed char)va_arg(*args, int);
	case PLEN_SHORT:
		return (short)va_arg(*args, int);
	case PLEN_LONG:
		return va_arg(*args, long);
	case PLEN_LLONG:
		return va_arg(*args, long long);
	case PLEN_SIZE:
		if (sizeof(size_t) == sizeof(int))
			return va_arg(*args, int);

		return va_arg(*args, long);
	case PLEN_PTRDIFF:
		return va_arg(*args, ptrdiff_t);
	case PLEN_INTMAX:
		return va_arg(*args, intmax_t);
	default:
		return va_arg(*args, int);
	}
}

/*
 * u64_to_str() - Render @val as digits of @base, most significant first.
 *
 * Return: number of digits written, always at least one.
 * Corner cases/constraints:
 * - @buf must hold 24 bytes: a 64-bit value takes 22 octal digits.
 * - Digits are collected least significant first in a scratch buffer and
 *   then reversed, so no division table is needed.
 */
static int u64_to_str(char *buf, uint64_t val, unsigned int base, bool upper)
{
	const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	char tmp[24];
	int i = 0, n = 0;

	do {
		tmp[n] = digits[val % base];
		n++;
		val /= base;
	} while (val != 0);

	for (i = 0; i < n; i++)
		buf[i] = tmp[n - 1 - i];

	return n;
}

/*
 * emit_repeat() - Write @n copies of @c, stopping at @end.
 *
 * Return: @n, a field keeps its length even when the buffer is full.
 */
static int emit_repeat(char **str, char *end, int n, char c)
{
	char *dst = *str;
	int i = 0;

	for (i = 0; i < n; i++) {
		if (dst < end)
			*dst++ = c;
	}

	*str = dst;

	return (n > 0) ? n : 0;
}

/*
 * emit_bytes() - Write @n bytes of @s, stopping at @end.
 *
 * Return: @n, a field keeps its length even when the buffer is full.
 */
static int emit_bytes(char **str, char *end, const char *s, int n)
{
	char *dst = *str;
	int i = 0;

	for (i = 0; i < n; i++) {
		if (dst < end)
			*dst++ = s[i];
	}

	*str = dst;

	return (n > 0) ? n : 0;
}

/*
 * emit_field() - Emit one converted field with its sign, prefix and padding.
 *
 * Return: number of characters the field occupies, truncated or not.
 * Corner cases/constraints:
 * - @zeros leading zeros come from the precision and sit between the prefix
 *   and @body; @width pads the whole field.
 * - PFLAG_ZERO fills with zeros instead of spaces.
 * - @body is not NUL-terminated, exactly @blen bytes are used.
 */
static int emit_field(char **str, char *end, const char *body, int blen,
	const char *sign, const char *prefix, int zeros, int width,
	int flags, int precision)
{
	int slen = sign[0] ? 1 : 0;
	int plen = prefix ? strnlen(prefix, 3) : 0;
	int total = 0, pad = 0, len = 0;

	if ((precision >= 0) || (flags & PFLAG_LEFT))
		flags &= ~PFLAG_ZERO;

	total = slen + plen + zeros + blen;
	pad = (width > total) ? (width - total) : 0;

	if (!(flags & (PFLAG_LEFT | PFLAG_ZERO)))
		len += emit_repeat(str, end, pad, ' ');

	if (slen)
		len += emit_bytes(str, end, sign, 1);

	if (plen)
		len += emit_bytes(str, end, prefix, plen);

	if (flags & PFLAG_ZERO)
		len += emit_repeat(str, end, pad + zeros, '0');
	else
		len += emit_repeat(str, end, zeros, '0');

	len += emit_bytes(str, end, body, blen);

	if (flags & PFLAG_LEFT)
		len += emit_repeat(str, end, pad, ' ');

	return len;
}

/*
 * vsnprintf() - Format a string into a fixed-size buffer.
 *
 * Return: number of characters that would have been written (excluding '\0'),
 *         C99 semantics, so the caller can size a buffer with a dry run.
 * Corner cases/constraints:
 * - If size == 0, no bytes are written; return length is still computed.
 * - If size > 0, the output buffer is NUL-terminated.
 * - Follows C99 for %d/%i/%u/%o/%x/%X/%p/%c/%s/%%: the '-' '+' ' ' '#'
 *   and '0' flags, a field width and a precision (a number or '*'), and the
 *   'hh' 'h' 'l' 'll' 'z' 't' 'j' length modifiers.
 * - Floating point, %n and the locale specific conversions are not
 *   supported; an unknown conversion is copied to the output verbatim.
 * - This implementation does not set errno.
 */
int vsnprintf(char *buf, size_t size, const char *fmt, va_list args)
{
	int len = 0;
	char *str = NULL, *end = NULL;
	va_list ap;

	if (size > (0UL - (long)buf))
		return 0;

	/*
	 * Work on a copy: va_list is an array type on some ABIs, so the
	 * argument list cannot be handed to the fetch helpers by address.
	 * Keep the caller's list untouched as well.
	 */
	va_copy(ap, args);

	str = buf;
	/* Handle size=0: end < str so no writes will happen */
	end = (size > 0) ? (buf + size - 1) : buf;

	for (; *fmt ; ++fmt) {
		if (*fmt != '%') {
			if (str < end)
				*str++ = *fmt;
			len++;
			continue;
		} else {
			int flags = 0, width = 0, precision = -1, plen = PLEN_INT;

			++fmt;

			/* a trailing '%' is printed as is */
			if (*fmt == 0) {
				if (str < end)
					*str++ = '%';
				len++;
				break;
			}

			for (;; ++fmt) {
				if (*fmt == '-')
					flags |= PFLAG_LEFT;
				else if (*fmt == '+')
					flags |= PFLAG_PLUS;
				else if (*fmt == ' ')
					flags |= PFLAG_SPACE;
				else if (*fmt == '#')
					flags |= PFLAG_HASH;
				else if (*fmt == '0')
					flags |= PFLAG_ZERO;
				else
					break;
			}

			/* field width, '*' takes it from the argument list */
			if (*fmt == '*') {
				++fmt;
				width = va_arg(ap, int);
				if (width < 0) {
					flags |= PFLAG_LEFT;
					width = -width;
				}
			} else {
				while ((*fmt >= '0') && (*fmt <= '9')) {
					width = width * 10 + (*fmt - '0');
					++fmt;
				}
			}

			/* precision, a lone '.' means zero */
			if (*fmt == '.') {
				++fmt;
				if (*fmt == '*') {
					++fmt;
					precision = va_arg(ap, int);
					if (precision < 0)
						precision = -1;
				} else {
					precision = 0;
					while ((*fmt >= '0') && (*fmt <= '9')) {
						precision = precision * 10 +
								(*fmt - '0');
						++fmt;
					}
				}
			}

			if (*fmt == 'h') {
				++fmt;
				if (*fmt == 'h') {
					plen = PLEN_CHAR;
					++fmt;
				} else {
					plen = PLEN_SHORT;
				}
			} else if (*fmt == 'l') {
				++fmt;
				if (*fmt == 'l') {
					plen = PLEN_LLONG;
					++fmt;
				} else {
					plen = PLEN_LONG;
				}
			} else if (*fmt == 'z') {
				plen = PLEN_SIZE;
				++fmt;
			} else if (*fmt == 't') {
				plen = PLEN_PTRDIFF;
				++fmt;
			} else if (*fmt == 'j') {
				plen = PLEN_INTMAX;
				++fmt;
			}

			switch (*fmt) {
			case 'd':
			case 'i':
			case 'u': {
				char body[24];
				const char *sign = "";
				uint64_t val = 0;
				int blen = 0, zeros = 0;

				if (*fmt == 'u') {
					val = fetch_unsigned(&ap, plen);
				} else {
					int64_t sval = fetch_signed(&ap, plen);

					if (sval < 0) {
						sign = "-";
						/* avoid INT64_MIN overflow */
						val = -(uint64_t)sval;
					} else {
						val = sval;
						if (flags & PFLAG_PLUS)
							sign = "+";
						else if (flags & PFLAG_SPACE)
							sign = " ";
					}
				}

				blen = u64_to_str(body, val, 10, false);
				if ((precision == 0) && (val == 0))
					blen = 0;
				if (precision > blen)
					zeros = precision - blen;

				len += emit_field(&str, end, body, blen, sign,
					NULL, zeros, width, flags, precision);
				break;
			}

			case 'o':
			case 'x':
			case 'X': {
				char body[24];
				const char *prefix = NULL;
				unsigned int base = (*fmt == 'o') ? 8 : 16;
				bool upper = (*fmt == 'X');
				uint64_t val = fetch_unsigned(&ap, plen);
				int blen = 0, zeros = 0;

				blen = u64_to_str(body, val, base, upper);
				if ((precision == 0) && (val == 0))
					blen = 0;
				if (precision > blen)
					zeros = precision - blen;

				if ((flags & PFLAG_HASH) && (base == 16) &&
					(val != 0))
					prefix = upper ? "0X" : "0x";

				/* '#' keeps a leading 0 in octal */
				if ((flags & PFLAG_HASH) && (base == 8) &&
					((blen == 0) || (body[0] != '0'))) {
					if (zeros == 0)
						zeros = 1;
				}

				len += emit_field(&str, end, body, blen, "",
					prefix, zeros, width, flags, precision);
				break;
			}

			case 'p': {
				char body[24];
				uint64_t val = (uintptr_t)va_arg(ap, void *);
				int blen = 0, zeros = 0;

				blen = u64_to_str(body, val, 16, false);
				if (precision > blen)
					zeros = precision - blen;

				len += emit_field(&str, end, body, blen, "",
					"0x", zeros, width, flags, precision);
				break;
			}

			case 's': {
				const char *argstr = va_arg(ap, char *);
				int slen = 0;

				if (!argstr)
					argstr = "null";

				if (precision >= 0)
					slen = strnlen(argstr, precision);
				else
					slen = strlen(argstr);

				len += emit_field(&str, end, argstr, slen, "",
					NULL, 0, width,
					flags & ~PFLAG_ZERO, -1);
				break;
			}

			case 'c': {
				char byte = va_arg(ap, int);

				len += emit_field(&str, end, &byte, 1, "",
					NULL, 0, width,
					flags & ~PFLAG_ZERO, -1);
				break;
			}

			default:
				/* unknown conversion, copy it verbatim */
				if (*fmt == 0)
					break;
				if (str < end)
					*str++ = *fmt;
				len++;
				break;
			}
		}
	}

	if (size > 0 && str <= end)
		*str = 0;

	va_end(ap);

	return len;
}

/*
 * snprintf() - Variadic wrapper around vsnprintf().
 *
 * Corner cases/constraints: see vsnprintf().
 */
int snprintf(char *buf, size_t size, const char *fmt, ...)
{
	int i = 0;
	va_list args;

	va_start(args, fmt);
	i = vsnprintf(buf, size, fmt, args);
	va_end(args);

	return i;
}

/*
 * sprintf() - Unbounded formatting into buf.
 *
 * Corner cases/constraints:
 * - There is no size limit; caller must ensure buf is large enough.
 * - Uses a very large size derived from buf address; this is not a substitute
 *   for proper bounds checking.
 */
int sprintf(char *buf, const char *fmt, ...)
{
	int i = 0;
	va_list args;

	va_start(args, fmt);
	i = vsnprintf(buf, 0UL - (long)buf, fmt, args);
	va_end(args);

	return i;
}

/*
 * strstr() - Find the first occurrence of s2 in s1.
 *
 * Return: pointer to the first match, or NULL if not found.
 * Corner cases/constraints:
 * - If s2 is empty, returns (char *)s1.
 */
char *strstr(const char *s1, const char *s2)
{
	size_t l1 = 0, l2 = 0;

	l2 = strlen(s2);
	if (l2 == 0)
		return (char *)s1;

	l1 = strlen(s1);

	while (l1 >= l2) {
		l1--;
		if (memcmp(s1, s2, l2) == 0)
			return (char *)s1;
		s1++;
	}

	return NULL;
}

/*
 * strcasestr() - Case-insensitive substring search (ASCII).
 *
 * Return: pointer to the first match, or NULL.
 * Corner cases/constraints:
 * - If s2 is empty, returns (char *)s1.
 * - Locale-specific case folding is not supported.
 */
char *strcasestr(const char *s1, const char *s2)
{
	size_t l1 = 0, l2 = 0;

	l2 = strlen(s2);
	if (l2 == 0)
		return (char *)s1;

	l1 = strlen(s1);

	while (l1 >= l2) {
		l1--;
		if (strncasecmp(s1, s2, l2) == 0)
			return (char *)s1;
		s1++;
	}

	return NULL;
}

/*
 * strtok_r() - Reentrant string tokenizer.
 *
 * Return: next token pointer, or NULL when finished.
 * Corner cases/constraints:
 * - Modifies the input string by writing '\0' terminators.
 * - 'delim' must be a NUL-terminated delimiter set.
 * - 'lasts' must be a valid pointer; state is stored in *lasts.
 */
char *strtok_r(char *s, const char *delim, char **lasts)
{
	char *spanp = NULL;
	int c = 0, sc = 0;
	char *tok = NULL;

	if ((!lasts) || (!delim))
		return NULL;

	if ((!s) && (!(*lasts)))
		return NULL;

	if (!s)
		s = *lasts;

cont:
	c = *s++;
	for (spanp = (char *)delim; (sc = *spanp++) != 0;) {
		if (c == sc)
			goto cont;
	}

	if (c == 0) {
		*lasts = NULL;
		return NULL;
	}
	tok = s - 1;

	for (;;) {
		c = *s++;
		spanp = (char *)delim;
		do {
			sc = *spanp++;
			if (sc == c) {
				if (c == 0)
					s = NULL;
				else
					s[-1] = 0;
				*lasts = s;
				return tok;
			}
		} while (sc != 0);
	}
}

/*
 * strtoul() - Convert a string to unsigned long.
 *
 * Return: converted value; on overflow saturates to ULONG_MAX.
 * Corner cases/constraints:
 * - Optional leading whitespace and sign are supported.
 * - base==0 enables 0/0x prefix detection.
 * - On negative input, the value is negated in unsigned arithmetic.
 * - Does not set errno; caller should detect overflow via result==ULONG_MAX
 *   and remaining characters as needed.
 */
unsigned long strtoul(const char *s, char **endp, int base)
{
	unsigned char c = 0;
	unsigned long result = 0, value = 0;
	unsigned long cutoff = 0;
	int cutlim = 0;
	int neg = 0;
	int overflow = 0;

	if (!s)
		return result;

	c = *s;
	while (isspace(c)) {
		s++;
		c = *s;
	}

	/* Handle optional sign */
	if (c == '-') {
		neg = 1;
		s++;
		c = *s;
	} else if (c == '+') {
		s++;
		c = *s;
	}

	if (base == 0) {
		base = 10;
		if (*s == '0') {
			base = 8;
			s++;
			if (tolower(*s) == 'x') {
				c = s[1];
				if (isxdigit(c)) {
					s++;
					base = 16;
				}
			}
		}
	} else if (base == 16) {
		if (s[0] == '0' && tolower(s[1]) == 'x')
			s += 2;
	}

	/* Compute cutoff values for overflow detection */
	cutoff = ULONG_MAX / base;
	cutlim = ULONG_MAX % base;

	c = *s;
	while (isxdigit(c) && ((value = (isdigit(c) ?
			c - '0' : tolower(c) - 'a' + 10)) < base)) {
		if (result > cutoff || (result == cutoff && value > cutlim))
			overflow = 1;
		else
			result = result * base + value;
		s++;
		c = *s;
	}

	if (overflow)
		result = ULONG_MAX;
	else if (neg)
		result = -result;

	if (endp)
		*endp = (char *)s;

	return result;
}

/*
 * strtol() - Convert a string to signed long.
 *
 * Return: converted value; on overflow saturates to LONG_MIN/LONG_MAX.
 * Corner cases/constraints:
 * - Delegates parsing to strtoul() after stripping sign.
 * - If no conversion is performed, returns 0 and restores *endp to the
 *   original input pointer.
 * - Does not set errno.
 */
long strtol(const char *s, char **endp, int base)
{
	unsigned long result;
	int neg = 0;
	const char *orig_s = s;

	if (!s) {
		if (endp)
			*endp = (char *)s;
		return 0;
	}

	/* Skip whitespace */
	while (isspace((unsigned char)*s))
		s++;

	/* Handle sign */
	if (*s == '-') {
		neg = 1;
		s++;
	} else if (*s == '+') {
		s++;
	}

	/* Use strtoul for conversion */
	result = strtoul(s, endp, base);

	/* Check if any conversion was performed */
	if (endp && *endp == s) {
		/* No conversion, restore original pointer */
		*endp = (char *)orig_s;
		return 0;
	}

	/* Apply sign and check overflow */
	if (neg) {
		if (result > (unsigned long)LONG_MAX + 1)
			return LONG_MIN;
		return -(long)result;
	} else {
		if (result > (unsigned long)LONG_MAX)
			return LONG_MAX;
		return (long)result;
	}
}

/*
 * strtoull() - Convert a string to unsigned long long.
 *
 * Return: converted value; on overflow saturates to ULLONG_MAX.
 * Corner cases/constraints:
 * - Optional leading whitespace and sign are supported.
 * - base==0 enables 0/0x prefix detection.
 * - On negative input, the value is negated in unsigned arithmetic.
 * - Does not set errno.
 */

unsigned long long strtoull(const char *s, char **endp, int base)
{
	unsigned char c = 0;
	unsigned long long result = 0, value = 0;
	unsigned long long cutoff = 0;
	int cutlim = 0;
	int neg = 0;
	int overflow = 0;

	if (!s)
		return result;

	c = *s;
	while (isspace(c)) {
		s++;
		c = *s;
	}

	/* Handle optional sign */
	if (c == '-') {
		neg = 1;
		s++;
		c = *s;
	} else if (c == '+') {
		s++;
		c = *s;
	}

	if (base == 0) {
		base = 10;
		if (*s == '0') {
			base = 8;
			s++;
			if (tolower(*s) == 'x') {
				c = s[1];
				if (isxdigit(c)) {
					s++;
					base = 16;
				}
			}
		}
	} else if (base == 16) {
		if (s[0] == '0' && tolower(s[1]) == 'x')
			s += 2;
	}

	/* Compute cutoff values for overflow detection */
	cutoff = ULLONG_MAX / base;
	cutlim = ULLONG_MAX % base;

	c = *s;
	while (isxdigit(c) && ((value = (isdigit(c) ?
			c - '0' : tolower(c) - 'a' + 10)) < base)) {
		if (result > cutoff || (result == cutoff && value > cutlim))
			overflow = 1;
		else
			result = result * base + value;
		s++;
		c = *s;
	}

	if (overflow)
		result = ULLONG_MAX;
	else if (neg)
		result = -result;

	if (endp)
		*endp = (char *)s;

	return result;
}

/*
 * strtoll() - Convert a string to signed long long.
 *
 * Return: converted value; on overflow saturates to LLONG_MIN/LLONG_MAX.
 * Corner cases/constraints: similar to strtol().
 */
long long strtoll(const char *s, char **endp, int base)
{
	unsigned long long result;
	int neg = 0;
	const char *orig_s = s;

	if (!s) {
		if (endp)
			*endp = (char *)s;
		return 0;
	}

	/* Skip whitespace */
	while (isspace((unsigned char)*s))
		s++;

	/* Handle sign */
	if (*s == '-') {
		neg = 1;
		s++;
	} else if (*s == '+') {
		s++;
	}

	/* Use strtoull for conversion */
	result = strtoull(s, endp, base);

	/* Check if any conversion was performed */
	if (endp && *endp == s) {
		/* No conversion, restore original pointer */
		*endp = (char *)orig_s;
		return 0;
	}

	/* Apply sign and check overflow */
	if (neg) {
		if (result > (unsigned long long)LLONG_MAX + 1)
			return LLONG_MIN;
		return -(long long)result;
	} else {
		if (result > (unsigned long long)LLONG_MAX)
			return LLONG_MAX;
		return (long long)result;
	}
}

/*
 * memchr() - Find the first occurrence of byte c within count bytes.
 *
 * Return: pointer to the match, or NULL.
 * Corner cases/constraints:
 * - Operates on raw bytes; does not stop at '\0'.
 */
void *memchr(const void *src, int c, size_t count)
{
	unsigned char ch = c;

	while (count--) {
		if (*(unsigned char *)src == ch)
			return (void *)src;

		src++;
	}

	return NULL;
}

/*
 * memrchr() - Find the last occurrence of byte c within count bytes.
 *
 * Return: pointer to the match, or NULL.
 */
void *memrchr(const void *src, int c, size_t count)
{
	unsigned char ch = c;
	unsigned char *s = NULL;

	if (count == 0)
		return NULL;

	s = (unsigned char *)src + count - 1;

	while (count--) {
		if (*s == ch)
			return (void *)s;

		s--;
	}

	return NULL;
}

/*
 * memccpy() - Copy bytes until byte c is copied or count bytes are copied.
 *
 * Return: pointer to the next byte in dst after c, or NULL if c not found.
 * Corner cases/constraints:
 * - Overlap between src and dst is undefined.
 */
void *memccpy(void *dst, const void *src, int c, size_t count)
{
	char endchar = c;

	while (count--) {
		*(char *)dst = *(char *)src++;
		if (*(char *)dst++ == endchar)
			return dst;
	}

	return NULL;
}

/*
 * atoi() - Convert string to int (base 10).
 *
 * Corner cases/constraints:
 * - Delegates to strtol(); overflow behavior follows strtol then cast.
 * - Does not set errno.
 */
int atoi(const char *s)
{
	return strtol(s, NULL, 10);
}

/*
 * atol() - Convert string to long (base 10).
 *
 * Corner cases/constraints: does not set errno.
 */
long atol(const char *s)
{
	return strtol(s, NULL, 10);
}

/*
 * atoll() - Convert string to long long (base 10).
 *
 * Corner cases/constraints: does not set errno.
 */
long long atoll(const char *s)
{
	return strtoll(s, NULL, 10);
}

/*
 * itoa() - Convert integer to string.
 *
 * Return: str.
 * Corner cases/constraints:
 * - Supported bases: 2..36. For invalid base, writes empty string.
 * - Negative sign is only emitted for base 10.
 * - Caller must provide a buffer large enough for sign + digits + '\0'.
 */
char *itoa(int value, char *str, int base)
{
	char *ptr = str;
	char *ptr1 = str;
	char tmp_char;
	int tmp_value;
	unsigned int uvalue;

	/* Check for valid base */
	if (base < 2 || base > 36) {
		*str = '\0';
		return str;
	}

	/* Handle negative numbers for base 10 */
	if (value < 0 && base == 10) {
		*ptr++ = '-';
		ptr1++;
		/* Avoid signed overflow for INT_MIN */
		uvalue = (unsigned int)0 - (unsigned int)value;
	} else {
		uvalue = (unsigned int)value;
	}

	/* Convert to string (reversed) */
	do {
		tmp_value = uvalue % base;
		*ptr++ = "0123456789abcdefghijklmnopqrstuvwxyz"[tmp_value];
		uvalue /= base;
	} while (uvalue);

	*ptr-- = '\0';

	/* Reverse the string */
	while (ptr1 < ptr) {
		tmp_char = *ptr;
		*ptr-- = *ptr1;
		*ptr1++ = tmp_char;
	}

	return str;
}
