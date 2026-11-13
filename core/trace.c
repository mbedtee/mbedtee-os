// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Kernel Log Trace
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <printk.h>
#include <percpu.h>
#include <thread.h>
#include <spinlock.h>
#include <trace.h>

#define TRACE_SIZE (416)
#define FUNC_SIZE (64)
#define MISC_SIZE (32) /* for tracelevel_str + LINE */

static const char * const tracelevel_str[] = {
	NULL, "ERR", "WAR", "INF", "DBG", "LOG", "FS"
};

static char strbuff[CONFIG_NR_CPUS][TRACE_SIZE + FUNC_SIZE + MISC_SIZE];

void trace_kern(
	const char *func, int line, int level,
	const char *fmt, ...)
{
	va_list ap;
	int l = 0, cpu = 0;
	char *raw = NULL;
	char *dstraw = NULL;
	unsigned long flags = 0;

	if (!fmt || !func)
		return;

	local_irq_save(flags);

	cpu = sched_getcpu();
	raw = &strbuff[cpu][FUNC_SIZE + MISC_SIZE];

	va_start(ap, fmt);
	l = vsnprintf(raw, TRACE_SIZE, fmt, ap);
	va_end(ap);

	/*
	 * raw points into strbuff[cpu][FUNC_SIZE+MISC_SIZE] and snprintf's
	 * destination is strbuff[cpu]; the prefix fits within FUNC_SIZE+MISC_SIZE
	 * so there is no actual overlap. The atomic store defeats the compiler's
	 * alias-analysis to suppress the spurious -Wrestrict false positive.
	 */
	__atomic_store_n(&dstraw, raw, __ATOMIC_RELAXED);

	l = snprintf(strbuff[cpu], sizeof(strbuff[cpu]),
		 "[%s-%04u|%04u@CPU%02u]%-23.63s(%04d): %s", tracelevel_str[level],
		 current->id, current->proc->id, cpu, func, line, dstraw);

	if ((size_t)l < sizeof(strbuff[cpu]))
		printk_raw(strbuff[cpu], l);

	local_irq_restore(flags);
}
