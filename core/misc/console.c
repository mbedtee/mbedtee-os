// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Early console: backend selection
 */

#include <console.h>

/*
 * The UART module is the only early-console backend today.
 *
 * Keeping the choice here means callers (printk/assert/backtrace/main)
 * never have to know which backend exists, and adding another one (e.g.
 * a virtio console or semihosting) only touches this file.
 */
#if defined(CONFIG_UART)

#include <uart.h>

void console_init(void)
{
	uart_early_init();
}

void console_puts(const char *str, size_t cnt)
{
	uart_early_puts(str, cnt);
}

void console_resume(void)
{
	uart_early_resume();
}

#else

void console_init(void)
{
}

void console_puts(const char *str, size_t cnt)
{
}

void console_resume(void)
{
}

#endif
