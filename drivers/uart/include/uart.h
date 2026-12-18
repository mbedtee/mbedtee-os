/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * UART interface for kernel
 */

#ifndef _UART_H
#define _UART_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <atomic.h>
#include <interrupt.h>
#include <workqueue.h>

#include <generated/autoconf.h>

#define UART_BUFFER_SIZE (800)

struct uart_port {
	unsigned int irq;
	unsigned int clk;
	unsigned int divisor;
	unsigned int baudrate;
	unsigned char regshift;
	unsigned char regiowidth;
	struct spinlock tx_lock;
	/* CPU id currently holding tx_lock, -1 when free */
	struct atomic_num tx_owner;
	struct spinlock rx_lock;
	unsigned int rd, wr;
	/* set by the core while the port is suspended: transmit is dropped */
	bool suspended;
	void *membase;
	unsigned long iobase;
	size_t iosize;
	struct tevent tevent;
	struct waitqueue wait_queue;
	struct device_node *dn;
	const struct uart_ops *ops;
	struct list_head node;
	unsigned char buf[UART_BUFFER_SIZE];
};

struct uart_ops {
	/* queue one char, false when the FIFO has no room for it */
	bool (*putc)(struct uart_port *p, const char c);
	/* take one char from the RX FIFO, -1 if there is none */
	int (*getc)(struct uart_port *p);
	/* power state: program or stop the hardware, the port stays registered */
	void (*enable)(struct uart_port *p);
	void (*disable)(struct uart_port *p);
	/* lifetime: enable/disable and own the irq registration */
	void (*attach)(struct uart_port *p);
	void (*detach)(struct uart_port *p);
};

#define DECLARE_UART(name, compatible, initfn)                 \
	static const struct of_compat_init __of_uart_##name        \
		__of_uartinit = {.compat = (compatible), .init = (initfn)}

/*
 * Early console backend, wired up by core's console_init()/console_puts().
 */
void uart_early_init(void);
void uart_early_puts(const char *str, size_t cnt);
void uart_early_resume(void);

int uart_register(struct uart_port *p);
void uart_unregister(struct uart_port *p);

/*
 * Drain the driver's RX FIFO into the port's ring buffer.
 * Returns the number of bytes buffered, to be called by the driver's
 * interrupt handler (or by the polling timer).
 */
ssize_t uart_rx_poll(struct uart_port *p);

#ifdef __cplusplus
}
#endif

#endif
