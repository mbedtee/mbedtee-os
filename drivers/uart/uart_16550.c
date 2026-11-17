// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * UART 16550A
 */

#include <io.h>
#include <of.h>
#include <power.h>
#include <kmap.h>
#include <uart.h>
#include <sched.h>
#include <trace.h>
#include <device.h>
#include <kmalloc.h>
#include <interrupt.h>

#include "uart_16550.h"

static void u16550a_iowrite(struct uart_port *p, int offset, const int val)
{
	int regoff = offset << p->regshift;

	switch (p->regiowidth) {
	case 1:
		iowrite8(val, p->membase + regoff);
		break;
	case 2:
		iowrite16(val, p->membase + regoff);
		break;
	default:
		iowrite32(val, p->membase + regoff);
		break;
	}
}

static int u16550a_ioread(struct uart_port *p, int offset)
{
	int regoff = offset << p->regshift, val = 0;

	switch (p->regiowidth) {
	case 1:
		val = ioread8(p->membase + regoff);
		break;
	case 2:
		val = ioread16(p->membase + regoff);
		break;
	default:
		val = ioread32(p->membase + regoff);
		break;
	}

	return val;
}

static bool u16550a_putc(struct uart_port *p, const char c)
{
	if ((u16550a_ioread(p, UART_LSR) & UART_LSR_THRE) == 0)
		return false;

	u16550a_iowrite(p, UART_TX, c);

	return true;
}

static int u16550a_getc(struct uart_port *p)
{
	if (!(u16550a_ioread(p, UART_LSR) & UART_LSR_DR))
		return -1;

	return u16550a_ioread(p, UART_RX) & 0xff;
}

static void u16550a_irq_handler(struct uart_port *p)
{
	/* reading IIR acknowledges the interrupt */
	u16550a_ioread(p, UART_IIR);

	if (uart_rx_poll(p))
		wakeup(&p->wait_queue);
}

static void u16550a_disable(struct uart_port *p)
{
	u16550a_iowrite(p, UART_IER, 0);

	uart_rx_poll(p);
	wakeup(&p->wait_queue);
}

static void u16550a_setup(struct uart_port *p)
{
	unsigned long flags = 0;
	unsigned int div = p->clk / (p->divisor * p->baudrate);

	spin_lock_irqsave(&p->tx_lock, flags);

	u16550a_iowrite(p, UART_IER, 0);

	/* set DLAB bit */
	u16550a_iowrite(p, UART_LCR, 0x80);
	/* set baudrate divisor */
	u16550a_iowrite(p, UART_DLL, div & 0xFF);
	u16550a_iowrite(p, UART_DLM, (div >> 8) & 0xFF);
	/* clear DLAB; set 8 bits, no parity */
	u16550a_iowrite(p, UART_LCR, 0x3);
	/* FIFO on, both FIFOs cleared, RX interrupt at 14 bytes */
	u16550a_iowrite(p, UART_FCR, 0xC7);
	/* raise DTR and RTS, and keep the interrupt gated on OUT2 */
	u16550a_iowrite(p, UART_MCR, 0x0B);
	/* set scratchpad */
	u16550a_iowrite(p, UART_SCR, 0x0);

	/* reading the latched status registers leaves nothing pending */
	u16550a_ioread(p, UART_LSR);
	u16550a_ioread(p, UART_RX);
	u16550a_ioread(p, UART_IIR);
	u16550a_ioread(p, UART_MSR);

	spin_unlock_irqrestore(&p->tx_lock, flags);
}

static void u16550a_enable(struct uart_port *p)
{
	u16550a_setup(p);

	/* set interrupt enable reg */
	u16550a_iowrite(p, UART_IER, 1);
}

static void u16550a_attach(struct uart_port *p)
{
	u16550a_enable(p);

	p->irq = irq_register(p->dn, (void *)u16550a_irq_handler, p);
}

static void u16550a_detach(struct uart_port *p)
{
	u16550a_disable(p);

	irq_unregister(p->irq);
}

static const struct uart_ops u16550a_port_ops = {
	.putc = u16550a_putc,
	.getc = u16550a_getc,
	.enable = u16550a_enable,
	.disable = u16550a_disable,
	.attach = u16550a_attach,
	.detach = u16550a_detach,
};

static int __init u16550a_early_init(struct device_node *dn)
{
	struct uart_port *p = dev_get_drvdata(&dn->dev);

	u16550a_setup(p);

	p->ops = &u16550a_port_ops;

	return 0;
}
DECLARE_UART(ns16550a, "ns16550a", u16550a_early_init);
