// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * Cadence UART driver - QEMU xlnx-zynqmp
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

#include "uart_cdns.h"

static bool cdns_putc(struct uart_port *p, const char c)
{
	if (ioread32(p->membase + CDNS_SR) & CDNS_SR_TXFULL)
		return false;

	iowrite32(c, p->membase + CDNS_FIFO);

	return true;
}

static int cdns_getc(struct uart_port *p)
{
	if (ioread32(p->membase + CDNS_SR) & CDNS_SR_RXEMPTY)
		return -1;

	return ioread32(p->membase + CDNS_FIFO) & 0xff;
}

static void cdns_irq_handler(struct uart_port *p)
{
	uint32_t stat = 0;

	stat = ioread32(p->membase + CDNS_ISR);
	iowrite32(stat, p->membase + CDNS_ISR);

	if ((stat & (CDNS_IER_TOUT | CDNS_IER_FRAMING |
			CDNS_IER_OVERRUN | CDNS_IER_RXTRIG)) == 0)
		return;

	if (uart_rx_poll(p))
		wakeup(&p->wait_queue);
}

static void cdns_disable(struct uart_port *p)
{
	/*
	 * Disable interrupt, all
	 */
	iowrite32(0, p->membase + CDNS_IER);
	iowrite32(0, p->membase + CDNS_CR);

	uart_rx_poll(p);
	wakeup(&p->wait_queue);
}

static void cdns_setup(struct uart_port *p)
{
	uint32_t bdiv = 0;
	unsigned long flags = 0;

	spin_lock_irqsave(&p->tx_lock, flags);

	/*
	 * Disable all
	 */
	iowrite32(CDNS_CR_RXRST | CDNS_CR_TXRST,
		p->membase + CDNS_CR);

	/* Disable all interrupt */
	iowrite32(0, p->membase + CDNS_IER);

	/*
	 * 8-bit data, 1-bit stop, none-parity
	 */
	iowrite32(CDNS_MR_CHARLEN_8_BIT | CDNS_MR_STOPMODE_1_BIT |
		CDNS_MR_CHMODE_NORM | CDNS_MR_PARITY_NONE |
		CDNS_MR_CLKSEL, p->membase + CDNS_MR);

	/*
	 * Baud rate divisor
	 *	BAUDDIV + 1 = (UARTCLK / {BAUDGEN * Baud rate})
	 */
	bdiv = p->clk / (p->baudrate * p->divisor) - 1;
	iowrite32(p->divisor, p->membase + CDNS_BAUDGEN);
	iowrite32(bdiv, p->membase + CDNS_BAUDDIV);

	iowrite32(56, p->membase + CDNS_RXWM);
	iowrite32(10, p->membase + CDNS_RXTOUT);

	/* clear all pending interrupt */
	iowrite32(ioread32(p->membase + CDNS_ISR),
			p->membase + CDNS_ISR);

	/*
	 * Enable UART with TX, without interrupt
	 */
	iowrite32(CDNS_CR_TXE, p->membase + CDNS_CR);

	spin_unlock_irqrestore(&p->tx_lock, flags);

}

static void cdns_enable(struct uart_port *p)
{
	cdns_setup(p);

	/*
	 * Enable RX and RX interrupt
	 */
	iowrite32(ioread32(p->membase + CDNS_CR) |
			CDNS_CR_RXE, p->membase + CDNS_CR);
	iowrite32(CDNS_IER_TOUT | CDNS_IER_FRAMING |
			CDNS_IER_OVERRUN | CDNS_IER_RXTRIG,
			p->membase + CDNS_IER);
}

static void cdns_attach(struct uart_port *p)
{
	cdns_enable(p);

	p->irq = irq_register(p->dn, (void *)cdns_irq_handler, p);
}

static void cdns_detach(struct uart_port *p)
{
	cdns_disable(p);

	irq_unregister(p->irq);
}

static const struct uart_ops cdns_port_ops = {
	.putc = cdns_putc,
	.getc = cdns_getc,
	.enable = cdns_enable,
	.disable = cdns_disable,
	.attach = cdns_attach,
	.detach = cdns_detach,
};

static int __init cdns_early_init(struct device_node *dn)
{
	struct uart_port *p = dev_get_drvdata(&dn->dev);

	cdns_setup(p);

	p->ops = &cdns_port_ops;

	return 0;
}
DECLARE_UART(cdns, "cadence,uart", cdns_early_init);
