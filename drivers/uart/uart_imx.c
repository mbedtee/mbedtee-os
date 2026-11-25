// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2025 Xing Loong <xing.xl.loong@gmail.com>
 * IMX UART driver
 */

#include <io.h>
#include <of.h>
#include <power.h>
#include <kmap.h>
#include <uart.h>
#include <kmath.h>
#include <sched.h>
#include <trace.h>
#include <device.h>
#include <kmalloc.h>
#include <interrupt.h>

#include "uart_imx.h"

/* UBIR/UBMR are 16 bits and hold their term minus one, so a term is 2^16 */
#define IMX_TERM_MAX		(1 << 16)

static bool imx_putc(struct uart_port *p, const char c)
{
	if (ioread32(p->membase + IMX_UTS) & IMX_UTS_TXFULL)
		return false;

	iowrite32(c, p->membase + IMX_TX);

	return true;
}

static int imx_getc(struct uart_port *p)
{
	uint32_t rx = 0;

	while ((rx = ioread32(p->membase + IMX_RX)) & IMX_RX_CHARRDY) {
		/* drop the byte with a parity/framing error */
		if (rx & IMX_RX_ERR)
			continue;

		return rx & 0xff;
	}

	return -1;
}

static void imx_irq_handler(struct uart_port *p)
{
	if (uart_rx_poll(p))
		wakeup(&p->wait_queue);
}

static void imx_disable(struct uart_port *p)
{
	/*
	 * Disable all
	 */
	iowrite32(0, p->membase + IMX_UCR1);
	iowrite32(0, p->membase + IMX_UCR2);
	iowrite32(0, p->membase + IMX_UCR3);
	iowrite32(0, p->membase + IMX_UCR4);
	iowrite32(0, p->membase + IMX_UFCR);

	uart_rx_poll(p);
	wakeup(&p->wait_queue);
}

/*
 * baud = uartclk * (UBIR + 1) / (16 * RFDIV * (UBMR + 1)), with two terms of
 * at most 2^16. Use the reduced fraction when it fits; otherwise walk the
 * mediants between 0/1 and 1/0 and keep the closer side.
 */
static void imx_baud_ratio(unsigned long uartclk, unsigned long baud,
	unsigned long rfdiv, unsigned long *ubir, unsigned long *ubmr)
{
	unsigned long num = 16 * rfdiv * baud;
	unsigned long den = uartclk;
	unsigned long lo_n = 0, lo_d = 1;
	unsigned long hi_n = 1, hi_d = 0;
	unsigned long g = gcd(num, den);

	if (g > 1) {
		num /= g;
		den /= g;
	}

	if (num <= IMX_TERM_MAX && den <= IMX_TERM_MAX) {
		lo_n = num;
		lo_d = den;
	} else {
		while (lo_n + hi_n <= IMX_TERM_MAX &&
		       lo_d + hi_d <= IMX_TERM_MAX) {
			unsigned long n = lo_n + hi_n;
			unsigned long d = lo_d + hi_d;
			uint64_t mid = (uint64_t)n * den;
			uint64_t want = (uint64_t)num * d;

			if (mid > want) {
				hi_n = n;
				hi_d = d;
				continue;
			}

			lo_n = n;
			lo_d = d;
			if (mid == want)
				break;
		}

		/* 0/1 is only the sentinel; 1/0 means nothing landed above */
		if (!lo_n) {
			lo_n = hi_n;
			lo_d = hi_d;
		} else if (hi_d) {
			uint64_t err_lo = ((uint64_t)num * lo_d -
				(uint64_t)den * lo_n) * hi_d;
			uint64_t err_hi = ((uint64_t)den * hi_n -
				(uint64_t)num * hi_d) * lo_d;

			if (err_hi < err_lo) {
				lo_n = hi_n;
				lo_d = hi_d;
			}
		}
	}

	*ubir = lo_n - 1;
	*ubmr = lo_d - 1;
}

static void imx_setup(struct uart_port *p)
{
	int div = 0;
	unsigned long flags = 0;
	unsigned long baud = p->baudrate;
	unsigned long ubir = 0, ubmr = 0;

	spin_lock_irqsave(&p->tx_lock, flags);

	/*
	 * Disable all
	 */
	iowrite32(0, p->membase + IMX_UCR1);
	iowrite32(0, p->membase + IMX_UCR2);
	iowrite32(0, p->membase + IMX_UCR3);
	iowrite32(0, p->membase + IMX_UCR4);
	iowrite32(0, p->membase + IMX_UFCR);

	/*
	 * SW reset, no rts, TX enabled
	 * 8-bit data, 1-bit stop, none-parity
	 */
	iowrite32(IMX_UCR2_SRST | IMX_UCR2_IRTS | IMX_UCR2_TXEN |
		IMX_UCR2_WS | IMX_UCR2_STPB, p->membase + IMX_UCR2);

	/*
	 * RFDIV is only the reference divider; the rate comes from UBIR/UBMR.
	 * Cap at one oversampling clock per bit, which also keeps baud *
	 * divisor inside an unsigned long on a 32-bit build.
	 */
	if (baud > p->clk / p->divisor)
		baud = p->clk / p->divisor;

	div = p->clk / (baud * p->divisor);
	div = max(min(div, 7), 1);
	iowrite32(IMX_UFCR_RFDIV(div), p->membase + IMX_UFCR);

	imx_baud_ratio(p->clk, baud, div, &ubir, &ubmr);

	/*
	 * Both registers, in this order, and only when the value changes:
	 * writing them restarts the baud generator.
	 */
	if (ioread32(p->membase + IMX_UBIR) != ubir ||
	    ioread32(p->membase + IMX_UBMR) != ubmr) {
		iowrite32(ubir, p->membase + IMX_UBIR);
		iowrite32(ubmr, p->membase + IMX_UBMR);
	}

	/* rx / tx trigger level */
	iowrite32(ioread32(p->membase + IMX_UFCR) |
		(8 << IMX_UFCR_TXTL_SHF) | 8, p->membase + IMX_UFCR);

	/*
	 * Enable UART without interrupt
	 */
	iowrite32(IMX_UCR1_UARTEN, p->membase + IMX_UCR1);

	spin_unlock_irqrestore(&p->tx_lock, flags);
}

static void imx_enable(struct uart_port *p)
{
	imx_setup(p);

	/*
	 * Enable RX and RX interrupt
	 */
	iowrite32(ioread32(p->membase + IMX_UCR2) |
			IMX_UCR2_RXEN, p->membase + IMX_UCR2);
	iowrite32(IMX_UCR4_OREN | IMX_UCR4_DREN, p->membase + IMX_UCR4);
}

static void imx_attach(struct uart_port *p)
{
	imx_enable(p);

	p->irq = irq_register(p->dn, (void *)imx_irq_handler, p);
}

static void imx_detach(struct uart_port *p)
{
	imx_disable(p);

	irq_unregister(p->irq);
}

static const struct uart_ops imx_port_ops = {
	.putc = imx_putc,
	.getc = imx_getc,
	.enable = imx_enable,
	.disable = imx_disable,
	.attach = imx_attach,
	.detach = imx_detach,
};

static int __init imx_early_init(struct device_node *dn)
{
	struct uart_port *p = dev_get_drvdata(&dn->dev);

	imx_setup(p);

	p->ops = &imx_port_ops;

	return 0;
}
DECLARE_UART(imx, "imx,uart", imx_early_init);
