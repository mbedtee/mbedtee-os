// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * UART Module Core
 */

#include <io.h>
#include <of.h>
#include <power.h>
#include <kmap.h>
#include <list.h>
#include <tty.h>
#include <uart.h>
#include <sched.h>
#include <trace.h>
#include <thread.h>
#include <driver.h>
#include <device.h>
#include <kmalloc.h>
#include <interrupt.h>
#include <delay.h>
#include <uaccess.h>
#include <sys/poll.h>
#include <sys/mmap.h>

#define UART_MAX_PORT 10

#define UART_TX_RETRY 5000

static LIST_HEAD(uart_ports);
static struct of_device_id of_uart_port_ids[UART_MAX_PORT] = {{0}};
/* the port the early console writes to, and the one that stays up */
static struct uart_port *console_port;

#define for_each_uart_port(p) list_for_each_entry(p, &uart_ports, node)

/* queue one character, drop it if the FIFO never drains */
static void uart_putc(struct uart_port *p, char c)
{
	unsigned int retry = UART_TX_RETRY;

	while (!p->suspended && !p->ops->putc(p, c)) {
		if (--retry == 0)
			return;

		udelay(1);
	}
}

/*
 * Send cnt bytes, '\n' is expanded to "\r\n" for the console.
 * The caller holds p->tx_lock.
 */
static void uart_send_locked(struct uart_port *p, const char *buf, size_t cnt)
{
	size_t i = 0;

	for (i = 0; i < cnt; i++) {
		if (buf[i] == '\n')
			uart_putc(p, '\r');
		uart_putc(p, buf[i]);
	}
}

static bool uart_tx_lock(struct uart_port *p, unsigned long *flags)
{
	int cpu = 0;

	local_irq_save(*flags);
	cpu = percpu_id();
	if (atomic_read(&p->tx_owner) == cpu)
		return false;

	spin_lock(&p->tx_lock);
	atomic_set(&p->tx_owner, cpu);
	return true;
}

static void uart_tx_unlock(struct uart_port *p, unsigned long flags,
	bool owned)
{
	if (owned) {
		atomic_set(&p->tx_owner, -1);
		spin_unlock(&p->tx_lock);
	}
	local_irq_restore(flags);
}

static void uart_send(struct uart_port *p, const char *buf, size_t cnt)
{
	unsigned long flags = 0;
	bool owned = false;

	if (cnt == 0)
		return;

	owned = uart_tx_lock(p, &flags);
	uart_send_locked(p, buf, cnt);
	uart_tx_unlock(p, flags, owned);
}

/*
 * Take up to cnt bytes received by the driver (ring buffer).
 */
static ssize_t uart_recv(struct uart_port *p, char *buf, size_t cnt)
{
	size_t pos = 0;
	unsigned long flags = 0;

	if (cnt == 0)
		return 0;

	spin_lock_irqsave(&p->rx_lock, flags);

	while ((p->rd != p->wr) && (pos < cnt)) {
		buf[pos++] = p->buf[p->rd++];
		if (p->rd == sizeof(p->buf))
			p->rd = 0;
	}

	spin_unlock_irqrestore(&p->rx_lock, flags);

	return pos;
}

static ssize_t uart_read_chunk(void *ctx, void *buf, size_t len)
{
	struct uart_port *p = ctx;

	return uart_recv(p, buf, len);
}

static ssize_t uart_write_chunk(void *ctx, void *buf, size_t len)
{
	struct uart_port *p = ctx;

	uart_send_locked(p, buf, len);
	return len;
}

ssize_t uart_rx_poll(struct uart_port *p)
{
	ssize_t cnt = 0;
	int c = 0;
	unsigned int next = 0;
	unsigned long flags = 0;

	spin_lock_irqsave(&p->rx_lock, flags);

	/*
	 * Always drain the source, otherwise a level triggered RX
	 * interrupt would be raised again forever.
	 */
	while ((c = p->ops->getc(p)) >= 0) {
		next = p->wr + 1;
		if (next == sizeof(p->buf))
			next = 0;

		/* ring buffer is full, drop the byte */
		if (next == p->rd)
			continue;

		p->buf[p->wr] = c;
		p->wr = next;
		cnt++;
	}

	spin_unlock_irqrestore(&p->rx_lock, flags);

	return cnt;
}

void uart_early_puts(const char *str, size_t cnt)
{
	struct uart_port *p = list_first_entry_or_null(
			&uart_ports, struct uart_port, node);

	if (p)
		uart_send(p, str, cnt);
}

int uart_register(struct uart_port *p)
{
	struct uart_port *ep = NULL;
	int i = 0;

	/*
	 * Ports register one at a time during early boot, before anything else
	 * can reach the list, so the walk below needs no lock.
	 */
	for_each_uart_port(ep) {
		if (ep->iobase == p->iobase)
			return -EEXIST;
	}

	/*
	 * Fill the driver match table and only then publish the port, so a
	 * port that cannot be matched later is never visible to the console
	 * or to of_uart_port().
	 */
	for (i = 0; i < UART_MAX_PORT; i++) {
		if (!of_uart_port_ids[i].name)
			break;

		if (of_name_equal(p->dn, of_uart_port_ids[i].name) &&
			of_compatible_equal(p->dn, of_uart_port_ids[i].compat))
			return -EEXIST;
	}

	if (i == UART_MAX_PORT)
		return -ENOSPC;

	memcpy(&of_uart_port_ids[i], &p->dn->id, sizeof(p->dn->id));
	list_add_tail(&p->node, &uart_ports);

	return 0;
}

void uart_unregister(struct uart_port *p)
{
	list_del(&p->node);
}

static struct uart_port *of_uart_port(
	const struct device *dev)
{
	struct uart_port *p = NULL;

	for_each_uart_port(p) {
		if (&p->dn->dev == dev)
			return p;
	}

	return NULL;
}

static int uart_open(struct file *f, mode_t mode, void *arg)
{
	struct uart_port *p = dev_get_drvdata(f->dev);

	if (!p)
		return -ENODEV;

	f->priv = p;

	return 0;
}

static int uart_close(struct file *f)
{
	if (!f->priv)
		return -ENODEV;

	return 0;
}

/*
 * What isatty() asks: a serial port is a terminal and there is no line
 * setting to report.
 */
static int uart_ioctl(struct file *f, int cmd, unsigned long arg)
{
	if (!f->priv)
		return -ENODEV;

	if (cmd != TTY_CMD_ISATTY)
		return -ENOTTY;

	return 0;
}

static ssize_t uart_read(struct file *f,
	void *buf, size_t count)
{
	ssize_t n = 0;
	long wret = 0;
	struct uart_port *p = f->priv;

	if (!p)
		return -ENODEV;

	if (!buf)
		return -EINVAL;

	if (count == 0)
		return 0;

	for (;;) {
		wret = wait_event_interruptible(&p->wait_queue,
				(p->rd != p->wr) || (f->flags & O_NONBLOCK));

		if (wret == -EINTR)
			return wret;

		if ((f->flags & O_NONBLOCK) && p->rd == p->wr)
			return -EAGAIN;

		n = xfer_to_caller(buf, count, uart_read_chunk, p);
		if (n != 0)
			return n;

		if (f->flags & O_NONBLOCK)
			return -EAGAIN;
	}
}

static ssize_t uart_write(struct file *f,
	const void *buf, size_t count)
{
	struct uart_port *p = f->priv;
	unsigned long flags = 0;
	bool owned = false;
	ssize_t ret = 0;

	if (!p)
		return -ENODEV;

	if (!buf)
		return -EINVAL;

	if (count == 0)
		return 0;

	owned = uart_tx_lock(p, &flags);
	ret = xfer_from_caller(buf, count, uart_write_chunk, p);
	uart_tx_unlock(p, flags, owned);

	return ret;
}

static int uart_poll(struct file *f, struct poll_table *wait)
{
	int events = POLLOUT | POLLWRNORM;
	struct uart_port *p = f->priv;

	if (!p)
		return -ENODEV;

	poll_wait(f, &p->wait_queue, wait);

	if (p->rd != p->wr)
		return events | POLLIN | POLLRDNORM;

	return events;
}

static void uart_start_poll_timer(struct uart_port *p)
{
	struct timespec ts = {0, 30000000};

	if (IS_ENABLED(CONFIG_UART_POLL))
		tevent_start(&p->tevent, &ts);
}

/*
 * Stop the fallback poller before the port is powered down, otherwise it
 * keeps touching the registers every 30ms while the port is suspended.
 */
static void uart_stop_poll_timer(struct uart_port *p)
{
	if (IS_ENABLED(CONFIG_UART_POLL))
		tevent_stop(&p->tevent);
}

static int uart_suspend(struct device *dev)
{
	struct uart_port *p = dev_get_drvdata(dev);
	unsigned long flags = 0;

	if (!p || !p->ops)
		return -ENODEV;

	/* the console stays up: it is the only way to report the resume */
	if (p == console_port)
		return 0;

	/* close the gate first, so no writer is inside the driver */
	spin_lock_irqsave(&p->tx_lock, flags);
	p->suspended = true;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	uart_stop_poll_timer(p);
	p->ops->disable(p);

	return 0;
}

static int uart_resume(struct device *dev)
{
	struct uart_port *p = dev_get_drvdata(dev);
	unsigned long flags = 0;

	if (!p || !p->ops)
		return -ENODEV;

	/* the console was brought back before the walk got here */
	if (p == console_port)
		return 0;

	p->ops->enable(p);

	/* let writers back in */
	spin_lock_irqsave(&p->tx_lock, flags);
	p->suspended = false;
	spin_unlock_irqrestore(&p->tx_lock, flags);

	uart_start_poll_timer(p);

	return 0;
}

static const struct file_operations uart_fops = {
	.open = uart_open,
	.close = uart_close,
	.read = uart_read,
	.write = uart_write,
	.ioctl = uart_ioctl,
	.poll = uart_poll
};

static const struct power_operations uart_str = {
	.suspend = uart_suspend,
	.resume = uart_resume,
};

static void uart_remove(struct device *dev)
{
	struct uart_port *p = dev_get_drvdata(dev);

	if (!p || !p->ops)
		return;

	uart_stop_poll_timer(p);
	p->ops->detach(p);
}

/*
 * Uses the polling function to read
 * the uart chars instead of interrupt
 */
static void uart_poll_timer_event(struct tevent *t)
{
	struct uart_port *p = t->data;

	if (uart_rx_poll(p))
		wakeup(&p->wait_queue);

	uart_start_poll_timer(p);
}

/*
 * setup a periodic timer as a compensation mechanism to
 * the uart interrupt (in case of interrupt not work)
 */
static void uart_setup_poll_timer(struct uart_port *p)
{
	if (IS_ENABLED(CONFIG_UART_POLL)) {
		tevent_init(&p->tevent, uart_poll_timer_event, p);
		uart_start_poll_timer(p);
	}
}

/* the port the console writes to; the device walk leaves it alone */
void uart_early_resume(void)
{
	struct uart_port *p = console_port;

	if (p == NULL || p->ops == NULL)
		return;

	p->ops->enable(p);
}

static int __init uart_probe(struct device *dev)
{
	struct uart_port *p = of_uart_port(dev);

	if (!p)
		return -ENODEV;

	p->ops->attach(p);

	dev->fops = &uart_fops;
	dev->sops = &uart_str;

	uart_setup_poll_timer(p);
	dev_set_drvdata(dev, p);
	return 0;
}

static int __init uart_parse_dts(struct uart_port *p,
	struct device_node *dn)
{
	int ret = -1;
	unsigned int tmp = 0;

	p->dn = dn;

	ret = of_parse_io_resource(dn, 0, &p->iobase, &p->iosize);
	if (ret != 0)
		return ret;

	ret = of_property_read_u32(dn, "reg-io-width", &tmp);
	p->regiowidth = (ret != 0) ? 1 : tmp;

	ret = of_property_read_u32(dn, "reg-shift", &tmp);
	p->regshift = (ret != 0) ? 0 : tmp;

	ret = of_property_read_u32(dn, "clock-frequency", &p->clk);
	if (ret != 0)
		return ret;

	ret = of_property_read_u32(dn, "current-speed", &p->baudrate);
	if (ret != 0)
		return ret;

	ret = of_property_read_u32(dn, "clock-divisor", &p->divisor);
	if (ret != 0)
		return ret;

	p->membase = iomap(p->iobase, p->iosize);
	if (!p->membase)
		return -ENOMEM;

	return 0;
}

void __init uart_early_init(void)
{
	int ret = -1;
	struct uart_port *p = NULL;
	struct device_node *uartdn = NULL;
	struct device_node *child = NULL;
	struct of_compat_init *start = NULL;
	struct of_compat_init *end = NULL;
	struct of_compat_init *oci = NULL;

	BUILD_ERROR_ON(sizeof(struct uart_port) > 1024);

	start = __uart_init_start();
	end = __uart_init_end();

	uartdn = of_find_compatible_node(NULL, "module,uart");
	if (!uartdn)
		return;

	for (oci = start; oci < end; oci++) {
		for_each_compatible_child_of_node(uartdn, child, oci->compat) {
			p = kzalloc(sizeof(struct uart_port));
			if (!p)
				continue;

			atomic_set(&p->tx_owner, -1);

			ret = uart_parse_dts(p, child);
			if (ret != 0) {
				kfree(p);
				continue;
			}

			spin_lock_init(&p->tx_lock);
			spin_lock_init(&p->rx_lock);
			waitqueue_init(&p->wait_queue);
			dev_set_drvdata(&child->dev, p);

			ret = oci->init(child);
			if (ret != 0) {
				EMSG("failed to initialize %s - %d\n", oci->compat, ret);
				dev_set_drvdata(&child->dev, NULL);
				kfree(p);
				continue;
			}

			if (uart_register(p) != 0) {
				dev_set_drvdata(&child->dev, NULL);
				kfree(p);
			} else {
				if (!console_port)
					console_port = p;
				IMSG("%s\n", child->id.name);
			}
		}
	}
}

static const struct device_driver of_uart_drv = {
	.name = "uart",
	.probe = uart_probe,
	.remove = uart_remove,
	.of_match_table = of_uart_port_ids,
};

module_root(of_uart_drv);
