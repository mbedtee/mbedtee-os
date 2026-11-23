// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * GICv1/v2 Driver for the AArch32@ARMV7-A with Security Extension
 */

#include <io.h>
#include <of.h>
#include <ipi.h>
#include <defs.h>
#include <kmap.h>
#include <trace.h>
#include <driver.h>
#include <thread.h>

#include <interrupt.h>
#include <generated/autoconf.h>

#define GICD_VERSION1				(1)
#define GICD_VERSION2				(2)

#define GICD_CTRL					(0x000)
#define GICD_TYPE					(0x004)
#define GICD_IGROUP					(0x080)
#define GICD_ISENABLER				(0x100)
#define GICD_ICENABLER				(0x180)
#define GICD_ISPENDR				(0x200)
#define GICD_ICPENDR                (0x280)
#define GICD_ICACTIVER              (0x380)
#define GICD_IPRIORITY				(0x400)
#define GICD_ITARGETS				(0x800)
#define GICD_ICFGR					(0xC00)
#define GICD_NSACR					(0xE00)
#define GICD_SGI					(0xF00)
#define GICD_ICPIDR2				(0xFE8)

#define GICC_CTLR					(0x00)
#define GICC_PMR					(0x04)
#define GICC_BPR					(0x08)
#define GICC_IAR					(0x0C)
#define GICC_EOIR					(0x10)
#define GICC_IIDR					(0xFC)
#define GICC_DIR					(0x1000)

#define GICC_IAR_CPUID_MASK			(CONFIG_NR_CPUS - 1)
#define GICC_IAR_CPUID_SHIFT		(10)
#define GICC_IAR_INTERRUPT_MASK		(0x3FF)
#define GICC_SOFTINT_NSATT			(U(1) << 15)
#define GICC_SOFTINT_TARGET			(U(1) << 16)

#define GICC_VERSION_SHIFT			(16)
#define GICC_VERSION_MASK			(0xF)
#define GICC_REVISION_SHIFT			(12)
#define GICC_REVISION_MASK			(0xF)

#define GIC_SECURE_SGI_START		(8)
#define GIC_SPI_START				(32)

/* one target byte per interrupt: bit N selects CPU interface N */
#define GIC_TARGET_CPUS				(8)

#define GIC_SGI_MAX					U(16)

#define GICD_VERSION_SHIFT			(4)
#define GICD_VERSION_MASK			(0xF)

#define GIC_SECURE_PRIORITY_MASK	U(0xFF)
#define GICD_SECURE_PRIORITY		U(0x00)
#define GICC_SECURE_PRIORITY		U(0x80)

#define GIC_REG_OFFSET(n)			(BYTES_PER_INT * ((n) / BITS_PER_INT))
#define GIC_BIT_OFFSET(n)			((n) % BITS_PER_INT)

#define GIC_MAX_INT					(1020)
#define GIC_SUPRIOUS_INT1			(1022)
#define GIC_SUPRIOUS_INT2			(1023)

#define GIC_IS_SPI(x) ((x) >= GIC_SPI_START)

static struct gic_desc {
	void *dist_base;
	void *cpuif_base;
	uint32_t total;
	struct spinlock lock;
	int8_t version;
	bool security_extn;
} gic_desc;

static inline void gic_write_dist(uint32_t val, uint32_t offset)
{
	iowrite32(val, gic_desc.dist_base + offset);
}

static inline void gic_write_dist8(uint8_t val, uint32_t offset)
{
	iowrite8(val, gic_desc.dist_base + offset);
}

static inline uint32_t gic_read_dist(uint32_t offset)
{
	return ioread32(gic_desc.dist_base + offset);
}

static inline void gic_write_cpuif(uint32_t val, uint32_t offset)
{
	iowrite32(val, gic_desc.cpuif_base + offset);
}

static inline uint32_t gic_read_cpuif(uint32_t offset)
{
	return ioread32(gic_desc.cpuif_base + offset);
}

static void gic_clear_enable(unsigned int gic_num)
{
	uint32_t val = 1U << GIC_BIT_OFFSET(gic_num);

	gic_write_dist(val, GICD_ICENABLER +
		GIC_REG_OFFSET(gic_num));
}

static void gic_set_enable(unsigned int gic_num)
{
	uint32_t val = 1U << GIC_BIT_OFFSET(gic_num);
	uint32_t reg_off = GICD_ISENABLER +
			GIC_REG_OFFSET(gic_num);

	gic_write_dist(val, reg_off);
}

static bool gic_is_enabled(unsigned int gic_num)
{
	uint32_t val = 0;
	uint32_t reg = GICD_ISENABLER +
			GIC_REG_OFFSET(gic_num);

	val = gic_read_dist(reg) & (1U << GIC_BIT_OFFSET(gic_num));

	return !!val;
}

static inline void gic_eoir(uint32_t iar)
{
	gic_write_cpuif(iar, GICC_EOIR);
}

static void gic_configure_group(unsigned int gic_num)
{
	uint32_t reg_off = GICD_IGROUP + GIC_REG_OFFSET(gic_num);
	uint32_t val = gic_read_dist(reg_off);

	/* configure the group to SECURE */
	val &= ~(1U << GIC_BIT_OFFSET(gic_num));
	gic_write_dist(val, reg_off);
}

static void gic_configure_prio(unsigned int gic_num)
{
	int reg_shift = 0;
	uint32_t reg_off = GICD_IPRIORITY + (gic_num & ~3);
	uint32_t val = gic_read_dist(reg_off);

	reg_shift = (gic_num % 4) * 8;
	val &= ~(GIC_SECURE_PRIORITY_MASK << reg_shift);
	val |= GICD_SECURE_PRIORITY << reg_shift;

	gic_write_dist(val, reg_off);
}

static void gic_configure_target(unsigned int gic_num,
	unsigned int target_cpu)
{
	/*
	 * The CPU targets field is one byte per interrupt and the register is
	 * byte accessible, so store just this interrupt's byte: a word wide
	 * read-modify-write would roll back a target that the other world
	 * changed for a neighbour interrupt in the same word.
	 */
	if (target_cpu >= GIC_TARGET_CPUS)
		return;

	gic_write_dist8(1U << target_cpu, GICD_ITARGETS + gic_num);
}

static void gic_dist_init(void)
{
	uint32_t i = 0;
	uint32_t total = 0;
	uint32_t version = 0;
	uint32_t typer = 0;

	/*
	 * interrupts not forwarded
	 */
	gic_write_dist(0, GICD_CTRL);

	/*
	 * maximum number of interrupts is 32(N+1)
	 */
	typer = gic_read_dist(GICD_TYPE);
	total = typer & 0x1F;
	total = 32 * (total + 1);
	gic_desc.total = min(total, (uint32_t)GIC_MAX_INT);

	/*
	 * validate the version
	 */
	version = ((gic_read_dist(GICD_ICPIDR2) >> GICD_VERSION_SHIFT)
			& GICD_VERSION_MASK);

	gic_desc.security_extn = (typer >> 10) & 1;

	IMSG("%d interrupts @ GICDv%d SecurityExtn %d\n",
		(int)total, (int)version, gic_desc.security_extn);

	if (version != gic_desc.version)
		WMSG("GIC version mismatch\n");

	/*
	 * Disable All SPIs
	 *
	 * ID0-ID15 for SGIs.
	 * ID16-ID31 for PPIs.
	 * ID32-ID1019 for SPIs.
	 */
	for (i = GIC_SPI_START; i < total; i += BITS_PER_INT)
		gic_write_dist(0xFFFFFFFF, GICD_ICENABLER + GIC_REG_OFFSET(i));

	/*
	 * GICD_ICFGR: Corresponding interrupt is level-sensitive
	 * GICD_NSACR: No Non-secure access is permitted for Group 0 SPIs
	 */
	for (i = GIC_SPI_START; i < total; i += 16) {
		gic_write_dist(0, GICD_ICFGR + ((i / 16) * BYTES_PER_INT));
		gic_write_dist(0, GICD_NSACR + ((i / 16) * BYTES_PER_INT));
	}

	/*
	 * Default Route SPIs to group1 (non-secure),
	 * will route to group0 when needed
	 */
	for (i = GIC_SPI_START; i < total; i += BITS_PER_INT)
		gic_write_dist(0xFFFFFFFF, GICD_IGROUP + GIC_REG_OFFSET(i));

	/*
	 * Both group0/group1 interrupts will be forwarded
	 */
	gic_write_dist(3, GICD_CTRL);
}

static void gic_cpuif_init(void)
{
	int i = 0;
	int version = 0, revision = 0;

	/*
	 * disable
	 */
	gic_write_cpuif(0, GICC_CTLR);

	/*
	 * validate the version
	 */
	version = (gic_read_cpuif(GICC_IIDR) >> GICC_VERSION_SHIFT) & GICC_VERSION_MASK;
	revision = (gic_read_cpuif(GICC_IIDR) >> GICC_REVISION_SHIFT) & GICC_REVISION_MASK;

	IMSG("GICCv%d.%d @ CPU%u\n", version, revision, percpu_id());

	if (version != gic_desc.version)
		WMSG("GIC version mismatch\n");

	/*
	 * handling the bank registers for each cpu interface
	 *
	 * Disable all SGI/PPI
	 */
	gic_write_dist(0xFFFFFFFF, GICD_ICENABLER);
	gic_write_dist(0xFFFFFFFF, GICD_ICPENDR);
	gic_write_dist(0xFFFFFFFF, GICD_ICACTIVER);

	/*
	 * GICD_ICFGR: Corresponding SGI/PPI interrupts are level-sensitive
	 * GICD_NSACR: No Non-secure access is permitted for Group 0 SGI
	 */
	for (i = 0; i < GIC_SPI_START; i += 16) {
		gic_write_dist(0, GICD_ICFGR + ((i / 16) * BYTES_PER_INT));
		gic_write_dist(0, GICD_NSACR + ((i / 16) * BYTES_PER_INT));
	}

	/*
	 * Only interrupts with higher priority
	 * than the value in this register are
	 * forwarded to the processor
	 *
	 * lower value for higher priority
	 */
	gic_write_cpuif(GICC_SECURE_PRIORITY, GICC_PMR);

	/*
	 * Default Route SGI/PPI to group1 (non-secure),
	 * will route to group0 when needed
	 */
	gic_write_dist(0xFFFFFFFF, GICD_IGROUP);

	gic_write_cpuif(0, GICC_BPR);

	/*
	 * Enable group0 interrupts (1 << 0)
	 * Enable group1 interrupts (1 << 1)
	 * Enable FIQ (1 << 3)
	 */
	gic_write_cpuif(0xB, GICC_CTLR);
}

static void gic_enable_int(struct irq_desc *d)
{
	unsigned long flags = 0;
	unsigned int gic_num = d->hwirq;

	spin_lock_irqsave(&gic_desc.lock, flags);

	gic_configure_group(gic_num);
	gic_configure_prio(gic_num);
	gic_set_enable(gic_num);

	spin_unlock_irqrestore(&gic_desc.lock, flags);
}

static void gic_disable_int(struct irq_desc *d)
{
	unsigned long flags = 0;

	spin_lock_irqsave(&gic_desc.lock, flags);
	gic_clear_enable(d->hwirq);
	spin_unlock_irqrestore(&gic_desc.lock, flags);
}

static int gic_set_affinity(struct irq_desc *d,
	const struct cpu_affinity *affinity, bool force)
{
	unsigned int cpu = -1;
	struct cpu_affinity tmp;
	unsigned long flags = 0;
	bool is_enabled = false;

	if (!GIC_IS_SPI(d->hwirq))
		return -EINVAL;

	if (force) {
		if (cpu_affinity_isset(affinity, percpu_id()))
			cpu = percpu_id();
		else
			cpu = cpu_affinity_next_one(affinity, 0);
	} else {
		cpu_affinity_and(&tmp, affinity, cpus_online);
		cpu = cpu_affinity_next_one(&tmp, 0);
	}

	if (!cpu_affinity_valid(cpu))
		return -EINVAL;

	spin_lock_irqsave(&gic_desc.lock, flags);

	is_enabled = gic_is_enabled(d->hwirq);
	if (is_enabled)
		gic_clear_enable(d->hwirq);

	cpu_affinity_copy(d->affinity, affinity);

	gic_configure_group(d->hwirq);
	gic_configure_target(d->hwirq, cpu);

	if (is_enabled)
		gic_set_enable(d->hwirq);

	spin_unlock_irqrestore(&gic_desc.lock, flags);

	return 0;
}

static int gic_set_type(struct irq_desc *d, unsigned int type)
{
	unsigned int val = 0, mask = 0;
	unsigned int offset = 0, bit = 0;

	if (!GIC_IS_SPI(d->hwirq))
		return -EINVAL;

	switch (type) {
	case IRQ_TYPE_LEVEL_LOW:
	case IRQ_TYPE_LEVEL_HIGH:
		val = 0;
		break;
	case IRQ_TYPE_EDGE_FALLING:
	case IRQ_TYPE_EDGE_RISING:
		val = 1;
		break;
	default:
		return -EINVAL;
	}

	bit = (d->hwirq % 16) * 2;
	offset = GICD_ICFGR + ((d->hwirq / 16) * BYTES_PER_INT);

	val <<= bit;
	mask = 3U << bit;
	gic_write_dist((gic_read_dist(offset) & ~mask) | val, offset);

	return 0;
}

/*
 * Generate a softint by using HW SGI on the
 * processor specified by @cpu_id
 *
 * ARM strongly recommends that all processors reserve:
 * ID0-ID7 for Non-secure SGIs
 * ID8-ID15 for Secure SGIs.
 */
static void gic_softint_raise(struct irq_desc *d, unsigned int cpu_id)
{
	uint32_t nsatt = 0;
	unsigned long flags = 0;
	int gic_num = d->hwirq;

	/* not support security_extn, so should not trigger NS SGIs */
	if (!gic_desc.security_extn && gic_num < GIC_SECURE_SGI_START)
		return;

	if (gic_num >= GIC_SECURE_SGI_START + SOFTINT_MAX)
		return;

	spin_lock_irqsave(&gic_desc.lock, flags);

	nsatt = gic_read_dist(GICD_IGROUP) & (1U << gic_num);

	gic_write_dist(gic_num | (GICC_SOFTINT_TARGET << cpu_id) |
					(nsatt ? GICC_SOFTINT_NSATT : 0), GICD_SGI);

	spin_unlock_irqrestore(&gic_desc.lock, flags);
}

/*
 * Raise the T2R notification SPI on every CPU.
 *
 * Never rewrite GICD_ITARGETSR per pend: changing the targets of an interrupt
 * that is still active is ignored by the distributor (IHI0048B 4.3.12) and
 * strands the entry the doorbell announced.  Broadcast once, pend after.
 */
void gic_pend_spi(unsigned int spi)
{
	unsigned int gic_num = spi + GIC_SPI_START;
	unsigned long flags = 0;

	if (gic_num >= gic_desc.total)
		return;

	spin_lock_irqsave(&gic_desc.lock, flags);

	gic_write_dist8(0xFF, GICD_ITARGETS + gic_num);
	gic_write_dist(1U << GIC_BIT_OFFSET(gic_num),
		       GICD_ISPENDR + GIC_REG_OFFSET(gic_num));

	spin_unlock_irqrestore(&gic_desc.lock, flags);
}

static void gic_suspend(struct irq_controller *ic)
{
	gic_write_cpuif(0, GICC_CTLR);
}

static void gic_resume(struct irq_controller *ic)
{
	gic_dist_init();
	gic_cpuif_init();
}

static bool gic_is_percpu(struct irq_desc *d)
{
	return !GIC_IS_SPI(d->hwirq);
}

static const struct irq_controller_ops gic_interrupt_ops = {
	.name = "arm,gic",

	.irq_enable = gic_enable_int,
	.irq_disable = gic_disable_int,

	.irq_is_percpu = gic_is_percpu,

	.irq_set_affinity = gic_set_affinity,

	.irq_set_type = gic_set_type,

	.irq_send = gic_softint_raise,

	.irq_controller_suspend = gic_suspend,
	.irq_controller_resume = gic_resume,
};

static void gic_handler(struct irq_controller *ic,
	struct thread_ctx *regs)
{
	uint32_t iar = 0, gic_num = 0, handled = 0;

	/*
	 * to get the source CPU_ID which triggered a SGI, use:
	 * (iar >> GICC_IAR_CPUID_SHIFT) & GICC_IAR_CPUID_MASK
	 */
	do {
		iar = gic_read_cpuif(GICC_IAR);
		gic_num = iar & GICC_IAR_INTERRUPT_MASK;

		if (gic_num >= GIC_MAX_INT)
			break;

		gic_eoir(iar);
		irq_generic_invoke(ic, gic_num);
		handled++;
	} while (1);

	/* patch for the weird AArch64 + GICv2 or GICv1 SoC */
	if (IS_ENABLED(CONFIG_AARCH64)) {
		/* maybe NS Interrupt */
		if (IS_ENABLED(CONFIG_REE) && (!handled || (gic_num == 1022)))
			smc_call(0, 0, 0, 0);
		else {
			/* the group enables and FIQEn are ours, the rest is not */
			gic_write_cpuif(gic_read_cpuif(GICC_CTLR) | 0xB, GICC_CTLR);
		}
	}
}

bool gic_has_security_extn(void)
{
	return gic_desc.security_extn;
}

static void __init gic_parse_dts(struct device_node *dn)
{
	size_t size = 0;
	unsigned long gicd = 0, gicc = 0;
	struct gic_desc *d = &gic_desc;

	d->version = dn->id.compat[strlen(dn->id.compat) - 1] - '0';

	of_parse_io_resource(dn, 0, &gicd, &size);
	d->dist_base = iomap(gicd, size);
	IMSG("gic-dist@v%d 0x%lx, size: 0x%lx\n",
		d->version, gicd, (long)size);

	of_parse_io_resource(dn, 1, &gicc, &size);
	d->cpuif_base = iomap(gicc, size);
	IMSG("gic-cpuif@v%d 0x%lx, size: 0x%lx\n",
		d->version, gicc, (long)size);

	/* For the weird AArch64 + GICv2v1 SoC */
	if (IS_ENABLED(CONFIG_AARCH64))
		smc_call(3, gicd + GICD_SGI, gicc + GICC_CTLR, 0);
}

static void gic_percpu_init(void)
{
	gic_cpuif_init();
}
PERCPU_INIT_ROOT(gic_percpu_init);

/*
 * Initialize the ARM GIC
 */
static void __init gic_init(struct device_node *dn)
{
	struct gic_desc *d = &gic_desc;
	struct irq_controller *ic = NULL;
	unsigned int softint_source[SOFTINT_MAX] = {
		GIC_SECURE_SGI_START + SOFTINT_RPC_CALLEE,
		GIC_SECURE_SGI_START + SOFTINT_IPI
	};

	gic_parse_dts(dn);

	gic_dist_init();

	/*
	 * create interrupt controller, this is the root, no parent.
	 * combo means: PERCPU(Local SGI/PPI) + Shared(External SPI)
	 */
	ic = irq_create_combo_controller(dn, d->total, &gic_interrupt_ops, d);

	irq_set_root_handler(gic_handler);

	/* GIC provides 3 SGI sources for softint framework */
	softint_init(ic, softint_source, SOFTINT_MAX);
}
IRQ_CONTROLLER(gicv1, "arm,gic-v1", gic_init);
IRQ_CONTROLLER(gicv2, "arm,gic-v2", gic_init);
