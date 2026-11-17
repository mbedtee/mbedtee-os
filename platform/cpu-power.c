// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * Secondary CPUs PowerUp/PowerDown
 */

#include <io.h>
#include <of.h>
#include <cpu.h>
#include <mem.h>
#include <mmu.h>
#include <ipi.h>
#include <kmap.h>
#include <trace.h>
#include <delay.h>
#include <timer.h>
#include <thread.h>
#include <tevent.h>
#include <driver.h>
#include <kthread.h>
#include <cacheops.h>
#include <affinity.h>
#include <interrupt.h>

#include <cpu-power.h>

#define INVALID_PM_CPU(x) (!VALID_CPUID(x) || (x) == 0)

struct cpu_affinity cpus_online[1] = {0};
struct cpu_affinity cpus_error[1] = {0};
struct cpu_affinity cpus_possible[1] = {0};

#if CONFIG_NR_CPUS > 1

static SPIN_LOCK(onlock);
static struct cpu_pm_ops pm_ops = {NULL};
unsigned long secondary_entry;

/*
 * Set when the TEE brought the secondaries up; a REE-owned platform keeps it
 * 0 and does the same through MBEDTEE_RPC_CPU_ON / KILL_SECONDARY.
 */
static int cpu_owned;

/*
 * 750 ms in half-millisecond steps, so a stuck cpu is reported before the
 * deadline the REE itself waits (1 s on RISC-V, 5 s on arm64). A shorter
 * step buys nothing: a tevent is never armed for less than half a
 * millisecond.
 */
static void poll_cpu(unsigned int cpu)
{
	unsigned int intime = 1500;
	bool error = false;

	do {
		if (cpu_online(cpu))
			break;

		if (cpu_error(cpu)) {
			error = true;
			break;
		}

		usleep(500);
	} while (--intime != 0);

	if (error)
		EMSG("CPU%d: PowerOn Error\n", cpu);
	else if (intime != 0)
		IMSG("CPU%d: Powered on\n", cpu);
	else
		EMSG("CPU%d: PowerOn Timeout\n", cpu);
}

static long __cpu_up(void *data)
{
	int cpu = (intptr_t)data;
	int error = false;

	flush_cache_louis();

	if (pm_ops.cpu_up)
		error = pm_ops.cpu_up(cpu);

	if (error != 0)
		EMSG("CPU%d: PowerOn Error\n", cpu);
	else
		poll_cpu(cpu);

	return error;
}

int cpu_up(unsigned int cpu, unsigned long pa)
{
	int tid = -1;
	unsigned long flags = 0;
	struct sched_param p = {SCHED_PRIO_MAX};

	if (INVALID_PM_CPU(cpu) || pa == 0)
		return -EINVAL;

	if (in_interrupt())
		IMSG("Powering on CPU%d@0x%lx\n", cpu, pa);
	else
		IMSG("Powering on CPU%d\n", cpu);

	spin_lock_irqsave(&onlock, flags);

	if (cpu_online(cpu)) {
		IMSG("CPU%d: Already Online??\n", cpu);
		spin_unlock_irqrestore(&onlock, flags);
		return -EEXIST;
	}

	cpu_clear_error(cpu);

	secondary_entry = pa;

	spin_unlock_irqrestore(&onlock, flags);

	/*
	 * One hart is handed over at a time: the platform mailbox holds a single
	 * id, and a second cpu_up() before the peer took the first would make
	 * one of them time out. Both callers are serial - cpu_secondaries_up()
	 * loops here, and the REE serializes its CPU_ON.
	 */
	if (in_interrupt()) {
		tid = kthread_create_on(__cpu_up,
				(void *)(intptr_t)cpu, 0, "cpu_up");
		if (tid < 0) {
			IMSG("failed to create thd for %d ret %d\n", cpu, tid);
			return tid;
		}
		sched_setscheduler(tid, SCHED_FIFO, &p);
		sched_ready(tid);
		/* run the __cpu_up() ASAP */
		sched_ipi_trigger(0);
	} else {
		__cpu_up((void *)(intptr_t)cpu);
	}

	return 0;
}

/* power every secondary up, on the cold boot and again after a resume */
static void cpu_secondaries_up(void)
{
	int cpu = 0;
	unsigned long flags = 0;

	/* cpu_up() reads the percpu data, it must run with IRQs off */
	local_irq_save(flags);

	for_each_possible_cpu(cpu) {
		if (INVALID_PM_CPU(cpu))
			continue;

		/*
		 * A warm boot leaves the peers cold while DRAM still says they
		 * run: clear the bookkeeping, or cpu_up() refuses them and
		 * poll_cpu() does not wait for the handshake.
		 */
		cpu_affinity_clear(cpus_online, cpu);
		cpu_clear_error(cpu);

		cpu_up(cpu, -1);
	}

	local_irq_restore(flags);
}

void cpu_up_all(void)
{
	cpu_owned = 1;

	cpu_secondaries_up();
}

void cpu_down(unsigned int cpu)
{
	unsigned int intime = 12000;
	unsigned long flags = 0;

	if (INVALID_PM_CPU(cpu))
		return;

	IMSG("Removing Power of CPU%d\n", cpu);

	/* the peer clears its own online bit while it runs its teardown */
	while (cpu_online(cpu) && --intime != 0)
		udelay(50);

	/* only the power op itself has to run under the lock */
	spin_lock_irqsave(&onlock, flags);

	if (pm_ops.cpu_down)
		pm_ops.cpu_down(cpu);

	spin_unlock_irqrestore(&onlock, flags);

	IMSG("CPU%d Powered down\n", cpu);
}

/*
 * A cpu that comes back after a die or a suspend starts a new life on the
 * per-cpu data left in DRAM, so it must not think it is still inside the
 * interrupt the previous life went down in. sched_save_curr() is the last
 * reader of the frame, so only call this once the teardown has run.
 */
static void cpu_drop_int_flags(void)
{
	thiscpu->in_interrupt = false;
	thiscpu->int_ctx = NULL;
}

/*
 * Take this cpu out of the system, on the processor to be powered off.
 *
 * A hot-plug dies for good, so its shared irqs are handed to a live cpu
 * first. A system suspend keeps them where they are: the whole SoC is going
 * down and the controllers are re-initialised on the way back.
 */
static void cpu_halt(bool migrate_irqs)
{
	local_irq_disable();

	timer_down();
	ipi_down();
	sched_down();
	worker_down();

	if (migrate_irqs)
		irq_migrating();

	/*
	 * the per-cpu workers quit on a peer, the other threads follow them;
	 * their timeouts are still queued here, so they have to follow too
	 */
	sched_migrating();
	tevent_migrating();/* shall be the last one */

	/* sched_down() has saved the interrupted frame, nobody reads it now */
	cpu_drop_int_flags();

	flush_cache_louis();

	cpu_clear_online();

	isb();
	/*
	 * make sure the updates is visible
	 * to whole system before it goes to die
	 */
	smp_mb();

	/* never return */
	if (pm_ops.cpu_die)
		pm_ops.cpu_die();

	while (1)
		smp_mb();
}

void cpu_die(void)
{
	/* a hot-plug does not come back unless a cpu_up() brings it back */
	cpu_halt(true);
}

/*
 * runs on a secondary that the suspend thread parks: it dies like above,
 * but the irqs stay, because the whole SoC is going down
 */
static void ipi_cpu_die(void *data, size_t size)
{
	cpu_halt(false);
}

/*
 * Take the secondaries the TEE owns down before the SoC goes down.
 * cpu_down() only waits for the peer to clear its own online bit, so
 * somebody has to make it run the suspend teardown first.
 */
int cpu_power_suspend(void)
{
	int cpu = 0;
	int ret = 0;

	if (!cpu_owned)
		return 0;

	for_each_possible_cpu(cpu) {
		if (INVALID_PM_CPU(cpu))
			continue;

		ret = ipi_call(ipi_cpu_die, cpu, NULL, 0);
		if (ret != 0) {
			/* it would go down with its threads and devices live */
			EMSG("CPU%d: no park ipi, %d\n", cpu, ret);
			continue;
		}

		cpu_down(cpu);
	}

	return 0;
}

/*
 * The reset went through the secondaries as well: bring them back the same
 * way the cold boot did.
 */
int cpu_power_resume(void)
{
	if (!cpu_owned)
		return 0;

	cpu_secondaries_up();

	return 0;
}

void cpu_pm_register(const struct cpu_pm_ops *ops)
{
	memcpy(&pm_ops, ops, sizeof(*ops));
}

#endif
