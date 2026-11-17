// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2022 Xing Loong <xing.xl.loong@gmail.com>
 * Arch Specific
 */

#include <of.h>
#include <cpu.h>
#include <trace.h>
#include <cpu-power.h>
#include <percpu.h>
#include <interrupt.h>

#include <arch-specific.h>

void arch_specific_init(void)
{
	if (percpu_id() == 0) {
		/* up the other CPUs, and record that the TEE owns them */
		cpu_up_all();
	}

	riscv_pmp_init();
}
