/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 */

#include <cpu.h>
#include <map.h>
#include <page.h>
#include <init.h>
#include <version.h>
#include <generated/autoconf.h>

#define MIN_ALIGNMENT 32

OUTPUT_FORMAT(TOOLCHAIN_FORMAT);
OUTPUT_ARCH("mips")

ENTRY(_start)

SECTIONS
{
	. = VA_OFFSET;

	__CODE_START = .;

	__TEXT_START = .;
	.head.text : { *(.head.text) }
	.asm.text : { *(.asm.text) }
	.text : {
		*(.text .text.*)
		KEEP (*(.exit))
	}
	. = ALIGN(PAGE_SIZE);
	__TEXT_END = .;

	__RODATA_START = .;
	.rodata : {
		*(.rodata .rodata.*)
		PERCPU_INIT_SECTIONS
		PROCESS_CLEANUP_CALLBACKS
		THREAD_CLEANUP_CALLBACKS
		POWER_SECTIONS
		. = ALIGN(MIN_ALIGNMENT);
	}

	.rel.dyn : { *(.rel .rel* .rel.*) }

	__EHFRAME_START = .;
#if defined(CONFIG_BACKTRACE)
	.eh_frame : {KEEP (*(.eh_frame))}
#else
	/DISCARD/ : {*(.eh_frame)}
#endif
	. = ALIGN(PAGE_SIZE);
	__RODATA_END = .;

	/* .init section */
	__INIT_START = .;
	.init : {
		EARLY_INIT_SECTIONS
		MODULE_INIT_SECTIONS
		IRQ_INIT_SECTIONS
		TIMER_INIT_SECTIONS
		UART_INIT_SECTIONS
		KEEP (*(.init))
	}
	. = ALIGN(PAGE_SIZE);
	__INIT_END = .;

	__DATA_START = .;
	.data : {
		__RAMFS_START = .;
		KEEP (*(.ramfs))
		__RAMFS_END = .;

		__DTB_START = .;
		KEEP (*(.builtin_dtb))
		. = ALIGN(MIN_ALIGNMENT);

		*(.data .data.*)
		*(.sdata .sdata.*)
		. = ALIGN(MIN_ALIGNMENT);
	}

	_gp = . + 0x8000;

	.got : {*(.got .got.*)}
	. = ALIGN(MIN_ALIGNMENT);
	__DATA_END = .;

	__BSS_START = .;
	.bss : {
		__EARLY_BSS_START = .;
		KEEP (*(.bss.early))
		__EARLY_BSS_END = .;
		*(.bss .bss.*)
		*(.sbss .sbss.*)
	}
	. = ALIGN(MIN_ALIGNMENT);
	__BSS_END = .;

	. = ALIGN(PAGE_SIZE);
	__CODE_END = .;

	/DISCARD/ : {
		*(.pdr)
		*(.note)
		*(.note.*)
		*(.init_*)
		*(.options)
		*(.reginfo)
		*(.comment)
		*(.gnu.attributes)
		*(.MIPS.abiflags)
		*(.MIPS.options)
	}
}
