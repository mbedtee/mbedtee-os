/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * basic kernel process struct
 */

#ifndef _KPROCESS_H
#define _KPROCESS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <mmu.h>

struct thread;
struct process;

/*
 * kernel process init
 *
 * one SoC have only one kernel process
 * and multiple user-processes
 */
int kproc_init(void);

/*
 * The kernel process, its page table and its dummy thread, one of each.
 * They are reachable from everywhere, so the getters are inline.
 */
extern struct process __kproc;
extern struct pt_struct __kpt;
extern struct thread __kthread;

static inline struct process *kproc(void) { return &__kproc; }
static inline struct pt_struct *kpt(void) { return &__kpt; }
static inline struct thread *kthread(void) { return &__kthread; }

#ifdef __cplusplus
}
#endif
#endif
