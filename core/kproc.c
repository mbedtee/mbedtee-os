// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * for the-one Kernel Process
 */

#include <errno.h>
#include <string.h>
#include <mmu.h>
#include <list.h>
#include <init.h>
#include <atomic.h>
#include <trace.h>
#include <timer.h>
#include <thread.h>
#include <process.h>

#include <kproc.h>

static struct process_config __kc;
static struct mem_account __kacct;
struct process __kproc;
struct pt_struct __kpt;
struct thread __kthread;

/*
 * kernel process init
 *
 * one SoC have only one kernel process
 * and multiple user-processes
 */
int __init kproc_init(void)
{
	struct process *proc = kproc();
	struct thread *t = kthread();
	struct pt_struct *pt = kpt();

	t->proc = proc;
	strlcpy(t->name, "kernel", THREAD_NAME_LEN);

	INIT_LIST_HEAD(&t->mutexs);
	INIT_LIST_HEAD(&t->wqnodes);
	INIT_LIST_HEAD(&t->polls);
	INIT_LIST_HEAD(&proc->threads);
	waitqueue_init(&proc->wq);
	spin_lock_init(&proc->slock);
	mutex_init(&proc->mlock);

	proc->pt = pt;
	proc->c = &__kc;
	proc->refc = INT_MAX >> 1;
	atomic_set(&proc->alive, INT_MAX >> 1);
	proc->c->privilege = true;
	strlcpy(proc->c->name, "kernel", PROCESS_NAME_LEN);

	atomic_set(&__kacct.refc, INT_MAX >> 1);
	__kacct.limit = MEM_ACCT_UNLIMITED;
	proc->acct = &__kacct;

	if (IS_ENABLED(CONFIG_MMU))
		mmu_init_kpt(pt);

	return 0;
}

static void __init kproc_stdfd_init(void)
{
	const char *dev = IS_ENABLED(CONFIG_UART) ? "/dev/uart0" : "/dev/null";
	int fd = sys_open(dev, O_RDWR);

	assert(fd >= 0);

	sys_dup2(fd, STDIN_FILENO);
	sys_dup2(fd, STDOUT_FILENO);
	sys_dup2(fd, STDERR_FILENO);

	if (fd > STDERR_FILENO)
		sys_close(fd);
}
MODULE_INIT_ARCH(kproc_stdfd_init);
