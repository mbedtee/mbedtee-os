// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * simple shell @ user-space
 */

#define _GNU_SOURCE
#include <sched.h>
#include <stdarg.h>
#include <utrace.h>
#include <pthread.h>
#include <poll.h>
#include <malloc.h>
#include <ioctl.h>
#include <sys/mount.h>
#include <shell.h>

/* Implementation of shell abstraction layer for user space */

/* the libc heap never shrinks by itself (see shell.h) */
void shell_heap_trim(void)
{
	(void)malloc_trim(0);
}

void *shell_malloc(size_t size)
{
	return malloc(size);
}

void *shell_calloc(size_t nmemb, size_t size)
{
	return calloc(nmemb, size);
}

void shell_free(void *ptr)
{
	free(ptr);
}

int shell_thread_create(shell_tid_t *out,
	shell_thread_entry_t entry, void *arg)
{
	pthread_t tid;
	int ret = 0;

	ret = pthread_create(&tid, NULL, (void *)entry, arg);
	if (ret != 0)
		return -ret;

	*out = (shell_tid_t)tid;
	return 0;
}

int shell_thread_join(shell_tid_t t)
{
	int ret = 0;
	pthread_t tid;

	if (t == 0)
		return -EINVAL;

	tid = (pthread_t)t;

	ret = pthread_join(tid, NULL);
	return ret ? -ret : 0;
}

int shell_thread_detach(shell_tid_t t)
{
	int ret = 0;
	pthread_t tid;

	if (t == 0)
		return -EINVAL;

	tid = (pthread_t)t;

	ret = pthread_detach(tid);
	return ret ? -ret : 0;
}

int shell_open(const char *path, int flags, ...)
{
	mode_t mode = 0;
	int ret = 0;

	if (flags & O_CREAT) {
		va_list ap;

		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}

	ret = open(path, flags, mode);

	return ret < 0 ? -errno : ret;
}

int shell_close(int fd)
{
	int ret = close(fd);

	/* both shell backends report a close failure as -errno */
	return ret < 0 ? -errno : 0;
}

ssize_t shell_read(int fd, void *buf, size_t count)
{
	ssize_t ret = read(fd, buf, count);

	/* both shell backends report a read failure as -errno */
	return ret < 0 ? -errno : ret;
}

ssize_t shell_write(int fd, const void *buf, size_t count)
{
	ssize_t ret = write(fd, buf, count);

	/* both shell backends report a write failure as -errno */
	return ret < 0 ? -errno : ret;
}

off_t shell_lseek(int fd, off_t offset, int whence)
{
	return lseek(fd, offset, whence);
}

int shell_fstat(int fd, struct stat *statbuf)
{
	return fstat(fd, statbuf);
}

int shell_ioctl(int fd, int request, unsigned long arg)
{
	int ret = ioctl(fd, request, arg);

	/* both shell backends report an ioctl failure as -errno */
	return ret < 0 ? -errno : ret;
}

int shell_mkdir(const char *path, mode_t mode)
{
	int ret = mkdir(path, mode);

	return ret < 0 ? -errno : ret;
}

int shell_unlink(const char *path)
{
	int ret = unlink(path);

	return ret < 0 ? -errno : ret;
}

int shell_rmdir(const char *path)
{
	int ret = rmdir(path);

	return ret < 0 ? -errno : ret;
}

int shell_mount(const char *fstype, const char *dev, const char *path)
{
	int ret = mount(fstype, dev, path);

	return ret < 0 ? -errno : ret;
}

int shell_umount(const char *path)
{
	int ret = umount(path);

	return ret < 0 ? -errno : ret;
}

int shell_sync(void)
{
	sync();
	return errno ? -errno : 0;
}

int shell_rename(const char *oldpath, const char *newpath)
{
	int ret = rename(oldpath, newpath);

	return ret < 0 ? -errno : ret;
}

int shell_creat(const char *path, mode_t mode)
{
	int ret = creat(path, mode);

	return ret < 0 ? -errno : ret;
}

int shell_pipe(int pipefd[2])
{
	return pipe(pipefd);
}

int shell_dup(int oldfd)
{
	return dup(oldfd);
}

int shell_fcntl(int fd, int cmd, unsigned long arg)
{
	int ret = fcntl(fd, cmd, arg);
	return ret < 0 ? -errno : ret;
}

pid_t shell_get_pid(void)
{
	return getpid();
}

pid_t shell_get_tid(void)
{
	return gettid();
}

pid_t shell_get_tid_max(void)
{
	return gettid_max();
}

int shell_kill(pid_t pid, int sig)
{
	return kill(pid, sig);
}

int shell_tkill(pid_t tid, int sig)
{
	/* pthread_kill() returns a positive errno; keep the -errno convention */
	int ret = pthread_kill(tid, sig);

	return ret > 0 ? -ret : ret;
}

int shell_spawn(pid_t *pid, const posix_spawn_file_actions_t *file_actions,
	char *const argv[])
{
	int ret = 0;

	ret = posix_spawnp(pid, argv[0], file_actions, NULL, argv, NULL);
	return ret == 0 ? 0 : -ret;
}

int shell_waitpid(pid_t pid, int *status, int options)
{
	pid_t r;

	r = waitpid(pid, status, options);
	if (r < 0)
		return -errno;
	return 0;
}

pid_t shell_waitpid_raw(pid_t pid, int *status, int options)
{
	pid_t r;

	r = waitpid(pid, status, options);
	if (r < 0)
		return -errno;
	return r;
}

void shell_time2date(time_t time, struct tm *tm)
{
	localtime_r(&time, tm);
}

int shell_get_monotonic(struct timespec *ts)
{
	return clock_gettime(CLOCK_MONOTONIC, ts);
}

int shell_get_realtime(struct timespec *ts)
{
	return clock_gettime(CLOCK_REALTIME, ts);
}

int main(void)
{
	struct sched_param p;

	p.sched_priority = 62; /* mbedtee max - 1 */
	sched_setscheduler(0, SCHED_FIFO, &p);

	shell_entry();

	return -ENOTTY;
}
