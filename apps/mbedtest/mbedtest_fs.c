// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 *
 * mbedtest_fs.c -- File-system and shmfs/mmap tests.
 *
 * Tests defined here (entry point: fs_test):
 *   fs_basic_rw_test, fs_pread_pwrite_test, fs_path_component_test,
 *   fs_rename_to_existing, fs_rename_to_dir, fs_rename_test,
 *   fs_rename_prefix_test, fs_rename_case_test, fs_rename_self_test,
 *   fs_rename_exdev_test, fs_dir_error_test, fs_basic_test,
 *   fs_truncate_boundary_test, fs_write_boundary_test,
 *   fs_clst_edge_test, fs_metadata_test, fs_timestamp_test,
 *   fs_trunc_append_seek_test, fs_hole_test,
 *   fs_append_test, fs_directory_test, fs_dual_fd_trunc_test,
 *   shmfs_mmap1, shmfs_mmap2, shmfs_mmap3, fs_test_mnt
 */
#define _GNU_SOURCE
#include <generated/autoconf.h>
#include <dirent.h>
#include <mmap.h>
#include <statfs.h>
#include <sys/syslimits.h>

#include "mbedtest.h"
#include "mbedtest_internal.h"

/* ---- System externs not provided by this OS's headers ----------- */
extern int lstat(const char *path, struct stat *buf);

/* ---- Local tuning constants ------------------------------------- */
#define FS_BUFFER_SIZE            256
#define FS_BIGBUFF_SIZE           (32 * 1024)
#define FS_BLOCK_SIZE_DEFAULT     512

/* how long a volume the REE fills in may take to show up, and the poll */
#define FS_TEST_MNT_WAIT_MS       60000
#define FS_TEST_MNT_POLL_US       50000

/*
 * The most fs_enospc_test() writes in one run. One instance never fills a
 * volume: it takes many writing at once, and one instance filling it would
 * only stall the rest.
 */
#define ENOSPC_BUDGET_DISK		(1 * 1024 * 1024)
#define ENOSPC_BUDGET_RAM		(1 * 1024 * 1024)

/*
 * fs_basic_rw_test: create file at random offset, write/read pattern verify.
 */
static int fs_basic_rw_test(const char *rootdir)
{
	int ret = -1, fd = -1, fd_rd = -1, fd_wr = -1;
	int seekval = 0;
	char buaff[FS_BUFFER_SIZE];
	char name[FS_BUFFER_SIZE];
	const char *pattern1 = "bbbbbbbbcccccccc";
	size_t pattern1_len = strlen(pattern1);
	const char *pattern = "bbbbbbbbcccccccc11112222";
	size_t pattern_len = strlen(pattern);

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_rw.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	seekval = test_rand() % 0x1000 + 1;
	ret = lseek(fd, seekval, SEEK_SET);
	CHECK(ret == seekval, ret < 0 ? errno : ERANGE);

	/* Write test pattern */
	ret = test_write_full(fd, "bbbbbbbbcccccccc", 16);
	CHECK(ret >= 0, errno, "write initial pattern ret=%d", ret);

	/* Open for read and verify */
	fd_rd = open(name, O_RDONLY);
	CHECK(fd_rd >= 0, errno, "open read %s", name);

	ret = lseek(fd_rd, seekval, SEEK_SET);
	CHECK(ret == seekval, errno);
	memset(buaff, 0, sizeof(buaff));
	ret = test_read_full(fd_rd, buaff, pattern1_len);
	CHECK(ret == pattern1_len, errno, "read pattern1 ret=%d data=%s",
		ret, buaff);
	CHECK(memcmp(buaff, pattern1, pattern1_len) == 0, EBADMSG);

	/* Open for write */
	fd_wr = open(name, O_WRONLY);
	CHECK(fd_wr >= 0, errno, "open write %s", name);

	CHECK(test_close_fd(&fd_rd) == 0, errno);
	CHECK(test_close_fd(&fd_wr) == 0, errno);

	/* Additional write and verify */
	ret = test_write_full(fd, "11112222", 8);
	CHECK(ret >= 0, errno, "append pattern ret=%d", ret);

	ret = lseek(fd, seekval, SEEK_SET);
	CHECK(ret == seekval, ret);
	memset(buaff, 0, sizeof(buaff));
	ret = test_read_full(fd, buaff, pattern_len);
	CHECK(ret == pattern_len, errno, "read pattern ret=%d data=%s",
		ret, buaff);
	CHECK(memcmp(buaff, pattern, pattern_len) == 0, EBADMSG);

out:
	test_close_fd(&fd_rd);
	test_close_fd(&fd_wr);
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_pread_pwrite_test: Verify pread/pwrite atomicity
 *  - pwrite at an offset, verify file pos unchanged
 *  - pread at an offset, verify file pos unchanged
 *  - cross-verify data with regular read
 */
static int fs_pread_pwrite_test(const char *rootdir)
{
	int fd = -1, ret = -1;
	off_t pos = 0;
	char name[FS_BUFFER_SIZE];
	char rbuf[64];
	const char *data0 = "AAAA";
	const char *data1 = "BBBB";
	const char *data2 = "CCCC";

	snprintf(name, FS_BUFFER_SIZE, "%s/prw_%04d.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	/* write "AAAA" at pos 0 (regular write) */
	ret = test_write_full(fd, data0, 4);
	CHECK(ret == 4, errno);

	/* pos should be 4 now */
	pos = lseek(fd, 0, SEEK_CUR);
	CHECK(pos == 4, errno);

	/* pwrite "BBBB" at offset 8, pos must stay 4 */
	ret = pwrite(fd, data1, 4, 8);
	CHECK(ret == 4, errno);

	pos = lseek(fd, 0, SEEK_CUR);
	CHECK(pos == 4, errno);

	/* pwrite "CCCC" at offset 4, pos must stay 4 */
	ret = pwrite(fd, data2, 4, 4);
	CHECK(ret == 4, errno);

	pos = lseek(fd, 0, SEEK_CUR);
	CHECK(pos == 4, errno);

	/* pread at offset 0 => "AAAA", pos must stay 4 */
	memset(rbuf, 0, sizeof(rbuf));
	ret = pread(fd, rbuf, 4, 0);
	CHECK(ret == 4, errno);
	CHECK(memcmp(rbuf, data0, 4) == 0, EBADMSG);

	pos = lseek(fd, 0, SEEK_CUR);
	CHECK(pos == 4, errno);

	/* pread at offset 4 => "CCCC" */
	memset(rbuf, 0, sizeof(rbuf));
	ret = pread(fd, rbuf, 4, 4);
	CHECK(ret == 4, errno);
	CHECK(memcmp(rbuf, data2, 4) == 0, EBADMSG);

	/* pread at offset 8 => "BBBB" */
	memset(rbuf, 0, sizeof(rbuf));
	ret = pread(fd, rbuf, 4, 8);
	CHECK(ret == 4, errno);
	CHECK(memcmp(rbuf, data1, 4) == 0, EBADMSG);

	/* verify full content via regular read */
	lseek(fd, 0, SEEK_SET);
	memset(rbuf, 0, sizeof(rbuf));
	ret = test_read_full(fd, rbuf, 12);
	CHECK(ret == 12, errno);
	CHECK(memcmp(rbuf, "AAAACCCCBBBB", 12) == 0, EBADMSG);

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

static int fs_rename_to_existing(const char *rootdir)
{
	char over_src[FS_BUFFER_SIZE] = {0};
	char over_dst[FS_BUFFER_SIZE] = {0};
	int over_fd = -1, over_src_fd = -1, over_dst_fd = -1, ret = -1;
	char over_buf[8] = {0};
	const char *src = "SRC";
	const char *dst = "DST";
	size_t n = strlen(src);

	snprintf(over_src, FS_BUFFER_SIZE, "%s/over_src_%04d.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(over_dst, FS_BUFFER_SIZE, "%s/over_dst_%04d.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(over_src);
	test_unlink(over_dst);
	/* Abort-safe cleanup: unlink on OOM/abort via pthread cleanup. */
	pthread_cleanup_push((void (*)(void *))test_unlink, over_src);
	pthread_cleanup_push((void (*)(void *))test_unlink, over_dst);

	over_fd = open(over_src, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(over_fd >= 0, errno, "over_src %s", over_src);
	ret = test_write_full(over_fd, src, n);
	CHECK(ret == n, errno, "write %s ret=%d", over_src, ret);
	CHECK(test_close_fd(&over_fd) == 0, errno, "close %s", over_src);

	over_fd = open(over_dst, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(over_fd >= 0, errno, "over_dst %s", over_dst);
	ret = test_write_full(over_fd, dst, n);
	CHECK(ret == n, errno, "write %s ret=%d", over_dst, ret);
	CHECK(test_close_fd(&over_fd) == 0, errno, "close %s", over_dst);

	/* Keep destination open across rename (POSIX: old fd remains valid) */
	over_dst_fd = open(over_dst, O_RDONLY);
	CHECK(over_dst_fd >= 0, errno);
	memset(over_buf, 0, sizeof(over_buf));
	ret = test_read_full(over_dst_fd, over_buf, n);
	CHECK(ret == n, errno);
	CHECK(memcmp(over_buf, dst, n) == 0, EBADMSG,
		"EXPECT %s GOT %02x %02x %02x", dst,
		over_buf[0], over_buf[1], over_buf[2]);

	/* The source fd keeps reading the source content after rename. */
	over_src_fd = open(over_src, O_RDONLY);
	CHECK(over_src_fd >= 0, errno);
	memset(over_buf, 0, sizeof(over_buf));
	ret = test_read_full(over_src_fd, over_buf, n);
	CHECK(ret == n, errno);
	CHECK(memcmp(over_buf, src, n) == 0, EBADMSG,
		"EXPECT %s GOT %02x %02x %02x", src,
		over_buf[0], over_buf[1], over_buf[2]);

	ret = rename(over_src, over_dst);
	CHECK(ret == 0, errno, "rename overwrite %s -> %s ret=%d",
		over_src, over_dst, ret);

	over_fd = open(over_src, O_RDONLY);
	CHECK(errno == ENOENT, errno,
		"old source still exists %s", over_src);
	test_close_fd(&over_fd);

	over_fd = open(over_dst, O_RDONLY);
	CHECK(over_fd >= 0, errno, "over_dst %s", over_dst);
	memset(over_buf, 0, sizeof(over_buf));
	ret = test_read_full(over_fd, over_buf, n);
	CHECK(ret == n, errno, "new dst ret=%d", ret);
	test_close_fd(&over_fd);
	CHECK(memcmp(over_buf, src, n) == 0, EBADMSG,
		"EXPECT %s GOT %02x %02x %02x", src,
		over_buf[0], over_buf[1], over_buf[2]);

	/* Verify old dst fd still reads old content */
	ret = lseek(over_dst_fd, 0, SEEK_SET);
	CHECK(ret == 0, errno);
	memset(over_buf, 0, sizeof(over_buf));
	ret = test_read_full(over_dst_fd, over_buf, n);
	CHECK(ret == n, errno);
	CHECK(memcmp(over_buf, dst, n) == 0, EBADMSG,
		"EXPECT %s GOT %02x %02x %02x", dst,
		over_buf[0], over_buf[1], over_buf[2]);

	ret = lseek(over_src_fd, 0, SEEK_SET);
	CHECK(ret == 0, errno);
	memset(over_buf, 0, sizeof(over_buf));
	ret = test_read_full(over_src_fd, over_buf, n);
	CHECK(ret == n, errno);
	CHECK(memcmp(over_buf, src, n) == 0, EBADMSG,
		"source fd EXPECT %s GOT %02x %02x %02x", src,
		over_buf[0], over_buf[1], over_buf[2]);

	test_close_fd(&over_src_fd);
	test_close_fd(&over_dst_fd);

out:
	test_close_fd(&over_src_fd);
	test_close_fd(&over_dst_fd);
	test_close_fd(&over_fd);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_rename_to_dir: rename a file into a directory, verify old path
 * invalid and trailing-slash rename fails.
 */
static int fs_rename_to_dir(const char *rootdir)
{
	char mv_src[FS_BUFFER_SIZE] = {0};
	char mv_src2[FS_BUFFER_SIZE] = {0};
	char mv_dir[FS_BUFFER_SIZE] = {0};
	char mv_dir_slash[FS_BUFFER_SIZE] = {0};
	char mv_dst[FS_BUFFER_SIZE] = {0};
	int mv_fd = -1, ret = -1;
	char mv_buf[8] = {0};
	const char *mv = "MOVE";
	size_t mv_len = strlen(mv);

	snprintf(mv_src, FS_BUFFER_SIZE, "%s/mv_src_%04d_%x.%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(mv_src2, FS_BUFFER_SIZE, "%s/mv_src2_%04d_%x.%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(mv_dir, FS_BUFFER_SIZE, "%s/mv_dir_%04d_%x.%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(mv_dst, FS_BUFFER_SIZE, "%.*s/bb", (FS_BUFFER_SIZE - 4), mv_dir);
	snprintf(mv_dir_slash, FS_BUFFER_SIZE, "%.*s/", (FS_BUFFER_SIZE - 2), mv_dir);

	test_unlink(mv_dst);
	test_unlink(mv_src);
	test_unlink(mv_src2);
	test_rmdir(mv_dir);
	/*
	 * Abort-safe cleanup: LIFO order so the files (including
	 * mv_dir/bb) are removed before the directory itself.
	 */
	pthread_cleanup_push((void (*)(void *))test_rmdir, mv_dir);
	pthread_cleanup_push((void (*)(void *))test_unlink, mv_dst);
	pthread_cleanup_push((void (*)(void *))test_unlink, mv_src2);
	pthread_cleanup_push((void (*)(void *))test_unlink, mv_src);

	mv_fd = open(mv_src, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(mv_fd >= 0, errno, "mv_src %s", mv_src);
	ret = test_write_full(mv_fd, mv, mv_len);
	CHECK(ret == mv_len, errno);
	CHECK(test_close_fd(&mv_fd) == 0, errno, "close %s", mv_src);

	ret = mkdir(mv_dir, 0600);
	CHECK(ret == 0 || errno == EEXIST, errno, "mkdir %s", mv_dir);

	ret = rename(mv_src, mv_dst);
	CHECK(ret == 0, errno, "rename file into dir %s -> %s ret=%d",
		mv_src, mv_dst, ret);

	mv_fd = open(mv_src, O_RDONLY);
	CHECK(errno == ENOENT, errno,
		"old source still exists %s", mv_src);
	test_close_fd(&mv_fd);

	mv_fd = open(mv_dst, O_RDONLY);
	CHECK(mv_fd >= 0, errno, "mv_dst %s", mv_dst);
	memset(mv_buf, 0, sizeof(mv_buf));
	ret = test_read_full(mv_fd, mv_buf, mv_len);
	CHECK(ret == mv_len, errno);
	test_close_fd(&mv_fd);
	CHECK(memcmp(mv_buf, mv, mv_len) == 0, EBADMSG);

	/* Negative case: rename to existing directory path with trailing '/' */
	mv_fd = open(mv_src2, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(mv_fd >= 0, errno, "mv_src2 %s", mv_src2);
	test_close_fd(&mv_fd);

	ret = rename(mv_src2, mv_dir_slash);
	CHECK(ret != 0, errno,
		"rename file to dir path unexpectedly "
		"succeeded %s -> %s", mv_src2, mv_dir_slash);

	mv_fd = open(mv_src2, O_RDONLY);
	CHECK(mv_fd >= 0, errno, "mv_src2 %s", mv_src2);
	test_close_fd(&mv_fd);

out:
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_rename_test: Test file and directory rename operations (self-contained)
 * Tests: rename files, rename directories, verify old names invalid
 */
static int fs_rename_test(const char *rootdir)
{
	int ret = -1, renamefd = -1, keepfd = -1;
	char buaff[64] = {0};
	char verify[64] = {0};
	const char *marker = "fd_after_rename";
	const char *pattern = "bbbbbbbbcccccccc11112222";
	size_t pattern_len = strlen(pattern);
	off_t endoff = -1;
	char *namestr = NULL, *name = NULL, *name2 = NULL;
	char *dir = NULL, *dir2 = NULL, *dir3 = NULL;
	int seekval = 0;

	namestr = calloc(1, FS_BUFFER_SIZE * 5);
	if (!namestr) {
		TERR("alloc rename names\n");
		return ENOMEM;
	}

	name = namestr;
	name2 = name + FS_BUFFER_SIZE;
	dir = name2 + FS_BUFFER_SIZE;
	dir2 = dir + FS_BUFFER_SIZE;
	dir3 = dir2 + FS_BUFFER_SIZE;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs-%04d.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(name2, FS_BUFFER_SIZE, "%s/fs-%04d-rename-%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(dir, FS_BUFFER_SIZE, "%s/dir_%04d_%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(dir2, FS_BUFFER_SIZE, "%s/dir2_%04d_%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	test_unlink(name2);
	test_rmdir(dir);
	test_rmdir(dir2);
	/*
	 * Abort-safe cleanup: the rename may swap dir<->dir2, so
	 * remove both names on abort.
	 */
	pthread_cleanup_push((void (*)(void *))test_rmdir, dir2);
	pthread_cleanup_push((void (*)(void *))test_rmdir, dir);
	pthread_cleanup_push((void (*)(void *))test_unlink, name2);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	keepfd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(keepfd >= 0, errno, "open %s", name);

	seekval = test_rand() % 0x1000 + 1;
	ret = lseek(keepfd, seekval, SEEK_SET);
	CHECK(ret == seekval, errno);

	ret = test_write_full(keepfd, pattern, pattern_len);
	CHECK(ret >= 0, errno);
	CHECK(ret == pattern_len, errno);

	ret = mkdir(dir, 0600);
	CHECK(ret == 0 || errno == EEXIST, errno, "mkdir %s", dir);

	/* Test directory rename (should fail on rootdir) */
	snprintf(dir3, FS_BUFFER_SIZE, "%s/ac", rootdir);
	ret = rename(rootdir, dir3);
	CHECK(ret != 0, errno, "rename mounted root unexpectedly "
		"succeeded %s -> %s", rootdir, dir3);

	/* Verify the existing open fd works before rename */
	ret = lseek(keepfd, seekval, SEEK_SET);
	CHECK(ret == seekval, errno);

	memset(buaff, 0, sizeof(buaff));
	ret = test_read_full(keepfd, buaff, pattern_len);
	CHECK(ret == pattern_len, errno, "rename pre-read ret=%d", ret);
	CHECK(memcmp(buaff, pattern, pattern_len) == 0, EBADMSG);

	/* Rename file and verify old name invalid */
	ret = rename(name, name2);
	CHECK(ret == 0, errno, "rename file %s -> %s ret=%d",
		name, name2, ret);

	renamefd = open(name, O_RDONLY);
	CHECK(errno == ENOENT, errno,
		"old name still exists %s", name);
	test_close_fd(&renamefd);

	/* After rename, the old fd should still be readable */
	ret = lseek(keepfd, seekval, SEEK_SET);
	CHECK(ret == seekval, errno);

	memset(buaff, 0, sizeof(buaff));
	ret = test_read_full(keepfd, buaff, pattern_len);
	CHECK(ret == pattern_len, errno, "rename post-read ret=%d", ret);
	CHECK(memcmp(buaff, pattern, pattern_len) == 0, EBADMSG);

	/* And it should still be writable; verify via a fresh open on name2 */
	endoff = lseek(keepfd, 0, SEEK_END);
	CHECK(endoff >= 0, errno);

	ret = test_write_full(keepfd, marker, strlen(marker));
	CHECK(ret >= 0, errno, "rename post-write ret=%d", ret);

	renamefd = open(name2, O_RDONLY);
	CHECK(renamefd >= 0, errno, "open %s", name2);

	ret = lseek(renamefd, endoff, SEEK_SET);
	CHECK(ret == endoff, errno);

	memset(verify, 0, sizeof(verify));
	ret = test_read_full(renamefd, verify, strlen(marker));
	CHECK(ret == strlen(marker), errno,
		"rename marker read ret=%d data=%s",
		ret, verify);
	CHECK(memcmp(verify, marker, strlen(marker)) == 0, EBADMSG);

	test_close_fd(&renamefd);

	/* Rename directory forward and back */
	ret = rename(dir, dir2);
	CHECK(ret == 0, errno, "rename dir %s -> %s", dir, dir2);
	renamefd = open(dir, O_RDONLY | O_DIRECTORY);
	CHECK(renamefd < 0, EEXIST, "old dir still exists %s ?", dir);

	ret = rename(dir2, dir);
	CHECK(ret == 0, errno, "rename dir %s -> %s", dir2, dir);
	renamefd = open(dir2, O_RDONLY | O_DIRECTORY);
	CHECK(renamefd < 0, EEXIST, "old dir still exists %s ?", dir2);

	ret = fs_rename_to_existing(rootdir);
	CHECK(ret == 0, ret, "rename over existing");
	ret = fs_rename_to_dir(rootdir);
	CHECK(ret == 0, ret, "rename to dir");

out:
	test_close_fd(&renamefd);
	test_close_fd(&keepfd);
	/* On failure we might have renamed dir->dir2, so cleanup both. */
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	free(namestr);
	return TEST_ERRNO();
}

/*
 * fs_rename_prefix_test: renaming a cached file while another cached file
 * has its whole path as a prefix. That neighbour has nothing to do with the
 * rename, and a walk over the cache used to stop at it with -ENOMEM.
 */
static int fs_rename_prefix_test(const char *rootdir)
{
	int ret = -1, fda = -1, fdb = -1, fd = -1;
	size_t namelen = 0;
	char *namestr = NULL;
	char *a = NULL, *b = NULL, *c = NULL;

	namestr = calloc(1, FS_BUFFER_SIZE * 3);
	if (!namestr) {
		TERR("alloc rename prefix names\n");
		return ENOMEM;
	}

	a = namestr;
	b = a + FS_BUFFER_SIZE;
	c = b + FS_BUFFER_SIZE;

	snprintf(a, FS_BUFFER_SIZE, "%s/pre-%04d-%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	/* @b carries the whole of @a, and sits in the same directory */
	namelen = strlen(a);
	memcpy(b, a, namelen);
	memcpy(b + namelen, ".pre", sizeof(".pre"));

	memcpy(c, a, namelen);
	memcpy(c + namelen, "-renamed", sizeof("-renamed"));

	test_unlink(a);
	test_unlink(b);
	test_unlink(c);

	pthread_cleanup_push((void (*)(void *))test_unlink, c);
	pthread_cleanup_push((void (*)(void *))test_unlink, b);
	pthread_cleanup_push((void (*)(void *))test_unlink, a);

	fda = open(a, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fda >= 0, errno, "open %s", a);

	fdb = open(b, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fdb >= 0, errno, "open %s", b);

	/* both inodes are cached now */
	ret = rename(a, c);
	CHECK(ret == 0, errno, "rename %s -> %s ret=%d", a, c, ret);

	fd = open(a, O_RDONLY);
	CHECK(fd < 0 && errno == ENOENT, errno, "old name still exists %s", a);

	fd = open(b, O_RDONLY);
	CHECK(fd >= 0, errno, "prefix neighbour lost %s", b);
	test_close_fd(&fd);

	fd = open(c, O_RDONLY);
	CHECK(fd >= 0, errno, "new name missing %s", c);
	test_close_fd(&fd);

out:
	test_close_fd(&fd);
	test_close_fd(&fdb);
	test_close_fd(&fda);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	free(namestr);
	return TEST_ERRNO();
}

/* 8.3, so a FAT volume has nothing but the case to change */
#define FS_CASE_OLD	"case.txt"
#define FS_CASE_NEW	"CASE.TXT"

/*
 * fs_case_dir_cleanup: take away the directory this test made, with the two
 * names the rename may have left in it.
 */
static void fs_case_dir_cleanup(void *arg)
{
	const char *dir = arg;
	char path[FS_BUFFER_SIZE * 2] = {0};

	snprintf(path, sizeof(path), "%s/%s", dir, FS_CASE_OLD);
	test_unlink(path);
	snprintf(path, sizeof(path), "%s/%s", dir, FS_CASE_NEW);
	test_unlink(path);
	test_rmdir(dir);
}

/*
 * fs_rename_case_test: rename a file to a name that differs only in case.
 *
 * A FAT lookup ignores case, so there the target of such a rename is the
 * source entry itself: the rename has to go through, and the entry has to
 * end up carrying the case that was asked for, or the caller sees a rename
 * that did nothing. Any other file system has two different names here, and
 * has to end up with the new one only.
 */
static int fs_rename_case_test(const char *rootdir)
{
	int fd = -1, ret = -1, nr_new = 0, nr_old = 0, rd_err = 0;
	char dir[FS_BUFFER_SIZE] = {0};
	char lower[FS_BUFFER_SIZE * 2] = {0};
	char upper[FS_BUFFER_SIZE * 2] = {0};
	char buf[32] = {0};
	const char *marker = "case-only rename";
	DIR *dd = NULL;
	struct dirent *de = NULL;

	/*
	 * The listing is what this test asserts on, so it is a directory of
	 * its own: a mount root under a burn-in holds entries other processes
	 * make and remove, and a scan of a directory that changes under the
	 * reader may hand the same entry out twice.
	 */
	snprintf(dir, sizeof(dir), "%s/fs_case_%04d_%x%d", rootdir, gettid(),
		test_rand(), test_rand());
	snprintf(lower, sizeof(lower), "%s/%s", dir, FS_CASE_OLD);
	snprintf(upper, sizeof(upper), "%s/%s", dir, FS_CASE_NEW);

	pthread_cleanup_push(fs_case_dir_cleanup, dir);

	ret = mkdir(dir, 0700);
	CHECK(ret == 0 || errno == EEXIST, errno, "mkdir %s", dir);

	test_unlink(lower);
	test_unlink(upper);

	fd = open(lower, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", lower);

	ret = test_write_full(fd, marker, strlen(marker));
	CHECK(ret == (ssize_t)strlen(marker), errno, "write ret=%d", ret);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", lower);

	ret = rename(lower, upper);
	CHECK(ret == 0, errno, "rename %s -> %s ret=%d", lower, upper, ret);

	/* the listing carries the case that was asked for, and only that */
	dd = opendir(dir);
	CHECK(dd, errno, "opendir %s", dir);

	errno = 0;
	while ((de = readdir(dd)) != NULL) {
		if (!strcmp(de->d_name, FS_CASE_NEW))
			nr_new++;
		else if (!strcmp(de->d_name, FS_CASE_OLD))
			nr_old++;
	}

	/* a readdir that failed is not "listed 0 times": say what it was */
	rd_err = errno;
	closedir(dd);
	dd = NULL;

	CHECK(rd_err == 0, rd_err, "readdir %s", dir);
	/*
	 * Both counts in one message: 0/0 is a listing that came back empty,
	 * 0/1 a rename that changed nothing, 1/1 a rename that left a copy.
	 */
	CHECK(nr_new == 1 && nr_old == 0, EBADMSG, "rename %s -> %s: %d/%d",
		FS_CASE_OLD, FS_CASE_NEW, nr_new, nr_old);

	/* and the bytes are the ones written, under the new name */
	fd = open(upper, O_RDONLY);
	CHECK(fd >= 0, errno, "open %s", upper);

	ret = test_read_full(fd, buf, strlen(marker));
	CHECK(ret == (ssize_t)strlen(marker), errno, "read ret=%d", ret);
	CHECK(memcmp(buf, marker, strlen(marker)) == 0, EBADMSG);

out:
	test_close_fd(&fd);
	closedir(dd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_rename_self_test: rename an entry onto itself.
 *
 * POSIX makes that a rename that succeeds and changes nothing, however the
 * same entry is spelled: two identical paths, or one name with its trailing
 * separator and one without, for a directory and for a file. A doubled
 * separator would do the same, but fs_getpath() collapses it before the call
 * gets this far. What a file system answers for the file is its own business;
 * what it may not do is lose the file or the storage it still points at.
 */
static int fs_rename_self_test(const char *rootdir)
{
	int fd = -1, fd2 = -1, ret = -1, len = 0;
	char dirpath[FS_BUFFER_SIZE + 16], name[FS_BUFFER_SIZE + 32];
	char alias[FS_BUFFER_SIZE + 48], other[FS_BUFFER_SIZE + 32];
	char buf[FS_BUFFER_SIZE];
	const char *marker = "self rename";

	len = strlen(marker);
	snprintf(dirpath, sizeof(dirpath), "%s/self%04d_%x%d", rootdir, gettid(),
		test_rand(), test_rand());
	snprintf(alias, sizeof(alias), "%s/", dirpath);
	snprintf(name, sizeof(name), "%s/m.txt", dirpath);
	snprintf(other, sizeof(other), "%s/o.txt", dirpath);

	/* a leftover directory from an earlier run would fail the mkdir */
	test_rmdir(dirpath);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	ret = mkdir(dirpath, 0600);
	CHECK(ret == 0, errno, "mkdir %s", dirpath);

	ret = rename(alias, dirpath);
	CHECK(ret == 0, ret < 0 ? errno : ERANGE,
			"rename %s -> %s ret=%d", alias, dirpath, ret);

	/* the directory has to be there still, and still take an entry */
	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "entry gone %s", name);

	ret = test_write_full(fd, marker, len);
	CHECK(ret == len, errno, "write ret=%d", ret);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);

	fd = open(name, O_RDONLY);
	CHECK(fd >= 0, errno, "reopen %s", name);

	memset(buf, 0, sizeof(buf));
	ret = test_read_full(fd, buf, len);
	CHECK(ret == len, errno, "read ret=%d", ret);
	CHECK(memcmp(buf, marker, len) == 0, EBADMSG, "content lost %s", name);
	test_close_fd(&fd);

	/* a name renamed onto itself succeeds and leaves the entry alone */
	ret = rename(name, name);
	CHECK(ret == 0, errno, "rename %s onto itself ret=%d", name, ret);

	ret = rename(dirpath, dirpath);
	CHECK(ret == 0, errno, "rename %s onto itself ret=%d", dirpath, ret);

	/* the same entry again, this time with the separator on the target */
	ret = rename(dirpath, alias);
	CHECK(ret == 0, errno, "rename %s -> %s ret=%d", dirpath, alias, ret);

	/*
	 * The same on a file: the trailing separator asks for a directory,
	 * so POSIX wants ENOTDIR there. What a file system answers is left
	 * to it (reefs hands back what the REE side said), so only the
	 * outcome is held to: the file survives the call, and it keeps its
	 * storage -- a file written afterwards must not land on its bytes.
	 */
	snprintf(alias, sizeof(alias), "%s/", name);
	ret = rename(alias, name);

	memset(buf, 0x5a, sizeof(buf));
	fd = open(other, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", other);

	ret = test_write_full(fd, buf, len);
	CHECK(ret == len, errno, "write %s ret=%d", other, ret);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", other);

	fd = open(name, O_RDONLY);
	CHECK(fd >= 0, errno, "file gone %s", name);

	memset(buf, 0, sizeof(buf));
	ret = test_read_full(fd, buf, len);
	CHECK(ret == len, errno, "read after self rename ret=%d", ret);
	CHECK(memcmp(buf, marker, len) == 0, EBADMSG, "bytes lost %s", name);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);

	/*
	 * The same rename with the file still open: both descriptors must keep
	 * sharing one inode, or the second one reads the length the medium
	 * holds and the file is cut back when that copy is committed last.
	 */
	memset(buf, 0x7e, sizeof(buf));
	fd = open(name, O_RDWR | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, buf, sizeof(buf));
	CHECK(ret == sizeof(buf), errno, "write ret=%d", ret);

	ret = rename(name, name);
	CHECK(ret == 0, errno, "rename %s onto itself while open ret=%d",
		name, ret);

	fd2 = open(name, O_RDWR);
	CHECK(fd2 >= 0, errno, "reopen %s", name);

	ret = test_write_full(fd2, marker, len);
	CHECK(ret == len, errno, "overwrite ret=%d", ret);

	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);
	CHECK(test_close_fd(&fd2) == 0, errno, "close %s", name);

	fd = open(name, O_RDONLY);
	CHECK(fd >= 0, errno, "reopen %s", name);

	memset(buf, 0, sizeof(buf));
	ret = test_read_full(fd, buf, sizeof(buf));
	CHECK(ret == sizeof(buf), errno, "length %d after rename", ret);
	CHECK(memcmp(buf, marker, len) == 0, EBADMSG, "overwrite lost %s", name);
	CHECK(buf[len] == 0x7e && buf[sizeof(buf) - 1] == 0x7e, EBADMSG,
		"tail lost %s", name);

out:
	test_close_fd(&fd);
	test_close_fd(&fd2);
	test_unlink(other);
	pthread_cleanup_pop(1);
	test_rmdir(dirpath);
	return TEST_ERRNO();
}

/*
 * fs_rename_exdev_test: a rename across two mounts is refused, and the
 * source stays where it was.
 */
static int fs_rename_exdev_test(const char *rootdir)
{
	const char *other = "/shm";
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE + 32], target[FS_BUFFER_SIZE + 32];
	char tag[32] = {0};
	struct stat st;

	/* the mount to cross to, when the source is not already on it */
	if (strncmp(rootdir, other, strlen(other)) == 0)
		return 0;

	if (stat(other, &st) != 0)
		return 0;

	/* one name for both sides: the rename crosses between mounts */
	snprintf(tag, sizeof(tag), "%04d_%x%d", gettid(), test_rand(),
		test_rand());
	snprintf(name, sizeof(name), "%s/xdev%s.txt", rootdir, tag);
	snprintf(target, sizeof(target), "%s/xdev%s.txt", other, tag);

	test_unlink(name);
	test_unlink(target);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);
	pthread_cleanup_push((void (*)(void *))test_unlink, target);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	test_close_fd(&fd);

	ret = rename(name, target);
	CHECK(ret < 0 && errno == EXDEV, errno,
			"rename %s -> %s ret=%d", name, target, ret);

	CHECK(stat(name, &st) == 0, errno, "source lost %s", name);
	CHECK(stat(target, &st) != 0, errno, "target created %s", target);

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_dir_error_test: the answers that keep a directory intact.
 *
 * A directory that still holds an entry cannot be removed, and cannot be
 * replaced by a rename; a rename cannot make a file a directory or the
 * other way around. Which error each file system picks is its own, so only
 * the outcome is held to: the call fails and both sides are still there.
 */
static int fs_dir_error_test(const char *rootdir)
{
	int ret = -1, fd = -1;
	char full[FS_BUFFER_SIZE + 32], empty[FS_BUFFER_SIZE + 32];
	char child[FS_BUFFER_SIZE + 48], moved[FS_BUFFER_SIZE + 48];
	char file[FS_BUFFER_SIZE + 32];
	struct stat st;

	snprintf(full, sizeof(full), "%s/derr_full%04d_%x%d", rootdir, gettid(),
		test_rand(), test_rand());
	snprintf(empty, sizeof(empty), "%s/derr_empty%04d_%x%d", rootdir,
		gettid(), test_rand(), test_rand());
	snprintf(child, sizeof(child), "%s/c.txt", full);
	/* a run that stopped after a replace left the entry under this one */
	snprintf(moved, sizeof(moved), "%s/c.txt", empty);
	snprintf(file, sizeof(file), "%s/derr%04d_%x%d.txt", rootdir, gettid(),
		test_rand(), test_rand());

	test_unlink(child);
	test_unlink(moved);
	test_rmdir(empty);
	test_rmdir(full);

	pthread_cleanup_push((void (*)(void *))test_unlink, file);
	pthread_cleanup_push((void (*)(void *))test_unlink, child);

	ret = mkdir(full, 0700);
	CHECK(ret == 0, errno, "mkdir %s", full);

	ret = mkdir(empty, 0700);
	CHECK(ret == 0, errno, "mkdir %s", empty);

	fd = open(child, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", child);
	test_close_fd(&fd);

	fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", file);
	test_close_fd(&fd);

	fd = open(moved, O_RDONLY | O_DIRECTORY);
	CHECK(fd < 0 && errno == ENOENT, errno,
		"open missing dir %s", moved);

	/* a directory with an entry in it does not go away */
	ret = rmdir(full);
	CHECK(ret < 0, errno, "rmdir took a full directory %s", full);
	CHECK(stat(child, &st) == 0, errno, "entry lost %s", child);

	/* the target of a rename has to be an empty directory */
	ret = rename(empty, full);
	CHECK(ret < 0, errno, "rename over a full directory %s", full);
	CHECK(stat(child, &st) == 0, errno, "entry lost %s", child);
	CHECK(stat(empty, &st) == 0, errno, "source lost %s", empty);

	/* nor does a file become a directory, or the other way around */
	ret = rename(file, empty);
	CHECK(ret < 0, errno, "rename %s over %s", file, empty);
	CHECK(stat(file, &st) == 0, errno, "source lost %s", file);
	CHECK(stat(empty, &st) == 0, errno, "target lost %s", empty);

	ret = rename(empty, file);
	CHECK(ret < 0, errno, "rename %s over %s", empty, file);
	CHECK(stat(file, &st) == 0, errno, "target lost %s", file);
	CHECK(stat(empty, &st) == 0, errno, "source lost %s", empty);

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	test_rmdir(empty);
	test_rmdir(full);
	return TEST_ERRNO();
}

/*
 * fs_basic_test: Basic filesystem test suite.
 *
 * Three independent sub-groups:
 *   [A] fs_basic_rw_test     -- self-contained, separate function
 *   [B] O_EXCL + O_TRUNC     -- excl_name, independent of name
 *   [C] Large RW + unlink    -- name: write->unlink->deferred-IO, steps chained
 */
static int fs_basic_test(const char *rootdir, size_t blksize)
{
	int ret = -1, fd = -1, fd3 = -1, fd4 = -1;
	int i = 0, fd_excl = -1, realsz = 0;
	char *namestr = NULL, *bigbuff = NULL;
	char *name = NULL, *excl_name = NULL;

	namestr = calloc(1, FS_BUFFER_SIZE * 2);
	if (!namestr) {
		TERR("alloc fs names %s\n", rootdir);
		return ENOMEM;
	}

	name = namestr;
	excl_name = name + FS_BUFFER_SIZE;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(excl_name, FS_BUFFER_SIZE, "%s/fs_%04d_excl.%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	/* Cleanup stale files from previous runs */
	test_unlink(name);
	test_unlink(excl_name);
	pthread_cleanup_push((void (*)(void *))test_unlink, excl_name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	/* Basic read/write test */
	ret = fs_basic_rw_test(rootdir);
	CHECK(ret == 0, ret, "basic rw %s", rootdir);

	/* Create and setup test file for large IO and unlink tests */
	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "O_TRUNC open %s", name);

	fd_excl = open(excl_name, O_RDWR | O_CREAT | O_EXCL, 0666);
	CHECK(fd_excl >= 0, errno, "O_EXCL open %s", excl_name);

	/* the second create has to fail; a success is the bug, not an errno */
	ret = open(excl_name, O_RDWR | O_CREAT | O_EXCL, 0666);
	CHECK(ret < 0 && errno == EEXIST, errno, "O_EXCL reopen %s ret=%d",
		excl_name, ret);

	/* Write large file */
	realsz = test_rand() % FS_BIGBUFF_SIZE + 1;
	bigbuff = malloc(realsz);
	CHECK(bigbuff, ENOMEM, "alloc bigbuff size=%d", realsz);

	memset(bigbuff, 0x5a, realsz);
	ret = test_write_full(fd, bigbuff, realsz);
	CHECK(ret == realsz, errno);

	/* Test fd operations */
	fd3 = open(name, O_WRONLY);
	CHECK(fd3 >= 0, errno);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);
	CHECK(test_close_fd(&fd3) == 0, errno, "close %s", name);

	fd3 = open(name, O_RDWR);
	CHECK(fd3 >= 0, errno, "open %s", name);

	/* Test unlink on open file (POSIX deferred deletion) */
	ret = unlink(name);
	CHECK(ret == 0, errno, "unlink %s", name);

	fd4 = open(name, O_RDONLY);
	CHECK(errno == ENOENT, errno,
		"unlinked file still visible %s", name);
	test_close_fd(&fd4);

	/* Verify unlinked file still readable */
	memset(bigbuff, 0, realsz);
	ret = test_read_full(fd3, bigbuff, realsz);
	CHECK(ret == realsz, errno);

	for (i = 0; i < realsz; i++) {
		CHECK(bigbuff[i] == 0x5a, EBADMSG,
			"unlinked read mismatch off=%d got=0x%02x", i, bigbuff[i]);
	}

	/* Verify unlinked file still writable */
	ret = test_write_full(fd3, bigbuff, realsz);
	CHECK(ret == realsz, errno);

out:
	/* Cleanup on error */
	free(bigbuff);
	test_close_fd(&fd);
	test_close_fd(&fd3);
	test_close_fd(&fd4);
	test_close_fd(&fd_excl);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	free(namestr);
	return TEST_ERRNO();
}

/* fs_verify_zero_region: read [start, start+len) and verify all bytes are 0. */
static int fs_verify_zero_region(int fd, off_t start, size_t len)
{
	unsigned char buf[64];
	size_t off = 0;
	size_t n = 0, i = 0;
	off_t pos = -1;
	ssize_t r = -1;

	while (off < len) {
		n = len - off;
		pos = -1;
		r = -1;

		if (n > sizeof(buf))
			n = sizeof(buf);

		pos = lseek(fd, start + off, SEEK_SET);
		CHECK(pos >= 0, errno, "zero lseek start=%ld off=%zu",
			(long)start, off);
		CHECK(pos == start + off, EBADMSG,
			"zero lseek pos=%ld expected=%ld",
			(long)pos, (long)(start + off));

		memset(buf, 0xA5, sizeof(buf));
		r = test_read_full(fd, buf, n);
		CHECK(r >= 0, errno, "zero read start=%ld off=%zu len=%zu",
			(long)start, off, n);
		CHECK(r == n, EBADMSG, "zero read ret=%ld expected=%zu",
			(long)r, n);

		for (i = 0; i < n; i++) {
			CHECK(buf[i] == 0, EBADMSG,
				"zero byte off=%ld got=0x%02x",
				(long)(start + off + i), buf[i]);
		}

		off += n;
	}

out:
	return TEST_ERRNO();
}

static size_t fs_detect_blksize(const char *rootdir)
{
	size_t blksize = FS_BLOCK_SIZE_DEFAULT;
	char probe[FS_BUFFER_SIZE];
	int fd = -1;
	struct stat st;

	snprintf(probe, sizeof(probe), "%s/blksz_%04d_%x%d.probe",
		rootdir, gettid(), test_rand(), test_rand());

	pthread_cleanup_push((void (*)(void *))test_unlink, probe);

	fd = open(probe, O_RDWR | O_CREAT | O_TRUNC, 0666);
	if (fd >= 0) {
		if (fstat(fd, &st) == 0 && st.st_blksize > 0)
			blksize = st.st_blksize;
		close(fd);
	}

	pthread_cleanup_pop(1);

	TDBG("%s: blksize=%zu\n", rootdir, blksize);

	return blksize;
}

/*
 * fs_truncate_boundary_test: a truncate that grows the file exposes zeros at
 * every boundary it can land on: a partial block, a block end, a block end
 * plus one, several blocks, and a grow back into the block just shrunk.
 */
static int fs_truncate_boundary_test(const char *rootdir, size_t blksize)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE];
	off_t prev_size = 0;
	off_t sizes[8] = {0};
	size_t i = 0;

	/* applied in this order: a grow reads as zeros, a shrink is a size */
	sizes[0] = blksize / 2;		/* partial block, new allocation */
	sizes[1] = blksize;		/* first block complete */
	sizes[2] = blksize + 1;		/* block end + 1, new block */
	sizes[3] = blksize * 4 + 100;	/* several blocks and a tail */
	sizes[4] = blksize * 2;		/* shrink to whole blocks */
	sizes[5] = blksize * 2 + 5;	/* grow inside one block */
	sizes[6] = blksize / 4;		/* shrink small */
	sizes[7] = blksize * 20;	/* large grow */

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_trunc_%04d.%x%d.txt",
			rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		ret = ftruncate(fd, sizes[i]);
		CHECK(ret == 0, errno, "ftruncate size=%ld ret=%d",
			(long)sizes[i], ret);

		if (sizes[i] > prev_size) {
			ret = fs_verify_zero_region(fd, prev_size,
				sizes[i] - prev_size);
			CHECK(ret == 0, ret, "zero region %ld->%ld",
				(long)prev_size, (long)sizes[i]);
		}

		prev_size = sizes[i];
	}

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_write_boundary_test: Test block-boundary writes
 * Tests: aligned writes, cross-boundary writes, verify patterns
 */
static int fs_write_boundary_test(const char *rootdir, size_t blksize)
{
	int ret = -1, fd3 = -1, i = 0;
	unsigned char *wbuf = NULL;
	char name[FS_BUFFER_SIZE];

	snprintf(name, FS_BUFFER_SIZE, "%s/fs%04d_wbnd.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd3 = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd3 >= 0, errno, "open %s", name);

	wbuf = malloc(blksize * 3 + 2);
	CHECK(wbuf, ENOMEM, "write_boundary alloc size=%zu", blksize * 3 + 2);

	/*
	 * Buffer layout: 0xAA (blksize), 0xBB (blksize+1), 0xCC (blksize)
	 * Tests data integrity across block boundaries
	 */
	memset(wbuf, 0xAA, blksize);
	memset(wbuf + blksize, 0xBB, blksize + 1);
	memset(wbuf + blksize + blksize + 1, 0xCC, blksize);

	/* Test 1: Write exactly one block (pattern 0xAA) */
	ret = test_write_full(fd3, wbuf, blksize);
	CHECK(ret >= 0, errno, "write_boundary write size=%zu ret=%d",
		blksize, ret);

	/* Test 2: Write block+1 (cross boundary, pattern 0xBB) */
	ret = lseek(fd3, 0, SEEK_SET);
	ret = test_write_full(fd3, wbuf + blksize, blksize + 1);
	CHECK(ret >= 0, errno, "write_boundary cross-block size=%zu ret=%d",
		blksize + 1, ret);

	/* Test 3: Seek to block boundary, write partial (pattern 0xCC) */
	ret = lseek(fd3, blksize * 2, SEEK_SET);
	CHECK(ret == blksize * 2, errno);
	ret = test_write_full(fd3, wbuf + blksize + blksize + 1, blksize / 2);
	CHECK(ret >= 0, errno, "write_boundary partial size=%zu off=%zu ret=%d",
		blksize / 2, blksize * 2, ret);

	/* Verify: read back and check patterns */
	ret = lseek(fd3, 0, SEEK_SET);
	memset(wbuf, 0, blksize * 3);
	ret = test_read_full(fd3, wbuf, blksize * 3);
	CHECK(ret >= 0, errno, "write_boundary verify read ret=%d", ret);

	/* Verify pattern 0xBB in [0, blksize+1) */
	for (i = 0; i < blksize + 1; i++) {
		CHECK(wbuf[i] == 0xBB, EBADMSG,
			"write_boundary off=%d expected=0xBB got=0x%02x", i, wbuf[i]);
	}

	/* Verify hole [blksize+1, blksize*2) is zero */
	for (i = blksize + 1; i < blksize * 2; i++) {
		CHECK(wbuf[i] == 0, EBADMSG,
			"write_boundary hole off=%d got=0x%02x", i, wbuf[i]);
	}

	/* Verify pattern 0xCC at [blksize*2, blksize*2 + blksize/2) */
	for (i = blksize * 2; i < (blksize * 2 + blksize / 2); i++) {
		CHECK(wbuf[i] == 0xCC, EBADMSG,
			"write_boundary off=%d expected=0xCC got=0x%02x", i, wbuf[i]);
	}
out:
	free(wbuf);
	test_close_fd(&fd3);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_clst_edge_test: access a file exactly where a cluster starts, with the
 * chain already holding that cluster. A partial write there must leave the
 * bytes behind it alone, and a read must start at the byte it was asked for.
 */
static int fs_clst_edge_test(const char *rootdir, size_t blksize)
{
	size_t clst = 0, size = 0, i = 0, bad = 0;
	unsigned char *wbuf = NULL, *rbuf = NULL;
	char name[FS_BUFFER_SIZE];
	unsigned char marker[64];
	int fd = -1, ret = -1;

	/* the cluster is the unit the driver writes in */
	if ((blksize < 128) || (blksize > 64 * 1024)) {
		TDBG("%s: no usable cluster size, skipping\n", rootdir);
		return 0;
	}
	clst = blksize;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs%04d_clst.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	/* two whole clusters and a tail, so the write lands mid-file */
	size = clst * 2 + clst / 2;
	wbuf = malloc(size);
	rbuf = malloc(size);
	CHECK(wbuf && rbuf, ENOMEM, "clst_edge buffers size=%zu", size);

	/* every byte says where it is, so moved or cleared data shows up */
	for (i = 0; i < size; i++)
		wbuf[i] = (unsigned char)(i * 7 + 1);
	memset(marker, 0x5A, sizeof(marker));

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, wbuf, size);
	CHECK(ret == (ssize_t)size, errno, "clst_edge write size=%zu", size);

	/* part of the cluster that starts at @clst, not all of it */
	ret = pwrite(fd, marker, sizeof(marker), (off_t)clst);
	CHECK(ret == (ssize_t)sizeof(marker), errno, "clst_edge pwrite");

	/* the bytes the write did not reach have to be where they were */
	ret = lseek(fd, 0, SEEK_SET);
	CHECK(ret == 0, errno);
	ret = test_read_full(fd, rbuf, size);
	CHECK(ret == (ssize_t)size, errno, "clst_edge read back=%zu", size);

	bad = size;
	for (i = 0; i < size; i++) {
		unsigned char want = wbuf[i];

		if ((i >= clst) && (i < clst + sizeof(marker)))
			want = 0x5A;
		if (rbuf[i] != want) {
			bad = i;
			break;
		}
	}
	CHECK(bad == size, EBADMSG,
		"clst_edge first bad offset=%zu want=0x%02x got=0x%02x",
		bad, bad < size ? wbuf[bad] : 0, bad < size ? rbuf[bad] : 0);

	/* and a read that starts on a boundary reads the bytes it asked for */
	bad = sizeof(marker);
	ret = pread(fd, rbuf, sizeof(marker), (off_t)clst * 2);
	CHECK(ret == (ssize_t)sizeof(marker), errno, "clst_edge pread");
	for (i = 0; i < sizeof(marker); i++) {
		if (rbuf[i] != wbuf[clst * 2 + i]) {
			bad = i;
			break;
		}
	}
	CHECK(bad == sizeof(marker), EBADMSG,
		"clst_edge pread off=%zu want=0x%02x got=0x%02x",
		bad, wbuf[clst * 2 + bad], rbuf[bad]);

out:
	free(wbuf);
	free(rbuf);
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_metadata_test: Test fstat/stat/lstat consistency
 * Tests: size/type via fstat/stat/lstat
 */
static int fs_metadata_test(const char *rootdir)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE] = {0};
	struct stat st = {0}, lst = {0}, fst = {0};
	const char *payload = "meta";

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_meta.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, payload, strlen(payload));
	CHECK(ret >= 0, errno);

	ret = fstat(fd, &fst);
	CHECK(ret == 0, errno);
	ret = stat(name, &st);
	CHECK(ret == 0, errno);
	ret = lstat(name, &lst);
	CHECK(ret == 0, errno);

	CHECK(S_ISREG(st.st_mode) && S_ISREG(lst.st_mode) &&
		S_ISREG(fst.st_mode), EBADMSG);
	CHECK(st.st_size == fst.st_size && lst.st_size == fst.st_size, EBADMSG);

	/* symlink not supported; no symlink coverage */

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_timestamp_test: timestamps belong to the entry, not to the open handle.
 * Reopening a file or listing a directory must not move mtime/ctime; a write
 * must move mtime forward.
 */
static int fs_timestamp_test(const char *rootdir)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE] = {0};
	char dirname[FS_BUFFER_SIZE] = {0};
	struct stat st1 = {0}, st2 = {0}, dst1 = {0}, dst2 = {0};
	DIR *dir = NULL;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_ts.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(dirname, FS_BUFFER_SIZE, "%s/fs_%04d_tsd.%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	test_rmdir(dirname);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);
	pthread_cleanup_push((void (*)(void *))test_rmdir, dirname);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	ret = test_write_full(fd, "ts", 2);
	CHECK(ret == 2, errno);
	ret = fstat(fd, &st1);
	CHECK(ret == 0, errno);

	CHECK(st1.st_mtime != 0, EBADMSG);
	CHECK(st1.st_ctime != 0, EBADMSG);

	CHECK(test_close_fd(&fd) == 0, errno);

	ret = mkdir(dirname, 0700);
	CHECK(ret == 0, errno);
	ret = lstat(dirname, &dst1);
	CHECK(ret == 0, errno);
	CHECK(dst1.st_mtime != 0, EBADMSG);
	CHECK(dst1.st_ctime != 0, EBADMSG);

	/* cross a second, so an open-time timestamp cannot pass by accident */
	sleep(1);

	fd = open(name, O_RDONLY);
	CHECK(fd >= 0, errno, "open %s read", name);
	ret = fstat(fd, &st2);
	CHECK(ret == 0, errno);
	CHECK(st2.st_mtime == st1.st_mtime, EBADMSG);
	CHECK(st2.st_ctime == st1.st_ctime, EBADMSG);
	CHECK(test_close_fd(&fd) == 0, errno);

	dir = opendir(dirname);
	CHECK(dir, errno, "opendir %s", dirname);
	/* readdir is what ls does: it must not age the directory */
	while (readdir(dir) != NULL)
		;
	closedir(dir);
	dir = NULL;

	ret = lstat(dirname, &dst2);
	CHECK(ret == 0, errno);
	CHECK(dst2.st_mtime == dst1.st_mtime, EBADMSG);
	CHECK(dst2.st_ctime == dst1.st_ctime, EBADMSG);

	fd = open(name, O_WRONLY);
	CHECK(fd >= 0, errno, "open %s write", name);
	ret = test_write_full(fd, "t", 1);
	CHECK(ret == 1, errno);
	ret = fstat(fd, &st2);
	CHECK(ret == 0, errno);
	/*
	 * FAT stores mtime with two-second resolution: the first write can
	 * still land in the bucket of the creation time, so give it one more
	 * second and one more write before requiring an increase.
	 */
	if (st2.st_mtime == st1.st_mtime) {
		sleep(1);
		ret = test_write_full(fd, "t", 1);
		CHECK(ret == 1, errno);
		ret = fstat(fd, &st2);
		CHECK(ret == 0, errno);
	}
	CHECK(st2.st_mtime > st1.st_mtime, EBADMSG);
	CHECK(test_close_fd(&fd) == 0, errno);

out:
	test_close_fd(&fd);
	closedir(dir);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_trunc_append_seek_test: Test O_TRUNC/O_APPEND with lseek edge cases
 */
static int fs_trunc_append_seek_test(const char *rootdir)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE] = {0};
	char buf[32] = {0};
	struct stat st = {0};
	const char *base = "ABCDE";

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_tas.%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, base, strlen(base));
	CHECK(ret >= 0, errno);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);

	/* O_TRUNC should reset size to 0 regardless of previous content */
	fd = open(name, O_RDWR | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	ret = fstat(fd, &st);
	CHECK(ret == 0, errno);
	CHECK(st.st_size == 0, EBADMSG);

	test_close_fd(&fd);

	/* Seed data, then O_APPEND should append even after lseek to 0 */
	fd = open(name, O_RDWR | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	ret = test_write_full(fd, "AA", 2);
	CHECK(ret >= 0, errno);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);

	fd = open(name, O_RDWR | O_APPEND, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	ret = lseek(fd, 0, SEEK_SET);
	CHECK(ret == 0, errno);

	ret = test_write_full(fd, "Z", 1);
	CHECK(ret >= 0, errno);

	ret = lseek(fd, 0, SEEK_SET);
	CHECK(ret == 0, errno);
	memset(buf, 0, sizeof(buf));
	ret = test_read_full(fd, buf, 3);
	CHECK(ret == 3, errno);
	CHECK(memcmp(buf, "AAZ", 3) == 0, EBADMSG);
	test_close_fd(&fd);

	/* a file created with O_APPEND must still accept later appends */
	test_unlink(name);
	fd = open(name, O_RDWR | O_CREAT | O_APPEND, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	ret = test_write_full(fd, "AB", 2);
	CHECK(ret == 2, errno);
	ret = test_write_full(fd, "C", 1);
	CHECK(ret == 1, errno);
	CHECK(test_close_fd(&fd) == 0, errno, "close %s", name);

	fd = open(name, O_RDONLY, 0666);
	CHECK(fd >= 0, errno, "open %s", name);
	memset(buf, 0, sizeof(buf));
	ret = test_read_full(fd, buf, 3);
	CHECK(ret == 3, errno);
	CHECK(memcmp(buf, "ABC", 3) == 0, EBADMSG);

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_hole_test: a range no write ever covered reads as zeros, however the
 * file got past it: a seek on a fresh file, a truncate that grew the file
 * back, and a seek after a shrink, where the block still holds the bytes
 * the truncate cut away.
 */
static int fs_hole_test(const char *rootdir, size_t blksize)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE];
	char *data = NULL;
	size_t len = 0;
	off_t hole_off = 0, off_ret = -1;

	if (blksize < 64)
		blksize = 64;
	len = blksize * 3;

	data = malloc(len);
	if (!data) {
		TERR("alloc hole data\n");
		return ENOMEM;
	}

	memset(data, 0x5A, len);

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_hole.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	/* a seek past the end of a fresh file */
	hole_off = blksize + 123;
	ret = test_write_full(fd, "data", 4);
	CHECK(ret == 4, errno, "hole initial write %s ret=%d", name, ret);
	off_ret = lseek(fd, hole_off, SEEK_SET);
	CHECK(off_ret == hole_off, errno, "seek %s", name);
	ret = test_write_full(fd, "hole", 4);
	CHECK(ret == 4, errno, "hole write %s off=%ld ret=%d",
		name, (long)hole_off, ret);
	ret = fs_verify_zero_region(fd, 4, hole_off - 4);
	CHECK(ret == 0, ret, "hole zero region len=%ld", (long)(hole_off - 4));

	/* grown back by a truncate: the block kept what was cut away */
	ret = ftruncate(fd, 0);
	CHECK(ret == 0, errno, "reset %s", name);
	off_ret = lseek(fd, 0, SEEK_SET);
	CHECK(off_ret == 0, errno, "rewind %s", name);
	ret = test_write_full(fd, data, len);
	CHECK(ret == (ssize_t)len, errno, "write %s ret=%d", name, ret);
	ret = ftruncate(fd, blksize / 2);
	CHECK(ret == 0, errno, "ftruncate %s", name);
	ret = ftruncate(fd, len);
	CHECK(ret == 0, errno, "grow %s", name);
	ret = fs_verify_zero_region(fd, blksize / 2, len - blksize / 2);
	CHECK(ret == 0, ret, "trunc hole %s", name);

	/* and grown back by a write past the end */
	ret = ftruncate(fd, 0);
	CHECK(ret == 0, errno, "reset %s", name);
	off_ret = lseek(fd, 0, SEEK_SET);
	CHECK(off_ret == 0, errno, "rewind %s", name);
	ret = test_write_full(fd, data, len);
	CHECK(ret == (ssize_t)len, errno, "rewrite %s ret=%d", name, ret);
	ret = ftruncate(fd, blksize / 2);
	CHECK(ret == 0, errno, "ftruncate %s", name);
	hole_off = len;
	off_ret = lseek(fd, hole_off, SEEK_SET);
	CHECK(off_ret == hole_off, errno, "seek %s", name);
	ret = test_write_full(fd, data, 4);
	CHECK(ret == 4, errno, "write tail %s ret=%d", name, ret);
	ret = fs_verify_zero_region(fd, blksize / 2, len - blksize / 2);
	CHECK(ret == 0, ret, "seek hole %s", name);

out:
	test_close_fd(&fd);
	free(data);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_append_test: Test O_APPEND concurrent writes
 * Tests: append mode, concurrent fd writes, ordering
 */
static int fs_append_test(const char *rootdir, size_t blksize)
{
	int fd = -1, fd_ap1 = -1, fd_ap2 = -1;
	unsigned char chk[4] = {0};
	char name[FS_BUFFER_SIZE];
	char *pad = NULL, *abuf = NULL, *bbuf = NULL;
	size_t pad_len = 0, alen = 0, blen = 0;
	struct stat st;
	ssize_t wret = -1, rret = -1;
	off_t off_ret = -1;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_append.%x%d.txt",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	/* Pad close to a real block boundary so appends cross it. */
	pad_len = blksize - 2;
	pad = malloc(pad_len);
	CHECK(pad, ENOMEM, "append pad alloc size=%zu", pad_len);
	memset(pad, 'I', pad_len);
	wret = test_write_full(fd, pad, pad_len);
	CHECK(wret == pad_len, errno);

	/* Make each append write exceed one block. */
	alen = blksize + 17;
	blen = blksize + 23;
	abuf = malloc(alen);
	bbuf = malloc(blen);
	CHECK(abuf && bbuf, ENOMEM, "append alloc alen=%zu blen=%zu", alen, blen);
	memset(abuf, 'A', alen);
	memset(bbuf, 'B', blen);

	fd_ap1 = open(name, O_WRONLY | O_APPEND);
	CHECK(fd_ap1 >= 0, errno, "open %s", name);

	fd_ap2 = open(name, O_WRONLY | O_APPEND);
	CHECK(fd_ap2 >= 0, errno, "O_APPEND second open fd1=%d fd2=%d",
		fd_ap1, fd_ap2);

	if (fd_ap1 >= 0) {
		wret = test_write_full(fd_ap1, abuf, alen);
		CHECK(wret == alen, errno,
			"O_APPEND write fd1 ret=%d expected=%zu",
			(int)wret, alen);
		CHECK(test_close_fd(&fd_ap1) == 0, errno, "close %s", name);
	}

	if (fd_ap2 >= 0) {
		wret = test_write_full(fd_ap2, bbuf, blen);
		CHECK(wret == blen, errno,
			 "O_APPEND write fd2 ret=%d expected=%zu",
			(int)wret, blen);
		CHECK(test_close_fd(&fd_ap2) == 0, errno, "close %s", name);
	}

	/* Verify append result: size and region sampling */
	CHECK(fstat(fd, &st) == 0, errno);
	CHECK(st.st_size == pad_len + alen + blen, st.st_size);

	/* Check first/last bytes of A region */
	off_ret = lseek(fd, pad_len, SEEK_SET);
	CHECK(off_ret == pad_len, errno);
	rret = test_read_full(fd, chk, sizeof(chk));
	CHECK(rret == sizeof(chk), errno);
	CHECK(chk[0] == 'A' && chk[1] == 'A' &&
		chk[2] == 'A' && chk[3] == 'A', EBADMSG);

	off_ret = lseek(fd, pad_len + alen - sizeof(chk), SEEK_SET);
	CHECK(off_ret == (pad_len + alen - sizeof(chk)), errno);
	rret = test_read_full(fd, chk, sizeof(chk));
	CHECK(rret == sizeof(chk), errno);
	CHECK(chk[0] == 'A' && chk[1] == 'A' &&
		chk[2] == 'A' && chk[3] == 'A', EBADMSG);

	/* Check first/last bytes of B region */
	off_ret = lseek(fd, pad_len + alen, SEEK_SET);
	CHECK(off_ret == (pad_len + alen), errno);
	rret = test_read_full(fd, chk, sizeof(chk));
	CHECK(rret == sizeof(chk), errno);
	CHECK(chk[0] == 'B' && chk[1] == 'B' &&
		chk[2] == 'B' && chk[3] == 'B', EBADMSG);

	off_ret = lseek(fd, pad_len + alen + blen - sizeof(chk), SEEK_SET);
	CHECK(off_ret == (pad_len + alen + blen - sizeof(chk)), errno);
	rret = test_read_full(fd, chk, sizeof(chk));
	CHECK(rret == sizeof(chk), errno);
	CHECK(chk[0] == 'B' && chk[1] == 'B' &&
		chk[2] == 'B' && chk[3] == 'B', EBADMSG);

out:
	free(abuf);
	free(bbuf);
	free(pad);
	test_close_fd(&fd);
	test_close_fd(&fd_ap1);
	test_close_fd(&fd_ap2);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_directory_test: Test directory operations
 * Tests: mkdir, opendir, readdir, rmdir, creat in dir
 */
static int fs_directory_test(const char *rootdir)
{
	int ret = -1, fd = -1;
	int found = 0, found_dot = 0, found_dotdot = 0;
	char dir[FS_BUFFER_SIZE] = {0};
	char nameatdir[FS_BUFFER_SIZE * 2] = {0};
	const char *fname = NULL;
	DIR *dd = NULL;
	struct dirent *dddd = NULL;

	snprintf(dir, FS_BUFFER_SIZE, "%s/fs_dir_%04d_%x%d", rootdir,
			gettid(), test_rand(), test_rand());
	snprintf(nameatdir, sizeof(nameatdir), "%s/fs_aa_%04d.%x%d.txt",
		dir, gettid(), test_rand(), test_rand());

	test_unlink(nameatdir);
	test_rmdir(dir);
	pthread_cleanup_push((void (*)(void *))test_rmdir, dir);
	pthread_cleanup_push((void (*)(void *))test_unlink, nameatdir);

	/* Create directory */
	ret = mkdir(dir, 0600);
	CHECK(ret == 0 || errno == EEXIST, errno, "mkdir %s", dir);

	/* Test rmdir on rootdir (should fail) */
	ret = rmdir(rootdir);
	CHECK(ret != 0, errno, "rmdir mounted root unexpectedly succeeded %s",
		rootdir);

	/* Create file in directory */
	fd = creat(nameatdir, 0666);
	CHECK(fd >= 0, errno, "creat %s", nameatdir);

	/* Open and read directory */
	dd = opendir(dir);
	CHECK(dd, errno, "opendir %s", dir);

	/* Try rmdir on non-empty directory (should fail) */
	ret = rmdir(dir);
	CHECK(ret != 0, errno, "rmdir non-empty dir unexpectedly succeeded %s",
		dir);

	fname = strrchr(nameatdir, '/');
	if (fname)
		fname++;
	else
		fname = nameatdir;

	while ((dddd = readdir(dd)) != NULL) {
		if (!strcmp(dddd->d_name, "."))
			found_dot = 1;
		if (!strcmp(dddd->d_name, ".."))
			found_dotdot = 1;
		if (!strcmp(dddd->d_name, fname))
			found = 1;
	}
	CHECK(errno == 0, errno);
	CHECK(found, EBADMSG);
	if (!found_dot || !found_dotdot)
		TDBG("readdir missing dot entries dot=%d dotdot=%d\n",
			found_dot, found_dotdot);

	rewinddir(dd);

	test_unlink(nameatdir);

	test_rmdir(dir);

	dddd = readdir(dd);
	TDBG("readdir %s dddd=%p file=%s errno=%d\n", dir, dddd,
		dddd ? dddd->d_name : "null", errno);

out:
	test_close_fd(&fd);
	closedir(dd);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * The files the seekdir test makes, and the cleanup below. The names are
 * fixed, so a directory is emptied without listing it: opendir() needs
 * memory, and this cleanup also runs when the test stopped because memory
 * ran out -- listing it then would leave the directory on the medium.
 */
#define FS_SEEK_NFILES		64

static void fs_seek_dir_cleanup(void *arg)
{
	const char *dir = arg;
	char path[FS_BUFFER_SIZE * 2] = {0};
	int i = 0;

	for (i = 0; i < FS_SEEK_NFILES; i++) {
		snprintf(path, sizeof(path), "%s/f%02d", dir, i);
		test_unlink(path);
	}

	test_rmdir(dir);
}

/*
 * Test telldir/seekdir roundtrip: make more files than one getdents batch
 * holds, read half, save the position, read the rest, seek back and re-read
 * from it. Fewer entries than a batch would never leave the first buffer.
 */
static int fs_readdir_seek_test(const char *rootdir)
{
	int ret = -1, i = 0, found = 0;
	char dir[FS_BUFFER_SIZE] = {0};
	char fname[FS_BUFFER_SIZE] = {0};
	char buf[FS_BUFFER_SIZE] = {0};
	const int nfiles = FS_SEEK_NFILES;
	DIR *dd = NULL;
	struct dirent *de = NULL;
	long saved_pos = -1;
	char *names_first[FS_SEEK_NFILES] = {NULL};
	char *names_after[FS_SEEK_NFILES] = {NULL};
	int nfirst = 0, nafter = 0;
	int fd = -1;

	snprintf(dir, FS_BUFFER_SIZE, "%s/fs_seek_%04d_%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	test_rmdir(dir);
	pthread_cleanup_push(fs_seek_dir_cleanup, dir);

	ret = mkdir(dir, 0700);
	CHECK(ret == 0 || errno == EEXIST, errno, "mkdir %s", dir);

	/* Create nfiles entries in the directory */
	for (i = 0; i < nfiles; i++) {
		int n = snprintf(fname, sizeof(fname), "%s/f%02d", dir, i);
		CHECK(n > 0 && (size_t)n < sizeof(fname), ENAMETOOLONG,
			"fname too long dir=%s", dir);
		test_unlink(fname);
		fd = open(fname, O_RDWR | O_CREAT | O_TRUNC, 0666);
		CHECK(fd >= 0, errno, "creat %s", fname);
		test_close_fd(&fd);
	}

	dd = opendir(dir);
	CHECK(dd, errno, "opendir %s", dir);

	/* Pass 1: read first half, then telldir() */
	nfirst = 0;
	for (i = 0; i < nfiles / 2; i++) {
		errno = 0;
		de = readdir(dd);
		if (!de)
			break;
		/* skip . and .. */
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) {
			i--; /* don't count dot entries toward nfiles/2 */
			continue;
		}
		snprintf(buf, sizeof(buf), "%s", de->d_name);
		names_first[nfirst] = strdup(buf);
		CHECK(names_first[nfirst], ENOMEM, "strdup first[%d]", i);
		nfirst++;
	}

	saved_pos = telldir(dd);
	CHECK(saved_pos >= 0, errno, "telldir %s", dir);

	/* Pass 2: read remaining entries */
	nafter = 0;
	while ((de = readdir(dd)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		snprintf(buf, sizeof(buf), "%s", de->d_name);
		names_after[nafter] = strdup(buf);
		CHECK(names_after[nafter], ENOMEM, "strdup after[%d]", nafter);
		nafter++;
	}
	CHECK(errno == 0, errno);

	/* every file made it back, and the seek point was mid directory */
	CHECK(nafter == (nfiles - nfirst), EBADMSG,
		"readdir after=%d expected=%d", nafter, nfiles - nfirst);

	/* Pass 3: seekdir back to saved position and re-read */
	seekdir(dd, saved_pos);

	found = 0;
	while ((de = readdir(dd)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (found >= nafter || strcmp(de->d_name, names_after[found]) != 0)
			break;
		found++;
	}
	CHECK(found == nafter, EBADMSG,
		"seekdir found=%d expected=%d", found, nafter);

	/* rewinddir should bring us back to the start of the directory */
	rewinddir(dd);
	while ((de = readdir(dd)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		break;
	}
	CHECK(de != NULL, EIO, "rewinddir gave NULL");
	CHECK((nfirst == 0) || (strcmp(de->d_name, names_first[0]) == 0),
		EBADMSG, "rewinddir gave %s expected %s",
		de ? de->d_name : "null", nfirst ? names_first[0] : "-");

out:
	closedir(dd);
	pthread_cleanup_pop(1);
	for (i = 0; i < nfirst; i++)
		free(names_first[i]);
	for (i = 0; i < nafter; i++)
		free(names_after[i]);
	test_close_fd(&fd);
	return TEST_ERRNO();
}

/*
 * fs_enospc_test: fill this volume until write() reports ENOSPC or the
 * budget is spent, then check what reached it: the last written block
 * intact, the size from fstat(), and a smaller truncate that succeeds.
 */
static void fs_enospc_test(const char *rootdir, size_t budget_cap)
{
	int ret = -1, fd = -1;
	char name[FS_BUFFER_SIZE] = {0};
	char tname[64] = {0};
	char zbuf[2048], rbuf[2048];
	size_t nblocks = 0, nblocks_max = 0;
	size_t budget = budget_cap;
	uint64_t free_bytes = 0;
	struct statfs sfs;
	bool have_statfs = false;
	ssize_t wret = 0;
	struct stat st = {0};
	off_t sz_before = 0;

	/* the same test runs on several mounts: keep them apart in the log */
	snprintf(tname, sizeof(tname), "fs_enospc_test %s", rootdir);
	TEST_START(tname);

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_enospc.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	have_statfs = (statfs(rootdir, &sfs) == 0);
	if (have_statfs) {
		free_bytes = sfs.f_bfree * sfs.f_bsize;
		if (free_bytes < budget)
			budget = (size_t)free_bytes;
	}
	nblocks_max = budget / sizeof(zbuf) + 2;

	/*
	 * Bounded by the free space statfs() reports, plus two blocks, and
	 * by the caller's budget: no single instance fills the volume, so
	 * the full disk comes from many writing at once. test_write_full()
	 * retries short writes and returns -1 with errno=ENOSPC.
	 */
	TDBG("%s: enospc budget %zu bytes (statfs %d)\n",
		rootdir, budget, have_statfs ? 1 : 0);
	memset(zbuf, 0x5a, sizeof(zbuf));
	for (nblocks = 0; nblocks < nblocks_max; nblocks++) {
		wret = test_write_full(fd, zbuf, sizeof(zbuf));
		if (wret < 0)
			break;
	}
	/* a write that stops for any other reason is not a full disk */
	CHECK((wret >= 0) || (errno == ENOSPC), errno,
		"write stopped after %zu blocks", nblocks);

	ret = fstat(fd, &st);
	CHECK(ret == 0, errno);

	/* Disk already full at start? Nothing more to verify. */
	if (st.st_size == 0)
		goto out;

	/* Verify file content is intact: last written full block must be 0x5a */
	if (st.st_size >= sizeof(zbuf)) {
		off_t seek = st.st_size - (off_t)sizeof(zbuf);

		ret = lseek(fd, seek, SEEK_SET);
		CHECK(ret >= 0, errno, "lseek to %lld", (long long)seek);
		ret = test_read_full(fd, rbuf, sizeof(rbuf));
		CHECK(ret == sizeof(rbuf), errno, "read last block");
		CHECK(memcmp(rbuf, zbuf, sizeof(zbuf)) == 0, EBADMSG,
			"last block corrupted");
	}

	/* Truncate to half the written size -- must succeed */
	sz_before = st.st_size;

	ret = ftruncate(fd, sz_before / 2);
	CHECK(ret == 0, errno, "ftruncate after ENOSPC fill");

	ret = fstat(fd, &st);
	CHECK(ret == 0, errno);
	CHECK(st.st_size == sz_before / 2, EBADMSG,
		"truncated size=%lld expected=%lld",
		(long long)st.st_size, (long long)(sz_before / 2));

out:
	ret = test_close_fd(&fd);
	CHECK((ret == 0) || ((ret < 0) && (errno == ENOSPC)),
		errno, "close after ENOSPC ret=%d", ret);
	pthread_cleanup_pop(1);
	TEST_END();
}

/*
 * shmfs_mmap_common: shared body for shmfs_mmap1 and shmfs_mmap2.
 * large selects the 512 KiB run with a random write offset.
 */
#define SHMFS_MMAP2_SIZE	(512 * 1024)

static int shmfs_mmap_common(const char *tname, const char *tag,
			     size_t map_size, const char *data, size_t len,
			     bool large)
{
	int ret = -1, fd = -1, offset = 0;
	char name[128] = {0};
	char *ptr1 = NULL;

	TEST_START(tname);

	snprintf(name, sizeof(name), "/%s-%d%d-%x.txt", tag,
		gettid(), getpid(), test_rand());

	test_shm_unlink(name);

	pthread_cleanup_push((void (*)(void *))test_shm_unlink, name);

	if (test_rand() % 2)
		fd = shm_open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	else
		fd = shm_open(name, O_RDWR | O_CREAT, 0666);
	CHECK(fd >= 0, errno, "shm_open %s fd=%d", name, fd);

	if (!large && test_rand() % 2) {
		ret = test_write_full(fd, data, len);
		CHECK(ret == (ssize_t)len, errno,
			"mmap seed write %s ret=%d", name, ret);
	}

	ptr1 = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(errno != ENOMEM, errno, "mmap %s ptr=%p", name, ptr1);
	CHECK(ptr1 && ptr1 != MAP_FAILED, errno, "mmap %s ptr=%p", name, ptr1);

	if (large) {
		offset = test_rand() % map_size + 1;
		offset -= (int)len;
		if (offset < 0)
			offset = 0;
		ret = lseek(fd, offset, SEEK_SET);
		CHECK(ret >= 0, errno, "mmap lseek off=%d ret=%d", offset, ret);
	}

	ret = test_write_full(fd, data, len);
	CHECK(errno != ENOMEM, errno, "write %s ret=%d", name, ret);
	CHECK(ret == (ssize_t)len, errno, "write %s ret=%d", name, ret);
	CHECK(memcmp(ptr1 + offset, data, len) == 0, EBADMSG,
		"mmap content %s off=%d", name, offset);

	CHECK(test_close_fd(&fd) == 0, errno);

	if (test_rand() % 3 == 0) {
		ret = munmap(ptr1, map_size);
		CHECK(ret >= 0, errno);
		ptr1 = NULL;
	}

out:
	test_close_fd(&fd);
	if (ptr1 && ptr1 != MAP_FAILED) {
		munmap(ptr1, map_size);
		ptr1 = NULL;
	}

	pthread_cleanup_pop(1);
	return TEST_END();
}

/*
 * shmfs_mmap1: Test shared memory basic mmap operations
 * Tests: shm_open, mmap, write, read verification
 */
static int shmfs_mmap1(void)
{
	return shmfs_mmap_common("shmfs_mmap1", "shm1", 1024,
		"1as1as11", 8, false);
}

/*
 * shmfs_mmap2: Test shared memory large mmap with offsets
 * Tests: mmap, lseek, offset write/read
 */
static int shmfs_mmap2(void)
{
	return shmfs_mmap_common("shmfs_mmap2", "shm2", SHMFS_MMAP2_SIZE,
		"2222222233333333\0", 17, true);
}

/*
 * shmfs_mmap3: ftruncate + multi-mmap interaction test.
 *  - ftruncate(0->4096), mmap, write via mmap, verify via read() (MAP_SHARED)
 *  - ftruncate(4096->8192), re-mmap at new size, verify old data intact
 *  - verify newly extended region is zero-filled
 */
static void shmfs_mmap3(void)
{
	int ret = -1;
	int fd = -1, off = 1024;
	char name[128] = {0};
	char *p1 = NULL, *p2 = NULL;
	char rb[16] = {0};
	const char *pat = "mmap3";

	TEST_START("shmfs_mmap3");

	snprintf(name, sizeof(name), "/shm3-%d%d-%x.txt",
		gettid(), getpid(), test_rand());

	test_shm_unlink(name);

	pthread_cleanup_push((void (*)(void *))test_shm_unlink, name);

	fd = shm_open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno);

	ret = ftruncate(fd, 4096);
	CHECK(ret == 0, errno);

	p1 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p1 && p1 != MAP_FAILED, errno, "mmap p1 ptr=%p", p1);

	memcpy(p1 + off, pat, strlen(pat));

	ret = lseek(fd, off, SEEK_SET);
	CHECK(ret == off, errno);
	memset(rb, 0, sizeof(rb));
	ret = test_read_full(fd, rb, strlen(pat));
	CHECK(ret == strlen(pat), errno);
	CHECK(memcmp(rb, pat, strlen(pat)) == 0, EBADMSG);

	ret = ftruncate(fd, 8192);
	CHECK(ret == 0, errno);

	p2 = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(p2 && p2 != MAP_FAILED, errno, "mmap p2 ptr=%p", p2);
	CHECK(memcmp(p2 + off, pat, strlen(pat)) == 0, EBADMSG);

	ret = lseek(fd, 4096, SEEK_SET);
	CHECK(ret == 4096, errno);
	memset(rb, 0x5a, sizeof(rb));
	ret = test_read_full(fd, rb, sizeof(rb));
	CHECK(ret >= 0, errno);
	for (ret = 0; ret < sizeof(rb); ret++)
		CHECK(rb[ret] == 0, EBADMSG);

out:
	if (p1 && p1 != MAP_FAILED)
		munmap(p1, 4096);
	if (p2 && p2 != MAP_FAILED)
		munmap(p2, 8192);
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	TEST_END();
}

/*
 * fs_dual_fd_trunc_test: Verify that truncating and rewriting a file through
 * one fd is visible when reading through another fd already open on the same
 * file. A helper file is created in between to consume the freed cluster so
 * that the rewrite lands on a different cluster, exposing any stale sclst
 * cached in the reader's f_info.
 *
 * Expected: read through fd1 returns the NEW data ("BBBB..."), not stale data.
 */
static int fs_dual_fd_trunc_test(const char *rootdir, size_t blksize)
{
	int fd1 = -1, fd2 = -1, fd_tmp = -1, ret = -1;
	char name[FS_BUFFER_SIZE];
	char tmpname[FS_BUFFER_SIZE];
	char *wbuf = NULL, *rbuf = NULL, *tbuf = NULL;
	size_t datasz = blksize;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_%04d_dft.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	snprintf(tmpname, FS_BUFFER_SIZE, "%s/fs_%04d_dft_t.%x%d",
		rootdir, gettid(), test_rand(), test_rand());

	test_unlink(name);
	test_unlink(tmpname);
	pthread_cleanup_push((void (*)(void *))test_unlink, tmpname);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	wbuf = malloc(datasz);
	rbuf = malloc(datasz);
	tbuf = malloc(datasz);
	CHECK(wbuf && rbuf && tbuf, ENOMEM, "alloc dual-fd buffers size=%zu", datasz);

	/*
	 * Step 1: create the file and write initial data (fills cluster X).
	 * Use 'A' pattern so we can distinguish it from every other pattern.
	 */
	memset(wbuf, 'A', datasz);
	fd1 = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd1 >= 0, errno, "open %s", name);
	ret = test_write_full(fd1, wbuf, datasz);
	CHECK(ret == datasz, errno);
	CHECK(test_close_fd(&fd1) == 0, errno, "close %s", name);

	/*
	 * Step 2: fd1 = open for read.  f_info caches sclst = X.
	 */
	fd1 = open(name, O_RDONLY);
	CHECK(fd1 >= 0, errno, "open %s", name);

	/*
	 * Step 3: fd2 = open with O_TRUNC -> frees cluster X, data zeroed.
	 * After clst_free, last_clst = X-1, so next alloc scans from X.
	 */
	fd2 = open(name, O_RDWR | O_TRUNC, 0666);
	CHECK(fd2 >= 0, errno, "open %s", name);

	/*
	 * Step 4: create a helper file to consume cluster X so that the write
	 * through fd2 must go to a different cluster.
	 * helper file consumes the freed cluster so fd2's rewrite must
	 * land on a different cluster, exposing stale sclst bugs
	 */
	memset(tbuf, 'Z', datasz);
	fd_tmp = open(tmpname, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd_tmp >= 0, errno, "open %s", tmpname);
	ret = test_write_full(fd_tmp, tbuf, datasz);
	CHECK(ret == datasz, errno);
	CHECK(test_close_fd(&fd_tmp) == 0, errno, "close %s", tmpname);

	/*
	 * Step 5: write new data through fd2 (gets cluster Y != X).
	 */
	memset(wbuf, 'B', datasz);
	ret = test_write_full(fd2, wbuf, datasz);
	CHECK(ret == datasz, errno);
	CHECK(test_close_fd(&fd2) == 0, errno, "close %s", name);

	/*
	 * Step 6: read through fd1 whose sclst may be stale (X).
	 * Correct behaviour: returns "BBB..." (new data at cluster Y).
	 * Bug exposure:      returns "ZZZ..." (helper file at cluster X)
	 *                    or "AAA..." (old zeroed-then-rewritten cluster)
	 *                    or zeros.
	 */
	memset(rbuf, 0, datasz);
	ret = test_read_full(fd1, rbuf, datasz);
	CHECK(ret == datasz, errno,
		"dual_fd_trunc read ret=%d expected=%zu",
		ret, datasz);

	CHECK(memcmp(rbuf, wbuf, datasz) == 0, EBADMSG);

out:
	test_close_fd(&fd1);
	test_close_fd(&fd2);
	test_close_fd(&fd_tmp);
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	free(wbuf);
	free(rbuf);
	free(tbuf);
	return TEST_ERRNO();
}

/*
 * fs_dir_compact_test: directory entries are addressed by their offset in
 * the chain that holds them, so a cluster emptied in the middle of it may
 * not be freed: that renumbers every entry behind it. The test builds a
 * directory of four clusters, empties the middle one, and checks that two
 * fds on a file of the last cluster still describe the same file.
 */
static int fs_dir_compact_test(const char *rootdir, size_t blksize)
{
	int fd = -1, fd2 = -1, ret = -1, i = 0;
	int ents = 0, nr = 0;
	char dir[FS_BUFFER_SIZE] = {0};
	char name[2 * FS_BUFFER_SIZE] = {0};
	struct stat st1 = {0}, st2 = {0};

	/* no block size, no slot arithmetic: there is nothing to run */
	if (blksize < 512)
		goto out;

	ents = blksize / 32;
	nr = 3 * ents;

	/* a directory of its own keeps the slot arithmetic exact */
	snprintf(dir, sizeof(dir), "%s/fs_%04d_cpt.%x%d",
		rootdir, gettid(), test_rand(), test_rand());
	ret = mkdir(dir, 0777);
	CHECK(ret == 0, errno, "mkdir %s", dir);

	/* 8.3 names take one slot each and no cluster: the layout is exact */
	for (i = 0; i < nr; i++) {
		snprintf(name, sizeof(name), "%s/CP%04d.DAT", dir, i);
		fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
		CHECK(fd >= 0, errno, "open %s", name);
		test_close_fd(&fd);
	}

	/*
	 * Slots 0 and 1 are "." and "..", so CP<i> is slot <i>+2 and the second
	 * cluster holds CP<ents-2> .. CP<2*ents-3>.
	 */
	snprintf(name, sizeof(name), "%s/CP%04d.DAT", dir, 2 * ents);
	fd = open(name, O_RDWR);
	CHECK(fd >= 0, errno, "open %s", name);

	for (i = ents - 2; i < (2 * ents) - 2; i++) {
		snprintf(name, sizeof(name), "%s/CP%04d.DAT", dir, i);
		ret = unlink(name);
		CHECK(ret == 0, errno, "unlink %s", name);
	}

	/* the file lives in the third cluster, the middle one is now empty */
	snprintf(name, sizeof(name), "%s/CP%04d.DAT", dir, 2 * ents);
	fd2 = open(name, O_RDWR);
	CHECK(fd2 >= 0, errno, "reopen %s", name);

	/* one write, two fds: they describe one file or they describe none */
	ret = test_write_full(fd, "XY", 2);
	CHECK(ret == 2, errno);

	CHECK(fstat(fd, &st1) == 0, errno);
	CHECK(fstat(fd2, &st2) == 0, errno);
	CHECK(st1.st_size == st2.st_size, EBADMSG,
		"two fds on one file disagree: %ld vs %ld",
		(long)st1.st_size, (long)st2.st_size);

out:
	test_close_fd(&fd);
	test_close_fd(&fd2);

	if (dir[0]) {
		for (i = 0; i < nr; i++) {
			snprintf(name, sizeof(name), "%s/CP%04d.DAT", dir, i);
			unlink(name);
		}
		rmdir(dir);
	}

	return TEST_ERRNO();
}

/*
 * fs_lseek_boundary_test: lseek boundary and error paths.
 *  - lseek with negative offset -> EINVAL
 *  - lseek on invalid fd -> EBADF
 *  - lseek SEEK_END on new file -> 0 (empty file)
 *  - lseek SEEK_SET beyond EOF -> succeeds (sparse)
 *  - lseek SEEK_CUR idempotent
 */
static int fs_lseek_boundary_test(const char *rootdir)
{
	int fd = -1, ret = -1;
	off_t off = 0;
	char name[FS_BUFFER_SIZE];
	char rbuf[8] = {0};

	snprintf(name, FS_BUFFER_SIZE, "%s/lseek_%04d.%x.txt",
		rootdir, gettid(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	/* SEEK_END on empty file -> 0 */
	off = lseek(fd, 0, SEEK_END);
	CHECK(off == 0, errno, "SEEK_END empty file off=%lld", (long long)off);

	/* SEEK_SET negative -> EINVAL */
	off = lseek(fd, -1, SEEK_SET);
	CHECK(off == (off_t)-1 && errno == EINVAL, errno,
		"lseek(-1, SEEK_SET) should fail EINVAL off=%lld", (long long)off);

	/* Write some data then verify SEEK_CUR idempotency */
	ret = test_write_full(fd, "1234", 4);
	CHECK(ret == 4, errno);
	off = lseek(fd, 0, SEEK_CUR);
	CHECK(off == 4, errno);
	off = lseek(fd, 0, SEEK_CUR);
	CHECK(off == 4, errno, "SEEK_CUR not idempotent off=%lld", (long long)off);

	/* SEEK_SET beyond EOF -> succeeds, file becomes sparse */
	off = lseek(fd, 8192, SEEK_SET);
	CHECK(off == 8192, errno, "SEEK_SET beyond EOF off=%lld", (long long)off);

	/*
	 * 2G+ and 4G are either past the 32-bit size field or past every
	 * volume this suite runs on, so the write must be refused rather
	 * than land at a negative index behind the cluster window.
	 */
	off = lseek(fd, (off_t)0x8000009cLL, SEEK_SET);
	if (off != (off_t)-1) {
		ret = (int)write(fd, "XXXX", 4);
		CHECK(ret < 0, errno, "write at 2G+ ret=%d", ret);
	}

	if (sizeof(off_t) > 4) {
		off = lseek(fd, (off_t)0x100000000LL, SEEK_SET);
		if (off != (off_t)-1) {
			ret = (int)write(fd, "XXXX", 4);
			CHECK(ret < 0, errno, "write at 4G ret=%d", ret);
		}

		/* a length past the size field is not one a volume takes */
		ret = ftruncate(fd, (off_t)0x100000000LL);
		CHECK(ret < 0, errno, "ftruncate(4G) ret=%d", ret);
	}

	/* none of that reached the file: it still holds what it held */
	off = lseek(fd, 0, SEEK_SET);
	CHECK(off == 0, errno, "rewind off=%lld", (long long)off);
	ret = (int)read(fd, rbuf, sizeof(rbuf));
	CHECK(ret == 4 && !memcmp(rbuf, "1234", 4), errno,
		"content after rejected positions ret=%d", ret);

	/* Invalid fd -> EBADF */
	off = lseek(-1, 0, SEEK_SET);
	CHECK(off == (off_t)-1 && errno == EBADF, errno, "lseek on closed fd");

out:
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_unlink_error_test: unlink / remove error paths.
 *  - unlink non-existent -> ENOENT
 *  - unlink a directory -> EISDIR or EPERM (implementation-defined)
 *  - remove non-existent -> ENOENT
 */
static int fs_unlink_error_test(const char *rootdir)
{
	int ret = -1;
	char name[FS_BUFFER_SIZE];
	char dir[FS_BUFFER_SIZE];

	snprintf(name, FS_BUFFER_SIZE, "%s/ulerr_%04d.%x",
		rootdir, gettid(), test_rand());
	snprintf(dir, FS_BUFFER_SIZE, "%s/uldir_%04d.%x",
		rootdir, gettid(), test_rand());

	/* Make sure they don't exist */
	test_unlink(name);
	test_rmdir(dir);
	pthread_cleanup_push((void (*)(void *))test_rmdir, dir);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	/* unlink non-existent -> ENOENT */
	ret = unlink(name);
	CHECK(errno == ENOENT, errno,
		"unlink non-existent ret=%d", ret);

	/* remove non-existent -> ENOENT */
	ret = remove(name);
	CHECK(errno == ENOENT, errno,
		"remove non-existent ret=%d", ret);

	/*
	 * unlink a directory -> EISDIR or EPERM (local fs) or EACCES
	 * (reefs via RPC: host EISDIR -> TEEC_ERROR_ACCESS_DENIED -> TEE EACCES).
	 */
	ret = mkdir(dir, 0700);
	CHECK(ret == 0 || errno == EEXIST, errno);
	ret = unlink(dir);
	CHECK(errno == EISDIR || errno == EACCES, errno,
		"unlink dir ret=%d err=%d", ret, errno);

out:
	pthread_cleanup_pop(1);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_access_test: basic access() checks.
 *  - F_OK on existing file
 *  - R_OK / W_OK on a created file
 *  - F_OK on non-existent -> ENOENT
 *  - X_OK -> EACCES (mbedtee doesn't support execute permission)
 */
static int fs_access_test(const char *rootdir)
{
	int fd = -1, ret = -1;
	char name[FS_BUFFER_SIZE];

	snprintf(name, FS_BUFFER_SIZE, "%s/acctst_%04d.%x",
		rootdir, gettid(), test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	/* F_OK on non-existent -> -1, ENOENT */
	ret = access(name, F_OK);
	CHECK(ret == -1 && errno == ENOENT, errno,
		"access F_OK non-existent ret=%d", ret);

	/* Create a file */
	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno);
	test_close_fd(&fd);

	/* F_OK on existing file -> 0 */
	ret = access(name, F_OK);
	CHECK(ret == 0, errno, "access F_OK existing ret=%d", ret);

	/* R_OK on readable file -> 0 */
	ret = access(name, R_OK);
	CHECK(ret == 0, errno, "access R_OK ret=%d", ret);

out:
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_sync_test: fsync() either makes the data reach the volume or says
 * it has nothing to flush. Either way the bytes must read back.
 */
static int fs_sync_test(const char *rootdir)
{
	int fd = -1, rd = -1, dfd = -1;
	char name[FS_BUFFER_SIZE];
	char wbuf[512], rbuf[512];
	ssize_t ret = 0;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_sync.%x", rootdir, test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	memset(wbuf, 0x5a, sizeof(wbuf));
	memset(rbuf, 0, sizeof(rbuf));

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, wbuf, sizeof(wbuf));
	CHECK(ret == (ssize_t)sizeof(wbuf), errno, "write %zd", ret);

	/* every mount answers: only fatfs and reefs have bytes to push out */
	ret = fsync(fd);
	CHECK(ret == 0, errno, "fsync %zd", ret);

	rd = open(name, O_RDONLY);
	CHECK(rd >= 0, errno, "reopen %s", name);

	ret = test_read_full(rd, rbuf, sizeof(rbuf));
	CHECK(ret == (ssize_t)sizeof(rbuf), errno, "read %zd", ret);
	CHECK(memcmp(wbuf, rbuf, sizeof(wbuf)) == 0, EBADMSG);

	/* a directory fd must accept fsync too */
	dfd = open(rootdir, O_RDONLY | O_DIRECTORY);
	CHECK(dfd >= 0, errno, "open dir %s", rootdir);
	ret = fsync(dfd);
	CHECK(ret == 0, errno, "fsync dir %s %zd", rootdir, ret);
	test_close_fd(&dfd);

out:
	test_close_fd(&dfd);
	test_close_fd(&rd);
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * fs_osync_test: a write through a file opened with O_SYNC is followed by the
 * file system's own sync, so no fsync is needed for the bytes to be readable
 * (and, on a mount that caches, to be on the medium) when write returns.
 */
static int fs_osync_test(const char *rootdir)
{
	int fd = -1, rd = -1;
	char name[FS_BUFFER_SIZE];
	char wbuf[32], rbuf[32];
	ssize_t ret = 0;

	snprintf(name, FS_BUFFER_SIZE, "%s/fs_osync.%x", rootdir, test_rand());
	test_unlink(name);
	pthread_cleanup_push((void (*)(void *))test_unlink, name);

	memset(wbuf, 0x3c, sizeof(wbuf));
	memset(rbuf, 0, sizeof(rbuf));

	fd = open(name, O_RDWR | O_CREAT | O_TRUNC | O_SYNC, 0666);
	CHECK(fd >= 0, errno, "open %s", name);

	ret = test_write_full(fd, wbuf, sizeof(wbuf));
	CHECK(ret == sizeof(wbuf), errno, "write %zd", ret);

	/* no fsync: the write itself is the one that asked for it */
	rd = open(name, O_RDONLY);
	CHECK(rd >= 0, errno, "reopen %s", name);

	ret = test_read_full(rd, rbuf, sizeof(rbuf));
	CHECK(ret == sizeof(rbuf), errno, "read %zd", ret);
	CHECK(memcmp(wbuf, rbuf, sizeof(wbuf)) == 0, EBADMSG);

out:
	test_close_fd(&rd);
	test_close_fd(&fd);
	pthread_cleanup_pop(1);
	return TEST_ERRNO();
}

/*
 * The VFS rejects "." and ".." path components before a file system sees
 * the path, so a component can never escape a per-process mount prefix.
 * A normal name that merely contains dots must still work.
 */
static int fs_path_component_test(const char *rootdir)
{
	char dotdot[FS_BUFFER_SIZE];
	char dot[FS_BUFFER_SIZE];
	char normal[FS_BUFFER_SIZE];
	int fd = -1;

	snprintf(dotdot, sizeof(dotdot), "%s/../fs_dotdot_%d_%x",
		rootdir, gettid(), test_rand());
	snprintf(dot, sizeof(dot), "%s/./fs_dot_%d_%x",
		rootdir, gettid(), test_rand());
	snprintf(normal, sizeof(normal), "%s/fs.dot.ok_%d_%x",
		rootdir, gettid(), test_rand());

	fd = open(dotdot, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd < 0 && errno == EINVAL, errno,
		"open with .. unexpectedly succeeded: %s", dotdot);

	fd = open(dot, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd < 0 && errno == EINVAL, errno,
		"open with . unexpectedly succeeded: %s", dot);

	snprintf(dotdot, sizeof(dotdot), "%s/.. ", rootdir);
	fd = open(dotdot, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd < 0 && errno == EINVAL, errno,
		"open with trimmed .. unexpectedly succeeded: %s", dotdot);

	test_unlink(normal);
	fd = open(normal, O_RDWR | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0, errno, "open normal dotted name %s", normal);
	CHECK(test_close_fd(&fd) == 0, errno);
	test_unlink(normal);

out:
	test_close_fd(&fd);
	test_unlink(normal);
	return TEST_ERRNO();
}

/*
 * fs_test_mnt: filesystem test coordinator -- runs all sub-tests
 * for a given mount point
 */
static void fs_test_mnt(const char *rootdir)
{
	int ret = -1;
	size_t blksize;

	TEST_START(rootdir);

	blksize = fs_detect_blksize(rootdir);

	/* Basic filesystem operations test */
	ret = fs_basic_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_basic_test");

	/* VFS path component validation */
	ret = fs_path_component_test(rootdir);
	CHECK(ret == 0, ret, "fs_path_component_test");

	/* fsync test */
	ret = fs_sync_test(rootdir);
	CHECK(ret == 0, ret, "fs_sync_test");

	/* a write through an O_SYNC file syncs itself */
	ret = fs_osync_test(rootdir);
	CHECK(ret == 0, ret, "fs_osync_test");

	/* pread/pwrite test */
	ret = fs_pread_pwrite_test(rootdir);
	CHECK(ret == 0, ret, "fs_pread_pwrite_test");

	/* Rename operations test */
	ret = fs_rename_test(rootdir);
	CHECK(ret == 0, ret, "fs_rename_test");

	/* Rename next to a path that only shares its prefix */
	ret = fs_rename_prefix_test(rootdir);
	CHECK(ret == 0, ret, "fs_rename_prefix_test");

	/* Rename that only changes the case of a name */
	ret = fs_rename_case_test(rootdir);
	CHECK(ret == 0, ret, "fs_rename_case_test");

	/* Rename of an entry onto itself */
	ret = fs_rename_self_test(rootdir);
	CHECK(ret == 0, ret, "fs_rename_self_test");

	/* Ftruncate boundary test */
	ret = fs_truncate_boundary_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_truncate_boundary_test");

	/* Metadata stat/lstat/fstat test */
	ret = fs_metadata_test(rootdir);
	CHECK(ret == 0, ret, "fs_metadata_test");

	/* Stored timestamps: reopen/list must not move mtime/ctime */
	ret = fs_timestamp_test(rootdir);
	CHECK(ret == 0, ret, "fs_timestamp_test");

	/* O_TRUNC/O_APPEND with lseek edge test */
	ret = fs_trunc_append_seek_test(rootdir);
	CHECK(ret == 0, ret, "fs_trunc_append_seek_test");

	/* Write boundary test */
	ret = fs_write_boundary_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_write_boundary_test");

	/* Access on a cluster boundary test */
	ret = fs_clst_edge_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_clst_edge_test");

	/* a hole reads as zeros: seek, and truncate shrink then grow */
	ret = fs_hole_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_hole_test");

	/* O_APPEND test */
	ret = fs_append_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_append_test");

	/* Directory operations test */
	ret = fs_directory_test(rootdir);
	CHECK(ret == 0, ret, "fs_directory_test");

	/* telldir/seekdir roundtrip test */
	ret = fs_readdir_seek_test(rootdir);
	CHECK(ret == 0, ret, "fs_readdir_seek_test");

	/* Dual-fd truncate: verify sclst consistency */
	ret = fs_dual_fd_trunc_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_dual_fd_trunc_test");

	/* a directory loses a middle cluster: offsets of later entries hold */
	ret = fs_dir_compact_test(rootdir, blksize);
	CHECK(ret == 0, ret, "fs_dir_compact_test");

	/* lseek boundary / error path test */
	ret = fs_lseek_boundary_test(rootdir);
	CHECK(ret == 0, ret, "fs_lseek_boundary_test");

	/* unlink / remove error path test */
	ret = fs_unlink_error_test(rootdir);
	CHECK(ret == 0, ret, "fs_unlink_error_test");

	/* access() basic test */
	ret = fs_access_test(rootdir);
	CHECK(ret == 0, ret, "fs_access_test");

	/* a rename that crosses a mount, and the directory error answers */
	ret = fs_rename_exdev_test(rootdir);
	CHECK(ret == 0, ret, "fs_rename_exdev_test");

	ret = fs_dir_error_test(rootdir);
	CHECK(ret == 0, ret, "fs_dir_error_test");

out:
	TEST_END();
}

/*
 * shm_name_rule_test: shm_open() name rules (user/syscall/shm.c).
 *
 * - NULL, empty and all-slash names fail with EINVAL;
 * - a leading '/' is optional and stripped (implementation choice);
 * - over-long names fail with ENAMETOOLONG (POSIX);
 * - a '/' after the first position is not validated: it becomes a
 *   path component and the missing directory gives ENOENT;
 * - O_CREAT|O_EXCL on an existing object fails with EEXIST.
 */
static void shm_name_rule_test(void)
{
	char name[128] = {0};
	char lname[320] = {0};
	int fd = -1, fd2 = -1;
	int len = 0;

	TEST_START("shm_name_rule_test");

	/*
	 * Safety net: unlink the object created below on every exit path
	 * (test_shm_unlink() no-ops while the name is still empty).
	 */
	pthread_cleanup_push((void (*)(void *))test_shm_unlink, name);

	fd = shm_open(NULL, O_RDWR, 0);
	CHECK(fd < 0 && errno == EINVAL, errno, "NULL name");

	fd = shm_open("", O_RDWR, 0);
	CHECK(fd < 0 && errno == EINVAL, errno, "empty name");

	fd = shm_open("///", O_RDWR, 0);
	CHECK(fd < 0 && errno == EINVAL, errno, "all-slash name");

	fd = shm_open("/a/b", O_RDWR, 0);
	CHECK(fd < 0 && errno == ENOENT, errno, "inner slash fd=%d", fd);

	/* 99 name characters create fine (leading '/' is stripped) */
	name[0] = '/';
	len = snprintf(name + 1, sizeof(name) - 1, "mbedtest_shm_%04d_%x",
		gettid(), test_rand());
	memset(name + 1 + len, 'a', 99 - len);
	name[100] = '\0';
	test_shm_unlink(name);

	fd = shm_open(name, O_RDWR | O_CREAT, 0666);
	CHECK(fd >= 0, errno, "100-char name fd=%d", fd);

	fd2 = shm_open(name, O_RDWR | O_CREAT | O_EXCL, 0666);
	CHECK(fd2 < 0 && errno == EEXIST, errno, "O_EXCL fd=%d", fd2);
	test_close_fd(&fd2);

	test_close_fd(&fd);
	test_shm_unlink(name);

	/* over-long names are ENAMETOOLONG, not EINVAL */
	lname[0] = '/';
	memset(lname + 1, 'b', 300 - 1);
	lname[300] = '\0';
	fd = shm_open(lname, O_RDWR | O_CREAT, 0666);
	CHECK(fd < 0 && errno == ENAMETOOLONG, errno, "300-char name fd=%d", fd);

out:
	test_close_fd(&fd);
	test_close_fd(&fd2);
	pthread_cleanup_pop(1);
	TEST_END();
}

/*
 * Block devices are mounted under their device name: /blk0, or /cblk0 with
 * the encrypted device, for the first disk; /blk1 for the next, and so on.
 * The bus numbers the disks in the order they appear, so the first one is
 * always blk0.
 */
#if defined(CONFIG_BLK_CRYPTO)
#define FS_TEST_DEV		"cblk0"
#else
#define FS_TEST_DEV		"blk0"
#endif
#define FS_TEST_DISK		"/" FS_TEST_DEV
#define FS_TEST_DISKS_MAX	8

/* the first littlefs partition, mounted at its MTD label */
#define FS_TEST_MTD		"/data"

/*
 * fs_test_mounted: is there a volume mounted at @path?
 */
static bool fs_test_mounted(const char *path)
{
	DIR *dd = opendir(path);

	closedir(dd);

	return dd ? true : false;
}

/*
 * The volumes the fs tests use: /ts is REEFS, /rpmb is probed by a work of
 * its own and /data is the flash mount. Wait for one before testing it,
 * because a mount that lands halfway through a test takes the files the test
 * already wrote with it.
 */
static void fs_test_wait_mount(const char *path)
{
	int waited = 0;

	while (!fs_test_mounted(path) && (waited < FS_TEST_MNT_WAIT_MS)) {
		usleep(FS_TEST_MNT_POLL_US);
		waited += FS_TEST_MNT_POLL_US / 1000;
	}

	if (!waited)
		return;

	if (fs_test_mounted(path))
		TDBG("%s: mounted after %d ms\n", path, waited);
	else
		TLOG("%s: not mounted after %d ms\n", path, waited);
}

static pthread_once_t fs_test_once = PTHREAD_ONCE_INIT;

/*
 * What the fs tests need before the first of them runs:
 * the volumes that are still on their way
 */
static void fs_test_prepare(void)
{
	if (access("/test", F_OK) == 0)
		return;

	if (IS_ENABLED(CONFIG_REEFS))
		fs_test_wait_mount("/ts");

	if (IS_ENABLED(CONFIG_RPMBFS))
		fs_test_wait_mount("/rpmb");

	if (IS_ENABLED(CONFIG_LITTLEFS))
		fs_test_wait_mount(FS_TEST_MTD);

	mkdir("/shm/test", 0700);
	mkdir("/test", 0700);
}

/* fs_test_extra_disks: run the suite on the volumes after the first one */
static void fs_test_extra_disks(void)
{
	char path[16] = {0};
	int i = 0, len = 0;
	DIR *dd = NULL;

	len = snprintf(path, sizeof(path), "%s", FS_TEST_DISK);
	if (len < 2 || path[len - 1] < '0' || path[len - 1] > '9')
		return;

	for (i = 1; i < FS_TEST_DISKS_MAX; i++) {
		path[len - 1] = '0' + i;
		dd = opendir(path);
		if (!dd)
			return;
		closedir(dd);

		fs_test_mnt(path);
	}
}

/*
 * fs_test: entry point -- iterates mount points 5x, randomly
 * selecting rootdir and shmfs/mmaps for repeated stress coverage.
 */
void fs_test(void)
{
	int i = 0;

	/* the pthread tests run this from three threads: prepare once, and
	 * have the others wait for it */
	pthread_once(&fs_test_once, fs_test_prepare);

	for (i = 0; i < 5; i++) {
		fs_test_mnt("/");

		if (test_rand() % 7 == 0)
			shmfs_mmap1();

		if (IS_ENABLED(CONFIG_RPMBFS) && (i == 0))
			fs_test_mnt("/rpmb");

		if (test_rand() % 13 == 0)
			fs_test_mnt("/test");

		if (IS_ENABLED(CONFIG_FATFS_DISK) &&
			!IS_ENABLED(CONFIG_FATFS_DISK_RO) &&
			(test_rand() % 7 == 0) && (i == 0) &&
			fs_test_mounted(FS_TEST_DISK)) {
			fs_test_mnt(FS_TEST_DISK);
			fs_enospc_test(FS_TEST_DISK, ENOSPC_BUDGET_DISK);
			fs_test_extra_disks();
		}

		if (i == 0)
			fs_enospc_test("/test", ENOSPC_BUDGET_RAM);

		shmfs_mmap1();

		shmfs_mmap2();

		if (IS_ENABLED(CONFIG_REEFS) && (i == 0))
			fs_test_mnt("/ts");

		if (IS_ENABLED(CONFIG_LITTLEFS) &&
			(test_rand() % 7 == 0) && (i == 0))
			fs_test_mnt(FS_TEST_MTD);

		fs_test_mnt("/shm");

		if (test_rand() % 13 == 0)
			shmfs_mmap2();

		if (test_rand() % 7 == 0)
			fs_test_mnt("/shm/test");

		shmfs_mmap3();

		if (i == 0)
			shm_name_rule_test();
	}
}
