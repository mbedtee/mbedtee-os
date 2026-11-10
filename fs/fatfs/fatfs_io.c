// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * FAT FS sector I/O: the window cache on top of a struct fs_volume
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>

#include <fs.h>
#include <fatfs.h>

#include "fatfs_priv.h"
#include "fatfs_io.h"

/* ---- window cache ------------------------------------------------ */

/* the FAT copies hold the same bytes, replicate instead of re-reading */
static int win_mirror(struct fatfs *fs, struct win *w, int bytes,
	const uint8_t *src)
{
	int j = 0, ret = 0;

	if (bytes != fs->ssize)
		return 0;

	if ((w->sect < fs->fatbase) || (w->sect >= fs->fatbase + fs->fsize))
		return 0;

	for (j = 1; (j < fs->nr_fats) && (ret == 0); j++)
		ret = w->vol->ops->write(w->vol,
				(uint64_t)(w->sect + j * fs->fsize) * fs->ssize,
				src, bytes);

	return ret;
}

static inline uint64_t win_off(struct fatfs *fs, struct win *w)
{
	return (uint64_t)w->sect * (uint64_t)fs->ssize;
}

/*
 * A window addresses sectors of this volume and nothing else: this is the
 * only place a sector id becomes an address, so a bad one is caught here.
 */
static bool win_in_range(const struct fatfs *fs, const struct win *w, int sect)
{
	uint64_t off = 0;

	if (sect < 0)
		return false;

	off = (uint64_t)sect * (uint64_t)fs->ssize;

	return off + (uint64_t)w->size <=
		(uint64_t)fs->total_sec * fs->ssize;
}

/* one report per mount: the sector id names nothing the volume has */
static int win_bad_sect(struct fatfs *fs, const struct win *w, int sect)
{
	if (!fs->bad_sect) {
		fs->bad_sect = true;
		EMSG("sector %d +%d outside %d sectors\n", sect, w->size,
			fs->total_sec);
	}

	return -EIO;
}

/* the window that can name the same sectors, if there is one */
static struct win *win_peer(struct fatfs *fs, struct win *w)
{
	if (w == &fs->dir_win)
		return &fs->clst_win;

	if (w == &fs->clst_win)
		return &fs->dir_win;

	return NULL;
}

/*
 * A subdirectory's data is a cluster like any other, so the directory and
 * cluster windows can name the same sectors. Whichever takes them must take
 * them from the other first: a window that only compares sectors keeps
 * handing out its stale copy, and the next write puts the old bytes back.
 */
static void win_unshare(struct fatfs *fs, struct win *w, int sect)
{
	struct win *other = win_peer(fs, w);

	if (!other || (other->sect < 0))
		return;

	/* both span the same sectors: they meet, so the other goes */
	if ((other->sect < sect + w->size / fs->ssize) &&
		(sect < other->sect + other->size / fs->ssize))
		win_release(fs, other);
}

/*
 * Make @sect the sector the window holds and return its bytes. @read asks for
 * the bytes on the media: a caller that overwrites all of them does not need
 * that, and passing false spares the read.
 */
uint8_t *win_load(struct fatfs *fs, struct win *w, int sect, bool read)
{
	uint64_t off = (uint64_t)sect * (uint64_t)fs->ssize;
	int ret = 0;

	if (!win_in_range(fs, w, sect)) {
		fs_volume_set_err(w->vol, win_bad_sect(fs, w, sect));
		return NULL;
	}

	win_unshare(fs, w, sect);

	if (w->sect == sect)
		return w->buf;

	if (win_release(fs, w) != 0)
		return NULL;

	w->sect = sect;

	if (!read)
		return w->buf;

	ret = w->vol->ops->read(w->vol, off, w->buf, w->size);
	if (ret != 0) {
		/* the window holds nothing usable: the next load reads again */
		w->sect = -1;
		/* keep the reason: an exhausted heap is not an I/O error */
		fs_volume_set_err(w->vol, ret);
		return NULL;
	}

	return w->buf;
}

/*
 * The bytes [@from, @to) of the window have to go out. A whole-window write
 * passes [0, w->size), so both cases are one call.
 */
void win_dirty(struct win *w, int from, int to)
{
	if (from < 0)
		from = 0;
	if (to > w->size)
		to = w->size;
	if (to <= from)
		return;

	if (w->dirty_from < 0) {
		w->dirty_from = from;
		w->dirty_to = to;
		return;
	}

	if (from < w->dirty_from)
		w->dirty_from = from;
	if (to > w->dirty_to)
		w->dirty_to = to;
}

/* Write what is pending out and keep the window for the next access. */
int win_flush(struct fatfs *fs, struct win *w)
{
	int off = 0, len = 0;
	int ret = 0;

	if ((w->sect < 0) || (w->dirty_from < 0))
		return 0;

	/* the sector went away under the window: nothing is written there */
	if (!win_in_range(fs, w, w->sect)) {
		w->dirty_from = -1;
		w->dirty_to = -1;
		ret = win_bad_sect(fs, w, w->sect);
		fs_volume_set_err(w->vol, ret);
		return ret;
	}

	off = w->dirty_from;
	len = w->dirty_to - off;

	ret = w->vol->ops->write(w->vol, win_off(fs, w) + off,
			w->buf + off, len);

	/* a whole sector at the window start is what the second FAT copies */
	if ((ret == 0) && (off == 0))
		ret = win_mirror(fs, w, len, w->buf);

	/* on the media, or failed and not retryable: clean either way */
	w->dirty_from = -1;
	w->dirty_to = -1;

	fs_volume_set_err(w->vol, ret);

	return ret;
}

/* Write what is pending out, then empty the window. */
int win_release(struct fatfs *fs, struct win *w)
{
	int ret = win_flush(fs, w);

	/* it holds no sector now: the next access loads one */
	w->sect = -1;

	return ret;
}
