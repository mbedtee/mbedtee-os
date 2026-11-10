/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2026 Xing Loong <xing.xl.loong@gmail.com>
 * FAT FS sector I/O
 */

#ifndef _FATFS_IO_H
#define _FATFS_IO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <volume.h>

#include "fatfs_priv.h"

/*
 * The cache layer above fs_volume (fs/include/volume.h): windows onto the
 * volume. A window covers @w->size raw bytes of the medium starting at a
 * sector, and holds them until it is released.
 *
 * Usage: win_reset() when the mount starts, then win_load(), then win_dirty()
 * with the bytes that changed, then win_flush() to push them out and keep the
 * window, or win_release() to push them out and empty it.
 */
/* an empty window: no sector, and nothing to write back */
static inline void win_reset(struct win *w)
{
	w->sect = -1;
	w->dirty_from = -1;
	w->dirty_to = -1;
}

uint8_t *win_load(struct fatfs *fs, struct win *w, int sect, bool read);
/* the bytes [from, to) of the window changed; [0, w->size) is all of it */
void win_dirty(struct win *w, int from, int to);
/* write what is pending, keep the window */
int win_flush(struct fatfs *fs, struct win *w);
/* write what is pending, then empty the window */
int win_release(struct fatfs *fs, struct win *w);

#ifdef __cplusplus
}
#endif

#endif
