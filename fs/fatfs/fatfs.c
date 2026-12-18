// SPDX-License-Identifier: Apache-2.0
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FAT FS on top of a struct fs_volume: a RAM volume or a block device
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <fcntl.h>
#include <unistd.h>
#include <timer.h>
#include <ktime.h>
#include <sys/stat.h>
#include <errno.h>
#include <kmalloc.h>
#include <init.h>
#include <delay.h>
#include <kthread.h>

#include <mutex.h>
#include <uaccess.h>
#include <fs.h>
#include <fatfs.h>

#include "fatfs_priv.h"
#include "fatfs_io.h"

#define lock_fatfs(fs) mutex_lock(&((fs)->lock))
#define unlock_fatfs(fs) mutex_unlock(&((fs)->lock))

/* where each of the 13 characters of a chunk sits in the entry */
static const uint8_t lfnoff[LDIR_NAME_BYTES] = {
	1, 3, 5, 7, 9,              /* 0 ~ 4 */
	14, 16, 18, 20, 22, 24,     /* 5 ~ 10 */
	28, 30                      /* 11 ~ 12 */
};

/* the checksum FAT keeps with a long name: taken over its 8.3 name */
static inline uint8_t sfnsum(const char *s)
{
	uint8_t sum = 0, len = 11;

	for (; len != 0; len--)
		sum = (sum << 7) + (sum >> 1) + *s++;

	return sum;
}

static inline struct fatfs *file2fatfs(struct file *f)
{
	return f->fs->priv;
}

/* the start cluster @dir names */
static inline int dirent_get_clst(struct fatfs *fs,
	struct direnty *dir)
{
	if (fs->fmt == FAT32)
		return ((unsigned int)dir->starthi << 16) | dir->startlo;
	else
		return dir->startlo;
}

/* point @dir at cluster @clst */
static inline void dirent_set_clst(struct fatfs *fs,
	struct direnty *dir, int clst)
{
	dir->startlo = (clst) & 0xffff;
	if (fs->fmt == FAT32)
		dir->starthi = (clst >> 16) & 0xffff;
}

/* the first sector of @clst, or -ENOENT when it names no cluster */
static inline int clst2sect(struct fatfs *fs, int clst)
{
	if (invalid_clst(clst))
		return -ENOENT;

	return fs->database + fs->csize * (clst - 2);
}

/*
 * The directory window: a sector of the directory data, or the FSInfo sector
 * while the mount reads and writes its hints. There is one of them, so a
 * caller must not hold two sectors through it at once.
 */
static uint8_t *dir_win_get(struct fatfs *fs, int sect)
{
	return win_load(fs, &fs->dir_win, sect, true);
}

/*
 * Push the entry writes out and keep the windows: one allocation touches two
 * entries of one sector, and writing the sector per entry would cost a write
 * per cluster a file grows by. Both go out because either may have been
 * dirtied since the other was last written.
 */
static int fat_win_flush(struct fatfs *fs)
{
	int i = 0, ret = 0;

	for (i = 0; i < 2; i++) {
		int err = win_flush(fs, &fs->fat_win[i]);

		if (ret == 0)
			ret = err;
	}

	return ret;
}

/*
 * Push what the window holds out and keep holding the sector. The FAT goes
 * first: an entry names clusters, and a name that reaches the media before
 * the FAT marks them taken is the one order a reset cannot be read back in.
 * Nothing is written when the FAT has nothing pending.
 */
static int dir_win_flush(struct fatfs *fs)
{
	int ret = fat_win_flush(fs);

	if (ret != 0)
		return ret;

	return win_flush(fs, &fs->dir_win);
}

/* the whole directory sector changed */
static void dir_win_dirty(struct fatfs *fs)
{
	win_dirty(&fs->dir_win, 0, fs->dir_win.size);
}

/* push what the window holds out and let go of the sector */
static int dir_win_release(struct fatfs *fs)
{
	return win_release(fs, &fs->dir_win);
}

/*
 * The FAT window that holds @sect, or the one that goes out to make room: a
 * copy reads the chain it is writing and the chain it is reading sector by
 * sector, so the two alternate and one window would fetch both again on every
 * cluster. @fat_stamp holds the order they were used in.
 */
static struct win *fat_win_pick(struct fatfs *fs, int sect)
{
	int i = 0, slot = 0;

	for (i = 0; i < 2; i++) {
		if (fs->fat_win[i].sect == sect)
			return &fs->fat_win[i];
	}

	if (fs->fat_stamp[1] < fs->fat_stamp[0])
		slot = 1;

	return &fs->fat_win[slot];
}

/* the FAT itself, through one of its two windows */
static uint8_t *fat_win_get(struct fatfs *fs, int sect)
{
	struct win *w = fat_win_pick(fs, sect);
	uint8_t *bytes = NULL;

	bytes = win_load(fs, w, sect, true);

	fs->fat_cur = w;
	fs->fat_stamp[w - fs->fat_win] = ++fs->fat_seq;

	return bytes;
}

/* the FAT sector the last entry access brought in has changed */
static void fat_win_dirty(struct fatfs *fs)
{
	if (fs->fat_cur)
		win_dirty(fs->fat_cur, 0, fs->fat_cur->size);
}

/* Push the FAT out and let go of both windows. */
static int fat_win_release(struct fatfs *fs)
{
	int i = 0, ret = 0;

	for (i = 0; i < 2; i++) {
		int err = win_release(fs, &fs->fat_win[i]);

		if (ret == 0)
			ret = err;
	}

	fs->fat_cur = NULL;

	return ret;
}

/* @nr bytes of the FAT at byte offset @off; a negative return is a failure. */
static int fat_raw_read(struct fatfs *fs, int off, int nr)
{
	int i = 0, sect = 0, boff = 0;
	uint32_t val = 0;
	uint8_t *bytes = NULL;

	sect = fs->fatbase + off / fs->ssize;
	boff = off % fs->ssize;

	bytes = fat_win_get(fs, sect);
	if (!bytes)
		return fs_volume_take_err(fs->vol, -EIO);

	for (i = 0; i < nr; i++) {
		if (boff >= fs->ssize) {
			bytes = fat_win_get(fs, ++sect);
			if (!bytes)
				return fs_volume_take_err(fs->vol, -EIO);
			boff = 0;
		}
		val |= (uint32_t)bytes[boff++] << (8 * i);
	}

	return (int)val;
}

static int fat_raw_write(struct fatfs *fs, int off, int nr, uint32_t val,
	bool flush)
{
	int i = 0, sect = 0, boff = 0;
	uint8_t *bytes = NULL;

	sect = fs->fatbase + off / fs->ssize;
	boff = off % fs->ssize;

	bytes = fat_win_get(fs, sect);
	if (!bytes)
		return fs_volume_take_err(fs->vol, -EIO);

	for (i = 0; i < nr; i++) {
		if (boff >= fs->ssize) {
			/* the load below puts the sector it leaves in place */
			bytes = fat_win_get(fs, ++sect);
			if (!bytes)
				return fs_volume_take_err(fs->vol, -EIO);
			boff = 0;
		}
		bytes[boff++] = (val >> (8 * i)) & 0xff;
		fat_win_dirty(fs);
	}

	/*
	 * The entry stays in the window. A sector carries many entries, and the
	 * window is flushed when it moves to another sector, when the file is
	 * closed, or when the mount flushes; writing it here would cost a write
	 * per entry a file grows by.
	 */
	if (!flush)
		return 0;

	return fat_win_flush(fs);
}

static uint8_t *clst_win_get(struct fatfs *fs, int clst)
{
	int sect = clst2sect(fs, clst);

	/* A cluster that names nothing is a broken chain, not an address. */
	if (sect < 0)
		return NULL;

	return win_load(fs, &fs->clst_win, sect, true);
}

/* The caller overwrites the whole cluster: no need to read it in. */
static uint8_t *clst_win_claim(struct fatfs *fs, int clst)
{
	int sect = clst2sect(fs, clst);

	if (sect < 0)
		return NULL;

	return win_load(fs, &fs->clst_win, sect, false);
}

/* The whole cluster changed: write it out and keep it for the next write. */
static int clst_win_write(struct fatfs *fs)
{
	win_dirty(&fs->clst_win, 0, fs->clst_win.size);

	return win_flush(fs, &fs->clst_win);
}

/* Only the sectors this write touched: a 2 KB write must not put 4 KB back. */
static int clst_win_write_range(struct fatfs *fs, int off, int len)
{
	/* the medium takes whole sectors: cover the ones the write reaches */
	win_dirty(&fs->clst_win, rounddown(off, fs->ssize),
		roundup(off + len, fs->ssize));

	return win_flush(fs, &fs->clst_win);
}

/* Push what is pending out and let go of the cluster. */
static int clst_win_release(struct fatfs *fs)
{
	return win_release(fs, &fs->clst_win);
}

/* the FAT entry of @clst: the cluster it names, or a negative errno */
static int fatent_get(struct fatfs *fs, int clst)
{
	int val = -ENOENT, off = 0;

	if (invalid_clst(clst))
		return val;

	switch (fs->fmt) {
	case FAT12:
		off = clst + clst / 2;
		val = fat_raw_read(fs, off, 2);
		if (val < 0)
			return val;
		val = (clst & 1) ? (val >> 4) : (val & 0xFFF);
		break;

	case FAT16:
		val = fat_raw_read(fs, clst * 2, 2);
		break;

	case FAT32:
		val = fat_raw_read(fs, clst * 4, 4);
		if (val >= 0)
			val &= 0x0FFFFFFF;
		break;

	default:
		break;
	}

	return val;
}

/*
 * Make the entry of @clst name @next, or -1 to end the chain there. @flush
 * writes the sector out now instead of leaving it to the window.
 */
static int fatent_set(struct fatfs *fs, int clst, int next, bool flush)
{
	int off = 0, ret = 0, cur = 0;
	uint32_t val = 0;

	if (invalid_clst(clst))
		return 0;

	switch (fs->fmt) {
	case FAT12:
		off = clst + clst / 2;
		cur = fat_raw_read(fs, off, 2);
		if (cur < 0)
			return cur;
		val = (clst & 1) ? ((cur & 0x0F) | ((next & 0xFFF) << 4))
				: ((cur & 0xF000) | (next & 0xFFF));
		ret = fat_raw_write(fs, off, 2, val, flush);
		break;

	case FAT16:
		ret = fat_raw_write(fs, clst * 2, 2, (uint32_t)next, flush);
		break;

	case FAT32:
		cur = fat_raw_read(fs, clst * 4, 4);
		if (cur < 0)
			return cur;
		val = ((uint32_t)cur & 0xF0000000) | (next & 0x0FFFFFFF);
		ret = fat_raw_write(fs, clst * 4, 4, val, flush);
		break;

	default:
		break;
	}

	return ret;
}

/*
 * Does @e hold the chunk of @lfn that its ordinal claims? The characters are
 * compared case insensitively, and a chunk that carries the end of its name
 * must not leave characters of @lfn over.
 */
static int lfncmp(struct ldirenty *e, const char *lfn)
{
	int i = 0, off = 0;
	uint16_t c = 0, prev = 1;

	/* must be zero, or this is not a long name entry */
	if (e->mbz != 0)
		return -ENOENT;

	off = ((e->ord & LFN_ENTRY_MASK) - 1) * LDIR_NAME_BYTES;

	/* a chunk outside a 255-byte name is not part of this one */
	if ((off < 0) || (off >= FAT_MAX_LFN))
		return -ENOENT;

	for (i = 0; i < LDIR_NAME_BYTES && off < FAT_MAX_LFN + 1; i++) {
		c = load16h((char *)e + lfnoff[i]);
		if (prev != 0) {
			if (toupper(c & 0xff) != toupper(lfn[off++]))
				return -ENOENT;
			prev = c;
		} else {
			if (c != 0xFFFF)
				return -ENOENT;
		}
	}

	/* the chunk ends the name, so @lfn has to end here too */
	if ((e->ord & LAST_LONG_ENTRY) && prev && lfn[off])
		return -ENOENT;

	return 0;
}

/*
 * Copy the characters of @e into @lfn where its ordinal puts them, and return
 * how many; a chunk whose characters were not filled in all the way to the end
 * of the name is not part of one.
 */
static int lfnget(struct ldirenty *e, char *lfn)
{
	int i = 0, off = 0, cnt = 0;
	uint16_t c = 0, prev = 1;

	off = ((e->ord & LFN_ENTRY_MASK) - 1) * LDIR_NAME_BYTES;

	/* the same ordinal rule as lfncmp(): nothing lands outside the name */
	if ((off < 0) || (off >= FAT_MAX_LFN))
		return -ENOENT;

	for (i = 0; i < LDIR_NAME_BYTES && off < FAT_MAX_LFN; i++) {
		c = load16h((char *)e + lfnoff[i]);
		if (prev != 0) {
			lfn[off++] = c;
			prev = c;
			cnt++;
		} else {
			if (c != 0xFFFF)
				return -ENOENT;
		}
	}

	if ((e->ord & LAST_LONG_ENTRY) && prev) {
		lfn[off] = 0;
		cnt++;
	}

	return cnt;
}

/* derive the 8.3 name that stores @di->lfn, and the case it was written with */
static void lfn2sfn(struct d_info *di)
{
	int dot_i = di->fn_size, sfn_i = 0, lfn_i = 0;
	uint8_t c = 0;
	bool multicase = false, lcase = false;

	if (dot_i == 0)
		return;

	memset(di->sfn, ' ', FAT_MAX_SFN);

	while (--dot_i > 0 && di->lfn[dot_i] != '.')
		;

	for (lfn_i = 0; lfn_i < di->fn_size && sfn_i < FAT_SFN_NAME; lfn_i++) {
		c = di->lfn[lfn_i];
		if (c == 0)
			break;

		if (dot_i && (lfn_i == dot_i))
			break;

		if (c == ' ' || c == '.') {
			di->fn_flag |= FN_IS_LFN;
			continue;
		}

		di->sfn[sfn_i++] = toupper(c);
	}

	if (dot_i == 0 && (di->fn_size > FAT_SFN_NAME))
		di->fn_flag |= FN_IS_LFN;

	/* the name is stored upper case: keep the case it was written in */
	if ((di->fn_flag & FN_IS_LFN) == 0) {
		lfn_i = 0;
		while ((c = di->lfn[lfn_i]) != 0 && !isalpha(c))
			lfn_i++;
		c = di->lfn[lfn_i++];

		if (c && (c != '.')) {
			lcase = islower(c);
			while (((c = di->lfn[lfn_i]) != 0) && (c != '.')) {
				if (isalpha(c) && (islower(c) != lcase))
					multicase = true;
				lfn_i++;
			}
			di->fn_case = lcase ? FN_LOWER_NAME : 0;
		}
	}

	if (dot_i > 0) {
		sfn_i = FAT_SFN_NAME;
		lfn_i = dot_i + 1;
		while (sfn_i < FAT_MAX_SFN) {
			c = di->lfn[lfn_i++];
			if (c == 0)
				break;
			di->sfn[sfn_i++] = toupper(c);
		}

		if (dot_i > FAT_SFN_NAME ||
			di->fn_size > dot_i + FAT_SFN_EXT + 1)
			di->fn_flag |= FN_IS_LFN;

		/* and the same for the extension */
		if ((di->fn_flag & FN_IS_LFN) == 0) {
			while ((c = di->lfn[++dot_i]) != 0 && !isalpha(c))
				dot_i++;
			c = di->lfn[dot_i];
			if (c) {
				lcase = islower(c);
				while ((c = di->lfn[++dot_i]) != 0) {
					if (isalpha(c) && (islower(c) != lcase))
						multicase = true;
				}
				di->fn_case |= lcase ? FN_LOWER_EXT : 0;
			}
		}
	}

	if (multicase)
		di->fn_flag |= FN_IS_LFN;
}

/* format the 8.3 name @e carries into @sfn, with the case its flags ask for */
static int sfnget(struct direnty *e, char *sfn)
{
	int ntres = e->ntres, i = 0, j = 0;

	for (i = 0; i < FAT_SFN_NAME && e->name[i] != ' '; i++)
		sfn[i] = (ntres & FN_LOWER_NAME) ? tolower(e->name[i])
				: e->name[i];

	if (e->ext[0] != ' ') {
		sfn[i++] = '.';
		for (j = 0; j < FAT_SFN_EXT && e->ext[j] != ' '; j++)
			sfn[i++] = (ntres & FN_LOWER_EXT) ? tolower(e->ext[j])
				: e->ext[j];
	}

	sfn[i] = 0;

	return i + 1;
}

/*
 * The free count and the last allocated cluster are hints, and the volume
 * keeps them in memory: the FSInfo sector is written when the mount gives
 * its sectors back, not once per allocation. Writing it here would move the
 * directory window to the hint sector and back for every cluster the volume
 * hands out, and each of those moves costs a read and a write of its own.
 */
static void free_clst_hint(struct fatfs *fs, int delta)
{
	/* the count is a hint, not a ledger: never let it go negative */
	fs->free_clst += delta;
	if (fs->free_clst < 0)
		fs->free_clst = 0;

	fs->fsinfo_dirty = fs->has_fsinfo;
}

/* Put the hint sector on the media, when it moved since it was last read. */
static int fsinfo_write(struct fatfs *fs)
{
	uint8_t *fsi = NULL;

	if (!fs->has_fsinfo || !fs->fsinfo_dirty)
		return 0;

	fsi = dir_win_get(fs, FSI_SECBASE);
	if (!fsi)
		return fs_volume_take_err(fs->vol, -EIO);

	store32h(fs->last_clst, fsi + FSI_LAST_CLST);
	store32h(fs->free_clst, fsi + FSI_FREE_CLST);

	/* the FSInfo bytes just changed, so the window is dirty from here */
	dir_win_dirty(fs);
	fs->fsinfo_dirty = false;

	/* Write the sector but keep it cached: the next write updates it. */
	return dir_win_flush(fs);
}

/* count the free clusters the FAT holds, the long way */
static inline int nr_freeclst(struct fatfs *fs)
{
	int clst = 0, val = 0, free = 0;

	for (clst = 2; !invalid_clst(clst); clst++) {
		val = fatent_get(fs, clst);
		if (val == 0)
			free++;
	}
	return free;
}

/*
 * May @request clusters be had? The running count is a hint that only goes
 * down, so a refusal is not final until the FAT itself was counted.
 */
static int clst_enough(struct fatfs *fs, int request)
{
	if (request <= fs->free_clst)
		return true;

	/* The running count is a hint: count for real before refusing. */
	fs->free_clst = nr_freeclst(fs);

	return request <= fs->free_clst;
}

/*
 * The cluster that follows @clst in the chain: the one the FAT already names,
 * or a free cluster linked in its place when @clst ends the chain. @clst is 0
 * for a chain that starts here. @zero clears a cluster that had to be taken,
 * before it is handed out; a caller that writes every byte of it can skip
 * that, and a cluster the chain already had is never cleared.
 *
 * @fresh, when it is not NULL, tells whether the cluster had to be taken:
 * that is the only case in which the bytes it covers are unknown.
 *
 * Returns the cluster, or a negative errno.
 */
static int clst_next(struct fatfs *fs, int clst, bool zero, bool *fresh)
{
	int from = 0, cand = 0, val = 0, ret = 0;
	uint8_t *win = NULL;

	if (fresh)
		*fresh = false;

	if (clst != 0) {
		from = fatent_get(fs, clst);
		if (from < 0)
			return from;

		/* the chain goes on: this is the cluster it asks for */
		if (!invalid_clst(from))
			return from;

		from = clst;
	} else {
		from = fs->last_clst;
		if (invalid_clst(from))
			from = 1;
	}

	/*
	 * The FAT decides, not the free count. The scan stops where it
	 * started, so a full volume costs one lap; counting first would
	 * walk the same FAT twice.
	 */
	for (cand = from + 1; ; cand++) {
		if (invalid_clst(cand)) {
			if (from < 2)
				return -ENOSPC;
			cand = 2;
		}

		val = fatent_get(fs, cand);
		/* a FAT read error is not a full disk */
		if (val < 0)
			return val;

		/* a free cluster, unless the chain already uses it */
		if ((val == 0) && (cand != clst))
			break;

		/* back at the start: nothing on this volume is free */
		if (cand == from)
			return -ENOSPC;
	}

	/*
	 * Terminate first: a link to a free cluster loses the chain.
	 *
	 * Neither entry is written here. The window holds the sector both live
	 * in, and one sector carries many entries: writing it per link would
	 * cost a write for every cluster a file grows by. It goes out when the
	 * window moves to another sector, when the file closes, or when the
	 * mount flushes, so a chain is on the media when it is asked for.
	 */
	ret = fatent_set(fs, cand, -1, false);
	if ((ret == 0) && (clst != 0))
		ret = fatent_set(fs, clst, cand, false);
	if (ret != 0)
		return ret;

	fs->last_clst = cand;
	free_clst_hint(fs, -1);

	if (fresh)
		*fresh = true;

	if (!zero)
		return cand;

	win = clst_win_get(fs, cand);
	if (!win)
		return fs_volume_take_err(fs->vol, -EIO);

	memset(win, 0, fs->cbytes);
	ret = clst_win_write(fs);
	if (ret != 0)
		return ret;

	return cand;
}

/*
 * The entries in @clst are going away: no inode may still point into it, or
 * it would describe whatever takes their place.
 */
static void inode_forget_clst(struct fatfs *fs, int clst)
{
	struct f_inode *n = NULL;
	int sect = clst2sect(fs, clst);
	int nsec = fs->cbytes / fs->ssize;

	if (sect < 0)
		return;

	list_for_each_entry(n, &fs->inodes, node) {
		if ((n->dir_sect >= sect) && (n->dir_sect < sect + nsec))
			n->dir_sect = DIR_SECT_GONE;
	}
}

/*
 * Free the chain that starts at @clst, and end the entry of @parent so nothing
 * still points at it; @parent is 0 when nothing linked here.
 */
static void clst_free(struct fatfs *fs, int clst, int parent)
{
	int nclst = 0, freed = 0;

	if (invalid_clst(clst))
		return;

	if (parent != 0)
		fatent_set(fs, parent, -1, false);

	fs->last_clst = clst - 1;

	do {
		nclst = fatent_get(fs, clst);

		FMSG("curr %d, next %d\n", clst, nclst);

		fatent_set(fs, clst, 0, false);
		freed++;

		/*
		 * The chain was what owned these bytes and the entry that
		 * pointed here is cleared above, so nothing can reach them any
		 * more. Clearing them as well cost a full cluster write per
		 * cluster freed -- as much as writing the file did -- and no
		 * stale tail can show through: a cluster that is written in
		 * part is cleared before that write.
		 */
		inode_forget_clst(fs, clst);

		clst = nclst;
	} while (!invalid_clst(clst));

	/* commit the freed entries before the free count */
	fat_win_flush(fs);

	free_clst_hint(fs, freed);
}

/*
 * Copy an entry into the window that holds sector @sect of the directory;
 * @off is the entry's offset in that directory, and the media gets the bytes
 * when the window is flushed.
 */
static void dirent_stage(struct fatfs *fs, int sect, int off,
		const struct direnty *dir)
{
	uint8_t *win = NULL;

	if (sect < 0)
		return;

	win = dir_win_get(fs, sect);
	if (!win)
		return;

	memcpy(win + (off & (fs->ssize - 1)), dir, sizeof(struct direnty));
	dir_win_dirty(fs);
}

/* put the inode's copy of its entry where the next flush will find it */
static void inode_stage(struct fatfs *fs, struct f_inode *inode)
{
	dirent_stage(fs, inode->dir_sect, inode->dir_off, &inode->dir);
}

/* the inode that owns the entry at @sect/@off, if one is open */
static struct f_inode *inode_by_entry(struct fatfs *fs, int sect, int off,
	struct direnty *dir)
{
	struct f_inode *n = NULL;

	list_for_each_entry(n, &fs->inodes, node) {
		if (n->dir_sect == DIR_SECT_GONE)
			continue;

		if ((n->dir_sect != sect) || (n->dir_off != off))
			continue;

		if (!memcmp(n->dir.name, dir->name, FAT_SFN_NAME) &&
			!memcmp(n->dir.ext, dir->ext, FAT_SFN_EXT) &&
			(n->dir.startlo == dir->startlo) &&
			(n->dir.starthi == dir->starthi))
			return n;
	}

	return NULL;
}

/*
 * The inode whose chain starts at @clst, if one is open. A detached inode has
 * lost its entry, so it owns no chain: the cluster may already belong to
 * another file.
 */
static struct f_inode *inode_by_clst(struct fatfs *fs, int clst)
{
	struct f_inode *n = NULL;

	list_for_each_entry(n, &fs->inodes, node) {
		if (n->dir_sect == DIR_SECT_GONE)
			continue;

		if (dirent_get_clst(fs, &n->dir) == clst)
			return n;
	}

	return NULL;
}

static struct f_inode *inode_lookup(struct fatfs *fs,
	struct d_info *di)
{
	/* the root entry is synthetic, it has no sector of its own */
	if (di->dir == &fs->root)
		return inode_by_entry(fs, DIR_SECT_ROOT, 0, di->dir);

	return inode_by_entry(fs, di->sect, di->offset, di->dir);
}

/*
 * The inode that describes the entry the walk stands on. The chain is asked
 * first: a renamed file keeps its clusters, so an open fd is found there even
 * when the entry it cached has moved.
 */
static struct f_inode *inode_of_entry(struct fatfs *fs, struct d_info *di)
{
	int chain = dirent_get_clst(fs, di->dir);
	struct f_inode *inode = NULL;

	if (chain != 0)
		inode = inode_by_clst(fs, chain);

	return inode ? inode : inode_lookup(fs, di);
}

/*
 * Free the clusters a directory no longer needs at its tail, after the name at
 * @name_off went away: only the last cluster may go, because entries are
 * addressed by their offset in the chain.
 */
static void dir_clst_trim(struct fatfs *fs,
	int dir_clst, int name_off)
{
	struct ldirenty *ldir = NULL;
	uint8_t *win = NULL;
	int num = fs->cbytes / sizeof(struct ldirenty), n = 0;
	int prev = dir_clst, clst = 0, next = 0;
	off_t off = rounddown(name_off, fs->cbytes);
	struct f_inode *inode = NULL;

	if ((prev == 0) && (fs->fmt == FAT32))
		prev = fs->dirbase;

	if (!invalid_clst(prev)) {
		inode = inode_by_clst(fs, prev);
		if (inode) {
			/*
			 * The directory is open: it still holds the entries
			 * these clusters carry, so its last close trims.
			 */
			inode->free_name = true;
			return;
		}
	}

	while (off > fs->cbytes) {
		prev = fatent_get(fs, prev);
		off -= fs->cbytes;
	}

	clst = fatent_get(fs, prev);
	if (invalid_clst(clst))
		return;

	while (!invalid_clst(clst)) {
		win = clst_win_get(fs, clst);
		if (!win)
			break;

		ldir = (struct ldirenty *)win;
		for (n = 0; n < num; n++) {
			if (ldir->ord && (ldir->ord != DIRENT_DELETED))
				break;
			ldir++;
		}

		next = fatent_get(fs, clst);

		/*
		 * Only the cluster that ends the chain may go: an entry is
		 * addressed by its offset in the chain, so one taken from the
		 * middle moves every entry behind it down a cluster and the
		 * offsets the open files cached would name other entries. A
		 * FAT that cannot answer is not an end either.
		 */
		if ((n == num) && (next >= 0) && invalid_clst(next)) {
			memset(win, 0, fs->cbytes);
			inode_forget_clst(fs, clst);
			clst_win_write(fs);
			fatent_set(fs, prev, next, false);
			fatent_set(fs, clst, 0, false);
			FMSG("prev %d, curr %d, next %d\n", prev, clst, next);
			free_clst_hint(fs, 1);
		} else {
			prev = clst;
		}

		clst = next;
	}
}

static int inode_can_open(struct fatfs *fs,
	struct d_info *di)
{
	struct f_inode *inode = inode_lookup(fs, di);

	/* check the cached inode list */
	if (inode) {
		if (inode->unlink)
			return -ENOENT;

		if (inode->refc + 1 == INODE_MAX_REFC)
			return -EMFILE;
	}

	return 0;
}

/* a fresh inode: nothing describes this name yet, not even the media */
static struct f_inode *inode_create(void)
{
	struct f_inode *inode = kzalloc(sizeof(struct f_inode));

	if (inode) {
		INIT_LIST_HEAD(&inode->files);
		INIT_LIST_HEAD(&inode->node);
	}

	return inode;
}

/* the cached inode of a live entry, or a fresh one for the first open */
static struct f_inode *inode_get(struct fatfs *fs,
	struct d_info *di)
{
	struct f_inode *inode = inode_lookup(fs, di);

	return inode ? inode : inode_create();
}

/*
 * Drop one reference. The last one frees the inode, and with it the chain it
 * still owned: a file that was unlinked, or the clusters that held its name.
 */
static void inode_put(struct fatfs *fs, struct f_inode *inode)
{
	if (--inode->refc > 0)
		return;

	list_del(&inode->node);

	if (inode->unlink) /* the file is gone: its clusters go */
		clst_free(fs, inode->sclst, 0);

	if (inode->free_name) /* the name is gone: its clusters go */
		dir_clst_trim(fs, inode->sclst, 0);

	kfree(inode);
}

/*
 * Attach the open file to its inode: the first open copies the entry it was
 * read from, later opens share that copy.
 */
static void file_attach(struct d_info *di, struct f_info *fi)
{
	struct fatfs *fs = di->fs;
	struct f_inode *inode = fi->inode;

	fi->fs = fs;
	fi->offset = 0;

	if (inode->refc == 0) {
		memcpy(&inode->dir, di->dir, sizeof(inode->dir));
		inode->dir_sect = DIR_SECT_ROOT;
		inode->dir_off = 0;
		if (di->dir != &fs->root) {
			inode->dir_sect = di->sect;
			inode->dir_off = di->offset;
		}
	}

	inode->refc++;
	inode->sclst = dirent_get_clst(fs, di->dir);
	fi->clst = inode->sclst;

	list_add_tail(&fi->node, &inode->files);
	if (list_empty(&inode->node))
		list_add_tail(&inode->node, &fs->inodes);
}

/* the open file lets go of its inode */
static void file_detach(struct fatfs *fs, struct f_info *fi)
{
	list_del(&fi->node);

	inode_put(fs, fi->inode);
}

/* free the clusters the entry no longer reaches after a truncate */
static void clst_truncate(struct f_info *fi)
{
	int clst = fi->inode->sclst;
	struct fatfs *fs = fi->fs;
	off_t off = fi->inode->dir.filesize;

	if (off == 0) {
		if (clst != 0) {
			/* forget the chain before it is freed, not after */
			dirent_set_clst(fs, &fi->inode->dir, 0);
			fi->inode->sclst = 0;
			inode_stage(fs, fi->inode);
			/* the entry still names the chain, leave it */
			if (dir_win_flush(fs) != 0)
				return;
			clst_free(fs, clst, 0);
		}
		return;
	}

	if (clst == 0)
		return;

	while (off > (off_t)fs->cbytes) {
		off -= fs->cbytes;
		clst = fatent_get(fs, clst);
		if (invalid_clst(clst))
			return;
	}

	clst_free(fs, fatent_get(fs, clst), clst);
}

/*
 * Grow the chain until it covers @off, leaving @fi->clst and @fi->offset on the
 * cluster that holds it. Returns 0 or a negative errno.
 */
static int clst_extend(struct f_info *fi, off_t off)
{
	int clst = 0;
	struct fatfs *fs = fi->fs;
	struct direnty *dir = &fi->inode->dir;
	off_t seek = 0, end = 0;

	if (off <= (off_t)dir->filesize)
		return 0;

	end = roundup(dir->filesize, (uint32_t)fs->cbytes);

	if ((off > end) && !clst_enough(fs, roundup(off - end,
		(off_t)fs->cbytes) / fs->cbytes))
		return -ENOSPC;

	if (fi->inode->sclst == 0) {
		clst = clst_next(fs, 0, true, NULL);
		if (clst < 0)
			return clst;
		fi->inode->sclst = clst;
		fi->clst = clst;
		dirent_set_clst(fs, dir, clst);
	}

	fi->offset = 0;
	fi->clst = fi->inode->sclst;
	clst = fi->clst;
	while (off != 0) {
		seek = min((off_t)fs->cbytes, off);
		off -= seek;
		fi->offset += seek;

		if (off != 0 && (fi->offset % fs->cbytes == 0)) {
			clst = clst_next(fs, clst, true, NULL);
			if (clst < 0)
				return clst;
			fi->clst = clst;
		}
	}

	return 0;
}

/*
 * Step the walk on to the next entry. Moving past the last entry of a sector
 * follows the chain, and with @grow a directory that ends there gets a cluster
 * more instead of running out.
 */
static struct ldirenty *dirent_next(struct d_info *di, bool grow)
{
	int off = di->offset, clst = 0;
	struct ldirenty *ldir = di->ldir;
	struct fatfs *fs = di->fs;

	ldir++;

	off += sizeof(struct ldirenty);

	/* an entry boundary: the sector may end here too */
	if (off % fs->ssize == 0) {
		/*
		 * Follow the chain first: a directory that ends on the last
		 * cluster of the volume has no sector after it.
		 */
		if (di->clst != 0 && ((off & (fs->cbytes - 1)) == 0)) {
			clst = fatent_get(fs, di->clst);
			if (invalid_clst(clst)) {
				if (!grow)
					return NULL;
				clst = clst_next(fs, di->clst, true, NULL);
				if (clst < 0)
					return NULL;
			}
			di->clst = clst;
			di->sect = clst2sect(fs, clst);

			FMSG("fatent_get clst %d sect %d\n", di->clst, di->sect);
		} else {
			/* FAT12/16 caps the root directory entries */
			if ((di->clst == 0) && invalid_rootdir(off))
				return NULL;
			di->sect++;
		}

		ldir = (struct ldirenty *)dir_win_get(fs, di->sect);
		if (!ldir)
			return NULL;
	}

	di->offset = off;
	di->ldir = ldir;
	di->dir = (struct direnty *)ldir;
	return ldir;
}

/*
 * Position the walk at @offset, counted from the start of the directory
 * chain @di->sclst names.
 */
static struct ldirenty *dirent_seek(struct d_info *di, off_t offset)
{
	uint8_t *win = NULL;
	struct ldirenty *ldir = NULL;
	struct fatfs *fs = di->fs;
	off_t clst = 0, sect = 0, off = offset;

	if (offset < 0)
		return NULL;

	if (di->sclst == 0) {
		if (fs->fmt != FAT32) {
			clst = 0;
			sect = fs->dirbase;
		} else {
			clst = fs->dirbase;
			if (invalid_clst(clst))
				return NULL;
			sect = clst2sect(fs, clst);
		}
	} else {
		clst = di->sclst;

		/*
		 * The chain is gone: nothing left to read, and clst2sect()
		 * would turn its error into a sector.
		 */
		if (invalid_clst(clst))
			return NULL;

		sect = clst2sect(fs, clst);
	}

	/* FAT12/16 caps the root directory entries */
	if ((clst == 0) && invalid_rootdir(off))
		return NULL;

	if (off != 0 && clst != 0) {
		while (off >= fs->cbytes) {
			clst = fatent_get(fs, clst);
			if (invalid_clst(clst))
				return NULL;
			off -= fs->cbytes;
		}
		sect = clst2sect(fs, clst);
		if (sect < 0)
			return NULL;
	}

	sect += off / fs->ssize;

	win = dir_win_get(fs, sect);
	if (!win)
		return NULL;

	win += off % fs->ssize;
	ldir = (struct ldirenty *)win;

	FMSG("clst %ld off 0x%lx -- sect %ld + 0x%lx\n", clst, offset,
		sect, offset & (fs->ssize - 1));

	di->clst = clst;
	di->sect = sect;
	di->offset = offset;
	di->ldir = ldir;
	di->dir = (struct direnty *)ldir;

	return ldir;
}

/* look @di->lfn up in the directory the walk starts at */
static int dir_lookup(struct d_info *di)
{
	int ord = -1, sum = -1;
	uint8_t attr = 0, c = 0;
	struct ldirenty *ldir = NULL;

	FMSG("finding lfn %s sfn %s fnflag 0x%x @ sclst %d off 0x%x\n",
		di->lfn, di->sfn, di->fn_flag, di->sclst, di->offset);

	/* the empty name is the root: it has no entry to read */
	if (di->fn_size == 0) {
		if (di->sclst != 0 || di->offset != 0)
			return -ENOENT;
		di->dir = &di->fs->root;
		return 0;
	}

	ldir = dirent_seek(di, 0);
	if (!ldir)
		return fs_volume_take_err(di->fs->vol, -ENOENT);

	do {
		/* a zero ordinal ends the directory */
		c = ldir->ord;
		if (c == 0)
			return -ENOENT;

		attr = ldir->attr & ATTR_MASK;
		if (c != DIRENT_DELETED) {
			if (attr == ATTR_LFN) {
				/* 0x40: this is the last chunk of a name */
				if (di->fn_flag & FN_IS_LFN) {
					if (c & LAST_LONG_ENTRY) {
						di->fn_start = di->offset;
						sum = ldir->checksum;
						ord = c & LFN_ENTRY_MASK;
						c = ord;
					}

					if ((c == ord) && (sum == ldir->checksum)
						 && (lfncmp(ldir, di->lfn) == 0))
						ord -= 1;
					else
						ord = -1;
				}
			} else if (attr == ATTR_VOL) {
				/* the volume label is not a file */
				ord = -1;
			} else {
				if ((ord == 0) && (sum == sfnsum(di->dir->name))) {
					FMSG("LFN matched sclst = %d off=0x%x\n",
						di->sclst, di->offset);
					return 0;
				} else if (!(di->fn_flag & FN_IS_LFN) && (ord < 0) &&
					!memcmp(di->dir->name, di->sfn, FAT_MAX_SFN)) {
					FMSG("SFN matched sclst = %d off=0x%x\n",
						di->sclst, di->offset);
					di->fn_start = di->offset;
					return 0;
				}

				ord = -1;
			}
		} else {
			ord = -1;
		}
	} while ((ldir = dirent_next(di, false)) != NULL);

	return fs_volume_take_err(di->fs->vol, -ENOENT);
}

/* do two walks stand on the same entry? */
static bool same_entry(struct d_info *a, struct d_info *b)
{
	if (a->dir && b->dir &&
		(a->dir == &a->fs->root || b->dir == &b->fs->root))
		return a->dir == b->dir;

	return (a->sclst == b->sclst) && (a->sect == b->sect) &&
		(a->offset == b->offset);
}

/*
 * Walk @p from where @di stands, refusing the entry @exclusion names: a
 * directory cannot be renamed into itself. Leaves @di on the last component.
 */
static int follow_path_exclusion(struct d_info *di,
	const char *p, struct d_info *exclusion)
{
	int len = 0, ret = -ENOENT;

	while (*p == '/')
		p++;

	for (;;) {
		if (*p && *p != '/') {
			di->lfn[len++] = *p++;
			if ((len == FAT_MAX_LFN) &&
				(*p != '/') && (*p)) {
				ret = -ENAMETOOLONG;
				break;
			}
		} else {
			di->lfn[len] = 0;
			di->fn_size = len;
			di->fn_flag = 0;
			di->fn_case = 0;
			/* a trailing '/' or an empty name means a directory */
			di->directory = ((*p && (*p++ == '/')) || (len == 0))
							? PATH_DIR : PATH_FILE;
			lfn2sfn(di);
			ret = dir_lookup(di);
			if (ret != 0) {
				if (*p != '\0')
					di->abort = true;
				FMSG("%s not exist\n\n", di->lfn);
				break;
			} else if (exclusion && same_entry(di, exclusion)) {
				ret = -EINVAL;
				break;
			}

			while (*p == '/')
				p++;

			if (*p == '\0')
				break;

			di->sclst = dirent_get_clst(di->fs, di->dir);
			len = 0;
		}
	}

	return ret;
}

static inline int follow_path(struct d_info *di, const char *p)
{
	return follow_path_exclusion(di, p, NULL);
}

/*
 * Give @di->sfn a number of its own: a long name needs a short alias, and the
 * first one the directory does not have yet wins.
 */
static int sfn_add_num(struct d_info *di)
{
	int sfn_i = 0, seq_i = 0, i = 0, num = 0, ret = -1;
	uint8_t c = 0, seq_c[FAT_SFN_NAME];

	if ((di->fn_flag & FN_IS_LFN) == 0)
		return 0;

	/* look the short name up, not the long one */
	di->fn_flag &= ~FN_IS_LFN;
	for (i = 1; i < 1000; i++) {
		num = i;
		sfn_i = 0;
		seq_i = FAT_SFN_NAME - 1;
		do {
			c = (num % 10) + '0';
			seq_c[seq_i--] = c;
			num /= 10;
		} while (num != 0);
		seq_c[seq_i] = '~';

		while ((sfn_i < seq_i) && (di->sfn[sfn_i] != ' '))
			sfn_i++;

		while (sfn_i < FAT_SFN_NAME)
			di->sfn[sfn_i++] = (seq_i < FAT_SFN_NAME) ? seq_c[seq_i++] : ' ';

		ret = dir_lookup(di);
		/* a name that is taken gets the next number */
		if (ret == 0)
			continue;

		/* a scan that failed is not a free name */
		if (ret != -ENOENT)
			break;

		ret = 0;
		break;
	}
	/* the long name has to be stored along with it again */
	di->fn_flag |= FN_IS_LFN;

	/* every number is taken */
	if (i == 1000)
		return -ENOSPC;

	return ret;
}

/*
 * How many entries the name in @di needs: its chunks, plus the short entry;
 * a name that fits 8.3 needs that one entry alone.
 */
static inline int sfn_entries(const struct d_info *di)
{
	int chunks = (di->fn_size + LDIR_NAME_BYTES - 1) / LDIR_NAME_BYTES;

	return (di->fn_flag & FN_IS_LFN) ? chunks + 1 : 1;
}

/* write chunk @ord of @lfn, checked against @sum, into @ldir */
static void lfnfill(struct ldirenty *ldir, const char *lfn,
	uint8_t ord, uint8_t sum)
{
	uint16_t c = 0, lfn_i = 0, n = 0;

	ldir->attr = ATTR_LFN;
	ldir->checksum = sum;
	ldir->reserved = 0;
	ldir->mbz = 0;

	lfn_i = (ord - 1) * LDIR_NAME_BYTES;

	do {
		if (c != 0xFFFF)
			c = lfn[lfn_i++];

		store16h(c, (uint8_t *)ldir + lfnoff[n]);

		if (c == 0)
			c = 0xFFFF;
	} while (++n < LDIR_NAME_BYTES);

	if (c == 0xFFFF || lfn[lfn_i] == 0)
		ord |= LAST_LONG_ENTRY;

	ldir->ord = ord;
}

/*
 * Reserve entries for the name in the parent directory: as many as it needs,
 * its LFN chunks and its short entry, and all of them next to each other. The
 * directory grows by a cluster when they would have to start past its end.
 * Nothing is written here: the walk is left on the last entry reserved, and
 * dirent_write() fills them from there backwards.
 */
static int dirent_alloc(struct d_info *di)
{
	struct ldirenty *ldir = NULL;
	int need = sfn_entries(di), found = 0;

	ldir = dirent_seek(di, 0);
	if (ldir) {
		do {
			bool unused = (ldir->ord == 0) ||
				(ldir->ord == DIRENT_DELETED);

			/* an entry in use restarts the count */
			found = unused ? found + 1 : 0;
		} while ((found != need) &&
			 ((ldir = dirent_next(di, true)) != NULL));
	}

	/* a full directory is ENOSPC, a scan that failed is not */
	return (found == need) ? 0 : fs_volume_take_err(di->fs->vol, -ENOSPC);
}

/* mark the entries the name was allotted as deleted */
static int dirent_remove(struct d_info *di)
{
	off_t start = di->fn_start;
	off_t end = di->offset;
	struct ldirenty *ldir = NULL;
	int ret = 0;

	FMSG("sclst %d start 0x%lx end 0x%lx\n",
		di->sclst, start, end + sizeof(*ldir));

	ldir = dirent_seek(di, start);
	if (!ldir)
		return fs_volume_take_err(di->fs->vol, -EIO);

	/*
	 * The entries the name was allotted: the LFN chunks first, then the
	 * entry that owns them. The walk has to reach @end before the name
	 * counts as gone.
	 */
	for (;;) {
		memset(ldir, 0, sizeof(struct ldirenty));
		ldir->ord = DIRENT_DELETED;
		/* the next entry may land in another sector */
		dir_win_dirty(di->fs);

		if (start >= end)
			break;

		ldir = dirent_next(di, false);
		start += sizeof(struct ldirenty);

		/* half a name is worse than an entry that has to be retried */
		if (!ldir)
			return fs_volume_take_err(di->fs->vol, -EIO);
	}

	/*
	 * The name goes before its clusters: a reset in between loses clusters
	 * instead of leaving an entry that points at a freed chain.
	 */
	ret = dir_win_flush(di->fs);
	if (ret != 0)
		return ret;

	dir_clst_trim(di->fs, di->sclst, di->fn_start);

	return 0;
}

/* the current time as FAT keeps it: a date word, a time word */
static void fat_update_time(uint16_t *date, uint16_t *time)
{
	time_t now = 0;
	struct tm tm;

	get_systime(&now, NULL);
	time2date(now, &tm);

	/* the year counts from 1980 and the month from one */
	if (date)
		*date = ((tm.tm_year - 80) << 9) | ((tm.tm_mon + 1) << 5) |
			tm.tm_mday;
	if (time)
		*time = (tm.tm_hour << 11) | (tm.tm_min << 5) | (tm.tm_sec / 2);
}

/* write the name the walk was allotted into the entries dirent_alloc() found */
static int dirent_write(struct d_info *di)
{
	struct direnty *dir = NULL;
	struct ldirenty *ldir = NULL;
	uint8_t sum = 0;
	int num = sfn_entries(di);

	/* the entries start at the name's first chunk, which has to exist */
	ldir = dirent_seek(di, di->offset - (num - 1)
		* sizeof(struct ldirenty));
	if (!ldir)
		return fs_volume_take_err(di->fs->vol, -EIO);

	sum = sfnsum(di->sfn);

	while (ldir && --num != 0) {
		lfnfill(ldir, di->lfn, num, sum);
		/* the next entry may land in another sector */
		dir_win_dirty(di->fs);
		ldir = dirent_next(di, false);
	}

	/* and the walk has to reach the entry the name was allotted */
	if (!ldir)
		return fs_volume_take_err(di->fs->vol, -EIO);

	dir = (struct direnty *)ldir;
	memset(dir, 0, sizeof(struct direnty));
	memcpy(dir->name, di->sfn, sizeof(dir->name));
	memcpy(dir->ext, &di->sfn[sizeof(dir->name)], sizeof(dir->ext));
	fat_update_time(&dir->cdate, &dir->ctime);
	dir->time = dir->ctime;
	dir->date = dir->cdate;
	dir->adate = dir->cdate;
	dir->ntres = di->fn_case;
	dir->attr = di->directory ? ATTR_DIR : ATTR_ARC;
	if ((di->mode & 0200) == 0)
		dir->attr |= ATTR_RO;

	dir_win_dirty(di->fs);

	return 0;
}

/* write the "." and ".." entries a new directory starts with */
static int dir_write_dots(struct d_info *di, int clst)
{
	struct fatfs *fs = di->fs;
	struct direnty *dir = NULL;
	int ret = 0;

	dir = (struct direnty *)clst_win_get(fs, clst);
	if (!dir)
		return fs_volume_take_err(fs->vol, -EIO);

	memset(dir, 0, sizeof(struct direnty));
	memset(dir->name, ' ', FAT_MAX_SFN);
	dir->name[0] = '.';
	dir->attr = ATTR_DIR;
	if ((di->mode & 0200) == 0)
		dir->attr |= ATTR_RO;
	fat_update_time(&dir->cdate, &dir->ctime);
	dir->date = dir->cdate;
	dir->time = dir->ctime;
	dir->adate = dir->cdate;
	dirent_set_clst(fs, dir, clst);

	dir++;
	memcpy(dir, dir - 1, sizeof(struct direnty));
	dir->name[1] = '.';
	dirent_set_clst(fs, dir, di->sclst);
	ret = clst_win_write(fs);

	/* the window may have moved since: stage the entry again */
	dirent_stage(fs, di->sect, di->offset, di->dir);

	return ret;
}

/*
 * Create the entry @di names in its parent directory: the name, and for a
 * directory the cluster that describes itself.
 */
static int dirent_register(struct d_info *di)
{
	int clst = 0;
	struct fatfs *fs = di->fs;
	int ret = sfn_add_num(di);

	if (ret != 0)
		return ret;

	/* a directory needs the cluster its entries live in */
	if (di->directory & PATH_MKDIR) {
		clst = clst_next(fs, 0, true, NULL);
		if (clst < 0) {
			FMSG("clst_next failed\n");
			return clst;
		}
	}

	/* the entries the name needs in the parent directory */
	ret = dirent_alloc(di);
	if (ret != 0) {
		clst_free(fs, clst, 0);
		FMSG("no room for the name %d\n", ret);
		return ret;
	}
	/* then the name itself into them */
	ret = dirent_write(di);
	if (ret != 0) {
		/* nothing names the new cluster, so it cannot stay allocated */
		clst_free(fs, clst, 0);
		return ret;
	}

	/* link the cluster into the entry, then write its dots */
	if (di->directory & PATH_MKDIR) {
		/* the entry names its cluster before the cluster describes
		 * itself: a failed write below leaves an empty directory rather
		 * than a start of 0, which dirent_seek() reads as the root */
		dirent_set_clst(fs, di->dir, clst);
		ret = dir_write_dots(di, clst);
		if (ret != 0)
			return ret;
	}

	/* the entry goes out after the dots it points at, and the FAT first,
	 * see dir_win_flush() */
	return dir_win_flush(fs);
}

/*
 * Read the name the walk stands on: its length in bytes, 0 at the end of the
 * table, negative on a failure the caller has to tell from the end.
 */
static int dir_read_name(struct d_info *di)
{
	int cnt = 0, ret = 0;
	int ord = -1, sum = -1;
	uint8_t attr = 0, c = 0;
	struct ldirenty *ldir = NULL;

	ldir = dirent_seek(di, di->offset);
	if (!ldir)
		return fs_volume_take_err(di->fs->vol, -ENOENT);

	do {
		/* a zero ordinal ends the directory */
		c = ldir->ord;
		if (c == 0)
			return -ENOENT;

		attr = ldir->attr & ATTR_MASK;
		if (c != DIRENT_DELETED && c != '.') {
			if (attr == ATTR_LFN) {
				/* 0x40: this is the last chunk of a name */
				if (c & LAST_LONG_ENTRY) {
					sum = ldir->checksum;
					ord = c & LFN_ENTRY_MASK;
					c = ord;
					cnt = 0;
				}

				FMSG("ret=%d, ord=%d, c=%d, sum=%d,lsum=%d, clst %d off 0x%x\n",
					ret, ord, c, sum, ldir->checksum, di->clst, di->offset);

				if ((c == ord) && (sum == ldir->checksum)) {
					ret = lfnget(ldir, di->lfn);
					if (ret > 0) {
						cnt += ret;
						ord -= 1;
					} else
						ord = -1;
				} else
					ord = -1;
			} else if (attr == ATTR_VOL) {
				/* a volume label is not a file */
				ord = -1;
			} else {
				FMSG("ord=%d, sum=%d,dsum=%d, clst %d off 0x%x\n",
						ord, sum, sfnsum(di->dir->name),
						di->clst, di->offset);
				if ((ord == 0) && (sum == sfnsum(di->dir->name)))
					return cnt;
				if (ord < 0)
					return sfnget(di->dir, di->lfn);
				ord = -1;
			}
		} else {
			ord = -1;
		}
	} while ((ldir = dirent_next(di, false)) != NULL);

	/* a scan that failed is not the end of the table */
	return fs_volume_take_err(di->fs->vol, -ENOENT);
}

/*
 * Move the position of an fd. @fi->clst follows the chain to the cluster that
 * holds the last byte before the new offset, the head when the offset is 0,
 * and stays where it is when the offset is past the end; @fi->offset is the
 * new position.
 */
static off_t file_seek(struct f_info *fi, off_t off, int whence)
{
	struct fatfs *fs = fi->fs;
	struct direnty *dir = &fi->inode->dir;
	off_t ret = -1;
	off_t seek = 0;
	int clst = 0;

	/*
	 * A position is a 32-bit size on the disk: a move of more than that
	 * cannot land on one, and the sum below has to stay inside off_t.
	 */
	if ((off > FAT_MAX_FSIZE) || (off < -FAT_MAX_FSIZE))
		return -EFBIG;

	if (whence == SEEK_CUR)
		off += fi->offset;
	else if (whence == SEEK_END)
		off += dir->filesize;
	else if (whence != SEEK_SET)
		return -EINVAL;

	if (off < 0)
		return -EINVAL;

	/* a position past the size field is not one of this file */
	if (off > FAT_MAX_FSIZE)
		return -EFBIG;

	if (off > (off_t)dir->filesize) {
		fi->offset = off;
		return off;
	}

	/* Below EOF, walk the chain so @clst follows @offset. */
	fi->offset = 0;
	fi->clst = fi->inode->sclst;
	clst = fi->clst;

	while (off != 0) {
		seek = min((off_t)fs->cbytes, off);
		off -= seek;
		fi->offset += seek;

		if (off != 0 && (fi->offset % fs->cbytes == 0)) {
			clst = fatent_get(fs, clst);
			/* a chain end is a position, a failed read is not */
			if (clst < 0) {
				ret = clst;
				goto out;
			}
			if (invalid_clst(clst)) {
				ret = fi->offset;
				goto out;
			}
			fi->clst = clst;
		}
	}

	ret = fi->offset;

out:
	return ret;
}

/*
 * Point an fd at the cluster that holds its offset; the offset outlives a
 * truncate and the chain may have grown since. A chain that cannot reach
 * it is an error, not a position to read or write at.
 */
static int file_locate_clst(struct f_info *fi)
{
	off_t pos = 0;

	if (fi->offset == 0) {
		fi->clst = fi->inode->sclst;
		return 0;
	}

	if (fi->clst != 0)
		return 0;

	pos = file_seek(fi, fi->offset, SEEK_SET);

	return (pos < 0) ? (int)pos : 0;
}

/* O_APPEND: the write goes to the end of the file, wherever the fd was */
static int file_append(struct f_info *fi)
{
	off_t end = fi->inode->dir.filesize;

	/* the position already is the end: nothing to walk */
	if ((fi->offset == end) && (fi->clst != 0))
		return 0;

	/*
	 * A seek to the end finds the cluster that holds it, and a chain that
	 * stops short of it is a broken file, not a position to write at.
	 */
	if (file_seek(fi, end, SEEK_SET) != end)
		return fs_volume_take_err(fi->fs->vol, -EIO);

	return 0;
}

/* O_TRUNC on open: the chain goes, the entry says the file is empty */
static int file_truncate(struct f_info *fi)
{
	struct fatfs *fs = fi->fs;
	int ret = 0;

	if (fi->inode->dir.filesize != 0) {
		struct direnty *dir = &fi->inode->dir;
		struct f_info *tmp = NULL;
		int sclst = fi->inode->sclst;

		dir->filesize = 0;
		fat_update_time(&dir->date, &dir->time);
		dir->cdate = dir->date;
		dir->ctime = dir->time;
		dirent_set_clst(fs, dir, 0);
		fi->inode->sclst = 0;
		fi->clst = 0;
		fi->offset = 0;

		list_for_each_entry(tmp, &fi->inode->files, node)
			tmp->clst = 0;

		/* the empty file is on the media before its chain is freed */
		inode_stage(fs, fi->inode);
		ret = dir_win_flush(fs);
		if (ret != 0)
			return ret;

		clst_free(fs, sclst, 0);
	}

	return 0;
}

static int file_create(struct file *f,
	struct d_info *di, struct f_info *fi, mode_t mode)
{
	int ret = -EPERM;
	int flags = f->flags;

	if ((flags & O_CREAT) == 0)
		return -ENOENT;

	if (di->directory)
		return -EISDIR;

	if (flags & O_DIRECTORY)
		return -ENOTDIR;

	di->mode = mode;

	/* a new entry gets a new inode: a cached one describes another name */
	fi->inode = inode_create();
	if (!fi->inode)
		return -ENOMEM;

	ret = dirent_register(di);
	if (ret != 0) {
		kfree(fi->inode);
		return ret;
	}

	file_attach(di, fi);

	return 0;
}

static int file_open(struct file *f,
	struct d_info *di, struct f_info *fi)
{
	int ret = -EPERM;
	int flags = f->flags;
	int wrflag = flags & O_ACCMODE;
	struct direnty *dir = di->dir;

	/* the entry is there, so a create that wanted it gone has failed */
	if (flags & O_EXCL)
		return -EEXIST;

	if (dir->attr & ATTR_DIR) {
		/* a directory is opened as it is: no write, no truncate */
		if (flags & (O_ACCMODE | O_CREAT | O_TRUNC | O_APPEND))
			return -EISDIR;

		f->flags |= O_DIRECTORY;
	} else if (di->directory || (flags & O_DIRECTORY))
		return -ENOTDIR;

	if (wrflag && (dir->attr & ATTR_RO))
		return -EACCES;

	ret = inode_can_open(di->fs, di);
	if (ret != 0)
		return ret;

	fi->inode = inode_get(di->fs, di);
	if (!fi->inode)
		return -ENOMEM;

	file_attach(di, fi);

	if (wrflag && (flags & O_TRUNC)) {
		ret = file_truncate(fi);
		if (ret != 0) {
			file_detach(di->fs, fi);
			return ret;
		}
	}

	return 0;
}

static int fat_open(struct file *f, mode_t mode, void *arg)
{
	int ret = -1;
	struct fatfs *fs = file2fatfs(f);
	struct d_info _di, *di = &_di;
	struct f_info *fi = NULL;

	fi = kzalloc(sizeof(struct f_info));
	if (!fi)
		return -ENOMEM;

	memset(di, 0, sizeof(struct d_info));

	INIT_LIST_HEAD(&fi->node);

	lock_fatfs(fs);
	di->fs = fs;
	ret = follow_path(di, f->path);

	if (di->abort || (ret == -ENAMETOOLONG))
		goto out;

	if (ret == 0)
		ret = file_open(f, di, fi);
	else if (ret == -ENOENT)
		ret = file_create(f, di, fi, mode);

	/* the private data is only there for an open that succeeded */
	if (ret == 0)
		f->priv = fi;

out:
	unlock_fatfs(fs);
	if (ret != 0)
		kfree(fi);
	return ret;
}

static int fat_close(struct file *f)
{
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);
	int ret = 0;

	lock_fatfs(fs);

	inode_stage(fs, fi->inode);

	/*
	 * The order is the one a crash can be read back in: the clusters were
	 * written as they were filled, the chain that reaches them goes next,
	 * and the entry that names the chain and its size goes last. A crash
	 * between two of these then leaves a chain at least as long as the
	 * size says, which reads back as the bytes that did reach the media,
	 * never as a file that asks for clusters its chain does not have.
	 */
	fat_win_release(fs);

	/* Every cluster write put its own sectors out: only drop the window. */
	clst_win_release(fs);

	dir_win_release(fs);

	file_detach(fs, fi);

	/* the last chance to report a write-back error: file_detach() may have
	 * added one */
	ret = fs_volume_take_err(fs->vol, 0);

	unlock_fatfs(fs);

	kfree(fi);

	return ret;
}

/* the body of fat_read(): the caller holds fs->lock */
static ssize_t __fat_read(struct file *f, void *buf, size_t cnt)
{
	const uint8_t *win = NULL;
	uint8_t *dst = buf;
	off_t rd_off = 0, clst = 0;
	size_t rd_bytes = 0, unalign = 0, remain = 0;
	int err = 0;
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);

	if (cnt == 0)
		return 0;

	/* the inode owns the chain; the fd state may be stale */
	err = file_locate_clst(fi);
	if (err != 0)
		goto out;

	if (fi->inode->dir.filesize <= (size_t)fi->offset)
		goto out;

	remain = min(cnt, (size_t)(fi->inode->dir.filesize - fi->offset));

	clst = fi->clst;
	while (remain) {
		unalign = fi->offset % fs->cbytes;

		if (fi->offset != 0 && unalign == 0) {
			clst = fatent_get(fs, clst);
			if (invalid_clst(clst)) {
				err = fs_volume_take_err(fs->vol, -EIO);
				goto out;
			}
			fi->clst = clst;
		}

		win = clst_win_get(fs, clst);
		if (!win) {
			err = fs_volume_take_err(fs->vol, -EIO);
			goto out;
		}

		rd_bytes = min((size_t)fs->cbytes - unalign, remain);
		if (copy_to_caller(dst + rd_off, win + unalign,
			rd_bytes) != 0) {
			err = -EFAULT;
			goto out;
		}

		FMSG("clst %d unalign %d\n", (int)clst, (int)unalign);

		remain -= rd_bytes;
		rd_off += rd_bytes;
		fi->offset += rd_bytes;
	}

out:
	/* a failure with nothing read is an error, not an empty file */
	if ((rd_off == 0) && (err != 0))
		rd_off = err;

	if (rd_off > 0)
		fat_update_time(&fi->inode->dir.adate, NULL);

	return rd_off;
}

static ssize_t fat_read(struct file *f, void *buf, size_t cnt)
{
	struct fatfs *fs = file2fatfs(f);
	ssize_t ret = 0;

	lock_fatfs(fs);
	ret = __fat_read(f, buf, cnt);
	unlock_fatfs(fs);

	return ret;
}

/*
 * A file that grew without its tail being written reads as zeros: 100 bytes
 * written, then ftruncate(fd, 256), and [100..255] has to read back as zeros.
 */
static int clear_cluster_tail(struct f_info *fi,
	off_t old_size, off_t new_end)
{
	struct fatfs *fs = fi->fs;
	off_t end = 0, until = 0, left = 0;
	size_t start = 0, zlen = 0;
	uint8_t *win = NULL;
	int clst = 0;

	if ((old_size <= 0) || (new_end <= old_size))
		return 0;

	start = old_size % fs->cbytes;
	if (start == 0)
		return 0;

	end = roundup(old_size, (size_t)fs->cbytes);
	until = new_end < end ? new_end : end;

	/* the cluster that holds @old_size */
	left = old_size;
	clst = fi->inode->sclst;
	while (left >= (off_t)fs->cbytes) {
		left -= (off_t)fs->cbytes;
		clst = fatent_get(fs, clst);
		if (invalid_clst(clst))
			return fs_volume_take_err(fs->vol, -EIO);
	}

	win = clst_win_get(fs, clst);
	if (!win)
		return fs_volume_take_err(fs->vol, -EIO);

	zlen = until - old_size;
	memset(win + start, 0, zlen);

	return clst_win_write_range(fs, start, zlen);
}

/*
 * The body of fat_write(): the caller holds fs->lock. @append asks for the
 * write to land at the end of the file, which O_APPEND wants.
 */
static ssize_t __fat_write(struct file *f, const void *buf, size_t cnt,
	bool append)
{
	ssize_t wr_off = 0;
	size_t wr_bytes = 0, unalign = 0;
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);
	const uint8_t *src = buf;
	uint8_t *win = NULL;
	int clst = 0, err = 0;
	off_t old_size = 0;
	bool fresh = false;

	if (cnt == 0)
		return 0;

	old_size = fi->inode->dir.filesize;

	if (append && (f->flags & O_APPEND)) {
		err = file_append(fi);
		if (err != 0)
			goto out;
	} else {
		err = file_locate_clst(fi);
		if (err != 0)
			goto out;
	}

	/*
	 * The size field is 32 bits wide: no write may go past the last
	 * byte it can name.
	 */
	if (fi->offset >= FAT_MAX_FSIZE) {
		err = -EFBIG;
		goto out;
	}

	if (cnt > (size_t)(FAT_MAX_FSIZE - fi->offset))
		cnt = (size_t)(FAT_MAX_FSIZE - fi->offset);

	if (fi->offset > old_size) {
		off_t target = fi->offset;

		err = clst_extend(fi, target);
		if (err != 0) {
			clst_truncate(fi);
			goto out;
		}

		err = clear_cluster_tail(fi, old_size, target);
		if (err != 0)
			goto out;
	}

	if (fi->inode->sclst == 0) {
		clst = clst_next(fs, 0, false, &fresh);
		if (clst < 0) {
			err = clst;
			goto out;
		}

		fi->inode->sclst = clst;
		fi->clst = clst;
		dirent_set_clst(fs, &fi->inode->dir, clst);
		inode_stage(fs, fi->inode);
	}

	clst = fi->clst;
	while (cnt != 0) {
		unalign = fi->offset % fs->cbytes;
		if (fi->offset != 0 && unalign == 0) {
			/*
			 * The chain may already reach the cluster this
			 * write enters: only a new cluster is ours to clear.
			 */
			clst = clst_next(fs, clst, false, &fresh);
			if (clst < 0) {
				err = clst;
				goto out;
			}
			fi->clst = clst;
		}

		wr_bytes = min((size_t)fs->cbytes - unalign, cnt);

		/*
		 * A cluster that was just taken holds nothing yet: its window
		 * needs no read, and whatever the write leaves is zeros.
		 */
		if (fresh) {
			win = clst_win_claim(fs, clst);
			if (win && (wr_bytes < (size_t)fs->cbytes))
				memset(win, 0, fs->cbytes);
		} else {
			win = clst_win_get(fs, clst);
		}
		if (!win) {
			err = fs_volume_take_err(fs->vol, -EIO);
			goto out;
		}

		if (copy_from_caller(win + unalign, src + wr_off,
			wr_bytes) != 0) {
			err = -EFAULT;
			goto out;
		}

		/* a new cluster goes out whole, any other just its sectors */
		if (fresh) {
			err = clst_win_write(fs);
			fresh = false;
		} else {
			err = clst_win_write_range(fs, unalign, wr_bytes);
		}
		if (err != 0)
			goto out;

		cnt -= wr_bytes;
		wr_off += wr_bytes;
		fi->offset += wr_bytes;
	}

out:
	if (wr_off == 0)
		wr_off = (err < 0) ? err : -ENOSPC;

	if (wr_off > 0) {
		if (fi->inode->dir.filesize < fi->offset)
			fi->inode->dir.filesize = fi->offset;
		fat_update_time(&fi->inode->dir.date, &fi->inode->dir.time);
		inode_stage(fs, fi->inode);
	}
	return wr_off;
}

static ssize_t fat_write(struct file *f, const void *buf, size_t cnt)
{
	struct fatfs *fs = file2fatfs(f);
	ssize_t ret = 0;

	lock_fatfs(fs);
	ret = __fat_write(f, buf, cnt, true);
	unlock_fatfs(fs);

	return ret;
}

/*
 * Positional read and write: from a temporary position, so the one shared
 * through dup() is left untouched.
 */
static ssize_t fat_io_at(struct file *f, void *buf, size_t cnt, off_t off,
	bool is_write)
{
	struct fatfs *fs = file2fatfs(f);
	struct f_info *fi = f->priv;
	off_t ret = 0;
	off_t saved_off = 0;
	int saved_clst = 0;

	lock_fatfs(fs);

	saved_off = fi->offset;
	saved_clst = fi->clst;

	ret = file_seek(fi, off, SEEK_SET);
	if (ret >= 0) {
		if (is_write)
			ret = __fat_write(f, buf, cnt, false);
		else
			ret = __fat_read(f, buf, cnt);
	}

	fi->offset = saved_off;
	fi->clst = saved_clst;

	unlock_fatfs(fs);

	return ret;
}

static ssize_t fat_pread(struct file *f, void *buf, size_t cnt, off_t off)
{
	return fat_io_at(f, buf, cnt, off, false);
}

static ssize_t fat_pwrite(struct file *f, const void *buf, size_t cnt,
	off_t off)
{
	return fat_io_at(f, (void *)buf, cnt, off, true);
}

static off_t dir_seek(struct f_info *fi, off_t off, int whence)
{
	if (whence != SEEK_SET)
		return -EINVAL;

	/*
	 * A directory position is a byte offset into a chain of entries, and
	 * readdir() carries it in an int: it has to stay inside what that
	 * holds, one entry back from the end so the walk can step over it.
	 */
	if ((off < 0) || (off > (off_t)INT_MAX - (off_t)sizeof(struct direnty)))
		return -EINVAL;

	if (off & (sizeof(struct direnty) - 1))
		return -EINVAL;

	fi->offset = off;

	return off;
}

static off_t fat_seek(struct file *f, off_t off, int whence)
{
	off_t ret = -1;
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);

	lock_fatfs(fs);

	if (fi->inode->dir.attr & ATTR_DIR)
		ret = dir_seek(fi, off, whence);
	else
		ret = file_seek(fi, off, whence);

	unlock_fatfs(fs);
	return ret;
}

/*
 * ftruncate: a shorter file lets its tail clusters go, and a longer one reads
 * the gap it leaves as zeros.
 */
static int fat_ftruncate(struct file *f, off_t length)
{
	int ret = 0, err = 0;
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);
	struct direnty *dir = NULL;
	off_t old_size = 0;

	/* the size field cannot name this length */
	if ((length < 0) || (length > FAT_MAX_FSIZE))
		return -EFBIG;

	lock_fatfs(fs);
	dir = &fi->inode->dir;
	old_size = dir->filesize;

	if (length <= dir->filesize) {
		struct f_info *tmp = NULL;

		dir->filesize = length;
		/* the smaller size is on the media before its clusters go */
		inode_stage(fs, fi->inode);
		ret = dir_win_flush(fs);
		if (ret != 0)
			goto out;
		clst_truncate(fi);

		list_for_each_entry(tmp, &fi->inode->files, node) {
			if (tmp->offset >= length)
				tmp->clst = 0;
		}
	} else {
		int saved_clst = fi->clst;
		off_t saved_off = fi->offset;

		ret = clst_extend(fi, length);
		fi->clst = saved_clst;
		fi->offset = saved_off;
		if (ret != 0) {
			/* the chain goes back to the size the entry names */
			clst_truncate(fi);
			goto out;
		}

		/* the gap reads as zeros before the size names it */
		err = clear_cluster_tail(fi, old_size, length);
		if (err != 0) {
			/* the old size stays: the gap is not zeroed */
			clst_truncate(fi);
			ret = err;
			goto out;
		}

		dir->filesize = length;
	}

	fat_update_time(&dir->date, &dir->time);
	dir->cdate = dir->date;
	dir->ctime = dir->time;
	inode_stage(fs, fi->inode);

out:
	unlock_fatfs(fs);
	return ret;
}

/* a FAT (date, time) pair as seconds; an access date has no time, pass 0 */
static time_t fat_to_time(uint16_t date, uint16_t time)
{
	return date2time(1980 + (date >> 9), (date >> 5) & 0x000F,
			date & 0x001F, time >> 11, (time >> 5) & 0x003F,
			(time & 0x001F) << 1);
}

static int fat_fstat(struct file *f, struct stat *st)
{
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);
	struct direnty *dir = NULL;

	lock_fatfs(fs);

	dir = &fi->inode->dir;
	st->st_size = dir->filesize;
	st->st_blksize = fs->ssize;

	if (dir->attr & ATTR_DIR) {
		st->st_mode = S_IFDIR;
		st->st_blocks = 1;
	} else {
		st->st_mode = S_IFREG;
		st->st_blocks = dir->filesize / fs->ssize;
		if (dir->filesize % fs->ssize)
			st->st_blocks++;
	}

	st->st_atime = fat_to_time(dir->adate, 0);
	st->st_mtime = fat_to_time(dir->date, dir->time);
	st->st_ctime = fat_to_time(dir->cdate, dir->ctime);

	unlock_fatfs(fs);
	return 0;
}

/* remove the file or directory the walk stands on, whatever holds it open */
static int file_dir_remove(struct d_info *di)
{
	struct f_inode *inode = NULL;
	struct f_info *fi = NULL;
	struct d_info _cdi, *cdi = &_cdi;
	struct direnty *dir = di->dir;
	int is_dir = dir->attr & ATTR_DIR;
	int ret = -1, chain = 0, free_chain = 0;

	/* the mount point cannot be removed */
	if (dir->attr & ATTR_VOL)
		return -EBUSY;

	/* what the entry names, and the inode that owns it if open */
	chain = dirent_get_clst(di->fs, dir);
	inode = inode_of_entry(di->fs, di);

	if (is_dir) {
		/* an empty directory answers -ENOENT at once */
		memset(cdi, 0, sizeof(struct d_info));
		cdi->fs = di->fs;
		cdi->offset = 0;
		cdi->sclst = chain;
		ret = dir_read_name(cdi);

		/* only the end of the table means the directory is empty */
		if (ret != -ENOENT)
			return (ret > 0) ? -ENOTEMPTY : ret;
	}

	/* A directory, or a file nobody has open, gives up the whole chain
	 * here from its head; an open file keeps it to its last close. */
	free_chain = (is_dir || !inode) ? chain : 0;

	/* Name first, chain second: a reset only leaks clusters. */
	ret = dirent_remove(di);

	/* the entry is still on the media, so the chain has to stay too */
	if (ret != 0)
		return ret;

	/* the name is gone from the media: the inode may let go of it */
	if (inode) {
		/* an entry that left the table is no inode's to write back */
		inode->dir_sect = DIR_SECT_GONE;

		if (is_dir) {
			list_for_each_entry(fi, &inode->files, node)
				fi->offset = 0;
			inode->sclst = -1;
		} else {
			inode->unlink = true;
		}
	}

	if (free_chain != 0)
		clst_free(di->fs, free_chain, 0);

	return 0;
}

static int fat_rename(struct file_system *pfs,
	const char *oldpath, const char *newpath)
{
	int ret = -1, chain = 0;
	uint8_t ntres = 0;
	struct f_inode *inode = NULL;
	struct direnty new_ent, old_ent;
	struct d_info _di, _ndi;
	struct d_info *di = &_di, *ndi = &_ndi;

	memset(di, 0, sizeof(struct d_info));
	memset(ndi, 0, sizeof(struct d_info));
	di->fs = pfs->priv;
	ndi->fs = di->fs;

	lock_fatfs(di->fs);
	ret = follow_path(di, oldpath);
	if (ret != 0)
		goto out;

	/* moving the window moves di->dir with it: take the entry first */
	memcpy(&old_ent, di->dir, sizeof(old_ent));

	/* the mount itself cannot be renamed */
	if (old_ent.attr & ATTR_VOL) {
		ret = -EBUSY;
		goto out;
	}

	if ((old_ent.attr & ATTR_DIR) &&
		(old_ent.attr & ATTR_RO)) {
		ret = -EACCES;
		goto out;
	}

	/* a target that cannot take the source is refused up front */
	ret = follow_path_exclusion(ndi, newpath, di);

	/*
	 * ndi->abort: the parent directory does not exist. Any other failure
	 * is not a name to create either; only "nothing there yet" goes on.
	 *
	 * -EINVAL is the new name landing on the entry being renamed, which
	 * is how the case of a name is changed: there is no other entry to
	 * remove, and the old name goes once the new one is in place.
	 */
	if (ndi->abort || ((ret != 0) && (ret != -ENOENT) && (ret != -EINVAL)))
		goto out;
	/* a file cannot be renamed over a path that ends in '/' */
	if (!(old_ent.attr & ATTR_DIR) && ndi->directory) {
		ret = -ENOTDIR;
		goto out;
	}

	if (ret == 0) {
		struct direnty *target_dir = ndi->dir;
		int is_dir = target_dir->attr & ATTR_DIR;

		/* POSIX keeps a file and a directory apart */
		if ((old_ent.attr & ATTR_DIR) != is_dir) {
			ret = is_dir ? -EISDIR : -ENOTDIR;
			goto out;
		}

		ret = file_dir_remove(ndi);
		if (ret != 0)
			goto out;

		/* removing the target may have moved di's offset */
		if (di->sclst == ndi->sclst) {
			memset(di, 0, sizeof(struct d_info));
			di->fs = ndi->fs;
			ret = follow_path(di, oldpath);
			if (ret != 0)
				goto out;
			memcpy(&old_ent, di->dir, sizeof(old_ent));
		}
	}

	if (old_ent.attr & ATTR_DIR)
		ndi->directory = PATH_DIR;

	ret = dirent_register(ndi);
	if (ret != 0)
		goto out;

	/* the entry the open files end up with: new name, old attributes */
	memcpy(&new_ent, ndi->dir, sizeof(struct direnty));
	ntres = new_ent.ntres;
	memcpy(&new_ent.attr, &old_ent.attr,
		sizeof(struct direnty) - FAT_MAX_SFN);
	/* the case flags describe the name, and the name is the new one */
	new_ent.ntres = ntres;
	fat_update_time(&new_ent.cdate, &new_ent.ctime);

	/* stage the new entry: the removal below flushes both */
	dirent_stage(di->fs, ndi->sect, ndi->offset, &new_ent);

	/* open fds follow the chain, not the slot it sits in */
	chain = dirent_get_clst(di->fs, &old_ent);
	inode = chain ? inode_by_clst(di->fs, chain) : NULL;
	if (!inode)
		inode = inode_by_entry(di->fs, di->sect, di->offset, &old_ent);
	if (inode) {
		memcpy(&inode->dir, &new_ent, sizeof(struct direnty));
		inode->dir_sect = ndi->sect;
		inode->dir_off = ndi->offset;
	}

	/* the removal writes the vanished name out, and the new one with it */
	ret = dirent_remove(di);

out:
	unlock_fatfs(di->fs);
	return ret;
}

static int fat_unlink(struct file_system *pfs, const char *path)
{
	int ret = 0;
	struct d_info _di, *di = &_di;

	memset(di, 0, sizeof(struct d_info));

	di->fs = pfs->priv;

	lock_fatfs(di->fs);

	ret = follow_path(di, path);
	if (ret != 0)
		goto out;

	if (di->directory || (di->dir->attr & ATTR_DIR)) {
		ret = -EISDIR;
		goto out;
	}

	ret = file_dir_remove(di);

out:
	unlock_fatfs(di->fs);
	return ret;
}

/*
 * Store up to @count of the entries the directory still holds, from where the
 * last call stopped, and return how many: negative on failure, 0 at the end.
 */
static ssize_t fat_readdir(struct file *f, struct dirent *d, size_t count)
{
	int err = 0;
	uint8_t type = 0;
	ssize_t nlen = -1;
	size_t want = count;
	struct f_info *fi = f->priv;
	struct d_info _di, *di = &_di;
	struct fatfs *fs = file2fatfs(f);

	lock_fatfs(fs);
	memset(di, 0, sizeof(struct d_info));
	di->fs = fs;
	di->sclst = fi->inode->sclst;
	di->offset = fi->offset;

	FMSG("sclst %d offset 0x%x\n", di->sclst, di->offset);

	while ((nlen = dir_read_name(di)) > 0) {
		di->offset += sizeof(struct direnty);

		type = (di->dir->attr & ATTR_DIR) ? DT_DIR : DT_REG;
		err = fs_format_dirent(&d, &count, di->lfn, type, di->offset);
		if (err < 0)
			break;

		fi->offset = di->offset;
		memset(di->lfn, 0, sizeof(di->lfn));
	}

	/* the end of the table is not a failure */
	if (nlen == -ENOENT)
		nlen = 0;

	unlock_fatfs(fs);

	/* nothing filled: the failure, or 0 at the end */
	if ((nlen < 0) && (count == want))
		return nlen;

	return want - count;
}

static int fat_mkdir(struct file_system *pfs, const char *path, mode_t mode)
{
	int ret = -1;
	struct d_info _di, *di = &_di;

	memset(di, 0, sizeof(struct d_info));

	di->fs = pfs->priv;

	lock_fatfs(di->fs);

	ret = follow_path(di, path);
	if (ret == 0) {
		ret = -EEXIST;
		goto out;
	}

	/* di->abort -> parent directory does not exist */
	if (di->abort || (ret != -ENOENT))
		goto out;

	di->mode = mode;
	di->directory = PATH_MKDIR;
	ret = dirent_register(di);
	if (ret != 0) {
		DMSG("dirent_register failed %d\n", ret);
		goto out;
	}

out:
	unlock_fatfs(di->fs);
	return ret;
}

static int fat_rmdir(struct file_system *pfs, const char *path)
{
	int ret = -1;
	struct d_info _di, *di = &_di;

	memset(di, 0, sizeof(struct d_info));

	di->fs = pfs->priv;

	lock_fatfs(di->fs);

	ret = follow_path(di, path);
	if (ret != 0)
		goto out;

	if (!(di->dir->attr & ATTR_DIR)) {
		ret = -ENOTDIR;
		goto out;
	}

	ret = file_dir_remove(di);

out:
	unlock_fatfs(di->fs);
	return ret;
}

/* put the windows on the media: data, FAT, directory; the volume follows */
static void fat_writeback(struct fatfs *fs)
{
	/* the hint sector goes first: it shares the directory window */
	fsinfo_write(fs);

	/*
	 * Same order as a close takes: the data, then the chain that reaches
	 * it, then the entry that names both. A crash between two steps is
	 * then a shorter file, not a file that points past its own chain.
	 */
	clst_win_release(fs);
	fat_win_release(fs);
	dir_win_release(fs);
}

/* windows then volume, under fs->lock so no write slips between them */
static int fat_writeout(struct fatfs *fs)
{
	fat_writeback(fs);

	return fs_volume_sync(fs->vol);
}

static int fat_sync(struct file *f)
{
	struct f_info *fi = f->priv;
	struct fatfs *fs = file2fatfs(f);
	int ret = 0;

	lock_fatfs(fs);

	inode_stage(fs, fi->inode);

	/* fsync covers the device cache too, not only the file system */
	ret = fat_writeout(fs);

	unlock_fatfs(fs);

	return ret;
}

static const struct file_operations fatfs_ops = {
	.open = fat_open,
	.close = fat_close,
	.read = fat_read,
	.write = fat_write,
	.pread = fat_pread,
	.pwrite = fat_pwrite,
	.mmap = NULL,
	.ioctl = NULL,
	.poll = NULL,

	.lseek = fat_seek,
	.fsync = fat_sync,
	.ftruncate = fat_ftruncate,
	.fstat = fat_fstat,
	.rename = fat_rename,
	.unlink = fat_unlink,

	.readdir = fat_readdir,
	.mkdir = fat_mkdir,
	.rmdir = fat_rmdir,
};

/* a block is a cluster; the free count is a hint, and no lock is taken */
static int fat_statfs(struct file_system *pfs, struct statfs *st)
{
	struct fatfs *fs = pfs->priv;

	st->f_bsize = fs->cbytes;
	st->f_blocks = fs->nr_fatent - 2;
	st->f_bfree = fs->free_clst;

	return 0;
}

/* the whole mount out, volume and device cache included */
int fat_flush(struct file_system *pfs)
{
	struct fatfs *fs = pfs->priv;
	int ret = 0;

	if (!fs)
		return 0;

	lock_fatfs(fs);

	ret = fat_writeout(fs);

	unlock_fatfs(fs);

	return ret;
}

int fat_umount(struct file_system *pfs)
{
	struct fatfs *fs = pfs->priv;

	/* a mount that failed before it finished leaves nothing behind */
	if (!fs)
		return 0;

	assert(list_empty(&fs->inodes));

	/*
	 * The windows may still hold the last sectors written, and this
	 * mount is the only one that can put them back: a mount that
	 * declares no flush of its own would lose them here.
	 */
	fat_writeback(fs);

	mutex_destroy(&fs->lock);

	/* the framework releases the volume once this returns */
	kfree(fs->fat_win[0].buf);
	kfree(fs->fat_win[1].buf);
	kfree(fs->dir_win.buf);
	kfree(fs->clst_win.buf);

	pfs->fops = NULL;
	pfs->priv = NULL;

	kfree(fs);

	return 0;
}

int fat_mount(struct file_system *pfs)
{
	bool is_fat32 = false;
	int size = 0, dirs_persec = 0, total_sec = 0;
	int resvd = 0, data_sec = 0;
	int data_clst = 0, ret = 0;
	int64_t sys_sec = 0;
	struct fatfs _fs, *fs = &_fs;
	uint8_t *fsi_sec = NULL;
	static const char * const fmt_name[] = {
		"None", "fat12", "fat16", "fat32"
	};
	uint8_t boot[FAT_BPB_SIZE];
	uint8_t sig[2];
	struct fs_volume *vol = &pfs->mnt.vol;

	/* the BPB lives at the start of the first sector */
	ret = fs_volume_read(vol, 0, boot, FAT_BPB_SIZE);
	if (ret != 0)
		return ret;

	if (load8h(boot + BS_JMPBOOT) != 0xEB && load8h(boot + BS_JMPBOOT) != 0xE9)
		return -EINVAL;

	/* the signature sits at the tail of the sector, read it on its own */
	ret = fs_volume_read(vol, BS_BOOTSIG, sig, sizeof(sig));
	if (ret != 0)
		return ret;

	if (load16h(sig) != 0xAA55)
		return -EINVAL;

	if (!memcmp(boot + BS_OEMNAME, "EXFAT   ", 8))
		return -ENOTSUP;

	memset(fs, 0, sizeof(struct fatfs));

	fs->vol = vol;
	fs->fat_win[0].vol = vol;
	fs->fat_win[1].vol = vol;
	fs->dir_win.vol = vol;
	fs->clst_win.vol = vol;
	win_reset(&fs->fat_win[0]);
	win_reset(&fs->fat_win[1]);
	win_reset(&fs->dir_win);
	win_reset(&fs->clst_win);

	/* bytes per sector: a power of two, and one this driver can address */
	size = load16h(boot + BPB_BYTSPERSEC);
	if (invalid_ss(size))
		return -ENOTSUP;
	fs->ssize = size;

	/* sectors per cluster: a power of two, so the shifts below are exact */
	size = load8h(boot + BPB_SECPERCLUS);
	if (size == 0 || (size & (size - 1)))
		return -EINVAL;
	fs->csize = size;
	fs->cbytes = size * fs->ssize;

	/* sectors per FAT copy: the 16-bit field is zero on FAT32 */
	size = load16h(boot + BPB_FATSZ16);
	if (size == 0) {
		is_fat32 = true;
		size = load32h(boot + BPB_FATSZ32);
	}
	if (size == 0)
		return -EINVAL;
	fs->fsize = size;

	total_sec = load16h(boot + BPB_TOTSEC16);
	if (total_sec == 0)
		total_sec = load32h(boot + BPB_TOTSEC32);

	/* the volume may be larger than the file system it carries */
	if ((uint64_t)total_sec * fs->ssize > vol->capacity)
		return -EINVAL;
	fs->total_sec = total_sec;

	/* one or two FAT copies, no other count is a file system */
	size = load8h(boot + BPB_NUMFATS);
	if (size != 1 && size != 2)
		return -EINVAL;
	fs->nr_fats = size;

	/* root directory entries: a whole number of sectors, none on FAT32 */
	size = load16h(boot + BPB_ROOTENTCNT);
	dirs_persec = fs->ssize / sizeof(struct ldirenty);
	if (size % dirs_persec)
		return -EINVAL;
	fs->nr_rdirent = size;

	/* reserved sectors in front of the FAT, the boot sector included */
	resvd = load16h(boot + BPB_RSVDSECCNT);
	if (resvd == 0)
		return -EINVAL;

	fs->fatbase = resvd;

	/*
	 * The FAT has to fit in the volume it describes, and the system area
	 * has to leave a data region behind it: a header that says otherwise
	 * names clusters no sector answers for.
	 */
	if ((fs->fsize <= 0) || (fs->fsize > total_sec))
		return -EINVAL;

	sys_sec = (int64_t)resvd + (int64_t)fs->fsize * fs->nr_fats +
		fs->nr_rdirent / dirs_persec;
	if (sys_sec >= total_sec)
		return -EINVAL;

	/* below total_sec, so it fits the sector ids used here */
	fs->database = sys_sec;

	data_sec = total_sec - sys_sec;
	data_clst = data_sec / fs->csize;
	if (is_fat32 || (fs->nr_rdirent == 0)) {
		if (load16h(boot + BPB_FSVER32) != 0 || fs->nr_rdirent != 0)
			return -EINVAL;
		if (memcmp(boot + BS_FILSYSTYPE32, "FAT32   ", 8) == 0)
			fs->fmt = FAT32;
		fs->dirbase = load32h(boot + BPB_ROOTCLUS32);
	} else {
		if ((data_clst < FAT12_CLUSTER) ||
			(memcmp(boot + BS_FILSYSTYPE, "FAT12   ", 8) == 0))
			fs->fmt = FAT12;
		else if ((data_clst < FAT16_CLUSTER) ||
			(memcmp(boot + BS_FILSYSTYPE, "FAT16   ", 8) == 0))
			fs->fmt = FAT16;
		fs->dirbase = fs->fatbase + fs->fsize * fs->nr_fats;
	}

	if (fs->fmt == 0) {
		EMSG("invalid fat header\n");
		return -EINVAL;
	}

	/* the two reserved entries come in front of the data clusters */
	fs->nr_fatent = data_clst + 2;

	/* the windows are only needed from here on */
	fs->fat_win[0].buf = kmalloc(fs->ssize);
	fs->fat_win[1].buf = kmalloc(fs->ssize);
	fs->dir_win.buf = kmalloc(fs->ssize);
	fs->clst_win.buf = kmalloc(fs->cbytes);
	if (!fs->fat_win[0].buf || !fs->fat_win[1].buf ||
	    !fs->dir_win.buf || !fs->clst_win.buf)
		goto err;

	fs->fat_win[0].size = fs->ssize;
	fs->fat_win[1].size = fs->ssize;
	fs->dir_win.size = fs->ssize;
	fs->clst_win.size = fs->cbytes;

	fs->last_clst = CLST_UNKNOWN;
	fs->free_clst = CLST_UNKNOWN;
	if ((fs->fmt == FAT32) && (load16h(boot + BPB_FSINFO32) == 1)) {
		fsi_sec = dir_win_get(fs, FSI_SECBASE);
		if (fsi_sec &&
			load32h(fsi_sec + FSI_LEADSIG) == 0x41615252 &&
			load32h(fsi_sec + FSI_STRUCSIG) == 0x61417272) {
			fs->free_clst = load32h(fsi_sec + FSI_FREE_CLST);
			fs->last_clst = load32h(fsi_sec + FSI_LAST_CLST);
			fs->has_fsinfo = true;
		}
		dir_win_release(fs);
	}

	/* no usable FSInfo: count the FAT once here, the count is a hint,
	 * and clst_enough() counts again before it refuses an extend */
	if (fs->free_clst == CLST_UNKNOWN)
		fs->free_clst = nr_freeclst(fs);

	memset(&fs->root, 0, sizeof(fs->root));
	/* the mount point: a directory that cannot be renamed or removed */
	fs->root.attr = ATTR_DIR | ATTR_RO | ATTR_VOL;

	/* the synthetic root has no dates on the media: give it the clock */
	fat_update_time(&fs->root.cdate, &fs->root.ctime);
	fat_update_time(&fs->root.date, &fs->root.time);

	LMSG("ssize %d, csize %d, fsize %d, nr_fats %d, total_sec %d\n",
			fs->ssize, fs->csize, fs->fsize,
			fs->nr_fats, total_sec);
	LMSG("nr_rdirent %d, resvd %d, sys_sec %d, data_sec %d, data_clst %d\n",
			fs->nr_rdirent, resvd, (int)sys_sec,
			data_sec, data_clst);
	LMSG("fatbase %d, database %d, dirbase %d, nr_fatent %d, type %s\n",
			fs->fatbase, fs->database, fs->dirbase,
			fs->nr_fatent, fmt_name[fs->fmt]);
	LMSG("free_clst %d, last_clst %d\n",
		fs->free_clst, fs->last_clst);

	fs = kmalloc(sizeof(struct fatfs));
	if (!fs)
		goto err;

	memcpy(fs, &_fs, sizeof(struct fatfs));

	INIT_LIST_HEAD(&fs->inodes);
	mutex_init(&fs->lock);
	pfs->fops = &fatfs_ops;
	pfs->priv = fs;
	pfs->statfs = fat_statfs;
	pfs->name = fmt_name[fs->fmt];

	return 0;

err:
	/* the windows, if any, still live in the stack copy of the FS */
	kfree(_fs.fat_win[0].buf);
	kfree(_fs.fat_win[1].buf);
	kfree(_fs.dir_win.buf);
	kfree(_fs.clst_win.buf);

	return -ENOMEM;
}
