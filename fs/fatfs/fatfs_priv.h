/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Copyright (c) 2019 Xing Loong <xing.xl.loong@gmail.com>
 * FAT FS private macros
 */

#ifndef _FATFS_PRIV_H
#define _FATFS_PRIV_H

#include <list.h>
#include <ctype.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* the FAT32 extended BPB ends at offset 90; read a little more */
#define FAT_BPB_SIZE		96
#define BS_JMPBOOT			0
#define BS_OEMNAME			3
#define BPB_BYTSPERSEC		11
#define BPB_SECPERCLUS		13
#define BPB_RSVDSECCNT		14
#define BPB_NUMFATS			16
#define BPB_ROOTENTCNT		17
#define BPB_TOTSEC16		19
#define BPB_MEDIA			21
#define BPB_FATSZ16			22
#define BPB_SECPERTRK		24
#define BPB_NUMHEADS		26
#define BPB_HIDDSEC			28
#define BPB_TOTSEC32		32
#define BS_DRVNUM			36
#define BS_NTRES			37
#define BS_BOOTSIGEXT		38
#define BS_VOLID			39
#define BS_VOLLAB			43
#define BS_FILSYSTYPE		54

#define BS_BOOTSIG			510

#define BPB_FATSZ32			36		/* FAT32: FAT size [sector] (DWORD) */
#define BPB_EXTFLAGS32		40		/* FAT32: Extended flags (WORD) */
#define BPB_FSVER32			42		/* FAT32: Filesystem version (WORD) */
#define BPB_ROOTCLUS32		44		/* FAT32: Root directory cluster (DWORD) */
#define BPB_FSINFO32		48		/* FAT32: Offset of FSINFO sector (WORD) */
#define BPB_BKBOOTSEC32		50		/* FAT32: Offset of backup boot sector (WORD) */
#define BS_DRVNUM32			64		/* FAT32: Physical drive number for int13h (BYTE) */
#define BS_NTRES32			65		/* FAT32: Error flag (BYTE) */
#define BS_BOOTSIG32		66		/* FAT32: Extended boot signature (BYTE) */
#define BS_VOLID32			67		/* FAT32: Volume serial number (DWORD) */
#define BS_VOLLAB32			71		/* FAT32: Volume label string (8-byte) */
#define BS_FILSYSTYPE32		82		/* FAT32: Filesystem type string (8-byte) */

#define FSI_SECBASE			1

#define FSI_LEADSIG			0		/* FAT32 FSI: Leading signature (DWORD) */
#define FSI_STRUCSIG		484		/* FAT32 FSI: Structure signature (DWORD) */
#define FSI_FREE_CLST		488		/* FAT32 FSI: Number of free clusters (DWORD) */
#define FSI_LAST_CLST		492		/* FAT32 FSI: Last allocated cluster (DWORD) */

/*
 * Where each field of a 32-byte short entry sits on the medium; struct
 * direnty below lays the same fields out in this order.
 */
#define DIR_NAME		0	/* 8.3 name, 11 bytes */
#define DIR_ATTR		11	/* attribute bits (BYTE) */
#define DIR_NTRES		12	/* case flags of the 8.3 name (BYTE) */
#define DIR_CRT_TIME_TENTH	13	/* creation time, tenths of a second */
#define DIR_CRT_TIME		14	/* creation time (WORD) */
#define DIR_CRT_DATE		16	/* creation date (WORD) */
#define DIR_LST_ACC_DATE	18	/* last access date (WORD) */
#define DIR_FST_CLUS_HI		20	/* first cluster, high word (WORD) */
#define DIR_MOD_TIME		22	/* write time (WORD) */
#define DIR_MOD_DATE		24	/* write date (WORD) */
#define DIR_FST_CLUS_LO		26	/* first cluster, low word (WORD) */
#define DIR_FILE_SIZE		28	/* size in bytes (DWORD) */

/*
 * Where each field of a long name chunk sits on the medium; struct ldirenty
 * below lays the same fields out in this order.
 */
#define LDIR_ORD		0	/* chunk number, 0x40 on the last */
#define LDIR_ATTR		11	/* ATTR_LFN */
#define LDIR_TYPE		12	/* must be zero */
#define LDIR_CHKSUM		13	/* checksum of the 8.3 name */
#define LDIR_FST_CLUS_LO	26	/* must be zero */

#define LAST_LONG_ENTRY		0x40
#define LFN_ENTRY_MASK		0x3F
#define LDIR_NAME_BYTES		13

#define ATTR_RO				0x01
#define ATTR_HID			0x02
#define ATTR_SYS			0x04
#define ATTR_VOL			0x08
#define ATTR_DIR			0x10
#define ATTR_ARC			0x20
#define ATTR_LFN			0x0F
#define ATTR_MASK			0x3F

/* an entry with this in its first byte is free for the next name */
#define DIRENT_DELETED		0xE5

/* what a path component names, and whether it has to be created */
#define PATH_FILE			(0l << 0)
#define PATH_DIR			(1l << 0)
#define PATH_MKDIR			(1l << 1)

#define FN_IS_LFN			(1l << 0)
#define FN_LOWER_NAME		(1l << 3)
#define FN_LOWER_EXT		(1l << 4)

#define FAT12_CLUSTER		4085
#define FAT16_CLUSTER		65525

#define FAT12				1
#define FAT16				2
#define FAT32				3

#define FAT_MAX_LFN			255
#define FAT_SFN_NAME		8
#define FAT_SFN_EXT			3
#define FAT_MAX_SFN			(FAT_SFN_NAME + FAT_SFN_EXT)

/* the size field is 32 bits: no file is longer, and no offset beyond */
#define FAT_MAX_FSIZE		0xFFFFFFFFLL

/* the hint fields of struct fatfs hold this until something counted them */
#define CLST_UNKNOWN		(-1)

#define INODE_MAX_REFC		(INT_MAX)

/*
 * Where an inode's entry lives: a sector and an offset, or one of the two ids
 * here. The mount root has no entry of its own, and a detached inode has lost
 * its entry: neither is a position on the medium, and neither may be written
 * back.
 */
#define DIR_SECT_ROOT		(-1)
#define DIR_SECT_GONE		(-2)

struct fatfs;

/*
 * One cached window: @buf holds @size raw bytes of the medium, starting at
 * sector @sect, until the window is released. The bytes are not a string and
 * carry no terminator.
 *
 * @dirty_from/@dirty_to are the bytes that have to go out, counted from the
 * window start; -1 in @dirty_from means nothing is pending. A whole-window
 * write is the range [0, @size), so one pair covers both cases.
 */
struct win {
	struct fs_volume *vol;	/* shared by every window of one mount */
	uint8_t *buf;
	int size;		/* how many bytes of the medium it holds */
	int sect;		/* first sector it covers, -1 when empty */
	int dirty_from;
	int dirty_to;
};

/*
 * The 32 bytes of a directory entry, as the medium holds them. FAT records the
 * creation time, and this driver refreshes it when the file changes, so it
 * serves as the POSIX change time as well.
 */
struct direnty {
	char name[FAT_SFN_NAME];	/* 8.3 name, space padded */
	char ext[FAT_SFN_EXT];	/* 8.3 extension, space padded */
	uint8_t attr;		/* ATTR_* bits */
	uint8_t ntres;		/* FN_LOWER_*: case of the 8.3 name */
	uint8_t ctime_ms;	/* creation time, tenths of a second */
	uint16_t ctime;		/* creation time */
	uint16_t cdate;		/* creation date */
	uint16_t adate;		/* access date */
	uint16_t starthi;	/* first cluster, high word (FAT32 only) */
	uint16_t time;		/* write time */
	uint16_t date;		/* write date */
	uint16_t startlo;	/* first cluster, low word */
	uint32_t filesize;	/* size in bytes */
};

/*
 * One chunk of a long name: 13 UTF-16 characters, spread over the three name
 * fields around the entry's own bookkeeping, in the order the offsets in
 * @lfnoff give.
 */
struct ldirenty {
	uint8_t ord;		/* chunk number, 0x40 on the last */
	char name1[5 * 2];	/* characters 1 to 5 */
	uint8_t attr;		/* ATTR_LFN */
	uint8_t reserved;	/* must be zero */
	uint8_t checksum;	/* of the 8.3 name these spell */
	char name2[6 * 2];	/* characters 6 to 11 */
	uint16_t mbz;		/* must be zero for a long name entry */
	char name3[2 * 2];	/* characters 12 and 13 */
};

/* the walk steps one entry at a time, so both views are 32 bytes wide */
_Static_assert(sizeof(struct direnty) == 32, "direnty is 32 bytes");
_Static_assert(sizeof(struct ldirenty) == 32, "ldirenty is 32 bytes");

struct fatfs {
	/* where the bytes come from: a RAM volume or a block device driver */
	struct fs_volume *vol;

	int total_sec;		/* sectors the volume has */

	/*
	 * One window each for the directory data and a cluster, and two for the
	 * FAT: a copy or a move walks the chain it reads and the chain it
	 * builds at the same time, and one window would hand each access the
	 * sector the other one just brought in. @fat_cur is the FAT window
	 * fat_win_get() returned last, the one an entry write dirties.
	 */
	struct win fat_win[2];
	struct win *fat_cur;
	unsigned int fat_stamp[2];
	unsigned int fat_seq;
	struct win dir_win;
	struct win clst_win;

	/* the FAT variant on this volume, FAT12/FAT16/FAT32 */
	uint8_t fmt;
	/*
	 * The numbers the boot sector gave: @nr_fatent counts the entries a
	 * FAT holds, the two reserved ones included, so cluster numbers run
	 * from 2 to @nr_fatent - 1.
	 */
	uint8_t nr_fats;		/* how many copies of the FAT */
	int nr_rdirent;		/* entries in the FAT12/16 root */
	int nr_fatent;		/* how many entries a FAT has */

	short ssize;		/* bytes per sector */
	short csize;		/* sectors per cluster */
	int cbytes;		/* bytes per cluster */
	int fsize;		/* sectors per FAT copy */

	int last_clst;		/* cluster handed out last, a hint */
	int free_clst;		/* how many clusters are free, a hint */

	bool bad_sect;		/* a bad sector was already reported */

	bool has_fsinfo;	/* FAT32 with a usable FSInfo sector */
	bool fsinfo_dirty;	/* the hint sector holds changes */
	int fatbase;		/* first sector of the FAT */
	int dirbase;		/* root directory: sector or cluster */
	int database;		/* first sector of the data region */

	struct list_head inodes; /* list of cached inodes */

	struct mutex lock;	/* held while the mount is used */

	/*
	 * The root directory has no entry of its own: this stands in for it,
	 * so a walk that reaches the root has something to point at.
	 */
	struct direnty root;
};

/* one component of a path, while it is walked */
struct d_info {
	int sclst;		/* first cluster of the directory chain */
	int clst;		/* cluster the walk holds now */
	int sect;		/* sector the walk holds now */

	mode_t mode;		/* mode for the entry being created */

	uint8_t directory;	/* PATH_*: what this component names */
	uint8_t fn_flag;	/* FN_*: how the name has to be stored */
	uint8_t fn_case;	/* FN_LOWER_*: case of a short name */
	uint8_t abort;		/* this component's parent is missing */

	int fn_size;		/* name length in bytes */
	int fn_start;		/* offset of the first entry the name owns */

	int offset;		/* byte offset of the walk in the directory */
	int chain_steps;	/* cluster transitions in this directory walk */

	char sfn[FAT_MAX_SFN + 1];	/* short name, space padded */
	char lfn[FAT_MAX_LFN + 1];	/* long name, NUL terminated */
	struct ldirenty *ldir;	/* the entry the walk stands on */
	struct direnty *dir;	/* its short entry, or the synthetic root */
	struct fatfs *fs;
};

struct f_inode {
	int refc;		/* how many fds hold this inode */
	int sclst;		/* first cluster of the chain it names */
	bool unlink;		/* the file was removed, still open */
	bool free_name;		/* trim its clusters at last close */

	/* owned copy of the on-disk entry and where it lives */
	struct direnty dir;
	int dir_sect;
	int dir_off;

	/* node entry in the cached inode list */
	struct list_head node;
	/* opened f_info on this inode */
	struct list_head files;
};

struct f_info {
	struct fatfs *fs;
	int clst;		/* cluster that holds @offset */

	/* off_t, not int: a position is as wide as the API that carries it */
	off_t offset;		/* current file offset */

	struct f_inode *inode;	/* the inode this fd works on */
	struct list_head node;	/* node in inode's file list */
};

/*
 * invalid_clst() and invalid_rootdir() read @fs, so they are macros for a
 * scope that has it, not functions. invalid_ss() needs nothing.
 */
#define invalid_ss(x) ((x) != 512 && (x) != 1024 && (x) != 2048 && (x) != 4096)
#define invalid_clst(x) (((x) < 2) || ((x) >= fs->nr_fatent))
#define invalid_rootdir(x) ((x)/sizeof(struct direnty) >= fs->nr_rdirent)

#ifdef __cplusplus
}
#endif
#endif
