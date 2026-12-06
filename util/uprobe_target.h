/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The binary a uprobe's signed metadata names: the file at its path on
 * this host, by build ID, or every file at that path in the root of a
 * running process that has the signed size and SHA-256.
 */

#ifndef SHIRUDO_UTIL_UPROBE_TARGET_H
#define SHIRUDO_UTIL_UPROBE_TARGET_H

#include <stdbool.h>

#include <shirudo/types.h>

struct prog_spec;

/*
 * The distinct roots one scan looks into. A scan that reaches it stops
 * and says so in uprobe_scan.truncated: the roots behind it were not
 * looked into.
 */
#define UPROBE_SCAN_ROOTS_MAX	4096u

/*
 * The files one program is attached to at a time. A file found past it
 * is not attached, which the pass that finds it reports.
 */
#define UPROBE_TARGET_FILES_MAX	1024u

/*
 * What one owner of roots, a container or a user, gets of the limits
 * above: the roots of its own a scan looks into, and the files with the
 * signed content it may account for. Past either, the scan passes its
 * roots or files over and says so in uprobe_scan.crowded. An owner has
 * to be 64 to fill either limit, so one cannot keep the files of others
 * uncovered: UPROBE_SCAN_ROOTS_MAX / UPROBE_OWNER_ROOTS_MAX and
 * UPROBE_TARGET_FILES_MAX / UPROBE_OWNER_FILES_MAX.
 */
#define UPROBE_OWNER_ROOTS_MAX	64u
#define UPROBE_OWNER_FILES_MAX	16u

/*
 * The inode a probe lands in, at one version of its content, as a name
 * that fits a pin.
 */
struct uprobe_file_id {
	__u8	bytes[16];
};

/* A file a scan judged, and whether it holds the signed content. */
struct uprobe_judged {
	struct uprobe_file_id	id;
	bool			is_signed;
};

struct uprobe_scan {
	__u32			roots;		/* distinct roots looked into */
	__u32			files;		/* distinct files with the signed content */
	bool			truncated;	/* stopped at UPROBE_SCAN_ROOTS_MAX */
	bool			crowded;	/* an owner past its share */
	struct uprobe_judged	*judged;	/* each distinct file judged */
	__u32			nr_judged;
};

/* What the caller knows of a file before a scan would read it. */
enum uprobe_file_known {
	UPROBE_FILE_UNKNOWN,	/* the scan reads it */
	UPROBE_FILE_SIGNED,	/* it holds the signed content */
	UPROBE_FILE_OTHER,	/* it holds other bytes */
};

/*
 * For a spec without a signed file digest: a descriptor of the regular
 * file at its path on this host that carries its build ID and holds its
 * offsets, with spec->target_stat set, or -errno; -ESTALE when the path
 * names another file.
 */
int uprobe_target_open_host(struct prog_spec *spec);

typedef enum uprobe_file_known (*uprobe_known_fn)(const struct uprobe_file_id *id,
						 void *ctx);

/* A nonzero return ends the scan and is what uprobe_target_each() returns. */
typedef int (*uprobe_file_fn)(int fd, const struct uprobe_file_id *id,
			      void *ctx);

/*
 * For a spec with a signed file digest: calls cb once for each distinct
 * file that the path names beneath the root of a process listed in
 * proc_dir, "/proc" outside a test, and that is a regular file of the
 * signed size and SHA-256, with a descriptor of it that is closed after
 * the call. The path is resolved beneath each root without following a
 * symbolic link, and nothing but a regular file is opened for reading.
 * Any other file at the path is passed over, in whatever root and
 * order. The roots and files of one owner count up to its share alone,
 * and a file one owner had no share left for is another's to account
 * for. Before it reads a file the scan asks known, when not NULL, and
 * takes its answer instead of reading: the id names the inode and the
 * size and times it has, which a write changes. cb may be NULL.
 *
 * 0 with *scan filled in, the return of cb, or -errno when the scan
 * itself failed; the host's own root is the root of its processes.
 * scan->judged lists each file judged, with or without the signed
 * content, and holds memory uprobe_scan_release() frees, whatever the
 * return.
 */
int uprobe_target_each(const struct prog_spec *spec, const char *proc_dir,
		       uprobe_known_fn known, uprobe_file_fn cb, void *ctx,
		       struct uprobe_scan *scan);

/* The judgment of the file id in scan, or NULL where it judged none. */
const struct uprobe_judged *uprobe_judged_find(const struct uprobe_scan *scan,
					       const struct uprobe_file_id *id);

void uprobe_scan_release(struct uprobe_scan *scan);

#endif /* SHIRUDO_UTIL_UPROBE_TARGET_H */
