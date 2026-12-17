/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The canonical tar a PHP runtime patch carries: what the
 * builder packs an operator's archive into before it signs it, and the
 * one archive form the target extracts.
 */

#ifndef SHIRUDO_UTIL_RUNTIME_TAR_H
#define SHIRUDO_UTIL_RUNTIME_TAR_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

#define RUNTIME_TAR_BLOCK		512u
/* The two zero blocks a tar ends with. */
#define RUNTIME_TAR_END			(2u * RUNTIME_TAR_BLOCK)
#define RUNTIME_TAR_ENTRIES_MAX		1024u
/* The ustar name field alone, with its NUL: no prefix field is read. */
#define RUNTIME_TAR_PATH_MAX		99u

struct runtime_tar_entry {
	char		path[RUNTIME_TAR_PATH_MAX + 1];	/* no trailing '/' */
	bool		dir;
	const __u8	*data;
	size_t		len;
};

/*
 * Whether path is one a member may carry: relative, components of
 * printable bytes other than '/', none empty, none starting with '.',
 * and at most RUNTIME_TAR_PATH_MAX bytes.
 */
bool runtime_tar_path_ok(const char *path);

/*
 * The order of the members: paths compared component by component, each
 * as its bytes, so that a directory comes right before what it holds.
 * Negative, 0 or positive as strcmp() gives it.
 */
int runtime_tar_path_cmp(const char *a, const char *b);

/*
 * The one header of the member path, a directory or a file of size
 * bytes: mode 0755 or 0644, owner, group and time 0, the name of a
 * directory ending in '/'. path is one runtime_tar_path_ok() takes.
 */
void runtime_tar_header(__u8 h[RUNTIME_TAR_BLOCK], const char *path, bool dir,
			__u64 size);

/* The bytes the data of a member of size bytes takes, padding included. */
size_t runtime_tar_padded(size_t size);

/*
 * cb for each member of the tar of len bytes, in order. The tar is
 * canonical, the one byte string for the tree it holds: each member has
 * the header runtime_tar_header() writes and zero padding, the paths
 * rise strictly in the order of runtime_tar_path_cmp(), a member below a
 * directory follows that directory's own member, and RUNTIME_TAR_END
 * zero bytes end it, with nothing after. 0, the first non-zero return of
 * cb, -EINVAL for a tar that is not of that form and -EFBIG past
 * RUNTIME_TAR_ENTRIES_MAX members. A tar is found wanting only where the
 * walk reaches the fault: cb has then run for the members before it.
 */
int runtime_tar_each(const void *tar, size_t len,
		     int (*cb)(const struct runtime_tar_entry *e, void *ctx),
		     void *ctx);

#endif /* SHIRUDO_UTIL_RUNTIME_TAR_H */
