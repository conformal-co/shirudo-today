// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The canonical tar of a PHP runtime patch, as the target walks
 * it before it extracts a member: every member it hands on lies inside
 * the input, has a path that stays below the directory it is extracted
 * into, sorts after the member before it and lies in a directory that
 * was a member, and a directory carries no data. A tar it takes is the
 * one tar of its members: packed again, they give the input back.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "malloc.h"
#include "runtime_tar.h"

struct walk {
	const __u8	*start;
	size_t		len;
	__u8		*packed;
	size_t		packed_len;
	char		prev[RUNTIME_TAR_PATH_MAX + 1];
	char		dirs[RUNTIME_TAR_ENTRIES_MAX][RUNTIME_TAR_PATH_MAX + 1];
	size_t		n_dirs;
};

static void check_parent(const struct walk *w, const char *path)
{
	const char *slash = strrchr(path, '/');
	size_t len, i;

	if (!slash)
		return;
	len = (size_t)(slash - path);
	for (i = 0; i < w->n_dirs; i++) {
		if (strlen(w->dirs[i]) == len && !memcmp(w->dirs[i], path, len))
			return;
	}
	abort();
}

static int check_member(const struct runtime_tar_entry *e, void *ctx)
{
	struct walk *w = ctx;
	size_t padded = runtime_tar_padded(e->len);

	/* No component is empty, ".", ".." or another hidden one. */
	if (!runtime_tar_path_ok(e->path) || e->path[0] == '/' ||
	    e->path[0] == '.' || strstr(e->path, "/.") ||
	    strstr(e->path, "//"))
		abort();
	if (e->dir && e->len)
		abort();
	if (e->data < w->start || e->len > w->len ||
	    (size_t)(e->data - w->start) > w->len - e->len)
		abort();
	if (runtime_tar_path_cmp(w->prev, e->path) >= 0)
		abort();
	check_parent(w, e->path);
	memcpy(w->prev, e->path, sizeof(w->prev));
	if (e->dir)
		memcpy(w->dirs[w->n_dirs++], e->path, sizeof(e->path));
	if (RUNTIME_TAR_BLOCK + padded > w->len - w->packed_len)
		abort();
	runtime_tar_header(w->packed + w->packed_len, e->path, e->dir, e->len);
	w->packed_len += RUNTIME_TAR_BLOCK;
	if (e->len)
		memcpy(w->packed + w->packed_len, e->data, e->len);
	w->packed_len += padded;
	return 0;
}

int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	static struct walk w;
	int ret;

	w.start = data;
	w.len = size;
	w.packed_len = 0;
	w.prev[0] = '\0';
	w.n_dirs = 0;
	w.packed = xcalloc(1, size + 1);
	if (!w.packed)
		abort();
	ret = runtime_tar_each(data, size, check_member, &w);
	if (ret && ret != -EINVAL && ret != -EFBIG)
		abort();
	if (!ret && (size - w.packed_len != RUNTIME_TAR_END ||
		     memcmp(w.packed, data, size)))
		abort();
	xfree(w.packed, size + 1);
	return 0;
}
