// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The canonical tar of a runtime patch: ustar members, a file or a
 * directory each, read from memory, and the header that makes one.
 */

#include <errno.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "bpm_package.h"
#include "runtime_tar.h"

#define TAR_NAME_LEN	100u
#define TAR_MODE_OFF	100u
#define TAR_UID_OFF	108u
#define TAR_GID_OFF	116u
#define TAR_ID_LEN	8u
#define TAR_SIZE_OFF	124u
#define TAR_SIZE_LEN	12u
#define TAR_MTIME_OFF	136u
#define TAR_SUM_OFF	148u
#define TAR_SUM_LEN	8u
#define TAR_TYPE_OFF	156u
#define TAR_MAGIC_OFF	257u
#define TAR_VERSION_OFF	263u

static bool component_ok(const char *s, size_t len)
{
	size_t i;

	if (!len || s[0] == '.')
		return false;
	for (i = 0; i < len; i++) {
		if ((__u8)s[i] < 0x20 || (__u8)s[i] == 0x7f)
			return false;
	}
	return true;
}

bool runtime_tar_path_ok(const char *path)
{
	size_t len = strnlen(path, RUNTIME_TAR_PATH_MAX + 1), i, start = 0;

	if (!len || len > RUNTIME_TAR_PATH_MAX)
		return false;
	for (i = 0; i <= len; i++) {
		if (i < len && path[i] != '/')
			continue;
		if (!component_ok(path + start, i - start))
			return false;
		start = i + 1;
	}
	return true;
}

static __u8 path_rank(char c)
{
	return c == '/' ? 1 : (__u8)c;
}

int runtime_tar_path_cmp(const char *a, const char *b)
{
	size_t i;

	for (i = 0; a[i] && a[i] == b[i]; i++)
		;
	return (int)path_rank(a[i]) - (int)path_rank(b[i]);
}

/* v in the n - 1 octal digits of a field, then its NUL. */
static void octal_put(__u8 *p, size_t n, __u64 v)
{
	size_t i;

	p[n - 1] = '\0';
	for (i = n - 1; i > 0; i--, v >>= 3)
		p[i - 1] = (__u8)('0' + (v & 7));
}

void runtime_tar_header(__u8 h[RUNTIME_TAR_BLOCK], const char *path, bool dir,
			__u64 size)
{
	size_t len = strlen(path), i;
	__u64 sum = 0;

	memset(h, 0, RUNTIME_TAR_BLOCK);
	memcpy(h, path, len);
	if (dir)
		h[len] = '/';
	octal_put(h + TAR_MODE_OFF, TAR_ID_LEN, dir ? 0755 : 0644);
	octal_put(h + TAR_UID_OFF, TAR_ID_LEN, 0);
	octal_put(h + TAR_GID_OFF, TAR_ID_LEN, 0);
	octal_put(h + TAR_SIZE_OFF, TAR_SIZE_LEN, size);
	octal_put(h + TAR_MTIME_OFF, TAR_SIZE_LEN, 0);
	h[TAR_TYPE_OFF] = dir ? '5' : '0';
	memcpy(h + TAR_MAGIC_OFF, "ustar", 6);
	memcpy(h + TAR_VERSION_OFF, "00", 2);
	memset(h + TAR_SUM_OFF, ' ', TAR_SUM_LEN);
	for (i = 0; i < RUNTIME_TAR_BLOCK; i++)
		sum += h[i];
	octal_put(h + TAR_SUM_OFF, TAR_SUM_LEN - 1, sum);
}

size_t runtime_tar_padded(size_t size)
{
	return DIV_ROUND_UP(size, RUNTIME_TAR_BLOCK) * RUNTIME_TAR_BLOCK;
}

static bool all_zero(const __u8 *p, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (p[i])
			return false;
	}
	return true;
}

/*
 * The member whose header is h into *e, its data still unset: the one
 * header runtime_tar_header() writes for it, byte for byte.
 */
static int header_parse(const __u8 *h, struct runtime_tar_entry *e,
			__u64 *size)
{
	__u8 canonical[RUNTIME_TAR_BLOCK];
	size_t len;

	if (!memchr(h, '\0', TAR_NAME_LEN) ||
	    bpm_tar_octal((const char *)h + TAR_SIZE_OFF, TAR_SIZE_LEN, size))
		return -EINVAL;
	len = strlen((const char *)h);
	e->dir = h[TAR_TYPE_OFF] == '5';
	if (e->dir) {
		if (!len || h[len - 1] != '/' || *size)
			return -EINVAL;
		len--;
	}
	if (len > RUNTIME_TAR_PATH_MAX)
		return -EINVAL;
	memcpy(e->path, h, len);
	e->path[len] = '\0';
	if (!runtime_tar_path_ok(e->path))
		return -EINVAL;
	runtime_tar_header(canonical, e->path, e->dir, *size);
	return memcmp(h, canonical, sizeof(canonical)) ? -EINVAL : 0;
}

/*
 * Whether e may follow prev, the empty path before the first member: it
 * sorts after it, and its directory is prev or one prev lies below,
 * which, as every member before passed the same test, is a member too.
 */
static bool member_follows(const struct runtime_tar_entry *prev,
			   const struct runtime_tar_entry *e)
{
	const char *slash = strrchr(e->path, '/');
	size_t parent;

	if (runtime_tar_path_cmp(prev->path, e->path) >= 0)
		return false;
	if (!slash)
		return true;
	parent = (size_t)(slash - e->path);
	if (memcmp(prev->path, e->path, parent))
		return false;
	return prev->path[parent] == '/' ||
	       (prev->path[parent] == '\0' && prev->dir);
}

int runtime_tar_each(const void *tar, size_t len,
		     int (*cb)(const struct runtime_tar_entry *e, void *ctx),
		     void *ctx)
{
	struct runtime_tar_entry prev = {};
	size_t off = 0, n = 0, padded;
	const __u8 *p = tar;
	__u64 size;
	int ret;

	for (;;) {
		struct runtime_tar_entry e = {};

		if (len - off < RUNTIME_TAR_END)
			return -EINVAL;
		if (all_zero(p + off, RUNTIME_TAR_BLOCK))
			break;
		if (++n > RUNTIME_TAR_ENTRIES_MAX)
			return -EFBIG;
		ret = header_parse(p + off, &e, &size);
		if (ret)
			return ret;
		off += RUNTIME_TAR_BLOCK;
		if (size > len - off)
			return -EINVAL;
		padded = runtime_tar_padded((size_t)size);
		if (padded > len - off || !member_follows(&prev, &e) ||
		    !all_zero(p + off + size, padded - (size_t)size))
			return -EINVAL;
		e.data = p + off;
		e.len = (size_t)size;
		ret = cb(&e, ctx);
		if (ret)
			return ret;
		off += padded;
		prev = e;
	}
	return len - off == RUNTIME_TAR_END &&
	       all_zero(p + off, RUNTIME_TAR_END) ? 0 : -EINVAL;
}
