// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The payload of a runtime patch: a source file as it is, or a .zip or a
 * .tar packed into the canonical tar of util/runtime_tar.h, so that the
 * target reads one archive form whatever the operator packed.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "jar.h"
#include "runtime.h"
#include "util/bpm_package.h"
#include "util/io.h"
#include "util/log.h"
#include "util/malloc.h"
#include "util/runtime_agent.h"
#include "util/runtime_tar.h"
#include "util/upatch.h"

#define TAR_INPUT_PATH_MAX	256u

static const struct {
	const char	*ext;
	__u32		type;
} source_exts[] = {
	{ ".jar",	UPATCH_TYPE_JAVA },
	{ ".py",	UPATCH_TYPE_PYTHON },
	{ ".js",	UPATCH_TYPE_NODE },
};

int runtime_type_of_source(const char *path, __u32 *type)
{
	size_t len = strlen(path), i;

	for (i = 0; i < ARRAY_SIZE(source_exts); i++) {
		if (name_has_suffix(path, len, source_exts[i].ext)) {
			*type = source_exts[i].type;
			return 0;
		}
	}
	return -EINVAL;
}

static bool archive_source(const char *path)
{
	size_t len = strlen(path);

	return name_has_suffix(path, len, ".zip") ||
	       name_has_suffix(path, len, ".tar");
}

bool runtime_source_ok(__u32 type, const char *path)
{
	__u32 of;

	if (runtime_type_archive(type))
		return archive_source(path);
	return !runtime_type_of_source(path, &of) && of == type;
}

struct member {
	char		path[RUNTIME_TAR_PATH_MAX + 1];
	bool		dir;
	__u8		*data;
	size_t		len;
};

struct members {
	struct member	*m;
	size_t		n;
	size_t		cap;
	const char	*source;
};

static void members_free(struct members *ms)
{
	size_t i;

	for (i = 0; i < ms->n; i++)
		xfree(ms->m[i].data, ms->m[i].len + 1);
	xfree(ms->m, ms->cap * sizeof(*ms->m));
	memset(ms, 0, sizeof(*ms));
}

/* A leading "./" and a trailing '/' are the archiver's, not the path's. */
static const char *member_path(const char *name, size_t *len)
{
	while (name[0] == '.' && name[1] == '/')
		name += 2;
	*len = strlen(name);
	while (*len && name[*len - 1] == '/')
		(*len)--;
	return name;
}

static int member_add(const char *name, bool dir, const __u8 *data,
		      size_t len, void *ctx)
{
	struct members *ms = ctx;
	struct member *m, *grown;
	const char *path;
	size_t path_len;

	path = member_path(name, &path_len);
	if (!path_len || (path_len == 1 && path[0] == '.'))
		return 0;
	if (path_len > RUNTIME_TAR_PATH_MAX) {
		pr_err("%s: %.*s: a path is at most %u bytes in a runtime patch",
		       ms->source, (int)path_len, path, RUNTIME_TAR_PATH_MAX);
		return -ENAMETOOLONG;
	}
	if (ms->n >= RUNTIME_TAR_ENTRIES_MAX) {
		pr_err("%s: more than %u members", ms->source,
		       RUNTIME_TAR_ENTRIES_MAX);
		return -EFBIG;
	}
	if (ms->n == ms->cap) {
		grown = xreallocarray(ms->m, ms->cap, ms->cap * 2 + 16,
				      sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		ms->m = grown;
		ms->cap = ms->cap * 2 + 16;
	}
	m = &ms->m[ms->n];
	memset(m, 0, sizeof(*m));
	memcpy(m->path, path, path_len);
	m->path[path_len] = '\0';
	if (!runtime_tar_path_ok(m->path)) {
		pr_err("%s: %s: a member path is relative, without '..', '.' or hidden components and control bytes",
		       ms->source, m->path);
		return -EINVAL;
	}
	m->dir = dir;
	if (!dir) {
		m->data = xmalloc(len + 1);
		if (!m->data)
			return -ENOMEM;
		if (len)
			memcpy(m->data, data, len);
		m->len = len;
	}
	ms->n++;
	return 0;
}

/* The operator's tar: ustar or GNU members, prefix and name joined. */
static int tar_input_each(const __u8 *tar, size_t len, struct members *ms)
{
	char name[TAR_INPUT_PATH_MAX + 2];
	size_t off = 0;
	int ret;

	while (len - off >= RUNTIME_TAR_BLOCK) {
		const __u8 *h = tar + off;
		bool ok, zero = true;
		__u64 size, padded;
		size_t i;

		for (i = 0; i < RUNTIME_TAR_BLOCK && zero; i++)
			zero = !h[i];
		if (zero)
			return 0;
		if (memcmp(h + 257, "ustar", sizeof("ustar") - 1)) {
			pr_err("%s is not a ustar or GNU tar", ms->source);
			return -EINVAL;
		}
		if (bpm_tar_octal((const char *)h + 124, 12, &size))
			return -EINVAL;
		if (h[345] && h[257 + 5] == '\0')
			ok = strsprintf(name, sizeof(name), "%.155s/%.100s",
					(const char *)h + 345,
					(const char *)h) >= 0;
		else
			ok = strsprintf(name, sizeof(name), "%.100s",
					(const char *)h) >= 0;
		if (!ok)
			return -EINVAL;
		off += RUNTIME_TAR_BLOCK;
		padded = (size + RUNTIME_TAR_BLOCK - 1) / RUNTIME_TAR_BLOCK *
			 RUNTIME_TAR_BLOCK;
		if (size > len - off || padded > len - off)
			return -EINVAL;
		switch (h[156]) {
		case '0':
		case '\0':
			ret = member_add(name, false, tar + off, (size_t)size,
					 ms);
			break;
		case '5':
			ret = member_add(name, true, NULL, 0, ms);
			break;
		default:
			pr_err("%s: %s is neither a regular file nor a directory, or carries a long-name or pax header: pack the archive with tar --format=ustar, without links",
			       ms->source, name);
			ret = -EPERM;
		}
		if (ret)
			return ret;
		off += (size_t)padded;
	}
	return len == off ? 0 : -EINVAL;
}

static int member_cmp(const void *a, const void *b)
{
	return runtime_tar_path_cmp(((const struct member *)a)->path,
				    ((const struct member *)b)->path);
}

static bool members_hold(const struct members *ms, const char *path,
			 size_t len)
{
	size_t i;

	for (i = 0; i < ms->n; i++) {
		if (strlen(ms->m[i].path) == len &&
		    !memcmp(ms->m[i].path, path, len))
			return true;
	}
	return false;
}

/*
 * A member for each directory a member lies in and the archive did not
 * list: the canonical tar names every directory. A file listed where a
 * directory is needed is left for tar_pack() to find there twice.
 */
static int members_add_parents(struct members *ms)
{
	char dir[RUNTIME_TAR_PATH_MAX + 1];
	const char *path, *slash;
	size_t i, len;
	int ret;

	for (i = 0; i < ms->n; i++) {
		path = ms->m[i].path;
		slash = strrchr(path, '/');
		len = slash ? (size_t)(slash - path) : 0;
		if (!len || members_hold(ms, path, len))
			continue;
		memcpy(dir, path, len);
		dir[len] = '\0';
		ret = member_add(dir, true, NULL, 0, ms);
		if (ret)
			return ret;
	}
	return 0;
}

static int tar_pack(struct members *ms, __u8 **out, size_t *out_len)
{
	size_t total = RUNTIME_TAR_END, off = 0, i;
	__u8 *buf;

	qsort(ms->m, ms->n, sizeof(*ms->m), member_cmp);
	for (i = 0; i < ms->n; i++) {
		if (i && !strcmp(ms->m[i].path, ms->m[i - 1].path)) {
			pr_err("%s: %s is there twice, or a file and a directory",
			       ms->source, ms->m[i].path);
			return -EINVAL;
		}
		total += RUNTIME_TAR_BLOCK + runtime_tar_padded(ms->m[i].len);
		if (total > UPATCH_FILE_MAX) {
			pr_err("%s is larger than a upatch holds", ms->source);
			return -EFBIG;
		}
	}
	buf = xcalloc(1, total + 1);
	if (!buf)
		return -ENOMEM;
	for (i = 0; i < ms->n; i++) {
		runtime_tar_header(buf + off, ms->m[i].path, ms->m[i].dir,
				   ms->m[i].len);
		off += RUNTIME_TAR_BLOCK;
		if (ms->m[i].len)
			memcpy(buf + off, ms->m[i].data, ms->m[i].len);
		off += runtime_tar_padded(ms->m[i].len);
	}
	*out = buf;
	*out_len = total;
	return 0;
}

static int archive_payload(__u32 type, const char *name, const char *path,
			   const __u8 *src, size_t src_len, __u8 **buf,
			   size_t *len)
{
	struct members ms = { .source = path };
	int ret;

	if (name_has_suffix(path, strlen(path), ".zip"))
		ret = zip_each(src, src_len, UPATCH_FILE_MAX, member_add, &ms);
	else
		ret = tar_input_each(src, src_len, &ms);
	if (ret == -EPERM && name_has_suffix(path, strlen(path), ".zip"))
		pr_err("%s holds an entry that is neither a regular file nor a directory",
		       path);
	else if (ret == -EINVAL || ret == -ENOTSUP)
		pr_err("%s is not an archive the builder reads (a zip64 or damaged zip, or a damaged tar)",
		       path);
	if (!ret && !ms.n) {
		pr_err("%s is empty", path);
		ret = -EINVAL;
	}
	if (!ret)
		ret = members_add_parents(&ms);
	if (!ret)
		ret = tar_pack(&ms, buf, len);
	members_free(&ms);
	if (ret)
		return ret;
	ret = runtime_agent_check(type, name, *buf, *len);
	if (ret == -ENOENT)
		pr_err("%s: the %s loader %s needs the file its runtime is pointed at, conf.d/shirudo.ini for PHP",
		       path, runtime_type_display(type), name);
	else if (ret)
		pr_err("%s: packed into a tar the target would refuse: %s",
		       path, strerror(-ret));
	if (ret) {
		xfree(*buf, *len + 1);
		*buf = NULL;
	}
	return ret && ret != -EFBIG ? -EINVAL : ret;
}

int runtime_payload_read(__u32 type, const char *name, const char *path,
			 __u8 **buf, size_t *len)
{
	size_t src_len = 0;
	__u8 *src;
	int ret;

	if (runtime_agent_check(type, name, NULL, 0)) {
		pr_err("%s: the name of another runtime's loader", name);
		return -EINVAL;
	}
	if (!runtime_source_ok(type, path)) {
		pr_err("%s is not a source of a %s upatch", path,
		       runtime_type_display(type));
		return -EINVAL;
	}
	ret = read_file(path, UPATCH_FILE_MAX, &src, &src_len);
	if (ret) {
		pr_err("read %s: %s", path, strerror(-ret));
		return ret;
	}
	if (src_len && !runtime_type_archive(type)) {
		*buf = src;
		*len = src_len;
		return 0;
	}
	if (src_len) {
		ret = archive_payload(type, name, path, src, src_len, buf,
				      len);
	} else {
		pr_err("%s is empty", path);
		ret = -EINVAL;
	}
	xfree(src, src_len + 1);
	return ret;
}
