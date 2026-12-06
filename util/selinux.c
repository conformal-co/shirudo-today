// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The SELinux type of a file shirudo made, without libselinux.
 */

#include <errno.h>
#include <limits.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "selinux.h"

#define XATTR_SELINUX	"security.selinux"

bool selinux_present(const char *fs)
{
	char enforce[PATH_MAX];

	if (strsprintf(enforce, sizeof(enforce), "%s/enforce", fs) < 0)
		return false;
	return !access(enforce, F_OK);
}

int selinux_context_retype(const char *ctx, size_t len, const char *type,
			   char *buf, size_t cap)
{
	const char *role, *own, *level, *end;

	if (len && !ctx[len - 1])
		len--;
	if (memchr(ctx, '\0', len))
		return -EINVAL;
	end = ctx + len;
	role = memchr(ctx, ':', len);
	if (!role || role == ctx)
		return -EINVAL;
	role++;
	own = memchr(role, ':', (size_t)(end - role));
	if (!own || own == role)
		return -EINVAL;
	own++;
	level = memchr(own, ':', (size_t)(end - own));
	if (!level)
		level = end;
	if (level == own)
		return -EINVAL;
	if (strsprintf(buf, cap, "%.*s%s%.*s", (int)(own - ctx), ctx, type,
		       (int)(end - level), level) < 0)
		return -E2BIG;
	return 0;
}

int selinux_set_type(const char *path, const char *type)
{
	char have[SELINUX_CONTEXT_MAX], want[SELINUX_CONTEXT_MAX];
	ssize_t len;
	int ret;

	if (!selinux_present(SELINUX_FS))
		return 0;
	len = lgetxattr(path, XATTR_SELINUX, have, sizeof(have));
	if (len < 0)
		return -errno;
	ret = selinux_context_retype(have, (size_t)len, type, want,
				     sizeof(want));
	if (ret)
		return ret;
	if (lsetxattr(path, XATTR_SELINUX, want, strlen(want) + 1, 0))
		return -errno;
	return 0;
}
