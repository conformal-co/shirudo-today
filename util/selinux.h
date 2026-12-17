/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The SELinux type of a file shirudo made, through the kernel's own
 * interfaces: selinuxfs tells whether SELinux runs, and the
 * security.selinux xattr holds a file's context.
 */

#ifndef SHIRUDO_SELINUX_H
#define SHIRUDO_SELINUX_H

#include <stdbool.h>
#include <stddef.h>

#define SELINUX_FS		"/sys/fs/selinux"
#define SELINUX_CONTEXT_MAX	1024

/* Whether SELinux runs: fs, where selinuxfs is mounted, shows its state. */
bool selinux_present(const char *fs);

/*
 * The context in the len bytes at ctx, user:role:type and a level where
 * the policy has them, with type in place of its own, as a string in the
 * cap bytes at buf. The terminator the kernel returns a context with may
 * be among the len bytes. -EINVAL for what is no context, -E2BIG when the
 * result does not fit.
 */
int selinux_context_retype(const char *ctx, size_t len, const char *type,
			   char *buf, size_t cap);

/*
 * The file at path, not followed when a symlink, given type and the rest
 * of its context kept. 0 as well where SELinux does not run, with nothing
 * changed; a negative errno when the context cannot be read or set,
 * -EINVAL for a type the loaded policy does not have.
 */
int selinux_set_type(const char *path, const char *type);

#endif /* SHIRUDO_SELINUX_H */
