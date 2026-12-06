/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the builder checks of a jar before it signs it as a Java agent.
 */

#ifndef SHIRUDO_BUILD_JAR_H
#define SHIRUDO_BUILD_JAR_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>

/*
 * Whether the jar's manifest names a Premain-Class, without which a JVM
 * given the jar as -javaagent does not start: 0 when it does, -ENOENT
 * for no manifest or no such attribute, -ENOTSUP for a zip64 archive or
 * a manifest neither stored nor deflated, -EFBIG for a manifest past
 * 1 MiB, -EINVAL for a file that is no zip archive or a damaged one.
 */
int jar_premain_class(const __u8 *jar, size_t len) __must_check;

/* The longest entry name zip_each() takes. */
#define ZIP_NAME_MAX	4096u

/*
 * cb for each entry of the zip archive of len bytes, in directory order:
 * its name, a directory's without the trailing '/', whether it is one,
 * and a file's bytes, inflated, at most max of them. 0, the first
 * non-zero return of cb, -EPERM for an entry a Unix host made whose mode
 * names it neither a regular file nor a directory, as a symbolic link's
 * does, and
 * the errors jar_premain_class() gives for the archive or an entry.
 */
int zip_each(const __u8 *zip, size_t len, size_t max,
	     int (*cb)(const char *name, bool dir, const __u8 *data,
		       size_t data_len, void *ctx),
	     void *ctx) __must_check;

#endif /* SHIRUDO_BUILD_JAR_H */
