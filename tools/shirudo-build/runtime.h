/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The payload of a runtime patch upatch, read and checked before it is
 * signed: one source file, or an archive packed into the canonical tar
 * the target extracts.
 */

#ifndef SHIRUDO_BUILD_RUNTIME_H
#define SHIRUDO_BUILD_RUNTIME_H

#include <stddef.h>

#include <shirudo/misc.h>

/*
 * The runtime type a source names by its extension: .jar Java, .py
 * Python, .js Node.js. -EINVAL for any other, an archive included.
 */
int runtime_type_of_source(const char *path, __u32 *type) __must_check;

/*
 * Whether path is a source type takes: its extension, or for PHP a
 * .zip or a .tar.
 */
bool runtime_source_ok(__u32 type, const char *path);

/*
 * The payload of the upatch name of type from the source at path, into
 * *buf, xmalloc'd, of *len bytes: the file itself, or for an archive
 * type the canonical tar of the .zip or .tar, its members sorted by
 * path. Each refusal is reported. 0 or -errno.
 */
int runtime_payload_read(__u32 type, const char *name, const char *path,
			 __u8 **buf, size_t *len) __must_check;

#endif /* SHIRUDO_BUILD_RUNTIME_H */
