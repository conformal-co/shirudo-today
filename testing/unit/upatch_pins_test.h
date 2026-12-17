/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

#ifndef SHIRUDO_TEST_UPATCH_PINS_H
#define SHIRUDO_TEST_UPATCH_PINS_H

#include <sys/types.h>

#ifdef CONFIG_STOCK_KERNEL
int __wrap_read_file(const char *path, size_t max, void *out, size_t *len);
int __real_read_file(const char *path, size_t max, void *out, size_t *len);
#else
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size);
ssize_t __real_getxattr(const char *path, const char *name, void *value,
			size_t size);
#endif

#endif /* SHIRUDO_TEST_UPATCH_PINS_H */
