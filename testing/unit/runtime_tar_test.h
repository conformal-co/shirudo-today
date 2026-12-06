/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

/*
 * A canonical tar built in a test, member by member, as the builder
 * packs one: shared by the runtime_tar and runtime_agent suites.
 */

#ifndef SHIRUDO_TESTING_UNIT_RUNTIME_TAR_TEST_H
#define SHIRUDO_TESTING_UNIT_RUNTIME_TAR_TEST_H

#include <string.h>

#include "runtime_tar.h"

#define TEST_TAR_MAX	(16u * RUNTIME_TAR_BLOCK)

struct test_tar {
	__u8	buf[TEST_TAR_MAX];
	size_t		len;
};

static inline void test_tar_octal(__u8 *p, size_t n,
				  __u64 v)
{
	size_t i;

	p[n - 1] = '\0';
	for (i = n - 1; i > 0; i--, v >>= 3)
		p[i - 1] = (__u8)('0' + (v & 7));
}

/*
 * A member: type '0' for a file, '5' for a directory, whose name ends in
 * '/', or any other. The header is written here a second time, apart
 * from runtime_tar_header(), which the reader holds each member to.
 */
static inline void test_tar_add(struct test_tar *t, const char *name,
				char type, const char *data)
{
	__u8 *h = t->buf + t->len;
	size_t len = data ? strlen(data) : 0, i;
	__u64 sum = 0;

	memset(h, 0, RUNTIME_TAR_BLOCK);
	memcpy(h, name, strlen(name));
	test_tar_octal(h + 100, 8, type == '5' ? 0755 : 0644);
	test_tar_octal(h + 108, 8, 0);
	test_tar_octal(h + 116, 8, 0);
	test_tar_octal(h + 124, 12, len);
	test_tar_octal(h + 136, 12, 0);
	h[156] = (__u8)type;
	memcpy(h + 257, "ustar", 6);
	memcpy(h + 263, "00", 2);
	memset(h + 148, ' ', 8);
	for (i = 0; i < RUNTIME_TAR_BLOCK; i++)
		sum += h[i];
	test_tar_octal(h + 148, 7, sum);
	h[155] = ' ';
	t->len += RUNTIME_TAR_BLOCK;
	memset(t->buf + t->len, 0, (len + RUNTIME_TAR_BLOCK - 1) /
	       RUNTIME_TAR_BLOCK * RUNTIME_TAR_BLOCK);
	if (len)
		memcpy(t->buf + t->len, data, len);
	t->len += (len + RUNTIME_TAR_BLOCK - 1) / RUNTIME_TAR_BLOCK *
		  RUNTIME_TAR_BLOCK;
}

/* The checksum of the header at h written again, after a change to it. */
static inline void test_tar_resum(__u8 *h)
{
	__u64 sum = 0;
	size_t i;

	memset(h + 148, ' ', 8);
	for (i = 0; i < RUNTIME_TAR_BLOCK; i++)
		sum += h[i];
	test_tar_octal(h + 148, 7, sum);
}

static inline void test_tar_end(struct test_tar *t)
{
	memset(t->buf + t->len, 0, 2 * RUNTIME_TAR_BLOCK);
	t->len += 2 * RUNTIME_TAR_BLOCK;
}

#endif /* SHIRUDO_TESTING_UNIT_RUNTIME_TAR_TEST_H */
