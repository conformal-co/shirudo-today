// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * selinux_context_retype() of util/selinux.c, which gives the runtime
 * patches' directory a type every domain reads, on every context of LEN
 * bytes, with the terminator the kernel returns among them or not, every
 * type of up to TYPE_MAX bytes and every capacity: it reads the LEN bytes
 * alone, a context without a user, a role and a type, or with a NUL
 * inside, is -EINVAL, and the result is the user and the role as they
 * were, the new type, and the level from its colon on where there is
 * one, a string that fits the capacity, or -E2BIG with no byte past the
 * capacity written.
 *
 * strsprintf() is a model here, of the one format the function writes
 * with: proof.h's vsnprintf() has no precision.
 */

#include <stdarg.h>
#include <unistd.h>

#include "proof.h"
#include "../../../util/selinux.c"

#define TYPE_MAX	3
#define OUT_MAX		(LEN + TYPE_MAX + 2)

static int formats;

/* "%.*s%s%.*s": at most n bytes of a, the string type, at most m of b. */
int strsprintf(char *buf, size_t size, const char *fmt, ...)
{
	const char *a, *type, *b;
	size_t at = 0, i;
	char out[OUT_MAX];
	int n, m;
	va_list ap;

	__CPROVER_assert(!strcmp(fmt, "%.*s%s%.*s"),
			 "the format the strsprintf() model has");
	formats++;
	va_start(ap, fmt);
	n = va_arg(ap, int);
	a = va_arg(ap, const char *);
	type = va_arg(ap, const char *);
	m = va_arg(ap, int);
	b = va_arg(ap, const char *);
	va_end(ap);
	__CPROVER_assert(n >= 0 && m >= 0, "a precision that is a length");
	for (i = 0; i < (size_t)n && a[i]; i++)
		out[at++] = a[i];
	for (i = 0; type[i]; i++)
		out[at++] = type[i];
	for (i = 0; i < (size_t)m && b[i]; i++)
		out[at++] = b[i];
	if (at >= size) {
		if (size)
			buf[0] = '\0';
		return -E2BIG;
	}
	for (i = 0; i < at; i++)
		buf[i] = out[i];
	buf[at] = '\0';
	return (int)at;
}

void harness(void)
{
	const char *ctx = any_bytes(LEN);
	char type[TYPE_MAX + 1], buf[OUT_MAX + 1], was[OUT_MAX + 1];
	size_t len = LEN, cap, colon[3], colons = 0, tlen, want, i;
	bool valid;
	int ret;

	type[TYPE_MAX] = '\0';
	tlen = strlen(type);
	__CPROVER_assume(cap <= OUT_MAX);
	for (i = 0; i < sizeof(buf); i++)
		was[i] = buf[i];
	ret = selinux_context_retype(ctx, LEN, type, buf, cap);

	/* The context without its terminator, and its first three colons. */
	if (len && !ctx[len - 1])
		len--;
	valid = true;
	for (i = 0; i < len; i++) {
		if (!ctx[i])
			valid = false;
		if (ctx[i] == ':' && colons < 3)
			colon[colons++] = i;
	}
	if (colons < 3)
		colon[2] = len;
	valid = valid && colons >= 2 && colon[0] > 0 &&
		colon[1] > colon[0] + 1 && colon[2] > colon[1] + 1;
	__CPROVER_assert((ret == -EINVAL) == !valid,
			 "a user, a role and a type, no NUL inside, or -EINVAL");
	if (!valid) {
		__CPROVER_assert(!formats, "nothing written for no context");
		return;
	}
	want = colon[1] + 1 + tlen + (len - colon[2]);
	__CPROVER_assert(ret == (want < cap ? 0 : -E2BIG),
			 "a result that fits with its terminator, or -E2BIG");
	for (i = cap; i < sizeof(buf); i++)
		__CPROVER_assert(buf[i] == was[i],
				 "no byte past the capacity written");
	if (ret)
		return;
	for (i = 0; i <= want; i++) {
		char c = '\0';

		if (i <= colon[1])
			c = ctx[i];
		else if (i <= colon[1] + tlen)
			c = type[i - colon[1] - 1];
		else if (i < want)
			c = ctx[colon[2] + i - colon[1] - 1 - tlen];
		__CPROVER_assert(buf[i] == c,
				 "user and role kept, the new type, the level kept");
	}
}
