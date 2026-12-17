// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "io.h"
#include "malloc.h"
#include "runtime_tar_test.h"
#include "tools/shirudo-build/runtime.h"
#include "unit.h"

/* The payload the builder makes of the tar t, as a PHP patch. */
static int payload_of(const struct test_tar *t, __u8 **buf, size_t *len)
{
	char path[] = "/tmp/shirudo-unit-payload-XXXXXX.tar";
	int fd, ret;

	fd = mkstemps(path, 4);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, t->buf, t->len), 0);
	close(fd);
	ret = runtime_payload_read(UPATCH_TYPE_PHP, "fix", path, buf, len);
	unlink(path);
	return ret;
}

static int count(const struct runtime_tar_entry *e, void *ctx)
{
	size_t *n = ctx;

	(*n)++;
	return 0;
}

/*
 * An archive as an operator packs one, unsorted and naming no directory,
 * comes out as the one tar the target's reader takes for its tree.
 */
static void an_archive_packs_into_the_canonical_tar(void)
{
	static struct test_tar in, want;
	size_t len = 0, n = 0;
	__u8 *buf = NULL;

	test_tar_add(&in, "./ext/8.3/x.so", '0', "ELF");
	test_tar_add(&in, "ext-b", '0', "b");
	test_tar_add(&in, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(&in, "ext/a", '0', "a");
	test_tar_end(&in);

	test_tar_add(&want, "conf.d/", '5', NULL);
	test_tar_add(&want, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(&want, "ext/", '5', NULL);
	test_tar_add(&want, "ext/8.3/", '5', NULL);
	test_tar_add(&want, "ext/8.3/x.so", '0', "ELF");
	test_tar_add(&want, "ext/a", '0', "a");
	test_tar_add(&want, "ext-b", '0', "b");
	test_tar_end(&want);

	ASSERT_EQ(payload_of(&in, &buf, &len), 0);
	EXPECT_EQ(runtime_tar_each(buf, len, count, &n), 0);
	EXPECT_UEQ(n, 7);
	ASSERT_UEQ(len, want.len);
	EXPECT_EQ(memcmp(buf, want.buf, len), 0);
	xfree(buf, len + 1);
}

/* The canonical tar is its own canonical tar. */
static void a_canonical_tar_packs_into_itself(void)
{
	static struct test_tar in;
	__u8 *buf = NULL;
	size_t len = 0;

	test_tar_add(&in, "a/", '5', NULL);
	test_tar_add(&in, "a/empty/", '5', NULL);
	test_tar_add(&in, "a/rules.json", '0', "{}");
	test_tar_end(&in);
	ASSERT_EQ(payload_of(&in, &buf, &len), 0);
	ASSERT_UEQ(len, in.len);
	EXPECT_EQ(memcmp(buf, in.buf, len), 0);
	xfree(buf, len + 1);
}

static void a_path_twice_or_a_file_as_a_directory_is_refused(void)
{
	static struct test_tar twice, file_dir, dir_twice;
	__u8 *buf = NULL;
	size_t len = 0;

	test_tar_add(&twice, "a", '0', "1");
	test_tar_add(&twice, "a", '0', "2");
	test_tar_end(&twice);
	EXPECT_EQ(payload_of(&twice, &buf, &len), -EINVAL);

	test_tar_add(&file_dir, "a", '0', "1");
	test_tar_add(&file_dir, "a/b", '0', "2");
	test_tar_end(&file_dir);
	EXPECT_EQ(payload_of(&file_dir, &buf, &len), -EINVAL);

	test_tar_add(&dir_twice, "a/", '5', NULL);
	test_tar_add(&dir_twice, "./a/", '5', NULL);
	test_tar_end(&dir_twice);
	EXPECT_EQ(payload_of(&dir_twice, &buf, &len), -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(an_archive_packs_into_the_canonical_tar),
	UNIT_CASE(a_canonical_tar_packs_into_itself),
	UNIT_CASE(a_path_twice_or_a_file_as_a_directory_is_refused),
	{}
};

UNIT_SUITE(runtime_payload, cases);
