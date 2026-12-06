// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <string.h>

#include "runtime_tar.h"
#include "runtime_tar_test.h"
#include "unit.h"

struct seen {
	char	paths[8][RUNTIME_TAR_PATH_MAX + 1];
	bool	dir[8];
	size_t	len[8];
	int	n;
};

static int note(const struct runtime_tar_entry *e, void *ctx)
{
	struct seen *s = ctx;

	if (s->n == 8)
		return -E2BIG;
	memcpy(s->paths[s->n], e->path, strlen(e->path) + 1);
	s->dir[s->n] = e->dir;
	s->len[s->n] = e->len;
	s->n++;
	return 0;
}

static void members_come_in_order_with_their_bytes(void)
{
	static struct test_tar t;
	struct seen s = {};

	t.len = 0;
	test_tar_add(&t, "conf.d/", '5', NULL);
	test_tar_add(&t, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(&t, "ext/", '5', NULL);
	test_tar_add(&t, "ext/8.3/", '5', NULL);
	test_tar_add(&t, "ext/8.3/x.so", '0', "ELF");
	test_tar_end(&t);
	ASSERT_EQ(runtime_tar_each(t.buf, t.len, note, &s), 0);
	ASSERT_EQ(s.n, 5);
	EXPECT_STREQ(s.paths[0], "conf.d");
	EXPECT_TRUE(s.dir[0]);
	EXPECT_STREQ(s.paths[1], "conf.d/shirudo.ini");
	EXPECT_FALSE(s.dir[1]);
	EXPECT_UEQ(s.len[1], strlen("extension=x.so\n"));
	EXPECT_STREQ(s.paths[4], "ext/8.3/x.so");
}

static int each_one(const char *name, char type, const char *data)
{
	static struct test_tar t;
	struct seen s = {};

	t.len = 0;
	test_tar_add(&t, name, type, data);
	test_tar_end(&t);
	return runtime_tar_each(t.buf, t.len, note, &s);
}

/* The walk of the members given as name and type pairs, files of "x". */
static int each_of(const char *const members[][2], size_t n)
{
	static struct test_tar t;
	struct seen s = {};
	size_t i;

	t.len = 0;
	for (i = 0; i < n; i++)
		test_tar_add(&t, members[i][0], members[i][1][0],
			     members[i][1][0] == '0' ? "x" : NULL);
	test_tar_end(&t);
	return runtime_tar_each(t.buf, t.len, note, &s);
}

#define EACH_OF(...) \
	each_of((const char *const[][2]) { __VA_ARGS__ }, \
		ARRAY_SIZE(((const char *const[][2]) { __VA_ARGS__ })))

/* What would land outside the directory, or hidden in it, is refused. */
static void paths_stay_below_and_visible(void)
{
	EXPECT_EQ(each_one("b.so", '0', "x"), 0);
	EXPECT_EQ(each_one("/etc/passwd", '0', "x"), -EINVAL);
	EXPECT_EQ(each_one("../etc", '0', "x"), -EINVAL);
	EXPECT_EQ(each_one("./a", '0', "x"), -EINVAL);
	EXPECT_EQ(each_one(".archive.tar", '0', "x"), -EINVAL);
	EXPECT_EQ(each_one("a\tb", '0', "x"), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/../b", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a//b", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/.b", "0" }), -EINVAL);
}

static void only_files_and_directories(void)
{
	EXPECT_EQ(each_one("link", '2', NULL), -EINVAL);
	EXPECT_EQ(each_one("hard", '1', NULL), -EINVAL);
	EXPECT_EQ(each_one("dev", '3', NULL), -EINVAL);
	EXPECT_EQ(each_one("pax", 'x', "path=a\n"), -EINVAL);
	EXPECT_EQ(each_one("dir/", '5', "data"), -EINVAL);
	/* One spelling each: an old tar's file type and a bare directory. */
	EXPECT_EQ(each_one("file", '\0', "x"), -EINVAL);
	EXPECT_EQ(each_one("dir", '5', NULL), -EINVAL);
	EXPECT_EQ(each_one("file/", '0', "x"), -EINVAL);
}

/* One order, so that a tree has one tar: no path twice, none out of place. */
static void paths_rise_strictly(void)
{
	EXPECT_EQ(EACH_OF({ "a", "0" }, { "b", "0" }), 0);
	EXPECT_EQ(EACH_OF({ "b", "0" }, { "a", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a", "0" }, { "a", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/", "5" }), -EINVAL);
	/* A directory comes right before what it holds, '-' sorting after. */
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/b", "0" }, { "a-b", "0" }), 0);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a-b", "0" }, { "a/b", "0" }),
		  -EINVAL);
	EXPECT_TRUE(runtime_tar_path_cmp("a/b", "a-b") < 0);
	EXPECT_TRUE(runtime_tar_path_cmp("a", "a/b") < 0);
	EXPECT_TRUE(runtime_tar_path_cmp("a/b", "a/b") == 0);
	EXPECT_TRUE(runtime_tar_path_cmp("b", "a/b") > 0);
}

/* Extraction makes each member under one made before it. */
static void a_member_lies_in_a_directory_member(void)
{
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/b/", "5" }, { "a/b/c", "0" },
			  { "a/d", "0" }), 0);
	EXPECT_EQ(EACH_OF({ "a/b", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/b/c", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a", "0" }, { "a/b", "0" }), -EINVAL);
	EXPECT_EQ(EACH_OF({ "a", "0" }, { "a-b", "0" }, { "a/b", "0" }),
		  -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "a/b", "0" }, { "a/b/c", "0" }),
		  -EINVAL);
	EXPECT_EQ(EACH_OF({ "a/", "5" }, { "ab/c", "0" }), -EINVAL);
}

static void a_damaged_tar_is_refused(void)
{
	static struct test_tar t;
	struct seen s = {};

	t.len = 0;
	test_tar_add(&t, "a", '0', "hello");
	test_tar_end(&t);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len - 1, note, &s), -EINVAL);
	EXPECT_EQ(runtime_tar_each(t.buf, RUNTIME_TAR_BLOCK, note, &s),
		  -EINVAL);
	t.buf[0] ^= 1;
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	t.buf[0] ^= 1;
	/* A size past the end. */
	test_tar_octal(t.buf + 124, 12, 1u << 20);
	test_tar_resum(t.buf);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
}

/* Two zero blocks end the tar, and the tar ends with them. */
static void the_end_is_two_zero_blocks_and_nothing_more(void)
{
	static struct test_tar t;
	struct seen s = {};

	t.len = 0;
	test_tar_add(&t, "a", '0', "hello");
	test_tar_end(&t);
	ASSERT_EQ(runtime_tar_each(t.buf, t.len, note, &s), 0);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len - RUNTIME_TAR_BLOCK, note, &s),
		  -EINVAL);
	memset(t.buf + t.len, 0, RUNTIME_TAR_BLOCK);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len + RUNTIME_TAR_BLOCK, note, &s),
		  -EINVAL);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len + 1, note, &s), -EINVAL);
	t.buf[t.len - 1] = 1;
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	t.buf[t.len - 1] = 0;
	/* A member hidden behind the end. */
	t.len -= RUNTIME_TAR_BLOCK;
	test_tar_add(&t, "b", '0', "x");
	test_tar_end(&t);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	/* The tar of no member. */
	EXPECT_EQ(runtime_tar_each(t.buf + t.len - RUNTIME_TAR_END,
				   RUNTIME_TAR_END, note, &s), 0);
}

/* A header is the one the builder writes: its sum alone does not pass it. */
static void a_header_has_one_form(void)
{
	static struct test_tar t;
	__u8 want[RUNTIME_TAR_BLOCK];
	struct seen s = {};

	t.len = 0;
	test_tar_add(&t, "d/", '5', NULL);
	test_tar_add(&t, "d/a", '0', "hello");
	test_tar_end(&t);
	runtime_tar_header(want, "d", true, 0);
	EXPECT_EQ(memcmp(t.buf, want, sizeof(want)), 0);
	runtime_tar_header(want, "d/a", false, 5);
	EXPECT_EQ(memcmp(t.buf + RUNTIME_TAR_BLOCK, want, sizeof(want)), 0);
	ASSERT_EQ(runtime_tar_each(t.buf, t.len, note, &s), 0);

	/* Another mode, an owner, a time, a prefix: each with its sum. */
	test_tar_octal(t.buf + 100, 8, 0777);
	test_tar_resum(t.buf);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	runtime_tar_header(t.buf, "d", true, 0);
	test_tar_octal(t.buf + 108, 8, 1000);
	test_tar_resum(t.buf);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	runtime_tar_header(t.buf, "d", true, 0);
	test_tar_octal(t.buf + 136, 12, 1);
	test_tar_resum(t.buf);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	runtime_tar_header(t.buf, "d", true, 0);
	t.buf[345] = 'p';
	test_tar_resum(t.buf);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	runtime_tar_header(t.buf, "d", true, 0);
	/* Bytes in the padding of a member's data. */
	t.buf[2 * RUNTIME_TAR_BLOCK + 5] = 'x';
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -EINVAL);
	t.buf[2 * RUNTIME_TAR_BLOCK + 5] = 0;
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), 0);
}

static void padded_size_is_whole_blocks(void)
{
	EXPECT_UEQ(runtime_tar_padded(0), 0);
	EXPECT_UEQ(runtime_tar_padded(1), RUNTIME_TAR_BLOCK);
	EXPECT_UEQ(runtime_tar_padded(RUNTIME_TAR_BLOCK), RUNTIME_TAR_BLOCK);
}

static void the_callback_ends_the_walk(void)
{
	static struct test_tar t;
	struct seen s = { .n = 8 };

	t.len = 0;
	test_tar_add(&t, "a", '0', "x");
	test_tar_end(&t);
	EXPECT_EQ(runtime_tar_each(t.buf, t.len, note, &s), -E2BIG);
}

static void path_check(void)
{
	char long_path[RUNTIME_TAR_PATH_MAX + 2];

	EXPECT_TRUE(runtime_tar_path_ok("rules.json"));
	EXPECT_TRUE(runtime_tar_path_ok("ext/8.3/shirudo.so"));
	EXPECT_FALSE(runtime_tar_path_ok(""));
	EXPECT_FALSE(runtime_tar_path_ok("a/"));
	EXPECT_FALSE(runtime_tar_path_ok("a/.hidden"));
	memset(long_path, 'a', sizeof(long_path) - 1);
	long_path[sizeof(long_path) - 1] = '\0';
	EXPECT_FALSE(runtime_tar_path_ok(long_path));
	long_path[RUNTIME_TAR_PATH_MAX] = '\0';
	EXPECT_TRUE(runtime_tar_path_ok(long_path));
}

static const struct unit_case cases[] = {
	UNIT_CASE(members_come_in_order_with_their_bytes),
	UNIT_CASE(paths_stay_below_and_visible),
	UNIT_CASE(only_files_and_directories),
	UNIT_CASE(paths_rise_strictly),
	UNIT_CASE(a_member_lies_in_a_directory_member),
	UNIT_CASE(a_damaged_tar_is_refused),
	UNIT_CASE(the_end_is_two_zero_blocks_and_nothing_more),
	UNIT_CASE(a_header_has_one_form),
	UNIT_CASE(padded_size_is_whole_blocks),
	UNIT_CASE(the_callback_ends_the_walk),
	UNIT_CASE(path_check),
	{}
};

UNIT_SUITE(runtime_tar, cases);
