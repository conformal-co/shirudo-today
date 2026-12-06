// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "selinux.h"
#include "unit.h"

#define CTX(s)	s, sizeof(s) - 1

static void retype_keeps_user_role_and_level(void)
{
	char buf[SELINUX_CONTEXT_MAX];

	ASSERT_EQ(selinux_context_retype(CTX("system_u:object_r:var_run_t:s0"),
					 "lib_t", buf, sizeof(buf)), 0);
	EXPECT_STREQ(buf, "system_u:object_r:lib_t:s0");
	ASSERT_EQ(selinux_context_retype(CTX("unconfined_u:object_r:tmpfs_t:s0-s0:c0.c1023"),
					 "lib_t", buf, sizeof(buf)), 0);
	EXPECT_STREQ(buf, "unconfined_u:object_r:lib_t:s0-s0:c0.c1023");
}

/* A policy without MLS has no level. */
static void retype_takes_a_context_without_a_level(void)
{
	char buf[SELINUX_CONTEXT_MAX];

	ASSERT_EQ(selinux_context_retype(CTX("system_u:object_r:var_run_t"),
					 "lib_t", buf, sizeof(buf)), 0);
	EXPECT_STREQ(buf, "system_u:object_r:lib_t");
}

/* getxattr() counts the terminator the kernel ends a context with. */
static void retype_takes_the_kernels_terminator(void)
{
	static const char ctx[] = "system_u:object_r:var_run_t:s0";
	char buf[SELINUX_CONTEXT_MAX];

	ASSERT_EQ(selinux_context_retype(ctx, sizeof(ctx), "lib_t", buf,
					 sizeof(buf)), 0);
	EXPECT_STREQ(buf, "system_u:object_r:lib_t:s0");
}

static void retype_refuses_what_is_no_context(void)
{
	char buf[SELINUX_CONTEXT_MAX];

	EXPECT_EQ(selinux_context_retype(CTX(""), "lib_t", buf, sizeof(buf)),
		  -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX("unlabeled"), "lib_t", buf,
					 sizeof(buf)), -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX("system_u:object_r"), "lib_t",
					 buf, sizeof(buf)), -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX(":object_r:var_run_t:s0"),
					 "lib_t", buf, sizeof(buf)), -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX("system_u::var_run_t:s0"),
					 "lib_t", buf, sizeof(buf)), -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX("system_u:object_r::s0"),
					 "lib_t", buf, sizeof(buf)), -EINVAL);
	EXPECT_EQ(selinux_context_retype(CTX("system_u:object_r:var_\0run_t:s0"),
					 "lib_t", buf, sizeof(buf)), -EINVAL);
}

static void retype_refuses_what_does_not_fit(void)
{
	char buf[sizeof("system_u:object_r:lib_t:s0")];

	EXPECT_EQ(selinux_context_retype(CTX("system_u:object_r:var_run_t:s0"),
					 "lib_t", buf, sizeof(buf) - 1),
		  -E2BIG);
	ASSERT_EQ(selinux_context_retype(CTX("system_u:object_r:var_run_t:s0"),
					 "lib_t", buf, sizeof(buf)), 0);
	EXPECT_STREQ(buf, "system_u:object_r:lib_t:s0");
}

/* Nothing past len is read: the bytes need no terminator. */
static void retype_reads_no_further_than_len(void)
{
	static const char ctx[] = "system_u:object_r:var_run_t:s0:c1";
	char buf[SELINUX_CONTEXT_MAX];

	ASSERT_EQ(selinux_context_retype(ctx, sizeof(ctx) - 4, "lib_t", buf,
					 sizeof(buf)), 0);
	EXPECT_STREQ(buf, "system_u:object_r:lib_t:s0");
}

static void present_where_selinuxfs_shows_its_state(void)
{
	const char *tmp = getenv("TMPDIR");
	char dir[4096], enforce[4096];
	int fd;

	ASSERT_TRUE(strsprintf(dir, sizeof(dir), "%s/shirudo-unit-selinux-XXXXXX",
			       tmp && tmp[0] ? tmp : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(dir));
	ASSERT_TRUE(strsprintf(enforce, sizeof(enforce), "%s/enforce", dir) > 0);
	EXPECT_FALSE(selinux_present(dir));
	fd = open(enforce, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	EXPECT_TRUE(selinux_present(dir));
	ASSERT_EQ(unlink(enforce), 0);
	ASSERT_EQ(rmdir(dir), 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(retype_keeps_user_role_and_level),
	UNIT_CASE(retype_takes_a_context_without_a_level),
	UNIT_CASE(retype_takes_the_kernels_terminator),
	UNIT_CASE(retype_refuses_what_is_no_context),
	UNIT_CASE(retype_refuses_what_does_not_fit),
	UNIT_CASE(retype_reads_no_further_than_len),
	UNIT_CASE(present_where_selinuxfs_shows_its_state),
	{}
};

UNIT_SUITE(selinux, cases);
