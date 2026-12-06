// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "io.h"
#include "malloc.h"
#include "runtime_tar_test.h"
#include "runtime_tree.h"
#include "unit.h"

/* The directory of a runtime type, as it is before the seal labels one. */
static char dir_path[PATH_MAX];
static int dir = -1;

static void new_dir(void)
{
	strscpy_literal(dir_path, "/tmp/shirudo-unit-tree-XXXXXX");
	ASSERT_TRUE(mkdtemp(dir_path));
	dir = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ASSERT_TRUE(dir >= 0);
}

static int remove_entry(const char *path, const struct stat *st, int type,
			struct FTW *ftw)
{
	return remove(path);
}

static void remove_dir(void)
{
	close(dir);
	ASSERT_EQ(nftw(dir_path, remove_entry, 16, FTW_DEPTH | FTW_PHYS), 0);
}

/* A loader's tar: its ini, and an extension of fill, n bytes long. */
static void loader_tar(struct test_tar *t, const char *ini, char fill, size_t n)
{
	static char ext[4 * RUNTIME_TAR_BLOCK];

	ASSERT_TRUE(n < sizeof(ext));
	memset(ext, fill, n);
	ext[n] = '\0';
	t->len = 0;
	test_tar_add(t, "conf.d/", '5', NULL);
	test_tar_add(t, "conf.d/shirudo.ini", '0', ini);
	test_tar_add(t, "ext/", '5', NULL);
	test_tar_add(t, "ext/x.so", '0', ext);
	test_tar_end(t);
}

/* Whether the file rel under the type's directory holds the len bytes at want. */
static bool holds(const char *rel, const void *want, size_t len)
{
	char path[PATH_MAX];
	size_t have_len = 0;
	char *have;
	bool same;

	ASSERT_TRUE(strsprintf(path, sizeof(path), "%s/%s", dir_path, rel) > 0);
	if (read_file(path, 1u << 20, &have, &have_len))
		return false;
	same = have_len == len && !memcmp(have, want, len);
	xfree(have, have_len + 1);
	return same;
}

static bool holds_str(const char *rel, const char *want)
{
	return holds(rel, want, strlen(want));
}

static int count(const char *name, void *ctx)
{
	int *n = ctx;

	(*n)++;
	return 0;
}

static int leftovers(void)
{
	int n = 0;

	ASSERT_EQ(runtime_tree_leftovers(dir, count, &n), 0);
	return n;
}

static void a_tree_is_its_members_and_its_stamp(void)
{
	static struct test_tar t;
	struct stat st;

	new_dir();
	umask(077);
	loader_tar(&t, "extension=x.so\n", 'a', 3);
	ASSERT_EQ(runtime_tree_install(dir, "loader", t.buf, t.len), 0);
	EXPECT_TRUE(holds_str("loader/conf.d/shirudo.ini", "extension=x.so\n"));
	EXPECT_TRUE(holds_str("loader/ext/x.so", "aaa"));
	EXPECT_TRUE(holds("loader/" RUNTIME_TREE_STAMP, t.buf, t.len));
	/* Every process of the runtime reads it, whatever the umask was. */
	ASSERT_EQ(fstatat(dir, "loader/conf.d", &st, 0), 0);
	EXPECT_EQ(st.st_mode & 07777, 0755);
	ASSERT_EQ(fstatat(dir, "loader/ext/x.so", &st, 0), 0);
	EXPECT_EQ(st.st_mode & 07777, 0644);
	ASSERT_EQ(fstatat(dir, "loader", &st, 0), 0);
	EXPECT_EQ(st.st_mode & 07777, 0755);
	EXPECT_EQ(leftovers(), 0);
	remove_dir();
}

/* An upgrade leaves nothing of the tree before, and no moment without one. */
static void a_tree_replaces_the_one_before_whole(void)
{
	static struct test_tar old, new;

	new_dir();
	loader_tar(&old, "extension=old.so\n", 'a', 3);
	ASSERT_EQ(runtime_tree_install(dir, "loader", old.buf, old.len), 0);
	new.len = 0;
	test_tar_add(&new, "conf.d/", '5', NULL);
	test_tar_add(&new, "conf.d/shirudo.ini", '0', "; unloaded\n");
	test_tar_end(&new);
	ASSERT_EQ(runtime_tree_install(dir, "loader", new.buf, new.len), 0);
	EXPECT_TRUE(holds_str("loader/conf.d/shirudo.ini", "; unloaded\n"));
	EXPECT_TRUE(holds("loader/" RUNTIME_TREE_STAMP, new.buf, new.len));
	EXPECT_EQ(faccessat(dir, "loader/ext", F_OK, 0), -1);
	EXPECT_EQ(leftovers(), 0);
	remove_dir();
}

/*
 * A member that cannot be written, here for a file size limit as a full
 * /run would refuse it, after the ini was: the tree before stays as it
 * was, stamp and all, and nothing is left staged.
 */
static void a_failed_install_leaves_the_tree_before(void)
{
	struct rlimit small = { .rlim_cur = 600, .rlim_max = RLIM_INFINITY };
	struct rlimit none = { RLIM_INFINITY, RLIM_INFINITY };
	static struct test_tar old, new;

	new_dir();
	loader_tar(&old, "extension=old.so\n", 'a', 3);
	ASSERT_EQ(runtime_tree_install(dir, "loader", old.buf, old.len), 0);

	loader_tar(&new, "extension=new.so\n", 'b', 3 * RUNTIME_TAR_BLOCK);
	ASSERT_EQ(signal(SIGXFSZ, SIG_IGN) == SIG_ERR, 0);
	ASSERT_EQ(getrlimit(RLIMIT_FSIZE, &none), 0);
	small.rlim_max = none.rlim_max;
	ASSERT_EQ(setrlimit(RLIMIT_FSIZE, &small), 0);
	EXPECT_EQ(runtime_tree_install(dir, "loader", new.buf, new.len),
		  -EFBIG);
	ASSERT_EQ(setrlimit(RLIMIT_FSIZE, &none), 0);

	EXPECT_TRUE(holds_str("loader/conf.d/shirudo.ini",
			      "extension=old.so\n"));
	EXPECT_TRUE(holds_str("loader/ext/x.so", "aaa"));
	EXPECT_TRUE(holds("loader/" RUNTIME_TREE_STAMP, old.buf, old.len));
	EXPECT_EQ(leftovers(), 0);

	/* The same where there was no tree: none appears. */
	ASSERT_EQ(setrlimit(RLIMIT_FSIZE, &small), 0);
	EXPECT_EQ(runtime_tree_install(dir, "other", new.buf, new.len),
		  -EFBIG);
	ASSERT_EQ(setrlimit(RLIMIT_FSIZE, &none), 0);
	EXPECT_EQ(faccessat(dir, "other", F_OK, 0), -1);
	EXPECT_EQ(leftovers(), 0);
	remove_dir();
}

/* A tar the reader refuses part way has extracted nothing into place. */
static void a_tar_refused_part_way_installs_nothing(void)
{
	static struct test_tar t;

	new_dir();
	t.len = 0;
	test_tar_add(&t, "a", '0', "first");
	test_tar_add(&t, "a", '0', "again");
	test_tar_end(&t);
	EXPECT_EQ(runtime_tree_install(dir, "fix", t.buf, t.len), -EINVAL);
	EXPECT_EQ(faccessat(dir, "fix", F_OK, 0), -1);
	EXPECT_EQ(leftovers(), 0);
	remove_dir();
}

static void a_removed_tree_is_gone_whole(void)
{
	static struct test_tar t;

	new_dir();
	loader_tar(&t, "x\n", 'a', 3);
	ASSERT_EQ(runtime_tree_install(dir, "fix", t.buf, t.len), 0);
	ASSERT_EQ(runtime_tree_remove(dir, "fix"), 0);
	EXPECT_EQ(faccessat(dir, "fix", F_OK, 0), -1);
	EXPECT_EQ(leftovers(), 0);
	EXPECT_EQ(runtime_tree_remove(dir, "fix"), 0);
	EXPECT_EQ(runtime_tree_remove(dir, "never"), 0);
	remove_dir();
}

/*
 * What a stopped install leaves is found, removed by the clean a sync
 * runs, and in the way of no later install.
 */
static void what_a_stopped_install_staged_is_found_and_cleaned(void)
{
	static struct test_tar t;
	int fd;

	new_dir();
	ASSERT_EQ(mkdirat(dir, ".staging", 0755), 0);
	ASSERT_EQ(mkdirat(dir, ".staging/loader", 0755), 0);
	ASSERT_EQ(mkdirat(dir, ".staging/loader/conf.d", 0755), 0);
	fd = openat(dir, ".staging/loader/conf.d/shirudo.ini",
		    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	ASSERT_TRUE(fd >= 0);
	close(fd);
	EXPECT_EQ(leftovers(), 1);
	EXPECT_EQ(faccessat(dir, "loader", F_OK, 0), -1);

	loader_tar(&t, "extension=x.so\n", 'a', 3);
	ASSERT_EQ(runtime_tree_install(dir, "loader", t.buf, t.len), 0);
	EXPECT_TRUE(holds_str("loader/conf.d/shirudo.ini", "extension=x.so\n"));
	EXPECT_EQ(leftovers(), 0);

	ASSERT_EQ(mkdirat(dir, ".staging/other", 0755), 0);
	EXPECT_EQ(leftovers(), 1);
	ASSERT_EQ(runtime_tree_clean(dir), 0);
	EXPECT_EQ(leftovers(), 0);
	EXPECT_EQ(runtime_tree_clean(dir), 0);
	EXPECT_TRUE(holds("loader/" RUNTIME_TREE_STAMP, t.buf, t.len));
	remove_dir();
}

#define KILLS	40

/* The trees a and b by turns, until killed. */
static __noreturn void install_by_turns(const struct test_tar *a,
					const struct test_tar *b)
{
	for (;;) {
		if (runtime_tree_install(dir, "loader", a->buf, a->len) ||
		    runtime_tree_install(dir, "loader", b->buf, b->len))
			_exit(1);
	}
}

/*
 * An install killed at any moment leaves one of the two trees in place,
 * each file of it and its stamp of the same one, and at most what the
 * clean removes beside it.
 */
static void a_killed_install_leaves_one_tree_whole(void)
{
	static struct test_tar a, b;
	const struct test_tar *is;
	struct timespec wait = {};
	int i, status;
	pid_t pid;

	new_dir();
	loader_tar(&a, "extension=a.so\n", 'a', 3 * RUNTIME_TAR_BLOCK);
	loader_tar(&b, "extension=b.so\n", 'b', 2 * RUNTIME_TAR_BLOCK);
	ASSERT_EQ(runtime_tree_install(dir, "loader", a.buf, a.len), 0);
	for (i = 0; i < KILLS; i++) {
		pid = fork();
		ASSERT_TRUE(pid >= 0);
		if (!pid)
			install_by_turns(&a, &b);
		wait.tv_nsec = 200000 + (long)i * 137000;
		nanosleep(&wait, NULL);
		ASSERT_EQ(kill(pid, SIGKILL), 0);
		ASSERT_EQ(waitpid(pid, &status, 0), pid);
		ASSERT_TRUE(WIFSIGNALED(status));

		is = holds("loader/" RUNTIME_TREE_STAMP, a.buf, a.len) ? &a : &b;
		ASSERT_TRUE(holds("loader/" RUNTIME_TREE_STAMP, is->buf,
				  is->len));
		ASSERT_TRUE(holds_str("loader/conf.d/shirudo.ini", is == &a ?
				      "extension=a.so\n" : "extension=b.so\n"));
		ASSERT_TRUE(holds("loader/ext/x.so",
				  is->buf + 5 * RUNTIME_TAR_BLOCK,
				  (is == &a ? 3 : 2) * RUNTIME_TAR_BLOCK));
		ASSERT_TRUE(leftovers() <= 1);
		ASSERT_EQ(runtime_tree_clean(dir), 0);
		ASSERT_EQ(leftovers(), 0);
	}
	remove_dir();
}

static const struct unit_case cases[] = {
	UNIT_CASE(a_tree_is_its_members_and_its_stamp),
	UNIT_CASE(a_tree_replaces_the_one_before_whole),
	UNIT_CASE(a_failed_install_leaves_the_tree_before),
	UNIT_CASE(a_tar_refused_part_way_installs_nothing),
	UNIT_CASE(a_removed_tree_is_gone_whole),
	UNIT_CASE(what_a_stopped_install_staged_is_found_and_cleaned),
	UNIT_CASE(a_killed_install_leaves_one_tree_whole),
	{}
};

UNIT_SUITE(runtime_tree, cases);
