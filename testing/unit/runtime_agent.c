// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "io.h"
#include "malloc.h"
#include "paths.h"
#include "runtime_agent.h"
#include "runtime_tar_test.h"
#include "runtime_tree.h"
#include "unit.h"

#define RT	RUNTIME_AGENT_DIR

static void agent_path_is_its_jar(void)
{
	char path[64];

	ASSERT_EQ(runtime_agent_path(UPATCH_TYPE_JAVA, "rasp", path,
				     sizeof(path)), 0);
	EXPECT_STREQ(path, JAVA_DIR "/rasp.jar");
	EXPECT_EQ(runtime_agent_path(UPATCH_TYPE_JAVA, "rasp", path, 8),
		  -ENAMETOOLONG);
	/* "java-runtime" is a jar like any other: Java has no loader. */
	ASSERT_EQ(runtime_agent_path(UPATCH_TYPE_JAVA, "java-runtime", path,
				     sizeof(path)), 0);
	EXPECT_STREQ(path, JAVA_DIR "/java-runtime.jar");
}

/* The loader lands where its runtime looks, a patch under patches/. */
static void loader_and_patch_paths(void)
{
	static const struct {
		__u32		type;
		const char	*name;
		const char	*path;
	} want[] = {
		{ UPATCH_TYPE_PYTHON, "python-runtime", RT "/python/sitecustomize.py" },
		{ UPATCH_TYPE_PYTHON, "flask-fix", RT "/python/patches/flask-fix.py" },
		{ UPATCH_TYPE_NODE, "node-runtime", RT "/node/loader.js" },
		{ UPATCH_TYPE_NODE, "lodash", RT "/node/patches/lodash.js" },
		{ UPATCH_TYPE_PHP, "php-runtime",
		  RT "/php/loader/" RUNTIME_TREE_STAMP },
		{ UPATCH_TYPE_PHP, "wp", RT "/php/patches/wp/" RUNTIME_TREE_STAMP },
		/* A patch named as the loader's directory is a patch. */
		{ UPATCH_TYPE_PHP, "loader",
		  RT "/php/patches/loader/" RUNTIME_TREE_STAMP },
	};
	char path[128];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(want); i++) {
		ASSERT_EQ(runtime_agent_path(want[i].type, want[i].name, path,
					     sizeof(path)), 0);
		EXPECT_STREQ(path, want[i].path);
	}
	EXPECT_EQ(runtime_agent_path(UPATCH_TYPE_SIGNED_BPF, "x", path, sizeof(path)),
		  -EINVAL);
}

static void loader_names(void)
{
	EXPECT_TRUE(runtime_agent_is_loader(UPATCH_TYPE_PYTHON, "python-runtime"));
	EXPECT_TRUE(runtime_agent_is_loader(UPATCH_TYPE_PHP, "php-runtime"));
	EXPECT_FALSE(runtime_agent_is_loader(UPATCH_TYPE_PYTHON, "python-runtime2"));
	EXPECT_FALSE(runtime_agent_is_loader(UPATCH_TYPE_PYTHON, "node-runtime"));
	EXPECT_FALSE(runtime_agent_is_loader(UPATCH_TYPE_JAVA, "java-runtime"));
	EXPECT_FALSE(runtime_agent_is_loader(UPATCH_TYPE_SIGNED_BPF, "bpf-runtime"));
}

/* A loader name belongs to its type: a patch cannot take another's place. */
static void a_loader_name_of_another_type_is_refused(void)
{
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PYTHON, "python-runtime",
				      NULL, 0), 0);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PYTHON, "node-runtime",
				      NULL, 0), -ENOTUNIQ);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_JAVA, "python-runtime",
				      NULL, 0), -ENOTUNIQ);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_NODE, "../x", NULL, 0),
		  -EINVAL);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_SIGNED_BPF, "x", NULL, 0), -EINVAL);
}

static void archive_loader_needs_its_entry(void)
{
	static struct test_tar t;

	t.len = 0;
	test_tar_add(&t, "conf.d/", '5', NULL);
	test_tar_add(&t, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(&t, "ext/", '5', NULL);
	test_tar_add(&t, "ext/x.so", '0', "ELF");
	test_tar_end(&t);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "php-runtime", t.buf,
				      t.len), 0);

	t.len = 0;
	test_tar_add(&t, "ext/", '5', NULL);
	test_tar_add(&t, "ext/x.so", '0', "ELF");
	test_tar_end(&t);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "php-runtime", t.buf,
				      t.len), -ENOENT);
	/* A patch needs no entry. */
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "fix", t.buf, t.len),
		  0);
}

/*
 * The loader's tree is a directory of its own: a member named as the
 * patches' directory is a file of the loader like any other.
 */
static void archive_is_a_canonical_tar(void)
{
	static struct test_tar t;

	t.len = 0;
	test_tar_add(&t, "conf.d/", '5', NULL);
	test_tar_add(&t, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(&t, "patches/", '5', NULL);
	test_tar_add(&t, "patches/x.so", '0', "ELF");
	test_tar_end(&t);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "php-runtime", t.buf,
				      t.len), 0);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "php-runtime",
				      "not a tar", 9), -EBADMSG);
	EXPECT_EQ(runtime_agent_check(UPATCH_TYPE_PHP, "fix", t.buf,
				      t.len - RUNTIME_TAR_BLOCK), -EBADMSG);
}

static void options_name_each_agent_in_order(void)
{
	static const char *const names[] = { "a", "b.c" };
	char out[256];
	int len;

	len = java_tool_options(names, 2, out, sizeof(out));
	EXPECT_STREQ(out, "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }"
		     "-javaagent:" JAVA_DIR
		     "/a.jar -javaagent:" JAVA_DIR "/b.c.jar\"\n");
	EXPECT_EQ(len, (int)strlen(out));
	len = java_tool_options(names, 1, out, sizeof(out));
	EXPECT_STREQ(out, "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }"
		     "-javaagent:" JAVA_DIR
		     "/a.jar\"\n");
	EXPECT_EQ(len, (int)strlen(out));
}

/* A line cut short would hand every JVM a broken option. */
static void options_that_do_not_fit_are_refused(void)
{
	static const char *const names[] = { "a", "b" };
	char out[256];
	int full;

	full = java_tool_options(names, 2, out, sizeof(out));
	ASSERT_TRUE(full > 0);
	EXPECT_EQ(java_tool_options(names, 2, out, (size_t)full), -E2BIG);
	EXPECT_EQ(java_tool_options(names, 2, out, 4), -E2BIG);
}

/* Each line adds to what an earlier environment.d file set. */
static void environment_lines_append(void)
{
	static const struct {
		__u32		type;
		const char	*expand;
		const char	*plain;
	} want[] = {
		{ UPATCH_TYPE_PYTHON,
		  "PYTHONPATH=\"" RT "/python${PYTHONPATH:+:$PYTHONPATH}\"\n",
		  "PYTHONPATH=" RT "/python\n" },
		{ UPATCH_TYPE_NODE,
		  "NODE_OPTIONS=\"${NODE_OPTIONS:+$NODE_OPTIONS }--require "
		  RT "/node/loader.js\"\n",
		  "NODE_OPTIONS=--require=" RT "/node/loader.js\n" },
		{ UPATCH_TYPE_PHP,
		  "PHP_INI_SCAN_DIR=\"${PHP_INI_SCAN_DIR}:" RT
		  "/php/loader/conf.d\"\n",
		  "PHP_INI_SCAN_DIR=:" RT "/php/loader/conf.d\n" },
	};
	char out[256];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(want); i++) {
		EXPECT_EQ(runtime_env_line(want[i].type, true, out,
					   sizeof(out)),
			  (int)strlen(want[i].expand));
		EXPECT_STREQ(out, want[i].expand);
		EXPECT_EQ(runtime_env_line(want[i].type, false, out,
					   sizeof(out)),
			  (int)strlen(want[i].plain));
		EXPECT_STREQ(out, want[i].plain);
		/* No blank in a plain value: a shell reads it as docker does. */
		EXPECT_FALSE(strchr(out, ' '));
	}
	EXPECT_EQ(runtime_env_line(UPATCH_TYPE_JAVA, true, out, sizeof(out)),
		  -EINVAL);
	EXPECT_EQ(runtime_env_line(UPATCH_TYPE_PYTHON, true, out, 8), -E2BIG);
}

static void display_names(void)
{
	EXPECT_STREQ(runtime_type_display(UPATCH_TYPE_JAVA), "Java");
	EXPECT_STREQ(runtime_type_display(UPATCH_TYPE_NODE), "Node.js");
	EXPECT_STREQ(runtime_type_display(UPATCH_TYPE_PHP), "PHP");
	EXPECT_FALSE(runtime_type_display(UPATCH_TYPE_SIGNED_BPF));
	EXPECT_TRUE(runtime_type_archive(UPATCH_TYPE_PHP));
	EXPECT_FALSE(runtime_type_archive(UPATCH_TYPE_NODE));
}

static void agent_without_archive_is_not_loaded(void)
{
	EXPECT_FALSE(runtime_agent_loaded("shirudo-unit-no-such-upatch"));
}

static void write_text(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);

	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, text, strlen(text)), 0);
	close(fd);
}

/*
 * /run on a file system of this process alone, with the directories init
 * makes there: as root in a mount namespace, or as anyone in a user
 * namespace where the kernel gives one.
 */
static void private_run(void)
{
	uid_t uid = geteuid();
	gid_t gid = getegid();
	char map[64];

	if (unshare(uid ? CLONE_NEWUSER | CLONE_NEWNS : CLONE_NEWNS))
		unit_skip("cannot make a mount namespace");
	if (uid) {
		write_text("/proc/self/setgroups", "deny");
		ASSERT_TRUE(strsprintf(map, sizeof(map), "0 %u 1", uid) > 0);
		write_text("/proc/self/uid_map", map);
		ASSERT_TRUE(strsprintf(map, sizeof(map), "0 %u 1", gid) > 0);
		write_text("/proc/self/gid_map", map);
	}
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	if (mount("tmpfs", "/run", "tmpfs", 0, "mode=0755"))
		unit_skip("cannot mount a /run of its own");
	umask(077);
	if (runtime_agent_dir_prepare())
		unit_skip("cannot label the directories of the agents");
}

static bool holds(const char *path, const char *want)
{
	size_t len = 0;
	char *have;
	bool same;

	if (read_file(path, 1u << 20, &have, &len))
		return false;
	same = len == strlen(want) && !memcmp(have, want, len);
	xfree(have, len + 1);
	return same;
}

static bool starts_with(const char *path, const char *want)
{
	size_t len = 0;
	char *have;
	bool same;

	if (read_file(path, 1u << 20, &have, &len))
		return false;
	same = len >= strlen(want) && !memcmp(have, want, strlen(want));
	xfree(have, len + 1);
	return same;
}

static bool there(const char *path)
{
	struct stat st;

	return !lstat(path, &st);
}

static void php_loader_tar(struct test_tar *t)
{
	t->len = 0;
	test_tar_add(t, "conf.d/", '5', NULL);
	test_tar_add(t, "conf.d/shirudo.ini", '0', "extension=x.so\n");
	test_tar_add(t, "ext/", '5', NULL);
	test_tar_add(t, "ext/x.so", '0', "ELF");
	test_tar_end(t);
}

static void php_patch_tar(struct test_tar *t)
{
	t->len = 0;
	test_tar_add(t, "rules.json", '0', "{}");
	test_tar_end(t);
}

/* One of each: a jar, and of each runtime its loader and a patch. */
static void install_one_of_each(void)
{
	static struct test_tar loader, patch;

	php_loader_tar(&loader);
	php_patch_tar(&patch);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_JAVA, "rasp", "JAR", 3), 0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_PYTHON, "python-runtime",
					"import sys\n", 11), 0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_PYTHON, "flask-fix",
					"pass\n", 5), 0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_NODE, "node-runtime",
					"1;\n", 3), 0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_NODE, "lodash", "2;\n", 3),
		  0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_PHP, "php-runtime",
					loader.buf, loader.len), 0);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_PHP, "wp", patch.buf,
					patch.len), 0);
}

struct names {
	char	seen[8][UPATCH_NAME_MAX + 1];
	int	n;
};

static int note_name(const char *name, void *ctx)
{
	struct names *names = ctx;

	if (names->n < 8)
		ASSERT_TRUE(strscpy(names->seen[names->n], name,
				    sizeof(names->seen[0])) >= 0);
	names->n++;
	return 0;
}

static void each_payload_lands_where_its_runtime_reads(void)
{
	struct stat st;

	private_run();
	install_one_of_each();
	EXPECT_TRUE(holds(JAVA_DIR "/rasp.jar", "JAR"));
	EXPECT_TRUE(holds(RT "/python/sitecustomize.py", "import sys\n"));
	EXPECT_TRUE(holds(RT "/python/patches/flask-fix.py", "pass\n"));
	EXPECT_TRUE(holds(RT "/node/loader.js", "1;\n"));
	EXPECT_TRUE(holds(RT "/node/patches/lodash.js", "2;\n"));
	EXPECT_TRUE(holds(RT "/php/loader/conf.d/shirudo.ini",
			  "extension=x.so\n"));
	EXPECT_TRUE(holds(RT "/php/loader/ext/x.so", "ELF"));
	EXPECT_TRUE(holds(RT "/php/patches/wp/rules.json", "{}"));
	/* The type's directory holds the two and what stages them. */
	EXPECT_FALSE(there(RT "/php/conf.d"));
	EXPECT_FALSE(there(RT "/php/ext"));
	ASSERT_EQ(stat(RT "/php/loader/ext/x.so", &st), 0);
	EXPECT_EQ(st.st_mode & 07777, 0644);
	ASSERT_EQ(stat(RT "/php/patches/wp", &st), 0);
	EXPECT_EQ(st.st_mode & 07777, 0755);
	/* No archive backs any of them: a load stopped before its own. */
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 7);
}

/*
 * The environment of a service started before an unload still names the
 * jar, the loader file and the scan directory: each stays, a no-op its
 * runtime starts with, and the patches go or do nothing.
 */
static void a_retired_agent_leaves_what_the_environment_names(void)
{
	size_t len = 0;
	char *jar;

	private_run();
	install_one_of_each();
	ASSERT_EQ(runtime_agents_sync(), 0);

	ASSERT_EQ(read_file(JAVA_DIR "/rasp.jar", 1u << 20, &jar, &len), 0);
	EXPECT_TRUE(len > 4 &&
		    !memcmp(jar, "PK\003\004", sizeof("PK\003\004") - 1));
	xfree(jar, len + 1);
	EXPECT_TRUE(starts_with(RT "/python/sitecustomize.py",
				"# unloaded by shirudo: runs the sitecustomize"));
	EXPECT_TRUE(holds(RT "/python/patches/flask-fix.py",
			  "# unloaded by shirudo\n"));
	EXPECT_TRUE(holds(RT "/node/loader.js", "// unloaded by shirudo\n"));
	EXPECT_TRUE(holds(RT "/node/patches/lodash.js",
			  "// unloaded by shirudo\n"));
	EXPECT_TRUE(holds(RT "/php/loader/conf.d/shirudo.ini",
			  "; unloaded by shirudo\n"));
	EXPECT_FALSE(there(RT "/php/loader/ext"));
	EXPECT_FALSE(there(RT "/php/patches/wp"));
	EXPECT_FALSE(there(RUNTIME_ENV_PATH));
	EXPECT_FALSE(there(JAVA_ENV_PATH));
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);

	/* Again changes nothing, and a retire by name finds them retired. */
	ASSERT_EQ(runtime_agents_sync(), 0);
	EXPECT_EQ(runtime_agent_retire(UPATCH_TYPE_PHP, "php-runtime"), 0);
	EXPECT_EQ(runtime_agent_retire(UPATCH_TYPE_PHP, "wp"), 0);
	EXPECT_EQ(runtime_agent_retire(UPATCH_TYPE_PYTHON, "python-runtime"),
		  0);
	EXPECT_TRUE(holds(RT "/php/loader/conf.d/shirudo.ini",
			  "; unloaded by shirudo\n"));
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);
}

/*
 * What an install that was stopped left staged, and a tree that lost
 * its stamp, are reported under the name of their upatch, and gone
 * after the next sync.
 */
static void a_half_applied_tree_is_reported_and_cleaned(void)
{
	static struct test_tar loader;
	struct names names = {};

	private_run();
	php_loader_tar(&loader);
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);
	ASSERT_EQ(mkdir(RT "/php", 0755), 0);
	ASSERT_EQ(mkdir(RT "/php/.staging", 0755), 0);
	ASSERT_EQ(mkdir(RT "/php/.staging/loader", 0755), 0);
	ASSERT_EQ(mkdir(RT "/php/patches", 0755), 0);
	ASSERT_EQ(mkdir(RT "/php/patches/.staging", 0755), 0);
	ASSERT_EQ(mkdir(RT "/php/patches/.staging/wp", 0755), 0);
	EXPECT_EQ(runtime_agents_unbacked(note_name, &names), 2);
	ASSERT_EQ(names.n, 2);
	EXPECT_STREQ(names.seen[0], "php-runtime");
	EXPECT_STREQ(names.seen[1], "wp");
	ASSERT_EQ(runtime_agents_sync(), 0);
	EXPECT_FALSE(there(RT "/php/.staging"));
	EXPECT_FALSE(there(RT "/php/patches/.staging"));
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);
}

static void a_tree_without_its_stamp_is_reported_and_retired(void)
{
	static struct test_tar loader;
	struct names names = {};

	private_run();
	php_loader_tar(&loader);
	ASSERT_EQ(runtime_agent_install(UPATCH_TYPE_PHP, "php-runtime",
					loader.buf, loader.len), 0);
	ASSERT_EQ(runtime_agents_sync(), 0);
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);
	ASSERT_EQ(unlink(RT "/php/loader/" RUNTIME_TREE_STAMP), 0);
	EXPECT_EQ(runtime_agents_unbacked(note_name, &names), 1);
	EXPECT_STREQ(names.seen[0], "php-runtime");
	ASSERT_EQ(runtime_agents_sync(), 0);
	EXPECT_TRUE(holds(RT "/php/loader/conf.d/shirudo.ini",
			  "; unloaded by shirudo\n"));
	EXPECT_EQ(runtime_agents_unbacked(NULL, NULL), 0);
}

static const struct unit_case cases[] = {
	UNIT_CASE(agent_path_is_its_jar),
	UNIT_CASE(loader_and_patch_paths),
	UNIT_CASE(loader_names),
	UNIT_CASE(a_loader_name_of_another_type_is_refused),
	UNIT_CASE(archive_loader_needs_its_entry),
	UNIT_CASE(archive_is_a_canonical_tar),
	UNIT_CASE(options_name_each_agent_in_order),
	UNIT_CASE(options_that_do_not_fit_are_refused),
	UNIT_CASE(environment_lines_append),
	UNIT_CASE(display_names),
	UNIT_CASE(agent_without_archive_is_not_loaded),
	UNIT_CASE(each_payload_lands_where_its_runtime_reads),
	UNIT_CASE(a_retired_agent_leaves_what_the_environment_names),
	UNIT_CASE(a_half_applied_tree_is_reported_and_cleaned),
	UNIT_CASE(a_tree_without_its_stamp_is_reported_and_retired),
	{}
};

UNIT_SUITE(runtime_agent, cases);
