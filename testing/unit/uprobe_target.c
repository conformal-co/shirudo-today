// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "crypto.h"
#include "io.h"
#include "unit.h"
#include "upatch.h"
#include "uprobe_target.h"

#define TARGET		"/usr/sbin/sshd"
#define SIGNED		"the bytes the builder hashed"
#define PLANTED		"other bytes of the same size"

/*
 * A case's tree: proc/<pid>/root links to roots/<name>, as /proc does,
 * and each root holds what the case puts at TARGET.
 */
static char top[PATH_MAX];
static __u64 offsets[] = { 4 };

/* top/<fmt of a and b>, where a format the compiler can check. */
#define path_in(out, cap, fmt, a, b) do {				\
	char rel_[PATH_MAX];						\
									\
	ASSERT_TRUE(strsprintf(rel_, sizeof(rel_), fmt, a, b) > 0);	\
	ASSERT_TRUE(strsprintf(out, cap, "%s/%s", top, rel_) > 0);	\
} while (0)

static void tree(void)
{
	const char *dir = getenv("TMPDIR");
	char path[PATH_MAX];

	ASSERT_TRUE(strsprintf(top, sizeof(top), "%s/shirudo-unit-uprobe-XXXXXX",
			       dir && dir[0] ? dir : "/tmp") > 0);
	ASSERT_TRUE(mkdtemp(top));
	path_in(path, sizeof(path), "proc%s%s", "", "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(path, sizeof(path), "roots%s%s", "", "");
	ASSERT_EQ(mkdir(path, 0700), 0);
}

/*
 * A process pid whose root is roots/<root>, with usr/sbin in it, of the
 * owner roots/<owner>.mnt names: its ns/user is the test's own, and its
 * ns/mnt that file.
 */
static void process_of(const char *pid, const char *root, const char *owner)
{
	char path[PATH_MAX], link[PATH_MAX];
	int fd;

	path_in(path, sizeof(path), "roots/%s%s", root, "");
	if (mkdir(path, 0700))
		ASSERT_EQ(errno, EEXIST);
	path_in(path, sizeof(path), "roots/%s/usr%s", root, "");
	if (mkdir(path, 0700))
		ASSERT_EQ(errno, EEXIST);
	path_in(path, sizeof(path), "roots/%s/usr/sbin%s", root, "");
	if (mkdir(path, 0700))
		ASSERT_EQ(errno, EEXIST);
	path_in(path, sizeof(path), "proc/%s%s", pid, "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(path, sizeof(path), "roots/%s%s", root, "");
	path_in(link, sizeof(link), "proc/%s/root%s", pid, "");
	ASSERT_EQ(symlink(path, link), 0);
	path_in(path, sizeof(path), "proc/%s/ns%s", pid, "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(link, sizeof(link), "proc/%s/ns/user%s", pid, "");
	ASSERT_EQ(symlink("/proc/self/ns/user", link), 0);
	path_in(path, sizeof(path), "roots/%s.mnt%s", owner, "");
	fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(close(fd), 0);
	path_in(link, sizeof(link), "proc/%s/ns/mnt%s", pid, "");
	ASSERT_EQ(symlink(path, link), 0);
}

/* A process of a container of its own. */
static void process(const char *pid, const char *root)
{
	process_of(pid, root, root);
}

static void target_path(char *out, size_t cap, const char *root)
{
	path_in(out, cap, "roots/%s%s", root, TARGET);
}

static void put(const char *root, const char *content)
{
	char path[PATH_MAX];
	int fd;

	target_path(path, sizeof(path), root);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, content, strlen(content)), 0);
	ASSERT_EQ(close(fd), 0);
}

static void signed_spec(struct prog_spec *spec)
{
	static char path[] = TARGET;

	memset(spec, 0, sizeof(*spec));
	spec->kind = UPATCH_ATTACH_UPROBE;
	spec->uprobe_path = path;
	spec->uprobe_offsets = offsets;
	spec->nr_uprobe_offsets = 1;
	spec->target_fd = -1;
	spec->file_bound = true;
	spec->file_size = strlen(SIGNED);
	ASSERT_EQ(sha256_buffer(SIGNED, strlen(SIGNED), spec->file_sha256), 0);
}

struct found {
	struct uprobe_file_id	ids[32];
	__u32			nr;
	int			stop_with;
	enum uprobe_file_known	known;	/* what known() says of every file */
	__u32			asked;
};

static int note_file(int fd, const struct uprobe_file_id *id, void *ctx)
{
	char content[sizeof(SIGNED)] = {};
	struct found *f = ctx;
	struct stat st;

	ASSERT_TRUE(f->nr < ARRAY_SIZE(f->ids));
	ASSERT_EQ(fstat(fd, &st), 0);
	EXPECT_TRUE(S_ISREG(st.st_mode));
	EXPECT_EQ(pread(fd, content, sizeof(content), 0), (ssize_t)strlen(SIGNED));
	if (f->known == UPROBE_FILE_UNKNOWN)
		EXPECT_STREQ(content, SIGNED);
	f->ids[f->nr++] = *id;
	return f->stop_with;
}

static enum uprobe_file_known known(const struct uprobe_file_id *id, void *ctx)
{
	struct found *f = ctx;

	f->asked++;
	return f->known;
}

/* The scan of the case's tree; s is released at the end of the case. */
static int scan(struct found *f, struct uprobe_scan *s)
{
	struct prog_spec spec;
	char proc[PATH_MAX];

	signed_spec(&spec);
	path_in(proc, sizeof(proc), "proc%s%s", "", "");
	return uprobe_target_each(&spec, proc, known, note_file, f, s);
}

static void absent_binary_is_no_file_and_no_error(void)
{
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("1", "host");
	process("20", "c1");
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 0);
	EXPECT_UEQ(s.files, 0);
	EXPECT_UEQ(s.roots, 2);
	EXPECT_FALSE(s.truncated);
	uprobe_scan_release(&s);
}

static void file_with_the_signed_content_is_found(void)
{
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("1", "host");
	process("20", "c1");
	put("c1", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 1);
	EXPECT_UEQ(s.files, 1);
	uprobe_scan_release(&s);
}

static void planted_file_in_an_earlier_root_does_not_hide_the_real_one(void)
{
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("7", "planted");
	process("8", "longer");
	process("20", "real");
	put("planted", PLANTED);
	put("longer", SIGNED " and more");
	put("real", SIGNED);
	ASSERT_UEQ(strlen(PLANTED), strlen(SIGNED));
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 1);
	EXPECT_UEQ(s.roots, 3);
	uprobe_scan_release(&s);
}

/* Opened for reading, a FIFO without a writer would block the scan. */
static void fifo_at_the_path_is_not_opened(void)
{
	struct uprobe_scan s;
	char path[PATH_MAX];
	struct found f = {};

	tree();
	process("7", "fifo");
	process("20", "real");
	target_path(path, sizeof(path), "fifo");
	ASSERT_EQ(mkfifo(path, 0644), 0);
	put("real", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 1);
	uprobe_scan_release(&s);
}

static void symlink_at_the_path_is_not_followed(void)
{
	char path[PATH_MAX], outside[PATH_MAX];
	struct uprobe_scan s;
	struct found f = {};
	int fd;

	tree();
	process("7", "link");
	path_in(outside, sizeof(outside), "outside%s%s", "", "");
	fd = open(outside, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, SIGNED, strlen(SIGNED)), 0);
	ASSERT_EQ(close(fd), 0);
	target_path(path, sizeof(path), "link");
	ASSERT_EQ(symlink(outside, path), 0);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 0);
	uprobe_scan_release(&s);
}

static void symlink_on_the_way_is_not_followed(void)
{
	char elsewhere[PATH_MAX], sbin[PATH_MAX], copy[PATH_MAX];
	struct uprobe_scan s;
	struct found f = {};
	int fd;

	tree();
	process("7", "link");
	path_in(elsewhere, sizeof(elsewhere), "elsewhere%s%s", "", "");
	ASSERT_EQ(mkdir(elsewhere, 0700), 0);
	path_in(copy, sizeof(copy), "elsewhere/sshd%s%s", "", "");
	fd = open(copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write_complete(fd, SIGNED, strlen(SIGNED)), 0);
	ASSERT_EQ(close(fd), 0);
	path_in(sbin, sizeof(sbin), "roots/link/usr/sbin%s%s", "", "");
	ASSERT_EQ(rmdir(sbin), 0);
	ASSERT_EQ(symlink(elsewhere, sbin), 0);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 0);
	uprobe_scan_release(&s);
}

static void every_distinct_file_is_found_once(void)
{
	char first[PATH_MAX], linked[PATH_MAX];
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("5", "a");
	process("6", "a2");
	process("9", "b");
	process("12", "c");
	put("a", SIGNED);
	put("b", SIGNED);
	target_path(first, sizeof(first), "b");
	target_path(linked, sizeof(linked), "c");
	ASSERT_EQ(link(first, linked), 0);
	EXPECT_EQ(scan(&f, &s), 0);
	ASSERT_UEQ(f.nr, 2);
	EXPECT_UEQ(s.files, 2);
	EXPECT_UEQ(s.roots, 4);
	EXPECT_TRUE(memcmp(&f.ids[0], &f.ids[1], sizeof(f.ids[0])) != 0);
	uprobe_scan_release(&s);
}

static void processes_of_one_root_count_once(void)
{
	char path[PATH_MAX], link[PATH_MAX];
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("5", "a");
	put("a", SIGNED);
	path_in(path, sizeof(path), "proc/6%s%s", "", "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(path, sizeof(path), "roots/a%s%s", "", "");
	path_in(link, sizeof(link), "proc/6/root%s%s", "", "");
	ASSERT_EQ(symlink(path, link), 0);
	/* Not a process: /proc holds other entries. */
	path_in(path, sizeof(path), "proc/self%s%s", "", "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 1);
	EXPECT_UEQ(s.roots, 1);
	uprobe_scan_release(&s);
}

static void callback_ends_the_scan(void)
{
	struct found f = { .stop_with = -EXDEV };
	struct uprobe_scan s;

	tree();
	process("5", "a");
	process("9", "b");
	put("a", SIGNED);
	put("b", SIGNED);
	EXPECT_EQ(scan(&f, &s), -EXDEV);
	EXPECT_UEQ(f.nr, 1);
	uprobe_scan_release(&s);
}

static void spec_without_a_digest_is_refused(void)
{
	struct prog_spec spec;
	struct uprobe_scan s;
	struct found f = {};

	tree();
	signed_spec(&spec);
	spec.file_bound = false;
	EXPECT_EQ(uprobe_target_each(&spec, top, NULL, note_file, &f, &s),
		  -EINVAL);
	uprobe_scan_release(&s);
}

static void host_target_is_a_regular_file(void)
{
	struct prog_spec spec;
	char path[PATH_MAX];

	tree();
	process("1", "host");
	signed_spec(&spec);
	spec.file_bound = false;
	target_path(path, sizeof(path), "host");
	spec.uprobe_path = path;
	EXPECT_EQ(uprobe_target_open_host(&spec), -ENOENT);
	ASSERT_EQ(mkfifo(path, 0644), 0);
	EXPECT_EQ(uprobe_target_open_host(&spec), -ESTALE);
	ASSERT_EQ(unlink(path), 0);
	/* A regular file that is no ELF carries no build ID. */
	put("host", SIGNED);
	EXPECT_EQ(uprobe_target_open_host(&spec), -ESTALE);
}

/* A file a caller knows is judged by that, and read by no hash. */
static void known_file_is_not_read(void)
{
	struct found f = { .known = UPROBE_FILE_SIGNED };
	struct uprobe_scan s;

	tree();
	process("5", "a");
	process("9", "b");
	put("a", PLANTED);
	put("b", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.asked, 2);
	EXPECT_UEQ(f.nr, 2);
	ASSERT_UEQ(s.nr_judged, 2);
	EXPECT_TRUE(s.judged[0].is_signed && s.judged[1].is_signed);
	uprobe_scan_release(&s);

	memset(&f, 0, sizeof(f));
	f.known = UPROBE_FILE_OTHER;
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_UEQ(f.nr, 0);
	EXPECT_UEQ(s.nr_judged, 2);
	uprobe_scan_release(&s);
}

/* The judgments are what a later scan of the same pass is told. */
static void every_file_judged_is_listed(void)
{
	const struct uprobe_judged *j;
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("5", "planted");
	process("9", "real");
	put("planted", PLANTED);
	put("real", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	ASSERT_UEQ(f.nr, 1);
	ASSERT_UEQ(s.nr_judged, 2);
	j = uprobe_judged_find(&s, &f.ids[0]);
	ASSERT_TRUE(j);
	EXPECT_TRUE(j->is_signed);
	EXPECT_FALSE(s.judged[0].is_signed);
	uprobe_scan_release(&s);
}

/* A write gives the inode a new id: what was judged of it is void. */
static void written_file_is_another_file(void)
{
	struct uprobe_file_id before;
	struct timespec times[2] = { { 0, UTIME_OMIT }, { 1, 0 } };
	char path[PATH_MAX];
	struct uprobe_scan s;
	struct found f = {};

	tree();
	process("5", "a");
	put("a", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	ASSERT_UEQ(f.nr, 1);
	before = f.ids[0];
	uprobe_scan_release(&s);

	target_path(path, sizeof(path), "a");
	ASSERT_EQ(utimensat(AT_FDCWD, path, times, 0), 0);
	memset(&f, 0, sizeof(f));
	EXPECT_EQ(scan(&f, &s), 0);
	ASSERT_UEQ(f.nr, 1);
	EXPECT_TRUE(memcmp(&before, &f.ids[0], sizeof(before)) != 0);
	uprobe_scan_release(&s);
}

/*
 * Roots and files past an owner's share are passed over, and the roots
 * and files of every other owner are still looked into.
 */
static void owner_gets_its_share_alone(void)
{
	char pid[16], root[16];
	struct uprobe_scan s;
	struct found f = {};
	__u32 i;

	tree();
	for (i = 0; i < UPROBE_OWNER_ROOTS_MAX + 6; i++) {
		ASSERT_TRUE(strsprintf(pid, sizeof(pid), "%u", 100 + i) > 0);
		ASSERT_TRUE(strsprintf(root, sizeof(root), "c%u", i) > 0);
		process_of(pid, root, "crowd");
		put(root, SIGNED);
	}
	process("7", "other");
	put("other", SIGNED);
	EXPECT_EQ(scan(&f, &s), 0);
	EXPECT_TRUE(s.crowded);
	EXPECT_UEQ(s.roots, UPROBE_OWNER_ROOTS_MAX + 1);
	EXPECT_UEQ(s.files, UPROBE_OWNER_FILES_MAX + 1);
	EXPECT_FALSE(s.truncated);
	uprobe_scan_release(&s);
}

/* A file one owner has no share left for is another's to account for. */
static void file_past_a_share_is_another_owners(void)
{
	char pid[16], root[16], path[PATH_MAX], copy[PATH_MAX];
	struct uprobe_file_id want;
	const struct uprobe_judged *j;
	struct uprobe_scan s;
	struct found f = {};
	__u32 i;

	tree();
	process("7", "b");
	put("b", SIGNED);
	/* Owner a's last root holds b's file, linked before the first scan. */
	ASSERT_TRUE(strsprintf(root, sizeof(root), "a%u",
			       UPROBE_OWNER_FILES_MAX) > 0);
	path_in(path, sizeof(path), "roots/%s%s", root, "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(path, sizeof(path), "roots/%s/usr%s", root, "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	path_in(path, sizeof(path), "roots/%s/usr/sbin%s", root, "");
	ASSERT_EQ(mkdir(path, 0700), 0);
	target_path(path, sizeof(path), "b");
	target_path(copy, sizeof(copy), root);
	ASSERT_EQ(link(path, copy), 0);
	EXPECT_EQ(scan(&f, &s), 0);
	ASSERT_UEQ(f.nr, 1);
	want = f.ids[0];
	uprobe_scan_release(&s);

	for (i = 0; i <= UPROBE_OWNER_FILES_MAX; i++) {
		ASSERT_TRUE(strsprintf(pid, sizeof(pid), "%u", 100 + i) > 0);
		ASSERT_TRUE(strsprintf(root, sizeof(root), "a%u", i) > 0);
		process_of(pid, root, "a");
		if (i < UPROBE_OWNER_FILES_MAX)
			put(root, SIGNED);
	}
	memset(&f, 0, sizeof(f));
	EXPECT_EQ(scan(&f, &s), 0);
	j = uprobe_judged_find(&s, &want);
	ASSERT_TRUE(j);
	EXPECT_TRUE(j->is_signed);
	uprobe_scan_release(&s);
}

static const struct unit_case cases[] = {
	UNIT_CASE(absent_binary_is_no_file_and_no_error),
	UNIT_CASE(file_with_the_signed_content_is_found),
	UNIT_CASE(planted_file_in_an_earlier_root_does_not_hide_the_real_one),
	UNIT_CASE(fifo_at_the_path_is_not_opened),
	UNIT_CASE(symlink_at_the_path_is_not_followed),
	UNIT_CASE(symlink_on_the_way_is_not_followed),
	UNIT_CASE(every_distinct_file_is_found_once),
	UNIT_CASE(processes_of_one_root_count_once),
	UNIT_CASE(callback_ends_the_scan),
	UNIT_CASE(spec_without_a_digest_is_refused),
	UNIT_CASE(known_file_is_not_read),
	UNIT_CASE(every_file_judged_is_listed),
	UNIT_CASE(written_file_is_another_file),
	UNIT_CASE(owner_gets_its_share_alone),
	UNIT_CASE(file_past_a_share_is_another_owners),
	UNIT_CASE(host_target_is_a_regular_file),
	{}
};

UNIT_SUITE(uprobe_target, cases);
