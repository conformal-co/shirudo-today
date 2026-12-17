// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <shirudo/string.h>

#ifdef CONFIG_STOCK_KERNEL
#include "malloc.h"
#endif
#include "paths.h"
#include "unit.h"
#include "upatch_pins.h"
#include "upatch_pins_test.h"

/*
 * readdir() fails only when the kernel or the libc makes it fail, which a
 * test cannot ask for, so these count the reads down and report EIO for the
 * one after the last, as a read that fails partway through does. opendir()
 * opens the directory of the case, because the pin path that the readers
 * resolve is not a directory the test may write. The readers call
 * readdir64, which readdir is with _FILE_OFFSET_BITS=64.
 */
static char test_dir[PATH_MAX];
static int reads_left = -1;

DIR *__real_opendir(const char *path);
DIR *__wrap_opendir(const char *path);
DIR *__wrap_opendir(const char *path)
{
	return __real_opendir(test_dir[0] ? test_dir : path);
}

struct dirent *__real_readdir64(DIR *d);
struct dirent *__wrap_readdir64(DIR *d);
struct dirent *__wrap_readdir64(DIR *d)
{
	if (reads_left == 0) {
		errno = EIO;
		return NULL;
	}
	if (reads_left > 0)
		reads_left--;
	return __real_readdir64(d);
}

/* Supply a pin record without writing to the host's runtime directory. */
static const char *record, *record_path;
static size_t record_len;
static bool record_set;

#ifdef CONFIG_STOCK_KERNEL
int __wrap_read_file(const char *path, size_t max, void *out, size_t *len)
{
	__u8 *buf;

	if (!record_set)
		return __real_read_file(path, max, out, len);
	if (!record || strcmp(path, record_path))
		return -ENOENT;
	if (record_len > max)
		return -EFBIG;
	buf = xcalloc(record_len + 1, 1);
	if (!buf)
		return -ENOMEM;
	memcpy(buf, record, record_len);
	memcpy(out, &buf, sizeof(buf));
	*len = record_len;
	return 0;
}
#else
ssize_t __wrap_getxattr(const char *path, const char *name, void *value,
			size_t size)
{
	if (!record_set)
		return __real_getxattr(path, name, value, size);
	if (!record || strcmp(path, record_path) ||
	    strcmp(name, XATTR_UPROBE_PATH)) {
		errno = ENODATA;
		return -1;
	}
	if (record_len > size) {
		errno = ERANGE;
		return -1;
	}
	memcpy(value, record, record_len);
	return (ssize_t)record_len;
}
#endif

static void supply_pin_record(const char *path, const char *value, size_t len)
{
	record_path = path;
	record = value;
	record_len = len;
	record_set = true;
}

static void read_entries_of(const char *dir, int reads)
{
	ASSERT_TRUE(strscpy(test_dir, dir, sizeof(test_dir)) >= 0);
	reads_left = reads;
}

static void read_entries_of_no_dir(void)
{
	test_dir[0] = '\0';
	reads_left = -1;
}

static void names_are_parsed_strictly(void)
{
	static const char * const ignored[] = {
		"link_", "link_07", "link_1x", "link_-1", "link_+1",
		"link_4294967296", "link_ 1", "links", "xdp_prog_",
		"xdp_prog_01", "xdp_prog_a", "test", "maps", "serializers",
		".", "..",
	};
	struct upatch_pins pins = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(ignored); i++)
		upatch_pins_note(&pins, ignored[i]);
	EXPECT_FALSE(pins.has_link);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_UEQ(pins.nr_xdp_progs, 0);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
}

static void lowest_index_is_kept_in_any_order(void)
{
	struct upatch_pins pins = {};

	upatch_pins_note(&pins, "link_7");
	upatch_pins_note(&pins, "link_4294967295");
	upatch_pins_note(&pins, "link_2");
	upatch_pins_note(&pins, "xdp_prog_3");
	upatch_pins_note(&pins, "xdp_prog_1");
	EXPECT_UEQ(pins.nr_links, 3);
	EXPECT_UEQ(pins.first_link, 2);
	EXPECT_UEQ(pins.nr_xdp_progs, 2);
	EXPECT_UEQ(pins.first_xdp_prog, 1);
}

static void loaded_needs_the_first_link_or_a_program(void)
{
	struct upatch_pins pins = {};

	upatch_pins_note(&pins, "link_1");
	EXPECT_FALSE(upatch_pins_loaded(&pins));
	upatch_pins_note(&pins, "link_0");
	EXPECT_TRUE(upatch_pins_loaded(&pins));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link");
	EXPECT_TRUE(upatch_pins_loaded(&pins));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "xdp_prog_4");
	EXPECT_TRUE(upatch_pins_loaded(&pins));
}

#define FILE_ID	"000102030405060708090a0b0c0d0e0f"

static void uprobe_program_pin_says_loaded_and_file_pins_count(void)
{
	static const char * const ignored[] = {
		"uprobe_prog_", "uprobe_prog_01", "uprobe_prog_x", "uprobe_file_",
		"uprobe_file_1", "uprobe_file_1_", "uprobe_file_1_00",
		"uprobe_file_01_" FILE_ID, "uprobe_file__" FILE_ID,
		"uprobe_file_1_" FILE_ID "0", "uprobe_file_x_" FILE_ID,
	};
	struct upatch_pins pins = {};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(ignored); i++)
		upatch_pins_note(&pins, ignored[i]);
	EXPECT_UEQ(pins.nr_uprobe_progs, 0);
	EXPECT_UEQ(pins.nr_uprobe_files, 0);
	/* A link without the program that owns it keeps nothing loaded. */
	upatch_pins_note(&pins, "uprobe_file_2_" FILE_ID);
	EXPECT_UEQ(pins.nr_uprobe_files, 1);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
	upatch_pins_note(&pins, "uprobe_prog_5");
	upatch_pins_note(&pins, "uprobe_prog_2");
	EXPECT_UEQ(pins.nr_uprobe_progs, 2);
	EXPECT_UEQ(pins.first_uprobe_prog, 2);
	EXPECT_TRUE(upatch_pins_loaded(&pins));
	EXPECT_TRUE(upatch_pins_complete(&pins, 0));
}

static void uprobe_file_pin_is_named_for_program_and_file(void)
{
	struct uprobe_file_id id, back;
	struct upatch_pins pins = {};
	char pin[PATH_MAX];
	const char *entry;
	size_t i;

	for (i = 0; i < sizeof(id.bytes); i++)
		id.bytes[i] = (__u8)i;
	ASSERT_EQ(upatch_uprobe_file_pin(pin, sizeof(pin), "fw", 3, &id), 0);
	entry = strrchr(pin, '/');
	ASSERT_TRUE(entry);
	EXPECT_STREQ(entry + 1, "uprobe_file_3_" FILE_ID);
	upatch_pins_note(&pins, entry + 1);
	EXPECT_UEQ(pins.nr_uprobe_files, 1);
	memset(&back, 0, sizeof(back));
	ASSERT_EQ(upatch_uprobe_file_id(pin, &back), 0);
	EXPECT_EQ(memcmp(&back, &id, sizeof(id)), 0);
	EXPECT_EQ(upatch_uprobe_file_id("/x/uprobe_prog_3", &back), -EINVAL);
	EXPECT_EQ(upatch_uprobe_file_id("/x/uprobe_file_3_zz", &back), -EINVAL);
	ASSERT_EQ(upatch_uprobe_prog_pin(pin, sizeof(pin), "fw", 3), 0);
	entry = strrchr(pin, '/');
	ASSERT_TRUE(entry);
	EXPECT_STREQ(entry + 1, "uprobe_prog_3");
}

static void complete_means_every_link(void)
{
	struct upatch_pins pins = {};

	EXPECT_TRUE(upatch_pins_complete(&pins, 0));
	EXPECT_FALSE(upatch_pins_complete(&pins, 1));
	upatch_pins_note(&pins, "link");
	EXPECT_TRUE(upatch_pins_complete(&pins, 1));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_0");
	EXPECT_FALSE(upatch_pins_complete(&pins, 1));
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));
	upatch_pins_note(&pins, "link_1");
	EXPECT_TRUE(upatch_pins_complete(&pins, 2));
	EXPECT_FALSE(upatch_pins_complete(&pins, 3));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_1");
	upatch_pins_note(&pins, "link_2");
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));

	memset(&pins, 0, sizeof(pins));
	upatch_pins_note(&pins, "link_0");
	upatch_pins_note(&pins, "link_2");
	EXPECT_FALSE(upatch_pins_complete(&pins, 2));
}

static void absent_upatch_has_no_pins(void)
{
	struct upatch_pins pins = { .has_link = true };

	EXPECT_EQ(upatch_pins_read("shirudo-unit-no-such-upatch", &pins),
		  -ENOENT);
	EXPECT_FALSE(pins.has_link);
	EXPECT_EQ(upatch_loaded_pins("shirudo-unit-no-such-upatch"), 0);
	EXPECT_EQ(upatch_pinned("shirudo-unit-no-such-upatch"), 0);
}

static void xdp_program_pins_have_one_name(void)
{
	char pin[PATH_MAX], small[8];
	size_t len;

	ASSERT_EQ(upatch_xdp_prog_pin(pin, sizeof(pin), "fw", 3), 0);
	len = strlen(pin);
	ASSERT_TRUE(len > strlen("/xdp_prog_3"));
	EXPECT_STREQ(pin + len - strlen("/xdp_prog_3"), "/xdp_prog_3");
	EXPECT_EQ(upatch_xdp_prog_pin(small, sizeof(small), "fw", 3),
		  -ENAMETOOLONG);
}

static void an_unpinned_xdp_program_does_not_open(void)
{
	__u32 id = 0;

	EXPECT_TRUE(upatch_xdp_prog_open("shirudo-unit-no-such-upatch", 0,
					 &id) < 0);
	EXPECT_EQ(id, 0);
}

static void link_pins_read_back_as_links(void)
{
	struct upatch_pins pins = {};
	char pin[64], small[8];

	ASSERT_EQ(upatch_link_pin(pin, sizeof(pin), "/d", 4294967295U), 0);
	EXPECT_STREQ(pin, "/d/link_4294967295");
	upatch_pins_note(&pins, pin + strlen("/d/"));
	EXPECT_UEQ(pins.nr_links, 1);
	EXPECT_UEQ(pins.last_link, 4294967295U);
	EXPECT_EQ(upatch_link_pin(small, sizeof(small), "/d", 10),
		  -ENAMETOOLONG);
}

static void payload_of_absent_upatch_is_enoent(void)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	char name[PATH_MAX];

	EXPECT_EQ(upatch_pin_payload("shirudo-unit-no-such-upatch", payload),
		  -ENOENT);
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	EXPECT_EQ(upatch_pin_payload(name, payload), -ENAMETOOLONG);
}

static int count_pinned(const char *name, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

#ifdef CONFIG_STOCK_KERNEL
#define UNIT_PIN_DIR	PIN_STATE_DIR "/shirudo.unit.uprobe"
#else
#define UNIT_PIN_DIR	BPFFS_UPATCHES_DIR "/shirudo~dunit"
#endif

static void the_uprobe_path_reads_back_as_a_string(void)
{
	static const char signed_path[] = "/usr/lib/libunit.so.3";
	char path[UPATCH_UPROBE_PATH_MAX];

	supply_pin_record(UNIT_PIN_DIR, signed_path, strlen(signed_path));
	ASSERT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)), 0);
	EXPECT_STREQ(path, signed_path);
	ASSERT_EQ(upatch_pin_uprobe_path("shirudo.unit", path,
					 sizeof(signed_path)), 0);
	EXPECT_STREQ(path, signed_path);
}

static void a_uprobe_path_with_a_nul_is_refused(void)
{
	static const char cut[] = "/usr/lib\0/libunit.so.3";
	char path[UPATCH_UPROBE_PATH_MAX];

	supply_pin_record(UNIT_PIN_DIR, cut, sizeof(cut) - 1);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -EINVAL);
	supply_pin_record(UNIT_PIN_DIR, cut, strlen(cut) + 1);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -EINVAL);
}

static void a_uprobe_path_the_buffer_cannot_hold_is_refused(void)
{
	static const char signed_path[] = "/usr/lib/libunit.so.3";
	char path[sizeof(signed_path) - 1];

	supply_pin_record(UNIT_PIN_DIR, signed_path, strlen(signed_path));
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -ERANGE);
}

static void a_upatch_without_a_uprobe_has_no_path(void)
{
	char path[UPATCH_UPROBE_PATH_MAX];
	char name[PATH_MAX];

	supply_pin_record(UNIT_PIN_DIR, NULL, 0);
	EXPECT_EQ(upatch_pin_uprobe_path("shirudo.unit", path, sizeof(path)),
		  -ENODATA);
	memset(name, 'a', sizeof(name) - 1);
	name[sizeof(name) - 1] = '\0';
	EXPECT_EQ(upatch_pin_uprobe_path(name, path, sizeof(path)),
		  -ENAMETOOLONG);
}

static void no_pin_directory_is_no_upatch(void)
{
	int seen = 0;

	if (access(BPFFS_UPATCHES_DIR, F_OK) == 0)
		unit_skip("this host has a shirudo pin directory");
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), 0);
	EXPECT_EQ(seen, 0);
}

static int count_link(__u32 index, const char *pin, void *ctx)
{
	(*(int *)ctx)++;
	return 0;
}

static void make_entry(const char *dir, const char *name)
{
	char path[PATH_MAX];
	int fd;

	ASSERT_EQ(path_join(path, sizeof(path), dir, name), 0);
	fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	close(fd);
}

static void drop_entry(const char *dir, const char *name)
{
	char path[PATH_MAX];

	ASSERT_EQ(path_join(path, sizeof(path), dir, name), 0);
	ASSERT_EQ(unlink(path), 0);
}

static void pin_entries_are_walked(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = { "link_0", "link_2", "alpha" };
	struct upatch_pins pins = {};
	size_t i;
	int seen = 0;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);

	read_entries_of(dir, -1);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), 0);
	EXPECT_UEQ(pins.nr_links, 2);
	EXPECT_UEQ(pins.first_link, 0);
	EXPECT_UEQ(pins.last_link, 2);
	EXPECT_EQ(upatch_each_link("shirudo-unit-pins", count_link, &seen), 0);
	EXPECT_UEQ(seen, 2);
	seen = 0;
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), 0);
	EXPECT_UEQ(seen, ARRAY_SIZE(entries));
	read_entries_of_no_dir();

	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

static void a_failed_readdir_is_an_error(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	struct upatch_pins pins = {};
	int seen = 0;

	ASSERT_TRUE(mkdtemp(dir));
	/* Read the "." and ".." of the empty directory, then fail. */
	read_entries_of(dir, 2);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), -EIO);
	EXPECT_UEQ(pins.nr_links, 0);
	reads_left = 2;
	EXPECT_EQ(upatch_loaded_pins("shirudo-unit-pins"), -EIO);
	reads_left = 2;
	EXPECT_EQ(upatch_each_link("shirudo-unit-pins", count_link, &seen),
		  -EIO);
	EXPECT_UEQ(seen, 0);
	reads_left = 2;
	EXPECT_EQ(upatch_each_pinned(count_pinned, &seen), -EIO);
	EXPECT_UEQ(seen, 0);
	read_entries_of_no_dir();
	ASSERT_EQ(rmdir(dir), 0);
}

static void a_failed_read_leaves_no_pins(void)
{
	char dir[] = "/tmp/shirudo-unit-pins-XXXXXX";
	static const char * const entries[] = { "link", "link_0", "link_1" };
	struct upatch_pins pins = {};
	size_t i;

	ASSERT_TRUE(mkdtemp(dir));
	for (i = 0; i < ARRAY_SIZE(entries); i++)
		make_entry(dir, entries[i]);

	/* Four reads succeed, "." and ".." among them: two pins at least. */
	read_entries_of(dir, 4);
	EXPECT_EQ(upatch_pins_read("shirudo-unit-pins", &pins), -EIO);
	EXPECT_FALSE(pins.has_link);
	EXPECT_UEQ(pins.nr_links, 0);
	EXPECT_FALSE(upatch_pins_loaded(&pins));
	read_entries_of_no_dir();

	for (i = 0; i < ARRAY_SIZE(entries); i++)
		drop_entry(dir, entries[i]);
	ASSERT_EQ(rmdir(dir), 0);
}

#ifdef CONFIG_STOCK_KERNEL
static void stock_pin_records_are_separate(void)
{
	static const char value[] = "sample";
	char buf[sizeof(value)];
	size_t len;

	supply_pin_record(PIN_STATE_DIR "/shirudo.unit.pin", value, sizeof(value));
	ASSERT_EQ(upatch_pin_record_read("shirudo.unit", XATTR_PAYLOAD,
					 buf, sizeof(buf), &len), 0);
	EXPECT_UEQ(len, sizeof(value));
	EXPECT_MEMEQ(buf, value, sizeof(value));
	EXPECT_EQ(upatch_pin_record_read("shirudo.unit", XATTR_PROBED,
					 buf, sizeof(buf), &len), -ENODATA);
	supply_pin_record(PIN_STATE_DIR "/shirudo.unit.probed", value, sizeof(value));
	ASSERT_EQ(upatch_pin_record_read("shirudo.unit", XATTR_PROBED,
					 buf, sizeof(buf), &len), 0);
	EXPECT_UEQ(len, sizeof(value));
	EXPECT_MEMEQ(buf, value, sizeof(value));
	EXPECT_EQ(upatch_pin_record_read("shirudo.unit", XATTR_UPROBE_PATH,
					 buf, sizeof(buf), &len), -ENODATA);
	EXPECT_EQ(upatch_pin_record_read("shirudo.unit", "unknown",
					 buf, sizeof(buf), &len), -EINVAL);
}
#endif

static const struct unit_case cases[] = {
	UNIT_CASE(names_are_parsed_strictly),
	UNIT_CASE(lowest_index_is_kept_in_any_order),
	UNIT_CASE(loaded_needs_the_first_link_or_a_program),
	UNIT_CASE(uprobe_program_pin_says_loaded_and_file_pins_count),
	UNIT_CASE(uprobe_file_pin_is_named_for_program_and_file),
	UNIT_CASE(complete_means_every_link),
	UNIT_CASE(absent_upatch_has_no_pins),
	UNIT_CASE(xdp_program_pins_have_one_name),
	UNIT_CASE(an_unpinned_xdp_program_does_not_open),
	UNIT_CASE(link_pins_read_back_as_links),
	UNIT_CASE(payload_of_absent_upatch_is_enoent),
#ifdef CONFIG_STOCK_KERNEL
	UNIT_CASE(stock_pin_records_are_separate),
#endif
	UNIT_CASE(the_uprobe_path_reads_back_as_a_string),
	UNIT_CASE(a_uprobe_path_with_a_nul_is_refused),
	UNIT_CASE(a_uprobe_path_the_buffer_cannot_hold_is_refused),
	UNIT_CASE(a_upatch_without_a_uprobe_has_no_path),
	UNIT_CASE(no_pin_directory_is_no_upatch),
	UNIT_CASE(pin_entries_are_walked),
	UNIT_CASE(a_failed_readdir_is_an_error),
	UNIT_CASE(a_failed_read_leaves_no_pins),
	{}
};

UNIT_SUITE(upatch_pins, cases);
