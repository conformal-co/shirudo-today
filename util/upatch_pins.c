// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "io.h"
#include "malloc.h"
#include "paths.h"
#include "seal.h"
#include "upatch.h"
#include "upatch_pins.h"

static bool pin_index(const char *entry, const char *prefix, __u32 *out)
{
	__u64 value;

	entry = str_after_prefix(entry, prefix);
	if (!entry)
		return false;
	if (entry[0] == '0' && entry[1])
		return false;
	if (parse_u64(entry, strlen(entry), UINT32_MAX, &value))
		return false;
	*out = (__u32)value;
	return true;
}

void upatch_pins_note(struct upatch_pins *pins, const char *entry)
{
	__u32 index;

	if (!strcmp(entry, "link")) {
		pins->has_link = true;
	} else if (pin_index(entry, LINK_PIN_PREFIX, &index)) {
		if (!pins->nr_links || index < pins->first_link)
			pins->first_link = index;
		if (!pins->nr_links || index > pins->last_link)
			pins->last_link = index;
		pins->nr_links++;
	} else if (pin_index(entry, XDP_PROG_PIN_PREFIX, &index)) {
		if (!pins->nr_xdp_progs || index < pins->first_xdp_prog)
			pins->first_xdp_prog = index;
		pins->nr_xdp_progs++;
	}
}

/*
 * Only link_0 stands for the numbered links: a non-XDP upatch that has
 * lost it must still read as not loaded, where restore calls that
 * tampering. XDP link pins come and go with devices, so its program pin
 * says it is loaded.
 */
bool upatch_pins_loaded(const struct upatch_pins *pins)
{
	return pins->has_link || (pins->nr_links && !pins->first_link) ||
	       pins->nr_xdp_progs;
}

bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach)
{
	if (!nr_attach)
		return true;
	if (nr_attach == 1)
		return pins->has_link;
	return pins->nr_links == nr_attach && !pins->first_link &&
	       pins->last_link == nr_attach - 1;
}

int upatch_pins_read(const char *name, struct upatch_pins *out)
{
	struct upatch_pins pins = {};
	char dir[PATH_MAX];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	memset(out, 0, sizeof(*out));
	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while ((e = readdir(d))) {
		upatch_pins_note(&pins, e->d_name);
		errno = 0;
	}
	if (errno)
		ret = -errno;
	else
		*out = pins;
	closedir(d);
	return ret;
}

int upatch_loaded_pins(const char *name)
{
	struct upatch_pins pins;
	int ret;

	ret = upatch_pins_read(name, &pins);
	if (ret == -ENOENT)
		return 0;
	if (ret)
		return ret;
	return upatch_pins_loaded(&pins);
}

int upatch_pinned(const char *name)
{
	char dir[PATH_MAX];
	struct stat st;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (stat(dir, &st) == 0)
		return 1;
	return errno == ENOENT ? 0 : -errno;
}

int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx)
{
	char dir[PATH_MAX], pin[PATH_MAX + NAME_MAX + 2];
	struct dirent *e;
	int ret = 0;
	DIR *d;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	d = opendir(dir);
	if (!d)
		return -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		__u32 index;

		if (!pin_index(e->d_name, LINK_PIN_PREFIX, &index))
			continue;
		if (strsprintf(pin, sizeof(pin), "%s/%s", dir, e->d_name) < 0)
			ret = -ENAMETOOLONG;
		else
			ret = cb(index, pin, ctx);
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	return ret;
}

int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index)
{
	return strsprintf(out, cap, "%s/" LINK_PIN_PREFIX "%u", dir, index) < 0 ?
	       -ENAMETOOLONG : 0;
}

int upatch_xdp_prog_pin(char *out, size_t cap, const char *name, __u32 index)
{
	char entry[32];

	if (strsprintf(entry, sizeof(entry), XDP_PROG_PIN_PREFIX "%u", index) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

int upatch_xdp_prog_open(const char *name, __u32 index, __u32 *id)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	char pin[PATH_MAX];
	int fd, ret;

	if (upatch_xdp_prog_pin(pin, sizeof(pin), name, index))
		return -ENAMETOOLONG;
	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_prog_get_info_by_fd(fd, &info, &len);
	if (!ret && info.type != BPF_PROG_TYPE_XDP)
		ret = -ESTALE;
	if (ret) {
		close(fd);
		return ret;
	}
	*id = info.id;
	return fd;
}

#ifdef CONFIG_STOCK_KERNEL
/* The stock bpffs has no xattrs. Keep one root-only file per record. */
static const struct {
	const char *attr;
	const char *suffix;
} pin_records[] = {
	{ XATTR_PAYLOAD, "pin" },
	{ XATTR_PROBED, "probed" },
	{ XATTR_UPROBE_PATH, "uprobe" },
};

static int pin_record_path(char *out, size_t cap, const char *name, const char *attr)
{
	if (!upatch_name_valid(name))
		return -EINVAL;
	for (size_t i = 0; i < ARRAY_SIZE(pin_records); i++) {
		if (strcmp(attr, pin_records[i].attr))
			continue;
		return strsprintf(out, cap, "%s/%s.%s", PIN_STATE_DIR, name,
				  pin_records[i].suffix) < 0 ? -ENAMETOOLONG : 0;
	}
	return -EINVAL;
}

int upatch_pin_record_set(const char *name, const char *attr, const void *value, size_t len)
{
	char path[PATH_MAX];
	int ret;

	ret = pin_record_path(path, sizeof(path), name, attr);
	if (!ret)
		ret = seal_mkdir_p(PIN_STATE_DIR, 0700);
	if (!ret)
		ret = seal_write_file(path, value, len, 0600);
	return ret;
}

int upatch_pin_records_clear(const char *name)
{
	char path[PATH_MAX];
	int first = 0;

	for (size_t i = 0; i < ARRAY_SIZE(pin_records); i++) {
		int ret = pin_record_path(path, sizeof(path), name, pin_records[i].attr);

		if (ret)
			return ret;
		if (unlink(path) && errno != ENOENT && !first)
			first = -errno;
	}
	return first;
}

int upatch_pin_record_read(const char *name, const char *attr, void *out, size_t cap,
			   size_t *len)
{
	char path[PATH_MAX];
	__u8 *buf = NULL;
	size_t n;
	int ret;

	ret = pin_record_path(path, sizeof(path), name, attr);
	if (ret)
		return ret;
	ret = read_file(path, cap, &buf, &n);
	if (ret == -EFBIG)
		return -ERANGE;
	if (ret)
		return ret == -ENOENT ? -ENODATA : ret;
	memcpy(out, buf, n);
	xfree(buf, n + 1);
	*len = n;
	return 0;
}

/* As getxattr() fails: -ENOENT without the pins, -ENODATA without a record. */
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	char dir[PATH_MAX];
	size_t len;
	int ret;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (access(dir, F_OK))
		return -errno;
	ret = upatch_pin_record_read(name, XATTR_PAYLOAD, out, UPATCH_PAYLOAD_HASH_LEN, &len);
	if (ret)
		return ret;
	return len == UPATCH_PAYLOAD_HASH_LEN ? 0 : -EINVAL;
}
#else
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	char dir[PATH_MAX];
	ssize_t n;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	n = getxattr(dir, XATTR_PAYLOAD, out, UPATCH_PAYLOAD_HASH_LEN);
	if (n < 0)
		return -errno;
	return n == UPATCH_PAYLOAD_HASH_LEN ? 0 : -EINVAL;
}
#endif

int upatch_pin_uprobe_path(const char *name, char *out, size_t cap)
{
	char dir[PATH_MAX];
#ifdef CONFIG_STOCK_KERNEL
	size_t len;
	int ret;
#else
	ssize_t n;
#endif

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
#ifdef CONFIG_STOCK_KERNEL
	ret = upatch_pin_record_read(name, XATTR_UPROBE_PATH, out, cap - 1, &len);
	return ret ? ret : span_to_str(out, cap, out, len);
#else
	n = getxattr(dir, XATTR_UPROBE_PATH, out, cap - 1);
	if (n < 0)
		return -errno;
	return span_to_str(out, cap, out, (size_t)n);
#endif
}

int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct dirent *e;
	int ret = 0;
	DIR *d;

	d = opendir(BPFFS_UPATCHES_DIR);
	if (!d)
		return errno == ENOENT ? 0 : -errno;
	errno = 0;
	while (!ret && (e = readdir(d))) {
		char name[UPATCH_NAME_MAX + 1];

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..") ||
		    upatch_name_from_bpffs(name, sizeof(name), e->d_name))
			continue;
		ret = cb(name, ctx);
		errno = 0;
	}
	if (!e && errno && !ret)
		ret = -errno;
	closedir(d);
	return ret;
}
