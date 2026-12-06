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
#include <sys/xattr.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <linux/bpf.h>

#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "hex.h"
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

/* uprobe_file_<index>_<id in hex> */
static bool uprobe_file_index(const char *entry, __u32 *out)
{
	char digits[16];
	const char *id;
	__u64 value;
	size_t len;

	entry = str_after_prefix(entry, UPROBE_FILE_PIN_PREFIX);
	if (!entry)
		return false;
	id = strchr(entry, '_');
	if (!id)
		return false;
	len = (size_t)(id - entry);
	if (!len || len >= sizeof(digits) || (entry[0] == '0' && len > 1) ||
	    strlen(id + 1) != 2 * sizeof(((struct uprobe_file_id *)0)->bytes))
		return false;
	memcpy(digits, entry, len);
	digits[len] = '\0';
	if (parse_u64(digits, len, UINT32_MAX, &value))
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
	} else if (pin_index(entry, UPROBE_PROG_PIN_PREFIX, &index)) {
		if (!pins->nr_uprobe_progs || index < pins->first_uprobe_prog)
			pins->first_uprobe_prog = index;
		pins->nr_uprobe_progs++;
	} else if (uprobe_file_index(entry, &index)) {
		pins->nr_uprobe_files++;
	}
}

/*
 * Only link_0 stands for the numbered links: a non-XDP upatch that has
 * lost it must still read as not loaded, where restore calls that
 * tampering. XDP link pins come and go with devices, and those of a
 * uprobe bound to a file's content with the files, so the program pin
 * of either says it is loaded.
 */
bool upatch_pins_loaded(const struct upatch_pins *pins)
{
	return pins->has_link || (pins->nr_links && !pins->first_link) ||
	       pins->nr_xdp_progs || pins->nr_uprobe_progs;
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

static bool link_index(const char *entry, __u32 *out)
{
	return pin_index(entry, LINK_PIN_PREFIX, out);
}

static int each_pin(const char *name, bool (*index_of)(const char *, __u32 *),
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

		if (!index_of(e->d_name, &index))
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

int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx)
{
	return each_pin(name, link_index, cb, ctx);
}

int upatch_uprobe_file_id(const char *pin, struct uprobe_file_id *id)
{
	const char *entry = strrchr(pin, '/');
	__u32 index;

	entry = entry ? entry + 1 : pin;
	if (!uprobe_file_index(entry, &index))
		return -EINVAL;
	return hex_decode(strrchr(entry, '_') + 1, id->bytes, sizeof(id->bytes));
}

int upatch_each_uprobe_file(const char *name,
			    int (*cb)(__u32 index, const char *pin, void *ctx),
			    void *ctx)
{
	return each_pin(name, uprobe_file_index, cb, ctx);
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

/* The fd of the program pinned at pin, of type, its id in *id, or -errno. */
static int prog_pin_open(const char *pin, __u32 type, __u32 *id)
{
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	int fd, ret;

	fd = bpf_obj_get(pin);
	if (fd < 0)
		return -errno;
	ret = bpf_prog_get_info_by_fd(fd, &info, &len);
	if (!ret && info.type != type)
		ret = -ESTALE;
	if (ret) {
		close(fd);
		return ret;
	}
	*id = info.id;
	return fd;
}

int upatch_xdp_prog_open(const char *name, __u32 index, __u32 *id)
{
	char pin[PATH_MAX];

	if (upatch_xdp_prog_pin(pin, sizeof(pin), name, index))
		return -ENAMETOOLONG;
	return prog_pin_open(pin, BPF_PROG_TYPE_XDP, id);
}

int upatch_uprobe_prog_pin(char *out, size_t cap, const char *name, __u32 index)
{
	char entry[32];

	if (strsprintf(entry, sizeof(entry), UPROBE_PROG_PIN_PREFIX "%u", index) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

int upatch_uprobe_prog_open(const char *name, __u32 index, __u32 *id)
{
	char pin[PATH_MAX];

	if (upatch_uprobe_prog_pin(pin, sizeof(pin), name, index))
		return -ENAMETOOLONG;
	return prog_pin_open(pin, BPF_PROG_TYPE_KPROBE, id);
}

int upatch_uprobe_file_pin(char *out, size_t cap, const char *name, __u32 index,
			   const struct uprobe_file_id *id)
{
	char entry[sizeof(UPROBE_FILE_PIN_PREFIX) + 16 + 2 * sizeof(id->bytes)];
	char hex[2 * sizeof(id->bytes) + 1];

	hex_encode(id->bytes, sizeof(id->bytes), hex);
	if (strsprintf(entry, sizeof(entry), UPROBE_FILE_PIN_PREFIX "%u_%s", index,
		       hex) < 0 ||
	    upatch_pin_path(out, cap, name, entry, NULL))
		return -ENAMETOOLONG;
	return 0;
}

#ifdef CONFIG_STOCK_KERNEL
/* A stock kernel's bpffs takes no xattr: a root-only file per upatch. */
static int pin_record_path(char *out, size_t cap, const char *name)
{
	if (!upatch_name_valid(name))
		return -EINVAL;
	return strsprintf(out, cap, "%s/%s.pin", PIN_STATE_DIR, name) < 0 ?
	       -ENAMETOOLONG : 0;
}

int upatch_pin_payload_set(const char *name,
			   const __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	char path[PATH_MAX];
	int ret;

	ret = pin_record_path(path, sizeof(path), name);
	if (!ret)
		ret = seal_mkdir_p(PIN_STATE_DIR, 0700);
	if (!ret)
		ret = seal_write_file(path, payload, UPATCH_PAYLOAD_HASH_LEN,
				      0600);
	return ret;
}

int upatch_pin_payload_clear(const char *name)
{
	char path[PATH_MAX];
	int ret;

	ret = pin_record_path(path, sizeof(path), name);
	if (!ret && unlink(path) && errno != ENOENT)
		ret = -errno;
	return ret;
}

/* As getxattr() fails: -ENOENT without the pins, -ENODATA without a record. */
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN])
{
	char dir[PATH_MAX], path[PATH_MAX];
	__u8 *buf = NULL;
	size_t len = 0;
	int ret;

	if (upatch_pin_path(dir, sizeof(dir), name, NULL))
		return -ENAMETOOLONG;
	if (access(dir, F_OK))
		return -errno;
	ret = pin_record_path(path, sizeof(path), name);
	if (!ret)
		ret = read_file(path, UPATCH_PAYLOAD_HASH_LEN, &buf, &len);
	if (ret)
		return ret == -ENOENT ? -ENODATA : ret;
	if (len == UPATCH_PAYLOAD_HASH_LEN)
		memcpy(out, buf, len);
	else
		ret = -EINVAL;
	xfree(buf, len + 1);
	return ret;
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
