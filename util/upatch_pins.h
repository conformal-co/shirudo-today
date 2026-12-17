/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the pin directory of a loaded upatch holds.
 */

#ifndef SHIRUDO_UTIL_UPATCH_PINS_H
#define SHIRUDO_UTIL_UPATCH_PINS_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/types.h>
#include <shirudo/upatch.h>

#include "uprobe_target.h"

struct upatch_pins {
	bool	has_link;
	__u32	nr_links;
	__u32	first_link;
	__u32	last_link;
	__u32	nr_xdp_progs;
	__u32	first_xdp_prog;
	__u32	nr_uprobe_progs;
	__u32	first_uprobe_prog;
	__u32	nr_uprobe_files;
};

void upatch_pins_note(struct upatch_pins *pins, const char *entry);
bool upatch_pins_loaded(const struct upatch_pins *pins);

/*
 * Whether the pins are the links of a upatch of nr_attach programs that
 * each have one link: not XDP, and not a uprobe bound to a file's
 * content, whose links come and go with devices and files.
 */
bool upatch_pins_complete(const struct upatch_pins *pins, __u32 nr_attach);

/*
 * 0, or a negative errno; -ENOENT when the upatch has no pin directory.
 * On an error out holds no pins, whatever was read before it.
 */
int upatch_pins_read(const char *name, struct upatch_pins *out);

/*
 * By name alone, so a caller without the task mark adds no denied
 * BPF_OBJ_GET to the tamper counters. 1 when loaded, 0 when not or
 * without a pin directory, -errno when the directory cannot be read.
 */
int upatch_loaded_pins(const char *name);

/*
 * 1 when the upatch has its pin directory, loaded or part way there, 0
 * when it has none, otherwise -errno: a pin directory that cannot be
 * looked at may hold a link, so it is never taken for none.
 */
int upatch_pinned(const char *name);

/*
 * Calls cb for each link_<n> pin, in directory order, and stops at the
 * first nonzero return, which it returns; -errno when a read of the
 * directory fails.
 */
int upatch_each_link(const char *name,
		     int (*cb)(__u32 index, const char *pin, void *ctx),
		     void *ctx);

/* Numbered link index in the pin directory dir: 0 or -ENAMETOOLONG. */
int upatch_link_pin(char *out, size_t cap, const char *dir, __u32 index);

/* The pin that keeps XDP program index of name loaded: 0 or -ENAMETOOLONG. */
int upatch_xdp_prog_pin(char *out, size_t cap, const char *name, __u32 index);

/*
 * The fd of XDP program index pinned for name, its id in *id, or -errno;
 * -ESTALE when the pin holds a program that is not XDP.
 */
int upatch_xdp_prog_open(const char *name, __u32 index, __u32 *id);

/*
 * The pin that keeps program index of name loaded, a uprobe bound to a
 * file's content, whatever files it is attached to: 0 or -ENAMETOOLONG.
 */
int upatch_uprobe_prog_pin(char *out, size_t cap, const char *name, __u32 index);

/* The fd of that program, its id in *id, or -errno. */
int upatch_uprobe_prog_open(const char *name, __u32 index, __u32 *id);

/* The pin of that program's link on the file id: 0 or -ENAMETOOLONG. */
int upatch_uprobe_file_pin(char *out, size_t cap, const char *name, __u32 index,
			   const struct uprobe_file_id *id);

/* The file id the pin path of a link on a file names: 0 or -EINVAL. */
int upatch_uprobe_file_id(const char *pin, struct uprobe_file_id *id);

/*
 * Calls cb for each pin of a link that a program of name has on a file,
 * with the program's index, and stops at the first nonzero return, which
 * it returns; -errno when a read of the directory fails.
 */
int upatch_each_uprobe_file(const char *name,
			    int (*cb)(__u32 index, const char *pin, void *ctx),
			    void *ctx);

/*
 * The payload hash a load set on the pin directory of name: 0,
 * -ENAMETOOLONG, -EINVAL when it is not a hash, or the -errno of the read.
 */
int upatch_pin_payload(const char *name, __u8 out[UPATCH_PAYLOAD_HASH_LEN]);

#ifdef CONFIG_STOCK_KERNEL
/* Stock kernels keep the pin directory's records under PIN_STATE_DIR. */
int upatch_pin_record_set(const char *name, const char *attr, const void *value, size_t len);
int upatch_pin_record_read(const char *name, const char *attr, void *out, size_t cap,
			   size_t *len);
int upatch_pin_records_clear(const char *name);
#endif

/*
 * The path a load recorded for the first uprobe or uretprobe program of
 * name, a string in out: 0, -ENAMETOOLONG, -ENODATA when the upatch has
 * none, -EINVAL for a NUL in it, -ERANGE when it does not fit in cap, or
 * the -errno of the read.
 */
int upatch_pin_uprobe_path(const char *name, char *out, size_t cap);

/*
 * Calls cb with the name of each upatch that has a pin directory and stops
 * at the first nonzero return, which it returns. No directory at all is 0,
 * any other failure to read it -errno.
 */
int upatch_each_pinned(int (*cb)(const char *name, void *ctx), void *ctx);

#endif /* SHIRUDO_UTIL_UPATCH_PINS_H */
