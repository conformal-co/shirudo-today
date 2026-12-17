/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * gen_loader + CMS sign + .upatch container writer.
 */

#ifndef SHIRUDO_BUILD_PACKAGE_H
#define SHIRUDO_BUILD_PACKAGE_H

#include <stdbool.h>

#include <shirudo/misc.h>

struct upatch_policy_label_entry;
struct uprobe_source;

/* uprobe_src says which file to read for a uprobe's binary; NULL its path. */
int build_package_load(const char *bpf_o, const char *src_path,
		       const char *out_upatch, const char *upatch_name,
		       const struct upatch_policy_label_entry *policies,
		       __u32 nr_policies, struct uprobe_source *uprobe_src,
		       const char *pkey_path, const char *cert_path);

/*
 * Read the binary of each uprobe and uretprobe under root, a directory
 * holding the target's file tree, instead of at its path on this host;
 * NULL reads it at its path. The signed metadata keeps the path and,
 * with root, binds each binary to the size and SHA-256 of the file read;
 * without it, to its build ID alone.
 */
void build_set_uprobe_root(const char *root);

int build_package_unload(const char *name,
			 const __u8 payload_sha256[32],
			 const char *out_upatch,
			 const char *pkey_path,
			 const char *cert_path);

/* An unsigned .upatch: the header, then the ELF bytes of obj_path. */
int build_package_bpf_object(const char *obj_path, const char *out_upatch,
			     const char *upatch_name);

/*
 * A runtime upatch of type, the agent jar of a Java one or the runtime
 * patch of another, and the unload directive of one.
 */
int build_package_runtime_load(__u32 type, const char *path,
			       const char *out_upatch, const char *upatch_name,
			       const char *pkey_path, const char *cert_path);
int build_package_runtime_unload(__u32 type, const char *name,
				 const __u8 payload_sha256[32],
				 const char *out_upatch,
				 const char *pkey_path, const char *cert_path);

int build_package_patch_rodata(const char *input, const char *output,
			       const char *symbol, const __u8 *value,
				      size_t value_len, const char *pkey_path,
				      const char *cert_path);
int build_package_verify(const char *input, const char *cert_path);

/*
 * The command the shared build code names in its messages, "build" or
 * "bpm build", and whether it prints a line for each artifact it
 * writes, which bpm build, writing them to a staging directory, does not.
 */
extern const char *build_cmd;
extern bool build_cmd_reports;

#endif /* SHIRUDO_BUILD_PACKAGE_H */
