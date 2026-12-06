/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * gen_loader + CMS sign + .upatch container writer.
 */

#ifndef SHIRUDO_BUILD_PACKAGE_H
#define SHIRUDO_BUILD_PACKAGE_H

#include <shirudo/misc.h>

struct upatch_policy_label_entry;

int build_package_load(const char *bpf_o, const char *src_path,
		       const char *out_upatch, const char *upatch_name,
		       const struct upatch_policy_label_entry *policies,
		       __u32 nr_policies,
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
int build_upatch_cli(int argc, const char **argv);

#endif /* SHIRUDO_BUILD_PACKAGE_H */
