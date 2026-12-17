// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * parse_uprobe_files() of util/upatch.c on a uprobe file block of LEN
 * bytes, for two programs of which one or both are uprobes that
 * parse_uprobe_targets() gave an offset: it reads nothing outside the
 * block, binds each uprobe program once and no other program, and
 * accepts a record only for a file that holds the program's offset and
 * is no larger than a load may hash.
 */

#include "proof.h"
#include "../../../util/malloc.c"
#include "../../../util/upatch.c"

#define NR_PROGS	2

void harness(void)
{
	struct prog_spec specs[NR_PROGS] = {};
	__u64 offsets[NR_PROGS];
	__u32 i, nr_uprobes = 0;
	const __u8 *block, *pos;
	bool uprobe[NR_PROGS];
	int ret;

	for (i = 0; i < NR_PROGS; i++) {
		specs[i].kind = uprobe[i] ? UPATCH_ATTACH_UPROBE :
					    UPATCH_ATTACH_KPROBE;
		if (!uprobe[i])
			continue;
		specs[i].uprobe_offsets = &offsets[i];
		specs[i].nr_uprobe_offsets = 1;
		nr_uprobes++;
	}
	__CPROVER_assume(nr_uprobes);

	block = any_bytes(LEN);
	pos = block;
	ret = parse_uprobe_files(&pos, block + LEN, specs, NR_PROGS, nr_uprobes);
	if (ret) {
		__CPROVER_assert(ret == -EINVAL, "a refusal");
		return;
	}
	__CPROVER_assert(pos == block + sizeof(struct upatch_uprobe_files) +
			 nr_uprobes * sizeof(struct upatch_uprobe_file),
			 "an end behind the last record");
	for (i = 0; i < NR_PROGS; i++) {
		bool is_uprobe = kind_has_uprobe_target(specs[i].kind);

		__CPROVER_assert(specs[i].file_bound == is_uprobe,
				 "every uprobe program bound, and no other");
		if (!is_uprobe)
			continue;
		__CPROVER_assert(specs[i].file_size > offsets[i] &&
				 specs[i].file_size <= UPATCH_UPROBE_FILE_SIZE_MAX,
				 "a file that holds the offset, within the limit");
	}
}
