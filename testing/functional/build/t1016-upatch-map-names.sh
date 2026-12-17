#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1016 -- the upatch build refuses a map whose name is longer than the
# 15 characters the kernel keeps, under which a load pins the map, and
# takes one of 15 and the shared policy maps of bpf/lib/policy.h.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
S=$REPO/shirudo
SHB=$REPO/tools/shirudo-build/shirudo-build
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e "$REPO/vendor/linux/vmlinux.h" ] || test_skip_all "no vendor/linux/vmlinux.h"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
$S genkey --keys-dir "$W/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"

# map_source <map name>: a program that counts in a map of that name.
map_source() {
	cat <<EOF
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} $1 SEC(".maps");

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_map_name)
{
	__u32 zero = 0;
	__u64 *count = bpf_map_lookup_elem(&$1, &zero);

	if (count)
		__sync_fetch_and_add(count, 1);
	return 0;
}
EOF
}

# build <name> <source>: $W/<name>.upatch, the output in $W/<name>.log.
build() {
	(cd "$REPO" && "$SHB" "$2" -o "$W/$1.upatch" \
		--vmlinux vendor/linux/vmlinux.h --keys-dir "$W/keys") \
		>"$W/$1.log" 2>&1
}

test_expect_success 'a map name of 15 characters builds' '
	map_source counts_of_execs >"$W/fifteen.bpf.c" &&
	build fifteen "$W/fifteen.bpf.c" &&
	[ -s "$W/fifteen.upatch" ]
'

test_expect_success 'a map name of 16 characters is refused' '
	map_source counts_of_execs1 >"$W/sixteen.bpf.c" &&
	! build sixteen "$W/sixteen.bpf.c" &&
	grep -q "map counts_of_execs1: the kernel keeps 15 characters of a map name" \
		"$W/sixteen.log" &&
	! [ -e "$W/sixteen.upatch" ]
'

test_expect_success 'the shared policy maps build under their names' '
	build policy testing/fixtures/policy-exec-graph/policy-exec-graph.bpf.c &&
	[ -s "$W/policy.upatch" ]
'

test_done
