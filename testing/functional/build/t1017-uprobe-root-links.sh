#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1017 -- a uprobe built with --uprobe-root names the file's real path:
# the build refuses a path that passes a symbolic link in the root, as a
# target never follows one there, and names the real path the link leads
# to, an absolute link resolved in the root, not on the build host.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

REPO=$(cd .. && pwd)
S=$REPO/shirudo
SHB=$REPO/tools/shirudo-build/shirudo-build
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v cc >/dev/null 2>&1 || test_skip_all "no cc"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -e "$REPO/vendor/linux/vmlinux.h" ] || test_skip_all "no vendor/linux/vmlinux.h"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
$S genkey --keys-dir "$W/keys" >/dev/null 2>&1 ||
	test_skip_all "genkey failed (OpenSSL without ML-DSA?)"

R=$W/root
mkdir -p "$R/usr/bin" "$R/opt"
printf 'int fooFunc(int x) { return x + 1; }\nint main(void) { return fooFunc(0); }\n' \
	>"$W/target.c"
cc -O0 -Wl,--build-id -o "$R/usr/bin/target-1" "$W/target.c" ||
	test_skip_all "cannot compile the target binary"
ln -s target-1 "$R/usr/bin/target"
ln -s /usr/bin/target-1 "$R/opt/target"
ln -s usr/bin "$R/bin"

# probe <name> <path>: $W/<name>.bpf.c, a uprobe on fooFunc at path.
probe() {
	printf '%s\n' \
		'#include "vmlinux.h"' \
		'#include <bpf/bpf_helpers.h>' \
		'' \
		'char _license[] SEC("license") = "Dual BSD/GPL";' \
		'' \
		"SEC(\"uprobe/$2:fooFunc\")" \
		'int shirudo_test_root(struct pt_regs *ctx)' \
		'{' \
		'	return 0;' \
		'}' >"$W/$1.bpf.c"
}

# build <name>: $W/<name>.upatch from $W/<name>.bpf.c, its output in
# $W/<name>.log.
build() {
	(cd "$REPO" && "$SHB" "$W/$1.bpf.c" -o "$W/$1.upatch" \
		--vmlinux vendor/linux/vmlinux.h --keys-dir "$W/keys" \
		--uprobe-root "$R") >"$W/$1.log" 2>&1
}

test_expect_success 'the real path builds' '
	probe real /usr/bin/target-1 &&
	build real &&
	[ -s "$W/real.upatch" ]
'

test_expect_success 'a link at the path is refused with its real path' '
	probe rel /usr/bin/target &&
	! build rel &&
	grep -q "uprobe target /usr/bin/target passes a symbolic link in $R, and a target follows none: name its real path /usr/bin/target-1 in the section" \
		"$W/rel.log" &&
	! [ -e "$W/rel.upatch" ]
'

test_expect_success 'an absolute link resolves in the root' '
	probe abs /opt/target &&
	! build abs &&
	grep -q "name its real path /usr/bin/target-1 in the section" "$W/abs.log" &&
	! [ -e "$W/abs.upatch" ]
'

test_expect_success 'a link on the way is refused too' '
	probe merged /bin/target-1 &&
	! build merged &&
	grep -q "name its real path /usr/bin/target-1 in the section" "$W/merged.log" &&
	! [ -e "$W/merged.upatch" ]
'

test_done
