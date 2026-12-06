#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t1015 -- the upatch build runs the clang it was built for, or the one
# $CLANG names by its absolute path, and refuses a relative name, which
# would search PATH, and a clang older than release 18, the first with
# -mcpu=v4, naming the package to install and CLANG. Where an
# unprivileged mount namespace is allowed, a clang 14 is mounted over the
# built-in /usr/bin/clang.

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
REAL=$(command -v clang)

cat >"$W/min.bpf.c" <<'EOF'
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("fentry/do_nanosleep")
int BPF_PROG(shirudo_test_clang)
{
	return 0;
}
EOF

# fake <path> <version> [<real clang>]: a clang that reports <version>,
# logs every other call to $W/calls and fails it, or runs the real one.
fake() {
	cat >"$1" <<EOF
#!/bin/sh
[ "\$1" = -dumpversion ] && { echo $2; exit 0; }
echo "\${0##*/} \$*" >>"$W/calls"
${3:+exec $3 "\$@"}
exit 1
EOF
	chmod +x "$1"
}

mkdir "$W/old" "$W/path"
fake "$W/old/clang" 14.0.6
fake "$W/path/clang" 19.1.7
fake "$W/path/clang-19" 19.1.7
fake "$W/wrapper" "$(clang -dumpversion)" "$REAL"

build() {
	: >"$W/calls"
	(cd "$REPO" && "$SHB" "$W/min.bpf.c" -o "$W/min.upatch" \
		--vmlinux vendor/linux/vmlinux.h --keys-dir "$W/keys") \
		>"$W/out" 2>&1
}

test_expect_success 'CLANG names the clang to run by its absolute path' '
	CLANG="$W/wrapper" build &&
	grep -q "^wrapper -target bpf" "$W/calls" &&
	[ -s "$W/min.upatch" ]
'

test_expect_success 'a CLANG that is not an absolute path is refused' '
	rm -f "$W/min.upatch" &&
	! (PATH="$W/path:$PATH" CLANG=clang-19 build) &&
	grep -q "CLANG=clang-19 is not an absolute path; PATH is not searched" \
		"$W/out" &&
	! [ -s "$W/calls" ] &&
	! [ -e "$W/min.upatch" ]
'

test_expect_success 'a CLANG older than release 18 is refused' '
	! CLANG="$W/old/clang" build &&
	grep -q "CLANG=$W/old/clang is clang 14; -mcpu=v4 needs clang 18 or later" \
		"$W/out" &&
	! [ -s "$W/calls" ]
'

test_expect_success 'a CLANG that does not run is refused' '
	! CLANG="$W/missing" build &&
	grep -q "CLANG=$W/missing does not run as clang" "$W/out"
'

# Runs build without CLANG and with a clang 14 over /usr/bin/clang.
build_with_old_clang() {
	unshare --user --map-root-user --mount sh -c '
		mount --bind "$1/old/clang" /usr/bin/clang &&
		unset CLANG &&
		"$2" "$1/min.bpf.c" -o "$1/min.upatch" \
			--vmlinux "$3/vendor/linux/vmlinux.h" --keys-dir "$1/keys"
	' sh "$W" "$SHB" "$REPO" >"$W/out" 2>&1
}

# The helper built with the default SHIRUDO_CLANG_PATH holds its path.
if [ -x /usr/bin/clang ] && grep -q -a /usr/bin/clang "$SHB" &&
	unshare --user --map-root-user --mount true 2>/dev/null; then
	test_expect_success 'a built-in clang older than release 18 is refused' '
		: >"$W/calls" &&
		! (PATH="$W/path:$PATH" build_with_old_clang) &&
		grep -q "/usr/bin/clang is clang 14; -mcpu=v4 needs clang 18 or later" \
			"$W/out" &&
		grep -q "(apt install clang-19), and name it with CLANG=<absolute path>" \
			"$W/out" &&
		! [ -s "$W/calls" ]
	'
fi

test_done
