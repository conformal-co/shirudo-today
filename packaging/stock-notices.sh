#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# The license and notices of the stock shirudo binary, on standard output:
# shirudo's own license, then every library the static PIE links (libbpf,
# the target dependencies built from source, the system's static archives
# and the C library). Run where the binary is built (the build image), so
# the system archives' copyright files are the ones of what was linked.
#
#   packaging/stock-notices.sh <target-deps dir>
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
deps=${1:?usage: stock-notices.sh <target-deps dir>}
sep() { printf '\n================================================================\n%s\n================================================================\n\n' "$1"; }
one() { # <dir> <file>
	[ -f "$1/$2" ] || { echo "stock-notices.sh: no $2 in $1" >&2; exit 1; }
	cat "$1/$2"
}
deb() { # <package> <name> <license>: the package's Debian copyright file
	v=$(dpkg-query -W -f '${Version}' "$1")
	sep "$2 ($1 $v, $3)"
	cat "/usr/share/doc/$1/copyright"
}

echo "shirudo, static build for stock distribution kernels"
echo
echo "shirudo is distributed under the BSD 2-Clause License below. The binary"
echo "/usr/bin/shirudo is statically linked; the licenses and notices of the"
echo "libraries it contains follow it. The full texts of the GNU licenses they"
echo "refer to are at the end of this file."
sep "shirudo"
cat "$root/LICENSE"

sep "libbpf (vendor/libbpf, commit $(sed -n 's/^commit=//p' "$root/vendor/libbpf/COMMIT"); used under BSD-2-Clause)"
cat <<'EOF'
SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause); shirudo uses it under
the BSD 2-Clause License.

Copyright (C) 2013-2015 Alexei Starovoitov <ast@kernel.org>
Copyright (C) 2015 Wang Nan <wangnan0@huawei.com>
Copyright (C) 2015 Huawei Inc.
Copyright (C) 2017 Nicira, Inc.
Copyright (C) 2019 Isovalent, Inc.
and the other authors of libbpf (the Linux kernel's tools/lib/bpf)

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
EOF

pcver() { sed -n 's/^Version: *//p' "$1"; }
tss=tpm2-tss-$(pcver "$deps/lib/pkgconfig/tss2-esys.pc")
sep "tpm2-tss ($tss; libtss2-esys, -sys, -mu, -tctildr, -tcti-device)"
one "$deps/src/$tss" LICENSE
curl=curl-$(pcver "$deps/curl/lib/pkgconfig/libcurl.pc")
sep "curl ($curl; libcurl)"
one "$deps/src/$curl" COPYING
ossl=openssl-$(pcver "$(ls "$deps"/openssl/lib*/pkgconfig/openssl.pc | head -n 1)")
sep "OpenSSL ($ossl; libssl, libcrypto; Apache License 2.0)"
one "$deps/src/$ossl" LICENSE.txt

deb libelf-dev "libelf, from elfutils" "GPL-2.0-or-later OR LGPL-3.0-or-later"
deb libzstd-dev "zstd (libzstd)" "BSD-3-Clause"
deb zlib1g-dev "zlib" "Zlib"
deb libluajit-5.1-dev "LuaJIT" "MIT"
deb libgcc-15-dev "libgcc (static, -static-libgcc)" "GPL-3.0-or-later WITH GCC-exception-3.1"
deb libc6-dev "The GNU C Library (static libc, libm, libpthread, libdl)" "LGPL-2.1-or-later"
glibc=$(dpkg-query -W -f '${Version}' libc6-dev)
elf=$(dpkg-query -W -f '${Version}' libelf-dev)
cat <<EOF

Source of the LGPL libraries in this binary: the GNU C Library is the
Ubuntu package glibc $glibc and libelf the Ubuntu package elfutils
$elf. Their complete source is at
https://launchpad.net/ubuntu/+source/glibc/$glibc and
https://launchpad.net/ubuntu/+source/elfutils/$elf.
shirudo's own source is available under the BSD 2-Clause License, so you
can modify these libraries and relink shirudo against your versions. For at
least three years from the date of distribution, shields@conformal.co also
provides on request the complete corresponding source of these libraries
and the object files of shirudo needed to relink it.
EOF

for l in LGPL-2.1 LGPL-3 GPL-2 GPL-3; do
	sep "Full text: /usr/share/common-licenses/$l"
	cat "/usr/share/common-licenses/$l"
done
