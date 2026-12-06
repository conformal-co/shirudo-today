#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3015 -- runtime patch upatches: shirudo build signs a Python or
# Node.js file, and a PHP archive packed into the canonical tar,
# into a load of its type and its unload directive, offline (no kernel,
# no root), refuses a loader name of another runtime and a loader archive
# without its entry file, and bpm build packages them from a Beefile.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

S=../shirudo
SHB=../tools/shirudo-build/shirudo-build

command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
command -v python3 >/dev/null 2>&1 || test_skip_all "no python3"
[ -x "$S" ] || test_skip_all "shirudo not built"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3015" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"
chmod 600 "$WORK/k.pem"

printf 'import sys\n' >"$WORK/python-runtime.py"
printf 'print("fix")\n' >"$WORK/flask-fix.py"
printf 'console.log(1)\n' >"$WORK/node-runtime.js"

python3 -I - "$WORK" <<'PY'
import io, sys, tarfile, zipfile

work = sys.argv[1]
with tarfile.open(work + "/php-runtime.tar", "w", format=tarfile.GNU_FORMAT) as t:
    for name, data in (("./ext/8.3/shirudo.so", b"\x7fELF"),
                       ("./conf.d/shirudo.ini", b"extension=shirudo.so\n")):
        info = tarfile.TarInfo(name)
        info.size = len(data)
        info.mode = 0o755
        info.mtime = 1700000000
        info.uid = 1000
        t.addfile(info, io.BytesIO(data))
with zipfile.ZipFile(work + "/php-zip.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("conf.d/shirudo.ini", b"extension=shirudo.so\n" * 100)
    z.writestr("ext/8.3/shirudo.so", b"\x7fELF")
with zipfile.ZipFile(work + "/noini.zip", "w") as z:
    z.writestr("ext/8.3/other.so", b"\x7fELF")
with zipfile.ZipFile(work + "/filedir.zip", "w") as z:
    z.writestr("ext", b"a file")
    z.writestr("ext/8.3/shirudo.so", b"\x7fELF")
with zipfile.ZipFile(work + "/escape.zip", "w") as z:
    z.writestr("../evil.so", b"\x7fELF")
with zipfile.ZipFile(work + "/link.zip", "w") as z:
    link = zipfile.ZipInfo("conf.d/shirudo.ini")
    link.create_system = 3
    link.external_attr = (0o120777 << 16)
    z.writestr(link, "/etc/passwd")
PY

sign() {
	"$SHB" "$@" --key "$WORK/k.pem" --cert "$WORK/c.der" >/dev/null 2>&1
}

info() {
	"$S" upatch info "$1" --json 2>/dev/null
}

field() {
	python3 -I -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

# The JAVA section of the signed data, which every runtime payload uses.
payload_of() {
	python3 -I - "$1" "$2" <<-PY
	import struct, sys
	b = open(sys.argv[1], "rb").read()
	off, length = struct.unpack_from("<II", b, 328)
	data = b[off:off + length]
	dir_off, nr = struct.unpack_from("<II", data, length - 8)
	for i in range(nr):
	    tag, _, s_off, s_len = struct.unpack_from("<IIII", data, dir_off + 16 * i)
	    if tag == 0x4156414a:
	        open(sys.argv[2], "wb").write(data[s_off:s_off + s_len])
	PY
}

for lang in python node; do
	case $lang in
	python) src=python-runtime.py ;;
	node) src=node-runtime.js ;;
	esac
	test_expect_success "a .${src##*.} file becomes a signed $lang load" "
		sign \"\$WORK/$src\" &&
		info \"\$WORK/$lang-runtime.upatch\" >\"\$WORK/$lang.json\" &&
		test \"\$(field payload_type <\"\$WORK/$lang.json\")\" = $lang &&
		test \"\$(field name <\"\$WORK/$lang.json\")\" = $lang-runtime &&
		test \"\$(field loader_insns_len <\"\$WORK/$lang.json\")\" = 0 &&
		payload_of \"\$WORK/$lang-runtime.upatch\" \"\$WORK/$lang.payload\" &&
		cmp \"\$WORK/$lang.payload\" \"\$WORK/$src\"
	"
done

test_expect_success 'a patch takes the name of its file, or --name' '
	sign "$WORK/flask-fix.py" &&
	test "$(info "$WORK/flask-fix.upatch" | field name)" = flask-fix &&
	sign "$WORK/flask-fix.py" --name python-flask -o "$WORK/pf.upatch" &&
	test "$(info "$WORK/pf.upatch" | field name)" = python-flask
'

test_expect_success 'a loader name of another runtime is refused' '
	! sign "$WORK/flask-fix.py" --name node-runtime -o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch" &&
	! sign "$WORK/flask-fix.py" --type node -o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch"
'

test_expect_success 'an archive takes --type php' '
	{ "$SHB" "$WORK/php-runtime.tar" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" 2>/dev/null; test $? -eq 2; } &&
	for type in perl lua; do
		{ "$SHB" "$WORK/php-runtime.tar" --type $type \
			--key "$WORK/k.pem" --cert "$WORK/c.der" 2>/dev/null
		  test $? -eq 2; } || return 1
	done
'

test_expect_success 'a PHP tar becomes the canonical tar of a php load' '
	sign "$WORK/php-runtime.tar" --type php &&
	test "$(info "$WORK/php-runtime.upatch" | field payload_type)" = php &&
	payload_of "$WORK/php-runtime.upatch" "$WORK/php.payload" &&
	python3 -I - "$WORK/php.payload" <<-PY
	import sys, tarfile
	with tarfile.open(sys.argv[1]) as t:
	    m = t.getmembers()
	    assert [x.name for x in m] == ["conf.d", "conf.d/shirudo.ini", "ext",
	        "ext/8.3", "ext/8.3/shirudo.so"], m
	    for x in m:
	        assert x.mode == (0o755 if x.isdir() else 0o644), x
	        assert x.isdir() or x.isfile(), x
	        assert x.uid == 0 and x.mtime == 0 and x.uname == "", x
	    assert t.extractfile(m[1]).read() == b"extension=shirudo.so\n"
	PY
'

test_expect_success 'the canonical tar packs into itself' '
	cp "$WORK/php.payload" "$WORK/again.tar" &&
	sign "$WORK/again.tar" --type php --name php-runtime \
		-o "$WORK/again.upatch" &&
	payload_of "$WORK/again.upatch" "$WORK/again.payload" &&
	cmp "$WORK/php.payload" "$WORK/again.payload"
'

test_expect_success 'the canonical tar packs alike each time' '
	sign "$WORK/php-runtime.tar" --type php -o "$WORK/php2.upatch" &&
	test "$(info "$WORK/php-runtime.upatch" | field payload_sha256)" = \
	     "$(info "$WORK/php2.upatch" | field payload_sha256)"
'

test_expect_success 'a PHP zip becomes a php load and its unload' '
	sign "$WORK/php-zip.zip" --type php --name php-runtime \
		-o "$WORK/php-zip.upatch" &&
	info "$WORK/php-zip.upatch" >"$WORK/php-zip.json" &&
	test "$(field payload_type <"$WORK/php-zip.json")" = php &&
	payload=$(field payload_sha256 <"$WORK/php-zip.json") &&
	sign --unload php-runtime --type php --payload-sha256 "$payload" \
		-o "$WORK/php.unload.upatch" &&
	info "$WORK/php.unload.upatch" >"$WORK/php.unload.json" &&
	test "$(field type <"$WORK/php.unload.json")" = unload &&
	test "$(field payload_type <"$WORK/php.unload.json")" = php &&
	test "$(field unload_payload_sha256 <"$WORK/php.unload.json")" = "$payload"
'

test_expect_success 'a loader archive without its entry file is refused' '
	! sign "$WORK/noini.zip" --type php --name php-runtime \
		-o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch" &&
	sign "$WORK/noini.zip" --type php --name php-fix \
		-o "$WORK/fix.upatch"
'

test_expect_success 'a path that is a file and a directory is refused' '
	! sign "$WORK/filedir.zip" --type php --name php-fix \
		-o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch"
'

test_expect_success 'an archive member outside the tree, or a link, is refused' '
	! sign "$WORK/escape.zip" --type php --name php-fix \
		-o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch" &&
	! sign "$WORK/link.zip" --type php --name php-runtime \
		-o "$WORK/x.upatch" &&
	test ! -e "$WORK/x.upatch"
'

test_expect_success 'a header relabelled another runtime is refused' '
	python3 -I - "$WORK/python-runtime.upatch" "$WORK/node.upatch" <<-PY &&
	import struct, sys
	b = bytearray(open(sys.argv[1], "rb").read())
	struct.pack_into("<I", b, 352, 4)
	open(sys.argv[2], "wb").write(b)
	PY
	! "$S" upatch info "$WORK/node.upatch" >/dev/null 2>&1
'

command -v tar >/dev/null 2>&1 || test_done
REPO=$(cd .. && pwd)
mkdir -p "$WORK/pkg" "$WORK/keys"
cp "$WORK/python-runtime.py" "$WORK/flask-fix.py" "$WORK/php-runtime.tar" \
	"$WORK/pkg/"
cp "$WORK/k.pem" "$WORK/keys/signing_key.pem"
cp "$WORK/c.der" "$WORK/keys/cert.der"
cat >"$WORK/pkg/Beefile" <<-TOML
	[package]
	name = "runtime-patches"
	description = "t3015"
	license = "BSD-2-Clause"

	[[upatches]]
	type = "python"
	source = "python-runtime.py"

	[[upatches]]
	type = "python"
	source = "flask-fix.py"

	[[upatches]]
	type = "php"
	source = "php-runtime.tar"
TOML

test_expect_success 'bpm build packages runtime patches and their unloads' '
	( cd "$WORK" && SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$REPO/shirudo" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys" ) >/dev/null 2>&1 &&
	for u in python-runtime flask-fix php-runtime; do
		tar -xOf "$WORK/runtime-patches-1.0.0.bee" \
			runtime-patches-1.0.0/upatches/$u.upatch >"$WORK/p.upatch" &&
		tar -xOf "$WORK/runtime-patches-1.0.0.bee" \
			runtime-patches-1.0.0/upatches/$u.unload.upatch \
			>"$WORK/p.unload.upatch" &&
		test "$(info "$WORK/p.upatch" | field name)" = $u &&
		test "$(info "$WORK/p.unload.upatch" | field unload_payload_sha256)" = \
		     "$(info "$WORK/p.upatch" | field payload_sha256)" || return 1
	done
'

test_expect_success 'a source of another type is refused in a Beefile' '
	sed -i "s/source = \"php-runtime.tar\"/source = \"flask-fix.py\"/" \
		"$WORK/pkg/Beefile" &&
	! ( cd "$WORK" && SHIRUDO_BUILD="$REPO/tools/shirudo-build/shirudo-build" \
		"$REPO/shirudo" bpm build pkg --version 1.0.1 \
		--keys-dir "$WORK/keys" ) >/dev/null 2>&1 &&
	test ! -e "$WORK/runtime-patches-1.0.1.bee"
'

test_done
