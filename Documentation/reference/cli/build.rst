..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

shirudo build
=============

Write a ``.upatch`` containing a SignedBPF loader, a signed Java agent
``.jar``, an unsigned BPF object, or a signed unload directive.

Runs on: operator host, without the image gate. Requires: the
``shirudo-build`` helper, a key and certificate for signing, and clang
23 and a ``vmlinux.h`` for a ``.bpf.c`` input. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo build <input.bpf.c|.bpf.o|.jar|.py|.js|.zip|.tar> [-o <path>]
                 [--name <upatch-name>] [--type <type>]
                 [--keys-dir <dir>] [--key <signing_key.pem>] [--cert <cert.der>]
                 [--vmlinux <vmlinux.h>] [--extra-cflags '<flags>']
                 [--sysroot <dir>] [--uprobe-file <path>=<file>]...
                 [--uprobe-root <dir>] [--emit-artifacts] [--bpf]
   shirudo build --unload <upatch-name> [-o <path>]
                 [--payload-sha256 <hex> [--java | --type <type>]]
                 [--keys-dir <dir>] [--key <signing_key.pem>] [--cert <cert.der>]
   shirudo build --help
   shirudo-build --help

An option takes its value as the next argument or after ``=``, as in
``--keys-dir=<dir>``. ``-o`` and ``--output`` are the same option.
Options and the input may come in any order.

``shirudo build`` executes the ``shirudo-build`` helper with the same
arguments (see :doc:`shirudo` for how it finds the helper), ``--help``
included, which prints the helper's options. Where shirudo finds no
helper, ``shirudo build --help`` prints the usage and the places it
looked.

Description
-----------

Building a upatch
~~~~~~~~~~~~~~~~~

#. For signed artifacts, the helper resolves the signing key and
   certificate from ``--key`` and ``--cert``, else ``signing_key.pem`` and
   ``cert.der`` in the keys
   directory, which is ``--keys-dir``, else ``$SHIRUDO_KEYS_DIR``, else
   ``/var/lib/shirudo/keys``. The key must be a regular file with mode
   0600 and the certificate readable.
#. It selects the output: ``-o``, else the input path with a trailing
   ``.c``, ``.o``, ``.jar``, ``.py``, ``.js``, ``.zip`` or ``.tar``
   replaced by ``.upatch``, beside the input (``fix.bpf.c``
   becomes ``fix.bpf.upatch``, ``agent.jar`` ``agent.upatch``,
   ``python-runtime.py`` ``python-runtime.upatch``).
#. For a ``.bpf.c`` input, it finds ``vmlinux.h``: ``--vmlinux``, else
   ``./vmlinux.h``, else ``./vendor/linux/vmlinux.h``, else the installed
   ``vmlinux.h`` (``/usr/share/shirudo/vmlinux.h`` in the operator
   package, ``/usr/local/share/shirudo/vmlinux.h`` after ``make
   install``). It then runs ``clang -target bpf -mcpu=v4
   -fno-jump-tables -O2 -g -Wall -Wextra -Wshadow -Wtype-limits
   -Wno-missing-declarations -Wno-unused-parameter
   -D__TARGET_ARCH_<arch>`` with the
   ``vmlinux.h`` directory, the libbpf headers and the shirudo BPF
   headers on the include path, then ``-idirafter
   /usr/include/<machine>-linux-gnu`` where the host that built the helper
   has that multiarch directory, as Debian does, for the
   ``<asm/errno.h>`` that libbpf's ``usdt.bpf.h`` reaches, plus
   ``--extra-cflags``. ``<arch>`` is libbpf's name of the architecture
   the helper runs on, ``x86``, ``arm64`` or ``riscv``: ``bpf_tracing.h``
   reads the registers of a ``kprobe`` or ``uprobe`` by it, and a source
   picks system call numbers by it. It takes the libbpf and shirudo
   headers from the shirudo checkout that holds the input, or else the
   current directory: the nearest directory up with ``vendor/libbpf/``
   and ``bpf/lib/``. Outside a checkout it takes them from the installed
   ``/usr/share/shirudo/bpf/include``, and without either it fails
   rather than let clang find another libbpf in
   ``/usr/include``. ``-mcpu=v4``
   selects BPF instruction set v4, the newest clang knows and one every
   target kernel runs. ``-fno-jump-tables`` keeps a ``switch`` in
   branches, where clang would otherwise read its results from a table in
   ``.rodata`` at an offset the verifier cannot bound. The clang path is
   fixed when the helper is built, ``/usr/lib/llvm-23/bin/clang`` in the
   Debian package, and ``PATH`` is not searched; ``CLANG`` names another
   by its absolute path, and a name without a leading ``/`` fails the
   build. The clang must be release 18 or later by its
   ``-dumpversion``, the first release with ``-mcpu=v4``; an older one
   fails the build with ``-mcpu=v4 needs clang 18 or later`` and the
   package to install, such as ``clang-19`` on Debian 12, whose
   ``clang`` is 14, to name with ``CLANG``. Load-acquire and
   store-release take clang 23. The object goes to a temporary file in
   ``/tmp``, or with ``--emit-artifacts`` beside the output.
#. A ``.bpf.o`` or ``.o`` input is packaged as it is. A ``.jar`` input is
   a Java agent, see `Building a Java upatch`_, and a ``.py`` or ``.js``
   input, or a ``.zip`` or ``.tar`` with ``--type php``, a runtime patch, see `Building a runtime patch`_.
   Any other input is refused.
#. It refuses an object with a map whose name is longer than the 15
   characters the kernel keeps, other than the shared policy maps
   ``shirudo_task_policy`` and ``shirudo_sock_policy``: a load pins each
   map under the name the kernel kept, so a longer one would be known by
   a cut name, and two that start alike would share one pin.
#. It names the upatch: ``--name``, else the input file name without
   ``.bpf.c``, ``.bpf.o``, ``.o``, ``.jar``, ``.py``, ``.js``, ``.zip``
#. For SignedBPF, it generates the loader for the object, signs it with
   the key and writes the artifact. The detached CMS signature covers the loader
   instructions and the loader's data, which hold the payload and the
   signed sections: the name, the attach metadata and any decoders (see
   :doc:`/reference/formats/upatch-format`).

The helper prints ``build: wrote <output>, upatch <name>, <n> programs,
<n> maps, <n> decoders, <n> loader instructions``, with ``unload
directive of <name>`` for an unload directive. ``bpm build`` prints no
such line for the artifacts it stages, and names the package it wrote.

With ``--bpf``, the helper writes the ELF object directly into the
container after its header. For example, to wrap a precompiled object:

.. code-block:: sh

   shirudo build --bpf basic.bpf.o -o basic.upatch

Reading the binary of a uprobe
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A ``uprobe`` or ``uprobe.multi`` section names the binary it probes by
its path on the target. The helper reads a binary for that path, finds
the function or the glob in it and signs the file offsets with the
binary's GNU build ID (:doc:`/upatches/write/attach-kinds`). For each
path it reads:

#. the ``<file>`` of a ``--uprobe-file <path>=<file>`` whose ``<path>``
   is the path as the section spells it;
#. else, with ``--sysroot <dir>``, the path inside ``<dir>``, a copy of
   the target's root. A symbolic link there resolves inside ``<dir>``,
   an absolute one too, and ``..`` does not lead out of it;
#. else the path on the host the helper runs on.

From a ``--uprobe-file`` or the sysroot, it prints ``uprobe target
<path>: reading <file>`` for each section. The upatch keeps ``<path>``,
which the target opens at the load. A target whose binary there has
another build ID refuses the load with ``binary_mismatch``, so a build
for a library the build host does not run needs one of the two options
and a copy of that library. The helper refuses a ``--uprobe-file`` that
no section of the upatch reads, before it writes the artifact.

Building a Java upatch
~~~~~~~~~~~~~~~~~~~~~~

A ``.jar`` input is signed as it is, with no compiler. The helper refuses
a file that is no zip archive, and a jar whose manifest names no
``Premain-Class``: a JVM given such a jar as ``-javaagent`` does not
start. It also refuses a zip64 archive and a manifest that is neither
stored nor deflated. The jar and its signature must fit the 16 MiB a
``.upatch`` may have. The
artifact carries no loader: its data holds the signed name, the payload
type and the jar, and the detached CMS signature covers that data alone
(see the Java payloads of :doc:`/reference/formats/upatch-format`).
The helper prints ``wrote <output> (java sig=<n> data=<n> name=<name>)``.
:doc:`/upatches/write/java-agents` describes what a target does with it.

Building a runtime patch
~~~~~~~~~~~~~~~~~~~~~~~~

A ``.py`` or ``.js`` input is a Python or Node.js runtime
patch, signed as it is; ``--type`` names the type where the extension
does not, and must agree with it where it does. A ``.zip`` or ``.tar``
input takes ``--type php`` and is packed into the
canonical tar of the runtime patch payloads of
:doc:`/reference/formats/upatch-format` first. The helper refuses an
empty input, an archive member that is neither a regular file nor a
directory, a tar with long-name or pax headers, a member path over 99
bytes or with an empty, ``.``, ``..`` or other hidden component, a
member there twice or as a file and as a directory, more than 1024
members with the directories the helper adds for those the archive left
out, a zip64 archive, a name
``<type>-runtime`` for another type, and a loader, the upatch named
``<type>-runtime``, whose archive lacks the file its runtime is pointed
at (``conf.d/shirudo.ini`` for PHP). The payload and its
signature must fit the 16 MiB a ``.upatch`` may have. The helper prints
``wrote <output> (<type> sig=<n> data=<n> name=<name>)``.
:doc:`/upatches/write/runtime-patches` describes what a target does with
it.

Signing an unload directive
~~~~~~~~~~~~~~~~~~~~~~~~~~~

With ``--unload <name>``, the helper takes no input. It signs the
prebuilt unload program together with ``<name>`` and the expected payload
digest:

#. The expected digest is ``--payload-sha256``, 64 hexadecimal
   characters. Read it from the artifact with ``upatch info --json`` (key
   ``payload_sha256``).
#. Without ``--payload-sha256``, the helper reads the digest from
   ``/var/lib/shirudo/upatches/<name>.upatch`` on the host it runs on,
   and refuses with exit status 2 when that file is absent. It signs a
   Java or runtime patch directive when that upatch is one.
#. With ``--payload-sha256``, ``--java`` signs the directive of a Java
   upatch, and ``--type <type>`` that of a upatch of that runtime type:
   no unload program, the name, the payload type and the digest in the
   signed data.
#. The output is ``-o``, else ``<name>.unload.upatch`` in the current
   directory.

A target applies a directive only to a upatch whose loaded payload
digest equals the signed one (:doc:`upatch-unload`); a directive with
any other digest is refused with ``payload_mismatch``.

Other helper commands
~~~~~~~~~~~~~~~~~~~~~

The helper also serves ``keys vouch``, ``image build``, ``image verify``
and the operator ``bpm`` commands, and two commands that only scripts
and tooling call:

.. code-block:: none

   shirudo-build keys check <cert.der>...
   shirudo-build image sign-root <root-hash-file> -o <signature>
                 [--keys-dir <dir>] [--key <signing_key.pem>] [--cert <cert.der>]

``keys check`` exits 0 when every DER certificate named holds an
ML-DSA-87 key and 1 otherwise, after a line for each that does not or
cannot be read. ``shirudo-gen-image`` and ``shirudo-gen-runtime`` call
it for the certificates of an image. ``image sign-root`` signs the 64
lowercase hexadecimal characters of a dm-verity root hash.
``shirudo-gen-verity`` calls it.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 22 18 25 35

   * - Option
     - Argument
     - Default
     - Description
   * - ``-o``, ``--output``
     - ``<output>``
     - see above
     - Where to write the artifact or directive.
   * - ``--name``
     - ``<name>``
     - input file name
     - Name of the upatch. Ignored with ``--unload``.
   * - ``--keys-dir``
     - ``<dir>``, next argument or after ``=``
     - ``$SHIRUDO_KEYS_DIR``, else ``/var/lib/shirudo/keys``
     - Directory holding ``signing_key.pem`` and ``cert.der``.
   * - ``--key``
     - ``<signing-key>``
     - from the keys directory
     - Private key, PEM, mode 0600. Overrides ``--keys-dir``.
   * - ``--cert``
     - ``<certificate>``
     - from the keys directory
     - Certificate, DER. Overrides ``--keys-dir``.
   * - ``--vmlinux``
     - ``<vmlinux-h>``
     - see above
     - ``vmlinux.h`` of the kernel the upatch is for.
   * - ``--extra-cflags``
     - ``<flags>``, one argument
     - none
     - Further clang flags. They come after the built-in ones, so a
       ``-mcpu`` among them replaces ``-mcpu=v4``. A
       ``-D__TARGET_ARCH_<arch>`` among them takes the place of the
       built-in one, to build for another architecture.
   * - ``--sysroot``
     - ``<dir>``
     - the host's root
     - A copy of the target's root, where the helper reads the binary of
       each uprobe section. Only with a ``.bpf.c`` or ``.bpf.o`` input.
   * - ``--uprobe-file``
     - ``<path>=<file>``, repeatable, once per ``<path>``
     - none
     - The file to read for the uprobe binary ``<path>``, over
       ``--sysroot``. ``<path>`` is absolute and ends at the first ``=``.
       At most 64. Only with a ``.bpf.c`` or ``.bpf.o`` input.
   * - ``--emit-artifacts``
     - none
     - off
     - Keep the compiled object as ``<output without .upatch>.o`` and
       print the emitted paths on standard output.
   * - ``--uprobe-root``
     - ``<dir>``, absolute
     - none
     - Read the binary of each uprobe and uretprobe section at
       ``<dir><path>`` instead of at ``<path>``, as ``--sysroot <dir>``
       does: a copy of the target's file tree, such as the files of a
       distribution package. The signed
       metadata keeps ``<path>`` and the build ID of the file read, and
       binds each such section to the size and SHA-256 of that file, at
       most 256 MiB: on a target the program attaches to every file with
       that content at ``<path>``, on the host and in running
       containers, and to no other
       (:doc:`/upatches/write/attach-kinds`). A target follows no
       symbolic link at ``<path>``, so the build refuses a ``<path>``
       that passes one in ``<dir>`` and names the real path it leads to,
       an absolute link taken as relative to ``<dir>``.
   * - ``--bpf``
     - none
     - off
     - Embed the compiled ``.bpf.c`` or the supplied ``.bpf.o`` as an
       unsigned ELF object in a ``.upatch``. This mode signs nothing and
       takes none of ``--keys-dir``, ``--key``, ``--cert``,
       ``--sysroot``, ``--uprobe-file`` and ``--uprobe-root``. See
       :doc:`/reference/formats/upatch-format`.
   * - ``--unload``
     - ``<name>``
     - none
     - Sign an unload directive for the upatch ``<name>``.
   * - ``--payload-sha256``
     - ``<digest>``, 64 hex characters
     - see above
     - Payload digest the directive expects. Only with ``--unload``.
   * - ``--java``
     - none
     - off
     - Sign the directive of a Java upatch. Only with ``--unload`` and
       ``--payload-sha256``.
   * - ``--type``
     - ``java``, ``python``, ``node`` or ``php``
     - from the extension
     - The runtime type: of a ``.zip`` or ``.tar`` input, which needs it,
       of a source whose extension names the same type, or with
       ``--unload`` and ``--payload-sha256`` of the directive.
   * - ``-h``, ``--help``
     - none
     -
     - Print the helper's option list on standard output.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The artifact or directive was written.
   * - 1
     - The key or certificate is unusable, ``vmlinux.h`` or clang is
       missing, compilation failed, a ``.jar`` input is no zip archive,
       the ``--sysroot`` is no directory, a ``--uprobe-file`` names no
       regular file or a path no uprobe section probes, the binary of a
       uprobe cannot be read, the ``--bpf`` input does not produce a
       relocatable BPF ELF object, or packaging or signing failed.
   * - 2
     - A usage error: an unknown option or one given twice, a value
       missing or empty, a second input, an input that is not
       ``.bpf.c``, ``.bpf.o``, ``.o``, ``.jar``, ``.py``, ``.js``,
       ``.zip`` or ``.tar``, no input, an input together with
       ``--unload``, ``--java`` without ``--unload`` and
       ``--payload-sha256``, a ``--type`` that is no runtime type, a
       ``.zip`` or ``.tar`` without ``--type``, a ``--payload-sha256``
       that is not 64 hexadecimal characters, a ``--uprobe-file`` that is
       not ``<path>=<file>`` with an absolute ``<path>``, or names a
       ``<path>`` twice or a 65th one, or ``--sysroot`` or
       ``--uprobe-file`` with ``--unload`` or a ``.jar`` or runtime patch
       input. The ``--bpf`` option refuses ``.jar`` and runtime patch
       input, ``--unload``, ``--keys-dir``, ``--key``, ``--cert``,
       ``--sysroot``, ``--uprobe-file`` and ``--uprobe-root``. Also a
       usage error of ``image sign-root`` or ``upatch rewrite-rodata``.
   * - 127
     - ``shirudo`` cannot execute the helper.

Files and environment
---------------------

- Reads the key and certificate for signing, ``vmlinux.h``, the binary
  of each uprobe section (see `Reading the binary of a uprobe`_), and for
  ``--unload`` without a digest
  ``/var/lib/shirudo/upatches/<name>.upatch``
- Writes the output, and ``/tmp/shirudo-build-*.bpf.o`` while it compiles
- ``SHIRUDO_KEYS_DIR``: the default keys directory
- ``SHIRUDO_BUILD``: the helper ``shirudo`` executes

Examples
--------

Build and sign a upatch for the kernel whose ``vmlinux.h`` you name:

.. code-block:: console

   operator$ shirudo build basic.bpf.c --keys-dir <keys-dir> --vmlinux <vmlinux-h> -o basic.upatch
   build: wrote basic.upatch, upatch basic, 1 program, 0 maps, 0 decoders, 992 loader instructions

Sign the directive that unloads it, bound to its payload digest:

.. code-block:: console

   operator$ shirudo build --unload basic --payload-sha256 <payload-sha256> --keys-dir <keys-dir> -o basic.unload.upatch
   build: wrote basic.unload.upatch, unload directive of basic, 1 program, 1 map, 0 decoders, 1320 loader instructions

``<keys-dir>`` holds the key pair, ``<vmlinux-h>`` is the target kernel's
``vmlinux.h`` and ``<payload-sha256>`` is the ``payload_sha256`` that
``shirudo upatch info --json basic.upatch`` prints.

Related
-------

- :doc:`upatch-info`
- :doc:`upatch-load`
- :doc:`upatch-unload`
- :doc:`/upatches/learn/kernel-fix-tutorial`
- :doc:`/reference/formats/upatch-format`
