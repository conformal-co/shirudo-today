..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors

shirudo build
=============

Compile and sign a BPF program, or sign a Java agent ``.jar``, into a
``.upatch`` artifact, or sign an unload directive for a loaded upatch.

Runs on: operator host, without the image gate. Requires: the
``shirudo-build`` helper, the signing key and certificate, and for a
``.bpf.c`` input clang 23 and a ``vmlinux.h``. Changes measured
state: no.

Usage
-----

.. code-block:: none

   shirudo build <input> [-o <output> | --output <output>] [--name <name>]
                 [--type <type>]
                 [--keys-dir <dir> | --keys-dir=<dir>]
                 [--key <signing-key>] [--cert <certificate>]
                 [--vmlinux <vmlinux-h>] [--extra-cflags <flags>]
                 [--emit-artifacts] [--uprobe-root <dir>]
   shirudo build --unload <name> [-o <output> | --output <output>]
                 [--payload-sha256 <digest> [--java | --type <type>]]
                 [--keys-dir <dir> | --keys-dir=<dir>]
                 [--key <signing-key>] [--cert <certificate>]
   shirudo build --help
   shirudo-build --help

Every option except ``--keys-dir`` takes its value as the next argument.
The form ``--option=<value>`` is refused as an unknown option, except
``--keys-dir=<dir>``. ``-o`` and ``--output`` are the same option.
Options and the input may come in any order.

``shirudo build`` executes the ``shirudo-build`` helper with the same
arguments (see :doc:`shirudo` for how it finds the helper).
``shirudo build --help`` prints a short summary and the helper path.
``shirudo-build --help``, or ``--help`` after any other argument, prints
the helper's full option list.

Description
-----------

Building a upatch
~~~~~~~~~~~~~~~~~

#. The helper resolves the signing key and the certificate: ``--key`` and
   ``--cert``, else ``signing_key.pem`` and ``cert.der`` in the keys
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
   headers on the include path, plus ``--extra-cflags``. ``<arch>`` is
   libbpf's name of the architecture the helper runs on, ``x86``,
   ``arm64`` or ``riscv``: ``bpf_tracing.h`` reads the registers of a
   ``kprobe`` or ``uprobe`` by it, and a source picks system call numbers
   by it. ``-mcpu=v4``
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
   or ``.tar``.
#. It generates the loader for the object, signs it with the key and
   writes the artifact. The detached CMS signature covers the loader
   instructions and the loader's data, which hold the payload and the
   signed sections: the name, the attach metadata and any decoders (see
   :doc:`/reference/formats/upatch-format`).

The helper prints ``wrote <output> (insns=<n> sig=<n> data=<n>
sections=<n> maps=<n> progs=<n> decoders=<n> name=<name>)``.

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
and the operator ``bpm`` commands, and two commands that only scripts and
tooling call:

.. code-block:: none

   shirudo-build image sign-root <root-hash-file> -o <signature>
                 [--keys-dir <dir>] [--key <signing-key>] [--cert <certificate>]
   shirudo-build upatch rewrite-rodata <original> <modified> -o <output>
                 --data-range <offset>:<length> [--data-range ...]
                 [--keys-dir <dir>] [--key <signing-key>] [--cert <certificate>]

``image sign-root`` signs the 64 lowercase hexadecimal characters of a
dm-verity root hash. ``shirudo-gen-verity`` calls it. ``upatch
rewrite-rodata`` re-signs an artifact whose ``.rodata`` changed inside the
given ranges.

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
   * - ``--emit-artifacts``
     - none
     - off
     - Keep the compiled object as ``<output without .upatch>.o`` and
       print the emitted paths on standard output.
   * - ``--uprobe-root``
     - ``<dir>``, absolute
     - none
     - Read the binary of each uprobe and uretprobe section at
       ``<dir><path>`` instead of at ``<path>``: a copy of the target's
       file tree, such as the files of a distribution package. The signed
       metadata keeps ``<path>`` and the build ID of the file read, and
       binds each such section to the size and SHA-256 of that file, at
       most 256 MiB: on a target the program attaches to every file with
       that content at ``<path>``, on the host and in running
       containers, and to no other
       (:doc:`/upatches/write/attach-kinds`). A target follows no
       symbolic link at ``<path>``, so the build refuses a ``<path>``
       that passes one in ``<dir>`` and names the real path it leads to,
       an absolute link taken as relative to ``<dir>``.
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
       or packaging and signing failed.
   * - 2
     - A usage error: an unknown option or one given twice, a value
       missing or empty, a second input, no input, an input together
       with ``--unload``, ``--java`` without ``--unload`` and
       ``--payload-sha256``, a ``--type`` that is no runtime type, a
       ``.zip`` or ``.tar`` without ``--type``, or a ``--payload-sha256``
       that is not 64
       hexadecimal characters. Also a usage error of ``image sign-root`` or ``upatch
       rewrite-rodata``.
   * - 127
     - ``shirudo`` cannot execute the helper.

Files and environment
---------------------

- Reads the key and certificate, ``vmlinux.h``, and for ``--unload``
  without a digest ``/var/lib/shirudo/upatches/<name>.upatch``
- Writes the output, and ``/tmp/shirudo-build-*.bpf.o`` while it compiles
- ``SHIRUDO_KEYS_DIR``: the default keys directory
- ``SHIRUDO_BUILD``: the helper ``shirudo`` executes

Examples
--------

Build and sign a upatch for the kernel whose ``vmlinux.h`` you name:

.. code-block:: console

   operator$ shirudo build basic.bpf.c --keys-dir <keys-dir> --vmlinux <vmlinux-h> -o basic.upatch
   wrote basic.upatch (insns=992 sig=4853 data=2456 sections=2 maps=0 progs=1 decoders=0 name=basic)

Sign the directive that unloads it, bound to its payload digest:

.. code-block:: console

   operator$ shirudo build --unload basic --payload-sha256 <payload-sha256> --keys-dir <keys-dir> -o basic.unload.upatch
   wrote basic.unload.upatch (insns=1320 sig=4853 data=2808 sections=2 maps=1 progs=1 decoders=0 name=basic UNLOAD)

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
