..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators, security reviewers

Runtime patches
===============

A runtime patch upatch ships code that a language runtime loads at
startup, the way a :doc:`Java agent upatch <java-agents>` ships an agent
to every JVM: signed by the operator, loaded and unloaded by signed
artifacts, measured into the register and restored at boot. It patches
the Python, Node.js or PHP processes that load it, not the
kernel. Each runtime has one loader, the upatch named
``<type>-runtime``, which the environment points the runtime at, and
any number of patches that the loader finds beside it.

The loaders and the patches themselves are packages, published from
the shirudo-shields repository; this tree has the payload types, the
builder and the target side.

.. list-table::
   :header-rows: 1
   :widths: 10 18 36 36

   * - Type
     - Source
     - Loader installed as
     - A patch installed as
   * - ``python``
     - one ``.py``
     - ``/run/shirudo-runtime/python/sitecustomize.py``
     - ``/run/shirudo-runtime/python/patches/<name>.py``
   * - ``node``
     - one ``.js``
     - ``/run/shirudo-runtime/node/loader.js``
     - ``/run/shirudo-runtime/node/patches/<name>.js``
   * - ``php``
     - a ``.zip`` or ``.tar``
     - extracted into ``/run/shirudo-runtime/php/loader/``; it holds
       ``conf.d/shirudo.ini``, and its extensions, a ``.so`` for each PHP
       minor version, go under ``ext/``
     - extracted into ``/run/shirudo-runtime/php/patches/<name>/``

Build and ship
--------------

``shirudo build python-runtime.py`` signs the file into
``python-runtime.upatch``, the upatch named after the file, and
``--name`` names it otherwise. The extension tells the type of a
``.py`` or ``.js``; an archive needs ``--type php``. ``shirudo build --unload <name> --type <type>
--payload-sha256 <digest>`` signs the directive (see
:doc:`/reference/cli/build`). In a package, a Beefile upatch with
``type = "python"`` and a ``.py`` source, or one of the other types,
does the same, and its ``[upatches.tree]`` entry publishes it through a
tree (see :doc:`/reference/formats/beefile`). The container is a Java
one's with its own type (:doc:`/reference/formats/upatch-format`).

The builder packs an archive into the canonical tar of
:doc:`/reference/formats/upatch-format` before it signs it: regular
files and directories only, every directory named, in one order, mode
0644 or 0755, owner and time 0, so that one tree gives one payload
digest, and the target extracts no other form. It refuses a
member that is a link or a device, a path over 99 bytes or with an
empty, ``.``, ``..`` or other hidden component, a path there twice or
as a file and as a directory, more than 1024 members, the directories
it adds counted, and a PHP loader without ``conf.d/shirudo.ini``. A name ``<type>-runtime`` is refused for a
payload of another type, so a patch cannot take another runtime's
loader's place.

On the target
-------------

``shirudo upatch load python-runtime.upatch``, a ``bpm install`` of the
package, or a ``bpm tree sync`` that takes its ``add``:

#. checks the signature over the signed data against the certificates
   the ``.bpf`` keyring holds, and the signed name, payload type and
   payload digest, as for a Java upatch;
#. writes the file, sealed, mode ``0644``, by a rename, or extracts the
   canonical tar into a sealed directory, mode ``0755``, with a copy of
   the tar as ``.archive.tar`` in it, by which it tells that the tree is
   the archived one. The tree is made whole in ``.staging/`` beside its
   place and renamed there, exchanged with the tree it replaces where
   there is one. A PHP process therefore finds the tree that was there
   before or the new one, never a part of one and never none, and a
   load that fails part way, a full ``/run`` say, leaves what was
   installed before as it was;
#. archives the upatch and measures a ``<type>_load`` event;
#. writes, for each runtime whose loader is loaded, a line to
   ``/run/environment.d/shirudo.conf``, beside ``JAVA_TOOL_OPTIONS``,
   that adds the loader to what ``environment.d`` files sorting before it
   set, and the same variable as a plain ``KEY=VALUE`` line to
   ``/run/shirudo-runtime/env``.

.. list-table::
   :header-rows: 1
   :widths: 10 90

   * - Type
     - Line in ``shirudo.conf``, then in ``/run/shirudo-runtime/env``
   * - ``python``
     - ``PYTHONPATH="/run/shirudo-runtime/python${PYTHONPATH:+:$PYTHONPATH}"``

       ``PYTHONPATH=/run/shirudo-runtime/python``
   * - ``node``
     - ``NODE_OPTIONS="${NODE_OPTIONS:+$NODE_OPTIONS }--require /run/shirudo-runtime/node/loader.js"``

       ``NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js``
   * - ``php``
     - ``PHP_INI_SCAN_DIR="${PHP_INI_SCAN_DIR}:/run/shirudo-runtime/php/loader/conf.d"``

       ``PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d``

``PYTHONPATH`` puts the directory first, so that its
``sitecustomize.py`` is the one Python imports; the leading ``:`` of
``PHP_INI_SCAN_DIR`` keeps the directory PHP was built to scan. The
plain lines hold no blank and no quote, so that ``docker run
--env-file``, a unit's ``EnvironmentFile=`` and a shell's ``set -a; .
/run/shirudo-runtime/env`` read them alike; they set the variables
outright rather than adding to them.

``shirudo upatch unload``, or a tree ``delete``, measures a
``<type>_unload`` event and replaces what the load wrote with what does
nothing: a Python or Node.js file becomes a comment, the PHP
loader's tree becomes, in one rename, a tree of ``conf.d/shirudo.ini``
alone, a comment, and a PHP patch's directory goes. The environment is
rewritten without the loader. A loader therefore takes a missing or
empty ``patches/`` directory, and an empty patch file, in its stride.

.. _runtime-unload-guarantee:

What an unload leaves until the next boot
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A service started before an unload keeps the environment it was
started with, and every process it starts later inherits the variable
that names the loader. shirudo therefore never removes what a variable
it wrote names. From the first load of a runtime upatch until ``/run``
goes with the boot, each of these paths is there, and is either the
loaded payload or a file its runtime starts with and that does nothing:

.. list-table::
   :header-rows: 1
   :widths: 22 44 34

   * - Variable
     - Names
     - After the unload
   * - ``JAVA_TOOL_OPTIONS``
     - ``-javaagent:/run/shirudo-java/<name>.jar``
     - a jar whose agent does nothing
   * - ``PYTHONPATH``
     - ``/run/shirudo-runtime/python``, where Python imports
       ``sitecustomize.py``
     - a script that runs the ``sitecustomize`` the entry shadows, as
       the loader did, and nothing else; each ``patches/<name>.py`` a
       comment
   * - ``NODE_OPTIONS``
     - ``--require /run/shirudo-runtime/node/loader.js``
     - a comment; each ``patches/<name>.js`` a comment too
   * - ``PHP_INI_SCAN_DIR``
     - ``/run/shirudo-runtime/php/loader/conf.d``, where PHP reads
       ``shirudo.ini``
     - a comment; the extensions under ``loader/ext/`` and each
       ``patches/<name>/`` are gone

The replacement is one rename, of the file or of the PHP loader's tree,
so there is no moment at which the path is missing. A purge, the
unload of a load the register did not record, and the sync every
upatch command and ``init`` run leave the same.

What depends on it differs by runtime. A JVM does not start when the
jar ``-javaagent`` names is missing, and Node.js does not when the file
``--require`` names is: for these two the files must stay as long as a
process may still carry the variable. Python ignores a ``PYTHONPATH``
entry that is not there, and PHP a scan directory that is not there;
PHP given an ``extension=`` line whose file is missing prints one
startup warning and runs.

So whoever removes shirudo from a machine within a boot unloads the
runtime upatches and leaves ``/run/shirudo-java`` and
``/run/shirudo-runtime`` alone: the no-op files cost nothing and go
with the next boot. Removing the two directories is safe only once no
running service carries ``JAVA_TOOL_OPTIONS`` or ``NODE_OPTIONS`` from
``/run/environment.d/shirudo.conf`` or ``/run/shirudo-runtime/env``,
that is after those services were restarted, or after a reboot. The
``runtime_agent`` unit cases hold shirudo to the table above.

At boot ``init`` verifies each archived runtime upatch the eventlog
records as loaded, writes its file or tree again and the environment,
as for a Java upatch, and a later run of ``init`` in the same boot
refuses a file that is missing or another as tampered. ``upatch list``
and ``status`` show a runtime upatch with its type where a BPF one
shows its location, loaded while its installed file, or its tree's
copy of the tar, is the archived one. ``status`` counts as not measured
(``UpatchesMeasured``) a file or tree that is neither the archived
payload nor what an unload leaves, a tree without its ``.archive.tar``,
and a tree a load or an unload that was stopped left under
``.staging/``, which no runtime reads; the next upatch load or unload,
and the next ``init``, retire the first two and remove the third. The name space is shared with BPF and
Java upatches: a load is refused as ``already_loaded`` when a upatch of
any kind is loaded under its name.

On a stock kernel ``init`` mounts a tmpfs of its own, ``nosuid`` and
``nodev``, on an empty ``/run/shirudo-runtime`` when ``/run`` is mounted
``noexec``, as Ubuntu mounts it: PHP maps an extension's code from the
file, which a ``noexec`` mount refuses.

Where SELinux runs, shirudo gives the ``/run/shirudo-runtime`` it makes,
and the tmpfs it mounts there, the type ``lib_t`` and leaves the rest of
the context as it is. A file made in ``/run`` takes ``var_run_t``
otherwise, which a confined service does not read: the policy of RHEL 9
and 10 allows PHP-FPM, in ``httpd_t``, neither to read such a file nor
to map it executable, and does not audit the denial. Every domain may
read a ``lib_t`` file and map it executable, a container's
``container_t`` included. What shirudo writes below the directory takes
the directory's type. shirudo sets the ``security.selinux`` xattr itself
and changes only a directory it has just made: one that was already
there keeps its type until the next boot. ``/run/shirudo-java`` takes
the same type the same way. A type the kernel refuses, as under a policy
without ``lib_t``, is a warning in the journal and leaves the load as it
is: unconfined processes still read the files. On a host without
SELinux nothing is set.

What reaches a runtime
----------------------

The seal keeps the files as signed on a patched kernel: no task without
runtime authority can write, rename or remove them. On a stock kernel
nothing does (:doc:`/operate/plan/stock-kernels`). What reads the
environment is outside shirudo:

- Only a process started with the environment loads the loader.
  systemd's user managers read ``environment.d`` and pass it to what they
  start. A system service, a cron job, a login that no user manager
  starts and a container do not see it; a unit takes
  ``EnvironmentFile=/run/shirudo-runtime/env``, a shell script ``set -a;
  . /run/shirudo-runtime/env; set +a``.
- A runtime reads the variable when it starts. A process already running
  keeps what it started with, and needs a restart to load a loader loaded
  since, or to drop one unloaded since. A loader reads its patches when
  its runtime starts; whether it sees a patch loaded later is the
  loader's to decide.
- A user manager reads ``environment.d`` when it starts. One started
  before a load does not pass the variable to what it starts.
- An ``environment.d`` file that sorts after ``shirudo.conf`` and sets
  the variable without its own value in the new one drops the loader.
- Root, or the user who starts the process, can unset the variable, set
  its own, or start the runtime with ``python3 -S``, ``php -n`` or
  another option that skips it. A runtime patch is a mitigation inside
  the application, not a boundary: it gives no protection against root
  or against the process's own user. A BPF upatch is the tool for a
  policy that root must not be able to step around.

Containers
----------

A container sees neither ``/run/shirudo-runtime`` nor the host's
environment. Mount the directory read-only and pass the variables:

.. code-block:: console

   $ docker run -v /run/shirudo-runtime:/run/shirudo-runtime:ro \
         --env-file /run/shirudo-runtime/env <image> <command>

The paths the variables name are the same inside, so the loader and its
patches are the host's, at the versions the host has loaded. A
container whose image sets ``PYTHONPATH``, ``NODE_OPTIONS`` or ``PHP_INI_SCAN_DIR`` itself
loses that value to the ``--env-file``; merge the two in the image's
entry point instead. The loader must run on the container's runtime,
its version and its C library: a PHP extension built for glibc does not
load in an Alpine image.

On a host with SELinux a container reads the directory under the type
shirudo gave it. Do not add ``:z`` or ``:Z`` to the mount: the container
engine would then give the files a container type, which the host's
confined services do not read.

In Kubernetes the same takes a ``hostPath`` volume of
``/run/shirudo-runtime``, mounted read-only at the same path, and the
variables in the pod's ``env``, or a mutating admission webhook that
adds both to each pod, as the OpenTelemetry Operator injects its
auto-instrumentation. shirudo ships neither; the node's runtime patches
reach a pod only through what the cluster adds.
