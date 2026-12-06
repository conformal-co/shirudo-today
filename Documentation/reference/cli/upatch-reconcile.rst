..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

shirudo upatch reconcile
========================

Attach each loaded XDP upatch to the devices its signed classes select
and that it is not attached to yet, and each loaded uprobe that is bound
to a file's content to the files with that content it is not attached
to yet.

Runs on: target, as root with the runtime binary, after ``init`` has
finished on the root file system. Requires: the sealed ``.bpf`` keyring.
Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch reconcile [--report=<path>]

Description
-----------

``reconcile`` runs one pass and exits. For every upatch with an XDP
program pinned under ``/run/shirudo/bpffs/upatches/``, it hashes the
sealed archive, compares the result with the pinned payload, and reads
the signed device classes from that archive. It then asks each selected
device what it runs:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - The device runs
     - ``reconcile``
   * - This program
     - Leaves it.
   * - Nothing
     - Attaches a link and pins it as the next ``link_<n>``.
   * - Anything else
     - Leaves it. A program already on a device is never replaced.

It also removes the pin of a link whose device is gone. A selected
device that keeps refusing is something to do: every pass takes the
register lock, checks the archive again, retries it and logs a warning,
on each udev event for the device and every 60 seconds from the timer. ``status`` reports
such a device under ``XdpCovered``, and it is for the operator to end,
as :doc:`/operate/run/read-status` describes.

For every upatch with a uprobe bound to a file's content, one built
with ``--uprobe-root``, it checks the archive the same way and then
looks at the signed path beneath the root of every running process, as
:doc:`/upatches/write/attach-kinds` describes:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - At the path in a root
     - ``reconcile``
   * - A regular file with the signed size and SHA-256 that the program
       has a link on
     - Leaves it.
   * - Such a file without a link
     - Attaches a link to that inode and pins it as
       ``uprobe_file_<program>_<id>``.
   * - Nothing, or anything else
     - Passes it over.

After a scan that looked into every root, it also removes the pin of
each link of the program whose file it did not find in any root: a
container that stopped, a file deleted or changed.

A file is identified by its inode, its size and its modification and
change times, so a write makes it another file. The pass hashes a
regular file of the signed size only when the program has no link on it
and no scan of the pass has hashed it before, at most once in a pass.

The pass is what covers a container started after the load or after a
boot: run it right after a container starts, where something starts
containers on the host, and rely on the timer's 60 seconds otherwise,
which runs on the patched-kernel profile alone
(:doc:`/operate/plan/stock-kernels`). Between the start and the pass the container's processes run
without the probe. A link goes with the last running process that
holds its file in its root, so after a host stopped every container of
an image, the next one is covered from the pass after its start. A
scan that reaches its 4096 roots, or a program that is on 1024 files and
finds another, logs a warning that names what is not covered and does
not change the status. So does one that finds a container or a user
with more than 64 roots or more than 16 files with the signed content:
those past its share are passed over, so that it cannot keep the files
of others out of either limit.

A pass first checks that it runs in the initial network namespace and
after ``init`` has run, and stops with ``not_initialized`` otherwise,
whether or not anything waits. It then looks before it takes the
register lock, and takes it only for an upatch that has something to
do:

#. It reads the pin directory of every loaded upatch. One without an
   XDP program or a uprobe bound to a file's content is done with here,
   so on a host that has neither the pass reads nothing more and exits
   with status 0.
#. For each of the others it reads the archive and compares it with the
   pinned payload. An archive that does not read or does not match
   takes the lock, to tell a load in progress from a changed archive.
#. Only when one of them has an XDP program, it reads the interfaces.
#. Without the lock, it asks each selected device what it runs, and
   scans the roots for each uprobe bound to a file's content, hashing
   each file of the signed size without a link of the program.
#. Only an upatch with a device to attach, a link whose device is gone,
   such a file, a link on a file no root holds, or a scan that stopped
   at its 4096 roots takes the lock.
   Under it, the records and the archive are checked again and the
   devices and roots looked at again, and the pass attaches what it
   finds then; it hashes only a file that the look without the lock did
   not.

A pass with nothing to do takes no lock and exits with status 0, so it
can run on every container start.

``reconcile`` adds no event to the register: the measured state is the
upatch, not the devices or the files it reaches. The event of the load
names the signed payload, which holds the classes and, for a uprobe, the
path, the offsets and the SHA-256 of the only content it attaches to.

Every upatch is checked before any is attached. An archive that differs
from what the records say was loaded stops the pass with ``tampered``,
and no upatch gets a new link until that is resolved. A pin directory
that cannot be read, for a reason other than its absence, stops the pass
with ``unknown`` in ``pre_flight``. Pins of a load
still in progress, or of one that stopped before its record, are skipped,
as is a upatch unloaded or replaced during the pass; ``status`` reports
a load that stopped under ``UpatchesMeasured``.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 18 12 12 58

   * - Option
     - Argument
     - Default
     - Description
   * - ``--report``
     - path
     - none
     - Write the operation report as JSON, ``-`` for standard output.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 12 88

   * - Status
     - Meaning
   * - 0
     - The pass finished. A device that is occupied, has no native XDP, or
       changed or went away during the pass is left for the next pass and
       does not change the status. Neither does a driver refusing the
       program or a device without multi-buffer XDP, but those are logged
       as a warning on every pass. A uprobe that still has no file does
       not change it either.
   * - 1
     - The pass stopped. Standard error says why, with the category the
       report gives. Or a uprobe could not be attached to a file it
       found: the pass went on to the other files and upatches, and
       standard error names each program and how many files it failed
       on, the report the last such failure, in ``link_create``.
   * - 2
     - A usage error.

See also
--------

- :doc:`/reference/failure-categories`
- :doc:`/upatches/write/attach-kinds`
