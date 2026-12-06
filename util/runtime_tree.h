/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tree of an archive runtime patch: the members of its canonical tar
 * extracted into one directory, with a copy of the tar beside them. A
 * tree is made whole in a staging directory next to its place and
 * renamed there, so that its runtime finds the tree it had, or the new
 * one, and never a part of either.
 */

#ifndef SHIRUDO_UTIL_RUNTIME_TREE_H
#define SHIRUDO_UTIL_RUNTIME_TREE_H

#include <stddef.h>

#include <shirudo/misc.h>

/*
 * The copy of its tar in a tree's directory: what the tree is, in the
 * place it comes into in the same rename. No member has the name, as
 * none starts with '.'.
 */
#define RUNTIME_TREE_STAMP	".archive.tar"

/*
 * The tree of the canonical tar of len bytes as the entry name of the
 * directory open on parent, in place of what was there: directories
 * 0755 and files 0644 whatever the umask, sealed as parent is. The
 * entry is replaced in one rename, an exchange where there was one, and
 * what it held goes after. 0, or -errno with the entry as it was: a sync
 * that fails after the rename renames back, and only where that rename
 * fails too is the new tree kept, with 0. A run stopped part way, and
 * one that cannot remove what it staged or replaced, leave that for
 * runtime_tree_leftovers() to find.
 */
int runtime_tree_install(int parent, const char *name, const void *tar,
			 size_t len) __must_check;

/* The entry name of parent and all below it gone, in one rename. 0 or -errno. */
int runtime_tree_remove(int parent, const char *name) __must_check;

/*
 * cb for the name of each tree a stopped runtime_tree_install() or
 * runtime_tree_remove() left staged beside the entries of parent, where
 * no runtime reads it. 0, the first non-zero return of cb, or -errno.
 */
int runtime_tree_leftovers(int parent, int (*cb)(const char *name, void *ctx),
			   void *ctx);

/* What runtime_tree_leftovers() finds, removed. 0 or -errno. */
int runtime_tree_clean(int parent) __must_check;

#endif /* SHIRUDO_UTIL_RUNTIME_TREE_H */
