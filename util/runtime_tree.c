// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The tree of an archive runtime patch, staged beside its place and
 * renamed into it.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "io.h"
#include "runtime_tar.h"
#include "runtime_tree.h"
#include "seal.h"

/*
 * Where a tree is made before it is renamed into its place, and where
 * the one it replaces goes: a directory of the same parent, so of the
 * same file system, the same seal and the same SELinux type, under a
 * name no upatch has and no runtime reads.
 */
#define STAGING_DIR	".staging"

/* The entry name of dir, and below it what it holds, removed. */
static int remove_tree_at(int dir, const char *name)
{
	struct dirent *e;
	int sub, ret = 0;
	DIR *d;

	if (!unlinkat(dir, name, 0))
		return 0;
	if (errno == ENOENT)
		return 0;
	if (errno != EISDIR && errno != EPERM)
		return -errno;
	sub = openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		     O_CLOEXEC);
	if (sub < 0)
		return -errno;
	d = fdopendir(sub);
	if (!d) {
		ret = -errno;
		close(sub);
		return ret;
	}
	while (!ret && (e = readdir(d))) {
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
			ret = remove_tree_at(dirfd(d), e->d_name);
	}
	closedir(d);
	if (!ret && unlinkat(dir, name, AT_REMOVEDIR) && errno != ENOENT)
		ret = -errno;
	return ret;
}

/* The directory name made under parent, open: 0755 whatever the umask. */
static int dir_make(int parent, const char *name)
{
	int fd, ret;

	fd = seal_mkdir_child(parent, name, 0755, true);
	if (fd < 0)
		return fd;
	if (fchmod(fd, 0755)) {
		ret = -errno;
		close(fd);
		return ret;
	}
	return fd;
}

static int file_make(int dir, const char *name, const void *data, size_t len)
{
	int fd, ret;

	fd = seal_create_child(dir, name, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd < 0)
		return fd;
	ret = fchmod(fd, 0644) ? -errno : write_complete(fd, data, len);
	if (!ret && fsync(fd))
		ret = -errno;
	if (close(fd) && !ret)
		ret = -errno;
	return ret;
}

static int member_make(int dir, const char *name,
		       const struct runtime_tar_entry *e)
{
	int fd;

	if (!e->dir)
		return file_make(dir, name, e->data, e->len);
	fd = dir_make(dir, name);
	if (fd < 0)
		return fd;
	close(fd);
	return 0;
}

/* The canonical tar names a member's directory before the member. */
static int extract_one(const struct runtime_tar_entry *e, void *ctx)
{
	const char *slash = strrchr(e->path, '/');
	char dir[RUNTIME_TAR_PATH_MAX + 1];
	const int *tree = ctx;
	int parent, ret;

	if (!slash)
		return member_make(*tree, e->path, e);
	memcpy(dir, e->path, (size_t)(slash - e->path));
	dir[slash - e->path] = '\0';
	parent = open_beneath_same_mount(*tree, dir, O_RDONLY | O_DIRECTORY);
	if (parent < 0)
		return parent;
	ret = member_make(parent, slash + 1, e);
	if (!ret && fsync(parent))
		ret = -errno;
	close(parent);
	return ret;
}

/* The staging directory of parent, made when it is not there, open. */
static int staging_open(int parent)
{
	int fd = seal_mkdir_child(parent, STAGING_DIR, 0755, false);

	if (fd >= 0 && fchmod(fd, 0755)) {
		int ret = -errno;

		close(fd);
		return ret;
	}
	return fd;
}

/* The tree of tar made as the entry name of staging, its stamp last. */
static int stage(int staging, const char *name, const void *tar, size_t len)
{
	int tree, ret;

	ret = remove_tree_at(staging, name);
	if (ret)
		return ret;
	tree = dir_make(staging, name);
	if (tree < 0)
		return tree;
	ret = runtime_tar_each(tar, len, extract_one, &tree);
	if (!ret)
		ret = file_make(tree, RUNTIME_TREE_STAMP, tar, len);
	if (!ret && fsync(tree))
		ret = -errno;
	close(tree);
	return ret;
}

/*
 * An exchange leaves no moment without an entry; where there is none to
 * exchange with, the tree appears in one step all the same. A sync that
 * fails after the rename renames back, so that the caller's failure has
 * the tree before in place; where that rename fails too, the new tree
 * is the one in place, and the install has happened.
 */
static int swap_in(int staging, int parent, const char *name)
{
	bool exchanged = true;
	int err;

	if (renameat2(staging, name, parent, name, RENAME_EXCHANGE)) {
		if (errno != ENOENT || renameat(staging, name, parent, name))
			return -errno;
		exchanged = false;
	}
	if (!fsync(parent) && !fsync(staging))
		return 0;
	err = -errno;
	if (exchanged ?
	    renameat2(staging, name, parent, name, RENAME_EXCHANGE) :
	    renameat(parent, name, staging, name))
		return 0;
	return err;
}

int runtime_tree_install(int parent, const char *name, const void *tar,
			 size_t len)
{
	int staging, ret;

	staging = staging_open(parent);
	if (staging < 0)
		return staging;
	ret = stage(staging, name, tar, len);
	if (!ret)
		ret = swap_in(staging, parent, name);
	/* The tree replaced, or after a failure the one staged. */
	remove_tree_at(staging, name);
	close(staging);
	return ret;
}

int runtime_tree_remove(int parent, const char *name)
{
	int staging, ret;

	if (faccessat(parent, name, F_OK, AT_SYMLINK_NOFOLLOW))
		return errno == ENOENT ? 0 : -errno;
	staging = staging_open(parent);
	if (staging < 0)
		return staging;
	ret = remove_tree_at(staging, name);
	if (!ret && renameat(parent, name, staging, name))
		ret = -errno;
	if (!ret)
		ret = remove_tree_at(staging, name);
	close(staging);
	return ret;
}

int runtime_tree_leftovers(int parent, int (*cb)(const char *name, void *ctx),
			   void *ctx)
{
	struct dirent *e;
	int fd, ret = 0;
	DIR *d;

	fd = openat(parent, STAGING_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
	if (fd < 0)
		return errno == ENOENT ? 0 : -errno;
	d = fdopendir(fd);
	if (!d) {
		ret = -errno;
		close(fd);
		return ret;
	}
	while (!ret && (e = readdir(d))) {
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
			ret = cb(e->d_name, ctx);
	}
	closedir(d);
	return ret;
}

int runtime_tree_clean(int parent)
{
	return remove_tree_at(parent, STAGING_DIR);
}
