// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The binary a uprobe's signed metadata names: the file at its path on
 * this host, by build ID, or every file at that path in the root of a
 * running process that has the signed size and SHA-256.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <linux/magic.h>
#include <linux/nsfs.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "crypto.h"
#include "elf_target.h"
#include "io.h"
#include "malloc.h"
#include "upatch.h"
#include "uprobe_target.h"

/* 6.5 */
#ifndef AT_HANDLE_FID
#define AT_HANDLE_FID	AT_REMOVEDIR
#endif

#define HASH_CHUNK	(64ull << 10)

/* The kernel nests user namespaces 32 deep. */
#define USERNS_DEPTH_MAX	33u

/*
 * The regular file fd names, open for reading, or -ESTALE when it is no
 * regular file: fd is opened O_PATH, which has no side effect on a
 * device, a FIFO or a socket, and nothing else is opened before the type
 * is known. The reopen goes through the descriptor, so it reaches the
 * inode that was checked, whatever the path names by now.
 */
static int reopen_regular(int path_fd, struct stat *st)
{
	char proc_path[64];
	struct stat opened;
	int fd;

	if (fstat(path_fd, st) != 0)
		return -errno;
	if (!S_ISREG(st->st_mode))
		return -ESTALE;
	if (strsprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d",
		       path_fd) < 0)
		return -E2BIG;
	fd = open(proc_path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &opened) != 0) {
		int err = -errno;

		close(fd);
		return err;
	}
	if (!S_ISREG(opened.st_mode) || opened.st_dev != st->st_dev ||
	    opened.st_ino != st->st_ino) {
		close(fd);
		return -ESTALE;
	}
	return fd;
}

/*
 * Whether fd, a regular file opened for spec, holds its offsets and
 * carries its build ID: 0, -ESTALE when it is another file, or the
 * -errno of reading it.
 */
static int build_id_check(const struct prog_spec *spec, int fd,
			  const struct stat *st)
{
	__u8 build_id[UPATCH_BUILD_ID_MAX];
	__u32 build_id_len = 0;
	int ret;

	for (__u32 j = 0; j < spec->nr_uprobe_offsets; j++) {
		if (spec->uprobe_offsets[j] >= (__u64)st->st_size)
			return -ERANGE;
	}
	ret = elf_build_id_fd(fd, build_id, &build_id_len);
	if (ret)
		return ret == -EACCES || ret == -EPERM ? ret : -ESTALE;
	if (build_id_len != spec->build_id_len ||
	    memcmp(build_id, spec->build_id, build_id_len) != 0)
		return -ESTALE;
	return 0;
}

int uprobe_target_open_host(struct prog_spec *spec)
{
	int path_fd, fd, ret;

	path_fd = open(spec->uprobe_path, O_PATH | O_CLOEXEC);
	if (path_fd < 0)
		return -errno;
	fd = reopen_regular(path_fd, &spec->target_stat);
	close(path_fd);
	if (fd < 0)
		return fd;
	ret = build_id_check(spec, fd, &spec->target_stat);
	if (ret) {
		close(fd);
		return ret;
	}
	return fd;
}

static bool same_version(const struct stat *a, const struct stat *b)
{
	return a->st_size == b->st_size &&
	       a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
	       a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
	       a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
	       a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

/*
 * Whether fd holds exactly the signed bytes: 0, -ESTALE when it does
 * not, or -errno. No more than the signed size is read, and a file
 * written to meanwhile is another file.
 */
static noinline_for_stack int content_check(const struct prog_spec *spec, int fd,
					    const struct stat *st)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	__u64 left = spec->file_size;
	struct sha256_ctx ctx;
	struct stat after;
	__u8 *chunk;
	int ret;

	chunk = xmalloc(HASH_CHUNK);
	if (!chunk)
		return -ENOMEM;
	ret = sha256_init(&ctx);
	while (!ret && left) {
		ssize_t n = pread(fd, chunk, min(left, HASH_CHUNK),
				  (off_t)(spec->file_size - left));

		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			ret = -errno;
		else if (n == 0)
			ret = -ESTALE;
		else
			ret = sha256_update(&ctx, chunk, (size_t)n);
		if (n > 0)
			left -= (__u64)n;
	}
	xfree(chunk, HASH_CHUNK);
	if (!ret)
		ret = sha256_final(&ctx, digest);
	if (ret)
		return ret;
	if (fstat(fd, &after) != 0)
		return -errno;
	if (!same_version(st, &after) ||
	    memcmp(digest, spec->file_sha256, sizeof(digest)) != 0)
		return -ESTALE;
	return 0;
}

struct ovl_handle {
	struct file_handle	head;
	__u8			bytes[MAX_HANDLE_SZ];
};

/*
 * What tells the inode a uprobe lands in from every other. The kernel
 * puts a probe on the inode that holds a file's data, which for a file
 * of an overlayfs is the layer's, and every container of an image
 * reports that one inode under a device number of its own. From 6.6 an
 * overlayfs names the layer's inode in the file handle it encodes, so
 * that is what identifies such a file; device and inode number do for
 * every other, and for an overlayfs that encodes none, where a file two
 * containers share then counts once for each.
 *
 * The size and the times go in too, so that the id names the content
 * the inode has: a write changes the change time, which no caller but
 * one that may set the clock can put back. A file judged once is then
 * not read again until it changes, and one that changed is another
 * file.
 */
static int file_id(int fd, const struct stat *st, struct uprobe_file_id *id)
{
	__u8 digest[UPATCH_PAYLOAD_HASH_LEN];
	struct ovl_handle handle = {};
	struct sha256_ctx ctx;
	struct statfs fs;
	int mount_id, ret;
	__u64 version[5];
	__u64 pair[2];

	if (fstatfs(fd, &fs) != 0)
		return -errno;
	handle.head.handle_bytes = sizeof(handle.bytes);
	ret = sha256_init(&ctx);
	if (ret)
		return ret;
	if (fs.f_type == OVERLAYFS_SUPER_MAGIC &&
	    !name_to_handle_at(fd, "", &handle.head, &mount_id,
			       AT_EMPTY_PATH | AT_HANDLE_FID) &&
	    handle.head.handle_bytes <= sizeof(handle.bytes)) {
		ret = sha256_update(&ctx, "ovl", sizeof("ovl"));
		if (!ret)
			ret = sha256_update(&ctx, &handle.head.handle_type,
					    sizeof(handle.head.handle_type));
		if (!ret)
			ret = sha256_update(&ctx, handle.bytes,
					    handle.head.handle_bytes);
	} else {
		pair[0] = st->st_dev;
		pair[1] = st->st_ino;
		ret = sha256_update(&ctx, "ino", sizeof("ino"));
		if (!ret)
			ret = sha256_update(&ctx, pair, sizeof(pair));
	}
	version[0] = (__u64)st->st_size;
	version[1] = (__u64)st->st_mtim.tv_sec;
	version[2] = (__u64)st->st_mtim.tv_nsec;
	version[3] = (__u64)st->st_ctim.tv_sec;
	version[4] = (__u64)st->st_ctim.tv_nsec;
	if (!ret)
		ret = sha256_update(&ctx, version, sizeof(version));
	if (!ret)
		ret = sha256_final(&ctx, digest);
	if (!ret)
		memcpy(id->bytes, digest, sizeof(id->bytes));
	return ret;
}

struct root_key {
	dev_t	dev;
	ino_t	ino;
};

/*
 * Who made a root, as far as the shares of a scan go. A process of the
 * host's user namespace that is not root's own cannot make a mount
 * namespace, so there the mount namespace is the container. Below the
 * host's user namespace a process can make as many namespaces of either
 * kind as it likes, but not the user namespace right below the host's it
 * descends from: that one is the container, and where a user other than
 * root made it, the user, as such a user can make many.
 */
enum owner_kind {
	OWNER_MOUNT_NS = 1,
	OWNER_USER_NS,
	OWNER_UID,
};

struct root_owner {
	__u64	kind;
	__u64	dev;
	__u64	ino;
};

struct owner_share {
	struct root_owner	owner;
	__u32			roots;
	__u32			files;
};

struct scan_state {
	struct root_key		*roots;
	struct owner_share	*owners;	/* no more than roots */
	__u32			nr_owners;
	struct stat		host_userns;
	uprobe_known_fn		known;
	void			*ctx;
};

static bool same_inode(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static bool root_seen(const struct scan_state *s, const struct uprobe_scan *scan,
		      const struct stat *st)
{
	__u32 i;

	for (i = 0; i < scan->roots; i++) {
		if (s->roots[i].dev == st->st_dev && s->roots[i].ino == st->st_ino)
			return true;
	}
	return false;
}

/* The namespace ns of process pid, open: fd, or -errno once it exited. */
static int ns_open(DIR *proc, const char *pid, const char *ns)
{
	char path[NAME_MAX + 16];
	int fd;

	if (strsprintf(path, sizeof(path), "%s/ns/%s", pid, ns) < 0)
		return -ENAMETOOLONG;
	fd = openat(dirfd(proc), path, O_RDONLY | O_CLOEXEC);
	return fd < 0 ? -errno : fd;
}

/*
 * The user namespace right below the host's that the one open on fd
 * descends from or is, open; fd is closed. -errno on failure.
 */
static int userns_below_host(int fd, const struct stat *host)
{
	__u32 depth;

	for (depth = 0; depth < USERNS_DEPTH_MAX; depth++) {
		struct stat st;
		int parent, err;

		parent = ioctl(fd, NS_GET_PARENT);
		/* EPERM: its parent is beyond this process's own. */
		if (parent < 0 && errno == EPERM)
			return fd;
		if (parent < 0 || fstat(parent, &st)) {
			err = -errno;
			if (parent >= 0)
				close(parent);
			close(fd);
			return err;
		}
		if (same_inode(&st, host)) {
			close(parent);
			return fd;
		}
		close(fd);
		fd = parent;
	}
	close(fd);
	return -ELOOP;
}

static int owner_of(DIR *proc, const char *pid, const struct stat *host,
		    struct root_owner *o)
{
	struct stat st;
	uid_t uid = 0;
	int fd, ret = 0;

	fd = ns_open(proc, pid, "user");
	if (fd < 0)
		return fd;
	if (fstat(fd, &st)) {
		ret = -errno;
		close(fd);
		return ret;
	}
	if (same_inode(&st, host)) {
		close(fd);
		fd = ns_open(proc, pid, "mnt");
		if (fd < 0)
			return fd;
		o->kind = OWNER_MOUNT_NS;
	} else {
		fd = userns_below_host(fd, host);
		if (fd < 0)
			return fd;
		if (ioctl(fd, NS_GET_OWNER_UID, &uid)) {
			ret = -errno;
			close(fd);
			return ret;
		}
		o->kind = uid ? OWNER_UID : OWNER_USER_NS;
	}
	if (fstat(fd, &st))
		ret = -errno;
	close(fd);
	if (ret)
		return ret;
	o->dev = o->kind == OWNER_UID ? 0 : (__u64)st.st_dev;
	o->ino = o->kind == OWNER_UID ? (__u64)uid : (__u64)st.st_ino;
	return 0;
}

/* The share of owner, made when it has none yet. */
static struct owner_share *share_of(struct scan_state *s,
				    const struct root_owner *owner)
{
	struct owner_share *sh;
	__u32 i;

	for (i = 0; i < s->nr_owners; i++) {
		if (!memcmp(&s->owners[i].owner, owner, sizeof(*owner)))
			return &s->owners[i];
	}
	sh = &s->owners[s->nr_owners++];
	sh->owner = *owner;
	return sh;
}

/*
 * The share the root of process pid counts against, the root remembered
 * as looked into; NULL for a root to pass over: its owner had all the
 * roots it may, or the process exited.
 */
static struct owner_share *root_admit(struct scan_state *s, DIR *proc,
				      const char *pid, const struct stat *st,
				      struct uprobe_scan *scan)
{
	struct root_owner owner = {};
	struct owner_share *sh;

	if (owner_of(proc, pid, &s->host_userns, &owner))
		return NULL;
	sh = share_of(s, &owner);
	if (sh->roots == UPROBE_OWNER_ROOTS_MAX) {
		scan->crowded = true;
		return NULL;
	}
	sh->roots++;
	s->roots[scan->roots].dev = st->st_dev;
	s->roots[scan->roots++].ino = st->st_ino;
	return sh;
}

const struct uprobe_judged *uprobe_judged_find(const struct uprobe_scan *scan,
					       const struct uprobe_file_id *id)
{
	__u32 i;

	for (i = 0; i < scan->nr_judged; i++) {
		if (!memcmp(&scan->judged[i].id, id, sizeof(*id)))
			return &scan->judged[i];
	}
	return NULL;
}

/*
 * Whether the file id holds the signed bytes, from what the caller
 * knows or else from reading fd: 1, 0, or -ENOMEM. A file that cannot
 * be read whole, as one on a FUSE mount a container serves can be made
 * to, is judged as one of other bytes: a failure in one root ends no
 * scan, so it hides no file of another.
 */
static int judge(const struct prog_spec *spec, struct scan_state *s, int fd,
		 const struct stat *st, const struct uprobe_file_id *id)
{
	int ret;

	switch (s->known ? s->known(id, s->ctx) : UPROBE_FILE_UNKNOWN) {
	case UPROBE_FILE_SIGNED:
		return 1;
	case UPROBE_FILE_OTHER:
		return 0;
	default:
		break;
	}
	ret = content_check(spec, fd, st);
	if (ret == -ENOMEM)
		return ret;
	return !ret;
}

/*
 * The file at spec's path beneath root_fd, when it is one this scan has
 * not judged yet, its owner sh has a file left in its share, and it
 * holds the signed bytes: its descriptor with *id set, -ENOENT for any
 * file that is not that or cannot be read, or -ENOMEM. Each file judged
 * joins scan->judged.
 */
static int uprobe_open_in_root(const struct prog_spec *spec, int root_fd,
			       struct scan_state *s, struct owner_share *sh,
			       struct uprobe_scan *scan, struct uprobe_file_id *id)
{
	struct uprobe_judged *j;
	struct stat st;
	int path_fd, fd, ret;

	path_fd = open_beneath(root_fd, spec->uprobe_path + 1,
			       O_PATH | O_NOFOLLOW);
	if (path_fd < 0)
		return -ENOENT;
	fd = reopen_regular(path_fd, &st);
	close(path_fd);
	if (fd < 0)
		return -ENOENT;
	if ((__u64)st.st_size != spec->file_size) {
		close(fd);
		return -ENOENT;
	}
	ret = file_id(fd, &st, id);
	if (!ret && uprobe_judged_find(scan, id))
		ret = -ENOENT;
	/* Not judged, the file stays for a root of another owner to find. */
	if (!ret && sh->files == UPROBE_OWNER_FILES_MAX) {
		scan->crowded = true;
		ret = -ENOENT;
	}
	if (!ret)
		ret = judge(spec, s, fd, &st, id);
	if (ret == 1)
		sh->files++;
	if (ret >= 0) {
		/* Each root holds one file at the path, so no more files than roots. */
		j = &scan->judged[scan->nr_judged++];
		j->id = *id;
		j->is_signed = ret == 1;
		ret = j->is_signed ? 0 : -ENOENT;
	}
	if (ret) {
		close(fd);
		return ret == -ENOMEM ? ret : -ENOENT;
	}
	return fd;
}

static int scan_roots(const struct prog_spec *spec, DIR *proc,
		      struct scan_state *s, uprobe_file_fn cb, void *ctx,
		      struct uprobe_scan *scan)
{
	struct dirent *de;
	int ret = 0;

	while (!ret && (de = readdir(proc))) {
		struct uprobe_file_id id;
		char root_path[NAME_MAX + 8];
		struct owner_share *sh;
		struct stat root_st;
		int root_fd, fd;

		if (de->d_name[0] < '1' || de->d_name[0] > '9')
			continue;
		if (strsprintf(root_path, sizeof(root_path), "%s/root",
			       de->d_name) < 0)
			continue;
		/* A process that has exited meanwhile has no root to open. */
		root_fd = openat(dirfd(proc), root_path,
				 O_PATH | O_DIRECTORY | O_CLOEXEC);
		if (root_fd < 0)
			continue;
		if (fstat(root_fd, &root_st) != 0 || root_seen(s, scan, &root_st)) {
			close(root_fd);
			continue;
		}
		sh = root_admit(s, proc, de->d_name, &root_st, scan);
		if (!sh) {
			close(root_fd);
			continue;
		}
		fd = uprobe_open_in_root(spec, root_fd, s, sh, scan, &id);
		close(root_fd);
		if (fd >= 0) {
			scan->files++;
			ret = cb ? cb(fd, &id, ctx) : 0;
			close(fd);
		} else if (fd != -ENOENT) {
			ret = fd;
		}
		if (!ret && scan->roots == UPROBE_SCAN_ROOTS_MAX) {
			scan->truncated = true;
			break;
		}
	}
	return ret;
}

int uprobe_target_each(const struct prog_spec *spec, const char *proc_dir,
		       uprobe_known_fn known, uprobe_file_fn cb, void *ctx,
		       struct uprobe_scan *scan)
{
	struct scan_state s = { .known = known, .ctx = ctx };
	DIR *proc;
	int ret;

	memset(scan, 0, sizeof(*scan));
	if (!spec->file_bound || !spec->uprobe_path || spec->uprobe_path[0] != '/' ||
	    !spec->uprobe_path[1])
		return -EINVAL;
	if (stat("/proc/self/ns/user", &s.host_userns))
		return -errno;
	proc = opendir(proc_dir);
	if (!proc)
		return -errno;
	s.roots = xcalloc(UPROBE_SCAN_ROOTS_MAX, sizeof(*s.roots));
	s.owners = xcalloc(UPROBE_SCAN_ROOTS_MAX, sizeof(*s.owners));
	scan->judged = xcalloc(UPROBE_SCAN_ROOTS_MAX, sizeof(*scan->judged));
	if (s.roots && s.owners && scan->judged)
		ret = scan_roots(spec, proc, &s, cb, ctx, scan);
	else
		ret = -ENOMEM;
	xfree(s.owners, size_mul(UPROBE_SCAN_ROOTS_MAX, sizeof(*s.owners)));
	xfree(s.roots, size_mul(UPROBE_SCAN_ROOTS_MAX, sizeof(*s.roots)));
	closedir(proc);
	return ret;
}

void uprobe_scan_release(struct uprobe_scan *scan)
{
	xfree(scan->judged, size_mul(UPROBE_SCAN_ROOTS_MAX, sizeof(*scan->judged)));
	scan->judged = NULL;
	scan->nr_judged = 0;
}
