// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The runtime agents a target runs: the sealed files of the loaded
 * runtime upatches, the Java agent jars and the runtime patches of
 * Python, Node.js and PHP, and the environment that names them.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "io.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "runtime_agent.h"
#include "runtime_tar.h"
#include "runtime_tree.h"
#include "seal.h"
#include "selinux.h"
#include "upatch.h"

#define JAVA_OPTIONS_MAX	(64u * 1024u)
#define RUNTIME_ENV_MAX		(4u * 1024u)
#define PATCHES_DIR		"patches"
#define LOADER_SUFFIX		"-runtime"
/* The tar of an archive loader taken out: its entry and what lies above. */
#define PLACEHOLDER_TAR_MAX	(8u * RUNTIME_TAR_BLOCK)

/*
 * A jar a JVM takes as an agent that does nothing, left in place of an
 * agent taken out: a user manager started before keeps naming the jar in
 * JAVA_TOOL_OPTIONS, and a JVM given a missing jar, or one without a
 * premain, does not start. It stores the manifest and the class of
 *
 *	package shirudo;
 *
 *	public final class Unloaded {
 *		public static void premain(String args) { }
 *	}
 *
 * built for Java 8 without debug information.
 */
static const __u8 java_placeholder[] = {
	0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0x6d, 0x6f, 0x09, 0xd7, 0x3a, 0x00, 0x00, 0x00, 0x3a, 0x00,
	0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x4d, 0x45, 0x54, 0x41, 0x2d, 0x49,
	0x4e, 0x46, 0x2f, 0x4d, 0x41, 0x4e, 0x49, 0x46, 0x45, 0x53, 0x54, 0x2e,
	0x4d, 0x46, 0x4d, 0x61, 0x6e, 0x69, 0x66, 0x65, 0x73, 0x74, 0x2d, 0x56,
	0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x3a, 0x20, 0x31, 0x2e, 0x30, 0x0d,
	0x0a, 0x50, 0x72, 0x65, 0x6d, 0x61, 0x69, 0x6e, 0x2d, 0x43, 0x6c, 0x61,
	0x73, 0x73, 0x3a, 0x20, 0x73, 0x68, 0x69, 0x72, 0x75, 0x64, 0x6f, 0x2e,
	0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x0d, 0x0a, 0x0d, 0x0a,
	0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0xbc, 0xe2, 0x68, 0x5c, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x73, 0x68, 0x69, 0x72, 0x75, 0x64,
	0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x2e, 0x63,
	0x6c, 0x61, 0x73, 0x73, 0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34,
	0x00, 0x0c, 0x0a, 0x00, 0x02, 0x00, 0x03, 0x07, 0x00, 0x04, 0x0c, 0x00,
	0x05, 0x00, 0x06, 0x01, 0x00, 0x10, 0x6a, 0x61, 0x76, 0x61, 0x2f, 0x6c,
	0x61, 0x6e, 0x67, 0x2f, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x01, 0x00,
	0x06, 0x3c, 0x69, 0x6e, 0x69, 0x74, 0x3e, 0x01, 0x00, 0x03, 0x28, 0x29,
	0x56, 0x07, 0x00, 0x08, 0x01, 0x00, 0x10, 0x73, 0x68, 0x69, 0x72, 0x75,
	0x64, 0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64, 0x01,
	0x00, 0x04, 0x43, 0x6f, 0x64, 0x65, 0x01, 0x00, 0x07, 0x70, 0x72, 0x65,
	0x6d, 0x61, 0x69, 0x6e, 0x01, 0x00, 0x15, 0x28, 0x4c, 0x6a, 0x61, 0x76,
	0x61, 0x2f, 0x6c, 0x61, 0x6e, 0x67, 0x2f, 0x53, 0x74, 0x72, 0x69, 0x6e,
	0x67, 0x3b, 0x29, 0x56, 0x00, 0x31, 0x00, 0x07, 0x00, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x05, 0x00, 0x06, 0x00, 0x01,
	0x00, 0x09, 0x00, 0x00, 0x00, 0x11, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
	0x00, 0x05, 0x2a, 0xb7, 0x00, 0x01, 0xb1, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x09, 0x00, 0x0a, 0x00, 0x0b, 0x00, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00,
	0x0d, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0xb1, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x50, 0x4b, 0x01, 0x02, 0x14, 0x03, 0x14, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x6d, 0x6f, 0x09, 0xd7,
	0x3a, 0x00, 0x00, 0x00, 0x3a, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa4, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x4d, 0x45, 0x54, 0x41, 0x2d, 0x49, 0x4e, 0x46, 0x2f, 0x4d,
	0x41, 0x4e, 0x49, 0x46, 0x45, 0x53, 0x54, 0x2e, 0x4d, 0x46, 0x50, 0x4b,
	0x01, 0x02, 0x14, 0x03, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x21, 0x00, 0xbc, 0xe2, 0x68, 0x5c, 0xc0, 0x00, 0x00, 0x00, 0xc0, 0x00,
	0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0xa4, 0x01, 0x6c, 0x00, 0x00, 0x00, 0x73, 0x68, 0x69, 0x72,
	0x75, 0x64, 0x6f, 0x2f, 0x55, 0x6e, 0x6c, 0x6f, 0x61, 0x64, 0x65, 0x64,
	0x2e, 0x63, 0x6c, 0x61, 0x73, 0x73, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00,
	0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x86, 0x00, 0x00, 0x00, 0x60, 0x01,
	0x00, 0x00, 0x00, 0x00,
};

static const char script_placeholder[] = "# unloaded by shirudo\n";

/*
 * What Python's loader becomes. The PYTHONPATH entry that names it still
 * shadows an image's own sitecustomize, which the loader ran; so does
 * this, as the loader does, and nothing else.
 */
static const char sitecustomize_placeholder[] =
	"# unloaded by shirudo: runs the sitecustomize this file shadows\n"
	"def _shirudo_chain():\n"
	"    import os, sys\n"
	"    from importlib.machinery import PathFinder\n"
	"    from importlib.util import module_from_spec\n"
	"    here = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))\n"
	"    rest = []\n"
	"    for p in sys.path:\n"
	"        try:\n"
	"            if os.path.realpath(p or os.getcwd()) == here:\n"
	"                continue\n"
	"        except Exception:\n"
	"            pass\n"
	"        rest.append(p)\n"
	"    spec = PathFinder.find_spec(\"sitecustomize\", rest)\n"
	"    if spec is None or spec.loader is None:\n"
	"        return\n"
	"    mod = module_from_spec(spec)\n"
	"    sys.modules[\"sitecustomize\"] = mod\n"
	"    spec.loader.exec_module(mod)\n"
	"\n"
	"\n"
	"_shirudo_chain()\n";
static const char js_placeholder[] = "// unloaded by shirudo\n";
static const char ini_placeholder[] = "; unloaded by shirudo\n";

#define LANG_DIR(t)	RUNTIME_AGENT_DIR "/" t

struct runtime_lang {
	__u32		type;
	const char	*display;
	const char	*dir;
	/*
	 * The loader's file under dir, or for an archive type the directory
	 * of its tree; NULL where every upatch is an agent.
	 */
	const char	*loader;
	/* What a patch's file ends in; the tree of an archive has no ending. */
	const char	*ext;
	bool		archive;
	/* The file of an archive loader's tree its runtime is pointed at. */
	const char	*entry;
	/* The no-op a file, or an archive loader's entry, becomes. */
	const void	*placeholder;
	size_t		placeholder_len;
	/* What the loader's file becomes instead, where not placeholder. */
	const char	*loader_placeholder;
	const char	*env_expand;
	const char	*env_plain;
};

static const struct runtime_lang langs[] = {
	{
		.type		 = UPATCH_TYPE_JAVA,
		.display	 = "Java",
		.dir		 = JAVA_DIR,
		.ext		 = ".jar",
		.placeholder	 = java_placeholder,
		.placeholder_len = sizeof(java_placeholder),
	}, {
		.type		 = UPATCH_TYPE_PYTHON,
		.display	 = "Python",
		.dir		 = LANG_DIR("python"),
		.loader		 = "sitecustomize.py",
		.ext		 = ".py",
		.placeholder	 = script_placeholder,
		.placeholder_len = sizeof(script_placeholder) - 1,
		.loader_placeholder = sitecustomize_placeholder,
		.env_expand	 = "PYTHONPATH=\"" LANG_DIR("python")
				   "${PYTHONPATH:+:$PYTHONPATH}\"\n",
		.env_plain	 = "PYTHONPATH=" LANG_DIR("python") "\n",
	}, {
		.type		 = UPATCH_TYPE_NODE,
		.display	 = "Node.js",
		.dir		 = LANG_DIR("node"),
		.loader		 = "loader.js",
		.ext		 = ".js",
		.placeholder	 = js_placeholder,
		.placeholder_len = sizeof(js_placeholder) - 1,
		.env_expand	 = "NODE_OPTIONS=\"${NODE_OPTIONS:+$NODE_OPTIONS }"
				   "--require " LANG_DIR("node") "/loader.js\"\n",
		/* No blank: an --env-file and a shell read the line alike. */
		.env_plain	 = "NODE_OPTIONS=--require=" LANG_DIR("node")
				   "/loader.js\n",
	}, {
		.type		 = UPATCH_TYPE_PHP,
		.display	 = "PHP",
		.dir		 = LANG_DIR("php"),
		.loader		 = "loader",
		.ext		 = "",
		.archive	 = true,
		.entry		 = "conf.d/shirudo.ini",
		.placeholder	 = ini_placeholder,
		.placeholder_len = sizeof(ini_placeholder) - 1,
		/* The leading ':' keeps the directory PHP was built with. */
		.env_expand	 = "PHP_INI_SCAN_DIR=\"${PHP_INI_SCAN_DIR}:"
				   LANG_DIR("php") "/loader/conf.d\"\n",
		.env_plain	 = "PHP_INI_SCAN_DIR=:" LANG_DIR("php")
				   "/loader/conf.d\n",
	},
};

static const struct runtime_lang *lang_of(__u32 type)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		if (langs[i].type == type)
			return &langs[i];
	}
	return NULL;
}

const char *runtime_type_display(__u32 type)
{
	const struct runtime_lang *l = lang_of(type);

	return l ? l->display : NULL;
}

bool runtime_type_archive(__u32 type)
{
	const struct runtime_lang *l = lang_of(type);

	return l && l->archive;
}

static bool lang_has_loader(const struct runtime_lang *l)
{
	return l->loader;
}

bool runtime_agent_is_loader(__u32 type, const char *name)
{
	const struct runtime_lang *l = lang_of(type);
	const char *lang;
	size_t len;

	if (!l || !lang_has_loader(l))
		return false;
	lang = upatch_type_name(type);
	len = strlen(lang);
	return strlen(name) > len && !memcmp(name, lang, len) &&
	       !strcmp(name + len, LOADER_SUFFIX);
}

/* Whether name is the loader name of a type other than type. */
static bool loader_of_another(__u32 type, const char *name)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		if (langs[i].type != type &&
		    runtime_agent_is_loader(langs[i].type, name))
			return true;
	}
	return false;
}

struct archive_check {
	const struct runtime_lang	*lang;
	bool				entry_seen;
};

static int entry_seen(const struct runtime_tar_entry *e, void *ctx)
{
	struct archive_check *c = ctx;

	if (!e->dir && !strcmp(e->path, c->lang->entry))
		c->entry_seen = true;
	return 0;
}

int runtime_agent_check(__u32 type, const char *name, const void *payload,
			size_t len)
{
	const struct runtime_lang *l = lang_of(type);
	struct archive_check c = { .lang = l };
	int ret;

	if (!l || !upatch_name_valid(name))
		return -EINVAL;
	if (loader_of_another(type, name))
		return -ENOTUNIQ;
	if (!payload || !l->archive)
		return 0;
	ret = runtime_tar_each(payload, len, entry_seen, &c);
	if (ret)
		return ret == -EFBIG ? ret : -EBADMSG;
	if (runtime_agent_is_loader(type, name) && !c.entry_seen)
		return -ENOENT;
	return 0;
}

int runtime_agent_path(__u32 type, const char *name, char *buf, size_t cap)
{
	const struct runtime_lang *l = lang_of(type);
	const char *stamp;
	int w;

	if (!l)
		return -EINVAL;
	stamp = l->archive ? "/" RUNTIME_TREE_STAMP : "";
	if (!lang_has_loader(l))
		w = strsprintf(buf, cap, "%s/%s%s", l->dir, name, l->ext);
	else if (runtime_agent_is_loader(type, name))
		w = strsprintf(buf, cap, "%s/%s%s", l->dir, l->loader, stamp);
	else
		w = strsprintf(buf, cap, "%s/" PATCHES_DIR "/%s%s%s", l->dir,
			       name, l->ext, stamp);
	return w < 0 ? -ENAMETOOLONG : 0;
}

#ifndef CONFIG_STOCK_KERNEL
static int dir_labeled(const char *path)
{
	char inside[PATH_MAX];

	if (strsprintf(inside, sizeof(inside), "%s/.", path) < 0)
		return -ENAMETOOLONG;
	return seal_parent_labeled(inside) ? 0 : -EPERM;
}
#else
static int dir_labeled(const char *path)
{
	return 0;
}
#endif

/*
 * The label is what the seal protects: an unlabelled directory here is
 * one root made, whose files root could swap. Ours is the euid's, root's
 * on a target.
 */
static int sealed_dir_check(const char *path)
{
	struct stat st;

	if (lstat(path, &st))
		return -errno;
	if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
	    (st.st_mode & 0022))
		return -EPERM;
	return dir_labeled(path);
}

/*
 * The directory path made 0755 and labelled, or checked when it is there;
 * made tells which.
 */
static int sealed_dir_made(const char *path, bool *made)
{
	int ret;

	*made = false;
	if (mkdir(path, 0755)) {
		if (errno != EEXIST)
			return -errno;
		return sealed_dir_check(path);
	}
	ret = chmod(path, 0755) ? -errno : seal_label(path);
	if (ret) {
		rmdir(path);
		return ret;
	}
	*made = true;
	return 0;
}

static int sealed_dir(const char *path)
{
	bool made;

	return sealed_dir_made(path, &made);
}

/*
 * SELinux gives what is made in /run a type a confined service, such as
 * php-fpm in httpd_t, reads no file of. Every domain may read a lib_t
 * file and map it executable, as PHP maps an extension, a container's
 * too, and what is made below a directory takes the directory's type. A
 * label that fails leaves the files to the unconfined, and nothing else.
 */
static void shared_dir_selinux(const char *path)
{
	int ret = selinux_set_type(path, AGENT_SELINUX_TYPE);

	if (ret)
		pr_warn("%s could not be given the SELinux type %s: %s; confined services will not read it",
			path, AGENT_SELINUX_TYPE, strerror(-ret));
}

/* path as sealed_dir() makes it; only one made here is typed. */
static int shared_dir(const char *path)
{
	bool made;
	int ret;

	ret = sealed_dir_made(path, &made);
	if (!ret && made)
		shared_dir_selinux(path);
	return ret;
}

static int runtime_dir(void)
{
	return shared_dir(RUNTIME_AGENT_DIR);
}

#ifdef CONFIG_STOCK_KERNEL
static bool dir_empty(const char *path)
{
	struct dirent *e;
	bool empty = true;
	DIR *d;

	d = opendir(path);
	if (!d)
		return false;
	while (empty && (e = readdir(d)))
		empty = !strcmp(e->d_name, ".") || !strcmp(e->d_name, "..");
	closedir(d);
	return empty;
}

/*
 * A PHP extension is a shared object its runtime maps executable, which
 * a /run mounted noexec, as Ubuntu mounts it, refuses: the directory,
 * while it is empty, gets a tmpfs of its own that allows it, nosuid and
 * nodev still. A mount that fails leaves the PHP runtime patches unable
 * to load, and nothing else.
 */
static void runtime_dir_exec(void)
{
	struct statvfs sv;

	if (statvfs(RUNTIME_AGENT_DIR, &sv) || !(sv.f_flag & ST_NOEXEC) ||
	    !dir_empty(RUNTIME_AGENT_DIR))
		return;
	if (mount("shirudo-runtime", RUNTIME_AGENT_DIR, "tmpfs",
		  MS_NOSUID | MS_NODEV, "mode=0755")) {
		pr_warn("init: %s is on a noexec mount and a tmpfs could not be mounted there: %s; PHP extensions will not load from it",
			RUNTIME_AGENT_DIR, strerror(errno));
		return;
	}
	shared_dir_selinux(RUNTIME_AGENT_DIR);
}
#else
static void runtime_dir_exec(void)
{
}
#endif

int runtime_agent_dir_prepare(void)
{
	int ret = shared_dir(JAVA_DIR);

	if (!ret)
		ret = runtime_dir();
	if (!ret)
		runtime_dir_exec();
	return ret;
}

/* The directory sub of l's, or l's own for NULL, into buf. */
static int lang_path(const struct runtime_lang *l, const char *sub, char *buf,
		     size_t cap)
{
	if (strsprintf(buf, cap, "%s%s%s", l->dir, sub ? "/" : "",
		       sub ? sub : "") < 0)
		return -ENAMETOOLONG;
	return 0;
}

/* The same, made as sealed_dir() makes it. */
static int lang_subdir(const struct runtime_lang *l, const char *sub,
		       char *buf, size_t cap)
{
	int ret;

	ret = lang_path(l, sub, buf, cap);
	if (ret)
		return ret;
	if (l->type == UPATCH_TYPE_JAVA)
		return shared_dir(JAVA_DIR);
	ret = runtime_dir();
	if (!ret)
		ret = sealed_dir(l->dir);
	if (!ret && sub)
		ret = sealed_dir(buf);
	return ret;
}

/* Whether the file at path holds the len bytes at want. 1, 0 or -errno. */
static int file_holds(const char *path, const void *want, size_t len)
{
	size_t have_len = 0;
	__u8 *have;
	int fd, ret;

	fd = seal_open_read(path);
	if (fd == -ENOENT)
		return 0;
	if (fd < 0)
		return fd;
	ret = read_fd(fd, path, UPATCH_FILE_MAX, &have, &have_len);
	close(fd);
	if (ret)
		return ret;
	ret = have_len == len && !memcmp(have, want, len);
	xfree(have, have_len + 1);
	return ret;
}

/* path written sealed with the len bytes at data unless it holds them. */
static int file_put(const char *path, const void *data, size_t len)
{
	int ret = file_holds(path, data, len);

	if (ret)
		return min(ret, 0);
	return seal_write_file_mode(path, data, len, 0644);
}

/* Whether the installed file of name is the len bytes at data. */
static int installed_as(const struct runtime_lang *l, const char *name,
			const void *data, size_t len)
{
	char path[PATH_MAX];
	int ret;

	ret = runtime_agent_path(l->type, name, path, sizeof(path));
	return ret ? ret : file_holds(path, data, len);
}

/*
 * The tar an archive loader taken out is the tree of: the file its
 * runtime is pointed at, a no-op, and the directories above it. Into
 * buf, of PLACEHOLDER_TAR_MAX bytes; its length, or -E2BIG.
 */
static int placeholder_tar(const struct runtime_lang *l, __u8 *buf)
{
	size_t data = runtime_tar_padded(l->placeholder_len), off = 0;
	char dir[RUNTIME_TAR_PATH_MAX + 1];
	const char *slash;

	memset(buf, 0, PLACEHOLDER_TAR_MAX);
	for (slash = strchr(l->entry, '/'); slash;
	     slash = strchr(slash + 1, '/')) {
		if (PLACEHOLDER_TAR_MAX - off < RUNTIME_TAR_BLOCK ||
		    strsprintf(dir, sizeof(dir), "%.*s",
			       (int)(slash - l->entry), l->entry) < 0)
			return -E2BIG;
		runtime_tar_header(buf + off, dir, true, 0);
		off += RUNTIME_TAR_BLOCK;
	}
	if (PLACEHOLDER_TAR_MAX - off <
	    RUNTIME_TAR_BLOCK + data + RUNTIME_TAR_END)
		return -E2BIG;
	runtime_tar_header(buf + off, l->entry, false, l->placeholder_len);
	off += RUNTIME_TAR_BLOCK;
	memcpy(buf + off, l->placeholder, l->placeholder_len);
	return (int)(off + data + RUNTIME_TAR_END);
}

/* The no-op the file of name becomes, of a type that is not an archive. */
static const void *retired_file(const struct runtime_lang *l,
				const char *name, size_t *len)
{
	if (l->loader_placeholder && runtime_agent_is_loader(l->type, name)) {
		*len = strlen(l->loader_placeholder);
		return l->loader_placeholder;
	}
	*len = l->placeholder_len;
	return l->placeholder;
}

/*
 * Whether what is installed under name is what runtime_agent_retire()
 * leaves there. A retired patch of an archive type leaves nothing. 1, 0
 * or -errno.
 */
static int installed_retired(const struct runtime_lang *l, const char *name)
{
	__u8 tar[PLACEHOLDER_TAR_MAX];
	const void *file;
	size_t file_len;
	int len;

	if (!l->archive) {
		file = retired_file(l, name, &file_len);
		return installed_as(l, name, file, file_len);
	}
	if (!runtime_agent_is_loader(l->type, name))
		return 0;
	len = placeholder_tar(l, tar);
	return len < 0 ? len : installed_as(l, name, tar, (size_t)len);
}

/*
 * The directory the tree of name is an entry of, open, and the entry in
 * *entry: with make, made as lang_subdir() makes it; without, -ENOENT
 * where it is not there.
 */
static int tree_parent(const struct runtime_lang *l, const char *name,
		       bool make, const char **entry)
{
	bool loader = runtime_agent_is_loader(l->type, name);
	const char *sub = loader ? NULL : PATCHES_DIR;
	char path[PATH_MAX];
	int fd, ret;

	if (make)
		ret = lang_subdir(l, sub, path, sizeof(path));
	else
		ret = lang_path(l, sub, path, sizeof(path));
	if (ret)
		return ret;
	fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	*entry = loader ? l->loader : name;
	return fd;
}

static int install_archive(const struct runtime_lang *l, const char *name,
			   const void *tar, size_t len)
{
	const char *entry;
	int parent, ret;

	parent = tree_parent(l, name, true, &entry);
	if (parent < 0)
		return parent;
	ret = runtime_tree_install(parent, entry, tar, len);
	close(parent);
	return ret;
}

int runtime_agent_install(__u32 type, const char *name, const void *payload,
			  size_t len)
{
	const struct runtime_lang *l = lang_of(type);
	char path[PATH_MAX], dir[PATH_MAX];
	bool patch;
	int ret;

	ret = runtime_agent_check(type, name, payload, len);
	if (ret)
		return ret;
	if (l->archive)
		return install_archive(l, name, payload, len);
	patch = lang_has_loader(l) && !runtime_agent_is_loader(type, name);
	ret = runtime_agent_path(type, name, path, sizeof(path));
	if (!ret)
		ret = lang_subdir(l, patch ? PATCHES_DIR : NULL, dir,
				  sizeof(dir));
	if (!ret)
		ret = seal_write_file_mode(path, payload, len, 0644);
	return ret;
}

/*
 * In one rename the tree of a loader becomes that of its entry alone, a
 * no-op: a runtime started before still names the entry.
 */
static int retire_loader_tree(const struct runtime_lang *l, const char *name,
			      int parent, const char *entry)
{
	__u8 tar[PLACEHOLDER_TAR_MAX];
	int ret, len;

	ret = installed_retired(l, name);
	if (ret)
		return min(ret, 0);
	len = placeholder_tar(l, tar);
	if (len < 0)
		return len;
	return runtime_tree_install(parent, entry, tar, (size_t)len);
}

/* A patch's tree goes whole: its loader reads what is there. */
static int retire_archive(const struct runtime_lang *l, const char *name)
{
	const char *entry;
	int parent, ret;

	parent = tree_parent(l, name, false, &entry);
	if (parent == -ENOENT)
		return 0;
	if (parent < 0)
		return parent;
	if (faccessat(parent, entry, F_OK, AT_SYMLINK_NOFOLLOW))
		ret = errno == ENOENT ? 0 : -errno;
	else if (runtime_agent_is_loader(l->type, name))
		ret = retire_loader_tree(l, name, parent, entry);
	else
		ret = runtime_tree_remove(parent, entry);
	close(parent);
	return ret;
}

int runtime_agent_retire(__u32 type, const char *name)
{
	const struct runtime_lang *l = lang_of(type);
	char path[PATH_MAX];
	const void *file;
	size_t len;
	int ret;

	if (!l)
		return -EINVAL;
	if (l->archive)
		return retire_archive(l, name);
	ret = runtime_agent_path(type, name, path, sizeof(path));
	if (ret)
		return ret;
	if (access(path, F_OK))
		return errno == ENOENT ? 0 : -errno;
	file = retired_file(l, name, &len);
	return file_put(path, file, len);
}

/* The sealed archive of name, opened: 0, or -ENOENT for none. */
static int archive_open(const char *name, struct upatch *u)
{
	char path[PATH_MAX];
	int fd, ret;

	if (strsprintf(path, sizeof(path), "%s/%s.upatch", UPATCHES_DIR,
		       name) < 0)
		return -ENAMETOOLONG;
	fd = seal_open_read(path);
	if (fd < 0)
		return fd;
	ret = upatch_open_fd(fd, u);
	close(fd);
	return ret;
}

/*
 * 1 with *u open when the archive of name is a runtime load, of type
 * unless that is 0; 0 when there is none, or one that is foreign,
 * malformed or of another kind, which boot restore ignores too; -errno
 * when that cannot be told.
 */
static int archived_runtime(const char *name, __u32 type, struct upatch *u)
{
	int ret = archive_open(name, u);

	if (ret == -ENOENT || ret == -EPERM || ret == -EINVAL ||
	    ret == -EFBIG)
		return 0;
	if (ret)
		return ret;
	if (upatch_type_runtime(u->hdr.type) && !upatch_is_unload(u) &&
	    (!type || u->hdr.type == type))
		return 1;
	upatch_close(u);
	return 0;
}

int runtime_agent_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN])
{
	const struct runtime_lang *l;
	const void *data;
	struct upatch u;
	__u32 len;
	int ret;

	ret = archived_runtime(name, 0, &u);
	if (ret <= 0)
		return ret ? ret : -ENOENT;
	l = lang_of(u.hdr.type);
	data = upatch_signed_jar(&u, &len);
	if (!data || !l) {
		upatch_close(&u);
		return -ENOENT;
	}
	ret = installed_as(l, name, data, len);
	if (ret == 1) {
		memcpy(payload, u.hdr.payload_sha256, UPATCH_PAYLOAD_HASH_LEN);
		ret = 0;
	} else if (!ret) {
		ret = -ESTALE;
	}
	upatch_close(&u);
	return ret;
}

int java_tool_options(const char *const *names, size_t n, char *out,
		      size_t cap)
{
	size_t off = 0, i;
	int w;

	/* Appended, so that another environment.d file's options stay. */
	w = strsprintf(out, cap,
		       "JAVA_TOOL_OPTIONS=\"${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }");
	if (w < 0)
		return w;
	off = (size_t)w;
	for (i = 0; i < n; i++) {
		w = strsprintf(out + off, cap - off, "%s-javaagent:%s/%s.jar",
			       i ? " " : "", JAVA_DIR, names[i]);
		if (w < 0)
			return w;
		off += (size_t)w;
	}
	w = strsprintf(out + off, cap - off, "\"\n");
	if (w < 0)
		return w;
	return (int)(off + (size_t)w);
}

int runtime_env_line(__u32 type, bool expand, char *out, size_t cap)
{
	const struct runtime_lang *l = lang_of(type);
	const char *line;

	if (!l || !lang_has_loader(l))
		return -EINVAL;
	line = expand ? l->env_expand : l->env_plain;
	return strsprintf(out, cap, "%s", line);
}

bool runtime_agent_loaded(const char *name)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];

	return !runtime_agent_payload(name, payload);
}

/*
 * cb for each entry of dir that ends in ext and whose stem is a
 * upatch's, in name order. 0 when dir is not there.
 */
static int files_each(const char *dir, const char *ext,
		      int (*cb)(const char *name, void *ctx), void *ctx)
{
	struct dirent **ents = NULL;
	int n, i, ret = 0;

	n = scandir(dir, &ents, NULL, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	for (i = 0; i < n; i++) {
		size_t len = strlen(ents[i]->d_name);
		char name[UPATCH_NAME_MAX + 1];
		bool match = name_has_suffix(ents[i]->d_name, len, ext);

		if (match)
			len -= strlen(ext);
		if (!ret && match && len < sizeof(name)) {
			memcpy(name, ents[i]->d_name, len);
			name[len] = '\0';
			if (upatch_name_valid(name))
				ret = cb(name, ctx);
		}
		libc_free(ents[i]);
	}
	libc_free(ents);
	return ret;
}

struct lang_walk {
	const struct runtime_lang	*lang;
	int				(*cb)(const struct runtime_lang *l,
					      const char *name, void *ctx);
	void				*ctx;
};

static int lang_walk_any(const char *name, void *ctx)
{
	struct lang_walk *w = ctx;

	return w->cb(w->lang, name, w->ctx);
}

/* The loader's name is its own file or tree, never one under patches/. */
static int lang_walk_patch(const char *name, void *ctx)
{
	struct lang_walk *w = ctx;

	if (runtime_agent_is_loader(w->lang->type, name))
		return 0;
	return w->cb(w->lang, name, w->ctx);
}

/*
 * cb for each upatch installed as l: its loader when that is there, then
 * each patch or agent in name order.
 */
static int lang_each(const struct runtime_lang *l,
		     int (*cb)(const struct runtime_lang *l, const char *name,
			       void *ctx),
		     void *ctx)
{
	struct lang_walk w = { .lang = l, .cb = cb, .ctx = ctx };
	char path[PATH_MAX], name[UPATCH_NAME_MAX + 1];
	struct stat st;
	int ret;

	if (!lang_has_loader(l))
		return files_each(l->dir, l->ext, lang_walk_any, &w);
	if (strsprintf(name, sizeof(name), "%s" LOADER_SUFFIX,
		       upatch_type_name(l->type)) < 0 ||
	    strsprintf(path, sizeof(path), "%s/%s", l->dir, l->loader) < 0)
		return -ENAMETOOLONG;
	if (!lstat(path, &st)) {
		ret = cb(l, name, ctx);
		if (ret)
			return ret;
	} else if (errno != ENOENT) {
		return -errno;
	}
	ret = lang_path(l, PATCHES_DIR, path, sizeof(path));
	if (ret)
		return ret;
	return files_each(path, l->ext, lang_walk_patch, &w);
}

/* cb for each upatch installed as any runtime type, type by type. */
static int langs_each(int (*cb)(const struct runtime_lang *l,
				const char *name, void *ctx),
		      void *ctx)
{
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		ret = lang_each(&langs[i], cb, ctx);
		if (ret)
			return ret;
	}
	return 0;
}

struct loaded_walk {
	int	(*cb)(const char *name, __u32 type,
		      const __u8 payload[UPATCH_PAYLOAD_HASH_LEN], void *ctx);
	void	*ctx;
};

static int loaded_one(const struct runtime_lang *l, const char *name,
		      void *ctx)
{
	__u8 payload[UPATCH_PAYLOAD_HASH_LEN];
	struct loaded_walk *w = ctx;
	struct upatch u;

	if (runtime_agent_payload(name, payload))
		return 0;
	/* The file of one type under the name another type's archive holds. */
	if (archived_runtime(name, l->type, &u) != 1)
		return 0;
	upatch_close(&u);
	return w->cb(name, l->type, payload, w->ctx);
}

int runtime_agents_each_loaded(int (*cb)(const char *name, __u32 type,
					 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
					 void *ctx),
			       void *ctx)
{
	struct loaded_walk w = { .cb = cb, .ctx = ctx };

	return langs_each(loaded_one, &w);
}

/*
 * fn for each directory of l that holds trees, open: l's own, with the
 * loader's, then patches/. A directory that is not there holds none.
 */
static int tree_dirs_each(const struct runtime_lang *l,
			  int (*fn)(const struct runtime_lang *l, int dir,
				    bool patches, void *ctx),
			  void *ctx)
{
	static const char *const subs[] = { NULL, PATCHES_DIR };
	char path[PATH_MAX];
	int fd, ret;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(subs); i++) {
		ret = lang_path(l, subs[i], path, sizeof(path));
		if (ret)
			return ret;
		fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
			  O_CLOEXEC);
		if (fd < 0 && errno == ENOENT)
			continue;
		if (fd < 0)
			return -errno;
		ret = fn(l, fd, subs[i], ctx);
		close(fd);
		if (ret)
			return ret;
	}
	return 0;
}

struct unbacked_walk {
	int	(*cb)(const char *name, void *ctx);
	void	*ctx;
	int	n;
};

static int unbacked_note(struct unbacked_walk *w, const char *name)
{
	w->n++;
	return w->cb ? w->cb(name, w->ctx) : 0;
}

struct staged_walk {
	const struct runtime_lang	*lang;
	bool				patches;
	struct unbacked_walk		*unbacked;
};

/* A tree staged beside the loader's is the loader's, whatever its entry. */
static int staged_one(const char *entry, void *ctx)
{
	char loader[UPATCH_NAME_MAX + 1];
	struct staged_walk *s = ctx;

	if (s->patches)
		return upatch_name_valid(entry) ?
		       unbacked_note(s->unbacked, entry) : 0;
	if (strsprintf(loader, sizeof(loader), "%s" LOADER_SUFFIX,
		       upatch_type_name(s->lang->type)) < 0)
		return -ENAMETOOLONG;
	return unbacked_note(s->unbacked, loader);
}

static int staged_in(const struct runtime_lang *l, int dir, bool patches,
		     void *ctx)
{
	struct staged_walk s = {
		.lang = l, .patches = patches, .unbacked = ctx,
	};

	return runtime_tree_leftovers(dir, staged_one, &s);
}

/*
 * A tree an install or a retire that was stopped left staged is no
 * archive's either: no runtime reads it, and nothing measured it.
 */
static int unbacked_staged(struct unbacked_walk *w)
{
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		if (!langs[i].archive)
			continue;
		ret = tree_dirs_each(&langs[i], staged_in, w);
		if (ret)
			return ret;
	}
	return 0;
}

static int unbacked_one(const struct runtime_lang *l, const char *name,
			void *ctx)
{
	struct unbacked_walk *w = ctx;
	struct upatch u;
	int ret;

	ret = installed_retired(l, name);
	if (ret)
		return min(ret, 0);
	if (archived_runtime(name, l->type, &u) == 1) {
		upatch_close(&u);
		if (runtime_agent_loaded(name))
			return 0;
	}
	return unbacked_note(w, name);
}

int runtime_agents_unbacked(int (*cb)(const char *name, void *ctx),
			    void *ctx)
{
	struct unbacked_walk w = { .cb = cb, .ctx = ctx };
	int ret = langs_each(unbacked_one, &w);

	if (!ret)
		ret = unbacked_staged(&w);
	return ret ? ret : w.n;
}

int runtime_agent_present(const char *name)
{
	char path[PATH_MAX];
	struct stat st;
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		ret = runtime_agent_path(langs[i].type, name, path,
					 sizeof(path));
		if (ret)
			return ret;
		if (!lstat(path, &st))
			return 1;
		if (errno != ENOENT)
			return -errno;
	}
	return 0;
}

/* What the environment names: the jars kept and the loaders kept. */
struct runtime_agents {
	char	**jars;
	size_t	n_jars;
	size_t	cap_jars;
	bool	loader[ARRAY_SIZE(langs)];
	int	file_err;
};

static void agents_free(struct runtime_agents *a)
{
	size_t i;

	for (i = 0; i < a->n_jars; i++)
		xstrfree(a->jars[i]);
	xfree(a->jars, a->cap_jars * sizeof(*a->jars));
	a->jars = NULL;
	a->n_jars = 0;
	a->cap_jars = 0;
}

static int jar_keep(struct runtime_agents *a, const char *name)
{
	char **grown;
	char *copy;

	if (a->n_jars == a->cap_jars) {
		grown = xreallocarray(a->jars, a->cap_jars,
				      a->cap_jars * 2 + 8, sizeof(*grown));
		if (!grown)
			return -ENOMEM;
		a->jars = grown;
		a->cap_jars = a->cap_jars * 2 + 8;
	}
	copy = xstrdup(name);
	if (!copy)
		return -ENOMEM;
	a->jars[a->n_jars++] = copy;
	return 0;
}

static int agent_keep(struct runtime_agents *a, const struct runtime_lang *l,
		      const char *name)
{
	if (l->type == UPATCH_TYPE_JAVA)
		return jar_keep(a, name);
	if (runtime_agent_is_loader(l->type, name))
		a->loader[l - langs] = true;
	return 0;
}

/*
 * The file kept and named while its archive is a load of its type, or
 * while that cannot be told: a file retired on a passing error would
 * leave a measured agent missing with nothing measuring its removal.
 */
static int agent_sync_one(const struct runtime_lang *l, const char *name,
			  void *ctx)
{
	struct runtime_agents *a = ctx;
	struct upatch u;
	int ret, err;

	ret = archived_runtime(name, l->type, &u);
	if (ret == 1)
		upatch_close(&u);
	if (ret) {
		err = agent_keep(a, l, name);
		ret = err ? err : min(ret, 0);
	} else {
		ret = runtime_agent_retire(l->type, name);
	}
	if (ret && !a->file_err)
		a->file_err = ret;
	return ret == -ENOMEM ? ret : 0;
}

static bool file_current(const char *path, const char *want, size_t len)
{
	size_t have_len = 0;
	char *have;
	bool same;

	if (read_file(path, JAVA_OPTIONS_MAX, &have, &have_len))
		return false;
	same = have_len == len && !memcmp(have, want, len);
	xfree(have, have_len + 1);
	return same;
}

/* User managers read the directory as their user, whoever made it. */
static int env_dir_prepare(void)
{
	if (mkdir(JAVA_ENV_DIR, 0755) && errno != EEXIST)
		return -errno;
	return chmod(JAVA_ENV_DIR, 0755) ? -errno : 0;
}

/* The loader lines of a, each as runtime_env_line() gives it, from off. */
static int loader_lines(const struct runtime_agents *a, bool expand,
			char *buf, size_t cap, size_t off)
{
	size_t i;
	int w;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		if (!a->loader[i])
			continue;
		w = runtime_env_line(langs[i].type, expand, buf + off,
				     cap - off);
		if (w < 0)
			return w;
		off += (size_t)w;
	}
	return (int)off;
}

/* path holding the len bytes at buf, or removed for none. */
static int env_file_write(const char *path, const char *buf, size_t len,
			  int (*dir_prepare)(void))
{
	int ret;

	if (!len) {
		if (unlink(path) && errno != ENOENT)
			return -errno;
		return 0;
	}
	if (file_current(path, buf, len))
		return 0;
	ret = dir_prepare();
	return ret ? ret : seal_write_file_mode(path, buf, len, 0644);
}

static int write_environment(const struct runtime_agents *a)
{
	int len = 0, ret;
	char *buf;

	buf = xmalloc(JAVA_OPTIONS_MAX);
	if (!buf)
		return -ENOMEM;
	if (a->n_jars)
		len = java_tool_options((const char *const *)a->jars,
					a->n_jars, buf, JAVA_OPTIONS_MAX);
	if (len >= 0)
		len = loader_lines(a, true, buf, JAVA_OPTIONS_MAX, (size_t)len);
	ret = min(len, 0);
	if (!ret)
		ret = env_file_write(JAVA_ENV_PATH, buf, (size_t)len,
				     env_dir_prepare);
	if (!ret) {
		len = loader_lines(a, false, buf, RUNTIME_ENV_MAX, 0);
		ret = min(len, 0);
	}
	if (!ret)
		ret = env_file_write(RUNTIME_ENV_PATH, buf, (size_t)len,
				     runtime_dir);
	xfree(buf, JAVA_OPTIONS_MAX);
	return ret;
}

static int staged_clean(const struct runtime_lang *l, int dir, bool patches,
			void *ctx)
{
	struct runtime_agents *a = ctx;
	int ret = runtime_tree_clean(dir);

	if (ret && !a->file_err)
		a->file_err = ret;
	return 0;
}

int runtime_agents_sync(void)
{
	struct runtime_agents a = {};
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(langs); i++) {
		if (!langs[i].archive)
			continue;
		ret = tree_dirs_each(&langs[i], staged_clean, &a);
		if (ret && !a.file_err)
			a.file_err = ret;
	}
	ret = langs_each(agent_sync_one, &a);
	if (!ret)
		ret = write_environment(&a);
	agents_free(&a);
	return a.file_err ? a.file_err : ret;
}
