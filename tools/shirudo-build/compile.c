// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Operator-side execv of clang -target bpf for .bpf.c -> .bpf.o.
 * The clang path is hardcoded at build time unless $CLANG names another
 * by its absolute path; PATH is never consulted.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libgen.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "compile.h"
#include "package.h"
#include "log.h"
#include "malloc.h"

#ifndef CLANG_PATH
#define CLANG_PATH	"/usr/bin/clang"
#endif

#ifndef BPF_INCDIR
#define BPF_INCDIR	"/usr/share/shirudo/bpf/include"
#endif

#define BUILD_MAX_ARGS	64

/* -mcpu=v4 came with LLVM 18. */
#define CLANG_MIN_MAJOR		18
#define CLANG_MAJOR_MAX		1000
#define CLANG_VERSION_MAX	64

/*
 * bpf_tracing.h reads struct pt_regs, and the system call numbers a
 * source picks, by the architecture this macro names. The helper builds
 * for the architecture it runs on.
 */
#define TARGET_ARCH_PREFIX	"-D__TARGET_ARCH_"
#if defined(__x86_64__)
#define TARGET_ARCH_DEFINE	TARGET_ARCH_PREFIX "x86"
#elif defined(__aarch64__)
#define TARGET_ARCH_DEFINE	TARGET_ARCH_PREFIX "arm64"
#elif defined(__riscv) && __riscv_xlen == 64
#define TARGET_ARCH_DEFINE	TARGET_ARCH_PREFIX "riscv"
#else
#error "no __TARGET_ARCH_ macro known for this architecture"
#endif

static int push(const char **argv, int *n, const char *arg)
{
	if (*n >= BUILD_MAX_ARGS - 1)
		return -E2BIG;
	argv[(*n)++] = arg;
	return 0;
}

/* Read what clang -dumpversion prints into out, terminated. */
static int clang_dumpversion(const char *clang, char *out, size_t size)
{
	const char *const argv[] = { clang, "-dumpversion", NULL };
	posix_spawn_file_actions_t actions;
	size_t len = 0;
	int fds[2], status, ret;
	ssize_t n;
	pid_t pid;

	if (pipe2(fds, O_CLOEXEC))
		return -errno;
	ret = -posix_spawn_file_actions_init(&actions);
	if (!ret) {
		ret = -posix_spawn_file_actions_adddup2(&actions, fds[1],
							STDOUT_FILENO);
		if (!ret)
			ret = -posix_spawn_file_actions_addopen(&actions,
				STDERR_FILENO, "/dev/null", O_WRONLY, 0);
		if (!ret)
			ret = -posix_spawn(&pid, clang, &actions, NULL,
					   (char *const *)argv, environ);
		posix_spawn_file_actions_destroy(&actions);
	}
	if (ret) {
		close(fds[0]);
		close(fds[1]);
		return ret;
	}
	close(fds[1]);
	while (len < size - 1) {
		n = read(fds[0], out + len, size - 1 - len);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		len += (size_t)n;
	}
	close(fds[0]);
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -errno;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		return -ENOENT;
	return span_to_str(out, size, out, len);
}

/*
 * The major version of the clang at an absolute path, from
 * clang -dumpversion: -ENOENT when it does not run, -EINVAL when it
 * prints no version.
 */
static int clang_major(const char *clang, __u64 *major)
{
	char version[CLANG_VERSION_MAX];
	int ret;

	ret = clang_dumpversion(clang, version, sizeof(version));
	if (ret)
		return ret;
	return parse_u64(version, span_until(version, strlen(version), ".\n"),
			 CLANG_MAJOR_MAX, major);
}

static int clang_refuse(void)
{
	pr_err("%s: install clang %d or later, such as clang-19 on Debian 12 (apt install clang-19), and name it with CLANG=<absolute path>",
	       build_cmd, CLANG_MIN_MAJOR);
	return -ENOENT;
}

/*
 * $CLANG when set, which must be an absolute path, else the path fixed
 * at build time; either must be release 18 or later.
 */
static int clang_choose(const char **clang)
{
	const char *named = getenv("CLANG");
	const char *by = "";
	__u64 major;

	*clang = CLANG_PATH;
	if (named && named[0]) {
		if (named[0] != '/') {
			pr_err("%s: CLANG=%s is not an absolute path; PATH is not searched",
			       build_cmd, named);
			return -EINVAL;
		}
		*clang = named;
		by = "CLANG=";
	}
	if (clang_major(*clang, &major)) {
		pr_err("%s: %s%s does not run as clang", build_cmd, by, *clang);
		return clang_refuse();
	}
	if (major < CLANG_MIN_MAJOR) {
		pr_err("%s: %s%s is clang %llu; -mcpu=v4 needs clang %d or later",
		       build_cmd, by, *clang, major, CLANG_MIN_MAJOR);
		return clang_refuse();
	}
	return 0;
}

static bool readable_under(const char *dir, const char *name)
{
	char path[PATH_MAX];

	return strsprintf(path, sizeof(path), "%s/%s", dir, name) >= 0 &&
	       !access(path, R_OK);
}

/*
 * The nearest directory up from start that holds a shirudo checkout's
 * BPF headers, the vendored libbpf ones and bpf/lib, into root.
 */
static bool checkout_root(const char *start, char root[PATH_MAX])
{
	char *slash;

	if (!realpath(start, root))
		return false;
	for (;;) {
		if (readable_under(root, "bpf/lib/serializer.h") &&
		    readable_under(root, "vendor/libbpf/bpf/bpf_helpers.h"))
			return true;
		slash = strrchr(root, '/');
		if (!slash || slash == root)
			return false;
		*slash = '\0';
	}
}

/*
 * The -I options for libbpf's headers and shirudo's: those of the
 * checkout the source lies in or the current directory lies in, else the
 * installed ones. Never none, which would leave clang to find another
 * libbpf in the host's /usr/include.
 */
static int bpf_includes(const char *source, char *libbpf, char *own,
			size_t cap)
{
	char start[PATH_MAX], root[PATH_MAX], *slash;
	bool found = false;

	if (strscpy(start, source, sizeof(start)) >= 0) {
		slash = strrchr(start, '/');
		if (slash)
			*slash = '\0';
		found = checkout_root(slash ? start : ".", root);
	}
	if (found || checkout_root(".", root)) {
		if (strsprintf(libbpf, cap, "-I%s/vendor/libbpf", root) < 0 ||
		    strsprintf(own, cap, "-I%s/bpf/lib", root) < 0)
			return -ENAMETOOLONG;
		return 0;
	}
	if (readable_under(BPF_INCDIR, "bpf/bpf_helpers.h") &&
	    readable_under(BPF_INCDIR, "serializer.h")) {
		own[0] = '\0';
		return strscpy(libbpf, "-I" BPF_INCDIR, cap) < 0 ?
		       -ENAMETOOLONG : 0;
	}
	pr_err("%s: no BPF headers for %s: no shirudo checkout holds it or the current directory, and %s has none",
	       build_cmd, source, BPF_INCDIR);
	return -ENOENT;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags)
{
	const char *argv[BUILD_MAX_ARGS] = {};
	char inc_libbpf[PATH_MAX + 8], inc_own[PATH_MAX + 8];
	char inc_vmlinux[1024 + 8];
	char vmlinux_dir[1024];
	char *cf_copy = NULL;
	const char *clang;
	int ret = 0;
	int status;
	int n = 0;
	pid_t pid;

	ret = clang_choose(&clang);
	if (ret)
		return ret;

	if (strscpy(vmlinux_dir, vmlinux_h, sizeof(vmlinux_dir)) < 0) {
		pr_err("%s: vmlinux.h path too long: %s", build_cmd, vmlinux_h);
		return -ENAMETOOLONG;
	}
	{
		char *slash = strrchr(vmlinux_dir, '/');

		if (slash)
			*slash = '\0';
		else
			strscpy_literal(vmlinux_dir, ".");
	}
	if (strsprintf(inc_vmlinux, sizeof(inc_vmlinux), "-I%s",
		       vmlinux_dir) < 0)
		return -ENAMETOOLONG;
	ret = bpf_includes(source, inc_libbpf, inc_own, sizeof(inc_libbpf));
	if (ret)
		return ret;

	push(argv, &n, clang);
	push(argv, &n, "-target");
	push(argv, &n, "bpf");
	/*
	 * The newest instruction set, which every kernel with signed BPF
	 * loaders runs, and not -mcpu=probe: the operator builds for its
	 * targets, not for the kernel it runs on.
	 */
	push(argv, &n, "-mcpu=v4");
	/*
	 * A switch stays in branches: clang 23 otherwise reads its results
	 * from a table in .rodata at an offset the verifier cannot bound.
	 */
	push(argv, &n, "-fno-jump-tables");
	push(argv, &n, "-O2");
	push(argv, &n, "-g");
	push(argv, &n, "-Wall");
	push(argv, &n, "-Wextra");
	push(argv, &n, "-Wshadow");
	push(argv, &n, "-Wtype-limits");
	/*
	 * vmlinux.h dumps anonymous struct forward declarations that
	 * trip -Wmissing-declarations -- unfixable upstream of us;
	 * BPF_PROG() macro expansion produces named-but-unused params
	 * that trip -Wunused-parameter. Both are pure noise; operators
	 * can re-enable via --extra-cflags if they want.
	 */
	push(argv, &n, "-Wno-missing-declarations");
	push(argv, &n, "-Wno-unused-parameter");
	/* Two macros would leave bpf_tracing.h to pick one in silence. */
	if (!extra_cflags || !str_contains(extra_cflags, TARGET_ARCH_PREFIX))
		push(argv, &n, TARGET_ARCH_DEFINE);
	push(argv, &n, inc_vmlinux);
	push(argv, &n, inc_libbpf);
	if (inc_own[0])
		push(argv, &n, inc_own);
#ifdef BPF_SYS_INCDIR
	/*
	 * Last, so that no header of the build host's architecture shadows
	 * one above: libbpf's usdt.bpf.h includes <linux/errno.h>, whose
	 * <asm/errno.h> a multiarch host keeps here.
	 */
	push(argv, &n, "-idirafter");
	push(argv, &n, BPF_SYS_INCDIR);
#endif
	push(argv, &n, "-c");
	push(argv, &n, source);
	push(argv, &n, "-o");
	push(argv, &n, output);

	if (extra_cflags && extra_cflags[0]) {
		size_t len;
		char *tok;

		cf_copy = xstrdup(extra_cflags);
		if (!cf_copy)
			return -ENOMEM;
		for_each_token(tok, len, cf_copy, strlen(cf_copy), " \t\n") {
			tok[len] = '\0';
			ret = push(argv, &n, tok);
			if (ret) {
				xstrfree(cf_copy);
				return ret;
			}
		}
	}
	argv[n] = NULL;

	pid = fork();
	if (pid < 0) {
		ret = -errno;
		pr_err("%s: fork: %s", build_cmd, strerror(errno));
		goto out;
	}
	if (pid == 0) {
		execv(clang, (char *const *)argv);
		pr_err("%s: run %s: %s", build_cmd, clang, strerror(errno));
		_exit(127);
	}
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			ret = -errno;
			goto out;
		}
	}
	if (WIFEXITED(status)) {
		int es = WEXITSTATUS(status);

		if (es == 0) {
			ret = 0;
		} else {
			pr_err("%s: clang exited with status %d", build_cmd, es);
			ret = -EIO;
		}
	} else if (WIFSIGNALED(status)) {
		pr_err("%s: clang killed by signal %d", build_cmd, WTERMSIG(status));
		ret = -EINTR;
	} else {
		ret = -EIO;
	}
out:
	xstrfree(cf_copy);
	return ret;
}
