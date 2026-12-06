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
	const char *argv[] = { clang, "-dumpversion", NULL };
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
	pr_err("install clang %d or later, such as clang-19 on Debian 12 (apt install clang-19), and name it with CLANG=<absolute path>",
	       CLANG_MIN_MAJOR);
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
			pr_err("CLANG=%s is not an absolute path; PATH is not searched",
			       named);
			return -EINVAL;
		}
		*clang = named;
		by = "CLANG=";
	}
	if (clang_major(*clang, &major)) {
		pr_err("%s%s does not run as clang", by, *clang);
		return clang_refuse();
	}
	if (major < CLANG_MIN_MAJOR) {
		pr_err("%s%s is clang %llu; -mcpu=v4 needs clang %d or later",
		       by, *clang, major, CLANG_MIN_MAJOR);
		return clang_refuse();
	}
	return 0;
}

static const char *locate_bpf_headers(void)
{
	static const char installed[] = "-I" BPF_INCDIR;
	static const char in_tree[] = "-I./vendor/libbpf";
	struct stat st;

	if (stat("./vendor/libbpf/bpf/bpf_helpers.h", &st) == 0)
		return in_tree;
	if (stat(BPF_INCDIR "/bpf/bpf_helpers.h", &st) == 0)
		return installed;
	return NULL;
}

static const char *locate_shirudo_bpf_headers(void)
{
	static const char in_tree[] = "-I./bpf/lib";
	static const char installed[] = "-I" BPF_INCDIR;
	struct stat st;

	if (stat("./bpf/lib/serializer.h", &st) == 0)
		return in_tree;
	if (stat(BPF_INCDIR "/serializer.h", &st) == 0)
		return installed;
	return NULL;
}

int build_compile(const char *source, const char *output,
		  const char *vmlinux_h, const char *extra_cflags,
		  const char *shirudo_bpf_incdir)
{
	const char *argv[BUILD_MAX_ARGS] = {};
	char inc_vmlinux[1024 + 8];
	char inc_shirudo_bpf_buf[PATH_MAX + 8];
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
		pr_err("vmlinux.h path too long: %s", vmlinux_h);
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
	{
		const char *inc_bpf = locate_bpf_headers();

		if (inc_bpf)
			push(argv, &n, inc_bpf);
	}
	{
		const char *inc_shirudo_bpf = locate_shirudo_bpf_headers();

		if (shirudo_bpf_incdir) {
			if (strsprintf(inc_shirudo_bpf_buf,
				       sizeof(inc_shirudo_bpf_buf), "-I%s",
				       shirudo_bpf_incdir) < 0)
				return -ENAMETOOLONG;
			inc_shirudo_bpf = inc_shirudo_bpf_buf;
		}

		if (inc_shirudo_bpf)
			push(argv, &n, inc_shirudo_bpf);
	}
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
		pr_err("fork: %s", strerror(errno));
		goto out;
	}
	if (pid == 0) {
		execv(clang, (char *const *)argv);
		fprintf(stderr, "exec %s: %s\n", clang, strerror(errno));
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
			pr_err("clang exited with status %d", es);
			ret = -EIO;
		}
	} else if (WIFSIGNALED(status)) {
		pr_err("clang killed by signal %d", WTERMSIG(status));
		ret = -EINTR;
	} else {
		ret = -EIO;
	}
out:
	xstrfree(cf_copy);
	return ret;
}
