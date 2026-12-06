/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The runtime agents a target runs: each loaded runtime upatch's file,
 * sealed where its runtime reads it, and the environment that has the
 * runtimes load them. A Java upatch is an agent jar under JAVA_DIR,
 * named in JAVA_TOOL_OPTIONS. A Python, Node.js or PHP one is a
 * runtime patch under RUNTIME_AGENT_DIR/<type>: the upatch named
 * <type>-runtime is the loader the environment names, any other a patch
 * that loader reads from patches/. A Python or Node.js one is a file. A
 * PHP one is a tree, util/runtime_tree.h, the loader's in loader/ and a
 * patch's in patches/<name>/.
 */

#ifndef SHIRUDO_UTIL_RUNTIME_AGENT_H
#define SHIRUDO_UTIL_RUNTIME_AGENT_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct upatch;

/* "Java", "Python", "Node.js" or "PHP"; NULL for another type. */
const char *runtime_type_display(__u32 type);

/*
 * Whether type loads a canonical tar, extracted where the runtime reads
 * it, rather than one file.
 */
bool runtime_type_archive(__u32 type);

/* Whether name is the loader of type, <type>-runtime; never for Java. */
bool runtime_agent_is_loader(__u32 type, const char *name);

/*
 * Whether name may carry a payload of type: 0, -EINVAL for no runtime
 * type or no upatch name, -ENOTUNIQ for the loader name of another type,
 * which a patch could keep that loader from loading under, and for an
 * archive -EBADMSG when it is no canonical tar, -EFBIG when it has more
 * members than one holds, and -ENOENT when it is a loader's and lacks
 * the file its runtime is pointed at. payload may be NULL to check the
 * name alone.
 */
int runtime_agent_check(__u32 type, const char *name, const void *payload,
			size_t len) __must_check;

/*
 * The file that tells whether name is installed as type, into buf, or
 * -ENAMETOOLONG: JAVA_DIR/<name>.jar for Java; for a runtime patch the
 * loader file or patches/<name>.<ext> under its type's directory, and for
 * an archive type the RUNTIME_TREE_STAMP of its tree, loader/ or
 * patches/<name>/ there.
 */
int runtime_agent_path(__u32 type, const char *name, char *buf,
		       size_t cap) __must_check;

/*
 * JAVA_DIR and RUNTIME_AGENT_DIR made 0755 and labelled, or, when they
 * are there, checked to be root's, not writable by others, and labelled.
 * On a stock kernel an empty RUNTIME_AGENT_DIR on a noexec mount gets a
 * tmpfs of its own, nosuid and nodev, that a PHP extension can be mapped
 * from. 0, -EPERM for one of someone else's making, or -errno.
 */
int __must_check runtime_agent_dir_prepare(void);

/*
 * The payload of name written sealed, readable by every process of its
 * runtime: directories 0755 and files 0644, a file by a rename and an
 * archive as runtime_tree_install() puts its tree in place, so that a
 * runtime finds what was installed before or the payload, whole. 0, what
 * runtime_agent_check() refuses it with, or -errno with what was
 * installed before left as it was.
 */
int runtime_agent_install(__u32 type, const char *name, const void *payload,
			  size_t len) __must_check;

/*
 * The payload of name replaced, in one rename, by one its runtime loads
 * and that does nothing: the environment of a process started before
 * still names the jar, the loader file or the directory of a PHP
 * loader's ini, a JVM does not start without its jar, and Node.js does
 * not without its loader. It stays until /run goes with the boot. Of an
 * archive loader's tree the file its runtime is pointed at stays, a
 * comment, and the rest goes; the tree of an archive patch goes whole.
 * 0, also when nothing was installed.
 */
int runtime_agent_retire(__u32 type, const char *name) __must_check;

/*
 * The payload digest of the runtime upatch loaded under name: its sealed
 * archive is a runtime load and its installed file is the archived
 * payload, byte for byte. -ENOENT without such an archive, as when it is
 * foreign, malformed or another kind of upatch, -ESTALE when the file is
 * missing or another, or another negative errno when that cannot be told.
 */
int runtime_agent_payload(const char *name,
			  __u8 payload[UPATCH_PAYLOAD_HASH_LEN]) __must_check;

/*
 * Whether runtime_agent_payload() finds name loaded. A check that cannot
 * run counts as not loaded.
 */
bool runtime_agent_loaded(const char *name);

/*
 * cb for each runtime upatch runtime_agent_payload() finds loaded, by
 * type and then in name order, with its type and payload digest; a
 * non-zero return of cb ends the walk with that value. 0, or -errno when
 * a directory cannot be read.
 */
int runtime_agents_each_loaded(int (*cb)(const char *name, __u32 type,
					 const __u8 payload[UPATCH_PAYLOAD_HASH_LEN],
					 void *ctx),
			       void *ctx);

/*
 * cb for each installed file or tree that no archive backs: neither the
 * placeholder nor the payload of the runtime load archived under its
 * name, as a load stopped before its archive leaves one, a tree without
 * its stamp, and a tree an install or a retire that was stopped left
 * staged, which runtime_agents_sync() removes. Their number, or the
 * first non-zero return of cb, or -errno.
 */
int runtime_agents_unbacked(int (*cb)(const char *name, void *ctx),
			    void *ctx);

/* Whether a file of any runtime type is installed under name: 1, 0 or -errno. */
int runtime_agent_present(const char *name);

/*
 * The JAVA_TOOL_OPTIONS line of an environment.d file for the n agents,
 * each a -javaagent of its jar, in the order given, NUL-terminated in
 * out. The length, or -E2BIG when it does not fit.
 */
int java_tool_options(const char *const *names, size_t n, char *out,
		      size_t cap) __must_check;

/*
 * The variable that has the runtime of type load its loader, as a line
 * NUL-terminated in out: with expand, an environment.d line that adds it
 * to what an earlier file set; without, a KEY=VALUE line for an
 * --env-file or EnvironmentFile=. The length, -E2BIG when it does not
 * fit, -EINVAL for Java or a type with no loader.
 */
int runtime_env_line(__u32 type, bool expand, char *out,
		     size_t cap) __must_check;

/*
 * The installed files and the environment brought in line with the
 * archive: a file whose archive is not a load of its type is replaced
 * with the placeholder; JAVA_TOOL_OPTIONS names every other jar, and a
 * line names each loader kept, in JAVA_ENV_PATH and RUNTIME_ENV_PATH,
 * each rewritten only when that changes it and removed when it would
 * name nothing. A file whose archive cannot be read is kept and named.
 * What a stopped install left staged is removed. The caller holds the
 * lock that keeps an install from running beside it. 0, or the first
 * -errno, the rest still done; the environment is left alone when a
 * directory cannot be read.
 */
int __must_check runtime_agents_sync(void);

#endif /* SHIRUDO_UTIL_RUNTIME_AGENT_H */
