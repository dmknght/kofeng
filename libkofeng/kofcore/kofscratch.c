/*
 * kofscratch.c - an unnamed scratch file, and the directory one may be made in (kofscratch.h).
 *
 * The body is what objsrc.c held as kof_src_tmpfile / kof_src_tmpfile_at / kof_src_tmpdir, unchanged apart from
 * the names: it never read an object.
 */

/* Before any include. O_TMPFILE is a GNU extension; a feature test macro after the first include does nothing. */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kofscratch.h"
#include "kofdebug.h"
#include "kofplatform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#ifndef _WIN32
#include <sys/statfs.h>
#endif

/* See kofscratch.h. */
int kof_scratch_fd_ram(int fd)
{
#ifdef _WIN32
	(void)fd;
	return 0;
#else
	struct statfs f;

	return fstatfs(fd, &f) == 0 && ((uint64_t)f.f_type == 0x01021994u ||      /* tmpfs  */
					  (uint64_t)f.f_type == 0x858458f6u);       /* ramfs  */
#endif
}

/* One scratch file made in directory `d`, anonymous, or -1. */
static int scratch_make(const char *d)
{
	char path[4096];
	int fd;

	if (!d || !*d)
		return -1;
#ifdef O_TMPFILE
	/* No directory entry is ever created, so there is nothing to
	 * traverse to, nothing to race, and nothing to clean up. */
	fd = open(d, O_TMPFILE | O_RDWR | O_EXCL, 0600);
	if (fd >= 0) {
		KOF_TRACE("[scratch] file: O_TMPFILE made in %s\n", d);
		return fd;
	}
#endif
	/* Same property one syscall later: the name exists only between
	 * these two calls, and never holds anything. */
	if ((size_t)snprintf(path, sizeof path, "%s%ckofXXXXXX", d,
			     KOF_PATH_SEP) >= sizeof path)
		return -1;
#ifdef _WIN32
	/*
	 * TWO DIFFERENCES, BOTH SILENT IF IGNORED.
	 *
	 * Windows refuses to delete a file that is open, so the unlink
	 * below cannot be used to make the file anonymous: it fails,
	 * and every object this engine spills is left on disk. The
	 * _O_TEMPORARY flag reaches the same guarantee from the other
	 * end - the system deletes it when the last handle closes.
	 *
	 * And the CRT opens in TEXT mode by default, which turns every
	 * 0x0A written into 0x0D 0x0A. What is spilled here is a
	 * decompressed object - arbitrary bytes - so text mode does not
	 * add characters to a document, it shifts everything after the
	 * first newline and the scan reads back a file that is not the
	 * one produced.
	 */
	if (!_mktemp(path))
		return -1;
	fd = _open(path, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY |
			 _O_TEMPORARY, _S_IREAD | _S_IWRITE);
	if (fd >= 0) {
		return fd;
	}
#else
	fd = mkstemp(path);
	if (fd >= 0) {
		unlink(path);
		KOF_TRACE("[scratch] file: mkstemp made in %s, unlinked at once\n", d);
		return fd;
	}
#endif
	return -1;
}

static int kof_scratch_in(char *dir_out, size_t dir_cap, const char *first);

/*
 * The first directory in the list above that a file can actually be made in.
 *
 * Answered by trying rather than by testing permissions: a directory that
 * stat says is writable can still refuse - a full filesystem, a read-only
 * mount, a container with no /tmp - and the only test that does not lie is
 * the one the caller was going to do anyway.
 */
const char *kof_scratch_dir(void)
{
	/* One answer per THREAD, not per process: a buffer shared by two threads that make their first spill file
	 * together was written by both and read half-written (R1b). The cost is one probe per thread, the same
	 * probe the first caller paid; the returned path stays valid for the life of the calling thread. */
	static _Thread_local char kept[4096];
	int fd;

	if (kept[0])
		return kept;
	fd = kof_scratch_in(kept, sizeof kept, NULL);
	if (fd < 0) {
		kept[0] = 0;
		return NULL;
	}
	close(fd);
	return kept[0] ? kept : NULL;
}

int kof_scratch_file(void)
{
	return kof_scratch_in(NULL, 0, NULL);
}

/* The same, in the host's own directory when it named one and one can be made there;
 * the platform's otherwise (kof_scan_option.scratch_dir). */
int kof_scratch_file_at(const char *dir)
{
	return kof_scratch_in(NULL, 0, dir);
}

static int kof_scratch_in(char *dir_out, size_t dir_cap, const char *first)
{
	/*
	 * THE PLATFORM IS ASKED, NOT THE ENVIRONMENT.
	 *
	 * This read TMPDIR, TEMP and TMP, and that was wrong for an embedded
	 * engine: where the host process writes is the host's decision, and
	 * lifting it out of that process's environment made a variable set for
	 * something else into engine policy. kof_tmpdir asks the platform -
	 * GetTempPathA on Windows, the standard's P_tmpdir elsewhere - and the
	 * conventional second place stays as a fallback below.
	 */
#ifdef _WIN32
	static const char *const dirs[] = { NULL, "." };
#else
	static const char *const dirs[] = { NULL, "/var/tmp" };
#endif
	const char *env = kof_tmpdir();
	uint32_t i;

	int spare = -1;
	const char *spare_d = NULL;

	/* `first`, when the host named one, before the platform's list. A directory of the PLATFORM'S list that is a RAM filesystem comes last: its file is memory the
	 * allowance never saw (objctx_spill.c refused it and held the object in the heap), so the first directory that is a disk wins and the RAM one is kept only when
	 * there is no other. A directory the host NAMED is the host's decision and is taken as it is (2026-12-13, SCRATCH-RAM-FIRST: /tmp a tmpfs, /var/tmp a disk). */
	for (i = 0; i < 1u + sizeof dirs / sizeof dirs[0]; i++) {
		const char *d = i == 0 ? first : dirs[i - 1u] ? dirs[i - 1u] : env;
		int fd;

		if (!d || !*d)
			continue;
		fd = scratch_make(d);
		if (fd < 0)
			continue;
		if (i > 0 && kof_scratch_fd_ram(fd)) {
			if (spare < 0) {
				spare = fd;
				spare_d = d;
			} else {
				close(fd);
			}
			continue;
		}
		if (dir_out)
			snprintf(dir_out, dir_cap, "%s", d);
		return fd;
	}
	if (spare >= 0) {
		KOF_TRACE("[scratch] file: only a RAM filesystem could make one: %s\n", spare_d);
		if (dir_out)
			snprintf(dir_out, dir_cap, "%s", spare_d);
		return spare;
	}
	KOF_TRACE("[scratch] file: no directory of the list could make one\n");
	return -1;
}
