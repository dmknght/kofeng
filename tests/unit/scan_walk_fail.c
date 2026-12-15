/*
 * scan_walk_fail - the directory walks when something fails under them: a stop, an allocation, a directory read.
 *
 * Three defects found by an audit (2026-12-15) and fixed with these rows red first:
 *
 *   MT-STOP-QUEUE   kscan_path_mt with two workers and should_stop answering 1 at once: each worker stops after its first
 *                   file and leaves the producer asleep on a full queue. A one-file directory ends, a 20-file one hangs.
 *                   Asserted under an alarm: a hang is a FAIL, not a stuck test.
 *   MT-WALK-STATUS  kscan_path_mt when the copy of a queued path cannot be allocated: the walk answered 0 (nothing found)
 *                   and counted no limit hit, where the single-threaded walk answers KOF_ERR_NOMEM when nothing was
 *                   delivered and counts the cut in limit_hits when part was (walk_result).
 *   WALK-READDIR-IO a readdir that fails (EIO) was read as the end of the directory: 0 objects and unreadable 0, so the
 *                   caller could not tell a read error from an empty directory.
 *
 * Why the old tests missed them (rule: say it): scan_mt.c only stops through the callback, never through should_stop
 * (b: no boundary input); no test failed an allocation inside the parallel walk (a: the line never ran with a failure);
 * no test made readdir fail (a).
 *
 * The failures are injected by wrapping (mk/tests.mk UNIT_LIBS_scan_walk_fail): malloc refuses the first allocation of one
 * exact size on the main thread while armed (the producer's copy of a queued path is the only one of that size there; the
 * producer stops at an allocation failure, as the single walk does, so the 2-file row refuses the SECOND copy), readdir fails
 * with EIO while armed.
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/kofeng.h"

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);
struct dirent *__real_readdir(DIR *d);
struct dirent *__wrap_readdir(DIR *d);

static int failures;
static size_t refuse_size;              /* malloc: refuse a block of this size, on the main thread, while non-zero */
static unsigned refuse_skip;            /* ... after letting this many of that size through */
static pthread_t main_thread;
static int readdir_eio;                 /* readdir: fail with EIO while set */

#define CK(cond, ...) do { if (!(cond)) { printf("  FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); failures++; } } while (0)

void *__wrap_malloc(size_t n)
{
	/* Only the main thread, which is the producer of kscan_path_mt: a worker scanning the
	 * first file may allocate a block of the same size at the same moment. */
	if (n && __atomic_load_n(&refuse_size, __ATOMIC_SEQ_CST) == n && pthread_equal(pthread_self(), main_thread)) {
		if (refuse_skip) {
			refuse_skip--;
			return __real_malloc(n);
		}
		__atomic_store_n(&refuse_size, 0, __ATOMIC_SEQ_CST);
		return NULL;
	}
	return __real_malloc(n);
}

struct dirent *__wrap_readdir(DIR *d)
{
	if (readdir_eio) {
		errno = EIO;
		return NULL;
	}
	return __real_readdir(d);
}

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	(void)name;
	(void)bytes;
	(void)len;
	(void)res;
	(*(unsigned *)user)++;
	return 0;
}

static int stop_now(void *user)
{
	(void)user;
	return 1;
}

static void on_alarm(int sig)
{
	(void)sig;
	printf("  FAIL MT-STOP-QUEUE: kscan_path_mt did not return within 20 s (the producer is asleep on a full queue)\n");
	_exit(1);
}

/* `n` small files under `dir`, each named <dir>/fNN.bin */
static void make_dir(const char *dir, unsigned n)
{
	char p[256];
	unsigned i;

	kof_mkdir(dir, 0700);
	for (i = 0; i < n; i++) {
		FILE *f;

		snprintf(p, sizeof p, "%s/f%02u.bin", dir, i);
		f = fopen(p, "wb");
		if (f) {
			fprintf(f, "plain text file %u\n", i);
			fclose(f);
		}
	}
}

static void drop_dir(const char *dir, unsigned n)
{
	char p[256];
	unsigned i;

	for (i = 0; i < n; i++) {
		snprintf(p, sizeof p, "%s/f%02u.bin", dir, i);
		remove(p);
	}
	rmdir(dir);
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	const char *d1 = "build/test/kof_walkfail_one", *d2 = "build/test/kof_walkfail_two", *d20 = "build/test/kof_walkfail_twenty";
	struct kof_scan_option opt;
	kof_engine *eng;
	kof_scanner *scs[2];
	unsigned seen;
	int rc;

	main_thread = pthread_self();

	setvbuf(stdout, NULL, _IONBF, 0);       /* the alarm's line is printed before _exit */
	make_dir(d1, 1);
	make_dir(d2, 2);
	make_dir(d20, 20);
	eng = keng_open(db);
	scs[0] = eng ? kscan_new(eng) : NULL;
	scs[1] = eng ? kscan_new(eng) : NULL;
	if (!scs[0] || !scs[1]) {
		printf("scan_walk_fail: cannot open %s\n", db);
		return 2;
	}
	memset(&opt, 0, sizeof opt);
	opt.recurse_dirs = 1;

	/* MT-STOP-QUEUE: a stop asked from the start, two workers, 20 files: the walk ends */
	{
		struct kof_scan_option o = opt;

		o.should_stop = stop_now;
		signal(SIGALRM, on_alarm);
		alarm(20);
		seen = 0;
		rc = kscan_path_mt(scs, 2, d20, &o, on_object, &seen);
		alarm(0);
		CK(rc >= 0 && seen < 20u, "a stopped walk answered %d with %u objects", rc, seen);
	}

	/* MT-WALK-STATUS: the only file's queued copy is refused: nothing delivered, KOF_ERR_NOMEM */
	{
		char p[256];

		snprintf(p, sizeof p, "%s/f00.bin", d1);
		seen = 0;
		__atomic_store_n(&refuse_size, strlen(p) + 1u, __ATOMIC_SEQ_CST);
		rc = kscan_path_mt(scs, 2, d1, &opt, on_object, &seen);
		__atomic_store_n(&refuse_size, 0, __ATOMIC_SEQ_CST);
		CK(rc == KOF_ERR_NOMEM && seen == 0, "a walk that delivered nothing for want of memory answered %d (want KOF_ERR_NOMEM %d)",
		   rc, KOF_ERR_NOMEM);
	}
	/* ... and one of two files refused: the other is the answer, and the cut is a limit hit */
	{
		char p[256];
		uint64_t hits = kscan_stats(scs[0])->limit_hits;

		snprintf(p, sizeof p, "%s/f00.bin", d2);
		seen = 0;
		refuse_skip = 1;
		__atomic_store_n(&refuse_size, strlen(p) + 1u, __ATOMIC_SEQ_CST);
		rc = kscan_path_mt(scs, 2, d2, &opt, on_object, &seen);
		__atomic_store_n(&refuse_size, 0, __ATOMIC_SEQ_CST);
		CK(rc == 1 && seen == 1 && kscan_stats(scs[0])->limit_hits == hits + 1u,
		   "one of two files refused: rc %d, %u objects, limit hits +%llu (want 1, 1, +1)", rc, seen,
		   (unsigned long long)(kscan_stats(scs[0])->limit_hits - hits));
	}

	/* WALK-READDIR-IO: a directory whose read fails is counted unreadable, both walks */
	{
		uint64_t before = kscan_stats(scs[0])->unreadable;

		seen = 0;
		readdir_eio = 1;
		rc = kscan_path(scs[0], d20, &opt, on_object, &seen);
		readdir_eio = 0;
		CK(kscan_stats(scs[0])->unreadable > before, "a readdir error was read as an empty directory (rc %d, unreadable +0)", rc);
		before = kscan_stats(scs[0])->unreadable;
		readdir_eio = 1;
		rc = kscan_path_mt(scs, 2, d20, &opt, on_object, &seen);
		readdir_eio = 0;
		CK(kscan_stats(scs[0])->unreadable > before, "parallel walk: a readdir error was read as an empty directory (rc %d)", rc);
	}

	kscan_free(scs[0]);
	kscan_free(scs[1]);
	keng_close(eng);
	drop_dir(d1, 1);
	drop_dir(d2, 2);
	drop_dir(d20, 20);
	printf("scan_walk_fail: %s\n", failures ? "FAIL" : "ok");
	return failures != 0;
}
