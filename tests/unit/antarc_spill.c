/*
 * antarc_spill - the Linux spill place (libkoforbit/antarc/aspill.c, kofspill.h) and the engine
 * taking it as its spill provider (kscan_set_spill), against hostile places (FIX-MEM 4).
 *
 *   a final symbolic link as the directory          refused LINK, nothing made
 *   a directory others may write, not sticky        refused SHARED; sticky is accepted
 *   a directory that cannot be written              refused UNWRITABLE (skipped as root)
 *   a RAM filesystem (/dev/shm when it is tmpfs)    refused RAM
 *   the path swapped for a link after the check     the file is still made in the checked directory
 *                                                   (its /proc name is under the renamed original),
 *                                                   the attacker's directory stays empty
 *   every file                                      regular, ours, mode 0600 under umask 0, no link
 *   read-back integrity                             a 1.5 MiB inflated child read back from the file
 *                                                   is byte-for-byte the data, findings equal the heap run
 *   the RAM it costs (the owner's point 4)          the scanner's resident peak stays under the child
 *                                                   (heap run: at least the child); disk account back to 0
 *   a full disk (RLIMIT_FSIZE, EFBIG)               the object is dropped whole: LIMIT, spill_full, no
 *                                                   descriptor left; the limit lifted, the next scan is whole
 *   cleanup                                         no name left in the directory, descriptors as before
 *
 * Not covered here: a directory owned by another non-root account (making one needs root), and
 * the Windows half (grille/wspill.c), which this host cannot build.
 *
 * KOF_BASE: built against an engine without kscan_set_spill, the place is passed as scratch_dir;
 * the RAM row is then the red one (the spilled bytes are charged to memory).
 */

#define _GNU_SOURCE
#include "caps_fix.h"
#include "caps_e2e.h"
#include "mem_fix.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkoforbit/spill/kofspill.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static uint8_t zipb[(3u << 19) + (1u << 16)], data[(3u << 19)];
static uint64_t zlen;
static char root[256];

static unsigned entries(const char *dir)
{
	DIR *d = opendir(dir);
	struct dirent *e;
	unsigned n = 0;

	if (!d)
		return 0;
	while ((e = readdir(d)))
		n += strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
	closedir(d);
	return n;
}

static int count_fds(void)
{
	return (int)entries("/proc/self/fd");
}

static void sub(char *out, size_t cap, const char *name)
{
	snprintf(out, cap, "%s/%s", root, name);
}

static void dir_checks(void)
{
	struct kof_spill_dir *d = NULL;
	char good[300], link[300], shared[300], sticky[300], ro[300];
	struct statfs f;

	sub(good, sizeof good, "good");
	sub(link, sizeof link, "link");
	sub(shared, sizeof shared, "shared");
	sub(sticky, sizeof sticky, "sticky");
	sub(ro, sizeof ro, "ro");
	CK(mkdir(good, 0700) == 0 && symlink(good, link) == 0);
	CK(mkdir(shared, 0700) == 0 && chmod(shared, 0777) == 0);
	CK(mkdir(sticky, 0700) == 0 && chmod(sticky, 01777) == 0);
	CK(mkdir(ro, 0700) == 0 && chmod(ro, 0500) == 0);

	CK(kof_spill_dir_open(good, &d) == KOF_SPILL_DIR_OK && d);
	kof_spill_dir_close(d);
	CK(kof_spill_dir_open(link, &d) == KOF_SPILL_DIR_LINK && !d);
	CK(kof_spill_dir_open(shared, &d) == KOF_SPILL_DIR_SHARED && !d);
	CK(kof_spill_dir_open(sticky, &d) == KOF_SPILL_DIR_OK && d);
	kof_spill_dir_close(d);
	if (geteuid() != 0)
		CK(kof_spill_dir_open(ro, &d) == KOF_SPILL_DIR_UNWRITABLE && !d);
	sub(ro, sizeof ro, "no/such");
	CK(kof_spill_dir_open(ro, &d) == KOF_SPILL_DIR_OPEN && !d);
	if (statfs("/dev/shm", &f) == 0 && (uint64_t)f.f_type == 0x01021994u)
		CK(kof_spill_dir_open("/dev/shm", &d) == KOF_SPILL_DIR_RAM && !d);
	else
		printf("antarc spill: /dev/shm is not tmpfs here, RAM row skipped\n");
	/* nothing was made in any of them */
	CK(entries(good) == 0 && entries(shared) == 0 && entries(sticky) == 0);
}

static void race_and_file(void)
{
	struct kof_spill_dir *d = NULL;
	char dir[300], moved[300], evil[300], proc[64], at[600];
	struct stat st;
	mode_t um;
	ssize_t n;
	int fd;

	sub(dir, sizeof dir, "race");
	sub(moved, sizeof moved, "race.moved");
	sub(evil, sizeof evil, "evil");
	CK(mkdir(dir, 0700) == 0 && mkdir(evil, 0700) == 0);
	CK(kof_spill_dir_open(dir, &d) == KOF_SPILL_DIR_OK && d);
	/* the attacker swaps the checked path for a link to a directory of theirs */
	CK(rename(dir, moved) == 0 && symlink(evil, dir) == 0);
	um = umask(0);
	fd = kof_spill_dir_file(d);
	umask(um);
	CK(fd >= 0);
	if (fd >= 0) {
		snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
		n = readlink(proc, at, sizeof at - 1u);
		at[n > 0 ? n : 0] = 0;
		/* the kernel names it under the absolute path of the directory object it was made in */
		CK(strstr(at, "/race.moved/") != NULL && strstr(at, "/evil") == NULL);
		CK(fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
		   st.st_nlink == 0 && (st.st_mode & 0777) == 0600);
		CK(write(fd, "x", 1) == 1);
		close(fd);
	}
	CK(entries(evil) == 0 && entries(moved) == 0);
	kof_spill_dir_close(d);
}

struct got { uint64_t big_len; int big_same; };

static int on_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct got *g = user;

	(void)name;
	(void)res;
	if (len == sizeof data) {
		g->big_len = len;
		g->big_same = bytes && memcmp(bytes, data, sizeof data) == 0;
	}
	return 0;
}

static struct kof_scan_option opt_of(const char *scratch)
{
	struct kof_scan_option opt;

	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 1ull << 40;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	opt.scratch_dir = scratch;
	return opt;
}

static struct mf_sig scan_sig(kof_scanner *sc, const char *scratch, struct got *g)
{
	struct kof_scan_option opt = opt_of(scratch);
	struct e2e r;
	struct mf_sig s;

	memset(&r, 0, sizeof r);
	(void)kscan_bytes(sc, zipb, zlen, "zip", &opt, e2e_on_object, &r);
	mf_sig_of(&r, &s);
	if (g) {
		memset(g, 0, sizeof *g);
		(void)kscan_bytes(sc, zipb, zlen, "zip", &opt, on_obj, g);
	}
	return s;
}

static kof_scanner *provided(struct kof_spill_dir *d, const char *dir, const char **scratch)
{
	kof_scanner *sc = kscan_new(e2e_eng);
#ifdef KOF_BASE
	(void)d;
	*scratch = dir;
#else
	struct kof_spill_provider p = { kof_spill_dir_file, kof_spill_dir_space, 1ull << 30, d };

	(void)dir;
	*scratch = NULL;
	kscan_set_spill(sc, &p);
#endif
	return sc;
}

static void engine(void)
{
	struct kof_spill_dir *d = NULL;
	char dir[300];
	const char *scratch;
	kof_scanner *heap = kscan_new(e2e_eng), *sc;
	struct mf_sig ref, s;
	struct got g;
	struct rlimit old, lim;
	uint64_t heap_peak;
	int fds, i;

	sub(dir, sizeof dir, "spill");
	CK(mkdir(dir, 0700) == 0);
	CK(kof_spill_dir_open(dir, &d) == KOF_SPILL_DIR_OK && d);

	/* the heap run: no file is an option (the engine's own place is refused as RAM, or used
	 * and charged to memory either way): the child costs at least its own size */
	ref = scan_sig(heap, NULL, &g);
	heap_peak = kscan_stats(heap)->peak_resident;
	CK(ref.incomplete == 0 && ref.n_obj >= 2 && g.big_same);
	CK(heap_peak >= sizeof data);

	sc = provided(d, dir, &scratch);
	fds = count_fds();
	s = scan_sig(sc, scratch, &g);
	CK(s.h == ref.h && s.incomplete == 0);
	CK(g.big_len == sizeof data && g.big_same);                     /* read back whole and equal */
	CK(kscan_stats(sc)->peak_resident < sizeof data);               /* RED on base: charged to memory */
	printf("antarc spill: resident peak heap %llu, provider %llu (child %zu)\n",
	       (unsigned long long)heap_peak, (unsigned long long)kscan_stats(sc)->peak_resident, sizeof data);
#ifndef KOF_BASE
	CK(sc->spill.disk_held == 0 && sc->spill.hosted);
#endif
	CK(count_fds() == fds && entries(dir) == 0);

	/* a full disk: every write past 1.25 MiB fails with EFBIG */
	signal(SIGXFSZ, SIG_IGN);
	CK(getrlimit(RLIMIT_FSIZE, &old) == 0);
	lim = old;
	lim.rlim_cur = (5u << 20) / 4u;
	CK(setrlimit(RLIMIT_FSIZE, &lim) == 0);
	for (i = 0; i < 3; i++) {
		struct kof_scan_option opt = opt_of(scratch);
		struct e2e r;

		memset(&r, 0, sizeof r);
		(void)kscan_bytes(sc, zipb, zlen, "zip", &opt, e2e_on_object, &r);
		mf_sig_of(&r, &s);
		CK(s.incomplete > 0);
		CK(kscan_stats(sc)->spill_full >= (uint64_t)i + 1u);
		CK(sc->sink.fd < 0 && sc->sink.spilled == 0);
	}
	CK(setrlimit(RLIMIT_FSIZE, &old) == 0);
#ifndef KOF_BASE
	CK(sc->spill.disk_held == 0);
#endif
	CK(count_fds() == fds && entries(dir) == 0);
	s = scan_sig(sc, scratch, &g);
	CK(s.h == ref.h && s.incomplete == 0 && g.big_same);            /* the disk freed: whole again */
#ifndef KOF_BASE
	/* THE OBJECT CAP FOLLOWS THE DISK, NOT THE RESIDENT CEILING: with a provider the 1.5 MiB child is bigger than half of a 2.5 MiB ceiling
	 * (the clamp for an entry that stays in memory) and still goes whole to the host's file; RED before objctx_child.c let the disk account lift the cap
	 * (the entry was cut over the object cap, Limit). */
	{
		struct kof_scan_option opt = opt_of(scratch);
		struct e2e r;

		opt.max_resident_bytes = 2560u << 10;
		memset(&r, 0, sizeof r);
		(void)kscan_bytes(sc, zipb, zlen, "zip", &opt, e2e_on_object, &r);
		mf_sig_of(&r, &s);
		CK(s.h == ref.h && s.incomplete == 0);
		CK(sc->spill.disk_held == 0);
	}
#endif
	kscan_free(sc);
	kscan_free(heap);
	kof_spill_dir_close(d);
	CK(entries(dir) == 0);
}

static void rm_tree(const char *p)
{
	DIR *d = opendir(p);
	struct dirent *e;
	char sub_[600];
	struct stat st;

	if (lstat(p, &st) != 0)
		return;
	if (!S_ISDIR(st.st_mode) || !d) {
		if (d)
			closedir(d);
		unlink(p);
		return;
	}
	chmod(p, 0700);
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		snprintf(sub_, sizeof sub_, "%s/%s", p, e->d_name);
		rm_tree(sub_);
	}
	closedir(d);
	rmdir(p);
}

int main(int argc, char **argv)
{
	if (!e2e_open(argc > 1 ? argv[1] : "build/release/databases")) {
		printf("antarc spill: no database\n");
		return 1;
	}
	snprintf(root, sizeof root, "build/kof_antarc_spill_XXXXXX");
	if (!mkdtemp(root)) {
		printf("antarc spill: no scratch directory\n");
		return 1;
	}
	memset(zipb, 0, sizeof zipb);
	zlen = mf_zip(zipb, data, sizeof data);
	dir_checks();
	race_and_file();
	engine();
	rm_tree(root);
	printf("antarc spill: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
