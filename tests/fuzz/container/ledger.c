/*
 * container/ledger - the memory accounts of a scan under hostile containers and hostile allowances (FIX-MEM 0-4): the sink
 * (reserve, adopt, growth, spill), the tree ledger, the engine's one count, the kept caches, the spill layer.
 *
 * The bytes are a container (every format's writer archive, and archives whose one member is past the 1 MiB spill point);
 * the ALLOWANCES are drawn from a hash of the bytes, so one input is one case: the tree's resident ceiling (1..64 MiB), the
 * object cap, the engine's cap (its default, or the database plus 4..260 MiB), and the spill place (none, a file, a RAM
 * filesystem, too little space, a disk that fills after k bytes), simulated through the spill layer's own seam, or a host's
 * provider (kscan_set_spill) with a disk bound of 0..4 MiB whose files are memfds.
 *
 * Held on every input: the sink is empty after the scan (no buffer, no descriptor, nothing spilled); the scanner's peak stays
 * under its ceiling plus what a refused-but-taken charge may add (a forced charge is said, oc_scan_limit); no descriptor is
 * left open; freeing the scanner gives the engine's count back to what it was before the scanner was made.
 */
#define _GNU_SOURCE
#include <kofmod/kofsig.h>
#include "../../../libkofeng/kofeng.h"
#include "../../../libkofeng/scanners/objctx_int.h"
#include "../../../libkofeng/kofcore/kofbudget.h"

#include "ctr_seeds.h"
#include "../../lib/ctr_check.h"

#include <dirent.h>
#include <errno.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <unistd.h>

static kof_engine *eng;

struct sim {
	int      open_fails, ram;
	uint64_t avail;
	int64_t  fail_after;
	uint64_t written;
};

static int s_open(void *u, const char *first)
{
	struct sim *s = u;

	(void)first;
	return s->open_fails ? -1 : memfd_create("kofspill", MFD_CLOEXEC);
}

static int s_write(void *u, int fd, const void *p, uint64_t n)
{
	struct sim *s = u;

	if (s->fail_after >= 0 && s->written + n > (uint64_t)s->fail_after) {
		errno = ENOSPC;
		return 0;
	}
	s->written += n;
	return write(fd, p, (size_t)n) == (ssize_t)n;
}

static int s_space(void *u, int fd, uint64_t *avail, int *ram)
{
	struct sim *s = u;

	(void)fd;
	*ram = s->ram;
	*avail = s->avail;
	return 1;
}

static int pv_open(void *u)
{
	return s_open(u, NULL);
}

static int pv_space(void *u, int fd, uint64_t *avail)
{
	int ram = 0;

	return s_space(u, fd, avail, &ram);
}

static int count_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	struct dirent *e;
	int n = 0;

	if (!d)
		return -1;
	while ((e = readdir(d)))
		n++;
	closedir(d);
	return n;
}

static void seed_big(struct fz_corpus *c, const char *fmt, uint64_t len)
{
	struct cw w;
	struct cw_ent e;
	uint8_t *d = malloc((size_t)len);
	unsigned f = cw_find(fmt);
	uint64_t i;
	char nm[32];

	if (!d || f >= CW_NFORMATS) {
		free(d);
		return;
	}
	for (i = 0; i < len; i++)
		d[i] = (uint8_t)('a' + (i * 13u + (i >> 9)) % 26u);
	memset(&w, 0, sizeof w);
	memset(&e, 0, sizeof e);
	e.name = "big.bin";
	e.data = d;
	e.len = len;
	cw_formats[f].write(&w, &e, 1, NULL, NULL);
	snprintf(nm, sizeof nm, "big%llu", (unsigned long long)len);
	csd_add(c, fmt, nm, &w, NULL);
	cw_free(&w);
	free(d);
}

static void seeds(struct fz_corpus *c)
{
	unsigned f;

	for (f = 0; f < CW_NFORMATS; f++)
		csd_format(c, f);
	seed_big(c, "zip", (3u << 19));
	seed_big(c, "tar", (3u << 19));
	seed_big(c, "gzip", (5u << 18));
	seed_big(c, "7z", (3u << 19));
	eng = keng_open("build/release/databases");
	if (eng) {
		kof_scanner *sc = kscan_new(eng);

		if (sc) {
			struct kof_scan_option o;

			memset(&o, 0, sizeof o);
			(void)kscan_bytes(sc, "PK\003\004", 4, "warm", &o, NULL, NULL);
			kscan_free(sc);
		}
	}
}

static int cb(const char *name, const void *b, uint64_t len, const struct kof_result *res, void *user)
{
	struct fz_ctx *c = user;

	(void)name;
	(void)b;
	fz_step(&c->steps, 1);
	fz_digest(c, (len * 0x9e3779b97f4a7c15ull) ^ (res ? res->broken : 0u));
	return 0;
}

static uint64_t h64(const uint8_t *in, size_t n)
{
	uint64_t h = 1469598103934665603ull;
	size_t i;

	for (i = 0; i < n; i++)
		h = (h ^ in[i]) * 0x100000001b3ull;
	return h;
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	const uint64_t h = h64(in, n);
	const uint64_t cap_was = eng ? eng->budget->cap : 0u;
	struct kof_spill_io io = { s_open, s_write, s_space, NULL };
	struct kof_scan_option o;
	struct sim sm;
	kof_scanner *sc;
	uint64_t used0, rmax;
	int fds, rc;

	if (!eng) {
		FZ_CHECK(c, 0, "no database: run `make databases` first (build/release/databases)");
		return 0;
	}
	memset(&sm, 0, sizeof sm);
	sm.avail = 1ull << 40;
	sm.fail_after = -1;
	switch ((h >> 8) % 6u) {
	case 0: sm.open_fails = 1; break;
	case 1: break;
	case 2: sm.ram = 1; break;
	case 3: sm.avail = 1u << 20; break;
	case 4: sm.fail_after = (int64_t)((h >> 16) % (3u << 20)); break;
	default: break;                         /* the host's provider, below */
	}
	if ((h >> 40) % 3u == 0u)
		(void)keng_set_memory_cap(eng, eng->budget->db + ((4ull + (h >> 44) % 256u) << 20));
	used0 = atomic_load(&eng->budget->used);
	fds = count_fds();
	sc = kscan_new(eng);
	if (!sc) {
		(void)keng_set_memory_cap(eng, cap_was);
		fz_digest(c, 0xbad);
		return -1;
	}
	io.user = &sm;
	if ((h >> 8) % 6u == 5u) {
		struct kof_spill_provider pv = { pv_open, pv_space, (h >> 48) % (4ull << 20), &sm };

		kscan_set_spill(sc, &pv);
	} else {
		kof_scan_spill_hook(sc, &io);
	}
	memset(&o, 0, sizeof o);
	rmax = (1ull + h % 64u) << 20;
	o.max_resident_bytes = rmax;
	o.max_produced_bytes = 16ull << 20;
	o.max_object_bytes = (64ull << 10) << ((h >> 32) % 8u);
	o.scratch_dir = (h >> 36) & 1u ? "named" : NULL;
	rc = kscan_bytes(sc, in, n, "fuzz.x", &o, cb, c);
	FZ_CHECK(c, sc->sink.fd < 0 && sc->sink.mem == NULL && sc->sink.len == 0 && sc->sink.spilled == 0, "the sink is not empty after the scan");
	FZ_CHECK(c, kscan_stats(sc)->peak_resident <= rmax + (4ull << 20), "peak resident past the ceiling");
	FZ_CHECK(c, sc->spill.disk_held == 0, "the disk account is not back to 0 after the scan");
	fz_digest(c, (uint64_t)(unsigned)rc ^ kscan_stats(sc)->limit_hits);
	kscan_free(sc);
	FZ_CHECK(c, count_fds() == fds, "a descriptor was left open");
	FZ_CHECK(c, atomic_load(&eng->budget->used) == used0, "the engine's count is not given back when the scanner is freed");
	(void)keng_set_memory_cap(eng, cap_was);
	return rc;
}

FZ_ADAPTER(cw_ledger, .name = "container/ledger", .shape = FZ_REQ, .seeds = seeds, .run = run,
	   .steps_base = 200000, .steps_per_byte = 200, .backstop_s = 120);
