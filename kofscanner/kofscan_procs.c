/*
 * kofscan_procs.c - scanning what is running: the cache hooks and ksn_scan_procs. Split from
 * kofscanner.c; the text is unchanged.
 */

/*
 * Before any include, not after: a feature test macro placed after the first
 * system header has no effect at all. The reason is stated in kofscanner.c; this
 * unit is a translation unit of the same program and says the same.
 */
#ifndef _WIN32
#define _GNU_SOURCE
#endif

#include "kofscanner_int.h"

/* ------------------------------------------------- scanning what is running
 *
 * WHY THIS IS IN THE SCANNER AND NOT A TOOL OF ITS OWN.
 *
 * A process is another place bytes live. Everything else about the scan is the
 * same - the same database, the same verdict, the same rollup - and the only
 * thing that differs is where the bytes come from. Splitting it out would give
 * two programs that must agree about what "infected" means.
 *
 *
 * AND WHY THE WALK IS NOT IN HERE.
 *
 * Deciding that a file-backed mapping is scanned as its FILE, that an
 * anonymous executable region is scanned as BYTES, and that a kernel mapping
 * is neither, are answers about an operating system's process table. They
 * belong to the collector that owns that table - libkoforbit/antarc on Linux,
 * libkoforbit/grille on Windows - and this file asks for them through
 * libkoforbit/walk/kofwalk.h. It was written the other way round first,
 * and the cost of that would have been making all three decisions a second
 * time, slightly differently, for the other platform.
 *
 *
 * THE CACHE IS THE WHOLE REASON THIS IS AFFORDABLE, and the number is why.
 *
 * Measured on this machine: 5795 file-backed mappings across the readable
 * processes, and 335 distinct files behind them - 17.3 to one. libc.so.6 is
 * mapped a hundred times. Scanning each mapping would scan libc a hundred
 * times to reach the same answer a hundred times.
 *
 * So a file is identified - one stat - and looked up; on a miss it is scanned
 * and the answer remembered. That needs no process tree and no relationship
 * between processes: the key is the file's identity, so two processes sharing
 * a library share an answer by construction.
 *
 * WHAT CANNOT BE CACHED IS WHAT MATTERS MOST, and that is not a coincidence.
 * Bytes with no file behind them exist in one process at one instant. They are
 * read and scanned every time, and there is little of them - measured, about
 * 48 MB across this machine.
 */


struct procscan {
	struct run       *r;

	uint64_t files_scanned, files_cached;
	uint64_t chunks, chunk_bytes;
	/* Runs of a loaded module that differ from the file it was mapped
	 * from - see wdiff.h. Its own line, because an unbacked allocation
	 * and a modified module are different findings. */
	uint64_t patches, patch_bytes;
};

/*
 * THE TWO ANSWERS THE ENGINE ASKS FOR - see cache_seen in kofeng.h.
 *
 * This is the whole of what the engine knows about caching: two functions and
 * an opaque pointer. It does not know the key is a file identity, that the
 * identity comes from a stat, that the set lives in a file, or that anything
 * called a fridge exists. All of that is a property of a MACHINE, and the
 * engine is the part that is the same everywhere.
 *
 * An identity that cannot be established means no caching for that file - not a
 * zeroed key. A key that could not be computed must not be invented: every
 * unidentifiable file would share it, and one of them being called clean would
 * speak for all of them.
 */
int ksn_fid_seen(void *user, const char *path)
{
	struct cache_hook *h = user;
	struct kof_fid id;

	if (!h || !h->fs || !kof_fid_of(path, &id))
		return 0;
	if (!kof_fidset_has(h->fs, kof_fid_key(&id)))
		return 0;
	/*
	 * SKIPPED, AND SAID SO. The same rate limit the scanned path uses, so
	 * a cached sweep costs no more terminal writes than a cold one - it
	 * just stops being silent.
	 */
	if (h->r) {
		h->r->cached_seen++;
		ksn_progress_draw(h->r, path);
	}
	return 1;
}

void ksn_fid_keep(void *user, const char *path)
{
	struct kof_fid id;

	struct cache_hook *h = user;

	if (!h || !h->fs || !kof_fid_of(path, &id))
		return;
	(void)kof_fidset_add(h->fs, kof_fid_key(&id));
}

/*
 * AND THE THIRD ANSWER: this file is not clean, so whatever the set says about
 * it is wrong - see kof_fidset_drop.
 *
 * Wired even when the set is not being READ, which is the case it is for: a
 * --no-cache run is the one that reaches a file an older entry would have
 * skipped, and its finding has to outlive the run that made it.
 */
/*
 * "written 3 h ago", or nothing when the file did not ksn_say.
 *
 * The header keeps seconds since the epoch - an integer, for the reasons the
 * field's own note gives - and a person reading a build log wants an age, so
 * the conversion is here, in the tool that prints, and not in the format.
 */
void ksn_cache_age(uint64_t made, char *out, size_t cap)
{
	time_t now = time(NULL);
	long long age;

	out[0] = 0;
	if (!made || now == (time_t)-1)
		return;
	age = (long long)now - (long long)made;
	if (age < 0)
		age = 0;
	if (age < 90)
		snprintf(out, cap, ", written %llds ago", age);
	else if (age < 90 * 60)
		snprintf(out, cap, ", written %lldm ago", age / 60);
	else if (age < 48 * 3600)
		snprintf(out, cap, ", written %lldh ago", age / 3600);
	else
		snprintf(out, cap, ", written %lld day(s) ago", age / 86400);
}

/*
 * THE ENGINE THESE ANSWERS CAME FROM, as one number - see kof_fidset_open.
 *
 * Version and build together: the build alone moves every hour and the version
 * alone does not move between releases of the same number.
 */
uint64_t ksn_engine_stamp(void)
{
	struct kof_version v;

	memset(&v, 0, sizeof v);
	keng_version(&v);
	return ((uint64_t)v.major << 48) | ((uint64_t)v.minor << 32) | v.build;
}

void ksn_fid_drop(void *user, const char *path)
{
	struct kof_fid id;

	struct cache_hook *h = user;

	if (!h || !h->fs || !kof_fid_of(path, &id))
		return;
	(void)kof_fidset_drop(h->fs, kof_fid_key(&id));
}

/*
 * WHAT THIS FILE COUNTS, and nothing else: the walk and its scans are kof_procscan_run's (libkoforbit/proc/
 * kofprocscan.h), the one routine `--scan-procs` and `--ca` share. These callbacks add up what the summary
 * prints. A file served from the cache and a file scanned are told apart by the engine's own count
 * (kof_stats.cached), which the routine reads back and hands over as `cached`.
 */
static void ps_after(void *user, const struct kof_walk_item *it, int cached)
{
	struct procscan *p = user;

	if (it->kind == KOF_WALK_FILE) {
		if (cached)
			p->files_cached++;
		else
			p->files_scanned++;
		return;
	}
	/*
	 * A modified run and an unbacked one are different findings, and counted apart: adding the first to
	 * the second's counter made turning --modified on read as though the unbacked count had gone from 98 to
	 * 649, caused by nothing changing in the process at all. Counted here and not in the walk's stats:
	 * kof_walk_api.stats carries the four numbers every platform has.
	 */
	if (it->label && strcmp(it->label, "MEM_PATCH") == 0) {
		p->patches++;
		p->patch_bytes += it->len;
	} else {
		p->chunks++;
		p->chunk_bytes += it->len;
	}
}

static int ps_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct procscan *p = user;

	return ksn_on_object(name, bytes, len, res, p->r);
}

/*
 * THE VERDICT CACHE OF A PROCESS SWEEP, opened before the walk and written back after it. Shared by
 * --scan-procs and --ca (kofscan_ca.c), which hand the same option to the same walk.
 *
 * NO CACHE IS A STATE, NOT A FAILURE. The sweep runs either way; it simply opens every file. Returning an
 * error because a cache could not be opened would make a missing cache directory stop a scan.
 */
void ksn_cache_begin(struct ksn_cache *k, struct run *r, struct kof_scan_option *opt,
		     const struct ksn_procs_cache *c)
{
	memset(k, 0, sizeof *k);
	k->c = *c;
	if (!c->path)
		return;
	k->fs = kof_fidset_open(c->db_stamp, ksn_engine_stamp());
	if (!k->fs)
		return;
	{
		struct kof_fidset_stat fst;

		(void)kof_fidset_load(k->fs, c->path);
		kof_fidset_stats(k->fs, &fst);
		/*
		 * LOADED EVEN WHEN IT IS NOT TRUSTED, and that is what --no-cache means here. Not trusting it is
		 * `seen` and `keep` staying unset: nothing is skipped on its word and nothing new is written down.
		 * What remains is `drop` - a file this run finds something in must not be left behind in a set the
		 * NEXT run will believe, and the set has to be in hand to take it out of.
		 */
		if (c->trust) {
			char when[64];

			ksn_cache_age(fst.made, when, sizeof when);
			fprintf(stderr, "cache: %llu entr%s loaded%s\n", (unsigned long long)fst.mapped,
				fst.mapped == 1u ? "y" : "ies", when);
			opt->cache_seen = ksn_fid_seen;
			opt->cache_keep = ksn_fid_keep;
		}
		opt->cache_drop = ksn_fid_drop;
		/* The bundle lives as long as the option does - see struct cache_hook for why the run is in it. */
		k->hook.fs = k->fs;
		k->hook.r  = r;
		opt->cache_user = &k->hook;
	}
}

/* An untrusted run writes the set back ONLY to take something out of it - see ksn_cache_begin. */
void ksn_cache_save(struct ksn_cache *k)
{
	struct kof_fidset_stat fst;

	if (!k->fs || !k->c.path)
		return;
	kof_fidset_stats(k->fs, &fst);
	if ((k->c.trust || fst.dropped) && !kof_fidset_save(k->fs, k->c.path))
		fprintf(stderr, "cache: could not be written to %s\n", k->c.path);
	if (fst.dropped)
		fprintf(stderr, "cache: %llu entr%s dropped - found something in a file the cache called clean\n",
			(unsigned long long)fst.dropped, fst.dropped == 1u ? "y" : "ies");
}

void ksn_cache_line(const struct ksn_cache *k)
{
	struct kof_fidset_stat fst;

	if (!k->fs)
		return;
	kof_fidset_stats(k->fs, &fst);
	printf("cache     %llu known, %llu added, %llu dropped, %llu hit, %llu miss\n",
	       (unsigned long long)fst.mapped, (unsigned long long)fst.added, (unsigned long long)fst.dropped,
	       (unsigned long long)fst.hit, (unsigned long long)fst.miss);
}

/*
 * CLEARED BEFORE THE SET IS FREED, and `opt` is the CALLER'S - it outlives this function and is reused by
 * whatever runs next. Leaving the pointers behind would hand a freed set to the following scan, which is the
 * one shape of use-after-free that would not crash.
 */
void ksn_cache_end(struct ksn_cache *k, struct kof_scan_option *opt)
{
	opt->cache_seen = NULL;
	opt->cache_keep = NULL;
	opt->cache_drop = NULL;
	opt->cache_user = NULL;
	kof_fidset_close(k->fs);
	k->fs = NULL;
}

/* Returns 0, or a KOF_ERR_*. */
int ksn_scan_procs(const struct ksn_procs_req *rq)
{
	struct procscan p;
	struct ksn_cache cache;
	struct kof_procscan_req rq_walk;
	struct kof_procscan_res wres;

	memset(&p, 0, sizeof p);
	p.r = rq->r;
	ksn_cache_begin(&cache, rq->r, rq->opt, &rq->cache);

	memset(&rq_walk, 0, sizeof rq_walk);
	rq_walk.sc = rq->sc;
	rq_walk.opt = rq->opt;
	rq_walk.walk.pids = rq->pick.pids;
	rq_walk.walk.n_pids = rq->pick.n_pids;
	rq_walk.walk.compare_modules = rq->pick.compare_modules;
	rq_walk.cb.user = &p;
	rq_walk.cb.after_item = ps_after;
	rq_walk.cb.on_object = ps_object;
	rq_walk.self = rq->self;

	if (kof_procscan_run(&rq_walk, &wres) != 0) {
		ksn_cache_end(&cache, rq->opt);
		fprintf(stderr, "cannot walk the process table (%d)\n", wres.err);
		return KOF_ERR_OPEN;
	}
	ksn_cache_save(&cache);

	printf("\n--- processes ---\n");
	printf("walked    %llu process(es)", (unsigned long long)wres.procs);
	if (wres.refused)
		printf(", %llu refused", (unsigned long long)wres.refused);
	printf("\n");
	printf("regions   %llu, %.2f MB read out of them\n",
	       (unsigned long long)wres.regions, (double)wres.bytes / 1048576.0);
	printf("modules   %llu scanned, %llu clean from cache",
	       (unsigned long long)p.files_scanned,
	       (unsigned long long)p.files_cached);
	/*
	 * COUNTED APART FROM THE CLEAN ONES. Both skipped a scan, but one of
	 * them produced a FINDING out of the cache, and a reader totalling
	 * "served from cache" against "scanned" would otherwise have no way to
	 * see that some of this run's verdicts were remembered rather than
	 * reached.
	 */
	if (p.files_scanned + p.files_cached)
		printf("  (%.1f%% saved)",
		       (double)p.files_cached * 100.0 /
		       (double)(p.files_scanned + p.files_cached));
	printf("\n");
	printf("unbacked  %llu chunk(s), %.2f MB\n",
	       (unsigned long long)p.chunks,
	       (double)p.chunk_bytes / 1048576.0);
	/*
	 * Only when there were any. A zero here would read as "checked and
	 * none", and on a platform whose walk does not compare modules at all
	 * it would be claiming a check that never ran - see wdiff.h, which is
	 * Windows only.
	 */
	if (p.patches)
		printf("modified  %llu run(s) in loaded module(s), %llu byte(s)\n",
		       (unsigned long long)p.patches,
		       (unsigned long long)p.patch_bytes);
	/*
	 * WHAT THE COLLECTOR HAS TO SAY THAT THE FOUR NUMBERS CANNOT.
	 *
	 * Optional and empty on a collector with nothing extra, so this prints
	 * nothing rather than an empty heading. It is where a count of modules
	 * that could NOT be compared appears - a number that existed and
	 * reached nobody until there was a line for it.
	 */
	if (wres.note[0])
		printf("%s\n", wres.note);
	/* The scanner itself, which the routine did not scan: said, never silent. */
	if (wres.self_procs || wres.self_files)
		printf("self      %llu process(es), %llu mapped file(s) not scanned: the scanner itself\n",
		       (unsigned long long)wres.self_procs, (unsigned long long)wres.self_files);
	ksn_cache_line(&cache);
	ksn_cache_end(&cache, rq->opt);
	return 0;
}
