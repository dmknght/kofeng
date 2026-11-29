/*
 * ca_wwalk - the Windows walk (libkoforbit/grille/wwalk.c) over a FAKE collector: the kofw_plist / kofw_pmem / kofw_diff
 * functions it calls are defined here, so the walk runs on tables and not on a live process.
 *
 *   CA-W1     two adjacent wanted regions of different allocations: the second closes the first one's span and is
 *             put back; it must be counted ONCE in the walk's stats (it was counted twice) and announced once
 *   self      the walk no longer drops the calling process on its own (KOFW_PF_SELF): the routine decides that,
 *             by pid and start time (kof_procscan_req.self)
 *
 * Windows only (wwalk.c includes windows.h): built with the cross compiler and run under wine for the report of ca2;
 * on POSIX it says so and passes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
int main(void);
int main(void)
{
	printf("ca_wwalk: a Windows walk - nothing to test here\n");
	return 0;
}
#else

#include <windows.h>

#include "kofwalk.h"
#include "wproc.h"
#include "wdiff.h"
#include <genotype/image/pe_unmap.h>

static int fails, checks;

static void ok(int cond, const char *what)
{
	checks++;
	if (!cond) {
		fails++;
		printf("  FAIL %s\n", what);
	}
}

/* ---- the fake collector ------------------------------------------------------------------------------- */

static int plist_at, region_at, as_self;
static struct kofw_proc fake_proc;

struct kofw_pcache *kofw_pcache_open(void) { return NULL; }
void kofw_pcache_close(struct kofw_pcache *c) { (void)c; }
struct kofw_diff_cache *kofw_diff_cache_open(uint32_t max_files) { (void)max_files; return NULL; }
void kofw_diff_cache_close(struct kofw_diff_cache *c) { (void)c; }
void kofw_diff_cache_stats(const struct kofw_diff_cache *c, uint32_t *held, uint64_t *asked, uint64_t *parsed)
{
	(void)c;
	if (held) *held = 0;
	if (asked) *asked = 0;
	if (parsed) *parsed = 0;
}
int kofw_diff_module(struct kofw_pmem *m, const struct kofw_module *md, const struct kofw_diff_range *ranges,
		     uint32_t n_ranges, struct kofw_diff_cache *cache, const struct kofw_diff_option *opt, kofw_diff_cb cb,
		     void *user, struct kofw_diff_stat *st)
{
	(void)m; (void)md; (void)ranges; (void)n_ranges; (void)cache; (void)opt; (void)cb; (void)user; (void)st;
	return 0;
}

struct kofw_plist { int dummy; };
static struct kofw_plist the_list;

struct kofw_plist *kofw_plist_open(const struct kofw_plist_option *o, int *err)
{
	(void)o;
	if (err) *err = 0;
	plist_at = 0;
	return &the_list;
}

int kofw_plist_next(struct kofw_plist *l, struct kofw_proc *out)
{
	(void)l;
	if (plist_at++ > 0)
		return 0;
	memset(out, 0, sizeof *out);
	out->pid = as_self ? (uint32_t)GetCurrentProcessId() : 1234u;
	out->create_time = 77;
	out->flags = as_self ? KOFW_PF_SELF : 0;      /* the walk must not decide on this any more */
	out->image = "C:\\fake.exe";
	out->cmdline = "fake";
	fake_proc = *out;
	return 1;
}

void kofw_plist_close(struct kofw_plist *l) { (void)l; }

struct kofw_pmem { int dummy; };
static struct kofw_pmem the_mem;

struct kofw_pmem *kofw_pmem_open(uint32_t pid, uint64_t create_time, const struct kofw_pmem_option *o, int *err)
{
	(void)pid; (void)create_time; (void)o;
	if (err) *err = 0;
	region_at = 0;
	return &the_mem;
}

const struct kofw_proc *kofw_pmem_proc(const struct kofw_pmem *m) { (void)m; return &fake_proc; }
int kofw_pmem_next_module(struct kofw_pmem *m, struct kofw_module *out) { (void)m; (void)out; return 0; }
uint64_t kofw_pmem_module_size(struct kofw_pmem *m, uint64_t base) { (void)m; (void)base; return 0; }
uint32_t kofw_pmem_threads(struct kofw_pmem *m, struct kofw_thread *out, uint32_t max)
{
	(void)m; (void)out; (void)max;
	return 0;
}

/* Two executable private regions, adjacent, of two allocations: the second one splits the first one's span. */
int kofw_pmem_next_region(struct kofw_pmem *m, struct kofw_region *out)
{
	(void)m;
	if (region_at >= 2)
		return 0;
	memset(out, 0, sizeof *out);
	out->base = region_at == 0 ? 0x10000 : 0x20000;
	out->size = 0x1000;
	out->alloc_base = out->base;
	out->flags = KOFW_RGF_EXEC | KOFW_RGF_UNBACKED;
	out->use = KOFW_USE_CODE;
	out->path = "";
	region_at++;
	return 1;
}

size_t kofw_pmem_read(struct kofw_pmem *m, uint64_t addr, void *buf, size_t n)
{
	(void)m; (void)addr;
	memset(buf, 0x90, n);
	return n;
}

void kofw_pmem_close(struct kofw_pmem *m) { (void)m; }

int kgenome_pe_unmap(kof_buf img, uint64_t mapped_at, uint64_t preferred_base, uint64_t cap, uint8_t **out,
		     uint64_t *out_len, struct kgenome_pe_unmap_info *info)
{
	(void)img; (void)mapped_at; (void)preferred_base; (void)cap; (void)out; (void)out_len; (void)info;
	return 0;
}

static void walk(int want_regions, int self)
{
	struct kof_walk_option o;
	struct kof_walk_api *w;
	struct kof_proc_build b;
	struct kof_walk_item it;
	uint64_t procs = 0, refused = 0, regions = 0, bytes = 0;
	int err = 0, announced = 0, chunks = 0, got;

	as_self = self;
	memset(&o, 0, sizeof o);
	o.want_regions = want_regions;
	w = kof_walk_open(&o, &err);
	ok(w != NULL, "the walk opens over the fake collector");
	if (!w)
		return;
	got = w->next_proc(w->self, &b);
	ok(got == 1, self ? "the calling process is handed over: self is the routine's to skip, not the walk's"
			  : "a process is handed over");
	while (got && w->next_item(w->self, &it)) {
		if (it.kind == KOF_WALK_REGION)
			announced++;
		else if (it.kind == KOF_WALK_BYTES)
			chunks++;
	}
	w->stats(w->self, &procs, &refused, &regions, &bytes);
	printf("  want_regions=%d: regions %llu, announced %d, byte runs %d\n", want_regions, (unsigned long long)regions,
	       announced, chunks);
	ok(regions == 2, "CA-W1: two regions are counted as two (a region put back by the span split is not counted again)");
	ok(!want_regions || announced == 2, "each region is announced once");
	ok(chunks == 2, "each span is handed out once");
	w->close(w->self);
}

int main(void)
{
	walk(0, 0);
	walk(1, 0);
	walk(0, 1);
	printf("\nca_wwalk: %d/%d checks passed\n", checks - fails, checks);
	return fails ? 1 : 0;
}

#endif /* _WIN32 */
