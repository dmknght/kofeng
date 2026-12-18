/*
 * emu_mem.c - the emulated address space: pages, mappings, and the byte-wise reads and writes every other file goes through.
 * Part of the interpreter; see emu_interp.c and emu_private.h.
 */
#define _POSIX_C_SOURCE 199309L

#include "emu_private.h"
#include "emu_win_private.h"
#include "emu_sig_private.h"
#include "emu_obs_private.h"


static uint32_t page_hash(uint64_t pn)
{
	pn ^= pn >> 33; pn *= 0xff51afd7ed558ccdull;
	pn ^= pn >> 29; pn *= 0xc4ceb9fe1a85ec53ull;
	return (uint32_t)(pn ^ (pn >> 32));
}

/*
 * Ask the caller's allowance for `bytes` the machine is about to take (cfg.account).
 * 1 when there is no allowance to ask or it agrees; 0 when it refuses, and the
 * machine says so - KGENOME_EMU_HIT_MEM - because what it then does not make is
 * a part of the answer.
 */
int kgenome_emu_acct(struct kgenome_emu *e, uint64_t bytes)
{
	if (!e->account)
		return 1;
	/*
	 * A CACHE GIVES WAY TO EVIDENCE. What the instruction cache grew into is speed; what is asked
	 * for here is a page, a snapshot or a list the answer is made of. Refused, the cache goes back
	 * to its first size and stops growing (kgenome_emu_icache_shrink), and the ask is made once
	 * more: the run is slower, never poorer.
	 */
	if (!e->account(e->account_user, (int64_t)bytes) &&
	    !(kgenome_emu_icache_shrink(e) && e->account(e->account_user, (int64_t)bytes))) {
		e->hit |= KGENOME_EMU_HIT_MEM;
		return 0;
	}
	e->acct += bytes;
	return 1;
}

/* One private page's worth of what the caller granted, asking for the next chunk when it
 * is spent: a run takes a dozen pages and is charged for a dozen, not for the most it
 * may own. */
static int page_credit_take(struct kgenome_emu *e)
{
	if (!e->account)
		return 1;
	if (e->page_credit < KGENOME_EMU_PAGE) {
		if (!kgenome_emu_acct(e, (uint64_t)KGENOME_EMU_GRANT_PAGES * KGENOME_EMU_PAGE))
			return 0;
		e->page_credit += (uint64_t)KGENOME_EMU_GRANT_PAGES * KGENOME_EMU_PAGE;
	}
	e->page_credit -= KGENOME_EMU_PAGE;
	return 1;
}

/* The first store to a page forked from a template, or borrowed from the caller's bytes,
 * takes its own copy. */
int kgenome_emu_page_own(struct kgenome_emu *e, struct kgenome_emu_page *p)
{
	uint8_t *d;

	if (!p->shared)
		return 1;
	if (!page_credit_take(e))
		return 0;
	d = malloc(KGENOME_EMU_PAGE);
	if (!d) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "page copy not allocated");
		return 0;
	}
	memcpy(d, p->data, KGENOME_EMU_PAGE);
	p->data = d;
	p->shared = 0;
	return 1;
}

static struct kgenome_emu_page *vma_commit(struct kgenome_emu *e, uint64_t base);

struct kgenome_emu_page *kgenome_emu_page_find(struct kgenome_emu *e, uint64_t va)
{
	uint64_t base = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint32_t i = page_hash(base) & e->tab_mask, n = 0;

	if (!base)
		return NULL;          /* page zero is never mapped: a NULL deref
				       * has to fault rather than read zeroes */
	while (n++ <= e->tab_mask) {
		struct kgenome_emu_page *p = &e->tab[i];

		if (!p->va)
			return vma_commit(e, base);
		if (p->va == base)
			return p;
		i = (i + 1u) & e->tab_mask;
	}
	return NULL;
}

struct kgenome_emu_page *kgenome_emu_page_add(struct kgenome_emu *e, uint64_t base, unsigned prot)
{
	uint32_t i, n = 0;

	if (e->n_pages >= e->max_pages || !base)
		return NULL;
	i = page_hash(base) & e->tab_mask;
	while (n++ <= e->tab_mask) {
		struct kgenome_emu_page *p = &e->tab[i];

		if (p->va == base)
			return p;
		if (!p->va) {
			if (!page_credit_take(e))
				return NULL;
			p->data = calloc(1, KGENOME_EMU_PAGE);
			if (!p->data) {
				KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "page not allocated");
				return NULL;
			}
			p->va = base;
			p->prot = prot;
			e->n_pages++;
			free(e->sorted);
			e->sorted = NULL;
			return p;
		}
		i = (i + 1u) & e->tab_mask;
	}
	return NULL;
}

/*
 * A page that holds nothing yet, WITHOUT ALLOCATING IT: it points at one
 * read-only page of zeroes and is marked shared, so the first store takes its
 * own copy (page_own) exactly as a page forked from a template does.
 *
 * WHY. The Windows environment maps every modelled library as a span of
 * K32_SPAN bytes of which a few pages hold the export directory and the stubs;
 * the rest is zero, because a loader that walks an image the header declares
 * reads around it. MEASURED (callgrind, a 6.6 KB PE): those zero pages were
 * 12.3 of the 23.7 million instructions of the whole scan, every run, and no
 * run touches more than a handful of them. Only kgenome_emu_map uses this - a page
 * that is about to be filled is page_add - so every other writer still sees
 * a private page.
 */
static const uint8_t zero_page[KGENOME_EMU_PAGE];

struct kgenome_emu_page *kgenome_emu_page_add_zero(struct kgenome_emu *e, uint64_t base,
				  unsigned prot)
{
	uint32_t i, n = 0;

	if (e->n_pages >= e->max_pages || !base)
		return NULL;
	i = page_hash(base) & e->tab_mask;
	while (n++ <= e->tab_mask) {
		struct kgenome_emu_page *p = &e->tab[i];

		if (p->va == base)
			return p;
		if (!p->va) {
			p->data = (uint8_t *)(uintptr_t)zero_page;
			p->shared = 1;
			p->va = base;
			p->prot = prot;
			e->n_pages++;
			free(e->sorted);
			e->sorted = NULL;
			return p;
		}
		i = (i + 1u) & e->tab_mask;
	}
	return NULL;
}

/*
 * A page whose bytes are the CALLER'S, borrowed: it points at `src` and is marked
 * shared, so the first store takes a private copy exactly as a forked page does.
 * For an image that is mapped from bytes the caller keeps for as long as the
 * machine lives (the object being run): a page nobody stores to costs a table
 * slot instead of 4 KiB. An existing page is returned as it is - the caller then
 * copies into it the ordinary way.
 */
struct kgenome_emu_page *kgenome_emu_page_add_borrow(struct kgenome_emu *e, uint64_t base,
				  unsigned prot, const uint8_t *src)
{
	uint32_t i, n = 0;

	if (e->n_pages >= e->max_pages || !base)
		return NULL;
	i = page_hash(base) & e->tab_mask;
	while (n++ <= e->tab_mask) {
		struct kgenome_emu_page *p = &e->tab[i];

		if (p->va == base)
			return p;
		if (!p->va) {
			p->data = (uint8_t *)(uintptr_t)src;
			p->shared = 1;
			p->va = base;
			p->prot = prot;
			e->n_pages++;
			free(e->sorted);
			e->sorted = NULL;
			return p;
		}
		i = (i + 1u) & e->tab_mask;
	}
	return NULL;
}

/* Record a mapping without committing any of it: the record alone (mem_protect re-records ranges through this, which
 * is not an allocation); kgenome_emu_vma_add is it observed. */
static int vma_record(struct kgenome_emu *e, uint64_t base, uint64_t len, uint64_t off, unsigned prot, int backed)
{
	struct vma *v;

	/*
	 * A ceiling on the number of live mappings, not on their size.
	 *
	 * mmap is the one call a guest can make in a loop that costs the HOST
	 * memory without costing the guest a page: a reservation commits
	 * nothing, so a loop of them grows this list and nothing else stops it.
	 * Real programs use tens; a Go runtime reserving its arenas uses a few
	 * hundred.
	 */
	if (e->n_vma >= (e->max_pages > KGENOME_EMU_MAX_VMA ? e->max_pages : KGENOME_EMU_MAX_VMA)) {
		/* the page budget is what a mapping may eventually cost, so it scales this bound;
		 * past it the guest is told no, and so is the caller */
		e->hit |= KGENOME_EMU_HIT_VMA;
		return 0;
	}
	if (e->n_vma == e->max_vma) {
		uint32_t m = e->max_vma ? e->max_vma * 2u : 8u;
		struct vma *t = realloc(e->vma, (size_t)m * sizeof *t);

		if (!t) {
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_MEM, "mapping table not grown");
			return 0;
		}
		e->vma = t;
		e->max_vma = m;
	}
	v = &e->vma[e->n_vma++];
	v->base = base; v->len = len; v->off = off;
	v->prot = prot; v->backed = backed; v->dead = 0;
	v->alloc = e->n_vma;                    /* an allocation of its own until a protect says whose it is */
	if (e->lay)
		kgenome_emu_lay_vma(e);         /* a forced run's labels are decided again (emu_layer.c) */
	kgenome_emu_obs_remap(e);               /* and so is the region the observer last saw code in (emu_obs.c) */
	return 1;
}

int kgenome_emu_vma_add(struct kgenome_emu *e, uint64_t base, uint64_t len, uint64_t off, unsigned prot, int backed)
{
	if (!vma_record(e, base, len, off, prot, backed))
		return 0;
	if (e->ob.o.fn)
		kgenome_emu_obs_mem(e, KGENOME_EMU_OBS_MEM_ALLOC, base, len, prot, e->n_vma,
				    backed ? KGENOME_EMU_OBS_M_FILE : 0u);
	return 1;
}

/* The latest record that covers va (a later record is what the address means now), -1 when none. */
int kgenome_emu_vma_at(const struct kgenome_emu *e, uint64_t va)
{
	uint32_t i = e->n_vma;

	while (i--)
		if (va >= e->vma[i].base && va - e->vma[i].base < e->vma[i].len)
			return (int)i;
	return -1;
}

void kgenome_emu_mem_unmapped(struct kgenome_emu *e, uint64_t va, uint64_t len)
{
	if (e->ob.o.fn)
		kgenome_emu_obs_mem(e, KGENOME_EMU_OBS_MEM_FREE, va, len, 0, 0, 0);
	if (e->lay)
		kgenome_emu_lay_unmap(e, va, len);      /* a forced run's labels: the allocation is gone */
	kgenome_emu_obs_remap(e);
}

/*
 * Turn one page of a recorded mapping into a real one. Later mappings win, so
 * the search runs backwards: a MAP_FIXED over part of an earlier range is what
 * that address means now.
 */
static struct kgenome_emu_page *vma_commit(struct kgenome_emu *e, uint64_t base)
{
	uint32_t k = e->n_vma;

	while (k--) {
		struct vma *v = &e->vma[k];
		struct kgenome_emu_page *p;

		if (base < v->base || base - v->base >= v->len)
			continue;
		p = kgenome_emu_page_add(e, base, v->prot);
		if (!p)
			return NULL;
		if (v->backed && e->self) {
			uint64_t o = v->off + (base - v->base);
			uint64_t n = o < e->self_n ? e->self_n - o : 0;

			if (n > KGENOME_EMU_PAGE)
				n = KGENOME_EMU_PAGE;
			if (n)
				memcpy(p->data, e->self + o, (size_t)n);
		}
		return p;
	}
	return NULL;
}

/*
 * mprotect / VirtualProtect: the permission of a range changes at once, for the pages that exist and for the ones
 * that do not yet.
 *
 * A mapping not yet committed is a record (vma), and a page is made from the LATEST record that covers it, so the
 * range is recorded again, clipped to each earlier record it overlaps and carrying that record's file offset, with
 * the new permission. The pages already made take it directly; the table is walked once, not the range, so a
 * reservation of any length costs the same. The fetch memo is dropped: the page it names may have lost X.
 */
int kgenome_emu_mem_protect(struct kgenome_emu *e, uint64_t va, uint64_t len, unsigned prot)
{
	uint64_t lo = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint64_t hi = (va + len + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint32_t k, n0 = e->n_vma, i, fl = 0;
	int ok = 1;

	if (hi <= lo)
		return 1;
	for (k = 0; k < n0; k++) {
		struct vma v = e->vma[k];
		uint64_t s = v.base > lo ? v.base : lo;
		uint64_t t = v.base + v.len < hi ? v.base + v.len : hi;

		if (!v.dead && s < t) {
			if (vma_record(e, s, t - s, v.off + (s - v.base), prot, v.backed))
				e->vma[e->n_vma - 1u].alloc = v.alloc;  /* the same allocation, with another permission */
			else
				ok = 0;
			fl |= !(v.prot & KGENOME_EMU_X) ? KGENOME_EMU_OBS_M_EXEC_NOW : 0u;
		}
	}
	for (i = 0; i <= e->tab_mask; i++)
		if (e->tab[i].va && e->tab[i].va >= lo && e->tab[i].va < hi) {
			fl |= (!(e->tab[i].prot & KGENOME_EMU_X) ? KGENOME_EMU_OBS_M_EXEC_NOW : 0u) |
			      (e->tab[i].gwritten ? KGENOME_EMU_OBS_M_WRITTEN_BEFORE : 0u);
			e->tab[i].prot = prot;
		}
	e->fetch_page = ~(uint64_t)0;
	kgenome_emu_obs_remap(e);
	if (e->ob.o.fn)
		kgenome_emu_obs_mem(e, KGENOME_EMU_OBS_MEM_PROTECT, va, len, prot, 0,
				    (prot & KGENOME_EMU_X) ? fl : fl & ~KGENOME_EMU_OBS_M_EXEC_NOW);
	return ok;
}

/*
 * page_find with a one-entry memo of the last non-NULL result.
 *
 * mem_rd/mem_wr resolve one byte at a time, and consecutive bytes share a page
 * except at a boundary, so the memo answers all but the first byte of an
 * access without hashing. It never memoises a miss - see the note on
 * cache_page - so a base that is unmapped now and filled later still resolves
 * through page_find, and the per-byte straddle behaviour is unchanged: every
 * byte still resolves its own page independently, just more cheaply.
 */

/*
 * Every read and write goes through these, one byte at a time.
 *
 * A byte at a time because an access may straddle a page boundary and the two
 * pages need not be adjacent in the table - and because a straddling access
 * that half succeeds is the bug this design exists to make impossible. The
 * per-byte page resolution goes through page_lookup so that a within-page run
 * costs one hash rather than one per byte.
 */
/* A data access the protector's code made into the program's code (struct kgenome_emu_guard). */
static void guard_site(struct kgenome_emu *e, uint64_t va)
{
	struct kgenome_emu_guard *g = &e->gd;

	if (!kgenome_emu_libcmp_guarded(e))
		return;                 /* the i386 dumper's guard is not installed yet */
	if (g->n_site && va >= g->site[g->n_site - 1u] && va - g->site[g->n_site - 1u] < 6u)
		return;                 /* the same call site, written a byte or a word at a time */
	if (g->n_site == g->cap_site) {
		const uint32_t m = g->cap_site ? g->cap_site * 2u : 64u;
		uint64_t *n;

		if (m < g->cap_site || !kgenome_emu_acct(e, (uint64_t)(m - g->cap_site) * sizeof *g->site)) {
			g->list = 0;    /* refused and said (KGENOME_EMU_HIT_MEM): nothing more is kept */
			return;
		}
		n = realloc(g->site, (size_t)m * sizeof *n);
		if (!n) {
			e->hit |= KGENOME_EMU_HIT_MEM;
			g->list = 0;
			return;
		}
		g->site = n;
		g->cap_site = m;
	}
	g->site[g->n_site++] = va;
}

static void guard_note(struct kgenome_emu *e, uint64_t va)
{
	if (e->running && va >= e->gd.lo && va < e->gd.hi && e->rip >= e->gd.hi && e->rip < e->gd.img_hi) {
		e->gd.prev = e->gd.last;
		e->gd.last = va;
		e->gd.n++;
		if (e->gd.list)
			guard_site(e, va);
	}
}

int kgenome_emu_mem_rd(struct kgenome_emu *e, uint64_t va, void *dst, unsigned n)
{
	uint8_t *d = dst;
	unsigned i;

	if (e->ob.active && n)
		kgenome_emu_obs_call_read(e, va, n);
	if (e->gd.on)
		guard_note(e, va);
	if (e->lc.tb)
		kgenome_emu_libcmp_mem(e, va, n, 0);   /* the compressed variant's text-base watch: emu_libcmp.c */

	/*
	 * A READ THROUGH A NULL POINTER IS ZERO, NOT THE END OF THE RUN.
	 *
	 * On Windows it faults and the process dies. Here the process dying is
	 * the thing to avoid: what the run is FOR is the plaintext the guest
	 * writes, and a guest that took a null from something this environment
	 * could not answer - a function in a library whose export list is
	 * empty, a handle it never got - then reads a field off it, and the
	 * run used to end there with the payload still encrypted. Measured on
	 * an MPRESS sample: `read at 0x14`, one field off a null pointer, at
	 * 16477255 instructions.
	 *
	 * READS ONLY. Execution at zero is still a fault and still means
	 * "called an import this environment does not have"; a write is still
	 * a fault, because a write that goes nowhere loses the very bytes this
	 * exists to collect. The two cases stay apart from this one.
	 *
	 * Only the first page, and only where the guest mapped nothing: a guest
	 * that genuinely mapped page zero is reading its own memory.
	 */
	/* Only a machine made with cfg.null_read_zero (the unpack and diagnose runs) answers zeros; any other faults, as a process does. A guest that armed a
	 * handler gets the fault in every machine (kgenome_emu_win_exc_armed). Row EMU-B7 pins both halves. */
	if (e->null_zero && va < KGENOME_EMU_PAGE && (uint64_t)n <= KGENOME_EMU_PAGE - va &&
	    !kgenome_emu_page_lookup(e, va) && !kgenome_emu_win_exc_armed(e) &&
	    !kgenome_emu_sig_armed(e, KGENOME_EMU_SIGSEGV)) {
		e->null_reads++;
		memset(d, 0, n);
		return 1;
	}

	/*
	 * READS INTO A LIBRARY IMAGE, COUNTED ONLY WHEN ASKED FOR.
	 *
	 * "It called nothing" and "it walked the export table and found
	 * nothing" look identical from a stop reason and mean opposite things:
	 * the first says the environment's function list is beside the point,
	 * the second says exactly which name is missing. Counting the reads
	 * separates them.
	 *
	 * Behind a flag because this is the hottest path in the interpreter and
	 * eight range tests per byte would be measurable; with the flag clear
	 * it is one predictable branch.
	 */
	if (e->count_mod_reads) {
		unsigned m;

		for (m = 0; m < KGENOME_EMU_WIN_MOD_COUNT; m++) {
			uint64_t b = e->win_mod_base[m];

			if (b && va >= b && va < b + (256u * KGENOME_EMU_PAGE)) {
				e->mod_reads[m]++;
				break;
			}
		}
	}

	/* KNOWN DEFECT EMU-READ-NOPERM (2026-12-18, M) [sev L]: a read checks that the page exists, never its read permission.
	 * Trigger: a page mprotect'ed PROT_NONE or VirtualProtect'ed/allocated PAGE_NOACCESS after it was written (a guard-page probe).
	 * Effect: the read answers the bytes where a process faults; an anti-emulation test that expects the fault sees an emulator.
	 * Reproducer: tests/lib/genome/emu_rmw.c (KM_CHECK EMU-READ-NOPERM). Fix: a page with no R, W or X faults a read (x86 reads any
	 * page with one of them, so only the empty mask), measured on the hot path first. */
	for (i = 0; i < n; i++) {
		struct kgenome_emu_page *p = kgenome_emu_page_lookup(e, va + i);

		if (!p) {
			e->fault_va = va + i;
			memcpy(e->fault_kind, "read", 5);
			return 0;
		}
		d[i] = p->data[(va + i) & (KGENOME_EMU_PAGE - 1u)];
	}
	return 1;
}

/*
 * A STORE IS ALL OR NOTHING.
 *
 * Every page of [va, va+n) must be there, writable and the guest's own before the first byte is stored: a store
 * across a page end into an unmapped or read-only page faults and leaves the first page as it was (the machine
 * stops with that page half written otherwise, and a handler that retries sees a value nobody stored). The fault
 * names the first byte that cannot be written, which is what the hardware reports. `need` is the permission the
 * writer must have: W for the guest, nothing for the host (the loader writes a header, a slot, a patched byte into
 * pages the guest itself may not write).
 */
static int mem_wr_ok(struct kgenome_emu *e, uint64_t va, unsigned n, unsigned need)
{
	uint64_t at = va, end = va + n;

	while (at < end) {
		struct kgenome_emu_page *p = kgenome_emu_page_lookup(e, at);

		if (!p || (p->prot & need) != need || (p->shared && !kgenome_emu_page_own(e, p))) {
			e->fault_va = at;
			memcpy(e->fault_kind, "write", 6);
			return 0;
		}
		at = (at | (KGENOME_EMU_PAGE - 1u)) + 1u;
	}
	return 1;
}

static int mem_write_from(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n, unsigned need, int traced);

/*
 * A copy the guest asked the system to make (RtlMoveMemory, WriteProcessMemory, process_vm_writev), inside its own process: the bytes are
 * read, then written as the system writes them - no permission asked of the destination page (the kernel writes a read-only page of its
 * own process), the pages marked as the guest's writes (the written set, the hop). Backwards when the ranges overlap upward, like memmove.
 * Stops at the first byte that cannot be read or written and says how many were copied. The bound is the memory the run holds: an
 * unmapped page ends it. The copy is said ONCE, by MEM_COPY (kgenome_emu_obs_copy): its writes do not go to the store trace,
 * which said every copy a second time and spent a range per 4 KiB chunk of a backward one (owner, 2026-12-16). Everything else
 * a write does (pages, marks, watches, the call's record of what it wrote) happens as for any write.
 */
uint64_t kgenome_emu_mem_copy(struct kgenome_emu *e, uint64_t dst, uint64_t src, uint64_t n)
{
	enum { COPY_CHUNK = 4096 };
	uint8_t buf[COPY_CHUNK];
	const int back = dst > src && dst - src < n;
	uint64_t done = 0;

	while (done < n) {
		const unsigned m = (unsigned)(n - done < COPY_CHUNK ? n - done : COPY_CHUNK);
		const uint64_t off = back ? n - done - m : done, from = src + off;

		if (!kgenome_emu_mem_rd(e, from, buf, m) || !mem_write_from(e, dst + off, buf, m, 0u, 0))
			break;
		done += m;
	}
	if (done && e->ob.o.fn) {
		/* A backward copy that stopped early finished the suffix, not the prefix. */
		const uint64_t start = back ? n - done : 0;

		kgenome_emu_obs_copy(e, src + start, dst + start, done);
	}
	return done;
}

int kgenome_emu_mem_wr(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n)
{
	return kgenome_emu_mem_wr_as(e, va, src, n, KGENOME_EMU_W);
}

int kgenome_emu_mem_wr_as(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n, unsigned need)
{
	return mem_write_from(e, va, src, n, need, 1);
}

static int mem_write_from(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n, unsigned need, int traced)
{
	const uint8_t *s = src;
	unsigned i;

	if (e->gd.on)
		guard_note(e, va);
	if (e->lc.tb)
		kgenome_emu_libcmp_mem(e, va, n, 1);
	if (!mem_wr_ok(e, va, n, need))
		return 0;

	for (i = 0; i < n; i++) {
		struct kgenome_emu_page *p = kgenome_emu_page_lookup(e, va + i);
		int same;       /* the byte is the byte already there: no progress (see the line credit below) */

		if (!p) {
			e->fault_va = va + i;
			if (traced && e->running && e->ob.wr_left && i)
				kgenome_emu_obs_store(e, va, i);
			memcpy(e->fault_kind, "write", 6);
			return 0;
		}
		{
			uint32_t po = (uint32_t)((va + i) &
						 (KGENOME_EMU_PAGE - 1u));

			if (p->shared && !kgenome_emu_page_own(e, p)) {
				e->fault_va = va + i;
				if (traced && e->running && e->ob.wr_left && i)
					kgenome_emu_obs_store(e, va, i);
				memcpy(e->fault_kind, "write", 6);
				return 0;
			}
			same = p->data[po] == s[i];
			p->data[po] = s[i];
			if (po + 1u > p->wr_hi)
				p->wr_hi = (uint16_t)(po + 1u);
		}
		/* The first write to a page is the unit of progress: see
		 * KGENOME_EMU_IDLE. Recorded here, where it happens, so nothing
		 * else has to remember to. */
		if (!p->written) {
			e->last_new_page = e->insn;
			e->idle_credit = 0;
			/* a page written for the first time joins the written list: a walk
			 * made earlier is stale */
			if (e->sorted) {
				free(e->sorted);
				e->sorted = NULL;
			}
		} else if (e->running && e->idle_credit < KGENOME_EMU_IDLE_CREDIT_MAX) {
			/*
			 * A STORE TO A NEW CACHE LINE OF A PAGE ALREADY WRITTEN
			 * IS PROGRESS TOO, within a credit.
			 *
			 * "No new page for KGENOME_EMU_IDLE instructions" cut a
			 * stub that was still working: the call-operand
			 * unfilter that ends a UPX 5 x64 stub sweeps 2.6 MB of
			 * the decompressed code, reading all of it and
			 * patching a few bytes per call site - all on pages
			 * the decompressor had already written. Measured on
			 * four such samples: stalled at 18-25 million
			 * instructions with the jump to the entry point still
			 * to come.
			 *
			 * A spin loop touches one line and so earns one credit,
			 * the stack is not counted, and credits are bounded and
			 * restored only by a genuinely new page, so a guest
			 * that sweeps a buffer for ever is still stopped - by
			 * the credit and then by the same ceiling as before.
			 *
			 * A store of the byte already there changes nothing and
			 * earns nothing: pe300/045.bin spins a keystream loop
			 * whose stores are no-ops (3,357,492 bytes written, 235
			 * differ) and its credits kept it running to 289 M of the
			 * 2.08 G budget (agent-reported, emu_unpack_report.md).
			 */
			uint64_t sp = e->gpr[KGENOME_EMU_RSP];
			uint64_t dsp = va > sp ? va - sp : sp - va;
			uint64_t line = va >> 6;

			if (!same && dsp > (64u << 10) && line != e->last_wr_line) {
				e->last_wr_line = line;
				e->idle_credit++;
				e->last_new_page = e->insn;
			}
		}
		p->written = 1;
		/* Only while the guest is the one running - see `gwritten`. */
		if (e->running) {
			p->gwritten = 1;
			if (e->lay)
				kgenome_emu_lay_wr(e, va + i);   /* a forced run's byte marks (emu_layer.c) */
		}
		/*
		 * A WRITE INTO CIPHERTEXT IS THE MOMENT THE PROGRAM APPEARS.
		 *
		 * A protector's loader decrypts the program's own sections in
		 * place, so the first write into one of them is the only signal
		 * that does not depend on guessing where it will jump
		 * afterwards. themida-dumper watches exactly this from outside
		 * the process - it fingerprints the encrypted sections and
		 * polls them for change - and this is the same test made from
		 * inside, where it costs a range check instead of a poll. See
		 * THIRD-PARTY.md.
		 *
		 * The image is taken ONCE, at the first such write, and the run
		 * carries on: a loader decrypts several sections and stopping at
		 * the first would take the image before the rest exist. The
		 * snapshot is of the whole image because a section decrypted
		 * alone is not a program.
		 */
		if (e->n_wwatch && !e->wwatch_hit &&
		    kgenome_emu_wrange_has(e->wwatch, e->n_wwatch, va + i))
			e->wwatch_hit = 1;
		if (e->watch_on && va + i == e->watch_va &&
		    e->watch_n < KGENOME_EMU_WATCH_MAX) {
			e->watch_rip[e->watch_n] = e->rip;
			e->watch_val[e->watch_n] = s[i];
			e->watch_n++;
		}
	}
	if (traced && e->running && e->ob.wr_left && n)
		kgenome_emu_obs_store(e, va, n);
	if (e->ob.active && n)
		kgenome_emu_obs_call_wrote(e, va, n);
	return 1;
}
