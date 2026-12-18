/*
 * emu_api.c - construction, the host-facing setters and getters, the watches and the snapshots. See emu.h.
 * Part of the interpreter; see emu_interp.c and emu_private.h.
 */
#define _POSIX_C_SOURCE 199309L

#include "emu_private.h"
#include "emu_sig_private.h"
#include "emu_obs_private.h"   /* kgenome_emu_env_page, which the observer asks too */
#include "emu_lin_private.h"   /* kgenome_emu_lin_free */

/* ---- construction --------------------------------------------------------- */

static uint32_t pow2_at_least(uint32_t n)
{
	uint32_t v = 16;

	while (v < n)
		v <<= 1;
	return v;
}

/*
 * THE INSTRUCTION CACHE'S MEMORY (struct kgenome_emu_icache): what `cap` records cost with their
 * index, made empty, and given back. The bytes are the caller's to charge; these only allocate.
 */
static uint64_t icache_bytes(uint32_t cap)
{
	return (uint64_t)cap * (sizeof(struct kgenome_emu_icache_rec) + 2u * sizeof(uint32_t));
}

/* Arena and index for `cap` records (a power of two), empty. 0, with `c` unchanged, when either
 * is not given. */
static int icache_alloc(struct kgenome_emu_icache *c, uint32_t cap)
{
	struct kgenome_emu_icache_rec *r = malloc((size_t)cap * sizeof *r);
	uint32_t *x = calloc((size_t)cap * 2u, sizeof *x);

	if (!r || !x) {
		free(r);
		free(x);
		return 0;
	}
	c->rec = r;
	c->idx = x;
	c->cap = cap;
	c->idx_mask = cap * 2u - 1u;
	c->used = 0;
	c->pred = 0;
	return 1;
}

static void icache_free(struct kgenome_emu_icache *c)
{
	free(c->rec);
	free(c->idx);
	c->rec = NULL;
	c->idx = NULL;
	c->cap = c->used = c->pred = c->idx_mask = 0;
	c->gen++;
}

/* What the cache now holds, in bytes (0 when it is off): the charge it carries. */
static uint64_t icache_held(const struct kgenome_emu *e)
{
	return e->ic.rec ? icache_bytes(e->ic.cap) : 0u;
}

/*
 * THE CACHE IS FULL (see struct kgenome_emu_icache): double it, keeping every record and indexing
 * them again, when the account allows and the bound is not reached; else empty it. Asked of the
 * caller's account quietly: a refusal is a cost the run does not pay, not evidence it loses, so it
 * sets no KGENOME_EMU_HIT_MEM.
 */
void kgenome_emu_icache_full(struct kgenome_emu *e)
{
	struct kgenome_emu_icache *c = &e->ic;
	const uint32_t cap = c->cap * 2u;
	const uint64_t more = icache_bytes(cap) - icache_bytes(c->cap);
	struct kgenome_emu_icache_rec *r;
	uint32_t *x, i;

	if (c->cap >= KGENOME_EMU_ICACHE_MAX || c->no_grow ||
	    (e->account && !e->account(e->account_user, (int64_t)more)))
		goto flush;
	r = realloc(c->rec, (size_t)cap * sizeof *r);
	if (r)
		c->rec = r;
	x = r ? calloc((size_t)cap * 2u, sizeof *x) : NULL;
	if (!x) {
		if (e->account)
			e->account(e->account_user, -(int64_t)more);
		goto flush;
	}
	if (e->account)
		e->acct += more;
	free(c->idx);
	c->idx = x;
	c->cap = cap;
	c->idx_mask = cap * 2u - 1u;
	for (i = 0; i < c->used; i++)
		if (c->rec[i].va)
			kgenome_emu_icache_index(c, c->rec[i].va, i);
	return;
flush:
	memset(c->idx, 0, ((size_t)c->idx_mask + 1u) * sizeof *c->idx);
	c->used = 0;
	c->pred = 0;
}

int kgenome_emu_icache_shrink(struct kgenome_emu *e)
{
	struct kgenome_emu_icache *c = &e->ic;
	uint64_t back;

	c->no_grow = 1;
	if (!c->rec || c->cap <= KGENOME_EMU_ICACHE)
		return 0;
	back = icache_bytes(c->cap) - icache_bytes(KGENOME_EMU_ICACHE);
	icache_free(c);
	/* The first size is made again from the bytes just given back; when even that fails the cache
	 * is off, which changes no result. */
	(void)icache_alloc(c, KGENOME_EMU_ICACHE);
	if (!c->rec)
		back += icache_bytes(KGENOME_EMU_ICACHE);
	if (e->account) {
		e->account(e->account_user, -(int64_t)back);
		e->acct -= back;
	}
	return 1;
}

uint64_t kgenome_emu_decodes(const struct kgenome_emu *e)
{
	return e ? e->ic.decodes : 0u;
}

struct kgenome_emu *kgenome_emu_new(const struct kgenome_emu_cfg *cfg)
{
	struct kgenome_emu *e = calloc(1, sizeof *e);
	uint64_t pages = cfg && cfg->max_pages ? cfg->max_pages : KGENOME_EMU_DEF_MAX_PAGES;

	if (!e)
		return NULL;
	if (pages > (1u << 22))
		pages = 1u << 22;
	e->max_pages = (uint32_t)pages;
	/* Lazily sized once, here, so the run loop never allocates. A failure
	 * is not fatal: the cache is an optimisation and the loop checks for
	 * it - see `ic`. */
	(void)icache_alloc(&e->ic, KGENOME_EMU_ICACHE);
	/* Twice the budget, so the table never passes half full and the probe
	 * chains stay short whatever the addresses look like. */
	/* KNOWN DEFECT EMU-PAGETAB-CEILING (2026-12-16, M) [sev M]: the table follows the CEILING (32768 pages -> 65536 slots, 3 MiB
	 * calloc), not the pages used, and mem_protect, emu_free and next_written walk every slot. Trigger: any emulated run. Effect: a few pages pay
	 * ~2.5M Ir (callgrind, samples/msfvenom-encr/x86_poly: protect 0.92M for ONE mprotect, free 0.92M, next_written 0.66M of a
	 * 6.55M-Ir route; 3959 insns cost 4.09M) plus the 3 MiB zeroing. Reproducer: kofexaminer --emu on that file.
	 * Fix: grow the table with n_pages (rehash at half full), keep max_pages as the bound; walk the VMA/page list, not slots. */
	e->tab_mask = pow2_at_least((uint32_t)pages * 2u) - 1u;
	e->tab = calloc((size_t)e->tab_mask + 1u, sizeof *e->tab);
	if (!e->tab) {
		icache_free(&e->ic);
		free(e);
		return NULL;
	}
	/*
	 * THE TABLE AND THE INSTRUCTION CACHE ARE CHARGED WHOLE, at creation: they are
	 * allocated once and their slots are spread by a hash, so the pages of them a
	 * run touches cannot be known in advance and the honest figure is the
	 * ceiling. (Virtual until touched; resident is what the run reaches.)
	 */
	if (cfg && cfg->account) {
		e->account = cfg->account;
		e->account_user = cfg->account_user;
		if (!kgenome_emu_acct(e, ((uint64_t)e->tab_mask + 1u) * sizeof *e->tab + icache_held(e))) {
			free(e->tab);
			icache_free(&e->ic);
			free(e);
			return NULL;
		}
	}
	/* Not a page base - page bases are aligned - so the first fetch always
	 * takes the slow path and checks execute permission. See the fetch. */
	e->fetch_page = ~(uint64_t)0;
	e->max_insn = cfg && cfg->max_insn ? cfg->max_insn : KGENOME_EMU_DEF_MAX_INSN;
	e->insn_spent = cfg ? cfg->insn_spent : NULL;
	e->idle = KGENOME_EMU_IDLE;
	e->stop_on_written_jump = cfg ? cfg->stop_on_written_jump : 0;
	e->null_zero = cfg ? (uint32_t)(cfg->null_read_zero != 0) : 0u;
	/* 0 means 64: a caller written before the field existed asks for what
	 * it always got. */
	e->bits = (cfg && cfg->bits == 32) ? 32u : 64u;
	/* The architecture: its entry of the dispatch table, and the state it starts in and the pages its
	 * loader assumes (x86: the control words and the vsyscall page - see x86_init). */
	e->arch = kgenome_emu_arch_of(cfg);
	e->arch->init(e);
	return e;
}

void kgenome_emu_last_calls(const struct kgenome_emu *e, uint64_t out[2])
{
	if (!out)
		return;
	if (!e) {
		out[0] = out[1] = 0;
		return;
	}
	out[0] = e->last_call_at;
	out[1] = e->prev_call_at;
}

void kgenome_emu_set_icache(struct kgenome_emu *e, int on)
{
	if (!e)
		return;
	/* Dropped and made again at the first size: what the account was charged for it at creation
	 * stays charged (and is given back with the rest when the machine is freed). */
	{
		icache_free(&e->ic);
		if (on)
			(void)icache_alloc(&e->ic, KGENOME_EMU_ICACHE);
	}
}

void kgenome_emu_free(struct kgenome_emu *e)
{
	if (e)
		free(e->itr);
	uint32_t i;

	if (!e)
		return;
	/* The caller's account of instructions, told once what this machine executed. */
	if (e->insn_spent)
		*e->insn_spent += e->insn;
	kgenome_emu_sig_free(e);
	free(e->wev);
	free(e->dns);
	kgenome_emu_lin_free(e);
	kgenome_emu_obs_said_free(e);
	free(e->wev_tab);
	free(e->hblk);
	icache_free(&e->ic);
	for (i = 0; i <= e->tab_mask; i++)
		if (!e->tab[i].shared)
			free(e->tab[i].data);
	free(e->tab);
	free(e->iw);
	free(e->xwatch);
	free(e->wwatch);
	free(e->hop);
	free(e->gd.site);
	free(e->sorted);
	for (i = 0; i < e->n_runs; i++)
		free(e->runs[i].buf);
	free(e->runs);
	free(e->vma);
	for (i = 0; i < e->n_snap; i++)
		free(e->snap[i].bytes);
	free(e->snap);
	kgenome_emu_lay_free(e);
	/* Everything the caller was asked for comes back in one answer. */
	if (e->account && e->acct)
		e->account(e->account_user, -(int64_t)e->acct);
	free(e);
}

/* A private copy of one of the declared tables, for a fork: n entries, capacity n. */
static int dup_table(void **dst, uint32_t *cap, const void *src, uint32_t n, size_t esz)
{
	if (!n)
		return 1;
	*dst = malloc((size_t)n * esz);
	if (!*dst)
		return 0;
	memcpy(*dst, src, (size_t)n * esz);
	*cap = n;
	return 1;
}

/*
 * A SECOND EMULATOR WITH THE SAME MEMORY AND REGISTERS, for a caller that
 * builds one image and runs many short spans on it.
 *
 * WHY IT IS HERE AND NOT A RESET. Undoing a run means knowing every field a
 * run can touch, and this struct has a hundred of them; a copy of a PRISTINE
 * image has nothing to undo. So the rule is the narrow one: a template that
 * has never run. Anything a run leaves behind - a trace ring, an event log,
 * a hot histogram, a snapshot, the run buffer - makes this refuse, which is
 * an honest "not a template" rather than a copy that carries half a run.
 *
 * What it owns is copied (pages, table, mappings); what it borrows is shared
 * (the caller's `self` bytes, which a backed mapping reads from) and so are
 * the pages' bytes, until a fork stores to one. THE TEMPLATE MUST OUTLIVE
 * EVERY FORK and must not be run itself.
 */
struct kgenome_emu *kgenome_emu_fork(const struct kgenome_emu *t)
{
	struct kgenome_emu *e;
	uint32_t i;

	if (!t || t->insn || t->itr || t->wev || t->runs ||
	    t->snap || t->n_snap || t->lay || t->lin)       /* the import stubs' names are the template's own */
		return NULL;
	e = malloc(sizeof *e);
	if (!e)
		return NULL;
	memcpy(e, t, sizeof *e);
	e->cache_base = 0;
	e->cache_page = NULL;
	e->sorted = NULL;
	e->ob.said = NULL;              /* the observer's output buffer is the template's */
	e->ob.said_cap = e->ob.said_n = e->ob.said_total = 0;
	e->acct = 0;                    /* a fork is charged for what it takes itself */
	e->page_credit = 0;
	e->vma = NULL;
	e->max_vma = 0;
	/* the declared tables are the template's to own: a copy gets its own */
	e->iw = NULL; e->cap_iw = 0;
	e->xwatch = NULL; e->cap_xwatch = 0;
	e->wwatch = NULL; e->cap_wwatch = 0;
	e->hop = NULL; e->cap_hop = 0;
	e->gd.site = NULL; e->gd.n_site = e->gd.cap_site = 0;   /* a template has not run: no access was made */
	if (!dup_table((void **)&e->iw, &e->cap_iw, t->iw, t->n_iw, sizeof *t->iw) ||
	    !dup_table((void **)&e->xwatch, &e->cap_xwatch, t->xwatch, t->n_xwatch, sizeof *t->xwatch) ||
	    !dup_table((void **)&e->wwatch, &e->cap_wwatch, t->wwatch, t->n_wwatch, sizeof *t->wwatch) ||
	    !dup_table((void **)&e->hop, &e->cap_hop, t->hop, t->n_hop, sizeof *t->hop))
		goto bad;
	e->ic.rec = NULL;
	e->ic.idx = NULL;
	e->ic.cap = e->ic.used = e->ic.pred = e->ic.idx_mask = 0;
	if (t->ic.rec)
		(void)icache_alloc(&e->ic, KGENOME_EMU_ICACHE);
	e->tab = calloc((size_t)t->tab_mask + 1u, sizeof *e->tab);
	if (!e->tab)
		goto bad;
	if (!kgenome_emu_acct(e, ((uint64_t)t->tab_mask + 1u) * sizeof *e->tab + icache_held(e))) {
		free(e->tab);
		e->tab = NULL;
		goto bad;
	}
	memcpy(e->tab, t->tab, ((size_t)t->tab_mask + 1u) * sizeof *e->tab);
	/* PAGES ARE SHARED, NOT COPIED: a span writes a stack page and a few
	 * others, and copying the whole file per span was 1.4 of 7.6 billion
	 * instructions. The template must outlive its forks. */
	for (i = 0; i <= t->tab_mask; i++)
		if (e->tab[i].data)
			e->tab[i].shared = 1;
	if (t->n_vma) {
		e->vma = malloc((size_t)t->n_vma * sizeof *e->vma);
		if (!e->vma)
			goto bad;
		memcpy(e->vma, t->vma, (size_t)t->n_vma * sizeof *e->vma);
		e->max_vma = t->n_vma;
	}
	return e;
bad:
	if (e->account && e->acct)
		e->account(e->account_user, -(int64_t)e->acct);
	free(e->tab);
	icache_free(&e->ic);
	free(e->vma);
	free(e->iw);
	free(e->xwatch);
	free(e->wwatch);
	free(e->hop);
	free(e);
	return NULL;
}

int kgenome_emu_map(struct kgenome_emu *e, uint64_t va, const uint8_t *src, uint64_t n,
		uint64_t memsz, unsigned prot)
{
	uint64_t base = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint64_t end, off;

	if (!e || memsz < n)
		memsz = n;
	if (!e || !memsz)
		return 0;
	end = va + memsz;
	if (end < va)
		return 0;                     /* wrapped: refuse rather than clamp */
	/* A page the bytes reach is private from the start; the zero tail of the
	 * span - past `n` - is the shared zero page, see page_add_zero. */
	for (off = base; off < end; off += KGENOME_EMU_PAGE)
		if (!(off < va + n ? kgenome_emu_page_add(e, off, prot)
				   : kgenome_emu_page_add_zero(e, off, prot)))
			return 0;
	/*
	 * Written through page_add's pages directly rather than through mem_wr:
	 * loading an image is not the stub writing, and marking these pages
	 * dirty would hand the whole file back as "what the stub produced".
	 */
	/*
	 * A PAGE AT A TIME. This was a byte at a time with a page lookup per byte:
	 * MEASURED on 100 kernel modules, 20.5 million lookups and 15.7% of the
	 * whole scan for the four modules that reached the emulator at all - every
	 * function it ran rebuilt the image, and each rebuild looked up the same
	 * page once per byte of it. One lookup per page copies the same bytes.
	 */
	for (off = 0; off < n; ) {
		struct kgenome_emu_page *p = kgenome_emu_page_find(e, va + off);
		uint64_t in = (va + off) & (KGENOME_EMU_PAGE - 1u);
		uint64_t chunk = KGENOME_EMU_PAGE - in;

		if (chunk > n - off)
			chunk = n - off;
		if (!p || !kgenome_emu_page_own(e, p))
			return 0;
		if (src)
			memcpy(p->data + in, src + off, (size_t)chunk);
		else
			memset(p->data + in, 0, (size_t)chunk);
		off += chunk;
	}
	return 1;
}

/*
 * kgenome_emu_map for an image whose bytes outlive the machine: every page the
 * bytes cover whole is BORROWED (see kgenome_emu_page_add_borrow) and only the
 * partial first and last page, and the zero tail, are made as kgenome_emu_map makes
 * them. What a run reads is the same bytes; what it writes lands in a private copy
 * taken at the first store. */
int kgenome_emu_map_borrow(struct kgenome_emu *e, uint64_t va, const uint8_t *src, uint64_t n,
		uint64_t memsz, unsigned prot)
{
	uint64_t base = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	uint64_t end, off;

	if (!e || memsz < n)
		memsz = n;
	if (!e || !memsz)
		return 0;
	end = va + memsz;
	if (end < va)
		return 0;
	for (off = base; off < end; off += KGENOME_EMU_PAGE) {
		struct kgenome_emu_page *p;

		if (src && off >= va && off + KGENOME_EMU_PAGE <= va + n)
			p = kgenome_emu_page_add_borrow(e, off, prot, src + (off - va));
		else if (off < va + n)
			p = kgenome_emu_page_add(e, off, prot);
		else
			p = kgenome_emu_page_add_zero(e, off, prot);
		if (!p)
			return 0;
	}
	for (off = 0; off < n; ) {
		struct kgenome_emu_page *p = kgenome_emu_page_find(e, va + off);
		uint64_t in = (va + off) & (KGENOME_EMU_PAGE - 1u);
		uint64_t chunk = KGENOME_EMU_PAGE - in;

		if (chunk > n - off)
			chunk = n - off;
		if (!p)
			return 0;
		if (src && p->shared && chunk == KGENOME_EMU_PAGE && p->data == src + off) {
			off += chunk;           /* borrowed: nothing to copy */
			continue;
		}
		if (!kgenome_emu_page_own(e, p))
			return 0;
		if (src)
			memcpy(p->data + in, src + off, (size_t)chunk);
		else
			memset(p->data + in, 0, (size_t)chunk);
		off += chunk;
	}
	return 1;
}

void kgenome_emu_set_self(struct kgenome_emu *e, const uint8_t *b, uint64_t n)
{
	if (!e)
		return;
	e->self = b;
	e->self_n = n;
	e->self_pos = 0;
}

void kgenome_emu_set_rip(struct kgenome_emu *e, uint64_t rip) { if (e) e->rip = rip; }
void kgenome_emu_set_reg(struct kgenome_emu *e, unsigned g, uint64_t v)
{
	if (e && g < KGENOME_EMU_NGPR)
		e->gpr[g] = v;
}
void kgenome_emu_set_seg_base(struct kgenome_emu *e, unsigned seg, uint64_t base)
{
	if (!e)
		return;
	if (seg == 4u)
		e->fs_base = base;
	else if (seg == 5u)
		e->gs_base = base;
}
uint64_t kgenome_emu_get_reg(const struct kgenome_emu *e, unsigned g)
{
	return e && g < KGENOME_EMU_NGPR ? e->gpr[g] : 0;
}

uint64_t kgenome_emu_get_rip(const struct kgenome_emu *e)
{
	return e ? e->rip : 0;
}
uint64_t kgenome_emu_rip(const struct kgenome_emu *e) { return e ? e->rip : 0; }
/*
 * How many faults were offered to a guest handler, and how many a handler
 * actually took. The pair is the measurement that says whether exception
 * dispatch is reaching anything: raised without taken means the records are
 * being built and nobody is registered to receive them, which is a different
 * problem from not building them.
 */
void kgenome_emu_exc_counts(const struct kgenome_emu *e, uint32_t *raised,
			uint32_t *taken, uint32_t *veh)
{
	if (raised) *raised = e ? e->exc_raised : 0;
	if (taken)  *taken  = e ? e->exc_taken : 0;
	if (veh)    *veh    = e ? e->n_veh : 0;
}

uint64_t kgenome_emu_last_write(const struct kgenome_emu *e)
{
	return e ? e->last_new_page : 0;
}

uint64_t kgenome_emu_now_ms(void)
{
	struct timespec t;

	if (clock_gettime(CLOCK_MONOTONIC, &t))
		return 0;
	return (uint64_t)t.tv_sec * 1000ull + (uint64_t)(t.tv_nsec / 1000000);
}

unsigned kgenome_emu_unmodelled_calls(const struct kgenome_emu *e)
{
	return e ? e->unmodelled : 0u;
}

unsigned kgenome_emu_unmodelled_guessed(const struct kgenome_emu *e)
{
	return e ? e->unmodelled_guess : 0u;
}

unsigned kgenome_emu_null_calls(const struct kgenome_emu *e)
{
	return e ? e->null_calls : 0u;
}

unsigned kgenome_emu_unhandled(const struct kgenome_emu *e)
{
	return e ? e->exc_unhandled : 0u;
}

unsigned kgenome_emu_null_reads(const struct kgenome_emu *e)
{
	return e ? e->null_reads : 0u;
}

/* The longest the run went without touching a new page - what the stall
 * ceiling has to clear for a run like this one to finish. */
uint64_t kgenome_emu_idle_max(const struct kgenome_emu *e)
{
	return e ? e->idle_max : 0u;
}

void kgenome_emu_set_idle(struct kgenome_emu *e, uint64_t n)
{
	if (e && n)
		e->idle = n;
}

void kgenome_emu_set_deadline(struct kgenome_emu *e, uint64_t ms)
{
	if (!e)
		return;
	e->deadline_ms = ms;
	e->started_ms = ms ? kgenome_emu_now_ms() : 0;
}

/*
 * EXECUTE EXACTLY THE INSTRUCTION THE RUN IS STOPPED ON, watch and all.
 *
 * WHY IT HAS TO EXIST. kgenome_emu_watch_insn pauses BEFORE the instruction and
 * leaves rip on it, which is what makes the pause useful - a `ret` still has
 * its return address on the stack. But it also means kgenome_emu_run cannot get
 * past it: the next call pauses on the same bytes at the same address, and a
 * caller that wants to see what the instruction DID has no way to let it run.
 *
 * MEASURED, because the symptom is silent: the diagnose walk stopped at every
 * syscall, resumed, and read a result register that still held the syscall
 * NUMBER - mmap came back as 9 and socket as 41, so every value it linked on
 * afterwards was the number rather than the mapping or the descriptor.
 *
 * One instruction, then the budget and the watch are exactly as they were.
 */
enum kgenome_emu_stop kgenome_emu_step(struct kgenome_emu *e)
{
	uint64_t keep;
	enum kgenome_emu_stop st;

	if (!e)
		return KGENOME_EMU_STOP_FAULT;
	keep = e->max_insn;
	e->iw_skip = 1;
	e->max_insn = e->insn + 1u;
	st = kgenome_emu_run(e);
	e->iw_skip = 0;
	e->max_insn = keep;
	return st;
}

void kgenome_emu_set_max_insn(struct kgenome_emu *e, uint64_t n)
{
	if (e && n > e->max_insn)
		e->max_insn = n;
}

/* The instruction ceiling as it stands, and setting it exactly - lower as well as higher. The image rebuild's
 * import tracing (emu_unpack_pe_dump.c) runs each slot under a bound of its own inside what the host granted. */
uint64_t kgenome_emu_max_insn(const struct kgenome_emu *e)
{
	return e ? e->max_insn : 0u;
}

void kgenome_emu_limit_insn(struct kgenome_emu *e, uint64_t n)
{
	if (e)
		e->max_insn = n;
}

enum kgenome_emu_stop kgenome_emu_last_stop(const struct kgenome_emu *e)
{
	return e ? e->stop : KGENOME_EMU_STOP_BUDGET;
}

int kgenome_emu_adopt(struct kgenome_emu *e, const struct kgenome_emu_cfg *cfg)
{
	if (!e || !cfg)
		return -1;
	/* What the machine took was charged to the account it was built with: another account would be
	 * told of a release it never granted. */
	if (cfg->account != e->account || cfg->account_user != e->account_user)
		return -1;
	e->insn_spent = cfg->insn_spent;
	/* Exact, not raised: the first owner's ceiling (a resolver's slices) is not the new owner's. */
	if (cfg->max_insn)
		e->max_insn = cfg->max_insn;
	e->deadline_ms = 0;
	e->started_ms = 0;
	return e->stop == KGENOME_EMU_STOP_BUDGET || e->stop == KGENOME_EMU_STOP_STALLED;
}

uint64_t kgenome_emu_insn_count(const struct kgenome_emu *e) { return e ? e->insn : 0; }

uint64_t kgenome_emu_skipped_insn(const struct kgenome_emu *e, uint32_t *loops)
{
	if (loops)
		*loops = e ? e->dl_skips : 0u;
	return e ? e->ff_insn : 0u;
}
const char *kgenome_emu_stop_detail(const struct kgenome_emu *e) { return e->detail; }

void kgenome_emu_watch(struct kgenome_emu *e, uint64_t va)
{
	if (!e)
		return;
	e->watch_va = va;
	e->watch_on = 1;
	e->watch_n = 0;
}

unsigned kgenome_emu_watch_hits(const struct kgenome_emu *e, uint64_t *rip,
			    uint64_t *val, unsigned n)
{
	unsigned k, got;

	if (!e || !rip || !val)
		return 0;
	got = e->watch_n < n ? e->watch_n : n;
	for (k = 0; k < got; k++) { rip[k] = e->watch_rip[k]; val[k] = e->watch_val[k]; }
	return got;
}

/*
 * THE RANGE IS CHECKED BEFORE ANY OF IT IS COPIED, and that is what makes the
 * contract above true rather than nearly true.
 *
 * `mem_rd` is the interpreter's own path and it copies byte by byte, stopping
 * at the first page the guest does not have - so by the time it refuses, the
 * bytes before the hole are already in the caller's buffer. The interpreter
 * does not care: a refusal there ends the run. A MODULE does care, because a
 * module reads a span it is about to search or parse, and a refusal it does
 * not check leaves it looking at a mixture of new bytes and whatever the
 * buffer held before. Measured by tests/unit/emu_span_read.
 *
 * The check is per PAGE, not per byte, so a 4096-byte span costs two lookups
 * and the interpreter's hot path is not touched at all.
 *
 * THE NULL PAGE IS LEFT TO mem_rd. A read off a null pointer answers zeros by
 * design - see the note there - and pre-rejecting it as unmapped would undo
 * that.
 */
int kgenome_emu_read(struct kgenome_emu *e, uint64_t va, void *dst, unsigned n)
{
	uint64_t pg, last;

	if (!e || !dst)
		return 0;
	if (!n)
		return 1;
	if (va + n < va)                        /* the span wraps */
		return 0;
	if (!(va < KGENOME_EMU_PAGE && (uint64_t)n <= KGENOME_EMU_PAGE - va)) {
		last = (va + n - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
		for (pg = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);; pg += KGENOME_EMU_PAGE) {
			if (!kgenome_emu_page_lookup(e, pg)) {
				e->fault_va = pg < va ? va : pg;
				memcpy(e->fault_kind, "read", 5);
				return 0;
			}
			if (pg == last)
				break;
		}
	}
	return kgenome_emu_mem_rd(e, va, dst, n);
}

/*
 * Write into the guest before it runs, which is what a loader does and what
 * nothing else should.
 *
 * It goes through mem_wr rather than round the side of it, so a write to an
 * address the guest does not have fails here instead of silently landing
 * somewhere - and so a page this touches is marked written exactly as one the
 * guest touched would be.
 */
int kgenome_emu_write(struct kgenome_emu *e, uint64_t va, const void *src, unsigned n)
{
	if (!e || (!src && n))
		return 0;
	if (!n)
		return 1;
	if (va + n < va)                        /* the span wraps */
		return 0;
	/* The host needs no permission, only the pages (mem_wr_as checks them all before a byte lands). */
	return kgenome_emu_mem_wr_as(e, va, src, n, 0u);
}


/* Recompute the span of the unseen hops - after one is added or entered. */
void kgenome_emu_hop_bounds(struct kgenome_emu *e)
{
	uint32_t i;

	e->hop_unseen = 0;
	e->hop_lo = ~(uint64_t)0;
	e->hop_hi = 0;
	for (i = 0; i < e->n_hop; i++) {
		if (e->hop[i].seen)
			continue;
		e->hop_unseen++;
		if (e->hop[i].lo < e->hop_lo)
			e->hop_lo = e->hop[i].lo;
		if (e->hop[i].hi > e->hop_hi)
			e->hop_hi = e->hop[i].hi;
	}
}

int kgenome_emu_hop_add(struct kgenome_emu *e, uint64_t lo, uint64_t hi, int seen)
{
	if (!e)
		return 0;
	if (hi <= lo)
		return 1;
	/* The same growing table as the watch ranges, bounded by the page budget. */
	if (e->n_hop >= (e->max_pages > KGENOME_EMU_EXEC_WATCH ? e->max_pages : KGENOME_EMU_EXEC_WATCH)) {
		e->hit |= KGENOME_EMU_HIT_DECL;
		return 0;
	}
	if (e->n_hop == e->cap_hop) {
		uint32_t m = e->cap_hop ? e->cap_hop * 2u : KGENOME_EMU_EXEC_WATCH;
		struct kgenome_emu_hop *t = realloc(e->hop, (size_t)m * sizeof *t);

		if (!t) {
			e->hit |= KGENOME_EMU_HIT_DECL;
			return 0;
		}
		e->hop = t;
		e->cap_hop = m;
	}
	e->hop[e->n_hop].lo = lo;
	e->hop[e->n_hop].hi = hi;
	e->hop[e->n_hop].seen = (uint8_t)(seen != 0);
	e->n_hop++;
	kgenome_emu_hop_bounds(e);
	return 1;
}

unsigned kgenome_emu_hit(const struct kgenome_emu *e)
{
	return e ? e->hit : 0u;
}



/* Where the image is, so the run can dump it at the moment it hands over. */
/* Arm the handover test - see the note where it fires. Off by default so a
 * caller that wants the old behaviour keeps it. */
void kgenome_emu_set_oep_watch(struct kgenome_emu *e, int on)
{
	if (e)
		e->oep_watch = on;
}

void kgenome_emu_set_image_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi)
{
	if (e) {
		e->img_lo = lo;
		e->img_hi = hi;
	}
}

void kgenome_emu_set_stack_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi)
{
	if (e && hi > lo) {
		e->stack_lo = lo;
		e->stack_hi = hi;
	}
}

void kgenome_emu_set_stub_range(struct kgenome_emu *e, uint64_t lo, uint64_t hi)
{
	if (e && hi > lo) {
		e->stub_lo = lo;
		e->stub_hi = hi;
	}
}

/* Where the ciphertext is, so the run can tell when it stops being ciphertext.
 * See the write path for what happens then. */
int kgenome_emu_watch_write(struct kgenome_emu *e, uint64_t lo, uint64_t hi)
{
	if (!e)
		return 0;
	if (kgenome_emu_wrange_add(&e->wwatch, &e->n_wwatch, &e->cap_wwatch, e->max_pages, lo, hi))
		return 1;
	e->hit |= KGENOME_EMU_HIT_DECL;
	return 0;
}

/* 1 once anything has been written into one of those ranges. */
int kgenome_emu_write_seen(const struct kgenome_emu *e)
{
	return e ? e->wwatch_hit : 0;
}

int kgenome_emu_watch_insn(struct kgenome_emu *e, const uint8_t *bytes, unsigned n)
{
	if (!e)
		return 0;
	/*
	 * NO BYTES DISARMS, and a module needs that as much as it needs the
	 * watch. A run paused more times than the module is willing to look at
	 * still has to FINISH - what it decrypted is worth having whether or
	 * not the module could name it - and without a way to stop pausing the
	 * only exit was to abandon the machine ungathered. Measured: three of
	 * four Sality samples produced nothing at all for exactly that reason.
	 */
	if (!bytes || !n) {
		e->n_iw = 0;
		e->iw_len = 0;
		return 1;
	}
	if (n > KGENOME_EMU_INSN_WATCH_LEN || e->n_iw >= KGENOME_EMU_INSN_WATCH_MAX) {
		e->hit |= KGENOME_EMU_HIT_DECL;
		return 0;
	}
	if (e->n_iw == e->cap_iw) {
		uint32_t m = e->cap_iw ? e->cap_iw * 2u : KGENOME_EMU_INSN_WATCH;
		struct kgenome_emu_iw *t = realloc(e->iw, (size_t)m * sizeof *t);

		if (!t) {
			e->hit |= KGENOME_EMU_HIT_DECL;
			return 0;
		}
		e->iw = t;
		e->cap_iw = m;
	}
	memcpy(e->iw[e->n_iw].b, bytes, n);
	e->iw[e->n_iw].n = (uint8_t)n;
	e->n_iw++;
	return 1;
}

void kgenome_emu_watch_insn_len(struct kgenome_emu *e, unsigned len)
{
	if (e)
		e->iw_len = len;
}

int kgenome_emu_break_at(struct kgenome_emu *e, uint64_t va)
{
	uint32_t i;

	if (!e)
		return 0;
	for (i = 0; i < e->n_brk; i++)
		if (e->brk[i] == va)
			return 1;
	if (e->n_brk >= KGENOME_EMU_BREAK_MAX) {
		e->hit |= KGENOME_EMU_HIT_DECL;
		return 0;
	}
	e->brk[e->n_brk++] = va;
	return 1;
}

void kgenome_emu_break_del(struct kgenome_emu *e, uint64_t va)
{
	uint32_t i;

	if (!e)
		return;
	for (i = 0; i < e->n_brk; i++)
		if (e->brk[i] == va) {
			e->brk[i] = e->brk[--e->n_brk];
			return;
		}
}


int kgenome_emu_watch_exec(struct kgenome_emu *e, uint64_t lo, uint64_t hi)
{
	if (!e)
		return 0;
	if (kgenome_emu_wrange_add(&e->xwatch, &e->n_xwatch, &e->cap_xwatch, e->max_pages, lo, hi))
		return 1;
	e->hit |= KGENOME_EMU_HIT_DECL;
	return 0;
}

/* The i-th range watched for execution, half open; 0 past the last. */
int kgenome_emu_watch_exec_at(const struct kgenome_emu *e, uint32_t i, uint64_t *lo, uint64_t *hi)
{
	if (!e || i >= e->n_xwatch)
		return 0;
	*lo = e->xwatch[i].lo;
	*hi = e->xwatch[i].hi;
	return 1;
}

/*
 * THE ENVIRONMENT'S OWN LIBRARY IMAGES ARE NOT THE PROGRAM'S MEMORY.
 *
 * kernel32, ntdll and the other modelled libraries are pages this machine made for the guest to call
 * into (kgenome_emu_win_set_module). A protector's loader patches their exports - Themida hooks the first
 * bytes of 217 (vdr) to 405 (update_v101) of them, each followed by VirtualProtect(stub page, 5, RWX) - and
 * those pages are then "written" and "made executable" exactly as a payload is. They are what the guest
 * did to the environment, not what it unpacked: taken as snapshots they came out as 212 of vdr's 222
 * snapshots and, folded into the child, as junk regions and a Limit report. One test, read by both the
 * snapshot taker and the written-memory walk, so the two harvests cannot disagree about it, and by the observer, for
 * which a run through a library's stub is the call it already reports and not a move to another region (emu_obs.c).
 * A Linux run's loader code is the same (env_lo/env_hi: the libc stubs, the init-array thunk): every import call ran into a
 * stub and back, and each was said as code running outside the image and again as a return into it - 87 of 88 such records
 * of sample 00ae07c9 (owner, 2026-12-16).
 */
int kgenome_emu_env_page(const struct kgenome_emu *e, uint64_t va)
{
	unsigned i;

	for (i = 0; i < KGENOME_EMU_WIN_MOD_COUNT; i++) {
		uint64_t mb = e->win_mod_base[i];

		if (mb && va >= mb && va - mb < KGENOME_EMU_WIN_MOD_SPAN)
			return 1;
	}
	for (i = 0; i < e->n_env && i < sizeof e->env_lo / sizeof e->env_lo[0]; i++)
		if (va >= e->env_lo[i] && va < e->env_hi[i])
			return 1;
	return 0;
}

/* [va, va+len) is the loader's own code of a Linux run (the libc stubs and main's return thunk, emu_lin_libc.c; the init-array
 * thunk, emu_unpack_elf.c): ld.so's and libc's part, not the program's. Two of the table's four are used. */
void kgenome_emu_env_add(struct kgenome_emu *e, uint64_t va, uint64_t len)
{
	if (e->n_env < sizeof e->env_lo / sizeof e->env_lo[0] && len && va <= UINT64_MAX - len) {
		e->env_lo[e->n_env] = va;
		e->env_hi[e->n_env] = va + len;
		e->n_env++;
	}
}

/*
 * Keep a copy of [va, va+len) if the run wrote any of it. Pages it never
 * touched are the file's own bytes and are already scannable from the file, so
 * a mapping with nothing written under it is not a payload and is skipped.
 */
/* KNOWN DEFECT EMUUNI-D3 (2026-11-25, M) [sev M]: a copy is the whole page-rounded range, not the bytes written.
 * Trigger: any snapshot (mprotect X, write-then-execute, layer, DATA) once one page of the range was written.
 * Effect: unwritten pages and the file header are copied too; shikata_ga_nai 439 B gives 4096 B per copy, header
 * repeated in every copy. Reproducer: /mnt/games/normtest/fix_emuuni/msf/shikata_ga_nai. Fix: copy the written byte
 * extent only (the per-byte write marks of emu_layer.c), no page rounding. */
void kgenome_emu_snap_take(struct kgenome_emu *e, uint64_t va, uint64_t len)
{
	uint64_t base = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u), off, n;
	struct kgenome_emu_page *p;
	struct snap *s;
	int any = 0;

	len = (va - base) + len;
	n = (len + KGENOME_EMU_PAGE - 1u) & ~(uint64_t)(KGENOME_EMU_PAGE - 1u);
	if (!n || n > (uint64_t)e->n_pages * KGENOME_EMU_PAGE)
		return;
	for (off = 0; off < n; off += KGENOME_EMU_PAGE) {
		p = kgenome_emu_page_find(e, base + off);
		if (p && p->written && !kgenome_emu_env_page(e, base + off)) {
			any = 1;
			break;
		}
	}
	if (!any)
		return;       /* nothing the program wrote: the file's bytes, or the environment's */
	/*
	 * Snapshots are copies, so they are the one thing here that can cost
	 * the host more memory than the guest was ever given: mprotect(PROT_EXEC)
	 * over written pages, in a loop, would copy the whole address space
	 * once per call. Bounded by both count and total bytes, because either
	 * alone leaves the other free - a thousand small ones, or one enormous
	 * one repeated.
	 */
	if (e->snap_bytes + n > (uint64_t)e->max_pages * KGENOME_EMU_PAGE) {
		e->hit |= KGENOME_EMU_HIT_SNAP;         /* the byte budget is the bound; it says so */
		return;
	}
	if (e->n_snap == e->max_snap) {
		uint32_t m = e->max_snap ? e->max_snap * 2u : 8u;
		struct snap *t = realloc(e->snap, (size_t)m * sizeof *t);

		if (!t) {
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_SNAP | KGENOME_EMU_HIT_MEM, "snapshot table not grown");
			return;
		}
		e->snap = t;
		e->max_snap = m;
	}
	s = &e->snap[e->n_snap];
	if (!kgenome_emu_acct(e, n))
		return;
	s->bytes = malloc((size_t)n);
	if (!s->bytes) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_SNAP | KGENOME_EMU_HIT_MEM, "snapshot bytes not allocated");
		return;
	}
	for (off = 0; off < n; off += KGENOME_EMU_PAGE) {
		p = kgenome_emu_page_find(e, base + off);
		if (p)
			memcpy(s->bytes + off, p->data, KGENOME_EMU_PAGE);
		else
			memset(s->bytes + off, 0, KGENOME_EMU_PAGE);
	}
	s->va = base;
	s->len = n;
	e->snap_bytes += n;
	e->n_snap++;
}

/*
 * HOW MUCH OF THE GUEST'S OWN WRITING SURROUNDS AN ADDRESS, in pages.
 *
 * Contiguous pages the guest wrote, counted both ways from `va` and bounded
 * by `cap` so a guest that wrote everything costs `cap` lookups, once per
 * candidate transfer. It is the "large and coherent" half of the question
 * "is this the program": a decompressed image is one unbroken run, a stage
 * of a loader's own bookkeeping is a page or two.
 */
unsigned kgenome_emu_written_run_pages(struct kgenome_emu *e, uint64_t va, unsigned cap)
{
	uint64_t lo = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u), hi = lo + KGENOME_EMU_PAGE;
	unsigned run = 1;
	struct kgenome_emu_page *q;

	while (run < cap && lo >= KGENOME_EMU_PAGE &&
	       (q = kgenome_emu_page_lookup(e, lo - KGENOME_EMU_PAGE)) && q->gwritten) {
		lo -= KGENOME_EMU_PAGE;
		run++;
	}
	while (run < cap && (q = kgenome_emu_page_lookup(e, hi)) && q->gwritten) {
		hi += KGENOME_EMU_PAGE;
		run++;
	}
	return run;
}

/*
 * THE WRITTEN RUN AROUND AN ADDRESS, as one range: contiguous pages the run wrote, at most
 * KGENOME_EMU_WEX_SPAN_PAGES each way, and (skip_snapped) not past a page already taken. The write-then-execute
 * snapshot (emu_run_private.h) and a forced run's layer (emu_layer.c) copy this range; one walk for both.
 */
void kgenome_emu_written_span(struct kgenome_emu *e, uint64_t va, int skip_snapped, uint64_t *lo, uint64_t *hi)
{
	uint64_t l = va & ~(uint64_t)(KGENOME_EMU_PAGE - 1u), h = l + KGENOME_EMU_PAGE;
	struct kgenome_emu_page *q;
	unsigned k;

	for (k = 0; k < KGENOME_EMU_WEX_SPAN_PAGES; k++) {
		if (l < KGENOME_EMU_PAGE)
			break;
		q = kgenome_emu_page_lookup(e, l - KGENOME_EMU_PAGE);
		if (!q || !q->written || (skip_snapped && q->snapped))
			break;
		l -= KGENOME_EMU_PAGE;
	}
	for (k = 0; k < KGENOME_EMU_WEX_SPAN_PAGES; k++) {
		q = kgenome_emu_page_lookup(e, h);
		if (!q || !q->written || (skip_snapped && q->snapped))
			break;
		h += KGENOME_EMU_PAGE;
	}
	*lo = l;
	*hi = h;
}

void kgenome_emu_snap_written(struct kgenome_emu *e)
{
	uint32_t it = 0;
	uint64_t va, len;
	const uint8_t *b;

	if (!e)
		return;

	while (kgenome_emu_next_written(e, &it, &va, &b, &len))
		kgenome_emu_snap_take(e, va, len);
}


int kgenome_emu_next_snapshot(struct kgenome_emu *e, uint32_t *it, uint64_t *va,
			  const uint8_t **bytes, uint64_t *len)
{
	if (!e || !it || !va || !bytes || !len || *it >= e->n_snap)
		return 0;
	*va    = e->snap[*it].va;
	*bytes = e->snap[*it].bytes;
	*len   = e->snap[*it].len;
	(*it)++;
	return 1;
}


unsigned kgenome_emu_trace(const struct kgenome_emu *e, uint64_t *out, unsigned n)
{
	uint64_t have;
	unsigned k, got;

	if (!e || !out)
		return 0;
	have = e->trace_n < KGENOME_EMU_TRACE ? e->trace_n : KGENOME_EMU_TRACE;
	got = (unsigned)(have < n ? have : n);
	for (k = 0; k < got; k++)
		out[k] = e->trace[(e->trace_n - got + k) % KGENOME_EMU_TRACE];
	return got;
}

const char *kgenome_emu_stop_name(enum kgenome_emu_stop s)
{
	switch (s) {
	case KGENOME_EMU_STOP_BUDGET:      return "budget";
	case KGENOME_EMU_STOP_EXIT:        return "exit";
	case KGENOME_EMU_STOP_HANDOFF:     return "handoff";
	case KGENOME_EMU_STOP_FAULT:       return "fault";
	case KGENOME_EMU_STOP_UNSUPPORTED: return "unsupported";
	case KGENOME_EMU_STOP_DECODE:      return "decode";
	case KGENOME_EMU_STOP_STALLED:     return "stalled";
	case KGENOME_EMU_STOP_INSN:        return "watched instruction";
	case KGENOME_EMU_STOP_QUIET:       return "decryption finished";
	}
	return "?";
}


/* ---- what came out --------------------------------------------------------- */

/*
 * THE BUFFER FOR ONE RUN OF WRITTEN PAGES, owned by the emulator until it is freed - which is
 * what emu.h promises and what a caller that keeps two runs (or a pointer across a second
 * call) relies on. A run asked for again (same start, same length) is the same buffer,
 * refreshed; a new one is a new buffer, bounded by the guest's own page budget in total, the
 * bound the snapshots keep. Past it the call answers 0 and sets KGENOME_EMU_HIT_RUN, so a
 * walk that ends there says why.
 */
static uint8_t *run_buffer(struct kgenome_emu *e, uint64_t va, uint32_t n)
{
	uint32_t i;
	uint8_t *buf;

	for (i = 0; i < e->n_runs; i++)
		if (e->runs[i].va == va && e->runs[i].npg == n)
			return e->runs[i].buf;
	if (e->runs_bytes + (uint64_t)n * KGENOME_EMU_PAGE > (uint64_t)e->max_pages * KGENOME_EMU_PAGE) {
		e->hit |= KGENOME_EMU_HIT_RUN;
		return NULL;
	}
	if (e->n_runs == e->max_runs) {
		uint32_t m = e->max_runs ? e->max_runs * 2u : 8u;
		struct kgenome_emu_runbuf *t = realloc(e->runs, (size_t)m * sizeof *t);

		if (!t) {
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_RUN | KGENOME_EMU_HIT_MEM, "run table not grown");
			return NULL;
		}
		e->runs = t;
		e->max_runs = m;
	}
	if (!kgenome_emu_acct(e, (uint64_t)n * KGENOME_EMU_PAGE))
		return NULL;
	buf = malloc((size_t)n * KGENOME_EMU_PAGE);
	if (!buf) {
		KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_RUN | KGENOME_EMU_HIT_MEM, "run buffer not allocated");
		return NULL;
	}
	e->runs[e->n_runs].va = va;
	e->runs[e->n_runs].npg = n;
	e->runs[e->n_runs].buf = buf;
	e->n_runs++;
	e->runs_bytes += (uint64_t)n * KGENOME_EMU_PAGE;
	return buf;
}


int kgenome_emu_next_written(struct kgenome_emu *e, uint32_t *it, uint64_t *va,
			 const uint8_t **bytes, uint64_t *len)
{
	uint32_t i;

	if (!e || !it || !va || !bytes || !len)
		return 0;
	if (!e->sorted) {
		uint32_t n = 0;

		e->sorted = calloc(e->n_pages ? e->n_pages : 1u, sizeof *e->sorted);
		if (!e->sorted) {
			/* "no more written memory" would be the answer: it is not, and is said */
			KGENOME_EMU_REFUSED(e, KGENOME_EMU_HIT_RUN | KGENOME_EMU_HIT_MEM, "written-page index not allocated");
			return 0;
		}
		for (i = 0; i <= e->tab_mask; i++)
			if (e->tab[i].va && e->tab[i].written && !kgenome_emu_env_page(e, e->tab[i].va))
				e->sorted[n++] = e->tab[i].va;
		qsort(e->sorted, n, sizeof *e->sorted, kof_cmp_u64);
		e->n_sorted = n;
	}
	if (*it >= e->n_sorted)
		return 0;
	{
		/*
		 * One run rather than one page: a decompressed payload is
		 * megabytes of neighbours, and handing the scanner three
		 * hundred separate children of four kilobytes each would lose
		 * every marker that straddles a page.
		 */
		uint32_t s = *it, n = 1;
		struct kgenome_emu_page *p;
		uint8_t *buf;
		uint64_t k, trim;

		while (s + n < e->n_sorted &&
		       e->sorted[s + n] == e->sorted[s + n - 1u] + KGENOME_EMU_PAGE)
			n++;
		buf = run_buffer(e, e->sorted[s], n);
		if (!buf)
			return 0;
		for (k = 0; k < n; k++) {
			p = kgenome_emu_page_find(e, e->sorted[s + k]);
			memcpy(buf + k * KGENOME_EMU_PAGE, p->data, KGENOME_EMU_PAGE);
		}
		/*
		 * AND THE RUN ENDS WHERE THE WRITING DID - see page.wr_hi.
		 * Only the LAST page of the run is trimmed: an interior page
		 * is followed by another written page, so its tail is between
		 * two things the stub made and cutting it would put a hole in
		 * the middle of a payload.
		 */
		p = kgenome_emu_page_find(e, e->sorted[s + n - 1u]);
		trim = (uint64_t)(n - 1u) * KGENOME_EMU_PAGE +
		       (p && p->wr_hi ? p->wr_hi : KGENOME_EMU_PAGE);
		*va = e->sorted[s];
		*bytes = buf;
		*len = trim;
		*it = s + n;
		return 1;
	}
}
