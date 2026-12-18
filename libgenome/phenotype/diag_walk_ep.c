/*
 * diag_walk_ep.c - THE ENTRY PHASE OF THE WALK (2026-12-17; owner: "walk from the EP, compute the CFG and detect only what is needed until the needed places
 * are covered"; "the disassembly is reused afterwards - no second decode"). What it reads, where it ends and what it answers: kgenome_diag_walk_ep in
 * diag_scan.h. Its evidence reader is diag_walk_pack.c; the walk that reads what it kept is diag_wrapper_reach.c (pre_held).
 *
 * WHY A PHASE OF ITS OWN AND NOT THE WALK. The walk seeds everything at once (the entry, every data word that names code, the relocations, the exports:
 * diag_wrapper_seed.c), so a decision made on it would need the whole object decoded first, and the decision is made in the unpack call, before anything
 * asks for the walk. This descent is the walk's own (kgenome_cfg_obj_build, the walk's spans, the walk's space in raw mode, the walk's allocator and ledger)
 * with the entry (and a PE's TLS callbacks, which the walk seeds too) as its only seeds: each instruction it reads is an instruction the walk reads later,
 * and is handed to it rather than decoded twice.
 *
 * LIMITS, each with the next step: the static library of a static ELF is read when the entry's closure reaches it (the walk's library gate needs the
 * object's map, made after the unpack call: the instructions read there are decoded once here and not read by the walk, counted as work the walk did not
 * reuse); an indirect transfer the constant map does not hold ends its path unless the hybrid resolution (below, diag_walk_ep.h) reaches it; an ELF's
 * constructors are not seeds (the owner's rule is the entry; a library with no entry seeds nothing and answers BAD_INPUT).
 */
#include "diag_wrapper_private.h"
#include "fntab_build_private.h"
#include <genotype/image/fntab.h>
#include <kofdebug.h>
#include <genotype/image/image_addr.h>
#include <phenotype/emu_unpack.h>

/* the hybrid's site table is the machine's address table */
typedef char kgenome_diag_walk_ep_hy_sites_fit[KGENOME_DIAG_WALK_EP_HY_SITES == KGENOME_EMU_BREAK_MAX ? 1 : -1];

uint64_t kgenome_diag_walk_ep_bound(uint64_t code_bytes)
{
	const uint64_t n = KGENOME_DIAG_WALK_EP_INSN_MIN + code_bytes / KGENOME_DIAG_WALK_EP_INSN_PER;

	return n < KGENOME_DIAG_WALK_EP_INSN_MAX ? n : KGENOME_DIAG_WALK_EP_INSN_MAX;
}

uint64_t kgenome_diag_walk_ep_served(const struct kgenome_diag_walk *wk)
{
	return wk ? wk->ep_served : 0;
}

/* The phase's open descent given back through the walk's allocator, counted where it was counted (ep_mem). */
static void ep_graph_free(struct kgenome_diag_walk *wk)
{
	const uint8_t m0 = wk->ep_mem;

	if (!wk->ep.g)
		return;
	wk->ep_mem = 1;
	kgenome_cfg_obj_free(wk->ep.g, &(const struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize });
	wk->ep_mem = m0;
	free(wk->ep.g);
	wk->ep.g = NULL;
	if (wk->lg && wk->ep.g_charged)
		kgenome_ledger_release(wk->lg, wk->ep.g_charged);       /* (what the releases did not give back: nothing, when every byte went through them) */
	wk->ep.g_bytes = wk->ep.g_charged = 0;
}

void kgenome_diag_walk_ep_drop_graph(struct kgenome_diag_walk *wk)
{
	if (wk)
		ep_graph_free(wk);
}

/* What the cache holds (instructions and their read order), as charged. */
static uint64_t ep_cache_bytes(const struct kgenome_diag_walk *wk)
{
	return (uint64_t)wk->ep.cap * sizeof *wk->ep.v + (uint64_t)wk->ep.cap_ro * sizeof *wk->ep.ro;
}

void kgenome_diag_walk_ep_drop(struct kgenome_diag_walk *wk)
{
	if (!wk)
		return;
	ep_graph_free(wk);
	if (wk->lg && wk->ep.charged)
		kgenome_ledger_release(wk->lg, wk->ep.charged);
	free(wk->ep.v);
	free(wk->ep.ro);
	memset(&wk->ep, 0, sizeof wk->ep);
}

void kgenome_diag_walk_ep_rebind(struct kgenome_diag_walk *wk, struct kgenome_ledger *from, struct kgenome_ledger *to)
{
	const uint64_t have = ep_cache_bytes(wk);

	/* the open descent first: its bytes move with it, or it is given back (the walk then builds its graph from the start, said by ep_adopt_why) */
	if (wk->ep.g) {
		if (from && wk->ep.g_charged)
			kgenome_ledger_release(from, wk->ep.g_charged);
		wk->ep.g_charged = 0;
		if (to && kgenome_ledger_try(to, wk->ep.g_bytes))
			wk->ep.g_charged = wk->ep.g_bytes;
		else if (to)
			ep_graph_free(wk);      /* (nothing charged: the releases give nothing back to either ledger) */
	}
	if (!wk->ep.v)
		return;
	if (from && wk->ep.charged)
		kgenome_ledger_release(from, wk->ep.charged);
	wk->ep.charged = 0;
	if (!to)
		return;
	if (kgenome_ledger_try(to, have)) {
		wk->ep.charged = have;
		return;
	}
	ep_graph_free(wk);              /* (its replay is gone with the cache) */
	free(wk->ep.v);                 /* a cache the new holder has no room for: the walk decodes those instructions itself */
	free(wk->ep.ro);
	memset(&wk->ep, 0, sizeof wk->ep);
}

uint32_t kgenome_diag_walk_ep_adopted(const struct kgenome_diag_walk *wk, uint64_t *n_insn)
{
	if (n_insn)
		*n_insn = wk ? wk->ep_adopted : 0u;
	return wk ? wk->ep_adopt_why : KGENOME_CFG_OBJ_R_NONE;
}

/* ---- the descent's reader: the evidence, and the cache for the walk ---- */

struct ep_run {
	struct kgenome_diag_walk *wk;           /* NULL: nothing is kept (the walk is made already and answered this phase from its own decode) */
	struct kgenome_diag_walk_ep_rd rd;
	int whole;                              /* every instruction read is in the cache */
	const struct kgenome_obj *obj;
	uint64_t size;
	uint32_t n_held;                        /* the cache's first n_held instructions are sorted (cache_sort, after each step of the descent) */
	struct kgenome_cell_insn prev;          /* the instruction before, on this path (push; ret) */
	int have_prev;
	/* the transfers the constant map resolved (the hybrid does not watch them), the first KGENOME_DIAG_WALK_EP_HY_SITES of them */
	uint64_t map_at[KGENOME_DIAG_WALK_EP_HY_SITES];
	uint32_t n_map_at, n_map;
};

static void cache_put(struct ep_run *r, const struct kgenome_cell_insn *in)
{
	struct kgenome_diag_walk_epc *e = &r->wk->ep;

	if (!r->whole)
		return;
	if (e->n == e->cap) {
		const uint32_t nc = e->cap ? e->cap * 2u : 256u;
		const uint64_t more = (uint64_t)(nc - e->cap) * sizeof *e->v;
		struct kgenome_cell_insn *nv;

		if (nc <= e->cap || (r->wk->lg && !kgenome_ledger_try(r->wk->lg, more))) {
			r->whole = 0;   /* SOFT: a cache, refused - the walk decodes the rest itself, said in `refused` and `kept` */
			e->refused = 1;
			return;
		}
		if (!(nv = realloc(e->v, (size_t)nc * sizeof *nv))) {
			if (r->wk->lg)
				kgenome_ledger_release(r->wk->lg, more);
			r->whole = 0;
			e->refused = 1;
			return;
		}
		if (r->wk->lg)
			e->charged += more;
		e->v = nv;
		e->cap = nc;
	}
	e->v[e->n++] = *in;
}

/* The read order (kgenome_diag_walk_epc.ro): one word an instruction cached, bit KGENOME_DIAG_EP_RO_PATH on a path's first. A refusal ends the cache as one of it does (`whole`). */
static void order_put(struct ep_run *r, uint64_t at, int path_start)
{
	struct kgenome_diag_walk_epc *e = &r->wk->ep;

	if (!r->whole)
		return;
	if (e->n_ro == e->cap_ro) {
		const uint32_t nc = e->cap_ro ? e->cap_ro * 2u : 256u;
		const uint64_t more = (uint64_t)(nc - e->cap_ro) * sizeof *e->ro;
		uint64_t *nv;

		if (nc <= e->cap_ro || (r->wk->lg && !kgenome_ledger_try(r->wk->lg, more))) {
			r->whole = 0;
			e->refused = 1;
			return;
		}
		if (!(nv = realloc(e->ro, (size_t)nc * sizeof *nv))) {
			if (r->wk->lg)
				kgenome_ledger_release(r->wk->lg, more);
			r->whole = 0;
			e->refused = 1;
			return;
		}
		if (r->wk->lg)
			e->charged += more;
		e->ro = nv;
		e->cap_ro = nc;
	}
	e->ro[e->n_ro++] = at | (path_start ? KGENOME_DIAG_EP_RO_PATH : 0u);
}

/* The instruction at `off` an earlier descent of this phase read (the sorted part of the cache), NULL when there is none. */
static const struct kgenome_cell_insn *cache_at(const struct ep_run *r, uint64_t off)
{
	const struct kgenome_cell_insn *v;
	uint32_t i;

	if (!r->n_held)
		return NULL;
	v = r->wk->ep.v;
	i = kgenome_diag_wrapper_insn_find(v, r->n_held, off);
	return i < r->n_held && v[i].at == off ? &v[i] : NULL;
}

static int map_resolved(const struct ep_run *r, uint64_t off)
{
	uint32_t i;

	for (i = 0; i < r->n_map_at; i++)
		if (r->map_at[i] == off)
			return 1;
	return 0;
}

/*
 * A TRANSFER THE CONSTANT MAP RESOLVES, as a file offset (KGENOME_BROKEN: none): an indirect jmp or call through a register the map holds, and a `ret` right
 * after a `push` whose value the map holds (push X; ret). Read from the map as it stands BEFORE the instruction (the reader tracks it after). The descent
 * enters the place (cfg.h on_insn), so no emulator is asked about it; a place that is not the object's is not entered.
 */
static uint64_t map_target(const struct ep_run *r, const struct kgenome_cell_insn *in)
{
	uint64_t v, off;

	if (in->op == KGENOME_CELL_RET) {
		if (!r->have_prev || r->prev.op != KGENOME_CELL_PUSH || !kgenome_cell_state_stack_top(&r->rd.st, &v))
			return KGENOME_BROKEN;
	} else if ((in->op == KGENOME_CELL_JMP || in->op == KGENOME_CELL_CALL) && (in->flags & KGENOME_CELL_F_INDIRECT) && in->n_op &&
		   in->o[0].kind == KGENOME_CELL_O_REG) {
		if (!kgenome_cell_state_reg(&r->rd.st, in->o[0].reg, &v))
			return KGENOME_BROKEN;
	} else {
		return KGENOME_BROKEN;
	}
	if (!r->rd.wide)
		v &= 0xffffffffu;
	off = kgenome_image_addr_to_off(r->obj, v);
	return off < r->size ? off : KGENOME_BROKEN;
}

/* Every instruction the descent reads, once (its steps continue one descent: no place is read twice). */
static uint64_t ep_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct ep_run *r = user;
	uint64_t x;

	if (path_start)
		r->have_prev = 0;
	x = path_start ? KGENOME_BROKEN : map_target(r, in);     /* (a path's first instruction: the map is reset there, it holds nothing yet) */
	kgenome_diag_walk_ep_rd_insn(&r->rd, in, path_start);
	if (x != KGENOME_BROKEN) {
		r->n_map++;
		if (r->n_map_at < KGENOME_DIAG_WALK_EP_HY_SITES)
			r->map_at[r->n_map_at++] = in->at;
	}
	if (r->wk) {
		cache_put(r, in);
		order_put(r, in->at, path_start);
	}
	r->prev = *in;
	r->have_prev = 1;
	return x;
}

static int insn_cmp(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_cell_insn *)a)->at, y = ((const struct kgenome_cell_insn *)b)->at;

	return x < y ? -1 : x > y;
}

/* Sort the cache by offset and keep each place once (a place is read once by a descent; kept unique all the same); it then answers a descent made again. */
static void cache_sort(struct ep_run *r)
{
	struct kgenome_diag_walk_epc *e;
	uint32_t i, k;

	if (!r->wk)
		return;
	e = &r->wk->ep;
	if (e->n) {
		qsort(e->v, e->n, sizeof *e->v, insn_cmp);
		for (i = 1, k = 1; i < e->n; i++)
			if (e->v[i].at != e->v[k - 1u].at)
				e->v[k++] = e->v[i];
		e->n = k;
	}
	r->n_held = e->n;
}

/* ---- the hybrid resolution (diag_walk_ep.h) ---- */

#define SEED_MAX (1u + 64u + KGENOME_DIAG_WALK_EP_HY_SITES)

/* One descent of the phase and everything it reads with: the first, and each one the hybrid makes again over the cache. */
struct ep_desc {
	struct kgenome_cfg_obj_ext cx[KGENOME_DIAG_WALK_SEGS];
	uint32_t n_seg;
	struct kgenome_cfg_obj_seed sd[SEED_MAX];
	uint32_t n_sd;
	struct kgenome_cfg_obj_req cq;
	struct kgenome_cfg_obj *g;              /* the one descent (kgenome_cfg_obj_open), kept on the walk for its making (wk->ep.g) or `own` */
	struct kgenome_cfg_obj own;
	struct kgenome_cell_space sp;
	struct kgenome_budget bud;
	struct ep_run r;
	uint64_t n_decoded;
};

/* THE DESCENT IS ONE, IN STEPS (cfg.h, ONE DESCENT IN TWO STEPS): the first opens it from the seeds, each the hybrid adds reads on from the places it was given
 * (kgenome_cfg_obj_more: nothing read again, nothing laid out). No block is laid out here: the walk continues this descent and lays it out once. */
static void descend(struct ep_desc *d, uint32_t from_seed)
{
	const uint64_t f0 = d->g->n_fresh;

	d->r.have_prev = 0;
	if (!from_seed) {
		d->cq.seed = d->sd;
		d->cq.n_seed = d->n_sd;
		(void)kgenome_cfg_obj_open(&d->cq, d->g);
	} else {
		(void)kgenome_cfg_obj_more(&d->cq, d->g, &d->sd[from_seed], d->n_sd - from_seed, KGENOME_CFG_OBJ_B_CALLED);
	}
	d->n_decoded += d->g->n_fresh - (from_seed ? f0 : 0u);
	cache_sort(&d->r);
}

static int in_code(const struct ep_desc *d, uint64_t off)
{
	uint32_t i;

	for (i = 0; i < d->n_seg; i++)
		if (off >= d->cx[i].off && off - d->cx[i].off < d->cx[i].len)
			return 1;
	return 0;
}

struct hy_site {
	uint64_t off, va;                       /* the transfer: its file offset and its address in the file's terms */
	uint8_t hit;
};
struct hy {
	struct hy_site s[KGENOME_DIAG_WALK_EP_HY_SITES];
	uint32_t n;
	struct kgenome_diag_walk_ep_hy *out;
};

/* A transfer through memory that names a FIXED slot (an import, a GOT entry: what the loader fills) is not a site (diag_walk_ep.h). */
static int fixed_slot(const struct ep_run *r, const struct kgenome_cell_insn *in)
{
	return kgenome_cell_slot_of(in, r->rd.wide, 0) != KGENOME_BROKEN;
}

static void site_add(struct hy *h, const struct kgenome_cell_insn *in)
{
	uint32_t i;

	for (i = 0; i < h->n; i++)
		if (h->s[i].off == in->at)
			return;
	if (h->n == KGENOME_DIAG_WALK_EP_HY_SITES) {
		h->out->cut |= KGENOME_DIAG_WALK_EP_HY_CUT_SITES;
		return;
	}
	h->s[h->n].off = in->at;
	h->s[h->n].va = in->at_va;
	h->s[h->n].hit = 0;
	h->n++;
	h->out->n_site = h->n;
}

/* One terminal of the open descent (cfg.h kgenome_cfg_obj_terminals, address order) read as a site: an indirect jump that ends its block, a `ret` right after a
 * `push` in the same block (the push is the instruction before it and the ret is no leader), an indirect call. The instructions are the sorted cache's. */
struct site_rd {
	struct hy *h;
	const struct ep_run *r;
};

static int site_at(void *user, const struct kgenome_cfg_obj_term_at *t)
{
	const struct site_rd *s = user;
	const struct ep_run *r = s->r;
	const struct kgenome_cell_insn *v = r->wk->ep.v, *in;
	uint32_t i;

	if (map_resolved(r, t->at) || !(in = cache_at(r, t->at)))
		return 0;
	if (t->call) {
		if ((t->cflags & KGENOME_CFG_OBJ_C_INDIRECT) && !fixed_slot(r, in))
			site_add(s->h, in);
	} else if (t->term == KGENOME_CFG_OBJ_T_INDIRECT && in->op == KGENOME_CELL_JMP && !fixed_slot(r, in)) {
		site_add(s->h, in);
	} else if (t->term == KGENOME_CFG_OBJ_T_RET && in->op == KGENOME_CELL_RET && !t->lead && (i = (uint32_t)(in - v)) >= 1u &&
		   v[i - 1u].at + v[i - 1u].len == in->at && v[i - 1u].op == KGENOME_CELL_PUSH) {
		site_add(s->h, in);
	}
	return 0;
}

/* The sites of the descent, each once (no layout: the terminals of its records). */
static void sites_collect(struct hy *h, const struct ep_desc *d)
{
	struct site_rd s = { h, &d->r };

	(void)kgenome_cfg_obj_terminals(d->g, site_at, &s);
}

/* Arm every site not reached yet; `delta` takes the file's address to the run's. */
static void sites_arm(struct hy *h, struct kgenome_emu *e, uint64_t delta, uint64_t mask)
{
	uint32_t i;

	for (i = 0; i < h->n; i++)
		if (!h->s[i].hit)
			(void)kgenome_emu_break_at(e, (h->s[i].va + delta) & mask);
}

static int sites_left(const struct hy *h)
{
	uint32_t i;

	for (i = 0; i < h->n; i++)
		if (!h->s[i].hit)
			return 1;
	return 0;
}

/* The object's machine, stopped at its start: the unpack run's own build (emu_unpack.h). */
static struct kgenome_emu *hy_machine(const struct kgenome_diag_walk_ep_req *rq, struct kgenome_emu_unp_report *rep)
{
	if (rq->obj->format == KGENOME_FMT_ELF)
		return kgenome_emu_unp_build(rq->base, rq->size, kgenome_obj_elf(rq->obj), rq->hybrid, rep);
	return kgenome_emu_unp_build_pe(&(const struct kgenome_emu_unp_pe_req){
			.file = rq->base, .n = rq->size, .info = kgenome_obj_pe(rq->obj), .imports = rq->imports, .bud = rq->hybrid, .rep = rep });
}

/* One target the run read at a site: a new seed (and a descent made again), a place already read, or outside the code. 1: a descent was made. */
static int hy_target(struct ep_desc *d, struct kgenome_diag_walk_ep_hy *o, uint64_t tva)
{
	const uint64_t off = kgenome_image_addr_to_off(d->r.obj, tva);
	uint32_t i;

	if (off >= d->r.size || !in_code(d, off)) {
		o->n_outside++;
		return 0;
	}
	for (i = 0; i < d->n_sd; i++)
		if (d->sd[i].off == off)
			break;
	if (i < d->n_sd || cache_at(&d->r, off)) {
		o->n_known++;
		return 0;
	}
	if (o->n_round >= KGENOME_DIAG_WALK_EP_HY_ROUNDS || d->n_sd == SEED_MAX) {
		o->cut |= KGENOME_DIAG_WALK_EP_HY_CUT_ROUNDS;
		return 0;
	}
	d->sd[d->n_sd].off = off;
	d->sd[d->n_sd++].src = KGENOME_FN_S_ENTRY;
	o->n_resolved++;
	o->n_round++;
	descend(d, d->n_sd - 1u);       /* (read on from it: the descent is the one the first step opened) */
	return 1;
}

/*
 * The run: from the object's start until a site is reached, then one step (the transfer itself), then where it went. A new place in the code is a seed of a
 * descent made again (no place decoded twice: the cache answers what was read), whose own new sites are armed. Ends at the slice, at the program's own end,
 * on decisive evidence, or when the descent can go no further.
 */
static void hybrid(const struct kgenome_diag_walk_ep_req *rq, struct ep_desc *d, struct kgenome_diag_walk_ep_hy *o)
{
	struct hy h;
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e;
	uint64_t entry_va, delta, mask;

	memset(&h, 0, sizeof h);
	h.out = o;
	sites_collect(&h, d);
	if (!h.n || !rq->hybrid)
		return;                         /* NONE: nothing to resolve, or none asked (n_site says what was left) */
	if (!d->r.wk || !d->r.whole) {
		o->status = KGENOME_DIAG_WALK_EP_HY_NOCACHE;
		return;
	}
	if (!rq->hybrid->max_insn) {
		o->status = KGENOME_DIAG_WALK_EP_HY_REFUSED;
		return;
	}
	if ((entry_va = kgenome_image_off_to_addr(rq->obj, rq->obj->entry_off)) == KGENOME_BROKEN) {
		o->status = KGENOME_DIAG_WALK_EP_HY_NOMAP;
		return;
	}
	if (!(e = hy_machine(rq, &rep))) {
		o->status = KGENOME_DIAG_WALK_EP_HY_NOMACH;
		return;
	}
	o->status = KGENOME_DIAG_WALK_EP_HY_RAN;
	mask = d->r.rd.wide ? ~0ull : 0xffffffffull;
	delta = rep.entry - entry_va;           /* the run's addresses less the file's (a PE loaded at another base, an ELF's bias) */
	sites_arm(&h, e, delta, mask);
	for (;;) {
		enum kgenome_emu_stop st = kgenome_emu_run(e);
		uint64_t rip;
		uint32_t i;

		/* KNOWN DEFECT HY-RET-AS-FAULT (2026-12-17, M) [sev L]: a PE entry that returns stops FAULT at the sentinel
		 * KGENOME_EMU_UNP_PE_RET_MAGIC, and this records FAULT, so a DllMain that returned TRUE reads as a hybrid fault.
		 * Trigger: wine evr.dll / qasf.dll / qedit.dll (16/14/14 insn). Reproducer: /mnt/games/normtest/fix_ep3b/REPORT.md (F6),
		 * rows dll_main in tests/lib/genome/emu_thm4.c. Fix: one emu_unpack predicate "stopped at RET_MAGIC" shared by
		 * pe_report and this loop, recorded as the program's own end. */
		o->stop = (uint32_t)st;
		if (st == KGENOME_EMU_STOP_BUDGET && sites_left(&h))
			o->cut |= KGENOME_DIAG_WALK_EP_HY_CUT_SLICE;
		if (st != KGENOME_EMU_STOP_INSN)
			break;                  /* the slice, or the program's own end (exit, a fault, a handover) */
		rip = kgenome_emu_get_rip(e);
		for (i = 0; i < h.n && (h.s[i].hit || ((h.s[i].va + delta) & mask) != rip); i++)
			;
		if (i == h.n)
			break;                  /* (no pause but ours is armed on this machine) */
		h.s[i].hit = 1;
		o->n_hit++;
		kgenome_emu_break_del(e, rip);
		st = kgenome_emu_step(e);
		o->stop = (uint32_t)st;
		if (hy_target(d, o, (kgenome_emu_get_rip(e) - delta) & mask)) {
			if (d->r.rd.decisive || d->g->status != KGENOME_OK)
				break;
			sites_collect(&h, d);
			sites_arm(&h, e, delta, mask);
		}
		if (st != KGENOME_EMU_STOP_BUDGET && st != KGENOME_EMU_STOP_INSN)
			break;                  /* the transfer itself ended the run */
	}
	o->insn = kgenome_emu_insn_count(e);
	kgenome_emu_free(e);                    /* (the caller's insn_spent is told here) */
}

/* ---- the phase ---- */

int kgenome_diag_walk_ep(const struct kgenome_diag_walk_ep_req *rq, struct kgenome_diag_walk_ep_res *res)
{
	struct kgenome_fntab_extent seg[KGENOME_DIAG_WALK_SEGS];
	struct ep_desc *d;
	struct kgenome_diag_walk *wk;
	uint64_t code = 0;
	uint32_t i;
	unsigned k;
	int loops = 0;                          /* the loops of the final closure were read */

	if (!res)
		return 0;
	memset(res, 0, sizeof *res);
	for (k = 0; k < KGENOME_DIAG_EV_N; k++)
		res->ev.at[k] = KGENOME_BROKEN;
	res->ev.unknown = KGENOME_DIAG_EV_ALL;
	res->status = KGENOME_BAD_INPUT;
	if (!rq || !rq->wk || !rq->obj || !rq->base || !rq->size || !kgenome_diag_walkable(rq->obj))
		return 0;
	wk = rq->wk;
	kgenome_diag_walk_ep_drop(wk);          /* asked again: what an earlier phase kept is of that one */
	if (rq->obj->arch != KGENOME_ARCH_X86_64 && rq->obj->arch != KGENOME_ARCH_X86) {
		res->status = KGENOME_UNSUPPORTED;      /* the evidence reader is x86 only: every class unknown, nothing read (a decode with no reader is no evidence) */
		return 0;
	}
	if (!(d = calloc(1, sizeof *d))) {      /* (the seeds and the descent's request: too large for a frame the scan's stack also carries) */
		res->status = KGENOME_NOMEM;
		return 0;
	}
	d->n_seg = kgenome_diag_walk_spans(rq->obj, rq->size, seg, KGENOME_DIAG_WALK_SEGS);
	for (i = 0; i < d->n_seg; i++) {
		d->cx[i].off = seg[i].at;
		d->cx[i].len = seg[i].len;
		code += seg[i].len;
	}
	/* the seeds: the entry point, then a PE's TLS callbacks (the walk's own reader of them, kgenome_fntab_pe_tls) */
	if (rq->obj->entry_off < rq->size) {
		d->sd[d->n_sd].off = rq->obj->entry_off;
		d->sd[d->n_sd++].src = KGENOME_FN_S_ENTRY;
	}
	if (rq->obj->format == KGENOME_FMT_PE) {
		struct kgenome_fntab_list l;

		memset(&l, 0, sizeof l);
		kgenome_fntab_pe_tls(kof_buf_make(rq->base, rq->size), kgenome_obj_pe(rq->obj), &l);
		for (i = 0; i < l.n && d->n_sd < 1u + 64u; i++) {
			d->sd[d->n_sd].off = l.v[i].off;
			d->sd[d->n_sd++].src = l.v[i].source;
			res->n_tls++;
		}
		kgenome_fntab_list_free(&l);
	}
	res->n_seed = d->n_sd;
	if (!d->n_sd || !d->n_seg) {
		free(d);
		return 0;               /* nothing that runs is in the code: BAD_INPUT, every class unknown (the gate says so) */
	}
	res->max_insn = rq->max_insn ? rq->max_insn : kgenome_diag_walk_ep_bound(code);

	d->r.obj = rq->obj;
	d->r.size = rq->size;
	kgenome_diag_walk_ep_rd_init(&d->r.rd, rq->obj, rq->base, rq->size, rq->imports, &res->ev);
	kgenome_cell_space_init(&d->sp, rq->obj, rq->base, rq->size);
	d->sp.raw = 1;                  /* the walk's form: what it keeps is what the decoder writes */
	if (kgenome_diag_walk_is_of(wk, rq->base, rq->size)) {
		/* the walk is made: this phase reads its trace when it kept one (else it decodes again: no instruction outlives the walk's making on the scan
		 * path, diag_wrapper_walk.c), and keeps nothing - the walk will not read it */
		(void)kgenome_diag_walk_hold(&d->sp, wk);
		d->g = &d->own;
	} else if ((d->g = calloc(1, sizeof *d->g)) != NULL) {
		d->r.wk = wk;
		d->r.whole = 1;
		wk->ep.base = rq->base;
		wk->ep.size = rq->size;
	} else {
		free(d);
		res->status = KGENOME_NOMEM;
		return 0;
	}

	d->cq.sp = &d->sp;
	d->cq.ext = d->cx;
	d->cq.n_ext = d->n_seg;
	d->cq.max_insn = res->max_insn;
	d->cq.want = KGENOME_CFG_OBJ_Q_SWITCH;  /* direct flow and the jump tables it states; no code pointer (see diag_scan.h) */
	d->cq.anchor.root = KGENOME_BROKEN;
	d->cq.entry = KGENOME_BROKEN;
	d->cq.on_insn = ep_insn;
	d->cq.on_insn_user = &d->r;
	d->cq.stop = &d->r.rd.decisive;
	/* the walk's allocator and ledger, under the walk's own bound of one descent or what the ledger has left (diag_wrapper_reach.c does the same) */
	d->bud.max_bytes = KGENOME_FNTAB_DERIVE_BYTES;
	if (wk->lg && kgenome_ledger_room(wk->lg) < d->bud.max_bytes)
		d->bud.max_bytes = kgenome_ledger_room(wk->lg) ? kgenome_ledger_room(wk->lg) : 1u;
	d->cq.budget = &d->bud;
	d->cq.mem = (struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize };
	wk->ep_mem = 1;                 /* (its bytes are the phase's, kept apart from a walk the holder may have: ep.g_bytes) */
	descend(d, 0);
	/* the transfers it could not follow, resolved by a slice of the run when NOTHING was read (diag_walk_ep.h): the loops of the first closure are read
	 * first, because any class that fired already opens the gate and a slice could change no decision (measured: varlab, the eight K5 objects fired E7
	 * and each spent the whole slice for nothing). The loops are read again only when a descent of the slice changed the closure. */
	if (!d->r.rd.decisive && d->g->status == KGENOME_OK) {
		if (d->r.wk) {
			kgenome_diag_walk_ep_rd_loops(&d->r.rd, d->g, wk->ep.v, wk->ep.n, d->r.whole);
			loops = 1;
			if (!(res->ev.fired & KGENOME_DIAG_EV_ALL)) {
				hybrid(rq, d, &res->hy);
				loops = res->hy.n_round == 0;
			}
		} else if (rq->hybrid) {
			res->hy.status = KGENOME_DIAG_WALK_EP_HY_NOCACHE;   /* the walk was made already: no instruction of this phase in hand to find a site in */
		}
	}
	res->hy.n_map = d->r.n_map;
	res->n_decoded = d->n_decoded;

	res->status = d->g->status;
	res->n_insn = d->g->n_insn;
	res->stopped = d->r.rd.decisive;
	res->kept = d->r.wk ? wk->ep.n : 0;
	if (d->g->status == KGENOME_OK || d->g->status == KGENOME_OVER_BUDGET) {
		if (d->r.wk) {
			if (!loops)
				kgenome_diag_walk_ep_rd_loops(&d->r.rd, d->g, wk->ep.v, wk->ep.n, d->r.whole);
		} else
			res->ev.unknown |= res->ev.fired & KGENOME_DIAG_EV_E7 ? 0u : KGENOME_DIAG_EV_E7;   /* no instructions in hand to read a loop's body */
	} else {
		res->ev.unknown |= KGENOME_DIAG_EV_ALL & ~res->ev.fired;
	}
	/* a descent that did not read its closure (the bound, the ledger) cannot say "no" for a class that needs no graph either */
	if (d->g->status == KGENOME_OVER_BUDGET)
		res->ev.unknown |= (KGENOME_DIAG_EV_E3 | KGENOME_DIAG_EV_E4 | KGENOME_DIAG_EV_E7 | KGENOME_DIAG_EV_E8) & ~res->ev.fired;
	KOF_TRACE("[walk] entry phase: seeds %u (tls %u) insn %llu of %llu status %d stopped %u kept %u decoded %llu fired %#x unknown %#x; hybrid %u sites %u hit %u "
		  "resolved %u known %u outside %u rounds %u map %u insn %llu cut %#x stop %u\n", res->n_seed, res->n_tls, (unsigned long long)res->n_insn,
		  (unsigned long long)res->max_insn, (int)res->status, res->stopped, res->kept, (unsigned long long)res->n_decoded, res->ev.fired, res->ev.unknown,
		  res->hy.status, res->hy.n_site, res->hy.n_hit, res->hy.n_resolved, res->hy.n_known, res->hy.n_outside, res->hy.n_round, res->hy.n_map,
		  (unsigned long long)res->hy.insn, res->hy.cut, res->hy.stop);
	/* THE DESCENT IS KEPT, OPEN, FOR THE WALK (cfg.h, ONE DESCENT IN TWO STEPS): the walk continues it from its paused paths and its pending places and lays the
	 * graph out once (diag_wrapper_reach.c). Not kept when this phase cannot hand it on - the walk is made already, the cache refused part of the instructions
	 * (the walk could not show them to its readers), the descent failed - and given back by the gate on a packer decision (emu_unpack_gate.c). */
	if (d->r.wk && d->r.whole && d->g->live_ && (d->g->status == KGENOME_OK || d->g->status == KGENOME_OVER_BUDGET)) {
		wk->ep.g = d->g;
	} else {
		kgenome_cfg_obj_free(d->g, &d->cq.mem);
		if (d->g != &d->own)
			free(d->g);
	}
	wk->ep_mem = 0;
	free(d);
	return 1;
}
