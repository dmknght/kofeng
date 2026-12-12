/*
 * codemap.c - kgenome_codemap_build. See codemap.h for what the table holds and what a syscall number means here.
 *
 * ONE READ OF THE CODE, and a window for each syscall's number. THE READ IS THE WALK'S (E2, 2026-12-07; owner: "tại sao lại có thể loại walk code đoc
 * rồi code map đọc lần nữa"): an object the walk reads (kgenome_diag_walkable) has its references made by the walk's one decode (kgenome_diag_walk_want,
 * KGENOME_DIAG_WALK_T_CODEMAP; diag_walk_obs.c) and this READS that table; it does not read the code again (it read every extent through
 * kgenome_diag_code_run: 20.3 M instructions on corp300, sigs database, the walk had decoded, M one/e2/s0_hist.txt). An object no walk reads (a payload
 * with no header, a PE of another architecture) is read here, once, through kgenome_diag_code_run with no walk - its one decode. Both sources give
 * the same thing: the references (kgenome_codemap_ref_of, one rule) and the runs of contiguous code (the walk's blocks; the read's own run of
 * instructions). A syscall's straight run begins after the last reference before it in its run of code (a branch, a return, a syscall, or the
 * start of the run: bytes that are no code). The number register's value needs the register model, which must be dropped at every place branched
 * to - and a place is known only when the whole read is over (a backward jump names an address already passed). So the model is asked afterwards,
 * for the syscalls only, over the window from the run's start to the syscall (cm_number_at). For a walk's table that is done ONCE, while the walk is
 * made and its trace in hand (kgenome_codemap_walk_numbers, E25): a build from the walk reads nothing.
 */

#include "codemap.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <kofcmp.h>

#include "diag_private.h"
#include "diag_wrapper_private.h"     /* the walk: its table, its blocks, its relocations (kgenome_codemap_walk_numbers) */
#include "../celllysis/celllysis.h"
#include "../celllysis/nucleo.h"
#include "../celllysis/space.h"
#include "../genotype/image/elf_image.h"
#include "../genotype/image/image_addr.h"
#include <kofdebug.h>

struct cm_ext {
	uint64_t at, len;
};

/* A run of contiguous code: instructions each starting where the one before ends, with no byte that is no code between [lo, hi). */
struct cm_span {
	uint64_t lo, hi;
};

struct cm_build {
	struct kgenome_codemap *m;
	struct cm_span *span;
	struct kgenome_diag_walk *wk;
	uint32_t n_span, cap_span;
	uint32_t cap;
	struct kgenome_ledger *led;     /* the runs' (a working table, given back with the build) */
	uint64_t span_bytes;
	const struct kgenome_elf_relocs *relocs;
	struct kgenome_cell_space sp;
	const struct kgenome_obj *obj;
	uint64_t size;
};

/* The code's extents: the object's own, else the whole buffer. Returns how many, in `ext` (malloc'd), 0 on no memory. */
static uint32_t cm_extents(const struct kgenome_obj *obj, uint64_t size, struct cm_ext **ext)
{
	uint32_t n = kgenome_diag_extent_count(obj), i, k = 0;
	struct cm_ext *v = malloc(((size_t)n + 1u) * sizeof *v);

	*ext = v;
	if (!v)
		return 0;
	for (i = 0; i < n; i++) {
		uint64_t at, have = kgenome_diag_extent(obj, i, size, &at);

		if (have) {
			v[k].at = at;
			v[k++].len = have;
		}
	}
	if (!k) {
		v[0].at = 0;
		v[0].len = size;
		k = 1;
	}
	return k;
}

/* `n` more bytes on the ledger `led` (none: 1), counted in `*held`. 0: refused (the ledger said OVER_BUDGET). */
static int cm_charge(struct kgenome_ledger *led, uint64_t *held, uint64_t n)
{
	if (!led)
		return 1;
	if (!kgenome_ledger_charge(led, n))
		return 0;
	*held += n;
	return 1;
}

static void cm_release(struct kgenome_ledger *led, uint64_t *held)
{
	if (led && *held)
		kgenome_ledger_release(led, *held);
	*held = 0;
}

static int cm_push(struct cm_build *b, const struct kgenome_codemap_ref *r)
{
	struct kgenome_codemap *m = b->m;

	if (m->n == b->cap) {
		uint32_t nc = kgenome_grow_cap(b->cap, 1024u);
		struct kgenome_codemap_ref *nv;

		if (!nc || !cm_charge(m->led, &m->charged, (uint64_t)(nc - b->cap) * sizeof *nv))
			return 0;
		if (!(nv = realloc(m->v, (size_t)nc * sizeof *nv)))
			return 0;
		m->v = nv;
		b->cap = nc;
	}
	m->v[m->n++] = *r;
	return 1;
}

/* The kind of reference an instruction is, 0 when it is none. */
static unsigned cm_kind(const struct kgenome_cell_insn *in)
{
	switch (in->op) {
	case KGENOME_CELL_CALL:    return KGENOME_CM_CALL;
	case KGENOME_CELL_JMP:     return KGENOME_CM_JMP;
	case KGENOME_CELL_JCC:     return KGENOME_CM_JCC;
	case KGENOME_CELL_LOOP:    return KGENOME_CM_LOOP;
	case KGENOME_CELL_RET:     return KGENOME_CM_RET;
	case KGENOME_CELL_SYSCALL: return KGENOME_CM_SYSCALL;
	case KGENOME_CELL_INT:
		return in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == 0x80u ? KGENOME_CM_SYSCALL : 0u;
	default:                   return 0;
	}
}

static int cm_cmp_to(const void *a, const void *b, void *u)
{
	const struct kgenome_codemap_ref *v = u;
	const struct kgenome_codemap_ref *x = &v[*(const uint32_t *)a], *y = &v[*(const uint32_t *)b];

	if (x->to != y->to)
		return x->to < y->to ? -1 : 1;
	return x->at < y->at ? -1 : x->at > y->at;
}

/* ordered by (to, at): a shell sort, because qsort_r is not on every host this builds on. */
static void cm_sort_to(struct kgenome_codemap *m)
{
	uint32_t gap, i, j;

	for (gap = m->n_to / 2u; gap; gap /= 2u)
		for (i = gap; i < m->n_to; i++) {
			uint32_t t = m->by_to[i];

			for (j = i; j >= gap && cm_cmp_to(&t, &m->by_to[j - gap], m->v) < 0; j -= gap)
				m->by_to[j] = m->by_to[j - gap];
			m->by_to[j] = t;
		}
}

/*
 * THE REFERENCE OF ONE INSTRUCTION, the one rule both sources use (the walk's report, diag_walk_obs.c, and the read below): what it is, its target as
 * a file offset (the instruction hands it over as an ADDRESS, target_va; the image says the offset). A relocation is applied after (cm_reloc): the
 * walk does not hold the object's relocations.
 */
int kgenome_codemap_ref_of(const struct kgenome_obj *obj, uint64_t size, int identity, const struct kgenome_cell_insn *in, struct kgenome_codemap_ref *r)
{
	const unsigned kind = cm_kind(in);

	if (!kind)
		return 0;
	memset(r, 0, sizeof *r);
	r->at = in->at;
	r->len = in->len;
	r->kind = (uint8_t)kind;
	r->to = KGENOME_BROKEN;
	if (in->flags & KGENOME_CELL_F_INDIRECT)
		r->flags |= KGENOME_CMF_INDIRECT;
	if (kind == KGENOME_CM_SYSCALL && in->op == KGENOME_CELL_INT)
		r->flags |= KGENOME_CMF_INT80;
	if (kind == KGENOME_CM_RET && in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM) {
		r->nr = (uint32_t)in->o[0].imm;
		r->flags |= KGENOME_CMF_POP;
	}
	if (kind != KGENOME_CM_SYSCALL && kind != KGENOME_CM_RET && !(in->flags & KGENOME_CELL_F_INDIRECT) && in->target_va != KGENOME_BROKEN) {
		r->to = identity ? in->target_va : kgenome_image_addr_to_off(obj, in->target_va);
		if (r->to >= size)
			r->to = KGENOME_BROKEN;  /* outside the object: a place the file does not hold */
		if (r->to != KGENOME_BROKEN && r->to <= r->at)
			r->flags |= KGENOME_CMF_BACK;
	}
	return 1;
}

/* A branch whose displacement a relocation patches: the file says nothing about where it goes, the relocation's symbol does. */
static void cm_reloc(const struct kgenome_elf_relocs *relocs, uint64_t size, struct kgenome_codemap_ref *r)
{
	const struct kgenome_elf_reloc *rl;

	if (!relocs || r->kind == KGENOME_CM_SYSCALL || r->kind == KGENOME_CM_RET || !(rl = kgenome_elf_reloc_in(relocs, r->at, r->len)))
		return;
	r->flags = (uint8_t)((r->flags | KGENOME_CMF_RELOC) & ~KGENOME_CMF_BACK);
	r->to = KGENOME_BROKEN;
	/* A DIRECT BRANCH TO A SYMBOL THIS OBJECT DEFINES goes where the relocation says: S + A - P from the end of the instruction
	 * (a .o's `call f` is `e8 00000000` + R_X86_64_PLT32 f-4, so the target is f). Without it a relocatable object had no call graph:
	 * no summary reached a callee, every parameter was "no caller" (lgfix1: the ground truth's C9 on every .o). */
	if (rl->defined && !(r->flags & KGENOME_CMF_INDIRECT) && (r->kind == KGENOME_CM_CALL || r->kind == KGENOME_CM_JMP)) {
		const uint64_t t = rl->sym + (uint64_t)rl->addend + (r->at + r->len - rl->where);

		if (t < size) {
			r->to = t;
			if (r->to <= r->at)
				r->flags |= KGENOME_CMF_BACK;
		}
	}
}

static int cm_push_span(struct cm_build *b, uint64_t lo, uint64_t hi)
{
	if (b->n_span == b->cap_span) {
		uint32_t nc = kgenome_grow_cap(b->cap_span, 256u);
		struct cm_span *nv;

		if (!nc || !cm_charge(b->led, &b->span_bytes, (uint64_t)(nc - b->cap_span) * sizeof *nv))
			return 0;
		if (!(nv = realloc(b->span, (size_t)nc * sizeof *nv)))
			return 0;
		b->span = nv;
		b->cap_span = nc;
	}
	b->span[b->n_span].lo = lo;
	b->span[b->n_span++].hi = hi;
	return 1;
}

/* The read of an object no walk reads: the observer of kgenome_diag_code_run with no walk, its one decode. */
struct cm_obs {
	struct cm_build *b;
	int identity;   /* the object has no load address: the file is its own address space */
	int fail;
	int open;       /* a run of contiguous code is open: [lo, end) */
	uint64_t lo, end;
};

static void cm_close(struct cm_obs *o)
{
	if (o->open && !cm_push_span(o->b, o->lo, o->end))
		o->fail = 1;
	o->open = 0;
}

static void cm_observe(void *user, const struct kgenome_cell_insn *in)
{
	struct cm_obs *o = user;
	struct kgenome_codemap_ref r;

	if (o->fail)
		return;
	if (!in) {
		cm_close(o);    /* a byte that did not decode: nothing is known across it */
		return;
	}
	if (o->open && in->at != o->end)
		cm_close(o);
	if (!o->open) {
		o->open = 1;
		o->lo = in->at;
	}
	o->end = in->at + in->len;
	if (kgenome_codemap_ref_of(o->b->obj, o->b->size, o->identity, in, &r) && !cm_push(o->b, &r))
		o->fail = 1;
}

/* One extent, read once (the object has no walk). 0 when memory ran out. */
static int cm_read_extent(struct cm_build *b, const struct cm_ext *e, uint64_t size, const uint8_t *base)
{
	uint64_t va = kgenome_image_off_to_addr(b->obj, e->at);
	struct cm_obs o = { b, va == KGENOME_BROKEN, 0, 0, 0, 0 };

	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){
		.obj = b->obj, .base = base, .size = size, .off = e->at, .n = e->len,
		.va = o.identity ? e->at : va, .fn = cm_observe, .user = &o });
	cm_close(&o);
	return !o.fail;
}

/* The runs of contiguous code of a walk: its blocks, a block that begins where the one before ends joined to it. 0 when memory ran out. */
static int cm_walk_spans(struct cm_build *b, const struct kgenome_cfg_obj *g)
{
	uint32_t i;

	for (i = 0; g && i < g->n_b; i++) {
		const uint64_t lo = g->b[i].off, hi = lo + g->b[i].len;

		if (!g->b[i].len)
			continue;
		if (b->n_span && b->span[b->n_span - 1u].hi == lo)
			b->span[b->n_span - 1u].hi = hi;        /* a block that begins where the one before ends: one run of code */
		else if (!cm_push_span(b, lo, hi))
			return 0;
	}
	return 1;
}

/* THE WALK'S TABLE (an object the walk reads): its references, with the numbers the walk's making gave its syscalls (kgenome_codemap_walk_numbers).
 * `out->status` is what the table says (a cut walk: OVER_BUDGET, what it read); 0 when there is no table to read - the walk could not be made (NOMEM),
 * the ledger refused the copy (OVER_BUDGET), or it was made without the table registered (BAD_INPUT: a missing product, not read again here). */
static int cm_from_walk(struct cm_build *b, const uint8_t *base, uint64_t size)
{
	struct kgenome_codemap *m = b->m;
	const struct kgenome_codemap_ref *rf;
	enum kgenome_status st;
	uint32_t n;

	if (!kgenome_diag_walk_is_of(b->wk, base, size)) {
		(void)kgenome_diag_walk_want(b->wk, KGENOME_DIAG_WALK_T_CODEMAP);      /* (a walk made here, for this table) */
		if (!kgenome_diag_walk_ensure(b->wk, b->obj, base, size, 0)) {
			m->status = KGENOME_NOMEM;
			return 0;
		}
	}
	rf = kgenome_diag_walk_cmrefs(b->wk, &n, &st);
	if (!rf && st == KGENOME_BAD_INPUT) {
		m->status = KGENOME_BAD_INPUT;
		return 0;
	}
	if (n) {
		if (!cm_charge(m->led, &m->charged, (uint64_t)n * sizeof *m->v)) {
			KOF_TRACE("[cut] %s:%d codemap: %llu entries refused by the ledger\n", __FILE__, __LINE__, (unsigned long long)n);
			m->status = KGENOME_OVER_BUDGET;
			return 0;
		}
		if (!(m->v = malloc((size_t)n * sizeof *m->v))) {
			m->status = KGENOME_NOMEM;
			return 0;
		}
		memcpy(m->v, rf, (size_t)n * sizeof *m->v);
		m->n = b->cap = n;
	}
	m->status = st;
	return 1;
}

/* Where the straight run of the syscall `m->v[k]` begins: the start of its run of contiguous code, or the end of the last reference before it inside
 * that run (a branch, a return or a syscall: the model knows nothing across one). */
static uint64_t cm_run_of(const struct cm_build *b, uint32_t k)
{
	const struct kgenome_codemap_ref *v = b->m->v;
	const uint64_t at = v[k].at;
	uint32_t lo = 0, hi = b->n_span;
	uint64_t run = at;

	while (lo < hi) {               /* the last span that begins at or before `at` */
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (b->span[mid].lo <= at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (lo && at < b->span[lo - 1u].hi)
		run = b->span[lo - 1u].lo;
	if (k && v[k - 1u].at >= run && v[k - 1u].at + v[k - 1u].len <= at)
		run = v[k - 1u].at + v[k - 1u].len;
	return run;
}

/* The register that holds a syscall's number on this object, as the cursor numbers it. -1: none we can read. */
static int cm_sel(const struct kgenome_obj *obj)
{
	const struct kgenome_nucleo_abi *fx;

	if (obj->arch == KGENOME_ARCH_X86 || obj->arch == KGENOME_ARCH_X86_64)
		return KGENOME_CELL_REG_AX;
	fx = kgenome_nucleo_abi_of(obj->arch);
	return fx ? (int)fx->sel : -1;
}

/* The next place at or after `off` that is a branch target, from the by_to order; UINT64_MAX when none. */
static uint64_t cm_next_target(const struct kgenome_codemap *m, uint32_t *p, uint64_t off)
{
	while (*p < m->n_to && m->v[m->by_to[*p]].to < off)
		(*p)++;
	return *p < m->n_to ? m->v[m->by_to[*p]].to : UINT64_MAX;
}

/*
 * The number register at the syscall `sy`, by the register model over its straight run: dropped at every place branched to that the model
 * lands on (nothing is known across a join), read BEFORE the syscall runs. 0 when it holds no constant.
 */
static int cm_number_at(struct cm_build *b, uint64_t at, uint64_t run, int sel, uint64_t *nr)
{
	const struct kgenome_codemap *m = b->m;
	struct kgenome_cell_cur k;
	struct kgenome_cell_insn in;
	uint32_t tp;

	(void)kgenome_codemap_to(m, run, &tp);
	memset(&k, 0, sizeof k);
	if (!kgenome_cell_seek(&k, run, 0))
		return 0;
	while (k.at < at) {
		if (cm_next_target(m, &tp, k.at) == k.at)
			(void)kgenome_cell_seek(&k, k.at, 0);
		if (!kgenome_cell_next(&k, &b->sp, &in))
			return 0;
	}
	if (k.at != at || cm_next_target(m, &tp, k.at) == k.at)
		return 0;
	return kgenome_cell_reg(&k, (uint8_t)sel, nr) && *nr <= 0xffffu;
}

static int cm_index(struct kgenome_codemap *m)
{
	uint32_t i;

	if (!cm_charge(m->led, &m->charged, ((uint64_t)m->n + 1u) * sizeof *m->by_to))
		return 0;
	m->by_to = malloc(((size_t)m->n + 1u) * sizeof *m->by_to);
	if (!m->by_to)
		return 0;
	for (i = 0; i < m->n; i++)
		if (m->v[i].to != KGENOME_BROKEN)
			m->by_to[m->n_to++] = i;
	cm_sort_to(m);
	return 1;
}

static int cm_cmp_at(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_codemap_ref *)a)->at, y = ((const struct kgenome_codemap_ref *)b)->at;

	return x < y ? -1 : x > y;
}

/* The number register of every syscall of `b->m`, from the model over its straight run (cm_number_at), read through `b->sp`. */
static void cm_numbers(struct cm_build *b, int sel)
{
	struct kgenome_codemap *m = b->m;
	uint32_t i;

	for (i = 0; i < m->n; i++) {
		uint64_t nr;

		if (m->v[i].kind == KGENOME_CM_SYSCALL && cm_number_at(b, m->v[i].at, cm_run_of(b, i), sel, &nr)) {
			m->v[i].nr = (uint32_t)nr;
			m->v[i].flags |= KGENOME_CMF_NR;
		}
	}
}

/*
 * THE SYSCALL NUMBERS ARE MADE WITH THE WALK (E25; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần. Lưu vào engine rồi tái sử dụng"): called by
 * kgenome_diag_walk_ensure once a walk that keeps the codemap's table (KGENOME_DIAG_WALK_T_CODEMAP) is built, while its trace is in hand. Each syscall's
 * window (its straight run, cm_run_of) is read once through the trace, with the model dropped at every place a reference goes to - the references
 * relocated by the table registered with the walk (kgenome_diag_walk_routes: the engine's sc_relocs, the one the lineage hands kgenome_codemap_build) -
 * and the number is written on the walk's reference, which every kgenome_codemap_build from this walk copies. (They were read by every build, after the
 * making, from a trace kept for it.) LIMIT: a caller that hands kgenome_codemap_build relocations the walk was not registered with gets numbers made
 * without them (a relocatable object's call holes as branch targets: one more place the model is dropped at). The working tables are the walk's
 * ledger's while they live.
 */
void kgenome_codemap_walk_numbers(struct kgenome_diag_walk *wk, const struct kgenome_obj *obj)
{
	struct kgenome_codemap tm;
	struct cm_build b;
	const int sel = obj ? cm_sel(obj) : -1;
	uint32_t i, n_sys = 0;

	if (!wk || !wk->built || !wk->cm || !wk->n_cm || sel < 0)
		return;
	for (i = 0; i < wk->n_cm; i++)
		n_sys += wk->cm[i].kind == KGENOME_CM_SYSCALL;
	if (!n_sys)
		return;
	memset(&tm, 0, sizeof tm);
	memset(&b, 0, sizeof b);
	tm.led = wk->lg;
	b.led = wk->lg;
	b.m = &tm;
	b.obj = obj;
	b.size = wk->size;
	b.wk = wk;
	if (!cm_charge(tm.led, &tm.charged, (uint64_t)wk->n_cm * sizeof *tm.v) || !(tm.v = malloc((size_t)wk->n_cm * sizeof *tm.v)))
		goto refused;
	memcpy(tm.v, wk->cm, (size_t)wk->n_cm * sizeof *tm.v);
	tm.n = b.cap = wk->n_cm;
	for (i = 0; wk->rt.relocs && i < tm.n; i++)
		cm_reloc(wk->rt.relocs, wk->size, &tm.v[i]);
	if (!cm_index(&tm) || !cm_walk_spans(&b, wk->g))
		goto refused;
	kgenome_cell_space_init(&b.sp, obj, wk->base, wk->size);
	(void)kgenome_diag_walk_hold(&b.sp, wk);
	cm_numbers(&b, sel);
	for (i = 0; i < tm.n; i++) {
		if (tm.v[i].flags & KGENOME_CMF_NR) {
			wk->cm[i].nr = tm.v[i].nr;
			wk->cm[i].flags |= KGENOME_CMF_NR;
		}
	}
	goto out;
refused:
	KOF_TRACE("[cut] %s:%d codemap: the walk's syscall numbers were not made (%s): every build that reads the table says so\n", __FILE__, __LINE__, wk->lg && wk->lg->status == KGENOME_OVER_BUDGET ? "ledger" : "memory");
	/* the walk's syscalls carry no number: the table says so to every build that reads it (its state, kgenome_diag_walk_cmrefs) - never a silent "none" */
	wk->t_status = kgenome_status_merge(wk->t_status, wk->lg && wk->lg->status == KGENOME_OVER_BUDGET ? KGENOME_OVER_BUDGET : KGENOME_NOMEM);
out:
	free(b.span);
	cm_release(b.led, &b.span_bytes);
	kgenome_codemap_free(&tm);
}

/* CONSOLIDATION DEC-2 (2026-10-30, M): KEEP (will be the single table of branches, calls, returns and syscalls with the ordered by_to index; 2 callers:
 * diag_lineage.c, codenotes.c). The references are the walk's (E2; their numbers made with it, E25) or, for an object no walk reads, one read through
 * kgenome_diag_code_run. */
int kgenome_codemap_build(const struct kgenome_obj *obj, const uint8_t *base, uint64_t size,
			  const struct kgenome_elf_relocs *relocs, struct kgenome_diag_walk *wk, struct kgenome_ledger *led,
			  struct kgenome_codemap *out)
{
	struct cm_build b;
	struct cm_ext *ext = NULL;
	struct kgenome_diag_walk *own_wk = NULL;
	uint32_t n, i;
	int sel = cm_sel(obj), ok = 1;
	enum kgenome_status st = KGENOME_OK;

	memset(out, 0, sizeof *out);
	out->led = led;
	if (!obj || !base || !size || sel < 0)
		return 0;
	memset(&b, 0, sizeof b);
	b.m = out;
	b.relocs = relocs;
	b.obj = obj;
	b.size = size;
	b.led = led;
	b.wk = kgenome_diag_walkable(obj) ? wk : NULL;
	/* F12 (E23, E25): an object a walk reads is read through a walk, never by the linear read below (a second path, rule 10): a caller that hands none
	 * (the CFG dialog) has one made here for this table, its one decode. The linear read is for an object no walk reads (!kgenome_diag_walkable) alone. */
	if (!b.wk && kgenome_diag_walkable(obj)) {
		if (!(own_wk = kgenome_diag_walk_new())) {
			out->status = KGENOME_NOMEM;
			return 0;
		}
		b.wk = own_wk;
	}
	if (b.wk) {
		if (!cm_from_walk(&b, base, size)) {
			st = out->status;
			kgenome_codemap_free(out);
			kgenome_diag_walk_free(own_wk);
			out->status = st;
			return 0;
		}
		st = out->status;
	} else {
		kgenome_cell_space_init(&b.sp, obj, base, size);
		n = cm_extents(obj, size, &ext);
		if (!n) {
			free(ext);
			out->status = KGENOME_NOMEM;
			return 0;
		}
		for (i = 0; ok && i < n; i++)
			ok = cm_read_extent(&b, &ext[i], size, base);
		/* The extents are read in the object's order, which is not the order of `at` (segments may come
		 * in descending file order, or overlap): order the refs and keep one per `at`, so that
		 * kgenome_codemap_at's binary search finds every ref there is; the runs the same way. */
		if (ok && n > 1u && out->n > 1u) {
			uint32_t w = 1;

			qsort(out->v, out->n, sizeof *out->v, cm_cmp_at);
			for (i = 1; i < out->n; i++)
				if (out->v[i].at != out->v[w - 1u].at)
					out->v[w++] = out->v[i];
			out->n = w;
		}
		if (ok && n > 1u && b.n_span > 1u)
			qsort(b.span, b.n_span, sizeof *b.span, kof_cmp_u64);
	}
	for (i = 0; ok && relocs && i < out->n; i++)
		cm_reloc(relocs, size, &out->v[i]);
	if (ok)
		ok = cm_index(out);
	if (ok && !b.wk)
		cm_numbers(&b, sel);    /* (an object no walk reads: its windows, decoded; a walk's numbers came with its making) */
	free(b.span);
	cm_release(b.led, &b.span_bytes);
	free(ext);
	kgenome_diag_walk_free(own_wk);
	if (!ok) {
		KOF_TRACE("[cut] %s:%d codemap: the table was not made (%s)\n", __FILE__, __LINE__, led && led->status == KGENOME_OVER_BUDGET ? "ledger" : "memory");
		st = led && led->status == KGENOME_OVER_BUDGET ? KGENOME_OVER_BUDGET : KGENOME_NOMEM;
		kgenome_codemap_free(out);
		out->status = st;
		return 0;
	}
	out->status = st;
	return 1;
}

void kgenome_codemap_free(struct kgenome_codemap *m)
{
	if (!m)
		return;
	free(m->v);
	free(m->by_to);
	cm_release(m->led, &m->charged);
	memset(m, 0, sizeof *m);
}

const struct kgenome_codemap_ref *kgenome_codemap_at(const struct kgenome_codemap *m, uint64_t at)
{
	const uint32_t lo = kof_lower_bound_u64(m->v, m->n, sizeof *m->v, offsetof(struct kgenome_codemap_ref, at), at);

	return lo < m->n && m->v[lo].at == at ? &m->v[lo] : NULL;
}

uint32_t kgenome_codemap_to(const struct kgenome_codemap *m, uint64_t to, uint32_t *first)
{
	uint32_t lo = 0, hi = m->n_to, n = 0;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (m->v[m->by_to[mid]].to < to)
			lo = mid + 1u;
		else
			hi = mid;
	}
	*first = lo;
	while (lo + n < m->n_to && m->v[m->by_to[lo + n]].to == to)
		n++;
	return n;
}
