/*
 * libcode.c - the static library's code, from the walk's blocks, the entry routine's argument and where the linker put the library (libcode.h). No string is read or compared.
 */
#include "libcode.h"

#include <stdlib.h>
#include <string.h>

enum kgenome_libcode_case kgenome_libcode_select(const struct kgenome_libcode_probe *p)
{
	if (!p || !p->has_finder)
		return KGENOME_LIBCODE_NONE_FORMAT;
	if (!p->is_static)
		return KGENOME_LIBCODE_NONE_DYNAMIC;
	if (p->symbols_named)
		return KGENOME_LIBCODE_SYMBOLS;
	if (!p->entry_known)
		return KGENOME_LIBCODE_NONE_NOENTRY;
	if (!p->arch_known)
		return KGENOME_LIBCODE_NONE_ARCH;
	return KGENOME_LIBCODE_CODE;
}

const char *kgenome_libcode_case_name(enum kgenome_libcode_case c)
{
	switch (c) {
	case KGENOME_LIBCODE_NONE_FORMAT:     return "none-format";
	case KGENOME_LIBCODE_NONE_DYNAMIC:    return "none-dynamic";
	case KGENOME_LIBCODE_SYMBOLS:         return "symbols";
	case KGENOME_LIBCODE_NONE_NOENTRY:    return "none-noentry";
	case KGENOME_LIBCODE_NONE_ARCH:       return "none-arch";
	case KGENOME_LIBCODE_CODE:            return "code";
	}
	return "?";
}

/* The first argument of a call: rdi of System V x86-64 (the cell's register 7) and x0 of the AArch64 procedure call standard (register 0). The other architectures are not read:
 * x86-32 passes `main` on the stack, ARM 32-bit, MIPS and the rest were not measured (libcode.h). */
int kgenome_libcode_arg0(unsigned arch, uint8_t *reg)
{
	if (arch == KGENOME_ARCH_X86_64)
		*reg = (uint8_t)KGENOME_CELL_REG_DI;
	else if (arch == KGENOME_ARCH_ARM64)
		*reg = 0u;
	else
		return 0;
	return 1;
}

/* The working arrays of one call, one allocation: the members of every function grouped by function (`first`, `mem`), the library flag per function id, the stack of functions
 * whose reach is still to be read and the seeds. A function id is its entry block's index, so each is as long as the walk has blocks. */
struct lc_work {
	uint32_t *first;        /* n_b + 1: where the blocks of function f start in `mem` */
	uint32_t *mem;          /* n_b: block indices, grouped by owner, address order inside a group */
	uint32_t *stk;          /* n_b */
	uint32_t *seed;         /* n_b: the start functions */
	uint8_t  *lib;          /* n_b: 1 when function f is library code */
	uint32_t f0;            /* the entry routine's function id: never declared, never entered */
	uint32_t fmain;         /* the function the entry routine's pointer names */
	uint32_t n_seed;
};

static uint32_t owner_of(const struct kgenome_cfg_obj *g, uint32_t blk)
{
	const uint32_t f = blk < g->n_b ? g->b[blk].fn : KGENOME_CFG_NONE;

	return f < g->n_b ? f : KGENOME_CFG_NONE;
}

/* Mark function `f` library and queue its reach. 1 when it was new. */
static int lc_mark(struct lc_work *w, uint32_t *sp, uint32_t f)
{
	if (f == w->f0 || w->lib[f])
		return 0;
	w->lib[f] = 1;
	w->stk[(*sp)++] = f;
	return 1;
}

/* What a library function reaches: the callee of each direct call, and the block a jump or a fall-through enters when another function owns it. An indirect call has no
 * callee here (tgt_blk NONE) and is not followed: a pointer is how a library reaches a program, never a direct edge. */
static void lc_reach(const struct kgenome_cfg_obj *g, struct lc_work *w, uint32_t *sp, uint32_t f)
{
	uint32_t k;

	for (k = w->first[f]; k < w->first[f + 1u]; k++) {
		const struct kgenome_cfg_obj_block *b = &g->b[w->mem[k]];
		uint32_t c, s;

		for (c = b->call_first; c < b->call_first + b->n_call && c < g->n_call; c++) {
			const uint32_t o = owner_of(g, g->call[c].tgt_blk);

			if (o != KGENOME_CFG_NONE)
				(void)lc_mark(w, sp, o);
		}
		for (s = 0; s < 2u; s++) {
			const uint32_t o = b->succ[s] < g->n_b ? owner_of(g, b->succ[s]) : KGENOME_CFG_NONE;

			if (o != KGENOME_CFG_NONE && o != f)
				(void)lc_mark(w, sp, o);
		}
	}
}

/* WHAT THE CELL STATE DOES NOT KNOW: an AArch64 address is made by `adrp xN, page; add xN, xN, #lo`, and the decoder gives `adrp` as a LEA of an absolute immediate, which the cell state
 * (cell_state.c) forgets, so the first argument is "unknown" at the call on every AArch64 start routine (measured: 8 of 8). Teaching the state is not this file's change (every reader of
 * the state, the diagnose scan among them, would see more constants and its results move), so the one register that matters is followed here: a LEA of an immediate, then an
 * add or sub of an immediate to it. Any other write to a register forgets it, a call forgets all (a callee may overwrite them), and the cell state's own answer wins when it has one. */
struct lc_lv {
	uint64_t v[32];
	uint32_t ok;
};

static void lc_lv_step(struct lc_lv *a, const struct kgenome_cell_insn *in)
{
	const struct kgenome_cell_operand *d;

	if (in->op == KGENOME_CELL_CALL) {
		a->ok = 0;
		return;
	}
	if (!in->n_op)
		return;
	d = &in->o[0];
	if (d->kind != KGENOME_CELL_O_REG || d->reg >= 32u || !(d->flags & KGENOME_CELL_OF_WRITE))
		return;
	if (in->op == KGENOME_CELL_LEA && in->n_op >= 2u && in->o[1].kind == KGENOME_CELL_O_IMM) {
		a->v[d->reg] = in->o[1].imm;
		a->ok |= 1u << d->reg;
		return;
	}
	if ((in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB) && in->n_op == 3u && in->o[1].kind == KGENOME_CELL_O_REG && in->o[2].kind == KGENOME_CELL_O_IMM &&
	    in->o[1].reg < 32u && (a->ok >> in->o[1].reg & 1u)) {
		const uint64_t x = a->v[in->o[1].reg];

		a->v[d->reg] = in->op == KGENOME_CELL_ADD ? x + in->o[2].imm : x - in->o[2].imm;
		a->ok |= 1u << d->reg;
		return;
	}
	if ((in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB) && in->n_op == 2u && in->o[1].kind == KGENOME_CELL_O_IMM && (d->flags & KGENOME_CELL_OF_READ) && (a->ok >> d->reg & 1u)) {
		/* the two-operand form (the decoder writes `add x0, x0, #lo` this way): the destination is also the first source */
		a->v[d->reg] = in->op == KGENOME_CELL_ADD ? a->v[d->reg] + in->o[1].imm : a->v[d->reg] - in->o[1].imm;
		return;
	}
	a->ok &= ~(1u << d->reg);
}

/* STEP 1: the seeds. One cursor over the entry routine's first block; at each call in it the first argument register is read, and a callee that was handed the entry of a function
 * the walk made is a start function. The cursor is stepped over every instruction up to the call (the register is a constant only by what ran before it) and over the call itself. */
static void lc_seeds(const struct kgenome_libcode_req *rq, struct lc_work *w, uint32_t *sp, struct kgenome_libcode_res *res)
{
	const struct kgenome_cfg_obj *g = rq->g;
	const struct kgenome_cfg_obj_block *eb = &g->b[kgenome_cfg_obj_block_at(g, rq->entry)];
	struct kgenome_cell_cur k;
	struct kgenome_cell_insn in;
	struct lc_lv lv;
	uint32_t c;
	uint8_t reg;

	if (!rq->sp || !kgenome_libcode_arg0(rq->sp->arch, &reg) || !rq->sp->off_of_va || !kgenome_cell_seek(&k, rq->entry, 0))
		return;
	memset(&lv, 0, sizeof lv);
	for (c = eb->call_first; c < eb->call_first + eb->n_call && c < g->n_call; c++) {
		const struct kgenome_cfg_obj_call *cl = &g->call[c];
		uint64_t v, t;
		uint32_t fb, callee;

		if (cl->at < rq->entry)
			continue;
		while (k.at < cl->at) {
			if (!kgenome_cell_next(&k, rq->sp, &in))
				return;                         /* the bytes stop decoding: what was read is what there is */
			lc_lv_step(&lv, &in);
		}
		if (k.at != cl->at)
			continue;
		if (!kgenome_cell_reg(&k, reg, &v)) {
			if (!(lv.ok >> reg & 1u))
				continue;
			v = lv.v[reg];
		}
		callee = owner_of(g, cl->tgt_blk);
		t = rq->sp->off_of_va(rq->sp->priv, v);
		if (callee == KGENOME_CFG_NONE || callee == w->f0 || t == KGENOME_BROKEN)
			continue;
		fb = kgenome_cfg_obj_block_at(g, t);
		if (fb >= g->n_b || g->b[fb].off != t)
			continue;
		/* On a BTI target (aarch64) the pointer names a landing pad, `bti c; b main`: a block of no call that ends in one direct jump. It is followed once, to the block it jumps to. */
		if (owner_of(g, fb) != fb && g->b[fb].term == KGENOME_CFG_OBJ_T_JUMP && !g->b[fb].n_call && g->b[fb].succ[0] < g->n_b)
			fb = g->b[fb].succ[0];
		/* the pointer must name the start of code the walk read, outside the entry routine's own body. `main` need not be a function of the table (nothing calls it directly: measured, on
		 * AArch64 its block has no owner), so the block is what is asked, not a function id. */
		if (owner_of(g, fb) == w->f0 || fb == callee)
			continue;                       /* not the start of code of the walk: no start function is shown */
		t = g->b[fb].off;
		if (!res->c_runtime) {
			res->c_runtime = 1;
			res->main_off = t;
			w->fmain = fb;
		}
		if (lc_mark(w, sp, callee))
			w->seed[w->n_seed++] = callee;
	}
	res->n_seed = w->n_seed;
}

/* STEP 3: L0 of one start function: walk down over the declared blocks while the hole to the next lower one is no wider than `gap`. Blocks are in address order. */
static uint64_t lc_edge(const struct kgenome_cfg_obj *g, const struct lc_work *w, uint32_t seed, uint64_t gap)
{
	uint64_t lo = g->b[seed].off;
	uint32_t i;

	for (i = seed; i-- > 0;) {
		const uint32_t f = owner_of(g, i);
		uint64_t end;

		if (f == KGENOME_CFG_NONE || !w->lib[f])
			continue;
		end = g->b[i].off + g->b[i].len;
		if (lo > end && lo - end > gap)
			break;
		if (g->b[i].off < lo)
			lo = g->b[i].off;
	}
	return lo;
}

/* One run of library blocks into the map. 0 when the map refused (the status is the map's). */
static int lc_declare(const struct kgenome_libcode_req *rq, struct kgenome_libcode_res *res, uint64_t lo, uint64_t hi)
{
	struct kgenome_regions_res r;
	enum kgenome_status st;

	if (hi <= lo)
		return 1;
	memset(&r, 0, sizeof r);
	st = kgenome_regions_declare(rq->map, lo, hi - lo, KGENOME_REG_LIBGUESS, &r);
	res->bytes += hi - lo - r.clipped;
	res->analysed += r.analysed;
	if (st == KGENOME_OK || st == KGENOME_TRUNCATED)
		return 1;
	res->status = kgenome_status_merge(res->status, st);
	return 0;
}

enum kgenome_status kgenome_libcode_declare(const struct kgenome_libcode_req *rq, struct kgenome_libcode_res *res)
{
	struct kgenome_libcode_res none;
	const struct kgenome_cfg_obj *g;
	struct lc_work w;
	uint64_t need, lo = 0, hi = 0;
	uint32_t n_b, i, k, sp = 0;
	void *mem;

	if (!res)
		res = &none;
	memset(res, 0, sizeof *res);
	if (!rq || !rq->g || !rq->map)
		return res->status = KGENOME_BAD_INPUT;
	g = rq->g;
	if (!g->fn_made || g->fn_status != KGENOME_OK)
		return res->status = g->fn_made ? g->fn_status : KGENOME_UNSUPPORTED;     /* no ownership, no function: said, nothing declared */
	n_b = g->n_b;
	if (!n_b)
		return res->status = g->status == KGENOME_OK ? KGENOME_OK : KGENOME_TRUNCATED;
	memset(&w, 0, sizeof w);
	w.f0 = owner_of(g, kgenome_cfg_obj_block_at(g, rq->entry));
	if (w.f0 == KGENOME_CFG_NONE)
		return res->status = g->status == KGENOME_OK ? KGENOME_OK : KGENOME_TRUNCATED;     /* the entry is in no function: no root, nothing declared */
	res->entry_owned = 1;
	need = (uint64_t)n_b * (4u * sizeof(uint32_t) + 1u) + sizeof(uint32_t);
	if (rq->led && !kgenome_ledger_charge(rq->led, need))
		return res->status = KGENOME_OVER_BUDGET;
	mem = calloc(1, (size_t)need);
	if (!mem) {
		if (rq->led)
			kgenome_ledger_release(rq->led, need);
		return res->status = KGENOME_NOMEM;
	}
	w.first = mem;
	w.mem = w.first + n_b + 1u;
	w.stk = w.mem + n_b;
	w.seed = w.stk + n_b;
	w.lib = (uint8_t *)(w.seed + n_b);
	w.fmain = KGENOME_CFG_NONE;
	res->status = g->status == KGENOME_OK ? KGENOME_OK : KGENOME_TRUNCATED;

	/* the members of each function, by counting: the blocks are in address order, so each group stays in it */
	for (i = 0; i < n_b; i++) {
		const uint32_t f = owner_of(g, i);

		if (f != KGENOME_CFG_NONE)
			w.first[f + 1u]++;
	}
	for (i = 0; i < n_b; i++)
		w.first[i + 1u] += w.first[i];
	/* `stk` is the fill cursor here and the stack afterwards: nothing is on the stack yet */
	for (i = 0; i < n_b; i++)
		w.stk[i] = w.first[i];
	for (i = 0; i < n_b; i++) {
		const uint32_t f = owner_of(g, i);

		if (f != KGENOME_CFG_NONE)
			w.mem[w.stk[f]++] = i;
	}
	lc_seeds(rq, &w, &sp, res);
	if (!res->c_runtime)
		goto done;                              /* the entry routine is not shown to be a C runtime's: nothing is declared */
	while (sp) {
		const uint32_t f = w.stk[--sp];

		lc_reach(g, &w, &sp, f);
	}
	/* STEP 3, the layout: L0 is the highest of the start functions' edges, and the premise (the program lies below the library) must hold of this file */
	if (rq->gap && !(rq->gap & (rq->gap - 1u)) && rq->gap <= 4096u) {
		uint64_t l0 = 0;

		for (k = 0; k < w.n_seed; k++) {
			const uint64_t e = lc_edge(g, &w, w.seed[k], rq->gap);

			if (e > l0)
				l0 = e;
		}
		if (w.fmain != KGENOME_CFG_NONE && g->b[w.fmain].off < l0 && g->b[w.f0].off < l0) {
			res->layout = 1;
			res->l0 = l0;
			for (i = 0; i < n_b; i++)
				if (g->b[i].fn == i && !w.lib[i] && i != w.f0 && g->b[i].off >= l0) {
					w.lib[i] = 1;
					res->n_layout++;
				}
		}
	}
	/* the declaration: a run of neighbouring library blocks is one range */
	for (i = 0; i < n_b; i++) {
		const struct kgenome_cfg_obj_block *b = &g->b[i];
		const uint32_t f = owner_of(g, i);

		if (f == KGENOME_CFG_NONE || !w.lib[f] || !b->len)
			continue;
		if (b->off + b->len < b->off)
			continue;
		if (hi && b->off == hi) {
			hi += b->len;
			continue;
		}
		if (!lc_declare(rq, res, lo, hi))
			break;
		lo = b->off;
		hi = b->off + b->len;
	}
	if (i == n_b)
		(void)lc_declare(rq, res, lo, hi);
	for (i = 0; i < n_b; i++)
		res->n_fn += w.lib[i] ? 1u : 0u;
done:
	free(mem);
	if (rq->led)
		kgenome_ledger_release(rq->led, need);
	return res->status;
}
