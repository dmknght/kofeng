/*
 * diag_walk_sig.c - THE CFG SIGNATURE OF EVERY FUNCTION OF THE WALK (E16, 2026-12-08), made once from the walk's blocks and kept with the walk.
 *
 * Owner, verbatim: "function chính là object block rồi ... block chỉ cắt 1 lần qua walk, dispatch theo cut"; "khi block đã có cfg (gắn cfg với block) tức là
 * ngang bằng việc nó đã decode xong rồi"; "decode cả block -> CFG -> hash on the go -> match db luôn; lệnh không lưu lâu"; "chỉ đi 1 lần, decode 1 lần và phân
 * tích 1 lần. Lưu vào engine rồi tái sử dụng".
 *
 * WHAT CHANGED. A function's signature was made per ask by kof_cfgsign_function: a FRAME (phenotype/frame.c) read the function's instructions again through
 * the walk's trace and laid out the walk's blocks of the function over them, then kgenome_cfg_sign. The graph needs no instruction: the blocks, their
 * terminators, successors and calls are the walk's (kgenome_cfg_of_obj with `in` NULL). So every function's signature is made here, once, from the blocks,
 * the first time any reader asks, and every reader after reads it (kgenome_diag_walk_fnsig).
 *
 * THE FUNCTION is an entry block (its `fn` names itself) and the blocks it owns at or above its entry, in address order (kgenome_diag_walk_fn_graph: the
 * one rule, which the lineage, the dominators and the viewer read too). A block it owns BELOW the entry is not in the graph: the frame (deleted E17) read a
 * function's ranges from its entry on, and a pack's keys were made that way (the hashes must not move: KGENOME_CFG_KEY_SEED). LIMIT, named: where the function TABLE gave a function a shorter extent than the blocks its entry owns
 * (a symbol's size that ends before a block the walk gave the function), the frame left those blocks out and this keeps them; E16 measured where (the
 * differential in fix_pipe/one/e16/sig).
 *
 * COST: per function, the graph of its blocks (kgenome_cfg_of_obj: 36 bytes a block, 16 a call, given back at once) and the signing (cfg_sign.c: linear in
 * the shape's nodes); kept: 152 bytes a function (struct kgenome_diag_walk_fsig), through the walk's allocator (charged to the ledger that holds the walk).
 * A refusal is a state on the record (OVER_BUDGET, NOMEM) or, for the table itself, on every ask (fsig_status), and is noted on the walk's ledger.
 */
#include <stdlib.h>
#include <string.h>

#include "diag_walk_sig.h"
#include "diag_wrapper_private.h"
#include "../celllysis/cfg_private.h"
#include "../genotype/image/image_addr.h"   /* kgenome_cfg_shape_call: the one rule of which call is a node of the shape */
#include <kofdebug.h>

#define FNSIG_MAX_BYTES (64ull << 20)   /* what one function's graph and signing may hold (the frame's allowance, kof_cfgsign_function's default) */

static uint8_t state_of(enum kgenome_status st)
{
	switch (st) {
	case KGENOME_UNSUPPORTED: return KGENOME_DIAG_FNSIG_UNSUPPORTED;
	case KGENOME_OVER_BUDGET: return KGENOME_DIAG_FNSIG_OVER_BUDGET;
	case KGENOME_NOMEM: return KGENOME_DIAG_FNSIG_NOMEM;
	default: return KGENOME_DIAG_FNSIG_NONE;
	}
}

/* One function: its graph from the blocks `fb[0, n)` (entry first), signed. */
static void sign_fn(const struct kgenome_cfg_obj *og, unsigned arch, const struct kgenome_cfg_mem mem, const uint32_t *fb, uint32_t n, struct kgenome_diag_walk_fsig *r)
{
	struct kgenome_budget bud;
	struct kgenome_cfg g;
	struct kgenome_cfg_sign sg;
	enum kgenome_status st;
	uint32_t i;

	memset(&bud, 0, sizeof bud);
	bud.max_bytes = FNSIG_MAX_BYTES;
	st = kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = og, .blk = fb, .n_blk = n, .arch = arch, .budget = &bud, .mem = mem }, &g);
	if (st != KGENOME_OK && st != KGENOME_TRUNCATED) {
		r->state = state_of(st);
		r->status = (uint8_t)st;
		kgenome_cfg_free(&g, &mem);
		return;
	}
	memset(&bud, 0, sizeof bud);
	bud.max_bytes = FNSIG_MAX_BYTES;
	st = kgenome_cfg_sign(&(const struct kgenome_cfg_sign_req){ .g = &g, .budget = &bud, .mem = mem }, &sg);
	r->status = (uint8_t)kgenome_status_merge(st, g.status);
	if (st == KGENOME_NOMEM || st == KGENOME_OVER_BUDGET) {
		r->state = state_of(st);
		kgenome_cfg_free(&g, &mem);
		return;
	}
	r->state = KGENOME_DIAG_FNSIG_OK;
	r->n_blk = sg.n_blk;
	r->n_key = sg.n_key;
	r->canon = sg.canon;
	memcpy(r->key, sg.key, sizeof r->key);
	for (i = 0; i < g.n_call && g.call; i++)
		r->n_call += (uint32_t)kgenome_cfg_shape_call(&g.call[i]);
	kgenome_cfg_free(&g, &mem);
}

static enum kgenome_diag_fnsig_state fsig_out(const struct kgenome_diag_walk_fsig *r, struct kgenome_diag_fnsig *out);

uint32_t kgenome_diag_walk_fn_of(const struct kgenome_diag_walk *wk, uint64_t off)
{
	const struct kgenome_cfg_obj *g = wk ? wk->g : NULL;
	const uint32_t b = g && g->fn_made && g->fn_status == KGENOME_OK && off != KGENOME_BROKEN ? kgenome_cfg_obj_block_at(g, off) : KGENOME_CFG_NONE;

	return b == KGENOME_CFG_NONE || g->b[b].fn == KGENOME_CFG_NONE || b < g->b[b].fn ? KGENOME_CFG_NONE : g->b[b].fn;
}

const uint32_t *kgenome_diag_walk_fn_graph(struct kgenome_diag_walk *wk, uint32_t e, uint32_t *n)
{
	const uint32_t *fb = kgenome_diag_walk_fn_blocks(wk, e, n);
	uint32_t j = 0;

	if (!fb)
		return NULL;
	while (j < *n && fb[j] < e)             /* THE RULE: the blocks below the entry are not the graph's (see the head of this file; the blocks are in address order) */
		j++;
	*n -= j;
	return *n ? fb + j : NULL;
}

/* Every function's record, in address order of the entries. */
static void fsig_make(struct kgenome_diag_walk *wk)
{
	const struct kgenome_cfg_obj *g = wk->g;
	uint32_t i, n = 0, k = 0;

	wk->fsig_made = 1;
	wk->fsig_status = KGENOME_OK;
	if (!g || !g->n_b || !g->fn_made || g->fn_status != KGENOME_OK) {
		wk->fsig_status = g && g->status == KGENOME_UNSUPPORTED ? KGENOME_UNSUPPORTED : !g || !g->n_b ? KGENOME_OK : g->fn_made ? g->fn_status : KGENOME_BAD_INPUT;
		return;
	}
	for (i = 0; i < g->n_b; i++)
		n += (uint32_t)(g->b[i].fn == i);
	if (!n)
		return;
	wk->fsig = kgenome_diag_wrapper_walk_alloc(wk, (size_t)n * sizeof *wk->fsig);
	if (!wk->fsig) {
		wk->fsig_status = KGENOME_NOMEM;
		if (wk->lg)
			kgenome_ledger_note(wk->lg, KGENOME_NOMEM);
		return;
	}
	memset(wk->fsig, 0, (size_t)n * sizeof *wk->fsig);
	wk->n_fsig = n;
	for (i = 0; i < g->n_b; i++) {
		struct kgenome_diag_walk_fsig *r;
		const uint32_t *fb;
		uint32_t m = 0;

		if (g->b[i].fn != i)
			continue;
		r = &wk->fsig[k++];
		r->blk = i;
		fb = kgenome_diag_walk_fn_graph(wk, i, &m);
		if (!fb) {
			r->state = KGENOME_DIAG_FNSIG_NOMEM;
			r->status = KGENOME_NOMEM;
			continue;
		}
		sign_fn(g, wk->arch, (struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize },
			fb, m, r);
		if (r->state == KGENOME_DIAG_FNSIG_NOMEM || r->state == KGENOME_DIAG_FNSIG_OVER_BUDGET) {
			if (wk->lg)
				kgenome_ledger_note(wk->lg, (enum kgenome_status)r->status);
		}
	}
}

enum kgenome_diag_fnsig_state kgenome_diag_walk_fnsig(struct kgenome_diag_walk *wk, uint64_t entry_off, struct kgenome_diag_fnsig *out)
{
	const struct kgenome_cfg_obj *g = wk ? wk->g : NULL;
	uint32_t b, lo = 0, hi;

	memset(out, 0, sizeof *out);
	out->status = KGENOME_BAD_INPUT;
	if (!g || !wk->built)
		return KGENOME_DIAG_FNSIG_NONE;
	if (!wk->fsig_made)
		fsig_make(wk);
	if (wk->fsig_status != KGENOME_OK) {
		out->status = wk->fsig_status;
		return (enum kgenome_diag_fnsig_state)state_of(wk->fsig_status);
	}
	b = kgenome_cfg_obj_block_at(g, entry_off);
	if (b == KGENOME_CFG_NONE || g->b[b].off != entry_off || g->b[b].fn != b)
		return KGENOME_DIAG_FNSIG_NONE;
	hi = wk->n_fsig;
	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (wk->fsig[mid].blk < b)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (lo >= wk->n_fsig || wk->fsig[lo].blk != b)
		return KGENOME_DIAG_FNSIG_NONE;
	return fsig_out(&wk->fsig[lo], out);
}

static enum kgenome_diag_fnsig_state fsig_out(const struct kgenome_diag_walk_fsig *r, struct kgenome_diag_fnsig *out)
{
	out->status = (enum kgenome_status)r->status;
	if (r->state != KGENOME_DIAG_FNSIG_OK)
		return (enum kgenome_diag_fnsig_state)r->state;
	out->sign.canon = r->canon;
	out->sign.n_blk = r->n_blk;
	out->sign.n_key = r->n_key;
	memcpy(out->sign.key, r->key, sizeof out->sign.key);
	out->sign.status = out->status;
	out->n_call = r->n_call;
	return KGENOME_DIAG_FNSIG_OK;
}

void kgenome_diag_walk_fsig_free(struct kgenome_diag_walk *wk)
{
	if (wk->fsig)
		kgenome_diag_wrapper_walk_release(wk, wk->fsig, (size_t)wk->n_fsig * sizeof *wk->fsig);
	wk->fsig = NULL;
	wk->n_fsig = 0;
	wk->fsig_made = 0;
	wk->fsig_status = KGENOME_OK;
}

/* ---- the facts of a function's instructions, made for the function in hand (E22: no facts are kept on the walk) ---- */

/* What the memory operands of one instruction add to its block's facts (the rule the frame had, unchanged). */
static uint16_t fact_mem(const struct kgenome_cell_insn *in)
{
	uint16_t pr = 0;
	uint8_t k;

	if (in->op == KGENOME_CELL_LEA)
		return 0;
	for (k = 0; k < in->n_op && k < 2u; k++) {
		const struct kgenome_cell_operand *o = &in->o[k];
		const int bp = o->reg == KGENOME_CELL_REG_BP && o->index == KGENOME_CELL_REG_NONE;
		const int store = (o->flags & KGENOME_CELL_OF_WRITE) && in->op != KGENOME_CELL_CALL && in->op != KGENOME_CELL_JMP &&
				  in->op != KGENOME_CELL_CMP && in->op != KGENOME_CELL_TEST && in->op != KGENOME_CELL_PUSH;

		if (o->kind != KGENOME_CELL_O_MEM || (o->reg == KGENOME_CELL_REG_SP && o->index == KGENOME_CELL_REG_NONE))
			continue;
		/* (a call through a slot names its operand 0 too, and does not write it) */
		pr |= bp ? (uint16_t)(KGENOME_DIAG_BF_BPCELL | (store ? KGENOME_DIAG_BF_BPSTORE : 0u))
			 : (uint16_t)(KGENOME_DIAG_BF_MEMCELL | (store ? KGENOME_DIAG_BF_MEMSTORE : 0u));
	}
	return pr;
}

/* The facts of one instruction, and its frame-pointer word at position `i` of its block (the rule the frame had, unchanged). */
static uint16_t fact_of(const struct kgenome_cell_insn *in, uint32_t i, uint16_t *pos)
{
	uint16_t f = 0;
	const int bpw = (in->wmask & (1ull << KGENOME_CELL_REG_BP)) && in->op != KGENOME_CELL_POP && in->n_op;

	if (i < 4u) {
		if (in->op == KGENOME_CELL_PUSH && in->n_op && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == KGENOME_CELL_REG_BP)
			*pos |= (uint16_t)KGENOME_DIAG_BF_PUSHBP(i);
		else if (in->op == KGENOME_CELL_MOV && in->n_op >= 2u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == KGENOME_CELL_REG_BP &&
			 in->o[1].kind == KGENOME_CELL_O_REG && in->o[1].reg == KGENOME_CELL_REG_SP)
			*pos |= (uint16_t)KGENOME_DIAG_BF_MOVBP(i);
		if (bpw)
			*pos |= (uint16_t)KGENOME_DIAG_BF_BPWR(i);
	} else if (bpw) {
		*pos |= KGENOME_DIAG_BF_BPW_TAIL;
	}
	if (bpw)
		f |= KGENOME_DIAG_BF_BPW_ANY;
	switch (in->op) {
	case KGENOME_CELL_CALL: f |= KGENOME_DIAG_BF_CALL; break;
	case KGENOME_CELL_JMP: f |= KGENOME_DIAG_BF_JMP; break;
	case KGENOME_CELL_PUSH: f |= KGENOME_DIAG_BF_PUSH; break;
	default: break;
	}
	return (uint16_t)(f | fact_mem(in));
}

/* Is walk block `j` one of the function's blocks fb[0, n) (address order: a search). */
static int fn_has(const uint32_t *fb, uint32_t n, uint32_t j)
{
	uint32_t lo = 0, hi = n;

	if (j == KGENOME_CFG_NONE)
		return 0;
	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (fb[mid] < j)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < n && fb[lo] == j;
}

int kgenome_diag_fn_bits(const struct kgenome_diag_fn_bits_req *rq, uint16_t *out)
{
	const struct kgenome_cfg_obj *g = rq ? rq->g : NULL;
	uint32_t k, gi = 0, j = 0;
	int pushed = 0, framed = 0, bad = 0;

	if (!g || !rq->fb || !rq->n || (!rq->in && rq->n_in))
		return 0;
	/* each block's facts from its instructions in hand (sorted by offset), and the frame pointer over the function's first four in address order: `push rbp`
	 * then `mov rbp, rsp`; after that mov no instruction writes rbp but a pop. An instruction between two blocks that no block holds is not counted */
	for (k = 0; k < rq->n; k++) {
		const struct kgenome_cfg_obj_block *b = &g->b[rq->fb[k]];
		uint16_t f = 0, pos = 0;
		uint32_t i = 0;

		while (j < rq->n_in && rq->in[j].at < b->off)
			j++;
		for (; j < rq->n_in && rq->in[j].at - b->off < b->len; j++, i++)
			f |= fact_of(&rq->in[j], i, &pos);
		out[k] = f;
		if (framed || gi >= 4u) {
			bad |= framed && (f & KGENOME_DIAG_BF_BPW_ANY);
			gi += i;
			continue;
		}
		{
			uint32_t p;

			for (p = 0; p < i && p < 4u && !bad; p++, gi++) {
				if (!framed && gi < 4u) {
					if (pos & KGENOME_DIAG_BF_PUSHBP(p))
						pushed = 1;
					else if (pushed && (pos & KGENOME_DIAG_BF_MOVBP(p)))
						framed = 1;
				} else if (framed && (pos & KGENOME_DIAG_BF_BPWR(p))) {
					bad = 1;
				}
			}
			if (i > 4u) {
				gi += i - 4u;
				bad |= framed && (pos & KGENOME_DIAG_BF_BPW_TAIL);
			}
		}
	}
	framed = framed && !bad;
	for (k = 0; k < rq->n; k++) {
		const uint16_t f = out[k];
		uint16_t pr = (uint16_t)(f & (KGENOME_DIAG_BF_MEMCELL | KGENOME_DIAG_BF_MEMSTORE | KGENOME_DIAG_BF_PUSH | KGENOME_DIAG_BF_CALL | KGENOME_DIAG_BF_JMP));

		if (!framed)    /* with no frame pointer, what went through rbp is a place like any other */
			pr |= (uint16_t)((f & KGENOME_DIAG_BF_BPCELL ? KGENOME_DIAG_BF_MEMCELL : 0u) | (f & KGENOME_DIAG_BF_BPSTORE ? KGENOME_DIAG_BF_MEMSTORE : 0u));
		out[k] = pr;
	}
	return 1;
}

/* Does block `b` end in a call or a kernel entry (its last instruction): from the walk's call list and kernel entries, and its instruction starts (no start
 * after the call's own inside the block). x86 only: the kernel entries are recorded there. */
static int ends_in_call(const struct kgenome_diag_walk *wk, const struct kgenome_cfg_obj_block *b)
{
	const struct kgenome_cfg_obj *g = wk->g;
	uint64_t at = KGENOME_BROKEN, x;
	uint32_t lo = 0, hi = wk->n_site;

	if (b->n_call && b->call_first + b->n_call <= g->n_call)
		at = g->call[b->call_first + b->n_call - 1u].at;
	while (lo < hi) {               /* the last kernel entry inside the block */
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (wk->site[mid] < b->off + b->len)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (lo && wk->site[lo - 1u] >= b->off && (at == KGENOME_BROKEN || wk->site[lo - 1u] > at))
		at = wk->site[lo - 1u];
	if (at == KGENOME_BROKEN)
		return 0;
	for (x = at + 1u; x < b->off + b->len; x++)
		if (kgenome_diag_walk_is_start(wk, x))
			return 0;       /* an instruction follows it in the block */
	return 1;
}

int kgenome_diag_walk_fn_returns(const struct kgenome_diag_walk *wk, const uint32_t *fb, uint32_t n)
{
	const struct kgenome_cfg_obj *g = wk ? wk->g : NULL;
	uint32_t top = 0, *stk;
	uint8_t *seen;
	int back = 0;

	/* (the walk's blocks, its call list, its kernel entries and its starts: x86, where the kernel entries are recorded; no instruction is read) */
	if (!g || !fb || !n || (wk->arch != KGENOME_ARCH_X86 && wk->arch != KGENOME_ARCH_X86_64) || !wk->starts_ok)
		return -1;
	stk = malloc((size_t)n * sizeof *stk);
	seen = calloc(n, 1);
	if (!stk || !seen) {
		free(stk);
		free(seen);
		return -1;
	}
	/* the blocks the entry reaches through the function's own edges (as the frame's `reach`), each looked at once */
	stk[top++] = 0;
	seen[0] = 1;
	while (top && !back) {
		const uint32_t q = stk[--top];
		const struct kgenome_cfg_obj_block *b = &g->b[fb[q]];
		const int t_in = (b->term == KGENOME_CFG_OBJ_T_COND || b->term == KGENOME_CFG_OBJ_T_JUMP) && fn_has(fb, n, b->succ[0]);
		uint32_t nx[2], m = 0, x;

		if (b->term == KGENOME_CFG_OBJ_T_RET)
			back = 1;
		else if ((b->term == KGENOME_CFG_OBJ_T_JUMP || b->term == KGENOME_CFG_OBJ_T_COND || b->term == KGENOME_CFG_OBJ_T_INDIRECT ||
			  b->term == KGENOME_CFG_OBJ_T_SWITCH) && !t_in)
			back = 1;       /* a jump, a conditional jump or a loop out of the function, or through a register or memory (a thunk) */
		/* the successors in the function: the taken edge of a branch to its own block, the fall-through of a COND / FALL / STOP into its own block */
		if (t_in)
			nx[m++] = b->succ[0];
		if (b->term == KGENOME_CFG_OBJ_T_COND || b->term == KGENOME_CFG_OBJ_T_FALL || b->term == KGENOME_CFG_OBJ_T_COND_EXIT || b->term == KGENOME_CFG_OBJ_T_STOP) {
			if (fn_has(fb, n, b->succ[1]))
				nx[m++] = b->succ[1];
			else if (b->term != KGENOME_CFG_OBJ_T_COND && !ends_in_call(wk, b))
				back = 1;       /* it runs on into code that is not the function's, and not after a call: the next function's code (RUNS_OUT) */
		}
		for (x = 0; x < m; x++) {
			uint32_t lo = 0, hi = n;

			while (lo < hi) {
				const uint32_t mid = lo + (hi - lo) / 2u;

				if (fb[mid] < nx[x])
					lo = mid + 1u;
				else
					hi = mid;
			}
			if (!seen[lo]) {
				seen[lo] = 1;
				stk[top++] = lo;
			}
		}
	}
	free(stk);
	free(seen);
	return back;
}

/* ---- the graph a viewer draws, with the instructions it shows ---- */

struct vcol {
	struct kgenome_cell_insn *v;
	uint32_t n, cap;
	uint64_t max_bytes, skipped;
	const struct kgenome_cfg_mem *mem;
	int over, nomem;
};

static void vcollect(void *user, const struct kgenome_cell_insn *in)
{
	struct vcol *c = user;

	if (!in) {
		c->skipped++;
		return;
	}
	if (c->over || c->nomem)
		return;
	if (c->n == c->cap) {
		const uint32_t nc = c->cap ? c->cap * 2u : 256u;
		struct kgenome_cell_insn *nv;

		if (nc < c->cap || (uint64_t)nc * sizeof *nv > c->max_bytes) {
			c->over = 1;
			return;
		}
		nv = kgenome_cfg_alloc(c->mem, (size_t)nc * sizeof *nv);
		if (!nv) {
			c->nomem = 1;
			return;
		}
		if (c->n)
			memcpy(nv, c->v, (size_t)c->n * sizeof *nv);
		kgenome_cfg_release(c->mem, c->v, (size_t)c->cap * sizeof *nv);
		c->v = nv;
		c->cap = nc;
	}
	c->v[c->n++] = *in;
}

/* ON REQUEST, NOT THE SCAN PATH (E21): the viewer's display of ONE function (kofexamine's CFG dialog, kof_cfgview_build with keep). It reads that function's
 * instructions again because a display shows them; no scan reader calls it, and the scan's signature is kgenome_diag_walk_fnsig, made from the walk's blocks. */
enum kgenome_status kgenome_diag_fn_view_make(const struct kgenome_diag_fn_view_req *rq, struct kgenome_diag_fn_view *out)
{
	const struct kgenome_cfg_obj *g;
	struct kgenome_budget bud;
	struct vcol col;
	const uint32_t *fb;
	uint32_t e, n = 0;
	uint64_t end, va;
	enum kgenome_status st;

	memset(out, 0, sizeof *out);
	if (!rq || !rq->obj || !rq->base)
		return out->status = KGENOME_BAD_INPUT;
	g = kgenome_diag_walk_is_of(rq->wk, rq->base, rq->size) ? rq->wk->g : NULL;
	e = g && g->n_b && g->fn_made && g->fn_status == KGENOME_OK ? kgenome_cfg_obj_block_at(g, rq->off) : KGENOME_CFG_NONE;
	if (e == KGENOME_CFG_NONE || g->b[e].off != rq->off || g->b[e].fn != e)
		/* (no walk of an architecture with no control-flow rules - the walk refuses it, kgenome_diag_walkable - is UNSUPPORTED, as a walk that says so) */
		return out->status = (g && g->status == KGENOME_UNSUPPORTED) || (!g && !kgenome_cfg_isa_of(rq->obj->arch)) ? KGENOME_UNSUPPORTED : KGENOME_BAD_INPUT;
	fb = kgenome_diag_walk_fn_graph(rq->wk, e, &n);
	if (!fb)
		return out->status = KGENOME_NOMEM;
	end = g->b[fb[n - 1u]].off + g->b[fb[n - 1u]].len;
	if (rq->len && rq->off + rq->len > end)
		end = rq->off + rq->len;        /* (the extent the viewer asked to show: what lies past the last block decodes as text, no block holds it) */
	va = kgenome_image_off_to_addr(rq->obj, rq->off);
	out->mapped = va != KGENOME_BROKEN;
	out->va = out->mapped ? va : rq->off;
	memset(&col, 0, sizeof col);
	col.max_bytes = rq->max_bytes ? rq->max_bytes : FNSIG_MAX_BYTES;
	col.mem = &rq->mem;
	/* the instructions the viewer shows: one run over the function's hull, served by the walk's trace where it holds them */
	kgenome_diag_code_run(&(const struct kgenome_diag_code_req){ .obj = rq->obj, .base = rq->base, .size = rq->size, .off = rq->off,
								 .n = end > rq->size ? rq->size - rq->off : end - rq->off, .va = out->va,
								 .fn = vcollect, .user = &col, .wk = rq->wk });
	/* (bytes of the hull that are no block of the function - padding, data, code the walk did not reach - are read as nothing and counted here; they do not cut the
	 * graph, whose blocks are the walk's and are each found whole in what was read, or the layout refuses them: BAD_INPUT. E17: the graph was called TRUNCATED for
	 * them since E16 - cfg_view_api's objects, walked as payloads now, showed it) */
	out->n_skip = col.skipped;
	if (col.over || col.nomem) {
		kgenome_cfg_release(&rq->mem, col.v, (size_t)col.cap * sizeof *col.v);
		return out->status = col.nomem ? KGENOME_NOMEM : KGENOME_OVER_BUDGET;
	}
	memset(&bud, 0, sizeof bud);
	bud.max_bytes = col.max_bytes;
	st = kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = g, .blk = fb, .n_blk = n, .in = col.v, .n_in = col.n, .arch = rq->obj->arch,
									 .va_lo = out->va, .budget = &bud, .mem = rq->mem }, &out->cfg);
	if (st != KGENOME_OK && st != KGENOME_TRUNCATED) {
		kgenome_cfg_free(&out->cfg, &rq->mem);
		kgenome_cfg_release(&rq->mem, col.v, (size_t)col.cap * sizeof *col.v);
		return out->status = st;
	}
	out->in = col.v;
	out->n_in = col.n;
	out->in_bytes_ = (size_t)col.cap * sizeof *col.v;
	return out->status = st;
}

void kgenome_diag_fn_view_free(struct kgenome_diag_fn_view *v, const struct kgenome_cfg_mem *mem)
{
	if (!v)
		return;
	kgenome_cfg_release(mem, v->in, v->in_bytes_);
	kgenome_cfg_free(&v->cfg, mem);
	memset(v, 0, sizeof *v);
}
