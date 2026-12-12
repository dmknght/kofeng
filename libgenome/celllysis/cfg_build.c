/*
 * cfg_build.c - THE GRAPH OF ONE FUNCTION IS THE WALK'S BLOCKS IT OWNS (cfg.h kgenome_cfg_of_obj). Nothing here cuts: the blocks, their
 * byte starts, instruction counts, terminators and successors are the descent's (cfg_obj.c, kgenome_cfg_obj_build: the one cutter); this
 * lays them out as a `struct kgenome_cfg` and adds what a graph has on top of its blocks (reach, degrees, the calls and system calls of
 * the reachable blocks, the targets of a switch that are the function's own).
 *
 * (E19, 2026-12-08; owner: "block chỉ cắt 1 lần qua walk, dispatch theo cut") kgenome_cfg_build, the second cutter - it cut a function
 * again from a caller-made instruction array (classes, leaders, delay slots, its own jump-table reader `resolve_switches` through a
 * caller's `switch_src`, its own callee callback and `site` marks) - is DELETED, with its request (kgenome_cfg_req) and flags. Nothing on
 * the scan path called it since 2026-12-07 (BLOCK step 2); its tests moved onto the walk (tests/lib/genome/cfg_kit.h ck_walk_cfg). Rules it
 * had that the walk does not, kept as KNOWN DEFECTs at the walk's sinks: E19-TRAP-MID (a trap mid-body), E19-ANNUL (a likely branch's slot),
 * E19-JB-BOUND (a `jb` guard taken into the dispatch); E19-SLOT-TGT (a branch into its own slot) was fixed 2026-12-10.
 */
#include <string.h>

#include "cfg_private.h"
#include <kofdebug.h>

void *kgenome_cfg_alloc(const struct kgenome_cfg_mem *mem, size_t n)
{
	if (!n)
		n = 1;
	return mem && mem->alloc ? mem->alloc(mem->user, n) : malloc(n);
}

void kgenome_cfg_release(const struct kgenome_cfg_mem *mem, void *p, size_t n)
{
	if (!p)
		return;
	if (mem && mem->release)
		mem->release(mem->user, p, n ? n : 1);
	else
		free(p);
}

int kgenome_cfg_over(const struct kgenome_budget *bud, uint64_t bytes)
{
	return bud && bud->max_bytes && bytes > bud->max_bytes;
}

void kgenome_cfg_free(struct kgenome_cfg *g, const struct kgenome_cfg_mem *mem)
{
	if (!g)
		return;
	kgenome_cfg_release(mem, g->b, (size_t)g->n_all * sizeof *g->b);
	kgenome_cfg_release(mem, g->call, (size_t)g->call_cap_ * sizeof *g->call);
	kgenome_cfg_release(mem, g->switch_tgt, (size_t)g->switch_cap_ * sizeof *g->switch_tgt);
	memset(g, 0, sizeof *g);
}

/* Append one resolved target (an instruction index) to the function's switch_tgt array, doubling it as cfg_build.c's
 * other products are grown - budget-checked by the total size, through the caller's allocator. KGENOME_OK, or WHICH refusal:
 * KGENOME_OVER_BUDGET (the allowance) or KGENOME_NOMEM (the allocator) - T1T-8, fixed 2026-11-30: both were 0 and read as NOMEM.
 * On a refusal the caller stops reading this table (cfg.h: a cap is reported, not silent), but every target already pushed -
 * for this site and any earlier one - stays. */
static enum kgenome_status switch_tgt_push(struct kgenome_budget *budget, const struct kgenome_cfg_mem *mem, struct kgenome_cfg *out, uint32_t v)
{
	if (out->n_switch_tgt == out->switch_cap_) {
		const uint32_t newcap = out->switch_cap_ ? out->switch_cap_ * 2u : 64u;
		uint32_t *nv;

		if (kgenome_cfg_over(budget, (uint64_t)newcap * sizeof *nv))
			return (KOF_TRACE("[cut] %s:%d cfg: the switch-target table of %u entries is over the graph's budget\n", __FILE__, __LINE__, newcap), KGENOME_OVER_BUDGET);
		nv = kgenome_cfg_alloc(mem, (size_t)newcap * sizeof *nv);
		if (!nv)
			return KGENOME_NOMEM;
		if (out->switch_tgt) {
			memcpy(nv, out->switch_tgt, (size_t)out->n_switch_tgt * sizeof *nv);
			kgenome_cfg_release(mem, out->switch_tgt, (size_t)out->switch_cap_ * sizeof *nv);
		}
		out->switch_tgt = nv;
		out->switch_cap_ = newcap;
	}
	out->switch_tgt[out->n_switch_tgt++] = v;
	return KGENOME_OK;
}

/*
 * THE ONE RULE of what a graph adds on top of its blocks: `reach` from block 0 (an explicit stack, `stk`: n_all words), in-degrees and edges between
 * reachable blocks, and the calls and system calls of the reachable blocks (out->call holds room for every call and system call of every block).
 */
/* (E16, 2026-12-08) `ob` set (the object's blocks, `blk` the function's among them): the calls of a block are the descent's own (kgenome_cfg_obj.call, read once
 * when the walk was made) and `in` is not read - see kgenome_cfg_of_obj. */
static void graph_finish(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const struct kgenome_cfg_obj *ob, const uint32_t *blk, uint32_t *stk,
			 struct kgenome_cfg *out)
{
	struct kgenome_cfg_block *b = out->b;
	const uint32_t nb = out->n_all;
	uint32_t sp = 0, k;

	b[0].reach = 1;
	stk[sp++] = 0;
	while (sp) {
		const struct kgenome_cfg_block *x = &b[stk[--sp]];
		unsigned e;

		for (e = 0; e < 2u; e++) {
			const uint32_t s = x->succ[e];

			if (s == KGENOME_CFG_NONE)
				continue;
			b[s].in_deg++;
			out->n_edge++;
			if (!b[s].reach) {
				b[s].reach = 1;
				stk[sp++] = s;
			}
		}
	}
	for (k = 0; k < nb; k++) {
		uint32_t q;

		if (!b[k].reach)
			continue;
		out->n_blk++;
		b[k].call_first = out->n_call;
		if (ob) {
			const struct kgenome_cfg_obj_block *w = &ob->b[blk[k]];

			for (q = w->call_first; q < w->call_first + w->n_call && q < ob->n_call; q++) {
				struct kgenome_cfg_call *c;

				/* an ARM linked pair (`mov lr, pc; mov pc, rN`) is the descent's call and not the instruction rule's (kgenome_cfg_isa_call): the graph
				 * keeps the rule's calls, so a pack's keys do not move */
				if (ob->call[q].flags & KGENOME_CFG_OBJ_C_LINKED)
					continue;
				c = &out->call[out->n_call++];
				c->insn = KGENOME_CFG_NONE;
				c->id = 0;
				c->kind = (ob->call[q].flags & KGENOME_CFG_OBJ_C_INDIRECT) ? KGENOME_CFG_CK_INDIRECT : KGENOME_CFG_CK_DIRECT;
				b[k].call_kinds |= (uint8_t)(1u << (c->kind & 7u));
				b[k].n_call++;
			}
			continue;
		}
		for (q = b[k].first; q < b[k].first + b[k].n_insn; q++) {
			const int sys = kgenome_cfg_isa_is_syscall(isa, &in[q]);

			out->n_sys += (uint32_t)sys;
			if (sys || kgenome_cfg_isa_call(isa, &in[q])) {
				struct kgenome_cfg_call *c = &out->call[out->n_call++];

				c->insn = q;
				c->id = 0;
				c->kind = sys ? KGENOME_CFG_CK_SYSCALL : (in[q].flags & KGENOME_CELL_F_INDIRECT) ? KGENOME_CFG_CK_INDIRECT : KGENOME_CFG_CK_DIRECT;
				b[k].call_kinds |= (uint8_t)(1u << (c->kind & 7u));
				b[k].n_call++;
			}
		}
	}
}

/*
 * ---- the graph of one function from the object's blocks (cfg.h kgenome_cfg_of_obj): no cut ----
 *
 * THE ONE MAP of the descent's terminators to the graph's classes. A row says what the block is when its successors are the function's own; a COND or JUMP
 * whose target is another function's block becomes a conditional exit (FALL) or an exit (EXIT) below: a branch out of the function.
 */
static const uint8_t obj_term_class[] = {
	[KGENOME_CFG_OBJ_T_FALL]      = KGENOME_CFG_T_FALL,
	[KGENOME_CFG_OBJ_T_COND]      = KGENOME_CFG_T_COND,
	[KGENOME_CFG_OBJ_T_JUMP]      = KGENOME_CFG_T_JUMP,
	[KGENOME_CFG_OBJ_T_RET]       = KGENOME_CFG_T_EXIT,
	[KGENOME_CFG_OBJ_T_COND_EXIT] = KGENOME_CFG_T_FALL,
	[KGENOME_CFG_OBJ_T_INDIRECT]  = KGENOME_CFG_T_EXIT,
	[KGENOME_CFG_OBJ_T_EXIT]      = KGENOME_CFG_T_EXIT,
	[KGENOME_CFG_OBJ_T_STOP]      = KGENOME_CFG_T_FALL,     /* the flow runs on into bytes not read (the descent's own proof: a stop may return) */
	[KGENOME_CFG_OBJ_T_NORET]     = KGENOME_CFG_T_EXIT,
	[KGENOME_CFG_OBJ_T_SWITCH]    = KGENOME_CFG_T_SWITCH
};

/* The position of walk block `j` among the function's blocks (`blk` increasing), or KGENOME_CFG_NONE: another function's. */
static uint32_t obj_local(const uint32_t *blk, uint32_t n, uint32_t j)
{
	uint32_t lo = 0, hi = n;

	if (j == KGENOME_CFG_NONE)
		return KGENOME_CFG_NONE;
	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (blk[mid] < j)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < n && blk[lo] == j ? lo : KGENOME_CFG_NONE;
}

enum kgenome_status kgenome_cfg_of_obj(const struct kgenome_cfg_obj_fn_req *r, struct kgenome_cfg *out)
{
	const struct kgenome_cfg_isa *isa;
	struct kgenome_cfg_block *b;
	uint32_t *stk, k, i, n_calls_all = 0;
	enum kgenome_status st = KGENOME_OK;

	memset(out, 0, sizeof *out);
	if (!r || !r->g || !r->blk || !r->n_blk || (!r->in && r->n_in)) {
		out->status = KGENOME_BAD_INPUT;
		return out->status;
	}
	isa = kgenome_cfg_isa_of(r->arch);
	if (!isa) {
		out->status = KGENOME_UNSUPPORTED;
		return out->status;
	}
	if (kgenome_cfg_over(r->budget, (uint64_t)r->n_blk * (sizeof *b + sizeof *stk))) {
		KOF_TRACE("[cut] %s:%d cfg: %u blocks need more than the graph's budget\n", __FILE__, __LINE__, (unsigned)r->n_blk);
		out->status = KGENOME_OVER_BUDGET;
		return out->status;
	}
	b = kgenome_cfg_alloc(&r->mem, (size_t)r->n_blk * sizeof *b);
	stk = kgenome_cfg_alloc(&r->mem, (size_t)r->n_blk * sizeof *stk);
	if (!b || !stk) {
		kgenome_cfg_release(&r->mem, b, (size_t)r->n_blk * sizeof *b);
		kgenome_cfg_release(&r->mem, stk, (size_t)r->n_blk * sizeof *stk);
		out->status = KGENOME_NOMEM;
		return out->status;
	}
	memset(b, 0, (size_t)r->n_blk * sizeof *b);
	out->b = b;
	out->n_all = r->n_blk;
	/* each block's first instruction in `in`: both lists are in address order, one merge */
	for (k = 0, i = 0; k < r->n_blk; k++) {
		const struct kgenome_cfg_obj_block *w;
		uint32_t q;

		if (r->blk[k] >= r->g->n_b || (k && r->blk[k] <= r->blk[k - 1u])) {
			st = KGENOME_BAD_INPUT;
			break;
		}
		w = &r->g->b[r->blk[k]];
		if (!r->in) {
			/* THE SHAPE ALONE (no instruction): the block is the descent's, its calls the descent's (graph_finish); `first` indexes nothing */
			b[k].n_insn = w->n_insn;
			b[k].at = w->off - r->g->b[r->blk[0]].off > UINT32_MAX ? UINT32_MAX : (uint32_t)(w->off - r->g->b[r->blk[0]].off);
			b[k].succ[0] = b[k].succ[1] = KGENOME_CFG_NONE;
			for (q = w->call_first; q < w->call_first + w->n_call && q < r->g->n_call; q++)
				n_calls_all += (uint32_t)!(r->g->call[q].flags & KGENOME_CFG_OBJ_C_LINKED);
			continue;
		}
		while (i < r->n_in && r->in[i].at < w->off)
			i++;
		if (i >= r->n_in || r->in[i].at != w->off || w->n_insn > r->n_in - i || !w->n_insn || r->in[i + w->n_insn - 1u].at - w->off >= w->len) {
			st = KGENOME_BAD_INPUT;
			break;
		}
		b[k].first = i;
		b[k].n_insn = w->n_insn;
		b[k].at = r->in[i].at_va < r->va_lo ? 0u : r->in[i].at_va - r->va_lo > UINT32_MAX ? UINT32_MAX : (uint32_t)(r->in[i].at_va - r->va_lo);
		b[k].succ[0] = b[k].succ[1] = KGENOME_CFG_NONE;
		for (q = i; q < i + w->n_insn; q++)
			n_calls_all += (uint32_t)(kgenome_cfg_isa_is_syscall(isa, &r->in[q]) || kgenome_cfg_isa_call(isa, &r->in[q]));
		i += w->n_insn;
	}
	for (k = 0; st == KGENOME_OK && k < r->n_blk; k++) {
		const struct kgenome_cfg_obj_block *w = &r->g->b[r->blk[k]];
		const uint8_t cls = w->term < sizeof obj_term_class ? obj_term_class[w->term] : KGENOME_CFG_T_EXIT;
		const uint32_t t = obj_local(r->blk, r->n_blk, w->succ[0]), f = obj_local(r->blk, r->n_blk, w->succ[1]);
		uint32_t x;

		b[k].term = cls;
		switch (cls) {
		case KGENOME_CFG_T_COND:
			if (t != KGENOME_CFG_NONE) {
				b[k].succ[0] = t;
				b[k].succ[1] = f;
			} else {
				b[k].term = KGENOME_CFG_T_FALL;
				b[k].succ[0] = f;
			}
			break;
		case KGENOME_CFG_T_JUMP:
			if (t != KGENOME_CFG_NONE)
				b[k].succ[0] = t;
			else
				b[k].term = KGENOME_CFG_T_EXIT;
			break;
		case KGENOME_CFG_T_FALL:
			b[k].succ[0] = f;
			break;
		case KGENOME_CFG_T_SWITCH:
			b[k].switch_first = out->n_switch_tgt;
			for (x = 0; x < w->n_sw && st == KGENOME_OK; x++) {
				const uint32_t s = w->sw_first + x < r->g->n_sw ? obj_local(r->blk, r->n_blk, r->g->sw[w->sw_first + x]) : KGENOME_CFG_NONE;

				if (s != KGENOME_CFG_NONE) {
					st = switch_tgt_push(r->budget, &r->mem, out, b[s].first);
					b[k].n_switch += (uint32_t)(st == KGENOME_OK);
				}
			}
			if (!b[k].n_switch)
				b[k].term = KGENOME_CFG_T_EXIT;
			break;
		default:
			break;
		}
		b[k].out_deg = (uint8_t)((b[k].succ[0] != KGENOME_CFG_NONE) + (b[k].succ[1] != KGENOME_CFG_NONE));
	}
	if (st == KGENOME_OK && n_calls_all) {
		if (kgenome_cfg_over(r->budget, (uint64_t)r->n_blk * (sizeof *b + sizeof *stk) + (uint64_t)n_calls_all * sizeof *out->call))
			st = (KOF_TRACE("[cut] %s:%d cfg: %u blocks and %u calls are over the graph's budget\n", __FILE__, __LINE__, (unsigned)r->n_blk, (unsigned)n_calls_all), KGENOME_OVER_BUDGET);
		else if (!(out->call = kgenome_cfg_alloc(&r->mem, (size_t)n_calls_all * sizeof *out->call)))
			st = KGENOME_NOMEM;
		else
			out->call_cap_ = n_calls_all;
	}
	if (st != KGENOME_OK) {
		kgenome_cfg_release(&r->mem, stk, (size_t)r->n_blk * sizeof *stk);
		kgenome_cfg_free(out, &r->mem);
		out->status = st;
		return st;
	}
	graph_finish(isa, r->in, r->in ? NULL : r->g, r->blk, stk, out);
	kgenome_cfg_release(&r->mem, stk, (size_t)r->n_blk * sizeof *stk);
	out->status = r->cut ? KGENOME_TRUNCATED : KGENOME_OK;
	return out->status;
}
