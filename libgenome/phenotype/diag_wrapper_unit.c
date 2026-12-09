/*
 * diag_wrapper_unit.c - THE UNIT IN HAND (E22, 2026-12-08; owner: "function chính là object block rồi ... block chỉ cắt 1 lần qua walk, dispatch theo
 * cut", "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần", "decode cả block -> CFG -> hash on the go -> match db luôn; lệnh không lưu lâu").
 *
 * The wrapper analysis (summaries, ONE JOB's rest, the levels, pass B) reads the instructions of a function and of what it branches into. It reads
 * them while they are IN HAND, one GROUP at a time, and keeps nothing of them after the group: no record per block or per segment (the block record
 * layer, E11-E19, is deleted: it was a store of every block's effect for the walk's life).
 *
 * A GROUP is a strongly connected part of the walk's graph of functions: a function (an entry block and the blocks it owns, kgenome_cfg_obj_block.fn;
 * a block no entry owns is a unit of its own) depends on what it CALLS (an edge to the callee), and is joined both ways with what it BRANCHES into
 * that is another function's (a jump, a branch, a fall-through, a switch arm into another function's middle or entry: a summary's path reads on
 * there with the caller's state, so both must be in hand together). The groups are made by one Tarjan pass, which emits a group after every group
 * it reaches: CALLEE FIRST. So when a group is analysed, every function it calls outside itself has its answer (its wrapper record), and inside the
 * group a call cycle is iterated with its instructions still in hand (the tseen retry). Memory is the largest group's; a group the ledger cannot hold
 * is cut: not analysed, counted (unit_cut) and said (TRUNCATED), never read again.
 *
 * WHERE THE INSTRUCTIONS COME FROM: the walk's placement (diag_wrapper_reach.c trace_build), each record unpacked once into this group's array.
 * KNOWN LIMIT: a branch from a group to a block the walk holds no record of (a trace cut at its cap) ends the path there (unit_miss, said once).
 */
#include "diag_wrapper_private.h"

/* The unit a walk block belongs to: its owner's entry block, or itself when no entry owns it. */
static inline uint32_t ukey(const struct kgenome_cfg_obj *g, uint32_t b)
{
	return g->b[b].fn < g->n_b ? g->b[b].fn : b;
}

/* The edges of unit `k` made by block `b`: `put` NULL counts them into cnt[k] (and the joins into cnt[k2]); else writes them at pos[]. */
static void uedges(const struct kgenome_cfg_obj *g, uint32_t b, uint32_t *cnt, uint32_t *pos, uint32_t *put)
{
	const struct kgenome_cfg_obj_block *bl = &g->b[b];
	const uint32_t k = ukey(g, b);
	uint32_t i, t[2];

#define UEDGE(from, to) do { if (put) put[pos[from]++] = (to); else cnt[from]++; } while (0)
	t[0] = bl->succ[0];
	t[1] = bl->succ[1];
	for (i = 0; i < 2u; i++) {
		if (t[i] < g->n_b && ukey(g, t[i]) != k) {
			UEDGE(k, ukey(g, t[i]));        /* a branch into another function: joined both ways */
			UEDGE(ukey(g, t[i]), k);
		}
	}
	/* a path that is not ended by the block's last instruction reads on into the block that starts where this one ends (path_next: after a call the walk
	 * proved never returns, a stop, a fall-through): in hand together (M: corp300 259_033_I68 lost a wrapper's node without it, e22/d_a2) */
	if (b + 1u < g->n_b && bl[1].off == bl->off + bl->len && ukey(g, b + 1u) != k &&
	    bl->term != KGENOME_CFG_OBJ_T_RET && bl->term != KGENOME_CFG_OBJ_T_JUMP && bl->term != KGENOME_CFG_OBJ_T_INDIRECT &&
	    bl->term != KGENOME_CFG_OBJ_T_SWITCH && bl->term != KGENOME_CFG_OBJ_T_EXIT) {
		UEDGE(k, ukey(g, b + 1u));
		UEDGE(ukey(g, b + 1u), k);
	}
	if (bl->term == KGENOME_CFG_OBJ_T_SWITCH && g->sw) {
		for (i = 0; i < bl->n_sw && bl->sw_first + i < g->n_sw; i++) {
			const uint32_t s = g->sw[bl->sw_first + i];

			if (s < g->n_b && ukey(g, s) != k) {
				UEDGE(k, ukey(g, s));
				UEDGE(ukey(g, s), k);
			}
		}
	}
	for (i = 0; i < bl->n_call && bl->call_first + i < g->n_call; i++) {
		const struct kgenome_cfg_obj_call *cl = &g->call[bl->call_first + i];

		if (!(cl->flags & KGENOME_CFG_OBJ_C_INDIRECT) && cl->tgt_blk < g->n_b && ukey(g, cl->tgt_blk) != k)
			UEDGE(k, ukey(g, cl->tgt_blk));         /* a call: the callee first */
	}
#undef UEDGE
}

void kgenome_diag_wrapper_units_free(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_units *u)
{
	free(u->key);
	free(u->g0);
	free(u->gid);
	if (u->bytes) {
		kgenome_ledger_release(&c->s->led, u->bytes);
		c->charged -= u->bytes;
	}
	memset(u, 0, sizeof *u);
}

/* The groups of the walk, callee first (Tarjan, iterative). 0 when refused (the ledger, which said so, or memory: said NOMEM). */
int kgenome_diag_wrapper_units_make(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_units *u)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	const uint32_t n = g ? g->n_b : 0u;
	uint32_t *head = NULL, *edge = NULL, *pos = NULL, *idx = NULL, *low = NULL, *st = NULL, *cs = NULL, *ce = NULL;
	uint8_t *on = NULL;
	uint64_t n_e = 0, scratch;
	uint32_t b, nx = 0, sp = 0, csp = 0, nk = 0, ng = 0;
	int ok = 0;

	memset(u, 0, sizeof *u);
	if (!n)
		return 1;
	/* what stays (the keys in group order, the group starts, each unit's group) */
	u->bytes = (uint64_t)n * sizeof *u->key + ((uint64_t)n + 1u) * sizeof *u->g0 + (uint64_t)n * sizeof *u->gid;
	if (!kgenome_diag_wrapper_charge(c, u->bytes)) {
		u->bytes = 0;
		return 0;
	}
	head = calloc((size_t)n + 1u, sizeof *head);
	if (!head)
		goto nomem;
	for (b = 0; b < n; b++)
		uedges(g, b, head + 1, NULL, NULL);
	for (b = 0; b < n; b++)
		n_e += head[b + 1u];
	for (b = 0; b < n; b++)
		head[b + 1u] += head[b];
	/* the scratch of the pass: the edges, and per unit its index, low link, stack mark, the two stacks */
	scratch = n_e * sizeof *edge + (uint64_t)n * (5u * sizeof *idx + sizeof *on);
	if (!kgenome_diag_wrapper_charge(c, scratch))
		goto out_head;
	edge = malloc((size_t)(n_e ? n_e : 1u) * sizeof *edge);
	pos = malloc((size_t)n * sizeof *pos);
	idx = malloc((size_t)n * sizeof *idx);
	low = malloc((size_t)n * sizeof *low);
	st = malloc((size_t)n * sizeof *st);
	cs = malloc((size_t)n * sizeof *cs);
	ce = malloc((size_t)n * sizeof *ce);
	on = calloc(n, 1);
	u->key = malloc((size_t)n * sizeof *u->key);
	u->g0 = malloc(((size_t)n + 1u) * sizeof *u->g0);
	u->gid = malloc((size_t)n * sizeof *u->gid);
	if (!edge || !pos || !idx || !low || !st || !cs || !ce || !on || !u->key || !u->g0 || !u->gid) {
		kgenome_diag_note(c->s, KGENOME_NOMEM);
		goto out;
	}
	memcpy(pos, head, (size_t)n * sizeof *pos);
	for (b = 0; b < n; b++)
		uedges(g, b, NULL, pos, edge);
	for (b = 0; b < n; b++) {
		idx[b] = UINT32_MAX;
		u->gid[b] = UINT32_MAX;
	}
	for (b = 0; b < n; b++) {
		if (ukey(g, b) != b || idx[b] != UINT32_MAX)
			continue;
		/* visit b */
		idx[b] = low[b] = nx++;
		st[sp++] = b;
		on[b] = 1;
		cs[csp] = b;
		ce[csp++] = head[b];
		while (csp) {
			const uint32_t v = cs[csp - 1u];

			if (ce[csp - 1u] < head[v + 1u]) {
				const uint32_t w = edge[ce[csp - 1u]++];

				if (idx[w] == UINT32_MAX) {
					idx[w] = low[w] = nx++;
					st[sp++] = w;
					on[w] = 1;
					cs[csp] = w;
					ce[csp++] = head[w];
				} else if (on[w] && idx[w] < low[v]) {
					low[v] = idx[w];
				}
				continue;
			}
			/* v is done: a root closes its group, every unit above it on the stack */
			if (low[v] == idx[v]) {
				const uint32_t g_start = nk;
				uint32_t w, i, j;

				u->g0[ng] = nk;
				do {
					w = st[--sp];
					on[w] = 0;
					u->gid[w] = ng;
					u->key[nk++] = w;
				} while (w != v);
				/* the group's units in address order (a deterministic order inside it: the old walks were in address order) */
				for (i = g_start + 1u; i < nk; i++) {
					const uint32_t x = u->key[i];

					for (j = i; j > g_start && u->key[j - 1u] > x; j--)
						u->key[j] = u->key[j - 1u];
					u->key[j] = x;
				}
				ng++;
			}
			csp--;
			if (csp) {
				const uint32_t p = cs[csp - 1u];

				if (low[v] < low[p])
					low[p] = low[v];
			}
		}
	}
	u->g0[ng] = nk;
	u->n_g = ng;
	u->n_key = nk;
	ok = 1;
out:
	free(edge);
	free(pos);
	free(idx);
	free(low);
	free(st);
	free(cs);
	free(ce);
	free(on);
	kgenome_ledger_release(&c->s->led, scratch);
	c->charged -= scratch;
out_head:
	free(head);
	if (!ok)
		kgenome_diag_wrapper_units_free(c, u);
	return ok;
nomem:
	kgenome_diag_note(c->s, KGENOME_NOMEM);
	kgenome_diag_wrapper_units_free(c, u);
	return 0;
}

/* The record of the walk's trace AT `off` (a reader on it), when the trace holds one; `end` is where its segment's records end. */
static int unit_rec(const struct kgenome_diag_walk *wk, uint64_t off, struct kgenome_diag_wrapper_reader *r, const uint8_t **end)
{
	uint32_t i;

	for (i = 0; i < wk->n_tseg; i++) {
		const struct kgenome_diag_wrapper_seg *s = &wk->tseg[i];

		if (off >= s->lo && off < s->hi) {
			*end = wk->tr + s->end;
			return kgenome_diag_wrapper_trace_lower(wk, s, off, r) && r->at == off;
		}
	}
	return 0;
}

/* The reader past the record it is on, from the record's header only (its offset and delta where it says them, its length): nothing is unpacked. */
static inline void rec_skip(struct kgenome_diag_wrapper_reader *r)
{
	const uint8_t *p = r->p, *q = p + 7;

	if (p[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT) {
		uint32_t a;

		memcpy(&a, q, 4);
		r->at = a;
		q += 4;
	}
	if (p[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA)
		memcpy(&r->delta, q, 8);
	r->at += p[3];
	r->p = p + p[0];
}

/* The offset the record under `r` says it is at (its own field, or where the one before it ended). */
static inline uint64_t rec_at(const struct kgenome_diag_wrapper_reader *r)
{
	uint32_t a;

	if (!(r->p[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT))
		return r->at;
	memcpy(&a, r->p + 7, 4);
	return a;
}

/* The blocks of unit `k`: an entry block's own (the walk's index, kgenome_diag_walk_fn_blocks), or the one block no entry owns. */
static const uint32_t *unit_blocks(struct kgenome_diag_wrapper_ctx *c, uint32_t k, uint32_t *one, uint32_t *n)
{
	const struct kgenome_cfg_obj *g = c->wk->g;

	if (g->b[k].fn == k)
		return kgenome_diag_walk_fn_blocks(c->wk, k, n);
	*one = k;
	*n = 1;
	return one;
}

/* What the group in hand held, given back (its array's room is kept for the next group: the memory is the largest group's). */
void kgenome_diag_wrapper_unit_drop(struct kgenome_diag_wrapper_ctx *c)
{
	uint32_t i;

	for (i = 0; i < c->n_ublk; i++)
		c->ub0[c->ublk[i]] = UINT32_MAX;
	c->n_ublk = 0;
	c->ur_blk = UINT32_MAX;
}

int kgenome_diag_wrapper_grow(struct kgenome_diag_wrapper_ctx *c, void **v, uint32_t *cap, uint64_t need, size_t each)
{
	uint64_t nc = *cap ? *cap : 256u;
	void *nv;

	if (need <= *cap)
		return 1;
	while (nc < need)
		nc *= 2u;
	if (nc > UINT32_MAX || !kgenome_diag_wrapper_charge(c, (nc - *cap) * each))
		return 0;
	nv = realloc(*v, (size_t)nc * each);
	if (!nv) {
		kgenome_ledger_release(&c->s->led, (nc - *cap) * each);
		c->charged -= (nc - *cap) * each;
		kgenome_diag_note(c->s, KGENOME_NOMEM);
		return 0;
	}
	*v = nv;
	*cap = (uint32_t)nc;
	return 1;
}

/*
 * THE GROUP keys[0, n) IN HAND: which of its blocks the walk's trace holds whole (block b in hand: ub0[b] != UINT32_MAX; the blocks: `ublk`). The
 * instructions stay where the walk put them, in its trace, and are read from there when a path reaches them (kgenome_diag_wrapper_unit_at): ONE
 * carrier. E28: they were unpacked here into an array of the group (80 B an instruction, doubled as it grew), a second carrier of what the trace
 * holds in ~15 B: corp300 019 (sigs db) held one group of 526,919 instructions in 83.9 MB of it, over the scanner's ceiling (e27/acct019.log).
 * Whether a block is whole is read from the records' headers (their offsets and lengths): nothing is unpacked here.
 * 0: the group is cut (the ledger refused its room, or memory): nothing of it is in hand, counted and said TRUNCATED; the caller does not analyse it.
 * A block the trace holds no whole record run of stays out: a path that reaches it ends there (unit_miss).
 */
int kgenome_diag_wrapper_unit_load(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	uint64_t need_b = 0;
	uint32_t k, i, j, one, m;

	kgenome_diag_wrapper_unit_drop(c);
	if (!c->ub0) {
		if (!kgenome_diag_wrapper_charge(c, (uint64_t)g->n_b * sizeof *c->ub0))
			goto cut;
		if (!(c->ub0 = malloc((size_t)g->n_b * sizeof *c->ub0))) {
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			goto cut;
		}
		memset(c->ub0, 0xff, (size_t)g->n_b * sizeof *c->ub0);
	}
	for (k = 0; k < n; k++) {
		(void)unit_blocks(c, keys[k], &one, &m);
		need_b += m;
	}
	if (!kgenome_diag_wrapper_grow(c, (void **)&c->ublk, &c->cap_ublk, need_b ? need_b : 1u, sizeof *c->ublk))
		goto cut;
	for (k = 0; k < n; k++) {
		const uint32_t *fb = unit_blocks(c, keys[k], &one, &m);

		for (i = 0; i < m; i++) {
			const struct kgenome_cfg_obj_block *bl = &g->b[fb[i]];
			struct kgenome_diag_wrapper_reader r;
			const uint8_t *end = NULL;

			if (!bl->n_insn || !unit_rec(c->wk, bl->off, &r, &end))
				continue;
			for (j = 1; j < bl->n_insn; j++) {
				const uint64_t want = r.at + r.p[3];    /* (the record before ends here) */

				rec_skip(&r);
				if (r.p >= end || rec_at(&r) != want)
					break;          /* (the next record is not the block's next instruction: an overlap the trace placed elsewhere) */
			}
			if (j < bl->n_insn)
				continue;               /* not whole: out */
			c->ub0[fb[i]] = 0;
			c->ublk[c->n_ublk++] = fb[i];
		}
	}
	return 1;
cut:
	c->unit_cut++;
	kgenome_diag_note(c->s, KGENOME_TRUNCATED);
	return 0;
}

void kgenome_diag_wrapper_unit_free(struct kgenome_diag_wrapper_ctx *c)
{
	free(c->ublk);
	free(c->ub0);
	c->ublk = c->ub0 = NULL;
	c->cap_ublk = c->n_ublk = 0;
	c->ur_blk = UINT32_MAX;
	/* (their charge is in c->charged, given back with the context) */
}

/*
 * Instruction i of walk block `blk`, read from the walk's trace into `buf`. The reader is kept on the record after the last one read (ur, ur_blk, ur_i),
 * so a path that reads a block in order finds each record where the last read ended; another block, or an earlier instruction, is found again through
 * the trace's index (unit_rec) and the headers before it. Reading a held record is not a decode.
 */
const struct kgenome_diag_wrapper_insn *kgenome_diag_wrapper_unit_at(struct kgenome_diag_wrapper_ctx *c, uint32_t blk, uint32_t i,
		struct kgenome_diag_wrapper_insn *buf)
{
	const struct kgenome_cfg_obj *g = c->wk->g;

	if (!c->ub0 || blk >= g->n_b || c->ub0[blk] == UINT32_MAX) {
		c->unit_miss++;
		if (!c->unit_said) {
			c->unit_said = 1;
			kgenome_diag_note(c->s, KGENOME_TRUNCATED);    /* a path reached code that is not in hand: it ends there, said once */
		}
		return NULL;
	}
	if (i >= g->b[blk].n_insn)
		return NULL;
	if (c->ur_blk != blk || c->ur_i > i) {
		const uint8_t *end;

		if (!unit_rec(c->wk, g->b[blk].off, &c->ur, &end))
			return NULL;            /* (cannot be: the block was found whole when the group was put in hand) */
		c->ur_blk = blk;
		c->ur_i = 0;
	}
	for (; c->ur_i < i; c->ur_i++)
		rec_skip(&c->ur);
	kgenome_diag_wrapper_trace_get(&c->ur, buf);
	c->ur_i++;
	c->unit_reads++;
	return buf;
}

/* Is this instruction an event of a path (diag_wrapper_summary.c, pass B decide on it): a kernel entry, or a control transfer. */
unsigned kgenome_diag_wrapper_ev_of(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_insn *in)
{
	if (kgenome_diag_wrapper_is_kernel_entry(c, in))
		return KGENOME_DIAG_WRAPPER_EV_KERNEL;
	switch (in->op) {
	case KGENOME_CELL_CALL:
	case KGENOME_CELL_JMP:
	case KGENOME_CELL_JCC:
	case KGENOME_CELL_RET:
	case KGENOME_CELL_LOOP:
		return KGENOME_DIAG_WRAPPER_EV_FLOW;
	default:
		return KGENOME_DIAG_WRAPPER_EV_END;
	}
}
