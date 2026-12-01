/*
 * cfg_sign.c - a signature of a function's SHAPE: labels, one Weisfeiler-Lehman round, a multiset, a 64-bit
 * canonical hash and a bottom-32 sketch of the multiset.
 *
 * THE SHAPE GRAPH (owner, 2026-11-30: "cfg bao gồm cả callee. Không cần ngữ nghĩa. cfg là signature hình dạng. Độ bền
 * ở mức similarity nên thay đổi 1, 2 call không ảnh hưởng nhiều"). The signature is not made over the blocks of the
 * graph but over NODES: a reachable block with c calls (every call but a system call, kgenome_cfg_shape_call) is a
 * CHAIN of 1 + c nodes - its head, then one node per call in instruction order - and the chain's last node ends the
 * block its way and carries the block's successors (the heads of the successor blocks). A call carries no identity of
 * its callee: only that the block's flow passes through a call there. The terminator class of a node:
 *   a block with no call      its own term (FALL 0, COND 1, JUMP 2, EXIT 3, SWITCH 4): the node IS the block, so a
 *                             function that makes no call is signed bit for bit as before the calls were added
 *   the head of a chain       FALL (it runs into its first call)
 *   a call inside the chain   SHAPE_T_CALL (7)
 *   the chain's last node     SHAPE_T_CALL when the block falls through, else the block's term + SHAPE_T_CALL_END (8):
 *                             a call that also ends the block its way
 * The count of nodes and edges the canonical hash folds is the shape's (a chain of 1 + c nodes adds c edges). This is
 * the experiment's "call shape" (exp_t1perf/cfgx/cfgx.c, xg_make) built here once, so its measurements hold: see
 * KGENOME_CFG_ANCHOR_MIN (cfg.h) for what it signs, its collisions and its stability under one or two calls added or
 * removed. THE PACK: a CFG block made before 2026-11-30 holds keys of the block-only shape; for a function with no call
 * they are the same keys, for one with calls they are not (no layout, seed or version moved; the owner decides whether
 * such blocks are made again).
 *
 * THE LABEL of a node is (in-degree, out-degree, terminator class) and nothing else - no callee, no jump value, no
 * name, no instruction. That is the measured winner among 100+ candidates of the block-only survey
 * (cfg_decision.md): richer labels (instruction classes, size buckets, call counts, syscalls, loops, dominators)
 * lost recall to build differences or bought nothing; WL0 (no round) made 1491 clean matches a reference function
 * at 0.5, WL2 and deeper fall back to exact matching. (A call as a NODE is not a call count in a label: it changes
 * the graph a round passes over, and was measured on its own, above.)
 *
 * ONE WL ROUND: a node's new label is the hash of its label and of the COMMUTATIVE sums of the labels of its
 * successors and of its predecessors, so it does not depend on the order edges are listed in or on the layout.
 *
 * THE MULTISET of final labels becomes a SET by pairing each label with its k-th occurrence, so the Jaccard of
 * the sets is the multiset Jaccard and a bottom-k sample of the set is a min-hash sketch. The elements are
 * the high 32 bits of mix(label, k); the sketch keeps the 32 smallest DISTINCT ones.
 *
 * NO SORT. The survey's harness sorted the labels twice (1.65 us of 4.0 us a function, M). Neither is needed:
 *   - the canonical hash is a SUM of a mix of each label (a multiset hash: commutative), folded with the node
 *     and edge counts. A sum of independent 64-bit mixes can collide only like a random 64-bit value, and the
 *     canonical hash is a similarity index key, not a defence;
 *   - k is the running count of equal labels, from a small hash table (open addressing, sized to the nodes),
 *     and the bottom-32 is kept as a MAX-HEAP of the 32 smallest distinct elements held in the sketch's own key[]
 *     (no allocation): an element enters only when it is smaller than the root (after the first few nodes that is
 *     rare), replaces it and sifts down; the heap is sorted once when the pass ends. The earlier form kept a sorted
 *     window and moved up to 31 slots for every entry; the keys are the same bit for bit (tests/lib/genome/cfg_sketch.c
 *     runs the earlier form as an oracle) so no pack and no threshold moved.
 * Everything is linear in the nodes.
 *
 * IMPROVE cfg-cost-1 (owner, 2026-10-31): the cost of this pass is accepted for now, because it runs after a decode that is paid anyway.
 * The call nodes raised it from a median 84 ns to 156 ns a function (exp_t1perf/cfgx, agent-measured, against 713 ns for the frame);
 * the early decision (kgenome_cfg_anchor_counts) keeps a function below the floor from reaching here at all. To be optimised later;
 * measure first (callgrind Ir of the whole signing, decode excluded), do not guess.
 *
 * CFG-SMALL-1 (owner, 2026-11-01 removed the floor of 12; 2026-11-07 raised it back to 5 blocks; 2026-11-30 the mean of blocks and
 * calls, 4): functions of a few nodes are not separable by shape alone - cfg_anchor.c and cfg.h's KGENOME_CFG_ANCHOR_MIN have the
 * numbers and the decision.
 *
 * KNOWN LIMIT, from the survey and not repeated as a claim: WL1 does not separate graphs that a deeper
 * refinement would (the regular-graph collisions); tests/lib/genome/cfg_sign.c lists the ones found over every
 * graph of up to five blocks.
 */
#include <string.h>

#include "cfg_private.h"

/* the work of one call, per node of the shape: 4 labels (current, next, predecessor sum, successor sum) and the node itself; per block of the graph, its head node */
struct shape_node {
	uint32_t succ[2];               /* node indices or KGENOME_CFG_NONE */
	uint32_t in_deg;
	uint8_t  out_deg, term;
	uint8_t  pad_[2];
};
#define WORK_PER_NODE  (4u * sizeof(uint64_t) + sizeof(struct shape_node))
#define WORK_PER_BLOCK (2u * sizeof(uint32_t))
#define SHAPE_T_CALL     7u             /* a call node (the block-only classes are 0..4) */
#define SHAPE_T_CALL_END 8u             /* added to a block's own term on the call node that also ends the block */

static uint32_t pow2_at_least(uint32_t n)
{
	uint32_t p = 16u;

	while (p < n && p < 0x80000000u)
		p <<= 1;
	return p;
}

static uint64_t init_label(const struct shape_node *v)
{
	uint64_t h = kgenome_cfg_mix(kgenome_cfg_mix(7u, v->in_deg), v->out_deg);

	return kgenome_cfg_mix(h, v->term);
}

/* The calls of block `b` that are nodes of the shape: its slice of g->call, read only as far as g->call holds (a graph the caller made by hand is not trusted
 * to keep its slices inside the array; kgenome_cfg_build's always do). */
static uint32_t block_calls(const struct kgenome_cfg *g, const struct kgenome_cfg_block *b)
{
	uint32_t k, c = 0;

	for (k = 0; g->call && k < b->n_call && b->call_first < g->n_call && k < g->n_call - b->call_first; k++)
		c += (uint32_t)kgenome_cfg_shape_call(&g->call[b->call_first + k]);
	return c;
}

/* The nodes of the shape: every reachable block and its calls (the count the work area is sized by, and what shape_make lays out). */
static uint64_t shape_count(const struct kgenome_cfg *g)
{
	uint64_t n = 0;
	uint32_t i;

	for (i = 0; i < g->n_all; i++)
		if (g->b[i].reach)
			n += 1u + (uint64_t)block_calls(g, &g->b[i]);
	return n;
}

/* The nodes of the shape (see THE SHAPE GRAPH): head[] and last[] the first and the last node of every reachable block (KGENOME_CFG_NONE for the others),
 * the chains, the edges. Answers the edges. */
static uint32_t shape_make(const struct kgenome_cfg *g, struct shape_node *v, uint32_t *head, uint32_t *last)
{
	uint32_t i, n = 0, e = 0, k;

	for (i = 0; i < g->n_all; i++) {
		const struct kgenome_cfg_block *b = &g->b[i];
		uint32_t c;

		head[i] = last[i] = KGENOME_CFG_NONE;
		if (!b->reach)
			continue;
		c = block_calls(g, b);
		head[i] = n;
		for (k = 0; k < c; k++) {               /* the head and the calls before the last: each runs into the next node */
			struct shape_node *x = &v[n + k];

			x->succ[0] = KGENOME_CFG_NONE;
			x->succ[1] = n + k + 1u;
			x->out_deg = 1;
			x->term = (uint8_t)(k ? SHAPE_T_CALL : KGENOME_CFG_T_FALL);
			x->in_deg = k ? 1u : 0u;
			e++;
		}
		v[n + c].term = (uint8_t)(!c ? b->term : b->term == KGENOME_CFG_T_FALL ? SHAPE_T_CALL : b->term + SHAPE_T_CALL_END);
		v[n + c].in_deg = c ? 1u : 0u;
		last[i] = n + c;
		n += 1u + c;
	}
	for (i = 0; i < g->n_all; i++) {
		const struct kgenome_cfg_block *b = &g->b[i];
		struct shape_node *x;

		if (!b->reach)
			continue;
		x = &v[last[i]];
		x->out_deg = 0;
		for (k = 0; k < 2u; k++) {
			const uint32_t s = b->succ[k];

			x->succ[k] = KGENOME_CFG_NONE;
			if (s == KGENOME_CFG_NONE || s >= g->n_all || head[s] == KGENOME_CFG_NONE)
				continue;
			x->succ[k] = head[s];
			x->out_deg++;
			v[head[s]].in_deg++;
			e++;
		}
	}
	return e;
}

/* One round over the nodes: cur -> cur. */
static void wl_round(const struct shape_node *v, uint32_t n, uint64_t *cur, uint64_t *nxt, uint64_t *sp, uint64_t *ss)
{
	uint32_t i;

	memset(sp, 0, (size_t)n * sizeof *sp);
	memset(ss, 0, (size_t)n * sizeof *ss);
	for (i = 0; i < n; i++) {
		unsigned e;

		for (e = 0; e < 2u; e++) {
			const uint32_t s = v[i].succ[e];

			if (s == KGENOME_CFG_NONE)
				continue;
			ss[i] += kgenome_cfg_mix(cur[s], 2u);
			sp[s] += kgenome_cfg_mix(cur[i], 1u);
		}
	}
	for (i = 0; i < n; i++)
		nxt[i] = kgenome_cfg_mix(kgenome_cfg_mix(cur[i], sp[i]), ss[i]);
}

/*
 * THE BOTTOM-32 FORM. While a sketch is being made key[0..m) is a max-heap of the 32 smallest elements seen, duplicates counted (unordered
 * until it holds 32, then heapified); sketch_close sorts it ascending, which is what the pack and the compare read. An element enters only
 * when the heap is not full or it is below the root, so a rejected element costs one compare.
 *
 * EXACT, NOT APPROXIMATE. The heap is the 32 smallest of the MULTISET of elements. When those 32 are pairwise different they are also the 32
 * smallest DISTINCT values (a distinct value below the largest held would have a place among them), which is the sketch. When two are equal
 * (two labels whose 32-bit keys collide: about n^2 / 2^33 for n elements, so rare, but not impossible and a test builds one) the heap may hold fewer
 * distinct values than it should, sketch_close says so and the sketch is made again with `strict`, which refuses an element already
 * held by a branch-free scan of at most 32 words (done only for an element that would enter). The common pass has no such scan: with it, a sketch of 40 random
 * elements took 628 ns against 418 ns (tests/lib/genome/cfg_sketch.c --bench, agent-reported).
 */
static void heap_down(uint32_t *key, uint32_t n, uint32_t p)
{
	for (;;) {
		uint32_t c = 2u * p + 1u, big = p, t;

		if (c < n && key[c] > key[big])
			big = c;
		if (c + 1u < n && key[c + 1u] > key[big])
			big = c + 1u;
		if (big == p)
			return;
		t = key[p];
		key[p] = key[big];
		key[big] = t;
		p = big;
	}
}

static int sketch_has(const uint32_t *key, uint32_t m, uint32_t e)
{
	uint32_t i, d = 0;

	for (i = 0; i < m; i++)
		d |= (uint32_t)(key[i] == e);
	return (int)d;
}

static void sketch_add(uint32_t *key, uint32_t *m, uint32_t e, int strict)
{
	if (*m < KGENOME_CFG_KEYS) {
		if (strict && sketch_has(key, *m, e))
			return;
		key[(*m)++] = e;
		if (*m == KGENOME_CFG_KEYS) {
			uint32_t k;

			for (k = KGENOME_CFG_KEYS / 2u; k-- > 0;)
				heap_down(key, KGENOME_CFG_KEYS, k);
		}
		return;
	}
	if (e >= key[0] || (strict && sketch_has(key, KGENOME_CFG_KEYS, e)))
		return;
	key[0] = e;
	heap_down(key, KGENOME_CFG_KEYS, 0);
}

/* End of a pass: sort ascending, the order every reader of a sketch expects. Returns 1 when the elements are pairwise different (the sketch is final). */
static int sketch_close(uint32_t *key, uint32_t m)
{
	uint32_t i, j, dup = 0;

	for (i = 1; i < m; i++) {
		const uint32_t x = key[i];

		for (j = i; j && key[j - 1u] > x; j--)
			key[j] = key[j - 1u];
		key[j] = x;
	}
	for (i = 1; i < m; i++)
		dup |= (uint32_t)(key[i] == key[i - 1u]);
	return !dup;
}

/* The element of the k-th occurrence of `lab` in a multiset: count in a small open-addressing table (count 0 = free), keep the bottom 32. */
struct occ {
	uint64_t *lab;
	uint32_t *cnt;
	uint32_t mask;         /* table size - 1 */
};

static void occ_add(struct occ *t, uint64_t lab, uint32_t *key, uint32_t *m)
{
	uint32_t slot = (uint32_t)(lab ^ (lab >> 32)) & t->mask, run;

	while (t->cnt[slot] && t->lab[slot] != lab)
		slot = (slot + 1u) & t->mask;
	if (!t->cnt[slot])
		t->lab[slot] = lab;
	run = t->cnt[slot]++;
	sketch_add(key, m, kgenome_cfg_key(lab, run), 0);
}

/*
 * End of a multiset's pass. When the sketch came out with two equal elements (see THE BOTTOM-32 FORM) it is made again from the TABLE, which holds every
 * distinct label with its count, so it holds every element of the multiset (label, 0..count-1) whatever order they arrived in; the sketch is a set function,
 * so the order does not matter, and this time an element already held is refused.
 */
static void occ_close(const struct occ *t, uint32_t *key, uint32_t *m)
{
	uint32_t slot, run;

	if (sketch_close(key, *m))
		return;
	memset(key, 0, KGENOME_CFG_KEYS * sizeof *key);
	*m = 0;
	for (slot = 0; slot <= t->mask; slot++)
		for (run = 0; run < t->cnt[slot]; run++)
			sketch_add(key, m, kgenome_cfg_key(t->lab[slot], run), 1);
	sketch_close(key, *m);
}

/* The structural part over the shape's `n` nodes (THE SHAPE GRAPH): labels, WL rounds, canonical hash, sketch. `mem` holds 4 label arrays of n, the table
 * (`cap` slots), the n nodes and two indices per block of the graph, in that order (kgenome_cfg_sign sized it). */
static void sign_struct(const struct kgenome_cfg_sign_req *r, uint8_t *mem, uint32_t n, uint32_t cap, struct kgenome_cfg_sign *out)
{
	const struct kgenome_cfg *g = r->g;
	uint64_t *cur = (uint64_t *)(void *)mem, *nxt = cur + n, *sp = nxt + n, *ss = sp + n, sum = 0;
	struct shape_node *v;
	uint32_t *head, *last, i, n_edge, rounds = r->rounds ? r->rounds : 1u;
	struct occ t;

	t.lab = ss + n;
	t.cnt = (uint32_t *)(void *)(t.lab + cap);
	t.mask = cap - 1u;
	v = (struct shape_node *)(void *)(t.cnt + cap);
	head = (uint32_t *)(void *)(v + n);
	last = head + g->n_all;
	memset(t.cnt, 0, (size_t)cap * sizeof *t.cnt);
	memset(v, 0, (size_t)n * sizeof *v);
	n_edge = shape_make(g, v, head, last);
	for (i = 0; i < n; i++)
		cur[i] = init_label(&v[i]);
	for (; rounds; rounds--) {
		uint64_t *tmp;

		wl_round(v, n, cur, nxt, sp, ss);
		tmp = cur;
		cur = nxt;
		nxt = tmp;
	}
	for (i = 0; i < n; i++) {
		sum += kgenome_cfg_mix(cur[i], 0x4d554c5449534554ull);
		occ_add(&t, cur[i], out->key, &out->n_key);
	}
	occ_close(&t, out->key, &out->n_key);
	out->canon = kgenome_cfg_mix(kgenome_cfg_mix(kgenome_cfg_mix(0x5151u, n), n_edge), sum);
	if (r->label)           /* a block's label is its head node's: the block itself when it makes no call */
		for (i = 0; i < g->n_all; i++)
			r->label[i] = head[i] != KGENOME_CFG_NONE ? cur[head[i]] : 0u;
}

/* The callee part: the resolved identities of the reachable calls, each with its kind, as a multiset of (kind+identity, k-th occurrence). */
static void sign_callees(const struct kgenome_cfg *g, uint8_t *mem, uint32_t cap, uint32_t n_res, struct kgenome_cfg_sign *out)
{
	struct occ t;
	uint64_t sum = 0;
	uint32_t i;

	t.lab = (uint64_t *)(void *)mem;
	t.cnt = (uint32_t *)(void *)(t.lab + cap);
	t.mask = cap - 1u;
	memset(t.cnt, 0, (size_t)cap * sizeof *t.cnt);
	for (i = 0; i < g->n_call; i++) {
		const uint64_t id = kgenome_cfg_mix(g->call[i].id, g->call[i].kind);

		if (!g->call[i].id)
			continue;       /* unresolved: no element, never a match */
		sum += kgenome_cfg_mix(id, 0x43414c4c454553ull);
		occ_add(&t, id, out->ckey, &out->n_ckey);
	}
	occ_close(&t, out->ckey, &out->n_ckey);
	out->n_cid = n_res;
	out->ccanon = kgenome_cfg_mix(kgenome_cfg_mix(0xca11u, n_res), sum);
}

enum kgenome_status kgenome_cfg_sign(const struct kgenome_cfg_sign_req *r, struct kgenome_cfg_sign *out)
{
	const struct kgenome_cfg *g;
	size_t bytes_s = 0, bytes_c = 0, bytes;
	uint32_t cap_s = 0, cap_c = 0, n_res = 0, n_node = 0, i;
	unsigned policy;
	uint8_t *mem;

	memset(out, 0, sizeof *out);
	if (!r || !r->g || r->rounds > KGENOME_CFG_ROUNDS_MAX || r->policy > KGENOME_CFG_P_BOTH) {
		out->status = KGENOME_BAD_INPUT;
		return out->status;
	}
	g = r->g;
	policy = r->policy ? r->policy : KGENOME_CFG_P_STRUCT;
	out->status = g->status;
	out->n_blk = g->n_blk;
	if (r->label && g->n_all)
		memset(r->label, 0, (size_t)g->n_all * sizeof *r->label);
	if (policy & KGENOME_CFG_P_CALLEES)
		for (i = 0; i < g->n_call; i++)
			n_res += g->call[i].id != 0;
	if ((policy & KGENOME_CFG_P_STRUCT) && g->n_blk) {
		const uint64_t nodes = g->b ? shape_count(g) : 0u;      /* the shape's nodes: every reachable block and every call of one but a system call */

		if (nodes > 0x3fffffffu) {
			/* (an arithmetic guard: 2^30 nodes need 2^30 decoded instructions, which no allowance of the frame holds; no test reaches it) */
			out->n_blk = 0;
			out->status = kgenome_status_merge(out->status, KGENOME_OVER_BUDGET);
			return out->status;     /* (more nodes than any allowance holds: said, never wrapped) */
		}
		n_node = (uint32_t)nodes;
		cap_s = pow2_at_least(n_node * 2u);
		bytes_s = (size_t)n_node * WORK_PER_NODE + (size_t)g->n_all * WORK_PER_BLOCK + (size_t)cap_s * (sizeof(uint64_t) + sizeof(uint32_t));
	}
	if (n_res) {
		cap_c = pow2_at_least(n_res > 0x3fffffffu ? 0x3fffffffu : n_res * 2u);
		bytes_c = (size_t)cap_c * (sizeof(uint64_t) + sizeof(uint32_t));
	}
	bytes = bytes_s + bytes_c;
	if (!bytes)
		return out->status;
	if (kgenome_cfg_over(r->budget, bytes)) {
		out->n_blk = 0;
		out->status = kgenome_status_merge(out->status, KGENOME_OVER_BUDGET);
		return out->status;
	}
	mem = kgenome_cfg_alloc(&r->mem, bytes);
	if (!mem) {
		out->n_blk = 0;
		out->status = kgenome_status_merge(out->status, KGENOME_NOMEM);
		return out->status;
	}
	if (bytes_s)
		sign_struct(r, mem, n_node, cap_s, out);
	if (bytes_c)
		sign_callees(g, mem + bytes_s, cap_c, n_res, out);
	kgenome_cfg_release(&r->mem, mem, bytes);
	return out->status;
}

void kgenome_cfg_keys_sign(struct kgenome_cfg_sign *out, const uint32_t *key, uint32_t n)
{
	uint32_t i, m = 0;

	memset(out, 0, sizeof *out);
	if (!key)
		return;
	for (i = 0; i < n; i++)
		sketch_add(out->key, &m, key[i], 0);    /* the 32 smallest distinct: the sketch's own rule, in one place */
	if (!sketch_close(out->key, m)) {
		memset(out->key, 0, sizeof out->key);   /* equal elements: again, refusing a repeat */
		m = 0;
		for (i = 0; i < n; i++)
			sketch_add(out->key, &m, key[i], 1);
		sketch_close(out->key, m);
	}
	out->n_key = m;
}

/*
 * The merge has no data-dependent branch: an exhausted side reads as 0xffffffff, which is never LESS than anything, so the other side
 * advances; and a hit needs both sides to be real (0xffffffff is also a legal element, and an exhausted side must not match it). The compares
 * of a real pair are not predictable: 130 ns -> 76 ns a call over 4096 random pairs (tests/lib/genome/cfg_sketch.c --bench, agent-reported),
 * with MORE instructions (callgrind: 692 -> 1003 Ir a call). Time, not Ir, is the measure here.
 */
static void overlap_keys(const uint32_t *a, uint32_t na, const uint32_t *b, uint32_t nb, uint32_t *hit_o, uint32_t *taken_o)
{
	uint32_t i = 0, j = 0, taken = 0, hit = 0;

	*hit_o = *taken_o = 0;
	if (!na || !nb)
		return;
	while (taken < KGENOME_CFG_KEYS && (i < na || j < nb)) {
		const uint32_t ra = i < na, rb = j < nb;
		const uint32_t x = ra ? a[i] : 0xffffffffu, y = rb ? b[j] : 0xffffffffu;

		hit += (uint32_t)(x == y) & ra & rb;
		i += (uint32_t)(x <= y);
		j += (uint32_t)(y <= x);
		taken++;
	}
	*hit_o = hit;
	*taken_o = taken;
}

static uint32_t pct_keys(const uint32_t *a, uint32_t na, const uint32_t *b, uint32_t nb)
{
	uint32_t hit, taken;

	overlap_keys(a, na, b, nb, &hit, &taken);
	return taken ? hit * 100u / taken : 0u;
}

void kgenome_cfg_overlap(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b, uint32_t *hit, uint32_t *taken)
{
	overlap_keys(a->key, a->n_key, b->key, b->n_key, hit, taken);
}

uint32_t kgenome_cfg_pct(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b)
{
	return pct_keys(a->key, a->n_key, b->key, b->n_key);
}

uint32_t kgenome_cfg_pct_callee(const struct kgenome_cfg_sign *a, const struct kgenome_cfg_sign *b)
{
	return pct_keys(a->ckey, a->n_ckey, b->ckey, b->n_ckey);
}
