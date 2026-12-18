/*
 * diag/cfg_obj - the block layer (celllysis/cfg.h, kgenome_cfg_obj_build): the blocks of an object by recursive descent, over code the bytes spell.
 *
 * The first byte picks the architecture (x86-64, i386, ARM, AArch64, MIPS LE, MIPS BE); bytes 1..4 name up to four seeds (an offset each, the fifth
 * seed is 0); the whole input is one extent. No `held`: every instruction is decoded by the descent.
 *
 * Held:
 *   SHAPE        blocks in address order, inside the extent, not overlapping; their instruction counts add up to n_insn; n_fresh is n_insn (no trace)
 *   EDGES        every successor is a block or NONE; a fall-through successor starts where its block ends; a COND/JUMP block's taken successor exists
 *                only when the term allows it; a call names the block that holds it and lies inside it
 *   ENTRIES      one per distinct seed, address order; a seed with no block says why
 *   BUDGET       half the instructions as the work bound: OVER_BUDGET with no more instructions than the bound, or OK when the bound was enough
 *   DETERMINISM  a second build of the same bytes gives the same blocks
 *   STEPS        (2026-12-18) the descent opened from two seeds and read on from a third (kgenome_cfg_obj_more) with a third of the work bound (kgenome_cfg_obj_open: no block laid out, its terminals in address
 *                order inside the extent), then continued with all five seeds (kgenome_cfg_obj_finish, the opened instructions replayed once): the SHAPE invariants and
 *                fall-through edges hold, every instruction read once (n_fresh = n_insn, the replay hands each opened one to on_insn once and nothing is read again), and
 *                n_adopted is what the open read; a request with Q_HOLES the open did not read is refused (R_WANT) and leaves it open
 */
#include "diag_seed.h"

#include <celllysis/cfg.h>

static int seg_at(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	(void)off;
	out->lo = 0;
	out->hi = *(const uint64_t *)priv;
	out->delta = 0x400000;
	return 1;
}

static uint64_t off_of_va(void *priv, uint64_t va)
{
	return va >= 0x400000u && va - 0x400000u < *(const uint64_t *)priv ? va - 0x400000u : KGENOME_BROKEN;
}

static void seeds(struct fz_corpus *c)
{
	static const uint8_t x64[] = { 0, 9, 0, 0, 0, 0x90, 0x0f, 0x85, 0x05, 0, 0, 0, 0x90, 0xe8, 0, 0, 0, 0, 0xe9, 0x01, 0, 0, 0, 0x90, 0xc3, 0xcc, 0xff, 0xe0 };
	static const uint8_t mips[] = { 4, 0, 0, 0, 0, 0x02, 0, 0x20, 0x14, 0, 0, 0, 0, 0x08, 0, 0xe0, 0x03, 0, 0, 0, 0 };
	static const uint8_t arm[] = { 2, 4, 0, 0, 0, 0x0f, 0xe0, 0xa0, 0xe1, 0x03, 0xf0, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };

	fz_corpus_add(c, "cfg_obj_x64", x64, sizeof x64);
	fz_corpus_add(c, "cfg_obj_mips", mips, sizeof mips);
	fz_corpus_add(c, "cfg_obj_arm", arm, sizeof arm);
}

static uint64_t digest(const struct kgenome_cfg_obj *g)
{
	uint64_t h = 1469598103934665603ull;
	uint32_t i;

	for (i = 0; i < g->n_b; i++)
		h = (h ^ (g->b[i].off * 31u + g->b[i].len + ((uint64_t)g->b[i].term << 40) + ((uint64_t)g->b[i].succ[0] << 20) + g->b[i].succ[1])) * 1099511628211ull;
	return h ^ g->n_insn ^ ((uint64_t)g->n_call << 32) ^ ((uint64_t)g->n_loose << 48);
}

/* the opened instructions in read order, for the finish's replay; and every instruction handed to on_insn, counted per place */
struct steps {
	struct kgenome_cell_insn v[512];
	uint8_t ps[512];
	uint32_t n, over;
	uint8_t seen[4096];
	uint32_t twice;
};

static uint64_t steps_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct steps *t = user;

	if (in->at < sizeof t->seen) {
		t->twice += t->seen[in->at] != 0;
		t->seen[in->at] = 1;
	}
	return KGENOME_BROKEN;
}

static uint64_t steps_open_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct steps *t = user;

	if (t->n < 512u) {
		t->v[t->n] = *in;
		t->ps[t->n++] = (uint8_t)path_start;
	} else {
		t->over = 1;
	}
	return steps_insn(user, in, path_start);
}

static const struct kgenome_cell_insn *steps_replay(void *user, uint32_t i, int *path_start)
{
	struct steps *t = user;

	*path_start = t->ps[i];
	return &t->v[i];
}

static int term_in(void *user, const struct kgenome_cfg_obj_term_at *t)
{
	uint64_t *w = user;     /* [0] the extent's size, [1] the last terminal's place + 1, [2] a fault */

	if (t->at >= w[0] || t->at + 1u < w[1] || !t->len)
		w[2] = 1;
	w[1] = t->at + 1u;
	return 0;
}

static void steps(struct fz_ctx *c, struct kgenome_cfg_obj_req rq, uint64_t n)
{
	static struct steps t;
	struct kgenome_cfg_obj g;
	uint64_t w[3] = { n, 0, 0 };
	uint32_t i, sum = 0;

	memset(&t, 0, sizeof t);
	rq.n_seed = 2;
	rq.max_insn = 1u + n / 3u;
	rq.on_insn = steps_open_insn;
	rq.on_insn_user = &t;
	if (kgenome_cfg_obj_open(&rq, &g) == KGENOME_NOMEM)
		return;
	FZ_CHECK(c, g.n_b == 0 && g.live_ != NULL && kgenome_cfg_obj_held(&g) > 0, "an open descent laid out blocks or kept nothing");
	if (kgenome_cfg_obj_more(&rq, &g, &rq.seed[2], 1, KGENOME_CFG_OBJ_B_CALLED) == KGENOME_NOMEM)
		return;
	FZ_CHECK(c, g.n_b == 0 && g.live_ != NULL, "a step that reads on laid out blocks");
	(void)kgenome_cfg_obj_terminals(&g, term_in, w);
	FZ_CHECK(c, !w[2], "a terminal outside the extent or out of address order");
	rq.want = KGENOME_CFG_OBJ_Q_HOLES;
	FZ_CHECK(c, kgenome_cfg_obj_resumable(&g, &rq) == KGENOME_CFG_OBJ_R_WANT && kgenome_cfg_obj_finish(&rq, &g) == KGENOME_BAD_INPUT && g.live_,
		 "a request wanting what the open did not read continued it");
	rq.want = 0;
	rq.n_seed = 5;
	rq.max_insn = 0;
	rq.on_insn = steps_insn;
	rq.replay = steps_replay;
	rq.replay_user = &t;
	rq.n_replay = t.n;
	if (t.over || kgenome_cfg_obj_resumable(&g, &rq) != KGENOME_CFG_OBJ_R_OK) {
		FZ_CHECK(c, t.over || g.status == KGENOME_OVER_BUDGET, "an open descent that read everything it was given cannot be continued");
		kgenome_cfg_obj_free(&g, NULL);
		return;
	}
	memset(t.seen, 0, sizeof t.seen);
	t.twice = 0;
	if (kgenome_cfg_obj_finish(&rq, &g) == KGENOME_NOMEM)
		return;
	FZ_CHECK(c, !g.live_ && g.n_adopted == t.n, "the finish did not take the open descent");
	FZ_CHECK(c, !t.twice, "an instruction handed to the readers twice");
	FZ_CHECK(c, g.n_fresh == g.n_insn, "an instruction read twice by the two steps");
	for (i = 0; i < g.n_b; i++) {
		const struct kgenome_cfg_obj_block *b = &g.b[i];

		sum += b->n_insn;
		FZ_CHECK(c, b->len && b->n_insn && b->off + b->len <= n, "steps: a block outside the extent or empty");
		FZ_CHECK(c, !i || g.b[i - 1u].off + g.b[i - 1u].len <= b->off, "steps: blocks overlap or are out of order");
		FZ_CHECK(c, b->succ[1] == KGENOME_CFG_NONE || (b->succ[1] < g.n_b && g.b[b->succ[1]].off == b->off + b->len), "steps: a fall-through successor is not the next byte");
		FZ_CHECK(c, b->stop != KGENOME_CFG_OBJ_W_STOPPED, "steps: a paused path came out stopped");
	}
	FZ_CHECK(c, sum == g.n_insn, "steps: the blocks do not hold the instructions read");
	kgenome_cfg_obj_free(&g, NULL);
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	const struct isa { unsigned arch; int be; } isa[6] = { { KGENOME_ARCH_X86_64, 0 }, { KGENOME_ARCH_X86, 0 }, { KGENOME_ARCH_ARM, 0 },
		{ KGENOME_ARCH_ARM64, 0 }, { KGENOME_ARCH_MIPS, 0 }, { KGENOME_ARCH_MIPS, 1 } };
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed sd[5];
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cfg_obj g[2];
	uint64_t size;
	uint32_t i, sum = 0, pass;
	enum kgenome_status st;

	if (n < 8)
		return 0;
	size = n;
	memset(&sp, 0, sizeof sp);
	sp.base = in;
	sp.size = n;
	sp.arch = isa[in[0] % 6u].arch;
	sp.be = isa[in[0] % 6u].be;
	sp.priv = &size;
	sp.seg_at = seg_at;
	sp.off_of_va = off_of_va;
	sp.raw = 1;
	ext.off = 0;
	ext.len = n;
	for (i = 0; i < 4; i++) {
		sd[i].off = in[1u + i] % n;
		sd[i].src = 1u << i;
	}
	sd[4].off = 0;
	sd[4].src = 0x10u;
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = &ext;
	rq.n_ext = 1;
	rq.seed = sd;
	rq.n_seed = 5;
	for (pass = 0; pass < 2; pass++) {
		st = kgenome_cfg_obj_build(&rq, &g[pass]);
		FZ_CHECK(c, st == KGENOME_OK || st == KGENOME_NOMEM, "build: a status the call cannot give here");
	}
	/* FZ-1 (2026-12-01, M, cause found): on a run with the k-th allocation failing (c->failk, every 8th iteration) the refusal falls in ONE of the
	 * two builds, which then answers NOMEM with an empty product: "two builds differ" was the driver's injected refusal, not a nondeterminism of
	 * cfg_obj (replay: seed 1, iter 91). The two builds are compared when both answered the same status. */
	FZ_CHECK(c, g[0].status != g[1].status || digest(&g[0]) == digest(&g[1]), "two builds of the same bytes differ");
	FZ_CHECK(c, !c->failk ? g[0].status == g[1].status : 1, "two builds of the same bytes answered different statuses with nothing refused");
	for (i = 0; i < g[0].n_b; i++) {
		const struct kgenome_cfg_obj_block *b = &g[0].b[i];

		sum += b->n_insn;
		FZ_CHECK(c, b->len && b->n_insn && b->off + b->len <= n, "a block outside the extent or empty");
		FZ_CHECK(c, !i || g[0].b[i - 1u].off + g[0].b[i - 1u].len <= b->off, "blocks overlap or are out of order");
		FZ_CHECK(c, (b->succ[0] == KGENOME_CFG_NONE || b->succ[0] < g[0].n_b) && (b->succ[1] == KGENOME_CFG_NONE || b->succ[1] < g[0].n_b), "a successor is no block");
		FZ_CHECK(c, b->succ[1] == KGENOME_CFG_NONE || g[0].b[b->succ[1]].off == b->off + b->len, "a fall-through successor is not the next byte");
		FZ_CHECK(c, b->succ[0] == KGENOME_CFG_NONE || b->term == KGENOME_CFG_OBJ_T_COND || b->term == KGENOME_CFG_OBJ_T_JUMP, "a taken edge from a block that does not branch");
		FZ_CHECK(c, b->call_first + b->n_call <= g[0].n_call, "a block's calls run past the list");
		FZ_CHECK(c, b->term != KGENOME_CFG_OBJ_T_STOP || b->stop != KGENOME_CFG_OBJ_W_NONE, "a stop without its reason");
		FZ_CHECK(c, kgenome_cfg_obj_block_at(&g[0], b->off) == i && kgenome_cfg_obj_block_at(&g[0], b->off + b->len - 1u) == i, "the lookup does not find the block");
	}
	FZ_CHECK(c, sum == g[0].n_insn && g[0].n_fresh == g[0].n_insn, "the blocks do not hold the instructions read");
	for (i = 0; i < g[0].n_call; i++)
		FZ_CHECK(c, g[0].call[i].blk < g[0].n_b && g[0].call[i].at >= g[0].b[g[0].call[i].blk].off &&
			    g[0].call[i].at < g[0].b[g[0].call[i].blk].off + g[0].b[g[0].call[i].blk].len, "a call outside its block");
	for (i = 0; i < g[0].n_e; i++) {
		FZ_CHECK(c, !i || g[0].e[i - 1u].off < g[0].e[i].off, "entries not distinct and in order");
		FZ_CHECK(c, (g[0].e[i].blk != KGENOME_CFG_NONE) == (g[0].e[i].why == KGENOME_CFG_OBJ_W_NONE), "an entry with no block and no reason");
	}
	FZ_CHECK(c, g[0].status != KGENOME_OK || g[0].n_e >= 1u, "no entry for the seeds");
	fz_digest(c, digest(&g[0]));
	if (g[0].status == KGENOME_OK && g[0].n_insn >= 2u) {
		struct kgenome_cfg_obj h;

		rq.max_insn = g[0].n_insn / 2u;
		st = kgenome_cfg_obj_build(&rq, &h);
		FZ_CHECK(c, (st == KGENOME_OVER_BUDGET || st == KGENOME_OK || st == KGENOME_NOMEM) && h.n_insn <= rq.max_insn, "the work bound did not hold");
		kgenome_cfg_obj_free(&h, NULL);
	}
	if (n <= 4096u)
		steps(c, rq, n);
	kgenome_cfg_obj_free(&g[0], NULL);
	kgenome_cfg_obj_free(&g[1], NULL);
	return 0;
}

FZ_ADAPTER(cfg_obj, .name = "kgenome/diag_cfg_obj",
	   .covers = "kgenome_cfg_obj_build kgenome_cfg_obj_free kgenome_cfg_obj_block_at kgenome_cfg_obj_open kgenome_cfg_obj_finish kgenome_cfg_obj_resumable "
		     "kgenome_cfg_obj_terminals kgenome_cfg_obj_more kgenome_cfg_obj_held",
	   .flags = 0, .backstop_s = 300, .steps_base = 100000u, .steps_per_byte = 64,
	   .shape = FZ_REQ, .seeds = seeds, .run = run);
