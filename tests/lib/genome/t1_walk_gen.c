/*
 * t1_walk_gen.c - ATTACKING TESTS OF THE TIER-1 DESCENT (celllysis/cfg_obj.c, kgenome_cfg_obj_build) by GENERATION against an independent oracle (S4 of the
 * 2026-11-30 autonomous run: "tạo test case đảm bảo bao phủ coverage cách routine tính toán mới và cfg mới").
 *
 * THE ORACLE is written on the ABSTRACT program of the cfg kit (cfg_kit.h: ops with op-index targets, assembled for x86-64, i386, ARM, AArch64, MIPS LE and BE;
 * the fixed-width rows are the fixed-width arches the walk supports), never on the lib's decode or graph:
 *   reach      the ops a descent from the seeds reads (a call's target AND the op after it, both sides of a conditional, a jump's target; ret, an indirect
 *              jump, ud2 end a path; the end of the bytes ends it for want of code)
 *   R          "a return may be reached from here", the least fixed point of the rules cfg.h states (a ret, an indirect jump, a conditional exit, a stop for
 *              want of code, a target that cannot be read have R; a direct call has R when its callee and its continuation do) and the same with every callee
 *              assumed to return. When the two agree the answer is unique and the lib must give it (B_NORET, C_NORET); when they differ (the answer rests on
 *              a recursion the proof resolves by assumption) the lib's is free between them
 *   blocks     leaders (a seed, a read target, a callee, the op after a conditional, the op after a call whose callee has no R unless a trap right behind it),
 *              a block = a maximal run of read ops in address order cut at a leader and after an op that does not fall; term and successors from the ops
 * PROPERTIES: every offset is decoded once (on_insn sees each instruction start once and the set equals reach); seed order does not change the answer; a second
 * build is identical; a work bound k reads a subset of the full read set and says OVER_BUDGET iff k is below the full count; a refused allocation at EVERY
 * allocation in turn answers NOMEM or a true partial answer and gives every byte back (a counting allocator); a byte allowance at every size is OVER_BUDGET or
 * the full answer.
 * HOSTILE rows (hand-built bytes): an instruction cut by the extent end, a jump into the middle of an instruction, a seed overlapping another path's instruction,
 * a self-loop, 65535 / 65536 extents (the record's 16-bit extent field), a map of 2^32 - 1 and 2^32 bytes (the record's 32-bit map field), seeds outside.
 * Seeds are fixed and printed with every failure (SEED= in the message). No malware: the bytes are assembled here.
 * Why the old tests missed what this covers: (b) cfg_obj.c's tests are hand-made shapes, each a single input; no row compared a random program against an
 * oracle, varied the seed order, or refused each allocation in turn.
 */
#include "cfg_kit.h"

#include <celllysis/cfg.h>
#include <phenotype/diag_wrapper_private.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#define VA 0x400000u

static unsigned long g_checks;
static int g_verbose;            /* argv[1] given: say what differs */
#define DIFF(what) do { if (g_verbose) printf("    differs: %s\n", what); return 0; } while (0)
#define CKS(c, ...) do { g_checks++; if (!(c)) { printf("  FAIL %s:%d  %s  ", __FILE__, __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- the space over one blob ---- */
static int seg_at(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	const struct blob *x = priv;

	if (off >= x->len)
		return 0;
	out->lo = 0;
	out->hi = x->len;
	out->delta = (int64_t)VA;
	return 1;
}

static uint64_t off_of_va(void *priv, uint64_t va)
{
	const struct blob *x = priv;

	return va >= VA && va < VA + x->len ? va - VA : KGENOME_BROKEN;
}

/* on_insn: every instruction start the descent decodes, counted per offset */
struct seen {
	uint8_t *cnt;
	uint32_t n, bad;
	uint64_t total;
};

static uint64_t on_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct seen *s = user;

	(void)path_start;
	s->total++;
	if (in->at >= s->n)
		s->bad++;
	else if (s->cnt[in->at] < 255u)
		s->cnt[in->at]++;
	return KGENOME_BROKEN;
}

struct run {
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed *seed;
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cfg_obj g;
	struct seen sn;
	struct kgenome_budget bud;
};

static void run_init(struct run *r, const struct isa_t *isa, struct blob *x, const uint32_t *seed_ops, uint32_t ns)
{
	uint32_t i;

	memset(r, 0, sizeof *r);
	r->sp.base = x->b;
	r->sp.size = x->len;
	r->sp.arch = isa->arch;
	r->sp.be = isa->be;
	r->sp.priv = x;
	r->sp.seg_at = seg_at;
	r->sp.off_of_va = off_of_va;
	r->sp.raw = 1;
	r->ext.off = 0;
	r->ext.len = x->len;
	r->seed = calloc(ns ? ns : 1u, sizeof *r->seed);
	for (i = 0; i < ns; i++) {
		r->seed[i].off = x->va_of_op[seed_ops[i]];
		r->seed[i].src = 1u << (seed_ops[i] % 8u);      /* (by the op, so a permutation of the seeds keeps each its bits) */
	}
	r->rq.sp = &r->sp;
	r->rq.ext = &r->ext;
	r->rq.n_ext = 1;
	r->rq.seed = r->seed;
	r->rq.n_seed = ns;
	r->sn.n = x->len;
	r->sn.cnt = calloc(x->len ? x->len : 1u, 1);
	r->rq.on_insn = on_insn;
	r->rq.on_insn_user = &r->sn;
}

static void run_free(struct run *r)
{
	kgenome_cfg_obj_free(&r->g, &r->rq.mem);
	free(r->seed);
	free(r->sn.cnt);
}

/* ---- the oracle ---- */
struct oracle {
	uint32_t n;                     /* ops */
	uint8_t *read;                  /* per op */
	uint8_t *lfp, *gfp;             /* R: the least fixed point (no assumption) and the one with every callee assumed to return (the bounds of the lib's answer) */
	uint8_t *lead;
	uint32_t n_read_insn;           /* instructions (an op with a delay slot is two) */
	uint32_t n_call;                /* direct calls read */
};

static int k_falls(uint8_t k) { return k == O_NOP || k == O_JCC || k == O_CALL || k == O_SYS || k == O_CRET || k == O_BAL || k == O_LOOP; }
static int k_call(uint8_t k) { return k == O_CALL || k == O_BAL; }
static int k_branch(uint8_t k) { return k == O_JCC || k == O_JMP || k == O_B || k == O_LOOP; }

/* MIPS: op `i` is the delay slot of the `jal` before it (gen_prog keeps a jal out of a slot) */
static int is_slot(const struct isa_t *isa, const struct prog *p, uint32_t i)
{
	return isa_is_mips(isa) && i && i < p->n && p->op[i - 1u].kind == O_CALL;
}

static void oracle_free(struct oracle *o) { free(o->read); free(o->lfp); free(o->gfp); free(o->lead); memset(o, 0, sizeof *o); }

static uint8_t r_of(const struct prog *p, const uint8_t *R, uint32_t i, int assume)
{
	const struct op *q = &p->op[i];
	const uint8_t next = i + 1u < p->n ? R[i + 1u] : 1u;      /* the end of the bytes: a stop for want of code, which may return */
	const uint8_t tgt = q->tgt == OUT ? 1u : R[q->tgt];        /* a target outside: not read, may return (a callee outside: assumed to return) */

	switch (q->kind) {
	case O_RET: case O_IJMP: case O_CRET:
		return 1;
	case O_UD:
		return 0;
	case O_JMP: case O_B:
		return tgt;
	case O_JCC: case O_LOOP:
		return (uint8_t)(tgt | next);
	case O_CALL: case O_BAL:
		return (uint8_t)((assume ? 1u : tgt) & next);
	default:
		return next;
	}
}

static void fixpoint(const struct prog *p, const struct oracle *o, uint8_t *R, int assume, const uint8_t *force)
{
	int changed = 1;
	uint32_t i;

	for (i = 0; i < p->n; i++)
		R[i] = force && force[i] ? 1u : 0u;
	while (changed) {
		changed = 0;
		for (i = 0; i < p->n; i++) {
			const uint8_t v = force && force[i] ? 1u : o->read[i] ? r_of(p, R, i, assume) : 0u;

			if (v != R[i]) {
				R[i] = v;
				changed = 1;
			}
		}
	}
}

static void oracle_build(const struct isa_t *isa, const struct prog *p, const uint32_t *seed_ops, uint32_t ns, struct oracle *o)
{
	uint32_t *wl = malloc((size_t)(p->n * 3u + ns + 1u) * sizeof *wl), nw = 0, i;

	memset(o, 0, sizeof *o);
	o->n = p->n;
	o->read = calloc(p->n + 1u, 1);
	o->lfp = calloc(p->n + 1u, 1);
	o->gfp = calloc(p->n + 1u, 1);
	o->lead = calloc(p->n + 1u, 1);
	for (i = 0; i < ns; i++) {
		o->lead[seed_ops[i]] = 1;
		wl[nw++] = seed_ops[i];
	}
	while (nw) {
		uint32_t at = wl[--nw];

		while (at < p->n && !o->read[at]) {
			const struct op *q = &p->op[at];

			o->read[at] = 1;
			if ((k_branch(q->kind) || k_call(q->kind)) && q->tgt != OUT) {
				o->lead[q->tgt] = 1;
				wl[nw++] = q->tgt;
			}
			if (!k_falls(q->kind))
				break;
			if (q->kind == O_JCC || q->kind == O_LOOP || q->kind == O_CRET) {
				if (at + 1u < p->n)
					o->lead[at + 1u] = 1;
			}
			at++;
		}
	}
	free(wl);
	/* THE UPPER BOUND: every callee assumed to return, and R forced at every callee that sits in a strongly connected component (of the read ops, edges:
	 * branch targets, fall-through, call -> callee) holding a call to a member - the lib resolves such a callee as returning by assumption (cfg.h) */
	{
		uint8_t *force = calloc(p->n + 1u, 1);
		uint64_t (*rch)[2] = calloc(p->n + 1u, sizeof *rch);
		uint32_t *st = malloc((size_t)(p->n + 1u) * sizeof *st), a, n_st;

		for (a = 0; a < p->n && p->n <= 128u; a++) {
			if (!o->read[a])
				continue;
			n_st = 0;
			st[n_st++] = a;
			while (n_st) {
				const uint32_t v = st[--n_st];
				const struct op *q = &p->op[v];
				uint32_t nx[2], k, nn = 0;

				if ((k_branch(q->kind) || k_call(q->kind)) && q->tgt != OUT)
					nx[nn++] = q->tgt;
				if (k_falls(q->kind) && v + 1u < p->n)
					nx[nn++] = v + 1u;
				for (k = 0; k < nn; k++)
					if (o->read[nx[k]] && !(rch[a][nx[k] >> 6] & (1ull << (nx[k] & 63u)))) {
						rch[a][nx[k] >> 6] |= 1ull << (nx[k] & 63u);
						st[n_st++] = nx[k];
					}
			}
		}
		/* a component is bad when a call inside it names a member (a dependency edge inside: c reaches a); every callee in a bad component is forced */
		for (a = 0; a < p->n && p->n <= 128u; a++) {
			const uint32_t c = p->op[a].tgt;

			if (o->read[a] && k_call(p->op[a].kind) && c != OUT && o->read[c] && (rch[c][a >> 6] & (1ull << (a & 63u)))) {
				uint32_t m, k;

				for (m = 0; m < p->n; m++)
					if (o->read[m] && (m == c || ((rch[c][m >> 6] & (1ull << (m & 63u))) && (rch[m][c >> 6] & (1ull << (c & 63u))))))
						for (k = 0; k < p->n; k++)
							if (o->read[k] && k_call(p->op[k].kind) && p->op[k].tgt == m)
								force[m] = 1;
			}
		}
		if (p->n > 128u)
			memset(force, 1, p->n);
		fixpoint(p, o, o->lfp, 0, NULL);
		fixpoint(p, o, o->gfp, 1, force);
		free(force);
		free(rch);
		free(st);
	}
	for (i = 0; i < p->n; i++)
		if (o->read[i]) {
			o->n_read_insn += 1u + (op_has_slot(isa, p->op[i].kind) ? 1u : 0u);
			if (k_call(p->op[i].kind))
				o->n_call++;
		}
	/* the op after a call whose callee surely has no R starts a block (a trap right behind it excepted: x86 ud2) */
	for (i = 0; i + 1u < p->n; i++)
		if (o->read[i] && k_call(p->op[i].kind) && p->op[i].tgt != OUT && !o->lfp[p->op[i].tgt]) {
			const uint32_t after = i + 1u + (is_slot(isa, p, i + 1u) ? 1u : 0u);       /* the cut is after the delay slot */

			/* 1: the callee surely has no R, the op after starts a block; 2: it may or may not (a recursion the proof resolves) */
			if (after < p->n && p->op[after].kind != O_UD && !o->lead[after])
				o->lead[after] = o->gfp[p->op[i].tgt] ? 2u : 1u;
		}
}

/* the term the oracle expects for the block whose last op is `i` */
static uint8_t oracle_term(const struct prog *p, const struct oracle *o, uint32_t i)
{
	switch (p->op[i].kind) {
	case O_JCC: case O_LOOP: return KGENOME_CFG_OBJ_T_COND;
	case O_JMP: case O_B: return KGENOME_CFG_OBJ_T_JUMP;
	case O_RET: return KGENOME_CFG_OBJ_T_RET;
	case O_IJMP: return KGENOME_CFG_OBJ_T_INDIRECT;
	case O_UD: return KGENOME_CFG_OBJ_T_EXIT;
	case O_CRET: return KGENOME_CFG_OBJ_T_COND_EXIT;
	default: break;
	}
	if (i + 1u == p->n)
		return KGENOME_CFG_OBJ_T_STOP;
	(void)o;
	return KGENOME_CFG_OBJ_T_FALL;
}

static int unique_r(const struct oracle *o)
{
	uint32_t i;

	for (i = 0; i < o->n; i++)
		if (o->read[i] && o->lfp[i] != o->gfp[i])
			return 0;
	return 1;
}

static uint32_t op_at(const struct blob *x, uint32_t n_op, uint64_t off)
{
	uint32_t i;

	for (i = 0; i < n_op; i++)
		if (x->va_of_op[i] == off)
			return i;
	return 0xffffffffu;
}

/* The lib's answer against the oracle. */
static void check_oracle(const struct isa_t *isa, const struct prog *p, struct blob *x, const struct oracle *o, const struct run *r, uint64_t seed)
{
	const struct kgenome_cfg_obj *g = &r->g;
	uint32_t i, b, sum = 0, dup = 0, miss = 0, extra = 0, nb_exp = 0, nb_opt = 0;
	const int uniq = unique_r(o);

	CKS(g->status == KGENOME_OK, "SEED=%llu %s status %d", (unsigned long long)seed, isa->name, g->status);
	CKS(g->n_insn == o->n_read_insn, "SEED=%llu %s n_insn %llu oracle %u", (unsigned long long)seed, isa->name, (unsigned long long)g->n_insn, o->n_read_insn);
	CKS(g->n_fresh == g->n_insn, "SEED=%llu %s no held: every instruction fresh", (unsigned long long)seed, isa->name);
	/* ONE DECODE PER OFFSET, and the set is the oracle's */
	for (i = 0; i < x->len; i++)
		if (r->sn.cnt[i] > 1u)
			dup++;
	for (i = 0; i < p->n; i++) {
		const uint32_t at = x->va_of_op[i];

		if (o->read[i] && !r->sn.cnt[at])
			miss++;
		if (!o->read[i] && r->sn.cnt[at])
			extra++;
	}
	CKS(!dup && !miss && !extra && !r->sn.bad && r->sn.total == g->n_insn, "SEED=%llu %s decodes: dup %u miss %u extra %u total %llu", (unsigned long long)seed,
	    isa->name, dup, miss, extra, (unsigned long long)r->sn.total);
	CKS(g->n_call == o->n_call, "SEED=%llu %s calls %u oracle %u", (unsigned long long)seed, isa->name, g->n_call, o->n_call);
	/* BLOCKS */
	for (i = 0; i < p->n; i++) {
		const int start = o->read[i] && (o->lead[i] == 1u || !i || !o->read[i - 1u] || !k_falls(p->op[i - 1u].kind));
		const uint32_t bi0 = kgenome_cfg_obj_block_at(g, x->va_of_op[i]);

		nb_exp += start ? 1u : 0u;
		if (!start && o->read[i] && o->lead[i] == 2u && bi0 != KGENOME_CFG_NONE && g->b[bi0].off == x->va_of_op[i])
			nb_opt++;               /* an optional leader the lib took */
		if (start) {
			const uint32_t bi = kgenome_cfg_obj_block_at(g, x->va_of_op[i]);

			CKS(bi != KGENOME_CFG_NONE && g->b[bi].off == x->va_of_op[i], "SEED=%llu %s block at op %u (off %u) missing", (unsigned long long)seed, isa->name, i,
			    x->va_of_op[i]);
		}
	}
	CKS(g->n_b == nb_exp + nb_opt, "SEED=%llu %s n_b %u oracle %u (+%u optional)", (unsigned long long)seed, isa->name, g->n_b, nb_exp, nb_opt);
	for (b = 0; b < g->n_b; b++) {
		const struct kgenome_cfg_obj_block *k = &g->b[b];
		const uint32_t first = op_at(x, p->n, k->off), endo = op_at(x, p->n + 1u, k->off + k->len);
		uint32_t last;

		sum += k->n_insn;
		if (b)
			CKS(g->b[b - 1u].off + g->b[b - 1u].len <= k->off, "SEED=%llu %s blocks overlap at %llu", (unsigned long long)seed, isa->name, (unsigned long long)k->off);
		if (first == 0xffffffffu || endo == 0xffffffffu || endo <= first) {
			CKS(0, "SEED=%llu %s block %u [%llu,+%u) not on op bounds", (unsigned long long)seed, isa->name, b, (unsigned long long)k->off, k->len);
			continue;
		}
		last = endo - 1u;
		{
			uint8_t t = oracle_term(p, o, last);

			{
				const uint32_t cl = is_slot(isa, p, last) ? last - 1u : last;      /* the call whose slot ends the block */

				if ((t == KGENOME_CFG_OBJ_T_FALL || t == KGENOME_CFG_OBJ_T_STOP) && k_call(p->op[cl].kind) && p->op[cl].tgt != OUT && !o->gfp[p->op[cl].tgt])
					t = KGENOME_CFG_OBJ_T_NORET;
			}
			if (t == KGENOME_CFG_OBJ_T_EXIT && last > first && k_call(p->op[last - 1u].kind) && (k->term == KGENOME_CFG_OBJ_T_NORET))
				t = KGENOME_CFG_OBJ_T_NORET;                    /* `call f; ud2`: the trap is the call's */
			if (uniq || (t != KGENOME_CFG_OBJ_T_FALL && t != KGENOME_CFG_OBJ_T_NORET))
				CKS(k->term == t, "SEED=%llu %s block %u at op %u..%u term %u oracle %u", (unsigned long long)seed, isa->name, b, first, last, k->term, t);
			/* the last op of the program stops for want of code: a block that would fall on is T_STOP, a conditional branch keeps its term (T1T-4); both say OUTSIDE */
			if (t == KGENOME_CFG_OBJ_T_STOP || ((t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_COND_EXIT) && last + 1u == p->n))
				CKS(k->stop == KGENOME_CFG_OBJ_W_OUTSIDE, "SEED=%llu %s stop %u", (unsigned long long)seed, isa->name, k->stop);
		}
		/* successors */
		if (k->term == KGENOME_CFG_OBJ_T_COND || k->term == KGENOME_CFG_OBJ_T_JUMP) {
			const uint32_t tg = p->op[last].tgt;
			const uint32_t want = tg == OUT ? KGENOME_CFG_NONE : kgenome_cfg_obj_block_at(g, x->va_of_op[tg]);

			CKS(k->succ[0] == want, "SEED=%llu %s block %u succ0 %u want %u", (unsigned long long)seed, isa->name, b, k->succ[0], want);
		} else {
			CKS(k->succ[0] == KGENOME_CFG_NONE, "SEED=%llu %s block %u succ0 set on term %u", (unsigned long long)seed, isa->name, b, k->term);
		}
		if ((k->term == KGENOME_CFG_OBJ_T_COND || k->term == KGENOME_CFG_OBJ_T_FALL || k->term == KGENOME_CFG_OBJ_T_COND_EXIT) && !k->stop) {
			const uint32_t nx = kgenome_cfg_obj_block_at(g, k->off + k->len);

			CKS(k->succ[1] == nx && nx != KGENOME_CFG_NONE && g->b[nx].off == k->off + k->len, "SEED=%llu %s block %u succ1 %u", (unsigned long long)seed, isa->name, b,
			    k->succ[1]);
		} else {
			CKS(k->succ[1] == KGENOME_CFG_NONE, "SEED=%llu %s block %u succ1 set on term %u", (unsigned long long)seed, isa->name, b, k->term);
		}
		/* R at the block's first op */
		if (o->lfp[first] == o->gfp[first])
			CKS(!!(k->flags & KGENOME_CFG_OBJ_B_NORET) == !o->lfp[first], "SEED=%llu %s block %u op %u NORET flag %u oracle R %u", (unsigned long long)seed,
			    isa->name, b, first, !!(k->flags & KGENOME_CFG_OBJ_B_NORET), o->lfp[first]);
		/* (otherwise the answer rests on which recursion the proof assumes returns: any answer between the bounds is the lib's to give) */
	}
	CKS(sum == g->n_insn, "SEED=%llu %s block instructions %u of %llu", (unsigned long long)seed, isa->name, sum, (unsigned long long)g->n_insn);
	/* calls: in address order, in their blocks, the target's block, C_NORET */
	for (i = 0; i < g->n_call; i++) {
		const struct kgenome_cfg_obj_call *c = &g->call[i];
		const uint32_t op = op_at(x, p->n, c->at);

		if (i)
			CKS(g->call[i - 1u].at < c->at, "SEED=%llu %s calls out of order", (unsigned long long)seed, isa->name);
		CKS(c->blk < g->n_b && g->b[c->blk].off <= c->at && c->at - g->b[c->blk].off < g->b[c->blk].len, "SEED=%llu %s call %u not in its block",
		    (unsigned long long)seed, isa->name, i);
		if (op == 0xffffffffu || !k_call(p->op[op].kind)) {
			CKS(0, "SEED=%llu %s call %u at %llu is no call op", (unsigned long long)seed, isa->name, i, (unsigned long long)c->at);
			continue;
		}
		if (p->op[op].tgt == OUT) {
			CKS(c->tgt_blk == KGENOME_CFG_NONE && !(c->flags & KGENOME_CFG_OBJ_C_NORET), "SEED=%llu %s call out", (unsigned long long)seed, isa->name);
			continue;
		}
		CKS(c->target == x->va_of_op[p->op[op].tgt] && c->tgt_blk == kgenome_cfg_obj_block_at(g, c->target), "SEED=%llu %s call %u target", (unsigned long long)seed,
		    isa->name, i);
		if (o->lfp[p->op[op].tgt] == o->gfp[p->op[op].tgt])
			CKS(!!(c->flags & KGENOME_CFG_OBJ_C_NORET) == !o->lfp[p->op[op].tgt], "SEED=%llu %s call at op %u C_NORET %u oracle callee R %u",
			    (unsigned long long)seed, isa->name, op, !!(c->flags & KGENOME_CFG_OBJ_C_NORET), o->lfp[p->op[op].tgt]);

	}
	/* entries: one per distinct seed, each with its block */
	for (i = 0; i < g->n_e; i++) {
		CKS(g->e[i].blk != KGENOME_CFG_NONE && g->b[g->e[i].blk].off == g->e[i].off, "SEED=%llu %s entry %u", (unsigned long long)seed, isa->name, i);
		if (i)
			CKS(g->e[i - 1u].off < g->e[i].off, "SEED=%llu %s entries not unique/sorted", (unsigned long long)seed, isa->name);
	}
}

/* Two answers are the same (loose rows compared as a multiset). */
static int same_obj(const struct kgenome_cfg_obj *a, const struct kgenome_cfg_obj *b, int with_proof)
{
	uint32_t i, j;

	if (a->n_b != b->n_b || a->n_call != b->n_call || a->n_e != b->n_e || a->n_insn != b->n_insn || a->n_loose != b->n_loose || a->status != b->status ||
	    a->n_indirect_jmp != b->n_indirect_jmp || a->n_indirect_call != b->n_indirect_call)
		DIFF("counts");
	for (i = 0; i < a->n_b; i++) {
		const struct kgenome_cfg_obj_block *x = &a->b[i], *y = &b->b[i];
		const uint8_t mask = (uint8_t)(with_proof ? 0xffu : ~(KGENOME_CFG_OBJ_B_NORET | KGENOME_CFG_OBJ_B_ASSUMED));

		if (x->off != y->off || x->len != y->len || x->n_insn != y->n_insn || x->succ[0] != y->succ[0] || x->succ[1] != y->succ[1] ||
		    x->n_call != y->n_call || x->call_first != y->call_first || (x->flags & mask) != (y->flags & mask) || x->stop != y->stop ||
		    (with_proof && x->term != y->term)) {
			if (g_verbose)
				printf("    block %u: off %llu/%llu len %u/%u n %u/%u succ %u,%u/%u,%u calls %u/%u flags %x/%x term %u/%u\n", i, (unsigned long long)x->off,
				       (unsigned long long)y->off, x->len, y->len, x->n_insn, y->n_insn, x->succ[0], x->succ[1], y->succ[0], y->succ[1], x->n_call, y->n_call,
				       x->flags, y->flags, x->term, y->term);
			return 0;
		}
	}
	for (i = 0; i < a->n_call; i++)
		if (a->call[i].at != b->call[i].at || a->call[i].target != b->call[i].target || a->call[i].tgt_blk != b->call[i].tgt_blk ||
		    (with_proof && a->call[i].flags != b->call[i].flags))
			DIFF("call");
	for (i = 0; i < a->n_e; i++)
		if (a->e[i].off != b->e[i].off || a->e[i].src != b->e[i].src || a->e[i].blk != b->e[i].blk || a->e[i].why != b->e[i].why)
			DIFF("entry");
	for (i = 0; i < a->n_loose; i++) {
		for (j = 0; j < b->n_loose; j++)
			if (a->loose[i].from == b->loose[j].from && a->loose[i].target == b->loose[j].target && a->loose[i].why == b->loose[j].why)
				break;
		if (j == b->n_loose)
			DIFF("loose");
	}
	return 1;
}

/* A random program with a call graph: some functions call others; `dag` makes calls go forward only (no recursion: the fixed points agree). */
static void gen_prog(const struct isa_t *isa, struct crng *r, uint32_t n, int dag, struct prog *p)
{
	uint32_t i;

	prog_random(isa, r, n, p);
	for (i = 0; i < p->n; i++) {
		struct op *q = &p->op[i];

		if (q->kind == O_LOOP)
			q->kind = O_NOP;
		if (dag && k_call(q->kind) && q->tgt != OUT && q->tgt <= i)
			q->tgt = i + 1u < n ? i + 1u + crng_below(r, n - i - 1u) : OUT;
		if (!dag && k_call(q->kind) && crng_below(r, 4) == 0)
			q->tgt = crng_below(r, i + 1u);                  /* backward: recursion cycles */
		if (crng_below(r, 16) == 0 && (q->kind == O_NOP) && isa_is_x86(isa))
			q->kind = O_UD;                                  /* a callee that cannot return */
	}
	/* MIPS `bal`: a call spelt as a branch (T1T-5), and a third of them to the op after it - pc+8, past the delay slot - which only fetches the
	 * program counter (owner 2026-12-01, cfg_isa.c kgenome_cfg_isa_pc_fetch). The kit's prog_random never made one (T1T-5: they were nops). */
	if (isa_is_mips(isa))
		for (i = 0; i + 1u < p->n; i++)
			if (p->op[i].kind == O_NOP && crng_below(r, 12) == 0) {
				p->op[i].kind = O_BAL;
				p->op[i].tgt = crng_below(r, 3) == 0 ? i + 1u : crng_below(r, n);
			}
	/* MIPS: the kit spells `jal` as one word with no slot of its own, so the op after it IS its delay slot: a nop that no branch names */
	if (isa_is_mips(isa)) {
		for (i = 0; i < p->n; i++)
			if (p->op[i].kind == O_CALL) {
				if (i + 1u < p->n)
					p->op[i + 1u].kind = O_NOP;
				i++;
			}
		for (i = 0; i < p->n; i++)
			if (p->op[i].tgt != OUT && is_slot(isa, p, p->op[i].tgt))
				p->op[i].tgt = p->op[i].tgt + 1u < p->n ? p->op[i].tgt + 1u : OUT;
	}
}

/*
 * THE PROGRAM AS THE ORACLE READS IT: a link to the place the path goes on at (MIPS `bal` to the op after it, `jal` to the op after its slot op) only
 * fetches the program counter - no callee, no call (kgenome_cfg_isa_pc_fetch) - so it is the nop it behaves as. The blob keeps the real instruction.
 */
static void oracle_prog(const struct isa_t *isa, const struct prog *p, struct prog *po)
{
	uint32_t i;

	memset(po, 0, sizeof *po);
	for (i = 0; i < p->n; i++) {
		const struct op *q = &p->op[i];
		const int fetch = isa_is_mips(isa) && q->tgt != OUT && ((q->kind == O_BAL && q->tgt == i + 1u) || (q->kind == O_CALL && q->tgt == i + 2u));

		prog_add(po, fetch ? O_NOP : q->kind, fetch ? 0u : q->tgt);
	}
}

static void gen_seeds(struct crng *r, uint32_t n, uint32_t *s, uint32_t *ns)
{
	uint32_t i, k = 1u + crng_below(r, 4);

	s[0] = 0;
	for (i = 1; i < k; i++)
		s[i] = crng_below(r, n);
	*ns = k;
}

static void fix_seeds(const struct isa_t *isa, const struct prog *p, uint32_t *s, uint32_t ns)
{
	uint32_t i;

	for (i = 0; i < ns; i++)
		if (is_slot(isa, p, s[i]))
			s[i] = s[i] - 1u;               /* the jal itself */
}

/* ---- GEN: random programs against the oracle, every row of the kit ---- */
static void t_gen(void)
{
	unsigned isa_i;
	uint64_t seed;
	unsigned long rows = 0, uniq_rows = 0;
	double t0 = now_ms();

	for (isa_i = 0; isa_i < N_ISAS; isa_i++) {
		const struct isa_t *isa = &ISAS[isa_i];

		for (seed = 1; seed <= 400; seed++) {
			struct crng rg;
			struct prog p, po;
			struct blob x;
			struct oracle o;
			struct run r;
			uint32_t s[8], ns;
			const int dag = (seed & 1u) != 0;

			crng_seed(&rg, seed * 131u + isa_i);
			gen_prog(isa, &rg, 8u + crng_below(&rg, 120), dag, &p);
			if (!blob_make(isa, &p, VA, &x)) {
				prog_free(&p);
				continue;
			}
			gen_seeds(&rg, p.n, s, &ns);
			fix_seeds(isa, &p, s, ns);
			oracle_prog(isa, &p, &po);
			oracle_build(isa, &po, s, ns, &o);
			{
				uint32_t i;

				for (i = 0; i < p.n; i++)        /* a PC fetch is still two instructions: the link and its delay slot */
					if (o.read[i] && po.op[i].kind == O_NOP && p.op[i].kind == O_BAL)
						o.n_read_insn++;
			}
			run_init(&r, isa, &x, s, ns);
			(void)kgenome_cfg_obj_build(&r.rq, &r.g);
			check_oracle(isa, &po, &x, &o, &r, seed);
			rows++;
			uniq_rows += unique_r(&o) ? 1u : 0u;
			/* ORDER: the seeds reversed and rotated give the same answer (the proof included when R is unique) */
			{
				struct run r2;
				uint32_t s2[8], i;

				for (i = 0; i < ns; i++)
					s2[i] = s[(i + 1u) % ns];
				for (i = 0; i < ns / 2u; i++) {
					const uint32_t t = s2[i];

					s2[i] = s2[ns - 1u - i];
					s2[ns - 1u - i] = t;
				}
				run_init(&r2, isa, &x, s2, ns);
				(void)kgenome_cfg_obj_build(&r2.rq, &r2.g);
				CKS(same_obj(&r.g, &r2.g, unique_r(&o)), "SEED=%llu %s seed order changed the answer", (unsigned long long)seed, isa->name);
				run_free(&r2);
			}
			/* IDEMPOTENT: a second build of the same request is the same */
			{
				struct kgenome_cfg_obj g2;

				memset(r.sn.cnt, 0, x.len);
				r.sn.total = 0;
				(void)kgenome_cfg_obj_build(&r.rq, &g2);
				CKS(same_obj(&r.g, &g2, 1), "SEED=%llu %s second build differs", (unsigned long long)seed, isa->name);
				kgenome_cfg_obj_free(&g2, NULL);
			}
			/* THE WORK BOUND: k instructions read a subset, OVER_BUDGET iff k < the full count */
			{
				const uint64_t full = r.g.n_insn;
				uint64_t k;

				for (k = 1; k <= full + 1u; k += 1u + full / 7u) {
					struct run rk;
					uint32_t i, extra = 0;

					run_init(&rk, isa, &x, s, ns);
					rk.rq.max_insn = k;
					(void)kgenome_cfg_obj_build(&rk.rq, &rk.g);
					for (i = 0; i < x.len; i++)
						if (rk.sn.cnt[i] && !r.sn.cnt[i] && !o.read[op_at(&x, p.n, i) == 0xffffffffu ? 0 : op_at(&x, p.n, i)])
							extra++;
					CKS(rk.g.n_insn <= k && !extra, "SEED=%llu %s bound %llu read %llu extra %u", (unsigned long long)seed, isa->name, (unsigned long long)k,
					    (unsigned long long)rk.g.n_insn, extra);
					CKS((rk.g.status == KGENOME_OVER_BUDGET) == (k < full), "SEED=%llu %s bound %llu of %llu status %d", (unsigned long long)seed, isa->name,
					    (unsigned long long)k, (unsigned long long)full, rk.g.status);
					run_free(&rk);
				}
			}
			run_free(&r);
			oracle_free(&o);
			blob_free(&x);
			prog_free(&po);
			prog_free(&p);
		}
	}
	printf("gen: %lu programs over %u rows (%lu with a unique R), %.1f ms\n", rows, (unsigned)N_ISAS, uniq_rows, now_ms() - t0);
}

/* ---- ALLOC: every allocation refused in turn, every byte allowance: a status, and every byte given back ---- */
static void t_alloc(void)
{
	unsigned isa_i;
	unsigned long tried = 0;

	for (isa_i = 0; isa_i < N_ISAS; isa_i++) {
		const struct isa_t *isa = &ISAS[isa_i];
		uint64_t seed;

		for (seed = 1; seed <= 6; seed++) {
			struct crng rg;
			struct prog p;
			struct blob x;
			struct run r;
			struct counting cn;
			uint32_t s[8], ns, fa, n_all;
			uint64_t full_insn;

			crng_seed(&rg, seed * 7u + isa_i * 1000u);
			gen_prog(isa, &rg, 300u, (int)(seed & 1u), &p);
			/* enough calls and branches to grow every table past its first size */
			if (!blob_make(isa, &p, VA, &x)) {
				prog_free(&p);
				continue;
			}
			gen_seeds(&rg, p.n, s, &ns);
			memset(&cn, 0, sizeof cn);
			run_init(&r, isa, &x, s, ns);
			r.rq.mem = (struct kgenome_cfg_mem)COUNTING_MEM(&cn);
			r.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR | KGENOME_CFG_OBJ_Q_SWITCH;
			(void)kgenome_cfg_obj_build(&r.rq, &r.g);
			CKS(r.g.status == KGENOME_OK, "SEED=%llu %s alloc base status %d", (unsigned long long)seed, isa->name, r.g.status);
			full_insn = r.g.n_insn;
			n_all = cn.n_alloc;
			run_free(&r);
			CKS(cn.live == 0, "SEED=%llu %s %lld bytes not given back", (unsigned long long)seed, isa->name, (long long)cn.live);
			for (fa = 1; fa <= n_all; fa++) {
				memset(&cn, 0, sizeof cn);
				cn.fail_at = fa;
				run_init(&r, isa, &x, s, ns);
				r.rq.mem = (struct kgenome_cfg_mem)COUNTING_MEM(&cn);
				r.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR | KGENOME_CFG_OBJ_Q_SWITCH;
				(void)kgenome_cfg_obj_build(&r.rq, &r.g);
				CKS(r.g.status == KGENOME_NOMEM || r.g.status == KGENOME_OK, "SEED=%llu %s refuse #%u status %d", (unsigned long long)seed, isa->name, fa,
				    r.g.status);
				if (r.g.status == KGENOME_NOMEM)
					CKS(!r.g.n_b && !r.g.b && !r.g.call && !r.g.e && !r.g.loose && !r.g.sw, "SEED=%llu %s refuse #%u NOMEM holds a product", (unsigned long long)seed,
					    isa->name, fa);
				else
					CKS(r.g.n_insn <= full_insn, "SEED=%llu %s refuse #%u read more", (unsigned long long)seed, isa->name, fa);
				run_free(&r);
				/* T1T-3 (fixed 2026-11-30): every refusal gives every byte back - the map's index refused (the third allocation: extents, map, index) gave the
				 * map back as ONE byte, `total - 1` left charged. Missed before: (c) the row checked the status, and the leak check excused #3. */
				CKS(cn.live == 0, "SEED=%llu %s refuse #%u leaks %lld", (unsigned long long)seed, isa->name, fa, (long long)cn.live);
				tried++;
			}
			/* the byte allowance: from nothing to more than the call needs */
			{
				uint64_t mb;

				for (mb = 1; mb < (1u << 22); mb = mb * 3u / 2u + 1u) {
					memset(&cn, 0, sizeof cn);
					run_init(&r, isa, &x, s, ns);
					r.rq.mem = (struct kgenome_cfg_mem)COUNTING_MEM(&cn);
					r.bud.max_bytes = mb;
					r.rq.budget = &r.bud;
					(void)kgenome_cfg_obj_build(&r.rq, &r.g);
					CKS(r.g.status == KGENOME_OVER_BUDGET || (r.g.status == KGENOME_OK && r.g.n_insn == full_insn), "SEED=%llu %s allowance %llu status %d",
					    (unsigned long long)seed, isa->name, (unsigned long long)mb, r.g.status);
					CKS(cn.peak <= mb + 64u * 1024u || r.g.status == KGENOME_OK, "SEED=%llu %s allowance %llu peak %llu", (unsigned long long)seed, isa->name,
					    (unsigned long long)mb, (unsigned long long)cn.peak);
					run_free(&r);
					CKS(cn.live == 0, "SEED=%llu %s allowance leaks", (unsigned long long)seed, isa->name);
				}
			}
			blob_free(&x);
			prog_free(&p);
		}
	}
	printf("alloc: %lu refusals injected\n", tried);
}

/* ---- HOSTILE rows on x86-64 bytes ---- */
struct hb {
	uint8_t *b;
	uint32_t len;
};

static int hseg_at(void *priv, uint64_t off, struct kgenome_image_seg *out)
{
	(void)priv; (void)off;
	out->lo = 0;
	out->hi = 0x10000u;
	out->delta = (int64_t)VA;
	return 1;
}

static uint64_t hoff_of_va(void *priv, uint64_t va)
{
	(void)priv;
	return va >= VA && va < VA + 0x10000u ? va - VA : KGENOME_BROKEN;
}

static enum kgenome_status hbuild(const uint8_t *b, uint64_t size, const struct kgenome_cfg_obj_ext *ext, uint32_t n_ext, const uint64_t *seeds, uint32_t ns,
				  struct kgenome_budget *bud, struct kgenome_cfg_mem *mem, struct kgenome_cfg_obj *g)
{
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_seed sd[16];
	struct kgenome_cfg_obj_req rq;
	uint32_t i;

	memset(&sp, 0, sizeof sp);
	sp.base = b;
	sp.size = size;
	sp.arch = KGENOME_ARCH_X86_64;
	sp.seg_at = hseg_at;
	sp.off_of_va = hoff_of_va;
	sp.raw = 1;
	for (i = 0; i < ns; i++) {
		sd[i].off = seeds[i];
		sd[i].src = 1;
	}
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = ext;
	rq.n_ext = n_ext;
	rq.seed = sd;
	rq.n_seed = ns;
	rq.budget = bud;
	if (mem)
		rq.mem = *mem;
	return kgenome_cfg_obj_build(&rq, g);
}

static const struct kgenome_cfg_obj_block *hblk(const struct kgenome_cfg_obj *g, uint64_t off)
{
	const uint32_t i = kgenome_cfg_obj_block_at(g, off);

	return i != KGENOME_CFG_NONE && g->b[i].off == off ? &g->b[i] : NULL;
}

static int hloose(const struct kgenome_cfg_obj *g, uint64_t target, uint8_t why)
{
	uint32_t i;

	for (i = 0; i < g->n_loose; i++)
		if (g->loose[i].target == target && g->loose[i].why == why)
			return 1;
	return 0;
}

static void t_hostile(void)
{
	static uint8_t b[64];
	struct kgenome_cfg_obj g;
	struct kgenome_cfg_obj_ext e;

	/* CUT: `nop; nop; call rel32` with the extent ending inside the call */
	memset(b, 0, sizeof b);
	memcpy(b, "\x90\x90\xe8\x00\x00\x00\x00", 7);
	e.off = 0;
	e.len = 5;
	{
		const uint64_t s0[1] = { 0 };
		const struct kgenome_cfg_obj_block *k;

		CKS(hbuild(b, sizeof b, &e, 1, s0, 1, NULL, NULL, &g) == KGENOME_OK, "cut status");
		k = hblk(&g, 0);
		CKS(k && k->n_insn == 2 && k->term == KGENOME_CFG_OBJ_T_STOP && k->stop == KGENOME_CFG_OBJ_W_OUTSIDE, "cut: n %u term %u stop %u", k ? k->n_insn : 0,
		    k ? k->term : 0, k ? k->stop : 0);
		CKS(!(k && (k->flags & KGENOME_CFG_OBJ_B_NORET)), "cut: a stop for want of code may return");
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* INTO THE MIDDLE: `mov eax, 0xfeeb; jmp 1` - the target is inside the mov: LOOSE/OVERLAP */
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\xb8\xeb\xfe\x00\x00\xeb\xfa", 7);
	e.len = 7;
	{
		const uint64_t s0[1] = { 0 };

		(void)hbuild(b, sizeof b, &e, 1, s0, 1, NULL, NULL, &g);
		CKS(g.n_b == 1 && hloose(&g, 1, KGENOME_CFG_OBJ_W_OVERLAP) && g.n_insn == 2, "middle: n_b %u n_insn %llu", g.n_b, (unsigned long long)g.n_insn);
		CKS(hblk(&g, 0) && hblk(&g, 0)->term == KGENOME_CFG_OBJ_T_JUMP && hblk(&g, 0)->succ[0] == KGENOME_CFG_NONE, "middle: the jump's target has no block");
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* SEED OVERLAPPING another path's instruction: seeds 0 and 1 over the same bytes. The worklist is LIFO, so seed 1 (`jmp $`) is read first and seed 0's `mov`
	 * overlaps it. The entry of seed 0 must say OVERLAP (cfg.h: "a seed that is not code keeps its entry with no block and the reason").
	 * T1T-2 (fixed 2026-11-30): it said UNDECODABLE - run() marks the place M_BAD for any room_for refusal and entries() read M_BAD as undecodable.
	 * Missed before: (c) the seed rows checked that the entry had no block, not its reason. */
	{
		const uint64_t s2[2] = { 0, 1 };
		uint32_t i, e0 = KGENOME_CFG_NONE;

		(void)hbuild(b, sizeof b, &e, 1, s2, 2, NULL, NULL, &g);
		for (i = 0; i < g.n_e; i++)
			if (g.e[i].off == 0)
				e0 = i;
		CKS(e0 != KGENOME_CFG_NONE && g.e[e0].blk == KGENOME_CFG_NONE, "seed overlap: seed 0 has no block");
		CKS(hblk(&g, 1) && hblk(&g, 1)->term == KGENOME_CFG_OBJ_T_JUMP && hblk(&g, 1)->succ[0] == kgenome_cfg_obj_block_at(&g, 1), "seed overlap: jmp $ loops on itself");
		CKS(hblk(&g, 1) && (hblk(&g, 1)->flags & KGENOME_CFG_OBJ_B_NORET), "self loop: no return");
		CKS(e0 != KGENOME_CFG_NONE && g.e[e0].why == KGENOME_CFG_OBJ_W_OVERLAP, "T1T-2: why %u", e0 != KGENOME_CFG_NONE ? g.e[e0].why : 99u);
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* SEED CROSSING THE EXTENT END: the seed's instruction does not fit; the entry says OUTSIDE (T1T-2, same sink: it said UNDECODABLE). */
	{
		const uint64_t s1[1] = { 3 };

		memset(b, 0x90, sizeof b);
		memcpy(b + 3, "\xe8\x00\x00\x00\x00", 5);
		e.off = 0;
		e.len = 6;
		(void)hbuild(b, sizeof b, &e, 1, s1, 1, NULL, NULL, &g);
		CKS(g.n_e == 1 && g.e[0].blk == KGENOME_CFG_NONE && g.n_insn == 0, "seed cut: no block");
		CKS(g.n_e == 1 && g.e[0].why == KGENOME_CFG_OBJ_W_OUTSIDE, "T1T-2: seed cut why %u (OUTSIDE %u)", g.n_e ? g.e[0].why : 99u,
		    KGENOME_CFG_OBJ_W_OUTSIDE);
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* SEEDS OUTSIDE and BROKEN: each an entry with no block and OUTSIDE; nothing read */
	{
		const uint64_t so[3] = { 100, KGENOME_BROKEN, 64 };

		e.off = 0;
		e.len = 8;
		(void)hbuild(b, sizeof b, &e, 1, so, 3, NULL, NULL, &g);
		CKS(g.status == KGENOME_OK && g.n_b == 0 && g.n_e == 3 && g.e[0].why == KGENOME_CFG_OBJ_W_OUTSIDE && g.e[1].why == KGENOME_CFG_OBJ_W_OUTSIDE &&
		    g.e[2].why == KGENOME_CFG_OBJ_W_OUTSIDE, "outside seeds: n_e %u", g.n_e);
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* T1T-4 (fixed 2026-11-30): `nop; je 0` with the extent ending after the je: the block keeps COND and its taken edge (to itself), the fall-through is NONE and
	 * `stop` says why (OUTSIDE). It was T_STOP with succ[0] NONE. Missed before: (c) the generated oracle pinned what the lib gave (oracle_term_today). */
	{
		const uint64_t s0[1] = { 0 };

		memcpy(b, "\x90\x74\xfd", 3);
		e.off = 0;
		e.len = 3;
		(void)hbuild(b, sizeof b, &e, 1, s0, 1, NULL, NULL, &g);
		CKS(g.n_b == 1 && hblk(&g, 0) && hblk(&g, 0)->n_insn == 2, "jcc at the end: one block");
		CKS(hblk(&g, 0) && hblk(&g, 0)->term == KGENOME_CFG_OBJ_T_COND && hblk(&g, 0)->succ[0] == 0 && hblk(&g, 0)->succ[1] == KGENOME_CFG_NONE &&
		    hblk(&g, 0)->stop == KGENOME_CFG_OBJ_W_OUTSIDE, "T1T-4: term %u succ0 %u succ1 %u stop %u", hblk(&g, 0) ? hblk(&g, 0)->term : 0,
		    hblk(&g, 0) ? hblk(&g, 0)->succ[0] : 0, hblk(&g, 0) ? hblk(&g, 0)->succ[1] : 0, hblk(&g, 0) ? hblk(&g, 0)->stop : 0);
		kgenome_cfg_obj_free(&g, NULL);
	}
	/* BAD INPUT */
	{
		struct kgenome_cfg_obj_req rq;

		memset(&rq, 0, sizeof rq);
		CKS(kgenome_cfg_obj_build(NULL, &g) == KGENOME_BAD_INPUT && kgenome_cfg_obj_build(&rq, NULL) == KGENOME_BAD_INPUT, "bad input");
		kgenome_cfg_obj_free(&g, NULL);
		kgenome_cfg_obj_free(NULL, NULL);
		CKS(kgenome_cfg_obj_block_at(NULL, 0) == KGENOME_CFG_NONE, "block_at NULL");
	}
}

/* T1T-5 (fixed 2026-11-30): MIPS `bal f` (bgezal $0: a call that writes ra, cfg_isa.c kgenome_cfg_isa_call) is a call to the descent - f is read (CALLED), one direct
 * call - and to the graph of one function (cfg_build.c: a call record, DIRECT, which the shape counts). It was neither a call nor a branch: f not read, no call.
 * Bytes: 0: bal 16 (slot nop); 8: jr ra (slot nop); 16: f: jr ra (slot nop). Missed before: (b) the generator turned every `bal` into a nop (gen_prog), and its
 * oracle counted one. Also: `bltzal $t0, f` (a conditional link, cond 2) is a call too, the path goes on after it. */
static void t_mips_bal(void)
{
	static const struct isa_t mips = { KGENOME_ARCH_MIPS, 0, "mips-le" };
	struct prog p;
	struct blob x;
	struct run r;
	const uint32_t s0[1] = { 0 };

	memset(&p, 0, sizeof p);
	prog_add(&p, O_BAL, 2);
	prog_add(&p, O_RET, 0);
	prog_add(&p, O_RET, 0);
	CKS(blob_make(&mips, &p, VA, &x) && x.len == 24, "mips bal blob");
	run_init(&r, &mips, &x, s0, 1);
	(void)kgenome_cfg_obj_build(&r.rq, &r.g);
	CKS(r.g.status == KGENOME_OK && r.g.n_insn == 6 && r.g.n_call == 1 && kgenome_cfg_obj_block_at(&r.g, 16) != KGENOME_CFG_NONE &&
	    (r.g.b[kgenome_cfg_obj_block_at(&r.g, 16)].flags & KGENOME_CFG_OBJ_B_CALLED) && r.g.call[0].target == 16u && !(r.g.call[0].flags & KGENOME_CFG_OBJ_C_INDIRECT) &&
	    r.g.call[0].tgt_blk == kgenome_cfg_obj_block_at(&r.g, 16), "T1T-5: n_insn %llu n_call %u f %s", (unsigned long long)r.g.n_insn, r.g.n_call,
	    kgenome_cfg_obj_block_at(&r.g, 16) == KGENOME_CFG_NONE ? "unread" : "read");
	run_free(&r);
	/* the graph of one function [0, 16): the same call, one record, DIRECT (E19: the walk of the function's bytes laid out, kgenome_cfg_build gone) */
	{
		struct ck_walk w;
		struct kgenome_cfg g;

		CKS(ck_walk_cfg_ext(KGENOME_ARCH_MIPS, 0, x.b, x.len, 16u, VA, 0, &w, &g) == KGENOME_OK && w.n_in == 4 && g.n_call == 1 && g.call[0].insn == 0 &&
		    g.call[0].kind == KGENOME_CFG_CK_DIRECT, "T1T-5 graph: n %u calls %u", w.n_in, g.n_call);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	blob_free(&x);
	/* bltzal $t0, f: the word 0x0510 0003 (REGIMM rt=0x10, rs=8, offset 3 -> 16) - a call that may not happen: f is read, the path reads on */
	{
		static const uint8_t w[24] = { 0x03, 0x00, 0x10, 0x05, 0, 0, 0, 0, 0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0, 0x08, 0x00, 0xe0, 0x03, 0, 0, 0, 0 };
		struct kgenome_cell_insn one;
		uint32_t vo0[1] = { 0 };        /* the seed: op 0 at offset 0 */

		CKS(kgenome_cell_decode(KGENOME_ARCH_MIPS, 0, w, 4, VA, &one) == 4 && one.op == KGENOME_CELL_JCC && one.cond == 2u, "bltzal decodes as JCC cond 2 (op %u cond %u)",
		    one.op, one.cond);
		x.b = malloc(sizeof w);
		if (x.b) {
			memcpy(x.b, w, sizeof w);
			x.len = sizeof w;
			x.va0 = VA;
			x.va_of_op = vo0;
			run_init(&r, &mips, &x, s0, 1);
			(void)kgenome_cfg_obj_build(&r.rq, &r.g);
			CKS(r.g.status == KGENOME_OK && r.g.n_insn == 6 && r.g.n_call == 1 && kgenome_cfg_obj_block_at(&r.g, 16) != KGENOME_CFG_NONE,
			    "T1T-5 bltzal: n_insn %llu n_call %u", (unsigned long long)r.g.n_insn, r.g.n_call);
			run_free(&r);
			free(x.b);
			x.b = NULL;
			x.va_of_op = NULL;
		}
	}
	prog_free(&p);
	/* PC FETCH (owner 2026-12-01, kgenome_cfg_isa_pc_fetch): `bal 1f; nop; 1: jr ra` - the link's target is the instruction after its delay slot (MIPS crt1).
	 * No call, no CALLED block at 1f, the path runs on: 4 instructions, one block. Missed before (a): the generator never made a `bal`, and T1T-5's
	 * row calls a function elsewhere. */
	memset(&p, 0, sizeof p);
	prog_add(&p, O_BAL, 1);
	prog_add(&p, O_RET, 0);
	CKS(blob_make(&mips, &p, VA, &x) && x.len == 16, "mips bal pc+8 blob");
	run_init(&r, &mips, &x, s0, 1);
	(void)kgenome_cfg_obj_build(&r.rq, &r.g);
	CKS(r.g.status == KGENOME_OK && r.g.n_insn == 4 && r.g.n_call == 0 && r.g.n_b == 1 && kgenome_cfg_obj_block_at(&r.g, 8) == kgenome_cfg_obj_block_at(&r.g, 0),
	    "PC fetch: bal to pc+8 is no call (n_insn %llu n_call %u blocks %u)", (unsigned long long)r.g.n_insn, r.g.n_call, r.g.n_b);
	run_free(&r);
	blob_free(&x);
	prog_free(&p);
	/* x86 `call $+5` today (the decision written at kgenome_cfg_isa_pc_fetch: no delay slot, a relocation hole reads the same): a call */
	{
		static const struct isa_t x64 = { KGENOME_ARCH_X86_64, 0, "x86-64" };

		memset(&p, 0, sizeof p);
		prog_add(&p, O_CALL, 1);
		prog_add(&p, O_RET, 0);
		CKS(blob_make(&x64, &p, VA, &x), "x86 call next blob");
		run_init(&r, &x64, &x, s0, 1);
		(void)kgenome_cfg_obj_build(&r.rq, &r.g);
		CKS(r.g.status == KGENOME_OK && r.g.n_call == 1, "x86 call $+5 stays a call (n_call %u)", r.g.n_call);
		run_free(&r);
		blob_free(&x);
		prog_free(&p);
	}
}

/* ---- EXTENTS at the record's field widths: 65535 extents fit the 16-bit field, 65536 are refused (said: OVER_BUDGET, nothing held) ---- */
static void t_extents(void)
{
	const uint32_t N = 65536u;
	uint8_t *b = malloc(2u * N);
	struct kgenome_cfg_obj_ext *e = malloc((size_t)N * sizeof *e);
	struct kgenome_cfg_obj g;
	struct counting cn;
	struct kgenome_cfg_mem mem = COUNTING_MEM(&cn);
	uint32_t i;
	uint64_t s[4];

	for (i = 0; i < N; i++) {
		b[2u * i] = 0xc3;               /* ret */
		b[2u * i + 1u] = 0xcc;
		e[i].off = 2u * i;
		e[i].len = 1;
	}
	s[0] = 0;
	s[1] = 2u * 65534u;             /* the last of 65535 extents: index 65534 */
	s[2] = 2u * 1000u + 1u;         /* between extents */
	memset(&cn, 0, sizeof cn);
	CKS(hbuild(b, 2u * N, e, N - 1u, s, 3, NULL, &mem, &g) == KGENOME_OK, "65535 extents status %d", g.status);
	CKS(hblk(&g, 0) && hblk(&g, 2u * 65534u) && hblk(&g, 2u * 65534u)->term == KGENOME_CFG_OBJ_T_RET, "65535 extents: the last extent's block");
	CKS(g.n_e == 3 && g.e[1].off == 2u * 1000u + 1u && g.e[1].why == KGENOME_CFG_OBJ_W_OUTSIDE, "65535 extents: between extents is outside");
	kgenome_cfg_obj_free(&g, &mem);
	CKS(cn.live == 0, "65535 extents leak");
	memset(&cn, 0, sizeof cn);
	CKS(hbuild(b, 2u * N, e, N, s, 3, NULL, &mem, &g) == KGENOME_OVER_BUDGET && g.n_b == 0 && g.n_insn == 0, "65536 extents refused, status %d", g.status);
	kgenome_cfg_obj_free(&g, &mem);
	CKS(cn.live == 0, "65536 extents leak");
	/* unsorted and overlapping extents: the same answer as sorted ones */
	{
		struct kgenome_cfg_obj_ext u[4] = { { 20, 10 }, { 0, 12 }, { 4, 4 }, { 8, 20 } };
		struct kgenome_cfg_obj_ext v[1] = { { 0, 30 } };
		struct kgenome_cfg_obj h;
		const uint64_t s0[2] = { 0, 21 };

		memset(b, 0x90, 64);
		b[25] = 0xc3;
		b[29] = 0xc3;
		(void)hbuild(b, 64, u, 4, s0, 2, NULL, NULL, &g);
		(void)hbuild(b, 64, v, 1, s0, 2, NULL, NULL, &h);
		/* T1T-6 (fixed 2026-11-30): overlapping and touching extents are merged, so [0,12) [8,28) [20,30) [4,8) answer as their union: one path reads 0..25.
		 * It cut [8,28) to [12,28), and a path from one into the other stopped OUTSIDE at 12. Missed before: (c) the row was "the same answer as sorted
		 * ones" with no union to compare against. */
		CKS(same_obj(&g, &h, 1), "T1T-6: overlapping extents answer as their union");
		CKS(hblk(&g, 0) && hblk(&g, 0)->term == KGENOME_CFG_OBJ_T_FALL && hblk(&g, 0)->len == 21 && hblk(&g, 0)->stop == 0, "T1T-6: block 0 term %u stop %u len %u",
		    hblk(&g, 0) ? hblk(&g, 0)->term : 0, hblk(&g, 0) ? hblk(&g, 0)->stop : 0, hblk(&g, 0) ? hblk(&g, 0)->len : 0);
		CKS(hblk(&h, 0) && hblk(&h, 0)->term == KGENOME_CFG_OBJ_T_FALL && hblk(&h, 0)->len == 21 && hblk(&h, 21) && hblk(&h, 21)->term == KGENOME_CFG_OBJ_T_RET,
		    "union: 0 runs into the seed at 21, which runs to the ret");
		kgenome_cfg_obj_free(&g, NULL);
		/* touching extents [12,30) [0,12) are one run too (T1T-6): the path from 0 reads on past 12 */
		{
			struct kgenome_cfg_obj_ext t2[2] = { { 12, 18 }, { 0, 12 } };

			(void)hbuild(b, 64, t2, 2, s0, 2, NULL, NULL, &g);
			CKS(same_obj(&g, &h, 1), "T1T-6: touching extents answer as their union");
			kgenome_cfg_obj_free(&g, NULL);
		}
		kgenome_cfg_obj_free(&h, NULL);
	}
	/* THE MAP AT 2^32: an extent of 2^32 bytes is refused before anything is allocated; 2^32 - 1 fits a 1 MiB allowance (FLIP 2026-12-01, ADV-F3: the map is
	 * made a page at a time, so only its table of blocks is held, 256 pointers; it was asked whole of the allowance and refused). Nothing reads the bytes: the
	 * space claims more than the buffer holds and no seed is read. */
	{
		struct kgenome_cfg_obj_ext big = { 0, 1ull << 32 };
		struct kgenome_budget bud;

		memset(&bud, 0, sizeof bud);
		bud.max_bytes = 1u << 20;
		memset(&cn, 0, sizeof cn);
		CKS(hbuild(b, (1ull << 32) + 16u, &big, 1, NULL, 0, NULL, &mem, &g) == KGENOME_OVER_BUDGET && cn.peak < 4096u, "2^32 map: status %d peak %llu", g.status,
		    (unsigned long long)cn.peak);
		kgenome_cfg_obj_free(&g, &mem);
		big.len = (1ull << 32) - 1u;
		memset(&cn, 0, sizeof cn);
		CKS(hbuild(b, (1ull << 32) + 16u, &big, 1, NULL, 0, &bud, &mem, &g) == KGENOME_OK && cn.peak < 4096u, "2^32-1 map under 1 MiB: status %d peak %llu",
		    g.status, (unsigned long long)cn.peak);
		kgenome_cfg_obj_free(&g, &mem);
		CKS(cn.live == 0, "map leak");
	}
	free(b);
	free(e);
}


/* ===================================================================================================================================================
 * ROWS FOR THE LINES THE TESTS DID NOT RUN (S4 coverage, 2026-11-30): each row names the line it was written for in cfg_obj.c / cfg_switch.c /
 * cfg_build.c / frame.c / diag_wrapper_walk.c (gcov -b, debug -O0 build).
 * =================================================================================================================================================== */

static const struct kgenome_cfg_obj_block *rblk(const struct kgenome_cfg_obj *g, uint64_t off)
{
	const uint32_t i = kgenome_cfg_obj_block_at(g, off);

	return i != KGENOME_CFG_NONE && g->b[i].off == off ? &g->b[i] : NULL;
}

/* A request over raw x86-64 bytes with every knob (the hostile rows' hbuild has fewer). */
struct xreq {
	struct kgenome_cell_space sp;
	struct kgenome_cfg_obj_ext ext;
	struct kgenome_cfg_obj_seed sd[512];
	struct kgenome_cfg_obj_req rq;
	struct kgenome_budget bud;
	struct counting cn;
};

static void xreq_init(struct xreq *x, const uint8_t *b, uint64_t size, uint64_t ext_len, const uint64_t *seeds, uint32_t ns)
{
	uint32_t i;

	memset(x, 0, sizeof *x);
	x->sp.base = b;
	x->sp.size = size;
	x->sp.arch = KGENOME_ARCH_X86_64;
	x->sp.seg_at = hseg_at;
	x->sp.off_of_va = hoff_of_va;
	x->sp.raw = 1;
	x->ext.off = 0;
	x->ext.len = ext_len;
	for (i = 0; i < ns && i < 512u; i++) {
		x->sd[i].off = seeds[i];
		x->sd[i].src = 1;
	}
	x->rq.sp = &x->sp;
	x->rq.ext = &x->ext;
	x->rq.n_ext = 1;
	x->rq.seed = x->sd;
	x->rq.n_seed = ns;
	x->rq.mem = (struct kgenome_cfg_mem)COUNTING_MEM(&x->cn);
}

/* cfg_obj.c cont_ret, `X_DEAD` (L313): R reaches the continuation of a call already proven not to return. 0: call f; 5: call g; 10: ret; 11: f: ud2;
 * 13: g: call g; 18: ret. Round 1: f is FINAL (call 0 dead), g is on a recursion cycle (assumed): its R releases call 5, whose R is handed back to
 * the record that runs into it - call 0, dead: nothing more. */
static void r_dead_cont(void)
{
	static const uint8_t b[] = { 0xe8, 6, 0, 0, 0, 0xe8, 3, 0, 0, 0, 0xc3, 0x0f, 0x0b, 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3 };
	const uint64_t s0[1] = { 0 };
	struct xreq x;
	struct kgenome_cfg_obj g;
	const struct kgenome_cfg_obj_block *k;

	xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.status == KGENOME_OK && g.n_call == 3, "dead cont: status %d calls %u", g.status, g.n_call);
	CKS(g.n_call == 3 && (g.call[0].flags & KGENOME_CFG_OBJ_C_NORET) && !(g.call[1].flags & KGENOME_CFG_OBJ_C_NORET), "dead cont: call f noret, call g not");
	k = rblk(&g, 0);
	CKS(k && k->term == KGENOME_CFG_OBJ_T_NORET && rblk(&g, 5) && rblk(&g, 5)->term == KGENOME_CFG_OBJ_T_RET, "dead cont: blocks 0 NORET, 5 RET");
	CKS(rblk(&g, 13) && (rblk(&g, 13)->flags & KGENOME_CFG_OBJ_B_ASSUMED) && g.n_assumed >= 1 && rblk(&g, 11) && (rblk(&g, 11)->flags & KGENOME_CFG_OBJ_B_NORET),
	    "dead cont: g assumed, f noret");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* THE PROOF'S ALLOWANCE (L989): every allowance from 1 byte to past the peak, one byte at a time: OVER_BUDGET or the full answer, every byte back */
	{
		uint64_t peak, mb;
		struct kgenome_cfg_obj full;

		xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
		(void)kgenome_cfg_obj_build(&x.rq, &full);
		peak = x.cn.peak;
		for (mb = 1; mb <= peak + 64u; mb++) {
			xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
			x.bud.max_bytes = mb;
			x.rq.budget = &x.bud;
			(void)kgenome_cfg_obj_build(&x.rq, &g);
			CKS(g.status == KGENOME_OVER_BUDGET || (g.status == KGENOME_OK && same_obj(&g, &full, 1)), "proof allowance %llu: status %d", (unsigned long long)mb,
			    g.status);
			kgenome_cfg_obj_free(&g, &x.rq.mem);
			CKS(x.cn.live == 0, "proof allowance %llu leaks", (unsigned long long)mb);
		}
		kgenome_cfg_obj_free(&full, NULL);
	}
}

/* cfg_obj.c code_ptrs (L405): a space with no off_of_va reads no code pointer; with one, the immediate is entered (B_POINTED). 0: mov eax, VA+0x10; ret;
 * 0x10: ret. */
static void r_codeptr_nomap(void)
{
	uint8_t b[0x20];
	const uint64_t s0[1] = { 0 };
	struct xreq x;
	struct kgenome_cfg_obj g;
	const uint32_t imm = VA + 0x10u;

	memset(b, 0xcc, sizeof b);
	b[0] = 0xb8;
	memcpy(b + 1, &imm, 4);
	b[5] = 0xc3;
	b[0x10] = 0xc3;
	xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.n_pointed == 1 && rblk(&g, 0x10) && (rblk(&g, 0x10)->flags & KGENOME_CFG_OBJ_B_POINTED), "code pointer entered");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	x.sp.off_of_va = NULL;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.status == KGENOME_OK && g.n_pointed == 0 && !rblk(&g, 0x10) && g.n_insn == 2, "no off_of_va: no pointer");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
}

/* The library anchor with a caller-resolved target met in the anchor search (cfg_obj.c run, L822: deferred, then entered below the anchor). Layout of a
 * static program: 0: entry: call root; ret. 8: main: nop; ret. 0x30: X (named by on_insn at the root's first instruction): ret. 0x40: lib A: nop nop nop
 * ret. 0x50: lib B: ret. 0x58: Y (named by on_insn at main's ret): ret. 0x60: root: nop; call A; call B; ret. The anchor is A (the lowest callee of the
 * closure with more than two instructions), above main: valid, so Y (above it) is not entered and X (below it) is. */
static uint64_t r_on_insn(void *u, const struct kgenome_cell_insn *in, int path_start)
{
	(void)u;
	(void)path_start;
	return in->at == 0x60u ? 0x30u : in->at == 0x09u ? 0x58u : KGENOME_BROKEN;
}

static void anchor_bytes(uint8_t *b)
{
	int32_t d;

	memset(b, 0xcc, 0x80);
	b[0] = 0xe8; d = 0x60 - 5; memcpy(b + 1, &d, 4); b[5] = 0xc3;
	b[8] = 0x90; b[9] = 0xc3;
	b[0x30] = 0xc3;
	memcpy(b + 0x40, "\x90\x90\x90\xc3", 4);
	b[0x50] = 0xc3;
	b[0x58] = 0xc3;
	b[0x60] = 0x90;
	b[0x61] = 0xe8; d = 0x40 - 0x66; memcpy(b + 0x62, &d, 4);
	b[0x66] = 0xe8; d = 0x50 - 0x6b; memcpy(b + 0x67, &d, 4);
	b[0x6b] = 0xc3;
}

static void anchor_req(struct xreq *x, const uint8_t *b, const uint64_t *s0)
{
	xreq_init(x, b, 0x80, 0x80, s0, 2);
	x->rq.anchor.root = 0x60;
	x->rq.anchor.floor = 0;
	x->rq.anchor.main = 8;
	x->rq.on_insn = r_on_insn;
}

static void r_anchor_on_insn(void)
{
	uint8_t b[0x80];
	const uint64_t s0[2] = { 0, 8 };
	struct xreq x;
	struct kgenome_cfg_obj g;

	anchor_bytes(b);
	anchor_req(&x, b, s0);
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.status == KGENOME_OK && g.anchor == 0x40 && !g.anchor_invalid, "anchor 0x%llx invalid %u", (unsigned long long)g.anchor, g.anchor_invalid);
	CKS(rblk(&g, 0x30) && (rblk(&g, 0x30)->flags & KGENOME_CFG_OBJ_B_CALLED), "the caller's target met in the anchor search is entered below the anchor");
	CKS(!rblk(&g, 0x58) && g.n_beyond >= 1, "main's resolved target 0x58 (above the anchor): beyond %u", g.n_beyond);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* main unknown: the anchor is invalid, everything is entered */
	anchor_req(&x, b, s0);
	x.rq.anchor.main = KGENOME_BROKEN;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.anchor_invalid && g.anchor == KGENOME_BROKEN && rblk(&g, 0x58), "no main: invalid anchor, nothing skipped");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* every allocation refused in turn, the anchor search included (L373 defer): a status, every byte back */
	{
		uint32_t fa, n_all;

		anchor_req(&x, b, s0);
		(void)kgenome_cfg_obj_build(&x.rq, &g);
		kgenome_cfg_obj_free(&g, &x.rq.mem);
		n_all = x.cn.n_alloc;
		for (fa = 1; fa <= n_all; fa++) {
			anchor_req(&x, b, s0);
			x.cn.fail_at = fa;
			(void)kgenome_cfg_obj_build(&x.rq, &g);
			CKS(g.status == KGENOME_OK || g.status == KGENOME_NOMEM, "anchor refuse #%u status %d", fa, g.status);
			kgenome_cfg_obj_free(&g, &x.rq.mem);
			CKS(x.cn.live == 0, "anchor refuse #%u leaks %lld", fa, (long long)x.cn.live);   /* (T1T-3 fixed: #3 too) */
		}
	}
}

/* A big request: 5000 instructions (the record table past its first chunk, L656) and 300 seeds (the radix sort of the seeds, L1357); every allocation
 * refused in turn: a status, every byte back, and an OK answer is the full answer (a refused scratch - the radix sort's - changes nothing). */
static void r_big_refusals(void)
{
	const uint32_t N = 5000u;
	uint8_t *b = malloc(N + 16u);
	uint64_t *s = malloc(300u * sizeof *s);
	struct xreq *x = malloc(sizeof *x);
	struct kgenome_cfg_obj full, g;
	uint32_t i, fa, n_all, ok_same = 0, ok_n = 0;

	for (i = 0; i < N; i++)
		b[i] = (i % 50u == 49u) ? 0xc3 : 0x90;           /* runs of 49 nops and a ret */
	for (i = 0; i < 300u; i++)
		s[i] = (uint64_t)(i * 16u) % N;
	xreq_init(x, b, N, N, s, 300);
	(void)kgenome_cfg_obj_build(&x->rq, &full);
	CKS(full.status == KGENOME_OK && full.n_insn > 4096u, "big: %llu read", (unsigned long long)full.n_insn);
	n_all = x->cn.n_alloc;
	for (fa = 1; fa <= n_all; fa++) {
		xreq_init(x, b, N, N, s, 300);
		x->cn.fail_at = fa;
		(void)kgenome_cfg_obj_build(&x->rq, &g);
		CKS(g.status == KGENOME_OK || g.status == KGENOME_NOMEM, "big refuse #%u status %d", fa, g.status);
		if (g.status == KGENOME_OK) {
			ok_n++;
			ok_same += (uint32_t)same_obj(&g, &full, 1);
		}
		kgenome_cfg_obj_free(&g, &x->rq.mem);
		CKS(x->cn.live == 0, "big refuse #%u leaks %lld", fa, (long long)x->cn.live);
	}
	CKS(ok_n >= 1 && ok_same == ok_n, "big: %u refusals answered OK, %u of them the full answer", ok_n, ok_same);
	kgenome_cfg_obj_free(&full, NULL);
	free(x);
	free(s);
	free(b);
}

/* THE RECORD CHUNKS' OWN TABLE GROWN (cfg_obj.c rec_new, L656): past 64 chunks of 4096 records the table of chunks is grown; that growth refused is
 * NOMEM, every byte back. 270,000 one-byte instructions (runs of nops and a ret); the allocation of 128 chunk pointers (1 KiB) is the one refused. */
struct refuse_size { struct counting c; size_t size; uint32_t seen, at; };
static void *rs_alloc(void *u, size_t n)
{
	struct refuse_size *r = u;

	if (n == r->size && ++r->seen == r->at) {
		r->c.n_alloc++;
		return NULL;
	}
	return cnt_alloc(&r->c, n);
}
static void rs_release(void *u, void *p, size_t n)
{
	cnt_release(&((struct refuse_size *)u)->c, p, n);
}

static void r_chunk_table(void)
{
	const uint32_t N = 64u * 4096u + 6000u;
	uint8_t *b = malloc(N);
	struct xreq *x = malloc(sizeof *x);
	struct kgenome_cfg_obj g;
	struct refuse_size rs;
	const uint64_t s0[1] = { 0 };
	uint32_t i, k, nomem = 0;

	for (i = 0; i < N; i++)
		b[i] = i + 1u == N ? 0xc3 : 0x90;
	xreq_init(x, b, N, N, s0, 1);
	(void)kgenome_cfg_obj_build(&x->rq, &g);
	CKS(g.status == KGENOME_OK && g.n_insn == N, "270k instructions read: %llu", (unsigned long long)g.n_insn);
	kgenome_cfg_obj_free(&g, &x->rq.mem);
	for (k = 1; k <= 4u; k++) {
		memset(&rs, 0, sizeof rs);
		rs.size = 128u * sizeof(void *);
		rs.at = k;
		xreq_init(x, b, N, N, s0, 1);
		x->rq.mem = (struct kgenome_cfg_mem){ rs_alloc, rs_release, &rs };
		(void)kgenome_cfg_obj_build(&x->rq, &g);
		nomem += g.status == KGENOME_NOMEM;
		CKS(g.status == KGENOME_OK || g.status == KGENOME_NOMEM, "chunk table refusal %u: status %d", k, g.status);
		kgenome_cfg_obj_free(&g, &x->rq.mem);
		CKS(rs.c.live == 0, "chunk table refusal %u leaks %lld", k, (long long)rs.c.live);
	}
	CKS(nomem >= 1, "a refused 1 KiB allocation was the chunk table's (%u NOMEM)", nomem);
	free(x);
	free(b);
}

/* THE DESCENT IN TWO STEPS (cfg.h ONE DESCENT IN TWO STEPS; EPWALK-GRAPH-REBUILD, 2026-12-18): what a finish refuses, each reason by itself, and a refused
 * finish leaves the open descent as it was (a later right request continues it); the finish of every refusal case gives the same graph as one build.
 * 0: call f (0x10); 5: jz 0x0c; 7: nop x5; 0x0c: ret ... f at 0x10: nop; ret. Opened from 0 with a bound of 2 instructions: paused after `jz`.
 * Why the old tests missed it: (a) the two-step API is new; the reasons were reached only by the walk's corpus paths (cov: R_CUT, R_WANT, R_EXTENTS,
 * R_REPLAY, R_NONE lines never executed by walk_ep / walk_ep_once). */
struct steps_rd { struct kgenome_cell_insn v[64]; int ps[64]; uint32_t n; };
static uint64_t steps_take(void *u, const struct kgenome_cell_insn *in, int path_start)
{
	struct steps_rd *r = u;

	if (r->n < 64u) {
		r->ps[r->n] = path_start;
		r->v[r->n++] = *in;
	}
	return KGENOME_BROKEN;
}
static const struct kgenome_cell_insn *steps_give(void *u, uint32_t i, int *path_start)
{
	struct steps_rd *r = u;

	*path_start = r->ps[i];
	return &r->v[i];
}
static void r_steps(void)
{
	static uint8_t b[0x20];
	const uint64_t s0[1] = { 0 };
	struct xreq *x = malloc(sizeof *x), *y = malloc(sizeof *y);
	struct steps_rd rd;
	struct kgenome_cfg_obj g, one;
	struct kgenome_cfg_obj_ext two[2] = { { 0, 0x10 }, { 0x10, 0x10 } }, other = { 0, 0x18 };
	uint32_t i;

	memset(b, 0x90, sizeof b);
	memcpy(b, "\xe8\x0b\0\0\0\x74\x05", 7);
	b[0x0c] = 0xc3;
	b[0x11] = 0xc3;
	xreq_init(y, b, sizeof b, sizeof b, s0, 1);
	CKS(kgenome_cfg_obj_build(&y->rq, &one) == KGENOME_OK && one.n_b >= 3u, "the one build: %u blocks", one.n_b);
	/* a graph that was built, not opened: nothing to continue */
	CKS(kgenome_cfg_obj_resumable(&one, &y->rq) == KGENOME_CFG_OBJ_R_NONE && kgenome_cfg_obj_finish(&y->rq, &one) == KGENOME_BAD_INPUT &&
	    kgenome_cfg_obj_held(&one) == 0u && kgenome_cfg_obj_terminals(&one, NULL, NULL) == 0u, "a built graph answered as an open descent");
	CKS(kgenome_cfg_obj_resumable(NULL, &y->rq) == KGENOME_CFG_OBJ_R_NONE && kgenome_cfg_obj_more(&y->rq, NULL, NULL, 0, 0) == KGENOME_BAD_INPUT,
	    "a NULL descent");
	for (i = 0; i < 6u; i++) {
		memset(&rd, 0, sizeof rd);
		xreq_init(x, b, sizeof b, sizeof b, s0, 1);
		x->rq.max_insn = 2;
		x->rq.on_insn = steps_take;
		x->rq.on_insn_user = &rd;
		CKS(kgenome_cfg_obj_open(&x->rq, &g) == KGENOME_OVER_BUDGET && g.live_ && g.n_insn == 2u && rd.n == 2u, "open %u: %llu read", i,
		    (unsigned long long)g.n_insn);
		x->rq.max_insn = 0;
		x->rq.replay = steps_give;
		x->rq.replay_user = &rd;
		x->rq.n_replay = rd.n;
		switch (i) {
		case 0: x->rq.want = KGENOME_CFG_OBJ_Q_HOLES; break;                                    /* read for what the open did not read */
		case 1: x->rq.ext = two; x->rq.n_ext = 2; break;                                        /* other extents ... */
		case 2: x->rq.ext = &other; break;                                                      /* ... or a shorter one */
		case 3: x->rq.n_replay = rd.n - 1u; break;                                              /* a replay that is not whole */
		case 4: x->rq.replay = NULL; break;                                                     /* no replay */
		default: x->rq.anchor.root = 0x10; x->rq.anchor.main = KGENOME_BROKEN; break;           /* a library anchor */
		}
		{
			static const uint32_t want[6] = { KGENOME_CFG_OBJ_R_WANT, KGENOME_CFG_OBJ_R_OK, KGENOME_CFG_OBJ_R_EXTENTS, KGENOME_CFG_OBJ_R_REPLAY,
							  KGENOME_CFG_OBJ_R_REPLAY, KGENOME_CFG_OBJ_R_LIBRARY };
			const uint32_t why = kgenome_cfg_obj_resumable(&g, &x->rq);

			/* (two extents that cover the same bytes merge into the one the open read: the same extents, R_OK) */
			CKS(why == want[i], "refusal %u: reason %u, want %u", i, why, want[i]);
			if (why != KGENOME_CFG_OBJ_R_OK) {
				CKS(kgenome_cfg_obj_finish(&x->rq, &g) == KGENOME_BAD_INPUT && g.live_ && g.n_b == 0u, "refusal %u touched the open descent", i);
				const struct counting keep = x->cn;     /* (the same allocator: what the open holds is given back through it) */

				xreq_init(x, b, sizeof b, sizeof b, s0, 1);     /* the right request continues it */
				x->cn = keep;
				x->rq.replay = steps_give;
				x->rq.replay_user = &rd;
				x->rq.n_replay = rd.n;
			}
		}
		CKS(kgenome_cfg_obj_finish(&x->rq, &g) == KGENOME_OK && !g.live_ && g.n_adopted == 2u, "finish %u: status %d", i, g.status);
		CKS(g.n_b == one.n_b && g.n_insn == one.n_insn, "finish %u: %u blocks %llu insn, one build %u %llu", i, g.n_b, (unsigned long long)g.n_insn,
		    one.n_b, (unsigned long long)one.n_insn);
		for (uint32_t k = 0; k < g.n_b && k < one.n_b; k++)
			CKS(g.b[k].off == one.b[k].off && g.b[k].len == one.b[k].len && g.b[k].term == one.b[k].term && g.b[k].stop == one.b[k].stop,
			    "finish %u: block %u differs", i, k);
		kgenome_cfg_obj_free(&g, &x->rq.mem);
		CKS(x->cn.live == 0, "finish %u leaks %lld", i, (long long)x->cn.live);
	}
	/* a finish whose bound is below what the open read reads nothing more: OVER_BUDGET, said */
	memset(&rd, 0, sizeof rd);
	xreq_init(x, b, sizeof b, sizeof b, s0, 1);
	x->rq.max_insn = 2;
	x->rq.on_insn = steps_take;
	x->rq.on_insn_user = &rd;
	(void)kgenome_cfg_obj_open(&x->rq, &g);
	x->rq.max_insn = 1;
	x->rq.replay = steps_give;
	x->rq.replay_user = &rd;
	x->rq.n_replay = rd.n;
	CKS(kgenome_cfg_obj_finish(&x->rq, &g) == KGENOME_OVER_BUDGET && g.n_insn == 2u, "a finish below the open's reads: %d %llu", g.status,
	    (unsigned long long)g.n_insn);
	kgenome_cfg_obj_free(&g, &x->rq.mem);
	/* an open descent given back without a finish: every byte back */
	xreq_init(x, b, sizeof b, sizeof b, s0, 1);
	(void)kgenome_cfg_obj_open(&x->rq, &g);
	CKS(g.live_ && kgenome_cfg_obj_held(&g) > 0u, "an open descent holds nothing");
	kgenome_cfg_obj_free(&g, &x->rq.mem);
	CKS(x->cn.live == 0 && !g.live_, "an open descent given back leaks %lld", (long long)x->cn.live);
	/* an open descent under an allowance smaller than its context: OVER_BUDGET, nothing held */
	xreq_init(x, b, sizeof b, sizeof b, s0, 1);
	x->bud.max_bytes = 64;
	x->rq.budget = &x->bud;
	CKS(kgenome_cfg_obj_open(&x->rq, &g) == KGENOME_OVER_BUDGET && !g.live_ && x->cn.live == 0, "an open under 64 bytes: %d", g.status);
	kgenome_cfg_obj_free(&one, &y->rq.mem);
	free(x);
	free(y);
}

/* THE JUMP TABLE (Q_SWITCH, cfg_obj.c switch_at): 0: cmp eax, BOUND; 3: ja 0x40; 9: jmp [rax*8 + VA+0x100]; cases at 0x20.. (ret each); 0x40: ret;
 * the table at 0x100, outside the code extent [0, 0x80). */
static void sw_bytes(uint8_t *b, uint32_t size, int bounded, uint32_t bound, uint32_t n_tab)
{
	const uint32_t tva = VA + 0x100u;
	uint32_t i, at = 0;

	memset(b, 0xcc, size);
	if (bounded) {
		b[0] = 0x3d;                                     /* cmp eax, imm32 */
		memcpy(b + 1, &bound, 4);
		b[5] = 0x0f; b[6] = 0x87;                        /* ja rel32 -> 0x40 */
		{ int32_t d = 0x40 - 11; memcpy(b + 7, &d, 4); }
		at = 11;
	}
	b[at] = 0xff; b[at + 1u] = 0x24; b[at + 2u] = 0xc5;      /* jmp [rax*8 + disp32] */
	memcpy(b + at + 3u, &tva, 4);
	for (i = 0; i < 4u; i++)
		b[0x20u + i] = 0xc3;
	b[0x40] = 0xc3;
	for (i = 0; i < n_tab && 0x100u + 8u * i + 8u <= size; i++) {
		const uint64_t w = VA + 0x20u + (i % 4u);

		memcpy(b + 0x100u + 8u * i, &w, 8);
	}
}

static void r_switch(void)
{
	const uint32_t SZ = 0x100u + 8u * 5200u;
	uint8_t *b = malloc(SZ);
	const uint64_t s0[1] = { 0 };
	struct xreq x;
	struct kgenome_cfg_obj g;
	const struct kgenome_cfg_obj_block *k;

	/* bounded: 4 cases */
	sw_bytes(b, SZ, 1, 3, 4);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	k = rblk(&g, 0);
	CKS(k && k->term == KGENOME_CFG_OBJ_T_COND, "switch: the guard");
	k = rblk(&g, 11);
	CKS(k && k->term == KGENOME_CFG_OBJ_T_SWITCH && k->n_sw == 4 && g.n_switch == 1 && !g.n_sw_capped && !g.n_sw_nobound, "switch: 4 cases (term %u n_sw %u)",
	    k ? k->term : 0, k ? k->n_sw : 0);
	CKS(rblk(&g, 0x23) && (rblk(&g, 0x23)->flags & KGENOME_CFG_OBJ_B_SWITCHED), "switch: a case is SWITCHED");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* every allocation refused in turn (L701 swj, L719 swt, L1331 sw) */
	{
		uint32_t fa, n_all;

		xreq_init(&x, b, SZ, 0x80, s0, 1);
		x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
		(void)kgenome_cfg_obj_build(&x.rq, &g);
		kgenome_cfg_obj_free(&g, &x.rq.mem);
		n_all = x.cn.n_alloc;
		for (fa = 1; fa <= n_all; fa++) {
			xreq_init(&x, b, SZ, 0x80, s0, 1);
			x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
			x.cn.fail_at = fa;
			(void)kgenome_cfg_obj_build(&x.rq, &g);
			CKS(g.status == KGENOME_OK || g.status == KGENOME_NOMEM, "switch refuse #%u status %d", fa, g.status);
			kgenome_cfg_obj_free(&g, &x.rq.mem);
			CKS(x.cn.live == 0, "switch refuse #%u leaks %lld", fa, (long long)x.cn.live);
		}
	}
	/* no bound the code states: read to the cost bound, said (L732) */
	sw_bytes(b, SZ, 0, 0, 5200);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	k = rblk(&g, 0);
	CKS(k && k->term == KGENOME_CFG_OBJ_T_SWITCH && k->n_sw == KGENOME_CFG_SWITCH_MAX_CASES && g.n_sw_capped == 1 && g.n_sw_nobound == 1,
	    "unbounded table: capped %u nobound %u n_sw %u", g.n_sw_capped, g.n_sw_nobound, k ? k->n_sw : 0);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* T1T-1 (fixed 2026-11-30): a bound the code states that is past the cost bound (cmp eax, 5000) is read to KGENOME_CFG_SWITCH_MAX_CASES and SAID: n_sw_capped 1,
	 * as cfg_build.c's twin says switch_capped. Missed before: (b) every stated bound in the tests was below the cost bound. A bound of exactly the last case the cost
	 * bound reads (4095: 4096 cases) is the whole table, not a cap. */
	sw_bytes(b, SZ, 1, 5000, 5200);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	k = rblk(&g, 11);
	CKS(k && k->n_sw == KGENOME_CFG_SWITCH_MAX_CASES && g.n_sw_capped == 1 && g.n_sw_nobound == 0, "T1T-1: n_sw %u capped %u", k ? k->n_sw : 0,
	    g.n_sw_capped);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	sw_bytes(b, SZ, 1, KGENOME_CFG_SWITCH_MAX_CASES, 5200);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	k = rblk(&g, 11);
	CKS(k && k->n_sw == KGENOME_CFG_SWITCH_MAX_CASES && g.n_sw_capped == 1, "T1T-1 at the bound 4096 (4097 cases): capped %u", g.n_sw_capped);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	sw_bytes(b, SZ, 1, KGENOME_CFG_SWITCH_MAX_CASES - 1u, 5200);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	k = rblk(&g, 11);
	CKS(k && k->n_sw == KGENOME_CFG_SWITCH_MAX_CASES && g.n_sw_capped == 0, "T1T-1 bound 4095 (4096 cases, the whole table): capped %u", g.n_sw_capped);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* a table whose first entry leaves the extent: no table (an indirect jump) */
	sw_bytes(b, SZ, 1, 3, 0);
	memset(b + 0x100, 0, 64);
	xreq_init(&x, b, SZ, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(rblk(&g, 11) && rblk(&g, 11)->term == KGENOME_CFG_OBJ_T_INDIRECT && g.n_indirect_jmp == 1 && g.n_switch == 0, "a table of nothing: indirect");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* the table at the end of the object: the last entry does not fit (switch_at's size test) */
	sw_bytes(b, SZ, 0, 0, 3);
	xreq_init(&x, b, 0x100u + 8u * 3u + 4u, 0x80, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(rblk(&g, 0) && rblk(&g, 0)->n_sw == 3, "a table cut by the object's end: 3 entries (%u)", rblk(&g, 0) ? rblk(&g, 0)->n_sw : 0);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	free(b);
}

/* T1T-9 (fixed 2026-11-30): want Q_SWITCH on a space with no off_of_va - switch_at() called c->sp.off_of_va unguarded (code_ptrs() guards the same
 * pointer). The right answer: no table read (an indirect jump). Run in a child so that a regression is a failed row, not a dead test. */
static void r_switch_nomap(void)
{
	uint8_t b[0x200];
	pid_t pid;
	int st = 0;

	sw_bytes(b, sizeof b, 1, 3, 4);
	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		const uint64_t s0[1] = { 0 };
		struct xreq x;
		struct kgenome_cfg_obj g;

		xreq_init(&x, b, sizeof b, 0x80, s0, 1);
		x.rq.want = KGENOME_CFG_OBJ_Q_SWITCH;
		x.sp.off_of_va = NULL;
		(void)kgenome_cfg_obj_build(&x.rq, &g);
		_exit(g.n_indirect_jmp == 1 ? 0 : 3);
	}
	CKS(pid > 0 && waitpid(pid, &st, 0) == pid, "fork");
	CKS(WIFEXITED(st) && WEXITSTATUS(st) == 0, "T1T-9: no address map, no table, one indirect jump: the child %s (status %d)",
	    WIFSIGNALED(st) ? "died of a signal" : "exited", st);
}

/* extents() (L1452/L1454): an extent past the object, an empty one, one that runs past the object (clipped) */
static void r_extent_clip(void)
{
	uint8_t b[16];
	struct kgenome_cfg_obj_ext e[3] = { { 100, 10 }, { 4, 0 }, { 0, 1000 } };
	const uint64_t s0[1] = { 0 };
	struct kgenome_cfg_obj g;

	memset(b, 0x90, sizeof b);
	(void)hbuild(b, sizeof b, e, 3, s0, 1, NULL, NULL, &g);
	CKS(g.status == KGENOME_OK && g.n_b == 1 && g.b[0].len == 16 && g.b[0].term == KGENOME_CFG_OBJ_T_STOP && g.b[0].stop == KGENOME_CFG_OBJ_W_OUTSIDE,
	    "clipped extent: one block to the object's end");
	kgenome_cfg_obj_free(&g, NULL);
}

/* ---- cfg_switch.c, shape by shape: the bytes decoded once, kgenome_cfg_jtab_find asked of the last instruction ---- */
static uint32_t dec(const uint8_t *b, uint32_t n, struct kgenome_cell_insn *in)
{
	uint32_t at = 0, k = 0;

	while (at < n && k < 32u) {
		const uint32_t l = kgenome_cell_decode(KGENOME_ARCH_X86_64, 0, b + at, n - at, VA + at, &in[k]);

		if (!l)
			break;
		in[k].at = at;
		at += l;
		k++;
	}
	return k;
}

static int jt_of(const uint8_t *b, uint32_t n, struct kgenome_cfg_jtab *jt)
{
	struct kgenome_cell_insn in[32];
	const uint32_t k = dec(b, n, in);

	return k ? kgenome_cfg_jtab_find(in, 0, k - 1u, 1, jt) : -1;
}

static void r_jtab_shapes(void)
{
	struct kgenome_cfg_jtab jt;
	struct kgenome_cell_insn in[32];
	uint32_t k;

	/* movsxd from a register that holds a 4-byte load (L148-159): mov eax,[rcx*4+0x1000]; movsxd rax,eax; jmp rax */
	{
		static const uint8_t b[] = { 0x8b, 0x04, 0x8d, 0x00, 0x10, 0, 0, 0x48, 0x63, 0xc0, 0xff, 0xe0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.table == 0x1000 && jt.esize == 4 && jt.sext == 1 && jt.index == 1, "movsxd of a load: table %llx esize %u sext %u",
		    (unsigned long long)jt.table, jt.esize, jt.sext);
	}
	/* ... with a constant added before the extension (L161): add eax, 5 between: no table */
	{
		static const uint8_t b[] = { 0x8b, 0x04, 0x8d, 0x00, 0x10, 0, 0, 0x83, 0xc0, 0x05, 0x48, 0x63, 0xc0, 0xff, 0xe0 };

		CKS(jt_of(b, sizeof b, &jt) == 0, "movsxd of a load plus a constant: no table");
	}
	/* a load reached through a scaled register (L186): mov rax,[rcx]; lea rdx,[rax*8+0x1000]; jmp rdx */
	{
		static const uint8_t b[] = { 0x48, 0x8b, 0x01, 0x48, 0x8d, 0x14, 0xc5, 0x00, 0x10, 0, 0, 0xff, 0xe2 };

		CKS(jt_of(b, sizeof b, &jt) == 0, "a scaled load: no table");
	}
	/* a lea of a free register (L129-132): lea rax,[rcx+0x10]; jmp rax: a variable, no load: no table */
	{
		static const uint8_t b[] = { 0x48, 0x8d, 0x41, 0x10, 0xff, 0xe0 };

		CKS(jt_of(b, sizeof b, &jt) == 0, "lea of a register: no table");
	}
	/* add of a constant after the load (L196): mov rax,[rcx*8+0x1000]; add rax, 0x10; jmp rax */
	{
		static const uint8_t b[] = { 0x48, 0x8b, 0x04, 0xcd, 0x00, 0x10, 0, 0, 0x48, 0x83, 0xc0, 0x10, 0xff, 0xe0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.table == 0x1000 && jt.add == 0x10 && jt.esize == 8, "load plus a constant: add %llx", (unsigned long long)jt.add);
	}
	/* a chain of copies deeper than 8 (L102): mov r11,r12; mov r10,r11; mov r9,r10; mov r8,r9; mov rdi,r8; mov rsi,rdi; mov rbx,rsi; mov rdx,rbx;
	 * mov rcx,rdx; mov rax,rcx; jmp rax */
	{
		static const uint8_t b[] = { 0x4d, 0x89, 0xe3, 0x4d, 0x89, 0xda, 0x4d, 0x89, 0xd1, 0x4d, 0x89, 0xc8, 0x4c, 0x89, 0xc7, 0x48, 0x89, 0xfe,
					     0x48, 0x89, 0xf3, 0x48, 0x89, 0xda, 0x48, 0x89, 0xd1, 0x48, 0x89, 0xc8, 0xff, 0xe0 };

		k = dec(b, sizeof b, in);
		CKS(k == 11 && kgenome_cfg_jtab_find(in, 0, k - 1u, 1, &jt) == 0, "copies deeper than the slice: no table (%u)", k);
	}
	/* THE BOUND. cmp with no conditional jump after it (L226): cmp ecx,7; jmp [rcx*8+0x1000] */
	{
		static const uint8_t b[] = { 0x83, 0xf9, 0x07, 0xff, 0x24, 0xcd, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.have_bound && jt.bound == 7, "cmp without a jcc: bound %llu", (unsigned long long)jt.bound);
	}
	/* a jae guard with an instruction between it and the jump that does not write the index: the bound is imm - 1 (the survivor of the mutation in
	 * kgenome_cfg_jtab_bound_in's `index written` test): cmp ecx,7; jae +0; nop; jmp [rcx*8+0x1000] */
	{
		static const uint8_t b[] = { 0x83, 0xf9, 0x07, 0x73, 0x00, 0x90, 0xff, 0x24, 0xcd, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.have_bound && jt.bound == 6, "jae, then a nop: bound %llu", (unsigned long long)jt.bound);
	}
	/* ... and with the instruction between the cmp and the jae: cmp ecx,7; nop; jae +0; jmp [rcx*8+0x1000] - still 6 */
	{
		static const uint8_t b[] = { 0x83, 0xf9, 0x07, 0x90, 0x73, 0x00, 0xff, 0x24, 0xcd, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.have_bound && jt.bound == 6, "cmp, a nop, jae: bound %llu", (unsigned long long)jt.bound);
	}
	/* a signed guard states no bound (L238): cmp ecx,7; jg +0; jmp [rcx*8+0x1000] */
	{
		static const uint8_t b[] = { 0x83, 0xf9, 0x07, 0x7f, 0x00, 0xff, 0x24, 0xcd, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && !jt.have_bound, "a signed guard: no bound");
	}
	/* the bound through a copy of the index (L255): cmp ecx,3; ja +0; mov eax,ecx; jmp [rax*8+0x1000] */
	{
		static const uint8_t b[] = { 0x83, 0xf9, 0x03, 0x77, 0x00, 0x89, 0xc8, 0xff, 0x24, 0xc5, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && jt.have_bound && jt.bound == 3, "bound through a copy: %llu", (unsigned long long)jt.bound);
	}
	/* copies with no bound anywhere (L257): mov edx,ecx; mov eax,edx; jmp [rax*8+0x1000] */
	{
		static const uint8_t b[] = { 0x89, 0xca, 0x89, 0xd0, 0xff, 0x24, 0xc5, 0x00, 0x10, 0, 0 };

		CKS(jt_of(b, sizeof b, &jt) == 1 && !jt.have_bound, "copies, no bound");
	}
	/* the bound on the cell the index was loaded from (L274-283): cmp dword [rbp-4],3; J; mov eax,[rbp-4]; jmp [rax*8+0x1000] for J = ja, jae, je, none */
	{
		static const uint8_t jj[4][2] = { { 0x77, 0x00 }, { 0x73, 0x00 }, { 0x74, 0x00 }, { 0x90, 0x90 } };
		static const int want_have[4] = { 1, 1, 0, 0 };
		static const uint64_t want_b[4] = { 3, 2, 0, 0 };
		unsigned v;

		for (v = 0; v < 4u; v++) {
			uint8_t b[] = { 0x83, 0x7d, 0xfc, 0x03, 0, 0, 0x8b, 0x45, 0xfc, 0xff, 0x24, 0xc5, 0x00, 0x10, 0, 0 };

			b[4] = jj[v][0];
			b[5] = jj[v][1];
			CKS(jt_of(b, sizeof b, &jt) == 1 && jt.have_bound == want_have[v] && (!want_have[v] || jt.bound == want_b[v]), "cmp [cell] variant %u: have %u bound %llu",
			    v, jt.have_bound, (unsigned long long)jt.bound);
		}
	}
	/* the jump itself (L300, L306, L311, L321): no operand, a 16-bit load, no index, a stride that is not the entry size */
	{
		static const uint8_t w16[] = { 0 };
		static const uint8_t noidx[] = { 0xff, 0x24, 0x25, 0x00, 0x10, 0, 0 };                /* jmp [0x1000] */
		static const uint8_t stride[] = { 0xff, 0x24, 0x85, 0x00, 0x10, 0, 0 };               /* jmp [rax*4+0x1000] (a qword) */
		static const uint8_t reg[] = { 0xff, 0xe0 };

		(void)w16;
		k = dec(noidx, sizeof noidx, in);
		in[0].o[0].size = 2;
		CKS(kgenome_cfg_jtab_find(in, 0, 0, 1, &jt) == 0, "a 16-bit load: no table");
		CKS(jt_of(noidx, sizeof noidx, &jt) == 0, "no index: no table");
		CKS(jt_of(stride, sizeof stride, &jt) == 0, "a stride that is not the entry: no table");
		k = dec(reg, sizeof reg, in);
		in[0].n_op = 0;
		CKS(kgenome_cfg_jtab_find(in, 0, 0, 1, &jt) == 0, "no operand: no table");
		k = dec(reg, sizeof reg, in);
		in[0].o[0].kind = KGENOME_CELL_O_IMM;
		CKS(kgenome_cfg_jtab_find(in, 0, 0, 1, &jt) == 0, "an immediate operand: no table");
		k = dec(reg, sizeof reg, in);
		in[0].o[0].reg = 70;            /* a register number past the write mask (L43) */
		CKS(kgenome_cfg_jtab_find(in, 0, 0, 1, &jt) == 0, "a register past the mask: no table");
		CKS(kgenome_cfg_jtab_bound_in(in, 0, 1, 70, 0, &jt.bound) == 0, "bound of a register past the mask");
	}
	/* entries of a 4-byte table: sign- and zero-extended, wide and narrow */
	{
		struct kgenome_cfg_jtab t;

		memset(&t, 0, sizeof t);
		t.esize = 4;
		t.sext = 1;
		t.add = 0x1000;
		CKS(kgenome_cfg_jtab_target(&t, 0xfffffff0u, 1) == 0xff0 && kgenome_cfg_jtab_target(&t, 0xfffffff0u, 0) == 0xff0, "sext entry");
		t.sext = 0;
		CKS(kgenome_cfg_jtab_target(&t, 0xfffffff0u, 1) == 0x100000ff0ull && kgenome_cfg_jtab_target(&t, 0xfffffff0u, 0) == 0xff0, "zext entry");
	}
}

/* THE LAYOUT OF A SWITCH (E19: kgenome_cfg_build's own table reader, resolve_switches, is deleted with it; the table is the walk's, Q_SWITCH, cfg_switch.c):
 * kgenome_cfg_of_obj pushes the targets of a T_SWITCH block that are its function's (switch_tgt_push). A refusal of the allowance while the targets are
 * pushed must be said OVER_BUDGET. T1T-8 (fixed 2026-11-30): switch_tgt_push answered 0 for both a refused allowance and a refused allocation, and the
 * caller said NOMEM for both; it now answers which. Bytes: the bounded switch of sw_bytes (4 cases), code [0, 0x48), the table at 0x100. */
static enum kgenome_status lay_sw(const struct ck_walk *w, struct kgenome_budget *bud, struct kgenome_cfg_mem mem, struct kgenome_cfg *g)
{
	return kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = &w->g, .blk = w->fb, .n_blk = w->n_fb, .in = w->in, .n_in = w->n_in,
									  .arch = KGENOME_ARCH_X86_64, .va_lo = VA, .budget = bud, .mem = mem }, g);
}

static void r_cfg_build_switch(void)
{
	uint8_t b[0x200];
	struct ck_walk w;
	struct kgenome_cfg g;
	struct kgenome_budget bud;
	struct counting cn;
	uint32_t mb, pinned = 0;

	sw_bytes(b, sizeof b, 1, 3, 4);
	CKS(ck_walk_cfg_ext(KGENOME_ARCH_X86_64, 0, b, sizeof b, 0x48u, VA, KGENOME_CFG_OBJ_Q_SWITCH, &w, &g) == KGENOME_OK && g.n_switch_tgt == 4,
	    "the layout of a switch: %u targets", g.n_switch_tgt);
	kgenome_cfg_free(&g, NULL);
	/* the allowance, every size up to the full need: OVER_BUDGET or OK; never NOMEM without a refused allocation */
	for (mb = 1; mb < 4096u; mb++) {
		memset(&cn, 0, sizeof cn);
		memset(&bud, 0, sizeof bud);
		bud.max_bytes = mb;
		(void)lay_sw(&w, &bud, (struct kgenome_cfg_mem)COUNTING_MEM(&cn), &g);
		if (g.status == KGENOME_NOMEM)
			pinned++;
		else
			CKS(g.status == KGENOME_OK || g.status == KGENOME_OVER_BUDGET, "layout allowance %u status %d", mb, g.status);
		kgenome_cfg_free(&g, &(struct kgenome_cfg_mem)COUNTING_MEM(&cn));
		CKS(cn.live == 0, "layout allowance %u leaks", mb);
	}
	CKS(pinned == 0, "an allowance answered NOMEM with no allocation refused (%u)", pinned);
	/* every allocation refused in turn */
	{
		uint32_t fa;

		for (fa = 1; fa <= 12u; fa++) {
			memset(&cn, 0, sizeof cn);
			cn.fail_at = fa;
			(void)lay_sw(&w, NULL, (struct kgenome_cfg_mem)COUNTING_MEM(&cn), &g);
			CKS(g.status == KGENOME_OK || g.status == KGENOME_NOMEM, "layout refuse #%u status %d", fa, g.status);
			kgenome_cfg_free(&g, &(struct kgenome_cfg_mem)COUNTING_MEM(&cn));
			CKS(cn.live == 0, "layout refuse #%u leaks", fa);
		}
	}
	ck_walk_free(&w);
	/* T1T-8: the smallest switch function - 0: jmp [rax*8 + VA+0x100]; 7: ret; 8: ret, its table naming 7 and 8 - the graph fits an allowance the pushed target
	 * array does not: an allowance between the two refuses the push, and the layout says OVER_BUDGET (it said NOMEM, though no allocation was refused).
	 * `over` counts those allowances, so the row cannot pass by never reaching the case. */
	{
		uint8_t m[0x120];
		const uint32_t tva = VA + 0x100u;
		const uint64_t w0 = VA + 7u, w1 = VA + 8u;
		uint32_t nomem = 0, over = 0;
		uint64_t graph;

		memset(m, 0, sizeof m);
		m[0] = 0xff; m[1] = 0x24; m[2] = 0xc5;
		memcpy(m + 3, &tva, 4);
		m[7] = 0xc3; m[8] = 0xc3;
		memcpy(m + 0x100, &w0, 8);
		memcpy(m + 0x108, &w1, 8);
		CKS(ck_walk_cfg_ext(KGENOME_ARCH_X86_64, 0, m, sizeof m, 9u, VA, KGENOME_CFG_OBJ_Q_SWITCH, &w, &g) == KGENOME_OK && g.n_switch_tgt == 2,
		    "T1T-8 fixture: %u targets", g.n_switch_tgt);
		graph = (uint64_t)g.n_all * (sizeof(struct kgenome_cfg_block) + sizeof(uint32_t));
		kgenome_cfg_free(&g, NULL);
		for (mb = 1; mb < 2048u; mb++) {
			memset(&cn, 0, sizeof cn);
			memset(&bud, 0, sizeof bud);
			bud.max_bytes = mb;
			(void)lay_sw(&w, &bud, (struct kgenome_cfg_mem)COUNTING_MEM(&cn), &g);
			nomem += g.status == KGENOME_NOMEM;
			over += g.status == KGENOME_OVER_BUDGET && mb >= graph;      /* the graph fitted: the push was refused */
			kgenome_cfg_free(&g, &(struct kgenome_cfg_mem)COUNTING_MEM(&cn));
		}
		CKS(nomem == 0 && over > 0, "T1T-8: %u allowances answered NOMEM with nothing refused, %u OVER_BUDGET with the graph and no target", nomem, over);
		ck_walk_free(&w);
	}
	/* (E19) the row "an 8-byte big-endian table entry" set the old cutter's `be` on x86 code; an x86 object is little-endian (its walk reads the table in
	 * the object's order), so it went with the request. */
	/* a switch block with two predecessors and no bound, and a table entry that names the middle of an instruction (the read stops there).
	 * 0: je 3; 2: nop; 3: jmp [rax*8 + VA+0x100]; 10: ret; 11: ret; the table: 10, 11, 4. */
	{
		uint8_t m[0x120];
		const uint32_t tva = VA + 0x100u;
		const uint64_t wv[3] = { VA + 10u, VA + 11u, VA + 4u };
		uint32_t i;

		memset(m, 0, sizeof m);
		m[0] = 0x74; m[1] = 0x01; m[2] = 0x90;
		m[3] = 0xff; m[4] = 0x24; m[5] = 0xc5;
		memcpy(m + 6, &tva, 4);
		m[10] = 0xc3; m[11] = 0xc3;
		memcpy(m + 0x100, wv, sizeof wv);
		CKS(ck_walk_cfg_ext(KGENOME_ARCH_X86_64, 0, m, sizeof m, 12u, VA, KGENOME_CFG_OBJ_Q_SWITCH, &w, &g) == KGENOME_OK && g.n_switch_tgt == 2,
		    "two predecessors, a third entry inside an instruction: %u targets", g.n_switch_tgt);
		for (i = 0; i < g.n_all; i++)
			if (g.b[i].term == KGENOME_CFG_T_SWITCH)
				CKS(g.b[i].n_switch == 2, "the switch block: 2 cases");
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* an empty request and an allocation of 0 bytes (L54) */
	{
		void *p;

		CKS(kgenome_cfg_of_obj(NULL, &g) == KGENOME_BAD_INPUT, "an empty request");
		kgenome_cfg_free(&g, NULL);
		p = kgenome_cfg_alloc(NULL, 0);
		CKS(p != NULL, "an allocation of nothing is one byte");
		kgenome_cfg_release(NULL, p, 0);
	}
}

/* the anchor's request forms (cfg_anchor.c). (The frame's state names and its release of nothing went with the frame, E17: phenotype/frame.c deleted.) */
static void r_names(void)
{
	/* the count-only floor: no request, a request with its own floor, no block */
	{
		struct kgenome_cfg_anchor_req a;

		memset(&a, 0, sizeof a);
		CKS(kgenome_cfg_anchor_counts(4, 4, NULL) && !kgenome_cfg_anchor_counts(4, 3, NULL) && !kgenome_cfg_anchor_counts(0, 100, NULL), "the default floor (4)");
		a.min_blk = 2;
		CKS(kgenome_cfg_anchor_counts(2, 2, &a) && !kgenome_cfg_anchor_counts(2, 1, &a), "a floor of 2");
		CKS(!kgenome_cfg_anchor(NULL, &a), "no graph");
	}
}

/* cfg_anchor.c KGENOME_CFG_ANCHOR_CALLEES (the survivor of the decision-site mutation `j == g->n_call`): a function below the floor passes when it calls every
 * identity the request needs, fails when one is missing or an identity is 0. Bytes: call +0; call +0; ret (one block, two calls). */
static void r_anchor_callees(void)
{
	static const uint8_t b[] = { 0xe8, 0, 0x10, 0, 0, 0xe8, 0, 0x10, 0, 0, 0xc3 };   /* (E19) the callees outside the bytes: one block (was call +0: a callee entry in the walk) */
	struct ck_walk w;
	struct kgenome_cfg g;
	struct kgenome_cfg_anchor_req a;
	uint64_t need[2];

	CKS(ck_walk_cfg(KGENOME_ARCH_X86_64, 0, b, sizeof b, VA, 0, &w, &g) == KGENOME_OK && g.n_call == 2 && g.n_all == 1, "two calls (%u)", g.n_call);
	ck_walk_free(&w);
	if (g.n_call == 2) {
		g.call[0].id = 0x11;
		g.call[1].id = 0x22;
	}
	memset(&a, 0, sizeof a);
	CKS(!kgenome_cfg_anchor(&g, &a), "one block and two calls: below the floor");
	a.or_flags = KGENOME_CFG_ANCHOR_CALLEES;
	need[0] = 0x22;
	need[1] = 0x11;
	a.need = need;
	a.n_need = 2;
	CKS(kgenome_cfg_anchor(&g, &a), "every needed identity called: passes");
	need[1] = 0x33;
	CKS(!kgenome_cfg_anchor(&g, &a), "a needed identity not called: fails");
	need[1] = 0;
	CKS(!kgenome_cfg_anchor(&g, &a), "an identity 0 never matches");
	a.n_need = 0;
	CKS(!kgenome_cfg_anchor(&g, &a), "no list: fails");
	a.or_flags = KGENOME_CFG_ANCHOR_SYS | KGENOME_CFG_ANCHOR_SITE;
	CKS(!kgenome_cfg_anchor(&g, &a), "no syscall, no site: fails");
	kgenome_cfg_free(&g, NULL);
}

/* SURVIVORS OF THE DECISION-SITE MUTATION in cfg_obj.c, one row each: an absolute `lea` is a code pointer and a 64-bit immediate past 32 bits is not one on
 * x86-64 (code_ptrs); a decode the space holds is not FRESH and NOT_CODE is not counted served (held_counted, blocks); 300 seeds under 2048 take one radix
 * pass and come out sorted (seed_radix); a code pointer deferred by the anchor search is entered and its list given back (def2). */
static uint32_t held_fn(void *priv, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out)
{
	const uint8_t *b = priv;
	uint32_t l;

	if (off == 7u)
		return KGENOME_CELL_HELD_NOT_CODE;
	if (off != 0u && off != 0x20u)
		return 0;
	l = kgenome_cell_decode(KGENOME_ARCH_X86_64, 0, b + off, left, va, out);
	out->at = va;
	out->target = out->target_va;
	return l;
}

static int has_loose_w(const struct kgenome_cfg_obj *g, uint64_t t, uint8_t why)
{
	uint32_t i;

	for (i = 0; i < g->n_loose; i++)
		if (g->loose[i].target == t && g->loose[i].why == why)
			return 1;
	return 0;
}

static void r_obj_survivors(void)
{
	uint8_t b[0x40];
	struct xreq x;
	struct kgenome_cfg_obj g;
	const uint64_t s0[1] = { 0 };

	/* lea rax,[abs VA+0x10] (48 8d 04 25 disp32); ret; 0x10: ret */
	memset(b, 0xcc, sizeof b);
	{
		const uint32_t a = VA + 0x10u;

		memcpy(b, "\x48\x8d\x04\x25", 4);
		memcpy(b + 4, &a, 4);
	}
	b[8] = 0xc3;
	b[0x10] = 0xc3;
	xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.n_pointed == 1 && rblk(&g, 0x10), "an absolute lea names code");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* movabs rax, (1 << 32) + VA + 0x10: not an address of this object on x86-64 (narrowed it would be) */
	{
		const uint64_t a = (1ull << 32) + VA + 0x10u;

		memset(b, 0xcc, sizeof b);
		b[0] = 0x48;
		b[1] = 0xb8;
		memcpy(b + 2, &a, 8);
		b[10] = 0xc3;
		b[0x10] = 0xc3;
	}
	xreq_init(&x, b, sizeof b, sizeof b, s0, 1);
	x.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.n_pointed == 0 && !rblk(&g, 0x10), "a 64-bit immediate is not narrowed on x86-64");
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* held: 0: nop (held); 1: jmp 7 (decoded: fresh); 7: answered NOT_CODE (not read: undecodable); 0x20, a second seed: ret (held: a block not FRESH) */
	memset(b, 0xcc, sizeof b);
	memcpy(b, "\x90\xeb\x04", 3);
	b[7] = 0xc3;
	b[0x20] = 0xc3;
	{
		const uint64_t s2[2] = { 0, 0x20 };

		xreq_init(&x, b, sizeof b, sizeof b, s2, 2);
	}
	x.sp.held = held_fn;
	x.sp.held_priv = b;
	(void)kgenome_cfg_obj_build(&x.rq, &g);
	CKS(g.n_insn == 3 && g.n_fresh == 1 && rblk(&g, 0) && (rblk(&g, 0)->flags & KGENOME_CFG_OBJ_B_FRESH) && rblk(&g, 0x20) &&
	    !(rblk(&g, 0x20)->flags & KGENOME_CFG_OBJ_B_FRESH) && has_loose_w(&g, 7, KGENOME_CFG_OBJ_W_UNDECODABLE), "held: n_insn %llu fresh %llu",
	    (unsigned long long)g.n_insn, (unsigned long long)g.n_fresh);
	kgenome_cfg_obj_free(&g, &x.rq.mem);
	/* 300 seeds below 2048, out of order: one radix pass (the result in the scratch, copied back) */
	{
		static uint8_t big[2048];
		uint64_t sd[300];
		uint32_t i, sorted = 1;

		memset(big, 0xc3, sizeof big);
		for (i = 0; i < 300u; i++)
			sd[i] = (uint64_t)((i * 677u) % 2048u);
		xreq_init(&x, big, sizeof big, sizeof big, sd, 300);
		(void)kgenome_cfg_obj_build(&x.rq, &g);
		for (i = 1; i < g.n_e; i++)
			sorted &= g.e[i - 1u].off < g.e[i].off;
		CKS(g.n_e == 300 && sorted && g.n_b == 300, "300 seeds in one radix pass: %u entries sorted %u", g.n_e, sorted);
		kgenome_cfg_obj_free(&g, &x.rq.mem);
		CKS(x.cn.live == 0, "seeds leak");
	}
	/* a code pointer met in the anchor search: deferred (def2), entered below the anchor, every byte back. The anchor layout with `mov eax, VA+0x38` in the root */
	{
		uint8_t a[0x80];
		const uint64_t s2[2] = { 0, 8 };
		const uint32_t p = VA + 0x38u;

		anchor_bytes(a);
		a[0x38] = 0xc3;
		a[0x60] = 0xb8;                 /* mov eax, imm32 over the root's nop: the root is now mov; call A; call B; ret, shifted: rebuild it */
		memcpy(a + 0x61, &p, 4);
		{
			int32_t d;

			a[0x65] = 0xe8; d = 0x40 - 0x6a; memcpy(a + 0x66, &d, 4);
			a[0x6a] = 0xe8; d = 0x50 - 0x6f; memcpy(a + 0x6b, &d, 4);
			a[0x6f] = 0xc3;
		}
		anchor_req(&x, a, s2);
		x.rq.on_insn = NULL;
		x.rq.want = KGENOME_CFG_OBJ_Q_CODEPTR;
		(void)kgenome_cfg_obj_build(&x.rq, &g);
		CKS(g.anchor == 0x40 && rblk(&g, 0x38) && (rblk(&g, 0x38)->flags & KGENOME_CFG_OBJ_B_POINTED) && g.n_deferred >= 1, "a pointer deferred in the anchor search");
		kgenome_cfg_obj_free(&g, &x.rq.mem);
		CKS(x.cn.live == 0, "def2 given back");
	}
}

/* diag_wrapper_walk.c kgenome_diag_wrapper_trace_pack (L136/L138): a record it cannot hold is not made */
static void r_trace_pack(void)
{
	static const uint8_t b[] = { 0xe8, 0x10, 0, 0, 0 };
	struct kgenome_cell_insn in;
	uint8_t rec[160];

	CKS(kgenome_cell_decode(KGENOME_ARCH_X86_64, 0, b, sizeof b, VA, &in) == 5, "decode");
	in.at = 0;
	in.target = 0x15;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) > 0, "a call packs");
	in.at = 1ull << 32;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) == 0, "an offset past 32 bits");
	in.at = 0;
	in.target = 1ull << 32;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) == 0, "a target past 32 bits");
	in.target = KGENOME_BROKEN;
	in.n_op = 4;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) == 0, "four operands");
	in.n_op = 1;
	in.cond = 16;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) == 0, "a condition past 4 bits");
	in.cond = 0;
	in.flags = 16;
	CKS(kgenome_diag_wrapper_trace_pack(rec, &in, 1, 0, 0) == 0, "flags past 4 bits");
}

/* argv: dump <isa index> <seed> - the program, the oracle and the lib's blocks of one generated row (the same generator as t_gen) */
static void dump_one(unsigned isa_i, uint64_t seed)
{
	static const char *kn[] = { "nop", "jmp", "jcc", "call", "ret", "ijmp", "ud", "loop", "sys", "cret", "b", "bal" };
	const struct isa_t *isa = &ISAS[isa_i];
	struct crng rg;
	struct prog p;
	struct blob x;
	struct oracle o;
	struct run r;
	uint32_t s[8], ns, i;
	const int dag = (seed & 1u) != 0;

	crng_seed(&rg, seed * 131u + isa_i);
	gen_prog(isa, &rg, 8u + crng_below(&rg, 120), dag, &p);
	if (!blob_make(isa, &p, VA, &x))
		return;
	gen_seeds(&rg, p.n, s, &ns);
	fix_seeds(isa, &p, s, ns);
	oracle_build(isa, &p, s, ns, &o);
	run_init(&r, isa, &x, s, ns);
	(void)kgenome_cfg_obj_build(&r.rq, &r.g);
	printf("%s seed %llu: %u ops, seeds", isa->name, (unsigned long long)seed, p.n);
	for (i = 0; i < ns; i++)
		printf(" %u", s[i]);
	printf("\n");
	for (i = 0; i < p.n; i++) {
		const uint32_t bi = kgenome_cfg_obj_block_at(&r.g, x.va_of_op[i]);
		const int st = bi != KGENOME_CFG_NONE && r.g.b[bi].off == x.va_of_op[i];

		printf("  op %3u @%4u %-4s -> %-5d read %u lead %u R %u/%u lib %s%s%s\n", i, x.va_of_op[i], kn[p.op[i].kind], p.op[i].tgt == OUT ? -1 : (int)p.op[i].tgt,
		       o.read[i], o.lead[i], o.lfp[i], o.gfp[i], r.sn.cnt[x.va_of_op[i]] ? "read" : "-", st ? " BLOCK" : "",
		       st && (r.g.b[bi].flags & KGENOME_CFG_OBJ_B_NORET) ? " noret" : "");
		if (st)
			printf("        block %u len %u n %u term %u stop %u succ %d %d flags %x\n", bi, r.g.b[bi].len, r.g.b[bi].n_insn, r.g.b[bi].term, r.g.b[bi].stop,
			       (int)r.g.b[bi].succ[0], (int)r.g.b[bi].succ[1], r.g.b[bi].flags);
	}
	for (i = 0; i < r.g.n_call; i++)
		printf("  call at %llu -> %llu flags %x\n", (unsigned long long)r.g.call[i].at, (unsigned long long)r.g.call[i].target, r.g.call[i].flags);
	run_free(&r);
	oracle_free(&o);
	blob_free(&x);
	prog_free(&p);
}

/* M2 (2026-12-01): AN EDGE IS HELD ONLY WHILE IT WAITS. A branch to a place not read yet is an edge on that place; once the place has R the edge has done its
 * work and is reused by the next one (it was held to the end of the build). 4000 functions called from one (4000 call edges wait at once), each `je +1; ret;
 * ret`, read one after the other: each branch edge is answered before the next function is read, so the edge table holds 4001 and not 8000. The pinned
 * peak is the build's (COUNTING_MEM) with the table at 4096 entries; holding every edge took 8192 (49152 bytes more). A change of any other table of the
 * build moves the number: re-pin it from the probe, mem/probe/edge_probe.c of fix_t1fix. Red before: peak 2115637. Re-pinned 2026-12-01 (ADV-F3: the byte map
 * is made a page at a time): +152 bytes, the map's directory (a table of one block, a block of 9 page pointers, each page a pointer to its bytes).
 * Re-pinned 2026-12-11 (a record is a RUN and holds its terminal's place too: 24 -> 32 bytes; every instruction here is a flow or a call, so none is
 * collapsed): peak 2066637 -> 2082765, +0.8% on the object that has no plain instruction.
 * Re-pinned 2026-12-13 (the map's pages come from slabs of up to 64 KiB, cfg_obj.c page_of; the slack is charged): 2082765 -> 2111704, +1.4%. */
static void r_edge_reuse(void)
{
	const uint32_t K = 4000u, G0 = 5u * K + 1u, n = G0 + 4u * K;
	uint8_t *b = calloc(1, n);
	struct kgenome_cfg_obj_ext e = { 0, 0 };
	const uint64_t s0[1] = { 0 };
	struct kgenome_cfg_obj g;
	struct counting cn;
	struct kgenome_cfg_mem mem = COUNTING_MEM(&cn);
	uint32_t i;

	if (!b)
		return;
	for (i = 0; i < K; i++) {
		const int32_t d = (int32_t)(G0 + 4u * i) - (int32_t)(5u * i + 5u);

		b[5u * i] = 0xe8;
		memcpy(b + 5u * i + 1u, &d, 4);
		memcpy(b + G0 + 4u * i, "\x74\x01\xc3\xc3", 4);
	}
	b[5u * K] = 0xc3;
	e.len = n;
	memset(&cn, 0, sizeof cn);
	CKS(hbuild(b, n, &e, 1, s0, 1, NULL, &mem, &g) == KGENOME_OK && g.n_insn == 4u * K + 1u, "edge reuse: status %d insn %llu", g.status,
	    (unsigned long long)g.n_insn);
	CKS(cn.peak <= 2111704u, "edge reuse: peak %llu (the edge table holds only the edges that wait)", (unsigned long long)cn.peak);
	kgenome_cfg_obj_free(&g, &mem);
	CKS(cn.live == 0, "edge reuse: leaks %lld", (long long)cn.live);
	free(b);
}

int main(int argc, char **argv)
{
	(void)argv;
	g_verbose = argc > 1;
	if (argc == 4 && !strcmp(argv[1], "dump")) {
		dump_one((unsigned)atoi(argv[2]), (uint64_t)strtoull(argv[3], NULL, 10));
		return 0;
	}
	t_gen();
	t_alloc();
	t_hostile();
	t_mips_bal();
	t_extents();
	r_dead_cont();
	r_codeptr_nomap();
	r_anchor_on_insn();
	r_big_refusals();
	r_switch();
	r_chunk_table();
	r_steps();
	r_switch_nomap();
	r_extent_clip();
	r_jtab_shapes();
	r_cfg_build_switch();
	r_names();
	r_trace_pack();
	r_anchor_callees();
	r_obj_survivors();
	r_edge_reuse();
	printf("t1_walk_gen: %d failure(s) of %lu checks\n", fails, g_checks);
	return fails != 0;
}
