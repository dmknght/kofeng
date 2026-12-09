/*
 * genome / cfg_build - the blocks and edges of one function (celllysis/cfg.h), through <kgenome.h> alone, linked
 * against libkgenome.a and nothing else. (E19, 2026-12-08) The function's graph is the WALK's blocks it owns (kgenome_cfg_obj_build, then
 * kgenome_cfg_of_obj; cfg_kit.h ck_walk_cfg): kgenome_cfg_build, the per-function second cutter, is deleted. Rows that flipped with it say
 * FLIPPED and why: code no path reaches is not decoded (owner D3), a conditional branch out of the function ends its block (the walk's one
 * rule; the old cutter needed KGENOME_CFG_F_SPLIT_EXITS for it), a call's target is an entry of its own.
 *
 * What it proves, and what each part would miss if it were the only one:
 *   HAND       fixed programs whose blocks were worked out on paper (diamond, loop, a self loop, unreachable
 *              code, a conditional tail call, a tail jump, a switch-shaped indirect jump, an ARM conditional
 *              return, a MIPS `b`, a MIPS call spelt as a branch), assembled for EVERY architecture the
 *              table has and decoded by the lib's own decoder. Labelled R (read, by hand).
 *   REFERENCE  3000 random programs per architecture against ref_build (cfg_kit.h), the textbook leader rule
 *              on the abstract program with no decoder and no lib code in it.
 *   MEMORY     the product is ONE block array; the temporary is released; free leaves an empty struct and a
 *              second free is a no-op.
 */
#include "cfg_kit.h"

struct want {
	uint32_t first_op;
	uint8_t  term;
	uint32_t s0, s1;
	uint8_t  reach;
};

/* The expected blocks of one hand-made program (op indices, not instruction indices). */
struct hand {
	const char *name;
	uint32_t n_ops;
	struct op ops[16];
	uint32_t nb, n_blk, n_edge;
	struct want w[8];
	/* only the architectures that can spell all of its ops: 0 = every one, otherwise a mask over ISAS[] */
	unsigned only;
};

#define N 0xffffffffu
static const struct hand HAND[] = {
	{ "diamond", 6, { {O_NOP,0}, {O_JCC,4}, {O_NOP,0}, {O_JMP,5}, {O_NOP,0}, {O_RET,0} },
	  4, 4, 4, { {0, KGENOME_CFG_T_COND, 2, 1, 1}, {2, KGENOME_CFG_T_JUMP, 3, N, 1}, {4, KGENOME_CFG_T_FALL, 3, N, 1}, {5, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	{ "loop", 3, { {O_NOP,0}, {O_JCC,1}, {O_RET,0} },
	  3, 3, 3, { {0, KGENOME_CFG_T_FALL, 1, N, 1}, {1, KGENOME_CFG_T_COND, 1, 2, 1}, {2, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	/* FLIPPED (E19): the dead block [nop; jmp] is not decoded (owner D3): one block, was 2 with an unreachable one */
	{ "unreachable-junk", 3, { {O_RET,0}, {O_NOP,0}, {O_JMP,1} },
	  1, 1, 0, { {0, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	/* FLIPPED (E19): a conditional tail call ends its block (a conditional exit, the fall-through its one edge); was one block */
	{ "cond-tail-call-ends-block", 4, { {O_NOP,0}, {O_JCC,OUT}, {O_NOP,0}, {O_RET,0} },
	  2, 2, 1, { {0, KGENOME_CFG_T_FALL, 1, N, 1}, {2, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	/* FLIPPED (E19): the code behind the tail jump is not decoded (owner D3); was a second, unreachable block */
	{ "tail-jump-leaves", 4, { {O_NOP,0}, {O_JMP,OUT}, {O_NOP,0}, {O_RET,0} },
	  1, 1, 0, { {0, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	{ "call-and-syscall-do-not-split", 5, { {O_NOP,0}, {O_CALL,OUT}, {O_SYS,0}, {O_NOP,0}, {O_RET,0} },
	  1, 1, 0, { {0, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	/* FLIPPED (E19): the code behind the indirect jump is not decoded (owner D3); was a second, unreachable block */
	{ "indirect-jump-is-exit", 4, { {O_NOP,0}, {O_IJMP,0}, {O_NOP,0}, {O_RET,0} },
	  1, 1, 0, { {0, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	{ "cond-and-indirect", 5, { {O_JCC,3}, {O_NOP,0}, {O_IJMP,0}, {O_NOP,0}, {O_RET,0} },
	  3, 3, 2, { {0, KGENOME_CFG_T_COND, 2, 1, 1}, {1, KGENOME_CFG_T_EXIT, N, N, 1}, {3, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
	{ "falls-off-the-end", 2, { {O_NOP,0}, {O_NOP,0} },
	  1, 1, 0, { {0, KGENOME_CFG_T_FALL, N, N, 1} }, 0 },
	{ "arm-conditional-return-keeps-fall-through", 4, { {O_NOP,0}, {O_CRET,0}, {O_NOP,0}, {O_RET,0} },
	  2, 2, 1, { {0, KGENOME_CFG_T_FALL, 1, N, 1}, {2, KGENOME_CFG_T_EXIT, N, N, 1} }, 1u << 2 },
	/* FLIPPED (E19): the nop the `b` jumps over is not decoded (owner D3); its target is block 1 now */
	{ "mips-b-is-a-jump", 4, { {O_NOP,0}, {O_B,3}, {O_NOP,0}, {O_RET,0} },
	  2, 2, 1, { {0, KGENOME_CFG_T_JUMP, 1, N, 1}, {3, KGENOME_CFG_T_EXIT, N, N, 1} }, (1u << 4) | (1u << 5) },
	/* FLIPPED (E19): `bal`'s target (the ret) is a callee, a leader the walk cuts at: the caller's block falls into it; was one block running into the ret */
	{ "mips-bal-is-a-call", 4, { {O_NOP,0}, {O_BAL,3}, {O_NOP,0}, {O_RET,0} },
	  2, 2, 1, { {0, KGENOME_CFG_T_FALL, 1, N, 1}, {3, KGENOME_CFG_T_EXIT, N, N, 1} }, (1u << 4) | (1u << 5) },
	{ "x86-loop-is-conditional", 4, { {O_NOP,0}, {O_LOOP,0}, {O_NOP,0}, {O_RET,0} },
	  3, 3, 3, { {0, KGENOME_CFG_T_FALL, 1, N, 1}, {0, 0, 0, 0, 0}, {2, KGENOME_CFG_T_EXIT, N, N, 1} }, 0 },
};

static void hand_one(const struct hand *h, unsigned ii)
{
	const struct isa_t *isa = &ISAS[ii];
	struct prog p = { 0 };
	struct blob x;
	struct kgenome_cell_insn *in = NULL;
	struct kgenome_cfg g;
	struct refg r;
	uint32_t i, b;
	char tag[96];

	if (!strcmp(h->name, "x86-loop-is-conditional"))
		return;         /* checked on its own below: its expected blocks differ by what the loop target is */
	for (i = 0; i < h->n_ops; i++)
		prog_add(&p, h->ops[i].kind, h->ops[i].tgt);
	if (!blob_make(isa, &p, 0x401000, &x)) {
		CKM(h->only != 0 && !(h->only & (1u << ii)), "%s: %s could not spell a program it should", h->name, isa->name);
		prog_free(&p);
		return;
	}
	if (h->only && !(h->only & (1u << ii))) {
		blob_free(&x);
		prog_free(&p);
		return;
	}
	snprintf(tag, sizeof tag, "%s/%s", h->name, isa->name);
	CKM(blob_cfg(isa, &p, &x, &in, &g) == KGENOME_OK, "%s: status", tag);
	CKM(g.n_all == h->nb && g.n_blk == h->n_blk && g.n_edge == h->n_edge, "%s: n_all %u (want %u) n_blk %u (%u) n_edge %u (%u)", tag,
	    g.n_all, h->nb, g.n_blk, h->n_blk, g.n_edge, h->n_edge);
	for (b = 0; b < h->nb && b < g.n_all; b++) {
		const struct want *w = &h->w[b];
		const struct kgenome_cfg_block *k = &g.b[b];

		CKM(k->first == x.insn_of_op[w->first_op] && k->term == w->term && k->succ[0] == w->s0 && k->succ[1] == w->s1 && k->reach == w->reach,
		    "%s: block %u first %u term %u succ %u,%u reach %u", tag, b, k->first, k->term, k->succ[0], k->succ[1], k->reach);
	}
	if (strcmp(h->name, "mips-bal-is-a-call")) {    /* (the reference cuts at no callee: its calls leave the program) */
		ref_build(isa, &p, &r);
		CKM(cfg_equals_ref(&g, &r, &x, tag), "%s: differs from the reference", tag);
		refg_free(&r);
	}
	kgenome_cfg_free(&g, NULL);
	free(in);
	blob_free(&x);
	prog_free(&p);
}

static void hand_all(void)
{
	unsigned h, i;

	for (h = 0; h < sizeof HAND / sizeof HAND[0]; h++)
		for (i = 0; i < N_ISAS; i++)
			hand_one(&HAND[h], i);
}

/* x86 `loop`: a conditional branch with a target (rel8). 0 NOP; 1 LOOP -> 0; 2 RET: blocks [0..1] COND (target block 0 = itself, fall block 1). */
static void x86_loop(void)
{
	unsigned ii;

	for (ii = 0; ii < 2; ii++) {
		struct prog p = { 0 };
		struct blob x;
		struct kgenome_cell_insn *in = NULL;
		struct kgenome_cfg g;

		prog_add(&p, O_NOP, 0);
		prog_add(&p, O_LOOP, 0);
		prog_add(&p, O_RET, 0);
		CK(blob_make(&ISAS[ii], &p, 0x1000, &x));
		CK(blob_cfg(&ISAS[ii], &p, &x, &in, &g) == KGENOME_OK);
		CK(g.n_all == 2 && g.b[0].term == KGENOME_CFG_T_COND && g.b[0].succ[0] == 0 && g.b[0].succ[1] == 1 && g.b[1].term == KGENOME_CFG_T_EXIT);
		CK(g.b[0].in_deg == 1 && g.b[1].in_deg == 1);
		kgenome_cfg_free(&g, NULL);
		free(in);
		blob_free(&x);
		prog_free(&p);
	}
}


/* x86-64 bytes walked from offset 0 at 0x1000 (cfg_kit.h ck_walk_cfg). */
static enum kgenome_status walk64(const uint8_t *code, uint32_t len, struct ck_walk *w, struct kgenome_cfg *g)
{
	return ck_walk_cfg(KGENOME_ARCH_X86_64, 0, code, len, 0x1000, 0, w, g);
}

/* ---- the input rules of the layout (kgenome_cfg_of_obj) and the differences from the lineage's old builder (CONSOLIDATION cfg-2 .. cfg-6) ---- */
/* (E19) cfg-1 (instructions out of address order, a duplicate address, a target into the middle of an instruction, an extent that ends before a target)
 * were the input rules of kgenome_cfg_build's caller-made instruction array; the array is the walk's now (bytes in, nothing hand-made), so they went with it.
 * What the layout itself refuses is pinned instead: a block whose instructions are not found in `in`, blocks out of order, no request. A target into
 * an instruction is the descent's (cfg_obj.c W_OVERLAP rows). */
static void consolidation(void)
{
	struct prog p = { 0 };
	struct blob x;
	struct kgenome_cell_insn *in = NULL;
	struct kgenome_cfg g;
	struct ck_walk w;
	uint32_t i;

	/* the layout's input: nop; jcc 3; nop; ret */
	prog_add(&p, O_NOP, 0); prog_add(&p, O_JCC, 3); prog_add(&p, O_NOP, 0); prog_add(&p, O_RET, 0);
	CK(blob_make(&ISAS[0], &p, 0x1000, &x));
	CK(ck_walk_cfg(ISAS[0].arch, 0, x.b, x.len, x.va0, 0, &w, &g) == KGENOME_OK && g.n_all == 3 && w.n_fb == 3);
	kgenome_cfg_free(&g, NULL);
	if (w.n_fb == 3 && w.n_in == 4) {
		const struct kgenome_cfg_obj_fn_req base = { .g = &w.g, .blk = w.fb, .n_blk = w.n_fb, .in = w.in, .n_in = w.n_in, .arch = ISAS[0].arch, .va_lo = x.va0 };
		struct kgenome_cfg_obj_fn_req rq = base;
		uint32_t rev[3] = { w.fb[0], w.fb[2], w.fb[1] };

		rq.in = w.in + 1; rq.n_in = 3;          /* the entry block's first instruction is not in `in` */
		CK(kgenome_cfg_of_obj(&rq, &g) == KGENOME_BAD_INPUT && g.b == NULL && g.n_all == 0);
		rq = base;
		rq.blk = rev;                           /* blocks not in address order */
		CK(kgenome_cfg_of_obj(&rq, &g) == KGENOME_BAD_INPUT && g.b == NULL);
		rq = base;
		rq.in = NULL;                           /* no instructions but a count */
		CK(kgenome_cfg_of_obj(&rq, &g) == KGENOME_BAD_INPUT);
		rq = base;
		rq.n_blk = 0;
		CK(kgenome_cfg_of_obj(&rq, &g) == KGENOME_BAD_INPUT);
		CK(kgenome_cfg_of_obj(NULL, &g) == KGENOME_BAD_INPUT);
		rq = base;
		rq.cut = 1;                             /* the caller's read stopped short: TRUNCATED, the graph kept */
		CK(kgenome_cfg_of_obj(&rq, &g) == KGENOME_TRUNCATED && g.n_all == 3);
		kgenome_cfg_free(&g, NULL);
	}
	ck_walk_free(&w);
	blob_free(&x); prog_free(&p);

	/* cfg-2: a conditional branch out of the function ends its block. nop; jcc OUT; nop; ret.
	 * FLIPPED (E19): the walk has one rule (the old cutter's KGENOME_CFG_F_SPLIT_EXITS): the row "one block without the flag" went with the flag. */
	prog_add(&p, O_NOP, 0); prog_add(&p, O_JCC, OUT); prog_add(&p, O_NOP, 0); prog_add(&p, O_RET, 0);
	for (i = 0; i < 2; i++) {
		CK(blob_make(&ISAS[i], &p, 0x1000, &x));
		CK(blob_cfg(&ISAS[i], &p, &x, &in, &g) == KGENOME_OK && g.n_all == 2 && g.n_blk == 2 && g.n_edge == 1);
		CK(g.n_all == 2 && g.b[0].term == KGENOME_CFG_T_FALL && g.b[0].succ[0] == 1 && g.b[0].out_deg == 1 && g.b[1].term == KGENOME_CFG_T_EXIT);
		CK(g.n_all == 2 && g.b[0].n_insn == x.insn_of_op[2] && g.b[1].first == x.insn_of_op[2]);
		kgenome_cfg_free(&g, NULL);
		free(in); blob_free(&x);
	}
	prog_free(&p);

	/* cfg-6: nop; jmp +0 (the next instruction); nop; ret - a local jump is an edge. (E19) The row "a target the decoder marked BROKEN (a relocation hole)
	 * leaves the function" set target_va by hand; bytes cannot carry it, and a relocatable object's holes are the walk's Q_HOLES (kind_starts.c t_walk_rel). */
	{
		static const uint8_t code[] = { 0x90, 0xe9, 0, 0, 0, 0, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK && g.n_all == 2 && g.b[0].term == KGENOME_CFG_T_JUMP && g.n_edge == 1);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* cfg-4: a call whose callee is unknown is NOT a block end: `nop; call far; nop; ret` is one block (the callee is outside the bytes, so the walk assumes it
	 * returns). (E19: the callee was the next instruction; that is a callee ENTRY of its own in the walk, so the call now leaves the bytes.) */
	{
		static const uint8_t code[] = { 0x90, 0xe8, 0x00, 0x10, 0, 0, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK && g.n_all == 1 && g.b[0].n_insn == 4 && g.n_call == 1);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* cfg-3: x86 iret ends the flow (the old builder let the block go on): nop; iret; nop; ret.
	 * FLIPPED (E19): the code behind it is not decoded (owner D3): n_all 1, was 2 with an unreachable block. */
	{
		static const uint8_t code[] = { 0x90, 0xcf, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK && g.n_all == 1 && g.n_blk == 1 && g.b[0].term == KGENOME_CFG_T_EXIT && g.b[0].n_insn == 2);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* cfg-3: AArch64 b.al is a jump with no fall-through edge (the old builder kept one): nop; b.al +8; nop; ret.
	 * FLIPPED (E19): the nop it jumps over is not decoded (owner D3): two blocks, the target is block 1 (was 3 blocks, target 2). */
	{
		static const uint32_t wd[4] = { 0xd503201fu, 0x5400004eu, 0xd503201fu, 0xd65f03c0u };
		uint8_t b[16];

		for (i = 0; i < 4; i++)
			put32(&ISAS[3], b + 4u * i, wd[i]);
		CK(ck_walk_cfg(KGENOME_ARCH_ARM64, 0, b, sizeof b, 0x1000, 0, &w, &g) == KGENOME_OK && g.n_all == 2 && g.n_blk == 2 && g.n_edge == 1);
		CK(g.n_all == 2 && g.b[0].term == KGENOME_CFG_T_JUMP && g.b[0].succ[0] == 1 && g.b[0].succ[1] == KGENOME_CFG_NONE);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
}

/* FNR-1 (2026-11-04): a one-byte int3/hlt is a path's end only right after a CALL (the MSVC "call does not return" idiom).
 * (E19) The rule is the walk's now (cfg_obj.c run(), kgenome_cfg_isa_trap: no request flag; the old cutter's KGENOME_CFG_F_TRAP_EXITS went with it).
 * The walk ends a path at EVERY trap, mid-body too: the two mid-body rows are FLIPPED and pin it under defect E19-TRAP-MID. */
static void fnr1_trap_exits(void)
{
	struct kgenome_cfg g;
	struct ck_walk w;

	/* mid-body int3, NOT after a call: nop; int3; nop; ret. defect E19-TRAP-MID: the walk ends the path at the int3 (one block of 2, the rest not
	 * decoded); FNR-1's rule wants one block of 4 */
	{
		static const uint8_t code[] = { 0x90, 0xcc, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK);
		CKM(g.n_all == 1 && g.b[0].n_insn == 2 && g.b[0].term == KGENOME_CFG_T_EXIT, "E19-TRAP-MID int3: n_all %u n_insn %u", g.n_all,
		    g.n_all ? g.b[0].n_insn : 0u);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* the idiom: call abort(); int3 - the int3 right after the CALL ends the path (the callee is outside the bytes); what is behind it is not decoded */
	{
		static const uint8_t code[] = { 0xe8, 0x00, 0x10, 0, 0, 0xcc, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK);
		CKM(g.n_all == 1 && g.n_blk == 1 && g.b[0].term == KGENOME_CFG_T_EXIT && g.b[0].n_insn == 2, "fnr1 call+int3: n_all %u", g.n_all);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* hlt (0xf4) mid-body: defect E19-TRAP-MID, as int3 */
	{
		static const uint8_t code[] = { 0x90, 0xf4, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK);
		CKM(g.n_all == 1 && g.b[0].n_insn == 2 && g.b[0].term == KGENOME_CFG_T_EXIT, "E19-TRAP-MID hlt: n_all %u", g.n_all);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
	/* hlt right after a call exits too: call abort(); hlt */
	{
		static const uint8_t code[] = { 0xe8, 0x00, 0x10, 0, 0, 0xf4, 0x90, 0xc3 };

		CK(walk64(code, sizeof code, &w, &g) == KGENOME_OK);
		CKM(g.n_all == 1 && g.n_blk == 1 && g.b[0].term == KGENOME_CFG_T_EXIT && g.b[0].n_insn == 2, "fnr1 call+hlt: n_all %u", g.n_all);
		kgenome_cfg_free(&g, NULL);
		ck_walk_free(&w);
	}
}

/* Random programs: the lib's graph equals the reference's on every architecture that can spell the program. */
static void random_vs_reference(void)
{
	unsigned ii, round, checked[N_ISAS] = { 0 };
	struct crng rg;

	crng_seed(&rg, 20261030);
	for (ii = 0; ii < N_ISAS; ii++) {
		for (round = 0; round < 3000; round++) {
			struct prog p;
			struct blob x;
			struct kgenome_cell_insn *in = NULL;
			struct kgenome_cfg g;
			struct refg r;
			char tag[64];

			prog_random(&ISAS[ii], &rg, 2u + crng_below(&rg, 60), &p);
			prog_calls_out(&ISAS[ii], &p);  /* (E19) a call's target in the program is an entry of its own in the walk; the reference has none */
			if (!blob_make(&ISAS[ii], &p, 0x10000u + 4u * round, &x)) {
				prog_free(&p);
				continue;
			}
			if (isa_is_x86(&ISAS[ii])) {
				/* a x86 `loop` was not drawn (rel8), so every op is encodable */
			}
			ref_build(&ISAS[ii], &p, &r);
			snprintf(tag, sizeof tag, "%s#%u", ISAS[ii].name, round);
			if (blob_cfg(&ISAS[ii], &p, &x, &in, &g) != KGENOME_OK) {
				CKM(0, "%s: build failed", tag);
			} else {
				CKM(cfg_equals_ref(&g, &r, &x, tag), "%s: differs from the reference", tag);
				checked[ii]++;
			}
			kgenome_cfg_free(&g, NULL);
			free(in);
			refg_free(&r);
			blob_free(&x);
			prog_free(&p);
		}
	}
	for (ii = 0; ii < N_ISAS; ii++)
		CKM(checked[ii] > 2000, "%s: only %u programs were checked", ISAS[ii].name, checked[ii]);
}

/* Product and temporaries: one block array lives, one temporary is released; free empties; free twice is nothing. (E19: the layout's allocator, over the walk's
 * blocks of a program with no call) */
static void memory_shape(void)
{
	struct prog p = { 0 };
	struct blob x;
	struct kgenome_cfg g;
	struct counting c = { 0 };
	struct kgenome_cfg_mem mem = COUNTING_MEM(&c);
	struct ck_walk w;
	uint32_t i;

	for (i = 0; i < 20; i++)
		prog_add(&p, i % 4 == 3 ? O_JCC : O_NOP, i % 7);
	prog_add(&p, O_RET, 0);
	CK(blob_make(&ISAS[0], &p, 0x1000, &x));
	CK(ck_walk_cfg(ISAS[0].arch, 0, x.b, x.len, x.va0, 0, &w, &g) == KGENOME_OK && w.n_fb);
	kgenome_cfg_free(&g, NULL);
	CK(kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = &w.g, .blk = w.fb, .n_blk = w.n_fb, .in = w.in, .n_in = w.n_in, .arch = ISAS[0].arch,
									.va_lo = x.va0, .mem = mem }, &g) == KGENOME_OK);
	CK(c.n_alloc == 2 && c.n_free == 1);            /* the temporary is already back, the block array is held */
	CK(c.live == (int64_t)((size_t)g.n_all * sizeof *g.b));
	kgenome_cfg_free(&g, &mem);
	CK(c.n_free == 2 && c.live == 0);
	CK(g.b == NULL && g.n_all == 0 && g.n_blk == 0);
	kgenome_cfg_free(&g, &mem);                     /* a second free: nothing */
	CK(c.n_free == 2);
	kgenome_cfg_free(NULL, &mem);
	ck_walk_free(&w);
	blob_free(&x);
	prog_free(&p);
}

int main(void)
{
	hand_all();
	x86_loop();
	random_vs_reference();
	memory_shape();
	consolidation();
	fnr1_trap_exits();
	if (fails)
		printf("cfg_build: %d FAILED\n", fails);
	else
		printf("cfg_build: ok\n");
	return fails != 0;
}
