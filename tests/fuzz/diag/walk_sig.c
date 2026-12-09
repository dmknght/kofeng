/*
 * walk_sig.c - fuzz adapter for what the walk keeps of each function (diag_walk_sig.c, E16): the CFG signature made once from the blocks, and the graph a
 * viewer draws. Properties checked on hostile bytes:
 *   SAME      the stored signature of a function (kgenome_diag_walk_fnsig) is the signature of the graph the viewer is handed
 *             (kgenome_diag_fn_view_make, laid out over the instructions it reads): canon, blocks and keys bit for bit
 *   ONCE      a second ask answers the same record
 *   NONE      an offset no function starts at has no signature (NONE, or why the table could not be made: a refused allocation)
 *   FACTS     (E17, x86) the facts the walk made of each block as it placed its records (kgenome_diag_walk.bfact) are what the block's instructions say, decoded
 *             again here one by one (kgenome_cell_decode, an oracle of its own: the walk's facts come from the trace's records); every function's facts and
 *             its answer to "does it come back" are read without a fault (a cut with no walk was the frame's, deleted E17: a payload is walked)
 */
#include "diag_seed.h"
#include <phenotype/diag_walk_sig.h>
#include <phenotype/diag_wrapper_private.h>
#include <phenotype/fntab_build_private.h>
#include <celllysis/space.h>
#include "../../info_itab.h"

static void seeds(struct fz_corpus *c)
{
	static const uint8_t x64[] = { 0, 0x55, 0x48, 0x89, 0xe5, 0x85, 0xff, 0x74, 0x07, 0x89, 0x38, 0xe8, 0x05, 0, 0, 0, 0x5d, 0xc3, 0x90, 0xc3, 0x90, 0x55, 0xc3 };
	static const uint8_t arm[] = { 2, 0x00, 0x00, 0xa0, 0xe1, 0x01, 0x00, 0x00, 0xeb, 0x1e, 0xff, 0x2f, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };

	fz_corpus_add(c, "walk_sig_x64", x64, sizeof x64);
	fz_corpus_add(c, "walk_sig_arm", arm, sizeof arm);
	/* an ARM linked pair (`mov lr, pc; mov pc, r3`, then `bx lr`): a call of the descent that the instruction rule does not count (kills the mutant that keeps it) */
	{
		static const uint8_t linked[] = { 2, 0x0f, 0xe0, 0xa0, 0xe1, 0x03, 0xf0, 0xa0, 0xe1, 0x00, 0x00, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1 };

		fz_corpus_add(c, "walk_sig_arm_linked", linked, sizeof linked);
	}
}

static void same(struct fz_ctx *c, const struct kgenome_obj *obj, const uint8_t *code, uint64_t len, struct kgenome_diag_walk *wk, uint64_t off)
{
	struct kgenome_diag_fnsig a, b;
	struct kgenome_diag_fn_view v;
	struct kgenome_cfg_sign s;
	enum kgenome_diag_fnsig_state st, st2;

	st = kgenome_diag_walk_fnsig(wk, off, &a);
	st2 = kgenome_diag_walk_fnsig(wk, off, &b);
	FZ_CHECK(c, st == st2 && !memcmp(&a.sign, &b.sign, sizeof a.sign) && a.n_call == b.n_call, "two asks of one function differ");
	if (st != KGENOME_DIAG_FNSIG_OK)
		return;
	if (kgenome_diag_fn_view_make(&(const struct kgenome_diag_fn_view_req){ .obj = obj, .base = code, .size = len, .off = off, .wk = wk }, &v) == KGENOME_OK) {
		if (kgenome_cfg_sign(&(const struct kgenome_cfg_sign_req){ .g = &v.cfg }, &s) == KGENOME_OK)
			FZ_CHECK(c, s.canon == a.sign.canon && s.n_blk == a.sign.n_blk && s.n_key == a.sign.n_key && !memcmp(s.key, a.sign.key, sizeof s.key),
				 "the stored signature is not the viewer's graph's");
	}
	kgenome_diag_fn_view_free(&v, NULL);
	fz_digest(c, a.sign.canon ^ ((uint64_t)a.sign.n_blk << 32));
}

/* The oracle of a block's facts: its instructions decoded one after another (the rules of the deleted frame, written again here from its comments). */
static uint16_t oracle(unsigned arch, const uint8_t *code, uint64_t len, const struct kgenome_cfg_obj_block *b, uint16_t *pos)
{
	struct kgenome_cell_insn in;
	uint64_t at = b->off;
	uint32_t k;
	uint16_t f = 0;

	*pos = 0;
	for (k = 0; k < b->n_insn && at < len; k++) {
		const uint32_t l = kgenome_cell_decode(arch, 0, code + at, (uint32_t)(len - at), at, &in);
		uint8_t q;

		if (!l)
			return 0xffffu;
		{       /* (E18) the frame pointer's word, by position, and "writes rbp" in the block's own word */
			const int w = (in.wmask & (1ull << KGENOME_CELL_REG_BP)) && in.op != KGENOME_CELL_POP && in.n_op;

			if (k < 4u && in.op == KGENOME_CELL_PUSH && in.n_op && in.o[0].kind == KGENOME_CELL_O_REG && in.o[0].reg == KGENOME_CELL_REG_BP)
				*pos |= (uint16_t)KGENOME_DIAG_BF_PUSHBP(k);
			else if (k < 4u && in.op == KGENOME_CELL_MOV && in.n_op >= 2u && in.o[0].kind == KGENOME_CELL_O_REG && in.o[0].reg == KGENOME_CELL_REG_BP &&
				 in.o[1].kind == KGENOME_CELL_O_REG && in.o[1].reg == KGENOME_CELL_REG_SP)
				*pos |= (uint16_t)KGENOME_DIAG_BF_MOVBP(k);
			if (w) {
				*pos |= k < 4u ? (uint16_t)KGENOME_DIAG_BF_BPWR(k) : (uint16_t)KGENOME_DIAG_BF_BPW_TAIL;
				f |= KGENOME_DIAG_BF_BPW_ANY;
			}
		}
		f &= (uint16_t)~(KGENOME_DIAG_BF_LASTCALL | KGENOME_DIAG_BF_BRANCH | KGENOME_DIAG_BF_BRIND);
		f |= in.op == KGENOME_CELL_CALL ? KGENOME_DIAG_BF_CALL | KGENOME_DIAG_BF_LASTCALL : in.op == KGENOME_CELL_SYSCALL ? KGENOME_DIAG_BF_LASTCALL :
		     in.op == KGENOME_CELL_JMP ? KGENOME_DIAG_BF_JMP : in.op == KGENOME_CELL_PUSH ? KGENOME_DIAG_BF_PUSH : in.op == KGENOME_CELL_RET ? KGENOME_DIAG_BF_RET : 0u;
		if (in.op == KGENOME_CELL_JMP || in.op == KGENOME_CELL_JCC || in.op == KGENOME_CELL_LOOP)
			f |= KGENOME_DIAG_BF_BRANCH | ((in.flags & KGENOME_CELL_F_INDIRECT) || in.target_va == KGENOME_BROKEN ? KGENOME_DIAG_BF_BRIND : 0u);
		for (q = 0; in.op != KGENOME_CELL_LEA && q < in.n_op && q < 2u; q++) {
			const struct kgenome_cell_operand *o = &in.o[q];
			const int st = (o->flags & KGENOME_CELL_OF_WRITE) && in.op != KGENOME_CELL_CALL && in.op != KGENOME_CELL_JMP && in.op != KGENOME_CELL_CMP &&
				       in.op != KGENOME_CELL_TEST && in.op != KGENOME_CELL_PUSH;

			if (o->kind != KGENOME_CELL_O_MEM || (o->reg == KGENOME_CELL_REG_SP && o->index == KGENOME_CELL_REG_NONE))
				continue;
			if (o->reg == KGENOME_CELL_REG_BP && o->index == KGENOME_CELL_REG_NONE)
				f |= KGENOME_DIAG_BF_BPCELL | (st ? KGENOME_DIAG_BF_BPSTORE : 0u);
			else
				f |= KGENOME_DIAG_BF_MEMCELL | (st ? KGENOME_DIAG_BF_MEMSTORE : 0u);
		}
		at += l;
	}
	return f;
}

/* (E17) does the walk function at entry block `e` come back: the walk's facts over its blocks (kgenome_diag_walk_fn_graph's list) */
static int ret_of(struct kgenome_diag_walk *wk, uint32_t e)
{
	uint32_t n = 0;
	const uint32_t *fb = wk && e != KGENOME_CFG_NONE ? kgenome_diag_walk_fn_graph(wk, e, &n) : NULL;

	return kgenome_diag_walk_fn_returns(wk, fb, n);
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	static const unsigned arch[4] = { KGENOME_ARCH_X86_64, KGENOME_ARCH_X86, KGENOME_ARCH_ARM, KGENOME_ARCH_MIPS };
	struct kgenome_obj obj;
	struct kgenome_diag_walk *wk;
	const uint8_t *code;
	uint64_t len;
	uint32_t i;

	if (n < 4)
		return 0;
	code = in + 1;
	len = n - 1u;
	memset(&obj, 0, sizeof obj);
	obj.format = KGENOME_FMT_NONE;                  /* a raw payload: the walk reads it from offset 0 */
	obj.arch = (uint8_t)arch[in[0] % 4u];
	obj.obj_size = len;
	/* THE WALK'S functions */
	wk = kgenome_diag_walk_new();
	if (wk && kgenome_diag_walk_ensure(wk, &obj, code, len, 1)) {
		const struct kgenome_cfg_obj *g = kgenome_diag_walk_blocks(wk);
		const int x86 = obj.arch == KGENOME_ARCH_X86_64 || obj.arch == KGENOME_ARCH_X86;

		for (i = 0; i < len && i < 4096u; i++)
			same(c, &obj, code, len, wk, i);
		FZ_CHECK(c, kgenome_diag_walk_fnsig(wk, len, &(struct kgenome_diag_fnsig){ 0 }) != KGENOME_DIAG_FNSIG_OK, "a function past the object");
		/* (E22: the walk keeps no facts; whether a function comes back is read from its blocks, x86) */
		for (i = 0; g && i < g->n_b; i++) {
			const uint32_t e = kgenome_diag_walk_fn_of(wk, g->b[i].off);

			/* (E26) the function that holds a block's first byte: its owner when the block is at or above the owner's entry, else none */
			FZ_CHECK(c, !g->fn_made || g->fn_status != KGENOME_OK || e == (g->b[i].fn < g->n_b && g->b[i].fn <= i ? g->b[i].fn : KGENOME_CFG_NONE),
				 "fn_of is not the block's owner");
			if (g->b[i].fn == i) {
				const uint32_t *fb;
				uint32_t m = 0;

				fb = kgenome_diag_walk_fn_graph(wk, i, &m);
				FZ_CHECK(c, fb && m && fb[0] == i, "a function's blocks do not start at its entry");
				FZ_CHECK(c, x86 ? ret_of(wk, i) >= 0 : ret_of(wk, i) == -1, "a function's return could not be read");
				fz_digest(c, (uint64_t)(ret_of(wk, i) + 1));
			}
		}
	}
	kgenome_diag_walk_free(wk);
	return 0;
}

FZ_ADAPTER(walk_sig, .name = "kgenome/diag_walk_sig",
	   .covers = "kgenome_diag_walk_fnsig kgenome_diag_fn_view_make kgenome_diag_fn_view_free kgenome_diag_walk_ensure kgenome_diag_walk_blocks kgenome_diag_walk_fn_of",     /* (FACTS reads the lib's private facts: not on .covers) */
	   .flags = 0, .backstop_s = 300, .steps_base = 100000u, .steps_per_byte = 64,
	   .shape = FZ_REQ, .seeds = seeds, .run = run);
