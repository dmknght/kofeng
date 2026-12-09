/*
 * frame_one_cut - ONE CUT (fix_pipe BLOCK step 2, 2026-12-07; owner: "block chỉ cắt 1 lần qua walk, dispatch theo cut. Cái này là absolute logic"): the graph of
 * a function IS the walk's blocks that function owns (kgenome_cfg_obj_block.fn), never a second cut of its instructions (kgenome_cfg_build). (E17: the frame that
 * laid them out is gone; the graph is kgenome_cfg_of_obj over kgenome_diag_walk_fn_graph, the facts the walk's, kgenome_diag_walk_fn_returns.)
 *
 * One x86-64 ELF is built here (fntab_kit.h's writer; inert code, nothing malware-shaped) with the three shapes where the two cutters disagreed
 * (DESIGN_BLOCK.md §2.3, M: 9.1 % of 2.44 M functions):
 *   f0: call f1; test edi, edi; jne f1; call f2; nop; ret     - a conditional branch into ANOTHER function (D1: the walk ends the block there) and a call whose
 *                                                              callee is proven not to return (the walk ends the block T_NORET, the bytes after it start one)
 *   f1: ret
 *   f2: ud2                                                    - never returns
 * Rows:
 *   VIEW     for every function of the table: the frame's blocks are the walk's owned blocks, one for one (byte start, instruction count), and its edges are the
 *            walk's edges between them; f0 has the walk's two blocks (a second cutter makes one block of it and of the bytes after the call that does not return),
 *            the jne into f1 a conditional exit, the call of f2 an exit
 *   NO_CUT   (E19) kgenome_cfg_build is deleted: no second cutter exists to call (the row that counted its calls by --wrap went with it)
 *   FACTS    f2 never returns, f0 does (kgenome_diag_walk_fn_returns, from the walk's blocks and facts)
 *   FOREIGN  the function's blocks laid over instructions read from another offset: refused (BAD_INPUT)
 *   EDGES    an offset no function of the walk starts at, and no walk: no signature, no function, nothing cut to answer it
 * RED: on snap_blk1 the frame cut the function again (kgenome_cfg_build over its instructions): f0 is one block, the wrap counts every frame, and an extent
 * with no walk block (or no walk) was decoded and cut.
 * Why the old tests missed it: (c) the frame tests compared the frame's graph with a reference of the SAME rule (cfg_kit ref_build: a second cutter checked
 * against a third), never with the walk's blocks; nothing counted the cuts.
 */
#include "fntab_kit.h"

#include <celllysis/cfg.h>
#include <phenotype/diag_wrapper_private.h>


static const uint8_t code[] = {
	0xe8, 0x0f, 0x00, 0x00, 0x00,           /*  0 call f1 (20) */
	0x85, 0xff,                             /*  5 test edi, edi */
	0x0f, 0x85, 0x07, 0x00, 0x00, 0x00,     /*  7 jne f1 (20) */
	0xe8, 0x03, 0x00, 0x00, 0x00,           /* 13 call f2 (21) */
	0x90,                                   /* 18 nop */
	0xc3,                                   /* 19 ret */
	0xc3,                                   /* 20 f1: ret */
	0x0f, 0x0b                              /* 21 f2: ud2 */
};

/* The walk's blocks the function at walk block `e` owns, in address order (its ranges are the union of them: blk1's gate). */
static uint32_t owned(const struct kgenome_cfg_obj *g, uint32_t e, uint32_t *out, uint32_t cap)
{
	uint32_t j, n = 0;

	for (j = 0; j < g->n_b; j++)
		if (g->b[j].fn == e && n < cap)
			out[n++] = j;
	return n;
}

static uint32_t local_of(const uint32_t *own, uint32_t n, uint32_t j)
{
	uint32_t k;

	for (k = 0; k < n; k++)
		if (own[k] == j)
			return k;
	return KGENOME_CFG_NONE;
}

/* (E17) does the walk function at entry block `e` come back: the walk's facts over its blocks (kgenome_diag_walk_fn_graph's list) */
static int ret_of(struct kgenome_diag_walk *wk, uint32_t e)
{
	uint32_t n = 0;
	const uint32_t *fb = wk && e != KGENOME_CFG_NONE ? kgenome_diag_walk_fn_graph(wk, e, &n) : NULL;

	return kgenome_diag_walk_fn_returns(wk, fb, n);
}

int main(void)
{
	struct elf_in in;
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	struct kgenome_func_set fs;
	const struct kgenome_cfg_obj *g;
	uint32_t n, fi, seen_f0 = 0;

	memset(&in, 0, sizeof in);
	in.c64 = 1;
	in.em = 62;
	in.base = 0x400000u;
	in.text = code;
	in.text_n = sizeof code;
	in.sections = 1;
	n = elf_build(&in, B);
	CK(parse(B, n, &ei, &o));
	wk = kgenome_diag_walk_new();
	memset(&fs, 0, sizeof fs);
	kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
	CK(kgenome_diag_walk_ensure(wk, &o, B, n, 1));
	g = kgenome_diag_walk_blocks(wk);
	CK(g && g->fn_made && g->n_b >= 5u);
	/* VIEW: the function's graph is its walk blocks laid out (no instruction read); its blocks are the ones its entry owns */
	for (fi = 0; g && fi < fs.n; fi++) {
		const uint32_t e = kgenome_cfg_obj_block_at(g, fs.v[fi].off);
		uint32_t own[16], no, k, m = 0;
		const uint32_t *fb;
		struct kgenome_cfg f;

		if (e == KGENOME_CFG_NONE || g->b[e].off != fs.v[fi].off || g->b[e].fn != e)
			continue;
		no = owned(g, e, own, 16u);
		fb = kgenome_diag_walk_fn_graph(wk, e, &m);
		CK(fb && m == no && !memcmp(fb, own, (size_t)m * sizeof *fb));
		CK(kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = g, .blk = fb, .n_blk = m, .arch = o.arch }, &f) == KGENOME_OK);
		CK(f.n_all == no);
		for (k = 0; k < f.n_all && k < no; k++) {
			const struct kgenome_cfg_obj_block *w = &g->b[own[k]];
			uint32_t x;

			CK(g->b[own[0]].off + f.b[k].at == w->off);
			CK(f.b[k].n_insn == w->n_insn);
			for (x = 0; x < 2u; x++) {
				const uint32_t t = w->succ[x] == KGENOME_CFG_NONE ? KGENOME_CFG_NONE : local_of(own, no, w->succ[x]);

				if (t != KGENOME_CFG_NONE)
					CK(f.b[k].succ[0] == t || f.b[k].succ[1] == t);
			}
		}
		if (fs.v[fi].off == TEXT_OFF) {
			seen_f0 = 1;
			/* [0, 13) [13, 18): the jne and the call of f2 end blocks; [18, 20) after the call that never returns is no function's (nothing flows into it, the walk
			 * names no owner: fn NONE) - a second cutter makes ONE block of all three */
			CK(no == 2u && f.n_all == 2u);
			CK(f.n_all == 2u && f.b[0].term == KGENOME_CFG_T_FALL && f.b[0].succ[0] == 1u && f.b[1].term == KGENOME_CFG_T_EXIT);
			CK(ret_of(wk, e) == 1);
		}
		if (fs.v[fi].off == TEXT_OFF + 21u)
			CK(ret_of(wk, e) == 0);
		kgenome_cfg_free(&f, NULL);
	}
	CK(seen_f0);
	/* FOREIGN: f0's blocks laid out over instructions whose first is a decode from the byte after the block's start (as a stream read from another offset would give):
	 * the block is not found in them, no graph is laid over them (BAD_INPUT) - the guard of the lineage's own read (the frame's `pre` went with the frame, E17) */
	{
		const uint32_t e = kgenome_cfg_obj_block_at(g, TEXT_OFF);
		uint32_t m = 0;
		const uint32_t *fb = kgenome_diag_walk_fn_graph(wk, e, &m);
		struct kgenome_cell_insn cp[8];
		struct kgenome_cfg f;
		uint64_t at = TEXT_OFF;
		uint32_t k;

		for (k = 0; k < 6u; k++) {
			const uint32_t l = kgenome_cell_decode(KGENOME_ARCH_X86_64, 0, B + at, (uint32_t)(n - at), at, &cp[k]);

			CK(l != 0u);
			at += l;
		}
		CK(fb && m == 2u);
		CK(kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = g, .blk = fb, .n_blk = m, .in = cp, .n_in = 6, .arch = o.arch, .va_lo = TEXT_OFF }, &f) == KGENOME_OK);
		kgenome_cfg_free(&f, NULL);
		cp[0].at++;
		CK(kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = g, .blk = fb, .n_blk = m, .in = cp, .n_in = 6, .arch = o.arch, .va_lo = TEXT_OFF }, &f) == KGENOME_BAD_INPUT);
		kgenome_cfg_free(&f, NULL);
		CK(kgenome_cfg_of_obj(&(const struct kgenome_cfg_obj_fn_req){ .g = g, .blk = fb, .n_blk = m, .in = cp + 1, .n_in = 5, .arch = o.arch, .va_lo = TEXT_OFF }, &f) == KGENOME_BAD_INPUT);
		kgenome_cfg_free(&f, NULL);
	}
	/* EDGES: no function starts at f0 + 5 (inside the first block), and no walk at all */
	{
		struct kgenome_diag_fnsig r;

		CK(kgenome_diag_walk_fn_of(wk, TEXT_OFF + 5u) == kgenome_cfg_obj_block_at(g, TEXT_OFF));
		CK(kgenome_diag_walk_fnsig(wk, TEXT_OFF + 5u, &r) == KGENOME_DIAG_FNSIG_NONE);
		CK(kgenome_diag_walk_fn_returns(NULL, NULL, 0) == -1 && kgenome_diag_walk_fn_of(NULL, TEXT_OFF) == KGENOME_CFG_NONE);
	}
	kgenome_funcs_free(&fs);
	kgenome_diag_walk_free(wk);
	printf("frame_one_cut: %lu checks, %d failed\n", checks, fails);
	return fails ? 1 : 0;
}
