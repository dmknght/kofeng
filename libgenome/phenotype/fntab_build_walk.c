/*
 * fntab_build_walk.c - THE FUNCTION TABLE OF THE WALK: the blocks of the object's tier-1 walk (owner 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán
 * cũ của elf"; "bỏ luôn cái hàm có metadata chính xác. Toàn bộ đi theo routine mới này vì nó vững với cả trương hợp dynamic và static link"; "đáng lẽ giờ này
 * là PE cũng phải dùng thuật toán mới luôn rồi"). ONE routine for every ELF and every x86 / x64 PE, static or dynamic, with or without symbols: no symbol
 * table, unwind table (.eh_frame, .pdata), export or loader table is read as a function source; the walk reads the loader's tables as its seeds.
 *
 * THE RULE. The walk (diag_wrapper_reach.c) is the descent from what runs; its entries (a seed, a direct call's target, a code pointer; a place only a jump
 * table and a data word name is a case, not an entry) are the functions, each the blocks it reaches without entering another entry (fntab_derive.c,
 * kgenome_fntab_blocks_derive), trust DERIVED, end REACH. The end of a function is the end of its last reached block, nothing more
 * (owner Q1: "Chỉ xác định như hiện tại là đủ căn cứ. Càng phức tạp càng dễ sai"); no padding is claimed ("mấy cái padding bỏ mẹ nó đi").
 * Every byte of a code extent that no function holds is one NONE unit per gap (kgenome_fntab_undeclared_fill, P_UNDECLARED): code no path reaches is NOT
 * decoded (owner decision D3), so its frame and its signature say UNDECODABLE, counted where they are asked.
 * NAMED LIMITS: what the walk does not reach (a pointer built at run time, the library of a static object above the anchor): a deeper analysis's.
 */
#include "fntab_build_private.h"
#include "diag_wrapper_private.h"

void kgenome_fntab_build_walk(struct kgenome_fntab_run *r, struct kgenome_func_set *out)
{
	struct kgenome_fntab_extent ext[KGENOME_FNTAB_EXT_MAX];
	struct kgenome_fntab_parts pt;
	struct kgenome_fntab_derived d;
	const struct kgenome_cfg_obj *g = NULL;
	uint32_t n_ext;

	memset(&pt, 0, sizeof pt);
	memset(&d, 0, sizeof d);
	n_ext = kgenome_fntab_code_extents(r->obj, r->data_n, ext, KGENOME_FNTAB_EXT_MAX);
	if (!r->walk)
		r->walk = r->own = kgenome_diag_walk_new();
	if (r->walk && kgenome_diag_walk_ensure(r->walk, r->obj, r->data, r->data_n, 0))   /* (the blocks: no instruction is read after; a reader of them registers, E25) */
		g = kgenome_diag_walk_blocks(r->walk);
	else
		out->status = KGENOME_NOMEM;            /* no walk could be held: the code is one NONE unit per gap, said */
	if (g && g->status == KGENOME_OVER_BUDGET)
		out->partial |= KGENOME_FNTAB_P_DERIVE_CAP;     /* (T1-D6) said whether or not the cut descent read a block */
	if (g && g->n_b) {
		d.parts = &pt;
		d.lg = r->walk->lg;     /* the working arrays are the walk holder's memory, as the walk is */
		kgenome_fntab_blocks_derive(g, &d);
		if (d.over)
			out->partial |= KGENOME_FNTAB_P_DERIVE_CAP;
		if (d.status == KGENOME_NOMEM)
			out->status = KGENOME_NOMEM;
		if (d.fn.n) {
			out->v = d.fn.v;                /* sorted by off: one entry per entry block, in block order */
			out->n = d.fn.n;
			d.fn.v = NULL;
			d.fn.n = d.fn.cap = 0;
		}
		kgenome_fntab_list_free(&d.fn);
	}
	out->n_undeclared = kgenome_fntab_undeclared_fill(out, ext, n_ext, &pt);
	if (out->n_undeclared)
		out->partial |= KGENOME_FNTAB_P_UNDECLARED;
	kgenome_fntab_parts_attach(out, &pt);
	out->state = (out->partial & (KGENOME_FNTAB_P_CAP | KGENOME_FNTAB_P_DERIVE_CAP)) ? KGENOME_FNTAB_OVER_BUDGET :
		     out->partial ? KGENOME_FNTAB_PARTIAL : KGENOME_FNTAB_COMPLETE;
	free(pt.at);
	free(pt.root);
}
