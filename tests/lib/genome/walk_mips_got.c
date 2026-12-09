/*
 * walk_mips_got - CN-5's call through the GOT, read by the object's walk over a MIPS32 load in the decoder's load form (fix_pipe FIXP1 F2, 2026-12-07).
 *
 * The walk's MIPS reader (diag_wrapper_reach.c mips_step) enters the callee of `lw $t9, off($gp); jalr $t9` when $gp is known (here from the `.got`
 * section: its address + 0x7ff0) and the GOT word names code. The decoder gives a load as (rt WRITE, [base + offset] READ) since F2 (decode_ops.c);
 * before it gave rt, base, offset - and this reader matched that shape. Its only test row (fntab.c t_walk_mips_indirect_jalr_got) is disabled by the
 * owner (the function table is metadata only), so the reader had no executed test: why a change of the load's shape could not be caught (cause (a)).
 *
 * ROWS (BE and LE): S calls A and B only through `jalr $t9` after `lw $t9, off($gp)`; the GOT holds A and B.
 *   1  with `.got`: the blocks at A and B are CALLED (the call was resolved); a GOT word is also a seed, so CALLED - not "a block" - is the evidence
 *   2  without `.got` ($gp unknown, a sstripped object): neither is CALLED (no guess, rule 4)
 *   3  `lw $t9, off($sp)` (not $gp): neither is CALLED
 */
#include "fntab_kit.h"

static void w32(uint8_t *p, int be, uint32_t x)
{
	struct wr w = { p, be };

	p32(&w, 0, x);
}

/* 1: the block at `off` exists and is a call's target */
static int called(const struct kgenome_cfg_obj *g, uint64_t off)
{
	uint32_t i;

	for (i = 0; g && i < g->n_b; i++)
		if (g->b[i].off == off)
			return (g->b[i].flags & KGENOME_CFG_OBJ_B_CALLED) != 0;
	return 0;
}

static void row(int be, int with_got, uint32_t lw_base_reg)
{
	struct elf_in in;
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	uint8_t t[0x48], got[8];
	uint32_t n;
	const uint32_t lw = 0x8c190000u | (lw_base_reg << 21);  /* lw $t9, off(base) */

	memset(t, 0, sizeof t);
	w32(t + 0x00, be, lw | 0x8010u);          /* S: lw $t9, -0x7ff0(base)  (A's GOT slot when base is $gp) */
	w32(t + 0x04, be, 0x0320f809u);           /* S: jalr $t9 */
	w32(t + 0x08, be, 0u);
	w32(t + 0x0c, be, lw | 0x8014u);          /* S: lw $t9, -0x7fec(base)  (B's slot) */
	w32(t + 0x10, be, 0x0320f809u);
	w32(t + 0x14, be, 0u);
	w32(t + 0x18, be, 0x03e00008u);           /* S: jr ra */
	w32(t + 0x1c, be, 0u);
	w32(t + 0x28, be, 0x24020001u);           /* A: addiu v0, zero, 1 */
	w32(t + 0x2c, be, 0x03e00008u);           /* A: jr ra */
	w32(t + 0x30, be, 0u);
	w32(t + 0x38, be, 0x24020002u);           /* B */
	w32(t + 0x3c, be, 0x24030003u);
	w32(t + 0x40, be, 0x03e00008u);
	w32(t + 0x44, be, 0u);
	memset(&in, 0, sizeof in);
	in.be = be; in.em = 8; in.base = 0x400000u; in.text = t; in.text_n = sizeof t; in.rodata_n = 0x20; in.sections = 1;
	memset(got, 0, sizeof got);
	{
		struct wr gw = { got, be };

		p32(&gw, 0, (uint32_t)(in.base + TEXT_OFF + 0x28u));
		p32(&gw, 4, (uint32_t)(in.base + TEXT_OFF + 0x38u));
	}
	if (with_got) {
		in.got = got;
		in.got_n = sizeof got;
	}
	n = elf_build(&in, B);
	CK(parse(B, n, &ei, &o));
	wk = kgenome_diag_walk_new();
	CK(wk != NULL);
	if (!wk)
		return;
	CK(kgenome_diag_walk_ensure(wk, &o, B, n, 1));
	g = kgenome_diag_walk_blocks(wk);
	CK(g != NULL);
	if (with_got && lw_base_reg == 28u) {
		CK(called(g, TEXT_OFF + 0x28u));          /* row 1: A entered through the GOT */
		CK(called(g, TEXT_OFF + 0x38u));          /* row 1: B */
	} else {
		CK(!called(g, TEXT_OFF + 0x28u));         /* rows 2, 3: no call resolved */
		CK(!called(g, TEXT_OFF + 0x38u));
	}
	kgenome_diag_walk_free(wk);
}

int main(void)
{
	int be;

	(void)x86_text;          /* the kit's x86 sample: not read here */
	for (be = 0; be < 2; be++) {
		row(be, 1, 28u);        /* $gp */
		row(be, 0, 28u);
		row(be, 1, 29u);        /* $sp */
	}
	printf("walk_mips_got: %d failure(s) of %lu checks\n", fails, checks);
	return fails != 0;
}
