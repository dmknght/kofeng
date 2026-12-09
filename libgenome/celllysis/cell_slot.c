/*
 * cell_slot.c - kgenome_cell_slot_of: the fixed address a memory-operand branch goes through. See cell.h.
 *
 * It was written twice, once for the ELF import route (diag_elfimp.c, with the i386 GOT register) and once for the PE one (diag_pe.c, without the
 * segment test), and a third reader - the call-name table - needed it. One function now; the stricter of the two is the rule (a segment other than
 * ds is thread data, an index register is a table).
 *
 * The rest of what the ELF import route and the call-name table both did to every instruction - which sections hold stubs, the i386 GOT register, the
 * `endbr` in front of an IBT stub - is kgenome_cell_plt_* below, written once (it was in diag_elfimp.c and in callnames.c, line for line).
 */
#include "cell.h"
#include "arch.h"
#include "../genotype/image/elf_types.h"

#include <string.h>

/* How the memory operand of `in` names its address: the one reading of the operand both questions share. */
static void xfer_mem(const struct kgenome_cell_insn *in, struct kgenome_cell_xfer *x)
{
	const struct kgenome_cell_operand *o = &in->o[0];

	x->disp = 0;
	x->mem = KGENOME_CELL_XM_NONE;
	if (!in->n_op || o->kind != KGENOME_CELL_O_MEM)
		return;
	x->disp = o->disp;
	if (o->index != KGENOME_CELL_REG_NONE || (o->seg != KGENOME_CELL_REG_NONE && o->seg != KGENOME_CELL_SEG_DS))
		x->mem = KGENOME_CELL_XM_OTHER;        /* a table, or fs: and gs: (thread data) */
	else if (o->flags & KGENOME_CELL_OF_RIPREL)
		x->mem = KGENOME_CELL_XM_RIP;
	else if (o->reg == KGENOME_CELL_REG_NONE)
		x->mem = KGENOME_CELL_XM_ABS;
	else if (o->reg == KGENOME_CELL_REG_BX)
		x->mem = KGENOME_CELL_XM_BX;
	else
		x->mem = KGENOME_CELL_XM_OTHER;
}

uint64_t kgenome_cell_xfer_slot(const struct kgenome_cell_xfer *x, int wide, uint64_t gotbase)
{
	switch (x->mem) {
	case KGENOME_CELL_XM_RIP:
		return x->at_va == KGENOME_BROKEN ? KGENOME_BROKEN : x->at_va + x->len + (uint64_t)x->disp;
	case KGENOME_CELL_XM_ABS:
		return wide ? (uint64_t)x->disp : (uint64_t)x->disp & 0xffffffffu;
	case KGENOME_CELL_XM_BX:
		return !wide && gotbase ? (gotbase + (uint64_t)x->disp) & 0xffffffffu : KGENOME_BROKEN;
	default:
		return KGENOME_BROKEN;
	}
}

uint64_t kgenome_cell_slot_of(const struct kgenome_cell_insn *in, int wide, uint64_t gotbase)
{
	struct kgenome_cell_xfer x;

	xfer_mem(in, &x);
	x.at_va = in->at_va;
	x.len = in->len;
	return kgenome_cell_xfer_slot(&x, wide, gotbase);
}

int kgenome_cell_xfer_of(const struct kgenome_cell_insn *in, struct kgenome_cell_xfer *x)
{
	if (in->op != KGENOME_CELL_CALL && in->op != KGENOME_CELL_JMP)
		return 0;
	memset(x, 0, sizeof *x);
	x->at = in->at;
	x->at_va = in->at_va;
	x->op = in->op;
	x->len = in->len;
	x->flags = in->flags;
	x->target_va = (in->flags & KGENOME_CELL_F_INDIRECT) ? KGENOME_BROKEN : in->target_va;
	if (in->flags & KGENOME_CELL_F_INDIRECT)
		xfer_mem(in, x);
	return 1;
}

_Static_assert(KGENOME_CELL_PLT_SECTIONS == KGENOME_ELF_MAX_SECTIONS, "the plt state holds as many sections as an ELF parse keeps");

void kgenome_cell_plt_init(struct kgenome_cell_plt *p, const uint8_t *base, uint64_t size, int wide)
{
	memset(p, 0, sizeof *p);
	p->base = base;
	p->size = size;
	p->wide = wide;
}

void kgenome_cell_plt_import(struct kgenome_cell_plt *p, uint64_t slot, uint32_t reloc_type)
{
	if (reloc_type == 7u && (!p->min_jslot || slot < p->min_jslot))
		p->min_jslot = slot;            /* R_*_JUMP_SLOT */
}

void kgenome_cell_plt_ready(struct kgenome_cell_plt *p, const struct kgenome_elf_info *ei)
{
	uint32_t i;

	p->n_stubsec = 0;
	p->no_sections = ei == NULL || ei->sec_count == 0;
	if (ei)
		for (i = 0; i < ei->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++)
			if (kgenome_elf_sec_is_stub(ei, i)) {
				p->stubsec[p->n_stubsec].lo = ei->sec[i].mem_addr;
				p->stubsec[p->n_stubsec++].hi = ei->sec[i].mem_addr + ei->sec[i].file_size;
			}
	/* The i386 GOT register: only when the lowest slot is where the psABI puts the first one. */
	p->gotbase = !p->wide && p->min_jslot >= 12u ? p->min_jslot - 12u : 0;
}

void kgenome_cell_plt_reset(struct kgenome_cell_plt *p)
{
	p->prev_endbr = 0;
}

static int plt_in_stub_area(const struct kgenome_cell_plt *p, uint64_t va)
{
	uint32_t i;

	if (p->no_sections)
		return 1;
	for (i = 0; i < p->n_stubsec; i++)
		if (va >= p->stubsec[i].lo && va < p->stubsec[i].hi)
			return 1;
	return 0;
}

/* `endbr64` / `endbr32`: f3 0f 1e fa / fb. The decoder classes it OTHER (it writes nothing and has no class of its own), so the bytes say it. */
int kgenome_cell_plt_endbr_at(const struct kgenome_cell_plt *p, uint64_t off)
{
	const uint8_t *b;

	if (off > p->size || p->size - off < 4u)
		return 0;
	b = p->base + off;
	return b[0] == 0xf3u && b[1] == 0x0fu && b[2] == 0x1eu && (b[3] == 0xfau || b[3] == 0xfbu);
}

static int plt_is_endbr(const struct kgenome_cell_plt *p, const struct kgenome_cell_insn *in)
{
	return in->len == 4u && kgenome_cell_plt_endbr_at(p, in->at);
}

int kgenome_cell_plt_xfer(const struct kgenome_cell_plt *p, const struct kgenome_cell_xfer *x, int endbr, uint64_t endbr_at, uint64_t endbr_va,
			  struct kgenome_cell_plt_site *out)
{
	uint64_t slot;
	int kind;

	if (!(x->flags & KGENOME_CELL_F_INDIRECT) || x->mem == KGENOME_CELL_XM_NONE ||
	    (slot = kgenome_cell_xfer_slot(x, p->wide, p->gotbase)) == KGENOME_BROKEN)
		return KGENOME_CELL_PLT_NONE;
	kind = x->op == KGENOME_CELL_JMP && plt_in_stub_area(p, x->at_va) ? KGENOME_CELL_PLT_STUB : KGENOME_CELL_PLT_SLOT;
	out->slot = slot;
	out->kind = (uint8_t)kind;
	out->has_endbr = (uint8_t)(kind == KGENOME_CELL_PLT_STUB && endbr);
	out->endbr_at = endbr_at;
	out->endbr_va = endbr_va;
	return kind;
}

int kgenome_cell_plt_at(struct kgenome_cell_plt *p, const struct kgenome_cell_insn *in, struct kgenome_cell_plt_site *out)
{
	struct kgenome_cell_xfer x;
	int kind = KGENOME_CELL_PLT_NONE;

	if (!in) {
		p->prev_endbr = 0;
		return KGENOME_CELL_PLT_NONE;
	}
	if (kgenome_cell_xfer_of(in, &x))
		kind = kgenome_cell_plt_xfer(p, &x, p->prev_endbr && p->prev_end_va == in->at_va, p->prev_at, p->prev_va, out);
	p->prev_endbr = (uint8_t)plt_is_endbr(p, in);
	p->prev_va = in->at_va;
	p->prev_at = in->at;
	p->prev_end_va = in->at_va + in->len;
	return kind;
}
