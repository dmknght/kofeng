/*
 * cfg_switch.c - THE JUMP TABLE OF AN INDIRECT JUMP, read backward from the jump over instructions the caller decoded once (cfg_private.h,
 * kgenome_cfg_jtab_find / kgenome_cfg_jtab_bound). THE ONE reader of the shape: the object's descent (cfg_obj.c, the tier-1 walk; the function's graph
 * had a second caller, cfg_build.c resolve_switches, deleted E19 with kgenome_cfg_build). Nothing is decoded here.
 *
 * THE SLICE. The jump's target is written as a sum: a constant, at most one LOAD of 4 or 8 bytes at (constant + index * scale), sign- or zero-extended,
 * and no free register. It is found by a backward slice over in[lo, ji): the producer of a register is the nearest instruction before that writes it
 * (wmask); mov/movsx/movzx/lea/add are read, anything else makes the register a leaf (the index), depth at most 8. Shapes this resolves:
 *   absolute   `jmp [T + i*8]`, `mov r,[T + i*8]; jmp r`, i386 `jmp [T + i*4]`;
 *   PIC        `lea b,[rip+T]; movsxd r,[b + i*4]; add r,b; jmp r` (the entry is a signed delta from T);
 *   rebased    `lea eax,[rdx-1]` or `add eax,-1` inside the table address: the rebased register is the index (its bound is on it).
 * THE BOUND (kgenome_cfg_jtab_bound): `cmp idx, imm` with the conditional jump after it in the same range (ja / jae read, the path falls through; `taken` when
 * the path is the jump's taken side), else through `mov a, b` copies of the index, else `cmp [cell], imm` before the load of the index from that cell.
 * Measured with this rule (the experiment mw.c, x86 corpus, coordinator 2026-11-30): static x86-64 via function pointer 95.2%, dynamic 98.97%.
 * NAMED LIMITS, with the next algorithm: a table base that comes from a register set in another block (the slice reads one linear range); the i386 GOT-relative
 * table `[ebx + i*4 + d]` (ebx is the GOT, not a constant here); a table whose stride is not its entry size. Next: the emulator slice (tier 2, out of scope).
 */
#include "cfg_private.h"
#include "celllysis.h"

#include <string.h>

struct sx {
	int ok;
	uint64_t c;                     /* the constant part */
	int has_load, has_var;
	unsigned lsz, lsx;              /* the load's width, sign extension */
	uint64_t lc;                    /* the load's constant address part */
	uint8_t lreg;                   /* the load's index register */
	unsigned lscale;
	uint32_t lpos;                  /* where the load's index is read */
	uint8_t vreg;                   /* a free register (the index) */
	unsigned vscale;
	uint32_t vpos;
};

static void sx_val(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t pos, uint8_t reg, unsigned scale, struct sx *e, int depth, int in_load);

/* The producer of `reg` before `hi` in [lo, hi): its index, or NIL. */
static uint32_t producer(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t hi, uint8_t reg)
{
	if (reg >= 64u)
		return KGENOME_CFG_NONE;
	while (hi > lo) {
		if (in[--hi].wmask & (1ull << reg))
			return hi;
	}
	return KGENOME_CFG_NONE;
}

/* Does the slice read this producer of `reg` (otherwise `reg` is a leaf: the index)? */
static int known(const struct kgenome_cell_insn *pi, uint8_t reg, int in_load)
{
	if (pi->op == KGENOME_CELL_LEA)
		return pi->n_op == 2u && pi->o[1].kind == KGENOME_CELL_O_MEM;
	if ((pi->op == KGENOME_CELL_MOV || pi->op == KGENOME_CELL_MOVSX || pi->op == KGENOME_CELL_MOVZX) && pi->n_op == 2u && pi->o[0].kind == KGENOME_CELL_O_REG) {
		if (pi->o[1].kind == KGENOME_CELL_O_MEM)
			return !in_load && (pi->o[1].size == 4u || pi->o[1].size == 8u);
		return pi->o[1].kind == KGENOME_CELL_O_IMM || pi->o[1].kind == KGENOME_CELL_O_REG;
	}
	if (pi->op == KGENOME_CELL_ADD)
		return pi->n_op == 2u && pi->o[0].kind == KGENOME_CELL_O_REG && pi->o[0].reg == reg && pi->o[1].kind != KGENOME_CELL_O_MEM;
	return 0;
}

static void leaf(struct sx *e, uint8_t reg, unsigned scale, uint32_t pos)
{
	if (e->has_var || !scale) {
		e->ok = 0;
		return;
	}
	e->has_var = 1;
	e->vreg = reg;
	e->vscale = scale;
	e->vpos = pos;
}

static void sx_mem(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t p, const struct kgenome_cell_operand *m, struct sx *e, int depth, int in_load)
{
	if (m->seg != KGENOME_CELL_REG_NONE && m->seg != KGENOME_CELL_SEG_DS) {
		e->ok = 0;
		return;
	}
	if (m->flags & KGENOME_CELL_OF_RIPREL)
		e->c += in[p].at_va + in[p].len + (uint64_t)m->disp;
	else
		e->c += (uint64_t)m->disp;
	if (m->reg != KGENOME_CELL_REG_NONE)
		sx_val(in, lo, p, m->reg, 1, e, depth + 1, in_load);
	if (m->index != KGENOME_CELL_REG_NONE)
		sx_val(in, lo, p, m->index, m->scale ? m->scale : 1u, e, depth + 1, in_load);
}

static void sx_val(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t pos, uint8_t reg, unsigned scale, struct sx *e, int depth, int in_load)
{
	uint32_t p;
	const struct kgenome_cell_insn *pi;

	if (!e->ok)
		return;
	if (depth > 8) {
		e->ok = 0;
		return;
	}
	p = producer(in, lo, pos, reg);
	if (p != KGENOME_CFG_NONE && !known(&in[p], reg, in_load))
		p = KGENOME_CFG_NONE;           /* a producer this slice does not read: the register is the index */
	if (p == KGENOME_CFG_NONE) {
		leaf(e, reg, scale, pos);
		return;
	}
	pi = &in[p];
	if (pi->op == KGENOME_CELL_LEA) {
		struct sx t;

		memset(&t, 0, sizeof t);
		t.ok = 1;
		sx_mem(in, lo, p, &pi->o[1], &t, depth, in_load);
		if (in_load && t.ok && t.has_var && t.c) {
			leaf(e, reg, scale, pos);       /* inside a table address an index rebased by a constant stays the index: the bound is on it */
			return;
		}
		if (!t.ok || t.has_load || (t.has_var && e->has_var)) {
			e->ok = 0;
			return;
		}
		e->c += t.c * scale;
		if (t.has_var) {
			e->has_var = 1;
			e->vreg = t.vreg;
			e->vscale = t.vscale * scale;
			e->vpos = t.vpos;
		}
		return;
	}
	if (pi->op == KGENOME_CELL_MOV || pi->op == KGENOME_CELL_MOVSX || pi->op == KGENOME_CELL_MOVZX) {
		const struct kgenome_cell_operand *q = &pi->o[1];

		if (q->kind == KGENOME_CELL_O_IMM) {
			e->c += q->imm * scale;
			return;
		}
		if (q->kind == KGENOME_CELL_O_REG) {
			if (pi->op == KGENOME_CELL_MOVSX && q->size == 4u && !e->has_load) {
				/* movsxd r, r2 where r2 = a 4-byte load: the sign extension of the load */
				struct sx t;

				memset(&t, 0, sizeof t);
				t.ok = 1;
				sx_val(in, lo, p, q->reg, 1, &t, depth + 1, in_load);
				if (t.ok && t.has_load && !t.has_var && t.c == 0) {
					e->has_load = 1;
					e->lsz = t.lsz;
					e->lsx = 1;
					e->lc = t.lc;
					e->lreg = t.lreg;
					e->lscale = t.lscale;
					e->lpos = t.lpos;
					return;
				}
				e->ok = 0;
				return;
			}
			sx_val(in, lo, p, q->reg, scale, e, depth + 1, in_load);        /* a copy (mov eax,eax: a zero extension) */
			return;
		}
		if (q->kind == KGENOME_CELL_O_MEM && !in_load && scale == 1u && !e->has_load && (q->size == 4u || q->size == 8u)) {
			struct sx t;

			memset(&t, 0, sizeof t);
			t.ok = 1;
			sx_mem(in, lo, p, q, &t, depth, 1);
			if (!t.ok || t.has_load || !t.has_var) {
				e->ok = 0;
				return;
			}
			e->has_load = 1;
			e->lsz = q->size;
			e->lsx = pi->op == KGENOME_CELL_MOVSX;
			e->lc = t.c;
			e->lreg = t.vreg;
			e->lscale = t.vscale;
			e->lpos = t.vpos;
			return;
		}
		e->ok = 0;
		return;
	}
	/* add reg, imm / add reg, reg2 */
	if (in_load && pi->o[1].kind == KGENOME_CELL_O_IMM) {
		leaf(e, reg, scale, pos);       /* an index rebased by a constant is the index */
		return;
	}
	sx_val(in, lo, p, reg, scale, e, depth + 1, in_load);
	if (pi->o[1].kind == KGENOME_CELL_O_IMM)
		e->c += pi->o[1].imm * scale;
	else if (pi->o[1].kind == KGENOME_CELL_O_REG)
		sx_val(in, lo, p, pi->o[1].reg, scale, e, depth + 1, in_load);
	else
		e->ok = 0;
}

/*
 * THE BOUND THE CODE STATES - the nearest `cmp index_reg, imm` in in[lo, hi), read with the conditional jump after it in the range when there is one: the path
 * into the table holds idx <= imm when it fell through `ja` or took `jbe`, idx < imm when it fell through `jae` or took `jb` (bound imm - 1); `taken`: the path
 * reached the table through that jump taken. A guard of another kind (signed, equality) states no bound. A cmp with no jump in the range keeps imm. x86 condition
 * codes (the tttn nibble: B 2, AE 3, BE 6, A 7). (Was cfg_build.c switch_find_bound_in, audit AUD-7; moved here unchanged so both callers read one rule.)
 */
int kgenome_cfg_jtab_bound_in(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t hi, uint8_t index_reg, int taken, uint64_t *bound)
{
	uint32_t p = hi, j = KGENOME_CFG_NONE;

	while (p > lo) {
		const struct kgenome_cell_insn *pi = &in[--p];

		if (pi->op == KGENOME_CELL_JCC) {
			j = p;
			continue;
		}
		if (pi->op == KGENOME_CELL_CMP && pi->n_op == 2u && pi->o[0].kind == KGENOME_CELL_O_REG && pi->o[0].reg == index_reg &&
		    pi->o[1].kind == KGENOME_CELL_O_IMM) {
			const uint64_t imm = pi->o[1].imm;
			unsigned cond;

			if (j == KGENOME_CFG_NONE) {
				*bound = imm;
				return 1;
			}
			cond = in[j].cond ^ (taken ? 1u : 0u);
			if (cond == 7u) {
				*bound = imm;
				return 1;
			}
			if (cond == 3u && imm) {
				*bound = imm - 1u;
				return 1;
			}
			return 0;
		}
		if (index_reg < 64u && (pi->wmask & (1ull << index_reg)))
			j = KGENOME_CFG_NONE;   /* the index written after a cmp further back: that cmp does not bound it */
	}
	return 0;
}

/* The bound of the index read at `pos`: in the range, through register copies, or a `cmp [cell], imm` before the index was loaded from that cell. */
/* KNOWN DEFECT E19-JB-BOUND (2026-12-08, M) [sev L]: bound_of() asks only the fall-through reading (`taken` 0), so a `cmp idx,3; jb DISPATCH` whose TAKEN side reaches the jump bounds nothing.
 * Trigger: cmp edi,3; jb +1; ret; jmp [rdi*8+T]. Effect: the table is read until an entry leaves the code: 4 targets where 3 are cases (the deleted cutter's reader passed `taken`).
 * Reproducer: tests/lib/genome/cfg_switch.c jae_guard_bounds_one_less "E19-JB-BOUND". Fix: when the block holding the cmp ends in a conditional branch whose target block is the jump's, ask with taken 1. */
static int bound_of(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t pos, uint8_t idx, uint64_t *bound)
{
	uint32_t p;

	if (kgenome_cfg_jtab_bound_in(in, lo, pos, idx, 0, bound))
		return 1;
	p = producer(in, lo, pos, idx);
	while (p != KGENOME_CFG_NONE && in[p].op == KGENOME_CELL_MOV && in[p].n_op == 2u && in[p].o[1].kind == KGENOME_CELL_O_REG) {
		if (kgenome_cfg_jtab_bound_in(in, lo, p, in[p].o[1].reg, 0, bound))
			return 1;
		p = producer(in, lo, p, in[p].o[1].reg);
	}
	if (p != KGENOME_CFG_NONE && (in[p].op == KGENOME_CELL_MOV || in[p].op == KGENOME_CELL_MOVZX || in[p].op == KGENOME_CELL_MOVSX) && in[p].n_op == 2u &&
	    in[p].o[1].kind == KGENOME_CELL_O_MEM) {
		const struct kgenome_cell_operand *m = &in[p].o[1];
		uint32_t q = p, j = KGENOME_CFG_NONE;

		while (q > lo) {
			const struct kgenome_cell_insn *pi = &in[--q];

			if (pi->op == KGENOME_CELL_JCC) {
				j = q;
				continue;
			}
			if (pi->op == KGENOME_CELL_CMP && pi->n_op == 2u && pi->o[0].kind == KGENOME_CELL_O_MEM && pi->o[0].reg == m->reg &&
			    pi->o[0].index == m->index && pi->o[0].disp == m->disp && pi->o[1].kind == KGENOME_CELL_O_IMM) {
				if (j == KGENOME_CFG_NONE)
					return 0;
				if (in[j].cond == 7u) {
					*bound = pi->o[1].imm;
					return 1;
				}
				if (in[j].cond == 3u && pi->o[1].imm) {
					*bound = pi->o[1].imm - 1u;
					return 1;
				}
				return 0;
			}
		}
	}
	return 0;
}

int kgenome_cfg_jtab_find(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t ji, int wide, struct kgenome_cfg_jtab *out)
{
	const struct kgenome_cell_insn *j = &in[ji];
	const struct kgenome_cell_operand *o = j->n_op ? &j->o[0] : NULL;
	struct sx e;

	memset(out, 0, sizeof *out);
	memset(&e, 0, sizeof e);
	e.ok = 1;
	if (!o)
		return 0;
	if (o->kind == KGENOME_CELL_O_MEM) {
		/* jmp [T + i*s]: the load is the jump's own operand */
		struct sx t;

		if (o->size != 4u && o->size != 8u)
			return 0;
		memset(&t, 0, sizeof t);
		t.ok = 1;
		sx_mem(in, lo, ji, o, &t, 0, 1);
		if (!t.ok || t.has_load || !t.has_var)
			return 0;
		e.has_load = 1;
		e.lsz = o->size;
		e.lc = t.c;
		e.lreg = t.vreg;
		e.lscale = t.vscale;
		e.lpos = t.vpos;
	} else if (o->kind == KGENOME_CELL_O_REG) {
		sx_val(in, lo, ji, o->reg, 1, &e, 0, 0);
	} else {
		return 0;
	}
	if (!e.ok || !e.has_load || e.has_var || e.lscale != e.lsz)
		return 0;
	out->table = wide ? e.lc : e.lc & 0xffffffffull;
	out->add = wide ? e.c : e.c & 0xffffffffull;
	out->esize = (uint8_t)e.lsz;
	out->sext = (uint8_t)e.lsx;
	out->index = e.lreg;
	out->ipos = e.lpos;
	out->have_bound = (uint8_t)bound_of(in, lo, e.lpos, e.lreg, &out->bound);
	return 1;
}

uint64_t kgenome_cfg_jtab_target(const struct kgenome_cfg_jtab *t, uint64_t word, int wide)
{
	uint64_t v = word;

	if (t->esize == 4u)
		v = t->sext ? (uint64_t)(int64_t)(int32_t)(uint32_t)word : (uint64_t)(uint32_t)word;

	v += t->add;
	return wide ? v : (uint64_t)(uint32_t)v;
}
