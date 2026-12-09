/*
 * strings.c - the strings a program's code names, read as an observer of the walk's one decode. What it says and what it does not: strings.h.
 *
 * The logic follows the laptop's collector (dataref.c / dataref_stack.c, read in /mnt/games/design/CODE_DUNG_THEO_THIET_KE_2026-12-05.md, not copied)
 * with its recorded faults fixed: the width and the byte order are the object's (INV-STRREG-WORD-BY-ARCH, INV-STRREG-FOLLOW-LE-ONLY), every architecture
 * has a row and a test before it answers anything (INV-GATE-WIDENED-STRREG), a stack string carries the end of its last store (DESIGN-STACKSTR-PLACE-ONE-
 * OFFSET), and a pc-relative operand is measured from where its own architecture says (x86: the next instruction; ARM and AArch64: the decoder already
 * gives the distance from this one, decode_arm32.h, decode_arm64.c).
 */
#include <string.h>

#include "strings.h"
#include "arch.h"
#include "cell_state.h"

#define NOREG 0xffu

/* One instruction set. `feed` is its handler; the rest are the facts the handler reads, one place each. */
struct kgenome_strings_row {
	unsigned arch;
	uint8_t  sp, fp;                /* the registers a stack slot is relative to */
	uint8_t  zero;                  /* a register that reads 0 as a source, NOREG: none */
	uint8_t  zero_store_only;       /* ...only as the source of a store (AArch64 31: in `add x0, sp, #n` it is sp) */
	uint8_t  pc, pc_bias;           /* a register that reads as the pc, and what it reads beyond the instruction (A32: 15, 8) */
	uint8_t  rel_next;              /* a pc-relative MEM disp is measured from the NEXT instruction (x86) */
	uint8_t  push_w;                /* the bytes one `push imm` writes (an instruction-set fact of the mode, not a pointer width) */
	uint8_t  gp, toc;               /* MIPS $gp, PPC64 TOC register; NOREG: none */
	void   (*feed)(struct kgenome_strings *, const struct kgenome_cell_insn *);
};

/* ---- what is said ---------------------------------------------------- */

/* The file offset of the datum at `va` is said once (a repeat of the last one is not). Below 0x1000 a value is a count or a flag, not an address. */
static void say(struct kgenome_strings *s, uint64_t va)
{
	uint64_t off;

	if (s->rq.ptr == 4u)
		va &= 0xffffffffull;
	if (va < 0x1000u || s->st != KGENOME_OK)
		return;
	off = s->rq.off_of_va(s->rq.priv, va);
	if (off == KGENOME_BROKEN || off == KGENOME_NA || off >= s->rq.size || off == s->last)
		return;
	if (!s->rq.cb->place(s->rq.cb->user, off)) {
		s->st = KGENOME_OVER_BUDGET;   /* refused once: what the caller holds is partial, and nothing is said past it */
		return;
	}
	s->last = off;
	s->n_named++;
}

/* The `w`-byte word of the object at `va`, in the object's byte order; 0 when no byte of the file holds all of it. */
static int word_at(const struct kgenome_strings *s, uint64_t va, unsigned w, uint64_t *v)
{
	const uint64_t off = s->rq.off_of_va(s->rq.priv, va);
	unsigned i;

	if (w != 1u && w != 2u && w != 4u && w != 8u)
		return 0;
	if (off == KGENOME_BROKEN || off == KGENOME_NA || off > s->rq.size || w > s->rq.size - off)
		return 0;
	*v = 0;
	for (i = 0; i < w; i++)
		*v |= (uint64_t)s->rq.base[off + i] << (8u * (s->rq.be ? w - 1u - i : i));
	return 1;
}

/* ---- the stack run -------------------------------------------------- */

static int text(uint8_t c)
{
	return (c >= 0x20u && c < 0x7fu) || c == '\t' || c == '\n' || c == '\r';
}

/* The run ends: a string when its slots are adjacent (no hole), it is printable and long enough; nothing otherwise. */
static void flush(struct kgenome_strings *s)
{
	const struct kgenome_strings_built b0 = { 0, 0, NULL, 0 };
	struct kgenome_strings_built b = b0;
	uint32_t i, len;

	if (!s->run.on)
		return;
	s->run.on = 0;
	for (i = s->run.lo; i < s->run.hi; i++)
		if (!s->run.have[i])
			return;                         /* a hole: not one string */
	len = s->run.hi - s->run.lo;
	while (len && !s->run.buf[s->run.lo + len - 1u])
		len--;                                  /* the NULs that end it */
	if (len < KGENOME_STRINGS_STACK_MIN)
		return;
	/* STACKSTR-PUSH-ONE (named limit, strings.h): one push of four characters is what text read as code makes of every "h" and four letters */
	if (s->run.base == NOREG && s->run.n_put < 2u)
		return;
	for (i = 0; i < len; i++)
		if (!text(s->run.buf[s->run.lo + i]))
			return;
	if (s->st != KGENOME_OK || !s->rq.cb->built)
		return;
	b.first = s->run.first;
	b.end = s->run.end;
	b.bytes = s->run.buf + s->run.lo;
	b.n = len;
	if (!s->rq.cb->built(s->rq.cb->user, &b))
		s->st = KGENOME_OVER_BUDGET;
	else
		s->n_built++;
}

/* One store of `w` bytes of `v` at `disp` from register `base` (NOREG: a push), laid out in the object's byte order. */
static void put(struct kgenome_strings *s, const struct kgenome_cell_insn *in, uint8_t base, int64_t disp, unsigned w, uint64_t v)
{
	const int64_t half = (int64_t)(KGENOME_STRINGS_RUN / 2u);
	int64_t idx;
	unsigned q;

	if (!w || w > 8u)
		return;
	if (s->run.on) {
		idx = disp - s->run.anchor + half;
		if (s->run.base != base || idx < 0 || idx + (int64_t)w > (int64_t)KGENOME_STRINGS_RUN)
			flush(s);                       /* another frame, or past the window: this run ends, a new one starts here */
	}
	if (!s->run.on) {
		memset(s->run.have, 0, sizeof s->run.have);
		s->run.on = 1;
		s->run.base = base;
		s->run.anchor = disp;
		s->run.first = in->at;
		s->run.n_put = 0;
		s->run.lo = s->run.hi = KGENOME_STRINGS_RUN / 2u;
	}
	idx = disp - s->run.anchor + half;
	s->run.n_put++;
	s->run.end = in->at + in->len;
	for (q = 0; q < w; q++) {
		s->run.buf[idx + (int64_t)q] = (uint8_t)(v >> (8u * (s->rq.be ? w - 1u - q : q)));
		s->run.have[idx + (int64_t)q] = 1;
	}
	if ((uint32_t)idx < s->run.lo)
		s->run.lo = (uint32_t)idx;
	if ((uint32_t)(idx + (int64_t)w) > s->run.hi)
		s->run.hi = (uint32_t)(idx + (int64_t)w);
}

static int stack_slot(const struct kgenome_strings *s, const struct kgenome_cell_operand *o)
{
	return o->kind == KGENOME_CELL_O_MEM && (o->flags & KGENOME_CELL_OF_WRITE) && !(o->flags & KGENOME_CELL_OF_RIPREL) &&
	       o->index == KGENOME_CELL_REG_NONE && (o->reg == s->row->sp || o->reg == s->row->fp) &&
	       (o->seg == KGENOME_CELL_REG_NONE || o->seg == KGENOME_CELL_SEG_SS || o->seg == KGENOME_CELL_SEG_DS);
}

/* The constant register `r` holds: the zero register, the pc, or what this observer built in it. */
static int kval(const struct kgenome_strings *s, const struct kgenome_cell_insn *in, unsigned r, int stored, uint64_t *v)
{
	if (r == s->row->zero && (stored || !s->row->zero_store_only)) {
		*v = 0;
		return 1;
	}
	if (r == s->row->pc) {
		*v = in->at_va + s->row->pc_bias;
		return 1;
	}
	if (r < 32u && (s->reg_ok >> r & 1u)) {
		*v = s->reg_val[r];
		return 1;
	}
	return 0;
}

/* What the instruction wrote is not what the registers held; a call keeps only what the calling convention says the callee preserves
 * (kgenome_cell_call_keeps, cell_state.c: the one table of it). Then `dst` holds `val` when `set`. */
static void regs_after(struct kgenome_strings *s, const struct kgenome_cell_insn *in, int set, unsigned dst, uint64_t val)
{
	s->reg_ok &= ~(uint32_t)in->wmask;
	if (in->op == KGENOME_CELL_CALL)
		s->reg_ok &= (uint32_t)kgenome_cell_call_keeps(s->row->arch);
	if (set && dst < 32u) {
		s->reg_ok |= 1u << dst;
		s->reg_val[dst] = val;
	}
}

/* ---- x86 and x86-64 ---------------------------------------------------- */

static void feed_x86(struct kgenome_strings *s, const struct kgenome_cell_insn *in)
{
	const struct kgenome_cell_operand *d = &in->o[0], *src = &in->o[1];
	int part = 0, set = 0;
	uint64_t val = 0, v;
	unsigned i;

	/* every operand that is an address: an immediate, [abs] with no base and no index in the default segment (fs:/gs: are thread data), rip-relative */
	for (i = 0; i < in->n_op && i < 3u; i++) {
		const struct kgenome_cell_operand *o = &in->o[i];

		if (o->kind == KGENOME_CELL_O_IMM)
			say(s, o->imm);
		else if (o->kind == KGENOME_CELL_O_MEM && (o->flags & KGENOME_CELL_OF_RIPREL))
			say(s, in->at_va + (s->row->rel_next ? in->len : 0u) + (uint64_t)o->disp);
		else if (o->kind == KGENOME_CELL_O_MEM && o->reg == KGENOME_CELL_REG_NONE && o->index == KGENOME_CELL_REG_NONE &&
			 (o->seg == KGENOME_CELL_REG_NONE || o->seg == KGENOME_CELL_SEG_DS))
			say(s, (uint64_t)o->disp);
	}
	if (in->op == KGENOME_CELL_PUSH && in->n_op >= 1u && d->kind == KGENOME_CELL_O_IMM) {
		if (!s->run.on || s->run.base != NOREG)
			s->run.push_disp = 0;
		s->run.push_disp -= (int64_t)s->row->push_w;
		put(s, in, NOREG, s->run.push_disp, s->row->push_w, d->imm);
		part = 1;
	} else if (in->op == KGENOME_CELL_MOV && in->n_op >= 2u && stack_slot(s, d) && src->kind == KGENOME_CELL_O_IMM) {
		put(s, in, d->reg, d->disp, d->size, src->imm);
		part = 1;
	} else if (in->op == KGENOME_CELL_MOV && in->n_op >= 2u && stack_slot(s, d) && src->kind == KGENOME_CELL_O_REG &&
		   !(src->flags & KGENOME_CELL_OF_HIGH8) && kval(s, in, src->reg, 1, &v)) {
		put(s, in, d->reg, d->disp, d->size, v);
		part = 1;
	} else if (in->op == KGENOME_CELL_MOV && in->n_op >= 2u && d->kind == KGENOME_CELL_O_REG && !(d->flags & KGENOME_CELL_OF_HIGH8) &&
		   src->kind == KGENOME_CELL_O_IMM) {
		val = src->imm;
		set = part = 1;                         /* a constant made for a later store: the run goes on */
	}
	regs_after(s, in, set, d->reg, val);
	if (!part)
		flush(s);
}

/* ---- the fixed-width instruction sets: A32, AArch64, MIPS, PowerPC ------------ */

/* An AArch64 `adrp` (a page, completed by the `add` after it) and not an `adr` (the address itself): the one bit of the word that tells them apart. */
static int a64_page(const struct kgenome_strings *s, const struct kgenome_cell_insn *in)
{
	if (s->row->arch != KGENOME_ARCH_ARM64 || in->at > s->rq.size || s->rq.size - in->at < 4u)
		return 0;
	return (s->rq.base[in->at + 3u] & 0x80u) != 0;    /* the instruction word is little-endian in either byte order of the object */
}

/* A load of a register from memory whose address this observer knows: a literal pool (pc-relative) or a MIPS GOT entry ($gp-relative, when the caller
 * knows $gp). 1 with the word. A PPC64 TOC load is counted. */
static int known_load(struct kgenome_strings *s, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *m, uint64_t *v)
{
	const unsigned w = m->size ? m->size : s->rq.ptr;

	if (m->kind != KGENOME_CELL_O_MEM || m->index != KGENOME_CELL_REG_NONE)
		return 0;
	if (m->flags & KGENOME_CELL_OF_RIPREL)
		return word_at(s, in->at_va + (s->row->rel_next ? in->len : 0u) + (uint64_t)m->disp, w, v);
	if (m->reg == s->row->gp && s->row->gp != NOREG) {
		/* MIPS `lw`/`ld rt, off($gp)`: a GOT entry, a word of the load's own width (4 for lw, 8 for ld: the ABI's pointer) */
		if (!s->rq.gp) {
			s->limit_gp++;
			return 0;
		}
		return word_at(s, s->rq.gp + (uint64_t)m->disp, w, v);
	}
	if (m->reg == s->row->toc && s->row->toc != NOREG)
		s->limit_toc++;
	return 0;
}

static void feed_risc(struct kgenome_strings *s, const struct kgenome_cell_insn *in)
{
	const struct kgenome_cell_operand *d = in->n_op ? &in->o[0] : NULL;
	const struct kgenome_cell_operand *src = in->n_op >= 2u ? &in->o[1] : NULL;
	const struct kgenome_cell_operand *im = in->n_op >= 3u ? &in->o[2] : src;       /* the immediate of a two- or three-operand form */
	const struct kgenome_cell_operand *rs = in->n_op >= 3u ? &in->o[1] : d;         /* the register it combines with */
	int part = 0, set = 0, named = 0;
	uint64_t val = 0, a = 0, b = 0;

	if (!d) {
		regs_after(s, in, 0, 0, 0);
		flush(s);
		return;
	}
	if (in->op == KGENOME_CELL_MOV && src && stack_slot(s, d) && src->kind == KGENOME_CELL_O_REG) {
		if (kval(s, in, src->reg, 1, &a)) {
			put(s, in, d->reg, d->disp, d->size, a);        /* the zero register is the NUL that ends the string */
			part = 1;
		}
	} else if (d->kind == KGENOME_CELL_O_REG && d->reg < 32u && (d->flags & KGENOME_CELL_OF_WRITE) && src) {
		if ((in->op == KGENOME_CELL_MOV || in->op == KGENOME_CELL_MOVZX || in->op == KGENOME_CELL_MOVSX) && known_load(s, in, src, &val)) {
			set = named = 1;                                /* a literal-pool or GOT word: an address, or an offset the pc is added to */
		} else if (in->op == KGENOME_CELL_MOV && in->n_op == 2u && src->kind == KGENOME_CELL_O_IMM) {
			val = src->imm;                                 /* mov / movz / movw / li / lis */
			set = 1;
		} else if (in->op == KGENOME_CELL_MOV && in->n_op == 3u && src->kind == KGENOME_CELL_O_REG && src->reg == 0u &&
			   in->o[2].kind == KGENOME_CELL_O_IMM) {
			val = in->o[2].imm;                             /* MIPS lui: rt, $zero and the shifted immediate (decode_mips.c) */
			set = 1;
		} else if (in->op == KGENOME_CELL_OTHER && in->n_op == 3u && src->kind == KGENOME_CELL_O_IMM && in->o[2].kind == KGENOME_CELL_O_IMM &&
			   kval(s, in, d->reg, 0, &a)) {
			val = (a & ~in->o[2].imm) | src->imm;           /* AArch64 movk: the shifted immediate and the mask it replaces (decode_arm64.c) */
			set = named = 1;
		} else if (in->op == KGENOME_CELL_LEA && src->kind == KGENOME_CELL_O_IMM) {
			val = src->imm;                                 /* AArch64 adr / adrp */
			set = 1;
			named = !a64_page(s, in);
		} else if (in->op == KGENOME_CELL_LEA && src->kind == KGENOME_CELL_O_MEM && (src->flags & KGENOME_CELL_OF_RIPREL)) {
			val = in->at_va + (s->row->rel_next ? in->len : 0u) + (uint64_t)src->disp;     /* A32 adr / add rd, pc, #imm */
			set = named = 1;
		} else if ((in->op == KGENOME_CELL_OR || in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB) && rs && im &&
			   rs->kind == KGENOME_CELL_O_REG && im->kind == KGENOME_CELL_O_IMM && kval(s, in, rs->reg, 0, &a)) {
			val = in->op == KGENOME_CELL_OR ? (a | im->imm) : in->op == KGENOME_CELL_ADD ? a + im->imm : a - im->imm;
			set = named = 1;                                /* movt / ori / addiu / addi / add completes a constant */
		} else if (in->op == KGENOME_CELL_ADD && in->n_op == 3u && in->o[1].kind == KGENOME_CELL_O_REG && in->o[2].kind == KGENOME_CELL_O_REG &&
			   kval(s, in, in->o[1].reg, 0, &a) && kval(s, in, in->o[2].reg, 0, &b)) {
			val = a + b;                                    /* A32 PIC: add rX, pc, rX over a pool word that holds an offset */
			set = named = 1;
		}
		part = set;
	}
	if (named)
		say(s, val);
	regs_after(s, in, set, d->kind == KGENOME_CELL_O_REG ? d->reg : NOREG, val);
	if (!part)
		flush(s);
}

/* ---- the table ----------------------------------------------------------- */

static const struct kgenome_strings_row ROWS[] = {
	{ KGENOME_ARCH_X86,    4,  5,  NOREG, 0, NOREG, 0, 1, 4, NOREG, NOREG, feed_x86 },
	{ KGENOME_ARCH_X86_64, 4,  5,  NOREG, 0, NOREG, 0, 1, 8, NOREG, NOREG, feed_x86 },
	{ KGENOME_ARCH_ARM,    13, 11, NOREG, 0, 15,    8, 0, 0, NOREG, NOREG, feed_risc },
	{ KGENOME_ARCH_ARM64,  31, 29, 31,    1, NOREG, 0, 0, 0, NOREG, NOREG, feed_risc },
	{ KGENOME_ARCH_MIPS,   29, 30, 0,     0, NOREG, 0, 0, 0, 28,    NOREG, feed_risc },
	{ KGENOME_ARCH_MIPS64, 29, 30, 0,     0, NOREG, 0, 0, 0, 28,    NOREG, feed_risc },
	{ KGENOME_ARCH_PPC,    1,  31, NOREG, 0, NOREG, 0, 0, 0, NOREG, NOREG, feed_risc },
	{ KGENOME_ARCH_PPC64,  1,  31, NOREG, 0, NOREG, 0, 0, 0, NOREG, 2,     feed_risc },
};

static const struct kgenome_strings_row *row_of(unsigned arch)
{
	size_t i;

	for (i = 0; i < sizeof ROWS / sizeof ROWS[0]; i++)
		if (ROWS[i].arch == arch)
			return &ROWS[i];
	return NULL;
}

int kgenome_strings_supported(unsigned arch)
{
	return row_of(arch) != NULL;
}

enum kgenome_status kgenome_strings_begin(struct kgenome_strings *s, const struct kgenome_strings_req *rq)
{
	if (!s)
		return KGENOME_BAD_INPUT;
	memset(s, 0, sizeof *s);
	s->last = KGENOME_NA;
	s->st = KGENOME_BAD_INPUT;
	if (!rq || !rq->cb || !rq->cb->place || !rq->off_of_va || !rq->base || (rq->ptr != 4u && rq->ptr != 8u))
		return s->st;
	s->rq = *rq;
	s->row = row_of(rq->arch);
	s->st = s->row ? KGENOME_OK : KGENOME_UNSUPPORTED;
	return s->st;
}

void kgenome_strings_feed(struct kgenome_strings *s, const struct kgenome_cell_insn *in, int path_start)
{
	if (!s || !s->row || s->st != KGENOME_OK || !in)
		return;
	if (path_start) {
		flush(s);
		s->reg_ok = 0;                          /* what an earlier path built does not reach this one */
	}
	s->row->feed(s, in);
}

enum kgenome_status kgenome_strings_end(struct kgenome_strings *s)
{
	if (!s)
		return KGENOME_BAD_INPUT;
	if (s->row && s->st == KGENOME_OK)
		flush(s);
	return s->st;
}
