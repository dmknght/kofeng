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
#include <kofdebug.h>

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

/* The file offset of the datum at `va`; 0 when no byte of the file holds it. Below 0x1000 a value is a count or a flag, not an address. */
static int place_off(const struct kgenome_strings *s, uint64_t va, uint64_t *off)
{
	uint64_t o;

	if (s->rq.ptr == 4u)
		va &= 0xffffffffull;
	if (va < 0x1000u)
		return 0;
	o = s->rq.off_of_va(s->rq.priv, va);
	if (o == KGENOME_BROKEN || o == KGENOME_NA || o >= s->rq.size)
		return 0;
	*off = o;
	return 1;
}

/* The file offset of the datum at `va` is said once (a repeat of the last one is not). */
static void say(struct kgenome_strings *s, uint64_t va)
{
	uint64_t off;

	if (s->st != KGENOME_OK || !place_off(s, va, &off) || off == s->last)
		return;
	if (!s->rq.cb->place(s->rq.cb->user, off)) {
		KOF_TRACE("[cut] %s:%d strings: the caller's place callback refused the place at %llu: nothing is said past it\n", __FILE__, __LINE__, (unsigned long long)off);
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
	if (!s->rq.cb->built(s->rq.cb->user, &b)) {
		KOF_TRACE("[cut] %s:%d strings: the caller's built callback refused a string of %llu bytes\n", __FILE__, __LINE__, (unsigned long long)len);
		s->st = KGENOME_OVER_BUDGET;
	} else {
		s->n_built++;
	}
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

/* ---- how a place is used: x86 and x86-64 ------------------------------------------------------------- */

/* One `use` record to the caller; a refusal is said once, as `place`'s is. */
static void use_say(struct kgenome_strings *s, unsigned how, const struct kgenome_strings_ptr *p, unsigned width)
{
	struct kgenome_strings_use u;

	if (!s->rq.cb->use || s->st != KGENOME_OK)
		return;
	memset(&u, 0, sizeof u);
	u.off = p->off;
	u.disp = p->disp > INT32_MAX ? INT32_MAX : p->disp < INT32_MIN ? INT32_MIN : (int32_t)p->disp;
	u.stride = p->stride;
	u.bound = p->bound;
	u.how = (uint8_t)how;
	u.width = (uint8_t)width;
	u.scale = p->scale;
	if (!s->rq.cb->use(s->rq.cb->user, &u)) {
		s->st = KGENOME_OVER_BUDGET;
		return;
	}
	s->n_use++;
}

#define PL_N 16u

static int pl_has(const struct kgenome_strings *s, unsigned r)
{
	return r < PL_N && (s->pl_ok >> r & 1u);
}

/*
 * THE INDEX, AS A MULTIPLE OF A VALUE. A register that came from a value by shifts, multiplies, adds of itself and lea scaling is that value times a constant:
 * `mov rax,rdx; add rax,rax; add rax,rdx; shl rax,3` is rdx * 24, and the row stride of a two-dimensional array is that constant. `mroot` names the value (0: no
 * multiple is known), `mulc` the constant. Two terms of the same value add their constants; two of different values (the row index and the column index)
 * keep the larger constant, which is the row. A constant that does not fit 32 bits is dropped: it is not a row.
 */
struct mf {
	uint32_t root, coef;
};

static struct mf mf_get(const struct kgenome_strings *s, unsigned r)
{
	struct mf m = { 0, 0 };

	if (r < PL_N && s->mroot[r]) {
		m.root = s->mroot[r];
		m.coef = s->mulc[r];
	}
	return m;
}

/* The value register `r` holds is named now (a register no multiple was known of is its own value, once). */
static struct mf mf_fresh(struct kgenome_strings *s, unsigned r)
{
	if (r < PL_N && !s->mroot[r]) {
		s->root_n++;
		if (!s->root_n)
			s->root_n = 1u;
		s->mroot[r] = s->root_n;
		s->mulc[r] = 1u;
	}
	return mf_get(s, r);
}

static uint32_t mul_sat(uint32_t a, uint32_t b)
{
	const uint64_t m = (uint64_t)a * b;

	return m > 0xffffffffull ? 0u : (uint32_t)m;
}

static struct mf mf_scale(struct mf a, uint32_t k)
{
	if (a.root)
		a.coef = mul_sat(a.coef, k);
	if (!a.coef)
		a.root = 0;
	return a;
}

static struct mf mf_add(struct mf a, struct mf b)
{
	if (!a.root || !b.root)
		return a.root ? a : b;
	if (a.root == b.root) {
		const uint64_t c = (uint64_t)a.coef + b.coef;

		a.coef = c > 0xffffffffull ? 0u : (uint32_t)c;
		if (!a.coef)
			a.root = 0;
		return a;
	}
	return a.coef >= b.coef ? a : b;
}

/*
 * The place a memory operand reaches. 1: named directly (pc-relative, absolute, absolute plus an index); 2: through a register that holds a place (or a
 * pointer made from one); 0: neither. The index scale, the stride one step of the index moves (the multiple the index is, TIMES the operand's scale) and the
 * bound it was compared with come with it.
 */
static void idx_of(const struct kgenome_strings *s, const struct kgenome_cell_operand *o, unsigned ix, struct kgenome_strings_ptr *p)
{
	const struct mf m = mf_get(s, ix);

	p->scale = o->scale;
	if (m.root && m.coef > 1u && !p->stride)                /* a row stride already carried by the pointer (an outer index) is kept: the inner index is an element of the row */
		p->stride = mul_sat(m.coef, o->scale ? o->scale : 1u);
	if (ix < PL_N && s->cmpc[ix])
		p->bound = s->cmpc[ix];
}

static int op_place(const struct kgenome_strings *s, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *o, struct kgenome_strings_ptr *p)
{
	const unsigned ix = o->index < PL_N ? o->index : PL_N;
	uint64_t va;

	memset(p, 0, sizeof *p);
	if (o->kind != KGENOME_CELL_O_MEM)
		return 0;
	if (o->flags & KGENOME_CELL_OF_RIPREL) {
		va = in->at_va + (s->row->rel_next ? in->len : 0u) + (uint64_t)o->disp;
	} else if (o->reg == KGENOME_CELL_REG_NONE) {
		if (o->seg != KGENOME_CELL_REG_NONE && o->seg != KGENOME_CELL_SEG_DS)
			return 0;
		va = (uint64_t)o->disp;
	} else if (pl_has(s, o->reg)) {
		*p = s->pl[o->reg];
		p->disp += o->disp;
		if (o->index != KGENOME_CELL_REG_NONE)
			idx_of(s, o, ix, p);
		return 2;
	} else if (o->index != KGENOME_CELL_REG_NONE && pl_has(s, o->index)) {
		const unsigned bx = o->reg < PL_N ? o->reg : PL_N;
		struct kgenome_cell_operand q = *o;

		*p = s->pl[o->index];                   /* [index_holding_the_place + base]: the other register is the offset */
		p->disp += o->disp;
		q.scale = 1;
		idx_of(s, &q, bx, p);
		return 2;
	} else {
		return 0;
	}
	if (!place_off(s, va, &p->off))
		return 0;
	if (o->index != KGENOME_CELL_REG_NONE)
		idx_of(s, o, ix, p);
	return 1;
}

/* The registers a call may take an argument in (System V: rdi rsi rdx rcx r8 r9; Windows: rcx rdx r8 r9 is a subset). */
#define ARG_REGS ((1u << 7) | (1u << 6) | (1u << 2) | (1u << 1) | (1u << 8) | (1u << 9))

/* A register that was loaded from a place is used as an address (a base, an argument): the place held a pointer, and the code followed it. */
static void deref(struct kgenome_strings *s, unsigned r)
{
	struct kgenome_strings_ptr p;

	if (r >= PL_N || !(s->ld_ok >> r & 1u))
		return;
	memset(&p, 0, sizeof p);
	p.off = s->ld[r];
	use_say(s, KGENOME_USE_DEREF, &p, 0);
	s->ld_ok &= (uint16_t)~(1u << r);               /* said once for that load */
}

/*
 * THE FRAME'S SLOTS. An unoptimised program keeps every value in a slot of its frame: `lea rax,[rip+P]; mov [rbp-0x68],rax` ... `mov rax,[rbp-0x68]; movzx eax,[rax]`.
 * A store of a register that holds a place to a slot addressed from the frame pointer is remembered, and a load from the slot gives the register the place back. Any other write to the
 * slot forgets it; so does the end of the function (ret) and a path that starts where no branch named it.
 */
static unsigned slot_find(const struct kgenome_strings *s, const struct kgenome_cell_operand *o)
{
	unsigned i;
	const uint64_t key = ((uint64_t)o->reg << 40) ^ (uint64_t)o->disp;

	if (o->kind != KGENOME_CELL_O_MEM || o->reg != s->row->fp || o->index != KGENOME_CELL_REG_NONE || (o->flags & KGENOME_CELL_OF_RIPREL))
		return KGENOME_STRINGS_SLOTS;
	for (i = 0; i < KGENOME_STRINGS_SLOTS; i++)
		if (s->slot[i].used && s->slot[i].key == key)
			return i;
	return KGENOME_STRINGS_SLOTS + 1u;                      /* a frame slot, not remembered */
}

static void slot_forget(struct kgenome_strings *s, const struct kgenome_cell_operand *o)
{
	const unsigned i = slot_find(s, o);

	if (i < KGENOME_STRINGS_SLOTS)
		s->slot[i].used = 0;
}

static void slot_store(struct kgenome_strings *s, const struct kgenome_cell_operand *o, const struct kgenome_strings_ptr *p)
{
	unsigned i = slot_find(s, o);

	if (i == KGENOME_STRINGS_SLOTS)
		return;                                         /* not a frame slot */
	if (i > KGENOME_STRINGS_SLOTS)
		i = s->slot_next++ % KGENOME_STRINGS_SLOTS;
	s->slot[i].used = 1;
	s->slot[i].key = ((uint64_t)o->reg << 40) ^ (uint64_t)o->disp;
	s->slot[i].pl = *p;
}

/*
 * A jump or a branch hands what it knows to its target: the walk reaches the target later, as a new path (the walk's order is not the program's), and what the registers and the
 * frame held at the branch is what they hold there. The state is kept for the targets of the last KGENOME_STRINGS_SNAPS branches that had any, and taken back when a path starts
 * at one. Nothing reaches a target the walk starts elsewhere: that path knows nothing (fail closed: no use is invented).
 */
static void snap_put(struct kgenome_strings *s, uint64_t key)
{
	struct kgenome_strings_snap *n;
	unsigned i, any = s->pl_ok || s->ld_ok;

	for (i = 0; i < KGENOME_STRINGS_SLOTS && !any; i++)
		any = s->slot[i].used;
	if (!any)
		return;
	for (i = 0; i < KGENOME_STRINGS_SNAPS; i++)
		if (s->snap[i].key == key + 1u)
			break;
	if (i == KGENOME_STRINGS_SNAPS)
		i = s->snap_next++ % KGENOME_STRINGS_SNAPS;
	n = &s->snap[i];
	n->key = key + 1u;                              /* 0: an empty slot */
	n->pl_ok = s->pl_ok;
	n->ld_ok = s->ld_ok;
	memcpy(n->pl, s->pl, sizeof n->pl);
	memcpy(n->mulc, s->mulc, sizeof n->mulc);
	memcpy(n->mroot, s->mroot, sizeof n->mroot);
	memcpy(n->cmpc, s->cmpc, sizeof n->cmpc);
	memcpy(n->ld, s->ld, sizeof n->ld);
	memcpy(n->slot, s->slot, sizeof n->slot);
}

/* A path starts at `at`: the state of the branch that named it, or none. */
static void use_path_start(struct kgenome_strings *s, uint64_t at)
{
	unsigned i;

	s->pl_ok = 0;
	s->ld_ok = 0;
	memset(s->mulc, 0, sizeof s->mulc);
	memset(s->mroot, 0, sizeof s->mroot);
	memset(s->cmpc, 0, sizeof s->cmpc);
	memset(s->slot, 0, sizeof s->slot);
	for (i = 0; i < KGENOME_STRINGS_SNAPS; i++) {
		const struct kgenome_strings_snap *n = &s->snap[i];

		if (n->key != at + 1u)
			continue;
		s->pl_ok = n->pl_ok;
		s->ld_ok = n->ld_ok;
		memcpy(s->pl, n->pl, sizeof s->pl);
		memcpy(s->mulc, n->mulc, sizeof s->mulc);
		memcpy(s->mroot, n->mroot, sizeof s->mroot);
		memcpy(s->cmpc, n->cmpc, sizeof s->cmpc);
		memcpy(s->ld, n->ld, sizeof s->ld);
		memcpy(s->slot, n->slot, sizeof s->slot);
		s->snap[i].key = 0;
		return;
	}
}

/* One instruction's reading of the use state: the operands, and what it will write when the pass is done. The handlers below fill the "new" side and nothing else:
 * `use_x86` clears what the instruction wrote and commits what a handler set (one place, in the order the state is read in). */
struct ux {
	struct kgenome_strings *s;
	const struct kgenome_cell_insn *in;
	const struct kgenome_cell_operand *d, *src;
	struct kgenome_strings_ptr np;          /* the place the destination register will hold (nset) */
	struct mf nm;                           /* the multiple of a value it will hold (mset) */
	uint64_t nld;                           /* the place it was loaded from (lset) */
	uint32_t ncmp;                          /* the bound a compare gave the value (cset) */
	unsigned dst, mdst, ldst;
	int nset, mset, cset, lset, keep;
};

typedef void (*ux_fn)(struct ux *x);

/* The destination is a multiple `m` of a value, and carries the bound the register `from` was compared with: the one way mov, movzx, movsx, add, sub, imul and shl say it. */
static void ux_multiple(struct ux *x, struct mf m, unsigned dst, unsigned from)
{
	x->nm = m;
	x->mset = m.root != 0;
	x->mdst = dst;
	if (from < PL_N && x->s->cmpc[from]) {
		x->ncmp = x->s->cmpc[from];
		x->cset = 1;
	}
}

/* every access of a place: the operand's own width, whether it reads or writes; then what a write to a frame slot does to the slot */
static void ux_access(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	const struct kgenome_cell_insn *in = x->in;
	unsigned i;

	if (in->op != KGENOME_CELL_LEA)
		for (i = 0; i < in->n_op && i < 3u; i++) {
			const struct kgenome_cell_operand *o = &in->o[i];
			struct kgenome_strings_ptr p;

			if (o->kind != KGENOME_CELL_O_MEM)
				continue;
			if (op_place(s, in, o, &p)) {
				use_say(s, (o->flags & KGENOME_CELL_OF_WRITE) ? KGENOME_USE_STORE : KGENOME_USE_LOAD, &p, o->size);
				if (o->reg < PL_N && pl_has(s, o->reg))
					s->accw[o->reg] = o->size;
				/* a value loaded from a place, of the pointer's size, into a register: the register may be followed */
				if (i == 1u && in->op == KGENOME_CELL_MOV && x->d->kind == KGENOME_CELL_O_REG && x->d->reg < PL_N && o->size == s->rq.ptr && !(o->flags & KGENOME_CELL_OF_WRITE)) {
					x->nld = p.off;
					x->ldst = x->d->reg;
					x->lset = 1;
				}
			} else {
				deref(s, o->reg);                       /* [reg + ...] with a register loaded from a place: the place held a pointer */
				deref(s, o->index);
			}
		}
	/* a write to a frame slot that is not a store of a place forgets the slot; a store of a place remembers it; a load from a remembered slot gives the place back */
	for (i = 0; i < in->n_op && i < 3u; i++)
		if (in->o[i].kind == KGENOME_CELL_O_MEM && (in->o[i].flags & KGENOME_CELL_OF_WRITE) &&
		    !(in->op == KGENOME_CELL_MOV && i == 0u && x->src->kind == KGENOME_CELL_O_REG && pl_has(s, x->src->reg)))
			slot_forget(s, &in->o[i]);
}

static void ux_lea(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	const struct kgenome_cell_insn *in = x->in;
	const struct kgenome_cell_operand *d = x->d, *src = x->src;
	struct kgenome_strings_ptr p;
	int k;

	if (in->n_op < 2u || d->kind != KGENOME_CELL_O_REG || d->reg >= PL_N || src->kind != KGENOME_CELL_O_MEM)
		return;
	k = op_place(s, in, src, &p);
	x->mdst = d->reg;
	if (k) {
		if (k == 1)
			use_say(s, KGENOME_USE_ADDR, &p, 0);
		if (k == 2 && !p.stride && src->index != KGENOME_CELL_REG_NONE && src->scale > 1u)
			p.stride = src->scale;           /* lea d,[place + i*8]: the pointer steps 8 bytes an index, a row of 8 */
		x->np = p;
		x->nset = 1;
		x->dst = d->reg;
	} else if (src->disp == 0 && (src->index != KGENOME_CELL_REG_NONE || src->reg != KGENOME_CELL_REG_NONE)) {
		/* the value is a sum of two scaled registers: a + b*k, a + a*k, or b*k alone: a multiple of a value */
		struct mf a = { 0, 0 }, b = { 0, 0 };

		if (src->reg < PL_N)
			a = mf_get(s, src->reg);
		if (src->index < PL_N)
			b = mf_get(s, src->index);
		if (src->reg < PL_N && src->reg == src->index)
			a = b = mf_fresh(s, src->reg);
		else if (src->reg == KGENOME_CELL_REG_NONE && src->index < PL_N)
			b = mf_fresh(s, src->index);
		x->nm = mf_add(a, mf_scale(b, src->scale ? src->scale : 1u));
		x->mset = x->nm.root != 0;
		if (x->mset && src->index < PL_N && s->cmpc[src->index]) {      /* (here the bound follows only a value that is a multiple) */
			x->ncmp = s->cmpc[src->index];
			x->cset = 1;
		}
	}
}

static void ux_mov(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	const struct kgenome_cell_insn *in = x->in;
	const struct kgenome_cell_operand *d = x->d, *src = x->src;

	if (in->n_op >= 2u && d->kind == KGENOME_CELL_O_REG && d->reg < PL_N) {
		uint64_t off;

		x->mdst = d->reg;
		if (in->op == KGENOME_CELL_MOV && src->kind == KGENOME_CELL_O_IMM && place_off(s, src->imm, &off)) {
			memset(&x->np, 0, sizeof x->np);
			x->np.off = off;
			use_say(s, KGENOME_USE_ADDR, &x->np, 0);
			x->nset = 1;
			x->dst = d->reg;
		} else if (src->kind == KGENOME_CELL_O_REG && src->reg < PL_N) {
			if (in->op == KGENOME_CELL_MOV && pl_has(s, src->reg)) {
				x->np = s->pl[src->reg];
				x->nset = 1;
				x->dst = d->reg;
			}
			if (src->reg != d->reg || in->op != KGENOME_CELL_MOV)
				ux_multiple(x, mf_fresh(s, src->reg), d->reg, src->reg);   /* a copy or an extension keeps the value: the same multiple of the same value */
			if ((s->ld_ok >> src->reg & 1u) && in->op == KGENOME_CELL_MOV) {
				x->nld = s->ld[src->reg];
				x->ldst = d->reg;
				x->lset = 1;
			}
		} else if (src->kind == KGENOME_CELL_O_MEM && in->op == KGENOME_CELL_MOV) {
			const unsigned sl = slot_find(s, src);

			if (sl < KGENOME_STRINGS_SLOTS) {                /* a remembered frame slot: the place comes back */
				x->np = s->slot[sl].pl;
				x->nset = 1;
				x->dst = d->reg;
			}
		}
	}
	/* a store of a place into a frame slot */
	if (in->op == KGENOME_CELL_MOV && in->n_op >= 2u && d->kind == KGENOME_CELL_O_MEM && (d->flags & KGENOME_CELL_OF_WRITE) && src->kind == KGENOME_CELL_O_REG && pl_has(s, src->reg))
		slot_store(s, d, &s->pl[src->reg]);
}

static void ux_widen(struct ux *x)
{
	x->keep = 1;                                            /* cdqe and cwde: the same value in the same register (rax) */
}

static void ux_ret(struct ux *x)
{
	memset(x->s->slot, 0, sizeof x->s->slot);               /* the function is over: its frame is gone */
}

static void ux_push(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	const struct kgenome_cell_operand *d = x->d;

	if (x->in->n_op >= 1u && d->kind == KGENOME_CELL_O_IMM) {
		uint64_t off;

		if (place_off(s, d->imm, &off)) {
			memset(&x->np, 0, sizeof x->np);
			x->np.off = off;
			use_say(s, KGENOME_USE_ADDR, &x->np, 0);
		}
	} else if (x->in->n_op >= 1u && d->kind == KGENOME_CELL_O_REG) {
		if (pl_has(s, d->reg))
			use_say(s, KGENOME_USE_ARG, &s->pl[d->reg], 0);       /* x86-32: a pushed argument */
		deref(s, d->reg);
	}
}

/* A place in register `a` plus the index in `b`: the pointer steps by the index's multiple, and what the index was compared with bounds it. */
static void ux_place_plus_index(struct ux *x, unsigned a, unsigned b)
{
	struct kgenome_strings *s = x->s;
	const struct mf m = mf_get(s, b);

	x->np = s->pl[a];
	x->np.scale = x->np.scale ? x->np.scale : 1u;
	if (m.root && m.coef > 1u)
		x->np.stride = m.coef;
	if (s->cmpc[b])
		x->np.bound = s->cmpc[b];
	x->nset = 1;
}

static void ux_addsub(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	const struct kgenome_cell_insn *in = x->in;
	const struct kgenome_cell_operand *d = x->d, *src = x->src;
	const int add = in->op == KGENOME_CELL_ADD;

	if (in->n_op < 2u || d->kind != KGENOME_CELL_O_REG || d->reg >= PL_N)
		return;
	x->mdst = d->reg;
	if (src->kind == KGENOME_CELL_O_IMM && pl_has(s, d->reg)) {
		if (add && s->accw[d->reg] && src->imm == s->accw[d->reg])
			use_say(s, KGENOME_USE_STEP, &s->pl[d->reg], s->accw[d->reg]);
		x->np = s->pl[d->reg];
		x->np.disp += add ? (int64_t)src->imm : -(int64_t)src->imm;
		x->nset = 1;
		x->dst = d->reg;
	} else if (src->kind == KGENOME_CELL_O_IMM) {
		ux_multiple(x, mf_get(s, d->reg), d->reg, d->reg);      /* x + constant: still a multiple of x for the index (the row's start moves, its stride does not) */
	} else if (src->kind == KGENOME_CELL_O_REG && src->reg < PL_N) {
		const unsigned a = d->reg, b = src->reg;

		if (add && pl_has(s, a) && !pl_has(s, b)) {
			ux_place_plus_index(x, a, b);
			x->dst = a;
		} else if (add && pl_has(s, b) && !pl_has(s, a)) {
			ux_place_plus_index(x, b, a);
			x->dst = a;                             /* (the sum lands in the first operand, whichever held the place) */
		} else if (add) {
			const struct mf p = a == b ? mf_fresh(s, a) : mf_get(s, a), q = a == b ? p : mf_get(s, b);

			x->nm = mf_add(p, q);
			x->mset = x->nm.root != 0;
			if (s->cmpc[a] || s->cmpc[b]) {
				x->ncmp = s->cmpc[a] ? s->cmpc[a] : s->cmpc[b];
				x->cset = 1;
			}
		} else {
			const struct mf p = mf_get(s, a), q = mf_get(s, b);

			if (p.root && q.root && p.root == q.root && p.coef > q.coef) {
				x->nm.root = p.root;
				x->nm.coef = p.coef - q.coef;
				x->mset = 1;
			}                                       /* x - y of two different values is not a multiple of either (n - 10 * (n / 10) is the remainder): no multiple is known */
		}
	}
}

static void ux_imul(struct ux *x)
{
	const struct kgenome_cell_insn *in = x->in;

	if (in->n_op == 3u && x->d->kind == KGENOME_CELL_O_REG && x->d->reg < PL_N && in->o[2].kind == KGENOME_CELL_O_IMM && in->o[2].imm <= 0xffffffffu) {
		const unsigned sr = in->o[1].kind == KGENOME_CELL_O_REG && in->o[1].reg < PL_N ? in->o[1].reg : PL_N;

		if (sr < PL_N)
			ux_multiple(x, mf_scale(mf_fresh(x->s, sr), (uint32_t)in->o[2].imm), x->d->reg, sr);
	}
}

static void ux_shl(struct ux *x)
{
	if (x->in->n_op >= 2u && x->d->kind == KGENOME_CELL_O_REG && x->d->reg < PL_N && x->src->kind == KGENOME_CELL_O_IMM && x->src->imm >= 1u && x->src->imm <= 16u)
		ux_multiple(x, mf_scale(mf_fresh(x->s, x->d->reg), 1u << x->src->imm), x->d->reg, x->d->reg);
}

static void ux_inc(struct ux *x)
{
	const struct kgenome_cell_operand *d = x->d;

	if (x->in->n_op >= 1u && d->kind == KGENOME_CELL_O_REG && d->reg < PL_N && pl_has(x->s, d->reg) && x->s->accw[d->reg] == 1u)
		use_say(x->s, KGENOME_USE_STEP, &x->s->pl[d->reg], 1u);
}

static void ux_cmp(struct ux *x)
{
	if (x->in->n_op >= 2u && x->d->kind == KGENOME_CELL_O_REG && x->d->reg < PL_N && x->src->kind == KGENOME_CELL_O_IMM && x->src->imm <= 0xffffffffu)
		x->s->cmpc[x->d->reg] = (uint32_t)x->src->imm;
}

static void ux_call(struct ux *x)
{
	unsigned i;

	for (i = 0; i < PL_N; i++)
		if (ARG_REGS >> i & 1u) {
			if (pl_has(x->s, i))
				use_say(x->s, KGENOME_USE_ARG, &x->s->pl[i], 0);
			deref(x->s, i);
		}
}

static void ux_jump(struct ux *x)
{
	if (x->in->target != KGENOME_BROKEN)
		snap_put(x->s, x->in->target);
}

/* The handler of an instruction: the one table of what it does to the state (NULL: nothing). */
static ux_fn ux_for(unsigned op)
{
	switch (op) {
	case KGENOME_CELL_LEA:                                         return ux_lea;
	case KGENOME_CELL_MOV: case KGENOME_CELL_MOVZX: case KGENOME_CELL_MOVSX: return ux_mov;
	case KGENOME_CELL_WIDEN:                                       return ux_widen;
	case KGENOME_CELL_RET:                                         return ux_ret;
	case KGENOME_CELL_PUSH:                                        return ux_push;
	case KGENOME_CELL_ADD: case KGENOME_CELL_SUB:                  return ux_addsub;
	case KGENOME_CELL_IMUL:                                        return ux_imul;
	case KGENOME_CELL_SHL:                                         return ux_shl;
	case KGENOME_CELL_INC:                                         return ux_inc;
	case KGENOME_CELL_CMP:                                         return ux_cmp;
	case KGENOME_CELL_CALL:                                        return ux_call;
	case KGENOME_CELL_JMP: case KGENOME_CELL_JCC: case KGENOME_CELL_LOOP: return ux_jump;
	default:                                                       return NULL;
	}
}

/* What the instruction wrote is no longer what the registers held; a call keeps what the calling convention says (the one table: cell_state.c); then what a handler
 * made of its destination is set. */
static void ux_commit(struct ux *x)
{
	struct kgenome_strings *s = x->s;
	uint32_t clr = (uint32_t)x->in->wmask & 0xffffu;
	unsigned i;

	if (x->in->op == KGENOME_CELL_CALL)
		clr |= 0xffffu & ~(uint32_t)kgenome_cell_call_keeps(s->row->arch);
	if (x->keep)
		clr &= ~1u;
	s->pl_ok &= (uint16_t)~clr;
	s->ld_ok &= (uint16_t)~clr;
	for (i = 0; i < PL_N; i++)
		if (clr >> i & 1u)
			s->mulc[i] = s->mroot[i] = s->cmpc[i] = s->accw[i] = 0;
	if (x->nset && x->dst < PL_N) {
		s->pl[x->dst] = x->np;
		s->pl_ok |= (uint16_t)(1u << x->dst);
	}
	if (x->mset && x->mdst < PL_N) {
		s->mroot[x->mdst] = x->nm.root;
		s->mulc[x->mdst] = x->nm.coef;
	}
	if (x->cset && x->mdst < PL_N)
		s->cmpc[x->mdst] = x->ncmp;
	if (x->lset && x->ldst < PL_N) {
		s->ld[x->ldst] = x->nld;
		s->ld_ok |= (uint16_t)(1u << x->ldst);
	}
}

/* KNOWN DEFECT STRINGS-USE-ESCAPES (2026-12-09, M) [sev M]: a register that holds a place loses it when the address is stored anywhere but a slot of the frame pointer, passed in a stack slot addressed from rsp, or copied by any instruction but mov, lea, add, sub, a sign or zero extension; a path the walk starts at a target no branch named (a function entry, a code pointer) starts with nothing; a value reached through a pointer to a pointer is not followed.
 * Trigger: an address spilled across a call, kept in a structure or in a heap object. Effect: the kind of such a place is ADDR, which says nothing; the bytes decide. Reproducer: tests/lib/genome/strings_use.c <file> (the ADDR row).
 * Fix: follow an rsp-addressed slot (the stack pointer moves) and a pointer loaded from a table of the object; measure how many ADDR places become something. Checklist row PIPE-17. */
static void use_x86(struct kgenome_strings *s, const struct kgenome_cell_insn *in)
{
	struct ux x;
	ux_fn fn;

	if (!s->rq.cb->use || s->st != KGENOME_OK)
		return;
	memset(&x, 0, sizeof x);
	x.s = s;
	x.in = in;
	x.d = &in->o[0];
	x.src = &in->o[1];
	x.dst = x.mdst = x.ldst = PL_N;
	ux_access(&x);
	fn = ux_for(in->op);
	if (fn)
		fn(&x);
	ux_commit(&x);
}

/* KNOWN DEFECT STRINGS-USE-X86-ONLY (2026-12-09, M) [sev M]: how a place is used is read for x86 and x86-64 only; AArch64, ARM, MIPS and PowerPC objects get places and built strings but no `use` record (gdb, an AArch64 PIE, probes as "no use rows").
 * Trigger: any non-x86 object. Effect: the kind of a datum the code uses is unknown there, so a two-dimensional array is not told from a string by the code on those architectures. Reproducer: tests/lib/genome/strings_use.c <aarch64 elf>.
 * Fix: a handler per row of ROWS (ldrb/ldr with a register offset and `lsl`, madd/mul for a stride, the arguments x0..x7, r0..r3, a0..a3, r3..r10) beside feed_risc, with a test per architecture first. Checklist row PIPE-17. */
int kgenome_strings_use_supported(unsigned arch)
{
	return arch == KGENOME_ARCH_X86 || arch == KGENOME_ARCH_X86_64;
}

/* ---- the sum and what it says ---------------------------------------------------------------------- */

static uint8_t wbit(unsigned w)
{
	return w == 1u ? 1u : w == 2u ? 2u : w == 4u ? 4u : w == 8u ? 8u : 0u;
}

void kgenome_use_merge(struct kgenome_use_sum *sum, const struct kgenome_strings_use *u)
{
	if (!sum || !u)
		return;
	sum->n++;
	switch (u->how) {
	case KGENOME_USE_ADDR:
		sum->n_addr++;
		break;
	case KGENOME_USE_ARG:
		sum->n_arg++;
		break;
	case KGENOME_USE_DEREF:
		sum->n_deref++;
		break;
	case KGENOME_USE_STEP:
		sum->n_step++;
		sum->step_w |= wbit(u->width);
		break;
	case KGENOME_USE_LOAD:
		sum->n_load++;
		sum->load_w |= wbit(u->width);
		break;
	case KGENOME_USE_STORE:
		sum->n_store++;
		sum->store_w |= wbit(u->width);
		break;
	default:
		return;
	}
	if (u->how == KGENOME_USE_LOAD || u->how == KGENOME_USE_STORE) {
		if (u->scale) {
			sum->n_indexed++;
			sum->scale_mask |= wbit(u->scale);
		}
		if (u->disp)
			sum->n_disp++;
		if (sum->n_load + sum->n_store == 1u) {
			sum->dmin = sum->dmax = u->disp;
		} else {
			if (u->disp < sum->dmin)
				sum->dmin = u->disp;
			if (u->disp > sum->dmax)
				sum->dmax = u->disp;
		}
		if (u->width > 1u && (u->disp % (int32_t)u->width))
			sum->misaligned = 1;           /* an access at an offset that is not a multiple of its width: a field of a record, not an element of an array */
	}
	if (u->stride > sum->stride)
		sum->stride = u->stride;
	if (u->bound > sum->bound)
		sum->bound = u->bound;
}

/*
 * The order is the strength of the evidence, the strongest first:
 *   a stride is a row (a multiplied index is added to the address: nothing else does that), but only when bytes or the whole row are what is read, not when
 *     the rows are records of numbers (then it is a table of structures: STRUCT);
 *   an index at the pointer's size and an access that wide is a table of pointers (or of numbers that wide: content decides);
 *   an index at 2, 4 or 8 is a table of numbers; an index at 1 is bytes;
 *   accesses of one width at offsets that are multiples of it (a pointer walked a step at a time) are the elements of an array of that width;
 *   an unindexed byte read, or an address passed to a call, is bytes or a string;
 *   accesses of several widths, or at offsets that are not multiples of the width, are one record;
 *   one access is one value, and a value that was followed as an address is a pointer.
 */
enum kgenome_use_kind kgenome_use_kind_of(const struct kgenome_use_sum *sum, unsigned ptr)
{
	const uint8_t pw = wbit(ptr), w = (uint8_t)(sum ? sum->load_w | sum->store_w : 0u);
	const int one = w && !(w & (w - 1u));           /* a single width */

	if (!sum || !sum->n)
		return KGENOME_UK_NONE;
	if (sum->stride > 1u && (w == 1u || (!w && sum->n_arg)))
		return KGENOME_UK_ROWS;
	if (sum->stride > 1u && one && sum->stride == (w == 1u ? 1u : w == 2u ? 2u : w == 4u ? 4u : 8u))     /* the pointer steps the width it reads: an array of that width, not rows */
		return (w & pw) ? KGENOME_UK_PTRS : KGENOME_UK_WORDS;
	if (sum->stride > 1u && w)
		return KGENOME_UK_STRUCT;
	if (sum->n_indexed) {
		if (sum->scale_mask & 1u && (w & 1u))
			return KGENOME_UK_BYTES;
		if ((sum->scale_mask & pw) && (w & pw))
			return KGENOME_UK_PTRS;
		if (sum->scale_mask & 0xeu)
			return KGENOME_UK_WORDS;
	}
	if (one && sum->n_step && (sum->step_w & w))                /* the pointer was advanced by the width it reads: an array walked a step at a time */
		return w == 1u ? KGENOME_UK_BYTES : (w & pw) ? KGENOME_UK_PTRS : KGENOME_UK_WORDS;
	if (one && (int64_t)sum->dmax - sum->dmin >= (int64_t)(w == 1u ? 1 : w == 2u ? 2 : w == 4u ? 4 : 8) && !sum->misaligned)
		return w == 1u ? KGENOME_UK_BYTES : (w & pw) ? KGENOME_UK_PTRS : KGENOME_UK_WORDS;
	if (w == 1u)
		return KGENOME_UK_BYTES;
	if (!w && sum->n_arg)
		return KGENOME_UK_ARG;
	if (sum->n_disp || (w && !one) || sum->misaligned)
		return KGENOME_UK_STRUCT;
	if (w)
		return (sum->n_deref && (w & pw)) ? KGENOME_UK_PTRVAR : KGENOME_UK_SCALAR;
	return sum->n_arg ? KGENOME_UK_ARG : KGENOME_UK_ADDR;
}

static void feed_x86(struct kgenome_strings *s, const struct kgenome_cell_insn *in)
{
	const struct kgenome_cell_operand *d = &in->o[0], *src = &in->o[1];
	int part = 0, set = 0;
	uint64_t val = 0, v;
	unsigned i;

	use_x86(s, in);                         /* how the places are used: before the registers are rewritten below */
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
	s->at = in->at;
	if (path_start) {
		flush(s);
		s->reg_ok = 0;                          /* what an earlier path built does not reach this one */
		use_path_start(s, in->at);              /* nor does a place a register held, unless a branch that named this path says so */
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
