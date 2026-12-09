/*
 * diag_origin.c - the origin map: which node each register and stack slot of the walk was last given its value by.
 * Part of the diagnose scan; see diag_scan.c for what it is for and diag_scan_private.h for what the
 * files share.
 */
#include "diag_scan_private.h"
#include "diag_wrapper_private.h"

void kgenome_diag_org_clear(struct kgenome_diag_orgs *w, uint8_t r)
{
	if (r < 16u) {
		w->reg[r].node = KGENOME_DIAG_ORG_NONE;
		/* The symbol, the second producer and the weakness go with it: they all answer the same
		 * question - where did this value come from - and leaving one
		 * behind would have a register naming a symbol it no longer
		 * holds. */
		memset(w->reg[r].alt_p1, 0, sizeof w->reg[r].alt_p1);
		w->reg[r].may = 0;
		w->reg[r].symoff = 0;
		w->reg[r].symadd = 0;
	}
}

uint16_t kgenome_diag_org_of(const struct kgenome_diag_orgs *w, uint8_t r)
{
	return r < 16u ? w->reg[r].node : KGENOME_DIAG_ORG_NONE;
}

void kgenome_diag_org_set(struct kgenome_diag_orgs *w, uint8_t r, uint16_t node)
{
	if (r >= 16u)
		return;
	w->reg[r].node = node;
	/* One question, several fields - see struct kgenome_diag_org. A register that now
	 * holds what a node produced is no longer naming a symbol, and it holds it on every path. */
	memset(w->reg[r].alt_p1, 0, sizeof w->reg[r].alt_p1);
	w->reg[r].may = 0;
	w->reg[r].symoff = 0;
	w->reg[r].symadd = 0;
}

/*
 * FORGET WHAT EVERY REGISTER THIS INSTRUCTION WRITES CAME FROM, then put
 * back the one case this follows.
 *
 * `wmask` and not the first operand, for the reason cell_track records: an
 * instruction writes registers it does not name, and names registers it
 * only reads. Getting that backwards on `mul` cost the i386 samples their
 * whole network half.
 */
void kgenome_diag_org_set_sym(struct kgenome_diag_orgs *w, uint8_t r, uint32_t symoff,
			  int32_t symadd)
{
	if (!w || r >= 16u)
		return;
	w->reg[r].node = KGENOME_DIAG_ORG_NONE;
	memset(w->reg[r].alt_p1, 0, sizeof w->reg[r].alt_p1);
	w->reg[r].may = 0;
	w->reg[r].symoff = symoff;
	w->reg[r].symadd = symadd;
}

uint32_t kgenome_diag_org_sym(const struct kgenome_diag_orgs *w, uint8_t r, int32_t *add)
{
	if (!w || r >= 16u)
		return 0;
	if (add)
		*add = w->reg[r].symadd;
	return w->reg[r].symoff;
}

/* ---- THE STACK RING -----------------------------------------------------------------------------------
 *
 * One slot per word the program pushed, the newest KGENOME_DIAG_ORG_STK of them (see struct kgenome_diag_orgs). It
 * used to count `push` and `pop` and nothing else, so everything else that moves the stack pointer left the
 * ring where it was: after `add esp,4` (a cdecl caller taking its argument back) the next pop took the argument's
 * slot and not the one below it, which lost the link; and with one such call a few instructions apart the depth
 * grew until the ring overflowed (MEASURED: 8 corpus files OK -> TRUNCATED at mask 0x3). The ring now follows
 * what the stack pointer does by a constant: add/sub of an immediate, `leave`, `mov esp,ebp` and `lea esp,[ebp-N]`
 * through the depth the frame pointer was given (bp_depth). A move by a register, `alloca`, or anything else the
 * walk cannot compute leaves the ring as it was - the old behaviour, the honest "not followed".
 */
static void ring_push(struct kgenome_diag_orgs *w, uint16_t v, const uint16_t alt[KGENOME_DIAG_ORG_ALT], uint8_t may)
{
	if (w->n_stk >= KGENOME_DIAG_ORG_STK) {
		/* the slot this push reuses belongs to the push KGENOME_DIAG_ORG_STK below it */
		if (w->stk[w->n_stk % KGENOME_DIAG_ORG_STK] != KGENOME_DIAG_ORG_NONE &&
		    w->n_stk - KGENOME_DIAG_ORG_STK >= w->n_lost)
			w->stk_cut = 1;         /* an origin that is gone for good */
		if (w->n_stk - KGENOME_DIAG_ORG_STK + 1u > w->n_lost)
			w->n_lost = w->n_stk - KGENOME_DIAG_ORG_STK + 1u;
	}
	w->stk[w->n_stk % KGENOME_DIAG_ORG_STK] = v;
	memcpy(w->stk_alt_p1[w->n_stk % KGENOME_DIAG_ORG_STK], alt, sizeof w->stk_alt_p1[0]);
	w->stk_may[w->n_stk % KGENOME_DIAG_ORG_STK] = may;
	w->n_stk++;
}

/* `count` slots that hold nothing: the room `sub esp,N` makes. A count past the ring is a depth and no more work
 * (every slot the ring holds is empty after KGENOME_DIAG_ORG_STK of them), and the depth is bounded so that it
 * cannot wrap. */
#define RING_DEPTH_MAX 0x100000u
static void ring_push_none(struct kgenome_diag_orgs *w, uint32_t count)
{
	static const uint16_t none[KGENOME_DIAG_ORG_ALT];
	uint32_t i, direct = count < KGENOME_DIAG_ORG_STK ? count : KGENOME_DIAG_ORG_STK;

	for (i = 0; i < direct; i++)
		ring_push(w, KGENOME_DIAG_ORG_NONE, none, 0);
	if (count > direct) {
		const uint64_t depth = (uint64_t)w->n_stk + (count - direct);

		w->n_stk = depth > RING_DEPTH_MAX ? RING_DEPTH_MAX : (uint32_t)depth;
		if (w->n_stk > KGENOME_DIAG_ORG_STK && w->n_lost < w->n_stk - KGENOME_DIAG_ORG_STK)
			w->n_lost = w->n_stk - KGENOME_DIAG_ORG_STK;
	}
}

/* The stack pointer moved DOWN by `count` slots (sub esp,N): room for them if the ring can hold them without pushing a
 * slot the walk still carries out of its window, and a count kept in sp_gap if not. */
static void ring_grow(struct kgenome_diag_orgs *w, uint32_t count)
{
	if ((uint64_t)w->n_stk + count - w->n_lost <= KGENOME_DIAG_ORG_STK) {
		ring_push_none(w, count);
		return;
	}
	w->sp_gap = count > RING_DEPTH_MAX - w->sp_gap ? RING_DEPTH_MAX : w->sp_gap + count;
}

/* The stack pointer went UP by `count` slots: the room it made first, then what was pushed. */
static void ring_shrink(struct kgenome_diag_orgs *w, uint32_t count)
{
	const uint32_t t = count < w->sp_gap ? count : w->sp_gap;

	w->sp_gap -= t;
	count -= t;
	w->n_stk = count >= w->n_stk ? 0u : w->n_stk - count;
	if (w->n_lost > w->n_stk)
		w->n_lost = w->n_stk;
}

/* put the stack pointer at an absolute depth: what `leave`, `mov esp,ebp` and `lea esp,[ebp-N]` do */
static void ring_depth(struct kgenome_diag_orgs *w, uint32_t depth)
{
	const uint64_t now = (uint64_t)w->n_stk + w->sp_gap;

	if (depth > now)
		ring_grow(w, (uint32_t)(depth - now));
	else
		ring_shrink(w, (uint32_t)(now - depth));
}

/* What the instruction does to the stack pointer when it is a constant, as a number of slots (positive: the stack
 * grew). Sets *ok to 0 when it is not one. `unit` is the word: the stack register's own width. */
static int64_t sp_delta(const struct kgenome_cell_insn *in, uint8_t sp, int *ok)
{
	int64_t v;
	unsigned unit;

	*ok = 0;
	if (in->n_op < 2u || in->o[0].kind != KGENOME_CELL_O_REG || in->o[0].reg != sp ||
	    in->o[1].kind != KGENOME_CELL_O_IMM || (in->op != KGENOME_CELL_ADD && in->op != KGENOME_CELL_SUB))
		return 0;
	unit = in->o[0].size;
	if (unit != 4u && unit != 8u)
		return 0;
	v = unit == 4u ? (int64_t)(int32_t)(uint32_t)in->o[1].imm : (int64_t)in->o[1].imm;
	if (in->op == KGENOME_CELL_ADD)
		v = -v;
	*ok = 1;
	return v / (int64_t)unit;
}

static void ring_follow(struct kgenome_diag_orgs *w, const struct kgenome_cell_insn *in)
{
	const uint8_t sp = KGENOME_CELL_REG_SP, bp = KGENOME_CELL_REG_BP;
	const uint64_t spbp = (1ull << sp) | (1ull << bp);
	int ok;
	int64_t d;

	if (w->sp)
		return;
	d = sp_delta(in, sp, &ok);
	if (ok) {
		if (d > 0)
			ring_grow(w, d > RING_DEPTH_MAX ? RING_DEPTH_MAX : (uint32_t)d);
		else if (d < 0)
			ring_shrink(w, -d > RING_DEPTH_MAX ? RING_DEPTH_MAX : (uint32_t)-d);
		return;
	}
	if (in->op == KGENOME_CELL_MOV && in->n_op > 1u && in->o[0].kind == KGENOME_CELL_O_REG &&
	    in->o[1].kind == KGENOME_CELL_O_REG) {
		if (in->o[0].reg == bp && in->o[1].reg == sp) {
			w->bp_depth = w->n_stk + w->sp_gap;     /* the frame is made here */
			w->bp_known = 1;
			return;
		}
		if (in->o[0].reg == sp && in->o[1].reg == bp && w->bp_known) {
			ring_depth(w, w->bp_depth);             /* mov esp,ebp */
			return;
		}
	}
	if (in->op == KGENOME_CELL_LEA && in->n_op > 1u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == sp &&
	    in->o[1].kind == KGENOME_CELL_O_MEM && in->o[1].reg == bp && in->o[1].index == KGENOME_CELL_REG_NONE &&
	    (in->o[0].size == 4u || in->o[0].size == 8u) && w->bp_known) {
		const int64_t slots = -in->o[1].disp / (int64_t)in->o[0].size;  /* below the frame pointer: more */
		const int64_t at = (int64_t)w->bp_depth + slots;

		ring_depth(w, at < 0 ? 0u : at > RING_DEPTH_MAX ? RING_DEPTH_MAX : (uint32_t)at);
		return;
	}
	/* `leave` is `mov esp,ebp; pop ebp`; the decoder gives it no class and no operand, only the two registers it writes */
	if (in->op == KGENOME_CELL_OTHER && !in->n_op && in->wmask == spbp) {
		if (w->bp_known) {
			ring_depth(w, w->bp_depth);
			ring_shrink(w, 1u);
		}
		w->bp_known = 0;                                /* rbp is the caller's again */
		return;
	}
	if (in->wmask & (1ull << bp))
		w->bp_known = 0;                                /* anything else that writes it */
}

void kgenome_diag_org_step(struct kgenome_diag_orgs *w, const struct kgenome_cell_insn *in)
{
	uint8_t r, d, e;

	if (in->op == KGENOME_CELL_PUSH) {
		uint16_t v = KGENOME_DIAG_ORG_NONE, alt[KGENOME_DIAG_ORG_ALT] = { 0 };
		uint8_t may = 0;

		if (in->n_op && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg < 16u) {
			v = w->reg[in->o[0].reg].node;
			memcpy(alt, w->reg[in->o[0].reg].alt_p1, sizeof alt);
			may = w->reg[in->o[0].reg].may;
		}
		ring_push(w, v, alt, may);
		return;
	}
	if (in->op == KGENOME_CELL_POP) {
		uint16_t v = KGENOME_DIAG_ORG_NONE, alt[KGENOME_DIAG_ORG_ALT] = { 0 };
		uint8_t may = 0;

		if (w->n_stk) {
			w->n_stk--;
			if (w->n_stk >= w->n_lost) {
				v = w->stk[w->n_stk % KGENOME_DIAG_ORG_STK];
				memcpy(alt, w->stk_alt_p1[w->n_stk % KGENOME_DIAG_ORG_STK], sizeof alt);
				may = w->stk_may[w->n_stk % KGENOME_DIAG_ORG_STK];
			}
		}
		/* A popped LIST names no operand; wmask has them all. */
		for (r = 0; r < 16u; r++)
			if (in->wmask & (1ull << r))
				kgenome_diag_org_clear(w, r);
		if (in->n_op && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg < 16u) {
			kgenome_diag_org_set(w, in->o[0].reg, v);
			memcpy(w->reg[in->o[0].reg].alt_p1, alt, sizeof alt);
			w->reg[in->o[0].reg].may = may;
		}
		if (in->wmask & (1ull << KGENOME_CELL_REG_BP))
			w->bp_known = 0;        /* `pop ebp` gives the caller's frame pointer back */
		return;
	}
	ring_follow(w, in);
	if (in->op == KGENOME_CELL_XCHG && in->n_op > 1u &&
	    in->o[0].kind == KGENOME_CELL_O_REG && in->o[1].kind == KGENOME_CELL_O_REG) {
		struct kgenome_diag_org a;

		d = in->o[0].reg; e = in->o[1].reg;
		if (d >= 16u || e >= 16u)
			return;
		a = w->reg[d];
		w->reg[d] = w->reg[e];
		w->reg[e] = a;
		/* the symbol was never swapped (it is a different question) and a node made here is not one */
		w->reg[d].symoff = w->reg[e].symoff = 0;
		w->reg[d].symadd = w->reg[e].symadd = 0;
		return;
	}
	if (in->op == KGENOME_CELL_MOV && in->n_op > 1u &&
	    in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].size >= 4u) {
		if (in->o[1].kind == KGENOME_CELL_O_REG) {
			/*
			 * A VALUE TAKEN FROM THE STACK POINTER IS A STACK
			 * ADDRESS, and that is a provenance of its own.
			 * msfvenom's i386 stager makes the stack executable
			 * and jumps into it; mprotect returns 0, so there is
			 * no pointer to follow from the allocation to the
			 * jump and the only thing that links them is that
			 * both addresses came off esp.
			 */
			if (in->o[1].reg == (w->sp ? w->sp : KGENOME_CELL_REG_SP)) {
				kgenome_diag_org_set(w, in->o[0].reg, KGENOME_DIAG_ORG_STACK);
			} else if (in->o[0].reg < 16u && in->o[1].reg < 16u) {
				const struct kgenome_diag_org src = w->reg[in->o[1].reg];

				/* the whole origin moves: the second producer and the weakness with it */
				kgenome_diag_org_set(w, in->o[0].reg, src.node);
				memcpy(w->reg[in->o[0].reg].alt_p1, src.alt_p1, sizeof src.alt_p1);
				w->reg[in->o[0].reg].may = src.may;
			} else {
				kgenome_diag_org_clear(w, in->o[0].reg);
			}
			return;
		}
		kgenome_diag_org_clear(w, in->o[0].reg);
		return;
	}
	/*
	 * AND/SHR/SHL OVER A STACK ADDRESS IS STILL A STACK ADDRESS. The
	 * i386 stager rounds esp down to a page with `shr 0xc; shl 0xc`
	 * before handing it to mprotect; killing the provenance there breaks
	 * the only link that sample has.
	 */
	if ((in->op == KGENOME_CELL_AND || in->op == KGENOME_CELL_SHR || in->op == KGENOME_CELL_SHL) &&
	    in->n_op && in->o[0].kind == KGENOME_CELL_O_REG &&
	    kgenome_diag_org_of(w, in->o[0].reg) == KGENOME_DIAG_ORG_STACK)
		return;
	/*
	 * NOR IS A CONSTANT ADDED TO ONE (E15). musl's __stdio_write steps its iovec with `add rbp,0x10` on the loop's back edge; clearing the
	 * origin there made writev's buffer MAY at the loop head where every path hands it a stack address (24 links of the 6 sets, 019 0x442a0a).
	 * `add rd, rn, #imm` takes rn's stack origin, and its weakness, to rd.
	 */
	if ((in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB) && in->n_op >= 2u && in->n_op <= 3u &&
	    in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg < 16u && in->o[in->n_op - 1u].kind == KGENOME_CELL_O_IMM &&
	    in->o[in->n_op - 2u].kind == KGENOME_CELL_O_REG &&
	    kgenome_diag_org_of(w, in->o[in->n_op - 2u].reg) == KGENOME_DIAG_ORG_STACK) {
		w->reg[in->o[0].reg] = w->reg[in->o[in->n_op - 2u].reg];
		return;
	}

	for (r = 0; r < 16u; r++)
		if (in->wmask & (1ull << r))
			kgenome_diag_org_clear(w, r);
}

/* ---- WHAT THE LINEAR WALK DOES AT A CONTROL TRANSFER ------------------------------------------
 *
 * See the note in diag_private.h. The origin map is one straight line's; these are what a call, a
 * return and a join of two paths do to it, so that a link that comes out of the walk is a link the
 * program can produce and is MAY when it is not on every path.
 */
int kgenome_diag_org_any(const struct kgenome_diag_orgs *w)
{
	uint32_t i;

	for (i = 0; i < 16u; i++)
		if (w->reg[i].node != KGENOME_DIAG_ORG_NONE)
			return 1;
	for (i = w->n_lost; i < w->n_stk; i++)
		if (w->stk[i % KGENOME_DIAG_ORG_STK] != KGENOME_DIAG_ORG_NONE)
			return 1;
	return 0;
}

void kgenome_diag_org_link(struct kgenome_diag_scan *s, struct kgenome_diag_hit *h,
			   const struct kgenome_diag_orgs *w, uint8_t r, uint8_t role, uint8_t kind)
{
	const struct kgenome_diag_org *o;
	unsigned i;

	if (!h || r >= 16u)
		return;
	o = &w->reg[r];
	if (o->node == KGENOME_DIAG_ORG_NONE)
		return;
	(void)kgenome_diag_note_in_how(s, h, o->node, role, kind,
				       o->may ? KGENOME_DIAG_LINK_MAY : KGENOME_DIAG_LINK_PROVEN);
	for (i = 0; i < KGENOME_DIAG_ORG_ALT && o->alt_p1[i]; i++)
		(void)kgenome_diag_note_in_how(s, h, (uint16_t)(o->alt_p1[i] - 1u), role, kind,
					       KGENOME_DIAG_LINK_MAY);
}

void kgenome_diag_org_demote(struct kgenome_diag_orgs *w, uint16_t mask)
{
	uint32_t i;

	for (i = 0; i < 16u; i++)
		if ((mask & (1u << i)) && w->reg[i].node != KGENOME_DIAG_ORG_NONE)
			w->reg[i].may = 1;
}

void kgenome_diag_org_kill(struct kgenome_diag_orgs *w, uint16_t mask)
{
	uint8_t r;

	for (r = 0; r < 16u; r++)
		if (mask & (1u << r))
			kgenome_diag_org_clear(w, r);
}

int kgenome_diag_org_kill_stack(struct kgenome_diag_orgs *w)
{
	uint32_t i;
	int lost = 0;

	for (i = w->n_lost; i < w->n_stk; i++)
		if (w->stk[i % KGENOME_DIAG_ORG_STK] != KGENOME_DIAG_ORG_NONE)
			lost = 1;
	/* an empty ring, and not one that remembers a depth: the next function starts at the bottom of its own
	 * frame (a phantom depth of a hundred slots was MEASURED to make the ring overflow in a long window) */
	w->n_stk = 0;
	w->n_lost = 0;
	w->bp_known = 0;                /* and the frame pointer was that function's */
	w->sp_gap = 0;
	return lost;
}

/* ---- A CALL: WHAT THE CALLEE DID TO THE REGISTERS ------------------------------------------------------
 *
 * Moved here from the sweep, which was the only route that asked it: the symbol route (diag_sym.c) had the same
 * question and no answer, because a decoder gives CALL no written register (W3/W5 there were X2). One callee
 * reader and one policy, for both.
 */
enum diag_callee_kind { CALLEE_NONE = 0, CALLEE_UNKNOWN, CALLEE_KNOWN, CALLEE_GETPC };

void kgenome_diag_callees_init(struct kgenome_diag_callees *c, const struct kgenome_diag_walk *wk, unsigned arch)
{
	memset(c, 0, sizeof *c);
	c->wk = wk && wk->fnw && wk->g ? wk : NULL;
	/* the complement of what a call must give back (celllysis keeps the one row, so the constant map and this
	 * cannot disagree about a register); an architecture without a row loses every register to a callee */
	c->caller_saved = (uint16_t)~kgenome_cell_call_keeps(arch);
	c->unit = arch == KGENOME_ARCH_X86 ? 4u : 0u;       /* stdcall exists in 32-bit code; x86-64 has one convention */
}

/* What each called function writes (and the blocks' builders, if the walk was not finished), given back with the walk. */
void kgenome_diag_walk_bw_free(struct kgenome_diag_walk *wk)
{
	if (wk && wk->g && wk->bw)
		kgenome_diag_wrapper_walk_release(wk, wk->bw, (size_t)wk->g->n_b * sizeof *wk->bw);
	if (wk && wk->fnw)
		kgenome_diag_wrapper_walk_release(wk, wk->fnw, (size_t)wk->n_fnw * sizeof *wk->fnw);
	if (wk) {
		wk->bw = NULL;
		wk->fnw = NULL;
		wk->n_fnw = 0;
	}
}

/* WHAT EACH BLOCK WRITES, made as the walk places each instruction in address order (struct kgenome_diag_walk_bw): the builder of what each called function
 * writes, for the walk's making only (kgenome_diag_walk_fnw_make reads it and gives it back). A register pushed before the block wrote
 * it is `push` (a callee's `push rbx; ...; pop rbx` gives it back: composed in callee_read); the record holds the instruction whole (trace_arch.c), so only
 * a push, a pop and a return have their operand unpacked. */
void kgenome_diag_walk_bw_insn(struct kgenome_diag_wrapper_ctx *c, const uint8_t *rec, uint64_t at, uint64_t delta)
{
	struct kgenome_diag_walk *wk = c->wk;
	const struct kgenome_cfg_obj *g = wk->g;
	struct kgenome_diag_walk_bw *x;
	const unsigned op = rec[2];
	int first = 0;

	if (c->cw.on == 2u) {
		c->cw.on = 0;
		if (!g || !g->n_b || !(wk->bw = kgenome_diag_wrapper_walk_alloc(wk, (size_t)g->n_b * sizeof *wk->bw)))
			return;         /* (refused: the ledger said it; every callee is then unknown) */
		memset(wk->bw, 0, (size_t)g->n_b * sizeof *wk->bw);
		c->cw.on = 1;
		c->cw.blk = KGENOME_CFG_NONE;
	}
	if (c->cw.blk == KGENOME_CFG_NONE || at >= c->cw.bend) {
		while (c->cw.next < g->n_b && g->b[c->cw.next].off < at)
			c->cw.next++;
		c->cw.blk = KGENOME_CFG_NONE;
		if (c->cw.next >= g->n_b || g->b[c->cw.next].off != at)
			return;
		c->cw.blk = c->cw.next++;
		c->cw.bend = at + g->b[c->cw.blk].len;
		first = 1;
	}
	x = &wk->bw[c->cw.blk];
	x->fl |= KGENOME_DIAG_BW_MADE;
	if (op == KGENOME_CELL_PUSH || op == KGENOME_CELL_POP || op == KGENOME_CELL_RET) {
		struct kgenome_diag_wrapper_reader r = { rec, at, delta };
		struct kgenome_cell_insn ci;
		uint16_t bit = 0;

		kgenome_diag_wrapper_trace_get_cell(&r, &ci);
		if (ci.n_op && ci.o[0].kind == KGENOME_CELL_O_REG && ci.o[0].reg < 16u)
			bit = (uint16_t)(1u << ci.o[0].reg);
		if (op == KGENOME_CELL_POP && first)
			x->fl |= KGENOME_DIAG_BW_FIRST_POP;
		if (op == KGENOME_CELL_PUSH && !(x->wr & bit))
			x->push |= bit;
		if (op == KGENOME_CELL_POP)
			x->pop |= bit;
		if (op == KGENOME_CELL_RET) {
			x->fl |= KGENOME_DIAG_BW_RET;
			if (ci.n_op && ci.o[0].kind == KGENOME_CELL_O_IMM && ci.o[0].imm <= 0xffffu)
				x->retn = (uint16_t)ci.o[0].imm;        /* `ret N`: the callee pops its own arguments */
		}
	} else if (op == KGENOME_CELL_CALL || op == KGENOME_CELL_JMP || op == KGENOME_CELL_JCC || op == KGENOME_CELL_LOOP || op == KGENOME_CELL_IRET) {
		x->fl |= KGENOME_DIAG_BW_CTL;
	}
	x->wr |= kof_ld_le16(rec + 5);
}

/* The record of the function at the walk's call target `at` (NULL: none, or no records were made). */
static const struct kgenome_diag_walk_fnw *fnw_of(const struct kgenome_diag_walk *wk, uint64_t at)
{
	uint32_t lo = 0, hi = wk && wk->fnw ? wk->n_fnw : 0u;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (wk->tgt[mid] < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return wk && wk->fnw && lo < wk->n_fnw && wk->tgt[lo] == at ? &wk->fnw[lo] : NULL;
}

/*
 * WHAT A CALLED FUNCTION WRITES (E22: one record per call target of the walk, wk->tgt order, for the making only - given back once the routes ran,
 * kgenome_diag_walk_ensure (E23); E15 step 2c kept one per BLOCK for the walk's
 * life): its entry block and the blocks after it in address order, while each falls into the next, to the first that returns - one straight line, at most
 * KGENOME_DIAG_CALLEE_INSN instructions. A branch or a call in it makes the other paths unread, and "unknown" is the answer, as is a target that is no block of
 * the walk. A register pushed before anything wrote it and popped back is not written. Made once when the walk is made, from the blocks' builders (which
 * go then); nothing is decoded.
 */
void kgenome_diag_walk_fnw_make(struct kgenome_diag_walk *wk)
{
	const struct kgenome_cfg_obj *g = wk ? wk->g : NULL;
	uint32_t i;

	if (!g || !wk->bw)
		return;
	if (wk->n_tgt && (wk->fnw = kgenome_diag_wrapper_walk_alloc(wk, (size_t)wk->n_tgt * sizeof *wk->fnw)) != NULL) {
		wk->n_fnw = wk->n_tgt;
		for (i = 0; i < wk->n_tgt; i++) {
			struct kgenome_diag_walk_fnw *r = &wk->fnw[i];
			uint16_t mask = 0, pushed = 0, restored = 0;
			uint32_t b = kgenome_cfg_obj_block_at(g, wk->tgt[i]), n = 0;

			memset(r, 0, sizeof *r);
			r->kind = KGENOME_DIAG_FNW_UNKNOWN;
			if (b == KGENOME_CFG_NONE || g->b[b].off != wk->tgt[i])
				continue;
			if (wk->bw[b].fl & KGENOME_DIAG_BW_FIRST_POP) {
				r->kind = KGENOME_DIAG_FNW_GETPC;       /* it takes its own return address off the stack */
				continue;
			}
			for (;;) {
				const struct kgenome_diag_walk_bw *x = &wk->bw[b];

				if (!(x->fl & KGENOME_DIAG_BW_MADE))
					break;
				n += g->b[b].n_insn;
				pushed = (uint16_t)(pushed | (x->push & ~mask));
				restored = (uint16_t)(restored | (x->pop & pushed));
				mask = (uint16_t)(mask | x->wr);
				if (x->fl & KGENOME_DIAG_BW_CTL)
					break;          /* the paths are not all read */
				if (x->fl & KGENOME_DIAG_BW_RET) {
					if (n <= KGENOME_DIAG_CALLEE_INSN) {
						r->kind = KGENOME_DIAG_FNW_KNOWN;
						r->writes = (uint16_t)(mask & ~(pushed & restored));
						r->pop = x->retn;
					}
					break;
				}
				if (n >= KGENOME_DIAG_CALLEE_INSN || b + 1u >= g->n_b || g->b[b + 1u].off != g->b[b].off + g->b[b].len)
					break;
				b++;
			}
		}
	} else if (wk->lg && wk->n_tgt) {
		kgenome_ledger_note(wk->lg, KGENOME_NOMEM);    /* refused: every callee is unknown, said */
	}
	kgenome_diag_wrapper_walk_release(wk, wk->bw, (size_t)g->n_b * sizeof *wk->bw);
	wk->bw = NULL;
}

/* Whether the instruction at `off` is a pop, from the record of the called function that starts there (the cell space's pops_at, set by
 * kgenome_diag_walk_hold; E25): 1 / 0 for a call target that begins a block of the walk while the records are kept (the making), -1 otherwise (the cursor
 * reads it). The record's FIRST_POP is the first instruction the walk placed in that block, the same instruction the cursor would read. */
int kgenome_diag_walk_pops_at(void *priv, uint64_t off)
{
	const struct kgenome_diag_walk *wk = priv;
	const struct kgenome_diag_walk_fnw *f = fnw_of(wk, off);
	uint32_t b;

	if (!f || !wk->g || (b = kgenome_cfg_obj_block_at(wk->g, off)) == KGENOME_CFG_NONE || wk->g->b[b].off != off || !wk->g->b[b].n_insn)
		return -1;
	return f->kind == KGENOME_DIAG_FNW_GETPC;
}

int kgenome_diag_walk_getpc(const struct kgenome_diag_walk *wk, uint32_t b)
{
	return wk && wk->g && b < wk->g->n_b && kgenome_diag_walk_pops_at((void *)(uintptr_t)wk, wk->g->b[b].off) == 1;
}

/* What a direct callee writes: its call target's record (kgenome_diag_walk_fnw_make). */
static int callee_read(const struct kgenome_diag_callees *c, const struct kgenome_cell_insn *call, uint16_t *writes, uint16_t *pop)
{
	const struct kgenome_diag_walk_fnw *f;

	*writes = 0;
	*pop = 0;
	if (call->target == call->at + call->len)
		return CALLEE_GETPC;                    /* `call next`: the address of the next instruction */
	if (!c->wk || !(f = fnw_of(c->wk, call->target)) || f->kind == KGENOME_DIAG_FNW_UNKNOWN)
		return CALLEE_UNKNOWN;
	if (f->kind == KGENOME_DIAG_FNW_GETPC)
		return CALLEE_GETPC;
	*writes = f->writes;
	*pop = f->pop;
	return CALLEE_KNOWN;
}

void kgenome_diag_org_call(struct kgenome_diag_orgs *w, struct kgenome_diag_callees *c,
			   const struct kgenome_cell_insn *in, int target_unknown)
{
	const uint16_t cs = c->caller_saved;
	const int direct = !target_unknown && !(in->flags & KGENOME_CELL_F_INDIRECT) && in->target != KGENOME_BROKEN;
	uint16_t live = 0, writes = 0, pop = 0;
	unsigned r;
	int kind = CALLEE_UNKNOWN;

	for (r = 0; r < 16u; r++)
		if ((cs & (1u << r)) && w->reg[r].node != KGENOME_DIAG_ORG_NONE)
			live = (uint16_t)(live | (1u << r));
	if (direct)
		kind = callee_read(c, in, &writes, &pop);
	if (kind == CALLEE_GETPC) {
		ring_push_none(w, 1u);          /* the return address the pop after it takes back */
		return;
	}
	/* A stdcall callee that was read pops its own arguments (`ret N`): the words they were pushed in are gone from the
	 * ring, or a later pop takes an argument's producer and the ring drifts N/4 slots a call. A callee not read, or
	 * one that returns plain (cdecl: the caller's `add esp` follows), moves nothing here. */
	if (kind == CALLEE_KNOWN && pop && c->unit && pop % c->unit == 0)
		ring_shrink(w, pop / c->unit);
	if (!live)
		return;
	if (kind == CALLEE_KNOWN)
		kgenome_diag_org_kill(w, (uint16_t)(live & writes));
	else
		kgenome_diag_org_demote(w, live);
}

/* One register's two paths. `b` NULL: the path that holds nothing. 1 when a producer past the four is dropped. */
static int rec_merge(struct kgenome_diag_org *a, const struct kgenome_diag_org *b)
{
	static const struct kgenome_diag_org none = { KGENOME_DIAG_ORG_NONE, { 0 }, 0, 0, 0 };
	uint16_t pa[1u + KGENOME_DIAG_ORG_ALT], pb[1u + KGENOME_DIAG_ORG_ALT];
	uint16_t d[2u * (1u + KGENOME_DIAG_ORG_ALT)];
	unsigned na = 0, nb = 0, n = 0, i, k, in_b = 0;
	int lost = 0;

	if (!b)
		b = &none;
	/*
	 * A REGISTER THIS PATH HAS NO PRODUCER IN STAYS WITHOUT ONE, whatever the other path holds. The other
	 * path's producer could reach the consumer too - a link - but it would be a link the walk never made,
	 * and bringing a killed origin back at every join keeps windows open for the length of the function
	 * (MEASURED: 4 of 300 corpus files turned from whole to cut on the stack ring). Two producers, or one
	 * producer and a path with none, are what is merged (W4); one the walk already lost is not found again.
	 */
	if (a->node == KGENOME_DIAG_ORG_NONE)
		return 0;
	if (a->node == b->node && !memcmp(a->alt_p1, b->alt_p1, sizeof a->alt_p1) && a->may == b->may &&
	    a->symoff == b->symoff && a->symadd == b->symadd)
		return 0;
	/* the producers of each path, the node first, and the distinct ones of both in the walk's order */
	if (a->node != KGENOME_DIAG_ORG_NONE)
		pa[na++] = a->node;
	for (i = 0; na && i < KGENOME_DIAG_ORG_ALT && a->alt_p1[i]; i++)
		pa[na++] = (uint16_t)(a->alt_p1[i] - 1u);
	if (b->node != KGENOME_DIAG_ORG_NONE)
		pb[nb++] = b->node;
	for (i = 0; nb && i < KGENOME_DIAG_ORG_ALT && b->alt_p1[i]; i++)
		pb[nb++] = (uint16_t)(b->alt_p1[i] - 1u);
	for (i = 0; i < na + nb; i++) {
		const uint16_t v = i < na ? pa[i] : pb[i - na];

		for (k = 0; k < n; k++)
			if (d[k] == v)
				break;
		if (k == n)
			d[n++] = v;
	}
	/* the paths hold the same producers when every one of a's is b's and the counts agree */
	for (i = 0; i < na; i++) {
		for (k = 0; k < nb; k++)
			if (pa[i] == pb[k])
				break;
		in_b += k < nb;
	}
	if (n > 1u + KGENOME_DIAG_ORG_ALT) {
		lost = 1;
		n = 1u + KGENOME_DIAG_ORG_ALT;
	}
	{
		const int same_set = na == nb && in_b == na;
		const uint8_t may = (uint8_t)(a->may | b->may | (same_set ? 0u : 1u));

		a->node = n ? d[0] : KGENOME_DIAG_ORG_NONE;
		memset(a->alt_p1, 0, sizeof a->alt_p1);
		for (i = 1; i < n; i++)
			a->alt_p1[i - 1u] = (uint16_t)(d[i] + 1u);
		a->may = n ? may : 0u;
	}
	if (a->symoff != b->symoff || a->symadd != b->symadd) {
		a->symoff = 0;
		a->symadd = 0;
	}
	return lost;
}

/* THE ONE MERGE (F2, E23: the sweep's graph join and the symbol route's linear merge were two rules for one product): every path that arrives is a path of
 * the program, none is "the walk's own", so a producer only `from` holds is kept too, MAY (the symbol route kept `to`'s lack until E23). */
int kgenome_diag_org_merge(struct kgenome_diag_orgs *to, const struct kgenome_diag_orgs *from)
{
	uint32_t i;
	int lost = 0;

	for (i = 0; from && i < 16u; i++)
		if (to->reg[i].node == KGENOME_DIAG_ORG_NONE && from->reg[i].node != KGENOME_DIAG_ORG_NONE) {
			to->reg[i] = from->reg[i];
			to->reg[i].may = 1;
		}
	for (i = to->n_lost; from && i < to->n_stk; i++) {
		const unsigned k = i % KGENOME_DIAG_ORG_STK;

		if (to->stk[k] == KGENOME_DIAG_ORG_NONE && i >= from->n_lost && i < from->n_stk && from->stk[k] != KGENOME_DIAG_ORG_NONE) {
			to->stk[k] = from->stk[k];
			memcpy(to->stk_alt_p1[k], from->stk_alt_p1[k], sizeof to->stk_alt_p1[k]);
			to->stk_may[k] = 1;
		}
	}
	for (i = 0; i < 16u; i++)
		lost |= rec_merge(&to->reg[i], from ? &from->reg[i] : NULL);
	/*
	 * THE STACK, slot by slot from the bottom: slot i is the i-th push on both paths. A slot the other path
	 * does not hold (it is shallower, or the ring wrapped past it) is the path that holds nothing there, so
	 * what the walk's own path pushed is MAY. The walk's depth stays its own: it pops what it pushed.
	 */
	for (i = to->n_lost; i < to->n_stk; i++) {
		const unsigned s = i % KGENOME_DIAG_ORG_STK;
		struct kgenome_diag_org a = { to->stk[s], { 0 }, to->stk_may[s], 0, 0 };
		struct kgenome_diag_org b = { KGENOME_DIAG_ORG_NONE, { 0 }, 0, 0, 0 };
		int have = 0;

		memcpy(a.alt_p1, to->stk_alt_p1[s], sizeof a.alt_p1);
		if (from && i >= from->n_lost && i < from->n_stk) {
			b.node = from->stk[s];
			memcpy(b.alt_p1, from->stk_alt_p1[s], sizeof b.alt_p1);
			b.may = from->stk_may[s];
			have = 1;
		}
		lost |= rec_merge(&a, have ? &b : NULL);
		to->stk[s] = a.node;
		memcpy(to->stk_alt_p1[s], a.alt_p1, sizeof a.alt_p1);
		to->stk_may[s] = a.may;
	}
	return lost;
}

/* ---- the object's nodes --------------------------------------------------
 *
 * Flat and in the order the walk produced them, which for a linear sweep is
 * address order. Nothing depends on that order - see the note in
 * kofmod/kofdiagtree.h about why a provenance tree is not a sequence - but it
 * makes a dump readable, and a reader comparing two runs of the same object
 * gets the same file twice.
 */
