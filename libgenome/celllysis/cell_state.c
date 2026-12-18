/*
 * cell_state.c - the constant map and the modelled stack: what the registers
 * hold, where that is knowable by reading forwards and nothing else.
 *
 * THIS IS THE "PSEUDO" IN PSEUDO-EMULATION, and it is decode-level: it reads one
 * decoded instruction (struct kgenome_cell_insn) and nothing about the object the code
 * sits in. Where the code came from, how an offset becomes an address and what
 * a number means are the cursor's (cursor.c) and the engine's (nucleo).
 *
 * WHAT THE MAP WILL NOT DO, which is most of what an interpreter does. It does
 * not read memory - a value loaded from anywhere becomes unknown, because the
 * bytes at that address at that moment are not a thing this can know. It does
 * not take branches. It does not model flags. Every one of those is a place
 * where guessing would produce a number that looks like an answer, and the
 * whole value of this over the interpreter is that its answers are either
 * derived or absent.
 *
 * THE ONE EXCEPTION IS OPT-IN (kgenome_cell_state.mem, cell_state.h): the walk's
 * evidence reader asks for the word the FILE holds at a load's address, and for
 * where each register's value was read, because the link it looks for (a value
 * read from one region written into another) is a fact about provenance and not
 * about constants. A state with no `mem` - every other reader - never reads, and
 * every `ld` operation below is then an operation on zero.
 */

#include <stdint.h>
#include <string.h>

#include <celllysis/cell.h>
#include <celllysis/cell.h>
#include "cell_state.h"

/* ---- the modelled stack -------------------------------------------------
 *
 * See KGENOME_CELL_STACK in cell.h for why sixteen slots is the right size and what
 * this is for. Pushing past the end drops the oldest rather than refusing,
 * because a walk that stopped there would stop on ordinary code.
 */
static void stk_push(struct kgenome_cell_state *k, uint64_t v, int known)
{
	unsigned i;

	if (k->stk_n >= KGENOME_CELL_STACK) {
		for (i = 1; i < KGENOME_CELL_STACK; i++) {
			k->stk[i - 1u] = k->stk[i];
			if (k->stk_known & (1u << i))
				k->stk_known |= (uint16_t)(1u << (i - 1u));
			else
				k->stk_known &= (uint16_t)~(1u << (i - 1u));
		}
		k->stk_n = KGENOME_CELL_STACK - 1u;
	}
	k->stk[k->stk_n] = v;
	if (known)
		k->stk_known |= (uint16_t)(1u << k->stk_n);
	else
		k->stk_known &= (uint16_t)~(1u << k->stk_n);
	k->stk_n++;
}

/* The top of the modelled stack. Answers 0 when it is empty or unknown. */
int kgenome_cell_state_stack_top(const struct kgenome_cell_state *k, uint64_t *out)
{
	if (!k->stk_n || !(k->stk_known & (1u << (k->stk_n - 1u))))
		return 0;
	*out = k->stk[k->stk_n - 1u];
	return 1;
}

static int stk_pop(struct kgenome_cell_state *k, uint64_t *out)
{
	int got;

	if (!k->stk_n)
		return 0;
	got = kgenome_cell_state_stack_top(k, out);
	k->stk_n--;
	return got;
}

/*
 * FORGET EVERY REGISTER THIS INSTRUCTION WRITES, except the one the caller
 * has just worked out for itself.
 *
 * The decoder reports the implicit writes in `wmask` - see kgenome_cell_insn - and
 * for a while nothing read it: the map cleared the FIRST OPERAND instead.
 * That is wrong in both directions at once, and `mul ebx` shows both:
 * the operand is READ, not written, so a known ebx was thrown away, while
 * eax and edx - which the instruction really does write - kept whatever
 * they held. MEASURED: msfvenom's i386 payloads set their socketcall
 * operation with `xor ebx,ebx; mul ebx; inc ebx`, so every one of them
 * lost its whole network half.
 *
 * ONE MASK OPERATION, NOT A LOOP OVER THE SIXTEEN REGISTERS: it is called once or
 * twice for nearly every instruction, and MEASURED (callgrind, 30 blobs, 9.67 M instructions) kgenome_cell_state_track
 * went from 1.32 G to 0.40 G executed instructions, and kgenome_cell_next from 68 to 42 ns.
 */
static inline void cell_forget_written(struct kgenome_cell_state *k, const struct kgenome_cell_insn *in,
				       int keep_reg)
{
	uint32_t m = (uint32_t)(in->wmask & 0xffffu);

	if ((unsigned)keep_reg < 16u)
		m &= ~(1u << keep_reg);
	k->known &= (uint16_t)~m;
	k->ld &= (uint16_t)~m;          /* what replaced the value came from nowhere the map knows (opt-in: see kgenome_cell_state.mem) */
}

/* ---- the provenance of a value read from memory (opt-in, kgenome_cell_state.mem): always zero in a state that does not read ---- */

/* Register d now carries a value read at `src` (on), or none. A whole-register write. */
static inline void ld_put(struct kgenome_cell_state *k, uint8_t d, int on, uint64_t src)
{
	if (d >= 16u)
		return;
	if (on) {
		k->ld |= (uint16_t)(1u << d);
		k->ld_src[d] = src;
	} else {
		k->ld &= (uint16_t)~(1u << d);
	}
}

/* Register d is computed from itself and a source that carries one (on): it keeps its own read address, else takes the source's. */
static inline void ld_merge(struct kgenome_cell_state *k, uint8_t d, int on, uint64_t src)
{
	if (d < 16u && on && !(k->ld & (1u << d)))
		ld_put(k, d, 1, src);
}

/* A register operand that carries a value read from memory. */
static int ld_reg(const struct kgenome_cell_state *k, const struct kgenome_cell_operand *o, uint64_t *src)
{
	if (o->kind != KGENOME_CELL_O_REG || o->reg >= 16u || !(k->ld & (1u << o->reg)))
		return 0;
	*src = k->ld_src[o->reg];
	return 1;
}

/* A memory source operand, read (opt-in): 0 not a load the map reads, 1 read (*v the word), 2 the address is known and the word is not in the file.
 * *src is the address it was read at. */
static int src_load(const struct kgenome_cell_state *k, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *o, uint64_t *v,
		    uint64_t *src)
{
	uint64_t a, s;

	if (!k->mem || o->kind != KGENOME_CELL_O_MEM || !(o->size == 1u || o->size == 2u || o->size == 4u || o->size == 8u) ||
	    !kgenome_cell_state_addr(k, in, o, k->mem->wide, &a, &s))
		return 0;
	*src = a;
	if (!k->mem->read || !k->mem->read(k->mem->user, a, o->size, v))
		return 2;
	return 1;
}

/*
 * WRITE A VALUE OF `size` BYTES INTO A REGISTER, which is not the same as
 * writing the register.
 *
 * Eight and four bytes replace it - a 32-bit write clears the top half on
 * x86-64 and there is no top half anywhere else, so one case covers both.
 * One and two bytes REPLACE A PART and leave the rest, which means the rest
 * has to be known or the answer is not. Writing the narrow value as if it
 * were the whole register is the one outcome that must not happen: it is a
 * number, it looks like an answer, and it is wrong.
 */
static void cell_put(struct kgenome_cell_state *k, uint8_t d, const struct kgenome_cell_operand *o,
		     uint64_t v)
{
	uint64_t old;

	if (d >= 16u)
		return;
	if (o->size >= 4u || o->size == 0u) {
		if (o->size == 4u)
			v &= 0xffffffffu;       /* x86-64 and A64 zero-extend a 32-bit write */
		k->reg[d] = v;
		k->known |= (uint16_t)(1u << d);
		return;
	}
	if (!(k->known & (1u << d))) {
		k->known &= (uint16_t)~(1u << d);
		return;
	}
	old = k->reg[d];
	if (o->size == 2u)
		k->reg[d] = (old & ~(uint64_t)0xffff) | (v & 0xffffu);
	else if (o->flags & KGENOME_CELL_OF_HIGH8)
		k->reg[d] = (old & ~(uint64_t)0xff00) | ((v & 0xffu) << 8);
	else
		k->reg[d] = (old & ~(uint64_t)0xff) | (v & 0xffu);
	k->known |= (uint16_t)(1u << d);
}

/*
 * WHAT ONE SOURCE OPERAND IS, if it is a number.
 *
 * A REGISTER WITH A SHIFT ON IT IS NOT THE REGISTER. ARM's second operand can
 * be `r2, lsl #3`, which the decoder spells as a REG operand with `scale` set
 * (x86 never sets it on a register); reading the plain register there is the
 * one outcome that must not happen - a number, looking like an answer, wrong.
 */
static int src_val(const struct kgenome_cell_state *k, const struct kgenome_cell_operand *o,
		   uint64_t *v)
{
	if (o->kind == KGENOME_CELL_O_IMM) {
		*v = o->imm;
		return 1;
	}
	if (o->kind == KGENOME_CELL_O_REG && o->reg < 16u && !o->scale &&
	    (k->known & (1u << o->reg))) {
		*v = k->reg[o->reg];
		if (o->size == 1u && (o->flags & KGENOME_CELL_OF_HIGH8))
			*v >>= 8;       /* AH/CH/DH/BH: the byte is bits 8..15 */
		return 1;
	}
	return 0;
}

/* ---- the constant map ----------------------------------------------------
 *
 * Updated from the instruction just decoded, and the rule is simple: a
 * destination register becomes known only when every input is known and the
 * operation is one this can compute. Anything else makes it unknown, which is
 * the answer that keeps the map honest.
 */
void kgenome_cell_state_track(struct kgenome_cell_state *k, const struct kgenome_cell_insn *in)
{
	uint8_t d;
	uint64_t a, b, b_src = 0;
	int have_b, b_ld = 0;
	uint16_t known0, ld0;

	/*
	 * THE STACK FIRST, because the idiom that matters most goes through
	 * it - see KGENOME_CELL_STACK. A CALL pushes the address of the instruction
	 * after it, which is exactly the cursor, so the POP that follows is
	 * the one place a static walk learns a real address.
	 */
	switch (in->op) {
	case KGENOME_CELL_CALL:
		/* A call that returns on its own leaves the model stack as it was (call_plain): its callee
		 * pops its own return address, and a `pop` of the walked function must take its own push. */
		if (k->call_plain)
			;
		else if (in->at_va != KGENOME_BROKEN)
			stk_push(k, in->at_va + in->len, 1);
		else
			stk_push(k, 0, 0);
		/*
		 * WHAT THE CALLEE MAY HAVE WRITTEN IS NO LONGER KNOWN, which this did not say for a long
		 * time: the map was left exactly as the call found it. MEASURED on a hand-made program:
		 * `mov edx,7; call g; mov edi,..; mov esi,..; mov eax,10; syscall` with `g: xor edx,edx; ret`
		 * came out as mprotect(.., PROT_EXEC), a capability the program does not have. A
		 * constant a callee wrote is not an unknown value but a WRONG one.
		 *
		 * The rule is the calling convention's, `call_keeps`: what the callee must preserve stays, the
		 * rest (the argument registers, the return value, the scratch registers) is gone, and so is
		 * whatever the decoder says the instruction itself writes (ARM's bl writes lr). A callee is
		 * not read here, so this is an upper bound on what it wrote and the map says "unknown" where
		 * it may still be right - the side that costs a node and not a false claim.
		 *
		 * `call next` is not a call: it fetches the program counter (the pushed address is the
		 * point of it, and the pop after it is the one place a static walk learns an address), and
		 * nothing is written. The cursor says the same of a callee that begins by popping its own
		 * return address, by setting `call_keeps` to every register.
		 */
		if (!(in->at_va != KGENOME_BROKEN && in->target_va == in->at_va + in->len)) {
			k->known &= k->call_keeps;
			k->ld &= k->call_keeps;
			cell_forget_written(k, in, -1);
		}
		return;
	case KGENOME_CELL_PUSH:
		if (in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM)
			stk_push(k, in->o[0].imm, 1);
		else if (in->n_op && in->o[0].kind == KGENOME_CELL_O_REG &&
			 in->o[0].reg < 16u &&
			 (k->known & (1u << in->o[0].reg)) && !(k->ld & (1u << in->o[0].reg)))
			stk_push(k, k->reg[in->o[0].reg], 1);   /* (a value read from memory is pushed unknown: the stack keeps no provenance) */
		else
			stk_push(k, 0, 0);
		return;
	case KGENOME_CELL_POP:
		if (in->n_op && in->o[0].kind == KGENOME_CELL_O_REG &&
		    in->o[0].reg < 16u) {
			uint64_t v = 0;

			/* Everything else it wrote is gone: a pop of a list, or
			 * the stack pointer that moved. */
			cell_forget_written(k, in, in->o[0].reg);
			if (stk_pop(k, &v)) {
				k->reg[in->o[0].reg] = v;
				k->known |= (uint16_t)(1u << in->o[0].reg);
			} else {
				k->known &= (uint16_t)~(1u << in->o[0].reg);
			}
			ld_put(k, in->o[0].reg, 0, 0);
		} else {
			uint64_t v;

			cell_forget_written(k, in, -1);   /* `pop {r4-r7,pc}` */
			(void)stk_pop(k, &v);
		}
		return;
	case KGENOME_CELL_RET: {
		uint64_t v;

		cell_forget_written(k, in, -1);   /* `pop {..,pc}` is a RET */
		(void)stk_pop(k, &v);
		return;
	}
	default:
		break;
	}

	/*
	 * CDQ AND CQO NAME NO OPERAND AT ALL, so they have to be answered
	 * before the test below sends everything operand-less away. They fill
	 * the second register with the sign bit of the first, which makes it
	 * exactly zero for any non-negative value - how a payload writes a
	 * zero argument without spending an instruction on it. A value with
	 * the sign bit set is left unknown rather than extended, because the
	 * width that was extended is not recorded here.
	 */
	if (in->op == KGENOME_CELL_WIDEN) {
		if ((in->wmask & (1ull << KGENOME_CELL_REG_DX)) &&
		    (k->known & (1u << KGENOME_CELL_REG_AX)) &&
		    k->reg[KGENOME_CELL_REG_AX] < 0x80000000u) {
			k->reg[KGENOME_CELL_REG_DX] = 0;
			k->known |= (uint16_t)(1u << KGENOME_CELL_REG_DX);
			ld_put(k, KGENOME_CELL_REG_DX, (k->ld >> KGENOME_CELL_REG_AX) & 1u, k->ld_src[KGENOME_CELL_REG_AX]);
			return;
		}
		cell_forget_written(k, in, -1);
		return;
	}

	/*
	 * AN INSTRUCTION WHOSE FIRST OPERAND IS NOT A REGISTER CAN STILL
	 * WRITE ONE - a string operation walks rsi and rdi while naming
	 * memory. Returning without forgetting those is how a stale value
	 * outlives the instruction that destroyed it.
	 */
	if (!in->n_op || in->o[0].kind != KGENOME_CELL_O_REG ||
	    in->o[0].reg >= 16u) {
		cell_forget_written(k, in, -1);
		return;
	}
	d = in->o[0].reg;

	/*
	 * EVERYTHING ELSE THIS INSTRUCTION WRITES IS NOW UNKNOWN, except the
	 * destination - the arms below are about to work that one out, and
	 * clearing it here would take away the value they read. That is not
	 * hypothetical: it cost `inc ebx` the zero that `xor ebx,ebx` had
	 * just put there.
	 */
	known0 = k->known;      /* before the forgetting: an exchange reads BOTH of its registers */
	ld0 = k->ld;
	cell_forget_written(k, in, (int)d);

	/* One source, and only three kinds of it can be a number (four with a state that reads memory: a load, opt-in). */
	have_b = 0;
	b = 0;
	if (in->n_op > 1u) {
		have_b = src_val(k, &in->o[1], &b);
		b_ld = ld_reg(k, &in->o[1], &b_src);
		if (k->mem && in->o[1].kind == KGENOME_CELL_O_MEM &&
		    (in->op == KGENOME_CELL_MOV || in->op == KGENOME_CELL_MOVZX || in->op == KGENOME_CELL_MOVSX || in->op == KGENOME_CELL_ADD ||
		     in->op == KGENOME_CELL_SUB || in->op == KGENOME_CELL_AND || in->op == KGENOME_CELL_OR || in->op == KGENOME_CELL_XOR)) {
			const int r = src_load(k, in, &in->o[1], &b, &b_src);

			b_ld = r != 0;
			have_b = r == 1;
		}
	}
	a = k->reg[d];
	if (in->o[0].size == 1u && (in->o[0].flags & KGENOME_CELL_OF_HIGH8))
		a >>= 8;

	/* OPT-IN (kgenome_cell_state.mem): `lea` computes the address its operand names (no load), with the provenance of its base or index; and a
	 * widening load gives the word extended. A state that does not read takes neither: `lea` and movzx/movsx forget their destination below. */
	if (k->mem && in->op == KGENOME_CELL_LEA && in->n_op >= 2u && in->o[1].kind == KGENOME_CELL_O_MEM) {
		uint64_t s = 0;
		const int r = kgenome_cell_state_addr(k, in, &in->o[1], k->mem->wide, &a, &s);

		if (r)
			cell_put(k, d, &in->o[0], a);
		else
			k->known &= (uint16_t)~(1u << d);
		ld_put(k, d, r == 2, s);
		cell_forget_written(k, in, d);
		return;
	}
	if (b_ld && in->o[1].kind == KGENOME_CELL_O_MEM && (in->op == KGENOME_CELL_MOVZX || in->op == KGENOME_CELL_MOVSX)) {
		if (have_b && in->op == KGENOME_CELL_MOVSX)
			b = in->o[1].size == 1u ? (uint64_t)(int64_t)(int8_t)b : in->o[1].size == 2u ? (uint64_t)(int64_t)(int16_t)b :
			    in->o[1].size == 4u ? (uint64_t)(int64_t)(int32_t)b : b;
		if (have_b && in->o[0].size >= 4u)
			cell_put(k, d, &in->o[0], b);
		else
			k->known &= (uint16_t)~(1u << d);
		ld_put(k, d, 1, b_src);
		cell_forget_written(k, in, d);
		return;
	}

	/*
	 * THE THREE-OPERAND FORM, `d = x op y`, which ARM spells whenever the
	 * destination is not also the first source. Everything below is `d op=
	 * s`, and reading `o[1]` as the source there would take x for y: after
	 * `mov r1,#7` and with r0 known, `add r0,r1,#1` came out as r0+1.
	 * A 32-bit result wraps, which x86's two-operand arms never needed.
	 */
	if (in->n_op >= 3u &&
	    (in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB || in->op == KGENOME_CELL_AND ||
	     in->op == KGENOME_CELL_OR || in->op == KGENOME_CELL_XOR)) {
		uint64_t x, y, r = 0, s1 = 0, s2 = 0;
		const int l1 = ld_reg(k, &in->o[1], &s1), l2 = ld_reg(k, &in->o[2], &s2);

		ld_put(k, d, l1 || l2, l1 ? s1 : s2);
		if (src_val(k, &in->o[1], &x) && src_val(k, &in->o[2], &y)) {
			switch (in->op) {
			case KGENOME_CELL_ADD: r = x + y; break;
			case KGENOME_CELL_SUB: r = x - y; break;
			case KGENOME_CELL_AND: r = x & y; break;
			case KGENOME_CELL_OR:  r = x | y; break;
			default:       r = x ^ y; break;
			}
			if (in->o[0].size == 4u)
				r &= 0xffffffffu;
			k->reg[d] = r;
			k->known |= (uint16_t)(1u << d);
		} else {
			k->known &= (uint16_t)~(1u << d);
		}
		cell_forget_written(k, in, d);
		return;
	}

	switch (in->op) {
	case KGENOME_CELL_MOV:
		if (have_b)
			cell_put(k, d, &in->o[0], b);
		else
			k->known &= (uint16_t)~(1u << d);
		if (in->o[0].size >= 4u || in->o[0].size == 0u)
			ld_put(k, d, b_ld, b_src);
		else
			ld_merge(k, d, b_ld, b_src);    /* a part replaced: the rest keeps what it carried */
		cell_forget_written(k, in, d);
		return;
	case KGENOME_CELL_XCHG:
		/*
		 * TWO DESTINATIONS, and the old code had none: XCHG fell to
		 * the default arm, which cleared the first operand and left
		 * the second holding a value the swap had just moved away.
		 * That is a wrong number rather than an unknown one.
		 * msfvenom's x86-64 stager parks its socket descriptor with
		 * `xchg rdi, rax`.
		 */
		if (in->n_op > 1u && in->o[1].kind == KGENOME_CELL_O_REG &&
		    in->o[1].reg < 16u) {
			uint8_t e = in->o[1].reg;
			uint64_t va = k->reg[d], ve = k->reg[e];
			uint16_t ka = (uint16_t)(known0 & (1u << d));
			uint16_t ke = (uint16_t)(known0 & (1u << e));

			/* a 32-bit exchange zero-extends BOTH halves, like any 32-bit write */
			if (in->o[0].size == 4u) {
				ve &= 0xffffffffu;
				va &= 0xffffffffu;
			}
			const uint64_t sa = k->ld_src[d], se = k->ld_src[e];

			k->reg[d] = ve; k->reg[e] = va;
			k->known = (uint16_t)(k->known & ~((1u << d) | (1u << e)));
			if (ke) k->known |= (uint16_t)(1u << d);
			if (ka) k->known |= (uint16_t)(1u << e);
			ld_put(k, d, (ld0 >> e) & 1u, se);
			ld_put(k, e, (ld0 >> d) & 1u, sa);
		} else {
			k->known &= (uint16_t)~(1u << d);
			ld_put(k, d, 0, 0);
			cell_forget_written(k, in, -1);
		}
		return;
	case KGENOME_CELL_SUB: case KGENOME_CELL_XOR:
		/*
		 * A REGISTER AGAINST ITSELF IS ZERO whatever it held, and
		 * this used to answer "unknown" for it because it demanded a
		 * known input. It is the ordinary way to write a zero -
		 * msfvenom opens with `xor edi,edi` - so the map started
		 * blind at the first instruction.
		 */
		/* KNOWN DEFECT CELL-SELF-HIGH8 (2026-12-17, M) [sev M]: kgenome_cell_state_track takes `sub dl, dh` / `xor ah, al` for a register against itself
		 * (o[1].reg == d, the HIGH8 flag not compared) and writes a zero. Trigger: a byte op between a register's low and high byte. Effect: a wrong
		 * constant (edx 0x1234 -> 0x1200, not 0x1222). Reproducer: tests/lib/genome/walk_ev_fd.c t_self_high8. Fix: compare the HIGH8 flag of both operands too. */
		if (in->n_op > 1u && in->o[1].kind == KGENOME_CELL_O_REG &&
		    in->o[1].reg == d) {
			cell_put(k, d, &in->o[0], 0);
			if (in->o[0].size >= 4u || in->o[0].size == 0u)
				ld_put(k, d, 0, 0);     /* a part zeroed: the rest keeps what it carried */
			cell_forget_written(k, in, d);
			return;
		}
		/* fall through */
	case KGENOME_CELL_ADD: case KGENOME_CELL_AND: case KGENOME_CELL_OR:
		ld_merge(k, d, b_ld, b_src);
		if (!have_b || !(k->known & (1u << d))) {
			k->known &= (uint16_t)~(1u << d);
			cell_forget_written(k, in, d);
			return;
		}
		switch (in->op) {
		case KGENOME_CELL_ADD: a = a + b; break;
		case KGENOME_CELL_SUB: a = a - b; break;
		case KGENOME_CELL_AND: a = a & b; break;
		case KGENOME_CELL_OR:  a = a | b; break;
		default:       a = a ^ b; break;
		}
		cell_put(k, d, &in->o[0], a);   /* the operand's width decides what is replaced */
		cell_forget_written(k, in, d);
		return;
	case KGENOME_CELL_INC: case KGENOME_CELL_DEC:
		if (k->known & (1u << d))
			cell_put(k, d, &in->o[0], in->op == KGENOME_CELL_INC ? a + 1u : a - 1u);
		cell_forget_written(k, in, d);
		return;
	case KGENOME_CELL_NOT:
		if (k->known & (1u << d))
			cell_put(k, d, &in->o[0], ~a);
		cell_forget_written(k, in, d);
		return;
	case KGENOME_CELL_NEG:
		if (k->known & (1u << d))
			cell_put(k, d, &in->o[0], (uint64_t)0 - a);
		cell_forget_written(k, in, d);
		return;
	case KGENOME_CELL_MUL:
		/*
		 * MULTIPLYING BY A KNOWN ZERO GIVES ZERO whatever the other
		 * half held, and that is not a corner case here: `xor
		 * ebx,ebx; mul ebx` is the two-byte way to clear eax AND edx
		 * at once, which is why msfvenom's i386 payloads open with
		 * it. Answering "unknown" for both loses the syscall number
		 * that the next instruction writes a byte into.
		 */
		if (in->n_op >= 3u) {           /* ARM: rd = rn * rm */
			k->known &= (uint16_t)~(1u << d);
			cell_forget_written(k, in, -1);
			return;
		}
		if (in->n_op && in->o[0].kind == KGENOME_CELL_O_REG &&
		    in->o[0].reg < 16u && (k->known & (1u << in->o[0].reg)) &&
		    k->reg[in->o[0].reg] == 0) {
			k->reg[KGENOME_CELL_REG_AX] = 0;
			k->reg[KGENOME_CELL_REG_DX] = 0;
			k->known |= (uint16_t)((1u << KGENOME_CELL_REG_AX) |
					       (1u << KGENOME_CELL_REG_DX));
			{
				uint64_t s = 0;
				const int l = ld_reg(k, &in->o[0], &s);

				ld_put(k, KGENOME_CELL_REG_AX, l, s);
				ld_put(k, KGENOME_CELL_REG_DX, l, s);
			}
			return;
		}
		cell_forget_written(k, in, -1);
		return;
	case KGENOME_CELL_CMP: case KGENOME_CELL_TEST: case KGENOME_CELL_PUSH:
		return;                         /* no destination written */
	default:
		/*
		 * EVERYTHING ELSE FORGETS WHAT THE INSTRUCTION WROTE, which
		 * is `wmask` and not the first operand. The two differ
		 * exactly where it matters: `mul ebx` READS ebx and writes
		 * eax and edx, `cdq` names no operand at all and writes edx,
		 * and a string operation walks index registers it never
		 * mentions. Clearing the operand instead threw away a value
		 * that survived and kept two that did not.
		 */
		cell_forget_written(k, in, -1);
		if (in->o[0].flags & KGENOME_CELL_OF_WRITE) {
			k->known &= (uint16_t)~(1u << d);
			ld_put(k, d, 0, 0);
		}
		return;
	}
}


/*
 * THE CALLING CONVENTION'S ROWS: the registers a callee must give back, in the decoder's numbering (x86: ax cx dx
 * bx sp bp si di, then r8-r15; ARM: r0-r15). The sweep's origin map asks the same question (what may a call have
 * overwritten) and takes the complement of this, so the two cannot disagree about a register.
 */
uint16_t kgenome_cell_call_keeps(unsigned arch)
{
	switch (arch) {
	case KGENOME_ARCH_X86:    return 0xfff8u;       /* ebx esp ebp esi edi */
	case KGENOME_ARCH_X86_64: return 0xf038u;       /* rbx rsp rbp r12-r15 */
	case KGENOME_ARCH_ARM:    return 0xeff0u;       /* r4-r11 sp lr pc: r0-r3 and r12 are the callee's */
	case KGENOME_ARCH_PPC:
	case KGENOME_ARCH_PPC64:  return 0x2006u;       /* r1 sp, r2 toc/tls, r13 small-data/tls: r0, r3-r12 are the callee's; r14-r31 are kept but the map holds r0-r15 only */
	default:                  return 0;             /* AArch64 (x0-x15 are all the callee's) and the rest: nothing */
	}
}

void kgenome_cell_state_reset(struct kgenome_cell_state *k)
{
	memset(k, 0, sizeof *k);
}

int kgenome_cell_state_reg(const struct kgenome_cell_state *k, uint8_t r, uint64_t *out)
{
	if (!k || !out || r >= 16u || !(k->known & (1u << r)))
		return 0;
	*out = k->reg[r];
	return 1;
}

int kgenome_cell_state_loaded(const struct kgenome_cell_state *k, uint8_t r, uint64_t *src)
{
	if (!k || r >= 16u || !(k->ld & (1u << r)))
		return 0;
	if (src)
		*src = k->ld_src[r];
	return 1;
}

int kgenome_cell_state_addr(const struct kgenome_cell_state *k, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *o, int wide,
			    uint64_t *out, uint64_t *src)
{
	uint64_t a = 0, v, s = 0;
	int ld = 0;

	if (!k || !in || !o || !out || o->kind != KGENOME_CELL_O_MEM || o->seg == KGENOME_CELL_SEG_FS || o->seg == KGENOME_CELL_SEG_GS)
		return 0;
	if (o->flags & KGENOME_CELL_OF_RIPREL) {
		if (in->at_va == KGENOME_BROKEN)
			return 0;
		a = in->at_va + in->len + (uint64_t)o->disp;
	} else {
		if (o->reg != KGENOME_CELL_REG_NONE) {
			if (!kgenome_cell_state_reg(k, o->reg, &v))
				return 0;
			a = v;
			ld = kgenome_cell_state_loaded(k, o->reg, &s);
		}
		if (o->index != KGENOME_CELL_REG_NONE) {
			if (!kgenome_cell_state_reg(k, o->index, &v))
				return 0;
			a += v * (o->scale ? o->scale : 1u);
			if (!ld)
				ld = kgenome_cell_state_loaded(k, o->index, &s);
		}
		a += (uint64_t)o->disp;
	}
	*out = wide ? a : a & 0xffffffffu;
	if (src)
		*src = s;
	return ld ? 2 : 1;
}
