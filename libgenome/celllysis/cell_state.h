/*
 * cell_state.h - what a walk over decoded code knows: register constants and a
 * small modelled stack. See cell_state.c for what it will and will not do.
 */
#ifndef KGENOME_CELL_STATE_H
#define KGENOME_CELL_STATE_H

#include <stdint.h>

struct kgenome_cell_insn;
struct kgenome_cell_operand;
struct kgenome_cell_mem;

#define KGENOME_CELL_STACK 16u

struct kgenome_cell_state {
	uint64_t reg[16];
	uint16_t known;         /* bit i: reg[i] holds a derived constant */
	/*
	 * A SMALL MODELLED STACK, and it is here for one idiom.
	 *
	 * Every position-independent decryptor finds itself the same way:
	 *
	 *     call $+5        <- pushes the address of the next instruction
	 *     pop  reg        <- and reg now holds it
	 *
	 * The pushed value is something a static walk KNOWS - it is the
	 * cursor - so refusing to model the stack throws away the one fact the
	 * whole idiom exists to produce. Measured: without this, the walk
	 * loses the register on all four Sality samples at the first pop, and
	 * a `push reg; ret` hand-over cannot be followed at all.
	 *
	 * SIXTEEN SLOTS AND NO MORE. This is not a stack a program runs on; it
	 * is the handful of values a prologue puts there before taking them
	 * back. A walk that pushes past the end simply loses the oldest, which
	 * is the same honest "unknown" every other limit here produces.
	 */
	uint64_t stk[KGENOME_CELL_STACK];
	uint16_t stk_known;     /* bit i: stk[i] is a derived constant */
	uint8_t  stk_n;
	/*
	 * THE REGISTERS A CALL THAT RETURNS LEAVES ALONE, one bit each; every other register is unknown after
	 * it (see KGENOME_CELL_CALL in kgenome_cell_state_track). Zero, which is what a reset state holds and
	 * what a caller that has no cursor over it gets, keeps nothing: the answer that needs no knowledge
	 * of the architecture. The cursor sets it before it tracks a call (kgenome_cell_call_keeps).
	 */
	uint16_t call_keeps;
	/*
	 * A CALL THAT RETURNS ON ITS OWN pushes nothing the walk keeps: the callee takes its return address
	 * off the stack itself, so the next `pop` of the function being walked is its own push's (X11).
	 * The cursor sets this to 1 before it tracks such a call; it is 0 for `call next` and for a callee
	 * that begins with `pop` (the get-pc idioms, where the pushed address is the point), and in a state
	 * no cursor works on, which pushes the return address as it always did.
	 */
	uint8_t  call_plain;
	/*
	 * A VALUE READ FROM MEMORY, OPT-IN (2026-12-17, the walk's evidence reader, diag_walk_pack.c: the fd link of E5/E6). NULL `mem`, which is what a
	 * reset state holds and what every reader but that one keeps, reads nothing: `ld` stays 0 and the map is the constant map above, bit for bit.
	 * Set, a load into a register whose address the map knows (mov, movzx, movsx, and the source of add/sub/and/or/xor) gives the register the
	 * WORD THE FILE HOLDS there (`mem->read`; unknown when no byte of the file is there, .bss), and its PROVENANCE: bit i of `ld` says reg[i] came
	 * from a word read at ld_src[i] (the value itself known only when `known` says so too). What the map computes from such a register (mov, add,
	 * sub, and, or, xor, inc, dec, not, neg, xchg, cdq, mul by zero, and `lea`, computed: an address, not a load) keeps the provenance; any other
	 * write drops it, and so does the stack: a register that carries one is pushed as unknown. The bytes
	 * are the file's, not the memory's at that moment (a relocation, a write before it): an evidence reader's approximation, never a constant
	 * for a reader that wants one, which is why it is opt-in. x86 operand addressing (kgenome_cell_state_addr).
	 */
	const struct kgenome_cell_mem *mem;
	uint16_t ld;
	uint64_t ld_src[16];
};

/* The memory a state set to read loads asks (kgenome_cell_state.mem). */
struct kgenome_cell_mem {
	/* The `size`-byte (1, 2, 4, 8) little-endian word the file holds at address `va` into *out: 1, or 0 when the whole word is not in the file. */
	int  (*read)(void *user, uint64_t va, unsigned size, uint64_t *out);
	void *user;
	int   wide;     /* x86-64: an address is 64 bits; else it wraps at 32 */
};

void kgenome_cell_state_reset(struct kgenome_cell_state *k);
int  kgenome_cell_state_reg(const struct kgenome_cell_state *k, uint8_t r, uint64_t *out);
int  kgenome_cell_state_stack_top(const struct kgenome_cell_state *k, uint64_t *out);
/*
 * The registers a call that returns leaves alone, by the calling convention of the architecture: the callee-saved
 * registers of the System V ABIs (x86-64, i386 - cdecl, stdcall and fastcall keep the same four - and the
 * AArch32 ABI). A Windows x64 callee keeps rsi and rdi as well, which this treats as the callee's: the safe
 * side. Every architecture without a row, and AArch64 (whose tracked registers x0-x15 are all the callee's),
 * keeps nothing. A callee that breaks its ABI (hand-written code, the i386 get-pc thunks) is not covered: the
 * same limit the sweep's origin map states for its callees.
 */
uint16_t kgenome_cell_call_keeps(unsigned arch);
/*
 * THE ADDRESS A MEMORY OPERAND NAMES, from what the map holds (x86): rip-relative (needs in->at_va), absolute, or base (+ index * scale) + disp.
 * fs:/gs: are thread data and name no address of the image. `wide` 0 wraps it at 32 bits. 0: not known; 1: known from constants; 2: known and a base
 * or index register carries a value read from memory (opt-in, kgenome_cell_state.mem), whose read address is *src (the base's before the index's).
 */
int  kgenome_cell_state_addr(const struct kgenome_cell_state *k, const struct kgenome_cell_insn *in, const struct kgenome_cell_operand *o, int wide,
			     uint64_t *out, uint64_t *src);
/* 1 when register r carries a value read from memory (opt-in), with the address it was read at in *src; its value may be unknown. */
int  kgenome_cell_state_loaded(const struct kgenome_cell_state *k, uint8_t r, uint64_t *src);
/* Apply one decoded instruction to the map. */
void kgenome_cell_state_track(struct kgenome_cell_state *k, const struct kgenome_cell_insn *in);

#endif /* KGENOME_CELL_STATE_H */
