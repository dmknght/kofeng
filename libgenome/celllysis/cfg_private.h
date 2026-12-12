/*
 * cfg_private.h - what the parts of the cfg family share (cfg_build.c, cfg_isa.c, cfg_sign.c, cfg_anchor.c,
 * cfg_view.c). Not installed, not part of the surface.
 */
#ifndef KGENOME_CFG_PRIVATE_H
#define KGENOME_CFG_PRIVATE_H

#include <stdlib.h>
#include <string.h>

#include "cfg.h"

/* ---- the ISA table (cfg_isa.c) ---- */

/* What one instruction does to the control flow. */
enum kgenome_cfg_x {
	KGENOME_CFG_X_NONE = 0,         /* nothing: it does not end a block */
	KGENOME_CFG_X_BR_COND,          /* a conditional branch with a target (an exit when the target is not local) */
	KGENOME_CFG_X_BR_JUMP,          /* an unconditional jump with a target (an exit when the target is not local) */
	KGENOME_CFG_X_EXIT,             /* ends the function's flow: ret, iret, trap, indirect or far jump */
	KGENOME_CFG_X_COND_EXIT         /* leaves the function only when a condition holds: the fall-through stays */
};

/* One row per architecture. See cfg_isa.c for what each member means and for the measurement behind it. */
struct kgenome_cfg_isa {
	uint8_t arch;                   /* the enum kgenome_arch value the row is for */
	uint8_t delay_slots;            /* instructions that run after a branch and belong to its block */
	uint8_t predicated;             /* a ret / indirect jump carries a condition in `cond` (ARM) */
	uint8_t always_cond;            /* value of `cond` that means "always" for a predicated instruction */
	uint8_t jcc_always_lo, jcc_always_hi;   /* values of `cond` that make a JCC unconditional (0xff: none) */
	uint8_t int_syscall;            /* `int N` with N = this is a syscall (x86: 0x80); 0 none */
	uint8_t align;                  /* an instruction of the row starts on a multiple of this (F3, 2026-12-07): see cfg_isa.c */
	uint8_t interwork;              /* ARM: bit 0 of a place names the other instruction set (Thumb), see cfg_isa.c */
};

const struct kgenome_cfg_isa *kgenome_cfg_isa_of(unsigned arch);
/* Whether an instruction of the row may start at file offset `off`: KGENOME_CFG_OBJ_W_NONE, KGENOME_CFG_OBJ_W_ALIGN (off a multiple of `align`), or
 * KGENOME_CFG_OBJ_W_ISA (the interworking bit names the other instruction set). The one alignment rule; the block layer asks it for every place it enters. */
enum kgenome_cfg_obj_why kgenome_cfg_isa_place(const struct kgenome_cfg_isa *isa, uint64_t off);

/* Cheap filter for the build loop: can this op class change the flow at all? */
static inline int kgenome_cfg_op_is_flow(unsigned op)
{
	return op == KGENOME_CELL_JMP || op == KGENOME_CELL_JCC || op == KGENOME_CELL_LOOP ||
	       op == KGENOME_CELL_RET || op == KGENOME_CELL_IRET || op == KGENOME_CELL_UD;
}

/*
 * The class of one instruction. `be`/`bytes`/`n`/`degraded` are unused since CS-4 (fixed, 2026-11-05: MIPS was
 * the only row that ever read the object bytes, and now reads the decoded `cond`/operands instead) - kept in the
 * signature so it need not change again for every caller and test the day another architecture's decoder leaves
 * something out that only the bytes can supply.
 */
enum kgenome_cfg_x kgenome_cfg_isa_class(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, int be,
					 const uint8_t *bytes, uint64_t n, int *degraded);

/* FU-ARM-PAIR: is the jump `in` a CALL because the instruction right before it, `prev`, put the return address in the link register (ARMv4 has no
 * `blx rN`: uClibc built for armv4, Mirai/Gafgyt ARM call through `mov lr, pc; mov pc, rN`)? `prev` NULL: no. Read one instruction at a time the jump
 * leaves the function and the code behind it is reached by nothing. The block layer (cfg_obj.c) asks; the graph of one function (cfg_build.c) does
 * not yet, because its shape signs a function and every ARM pack's CFG hashes would move (STEP B 2 measures and moves them, TODO(owner) re-signing). */
/* Is the exit `in` a RETURN, though the decoder gives it as a jump through a register: MIPS `jr $ra` (the o32/n64 return; the decoder keeps it JMP because
 * `jr` names any register). A RET of the decoder is one by itself. The block layer asks (a return is not an unresolved indirect jump). */
int kgenome_cfg_isa_returns(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in);
/* Does the direct call `in` go into the OTHER instruction set, so its target cannot be read with the caller's decoder? ARM: `blx label` (the encoding's condition
 * field is 0b1111, the unconditional space; the target is Thumb code). The decoder gives it as a CALL like `bl` and its trace record keeps only four flag bits, so
 * the word is read back from `bytes` (`n` of them, `code_be`: the code is big-endian). Every other row: no. The block layer asks before it follows a call. */
int kgenome_cfg_isa_interworks(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n, int code_be);
int kgenome_cfg_isa_linked(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *prev, const struct kgenome_cell_insn *in);
/* Is `in` a DIRECT or indirect call by itself: a CALL of the decoder, or a branch that links (MIPS bltzal / bgezal, `bal`: cfg_isa.c). The ARM linked pair is
 * kgenome_cfg_isa_linked (it needs the instruction before). */
int kgenome_cfg_isa_call(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in);
int kgenome_cfg_isa_pc_fetch(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in);
/* The trap a compiler puts behind a call that does not return: ud2 / udf on every row, x86 `hlt` and `int3` (cfg_isa.c). */
int kgenome_cfg_isa_trap(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n);

/* WHAT AN INSTRUCTION DOES TO THE STACK POINTER, for one question: does the place a jump reaches free a frame it did not build (cfg_obj.c, block fact
 * KGENOME_CFG_OBJ_K_FREES; read by the function table's tail-jump rule, fntab_derive.c promote_jumps). A tail call leaves with the stack as its function
 * was entered, so what it reaches never frees stack before it takes some. x86 and x86-64 rows only (cfg_isa.c); every other row answers UNKNOWN, which
 * decides nothing (named limit: ARM `pop`/`ldm sp!`, AArch64 `ldp ..., [sp], #n`, MIPS `addiu sp, sp, n` are the next rows). `bytes`/`n`: the object
 * (x86 `leave` is told by its opcode byte). */
enum kgenome_cfg_sp {
	KGENOME_CFG_SP_NONE = 0,                /* does not move it (a call: its callee gives back what it takes) */
	KGENOME_CFG_SP_RAISE,                   /* frees stack: pop, leave, add sp +n, lea sp [sp+n] or [bp+d], mov sp, bp */
	KGENOME_CFG_SP_LOWER,                   /* takes stack: push, sub sp +n, add sp -n, and sp (alignment) */
	KGENOME_CFG_SP_UNKNOWN                  /* writes it some other way, or the row does not say */
};
enum kgenome_cfg_sp kgenome_cfg_isa_sp(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n);
/* 1 when kgenome_cfg_isa_sp answers UNKNOWN for every instruction of this ISA (all but x86): the class says nothing, so it is the same for all and a walk need not look. */
int kgenome_cfg_isa_sp_all(const struct kgenome_cfg_isa *isa);

/* Is this a syscall instruction (the SYSCALL class, or `int N` where the row says so)? Asked of every instruction twice by the builder: inline, the
 * common answer is one compare (measured: 29.4 M Ir of 245 M in the per-function cutter, deleted E19, as a call, over 1.85 M instructions). */
static inline int kgenome_cfg_isa_is_syscall(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in)
{
	if (in->op == KGENOME_CELL_SYSCALL)
		return 1;
	return in->op == KGENOME_CELL_INT && isa->int_syscall && in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == isa->int_syscall;
}

/* A call that is a node of the shape (cfg_sign.c, THE SHAPE GRAPH) and is counted by the floor (cfg_anchor.c): every call of a reachable block but a system call.
 * One test, so the signature and the floor cannot count different calls. */
static inline int kgenome_cfg_shape_call(const struct kgenome_cfg_call *c)
{
	return c->kind != KGENOME_CFG_CK_SYSCALL;
}

/* ---- the jump table of an indirect jump (cfg_switch.c): ONE reader for the function's graph (cfg_build.c) and the object's descent (cfg_obj.c) ---- */

/* An address is 8 bytes wide on these architectures (a code pointer, a jump table entry of an absolute table). */
/* KNOWN DEFECT PTRW-ARCH-1A (2026-12-07, R) [sev L]: kgenome_cfg_wide decides the pointer width from the architecture's NAME, while the object's class
 * says it (kgenome_obj_ptr_size, obj.h): an x32 or MIPS64 n32 object (64-bit ISA, 4-byte pointers) reads 8-byte table entries. One fact, several carriers (also PTRW-ARCH-1B/1C; seeds_words in diag_wrapper_reach.c reads the class itself).
 * Trigger: an ELFCLASS32 object of a 64-bit ISA. Effect: jump-table entries and code pointers read at the wrong width. Reproducer: none (read).
 * Fix: callers pass kgenome_obj_ptr_size(obj) == 8 and this goes. */
static inline int kgenome_cfg_wide(unsigned arch)
{
	return arch == KGENOME_ARCH_X86_64 || arch == KGENOME_ARCH_ARM64 || arch == KGENOME_ARCH_PPC64 || arch == KGENOME_ARCH_MIPS64;
}

/* The table an indirect jump reads: entry k is the `esize`-byte word at VA table + k * esize, sign-extended when `sext`, and the target is it plus `add`
 * (0 for an absolute table; the table's own address for a PIC table of deltas). `index` is the register that selects the entry and `ipos` where it is read;
 * `bound` the last index the code allows, when `have_bound`. */
struct kgenome_cfg_jtab {
	uint64_t table, add, bound;
	uint32_t ipos;
	uint8_t esize, sext, have_bound, index;
};

/* The table of the indirect jump in[ji], from a backward slice over in[lo, ji) (instructions in execution order, decoded once by the caller). 1: found. */
int kgenome_cfg_jtab_find(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t ji, int wide, struct kgenome_cfg_jtab *out);
/* The bound a `cmp index_reg, imm` (and its jcc) in in[lo, hi) states; `taken`: the path took that jcc. 1: found. */
int kgenome_cfg_jtab_bound_in(const struct kgenome_cell_insn *in, uint32_t lo, uint32_t hi, uint8_t index_reg, int taken, uint64_t *bound);
/* The target an entry `word` (as read, zero-extended) names. */
uint64_t kgenome_cfg_jtab_target(const struct kgenome_cfg_jtab *t, uint64_t word, int wide);

/* ---- memory and the budget (cfg_build.c) ---- */

/* (kgenome_cfg_alloc / kgenome_cfg_release, the one allocation through the caller's allocator, are in cfg.h: the frame and the signing use them too.) */
/* Would holding `bytes` exceed the call's allowance (budget->max_bytes; none or 0: no allowance)? */
int kgenome_cfg_over(const struct kgenome_budget *bud, uint64_t bytes);

/* ---- hashing (cfg_sign.c; the test oracle in tests/lib/genome/cfg_*.c spells the same function out) ---- */

static inline uint64_t kgenome_cfg_mix(uint64_t h, uint64_t v)
{
	h ^= v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2);
	h *= 0xff51afd7ed558ccdull;
	return h ^ (h >> 33);
}

/* Full avalanche of one word (the splitmix64 finalizer): every input bit changes every output bit with probability 1/2. */
static inline uint64_t kgenome_cfg_avalanche(uint64_t x)
{
	x += 0x9e3779b97f4a7c15ull;
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
	x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
	return x ^ (x >> 31);
}

/*
 * The element of a sketch for label `lab`, its `run`-th occurrence: the high 32 bits of a mix that starts at KGENOME_CFG_KEY_SEED (domain separation, cfg.h).
 *
 * THE RUN IS AVALANCHED BEFORE IT IS MIXED IN (defect S1, 2026-11-03). The bottom-k estimate (kgenome_cfg_overlap) is unbiased with variance J(1-J)/32 only
 * when the elements' keys are independent. With `run` mixed in as the small integer it is, the keys of one label were a near-arithmetic progression (correlation
 * of the keys of runs 0 and 1: 0.93) and a label that repeats n times put about 16 of its elements, not 6 (n = 183), below all the others: cmake 0x3c5510 (77
 * blocks) against doxygen 0x23f4a0 (183 blocks) gave pct 100 for an exact J of 0.42, mean |error| 0.183 and worst 0.635 against 0.059 for independent keys
 * (survey, agent-reported). Proved by tests/lib/genome/cfg_estimator.c: records, serial correlation, avalanche, estimate against the exact multiset Jaccard.
 * Not done: avalanching the label too. The labels are WL hashes or a mix of the caller's identity, and the test with consecutive small identities passes.
 * Every element changes, so a pack that holds CFG keys made by the old function does not match.
 */
static inline uint32_t kgenome_cfg_key(uint64_t lab, uint32_t run)
{
	return (uint32_t)(kgenome_cfg_mix(kgenome_cfg_mix(KGENOME_CFG_KEY_SEED, lab), kgenome_cfg_avalanche(run)) >> 32);
}

/*
 * A SPARSE DIRECTORY OF PAGES (ADV-F3, 2026-12-01): what a descent keeps a cell of for every place of the code (the byte map and its index, cfg_obj.c; the
 * bitmap of reached instruction starts, diag_wrapper_reach.c) is made a page at a time, when a place on the page is first touched, so that what is held
 * follows what is read and not the extent: a 32 MiB extent with three instructions held 6.4 MB (a byte map's directory, a bitmap of every offset, a rank
 * word for every 64 offsets). The directory is two levels: a table of one pointer per KGENOME_CFG_PDIR_N pages (so 4 GiB of 4096-place pages is a table
 * of 256 pointers), and a block of page pointers made with the first page of it; the last block holds only the pages that are left. The pages are the
 * caller's (their size and their contents); the directory says which exist. Every allocation goes through the caller's allocator (`mem`), and
 * `bytes` is what the directory itself holds, for the caller's account.
 */
#define KGENOME_CFG_PDIR_BITS 12u
#define KGENOME_CFG_PDIR_N    (1u << KGENOME_CFG_PDIR_BITS)

struct kgenome_cfg_pdir {
	void ***blk;            /* n_blk entries; a block of page pointers or NULL */
	uint64_t n_pages;
	uint64_t n_blk;
	uint64_t bytes;         /* the table and the blocks made */
};

/* The page slots of block `b` (KGENOME_CFG_PDIR_N, the last one what is left). */
static inline uint64_t kgenome_cfg_pdir_blk_n(const struct kgenome_cfg_pdir *d, uint64_t b)
{
	const uint64_t left = d->n_pages - (b << KGENOME_CFG_PDIR_BITS);

	return left < KGENOME_CFG_PDIR_N ? left : KGENOME_CFG_PDIR_N;
}

/* The table for `n_pages` pages, none made. 0 when the allocator refused it. */
static inline int kgenome_cfg_pdir_init(struct kgenome_cfg_pdir *d, uint64_t n_pages, const struct kgenome_cfg_mem *mem)
{
	d->n_pages = n_pages;
	d->n_blk = (n_pages + KGENOME_CFG_PDIR_N - 1u) >> KGENOME_CFG_PDIR_BITS;
	d->bytes = 0;
	d->blk = NULL;
	if (!d->n_blk)
		return 1;
	if (!(d->blk = kgenome_cfg_alloc(mem, (size_t)d->n_blk * sizeof *d->blk)))
		return 0;
	memset(d->blk, 0, (size_t)d->n_blk * sizeof *d->blk);
	d->bytes = d->n_blk * sizeof *d->blk;
	return 1;
}

/* The bytes the slot of page `p` would add to the directory (its block, when the block is not made yet). */
static inline uint64_t kgenome_cfg_pdir_cost(const struct kgenome_cfg_pdir *d, uint64_t p)
{
	return d->blk[p >> KGENOME_CFG_PDIR_BITS] ? 0u : kgenome_cfg_pdir_blk_n(d, p >> KGENOME_CFG_PDIR_BITS) * sizeof(void *);
}

/* Page `p`, or NULL when it is not made. */
static inline void *kgenome_cfg_pdir_get(const struct kgenome_cfg_pdir *d, uint64_t p)
{
	void **b;

	if (p >= d->n_pages)
		return NULL;    /* (no table, or past it: no page) */
	b = d->blk[p >> KGENOME_CFG_PDIR_BITS];

	return b ? b[p & (KGENOME_CFG_PDIR_N - 1u)] : NULL;
}

/* The slot of page `p`, its block made when it was not; NULL when the allocator refused the block. */
static inline void **kgenome_cfg_pdir_slot(struct kgenome_cfg_pdir *d, uint64_t p, const struct kgenome_cfg_mem *mem)
{
	void **b = d->blk[p >> KGENOME_CFG_PDIR_BITS];

	if (!b) {
		const uint64_t n = kgenome_cfg_pdir_blk_n(d, p >> KGENOME_CFG_PDIR_BITS);

		if (!(b = kgenome_cfg_alloc(mem, (size_t)n * sizeof *b)))
			return NULL;
		memset(b, 0, (size_t)n * sizeof *b);
		d->blk[p >> KGENOME_CFG_PDIR_BITS] = b;
		d->bytes += n * sizeof *b;
	}
	return &b[p & (KGENOME_CFG_PDIR_N - 1u)];
}

/* The next page made at or after `p`, or n_pages: a block not made is skipped whole. */
static inline uint64_t kgenome_cfg_pdir_next(const struct kgenome_cfg_pdir *d, uint64_t p)
{
	while (p < d->n_pages) {
		void **b = d->blk[p >> KGENOME_CFG_PDIR_BITS];

		if (!b) {
			p = ((p >> KGENOME_CFG_PDIR_BITS) + 1u) << KGENOME_CFG_PDIR_BITS;
			continue;
		}
		if (b[p & (KGENOME_CFG_PDIR_N - 1u)])
			return p;
		p++;
	}
	return d->n_pages;
}

/* Give the directory back (the pages are the caller's: give them back first, kgenome_cfg_pdir_next walks them). */
static inline void kgenome_cfg_pdir_free(struct kgenome_cfg_pdir *d, const struct kgenome_cfg_mem *mem)
{
	uint64_t b;

	if (d->blk) {
		for (b = 0; b < d->n_blk; b++)
			if (d->blk[b])
				kgenome_cfg_release(mem, d->blk[b], (size_t)kgenome_cfg_pdir_blk_n(d, b) * sizeof *d->blk[b]);
		kgenome_cfg_release(mem, d->blk, (size_t)d->n_blk * sizeof *d->blk);
	}
	memset(d, 0, sizeof *d);
}

#endif /* KGENOME_CFG_PRIVATE_H */
