/*
 * cfg_isa.c - THE ONE TABLE of what a branch does, per architecture. Nothing else in the cfg family (and, since
 * the lineage solver builds its blocks here, nothing in the lineage either) asks an architecture a question
 * about control flow; a new architecture is a new row and, when its decoder leaves something out, a comment here.
 *
 * WHAT A ROW SAYS, each member a measurement or a fact of the ISA and not a taste:
 *
 *   delay_slots     MIPS: the instruction after a branch runs on both paths and is part of the branch's block
 *                   (the survey: without it the block after a branch starts at its slot and every MIPS graph is
 *                   wrong; measured with -n delay in the survey harness).
 *   predicated      ARM: any instruction carries a condition, and a `bx lr`, `mov pc, lr`, `ldm {.., pc}` or
 *                   `ldr pc` that is conditional is a CONDITIONAL exit: the fall-through stays an edge. The
 *                   decoder writes the condition code (14 = always) into `cond` for every ARM instruction.
 *                   1914 conditional returns in the survey set (Mirai ARM).
 *   (PowerPC uses `predicated` with always_cond 0: see its row.)
 *   jcc_always      AArch64 `b.cond` with condition 14 (al) or 15 (nv) is an unconditional jump. The decoder
 *                   puts the condition code of `b.cond` into `cond` and bit 24 (0/1) for cbz/tbz, so 14 and 15
 *                   can only be a `b.cond`.
 *   (MIPS/MIPS64 used to read the instruction word back out of the object bytes here, because the decoder gave a
 *   branch no registers and no condition (CS-4, fixed 2026-11-05): decode_mips.c now fills `cond` (MIPS_COND_*,
 *   decode_mips.c - ten values, kept to 4 bits so the walk's packed trace still holds a MIPS branch, trace_arch.c)
 *   and the compared registers for every MIPS branch, so mips_branch_class() below reads the decoded instruction -
 *   `b` is `beq(l) r,r`, `bgez $0` is a jump, `bltzal`/`bgezal`/their likely forms are calls that write ra, not
 *   branches - and never touches `bytes`/`be`/`n`/`degraded`, which no row still needs.)
 *   int_syscall     x86: `int 0x80` is the i386 system call.
 *   align           the bytes an instruction starts on: A32, AArch64, MIPS32/64 and PPC32/64 4, x86 1 (any byte). A place off it is no start of
 *                   this ISA (kgenome_cfg_isa_place, asked by the block layer for every seed, target and code pointer it enters: F3 ADV-ALIGN,
 *                   2026-12-07). Measured: on 200 MIPS ELF a data word naming text+1 (0x8fe9) was read first, its instructions claimed the bytes
 *                   of the real path, which then stopped on the overlap (.dynsym FUNC starts found 2054 -> 1921 of 6473 once F2 gave MIPS loads
 *                   their operands). The test is on the FILE OFFSET: a loadable segment's offset and address agree modulo the page, so they
 *                   agree modulo 4; an ET_REL's offsets are its addresses. Thumb (2-byte instructions) has no row: the arch value has no
 *                   Thumb and the block layer decodes A32 only (NOT HANDLED below); a Thumb row would carry 2.
 *   interwork       ARM: bit 0 of an address names Thumb code (the interworking bit of bx/blx and of a Thumb symbol's value, AAELF), so an
 *                   odd place is the OTHER instruction set (KGENOME_CFG_OBJ_W_ISA), not a misaligned A32 one; was the walk's seed rule T1-D4
 *                   (diag_wrapper_reach.c seed_add), now this row's.
 *
 * THE EXIT RULES, the same for every row (the survey's terminator classes, cfg_decision.md):
 *   local JCC / LOOP              conditional branch: target and fall-through
 *   JCC / LOOP out of the extent  not a terminator at all: the exit is dropped, the block goes on (a conditional
 *                                 tail call; measured as "FALL")
 *   local JMP                     jump: target only
 *   indirect or far JMP, RET, IRET, UD
 *                                 exit; conditional on a predicated row = a conditional exit
 *   JMP out of the extent         exit (a tail call)
 *   CALL, rep, cmov, setcc, int   no rule
 * NOT HANDLED, said here so nobody reads silence as coverage: Thumb (the architecture value has no Thumb, the
 * caller decodes it; the block layer asks kgenome_cfg_isa_interworks to leave an ARM `blx label` unread, and kgenome_cfg_isa_place an odd place), noreturn calls in the graph of ONE function
 * (cfg_build.c: a block goes on after `call exit`; the block layer, cfg_obj.c, proves them over the object from what it read, no name list), a switch's indirect jump (an exit: the
 * code reached only through its table is unreachable and is not part of the signature), the FP condition-code
 * NUMBER a COP1 BC branch tests (cc, decode_mips.c: this engine does not track FP flag values to resolve it,
 * only that a BC branch exists and whether it is a likely form).
 */
#include <stddef.h>

#include "cfg_private.h"

#define NA 0xffu

static const struct kgenome_cfg_isa g_isa[] = {
	{ .arch = KGENOME_ARCH_X86,    .jcc_always_lo = NA, .jcc_always_hi = NA, .int_syscall = 0x80, .align = 1 },
	{ .arch = KGENOME_ARCH_X86_64, .jcc_always_lo = NA, .jcc_always_hi = NA, .align = 1 },
	{ .arch = KGENOME_ARCH_ARM,    .jcc_always_lo = NA, .jcc_always_hi = NA, .predicated = 1, .always_cond = 14, .align = 4, .interwork = 1 },
	{ .arch = KGENOME_ARCH_ARM64,  .jcc_always_lo = 14, .jcc_always_hi = 15, .align = 4 },
	/* PowerPC: no delay slot. `cond` is 0 for a branch whose BO says "always" and 1 for any condition, so a conditional
	 * blr / bctr (the only conditional indirect exits) is a conditional exit, as a predicated ARM return is. A `bc` that is
	 * "always" is already classed JMP by the decoder, so jcc_always is unused. */
	{ .arch = KGENOME_ARCH_PPC,    .jcc_always_lo = NA, .jcc_always_hi = NA, .predicated = 1, .always_cond = 0, .align = 4 },
	{ .arch = KGENOME_ARCH_PPC64,  .jcc_always_lo = NA, .jcc_always_hi = NA, .predicated = 1, .always_cond = 0, .align = 4 },
	{ .arch = KGENOME_ARCH_MIPS,   .jcc_always_lo = NA, .jcc_always_hi = NA, .delay_slots = 1, .align = 4 },
	{ .arch = KGENOME_ARCH_MIPS64, .jcc_always_lo = NA, .jcc_always_hi = NA, .delay_slots = 1, .align = 4 },
};

const struct kgenome_cfg_isa *kgenome_cfg_isa_of(unsigned arch)
{
	size_t i;

	for (i = 0; i < sizeof g_isa / sizeof *g_isa; i++)
		if (g_isa[i].arch == arch)
			return &g_isa[i];
	return NULL;
}

/* See cfg_private.h and `align` / `interwork` above. */
enum kgenome_cfg_obj_why kgenome_cfg_isa_place(const struct kgenome_cfg_isa *isa, uint64_t off)
{
	if (isa->interwork && (off & 1u))
		return KGENOME_CFG_OBJ_W_ISA;
	return isa->align > 1u && off % isa->align ? KGENOME_CFG_OBJ_W_ALIGN : KGENOME_CFG_OBJ_W_NONE;
}

/*
 * CS-4 (fixed): a MIPS branch's `cond` (decode_mips.c's MIPS_COND_*) names exactly which comparison this is -
 * 0 bltz, 1 bgez, 2 bltzal, 3 bgezal, 4 beq, 5 bne, 6 blez, 7 bgtz, 8 bc1f, 9 bc1t - ten values kept to 4 bits
 * (the walk's packed trace record gives up the day `cond` needs more, trace_arch.c, measured) by leaving the
 * "likely" bit out of it: it is CL-3's KGENOME_CELL_F_ANNUL, which this switch does not need to read at all
 * (whether a branch is local and resolved, a call, or carries its own "always" shape is the same question for
 * the plain and the likely form of it).
 */
static enum kgenome_cfg_x mips_branch_class(const struct kgenome_cell_insn *in)
{
	switch (in->cond) {
	case 2: case 3:                                        /* bltzal/bgezal(l): a call that writes ra (kgenome_cfg_isa_call) */
		return KGENOME_CFG_X_NONE;
	case 1:                                                 /* bgez $0: always */
		return in->o[1].reg == 0u ? KGENOME_CFG_X_BR_JUMP : KGENOME_CFG_X_BR_COND;
	case 4:                                                 /* beq(l) r,r: `b` */
		return in->o[1].reg == in->o[2].reg ? KGENOME_CFG_X_BR_JUMP : KGENOME_CFG_X_BR_COND;
	default:                                                /* 0 bltz, 5-7 bne/blez/bgtz, 8-9 bc1f/bc1t */
		return KGENOME_CFG_X_BR_COND;
	}
}

static int is_predicated(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in)
{
	return isa->predicated && in->cond != isa->always_cond;
}

enum kgenome_cfg_x kgenome_cfg_isa_class(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, int be,
					 const uint8_t *bytes, uint64_t n, int *degraded)
{
	/*
	 * CS-4 (fixed): no row still needs the object bytes to classify a branch - MIPS was the only one
	 * that did (mips_branch_class() above reads the decoded `cond`/operands instead). Kept as parameters
	 * so this signature does not change for every caller and test the day another architecture needs
	 * them; cfg_build.c's own `degraded`/`slot_missing` TRUNCATED reporting is unaffected either way.
	 */
	(void)be;
	(void)bytes;
	(void)n;
	(void)degraded;
	switch (in->op) {
	case KGENOME_CELL_JCC:
		if (isa->arch == KGENOME_ARCH_MIPS || isa->arch == KGENOME_ARCH_MIPS64)
			return mips_branch_class(in);
		if (in->cond >= isa->jcc_always_lo && in->cond <= isa->jcc_always_hi && isa->jcc_always_lo != NA)
			return KGENOME_CFG_X_BR_JUMP;
		return KGENOME_CFG_X_BR_COND;
	case KGENOME_CELL_LOOP:
		return KGENOME_CFG_X_BR_COND;
	/* KNOWN DEFECT ADV-FARMODE (2026-12-01, M) [sev M]: kgenome_cfg_isa_class() makes a far jump and a far return an exit: a selector change (0x33 / 0x23) is not followed and the target is not decoded in the new mode.
	 * Trigger: i386 jmp far 0x33:X, push 0x33; push X; retf; x86-64 retf to 0x23:X. Effect: X is not read, or read in the old mode (5 instructions instead of 3).
	 * Reproducer: tests/lib/genome/adv_decode.c rows ADV-A5a..c. Fix: follow a far transfer with a constant selector and decode its target with the mode the selector names. */
	case KGENOME_CELL_JMP:
		if (in->flags & (KGENOME_CELL_F_INDIRECT | KGENOME_CELL_F_FAR))
			return is_predicated(isa, in) ? KGENOME_CFG_X_COND_EXIT : KGENOME_CFG_X_EXIT;
		return KGENOME_CFG_X_BR_JUMP;
	/* KNOWN DEFECT ADV-PUSHRET (2026-12-01, M) [sev M]: kgenome_cfg_isa_class() makes every ret an exit and call_to() treats `call $+5` as a callee: push X; ret, GetPC and a ret after `add [esp],n` are not read as the jumps they are.
	 * Trigger: push R; ret / call $+5; pop; add; jmp reg / add dword [esp],2; ret. Effect: the real target is not read (or is a new function), the junk at the return address is read.
	 * Reproducer: tests/lib/genome/adv_flow.c rows ADV-B2a..c. Fix: rewrite these shapes into a jump in the decode, in one place, before the walk reads them. */
	case KGENOME_CELL_RET:
	case KGENOME_CELL_IRET:
		return is_predicated(isa, in) ? KGENOME_CFG_X_COND_EXIT : KGENOME_CFG_X_EXIT;
	case KGENOME_CELL_UD:
		return KGENOME_CFG_X_EXIT;
	default:
		return KGENOME_CFG_X_NONE;
	}
}

/*
 * A LINK TO THE PLACE THE PATH GOES ON AT ONLY FETCHES THE PROGRAM COUNTER (owner 2026-12-01: "bal 1f trong crt của MIPS ... theo đúng độ chính xác
 * của disasm"): `bal 1f` whose target is the instruction after it and its delay slot (MIPS crt1's `bal 1f; nop; 1: ...`, ra = the address of 1f) and a
 * `jal` to the same place write ra and run on; there is no callee, no function starts there, and no call record. Asked through kgenome_cfg_isa_call,
 * so every reader that asks "is this a call" (the descent, the graph of one function) has the one answer; the instruction is then an ordinary one
 * (kgenome_cfg_isa_class: X_NONE), its delay slot runs after it. A DELAY-SLOT architecture only: x86's `call $+5` is the same idiom, but an ET_REL's
 * call is `e8 00000000` with its relocation in the hole (a call of a symbol that reads as a call to the next instruction), and the descent has no
 * relocations to tell the two apart; the x86 readers that care (the walk's pc_fetch, cursor.c call_facts, the lineage) each ask for themselves.
 */
int kgenome_cfg_isa_pc_fetch(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in)
{
	if (!isa->delay_slots || (in->flags & KGENOME_CELL_F_INDIRECT) || in->target_va == KGENOME_BROKEN)
		return 0;
	if (in->op != KGENOME_CELL_CALL &&
	    !(in->op == KGENOME_CELL_JCC && (isa->arch == KGENOME_ARCH_MIPS || isa->arch == KGENOME_ARCH_MIPS64) && (in->cond == 2u || in->cond == 3u)))
		return 0;
	return in->target_va == in->at_va + (uint64_t)in->len * (1u + isa->delay_slots);
}

/* T1T-5 (fixed 2026-11-30): MIPS `bltzal`/`bgezal` and their likely forms (`bal` is `bgezal $0`) link: they write ra and jump to `target`, the decoder gives them as
 * JCC with cond 2 / 3 (mips_branch_class above). Every reader that asks "is this a call" asks here - the object's descent (cfg_obj.c run), the graph of one function
 * (cfg_build.c, whose call records the shape counts, kgenome_cfg_shape_call) - so a call spelled as a branch is one in all of them. A conditional form (bltzal r) is a
 * call that may not happen: the path goes on after it as after any call. */
int kgenome_cfg_isa_call(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in)
{
	if (kgenome_cfg_isa_pc_fetch(isa, in))
		return 0;
	if (in->op == KGENOME_CELL_CALL)
		return 1;
	return in->op == KGENOME_CELL_JCC && (isa->arch == KGENOME_ARCH_MIPS || isa->arch == KGENOME_ARCH_MIPS64) && (in->cond == 2u || in->cond == 3u);
}

int kgenome_cfg_isa_linked(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *prev, const struct kgenome_cell_insn *in)
{
	/* ARM: `mov lr, pc` (the decoder gives MOV with the link register written and the program counter its source) right before a jump through a register;
	 * `pc` reads as the address of `prev` + 8, which is the instruction after `in`: the return address. */
	if (!prev || isa->arch != KGENOME_ARCH_ARM || in->op != KGENOME_CELL_JMP || !(in->flags & KGENOME_CELL_F_INDIRECT))
		return 0;
	if (prev->op != KGENOME_CELL_MOV || prev->at + prev->len != in->at || prev->n_op < 2u)
		return 0;
	return prev->o[0].kind == KGENOME_CELL_O_REG && prev->o[0].reg == 14u && prev->o[1].kind == KGENOME_CELL_O_REG && prev->o[1].reg == 15u;
}

int kgenome_cfg_isa_interworks(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n, int code_be)
{
	/* ARM `blx label`: cond = 0b1111 and bits 27..25 = 101 (ARM ARM A8.8.25, encoding A2); `bl` has a real condition there */
	if (isa->arch != KGENOME_ARCH_ARM || in->op != KGENOME_CELL_CALL || (in->flags & KGENOME_CELL_F_INDIRECT) || !bytes || in->len != 4u ||
	    in->at > n || n - in->at < 4u)
		return 0;
	return (bytes[in->at + (code_be ? 0u : 3u)] & 0xfeu) == 0xfau;
}

/* The trap a compiler puts right behind a call that does not return (PM5-D2: `call __libc_start_main; hlt`, `call abort; ud2`, `call f; int3`): an
 * instruction defined to fault on every row (KGENOME_CELL_UD: ud2, ARM udf), and on x86 the one-byte `hlt` (f4) and `int3` (cc). Nothing else is: a byte
 * that is neither is not taken as the call's (it may be the start of another function). */
int kgenome_cfg_isa_trap(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n)
{
	if (in->op == KGENOME_CELL_UD)
		return 1;
	if ((isa->arch != KGENOME_ARCH_X86 && isa->arch != KGENOME_ARCH_X86_64) || !bytes || in->len != 1u || in->at >= n)
		return 0;
	return bytes[in->at] == 0xf4u || bytes[in->at] == 0xccu;
}

int kgenome_cfg_isa_returns(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in)
{
	if (in->op == KGENOME_CELL_RET)
		return 1;
	return (isa->arch == KGENOME_ARCH_MIPS || isa->arch == KGENOME_ARCH_MIPS64) && in->op == KGENOME_CELL_JMP && (in->flags & KGENOME_CELL_F_INDIRECT) &&
	       in->n_op == 1u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == 31u;
}

/* An immediate of the width of the operand it is added to, as a signed number (the decoder zero-extends `imm`). */
static int64_t sp_imm(const struct kgenome_cell_operand *dst, const struct kgenome_cell_operand *src)
{
	const unsigned bits = dst->size >= 1u && dst->size < 8u ? dst->size * 8u : 64u;
	uint64_t v = src->imm;

	if (bits < 64u) {
		v &= (1ull << bits) - 1u;
		if (v >> (bits - 1u))
			v |= ~((1ull << bits) - 1u);
	}
	return (int64_t)v;
}

/* See cfg_private.h. */
int kgenome_cfg_isa_sp_all(const struct kgenome_cfg_isa *isa)
{
	return isa->arch != KGENOME_ARCH_X86 && isa->arch != KGENOME_ARCH_X86_64;
}

/* See cfg_private.h. */
enum kgenome_cfg_sp kgenome_cfg_isa_sp(const struct kgenome_cfg_isa *isa, const struct kgenome_cell_insn *in, const uint8_t *bytes, uint64_t n)
{
	const struct kgenome_cell_operand *d = &in->o[0], *s = &in->o[1];
	const int to_sp = in->n_op >= 1u && d->kind == KGENOME_CELL_O_REG && d->reg == KGENOME_CELL_REG_SP;

	if (kgenome_cfg_isa_sp_all(isa))
		return KGENOME_CFG_SP_UNKNOWN;
	switch (in->op) {
	case KGENOME_CELL_CALL:
	case KGENOME_CELL_RET:
	case KGENOME_CELL_IRET:
		return KGENOME_CFG_SP_NONE;
	case KGENOME_CELL_PUSH:
		return KGENOME_CFG_SP_LOWER;
	case KGENOME_CELL_POP:
		return to_sp ? KGENOME_CFG_SP_UNKNOWN : KGENOME_CFG_SP_RAISE;  /* `pop rsp` loads it */
	default:
		break;
	}
	if (!(in->wmask & (1ull << KGENOME_CELL_REG_SP)))
		return KGENOME_CFG_SP_NONE;
	if (in->op == KGENOME_CELL_OTHER && in->n_op == 0u && bytes && in->len && in->at < n && n - in->at >= in->len && bytes[in->at + in->len - 1u] == 0xc9u)
		return KGENOME_CFG_SP_RAISE;                                    /* leave (c9, prefixes before it) */
	if (!to_sp || in->n_op < 2u)
		return KGENOME_CFG_SP_UNKNOWN;
	if ((in->op == KGENOME_CELL_ADD || in->op == KGENOME_CELL_SUB) && s->kind == KGENOME_CELL_O_IMM) {
		const int64_t v = sp_imm(d, s);

		if (!v)
			return KGENOME_CFG_SP_NONE;
		return (v > 0) == (in->op == KGENOME_CELL_ADD) ? KGENOME_CFG_SP_RAISE : KGENOME_CFG_SP_LOWER;
	}
	if (in->op == KGENOME_CELL_AND && s->kind == KGENOME_CELL_O_IMM)
		return KGENOME_CFG_SP_LOWER;
	if (in->op == KGENOME_CELL_MOV && s->kind == KGENOME_CELL_O_REG && s->reg == KGENOME_CELL_REG_BP)
		return KGENOME_CFG_SP_RAISE;                                    /* mov sp, bp: the frame pointer's frame is freed */
	if (in->op == KGENOME_CELL_LEA && s->kind == KGENOME_CELL_O_MEM && s->index == KGENOME_CELL_REG_NONE) {
		if (s->reg == KGENOME_CELL_REG_BP)
			return KGENOME_CFG_SP_RAISE;                            /* lea sp, [bp+d]: restored from the frame pointer */
		if (s->reg == KGENOME_CELL_REG_SP)
			return s->disp > 0 ? KGENOME_CFG_SP_RAISE : s->disp < 0 ? KGENOME_CFG_SP_LOWER : KGENOME_CFG_SP_NONE;
	}
	return KGENOME_CFG_SP_UNKNOWN;
}
