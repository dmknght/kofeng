/*
 * diag_wrapper_reach.c - THE WALK OF AN ELF OR A PE IS THE DESCENT FROM WHAT RUNS (tier 1; owner 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán cũ
 * của elf", "dĩ nhiên là bỏ walk flat", "đáng lẽ giờ này là PE cũng phải dùng thuật toán mới luôn rồi"). It replaces the linear decode of every executable
 * byte (the old pass_a) for every reader of the walk: the trace, the call targets, the kernel-entry sites (x86 ELF), the import stubs (PE), and the blocks
 * the function table is made of.
 *
 * WHAT IS READ. One recursive descent (celllysis/cfg_obj.c, kgenome_cfg_obj_build) over every executable section (kgenome_fntab_code_extents), from:
 *   ELF: the entry point and main (main found in the start routine's call: the first argument of its first real call, find_main); every pointer-sized
 *        word of a loaded segment outside the code and the unwind table that is the address of code (a callback, a vtable, init_array, the GOT); every
 *        RELATIVE relocation's addend that is the address of code (RELA, and REL with the addend in place); every defined function of .dynsym;
 *   PE:  the entry point; every pointer-sized word of a section outside the code that is the address of code; every base relocation's word that is
 *        (in data and in code); the export address table, the TLS callbacks, the CF guard and SafeSEH lists; on x64 the language handlers the unwind
 *        records name and the filters and targets of their C scope tables (seeds_pe). Measured before the engine (eval_pewalk, 701 PE, v_best).
 * and, as the descent reads: every direct branch and call target, every code pointer an instruction makes (Q_CODEPTR), every jump table's entries (Q_SWITCH),
 * and a MIPS `jalr $t9` whose $t9 came from the GOT (CN-5, read here in the path's own straight line). A call does not stop a path (a function is decoded
 * whole); whether a callee returns is a label (T_NORET), not a gate. No table's own entries are functions: the functions are what the walk reaches
 * (fntab_build_walk.c).
 * THE LIBRARY OF A STATIC OBJECT IS NOT READ (A3, owner 2026-11-30: "cái phần libc mà cần phân tích sẽ cho vào deep analysis"): an executable with no
 * interpreter anchors the library at the lowest call target of the start routine's closure (cfg.h, THE LIBRARY ANCHOR); no target at or above it is entered.
 * TODO(owner): THIS MAY NEED DEEPER ANALYSIS - the syscall wrappers of a static C library sit above the anchor, so the wrapper resolution and the
 * diagnose routes find no kernel-entry site in them; that is the deeper analysis's job (the emulator tier, disabled by the owner 2026-11-30), not tier 1's.
 *
 * ONE DECODE. Every instruction the descent decodes is handed to on_insn once: packed into a record in the order read, then put into the walk's trace in
 * address order (each record's place is the rank of its offset in `starts`, the bitmap of every reached instruction start: no sort; nothing is decoded
 * again). The trace then holds EVERY instruction that was reached and NOTHING else,
 * so an offset it does not hold is not code (`reach`; kgenome_diag_walk_hold answers it as such, kgenome_diag_code_run steps over it): unreached code is
 * not decoded by any reader (owner decision D3), counted where a reader meets it. The few instructions main's finder reads first are handed to the descent
 * through the space's `held`, so they too are decoded once.
 *
 * NAMED LIMITS, each with the next algorithm: a function reached only through a pointer built at run time; a jump table the one reader does not resolve;
 * Thumb code inside ARM (one instruction set per space); the library of a static object (above); a PE's main is not looked for (no anchor: reached from
 * the entry as any callee). Next: the deeper analysis.
 */
#include "diag_wrapper_private.h"
#include "fntab_build_private.h"
#include <celllysis/cfg_private.h>
#include <celllysis/cell_state.h>
#include <genotype/image/image_addr.h>

/* the instructions main's finder may read: two calls' searches of 96 and the two of each pc-fetch check */
#define PRE_MAX 400u
/* how far into the start routine main's argument is looked for (the experiment's bound, mw.c first_call_arg2) */
#define FIND_MAX 96u

/* MIPS o32 PIC registers (celllysis/decode_mips.c names none: a plain register index). $t9 carries every PIC call's callee; $gp the GOT base. */
#define MIPS_REG_T9 25u
#define MIPS_REG_GP 28u

/* Allocated as it fills (M6, 2026-12-01: it was PRE_MAX instructions, 48 KB, taken whole before the finder read one; it reads a few dozen), through the walk's
 * allocator. A cache: a growth refused only means the descent decodes that instruction itself. */
struct pre {
	struct kgenome_cell_insn *v;
	uint32_t n, cap;
	struct kgenome_diag_walk *wk;
};

struct reach {
	struct kgenome_diag_wrapper_ctx *c;
	struct pre pre;
	/* the records in the order read, each packed against the one read before it (its offset and delta dropped where that order carries them, M1,
	 * 2026-12-01: 12 bytes a record, the offset the descent's own record holds too, measured -14.8% of the walk's peak on 164 files), in chunks of TMP_CHUNK that never move (M6, 2026-12-01: the one array grew by doubling, so it held up to
	 * twice what it used - 24% of what it held over 51 files of exp_t1perf - and a realloc that copies holds both). A record does not cross a chunk; a
	 * record's place is chunk << TMP_SHIFT | offset. */
	uint8_t **tmp;
	uint32_t *tmp_used;             /* bytes used of each chunk */
	uint32_t n_ch, cap_ch;
	size_t n_tmp, cap_tmp;          /* bytes used, bytes held (the chunks) */
	uint64_t rd_end, rd_delta;      /* where the record read last ends, and its address delta */
	uint64_t tmp_charged;           /* what of tmp the walk's ledger holds charged (scratch_charge) */
	uint32_t n_pos;                 /* the records in tmp (each begins where the one before ends: rec[0] is its length) */
	int keep;                       /* the trace is kept (asked for, and every record fit) */
	int nomem;                      /* a fact (a kernel-entry site) could not be kept: the walk is refused, said by the caller (a cache may be lost, a fact not) */
	int mips;
	const struct kgenome_pe_info *pe;       /* a PE: its import stubs are recorded as the descent reads them */
	/* MIPS: one straight-line fact each, reset at a path's start (CN-5's parts 1 to 3, read here in the path the descent follows) */
	uint64_t t9_off, pgp_hi, pgp_lo, pgp_entry_va, pgp;
	int t9_known, pgp_entry_valid, pgp_known, prev_cti;
	unsigned pgp_state;
	/* the descent's allowance (rq.budget): a page of `starts` made while the descent runs lowers it to what the ledger they share has left, so the descent is
	 * cut by its bound (OVER_BUDGET, what it read kept) before that ledger refuses one of its allocations (NOMEM) (ADV-F3, 2026-12-01). NULL outside it. */
	struct kgenome_budget *bud;
	uint64_t bud_cap, bud_room;     /* the walk's own bound (KGENOME_FNTAB_DERIVE_BYTES) and the ledger's room when the descent began (UINT64_MAX: none) */
};

/* ---- the instructions main's finder read, handed to the descent ---- */

/* The cache is kept sorted by offset (an insertion: the finder adds a few hundred at most), so the descent's every fetch is a binary search. */
static uint32_t pre_find(const struct pre *p, uint64_t off)
{
	uint32_t lo = 0, hi = p->n;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (p->v[mid].at < off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo;
}

static void pre_add(struct pre *p, const struct kgenome_cell_insn *in)
{
	const uint32_t k = pre_find(p, in->at);

	if ((k < p->n && p->v[k].at == in->at) || p->n == PRE_MAX)
		return;
	if (p->n == p->cap) {
		const uint32_t nc = p->cap ? (p->cap * 2u < PRE_MAX ? p->cap * 2u : PRE_MAX) : 32u;
		struct kgenome_cell_insn *nv = kgenome_diag_wrapper_walk_alloc(p->wk, (size_t)nc * sizeof *nv);

		if (!nv)
			return;
		if (p->v) {
			memcpy(nv, p->v, (size_t)p->n * sizeof *nv);
			kgenome_diag_wrapper_walk_release(p->wk, p->v, (size_t)p->cap * sizeof *p->v);
		}
		p->v = nv;
		p->cap = nc;
	}
	memmove(&p->v[k + 1u], &p->v[k], (size_t)(p->n - k) * sizeof *p->v);
	p->v[k] = *in;
	p->n++;
}

/* The space's `held` for the descent: an instruction main's finder decoded, as the decoder wrote it (cursor.c: `at` and `target` are the address's). */
static uint32_t pre_held(void *priv, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out)
{
	const struct pre *p = priv;
	const uint32_t i = p->n && off >= p->v[0].at && off <= p->v[p->n - 1u].at ? pre_find(p, off) : p->n;

	if (i < p->n && p->v[i].at == off && p->v[i].at_va == va && p->v[i].len <= left) {
		*out = p->v[i];
		out->at = va;
		out->target = out->target_va;
		return out->len;
	}
	return 0;
}

/* ---- main and the start routine ---- */

/* A call that only fetches the program counter (a call to the next instruction: musl i386, static-pie x86-64; a call to `mov reg,[sp]; ret`: glibc i386's pc thunk)
 * is not the start routine's call. */
/* KNOWN DEFECT X86-GETPC-1 (2026-12-01, R) [sev L]: pc_fetch decides "a call that only fetches the PC" (call $+5, a pc thunk) on its own; cursor.c call_facts and the lineage each read the same fact again.
 * Trigger: a GetPC shape one of the three readers knows and another does not. Effect: the three answer differently for one call (one fact, three readers).
 * Reproducer: none yet (coordinator R). Fix: decide it once in the decode (a flag on the call instruction) and read the flag in all three */
static int pc_fetch(const struct kgenome_cell_space *sp, struct pre *pre, const struct kgenome_cell_insn *in)
{
	struct kgenome_cell_cur t;
	struct kgenome_cell_insn a, b;

	if (in->target == KGENOME_BROKEN || (in->flags & KGENOME_CELL_F_INDIRECT))
		return 0;
	if (in->target == in->at + in->len)
		return 1;
	memset(&t, 0, sizeof t);
	if (!kgenome_cell_seek(&t, in->target, 0) || !kgenome_cell_step(&t, sp, &a))
		return 0;
	pre_add(pre, &a);
	if (!kgenome_cell_step(&t, sp, &b))
		return 0;
	pre_add(pre, &b);
	return a.op == KGENOME_CELL_MOV && a.n_op == 2 && a.o[0].kind == KGENOME_CELL_O_REG && a.o[1].kind == KGENOME_CELL_O_MEM &&
	       a.o[1].index == KGENOME_CELL_REG_NONE && a.o[1].disp == 0 && b.op == KGENOME_CELL_RET;
}

/* The first real call (or a tail jump past the first instruction) from `off`: its target (a file offset) and the first argument it is handed - the register
 * of the ABI, the top of the stack on i386, or (x86-64, where the constant map does not carry it) the last `lea rdi,[rip+X]` / `mov edi,imm` before it.
 * The experiment's first_call_arg2 and find_main_lea (mw.c, dc2.c), read from the same cursor. */
static int first_call_arg(const struct kgenome_cell_space *sp, struct pre *pre, unsigned arch, uint64_t off, uint64_t *arg, uint64_t *callee)
{
	struct kgenome_cell_cur k;
	uint64_t lea = 0, from = off;   /* `from`: where the straight line now read begins (the entry, or the target of a jump the entry begins with) */
	int have_lea = 0, head = 1;     /* `head`: nothing but a direct jump has been read yet */
	uint32_t i;

	memset(&k, 0, sizeof k);
	if (!kgenome_cell_seek(&k, off, 0))
		return 0;
	for (i = 0; i < FIND_MAX; i++) {
		struct kgenome_cell_insn in;
		struct kgenome_cell_cur peek = k;
		const struct kgenome_cell_cur before = k;
		uint64_t v = 0;
		int got, fetch;

		/* the instruction first, and for a call its callee's head (pc_fetch): both kept, so the constant map's own look at the callee (cursor.c call_facts)
		 * and the descent after read them from the cache, not from the decoder */
		if (!kgenome_cell_step(&peek, sp, &in))
			return 0;
		pre_add(pre, &in);
		fetch = in.op == KGENOME_CELL_CALL && pc_fetch(sp, pre, &in);
		if (!kgenome_cell_next(&k, sp, &in))
			return 0;
		if (fetch) {
			head = 0;
			continue;
		}
		/* T1-D11 (2026-11-30, M, fixed): the start routine is straight-line code up to its call (or its tail jump) into the library's start; a
		 * conditional branch, or a jump back into what was read, is a program's own control flow and the entry is no start routine. Taken as one,
		 * a loop's `jmp retry` made `retry` the start routine, a CALLED entry that cut the stager in two (lineage_sites variant 3). */
		if (in.op == KGENOME_CELL_JCC || in.op == KGENOME_CELL_LOOP)
			return 0;
		if (in.op == KGENOME_CELL_JMP && !(in.flags & KGENOME_CELL_F_INDIRECT) && in.target != KGENOME_BROKEN && in.target >= from && in.target <= in.at)
			return 0;
		/* an entry that BEGINS with a direct jump is a trampoline to the start routine: the jump is followed and the routine read at its target (T1T-7,
		 * fixed 2026-11-30: it was stepped over, so a call in the bytes behind it - which no path reaches - named the start routine) */
		if (head && in.op == KGENOME_CELL_JMP && !(in.flags & KGENOME_CELL_F_INDIRECT)) {
			if (in.target == KGENOME_BROKEN || !kgenome_cell_seek(&k, in.target, 0))
				return 0;
			from = in.target;
			continue;
		}
		head = 0;
		if (in.op == KGENOME_CELL_CALL || (in.op == KGENOME_CELL_JMP && !(in.flags & KGENOME_CELL_F_INDIRECT))) {
			if (arch == KGENOME_ARCH_X86)
				got = kgenome_cell_state_stack_top(&before.st, &v);
			else
				got = kgenome_cell_reg(&before, (uint8_t)(arch == KGENOME_ARCH_X86_64 ? 7u : arch == KGENOME_ARCH_ARM || arch == KGENOME_ARCH_ARM64 ? 0u :
								     arch == KGENOME_ARCH_PPC || arch == KGENOME_ARCH_PPC64 ? 3u : 4u), &v);
			if (!got && have_lea) {
				v = lea;
				got = 1;
			}
			*arg = got ? v : KGENOME_BROKEN;
			*callee = in.target;
			return 1;
		}
		if (arch == KGENOME_ARCH_X86_64 && (in.wmask & (1ull << 7)) && in.n_op >= 2u && in.o[0].kind == KGENOME_CELL_O_REG) {
			if (in.op == KGENOME_CELL_LEA && in.o[1].kind == KGENOME_CELL_O_MEM && (in.o[1].flags & KGENOME_CELL_OF_RIPREL)) {
				lea = in.at_va + in.len + (uint64_t)in.o[1].disp;
				have_lea = 1;
			} else if (in.op == KGENOME_CELL_MOV && in.o[1].kind == KGENOME_CELL_O_IMM) {
				lea = in.o[1].imm & (in.o[0].size == 4u ? 0xffffffffull : ~0ull);
				have_lea = 1;
			} else {
				have_lea = 0;
			}
		}
	}
	return 0;
}

/* main (*main) and the start routine (*start), file offsets or KGENOME_BROKEN: main is the first argument of the entry's call; when that is no code, the
 * argument of the callee's own first call (a start routine that wraps the library's). */
static void find_main(const struct kgenome_cell_space *sp, struct pre *pre, const struct kgenome_obj *obj, uint64_t *main_off, uint64_t *start)
{
	uint64_t arg = KGENOME_BROKEN, cal = KGENOME_BROKEN, a2 = KGENOME_BROKEN, c2 = KGENOME_BROKEN, m;

	*main_off = *start = KGENOME_BROKEN;
	if (!first_call_arg(sp, pre, obj->arch, obj->entry_off, &arg, &cal))
		return;
	*start = cal;
	if (arg != KGENOME_BROKEN && (m = sp->off_of_va(sp->priv, arg)) != KGENOME_BROKEN) {
		*main_off = m;
		return;
	}
	if (cal != KGENOME_BROKEN && first_call_arg(sp, pre, obj->arch, cal, &a2, &c2) && a2 != KGENOME_BROKEN &&
	    (m = sp->off_of_va(sp->priv, a2)) != KGENOME_BROKEN) {
		*main_off = m;
		*start = c2;
	}
}

/* ---- MIPS: the callee of `jalr $t9` (CN-5's Fix, its three parts; moved here from the linear walk, read in the descent's straight line) ---- */

/* Part 1: MIPS o32 PIC fixes $gp as a link-time constant, `.got`'s address + 0x7ff0 (the SVR4 MIPS ABI). By section name, kept sections only: a sstripped
 * object answers unknown and `jalr $t9` stays unresolved - rule 4, no guess. */
static int mips_gp_of(const struct kgenome_obj *obj, uint64_t *gp)
{
	const struct kgenome_elf_info *e = kgenome_obj_elf(obj);
	uint32_t i;

	if (!e || !e->valid)
		return 0;
	for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if ((s->flags & KGENOME_ELF_SHF_ALLOC) && s->file_size && !strcmp(s->name, ".got")) {
			*gp = s->mem_addr + 0x7ff0u;
			return 1;
		}
	}
	return 0;
}

/* Part 2: the slot at $gp + t9_off is a LOCAL GOT entry the static linker filled; it is read when it is a whole word of this object and names an address of
 * an executable segment (a global entry, filled only at run time, reads as zero or a placeholder and is turned away). */
static int mips_got_target(const struct kgenome_diag_wrapper_ctx *c, uint64_t gp, uint64_t t9_off, uint64_t *out)
{
	const struct kgenome_elf_info *e = kgenome_obj_elf(c->obj);
	uint64_t slot_off, raw, callee_off;
	uint32_t i;

	if (!e || !c->sp.off_of_va)
		return 0;
	slot_off = c->sp.off_of_va(c->sp.priv, gp + t9_off);
	if (slot_off == KGENOME_BROKEN || slot_off + 4u > c->size)
		return 0;
	raw = c->sp.be ? ((uint64_t)c->base[slot_off] << 24 | (uint64_t)c->base[slot_off + 1u] << 16 |
			  (uint64_t)c->base[slot_off + 2u] << 8 | (uint64_t)c->base[slot_off + 3u])
		       : ((uint64_t)c->base[slot_off + 3u] << 24 | (uint64_t)c->base[slot_off + 2u] << 16 |
			  (uint64_t)c->base[slot_off + 1u] << 8 | (uint64_t)c->base[slot_off]);
	if (!raw)
		return 0;
	callee_off = c->sp.off_of_va(c->sp.priv, raw);
	if (callee_off == KGENOME_BROKEN || callee_off >= c->size)
		return 0;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++)
		if (kgenome_elf_seg_is_code(&e->seg[i]) && raw >= e->seg[i].mem_addr && raw - e->seg[i].mem_addr < e->seg[i].mem_size) {
			*out = callee_off;
			return 1;
		}
	return 0;
}

/* Part 3: a function that recomputes its own $gp from $t9 at its start (`lui $gp,hi; addiu $gp,$gp,lo; addu $gp,$gp,$t9`): there $t9 is the function's
 * own address (the caller's `jalr $t9` put it there). `o[1].reg == 0` is what tells `lui` from a load into $gp (the decoder gives both one shape); the
 * sequence must start a path and run straight, and the slot read of part 2 still gates the answer. */
static int mips_is_lui_gp(const struct kgenome_cell_insn *in)
{
	return in->op == KGENOME_CELL_MOV && in->n_op == 3u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == MIPS_REG_GP &&
	       in->o[1].kind == KGENOME_CELL_O_REG && in->o[1].reg == 0u && in->o[2].kind == KGENOME_CELL_O_IMM;
}

static int mips_is_addiu_gp_gp(const struct kgenome_cell_insn *in)
{
	return in->op == KGENOME_CELL_ADD && in->n_op == 3u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == MIPS_REG_GP &&
	       in->o[1].kind == KGENOME_CELL_O_REG && in->o[1].reg == MIPS_REG_GP && in->o[2].kind == KGENOME_CELL_O_IMM;
}

/* Either operand order: `addu` is a plain sum. */
static int mips_is_addu_gp_t9(const struct kgenome_cell_insn *in)
{
	return in->op == KGENOME_CELL_ADD && in->n_op == 3u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == MIPS_REG_GP &&
	       in->o[1].kind == KGENOME_CELL_O_REG && in->o[2].kind == KGENOME_CELL_O_REG &&
	       ((in->o[1].reg == MIPS_REG_GP && in->o[2].reg == MIPS_REG_T9) || (in->o[1].reg == MIPS_REG_T9 && in->o[2].reg == MIPS_REG_GP));
}

/* KNOWN DEFECT CN-5 (2026-11-05, M) [sev M]: PARTIAL - MIPS32's two PIC call conventions are resolved (`jalr $t9` after a straight-line `lw $t9, off($gp)`, with
 * $gp the object's `.got` + 0x7ff0 or the function's own `lui`/`addiu`/`addu` prologue); MIPS64 (n32/n64 GOT) and ARM's Thumb mode are not.
 * Trigger: a MIPS64 object, a sstripped MIPS32 object with neither a `.got` section nor the prologue, or $t9 set any other way (a true function-pointer call).
 * Effect: the callee is not entered through that call. Reproducer: tests/lib/genome/fntab.c t_walk_mips_indirect_jalr (and _no_lw, _prologue_gp_broken).
 * Fix: a MIPS64 $gp/GOT reader of the n32/n64 convention. */
static uint64_t mips_step(struct reach *z, const struct kgenome_cell_insn *in, int path_start)
{
	struct kgenome_diag_wrapper_ctx *c = z->c;
	uint64_t tgt = KGENOME_BROKEN;
	int consumed = 0;

	if (path_start) {
		z->t9_known = z->pgp_known = z->prev_cti = 0;
		z->pgp_state = 0;
	}
	if (in->op == KGENOME_CELL_MOV && in->n_op == 3u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == MIPS_REG_T9 &&
	    in->o[1].kind == KGENOME_CELL_O_REG && in->o[1].reg == MIPS_REG_GP && in->o[2].kind == KGENOME_CELL_O_IMM) {
		z->t9_off = in->o[2].imm;
		z->t9_known = 1;
	} else if (in->wmask & (1ull << MIPS_REG_T9)) {
		z->t9_known = 0;
	}
	if (mips_is_lui_gp(in)) {
		z->pgp_hi = in->o[2].imm;
		z->pgp_entry_va = in->at_va;
		z->pgp_entry_valid = path_start;
		z->pgp_state = 1;
		z->pgp_known = 0;
		consumed = 1;
	} else if (z->pgp_state == 1 && mips_is_addiu_gp_gp(in)) {
		z->pgp_lo = in->o[2].imm;
		z->pgp_state = 2;
		consumed = 1;
	} else if (z->pgp_state == 2 && mips_is_addu_gp_t9(in)) {
		if (z->pgp_entry_valid) {
			z->pgp = (uint64_t)(uint32_t)((uint32_t)z->pgp_hi + (uint32_t)z->pgp_lo + (uint32_t)z->pgp_entry_va);
			z->pgp_known = 1;
		}
		z->pgp_state = 0;
		consumed = 1;
	}
	if (!consumed) {
		z->pgp_state = 0;
		if (in->wmask & (1ull << MIPS_REG_GP))
			z->pgp_known = 0;
	}
	if (in->op == KGENOME_CELL_CALL && (in->flags & KGENOME_CELL_F_INDIRECT) && in->n_op && in->o[0].kind == KGENOME_CELL_O_REG &&
	    in->o[0].reg == MIPS_REG_T9 && z->t9_known && (z->pgp_known || c->wk->mips_gp_known)) {
		uint64_t t;

		if (mips_got_target(c, z->pgp_known ? z->pgp : c->wk->mips_gp, z->t9_off, &t))
			tgt = t;
	}
	if (z->prev_cti) {
		z->t9_known = 0;        /* crossed control flow: what filled $t9 or $gp before may not reach past here */
		z->pgp_known = 0;
	}
	z->prev_cti = in->op == KGENOME_CELL_JMP || in->op == KGENOME_CELL_JCC || in->op == KGENOME_CELL_RET || in->op == KGENOME_CELL_CALL ||
		      in->op == KGENOME_CELL_LOOP;
	return tgt;
}

/* ---- every instruction the descent reads ---- */

/* PE: `jmp [slot]` through a fixed slot is the body of an import stub (the PE route names a call to it by the import, diag_pe.c; the lineage reads its slot):
 * recorded with whether the slot is an entry of the import address table (every slot is, when the image declares none). 0: memory ran out. */
static int pe_stub(struct reach *z, const struct kgenome_cell_insn *in)
{
	struct kgenome_diag_walk *wk = z->c->wk;
	const struct kgenome_pe_dir *iat = &z->pe->dir[KGENOME_PE_DIR_IAT];
	const uint64_t slot = kgenome_cell_slot_of(in, z->c->wide, 0), ib = z->pe->image_base;

	if (slot == KGENOME_BROKEN || slot < ib)
		return 1;
	if (wk->n_thk == wk->cap_thk) {
		const uint32_t nc = kgenome_grow_cap(wk->cap_thk, 256u);
		struct kgenome_diag_stub *nv = nc ? realloc(wk->thk, (size_t)nc * sizeof *nv) : NULL;

		if (!nv)
			return 0;
		wk->thk = nv;
		wk->cap_thk = nc;
	}
	wk->thk[wk->n_thk++] = (struct kgenome_diag_stub){ in->at, in->len, slot,
							   (uint8_t)(!iat->size || (slot - ib >= iat->rva && slot - ib - iat->rva < iat->size)) };
	return 1;
}

#define TMP_SHIFT 20u
#define TMP_CHUNK (1u << TMP_SHIFT)

static inline const uint8_t *tmp_at(const struct reach *z, uint32_t pos)
{
	return z->tmp[pos >> TMP_SHIFT] + (pos & (TMP_CHUNK - 1u));
}

/* The bytes of `starts` page `p` (KGENOME_DIAG_STARTS_PAGE, the last one what is left). */
static size_t starts_page_bytes(const struct kgenome_diag_walk *wk, uint64_t p)
{
	const uint64_t left = wk->starts_n - p * KGENOME_DIAG_STARTS_PAGE;

	return (size_t)(left < KGENOME_DIAG_STARTS_PAGE ? left : KGENOME_DIAG_STARTS_PAGE);
}

/* Set the bit of offset `rel` (from starts_lo) in `starts`, its page made on the first start set on it through the walk's allocator (charged to the
 * walk's ledger), and the descent's allowance lowered to what that ledger has left (z->bud). A page the ledger refuses: the bitmap is not whole
 * (starts_ok 0): no trace, and the walk is not `reach` (a cut walk, said by its status); the allocator's refusal is the walk's (z->nomem). */
static void starts_set(struct reach *z, uint64_t rel)
{
	struct kgenome_diag_walk *wk = z->c->wk;
	const uint64_t b = rel >> 3, p = b / KGENOME_DIAG_STARTS_PAGE;
	uint8_t *g = kgenome_cfg_pdir_get(&wk->starts, p);

	if (!g) {
		const struct kgenome_cfg_mem wm = { kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, wk, kgenome_diag_wrapper_walk_resize };
		const uint64_t cost = starts_page_bytes(wk, p) + kgenome_cfg_pdir_cost(&wk->starts, p);
		void **slot;

		if (z->bud && z->bud_room <= cost) {
			wk->starts_ok = 0;      /* (the ledger has not the room: its last byte is the descent's) */
			return;
		}
		slot = kgenome_cfg_pdir_slot(&wk->starts, p, &wm);
		if (!slot || !(g = kgenome_diag_wrapper_walk_alloc(wk, starts_page_bytes(wk, p)))) {
			/* the ledger's refusal is a cut (no bitmap: no trace, not `reach`); the allocator's is the walk's, as when the whole bitmap was refused */
			if (wk->lg && kgenome_ledger_room(wk->lg) < cost)
				wk->starts_ok = 0;
			else
				z->nomem = 1;
			return;
		}
		memset(g, 0, starts_page_bytes(wk, p));
		*slot = g;
		if (z->bud && z->bud_room != UINT64_MAX) {
			/* the smaller of the walk's own bound (the bitmap is outside it, as when it was taken whole first) and what the shared ledger has left */
			z->bud_room -= cost;
			z->bud->max_bytes = z->bud_room < z->bud_cap ? z->bud_room : z->bud_cap;
		}
	}
	g[b % KGENOME_DIAG_STARTS_PAGE] |= (uint8_t)(1u << (rel & 7u));
}

/* THE TRACE'S WORKING MEMORY IS CHARGED TO THE WALK'S LEDGER (T1P-1, fixed 2026-11-30: tmp, perm and rank were plain malloc, outside every allowance): soft, as the
 * trace is (kgenome_ledger_try: it is a cache, a refusal only means the readers decode again, said by `capped`). The records take what room there is; when the
 * descent needs it, the walk's allocator has them give it back (tmp_yield: the answer has the room first). It was a reserve of the descent's whole allowance
 * (T1-D1B, 2026-12-01: under an engine ledger as large as that allowance no record was ever kept, every object decoded again). 1 when charged (or no ledger
 * holds the walk). */
static int scratch_charge(const struct reach *z, uint64_t n)
{
	struct kgenome_diag_walk *wk = z->c->wk;

	if (!wk->lg)
		return 1;
	if (!kgenome_ledger_try(wk->lg, n)) {
		wk->capped = 1;
		return 0;
	}
	return 1;
}

static void scratch_release(const struct reach *z, uint64_t n)
{
	if (z->c->wk->lg)
		kgenome_ledger_release(z->c->wk->lg, n);
}

/* The records are given up (a refusal): the trace will not be kept, and what they held goes back now, to the allocator and to the ledger. */
static void tmp_drop(struct reach *z)
{
	uint32_t i;

	for (i = 0; i < z->n_ch; i++)
		free(z->tmp[i]);
	free(z->tmp);
	free(z->tmp_used);
	scratch_release(z, z->tmp_charged);
	z->tmp = NULL;
	z->tmp_used = NULL;
	z->n_ch = z->cap_ch = 0;
	z->n_tmp = z->cap_tmp = 0;
	z->tmp_charged = 0;
	z->n_pos = 0;
	z->keep = 0;
}

/* The walk's allocator asks for the room the records hold (the descent needs it): they are given up, the trace will not be kept, said by `capped`. */
static void tmp_yield(void *user)
{
	struct reach *z = user;

	if (z->tmp) {
		tmp_drop(z);
		z->c->wk->capped = 1;
	}
}

static uint64_t on_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct reach *z = user;
	struct kgenome_diag_wrapper_ctx *c = z->c;

	if (z->keep) {
		uint8_t rec[128];
		const unsigned n = kgenome_diag_wrapper_trace_pack(rec, in, z->n_pos == 0, z->rd_end, z->rd_delta);

		if (!n || z->n_pos == UINT32_MAX) {
			z->keep = 0;            /* a record that cannot be made: no trace (the readers decode, as with no walk) */
		} else {
			if (!z->n_ch || z->tmp_used[z->n_ch - 1u] + n > (z->n_ch == 1u ? z->cap_tmp : TMP_CHUNK)) {     /* (chunk 0 is cap_tmp bytes) */
				/* a new chunk: the first is as small as a small object needs (64 KiB, as the array's first growth was), the rest TMP_CHUNK */
				const size_t sz = !z->n_ch ? ((size_t)1u << 16) : TMP_CHUNK;
				uint8_t *ch;

				if (z->n_ch == 1u && z->cap_tmp < TMP_CHUNK) {
					/* the first chunk grows to TMP_CHUNK in place before a second is made (one realloc a doubling, at most four) */
					size_t nc = z->cap_tmp * 2u;

					while (nc < z->tmp_used[0] + n)
						nc *= 2u;
					if (!scratch_charge(z, nc - z->cap_tmp)) {
						tmp_drop(z);
						goto facts;
					}
					if (!(ch = realloc(z->tmp[0], nc))) {
						scratch_release(z, nc - z->cap_tmp);
						tmp_drop(z);
						goto facts;
					}
					z->tmp_charged += nc - z->cap_tmp;
					z->tmp[0] = ch;
					z->cap_tmp = nc;
				} else {
					if (z->n_ch >= (1u << (32u - TMP_SHIFT)) || !scratch_charge(z, sz)) {
						tmp_drop(z);
						goto facts;
					}
					if (z->n_ch == z->cap_ch) {
						const uint32_t nc = z->cap_ch ? z->cap_ch * 2u : 16u;
						uint8_t **nt = realloc(z->tmp, (size_t)nc * sizeof *nt);
						uint32_t *nu = nt ? realloc(z->tmp_used, (size_t)nc * sizeof *nu) : NULL;

						if (nt)
							z->tmp = nt;
						if (!nu || !(ch = malloc(sz))) {
							if (nu)
								z->tmp_used = nu;
							scratch_release(z, sz);
							tmp_drop(z);
							goto facts;
						}
						z->tmp_used = nu;
						z->cap_ch = nc;
					} else if (!(ch = malloc(sz))) {
						scratch_release(z, sz);
						tmp_drop(z);
						goto facts;
					}
					z->tmp[z->n_ch] = ch;
					z->tmp_used[z->n_ch++] = 0;
					z->tmp_charged += sz;
					z->cap_tmp += sz;
				}
			}
			memcpy(z->tmp[z->n_ch - 1u] + z->tmp_used[z->n_ch - 1u], rec, n);
			z->tmp_used[z->n_ch - 1u] += n;
			z->n_pos++;
			z->n_tmp += n;
			z->rd_end = in->at + in->len;
			z->rd_delta = in->at_va - in->at;
		}
	}
facts:
	if (c->wk->starts_ok && in->at >= c->wk->starts_lo && (in->at - c->wk->starts_lo) >> 3 < c->wk->starts_n)
		starts_set(z, in->at - c->wk->starts_lo);
	if (c->wk->sites && kgenome_diag_wrapper_entry_test(c, in->op, in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == 0x80u, in->at) &&
	    !kgenome_diag_wrapper_push_u64(&c->wk->site, &c->wk->n_site, &c->wk->cap_site, in->at))
		z->nomem = 1;
	if (z->pe && in->op == KGENOME_CELL_JMP && (in->flags & KGENOME_CELL_F_INDIRECT) && !pe_stub(z, in))
		z->nomem = 1;
	return z->mips ? mips_step(z, in, path_start) : KGENOME_BROKEN;
}

/* ---- the seeds the loader's tables give ---- */

struct seeds {
	struct kgenome_cfg_obj_seed *v;
	uint32_t n, cap;
	struct kgenome_ledger *lg;      /* the walk's ledger: the list is charged to it as it grows (M6, 2026-12-01: it was charged to nothing) */
	uint64_t charged;
	int over;                       /* the ledger refused the list's growth: the seeds after it are not read, and the walk says it was cut (OVER_BUDGET) */
	int nomem;
	int a32;                        /* ARM: the space reads A32 only; an odd address is Thumb code (T1-D4) */
};

/* KNOWN DEFECT ADV-ALIGN (2026-12-01, M) [sev M]: seed_add() takes a seed of a fixed-width ISA at any offset: alignment is not a fact checked before a start.
 * Trigger: a data word or symbol naming text + 2 on PPC, MIPS, ARM A32, AArch64. Effect: a block and a derived function start at a misaligned offset.
 * Reproducer: tests/lib/genome/adv_decode.c row ADV-A6. Fix: refuse (and count) a seed that is not aligned to the instruction width of its ISA. */
static void seed_add(struct seeds *s, uint64_t off, uint32_t src)
{
	if (off == KGENOME_BROKEN || (s->a32 && (off & 1u)))
		return;                 /* (T1-D4) a Thumb place is not read as A32: one instruction set per space, a named limit of the walk */
	if (s->n == s->cap) {
		const uint32_t nc = kgenome_grow_cap(s->cap, 256u);
		const uint64_t add = nc ? (uint64_t)(nc - s->cap) * sizeof *s->v : 0u;
		struct kgenome_cfg_obj_seed *t;

		if (!nc) {
			s->nomem = 1;
			return;
		}
		if (s->lg && !kgenome_ledger_charge(s->lg, add)) {
			s->over = 1;    /* (said on the ledger by the charge, and by the walk's status below) */
			return;
		}
		if (!(t = realloc(s->v, (size_t)nc * sizeof *t))) {
			if (s->lg)
				kgenome_ledger_release(s->lg, add);
			s->nomem = 1;
			return;
		}
		s->charged += add;
		s->v = t;
		s->cap = nc;
	}
	s->v[s->n].off = off;
	s->v[s->n++].src = src;
}

static uint64_t rd_word(const uint8_t *p, unsigned w, int be)
{
	uint64_t v = 0;
	unsigned i;

	for (i = 0; i < w; i++)
		v |= (uint64_t)p[i] << (8u * (be ? w - 1u - i : i));
	return v;
}

/* A pointer-sized word at `p` (4 or 8 bytes; any other width through rd_word). Written so the compiler makes one load (and a byte swap for the other
 * order) of it (2026-11-30, perf idea 4: the byte loop of rd_word was 80% of the data-word scan, 2.6% of a walk). */
static inline uint64_t rd_ptr(const uint8_t *p, unsigned w, int be)
{
	if (w == 8u && !be)
		return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24 | (uint64_t)p[4] << 32 | (uint64_t)p[5] << 40 |
		       (uint64_t)p[6] << 48 | (uint64_t)p[7] << 56;
	if (w == 4u && !be)
		return (uint64_t)p[0] | (uint64_t)p[1] << 8 | (uint64_t)p[2] << 16 | (uint64_t)p[3] << 24;
	if (w == 8u)
		return (uint64_t)p[7] | (uint64_t)p[6] << 8 | (uint64_t)p[5] << 16 | (uint64_t)p[4] << 24 | (uint64_t)p[3] << 32 | (uint64_t)p[2] << 40 |
		       (uint64_t)p[1] << 48 | (uint64_t)p[0] << 56;
	if (w == 4u)
		return (uint64_t)p[3] | (uint64_t)p[2] << 8 | (uint64_t)p[1] << 16 | (uint64_t)p[0] << 24;
	return rd_word(p, w, be);
}

/* A word of the file that names code: the code's address span first (two compares), then the map. */
struct cspan {
	uint64_t lo, hi;                /* the code's address span */
};

static uint64_t code_at(const struct kgenome_diag_wrapper_ctx *c, const struct cspan *cs, uint64_t v)
{
	if (v < 0x1000u || v < cs->lo || v >= cs->hi)
		return KGENOME_BROKEN;
	return c->sp.off_of_va(c->sp.priv, v);
}

/* The RELATIVE relocation type of the machine (the addend is a load address the loader adds the base to), 0 when not read. */
static unsigned relative_type(unsigned machine)
{
	switch (machine) {
	case 3u:        /* i386 */
	case 62u:       /* x86-64 */
		return 8u;
	case 40u:       /* ARM */
		return 23u;
	case 183u:      /* AArch64 */
		return 1027u;
	case 20u:       /* PowerPC */
	case 21u:       /* PowerPC64 */
		return 22u;
	default:
		return 0u;      /* MIPS has no RELATIVE type (REL32 against symbol 0, read through the GOT): not read */
	}
}

/* The RELATIVE relocations of PT_DYNAMIC (DT_RELA / DT_REL tables): each addend (RELA) or the word in place (REL) that names code. */
static void seeds_rel(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_elf_info *e, const struct cspan *cs, struct seeds *s)
{
	const unsigned ps = e->elf_class == KGENOME_ELFCLASS_64 ? 8u : 4u, ty8 = relative_type(e->e_machine);
	const int be = e->elf_data == KGENOME_ELFDATA_BE;
	uint32_t i;

	if (!ty8)
		return;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *g = &e->seg[i];
		uint64_t tab[2] = { 0, 0 }, sz[2] = { 0, 0 }, ent[2] = { 3u * ps, 2u * ps }, d;
		unsigned t;

		if (g->type != 2u /* PT_DYNAMIC */ || g->file_off >= c->size)
			continue;
		for (d = g->file_off; d + 2u * ps <= g->file_off + g->file_size && d + 2u * ps <= c->size; d += 2u * ps) {
			const uint64_t tag = rd_word(c->base + d, ps, be), val = rd_word(c->base + d + ps, ps, be);

			if (!tag)
				break;
			if (tag == 7u)
				tab[0] = val;
			else if (tag == 8u)
				sz[0] = val;
			else if (tag == 9u)
				ent[0] = val;
			else if (tag == 17u)
				tab[1] = val;
			else if (tag == 18u)
				sz[1] = val;
			else if (tag == 19u)
				ent[1] = val;
		}
		for (t = 0; t < 2u; t++) {
			uint64_t ro, q;

			if (!tab[t] || !sz[t] || ent[t] < (t ? 2u : 3u) * ps || !kgenome_elf_va_to_off(e, tab[t], 0, &ro) || ro >= c->size)
				continue;
			for (q = 0; q + ent[t] <= sz[t] && ro + q + ent[t] <= c->size; q += ent[t]) {
				const uint64_t info = rd_word(c->base + ro + q + ps, ps, be);
				const unsigned ty = ps == 8u ? (unsigned)(info & 0xffffffffu) : (unsigned)(info & 0xffu);
				uint64_t add, wo;

				if (ty != ty8)
					continue;
				if (!t) {
					add = rd_word(c->base + ro + q + 2u * ps, ps, be);
				} else {                /* REL: the addend is the word the relocation patches */
					const uint64_t r_off = rd_word(c->base + ro + q, ps, be);

					if (!kgenome_elf_va_to_off(e, r_off, ps, &wo) || wo + ps > c->size)
						continue;
					add = rd_word(c->base + wo, ps, be);
				}
				seed_add(s, code_at(c, cs, add), KGENOME_FN_S_POINTER);
			}
		}
	}
}

/* Every pointer-sized word of the `n` file bytes at `a` (loaded at `va0`), aligned in address, outside the code extents and the unwind table [eh_off,
 * eh_off + eh_n), that names code: a callback, a vtable, an init array, the GOT, an import's thunk table. One loop for an ELF's segments and a PE's sections. */
struct wordscan {
	const struct kgenome_fntab_extent *ext;         /* the code extents, left out */
	uint32_t n_ext;
	struct kgenome_fntab_extent skip[4];            /* left out too: an ELF's .eh_frame, its file header, its program header table and its section header
							 * table (T1-D3: e_entry, the segments' and the sections' addresses are words that name code and are no pointer of the
							 * program; a PT_LOAD that maps the section table read .text's sh_addr as a pointer, audit_pmeta_elf PMA-7); len 0 none */
	unsigned ps;                                    /* the pointer size */
	int be;
};

static void words_in(const struct kgenome_diag_wrapper_ctx *c, const struct cspan *cs, const struct wordscan *w, uint64_t a, uint64_t n, uint64_t va0,
		     struct seeds *s)
{
	const struct kgenome_fntab_extent *ext = w->ext;
	const uint32_t n_ext = w->n_ext;
	const unsigned ps = w->ps;
	const int be = w->be;
	uint64_t end;
	uint32_t x;

	if (a >= c->size)
		return;
	end = n < c->size - a ? a + n : c->size;        /* (sizes are the file's: no sum that can wrap) */
	if (va0 % ps)
		a += ps - va0 % ps;
	while (a + ps <= end) {
		uint64_t b = end, skip = 0;

		/* the next stretch with no code extent and no unwind table in it */
		for (x = 0; x < n_ext + 4u; x++) {
			const struct kgenome_fntab_extent *q = x < n_ext ? &ext[x] : &w->skip[x - n_ext];
			const uint64_t xa = q->at, xb = q->at + q->len;

			if (xb <= xa)
				continue;
			if (a >= xa && a < xb)
				skip = xb > skip ? xb : skip;
			else if (xa > a && xa < b)
				b = xa;
		}
		if (skip) {
			a += (skip - a + ps - 1u) / ps * ps;
			continue;
		}
		for (; a + ps <= b; a += ps) {
			const uint64_t v = rd_ptr(c->base + a, ps, be);

			if (v >= cs->lo && v < cs->hi)          /* (code_at's first test, here so a word outside the code costs no call) */
				seed_add(s, code_at(c, cs, v), KGENOME_FN_S_POINTER);
		}
		if (a < b)
			a = b;          /* a stretch shorter than a word before the next extent: on to it (T1-D2: this loop did not end there) */
	}
}

/* Every loaded segment of an ELF, outside the code and .eh_frame. */
/* KNOWN DEFECT ADV-SEEDWORD (2026-12-01, M) [sev M]: seeds_words() seeds every loaded word that is a code address, with no decode check of what it names.
 * Trigger: a data word equal to the address of ASCII text inside .text. Effect: the text becomes a derived function.
 * Reproducer: tests/lib/genome/adv_codedata.c row ADV-C3c. Fix: a seed from a word is suspect until its bytes decode as a plausible run (no long printable run, no rare opcodes). */
static void seeds_words(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_elf_info *e, const struct cspan *cs, const struct kgenome_fntab_extent *ext,
			uint32_t n_ext, struct seeds *s)
{
	struct wordscan w;
	uint32_t i;

	memset(&w, 0, sizeof w);
	w.ext = ext;
	w.n_ext = n_ext;
	w.ps = e->elf_class == KGENOME_ELFCLASS_64 ? 8u : 4u;
	w.be = e->elf_data == KGENOME_ELFDATA_BE;
	(void)kgenome_elf_eh_frame(kof_buf_make(c->base, c->size), e, &w.skip[0].at, &w.skip[0].len);
	w.skip[1].len = e->elf_class == KGENOME_ELFCLASS_64 ? 64u : 52u;
	w.skip[2].at = e->phoff;
	w.skip[2].len = e->phoff < c->size ? (uint64_t)e->phnum * e->phentsize : 0u;
	w.skip[3].at = e->shoff;
	w.skip[3].len = e->shoff < c->size ? (uint64_t)e->shnum * e->shentsize : 0u;
	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++) {
		const struct kgenome_elf_seg *g = &e->seg[i];

		if (g->type == 1u /* PT_LOAD */)
			words_in(c, cs, &w, g->file_off, g->file_size, g->mem_addr, s);
	}
}

/* ---- the seeds a PE's tables give (tier 1 for a PE, 2026-11-30: the same descent as an ELF's, its own tables) ---- */

/* The code at `rva` of the image, as a seed (an RVA the image declares; 0 is no address). */
static void seed_rva(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct cspan *cs, uint64_t rva, uint32_t src,
		     struct seeds *s)
{
	if (rva)
		seed_add(s, code_at(c, cs, p->image_base + rva), src);
}

/* The base relocations (HIGHLOW on x86, DIR64 on x64): the word each one fixes, in data AND in code (an instruction's absolute address, a table in .text),
 * when it is the address of code. Every read is bounded by the directory and the file. */
static void seeds_pe_reloc(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct cspan *cs, struct seeds *s)
{
	const struct kgenome_pe_dir *d;
	uint64_t ro, end, q;

	if (p->n_dirs <= KGENOME_PE_DIR_BASERELOC)
		return;
	d = &p->dir[KGENOME_PE_DIR_BASERELOC];
	if (!d->size || (ro = kgenome_pe_rva_to_off(p, d->rva)) == KGENOME_BROKEN || ro >= c->size)
		return;
	end = d->size < c->size - ro ? ro + d->size : c->size;
	for (q = ro; q + 8u <= end;) {
		const uint64_t page = rd_word(c->base + q, 4u, 0), bs = rd_word(c->base + q + 4u, 4u, 0);
		uint64_t e;

		if (bs < 8u || bs > end - q)
			break;                  /* a block that does not fit its directory: the rest is not read */
		for (e = q + 8u; e + 2u <= q + bs; e += 2u) {
			const unsigned w = (unsigned)rd_word(c->base + e, 2u, 0), ty = w >> 12, sz = ty == 10u ? 8u : ty == 3u ? 4u : 0u;
			uint64_t lo;

			if (!sz || (lo = kgenome_pe_rva_to_off(p, page + (w & 0xfffu))) == KGENOME_BROKEN || lo >= c->size || c->size - lo < sz)
				continue;
			seed_add(s, code_at(c, cs, rd_word(c->base + lo, sz, 0)), KGENOME_FN_S_POINTER);
		}
		q += bs;
	}
}

/* x64: the language handler every UNWIND_INFO of the exception table names (flags EHANDLER / UHANDLER, not a chained entry) and, read as a C scope table
 * (count, then {begin, end, filter, target} records), each scope's filter (a value above 1: 1 is EXCEPTION_EXECUTE_HANDLER) and target. A handler of another
 * language reads its own data there: a scope table is taken only while its records are ranges (end above begin) and its count is at most SCOPE_MAX, and every
 * value must still be the address of code (code_at). No function is taken from the table's own entries (owner 2026-11-30: the walk, not the metadata, finds
 * the functions); these are code the loader's unwinder calls, which no instruction names. */
#define SCOPE_MAX 64u
static void seeds_pe_unwind(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct cspan *cs, struct seeds *s)
{
	const kof_buf f = kof_buf_make(c->base, c->size);
	const struct kgenome_pe_dir *d;
	uint64_t po, i, n;

	if (!p->pe32_plus || p->machine != 0x8664u || p->n_dirs <= KGENOME_PE_DIR_EXCEPTION)
		return;
	d = &p->dir[KGENOME_PE_DIR_EXCEPTION];
	if (!d->size || (po = kgenome_pe_rva_to_off(p, d->rva)) == KGENOME_BROKEN || po >= c->size)
		return;
	n = d->size / 12u;
	for (i = 0; i < n && c->size - po >= 12u * (i + 1u); i++) {
		uint32_t ur, h, cnt, k;
		uint8_t fl, nc;
		uint64_t uo, ho;

		if (!kof_rd_u32(f, po + 12u * i + 8u, 0, &ur) || (uo = kgenome_pe_rva_to_off(p, ur & ~1u)) == KGENOME_BROKEN ||
		    !kof_rd_u8(f, uo, &fl) || !kof_rd_u8(f, uo + 2u, &nc))
			continue;
		fl = (uint8_t)(fl >> 3);
		if (!(fl & 3u) || (fl & 4u))
			continue;               /* no handler, or a chained entry (its handler is its root's) */
		ho = uo + 4u + 2u * (uint64_t)((nc + 1u) & ~1u);
		if (!kof_rd_u32(f, ho, 0, &h))
			continue;
		seed_rva(c, p, cs, h, KGENOME_FN_S_PDATA, s);
		if (!kof_rd_u32(f, ho + 4u, 0, &cnt) || !cnt || cnt > SCOPE_MAX)
			continue;
		for (k = 0; k < cnt; k++) {
			uint32_t b, e, fi, t;

			if (!kof_rd_u32(f, ho + 8u + 16u * k, 0, &b) || !kof_rd_u32(f, ho + 12u + 16u * k, 0, &e) ||
			    !kof_rd_u32(f, ho + 16u + 16u * k, 0, &fi) || !kof_rd_u32(f, ho + 20u + 16u * k, 0, &t) || e <= b)
				break;          /* not a scope table */
			if (fi > 1u)
				seed_rva(c, p, cs, fi, KGENOME_FN_S_PDATA, s);
			seed_rva(c, p, cs, t, KGENOME_FN_S_PDATA, s);
		}
	}
}

/* A start-only table of the image (the export address table, the TLS callbacks, the load configuration's CF guard and SafeSEH lists): its entries as seeds,
 * each with the table's own source bit. */
static void seeds_pe_list(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p,
			  void (*fn)(kof_buf, const struct kgenome_pe_info *, struct kgenome_fntab_list *), struct seeds *s)
{
	struct kgenome_fntab_list l;
	uint32_t i;

	memset(&l, 0, sizeof l);
	fn(kof_buf_make(c->base, c->size), p, &l);
	for (i = 0; i < l.n; i++)
		seed_add(s, l.v[i].off, l.v[i].source);
	if (l.status == KGENOME_NOMEM)
		s->nomem = 1;
	kgenome_fntab_list_free(&l);
}

/* The seeds of a PE: its declared tables, every word of a section outside the code that names code, and its base relocations. */
static void seeds_pe(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_pe_info *p, const struct cspan *cs, const struct kgenome_fntab_extent *ext,
		     uint32_t n_ext, struct seeds *s)
{
	struct wordscan w;
	uint32_t i;

	memset(&w, 0, sizeof w);
	w.ext = ext;
	w.n_ext = n_ext;
	w.ps = p->pe32_plus ? 8u : 4u;

	for (i = 0; i < p->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
		words_in(c, cs, &w, p->sec[i].file_off, p->sec[i].file_size, p->image_base + p->sec[i].mem_rva, s);
	seeds_pe_reloc(c, p, cs, s);
	seeds_pe_unwind(c, p, cs, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_export, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_tls, s);
	seeds_pe_list(c, p, kgenome_fntab_pe_cfg, s);
}

/* ---- the trace in address order ---- */

/* 64 bits of the `starts` bitmap from byte `i` on (bit k: offset 8 * i + k): `i` is a multiple of 8 (a word), so the word is on one page; a page not made
 * reads 0, and nothing past the bitmap's `starts_n` bytes is read. */
static uint64_t starts64(const struct kgenome_diag_walk *wk, uint64_t i)
{
	const uint8_t *g = kgenome_cfg_pdir_get(&wk->starts, i / KGENOME_DIAG_STARTS_PAGE);
	uint64_t v = 0;
	unsigned k;

	if (!g)
		return 0;
	for (k = 0; k < 8u && i + k < wk->starts_n; k++)
		v |= (uint64_t)g[(i + k) % KGENOME_DIAG_STARTS_PAGE] << (8u * k);
	return v;
}

/* The records in address order WITHOUT a sort (2026-11-30, perf idea 1): every record's offset is a bit of `starts` (on_insn sets one bit per record, and the
 * descent reads an offset once), so the rank of the offset among the set bits is the record's place. One pass over the bitmap words of [lo, hi) for the
 * running count, one pass over the records to put each where its rank says. `perm` gets the records' tmp positions in address order. 0 when memory was
 * refused or the bitmap does not hold exactly one bit per record (then no trace is kept, as when the sort was refused). */
/* The address delta of the records, by offset: one interval a delta (a delta is a property of the place, the image map's), at most DSPAN_MAX. */
#define DSPAN_MAX 64u
struct dspan {
	uint64_t lo, hi, delta;
};
struct dspans {
	struct dspan v[DSPAN_MAX];
	uint32_t n, last;               /* `last`: the interval the record before went into */
};

/* Record that the place `at` (of `len` bytes) has `delta`. 0 when the intervals are too many: no trace is kept (said by `capped`). */
static int dspan_add(struct dspans *d, uint64_t at, unsigned len, uint64_t delta)
{
	uint32_t i;

	if (d->n && d->v[d->last].delta == delta) {     /* (the common case: the delta of the record before; one compare a record) */
		struct dspan *v = &d->v[d->last];

		v->lo = at < v->lo ? at : v->lo;
		v->hi = at + len > v->hi ? at + len : v->hi;
		return 1;
	}
	for (i = 0; i < d->n; i++)
		if (d->v[i].delta == delta) {
			d->v[i].lo = at < d->v[i].lo ? at : d->v[i].lo;
			d->v[i].hi = at + len > d->v[i].hi ? at + len : d->v[i].hi;
			d->last = i;
			return 1;
		}
	if (d->n == DSPAN_MAX)
		return 0;
	d->last = d->n;
	d->v[d->n].lo = at;
	d->v[d->n].hi = at + len;
	d->v[d->n++].delta = delta;
	return 1;
}

static int dspan_cmp(const void *a, const void *b)
{
	const uint64_t x = ((const struct dspan *)a)->lo, y = ((const struct dspan *)b)->lo;

	return x < y ? -1 : x > y;
}

/* The next place `starts` holds at or after *pos (the code span's bitmap; ord_rank made sure there are as many as records). A page not made is passed whole. */
static uint64_t starts_next(const struct kgenome_diag_walk *wk, uint64_t *pos)
{
	uint64_t r = *pos - wk->starts_lo;

	for (;;) {
		const uint64_t b = r >> 3, p = b / KGENOME_DIAG_STARTS_PAGE;
		const uint8_t *g = kgenome_cfg_pdir_get(&wk->starts, p);
		unsigned sh, m;

		if (!g) {
			r = kgenome_cfg_pdir_next(&wk->starts, p) * KGENOME_DIAG_STARTS_PAGE * 8u;
			continue;
		}
		sh = (unsigned)(r & 7u);
		m = (unsigned)(g[b % KGENOME_DIAG_STARTS_PAGE] >> sh);
		if (m) {
			r += (unsigned)__builtin_ctz(m);
			break;
		}
		r += 8u - sh;
	}
	*pos = wk->starts_lo + r + 1u;
	return wk->starts_lo + r;
}

/* THE RANK OF A START, by the pages that hold starts (ADV-F3, 2026-12-01: a running count was kept for every 64 offsets of the span, 4 bytes each, 2 MiB for
 * a 32 MiB extent however little was read). `pg` lists the pages made, in order; `word` the running count at each of their words. */
struct start_rank {
	uint64_t *pg;           /* the pages made, ascending */
	uint32_t *first;        /* the index in `word` of each page's first word */
	uint32_t *word;         /* the count of starts before each word of the pages made */
	uint32_t n_pg;
	uint64_t bytes;
};

/* The rank of the start at `at`: the count before its word, and the bits before it in the word. UINT32_MAX when its page is not made. */
static uint32_t start_rank_of(const struct kgenome_diag_walk *wk, const struct start_rank *k, uint64_t at)
{
	const uint64_t rel = at - wk->starts_lo, b = (rel >> 6) * 8u, p = b / KGENOME_DIAG_STARTS_PAGE;
	uint32_t lo = 0, hi = k->n_pg;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (k->pg[mid] < p)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (lo == k->n_pg || k->pg[lo] != p)
		return UINT32_MAX;
	return k->word[k->first[lo] + (uint32_t)((b % KGENOME_DIAG_STARTS_PAGE) / 8u)] +
	       (uint32_t)__builtin_popcountll(starts64(wk, b) & ((1ull << (rel & 63u)) - 1u));
}

static int ord_rank(const struct reach *z, uint64_t lo, uint64_t hi, uint32_t *perm, struct dspans *ds)
{
	const struct kgenome_diag_walk *wk = z->c->wk;
	struct start_rank k = { NULL, NULL, NULL, 0, 0 };
	uint32_t i, sum = 0, ci, n_w = 0;
	uint64_t p, run_end = 0, run_delta = 0;
	size_t q;
	int ok = 0;

	if (!z->n_pos)
		return 1;
	for (p = kgenome_cfg_pdir_next(&wk->starts, 0); p < wk->starts.n_pages; p = kgenome_cfg_pdir_next(&wk->starts, p + 1u)) {
		k.n_pg++;
		n_w += (uint32_t)((starts_page_bytes(wk, p) + 7u) / 8u);
	}
	if (!k.n_pg)
		return 0;
	k.bytes = (uint64_t)k.n_pg * (sizeof *k.pg + sizeof *k.first) + (uint64_t)n_w * sizeof *k.word;
	if (!scratch_charge(z, k.bytes))
		return 0;
	if (!(k.pg = malloc((size_t)k.bytes)))         /* one allocation: the pages (8 bytes each, first), their first words and the words */
		goto out;
	k.first = (uint32_t *)(void *)(k.pg + k.n_pg);
	k.word = k.first + k.n_pg;
	for (i = 0, n_w = 0, p = kgenome_cfg_pdir_next(&wk->starts, 0); p < wk->starts.n_pages; p = kgenome_cfg_pdir_next(&wk->starts, p + 1u), i++) {
		const uint64_t nw = (starts_page_bytes(wk, p) + 7u) / 8u;
		uint64_t w;

		k.pg[i] = p;
		k.first[i] = n_w;
		for (w = 0; w < nw; w++) {
			k.word[n_w++] = sum;
			sum += (uint32_t)__builtin_popcountll(starts64(wk, p * KGENOME_DIAG_STARTS_PAGE + w * 8u));
		}
	}
	if (sum != z->n_pos)
		goto out;
	for (i = 0; i < z->n_pos; i++)
		perm[i] = UINT32_MAX;
	for (i = 0, ci = 0, q = 0; i < z->n_pos && ci < z->n_ch; i++) {      /* (memory: no array of positions, the records are walked, chunk by chunk) */
		const uint8_t *rec;
		uint32_t at, r;

		if (q >= z->tmp_used[ci]) {
			ci++;
			q = 0;
			i--;
			continue;
		}
		rec = z->tmp[ci] + q;
		/* the offset and the delta as the order read carries them: written where they changed */
		if (rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT)
			memcpy(&at, rec + 7u, 4);
		else
			at = (uint32_t)run_end;
		if (rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_DELTA)
			memcpy(&run_delta, rec + 7u + ((rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT) ? 4u : 0u), 8);
		run_end = (uint64_t)at + rec[3];
		if (at < lo || at >= hi || at < wk->starts_lo || !dspan_add(ds, at, rec[3], run_delta))
			break;
		r = start_rank_of(wk, &k, at);
		if (r >= z->n_pos || perm[r] != UINT32_MAX)
			break;
		perm[r] = ci << TMP_SHIFT | (uint32_t)q;
		q += rec[0];
	}
	if (i != z->n_pos)
		goto out;
	qsort(ds->v, ds->n, sizeof *ds->v, dspan_cmp);
	for (i = 1; i < ds->n; i++)
		if (ds->v[i].lo < ds->v[i - 1u].hi)
			goto out;       /* two deltas over one place: not a function of the offset, no trace (a cache: the readers decode) */
	ok = 1;
out:
	free(k.pg);
	scratch_release(z, k.bytes);
	return ok;
}

static int stub_cmp(const void *a, const void *b)
{
	const uint64_t x = ((const struct kgenome_diag_stub *)a)->at, y = ((const struct kgenome_diag_stub *)b)->at;

	return x < y ? -1 : x > y;
}

static int u64_cmp(const void *a, const void *b)
{
	const uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

/* The trace: every record put into the segment (merged extent) that holds it, in address order. The walk is `reach` when every record went in. */
static void trace_build(struct reach *z, const struct kgenome_fntab_extent *seg, uint32_t n_seg)
{
	struct kgenome_diag_wrapper_ctx *c = z->c;
	uint32_t i, s = 0, *perm, di = 0;
	uint64_t perm_bytes, pos;
	struct dspans ds;

	if (!z->keep || !n_seg)
		return;
	if (!c->wk->starts_ok) {
		c->wk->capped = 1;      /* the bitmap was refused: no trace, said */
		return;
	}
	/* KNOWN DEFECT COPY-TRACE (2026-12-02, M) [sev M]: the records exist twice while the trace is built: the read-order chunks (z->tmp) and the address-order trace c->wk->tr that trace_store fills from them (perm, 4 B a record, is the small third).
	 * Root cause: the descent reads in path order and the trace must be in address order, so the records are packed, ranked and COPIED; a record's place in the trace needs the sizes of all the records below it, so the chunks cannot be given back one by one.
	 * Trigger: any ELF/PE the tier-1 walk reaches. Effect: python3.14 chunks 18.9 MB + trace 20.9 MB (+ perm 3.3 MB) live together, 22% of an 86.6 MB heap peak (libcrypto 15.7 + 16.6, 18%). Reproducer: LD_PRELOAD heap shim over kofscanner --heur 2 (NOTE_STATE_2026-12-02.md s.8).
	 * Fix: produce the records into per-address-page buckets (explicit offset), emit and free a page at a time; or two passes (exact sizes by rank, then a read-order placement that frees each chunk). Allocator note: freed 1 MiB chunks return to the OS only if they were mmapped. */
	perm_bytes = (uint64_t)(z->n_pos ? z->n_pos : 1u) * sizeof *perm;
	if (!scratch_charge(z, perm_bytes))
		return;
	if (!(perm = malloc((size_t)perm_bytes))) {
		scratch_release(z, perm_bytes);
		return;
	}
	ds.n = ds.last = 0;
	if (!ord_rank(z, seg[0].at, seg[n_seg - 1u].at + seg[n_seg - 1u].len, perm, &ds)) {
		c->wk->capped = 1;
		free(perm);
		scratch_release(z, perm_bytes);
		return;
	}
	/* THE TRACE'S SIZE, before its one allocation: the records as kept, plus the offset (4) and the delta (8) a record says again at the first of each index stride
	 * and of each segment. A record that follows the one before it in read order says neither, and in address order the record before it is that same one (an
	 * instruction starts once), so the store writes nothing back for it; a record that says them in read order loses them where its predecessor ends at it. The old bound
	 * added 12 bytes for EVERY record that said neither: 30.4 MB of the ledger for the 20.9 MB python3.14's trace holds (M). A stream where two instructions overlap
	 * outgrows this and the store's own growth takes over (trace_store), so the bound is a first allocation and never a limit. */
	c->tr_need = z->n_tmp + 12u * ((uint64_t)z->n_pos / KGENOME_DIAG_WRAPPER_TRACE_EVERY + n_seg + 1u);
	for (i = 0; i < n_seg; i++) {
		struct kgenome_diag_wrapper_seg *g = &c->wk->tseg[i];

		g->lo = seg[i].at;
		g->hi = seg[i].at + seg[i].len;
		g->pos = g->end = c->wk->n_tr;
		g->ix = c->wk->n_ix;
		g->complete = 1;
		g->given_up = 0;
	}
	pos = seg[0].at;
	for (i = 0; i < z->n_pos; i++) {
		const uint8_t *rec = tmp_at(z, perm[i]);
		/* the record of rank i is at the i-th place `starts` holds (ord_rank placed it so) */
		const uint64_t at = starts_next(c->wk, &pos);
		uint64_t delta;

		while (di + 1u < ds.n && at >= ds.v[di].hi)
			di++;
		delta = ds.v[di].delta;
		while (s < n_seg && at >= seg[s].at + seg[s].len)
			s++;
		if (s == n_seg)
			break;
		if (!c->wk->tseg[s].n) {               /* the segment's records begin here: the ones before belong to the segments below */
			c->wk->tseg[s].pos = c->wk->tseg[s].end = c->wk->n_tr;
			c->wk->tseg[s].ix = c->wk->n_ix;
		}
		/* the record as packed in the order read: the store writes its offset and delta where the address order needs them, nothing unpacked */
		kgenome_diag_wrapper_trace_store(c, s, rec, at, rec[3], delta);
	}
	free(perm);
	scratch_release(z, perm_bytes);
	/* the store kept less than the standalone records (2026-11-30, memory: an offset and a delta a record are dropped in order): the rest is given back,
	 * to the allocator and to the ledger the growth was charged to */
	if (c->wk->tr && c->wk->n_tr && c->wk->n_tr < c->wk->cap_tr) {
		uint8_t *nt = realloc(c->wk->tr, c->wk->n_tr);

		if (nt) {
			const uint64_t back = (uint64_t)(c->wk->cap_tr - c->wk->n_tr);

			if (c->wk->lg && c->wk->lg_charged >= back) {
				kgenome_ledger_release(c->wk->lg, back);
				c->wk->lg_charged -= back;
			}
			c->wk->tr = nt;
			c->wk->cap_tr = c->wk->n_tr;
		}
	}
}

/* ---- the walk ---- */

int kgenome_diag_wrapper_reach(struct kgenome_diag_wrapper_ctx *c)
{
	const struct kgenome_obj *obj = c->obj;
	const struct kgenome_elf_info *e = obj->format == KGENOME_FMT_ELF ? kgenome_obj_elf(obj) : NULL;
	const struct kgenome_pe_info *pe = obj->format == KGENOME_FMT_PE ? kgenome_obj_pe(obj) : NULL;
	struct kgenome_fntab_extent ext[KGENOME_DIAG_WALK_SEGS], seg[KGENOME_DIAG_WALK_SEGS];
	struct kgenome_cfg_obj_ext cx[KGENOME_DIAG_WALK_SEGS];
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cell_space sp;
	struct kgenome_budget bud;
	struct reach z;
	struct seeds sd;
	struct cspan cs;
	struct kgenome_fntab_list l;
	uint64_t main_off = KGENOME_BROKEN, start = KGENOME_BROKEN;
	uint32_t n_ext, n_seg = 0, i;
	int ok = 0;

	memset(&z, 0, sizeof z);
	memset(&sd, 0, sizeof sd);
	memset(&l, 0, sizeof l);
	sd.a32 = e && obj->arch == KGENOME_ARCH_ARM;
	z.c = c;
	z.keep = c->wk->tr_on;
	z.mips = e && c->wk->arch == KGENOME_ARCH_MIPS;
	z.pe = pe;
	sd.lg = c->wk->lg;
	/* main's finder's cache and the bitmap below are the walk's memory too: through its allocator, charged to its ledger (M6, 2026-12-01) */
	z.pre.wk = c->wk;
	if ((!e && !pe) || !(c->wk->g = calloc(1, sizeof *c->wk->g)))
		goto out;
	c->wk->mips_gp_known = (uint8_t)(z.mips && mips_gp_of(obj, &c->wk->mips_gp));
	n_ext = kgenome_fntab_code_extents(obj, c->size, ext, KGENOME_DIAG_WALK_SEGS);
	/* the trace's segments: the extents merged where they touch or overlap (.init .plt .text .fini are one run of bytes) */
	{
		struct kgenome_fntab_extent tmp[KGENOME_DIAG_WALK_SEGS];

		memcpy(tmp, ext, (size_t)n_ext * sizeof *tmp);
		for (i = 1; i < n_ext; i++) {           /* insertion sort: a section table's few code sections */
			const struct kgenome_fntab_extent x = tmp[i];
			uint32_t j = i;

			for (; j && tmp[j - 1u].at > x.at; j--)
				tmp[j] = tmp[j - 1u];
			tmp[j] = x;
		}
		for (i = 0; i < n_ext; i++) {
			if (n_seg && tmp[i].at <= seg[n_seg - 1u].at + seg[n_seg - 1u].len) {
				if (tmp[i].at + tmp[i].len > seg[n_seg - 1u].at + seg[n_seg - 1u].len)
					seg[n_seg - 1u].len = tmp[i].at + tmp[i].len - seg[n_seg - 1u].at;
				continue;
			}
			seg[n_seg++] = tmp[i];
		}
	}
	/* the bitmap of reached starts covers the code span, from a 64-bit boundary (the ranks read it a word at a time) */
	if (n_seg) {
		c->wk->starts_lo = seg[0].at & ~(uint64_t)63u;
		c->wk->starts_n = (seg[n_seg - 1u].at + seg[n_seg - 1u].len - c->wk->starts_lo + 7u) / 8u;
	}
	/* refused by the ledger (said there): the walk goes on without it - no trace (the ranks need it) and not `reach`, a cut walk (OVER_BUDGET below); refused
	 * by the allocator: the walk is refused, as before */
	{
		const struct kgenome_cfg_mem wm = { kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, c->wk, kgenome_diag_wrapper_walk_resize };
		const uint64_t n_pages = (c->wk->starts_n + KGENOME_DIAG_STARTS_PAGE - 1u) / KGENOME_DIAG_STARTS_PAGE;

		c->wk->starts_ok = kgenome_cfg_pdir_init(&c->wk->starts, n_pages, &wm);
		if (!c->wk->starts_ok && (!c->wk->lg || kgenome_ledger_room(c->wk->lg) >= (n_pages + KGENOME_CFG_PDIR_N - 1u) / KGENOME_CFG_PDIR_N * sizeof(void *)))
			goto out;
	}
	cs.lo = UINT64_MAX;
	cs.hi = 0;
	for (i = 0; i < n_seg; i++) {
		const uint64_t va = kgenome_image_off_to_addr(obj, seg[i].at);

		cx[i].off = seg[i].at;
		cx[i].len = seg[i].len;
		if (va != KGENOME_BROKEN) {
			cs.lo = va < cs.lo ? va : cs.lo;
			cs.hi = va + seg[i].len > cs.hi ? va + seg[i].len : cs.hi;
		}
	}
	sp = c->sp;
	/* the seeds; the descent reads the last one first (a worklist): main, then the entry, then what the tables name */
	if (e) {
		/* main and the start routine, from the instructions they are found in (kept, and handed to the descent: read once). A PE's main is not
		 * looked for: it is reached from the entry like any callee, and no library anchor is read from it (a PE links its runtime statically
		 * without a libc to set apart: no anchor) */
		sp.held = pre_held;     /* the finder reads what it decoded already (two searches may cross the same bytes), and so does the descent after it */
		sp.held_priv = &z.pre;
		find_main(&sp, &z.pre, obj, &main_off, &start);
		seeds_rel(c, e, &cs, &sd);
		seeds_words(c, e, &cs, seg, n_seg, &sd);
		/* TODO(owner): default applied 2026-11-30 (D12): only .dynsym FUNC symbols (the exports the loader resolves) are seeds; an ET_REL object (.o, .ko) has no
		 * entry and no .dynsym, so its .symtab FUNC symbols seed nothing and the walk reads only what relocations and data words name (audit_pmeta_elf
		 * PMA-4). The alternative is .symtab FUNC (global, or every one) as seeds of an ET_REL. */
		/* KNOWN DEFECT D3-081 (2026-12-01, R) [sev M]: the seeds read .dynsym only (D12 above), so a function nothing calls and only .symtab names is never
		 * read (owner decision D3: unreached code is not decoded). Trigger: corp300/081 (identd), whose identifying function is named in .symtab only. Effect:
		 * the function is not in the table, the diagnose built on it does not match, the file lost its verdict at the tier-1 merge (S1 identity A/B).
		 * Reproducer: kofscanner -v on corp300/081, main before and after tier1-walk. Fix: .symtab FUNC as seeds (D12's alternative) - owner decision. */
		kgenome_fntab_symtab(kof_buf_make(c->base, c->size), e, 1, &l);
		for (i = 0; i < l.n; i++)
			seed_add(&sd, l.v[i].off, KGENOME_FN_S_DYNSYM);
		if (l.status == KGENOME_NOMEM)
			sd.nomem = 1;           /* the exports could not be listed: refused, not a walk short of them */
		kgenome_fntab_list_free(&l);
	} else {
		seeds_pe(c, pe, &cs, seg, n_seg, &sd);
	}
	c->wk->main_off = main_off;
	c->wk->start_off = start;
	seed_add(&sd, obj->entry_off < (uint64_t)-2 ? obj->entry_off : KGENOME_BROKEN, KGENOME_FN_S_ENTRY);
	seed_add(&sd, main_off, KGENOME_FN_S_POINTER);
	if (sd.nomem)
		goto out;
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = cx;
	rq.n_ext = n_seg;
	rq.seed = sd.v;
	rq.n_seed = sd.n;
	rq.want = KGENOME_CFG_OBJ_Q_CODEPTR | KGENOME_CFG_OBJ_Q_SWITCH;
	rq.anchor.root = KGENOME_BROKEN;
	/* an executable with no interpreter (static, static-pie): its library is above the anchor */
	if (e && (e->kind == KGENOME_ELF_K_EXEC || e->kind == KGENOME_ELF_K_PIE_STATIC) && start != KGENOME_BROKEN) {
		rq.anchor.root = start;
		rq.anchor.floor = obj->entry_off;
		rq.anchor.main = main_off;
	}
	rq.on_insn = on_insn;
	rq.on_insn_user = &z;
	/* THE DESCENT'S MEMORY IS THE SCAN'S (T1-D1, fixed 2026-11-30: it was plain malloc under the constant KGENOME_FNTAB_DERIVE_BYTES alone, charged to nothing):
	 * every byte goes through the walk's allocator, charged to the ledger that holds the walk, and its allowance is the smaller of that constant (the DoS bound
	 * of one walk) and what the ledger has left, so the ledger's limit cuts it OVER_BUDGET with what it read (P_DERIVE_CAP), never a refused allocation. */
	memset(&bud, 0, sizeof bud);
	bud.max_bytes = KGENOME_FNTAB_DERIVE_BYTES;
	if (c->wk->lg && kgenome_ledger_room(c->wk->lg) < bud.max_bytes)
		bud.max_bytes = kgenome_ledger_room(c->wk->lg) ? kgenome_ledger_room(c->wk->lg) : 1u;      /* (0 is "no allowance": one byte refuses all) */
	z.bud = &bud;   /* the pages of `starts` made while the descent runs are taken from the ledger's room the allowance follows (starts_set) */
	z.bud_cap = KGENOME_FNTAB_DERIVE_BYTES;         /* (bud.max_bytes before the room cut it) */
	z.bud_room = c->wk->lg ? kgenome_ledger_room(c->wk->lg) : UINT64_MAX;
	c->wk->yield = tmp_yield;
	c->wk->yield_user = &z;
	rq.budget = &bud;
	rq.mem = (struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, c->wk, kgenome_diag_wrapper_walk_resize };
	(void)kgenome_cfg_obj_build(&rq, c->wk->g);
	z.bud = NULL;
	c->wk->yield = NULL;            /* the descent is done: the records are the trace's to make */
	c->wk->yield_user = NULL;
	if ((sd.over || !c->wk->starts_ok) && c->wk->g->status == KGENOME_OK)
		c->wk->g->status = KGENOME_OVER_BUDGET;         /* seeds the ledger did not hold were not read: a cut walk */
	if (c->wk->g->status == KGENOME_OVER_BUDGET && c->wk->lg && bud.max_bytes < KGENOME_FNTAB_DERIVE_BYTES)
		kgenome_ledger_note(c->wk->lg, KGENOME_OVER_BUDGET);     /* the scan's allowance cut it, not the walk's own bound: the scan says so too */
	if (c->wk->g->status == KGENOME_NOMEM || c->wk->g->status == KGENOME_BAD_INPUT)
		goto out;
	if (c->wk->g->status == KGENOME_UNSUPPORTED) {
		ok = 1;                 /* no control-flow rules for the architecture: no walk to read (the readers decode what they read), said by `reach` 0 */
		goto out;
	}
	if ((c->wk->g->status != KGENOME_OK && c->wk->g->status != KGENOME_OVER_BUDGET) || z.nomem)
		goto out;
	/* the call targets the readers use: every entry of the descent (a seed, a direct call's target, a code pointer, a table's entry), and the target of a
	 * one-instruction `jmp X` at such an entry (a thunk: musl's cancellable wrappers jump into syscall()) */
	for (i = 0; i < c->wk->g->n_b; i++) {
		const struct kgenome_cfg_obj_block *b = &c->wk->g->b[i];

		if (!(b->flags & (KGENOME_CFG_OBJ_B_SEED | KGENOME_CFG_OBJ_B_CALLED | KGENOME_CFG_OBJ_B_POINTED)))
			continue;
		if (!kgenome_diag_wrapper_push_u64(&c->wk->tgt, &c->wk->n_tgt, &c->wk->cap_tgt, b->off))
			goto out;
		if (b->n_insn == 1u && b->term == KGENOME_CFG_OBJ_T_JUMP && b->succ[0] != KGENOME_CFG_NONE &&
		    !kgenome_diag_wrapper_push_u64(&c->wk->tgt, &c->wk->n_tgt, &c->wk->cap_tgt, c->wk->g->b[b->succ[0]].off))
			goto out;
	}
	if (c->wk->n_site)
		qsort(c->wk->site, c->wk->n_site, sizeof *c->wk->site, u64_cmp);
	if (c->wk->n_thk)
		qsort(c->wk->thk, c->wk->n_thk, sizeof *c->wk->thk, stub_cmp);
	trace_build(&z, seg, n_seg);
	/* every reached instruction is known (`starts`), whether or not the trace kept it; a descent the allowance cut did not read all it reaches,
	 * so no offset is answered "not code" on its word (T1-D6: a descent refused before its first instruction made every offset not code) - the readers
	 * decode what the walk does not hold, and the table says the cut (P_DERIVE_CAP) */
	c->wk->reach = c->wk->g->status == KGENOME_OK && c->wk->starts_ok;
	ok = 1;
out:
	free(sd.v);
	if (sd.lg)
		kgenome_ledger_release(sd.lg, sd.charged);
	tmp_drop(&z);
	if (z.pre.v)
		kgenome_diag_wrapper_walk_release(c->wk, z.pre.v, (size_t)z.pre.cap * sizeof *z.pre.v);
	return ok;
}
