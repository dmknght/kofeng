/*
 * diag_wrapper_reach.c - THE WALK OF AN ELF OR A PE IS THE DESCENT FROM WHAT RUNS (tier 1; owner 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán cũ
 * của elf", "dĩ nhiên là bỏ walk flat", "đáng lẽ giờ này là PE cũng phải dùng thuật toán mới luôn rồi"). It replaces the linear decode of every executable
 * byte (the old pass_a) for every reader of the walk: the trace, the call targets, the kernel-entry sites (x86 ELF), the import stubs (PE), and the blocks
 * the function table is made of.
 *
 * WHAT IS READ. One recursive descent (celllysis/cfg_obj.c, kgenome_cfg_obj_build) over every executable section (kgenome_fntab_code_extents), from the
 * seeds diag_wrapper_seed.c chooses (an ELF's by the row of its kind - a relocatable object's from its relocations, E18 - a PE's by its tables):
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
 * again), and to the readers registered on the walk (E2). The trace then holds EVERY instruction that was reached and NOTHING else, so an offset it does not hold is not code (`reach`; kgenome_diag_walk_hold answers it as such, kgenome_diag_code_run steps over it): unreached code is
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
#include <kofdebug.h>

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
	/* what the entry phase decoded (diag_walk_ep.c), when it decoded these bytes: answered first, so the descent decodes none of it again */
	struct kgenome_diag_walk_epc *ep;
};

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


struct reach {
	struct kgenome_diag_wrapper_ctx *c;
	struct pre pre;
	/* THE RECORDS, BUCKETED BY ADDRESS AS THEY ARE READ (2026-12-10, COPY-TRACE: they were kept in the order read, ranked, and copied into the address-order trace
	 * while the first copy lived on, 18.9 MB beside 20.9 MB on python3.14). A record goes into the bucket of the 4 KiB page of the code span it lies in, packed
	 * against the record put into that bucket before it (its offset said only where it is not where that one ended; its delta never: `ds` says it), and
	 * trace_build gives each bucket back as the trace takes it, in address order: the two never hold more than the records and one page. */
	struct kgenome_cfg_pdir bk;     /* the buckets, a page of the code span a slot, made when its first record comes (a 256 MiB extent with three instructions holds three) */
	int bk_ok;                      /* the directory's table is made */
	uint64_t bk_charged;            /* what of the buckets (directory and blocks) the walk's ledger holds charged (scratch_charge) */
	uint64_t tr_lo, tr_hi;          /* the extents the trace covers: a record outside them is not placed (`unordered`) */
	struct dspans ds;               /* the address delta of the records, by offset (a delta is a property of the place) */
	int unordered;                  /* a record that cannot be placed (outside the segments, or more deltas than DSPAN_MAX): no trace, said by `capped` in trace_build */
	uint32_t n_pos;                 /* the records kept */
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
	uint64_t bud_held;              /* what the entry phase's descent the walk continues holds already (charged to the ledger: the room does not show it) */
};

/* ---- the instructions main's finder read, handed to the descent ---- */

/* The cache is kept sorted by offset (an insertion: the finder adds a few hundred at most), so the descent's every fetch is a binary search. */
uint32_t kgenome_diag_wrapper_insn_find(const struct kgenome_cell_insn *v, uint32_t n, uint64_t off)
{
	uint32_t lo = 0, hi = n;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (v[mid].at < off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo;
}

static uint32_t pre_find(const struct pre *p, uint64_t off)
{
	return kgenome_diag_wrapper_insn_find(p->v, p->n, off);
}

/* An instruction of a cache sorted by offset, as the decoder wrote it (cursor.c: `at` and `target` are the address's), 0 when the cache does not hold it. */
uint32_t kgenome_diag_wrapper_insn_held(const struct kgenome_cell_insn *v, uint32_t n, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out)
{
	const uint32_t i = n && off >= v[0].at && off <= v[n - 1u].at ? kgenome_diag_wrapper_insn_find(v, n, off) : n;

	if (i < n && v[i].at == off && v[i].at_va == va && v[i].len <= left) {
		*out = v[i];
		out->at = va;
		out->target = out->target_va;
		return out->len;
	}
	return 0;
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

/* The space's `held` for the descent: an instruction the entry phase or main's finder decoded, as the decoder wrote it (cursor.c: `at` and `target` are the
 * address's). */
static uint32_t pre_held(void *priv, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out)
{
	const struct pre *p = priv;
	uint32_t n;

	if (p->ep && (n = kgenome_diag_wrapper_insn_held(p->ep->v, p->ep->n, off, va, left, out)) != 0) {
		p->ep->served++;
		return n;
	}
	return kgenome_diag_wrapper_insn_held(p->v, p->n, off, va, left, out);
}

/* The entry phase's instructions in the order it read them (kgenome_cfg_obj_req.replay): the walk that continues its descent hands each to its readers once. */
static const struct kgenome_cell_insn *ep_replay(void *user, uint32_t i, int *path_start)
{
	const struct kgenome_diag_walk_epc *ep = user;
	const uint64_t at = ep->ro[i] & ~KGENOME_DIAG_EP_RO_PATH;
	const uint32_t k = kgenome_diag_wrapper_insn_find(ep->v, ep->n, at);

	*path_start = (ep->ro[i] & KGENOME_DIAG_EP_RO_PATH) != 0;
	return k < ep->n && ep->v[k].at == at ? &ep->v[k] : NULL;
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
/* KNOWN DEFECT WALK-FINDMAIN-1 (2026-12-17, M) [sev L]: first_call_arg() reads on past a `ret` (and int3, hlt) up to FIND_MAX instructions of bytes no path reaches.
 * Trigger: an entry, or the callee of its first call, that returns before any call. Effect: up to 96 wasted decodes an object (91 of the walk's 101 on the
 * tests/lib/genome/walk_ep.c t_reuse fixture, 10 places), and a call in the unreached bytes may name the start routine (the T1T-7 class).
 * Reproducer: tests/lib/genome/walk_ep.c t_reuse (`d_base > g->n_insn`). Fix: return 0 on a path's end (RET, HLT, an int3 / undecodable byte) */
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
/* KNOWN DEFECT L-F3-1b (2026-12-07, M) [sev M]: find_main() has no rule for the uClibc A32 _start, which loads main from a literal-pool word (`ldr r0,[pc,#imm]`) before `bl __uClibc_main`.
 * Trigger: a stripped uClibc A32 ELF. Effect: main and what only main reaches are not seeded; base reached them only via a misaligned garbage path F3 refuses.
 * Reproducer: one/fixp/f3corp/corp/a32_le_3b5b523cd8d70ca700dc19849e127124 (fix_pipe). Fix: F4 (owner: later): read the A32 literal word given as the first argument. */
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

/* main's finder as the seeds ask it (kgenome_diag_wrapper_seed_req.main_find): what it decodes is kept and handed to the descent through the space's `held`
 * (two searches may cross the same bytes, and the descent reads them after it: decoded once). */
struct mainf {
	struct kgenome_cell_space *sp;
	struct pre *pre;
	const struct kgenome_obj *obj;
};

static void main_find(void *user, uint64_t *main_off, uint64_t *start)
{
	struct mainf *m = user;

	m->sp->held = pre_held;
	m->sp->held_priv = m->pre;
	find_main(m->sp, m->pre, m->obj, main_off, start);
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
 * own address (the caller's `jalr $t9` put it there). `lui` is the one three-operand MOV (rt, $zero, the shifted half; a load is rt and a memory
 * operand since FIXP1 F2); the sequence must start a path and run straight, and the slot read of part 2 still gates the answer. */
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
	if (in->op == KGENOME_CELL_MOV && in->n_op == 2u && in->o[0].kind == KGENOME_CELL_O_REG && in->o[0].reg == MIPS_REG_T9 &&
	    in->o[1].kind == KGENOME_CELL_O_MEM && in->o[1].reg == MIPS_REG_GP && in->o[1].index == KGENOME_CELL_REG_NONE) {
		z->t9_off = (uint64_t)in->o[1].disp;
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

/* A bucket is a list of blocks of BK_BLOCK bytes (a record does not cross one). The slot of the page holds the
 * newest block (a new block goes in front: the order of a bucket is the sort's, never the order read). A block costs 1 KiB and is the only waste: half of one a
 * page. The directory is the descent's sparse one (cfg_private.h), through plain malloc: bk_put runs inside the walk's allocator's yield (bk_yield), so it must not
 * call it. */
#define BK_SHIFT 14u
#define BK_PAGE (1u << BK_SHIFT)
#define BK_BLOCK 1024u
struct tblk {
	struct tblk *next;
	uint32_t used;
	uint32_t end;           /* where the last record put into this bucket ended (a file offset): the next one says its offset only when it is not there */
	uint8_t d[BK_BLOCK - 16u];
};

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
			z->bud->max_bytes = z->bud_room + z->bud_held < z->bud_cap ? z->bud_room + z->bud_held : z->bud_cap;
		}
	}
	g[b % KGENOME_DIAG_STARTS_PAGE] |= (uint8_t)(1u << (rel & 7u));
}

/* THE TRACE'S WORKING MEMORY IS CHARGED TO THE WALK'S LEDGER (T1P-1, fixed 2026-11-30: tmp, perm and rank were plain malloc, outside every allowance): soft, as the
 * trace is (kgenome_ledger_try: it is a cache, a refusal only means the readers decode again, said by `capped`). The records take what room there is; when the
 * descent needs it, the walk's allocator has them give it back (bk_yield: the answer has the room first). It was a reserve of the descent's whole allowance
 * (T1-D1B, 2026-12-01: under an engine ledger as large as that allowance no record was ever kept, every object decoded again). 1 when charged (or no ledger
 * holds the walk). */
static int scratch_charge(const struct reach *z, uint64_t n)
{
	struct kgenome_diag_walk *wk = z->c->wk;

	if (!wk->lg)
		return 1;
	if (!kgenome_ledger_try(wk->lg, n)) {
		KOF_TRACE("[cap] %s:%d trace scratch of %llu bytes refused by the walk's ledger (used %llu, limit %llu): no trace, the readers decode\n", __FILE__, __LINE__, (unsigned long long)n, (unsigned long long)wk->lg->used, (unsigned long long)wk->lg->limit);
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
static void bk_drop(struct reach *z)
{
	const struct kgenome_cfg_mem plain = { NULL, NULL, NULL, NULL };
	uint64_t p;

	if (z->bk_ok) {
		for (p = kgenome_cfg_pdir_next(&z->bk, 0); p < z->bk.n_pages; p = kgenome_cfg_pdir_next(&z->bk, p + 1u)) {
			struct tblk *b = kgenome_cfg_pdir_get(&z->bk, p);

			while (b) {
				struct tblk *nx = b->next;

				free(b);
				b = nx;
			}
		}
		kgenome_cfg_pdir_free(&z->bk, &plain);
	}
	scratch_release(z, z->bk_charged);
	z->bk_ok = 0;
	z->bk_charged = 0;
	z->n_pos = 0;
	z->keep = 0;
}

/* The walk's allocator asks for the room the records hold (the descent needs it): they are given up, the trace will not be kept, said by `capped`. */
static void bk_yield(void *user)
{
	struct reach *z = user;

	if (z->bk_ok) {
		KOF_TRACE("[cap] %s:%d the walk's allocator asked for room (ledger pressure): the trace buckets are given back, no trace\n", __FILE__, __LINE__);
		bk_drop(z);
		z->c->wk->capped = 1;
	}
}

/* The slot of bucket page `pg`, its block of the directory charged to the walk's ledger before it is made; NULL when refused. */
static void **bk_slot(struct reach *z, uint64_t pg)
{
	const struct kgenome_cfg_mem plain = { NULL, NULL, NULL, NULL };
	const uint64_t cost = kgenome_cfg_pdir_cost(&z->bk, pg);
	void **slot;

	if (cost && !scratch_charge(z, cost))
		return NULL;
	slot = kgenome_cfg_pdir_slot(&z->bk, pg, &plain);
	if (!slot) {
		scratch_release(z, cost);
		return NULL;
	}
	z->bk_charged += cost;
	return slot;
}

/* The instruction `in` packed into its page's bucket. 1; 0 when memory was refused (the records are given up, no trace); -1 when the record cannot be made
 * (a wider instruction than it holds: no trace, the readers decode). */
static int bk_put(struct reach *z, const struct kgenome_cell_insn *in)
{
	const struct kgenome_cfg_mem plain = { NULL, NULL, NULL, NULL };
	const uint64_t pg = (in->at - z->c->wk->starts_lo) >> BK_SHIFT;
	uint8_t rec[128];
	struct tblk *t;
	unsigned n;
	void **slot;

	if (!z->bk_ok) {
		const uint64_t np = ((z->c->wk->starts_n << 3) + BK_PAGE - 1u) >> BK_SHIFT, tab = ((np + KGENOME_CFG_PDIR_N - 1u) >> KGENOME_CFG_PDIR_BITS) * sizeof(void *);

		if (!scratch_charge(z, tab))
			return 0;
		if (!kgenome_cfg_pdir_init(&z->bk, np, &plain)) {
			scratch_release(z, tab);
			return 0;
		}
		z->bk_ok = 1;
		z->bk_charged = tab;
	}
	if (pg >= z->bk.n_pages)
		return 0;
	if (!(slot = bk_slot(z, pg)))
		return 0;
	t = *slot;
	/* the offset where the bucket's last record ended is carried (no field), the first of a bucket says it (one past it is "not there"); the delta is never said */
	n = kgenome_diag_wrapper_trace_pack(rec, in, 0, t ? t->end : in->at + 1u, in->at_va - in->at);
	if (!n)
		return -1;
	if (!t || t->used + n > sizeof t->d) {
		struct tblk *nb;

		if (!scratch_charge(z, BK_BLOCK))
			return 0;
		if (!(nb = malloc(sizeof *nb))) {
			scratch_release(z, BK_BLOCK);
			return 0;
		}
		nb->next = t;
		nb->used = 0;
		nb->end = t ? t->end : 0;
		z->bk_charged += BK_BLOCK;
		*slot = t = nb;
	}
	memcpy(t->d + t->used, rec, n);
	t->used += n;
	t->end = (uint32_t)(in->at + in->len);
	return 1;
}

/* KNOWN DEFECT E29-HELD-OBJECT (2026-12-08, M) [sev M]: every instruction the descent reads is packed here into `tmp` and held until the WHOLE object is read
 * (then trace_build, the routes in the making, given back): held instructions follow the object, not the callee-first groups still open. Trigger: any walk with
 * routes or T_CODEMAP. Effect: corp300 019/056/292 walk ledger peak 72.5/83.9/90.5 MB inside the descent, of which tmp 18.9/19.9/22.0 MB (e29/w PROBE lines).
 * Reproducer: e29/w/m0.sh + the E29P probe. Fix: a function-level DFS descent with Tarjan (coordinator decision, design in PROGRESS E29), each group analysed
 * at its close (CFG, wrapper summary + pass B, sweep, codemap) and its records given back; REV-D3 goes with it. */
static uint64_t on_insn(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct reach *z = user;
	struct kgenome_diag_wrapper_ctx *c = z->c;

	if (z->keep && !z->unordered) {
		int put;

		if (z->n_pos == UINT32_MAX) {
			z->keep = 0;
		} else if (!c->wk->starts_ok || in->at < z->tr_lo || in->at >= z->tr_hi || in->at < c->wk->starts_lo ||
			   !dspan_add(&z->ds, in->at, in->len, in->at_va - in->at)) {
			z->unordered = 1;       /* not placeable in the trace's segments (trace_build says it: no trace, `capped`) */
		} else if ((put = bk_put(z, in)) > 0) {
			z->n_pos++;
		} else if (put < 0) {
			z->keep = 0;            /* a record that cannot be made: no trace (the readers decode, as with no walk) */
		} else {
			bk_drop(z);
		}
	}
	if (c->wk->starts_ok && in->at >= c->wk->starts_lo && (in->at - c->wk->starts_lo) >> 3 < c->wk->starts_n)
		starts_set(z, in->at - c->wk->starts_lo);
	if (c->wk->sites && kgenome_diag_wrapper_entry_test(c, in->op, in->n_op && in->o[0].kind == KGENOME_CELL_O_IMM && in->o[0].imm == 0x80u, in->at) &&
	    !kgenome_diag_wrapper_push_u64(&c->wk->site, &c->wk->n_site, &c->wk->cap_site, in->at))
		z->nomem = 1;
	if (z->pe && in->op == KGENOME_CELL_JMP && (in->flags & KGENOME_CELL_F_INDIRECT) && !pe_stub(z, in))
		z->nomem = 1;
	if (c->wk->want || c->wk->n_obs) kgenome_diag_walk_report(c->wk, c->obj, in, path_start);  /* the walk's readers (E2, diag_walk_obs.c); none registered, no call (E2b) */
	return z->mips ? mips_step(z, in, path_start) : KGENOME_BROKEN;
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

/* The starts the bitmap holds, all pages: the records' count when every record set exactly one bit (an instruction read twice, or a bit set with no record, makes
 * the two differ, and then no trace is kept: the readers decode, as when the ranks failed). */
static uint64_t starts_count(const struct kgenome_diag_walk *wk)
{
	uint64_t n = 0, p, w;

	for (p = kgenome_cfg_pdir_next(&wk->starts, 0); p < wk->starts.n_pages; p = kgenome_cfg_pdir_next(&wk->starts, p + 1u))
		for (w = 0; w < (starts_page_bytes(wk, p) + 7u) / 8u; w++)
			n += (uint64_t)__builtin_popcountll(starts64(wk, p * KGENOME_DIAG_STARTS_PAGE + w * 8u));
	return n;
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

/* The trace: every record put into the segment (merged extent) that holds it, in address order, a page of the code span at a time: the page's bucket is sorted by
 * the offset it carries and given back as the trace takes it. The walk is `reach` when every record went in. */
struct ordrec {
	uint32_t off;
	const uint8_t *rec;
};

static int off_cmp(const void *a, const void *b)
{
	const uint32_t x = ((const struct ordrec *)a)->off, y = ((const struct ordrec *)b)->off;

	return x < y ? -1 : x > y;
}

static void trace_build(struct reach *z, const struct kgenome_fntab_extent *seg, uint32_t n_seg)
{
	struct kgenome_diag_wrapper_ctx *c = z->c;
	struct kgenome_diag_walk *wk = c->wk;
	uint32_t i, s = 0, di = 0;
	struct ordrec *ord = NULL;
	uint64_t pg, ord_bytes = 0, ord_cap = 0;
	int done = 0;

	if (!z->keep || !n_seg)
		return;
	if (!wk->starts_ok || z->unordered) {
		KOF_TRACE("[cap] %s:%d no trace: starts bitmap %s, records %s\n", __FILE__, __LINE__, wk->starts_ok ? "made" : "refused", z->unordered ? "with no place in the segments" : "placed");
		wk->capped = 1;         /* the bitmap was refused, or a record has no place: no trace, said */
		return;
	}
	/* (COPY-TRACE, fixed 2026-12-10: the records were kept in the order read, ranked by the bitmap into a `perm` and copied into the trace while the chunks lived on
	 * (python3.14: 18.9 MB beside 20.9 MB, 22% of an 86.6 MB heap peak, M). They are bucketed by address as they are read (on_insn), so what is held is the records
	 * once and the trace grows as the buckets are given back.) */
	if (starts_count(wk) != z->n_pos) {
		KOF_TRACE("[cap] %s:%d no trace: %llu records for %llu starts (an instruction read twice, or a start with no record)\n", __FILE__, __LINE__, (unsigned long long)z->n_pos, (unsigned long long)starts_count(wk));
		wk->capped = 1;         /* an instruction read twice, or a start with no record: no trace (a cache) */
		return;
	}
	if (z->n_pos) {
		qsort(z->ds.v, z->ds.n, sizeof *z->ds.v, dspan_cmp);
		for (i = 1; i < z->ds.n; i++)
			if (z->ds.v[i].lo < z->ds.v[i - 1u].hi) {
				KOF_TRACE("[cap] %s:%d no trace: two deltas over one place (%llu..%llu), not a function of the offset\n", __FILE__, __LINE__, (unsigned long long)z->ds.v[i].lo, (unsigned long long)z->ds.v[i - 1u].hi);
				wk->capped = 1; /* two deltas over one place: not a function of the offset, no trace (a cache: the readers decode) */
				return;
			}
	}
	/* one page's records, sorted by their offset: room for the page with the most records (one pass over the records' lengths; an object of a few instructions holds
	 * a few slots, and never the page's worth of a byte a record) */
	{
		uint64_t most = 1, p;

		for (p = kgenome_cfg_pdir_next(&z->bk, 0); p < z->bk.n_pages; p = kgenome_cfg_pdir_next(&z->bk, p + 1u)) {
			const struct tblk *t;
			uint64_t m = 0;

			for (t = kgenome_cfg_pdir_get(&z->bk, p); t; t = t->next) {
				uint32_t q;

				for (q = 0; q < t->used; q += t->d[q])
					m++;
			}
			if (m > most)
				most = m;
		}
		ord_bytes = most * sizeof *ord;
		ord_cap = most;
	}
	if (!scratch_charge(z, ord_bytes))
		return;
	if (!(ord = malloc((size_t)ord_bytes))) {
		scratch_release(z, ord_bytes);
		return;
	}
	/* (the trace is NOT sized up front: that took the whole trace while every bucket was still held, the two copies this replaces; it grows with the pages given back, in the store) */
	for (i = 0, wk->n_tseg = n_seg; i < n_seg; i++) {        /* the segments the trace keeps (WH-1): these, with their ranges */
		struct kgenome_diag_wrapper_seg *g = &wk->tseg[i];

		g->lo = seg[i].at;
		g->hi = seg[i].at + seg[i].len;
		g->pos = g->end = wk->n_tr;
		g->ix = wk->n_ix;
		g->complete = 1;
		g->given_up = 0;
	}
	for (pg = kgenome_cfg_pdir_next(&z->bk, 0); pg < z->bk.n_pages && !done; pg = kgenome_cfg_pdir_next(&z->bk, pg + 1u)) {
		const struct tblk *t;
		uint32_t n = 0, k;

		{
			/* the blocks are newest first: turned about, the records are in the order they were put, and each offset is where the one before ended unless it says so */
			struct tblk *rv = NULL, *nx;
			uint32_t prev_end = 0;

			for (nx = kgenome_cfg_pdir_get(&z->bk, pg); nx; ) {
				struct tblk *nn = nx->next;

				nx->next = rv;
				rv = nx;
				nx = nn;
			}
			*bk_slot(z, pg) = rv;
			for (t = rv; t; t = t->next) {
				uint32_t q = 0;

				while (q < t->used) {
					const uint8_t *rec = t->d + q;
					uint32_t a32 = prev_end;

					if (n >= ord_cap)
						goto bad;               /* (cannot be, the count checked: but never an overrun) */
					if (rec[1] & KGENOME_DIAG_WRAPPER_TRACE_HAS_AT)
						memcpy(&a32, rec + 7, 4);
					ord[n].off = a32;
					ord[n].rec = rec;
					prev_end = a32 + rec[3];
					n++;
					q += rec[0];
				}
			}
		}
		qsort(ord, n, sizeof *ord, off_cmp);
		for (k = 0; k < n; k++) {
			const uint8_t *rec = ord[k].rec;
			const uint64_t at = ord[k].off;
			uint64_t delta;

			while (di + 1u < z->ds.n && at >= z->ds.v[di].hi)
				di++;
			delta = z->ds.v[di].delta;
			while (s < n_seg && at >= seg[s].at + seg[s].len)
				s++;
			if (s == n_seg) {
				done = 1;
				break;
			}
			if (!wk->tseg[s].n) {               /* the segment's records begin here: the ones before belong to the segments below */
				wk->tseg[s].pos = wk->tseg[s].end = wk->n_tr;
				wk->tseg[s].ix = wk->n_ix;
			}
			/* the record as packed: the store writes its offset and delta where the address order needs them, nothing unpacked */
			kgenome_diag_wrapper_trace_store(c, s, rec, at, rec[3], delta);
		}
		/* this page's records are in the trace: given back now (the point of the buckets) */
		{
			struct tblk *b = kgenome_cfg_pdir_get(&z->bk, pg);
			void **sl = bk_slot(z, pg);

			while (b) {
				struct tblk *nx = b->next;

				free(b);
				scratch_release(z, BK_BLOCK);
				z->bk_charged -= BK_BLOCK;
				b = nx;
			}
			if (sl)
				*sl = NULL;
		}
	}
bad:
	free(ord);
	scratch_release(z, ord_bytes);
	/* the store kept less than the standalone records (2026-11-30, memory: an offset and a delta a record are dropped in order): the rest is given back,
	 * to the allocator and to the ledger the growth was charged to */
	if (wk->tr && wk->n_tr && wk->n_tr < wk->cap_tr) {
		uint8_t *nt = realloc(wk->tr, wk->n_tr);

		if (nt) {
			const uint64_t back = (uint64_t)(wk->cap_tr - wk->n_tr);

			if (wk->lg && wk->lg_charged >= back) {
				kgenome_ledger_release(wk->lg, back);
				wk->lg_charged -= back;
			}
			wk->tr = nt;
			wk->cap_tr = wk->n_tr;
		}
	}
}

/* ---- the walk ---- */

uint32_t kgenome_diag_walk_spans(const struct kgenome_obj *obj, uint64_t size, struct kgenome_fntab_extent *seg, uint32_t cap)
{
	struct kgenome_fntab_extent tmp[KGENOME_DIAG_WALK_SEGS];
	uint32_t n_ext, n_seg = 0, i;

	if (cap > KGENOME_DIAG_WALK_SEGS)
		cap = KGENOME_DIAG_WALK_SEGS;
	n_ext = kgenome_fntab_code_extents(obj, size, tmp, cap);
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
	return n_seg;
}

int kgenome_diag_wrapper_reach(struct kgenome_diag_wrapper_ctx *c)
{
	const struct kgenome_obj *obj = c->obj;
	const struct kgenome_elf_info *e = obj->format == KGENOME_FMT_ELF ? kgenome_obj_elf(obj) : NULL;
	const struct kgenome_pe_info *pe = obj->format == KGENOME_FMT_PE ? kgenome_obj_pe(obj) : NULL;
	struct kgenome_fntab_extent seg[KGENOME_DIAG_WALK_SEGS];
	struct kgenome_cfg_obj_ext cx[KGENOME_DIAG_WALK_SEGS];
	struct kgenome_cfg_obj_req rq;
	struct kgenome_cell_space sp;
	struct kgenome_budget bud;
	struct reach z;
	struct kgenome_diag_wrapper_seeds sd;
	struct kgenome_diag_wrapper_cspan cs;
	struct mainf mf;
	uint64_t main_off = KGENOME_BROKEN, start = KGENOME_BROKEN;
	uint32_t n_seg = 0, i;
	unsigned want = 0;
	int ok = 0, anchor = 0;

	memset(&z, 0, sizeof z);
	memset(&sd, 0, sizeof sd);
	z.c = c;
	z.keep = c->wk->tr_on;
	z.mips = e && c->wk->arch == KGENOME_ARCH_MIPS;
	z.pe = pe;
	sd.lg = c->wk->lg;
	/* main's finder's cache and the bitmap below are the walk's memory too: through its allocator, charged to its ledger (M6, 2026-12-01) */
	z.pre.wk = c->wk;
	if (!(c->wk->g = calloc(1, sizeof *c->wk->g)))
		goto out;
	c->wk->mips_gp_known = (uint8_t)(z.mips && mips_gp_of(obj, &c->wk->mips_gp));
	/* the trace's segments: the extents merged where they touch or overlap (kgenome_diag_walk_spans, the entry phase's too) */
	n_seg = kgenome_diag_walk_spans(obj, c->size, seg, KGENOME_DIAG_WALK_SEGS);
	/* the bitmap of reached starts covers the code span, from a 64-bit boundary (its words are counted a word at a time) */
	if (n_seg) {
		z.tr_lo = seg[0].at;
		z.tr_hi = seg[n_seg - 1u].at + seg[n_seg - 1u].len;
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
	/* WHAT THE ENTRY PHASE DECODED IS NOT DECODED AGAIN (diag_walk_ep.c): its cache of these bytes answers the descent (and main's finder) first */
	c->wk->ep_served = 0;
	if (c->wk->ep.n && c->wk->ep.base == c->base && c->wk->ep.size == c->size) {
		z.pre.ep = &c->wk->ep;
		z.pre.ep->served = 0;
		sp.held = pre_held;
		sp.held_priv = &z.pre;
	}
	/* the seeds (diag_wrapper_seed.c: the one dispatch, an ELF's by its kind) */
	{
		struct kgenome_diag_wrapper_seed_req x;

		memset(&x, 0, sizeof x);
		x.c = c;
		x.e = e;
		x.pe = pe;
		x.cs = &cs;
		x.seg = seg;
		x.n_seg = n_seg;
		x.main_find = main_find;
		x.main_user = &mf;
		x.sd = &sd;
		mf.sp = &sp;
		mf.pre = &z.pre;
		mf.obj = obj;
		kgenome_diag_wrapper_seed(&x);
		main_off = x.main_off;
		start = x.start;
		want = x.want;
		anchor = x.anchor;
	}
	c->wk->main_off = main_off;
	c->wk->start_off = start;
	if (sd.nomem)
		goto out;
	memset(&rq, 0, sizeof rq);
	rq.sp = &sp;
	rq.ext = cx;
	rq.n_ext = n_seg;
	rq.seed = sd.v;
	rq.n_seed = sd.n;
	rq.want = want;
	rq.anchor.root = KGENOME_BROKEN;
	/* an executable with no interpreter (static, static-pie): its library is above the anchor */
	if (anchor && start != KGENOME_BROKEN) {
		rq.anchor.root = start;
		rq.anchor.floor = obj->entry_off;
		rq.anchor.main = main_off;
	}
	rq.on_insn = on_insn;
	rq.on_insn_user = &z;
	rq.regions = c->wk->regions;
	rq.entry = obj->entry_off;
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
	c->wk->yield = bk_yield;
	c->wk->yield_user = &z;
	rq.budget = &bud;
	rq.mem = (struct kgenome_cfg_mem){ kgenome_diag_wrapper_walk_alloc, kgenome_diag_wrapper_walk_release, c->wk, kgenome_diag_wrapper_walk_resize };
	/* THE GRAPH IS BUILT ONCE (EPWALK-GRAPH-REBUILD fixed 2026-12-18; owner: "sửa chỉ dựng đồ thị đúng 1 lần duy nhất"): the entry phase kept its descent OPEN on this
	 * holder (diag_walk_ep.c: the map, the leaders, the records, the paused paths; no block laid out). The walk continues it (kgenome_cfg_obj_finish): the phase's
	 * instructions go to the readers once, in the order the phase read them (ep_replay), the paused paths and the pending places are read on, then the walk's own
	 * seeds, and the blocks are laid out once. Where it cannot (kgenome_cfg_obj_resumable: a static object's library rule, a relocatable object's holes, a phase cut
	 * by its allowance, other extents, a replay that is not whole) the phase's descent is given back and the walk builds its own from the start - the instructions
	 * still come from the phase's cache, decoded once. Which one ran is said (ep_adopt_why, kgenome_diag_walk_ep_adopted). The final graph may differ from a walk
	 * made alone: what is order-dependent in the descent (ADV-OVERLAP, cfg_obj.c push) sees the phase's paths first. */
	c->wk->ep_adopt_why = KGENOME_CFG_OBJ_R_NONE;
	c->wk->ep_adopted = 0;
	if (c->wk->ep.g && c->wk->ep.base == c->base && c->wk->ep.size == c->size) {
		struct kgenome_cfg_obj *pg = c->wk->ep.g;

		rq.replay = ep_replay;
		rq.replay_user = &c->wk->ep;
		rq.n_replay = c->wk->ep.n_ro;
		z.bud_held = kgenome_cfg_obj_held(pg);
		if (z.bud_room != UINT64_MAX)
			bud.max_bytes = z.bud_cap < z.bud_room + z.bud_held ? z.bud_cap : z.bud_room + z.bud_held;
		c->wk->ep_adopt_why = kgenome_cfg_obj_resumable(pg, &rq);
		if (c->wk->ep_adopt_why == KGENOME_CFG_OBJ_R_OK) {
			c->wk->g_bytes += c->wk->ep.g_bytes;    /* its bytes are the walk's from here (diag_wrapper_walk.c, the allocator's two counts) */
			c->wk->g_charged += c->wk->ep.g_charged;
			c->wk->ep.g_bytes = c->wk->ep.g_charged = 0;
			c->wk->ep.g = NULL;
			free(c->wk->g);
			c->wk->g = pg;
			c->wk->ep_adopted = pg->n_insn;
			KOF_TRACE("[walk] continues the entry phase's descent: %llu instructions read once\n", (unsigned long long)pg->n_insn);
			(void)kgenome_cfg_obj_finish(&rq, c->wk->g);
		} else {
			KOF_TRACE("[walk] builds its graph from the start: the entry phase's descent cannot be continued (reason %u)\n", c->wk->ep_adopt_why);
			kgenome_diag_walk_ep_drop_graph(c->wk);
			z.bud_held = 0;
			bud.max_bytes = KGENOME_FNTAB_DERIVE_BYTES;     /* (the walk's own allowance, as below: what the ledger has left now that the phase's bytes went back) */
			if (c->wk->lg && kgenome_ledger_room(c->wk->lg) < bud.max_bytes)
				bud.max_bytes = kgenome_ledger_room(c->wk->lg) ? kgenome_ledger_room(c->wk->lg) : 1u;
			z.bud_room = c->wk->lg ? kgenome_ledger_room(c->wk->lg) : UINT64_MAX;
			rq.replay = NULL;
			rq.n_replay = 0;
		}
	}
	if (c->wk->ep_adopt_why != KGENOME_CFG_OBJ_R_OK)
		(void)kgenome_cfg_obj_build(&rq, c->wk->g);
	if (z.pre.ep)
		c->wk->ep_served = z.pre.ep->served;
	z.bud = NULL;
	c->wk->yield = NULL;            /* the descent is done: the records are the trace's to make */
	c->wk->yield_user = NULL;
	if ((sd.over || !c->wk->starts_ok) && c->wk->g->status == KGENOME_OK) {
		KOF_TRACE("[cut] %s:%d walk cut: seeds refused by the ledger %d, starts bitmap %s\n", __FILE__, __LINE__, (int)sd.over, c->wk->starts_ok ? "made" : "refused");
		c->wk->g->status = KGENOME_OVER_BUDGET;         /* seeds the ledger did not hold were not read: a cut walk */
	}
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
	bk_drop(&z);
	if (z.pre.v)
		kgenome_diag_wrapper_walk_release(c->wk, z.pre.v, (size_t)z.pre.cap * sizeof *z.pre.v);
	return ok;
}
