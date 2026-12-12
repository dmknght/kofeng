/*
 * fntab_derive.c - THE FUNCTIONS OF THE WALK'S BLOCKS (fntab_build_walk.c): which blocks are entries and which blocks each entry owns. Nothing is decoded;
 * the blocks are the tier-1 walk's (phenotype/diag_wrapper_reach.c, celllysis/cfg_obj.c), every instruction of them decoded once.
 *
 * WHAT A FUNCTION IS HERE, one rule each:
 *   entry   a block a seed starts (source DERIVED_SEED, beside the seed's own bits), a direct call's target (DERIVED_CALL), a code pointer an instruction makes
 *           (POINTER), or a tail jump's target across something else (DERIVED_JUMP, promote_jumps, PM5-D1). Any other jump's target is a block of the function
 *           that reaches it; a place only a jump table and data words name is a case (is_entry).
 *   body    the blocks its entry reaches through successors and jump-table cases without entering another entry: a jump or a fall into another entry is a
 *           TAIL CALL, not body.
 *   extent  the union of its blocks: the run of contiguous blocks that holds the entry is the first range (off, len), every other run a further range
 *           (kgenome_funcs_range). No padding is claimed (owner 2026-11-30: "mấy cái padding bỏ mẹ nó đi"). end_source REACH, trust DERIVED (never HIGH).
 *   flags   INCOMPLETE: a block ends in an indirect jump no table was read for, or a path ran out of the code or the work bound; BROKEN: a path ran into bytes
 *           that decode as nothing or into the middle of another instruction; ASSUMED_RET: resolved as returning by assumption (a recursion cycle); SHARED:
 *           a block another entry reaches too, owned by the entry with the lower offset.
 * NAMED LIMITS, each with the next algorithm: a function reached only through a pointer built at run time (deeper analysis); a jump table the one reader
 * does not resolve (backward slicing); a function whose only return is through what it calls via a register (assumed to return).
 */
#include "fntab_build_private.h"
#include <celllysis/space.h>
#include <celllysis/cfg.h>
#include <kofdebug.h>

/* The seed bits of the entry the descent made for `off` (g->e, sorted by off), 0 when no seed starts there. */
static uint32_t seed_src(const struct kgenome_cfg_obj *g, uint64_t off)
{
	uint32_t lo = 0, hi = g->n_e;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (g->e[mid].off < off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < g->n_e && g->e[lo].off == off ? g->e[lo].src : 0u;
}

/*
 * Which blocks are entries: a direct call's target, a seed (a declared start; for an ELF's walk the entry point, main, an export, a word of data or a
 * relocation that names code), and a code pointer an instruction makes (the ELF walk's Q_CODEPTR).
 * A place a JUMP TABLE names is a case of the function that reads the table: a word of data or a code pointer that also names it (the table read as words)
 * does not make it a function; a seed some other source declares (the entry point, an export, a declared start) still does.
 * TODO(owner): default applied 2026-11-30 (tier 1, HANDOFF item 3: a data-word seed that is also a resolved switch target is not an entry); the alternative is
 * an entry at every case of a table that a data word names.
 */
static int is_entry(const struct kgenome_cfg_obj *g, uint32_t b)
{
	const struct kgenome_cfg_obj_block *x = &g->b[b];

	if (x->flags & KGENOME_CFG_OBJ_B_CALLED)
		return 1;
	if (!(x->flags & (KGENOME_CFG_OBJ_B_SEED | KGENOME_CFG_OBJ_B_POINTED)))
		return 0;
	if (!(x->flags & KGENOME_CFG_OBJ_B_SWITCHED))
		return 1;
	return (x->flags & KGENOME_CFG_OBJ_B_SEED) && (seed_src(g, x->off) & (uint32_t)~KGENOME_FN_S_POINTER) != 0;
}

/* What the descent says of a function's blocks, as the table's flags. */
static uint16_t block_flags(const struct kgenome_cfg_obj_block *b)
{
	if (b->term == KGENOME_CFG_OBJ_T_SWITCH && b->n_sw)
		return 0;               /* a read jump table: its cases are followed */
	if (b->term == KGENOME_CFG_OBJ_T_INDIRECT || b->term == KGENOME_CFG_OBJ_T_SWITCH)
		return KGENOME_FN_F_INCOMPLETE;
	if (!b->stop)
		return 0;               /* (a T_STOP block always says why; so does a conditional branch whose fall-through stopped, T1T-4) */
	return b->stop == KGENOME_CFG_OBJ_W_UNDECODABLE || b->stop == KGENOME_CFG_OBJ_W_OVERLAP ? KGENOME_FN_F_BROKEN : KGENOME_FN_F_INCOMPLETE;
}

/* The bodies: each entry, in address order, owns the blocks it reaches that no entry before it owns (succ[0] the target, succ[1] the fall-through; neither
 * enters another entry, `isent`). A block an earlier entry owns stays that entry's (it is SHARED: shared_of() says so for both functions). `own` gets the
 * entry's index per block (KGENOME_CFG_NONE: none). */
static void bodies(const struct kgenome_cfg_obj *g, const uint8_t *isent, const uint32_t *ent, uint32_t n_ent, uint32_t *own, uint32_t *stk)
{
	uint32_t e;

	for (e = 0; e < g->n_b; e++)
		own[e] = KGENOME_CFG_NONE;
	for (e = 0; e < n_ent; e++) {
		uint32_t n = 0;

		own[ent[e]] = e;
		stk[n++] = ent[e];
		while (n) {
			const uint32_t b = stk[--n];

			for (uint32_t k = 0; k < 2u + g->b[b].n_sw; k++) {
				const uint32_t t = k < 2u ? g->b[b].succ[k] : g->sw[g->b[b].sw_first + k - 2u];

				if (t == KGENOME_CFG_NONE || isent[t] || own[t] != KGENOME_CFG_NONE)
					continue;
				own[t] = e;
				stk[n++] = t;
			}
		}
	}
}

/*
 * A TAIL JUMP ACROSS SOMETHING ELSE STARTS A FUNCTION (PM5-D1, coordinator 2026-11-16). The body rule ("a jump to another entry is a tail call, a jump to any
 * other place is body") gave a function the code of another one when that one is reached ONLY by a tail jump (stripped twins: __uClibc_init absorbed
 * _stdio_init, raise absorbed kill, _start_c absorbed __libc_start_main: 93 of 1824 ends). A block `t` of entry e's body becomes an entry of its own (source
 * DERIVED_JUMP) when (1) a direct unconditional jump of e's body goes to it, (2) nothing of e's body reaches it by a fall-through, a conditional branch or a
 * jump-table case, (3) the run of contiguous blocks that holds it is not the entry's own run, and (4) it does not free a frame it did not build (below).
 * Facts of the blocks only: nothing is decoded.
 * The walk keeps no padding (owner 2026-11-30), so the gap to the body's nearest other run is never taken for an alignment hole of the body: measured
 * 2026-11-30 with the gap left out of every body instead, every C++ function entered by a thunk's tail jump was lost (dynamic x86-64 fnptr 98.97% -> 66.5%).
 * `bl`/`cnt`: every entry's blocks in address order, entry by entry (cnt[e] ends e's slice); `pos`: a block's place in its slice; `pred` scratch.
 * Answers the number of blocks promoted.
 */
struct promo {
	const struct kgenome_cfg_obj *g;
	uint8_t *isent;                 /* per block: 1 an entry of the descent, 2 promoted here, 0 not an entry */
	const uint32_t *own, *bl, *cnt, *pos;
	uint8_t *pred;                  /* scratch, per block */
};

/* A PLACE THAT FREES A FRAME IT DID NOT BUILD IS NO FUNCTION (T1-D9 / T1-D10, fixed 2026-11-30). Bytes no path reached separate two runs (no padding is
 * known), so a jmp across dead code, a switch's unresolved cases or a literal pool to the function's own epilogue met (1)-(3) and the epilogue became a
 * function: a stdcall body lost its `ret N`, a caller's tail jump returned what nothing solved. What tells the two apart is what a tail call IS: a jump
 * that leaves with the stack as the function was entered, so the place it reaches never starts by freeing stack. (4): the target's block does not
 * free stack before it takes some (KGENOME_CFG_OBJ_K_FREES, the descent's fact of the block's own instructions, kgenome_cfg_isa_sp). Rejected: "only
 * another body's block separates" (measured on the lib tests: a thunk's tail-called function placed after it became the thunk's body, lineage_chain
 * 27 -> 31, fntab_derive 0 -> 7). LIMIT: x86 rows only (other rows say UNKNOWN: the old rule); an epilogue whose first block does not move the stack
 * (`mov eax, [ebp-4]; test; je` before the `leave`) is still promoted - next: the first stack move on the target's own path, block by block. */
/* KNOWN DEFECT ADV-COLDJMP (2026-12-01, M) [sev M]: promote_jumps() turns an unconditional jmp across another function into a new function (DERIVED_JUMP), also for a cold part with no prologue that jumps back.
 * Trigger: F: test; jnz HOT; jmp COLD; ... COLD (after G): inc eax; jmp back into F. Effect: the cold part becomes a function of its own and is no range of F.
 * Reproducer: tests/lib/genome/adv_build.c row ADV-G2c. Fix: a target with no prologue whose path returns into the jumping function is a range of that function. */
static uint32_t promote_jumps(const struct promo *q)
{
	const struct kgenome_cfg_obj *g = q->g;
	const uint32_t *own = q->own, *bl = q->bl, *cnt = q->cnt, *pos = q->pos;
	uint8_t *isent = q->isent, *pred = q->pred;
	uint32_t b, n = 0;

	for (b = 0; b < g->n_b; b++)
		pred[b] = 0;
	/* bit 1: a direct unconditional jump of the same body goes to it; bit 2: a fall-through or a conditional branch of the same body does */
	for (b = 0; b < g->n_b; b++) {
		const struct kgenome_cfg_obj_block *x = &g->b[b];

		if (own[b] == KGENOME_CFG_NONE)
			continue;
		if (x->succ[0] != KGENOME_CFG_NONE && own[x->succ[0]] == own[b])
			pred[x->succ[0]] |= x->term == KGENOME_CFG_OBJ_T_JUMP ? 1u : 2u;
		if (x->succ[1] != KGENOME_CFG_NONE && own[x->succ[1]] == own[b])
			pred[x->succ[1]] |= 2u;
		for (uint32_t k = 0; k < x->n_sw; k++)          /* a case of the body's own jump table is reached as a branch is */
			if (own[g->sw[x->sw_first + k]] == own[b])
				pred[g->sw[x->sw_first + k]] |= 2u;
	}
	for (b = 0; b < g->n_b; b++) {
		uint32_t e, k0, k1, first, nb, i;

		if (isent[b] || (e = own[b]) == KGENOME_CFG_NONE || pred[b] != 1u || (g->b[b].bits & KGENOME_CFG_OBJ_K_FREES))
			continue;
		first = e ? cnt[e - 1u] : 0u;
		nb = cnt[e] - first;
		/* the run of e's blocks that holds b: contiguous in the file */
		k0 = k1 = pos[b];
		while (k0 && g->b[bl[first + k0 - 1u]].off + g->b[bl[first + k0 - 1u]].len == g->b[bl[first + k0]].off)
			k0--;
		while (k1 + 1u < nb && g->b[bl[first + k1]].off + g->b[bl[first + k1]].len == g->b[bl[first + k1 + 1u]].off)
			k1++;
		for (i = k0; i <= k1; i++)
			if (isent[bl[first + i]])
				break;
		if (i <= k1 || (k0 == 0 && k1 + 1u >= nb))
			continue;                       /* the entry's own run (range 0, never cut), or no other run of the body */
		isent[b] = 2u;
		n++;
	}
	return n;
}
/* One derived function: entry block `eb`, its blocks `bl` (address order, `nb` of them). 0 when memory was refused. */
/* KNOWN DEFECT FPART-D3 (2026-11-17, M) [sev M]: emit makes a derived extent of blocks only, so an ARM literal pool after (or inside) a function is
 * NONE. Trigger: any ARM function that loads a constant PC-relative. Effect: the derived end is short of the symbol by the pool (R2: about 180 ARM twin
 * functions), and a body that falls into an undeclared function ends inside that one's pool (R1: 2). Reproducer: /mnt/games/normtest/fix_part/h/r12.py (stripped twins, out/t4_twins/fail.txt).
 * Fix: the descent records the PC-relative load targets of each block; words of a gap that the body loads are the body's. */
struct one_fn {
	uint32_t eb;                    /* the entry block */
	int jumped;                     /* promoted from a tail jump (DERIVED_JUMP) */
	const uint32_t *bl;             /* its blocks, address order */
	uint32_t nb;
	uint16_t flags;                 /* KGENOME_FN_F_* of its blocks */
};

static int emit(const struct kgenome_cfg_obj *g, const struct one_fn *fn, struct kgenome_fntab_derived *d)
{
	const uint32_t eb = fn->eb, *bl = fn->bl, nb = fn->nb;
	const int jumped = fn->jumped;
	const uint16_t flags = fn->flags;
	const struct kgenome_cfg_obj_block *e = &g->b[eb];
	struct kgenome_func f;
	uint32_t i = 0;

	memset(&f, 0, sizeof f);
	f.off = e->off;
	f.trust = KGENOME_FN_TRUST_DERIVED;
	f.end_source = KGENOME_FN_E_REACH;
	f.flags = flags;
	if (e->flags & KGENOME_CFG_OBJ_B_ASSUMED)
		f.flags |= KGENOME_FN_F_ASSUMED_RET;
	if (e->flags & KGENOME_CFG_OBJ_B_SEED) {
		f.source = (uint16_t)(seed_src(g, e->off) | KGENOME_FN_S_DERIVED_SEED);
	}
	if (e->flags & KGENOME_CFG_OBJ_B_POINTED)
		f.source |= KGENOME_FN_S_POINTER;
	if (e->flags & KGENOME_CFG_OBJ_B_CALLED)
		f.source |= KGENOME_FN_S_DERIVED_CALL;
	if (jumped)
		f.source |= KGENOME_FN_S_DERIVED_JUMP;
	/* the runs of contiguous blocks: the one that holds the entry, from the entry on, is the first range; every other run (and the part of the entry's run
	 * before the entry) is a further range */
	while (i < nb) {
		uint64_t at = g->b[bl[i]].off, end = at + g->b[bl[i]].len;
		uint32_t j = i + 1u;

		while (j < nb && g->b[bl[j]].off == end) {
			end = g->b[bl[j]].off + g->b[bl[j]].len;
			j++;
		}
		if (e->off >= at && e->off < end) {
			f.len = end - e->off;
			if (e->off > at && !kgenome_fntab_parts_add(d->parts, at, e->off - at, e->off))
				return 0;
		} else if (!kgenome_fntab_parts_add(d->parts, at, end - at, e->off)) {
			return 0;
		}
		i = j;
	}
	return kgenome_fntab_list_add(&d->fn, &f);
}

/* The passes of jump promotion one derivation may make (a DoS bound of work: an honest object needs one or two; a crafted chain of tail jumps each visible only
 * after the one before is promoted could need one per jump). Hit: the ownership says so (kgenome_cfg_obj.fn_over, the table's P_DERIVE_CAP) and keeps what it has. */
#define PROMOTE_PASSES 32u

/* What the working arrays of kgenome_fntab_blocks_own hold for `n` blocks: ent, own, bl, pos, the stack of bodies() (a word each), isent and pred (a byte), and
 * cnt (a word each and one more). */
#define OWN_WORK(n) ((uint64_t)(n) * (5u * sizeof(uint32_t) + 2u) + ((uint64_t)(n) + 1u) * sizeof(uint32_t))
/* What functions() holds for `n` blocks: the entry ordinal of a block, the blocks by owner (a word each), a function's flags (two bytes), cnt (a word each and one more). */
#define EMIT_WORK(n) ((uint64_t)(n) * (2u * sizeof(uint32_t) + sizeof(uint16_t)) + ((uint64_t)(n) + 1u) * sizeof(uint32_t))

/*
 * THE OWNERSHIP OF THE BLOCKS (BLOCK step 1, 2026-12-07; owner: "function chính là object block rồi ... trên engine không quan tâm nữa"): which blocks are
 * entries and which entry owns each block, written ONCE on the blocks (kgenome_cfg_obj_block.fn: the entry block's index; an entry names itself). The walk makes
 * it as soon as its blocks are cut (diag_wrapper_reach.c), so every reader of the walk has it whether or not a function table is ever asked; the table
 * (functions(), below) reads it and decides nothing again. A refusal of the working arrays (the ledger, then the allocator) leaves every `fn` NONE and says so
 * (fn_status), as the derivation said it before (P_DERIVE_CAP / NOMEM on the table).
 */
void kgenome_fntab_blocks_own(struct kgenome_cfg_obj *g, struct kgenome_ledger *lg)
{
	uint32_t *ent = NULL, *own = NULL, *cnt = NULL, *bl = NULL, *pos = NULL, *stk = NULL, n_ent = 0, b, e, pass;
	uint8_t *isent = NULL, *pred = NULL;
	const uint64_t work = OWN_WORK(g->n_b);

	g->fn_made = 1;
	g->fn_over = 0;
	g->fn_status = KGENOME_OK;
	for (b = 0; b < g->n_b; b++)
		g->b[b].fn = KGENOME_CFG_NONE;
	if (!g->n_b)
		return;
	if (lg && !kgenome_ledger_charge(lg, work)) {
		KOF_TRACE("[cut] %s:%d function derivation: the %llu bytes of the block table are refused by the ledger: no function ownership\n", __FILE__, __LINE__, (unsigned long long)work);
		g->fn_status = KGENOME_OVER_BUDGET;
		return;
	}
	stk = malloc((size_t)g->n_b * sizeof *stk);
	ent = malloc((size_t)g->n_b * sizeof *ent);
	own = malloc((size_t)g->n_b * sizeof *own);
	bl = malloc((size_t)g->n_b * sizeof *bl);
	pos = malloc((size_t)g->n_b * sizeof *pos);
	cnt = calloc((size_t)g->n_b + 1u, sizeof *cnt);
	isent = calloc(g->n_b, 1);
	pred = calloc(g->n_b, 1);
	if (!stk || !ent || !own || !bl || !pos || !cnt || !isent || !pred) {
		g->fn_status = KGENOME_NOMEM;
		goto out;
	}
	for (b = 0; b < g->n_b; b++)
		isent[b] = is_entry(g, b) ? 1u : 0u;
	for (pass = 0;; pass++) {
		n_ent = 0;
		for (b = 0; b < g->n_b; b++)
			if (isent[b])
				ent[n_ent++] = b;
		bodies(g, isent, ent, n_ent, own, stk);
		/* the blocks of each function in address order: a counting sort by owner keeps the blocks' own order */
		memset(cnt, 0, ((size_t)n_ent + 1u) * sizeof *cnt);
		for (b = 0; b < g->n_b; b++)
			if (own[b] != KGENOME_CFG_NONE)
				cnt[own[b] + 1u]++;
		for (e = 0; e < n_ent; e++)
			cnt[e + 1u] += cnt[e];
		for (b = 0; b < g->n_b; b++)
			if (own[b] != KGENOME_CFG_NONE) {
				pos[b] = cnt[own[b]];
				bl[cnt[own[b]]++] = b;
			}
		for (b = 0; b < g->n_b; b++)                    /* the place in the entry's own slice */
			if (own[b] != KGENOME_CFG_NONE)
				pos[b] -= own[b] ? cnt[own[b] - 1u] : 0u;
		if (pass == PROMOTE_PASSES) {
			g->fn_over = 1;                         /* the bound of passes: what is promoted stays, said */
			break;
		}
		{
			const struct promo q = { g, isent, own, bl, cnt, pos, pred };

			if (!promote_jumps(&q))
				break;
		}
	}
	for (b = 0; b < g->n_b; b++)
		g->b[b].fn = own[b] == KGENOME_CFG_NONE ? KGENOME_CFG_NONE : ent[own[b]];
out:
	free(ent);
	free(own);
	free(cnt);
	free(bl);
	free(pos);
	free(isent);
	free(pred);
	free(stk);
	if (lg)
		kgenome_ledger_release(lg, work);
}

/* A block of function `f` (its entry block) that goes into a block another entry owns, and that is no entry itself: both functions are SHARED (the block is the
 * one of the lower entry, which reached it first). The edges are succ[0], succ[1] and the cases of a read jump table, as the ownership followed them. */
static void shared_of(const struct kgenome_cfg_obj *g, const uint32_t *ord, uint16_t *fl)
{
	uint32_t b;

	for (b = 0; b < g->n_b; b++) {
		const uint32_t f = g->b[b].fn;

		if (f == KGENOME_CFG_NONE)
			continue;
		for (uint32_t k = 0; k < 2u + g->b[b].n_sw; k++) {
			const uint32_t t = k < 2u ? g->b[b].succ[k] : g->sw[g->b[b].sw_first + k - 2u];
			uint32_t ft;

			if (t == KGENOME_CFG_NONE || (ft = g->b[t].fn) == KGENOME_CFG_NONE || ft == t || ft == f)
				continue;
			fl[ord[f]] |= KGENOME_FN_F_SHARED;
			fl[ord[ft]] |= KGENOME_FN_F_SHARED;
		}
	}
}

/* The functions, from the blocks' owners (kgenome_fntab_blocks_own): one per entry block, in address order. 0 when memory was refused: by the allocator, or by
 * the walk's ledger (then d->over and status OVER_BUDGET, said as the cut P_DERIVE_CAP; T1-D1's arrays, fixed 2026-11-30: they were plain malloc, charged to
 * nothing), or when the ownership itself was refused (its status). */
static int functions(const struct kgenome_cfg_obj *g, struct kgenome_fntab_derived *d)
{
	uint32_t *ord = NULL, *cnt = NULL, *bl = NULL, n_ent = 0, b, e;
	uint16_t *fl = NULL;
	const uint64_t work = EMIT_WORK(g->n_b);
	int ok = 0;

	if (!g->n_b)
		return 1;
	if (!g->fn_made || g->fn_status != KGENOME_OK) {
		/* no owners to read: the walk's ownership was refused (said there) or never made (a caller that cut blocks without the walk) */
		d->over = 1;
		d->status = g->fn_made ? g->fn_status : KGENOME_BAD_INPUT;
		return 0;
	}
	if (g->fn_over)
		d->over = 1;                            /* the ownership's bound of promotion passes fired: what it promoted stays, said */
	if (d->lg && !kgenome_ledger_charge(d->lg, work)) {
		KOF_TRACE("[cut] %s:%d function derivation: the %llu bytes of its work are refused by the ledger\n", __FILE__, __LINE__, (unsigned long long)work);
		d->over = 1;
		d->status = KGENOME_OVER_BUDGET;
		return 0;
	}
	ord = malloc((size_t)g->n_b * sizeof *ord);
	bl = malloc((size_t)g->n_b * sizeof *bl);
	fl = calloc(g->n_b, sizeof *fl);
	cnt = calloc((size_t)g->n_b + 1u, sizeof *cnt);
	if (!ord || !bl || !fl || !cnt)
		goto out;
	for (b = 0; b < g->n_b; b++)
		if (g->b[b].fn == b)
			ord[b] = n_ent++;
	for (b = 0; b < g->n_b; b++)
		if (g->b[b].fn != KGENOME_CFG_NONE)
			cnt[ord[g->b[b].fn] + 1u]++;
	for (e = 0; e < n_ent; e++)
		cnt[e + 1u] += cnt[e];
	for (b = 0; b < g->n_b; b++)
		if (g->b[b].fn != KGENOME_CFG_NONE) {
			const uint32_t o = ord[g->b[b].fn];

			bl[cnt[o]++] = b;
			fl[o] |= block_flags(&g->b[b]);
		}
	shared_of(g, ord, fl);
	for (b = 0, e = 0; b < g->n_b; b++) {
		if (g->b[b].fn != b)
			continue;
		{
			const uint32_t lo = e ? cnt[e - 1u] : 0u;
			/* an entry the descent did not make (no seed, call or pointer: is_entry) was promoted from a tail jump (DERIVED_JUMP) */
			const struct one_fn fn = { b, !is_entry(g, b), bl + lo, cnt[e] - lo, fl[e] };

			if (!emit(g, &fn, d))
				goto out;
		}
		e++;
	}
	ok = 1;
out:
	free(ord);
	free(cnt);
	free(bl);
	free(fl);
	if (d->lg)
		kgenome_ledger_release(d->lg, work);
	return ok;
}

/* THE FUNCTIONS OF THE WALK (fntab_build_walk.c): every entry of the walk's blocks (a seed, a call's target, a code pointer, a promoted tail-jump target) and the
 * blocks it owns, as the walk's ownership wrote them on the blocks. */
void kgenome_fntab_blocks_derive(const struct kgenome_cfg_obj *g, struct kgenome_fntab_derived *d)
{
	const uint32_t parts0 = d->parts->n;

	if (!functions(g, d)) {
		if (d->status != KGENOME_OVER_BUDGET && d->status != KGENOME_BAD_INPUT)
			d->status = KGENOME_NOMEM;
		kgenome_fntab_list_free(&d->fn);
		d->parts->n = parts0;
	}
}
