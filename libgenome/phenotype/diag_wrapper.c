/*
 * diag_wrapper.c - THE SYSCALL IS INSIDE A LIBRARY FUNCTION, AND THE PROGRAM IS
 * THE CALLERS.
 *
 * A bot built against a static libc does not execute `mov eax,41; syscall` where
 * it opens a socket. It executes `call socket`, and one function somewhere in the
 * binary holds the only `syscall` instruction there is:
 *
 *     socket:  push rbx
 *              movslq edx,rdx ; movslq esi,rsi ; movslq edi,rdi   <- the PARAMETERS
 *              mov eax,0x29
 *              syscall
 *
 * Read at that instruction the arguments are the function's own parameters, so
 * the node said "a socket of an unknown kind", stood in one place for every
 * socket the program makes, and could carry no link to anything - the descriptor
 * it returned goes to eighty call sites, and the arguments of those are the
 * caller's too. MEASURED on 1000 Bazaar Linux bots: 122 of 146 old Mirai had a
 * network node and one of them had a node with any link.
 *
 * SO THE NODES BELONG AT THE CALL SITES, which is where the program says what
 * it is doing, and the function is a SUMMARY that says what a call to it means:
 * which system call, and which of the caller's values become which argument.
 * That is what a relocatable object's imports already are - a name at a call
 * site with a capability - and the same machinery (an origin that is carried from
 * the node that produced a value to the node that takes it) links them.
 *
 *   1. SUMMARISE. Every syscall instruction has an entry: the nearest direct-call
 *      target before it. If the straight line from the entry to the instruction
 *      reaches it without a branch, and the registers the kernel reads are the
 *      function's parameters (possibly moved or widened on the way) or constants,
 *      the function is a wrapper and the summary says which. A function whose line
 *      ends in a CALL of a wrapper is one only if that call is its whole job: no
 *      other function it calls on the way, before the call or after it to the
 *      return, enters a kernel (kgenome_diag_wrapper_summarise, "ONE JOB").
 *   2. WALK THE CALLERS, function by function, with a small symbolic state: which
 *      node produced the value in each register, in each stack slot of this frame,
 *      and in each global. A call to a wrapper makes a node at the call, with the
 *      arguments the summary maps from what the caller holds; what it returns is
 *      that node.
 *
 * WHAT THIS DOES NOT CLAIM. The walk is linear in address order and takes no
 * branch, so a value is "carried" when nothing overwrote the place it was kept
 * before the next use - a MAY link, as the rest of the static routes are. A write
 * through a pointer clears nothing. Calls to anything but a wrapper forget the
 * registers a callee may clobber and keep what is on the stack and in globals.
 * x86 and x86-64 only; the stack arguments of cdecl are read, regparm and
 * fastcall are not.
 */

#include "diag_wrapper_private.h"


/*
 * ---- THE LEVELS, GROUP BY GROUP, CALLEE FIRST (E22) -------------------------------------------------------------
 *
 * A level adds the functions whose straight line ends in a call to a wrapper found before. A function's answer depends only on the code it reads
 * and on which of the targets ITS WALK MET are wrappers (tseen). The groups come callee first (diag_wrapper_unit.c), so every target a function of a
 * group meets outside the group is final when the group is in hand, and the levels are a fixpoint INSIDE the group: a function is asked again only
 * when a target it met became a wrapper in this group (kgenome_diag_wrapper_tseen_retry), with the group's instructions still in hand. (It was a
 * worklist over every call target of the object, level by level in address order, reading each function again at every level that could change
 * it.) What bounds it is what bounded it: the step budget (kgenome_budget.max_steps), one step a function asked; a pass that cannot be paid for says
 * KGENOME_OVER_BUDGET.
 */

/* The level-0 summary of the function that holds site `site` (the old first loop's body): 1 when it was asked. */
static void level0(struct kgenome_diag_wrapper_ctx *c, uint64_t site)
{
	uint64_t entry;
	struct kgenome_diag_wrapper_summary *t;
	unsigned nt, v;
	int ti;

	if (!kgenome_diag_wrapper_entry_of(c, site, &entry) || kgenome_diag_wrapper_summary_of(c, entry))
		return;
	ti = kgenome_diag_wrapper_tgt_index(c, entry);
	/* A function with several sites is summarised once, and again only if a wrapper has appeared among what its walk met - see struct
	 * kgenome_diag_wrapper_tseen. */
	if (ti >= 0 && !kgenome_diag_wrapper_tseen_retry(c, &c->tseen[ti]))
		return;
	nt = kgenome_diag_wrapper_summarise(c, entry, ti >= 0 ? &c->tseen[ti] : NULL, 1);
	t = c->var;
	/*
	 * A CAP CUT THE SUMMARY OF THE FUNCTION THAT HOLDS THIS SITE, and it cost an explanation when the sweep could not read the site either (the cap is
	 * what left it unexplained) or when the summary that WAS made is partial (a wrapper whose other arms were dropped): the scan says so.
	 *
	 * NOT FOR EVERY CUT. A function of two hundred instructions that holds a syscall deep inside is the ordinary case in a static libc, the body bound
	 * ends its walk, nothing was found and the sweep read the site directly - that loses no evidence and is not reported, or every static binary would
	 * come back "partial". (One case this does not catch: a wrapper whose every arm is cut before it yields a summary, at a site the sweep read from
	 * the caller's stale constants - W_PENDING in tests/unit/diag_wrapper_limits.c.)
	 */
	if (c->cut && (nt > 0 || kgenome_diag_wrapper_site_open(c, site) || kgenome_diag_wrapper_site_wrapped(c->s, site)))
		kgenome_diag_note(c->s, KGENOME_TRUNCATED);
	for (v = 0; v < nt; v++)
		(void)kgenome_diag_wrapper_summary_insert(c, &t[v]);
}

/* The levels inside the group in hand: its call targets t[0, n) (indices into the walk's targets) asked until a pass adds nothing. */
static void levels(struct kgenome_diag_wrapper_ctx *c, const uint32_t *t, uint32_t n)
{
	uint32_t k, added = 1;

	while (added && !c->over_steps) {
		added = 0;
		if (c->s->bud.max_steps && c->steps + n > c->s->bud.max_steps) {
			kgenome_diag_note(c->s, KGENOME_OVER_BUDGET);  /* another pass cannot be paid for: what it would have added was never looked for */
			c->over_steps = 1;
			break;
		}
		c->steps += n;
		for (k = 0; k < n && !c->over_steps; k++) {
			const uint32_t i = t[k];
			struct kgenome_diag_wrapper_summary *ts;
			unsigned nt, v;

			if (kgenome_diag_wrapper_summary_of(c, c->wk->tgt[i]) || !kgenome_diag_wrapper_tseen_retry(c, &c->tseen[i]))
				continue;
			nt = kgenome_diag_wrapper_summarise(c, c->wk->tgt[i], &c->tseen[i], 0);
			ts = c->var;
			for (v = 0; v < nt; v++) {
				if (!kgenome_diag_wrapper_summary_insert(c, &ts[v]))
					break;
				added++;
			}
		}
	}
}

/* Pass B over the group in hand, and its second round inside it (S3: from the first round's record, which is the group's alone). */
static void group_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t n)
{
	c->need_round2 = 0;
	c->pb_on = 1;
	kgenome_diag_wrapper_pass_b(c, keys, n);
	c->pb_on = 0;
	/*
	 * THE SECOND ROUND ONLY WHEN IT CAN DIFFER: a global read in this group before the group wrote it, or a helper's result asked before the group's
	 * helper set it (need_round2). From the record: a piece none of whose shared inputs changed has its writes put back; the others are analysed
	 * again from the instructions in hand. A record the allowance refused (pb_lost) is a round that cannot be made: counted, said.
	 */
	if (c->need_round2) {
		if (c->pb_lost)
			kgenome_diag_wrapper_round2_lost(c);
		else
			kgenome_diag_wrapper_pass_b_again(c);
	}
	kgenome_diag_wrapper_pb_free(c);
	c->pb_lost = 0;
	/* what this group read before anything wrote it: a later group that writes it cannot make the round (gmiss_old) */
	{
		unsigned w;

		for (w = 0; w < KGENOME_DIAG_WRAPPER_GMISS_WORDS; w++) {
			c->gmiss_old[w] |= c->gmiss[w];
			c->gmiss[w] = 0;
		}
	}
}

/* The group of the unit that holds `off` (UINT32_MAX: no block there). */
static uint32_t gid_at(const struct kgenome_cfg_obj *g, const struct kgenome_diag_wrapper_units *u, uint64_t off)
{
	const uint32_t b = kgenome_cfg_obj_block_at(g, off);

	return b == KGENOME_CFG_NONE ? UINT32_MAX : u->gid[g->b[b].fn < g->n_b ? g->b[b].fn : b];
}

/*
 * THE GROUPS IN ORDER: each one's instructions in hand once (diag_wrapper_unit.c), its level-0 summaries (the functions that hold its sites), its
 * levels, its pass B; then dropped. `sb`/`tb`: the walk's sites and call targets bucketed by group (counting sort over the units' group numbers).
 */
static void run_groups(struct kgenome_diag_wrapper_ctx *c)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	struct kgenome_diag_wrapper_units u;
	uint32_t *s0 = NULL, *sv = NULL, *t0 = NULL, *tv = NULL, k, i;
	uint64_t bytes = 0;

	if (!g || !g->n_b || !kgenome_diag_wrapper_units_make(c, &u))
		return;
	bytes = ((uint64_t)u.n_g + 1u) * 2u * sizeof *s0 + ((uint64_t)c->wk->n_site + (uint64_t)c->wk->n_tgt + 2u) * sizeof *sv;
	if (!kgenome_diag_wrapper_charge(c, bytes)) {
		bytes = 0;
		goto out;
	}
	s0 = calloc((size_t)u.n_g + 1u, sizeof *s0);
	t0 = calloc((size_t)u.n_g + 1u, sizeof *t0);
	sv = malloc(((size_t)c->wk->n_site + 1u) * sizeof *sv);
	tv = malloc(((size_t)c->wk->n_tgt + 1u) * sizeof *tv);
	if (!s0 || !t0 || !sv || !tv) {
		kgenome_diag_note(c->s, KGENOME_NOMEM);
		goto out;
	}
	for (i = 0; i < c->wk->n_site; i++) {
		const uint32_t gi = gid_at(g, &u, c->wk->site[i]);

		if (gi < u.n_g)
			s0[gi + 1u]++;
	}
	for (i = 0; i < c->wk->n_tgt; i++) {
		const uint32_t gi = gid_at(g, &u, c->wk->tgt[i]);

		if (gi < u.n_g)
			t0[gi + 1u]++;
	}
	for (k = 0; k < u.n_g; k++) {
		s0[k + 1u] += s0[k];
		t0[k + 1u] += t0[k];
	}
	{
		uint32_t *sp = malloc(((size_t)u.n_g + 1u) * sizeof *sp), *tp = malloc(((size_t)u.n_g + 1u) * sizeof *tp);

		if (!sp || !tp) {
			free(sp);
			free(tp);
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			goto out;
		}
		memcpy(sp, s0, ((size_t)u.n_g + 1u) * sizeof *sp);
		memcpy(tp, t0, ((size_t)u.n_g + 1u) * sizeof *tp);
		for (i = 0; i < c->wk->n_site; i++) {
			const uint32_t gi = gid_at(g, &u, c->wk->site[i]);

			if (gi < u.n_g)
				sv[sp[gi]++] = i;
		}
		for (i = 0; i < c->wk->n_tgt; i++) {
			const uint32_t gi = gid_at(g, &u, c->wk->tgt[i]);

			if (gi < u.n_g)
				tv[tp[gi]++] = i;
		}
		free(sp);
		free(tp);
	}
	for (k = 0; k < u.n_g && !c->over_steps && !c->s->halt; k++) {
		const uint32_t *keys = u.key + u.g0[k];
		const uint32_t nk = u.g0[k + 1u] - u.g0[k];

		c->ugrp = k + 1u;
		if (!kgenome_diag_wrapper_unit_load(c, keys, nk))
			continue;               /* cut: counted and said */
		/* THE TRACE IS THE GROUP'S INSTRUCTIONS while the group is in hand (E28: no copy): the ledger's eviction (walk_evict) must not give it back under
		 * the reader, so the walk is held as a code run holds it (kgenome_diag_code_run); a charge that does not fit is refused and said instead */
		c->wk->busy++;
		for (i = s0[k]; i < s0[k + 1u] && !c->over_steps; i++)
			level0(c, c->wk->site[sv[i]]);
		/* (the levels look for calls of a wrapper: none is known yet, none is asked - the old rule: no level-0 wrapper, no levels) */
		if (c->n_ws)
			levels(c, tv + t0[k], t0[k + 1u] - t0[k]);
		if (c->n_ws)
			group_pass_b(c, keys, nk);
		kgenome_diag_wrapper_unit_drop(c);
		c->wk->busy--;
	}
	c->ugrp = 0;
out:
	free(s0);
	free(t0);
	free(sv);
	free(tv);
	if (bytes) {
		kgenome_ledger_release(&c->s->led, bytes);
		c->charged -= bytes;
	}
	kgenome_diag_wrapper_unit_free(c);
	kgenome_diag_wrapper_units_free(c, &u);
}

void kgenome_diag_run_wrappers(struct kgenome_diag_scan *s,
			   const struct kgenome_obj *obj,
			   const uint8_t *base, uint64_t size)
{
	const struct kgenome_elf_info *e = kgenome_obj_elf(obj);
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_wrapper_ctx c;
	uint32_t i;

	if (!e || !e->valid)
		return;
	if (obj->arch != KGENOME_ARCH_X86 && obj->arch != KGENOME_ARCH_X86_64)
		return;
	wk = kgenome_diag_scan_walk(s);
	if (!wk) {
		kgenome_diag_note(s, KGENOME_NOMEM);    /* no walk, no wrapper analysis: said, not a whole graph */
		return;
	}
	kgenome_diag_wrap_settle(s);
	memset(&c, 0, sizeof c);
	c.s = s;
	c.obj = obj;
	c.base = base;
	kgenome_cell_space_init(&c.sp, obj, base, size);
	c.size = size;
	/* KNOWN DEFECT PTRW-ARCH-1C (2026-12-07, R) [sev M]: the wrapper context built here takes its width from the arch NAME, a copy of PTRW-ARCH-1B's rule:
	 * 4 for ARM64/PPC64/MIPS64. Trigger: a 64-bit RISC object. Effect not measured (Inference). Reproducer: none (read).
	 * Fix: c.w = kgenome_obj_ptr_size(obj) (obj.h), c.wide = c.w == 8. */
	c.wide = obj->arch == KGENOME_ARCH_X86_64;
	c.w = c.wide ? 8 : 4;
	c.wk = wk;
	/* The walk is the object's, made once: it is already here when the
	 * functions were asked for first, and made here otherwise. */
	if (!kgenome_diag_walk_ensure(wk, obj, base, size, 1)) {
		kgenome_diag_note(s, KGENOME_NOMEM);     /* the decode walk could not be held */
		return;
	}
	/* every read of the code below goes through the walk: its trace where it holds the instruction, and for an ELF (tier 1) "not code" where no path
	 * reached (D3), whether or not the trace was kept (a cache) */
	(void)kgenome_diag_walk_hold(&c.sp, wk);
	if (!wk->n_site)
		goto opaque;
	for (i = 0; i < s->n_hit; i++)
		if (s->hit[i].cap == KGENOME_NUCLEO_NONE &&
		    (s->hit[i].bits & KGENOME_DIAG_H_OPAQUE) &&
		    !kgenome_diag_wrapper_push_u64(&c.open, &c.n_open, &c.cap_open, s->hit[i].at)) {
			kgenome_diag_note(s, KGENOME_NOMEM);
			goto out;
		}
	/* qsort's base is declared nonnull, and with no elements it is NULL. */
	if (c.n_open)
		qsort(c.open, c.n_open, sizeof *c.open, kof_cmp_u64);
	kgenome_diag_wrapper_tgt_unique(&c);
	if (!kgenome_diag_wrapper_charge(&c, (uint64_t)(wk->n_tgt ? wk->n_tgt : 1u) *
			 (sizeof *c.fret + sizeof *c.fmiss)))
		goto out;
	c.fret = calloc(wk->n_tgt ? wk->n_tgt : 1u, sizeof *c.fret);
	c.fmiss = calloc(wk->n_tgt ? wk->n_tgt : 1u, sizeof *c.fmiss);
	if (!c.fret || !c.fmiss) {
		kgenome_diag_note(s, KGENOME_NOMEM);
		goto out;
	}
	if (!kgenome_diag_wrapper_charge(&c, (uint64_t)(wk->n_tgt ? wk->n_tgt : 1u) * sizeof *c.tseen))
		goto out;
	c.tseen = calloc(wk->n_tgt ? wk->n_tgt : 1u, sizeof *c.tseen);
	if (!c.tseen) {
		kgenome_diag_note(s, KGENOME_NOMEM);
		goto out;
	}
	/*
	 * LEVEL 0: the functions that hold a syscall. THEN THE LEVELS: the functions
	 * whose straight line ends in a call to one already found, again and again
	 * until a level adds nothing (socket() around __socketcall around the
	 * syscall is three; the step budget is the bound).
	 */
	c.cap_ws = wk->n_site + 64u;
	if (!kgenome_diag_wrapper_charge(&c, (uint64_t)c.cap_ws * (sizeof *c.ws + sizeof *c.wi))) {
		c.cap_ws = 0;
		goto out;
	}
	c.ws = calloc(c.cap_ws, sizeof *c.ws);
	c.wi = calloc(c.cap_ws, sizeof *c.wi);
	if (!c.ws || !c.wi) {
		kgenome_diag_note(s, KGENOME_NOMEM);
		goto out;
	}
	run_groups(&c);
	if (!c.n_ws)
		goto opaque;
	/* A wrapper some caller made a node for is answered at its callers; the
	 * node the sweep made at the syscall inside it spoke for every caller at
	 * once and for none of them, and is set aside. */
	kgenome_diag_wrapper_supersede(&c);
opaque:
	/* A socketcall of an unknown kind is a different statement from no
	 * socketcall at all: a site nobody called with a value this could read
	 * says so, once, rather than saying nothing. */
	for (i = 0; i < s->n_wrap; i++) {
		if (!kgenome_diag_wrapper_site_made(&c, s->wrap[i])) {
			struct kgenome_diag_hit *h = kgenome_diag_hit_add(s, s->wrap[i],
								  KGENOME_NUCLEO_NONE, 0);

			if (h)
				h->bits |= KGENOME_DIAG_H_OPAQUE;
		}
	}
out:
	/* (the trace of a walk this scan made for itself goes when the scan's stages and settling are done: kgenome_diag_scan_with_inputs. It went here too,
	 * and the function table the settling asks then made the walk a second time once the wrapper analysis stopped asking it: E12) */
	free(c.open);
	{
		uint32_t k;

		for (k = 0; k < c.cap_pend; k++)
			kgenome_diag_wrapper_frame_free(&c.pend[k].f);
	}
	free(c.pend);
	free(c.var);
	kgenome_diag_wrapper_pb_free(&c);
	if (c.tseen) {
		uint32_t k;

		for (k = 0; k < wk->n_tgt; k++)
			free(c.tseen[k].over);  /* (charged to c.charged as they grew, given back with it below) */
	}
	free(c.tseen);
	free(c.quiet);
	free(c.fret);
	free(c.fmiss);
	free(c.ws);
	free(c.wi);
	free(c.made);
	free(c.glob);
	free(c.gpend);
	kgenome_ledger_release(&s->led, c.charged);
}
