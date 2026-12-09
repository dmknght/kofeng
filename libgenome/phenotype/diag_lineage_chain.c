/*
 * diag_lineage_chain.c - WHICH STAGE RUNS ON WHICH CODE, and what is left when none can help.
 * Part of the lineage stages; see diag_lineage.h (the chain, the obligations) and diag_lineage_private.h.
 *
 * THE SELECTION IS FROM THE CODE, NOT ONLY FROM THE CLASS. The class table (diag_class.c) says which stages are possible
 * for an object at all. Below it every function is a CHAIN: the cheap stage (FLOW - registers and frame slots, and the
 * sinks a callee's summary gives to its callers) runs first, everywhere, and the inputs of consumers it could not account
 * for come out of it as OBLIGATIONS, each with the reason it is unknown (KGENOME_LINEAGE_W_*, set where the value was made
 * unknown). A row of the table below names a reason, the predicate the function (and the block) must satisfy for the
 * stage to be able to discharge it, and the stage. The function is solved again with the stages whose rows its
 * obligations match - all of them at once, so a function that needs two is read twice and not three times - and not
 * otherwise. What no stage discharges is the UNRESOLVED SET (kgenome_diag_oblig_at): per input, which of the node's
 * arguments is unknown and why.
 *
 * DATA. A stage's row names predicates (what a block holds - KGENOME_LINEAGE_P_*, bits computed ONCE in the loop over the
 * instructions the solve has already decoded: no pass of its own) and a reason; a new stage or a new predicate is a
 * row and a bit, the stages do not change. The evaluator below is the only code that reads the table.
 *
 * WHAT EACH ROW IS FOR, with the measurement that put it there (the 100-file cells of the graph-research set, links
 * and time against running every stage on every function and block - the S_EAGER reference, which the tests hold to the
 * same links):
 *
 *   LOCS   reason W_MEM, function holds a store to a cell beyond the frame (MEMSTORE), active on blocks that touch
 *          one (MEMCELL). A read of such a cell can only be resolved by a store the function itself made: a function
 *          with none cannot be helped, whatever the class says.
 *   SUMM   reason W_CALL, function calls a function of the object that reaches a node, active on those blocks. This is
 *          the RETURN of a callee (what it hands back); the SINKS (what the caller's arguments do inside the callee) are
 *          applied by every run, because a MUST on the callee's consumer is only true if EVERY caller's value is
 *          accounted for - a caller that passes a constant makes it MAY, whether or not any token travels.
 *   SEED   no reason: the predicate is the obligation - a block no walk reached (UNREACHED) that holds a node whose result
 *          is a handle (PRODUCER) or a call to a function of the object that reaches a node (CALL_INT). A seeded entry knows
 *          nothing, so what it adds comes from producers in the blocks it enters; and a call in code nobody proved
 *          unreachable is a CONTEXT of the callee (its argument there is unknown), which a callee's MUST has to account for -
 *          measured: seeding only the producers made a link MUST that the seed of every block (eager) makes MAY.
 *
 * The predicates ICALL (an indirect call the constant map did not resolve), EXTCALL (a call that is no function and no node:
 * an import the vocabulary has no word for) and STACKARG (an i386 callee-pops block) are computed with the others and have
 * no stage: their reasons (W_EXT, W_STACK) go to the report and stay there - the places where a demand-driven emulator
 * reading would start.
 */
#include <string.h>
#include <stdlib.h>
#include <kofcmp.h>
#include "diag_lineage_private.h"

#define S_LOCS KGENOME_LINEAGE_S_LOCS
#define S_SUMM KGENOME_LINEAGE_S_SUMM
#define S_SEED KGENOME_LINEAGE_S_SEED
#define P(x)   KGENOME_LINEAGE_P_##x
#define W(x)   KGENOME_LINEAGE_W_##x

/* A predicate on a block: it holds all the bits of `all`, none of `none` and, when `any` is not 0, at least one of `any`.
 * (Code no walk reaches is not looked at by the stages that follow a walk: bytes after a function's last instruction decode as
 * stores and calls too.) */
struct lineage_pred {
	unsigned all, any, none;
};

struct lineage_row {
	unsigned stage;         /* 0: no stage - the reason is reported, nothing more */
	struct lineage_pred fn; /* the function has a block this holds for (checked after each run) */
	struct lineage_pred blk;/* the stage is active on a block this holds for */
	unsigned ob;            /* the stage is asked for when the run's obligations carry one of these (0: the predicate alone) */
};

static const struct lineage_row lineage_rows[] = {
	{ S_LOCS, { 0, P(MEMSTORE), P(UNREACHED) },   { 0, P(MEMCELL), 0 },               W(MEM) },
	{ S_SUMM, { 0, P(CALL_INT), P(UNREACHED) },   { 0, P(CALL_INT), 0 },              W(CALL) },
	{ S_SEED, { P(UNREACHED), P(PRODUCER) | P(CALL_INT), 0 }, { P(UNREACHED), P(PRODUCER) | P(CALL_INT), 0 }, 0 },
	{ 0,      { 0, P(ICALL), P(UNREACHED) },      { 0, P(ICALL), 0 },                W(EXT) },
	{ 0,      { 0, P(EXTCALL), P(UNREACHED) },    { 0, P(EXTCALL), 0 },              W(EXT) },
	{ 0,      { 0, P(STACKARG), P(UNREACHED) },   { 0, P(STACKARG), 0 },             W(STACK) },
};

#define N_ROWS (sizeof lineage_rows / sizeof lineage_rows[0])

/* ---- what a block holds ---- */

static int pred_holds(const struct lineage_pred *p, uint16_t bpred)
{
	return (bpred & p->all) == p->all && !(bpred & p->none) && (!p->any || (bpred & p->any));
}

/* What a call or a jump that leaves the function adds. */
static uint16_t call_bits(const struct kgenome_lineage *L, const struct kgenome_cell_insn *in)
{
	uint32_t node, f;

	if (kgenome_lineage_site_in(L, in, &node))
		return (uint16_t)(P(NODE) | (kgenome_lineage_hands_on(&L->s->hit[node]) ? P(PRODUCER) : 0u));
	if (in->flags & KGENOME_CELL_F_INDIRECT)
		return P(ICALL);
	if (in->target_va == KGENOME_BROKEN)
		return 0;
	f = kgenome_lineage_fn_of_insn(L, in);
	if (f == UINT32_MAX)
		return P(EXTCALL);
	return !L->rel || L->rel[f] || (L->skipped && L->skipped[f] == 3u) ? P(CALL_INT) : P(CALL_SKIP);
}

static int fn_holds(const struct kgenome_lineage_cfg *g, const struct lineage_pred *p);

/* Does a node sit inside block `b` (a system call's: the facts say only whether the block calls or jumps). A search of the sorted
 * sites, once per block. */
static int block_has_site(const struct kgenome_lineage *L, const struct kgenome_lineage_cfg *g, uint32_t b)
{
	const struct kgenome_cell_insn *f = &L->in[kgenome_lineage_bfirst(g, b)], *e = &L->in[kgenome_lineage_bend(g, b) - 1u];
	uint32_t lo = 0, hi = L->n_site;

	if (!g->cfg.b[b].n_insn)
		return 0;
	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (L->site_at[mid] < f->at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < L->n_site && L->site_at[lo] < e->at + e->len;
}

/*
 * THE PREDICATES OF A BLOCK. What needs no other input - a memory operand beyond the frame, a store through one, a push, whether the block calls or jumps at all, and the
 * frame pointer decision they were read with - is made from the function's instructions in hand (E22: kgenome_diag_fn_bits; `g->bits`). What is added here needs the lineage's own inputs: the
 * node table (NODE, PRODUCER), the function table (CALL_*, EXTCALL) and the solve (CALL_SKIP, the tail rule), so only the blocks the frame says call or jump are read
 * instruction by instruction; a block with neither is not looked at again.
 */
void kgenome_lineage_preds(struct kgenome_lineage *L, struct kgenome_lineage_cfg *g)
{
	uint32_t b;

	for (b = 0; b < g->nb; b++) {
		const uint16_t fb = g->bits[b];
		uint16_t pr = 0;

		if (fb & KGENOME_DIAG_BF_MEMCELL)
			pr |= P(MEMCELL);
		if (fb & KGENOME_DIAG_BF_MEMSTORE)
			pr |= P(MEMSTORE);
		if ((fb & KGENOME_DIAG_BF_PUSH) && L->abi.callee_pops)
			pr |= P(STACKARG);
		if ((fb & (KGENOME_DIAG_BF_CALL | KGENOME_DIAG_BF_JMP)) || block_has_site(L, g, b)) {
			uint32_t i;

			for (i = kgenome_lineage_bfirst(g, b); i < kgenome_lineage_bend(g, b); i++) {
				const struct kgenome_cell_insn *in = &L->in[i];
				uint32_t node;

				if (in->op == KGENOME_CELL_CALL || (in->op == KGENOME_CELL_JMP && kgenome_lineage_jmp_is_tail(L, g, b, in)))
					pr |= call_bits(L, in);
				else if (in->op == KGENOME_CELL_JMP && (in->flags & KGENOME_CELL_F_INDIRECT))
					pr |= P(ICALL);
				else if ((in->op == KGENOME_CELL_SYSCALL || in->op == KGENOME_CELL_INT) && kgenome_lineage_site_in(L, in, &node) &&
					 kgenome_lineage_is_kentry(L, in))
					pr |= call_bits(L, in);         /* a system call's node: a NODE, a PRODUCER when it hands one on */
			}
		}
		/* a push counts as a stack argument only in a block that calls */
		if ((pr & P(STACKARG)) && !(pr & (P(NODE) | P(CALL_INT) | P(CALL_SKIP) | P(EXTCALL) | P(ICALL))))
			pr &= (uint16_t)~P(STACKARG);
		g->bpred[b] = pr;
	}
}

/* Does a block the walk reached store to a place beyond the frame (the LOCS row's function predicate). */
int kgenome_lineage_has_store(const struct kgenome_lineage_cfg *g)
{
	return fn_holds(g, &lineage_rows[0].fn);
}

/* The stages active on a block: FLOW always, and each row's stage where the block holds its predicate and the run has it. */
unsigned kgenome_lineage_act(const struct kgenome_lineage *L, uint16_t bpred)
{
	unsigned act = KGENOME_LINEAGE_S_FLOW, r;

	if (L->plan & KGENOME_LINEAGE_S_EAGER)
		return L->run;
	for (r = 0; r < N_ROWS; r++)
		if (lineage_rows[r].stage && (L->run & lineage_rows[r].stage) && pred_holds(&lineage_rows[r].blk, bpred))
			act |= lineage_rows[r].stage;
	return act;
}

static int fn_holds(const struct kgenome_lineage_cfg *g, const struct lineage_pred *p)
{
	uint32_t b;

	for (b = 0; b < g->nb; b++)
		if (pred_holds(p, g->bpred[b]))
			return 1;
	return 0;
}

/* After a run: mark the blocks no walk from the entry reached (the predicate SEED reads). */
void kgenome_lineage_mark_unreached(struct kgenome_lineage_cfg *g)
{
	uint32_t b;

	for (b = 0; b < g->nb; b++)
		g->bpred[b] = g->bs[b].valid ? (uint16_t)(g->bpred[b] & ~P(UNREACHED)) : (uint16_t)(g->bpred[b] | P(UNREACHED));
}

/* The stages the run's obligations ask for that it has not run: the rows whose reason is pending and whose predicate the
 * function holds, among the stages the class allows. SEED is not one of them (kgenome_lineage_seed_wanted asks for it). */
unsigned kgenome_lineage_chain_next(const struct kgenome_lineage *L, const struct kgenome_lineage_cfg *g)
{
	unsigned next = 0, r;

	for (r = 0; r < N_ROWS; r++) {
		const struct lineage_row *w = &lineage_rows[r];

		if (!w->stage || w->stage == S_SEED || !(L->plan & w->stage) || (L->run & w->stage))
			continue;
		if (w->ob && !(L->pend & w->ob))
			continue;
		if (fn_holds(g, &w->fn))
			next |= w->stage;
	}
	return next;
}

/* Do the blocks no walk from the entry reached hold anything the seed stage can use? */
int kgenome_lineage_seed_wanted(const struct kgenome_lineage *L, const struct kgenome_lineage_cfg *g)
{
	unsigned r;

	if (!(L->plan & S_SEED))
		return 0;
	for (r = 0; r < N_ROWS; r++)
		if (lineage_rows[r].stage == S_SEED)
			return fn_holds(g, &lineage_rows[r].fn);
	return 0;
}

/* Is this unreached block one the seed stage enters? */
int kgenome_lineage_seed_block(const struct kgenome_lineage_cfg *g, uint32_t b)
{
	unsigned r;

	for (r = 0; r < N_ROWS; r++)
		if (lineage_rows[r].stage == S_SEED)
			return pred_holds(&lineage_rows[r].blk, g->bpred[b]);
	return 0;
}

/*
 * ---- WHAT NEVER RETURNS ----
 *
 * A call the program does not come back from ends its block: the bytes after it are the next function's (or padding), and a walk
 * that went on into them would hand the state of this function to that one - MEASURED, a link from an fopen in one function to a
 * send in the next (540/f of the static stripped cell, seeded code). The knowledge is COVERAGE the decoder cannot supply: which
 * callees do not return. Two sources. IMPORTS, by the ROW of their name: a row whose result is KGENOME_NUCLEO_RES_NORET (`res=noret`,
 * nucleo_names_elf.c and nucleo_names_pe.c: the functions declared noreturn by C11 and glibc's headers, the Windows exits) - it was a
 * list of names here beside the table that holds the other per-call facts, one fact in two carriers; and FUNCTIONS OF THE OBJECT,
 * structurally (diag_lineage_summ.c): no `ret`, no jump out, no jump through a register, and at least one call or syscall - what
 * __stack_chk_fail, abort and _exit of a static binary are. A noreturn function that tail-jumps or returns on some path is not found:
 * said, not guessed. A route that already holds the row asks kgenome_nucleo_row_res (diag_pe.c, diag_elfimp.c); this answers for a
 * name alone (a system call by the name of its number, diag_site.c), the ELF table first and then the PE one, as the old list mixed both.
 */
int kgenome_diag_name_is_noreturn(const char *name)
{
	uint16_t r;

	if (!name)
		return 0;
	r = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_ELF, name);
	if (!r)
		r = kgenome_nucleo_row_of(KGENOME_NUCLEO_T_PE, name);
	return r && kgenome_nucleo_row_res(r) == KGENOME_NUCLEO_RES_NORET;
}

/* One call to an import that never returns, recorded at its file offset (a route that reads the code in address order keeps the list ascending; one that
 * does not sorts it when it is done). 0 when the list could not grow: said. */
int kgenome_diag_noret_add(struct kgenome_diag_scan *s, uint64_t at)
{
	if (s->n_noret == s->cap_noret) {
		uint32_t nc = kgenome_grow_cap(s->cap_noret, 64u);
		uint64_t *nv;

		if (!nc || !kgenome_ledger_charge(&s->led, (uint64_t)(nc - s->cap_noret) * sizeof *nv))
			return 0;
		nv = realloc(s->noret_at, (size_t)nc * sizeof *nv);
		if (!nv) {
			kgenome_ledger_release(&s->led, (uint64_t)(nc - s->cap_noret) * sizeof *nv);
			kgenome_diag_note(s, KGENOME_NOMEM);
			return 0;
		}
		s->noret_at = nv;
		s->cap_noret = nc;
	}
	s->noret_at[s->n_noret++] = at;
	return 1;
}

/* THE LIST IN ADDRESS ORDER, each place once: the routes add in the order they read (the PE route its thunk calls after the code, the sweep
 * a window again on its second pass), and the one reader of the list, the lineage stage, puts it in order before it asks. */
void kgenome_diag_noret_settle(struct kgenome_diag_scan *s)
{
	uint32_t i, m = 0;

	if (s->n_noret < 2u)
		return;
	qsort(s->noret_at, s->n_noret, sizeof *s->noret_at, kof_cmp_u64);
	for (i = 0; i < s->n_noret; i++)
		if (!m || s->noret_at[m - 1u] != s->noret_at[i])
			s->noret_at[m++] = s->noret_at[i];
	s->n_noret = m;
}

/* Is the call at file offset `at` one to an import that does not return (the symbol route found it). */
int kgenome_diag_site_noreturn(const struct kgenome_diag_scan *s, uint64_t at)
{
	uint32_t lo = 0, hi = s->n_noret;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (s->noret_at[mid] < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < s->n_noret && s->noret_at[lo] == at;
}

/* ---- what the selection did ---- */

static unsigned stage_slot(unsigned stage)
{
	return stage == KGENOME_LINEAGE_S_FLOW ? 0u : stage == S_LOCS ? 1u : stage == S_SUMM ? 2u : 3u;
}

/* One function solved, finally: how many blocks each stage was active on. */
void kgenome_lineage_stats_fn(struct kgenome_lineage *L, const struct kgenome_lineage_cfg *g, unsigned nruns,
			      uint32_t seeded)
{
	uint32_t b;
	unsigned r;
	struct kgenome_diag_lineage_stats *st = &L->st;

	if (L->dry)
		return;
	/* (the blocks a stage was active on are those the walk reached - the block predicates say nothing of the rest) */
	st->fns++;
	st->runs += nruns;
	if (L->fn_run)
		L->fn_run[L->cur_fn] = (uint8_t)(L->run & KGENOME_LINEAGE_S_ALL);
	st->blocks += g->nb;
	st->fns_stage[0]++;
	for (b = 0; b < g->nb; b++) {
		if (!g->bs[b].valid)
			continue;               /* a block no walk reached was not stepped by any stage */
		st->blocks_stage[0]++;
		for (r = 0; r < N_ROWS; r++)
			if (lineage_rows[r].stage && lineage_rows[r].stage != S_SEED && (L->run & lineage_rows[r].stage) &&
			    ((L->plan & KGENOME_LINEAGE_S_EAGER) || pred_holds(&lineage_rows[r].blk, g->bpred[b])))
				st->blocks_stage[stage_slot(lineage_rows[r].stage)]++;
	}
	for (r = 0; r < N_ROWS; r++)
		if (lineage_rows[r].stage && lineage_rows[r].stage != S_SEED && (L->run & lineage_rows[r].stage))
			st->fns_stage[stage_slot(lineage_rows[r].stage)]++;
	if (seeded) {
		st->fns_stage[3]++;
		st->blocks_stage[3] += seeded;
	}
}

int kgenome_diag_lineage_stats_of(const struct kgenome_diag_scan *s, struct kgenome_diag_lineage_stats *out)
{
	if (!s || !out)
		return 0;
	*out = s->lstats;
	return 1;
}

/* ---- the unresolved set ---- */

/*
 * THE NEXT STAGE OF A LIMIT, as data in the style of the block table: a reason, and the stage that reads it away. A reason that
 * has no row has none - it is a gap of coverage (a rule the model lacks, a library it does not know) or of scope (what an
 * intra-function walk, a summary, a location cannot see), and is listed as such. The report counts the unresolved inputs by what
 * the table says of them: a next stage the plan allows and the function did not run is a bug of the pipeline; none is a limit.
 *   ENTRY    SUMM   the callers' values are what the parameter is (sinks, summaries)
 *   MEM      LOCS   a global or a field followed inside the function
 *   CALL     SUMM   what a function of the object returns
 *   UNREACH  SEED   a block no walk reached, entered by itself
 *   SKIP     DEMAND a function that was not read, read after all (off in every class: +0..8 links for half again the cost)
 *   the rest none:  EXT (indirect or foreign callee: needs a target or a library model), STACK (an unknown callee pop),
 *   OPAQUE (a missing instruction rule), RET (a callee the summaries do not describe), LIMIT (a bound), ADDR (a load
 *   through a pointer: needs a points-to model), COMPUTED (arithmetic: needs value sets or evaluation), CLOBBER, NARROW
 *   (sub-register values), SLOT (stack memory filled through pointers: needs address-taken locals), CELL (memory written
 *   in other functions: needs interprocedural locations), NOCALLER (a parameter with no direct caller: needs the indirect
 *   targets), STATUS (a node's non-handle result).
 */
struct lineage_next {
	unsigned why;
	unsigned stage;
};

static const struct lineage_next lineage_next[] = {
	{ KGENOME_LINEAGE_W_ENTRY, S_SUMM },
	{ KGENOME_LINEAGE_W_MEM, S_LOCS },
	{ KGENOME_LINEAGE_W_CALL, S_SUMM },
	{ KGENOME_LINEAGE_W_UNREACH, S_SEED },
	{ KGENOME_LINEAGE_W_SKIP, KGENOME_LINEAGE_S_DEMAND },
};

unsigned kgenome_diag_oblig_next_stage(unsigned bit)
{
	unsigned i;

	if (bit >= 32u)
		return 0u;              /* no such reason: 1u << bit would be undefined */

	for (i = 0; i < sizeof lineage_next / sizeof lineage_next[0]; i++)
		if (lineage_next[i].why == (1u << bit))
			return lineage_next[i].stage;
	return 0;
}

uint32_t kgenome_diag_oblig_count(const struct kgenome_diag_scan *s)
{
	return s ? s->n_oblig : 0;
}

const struct kgenome_diag_oblig *kgenome_diag_oblig_at(const struct kgenome_diag_scan *s, uint32_t i)
{
	return s && i < s->n_oblig ? &s->oblig[i] : NULL;
}

/* What the object's table holds for one input: the reasons it is unknown, 0 when it is accounted for. */
static unsigned input_state(const struct kgenome_lineage *L, const struct kgenome_lineage_agg *a, uint32_t k, int *partial)
{
	unsigned unk;

	*partial = 0;
	if (!a)
		return (L->site_dec && !L->site_dec[k] ? KGENOME_LINEAGE_W_NOSITE : KGENOME_LINEAGE_W_UNREACH) |
		       ((L->over_steps || L->halt) ? KGENOME_LINEAGE_W_LIMIT : 0u);
	unk = a->other ? (unsigned)a->why & ~(unsigned)KGENOME_LINEAGE_W_CONST : 0u;
	if (a->n) {
		*partial = 1;
		return unk;
	}
	if (a->other)
		return unk;                     /* none known: a constant (resolved) or an unknown (the reasons) */
	return a->param ? KGENOME_LINEAGE_W_ENTRY : KGENOME_LINEAGE_W_UNREACH;
}

/* Every input of every consumer node, once the links are written: counted, and the unaccounted ones kept. */
void kgenome_lineage_obligations(struct kgenome_lineage *L)
{
	struct kgenome_diag_scan *s = L->s;
	struct kgenome_diag_lineage_stats *st = &L->st;
	uint32_t pass, n = 0, k, i;

	for (pass = 0; pass < 2u; pass++) {
		if (pass == 1u) {
			uint64_t bytes = (uint64_t)n * sizeof *s->oblig;

			if (!n)
				break;
			if (!kgenome_ledger_charge(&s->led, bytes)) {
				kgenome_diag_note(s, KGENOME_OVER_BUDGET);
				break;
			}
			s->oblig = malloc(bytes);
			if (!s->oblig) {
				kgenome_ledger_release(&s->led, bytes);
				kgenome_diag_note(s, KGENOME_NOMEM);
				break;
			}
			/* kept with the scan: not given back with the stage's memory */
		}
		n = 0;
		for (k = 0; k < L->n_site; k++) {
			const struct kgenome_diag_hit *h = &s->hit[L->site_node[k]];
			uint32_t f = L->site_fn[k];
			uint8_t seen[8], ns = 0;
			unsigned q;

			for (q = 0; q < 6u; q++) {
				uint8_t role = kgenome_nucleo_call_role(h->cap, h->row, q);
				const struct kgenome_lineage_agg *a;
				int partial, dup = 0;
				unsigned why;

				if (role == KGENOME_DIAG_ROLE_NONE)
					continue;
				for (i = 0; i < ns; i++)
					dup |= seen[i] == role;
				if (dup || ns >= 8u)
					continue;
				seen[ns++] = role;
				a = kgenome_lineage_agg_get(&L->glob, ((L->site_node[k] + 1u) << 8) | role);
				why = input_state(L, a, k, &partial);
				if (pass == 0u) {
					st->inputs++;
					st->fd_inputs += role == KGENOME_DIAG_ROLE_FD;
					if (a && a->n == 1u && !a->other)
						st->must++;
					else if (a && a->n)
						st->may++;
					if (why) {
						unsigned bit, miss = 0, off = 0, ran = 0;

						for (bit = 0; bit < KGENOME_LINEAGE_W_N; bit++) {
							const unsigned nx = (why >> bit & 1u) ? kgenome_diag_oblig_next_stage(bit) : 0u;

							if (!nx)
								continue;
							if (!(L->plan & nx))
								off = 1;
							/* the parameter machinery and the consideration of unreached blocks are on wherever the plan has the
							 * stage: what is left of these reasons is a register that is no parameter, a block with nothing to seed */
							else if (bit == 1u || bit == 7u || (f != UINT32_MAX && L->fn_run && (L->fn_run[f] & nx)))
								ran = 1;
							else
								miss = 1;
						}
						if (miss)
							st->next_missing++;
						else if (ran)
							st->next_ran++;
						else if (off)
							st->next_off++;
						else
							st->next_none++;
						st->unresolved++;
						st->fd_unresolved += role == KGENOME_DIAG_ROLE_FD;
						for (i = 0; i < KGENOME_LINEAGE_W_N; i++)
							if (why & (1u << i))
								st->why[i]++;
					}
				}
				if (!why)
					continue;
				if (pass == 1u) {
					struct kgenome_diag_oblig *o = &s->oblig[n];

					o->node = L->site_node[k];
					o->role = role;
					o->partial = (uint8_t)partial;
					o->why = why;
				}
				n++;
			}
		}
		if (pass == 1u)
			s->n_oblig = n;
	}
}
