/*
 * diag_sweep.c - the sweep: the walk's functions that hold a kernel entry, block by block, and the syscall routine.
 * Part of the diagnose scan; see diag_scan.c for what it is for and diag_scan_private.h for what the
 * files share.
 */
#include "diag_scan_private.h"
#include "diag_wrapper_private.h"

/*
 * ---- THE SWEEP IS THE WALK'S FUNCTIONS (E14, owner: "function chính là object block rồi ... block chỉ cắt 1 lần qua walk") ----------------
 *
 * WHERE: every function of the walk (kgenome_cfg_obj_block.fn) that owns a kernel entry the walk met (kgenome_diag_walk.site, every architecture and
 * format), in the order of its first entry. Every node is born at a kernel entry: the indirect branch through a register makes one only when that register
 * already carries one, so a function with no entry makes none. A site in a block no entry owns is swept with the run of such blocks around it.
 *
 * HOW: the function's blocks in address order, each block's state where it begins made from its predecessors' states where they end (succ[] and the
 * switch targets: a call is not an edge, and an edge into another function is not this one's). The first is the fall-through predecessor's when there is
 * one, else the first in address order; the others are merged into it (kgenome_diag_org_merge: two producers are both kept, one only a path holds is MAY).
 * A block no edge of the function reaches begins with nothing. The CONSTANT MAP (what a kernel entry reads its number and arguments from) is a statement of
 * ONE path, not of all: a block with a fall-through predecessor takes that path's constants (`mov eax,0x13` skipped by a `je` to the `syscall` is readv on
 * the path that runs it, and a node says what the program can do), any other block the meet of its forward predecessors. Back edges are left out of it: a
 * value a loop body rewrites is still the one the first pass through it reads, where meeting the back edge would lose every number set before a loop
 * around a syscall. LIMIT: the other paths' values are not tried (next algorithm: a set of constants per register, a node per value).
 *
 * BACK EDGES are what the old sweep read a window twice for: the state a back edge carries is known only after the body. After a round, every block a back
 * edge reaches is asked again; a state that differs from the one the round used starts the next round at the first such block, with the nodes made from
 * there dropped (the nodes before it, and their numbers, are the same). Rounds stop at a fixpoint; past SWEEP_ROUNDS the last round leaves the back edges
 * out and says KGENOME_TRUNCATED (a merge that does not settle), so no state names a node the round did not make.
 *
 * WHAT WENT (rule 10): the byte scan for candidates, the 256-byte lead and its 4096-byte retry (DIAG_LEAD, DIAG_LEAD_WIDE), the idle window and its
 * suspend/resume (struct sweep_win), the pending-join and loop-head tables and the second pass, the tail-jump guess, the linear read over padding, and the
 * linear decode of a payload with no walk (a payload has one now: diag_wrapper_reach.c).
 */
#define SWEEP_ROUNDS 8u

/* What a block's first or last instruction knows: the origins of the registers and the stack, and the constants. */
struct sweep_st {
	struct kgenome_diag_orgs w;
	struct kgenome_cell_state cs;
	uint8_t fwd;                    /* the constants are a forward path's (see sweep_entry) */
};

/* What the scan had made when a block began: a round that starts again there gives the rest back. */
struct sweep_mark {
	uint32_t n_hit, n_unread, refused;
};

/* ONE FUNCTION's sweep: its blocks (global indices, address order) and, per block, its predecessors (local indices, address order), the state it ended
 * with (`out`, made: `made`), the state a back edge's head began with (`ein`, heads only: `head` its slot or UINT32_MAX) and the scan's marks. */
struct sweep_fn {
	struct kgenome_diag_scan *s;
	const struct kgenome_obj *obj;
	const uint8_t *base;
	const struct kgenome_cell_space *sp;
	struct kgenome_diag_callees *ce;
	const struct kgenome_cfg_obj *g;
	const uint32_t *fb;
	uint32_t nb;
	uint32_t *p0, *pv;              /* predecessors: pv[p0[j], p0[j + 1]) */
	uint8_t *made;
	struct sweep_st *out, *ein;     /* `out` one slot per block whose end state another block than its one-predecessor next reads (`outix`) */
	uint32_t *outix;
	struct sweep_st cur;            /* the last block's end state (block `cur_j`): what its next block reads when it is that block's one predecessor */
	uint32_t cur_j;
	int unkept;                     /* no slot could be held: the line is read with `cur` alone (sweep_fn_make) */
	uint32_t *head;
	struct sweep_mark *mk;
	uint64_t bytes;
	const uint32_t (*xe)[2];        /* the unit's getpc calls as edges: [0] the calling block, [1] the callee's first block (global indices) */
	uint32_t n_xe;
	/* THE LOOP'S INSTRUCTIONS IN HAND (E25; owner: "chỉ đi 1 lần, decode 1 lần và phân tích 1 lần"): a round after the first sweeps again from a loop head, so
	 * every block at or after the first head is kept as it was fetched the first time (`ins`, block j's at hin0[j], hin_n[j] of them; UINT32_MAX: not
	 * kept) and a later round steps the kept ones (kgenome_cell_next_fetched): the trace is read once per instruction. Dropped with the function. A room the
	 * ledger refuses sets `cut_rounds` (E26, REV-SWEEP-REREAD fixed): no later round runs for the function (it would read the trace again), and a round that
	 * was still needed is said TRUNCATED. */
	uint32_t first_head;
	int cut_rounds;
	struct kgenome_cell_insn *ins;
	uint32_t n_ins, cap_ins;
	uint32_t *hin0, *hin_n;
};

/* Another path arrives with `b`: `a` keeps the constants both hold alike, and the modelled stack when both hold it alike (what a block's first instruction
 * knows where forward paths meet). call_keeps and call_plain are the cursor's, set before each call, not a fact of the path. */
static void cs_meet(struct kgenome_cell_state *a, const struct kgenome_cell_state *b)
{
	unsigned i;

	for (i = 0; i < 16u; i++)
		if ((a->known & (1u << i)) && (!(b->known & (1u << i)) || a->reg[i] != b->reg[i]))
			a->known = (uint16_t)(a->known & ~(1u << i));
	if (a->stk_n != b->stk_n) {
		a->stk_n = 0;
		a->stk_known = 0;
		return;
	}
	for (i = 0; i < KGENOME_CELL_STACK; i++)
		if ((a->stk_known & (1u << i)) && (!(b->stk_known & (1u << i)) || a->stk[i] != b->stk[i]))
			a->stk_known = (uint16_t)(a->stk_known & ~(1u << i));
}

/* The two hold the same constants and the same modelled stack. */
static int cs_same(const struct kgenome_cell_state *a, const struct kgenome_cell_state *b)
{
	unsigned i;

	if (a->known != b->known || a->stk_n != b->stk_n || a->stk_known != b->stk_known)
		return 0;
	for (i = 0; i < 16u; i++)
		if ((a->known & (1u << i)) && a->reg[i] != b->reg[i])
			return 0;
	for (i = 0; i < KGENOME_CELL_STACK; i++)
		if ((a->stk_known & (1u << i)) && a->stk[i] != b->stk[i])
			return 0;
	return 1;
}

/* Block `p`'s end state: its kept slot, or the last block's when `p` is it (its one-predecessor next reads it). Asked only of a block `made`. */
static inline const struct sweep_st *OUT(const struct sweep_fn *f, uint32_t p)
{
	return f->outix[p] != UINT32_MAX ? &f->out[f->outix[p]] : &f->cur;
}

/* The local index of global block `b` in the function, or UINT32_MAX. */
static uint32_t sweep_local(const struct sweep_fn *f, uint32_t b)
{
	uint32_t lo = 0, hi = f->nb;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (f->fb[mid] < b)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < f->nb && f->fb[lo] == b ? lo : UINT32_MAX;
}

/* Calls `edge(f, from, to, user)` for every edge of the function (local indices). */
static void sweep_edges(struct sweep_fn *f, void (*edge)(struct sweep_fn *, uint32_t, uint32_t, void *), void *user)
{
	uint32_t j, k;

	for (j = 0; j < f->nb; j++) {
		const struct kgenome_cfg_obj_block *b = &f->g->b[f->fb[j]];
		uint32_t t;

		for (k = 0; k < 2u; k++)
			if (b->succ[k] != KGENOME_CFG_NONE && (k == 0 || b->succ[1] != b->succ[0]) && (t = sweep_local(f, b->succ[k])) != UINT32_MAX)
				edge(f, j, t, user);
		for (k = 0; k < b->n_sw && b->sw_first + k < f->g->n_sw; k++)
			if ((t = sweep_local(f, f->g->sw[b->sw_first + k])) != UINT32_MAX)
				edge(f, j, t, user);
	}
	for (k = 0; k < f->n_xe; k++) {
		const uint32_t a = sweep_local(f, f->xe[k][0]), t = sweep_local(f, f->xe[k][1]);

		if (a != UINT32_MAX && t != UINT32_MAX)
			edge(f, a, t, user);
	}
}

static void edge_count(struct sweep_fn *f, uint32_t from, uint32_t to, void *user)
{
	(void)from;
	(void)user;
	f->p0[to + 1u]++;
}

static void edge_put(struct sweep_fn *f, uint32_t from, uint32_t to, void *user)
{
	uint32_t *fill = user;

	f->pv[f->p0[to] + fill[to]++] = from;
}

/* The function's tables, charged to the scan's ledger (given back by sweep_fn_free). 0: refused, said. */
static int sweep_fn_make(struct sweep_fn *f)
{
	uint32_t j, n_e, n_head = 0, *fill;

	if (!kgenome_ledger_charge(&f->s->led, ((uint64_t)f->nb + 1u) * sizeof *f->p0))
		return 0;
	f->bytes = ((uint64_t)f->nb + 1u) * sizeof *f->p0;
	if (!(f->p0 = calloc((size_t)f->nb + 1u, sizeof *f->p0)))
		return 0;
	sweep_edges(f, edge_count, NULL);
	for (j = 0; j < f->nb; j++)
		f->p0[j + 1u] += f->p0[j];
	n_e = f->p0[f->nb];
	{
		const uint64_t more = (uint64_t)n_e * sizeof *f->pv + (uint64_t)f->nb * (sizeof *f->made + sizeof *f->outix + sizeof *f->head + sizeof *f->mk +
											    sizeof *fill);

		if (!kgenome_ledger_charge(&f->s->led, more))
			return 0;
		f->bytes += more;
	}
	f->pv = malloc((size_t)(n_e ? n_e : 1u) * sizeof *f->pv);
	f->made = calloc(f->nb, sizeof *f->made);
	f->outix = malloc((size_t)f->nb * sizeof *f->outix);
	f->head = malloc((size_t)f->nb * sizeof *f->head);
	f->mk = malloc((size_t)f->nb * sizeof *f->mk);
	fill = calloc(f->nb, sizeof *fill);
	if (!f->pv || !f->made || !f->outix || !f->head || !f->mk || !fill) {
		free(fill);
		return 0;
	}
	sweep_edges(f, edge_put, fill);
	free(fill);
	f->bytes -= (uint64_t)f->nb * sizeof *fill;
	kgenome_ledger_release(&f->s->led, (uint64_t)f->nb * sizeof *fill);
	/* the blocks whose end state is kept: every predecessor but the one-predecessor next block's (that one reads `cur`): MEASURED E14, a function of 301
	 * blocks in a line kept 301 states (~280 KB) for nobody */
	{
		uint32_t n_out = 0;

		for (j = 0; j < f->nb; j++)
			f->outix[j] = UINT32_MAX;
		for (j = 0; j < f->nb; j++) {
			uint32_t k;

			for (k = f->p0[j]; k < f->p0[j + 1u]; k++) {
				const uint32_t p = f->pv[k];

				if ((p + 1u != j || f->p0[j + 1u] - f->p0[j] != 1u) && f->outix[p] == UINT32_MAX)
					f->outix[p] = n_out++;
			}
		}
		/* REFUSED (the ledger said it, or the allocator: said here), the function is still read, in address order with one state carried from a block
		 * to the next one it falls into and nothing kept: no merge at a join (what a join would bring is lost, and what is carried there MAY), no
		 * second round (`kept` 0, sweep_entry). The nodes are made; the links a merge would have drawn are not. */
		if (n_out && kgenome_ledger_try(&f->s->led, (uint64_t)n_out * sizeof *f->out) &&
		    (f->out = malloc((size_t)n_out * sizeof *f->out)) != NULL) {
			f->bytes += (uint64_t)n_out * sizeof *f->out;
		} else if (n_out) {
			for (j = 0; j < f->nb; j++)
				f->outix[j] = UINT32_MAX;
			f->unkept = 1;
			kgenome_diag_note(f->s, KGENOME_TRUNCATED);
		}
	}
	/* the heads: a block with a predecessor at or after it (a back edge) */
	for (j = 0; j < f->nb; j++) {
		uint32_t k;

		f->head[j] = UINT32_MAX;
		for (k = f->p0[j]; k < f->p0[j + 1u]; k++)
			if (f->pv[k] >= j) {
				f->head[j] = n_head++;
				break;
			}
	}
	f->first_head = UINT32_MAX;
	for (j = 0; j < f->nb && f->first_head == UINT32_MAX; j++)
		if (f->head[j] != UINT32_MAX)
			f->first_head = j;
	if (n_head) {
		if (!kgenome_ledger_charge(&f->s->led, (uint64_t)n_head * sizeof *f->ein))
			return 0;
		f->bytes += (uint64_t)n_head * sizeof *f->ein;
		if (!(f->ein = malloc((size_t)n_head * sizeof *f->ein)))
			return 0;
		/* the blocks a later round may sweep again: from the first head on (a round restarts at a head) */
		if (!f->unkept && kgenome_ledger_try(&f->s->led, 2u * (uint64_t)f->nb * sizeof *f->hin0) &&
		    (f->hin0 = malloc((size_t)f->nb * sizeof *f->hin0)) != NULL && (f->hin_n = calloc(f->nb, sizeof *f->hin_n)) != NULL) {
			f->bytes += 2u * (uint64_t)f->nb * sizeof *f->hin0;
			memset(f->hin0, 0xff, (size_t)f->nb * sizeof *f->hin0);
		} else if (!f->unkept) {
			if (!f->hin0 || !f->hin_n)
				kgenome_ledger_release(&f->s->led, 2u * (uint64_t)f->nb * sizeof *f->hin0);
			free(f->hin0);
			f->hin0 = NULL;
			f->cut_rounds = 1;      /* (nothing can be kept: the first round only, sweep_fn) */
		}
	}
	return 1;
}

static void sweep_fn_free(struct sweep_fn *f)
{
	free(f->p0);
	free(f->pv);
	free(f->made);
	free(f->out);
	free(f->outix);
	free(f->head);
	free(f->mk);
	free(f->ein);
	free(f->ins);
	free(f->hin0);
	free(f->hin_n);
	kgenome_ledger_release(&f->s->led, f->bytes);
}

/* Room for `more` kept instructions (charged; 0: refused, the block is read from the trace each round). */
static int sweep_keep_room(struct sweep_fn *f, uint32_t more)
{
	uint64_t nc = f->cap_ins ? f->cap_ins : 64u;
	struct kgenome_cell_insn *nv;

	if ((uint64_t)f->n_ins + more <= f->cap_ins)
		return 1;
	while (nc < (uint64_t)f->n_ins + more)
		nc *= 2u;
	if (nc > UINT32_MAX || !kgenome_ledger_try(&f->s->led, (nc - f->cap_ins) * sizeof *f->ins))
		return 0;
	if (!(nv = realloc(f->ins, (size_t)nc * sizeof *nv))) {
		kgenome_ledger_release(&f->s->led, (nc - f->cap_ins) * sizeof *f->ins);
		return 0;
	}
	f->bytes += (nc - f->cap_ins) * sizeof *f->ins;
	f->ins = nv;
	f->cap_ins = (uint32_t)nc;
	return 1;
}

/* A block's state where it begins, the origins and the constants each by its own rule (see the note above). Origins: the fall-through predecessor's
 * (else the first in address order), the others merged in; `back` 0 leaves the back edges out; the function's entry, or a block nothing made reaches,
 * begins with nothing (and the entry's predecessors are merged into nothing). Constants: the fall-through predecessor's when a forward path reached it
 * (`fwd`), else the meet of the forward predecessors a forward path reached, else (a block only a back edge reaches: a loop's rotated body) the meet of
 * what the back edges carried. */
static void sweep_entry(struct sweep_fn *f, uint32_t j, int back, struct sweep_st *e)
{
	/* a function's first block, unless code of the unit falls into it (then it is that code's next block: see the note on units); a WAY IN when something
	 * outside enters it - a seed, a call, a code pointer - whose path holds nothing the sweep knows (a first block only the walk's tail-jump promotion made
	 * one is an ordinary block of the unit) */
	const struct kgenome_cfg_obj_block *bb = &f->g->b[f->fb[j]];
	const int entry = f->fb[j] == bb->fn && !(j && f->fb[j - 1u] + 1u == f->fb[j] && f->g->b[f->fb[j - 1u]].succ[1] == f->fb[j]);
	const int way_in = entry && (bb->flags & (KGENOME_CFG_OBJ_B_SEED | KGENOME_CFG_OBJ_B_CALLED | KGENOME_CFG_OBJ_B_POINTED));
	uint32_t k, first = UINT32_MAX, cf = UINT32_MAX;
	int have_cs = 0, any_fwd = 0;

	if (f->unkept) {
		/* the line, with nothing kept (sweep_fn_make): the block it runs on from, else nothing; any other way in makes what is carried MAY */
		const int on = j && f->cur_j == j - 1u && f->made[j - 1u] && f->g->b[f->fb[j - 1u]].succ[1] == f->fb[j];
		uint32_t r;

		memset(e, 0, sizeof *e);
		if (on) {
			*e = f->cur;
		} else {
			for (r = 0; r < 16u; r++)
				e->w.reg[r].node = KGENOME_DIAG_ORG_NONE;
			e->w.sp = f->obj->arch == KGENOME_ARCH_ARM ? 13u : f->obj->arch == KGENOME_ARCH_ARM64 ? 31u : 0u;
			kgenome_cell_state_reset(&e->cs);
			e->fwd = 1;
		}
		if (f->p0[j + 1u] - f->p0[j] > (uint32_t)on)
			(void)kgenome_diag_org_merge(&e->w, NULL);
		return;
	}

	/* the fall-through predecessor: the block just before that falls into this one */
	if (j && f->made[j - 1u] && f->g->b[f->fb[j - 1u]].succ[1] == f->fb[j])
		first = cf = j - 1u;
	for (k = f->p0[j]; first == UINT32_MAX && k < f->p0[j + 1u]; k++)
		if (f->made[f->pv[k]] && (back || f->pv[k] < j))
			first = f->pv[k];
	memset(e, 0, sizeof *e);
	if (first == UINT32_MAX || (entry && first >= j)) {
		uint32_t r;

		for (r = 0; r < 16u; r++)
			e->w.reg[r].node = KGENOME_DIAG_ORG_NONE;
		/* the stack pointer: r13 on ARM, x31 on AArch64 (not one of the sixteen tracked registers, so none is it); x86's is the default, 0 */
		e->w.sp = f->obj->arch == KGENOME_ARCH_ARM ? 13u : f->obj->arch == KGENOME_ARCH_ARM64 ? 31u : 0u;
		first = UINT32_MAX;
	} else {
		e->w = OUT(f, first)->w;
	}
	for (k = f->p0[j]; k < f->p0[j + 1u]; k++) {
		const uint32_t p = f->pv[k];

		if (p == first || !f->made[p] || (!back && p >= j))
			continue;
		if ((first != UINT32_MAX || entry) && kgenome_diag_org_merge(&e->w, &OUT(f, p)->w))
			kgenome_diag_note(f->s, KGENOME_TRUNCATED);     /* a fifth producer was dropped */
	}
	/* THE CARRY ARRIVES ALONG THE EDGE IT WAS ARMED FOR: a predecessor armed for this block (its branch to here), or one that holds it live, makes
	 * it live here whichever predecessor came first (lineage_sites variant 3: the fall-through path into the read had none, the `jns` that armed
	 * it is the other predecessor) */
	for (k = f->p0[j]; k < f->p0[j + 1u]; k++) {
		const uint32_t p = f->pv[k];

		if (!f->made[p] || (!back && p >= j))
			continue;
		if (OUT(f, p)->w.carry_live || (OUT(f, p)->w.carry_armed && OUT(f, p)->w.carry_to == f->g->b[f->fb[j]].off)) {
			e->w.carry_live = 1;
			e->w.carry_armed = 0;
		}
	}
	/* a way in reached also by a jump of the unit: the outside path holds nothing, so what the jumps carry is MAY (the linear sweep's "after a jmp") */
	if (way_in && first != UINT32_MAX && kgenome_diag_org_merge(&e->w, NULL))
		kgenome_diag_note(f->s, KGENOME_TRUNCATED);
	/* the constants */
	kgenome_cell_state_reset(&e->cs);
	for (k = f->p0[j]; k < f->p0[j + 1u]; k++)
		if (f->pv[k] < j && f->made[f->pv[k]] && OUT(f, f->pv[k])->fwd)
			any_fwd = 1;
	if (way_in || f->p0[j] == f->p0[j + 1u]) {
		e->fwd = 1;                     /* a start: nothing else is known, and that is a forward statement */
		return;
	}
	if (cf != UINT32_MAX && OUT(f, cf)->fwd) {
		e->cs = OUT(f, cf)->cs;
		e->fwd = 1;
		return;
	}
	for (k = f->p0[j]; k < f->p0[j + 1u]; k++) {
		const uint32_t p = f->pv[k];

		if (!f->made[p] || (any_fwd ? !(p < j && OUT(f, p)->fwd) : (!back && p >= j)))
			continue;
		if (have_cs)
			cs_meet(&e->cs, &OUT(f, p)->cs);
		else
			e->cs = OUT(f, p)->cs;
		have_cs = 1;
	}
	e->fwd = (uint8_t)any_fwd;
}

/* One block, from state `e`: what the old window did for each of its instructions. */
static void sweep_block(struct sweep_fn *f, uint32_t j, const struct sweep_st *e)
{
	struct kgenome_diag_scan *s = f->s;
	const struct kgenome_obj *obj = f->obj;
	const struct kgenome_cfg_obj_block *b = &f->g->b[f->fb[j]];
	const uint64_t end = b->off + b->len;
	struct kgenome_cell_cur k;
	struct kgenome_cell_insn in;
	struct kgenome_diag_orgs w = e->w;

	const int kept = f->hin0 && f->hin0[j] != UINT32_MAX;
	int keep = f->hin0 && !kept && j >= f->first_head;
	uint32_t ki = 0;

	memset(&k, 0, sizeof k);
	k.st = e->cs;
	if (!kgenome_cell_seek(&k, b->off, 1))
		return;
	if (keep)
		f->hin0[j] = f->n_ins;
	for (;;) {
		if (kept) {
			/* a later round: the instruction as the first fetched it, stepped again (nothing is read) */
			if (ki == f->hin_n[j])
				break;
			in = f->ins[f->hin0[j] + ki++];
		} else {
			if (k.at >= end || !kgenome_cell_fetch(&k, f->sp, &in))
				break;
			if (keep && sweep_keep_room(f, 1u)) {
				f->ins[f->n_ins++] = in;
				f->hin_n[j]++;
			} else if (keep) {
				keep = 0;
				f->n_ins = f->hin0[j];
				f->hin0[j] = UINT32_MAX;        /* refused: no later round runs (cut_rounds), so nothing reads this block again */
				f->hin_n[j] = 0;
				f->cut_rounds = 1;
			}
		}
		kgenome_cell_next_fetched(&k, f->sp, &in);
		/*
		 * ARRIVING AT THE ARMED TARGET IS WHAT MAKES THE CARRY LIVE.
		 *
		 * The branch names where the success arm continues; the `syscall` that uses the left-behind zero is further on than that, with a pop
		 * or two in between. Comparing the armed address against the syscall's own address finds nothing - which it did, until this was split
		 * in two.
		 */
		if (w.carry_armed && in.at == w.carry_to) {
			w.carry_live = 1;
			w.carry_armed = 0;
		}
		/*
		 * `int 0x80` IS A SYSCALL AND THE DECODER DOES NOT SAY SO: KGENOME_CELL_SYSCALL is `syscall` and `sysenter`; i386 reaches the kernel
		 * through a software interrupt, KGENOME_CELL_INT, which could be any vector. Reading only KGENOME_CELL_SYSCALL found ZERO nodes in every
		 * 32-bit payload here - msfvenom's i386 stagers are entirely `int 0x80`.
		 */
		if (kgenome_diag_kernel_entry(obj, in.op, in.n_op && in.o[0].kind == KGENOME_CELL_O_IMM && in.o[0].imm == 0x80u, f->base + in.at)) {
			kgenome_diag_at_syscall(s, &k, &w, obj, &in);
			w.ax_stale = 1;
		} else if (in.op == KGENOME_CELL_JCC) {
			/* ARM THE CARRY AT THE FIRST BRANCH AFTER A ZERO-ON-SUCCESS CALL, and do not let a later one take it - see the note on
			 * walk.carry_to for the three shapes measured. The call is this function's: a node another function made is no zero this
			 * code can see (the linear sweep carried it over a `ret`: libc.so.6 0x96cbc read as `read`, E14 M). */
			if (!w.carry_armed && s->n_hit > f->mk[0].n_hit && (s->hit[s->n_hit - 1u].bits & KGENOME_DIAG_H_ZERO_OK) &&
			    in.target != KGENOME_BROKEN && in.target > in.at) {
				w.carry_to = in.target;
				w.carry_armed = 1;
			}
		} else if ((in.op == KGENOME_CELL_JMP || in.op == KGENOME_CELL_CALL) && in.n_op && in.o[0].kind == KGENOME_CELL_O_REG) {
			/*
			 * AN INDIRECT BRANCH IS ONLY INTERESTING WHEN IT GOES SOMEWHERE THIS WALK WATCHED BEING MADE. Every vtable, every callback and
			 * every PLT-less call is `call reg`; MEASURED, 447 of them in one 1.1 MB sample and at least one in 834 of 846 clean binaries.
			 * A branch into a region an earlier node established is a different statement entirely.
			 */
			const uint16_t t = kgenome_diag_org_of(&w, in.o[0].reg);

			if (t != KGENOME_DIAG_ORG_NONE) {
				struct kgenome_diag_hit *h = kgenome_diag_hit_add(s, in.at, KGENOME_NUCLEO_EXEC_REG, 0);

				kgenome_diag_hit_insn(h, &in);
				kgenome_diag_org_link(s, h, &w, in.o[0].reg, KGENOME_DIAG_ROLE_TARGET, KGENOME_DIAG_KIND_PRODUCED);
			}
		}
		if (in.wmask & (1ull << KGENOME_CELL_REG_AX))
			w.ax_stale = 0; /* something wrote it since */
		kgenome_diag_org_step(&w, &in);
		if (in.op == KGENOME_CELL_CALL)
			kgenome_diag_org_call(&w, f->ce, &in, 0);
		if (w.stk_cut) {
			w.stk_cut = 0;
			kgenome_diag_note(s, KGENOME_TRUNCATED);        /* an origin fell off the end of the stack ring */
		}
		if (s->halt)
			return;
	}
	f->cur.w = w;
	f->cur.cs = k.st;
	f->cur.fwd = e->fwd;
	f->cur_j = j;
	if (f->outix[j] != UINT32_MAX)
		f->out[f->outix[j]] = f->cur;
	f->made[j] = 1;
}

/* One function: rounds over its blocks until the states the back edges carry settle (see the note above). */
static void sweep_fn(struct sweep_fn *f)
{
	struct kgenome_diag_scan *s = f->s;
	uint32_t first = 0, round, j;
	int back = !f->unkept;

	for (round = 0;; round++) {
		uint32_t next = UINT32_MAX;

		for (j = first; j < f->nb; j++) {
			struct sweep_st e;

			f->mk[j].n_hit = s->n_hit;
			f->mk[j].n_unread = s->n_unread;
			f->mk[j].refused = s->drops.refused;
			sweep_entry(f, j, back, &e);
			if (f->head[j] != UINT32_MAX)
				f->ein[f->head[j]] = e;
			sweep_block(f, j, &e);
			if (s->halt)
				return;
		}
		if (!back)
			return;
		/* the heads again, with what the back edges carried this round */
		for (j = 0; j < f->nb && next == UINT32_MAX; j++) {
			struct sweep_st e;

			if (f->head[j] == UINT32_MAX)
				continue;
			sweep_entry(f, j, 1, &e);
			/* the registers' origins and, where only back edges reach it, the constants: the ring's depth is not compared (a loop that pushes
			 * more than it pops - as the ring models it - moves it every round, libc.so.6 0x1207d8 never settled: E14 M) */
			if (memcmp(e.w.reg, f->ein[f->head[j]].w.reg, sizeof e.w.reg) ||
			    (!e.fwd && !cs_same(&e.cs, &f->ein[f->head[j]].cs)))
				next = j;
		}
		if (next == UINT32_MAX)
			return;                         /* settled */
		if (f->cut_rounds) {
			/* the room to keep the loop's instructions was refused: a next round would read them again from the trace (REV-SWEEP-REREAD, E26). The
			 * first round's nodes stand (its back edges carried nothing yet); what a next round would have changed is not known: said, and the links
			 * of the nodes a next round would have made again (from the first head that moved: the ones the round below drops) are no longer proven -
			 * a back edge may carry another producer (E28: diag_graph_bin X3 "a loop that kills rdi" kept PROVEN at an allowance whose keep was
			 * refused, once the routes' product shared the scan's one ledger) */
			uint32_t h, k;

			for (h = f->mk[next].n_hit; h < s->n_hit; h++)
				for (k = 0; k < kgenome_diag_in_count(s, h); k++)
					(void)kgenome_diag_in_may(s, h, k);
			kgenome_diag_note(s, KGENOME_TRUNCATED);
			return;
		}
		if (round + 1u >= SWEEP_ROUNDS) {
			back = 0;                       /* the last round leaves the back edges out, and says so */
			kgenome_diag_note(s, KGENOME_TRUNCATED);
		}
		first = next;
		s->n_hit = f->mk[first].n_hit;
		s->n_unread = f->mk[first].n_unread;
		s->drops.refused = f->mk[first].refused;
		/* (the blocks' states of this round stay: they are what the back edges carry into the next) */
	}
}

/* The key a block's function is marked by: its entry block, or for a block no entry owns the first of the run of such blocks it is in. */
static uint32_t sweep_key(const struct kgenome_cfg_obj *g, uint32_t b)
{
	if (g->b[b].fn < g->n_b)
		return g->b[b].fn;
	while (b && g->b[b - 1u].fn >= g->n_b)
		b--;
	return b;
}

/* The blocks of the function keyed `key` (sweep_key), appended to the unit: the walk's index for an owned one, the run for an unowned one. */
static int unit_add(struct kgenome_diag_walk *wk, uint32_t key, uint32_t **v, uint32_t *n, uint32_t *cap, uint64_t *bytes, struct kgenome_ledger *led)
{
	const struct kgenome_cfg_obj *g = wk->g;
	const uint32_t *fb = NULL;
	uint32_t m = 0, i, hi = key;

	if (g->b[key].fn == key) {
		if (!(fb = kgenome_diag_walk_fn_blocks(wk, key, &m)))
			return 0;
	} else {
		while (hi + 1u < g->n_b && g->b[hi + 1u].fn >= g->n_b)
			hi++;
		m = hi - key + 1u;
	}
	if (*n + m > *cap) {
		const uint32_t nc = (*n + m) * 2u;
		uint32_t *nv;

		if (!kgenome_ledger_charge(led, (uint64_t)(nc - *cap) * sizeof **v))
			return 0;
		*bytes += (uint64_t)(nc - *cap) * sizeof **v;
		if (!(nv = realloc(*v, (size_t)nc * sizeof *nv)))
			return 0;
		*v = nv;
		*cap = nc;
	}
	for (i = 0; i < m; i++)
		(*v)[(*n)++] = fb ? fb[i] : key + i;
	return 1;
}

static int u32_cmp(const void *a, const void *b)
{
	const uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return x < y ? -1 : x > y;
}

/*
 * ONE SWEEP UNIT: the function of block `b` and every function chained to it by FALLING THROUGH into an entry - the block just below an entry, owned by
 * another function, whose fall-through is that entry (`call next` makes the instruction after it an entry the code before it runs into; a64_le_967e76
 * 0x6000: the number is set in the block above an entry another caller also calls) - or by a JUMP of the unit into another function's first block (the
 * walk makes a jump target a function: the jmp/call/pop idiom, a rotated loop), unless both functions are named - or by a CALL that is the callee's path:
 * a callee that pops its return address (getpc), or one that lies inside the unit's span (jumped over, then called: it reads what the caller holds; the
 * call is then an edge, the callee's first block a way in). The code that falls, jumps or calls in is the entry's path in the program, so they are read
 * as one. Bounded by SWEEP_UNIT_FNS functions (a DoS bound; past it the chain is cut and said TRUNCATED).
 * Every function of the unit is marked in `seen`. `*ub` the unit's blocks in address order.
 */
#define SWEEP_UNIT_FNS 64u
struct sweep_unit_out {
	uint32_t *ub, n_ub, cap;        /* the blocks */
	uint32_t (*xe)[2], n_xe, cap_xe;        /* the getpc calls as edges */
	uint64_t bytes;                 /* charged to the scan's ledger */
};


static int sweep_unit(struct kgenome_diag_scan *s, struct kgenome_diag_walk *wk, uint32_t b, uint8_t *seen,
		      struct sweep_unit_out *u)
{
	const struct kgenome_cfg_obj *g = wk->g;
	uint32_t keys[SWEEP_UNIT_FNS], n_k = 0, q, lo = UINT32_MAX, hi = 0;
	uint32_t **ub = &u->ub, *n_ub = &u->n_ub;

	keys[n_k++] = sweep_key(g, b);
	seen[keys[0] / 8u] = (uint8_t)(seen[keys[0] / 8u] | (1u << (keys[0] % 8u)));
	for (q = 0; q < n_k; q++) {
		const uint32_t from = *n_ub;
		uint32_t i;

		if (!unit_add(wk, keys[q], ub, n_ub, &u->cap, &u->bytes, &s->led))
			return 0;
		for (i = from; i < *n_ub; i++) {        /* the unit's span so far */
			lo = (*ub)[i] < lo ? (*ub)[i] : lo;
			hi = (*ub)[i] > hi ? (*ub)[i] : hi;
		}
		/* its neighbours by fall-through: a block of it falls into another function's entry, or the block below its entry falls into it */
		for (i = from; i <= *n_ub; i++) {
			uint32_t x, k;

			if (i < *n_ub) {
				const struct kgenome_cfg_obj_block *ublk = &g->b[(*ub)[i]];
				uint32_t m;

				for (m = 0; m < ublk->n_call && ublk->call_first + m < g->n_call; m++) {
					const struct kgenome_cfg_obj_call *c = &g->call[ublk->call_first + m];

					/* a getpc call, or a call into a function that lies INSIDE this one's span (jumped over: the jmp/call idiom, whose
					 * callee reads what the caller holds); `call next` falls through (below) */
					if (c->flags & KGENOME_CFG_OBJ_C_INDIRECT || c->tgt_blk == KGENOME_CFG_NONE || c->tgt_blk == (*ub)[i] + 1u ||
					    g->b[c->tgt_blk].fn != c->tgt_blk ||
					    !((c->tgt_blk > lo && c->tgt_blk < hi) || kgenome_diag_walk_getpc(wk, c->tgt_blk)))
						continue;
					if (u->n_xe == u->cap_xe) {
						const uint32_t nc = u->cap_xe ? 2u * u->cap_xe : 8u;
						uint32_t (*nx)[2];

						if (!kgenome_ledger_charge(&s->led, (uint64_t)(nc - u->cap_xe) * sizeof *u->xe))
							return 0;
						u->bytes += (uint64_t)(nc - u->cap_xe) * sizeof *u->xe;
						if (!(nx = realloc(u->xe, (size_t)nc * sizeof *nx)))
							return 0;
						u->xe = nx;
						u->cap_xe = nc;
					}
					u->xe[u->n_xe][0] = (*ub)[i];
					u->xe[u->n_xe++][1] = c->tgt_blk;
					k = sweep_key(g, c->tgt_blk);
					if (!(seen[k / 8u] & (1u << (k % 8u)))) {
						if (n_k == SWEEP_UNIT_FNS) {
							kgenome_diag_note(s, KGENOME_TRUNCATED);
						} else {
							seen[k / 8u] = (uint8_t)(seen[k / 8u] | (1u << (k % 8u)));
							keys[n_k++] = k;
						}
					}
				}
			}
			if (i < *n_ub) {
				const struct kgenome_cfg_obj_block *bk = &g->b[(*ub)[i]];
				const uint32_t t = bk->succ[1], j = bk->succ[0];

				if (j != KGENOME_CFG_NONE && g->b[j].fn == j && j != bk->fn && !(seen[sweep_key(g, j) / 8u] & (1u << (sweep_key(g, j) % 8u))) &&
				    !((g->b[j].flags & KGENOME_CFG_OBJ_B_SEED) && bk->fn < g->n_b && (g->b[bk->fn].flags & KGENOME_CFG_OBJ_B_SEED))) {
					/* a jump into another function's first block: the same unit, unless both are named (a seed each: a tail call
					 * between two functions the tables name ends the caller's line, as a ret does) */
					if (n_k == SWEEP_UNIT_FNS) {
						kgenome_diag_note(s, KGENOME_TRUNCATED);
					} else {
						seen[j / 8u] = (uint8_t)(seen[j / 8u] | (1u << (j % 8u)));
						keys[n_k++] = j;
					}
				}
				if (t == KGENOME_CFG_NONE || t != (*ub)[i] + 1u || g->b[t].fn != t)
					continue;
				x = t;
			} else {
				const uint32_t e = keys[q];

				if (!e || g->b[e].fn != e || g->b[e - 1u].succ[1] != e)
					continue;
				x = e - 1u;
			}
			k = sweep_key(g, x);
			if (seen[k / 8u] & (1u << (k % 8u)))
				continue;
			if (n_k == SWEEP_UNIT_FNS) {
				kgenome_diag_note(s, KGENOME_TRUNCATED);
				continue;
			}
			seen[k / 8u] = (uint8_t)(seen[k / 8u] | (1u << (k % 8u)));
			keys[n_k++] = k;
		}
	}
	if (n_k > 1u)
		qsort(*ub, *n_ub, sizeof **ub, u32_cmp);
	return 1;
}

/* KNOWN DEFECT E25-SWEEP-GROUPS (2026-12-08, R) [sev L]: the sweep's units (sweep_unit: a site's function and what falls, jumps or getpc-calls into it,
 * in site order) are a second answer to "which code is in hand together" beside the wrapper analysis' groups (diag_wrapper_unit.c: SCCs, callee first).
 * Trigger: every object with a kernel entry. Effect: two unit rules for one job (rule 10); each instruction is still read once (sweep_read_once.c).
 * Reproducer: none (read). Fix: one unit rule - the groups made once for the walk, the sweep run group by group callee first in the same pass as the
 * summaries and pass B (6-set check: a function two sweep units share is claimed in another order). */
void kgenome_diag_run_syscall(struct kgenome_diag_scan *s,
			  const struct kgenome_obj *obj,
			  const uint8_t *base, uint64_t size)
{
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	struct kgenome_cell_space sp;
	struct kgenome_diag_callees ce;
	uint8_t *seen = NULL;
	uint32_t i;

	/* the syscall route reads Linux numbers (fixed-arch) and x86 kernel entries; a PE of another machine is walked (kgenome_pe_walk_machine) and has no such route */
	if (kgenome_diag_pe_foreign(obj)) {
		kgenome_diag_note(s, KGENOME_UNSUPPORTED);
		return;
	}
	wk = kgenome_diag_scan_walk(s);

	if (!wk) {
		kgenome_diag_note(s, KGENOME_NOMEM);
		return;
	}
	{
		const uint32_t runs = kgenome_diag_walk_runs(wk);

		/* no walk, no sweep (the walk is the one decode): said - refused (the ledger's word when it refused, else NOMEM: diag_bin_oom G9), or an
		 * object no walk reads (UNSUPPORTED: celllysis has no control-flow rules for it, a PE that is not x86) */
		if (!kgenome_diag_walk_ensure(wk, obj, base, size, 1)) {
			if (kgenome_diag_walk_runs(wk) != runs || kgenome_diag_walkable(obj))
				kgenome_diag_note(s, s->led.status != KGENOME_OK ? s->led.status : KGENOME_NOMEM);
			else
				kgenome_diag_note(s, KGENOME_UNSUPPORTED);
			return;
		}
	}
	g = kgenome_diag_walk_blocks(wk);
	/* a walk cut before this scan held it (made by an earlier reader under its ledger: diag_ledger_e2e at 1 KiB) is what the sweep reads: partial,
	 * and said (E15; the linear sweep read its own extents and had its own refusal to say) */
	if (g && g->status != KGENOME_OK)
		kgenome_diag_note(s, g->status);
	if (g && g->fn_made && g->fn_status != KGENOME_OK)
		kgenome_diag_note(s, g->fn_status);
	if (!g || !g->n_b || !wk->n_site)
		goto wrappers;
	kgenome_cell_space_init(&sp, obj, base, size);
	kgenome_diag_walk_hold(&sp, wk);
	kgenome_diag_callees_init(&ce, wk, obj->arch);
	/* which functions were swept: a bit per block (an entry block names its function) */
	if (!kgenome_ledger_charge(&s->led, ((uint64_t)g->n_b + 7u) / 8u))
		goto wrappers;          /* (the ledger said it) */
	if (!(seen = calloc(((size_t)g->n_b + 7u) / 8u, 1))) {
		kgenome_ledger_release(&s->led, ((uint64_t)g->n_b + 7u) / 8u);
		kgenome_diag_note(s, KGENOME_NOMEM);
		goto wrappers;
	}
	for (i = 0; i < wk->n_site && !s->halt; i++) {
		const uint32_t b = kgenome_cfg_obj_block_at(g, wk->site[i]);
		struct sweep_fn f;
		struct sweep_unit_out u;

		if (b == KGENOME_CFG_NONE || (seen[sweep_key(g, b) / 8u] & (1u << (sweep_key(g, b) % 8u))))
			continue;
		memset(&f, 0, sizeof f);
		memset(&u, 0, sizeof u);
		f.s = s;
		f.obj = obj;
		f.base = base;
		f.sp = &sp;
		f.ce = &ce;
		f.g = g;
		if (sweep_unit(s, wk, b, seen, &u) && u.n_ub) {
			f.fb = u.ub;
			f.nb = u.n_ub;
			f.xe = (const uint32_t (*)[2])u.xe;
			f.n_xe = u.n_xe;
			if (sweep_fn_make(&f))
				sweep_fn(&f);
			else            /* refused: by the ledger (which said so: OVER_BUDGET) or by the allocator */
				kgenome_diag_note(s, s->led.status != KGENOME_OK ? s->led.status : KGENOME_NOMEM);
			sweep_fn_free(&f);
		} else {
			kgenome_diag_note(s, s->led.status != KGENOME_OK ? s->led.status : KGENOME_NOMEM);
		}
		free(u.ub);
		free(u.xe);
		kgenome_ledger_release(&s->led, u.bytes);
	}
	free(seen);
	kgenome_ledger_release(&s->led, ((uint64_t)g->n_b + 7u) / 8u);
wrappers:
	/* The wrapper resolution reads x86 ELF call sites and pushes. */
	if (obj->format == KGENOME_FMT_ELF && !kgenome_diag_fixed_arch(obj) && (s->n_wrap || s->n_unread))
		kgenome_diag_run_wrappers(s, obj, base, size);
}
