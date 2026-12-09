/*
 * diag_wrapper_summary.c - step 1, SUMMARISE: what a wrapper function is, found by walking its paths, and the table of them.
 * Part of the syscall-wrapper analysis; see diag_wrapper.c for what it is for and diag_wrapper_private.h for what the
 * files share.
 */
#include "diag_wrapper_private.h"
#include <genotype/image/image_addr.h>

/* ---- kgenome_diag_wrapper_summarise one wrapper ------------------------------------------------- */

int kgenome_diag_wrapper_site_open(const struct kgenome_diag_wrapper_ctx *c, uint64_t at)
{
	uint32_t lo = 0, hi = c->n_open;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (c->open[mid] < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < c->n_open && c->open[lo] == at;
}

/* Is `at` a site the i386 socketcall analysis was left holding - see s->wrap. */
int kgenome_diag_wrapper_site_wrapped(const struct kgenome_diag_scan *s, uint64_t at)
{
	uint32_t i;

	if (s->wrap_sorted) {           /* made by kgenome_diag_wrap_settle: a search, not a scan */
		uint32_t lo = 0, hi = s->n_wrap_sorted;

		while (lo < hi) {
			uint32_t mid = lo + (hi - lo) / 2u;

			if (s->wrap_sorted[mid] < at)
				lo = mid + 1u;
			else
				hi = mid;
		}
		return lo < s->n_wrap_sorted && s->wrap_sorted[lo] == at;
	}
	for (i = 0; i < s->n_wrap; i++)
		if (s->wrap[i] == at)
			return 1;
	return 0;
}

/* One path through a wrapper that ended in a syscall or a call to a wrapper,
 * turned into a summary. 1 when it says something about the parameters. */
static int summarise_end(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f, uint64_t entry,
			 const struct kgenome_diag_wrapper_insn *in, struct kgenome_diag_wrapper_summary *callee,
			 struct kgenome_diag_wrapper_summary *out)
{
	static const uint8_t k64[] = { KGENOME_CELL_REG_DI, KGENOME_CELL_REG_SI, KGENOME_CELL_REG_DX,
				       10u, 8u, 9u };
	static const uint8_t k32[] = { KGENOME_CELL_REG_BX, KGENOME_CELL_REG_CX, KGENOME_CELL_REG_DX,
				       KGENOME_CELL_REG_SI, KGENOME_CELL_REG_DI, KGENOME_CELL_REG_BP };
	const uint8_t *kr = c->wide ? k64 : k32;
	int any_param = 0;
	unsigned i;

	memset(out, 0, sizeof *out);
	out->entry = entry;
	out->site = in->at;
	if (!callee) {
		out->nr = f->reg[KGENOME_CELL_REG_AX];
		for (i = 0; i < 6; i++) {
			out->arg[i] = f->reg[kr[i]];
			if (out->arg[i].t != KGENOME_DIAG_WRAPPER_V_CONST && out->arg[i].t != KGENOME_DIAG_WRAPPER_V_PARAM &&
			    out->arg[i].t != KGENOME_DIAG_WRAPPER_V_SET)
				out->arg[i] = kgenome_diag_wrapper_unk;
			if (out->arg[i].t == KGENOME_DIAG_WRAPPER_V_PARAM)
				any_param = 1;
		}
	} else {
		struct kgenome_diag_wrapper_effect e;

		kgenome_diag_wrapper_eval_call(c, f, callee, &e);
		out->nr = e.nr;
		for (i = 0; i < 6; i++) {
			out->arg[i] = e.arg[i];
			if (out->arg[i].t != KGENOME_DIAG_WRAPPER_V_CONST && out->arg[i].t != KGENOME_DIAG_WRAPPER_V_PARAM &&
			    out->arg[i].t != KGENOME_DIAG_WRAPPER_V_SET)
				out->arg[i] = kgenome_diag_wrapper_unk;
			if (out->arg[i].t == KGENOME_DIAG_WRAPPER_V_PARAM)
				any_param = 1;
		}
		out->has_arr = e.has_arr;
		for (i = 0; i < 6 && e.has_arr; i++) {
			out->arr[i] = e.arr[i];
			if (out->arr[i].t != KGENOME_DIAG_WRAPPER_V_CONST && out->arr[i].t != KGENOME_DIAG_WRAPPER_V_PARAM)
				out->arr[i] = kgenome_diag_wrapper_unk;
			if (out->arr[i].t == KGENOME_DIAG_WRAPPER_V_PARAM)
				any_param = 1;
		}
	}
	if (out->nr.t != KGENOME_DIAG_WRAPPER_V_CONST && out->nr.t != KGENOME_DIAG_WRAPPER_V_PARAM)
		return 0;
	if (out->nr.t == KGENOME_DIAG_WRAPPER_V_PARAM)
		any_param = 1;
	/*
	 * A REGISTER PARAMETER (the number or an argument) is believed only where
	 * the sweep itself could not read the number. Held to every function, it
	 * accepted every syscall site that a mis-partitioned fragment reaches with
	 * the registers untouched, and made each call of the fragment a node:
	 * MEASURED on one x86 file, 40 -> 206 write nodes and the connect nodes
	 * gone. A real register-convention helper (musl's __vsyscall) is exactly
	 * the site the sweep reports as opaque.
	 */
	if (!callee && !kgenome_diag_wrapper_site_open(c, in->at)) {
		if (out->nr.t == KGENOME_DIAG_WRAPPER_V_PARAM && out->nr.v >= (int64_t)KGENOME_DIAG_WRAPPER_REG_PARAM)
			return 0;
		/* An argument register nobody set is not a parameter either. */
		any_param = out->nr.t == KGENOME_DIAG_WRAPPER_V_PARAM;
		for (i = 0; i < 6; i++) {
			if (out->arg[i].t == KGENOME_DIAG_WRAPPER_V_PARAM &&
			    out->arg[i].v >= (int64_t)KGENOME_DIAG_WRAPPER_REG_PARAM)
				out->arg[i] = kgenome_diag_wrapper_unk;
			if (out->arg[i].t == KGENOME_DIAG_WRAPPER_V_PARAM)
				any_param = 1;
		}
	}
	return any_param;
}

/*
 * What the function that begins at `entry` is, if it is a wrapper: a path that
 * ends in a kernel entry (a level-0 wrapper, the one that holds the syscall) or
 * in a call to a wrapper already summarised (a wrapper of a wrapper - uClibc's
 * socket() is `build the array; call __socketcall(1, array)`). Both ends are the
 * same question - what does this mean in terms of MY parameters - so both are
 * answered by evaluating the state where the path ends.
 *
 * MORE THAN ONE PATH, because a wrapper branches on what it was asked: uClibc's
 * fcntl takes fcntl64 for the three commands that need it and fcntl for the
 * rest, and both are summarised. The paths here are forward conditional jumps
 * inside the function and nothing else; each gives a variant, and a call is
 * evaluated against every variant - so a call whose command is not known makes
 * the node either path would have made, and the nodes merge when they agree.
 */
/*
 * THE FUNCTION IS ITS WALK BLOCKS (E11, 2026-12-08; owner: "function chính là object block rồi ... block chỉ cắt 1 lần qua walk, dispatch theo cut"):
 * the function at `entry` is the blocks whose `fn` is the entry's block (kgenome_cfg_obj_block.fn, made once by the walk's derivation), and its span -
 * what the per-path and per-summary bounds scale with (KGENOME_DIAG_WRAPPER_BODY_MIN and the others) - is the bytes of those blocks, never less than
 * KGENOME_DIAG_WRAPPER_SPAN_MIN. A bound, not an extent: what a path may read is decided block by block (path_follow), never by an address range.
 * (It was the distance to the next call target, CONSOLIDATION FUNC-8: a second derivation of a function end.)
 */
static uint64_t span_of(struct kgenome_diag_wrapper_ctx *c, uint32_t fn)
{
	uint32_t n, i;
	const uint32_t *fb = kgenome_diag_walk_fn_blocks(c->wk, fn, &n);
	uint64_t span = 0;

	for (i = 0; i < n; i++)
		span += c->wk->g->b[fb[i]].len;
	return span < KGENOME_DIAG_WRAPPER_SPAN_MIN ? KGENOME_DIAG_WRAPPER_SPAN_MIN : span;
}

/* The function a walk block belongs to (KGENOME_CFG_NONE: none was made). */
static uint32_t fn_of(const struct kgenome_diag_wrapper_ctx *c, uint32_t blk)
{
	return blk < c->wk->g->n_b ? c->wk->g->b[blk].fn : KGENOME_CFG_NONE;
}

/*
 * MAY A PATH OF THE FUNCTION `fn`, AT A BRANCH IN BLOCK `from`, TAKE THE BRANCH TO `target`: forward and onto a walk block. `own` 1 (the rest of a
 * function after a call of a wrapper, rest_quiet): only into the function, or into the function of the block it is in. `own` 0 (a summary's path): into
 * any block - the path composes the records of the blocks it crosses whoever owns them, as the read did (a branch into another function's entry or
 * middle carries the caller's whole state there: rt0_amd64's `jmp rt0_go` gave five summaries, M e11/d_v1). The block of the target is in *to.
 */
static int path_follow(const struct kgenome_diag_wrapper_ctx *c, uint32_t fn, uint32_t from, uint64_t at, uint64_t target, uint32_t *to, int own)
{
	uint32_t f;

	const struct kgenome_cfg_obj *g = c->wk->g;
	const uint32_t s0 = g->b[from].succ[0];

	if (target == KGENOME_BROKEN || target <= at)
		return 0;
	/* the walk's edge when it is this branch's (a block's direct target is succ[0]); a search only when it is not */
	*to = s0 < g->n_b && g->b[s0].off == target ? s0 : kgenome_diag_wrapper_blk_start(c, target);
	if (*to == KGENOME_CFG_NONE)
		return 0;
	if (!own)
		return 1;
	f = fn_of(c, *to);
	return f == fn || f == fn_of(c, from) || f == KGENOME_CFG_NONE;
}

/* After instruction `i` of block `blk`, the next one: the block's next, or the first of the block that starts where this one ends. */
static void path_next(struct kgenome_diag_wrapper_ctx *c, uint32_t *blk, uint32_t *i)
{
	const struct kgenome_cfg_obj_block *b;

	if (*blk == KGENOME_CFG_NONE)
		return;
	b = &c->wk->g->b[*blk];
	if (++*i < b->n_insn)
		return;
	/* the blocks are in address order and do not overlap: the one that starts where this one ends is the next one, or there is none */
	*blk = *blk + 1u < c->wk->g->n_b && b[1].off == b->off + b->len ? *blk + 1u : KGENOME_CFG_NONE;
	*i = 0;
}

/* Note a direct target that was not a wrapper: the first SEEN in `cal`, every one after them in `over` (sorted and made unique when the attempt
 * ends, tseen_close), its growth charged to the scan's ledger; refused, the record is `lost` and the function is retried as before. */
static void tseen_note(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_tseen *t, uint64_t target)
{
	unsigned i;

	for (i = 0; i < t->n; i++)
		if (t->cal[i] == target)
			return;
	if (t->n < KGENOME_DIAG_WRAPPER_SEEN) {
		t->cal[t->n++] = target;
		return;
	}
	t->more = 1;
	if (t->lost)
		return;
	if (t->n_over == t->cap_over) {
		const uint32_t nc = t->cap_over ? t->cap_over * 2u : 16u;
		uint64_t *nv;

		if (nc <= t->cap_over || !kgenome_diag_wrapper_charge(c, (uint64_t)(nc - t->cap_over) * sizeof *nv)) {
			t->lost = 1;
			return;
		}
		nv = realloc(t->over, (size_t)nc * sizeof *nv);
		if (!nv) {
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			t->lost = 1;
			return;
		}
		t->over = nv;
		t->cap_over = nc;
	}
	t->over[t->n_over++] = target;
}

/* The attempt is over: `over` sorted, each target once. */
static void tseen_close(struct kgenome_diag_wrapper_tseen *t)
{
	uint32_t i, w = 0;

	if (t->n_over > 1u)
		qsort(t->over, t->n_over, sizeof *t->over, kof_cmp_u64);
	for (i = 0; i < t->n_over; i++)
		if (!w || t->over[w - 1u] != t->over[i])
			t->over[w++] = t->over[i];
	t->n_over = w;
}

static int tseen_wrapped(const struct kgenome_diag_wrapper_ctx *c, uint64_t target)
{
	const uint32_t lo = kgenome_diag_wrapper_summary_pos(c, target);

	return lo < c->n_ws && c->ws[c->wi[lo]].entry == target;
}

/* Could a new attempt at this function come out differently now: one of the targets its last attempt met has become a wrapper. */
int kgenome_diag_wrapper_tseen_retry(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_tseen *t)
{
	uint32_t i;

	if (!t->done || t->lost)
		return 1;
	for (i = 0; i < t->n; i++)
		if (tseen_wrapped(c, t->cal[i]))
			return 1;
	for (i = 0; i < t->n_over; i++)
		if (tseen_wrapped(c, t->over[i]))
			return 1;
	return 0;
}

/* Room for one more queued path: the table doubles on demand, each growth charged
 * to the scan's ledger. 0 when it cannot (the allowance, or memory): the caller
 * treats the arm as not queued, and the status says why. */
static int pend_room(struct kgenome_diag_wrapper_ctx *c, unsigned n_pend)
{
	struct kgenome_diag_wrapper_pending *np;
	uint32_t nc;

	if (n_pend < c->cap_pend)
		return 1;
	nc = c->cap_pend ? c->cap_pend * 2u : KGENOME_DIAG_WRAPPER_PENDING_MIN * 2u;
	if (!kgenome_diag_wrapper_charge(c, (uint64_t)(nc - c->cap_pend) * sizeof *np))
		return 0;
	np = realloc(c->pend, (size_t)nc * sizeof *np);
	if (!np) {
		kgenome_ledger_release(&c->s->led, (uint64_t)(nc - c->cap_pend) * sizeof *np);
		c->charged -= (uint64_t)(nc - c->cap_pend) * sizeof *np;
		kgenome_diag_note(c->s, KGENOME_NOMEM);
		return 0;
	}
	/* the new entries own no table yet (kgenome_diag_wrapper_frame_init): a realloc leaves them as garbage */
	{
		uint32_t k;

		for (k = c->cap_pend; k < nc; k++)
			kgenome_diag_wrapper_frame_init(&np[k].f);
	}
	c->pend = np;
	c->cap_pend = nc;
	return 1;
}

/*
 * ---- ONE JOB: DOES A FUNCTION ENTER A KERNEL ----------------------------------------------------------
 *
 * A function whose straight line ends in a call of a wrapper is a wrapper of that call only if the call is its whole job (diag_wrapper.c):
 * the functions it calls on the way there, and on the way from the call to its return, enter no kernel. A callee is asked through the
 * walk's products, not read here (E12; owner: "function chính là object block rồi"): it is an ENTRY block of the walk (kgenome_cfg_obj_block.fn names
 * itself), and the blocks it owns (kgenome_diag_walk_fn_blocks) hold no kernel entry (a record segment EV_KERNEL), no jump or branch that leaves them
 * (a target no block of its own, a jump through a register or a table), no indirect call, and every direct call their records name is to a function
 * that is quiet itself or never comes back (the entry's B_NORET: a path that calls __stack_chk_fail or abort ends there). The answer does not depend on
 * the wrapper table, so a level that adds a wrapper never changes it (the levels stay a fixpoint). Memoised per entry block. A callee that is no entry
 * block, a block with no record, a chain deeper than KGENOME_DIAG_WRAPPER_QUIET_DEPTH, or a function met again while it is being read (recursion) is
 * not shown quiet - the safe answer, which costs a wrapper and never makes a false one. (It was the function table and the scan's frames: a second
 * partition of the code and a second graph of it.)
 *
 * WHY (LE-D3, 2026-11-17, M: tests/lib/genome/lineage_sites.c t_truth_wrapper_job): the summary stopped at the first call of a wrapper, and
 * the socket wrapper's summary maps r8 and r9 - which it never sets - to the kernel's arguments 4 and 5, so a function that called it with
 * constants and did more afterwards had "parameters" (its own untouched r8 and r9) and was a wrapper: lin_truth found 830 net-open nodes at
 * calls of user functions in main (144 static builds), and the socket call inside them had none. musl's cancellable wrappers call
 * __syscall_ret after the call (errno, no kernel): that is quiet, and they stay wrappers.
 */
#define KGENOME_DIAG_WRAPPER_QUIET_DEPTH 6u

/* What a callee is to ONE JOB: it comes back and enters no kernel (QUIET), it never comes back (NORET: a path that calls it ends there - the
 * stack protector's __stack_chk_fail, abort; what it does on the way out is not the caller's job), or neither shown (BUSY). */
enum { WQ_UNASKED = 0, WQ_QUIET, WQ_NORET, WQ_BUSY, WQ_READING };

static int quiet_fn(struct kgenome_diag_wrapper_ctx *c, uint64_t off, unsigned depth);

/* WQ_QUIET, WQ_NORET or WQ_BUSY for the function whose entry is walk block `eb`, from its blocks and their records. */
static int quiet_blocks(struct kgenome_diag_wrapper_ctx *c, uint32_t eb, unsigned depth)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	uint32_t n, i, k;
	const uint32_t *fb = kgenome_diag_walk_fn_blocks(c->wk, eb, &n);

	if (g->b[eb].flags & KGENOME_CFG_OBJ_B_NORET)
		return WQ_NORET;
	if (!n)
		return WQ_BUSY;
	for (i = 0; i < n; i++) {
		const struct kgenome_cfg_obj_block *b = &g->b[fb[i]];
		uint32_t lo = 0, hi = c->wk->n_site;

		if (b->term == KGENOME_CFG_OBJ_T_INDIRECT || b->term == KGENOME_CFG_OBJ_T_SWITCH ||
		    ((b->term == KGENOME_CFG_OBJ_T_JUMP || b->term == KGENOME_CFG_OBJ_T_COND) && (b->succ[0] == KGENOME_CFG_NONE || g->b[b->succ[0]].fn != eb)))
			return WQ_BUSY;         /* it leaves the function */
		while (lo < hi) {               /* a kernel entry in the block (the walk's sites, sorted) */
			const uint32_t mid = lo + (hi - lo) / 2u;

			if (c->wk->site[mid] < b->off)
				lo = mid + 1u;
			else
				hi = mid;
		}
		if (lo < c->wk->n_site && c->wk->site[lo] - b->off < b->len)
			return WQ_BUSY;
		/* its calls, from the walk's call list (a call does not end a block) */
		for (k = 0; k < b->n_call && b->call_first + k < g->n_call; k++) {
			const struct kgenome_cfg_obj_call *cl = &g->call[b->call_first + k];

			if ((cl->flags & KGENOME_CFG_OBJ_C_INDIRECT) || cl->target == KGENOME_BROKEN)
				return WQ_BUSY;
			/* the get-pc idiom (a call of the block's own next instruction) and a call of itself are no callee */
			if ((cl->target > cl->at && cl->target - b->off < b->len) || cl->target == g->b[eb].off)
				continue;
			if (quiet_fn(c, cl->target, depth + 1u) == WQ_BUSY)
				return WQ_BUSY;
		}
	}
	return WQ_QUIET;
}

/* WQ_QUIET, WQ_NORET or WQ_BUSY for the function that starts at `off`. */
static int quiet_fn(struct kgenome_diag_wrapper_ctx *c, uint64_t off, unsigned depth)
{
	const uint32_t eb = kgenome_diag_wrapper_blk_start(c, off);
	int q;

	if (eb == KGENOME_CFG_NONE || fn_of(c, eb) != eb || depth > KGENOME_DIAG_WRAPPER_QUIET_DEPTH)
		return WQ_BUSY;
	if (!c->quiet) {
		if (!kgenome_diag_wrapper_charge(c, c->wk->g->n_b))
			return WQ_BUSY;
		c->quiet = calloc(c->wk->g->n_b, 1);
		if (!c->quiet) {
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			return WQ_BUSY;
		}
	}
	if (c->quiet[eb] == WQ_READING)
		return WQ_BUSY;
	if (c->quiet[eb] != WQ_UNASKED)
		return c->quiet[eb];
	c->quiet[eb] = WQ_READING;
	q = quiet_blocks(c, eb, depth);
	c->quiet[eb] = (uint8_t)q;
	return q;
}

/* The calls a path made before it met the wrapper (the summary's pending record keeps them): every one to a function that comes back and enters
 * no kernel (a path through one that never comes back does not reach the wrapper). */
static int quiet_before(struct kgenome_diag_wrapper_ctx *c, const uint64_t *pre, unsigned n_pre, int more)
{
	unsigned i;

	if (more)
		return 0;
	for (i = 0; i < n_pre; i++)
		if (quiet_fn(c, pre[i], 0) != WQ_QUIET)
			return 0;
	return 1;
}

/* rest_quiet's step from block `from` into block `to`: 1 the rest goes on there - a block of the function, or the MIDDLE of another
 * function, whose records it reads on to that function's exits (E12, the suffix: owner "block chỉ cắt 1 lần qua walk"; it was "not quiet"); 2 it is
 * another function's ENTRY, a tail into it that is quiet or never comes back: this path of the rest has ended; 0 not shown quiet - no block or record
 * there, or a function that is not quiet. */
static int rest_enter(struct kgenome_diag_wrapper_ctx *c, uint32_t fn, uint32_t from, uint32_t to)
{
	if (to == KGENOME_CFG_NONE)
		return 0;
	if (to == from || to == fn || fn_of(c, to) != to)
		return 1;
	return quiet_fn(c, c->wk->g->b[to].off, 0) == WQ_BUSY ? 0 : 2;
}

/*
 * From just after the call of a wrapper to the function's return: does every path enter no kernel and call nothing that does. The paths are
 * this one and the forward branches inside the function (path_follow), at most KGENOME_DIAG_WRAPPER_PENDING_MIN of them queued; a jump or a fall into
 * another function's entry is a tail call, quiet when its target is; into another function's middle the path reads on through that function's records
 * (E12, the suffix); a path past the body bound has not reached the return, and the answer is no. Read from the block records: no instruction is read here.
 */
static int rest_quiet(struct kgenome_diag_wrapper_ctx *c, uint32_t fn, uint32_t blk, uint32_t i, unsigned body_max)
{
	uint32_t todo[KGENOME_DIAG_WRAPPER_PENDING_MIN][2];
	unsigned n_todo = 1, n_insn = 0;
	const uint32_t call_blk = blk;

	/* (blk, i) is the call: the rest starts after it */
	path_next(c, &blk, &i);
	switch (blk == call_blk ? 1 : rest_enter(c, fn, call_blk, blk)) {
	case 0:
		return 0;
	case 2:
		return 1;
	default:
		break;
	}
	todo[0][0] = blk;
	todo[0][1] = i;
	while (n_todo) {
		int ended = 0;

		n_todo--;
		blk = todo[n_todo][0];
		i = todo[n_todo][1];
		while (!ended) {
			struct kgenome_diag_wrapper_insn ibuf;
			const struct kgenome_diag_wrapper_insn *in;
			uint32_t to, from = blk;

			if (blk == KGENOME_CFG_NONE || !(in = kgenome_diag_wrapper_unit_at(c, blk, i, &ibuf)))
				return 0;
			if (++n_insn > body_max)
				return 0;
			switch (kgenome_diag_wrapper_ev_of(c, in)) {
			case KGENOME_DIAG_WRAPPER_EV_KERNEL:
				return 0;
			case KGENOME_DIAG_WRAPPER_EV_FLOW:
				switch (in->op) {
				case KGENOME_CELL_RET:
					ended = 1;
					continue;
				case KGENOME_CELL_CALL:
					if ((in->flags & KGENOME_CELL_F_INDIRECT) || in->target == KGENOME_BROKEN)
						return 0;
					if (in->target != in->at + in->len) {
						const int q = quiet_fn(c, in->target, 0);

						if (q == WQ_BUSY)
							return 0;
						if (q == WQ_NORET) {
							ended = 1;      /* the path stops in it: what it does on the way out is no part of the job */
							continue;
						}
					}
					break;
				case KGENOME_CELL_JMP:
					if (in->flags & KGENOME_CELL_F_INDIRECT)
						return 0;
					if (path_follow(c, fn, blk, in->at, in->target, &to, 0)) {
						switch (rest_enter(c, fn, blk, to)) {
						case 0:
							return 0;
						case 2:
							ended = 1;
							continue;
						default:
							blk = to;
							i = 0;
							continue;
						}
					}
					if (in->target == KGENOME_BROKEN || quiet_fn(c, in->target, 0) == WQ_BUSY)
						return 0;
					ended = 1;              /* a tail call: its return is this function's */
					continue;
				case KGENOME_CELL_JCC:
				case KGENOME_CELL_LOOP:
					if (path_follow(c, fn, blk, in->at, in->target, &to, 1)) {
						if (n_todo == KGENOME_DIAG_WRAPPER_PENDING_MIN)
							return 0;       /* more arms than are held: not shown quiet */
						todo[n_todo][0] = to;
						todo[n_todo][1] = 0;
						n_todo++;
					}
					break;
				default:
					break;
				}
				break;
			default:
				break;
			}
			path_next(c, &blk, &i);
			/* running on into the next block: the function's, another's middle (read on), or another's entry (a tail) */
			switch (blk == from ? 1 : rest_enter(c, fn, from, blk)) {
			case 0:
				return 0;
			case 2:
				ended = 1;
				break;
			default:
				break;
			}
		}
	}
	return 1;
}

/* The summaries of one call, written into the walk's table (valid until the next
 * kgenome_diag_wrapper_summarise): at most `var_max` of them. */
unsigned kgenome_diag_wrapper_summarise(struct kgenome_diag_wrapper_ctx *c, uint64_t entry, struct kgenome_diag_wrapper_tseen *seen, int holds_site)
{
	struct kgenome_diag_wrapper_frame fcur;
	static const uint8_t p64[] = { KGENOME_CELL_REG_DI, KGENOME_CELL_REG_SI, KGENOME_CELL_REG_DX,
				       KGENOME_CELL_REG_CX, 8u, 9u };
	static const uint8_t pr32[] = { KGENOME_CELL_REG_AX, KGENOME_CELL_REG_CX, KGENOME_CELL_REG_DX,
					KGENOME_CELL_REG_BX, KGENOME_CELL_REG_SI, KGENOME_CELL_REG_DI,
					KGENOME_CELL_REG_BP };
	struct kgenome_diag_wrapper_pending *pend;
	unsigned n_pend = 0, n_out = 0, i;
	/* the function: the walk block that starts at the entry, and the blocks its `fn` names (span_of) */
	const uint32_t eb = kgenome_diag_wrapper_blk_start(c, entry);
	const uint32_t fn = eb == KGENOME_CFG_NONE ? KGENOME_CFG_NONE : fn_of(c, eb) != KGENOME_CFG_NONE ? fn_of(c, eb) : eb;
	const uint64_t span = span_of(c, fn);
	const uint64_t step_max = 8u * span > KGENOME_DIAG_WRAPPER_STEPS_MIN ? 8u * span : KGENOME_DIAG_WRAPPER_STEPS_MIN;
	/* The per-path bounds, as functions of the span - see KGENOME_DIAG_WRAPPER_BODY_MIN. */
	const unsigned body_max = holds_site && span > KGENOME_DIAG_WRAPPER_BODY_MIN
				? (unsigned)(span > 0xffffffu ? 0xffffffu : span) : KGENOME_DIAG_WRAPPER_BODY_MIN;
	const unsigned pend_max = span / 8u > KGENOME_DIAG_WRAPPER_PENDING_MIN ? (unsigned)(span / 8u > 0xffffffu
								? 0xffffffu : span / 8u)
							    : KGENOME_DIAG_WRAPPER_PENDING_MIN;
	const unsigned var_max = span / 8u < KGENOME_DIAG_WRAPPER_VARIANTS_MIN ? KGENOME_DIAG_WRAPPER_VARIANTS_MIN
			       : span / 8u > KGENOME_DIAG_WRAPPER_VARIANTS_CEIL ? KGENOME_DIAG_WRAPPER_VARIANTS_CEIL
			       : (unsigned)(span / 8u);
	struct kgenome_diag_wrapper_summary *out;
	uint64_t steps = 0;

	c->cut = 0;
	if (c->over_steps)
		return 0;
	if (eb == KGENOME_CFG_NONE) {
		/* no walk block starts there: the walk did not reach it as code (or holds no blocks), and there is nothing to compose */
		if (seen) {
			seen->n = 0;
			seen->more = 0;
			seen->n_over = 0;
			seen->done = 1;
			seen->lost = 0;
		}
		return 0;
	}
	if (!c->var) {
		if (!kgenome_diag_wrapper_charge(c, (uint64_t)KGENOME_DIAG_WRAPPER_VARIANTS_CEIL * sizeof *c->var))
			return 0;
		c->var = malloc((size_t)KGENOME_DIAG_WRAPPER_VARIANTS_CEIL * sizeof *c->var);
		if (!c->var) {
			kgenome_ledger_release(&c->s->led,
					       (uint64_t)KGENOME_DIAG_WRAPPER_VARIANTS_CEIL * sizeof *c->var);
			c->charged -= (uint64_t)KGENOME_DIAG_WRAPPER_VARIANTS_CEIL * sizeof *c->var;
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			return 0;
		}
	}
	out = c->var;
	if (seen) {
		/* Attempted: a function is walked again only if this record says a
		 * wrapper has appeared among what it met. Re-noted from scratch. */
		seen->n = 0;
		seen->more = 0;
		seen->done = 1;
		seen->n_over = 0;
		seen->lost = 0;
	}
	if (!pend_room(c, 0))
		return 0;
	pend = c->pend;
	kgenome_diag_wrapper_frame_reset(&pend[0].f);
	if (c->wide) {
		for (i = 0; i < 6; i++) {
			pend[0].f.reg[p64[i]].t = KGENOME_DIAG_WRAPPER_V_PARAM;
			pend[0].f.reg[p64[i]].v = i;
		}
		/*
		 * AND THE STACK: the seventh parameter on is above the return address. glibc's cancellable system calls pass the NUMBER there
		 * (__syscall_cancel(a1..a6, nr), __internal_syscall_cancel reads it at [rsp+8] of its entry), and the six arguments and the number
		 * are what a system call has. Without it the number was unknown at every level, no call of read/write/open/connect/send of a static
		 * glibc had a node, and the one `syscall` they share stood for all of them (LE-D4). Parameters 6 and 7: glibc's
		 * __syscall_cancel_arch, the deepest of them, takes the cancel word, the number and six arguments - two words above the registers (R).
		 */
		for (i = 0; i < KGENOME_DIAG_WRAPPER_STACK_PARAMS; i++) {
			struct kgenome_diag_wrapper_val v = { KGENOME_DIAG_WRAPPER_V_PARAM, 0, (int64_t)(6u + i) };

			kgenome_diag_wrapper_slot_put(c, &pend[0].f, (int32_t)(8u + 8u * i), v);
		}
	} else {
		/* cdecl: the return address is at offset 0 and the arguments above it */
		for (i = 0; i < 8; i++) {
			struct kgenome_diag_wrapper_val v = { KGENOME_DIAG_WRAPPER_V_PARAM, 0, (int64_t)i };

			kgenome_diag_wrapper_slot_put(c, &pend[0].f, (int32_t)(4u + 4u * i), v);
		}
		/*
		 * AND THE REGISTERS, because i386 has no register convention that a
		 * libc is obliged to keep: musl's __vsyscall takes the number in eax
		 * and the arguments in edx, ecx and edi, and enters the kernel from a
		 * helper it reaches with a `call` to the middle of itself. A register
		 * parameter is numbered KGENOME_DIAG_WRAPPER_REG_PARAM + register, so a call site can say
		 * which of its own registers it means. MEASURED: 31 of the 400 x86
		 * Bazaar files had no node but one opaque site, all through this helper.
		 */
		for (i = 0; i < sizeof pr32; i++) {
			pend[0].f.reg[pr32[i]].t = KGENOME_DIAG_WRAPPER_V_PARAM;
			pend[0].f.reg[pr32[i]].v = (int64_t)(KGENOME_DIAG_WRAPPER_REG_PARAM + pr32[i]);
		}
	}
	pend[0].blk = eb;
	pend[0].n = 0;
	pend[0].n_pre = 0;
	pend[0].pre_more = 0;
	n_pend = 1;
	/* the path in hand: a copy of the queued state, its slot table kept from path to path and given back below */
	kgenome_diag_wrapper_frame_init(&fcur);
	while (n_pend && n_out < var_max) {
		struct kgenome_diag_wrapper_pending *p;
		/*
		 * A COPY, not the table's own entry. The entry that was just taken is
		 * the very slot the next forward branch queues its taken path into, so
		 * walking it in place made the queued path inherit what the fall-through
		 * had since done to the state (musl's __vsyscall: the path that enters
		 * the kernel was evaluated with the stack the other path had pushed
		 * onto, and its number came out unknown).
		 */
		struct kgenome_diag_wrapper_frame *f = &fcur;
		unsigned n_insn;
		uint64_t pre[KGENOME_DIAG_WRAPPER_PRE];
		uint8_t n_pre, pre_more;
		uint32_t blk, ii;

		pend = c->pend;         /* it may have grown since the last path */
		p = &pend[--n_pend];
		n_insn = p->n;
		n_pre = p->n_pre;
		pre_more = p->pre_more;
		memcpy(pre, p->pre, sizeof pre);
		kgenome_diag_wrapper_frame_copy(c, &fcur, &p->f);
		blk = p->blk;
		ii = 0;
		/* THE PATH, AN INSTRUCTION AT A TIME, from the group in hand (E22: diag_wrapper_unit.c): the bounds count each instruction, and the decisions are
		 * taken at an event (kgenome_diag_wrapper_ev_of) */
		for (;;) {
			struct kgenome_diag_wrapper_summary *callee = NULL;
			const struct kgenome_diag_wrapper_insn *ip;
			struct kgenome_diag_wrapper_insn in;
			uint32_t v, to;
			unsigned ev;
			int ended = 0;

			if (blk == KGENOME_CFG_NONE || !(ip = kgenome_diag_wrapper_unit_at(c, blk, ii, &in)))
				break;                  /* no block there, or not in hand (said) */
			/* the bounds, as the walk meets the instructions in order: the body, the total, the object's */
			if (n_insn >= body_max) {
				c->cut = 1;
				break;
			}
			if (++steps > step_max) {
				c->cut = 1;
				kgenome_diag_note(c->s, KGENOME_TRUNCATED);
				n_pend = 0;     /* and no path is taken up after it */
				break;
			}
			if (c->s->bud.max_steps && ++c->steps > c->s->bud.max_steps) {
				c->over_steps = 1;
				kgenome_diag_note(c->s, KGENOME_OVER_BUDGET);
				n_pend = 0;
				break;
			}
			n_insn++;
			ev = kgenome_diag_wrapper_ev_of(c, ip);
			if (ev == KGENOME_DIAG_WRAPPER_EV_END) {
				kgenome_diag_wrapper_frame_step(c, f, ip);
				path_next(c, &blk, &ii);
				continue;
			}
			/* (`in` is the instruction: ip points at it) */
			/* A direct jump to a function already summarised is a TAIL
			 * CALL: the same question as a call that is followed by ret. */
			if ((in.op == KGENOME_CELL_CALL || in.op == KGENOME_CELL_JMP) &&
			    !(in.flags & KGENOME_CELL_F_INDIRECT) && in.target != KGENOME_BROKEN) {
				callee = kgenome_diag_wrapper_summary_of(c, in.target);
				if (!callee && seen)
					tseen_note(c, seen, in.target);
			}
			if (ev == KGENOME_DIAG_WRAPPER_EV_KERNEL) {
				if (summarise_end(c, f, entry, &in, NULL, &out[n_out]))
					n_out++;
				break;
			}
			/*
			 * ONE JOB (see rest_quiet): a call of a wrapper is the function's job only when nothing it called before it on this path, and
			 * nothing from it to the return, enters a kernel. A jump to a wrapper is the end of the function by itself.
			 */
			if (callee && (!quiet_before(c, pre, n_pre, pre_more) ||
				       (in.op == KGENOME_CELL_CALL && !rest_quiet(c, fn, blk, ii, body_max))))
				break;
			if (callee) {
				uint32_t base = kgenome_diag_wrapper_summary_pos(c, in.target);

				/* A jump leaves the return address where it was, so on a
				 * stack-passed ABI the callee's arguments are one word
				 * further up than they are for a call. */
				if (in.op == KGENOME_CELL_JMP && !c->wide)
					f->sp -= c->w;

				for (v = base; v < c->n_ws &&
					       kgenome_diag_wrapper_summary_at(c, v)->entry == in.target; v++) {
					if (n_out >= var_max) {
						c->cut = 1;     /* a variant it would have kept */
						break;
					}
					if (summarise_end(c, f, entry, &in, kgenome_diag_wrapper_summary_at(c, v),
							  &out[n_out]))
						n_out++;
				}
				ended = 1;
			}
			if (ended)
				break;
			/*
			 * A CALL TO SOMETHING THAT IS NOT A WRAPPER does not end the walk:
			 * it clobbers the caller-saved registers and leaves the frame as it
			 * was. uClibc's fcntl brackets the real call with
			 * pthread_setcancelstate(1, ..) ... (0, ..), and stopping at the
			 * first of them summarised no fcntl at all - 84 of 86 x86 Bazaar
			 * files that set O_NONBLOCK produced no node for it.
			 */
			if (in.op == KGENOME_CELL_CALL) {
				/* (asked only if the path ends in a call of a wrapper: quiet_before). PHP-D6 (2026-11-17): a call past what the record
				 * holds is asked NOW instead of making the path "not one job": the record bounds when a callee is asked, never the
				 * answer (a function calling six quiet helpers before its wrapper lost its wrapper and the caller's node its number:
				 * tests/lib/genome/diag_graph_bin.c t_more). */
				if ((in.flags & KGENOME_CELL_F_INDIRECT) || in.target == KGENOME_BROKEN)
					pre_more = 1;
				else if (in.target != in.at + in.len) {
					if (n_pre < KGENOME_DIAG_WRAPPER_PRE)
						pre[n_pre++] = in.target;
					else if (quiet_fn(c, in.target, 0) != WQ_QUIET)
						pre_more = 1;
				}
				kgenome_diag_wrapper_frame_call_unknown(c, f);
				path_next(c, &blk, &ii);
				continue;
			}
			if (in.op == KGENOME_CELL_JCC && path_follow(c, fn, blk, in.at, in.target, &to, 0)) {
				if (n_pend >= pend_max || !pend_room(c, n_pend)) {
					c->cut = 1;     /* an arm that was not queued, and the path ends */
					break;
				}
				/* the taken path, later; this one carries on */
				pend = c->pend;
				kgenome_diag_wrapper_frame_copy(c, &pend[n_pend].f, f);
				pend[n_pend].blk = to;
				pend[n_pend].n = n_insn;
				pend[n_pend].n_pre = n_pre;
				pend[n_pend].pre_more = pre_more;
				memcpy(pend[n_pend].pre, pre, sizeof pre);
				n_pend++;
				path_next(c, &blk, &ii);
				continue;
			}
			if (in.op == KGENOME_CELL_JMP && !(in.flags & KGENOME_CELL_F_INDIRECT) && path_follow(c, fn, blk, in.at, in.target, &to, 0)) {
				blk = to;
				ii = 0;
				continue;
			}
			/* a call to something else, a return, a jump out: not this path */
			break;
		}
	}
	/* The variants were full with paths still queued: arms never visited. */
	kgenome_diag_wrapper_frame_free(&fcur);
	if (n_pend && n_out >= var_max)
		c->cut = 1;
	if (seen)
		tseen_close(seen);
	return n_out;
}

/* Keeps the table in entry order as it grows, so the lookup below is valid at
 * every moment - the level search consults it while it is being extended. The
 * summary goes to the end of the pool and its index into the sorted run, at the
 * first place whose entry is not below it: the same place, and so the same order
 * for the variants of one entry, as when the records themselves were moved. */
int kgenome_diag_wrapper_summary_insert(struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_summary *t)
{
	uint32_t lo;

	if (c->n_ws == c->cap_ws) {
		uint32_t nc = c->cap_ws ? c->cap_ws * 2u : 32u;
		struct kgenome_diag_wrapper_summary *nw;
		uint32_t *ni;

		if (!kgenome_diag_wrapper_charge(c, (uint64_t)(nc - c->cap_ws) *
				(sizeof *nw + sizeof *ni)))
			return 0;
		nw = realloc(c->ws, (size_t)nc * sizeof *nw);
		if (!nw) {
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			return 0;
		}
		c->ws = nw;
		ni = realloc(c->wi, (size_t)nc * sizeof *ni);
		if (!ni) {
			kgenome_diag_note(c->s, KGENOME_NOMEM);
			return 0;
		}
		c->wi = ni;
		c->cap_ws = nc;
	}
	lo = kgenome_diag_wrapper_summary_pos(c, t->entry);
	memmove(&c->wi[lo + 1u], &c->wi[lo], (size_t)(c->n_ws - lo) * sizeof *c->wi);
	c->ws[c->n_ws] = *t;
	c->wi[lo] = c->n_ws;
	c->n_ws++;
	return 1;
}

uint32_t kgenome_diag_wrapper_summary_pos(const struct kgenome_diag_wrapper_ctx *c, uint64_t entry)
{
	uint32_t lo = 0, hi = c->n_ws;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (c->ws[c->wi[mid]].entry < entry)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo;
}

struct kgenome_diag_wrapper_summary *kgenome_diag_wrapper_summary_at(struct kgenome_diag_wrapper_ctx *c, uint32_t pos)
{
	return &c->ws[c->wi[pos]];
}

struct kgenome_diag_wrapper_summary *kgenome_diag_wrapper_summary_of(struct kgenome_diag_wrapper_ctx *c, uint64_t entry)
{
	uint32_t lo = kgenome_diag_wrapper_summary_pos(c, entry);

	return lo < c->n_ws && c->ws[c->wi[lo]].entry == entry ? &c->ws[c->wi[lo]] : NULL;
}

/* The function the site is in: the entry block that owns the walk block holding it (kgenome_cfg_obj_block.fn, E11). 0 when the walk has no block
 * there or made no owner for it. */
int kgenome_diag_wrapper_entry_of(const struct kgenome_diag_wrapper_ctx *c, uint64_t site, uint64_t *entry)
{
	const struct kgenome_cfg_obj *g = c->wk ? c->wk->g : NULL;
	uint32_t b;

	if (!g || !g->n_b || (b = kgenome_cfg_obj_block_at(g, site)) == KGENOME_CFG_NONE || g->b[b].fn >= g->n_b)
		return 0;
	*entry = g->b[g->b[b].fn].off;
	return 1;
}

/* ---- the node a call to a wrapper makes ----------------------------------- */
