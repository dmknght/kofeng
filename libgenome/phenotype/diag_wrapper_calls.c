/*
 * diag_wrapper_calls.c - step 2, WALK THE CALLERS: what a call to a wrapper means at its call site, and the node it makes.
 * Part of the syscall-wrapper analysis; see diag_wrapper.c for what it is for and diag_wrapper_private.h for what the
 * files share.
 */
#include "diag_wrapper_private.h"

/* The i-th integer parameter of a call, as the caller holds it. */
static struct kgenome_diag_wrapper_val kgenome_diag_wrapper_call_param(const struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f, unsigned i)
{
	static const uint8_t p64[] = { KGENOME_CELL_REG_DI, KGENOME_CELL_REG_SI, KGENOME_CELL_REG_DX,
				       KGENOME_CELL_REG_CX, 8u, 9u };

	if (i >= KGENOME_DIAG_WRAPPER_REG_PARAM)
		return i - KGENOME_DIAG_WRAPPER_REG_PARAM < 16u ? f->reg[i - KGENOME_DIAG_WRAPPER_REG_PARAM] : kgenome_diag_wrapper_unk;
	if (c->wide)                    /* the seventh on are on the stack, the first of them at the top (the return address is not pushed yet) */
		return i < 6u ? f->reg[p64[i]] : kgenome_diag_wrapper_slot_get(f, -f->sp + (int32_t)(8u * (i - 6u)));
	/* cdecl: the last value pushed is the first argument. At the call the
	 * stack pointer has not yet taken the return address, so argument i is
	 * i words above the top. */
	return kgenome_diag_wrapper_slot_get(f, -f->sp + (int32_t)(4u * i));
}

/* The value of the j-th argument of a socketcall, read from the array the
 * caller built on its stack. */
static struct kgenome_diag_wrapper_val sockcall_arg(const struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f,
			      struct kgenome_diag_wrapper_val ptr, unsigned j)
{
	(void)c;
	if (ptr.t != KGENOME_DIAG_WRAPPER_V_SADDR)
		return kgenome_diag_wrapper_unk;
	return kgenome_diag_wrapper_slot_get(f, (int32_t)(ptr.v + 4 * (int64_t)j));
}

/* The wrapper's summary evaluated against the caller's state. */
void kgenome_diag_wrapper_eval_call(const struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f,
		      const struct kgenome_diag_wrapper_summary *ws, struct kgenome_diag_wrapper_effect *e)
{
	unsigned i;

	e->nr = ws->nr.t == KGENOME_DIAG_WRAPPER_V_PARAM ? kgenome_diag_wrapper_call_param(c, f, (unsigned)ws->nr.v) : ws->nr;
	for (i = 0; i < 6u; i++) {
		struct kgenome_diag_wrapper_val v = ws->arg[i];

		e->arg[i] = v.t == KGENOME_DIAG_WRAPPER_V_PARAM ? kgenome_diag_wrapper_call_param(c, f, (unsigned)v.v) : v;
	}
	e->has_arr = 0;
	if (ws->has_arr) {
		e->has_arr = 1;
		for (i = 0; i < 6u; i++) {
			struct kgenome_diag_wrapper_val v = ws->arr[i];

			e->arr[i] = v.t == KGENOME_DIAG_WRAPPER_V_PARAM ? kgenome_diag_wrapper_call_param(c, f, (unsigned)v.v) : v;
		}
	} else if (!c->wide && e->nr.t == KGENOME_DIAG_WRAPPER_V_CONST && e->nr.v == 102 &&
		   e->arg[1].t == KGENOME_DIAG_WRAPPER_V_SADDR) {
		e->has_arr = 1;
		for (i = 0; i < 6u; i++)
			e->arr[i] = sockcall_arg(c, f, e->arg[1], i);
	}
}

/*
 * The node a call to a wrapper makes, and what the call hands back. `in_fn` says the call is in a FUNCTION of the object's table (see
 * kgenome_diag_wrapper_pass_b): only there are the caller's values carried, so only there does the node get inputs and the call a result.
 */
static struct kgenome_diag_wrapper_val emit_call_node(struct kgenome_diag_wrapper_ctx *c, struct kgenome_diag_wrapper_frame *f, struct kgenome_diag_wrapper_summary *ws,
				const struct kgenome_diag_wrapper_insn *in, int in_fn)
{
	struct kgenome_diag_scan *s = c->s;
	struct kgenome_diag_wrapper_effect e;
	uint64_t arg[6], nr, sock_arr[6] = { 0 };
	struct kgenome_diag_wrapper_val av[6];
	unsigned have = 0, i;
	int bits = c->wide ? 64 : 32;
	uint16_t cap;
	uint8_t fl = 0;
	const char *nm = NULL;
	struct kgenome_diag_hit *h;

	kgenome_diag_wrapper_eval_call(c, f, ws, &e);
	if (e.nr.t != KGENOME_DIAG_WRAPPER_V_CONST)
		return kgenome_diag_wrapper_unk;                     /* which system call is not known: no node (UNKNOWN, never a guess - see supersede_param_sites) */
	nr = (uint64_t)e.nr.v;
	for (i = 0; i < 6u; i++) {
		av[i] = e.arg[i];
		if (av[i].t == KGENOME_DIAG_WRAPPER_V_CONST ||
		    (av[i].t == KGENOME_DIAG_WRAPPER_V_SET &&
		     kgenome_nucleo_arg_is_flags((unsigned)bits, (uint32_t)nr, i))) {
			arg[i] = (uint64_t)av[i].v;
			have |= 1u << i;
		} else {
			arg[i] = 0;
		}
	}
	/*
	 * i386's socketcall: the sub-call is argument 0 and the operation's own
	 * arguments are the array. What cap that is, and how its arguments map onto
	 * the roles, is the operation's - so the array replaces the register view.
	 */
	if (bits == 32 && nr == 102u) {
		unsigned jhave = 0, j;

		if (!(have & 1u))
			return kgenome_diag_wrapper_unk;             /* which operation is not known */
		for (j = 0; j < 6u; j++) {
			struct kgenome_diag_wrapper_val v = e.has_arr ? e.arr[j] : kgenome_diag_wrapper_unk;

			av[j] = v;
			if (v.t == KGENOME_DIAG_WRAPPER_V_CONST) {
				sock_arr[j] = (uint64_t)v.v;
				jhave |= 1u << j;
			} else {
				sock_arr[j] = 0;
			}
		}
		cap = kgenome_nucleo_cap_of_sockcall((uint32_t)arg[0], sock_arr, jhave, &fl);
		have = jhave;
	} else {
		cap = kgenome_nucleo_cap_of_syscall((unsigned)bits, (uint32_t)nr, arg, &fl);
		nm = kgenome_nucleo_sys_name((unsigned)bits, (uint32_t)nr);
	}
	if (cap == KGENOME_NUCLEO_NONE)
		return kgenome_diag_wrapper_unk;
	h = kgenome_diag_hit_add(s, in->at, cap, fl);
	if (!h)
		return kgenome_diag_wrapper_unk;
	kgenome_diag_hit_site(h, in->at, in->op, (in->flags & KGENOME_CELL_F_INDIRECT) != 0, in->len);
	/* the system call's name; an i386 socketcall's is the multiplexer's own (its operation is the capability): the call the program made */
	h->callee = nm ? nm : kgenome_nucleo_sys_name_all((unsigned)bits, (uint32_t)nr);
	if ((cap == KGENOME_NUCLEO_ALLOC && !(have & (1u << 2))) ||
	    (cap == KGENOME_NUCLEO_NET_OPEN && (have & 3u) != 3u))
		h->bits |= KGENOME_DIAG_H_ARG_UNKNOWN;
	/*
	 * THE INPUTS ARE MAY. This walk reads the function in address order and takes no branch (diag_wrapper.c), so what it carries to the
	 * call is what the code laid out last before it left there: one path, not every path. Whether every path reaching the call gives this
	 * one producer is the lineage stage's question (FLOW joins the paths over the function's graph, diag_lineage.c), and a link it proves
	 * on every path it says PROVEN over this MAY (kgenome_diag_note_in_seen). (LE-D2: they were written PROVEN, and a value made on two
	 * arms was linked PROVEN from the arm laid out last: tests/lib/genome/lineage_sites.c t_truth_two_arms.)
	 */
	for (i = 0; i < 6u && in_fn; i++) {
		uint8_t role = kgenome_diag_role_of_arg(cap, i);

		if (role != KGENOME_DIAG_ROLE_NONE && av[i].t == KGENOME_DIAG_WRAPPER_V_NODE)
			(void)kgenome_diag_note_in_how(c->s, h, av[i].node, role,
						       KGENOME_DIAG_KIND_PRODUCED, KGENOME_DIAG_LINK_MAY);
		else if (role != KGENOME_DIAG_ROLE_NONE && av[i].t == KGENOME_DIAG_WRAPPER_V_GLOB)
			kgenome_diag_wrapper_gpend_add(c, (uint32_t)(h - s->hit), role, (uint64_t)av[i].v);    /* linked when a node is stored there */
	}
	if (bits == 64 && nm && kgenome_nucleo_sys_zero_on_success(nm))
		h->bits |= KGENOME_DIAG_H_ZERO_OK;
	ws->node_made = 1;
	if (kgenome_nucleo_hands_on(cap, nm)) {
		struct kgenome_diag_wrapper_val r = { KGENOME_DIAG_WRAPPER_V_NODE, (uint16_t)(s->n_hit - 1u), 0 };

		if (cap == KGENOME_NUCLEO_NET_OPEN || cap == KGENOME_NUCLEO_NET_RAW) {
			int nb = bits == 32 && nr == 102u
				 ? kgenome_nucleo_sockcall_nonblock((uint32_t)arg[0], sock_arr, have)
				 : kgenome_nucleo_sock_nonblock((unsigned)bits, (uint32_t)nr, arg, have);

			if (nb)
				kgenome_diag_hit_nonblock(s, in->at, r.node);
		}
		return in_fn ? r : kgenome_diag_wrapper_unk;
	}
	return kgenome_diag_wrapper_unk;
}

/* ---- pass B: the functions, in address order ------------------------------ */

static int has_u64(const uint64_t *v, uint32_t n, uint64_t x)
{
	uint32_t lo = 0, hi = n;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (v[mid] < x)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < n && v[lo] == x;
}

/* Whether the node at `at` is one a function hands back to its callers, read
 * from the table - the question the sorted set below answers in one lookup. */
static int fret_site(const struct kgenome_diag_wrapper_ctx *c, uint64_t at)
{
	uint32_t i;

	if (!c->fret)
		return 0;
	for (i = 0; i < c->wk->n_tgt; i++)
		if (c->fret[i] && c->fret[i] - 1u < c->s->n_hit &&
		    c->s->hit[c->fret[i] - 1u].at == at)
			return 1;
	return 0;
}

/* The sites some caller made a node for, sorted. The table is not read again
 * once pass B has ended, so the set is made once, at the first question. */
static void made_build(struct kgenome_diag_wrapper_ctx *c)
{
	uint32_t i;

	c->made_state = 2;
	if (c->n_ws) {
		if (!kgenome_diag_wrapper_charge(c, (uint64_t)c->n_ws * sizeof *c->made))
			return;
		c->made = malloc((size_t)c->n_ws * sizeof *c->made);
		if (!c->made)
			return;
	}
	for (i = 0; i < c->n_ws; i++)
		if (c->ws[i].node_made)
			c->made[c->n_made++] = c->ws[i].site;
	if (c->n_made)
		qsort(c->made, c->n_made, sizeof *c->made, kof_cmp_u64);
	c->made_state = 1;
}

/* Whether a summary at `site` has a node a caller made. */
int kgenome_diag_wrapper_site_made(struct kgenome_diag_wrapper_ctx *c, uint64_t site)
{
	uint32_t i;

	if (!c->made_state)
		made_build(c);
	if (c->made_state == 1)
		return has_u64(c->made, c->n_made, site);
	for (i = 0; i < c->n_ws; i++)
		if (c->ws[i].site == site && c->ws[i].node_made)
			return 1;
	return 0;
}

/* A wrapper some caller made a node for is answered at its callers; the node
 * the sweep made at the syscall inside it spoke for every caller at once and
 * for none of them, and is set aside - unless a helper hands that node back,
 * which is then the one callers use. One pass over the nodes against the sorted
 * set of such sites; it used to be a pass over the nodes, and one over the call
 * targets, for each wrapper. */
/*
 * A KERNEL ENTRY WHOSE NUMBER ITS CALLERS GIVE (a wrapper summarised with the number a parameter, and no path of it with a number of its own:
 * glibc's __internal_syscall_cancel, which every cancellable call of the program goes through) is no one system call: what each call of the
 * program is was decided at the call, from the caller's number, and a call whose number is not known is unknown there. A node any route makes
 * at the entry speaks for all of them at once (LE-D4: the sweep's mem-read and file-open nodes at glibc's shared `syscall`, the file-open taking
 * an fd from itself; the emulate route's node of the one call its run arrived with), and is set aside once every route has answered
 * (kgenome_diag_wrapper_param_settle); an opaque node (no capability) stays, saying the number is not known. Recorded here from the wrapper
 * table, by the summaries' own sites.
 */
static void supersede_param_sites(struct kgenome_diag_wrapper_ctx *c)
{
	struct kgenome_diag_scan *s = c->s;
	uint32_t i, k;

	for (i = 0; i < c->n_ws; i++) {
		const struct kgenome_diag_wrapper_summary *w = &c->ws[i];
		int own = 0;

		if (w->flow != KGENOME_DIAG_WRAPPER_FLOW_NONE || w->nr.t != KGENOME_DIAG_WRAPPER_V_PARAM)
			continue;
		for (k = 0; k < c->n_ws && !own; k++)
			own = c->ws[k].site == w->site && c->ws[k].nr.t == KGENOME_DIAG_WRAPPER_V_CONST;
		if (own)
			continue;
		if (!has_u64(c->wk->site, c->wk->n_site, w->site))
			continue;               /* not one of the walk's kernel entries: a call of an inner wrapper, whose node, if any, is a caller's statement */
		if (!kgenome_diag_wrapper_push_u64(&s->param_site, &s->n_param_site, &s->cap_param_site, w->site)) {
			kgenome_diag_note(s, KGENOME_NOMEM);
			return;
		}
	}
}

void kgenome_diag_wrapper_param_settle(struct kgenome_diag_scan *s)
{
	uint32_t i, j;

	if (!s->n_param_site)
		return;
	qsort(s->param_site, s->n_param_site, sizeof *s->param_site, kof_cmp_u64);
	for (j = 0; j < s->n_hit; j++)
		if (s->hit[j].cap != KGENOME_NUCLEO_NONE && s->hit[j].at != KGENOME_BROKEN) {
			i = kof_lower_bound_u64(s->param_site, s->n_param_site, sizeof *s->param_site, 0, s->hit[j].at);
			if (i < s->n_param_site && s->param_site[i] == s->hit[j].at)
				s->hit[j].bits |= KGENOME_DIAG_H_SUPERSEDED;
		}
}

void kgenome_diag_wrapper_supersede(struct kgenome_diag_wrapper_ctx *c)
{
	struct kgenome_diag_scan *s = c->s;
	uint64_t *back = NULL, *set = NULL;
	uint32_t n_back = 0, n_set = 0, i, j;

	supersede_param_sites(c);
	if (c->made_state == 0)
		made_build(c);
	if (!c->n_made && c->made_state == 1)
		return;
	if (c->made_state == 1 && kgenome_diag_wrapper_charge(c, (uint64_t)(c->n_made +
			(c->fret ? c->wk->n_tgt : 0)) * sizeof *set)) {
		set = malloc((size_t)c->n_made * sizeof *set);
		back = malloc((size_t)(c->wk->n_tgt ? c->wk->n_tgt : 1u) * sizeof *back);
	}
	if (set && back) {
		/* the nodes a function hands back, by site */
		for (i = 0; c->fret && i < c->wk->n_tgt; i++)
			if (c->fret[i] && c->fret[i] - 1u < s->n_hit)
				back[n_back++] = s->hit[c->fret[i] - 1u].at;
		if (n_back)
			qsort(back, n_back, sizeof *back, kof_cmp_u64);
		for (i = 0; i < c->n_made; i++)         /* `made` is sorted, so is `set` */
			if (!has_u64(back, n_back, c->made[i]))
				set[n_set++] = c->made[i];
		for (j = 0; j < s->n_hit; j++)
			if (has_u64(set, n_set, s->hit[j].at))
				s->hit[j].bits |= KGENOME_DIAG_H_SUPERSEDED;
		free(set);
		free(back);
		return;
	}
	free(set);
	free(back);
	for (i = 0; i < c->n_ws; i++) {
		if (!c->ws[i].node_made || fret_site(c, c->ws[i].site))
			continue;
		for (j = 0; j < s->n_hit; j++)
			if (s->hit[j].at == c->ws[i].site)
				s->hit[j].bits |= KGENOME_DIAG_H_SUPERSEDED;
	}
}

/* The index of a call target, or -1. */
int kgenome_diag_wrapper_tgt_index(const struct kgenome_diag_wrapper_ctx *c, uint64_t at)
{
	uint32_t lo = 0, hi = c->wk->n_tgt;

	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2u;

		if (c->wk->tgt[mid] < at)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < c->wk->n_tgt && c->wk->tgt[lo] == at ? (int)lo : -1;
}

/* Is the function `fn` (an entry block) a wrapper itself (it has a summary: its tail call passes its own parameters on) that this object calls? Its callers
 * have the nodes then, as for any wrapper, and its own tail call makes none (one node per call the program makes). A wrapper no direct call or jump
 * of the object reaches (an exported interceptor that other objects call: libtsan's ___interceptor_mmap, `jmp internal_mmap`) has no caller here
 * to make the node, and its tail call keeps it (E11, M: e11/d_v2 libtsan 0x8bf2b, 0x8c37b - the node was lost once the summary reached the jmp). */
static int tail_is_wrapper(struct kgenome_diag_wrapper_ctx *c, uint32_t fn)
{
	const struct kgenome_cfg_obj *g = c->wk->g;

	return fn < g->n_b && kgenome_diag_wrapper_summary_of(c, g->b[fn].off) &&
	       (g->b[fn].flags & (KGENOME_CFG_OBJ_B_CALLED | KGENOME_CFG_OBJ_B_BRANCHED)) != 0;
}

/* ---- the first round's record (kgenome_diag_wrapper_ctx.pb) ---------------------------------------------------------------------------- */

static int pb_grow(struct kgenome_diag_wrapper_ctx *c, void **v, uint32_t *cap, uint32_t n, size_t each)
{
	uint32_t nc;
	void *nv;

	if (n < *cap)
		return 1;
	nc = *cap ? *cap * 2u : 64u;
	if (nc <= *cap || !kgenome_diag_wrapper_charge(c, (uint64_t)(nc - *cap) * each)) {
		kgenome_diag_note(c->s, KGENOME_OVER_BUDGET);  /* said (E3B-D1: the walk this pass reads is pinned, so the ledger refuses rather than evict it) */
		c->pb_lost = 1;
		return 0;
	}
	nv = realloc(*v, (size_t)nc * each);
	if (!nv) {
		kgenome_ledger_release(&c->s->led, (uint64_t)(nc - *cap) * each);
		c->charged -= (uint64_t)(nc - *cap) * each;
		kgenome_diag_note(c->s, KGENOME_NOMEM);
		c->pb_lost = 1;
		return 0;
	}
	*v = nv;
	*cap = nc;
	return 1;
}

/* A piece begins: unit `key`, its blocks fb[i0, i0 + n). */
static void pb_open(struct kgenome_diag_wrapper_ctx *c, uint32_t key, uint32_t i0, uint32_t n)
{
	if (!c->pb_on || c->pb_lost)
		return;
	if (!pb_grow(c, (void **)&c->pb, &c->cap_pb, c->n_pb, sizeof *c->pb))
		return;
	c->pb[c->n_pb].key = key;
	c->pb[c->n_pb].i0 = i0;
	c->pb[c->n_pb].n = n;
	c->pb[c->n_pb].io0 = c->n_pbio;
	c->pb[c->n_pb].n_io = 0;
	c->n_pb++;
}

void kgenome_diag_wrapper_pb_note(struct kgenome_diag_wrapper_ctx *c, unsigned kind, uint64_t key, struct kgenome_diag_wrapper_val v)
{
	struct kgenome_diag_wrapper_pbrec *r;
	uint32_t i;

	if (c->pb_lost || !c->n_pb)
		return;
	r = &c->pb[c->n_pb - 1u];
	/* a value taken counts once, and not after the piece wrote the key itself: what it takes then is its own doing */
	if (kind == KGENOME_DIAG_WRAPPER_PB_RGLOB || kind == KGENOME_DIAG_WRAPPER_PB_RFRET) {
		const unsigned w = kind == KGENOME_DIAG_WRAPPER_PB_RGLOB ? KGENOME_DIAG_WRAPPER_PB_WGLOB : KGENOME_DIAG_WRAPPER_PB_WFRET;

		for (i = r->io0; i < r->io0 + r->n_io; i++)
			if (c->pbio[i].key == key && (c->pbio[i].kind == kind || c->pbio[i].kind == w))
				return;
	}
	if (!pb_grow(c, (void **)&c->pbio, &c->cap_pbio, c->n_pbio, sizeof *c->pbio))
		return;
	c->pbio[c->n_pbio].key = key;
	c->pbio[c->n_pbio].v = v;
	c->pbio[c->n_pbio].kind = (uint8_t)kind;
	c->n_pbio++;
	r->n_io++;
}

void kgenome_diag_wrapper_pb_free(struct kgenome_diag_wrapper_ctx *c)
{
	const uint64_t back = (uint64_t)c->cap_pb * sizeof *c->pb + (uint64_t)c->cap_pbio * sizeof *c->pbio;

	if (back) {
		kgenome_ledger_release(&c->s->led, back);
		c->charged -= back;
	}
	free(c->pb);
	free(c->pbio);
	c->pb = NULL;
	c->pbio = NULL;
	c->n_pb = c->cap_pb = c->n_pbio = c->cap_pbio = 0;
}

/* What a helper hands back, as a value: its node, or nothing yet. */
static struct kgenome_diag_wrapper_val fret_val(const struct kgenome_diag_wrapper_ctx *c, uint32_t ti)
{
	struct kgenome_diag_wrapper_val v = kgenome_diag_wrapper_unk;

	if (c->fret[ti]) {
		v.t = KGENOME_DIAG_WRAPPER_V_NODE;
		v.node = (uint16_t)(c->fret[ti] - 1u);
	}
	return v;
}

/* The same value for a piece: a node is the same node when it stands at the same site with the same capability (merge_sites folds the second
 * round's node into the first's), anything else is the same kind and number. */
static int pb_same(const struct kgenome_diag_wrapper_ctx *c, const struct kgenome_diag_wrapper_val *a, const struct kgenome_diag_wrapper_val *b)
{
	const struct kgenome_diag_scan *s = c->s;

	if (a->t != b->t)
		return 0;
	if (a->t != KGENOME_DIAG_WRAPPER_V_NODE)
		return a->v == b->v && a->node == b->node;
	if (a->node == b->node)
		return 1;
	return a->node < s->n_hit && b->node < s->n_hit && s->hit[a->node].at == s->hit[b->node].at &&
	       s->hit[a->node].cap == s->hit[b->node].cap;
}

/*
 * PASS B: every call of a wrapper in the group in hand, unit by unit in address order, with the caller's state carried from one block to the next.
 *
 * THE STATE IS ONE FUNCTION'S, AND THE FUNCTIONS ARE THE WALK'S BLOCKS (E12; owner: "function chính là object block rồi ... block chỉ cắt 1 lần qua
 * walk"): a block's owner is kgenome_cfg_obj_block.fn, and the registers and slots are reset where the blocks in address order change owner - an
 * entry, a further part of a function, code no entry reaches - so nothing the code laid out before a function left in a register reaches it. (LE-D1:
 * they were reset at direct-CALL targets only, and a function entered by a tail jump inherited the registers of the function before it - a FALSE
 * PROVEN link: tests/lib/genome/lineage_sites.c t_truth_tail_jump_carry.) The instructions are the group's in hand (E22, diag_wrapper_unit.c), each
 * applied by the one rule (kgenome_diag_wrapper_frame_step); nothing is read again.
 *
 * CODE NO ENTRY OWNS IS NOT A FUNCTION: its calls of wrappers are nodes, but no value is carried between them there (no input, no result) - the
 * rule the lineage stage keeps (kgenome_lineage_fn_get). TODO(owner): default applied 2026-11-17 = no links outside a function.
 */
/* KNOWN DEFECT E22-ROUND2-XGROUP (2026-12-08, M) [sev L]: (narrowed E24) the second round of pass B is the group's (S3): a global read by a group BEFORE a
 * later group (no call orders them) stores a node there is the global's placeholder, and a CALL that takes it is linked when the node is stored (E24,
 * gpend); any other use of it (handed back by the reader, stored in another global) is lost, counted here and said TRUNCATED. Trigger: such a use across
 * two groups. Reproducer: none pinned (t_round and t_globals, wrapper_read_once.c, are the call uses, now linked). Fix: carry the placeholder into fret and
 * into a global's value, resolved the same way, and measure what remains. */
void kgenome_diag_wrapper_round2_lost(struct kgenome_diag_wrapper_ctx *c)
{
	c->round2_lost++;
	kgenome_diag_note(c->s, KGENOME_TRUNCATED);
}

/* What helper `cur` hands back is set after a caller asked for it: the second round of the asker's group, which is this one's (need_round2) or one whose
 * instructions are gone (lost: S3). */
static void fret_late(struct kgenome_diag_wrapper_ctx *c, uint32_t cur)
{
	if (c->fmiss[cur] == c->ugrp)
		c->need_round2 = 1;
	else
		kgenome_diag_wrapper_round2_lost(c);
}

/* One piece: the blocks fb[0, n) of unit `key` (address-adjacent walk blocks), from a fresh state, an instruction at a time from the group in hand. */
static void pb_piece(struct kgenome_diag_wrapper_ctx *c, uint32_t key, const uint32_t *fb, uint32_t n)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	struct kgenome_diag_wrapper_frame f;
	const uint32_t fn = g->b[key].fn == key ? key : KGENOME_CFG_NONE;
	const int in_fn = fn != KGENOME_CFG_NONE;
	const int cur = in_fn ? kgenome_diag_wrapper_tgt_index(c, g->b[fn].off) : -1;
	uint32_t k, j;

	kgenome_diag_wrapper_frame_init(&f);
	kgenome_diag_wrapper_frame_reset(&f);
	c->gwho = key + 1u;             /* the globals this piece stores are its unit's (E24) */
	for (k = 0; k < n && !c->s->halt; k++) {
		const uint32_t b = fb[k];
		const struct kgenome_diag_wrapper_insn *ip;
		struct kgenome_diag_wrapper_insn ibuf;

		for (j = 0; (ip = kgenome_diag_wrapper_unit_at(c, b, j, &ibuf)) != NULL; j++) {
			struct kgenome_diag_wrapper_summary *ws;
			const struct kgenome_diag_wrapper_insn in = *ip;
			uint32_t tb;

			if (kgenome_diag_wrapper_ev_of(c, ip) == KGENOME_DIAG_WRAPPER_EV_END) {
				kgenome_diag_wrapper_frame_step(c, &f, ip);
				continue;
			}
			/*
			 * A FUNCTION THAT HANDS BACK WHAT IT MADE. Mirai builds its raw sockets
			 * in a helper - socket, IP_HDRINCL, O_NONBLOCK, `return fd` - and sends
			 * on the result in the attack routine, so the descriptor the send names
			 * is produced in another function. The helper's return value is the
			 * node; the callers, in the second walk, take it from there.
			 */
			if (in.op == KGENOME_CELL_RET) {
				if (cur >= 0 && c->fret && f.reg[KGENOME_CELL_REG_AX].t == KGENOME_DIAG_WRAPPER_V_NODE) {
					if (!c->fret[cur] && c->fmiss && c->fmiss[cur])
						fret_late(c, (uint32_t)cur);     /* a caller above asked too early */
					c->fret[cur] = (uint32_t)f.reg[KGENOME_CELL_REG_AX].node + 1u;
					if (c->pb_on)
						kgenome_diag_wrapper_pb_note(c, KGENOME_DIAG_WRAPPER_PB_WFRET, (uint64_t)cur, fret_val(c, (uint32_t)cur));
				}
				kgenome_diag_wrapper_frame_reset(&f);
				continue;
			}
			/*
			 * A TAIL CALL OF A WRAPPER IS A CALL OF IT (LGC-7b, lgfix1): `jmp connect` at the end of a function - every tail call gcc -O2 makes
			 * of a static libc's wrapper - made no node, so the ground truth's static build lost the second connect of C2, the connects of C5 and
			 * C6, the write of C9. A direct jump to a wrapper's entry in ANOTHER function: the node, the arguments as the caller holds them, and
			 * the wrapper's result is what this function hands back. Nothing of this function follows the jump.
			 */
			if (in.op == KGENOME_CELL_JMP && !(in.flags & KGENOME_CELL_F_INDIRECT) && in.target != KGENOME_BROKEN &&
			    ((tb = kgenome_diag_wrapper_blk_start(c, in.target)) == KGENOME_CFG_NONE || g->b[tb].fn != fn) &&
			    !tail_is_wrapper(c, fn) && (ws = kgenome_diag_wrapper_summary_of(c, in.target)) != NULL) {
				uint32_t v, base = kgenome_diag_wrapper_summary_pos(c, in.target);
				struct kgenome_diag_wrapper_val ret = kgenome_diag_wrapper_unk;

				for (v = base; v < c->n_ws && kgenome_diag_wrapper_summary_at(c, v)->entry == in.target; v++) {
					struct kgenome_diag_wrapper_val r = emit_call_node(c, &f, kgenome_diag_wrapper_summary_at(c, v), &in, in_fn);

					if (r.t != KGENOME_DIAG_WRAPPER_V_UNK && ret.t == KGENOME_DIAG_WRAPPER_V_UNK)
						ret = r;
				}
				if (ret.t == KGENOME_DIAG_WRAPPER_V_NODE && cur >= 0 && c->fret) {
					if (!c->fret[cur] && c->fmiss && c->fmiss[cur])
						fret_late(c, (uint32_t)cur);
					c->fret[cur] = (uint32_t)ret.node + 1u;
					if (c->pb_on)
						kgenome_diag_wrapper_pb_note(c, KGENOME_DIAG_WRAPPER_PB_WFRET, (uint64_t)cur, fret_val(c, (uint32_t)cur));
				}
				kgenome_diag_wrapper_frame_reset(&f);
				continue;
			}
			if (in.op == KGENOME_CELL_CALL) {
				/* The arguments are read BEFORE the callee's clobbers are applied, and the result is put in AFTER them. A wrapper with several
				 * paths makes the node of each; they merge. */
				struct kgenome_diag_wrapper_val ret = kgenome_diag_wrapper_unk;

				ws = (!(in.flags & KGENOME_CELL_F_INDIRECT) && in.target != KGENOME_BROKEN) ? kgenome_diag_wrapper_summary_of(c, in.target) : NULL;
				if (ws) {
					uint32_t v, base = kgenome_diag_wrapper_summary_pos(c, in.target);

					for (v = base; v < c->n_ws && kgenome_diag_wrapper_summary_at(c, v)->entry == in.target; v++) {
						struct kgenome_diag_wrapper_val r = emit_call_node(c, &f, kgenome_diag_wrapper_summary_at(c, v), &in, in_fn);

						if (r.t != KGENOME_DIAG_WRAPPER_V_UNK && ret.t == KGENOME_DIAG_WRAPPER_V_UNK)
							ret = r;
					}
				}
				kgenome_diag_wrapper_frame_call_unknown(c, &f);
				/*
				 * The helper's OWN node wins over the one a summary makes at the call: the summary stops at the first wrapper the helper calls
				 * (the socket) and knows nothing of the option calls after it, so the node it makes at the call has none of the helper's later
				 * links, and a send on it could never reach the IP_HDRINCL that made the socket raw-with-header.
				 */
				if (in_fn && c->fret && !(in.flags & KGENOME_CELL_F_INDIRECT) && in.target != KGENOME_BROKEN) {
					int ti = kgenome_diag_wrapper_tgt_index(c, in.target);

					if (ti >= 0 && c->pb_on)
						kgenome_diag_wrapper_pb_note(c, KGENOME_DIAG_WRAPPER_PB_RFRET, (uint64_t)ti, fret_val(c, (uint32_t)ti));
					if (ti >= 0 && c->fret[ti]) {
						ret.t = KGENOME_DIAG_WRAPPER_V_NODE;
						ret.node = (uint16_t)(c->fret[ti] - 1u);
					} else if (ti >= 0 && c->fmiss) {
						c->fmiss[ti] = c->ugrp;
					}
				}
				f.reg[KGENOME_CELL_REG_AX] = ret;
				continue;
			}
			/* a kernel entry, a loop, a jump or a branch: what it writes, by the one rule */
			kgenome_diag_wrapper_frame_step(c, &f, ip);
		}
	}
	kgenome_diag_wrapper_frame_free(&f);
	c->gwho = 0;
}

/*
 * PASS B OVER THE UNITS OF THE GROUP IN HAND (E22): each unit's blocks in address order; a piece is a run of address-adjacent walk blocks of one unit
 * (the old rule's: a block whose owner differs from the block before it in address order began a piece), started from a fresh state.
 */
void kgenome_diag_wrapper_pass_b(struct kgenome_diag_wrapper_ctx *c, const uint32_t *keys, uint32_t nk)
{
	const struct kgenome_cfg_obj *g = c->wk->g;
	uint32_t k, i, j, one, m;

	for (k = 0; k < nk && !c->s->halt; k++) {
		const uint32_t key = keys[k];
		const uint32_t *fb;

		if (g->b[key].fn == key) {
			fb = kgenome_diag_walk_fn_blocks(c->wk, key, &m);
		} else {
			one = key;
			fb = &one;
			m = 1;
		}
		for (i = 0; i < m; i = j) {
			for (j = i + 1u; j < m && fb[j] == fb[j - 1u] + 1u; j++)
				;
			pb_open(c, key, i, j - i);
			pb_piece(c, key, fb + i, j - i);
		}
	}
}

/*
 * THE SECOND ROUND, FROM THE FIRST ROUND'S RECORD (see kgenome_diag_wrapper_ctx.pb): a piece none of whose shared inputs changed would make the
 * nodes it made in the first round (the fold keeps one of each) and write what it wrote - its writes are put back, in order, and its
 * instructions are not read; a piece that takes a different value is read again, with the same state a fresh piece starts with.
 */
void kgenome_diag_wrapper_pass_b_again(struct kgenome_diag_wrapper_ctx *c)
{
	uint32_t p, i;

	for (p = 0; p < c->n_pb && !c->s->halt; p++) {
		const struct kgenome_diag_wrapper_pbrec *r = &c->pb[p];
		int same = 1;

		for (i = r->io0; i < r->io0 + r->n_io && same; i++) {
			const struct kgenome_diag_wrapper_pbio *io = &c->pbio[i];
			struct kgenome_diag_wrapper_val now;

			if (io->kind == KGENOME_DIAG_WRAPPER_PB_RGLOB)
				now = kgenome_diag_wrapper_glob_get(c, io->key);
			else if (io->kind == KGENOME_DIAG_WRAPPER_PB_RFRET)
				now = fret_val(c, (uint32_t)io->key);
			else
				continue;
			same = pb_same(c, &now, &io->v);
		}
		if (!same) {
			const struct kgenome_cfg_obj *g = c->wk->g;
			uint32_t m, one = r->key;
			const uint32_t *fb = g->b[r->key].fn == r->key ? kgenome_diag_walk_fn_blocks(c->wk, r->key, &m) : &one;

			if (fb && r->i0 + r->n <= (g->b[r->key].fn == r->key ? m : 1u))
				pb_piece(c, r->key, fb + r->i0, r->n);  /* (its instructions are in hand: the group's) */
			continue;
		}
		c->gwho = r->key + 1u;          /* (the piece's writes put back are its unit's) */
		for (i = r->io0; i < r->io0 + r->n_io; i++) {
			const struct kgenome_diag_wrapper_pbio *io = &c->pbio[i];

			if (io->kind == KGENOME_DIAG_WRAPPER_PB_WGLOB)
				kgenome_diag_wrapper_glob_put(c, io->key, io->v);
			else if (io->kind == KGENOME_DIAG_WRAPPER_PB_WFRET)
				c->fret[io->key] = (uint32_t)io->v.node + 1u;
		}
		c->gwho = 0;
	}
}

/* ---- the entry point ----------------------------------------------------- */

/* The entries, sorted and each once. */
void kgenome_diag_wrapper_tgt_unique(struct kgenome_diag_wrapper_ctx *c)
{
	uint32_t i, w = 0;

	if (c->wk->n_tgt)
		qsort(c->wk->tgt, c->wk->n_tgt, sizeof *c->wk->tgt, kof_cmp_u64);
	for (i = 0; i < c->wk->n_tgt; i++)
		if (!w || c->wk->tgt[w - 1u] != c->wk->tgt[i])
			c->wk->tgt[w++] = c->wk->tgt[i];
	c->wk->n_tgt = w;
}
