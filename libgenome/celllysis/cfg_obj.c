/*
 * cfg_obj.c - kgenome_cfg_obj_build: the blocks of a whole object, by recursive descent from the entries the caller trusts. See cfg.h, THE BLOCK LAYER,
 * for what the product holds and what it does not know.
 *
 * THREE STEPS. (1) THE DESCENT: a worklist of offsets (the seeds, then every direct branch and call target met, and what the caller wants read beyond
 * the direct flow: code pointers, jump tables); from each, instructions are read in order until the flow leaves (a jump, a return, an exit, after the
 * delay slots), the bytes stop being code, or the path reaches an instruction another path already read (a join). A CALL DOES NOT STOP A PATH: the bytes
 * after it are read at once (owner 2026-11-30: "decode toàn bộ function để tránh loop infinity"). A byte map says, for every byte of the extents, whether
 * an instruction starts there, is inside one, or neither, so each offset is read ONCE whatever reaches it. (2) THE PROOF, when nothing is left to read and
 * calls are still unanswered: which callees cannot return (their calls are labelled NORET) and which depend on a recursion cycle (resolved as returning,
 * said). It reads nothing. (3) THE BLOCKS: the instructions in address order, cut at the leaders (a seed, a target, the instruction after a block end, a
 * join, the instruction after a call that does not return and the trap behind it); successors resolved to block indices once.
 *
 * WHETHER A RETURN CAN BE REACHED ("R", fx X_RET), kept per instruction as it is read, never recomputed: an instruction has R when it is a return, a
 * conditional exit, an indirect jump (a read jump table too) or the last one before a stop for want of code (each of those may return: the conservative
 * side), or when an instruction it leads to has R - its fall-through, its branch target, and for a direct call the callee AND the continuation (X_CONT
 * keeps that the continuation has R while the callee is unanswered, X_WAIT). When R becomes true at an instruction it is handed back to what leads to it
 * (the instruction that runs into it, found in the byte map; the branches that target it and the calls that depend on it, kept in a list per place), so
 * the whole propagation costs one visit per instruction and per edge (Horn clauses by counting).
 *
 * THE ANCHOR (cfg.h, THE LIBRARY ANCHOR) is a first phase of the same descent: the start routine's call closure, depth by depth, with the callees past the
 * depth and the code pointers deferred; nothing read there is read again.
 *
 * WHY NOT A LINEAR WALK: a sweep reads data in the code as instructions (its "calls" became function starts, D6) and a desynchronised stream stays wrong.
 * Here an offset is read only when a path that runs reaches it; a decode the caller holds comes through the space's `held` (`n_fresh` counts the rest). The
 * object's walk of an ELF is THIS descent (diag_wrapper_reach.c, tier 1): it sees every instruction through `on_insn`.
 */
#include "cfg_private.h"
#include "celllysis.h"

#include <string.h>

#include <kofcmp.h>

/* The byte map: the low two bits are the state of the byte, the rest are facts of an instruction start. */
#define M_STATE    0x03u
#define M_START    0x01u        /* an instruction starts here */
#define M_BODY     0x02u        /* inside an instruction (not its first byte) */
#define M_BAD      0x03u        /* no instruction decodes here: said once, not asked again by the next path that reaches it (it may still be inside another one) */
#define M_LEAD     0x04u        /* a block starts here: a seed, a target, after a block end, a join */
#define M_SEED     0x08u
#define M_CALLED   0x10u
#define M_BRANCHED 0x20u
#define M_POINTED  0x40u
#define M_SWITCHED 0x80u

/* One instruction read: what steps (2) and (3) need of it and nothing more (32 bytes). */
#define R_CALL     0x01u        /* a call (it does not end a block) */
#define R_INDIRECT 0x02u        /* a call through a register or memory */
#define R_LINKED   0x04u        /* ARM: a jump the instruction before made a call */
#define R_FRESH    0x08u        /* decoded here: `held` did not answer */
#define R_FLOW     0x10u        /* the flow instruction of its block: `term` and `target` are its */
#define R_TRAP     0x20u        /* a trap (kgenome_cfg_isa_trap): behind a call that does not return it stays in the call's block */
#define R_SPUP     0x40u        /* it raises the stack pointer (kgenome_cfg_isa_sp RAISE); with R_SPDOWN: it writes it some other way (UNKNOWN) */
#define R_SPDOWN   0x80u        /* it lowers the stack pointer (LOWER) */

/* What the proof knows of it (`fx`). */
#define X_RET      0x01u        /* a return may be reached from here */
#define X_WAIT     0x02u        /* a direct call whose callee is not answered yet: its R needs the callee's */
#define X_DEAD     0x04u        /* a direct call whose callee is proven not to return: term T_NORET (a label: the continuation was read) */
#define X_ASSUMED  0x08u        /* the entry of a callee resolved as returning by assumption */
#define X_FINAL    0x10u        /* proven, for good, to reach no return (a later round does not look at it again) */
#define X_CONT     0x20u        /* a waiting call whose continuation has R: the callee's R is all it waits for */

#define NIL 0xffffffffu

/* 24 bytes (2026-11-30, memory: it was 32 with the offset a u64; the offset is the extent's plus the place in the map, rec_off). The records are kept in
 * chunks of REC_CHUNK (REC): past the first chunk (which grows as a table does, so a small object pays for what it reads) a chunk never moves, so growing the
 * table copies nothing and never holds an old and a new array at once (the doubling held 1.5 times the table at its last growth, and a walk stopped at
 * exactly 2^20 instructions under the 128 MiB allowance: exp_t1perf, 10 of 11 such dyn C++ files now complete). */
struct rec {
	uint64_t target;        /* a direct branch's or call's target (file offset); for T_SWITCH the index of its table (ctx.swj); else KGENOME_BROKEN */
	uint32_t mp;            /* where it starts in the byte map */
	uint32_t in;            /* the first edge (struct ie) that names this instruction: a branch to it, a call waiting on it; NIL */
	uint8_t  len;
	uint8_t  flags;         /* R_* */
	uint8_t  term;          /* enum kgenome_cfg_obj_term, for R_FLOW */
	uint8_t  stop;          /* enum kgenome_cfg_obj_why: the path stopped right after this instruction */
	uint8_t  fx;            /* X_* (on the HEAD of a delay slot: the branch or the call) */
	uint8_t  back;          /* a delay slot: how many records back its branch or call is (0: not a slot) */
	uint16_t ext;           /* the extent that holds it (2026-11-17: looked up once, at its read; measured, the lookup per hand-back and per block was 0.35 G Ir on
				 * a 5.9 MB static-pie whose FDE check had one extent per FDE); at most EXT_MAX extents */
};

#define REC_SHIFT 12u
#define REC_CHUNK (1u << REC_SHIFT)
#define EXT_MAX   0xffffu

/* An edge into a place: `src` (a record) is a branch to it, or (`call`) a call that waits on it. */
struct ie {
	uint32_t src, next;
	uint8_t  call;
	uint8_t  pad_[3];
};

struct wl {
	uint64_t off, from;     /* a place to read, and the branch or call that named it (KGENOME_BROKEN for a seed) */
};

/* A jump table read: the targets swt[first .. + n) of the indirect jump at `at`. */
struct swj {
	uint64_t at;
	uint32_t first, n;
};

/* The anchor search: a path's start, the instructions it read and the calls among them. */
struct p1 {
	uint64_t at;
	uint32_t n, calls;
};

struct ext {
	uint64_t off, len, map;  /* the extent, and where its bytes begin in the map */
};

/* A place the map marks M_BAD for a reason other than "decodes as nothing": its instruction runs past the extent (OUTSIDE) or over another path's (OVERLAP).
 * The map's state cannot say which of three (T1T-2), this list does; it holds only those two, so it is as long as such refusals, usually empty. */
struct badw {
	uint32_t mp;            /* the place in the map */
	uint8_t  why;           /* KGENOME_CFG_OBJ_W_OUTSIDE or _OVERLAP */
	uint8_t  pad_[3];
};

struct ctx {
	const struct kgenome_cfg_obj_req *rq;
	struct kgenome_cfg_obj *out;
	const struct kgenome_cfg_isa *isa;
	struct kgenome_cell_space sp;   /* the caller's, with `held` counted */
	int code_be;            /* the code's byte order (the space's, less ARM BE8) */
	struct ext *ext;
	uint32_t n_ext, cap_ext;
	uint64_t *bt;           /* step (3): the direct target of each block's flow instruction */
	uint32_t cap_bt;
	/* THE MAP AND ITS INDEX, A PAGE OF PG_N PLACES AT A TIME, made when a place on it is first asked (ADV-F3, fixed 2026-12-01: both were sized by every
	 * byte of the extents and asked for before one instruction was read, so a 32 MiB R-X segment with 3 instructions was refused with none read). A page
	 * is PG_N map bytes then PG_N index words (per place: the record that starts there (M_START), else the first edge waiting for the place, else NIL);
	 * a page never made reads as all zero / NIL. The directory is a pointer a page. A page the allowance refuses answers the spare cell (said: `over`). */
	struct kgenome_cfg_pdir dir;    /* the pages (struct pg), cfg_private.h: only the blocks of pages a place was asked on exist */
	struct ctx *self;       /* this context, writable: a reader that asks a place makes its page (page_of) */
	uint8_t spare_m;
	uint32_t spare_ix;
	uint64_t map_n;
	struct rec **rc;        /* the records, REC_CHUNK a chunk, in the order read (REC); the first chunk holds cap_r0 (it grows up to REC_CHUNK) */
	uint32_t n_r, n_rc, cap_rc, cap_r0;
	struct wl *wl;
	uint32_t n_wl, cap_wl;
	struct ie *ie;
	uint32_t n_ie, cap_ie;
	uint32_t ie_free;       /* edges already handed back (their place has R, or will not be read): reused before the table grows (NIL: none) */
	uint32_t *q;            /* records whose R was just set, to hand back to what leads to them */
	uint32_t n_q, cap_q;
	uint32_t n_wait;        /* calls whose callee is not answered */
	uint64_t served;        /* answers `held` gave */
	uint64_t held;          /* bytes this call holds (the budget's measure) */
	uint64_t max_insn;
	int over;               /* the work bound or the byte bound fired */
	int no_wait;            /* the proof rounds are spent (KGENOME_CFG_OBJ_PROOF_ROUNDS): a call no longer waits, its callee is assumed to return */
	int nomem;
	int wide;               /* an address is 8 bytes */
	uint64_t limit;         /* a valid anchor: no target at or above it is entered; UINT64_MAX */
	int phase1;             /* the anchor search: callees and code pointers are deferred */
	uint64_t *def, *def2;   /* deferred callees, deferred code pointers */
	uint32_t n_def, cap_def, n_def2, cap_def2;
	struct p1 *p1;
	uint32_t n_p1, cap_p1;
	struct kgenome_cell_insn *pin;  /* the path's instructions, for the jump-table reader (want Q_SWITCH) */
	uint32_t n_pin, cap_pin;
	struct swj *swj;
	uint32_t n_swj, cap_swj;
	uint64_t *swt;
	uint32_t n_swt, cap_swt;
	struct badw *bad;       /* why a place is M_BAD when room_for refused it (entries() reads it) */
	uint32_t n_bad, cap_bad;
	/* (E26, E25-CALL-MIDBLOCK fixed) the direct call targets at or above a valid anchor: not entered, but each is a leader where an instruction starts there
	 * (blocks(): the block another path read is cut there once, at cut time, and says it is called). Kept here and not in the map: marking the map would
	 * make a page for every such target, and most are never read. */
	uint64_t *late;
	uint32_t n_late, cap_late;
};

static inline struct rec *REC(const struct ctx *c, uint32_t i)
{
	return &c->rc[i >> REC_SHIFT][i & (REC_CHUNK - 1u)];
}

static inline uint64_t rec_off(const struct ctx *c, const struct rec *r)
{
	return c->ext[r->ext].off + (r->mp - c->ext[r->ext].map);
}

static uint32_t held_counted(void *priv, uint64_t off, uint64_t va, uint32_t left, struct kgenome_cell_insn *out)
{
	struct ctx *c = priv;
	const uint32_t n = c->rq->sp->held(c->rq->sp->held_priv, off, va, left, out);

	if (n && n != KGENOME_CELL_HELD_NOT_CODE)
		c->served++;
	return n;
}

/* Grow an array of `each`-byte entries to hold `need`, charged to the call's allowance. 0: refused (`over` or `nomem` says which). The check is inline (it runs for
 * every instruction read: measured 150 Ir an instruction as a call, callgrind on a 17620-instruction ELF), the growth is not. */
static int grow_slow(struct ctx *c, void **v, uint32_t *cap, uint32_t need, size_t each);

static inline int grow(struct ctx *c, void **v, uint32_t *cap, uint32_t need, size_t each)
{
	return need <= *cap || grow_slow(c, v, cap, need, each);
}

static __attribute__((noinline)) int grow_slow(struct ctx *c, void **v, uint32_t *cap, uint32_t need, size_t each)
{
	uint32_t nc;
	void *nv;

	nc = *cap ? *cap : 64u;
	while (nc < need)
		nc = nc > UINT32_MAX / 2u ? UINT32_MAX : nc * 2u;
	/* GROWN IN PLACE where the allocator can (MEM-1): what is asked is the growth alone, and nothing is copied (realloc remaps a large block) */
	if (*v && (!c->rq->mem.alloc || c->rq->mem.resize)) {
		const uint64_t more = (uint64_t)(nc - *cap) * each;

		if (kgenome_cfg_over(c->rq->budget, c->held + more)) {
			c->over = 1;
			return 0;
		}
		nv = c->rq->mem.alloc ? c->rq->mem.resize(c->rq->mem.user, *v, (size_t)*cap * each, (size_t)nc * each) : realloc(*v, (size_t)nc * each);
		if (!nv) {
			c->nomem = 1;
			return 0;
		}
		c->held += more;
		*v = nv;
		*cap = nc;
		return 1;
	}
	/* while the entries are copied the old array and the new one are both held: that is what the allowance is asked for */
	if (kgenome_cfg_over(c->rq->budget, c->held + (uint64_t)nc * each)) {
		c->over = 1;
		return 0;
	}
	nv = kgenome_cfg_alloc(&c->rq->mem, (size_t)nc * each);
	if (!nv) {
		c->nomem = 1;
		return 0;
	}
	if (*v) {
		memcpy(nv, *v, (size_t)*cap * each);
		kgenome_cfg_release(&c->rq->mem, *v, (size_t)*cap * each);
	}
	c->held += (uint64_t)(nc - *cap) * each;
	*v = nv;
	*cap = nc;
	return 1;
}

/* The extent that holds `off`, or -1. The extents are few (a segment or section table) and sorted. */
static int ext_of(const struct ctx *c, uint64_t off)
{
	uint32_t lo = 0, hi = c->n_ext;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (c->ext[mid].off <= off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (!lo || off - c->ext[lo - 1u].off >= c->ext[lo - 1u].len)
		return -1;
	return (int)(lo - 1u);
}

#define PG_BITS 12u
#define PG_N    (1u << PG_BITS)

/* The places on page `p` (PG_N, the last one what is left: an object smaller than a page pays for its own places, as the whole map did). */
static uint32_t pg_places(const struct ctx *c, uint64_t p)
{
	const uint64_t left = c->map_n - (p << PG_BITS);

	return left < PG_N ? (uint32_t)left : PG_N;
}

struct pg {
	uint8_t *m;             /* the map bytes, after the index words in the same allocation */
	uint32_t x[];           /* the index words */
};

/* The page of map place `mo`, made on the first ask and charged to the allowance; NULL when refused (`over`) or not made (`nomem`). A reader that asks a
 * place makes its page like a writer does: through `self`, the context kgenome_cfg_obj owns. The slow path of map_at / ix_at, out of line: a place on
 * a page already made is the inline lookup (measured: the page lookup in a call per place cost 7-12% of a whole scan, corp300 / capped). */
static __attribute__((noinline)) struct pg *page_of(const struct ctx *cc, uint64_t mo)
{
	struct ctx *c = cc->self;
	const uint64_t p = mo >> PG_BITS;
	const uint32_t n = pg_places(c, p);
	const uint64_t bytes = sizeof(struct pg) + (uint64_t)n * (sizeof(uint32_t) + 1u), more = kgenome_cfg_pdir_cost(&c->dir, p);
	struct pg *g = kgenome_cfg_pdir_get(&c->dir, p);
	void **slot;

	if (g)
		return g;
	if (kgenome_cfg_over(c->rq->budget, c->held + bytes + more)) {
		c->over = 1;
		return NULL;
	}
	if (!(slot = kgenome_cfg_pdir_slot(&c->dir, p, &c->rq->mem)) || !(g = kgenome_cfg_alloc(&c->rq->mem, (size_t)bytes))) {
		if (slot)
			c->held += more;        /* a block made stays the directory's (dir.bytes), given back with it */
		c->nomem = 1;   /* as every other allocation here (grow_slow): the allowance was asked first, so a NULL is the allocator's own failure */
		return NULL;
	}
	c->held += bytes + more;
	g->m = (uint8_t *)(g->x + n);
	memset(g->m, 0, n);
	memset(g->x, 0xff, (size_t)n * sizeof(uint32_t));
	*slot = g;
	return g;
}

static inline uint8_t *map_mo(const struct ctx *c, uint64_t mo)
{
	const struct pg *e = kgenome_cfg_pdir_get(&c->dir, mo >> PG_BITS);

	if (__builtin_expect(e != NULL, 1) || (e = page_of(c, mo)) != NULL)
		return e->m + (mo & (PG_N - 1u));
	c->self->spare_m = M_BODY;      /* a place that cannot be held is not entered */
	return &c->self->spare_m;
}

static inline uint8_t *map_at(const struct ctx *c, int k, uint64_t off)
{
	return map_mo(c, c->ext[k].map + (off - c->ext[k].off));
}

static inline uint32_t *ix_at(const struct ctx *c, int k, uint64_t off)
{
	const uint64_t mo = c->ext[k].map + (off - c->ext[k].off);
	struct pg *e = kgenome_cfg_pdir_get(&c->dir, mo >> PG_BITS);

	if (__builtin_expect(e != NULL, 1) || (e = page_of(c, mo)) != NULL)
		return e->x + (mo & (PG_N - 1u));
	c->self->spare_ix = NIL;
	return &c->self->spare_ix;
}

/* The branch or call a delay slot belongs to; any other record is its own head. */
static uint32_t head_of(const struct ctx *c, uint32_t i)
{
	return i - REC(c, i)->back;
}

/* The last record of head `i` (its last delay slot, or itself) and, in *x, the place after it. */
static uint32_t slot_end(const struct ctx *c, uint32_t i, uint64_t *x)
{
	uint32_t j = i;

	while (j + 1u < c->n_r && REC(c, j + 1u)->back == j + 1u - i)
		j++;
	*x = rec_off(c, REC(c, j)) + REC(c, j)->len;
	return j;
}

/* Does head `i` run on into the place after it (*x), as the PROOF follows it? A conditional branch or exit does, an instruction that does not change the
 * flow does, a call does once its callee is known to return; a path that stopped does not. */
static int falls(const struct ctx *c, uint32_t i, uint64_t *x)
{
	const struct rec *r = REC(c, i);

	if (REC(c, slot_end(c, i, x))->stop)
		return 0;
	if (r->flags & R_FLOW)
		return r->term == KGENOME_CFG_OBJ_T_COND || r->term == KGENOME_CFG_OBJ_T_COND_EXIT;
	return !(r->fx & (X_WAIT | X_DEAD));
}

static void loose(struct ctx *c, uint64_t from, uint64_t target, uint8_t why)
{
	struct kgenome_cfg_obj *o = c->out;

	if (from == KGENOME_BROKEN)
		return;                 /* a seed: its entry says why (step 3) */
	if (!grow(c, (void **)&o->loose, &o->cap_loose_, o->n_loose + 1u, sizeof *o->loose))
		return;
	memset(&o->loose[o->n_loose], 0, sizeof *o->loose);
	o->loose[o->n_loose].from = from;
	o->loose[o->n_loose].target = target;
	o->loose[o->n_loose].why = why;
	o->n_loose++;
}

/* R is true at record `i` (at its head): hand it back to what leads there (drain). A refused allocation loses the hand-back and sets `over` / `nomem`, and the
 * proof then proves nothing (resolve). */
static void set_ret(struct ctx *c, uint32_t i)
{
	i = head_of(c, i);
	if (REC(c, i)->fx & X_RET)
		return;
	REC(c, i)->fx |= X_RET;
	if (!grow(c, (void **)&c->q, &c->cap_q, c->n_q + 1u, sizeof *c->q))
		return;
	c->q[c->n_q++] = i;
}

/* The place after head `i` (after its delay slots) has R, or may have it (a stop for want of code): what that gives `i`. A conditional branch or exit and a
 * plain instruction get R; a call whose callee is unanswered keeps it (X_CONT) until the callee's answer; a call proven not to return and any other flow
 * instruction do not run into the place. */
static void cont_ret(struct ctx *c, uint32_t i)
{
	struct rec *r = REC(c, head_of(c, i));

	if (r->flags & R_FLOW) {
		if (r->term == KGENOME_CFG_OBJ_T_COND || r->term == KGENOME_CFG_OBJ_T_COND_EXIT)
			set_ret(c, head_of(c, i));
		return;
	}
	if (r->fx & X_DEAD)
		return;
	if (r->fx & X_WAIT) {
		r->fx |= X_CONT;
		return;
	}
	set_ret(c, head_of(c, i));
}

/* Record that `src` (a branch, or a call when `call`) goes to the place whose list head is `*head`. */
static void edge_in(struct ctx *c, uint32_t *head, uint32_t src, uint8_t call)
{
	uint32_t h = *head;     /* `head` may point into a table edge_in does not grow (the map's index, a record): read before the growth all the same */
	uint32_t e;

	if (c->ie_free != NIL) {
		e = c->ie_free;
		c->ie_free = c->ie[e].next;
	} else {
		if (!grow(c, (void **)&c->ie, &c->cap_ie, c->n_ie + 1u, sizeof *c->ie))
			return;
		e = c->n_ie++;
	}
	c->ie[e].src = src;
	c->ie[e].next = h;
	c->ie[e].call = call;
	*head = e;
}

/* A place the flow names: a leader with the fact `flag`, read later when no path has read it yet. The extent that holds it, or -1 when it cannot be read
 * (off the ISA's instruction alignment or its interworking bit set, outside every extent, inside another instruction: LOOSE, said; or the worklist could
 * not grow). Every seed, target and code pointer comes through here, so the alignment rule (kgenome_cfg_isa_place, the row's) is asked once, here: a
 * misaligned place read first claimed the bytes of the real path (F3 ADV-ALIGN, 2026-12-07). */
static int push(struct ctx *c, uint64_t off, uint64_t from, uint8_t flag)
{
	int k;
	uint8_t *m;
	enum kgenome_cfg_obj_why why;

	if (off != KGENOME_BROKEN && (why = kgenome_cfg_isa_place(c->isa, off)) != KGENOME_CFG_OBJ_W_NONE) {
		c->out->n_misaligned += why == KGENOME_CFG_OBJ_W_ALIGN;
		loose(c, from, off, (uint8_t)why);      /* a seed: its entry says why (entries) */
		return -1;
	}
	if (off != KGENOME_BROKEN && off >= c->limit) {
		c->out->n_beyond++;             /* at or above the library anchor: a deeper analysis's code, not entered (said, not LOOSE) */
		if (flag == M_CALLED && ext_of(c, off) >= 0 && grow(c, (void **)&c->late, &c->cap_late, c->n_late + 1u, sizeof *c->late))
			c->late[c->n_late++] = off;     /* still a call's target: a leader if another path reads it (blocks) */
		return -1;
	}
	if (off == KGENOME_BROKEN || (k = ext_of(c, off)) < 0) {
		loose(c, from, off, KGENOME_CFG_OBJ_W_OUTSIDE);
		return -1;
	}
	m = map_at(c, k, off);
	/* KNOWN DEFECT ADV-OVERLAP (2026-12-01, M) [sev M]: push() refuses a target inside an instruction another path decoded (loose W_OVERLAP), so only the rhythm read first is kept.
	 * Trigger: a conditional branch into the second byte of a bait E8; every byte of a region a branch target. Effect: the other rhythm is not read and its callee is no function (3276 of 4096 dense targets never decoded).
	 * Reproducer: tests/lib/genome/adv_decode.c row ADV-A1, adv_dos.c row ADV-F2a. Fix: keep both rhythms per (offset, mode), mark the contested range, let the flow decide (emulate on a tie). */
	if ((*m & M_STATE) == M_BODY) {
		loose(c, from, off, KGENOME_CFG_OBJ_W_OVERLAP);
		return -1;
	}
	*m |= (uint8_t)(M_LEAD | flag);
	if ((*m & M_STATE) == M_START)
		return k;               /* read already: the leader bit is all it needs */
	if (!grow(c, (void **)&c->wl, &c->cap_wl, c->n_wl + 1u, sizeof *c->wl))
		return -1;
	c->wl[c->n_wl].off = off;
	c->wl[c->n_wl].from = from;
	c->n_wl++;
	return k;
}

/* The anchor search defers a callee or a code pointer: kept in `*v`, entered later when it is below the anchor. A place that cannot be code is not kept. */
static void defer(struct ctx *c, uint64_t **v, uint32_t *n, uint32_t *cap, uint64_t off)
{
	int k;

	if (off == KGENOME_BROKEN || (k = ext_of(c, off)) < 0 || (*map_at(c, k, off) & M_STATE) == M_BODY)
		return;
	if (!grow(c, (void **)v, cap, *n + 1u, sizeof **v))
		return;
	(*v)[(*n)++] = off;
}

/* A code pointer (want Q_CODEPTR): entered when it maps into an extent and not into another instruction; anything else is not code and is not said. */
static void pointer_to(struct ctx *c, uint64_t off, uint64_t from)
{
	int k, fresh;
	uint8_t *m;

	if (off == KGENOME_BROKEN || (k = ext_of(c, off)) < 0 || ((m = map_at(c, k, off)), (*m & M_STATE) == M_BODY))
		return;
	if (c->phase1) {
		defer(c, &c->def2, &c->n_def2, &c->cap_def2, off);
		return;
	}
	fresh = !(*m & M_POINTED) && off < c->limit;
	if (push(c, off, from, M_POINTED) >= 0 && fresh)
		c->out->n_pointed++;            /* entered: a place push refuses (its alignment, said there) is not a pointer entered */
}

/* The code pointers an instruction that is no branch and no call names: an immediate, or the address a `lea` makes (rip-relative, or absolute with no base
 * register). A memory operand of any other instruction is a data address. Below 0x1000 a value is a count or a flag, not an address.
 * LIMIT (2026-11-30, M): a PE image RVA is no address here (T1-D8 fixed in kgenome_image_addr_to_off: a value below image_base is BROKEN), so code
 * that an instruction names as an RVA and the program turns into an address at run time (`lea r,[__ImageBase]; add r, imm`; MSVC x64) is not a
 * pointer: 701-PE harness, msvc dll via_fnptr 18712 -> 18051 of 19465 (agent-measured). NEXT ALGORITHM: take an RVA as a pointer only where the
 * path adds it to the image base (the same data flow as the MSVC RVA jump table, cfg_switch.c's named limit); not built. */
/* KNOWN DEFECT ADV-CODEPTR (2026-12-01, M) [sev M]: code_ptrs() enters every immediate or lea address that maps into an extent, also when the program reads that place as data (mov eax,[D]) or passes a string.
 * Trigger: data that reads as code inside .text, named by an immediate and read by a memory operand; an ASCII string in .text passed by push / lea. Effect: the data and the call target it seems to name become functions.
 * Reproducer: tests/lib/genome/adv_codedata.c rows ADV-C1a, ADV-C1b. Fix: enter a code pointer only when no instruction reads its place as data and its bytes decode as a plausible run; until then mark it suspect. */
static void code_ptrs(struct ctx *c, const struct kgenome_cell_insn *in)
{
	unsigned j;

	if (!c->sp.off_of_va)
		return;
	for (j = 0; j < in->n_op && j < 3u; j++) {
		const struct kgenome_cell_operand *q = &in->o[j];
		uint64_t v;

		/* KNOWN DEFECT L-F3-1a (2026-12-07, M) [sev M]: code_ptrs() takes an immediate or a lea address as a code pointer, never the word an A32 `ldr rX,[pc,#imm]` loads from its literal pool.
		 * Trigger: A32 code that names a function only through a literal-pool word (uClibc _start: main, init, fini). Effect: that function is not entered; a32_le recall 137 -> 90 after F3 (47 in one file).
		 * Reproducer: one/fixp/f3corp/corp/a32_le_3b5b523cd8d70ca700dc19849e127124 (fix_pipe). Fix: F4 (owner: later): read the pc-relative literal word and enter it as a code pointer. */
		if (q->kind == KGENOME_CELL_O_IMM)
			v = q->imm;
		else if (in->op == KGENOME_CELL_LEA && q->kind == KGENOME_CELL_O_MEM && (q->flags & KGENOME_CELL_OF_RIPREL))
			v = in->at_va + in->len + (uint64_t)q->disp;
		else if (in->op == KGENOME_CELL_LEA && q->kind == KGENOME_CELL_O_MEM && q->reg == KGENOME_CELL_REG_NONE)
			v = (uint64_t)q->disp;
		else
			continue;
		if (!c->wide)
			v &= 0xffffffffull;
		if (v < 0x1000u)
			continue;
		pointer_to(c, c->sp.off_of_va(c->sp.priv, v), in->at);
	}
}

/* The record at a place the flow named and that was read, when it can carry an edge: an instruction start that is no delay slot. NIL otherwise. */
static uint32_t rec_at(const struct ctx *c, int k, uint64_t off)
{
	uint32_t j;

	if ((*map_at(c, k, off) & M_STATE) != M_START)
		return NIL;
	j = *ix_at(c, k, off);
	return j != NIL && !REC(c, j)->back ? j : NIL;
}

/* Record `i` is a direct branch to `x`: R reaches it from there. A target this descent cannot read (outside, overlap, a delay slot) may return. */
/* KNOWN DEFECT E19-SLOT-TGT (2026-12-08, M) [sev L]: branch_to() makes a branch's own delay slot a leader when the branch names it, so the branch and its slot are cut apart.
 * Trigger: MIPS `bne $1,$0,0` (target = its slot). Effect: [nop; bne] COND, [slot] FALL, ...: one block more than the shape (the deleted per-function cutter dropped the edge).
 * Reproducer: tests/lib/genome/cfg_isa.c mips_slot "E19-SLOT-TGT". Fix: a target inside a delay slot of the branch that names it is no leader (drop the edge, as an unaligned target). */
static void branch_to(struct ctx *c, uint32_t i, uint64_t x)
{
	const int k = push(c, x, rec_off(c, REC(c, i)), M_BRANCHED);
	uint32_t j;

	if (k < 0) {
		set_ret(c, i);
		return;
	}
	if ((*map_at(c, k, x) & M_STATE) != M_START) {
		edge_in(c, ix_at(c, k, x), i, 0);
		return;
	}
	if ((j = rec_at(c, k, x)) == NIL || (REC(c, j)->fx & X_RET))
		set_ret(c, i);
	else
		edge_in(c, &REC(c, j)->in, i, 0);
}

static void dead(struct ctx *c, uint32_t i)
{
	struct rec *r = REC(c, i);

	if (r->fx & X_WAIT)
		c->n_wait--;
	r->fx = (uint8_t)((r->fx & ~X_WAIT) | X_DEAD);
	r->flags |= R_FLOW;
	r->term = KGENOME_CFG_OBJ_T_NORET;
	c->out->n_noret_call++;
}

/* Record `i` is a direct call to `in->target`: the callee is read (or deferred, in the anchor search), and the call WAITS for its answer when the callee is
 * not answered yet (its R then needs the callee's); a callee proven not to return makes it DEAD at once. The path goes on after the call in every case. A
 * callee this descent cannot read (outside the extents, inside another instruction, in the other instruction set, beyond the anchor) is assumed to return,
 * as a call through a register is. */
static void call_to(struct ctx *c, uint32_t i, const struct kgenome_cell_insn *in)
{
	const uint64_t x = in->target;
	int k;
	uint32_t j;

	if ((c->rq->want & KGENOME_CFG_OBJ_Q_HOLES) && x == in->at + in->len)
		return;         /* a relocation's hole (a relocatable object): not a callee, the path goes on (cfg.h KGENOME_CFG_OBJ_Q_HOLES) */
	if (kgenome_cfg_isa_interworks(c->isa, in, c->sp.base, c->sp.size, c->code_be)) {
		/* KNOWN DEFECT ADV-ISASWITCH (2026-12-01, M) [sev M]: call_to() answers a call into the other instruction set (ARM blx, MIPS jalx) with a loose W_ISA: the space decodes one ISA and the target is never read.
		 * Trigger: ARM blx label / add r0,pc,#odd; bx r0 into Thumb code; MIPS jalx into microMIPS. Effect: the target and its callees are no functions (no THUMB isa_mode).
		 * Reproducer: tests/lib/genome/adv_decode.c rows ADV-A5d..f. Fix: carry the mode per block (isa_mode) and decode the target with the decoder of that mode (Thumb exists; microMIPS has none yet). */
		loose(c, in->at, x, KGENOME_CFG_OBJ_W_ISA);
		return;
	}
	if (c->phase1) {
		/* the anchor search enters the callee at the next depth (or never, at or above the anchor) but the call WAITS for its answer as it does after
		 * the search: what a function is (returning, proven not to, assumed on a recursion) does not depend on whether it was read in the search
		 * (T1-D7, 2026-11-30: f<->g read in the search came out returning with no assumption said). A callee never read leaves the call to the proof,
		 * which releases it (callee_of NIL: assumed to return). */
		defer(c, &c->def, &c->n_def, &c->cap_def, x);
		if ((k = ext_of(c, x)) < 0 || c->no_wait || (*map_at(c, k, x) & M_STATE) == M_BODY || (*map_at(c, k, x) & M_STATE) == M_BAD)
			return;
	} else if ((k = push(c, x, in->at, M_CALLED)) < 0 || c->no_wait) {
		return;
	}
	if ((*map_at(c, k, x) & M_STATE) != M_START) {
		edge_in(c, ix_at(c, k, x), i, 1);
	} else {
		if ((j = rec_at(c, k, x)) == NIL || (REC(c, j)->fx & X_RET))
			return;
		if (REC(c, j)->fx & X_FINAL) {
			dead(c, i);
			return;
		}
		edge_in(c, &REC(c, j)->in, i, 1);
	}
	REC(c, i)->fx |= X_WAIT;
	c->n_wait++;
}

/* The waiting call `k` (a head) has its callee's answer: it returns, or is assumed to. The call has R once its continuation has it (X_CONT, or later through
 * cont_ret). */
static void release(struct ctx *c, uint32_t k)
{
	if (!(REC(c, k)->fx & X_WAIT))
		return;
	REC(c, k)->fx &= (uint8_t)~X_WAIT;
	c->n_wait--;
	if (REC(c, k)->fx & X_CONT)
		set_ret(c, k);
}

/* Edges into a place whose answer will not be known (from `e` on): a branch to it may return, a call to it is assumed to return. */
static void unknown_edges(struct ctx *c, uint32_t e)
{
	while (e != NIL) {
		const uint32_t nx = c->ie[e].next;

		if (c->ie[e].call)
			release(c, c->ie[e].src);
		else
			set_ret(c, c->ie[e].src);
		c->ie[e].next = c->ie_free;     /* its answer is given: the edge is free for the next one */
		c->ie_free = e;
		e = nx;
	}
}

/* The edges waiting at a place that will not be read (inside another instruction, bytes that decode as nothing, the work bound). */
static void orphan(struct ctx *c, int k, uint64_t off)
{
	uint32_t *h = ix_at(c, k, off), e = *h;

	if ((*map_at(c, k, off) & M_STATE) == M_START)
		return;
	*h = NIL;
	unknown_edges(c, e);
}

/* The record whose bytes end exactly at `x` in extent `k`, or NIL (the map's states, read back at most one instruction's length). */
static uint32_t ends_at(const struct ctx *c, int k, uint64_t x)
{
	uint64_t y = x;

	while (y > c->ext[k].off && x - y < 16u) {
		const uint8_t s = *map_at(c, k, --y) & M_STATE;

		if (s == M_START) {
			const uint32_t j = *ix_at(c, k, y);

			return j != NIL && rec_off(c, REC(c, j)) + REC(c, j)->len == x ? j : NIL;
		}
		if (s != M_BODY)
			return NIL;
	}
	return NIL;
}

/* Hand every R that was set back to what leads to it, until nothing is left: the instruction that runs into it, the branches to it, the calls waiting on it. */
static void drain(struct ctx *c)
{
	while (c->n_q) {
		const uint32_t i = c->q[--c->n_q];
		const int k = (int)REC(c, i)->ext;
		uint32_t p, e;
		uint64_t y;

		/* the record that runs into this one: most often the one read just before it (2026-11-30, perf idea 5: the map read back byte by byte was 2.7% of a
		 * walk). Records do not share bytes, so a record that ends where this one starts is THE one, and ends_at is asked only when it is not i - 1. */
		if (k >= 0 && ((i && REC(c, i - 1u)->ext == REC(c, i)->ext && rec_off(c, REC(c, i - 1u)) + REC(c, i - 1u)->len == rec_off(c, REC(c, i))) ? (p = i - 1u, 1)
											      : (p = ends_at(c, k, rec_off(c, REC(c, i)))) != NIL)) {
			const uint32_t last = slot_end(c, head_of(c, p), &y);

			if (y == rec_off(c, REC(c, i)) && !REC(c, last)->stop)
				cont_ret(c, p);
		}
		e = REC(c, i)->in;
		REC(c, i)->in = NIL;    /* R is here for good: no edge is added to a place with R (branch_to, call_to), so the list is handed back once and freed */
		unknown_edges(c, e);
	}
}

/* The term of a flow instruction, from the one table (cfg_isa.c). KGENOME_CFG_OBJ_T_FALL: it does not change the flow. */
static uint8_t term_of(const struct ctx *c, const struct kgenome_cell_insn *in)
{
	int deg = 0;

	if (!kgenome_cfg_op_is_flow(in->op))
		return KGENOME_CFG_OBJ_T_FALL;
	switch (kgenome_cfg_isa_class(c->isa, in, c->sp.be, NULL, 0, &deg)) {
	case KGENOME_CFG_X_BR_COND:
		return KGENOME_CFG_OBJ_T_COND;
	case KGENOME_CFG_X_BR_JUMP:
		return KGENOME_CFG_OBJ_T_JUMP;
	case KGENOME_CFG_X_COND_EXIT:
		return KGENOME_CFG_OBJ_T_COND_EXIT;
	case KGENOME_CFG_X_EXIT:
		if (kgenome_cfg_isa_returns(c->isa, in))
			return KGENOME_CFG_OBJ_T_RET;
		if (in->op == KGENOME_CELL_JMP && (in->flags & KGENOME_CELL_F_INDIRECT) && !(in->flags & KGENOME_CELL_F_FAR))
			return KGENOME_CFG_OBJ_T_INDIRECT;
		return KGENOME_CFG_OBJ_T_EXIT;
	default:
		return KGENOME_CFG_OBJ_T_FALL;
	}
}

/* Is `in`, which starts in extent `k`, free to be read: inside the extent, and no byte of it read by another path? The why when not. */
static uint8_t room_for(const struct ctx *c, int k, const struct kgenome_cell_insn *in)
{
	uint32_t i;

	if (in->len > c->ext[k].len - (in->at - c->ext[k].off))
		return KGENOME_CFG_OBJ_W_OUTSIDE;
	{
		const uint8_t *m = map_at(c, k, in->at);
		const uint64_t mo = c->ext[k].map + (in->at - c->ext[k].off);
		const int one = (mo & (PG_N - 1u)) + in->len <= PG_N;   /* on one page: its bytes are consecutive (else a place at a time) */

		for (i = 1; i < in->len; i++) {
			const uint8_t s = (one ? m[i] : *map_mo(c, mo + i)) & M_STATE;

			if (s == M_START || s == M_BODY)
				return KGENOME_CFG_OBJ_W_OVERLAP;       /* (a byte where no instruction starts, M_BAD, may be inside one) */
		}
	}
	return KGENOME_CFG_OBJ_W_NONE;
}

/* A new record for `in` at `at` (extent `k`): the map, the index, the edges that waited for the place. NIL when the table could not grow. */
static uint32_t rec_new(struct ctx *c, int k, const struct kgenome_cell_insn *in, uint64_t served0)
{
	uint8_t *m = map_at(c, k, in->at);
	uint32_t *x = ix_at(c, k, in->at);
	struct rec *r;
	uint32_t i, j;

	if (c->n_r == UINT32_MAX) {
		c->over = 1;
		return NIL;
	}
	if (c->n_r < REC_CHUNK) {
		/* the first chunk grows as a table does (64 records first): a small object does not pay for a whole chunk (a 64 KiB scan allowance holds
		 * the walk of a 12-instruction object, diag_graph_bin t_small_allowance); it stops growing at REC_CHUNK, a power of two from 64 */
		if (!c->n_rc) {
			if (!grow(c, (void **)&c->rc, &c->cap_rc, 1u, sizeof *c->rc))
				return NIL;
			c->rc[0] = NULL;
			c->n_rc = 1;
		}
		if (!grow(c, (void **)&c->rc[0], &c->cap_r0, c->n_r + 1u, sizeof **c->rc))
			return NIL;
	} else if (c->n_r == c->n_rc << REC_SHIFT) {    /* a new chunk: nothing is copied */
		struct rec *ch;

		if (!grow(c, (void **)&c->rc, &c->cap_rc, c->n_rc + 1u, sizeof *c->rc))
			return NIL;
		if (kgenome_cfg_over(c->rq->budget, c->held + (uint64_t)REC_CHUNK * sizeof *ch)) {
			c->over = 1;
			return NIL;
		}
		if (!(ch = kgenome_cfg_alloc(&c->rq->mem, (size_t)REC_CHUNK * sizeof *ch))) {
			c->nomem = 1;
			return NIL;
		}
		c->held += (uint64_t)REC_CHUNK * sizeof *ch;
		c->rc[c->n_rc++] = ch;
	}
	i = c->n_r++;
	c->out->n_insn++;
	*m = (uint8_t)((*m & ~M_STATE) | M_START);
	if (((c->ext[k].map + (in->at - c->ext[k].off)) & (PG_N - 1u)) + in->len <= PG_N)
		memset(m + 1, M_BODY, in->len - 1u);    /* on one page: its bytes are consecutive */
	else
		for (j = 1; j < in->len; j++)    /* across a page: a place at a time */
			*map_at(c, k, in->at + j) = M_BODY;
	r = REC(c, i);
	memset(r, 0, sizeof *r);
	r->mp = (uint32_t)(c->ext[k].map + (in->at - c->ext[k].off));     /* (extents() keeps the map under 4 GiB) */
	r->ext = (uint16_t)k;
	r->len = in->len;
	r->target = KGENOME_BROKEN;
	r->in = *x;                     /* the branches and calls that named the place before it was read */
	*x = i;
	if (c->served == served0) {
		r->flags |= R_FRESH;
		c->out->n_fresh++;
	}
	return i;
}

/* The jump table of the indirect jump just read (the last of the path's instructions, record `i`): the one reader (cfg_switch.c) over the path, the entries
 * read to the bound the code states, else until one leaves the extents, at most KGENOME_CFG_SWITCH_MAX_CASES (a cost bound, said: n_sw_capped). Each
 * target is entered as a branch target; the jump keeps R (may return: what a table does not name is not known). 1 when the table named a target. */
static int switch_at(struct ctx *c, uint32_t i)
{
	struct kgenome_cfg_jtab jt;
	const uint32_t ji = c->n_pin - 1u;
	uint64_t n, k;
	struct swj *w;

	/* a space with no address map has no table to read (as code_ptrs: no pointers); T1T-9, it was called unguarded */
	if (!c->n_pin || !c->sp.off_of_va || !kgenome_cfg_jtab_find(c->pin, 0, ji, c->wide, &jt) || (jt.esize != 4u && jt.esize != 8u))
		return 0;
	n = jt.have_bound && jt.bound < (uint64_t)KGENOME_CFG_SWITCH_MAX_CASES ? jt.bound + 1u : KGENOME_CFG_SWITCH_MAX_CASES;
	if (!grow(c, (void **)&c->swj, &c->cap_swj, c->n_swj + 1u, sizeof *c->swj))
		return 0;
	w = &c->swj[c->n_swj];
	w->at = rec_off(c, REC(c, i));
	w->first = c->n_swt;
	w->n = 0;
	for (k = 0; k < n; k++) {
		const uint64_t wo = c->sp.off_of_va(c->sp.priv, jt.table + k * jt.esize);
		uint64_t word = 0, t;
		unsigned b;

		if (wo == KGENOME_BROKEN || wo > c->sp.size || c->sp.size - wo < jt.esize)
			break;
		for (b = 0; b < jt.esize; b++)
			word |= (uint64_t)c->sp.base[wo + b] << (8u * (c->sp.be ? jt.esize - 1u - b : b));
		t = c->sp.off_of_va(c->sp.priv, kgenome_cfg_jtab_target(&jt, word, c->wide));
		if (t == KGENOME_BROKEN || ext_of(c, t) < 0 || t >= c->limit)
			break;
		if (!grow(c, (void **)&c->swt, &c->cap_swt, c->n_swt + 1u, sizeof *c->swt))
			break;
		c->swt[c->n_swt++] = t;
		w = &c->swj[c->n_swj];
		w->n++;
		(void)push(c, t, rec_off(c, REC(c, i)), M_SWITCHED);
	}
	w = &c->swj[c->n_swj];
	if (!w->n)
		return 0;
	c->out->n_switch++;
	if (!jt.have_bound)
		c->out->n_sw_nobound++;
	/* the cost bound stopped the read when the table was read to it and the code states no bound below it (T1T-1, fixed 2026-11-30: a stated bound at or past
	 * the cost bound was read to the cap with nothing said; the graph's block has no flag of its own since E19: this count is where it is said) */
	if (k == KGENOME_CFG_SWITCH_MAX_CASES && (!jt.have_bound || jt.bound >= (uint64_t)KGENOME_CFG_SWITCH_MAX_CASES))
		c->out->n_sw_capped++;
	REC(c, i)->target = c->n_swj++;
	return 1;
}

/* Read one path from the worklist's entry `w`. A call does not end the path: the bytes after it are read at once (the callee's answer is a label). */
static void run(struct ctx *c, const struct wl *w)
{
	struct kgenome_cell_cur cur;
	/* WHERE AN INSTRUCTION IS DECODED (2026-11-30, perf idea 2: two copies of 120 bytes an instruction, into the path's list and into the one before, were
	 * 1.6% of a walk): into the path's list (Q_SWITCH) when it has room, else into one of two buffers taken in turn, so the instruction before stays put. */
	struct kgenome_cell_insn tb[2], *in;
	const struct kgenome_cell_insn *prev_tb = NULL;
	uint64_t at = w->off;
	const int sw = (c->rq->want & KGENOME_CFG_OBJ_Q_SWITCH) != 0;
	int k = ext_of(c, at), falls_on = 1, branched = 0;
	uint32_t first = c->n_r, head = NIL, slots = 0, p1 = NIL, prev_pin = NIL;
	unsigned flip = 0;
	uint8_t why;

	if (k < 0)
		return;                 /* push() checked it */
	memset(&cur, 0, sizeof cur);
	(void)kgenome_cell_seek(&cur, at, 0);
	c->n_pin = 0;
	if (c->phase1 && grow(c, (void **)&c->p1, &c->cap_p1, c->n_p1 + 1u, sizeof *c->p1)) {
		p1 = c->n_p1++;
		c->p1[p1].at = at;
		c->p1[p1].n = c->p1[p1].calls = 0;
	}
	for (;;) {
		uint8_t *m, t;
		uint64_t served0;
		uint32_t i;
		int call, linked, in_pin;

		if (at - c->ext[k].off >= c->ext[k].len) {
			why = KGENOME_CFG_OBJ_W_OUTSIDE;
			goto stop;
		}
		m = map_at(c, k, at);
		if ((*m & M_STATE) == M_START) {
			/* a join: the path runs into an instruction read before (the start of the path that read it: a leader); what it reaches is this path's too */
			const uint32_t j = *ix_at(c, k, at);

			if (c->n_r > first && j != NIL && (REC(c, head_of(c, j))->fx & X_RET))
				cont_ret(c, c->n_r - 1u);
			return;
		}
		if ((*m & M_STATE) == M_BODY) {
			why = KGENOME_CFG_OBJ_W_OVERLAP;
			goto stop;
		}
		if ((*m & M_STATE) == M_BAD) {
			why = KGENOME_CFG_OBJ_W_UNDECODABLE;    /* (said once with its own reason by the path that met it first) */
			goto stop;
		}
		if (c->out->n_insn >= c->max_insn) {
			c->over = 1;
			why = KGENOME_CFG_OBJ_W_BUDGET;
			goto stop;
		}
		served0 = c->served;
		if (cur.at != at)
			(void)kgenome_cell_seek(&cur, at, 0);
		in_pin = sw && c->n_pin < c->cap_pin;
		in = in_pin ? &c->pin[c->n_pin] : &tb[flip ^= 1u];
		if (!kgenome_cell_step(&cur, &c->sp, in) || !in->len || in->at != at) {
			*m = (uint8_t)((*m & ~M_STATE) | M_BAD);
			why = KGENOME_CFG_OBJ_W_UNDECODABLE;
			goto stop;
		}
		if ((why = room_for(c, k, in)) != KGENOME_CFG_OBJ_W_NONE) {
			*m = (uint8_t)((*m & ~M_STATE) | M_BAD);        /* past the extent or over another instruction: no path can start one here (the map only grows) */
			if (grow(c, (void **)&c->bad, &c->cap_bad, c->n_bad + 1u, sizeof *c->bad)) {   /* (refused: `over` / `nomem` say so) */
				c->bad[c->n_bad].mp = (uint32_t)(c->ext[k].map + (at - c->ext[k].off));
				c->bad[c->n_bad++].why = why;
			}
			goto stop;
		}
		if ((i = rec_new(c, k, in, served0)) == NIL)
			return;
		if (in_pin) {
			c->n_pin++;             /* (it had room: the growth the list asks for here is none) */
		} else if (sw && grow(c, (void **)&c->pin, &c->cap_pin, c->n_pin + 1u, sizeof *c->pin)) {
			c->pin[c->n_pin++] = *in;
			in = &c->pin[c->n_pin - 1u];
			in_pin = 1;
		}
		if (c->rq->on_insn) {
			const uint64_t x = c->rq->on_insn(c->rq->on_insn_user, in, i == first);

			if (x != KGENOME_BROKEN) {              /* a call target the caller resolved (a MIPS `jalr $t9` through the GOT): entered, assumed to return */
				if (c->phase1)
					defer(c, &c->def, &c->n_def, &c->cap_def, x);
				else
					(void)push(c, x, at, M_CALLED);
			}
		}
		if (kgenome_cfg_isa_trap(c->isa, in, c->sp.base, c->sp.size))
			REC(c, i)->flags |= R_TRAP;
		switch (kgenome_cfg_isa_sp(c->isa, in, c->sp.base, c->sp.size)) {
		case KGENOME_CFG_SP_RAISE:   REC(c, i)->flags |= R_SPUP; break;
		case KGENOME_CFG_SP_LOWER:   REC(c, i)->flags |= R_SPDOWN; break;
		case KGENOME_CFG_SP_UNKNOWN: REC(c, i)->flags |= R_SPUP | R_SPDOWN; break;
		default: break;
		}
		/* a call: the decoder's CALL or a branch that links (MIPS `bal`: kgenome_cfg_isa_call, T1T-5 fixed 2026-11-30 - it was neither a call nor a branch here, its
		 * target not read), or the ARM linked pair */
		linked = 0;
		call = kgenome_cfg_isa_call(c->isa, in) || (linked = kgenome_cfg_isa_linked(c->isa, prev_pin != NIL ? &c->pin[prev_pin] : prev_tb, in));
		if (p1 != NIL) {
			c->p1[p1].n++;
			c->p1[p1].calls += call ? 1u : 0u;
		}
		if (call) {
			REC(c, i)->flags |= R_CALL;
			if (linked)
				REC(c, i)->flags |= R_LINKED;
			if ((in->flags & KGENOME_CELL_F_INDIRECT) || linked) {
				REC(c, i)->flags |= R_INDIRECT;
				c->out->n_indirect_call++;
			} else {
				REC(c, i)->target = in->target;
				if (slots)      /* a call in a delay slot (UNPREDICTABLE on MIPS): its target is read, the call is assumed to return */
					(void)push(c, in->target, at, M_CALLED);
				else
					call_to(c, i, in);
			}
		} else if ((c->rq->want & KGENOME_CFG_OBJ_Q_CODEPTR) && !kgenome_cfg_op_is_flow(in->op)) {
			code_ptrs(c, in);
		}
		/* KNOWN DEFECT E19-ANNUL (2026-12-08, M) [sev L]: the slot of a MIPS branch-likely (KGENOME_CELL_F_ANNUL) is kept in the branch's block, as if it ran on both paths; it runs only when taken.
		 * Trigger: `beql $1,$2,T; addiu (slot); addiu`. Effect: 3 blocks where the shape has 4 (CL-3, fixed in the deleted per-function cutter: the slot is a block of its own on the taken edge).
		 * Reproducer: tests/lib/genome/cfg_isa.c mips_annul "E19-ANNUL". Fix: end the block before an annulled slot; the slot is a block reached only by the taken edge, falling to the target. */
		if (slots) {
			/* a delay slot: it runs with its branch or call and belongs to its block; a flow instruction there is not followed (UNPREDICTABLE). A branch
			 * elsewhere that named this place as its target goes into a delay slot: what follows is not modelled, so it may return. */
			const uint32_t e = REC(c, i)->in;

			REC(c, i)->back = (uint8_t)(i - head);
			REC(c, i)->in = NIL;
			unknown_edges(c, e);
			slots--;
		} else {
			/* The block ends after the flow instruction, or after its delay slots (cfg_isa.c: MIPS 1). A call ends neither the block nor the path. */
			/* KNOWN DEFECT ADV-POOL (2026-12-01, M) [sev M]: run() reads the bytes after every call as code (owner Q1) and a pc-relative load does not mark its target as data first, so a literal pool behind `bl abort` is decoded.
			 * Trigger: ldr r0,[pc,#n] / AArch64 ldr literal / MIPS bal over a word, the pool behind a noreturn call. Effect: the pool word is read as an instruction and the branch it looks like makes a function.
			 * Reproducer: tests/lib/genome/adv_codedata.c rows ADV-C2a..c. Fix: record the target of a pc-relative load (and of `bal` over a word) as data in the map before the walk passes it. */
			t = call ? KGENOME_CFG_OBJ_T_FALL : term_of(c, in);
			/* KNOWN DEFECT E19-TRAP-MID (2026-12-08, M) [sev M]: run() ends a path at EVERY one-byte int3/hlt, also mid-body (instrumented or obfuscated code), so the code behind it is not read.
			 * Trigger: `nop; int3; nop; ret`. Effect: one block of 2 instructions, the rest no block (FNR-1, 2026-11-04, fixed this in the deleted per-function cutter: a trap ends a path only right after a call).
			 * Reproducer: tests/lib/genome/cfg_build.c fnr1_trap_exits, cfg_isa.c x86_no_split "E19-TRAP-MID". Fix: R_TRAP ends the path only when the record before it is a call (keep_term's case). */
			if (t == KGENOME_CFG_OBJ_T_FALL && !call && (REC(c, i)->flags & R_TRAP))
				t = KGENOME_CFG_OBJ_T_EXIT;     /* a trap (hlt, int3, ...: kgenome_cfg_isa_trap) runs on into nothing: the path ends there */
			if (t != KGENOME_CFG_OBJ_T_FALL) {
				REC(c, i)->flags |= R_FLOW;
				REC(c, i)->term = t;
				if (t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_JUMP) {
					REC(c, i)->target = in->target;
					branch_to(c, i, in->target);
				}
				/* KNOWN DEFECT ADV-SLICE (2026-12-01, M) [sev M]: run() resolves an indirect jump or call only as a jump table (switch_at); a target computed from constants in the path (xor of two immediates, a state register) is not sliced.
				 * Trigger: mov eax, ENC; xor eax, KEY; call eax / control-flow flattening with an XOR-encoded state. Effect: the target and every block reached only through it are not read, their callees are no functions.
				 * Reproducer: tests/lib/genome/adv_flow.c rows ADV-B3c, ADV-B4. Fix: backward slicing of the register in the path (and across the dispatcher loop), with the unresolved case still counted. */
				if (t == KGENOME_CFG_OBJ_T_INDIRECT) {
					/* an import slot (`jmp [slot]`) is a call of another object, not a table */
					if (sw && kgenome_cell_slot_of(in, c->wide, 0) == KGENOME_BROKEN && switch_at(c, i))
						REC(c, i)->term = KGENOME_CFG_OBJ_T_SWITCH;
					else
						c->out->n_indirect_jmp++;
				}
				/* KNOWN DEFECT ADV-NORETNAME (2026-12-01, M) [sev M]: run() marks an indirect jump as reaching a return (set_ret): a PLT-shaped `exit` (jmp [GOT]) is answered as returning, no table of noreturn names exists.
				 * Trigger: call exit where exit is a FUNC symbol over `jmp [slot]`, junk behind the call. Effect: the caller's derived function holds the junk behind the call.
				 * Reproducer: tests/lib/genome/adv_flow.c row ADV-B7b. Fix: a noreturn table built once from symbol names (exit, abort, __stack_chk_fail, ExitProcess ...) read by the proof. */
				if (t == KGENOME_CFG_OBJ_T_RET || t == KGENOME_CFG_OBJ_T_COND_EXIT || t == KGENOME_CFG_OBJ_T_INDIRECT)
					set_ret(c, i);
				/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M) [sev M]: run() follows both edges of every conditional branch; no flag value is carried within the block, so a branch whose condition is a constant is still two-way.
				 * Trigger: xor eax,eax; jz L / stc; jc L / jz L; jnz L / opaque x*(x+1), a read-only cell, a known non-null pointer, then junk. Effect: the junk is read and the call target it names becomes a function.
				 * Reproducer: tests/lib/genome/adv_decode.c rows ADV-A2a..c, adv_flow.c rows ADV-B1a..c. Fix: propagate constant flags and register constants inside the block (term_of / the branch record) and drop the edge that cannot be taken. */
				falls_on = t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_COND_EXIT;
				branched = 1;
			}
			if (t != KGENOME_CFG_OBJ_T_FALL || call) {
				head = i;
				slots = c->isa->delay_slots;
			}
		}
		at += in->len;
		prev_pin = in_pin ? c->n_pin - 1u : NIL;
		prev_tb = in_pin ? NULL : in;
		if (!slots && branched) {
			branched = 0;
			if (!falls_on)
				return;
			falls_on = 1;
			if (at - c->ext[k].off < c->ext[k].len)
				*map_at(c, k, at) |= M_LEAD;    /* the instruction after a block end starts one */
		}
		continue;
stop:
		if (c->n_r > first) {
			REC(c, c->n_r - 1u)->stop = why;
			cont_ret(c, c->n_r - 1u);
		} else {
			loose(c, w->from, w->off, why);
			orphan(c, k, w->off);
		}
		return;
	}
}

/* ---- (2) the proof ---------------------------------------------------------------------------------------------------------------------------------- */

/* The callee record of the waiting call `i`, or NIL when it was never read (deferred past the anchor, or orphaned and released then). */
static uint32_t callee_of(const struct ctx *c, uint32_t i)
{
	const int k = ext_of(c, REC(c, i)->target);

	return k < 0 ? NIL : rec_at(c, k, REC(c, i)->target);
}

/* The `n`-th way on from head `i` that the proof follows (0: the branch target, 1: the fall-through, 2: the callee of a waiting call - a DEPENDENCY, *dep 1),
 * or NIL. Only places that were read and carry no R are followed (a place with R would have given `i` its R). */
static uint32_t way(const struct ctx *c, uint32_t i, unsigned n, int *dep)
{
	const struct rec *r = REC(c, i);
	uint32_t j = NIL;
	uint64_t x;
	int k;

	*dep = 0;
	if (n == 0 && (r->flags & R_FLOW) && (r->term == KGENOME_CFG_OBJ_T_COND || r->term == KGENOME_CFG_OBJ_T_JUMP) && (k = ext_of(c, r->target)) >= 0)
		j = rec_at(c, k, r->target);
	else if (n == 1 && falls(c, i, &x) && (k = ext_of(c, x)) >= 0 && (*map_at(c, k, x) & M_STATE) == M_START)
		j = head_of(c, *ix_at(c, k, x));
	else if (n == 2 && (r->fx & X_WAIT)) {
		j = callee_of(c, i);
		*dep = 1;
	}
	return j != NIL && !(REC(c, j)->fx & (X_RET | X_FINAL)) ? j : NIL;
}

#define B_CYCLE 1u      /* a component holds a dependency edge: its members are on a recursion cycle */
#define B_REACH 2u      /* a component reaches one that does */

/* THE PROOF'S MEMORY FOLLOWS WHAT IT VISITS (2026-11-30, memory: seven words and a byte per instruction read were allocated whether or not the proof reached it,
 * 29 bytes an instruction at the walk's peak): `num` is per record (its visit number, 0: not yet); the low link and the component are per visit, the stacks
 * and the components' marks grow with the visits. Same algorithm, same order, same answer. */
struct proof {
	uint32_t *num;                          /* per record: visit order (0: not yet) */
	uint32_t *low, *scc, *stk, *cs;         /* per visit: low link, component; the component stack; the call stack (node, next way), two words a level */
	uint8_t *bad;                           /* per component: B_CYCLE, B_REACH */
	uint32_t n_stk, n_cs, n_num, n_scc;
	uint32_t cap_low, cap_scc, cap_stk, cap_cs, cap_bad;
	size_t bytes;                           /* of `num` */
	int fail;                               /* a growth was refused (`over` / `nomem` say which): nothing is proved */
};

static void proof_free(struct ctx *c, struct proof *p)
{
	if (p->num)
		kgenome_cfg_release(&c->rq->mem, p->num, p->bytes);
	c->held -= p->bytes;
#define PF(a, cap, each) do { if (a) kgenome_cfg_release(&c->rq->mem, a, (size_t)(cap) * (each)); c->held -= (uint64_t)(cap) * (each); } while (0)
	PF(p->low, p->cap_low, sizeof *p->low);
	PF(p->scc, p->cap_scc, sizeof *p->scc);
	PF(p->stk, p->cap_stk, sizeof *p->stk);
	PF(p->cs, p->cap_cs, sizeof *p->cs);
	PF(p->bad, p->cap_bad, sizeof *p->bad);
#undef PF
	memset(p, 0, sizeof *p);
}

/* The proof's per-record array, charged to the allowance: 0 when refused. */
static int proof_new(struct ctx *c, struct proof *p)
{
	const size_t n = c->n_r ? c->n_r : 1u;

	memset(p, 0, sizeof *p);
	p->bytes = n * sizeof(uint32_t);
	if (kgenome_cfg_over(c->rq->budget, c->held + p->bytes)) {
		c->over = 1;
		return 0;
	}
	p->num = kgenome_cfg_alloc(&c->rq->mem, p->bytes);
	if (!p->num) {
		c->nomem = 1;
		return 0;
	}
	memset(p->num, 0, p->bytes);
	c->held += p->bytes;
	return 1;
}

/* Room for one more visit (its low link and component, a place on each stack, a component). 0 when refused. */
static int visit_room(struct ctx *c, struct proof *p)
{
	const uint32_t v = p->n_num + 1u;

	if (grow(c, (void **)&p->low, &p->cap_low, v, sizeof *p->low) && grow(c, (void **)&p->scc, &p->cap_scc, v, sizeof *p->scc) &&
	    grow(c, (void **)&p->stk, &p->cap_stk, v, sizeof *p->stk) && grow(c, (void **)&p->cs, &p->cap_cs, 2u * v, sizeof *p->cs) &&
	    grow(c, (void **)&p->bad, &p->cap_bad, v, sizeof *p->bad))
		return 1;
	p->fail = 1;
	return 0;
}

#define P_LOW(p, v) ((p)->low[(p)->num[v] - 1u])
#define P_SCC(p, v) ((p)->scc[(p)->num[v] - 1u])

/* The components of what the waiting callees reach (Tarjan, iterative: a component is finished after every component it reaches). A component is bad when a
 * dependency edge joins two of its members (a call waits on a function it is part of) or when it reaches a bad one. */
static void proof_from(struct ctx *c, struct proof *p, uint32_t root)
{
	if (p->num[root] || p->fail || !visit_room(c, p))
		return;
	p->num[root] = ++p->n_num;
	P_LOW(p, root) = p->n_num;
	p->stk[p->n_stk++] = root;
	P_SCC(p, root) = NIL;
	p->cs[0] = root;
	p->cs[1] = 0;
	p->n_cs = 1;
	while (p->n_cs) {
		uint32_t *top = &p->cs[2u * (p->n_cs - 1u)];
		const uint32_t v = top[0];
		int dep;

		if (top[1] < 3u) {
			const uint32_t w2 = way(c, v, top[1]++, &dep);

			if (w2 == NIL)
				continue;
			if (!p->num[w2]) {
				if (!visit_room(c, p))
					return;
				p->num[w2] = ++p->n_num;
				P_LOW(p, w2) = p->n_num;
				p->stk[p->n_stk++] = w2;
				P_SCC(p, w2) = NIL;
				p->cs[2u * p->n_cs] = w2;
				p->cs[2u * p->n_cs + 1u] = 0;
				p->n_cs++;
			} else if (P_SCC(p, w2) == NIL && p->num[w2] < P_LOW(p, v)) {
				P_LOW(p, v) = p->num[w2];       /* on the stack: the same component */
			}
			continue;
		}
		p->n_cs--;
		if (p->n_cs) {
			const uint32_t u = p->cs[2u * (p->n_cs - 1u)];

			if (P_LOW(p, v) < P_LOW(p, u))
				P_LOW(p, u) = P_LOW(p, v);
		}
		if (P_LOW(p, v) == p->num[v]) {
			const uint32_t s = p->n_scc++;
			uint32_t a = p->n_stk, b;

			p->bad[s] = 0;
			do
				P_SCC(p, p->stk[--a]) = s;
			while (p->stk[a] != v);
			/* B_CYCLE: a dependency edge between two members; B_REACH: a way out into a component that is either (finished before this one) */
			for (b = a; b < p->n_stk; b++)
				for (unsigned n = 0; n < 3u; n++) {
					const uint32_t w2 = way(c, p->stk[b], n, &dep);

					if (w2 == NIL)
						continue;
					if (P_SCC(p, w2) == s)
						p->bad[s] |= dep ? B_CYCLE : 0u;
					else if (p->bad[P_SCC(p, w2)])
						p->bad[s] |= B_REACH;
				}
			p->n_stk = a;
		}
	}
}

static void assume(struct ctx *c, uint32_t j)
{
	if (REC(c, j)->fx & X_RET)
		return;
	REC(c, j)->fx |= X_ASSUMED;
	c->out->n_assumed++;
	set_ret(c, j);
}

/* Every waiting call is answered: its callee is assumed to return. The call is released here and not only through its callee's R, which a refused allocation
 * may have kept from being handed back: every call of this loop stops waiting. */
static void assume_all(struct ctx *c)
{
	uint32_t i;

	for (i = 0; i < c->n_r && c->n_wait; i++)
		if (REC(c, i)->fx & X_WAIT) {
			const uint32_t j = callee_of(c, i);

			if (j != NIL)
				assume(c, j);
			release(c, i);
		}
}

/*
 * THE PROOF, made when nothing is left to read and calls are still unanswered. Every such call waits on a callee with no R. A callee whose reach (everything read that
 * it leads to, a waiting call leading to ITS callee) holds no recursion cycle cannot return, ever: nothing it reaches can still get R (every place it leads to
 * was read, and every call it waits on is in the same position) - so it is FINAL, and every call to it is DEAD. A callee that is ON a recursion cycle (a
 * component with a dependency edge inside) is resolved as RETURNING (assumed, said); a callee that only reaches one waits for the next round, which the
 * assumption may answer. Each round sets R on at least one callee or kills at least one call, so the rounds end; KGENOME_CFG_OBJ_PROOF_ROUNDS bounds them.
 */
static void resolve(struct ctx *c)
{
	struct proof p;
	uint32_t i, before = c->n_wait;

	c->out->n_round++;
	/* a refused allocation may have lost an R hand-back: then nothing is proved (a call that does not return is assumed to, code kept) */
	if (c->out->n_round > KGENOME_CFG_OBJ_PROOF_ROUNDS)
		c->no_wait = 1;         /* from here every call goes on at once: the rest of the descent is one pass, as it was before calls waited */
	if (c->over || c->nomem || c->no_wait || !proof_new(c, &p)) {
		assume_all(c);
		drain(c);
		return;
	}
	for (i = 0; i < c->n_r; i++)
		if (REC(c, i)->fx & X_WAIT) {
			const uint32_t j = callee_of(c, i);

			if (j != NIL && !(REC(c, j)->fx & (X_RET | X_FINAL)))
				proof_from(c, &p, j);
		}
	if (p.fail) {                   /* a growth was refused part way: nothing is proved, as when the arrays were refused at the start */
		proof_free(c, &p);
		assume_all(c);
		drain(c);
		return;
	}
	for (i = 0; i < c->n_r; i++)
		if (p.num[i] && !p.bad[P_SCC(&p, i)])
			REC(c, i)->fx |= X_FINAL;
	for (i = 0; i < c->n_r; i++)
		if (REC(c, i)->fx & X_WAIT) {
			const uint32_t j = callee_of(c, i);

			if (j == NIL)
				release(c, i);
			else if (REC(c, j)->fx & X_FINAL)
				dead(c, i);
			else if (p.num[j] && (p.bad[P_SCC(&p, j)] & B_CYCLE))
				assume(c, j);
		}
	proof_free(c, &p);
	drain(c);
	if (c->n_wait == before) {      /* cannot happen (a component on a cycle holds a waiting callee); a guard against an endless loop all the same */
		assume_all(c);
		drain(c);
	}
}

/* ---- (3) the blocks ---------------------------------------------------------------------------------------------------------------------------------- */

static int seed_cmp(const void *a, const void *b)
{
	const struct kgenome_cfg_obj_seed *x = a, *y = b;

	return x->off < y->off ? -1 : x->off > y->off;
}

static int ext_cmp(const void *a, const void *b)
{
	const struct ext *x = a, *y = b;

	return x->off < y->off ? -1 : x->off > y->off;
}

/* The block that STARTS at `off`, or KGENOME_CFG_NONE: read from the map's index, where blocks() puts every block's number at its first byte (2026-11-30, perf
 * idea 2: the binary search over the blocks was 4% of a walk). The index's other places hold what they held before (a record number, an edge list): a number
 * is taken only when the block it names starts at `off`, so a stale one answers NONE, which is right (only a block's first byte gets one). */
static uint32_t blk_start(const struct ctx *c, uint64_t off)
{
	const struct kgenome_cfg_obj *o = c->out;
	const int k = ext_of(c, off);
	uint32_t j;

	if (k < 0)
		return KGENOME_CFG_NONE;
	j = *ix_at(c, k, off);
	return j < o->n_b && o->b[j].off == off ? j : KGENOME_CFG_NONE;
}

uint32_t kgenome_cfg_obj_block_at(const struct kgenome_cfg_obj *g, uint64_t off)
{
	uint32_t lo = 0, hi;

	if (!g)
		return KGENOME_CFG_NONE;
	hi = g->n_b;
	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (g->b[mid].off <= off)
			lo = mid + 1u;
		else
			hi = mid;
	}
	if (!lo || off - g->b[lo - 1u].off >= g->b[lo - 1u].len)
		return KGENOME_CFG_NONE;
	return lo - 1u;
}

/* Step (3): the instructions in address order cut into blocks, their calls, and the successors as indices. */
static void blocks(struct ctx *c)
{
	struct kgenome_cfg_obj *o = c->out;
	uint32_t i, cur = KGENOME_CFG_NONE, e;
	uint64_t mo;
	int cut = 0, trap_ok = 0;       /* after a call that does not return: the next record starts a block, a trap right behind it excepted (it stays the call's) */
	int sp_open = 0;                /* no instruction of the current block has moved the stack pointer yet */
	uint32_t li = 0;                /* the next call target beyond the anchor (c->late, in address order) */

	if (c->n_late > 1u)
		qsort(c->late, c->n_late, sizeof *c->late, kof_cmp_u64);

	/* THE RECORDS IN ADDRESS ORDER ARE READ FROM THE MAP (2026-11-30, memory: they were copied into a second array of n_r records in address order while
	 * the first was still held): the map lists every instruction start, extent by extent (sorted and apart), and its index the record. A delay slot and its
	 * head are as many records apart in the order read as in address order (a slot is read right after its head, in the bytes right after it), so `i - back`
	 * and `i + 1` below are the read order's. */
	for (e = 0; e < c->n_ext; e++)
	for (mo = c->ext[e].map; mo < c->ext[e].map + c->ext[e].len; mo++) {
		const struct rec *r;
		const int k = (int)e;
		const struct pg *g = kgenome_cfg_pdir_get(&c->dir, mo >> PG_BITS);
		uint8_t m;
		uint64_t roff;
		struct kgenome_cfg_obj_block *b;
		int keep_term = 0;

		if (!g) {               /* a page no path asked: no instruction starts on it */
			mo |= PG_N - 1u;
			continue;
		}
		m = g->m[mo & (PG_N - 1u)];
		if ((m & M_STATE) != M_START || (i = g->x[mo & (PG_N - 1u)]) >= c->n_r)
			continue;
		r = REC(c, i);
		roff = c->ext[e].off + (mo - c->ext[e].map);
		while (li < c->n_late && c->late[li] < roff)
			li++;
		if (li < c->n_late && c->late[li] == roff && !r->back)
			m |= M_LEAD | M_CALLED;         /* a call's target beyond the anchor that another path read: it starts a block (not a delay slot) */

		if (cut && trap_ok && (r->flags & R_TRAP) && !(m & M_LEAD) && cur != KGENOME_CFG_NONE && o->b[cur].off + o->b[cur].len == roff) {
			keep_term = 1;          /* `call abort; ud2`: the trap is the call's, its block still ends T_NORET */
			trap_ok = 0;
		} else if (cut) {
			cut = trap_ok = 0;
			cur = KGENOME_CFG_NONE;
		}
		/* A block starts at a leader and nowhere else: every path starts at a pushed offset (a leader), the instruction after a block end that falls
		 * through is made one, and the instruction after a call that does not return (above); a call's continuation goes on in its call's block. */
		if (cur == KGENOME_CFG_NONE || (m & M_LEAD)) {
			if (!grow(c, (void **)&o->b, &o->cap_b_, o->n_b + 1u, sizeof *o->b))
				return;
			if (!grow(c, (void **)&c->bt, &c->cap_bt, o->n_b + 1u, sizeof *c->bt))
				return;
			cur = o->n_b++;
			*ix_at(c, k, roff) = cur;     /* the index names blocks from here on (blk_start); the records are read through REC */
			c->bt[cur] = KGENOME_BROKEN;
			b = &o->b[cur];
			memset(b, 0, sizeof *b);
			b->off = roff;
			b->succ[0] = b->succ[1] = KGENOME_CFG_NONE;
			b->fn = KGENOME_CFG_NONE;       /* no owner until the walk's derivation (kgenome_fntab_blocks_own) */
			b->call_first = o->n_call;
			b->flags = (uint8_t)(((m & M_SEED) ? KGENOME_CFG_OBJ_B_SEED : 0u) | ((m & M_CALLED) ? KGENOME_CFG_OBJ_B_CALLED : 0u) |
					     ((m & M_BRANCHED) ? KGENOME_CFG_OBJ_B_BRANCHED : 0u) | ((REC(c, i - r->back)->fx & X_RET) ? 0u : KGENOME_CFG_OBJ_B_NORET) |
					     ((r->fx & X_ASSUMED) ? KGENOME_CFG_OBJ_B_ASSUMED : 0u) | ((m & M_POINTED) ? KGENOME_CFG_OBJ_B_POINTED : 0u) |
					     ((m & M_SWITCHED) ? KGENOME_CFG_OBJ_B_SWITCHED : 0u));
			sp_open = 1;
		}
		b = &o->b[cur];
		b->len += r->len;
		b->n_insn++;
		if (r->flags & R_FRESH)
			b->flags |= KGENOME_CFG_OBJ_B_FRESH;
		if (sp_open && (r->flags & (R_SPUP | R_SPDOWN))) {
			if ((r->flags & (R_SPUP | R_SPDOWN)) == R_SPUP)
				b->bits |= KGENOME_CFG_OBJ_K_FREES;
			sp_open = 0;
		}
		if ((r->flags & R_FLOW) && !keep_term) {
			b->term = r->term;
			c->bt[cur] = r->target;
		}
		/* the path stopped right after it: a block that would fall on stops (T_STOP); a conditional branch or exit keeps its term and its taken edge, and
		 * its fall-through is NONE (T1T-4, fixed 2026-11-30: a COND last in an extent became T_STOP and lost succ[0]) */
		if (r->stop && !keep_term) {
			if (b->term != KGENOME_CFG_OBJ_T_COND && b->term != KGENOME_CFG_OBJ_T_COND_EXIT)
				b->term = KGENOME_CFG_OBJ_T_STOP;
			b->stop = r->stop;
		}
		if ((REC(c, i - r->back)->fx & X_DEAD) && !(i + 1u < c->n_r && REC(c, i + 1u)->back == r->back + 1u))
			cut = trap_ok = 1;      /* the last delay slot of a call that does not return (or the call itself) */
		if (r->flags & R_CALL) {
			struct kgenome_cfg_obj_call *k2;

			if (!grow(c, (void **)&o->call, &o->cap_call_, o->n_call + 1u, sizeof *o->call))
				return;
			k2 = &o->call[o->n_call++];
			memset(k2, 0, sizeof *k2);
			k2->at = roff;
			k2->target = r->target;
			k2->blk = cur;
			k2->flags = (uint8_t)(((r->flags & R_INDIRECT) ? KGENOME_CFG_OBJ_C_INDIRECT : 0u) | ((r->flags & R_LINKED) ? KGENOME_CFG_OBJ_C_LINKED : 0u) |
					      ((r->fx & X_DEAD) ? KGENOME_CFG_OBJ_C_NORET : 0u));
			b->n_call++;
		}
	}
	/* the successors, once every block is known */
	for (i = 0; i < o->n_b; i++) {
		struct kgenome_cfg_obj_block *b = &o->b[i];
		const uint8_t t = b->term;

		b->bits |= KGENOME_CFG_OBJ_K_DECODED;   /* read to its end, its terminator fixed and its successors set here: the CFG is attached */
		if (t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_JUMP)
			b->succ[0] = c->bt[i] == KGENOME_BROKEN ? KGENOME_CFG_NONE : blk_start(c, c->bt[i]);
		if ((t == KGENOME_CFG_OBJ_T_FALL || t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_COND_EXIT) && !b->stop)
			b->succ[1] = blk_start(c, b->off + b->len);
		if (t == KGENOME_CFG_OBJ_T_SWITCH && c->bt[i] < c->n_swj) {
			const struct swj *w = &c->swj[c->bt[i]];
			uint32_t j;

			b->sw_first = o->n_sw;
			for (j = 0; j < w->n; j++) {
				const uint32_t tb = blk_start(c, c->swt[w->first + j]);

				if (tb == KGENOME_CFG_NONE)
					continue;               /* a target the descent could not read (inside another instruction): its LOOSE entry says so */
				if (!grow(c, (void **)&o->sw, &o->cap_sw_, o->n_sw + 1u, sizeof *o->sw))
					return;
				o->sw[o->n_sw++] = tb;
				b->n_sw++;
			}
		}
	}
	for (i = 0; i < o->n_call; i++)
		o->call[i].tgt_blk = o->call[i].target == KGENOME_BROKEN ? KGENOME_CFG_NONE : blk_start(c, o->call[i].target);
}

/* The seeds by offset: an LSD radix sort of 11 bits a pass over the bits the offsets use (2026-11-30, perf idea 4: the qsort of the data-word seeds was 1% of a
 * walk). Seeds of one offset may come out in any order: entries() ORs their bits. 0 when the scratch is refused (the caller sorts with qsort). */
static int seed_radix(struct ctx *c, struct kgenome_cfg_obj_seed *sd, uint32_t n)
{
	struct kgenome_cfg_obj_seed *t, *a = sd, *b;
	uint64_t hi = 0;
	uint32_t i, *cnt;
	unsigned sh;

	for (i = 0; i < n; i++)
		hi |= sd[i].off;
	if (n < 256u || kgenome_cfg_over(c->rq->budget, c->held + (uint64_t)n * sizeof *t + 2048u * sizeof *cnt))
		return 0;
	t = kgenome_cfg_alloc(&c->rq->mem, (size_t)n * sizeof *t);
	cnt = t ? kgenome_cfg_alloc(&c->rq->mem, 2048u * sizeof *cnt) : NULL;
	if (!cnt) {
		if (t)
			kgenome_cfg_release(&c->rq->mem, t, (size_t)n * sizeof *t);
		return 0;
	}
	b = t;
	for (sh = 0; sh < 64u && (hi >> sh); sh += 11u) {
		uint32_t sum = 0;

		memset(cnt, 0, 2048u * sizeof *cnt);
		for (i = 0; i < n; i++)
			cnt[(a[i].off >> sh) & 0x7ffu]++;
		for (i = 0; i < 2048u; i++) {
			const uint32_t k = cnt[i];

			cnt[i] = sum;
			sum += k;
		}
		for (i = 0; i < n; i++)
			b[cnt[(a[i].off >> sh) & 0x7ffu]++] = a[i];
		a = b;
		b = a == t ? sd : t;
	}
	if (a != sd)
		memcpy(sd, a, (size_t)n * sizeof *sd);
	kgenome_cfg_release(&c->rq->mem, cnt, 2048u * sizeof *cnt);
	kgenome_cfg_release(&c->rq->mem, t, (size_t)n * sizeof *t);
	return 1;
}

static int bad_cmp(const void *a, const void *b)
{
	const uint32_t x = ((const struct badw *)a)->mp, y = ((const struct badw *)b)->mp;

	return x < y ? -1 : x > y;
}

/* Why the M_BAD place `mp` was refused when room_for refused it (c->bad sorted by entries()), else 0: it decodes as nothing. */
static uint8_t bad_why(const struct ctx *c, uint32_t mp)
{
	uint32_t lo = 0, hi = c->n_bad;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;

		if (c->bad[mid].mp < mp)
			lo = mid + 1u;
		else
			hi = mid;
	}
	return lo < c->n_bad && c->bad[lo].mp == mp ? c->bad[lo].why : 0u;
}

/* The seeds as the layer answered them: one entry per offset, its block or the reason it has none. */
static void entries(struct ctx *c, struct kgenome_cfg_obj_seed *sd, uint32_t n)
{
	struct kgenome_cfg_obj *o = c->out;
	uint32_t i;
	uint8_t why;

	if (c->n_bad > 1u)
		qsort(c->bad, c->n_bad, sizeof *c->bad, bad_cmp);      /* (a place is marked M_BAD once: no two entries share `mp`) */

	if (!seed_radix(c, sd, n))
		qsort(sd, n, sizeof *sd, seed_cmp);
	for (i = 0; i < n; i++) {
		struct kgenome_cfg_obj_entry *e;
		int k;

		if (o->n_e && o->e[o->n_e - 1u].off == sd[i].off) {
			o->e[o->n_e - 1u].src |= sd[i].src;
			continue;
		}
		if (!grow(c, (void **)&o->e, &o->cap_e_, o->n_e + 1u, sizeof *o->e))
			return;
		e = &o->e[o->n_e++];
		memset(e, 0, sizeof *e);
		e->off = sd[i].off;
		e->src = sd[i].src;
		e->blk = blk_start(c, sd[i].off);
		if (e->blk != KGENOME_CFG_NONE)
			continue;
		k = ext_of(c, sd[i].off);
		if ((why = kgenome_cfg_isa_place(c->isa, sd[i].off)) != KGENOME_CFG_OBJ_W_NONE)
			e->why = why;   /* refused by push: off the ISA's alignment, or the other instruction set */
		else if (k < 0)
			e->why = KGENOME_CFG_OBJ_W_OUTSIDE;
		else if ((*map_at(c, k, sd[i].off) & M_STATE) == M_BODY)
			e->why = KGENOME_CFG_OBJ_W_OVERLAP;
		else if ((*map_at(c, k, sd[i].off) & M_STATE) == M_BAD && (why = bad_why(c, (uint32_t)(c->ext[k].map + (sd[i].off - c->ext[k].off)))))
			e->why = why;   /* the seed's own instruction ran past the extent or over another path's (T1T-2, fixed 2026-11-30: it read UNDECODABLE) */
		else if (c->over)
			e->why = KGENOME_CFG_OBJ_W_BUDGET;
		else
			e->why = KGENOME_CFG_OBJ_W_UNDECODABLE;
	}
}

void kgenome_cfg_obj_free(struct kgenome_cfg_obj *g, const struct kgenome_cfg_mem *mem)
{
	if (!g)
		return;
	if (g->b)
		kgenome_cfg_release(mem, g->b, (size_t)g->cap_b_ * sizeof *g->b);
	if (g->call)
		kgenome_cfg_release(mem, g->call, (size_t)g->cap_call_ * sizeof *g->call);
	if (g->e)
		kgenome_cfg_release(mem, g->e, (size_t)g->cap_e_ * sizeof *g->e);
	if (g->loose)
		kgenome_cfg_release(mem, g->loose, (size_t)g->cap_loose_ * sizeof *g->loose);
	if (g->sw)
		kgenome_cfg_release(mem, g->sw, (size_t)g->cap_sw_ * sizeof *g->sw);
	memset(g, 0, sizeof *g);
}

/* The extents, sorted, clipped to the object, and their place in the map; the map and its index. 0: refused (`over` / `nomem`). */
static int extents(struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	uint64_t total = 0;
	uint32_t i;

	if (!grow(c, (void **)&c->ext, &c->cap_ext, req->n_ext + 1u, sizeof *c->ext))
		return 0;
	for (i = 0; i < req->n_ext; i++) {
		uint64_t off = req->ext[i].off, len = req->ext[i].len;

		if (off >= req->sp->size || !len)
			continue;
		if (len > req->sp->size - off)
			len = req->sp->size - off;
		c->ext[c->n_ext].off = off;
		c->ext[c->n_ext].len = len;
		c->n_ext++;
	}
	qsort(c->ext, c->n_ext, sizeof *c->ext, ext_cmp);
	/* overlapping and touching extents are ONE run of bytes: merged, so a path that runs from one into the other is read on (T1T-6, fixed 2026-11-30: the later one
	 * was cut to start where the earlier ended, and run(), which keeps the extent it started in, stopped OUTSIDE at the cut) */
	if (c->n_ext) {
		uint32_t n = 1;

		for (i = 1; i < c->n_ext; i++) {
			struct ext *p = &c->ext[n - 1u];

			if (c->ext[i].off <= p->off + p->len) {
				if (c->ext[i].off + c->ext[i].len > p->off + p->len)
					p->len = c->ext[i].off + c->ext[i].len - p->off;
				continue;
			}
			c->ext[n++] = c->ext[i];
		}
		c->n_ext = n;
	}
	for (i = 0; i < c->n_ext; i++) {
		c->ext[i].map = total;
		total += c->ext[i].len;
	}
	c->max_insn = req->max_insn ? req->max_insn : total;
	if (total > UINT32_MAX || c->n_ext > EXT_MAX) {
		c->over = 1;            /* (a record holds its place in the map in 32 bits and its extent in 16: a larger request is refused, said) */
		return 0;
	}
	/* the map's directory (cfg_private.h kgenome_cfg_pdir: a pointer a block of 4096 pages of PG_N places); the pages and their blocks are made as the
	 * descent asks for their places (page_of) */
	c->map_n = total;
	if (!total)
		return 1;
	if (kgenome_cfg_over(req->budget, c->held + ((total + PG_N - 1u) >> PG_BITS >> KGENOME_CFG_PDIR_BITS) * sizeof(void *) + sizeof(void *))) {
		c->over = 1;
		return 0;
	}
	if (!kgenome_cfg_pdir_init(&c->dir, (total + PG_N - 1u) >> PG_BITS, &req->mem)) {
		c->nomem = 1;
		return 0;
	}
	c->held += c->dir.bytes;
	return 1;
}

/* Step (1): read until nothing is left (a path, then the R it gave handed back). */
static void read_all(struct ctx *c)
{
	while (c->n_wl && !c->nomem && !(c->over && c->out->n_insn >= c->max_insn)) {
		const struct wl w = c->wl[--c->n_wl];

		run(c, &w);
		drain(c);
	}
}

/* Steps (1) and (2): read everything, then prove what the unanswered calls come to (the proof reads nothing), until no call is unanswered. */
static void descend(struct ctx *c)
{
	uint32_t i;

	for (;;) {
		read_all(c);
		if (c->nomem || (c->over && c->out->n_insn >= c->max_insn) || !c->n_wait)
			break;
		resolve(c);
	}
	/* the work bound or memory stopped the descent with calls unanswered: they stay unlabelled (assumed to return) */
	for (i = 0; i < c->n_r && c->n_wait; i++)
		if (REC(c, i)->fx & X_WAIT) {
			REC(c, i)->fx &= (uint8_t)~X_WAIT;
			c->n_wait--;
		}
}

/* THE ANCHOR SEARCH (cfg.h, THE LIBRARY ANCHOR): the start routine's call closure, depth by depth (a depth's callees are deferred and entered as the next
 * depth), then the anchor, then what was deferred below it. Measured design: exp/mw.c run_new (A3), whose numbers the tier-1 report quotes. */
static void anchor_find(struct ctx *c, const struct kgenome_cfg_obj_anchor *a)
{
	uint32_t d, d0 = 0, d1, i;
	uint64_t best = a->root;
	int k;

	c->out->anchor = KGENOME_BROKEN;
	if ((k = ext_of(c, a->root)) < 0)
		return;
	c->phase1 = 1;
	(void)push(c, a->root, KGENOME_BROKEN, M_CALLED);
	for (d = 0;; d++) {
		read_all(c);
		d1 = c->n_def;
		if (d == KGENOME_CFG_OBJ_ANCHOR_DEPTH)
			break;
		for (i = d0; i < d1; i++)
			(void)push(c, c->def[i], KGENOME_BROKEN, M_CALLED);
		d0 = d1;
	}
	c->phase1 = 0;
	/* the lowest call target of the closure above the entry point whose own path read more than two instructions or a call */
	for (i = 0; i < c->n_p1; i++) {
		const uint64_t f = c->p1[i].at;

		if (f > a->floor && f < best && (c->p1[i].n > 2u || c->p1[i].calls) && (k = ext_of(c, f)) >= 0 && (*map_at(c, k, f) & M_CALLED))
			best = f;
	}
	if (a->main == KGENOME_BROKEN || best <= a->main) {
		c->out->anchor_invalid = 1;     /* the library is not above main here: nothing is skipped */
	} else {
		c->out->anchor = best;
		c->limit = best;
	}
	c->out->n_deferred = (c->n_def - d0) + c->n_def2;
	for (i = d0; i < c->n_def; i++)
		(void)push(c, c->def[i], KGENOME_BROKEN, M_CALLED);
	for (i = 0; i < c->n_def2; i++)
		pointer_to(c, c->def2[i], KGENOME_BROKEN);
}

enum kgenome_status kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out)
{
	struct ctx c;
	struct kgenome_cfg_obj_seed *sd = NULL;
	uint32_t i;

	if (!out)
		return KGENOME_BAD_INPUT;
	memset(out, 0, sizeof *out);
	if (!req || !req->sp || !req->sp->base || (req->n_ext && !req->ext) || (req->n_seed && !req->seed))
		return out->status = KGENOME_BAD_INPUT;
	memset(&c, 0, sizeof c);
	c.ie_free = NIL;
	c.rq = req;
	c.self = &c;
	c.out = out;
	c.isa = kgenome_cfg_isa_of(req->sp->arch);
	if (!c.isa)
		return out->status = KGENOME_UNSUPPORTED;
	c.sp = *req->sp;
	c.code_be = req->sp->be && !req->sp->code_le;
	c.wide = kgenome_cfg_wide(req->sp->arch);
	c.limit = UINT64_MAX;
	out->anchor = KGENOME_BROKEN;
	if (req->sp->held) {
		c.sp.held = held_counted;
		c.sp.held_priv = &c;
	}
	if (!extents(&c, req))
		goto done;
	/* (1) the descent: the seeds first, then every place the flow names */
	if (req->n_seed) {
		if (kgenome_cfg_over(req->budget, c.held + (uint64_t)req->n_seed * sizeof *sd)) {
			c.over = 1;
			goto done;
		}
		sd = kgenome_cfg_alloc(&req->mem, (size_t)req->n_seed * sizeof *sd);
		if (!sd) {
			c.nomem = 1;
			goto done;
		}
		memcpy(sd, req->seed, (size_t)req->n_seed * sizeof *sd);
		c.held += (uint64_t)req->n_seed * sizeof *sd;
	}
	if (req->anchor.root != KGENOME_BROKEN && req->anchor.root)
		anchor_find(&c, &req->anchor);
	for (i = 0; i < req->n_seed; i++) {
		const int k = ext_of(&c, sd[i].off);

		if (k >= 0 && (*map_at(&c, k, sd[i].off) & M_STATE) != M_BODY)
			*map_at(&c, k, sd[i].off) |= M_SEED;
		(void)push(&c, sd[i].off, KGENOME_BROKEN, 0);
	}
	descend(&c);
	/* THE DESCENT'S QUEUES GO BACK BEFORE THE BLOCKS ARE BUILT: nothing after it reads them, and a descent the ledger cut has used the room
	 * the blocks of what it read now need - held to the end, they were the reason a cut walk came back with its instructions and 0 blocks
	 * (ADV-F1a at a limit of a quarter of the roomy peak, once the peak itself fell with in-place growth, MEM-1) */
	if (c.wl) {
		kgenome_cfg_release(&req->mem, c.wl, (size_t)c.cap_wl * sizeof *c.wl);
		c.held -= (uint64_t)c.cap_wl * sizeof *c.wl;
		c.wl = NULL;
		c.n_wl = c.cap_wl = 0;
	}
	if (c.q) {
		kgenome_cfg_release(&req->mem, c.q, (size_t)c.cap_q * sizeof *c.q);
		c.held -= (uint64_t)c.cap_q * sizeof *c.q;
		c.q = NULL;
		c.n_q = c.cap_q = 0;
	}
	/* (3) the blocks, the calls, the successors, the entries */
	if (!c.nomem)
		blocks(&c);
	if (!c.nomem && sd)
		entries(&c, sd, req->n_seed);
done:
	if (sd)
		kgenome_cfg_release(&req->mem, sd, (size_t)req->n_seed * sizeof *sd);
	if (c.dir.blk) {
		uint64_t p;

		for (p = kgenome_cfg_pdir_next(&c.dir, 0); p < c.dir.n_pages; p = kgenome_cfg_pdir_next(&c.dir, p + 1u))
			kgenome_cfg_release(&req->mem, kgenome_cfg_pdir_get(&c.dir, p),
					    sizeof(struct pg) + (size_t)pg_places(&c, p) * (sizeof(uint32_t) + 1u));
		kgenome_cfg_pdir_free(&c.dir, &req->mem);
	}
	for (i = 0; i < c.n_rc; i++)
		if (c.rc[i])
			kgenome_cfg_release(&req->mem, c.rc[i], (size_t)(i ? REC_CHUNK : c.cap_r0) * sizeof *c.rc[i]);
	if (c.rc)
		kgenome_cfg_release(&req->mem, c.rc, (size_t)c.cap_rc * sizeof *c.rc);
	if (c.wl)
		kgenome_cfg_release(&req->mem, c.wl, (size_t)c.cap_wl * sizeof *c.wl);
	if (c.ie)
		kgenome_cfg_release(&req->mem, c.ie, (size_t)c.cap_ie * sizeof *c.ie);
	if (c.q)
		kgenome_cfg_release(&req->mem, c.q, (size_t)c.cap_q * sizeof *c.q);
	if (c.ext)
		kgenome_cfg_release(&req->mem, c.ext, (size_t)c.cap_ext * sizeof *c.ext);
	if (c.bt)
		kgenome_cfg_release(&req->mem, c.bt, (size_t)c.cap_bt * sizeof *c.bt);
	if (c.def)
		kgenome_cfg_release(&req->mem, c.def, (size_t)c.cap_def * sizeof *c.def);
	if (c.def2)
		kgenome_cfg_release(&req->mem, c.def2, (size_t)c.cap_def2 * sizeof *c.def2);
	if (c.late)
		kgenome_cfg_release(&req->mem, c.late, (size_t)c.cap_late * sizeof *c.late);
	if (c.p1)
		kgenome_cfg_release(&req->mem, c.p1, (size_t)c.cap_p1 * sizeof *c.p1);
	if (c.pin)
		kgenome_cfg_release(&req->mem, c.pin, (size_t)c.cap_pin * sizeof *c.pin);
	if (c.swj)
		kgenome_cfg_release(&req->mem, c.swj, (size_t)c.cap_swj * sizeof *c.swj);
	if (c.swt)
		kgenome_cfg_release(&req->mem, c.swt, (size_t)c.cap_swt * sizeof *c.swt);
	if (c.bad)
		kgenome_cfg_release(&req->mem, c.bad, (size_t)c.cap_bad * sizeof *c.bad);
	if (c.nomem) {
		kgenome_cfg_obj_free(out, &req->mem);
		return out->status = KGENOME_NOMEM;
	}
	out->status = c.over ? KGENOME_OVER_BUDGET : KGENOME_OK;
	return out->status;
}
