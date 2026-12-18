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
#include "regions.h"
#include <kofdebug.h>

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

/* A RECORD IS A RUN, NOT AN INSTRUCTION (2026-12-10, memory; measured on aarch64 gdb: 1,447,876 instructions, of which 206,548 end a block and 118,954 are calls, and the
 * record was 24 bytes each, 34.7 of the walk's 51.4 MB peak). A run is the instructions one path read in a row up to and including the first that has a fact of its own
 * (a flow instruction, a call, a trap, one that moves the stack pointer, one the space's `held` answered); the ones before it are PLAIN: decoded here, no flow, no call,
 * no trap, no stack move. Every place of a run has the same R (a plain instruction runs into the next, so R at one is R at the terminal), so the proof, the edges that wait
 * on a place and the hand-back of R work on the run: `mp` is where it starts, `tp` where its LAST instruction (the terminal: the only one with facts) starts, `len` is that
 * instruction's. What the plain places need in blocks() is implicit: PLAIN_FLAGS, and their length from the map (the bytes after the start are M_BODY).
 * THE ONE FORCED R: the proof ASSUMES a callee returns (assume), setting R at the callee's entry without it following from the next instruction, so a place that a waiting
 * call names is made a run of its own (presplit) before the proof: the entry alone, then the rest. Nothing else sets R at a place that is not a terminal.
 * An ISA with delay slots (MIPS, SPARC) has a record per instruction (every instruction is a terminal: `collapse` 0), as before. */
/* KNOWN DEFECT AUD-REC-TARGET (2026-12-10, R) [sev L]: `target` is 8 bytes of every record and only a direct branch, a call or a switch has one (else KGENOME_BROKEN).
 * Trigger: any walk. Effect: three runs in four hold a constant. Reproducer: engram2 + sym2.sh (scratch). Fix: targets in a side table keyed by the record, or a 32-bit offset (the extents keep the map under 4 GiB, as `mp` does). */
struct rec {
	uint64_t target;        /* a direct branch's or call's target (file offset); for T_SWITCH the index of its table (ctx.swj); else KGENOME_BROKEN (of the terminal) */
	uint32_t mp;            /* where the run starts in the byte map */
	uint32_t tp;            /* where its terminal instruction starts in the byte map (= mp for a run of one) */
	uint32_t in;            /* the first edge (struct ie) that names a place of the run: a branch to it, a call waiting on it; NIL */
	uint8_t  len;           /* the terminal's length */
	uint8_t  flags;         /* R_* (the terminal's) */
	uint8_t  term;          /* enum kgenome_cfg_obj_term, for R_FLOW */
	uint8_t  stop;          /* enum kgenome_cfg_obj_why: the path stopped right after the terminal */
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

/* A path to read: a worklist entry (prev NIL), or a RESUMED one (an open descent's, kgenome_cfg_obj_open: `prev` the record its path read last before it was
 * paused at `off`, not a leader). Kept apart from the worklist (ctx.rs): the paused paths are a few, and a worklist entry stays 16 bytes. */
struct wpath {
	uint64_t off, from;
	uint32_t prev;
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

#define REFUSED_N 4096u         /* a power of two (REFUSED_SH is its shift from 64): a miss only decodes the place once more, the answer is the same */
#define REFUSED_SH 52u
struct ctx {
	const struct kgenome_cfg_obj_req *rq;   /* the request of the call in progress (NULL between the steps of an open descent: it is not read then) */
	struct kgenome_cfg_mem mem;     /* the caller's allocator (the request's; kept, because an open descent is given back after its request is gone) */
	int live;               /* an open descent (kgenome_cfg_obj_open / _more): a path the bound or `stop` ends is paused, not stopped; the waiting calls stay waiting */
	int paused;             /* the work bound paused it (live): read_all reads no further until a finish raises the bound */
	unsigned want_read;     /* every Q_* a step of this descent read with (what a finish's replay must add: kgenome_cfg_obj_resumable) */
	struct kgenome_cfg_obj_seed *sd;        /* the seeds of the last step (entries() answers the finish's) */
	uint32_t n_sd;
	uint64_t ext_sum;       /* the extents' bytes (a request with no max_insn: the bound) */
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
	struct pg_slab *slabs;  /* the blocks the pages are cut from (page_of), newest first; given back whole at the end of the build */
	uint8_t *slab_at;       /* where the next page starts in the newest slab */
	size_t slab_left;       /* what is left of it */
	size_t slab_next;       /* the size of the next slab (it doubles, to PG_SLAB_MAX) */
	struct ctx *self;       /* this context, writable: a reader that asks a place makes its page (page_of) */
	uint8_t spare_m;
	uint32_t spare_ix;
	uint64_t map_n;
	/* THE INDEX HAS ONE WORD PER PLACE AN INSTRUCTION CAN START ON (the ISA's alignment: 4 on ARM, AArch64, PPC and MIPS, 1 on x86): `ix_sh` is its log2, `ix_mask`
	 * the low bits of a place that is none. extents() makes every extent's map base agree with its file offset modulo the alignment, so a place is aligned in the map
	 * exactly when its offset is (kgenome_cfg_isa_place refuses the others before they are entered). 0 / 0 = a word for every place. */
	unsigned ix_sh;
	uint32_t ix_mask;
	int collapse;           /* a run of plain instructions is one record (no delay slots: the ISA's row); 0: every instruction is a record */
	int sp_all;             /* the ISA's stack-pointer class is UNKNOWN for every instruction (cfg_isa_sp: all but x86): both R_SP* bits, so no instruction is notable for it */
	struct rec **rc;        /* the records, REC_CHUNK a chunk, in the order read (REC); the first chunk holds cap_r0 (it grows up to REC_CHUNK) */
	uint32_t n_r, n_rc, cap_rc, cap_r0;
	struct wl *wl;
	struct wpath *rs;               /* the paths an open descent paused (wl_back), read first by the finish */
	uint32_t n_rs, cap_rs;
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
	/* THE MAP'S LIBRARY GATE (cfg.h, `regions`): `lib_gate` 1 when the request's map holds a STATICLIB run; a target inside one is refused by push() like a target above the
	 * anchor (the same refusal, the one notion of "a library's code is not entered"). `lib_open` 1 only while the entry routine is read (lib_probe): the one case where a
	 * library's bytes are read, because the program's `main` is a pointer that routine hands to the library's start function. The answer for the last two offsets asked
	 * (a run of the map is long): `win` keeps the last answer (kgenome_regions_peek). */
	int lib_gate, lib_open;
	struct kgenome_regions_win win;
	uint64_t *def, *def2;   /* deferred callees, deferred code pointers */
	uint32_t n_def, cap_def, n_def2, cap_def2;
	struct p1 *p1;
	uint32_t n_p1, cap_p1;
	uint64_t refused[REFUSED_N];    /* places a path decoded and the budget would not give a record for (direct-mapped, the place + 1; 0 empty): see run(). Inside the call, 32 KiB, so the allowance is not asked for it */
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

/* Where the run starts, and where its terminal instruction does (the one with facts: its branch, its call, its end). */
static inline uint64_t rec_off(const struct ctx *c, const struct rec *r)
{
	return c->ext[r->ext].off + (r->mp - c->ext[r->ext].map);
}

static inline uint64_t rec_toff(const struct ctx *c, const struct rec *r)
{
	return c->ext[r->ext].off + (r->tp - c->ext[r->ext].map);
}

/* What a plain instruction of a run has in `flags`: decoded here, and (all but x86) the stack-pointer class UNKNOWN, which is both bits. */
static inline uint8_t plain_flags(const struct ctx *c)
{
	return (uint8_t)(R_FRESH | (c->sp_all ? (R_SPUP | R_SPDOWN) : 0u));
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
	if (*v && (!c->mem.alloc || c->mem.resize)) {
		const uint64_t more = (uint64_t)(nc - *cap) * each;

		if (kgenome_cfg_over(c->rq->budget, c->held + more)) {
			c->over = 1;
			return 0;
		}
		nv = c->mem.alloc ? c->mem.resize(c->mem.user, *v, (size_t)*cap * each, (size_t)nc * each) : realloc(*v, (size_t)nc * each);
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
	nv = kgenome_cfg_alloc(&c->mem, (size_t)nc * each);
	if (!nv) {
		c->nomem = 1;
		return 0;
	}
	if (*v) {
		memcpy(nv, *v, (size_t)*cap * each);
		kgenome_cfg_release(&c->mem, *v, (size_t)*cap * each);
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

/* The index words of page `p` (one per place an instruction can start on) and the bytes its allocation holds: the header, the words, then the map bytes. */
static uint32_t pg_ix_n(const struct ctx *c, uint64_t p)
{
	return (pg_places(c, p) + c->ix_mask) >> c->ix_sh;
}

static uint64_t pg_bytes(const struct ctx *c, uint64_t p)
{
	return sizeof(struct pg) + (uint64_t)pg_ix_n(c, p) * sizeof(uint32_t) + pg_places(c, p);
}

/* PAGES ARE CUT FROM SLABS, NOT MALLOC'D ONE BY ONE (2026-12-13). A page is 8 KB on a fixed-width ISA and 20 KB on x86; thousands of them, freed together at the
 * end of the build among the blocks that outlive it, left the C library a heap full of small holes that it keeps (gdb aarch64, retained after the scan: 41.5 MB,
 * 29.7 MB after malloc_trim; the pages are 13.2 MB at the walk's peak). A slab is one block through the caller's allocator, large enough to be a mapping there, and
 * goes back whole. The first slab is one page, so an object that makes one page pays for one (the 4 GiB extent with one instruction, t_budget); each next one is
 * double the last, to PG_SLAB_MAX, and what a slab holds but no page uses is charged: at most PG_SLAB_MAX per object. Measured (gdb aarch64, retained after the scan):
 * 51.2 MB with a malloc a page, 31.6 MB with these slabs and the walk's large blocks mapped (diag_wrapper_walk.c), the same at a slab of 64 KiB, 128 KiB or 256 KiB.
 * The slack is not free: a budget-cut object (mshtml.dll, OVER_BUDGET both ways) reads 2767812 instructions at a slab of 16 KiB and 2423314 at 64 KiB or more,
 * because which table the ledger refuses first moves with what is already charged. */
#define PG_SLAB_MAX ((size_t)65536u)

struct pg_slab {
	struct pg_slab *next;
	size_t bytes;           /* of the whole block, this header included (what is given back); 16 bytes, so the first page starts 8-aligned */
};

/* The page of map place `mo`, made on the first ask and charged to the allowance; NULL when refused (`over`) or not made (`nomem`). A reader that asks a
 * place makes its page like a writer does: through `self`, the context kgenome_cfg_obj owns. The slow path of map_at / ix_at, out of line: a place on
 * a page already made is the inline lookup (measured: the page lookup in a call per place cost 7-12% of a whole scan, corp300 / capped). */
/* KNOWN DEFECT AUD-IX-SPARSE (2026-12-10, M) [sev M]: on an ISA that starts instructions on any byte (x86, x86-64: align 1) a page still holds a 4-byte index word for EVERY place and only one place in four or five starts an instruction. Fixed 2026-12-10 for the fixed-width ISAs (word per aligned place: ix_sh).
 * Trigger: any x86 / x86-64 walk. Effect: about 3 of the 5 bytes a place costs are words nobody reads (aarch64 gdb: the same layout held 34.7 MB in pages, 21 MB of it words; the fix took the walk's heap peak from 106.8 to 84.0 MB there, x86 unchanged; the run-collapse of 2026-12-11 does not touch the pages: they are 13.2 MB of the 27.13 MB walk peak on gdb).
 * Reproducer: ~/kfn kofscanner --no-cache under heaptrack (scratch). Fix: a hash or a rank on the `starts` bitmap for align 1, measured for the time it costs on the hot path (page lookup 7-12% when it was a call). */
static __attribute__((noinline)) struct pg *page_of(const struct ctx *cc, uint64_t mo)
{
	struct ctx *c = cc->self;
	const uint64_t p = mo >> PG_BITS;
	const uint32_t n = pg_places(c, p);
	const uint64_t bytes = pg_bytes(c, p), more = kgenome_cfg_pdir_cost(&c->dir, p);
	const size_t need = (size_t)((bytes + 7u) & ~(uint64_t)7u);
	struct pg *g = kgenome_cfg_pdir_get(&c->dir, p);
	void **slot;
	uint64_t slab_cost = 0;

	if (g)
		return g;
	if (c->slab_left < need) {
		/* a new slab: the doubled size when the allowance has it, else just this page (what the page cost before slabs) */
		size_t sz = c->slab_next > need ? c->slab_next : need;
		struct pg_slab *sb;

		if (kgenome_cfg_over(c->rq->budget, c->held + sizeof *sb + sz + more))
			sz = need;
		if (kgenome_cfg_over(c->rq->budget, c->held + sizeof *sb + sz + more)) {
			c->over = 1;
			return NULL;
		}
		if (!(slot = kgenome_cfg_pdir_slot(&c->dir, p, &c->mem)) || !(sb = kgenome_cfg_alloc(&c->mem, sizeof *sb + sz))) {
			if (slot)
				c->held += more;        /* a block made stays the directory's (dir.bytes), given back with it */
			c->nomem = 1;
			return NULL;
		}
		sb->next = c->slabs;
		sb->bytes = sizeof *sb + sz;
		c->slabs = sb;
		c->slab_at = (uint8_t *)(sb + 1);
		c->slab_left = sz;
		c->slab_next = sz < PG_SLAB_MAX ? sz * 2u : PG_SLAB_MAX;
		slab_cost = sizeof *sb + sz;
	} else if (kgenome_cfg_over(c->rq->budget, c->held + more)) {
		c->over = 1;    /* (a page of the slab in hand costs the allowance nothing more; its directory block may) */
		return NULL;
	} else if (!(slot = kgenome_cfg_pdir_slot(&c->dir, p, &c->mem))) {
		c->nomem = 1;
		return NULL;
	}
	g = (struct pg *)(void *)c->slab_at;
	c->slab_at += need;
	c->slab_left -= need;
	c->held += slab_cost + more;
	g->m = (uint8_t *)(g->x + pg_ix_n(c, p));
	memset(g->m, 0, n);
	memset(g->x, 0xff, (size_t)pg_ix_n(c, p) * sizeof(uint32_t));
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

	/* a place no instruction starts on has no word (push() refuses it, run() stops on it): it answers the spare, as a place the allowance refused does */
	if (__builtin_expect((mo & c->ix_mask) == 0, 1) && (__builtin_expect(e != NULL, 1) || (e = page_of(c, mo)) != NULL))
		return e->x + ((mo & (PG_N - 1u)) >> c->ix_sh);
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
	*x = rec_toff(c, REC(c, j)) + REC(c, j)->len;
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

/* Does the request's map hold `off` as STATICLIB (cfg.h, `regions`)? Asked once per place the flow names; the last run is kept (regions.h, kgenome_regions_peek). */
static int in_lib(struct ctx *c, uint64_t off)
{
	return kgenome_regions_peek(c->rq->regions, &c->win, off) == KGENOME_REG_STATICLIB;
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
	if (off != KGENOME_BROKEN && (off >= c->limit || (c->lib_gate && !c->lib_open && in_lib(c, off)))) {
		c->out->n_beyond++;             /* at or above the library anchor, or in a run the map holds as STATICLIB: a deeper analysis's code, not entered (said, not LOOSE) */
		if (off < c->limit)
			c->out->n_staticlib++;  /* (the map's share) */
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
	 * Also on ordinary files (2026-12-17, M): reversing the seed order alone changes the walk graph on 130/190 bz, 322/763 clean, 13/632 wine (/mnt/games/normtest/fix_ep3a/REPORT.md, X1).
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
/* A BRANCH THAT NAMES ITS OWN DELAY SLOT HAS NO TARGET (E19-SLOT-TGT, fixed 2026-12-10: the slot was made a leader, so the branch and its slot were cut apart: [nop; bne] COND, [slot] FALL).
 * The slots follow the branch in the bytes (the record is made before they are read), `delay_slots` of them, each as long as the branch. Execution that lands on a slot runs it and
 * goes on after it, as the fall-through does, so the edge is dropped as an unaligned target is (said as a LOOSE row, W_OVERLAP: the place is inside the branch's own instructions,
 * target BROKEN so blocks() gives succ[0] none), and the branch may return. */
static void branch_to(struct ctx *c, uint32_t i, uint64_t x)
{
	const uint64_t at = rec_toff(c, REC(c, i));
	int k;
	uint32_t j;

	if (c->isa->delay_slots && x > at && x < at + (uint64_t)REC(c, i)->len * (1u + c->isa->delay_slots)) {
		loose(c, at, x, KGENOME_CFG_OBJ_W_OVERLAP);
		REC(c, i)->target = KGENOME_BROKEN;
		set_ret(c, i);
		return;
	}
	k = push(c, x, at, M_BRANCHED);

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

			return j != NIL && rec_toff(c, REC(c, j)) + REC(c, j)->len == x ? j : NIL;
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
		if (k >= 0 && ((i && REC(c, i - 1u)->ext == REC(c, i)->ext && rec_toff(c, REC(c, i - 1u)) + REC(c, i - 1u)->len == rec_off(c, REC(c, i))) ? (p = i - 1u, 1)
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

/* A free record slot, its index in *out. 0 when the table could not grow (`over` / `nomem` say which). */
static int rec_slot(struct ctx *c, uint32_t *out)
{
	if (c->n_r == UINT32_MAX) {
		c->over = 1;
		return 0;
	}
	if (c->n_r < REC_CHUNK) {
		/* the first chunk grows as a table does (64 records first): a small object does not pay for a whole chunk (a 64 KiB scan allowance holds
		 * the walk of a 12-instruction object, diag_graph_bin t_small_allowance); it stops growing at REC_CHUNK, a power of two from 64 */
		if (!c->n_rc) {
			if (!grow(c, (void **)&c->rc, &c->cap_rc, 1u, sizeof *c->rc))
				return 0;
			c->rc[0] = NULL;
			c->n_rc = 1;
		}
		if (!grow(c, (void **)&c->rc[0], &c->cap_r0, c->n_r + 1u, sizeof **c->rc))
			return 0;
	} else if (c->n_r == c->n_rc << REC_SHIFT) {    /* a new chunk: nothing is copied */
		struct rec *ch;

		if (!grow(c, (void **)&c->rc, &c->cap_rc, c->n_rc + 1u, sizeof *c->rc))
			return 0;
		if (kgenome_cfg_over(c->rq->budget, c->held + (uint64_t)REC_CHUNK * sizeof *ch)) {
			c->over = 1;
			return 0;
		}
		if (!(ch = kgenome_cfg_alloc(&c->mem, (size_t)REC_CHUNK * sizeof *ch))) {
			c->nomem = 1;
			return 0;
		}
		c->held += (uint64_t)REC_CHUNK * sizeof *ch;
		c->rc[c->n_rc++] = ch;
	}
	*out = c->n_r++;
	return 1;
}

/* The map for the instruction `in` just read at `m` (its place): it starts there, and its other bytes are inside it. */
static void place_mark(struct ctx *c, int k, const struct kgenome_cell_insn *in, uint8_t *m)
{
	uint32_t j;

	*m = (uint8_t)((*m & ~M_STATE) | M_START);
	if (((c->ext[k].map + (in->at - c->ext[k].off)) & (PG_N - 1u)) + in->len <= PG_N)
		memset(m + 1, M_BODY, in->len - 1u);    /* on one page: its bytes are consecutive */
	else
		for (j = 1; j < in->len; j++)    /* across a page: a place at a time */
			*map_at(c, k, in->at + j) = M_BODY;
}

/* The facts of the instruction just read that every instruction has: decoded here or answered by `held` (and the stack-pointer class where it is the same for all). */
static uint8_t read_flags(struct ctx *c, uint64_t served0)
{
	uint8_t f = c->sp_all ? (uint8_t)(R_SPUP | R_SPDOWN) : 0u;

	if (c->served == served0) {
		f |= R_FRESH;
		c->out->n_fresh++;
	}
	return f;
}

/* A new record (a new run) for `in` at `at` (extent `k`): the map, the index, the edges that waited for the place. NIL when the table could not grow. */
static uint32_t rec_new(struct ctx *c, int k, const struct kgenome_cell_insn *in, uint64_t served0)
{
	uint8_t *m = map_at(c, k, in->at);
	uint32_t *x = ix_at(c, k, in->at);
	struct rec *r;
	uint32_t i;

	if (!rec_slot(c, &i))
		return NIL;
	c->out->n_insn++;
	place_mark(c, k, in, m);
	r = REC(c, i);
	memset(r, 0, sizeof *r);
	r->mp = r->tp = (uint32_t)(c->ext[k].map + (in->at - c->ext[k].off));     /* (extents() keeps the map under 4 GiB) */
	r->ext = (uint16_t)k;
	r->len = in->len;
	r->target = KGENOME_BROKEN;
	r->in = *x;                     /* the branches and calls that named the place before it was read */
	*x = i;
	r->flags = read_flags(c, served0);
	return i;
}

/* The edges at list `l` wait for a place that now belongs to a run: they join the run's list, answered when the run has R (the same moment, a plain instruction runs into the next). */
static void in_merge(struct ctx *c, uint32_t *dst, uint32_t l)
{
	uint32_t e = l;

	if (l == NIL)
		return;
	while (c->ie[e].next != NIL)
		e = c->ie[e].next;
	c->ie[e].next = *dst;
	*dst = l;
}

/* The next instruction of run `i`: `in` at its place becomes the run's terminal (what the run knew of the one before is not kept: a plain instruction has nothing). */
static void rec_more(struct ctx *c, int k, const struct kgenome_cell_insn *in, uint32_t i, uint64_t served0)
{
	uint8_t *m = map_at(c, k, in->at);
	uint32_t *x = ix_at(c, k, in->at);
	struct rec *r;

	c->out->n_insn++;
	place_mark(c, k, in, m);
	r = REC(c, i);
	in_merge(c, &r->in, *x);
	*x = i;
	r->tp = (uint32_t)(c->ext[k].map + (in->at - c->ext[k].off));
	r->len = in->len;
	r->flags = read_flags(c, served0);
}

/* Cut run `j` at the instruction that starts at map place `mp` (after its start, at or before its terminal): the part before it is a NEW record (its index is returned), `j` keeps
 * `mp` on and its terminal, so the `src` of every edge that names j as its branch or call stays right. Called only with nothing queued to hand back (resolve: the descent was
 * drained), so R is settled: the new part has R when j has it. The edges waiting on places before `mp` go with the new part (the target is read from their `src`).
 * NIL when the table could not grow. */
static uint32_t split_front(struct ctx *c, uint32_t j, uint32_t mp)
{
	uint32_t n, y, e, nx, keep = NIL, move = NIL, *kt = &keep, *mt = &move, pos;
	struct rec *r, *f;
	int k;
	uint64_t cut;

	if (!rec_slot(c, &n))
		return NIL;
	r = REC(c, j);
	f = REC(c, n);
	k = (int)r->ext;
	memset(f, 0, sizeof *f);
	f->ext = r->ext;
	f->mp = r->mp;
	for (y = mp - 1u; y > r->mp && (*map_mo(c, y) & M_STATE) == M_BODY; y--)
		;
	f->tp = y;
	f->len = (uint8_t)(mp - y);
	f->flags = plain_flags(c);
	f->target = KGENOME_BROKEN;
	f->fx = r->fx & X_RET;
	cut = c->ext[k].off + (mp - c->ext[k].map);
	for (e = r->in; e != NIL; e = nx) {
		nx = c->ie[e].next;
		if (REC(c, c->ie[e].src)->target < cut) {
			*mt = e;
			mt = &c->ie[e].next;
		} else {
			*kt = e;
			kt = &c->ie[e].next;
		}
	}
	*kt = NIL;
	*mt = NIL;
	r->in = keep;
	f->in = move;
	for (pos = f->mp; pos < mp; pos++)
		if ((*map_mo(c, pos) & M_STATE) == M_START)
			*ix_at(c, k, c->ext[k].off + (pos - c->ext[k].map)) = n;
	r->mp = mp;
	return n;
}

/* THE FORCED R (struct rec): the proof ASSUMES a callee returns, which sets R at its entry whatever follows it. So before a round of the proof every place a waiting call names is
 * a run of its own (the entry alone, then the rest), and the places around it keep the R they had. Nothing is queued to hand back here (descend drains after every path). */
static void presplit(struct ctx *c)
{
	uint32_t i;

	if (!c->collapse)
		return;
	for (i = 0; i < c->n_r && !c->nomem && !c->over; i++) {
		uint64_t t;
		uint32_t j, mp, ln;
		int k;

		if (!(REC(c, i)->fx & X_WAIT))
			continue;
		t = REC(c, i)->target;
		if ((k = ext_of(c, t)) < 0 || (j = rec_at(c, k, t)) == NIL)
			continue;
		mp = (uint32_t)(c->ext[k].map + (t - c->ext[k].off));
		if (REC(c, j)->mp != mp && split_front(c, j, mp) == NIL)
			return;
		if (REC(c, j)->tp != mp) {
			for (ln = 1; (*map_mo(c, (uint64_t)mp + ln) & M_STATE) == M_BODY; ln++)
				;
			if (split_front(c, j, mp + ln) == NIL)
				return;
		}
	}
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
	w->at = rec_toff(c, REC(c, i));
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
		(void)push(c, t, rec_toff(c, REC(c, i)), M_SWITCHED);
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

/* WHERE A PATH IS IN ITS BLOCK: the branch or call whose delay slots are being read (`head`, `slots` of them still to come), whether the path goes on after its
 * terminal (`falls_on`) and whether one was met (`branched`: its block ends once the slots are read). */
struct pst {
	uint32_t head, slots;
	int falls_on, branched;
};

/* What a call, or a pointer into code, adds to the record `i` of instruction `in` at `at` (`slots`: it is in a delay slot). */
static void run_call(struct ctx *c, uint32_t i, const struct kgenome_cell_insn *in, uint64_t at, int call, int linked, uint32_t slots, uint32_t p1)
{
	/* a call: the decoder's CALL or a branch that links (MIPS `bal`: kgenome_cfg_isa_call, T1T-5 fixed 2026-11-30 - it was neither a call nor a branch here, its
	 * target not read), or the ARM linked pair (`call` and `linked`, above) */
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
}

/* The terminal of record `i`: how the path ends or branches here (term_of's answer `t0`), its edges, and the delay slots that follow. */
static void run_flow(struct ctx *c, uint32_t i, const struct kgenome_cell_insn *in, uint8_t t0, int call, struct pst *ps)
{
	const int sw = (c->rq->want & KGENOME_CFG_OBJ_Q_SWITCH) != 0;
	uint8_t t;

	/* The block ends after the flow instruction, or after its delay slots (cfg_isa.c: MIPS 1). A call ends neither the block nor the path. */
	/* KNOWN DEFECT ADV-POOL (2026-12-01, M) [sev M]: run() reads the bytes after every call as code (owner Q1) and a pc-relative load does not mark its target as data first, so a literal pool behind `bl abort` is decoded.
	 * Trigger: ldr r0,[pc,#n] / AArch64 ldr literal / MIPS bal over a word, the pool behind a noreturn call. Effect: the pool word is read as an instruction and the branch it looks like makes a function.
	 * Reproducer: tests/lib/genome/adv_codedata.c rows ADV-C2a..c. Fix: record the target of a pc-relative load (and of `bal` over a word) as data in the map before the walk passes it. */
	t = t0;
	/* KNOWN DEFECT E19-TRAP-MID (2026-12-08, M) [sev M]: run_flow() ends a path at EVERY one-byte int3/hlt, also mid-body (instrumented or obfuscated code), so the code behind it is not read.
	 * Trigger: `nop; int3; nop; ret`. Effect: one block of 2 instructions, the rest no block (FNR-1, 2026-11-04, fixed this in the deleted per-function cutter: a trap ends a path only right after a call).
	 * Reproducer: tests/lib/genome/cfg_build.c fnr1_trap_exits, cfg_isa.c x86_no_split "E19-TRAP-MID". Fix: NOT 'a trap ends a path only right after a call' - tried and measured 2026-12-10 (191 objects): all 8 mid-body traps were an `hlt` that does not fall through (6 `hlt; jmp .-3`, 2 `syscall; hlt` before another block), the rule would give those blocks a false fall-through edge. Next: read through, but end the BLOCK when the next instruction is a leader. */
	if (t == KGENOME_CFG_OBJ_T_FALL && !call && (REC(c, i)->flags & R_TRAP))
		t = KGENOME_CFG_OBJ_T_EXIT;     /* a trap (hlt, int3, ...: kgenome_cfg_isa_trap) runs on into nothing: the path ends there */
	if (t != KGENOME_CFG_OBJ_T_FALL) {
		REC(c, i)->flags |= R_FLOW;
		REC(c, i)->term = t;
		if (t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_JUMP) {
			REC(c, i)->target = in->target;
			branch_to(c, i, in->target);
		}
		/* KNOWN DEFECT ADV-SLICE (2026-12-01, M) [sev M]: run_flow() resolves an indirect jump or call only as a jump table (switch_at); a target computed from constants in the path (xor of two immediates, a state register) is not sliced.
		 * Trigger: mov eax, ENC; xor eax, KEY; call eax / control-flow flattening with an XOR-encoded state. Effect: the target and every block reached only through it are not read, their callees are no functions.
		 * Reproducer: tests/lib/genome/adv_flow.c rows ADV-B3c, ADV-B4. Fix: backward slicing of the register in the path (and across the dispatcher loop), with the unresolved case still counted. */
		if (t == KGENOME_CFG_OBJ_T_INDIRECT) {
			/* an import slot (`jmp [slot]`) is a call of another object, not a table */
			if (sw && kgenome_cell_slot_of(in, c->wide, 0) == KGENOME_BROKEN && switch_at(c, i))
				REC(c, i)->term = KGENOME_CFG_OBJ_T_SWITCH;
			else
				c->out->n_indirect_jmp++;
		}
		/* KNOWN DEFECT ADV-NORETNAME (2026-12-01, M) [sev M]: run_flow() marks an indirect jump as reaching a return (set_ret): a PLT-shaped `exit` (jmp [GOT]) is answered as returning, no table of noreturn names exists.
		 * Trigger: call exit where exit is a FUNC symbol over `jmp [slot]`, junk behind the call. Effect: the caller's derived function holds the junk behind the call.
		 * Reproducer: tests/lib/genome/adv_flow.c row ADV-B7b. Fix: a noreturn table built once from symbol names (exit, abort, __stack_chk_fail, ExitProcess ...) read by the proof. */
		if (t == KGENOME_CFG_OBJ_T_RET || t == KGENOME_CFG_OBJ_T_COND_EXIT || t == KGENOME_CFG_OBJ_T_INDIRECT)
			set_ret(c, i);
		/* KNOWN DEFECT ADV-CONSTFLAG (2026-12-01, M) [sev M]: run_flow() follows both edges of every conditional branch; no flag value is carried within the block, so a branch whose condition is a constant is still two-way.
		 * Trigger: xor eax,eax; jz L / stc; jc L / jz L; jnz L / opaque x*(x+1), a read-only cell, a known non-null pointer, then junk. Effect: the junk is read and the call target it names becomes a function.
		 * Reproducer: tests/lib/genome/adv_decode.c rows ADV-A2a..c, adv_flow.c rows ADV-B1a..c. Fix: propagate constant flags and register constants inside the block (term_of / the branch record) and drop the edge that cannot be taken. */
		ps->falls_on = t == KGENOME_CFG_OBJ_T_COND || t == KGENOME_CFG_OBJ_T_COND_EXIT;
		ps->branched = 1;
	}
	if (t != KGENOME_CFG_OBJ_T_FALL || call) {
		ps->head = i;
		ps->slots = c->isa->delay_slots;
	}
}

/* The place `at` was decoded and the budget would not give it a record: remembered, so the worklist entries that still name it do not decode it again (run()). */
static void refused_note(struct ctx *c, uint64_t at)
{
	c->refused[(at * 0x9E3779B97F4A7C15ull) >> REFUSED_SH] = at + 1u;
}

/* A PATH AN OPEN DESCENT PAUSES (kgenome_cfg_obj_open: its caller's `stop`, or the work bound) is not stopped: its place is kept (ctx.rs) with the record it read
 * last (`prev`), with no leader bit and no R given, so that the finish reads on from it as if the path had never paused - the record before it gets the R of
 * what follows (drain finds it by its bytes) and the layout cuts no block there. A path that read nothing is kept as it was. */
static void wl_back(struct ctx *c, uint64_t off, uint64_t from, uint32_t prev)
{
	if (!grow(c, (void **)&c->rs, &c->cap_rs, c->n_rs + 1u, sizeof *c->rs))
		return;         /* (refused: `over` / `nomem` say so, and kgenome_cfg_obj_resumable answers CUT) */
	c->rs[c->n_rs].off = off;
	c->rs[c->n_rs].from = from;
	c->rs[c->n_rs].prev = prev;
	c->n_rs++;
}

/* Read one path from the worklist's entry `w`. A call does not end the path: the bytes after it are read at once (the callee's answer is a label). */
static void run(struct ctx *c, const struct wpath *w)
{
	struct kgenome_cell_cur cur;
	/* WHERE AN INSTRUCTION IS DECODED (2026-11-30, perf idea 2: two copies of 120 bytes an instruction, into the path's list and into the one before, were
	 * 1.6% of a walk): into the path's list (Q_SWITCH) when it has room, else into one of two buffers taken in turn, so the instruction before stays put. */
	struct kgenome_cell_insn tb[2], *in;
	const struct kgenome_cell_insn *prev_tb = NULL;
	uint64_t at = w->off;
	const int sw = (c->rq->want & KGENOME_CFG_OBJ_Q_SWITCH) != 0;
	const uint8_t *const stopf = c->rq->stop;
	int k = ext_of(c, at);
	struct pst ps = { NIL, 0, 1, 0 };
	uint32_t first = c->n_r, p1 = NIL, prev_pin = NIL, open = NIL, nread = 0;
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
		uint8_t *m, t0 = KGENOME_CFG_OBJ_T_FALL;
		uint64_t served0;
		uint32_t i;
		int call, linked, in_pin, trap, plain;
		enum kgenome_cfg_sp spc;

		if (at - c->ext[k].off >= c->ext[k].len) {
			why = KGENOME_CFG_OBJ_W_OUTSIDE;
			goto stop;
		}
		if (__builtin_expect(((c->ext[k].map + (at - c->ext[k].off)) & c->ix_mask) != 0, 0)) {
			why = KGENOME_CFG_OBJ_W_ALIGN;  /* an instruction ran on to a place the ISA starts none on: it has no index word, so it is not read */
			goto stop;
		}
		m = map_at(c, k, at);
		if ((*m & M_STATE) == M_START) {
			/* a join: the path runs into an instruction read before (the start of the path that read it: a leader); what it reaches is this path's too */
			const uint32_t j = *ix_at(c, k, at);

			if ((c->n_r > first || w->prev != NIL) && j != NIL && (REC(c, head_of(c, j))->fx & X_RET))
				cont_ret(c, c->n_r > first ? c->n_r - 1u : w->prev);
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
			if (c->live && !ps.slots) {
				c->paused = 1;          /* an open descent: paused here, read on by the finish under its own bound (wl_back) */
				goto pause;
			}
			c->over = 1;
			why = KGENOME_CFG_OBJ_W_BUDGET;
			goto stop;
		}
		if (stopf && *stopf) {
			if (c->live && !ps.slots)
				goto pause;     /* an open descent: the caller's reader has what it needed; the finish reads on from here */
			why = KGENOME_CFG_OBJ_W_STOPPED;        /* the caller's reader has what it needed (kgenome_cfg_obj_req.stop) */
			goto stop;
		}
		served0 = c->served;
		if (cur.at != at)
			(void)kgenome_cell_seek(&cur, at, 0);
		/* A PLACE THE BUDGET REFUSED A RECORD FOR IS NOT DECODED AGAIN (2026-12-13; measured, mshtml.dll i386, string-forced run, cut by the ledger: 39286 places decoded again, 180579 of
		 * 2669804 decodes, 6.8%, once for every worklist entry that named the place). Once the chunk that is full is refused (over) nothing is changed by such a path: no record, no mark,
		 * no count, so the next entry at the same place would answer the same. The first one is read as before (room_for may still say OVERLAP: an early return before any decode moved 9 entries'
		 * `why` to BUDGET, dumped byte by byte), the place is remembered below. */
		if (open == NIL && c->over && c->refused[(at * 0x9E3779B97F4A7C15ull) >> REFUSED_SH] == at + 1u)
			return;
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
		/* THE FACTS OF THE INSTRUCTION, decided before it has a record: a PLAIN one (decoded here, no flow, no call, no trap, no stack move) has none of its own and
		 * joins the run in hand (struct rec); the first instruction of a path starts a run, and so does the one after a terminal. */
		trap = kgenome_cfg_isa_trap(c->isa, in, c->sp.base, c->sp.size);
		spc = kgenome_cfg_isa_sp(c->isa, in, c->sp.base, c->sp.size);
		linked = 0;
		call = kgenome_cfg_isa_call(c->isa, in) || (linked = kgenome_cfg_isa_linked(c->isa, prev_pin != NIL ? &c->pin[prev_pin] : prev_tb, in));
		if (!ps.slots && !call)
			t0 = term_of(c, in);
		plain = c->collapse && !ps.slots && !call && t0 == KGENOME_CFG_OBJ_T_FALL && !trap && (c->sp_all || spc == KGENOME_CFG_SP_NONE) && c->served == served0;
		if (open == NIL) {
			if ((i = rec_new(c, k, in, served0)) == NIL) {
				if (c->over)
					refused_note(c, at);
				return;
			}
			open = i;
		} else {
			i = open;
			rec_more(c, k, in, i, served0);
		}
		if (!plain)
			open = NIL;     /* the terminal: what follows starts a run */
		if (in_pin) {
			c->n_pin++;             /* (it had room: the growth the list asks for here is none) */
		} else if (sw && grow(c, (void **)&c->pin, &c->cap_pin, c->n_pin + 1u, sizeof *c->pin)) {
			c->pin[c->n_pin++] = *in;
			in = &c->pin[c->n_pin - 1u];
			in_pin = 1;
		}
		if (c->rq->on_insn) {
			const uint64_t x = c->rq->on_insn(c->rq->on_insn_user, in, nread++ == 0 && w->prev == NIL);     /* (a resumed path goes on) */

			if (x != KGENOME_BROKEN) {              /* a call target the caller resolved (a MIPS `jalr $t9` through the GOT): entered, assumed to return */
				if (c->phase1)
					defer(c, &c->def, &c->n_def, &c->cap_def, x);
				else
					(void)push(c, x, at, M_CALLED);
			}
		}
		if (trap)
			REC(c, i)->flags |= R_TRAP;
		if (!c->sp_all) {       /* (all but x86: both bits, set when it was read) */
			switch (spc) {
			case KGENOME_CFG_SP_RAISE:   REC(c, i)->flags |= R_SPUP; break;
			case KGENOME_CFG_SP_LOWER:   REC(c, i)->flags |= R_SPDOWN; break;
			case KGENOME_CFG_SP_UNKNOWN: REC(c, i)->flags |= R_SPUP | R_SPDOWN; break;
			default: break;
			}
		}
		run_call(c, i, in, at, call, linked, ps.slots, p1);
		/* KNOWN DEFECT E19-ANNUL (2026-12-08, M) [sev L]: the slot of a MIPS branch-likely (KGENOME_CELL_F_ANNUL) is kept in the branch's block, as if it ran on both paths; it runs only when taken.
		 * Trigger: `beql $1,$2,T; addiu (slot); addiu`. Effect: 3 blocks where the shape has 4 (CL-3, fixed in the deleted per-function cutter: the slot is a block of its own on the taken edge).
		 * Reproducer: tests/lib/genome/cfg_isa.c mips_annul "E19-ANNUL". Fix: end the block before an annulled slot; the slot is a block reached only by the taken edge, falling to the target. */
		if (ps.slots) {
			/* a delay slot: it runs with its branch or call and belongs to its block; a flow instruction there is not followed (UNPREDICTABLE). A branch
			 * elsewhere that named this place as its target goes into a delay slot: what follows is not modelled, so it may return. */
			const uint32_t e = REC(c, i)->in;

			REC(c, i)->back = (uint8_t)(i - ps.head);
			REC(c, i)->in = NIL;
			unknown_edges(c, e);
			ps.slots--;
		} else {
			run_flow(c, i, in, t0, call, &ps);
		}
		at += in->len;
		prev_pin = in_pin ? c->n_pin - 1u : NIL;
		prev_tb = in_pin ? NULL : in;
		if (!ps.slots && ps.branched) {
			ps.branched = 0;
			if (!ps.falls_on)
				return;
			ps.falls_on = 1;
			if (at - c->ext[k].off < c->ext[k].len)
				*map_at(c, k, at) |= M_LEAD;    /* the instruction after a block end starts one */
		}
		continue;
stop:
		if (c->n_r > first || w->prev != NIL) {
			const uint32_t last = c->n_r > first ? c->n_r - 1u : w->prev;

			REC(c, last)->stop = why;
			cont_ret(c, last);
		} else {
			loose(c, w->from, w->off, why);
			orphan(c, k, w->off);
		}
		return;
pause:
		if (c->n_r > first)
			wl_back(c, at, w->from, c->n_r - 1u);
		else
			wl_back(c, w->off, w->from, w->prev);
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
		kgenome_cfg_release(&c->mem, p->num, p->bytes);
	c->held -= p->bytes;
#define PF(a, cap, each) do { if (a) kgenome_cfg_release(&c->mem, a, (size_t)(cap) * (each)); c->held -= (uint64_t)(cap) * (each); } while (0)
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
	p->num = kgenome_cfg_alloc(&c->mem, p->bytes);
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
	presplit(c);    /* the places the waiting calls name are runs of their own: the answer may force R there (struct rec) */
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
		uint8_t m, tfl;
		uint64_t roff;
		struct kgenome_cfg_obj_block *b;
		int keep_term = 0, term_here;
		uint32_t tlen;

		if (!g) {               /* a page no path asked: no instruction starts on it */
			mo |= PG_N - 1u;
			continue;
		}
		m = g->m[mo & (PG_N - 1u)];
		if ((m & M_STATE) != M_START || (i = g->x[(mo & (PG_N - 1u)) >> c->ix_sh]) >= c->n_r)
			continue;
		r = REC(c, i);
		roff = c->ext[e].off + (mo - c->ext[e].map);
		/* A RUN HAS FACTS AT ITS TERMINAL ONLY (struct rec): a plain place before it has what every plain instruction has, and its length is its bytes in the map */
		term_here = (uint32_t)mo == r->tp;
		tfl = term_here ? r->flags : plain_flags(c);
		tlen = r->len;
		if (!term_here)
			for (tlen = 1; (*map_mo(c, mo + tlen) & M_STATE) == M_BODY; tlen++)
				;
		while (li < c->n_late && c->late[li] < roff)
			li++;
		if (li < c->n_late && c->late[li] == roff && !r->back)
			m |= M_LEAD | M_CALLED;         /* a call's target beyond the anchor that another path read: it starts a block (not a delay slot) */

		if (cut && trap_ok && (tfl & R_TRAP) && !(m & M_LEAD) && cur != KGENOME_CFG_NONE && o->b[cur].off + o->b[cur].len == roff) {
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
					     (((uint32_t)mo == r->mp && (r->fx & X_ASSUMED)) ? KGENOME_CFG_OBJ_B_ASSUMED : 0u) | ((m & M_POINTED) ? KGENOME_CFG_OBJ_B_POINTED : 0u) |
					     ((m & M_SWITCHED) ? KGENOME_CFG_OBJ_B_SWITCHED : 0u));
			sp_open = 1;
		}
		b = &o->b[cur];
		b->len += tlen;
		b->n_insn++;
		if (tfl & R_FRESH)
			b->flags |= KGENOME_CFG_OBJ_B_FRESH;
		if (sp_open && (tfl & (R_SPUP | R_SPDOWN))) {
			if ((tfl & (R_SPUP | R_SPDOWN)) == R_SPUP)
				b->bits |= KGENOME_CFG_OBJ_K_FREES;
			sp_open = 0;
		}
		if ((tfl & R_FLOW) && !keep_term) {
			b->term = r->term;
			c->bt[cur] = r->target;
		}
		/* the path stopped right after it: a block that would fall on stops (T_STOP); a conditional branch or exit keeps its term and its taken edge, and
		 * its fall-through is NONE (T1T-4, fixed 2026-11-30: a COND last in an extent became T_STOP and lost succ[0]) */
		if (term_here && r->stop && !keep_term) {
			if (b->term != KGENOME_CFG_OBJ_T_COND && b->term != KGENOME_CFG_OBJ_T_COND_EXIT)
				b->term = KGENOME_CFG_OBJ_T_STOP;
			b->stop = r->stop;
		}
		if (term_here && (REC(c, i - r->back)->fx & X_DEAD) && !(i + 1u < c->n_r && REC(c, i + 1u)->back == r->back + 1u))
			cut = trap_ok = 1;      /* the last delay slot of a call that does not return (or the call itself) */
		if (tfl & R_CALL) {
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
	t = kgenome_cfg_alloc(&c->mem, (size_t)n * sizeof *t);
	cnt = t ? kgenome_cfg_alloc(&c->mem, 2048u * sizeof *cnt) : NULL;
	if (!cnt) {
		if (t)
			kgenome_cfg_release(&c->mem, t, (size_t)n * sizeof *t);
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
	kgenome_cfg_release(&c->mem, cnt, 2048u * sizeof *cnt);
	kgenome_cfg_release(&c->mem, t, (size_t)n * sizeof *t);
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

static void ctx_release(struct ctx *c, const struct kgenome_cfg_mem *mem);

void kgenome_cfg_obj_free(struct kgenome_cfg_obj *g, const struct kgenome_cfg_mem *mem)
{
	if (!g)
		return;
	if (g->live_) {                 /* an open descent: its context, through the allocator it was made with */
		struct ctx *c = g->live_;
		const struct kgenome_cfg_mem m = c->mem;

		ctx_release(c, &m);
		kgenome_cfg_release(&m, c, sizeof *c);
		g->live_ = NULL;
	}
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

/* Why a place is M_BAD, as the map says it: the reason room_for recorded (c->bad), else the bytes decode as nothing. */
static enum kgenome_reg_state bad_state(const struct ctx *c, uint32_t mp)
{
	switch (bad_why(c, mp)) {
	case KGENOME_CFG_OBJ_W_OUTSIDE: return KGENOME_REG_FAILED_OUTSIDE;
	case KGENOME_CFG_OBJ_W_OVERLAP: return KGENOME_REG_FAILED_OVERLAP;
	default:                        return KGENOME_REG_FAILED_NODECODE;
	}
}

/* THE WALK'S ANSWER TO THE MAP (regions.h): the bytes of every extent in address order, a run of one state at a time. M_START and M_BODY are an instruction that
 * decoded, M_BAD a place where none did, a byte no path reached (or a page never made) is left UNDECODED. The map's own answers are not read back into the walk: they
 * are said (its status) and the walk's result does not change with them. */

static void declare_map(struct ctx *c)
{
	struct kgenome_regions *m = c->rq->regions;
	uint32_t e;

	if (!m)
		return;
	if (c->n_bad > 1u)
		qsort(c->bad, c->n_bad, sizeof *c->bad, bad_cmp);      /* entries() sorts it when there are seeds; the reasons are read by place */
	for (e = 0; e < c->n_ext; e++) {
		const uint64_t lo = c->ext[e].map, hi = lo + c->ext[e].len;
		enum kgenome_reg_state cur = KGENOME_REG_UNDECODED;
		uint64_t mo = lo, start = lo;

		while (mo < hi) {
			const struct pg *g = kgenome_cfg_pdir_get(&c->dir, mo >> PG_BITS);
			const uint64_t stop = (mo | (PG_N - 1u)) + 1u < hi ? (mo | (PG_N - 1u)) + 1u : hi;

			for (; mo < stop; mo++) {
				const uint8_t s = g ? (uint8_t)(g->m[mo & (PG_N - 1u)] & M_STATE) : 0u;
				const enum kgenome_reg_state to = s == M_BAD ? bad_state(c, (uint32_t)mo) : s ? KGENOME_REG_DECODED : KGENOME_REG_UNDECODED;

				if (to == cur)
					continue;
				if (cur != KGENOME_REG_UNDECODED)
					(void)kgenome_regions_declare(m, c->ext[e].off + (start - lo), mo - start, cur, NULL);
				cur = to;
				start = mo;
			}
		}
		if (cur != KGENOME_REG_UNDECODED)
			(void)kgenome_regions_declare(m, c->ext[e].off + (start - lo), hi - start, cur, NULL);
	}
}

/* The extents, sorted, clipped to the object, and their place in the map; the map and its index. 0: refused (`over` / `nomem`). */
static int extents(struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	uint64_t total = 0, sum = 0;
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
	/* The index's stride is the ISA's alignment (a power of two: 1, 2 or 4). A map base that agrees with the offset modulo it makes "aligned in the map" the same
	 * as "aligned in the file"; the padding it costs is under the stride a extent. */
	if (c->isa->align > 1u && (c->isa->align & (c->isa->align - 1u)) == 0) {
		c->ix_mask = c->isa->align - 1u;
		c->ix_sh = (unsigned)__builtin_ctz(c->isa->align);
	}
	for (i = 0; i < c->n_ext; i++) {
		c->ext[i].map = ((total + c->ix_mask) & ~(uint64_t)c->ix_mask) + (c->ext[i].off & c->ix_mask);
		total = c->ext[i].map + c->ext[i].len;
		sum += c->ext[i].len;
	}
	c->ext_sum = sum;
	c->max_insn = req->max_insn ? req->max_insn : sum;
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
	while (c->n_wl && !c->nomem && !c->paused && !(c->over && c->out->n_insn >= c->max_insn) && !(c->rq->stop && *c->rq->stop)) {
		const struct wpath w = { c->wl[c->n_wl - 1u].off, c->wl[c->n_wl - 1u].from, NIL };

		c->n_wl--;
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
		if (c->nomem || c->paused || (c->over && c->out->n_insn >= c->max_insn) || !c->n_wait || (c->rq->stop && *c->rq->stop))
			break;
		resolve(c);
	}
	if (c->live)
		return;         /* an open descent: what still waits waits for what the finish reads */
	/* the work bound or memory stopped the descent with calls unanswered: they stay unlabelled (assumed to return) */
	for (i = 0; i < c->n_r && c->n_wait; i++)
		if (REC(c, i)->fx & X_WAIT) {
			REC(c, i)->fx &= (uint8_t)~X_WAIT;
			c->n_wait--;
		}
}

/* THE START ROUTINE'S CALL CLOSURE, read in the search's mode (phase1): callees and code pointers are deferred, not entered. Depth by depth (a depth's callees are
 * entered as the next); `depth` 0 reads the root's own flow only. Returns where the callees deferred past the last depth begin in c->def. One reader for the anchor
 * search and for the library probe: they differ in what they do with the closure, not in how it is read. */
static uint32_t closure_read(struct ctx *c, uint64_t root, uint32_t depth)
{
	uint32_t d, d0 = 0, d1, i;

	c->phase1 = 1;
	(void)push(c, root, KGENOME_BROKEN, M_CALLED);
	for (d = 0;; d++) {
		read_all(c);
		d1 = c->n_def;
		if (d == depth)
			break;
		for (i = d0; i < d1; i++)
			(void)push(c, c->def[i], KGENOME_BROKEN, M_CALLED);
		d0 = d1;
	}
	c->phase1 = 0;
	return d0;
}

/* What the search deferred past its last depth, entered now in the ordinary mode: a callee, then a code pointer. */
static void closure_enter(struct ctx *c, uint32_t d0)
{
	uint32_t i;

	for (i = d0; i < c->n_def; i++)
		(void)push(c, c->def[i], KGENOME_BROKEN, M_CALLED);
	for (i = 0; i < c->n_def2; i++)
		pointer_to(c, c->def2[i], KGENOME_BROKEN);
}

/* THE ANCHOR SEARCH (cfg.h, THE LIBRARY ANCHOR): the start routine's call closure, then the anchor, then what was deferred below it. Measured design: exp/mw.c
 * run_new (A3), whose numbers the tier-1 report quotes. It is the search for a library the object's map does not know: with a map that holds one it does not run. */
static void anchor_find(struct ctx *c, const struct kgenome_cfg_obj_anchor *a)
{
	uint32_t d0, i;
	uint64_t best = a->root;
	int k;

	c->out->anchor = KGENOME_BROKEN;
	if ((k = ext_of(c, a->root)) < 0)
		return;
	d0 = closure_read(c, a->root, KGENOME_CFG_OBJ_ANCHOR_DEPTH);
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
	closure_enter(c, d0);
}

/* THE LIBRARY PROBE (cfg.h, `regions`): the one case where the descent reads bytes the map holds as STATICLIB. A program's `main` is reached by no call: the entry routine
 * (`_start`, a library's own) passes its address to the library's start function, so with the library not read `main` and everything it calls are lost (measured on an
 * aarch64 static ELF: 23 blocks against 15664, `main` gone). The flag is raised for that routine's own flow only (its callees and pointers are deferred, then entered
 * with the gate shut again, so a callee in the library is refused and `main` is entered), bounded by KGENOME_CFG_OBJ_PROBE_INSN, and lowered before anything else
 * is read; both ends are said (KOF_TRACE) and what it read is in the result (lib_probe_insn, lib_probe_cut). */
static void lib_probe(struct ctx *c, uint64_t entry)
{
	const uint64_t n0 = c->out->n_insn, max0 = c->max_insn;
	const int over0 = c->over;
	uint32_t d0;

	c->lib_open = 1;
	c->max_insn = n0 + KGENOME_CFG_OBJ_PROBE_INSN < max0 ? n0 + KGENOME_CFG_OBJ_PROBE_INSN : max0;
	KOF_TRACE("[cfg] lib probe open at %llu (the entry routine is in a STATICLIB run), at most %u instructions\n", (unsigned long long)entry, (unsigned)KGENOME_CFG_OBJ_PROBE_INSN);
	d0 = closure_read(c, entry, 0);
	if (c->over && !over0 && c->max_insn < max0) {
		c->out->lib_probe_cut = 1;      /* the probe's bound fired and not the call's: said, and the call's own bound is whole again */
		c->over = over0;
	}
	c->max_insn = max0;
	c->lib_open = 0;
	c->out->lib_probe_insn = c->out->n_insn - n0;
	KOF_TRACE("[cfg] lib probe closed: %llu instructions read%s, %u callees and %u pointers deferred\n", (unsigned long long)c->out->lib_probe_insn,
		  c->out->lib_probe_cut ? " (CUT at the bound)" : "", (unsigned)(c->n_def - d0), (unsigned)c->n_def2);
	closure_enter(c, d0);
}

/* ---- the steps: one descent, laid out once ---------------------------------------------------------------------------------------------------------------------------------- */

/* The context of a request (a build, or an open): its tables empty, the extents and the map made. 0: refused (`over` / `nomem` say which) or no ISA row (UNSUPPORTED in out). */
static int ctx_init(struct ctx *c, const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out)
{
	memset(c, 0, sizeof *c);
	c->ie_free = NIL;
	c->rq = req;
	c->mem = req->mem;
	c->self = c;
	c->out = out;
	c->isa = kgenome_cfg_isa_of(req->sp->arch);
	if (!c->isa) {
		out->status = KGENOME_UNSUPPORTED;
		return 0;
	}
	c->code_be = req->sp->be && !req->sp->code_le;
	c->wide = kgenome_cfg_wide(req->sp->arch);
	c->limit = UINT64_MAX;
	c->collapse = c->isa->delay_slots == 0;
	c->sp_all = kgenome_cfg_isa_sp_all(c->isa);
	out->anchor = KGENOME_BROKEN;
	return extents(c, req);
}

/* The space of the request (a finish reads with its own: the walk's `held`), counted. */
static void ctx_space(struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	c->sp = *req->sp;
	if (req->sp->held) {
		c->sp.held = held_counted;
		c->sp.held_priv = c;
	}
}

/* The seeds of the request, kept for entries(): the library rule first (the map's gate and its probe, else the anchor), then each seed marked and pushed. 0: refused. */
static int ctx_seeds(struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	uint32_t i;

	if (c->sd) {
		kgenome_cfg_release(&c->mem, c->sd, (size_t)c->n_sd * sizeof *c->sd);
		c->held -= (uint64_t)c->n_sd * sizeof *c->sd;
		c->sd = NULL;
		c->n_sd = 0;
	}
	if (req->n_seed) {
		if (kgenome_cfg_over(req->budget, c->held + (uint64_t)req->n_seed * sizeof *c->sd)) {
			c->over = 1;
			return 0;
		}
		if (!(c->sd = kgenome_cfg_alloc(&c->mem, (size_t)req->n_seed * sizeof *c->sd))) {
			c->nomem = 1;
			return 0;
		}
		memcpy(c->sd, req->seed, (size_t)req->n_seed * sizeof *c->sd);
		c->n_sd = req->n_seed;
		c->held += (uint64_t)req->n_seed * sizeof *c->sd;
	}
	/* ONE NOTION OF "A LIBRARY IS NOT ENTERED": the object's map when it holds one (a target in a STATICLIB run is refused by push, the entry routine is probed when it
	 * is in one), else the anchor heuristic. Both on one object would be two answers to one question. (A finish never has either: kgenome_cfg_obj_resumable.) */
	c->lib_gate = req->regions && req->sp->size && kgenome_regions_has(req->regions, 0, req->sp->size, KGENOME_REG_STATICLIB);
	if (c->lib_gate) {
		if (req->entry != KGENOME_BROKEN && ext_of(c, req->entry) >= 0 && in_lib(c, req->entry))
			lib_probe(c, req->entry);
		else
			KOF_TRACE("[cfg] library gate on, no probe (entry %llu %s)\n", (unsigned long long)req->entry, req->entry != KGENOME_BROKEN ? "not in a library run" : "unknown");
	} else if (req->anchor.root != KGENOME_BROKEN && req->anchor.root) {
		anchor_find(c, &req->anchor);
	}
	for (i = 0; i < c->n_sd; i++) {
		const int k = ext_of(c, c->sd[i].off);

		if (k >= 0 && (*map_at(c, k, c->sd[i].off) & M_STATE) != M_BODY)
			*map_at(c, k, c->sd[i].off) |= M_SEED;
		(void)push(c, c->sd[i].off, KGENOME_BROKEN, 0);
	}
	return 1;
}

/* The descent's own queues, given back. */
#define CTX_FREE(a, cap) do { if (c->a) { kgenome_cfg_release(mem, c->a, (size_t)c->cap * sizeof *c->a); c->held -= (uint64_t)c->cap * sizeof *c->a; c->a = NULL; c->cap = 0; } } while (0)
static void ctx_queues_free(struct ctx *c, const struct kgenome_cfg_mem *mem)
{
	CTX_FREE(wl, cap_wl);
	CTX_FREE(rs, cap_rs);
	c->n_rs = 0;
	c->n_wl = 0;
	CTX_FREE(q, cap_q);
	c->n_q = 0;
	CTX_FREE(ie, cap_ie);
	c->n_ie = 0;
	c->ie_free = NIL;
	CTX_FREE(pin, cap_pin);
	c->n_pin = 0;
}

/* (3) THE LAYOUT, ONCE: the blocks, the calls, the successors, the entries, the map's answer. */
static void ctx_layout(struct ctx *c)
{
	/* THE DESCENT'S QUEUES GO BACK BEFORE THE BLOCKS ARE BUILT: nothing after it reads them, and a descent the ledger cut has used the room
	 * the blocks of what it read now need - held to the end, they were the reason a cut walk came back with its instructions and 0 blocks
	 * (ADV-F1a at a limit of a quarter of the roomy peak, once the peak itself fell with in-place growth, MEM-1). The edges (8 bytes each: gdb, 1.45 M
	 * instructions, holds 4.2 MB of them) and the switch path's instruction list are the descent's too: the record's `in` that names the first edge is read
	 * only by it (run, drain, set_ret), and blocks() and entries() read neither (heaptrack, aarch64 gdb: ie 4.19 MB of the 93 MB the walk holds there). */
	ctx_queues_free(c, &c->mem);
	if (!c->nomem)
		blocks(c);
	if (!c->nomem && c->sd)
		entries(c, c->sd, c->n_sd);
	if (!c->nomem)
		declare_map(c);
}

/* Everything the context holds, given back (the graph's arrays are the caller's). */
static void ctx_release(struct ctx *c, const struct kgenome_cfg_mem *mem)
{
	uint32_t i;

	if (c->sd)
		kgenome_cfg_release(mem, c->sd, (size_t)c->n_sd * sizeof *c->sd);
	c->sd = NULL;
	if (c->dir.blk)
		kgenome_cfg_pdir_free(&c->dir, mem);
	while (c->slabs) {
		struct pg_slab *sb = c->slabs;

		c->slabs = sb->next;
		kgenome_cfg_release(mem, sb, sb->bytes);
	}
	for (i = 0; i < c->n_rc; i++)
		if (c->rc[i])
			kgenome_cfg_release(mem, c->rc[i], (size_t)(i ? REC_CHUNK : c->cap_r0) * sizeof *c->rc[i]);
	CTX_FREE(rc, cap_rc);
	ctx_queues_free(c, mem);
	CTX_FREE(ext, cap_ext);
	CTX_FREE(bt, cap_bt);
	CTX_FREE(def, cap_def);
	CTX_FREE(def2, cap_def2);
	CTX_FREE(late, cap_late);
	CTX_FREE(p1, cap_p1);
	CTX_FREE(swj, cap_swj);
	CTX_FREE(swt, cap_swt);
	CTX_FREE(bad, cap_bad);
}
#undef CTX_FREE

static enum kgenome_status ctx_status(const struct ctx *c, struct kgenome_cfg_obj *out)
{
	if (c->nomem) {
		kgenome_cfg_obj_free(out, &c->mem);
		return out->status = KGENOME_NOMEM;
	}
	return out->status = (c->over || c->paused) ? KGENOME_OVER_BUDGET : KGENOME_OK;
}

static int req_ok(const struct kgenome_cfg_obj_req *req)
{
	return req && req->sp && req->sp->base && (!req->n_ext || req->ext) && (!req->n_seed || req->seed);
}

enum kgenome_status kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out)
{
	struct ctx c;
	struct kgenome_cfg_mem mem;

	if (!out)
		return KGENOME_BAD_INPUT;
	memset(out, 0, sizeof *out);
	if (!req_ok(req))
		return out->status = KGENOME_BAD_INPUT;
	mem = req->mem;
	if (!ctx_init(&c, req, out)) {
		if (out->status == KGENOME_UNSUPPORTED)
			return out->status;
		ctx_release(&c, &mem);
		return ctx_status(&c, out);
	}
	ctx_space(&c, req);
	c.want_read = req->want;
	/* (1) the descent: the seeds first, then every place the flow names */
	/* KNOWN DEFECT AUD-WALK-WHOLE (2026-12-10, M) [sev M]: the descent holds the byte map, the index pages, the records (one per RUN since 2026-12-11) and the block array of EVERY function it reaches until blocks() has run (records are in read order, blocks() walks address order, so none can be given back on the way).
	 * Trigger: any object whose pack asks for the function table (gdb aarch64: 1.45 M instructions, 261578 blocks; walk peak 51.35 -> 27.13 MB and heap peak 84.0 -> 59.87 MB with a record a run, pages 13.2 MB now the largest part; python3.14 54.1 -> 41.14 MB). Effect: the walk peak follows the code of the object, not its largest function; the blocks it leaves are the product wk->g that origin, sweep, codemap and lineage read.
	 * Reproducer: heaptrack of kofscanner --no-cache on /usr/bin/gdb (see MEM-WALK-PEAK). Fix: not a function at a time (those readers want the whole graph, and cutting the seeds loses 96% of the units, see the seeds note in diag_wrapper_seed.c): the pages (map byte + index word per place), or one read order that is address order. */
	if (ctx_seeds(&c, req))
		descend(&c);
	ctx_layout(&c);
	ctx_release(&c, &mem);
	return ctx_status(&c, out);
}

enum kgenome_status kgenome_cfg_obj_open(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out)
{
	struct ctx *c;
	struct kgenome_cfg_mem mem;

	if (!out)
		return KGENOME_BAD_INPUT;
	memset(out, 0, sizeof *out);
	if (!req_ok(req))
		return out->status = KGENOME_BAD_INPUT;
	mem = req->mem;
	/* the context itself (the refused-place memo is most of it) is held while the descent is open: through the caller's allocator, inside its allowance */
	if (kgenome_cfg_over(req->budget, sizeof *c)) {
		out->status = KGENOME_OVER_BUDGET;
		return out->status;
	}
	if (!(c = kgenome_cfg_alloc(&mem, sizeof *c)))
		return out->status = KGENOME_NOMEM;
	if (!ctx_init(c, req, out)) {
		const enum kgenome_status st = out->status == KGENOME_UNSUPPORTED ? KGENOME_UNSUPPORTED : (c->nomem ? KGENOME_NOMEM : KGENOME_OVER_BUDGET);

		ctx_release(c, &mem);
		kgenome_cfg_release(&mem, c, sizeof *c);
		return out->status = st;
	}
	c->held += sizeof *c;
	c->live = 1;
	ctx_space(c, req);
	c->want_read = req->want;
	if (ctx_seeds(c, req))
		descend(c);
	if (c->nomem) {
		ctx_release(c, &mem);
		kgenome_cfg_release(&mem, c, sizeof *c);
		kgenome_cfg_obj_free(out, &mem);
		return out->status = KGENOME_NOMEM;
	}
	c->rq = NULL;           /* not read again until the next step hands its own */
	out->live_ = c;
	return out->status = (c->over || c->paused) ? KGENOME_OVER_BUDGET : KGENOME_OK;
}

enum kgenome_status kgenome_cfg_obj_more(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g, const struct kgenome_cfg_obj_seed *seed, uint32_t n, uint32_t flag)
{
	struct ctx *c;
	uint32_t i;

	if (!g || !(c = g->live_) || !req_ok(req) || (n && !seed))
		return KGENOME_BAD_INPUT;
	c->rq = req;
	for (i = 0; i < n; i++) {
		const int k = ext_of(c, seed[i].off);

		if (!flag && k >= 0 && (*map_at(c, k, seed[i].off) & M_STATE) != M_BODY)
			*map_at(c, k, seed[i].off) |= M_SEED;
		(void)push(c, seed[i].off, KGENOME_BROKEN, flag & KGENOME_CFG_OBJ_B_CALLED ? M_CALLED : 0u);
	}
	descend(c);
	c->rq = NULL;
	if (c->nomem) {
		const struct kgenome_cfg_mem mem = c->mem;

		kgenome_cfg_obj_free(g, &mem);
		return g->status = KGENOME_NOMEM;
	}
	return g->status = (c->over || c->paused) ? KGENOME_OVER_BUDGET : KGENOME_OK;
}

/* The extents of `req` as extents() makes them (sorted, clipped, merged), compared with the context's. */
static int same_extents(const struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	struct ext t[64];
	uint32_t i, j, n = 0;

	if (req->n_ext > 64u)
		return 0;       /* (more than the walk's spans: not compared, not continued) */
	for (i = 0; i < req->n_ext; i++) {
		uint64_t off = req->ext[i].off, len = req->ext[i].len;

		if (off >= req->sp->size || !len)
			continue;
		if (len > req->sp->size - off)
			len = req->sp->size - off;
		t[n].off = off;
		t[n++].len = len;
	}
	qsort(t, n, sizeof *t, ext_cmp);
	for (i = 1, j = n ? 1u : 0u; i < n; i++) {
		if (t[i].off <= t[j - 1u].off + t[j - 1u].len) {
			if (t[i].off + t[i].len > t[j - 1u].off + t[j - 1u].len)
				t[j - 1u].len = t[i].off + t[i].len - t[j - 1u].off;
			continue;
		}
		t[j++] = t[i];
	}
	if (j != c->n_ext)
		return 0;
	for (i = 0; i < j; i++)
		if (t[i].off != c->ext[i].off || t[i].len != c->ext[i].len)
			return 0;
	return 1;
}

uint32_t kgenome_cfg_obj_resumable(const struct kgenome_cfg_obj *g, const struct kgenome_cfg_obj_req *req)
{
	const struct ctx *c = g ? g->live_ : NULL;

	if (!c || !req_ok(req))
		return KGENOME_CFG_OBJ_R_NONE;
	if (c->over || c->nomem)
		return KGENOME_CFG_OBJ_R_CUT;
	if (req->want & ~(c->want_read | KGENOME_CFG_OBJ_Q_CODEPTR))
		return KGENOME_CFG_OBJ_R_WANT;
	if ((req->anchor.root != KGENOME_BROKEN && req->anchor.root) ||
	    (req->regions && req->sp->size && kgenome_regions_has(req->regions, 0, req->sp->size, KGENOME_REG_STATICLIB)))
		return KGENOME_CFG_OBJ_R_LIBRARY;
	if (!same_extents(c, req) || req->sp->arch != c->sp.arch || req->sp->base != c->sp.base || req->sp->size != c->sp.size)
		return KGENOME_CFG_OBJ_R_EXTENTS;
	if (!req->replay || req->n_replay != g->n_insn)
		return KGENOME_CFG_OBJ_R_REPLAY;
	return KGENOME_CFG_OBJ_R_OK;
}

uint64_t kgenome_cfg_obj_held(const struct kgenome_cfg_obj *g)
{
	const struct ctx *c = g ? g->live_ : NULL;

	return c ? c->held : 0u;
}

/* The finish's replay: every instruction already read, handed to the request's on_insn once (the caller's readers see each instruction of the graph once), and
 * read for code pointers when this request wants them and no step before did. A call target the reader resolves is entered as run() enters it. */
static void ctx_replay(struct ctx *c, const struct kgenome_cfg_obj_req *req)
{
	const int ptrs = (req->want & KGENOME_CFG_OBJ_Q_CODEPTR) && !(c->want_read & KGENOME_CFG_OBJ_Q_CODEPTR);
	uint32_t i;

	for (i = 0; i < req->n_replay && !c->nomem; i++) {
		int ps = 0;
		const struct kgenome_cell_insn *in = req->replay(req->replay_user, i, &ps);

		if (!in)
			continue;
		if (req->on_insn) {
			const uint64_t x = req->on_insn(req->on_insn_user, in, ps);

			if (x != KGENOME_BROKEN)
				(void)push(c, x, in->at, M_CALLED);
		}
		if (ptrs && !kgenome_cfg_isa_call(c->isa, in) && !kgenome_cfg_op_is_flow(in->op))
			code_ptrs(c, in);
	}
}

enum kgenome_status kgenome_cfg_obj_finish(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g)
{
	struct ctx *c;
	struct kgenome_cfg_mem mem;

	if (!g || !(c = g->live_) || !req_ok(req))
		return KGENOME_BAD_INPUT;
	if (kgenome_cfg_obj_resumable(g, req) != KGENOME_CFG_OBJ_R_OK)
		return KGENOME_BAD_INPUT;       /* (the caller asks first; a request that cannot continue it does not touch it) */
	mem = req->mem;
	c->rq = req;
	c->mem = req->mem;
	c->live = 0;
	c->paused = 0;
	ctx_space(c, req);
	c->max_insn = req->max_insn ? req->max_insn : c->ext_sum;
	if (c->max_insn < g->n_insn)
		c->max_insn = g->n_insn;        /* (a bound below what the open read reads nothing more: OVER_BUDGET below, said) */
	g->n_adopted = g->n_insn;
	ctx_replay(c, req);
	c->want_read |= req->want;
	if (ctx_seeds(c, req)) {
		/* the paths the open paused go on first, the last paused first (a worklist's order): they are what it was reading when it paused, so the caller's
		 * readers see each go on after its own replayed instructions (on_insn's path_start 0); then the worklist (its pending places, the new seeds) */
		while (c->n_rs && !c->nomem && !(c->over && c->out->n_insn >= c->max_insn) && !(c->rq->stop && *c->rq->stop)) {
			const struct wpath w = c->rs[--c->n_rs];

			run(c, &w);
			drain(c);
		}
		descend(c);
	}
	ctx_layout(c);
	{
		const int nomem = c->nomem, over = c->over;

		ctx_release(c, &mem);
		g->live_ = NULL;
		kgenome_cfg_release(&mem, c, sizeof *c);
		if (nomem) {
			kgenome_cfg_obj_free(g, &mem);
			return g->status = KGENOME_NOMEM;
		}
		return g->status = over ? KGENOME_OVER_BUDGET : KGENOME_OK;
	}
}

uint32_t kgenome_cfg_obj_terminals(const struct kgenome_cfg_obj *g, int (*fn)(void *user, const struct kgenome_cfg_obj_term_at *t), void *user)
{
	const struct ctx *c = g ? g->live_ : NULL;
	uint32_t e, n = 0;

	if (!c || !fn)
		return 0;
	for (e = 0; e < c->n_ext; e++) {
		const uint64_t lo = c->ext[e].map, hi = lo + c->ext[e].len;
		uint64_t mo;

		for (mo = lo; mo < hi; mo++) {
			const struct pg *pg = kgenome_cfg_pdir_get(&c->dir, mo >> PG_BITS);
			const struct rec *r;
			struct kgenome_cfg_obj_term_at t;
			uint8_t m;
			uint32_t i;

			if (!pg) {
				mo |= PG_N - 1u;        /* a page no path asked: nothing read on it */
				continue;
			}
			m = pg->m[mo & (PG_N - 1u)];
			if ((m & M_STATE) != M_START || (mo & c->ix_mask) || (i = pg->x[(mo & (PG_N - 1u)) >> c->ix_sh]) >= c->n_r)
				continue;
			r = REC(c, i);
			if ((uint32_t)mo != r->tp)
				continue;       /* a plain place of a run: no facts of its own */
			memset(&t, 0, sizeof t);
			t.at = c->ext[e].off + (mo - lo);
			t.len = r->len;
			t.lead = (m & M_LEAD) != 0;
			t.call = (r->flags & R_CALL) != 0;
			t.cflags = (uint8_t)(((r->flags & R_INDIRECT) ? KGENOME_CFG_OBJ_C_INDIRECT : 0u) | ((r->flags & R_LINKED) ? KGENOME_CFG_OBJ_C_LINKED : 0u) |
					     ((REC(c, head_of(c, i))->fx & X_DEAD) ? KGENOME_CFG_OBJ_C_NORET : 0u));
			t.term = (r->flags & R_FLOW) ? r->term : (uint8_t)KGENOME_CFG_OBJ_T_FALL;
			t.target = (t.call && !(r->flags & R_INDIRECT)) || t.term == KGENOME_CFG_OBJ_T_COND || t.term == KGENOME_CFG_OBJ_T_JUMP ? r->target : KGENOME_BROKEN;
			if (t.target != KGENOME_BROKEN) {
				const int k = ext_of(c, t.target);
				const uint64_t tmo = k >= 0 ? c->ext[k].map + (t.target - c->ext[k].off) : 0u;
				const struct pg *tg = k >= 0 ? kgenome_cfg_pdir_get(&c->dir, tmo >> PG_BITS) : NULL;   /* (a page never made: nothing read there; none is made here) */

				t.tgt_read = tg && (tg->m[tmo & (PG_N - 1u)] & M_STATE) == M_START;
			}
			n++;
			if (fn(user, &t))
				return n;
		}
	}
	return n;
}
