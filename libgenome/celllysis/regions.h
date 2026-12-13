/*
 * regions.h - WHICH BYTES OF AN OBJECT HAVE BEEN DECIDED, declared once and asked by whoever would otherwise decide them again.
 *
 * It is a DECLARATION of ranges and nothing else: no value of a byte is read or hashed here, nothing is decoded and no library is searched for. A producer that
 * has decided a range says so (kgenome_regions_declare); a consumer about to analyse a range asks "has this been decided" (kgenome_regions_state) and does not
 * analyse what has.
 *
 *   KGENOME_REG_UNDECODED  nobody has declared anything about these bytes (the state of every byte of a new map). It is NOT "nothing is there": a byte read as
 *                          data (a jump table, a literal pool) is still UNDECODED until a pass records data, which the walk does not yet (cfg_obj.c ADV-C2);
 *   KGENOME_REG_FAILED_*   a decode was tried here and found no instruction, said by WHY, because the reasons are different facts and a caller acts on them differently:
 *       _NODECODE  the bytes decode as nothing;
 *       _OUTSIDE   the instruction would run past the end of the extent that may hold code (or the place is not in one);
 *       _OVERLAP   the place is inside an instruction another path decoded (a different rhythm; the walk keeps the first);
 *   KGENOME_REG_DECODED    these bytes are part of an instruction that decoded;
 *   KGENOME_REG_LIBGUESS   these bytes are probably a statically linked library: the finder's HEURISTIC evidence (the span between a segment's first and last library string);
 *   KGENOME_REG_STATICLIB  these bytes belong to a statically linked library by the file's own symbols (exact): declared by whoever found them, not analysed again as the author's code.
 *                          The two are one question for a matcher calibrated on the span (KGENOME_REG_IS_LIB, kgenome_regions_has_lib) and two for a pass that would LOSE code
 *                          by skipping a guess: the walk's gate (cfg.h `regions`) honours STATICLIB alone.
 *
 * THE MERGE RULE IS A JOIN. The states are ranked in the order of the enum (UNDECODED < the three FAILED < DECODED < LIBGUESS < STATICLIB) and a declaration RAISES its range to its state; a byte already at that
 * rank or above stays as it is. So two producers naming the same bytes agree whichever came first, a failed decode is overtaken by a decode that succeeds and never
 * the other way round (and of two reasons the later in the enum stays, whichever was declared first), and a byte declared STATICLIB stays STATICLIB: a later decode of it is a SECOND ANALYSIS and the answer says so (res->higher, first_higher).
 * A STATICLIB declaration that lands on bytes already decoded or failed is the same fact from the other side (res->analysed): work done before the library was known.
 *
 * THE FORM IS THE BOUNDARIES. A run of equal state is stored as the offset where it STARTS and its state, 8 bytes (offset << 3 | state); its end is the next run's
 * start, so no length is kept and a length cannot disagree with its neighbour. Memory follows the number of changes of state along the object.
 *
 * WHAT A CALL SAYS (CLAUDE.md rule 4):
 *   KGENOME_OK         done;
 *   KGENOME_TRUNCATED  part of the range lies outside the object: clipped (res->clipped);
 *   KGENOME_NOMEM / KGENOME_OVER_BUDGET  the allocator or the ledger refused; THE MAP IS EXACTLY AS IT WAS (the two boundaries a declaration can add are reserved
 *                      before the first change). kgenome_regions_status() is the worst answer any call gave and kgenome_regions_note() lets a producer say its own
 *                      part is incomplete: UNDECODED read from such a map means "cannot say", not "nothing there";
 *   KGENOME_BAD_INPUT  no map, a map never initialised, a state out of the list, an object over 2^61 bytes.
 *
 * COST. A query is two binary searches; a declaration is a search, at most two insertions and a pass over the runs it covers. A chunk holds 512 boundaries (4 KiB);
 * an emptied chunk goes to a spare list, so memory is taken only to reserve, never in the middle of a change.
 *
 * Not thread safe: one map is one thread's. The engine owns its life: one per object, declared into by producers, asked by consumers, freed with the object.
 */
#ifndef KGENOME_REGIONS_H
#define KGENOME_REGIONS_H

#include <stdint.h>
#include <stddef.h>

#include "../kgenome_status.h"
#include "../kgenome_budget.h"
#include "cfg.h"        /* struct kgenome_cfg_mem: the one allocator convention of the lib */

/* The states, in rank order: a declaration raises, it never lowers. The reasons of a failure are consecutive: KGENOME_REG_IS_FAILED. */
enum kgenome_reg_state {
	KGENOME_REG_UNDECODED = 0,
	KGENOME_REG_FAILED_NODECODE = 1,
	KGENOME_REG_FAILED_OUTSIDE = 2,
	KGENOME_REG_FAILED_OVERLAP = 3,
	KGENOME_REG_DECODED = 4,
	KGENOME_REG_LIBGUESS = 5,
	KGENOME_REG_STATICLIB = 6
};

#define KGENOME_REG_IS_FAILED(s) ((s) >= KGENOME_REG_FAILED_NODECODE && (s) <= KGENOME_REG_FAILED_OVERLAP)
#define KGENOME_REG_IS_LIB(s) ((s) >= KGENOME_REG_LIBGUESS)     /* a library by either evidence; a pass that must not delete evidence asks for STATICLIB alone */

/* What a declaration did. All counts are bytes of the request. */
struct kgenome_regions_res {
	uint64_t raised;        /* bytes whose state went up: new information */
	uint64_t same;          /* bytes that already had this state */
	uint64_t higher;        /* bytes that already had a HIGHER state and stay (a decode of a library's bytes: a second analysis refused) */
	uint64_t first_higher;  /* the first of them, valid when higher > 0 */
	uint64_t analysed;      /* of `raised`: bytes that were DECODED or FAILED and are now STATICLIB */
	uint64_t clipped;       /* bytes of the request outside the object */
};

struct kgenome_regions_cfg {
	uint64_t size;                          /* the object's size, at most 2^61 */
	uint32_t chunk;                         /* boundaries a chunk holds, at least 4; 0 = 512 (a test makes it small to force every split) */
	const struct kgenome_cfg_mem *mem;      /* the allocator (NULL: malloc / free) */
	struct kgenome_ledger *led;             /* what the map charges (NULL: nothing) */
};

/* The map. Private to regions.c; it is here to be embedded, not to be read. */
struct kgenome_regions_chunk;
struct kgenome_regions {
	uint64_t size;
	uint32_t cap;
	uint32_t n_dir, cap_dir, n_spare, magic_;
	struct kgenome_cfg_mem mem;
	struct kgenome_ledger *led;
	struct kgenome_regions_chunk **dir;
	struct kgenome_regions_chunk *spare;
	uint64_t n_run;
	uint64_t held;
	enum kgenome_status status;
};

/* An empty map: every byte UNDECODED. Nothing is allocated yet. */
enum kgenome_status kgenome_regions_init(struct kgenome_regions *r, const struct kgenome_regions_cfg *cfg);

/* Everything given back (and credited to the ledger). Safe on a map never initialised; the map then answers BAD_INPUT. */
void kgenome_regions_free(struct kgenome_regions *r);

/* Declare [off, off + len) at least `state`. `res` may be NULL. A zero len, and UNDECODED, change nothing. */
enum kgenome_status kgenome_regions_declare(struct kgenome_regions *r, uint64_t off, uint64_t len, enum kgenome_reg_state state, struct kgenome_regions_res *res);

/* A consumer that asks again and again along an object (the walk, one answer per place the flow names) keeps the last run it was told: `w` is that answer and
 * kgenome_regions_peek reads through it, asking the map only when `off` is outside it. Zero it to begin; it is the consumer's own and is valid while the map is not
 * declared into (a window kept across a declaration may hold the old state). One cache here, so that no consumer writes its own. */
struct kgenome_regions_win {
	uint64_t lo, hi;
	enum kgenome_reg_state st;
};

/* The state of byte `off` and how many bytes from `off` it lasts (*run >= 1 inside the object, clipped to its end). `off` outside: UNDECODED, *run 0. `run` may be
 * NULL. Walk a range with it: off += *run. */
enum kgenome_reg_state kgenome_regions_state(const struct kgenome_regions *r, uint64_t off, uint64_t *run);

static inline enum kgenome_reg_state kgenome_regions_peek(const struct kgenome_regions *r, struct kgenome_regions_win *w, uint64_t off)
{
	uint64_t run = 0;

	if (off >= w->lo && off < w->hi)
		return w->st;
	w->st = kgenome_regions_state(r, off, &run);
	w->lo = off;
	w->hi = off + run;      /* (a run of 0, an offset outside the object: the window is empty and the next ask goes to the map) */
	return w->st;
}

/* 1 when ANY byte of [off, off + len) is in exactly `state` (the range clipped to the object; 0 for an empty range or a map that is not ready). The one question a
 * consumer asks of a range, kept here so that it is answered by the runs and never by a copy of the spans. */
int kgenome_regions_has(const struct kgenome_regions *r, uint64_t off, uint64_t len, enum kgenome_reg_state state);
/* The same for a library of either evidence (LIBGUESS or STATICLIB): what a consumer asks that was calibrated on the finder's whole span. */
int kgenome_regions_has_lib(const struct kgenome_regions *r, uint64_t off, uint64_t len);

/* A producer says its own part is incomplete: folded into kgenome_regions_status. */
void kgenome_regions_note(struct kgenome_regions *r, enum kgenome_status s);

enum kgenome_status kgenome_regions_status(const struct kgenome_regions *r);    /* the worst answer any call gave, or any note */
uint64_t kgenome_regions_held(const struct kgenome_regions *r);                 /* bytes the map holds (what the ledger was charged) */

/* Every invariant of the form, 1 when they all hold: offsets strictly increasing and inside the object, no run equal to the one before it (the first to
 * UNDECODED), no empty chunk, the count right. For a test and a DEBUG build. */
int kgenome_regions_check(const struct kgenome_regions *r);

#endif /* KGENOME_REGIONS_H */
