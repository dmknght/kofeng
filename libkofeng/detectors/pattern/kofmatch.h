/*
 * kofmatch.h - pattern matching over the object under scan.
 *
 * Reads the compiled format defined in kofmod/kofsig.h. The generator writes
 * that format and this reads it; neither knows anything else about the other.
 *
 * The context holds the object bytes and a one entry memo. The memo is what
 * makes the readable authoring form also the fast one: a module that writes
 * several separate kof_find_str() calls against the same set and region would
 * otherwise pay a pass for each. Caching one result turns N calls into one pass
 * plus N-1 comparisons, and it lives here rather than in the module because
 * modules are required to hold no state.
 */

#ifndef KOFENG_KOFMATCH_H
#define KOFENG_KOFMATCH_H

#include <stdint.h>
#include <kofmod/kofsig.h>   /* struct kof_range */
#include "../../kofcore/kofcore.h"
#include "../../databases/pack/hexprog.h"

/*
 * HOW MANY DISTINCT RANGES ONE OBJECT IS ASKED ABOUT.
 *
 * A rule can only name a range it can describe - the object, a region, a run
 * some parse reported - and there are few of those. Eight covers the shipping
 * base with room to spare and is one cache line's worth of keys; a miss costs
 * exactly what every call used to cost, so being wrong here is slow and never
 * incorrect.
 */
#define KOF_ENT_MEMO 8u

/*
 * One memo cell: the question (the slot) and its answer for the current object.
 *
 * The memo is a CACHE, and was a table. It had a cell for every (marker, mask) of
 * the database - two bytes each, calloc'd per scanner - so a million markers and
 * three masks cost every scanner 6 MB and a base of eight million 48 MB, and the
 * scanner's reserved cost scaled with the database. What the memo is for is not
 * asking the same question twice in one object, and an object asks as many
 * questions as the modules that ran, not as many as there are markers. So it is a
 * direct-mapped cache of KOF_MEMO_CELLS_MAX cells at most, keyed by the slot: a
 * cell another slot took is an answer forgotten, which costs the search being done
 * again and cannot change what the search finds. For a database whose slots all fit
 * (the shipping one) the map is the identity and nothing is ever evicted.
 */
struct kof_memo_cell {
	uint32_t slot;
	uint16_t v;          /* generation << 2 | answer */
	uint16_t pad;
};

#define KOF_MEMO_CELLS_MAX (1u << 16)

struct kof_match_ctx {
	kof_buf data;

	/*
	 * Search state for one object, owned here because it is all searching: the
	 * presence set that says a pattern cannot be here, and the memo that stops the
	 * same question being asked twice. Neither is scan bookkeeping - the scanner
	 * decides *which* ranges to ask about, the matcher decides how to answer.
	 */
	struct kof_gram *gram;      /* owned; built lazily, see kof_match_begin */
	/*
	 * The presence table to USE for this object, which is the one above or
	 * nothing. Separate from ownership because the filter is worth having on a
	 * small object and worth skipping on a large one, and that is decided per
	 * object while the table itself is kept.
	 */
	struct kof_gram *gram_use;
	/*
	 * THE PRESENCE SET IS NOT BUILT UNTIL THE SEARCHING HAS EARNED IT.
	 *
	 * It used to be stamped for every object in kof_match_begin, before
	 * anything knew whether a single search would follow. That is a full
	 * pass over the object, and measured against the shipping base it was
	 * pure cost: a corpus of 3024 samples took 9.8 s with it and 1.7 s
	 * without, for identical detections, because the multi-pattern tables
	 * had already answered everything and the residue it filtered was 76 MB
	 * against the 2896 MB the stamping read.
	 *
	 * At a large base the same filter is what keeps the residue affordable,
	 * so the answer is not to remove it but to stop GUESSING which case
	 * this object is in. `gram_want` says it may be built; it is built at
	 * the first search that finds the unfiltered searching has already
	 * read more than the stamping would - see gram_late.
	 */
	uint8_t          gram_want;
	uint32_t         gram_patterns;   /* what the engine declared; 0 -> no table */
	/*
	 * HOW BIG A TABLE, and HOW MANY PATTERNS MAKE IT WORTH ONE. Zero on
	 * both means the defaults, which are sized for a whole file.
	 *
	 * A matcher over the symbol block wants neither default. The table is
	 * sized to keep occupancy low for the LARGEST buffer it will ever
	 * stamp, and that buffer is a quarter megabyte rather than a hundred,
	 * so 32MB of it would be memory nothing reads. And the threshold
	 * exists because stamping costs a pass over the buffer - which for a
	 * few kilobytes is paid back by the second search, not the hundred and
	 * fortieth.
	 */
	uint8_t          gram_bits;
	uint32_t         gram_min;

	/*
	 * The memo, one cell per (string, range) pair, STAMPED RATHER THAN CLEARED.
	 *
	 * A cell holds the generation that wrote it in its top bits and the answer in
	 * its bottom two, and a cell whose generation is not the current one reads as
	 * unknown. That is what makes starting an object O(1): clearing it instead is
	 * work proportional to the whole database, paid on every object, including the
	 * objects where the filters decide to run nothing at all. At four million
	 * records that memset is megabytes per object and it defeats the purpose of
	 * having a filter.
	 *
	 * The same trick the presence table already uses, for the same reason. Two
	 * bytes a cell rather than one is the price, and it buys back far more than it
	 * costs the moment the database stops being small.
	 */
	struct kof_memo_cell *memo;
	uint32_t         memo_len;  /* cells (a power of two), not bytes */
	uint16_t         memo_gen;



	/*
	 * ENTROPY ALREADY ANSWERED FOR THIS OBJECT, and why it is remembered
	 * rather than computed up front.
	 *
	 * kof_entropy_at builds a 256-bucket histogram over the range and then
	 * a logarithm per bucket, so asking twice costs twice. Rules ask about
	 * the SAME few ranges - the whole object, one region, the unclaimed run
	 * - because those are the ranges a rule can name, so nearly every
	 * repeat is an exact repeat.
	 *
	 * MEASURED, with 2000 heuristics loaded over the 300-file subset:
	 * kentropy_eighths and kentropy_hist together came to
	 * 3,334,213,008 instructions, against 3,235,910 with the shipping base.
	 * A thousandfold, and it is the whole of why that configuration is 24.8%
	 * slower - the same answer recomputed once per rule per object.
	 *
	 * LAZY AND NOT PRECOMPUTED AT PARSE. Building it for every region of
	 * every object is a pass over bytes nobody asked about: the shipping
	 * base calls kof_entropy_at from exactly two modules, so that pass
	 * would be ~300 million instructions spent to save three million. This
	 * costs nothing until something asks, and nothing twice after that.
	 *
	 * Cleared by kof_match_begin's memset along with everything else, which
	 * is what keeps it correct when the object - or the normalised view of
	 * it - changes.
	 */
	struct kof_ent_memo {
		uint64_t off, len;
		uint32_t val;
		uint8_t  live;
	} ent[KOF_ENT_MEMO];
	uint8_t ent_next;               /* round robin over ent[] */

	/* Counters, for measuring whether the memo is worth its complexity. */
	uint64_t n_calls;
	uint64_t n_bytes_scanned;
	uint64_t n_bytes_indexed;   /* what building the presence set cost */
	/* Hex walks that could not be done (no memory for the wide walk): each is a
	 * pattern that answered "no" without having looked. The scanner reads it after
	 * the detectors and the object says KOF_BROKEN_LIMIT. Zero is normal. */
	uint32_t n_hex_cut;
};

void kof_match_begin(struct kof_match_ctx *m, kof_buf data);



/* Answers a memo cell can hold, in its low two bits. */
#define KOF_MEMO_UNKNOWN 0
#define KOF_MEMO_ABSENT  1
#define KOF_MEMO_PRESENT 2

/* The generation occupies the rest. Zero is never a live generation, so a freshly
 * allocated memo reads as entirely unknown without being written. */
#define KOF_MEMO_GEN_MAX 0x3fffu

/*
 * "Answer this one, and cache nothing."
 *
 * A slot past the end of the memo already means no cell, which kof_match_lookup
 * handles because a database can legitimately have no memo at all. This names
 * that, so a caller with a question the memo cannot key - one whose mask spans
 * two different buffers, say - says so rather than passing a plausible-looking
 * slot number and quietly overwriting the answer that belongs to it.
 */
#define KOF_MEMO_NONE 0xffffffffu

/*
 * Attach the per-object search state. `memo_len` counts cells; `gram` is built on
 * first use and restamped per object.
 */
int  kof_match_state_init(struct kof_match_ctx *, uint32_t n_patterns,
			  uint32_t memo_len);
/* What a memo for `memo_len` slots costs: what kof_match_state_init will allocate. */
uint64_t kof_match_memo_bytes(uint32_t memo_len);
void kof_match_state_free(struct kof_match_ctx *);
void kof_match_state_trim(struct kof_match_ctx *);

/*
 * Is a declared pattern present in these ranges? `slot` indexes the memo.
 *
 * Two stages, and the first is what makes it affordable: the presence set says whether
 * the pattern's first four bytes occur in the object at all, and only then is a search
 * run. A marker that is absent - nearly every marker for nearly every object - costs
 * one table lookup and no scan. That stage does not depend on the ranges, so absence
 * answers every range at once.
 *
 * `answered_without_scan` is incremented when the presence set settled it, so a caller
 * can report what the filter earned.
 *
 * This is the whole of what a caller wants, and the pieces underneath it are not
 * exported: a caller assembling them differently is a caller that can get the
 * two-stage order wrong.
 */
/*
 * The memo on its own, for a question this matcher cannot answer itself.
 *
 * The symbol block is searched by a SECOND matcher, because it is not the
 * object's bytes - but the question "is this marker in that range of this
 * object" is the same KIND of question and deserves the same cache. Rather
 * than give that matcher a memo of its own, which would double a table sized
 * by the whole database to serve a buffer of a few kilobytes, the caller reads
 * and writes the existing cell around a search it runs elsewhere.
 *
 * The cell protocol - the generation in the top bits, the answer in the low two
 * - stays here, where kof_match_lookup also uses it. A caller reimplementing it
 * would be a second copy of the one rule that decides whether a cached answer is
 * still this object's.
 *
 * get returns -1 for "not known", else 0 or 1. Both are no-ops when the matcher
 * has no memo, so a caller need not test for one.
 */
int  kof_match_memo_get(const struct kof_match_ctx *, uint32_t slot);
void kof_match_memo_put(struct kof_match_ctx *, uint32_t slot, int found);

/*
 * One lookup, as one request: which cell of the memo, which ranges of the object,
 * which pattern, and the counter the caller keeps. The pattern is the same
 * quadruple an entry of the string table carries (bytes, len, kind, flags), so the
 * caller fills it from the entry and does not unpack it.
 *
 * `answered` is the caller's ledger - NULL for none. It is incremented when the
 * presence set answers "not here" without a scan.
 */
struct kof_match_pat {
	const uint8_t *bytes;
	uint16_t       len;
	uint8_t        kind;
	uint8_t        flags;
};

struct kof_match_req {
	uint32_t                slot;      /* memo cell, or KOF_MEMO_NONE */
	uint32_t                next;      /* how many ranges `ext` holds */
	const struct kof_range *ext;
	struct kof_match_pat    pat;
	uint64_t               *answered;  /* ledger, or NULL */
};

/* Passed by const pointer on the hot path: nothing here is copied. */
int kof_match_lookup(struct kof_match_ctx *, const struct kof_match_req *rq);

/*
 * Does the pattern match at exactly this offset? No search - one compare, or one
 * bounded walk for a hex pattern.
 *
 * Separate from kof_match_lookup because it is a different operation with a
 * different cost, and conflating them would route a comparison of eight bytes
 * through range resolution and a memo. It is also not memoised: the offset is
 * computed by the module at run time, so there is nothing constant to key on, and
 * caching a memcmp would cost more than repeating it.
 *
 * The bound check is here rather than in the caller: a module supplies the offset,
 * the offset comes from the file, and a compare that walks off the mapping is the
 * one failure this layer exists to make impossible.
 */
int kof_match_at(struct kof_match_ctx *, uint64_t off,
		 const uint8_t *bytes, uint16_t len, uint8_t kind, uint8_t flags);

/*
 * Does the hex program match starting exactly at `start`?
 *
 * Exported for the multi-pattern pass, which finds anchor runs in its own
 * batched sweep and then has to finish them the same way hex_search does. A
 * second copy of the walk would be a second thing that can disagree about what
 * a gap, an alternation or a mask means - and only one of the two would be the
 * one the unit suite exercises.
 *
 * `d.n` IS THE LIMIT, not the object's length: the caller shrinks the view to
 * the end of the range it was asked about, which is what stops a match starting
 * inside a region and running out the far side of it. See hex_search.
 */
int kof_hex_walk(kof_buf d, uint64_t start, const uint8_t *prog);

/*
 * The same walk with the pattern's OPTIONS applied - ICASE folds concrete
 * letter bytes, FULLWORD and TOKEN test the neighbours of the match.
 *
 * A caller that holds a descriptor must use this one. kof_hex_walk above is
 * the bare question and answers as though the pattern carried no options, so
 * asking it about a pattern that does have them reports a match the real
 * matcher would refuse - and kofmultimatch writes its answers into the memo,
 * where they are read as final.
 */
int kof_hex_walk_flags(kof_buf d, uint64_t start, const uint8_t *prog,
		       uint8_t flags);

/*
 * THE MATCHES WHOSE ANCHOR RUN SITS AT `q`, the earliest of them (2026-12-17). hex_search asks it for every
 * anchor it finds and the multi-pattern verify for the one the table found, so the two finish a candidate with
 * one routine (they disagreed: MATCH-PIX-ICASE, MATCH-PIX-OOM).
 *
 * `d.n` is the right EDGE and `lo` the left one: no match runs past `d.n`, and neither edge has a neighbour
 * beyond it for the word rule (the extent asked about, or the object for a call that has none). A start is
 * taken only in [smin, smax]. The anchor run is compared first, with the pattern's case rule.
 *
 * Answers the earliest start, or UINT64_MAX for none. A walk that could not be made (its memory) adds one to
 * `*cut`, which the caller compares: the answer is then incomplete, not "absent".
 */
struct kof_hex_anchor_req {
	kof_buf        d;
	uint64_t       lo, smin, smax, q;
	const uint8_t *prog;
	uint8_t        flags;
	uint32_t      *cut;           /* required */
};
uint64_t kof_hex_anchor_start(const struct kof_hex_anchor_req *rq);

/* Search a single ad-hoc range, for the same reason: the module computed it. */
int kof_match_in(struct kof_match_ctx *, uint64_t off, uint64_t len,
		 const uint8_t *bytes, uint16_t plen, uint8_t kind, uint8_t flags);

/*
 * Where the pattern is, rather than whether it is there. KGENOME_BROKEN if absent.
 *
 * For unpackers. A packed executable is read relative to a marker its stub carries
 * - UPX's l_info is found by its magic and every block offset follows from it - so
 * "is it present" is not the question; "where" is. The search computes this either
 * way, so reporting it costs nothing that whether does not already cost.
 */
uint64_t kof_match_where(struct kof_match_ctx *, uint64_t off, uint64_t len,
			 const uint8_t *bytes, uint16_t plen, uint8_t kind,
			 uint8_t flags);

/*
 * DOES A MATCH START IN [start, end], both ends included (owner, 2026-11-25: Find in range - a string counts when its
 * match STARTS inside the range). One search of the window [start, end + the longest match + 1) and the earliest match
 * in it: its start is <= end exactly when a match starts in the range, and the window holds every match that does. With
 * start == end it is the compare at one place (kof_match_at). The window is the host's bound like kof_match_in's: past the
 * object it is cut, and an end before start answers no.
 */
int kof_match_starts(struct kof_match_ctx *, uint64_t start, uint64_t end,
		     const uint8_t *bytes, uint16_t plen, uint8_t kind, uint8_t flags);

#endif /* KOFENG_KOFMATCH_H */
