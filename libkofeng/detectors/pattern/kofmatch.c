/*
 * kofmatch.c - literal search.
 *
 * It builds nothing: no automaton, no per-scan preparation. Building a shared
 * structure over every pattern in a database is what forces that structure to be
 * resident and to grow with the database, which is the cost this design avoids.
 * The same reasoning rules out a structure scoped to one module or one call, lazily
 * built and cached, too - not because it grows with the whole database at once, but
 * because a long, varied scan run eventually touches most modules that target a
 * common format anyway, and a cache that has been touched by "most of the database"
 * has paid the cost it was meant to avoid, just later. Every optimisation here
 * therefore has to hold within a single call: no state that outlives it, so nothing
 * it does can ever correlate with how large the database is.
 *
 * It trusts nothing in a compiled array either. Those arrive as bytes out of a
 * database, so every offset and length is bounds checked; a malformed set yields no
 * matches and never reads outside the array.
 */

/* Before any include, not after: memmem is a GNU/BSD extension and a feature test
 * macro placed after the first include has no effect at all - see kof_memmem in
 * kofplatform.h for what it is and why the Windows side of it does not need this. */
#define _GNU_SOURCE

#include "../../kofcore/kofcore.h"
#include "kofmatch.h"
#include "../../databases/pack/dbcore.h"   /* KOF_STR_* */
#include "../../kofcore/kofplatform.h"
#include "kofmatch_lit.h"   /* fold, find_lit - the literal search, in a header so a test can run it */

#include <stdlib.h>
#include <string.h>

/* Defined with the presence set further down; declared here because starting on a new
 * object is the first thing in the file and restamping the table is part of it. */
/*
 * 24 bits of table, 16-bit generation stamps: 32MB, fixed whatever the database
 * holds. Measured on 400 binaries, 22 bits saturated on the files above 1MB and cost
 * 5x the wall time; 26 bits was slower again from TLB pressure.
 */
/*
 * THE BIGGEST the presence table may get, not the size it is.
 *
 * It used to be the size: every scanner that built one allocated 2^24 stamps -
 * 32 MB - whether the object was ten kilobytes or ten megabytes, and calloc's
 * laziness does not save it because stamping writes scattered across the whole
 * table and faults the pages in for real.
 *
 * The table is sized from the OBJECT instead, because that is what fills it:
 * after stamping n bytes it is about 1 - e^(-n/slots) full, so slots of about
 * n / ln2 is the smallest table that is still under half full. A 64 KB object
 * gets 128 K slots - 256 KB - instead of 32 MB.
 *
 * It grows and never shrinks within a scanner, so a walk that meets one large
 * object pays for one large table and every object after it reuses it. The cap
 * is what makes that bounded.
 */
#define GRAM_BITS      24               /* the cap: 2^24 stamps = 32 MB */
#define GRAM_BITS_MIN  12               /* 4096 stamps = 8 KB */
#define GRAM_SLOTS (1u << GRAM_BITS)
#ifndef GRAM_MIN_PATTERNS
#define GRAM_MIN_PATTERNS 140
#endif

/*
 * The object size past which the presence table stops paying for itself.
 *
 * Occupancy after stamping an n byte object is about 1 - e^(-n/GRAM_SLOTS), so half
 * full is at GRAM_SLOTS * ln 2 - a shade under 11.7MB with a 24 bit table. Past that
 * the filter rejects less than it admits and still costs a pass over the object to
 * build, so it is skipped and every search runs.
 */
#define GRAM_MAX_BYTES ((uint64_t)GRAM_SLOTS * 693u / 1000u)

static struct kof_gram *gram_new(uint8_t bits);
static void             gram_free(struct kof_gram *);
static uint64_t         gram_build(struct kof_gram *, kof_buf);
static int              gram_may_contain(const struct kof_gram *, const uint8_t *,
					 uint16_t len, int icase);
static int              gram_ensure(struct kof_match_ctx *);

/*
 * Start on a new object.
 *
 * Keeps the state that is expensive to make and resets the state that is per object:
 * the presence table survives and is restamped, the memo is cleared, the counters go
 * back to zero.
 */
void kof_match_begin(struct kof_match_ctx *m, kof_buf data)
{
	struct kof_gram *gram = m->gram;
	struct kof_memo_cell *memo = m->memo;
	uint32_t memo_len = m->memo_len;
	uint32_t patterns = m->gram_patterns;
	uint8_t  bits = m->gram_bits;
	uint32_t gmin = m->gram_min;
	uint16_t gen = m->memo_gen;

	memset(m, 0, sizeof *m);
	m->data = data;
	m->gram = gram;
	m->memo = memo;
	m->memo_len = memo_len;
	m->gram_patterns = patterns;
	m->gram_bits = bits;
	m->gram_min = gmin;

	/*
	 * A new generation instead of a new memo.
	 *
	 * The wrap is the only time anything is cleared, and after it every cell holds
	 * a generation that cannot recur, so the zeroing has to be real. Once every
	 * sixteen thousand objects.
	 */
	if (++gen > KOF_MEMO_GEN_MAX) {
		if (memo)
			memset(memo, 0, (size_t)memo_len * sizeof *memo);
		gen = 1;
	}
	m->memo_gen = gen;

	/*
	 * Is the presence table worth building for THIS object?
	 *
	 * It is stamped from the object's own bytes, so its occupancy is set by the
	 * object's size and not by the database's: an n byte object fills about
	 * 1 - e^(-n/SLOTS) of it. Past half full the filter admits more than it
	 * rejects while still costing a pass over every byte to build, which is the
	 * one shape where it is pure loss - so past that size it is not built and the
	 * searches run unfiltered.
	 *
	 * Conservative on real data: files repeat themselves, so the distinct grams in
	 * an object are fewer than its length and the true occupancy is below the
	 * estimate. The threshold errs towards keeping the filter.
	 */
	/*
	 * ELIGIBLE, NOT BUILT. Whether it is worth stamping this object cannot
	 * be known here: it depends on how much searching follows, and nothing
	 * has searched yet. See kof_match_ctx.gram_want and gram_late.
	 */
	m->gram_want = data.n <= (m->gram_bits
				  ? (uint64_t)(1u << m->gram_bits) * 693u / 1000u
				  : GRAM_MAX_BYTES);
	m->gram_use = NULL;
	m->n_bytes_indexed = 0;
}

/*
 * Stamp the object now, if the searching done so far says it would have paid.
 *
 * THE EVIDENCE IS THE BYTES ALREADY SEARCHED. Stamping reads the object once;
 * an unfiltered search reads the region it was given. So once the searches have
 * read more of this object than stamping it would, the filter has demonstrated
 * its own case and the ones still to come get it. An object that never searches
 * that much never pays for it.
 *
 * This is a heuristic about the FUTURE and is stated as one: the bytes already
 * spent are used as the estimate of the bytes still to come. What it guarantees
 * is the bound - at most GRAM_EARN object-reads of unfiltered searching are
 * lost before the filter turns on, against a cost today of one stamping pass on
 * every object whether or not anything searches it.
 *
 * It also removes a constant that could only ever be right for one database
 * size. GRAM_MIN_PATTERNS asked "are there enough markers to bother"; a base of
 * 43 records answered yes and lost 5.8x, and a base of four million would have
 * answered yes for the right reason. The question the object can answer for
 * itself is the better one.
 */
#define GRAM_EARN 2u

static void gram_late(struct kof_match_ctx *m)
{
	if (m->gram_use || !m->gram_want || !m->data.n)
		return;
	if (m->n_bytes_scanned < (uint64_t)GRAM_EARN * m->data.n)
		return;
	m->gram_want = 0;               /* decided, one way or the other */
	if (!gram_ensure(m))
		return;
	m->gram_use = m->gram;
	m->n_bytes_indexed = gram_build(m->gram_use, m->data);
}

/*
 * Find a literal in [off, off+len), clamped to the object.
 *
 * Kept apart from match_ranges because the range walk and the single-range search
 * are different jobs, and because clamping in one place is what stops every caller
 * repeating it.
 *
 * A len of 0 means the range is not present in this object and there is nothing to
 * search - not "search everything", which would turn an absent region into a scan of
 * the whole file.
 */
static int find_range(struct kof_match_ctx *m, uint64_t off, uint64_t len,
		      const uint8_t *bytes, uint32_t nbytes, int nocase,
		      uint64_t *hit)
{
	uint64_t at = 0;

	m->n_calls++;
	len = kof_clip_len(m->data.n, off, len);
	if (len == 0 || nbytes == 0)
		return 0;

	m->n_bytes_scanned += len;
	if (!find_lit(m->data.p + off, len, bytes, nbytes, nocase, &at))
		return 0;
	if (hit)
		*hit = off + at;
	return 1;
}

/* ---- presence set --------------------------------------------------------- */


struct kof_gram {
	uint16_t *stamp;
	uint16_t  gen;
	uint32_t  slots;
	uint8_t   bits;
};

/* The threshold is gram_ensure's - its only caller tests it before calling, so
 * testing it again here was a second copy of one decision. */
static struct kof_gram *gram_new(uint8_t bits)
{
	struct kof_gram *g;

	g = calloc(1, sizeof *g);
	if (!g)
		return NULL;
	g->bits = bits;
	g->slots = 1u << bits;
	/* calloc is lazy, but build writes scattered stamps, so the pages get touched
	 * for real - which is why this is not allocated when it will not be used. */
	g->stamp = calloc(g->slots, sizeof *g->stamp);
	if (!g->stamp) {
		free(g);
		return NULL;
	}
	return g;
}

static void gram_free(struct kof_gram *g)
{
	if (!g)
		return;
	free(g->stamp);
	free(g);
}

static uint32_t gram_hash4(const struct kof_gram *g, const uint8_t *p)
{
	uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
	/* Odd multiplier, high bits taken: mixes all four input bytes into the index,
	 * which matters because the low bytes of a gram in text or code are far from
	 * uniform. */
	return (v * 2654435761u) >> (32 - g->bits);
}

static uint64_t gram_build(struct kof_gram *g, kof_buf b)
{
	uint64_t i;

	if (!g)
		return 0;
	if (++g->gen == 0) {
		/* Wrapped: every slot still holds a stamp from 65535 objects ago,
		 * which would now read as current. */
		memset(g->stamp, 0, (size_t)g->slots * sizeof *g->stamp);
		g->gen = 1;
	}
	if (b.n < 4)
		return 0;
	for (i = 0; i + 4 <= b.n; i++)
		g->stamp[gram_hash4(g, b.p + i)] = g->gen;
	return b.n;
}

static int gram_may_contain(const struct kof_gram *g, const uint8_t *b,
			    uint16_t len, int icase)
{
	uint8_t letter[4], base[4];
	int nl = 0, i, comb;

	/* No table, or too short to key on: everything is a candidate. Checked here so
	 * no caller has to remember it. */
	if (!g || len < 4)
		return 1;
	if (!icase)
		return g->stamp[gram_hash4(g, b)] == g->gen;

	/* The table holds the object's bytes as they are, so a folded pattern has to be
	 * looked up as every case combination its letters allow. */
	for (i = 0; i < 4; i++) {
		uint8_t c = b[i];
		base[i] = c;
		letter[i] = 0;
		if (kof_is_alpha(c)) {
			letter[i] = 1;
			nl++;
			base[i] = (uint8_t)(c | 0x20);
		}
	}
	for (comb = 0; comb < (1 << nl); comb++) {
		uint8_t v[4];
		int bit = 0;
		for (i = 0; i < 4; i++) {
			v[i] = base[i];
			if (letter[i]) {
				if (comb & (1 << bit))
					v[i] = (uint8_t)(base[i] & ~0x20u);
				bit++;
			}
		}
		if (g->stamp[gram_hash4(g, v)] == g->gen)
			return 1;
	}
	return 0;
}

/* ---- hex patterns --------------------------------------------------------- */

/*
 * Does one alternative match at `at`?
 *
 * The unmasked path is a memcmp the compiler vectorises and is the common case by a
 * wide margin; the masked path only runs for a pattern that actually has wildcards.
 */
/*
 * ONE BYTE, FOLDED OR NOT.
 *
 * ICASE on a hex pattern folds LETTERS AND NOTHING ELSE. 0x41 and 0x61 are the
 * same letter and it is reasonable to want either; 0x01 and 0x21 differ by the
 * same bit and are not a case pair of anything. Folding by arithmetic rather
 * than by class would make every pattern with bit 5 set mean twice what it
 * says.
 */
static int hex_eq(uint8_t got, uint8_t want, int icase)
{
	if (got == want)
		return 1;
	if (!icase)
		return 0;
	if ((uint8_t)(want | 32u) < 'a' || (uint8_t)(want | 32u) > 'z')
		return 0;
	return (uint8_t)(got | 32u) == (uint8_t)(want | 32u);
}

static int alt_at(kof_buf d, uint64_t at, const uint8_t *prog,
		  const struct kof_hex_alt *a, int icase)
{
	const uint8_t *b = prog + a->data_off;

	if (!kof_in_range(d, at, a->len))
		return 0;
	/*
	 * A CLASS IS ONE BYTE AND A LOOKUP - see KOF_HEX_ALT_CLASS. Tested
	 * before the mask, because the two are exclusive and this is the
	 * cheaper question: one shift and one AND against a table the compiler
	 * already built.
	 *
	 * ICASE does not apply. A class names the values it accepts, so
	 * "either case" is something the class either contains or does not -
	 * folding it here would silently widen a set the author wrote out.
	 */
	if (a->flags & KOF_HEX_ALT_CLASS) {
		const uint8_t *set = prog + a->data_off;
		uint8_t c = d.p[at];

		return (set[c >> 3] & (uint8_t)(1u << (c & 7u))) != 0;
	}
	if (!(a->flags & KOF_HEX_ALT_MASKED)) {
		uint16_t i;

		if (!icase)
			return memcmp(d.p + at, b, a->len) == 0;
		for (i = 0; i < a->len; i++)
			if (!hex_eq(d.p[at + i], b[i], 1))
				return 0;
		return 1;
	}
	{
		const uint8_t *msk = b + a->len;
		/* Only when the flag says so - see KOF_HEX_ALT_NEG. An
		 * alternative without it has no third array to read. */
		const uint8_t *neg = (a->flags & KOF_HEX_ALT_NEG)
				     ? msk + a->len : NULL;
		uint16_t i;

		for (i = 0; i < a->len; i++) {
			int differs = ((d.p[at + i] ^ b[i]) & msk[i]) != 0;

			/*
			 * AND THE FOLD, FOR WHOLE BYTES ONLY.
			 *
			 * A half-masked byte is a nibble, and a nibble is not a
			 * letter - "4?" covers 0x40 to 0x4F, of which some are
			 * letters and some are not, so there is no case pair to
			 * fold. Applied where the mask is 0xFF and nowhere
			 * else, which is exactly where the byte is concrete.
			 *
			 * Not applied to a negated byte either: "anything but
			 * this letter" folded would be "anything but either
			 * case", which is a different and much broader claim
			 * than what was written.
			 */
			if (differs && icase && msk[i] == 0xffu &&
			    !(neg && neg[i]) && hex_eq(d.p[at + i], b[i], 1))
				differs = 0;
			/* A plain byte matches when it does NOT differ, a
			 * negated one when it does. One comparison either
			 * way. */
			if (differs != (neg && neg[i]))
				return 0;
		}
		return 1;
	}
}

/*
 * Walk the steps forward from `start`, carrying the set of positions still in play.
 *
 * The set is what makes this bounded. Recursing per gap offset and per alternative
 * would multiply the branching factor at every step; carrying positions and
 * deduplicating them adds them instead, so the work is the sum over steps of
 * (positions x gap span x alternatives) rather than the product. Two paths that
 * arrive at the same offset become one, which is the whole trick.
 *
 * The set is kept sorted so the dedup is a comparison against the last write, and
 * so a caller could ask where the match ended.
 */
/*
 * A hex pattern's WORD BOUNDARY, which needs the match's end and therefore
 * lives in the walk.
 *
 * A literal knows its length before it searches; a hex pattern does not - a gap
 * or a group makes the span vary, so where the match ENDS is only known once
 * the walk has run. The final position set is exactly that set of ends, so the
 * test belongs here and nowhere earlier.
 *
 * ANY END WILL DO. One pattern can match to several ends at one start, and the
 * question a FULLWORD asks is whether the thing it found stands alone - so it
 * is satisfied by one end that does, the same way a literal is satisfied by one
 * occurrence.
 */
static int hex_bound_ok(kof_buf d, uint64_t lo, uint64_t start, const uint64_t *ends,
			uint32_t n_ends, uint8_t flags)
{
	uint32_t k;

	if (!(flags & KOF_STR_BOUNDED))
		return 1;
	/* The rule is kof_str_stands, the literal's own (TOKEN is not FULLWORD: MATCH-HEX-TOKEN), between the
	 * edges [lo, d.n) of the extent asked about (MATCH-EXTENT). A hex program has no WIDE form, so its
	 * neighbours are bytes. */
	flags &= (uint8_t)~KOF_STR_WIDE;
	for (k = 0; k < n_ends; k++)
		if (kof_str_stands(d.p, lo, d.n, start, ends[k], flags))
			return 1;
	return 0;
}

/*
 * THE WALK WHEN MORE THAN KOF_HEX_MAX_REACH DISTINCT ENDS ARE IN PLAY.
 *
 * hex_walk below carries the ends in two arrays of KOF_HEX_MAX_REACH and, past
 * that, used to DROP the high end - so a pattern that matched only through its
 * longest path answered "no match" on bytes that hold it, with nothing said. The
 * set of distinct ends is bounded by the PROGRAM (every end is a sum of one gap and
 * one alternative per step), not by a number chosen for a table, so this walk is
 * sized from the program and never drops one. It is only entered when the narrow
 * walk would have dropped something, so the common candidate pays nothing for it.
 *
 * AND ITS COST IS NOT THE NARROW WALK'S FOR MORE POSITIONS. Each step marks, for
 * every position carried, the interval of places the next part may begin (a
 * difference array), then walks those places once: the work of a step is the
 * positions plus the span plus (distinct places x alternatives), where the narrow
 * walk paid positions x gap width x alternatives with the duplicates among them.
 * The bound the format gives is KOF_HEX_MAX_STEPS steps of at most
 * KOF_HEX_MAX_ALTS alternatives over a span of at most steps x (alternative +
 * gap) bytes.
 *
 * When the memory for the arrays cannot be had the walk says so through `cut`
 * (the caller's counter, which reaches the object as KOF_BROKEN_LIMIT) and
 * answers no - it was not able to look.
 */
static int hex_walk_wide(kof_buf d, uint64_t lo, uint64_t start, const uint8_t *prog,
			 uint8_t flags, uint32_t *cut)
{
	const struct kof_hex_hdr *h = (const void *)prog;
	const struct kof_hex_step *steps = (const void *)(prog + h->steps_off);
	const struct kof_hex_alt *alts = (const void *)(prog + h->alts_off);
	uint64_t span = 1;
	uint32_t i, k, n_cur = 1, *cur, *next;
	int16_t *diff;
	uint8_t *seen;
	void *mem;
	int ok = 0;

	for (i = 0; i < h->n_steps; i++) {
		uint32_t j, widest = 0;

		for (j = 0; j < steps[i].n_alts; j++)
			if (alts[steps[i].alt_first + j].len > widest)
				widest = alts[steps[i].alt_first + j].len;
		span += (uint64_t)steps[i].gap_max + widest;
	}
	/* One block: two position arrays, the interval marks and the seen bits. */
	mem = malloc((size_t)(span * 2u * sizeof *cur +
			      (span + KOF_HEX_MAX_GAP_TOTAL + 2u) * sizeof *diff +
			      span / 8u + 2u));
	if (!mem) {
		if (cut)
			(*cut)++;
		return 0;
	}
	cur = mem;
	next = cur + span;
	diff = (int16_t *)(next + span);
	seen = (uint8_t *)(diff + span + KOF_HEX_MAX_GAP_TOTAL + 2u);
	memset(diff, 0, (size_t)(span + KOF_HEX_MAX_GAP_TOTAL + 2u) * sizeof *diff);
	cur[0] = 0;

	for (i = 0; i < h->n_steps; i++) {
		const struct kof_hex_step *st = &steps[i];
		uint32_t n_next = 0, t_lo = UINT32_MAX, t_hi = 0, t;
		int32_t run = 0;

		memset(seen, 0, (size_t)(span / 8u + 2u));
		for (k = 0; k < n_cur; k++) {
			diff[cur[k] + st->gap_min]++;
			diff[cur[k] + st->gap_max + 1u]--;
			if (cur[k] + st->gap_min < t_lo)
				t_lo = cur[k] + st->gap_min;
			if (cur[k] + st->gap_max + 1u > t_hi)
				t_hi = cur[k] + st->gap_max + 1u;
		}
		for (t = t_lo; t <= t_hi; t++) {
			uint64_t at;
			uint32_t j;

			run += diff[t];
			diff[t] = 0;                    /* left clean for the next step */
			if (run <= 0)
				continue;
			at = kof_sat_add(start, t);
			if (at >= d.n)
				continue;       /* the marks past it are still cleared */
			for (j = 0; j < st->n_alts; j++) {
				const struct kof_hex_alt *a = &alts[st->alt_first + j];
				uint64_t rel = (uint64_t)t + a->len;

				if (!alt_at(d, at, prog, a, (flags & KOF_STR_ICASE) != 0))
					continue;
				if (rel >= span || (seen[rel >> 3] & (uint8_t)(1u << (rel & 7u))))
					continue;
				seen[rel >> 3] |= (uint8_t)(1u << (rel & 7u));
				next[n_next++] = (uint32_t)rel;
			}
		}
		if (n_next == 0)
			goto out;
		{
			uint32_t *tmp = cur;

			cur = next;
			next = tmp;
		}
		n_cur = n_next;
	}
	/* The same word rule as hex_bound_ok, on the ends this walk carries relative to `start`. */
	if (!(flags & KOF_STR_BOUNDED)) {
		ok = 1;
	} else {
		for (k = 0; k < n_cur && !ok; k++)
			ok = kof_str_stands(d.p, lo, d.n, start, start + cur[k],
					    (uint8_t)(flags & ~KOF_STR_WIDE));
	}
out:
	free(mem);
	return ok;
}

/* `d.n` is the right edge and `lo` the left one: see kof_hex_anchor_req. */
static int hex_walk(kof_buf d, uint64_t lo, uint64_t start, const uint8_t *prog,
		    uint8_t flags, uint32_t *cut)
{
	const struct kof_hex_hdr *h = (const void *)prog;
	const struct kof_hex_step *steps = (const void *)(prog + h->steps_off);
	const struct kof_hex_alt *alts = (const void *)(prog + h->alts_off);
	uint64_t cur[KOF_HEX_MAX_REACH], next[KOF_HEX_MAX_REACH];
	/*
	 * WHICH END OFFSETS THIS STEP HAS ALREADY RECORDED, exactly.
	 *
	 * The dedup used to be one comparison against the last write, on the
	 * claim that "positions are produced in non-decreasing order within a
	 * step". That is true only while there is ONE position to carry: with
	 * several, the writes run cur[0]+gap_min..cur[0]+gap_max, then restart
	 * at cur[1]+gap_min - BELOW the last write - so every overlap between
	 * one position's window and the next was written again. next[] filled
	 * with duplicates, reached KOF_HEX_MAX_REACH, and the `break` then
	 * discarded the whole high end of the genuinely reachable set: a
	 * pattern with two varying gaps of 23 bytes or more each stopped
	 * matching input it is present in. Measured: `[0-21] ?? [0-21]` found
	 * its target, `[0-22] ?? [0-22]` did not, the threshold being
	 * (gap+1)^2 > 512 - the count of DUPLICATES, not of answers.
	 *
	 * A bitmap makes it exact and O(1). Every end lies at or after `start`
	 * and no further than the longest a match can be, and the format bounds
	 * that: KOF_HEX_MAX_STEPS alternatives of at most KOF_HEX_MAX_ALT_LEN,
	 * plus KOF_HEX_MAX_GAP_TOTAL of summed gap variance. So the window is a
	 * compile-time size and the whole thing is 290 bytes of stack.
	 */
	uint8_t seen[(KOF_HEX_MAX_STEPS * KOF_HEX_MAX_ALT_LEN +
		      KOF_HEX_MAX_GAP_TOTAL) / 8u + 2u];
	uint32_t n_cur = 1, i;

	cur[0] = start;

	for (i = 0; i < h->n_steps; i++) {
		const struct kof_hex_step *st = &steps[i];
		uint32_t n_next = 0, k;

		memset(seen, 0, sizeof seen);
		for (k = 0; k < n_cur; k++) {
			uint32_t g;

			for (g = st->gap_min; g <= st->gap_max; g++) {
				uint64_t at = kof_sat_add(cur[k], g);
				uint32_t j;

				if (at >= d.n)
					break;
				for (j = 0; j < st->n_alts; j++) {
					const struct kof_hex_alt *a =
						&alts[st->alt_first + j];
					uint64_t end, rel;

					if (!alt_at(d, at, prog, a,
						    (flags & KOF_STR_ICASE) != 0))
						continue;
					end = at + a->len;
					rel = end - start;
					if (rel < (uint64_t)sizeof seen * 8u) {
						if (seen[rel >> 3] &
						    (uint8_t)(1u << (rel & 7u)))
							continue;
						seen[rel >> 3] |=
						    (uint8_t)(1u << (rel & 7u));
					} else if (n_next &&
						   next[n_next - 1] == end) {
						/* Past the window the format
						 * allows: keep the old weaker
						 * test rather than record a
						 * duplicate. Unreachable for a
						 * program the loader accepted. */
						continue;
					}
					if (n_next >= KOF_HEX_MAX_REACH)
						return hex_walk_wide(d, lo, start, prog,
								     flags, cut);
					next[n_next++] = end;
				}
			}
		}
		if (n_next == 0)
			return 0;
		memcpy(cur, next, n_next * sizeof cur[0]);
		n_cur = n_next;
	}
	/* `cur` now holds where the match ENDED, one entry per way it could -
	 * which is what the word rule has to be asked about. */
	return hex_bound_ok(d, lo, start, cur, n_cur, flags);
}

/*
 * ONE SEARCH, AS ONE REQUEST (2026-12-17). Three numbers used to be one: the range's base was where a match may
 * start, the left edge of the word rule and the place the search began, and kof_match_starts, whose candidate
 * window is not an extent, inherited a word edge it does not have (MATCH-STARTS-BOUNDARY). They are separate:
 *
 *   [base, base+span)   where the match lies (the bytes searched);
 *   [lo, hi)            the EDGES: no neighbour outside them (the extent, or the object);
 *   smax                the last start that counts (UINT64_MAX: any).
 */
struct match_q {
	uint64_t       base, span, lo, hi, smax;
	const uint8_t *bytes;
	uint16_t       len;
	uint8_t        kind, flags;
};

/* A range a host or a module asked about: it is the match's place and its edges. `len` is clipped. */
static struct match_q match_q_range(const struct kof_match_ctx *m, uint64_t off, uint64_t len,
				    const uint8_t *bytes, uint16_t plen, uint8_t kind, uint8_t flags)
{
	struct match_q q;

	q.base = off;
	q.span = len;
	q.lo = off;
	q.hi = off + len;
	if (q.hi > m->data.n)
		q.hi = m->data.n;
	q.smax = UINT64_MAX;
	q.bytes = bytes;
	q.len = plen;
	q.kind = kind;
	q.flags = flags;
	return q;
}

uint64_t kof_hex_anchor_start(const struct kof_hex_anchor_req *rq)
{
	const struct kof_hex_hdr *h = (const void *)rq->prog;
	uint64_t q = rq->q, k;

	if (q > rq->d.n || q < h->anchor_before_min)
		return UINT64_MAX;
	/*
	 * Starts in ASCENDING order, so the first walk that holds is the earliest start for this anchor. The loop
	 * ran the other way, the walk answered at the LATEST start, and kof_match_where reported it while an earlier
	 * one was there (MATCH-HEX-FIRST: "AABCDE", 41 [0-1] 42 43 44 45, found 1 and not 0).
	 */
	k = h->anchor_before_max < q ? h->anchor_before_max : q;
	for (k++; k-- > h->anchor_before_min;) {
		uint64_t start = q - k;

		if (start < rq->smin)
			continue;
		if (start > rq->smax)
			break;
		/* Too little left for even the shortest match, and later starts have less. */
		if (rq->d.n - start < h->min_span)
			break;
		if (hex_walk(rq->d, rq->lo, start, rq->prog, rq->flags, rq->cut))
			return start;
	}
	return UINT64_MAX;
}

/*
 * Find a hex pattern in [base, base+span), the EARLIEST start.
 *
 * The anchor is what makes this a search rather than a walk from every position:
 * the compiler recorded the longest run of concrete bytes and how far into a match
 * it sits, so find_lit locates candidates at memchr speed and the walk only runs
 * where the run actually appeared.
 *
 * THE FIRST ANCHOR THAT ADMITS A START GIVES THE EARLIEST ONE. The walk from a start
 * does not depend on the anchor that led to it, and a later anchor q2 > q1 admits only
 * starts at or above q2 - anchor_before_max > q1 - anchor_before_max: an earlier start
 * than the one q1 gave would lie in q1's own window, where kof_hex_anchor_start tried it
 * first. So no later anchor is searched (tests/unit/match_contract.c, later_anchor).
 */
static int hex_search(struct kof_match_ctx *m, const struct match_q *mq, uint64_t *hit)
{
	const struct kof_hex_hdr *h = (const void *)mq->bytes;
	const struct kof_hex_step *steps = (const void *)(mq->bytes + h->steps_off);
	const struct kof_hex_alt *alts = (const void *)(mq->bytes + h->alts_off);
	const struct kof_hex_alt *aa = &alts[steps[h->anchor_step].alt_first];
	const uint8_t *run = mq->bytes + aa->data_off + h->anchor_in_alt;
	uint64_t at = 0, off = mq->base, base = off, len;
	/*
	 * THE RIGHT EDGE, and the walk is not allowed past it.
	 *
	 * hex_walk and alt_at bounded their reads against the OBJECT, so a hex
	 * match could begin inside the range and run out the other side of it -
	 * a pattern scoped to the PE headers could match with its tail in the
	 * first section, and it disagreed with the literal search, which
	 * respects the range exactly. Reading outside the range one was asked
	 * about is a bug however the bytes happen to be laid out.
	 *
	 * Fixed by handing the walk a view that ENDS at the edge rather than by
	 * threading a limit through every read: alt_at already bounds with
	 * kof_in_range against the buffer it is given, and hex_walk's own test
	 * is `at >= d.n`, so shrinking `n` bounds every read there is. The base
	 * pointer is unchanged, so offsets stay absolute. The left edge is `lo`,
	 * which the word rule reads (MATCH-EXTENT: it read the byte below it).
	 */
	struct kof_hex_anchor_req ar;

	m->n_calls++;
	len = kof_clip_len(m->data.n, off, mq->span);
	if (len < h->min_span)
		return 0;
	m->n_bytes_scanned += len;
	ar.d.p = m->data.p;
	ar.d.n = mq->hi;
	ar.lo = mq->lo;
	ar.smin = off;
	ar.smax = mq->smax;
	ar.prog = mq->bytes;
	ar.flags = mq->flags;
	ar.cut = &m->n_hex_cut;

	for (;;) {
		uint64_t s;

		/*
		 * AND THE ANCHOR IS SOUGHT WITH THE PATTERN'S CASE OPTION.
		 *
		 * This passed 0 - a case-exact search - which for an ICASE hex
		 * pattern ruled out every candidate before the walk could fold
		 * anything. The walk, the gram index and the multimatch table
		 * were each taught the option in turn and the answer stayed no,
		 * because the search that produces the candidates is the first
		 * gate of the four and was the last one found.
		 */
		/* KNOWN DEFECT MATCH-ICASE-RECALL (2026-12-17, M) [sev M]: every anchor hit the walk refuses restarts find_lit, which loses its
		 * held hits and gone flags, so an all-letter ICASE anchor rescans the rest for the other case per hit: quadratic.
		 * Trigger: ICASE hex "61 62 63 ?? 7A" over "abc." repeated: 32/64/128/256 KiB = 1.1/4.3/17/66 ms (one case or both).
		 * Reproducer: /mnt/games/normtest/fix_match/work/dbg/r.c (pre-existing; also match_one's literal restart).
		 * Fix: a find_lit state (nlo/nup, gone flags) kept by this loop and match_one between calls. */
		if (!find_lit(m->data.p + base, len, run, h->anchor_len,
			      (mq->flags & KOF_STR_ICASE) != 0, &at))
			break;
		ar.q = base + at;
		/* No start of this anchor or of a later one is at or below smax (kof_match_starts): done. */
		if (ar.q - (ar.q < h->anchor_before_max ? ar.q : h->anchor_before_max) > ar.smax)
			break;
		s = kof_hex_anchor_start(&ar);
		if (s != UINT64_MAX) {
			if (hit)
				*hit = s;
			return 1;
		}
		if (at + 1 >= len)
			break;
		base += at + 1;
		len -= at + 1;
	}
	return 0;
}

int kof_hex_walk(kof_buf d, uint64_t start, const uint8_t *prog)
{
	/*
	 * No flags, because this entry point has no pattern descriptor to take
	 * them from - it is handed a compiled program on its own. Its callers
	 * ask "do these bytes match here", which is the unbounded, exact-case
	 * question; anything that has a descriptor goes through match_at or
	 * match_one and gets the flags with it.
	 */
	return hex_walk(d, 0, start, prog, 0u, NULL);
}

int kof_hex_walk_flags(kof_buf d, uint64_t start, const uint8_t *prog,
		       uint8_t flags)
{
	/* KNOWN DEFECT MATCH-TOOL-OOM (2026-12-17, R) [sev L]: the NULL cut hides an allocation failure of hex_walk_wide, so a hit is a
	 * miss with nothing said. The engine's paths no longer come here (kof_hex_anchor_start counts it); the viewer's find box and its
	 * dashboard do (kv_find.c, kv_dashdata.c). Trigger: a program with more than KOF_HEX_MAX_REACH ends and a failed malloc.
	 * Reproducer: pix_case's oom half in tests/unit/match_contract.c, through this call. Fix: take a cut counter and let the
	 * tools show "could not look". */
	return hex_walk(d, 0, start, prog, flags, NULL);
}

/* ---- searching ranges ----------------------------------------------------- */

/*
 * Search one request for a pattern of either kind.
 *
 * One function rather than two because the kinds differ only in how a candidate is
 * found and verified; the walk over extents, the restart after a rejected hit and
 * the word-boundary rule around it are the same question either way.
 */
/*
 * `at` receives where the match began, and is the only reason this reports more
 * than yes or no.
 *
 * The search already knows: find_range and hex_search both compute the hit and it
 * was discarded at this line. An unpacker needs it - a UPX stub is located by its
 * magic and everything after is read relative to that - and a module that had to
 * find it itself would walk the object a byte at a time through the read vtable,
 * which is an indirect call per byte to repeat a search the host just did.
 */
static int match_one(struct kof_match_ctx *m, const struct match_q *q, uint64_t *at)
{
	uint64_t from = 0, hit;

	/*
	 * THE WORD RULE APPLIES TO HEX TOO, AND USED NOT TO.
	 *
	 * It could not: the rule needs the match's end and a hex pattern's span
	 * varies with its gaps and groups, so nothing outside the walk knew where
	 * the match stopped. hex_walk now asks it where it does know - see
	 * hex_bound_ok - and this hands the request down.
	 */
	if (q->kind == KOF_STR_HEX)
		return hex_search(m, q, at);
	while (q->span > from) {
		if (!find_range(m, q->base + from, q->span - from, q->bytes, q->len,
				(q->flags & KOF_STR_ICASE) != 0, &hit))
			return 0;
		if (hit > q->smax)
			return 0;       /* the earliest hit left starts too late */
		/*
		 * The word rule is kof_str_stands, between the request's edges. `hi` is
		 * clipped to the object: match_ranges hands extents through that claim
		 * more than the object holds, and a match ending at the end of the
		 * object has no following byte to break the word. A WIDE match is
		 * bounded by characters, and the high half after it must be inside
		 * the edges too (MATCH-EXTENT).
		 */
		if (kof_str_stands(m->data.p, q->lo, q->hi, hit, hit + q->len, q->flags)) {
			if (at)
				*at = hit;
			return 1;
		}
		from = (hit - q->base) + 1;
	}
	return 0;
}

static int match_ranges(struct kof_match_ctx *m, const struct kof_range *ext,
			uint32_t next, const uint8_t *bytes, uint16_t len,
			uint8_t kind, uint8_t flags)
{
	uint32_t i;

	for (i = 0; i < next; i++) {
		/* Clipped here as kof_match_in and kof_match_where do it: an
		 * extent is produced by a format collector and describes the
		 * object it was parsed from, so it should already fit - but the
		 * two ad-hoc entry points do not trust that either. */
		uint64_t l = kof_clip_len(m->data.n, ext[i].off, ext[i].len);
		struct match_q q;

		if (!l)
			continue;
		q = match_q_range(m, ext[i].off, l, bytes, len, kind, flags);
		if (match_one(m, &q, NULL))
			return 1;
	}
	return 0;
}

/* ---- per-object search state ---------------------------------------------- */

/*
 * Make the presence table if this database wants one and it is not made yet.
 *
 * Deferred rather than made at init because it is 32MB of scattered writes: a
 * scanner that only ever sees objects too large for the filter, or that is created
 * and never used, should not pay for a table it does not touch. Returns whether one
 * is available.
 */
/* The smallest table that holds `n` bytes under half full, up to `cap`. */
static uint8_t gram_bits_for(uint64_t n, uint8_t cap)
{
	uint8_t b = GRAM_BITS_MIN;

	while (b < cap && (uint64_t)(1u << b) * 693u / 1000u < n)
		b++;
	return b;
}

static int gram_ensure(struct kof_match_ctx *m)
{
	uint8_t cap = m->gram_bits ? m->gram_bits : GRAM_BITS;
	uint8_t want;

	if (m->gram_patterns < (m->gram_min ? m->gram_min : GRAM_MIN_PATTERNS))
		return 0;
	want = gram_bits_for(m->data.n, cap);
	/*
	 * Reused when it is big enough, replaced when it is not. Never shrunk:
	 * a scanner that met one large object will meet others, and giving the
	 * memory back only to ask for it again is the allocation this exists to
	 * avoid.
	 */
	if (m->gram && m->gram->bits >= want)
		return 1;
	gram_free(m->gram);
	m->gram = gram_new(want);
	return m->gram != NULL;
}

/* The cache's size: the slots the database has, rounded up to a power of two, and never
 * more than KOF_MEMO_CELLS_MAX. */
static uint32_t memo_cells(uint32_t slots)
{
	uint32_t n = 1;

	if (!slots)
		return 0;
	while (n < slots && n < KOF_MEMO_CELLS_MAX)
		n <<= 1;
	return n;
}

uint64_t kof_match_memo_bytes(uint32_t memo_len)
{
	return (uint64_t)memo_cells(memo_len) * sizeof(struct kof_memo_cell);
}

int kof_match_state_init(struct kof_match_ctx *m, uint32_t n_patterns,
			 uint32_t memo_len)
{
	/* gram_bits and gram_min are the caller's, set before this and kept. */
	m->gram = NULL;                   /* built on first object that wants it */
	m->gram_use = NULL;
	m->gram_patterns = n_patterns;
	m->memo_gen = 0;
	m->memo_len = memo_cells(memo_len);
	m->memo = m->memo_len ? calloc(m->memo_len, sizeof *m->memo) : NULL;
	return !memo_len || m->memo != NULL;
}

/* Give back what a large object made the matcher grow to: the presence table (up to
 * 32 MiB, never shrunk by the search itself). The memo is the database's size and stays.
 * Between objects only. */
void kof_match_state_trim(struct kof_match_ctx *m)
{
	gram_free(m->gram);
	m->gram = NULL;
	m->gram_use = NULL;
}

void kof_match_state_free(struct kof_match_ctx *m)
{
	gram_free(m->gram);
	free(m->memo);
	m->gram = NULL;
	m->gram_use = NULL;
	m->memo = NULL;
	m->memo_len = 0;
}

/*
 * What the presence set should be asked about.
 *
 * A literal is keyed on its own first four bytes. A hex pattern is keyed on its
 * anchor run, which is the only part of it that is concrete - and only if that run
 * reaches four bytes, since the table holds four-byte windows. A shorter run means
 * the filter cannot speak for this pattern and it is searched.
 */
static int gram_admits(const struct kof_gram *g, const uint8_t *bytes, uint16_t len,
		       uint8_t kind, uint8_t flags)
{
	if (kind == KOF_STR_HEX) {
		const struct kof_hex_hdr *h = (const void *)bytes;
		const struct kof_hex_step *steps = (const void *)(bytes + h->steps_off);
		const struct kof_hex_alt *alts = (const void *)(bytes + h->alts_off);
		const struct kof_hex_alt *aa = &alts[steps[h->anchor_step].alt_first];

		if (h->anchor_len < 4)
			return 1;
		/*
		 * WITH THE PATTERN'S CASE OPTION, which this passed as 0.
		 *
		 * The anchor is the longest run of concrete bytes and the gram
		 * index is asked whether the object holds it. Asked
		 * case-sensitively for a pattern declared ICASE, the object was
		 * ruled out before anything looked at it: a hex "63 6D 64" -
		 * "cmd" - declared ICASE never saw a file containing "CMD",
		 * because the prefilter answered no and the walk was never
		 * entered.
		 *
		 * Measured the moment hex gained the option: a rule with both
		 * an exact and a folded form of one marker matched
		 * "xxx cmd.exe yyy" and did not match "xxx CMD.EXE yyy".
		 */
		return gram_may_contain(g, bytes + aa->data_off + h->anchor_in_alt,
					(uint16_t)h->anchor_len,
					(flags & KOF_STR_ICASE) != 0);
	}
	return gram_may_contain(g, bytes, len, (flags & KOF_STR_ICASE) != 0);
}

static struct kof_memo_cell *memo_cell(const struct kof_match_ctx *m, uint32_t slot)
{
	/* KOF_MEMO_NONE is "no cell", never a slot to be cached. */
	return (m->memo && slot != KOF_MEMO_NONE) ? &m->memo[slot & (m->memo_len - 1u)] : NULL;
}

int kof_match_memo_get(const struct kof_match_ctx *m, uint32_t slot)
{
	const struct kof_memo_cell *cell = memo_cell(m, slot);

	/* Written by an earlier object, or for another slot, is the same as not written. */
	if (!cell || cell->slot != slot || (cell->v >> 2) != m->memo_gen)
		return -1;
	switch (cell->v & 3u) {
	case KOF_MEMO_PRESENT: return 1;
	case KOF_MEMO_ABSENT:  return 0;
	default:               return -1;
	}
}

void kof_match_memo_put(struct kof_match_ctx *m, uint32_t slot, int found)
{
	struct kof_memo_cell *cell = memo_cell(m, slot);

	if (cell) {
		cell->slot = slot;
		cell->v = (uint16_t)((m->memo_gen << 2) |
				     (found ? KOF_MEMO_PRESENT : KOF_MEMO_ABSENT));
	}
}

int kof_match_lookup(struct kof_match_ctx *m, const struct kof_match_req *rq)
{
	const uint32_t slot = rq->slot;
	int found;

	/*
	 * NO MEMO MEANS NO MEMOISING, NOT "ABSENT".
	 *
	 * This used to `return 0` when the memo was missing or too small - which
	 * reports the pattern as not present WITHOUT LOOKING, so a database that
	 * ended up with memo_size 0 (dbloader.c derives it from n_uid * n_masks)
	 * would load clean, scan every object and detect nothing at all. The
	 * memo is a cache; the honest degradation is to answer the question the
	 * slow way. kof_match_state_init already treats memo_len 0 as success,
	 * so the two now agree.
	 */
	{
		int known = kof_match_memo_get(m, slot);

		if (known >= 0)
			return known;
	}

	gram_late(m);
	if (!gram_admits(m->gram_use, rq->pat.bytes, rq->pat.len, rq->pat.kind,
			 rq->pat.flags)) {
		if (rq->answered)
			(*rq->answered)++;
		kof_match_memo_put(m, slot, 0);
		return 0;
	}
	found = match_ranges(m, rq->ext, rq->next, rq->pat.bytes, rq->pat.len,
			     rq->pat.kind, rq->pat.flags);
	kof_match_memo_put(m, slot, found);
	return found;
}

/*
 * Compare at exactly one offset.
 *
 * The bound is checked against the shortest a match can be, not the longest: a hex
 * pattern with a gap may match well inside its maximum span, and refusing on the
 * maximum would silently drop matches near the end of an object. Everything past
 * that point is bounds checked as it is read.
 *
 * No memo, no presence set. The offset is whatever the module computed, so there is
 * no constant to key a memo on, and the presence set answers "is it anywhere in the
 * object" - a question strictly weaker than the one being asked here, and no
 * cheaper than the comparison itself.
 */
int kof_match_at(struct kof_match_ctx *m, uint64_t off,
		 const uint8_t *bytes, uint16_t len, uint8_t kind, uint8_t flags)
{
	m->n_calls++;

	/*
	 * A pattern of no bytes matches nothing, which is what find_lit and
	 * find_range both already answer. This entry point did not: an empty
	 * needle passed the range test and then memcmp(.., 0) compared equal,
	 * so it reported a match at every offset in the object. The three
	 * entry points have to agree about what an empty pattern is, and a
	 * caller with a user-supplied length reaches this one - the viewer's
	 * find box does.
	 */
	if (!len && kind != KOF_STR_HEX)
		return 0;

	if (kind == KOF_STR_HEX) {
		const struct kof_hex_hdr *h = (const void *)bytes;

		if (!kof_in_range(m->data, off, h->min_span))
			return 0;
		m->n_bytes_scanned += h->min_span;
		return hex_walk(m->data, 0, off, bytes, flags, &m->n_hex_cut);
	}

	if (!kof_in_range(m->data, off, len))
		return 0;
	m->n_bytes_scanned += len;
	/*
	 * THE WORD RULE APPLIES HERE TOO, AND USED NOT TO.
	 *
	 * The flag arrived, was carried through the descriptor, and was dropped:
	 * this compared bytes and nothing else. So one declaration meant two
	 * things depending on which door a module used - kof_find_str_any on a
	 * FULLWORD "sh" refuses to see it inside "bash", and kof_find_str_at on
	 * the same string agreed that it was there. A marker that means
	 * different things to different calls is worse than a marker that is
	 * wrong, because only one of the two readings is ever tested.
	 *
	 * The boundary is the OBJECT, which is the only one this call has: it is
	 * given an offset and no window. match_one, which is given a range,
	 * treats the range edge as a boundary instead - that is the region the
	 * module asked about, and its edge is where its text stops.
	 *
	 * The hex branch above checks its own boundaries in the walk.
	 */
	/* The same rule match_one applies (kof_str_stands), WIDE by characters; the edges are the object's. */
	if (!kof_str_stands(m->data.p, 0, m->data.n, off, off + len, flags))
		return 0;
	if (flags & KOF_STR_ICASE) {
		uint16_t i;

		for (i = 0; i < len; i++)
			if (kof_lower_byte(m->data.p[off + i]) != kof_lower_byte(bytes[i]))
				return 0;
		return 1;
	}
	return memcmp(m->data.p + off, bytes, len) == 0;
}

int kof_match_in(struct kof_match_ctx *m, uint64_t off, uint64_t len,
		 const uint8_t *bytes, uint16_t plen, uint8_t kind, uint8_t flags)
{
	struct match_q q;

	len = kof_clip_len(m->data.n, off, len);
	if (len == 0)
		return 0;
	q = match_q_range(m, off, len, bytes, plen, kind, flags);
	return match_one(m, &q, NULL);
}

/*
 * The same search, reporting where rather than whether.
 *
 * KGENOME_BROKEN for absent, which is the same "no answer" every other offset-valued
 * accessor in the module ABI uses, so a module tests it the way it already tests
 * kgenome_pe_rva_to_off.
 */
uint64_t kof_match_where(struct kof_match_ctx *m, uint64_t off, uint64_t len,
			 const uint8_t *bytes, uint16_t plen, uint8_t kind,
			 uint8_t flags)
{
	uint64_t at = 0;
	struct match_q q;

	len = kof_clip_len(m->data.n, off, len);
	if (len == 0)
		return KGENOME_BROKEN;
	q = match_q_range(m, off, len, bytes, plen, kind, flags);
	if (!match_one(m, &q, &at))
		return KGENOME_BROKEN;
	return at;
}

int kof_match_starts(struct kof_match_ctx *m, uint64_t start, uint64_t end,
		     const uint8_t *bytes, uint16_t plen, uint8_t kind, uint8_t flags)
{
	struct match_q q;
	uint64_t w, len;

	if (end < start || start >= m->data.n)
		return 0;
	/* The longest a match can be: the literal's bytes, or the hex program's widest span. */
	w = kind == KOF_STR_HEX ? (uint64_t)((const struct kof_hex_hdr *)(const void *)bytes)->max_span : (uint64_t)plen;
	len = end - start;
	len = len > UINT64_MAX - w ? UINT64_MAX : len + w;
	/*
	 * The window [start, end] says where a match may START, and nothing about its neighbours: STARTS(lo, hi) is the
	 * OR of kof_match_at(i) over the window, whose edges are the object's. Passing `start` as an extent made it a word
	 * edge too, and "xABCD " answered FULLWORD ABCD at 1 here and not at kof_match_at (MATCH-STARTS-BOUNDARY).
	 */
	q = match_q_range(m, start, kof_clip_len(m->data.n, start, len), bytes, plen, kind, flags);
	q.lo = 0;
	q.hi = m->data.n;
	q.smax = end;
	return match_one(m, &q, NULL);
}
