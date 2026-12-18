/*
 * kofmultimatch.c - what a marker is to the region sweep. See kofmultimatch.h; the table that
 * finds candidates is kofpix.c.
 */

#include "kofmultimatch.h"
#include "../../databases/pack/hexprog.h"
#include "../../databases/pack/dbtables.h"

#include <string.h>

/* ---- verification --------------------------------------------------------- */

/*
 * The word rule as match_one applies it, and it has to be the same rule or the
 * two paths would disagree about one marker: it is the same function,
 * kof_str_stands, between the same edges - the extent [base, base+span), cut at
 * the object (MATCH-EXTENT: the WIDE high half after a match was read past it).
 */
int kof_multimatch_pat_at(const struct kof_match_ctx *m,
			  const struct kof_multimatch_pat *p,
			  uint64_t at, uint64_t base, uint64_t span)
{
	uint64_t end = at + p->len, hi = base + span;
	uint16_t i;

	if (at < base || end > hi || end > m->data.n)
		return 0;
	if (hi > m->data.n)
		hi = m->data.n;

	/* The bytes at `at`, with the marker's case rule: the table only promised a folded key of four
	 * of them. A hex anchor was compared exactly, so an ICASE program the direct search finds was
	 * refused here (MATCH-PIX-ICASE). */
	if (p->flags & KOF_STR_ICASE) {
		for (i = 0; i < p->len; i++)
			if (kof_lower_byte(m->data.p[at + i]) != kof_lower_byte(p->b[i]))
				return 0;
	} else if (memcmp(m->data.p + at, p->b, p->len) != 0) {
		return 0;
	}

	if (p->is_hex) {
		/*
		 * `at` is where the ANCHOR RUN sits, not where a match starts:
		 * the match may begin anywhere in the window ahead of it. This is
		 * hex_search's own step, kof_hex_anchor_start, so the two paths
		 * cannot come to different conclusions about a gap.
		 *
		 * The edges ARE THE EXTENT: a hex match is not allowed to begin
		 * inside the region it was scoped to and run out the far side of
		 * it, and the byte below the region is no neighbour.
		 *
		 * A walk that could not be made (its memory) is not "absent": the
		 * answer is -1 and the sweep says the region is not swept
		 * (MATCH-PIX-OOM).
		 */
		struct kof_hex_anchor_req ar;
		uint32_t cut = 0;
		uint64_t start;

		ar.d.p = m->data.p;
		ar.d.n = hi;
		ar.lo = base;
		ar.smin = base;
		ar.smax = UINT64_MAX;
		ar.q = at;
		ar.prog = p->prog;
		ar.flags = p->flags;
		ar.cut = &cut;
		start = kof_hex_anchor_start(&ar);
		if (start != UINT64_MAX)
			return 1;
		return cut ? -1 : 0;
	}
	return kof_str_stands(m->data.p, base, hi, at, end, p->flags);
}

/*
 * The concrete run a hex program is keyed on, and how long it is.
 *
 * Read without re-validating, the same way hex_search and gram_admits read it:
 * hex_prog_valid checked every one of these offsets when the pack was loaded,
 * and checked the anchor LAST so it could not be believed before the tables it
 * indexes were known good. A second copy of that check here would be a second
 * thing to keep in step with the format.
 */
const uint8_t *kof_multimatch_hex_anchor(const uint8_t *prog, uint32_t *len)
{
	const struct kof_hex_hdr *h = (const void *)prog;
	const struct kof_hex_step *steps = (const void *)(prog + h->steps_off);
	const struct kof_hex_alt *alts = (const void *)(prog + h->alts_off);
	const struct kof_hex_alt *aa = &alts[steps[h->anchor_step].alt_first];

	*len = h->anchor_len;
	return prog + aa->data_off + h->anchor_in_alt;
}

/*
 * Can this marker be keyed at all?
 *
 * A literal is keyed on its own first bytes; a hex program on its anchor run,
 * which is the only part of it that is concrete. Either way the key needs
 * KOF_MULTIMATCH_KEY bytes to exist, and a marker that cannot supply them is
 * left to the lazy path by simply not being in the table - which leaves its
 * memo cell unknown, which is what it is.
 */
int kof_multimatch_keyable(uint8_t kind, uint32_t len, const uint8_t *bytes)
{
	if (kind == KOF_STR_HEX) {
		uint32_t alen;

		if (len < sizeof(struct kof_hex_hdr))
			return 0;
		(void)kof_multimatch_hex_anchor(bytes, &alen);
		/* Not KOF_MULTIMATCH_KEY: an anchor that long is a key with no
		 * verify behind it. See KOF_MULTIMATCH_HEX_MIN. */
		return alen >= KOF_MULTIMATCH_HEX_MIN;
	}
	return len >= KOF_MULTIMATCH_KEY;
}
