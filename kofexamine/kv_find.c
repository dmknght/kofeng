#define _GNU_SOURCE
#include "kv.h"


/* ---- search --------------------------------------------------------------- */

/*
 * The pattern of a HEX search as bytes. A text search does not come here: its
 * bytes are the field itself, handed to the engine whole (see find_next), so a
 * text is never cut to this buffer.
 *
 * Hex is read two digits at a time and whitespace between them is ignored, so a
 * pattern pasted out of a hex dump works without editing. An odd digit at the
 * end is dropped rather than padded: half a byte is not a byte, and guessing
 * which half would make the search quietly wrong.
 */
static uint32_t find_bytes(const struct view *v, uint8_t *out, uint32_t cap)
{
	uint32_t n = 0;
	const char *p;

	if (!v->find_hex)
		return 0;
	for (p = v->find; *p && n < cap; ) {
		int hi, lo;

		while (*p == ' ' || *p == '\t')
			p++;
		hi = kof_hex_val((uint8_t)(*p));
		if (hi < 0)
			break;
		p++;
		while (*p == ' ' || *p == '\t')
			p++;
		lo = kof_hex_val((uint8_t)(*p));
		if (lo < 0)
			break;
		p++;
		out[n++] = (uint8_t)((hi << 4) | lo);
	}
	return n;
}

/*
 * The next occurrence at or after `from`, as a file offset.
 *
 * Searched over the object's bytes rather than over the region being looked at,
 * because the region is a view and the answer is a place in the file. Which of
 * the two the caller wanted is `find_scope`: within one region the hits outside
 * it are skipped, which is not the same as searching a copy of the region -
 * a pattern lying across two extents of one region is in neither of them, and
 * this reports it where it is rather than inventing a join.
 */
/*
 * ---- A REGULAR EXPRESSION, COMPILED BY THE ENGINE ---------------------------
 *
 * One helper for the two places that offer one - the find dialog and the symbol
 * dialog's filter - because they must mean the same thing by a pattern. Both
 * end up in kof_hex_walk_flags, which is what the matcher itself walks, so a
 * pattern that finds something here finds the same bytes written into a rule.
 *
 * WHAT IT REFUSES, AND WHY THAT IS NOT A BUG HERE. kof_regex_compile rejects a
 * pattern with no concrete run of bytes in it, because a rule's pattern has to
 * give the prefilter something to key on. That is a property of a RULE and not
 * of an interactive search - but the alternative is a second regex
 * implementation, and two of them would be two answers to "what does this
 * pattern mean". The refusal is reported instead: the field goes red and the
 * search does nothing, which is what a half-typed pattern should do.
 */
int rx_compile(const char *text, uint8_t *prog, uint32_t cap,
		      uint32_t *n_out, char *err, size_t err_n)
{
	uint32_t n;

	*n_out = 0;
	if (err && err_n)
		err[0] = 0;
	if (!text || !text[0])
		return 0;
	n = kof_regex_compile(text, prog, cap, 0);
	if (!n) {
		/*
		 * THE REASON, COPIED OUT AT ONCE. kof_hex_error returns the
		 * compiler's own static buffer and the next compile overwrites
		 * it - and there is one on every keystroke.
		 */
		const char *why = kof_hex_error();

		if (err && err_n)
			snprintf(err, err_n, "%s", why && why[0] ? why
				 : "the pattern would not compile");
		return 0;
	}
	*n_out = n;
	return 1;
}

/* Recompile the find dialog's pattern - called wherever the text or the Regex
 * tick changes. */
void find_compile(struct view *v)
{
	v->find_prog_n = 0;
	v->find_rx_bad = 0;
	if (!v->find_regex || !v->find[0])
		return;
	if (!rx_compile(v->find, v->find_prog, (uint32_t)sizeof v->find_prog,
			&v->find_prog_n, v->find_rx_err,
			sizeof v->find_rx_err))
		v->find_rx_bad = 1;
}

static uint64_t find_next(struct view *v, uint64_t from, struct kof_tenc_hit *hit)
{
	uint8_t pat[64];
	/*
	 * WHAT THE PANE IS SHOWING, which on a symbol row is not the file.
	 *
	 * This searched the object's bytes and then dropped any hit that
	 * view_unmap could not place in the region being looked at. A symbol
	 * row has no extents to place anything in, so EVERY hit was dropped
	 * and the search reported "No match" about a marker that is plainly on
	 * the screen - and would have been wrong the other way too, since the
	 * block's layout is ours and its records are nowhere in the file.
	 *
	 * So the search runs over whatever the row is showing. On a symbol row
	 * that makes the answer an offset into the block, which is exactly
	 * what view_map returns there, so everything downstream already agrees.
	 */
	uint64_t bn = 0;
	const uint8_t *bp = view_bytes(v, &bn);
	struct kof_tenc_find_req rq;
	uint64_t i;

	memset(hit, 0, sizeof *hit);
	hit->enc = KOF_TENC_BYTES;
	/*
	 * A REGEX IS A DIFFERENT WALK OVER THE SAME BYTES.
	 *
	 * The engine's, not one written here: kof_hex_walk_flags answers "does
	 * the program match starting exactly at this offset", so the scan is
	 * the loop and the match is the engine's. ICASE is the pattern option
	 * the matcher itself would apply, passed through rather than folded by
	 * hand here.
	 *
	 * A pattern that would not compile finds nothing, and the field says
	 * why - see find_compile.
	 *
	 * NOT SEARCHED AS UTF-16: the program is compiled over bytes and
	 * kof_regex_compile has no form over code units, so a regex finds the
	 * narrow text only. The next step is a wide program from the compiler
	 * (a unit per concrete byte), not a second regex here. The walk answers
	 * yes or no, not where the match ends, so the length the selection is
	 * given is the pattern's own text, as it always was.
	 */
	if (v->find_regex) {
		kof_buf d = kof_buf_make(bp, bn);
		size_t tn = strlen(v->find);

		if (!v->find_prog_n || !bp)
			return KGENOME_BROKEN;
		hit->len = (uint32_t)(tn < sizeof pat ? tn : sizeof pat);
		for (i = from; i < bn; i++) {
			if (!kof_hex_walk_flags(d, i, v->find_prog,
						v->find_icase
						? (uint8_t)KOF_STR_ICASE : 0u))
				continue;
			if (v->find_scope == 0 &&
			    view_unmap(v, i) == KGENOME_BROKEN)
				continue;
			hit->at = i;
			return i;
		}
		return KGENOME_BROKEN;
	}
	/*
	 * A TEXT IS LOOKED FOR AS IT IS STORED, not only as it was typed: as
	 * its bytes, and as UTF-16LE and UTF-16BE code units - the form a
	 * Windows binary keeps its strings in. The encoding, the case rule
	 * (ASCII letters, a UTF-16 unit folded only when its high byte is zero)
	 * and the walk are the engine's one finder, kof_tenc_find; a text it
	 * could not encode is reported in `hit->skipped`, never dropped. A hex
	 * pattern names bytes: searched as bytes, never folded.
	 *
	 * TODO(owner): the field takes printable ASCII only (field_key, shared
	 * by every field), so a non-ASCII text (Vietnamese) cannot be typed or
	 * pasted into it yet; the finder takes UTF-8 already. Default: left as
	 * it is, because the editor's caret and backspace count bytes and
	 * stepping them by code point is a change to every field.
	 */
	memset(&rq, 0, sizeof rq);
	rq.hay = kof_buf_make(bp, bn);
	if (v->find_hex) {
		rq.text = pat;
		rq.text_n = find_bytes(v, pat, sizeof pat);
		rq.encs = (uint8_t)KOF_TENC_BIT(KOF_TENC_BYTES);
	} else {
		rq.text = (const uint8_t *)v->find;
		rq.text_n = strlen(v->find);
		rq.encs = (uint8_t)KOF_TENC_ALL;
		rq.icase = (uint8_t)(v->find_icase != 0);
	}
	for (rq.from = from; kof_tenc_find(&rq, hit); rq.from = hit->at + 1u) {
		/* No exception for a symbol row any more: it has extents like
		 * any other, so a hit outside the half being looked at is
		 * skipped the same way. */
		if (v->find_scope == 0 && view_unmap(v, hit->at) == KGENOME_BROKEN)
			continue;       /* present, but not in this region */
		return hit->at;
	}
	return KGENOME_BROKEN;
}

/*
 * The last occurrence strictly before `before`.
 *
 * Written as a forward scan that keeps the best answer rather than a reverse
 * one: the match test is the same in both directions and only one of them has
 * to be right.
 */
static uint64_t find_prev(struct view *v, uint64_t before, struct kof_tenc_hit *best)
{
	uint64_t at = 0, b = KGENOME_BROKEN, h;
	struct kof_tenc_hit cur;

	for (;;) {
		h = find_next(v, at, &cur);
		if (h == KGENOME_BROKEN || h >= before)
			break;
		b = h;
		*best = cur;
		at = h + 1u;
	}
	if (b == KGENOME_BROKEN)
		*best = cur;    /* nothing found: what was not searched still holds */
	return b;
}

/* Run the search, wrapping once at whichever end it reaches. */
void find_run(struct view *v, int back)
{
	uint64_t at;
	struct kof_tenc_hit hit;

	if (back) {
		uint64_t before = v->find_at == KGENOME_BROKEN ? 0 : v->find_at;

		at = before ? find_prev(v, before, &hit) : KGENOME_BROKEN;
		if (at == KGENOME_BROKEN) {
			uint64_t bn = 0;

			(void)view_bytes(v, &bn);
			at = find_prev(v, bn, &hit);            /* wrap */
		}
	} else {
		uint64_t start = v->find_at == KGENOME_BROKEN ? 0
							  : v->find_at + 1u;

		at = find_next(v, start, &hit);
		if (at == KGENOME_BROKEN && start)
			at = find_next(v, 0, &hit);     /* wrap */
	}
	/* What the engine could not search is said with the answer, found or
	 * not: a text that is not UTF-8 was looked for as its bytes only. */
	v->find_enc = hit.enc;
	v->find_skip_why = hit.skipped ? hit.why : NULL;
	if (at == KGENOME_BROKEN) {
		/*
		 * "No match" IS NOT THE ANSWER WHEN THE PATTERN NEVER RAN.
		 *
		 * A regex the compiler refused finds nothing, and saying "No
		 * match" about it blames the file for the pattern. The
		 * compiler's own words are what the reader needs - see
		 * rx_compile, which copies them out before the next keystroke
		 * overwrites them.
		 */
		if (v->find_regex && v->find_rx_bad && v->find_rx_err[0])
			snprintf(v->find_msg, sizeof v->find_msg, "%s",
				 v->find_rx_err);
		else if (v->find_skip_why)
			snprintf(v->find_msg, sizeof v->find_msg,
				 "No match (not searched as UTF-16: %s)",
				 v->find_skip_why);
		else
			snprintf(v->find_msg, sizeof v->find_msg, "No match");
		v->find_i = v->find_n = 0;
		return;
	}
	v->find_msg[0] = 0;
	v->find_at = at;
	/*
	 * Which hit this is, counted rather than tracked.
	 *
	 * Kept as a count over the whole object every time instead of a number
	 * carried between searches: the scope, the case folding and the pattern
	 * can all change between one search and the next, and a carried index
	 * would then be counting something that no longer exists.
	 */
	{
		uint64_t p = 0, h;
		struct kof_tenc_hit each;

		v->find_i = v->find_n = 0;
		for (;;) {
			h = find_next(v, p, &each);
			if (h == KGENOME_BROKEN)
				break;
			v->find_n++;
			if (h == at)
				v->find_i = v->find_n;
			p = h + 1u;
		}
	}
	/* The search ran over whatever the row shows, so the hit is an offset in
	 * that space - view_show alone would fall back to placing it in the
	 * file when the row is a symbol half. */
	/* A SEARCH stays on the row the reader chose - see view_show. */
	view_show_in(v, v->node[v->sel_node].obj, v->node[v->sel_node].sym, at,
		     0);
	{
		uint64_t r = view_unmap(v, at);

		/* The hit's own length: a UTF-16 hit covers twice the text. */
		if (r != KGENOME_BROKEN) {
			v->sel_a = r;
			v->sel_b = hit.len ? r + hit.len - 1u : r;
		}
	}
}
