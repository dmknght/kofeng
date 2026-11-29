#define _GNU_SOURCE

/*
 * kofeditor_form.c - the form of a unit: the diagnose source text each condition and each block matcher is written as, through the shared diagsrc printer.
 *
 * A part of the diagnose panel's draft model (see kofeditor.h for why it is apart from
 * the viewer); the types and what the parts share are in kofeditor_private.h.
 * Moved verbatim from kofeditor.c.
 */

#include "kofeditor_private.h"
#include "../libkofeng/databases/pack/diagform.h"
#include "../libkofeng/detectors/linkage/kofmeta.h"


/*
 * THE DETECTION PART OF A UNIT, as the declarations a diagnose source reads (databases/diagsrc.h, the form).
 *
 * A CONDITION is the markers of the string matchers its expression names, a range for each distinct region they search,
 * those matchers, the blocks and matchers of the block matchers it names, its fact and anomaly leaves, and the expression
 * over them (every leaf under its one name, kofeditor_leaf_name); a BLOCKS MATCHER no condition names is the blocks it holds,
 * and itself. Every line is a diagsrc
 * item, printed by the shared printer: this file has no string code of its own for a declaration, and it computes nothing
 * the engine decides - what a marker matches, what a block scores are the engine's, this only says what was drawn.
 *
 * WHAT HAS NO SPELLING IS REFUSED WITH A REASON, never written in a way that means something else: a marker with a byte a
 * literal cannot spell is a hex pattern, and where a hex pattern cannot hold what the marker means (a wide marker with such
 * a byte, a regex the panel has no wire for) the unit is not written. The caller checks the output with the reader the
 * builder uses, so a file Generate writes is one the builder accepts.
 */

#define FORM_NAME_MAX 24u

/* Add an item to `d` or say why not. */
static struct kof_dsrc_item *form_item(struct kof_dsrc *d, unsigned kind, const char **why)
{
	struct kof_dsrc_item *it;

	if (d->n >= KOF_DSRC_MAX_ITEM) {
		*why = "it needs more declarations than a diagnose source holds";
		return NULL;
	}
	it = &d->item[d->n];
	memset(it, 0, sizeof *it);
	it->kind = (uint8_t)kind;
	return it;
}

static int form_text(struct kof_dsrc *d, const char **t, uint32_t *n, const char *p, size_t len, const char **why)
{
	const char *q = kof_dsrc_text(d, p, len);

	if (!q) {
		*why = "its declarations are over the size of the source reader's text pool";
		return 0;
	}
	*t = q;
	*n = (uint32_t)len;
	return 1;
}

/* A mask in the KOF_SCAN_* words of the formats the header targets. The whole file, the symbol halves and every region a
 * target format names are spelled; a bit no such format names has no word and the unit is refused. */
static const char *form_mask_words(const struct kof_editor *e, uint32_t mask, char *out, size_t cap)
{
	uint32_t b;
	size_t at = 0;

	if (mask & KOF_SCAN_ALL) {
		snprintf(out, cap, "KOF_SCAN_ALL");
		return NULL;
	}
	out[0] = 0;
	for (b = 0; b < 32u; b++) {
		const char *w = NULL;
		uint32_t f;

		if (!(mask & (1u << b)))
			continue;
		if ((1u << b) == KOF_SCAN_SYM_IMP)
			w = "KOF_SCAN_SYM_IMP";
		else if ((1u << b) == KOF_SCAN_SYM_EXP)
			w = "KOF_SCAN_SYM_EXP";
		/* The word the source reader knows, from the first of the header's formats that has this region. */
		for (f = 0; !w && f < KOF_FMT_COUNT; f++)
			if (e->dr.fmt_mask & (1u << f))
				w = kof_dsrc_region_word((uint8_t)f, 1u << b);
		if (!w)
			return "it searches a region that none of the formats the header targets names";
		if (at + strlen(w) + 4u >= cap)
			return "its region mask is too long";
		at += (size_t)snprintf(out + at, cap - at, "%s%s", at ? " | " : "", w);
	}
	if (!at)
		return "it searches no region";
	/* The words mean the mask when the reader reads them back: every region of every format reads as itself (tests/unit/diagsrc_form.c,
	 * "words"), and a bit with no name was refused above. */
	return NULL;
}

/* One marker as a KDS_STR item named `name`. */
static const char *form_str(struct kof_dsrc *d, const struct decl *dc, const char *name)
{
	const char *why = NULL;
	struct kof_dsrc_item *it;
	char probe[2u * KOF_DSRC_LIT_MAX + 8u];
	unsigned opt = 0;
	int lit_ok;
	uint32_t i;

	if (dc->hex == DECL_RX)
		return "it has a regex marker, which the panel has no wire for yet";
	if (!dc->nbytes && !(dc->hex && dc->hexs[0]))
		return "it has an empty marker";
	if (dc->nbytes > KOF_DSRC_LIT_MAX && !(dc->hex && dc->hexs[0]))
		return "it has a marker over 512 bytes";
	if (!(it = form_item(d, KDS_STR, &why)))
		return why;
	snprintf(it->s1, sizeof it->s1, "%s", name);
	if (dc->icase)
		opt |= KDS_OPT_ICASE;
	if (dc->fullword == KOF_WORD_FULLWORD)
		opt |= KDS_OPT_FULLWORD;
	else if (dc->fullword == KOF_WORD_TOKEN)
		opt |= KDS_OPT_TOKEN;
	if (dc->hex && dc->hexs[0]) {
		/* A pattern as it was written. The panel's search ignores the options of a pattern (decl_pattern); one the
		 * author set is the author's, and the engine applies it, so it is written. */
		size_t L = strlen(dc->hexs);

		if (L > KOF_DSRC_TEXT_MAX)
			return "it has a hex pattern over 511 characters";
		it->a = KDS_STR_HEX;
		it->b = (uint16_t)(opt ? (opt | KDS_OPT_GIVEN) : 0u);
		if (!form_text(d, &it->t1, &it->n1, dc->hexs, L, &why))
			return why;
		d->n++;
		return NULL;
	}
	lit_ok = kof_dsrc_lit_escape(dc->bytes, dc->nbytes, probe, sizeof probe) != 0;
	if (dc->wide) {
		/* ASCII only: a byte above 0x7E or below a space has no escape, so lit_ok already says no for it */
		if (!lit_ok)
			return "it has a wide marker with a byte that has no text spelling";
		it->a = KDS_STR_WIDE;
		it->b = (uint16_t)(opt | KDS_OPT_GIVEN);
	} else if (lit_ok) {
		it->a = KDS_STR_PLAIN;
		/* A pattern declared from a selection is concrete bytes: the panel's search applied the options only to a
		 * literal (decl_pattern), so a hex one has the defaults. */
		it->b = (uint16_t)((dc->hex ? 0u : opt) | KDS_OPT_GIVEN);
	} else {
		/* A byte a literal cannot spell: the same bytes as a hex pattern. */
		char hx[KOF_DSRC_TEXT_MAX + 1u];
		size_t at = 0;

		if ((size_t)dc->nbytes * 3u > KOF_DSRC_TEXT_MAX)
			return "it has a marker of more than 170 bytes that needs a hex pattern";
		for (i = 0; i < dc->nbytes; i++)
			at += (size_t)snprintf(hx + at, sizeof hx - at, "%s%02X", i ? " " : "", (unsigned)dc->bytes[i]);
		it->a = KDS_STR_HEX;
		it->b = (uint16_t)((dc->hex ? 0u : opt) ? ((dc->hex ? 0u : opt) | KDS_OPT_GIVEN) : 0u);
		if (!form_text(d, &it->t1, &it->n1, hx, at, &why))
			return why;
		d->n++;
		return NULL;
	}
	if (!form_text(d, &it->t1, &it->n1, (const char *)dc->bytes, dc->nbytes, &why))
		return why;
	d->n++;
	return NULL;
}

/* The structure of a unit (cnd_unit_text) in the source's operators and the leaves' names ("M1 && !F2"): every name read and
 * written again by the one spelling (kofeditor_leaf_parse, kofeditor_leaf_name). A group "Sub group" opened and left empty is
 * refused, not dropped: the file would say less than the panel does. */
static const char *form_expr(const struct kof_editor *e, const char *text, char *out, size_t cap)
{
	const char *p = text;
	size_t at = 0;
	int depth = 0;

	out[0] = 0;
	for (; *p; p++) {
		const char *t = NULL, *end;
		char name[24];
		uint8_t k;
		uint32_t num;

		if (*p == ' ')
			continue;
		if (kofeditor_leaf_parse(p, &k, &num, &end)) {
			kofeditor_leaf_name(k, num, name, sizeof name);
			p = end - 1;
			t = name;
		} else if (*p == '&') {
			t = " && ";
			if (p[1] == '&')
				p++;
		} else if (*p == '|') {
			t = " || ";
			if (p[1] == '|')
				p++;
		} else if (*p == '!') {
			t = "!";
		} else if (*p == '(' || *p == ')') {
			if (*p == ')') {
				const char *q = p;

				while (q > text && q[-1] == ' ')
					q--;
				if (q > text && q[-1] == '(')
					return "its expression has an empty group";
			}
			depth += *p == '(' ? 1 : -1;
			if (depth < 0)
				return "its expression has a parenthesis that does not match";
			t = *p == '(' ? "(" : ")";
		} else {
			return "its expression has a character a diagnose cannot say";
		}
		if (at + strlen(t) + 1u >= cap)
			return "its expression is too long";
		at += (size_t)snprintf(out + at, cap - at, "%s", t);
	}
	(void)e;
	if (depth)
		return "its expression has a parenthesis that does not match";
	return at ? NULL : "its expression names no matcher";
}

/*
 * A MATCHER AT AN OFFSET OR IN A RANGE OVER ITS STRINGS (owner, 2026-11-25: "find at và find in range"; a string counts
 * when its match STARTS in [start, end]): the engine's RANGE rule (pack/diagform.h, KOF_FIND_IN_RANGE), its mode the
 * matcher's, its anchor and its two steps the matcher's - an offset is the range of one place (start == end), so "at
 * least N at an offset" is this rule too. The engine looks each string up in the range, counts the hits and returns as
 * soon as the mode is decided (the owner's rule: "look up luôn và kiểu tìm 1 thì return sớm"). One string at an offset
 * stays the AT rule it always was.
 */
static const char *form_find_range(const struct kof_editor *e, uint32_t g, uint32_t k, struct kof_dsrc_item *it)
{
	const struct group *q = &e->dr.grp[g];
	int64_t end = q->at_range ? q->at_end : q->at_off;
	uint32_t th = grp_thresh_eff((struct kof_editor *)(uintptr_t)e, g);

	if (end < q->at_off)
		return "the end of its range is before its start";
	if ((uint64_t)(end - q->at_off) > 0xffffffffull)
		return "its range is longer than 4 GiB";
	it->a = (uint16_t)(q->rule == 1 ? KOF_FORM_R_RANGE_ANY : q->rule == 2 ? KOF_FORM_R_RANGE_MULTI : KOF_FORM_R_RANGE_ALL);
	if (q->rule == 2 && (th < 1u || th > k || th > 255u))
		return "a threshold the matcher cannot reach";
	it->b = (uint16_t)(q->at_anchor | (q->rule == 2 ? th << 8 : 0u));
	it->v = (uint64_t)q->at_off;
	it->v2 = (uint64_t)end;
	return NULL;
}

/* The ranges, markers and matchers of one PATTERNS condition (form_condition writes the expression after them). */
static const char *form_condition_body(const struct kof_editor *e, uint32_t top, uint32_t *n_rng_out,
				       uint32_t *rng_mask, struct kof_dsrc *d)
{
	const char *why = NULL;
	uint32_t g, i, n_rng = 0;
	struct kof_dsrc_item *it;

	/* (A leaf the draft does not have was refused before any text is made: cnd_foreign, draft_generate_with.)
	 * The ranges, one per distinct mask of the matchers that search. */
	for (g = 0; g < e->dr.n_grp; g++) {
		const struct group *q = &e->dr.grp[g];
		uint32_t mask, k;
		char words[256];

		if (!cnd_unit_uses(e, top, g) || q->kind != GRP_KIND_STR || grp_is_at(q))
			continue;
		mask = grp_mask((struct kof_editor *)(uintptr_t)e, g);
		for (k = 0; k < n_rng && rng_mask[k] != mask; k++)
			;
		if (k < n_rng)
			continue;
		if ((why = form_mask_words(e, mask, words, sizeof words)) != NULL)
			return why;
		if (!(it = form_item(d, KDS_RANGE, &why)))
			return why;
		snprintf(it->s1, sizeof it->s1, "r%u", (unsigned)n_rng);
		it->v = mask;
		if (!form_text(d, &it->t1, &it->n1, words, strlen(words), &why))
			return why;
		d->n++;
		rng_mask[n_rng++] = mask;
	}
	/* The markers the matchers use, once each. */
	/* Asked of each marker in turn: the table has no capacity, so no word of 32 bits can stand for "which are used" (a cap that dropped marker 33 on). */
	for (i = 0; i < e->dr.n_decl; i++) {
		char name[FORM_NAME_MAX];

		for (g = 0; g < e->dr.n_grp; g++)
			if (cnd_unit_uses(e, top, g) && e->dr.grp[g].kind == GRP_KIND_STR && (e->dr.decl[i].grp & (1u << g)))
				break;
		if (g == e->dr.n_grp)
			continue;
		/* Numbered from 1, as the strings table numbers its rows (owner, 2026-11-25: "string bắt đầu id là s1"). */
		snprintf(name, sizeof name, "s%u", i + 1u);
		if ((why = form_str(d, &e->dr.decl[i], name)) != NULL)
			return why;
	}
	/* The string matchers. */
	for (g = 0; g < e->dr.n_grp; g++) {
		const struct group *q = &e->dr.grp[g];
		char names[KOF_FORM_MAX_ARG * (FORM_NAME_MAX + 2u)];
		size_t at = 0;
		uint32_t k = 0, mask;

		if (!cnd_unit_uses(e, top, g) || q->kind != GRP_KIND_STR)
			continue;
		for (i = 0; i < e->dr.n_decl; i++)
			if (e->dr.decl[i].grp & (1u << g)) {
				if (at + FORM_NAME_MAX + 2u >= sizeof names)
					return "a matcher lists more markers than a diagnose allows";
				at += (size_t)snprintf(names + at, sizeof names - at, "%ss%u", k ? ", " : "", (unsigned)(i + 1u));
				k++;
			}
		if (!k)
			return "it names a matcher with no marker";
		if (k > KOF_FORM_MAX_ARG)
			return "a matcher lists more than 255 markers";
		if (!(it = form_item(d, KDS_FIND, &why)))
			return why;
		kofeditor_leaf_name(LEAF_M, grp_loc(e, g), it->s1, sizeof it->s1);
		it->a = (uint16_t)(q->rule > 2 ? 0 : q->rule);
		if (grp_is_at(q) && (k > 1u || q->at_range)) {
			if ((why = form_find_range(e, g, k, it)) != NULL)
				return why;
		} else if (grp_is_at(q)) {
			/* One string at the offset: the engine's AT, whatever the mode (one comparison, one answer). */
			it->a = (uint16_t)KOF_FORM_R_AT;
			it->b = q->at_anchor;
			it->v = (uint64_t)q->at_off;
		} else {
			uint32_t kk;

			mask = grp_mask((struct kof_editor *)(uintptr_t)e, g);
			for (kk = 0; kk < n_rng && rng_mask[kk] != mask; kk++)
				;
			snprintf(it->s2, sizeof it->s2, "r%u", (unsigned)kk);
			if (q->rule == 2) {
				uint32_t th = grp_thresh_eff((struct kof_editor *)(uintptr_t)e, g);

				if (th < 1u || th > k || th > 255u)
					return "a threshold the matcher cannot reach";
				it->b = (uint16_t)th;
			}
		}
		if (!form_text(d, &it->t1, &it->n1, names, at, &why))
			return why;
		d->n++;
	}
	*n_rng_out = n_rng;
	return NULL;
}

static const char *form_condition_leaves(const struct kof_editor *e, uint32_t top, struct kof_dsrc *d);

/* The declarations of one top-level condition and its sub conditions (one unit: cnd_unit_text). */
static const char *form_condition(const struct kof_editor *e, uint32_t ci, struct kof_dsrc *d)
{
	const char *why = NULL;
	uint32_t n_rng = 0, rng_mask[MAX_GROUP];
	char text[4u * MAX_GROUP * sizeof e->dr.cnd[0].expr], expr[sizeof text * 2u];
	struct kof_dsrc_item *it;

	/* The expression is checked first, before anything is made, and written after the matchers it names. */
	if ((why = cnd_unit_text(e, ci, text, sizeof text)) != NULL || (why = form_expr(e, text, expr, sizeof expr)) != NULL)
		return why;
	if ((why = form_condition_body(e, ci, &n_rng, rng_mask, d)) != NULL)
		return why;
	if ((why = form_condition_leaves(e, ci, d)) != NULL)
		return why;
	if (!(it = form_item(d, KDS_EXPR, &why)))
		return why;
	if (!form_text(d, &it->t1, &it->n1, expr, strlen(expr), &why))
		return why;
	d->n++;
	return NULL;
}

/* The blocks a source already declares (a block named by two matchers is declared once), at most the form's own bound. */
struct form_seen {
	uint32_t blk[KOF_FORM_MAX_BLOCK];
	uint32_t n;
};

/*
 * THE DECLARATIONS OF ONE BLOCK MATCHER: the blocks it holds and itself, named `name` (H1). `seen` is the blocks this source
 * already declares, NULL for a matcher that is a unit alone.
 */
static const char *form_sim(const struct kof_editor *e, uint32_t g, const char *name, struct form_seen *seen, struct kof_dsrc *d)
{
	const struct group *q = &e->dr.grp[g];
	const char *why = NULL;
	struct kof_dsrc_item *it;
	char names[KOF_FORM_MAX_ARG * (FORM_NAME_MAX + 2u)];
	size_t at = 0;
	uint8_t k;

	/* (n_sim is at most GRP_SIM_MAX, under a matcher's one-byte count of names: KOF_FORM_MAX_ARG) */
	if (!q->n_sim)
		return "it holds no block";
	if (q->pct < 1u || q->pct > 100u)
		return "its threshold is not a percentage from 1 to 100";
	for (k = 0; k < q->n_sim; k++) {
		const struct mtn_block *b;
		char words[64], bname[FORM_NAME_MAX];
		uint32_t mask = 0, j;

		if (q->sim[k].what != SIM_IT_BLOCK || q->sim[k].blk >= e->dr.n_blk || !e->dr.blk)
			return "it holds a measure that is not a block";
		b = &e->dr.blk[q->sim[k].blk];
		/* The region the block was cut from, in the engine's own spelling. */
		snprintf(words, sizeof words, "%s", !b->rgn_enum[0] ? "KOF_SCAN_ALL" : b->rgn_enum);
		if (!kof_dsrc_mask_of(words, &mask, NULL, 0))
			return "a block's region has no name the source reader knows";
		if (b->n_hash < kgenome_mutation_block_min(mask) || b->n_hash > KOF_FORM_HASH_MAX)
			return "a block has too few or too many hashes";
		snprintf(bname, sizeof bname, "b%u", (unsigned)q->sim[k].blk);
		/* a block named twice is one block */
		for (j = 0; j < k; j++)
			if (q->sim[j].blk == q->sim[k].blk)
				return "it names a block twice";
		at += (size_t)snprintf(names + at, sizeof names - at, "%s%s", k ? ", " : "", bname);
		if (seen) {
			for (j = 0; j < seen->n && seen->blk[j] != q->sim[k].blk; j++)
				;
			if (j < seen->n)
				continue;
			if (seen->n >= KOF_FORM_MAX_BLOCK)
				return "it names more blocks than a diagnose may hold";
			seen->blk[seen->n++] = q->sim[k].blk;
		}
		if (!(it = form_item(d, KDS_BLOCK, &why)))
			return why;
		snprintf(it->s1, sizeof it->s1, "%s", bname);
		it->b = b->side == (uint8_t)KGENOME_MUTATION_SIDE_LIB ? 1u : 0u;
		it->v = mask;
		if (!form_text(d, &it->t1, &it->n1, words, strlen(words), &why) ||
		    !form_text(d, &it->t2, &it->n2, (const char *)b->hash, (size_t)b->n_hash * sizeof b->hash[0], &why))
			return why;
		d->n++;
	}
	if (!(it = form_item(d, KDS_SIMILAR, &why)))
		return why;
	snprintf(it->s1, sizeof it->s1, "%s", name);
	it->a = q->pct;
	if (!form_text(d, &it->t1, &it->n1, names, at, &why))
		return why;
	d->n++;
	return NULL;
}

/* The declarations of one BLOCKS matcher that is a unit of its own: its blocks, and itself. */
static const char *form_block_matcher(const struct kof_editor *e, uint32_t g, struct kof_dsrc *d)
{
	char name[FORM_NAME_MAX];

	kofeditor_leaf_name(LEAF_H, grp_loc(e, g), name, sizeof name);
	return form_sim(e, g, name, NULL, d);
}

/*
 * A METADATA LEAF THAT IS NOT ONE ENGINE FACT, as KOF_META (owner, 2026-11-29: "Metadata là query ... phải dùng macro để gọi kết quả"):
 * the leaf made into the engine's query (draft_mblock_query, checked by the engine's own check) and its bytes - the reader's and the
 * wire's one encoding - so what Save writes is what the builder reads and the loader takes. A leaf 1:1 with a fact stays KOF_DIAG_FACT
 * (form_condition_leaves), so a diagnose saved before is written byte for byte as it was.
 */
static const char *form_meta(const struct kof_editor *e, uint32_t bi, const char *name, struct kof_dsrc *d)
{
	const struct mblock *b = &e->dr.mb[bi];
	struct kof_form_query *q;
	struct kof_dsrc_item *it;
	const char *why = NULL;
	uint8_t *bytes = NULL;
	size_t bn = 0;

	if (b->cl.n_val > MB_VAL_MAX)
		return "a metadata leaf lists more values than the panel holds";
	if (!(q = draft_mblock_query(e, bi, &why)))
		return why;
	bn = kof_form_query_size(q);
	if (!(bytes = malloc(bn ? bn : 1u)) || kof_form_query_write(q, bytes) != bn)
		why = "out of memory";
	kof_form_query_free(q);
	if (!why && (it = form_item(d, KDS_META_LEAF, &why)) != NULL) {
		snprintf(it->s1, sizeof it->s1, "%s", name);
		it->a = b->group;
		if (form_text(d, &it->t2, &it->n2, (const char *)bytes, bn, &why))
			d->n++;
	}
	free(bytes);
	return why;
}

/*
 * THE LEAVES OF A CONDITION THAT ARE NOT STRING MATCHERS (owner, 2026-11-26): every block matcher it names (H), every fact (F)
 * and anomaly (A) - each under the name the panel draws (kofeditor_leaf_name), in the order of kofeditor_leaf_order. A fact and
 * an anomaly are the gate's own condition as a named leaf (KOF_DIAG_FACT, KOF_DIAG_ANOMALY), printed by the shared printer.
 */
static const char *form_condition_leaves(const struct kof_editor *e, uint32_t top, struct kof_dsrc *d)
{
	uint16_t fact = 0;
	uint64_t fval = 0;
	struct form_seen seen;
	uint32_t slots[LEAF_SLOTS], ns = kofeditor_leaf_order(e, slots, LEAF_SLOTS), i;
	const char *why = NULL;

	memset(&seen, 0, sizeof seen);
	for (i = 0; i < ns; i++) {
		struct kof_dsrc_item *it;
		char name[FORM_NAME_MAX];
		uint8_t k;
		uint32_t n;

		if (!cnd_unit_uses(e, top, slots[i]) || !kofeditor_leaf_of(e, slots[i], &k, &n) || k == LEAF_M)
			continue;
		kofeditor_leaf_name(k, n, name, sizeof name);
		if (k == LEAF_H) {
			if ((why = form_sim(e, slots[i], name, &seen, d)) != NULL)
				return why;
			continue;
		}
		/* A METADATA LEAF 1:1 WITH AN ENGINE FACT (draft_mblock_fact) is KOF_DIAG_FACT, as it always was; every other leaf is KOF_META
		 * (form_meta). */
		if (k == LEAF_F && !draft_mblock_fact(&e->dr.mb[n - 1u], &fact, &fval)) {
			if ((why = form_meta(e, n - 1u, name, d)) != NULL)
				return why;
			continue;
		}
		if (!(it = form_item(d, k == LEAF_F ? KDS_FACT_LEAF : KDS_ANOMALY_LEAF, &why)))
			return why;
		snprintf(it->s1, sizeof it->s1, "%s", name);
		if (k == LEAF_F) {
			it->a = fact;
			it->v = fval;
		} else {
			it->a = (uint16_t)(e->dr.aleaf[n - 1u].val >> 32);
			it->b = (uint16_t)(e->dr.aleaf[n - 1u].val & 63u);
		}
		d->n++;
	}
	return NULL;
}

/* THE DETECTION DECLARATIONS OF UNIT (is_grp, idx) appended to `d`: NULL, or the reason the unit cannot be written. */
const char *draft_unit_form(const struct kof_editor *e, int is_grp, uint32_t idx, struct kof_dsrc *d)
{
	return is_grp ? form_block_matcher(e, idx, d) : form_condition(e, idx, d);
}
