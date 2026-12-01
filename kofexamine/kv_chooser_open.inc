/* kv_chooser_open.inc - the opening half of each chooser kind; included by kv_chooser.c (one translation unit, so the kind table names static functions). */

/*
 * OPENING A CHOOSER: one function per kind, found by `what`.
 *
 * ch_open_in was one function of 664 lines, a chain of `if (what == CH_...)`.
 * Each kind is now a static function that fills the (zeroed) chooser's rows and
 * answers 1 to go on and place the list, or 0 when there is nothing to show -
 * the list then stays closed, exactly as the old early `return` left it. A
 * kind that has no row here (CH_NONE, CH_RANGE4) answers 0 by having no entry.
 * The taking half is in kv_chooser_take.inc; kv_chooser.c joins both in one table (struct ch_kind).
 */

/* THE ANCHORS, one row each. */
static int ch_open_atoff(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	(void)v; (void)arg;

	/*
	 * THE ANCHORS, AND NOTHING ELSE - see enum kof_anchor.
	 *
	 * THIS LIST USED TO ANSWER TWO QUESTIONS AT ONCE. Above the
	 * anchors it carried every occurrence of the matcher's marker
	 * twice - as the offset it sits at, and as a step from the
	 * entry point - so the same list held "0x4d78", "entry +
	 * 0x3ee8" and "entry", which are two spellings of one place
	 * followed by an anchor. WHICH OCCURRENCE and HOW TO EXPRESS
	 * IT are different questions, and a control that asks both
	 * has to be read twice to be understood.
	 *
	 * It made sense while the place was ONE span: the list was
	 * the only way to change any part of it. The row now draws
	 * three controls - the anchor, the sign, the step - and this
	 * one is behind the anchor. So it offers anchors.
	 *
	 * The step is typed, and changing the anchor converts a step
	 * the engine put there rather than keeping it - see
	 * group.at_auto - which is what the entry-relative rows were
	 * really for.
	 *
	 * NO GUARD ON THE MARKER. The old list was built out of a
	 * marker's occurrences and had to return when there were
	 * none; an anchor does not depend on the bytes being found,
	 * so there is always something here to choose.
	 */
	for (i = 0; i < KOF_ANCHOR_COUNT; i++)
		ch_add(c, kof_anchor_word((int)i));
	return 1;
}

/*
 * "FIND AT" / "FIND IN RANGE": the two, and taking the offset away (owner, 2026-11-25: "find at và find in range"; "remove
 * offset chuyển qua click vào find at"). A range's string counts when its match starts in [start, end] (the engine's
 * RANGE rule, pack/diagform.h).
 */
static int ch_open_find_at(struct view *v, struct chooser *c, uint32_t arg)
{
	/* (owner, 2026-11-25: "find at và find in range"): the two, then taking the offset away; the current one is marked. */
	ch_add(c, "Find at");
	ch_add(c, "Find in range");
	ch_add(c, "Remove offset");
	if (arg < v->ed.dr.n_grp)
		c->sel = v->ed.dr.grp[arg].at_range ? 1 : 0;
	return 1;
}

/* A string matcher's mode (owner, 2026-11-25: "Find any. Click vào có chọn find_any, find_all và find_multi"): the three, in
 * the order grp_mode_word spells them; the current one is marked. */
static int ch_open_grp_mode(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t k;

	if (arg >= v->ed.dr.n_grp)
		return 0;
	for (k = 0; k < GRP_MODE_N; k++) {
		ch_add(c, grp_mode_word(grp_mode_rule(k)));
		if (v->ed.dr.grp[arg].rule == grp_mode_rule(k))
			c->sel = (int)k;
	}
	return 1;
}

/* Which defined range a matcher searches. */
static int ch_open_range(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/*
	 * WHICH DEFINED RANGE THIS MATCHER SEARCHES.
	 *
	 * Every range the draft has, plus WHOLE-FILE - not a set worked
	 * out from the markers the matcher happens to hold. That was
	 * the old rule and it is what made a matcher on CODE&DATA
	 * refuse a DATA marker: the range was DERIVED from the first
	 * marker, so taking one from CODE narrowed the matcher to CODE
	 * and locked the other region out, even though the draft had
	 * declared CODE&DATA and the row displayed it.
	 *
	 * Picking here PINS grp[g].mask to the chosen range, so the
	 * eligibility test - rng_holds, an overlap - then admits a
	 * marker from any region the range covers. That is the whole
	 * fix: the range says what may go in, rather than the first
	 * thing that went in saying what the range is.
	 */
	uint32_t rm[2 * MAX_GROUP];
	int ru[2 * MAX_GROUP];
	uint32_t nr = rng_all(&v->ed, rm, ru, 2u * MAX_GROUP), k;
	char t[CH_W];

	for (k = 0; k < nr; k++) {
		rng_name_of(cur_obj(v)->fmt, rm[k], t, sizeof t);
		ch_add(c, t);
	}
	ch_add(c, "WHOLE-FILE");
	return 1;
}

/* The menu for one scan range. */
static int ch_open_range2(struct view *v, struct chooser *c, uint32_t arg)
{
	/*
	 * THE MENU FOR ONE RANGE, the one whose name was clicked.
	 *
	 * `arg` is its index in rng_all's order - the same order the row
	 * drew the names in - so the subject is settled before a single
	 * item is offered, and every item names it.
	 *
	 * Three things can be done to a range and they are different
	 * questions: make it cover MORE (extend), make it cover LESS
	 * (drop one region), or make it not exist (remove). Drop and
	 * remove are deliberately not the same item: on CODE&DATA&NOLOAD
	 * "remove" takes the whole range away, while "drop" takes one
	 * region off and leaves a narrower range behind.
	 */
	uint32_t rm[2 * MAX_GROUP];
	int ru[2 * MAX_GROUP];
	uint32_t nr = rng_all(&v->ed, rm, ru, 2u * MAX_GROUP);
	uint32_t cur, have, rest, bits = 0, b;
	char nm[40], t[CH_W];

	if (arg >= nr)
		return 0;
	cur  = rm[arg];
	have = ch_rng_regions(v);
	rest = have & ~cur;               /* regions it does not cover */
	for (b = 0; b < 32u; b++)
		bits += (cur >> b) & 1u;
	rng_name_of(cur_obj(v)->fmt, cur, nm, sizeof nm);
	c->arg2 = cur;

	/* Extend: one region left is named outright, several ask. */
	if (rest && !(cur & KOF_SCAN_ALL)) {
		uint32_t rb = 0;

		for (b = 0; b < 32u; b++)
			rb += (rest >> b) & 1u;
		if (rb == 1u) {
			char on[40];

			rng_name_of(cur_obj(v)->fmt, rest, on, sizeof on);
			snprintf(t, sizeof t, "Extend with %.20s", on);
			ch_add_verb(c, t, 0);
		} else {
			ch_add_verb_sub(c, "Extend with a region", 0);
		}
	}
	/*
	 * Drop one region, only while there is more than one to drop
	 * FROM: a range of a single region has nothing to narrow to,
	 * and taking its last region away is what Remove means.
	 */
	if (bits > 1u)
		ch_add_verb_sub(c, "Drop a region from this range", 1);
	snprintf(t, sizeof t, "Remove scan range %.15s", nm);
	ch_add_verb(c, t, 2);
	if (!c->n)
		return 0;
	return 1;
}

/* A new range over one region. */
static int ch_open_range_add(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/*
	 * A NEW RANGE, over any single region the object has, and
	 * WHOLE-FILE last.
	 *
	 * Every region is offered, not only those no range covers yet.
	 * A narrow range and a wider one containing it are different
	 * questions - "this marker must be in CODE" beside "any of
	 * these, wherever the compiler put them" - and offering only
	 * the uncovered ones made the narrow one unreachable the moment
	 * the wide one existed, with no way back. An exactly duplicate
	 * mask is still refused where the range is created; the packer
	 * merges identical masks anyway.
	 */
	uint32_t have = ch_rng_regions(v), b;
	char t[CH_W];

	for (b = 0; b < 32u; b++) {
		if (!(have & (1u << b)))
			continue;
		rng_name_of(cur_obj(v)->fmt, 1u << b, t, sizeof t);
		ch_add(c, t);
	}
	ch_add(c, "WHOLE-FILE");
	return 1;
}

/* Which region to add to, or take off, the subject range (CH_RANGE_EXT and CH_RANGE_DROP). */
static int ch_open_range_pick(struct view *v, struct chooser *c, uint32_t arg)
{
	/*
	 * Which region to add to, or take off, the subject range. The
	 * subject came down in arg2 from the menu that raised this one.
	 */
	/*
	 * THE SUBJECT COMES THROUGH `arg`, not arg2.
	 *
	 * ch_open memsets the chooser and then builds the items, so
	 * anything the caller writes into arg2 AFTERWARDS is not there
	 * while this list is being made. It was read from arg2 and the
	 * effects were both bugs: Drop saw 0, produced no items and so
	 * never opened at all, and Extend saw "every region" while the
	 * taker later saw "every region except this range's" - two
	 * different lists, so row N chose a different region from the
	 * one printed on it.
	 */
	uint32_t set = c->what == CH_RANGE_EXT
		     ? (ch_rng_regions(v) & ~arg) : arg;
	char t[CH_W];
	uint32_t b;

	for (b = 0; b < 32u; b++) {
		if (!(set & (1u << b)))
			continue;
		rng_name_of(cur_obj(v)->fmt, 1u << b, t, sizeof t);
		ch_add(c, t);
	}
	if (!c->n)
		return 0;
	return 1;
}

/* A unit's family (arg: the unit, CH_UNIT_GRP for a block matcher). */
static int ch_open_ufam(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	(void)arg;

	int created;
	struct kv_fam_ui *u = fam_ensure(v, &created);

	if (!u || !u->cat.n_fam) {
		say_note(&v->ed, "no pathogens: add one in Manage > Pathogens");
		return 0;
	}
	for (i = 0; i < u->cat.n_fam; i++)
		ch_add(c, u->cat.fam[i].name);
	return 1;
}

/* A unit's variant (arg: the unit). */
static int ch_open_uvar(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;
	char *fam, *var, *tag, *note;

	/* Only the chosen family's variants; each row is the name the catalog composed (the types are the unit's to choose, not shown here). */
	int created;
	struct kv_fam_ui *u = fam_ensure(v, &created);
	int32_t f = u && unit_fields(v, arg, &fam, &var, &tag, &note) ? kv_fam_find_family(&u->cat, fam) : -1;

	if (f < 0)
		return 0;
	for (i = 0; i < u->cat.n_var; i++) {
		struct kv_fam_row r = { KV_FAM_VARIANT, (uint32_t)f, (int32_t)i };
		char nm[KOF_FAMCAT_NAME_MAX + 8], ty[128], cm[KOF_FAMCAT_COMMENT_MAX + 1];

		if (u->cat.var[i].family != (uint32_t)f)
			continue;
		kv_fam_cells(&u->cat, &r, nm, sizeof nm, ty, sizeof ty, cm, sizeof cm);
		ch_add_verb(c, nm + KV_FAM_INDENT, i);
	}
	if (!c->n)
		return 0;
	return 1;
}

/* A unit's tag. */
static int ch_open_utag(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	(void)arg;

	struct kv_tag_ui *u = tags_ensure(v);

	if (!u || !u->cat.n) {
		say_note(&v->ed, "no syndromes: add one in Manage > Syndromes");
		return 0;
	}
	/* The name alone: a tag's activities and objects are the Syndromes dialog's to show. */
	ch_add_verb(c, "(none)", 0);
	for (i = 0; i < u->cat.n; i++)
		ch_add_verb(c, u->cat.tag[i].name, i + 1u);
	return 1;
}

/* A marker as a row of a list that offers it: its number in the strings table, its kind and its region (CH_MARKER, CH_CADD_LEAF). */
static void marker_row(const struct view *v, uint32_t i, char *t, size_t cap)
{
	snprintf(t, cap, "%u  %s  %s", i + 1u, v->ed.dr.decl[i].hex ? "hex" : "str", v->ed.dr.decl[i].rgn);
}

/* An unused marker for a matcher. */
static int ch_open_marker(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	/*
	 * Only the markers this condition could actually search for:
	 * unused, and inside the range it names. Offering the rest and
	 * refusing afterwards would be a list that lies about itself.
	 */
	char t[CH_W];
	for (i = 0; i < v->ed.dr.n_decl; i++) {
		/* Already in THIS matcher is what disqualifies it -
		 * being in another one does not. A marker two matchers
		 * ask about is the whole point of the shape. */
		if (v->ed.dr.decl[i].grp & (1u << arg))
			continue;
		if (!rng_holds(grp_mask(&v->ed, arg), v->ed.dr.decl[i].mask))
			continue;
		marker_row(v, i, t, sizeof t);
		ch_add(c, t);
	}
	if (!c->n)
		return 0;
	return 1;
}

/* What to do to one matcher a condition names. */
static int ch_open_cmatch2(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	/*
	 * One matcher on a condition's row, and the three things that
	 * can be done to it.
	 *
	 * Clicking it used to remove it outright. That is the right
	 * thing to be able to do and the wrong thing for a click to
	 * mean on its own: it is the only one of the three that loses
	 * work, and it happened with nothing on screen to undo it.
	 */
	uint32_t ci = CH_PAIR_C(arg), m = CH_PAIR_M(arg);
	struct cond *cc;
	char t[CH_W], name[24];
	uint8_t lk;
	uint32_t ln;

	if (ci >= v->ed.dr.n_cnd || !kofeditor_leaf_of(&v->ed, m, &lk, &ln))
		return 0;
	cc = &v->ed.dr.cnd[ci];
	if (!cnd_uses(&v->ed, cc, m))
		return 0;
	kofeditor_leaf_name(lk, ln, name, sizeof name);
	/*
	 * ONE VERB FOR BOTH DIRECTIONS, in the notation the row is
	 * already showing.
	 *
	 * Inverting is its own inverse, so the item never needs an
	 * "un-" form - and naming the two ends says which way this
	 * particular row goes without the reader having to work out
	 * which state they are in. Spelling the same fact out in words
	 * instead - "must be absent" - makes them translate between two
	 * vocabularies for it, and the "!" is the one on screen.
	 */
	/* "Not" (owner, 2026-11-27: "click lên toán tử thì đổi thành not ... menu khi click lên pattern hay là block hash trong condition
	 * dùng chung menu đưa ra logical này"): the one negation item of the one leaf menu, a toggle - the "!" on the row says which way
	 * it stands, and the first leaf can be negated like any other. */
	ch_add_verb(c, "Not", 0);
	/*
	 * Only while there is another matcher to switch TO. A row that
	 * opens an empty list is a row that appears to do nothing, and
	 * the same predicate answers here and where the pick is carried
	 * out - see ch_opt_offerable for why that matters.
	 */
	for (i = 0; i < LEAF_SLOTS; i++)
		if (cmatch_ok(v, ci, i))
			break;
	if (i < LEAF_SLOTS)
		ch_add_verb_sub(c, "Switch matcher", 1);
	snprintf(t, sizeof t, "Remove matcher %s", name);
	ch_add_verb(c, t, 2);
	return 1;
}

/* Which matcher takes the place of one. */
static int ch_open_cswap(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	/*
	 * The matchers this condition could hold instead - which is
	 * the same leaves a condition's [+ Add] offers, for the same reason: one
	 * already in the expression would produce "1&1", and one the
	 * gate above already tested has been decided before control
	 * gets here.
	 *
	 * The one being replaced is in the expression, so it excludes
	 * itself and no extra rule is needed to keep it off its own
	 * list.
	 */
	uint32_t ci = CH_PAIR_C(arg);
	char t[CH_W];
	uint32_t slots[LEAF_SLOTS], n = kofeditor_leaf_order(&v->ed, slots, LEAF_SLOTS);

	if (ci >= v->ed.dr.n_cnd)
		return 0;
	for (i = 0; i < n; i++) {
		if (!cmatch_ok(v, ci, slots[i]))
			continue;
		leaf_text(v, slots[i], t, sizeof t);
		ch_add(c, t);
	}
	if (!c->n)
		return 0;
	return 1;
}

/* One target format's own menu. */
static int ch_open_fmt(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/*
	 * ONE FORMAT'S OWN MENU: swap it for another, or drop it.
	 *
	 * `arg` is which of the set was clicked, counted in format
	 * order - the same walk that drew the names, so the row pressed
	 * and the row acted on cannot drift apart.
	 *
	 * Every other format is offered as a SWITCH rather than as an
	 * add, because that is what clicking a name means: this one,
	 * changed. Adding is the button at the end of the row.
	 */
	/*
	 * BY KIND, THE SAME SHAPE AS "+ Formats", because it is the
	 * same question asked about the same eighteen names.
	 *
	 * This was one flat list of "Switch to <name>" - seventeen rows
	 * in whatever order the enum happens to be in, which is the
	 * list fmt_cat exists to avoid presenting. The ACT is still a
	 * swap and not an add; only the way the choice is laid out
	 * changed, so a reader who has learnt one of these two menus
	 * has learnt both.
	 *
	 * THE FORMAT IN USE CANNOT BE OFFERED, and not by a test: every
	 * pool below is masked with ~fmt_mask, so the row being
	 * switched FROM is absent by construction.
	 */
	uint32_t ci;

	for (ci = 0; ci <= FMT_CAT_N; ci++)
		if (ch_fmt_cat_langs(ci) ||
		    (ch_fmt_cat_mask(ci) & ~v->ed.dr.fmt_mask))
			ch_add_verb_sub(c, ch_fmt_cat_name(ci), 0);
	/* Last, and the one row that acts rather than opening a list. */
	ch_add(c, "Remove this format");
	return 1;
}

/* One kind's formats to switch to. */
static int ch_open_fmt_sw(struct view *v, struct chooser *c, uint32_t arg)
{
	/* One kind's formats, minus what the draft already targets. */
	uint8_t f;
	uint32_t have = ch_fmt_cat_mask(FMT_SW_CAT(arg)) &
			~v->ed.dr.fmt_mask;

	for (f = 0; f < KOF_FMT_COUNT; f++)
		if (have & (1u << f))
			ch_add(c, kof_format_name(f));
	return 1;
}

/* Languages to switch to. */
static int ch_open_fmt_sw_lang(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/*
	 * AND FOR SCRIPTS THE CHOICE IS A LANGUAGE, so what the switch
	 * list leaves out is the LANGUAGE in use, not the format.
	 * Masking with ~fmt_mask would hide the whole Scripts row the
	 * moment a draft targeted a script - which is exactly when the
	 * reader wants to change which script it is.
	 */
	uint32_t k, skip = ch_fmt_lang_skip(v);

	for (k = 0; k < script_sub_n; k++) {
		if (k == skip)
			continue;
		ch_add(c, k == 0 ? "Any language" : script_sub[k]);
	}
	return 1;
}

/* The kinds of format. */
static int ch_open_fmt_cat(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/* Only the kinds that still have something to offer - a row
	 * that opens an empty submenu is a row that wastes a click. */
	uint32_t ci;

	for (ci = 0; ci <= FMT_CAT_N; ci++)
		/*
		 * A row is offered while it has a format left to add -
		 * AND the languages row is offered always, because what
		 * it sets is the subtype as much as the format. With
		 * the format already in the set it is still the way to
		 * say which language, and hiding it there left the
		 * reader with the menu they wanted gone from the menu
		 * bar.
		 */
		if (ch_fmt_cat_langs(ci) ||
		    (ch_fmt_cat_mask(ci) & ~v->ed.dr.fmt_mask))
			/* Each opens a list rather than acting, so
			 * each carries the menu bar's ">" - see
			 * chooser.sub. */
			ch_add_verb_sub(c, ch_fmt_cat_name(ci), 0);
	return 1;
}

/* The scripting languages. */
static int ch_open_fmt_lang(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)v; (void)arg;

	/*
	 * THE LANGUAGES, and picking one states TWO things: the format
	 * is a script and the subtype is that language.
	 *
	 * They belong together because a rule that says "script" and
	 * nothing else is offered every script on the machine - every
	 * .sh, every .py - which is the cost the subtype axis exists to
	 * avoid. The menu that sets the format is the place to avoid
	 * it, rather than a second row the reader has to know to go and
	 * find afterwards.
	 *
	 * Row 0 is KOF_SCRIPT_ANY, which is a real answer and not a
	 * blank: "a script, whichever language". It is spelled so
	 * rather than left as the enum's word, and it CLEARS the
	 * subtype instead of setting it to zero - a declared subtype of
	 * ANY and no declared subtype are the same filter, and only one
	 * of them is honest about what was chosen.
	 */
	uint32_t k;

	for (k = 0; k < script_sub_n; k++)
		ch_add(c, k == 0 ? "Any language" : script_sub[k]);
	return 1;
}

/* One kind's formats to add. */
static int ch_open_fmt_add(struct view *v, struct chooser *c, uint32_t arg)
{
	/* One kind's formats, and only what is not already there: a
	 * list that offers what it will refuse lies about itself. */
	uint32_t have = ch_fmt_cat_mask(arg) & ~v->ed.dr.fmt_mask;
	uint8_t f;

	for (f = 0; f < KOF_FMT_COUNT; f++)
		if (have & (1u << f))
			ch_add(c, kof_format_name(f));
	return 1;
}

/* The codings of the decoder. */
static int ch_open_enc_type(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/*
	 * A LIST, NOT A CYCLE. Stepping a control through seven values
	 * to reach the one you want is a control that has to be poked
	 * six times and watched while you do it. The chooser is already
	 * here, every other multi-valued field in this file uses it,
	 * and it shows all seven at once with the current one marked.
	 */
	uint32_t t;

	for (t = 0; t < (uint32_t)KOF_CODEC_COUNT; t++)
		ch_add(c, kof_codec_name(t));
	c->sel = (int)v->enc_type;
	return 1;
}

/* Which optional declaration to add. */
static int ch_open_opt(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)arg;

	/* Only the ones this object can answer for, and only the ones
	 * not already there: a list that offers what it will refuse is
	 * a list that lies about itself. Which ones the object can answer
	 * for is decided in ch_opt_offerable, for this list and for the
	 * taker both, and both walk enum opt_kind in its order. */
	{
		int k;

		for (k = 0; k < OPT_COUNT; k++)
			if (ch_opt_offerable(v, k))
				ch_add(c, opt_word[k]);
	}
	/* NO NUCLEO ROW (owner, 2026-11-25: "Nucleo thì nên cho + Nucleo riêng ... Tạm thời không cho thêm nucleo"): the panel
	 * adds no nucleo condition for now; one a loaded draft states is still drawn. The anomalies are [+ Anomalies]'. */
	if (!c->n)
		return 0;
	return 1;
}

/*
 * THE ONE OPERATOR LIST (owner, 2026-11-29: "dùng chung API tạo toán tử nếu được"; "toán tử không để trong []. Tham khảo cách trình bày của
 * condition"): the engine's operators of a data type (kof_meta_ops), spelled as the row reads them (draft_mclause_op_word), the current one marked. A
 * Gate option row is a number (its comparison is a fact's word: kof_meta_op_of_fact / kof_meta_fact_op, the engine's one table); a
 * Metadata leaf's are its attribute's type's. `arg` is CH_PAIR(CH_OP_OPTION or CH_OP_LEAF, the row).
 */
static unsigned op_rows(const struct view *v, uint32_t arg, uint8_t *ops, unsigned *cur)
{
	uint32_t who = CH_PAIR_C(arg), i = CH_PAIR_M(arg);
	const struct kof_meta_attr *a;

	if (who == CH_OP_OPTION && i < (uint32_t)OPT_COUNT && v->ed.dr.opt_op[i]) {
		*cur = kof_meta_op_of_fact(v->ed.dr.opt_op[i]);
		return kof_meta_ops(KOF_MT_NUM, ops, KOF_MO_COUNT);
	}
	/* an operator with no other to switch to (is, has) opens no list (owner 2026-11-29: "Loại bỏ cái clickable với menu của toán tử is
	 * ... tương tự với has") */
	if (who == CH_OP_LEAF && i < v->ed.dr.n_mb && draft_mclause_op_choosable(&v->ed.dr.mb[i].cl) &&
	    (a = kof_meta_attr(v->ed.dr.mb[i].cl.attr)) != NULL) {
		*cur = v->ed.dr.mb[i].cl.op;
		return kof_meta_ops(a->type, ops, KOF_MO_COUNT);
	}
	return 0;
}

static int ch_open_op(struct view *v, struct chooser *c, uint32_t arg)
{
	uint8_t ops[KOF_MO_COUNT];
	unsigned cur = KOF_MO_COUNT, n = op_rows(v, arg, ops, &cur), k;

	c->sel = 0;
	for (k = 0; k < n; k++) {
		/* a leaf's operator as its row reads it (all of / any of for flags: draft_mclause_op_word), an option's the engine's sign */
		ch_add(c, CH_PAIR_C(arg) == CH_OP_LEAF ? draft_mclause_op_word(&v->ed.dr.mb[CH_PAIR_M(arg)].cl, ops[k])
						      : kof_meta_op_name(ops[k]));
		if (cur == ops[k])
			c->sel = (int)k;
	}
	return n > 0;
}

/* The engine's offers for the gate, one row each in the words a person reads them by (draft_gate_text). */
static int ch_open_gate(struct view *v, struct chooser *c, uint32_t arg)
{
	struct kof_diag_when w[CH_ITEMS];
	uint32_t n, k;

	(void)arg;
	n = ch_gate_offers(v, (uint16_t)KOF_FACT_ANOMALY, w, CH_ITEMS);
	for (k = 0; k < n && k < CH_ITEMS; k++) {
		char t[CH_W];

		if (!draft_gate_text(&w[k], t, sizeof t))
			t[0] = 0;
		ch_add(c, t);
	}
	/* Past the list's rows: counted and said on the last row, never dropped unseen (ch_add). */
	if (n > CH_ITEMS)
		c->more += (int)(n - CH_ITEMS);
	return c->n > 0;
}

/* Every architecture. */
static int ch_open_arch(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	(void)v; (void)arg;

	for (i = 0; i < ARCH_N; i++)
		ch_add(c, arch_word[i].word);
	return 1;
}

/* The format's subtypes. */
static int ch_open_subtype(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;

	(void)arg;

	uint8_t fmt = cur_obj(v)->ctx.format;

	if (fmt == KOF_FMT_ELF)
		for (i = 0; i < elf_sub_n; i++)
			ch_add(c, elf_sub[i]);
	else if (fmt == KOF_FMT_PE)
		for (i = 0; i < pe_sub_n; i++)
			ch_add(c, pe_sub[i]);
	if (!c->n)
		return 0;
	return 1;
}

/* What [+ String] adds. */
static int ch_open_declkind(struct view *v, struct chooser *c, uint32_t arg)
{
	(void)v; (void)arg;

	/*
	 * WHAT THE ROW AT THE FOOT OF THE STRINGS TABLE ADDS.
	 *
	 * Plain text first because it is what a reader reaches for
	 * most, then the two that are written as a pattern.
	 */
	ch_add(c, "String");
	ch_add(c, "Hex");
	ch_add(c, "Regex");
	return 1;
}

/* The attributes of one marker. */
static int ch_open_attr(struct view *v, struct chooser *c, uint32_t arg)
{
	/* Seeded from the declaration, which is the last thing that
	 * wrote it - so a list reopened after an Apply comes up on
	 * what was applied. */
	const struct decl *d = arg < v->ed.dr.n_decl
			     ? &v->ed.dr.decl[arg] : NULL;

	c->pend_icase = d ? d->icase != 0 : 0;
	c->pend_word = d ? d->fullword : KOF_WORD_SUBSTRING;
	ch_attr_items(c);
	return 1;
}

/* How many of the matcher's strings Find at least asks for: 1 to their count, the number alone (owner, 2026-11-25:
 * "hiển thị cái threshold và cái menu select (không hiển thị of <number> nữa)"); the current one is marked. */
static int ch_open_thresh(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t i;
	char t[CH_W];
	uint32_t n = arg < v->ed.dr.n_grp ? grp_count(&v->ed, arg) : 0;

	for (i = 1u; i <= n; i++) {
		snprintf(t, sizeof t, "%u", i);
		ch_add(c, t);
		if (v->ed.dr.grp[arg].thresh == i)
			c->sel = (int)(i - 1u);
	}
	if (!c->n)
		return 0;
	return 1;
}


/*
 * DESIGN UNDER DISCUSSION (owner, 2026-11-29): what generating a lineage signature from the UI lacks. NOTHING HERE IS DECIDED.
 * Owner: "Tôi vẫn chưa ưng kiểu generate (UI) của lineage hiện tại. Đang thấy nó thiếu gì đó nhưng chưa định nghĩa được nó là gì",
 * then "rồi comment lại cái này để có căn cứ về sau". The list below is the coordinator's, recorded as the basis for that later talk:
 * what a lineage signature must be able to say and the UI does not offer yet.
 *  1. The part that IS the signature: a sub-graph (nodes and links) picked in the view, e.g. socket -> connect -> dup2 -> execve;
 *     today the view (kof_lineageview_build) only shows the whole graph of a function.
 *  2. The abstraction level of each node: the exact call name, its nucleo capability (e.g. network connect, libc or direct syscall
 *     alike), or any.
 *  3. The kind of each link (produced vs shared value) and the parameter it enters (fd_0, buf_1, arg_2): the links table shows it,
 *     nothing selects it.
 *  4. Constraints on values: a constant port, a path string, a value that is constant vs one that comes from outside.
 *  5. Order and distance: direct (A feeds B) vs eventually (A -> ... -> B).
 *  6. Alternatives (read or recv, execve or system), possibly as an OR of conditions over leaves.
 *  7. Binding one node across leaves, the problem the metadata object ids solved (metaid, 2026-11-29): L1 "socket @n1",
 *     L2 "connect with fd from @n1".
 *  8. Trying it at once: run the draft on the open file and a few clean files to see hits and false positives; metadata has this
 *     through the open file's values, lineage does not.
 *  9. A one-line readable form, e.g. `socket -> connect(fd <- socket) -> dup2(fd, 0..2) -> execve("/bin/sh")`.
 * [Inference] the coordinator's guess, not the owner's: the felt gap is mostly 1, 2 and 8 - without them the UI shows lineage but
 * does not build a signature from it. The Lineage row of [+ Add] below (CADD_L, TODO(owner)) stays hidden until this is decided.
 */

/*
 * [+ Add] OF ONE CONDITION (owner, 2026-11-27: "nút + matcher đổi tên ... sẽ gồm các menu là Pattern matchers, Mutation blocks, Lineage
 * (lineage add sau, để đấy không hiện), File metadata, Sub group, Sub condition"): one row per kind, in that order. A leaf kind opens ONE
 * list (CH_CADD_LEAF) of the leaves of that kind the draft has and this condition does not name, then the new ones the object offers
 * (a string no matcher uses makes a new matcher); its rows are built by cadd_rows and printed by cadd_text,
 * for the list and for the take alike. What is taken goes in at the condition's insertion point (cnd_append_leaf). "Sub group" opens
 * a "(" and its ")" at once, "Close group" (while the point is inside one) moves the point past the nearest ")", "Sub condition" makes
 * the next sub condition of this condition (1.1, 1.2; under 1.1, 1.1.1: cnd_label).
 *
 * TODO(owner): the Lineage row. It waits for the lineage work (owner, 2026-11-27: "lineage add sau, để đấy không hiện"): the verb is here
 * (CADD_L) and cadd_shown answers 0 for it; no lineage leaf exists yet. Default implemented: the row is not drawn.
 * Anomalies stay a row of their own (owner, 2026-11-29: "anomalies có thể trực tiếp trong condition thì cảm giác nó tường minh hơn").
 * "Metadata" lists the Metadata table's blocks (F1...) as "Pattern matchers" lists the string matchers: a block is made in the table
 * (owner, 2026-11-29: "Xong add các thành phần thì xóa cái Filemetadata trong menu add của conditions"), never here.
 */
#define CADD_M 0u
#define CADD_H 1u
#define CADD_L 2u
#define CADD_F 3u
#define CADD_A 4u
#define CADD_G 5u
#define CADD_C 6u
#define CADD_S 7u

/* One row of a CH_CADD_LEAF list: a leaf the draft has (its slot), or something the object offers that would become one. */
enum cadd_what { CR_LEAF = 0, CR_STR, CR_ANOM };
struct cadd_row {
	uint8_t  what;
	uint32_t v;               /* the slot, or the string's index */
	struct kof_diag_when w;   /* an anomaly the engine raised (CR_ANOM) */
};

/*
 * THE ROWS OF ONE KIND'S LIST FOR CONDITION `ci`, the one walk the list is drawn from and the take is carried out by (so row N is
 * what was printed on row N): the leaves of `kind` the condition does not name (cmatch_ok), in the order a condition writes them,
 * then what the object offers. Returns the count, which may pass `cap` (only `cap` are filled).
 */
static uint32_t cadd_rows(struct view *v, uint32_t ci, uint32_t kind, struct cadd_row *rows, uint32_t cap)
{
	uint32_t slots[LEAF_SLOTS], ns = kofeditor_leaf_order(&v->ed, slots, LEAF_SLOTS), i, n = 0;
	uint8_t want = kind == CADD_M ? LEAF_M : kind == CADD_H ? LEAF_H : kind == CADD_F ? LEAF_F : LEAF_A;
#define PUT(W, V) do { if (n < cap) { rows[n].what = (W); rows[n].v = (V); } n++; } while (0)

	if (ci >= v->ed.dr.n_cnd)
		return 0;
	for (i = 0; i < ns; i++) {
		uint8_t k;
		uint32_t num;

		if (!kofeditor_leaf_of(&v->ed, slots[i], &k, &num) || k != want || !cmatch_ok(v, ci, slots[i]))
			continue;
		PUT(CR_LEAF, slots[i]);
	}
	if (kind == CADD_M && v->ed.dr.n_grp < MAX_GROUP)
		for (i = 0; i < v->ed.dr.n_decl; i++)
			if (!v->ed.dr.decl[i].grp)
				PUT(CR_STR, i);
	if (kind == CADD_A) {
		struct kof_diag_when w[CH_ITEMS];
		uint32_t m = ch_aleaf_offers(v, w, CH_ITEMS), k;

		for (k = 0; k < m && k < CH_ITEMS; k++) {
			if (n < cap)
				rows[n].w = w[k];
			PUT(CR_ANOM, k);
		}
	}
#undef PUT
	return n;
}

/* A row as the list prints it: a leaf as the leaf rows print it (leaf_text), a string as the strings table numbers it (marker_row),
 * a metadata item by its word, the file format by its word, an anomaly by its name (draft_gate_text). */
static void cadd_text(const struct view *v, const struct cadd_row *r, char *t, size_t cap)
{
	t[0] = 0;
	switch (r->what) {
	case CR_LEAF:
		leaf_text(v, r->v, t, cap);
		/* an anomaly is listed by what it is (its name), not by the leaf name it holds; a metadata block by its name and sentence, as
		 * the table numbers it (the list holds blocks only: an item to make one is the table's) */
		if (t[0] == 'A' && strstr(t, "  "))
			memmove(t, strstr(t, "  ") + 2, strlen(strstr(t, "  ") + 2) + 1u);
		break;
	case CR_STR:  marker_row(v, r->v, t, cap); break;
	default:      if (!draft_gate_text(&r->w, t, cap)) t[0] = 0; break;
	}
}

/* Whether the menu shows the row of `kind` for condition `ci`. A kind with nothing to offer has no row, except Mutation blocks, which
 * is shown while the object has a block table: with nothing to list its press says why (ch_open_cadd_leaf). */
static int cadd_shown(struct view *v, uint32_t ci, uint32_t kind)
{
	struct cadd_row r[1];

	if (kind == CADD_L)
		return 0;
	if (kind == CADD_H && blk_section_shown(v))
		return 1;
	return cadd_rows(v, ci, kind, r, 1) > 0;
}

static int ch_open_cadd(struct view *v, struct chooser *c, uint32_t arg)
{
	uint32_t ci = arg;

	if (ci >= v->ed.dr.n_cnd)
		return 0;
	if (cadd_shown(v, ci, CADD_M))
		ch_add_verb_sub(c, "Pattern matchers", CADD_M);
	if (cadd_shown(v, ci, CADD_H))
		ch_add_verb_sub(c, "Mutation blocks", CADD_H);
	if (cadd_shown(v, ci, CADD_L))
		ch_add_verb_sub(c, "Lineage", CADD_L);
	if (cadd_shown(v, ci, CADD_F))
		ch_add_verb_sub(c, "Metadata", CADD_F);
	if (cadd_shown(v, ci, CADD_A))
		ch_add_verb_sub(c, "Anomalies", CADD_A);
	ch_add_verb(c, "Sub group", CADD_G);
	if (cnd_open_depth(&v->ed, ci))
		ch_add_verb(c, "Close group", CADD_C);
	if (v->ed.dr.n_cnd < MAX_GROUP)
		ch_add_verb(c, "Sub condition", CADD_S);
	return c->n > 0;
}

/*
 * One kind's list (arg: CH_PAIR(condition, kind)). The File metadata list that was here is the Metadata table's add menu now
 * (kv_chooser_meta.inc), made "more powerful" as the owner asked on 2026-11-27.
 */
static int ch_open_cadd_leaf(struct view *v, struct chooser *c, uint32_t arg)
{
	struct cadd_row rows[CH_ITEMS];
	uint32_t ci = CH_PAIR_C(arg), kind = CH_PAIR_M(arg), n = cadd_rows(v, ci, kind, rows, CH_ITEMS), i;
	char t[CH_W];

	for (i = 0; i < n && i < CH_ITEMS; i++) {
		cadd_text(v, &rows[i], t, sizeof t);
		ch_add(c, t);
	}
	if (n > CH_ITEMS)
		c->more += (int)(n - CH_ITEMS);
	/* Nothing to list: the chooser's own empty form - no list, the status line says why (as the tag chooser with no tag). */
	if (!c->n && kind == CADD_H) {
		uint32_t slots[LEAF_SLOTS], ns = kofeditor_leaf_order(&v->ed, slots, LEAF_SLOTS), k2, any = 0;
		uint8_t lk;
		uint32_t ln;

		for (k2 = 0; k2 < ns; k2++)
			any |= kofeditor_leaf_of(&v->ed, slots[k2], &lk, &ln) && lk == LEAF_H;
		say_note(&v->ed, "%s", any ? "every ticked block is in this condition already" : "no block is ticked: tick one in the Blocks tab");
	}
	return c->n > 0;
}
