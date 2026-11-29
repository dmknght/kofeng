#define _GNU_SOURCE
#include "kv_decl_private.h"

/* The draft panel's matcher rows: a search matcher's list row and a block matcher's one-block row. */

/* Defined below; a row registers its own callback before the callback is written. */
static void hit_row_addmatcher(struct view *v, uint32_t arg);
static void hit_row_matcher2(struct view *v, uint32_t g);
static int draw_block_matcher(struct out *o, struct view *v, uint32_t g, int r);
static int draw_str_matcher(struct out *o, struct view *v, uint32_t g, int r);


/* [+ Matcher] - a new string matcher, Find any over nothing yet: its strings come from its own row (the id, or [+]). The kind
 * menu that came first (find_str, find_at) went with find_at (owner, 2026-11-25: the offset is a property of the matcher). */
static void hit_row_addmatcher(struct view *v, uint32_t arg)
{
	(void)arg;
	if (g_mx < v->n_c0 || g_mx > v->n_c1)
		return;
	if (v->ed.dr.n_grp >= MAX_GROUP) {
		say_err(&v->ed, "No room for another matcher");
		return;
	}
	grp_add(&v->ed);
}

void hit_row_matcher(struct view *v, uint32_t g)
{
	v->ed.dr.cur_grp = g;
	v->ed.dr.warn[0] = 0;
	if (v->ed.dr.grp[g].kind == GRP_KIND_SIM) {
		/*
		 * A BLOCK MATCHER'S ROW has the threshold and the comment and
		 * nothing else to press: no kind to turn it into, no [x] - the
		 * block's tick made it and the tick takes it away. The
		 * threshold registered its own span as it was drawn, so it is
		 * answered there and not here.
		 */
		if (v->grp_nt[g][0] > 0 && g_mx >= v->grp_nt[g][0] &&
		    g_mx <= v->grp_nt[g][1])
			v->edit = 300 + (int)g;
	} else if (g_mx >= g_cols - 4)
		grp_remove(&v->ed, g);
	else if (hit_matcher_strings(v, g))
		;                               /* [+] or a string id: answered there */
	else if (v->grp_rl[g][0] >= 0 && g_mx >= v->grp_rl[g][0] && g_mx <= v->grp_rl[g][1])
		/* THE MATCHER'S ID picks a string it has not taken (owner, 2026-11-25: "click matcher -> chọn string chưa được
		 * chọn"), the list [+] opens. */
		ch_open(v, CH_MARKER, g, g_my, g_mx);
	else if (g_mx >= v->grp_rg[g][0] && g_mx <= v->grp_rg[g][1])
		ch_open(v, CH_RANGE, g, g_my, g_mx);
	else if (v->grp_nt[g][0] > 0 &&
		 g_mx >= v->grp_nt[g][0] &&
		 g_mx <= v->grp_nt[g][1])
		v->edit = 300 + (int)g;
}

/* A STRING MATCHER'S SECOND ROW: the mode, the threshold of Find at least, [+ Offset], and the offset's anchor, sign and step.
 * Its own callback, because the spans of the two rows are columns and the rows share them. */
static void hit_row_matcher2(struct view *v, uint32_t g)
{
	v->ed.dr.cur_grp = g;
	v->ed.dr.warn[0] = 0;
	if (v->grp_md[g][0] >= 0 && g_mx >= v->grp_md[g][0] && g_mx <= v->grp_md[g][1])
		ch_open(v, CH_GRP_MODE, g, g_my, g_mx);
	else if (v->grp_th[g][0] > 0 && g_mx >= v->grp_th[g][0] && g_mx <= v->grp_th[g][1])
		ch_open(v, CH_THRESH, g, g_my, g_mx);
	else if (v->grp_ob[g][0] >= 0 && g_mx >= v->grp_ob[g][0] && g_mx <= v->grp_ob[g][1])
		grp_offset_on(&v->ed, g);
	else if (v->grp_fa[g][0] >= 0 && g_mx >= v->grp_fa[g][0] && g_mx <= v->grp_fa[g][1])
		/* "Find at" / "Find in range": the menu that switches between them and takes the offset away. */
		ch_open(v, CH_FIND_AT, g, g_my, g_mx);
	else if (v->grp_an[g][0] >= 0 && g_mx >= v->grp_an[g][0] && g_mx <= v->grp_an[g][1])
		/* The start point: the anchors and nothing else (owner, 2026-11-25). */
		ch_open(v, CH_ATOFF, g, g_my, g_mx);
	else if (v->grp_sg[g][0] >= 0 && g_mx >= v->grp_sg[g][0] &&
		 g_mx <= v->grp_sg[g][1]) {
		/*
		 * THE OTHER WAY, AND THE NUMBER IS NOW THE AUTHOR'S.
		 *
		 * Flipping the sign names a different byte, so whatever the
		 * engine had located is no longer what this holds - see
		 * group.at_auto, which is what stops a later anchor change
		 * from converting a step somebody chose.
		 */
		struct group *q = &v->ed.dr.grp[g];

		q->at_off = -q->at_off;
		q->at_auto = 0;
		grp_at_fix_sign(q);
	} else if (v->grp_of[g][0] >= 0 && g_mx >= v->grp_of[g][0] &&
		   g_mx <= v->grp_of[g][1]) {
		at_off_edit_open(v, g);
	} else if (v->grp_sg2[g][0] >= 0 && g_mx >= v->grp_sg2[g][0] && g_mx <= v->grp_sg2[g][1]) {
		/* The end of the range the other way: the number is the author's now (group.at_auto). */
		struct group *q = &v->ed.dr.grp[g];

		q->at_end = -q->at_end;
		q->at_auto = 0;
		grp_at_fix_sign(q);
	} else if (v->grp_of2[g][0] >= 0 && g_mx >= v->grp_of2[g][0] && g_mx <= v->grp_of2[g][1]) {
		at_end_edit_open(v, g);
	}
}

/*
 * A BLOCK MATCHER IS TWO ROWS: the block's function's name and hash, and the
 * threshold it must reach, with the comment box every matcher has; and the
 * unit's Type and Tag on a row of their own under it.
 *
 * The hash is bare, what a person compares against the block table; the name is
 * the block's own `sym`, the field the blocks table prints (the engine's
 * kof_func_name). The matcher holds nothing else - ticking
 * the block made it and unticking drops it, so there is no [x], no kind and no
 * list of items to add to. An older rule's matcher may name several blocks; the
 * first is shown and "+N" says how many more.
 */
static int draw_block_matcher(struct out *o, struct view *v, uint32_t g, int r)
{
	const struct group *q = &v->ed.dr.grp[g];
	uint32_t blk = q->n_sim ? q->sim[0].blk : v->ed.dr.n_blk;
	int y, c0;

	grp_spans_off(v, g);
	if (!PR_VIS(r))
		goto unit_row;
	y = PR(r);
	/* No word: find_sim is the only kind of the Blocks tab. Name first, then the hash. */
	ghead_lead(o, v, y, g, "");
	if (blk < v->ed.dr.n_blk && v->ed.dr.blk[blk].sym[0])
		out_fmt(o, A_DIM "%.*s: " A_OFF, (int)MTN_SYM_COL,
			v->ed.dr.blk[blk].sym);
	{
		/* The block's hash with its kind, the table's one spelling (kgenome_mutation_sig_text). */
		char ht[16];

		(void)kgenome_mutation_sig_text(blk < v->ed.dr.n_blk ? v->ed.dr.blk[blk].sig : (uint32_t)KGENOME_MUTATION_SIG_WINDOWS,
						blk < v->ed.dr.n_blk ? v->ed.dr.blk[blk].id : 0u, ht, sizeof ht);
		out_fmt(o, "%s%s" A_OFF, A_ID, ht);
	}
	if (q->n_sim > 1u)
		out_fmt(o, A_DIM " +%u" A_OFF, q->n_sim - 1u);
	out_str(o, A_DIM "   Threshold: " A_OFF);
	v->grp_th[g][0] = 1 + (int)o->col_hint;
	out_fmt(o, "%s>= [", v->edit == ED_GRP_PCT + (int)g ? A_SEL : A_ID);
	c0 = (int)o->col_hint - 1;
	if (v->edit == ED_GRP_PCT + (int)g)
		field_draw(o, v->grp_pct_buf, v->caret, &v->grp_pct_off, 3, 1,
			   "");
	else
		out_fmt(o, "%3u", q->pct);
	out_str(o, "]" A_OFF A_DIM "%" A_OFF);
	v->grp_th[g][1] = (int)o->col_hint;
	draw_grp_note(o, v, g);
	/* After the row, so it wins where they overlap - see hit_at. */
	hit_add(v, y, c0, v->grp_th[g][1],   /* not past the comment box */
		hit_grp_pct, g);
unit_row:
	/* A block matcher no condition names IS a diagnose unit: its own Type and Tag, under the row. */
	r++;
	if (PR_VIS(r)) {
		row_start(o, PR(r), 1);
		/* Not hit_row_matcher: its comment-box span is a column range of the first row. */
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_none, 0);
		out_fmt(o, "%7s", "");
		/* Not when a condition names it: it is that condition's leaf then, and the condition's Type and Tag are the file's
		 * (draft_units). The row stays, empty, so the rows of the table do not move as a condition names it or lets it go. */
		if (draft_unit_find(&v->ed, 1, g) >= 0)
			unit_cells(o, v, PR(r), 1, g);
	}
	return r + 1;
}

/* One step of an offset or a range: the box while it is being typed (editor code `ed`), else 0x<magnitude>. */
static void draw_at_step(struct out *o, struct view *v, int ed, int64_t step, char *mag, size_t cap)
{
	if (v->edit == ed) {
		/* As wide as what is in it, and one cell more to type into. */
		int room = (int)strlen(v->at_buf) + 1;

		if (room < 5)
			room = 5;
		out_str(o, A_SEL);
		field_draw(o, v->at_buf, v->caret, &v->at_buf_off, room, 1, "0x...");
		out_str(o, A_OFF);
	} else {
		snprintf(mag, cap, "0x%llx", grp_at_mag(step));
		out_fmt(o, "%s%s" A_OFF, A_LOC, mag);
	}
}

/*
 * A STRING MATCHER: two rows (owner, 2026-11-25).
 *
 *   1.  Region: <its region>  <string ids> [+]   [comment]                  [x]
 *       Find any   [+ Offset]
 *
 * The first row is what it searches and for what: the id picks a string it has not taken and [+] does the same, a string's
 * id takes it back out, the region is the range it searches ("region thì có thay đổi gì đâu? chỉ là thay đổi vị trí hiển
 * thị"). The second row is how: the mode (Find any, Find all, or "Find at least: N", the words the mode and the number its own menu) and
 * the offset - [+ Offset] while there is none, and once there is one "Find at: <anchor> <sign> <step>", "Find at" opening
 * the menu that takes it away and the anchor the anchors. Without an offset the matcher searches its region; with one each string is compared at
 * it and the mode combines the answers (form_at_many).
 */
/*
 * DESIGN UNDER DISCUSSION (owner 2026-11-29), not built: (1) the matcher's "[+]" that adds a string becomes "[+ Pattern]"
 * (the tab's and the Add menu's word); (2) the Patterns tab's separate "Region" row (draw_decl_ranges, kv_decl_opts.c) is
 * retired: the region is shown on the matcher row, one place, and a range no matcher uses is dropped when the draft is saved;
 * (3) pressing the matcher's Region cell opens the existing range menu (CH_RANGE2 / CH_RANGE_ADD: extend with a region, drop,
 * remove), moved here from that row. OPEN (owner): a range several matchers share, edited from one matcher - split it for that
 * matcher (coordinator's default) or change it for all of them.
 */
static int draw_str_matcher(struct out *o, struct view *v, uint32_t g, int r)
{
	const struct group *q = &v->ed.dr.grp[g];
	uint32_t i;

	grp_spans_off(v, g);
	if (PR_VIS(r)) {
		char nm[40], lead[16];
		int y = PR(r);
		struct grp_list L;

		row_start(o, y, 1);
		/* THE WHOLE ROW FIRST, so every control registered after it wins where they overlap - see hit_at. */
		hit_add(v, y, 0, g_cols - 1, hit_row_matcher, g);
		/* The matcher by its leaf name (M1), the word a condition writes (kofeditor_leaf_name). */
		lead[0] = lead[1] = ' ';
		kofeditor_leaf_name(LEAF_M, grp_loc(&v->ed, g), lead + 2, sizeof lead - 2u);
		v->grp_rl[g][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF, g == v->ed.dr.cur_grp ? A_SEL : A_DIM, lead);
		v->grp_rl[g][1] = (int)o->col_hint;
		out_fmt(o, "%*s", 6 - (int)strlen(lead) > 0 ? 6 - (int)strlen(lead) : 1, "");
		if (grp_has_range(&v->ed, g) || grp_is_at(q))
			rng_name_of(cur_obj(v)->fmt, grp_mask(&v->ed, g), nm, sizeof nm);
		else
			snprintf(nm, sizeof nm, "-");
		out_str(o, A_DIM "Region: " A_OFF);
		v->grp_rg[g][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF, A_LOC, nm);
		v->grp_rg[g][1] = (int)o->col_hint;
		out_str(o, "  ");
		/* The strings, by the number the strings table shows (s1 is row 1), then [+]. */
		L.o = o; L.v = v; L.y = y; L.g = g;
		L.span = v->grp_it[g];
		L.cap = v->grp_it[g] ? v->cap_str_col : 0u;
		L.n = 0;
		for (i = 0; i < L.cap; i++)
			L.span[i][0] = L.span[i][1] = -1;
		for (i = 0; i < v->ed.dr.n_decl; i++) {
			char num[11];

			if (!(v->ed.dr.decl[i].grp & (1u << g)))
				continue;
			snprintf(num, sizeof num, "%u", i + 1u);
			glist_item(&L, num);
		}
		v->p_c0[g][0] = v->p_c0[g][1] = -1;
		if (decl_free(&v->ed)) {
			out_str(o, " ");
			v->p_c0[g][0] = 1 + (int)o->col_hint;
			out_str(o, A_ID "[+]" A_OFF);
			v->p_c0[g][1] = (int)o->col_hint;
		}
		draw_grp_note(o, v, g);
		out_at(o, y, g_cols - 4);
		out_str(o, A_BAD "[x]" A_OFF);
	} else {
		glist_gone(v, g);
	}
	r++;

	if (!PR_VIS(r))
		return r + 1;
	{
		int y = PR(r);

		row_start(o, y, 1);
		hit_add(v, y, 0, g_cols - 1, hit_row_matcher2, g);
		out_fmt(o, "%8s", "");
		v->grp_md[g][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF, A_ID, grp_mode_word(q->rule));
		v->grp_md[g][1] = (int)o->col_hint;
		if (q->rule == 2) {
			/* ONE CONTROL, "Find at least: N" (owner, 2026-11-25: "Hoặc kiểu Find at least: 1"): the words open the mode
			 * menu, the number the 1..count menu. */
			out_str(o, A_ID ":" A_OFF " ");
			v->grp_th[g][0] = 1 + (int)o->col_hint;
			out_fmt(o, "%s%u" A_OFF, A_ID, grp_thresh_eff(&v->ed, g));
			v->grp_th[g][1] = (int)o->col_hint;
		}
		out_str(o, "   ");
		if (!grp_is_at(q)) {
			v->grp_ob[g][0] = 1 + (int)o->col_hint;
			out_str(o, A_ID "[+ Offset]" A_OFF);
			v->grp_ob[g][1] = (int)o->col_hint;
		} else {
			/*
			 * THE LABEL AND THREE PARTS, EACH ITS OWN CONTROL - see view.grp_sg: "Find at" (its menu takes the offset
			 * away; owner, 2026-11-25: "remove offset chuyển qua click vào find at"), the anchor (its menu: the anchors
			 * alone), the sign, and the step (typed). Spelled with the same helpers everywhere, so the row and
			 * the preview cannot disagree.
			 */
			char mag[24];
			int freesign = grp_at_sign_free(q->at_anchor);

			v->grp_fa[g][0] = 1 + (int)o->col_hint;
			out_str(o, A_ID);
			out_str(o, q->at_range ? "Find in range" : "Find at");
			out_str(o, A_OFF);
			v->grp_fa[g][1] = (int)o->col_hint;
			out_str(o, A_DIM ": " A_OFF);
			v->grp_an[g][0] = 1 + (int)o->col_hint;
			out_fmt(o, "%s%s" A_OFF, A_LOC, kof_anchor_word(q->at_anchor));
			v->grp_an[g][1] = (int)o->col_hint;
			out_str(o, " ");
			if (!q->at_range) {
				v->grp_sg[g][0] = 1 + (int)o->col_hint;
				/* Dim where it cannot be pressed: this is fixed, not chosen. */
				out_fmt(o, "%s%c" A_OFF, freesign ? A_ID : A_DIM, grp_at_sign(q->at_off));
				v->grp_sg[g][1] = (int)o->col_hint;
				if (!freesign)
					v->grp_sg[g][0] = v->grp_sg[g][1] = -1;
				out_str(o, " ");
				v->grp_of[g][0] = 1 + (int)o->col_hint;
				draw_at_step(o, v, ED_AT_OFF + (int)g, q->at_off, mag, sizeof mag);
				v->grp_of[g][1] = (int)o->col_hint;
			} else {
				/* "Find in range: <anchor> <sign>0x<start>, <sign>0x<end>": two steps from the one anchor, each with its sign. */
				v->grp_sg[g][0] = 1 + (int)o->col_hint;
				out_fmt(o, "%s%c" A_OFF, freesign ? A_ID : A_DIM, grp_at_sign(q->at_off));
				v->grp_sg[g][1] = (int)o->col_hint;
				if (!freesign)
					v->grp_sg[g][0] = v->grp_sg[g][1] = -1;
				v->grp_of[g][0] = 1 + (int)o->col_hint;
				draw_at_step(o, v, ED_AT_OFF + (int)g, q->at_off, mag, sizeof mag);
				v->grp_of[g][1] = (int)o->col_hint;
				out_str(o, A_DIM ", " A_OFF);
				v->grp_sg2[g][0] = 1 + (int)o->col_hint;
				out_fmt(o, "%s%c" A_OFF, freesign ? A_ID : A_DIM, grp_at_sign(q->at_end));
				v->grp_sg2[g][1] = (int)o->col_hint;
				if (!freesign)
					v->grp_sg2[g][0] = v->grp_sg2[g][1] = -1;
				v->grp_of2[g][0] = 1 + (int)o->col_hint;
				draw_at_step(o, v, ED_AT_END + (int)g, q->at_end, mag, sizeof mag);
				v->grp_of2[g][1] = (int)o->col_hint;
			}
		}
	}
	return r + 1;
}

/*
 * draw_decl_matchers - the matchers of the open tab, one call each.
 *
 * One section of the draft panel. `r` is the panel's running row number and it
 * is passed in and handed back rather than shared.
 *
 * THE LIST IS ONE AND EACH TAB NUMBERS ITS OWN KIND OF IT FROM 1 (grp_loc), so
 * the Blocks tab opens at 1 whatever Patterns holds, and a tab switch renumbers
 * nothing. Patterns lists the string matchers, which its conditions name;
 * Blocks lists the find_sim that ticking a block made, and each IS a unit.
 */
int draw_decl_matchers(struct out *o, struct view *v, int r)
{
	uint32_t g;

	/* A matcher's marker list records one span per marker it names; the columns are sized to the strings table (a refusal is said by the call). */
	(void)decl_cols_reserve(v, v->ed.dr.n_decl);
	if (PR_VIS(r)) {
		sec_bar(o, v, PR(r), " Matchers");
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_none, 0);
	}
	r++;

	v->row_grp = PR(r);
	for (g = 0; g < v->ed.dr.n_grp; g++) {
		if (grp_tab(&v->ed, g) != v->ed.dr.tab)
			grp_spans_off(v, g);
		else if (v->ed.dr.grp[g].kind == GRP_KIND_SIM)
			r = draw_block_matcher(o, v, g, r);
		else
			r = draw_str_matcher(o, v, g, r);
	}

	/*
	 * AND THE BUTTON THAT ADDS ONE, AT THE FOOT OF THEM, on the Patterns
	 * tab only: a block matcher is made by ticking the block, so the Blocks
	 * tab has nothing to add by hand. At the foot it is beside the last
	 * thing added, which is where the reader is already looking.
	 */
	if (v->ed.dr.tab == DT_PATTERNS) {
		if (PR_VIS(r)) {
			row_start(o, PR(r), 1);
			v->n_c0 = 2;
			out_fmt(o, " " A_ID "[+ Matcher]" A_OFF);
			v->n_c1 = (int)o->col_hint;
			hit_add(v, PR(r), 0, g_cols - 1, hit_row_addmatcher, 0);
		}
		r++;
	}
	return r;
}
