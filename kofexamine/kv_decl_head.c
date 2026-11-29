#define _GNU_SOURCE
#include "kv_decl_private.h"

/* The header row of the draft panel (Save and Discard), and the verdict of a unit: the family and the variant every condition and every
 * block matcher that is a unit chooses from the Pathogens catalog (owner, 2026-11-27: "thay Type và Tag bằng Chọn Family và variant từ
 * menu. Bỏ cái global family và variant và comment trước gate"). */

/* Defined below; a row registers its own callback before the callback is written. */
static void hit_head_gen(struct view *v, uint32_t arg);
static void hit_head_discard(struct view *v, uint32_t arg);
static int head_btn_x(const struct view *v);

/* THE VERDICT FIELDS OF UNIT `unit` (a condition's index, or a block matcher's with CH_UNIT_GRP): its family, variant and tag, and the
 * comment a condition has (NULL for a matcher, whose comment is its own). 0 when it is no unit of the draft. */
int unit_fields(struct view *v, uint32_t unit, char **fam, char **var, char **tag, char **note)
{
	uint32_t i = unit & 0xffffu;

	if (unit & CH_UNIT_GRP) {
		if (i >= v->ed.dr.n_grp)
			return 0;
		*fam = v->ed.dr.grp[i].family;
		*var = v->ed.dr.grp[i].variant;
		*tag = v->ed.dr.grp[i].tag;
		*note = NULL;
		return 1;
	}
	if (i >= v->ed.dr.n_cnd)
		return 0;
	*fam = v->ed.dr.cnd[i].family;
	*var = v->ed.dr.cnd[i].variant;
	*tag = v->ed.dr.cnd[i].tag;
	*note = v->ed.dr.cnd[i].note;
	return 1;
}

/* The variant's own comment is the condition's comment, unless the author already wrote one. */
static void note_from_variant(struct view *v, char *note, uint32_t var)
{
	if (note && v->fam && var < v->fam->cat.n_var && !note[0])
		snprintf(note, sizeof v->ed.dr.cnd[0].note, "%s", v->fam->cat.var[var].comment);
}

/* A family was chosen for a unit: another one clears its variant, a family with exactly one variant selects it. */
void unit_pick_family(struct view *v, uint32_t unit, uint32_t fam)
{
	int created;
	struct kv_fam_ui *u = fam_ensure(v, &created);
	uint32_t i, n = 0, one = 0;
	char *f, *var, *tag, *note;

	if (!u || fam >= u->cat.n_fam || !unit_fields(v, unit, &f, &var, &tag, &note))
		return;
	if (strcmp(f, u->cat.fam[fam].name)) {
		snprintf(f, sizeof v->ed.dr.cnd[0].family, "%s", u->cat.fam[fam].name);
		var[0] = 0;
	}
	for (i = 0; i < u->cat.n_var; i++)
		if (u->cat.var[i].family == fam) {
			n++;
			one = i;
		}
	if (n == 1u) {
		snprintf(var, sizeof v->ed.dr.cnd[0].variant, "%s", u->cat.var[one].name);
		note_from_variant(v, note, one);
	}
}

void unit_pick_variant(struct view *v, uint32_t unit, uint32_t var)
{
	char *f, *vr, *tag, *note;

	if (!v->fam || var >= v->fam->cat.n_var || !unit_fields(v, unit, &f, &vr, &tag, &note))
		return;
	snprintf(vr, sizeof v->ed.dr.cnd[0].variant, "%s", v->fam->cat.var[var].name);
	note_from_variant(v, note, var);
}

/* A unit's variant as its cell shows it: its letters ("A"), or the whole name when the catalog no longer has it. */
void unit_variant_text(const struct view *v, const char *variant, char *out, size_t cap)
{
	int32_t i = v->fam ? kv_fam_find_variant(&v->fam->cat, variant) : -1;

	if (i >= 0 && kof_famcat_letter_text(v->fam->cat.var[i].letter, out, (uint32_t)cap))
		return;
	snprintf(out, cap, "%s", variant);
}

/* A variant the catalog does not have (renamed or deleted in Manage > Pathogens, or no catalog to ask): its cell is drawn in red. */
int unit_variant_gone(const struct view *v, const char *variant)
{
	return variant[0] && (!v->fam || kv_fam_find_variant(&v->fam->cat, variant) < 0);
}

/*
 * GENERATE WRITES THE OUTPUT: one diagnose source per unit into <bases>/diagnoses
 * (draft_generate, which owns every rule: a family, a variant (its type) and a tag on every
 * unit, no file replaced). The outcome - "Wrote N file(s)" or the reason it
 * refused - is the note. The button asks nothing of its own: no unit is draft_generate's to answer.
 */

static void hit_head_gen(struct view *v, uint32_t arg)
{
	char dir[300], msg[400];
	int rc;

	(void)arg;
	snprintf(dir, sizeof dir, "%s/diagnoses", v->basedir[0] ? v->basedir : "bases");
	draft_set_tree_dir(&v->ed, dir);
	rc = draft_generate(&v->ed, dir, msg, sizeof msg);
	if (rc < 0) {
		say_err(&v->ed, "%s", msg);
		return;
	}
	draft_mark_saved(&v->ed);
	say_note(&v->ed, "%s", msg);
}

static void hit_head_discard(struct view *v, uint32_t arg)
{
	(void)arg;
	/* No confirmation. The panel is a draft, not a document: what it holds
	 * was typed a moment ago, and a dialog between the button and the blank
	 * sheet is a step in the way of the thing the button is for. */
	if (v->ed.dr.n_decl || v->ed.dr.n_cnd) {
		draft_reset(&v->ed);
		v->prow_home = 1;
	}
}

/*
 * The column the Generate block starts at - see the marks above.
 *
 * One function because two places need the same number: the block draws itself
 * there, and the comment box measures the gap up to it. Two copies of this
 * arithmetic is how the comment came to overlap the buttons in the first place.
 */
static int head_btn_x(const struct view *v)
{
	int x = g_cols - NEW_BTN_W - GEN_BTN_W - HEAD_RMARGIN;

	(void)v;

	return x < 2 ? 2 : x;
}

void draw_decl_head(struct out *o, struct view *v)
{
	int top = decl_top();
	int c;

	/* The row holds Save and Discard only: the family, the variant and the comment it had are each condition's now (owner, 2026-11-27). */
	row_start(o, top, 1);
	{
		/*
		 * ANCHORED TO THE RIGHT EDGE, BESIDE DISCARD.
		 *
		 * Drawn with out_at rather than after whatever the comment box
		 * left behind, which is what let a long note push it off the
		 * row. Always the colour of an enabled button, lit while the
		 * list is shown.
		 *
		 * What is wrong or missing with a draft is the status line's: a
		 * running commentary beside the button pushed the controls
		 * sideways as it changed length.
		 */
		c = head_btn_x(v);
		out_at(o, top, c);
		out_fmt(o, "%s[ Save ]" A_OFF, "\033[42;30m");
		v->g_c0 = c; v->g_c1 = c + GEN_BTN_W - 1;
		hit_add(v, top, v->g_c0, v->g_c1, hit_head_gen, 0);
	}
	/*
	 * THROW THE DRAFT AWAY, at the far right of the row.
	 *
	 * A draft with markers declared on one object has no use on the next,
	 * and there is no way back to an empty panel short of leaving the
	 * program: the next thing somebody wants is a blank sheet.
	 *
	 * At the far end rather than beside Generate: green is what that button
	 * wears, this one throws the panel away, and a discard next to the
	 * button that makes something is how a misclick happens.
	 */
	out_at(o, decl_top(), g_cols - NEW_BTN_W + 1 - HEAD_RMARGIN);
	v->nw_c0 = g_cols - NEW_BTN_W + 1 - HEAD_RMARGIN;
	out_fmt(o, " %s[ Discard ]" A_OFF,
		v->ed.dr.n_decl || v->ed.dr.n_cnd ? A_ID : "\033[47;90m");
	/* Where it actually ends, not where the row does - the column past it
	 * belongs to the border and a click there is not a click on this. */
	v->nw_c1 = g_cols - HEAD_RMARGIN;
	hit_add(v, decl_top(), v->nw_c0, v->nw_c1, hit_head_discard, 0);
}
