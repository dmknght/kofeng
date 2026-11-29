#define _GNU_SOURCE
#include "kv_decl_private.h"
#include "../libkofeng/detectors/linkage/kofmeta.h"

/*
 * THE METADATA TABLE (owner, 2026-11-29: "tạo 1 bảng Metadata trước Patterns"; "metadata chỉ nên là leaf condition"; "toán tử không để
 * trong []. Tham khảo cách trình bày của condition").
 *
 * One row per leaf, F1, F2...: `F1  ID: 1  segment.type is PT_LOAD   [comment...]   [x]` - the leaf's OBJECT ID where its attribute takes
 * one (metaid: "segment hay section là clickable"), the composed `group.attribute` (draft_mclause_parts, the one composer the condition
 * list prints with too), then the OPERATOR and the VALUE as plain words, each pressed to change it, as a Gate option row draws its operator
 * and its number: the ID opens its menu (CH_MID: any, the group's IDs, New ID while the group has fewer IDs than the open file has objects,
 * Delete ID n), the operator opens the one operator list (CH_OP) when there is another to pick (a number's, flags' all of / any of; is and
 * a single flag's has are plain words), a list value opens the values to tick (CH_MVAL), a number goes straight into the number editor
 * (ED_MBVAL, the shared text field with the value selected; owner: "number sử dụng lại API viết số"). The comment is the comment box every
 * row has (draw_note_box, ED_MBNOTE). [x] removes the leaf. [+ Metadata] at the foot opens the add menu (the group, then its attributes:
 * kv_chooser_meta.inc). What is listed and its words are the engine's (kof_meta_*). No key does any of it (CLAUDE.md, UI).
 */

/* The value of leaf bi into the number editor, as a person reads it (an entropy 7.25), selected so the first key replaces it. */
static void meta_edit_number(struct view *v, uint32_t bi)
{
	(void)kof_meta_num_text(v->ed.dr.mb[bi].cl.attr, v->ed.dr.mb[bi].cl.num, v->num, sizeof v->num);
	field_open_selected(v, ED_MBVAL + (int)bi, v->num);
}

static int in_span(const int sp[2])
{
	return sp[0] > 0 && g_mx >= sp[0] && g_mx <= sp[1];
}

/* A leaf's row, by the mouse: [x] removes it, the ID opens its menu, the operator its list, the value its list or the number editor, the
 * comment box takes the caret. */
static void hit_row_meta(struct view *v, uint32_t bi)
{
	const struct kof_meta_attr *a;

	if (bi >= v->ed.dr.n_mb)
		return;
	if (g_mx >= g_cols - 4) {
		draft_fleaf_remove(&v->ed, bi);
		return;
	}
	if (in_span(v->mb_id[bi])) {
		ch_open(v, CH_MID, bi, g_my, g_mx);
		return;
	}
	if (in_span(v->mb_op[bi])) {
		ch_open(v, CH_OP, CH_PAIR(CH_OP_LEAF, bi), g_my, g_mx);
		return;
	}
	if (in_span(v->mb_nt[bi])) {
		v->edit = ED_MBNOTE + (int)bi;
		return;
	}
	if (in_span(v->mb_val[bi]) && (a = kof_meta_attr(v->ed.dr.mb[bi].cl.attr)) != NULL) {
		if (a->type == KOF_MT_NUM)
			meta_edit_number(v, bi);
		else
			ch_open(v, CH_MVAL, bi, g_my, g_mx);
	}
}

/* [+ Metadata], the table's add button at its foot (the panel's rule for an add button): the add menu, for a new leaf. */
static void hit_meta_add(struct view *v, uint32_t arg)
{
	(void)arg;
	v->mpend_group = 0;
	ch_open(v, CH_MGROUP, 0, g_my, g_mx);
}

static void meta_spans_clear(struct view *v, uint32_t bi)
{
	v->mb_id[bi][0] = v->mb_id[bi][1] = v->mb_op[bi][0] = v->mb_op[bi][1] = -1;
	v->mb_val[bi][0] = v->mb_val[bi][1] = v->mb_nt[bi][0] = v->mb_nt[bi][1] = -1;
}

/* One leaf's row: "F1  ID: 1  segment.type is PT_LOAD   [comment...]   [x]", the ID, the operator, the value and the comment each a span. */
static void draw_meta_row(struct out *o, struct view *v, int y, uint32_t bi)
{
	struct mblock *b = &v->ed.dr.mb[bi];
	const char *on = "?";
	char name[24], head[96], val[400], id[16];
	int room;

	meta_spans_clear(v, bi);
	kofeditor_leaf_name(LEAF_F, bi + 1u, name, sizeof name);
	out_fmt(o, "  %s%-5s" A_OFF, A_ID, name);
	/* the object ID, only where the attribute takes one (owner: "ID: 1 (hoặc any hoặc gì đó) segment.count == ... ID any được luôn") */
	draft_mblock_id_text(&v->ed, bi, id, sizeof id);
	if (id[0]) {
		v->mb_id[bi][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF, A_ID, id);
		v->mb_id[bi][1] = (int)o->col_hint;
		out_str(o, "  ");
	}
	(void)draft_mclause_parts(b, head, sizeof head, &on, val, sizeof val);
	out_fmt(o, "%s%s" A_OFF " ", A_DIM, head);
	if (draft_mclause_op_choosable(&b->cl)) {
		v->mb_op[bi][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF, A_ID, on);
		v->mb_op[bi][1] = (int)o->col_hint;
	} else {
		out_str(o, on);
	}
	out_str(o, " ");
	v->mb_val[bi][0] = 1 + (int)o->col_hint;
	if (v->edit == ED_MBVAL + (int)bi) {
		out_str(o, A_SEL);
		field_draw(o, v->num, v->caret, &v->num_off, 18, 1, "");
		out_str(o, A_OFF);
	} else {
		out_fmt(o, "%s%s" A_OFF, A_ID, val);
	}
	v->mb_val[bi][1] = (int)o->col_hint;
	/* THE COMMENT, the box every row has (owner 2026-11-29: "ô comment thì ghi chú cạnh leaf"), up to the [x] */
	room = g_cols - 6 - (int)o->col_hint - 3;
	if (room > NOTE_W)
		room = NOTE_W;
	if (room >= 8) {
		out_str(o, "   ");
		draw_note_box(o, v, b->note, &b->note_off, ED_MBNOTE + (int)bi, "comment...", room, v->mb_nt[bi]);
	}
	out_at(o, y, g_cols - 4);
	out_str(o, A_BAD "[x]" A_OFF);
}

int draw_decl_meta(struct out *o, struct view *v, int r)
{
	uint32_t i;

	if (PR_VIS(r)) {
		sec_bar(o, v, PR(r), " Metadata");
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_none, 0);
	}
	r++;
	for (i = 0; i < v->ed.dr.n_mb && i < MAX_GROUP; i++) {
		if (PR_VIS(r)) {
			row_start(o, PR(r), 1);
			hit_add(v, PR(r), 0, g_cols - 1, hit_row_meta, i);
			draw_meta_row(o, v, PR(r), i);
		} else {
			meta_spans_clear(v, i);
		}
		r++;
	}
	/* THE BUTTON THAT ADDS A LEAF, AT THE FOOT OF THEM (the panel's rule for an add button). */
	if (PR_VIS(r)) {
		row_start(o, PR(r), 1);
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_none, 0);
		out_str(o, " " A_ID "[+ Metadata]" A_OFF);
		hit_add(v, PR(r), 2, 13, hit_meta_add, 0);
	}
	return r + 1;
}

/* How many rows draw_decl_meta draws (prow_build counts them with this). NO ROW FOR A LEAF BEING BUILT (owner 2026-11-29: "phải chọn
 * submenu thì mới cho ra cái metadata trong bảng"): the table shows a leaf only once the attribute's pick has made it. */
uint32_t decl_meta_rows(const struct view *v)
{
	return 2u + (v->ed.dr.n_mb < MAX_GROUP ? v->ed.dr.n_mb : MAX_GROUP);
}
