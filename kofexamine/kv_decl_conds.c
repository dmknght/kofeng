#define _GNU_SOURCE
#include "kv_decl_private.h"

/* The draft panel's Conditions table - each condition's structure, its [+ Add], its sub conditions and its verdict row. A leaf is its
 * token in the chain and nothing else (owner, 2026-11-27); a metadata block (F) is edited in the Metadata table. */

/*
 * ONE LEAF AS A PERSON READS IT, after its name (kofeditor_leaf_name): a matcher as the matchers' own label (grp_label), a fact
 * as its option's word, its comparison when the fact takes one, and its value, the file format as its word and the format's name,
 * an anomaly as its name (draft_gate_text). The lists that offer a leaf and the leaf rows both print this. Words only: what the
 * fact is and what it compares to are the draft's, what holds is the engine's (oc_diag_fact_holds).
 */
void leaf_text(const struct view *v, uint32_t slot, char *out, size_t cap)
{
	char name[24], what[48];
	uint8_t k;
	uint32_t n;

	out[0] = 0;
	if (!kofeditor_leaf_of(&v->ed, slot, &k, &n))
		return;
	if (k == LEAF_M || k == LEAF_H) {
		grp_label(&v->ed, slot, out, cap);
		return;
	}
	kofeditor_leaf_name(k, n, name, sizeof name);
	if (k == LEAF_A) {
		if (!draft_gate_text(&v->ed.dr.aleaf[n - 1u], what, sizeof what))
			what[0] = 0;
		snprintf(out, cap, "%s  %s", name, what);
		return;
	}
	/* a metadata block: its sentence, the table's own spelling (draft_mblock_text) */
	{
		char t[160];

		draft_mblock_text(&v->ed, n - 1u, t, sizeof t);
		snprintf(out, cap, "%s  %s", name, t);
	}
}

/*
 * ONE CONDITION'S FIRST ROW: its label, its structure drawn token by token from its text (owner, 2026-11-27: "Bỏ cái expression gõ
 * tay. Mình hiển thị gần như automatic"), its [+ Add] AT THE INSERTION POINT, its comment and its [x]. A leaf is a span that opens
 * the one leaf menu (Not, Switch, Remove: CH_CMATCH2), a join "and" / "or" a span that turns into the other, a parenthesis is
 * drawn as it is. A sub condition's label is "1.1" (cnd_label); from the second one on, its join to the one before ("or" when new)
 * stands in front of the label and is pressed like any join.
 *
 * TODO(owner): where the insertion point is shown. Default implemented: the [+ Add] button itself is drawn there ("A and ((B [+ Add]))"),
 * so what it adds goes where it stands. Alternative: a caret mark there and the button at the end of the row.
 */
static void draw_cond_row(struct out *o, struct view *v, int y, uint32_t ci)
{
	struct cond *c = &v->ed.dr.cnd[ci];
	const char *p = c->expr;
	size_t ins = cnd_ins_at(c);
	uint32_t m, nj = 0;
	char lab[16];
	int sp = 0;

	for (m = 0; m < LEAF_SLOTS; m++) {
		v->cnd_ids[ci][m][0] = v->cnd_ids[ci][m][1] = -1;
		v->cnd_op[ci][m][0] = v->cnd_op[ci][m][1] = -1;
	}
	v->cnd_mt[ci][0] = v->cnd_mt[ci][1] = -1;
	v->cnd_nt[ci][0] = v->cnd_nt[ci][1] = -1;
	v->cnd_sj[ci][0] = v->cnd_sj[ci][1] = -1;
	cnd_label(&v->ed, ci, lab, sizeof lab);
	out_str(o, " ");
	if (c->parent && !cnd_first_sub(&v->ed, ci)) {
		/* the join to the sibling before it: "1.1 or 1.2" */
		v->cnd_sj[ci][0] = 1 + (int)o->col_hint;
		out_fmt(o, "%s%s" A_OFF " ", c->sjoin ? A_OR : A_AND, c->sjoin ? "or " : "and");
		v->cnd_sj[ci][1] = (int)o->col_hint - 1;
	} else if (c->parent) {
		out_str(o, "    ");
	}
	out_fmt(o, "%s%-6s" A_OFF, ci == v->ed.dr.cur_cnd ? A_SEL : A_DIM, lab);
	out_str(o, A_DIM "Matchers: " A_OFF);
	for (;;) {
		uint8_t k;
		uint32_t num;
		const char *end;

		if ((size_t)(p - c->expr) == ins) {
			/* TODO(owner): the word "[+ Add]" (proposed by the coordinator, the owner approved the design without objecting to it). */
			v->cnd_mt[ci][0] = 1 + (int)o->col_hint + (sp ? 1 : 0);
			out_fmt(o, "%s" A_ID "[+ Add]" A_OFF, sp ? " " : "");
			v->cnd_mt[ci][1] = (int)o->col_hint;
			sp = 1;
		}
		if (!*p)
			break;
		if (*p == ' ') {
			p++;
			continue;
		}
		if (*p == '&' || *p == '|') {
			char was = *p;

			while (*p == was)
				p++;
			if (nj < LEAF_SLOTS)
				v->cnd_op[ci][nj][0] = 2 + (int)o->col_hint;
			out_fmt(o, " %s%s" A_OFF, was == '|' ? A_OR : A_AND, was == '|' ? "or" : "and");
			if (nj < LEAF_SLOTS)
				v->cnd_op[ci][nj][1] = (int)o->col_hint;
			nj++;
			sp = 1;
			continue;
		}
		if (*p == '(') {
			out_fmt(o, "%s(", sp ? " " : "");
			sp = 0;
			p++;
			continue;
		}
		if (*p == ')') {
			out_str(o, ")");
			sp = 1;
			p++;
			continue;
		}
		if (*p == '!') {
			const char *q = p + 1;
			int at;

			while (*q == ' ' || *q == '!')
				q++;
			if (*q == '(') {
				/* a negated group read from an older draft: drawn as it is, not a leaf's "!" */
				out_fmt(o, "%s" A_WARN "!" A_OFF, sp ? " " : "");
				sp = 0;
				p++;
				continue;
			}
			/* The "!" is inside the leaf's click window: it is what the author points at to take it away. */
			at = 1 + (int)o->col_hint + (sp ? 1 : 0);
			out_fmt(o, "%s" A_WARN, sp ? " " : "");
			while (*p == '!' || *p == ' ')
				if (*p++ == '!')
					out_str(o, "!");
			out_str(o, A_OFF);
			if (kofeditor_leaf_parse(p, &k, &num, &end)) {
				uint32_t slot = kofeditor_leaf_slot(&v->ed, k, num);
				char name[24];

				kofeditor_leaf_name(k, num, name, sizeof name);
				out_fmt(o, "%s%s" A_OFF, slot < LEAF_SLOTS ? A_ID : A_BAD, name);
				if (slot < LEAF_SLOTS) {
					v->cnd_ids[ci][slot][0] = at;
					v->cnd_ids[ci][slot][1] = (int)o->col_hint;
				}
				p = end;
			}
			sp = 1;
			continue;
		}
		if (kofeditor_leaf_parse(p, &k, &num, &end)) {
			uint32_t slot = kofeditor_leaf_slot(&v->ed, k, num);
			char name[24];

			kofeditor_leaf_name(k, num, name, sizeof name);
			if (slot < LEAF_SLOTS)
				v->cnd_ids[ci][slot][0] = 1 + (int)o->col_hint + (sp ? 1 : 0);
			/* A name the draft does not have (Save refuses it: cnd_foreign) is drawn in red and opens nothing. */
			out_fmt(o, "%s%s%s" A_OFF, sp ? " " : "", slot < LEAF_SLOTS ? A_ID : A_BAD, name);
			if (slot < LEAF_SLOTS)
				v->cnd_ids[ci][slot][1] = (int)o->col_hint;
			p = end;
			sp = 1;
			continue;
		}
		/* a byte the structure has no token for: shown, so it is seen and Save's refusal can be understood */
		out_fmt(o, A_BAD "%c" A_OFF, *p++);
	}
	/* THE COMMENT, a box of its own beside the button (owner, 2026-11-27: "matcher (+ nút) và [comment]"), typed in edit band 103+ci. */
	if (!c->parent) {
		int room = g_cols - 6 - (int)o->col_hint - 3;

		if (room > NOTE_W)
			room = NOTE_W;
		if (room >= 8) {
			out_str(o, "   ");
			draw_note_box(o, v, c->note, &c->note_off, 103 + (int)ci, "Comment...", room, v->cnd_nt[ci]);
		}
	}
	/* Removing the block belongs beside its name, on its first row (a top-level one goes with its sub conditions). */
	out_at(o, y, g_cols - 4);
	out_str(o, A_BAD "[x]" A_OFF);
}

/*
 * draw_decl_conds - the conditions, each one a block of its own, on every tab (owner, 2026-11-26: "Condition giờ phải là global
 * panel chứ không chỉ gắn liền với lại string").
 *
 * One section of the draft panel. A top-level condition is independent: its row (draw_cond_row), its sub conditions' rows under it
 * (1.1, 1.2, 1.1.1: cnd_label), then its verdict row - family, variant, tag (unit_cells) - and one file. Nothing joins one top-level condition to the next
 * - several files are the "or" between them. `r` is the panel's running row number and it is passed in and handed back rather than
 * shared.
 */
int draw_decl_conds(struct out *o, struct view *v, int r)
{
	uint32_t g;

	/* The bar carries its title only, as " Matchers" and " Gate" do. */
	if (PR_VIS(r)) {
		sec_bar(o, v, PR(r), " Conditions");
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_none, 0);
	}
	r++;
	v->row_cnd = PR(r);
	for (g = 0; g < v->n_cseq; g++) {
		uint32_t ci = v->cseq_idx[g];

		if (!PR_VIS(r)) {
			if (v->cseq_kind[g] == CS_MATCH) {
				uint32_t m;

				for (m = 0; m < LEAF_SLOTS; m++)
					v->cnd_ids[ci][m][0] = v->cnd_op[ci][m][0] = -1;
				v->cnd_mt[ci][0] = v->cnd_nt[ci][0] = v->cnd_sj[ci][0] = -1;
			}
			r++;
			continue;
		}
		row_start(o, PR(r), 1);
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_cond, g);
		if (v->cseq_kind[g] == CS_COND) {
			/* THE VERDICT: family, variant and tag, each chosen from a list and never typed (the same cells as a block matcher's row). */
			out_fmt(o, "%7s", "");
			unit_cells(o, v, PR(r), 0, ci);
		} else {
			draw_cond_row(o, v, PR(r), ci);
		}
		r++;
	}

	/*
	 * AND THE BUTTON THAT ADDS A CONDITION, at the foot of them all - the
	 * same move the matchers just made, and for the same reason. It makes
	 * an independent block. Always live: a condition's own [+ Add] is what makes its leaves, so a draft starts with this press.
	 */
	if (PR_VIS(r)) {
		row_start(o, PR(r), 1);
		v->a_c0 = 2;
		out_str(o, " " A_ID "[+ Condition]" A_OFF);
		v->a_c1 = (int)o->col_hint;
		v->b_c0 = v->b_c1 = -1;
		hit_add(v, PR(r), 0, g_cols - 1, hit_row_addcond, 0);
	}
	r++;
	return r;
}
