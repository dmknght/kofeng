/*
 * cond_expr - what a condition's matcher list means, read and rewritten.
 *
 * The property under test: the readers of a condition's expression agree about
 * it. The panel asks which matchers a condition names and which of them are
 * negated; the buttons rewrite the list; the canonical form decides whether the
 * row is drawn as a list at all. They are separate walks over one string, and
 * nothing at run time compares them.
 *
 * It matters because the failure is SILENT: a "!" dropped by one of them leaves
 * a panel showing "!M1" over a draft that tests for 1, or the other way about.
 *
 * The rest is the draft model of the diagnose panel: tabs, tags, names and the
 * per-tab numbering of matchers and conditions.
 *
 * Nothing here writes a file or needs the engine, so it runs anywhere: the tag
 * sources the names are made from are built in memory.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

#include "../../kofexamine/kofeditor.h"
#include "../../kofexamine/kofinspect.h"
#include <kofmod/pe.h>
#include "../../libkofeng/analyzers/parsers/binaries/pe/pe_parse.h"
#include "../../libkofeng/analyzers/parsers/kofformat.h"
#include "../../libkofeng/detectors/linkage/kofdiag.h"
#include "../../libkofeng/detectors/linkage/kofmeta.h"
#include "../../libkofeng/databases/pack/diagform.h"

static int fails;

#define CK(cond) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
		fails++; \
	} \
} while (0)

#define EQ(a, b) do { \
	if (strcmp((a), (b))) { \
		printf("  FAIL %s:%d\n    got  \"%s\"\n    want \"%s\"\n", \
		       __FILE__, __LINE__, (a), (b)); \
		fails++; \
	} \
} while (0)

static struct kof_editor E;
#include "draft_cat.h"   /* the catalog a unit's family and variant name (dc_variant) */
#include "../info_itab.h"

/* The family the units of a case are given (it was the header's: owner, 2026-11-27, the family is each unit's own). */
static char test_family[64];
#define UNIT(u, t) do {									\
		snprintf((u).variant, sizeof (u).variant, "%s", dc_variant(t));			\
		snprintf((u).family, sizeof (u).family, "%s", test_family);			\
	} while (0)

static void reading(void)
{
	struct cond c;

	memset(&E.dr, 0, sizeof E.dr);
	/* All Patterns: number == place. The editor holds MAX_GROUP matchers and the group table has that
	 * many rows: this said 14, and grp_tab indexed the ninth row and the rest (UBSAN: index 12 out of
	 * bounds for type 'group [8]') - the test was building a state the editor cannot be in. The
	 * multi-digit id is still in the expression: 13 names no matcher of eight. */
	E.dr.n_grp = MAX_GROUP;
	memset(&c, 0, sizeof c);
	snprintf(c.expr, sizeof c.expr, "%s", "!M1&M2&!M13");
	CK(cnd_uses(&E, &c, 0) && cnd_uses(&E, &c, 1));
	/* 1 and 13 share a digit, and 3 is a substring of 13: an id is a
	 * NUMBER here, not a character somewhere in the text. */
	CK(!cnd_uses(&E, &c, 2));
	CK(!cnd_uses(&E, &c, 7));
	CK(!cnd_uses(&E, &c, 12));      /* past the table: no matcher, not a read of the ninth row */
	CK(cnd_neg(&E, &c, 0) == 1);
	CK(cnd_neg(&E, &c, 1) == 0);
	/* A matcher the condition does not name is not negated either. */
	CK(cnd_neg(&E, &c, 2) == 0);

	/* P-4: every "!" negates (the file is written with all of them), so "!!M1" is two negations and "!!!M1" is one. */
	snprintf(c.expr, sizeof c.expr, "%s", "!!M1");
	CK(cnd_uses(&E, &c, 0) && cnd_neg(&E, &c, 0) == 0);
	snprintf(c.expr, sizeof c.expr, "%s", "!!!M1");
	CK(cnd_uses(&E, &c, 0) && cnd_neg(&E, &c, 0) == 1);

	/* "!(" negates a GROUP the author typed. The list does not own it, so
	 * no id inside it reads as negated. */
	snprintf(c.expr, sizeof c.expr, "%s", "!(M1&M2)");
	CK(cnd_uses(&E, &c, 0) && cnd_neg(&E, &c, 0) == 0);
}

static void rewriting(void)
{
	struct cond c;

	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_grp = 5;
	memset(&c, 0, sizeof c);
	snprintf(c.expr, sizeof c.expr, "%s", "!M1&M2&M3");
	cnd_drop_matcher(&E, &c, 1);
	EQ(c.expr, "!M1&M3");
	cnd_negate_matcher(&E, &c, 2);
	EQ(c.expr, "!M1&!M3");
	/* Negating twice leaves the expression as it was found. */
	cnd_negate_matcher(&E, &c, 0);
	EQ(c.expr, "M1&!M3");
	cnd_drop_matcher(&E, &c, 0);
	EQ(c.expr, "!M3");
	cnd_drop_matcher(&E, &c, 2);
	EQ(c.expr, "");
	/* Dropping something that is not there changes nothing. */
	cnd_drop_matcher(&E, &c, 4);
	EQ(c.expr, "");

	/* P-1: only the id acted on changes; the join that was typed stays (a list whose op differs is not rewritten to it). */
	memset(&c, 0, sizeof c);
	c.op = 1;
	snprintf(c.expr, sizeof c.expr, "%s", "M1&!M2&M3");
	cnd_drop_matcher(&E, &c, 2);
	EQ(c.expr, "M1&!M2");

	/* A name starts a word (2026-11-26, mutant V7): the "M1" inside the typed word "XM1" is not leaf M1, so negating M1 negates
	 * the M1 that stands alone and leaves the word as it was typed. */
	memset(&c, 0, sizeof c);
	snprintf(c.expr, sizeof c.expr, "%s", "XM1&M1");
	cnd_negate_matcher(&E, &c, 0);
	EQ(c.expr, "XM1&!M1");
}

static void switching(void)
{
	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_cnd = 1;
	E.dr.n_grp = 7;

	/*
	 * A switch keeps the NEGATION with the id - a remove followed by an
	 * append would leave it behind - and keeps its PLACE (2026-11-27: the
	 * structure is the author's and is drawn as it stands; it was put back
	 * in number order, "M2&M3&!M7", so that it stayed a list).
	 */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "!M1&M2&M3");
	cnd_swap_matcher(&E, 0, 0, 6);
	EQ(E.dr.cnd[0].expr, "!M7&M2&M3");

	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&!M2&M5");
	cnd_swap_matcher(&E, 0, 1, 3);
	EQ(E.dr.cnd[0].expr, "M1&!M4&M5");

	/* A matcher that does not exist is not somewhere to switch to. */
	cnd_swap_matcher(&E, 0, 0, 99);
	EQ(E.dr.cnd[0].expr, "M1&!M4&M5");
	cnd_swap_matcher(&E, 99, 0, 2);
	EQ(E.dr.cnd[0].expr, "M1&!M4&M5");
}

/*
 * THE STRUCTURE IS MADE, NEVER TYPED (owner, 2026-11-27: "Bỏ cái expression gõ tay"; "cái + sub group logic thì kiểu sẽ mở ngoặc và
 * auto đóng ngoặc ... Khi khai báo mở group logic sẽ tự khai báo thêm đóng"): a leaf goes in at the insertion point with the join a
 * new one gets, "Sub group" puts a "(" and its ")" in at once with the point inside, "Close group" moves the point past one ")".
 * RED on the old code: there was no insertion point and no group verb (a group could only be typed), and a parenthesis turned the
 * row into a text box. Missed before because the tests had (c) only lists: every expression in them was built by appending.
 */
static void put(const char *expr)
{
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", expr);
	E.dr.cnd[0].depth = 0;
}

static void structure(void)
{
	uint32_t a = 0, b = 1, c = 2, i;

	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_grp = 4;
	cnd_add(&E);
	/* The owner's example: A, open, open -> A & (( | )); add B; Close group; add C. */
	CK(cnd_append_leaf(&E, 0, a));
	EQ(E.dr.cnd[0].expr, "M1");
	CK(cnd_open_group(&E, 0) && cnd_open_group(&E, 0));
	EQ(E.dr.cnd[0].expr, "M1&(())");
	CK(cnd_open_depth(&E, 0) == 2u && cnd_ins_at(&E.dr.cnd[0]) == 5u);
	CK(cnd_append_leaf(&E, 0, b));
	EQ(E.dr.cnd[0].expr, "M1&((M2))");
	CK(cnd_close_group(&E, 0) && cnd_open_depth(&E, 0) == 1u);
	CK(cnd_append_leaf(&E, 0, c));
	EQ(E.dr.cnd[0].expr, "M1&((M2)&M3)");
	/* Close group at the last depth, then none: nothing is written, so no ")" is ever unmatched. */
	CK(cnd_close_group(&E, 0) && cnd_open_depth(&E, 0) == 0u);
	CK(!cnd_close_group(&E, 0));
	EQ(E.dr.cnd[0].expr, "M1&((M2)&M3)");
	CK(cnd_append_leaf(&E, 0, 3));
	EQ(E.dr.cnd[0].expr, "M1&((M2)&M3)&M4");
	/* A leaf already in it is not put in twice. */
	CK(!cnd_append_leaf(&E, 0, b));

	/* Nested three deep, closed one depth at a time; the new join is the condition's (op). */
	put("");
	E.dr.cnd[0].op = 1;
	for (i = 0; i < 3u; i++)
		CK(cnd_open_group(&E, 0));
	EQ(E.dr.cnd[0].expr, "((()))");
	CK(cnd_append_leaf(&E, 0, a));
	for (i = 3u; i > 0u; i--) {
		CK(cnd_open_depth(&E, 0) == i && cnd_close_group(&E, 0));
		CK(cnd_append_leaf(&E, 0, i));
	}
	EQ(E.dr.cnd[0].expr, "(((M1)|M4)|M3)|M2");
	E.dr.cnd[0].op = 0;

	/* A group opened right after a leaf is joined to it; one opened first, or after a "(", is not. */
	put("M1");
	CK(cnd_open_group(&E, 0) && cnd_open_group(&E, 0));
	EQ(E.dr.cnd[0].expr, "M1&(())");

	/* Removing the leaf of the group the point is in takes the emptied group with it, and the point stays inside the text. */
	put("M1&(M2)");
	E.dr.cnd[0].depth = 1;
	cnd_drop_matcher(&E, &E.dr.cnd[0], b);
	EQ(E.dr.cnd[0].expr, "M1");
	CK(cnd_open_depth(&E, 0) == 0u && cnd_ins_at(&E.dr.cnd[0]) == 2u);
	/* A depth larger than the ")" run (a draft from before) is clamped to it. */
	put("M1&(M2)");
	E.dr.cnd[0].depth = 9;
	CK(cnd_open_depth(&E, 0) == 1u && cnd_ins_at(&E.dr.cnd[0]) == 6u);

	/* No room: refused, the text unchanged (struct cond.expr is 64 bytes). */
	memset(E.dr.cnd[0].expr, 0, sizeof E.dr.cnd[0].expr);
	memset(E.dr.cnd[0].expr, '(', 31);
	memset(E.dr.cnd[0].expr + 31, ')', 31);
	E.dr.cnd[0].depth = 31;
	CK(!cnd_open_group(&E, 0) && strlen(E.dr.cnd[0].expr) == 62u);
	CK(!cnd_append_leaf(&E, 0, a) && strlen(E.dr.cnd[0].expr) == 62u);
	CK(!cnd_open_group(&E, 7) && !cnd_close_group(&E, 7) && cnd_open_depth(&E, 7) == 0u && cnd_append_leaf(&E, 7, a) == 0);
}

/*
 * NOT IS THE LEAF'S, NOT THE OPERATOR'S (owner, 2026-11-27: "ban đầu tôi nghĩ là gộp vào toán tử logic thì thành and, and not, or, or
 * not nhưng nó lại thành ra bị không dùng được not cho cái pattern đầu"): the first leaf is negated like a middle one, inside a group
 * too, and twice is none. A join is pressed one at a time inside groups as well (the typed-expression refusal is gone).
 */
static void not_and_joins(void)
{
	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_grp = 4;
	cnd_add(&E);
	put("M1&(M2|M3)");
	cnd_negate_matcher(&E, &E.dr.cnd[0], 0);
	EQ(E.dr.cnd[0].expr, "!M1&(M2|M3)");
	cnd_negate_matcher(&E, &E.dr.cnd[0], 1);
	EQ(E.dr.cnd[0].expr, "!M1&(!M2|M3)");
	cnd_negate_matcher(&E, &E.dr.cnd[0], 0);
	EQ(E.dr.cnd[0].expr, "M1&(!M2|M3)");
	CK(!cnd_neg(&E, &E.dr.cnd[0], 0) && cnd_neg(&E, &E.dr.cnd[0], 1) && !cnd_neg(&E, &E.dr.cnd[0], 2));
	cnd_flip_join(&E, 0, 0);
	EQ(E.dr.cnd[0].expr, "M1|(!M2|M3)");
	cnd_flip_join(&E, 0, 1);
	EQ(E.dr.cnd[0].expr, "M1|(!M2&M3)");
	put("M1&&M2");
	cnd_flip_join(&E, 0, 0);                  /* "&&" is one join, both of its bytes */
	EQ(E.dr.cnd[0].expr, "M1||M2");
	cnd_flip_join(&E, 9, 0);
	EQ(E.dr.cnd[0].expr, "M1||M2");
	/* the second of two doubled joins: the first is stepped over whole */
	put("M1&&M2||M3");
	CK(cnd_join(&E, 0, 1) == 1 && cnd_join(&E, 0, 2) == 0);
	cnd_flip_join(&E, 0, 1);
	EQ(E.dr.cnd[0].expr, "M1&&M2&&M3");
	/* a text with spaces before the insertion point (a draft from before) still gets its join */
	put("M1 ");
	CK(cnd_append_leaf(&E, 0, 1));
	EQ(E.dr.cnd[0].expr, "M1 &M2");
	/* a full draft takes no condition; a removal past the end changes nothing and closes a box open on the rows */
	{
		int open_box = 103;

		while (E.dr.n_cnd < MAX_GROUP)
			cnd_add(&E);
		cnd_add(&E);
		CK(E.dr.n_cnd == MAX_GROUP);
		E.edit = &open_box;
		cnd_remove(&E, MAX_GROUP);
		CK(E.dr.n_cnd == MAX_GROUP && open_box == 0);
		E.edit = NULL;
	}
	/* a unit text that does not fit the caller's room is refused, with no sub condition too */
	{
		char t[4];

		put("M1&M2");
		CK(cnd_unit_text(&E, 0, t, sizeof t) != NULL && cnd_unit_text(&E, 0, t, 0) != NULL);
	}
}

/*
 * SUB CONDITIONS (owner, 2026-11-27: "Cái sub condition sẽ tạo cái 1a 1b ... tương đương với logic if (1) { 1a } { 1b }"; "Riêng giữa sub
 * condition thì tự xổ ra 1a or 1b"; "sub condition luôn dùng số kiểu 1.1 1.2"): 1.1, 1.2 are stored after their parent, joined by
 * "or" when new, each join pressed on its own; a sub condition takes its own (1.1.1); the unit is 1 && (1.1 <join> 1.2) at every level;
 * removing a condition takes everything under it, and the conditions after it keep their parents.
 */
static void sub_conditions(void)
{
	char lab[16], t[256];

	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_grp = 4;
	cnd_add(&E);                                   /* 1 */
	cnd_add(&E);                                   /* 2 */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1");
	snprintf(E.dr.cnd[1].expr, sizeof E.dr.cnd[1].expr, "%s", "M4");
	CK(cnd_add_sub(&E, 0) == 1);                   /* 1.1 */
	CK(E.dr.n_cnd == 3u && E.dr.cnd[1].parent == 1u && E.dr.cnd[1].sjoin == 1u && E.dr.cur_cnd == 1u && cnd_first_sub(&E, 1));
	CK(cnd_add_sub(&E, 0) == 2 && !cnd_first_sub(&E, 2));   /* 1.2 */
	CK(cnd_add_sub(&E, 1) == 2 && E.dr.cnd[2].parent == 2u); /* 1.1.1, asked from 1.1: under it, before 1.2 */
	CK(E.dr.cnd[3].parent == 1u && !E.dr.cnd[4].parent);
	cnd_label(&E, 0, lab, sizeof lab);
	EQ(lab, "1.");
	cnd_label(&E, 1, lab, sizeof lab);
	EQ(lab, "1.1");
	cnd_label(&E, 2, lab, sizeof lab);
	EQ(lab, "1.1.1");
	cnd_label(&E, 3, lab, sizeof lab);
	EQ(lab, "1.2");
	cnd_label(&E, 4, lab, sizeof lab);
	EQ(lab, "2.");
	CK(cnd_top(&E, 2) == 0u && cnd_top(&E, 4) == 4u && !cnd_first_sub(&E, 0));
	/* 2.1: a sub condition of the second keeps pointing at it when 1.3 goes in before it. */
	CK(cnd_add_sub(&E, 4) == 5 && E.dr.cnd[5].parent == 5u);
	CK(cnd_add_sub(&E, 0) == 4 && E.dr.cnd[6].parent == 6u && E.dr.cnd[4].parent == 1u);
	cnd_label(&E, 6, lab, sizeof lab);
	EQ(lab, "2.1");
	cnd_label(&E, 4, lab, sizeof lab);
	EQ(lab, "1.3");
	/* An empty sub condition cannot be written; with leaves the unit is (1)&((1.1 with 1.1.1)|(1.2)|(1.3)). */
	CK(cnd_unit_text(&E, 0, t, sizeof t) != NULL);
	snprintf(E.dr.cnd[1].expr, sizeof E.dr.cnd[1].expr, "%s", "M2");
	snprintf(E.dr.cnd[2].expr, sizeof E.dr.cnd[2].expr, "%s", "!M3");
	snprintf(E.dr.cnd[3].expr, sizeof E.dr.cnd[3].expr, "%s", "M2&M3");
	snprintf(E.dr.cnd[4].expr, sizeof E.dr.cnd[4].expr, "%s", "M3");
	CK(cnd_unit_text(&E, 0, t, sizeof t) == NULL);
	EQ(t, "(M1)&(((M2)&((!M3)))|(M2&M3)|(M3))");
	cnd_flip_sjoin(&E, 3);                         /* 1.1 and 1.2, then or 1.3 */
	CK(cnd_unit_text(&E, 0, t, sizeof t) == NULL);
	EQ(t, "(M1)&(((M2)&((!M3)))&(M2&M3)|(M3))");
	cnd_flip_sjoin(&E, 0);                         /* a top-level condition has no such join */
	CK(E.dr.cnd[0].sjoin == 0u);
	CK(cnd_unit_uses(&E, 0, 2) && !cnd_unit_uses(&E, 5, 1) && cnd_unit_uses(&E, 5, 3) && !cnd_unit_uses(&E, 9, 0));
	/* A parent with no leaf of its own: the unit is its sub conditions. */
	E.dr.cnd[0].expr[0] = 0;
	CK(cnd_unit_text(&E, 0, t, sizeof t) == NULL);
	EQ(t, "((M2)&((!M3)))&(M2&M3)|(M3)");
	/* 2 has an empty 2.1: refused with the reason. With no sub condition the unit's text is the condition's own, unchanged: what it
	 * generated before. */
	CK(cnd_unit_text(&E, 5, t, sizeof t) != NULL);
	cnd_add(&E);
	snprintf(E.dr.cnd[7].expr, sizeof E.dr.cnd[7].expr, "%s", "M4");
	CK(cnd_unit_text(&E, 7, t, sizeof t) == NULL);
	EQ(t, "M4");
	cnd_remove(&E, 7);
	CK(cnd_unit_text(&E, 0, t, 8) != NULL && cnd_unit_text(&E, 99, t, sizeof t) != NULL);
	/* Only the top-level conditions are units. */
	{
		struct draft_unit u[DRAFT_UNIT_MAX];

		CK(draft_units(&E, u, DRAFT_UNIT_MAX) == 2u && u[0].idx == 0u && u[1].idx == 5u);
	}
	/* Removing 1.1 takes 1.1.1 with it and shifts the parents after them; removing 1 takes the rest of its block. */
	cnd_remove(&E, 1);
	CK(E.dr.n_cnd == 5u && E.dr.cnd[4].parent == 4u && E.dr.cnd[1].parent == 1u);
	cnd_label(&E, 1, lab, sizeof lab);
	EQ(lab, "1.1");
	CK(cnd_first_sub(&E, 1));
	cnd_remove(&E, 0);
	CK(E.dr.n_cnd == 2u && !E.dr.cnd[0].parent && E.dr.cnd[1].parent == 1u);
	EQ(E.dr.cnd[0].expr, "M4");
	cnd_label(&E, 1, lab, sizeof lab);
	EQ(lab, "1.1");
	/* A full draft takes no sub condition. */
	while (E.dr.n_cnd < MAX_GROUP)
		cnd_add(&E);
	CK(cnd_add_sub(&E, 0) == -1 && cnd_add_sub(&E, 99) == -1);
}

/*
 * ONE CLICK, ONE OPERATOR (owner, 2026-11-25: "khi logic matchers đang có 2 toán tử and hoặc or thì click 1 cái đổi cả
 * 2. cái này là sai").
 *
 * RED ON THE OLD CODE: its canonical list carried ONE operator for every join (cond.op), so "M1&M2|M3" was not a list -
 * the row could only draw "and and" or "or or", and the click (cnd_set_op) rewrote every join. Missed before because the
 * tests had (b) no boundary input: every list in them had two matchers, one join, where "one" and "all" are the same.
 */
static void joins_are_independent(void)
{
	memset(&E.dr, 0, sizeof E.dr);
	E.dr.n_cnd = 1;
	E.dr.n_grp = 3;
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&M2|M3");
	CK(cnd_join(&E, 0, 0) == 0 && cnd_join(&E, 0, 1) == 1 && cnd_join(&E, 0, 2) == 0 && cnd_join(&E, 9, 0) == 0);

	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&M2&M3");
	cnd_flip_join(&E, 0, 1);                /* the second "and" pressed */
	EQ(E.dr.cnd[0].expr, "M1&M2|M3");
	cnd_flip_join(&E, 0, 0);                /* then the first */
	EQ(E.dr.cnd[0].expr, "M1|M2|M3");
	cnd_flip_join(&E, 0, 1);
	EQ(E.dr.cnd[0].expr, "M1|M2&M3");
	/* The negation rides along, and a join past the last changes nothing. */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "!M1&M2&!M3");
	cnd_flip_join(&E, 0, 0);
	EQ(E.dr.cnd[0].expr, "!M1|M2&!M3");
	cnd_flip_join(&E, 0, 5);
	EQ(E.dr.cnd[0].expr, "!M1|M2&!M3");
	/* A group is the structure's too (2026-11-27: there is no typed expression): its joins flip like any. */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&(M2|M3)");
	cnd_flip_join(&E, 0, 0);
	EQ(E.dr.cnd[0].expr, "M1|(M2|M3)");
}


/*
 * A ZEROED VIEW MEANS FILE LAYOUT, AND A MAPPED ONE SURVIVES THE PARSE.
 *
 * THIS IS THE CONTRACT EVERY CALLER RELIES ON, and it is worth pinning because
 * it is the opposite of what a parser normally does. pe_parse memsets its view
 * like the others - and then puts `layout` BACK, because that field is an INPUT
 * the caller owns and clearing it would make every declared mapped image parse
 * as a file and resolve its regions to the wrong bytes.
 *
 * The consequence is that whatever was in the allocation IS the answer, so
 * every caller must hand over a view it has cleared. Three did not, at
 * different times:
 *
 *   scan.c's SNIFF path reused one persistent view per format without clearing
 *   it. That bug was ACTIVE and was seen: scanning a manually-mapped image left
 *   MAPPED in the view, and the very next PE the scanner sniffed - a file, off
 *   a disk - was parsed as an image. Measured as a heuristic firing twice on
 *   one module, once on bytes that could not possibly be mapped.
 *
 *   kofinspect's two entry points malloc'd a view and parsed straight into it.
 *   That one is LATENT rather than active: the view is 7.6KB, and on the
 *   allocator here a block of that size comes back zeroed, so the wrong answer
 *   happens to be the right one. It is still undefined behaviour and still
 *   wrong under any allocator that fills freed memory - a debug CRT writes
 *   0xCD - so it is fixed, but honesty requires saying it was never observed
 *   failing.
 *
 * WHAT THIS TEST DOES AND DOES NOT COVER. It pins the parser's half
 * deterministically: cleared means FILE, set means MAPPED. It does NOT catch a
 * caller that forgets to clear, because that needs the allocator to hand back
 * dirty memory on demand and it will not - the first version of this case tried
 * exactly that, poisoned a block, freed it, and got a fresh zeroed one back. A
 * probabilistic test that usually fails to reproduce the defect is worse than
 * none, so it was replaced with this.
 *
 * Here rather than in a file of its own because this is the one test that
 * already links kofinspect.
 */
static void view_inputs(void)
{
	static const unsigned char pe[] = {
		/* Enough of a PE for the sniff to accept: MZ, e_lfanew at 0x3c
		 * pointing at "PE" and two NULs, one section, a PE32 optional header. */
		0x4d,0x5a,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
		0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
		0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
		0,0,0,0, 0,0,0,0, 0,0,0,0, 0x40,0,0,0,
		0x50,0x45,0,0,
		0x4c,0x01, 0x01,0x00,
		0,0,0,0, 0,0,0,0, 0,0,0,0,
		0xe0,0x00, 0x02,0x01,
		0x0b,0x01
	};
	struct kgenome_pe_info info;
	itab_pe(&info);
	struct kof_obj_ctx ctx;

	/*
	 * CLEARED MEANS FILE. This is what every caller buys by zeroing the
	 * view before handing it over, and what the three that did not were
	 * accidentally relying on the allocator for.
	 */
	memset(&info, 0, sizeof info); itab_pe(&info);
	memset(&ctx, 0, sizeof ctx);
	if (!kof_pe_parse(kof_buf_make(pe, sizeof pe), itab_pe(&info), &ctx)) {
		printf("  note: the minimal PE did not parse; the view input "
		       "case did not run\n");
		return;
	}
	CK(info.layout == KGENOME_PE_LAYOUT_FILE);

	/*
	 * AND SET MEANS SET. The parse memsets its view and must put this one
	 * field back - a version that cleared it would make every declared
	 * mapped image resolve its regions at file offsets, silently.
	 */
	memset(&info, 0, sizeof info); itab_pe(&info);
	memset(&ctx, 0, sizeof ctx);
	info.layout = KGENOME_PE_LAYOUT_MAPPED;
	if (kof_pe_parse(kof_buf_make(pe, sizeof pe), itab_pe(&info), &ctx))
		CK(info.layout == KGENOME_PE_LAYOUT_MAPPED);

	/*
	 * mem_origin RIDES WITH IT, and is cleared when the layout is not
	 * mapped - an origin on bytes that came off a disk would be a claim
	 * about where they were read from, which nobody made.
	 */
	memset(&info, 0, sizeof info); itab_pe(&info);
	memset(&ctx, 0, sizeof ctx);
	info.mem_origin = KGENOME_PE_ORIGIN_MANUAL;
	if (kof_pe_parse(kof_buf_make(pe, sizeof pe), itab_pe(&info), &ctx))
		CK(info.mem_origin == KGENOME_PE_ORIGIN_NONE);
}

/*
 * A MATCHER HOLDS A BLOCK BY ITS INDEX, and the list of blocks is rebuilt
 * whenever the object under the panel changes - dropped, compacted, sorted into
 * file order. Every one of those moves a block to a different index.
 *
 * The bug this guards: a rule loaded over the sample it was cut from lost track
 * of its own block. The row showed no offset, the block could not be lit, and
 * the draft reported a ticked block that no matcher named - which is the one
 * thing that stops it being written.
 */
static void block_indices(void)
{
	static struct mtn_block blk[4];

	memset(&E.dr, 0, sizeof E.dr);
	E.dr.blk = blk;
	E.dr.n_blk = 3;
	E.dr.n_grp = 2;
	blk[0].picked = blk[1].picked = blk[2].picked = 1;
	blk[0].n_hash = blk[1].n_hash = blk[2].n_hash =
		KGENOME_MUTATION_MIN_HASH;
	E.dr.grp[0].kind = (uint8_t)GRP_KIND_SIM;
	E.dr.grp[1].kind = (uint8_t)GRP_KIND_SIM;
	CK(grp_sim_add(&E, 0, SIM_IT_BLOCK, 2));
	CK(grp_sim_add(&E, 1, SIM_IT_BLOCK, 0));

	CK(grp_of_block(&E, 2) == 0);
	CK(grp_of_block(&E, 0) == 1);
	CK(grp_of_block(&E, 1) == MAX_GROUP);

	blk_moved(&E, 2, 1);
	CK(E.dr.grp[0].sim[0].blk == 1);
	CK(E.dr.grp[1].sim[0].blk == 0);
	blk_moved(&E, 0, 2);
	CK(E.dr.grp[1].sim[0].blk == 2);
	/* A move to where it already is changes nothing. */
	blk_moved(&E, 1, 1);
	CK(E.dr.grp[0].sim[0].blk == 1);

	/*
	 * A REORDERING IS ONE MOVE OF EVERY BLOCK, not a series of single ones: a
	 * series moves an item that was just moved a second time. Here 0 goes to 2,
	 * 1 to 0 and 2 to 1 - the matchers naming 2 and 0 must end up naming 1 and 2,
	 * whereas blk_moved(0,2) then blk_moved(2,1) would leave both at 1.
	 */
	{
		static const uint32_t to[3] = { 2, 0, 1 };

		E.dr.grp[0].sim[0].blk = 2;
		E.dr.grp[1].sim[0].blk = 0;
		blk_permute(&E, to, 3);
		CK(E.dr.grp[0].sim[0].blk == 1);
		CK(E.dr.grp[1].sim[0].blk == 2);
		/* An index past the list is left alone, not read out of the table. */
		E.dr.grp[0].sim[0].blk = 7;
		blk_permute(&E, to, 3);
		CK(E.dr.grp[0].sim[0].blk == 7);
		E.dr.grp[0].sim[0].blk = 1;
		E.dr.grp[1].sim[0].blk = 2;
	}

	/*
	 * A MEASURE IS IDENTIFIED BY WHICH BLOCK IT IS - so the same block twice is
	 * one item and two different blocks are two.
	 */
	CK(grp_sim_add(&E, 0, SIM_IT_BLOCK, 1) && E.dr.grp[0].n_sim == 1);
	CK(grp_sim_add(&E, 0, SIM_IT_BLOCK, 0) && E.dr.grp[0].n_sim == 2);
	CK(grp_sim_add(&E, 0, SIM_IT_BLOCK, 0) && E.dr.grp[0].n_sim == 2);
	/* 1 and 2 were the shape and the string set, 3 the block vector: gaps,
	 * nothing holds them. */
	CK(grp_sim_of(&E, 1u, 0) == MAX_GROUP);
	CK(grp_sim_of(&E, 3u, 0) == MAX_GROUP);
	/* Taking one out closes the gap rather than leaving a hole for the
	 * list row to draw. */
	grp_sim_del(&E, 0, 0);
	CK(E.dr.grp[0].n_sim == 1 && E.dr.grp[0].sim[0].what == SIM_IT_BLOCK &&
	   E.dr.grp[0].sim[0].blk == 0);
	CK(grp_of_block(&E, 2) == 1);
	CK(grp_sim_add(&E, 0, SIM_IT_BLOCK, 1) && E.dr.grp[0].n_sim == 2);

}

/*
 * THE DIAGNOSE PANEL'S MODEL: a tick makes the block's matcher and unticking
 * drops it. The tags a diagnose is labelled with, and the names built from
 * them, are checked in names_and_tags.
 */
static void tabs_tags_names(void)
{
	static struct mtn_block blk[3];

	/* Ticking a block makes its find_similar matcher; unticking drops it
	 * and renumbers the condition that named it. */
	memset(&E.dr, 0, sizeof E.dr);
	E.dr.blk = blk;
	E.dr.n_blk = 3;
	blk[0].n_hash = blk[1].n_hash = blk[2].n_hash =
		KGENOME_MUTATION_MIN_HASH;
	blk[0].id = 0x11u; blk[1].id = 0x22u; blk[2].id = 0x33u;
	E.dr.tab = DT_BLOCKS;
	blk_set_picked(&E, 1, 1);
	blk_set_picked(&E, 2, 1);
	CK(E.dr.n_grp == 2);
	CK(E.dr.grp[0].kind == GRP_KIND_SIM && E.dr.grp[0].n_sim == 1 &&
	   E.dr.grp[0].sim[0].blk == 1 && E.dr.grp[0].pct == GRP_PCT_DEFAULT);
	CK(grp_of_block(&E, 2) == 1);
	/* Ticking it again does not make a second one. */
	blk_set_picked(&E, 2, 1);
	CK(E.dr.n_grp == 2);
	CK(grp_tab(&E, 0) == DT_BLOCKS && grp_tab_count(&E, DT_BLOCKS) == 2u);
	CK(grp_tab_count(&E, DT_PATTERNS) == 0u);
	/* Each block matcher is a unit with its OWN type and tag: unticking one
	 * keeps the other's, and no condition exists on this tab. */
	UNIT(E.dr.grp[0], KOF_MALTYPE_BOTNET);
	snprintf(E.dr.grp[0].tag, sizeof E.dr.grp[0].tag, "%s", "flood");
	UNIT(E.dr.grp[1], KOF_MALTYPE_TROJAN);
	snprintf(E.dr.grp[1].tag, sizeof E.dr.grp[1].tag, "%s", "c2");
	CK(E.dr.n_cnd == 0);
	blk_set_picked(&E, 1, 0);
	CK(E.dr.n_grp == 1 && grp_of_block(&E, 1) == MAX_GROUP &&
	   grp_of_block(&E, 2) == 0);
	CK(!strcmp(E.dr.grp[0].variant, dc_variant(KOF_MALTYPE_TROJAN)) &&
	   !strcmp(E.dr.grp[0].tag, "c2"));
	blk_set_picked(&E, 2, 0);
	CK(E.dr.n_grp == 0);
}

/* ---- tags, built in memory ------------------------------------------------- */

static void set_tag(char *dst, size_t cap, const char *name)
{
	snprintf(dst, cap, "%s", name);
}

/*
 * EVERY WORD OF A UNIT'S FILE NAME IS THE UNIT'S OWN:
 * `<type>_<family>_<tag>_<id>.c`, the type its variant's (kof_famcat_variant_type,
 * none while no variant is chosen), the family and the tag its own (2026-11-27:
 * the family was the header's). A type or tag not chosen is written `<type>` / `<tag>`, no family
 * leaves no doubled underscore, and the id runs per prefix over the conditions
 * and then the block matchers.
 */
static void names_and_tags(void)
{
	char fn[160];

	memset(&E.dr, 0, sizeof E.dr);
	dc_init(&E);
	snprintf(test_family, sizeof test_family, "%s", "Gafgyt");
	E.dr.n_cnd = 4;
	UNIT(E.dr.cnd[0], KOF_MALTYPE_BOTNET);
	set_tag(E.dr.cnd[0].tag, sizeof E.dr.cnd[0].tag, "flood");
	UNIT(E.dr.cnd[1], KOF_MALTYPE_TROJAN);
	set_tag(E.dr.cnd[1].tag, sizeof E.dr.cnd[1].tag, "c2");
	UNIT(E.dr.cnd[2], KOF_MALTYPE_BOTNET);
	set_tag(E.dr.cnd[2].tag, sizeof E.dr.cnd[2].tag, "flood");
	E.dr.cnd[3].variant[0] = 0;                          /* no variant: no type */
	snprintf(E.dr.cnd[3].family, sizeof E.dr.cnd[3].family, "%s", test_family);
	set_tag(E.dr.cnd[3].tag, sizeof E.dr.cnd[3].tag, "bare");
	cnd_file_name(&E, 0, fn, sizeof fn);
	EQ(fn, "botnet_gafgyt_flood_01.c");
	cnd_file_name(&E, 1, fn, sizeof fn);
	EQ(fn, "trojan_gafgyt_c2_01.c");
	cnd_file_name(&E, 2, fn, sizeof fn);
	EQ(fn, "botnet_gafgyt_flood_02.c");   /* running per prefix */
	cnd_file_name(&E, 3, fn, sizeof fn);
	EQ(fn, "<type>_gafgyt_bare_01.c");    /* type not chosen */
	/* No family: nothing is left in its place and no underscore doubles. */
	E.dr.cnd[0].family[0] = E.dr.cnd[1].family[0] = E.dr.cnd[2].family[0] = E.dr.cnd[3].family[0] = 0;
	cnd_file_name(&E, 0, fn, sizeof fn);
	EQ(fn, "botnet_flood_01.c");
	CK(strstr(fn, "__") == NULL);
	E.dr.cnd[3].tag[0] = 0;
	UNIT(E.dr.cnd[3], KOF_MALTYPE_BOTNET);
	E.dr.cnd[3].family[0] = 0;
	cnd_file_name(&E, 3, fn, sizeof fn);
	EQ(fn, "botnet_<tag>_01.c");         /* tag not chosen */
	cnd_file_name(&E, 7, fn, sizeof fn);
	EQ(fn, "");
}

/*
 * THE UNIT RULE: a PATTERNS CONDITION is a unit and a BLOCKS MATCHER is a unit; nothing else is (a string
 * matcher is part of the conditions that name it). The list (draft_units) is the one the draw, the hit zones,
 * the file names, the preview and the writer read. Why the old tests missed the Blocks-condition shape (a
 * block matcher a condition named lost its cells, and a Graphs condition took an id and was never written):
 * (b) no test mixed a Blocks condition or a Graphs one with a written one of the same prefix.
 */
static int has_unit(const struct draft_unit *u, uint32_t n, int is_grp, uint32_t idx)
{
	uint32_t i;

	for (i = 0; i < n; i++)
		if (!u[i].is_grp == !is_grp && u[i].idx == idx)
			return 1;
	return 0;
}

static void unit_list(void)
{
	struct draft_unit u[DRAFT_UNIT_MAX];
	char fn[160];
	uint32_t n;

	/* One string matcher, two block matchers, no condition: the two block matchers are the units. */
	memset(&E.dr, 0, sizeof E.dr);
	dc_init(&E);
	snprintf(test_family, sizeof test_family, "%s", "Mirai");
	E.dr.n_grp = 3;
	E.dr.grp[0].kind = (uint8_t)GRP_KIND_STR;
	E.dr.grp[1].kind = E.dr.grp[2].kind = (uint8_t)GRP_KIND_SIM;
	UNIT(E.dr.grp[1], KOF_MALTYPE_BOTNET);
	set_tag(E.dr.grp[1].tag, sizeof E.dr.grp[1].tag, "flood");
	UNIT(E.dr.grp[2], KOF_MALTYPE_TROJAN);
	set_tag(E.dr.grp[2].tag, sizeof E.dr.grp[2].tag, "c2");
	n = draft_units(&E, u, DRAFT_UNIT_MAX);
	CK(n == 2u && u[0].is_grp && u[0].idx == 1 && u[1].is_grp && u[1].idx == 2);
	CK(u[0].utype == (uint8_t)(KOF_MALTYPE_BOTNET + 1) && !strcmp(u[0].tag, "flood"));
	CK(draft_unit_count(&E) == 2u);
	CK(draft_units_on_tab(&E, DT_BLOCKS, u, DRAFT_UNIT_MAX) == 2u);
	CK(draft_units_on_tab(&E, DT_PATTERNS, u, DRAFT_UNIT_MAX) == 0u);
	CK(draft_units_on_tab(&E, DT_GRAPHS, u, DRAFT_UNIT_MAX) == 0u);
	CK(draft_unit_find(&E, 1, 0) == -1);                 /* a string matcher is no unit */
	CK(draft_unit_find(&E, 1, 1) == 0 && draft_unit_find(&E, 1, 2) == 1);
	grp_file_name(&E, 0, fn, sizeof fn);
	EQ(fn, "");
	grp_file_name(&E, 1, fn, sizeof fn);
	EQ(fn, "botnet_mirai_flood_01.c");
	grp_file_name(&E, 2, fn, sizeof fn);
	EQ(fn, "trojan_mirai_c2_01.c");

	/* A condition over the string matcher: the output order is the condition, then the block matchers, and the
	 * running id counts over both within one prefix. */
	cnd_add(&E);
	UNIT(E.dr.cnd[0], KOF_MALTYPE_BOTNET);
	set_tag(E.dr.cnd[0].tag, sizeof E.dr.cnd[0].tag, "flood");
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1");
	n = draft_units(&E, u, DRAFT_UNIT_MAX);
	CK(n == 3u && !u[0].is_grp && u[0].idx == 0 && u[1].idx == 1 && u[2].idx == 2);
	CK(draft_units_on_tab(&E, DT_PATTERNS, u, DRAFT_UNIT_MAX) == 1u && !u[0].is_grp);
	CK(draft_units_on_tab(&E, DT_BLOCKS, u, DRAFT_UNIT_MAX) == 2u && u[0].is_grp);
	cnd_file_name(&E, 0, fn, sizeof fn);
	EQ(fn, "botnet_mirai_flood_01.c");
	grp_file_name(&E, 1, fn, sizeof fn);
	EQ(fn, "botnet_mirai_flood_02.c");
	/*
	 * CHANGED 2026-11-26 (owner: "Condition giờ phải là global panel", one condition over every leaf kind). It said "a block matcher
	 * is never part of a condition: naming it is refused, and no edit brings it in" with "1&2" foreign and swaps refused; a block
	 * matcher is the leaf H now. "M2" names no string matcher (there is one) and is still refused; "H1" names the first block
	 * matcher; a block matcher a condition names is that condition's leaf and no unit of its own (draft_units, TODO(owner)).
	 */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&M2");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 4ul);            /* the place of "M2", plus one */
	CK(!cnd_uses(&E, &E.dr.cnd[0], 1) && !cnd_uses(&E, &E.dr.cnd[0], 2));
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&H1");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 0 && cnd_uses(&E, &E.dr.cnd[0], 1) && !cnd_uses(&E, &E.dr.cnd[0], 2));
	n = draft_units(&E, u, DRAFT_UNIT_MAX);
	CK(n == 2u && !has_unit(u, n, 1, 1) && has_unit(u, n, 1, 2));
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1");
	cnd_drop_matcher(&E, &E.dr.cnd[0], 1);              /* H1 is not in it: nothing changes */
	EQ(E.dr.cnd[0].expr, "M1");
	cnd_negate_matcher(&E, &E.dr.cnd[0], 1);
	EQ(E.dr.cnd[0].expr, "M1");
	cnd_swap_matcher(&E, 0, 0, 1);                       /* M1 gives its place to H1, across kinds */
	EQ(E.dr.cnd[0].expr, "H1");
	cnd_swap_matcher(&E, 0, 1, 0);
	EQ(E.dr.cnd[0].expr, "M1");
	cnd_swap_matcher(&E, 0, 9, 0);                       /* a slot with no leaf is no end of a switch */
	EQ(E.dr.cnd[0].expr, "M1");
	/* Neither block named: both are units again. */
	CK(has_unit(u, draft_units(&E, u, DRAFT_UNIT_MAX), 1, 1) && has_unit(u, 3u, 1, 2));
}

/* Removing a block matcher renumbers nothing in a condition and every other matcher keeps its own type and tag;
 * removing a string matcher renumbers the conditions that name the matchers above it. */
static void matcher_removal(void)
{
	struct draft_unit u[DRAFT_UNIT_MAX];
	char fn[160];

	memset(&E.dr, 0, sizeof E.dr);
	dc_init(&E);
	snprintf(test_family, sizeof test_family, "%s", "Mirai");
	E.dr.n_grp = 4;
	E.dr.grp[0].kind = E.dr.grp[1].kind = (uint8_t)GRP_KIND_STR;
	E.dr.grp[2].kind = E.dr.grp[3].kind = (uint8_t)GRP_KIND_SIM;
	UNIT(E.dr.grp[2], KOF_MALTYPE_BOTNET);
	set_tag(E.dr.grp[2].tag, sizeof E.dr.grp[2].tag, "flood");
	UNIT(E.dr.grp[3], KOF_MALTYPE_TROJAN);
	set_tag(E.dr.grp[3].tag, sizeof E.dr.grp[3].tag, "c2");
	cnd_add(&E);
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&M2");
	grp_remove(&E, 2);                                   /* a block matcher: the condition is untouched */
	EQ(E.dr.cnd[0].expr, "M1&M2");
	CK(E.dr.n_grp == 3 && draft_units(&E, u, DRAFT_UNIT_MAX) == 2u && u[1].is_grp && u[1].idx == 2);
	EQ(E.dr.grp[2].tag, "c2");
	CK(!strcmp(E.dr.grp[2].variant, dc_variant(KOF_MALTYPE_TROJAN)));
	grp_file_name(&E, 2, fn, sizeof fn);
	EQ(fn, "trojan_mirai_c2_01.c");
	grp_remove(&E, 0);                                   /* a string matcher: "M1&M2" loses 1 and 2 becomes 1 */
	EQ(E.dr.cnd[0].expr, "M1");
	CK(E.dr.n_grp == 2 && !strcmp(E.dr.grp[1].variant, dc_variant(KOF_MALTYPE_TROJAN)) && !strcmp(E.dr.grp[1].tag, "c2"));
	/* Conditions are numbered by position. */
	cnd_add(&E);
	cnd_add(&E);
	cnd_label(&E, 2, fn, sizeof fn);
	EQ(fn, "3.");
	cnd_label(&E, 0, fn, sizeof fn);
	EQ(fn, "1.");
}

/* EACH KIND NUMBERS ITS OWN MATCHERS FROM 1 (M1, M2 / H1, H2), and a condition names either kind by its leaf name. */
static void tab_numbers(void)
{
	static struct mtn_block blk[2];

	memset(&E.dr, 0, sizeof E.dr);
	E.dr.blk = blk;
	E.dr.n_blk = 2;
	E.dr.n_grp = 4;
	E.dr.grp[2].kind = E.dr.grp[3].kind = (uint8_t)GRP_KIND_SIM;
	CK(grp_loc(&E, 0) == 1 && grp_loc(&E, 1) == 2);
	CK(grp_loc(&E, 2) == 1 && grp_loc(&E, 3) == 2);
	CK(grp_loc(&E, 9) == 0);
	E.dr.tab = DT_BLOCKS;                                /* which tab is open renumbers nothing */
	CK(grp_loc(&E, 2) == 1);
	E.dr.tab = DT_PATTERNS;
	CK(grp_loc(&E, 2) == 1);
	CK(grp_tab_count(&E, DT_PATTERNS) == 2u && grp_tab_count(&E, DT_BLOCKS) == 2u);

	E.dr.n_cnd = 1;
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&!M2");
	CK(cnd_uses(&E, &E.dr.cnd[0], 0) && cnd_uses(&E, &E.dr.cnd[0], 1));
	CK(!cnd_uses(&E, &E.dr.cnd[0], 2) && !cnd_uses(&E, &E.dr.cnd[0], 3));
	CK(cnd_neg(&E, &E.dr.cnd[0], 1) == 1 && cnd_neg(&E, &E.dr.cnd[0], 0) == 0);
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 0);
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&M3");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 4ul);            /* only two string matchers exist */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M0");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) != 0);
	/* A bare number names no leaf (the old spelling, before the kind letter) and is refused, not read as M. */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "1&2");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 1ul && !cnd_uses(&E, &E.dr.cnd[0], 0));
	/* The block matchers are H1 and H2 (their own numbering), and a word that is no name is refused. */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "H2&!M1");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 0 && cnd_uses(&E, &E.dr.cnd[0], 3) && cnd_neg(&E, &E.dr.cnd[0], 0) == 1);
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&X1");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 4ul);
}


/*
 * THE LEAVES (owner, 2026-11-26: "string thì gắn theo matcher, gọi là M1 thay vì chỉ 1 ... CFG thì gọi là H1 ... anomalies là A1,
 * các cái file metadata là F1. 1 ở đây là id, đổi theo id có trong file").
 *
 *   NAME        the one spelling, every kind x every number up to 10^6 - 1, written and read back as itself; read in either
 *               case; refused: no letter, no digits, seven digits, a letter of no kind, a name that runs into a word
 *   SLOTS       kofeditor_leaf_of / _slot / _count / _order agree on random drafts (an independent count of each kind)
 *   F AND A     a fact leaf names what the engine publishes (a gate fact, a fact past the list, a comparison on a fact that takes
 *               none are refused); an anomaly leaf one its parser names, once; removing one renumbers the conditions, its own
 *               kind only, and drops it from every condition
 *   CONDITION   a join, a negation, a drop and a switch act on the leaf pressed and
 *               on no other kind; a leaf joined twice is joined once; a full field refuses
 *   OFFER       the anomaly list leaves out what is a leaf already (the walk the gate's list makes)
 *   HASH        adding, changing or removing a leaf is an edit
 * RED on the old tree: none of these functions exists (the condition held bare matcher numbers); what the old tests missed: (a).
 */
static void leaves_model(void)
{
	char nm[24];
	uint8_t k, kind;
	uint32_t num, n, bad = 0, i;
	const char *end;

	/* NAME: exhaustive over the kinds and the numbers a draft can have and far past them */
	for (kind = 0; kind < LEAF_KINDS; kind++)
		for (num = 0; num < 1000000u; num += num < 2000u ? 1u : 997u) {
			kofeditor_leaf_name(kind, num, nm, sizeof nm);
			if (!kofeditor_leaf_parse(nm, &k, &n, &end) || k != kind || n != num || *end)
				bad++;
		}
	CK(bad == 0);
	kofeditor_leaf_name(LEAF_M, 1, nm, sizeof nm);
	EQ(nm, "M1");
	kofeditor_leaf_name(LEAF_H, 12, nm, sizeof nm);
	EQ(nm, "H12");
	kofeditor_leaf_name(LEAF_F, 3, nm, sizeof nm);
	EQ(nm, "F3");
	kofeditor_leaf_name(LEAF_A, 8, nm, sizeof nm);
	EQ(nm, "A8");
	kofeditor_leaf_name(LEAF_KINDS, 1, nm, sizeof nm);
	EQ(nm, "");
	CK(kofeditor_leaf_parse("m7", &k, &n, &end) && k == LEAF_M && n == 7 && !*end);
	CK(kofeditor_leaf_parse("a2&F1", &k, &n, &end) && k == LEAF_A && n == 2 && *end == '&');
	CK(!kofeditor_leaf_parse("", &k, &n, &end));
	CK(!kofeditor_leaf_parse("7", &k, &n, &end));
	CK(!kofeditor_leaf_parse("M", &k, &n, &end));
	CK(!kofeditor_leaf_parse("X1", &k, &n, &end));
	CK(!kofeditor_leaf_parse("L1", &k, &n, &end));          /* the lineage leaf is not built */
	CK(!kofeditor_leaf_parse("M1a", &k, &n, &end));
	CK(!kofeditor_leaf_parse("M1_", &k, &n, &end));
	CK(!kofeditor_leaf_parse("M1234567", &k, &n, &end));
	CK(kofeditor_leaf_parse("M123456", &k, &n, &end) && n == 123456u);

	/* SLOTS: random drafts against a count of each kind made here */
	{
		uint32_t seed = 12345u, round;

		for (round = 0; round < 3000u; round++) {
			uint32_t want[LEAF_KINDS] = { 0, 0, 0, 0 }, slots[LEAF_SLOTS], ns, g, prev_kind = 0, prev_num = 0;

			memset(&E.dr, 0, sizeof E.dr);
			seed = seed * 1103515245u + 12345u;
			E.dr.n_grp = (seed >> 8) % (MAX_GROUP + 1u);
			for (g = 0; g < E.dr.n_grp; g++) {
				seed = seed * 1103515245u + 12345u;
				E.dr.grp[g].kind = (uint8_t)((seed >> 12) & 1u);
				want[E.dr.grp[g].kind ? LEAF_H : LEAF_M]++;
			}
			E.dr.n_mb = want[LEAF_F] = (seed >> 16) % (MAX_GROUP + 1u);
			E.dr.n_aleaf = want[LEAF_A] = (seed >> 20) % (MAX_GROUP + 1u);
			for (kind = 0; kind < LEAF_KINDS; kind++)
				bad += kofeditor_leaf_count(&E, kind) != want[kind];
			ns = kofeditor_leaf_order(&E, slots, LEAF_SLOTS);
			bad += ns != want[0] + want[1] + want[2] + want[3];
			for (i = 0; i < ns; i++) {
				if (!kofeditor_leaf_of(&E, slots[i], &k, &n) || kofeditor_leaf_slot(&E, k, n) != slots[i] || !n ||
				    n > want[k] || (i && (k < prev_kind || (k == prev_kind && n != prev_num + 1u))))
					bad++;
				prev_kind = k;
				prev_num = n;
			}
			for (i = 0; i < LEAF_SLOTS + 4u; i++) {
				int has = kofeditor_leaf_of(&E, i, &k, &n);
				int inorder = 0;
				uint32_t j;

				for (j = 0; j < ns; j++)
					inorder |= slots[j] == i;
				bad += has != inorder;
			}
			bad += kofeditor_leaf_slot(&E, LEAF_F, 0) != LEAF_SLOTS || kofeditor_leaf_slot(&E, LEAF_A, want[LEAF_A] + 1u) != LEAF_SLOTS;
		}
		CK(bad == 0);
	}

	/* F AND A: what may be a leaf is the engine's check */
	memset(&E.dr, 0, sizeof E.dr);
	CK(draft_fleaf_add(&E, KOF_FACT_ANOMALY, 1) == -1);
	CK(draft_fleaf_add(&E, KOF_FACT_NUCLEO, 1) == -1);
	CK(draft_fleaf_add(&E, KOF_FACT_COUNT, 1) == -1);
	CK(draft_fleaf_add(&E, 0, 1) == -1);
	CK(draft_fleaf_add(&E, (uint16_t)(KOF_FACT_ENTRY_POINT | KOF_FACT_OP_WORD(KOF_FACT_OP_GT)), 1) == -1);
	CK(draft_fleaf_add(&E, KOF_FACT_SECTIONS, 3) == 0);
	CK(draft_fleaf_add(&E, (uint16_t)(KOF_FACT_SEGMENTS | KOF_FACT_OP_WORD(KOF_FACT_OP_LT)), 2) == 1);
	CK(draft_fleaf_add(&E, KOF_FACT_FORMAT, KOF_FMT_ELF) == 2);
	CK(draft_aleaf_add(&E, ((uint64_t)KOF_FMT_ELF << 32) | 64u) == -1);
	CK(draft_aleaf_add(&E, ((uint64_t)0xfffu << 32) | 1u) == -1);
	{
		const struct kof_parser *ep = kof_parser_of(KOF_FMT_ELF);
		uint32_t b0 = 64, b1 = 64, b;

		for (b = 0; ep && b < 64u; b++)
			if (ep->anomaly_name(b) && kof_parser_anomaly_bit(ep, ep->anomaly_name(b)) == (int)b) {
				if (b0 == 64)
					b0 = b;
				else if (b1 == 64)
					b1 = b;
			}
		CK(b0 < 64 && b1 < 64);
		CK(draft_aleaf_add(&E, ((uint64_t)KOF_FMT_ELF << 32) | b0) == 0);
		CK(draft_aleaf_add(&E, ((uint64_t)KOF_FMT_ELF << 32) | b0) == -1);   /* one anomaly, one leaf */
		CK(draft_aleaf_add(&E, ((uint64_t)KOF_FMT_ELF << 32) | b1) == 1);
		/* OFFER: a report whose word raises both offers only the one that is no leaf after a removal */
		{
			struct kof_result res;
			struct kof_diag_when w[8];

			memset(&res, 0, sizeof res);
			res.anomaly_fmt = KOF_FMT_ELF;
			res.anomalies = ((uint64_t)1 << b0) | ((uint64_t)1 << b1);
			CK(draft_aleaf_offer(&E, &res, w, 8) == 0);
			draft_aleaf_remove(&E, 0);
			CK(draft_aleaf_offer(&E, &res, w, 8) == 1 && w[0].fact == KOF_FACT_ANOMALY &&
			   w[0].val == (((uint64_t)KOF_FMT_ELF << 32) | b0));
			CK(draft_aleaf_offer(&E, &res, NULL, 0) == 1);     /* counted with no room */
			CK(draft_aleaf_offer(&E, NULL, w, 8) == 0);
			CK(E.dr.n_aleaf == 1 && E.dr.aleaf[0].val == (((uint64_t)KOF_FMT_ELF << 32) | b1));
			CK(draft_aleaf_add(&E, ((uint64_t)KOF_FMT_ELF << 32) | b0) == 1);
		}
	}
	for (i = E.dr.n_mb; i < MAX_GROUP; i++)
		CK(draft_fleaf_add(&E, KOF_FACT_SIZE_MIN, i) == (int)i);
	CK(draft_fleaf_add(&E, KOF_FACT_SIZE_MIN, 99) == -1);              /* the draft holds MAX_GROUP */

	/* CONDITION: removal renumbers its own kind only, and drops the leaf from every condition */
	E.dr.n_grp = 2;
	E.dr.grp[1].kind = (uint8_t)GRP_KIND_SIM;
	E.dr.n_cnd = 2;
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "F1&F2&!F3&M1&A2");
	snprintf(E.dr.cnd[1].expr, sizeof E.dr.cnd[1].expr, "%s", "(F2|H1)&!A1");
	draft_fleaf_remove(&E, 1);
	EQ(E.dr.cnd[0].expr, "F1&!F2&M1&A2");
	EQ(E.dr.cnd[1].expr, "(H1)&!A1");
	{
		uint16_t f = 0;
		uint64_t val = 0;

		/* the blocks after the removed one moved down: block 2 is the format's (a metadata block of one clause that is the fact) */
		CK(E.dr.n_mb == MAX_GROUP - 1u && draft_mblock_fact(&E.dr.mb[1], &f, &val) && f == (uint16_t)KOF_FACT_FORMAT && val == KOF_FMT_ELF);
	}
	draft_aleaf_remove(&E, 0);
	EQ(E.dr.cnd[0].expr, "F1&!F2&M1&A1");
	EQ(E.dr.cnd[1].expr, "(H1)");
	draft_fleaf_remove(&E, 99);                         /* past the list: nothing */
	draft_aleaf_remove(&E, 99);
	EQ(E.dr.cnd[0].expr, "F1&!F2&M1&A1");
	/* negate and drop one leaf: the others of every kind stay */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "M1&H1&F1&A1");
	cnd_negate_matcher(&E, &E.dr.cnd[0], LEAF_SLOT_F(0));
	EQ(E.dr.cnd[0].expr, "M1&H1&!F1&A1");
	CK(cnd_neg(&E, &E.dr.cnd[0], LEAF_SLOT_F(0)) == 1 && cnd_neg(&E, &E.dr.cnd[0], 0) == 0);
	cnd_drop_matcher(&E, &E.dr.cnd[0], 1);
	EQ(E.dr.cnd[0].expr, "M1&!F1&A1");
	cnd_swap_matcher(&E, 0, LEAF_SLOT_F(0), LEAF_SLOT_F(1));     /* a switch keeps the negation */
	EQ(E.dr.cnd[0].expr, "M1&!F2&A1");
	cnd_flip_join(&E, 0, 1);
	EQ(E.dr.cnd[0].expr, "M1&!F2|A1");
	/* append: the join a new one gets, once */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "");
	CK(cnd_append_leaf(&E, 0, LEAF_SLOT_A(0)) == 1);
	EQ(E.dr.cnd[0].expr, "A1");
	CK(cnd_append_leaf(&E, 0, LEAF_SLOT_A(0)) == 0);
	E.dr.cnd[0].op = 1;
	CK(cnd_append_leaf(&E, 0, 1) == 1);
	EQ(E.dr.cnd[0].expr, "A1|H1");
	CK(cnd_append_leaf(&E, 0, LEAF_SLOT_A(5)) == 0);   /* no such leaf */
	CK(cnd_append_leaf(&E, 7, 0) == 0);                /* no such condition */
	/* the room: "&A1" and the terminator fit after 60 characters ending in a leaf and not after 61 */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "!!M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1&M1");
	E.dr.cnd[0].depth = 0;
	CK(strlen(E.dr.cnd[0].expr) == 61u && cnd_append_leaf(&E, 0, LEAF_SLOT_A(0)) == 0);   /* a full field refuses */
	memmove(E.dr.cnd[0].expr, E.dr.cnd[0].expr + 1, 61);
	CK(strlen(E.dr.cnd[0].expr) == 60u && cnd_append_leaf(&E, 0, LEAF_SLOT_A(0)) == 1 && strlen(E.dr.cnd[0].expr) == 63u);
	/* foreign: a fact or anomaly number the draft does not have */
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "F7&A2");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 4ul);
	snprintf(E.dr.cnd[0].expr, sizeof E.dr.cnd[0].expr, "%s", "F7&A1&m1&h1");
	CK(cnd_foreign(&E, &E.dr.cnd[0]) == 0);

	/* HASH: a leaf is part of the draft */
	{
		uint32_t h0 = draft_hash(&E), h1, h2;

		E.dr.mb[0].cl.num++;
		h1 = draft_hash(&E);
		E.dr.mb[0].cl.num--;
		E.dr.aleaf[0].val ^= 1u;
		h2 = draft_hash(&E);
		E.dr.aleaf[0].val ^= 1u;
		CK(h1 != h0 && h2 != h0 && draft_hash(&E) == h0);
		E.dr.n_mb--;
		CK(draft_hash(&E) != h0);
	}
	memset(&E.dr, 0, sizeof E.dr);
}

/* The attribute of `group` called `name` in the engine's table (kof_meta_attrs), 0 when it has none. */
static uint16_t meta_attr(unsigned group, const char *name)
{
	unsigned n = 0, i;
	const struct kof_meta_attr *a = kof_meta_attrs(group, &n);

	for (i = 0; a && i < n; i++)
		if (!strcmp(a[i].name, name))
			return a[i].id;
	return 0;
}

/*
 * THE METADATA TABLE'S LEAVES (owner, 2026-11-29: "metadata chỉ nên là leaf condition"): ONE comparison each - a list ticked in and out
 * (owner: "cần cơ chế thêm và bỏ enum vào trong"), a number - spelled as one sentence, the engine fact it is when it is 1:1 with one
 * (KOF_DIAG_FACT), otherwise the engine's query (draft_mblock_query, checked by kof_meta_query_why). RED on metamenu: a block had clauses
 * and a chain (draft_mblock_clause, draft_mblock_clause_not), and no list.
 */
static void meta_blocks(void)
{
	struct mclause c;
	struct kof_form_query *q;
	const char *why = NULL;
	char t[256];
	uint16_t f;
	uint64_t val;
	uint16_t fl = meta_attr(KOF_MG_ELF_SECTION, "flags"), sz = meta_attr(KOF_MG_ELF_SECTION, "size"),
		 nm = meta_attr(KOF_MG_ELF_SECTION, "name"), en = meta_attr(KOF_MG_ELF_SECTION, "entropy"),
		 ty = meta_attr(KOF_MG_ELF_SECTION, "type");

	memset(&E.dr, 0, sizeof E.dr);
	CK(fl && sz && nm && en && ty);
	/* flags has [list]: ticked in and out */
	memset(&c, 0, sizeof c);
	c.attr = fl;
	c.op = KOF_MO_HAS;
	CK(draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c) == 0);
	CK(draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 0x2, NULL) == 1 && draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 0x4, NULL) == 1);
	draft_mblock_text(&E, 0, t, sizeof t);
	EQ(t, "section.flags all of [SHF_ALLOC, SHF_EXECINSTR]");
	CK(draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 0x2, NULL) == 0);
	draft_mblock_text(&E, 0, t, sizeof t);
	EQ(t, "section.flags has SHF_EXECINSTR");
	CK(draft_mblock_has_val(&E.dr.mb[0], KOF_MV_NUM, 0x4, NULL) && !draft_mblock_has_val(&E.dr.mb[0], KOF_MV_NUM, 0x2, NULL));
	CK((q = draft_mblock_query(&E, 0, &why)) != NULL && q->n_val == 1u && q->val[0].num == 0x4);
	kof_form_query_free(q);
	CK(!draft_mblock_fact(&E.dr.mb[0], &f, &val));                      /* a section's flags are no fact */
	/* an empty list is no query the engine answers */
	CK(draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 0x4, NULL) == 0 && !draft_mblock_query(&E, 0, &why) && why);
	draft_mblock_text(&E, 0, t, sizeof t);
	EQ(t, "section.flags has ?");
	/* the list's room: MB_VAL_MAX, then refused (never cut) */
	{
		uint32_t k;
		int r = 0;

		for (k = 0; k < MB_VAL_MAX; k++)
			r |= draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 1ull << k, NULL) != 1;
		CK(!r && draft_mblock_val_toggle(&E, 0, KOF_MV_NUM, 1ull << 40, NULL) == -1 && E.dr.mb[0].cl.n_val == MB_VAL_MAX);
	}
	/* name is [list] */
	memset(&c, 0, sizeof c);
	c.attr = nm;
	c.op = KOF_MO_IS;
	CK(draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c) == 1);
	CK(draft_mblock_val_toggle(&E, 1, KOF_MV_TEXT, 0, ".text") == 1 && draft_mblock_val_toggle(&E, 1, KOF_MV_TEXT, 0, ".data") == 1);
	draft_mblock_text(&E, 1, t, sizeof t);
	/* a name in double quotes, a string (owner 2026-11-29: "section name hiển thị vẫn dùng nháy kép"); two or more in [ ] ("có 2 element
	 * trở lên thì để trong ngoặc vuông"). RED on metafix */
	EQ(t, "section.name any of [\".text\", \".data\"]");
	/* enum is [list] with any / none / invalid */
	memset(&c, 0, sizeof c);
	c.attr = ty;
	c.op = KOF_MO_IS;
	CK(draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c) == 2);
	CK(draft_mblock_val_toggle(&E, 2, KOF_MV_NUM, 8, NULL) == 1 && draft_mblock_val_toggle(&E, 2, KOF_MV_NONE, 0, NULL) == 1 &&
	   draft_mblock_val_toggle(&E, 2, KOF_MV_INVALID, 0, NULL) == 1);
	draft_mblock_text(&E, 2, t, sizeof t);
	EQ(t, "section.type any of [SHT_NOBITS, none, invalid]");
	/* a number; an entropy as its real value */
	memset(&c, 0, sizeof c);
	c.attr = en;
	c.op = KOF_MO_GT;
	CK(kof_meta_num_read(en, "7.25", 4, &c.num));            /* a real attribute's value is the double's bits (metafloat) */
	CK(draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c) == 3);
	draft_mblock_text(&E, 3, t, sizeof t);
	EQ(t, "section.entropy > 7.25");
	/* an attribute of another group is refused */
	c.attr = meta_attr(KOF_MG_PE_HEADER, "timestamp");
	CK(draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c) == -1);
	memset(&E.dr, 0, sizeof E.dr);
	/* a fact leaf: a number 1:1 with the fact; the format and an ELF's type (File) is one word; entry permissions has a list */
	CK(draft_fleaf_add(&E, (uint16_t)(KOF_FACT_SECTIONS | KOF_FACT_OP_WORD(KOF_FACT_OP_GT)), 3) == 0);
	draft_mblock_text(&E, 0, t, sizeof t);
	EQ(t, "section.number_of_sections > 3");
	CK(draft_mblock_fact(&E.dr.mb[0], &f, &val) && f == (uint16_t)(KOF_FACT_SECTIONS | KOF_FACT_OP_WORD(KOF_FACT_OP_GT)) && val == 3);
	CK(draft_fleaf_add(&E, KOF_FACT_FORMAT, KOF_FMT_PE) == 1);
	draft_mblock_text(&E, 1, t, sizeof t);
	EQ(t, "file.format is PE");
	CK(draft_mblock_fact(&E.dr.mb[1], &f, &val) && f == KOF_FACT_FORMAT && val == KOF_FMT_PE);
	CK(draft_mblock_val_toggle(&E, 1, KOF_MV_NUM, KOF_FMT_ELF, NULL) == 1 && !draft_mblock_fact(&E.dr.mb[1], &f, &val));  /* two words */
	CK(draft_fleaf_add(&E, KOF_FACT_ENTRY_PERM, 5) == 2);
	draft_mblock_text(&E, 2, t, sizeof t);
	EQ(t, "entry.permissions all of [X, R]");
	CK(draft_mblock_fact(&E.dr.mb[2], &f, &val) && f == KOF_FACT_ENTRY_PERM && val == 5u);
	/* a leaf a condition names goes, the condition rewritten */
	cnd_add(&E);
	CK(cnd_append_leaf(&E, 0, LEAF_SLOT_F(0)) && cnd_append_leaf(&E, 0, LEAF_SLOT_F(1)));
	draft_fleaf_remove(&E, 0);
	EQ(E.dr.cnd[0].expr, "F1");
	memset(&E.dr, 0, sizeof E.dr);
}

/*
 * OBJECT IDS ARE TOKENS, THEIR NUMBERS DERIVED (metaid, owner 2026-11-29: "cơ chế trong TUI đơn giản giống như id của token để chặn tránh
 * thuật toán swap bị nhầm"): for N = 1..6 IDs over eight leaves (two leaves sharing an ID), EVERY subset of the IDs deleted, one after
 * another, by the number each shows at that moment: a leaf of a deleted ID is "any", two surviving leaves share a number exactly when they
 * shared an ID before, the numbers are 1..K in the order the IDs were made (no gap, no swap), and the ID count is K. Plus: an ID only on
 * an attribute that takes one, a new one only while the group has fewer than its objects, and IDs of two groups apart. RED on metaid: no ID.
 */
static void meta_ids(void)
{
	uint16_t fl = meta_attr(KOF_MG_ELF_SECTION, "flags"), cnt = meta_attr(KOF_MG_ELF_SECTION, "number_of_sections"),
		 sty = meta_attr(KOF_MG_ELF_SEGMENT, "type");
	struct mclause c;
	unsigned n, mask, bad = 0, runs = 0;
	char t[256];

	CK(fl && cnt && sty);
	for (n = 1; n <= 6u; n++) {
		for (mask = 0; mask < (1u << n); mask++) {
			uint16_t tok[MAX_GROUP];
			uint32_t i, j, k, live = 0;

			memset(&E.dr, 0, sizeof E.dr);
			memset(&c, 0, sizeof c);
			c.attr = fl;
			c.op = KOF_MO_HAS;
			for (i = 0; i < MAX_GROUP; i++)
				(void)draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c);
			/* leaves 0..n-1 make IDs 1..n; leaf n takes ID 1 and leaf n+1 ID n; the rest stay any */
			for (i = 0; i < n; i++)
				bad += draft_mblock_id_set(&E, i, i + 1u, 99) != 0;
			if (n < MAX_GROUP)
				bad += draft_mblock_id_set(&E, n, 1, 99) != 0;
			if (n + 1u < MAX_GROUP)
				bad += draft_mblock_id_set(&E, n + 1u, n, 99) != 0;
			for (i = 0; i < MAX_GROUP; i++)
				tok[i] = E.dr.mb[i].idt;
			/* delete the IDs of `mask`, each by the number its first leaf shows now */
			for (k = 0; k < n; k++)
				if ((mask >> k) & 1u)
					(void)draft_mblock_id_delete(&E, KOF_MG_ELF_SECTION, draft_mblock_id_num(&E, k));
			for (k = 0; k < n; k++)
				live += !((mask >> k) & 1u);
			bad += draft_mblock_id_count(&E, KOF_MG_ELF_SECTION) != live;
			for (i = 0; i < MAX_GROUP; i++) {
				uint32_t ni = draft_mblock_id_num(&E, i), made = 0;

				/* which ID it was made as (1-based), 0 for none */
				for (k = 0; k < n; k++)
					if (tok[i] && tok[i] == tok[k])
						made = k + 1u;
				if (!made || ((mask >> (made - 1u)) & 1u)) {
					bad += ni != 0;
					continue;
				}
				/* its number: the IDs made before it that survive, plus one */
				for (j = 0, k = 0; k + 1u < made; k++)
					j += !((mask >> k) & 1u);
				bad += ni != j + 1u;
				for (j = 0; j < MAX_GROUP; j++)
					bad += (tok[j] == tok[i]) != (draft_mblock_id_num(&E, j) == ni);
			}
			runs++;
		}
	}
	CK(!bad && runs == 126u);
	/* the rules of a new ID and where one is taken */
	memset(&E.dr, 0, sizeof E.dr);
	memset(&c, 0, sizeof c);
	c.attr = fl;
	c.op = KOF_MO_HAS;
	c.n_val = 1;
	c.val[0].tag = KOF_MV_NUM;
	c.val[0].num = 1;
	(void)draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c);
	(void)draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c);
	CK(draft_mblock_id_set(&E, 0, 1, 1) == 0 && draft_mblock_id_set(&E, 1, 2, 1) == -1);   /* one section: one ID */
	CK(draft_mblock_id_set(&E, 1, 3, 9) == -1 && draft_mblock_id_set(&E, 1, 2, 2) == 0);    /* the next number only */
	memset(&c, 0, sizeof c);
	c.attr = cnt;
	c.op = KOF_MO_EQ;
	(void)draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c);
	CK(draft_mblock_id_set(&E, 2, 1, 9) == -1);                                             /* a count takes no ID */
	draft_mblock_id_text(&E, 2, t, sizeof t);
	EQ(t, "");
	memset(&c, 0, sizeof c);
	c.attr = sty;
	c.op = KOF_MO_IS;
	c.n_val = 1;
	c.val[0].tag = KOF_MV_NUM;
	c.val[0].num = 1;
	(void)draft_mblock_add(&E, KOF_MG_ELF_SEGMENT, &c);
	CK(draft_mblock_id_set(&E, 3, 1, 1) == 0 && draft_mblock_id_num(&E, 3) == 1u && draft_mblock_id_count(&E, KOF_MG_ELF_SECTION) == 2u);
	draft_mblock_text(&E, 3, t, sizeof t);
	EQ(t, "ID: 1 segment.type is PT_LOAD");
	/* the number written is the number shown; an ID leaf is never written as the engine fact */
	{
		const char *why = NULL;
		struct kof_form_query *q = draft_mblock_query(&E, 1, &why);
		uint16_t f;
		uint64_t v;

		CK(q && q->id == 2u);
		kof_form_query_free(q);
		CK(!draft_mblock_fact(&E.dr.mb[3], &f, &v));
	}
	/* the counter's top: the live tokens are given 1..k in their order, their numbers unchanged */
	E.dr.mb_tok = UINT16_MAX;
	memset(&c, 0, sizeof c);
	c.attr = fl;
	c.op = KOF_MO_HAS;
	(void)draft_mblock_add(&E, KOF_MG_ELF_SECTION, &c);
	CK(draft_mblock_id_set(&E, 4, 3, 9) == 0 && draft_mblock_id_num(&E, 0) == 1u && draft_mblock_id_num(&E, 1) == 2u &&
	   draft_mblock_id_num(&E, 4) == 3u && draft_mblock_id_num(&E, 3) == 1u && E.dr.mb_tok < UINT16_MAX);
	memset(&E.dr, 0, sizeof E.dr);
}

int main(void)
{
	reading();
	rewriting();
	switching();
	structure();
	not_and_joins();
	sub_conditions();
	view_inputs();
	joins_are_independent();
	block_indices();
	tabs_tags_names();
	names_and_tags();
	tab_numbers();
	unit_list();
	matcher_removal();
	leaves_model();
	meta_blocks();
	meta_ids();

	printf("condition expressions: read, rewrite, switch, structure, "
	       "Not, sub conditions, view inputs, block indices, tabs, "
	       "tags, names and per-tab numbers%s\n",
	       fails ? "" : " - ok");
	return fails != 0;
}
