#define _GNU_SOURCE

/*
 * kofeditor_leaf.c - the leaves of a condition: their one spelling, their numbers within their kind, and the fact and anomaly
 * leaves the draft holds (struct cond, enum draft_leaf_kind; owner, 2026-11-26). An F leaf is a metadata block (kofeditor_meta.c).
 *
 * ONE SPELLING. A leaf is a kind letter and its number within its kind: "M1" is the first string matcher, "H1" the first
 * mutation-block matcher, "F1" the first file metadata or file format fact, "A1" the first anomaly. kofeditor_leaf_name is the
 * one place it is made: the panel draws it, a condition's expression is written in it, and the generator writes the same word
 * into the source (KOF_DIAG_FIND(M1, ...), KOF_DIAG_EXPR(M1 && F1)), which the source reader reads back as the identifier it is.
 * The source keeps the panel's capitals: the reader takes any identifier, so nothing needed lower case.
 *
 * NOTHING HERE WORKS OUT A FACT. A fact leaf is a condition on the engine's fact (kof_diag_fact_value, seeded by the viewer from
 * the engine's value), an anomaly leaf a bit of the engine's anomaly word; which of them the engine publishes is the engine's
 * check (kof_diag_form_leaves_valid), asked here before a leaf is put on the draft.
 *
 * A part of the diagnose panel's draft model (see kofeditor.h); the types and what the parts share are in kofeditor_private.h.
 */

#include "kofeditor_private.h"
#include "../libkofeng/detectors/linkage/kofdiag.h"   /* kof_diag_form_leaves_valid: the engine's check of a leaf */
#include "../libkofeng/detectors/linkage/kofmeta.h"   /* kof_meta_of_fact: the metadata block a fact is */

static const char leaf_letter[LEAF_KINDS] = { 'M', 'H', 'F', 'A' };

void kofeditor_leaf_name(uint8_t kind, uint32_t num, char *out, size_t cap)
{
	if (!out || !cap)
		return;
	if (kind >= LEAF_KINDS)
		out[0] = 0;
	else
		snprintf(out, cap, "%c%u", leaf_letter[kind], (unsigned)num);
}

/* A leaf name read back: the kind letter in either case (an expression is typed into a box), then 1 to 6 digits, and not the
 * start of a longer word. The number is not checked against the draft here: that is cnd_foreign's question. */
int kofeditor_leaf_parse(const char *p, uint8_t *kind, uint32_t *num, const char **end)
{
	uint32_t k, n = 0, digits = 0;
	char up;

	if (!p || !*p)
		return 0;
	up = (char)toupper((unsigned char)*p);
	for (k = 0; k < LEAF_KINDS && leaf_letter[k] != up; k++)
		;
	if (k == LEAF_KINDS)
		return 0;
	for (p++; *p >= '0' && *p <= '9'; p++) {
		if (++digits > 6u)
			return 0;
		n = n * 10u + (uint32_t)(*p - '0');
	}
	if (!digits || isalnum((unsigned char)*p) || *p == '_')
		return 0;
	*kind = (uint8_t)k;
	*num = n;
	if (end)
		*end = p;
	return 1;
}

uint32_t kofeditor_leaf_count(const struct kof_editor *e, uint8_t kind)
{
	switch (kind) {
	case LEAF_M: return grp_tab_count(e, DT_PATTERNS);
	case LEAF_H: return grp_tab_count(e, DT_BLOCKS);
	case LEAF_F: return e->dr.n_mb < MAX_GROUP ? e->dr.n_mb : MAX_GROUP;
	case LEAF_A: return e->dr.n_aleaf < MAX_GROUP ? e->dr.n_aleaf : MAX_GROUP;
	default:     return 0;
	}
}

int kofeditor_leaf_of(const struct kof_editor *e, uint32_t slot, uint8_t *kind, uint32_t *num)
{
	if (slot < MAX_GROUP) {
		if (slot >= e->dr.n_grp)
			return 0;
		*kind = grp_tab(e, slot) == DT_BLOCKS ? (uint8_t)LEAF_H : (uint8_t)LEAF_M;
		*num = grp_loc(e, slot);
		return 1;
	}
	if (slot < LEAF_SLOT_A(0)) {
		if (slot - LEAF_SLOT_F(0) >= kofeditor_leaf_count(e, LEAF_F))
			return 0;
		*kind = LEAF_F;
		*num = slot - LEAF_SLOT_F(0) + 1u;
		return 1;
	}
	if (slot < LEAF_SLOTS && slot - LEAF_SLOT_A(0) < kofeditor_leaf_count(e, LEAF_A)) {
		*kind = LEAF_A;
		*num = slot - LEAF_SLOT_A(0) + 1u;
		return 1;
	}
	return 0;
}

uint32_t kofeditor_leaf_slot(const struct kof_editor *e, uint8_t kind, uint32_t num)
{
	uint32_t g;

	if (!num || num > kofeditor_leaf_count(e, kind))
		return LEAF_SLOTS;
	if (kind == LEAF_F)
		return LEAF_SLOT_F(num - 1u);
	if (kind == LEAF_A)
		return LEAF_SLOT_A(num - 1u);
	for (g = 0; g < e->dr.n_grp; g++) {
		uint8_t k;
		uint32_t n;

		if (kofeditor_leaf_of(e, g, &k, &n) && k == kind && n == num)
			return g;
	}
	return LEAF_SLOTS;
}

uint32_t kofeditor_leaf_order(const struct kof_editor *e, uint32_t *slots, uint32_t cap)
{
	uint32_t n = 0, num;
	uint8_t kind;

	for (kind = 0; kind < LEAF_KINDS; kind++)
		for (num = 1; num <= kofeditor_leaf_count(e, kind); num++) {
			uint32_t s = kofeditor_leaf_slot(e, kind, num);

			if (s < LEAF_SLOTS && n < cap)
				slots[n++] = s;
		}
	return n;
}

/* Every condition loses leaf (kind, num) and the leaves of its kind after it move down one: what removing one means. */
static void leaf_gone(struct kof_editor *e, uint8_t kind, uint32_t num)
{
	uint32_t k;

	for (k = 0; k < e->dr.n_cnd && k < MAX_GROUP; k++) {
		kofeditor_cnd_rewrite(&e->dr.cnd[k], kind, num, kind, 0, KOFEDITOR_CND_DROP);
		kofeditor_cnd_rewrite(&e->dr.cnd[k], kind, num, kind, 0, KOFEDITOR_CND_SHIFT);
	}
}

/* Is (fact, val) a leaf the engine evaluates: the engine's own check of a form's leaf, asked on a form of one leaf. */
static int leaf_valid(uint8_t kind, uint16_t fact, uint64_t val)
{
	struct kof_form *f = kof_form_new();
	struct kof_form_match *m = f ? kof_form_add_match(f, 0) : NULL;
	int ok;

	if (!m) {
		kof_form_free(f);
		return 0;
	}
	m->kind = kind == LEAF_F ? (uint8_t)KOF_FORM_M_FACT : (uint8_t)KOF_FORM_M_ANOMALY;
	m->fact = kind == LEAF_F ? fact : 0u;
	m->val = val;
	ok = kof_diag_form_leaves_valid(f);
	kof_form_free(f);
	return ok;
}

/* A METADATA LEAF THAT IS THE ENGINE FACT (fact, val): the attribute and operator the fact is (kof_meta_of_fact), its value a number or
 * the list the fact's value is (an enum's word, a flag a bit). -1 when the engine does not evaluate the fact or the draft is full. */
int draft_fleaf_add(struct kof_editor *e, uint16_t fact, uint64_t val)
{
	const struct kof_meta_attr *a;
	struct mclause c;
	uint16_t attr;
	uint8_t op;

	if (!e || e->dr.n_mb >= MAX_GROUP || !leaf_valid(LEAF_F, fact, val) || !kof_meta_of_fact(fact, &attr, &op) ||
	    !(a = kof_meta_attr(attr)))
		return -1;
	memset(&c, 0, sizeof c);
	c.attr = attr;
	c.op = op;
	if (a->type == KOF_MT_NUM) {
		c.num = val;
	} else if (a->type == KOF_MT_FLAGS) {
		/* has: every bit of the fact's value, one flag a value of the list */
		uint32_t b;

		for (b = 0; b < 64u && c.n_val < MB_VAL_MAX; b++)
			if ((val >> b) & 1u) {
				c.val[c.n_val].tag = KOF_MV_NUM;
				c.val[c.n_val++].num = 1ull << b;
			}
	} else {
		c.val[0].tag = KOF_MV_NUM;
		c.val[0].num = val;
		c.n_val = 1;
	}
	return draft_mblock_add(e, a->group, &c);
}

int draft_aleaf_add(struct kof_editor *e, uint64_t val)
{
	uint32_t i;

	if (!e || e->dr.n_aleaf >= MAX_GROUP || !leaf_valid(LEAF_A, 0, val))
		return -1;
	/* One anomaly is one leaf: a second of it would say the same thing under two names. */
	for (i = 0; i < e->dr.n_aleaf; i++)
		if (e->dr.aleaf[i].val == val)
			return -1;
	e->dr.aleaf[e->dr.n_aleaf].fact = KOF_FACT_ANOMALY;
	e->dr.aleaf[e->dr.n_aleaf].val = val;
	return (int)e->dr.n_aleaf++;
}

/* Metadata block i goes, every condition naming it rewritten and the blocks after it renumbered. */
void draft_fleaf_remove(struct kof_editor *e, uint32_t i)
{
	if (!e || i >= e->dr.n_mb || i >= MAX_GROUP)
		return;
	leaf_gone(e, LEAF_F, i + 1u);
	memmove(&e->dr.mb[i], &e->dr.mb[i + 1u], (e->dr.n_mb - i - 1u) * sizeof e->dr.mb[0]);
	e->dr.n_mb--;
}

void draft_aleaf_remove(struct kof_editor *e, uint32_t i)
{
	if (!e || i >= e->dr.n_aleaf || i >= MAX_GROUP)
		return;
	leaf_gone(e, LEAF_A, i + 1u);
	memmove(&e->dr.aleaf[i], &e->dr.aleaf[i + 1u], (e->dr.n_aleaf - i - 1u) * sizeof e->dr.aleaf[0]);
	e->dr.n_aleaf--;
}
