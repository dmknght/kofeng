#define _GNU_SOURCE

/*
 * kofeditor_meta.c - the Metadata table's leaves (struct mblock, owner 2026-11-29: "metadata chỉ nên là leaf condition để condition phức
 * tạp hơn trong block condition"): made, their list of values ticked in and out, spelled as a sentence, made into the engine's query, and
 * read as the engine fact a leaf is when it is one. A leaf is the F leaf a condition names (kofeditor_leaf.c); its logic and its
 * negation are the condition's.
 *
 * NOTHING HERE KNOWS AN ATTRIBUTE: the groups, the attributes, their types, operators, words and numbers are the engine's (kof_meta_*,
 * detectors/linkage/kofmeta.h), and so is the query a leaf becomes (struct kof_form_query, checked by kof_meta_query_why).
 *
 * A part of the diagnose panel's draft model (see kofeditor.h); the types and what the parts share are in kofeditor_private.h.
 */

#include "kofeditor_private.h"
#include "../libkofeng/detectors/linkage/kofdiag.h"
#include "../libkofeng/detectors/linkage/kofmeta.h"
#include "../libkofeng/databases/pack/diagform.h"
#include "../libkofeng/databases/diagsrc.h"

int draft_mblock_add(struct kof_editor *e, uint8_t group, const struct mclause *c)
{
	const struct kof_meta_attr *a = c ? kof_meta_attr(c->attr) : NULL;
	struct mblock *b;

	if (!e || e->dr.n_mb >= MAX_GROUP || group >= KOF_MG_COUNT || !a || a->group != group || c->n_val > MB_VAL_MAX)
		return -1;
	b = &e->dr.mb[e->dr.n_mb];
	memset(b, 0, sizeof *b);
	b->group = group;
	b->cl = *c;
	return (int)e->dr.n_mb++;
}

static int val_same(const struct mval *v, uint8_t tag, uint64_t num, const char *text)
{
	return v->tag == tag && (tag != KOF_MV_NUM || v->num == num) && (tag != KOF_MV_TEXT || !strcmp(v->text, text ? text : ""));
}

int draft_mblock_has_val(const struct mblock *b, uint8_t tag, uint64_t num, const char *text)
{
	uint32_t k;

	for (k = 0; b && k < b->cl.n_val && k < MB_VAL_MAX; k++)
		if (val_same(&b->cl.val[k], tag, num, text))
			return 1;
	return 0;
}

/* A value ticked in (1) or out (0) of leaf bi's list (owner: "cần cơ chế thêm và bỏ enum vào trong là được"); -1 when the list is full
 * or there is no such leaf. */
int draft_mblock_val_toggle(struct kof_editor *e, uint32_t bi, uint8_t tag, uint64_t num, const char *text)
{
	struct mclause *c;
	uint32_t k;

	if (!e || bi >= e->dr.n_mb || bi >= MAX_GROUP || tag >= KOF_MV_COUNT)
		return -1;
	c = &e->dr.mb[bi].cl;
	for (k = 0; k < c->n_val && k < MB_VAL_MAX; k++)
		if (val_same(&c->val[k], tag, num, text)) {
			memmove(&c->val[k], &c->val[k + 1u], (c->n_val - k - 1u) * sizeof c->val[0]);
			c->n_val--;
			return 0;
		}
	if (c->n_val >= MB_VAL_MAX)
		return -1;
	memset(&c->val[c->n_val], 0, sizeof c->val[0]);
	c->val[c->n_val].tag = tag;
	c->val[c->n_val].num = tag == KOF_MV_NUM ? num : 0u;
	if (tag == KOF_MV_TEXT)
		snprintf(c->val[c->n_val].text, sizeof c->val[0].text, "%s", text ? text : "");
	c->n_val++;
	return 1;
}

/*
 * THE ENGINE FACT A LEAF IS, when it is one (kof_meta_fact): a number compared with a number, an enum "is" one word, flags "has" a list of
 * flags (the fact's value is their bits). 1 with *fact and *val set: the generator writes it as KOF_DIAG_FACT, so a leaf saved before is
 * the same record; 0 otherwise, and the leaf is a KOF_META (form_meta, kofeditor_form.c).
 */
int draft_mblock_fact(const struct mblock *b, uint16_t *fact, uint64_t *val)
{
	const struct kof_meta_attr *a = b ? kof_meta_attr(b->cl.attr) : NULL;
	uint64_t v = 0;
	uint32_t k;

	if (!a || b->idt || !kof_meta_fact(b->cl.attr, b->cl.op, fact))
		return 0;
	if (a->type == KOF_MT_NUM) {
		*val = b->cl.num;
		return 1;
	}
	if (!b->cl.n_val || (a->type != KOF_MT_FLAGS && b->cl.n_val != 1u))
		return 0;
	for (k = 0; k < b->cl.n_val; k++) {
		if (b->cl.val[k].tag != KOF_MV_NUM)
			return 0;
		v |= b->cl.val[k].num;
	}
	*val = a->type == KOF_MT_FLAGS ? v : b->cl.val[0].num;
	return 1;
}

/* THE QUERY A LEAF IS (struct kof_form_query), checked by the engine's own check: what Save writes is what the reader and the loader take.
 * NULL with the reason when the engine would not answer it. */
struct kof_form_query *draft_mblock_query(const struct kof_editor *e, uint32_t bi, const char **why)
{
	const struct mblock *b = e && bi < e->dr.n_mb && bi < MAX_GROUP ? &e->dr.mb[bi] : NULL;
	const struct kof_meta_attr *a = b ? kof_meta_attr(b->cl.attr) : NULL;
	struct kof_form_query *q;
	uint32_t k;

	if (!a) {
		*why = "it names a metadata attribute the engine does not have";
		return NULL;
	}
	if (!(q = kof_form_query_new(a->type == KOF_MT_NUM ? 0u : b->cl.n_val))) {
		*why = "out of memory";
		return NULL;
	}
	q->group = b->group;
	q->attr = b->cl.attr;
	q->op = b->cl.op;
	q->id = (uint8_t)draft_mblock_id_num(e, bi);     /* the number shown is the number written (owner: "id number được hiển thị sẽ được sử dụng") */
	if (a->type == KOF_MT_NUM)
		q->num = b->cl.num;
	for (k = 0; a->type != KOF_MT_NUM && k < q->n_val; k++) {
		const struct mval *v = &b->cl.val[k];
		size_t tl = v->tag == KOF_MV_TEXT ? strnlen(v->text, sizeof v->text) : 0u;

		q->val[k].tag = v->tag;
		q->val[k].num = v->tag == KOF_MV_NUM ? v->num : 0u;
		q->val[k].text_n = (uint8_t)(tl < sizeof v->text ? tl : 0u);
		memcpy(q->val[k].text, v->text, q->val[k].text_n);
	}
	if ((*why = kof_meta_query_why(q)) != NULL) {
		kof_form_query_free(q);
		return NULL;
	}
	return q;
}

/* The group a leaf is about, as its sentence starts: "file", "entry", "section", "segment", "header", "directory", "imports"... */
void draft_mblock_object(const struct mblock *b, char *out, size_t cap)
{
	const char *w;

	switch (b->group) {
	case KOF_MG_FILE:         w = "file"; break;
	case KOF_MG_ENTRY:        w = "entry"; break;
	case KOF_MG_ELF_SECTION:
	case KOF_MG_PE_SECTION:   w = "section"; break;
	case KOF_MG_ELF_SEGMENT:  w = "segment"; break;
	case KOF_MG_PE_DIR:       w = "directory"; break;
	case KOF_MG_PE_IMPORT:    w = "imports"; break;
	case KOF_MG_PE_EXPORT:    w = "exports"; break;
	case KOF_MG_PE_RESOURCE:  w = "resources"; break;
	case KOF_MG_PE_SIGNATURE: w = "signature"; break;
	default:                  w = "header"; break;
	}
	snprintf(out, cap, "%s", w);
}

/* ---- object IDs (struct mblock.idt) ------------------------------------------------------------------------------------- */

/* The live tokens of group g below t, each once: the rank of t is this plus one. */
static uint32_t tok_below(const struct kof_editor *e, uint8_t g, uint32_t t)
{
	uint32_t i, j, n = 0;

	for (i = 0; i < e->dr.n_mb && i < MAX_GROUP; i++) {
		const struct mblock *b = &e->dr.mb[i];

		if (b->group != g || !b->idt || b->idt >= t)
			continue;
		for (j = 0; j < i; j++)
			if (e->dr.mb[j].group == g && e->dr.mb[j].idt == b->idt)
				break;
		n += j == i;
	}
	return n;
}

uint32_t draft_mblock_id_num(const struct kof_editor *e, uint32_t bi)
{
	const struct mblock *b = e && bi < e->dr.n_mb && bi < MAX_GROUP ? &e->dr.mb[bi] : NULL;

	return b && b->idt ? tok_below(e, b->group, b->idt) + 1u : 0u;
}

uint32_t draft_mblock_id_count(const struct kof_editor *e, uint8_t group)
{
	return e ? tok_below(e, group, 0x10000u) : 0u;
}

/* The token that is number `num` of group g, 0 when there is none. */
static uint16_t tok_of_num(const struct kof_editor *e, uint8_t g, uint32_t num)
{
	uint32_t i;

	for (i = 0; num && i < e->dr.n_mb && i < MAX_GROUP; i++)
		if (e->dr.mb[i].group == g && e->dr.mb[i].idt && draft_mblock_id_num(e, i) == num)
			return e->dr.mb[i].idt;
	return 0;
}

/* A new token, above every live one. Past the counter's top the live tokens are given 1..k in their order (their numbers do not move). */
static uint16_t tok_new(struct kof_editor *e)
{
	uint32_t i;

	if (e->dr.mb_tok == UINT16_MAX) {
		uint16_t map[MAX_GROUP];

		for (i = 0; i < e->dr.n_mb && i < MAX_GROUP; i++)
			map[i] = e->dr.mb[i].idt ? (uint16_t)(draft_mblock_id_num(e, i) + 16u * e->dr.mb[i].group) : 0u;
		for (i = 0; i < e->dr.n_mb && i < MAX_GROUP; i++)
			e->dr.mb[i].idt = map[i];
		e->dr.mb_tok = (uint16_t)(16u * KOF_MG_COUNT);
	}
	return ++e->dr.mb_tok;
}

int draft_mblock_id_set(struct kof_editor *e, uint32_t bi, uint32_t num, uint32_t objects)
{
	struct mblock *b = e && bi < e->dr.n_mb && bi < MAX_GROUP ? &e->dr.mb[bi] : NULL;
	uint32_t have;
	uint16_t t;

	if (!b || !kof_meta_attr_takes_id(b->cl.attr))
		return -1;
	if (!num) {
		b->idt = 0;
		return 0;
	}
	have = draft_mblock_id_count(e, b->group);
	if (num <= have) {
		if (!(t = tok_of_num(e, b->group, num)))
			return -1;
		b->idt = t;
		return 0;
	}
	/* a NEW ID: only while the group has fewer than its objects in the open file (owner: "số lượng id phải limit theo tiêu chuẩn") and
	 * fewer than a query's byte holds */
	if (num != have + 1u || have >= objects || have >= 255u)
		return -1;
	b->idt = tok_new(e);
	return 0;
}

uint32_t draft_mblock_id_delete(struct kof_editor *e, uint8_t group, uint32_t num)
{
	uint16_t t = e ? tok_of_num(e, group, num) : 0u;
	uint32_t i, n = 0;

	for (i = 0; t && i < e->dr.n_mb && i < MAX_GROUP; i++)
		if (e->dr.mb[i].group == group && e->dr.mb[i].idt == t) {
			e->dr.mb[i].idt = 0;
			n++;
		}
	return n;
}

/*
 * THE ONE COMPOSER OF A LEAF (the Metadata table's row and a condition's list both draw from it; owner 2026-11-29: "section.type is hợp lý
 * hơn"): the head `group.attribute` (no elf. / pe.: the group's word), the operator as a person reads it (draft_mclause_op_word) and the
 * value - a number as a person reads it (an entropy 7.25), or the list joined by ", " (names in double quotes, an enum's or a flag's words,
 * any / none / invalid; "?" for an empty list), in [ ] when it holds two or more (owner 2026-11-29: "có 2 element trở lên thì để trong
 * ngoặc vuông"). 0 when there is no such attribute.
 */
int draft_mclause_parts(const struct mblock *b, char *head, size_t hcap, const char **op, char *val, size_t cap)
{
	const struct kof_meta_attr *a;
	const struct mclause *c;
	char obj[24];
	size_t at = 0;
	uint32_t k;

	if (cap)
		val[0] = 0;
	if (hcap)
		head[0] = 0;
	if (!b || !cap || !(a = kof_meta_attr(b->cl.attr)))
		return 0;
	c = &b->cl;
	draft_mblock_object(b, obj, sizeof obj);
	if (hcap)
		snprintf(head, hcap, "%s.%s", obj, a->name);
	*op = draft_mclause_op_word(c, c->op);
	if (a->type == KOF_MT_NUM) {
		(void)kof_meta_num_text(c->attr, c->num, val, cap);
		return 1;
	}
	if (c->n_val > 1u && cap > 2u)
		val[at++] = '[';
	for (k = 0; k < c->n_val && k < MB_VAL_MAX && at + 1u < cap; k++) {
		const struct mval *v = &c->val[k];
		const char *w = v->tag == KOF_MV_TEXT ? v->text : kof_meta_vtag_word(v->tag);
		char num[32];

		if (!w)
			w = kof_meta_word_of(c->attr, v->num);
		if (!w) {
			(void)kof_meta_num_text(c->attr, v->num, num, sizeof num);
			w = num;
		}
		if (v->tag == KOF_MV_TEXT) {
			/* a name is a string, and reads as one: in double quotes, escaped as the source writes it (kof_dsrc_lit_escape, the source
			 * printer's one spelling; a byte it has no spelling for leaves the name as the file has it) (owner 2026-11-29: "section
			 * name hiển thị vẫn dùng nháy kép nhé để biểu thị nó là string name") */
			char esc[2u * sizeof v->text + 8u];

			if (!kof_dsrc_lit_escape((const uint8_t *)w, strlen(w), esc, sizeof esc))
				snprintf(esc, sizeof esc, "%s", w);
			at += (size_t)snprintf(val + at, cap - at, "%s\"%s\"", k ? ", " : "", esc);
		} else {
			at += (size_t)snprintf(val + at, cap - at, "%s%s", k ? ", " : "", w);
		}
		if (at >= cap)
			at = cap - 1u;
	}
	if (c->n_val > 1u && at + 1u < cap) {
		val[at++] = ']';
		val[at] = 0;
	}
	if (!c->n_val)
		snprintf(val, cap, "?");
	return 1;
}

/*
 * THE OPERATOR AS A PERSON READS IT (owner 2026-11-29: "nếu như element trong group thì thay vì is thì tự sửa thành any of. Còn đối với 1
 * element thì sẽ là is"; flags "click được và đổi thành all of"; "flag chỉ 1 cờ thì has cũng được"): a number's own sign; a name's or an
 * enum's "is" with one value and "any of" with more; flags "has" with one flag (all and any are one then), else "all of" (the engine's has)
 * or "any of" (has_any). Only the words: the operator is the engine's (enum kof_meta_op).
 */
const char *draft_mclause_op_word(const struct mclause *c, unsigned op)
{
	unsigned n = c ? c->n_val : 0u;

	if (op == KOF_MO_IS)
		return n > 1u ? "any of" : "is";
	if (op == KOF_MO_HAS || op == KOF_MO_HAS_ANY)
		return n <= 1u ? "has" : op == KOF_MO_HAS ? "all of" : "any of";
	return kof_meta_op_name(op);
}

/* Has the leaf's operator another to switch to? A number's five do, and flags' all of / any of when two or more flags are ticked; is (a
 * name, an enum) and has (one flag) are a plain word with no list (owner 2026-11-29: "Loại bỏ cái clickable với menu của toán tử is"). The
 * operators are the engine's (kof_meta_ops); the table's row and the operator list both ask here. */
int draft_mclause_op_choosable(const struct mclause *c)
{
	const struct kof_meta_attr *a = c ? kof_meta_attr(c->attr) : NULL;
	uint8_t ops[KOF_MO_COUNT];

	if (!a || (a->type == KOF_MT_FLAGS && c->n_val <= 1u))
		return 0;
	return kof_meta_ops(a->type, ops, KOF_MO_COUNT) > 1u;
}

/* The object ID as the row's cell says it: "ID: 2", "ID: any"; empty for an attribute that takes none (no cell). */
void draft_mblock_id_text(const struct kof_editor *e, uint32_t bi, char *out, size_t cap)
{
	uint32_t n = draft_mblock_id_num(e, bi);

	if (!cap)
		return;
	out[0] = 0;
	if (e && bi < e->dr.n_mb && bi < MAX_GROUP && kof_meta_attr_takes_id(e->dr.mb[bi].cl.attr)) {
		if (n)
			snprintf(out, cap, "ID: %u", (unsigned)n);
		else
			snprintf(out, cap, "ID: any");
	}
}

/* THE LEAF AS ONE SENTENCE: `ID: 1 segment.type is PT_LOAD`, `section.name any of [".text", ".data"]` - what a condition's list prints; the
 * ID only when one binds it (an "any" leaf reads as it did). */
void draft_mblock_text(const struct kof_editor *e, uint32_t bi, char *out, size_t cap)
{
	const char *on = "?";
	char head[96], val[400], id[16];

	if (!cap)
		return;
	out[0] = 0;
	if (!e || bi >= e->dr.n_mb || bi >= MAX_GROUP)
		return;
	(void)draft_mclause_parts(&e->dr.mb[bi], head, sizeof head, &on, val, sizeof val);
	id[0] = 0;
	if (draft_mblock_id_num(e, bi))
		draft_mblock_id_text(e, bi, id, sizeof id);
	snprintf(out, cap, "%s%s%s %s %s", id, id[0] ? " " : "", head, on, val);
}
