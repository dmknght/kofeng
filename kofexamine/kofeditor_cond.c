#define _GNU_SOURCE

/*
 * kofeditor_cond.c - conditions of a draft: the structure a condition holds (its leaves, joins and groups, never typed), the insertion
 * point [+ Add] works at, its sub conditions, and the rewrite verbs (drop, negate, swap, shift).
 *
 * A part of the diagnose panel's draft model (see kofeditor.h for why it is apart from
 * the viewer); the types and what the parts share are in kofeditor_private.h.
 * Moved verbatim from kofeditor.c.
 */

#include "kofeditor_private.h"


/* What this matcher searches: what it was told, or the narrowest that holds
 * what it has. */
/*
 * Does this condition's expression name matcher `g`.
 *
 * Compared as a number rather than a character, because matcher 1 and matcher
 * 12 share a digit and a substring test would report the wrong one - which
 * would show up as a row listing matchers it does not use, and only on drafts
 * big enough that nobody was checking by hand any more.
 *
 * An empty expression names all of them, which is what it generates.
 */
/*
 * The next LEAF NAME in an expression ("M1", "!H2": kofeditor_leaf_parse), and whether it is negated.
 *
 * ONE SCANNER, because every walk over these names has to agree about where a
 * "!" belongs - does this condition name that leaf, is that one negated,
 * rewrite the list without it, renumber it. Written four times it would be four
 * places for the "!" to be lost, and a lost "!" is a condition that generates
 * the opposite of what the panel shows.
 *
 * A "!" negates only the name it actually reaches. "!(" is a parenthesis the
 * author typed around a group, and the group is not this list's to speak for -
 * so it is left to the emitter, which passes it through, and to the drawing,
 * which shows it as "not (".
 *
 * `at` is where the name starts (its letter). Returns 0 at the end of the expression.
 */
static int cnd_next_id(const char **pp, uint8_t *kind, unsigned long *id, int *neg, const char **at)
{
	const char *p = *pp;
	int n = 0;

	while (*p) {
		uint8_t k;
		uint32_t num;
		const char *end;

		if (*p == '!') {
			/* Toggled: form_expr writes every "!" it is given, so "!!M1"
			 * is two negations in the file and must be two here. A "!"
			 * that reaches no name ("!(") is reset by the next byte. */
			n = !n;
			p++;
			while (*p == ' ')
				p++;
			continue;
		}
		/* A name starts a word: the letter of "XM1" is not one. */
		if ((p == *pp || !isalnum((unsigned char)p[-1])) && kofeditor_leaf_parse(p, &k, &num, &end)) {
			*kind = k;
			*id = num;
			*neg = n;
			*at = p;
			*pp = end;
			return 1;
		}
		n = 0;
		p++;
	}
	*pp = p;
	return 0;
}


int cnd_has_id(const struct cond *c, uint8_t kind, uint32_t id)
{
	const char *p = c->expr, *at;
	unsigned long n;
	uint8_t k;
	int neg;

	while (cnd_next_id(&p, &k, &n, &neg, &at))
		if (k == kind && n == (unsigned long)id)
			return 1;
	return 0;
}

/*
 * THE PLACE (plus one) OF THE FIRST WORD THAT IS NO LEAF OF THE DRAFT: a leaf name whose number its kind does not have, a number
 * or a word outside a name. 0 when every word is a leaf. What the generator would otherwise write is a name the source does not
 * declare, or worse a number read as something else.
 */
unsigned long cnd_foreign(const struct kof_editor *e, const struct cond *c)
{
	const char *p = c->expr;

	while (*p) {
		uint8_t k;
		uint32_t num;
		const char *end;

		if (isalnum((unsigned char)*p) || *p == '_') {
			if (!kofeditor_leaf_parse(p, &k, &num, &end) || kofeditor_leaf_slot(e, k, num) >= LEAF_SLOTS)
				return (unsigned long)(p - c->expr) + 1ul;
			p = end;
			continue;
		}
		p++;
	}
	return 0;
}

int cnd_uses(const struct kof_editor *e, const struct cond *c, uint32_t slot)
{
	uint8_t k;
	uint32_t n;

	return kofeditor_leaf_of(e, slot, &k, &n) && cnd_has_id(c, k, n);
}

/*
 * Is this condition asking for that leaf to be ABSENT.
 *
 * Separate from cnd_uses because they are different questions and the panel
 * asks both: a name is drawn when the condition uses it, and drawn with a "!"
 * when the condition wants it missing.
 */
int cnd_neg(const struct kof_editor *e, const struct cond *c, uint32_t slot)
{
	const char *p = c->expr, *at;
	unsigned long n;
	uint8_t k, kind;
	uint32_t num;
	int neg;

	if (!kofeditor_leaf_of(e, slot, &kind, &num) || !cnd_has_id(c, kind, num))
		return 0;
	while (cnd_next_id(&p, &k, &n, &neg, &at))
		if (k == kind && n == (unsigned long)num)
			return neg;
	return 0;
}

/* The verbs of kofeditor_cnd_rewrite (enum kofeditor_cnd_verb) are in kofeditor_private.h. */

/* Cut [from, to) out of an expression with the operator that joined it to its neighbour (the one before it, else the one
 * after), and a group that is left empty with it. Returns where the scan resumes. */
static size_t cnd_cut(char *s, size_t from, size_t to)
{
	for (;;) {
		size_t a = to, b = from;

		while (b && s[b - 1] == ' ')
			b--;
		if (b && (s[b - 1] == '&' || s[b - 1] == '|')) {
			char o = s[--b];

			if (b && s[b - 1] == o)
				b--;
			from = b;
		} else {
			while (s[a] == ' ')
				a++;
			if (s[a] == '&' || s[a] == '|') {
				char o = s[a++];

				if (s[a] == o)
					a++;
				while (s[a] == ' ')
					a++;
				to = a;
			}
		}
		memmove(s + from, s + to, strlen(s + to) + 1u);
		a = from;
		while (s[a] == ' ')
			a++;
		b = from;
		while (b && s[b - 1] == ' ')
			b--;
		if (!b || s[b - 1] != '(' || s[a] != ')')
			return from;
		from = b - 1u;
		to = a + 1u;
		while (from && s[from - 1] == '!')
			from--;
	}
}

void kofeditor_cnd_rewrite(struct cond *c, uint8_t kind, uint32_t id, uint8_t to_kind, uint32_t to, int verb)
{
	char *s = c->expr;
	const char *p = s, *at;
	unsigned long n;
	uint8_t k;
	int neg;

	/* Edited IN PLACE: only the name (or its "!") the verb acts on changes, every other byte stays, so parentheses and
	 * a mix of & and | survive. Nothing is re-written, so no name can be dropped; an edit that would not fit in the field
	 * is not made. Only names of `kind` are touched: M1 and F1 are two leaves. */
	while (cnd_next_id(&p, &k, &n, &neg, &at)) {
		size_t e = (size_t)(p - s), ns = (size_t)(at - s), bs, len, w;
		unsigned long val;
		char name[24];

		if (k != kind || (verb == KOFEDITOR_CND_SHIFT ? n <= (unsigned long)id : n != (unsigned long)id))
			continue;
		bs = ns;
		while (bs && (s[bs - 1] == '!' || s[bs - 1] == ' '))
			bs--;
		while (s[bs] == ' ')
			bs++;
		len = strlen(s);
		if (verb == KOFEDITOR_CND_DROP) {
			p = s + cnd_cut(s, bs, e);
		} else if (verb == KOFEDITOR_CND_NEG && neg) {
			size_t q = ns;

			while (s[--q] != '!')
				;
			memmove(s + q, s + q + 1u, len - q);
			p = s + e - 1u;
		} else if (verb == KOFEDITOR_CND_NEG) {
			if (len + 1u >= sizeof c->expr)
				continue;
			memmove(s + ns + 1u, s + ns, len - ns + 1u);
			s[ns] = '!';
			p = s + e + 1u;
		} else {
			val = verb == KOFEDITOR_CND_SWAP ? (unsigned long)to : n - 1ul;
			kofeditor_leaf_name(verb == KOFEDITOR_CND_SWAP ? to_kind : kind, (uint32_t)val, name, sizeof name);
			w = strlen(name);
			if (len - (e - ns) + w >= sizeof c->expr)
				continue;
			memmove(s + ns + w, s + e, len - e + 1u);
			memcpy(s + ns, name, w);
			p = s + ns + w;
		}
	}
}

/* Take one leaf out of a condition's expression (the leaf stays on the draft). */
void cnd_drop_matcher(const struct kof_editor *e, struct cond *c, uint32_t slot)
{
	uint8_t k;
	uint32_t n;

	if (kofeditor_leaf_of(e, slot, &k, &n))
		kofeditor_cnd_rewrite(c, k, n, k, 0, KOFEDITOR_CND_DROP);
}

/*
 * Flip one matcher between "must be found" and "must be absent".
 *
 * A toggle rather than a set, because the row that opens this menu already
 * shows which way round it is and the menu names the other one. Two calls -
 * negate, then un-negate - leave the expression exactly as they found it.
 */
void cnd_negate_matcher(const struct kof_editor *e, struct cond *c,
			uint32_t slot)
{
	uint8_t k;
	uint32_t n;

	if (kofeditor_leaf_of(e, slot, &k, &n))
		kofeditor_cnd_rewrite(c, k, n, k, 0, KOFEDITOR_CND_NEG);
}

/*
 * Put a different matcher where this one stands, keeping its negation and its place.
 *
 * Not a remove followed by an add: an add goes in at the insertion point, so the negation would be
 * left behind on the way through and "!1 and 2" would come back as "2 and 3".
 * Whether the caller may offer `to` at all - it must not already be in this
 * condition - is cmatch_ok's answer, not this one's. The structure is the author's: nothing is reordered.
 */
void cnd_swap_matcher(struct kof_editor *e, uint32_t ci, uint32_t slot,
		      uint32_t to)
{
	uint8_t k, tk;
	uint32_t n, tn;

	/* Both ends are leaves of the draft, of any kind: a string matcher may give its place to a fact. */
	if (ci >= e->dr.n_cnd || !kofeditor_leaf_of(e, slot, &k, &n) || !kofeditor_leaf_of(e, to, &tk, &tn))
		return;
	kofeditor_cnd_rewrite(&e->dr.cnd[ci], k, n, tk, tn, KOFEDITOR_CND_SWAP);
}

/* The top-level condition `i` is, or is under (at any depth): its own index for a top-level one. */
uint32_t cnd_top(const struct kof_editor *e, uint32_t i)
{
	uint32_t hop;

	for (hop = 0; i < e->dr.n_cnd && e->dr.cnd[i].parent && hop < MAX_GROUP; hop++)
		i = (uint32_t)e->dr.cnd[i].parent - 1u;
	return i;
}

/* Is `j` under `i` (a sub condition of it, or of one of its sub conditions). */
static int cnd_under(const struct kof_editor *e, uint32_t j, uint32_t i)
{
	uint32_t hop;

	for (hop = 0; j < e->dr.n_cnd && e->dr.cnd[j].parent && hop < MAX_GROUP; hop++) {
		j = (uint32_t)e->dr.cnd[j].parent - 1u;
		if (j == i)
			return 1;
	}
	return 0;
}

/* One past the last condition under `i`: they are stored right after it, each one's after its parent's earlier sub conditions. */
static uint32_t cnd_subtree_end(const struct kof_editor *e, uint32_t i)
{
	uint32_t j = i + 1u;

	while (j < e->dr.n_cnd && cnd_under(e, j, i))
		j++;
	return j;
}

/* Is `i` the first sub condition of its parent (the one with no join in front of it). */
int cnd_first_sub(const struct kof_editor *e, uint32_t i)
{
	return i < e->dr.n_cnd && e->dr.cnd[i].parent && i == e->dr.cnd[i].parent;
}

/*
 * WHAT A CONDITION IS CALLED, the one spelling every place that shows or names one uses (rows, joins, the leaf menus, the status line,
 * Save's refusals): "1." for the first top-level one, and a sub condition its parent's number, a dot and its place among its siblings -
 * "1.1", "1.2", and "1.1.1" under 1.1 (owner, 2026-11-27: "sub condition luôn dùng số kiểu 1.1 1.2 hay thì 1.a 1.b"). Numbered by
 * position, in creation order: the top-level conditions are independent blocks, one file each, drawn on every tab.
 *
 * TODO(owner): the spelling of a sub condition. Default implemented: digits at every level, "1.1", "1.1.1" (they read the same at any
 * depth). Alternative: a letter for the first level, "1.a", "1.b".
 */
void cnd_label(const struct kof_editor *e, uint32_t i, char *out, size_t cap)
{
	uint32_t j, num = 0, k = 1, p;
	char up[64];

	if (!cap)
		return;
	if (i >= e->dr.n_cnd || !e->dr.cnd[i].parent) {
		for (j = 0; j <= i && j < e->dr.n_cnd; j++)
			num += !e->dr.cnd[j].parent;
		snprintf(out, cap, "%u.", i < e->dr.n_cnd ? num : i + 1u);
		return;
	}
	p = (uint32_t)e->dr.cnd[i].parent - 1u;
	for (j = p + 1u; j < i; j++)
		k += e->dr.cnd[j].parent == p + 1u;
	cnd_label(e, p, up, sizeof up);
	if (up[0] && up[strlen(up) - 1u] == '.')
		up[strlen(up) - 1u] = 0;
	snprintf(out, cap, "%s.%u", up, k);
}

/*
 * THE k-TH JOIN OF AN EXPRESSION, as written: '&' or '|', or `dflt` when it has fewer. Each join is its own (owner,
 * 2026-11-25: "khi logic matchers đang có 2 toán tử and hoặc or thì click 1 cái đổi cả 2. cái này là sai"): a press changes the
 * one pressed, and `op` is only what a new join gets.
 */
static char cnd_join_char(const char *expr, uint32_t k, char dflt)
{
	const char *p;

	for (p = expr; *p; p++)
		if (*p == '&' || *p == '|') {
			if (!k)
				return *p;
			k--;
			while (p[1] == *p)
				p++;            /* "&&" is one join */
		}
	return dflt;
}

int cnd_join(const struct kof_editor *e, uint32_t ci, uint32_t k)
{
	if (ci >= e->dr.n_cnd)
		return 0;
	return cnd_join_char(e->dr.cnd[ci].expr, k, e->dr.cnd[ci].op ? '|' : '&') == '|';
}

/* ONE JOIN, THE ONE PRESSED: the k-th "and" / "or" of a condition turns into the other, in place, and no other join moves. */
void cnd_flip_join(struct kof_editor *e, uint32_t i, uint32_t k)
{
	if (i < e->dr.n_cnd)
		cnd_flip_join_c(&e->dr.cnd[i], k);
}

/* The same press on any chain of this shape (a condition's). */
void cnd_flip_join_c(struct cond *c, uint32_t k)
{
	char *p;
	uint32_t n = 0;

	for (p = c->expr; *p; p++)
		if (*p == '&' || *p == '|') {
			char was = *p;

			if (n++ != k) {
				while (p[1] == was)
					p++;
				continue;
			}
			for (; *p == was; p++)
				*p = was == '&' ? '|' : '&';
			return;
		}
}

/* THE JOIN OF A SUB CONDITION TO THE SIBLING BEFORE IT ("1.1 or 1.2"), pressed: and <-> or. */
void cnd_flip_sjoin(struct kof_editor *e, uint32_t i)
{
	if (i < e->dr.n_cnd && e->dr.cnd[i].parent)
		e->dr.cnd[i].sjoin = !e->dr.cnd[i].sjoin;
}

/*
 * THE INSERTION POINT OF CONDITION `c` as a byte offset into its text: before the last `depth` ")" (struct cond.depth). The
 * depth is clamped to the run of ")" that ends the text, so an edit that took a group away (a leaf removed and its group with
 * it, cnd_cut) cannot leave the point outside the text or inside a word.
 */
size_t cnd_ins_at(struct cond *c)
{
	size_t len = strlen(c->expr), run = 0;

	while (run < len && (c->expr[len - 1u - run] == ')' || c->expr[len - 1u - run] == ' '))
		run++;
	{
		size_t closes = 0, i;

		for (i = len - run; i < len; i++)
			closes += c->expr[i] == ')';
		if (c->depth > closes)
			c->depth = (uint8_t)closes;
	}
	{
		size_t at = len, seen = 0;

		while (seen < c->depth && at) {
			at--;
			seen += c->expr[at] == ')';
		}
		return at;
	}
}

/* Put `ins` into the text at the insertion point, with the chain's join in front of it when it follows a leaf or a ")" (a condition's
 * chain, or a metadata block's). */
int cnd_insert(struct cond *c, const char *ins)
{
	size_t at = cnd_ins_at(c), len = strlen(c->expr), b = at, w;
	char join[2] = { 0, 0 };

	while (b && c->expr[b - 1u] == ' ')
		b--;
	if (b && (isalnum((unsigned char)c->expr[b - 1u]) || c->expr[b - 1u] == ')'))
		join[0] = c->op ? '|' : '&';
	w = strlen(join) + strlen(ins);
	if (len + w + 1u > sizeof c->expr)
		return 0;
	memmove(c->expr + at + w, c->expr + at, len - at + 1u);
	memcpy(c->expr + at, join, strlen(join));
	memcpy(c->expr + at + strlen(join), ins, strlen(ins));
	return 1;
}

/* THE LEAF IN `slot` PUT INTO CONDITION `ci` AT ITS INSERTION POINT ([+ Add]), with the join a new one gets (cond.op). 0 when
 * the condition names it already or its text has no room (struct cond.expr): the caller says so. */
int cnd_append_leaf(struct kof_editor *e, uint32_t ci, uint32_t slot)
{
	struct cond *c;
	char name[24];
	uint8_t k;
	uint32_t n;

	if (ci >= e->dr.n_cnd || !kofeditor_leaf_of(e, slot, &k, &n))
		return 0;
	c = &e->dr.cnd[ci];
	if (cnd_has_id(c, k, n))
		return 0;
	kofeditor_leaf_name(k, n, name, sizeof name);
	return cnd_insert(c, name);
}

/*
 * "Sub group" (owner, 2026-11-27: "cái + sub group logic thì kiểu sẽ mở ngoặc và auto đóng ngoặc"): a "(" and its ")" go in at
 * the insertion point together and the point moves inside, so a group is never left open. 0 when the text has no room.
 */
int cnd_open_group(struct kof_editor *e, uint32_t ci)
{
	return ci < e->dr.n_cnd ? cnd_open_group_c(&e->dr.cnd[ci]) : 0;
}

int cnd_open_group_c(struct cond *c)
{
	if (c->depth == 255u || !cnd_insert(c, "()"))
		return 0;
	c->depth++;
	return 1;
}

/* "Close group": the insertion point moves past the nearest ")" - nothing is written, so no ")" can be unmatched. 0 when the
 * point is inside no group. */
int cnd_close_group(struct kof_editor *e, uint32_t ci)
{
	return ci < e->dr.n_cnd ? cnd_close_group_c(&e->dr.cnd[ci]) : 0;
}

int cnd_close_group_c(struct cond *c)
{
	(void)cnd_ins_at(c);
	if (!c->depth)
		return 0;
	c->depth--;
	return 1;
}

/* How many groups are open at condition `ci`'s insertion point (what "Close group" is offered by). */
uint32_t cnd_open_depth(struct kof_editor *e, uint32_t ci)
{
	if (ci >= e->dr.n_cnd)
		return 0;
	(void)cnd_ins_at(&e->dr.cnd[ci]);
	return e->dr.cnd[ci].depth;
}

void cnd_add(struct kof_editor *e)
{
	struct cond *c;

	if (e->dr.n_cnd >= MAX_GROUP)
		return;
	c = &e->dr.cnd[e->dr.n_cnd];
	memset(c, 0, sizeof *c);
	e->dr.cur_cnd = e->dr.n_cnd++;
	e->dr.warn[0] = 0;
}

/*
 * A SUB CONDITION OF CONDITION `ci` (owner, 2026-11-27: "Cái sub condition sẽ tạo cái 1a 1b ... tương đương với logic if (1) { 1a } { 1b }"):
 * put after the last condition under `ci`, joined to its sibling before it by "or" ("tự xổ ra 1a or 1b"). A sub condition takes sub
 * conditions of its own (1.1.1). Returns its index, or -1 when the draft has no room. The semantics are `if (1) { 1.1 } <join> { 1.2 }`,
 * i.e. 1 && (1.1 <join> 1.2), at every level (cnd_unit_text).
 *
 * TODO(owner): a sub condition's file. Default implemented: it is part of its top-level condition's unit - one generated file, whose
 * expression is the top-level one's and its sub conditions' (cnd_unit_text), with that condition's family, variant and tag; a sub
 * condition has no verdict row. Alternative: one file per sub condition, each with its parents' leaves ANDed in.
 */
int cnd_add_sub(struct kof_editor *e, uint32_t ci)
{
	uint32_t at, i;
	struct cond *c;

	if (ci >= e->dr.n_cnd || e->dr.n_cnd >= MAX_GROUP)
		return -1;
	at = cnd_subtree_end(e, ci);
	memmove(&e->dr.cnd[at + 1u], &e->dr.cnd[at], (e->dr.n_cnd - at) * sizeof e->dr.cnd[0]);
	e->dr.n_cnd++;
	/* The conditions after it moved one place down; every parent number that pointed at or past that place with them. */
	for (i = 0; i < e->dr.n_cnd; i++)
		if (i != at && e->dr.cnd[i].parent && e->dr.cnd[i].parent - 1u >= at)
			e->dr.cnd[i].parent++;
	c = &e->dr.cnd[at];
	memset(c, 0, sizeof *c);
	c->parent = (uint8_t)(ci + 1u);
	c->sjoin = 1;
	e->dr.cur_cnd = at;
	e->dr.warn[0] = 0;
	return (int)at;
}

/* Drop a condition, with every sub condition under it. */
void cnd_remove(struct kof_editor *e, uint32_t i)
{
	uint32_t n, j;

	/* A box open on a row that is about to move is a box on the wrong
	 * row - see kof_editor.edit. */
	if (e->edit)
		*e->edit = 0;

	if (i >= e->dr.n_cnd)
		return;
	n = cnd_subtree_end(e, i) - i;
	memmove(&e->dr.cnd[i], &e->dr.cnd[i + n],
		(e->dr.n_cnd - i - n) * sizeof e->dr.cnd[0]);
	e->dr.n_cnd -= n;
	for (j = 0; j < e->dr.n_cnd; j++)
		if (e->dr.cnd[j].parent && e->dr.cnd[j].parent - 1u >= i + n)
			e->dr.cnd[j].parent = (uint8_t)(e->dr.cnd[j].parent - n);
	if (e->dr.cur_cnd >= e->dr.n_cnd && e->dr.n_cnd)
		e->dr.cur_cnd = e->dr.n_cnd - 1u;
}

/* Does the unit of top-level condition `top` - its own structure or one of the sub conditions under it - name the leaf in `slot`. */
int cnd_unit_uses(const struct kof_editor *e, uint32_t top, uint32_t slot)
{
	uint32_t i, end;

	if (top >= e->dr.n_cnd)
		return 0;
	end = cnd_subtree_end(e, top);
	for (i = top; i < end; i++)
		if (cnd_uses(e, &e->dr.cnd[i], slot))
			return 1;
	return 0;
}

/* The text of condition `ci` and everything under it, appended at out[*at]: own, or own && (sub <join> sub ...) with each sub's own. */
static const char *cnd_tree_text(const struct kof_editor *e, uint32_t ci, char *out, size_t cap, size_t *at, uint32_t depth)
{
	const struct cond *c = &e->dr.cnd[ci];
	uint32_t i, end = cnd_subtree_end(e, ci), first = 1;
	const char *why;

#define PUT(...) do {								\
		int w_ = snprintf(out + *at, cap - *at, __VA_ARGS__);		\
									\
		if (w_ < 0 || (size_t)w_ >= cap - *at)				\
			return "its expression is too long";			\
		*at += (size_t)w_;						\
	} while (0)
	if (depth > MAX_GROUP)
		return "its sub conditions nest too deep";
	if (end == ci + 1u) {
		if (!c->expr[0])
			return depth ? "a sub condition names no leaf" : "its expression names no matcher";
		PUT("%s", c->expr);
		return NULL;
	}
	if (c->expr[0])
		PUT("(%s)&(", c->expr);
	for (i = ci + 1u; i < end; i++) {
		if (e->dr.cnd[i].parent != ci + 1u)
			continue;
		PUT("%s(", first ? "" : e->dr.cnd[i].sjoin ? "|" : "&");
		if ((why = cnd_tree_text(e, i, out, cap, at, depth + 1u)) != NULL)
			return why;
		PUT(")");
		first = 0;
	}
	if (c->expr[0])
		PUT(")");
#undef PUT
	return NULL;
}

/*
 * THE STRUCTURE OF THE UNIT OF TOP-LEVEL CONDITION `top`, as one text over leaf names: its own, and its sub conditions after it,
 * `if (1) { 1.1 } <join> { 1.2 }` = (1)&((1.1)<join>(1.2)), the same at every level. A condition with no sub condition is its own text
 * unchanged, so what it generates is what it generated before. NULL, or why it cannot be written.
 */
const char *cnd_unit_text(const struct kof_editor *e, uint32_t top, char *out, size_t cap)
{
	size_t at = 0;

	if (top >= e->dr.n_cnd || !cap)
		return "it is no condition";
	out[0] = 0;
	if (cnd_subtree_end(e, top) == top + 1u) {
		/* (an empty one is the generator's to refuse, with its own words) */
		if (strlen(e->dr.cnd[top].expr) + 1u > cap)
			return "its expression is too long";
		snprintf(out, cap, "%s", e->dr.cnd[top].expr);
		return NULL;
	}
	return cnd_tree_text(e, top, out, cap, &at, 0);
}
