/*
 * pack/diagform.c - the detection form of a diagnose: its values, its checks and its wire. See diagform.h.
 */

#include "diagform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <celllysis/mutation_window.h>   /* KGENOME_MUTATION_* */
#include <kofmod/kofdiagtree.h>          /* KDIG_SEC_FORM */
#include "dbcore.h"                      /* KOF_STR_* */
#include "hexprog.h"
#include <celllysis/mutation.h>

struct kof_form *kof_form_new(void)
{
	return calloc(1, sizeof(struct kof_form));
}

void kof_form_free(struct kof_form *f)
{
	uint16_t i;

	if (!f)
		return;
	for (i = 0; i < f->n_match; i++) {
		free(f->match[i].arg);
		kof_form_query_free(f->match[i].query);
	}
	free(f->str);
	free(f->match);
	free(f->block);
	free(f->node);
	free(f->pool);
	free(f->hash);
	free(f);
}

/* Grow a byte array to hold `need` bytes in total. Doubling, bounded by the stream's own limit: the form is the record
 * and the record is bounded, so this is the cost of a hostile record and no more. */
static int grow(void **p, uint32_t *cap, uint32_t need, size_t unit)
{
	void *g;
	uint32_t nc;

	if (need <= *cap)
		return 1;
	nc = *cap ? *cap : 256u;
	while (nc < need)
		nc *= 2u;
	g = realloc(*p, (size_t)nc * unit);
	if (!g)
		return 0;
	*p = g;
	*cap = nc;
	return 1;
}

/* ROOM FOR ONE MORE ROW of a table of `unit`-sized rows: doubled from 4, never past `max` (the field width that numbers the rows). */
static int row_room(void **p, uint16_t *cap, uint16_t n, uint32_t max, size_t unit)
{
	uint32_t nc;
	void *g;

	if (n < *cap)
		return 1;
	if (n >= max)
		return 0;
	nc = *cap ? 2u * (uint32_t)*cap : 4u;
	if (nc > max)
		nc = max;
	g = realloc(*p, (size_t)nc * unit);
	if (!g)
		return 0;
	*p = g;
	*cap = (uint16_t)nc;
	return 1;
}

struct kof_form_match *kof_form_add_match(struct kof_form *f, uint32_t nargs)
{
	struct kof_form_match *m;

	if (!f || nargs > KOF_FORM_MAX_ARG ||
	    !row_room((void **)&f->match, &f->cap_match, f->n_match, KOF_FORM_MAX_MATCH, sizeof *f->match))
		return NULL;
	m = &f->match[f->n_match];
	memset(m, 0, sizeof *m);
	if (nargs) {
		m->arg = calloc(nargs, 1);
		if (!m->arg)
			return NULL;
		m->n_cap = (uint8_t)nargs;
	}
	f->n_match++;
	return m;
}

struct kof_form_query *kof_form_query_new(uint32_t n_val)
{
	struct kof_form_query *q;

	if (n_val > 255u || !(q = calloc(1, sizeof *q)))
		return NULL;
	q->val = n_val ? calloc(n_val, sizeof *q->val) : NULL;
	if (n_val && !q->val) {
		free(q);
		return NULL;
	}
	q->n_val = (uint8_t)n_val;
	return q;
}

void kof_form_query_free(struct kof_form_query *q)
{
	if (!q)
		return;
	free(q->val);
	free(q);
}

struct kof_form_match *kof_form_add_query(struct kof_form *f, struct kof_form_query *q)
{
	struct kof_form_match *x;

	if (!q || !(x = kof_form_add_match(f, 0)))
		return NULL;
	x->kind = KOF_FORM_M_QUERY;
	x->query = q;
	return x;
}

int kof_form_add_node(struct kof_form *f, uint8_t op, uint8_t a, uint8_t b)
{
	struct kof_form_node *x;

	if (!f || !row_room((void **)&f->node, &f->cap_node, f->n_node, KOF_FORM_MAX_NODE, sizeof *f->node))
		return -1;
	x = &f->node[f->n_node];
	x->op = op;
	x->a = a;
	x->b = b;
	return f->n_node++;
}

int kof_form_add_str(struct kof_form *f, uint8_t kind, uint8_t flags, const uint8_t *p, uint32_t n)
{
	struct kof_form_str *s;
	uint32_t at;

	if (!f || !p || !n || f->n_str >= KOF_FORM_MAX_STR)
		return -1;
	if (kind == KOF_STR_LITERAL ? n > KOF_STR_MAX_LEN
	    : kind == KOF_STR_HEX ? n > KOF_HEX_MAX_PROG : 1)
		return -1;
	at = kind == KOF_STR_HEX
	   ? (f->pool_n + (KOF_HEX_PROG_ALIGN - 1u)) / KOF_HEX_PROG_ALIGN * KOF_HEX_PROG_ALIGN
	   : f->pool_n;
	if (at + n > KOF_FORM_MAX_WIRE || !grow((void **)&f->pool, &f->pool_cap, at + n, 1u) ||
	    !row_room((void **)&f->str, &f->cap_str, f->n_str, KOF_FORM_MAX_STR, sizeof *f->str))
		return -1;
	/* The gap an aligned program leaves is zero, not whatever the allocator held. */
	if (at > f->pool_n)
		memset(f->pool + f->pool_n, 0, at - f->pool_n);
	memcpy(f->pool + at, p, n);
	f->pool_n = at + n;
	s = &f->str[f->n_str];
	s->off = at;
	s->len = (uint16_t)n;
	s->kind = kind;
	s->flags = flags;
	return f->n_str++;
}

int kof_form_add_block(struct kof_form *f, uint32_t mask, uint8_t side, const uint32_t *h, uint32_t n)
{
	struct kof_form_block *b;

	if (!f || !h || !n || n > KOF_FORM_HASH_MAX || f->n_block >= KOF_FORM_MAX_BLOCK)
		return -1;
	/* 256 blocks of 128 hashes are 32768 values: the bound on the table is the bounds on its parts (and a record is the stream's). */
	if (!grow((void **)&f->hash, &f->hash_cap, f->n_hash + n, sizeof *f->hash) ||
	    !row_room((void **)&f->block, &f->cap_block, f->n_block, KOF_FORM_MAX_BLOCK, sizeof *f->block))
		return -1;
	memcpy(f->hash + f->n_hash, h, (size_t)n * sizeof *h);
	b = &f->block[f->n_block];
	b->mask = mask;
	b->side = side;
	b->n_hash = (uint16_t)n;
	b->first = f->n_hash;
	f->n_hash += n;
	return f->n_block++;
}

/* ---- the checks ------------------------------------------------------------ */

/*
 * THE EXPRESSION IS A TREE: children before the parent, the root last, every other node used exactly once, so its evaluation is linear in
 * its size however a hostile record spells it.
 */
static const char *form_tree_check(const struct kof_form_node *node, uint32_t n_node, uint32_t n_leaf)
{
	uint8_t used[KOF_FORM_MAX_NODE];
	uint32_t i;

	if (n_node > KOF_FORM_MAX_NODE)
		return "an expression has more parts than its count's byte";
	memset(used, 0, sizeof used);
	for (i = 0; i < n_node; i++) {
		const struct kof_form_node *n = &node[i];

		switch (n->op) {
		case KOF_FORM_OP_LEAF:
			if (n->a >= n_leaf || n->b)
				return "an expression leaf names no matcher";
			break;
		case KOF_FORM_OP_NOT:
			if (n->a >= i || n->b || used[n->a]++)
				return "an expression is not a tree";
			break;
		case KOF_FORM_OP_AND:
		case KOF_FORM_OP_OR:
			if (n->a >= i || n->b >= i || used[n->a]++ || used[n->b]++)
				return "an expression is not a tree";
			break;
		default:
			return "an expression has an operator this build does not know";
		}
	}
	for (i = 0; i + 1u < n_node; i++)
		if (!used[i])
			return "an expression has a part nothing uses";
	return NULL;
}

/* The length of a text that holds no NUL in its first n bytes and one at n. */
static int text_ok(const char *t, uint32_t n)
{
	return memchr(t, 0, n) == NULL && t[n] == 0;
}

/* The bytes of a query after the rule byte, without a check: 18 fixed, then 2 a value and its bytes. */
#define QUERY_FIXED 18u
static size_t query_bytes(const struct kof_form_query *q)
{
	size_t n = QUERY_FIXED;
	uint32_t k;

	for (k = 0; k < q->n_val; k++)
		n += 2u + (q->val[k].tag == 0u ? 8u : q->val[k].text_n);
	return n;
}

/*
 * A QUERY IS WHOLE: every value of the list is a tag this build knows, its number or its name in the one place its tag keeps it, a name
 * that is text; a Field... names no list; and the whole fits one item (a rule byte and the query within the u16 length: 255 names of 255
 * bytes would not, and such a query is refused, never cut). What the numbers NAME is kof_meta_query_why's.
 */
const char *kof_form_query_check(const struct kof_form_query *q)
{
	uint32_t k;

	if (!q)
		return "no metadata query";
	if (q->n_val && !q->val)
		return "a metadata query has no room for its list";
	if (q->field_on ? q->n_val != 0 : q->arith || q->field)
		return "a metadata query compares with a field or with a list, not both";
	for (k = 0; k < q->n_val; k++) {
		const struct kof_form_qval *v = &q->val[k];

		if (v->tag > 4u)
			return "a metadata query has a value this build does not know";
		if (v->tag == 1u ? v->num != 0 || !text_ok(v->text, v->text_n) : v->text_n != 0 || v->text[0] || (v->tag != 0u && v->num))
			return "a value of a metadata query is a number, a name or a word, in its own place";
	}
	if (1u + query_bytes(q) > 0xffffu)
		return "a metadata query is over the length of one item";
	return NULL;
}

size_t kof_form_query_size(const struct kof_form_query *q)
{
	return kof_form_query_check(q) ? 0u : query_bytes(q);
}

const char *kof_form_check(const struct kof_form *f)
{
	uint32_t i, k;

	if (!f)
		return "no form";
	if (f->n_str > KOF_FORM_MAX_STR || f->n_match > KOF_FORM_MAX_MATCH ||
	    f->n_block > KOF_FORM_MAX_BLOCK || f->n_node > KOF_FORM_MAX_NODE ||
	    f->n_str > f->cap_str || f->n_match > f->cap_match || f->n_block > f->cap_block || f->n_node > f->cap_node)
		return "a table of the form is over its bound";
	if (!f->n_node)
		return "a form with no expression";
	for (i = 0; i < f->n_str; i++) {
		const struct kof_form_str *s = &f->str[i];

		if (!s->len || (uint64_t)s->off + s->len > f->pool_n)
			return "a marker lies outside the pool";
		if (s->flags & ~(KOF_STR_ICASE | KOF_STR_FULLWORD | KOF_STR_WIDE | KOF_STR_TOKEN))
			return "a marker has a flag this build does not know";
		if ((s->flags & KOF_STR_FULLWORD) && (s->flags & KOF_STR_TOKEN))
			return "a marker is both a whole word and a whole token";
		if (s->kind == KOF_STR_LITERAL) {
			if (s->len > KOF_STR_MAX_LEN)
				return "a literal is over the bound";
		} else if (s->kind == KOF_STR_HEX) {
			if (s->len > KOF_HEX_MAX_PROG)
				return "a hex program is over the bound";
			if (s->off % KOF_HEX_PROG_ALIGN)
				return "a hex program is misaligned";
			if (!kof_hex_prog_valid(f->pool + s->off, s->len))
				return "a hex program is malformed";
		} else {
			return "a marker has a kind this build does not know";
		}
	}
	for (i = 0; i < f->n_block; i++) {
		const struct kof_form_block *b = &f->block[i];

		if (b->n_hash < kgenome_mutation_block_min(b->mask) || b->n_hash > KOF_FORM_HASH_MAX)
			return "a block has too few or too many hashes";
		if ((uint64_t)b->first + b->n_hash > f->n_hash)
			return "a block's hashes lie outside the pool";
		if (b->side > (uint8_t)KGENOME_MUTATION_SIDE_LIB)
			return "a block names a side this build does not know";
		if (!b->mask)
			return "a block names no region";
	}
	for (i = 0; i < f->n_match; i++) {
		const struct kof_form_match *m = &f->match[i];

		if (m->query && m->kind != KOF_FORM_M_QUERY)
			return "only a metadata query carries one";
		/* A metadata query is its query (whole: kof_form_query_check) and nothing a search or a fact has. */
		if (m->kind == KOF_FORM_M_QUERY) {
			const char *w;

			if (m->n || m->rule || m->thresh || m->anchor || m->mask || m->at || m->span || m->fact || m->val)
				return "a metadata query is its query, and names no marker and no fact";
			if ((w = kof_form_query_check(m->query)) != NULL)
				return w;
			continue;
		}
		/* A leaf that is not a search names nothing: its fact (or none, an anomaly) and its value are all it is. */
		if (m->kind == KOF_FORM_M_FACT || m->kind == KOF_FORM_M_ANOMALY) {
			if (m->n || m->rule || m->thresh || m->anchor || m->mask || m->at || m->span)
				return "a fact or anomaly leaf is its fact and its value, and names no marker";
			if (m->kind == KOF_FORM_M_FACT ? !m->fact : m->fact != 0)
				return "a fact leaf names a fact, an anomaly leaf none";
			continue;
		}
		if (m->fact || m->val)
			return "a search names no fact";
		/* (n is a byte: KOF_FORM_MAX_ARG, 255, is its own bound) */
		if (!m->n || m->n > m->n_cap || !m->arg)
			return "a matcher lists no name or too many";
		if (m->kind == KOF_FORM_M_FIND) {
			if (m->rule > (uint8_t)KOF_FORM_R_RANGE_MULTI)
				return "a matcher has a rule this build does not know";
			for (k = 0; k < m->n; k++)
				if (m->arg[k] >= f->n_str)
					return "a matcher names a marker the form does not have";
			if (m->rule == KOF_FORM_R_AT) {
				if (m->n != 1u || m->anchor > KOF_FORM_ANCHOR_EOF || m->mask || m->thresh || m->span)
					return "an AT matcher is one marker, an anchor and a step";
			} else if (kof_form_rule_is_range(m->rule)) {
				if (m->anchor > KOF_FORM_ANCHOR_EOF || m->mask)
					return "a range matcher is its markers, an anchor, a start and a span";
				if (m->rule == KOF_FORM_R_RANGE_MULTI ? (!m->thresh || m->thresh > m->n) : m->thresh != 0)
					return "a threshold the matcher cannot reach";
			} else {
				if (!m->mask || m->anchor || m->at || m->span)
					return "a searching matcher names a region and no offset";
				if (m->rule == KOF_FORM_R_MULTI ? (!m->thresh || m->thresh > m->n) : m->thresh != 0)
					return "a threshold the matcher cannot reach";
			}
		} else if (m->kind == KOF_FORM_M_SIM) {
			for (k = 0; k < m->n; k++)
				if (m->arg[k] >= f->n_block)
					return "a matcher names a block the form does not have";
			if (!m->thresh || m->thresh > 100u || m->rule || m->anchor || m->mask || m->at || m->span)
				return "a similarity matcher is a percentage of 1 to 100";
		} else {
			return "a matcher has a kind this build does not know";
		}
	}
	/* One stage answers a form: a form with a block is answered where the similarity stage looks (a block is cut from the
	 * normalised view), its strings searched there in the same object; a form with none when the object is detected.
	 * Strings and blocks in one form were refused until 2026-11-26 (owner: one condition over every kind of leaf), so an
	 * older engine refuses such a record whole. */
	{
		uint32_t n_sim = 0;

		for (i = 0; i < f->n_match; i++)
			n_sim += f->match[i].kind == KOF_FORM_M_SIM;
		if (n_sim != f->n_sim)
			return "the count of similarity matchers is not the form's";
	}
	return form_tree_check(f->node, f->n_node, f->n_match);
}

/* ---- the wire --------------------------------------------------------------- */

static void put16(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
	put16(p, v);
	put16(p + 2, v >> 16);
}

static void put64(uint8_t *p, uint64_t v)
{
	put32(p, (uint32_t)v);
	put32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t get16(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

static uint32_t get32(const uint8_t *p)
{
	return get16(p) | (get16(p + 2) << 16);
}

static uint64_t get64(const uint8_t *p)
{
	return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

size_t kof_form_query_write(const struct kof_form_query *q, uint8_t *out)
{
	size_t at = 0;
	uint32_t k;

	if (!out || !kof_form_query_size(q))
		return 0;
	out[at++] = q->group;
	out[at++] = q->op;
	out[at++] = q->n_val;
	put16(out + at, q->attr);
	out[at + 2u] = q->field_on;
	out[at + 3u] = q->arith;
	put16(out + at + 4u, q->field);
	put64(out + at + 6u, q->num);
	out[at + 14u] = q->id;
	at += 15u;
	for (k = 0; k < q->n_val; k++) {
		const struct kof_form_qval *v = &q->val[k];

		out[at++] = v->tag;
		if (v->tag == 0u) {
			out[at++] = 8u;
			put64(out + at, v->num);
			at += 8u;
		} else {
			out[at++] = v->text_n;
			memcpy(out + at, v->text, v->text_n);
			at += v->text_n;
		}
	}
	return at;
}

struct kof_form_query *kof_form_query_read(const uint8_t *p, size_t n, const char **why)
{
	struct kof_form_query *q;
	const char *w = "a metadata query does not add up";
	size_t at = QUERY_FIXED;
	uint32_t k;

	if (!p || n < QUERY_FIXED) {
		if (why)
			*why = w;
		return NULL;
	}
	if (!(q = kof_form_query_new(p[2]))) {
		if (why)
			*why = "out of memory";
		return NULL;
	}
	q->group = p[0];
	q->op = p[1];
	q->attr = (uint16_t)get16(p + 3);
	q->field_on = p[5];
	q->arith = p[6];
	q->field = (uint16_t)get16(p + 7);
	q->num = get64(p + 9);
	q->id = p[17];
	for (k = 0; k < q->n_val; k++) {
		struct kof_form_qval *v = &q->val[k];
		uint32_t len;

		if (n - at < 2u)
			goto bad;
		v->tag = p[at];
		len = p[at + 1u];
		at += 2u;
		if (n - at < len || (v->tag == 0u && len != 8u))
			goto bad;
		if (v->tag == 0u)
			v->num = get64(p + at);
		else {
			v->text_n = (uint8_t)len;
			memcpy(v->text, p + at, len);
		}
		at += len;
	}
	if (at != n)
		goto bad;
	if ((w = kof_form_query_check(q)) != NULL)
		goto bad;
	if (why)
		*why = NULL;
	return q;
bad:
	if (why)
		*why = w;
	kof_form_query_free(q);
	return NULL;
}

/* One walk for the size and the write: `out` NULL counts. Returns the stream's length. */
static size_t wire_walk(const struct kof_form *f, uint8_t *out)
{
	size_t at = 0;
	uint32_t i, k;

#define ITEM(tag, blen)                                   \
	do {                                              \
		if (out) {                                \
			out[at] = (uint8_t)(tag);         \
			put16(out + at + 1, (blen));      \
		}                                         \
		at += 3u;                                 \
	} while (0)
	for (i = 0; i < f->n_str; i++) {
		const struct kof_form_str *s = &f->str[i];

		ITEM(KOF_FORM_I_STR, 2u + s->len);
		if (out) {
			out[at] = s->kind;
			out[at + 1u] = s->flags;
			memcpy(out + at + 2u, f->pool + s->off, s->len);
		}
		at += 2u + s->len;
	}
	for (i = 0; i < f->n_block; i++) {
		const struct kof_form_block *b = &f->block[i];

		ITEM(KOF_FORM_I_BLOCK, 8u + 4u * (uint32_t)b->n_hash);
		if (out) {
			put32(out + at, b->mask);
			out[at + 4u] = 0;           /* reserved: was the normalizer */
			out[at + 5u] = b->side;
			put16(out + at + 6u, b->n_hash);
			for (k = 0; k < b->n_hash; k++)
				put32(out + at + 8u + 4u * k, f->hash[b->first + k]);
		}
		at += 8u + 4u * (size_t)b->n_hash;
	}
	for (i = 0; i < f->n_match; i++) {
		const struct kof_form_match *m = &f->match[i];

		if (m->kind == KOF_FORM_M_QUERY) {
			/* A FIND item of the query's length, its rule QUERY (diagform.h): an older decoder refuses it. */
			size_t bn = query_bytes(m->query);

			ITEM(KOF_FORM_I_FIND, 1u + (uint32_t)bn);
			if (out) {
				out[at] = (uint8_t)KOF_FORM_R_QUERY;
				(void)kof_form_query_write(m->query, out + at + 1u);
			}
			at += 1u + bn;
		} else if (m->kind == KOF_FORM_M_FACT || m->kind == KOF_FORM_M_ANOMALY) {
			/* A FIND item with no marker, the rule saying which leaf (diagform.h): an older decoder refuses it. */
			ITEM(KOF_FORM_I_FIND, 16u);
			if (out) {
				out[at] = (uint8_t)(m->kind == KOF_FORM_M_FACT ? KOF_FORM_R_FACT : KOF_FORM_R_ANOMALY);
				out[at + 1u] = 0;
				out[at + 2u] = 0;
				out[at + 3u] = 0;
				put32(out + at + 4u, m->fact);
				put64(out + at + 8u, m->val);
			}
			at += 16u;
		} else if (m->kind == KOF_FORM_M_FIND) {
			ITEM(KOF_FORM_I_FIND, 16u + m->n);
			if (out) {
				out[at] = m->rule;
				out[at + 1u] = m->thresh;
				out[at + 2u] = m->anchor;
				out[at + 3u] = m->n;
				put32(out + at + 4u, kof_form_rule_is_range(m->rule) ? m->span : m->mask);
				put64(out + at + 8u, (uint64_t)m->at);
				memcpy(out + at + 16u, m->arg, m->n);
			}
			at += 16u + m->n;
		} else {
			ITEM(KOF_FORM_I_SIM, 2u + m->n);
			if (out) {
				out[at] = m->thresh;
				out[at + 1u] = m->n;
				memcpy(out + at + 2u, m->arg, m->n);
			}
			at += 2u + m->n;
		}
	}
	ITEM(KOF_FORM_I_EXPR, 1u + 3u * (uint32_t)f->n_node);
	if (out) {
		out[at] = (uint8_t)f->n_node;
		for (i = 0; i < f->n_node; i++) {
			out[at + 1u + 3u * i] = f->node[i].op;
			out[at + 2u + 3u * i] = f->node[i].a;
			out[at + 3u + 3u * i] = f->node[i].b;
		}
	}
	at += 1u + 3u * (size_t)f->n_node;
#undef ITEM
	return at;
}

size_t kof_form_wire_size(const struct kof_form *f)
{
	size_t n;

	if (!f || kof_form_check(f))
		return 0;
	n = wire_walk(f, NULL);
	return n <= KOF_FORM_MAX_WIRE ? n : 0u;
}

size_t kof_form_wire_write(const struct kof_form *f, uint8_t *out)
{
	size_t n = kof_form_wire_size(f);

	if (!n || !out)
		return 0;
	return wire_walk(f, out);
}

size_t kof_form_section_size(size_t n)
{
	return n + 2u * ((n + 254u) / 255u);
}

size_t kof_form_section_write(const uint8_t *wire, size_t n, uint8_t *out)
{
	size_t at = 0, o = 0;

	while (at < n) {
		size_t c = n - at < 255u ? n - at : 255u;

		out[o++] = (uint8_t)KDIG_SEC_FORM;
		out[o++] = (uint8_t)c;
		memcpy(out + o, wire + at, c);
		o += c;
		at += c;
	}
	return o;
}

struct kof_form *kof_form_decode(const uint8_t *p, size_t n, const char **why)
{
	struct kof_form *f;
	size_t at = 0;
	const char *w = "the stream does not add up";

	if (!p || !n || n > KOF_FORM_MAX_WIRE) {
		if (why)
			*why = "the stream is empty or over its bound";
		return NULL;
	}
	f = kof_form_new();
	if (!f) {
		if (why)
			*why = "out of memory";
		return NULL;
	}
	while (at < n) {
		uint32_t tag, len;
		const uint8_t *b;

		if (n - at < 3u)
			goto bad;
		tag = p[at];
		len = get16(p + at + 1u);
		at += 3u;
		if (len > n - at)
			goto bad;
		b = p + at;
		at += len;
		switch (tag) {
		case KOF_FORM_I_STR:
			if (len < 3u || kof_form_add_str(f, b[0], b[1], b + 2, len - 2u) < 0)
				goto bad;
			break;
		case KOF_FORM_I_BLOCK: {
			uint32_t nh, k, h[KOF_FORM_HASH_MAX];

			if (len < 8u)
				goto bad;
			nh = get16(b + 6);
			if (nh > KOF_FORM_HASH_MAX || len != 8u + 4u * nh || b[4])
				goto bad;           /* the reserved byte is 0: an old stream that names XOR or SUB is refused whole */
			for (k = 0; k < nh; k++)
				h[k] = get32(b + 8u + 4u * k);
			if (kof_form_add_block(f, get32(b), b[5], h, nh) < 0)
				goto bad;
			break;
		}
		case KOF_FORM_I_FIND: {
			struct kof_form_match *m;

			/* The retired declared metadata block (rule 9): refused with what it was. */
			if (len >= 1u && b[0] == KOF_FORM_R_BLOCK_RETIRED) {
				w = "a declared metadata block (KOF_DIAG_META, rule 9) is no longer read: rebuild the diagnose from its KOF_META leaves";
				goto bad;
			}
			/* The query before its object ID byte (rule 10, metaid): refused with what it was, never read shifted. */
			if (len >= 1u && b[0] == KOF_FORM_R_QUERY_RETIRED) {
				w = "a metadata query of rule 10 (before the object ID byte, 2026-11-29) is no longer read: rebuild the diagnose "
				    "from its KOF_META leaves";
				goto bad;
			}
			/* A metadata query: the rule, then the query's own bytes (kof_form_query_read). */
			if (len >= 1u && b[0] == KOF_FORM_R_QUERY) {
				struct kof_form_query *qq = kof_form_query_read(b + 1, len - 1u, &w);

				if (!qq)
					goto bad;
				if (!kof_form_add_query(f, qq)) {
					kof_form_query_free(qq);
					w = "the stream does not add up";
					goto bad;
				}
				break;
			}
			/* A fact or anomaly leaf: 16 bytes, no marker, the fact in the mask slot and the value in the at slot. */
			if (len == 16u && (b[0] == KOF_FORM_R_FACT || b[0] == KOF_FORM_R_ANOMALY)) {
				if (b[1] || b[2] || b[3] || get32(b + 4) > 0xffffu || !(m = kof_form_add_match(f, 0)))
					goto bad;
				m->kind = b[0] == KOF_FORM_R_FACT ? KOF_FORM_M_FACT : KOF_FORM_M_ANOMALY;
				m->fact = (uint16_t)get32(b + 4);
				m->val = get64(b + 8);
				break;
			}
			if (len < 17u || len != 16u + b[3] || !(m = kof_form_add_match(f, b[3])))
				goto bad;
			m->kind = KOF_FORM_M_FIND;
			m->rule = b[0];
			m->thresh = b[1];
			m->anchor = b[2];
			m->n = b[3];
			if (kof_form_rule_is_range(m->rule))
				m->span = get32(b + 4);
			else
				m->mask = get32(b + 4);
			m->at = (int64_t)get64(b + 8);
			memcpy(m->arg, b + 16, m->n);
			break;
		}
		case KOF_FORM_I_SIM: {
			struct kof_form_match *m;

			if (len < 3u || len != 2u + b[1] || !(m = kof_form_add_match(f, b[1])))
				goto bad;
			m->kind = KOF_FORM_M_SIM;
			m->thresh = b[0];
			m->n = b[1];
			memcpy(m->arg, b + 2, m->n);
			f->n_sim++;
			break;
		}
		case KOF_FORM_I_EXPR: {
			uint32_t k, nn;

			if (f->n_node || len < 1u)
				goto bad;
			nn = b[0];
			if (nn > KOF_FORM_MAX_NODE || len != 1u + 3u * nn)
				goto bad;
			for (k = 0; k < nn; k++)
				if (kof_form_add_node(f, b[1u + 3u * k], b[2u + 3u * k], b[3u + 3u * k]) < 0)
					goto bad;
			break;
		}
		default:
			/* A tag a later build adds is skipped by its length, like a section of the record. */
			break;
		}
	}
	w = kof_form_check(f);
	if (w)
		goto bad;
	if (why)
		*why = NULL;
	return f;
bad:
	if (why)
		*why = w;
	kof_form_free(f);
	return NULL;
}

/* ---- spelling -------------------------------------------------------------- */

struct spell {
	char  *out;
	size_t cap, n;
};

static void sp_put(struct spell *s, const char *t)
{
	size_t L = strlen(t);

	if (s->n + 1u < s->cap) {
		size_t room = s->cap - s->n - 1u;

		memcpy(s->out + s->n, t, L < room ? L : room);
		s->out[s->n + (L < room ? L : room)] = 0;
	}
	s->n += L;
}

/* The precedence a node binds with: or 1, and 2, not and a leaf 3. */
static int sp_prec(const struct kof_form_node *n)
{
	return n->op == KOF_FORM_OP_OR ? 1 : n->op == KOF_FORM_OP_AND ? 2 : 3;
}

static void sp_node(const struct kof_form *f, struct spell *s, uint32_t i, int outer)
{
	const struct kof_form_node *n = &f->node[i];
	int prec = sp_prec(n);
	char num[16];

	if (prec < outer)
		sp_put(s, "(");
	if (n->op == KOF_FORM_OP_LEAF) {
		snprintf(num, sizeof num, "%u", (unsigned)n->a);
		sp_put(s, num);
	} else if (n->op == KOF_FORM_OP_NOT) {
		sp_put(s, "!");
		sp_node(f, s, n->a, 3);
	} else {
		sp_node(f, s, n->a, prec);
		sp_put(s, n->op == KOF_FORM_OP_AND ? " & " : " | ");
		sp_node(f, s, n->b, prec + 1);
	}
	if (prec < outer)
		sp_put(s, ")");
}

size_t kof_form_expr_text(const struct kof_form *f, char *out, size_t cap)
{
	struct spell s;

	if (!out || !cap)
		return 0;
	out[0] = 0;
	s.out = out;
	s.cap = cap;
	s.n = 0;
	if (f && f->n_node && !kof_form_check(f))
		sp_node(f, &s, (uint32_t)f->n_node - 1u, 0);
	return s.n;
}
