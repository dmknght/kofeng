/* See camodel.h. */

#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "camodel.h"

/* ---- the arena: strings never move, so every row may borrow them ------------------------------------- */

struct ca_blk {
	struct ca_blk *next;
	size_t         used, cap;
	char           b[];
};

struct kof_ca_arena {
	struct ca_blk *head;
};

#define CA_BLK_MIN (64u * 1024u)

void kof_ca_budget_default(struct kof_ca_budget *b)
{
	memset(b, 0, sizeof *b);
	b->max_rows = 4000000u;
	b->max_arena = 512ull * 1024u * 1024u;
	b->max_files = 2000000u;
	b->max_magic = 2000000u;
	b->max_pid = 4194304u;
	b->max_cfg_bytes = 4u * 1024u * 1024u;
	b->max_depth = 64;
}

/* TODO(owner): every default below is a starting point, not a measured value (design.md sec. 9). */
void kof_ca_params_default(struct kof_ca_params *p)
{
	memset(p, 0, sizeof *p);
	p->rare_max = 1;
	p->ts_slack_s = 2;
	p->future_slack_s = 300;
	p->sib_min = 5;
	p->sib_share_pct = 80;
	p->ext_min = 5;
	p->ext_exec_pct_max = 20;
	p->edit_max = 1;
}

static const uint32_t row_size[KOF_CA_E_COUNT] = {
	sizeof(struct kof_ca_host),    sizeof(struct kof_ca_user),   sizeof(struct kof_ca_package),
	sizeof(struct kof_ca_file),    sizeof(struct kof_ca_process), sizeof(struct kof_ca_thread),
	sizeof(struct kof_ca_region),  sizeof(struct kof_ca_module), sizeof(struct kof_ca_socket),
	sizeof(struct kof_ca_kmod),    sizeof(struct kof_ca_persist), sizeof(struct kof_ca_eres),
	sizeof(struct kof_ca_note),    sizeof(struct kof_ca_obf),
	sizeof(struct kof_ca_gap),     sizeof(struct kof_ca_finding),
};

struct kof_ca_model *kof_ca_model_new(const struct kof_ca_budget *b, const struct kof_ca_params *p)
{
	struct kof_ca_model *m = calloc(1, sizeof *m);
	struct kof_ca_budget d;
	int i;

	if (!m)
		return NULL;
	m->arena = calloc(1, sizeof *m->arena);
	if (!m->arena) {
		free(m);
		return NULL;
	}
	kof_ca_budget_default(&d);
	if (b) {
		/* A zero field takes its default, field by field. */
		if (b->max_rows) d.max_rows = b->max_rows;
		if (b->max_arena) d.max_arena = b->max_arena;
		if (b->max_files) d.max_files = b->max_files;
		if (b->max_magic) d.max_magic = b->max_magic;
		if (b->max_pid) d.max_pid = b->max_pid;
		if (b->max_cfg_bytes) d.max_cfg_bytes = b->max_cfg_bytes;
		if (b->max_depth) d.max_depth = b->max_depth;
	}
	m->budget = d;
	if (p)
		m->params = *p;
	else
		kof_ca_params_default(&m->params);
	for (i = 0; i < KOF_CA_E_COUNT; i++)
		m->t[i].esz = row_size[i];
	m->ev.esz = sizeof(struct kof_ca_ev);
	return m;
}

void kof_ca_model_free(struct kof_ca_model *m)
{
	struct ca_blk *k, *n;
	int i;

	if (!m)
		return;
	for (i = 0; i < KOF_CA_E_COUNT; i++)
		free(m->t[i].v);
	free(m->ev.v);
	free(m->path_ix);
	free(m->sock_key);
	free(m->sock_row);
	for (i = 0; i < KOF_CA_E_COUNT; i++)
		free(m->dirty[i]);
	for (k = m->arena ? m->arena->head : NULL; k; k = n) {
		n = k->next;
		free(k);
	}
	free(m->arena);
	free(m);
}

uint32_t kof_ca_count(const struct kof_ca_model *m, enum kof_ca_entity e)
{
	if (!m || (unsigned)e >= KOF_CA_E_COUNT)
		return 0;
	return m->t[e].n;
}

const void *kof_ca_row(const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	if (!m || (unsigned)e >= KOF_CA_E_COUNT || id >= m->t[e].n)
		return NULL;
	return (const char *)m->t[e].v + (size_t)id * m->t[e].esz;
}

/* A row already written is written again at the next flush: its mutable pointer was asked for. */
static void mark_dirty(struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	if (!m->sink.row || id >= m->emitted[e])
		return;
	if (id >= m->dirty_cap[e]) {
		uint32_t nc = m->dirty_cap[e] ? m->dirty_cap[e] : 64u;
		uint8_t *nv;

		while (nc <= id && nc < 0x80000000u)
			nc *= 2u;
		nv = realloc(m->dirty[e], nc);
		if (!nv)
			return;
		memset(nv + m->dirty_cap[e], 0, nc - m->dirty_cap[e]);
		m->dirty[e] = nv;
		m->dirty_cap[e] = nc;
	}
	if (!m->dirty[e][id]) {
		m->dirty[e][id] = 1;
		m->ndirty++;
	}
}

void *kof_ca_row_mut(struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id)
{
	if (!m || (unsigned)e >= KOF_CA_E_COUNT || id >= m->t[e].n)
		return NULL;
	mark_dirty(m, e, id);
	return (char *)m->t[e].v + (size_t)id * m->t[e].esz;
}

void kof_ca_model_set_sink(struct kof_ca_model *m, const struct kof_ca_sink *sink)
{
	if (!m)
		return;
	if (sink)
		m->sink = *sink;
	else
		memset(&m->sink, 0, sizeof m->sink);
}

void kof_ca_flush(struct kof_ca_model *m)
{
	int e;
	uint32_t i;

	if (!m || !m->sink.row)
		return;
	for (e = 0; e < KOF_CA_E_COUNT; e++) {
		/* Changed rows first (they were written before), then the new ones, in table order. */
		if (m->ndirty) {
			for (i = 0; i < m->dirty_cap[e] && i < m->emitted[e]; i++) {
				if (!m->dirty[e][i])
					continue;
				m->dirty[e][i] = 0;
				m->ndirty--;
				m->sink.row(m->sink.user, m, (enum kof_ca_entity)e, i);
			}
		}
		for (i = m->emitted[e]; i < m->t[e].n; i++)
			m->sink.row(m->sink.user, m, (enum kof_ca_entity)e, i);
		m->emitted[e] = m->t[e].n;
	}
}

void kof_ca_stage(struct kof_ca_model *m, const char *stage, int end)
{
	if (!m)
		return;
	kof_ca_flush(m);
	if (m->sink.stage)
		m->sink.stage(m->sink.user, m, stage, end);
}

void kof_ca_model_set_stop(struct kof_ca_model *m, int (*stop)(void *), void *user)
{
	if (!m)
		return;
	m->stop = stop;
	m->stop_user = user;
}

int kof_ca_stopped(const struct kof_ca_model *m)
{
	return m && m->stop && m->stop(m->stop_user);
}

int kof_ca_begin(struct kof_ca_model *m, const char *stage)
{
	if (!m)
		return 0;
	if (kof_ca_stopped(m)) {
		kof_ca_gap(m, stage, "stage", KOF_CA_GAP_STOPPED, 1, "not run: the run was asked to stop");
		kof_ca_flush(m);
		return 0;
	}
	kof_ca_stage(m, stage, 0);
	return 1;
}

static int tab_grow(struct kof_ca_tab *t)
{
	uint32_t nc;
	void *nv;

	if (t->n < t->cap)
		return 1;
	if (t->cap > 0x7fffffffu / 2u)
		return 0;
	nc = t->cap ? t->cap * 2u : 64u;
	nv = realloc(t->v, (size_t)nc * t->esz);
	if (!nv)
		return 0;
	t->v = nv;
	t->cap = nc;
	return 1;
}

/* The index fields of each row that must start as KOF_CA_NONE, by entity. */
static void row_init(enum kof_ca_entity e, void *r)
{
	switch (e) {
	case KOF_CA_E_USER:
		((struct kof_ca_user *)r)->hive = KOF_CA_NONE;
		break;
	case KOF_CA_E_FILE: {
		struct kof_ca_file *f = r;

		f->parent = f->package = f->eres = KOF_CA_NONE;
		break;
	}
	case KOF_CA_E_PROCESS: {
		struct kof_ca_process *p = r;

		p->exe_file = p->parent = p->eres = KOF_CA_NONE;
		break;
	}
	case KOF_CA_E_THREAD:
		((struct kof_ca_thread *)r)->proc = KOF_CA_NONE;
		break;
	case KOF_CA_E_REGION: {
		struct kof_ca_region *g = r;

		g->proc = g->file = g->eres = KOF_CA_NONE;
		break;
	}
	case KOF_CA_E_MODULE: {
		struct kof_ca_module *d = r;

		d->proc = d->file = KOF_CA_NONE;
		break;
	}
	case KOF_CA_E_SOCKET:
		((struct kof_ca_socket *)r)->proc = KOF_CA_NONE;
		break;
	case KOF_CA_E_KMOD:
		((struct kof_ca_kmod *)r)->file = KOF_CA_NONE;
		break;
	case KOF_CA_E_PERSIST: {
		struct kof_ca_persist *s = r;

		s->cfg_file = s->target_file = s->payload_file = s->twin = KOF_CA_NONE;
		break;
	}
	case KOF_CA_E_ERESULT:
		((struct kof_ca_eres *)r)->id = KOF_CA_NONE;
		break;
	case KOF_CA_E_NOTE:
		((struct kof_ca_note *)r)->id = KOF_CA_NONE;
		break;
	case KOF_CA_E_OBF:
		((struct kof_ca_obf *)r)->eres = KOF_CA_NONE;
		break;
	case KOF_CA_E_FINDING:
		((struct kof_ca_finding *)r)->id = KOF_CA_NONE;
		break;
	default:
		break;
	}
}

static const char empty[] = "";

/* Every string pointer of a fresh row reads "" rather than NULL, so a printer never meets NULL. */
static void row_strings(enum kof_ca_entity e, void *r)
{
	const struct kof_ca_field *f;

	for (f = kof_ca_fields(e); f && f->name; f++)
		if (f->type == KOF_CA_F_STR)
			*(const char **)((char *)r + f->off) = empty;
}

void *kof_ca_add(struct kof_ca_model *m, enum kof_ca_entity e, const char *who, uint32_t *id)
{
	struct kof_ca_tab *t;
	void *r;

	if (!m || (unsigned)e >= KOF_CA_E_COUNT)
		return NULL;
	t = &m->t[e];
	/* The gap table must be able to report the refusal of the others: it is charged but never refused by
	 * the row bound, only by memory. */
	if (e != KOF_CA_E_GAP && m->ledger.rows >= m->budget.max_rows) {
		kof_ca_gap(m, who ? who : "model", kof_ca_entity_name(e), KOF_CA_GAP_BUDGET, 1, "max_rows");
		return NULL;
	}
	if (!tab_grow(t)) {
		if (e != KOF_CA_E_GAP)
			kof_ca_gap(m, who ? who : "model", kof_ca_entity_name(e), KOF_CA_GAP_BUDGET, 1, "no memory");
		return NULL;
	}
	r = (char *)t->v + (size_t)t->n * t->esz;
	memset(r, 0, t->esz);
	row_init(e, r);
	row_strings(e, r);
	if (id)
		*id = t->n;
	t->n++;
	m->ledger.rows++;
	return r;
}

const char *kof_ca_strn(struct kof_ca_model *m, const char *s, size_t n)
{
	struct ca_blk *k;
	char *d;

	if (!m)
		return NULL;
	if (!s)
		return empty;
	if (m->ledger.arena + n + 1 > m->budget.max_arena)
		return NULL;
	k = m->arena->head;
	if (!k || k->cap - k->used < n + 1) {
		size_t cap = n + 1 > CA_BLK_MIN ? n + 1 : CA_BLK_MIN;

		k = malloc(sizeof *k + cap);
		if (!k)
			return NULL;
		k->cap = cap;
		k->used = 0;
		k->next = m->arena->head;
		m->arena->head = k;
	}
	d = k->b + k->used;
	memcpy(d, s, n);
	d[n] = 0;
	k->used += n + 1;
	m->ledger.arena += n + 1;
	return d;
}

const char *kof_ca_str(struct kof_ca_model *m, const char *s)
{
	return kof_ca_strn(m, s, s ? strlen(s) : 0);
}

void kof_ca_gap(struct kof_ca_model *m, const char *collector, const char *object,
		enum kof_ca_gap_reason why, uint64_t count, const char *detail)
{
	struct kof_ca_gap *g;
	uint32_t i;

	if (!m)
		return;
	/* One row per (collector, object, reason, detail): a refusal repeated a million times is one row with a
	 * count of a million, not a million rows. */
	for (i = 0; i < m->t[KOF_CA_E_GAP].n; i++) {
		const struct kof_ca_gap *c = kof_ca_row(m, KOF_CA_E_GAP, i);

		if (c->reason == why && !strcmp(c->collector, collector ? collector : "") &&
		    !strcmp(c->object, object ? object : "") && !strcmp(c->detail, detail ? detail : "")) {
			g = kof_ca_row_mut(m, KOF_CA_E_GAP, i);
			g->count += count;
			return;
		}
	}
	g = kof_ca_add(m, KOF_CA_E_GAP, NULL, NULL);
	if (!g) {
		m->gap_lost += count;
		return;
	}
	g->reason = (uint8_t)why;
	g->count = count;
	g->collector = kof_ca_str(m, collector);
	g->object = kof_ca_str(m, object);
	g->detail = kof_ca_str(m, detail);
	if (!g->collector || !g->object || !g->detail) {
		g->collector = g->collector ? g->collector : empty;
		g->object = g->object ? g->object : empty;
		g->detail = g->detail ? g->detail : empty;
		m->gap_lost += count;
	}
}

uint32_t kof_ca_persist_add(struct kof_ca_model *m, const struct kof_ca_persist_in *in)
{
	struct kof_ca_persist *r;
	uint32_t id;

	if (!m || !in)
		return KOF_CA_NONE;
	r = kof_ca_add(m, KOF_CA_E_PERSIST, in->mech, &id);
	if (!r)
		return KOF_CA_NONE;
	r->att = in->att;
	r->flags = in->flags;
	r->source = in->source;
	r->changed_ns = in->changed_ns;
	r->cfg_file = in->cfg_file;
	r->mech = kof_ca_str(m, in->mech);
	r->location = kof_ca_str(m, in->location);
	r->name = kof_ca_str(m, in->name);
	r->raw = kof_ca_str(m, in->raw);
	r->cmdline = kof_ca_str(m, in->cmdline);
	r->target = kof_ca_str(m, in->target);
	r->user = kof_ca_str(m, in->user);
	if (!r->mech || !r->location || !r->name || !r->raw || !r->cmdline || !r->target || !r->user) {
		/* The arena is full: the row stands with what fitted, and the refusal is a gap, not a silence. */
		if (!r->mech) r->mech = empty;
		if (!r->location) r->location = empty;
		if (!r->name) r->name = empty;
		if (!r->raw) r->raw = empty;
		if (!r->cmdline) r->cmdline = empty;
		if (!r->target) r->target = empty;
		if (!r->user) r->user = empty;
		kof_ca_gap(m, in->mech, "persist", KOF_CA_GAP_BUDGET, 1, "max_arena");
	}
	return id;
}

const struct kof_ca_ev *kof_ca_finding_ev(const struct kof_ca_model *m, const struct kof_ca_finding *f)
{
	if (!m || !f || f->ev_first >= m->ev.n || !f->ev_n)
		return NULL;
	return (const struct kof_ca_ev *)m->ev.v + f->ev_first;
}

uint32_t kof_ca_finding_add(struct kof_ca_model *m, const struct kof_ca_finding_req *rq)
{
	struct kof_ca_finding *f;
	uint32_t i, id, first;

	if (!m || !rq || !rq->rule || rq->cls < 1 || rq->cls > 4)
		return KOF_CA_NONE;
	for (i = 0; i < rq->n_ev; i++) {
		if (rq->ev[i].entity >= KOF_CA_E_COUNT || !rq->ev[i].field ||
		    !kof_ca_row(m, (enum kof_ca_entity)rq->ev[i].entity, rq->ev[i].id) ||
		    !kof_ca_field_find((enum kof_ca_entity)rq->ev[i].entity, rq->ev[i].field))
			return KOF_CA_NONE;
	}
	first = m->ev.n;
	for (i = 0; i < rq->n_ev; i++) {
		if (!tab_grow(&m->ev)) {
			m->ev.n = first;
			kof_ca_gap(m, "assess", rq->rule, KOF_CA_GAP_BUDGET, 1, "evidence table");
			return KOF_CA_NONE;
		}
		((struct kof_ca_ev *)m->ev.v)[m->ev.n++] = rq->ev[i];
	}
	f = kof_ca_add(m, KOF_CA_E_FINDING, "assess", &id);
	if (!f) {
		m->ev.n = first;
		return KOF_CA_NONE;
	}
	f->rule = kof_ca_str(m, rq->rule);
	f->title = kof_ca_str(m, rq->title);
	f->technique = kof_ca_str(m, rq->technique);
	f->why = kof_ca_str(m, rq->why);
	if (!f->rule || !f->title || !f->technique || !f->why) {
		f->rule = f->rule ? f->rule : empty;
		f->title = f->title ? f->title : empty;
		f->technique = f->technique ? f->technique : empty;
		f->why = f->why ? f->why : empty;
	}
	f->att = rq->att;
	f->cls = rq->cls;
	f->entity = rq->entity;
	f->id = rq->id;
	f->prevalence = rq->prevalence;
	f->ev_first = first;
	f->ev_n = rq->n_ev;
	/* A finding is whole when it is added: written now, with whatever rows it cites. */
	kof_ca_flush(m);
	return id;
}

/* ---- path index ------------------------------------------------------------------------------------- */

static uint64_t hash_s(const char *s)
{
	uint64_t h = 0xcbf29ce484222325ull;

	while (*s)
		h = (h ^ (uint8_t)*s++) * 0x100000001b3ull;
	return h;
}

static const char *file_path(const struct kof_ca_model *m, uint32_t id)
{
	return ((const struct kof_ca_file *)m->t[KOF_CA_E_FILE].v)[id].path;
}

uint32_t kof_ca_file_find(const struct kof_ca_model *m, const char *path)
{
	uint32_t i, mask;

	if (!m || !path || !m->path_cap)
		return KOF_CA_NONE;
	mask = m->path_cap - 1;
	for (i = (uint32_t)hash_s(path) & mask;; i = (i + 1) & mask) {
		uint32_t v = m->path_ix[i];

		if (v == KOF_CA_NONE)
			return KOF_CA_NONE;
		if (!strcmp(file_path(m, v), path))
			return v;
	}
}

static int ix_put(struct kof_ca_model *m, uint32_t id)
{
	uint32_t i, mask;

	if (m->path_n + 1 > m->path_cap / 2) {
		uint32_t nc = m->path_cap ? m->path_cap * 2u : 1024u, j;
		uint32_t *nv;

		if (nc < m->path_cap)
			return 0;
		nv = malloc((size_t)nc * sizeof *nv);
		if (!nv)
			return 0;
		for (j = 0; j < nc; j++)
			nv[j] = KOF_CA_NONE;
		for (j = 0; j < m->path_cap; j++) {
			uint32_t v = m->path_ix[j], k;

			if (v == KOF_CA_NONE)
				continue;
			for (k = (uint32_t)hash_s(file_path(m, v)) & (nc - 1); nv[k] != KOF_CA_NONE; k = (k + 1) & (nc - 1))
				;
			nv[k] = v;
		}
		free(m->path_ix);
		m->path_ix = nv;
		m->path_cap = nc;
	}
	mask = m->path_cap - 1;
	for (i = (uint32_t)hash_s(file_path(m, id)) & mask; m->path_ix[i] != KOF_CA_NONE; i = (i + 1) & mask)
		;
	m->path_ix[i] = id;
	m->path_n++;
	return 1;
}

uint32_t kof_ca_file_of(struct kof_ca_model *m, const char *path, const char *who)
{
	struct kof_ca_file *f;
	uint32_t id;

	if (!m || !path || !path[0])
		return KOF_CA_NONE;
	id = kof_ca_file_find(m, path);
	if (id != KOF_CA_NONE)
		return id;
	f = kof_ca_add(m, KOF_CA_E_FILE, who, &id);
	if (!f)
		return KOF_CA_NONE;
	f->path = kof_ca_str(m, path);
	if (!f->path || !ix_put(m, id)) {
		/* A row the index cannot find would be found twice later: take it back. */
		m->t[KOF_CA_E_FILE].n--;
		m->ledger.rows--;
		kof_ca_gap(m, who, "file", KOF_CA_GAP_BUDGET, 1, "path index");
		return KOF_CA_NONE;
	}
	return id;
}

/* ---- socket index ----------------------------------------------------------------------------------- */

struct sock_kr {
	uint64_t k;
	uint32_t r;
};

static int sock_cmp(const void *a, const void *b)
{
	const struct sock_kr *x = a, *y = b;

	if (x->k != y->k)
		return x->k < y->k ? -1 : 1;
	return x->r < y->r ? -1 : x->r > y->r;
}

static int sock_rebuild(struct kof_ca_model *m)
{
	uint32_t n = m->t[KOF_CA_E_SOCKET].n, i;
	struct sock_kr *kr = malloc((size_t)(n ? n : 1) * sizeof *kr);
	uint64_t *k = malloc((size_t)(n ? n : 1) * sizeof *k);
	uint32_t *r = malloc((size_t)(n ? n : 1) * sizeof *r);

	if (!kr || !k || !r) {
		free(kr);
		free(k);
		free(r);
		return 0;
	}
	for (i = 0; i < n; i++) {
		kr[i].k = ((const struct kof_ca_socket *)m->t[KOF_CA_E_SOCKET].v)[i].inode;
		kr[i].r = i;
	}
	/* By inode, then by row: the first row of an inode stays first. */
	qsort(kr, n, sizeof *kr, sock_cmp);
	for (i = 0; i < n; i++) {
		k[i] = kr[i].k;
		r[i] = kr[i].r;
	}
	free(kr);
	free(m->sock_key);
	free(m->sock_row);
	for (i = 0; i < KOF_CA_E_COUNT; i++)
		free(m->dirty[i]);
	m->sock_key = k;
	m->sock_row = r;
	m->sock_ix_n = n;
	return 1;
}

uint32_t kof_ca_socket_by_inode(struct kof_ca_model *m, uint64_t inode)
{
	uint32_t lo = 0, hi;

	if (!m || !inode)
		return KOF_CA_NONE;
	if ((m->sock_ix_n != m->t[KOF_CA_E_SOCKET].n || !m->sock_key) && !sock_rebuild(m))
		return KOF_CA_NONE;
	hi = m->sock_ix_n;
	while (lo < hi) {
		uint32_t mid = lo + (hi - lo) / 2;

		if (m->sock_key[mid] < inode)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < m->sock_ix_n && m->sock_key[lo] == inode ? m->sock_row[lo] : KOF_CA_NONE;
}

/* ---- names and the field table ---------------------------------------------------------------------- */

static const char *const ent_names[KOF_CA_E_COUNT] = {
	"host", "user", "package", "file", "process", "thread", "region", "module",
	"socket", "kmod", "persist", "eres", "note", "obf", "gap", "finding",
};

const char *kof_ca_entity_name(enum kof_ca_entity e)
{
	return (unsigned)e < KOF_CA_E_COUNT ? ent_names[e] : "";
}

const char *kof_ca_source_name(uint8_t s)
{
	static const char *const n[KOF_CA_SRC_COUNT] = {
		"", "user_api", "procfs", "proc_probe", "sysfs", "fs", "registry", "wmi", "pkgdb", "engine", "raw",
	};
	return s < KOF_CA_SRC_COUNT ? n[s] : "";
}

const char *kof_ca_gap_name(uint8_t r)
{
	static const char *const n[KOF_CA_GAP_COUNT] = { "", "eperm", "absent", "unsupported", "budget", "error", "self",
								   "stopped" };
	return r < KOF_CA_GAP_COUNT ? n[r] : "";
}

#define F(st, nm, ty) { #nm, ty, 0, (uint16_t)offsetof(st, nm) }
#define R(st, nm, en) { #nm, KOF_CA_F_REF, en, (uint16_t)offsetof(st, nm) }
#define END { NULL, 0, 0, 0 }
/* The row a row is about (an engine answer, a note, a finding): its own JSON key, because "id" is the record's id
 * and one object must not carry a key twice (a reader keeps one of the two). */
#define ABOUT(st) { "about_entity", KOF_CA_F_U8, 0, (uint16_t)offsetof(st, entity) }, \
		  { "about_id", KOF_CA_F_U32, 0, (uint16_t)offsetof(st, id) }

static const struct kof_ca_field f_host[] = {
	F(struct kof_ca_host, platform, KOF_CA_F_U8), F(struct kof_ca_host, source, KOF_CA_F_U8),
	F(struct kof_ca_host, os_id, KOF_CA_F_STR), F(struct kof_ca_host, os_version, KOF_CA_F_STR),
	F(struct kof_ca_host, os_name, KOF_CA_F_STR), F(struct kof_ca_host, hostname, KOF_CA_F_STR),
	F(struct kof_ca_host, machine_id, KOF_CA_F_STR), F(struct kof_ca_host, kernel, KOF_CA_F_STR),
	F(struct kof_ca_host, boot_ns, KOF_CA_F_I64), F(struct kof_ca_host, collected_ns, KOF_CA_F_I64),
	F(struct kof_ca_host, install_ns, KOF_CA_F_I64), F(struct kof_ca_host, euid, KOF_CA_F_U32),
	F(struct kof_ca_host, taint, KOF_CA_F_HEX64), END
};
static const struct kof_ca_field f_user[] = {
	F(struct kof_ca_user, source, KOF_CA_F_U8), F(struct kof_ca_user, uid, KOF_CA_F_U32),
	F(struct kof_ca_user, gid, KOF_CA_F_U32), F(struct kof_ca_user, name, KOF_CA_F_STR),
	F(struct kof_ca_user, home, KOF_CA_F_STR), F(struct kof_ca_user, shell, KOF_CA_F_STR),
	F(struct kof_ca_user, sid, KOF_CA_F_STR), F(struct kof_ca_user, hive, KOF_CA_F_U32), END
};
static const struct kof_ca_field f_package[] = {
	F(struct kof_ca_package, source, KOF_CA_F_U8), F(struct kof_ca_package, name, KOF_CA_F_STR),
	F(struct kof_ca_package, version, KOF_CA_F_STR), F(struct kof_ca_package, manager, KOF_CA_F_STR),
	F(struct kof_ca_package, n_files, KOF_CA_F_U32), END
};
static const struct kof_ca_field f_file[] = {
	F(struct kof_ca_file, source, KOF_CA_F_U8), F(struct kof_ca_file, path, KOF_CA_F_STR),
	F(struct kof_ca_file, flags, KOF_CA_F_HEX32), F(struct kof_ca_file, size, KOF_CA_F_U64),
	F(struct kof_ca_file, ino, KOF_CA_F_U64), F(struct kof_ca_file, dev, KOF_CA_F_U64),
	F(struct kof_ca_file, mode, KOF_CA_F_HEX32), F(struct kof_ca_file, uid, KOF_CA_F_U32),
	F(struct kof_ca_file, gid, KOF_CA_F_U32), F(struct kof_ca_file, nlink, KOF_CA_F_U32),
	F(struct kof_ca_file, atime_ns, KOF_CA_F_I64), F(struct kof_ca_file, mtime_ns, KOF_CA_F_I64),
	F(struct kof_ca_file, ctime_ns, KOF_CA_F_I64), F(struct kof_ca_file, btime_ns, KOF_CA_F_I64),
	F(struct kof_ca_file, attr_kind, KOF_CA_F_U8), F(struct kof_ca_file, attr, KOF_CA_F_HEX32),
	F(struct kof_ca_file, magic, KOF_CA_F_BYTES16), R(struct kof_ca_file, parent, KOF_CA_E_FILE),
	R(struct kof_ca_file, package, KOF_CA_E_PACKAGE), R(struct kof_ca_file, eres, KOF_CA_E_ERESULT),
	F(struct kof_ca_file, owner_sid, KOF_CA_F_STR), END
};
static const struct kof_ca_field f_process[] = {
	F(struct kof_ca_process, source, KOF_CA_F_U8), F(struct kof_ca_process, platform, KOF_CA_F_U8),
	F(struct kof_ca_process, pid, KOF_CA_F_U32), F(struct kof_ca_process, ppid, KOF_CA_F_U32),
	F(struct kof_ca_process, start_time, KOF_CA_F_U64), F(struct kof_ca_process, uid, KOF_CA_F_U32),
	F(struct kof_ca_process, gid, KOF_CA_F_U32), F(struct kof_ca_process, flags, KOF_CA_F_HEX32),
	F(struct kof_ca_process, exe, KOF_CA_F_STR), F(struct kof_ca_process, comm, KOF_CA_F_STR),
	F(struct kof_ca_process, cmdline, KOF_CA_F_STR), F(struct kof_ca_process, env, KOF_CA_F_STR),
	F(struct kof_ca_process, tracer_pid, KOF_CA_F_U32), F(struct kof_ca_process, cap_eff, KOF_CA_F_HEX64),
	F(struct kof_ca_process, ns_pid, KOF_CA_F_U64), F(struct kof_ca_process, ns_mnt, KOF_CA_F_U64),
	F(struct kof_ca_process, ns_net, KOF_CA_F_U64), F(struct kof_ca_process, cwd, KOF_CA_F_STR),
	R(struct kof_ca_process, exe_file, KOF_CA_E_FILE), R(struct kof_ca_process, parent, KOF_CA_E_PROCESS),
	R(struct kof_ca_process, eres, KOF_CA_E_ERESULT), F(struct kof_ca_process, plat_flags, KOF_CA_F_HEX32), END
};
static const struct kof_ca_field f_thread[] = {
	F(struct kof_ca_thread, source, KOF_CA_F_U8), R(struct kof_ca_thread, proc, KOF_CA_E_PROCESS),
	F(struct kof_ca_thread, tid, KOF_CA_F_U32), F(struct kof_ca_thread, comm, KOF_CA_F_STR),
	F(struct kof_ca_thread, start, KOF_CA_F_HEX64), F(struct kof_ca_thread, flags, KOF_CA_F_HEX32), END
};
static const struct kof_ca_field f_region[] = {
	F(struct kof_ca_region, source, KOF_CA_F_U8), R(struct kof_ca_region, proc, KOF_CA_E_PROCESS),
	F(struct kof_ca_region, base, KOF_CA_F_HEX64), F(struct kof_ca_region, size, KOF_CA_F_U64),
	F(struct kof_ca_region, flags, KOF_CA_F_HEX32), F(struct kof_ca_region, path, KOF_CA_F_STR),
	F(struct kof_ca_region, label, KOF_CA_F_STR), R(struct kof_ca_region, file, KOF_CA_E_FILE),
	R(struct kof_ca_region, eres, KOF_CA_E_ERESULT), F(struct kof_ca_region, plat_flags, KOF_CA_F_HEX32), END
};
static const struct kof_ca_field f_module[] = {
	F(struct kof_ca_module, source, KOF_CA_F_U8), R(struct kof_ca_module, proc, KOF_CA_E_PROCESS),
	F(struct kof_ca_module, path, KOF_CA_F_STR), R(struct kof_ca_module, file, KOF_CA_E_FILE),
	F(struct kof_ca_module, cached, KOF_CA_F_U8), END
};
static const struct kof_ca_field f_socket[] = {
	F(struct kof_ca_socket, source, KOF_CA_F_U8), F(struct kof_ca_socket, proto, KOF_CA_F_U8),
	F(struct kof_ca_socket, v6, KOF_CA_F_U8), F(struct kof_ca_socket, state, KOF_CA_F_U8),
	F(struct kof_ca_socket, laddr, KOF_CA_F_ADDR16), F(struct kof_ca_socket, lport, KOF_CA_F_U16),
	F(struct kof_ca_socket, raddr, KOF_CA_F_ADDR16), F(struct kof_ca_socket, rport, KOF_CA_F_U16),
	F(struct kof_ca_socket, inode, KOF_CA_F_U64), F(struct kof_ca_socket, uid, KOF_CA_F_U32),
	F(struct kof_ca_socket, path, KOF_CA_F_STR), R(struct kof_ca_socket, proc, KOF_CA_E_PROCESS), END
};
static const struct kof_ca_field f_kmod[] = {
	F(struct kof_ca_kmod, source, KOF_CA_F_U8), F(struct kof_ca_kmod, name, KOF_CA_F_STR),
	F(struct kof_ca_kmod, taint, KOF_CA_F_STR), F(struct kof_ca_kmod, state, KOF_CA_F_STR),
	F(struct kof_ca_kmod, path, KOF_CA_F_STR), F(struct kof_ca_kmod, size, KOF_CA_F_U64),
	F(struct kof_ca_kmod, seen, KOF_CA_F_HEX32), R(struct kof_ca_kmod, file, KOF_CA_E_FILE), END
};
static const struct kof_ca_field f_persist[] = {
	F(struct kof_ca_persist, source, KOF_CA_F_U8), F(struct kof_ca_persist, att, KOF_CA_F_U16),
	F(struct kof_ca_persist, flags, KOF_CA_F_HEX32), F(struct kof_ca_persist, mech, KOF_CA_F_STR),
	F(struct kof_ca_persist, location, KOF_CA_F_STR), F(struct kof_ca_persist, name, KOF_CA_F_STR),
	F(struct kof_ca_persist, raw, KOF_CA_F_STR), F(struct kof_ca_persist, cmdline, KOF_CA_F_STR),
	F(struct kof_ca_persist, target, KOF_CA_F_STR), F(struct kof_ca_persist, user, KOF_CA_F_STR),
	F(struct kof_ca_persist, changed_ns, KOF_CA_F_I64), R(struct kof_ca_persist, cfg_file, KOF_CA_E_FILE),
	F(struct kof_ca_persist, payload, KOF_CA_F_STR), R(struct kof_ca_persist, target_file, KOF_CA_E_FILE),
	R(struct kof_ca_persist, payload_file, KOF_CA_E_FILE), R(struct kof_ca_persist, twin, KOF_CA_E_PERSIST), END
};
static const struct kof_ca_field f_eres[] = {
	ABOUT(struct kof_ca_eres),
	F(struct kof_ca_eres, object, KOF_CA_F_STR), F(struct kof_ca_eres, verdict, KOF_CA_F_STR),
	F(struct kof_ca_eres, anomalies, KOF_CA_F_HEX64), F(struct kof_ca_eres, anomaly_fmt, KOF_CA_F_U8),
	F(struct kof_ca_eres, broken, KOF_CA_F_U32), F(struct kof_ca_eres, marks, KOF_CA_F_U32),
	F(struct kof_ca_eres, depth, KOF_CA_F_U8), F(struct kof_ca_eres, anomaly_names, KOF_CA_F_STR),
	F(struct kof_ca_eres, broken_name, KOF_CA_F_STR), F(struct kof_ca_eres, entry_kind, KOF_CA_F_U32),
	F(struct kof_ca_eres, moot, KOF_CA_F_U8), F(struct kof_ca_eres, obf_n, KOF_CA_F_U32),
	F(struct kof_ca_eres, obf_status, KOF_CA_F_U8), END
};
static const struct kof_ca_field f_note[] = {
	ABOUT(struct kof_ca_note),
	F(struct kof_ca_note, object, KOF_CA_F_STR), F(struct kof_ca_note, fact, KOF_CA_F_HEX32),
	F(struct kof_ca_note, what, KOF_CA_F_STR), F(struct kof_ca_note, value, KOF_CA_F_U64), END
};
static const struct kof_ca_field f_obf[] = {
	R(struct kof_ca_obf, eres, KOF_CA_E_ERESULT), F(struct kof_ca_obf, kind, KOF_CA_F_U8),
	F(struct kof_ca_obf, state, KOF_CA_F_U8), F(struct kof_ca_obf, flags, KOF_CA_F_U8),
	F(struct kof_ca_obf, at, KOF_CA_F_U64), F(struct kof_ca_obf, len, KOF_CA_F_U64),
	F(struct kof_ca_obf, line, KOF_CA_F_U64), F(struct kof_ca_obf, col, KOF_CA_F_U64),
	F(struct kof_ca_obf, malewo, KOF_CA_F_F64), F(struct kof_ca_obf, jsd3, KOF_CA_F_F64), END
};
static const struct kof_ca_field f_gap[] = {
	F(struct kof_ca_gap, reason, KOF_CA_F_U8), F(struct kof_ca_gap, collector, KOF_CA_F_STR),
	F(struct kof_ca_gap, object, KOF_CA_F_STR), F(struct kof_ca_gap, detail, KOF_CA_F_STR),
	F(struct kof_ca_gap, count, KOF_CA_F_U64), END
};
static const struct kof_ca_field f_finding[] = {
	F(struct kof_ca_finding, rule, KOF_CA_F_STR), F(struct kof_ca_finding, title, KOF_CA_F_STR),
	F(struct kof_ca_finding, att, KOF_CA_F_U16), F(struct kof_ca_finding, technique, KOF_CA_F_STR),
	F(struct kof_ca_finding, cls, KOF_CA_F_U8), ABOUT(struct kof_ca_finding),
	F(struct kof_ca_finding, why, KOF_CA_F_STR),
	F(struct kof_ca_finding, prevalence, KOF_CA_F_U32), F(struct kof_ca_finding, joint, KOF_CA_F_U32), END
};

static const struct kof_ca_field *const fields[KOF_CA_E_COUNT] = {
	f_host, f_user, f_package, f_file, f_process, f_thread, f_region, f_module,
	f_socket, f_kmod, f_persist, f_eres, f_note, f_obf, f_gap, f_finding,
};

const struct kof_ca_field *kof_ca_fields(enum kof_ca_entity e)
{
	return (unsigned)e < KOF_CA_E_COUNT ? fields[e] : NULL;
}

const struct kof_ca_field *kof_ca_field_find(enum kof_ca_entity e, const char *name)
{
	const struct kof_ca_field *f;

	if (!name)
		return NULL;
	for (f = kof_ca_fields(e); f && f->name; f++)
		if (!strcmp(f->name, name))
			return f;
	return NULL;
}

size_t kof_ca_field_text(const struct kof_ca_model *m, enum kof_ca_entity e, uint32_t id,
			 const struct kof_ca_field *f, char *buf, size_t cap)
{
	const char *r = kof_ca_row(m, e, id);
	const void *p;
	int n = 0;

	if (!cap)
		return 0;
	buf[0] = 0;
	if (!r || !f)
		return 0;
	p = r + f->off;
	switch (f->type) {
	case KOF_CA_F_STR:
		n = snprintf(buf, cap, "%s", *(const char *const *)p);
		break;
	case KOF_CA_F_U8:
		n = snprintf(buf, cap, "%u", (unsigned)*(const uint8_t *)p);
		break;
	case KOF_CA_F_U16:
		n = snprintf(buf, cap, "%u", (unsigned)*(const uint16_t *)p);
		break;
	case KOF_CA_F_U32:
		n = snprintf(buf, cap, "%" PRIu32, *(const uint32_t *)p);
		break;
	case KOF_CA_F_REF:
		if (*(const uint32_t *)p == KOF_CA_NONE)
			n = snprintf(buf, cap, "-");
		else
			n = snprintf(buf, cap, "%s:%" PRIu32, kof_ca_entity_name((enum kof_ca_entity)f->ref),
				     *(const uint32_t *)p);
		break;
	case KOF_CA_F_U64:
		n = snprintf(buf, cap, "%" PRIu64, *(const uint64_t *)p);
		break;
	case KOF_CA_F_I64:
		n = snprintf(buf, cap, "%" PRId64, *(const int64_t *)p);
		break;
	case KOF_CA_F_F64:
		/* 17 significant digits: the double reads back bit for bit. */
		n = snprintf(buf, cap, "%.17g", *(const double *)p);
		break;
	case KOF_CA_F_HEX32:
		n = snprintf(buf, cap, "0x%" PRIx32, *(const uint32_t *)p);
		break;
	case KOF_CA_F_HEX64:
		n = snprintf(buf, cap, "0x%" PRIx64, *(const uint64_t *)p);
		break;
	case KOF_CA_F_BYTES16:
	case KOF_CA_F_ADDR16: {
		const uint8_t *b = p;
		int i;

		for (i = 0; i < 16 && (size_t)n + 3 <= cap; i++)
			n += snprintf(buf + n, cap - (size_t)n, "%02x", b[i]);
		break;
	}
	default:
		break;
	}
	if (n < 0)
		return 0;
	return (size_t)n < cap ? (size_t)n : cap - 1;
}
