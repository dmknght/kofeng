/*
 * regions.c - the map of which bytes have been decided (regions.h says what a state means and what every answer is).
 *
 * THE FORM: a directory of chunks, each chunk a sorted array of up to `cap` boundaries `offset << 3 | state`, the chunks in order, none empty. A boundary is where a
 * run of one state STARTS; the run lasts to the next boundary (or the end of the object). Before the first boundary the state is UNDECODED. Canonical: offsets strictly
 * increase and are inside the object, and no run has the state of the one before it, so for a given byte -> state function there is exactly one list.
 *
 * WHY NO CHANGE IS EVER HALF DONE. A declaration adds at most two boundaries (where its range starts and where it ends). Both are reserved (`reserve`: a spare chunk
 * and a directory slot each) BEFORE the first write, so the splice that follows allocates nothing and cannot fail: a refusal of the allocator or of the ledger is an
 * answer given while the map is still what it was. A declaration that would change nothing reserves nothing.
 */
#include "regions.h"

#include <string.h>

#define MAGIC 0x52454732u       /* "REG2": an initialised map */
#define CHUNK_DEFAULT 512u
#define CHUNK_MIN 4u
#define SIZE_MAX_OBJ (UINT64_C(1) << 61)        /* an offset is stored shifted left by three */

struct kgenome_regions_chunk {
	struct kgenome_regions_chunk *next;     /* the spare list */
	uint32_t n;
	uint32_t pad_;
	uint64_t v[];
};

struct cur {
	uint32_t c, p;
};

static inline uint64_t e_off(uint64_t e)
{
	return e >> 3;
}

static inline enum kgenome_reg_state e_st(uint64_t e)
{
	return (enum kgenome_reg_state)(e & 7u);
}

static inline uint64_t e_make(uint64_t off, enum kgenome_reg_state s)
{
	return off << 3 | (uint64_t)s;
}

static inline uint64_t *at_cur(const struct kgenome_regions *r, struct cur k)
{
	return &r->dir[k.c]->v[k.p];
}

static inline int cur_ok(const struct kgenome_regions *r, struct cur k)
{
	return k.c < r->n_dir;
}

static inline struct cur cur_end(const struct kgenome_regions *r)
{
	struct cur k = { r->n_dir, 0 };

	return k;
}

static struct cur cur_next(const struct kgenome_regions *r, struct cur k)
{
	if (++k.p >= r->dir[k.c]->n) {
		k.c++;
		k.p = 0;
	}
	return k;
}

/* The entry before `k` (the end cursor included); 0 when `k` is the first. */
static int cur_prev(const struct kgenome_regions *r, struct cur k, struct cur *out)
{
	if (k.p > 0) {
		k.p--;
	} else if (k.c > 0) {
		k.c--;
		k.p = r->dir[k.c]->n - 1u;
	} else {
		return 0;
	}
	*out = k;
	return 1;
}

static uint64_t chunk_bytes(const struct kgenome_regions *r)
{
	return sizeof(struct kgenome_regions_chunk) + (uint64_t)r->cap * sizeof(uint64_t);
}

/* A block of `n` bytes from the allocator, charged to the ledger first. NULL: refused, and *st says which (NOMEM or OVER_BUDGET). */
static void *take(struct kgenome_regions *r, uint64_t n, enum kgenome_status *st)
{
	void *p;

	if (r->led && !kgenome_ledger_charge(r->led, n)) {
		*st = KGENOME_OVER_BUDGET;
		return NULL;
	}
	p = kgenome_cfg_alloc(&r->mem, (size_t)n);
	if (!p) {
		if (r->led)
			kgenome_ledger_release(r->led, n);
		*st = KGENOME_NOMEM;
		return NULL;
	}
	r->held += n;
	return p;
}

static void give(struct kgenome_regions *r, void *p, uint64_t n)
{
	kgenome_cfg_release(&r->mem, p, (size_t)n);
	if (r->led)
		kgenome_ledger_release(r->led, n);
	r->held -= n;
}

/* Enough spare chunks and directory slots for `k` insertions. Nothing of the map changes. */
static enum kgenome_status reserve(struct kgenome_regions *r, uint32_t k)
{
	enum kgenome_status st = KGENOME_OK;

	if (r->cap_dir < r->n_dir + k) {
		uint32_t nc = r->cap_dir ? r->cap_dir : 16u;
		struct kgenome_regions_chunk **nd;

		while (nc < r->n_dir + k)
			nc *= 2u;
		nd = take(r, (uint64_t)nc * sizeof *nd, &st);
		if (!nd)
			return st;
		if (r->n_dir)
			memcpy(nd, r->dir, (size_t)r->n_dir * sizeof *nd);
		if (r->dir)
			give(r, r->dir, (uint64_t)r->cap_dir * sizeof *nd);
		r->dir = nd;
		r->cap_dir = nc;
	}
	while (r->n_spare < k) {
		struct kgenome_regions_chunk *s = take(r, chunk_bytes(r), &st);

		if (!s)
			return st;
		s->n = 0;
		s->next = r->spare;
		r->spare = s;
		r->n_spare++;
	}
	return KGENOME_OK;
}

static struct kgenome_regions_chunk *spare_pop(struct kgenome_regions *r)
{
	struct kgenome_regions_chunk *s = r->spare;

	r->spare = s->next;
	r->n_spare--;
	s->next = NULL;
	s->n = 0;
	return s;
}

/* The first boundary that starts AFTER `off` (the end cursor when none): the run that holds `off` is the boundary before it. */
static struct cur upper(const struct kgenome_regions *r, uint64_t off)
{
	uint32_t lo = 0, hi = r->n_dir, a, b;
	const struct kgenome_regions_chunk *ch;
	struct cur k;

	while (lo < hi) {
		const uint32_t mid = lo + (hi - lo) / 2u;
		const struct kgenome_regions_chunk *m = r->dir[mid];

		if (e_off(m->v[m->n - 1u]) > off)
			hi = mid;
		else
			lo = mid + 1u;
	}
	if (lo == r->n_dir)
		return cur_end(r);
	ch = r->dir[lo];
	a = 0;
	b = ch->n;
	while (a < b) {
		const uint32_t mid = a + (b - a) / 2u;

		if (e_off(ch->v[mid]) > off)
			b = mid;
		else
			a = mid + 1u;
	}
	k.c = lo;
	k.p = a;
	return k;
}

/* The state before the boundary at `k`: that of the entry before it, UNDECODED when it is the first. */
static enum kgenome_reg_state state_before(const struct kgenome_regions *r, struct cur k)
{
	struct cur p;

	return cur_prev(r, k, &p) ? e_st(*at_cur(r, p)) : KGENOME_REG_UNDECODED;
}

/* Insert `e` before the boundary at `k` (the end cursor: at the end). The chunk or directory slot it can need was reserved. The cursor of the new entry. */
static struct cur ins(struct kgenome_regions *r, struct cur k, uint64_t e)
{
	struct kgenome_regions_chunk *ch;

	if (k.c == r->n_dir) {
		if (r->n_dir && r->dir[r->n_dir - 1u]->n < r->cap) {
			ch = r->dir[r->n_dir - 1u];
			k.c = r->n_dir - 1u;
			k.p = ch->n;
		} else {
			ch = spare_pop(r);
			r->dir[r->n_dir++] = ch;
			k.c = r->n_dir - 1u;
			k.p = 0;
		}
	} else {
		ch = r->dir[k.c];
		if (ch->n == r->cap) {
			struct kgenome_regions_chunk *s = spare_pop(r);
			const uint32_t half = r->cap / 2u;

			memcpy(s->v, ch->v + half, (size_t)(r->cap - half) * sizeof *s->v);
			s->n = r->cap - half;
			ch->n = half;
			memmove(r->dir + k.c + 2u, r->dir + k.c + 1u, (size_t)(r->n_dir - k.c - 1u) * sizeof *r->dir);
			r->dir[k.c + 1u] = s;
			r->n_dir++;
			if (k.p > half) {
				k.c++;
				k.p -= half;
				ch = s;
			}
		}
	}
	memmove(ch->v + k.p + 1u, ch->v + k.p, (size_t)(ch->n - k.p) * sizeof *ch->v);
	ch->v[k.p] = e;
	ch->n++;
	r->n_run++;
	return k;
}

/* Remove the entry at `k`. The cursor of the one that followed it (the end cursor when it was the last). */
static struct cur del(struct kgenome_regions *r, struct cur k)
{
	struct kgenome_regions_chunk *ch = r->dir[k.c];

	memmove(ch->v + k.p, ch->v + k.p + 1u, (size_t)(ch->n - k.p - 1u) * sizeof *ch->v);
	ch->n--;
	r->n_run--;
	if (!ch->n) {
		memmove(r->dir + k.c, r->dir + k.c + 1u, (size_t)(r->n_dir - k.c - 1u) * sizeof *r->dir);
		r->n_dir--;
		ch->next = r->spare;
		r->spare = ch;
		r->n_spare++;
		k.p = 0;
	} else if (k.p == ch->n) {
		k.c++;
		k.p = 0;
	}
	return k;
}

static inline void note(struct kgenome_regions *r, enum kgenome_status s)
{
	r->status = kgenome_status_merge(r->status, s);
}

static inline int ready(const struct kgenome_regions *r)
{
	return r && r->magic_ == MAGIC;
}

enum kgenome_status kgenome_regions_init(struct kgenome_regions *r, const struct kgenome_regions_cfg *cfg)
{
	if (!r)
		return KGENOME_BAD_INPUT;
	memset(r, 0, sizeof *r);
	if (!cfg || cfg->size > SIZE_MAX_OBJ)
		return KGENOME_BAD_INPUT;
	r->size = cfg->size;
	r->cap = cfg->chunk ? (cfg->chunk < CHUNK_MIN ? CHUNK_MIN : cfg->chunk) : CHUNK_DEFAULT;
	if (cfg->mem)
		r->mem = *cfg->mem;
	r->led = cfg->led;
	r->magic_ = MAGIC;
	return KGENOME_OK;
}

void kgenome_regions_free(struct kgenome_regions *r)
{
	uint32_t i;

	if (!ready(r))
		return;
	for (i = 0; i < r->n_dir; i++)
		give(r, r->dir[i], chunk_bytes(r));
	while (r->spare) {
		struct kgenome_regions_chunk *s = r->spare;

		r->spare = s->next;
		give(r, s, chunk_bytes(r));
	}
	if (r->dir)
		give(r, r->dir, (uint64_t)r->cap_dir * sizeof *r->dir);
	memset(r, 0, sizeof *r);
}

/* A run starts at exactly `x` (< size): add the boundary when the run that holds `x` starts earlier. Its state is the one it splits, so nothing changes yet. */
static void split_at(struct kgenome_regions *r, uint64_t x)
{
	struct cur k = upper(r, x), p;

	if (cur_prev(r, k, &p) && e_off(*at_cur(r, p)) == x)
		return;
	(void)ins(r, k, e_make(x, state_before(r, k)));
}

/* What the declaration finds in [off, end), classified against `want`, nothing written. 1 when some byte would rise. */
static int survey(const struct kgenome_regions *r, uint64_t off, uint64_t end, enum kgenome_reg_state want, struct kgenome_regions_res *res)
{
	struct cur k = upper(r, off);
	enum kgenome_reg_state cur = state_before(r, k);
	uint64_t pos = off;
	int rise = 0;

	while (pos < end) {
		const uint64_t nxt = cur_ok(r, k) ? e_off(*at_cur(r, k)) : r->size;
		const uint64_t seg = nxt < end ? nxt : end, n = seg - pos;

		if (cur < want) {
			res->raised += n;
			rise = 1;
			if (KGENOME_REG_IS_LIB(want) && cur != KGENOME_REG_UNDECODED)
				res->analysed += n;
		} else if (cur == want) {
			res->same += n;
		} else {
			if (!res->higher)
				res->first_higher = pos;
			res->higher += n;
		}
		pos = seg;
		if (pos < end) {
			cur = e_st(*at_cur(r, k));
			k = cur_next(r, k);
		}
	}
	return rise;
}

enum kgenome_status kgenome_regions_declare(struct kgenome_regions *r, uint64_t off, uint64_t len, enum kgenome_reg_state state, struct kgenome_regions_res *res)
{
	struct kgenome_regions_res local;
	enum kgenome_status st = KGENOME_OK, s;
	uint64_t end;
	struct cur k, s0 = { 0, 0 }, p;
	enum kgenome_reg_state before;

	if (!res)
		res = &local;
	memset(res, 0, sizeof *res);
	if (!ready(r) || (unsigned)state > (unsigned)KGENOME_REG_STATICLIB)
		return KGENOME_BAD_INPUT;
	if (!len || state == KGENOME_REG_UNDECODED)
		return KGENOME_OK;
	end = off + len < off ? UINT64_MAX : off + len;
	if (off >= r->size) {
		res->clipped = len;
		note(r, KGENOME_TRUNCATED);
		return KGENOME_TRUNCATED;
	}
	if (end > r->size) {
		res->clipped = end - r->size;
		end = r->size;
		st = KGENOME_TRUNCATED;
	}
	if (survey(r, off, end, state, res)) {
		s = reserve(r, 2u);
		if (s != KGENOME_OK) {
			memset(res, 0, sizeof *res);
			note(r, s);
			return s;
		}
		split_at(r, off);
		if (end < r->size)
			split_at(r, end);
		/* raise every run that starts in [off, end) */
		k = upper(r, off);
		(void)cur_prev(r, k, &s0);              /* the boundary that starts exactly at `off` */
		for (k = s0; cur_ok(r, k) && e_off(*at_cur(r, k)) < end; k = cur_next(r, k)) {
			uint64_t *e = at_cur(r, k);

			if (e_st(*e) < state)
				*e = e_make(e_off(*e), state);
		}
		/* join: a boundary whose state is its predecessor's is no boundary. Only those from `off` to `end` can have become so. */
		before = cur_prev(r, s0, &p) ? e_st(*at_cur(r, p)) : KGENOME_REG_UNDECODED;
		for (k = s0; cur_ok(r, k) && e_off(*at_cur(r, k)) <= end;) {
			if (e_st(*at_cur(r, k)) == before) {
				k = del(r, k);
			} else {
				before = e_st(*at_cur(r, k));
				k = cur_next(r, k);
			}
		}
	}
	if (st != KGENOME_OK)
		note(r, st);
	return st;
}

enum kgenome_reg_state kgenome_regions_state(const struct kgenome_regions *r, uint64_t off, uint64_t *run)
{
	struct cur k;
	enum kgenome_reg_state s;

	if (run)
		*run = 0;
	if (!ready(r) || off >= r->size)
		return KGENOME_REG_UNDECODED;
	k = upper(r, off);
	s = state_before(r, k);
	if (run)
		*run = (cur_ok(r, k) ? e_off(*at_cur(r, k)) : r->size) - off;
	return s;
}

void kgenome_regions_note(struct kgenome_regions *r, enum kgenome_status s)
{
	if (ready(r))
		note(r, s);
}

enum kgenome_status kgenome_regions_status(const struct kgenome_regions *r)
{
	return ready(r) ? r->status : KGENOME_BAD_INPUT;
}

uint64_t kgenome_regions_held(const struct kgenome_regions *r)
{
	return ready(r) ? r->held : 0;
}

int kgenome_regions_check(const struct kgenome_regions *r)
{
	uint64_t n = 0, last = 0;
	enum kgenome_reg_state before = KGENOME_REG_UNDECODED;
	uint32_t i, j;

	if (!ready(r))
		return 0;
	for (i = 0; i < r->n_dir; i++) {
		const struct kgenome_regions_chunk *ch = r->dir[i];

		if (!ch || !ch->n || ch->n > r->cap)
			return 0;
		for (j = 0; j < ch->n; j++) {
			const uint64_t o = e_off(ch->v[j]);

			if (o >= r->size || (n && o <= last) || e_st(ch->v[j]) == before || (ch->v[j] & 7u) > (unsigned)KGENOME_REG_STATICLIB)
				return 0;
			before = e_st(ch->v[j]);
			last = o;
			n++;
		}
	}
	return n == r->n_run;
}

/* Any byte of [off, off + len) whose state is in [lo, hi], by the runs. */
static int has_between(const struct kgenome_regions *r, uint64_t off, uint64_t len, enum kgenome_reg_state lo, enum kgenome_reg_state hi)
{
	uint64_t end, pos = off;

	if (!ready(r) || !len || off >= r->size)
		return 0;
	end = off + len < off ? UINT64_MAX : off + len;
	if (end > r->size)
		end = r->size;
	while (pos < end) {
		uint64_t run = 0;
		const enum kgenome_reg_state s = kgenome_regions_state(r, pos, &run);

		if (s >= lo && s <= hi)
			return 1;
		pos += run ? run : end;
	}
	return 0;
}

int kgenome_regions_has(const struct kgenome_regions *r, uint64_t off, uint64_t len, enum kgenome_reg_state state)
{
	return has_between(r, off, len, state, state);
}

int kgenome_regions_has_lib(const struct kgenome_regions *r, uint64_t off, uint64_t len)
{
	return has_between(r, off, len, KGENOME_REG_LIBGUESS, KGENOME_REG_STATICLIB);
}
