/*
 * objctx_store.c - THE OBJECT'S STORE: the one place what a module or a stage submits about the object is kept (sc->store,
 * scan_state_life.h; owner "Theo hướng A": the engine makes the data and the mechanism a module reports through, and collects it in
 * one place). Its rows are the object's and its capacity the scanner's: LIFETIME at struct kof_scan_store (scan_state_life.h).
 *
 * ONE ENTRY, oc_store_submit, one request (struct kof_store_rec): the engine checks the record against the object and the kind's own
 * rule, copies the value ONCE into the store's pool and charges what it grew to the scanner's ceiling. The kinds and their rules are
 * the ones their slots had before the store (fix_pipe P4: outputs unchanged), each written once here:
 *
 *   PATCH   (norm_patch) a range inside the object, `n` <= `len` plaintext bytes; ranges in increasing order, none overlapping, so a
 *           range is checked against the row before it only (O(1)) and the plaintext of all of them together is at most the object's
 *           size. A malformed range (empty, outside, shorter than its plaintext, out of order) is the module's error, answered 0 and
 *           traced, not a bound. KOF_STORE_PATCH_MAX rows.
 *   IMPORT  (sym_import) "dll\0fn\0", handed in as two parts (value, tail) and copied once; the same pair again is kept once and
 *           answers 1 without a second charge.
 *
 * THE BOUNDS. Every byte of capacity the store holds (rows and pool) is charged to the engine's count as it grows (a kept buffer,
 * oc_kept_grew: the capacity outlives the object, so it is not the tree's resident bytes), and a growth the room (oc_scan_room, the
 * same question as before the capacity was kept) cannot pay for is refused: the record is not kept, the object says so (OC_LIMIT:
 * limit_hits) and the submitter is answered 0. Before
 * the store an IMPORT was strdup'd into a table the scanner kept across objects and charged nothing (tests/unit/obj_store.c).
 *
 * NOT in the store (and why): a child's declarations (kof_src_declare_*, sc->pend) describe ANOTHER object (SPEC fix_pipe Q20); the
 * symbol block is built from the object's tables and the IMPORT rows are merged into it (sym_declared), so it is a product of the
 * store and not a second carrier of these rows.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../kofcore/kofdebug.h"
#include <stdlib.h>
#include <string.h>

/*
 * A DoS bound on the PATCH table, not a size the evidence was measured to need: 65536 rows is 1.5 MiB of table. The one module
 * that declares ranges (delphi_xjoin_00.c) stops at 1024 a program; the 78 Delphi programs on this machine hold 48,002 string
 * records together (kofmod/delphi.h), at most a few thousand each.
 */
#define KOF_STORE_PATCH_MAX 65536u

/* Grow a buffer of `elem`-byte rows to hold `want`; 0 when the room or the allocator says no (the buffer is then as it was). Doubling
 * from 64; when the doubled size does not fit the room, exactly `want`. The growth is charged as a kept buffer (LIFETIME at struct
 * kof_scan_store): `charged` is the store's one count of it. Guard clauses, nesting 1. */
static int store_grow(struct kof_scanner *sc, void **tab, uint64_t *cap, size_t elem, uint64_t want)
{
	uint64_t nc, delta;
	void *t;

	if (want <= *cap)
		return 1;
	nc = *cap ? *cap * 2u : 64u;
	if (nc < want)
		nc = want;
	delta = (nc - *cap) * elem;
	if (delta > oc_scan_room(sc)) {
		nc = want;
		delta = (nc - *cap) * elem;
	}
	if (delta > oc_scan_room(sc)) {
		KOF_TRACE("[store] grow refused: %llu -> %llu rows of %zu, room %llu\n", (unsigned long long)*cap, (unsigned long long)nc, elem,
			  (unsigned long long)oc_scan_room(sc));
		return 0;
	}
	t = realloc(*tab, (size_t)(nc * elem));
	if (!t) {
		KOF_TRACE("[store] grow: allocator refused %llu bytes\n", (unsigned long long)(nc * elem));
		return 0;
	}
	oc_kept_grew(sc, *cap * elem, nc * elem);
	sc->store.charged += delta;
	KOF_TRACE("[store] grow: %llu -> %llu rows of %zu (+%llu bytes, store holds %llu)\n", (unsigned long long)*cap, (unsigned long long)nc,
		  elem, (unsigned long long)delta, (unsigned long long)sc->store.charged);
	*tab = t;
	*cap = nc;
	return 1;
}

/* What a kind's rule answers about one record. */
enum store_admit { STORE_REFUSE, STORE_HELD, STORE_ADD };

/* The PATCH rule: the range may be kept after the rows already there (checked against the last one only), and the table has room. */
static enum store_admit patch_admit(const struct kof_obj_ctx *ctx, const struct kof_scan_store *st, const struct kof_store_rec *r)
{
	const struct kof_store_tab *t = &st->tab[KOF_STORE_PATCH];

	if (!r->len || r->off > ctx->obj_size || r->len > ctx->obj_size - r->off || r->n > r->len || (r->n && !r->value) ||
	    (t->n && r->off < t->r[t->n - 1u].off + t->r[t->n - 1u].len)) {
		KOF_TRACE("[norm] patch refused: off=%llu len=%llu n=%u (object %llu, %u declared)\n", (unsigned long long)r->off,
			  (unsigned long long)r->len, (unsigned)r->n, (unsigned long long)ctx->obj_size, (unsigned)t->n);
		return STORE_REFUSE;
	}
	if (t->n == KOF_STORE_PATCH_MAX) {
		OC_LIMIT(kof_scan_of(ctx), "norm patch: the object's table is full");
		return STORE_REFUSE;
	}
	return STORE_ADD;
}

/* The IMPORT rule: the same bytes again are held already (kept once, no second charge). */
static enum store_admit import_admit(const struct kof_obj_ctx *ctx, const struct kof_scan_store *st, const struct kof_store_rec *r)
{
	const struct kof_store_tab *t = &st->tab[KOF_STORE_IMPORT];
	uint32_t i;

	(void)ctx;
	if ((r->n && !r->value) || (r->n_tail && !r->tail))
		return STORE_REFUSE;
	/* KNOWN DEFECT REV-STORE-IMPSCAN (2026-12-08, R) [sev L]: import_admit compares the new pair with EVERY IMPORT row already kept (memcmp per row),
	 * so n submits cost O(n^2) compares (rule 5: table lookup, not re-scan). Trigger: a module submitting thousands of imports for one object.
	 * Effect: scan time grows with the square of the import count; no wrong answer. Reproducer: tests/unit/obj_store.c with 50,000 distinct pairs.
	 * Fix: keep a hash of (value, tail) beside the rows, sized with them and charged by store_grow; admit = one probe. */
	for (i = 0; i < t->n; i++)
		if (t->r[i].n == r->n + r->n_tail && !memcmp(st->pool + t->r[i].at, r->value, (size_t)r->n) &&
		    !memcmp(st->pool + t->r[i].at + r->n, r->tail, (size_t)r->n_tail))
			return STORE_HELD;
	return STORE_ADD;
}

/*
 * THE KINDS, one row each (owner 2026-12-06: routing through a dispatcher, a callback table): the rule a record must pass and what a
 * refusal of each growth says (the words its slot used before the store). A new kind is a row here and an enumerator in
 * enum kof_store_kind; oc_store_submit does not change.
 */
static const struct store_kind {
	enum store_admit (*admit)(const struct kof_obj_ctx *ctx, const struct kof_scan_store *st, const struct kof_store_rec *r);
	const char *say_rows;
	const char *say_pool;
} store_kinds[KOF_STORE_KINDS] = {
	[KOF_STORE_PATCH]  = { patch_admit,  "norm patch: table not grown",        "norm patch: plaintext not kept" },
	[KOF_STORE_IMPORT] = { import_admit, "import declaration table not grown", "import declaration name not allocated" },
};

int oc_store_submit(const struct kof_obj_ctx *ctx, const struct kof_store_rec *r)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct store_kind *k;
	struct kof_scan_store *st;
	struct kof_store_tab *t;
	enum store_admit a;
	uint64_t cap;

	if (!sc || !r || r->kind >= KOF_STORE_KINDS)
		return 0;
	k = &store_kinds[r->kind];
	st = &sc->store;
	t = &st->tab[r->kind];
	a = k->admit(ctx, st, r);
	KOF_TRACE("[store] submit kind=%u off=%llu len=%llu bytes=%llu: %s (rows %u)\n", (unsigned)r->kind, (unsigned long long)r->off,
		  (unsigned long long)r->len, (unsigned long long)(r->n + r->n_tail),
		  a == STORE_REFUSE ? "refused" : a == STORE_HELD ? "held already" : "add", (unsigned)t->n);
	if (a == STORE_REFUSE)
		return 0;
	if (a == STORE_HELD)
		return 1;
	cap = t->cap;
	if (!store_grow(sc, (void **)&t->r, &cap, sizeof *t->r, (uint64_t)t->n + 1u)) {
		OC_LIMIT(sc, k->say_rows);
		return 0;
	}
	t->cap = (uint32_t)cap;
	if (!store_grow(sc, (void **)&st->pool, &st->pool_cap, 1u, st->pool_n + r->n + r->n_tail)) {
		OC_LIMIT(sc, k->say_pool);
		return 0;
	}
	if (r->n)
		memcpy(st->pool + st->pool_n, r->value, (size_t)r->n);
	if (r->n_tail)
		memcpy(st->pool + st->pool_n + r->n, r->tail, (size_t)r->n_tail);
	t->r[t->n].off = r->off;
	t->r[t->n].len = r->len;
	t->r[t->n].at = st->pool_n;
	t->r[t->n].n = r->n + r->n_tail;
	st->pool_n += r->n + r->n_tail;
	t->n++;
	return 1;
}

/* The object's end: the rows are forgotten, the capacity and its charge are kept for the next object. Called only by sx_obj_begin. */
void oc_store_reset(struct kof_scanner *sc)
{
	struct kof_scan_store *st = &sc->store;
	uint32_t k;

	KOF_TRACE("[store] reset: patch %u, import %u rows, %llu pool bytes; %llu bytes of capacity kept\n", (unsigned)st->tab[KOF_STORE_PATCH].n,
		  (unsigned)st->tab[KOF_STORE_IMPORT].n, (unsigned long long)st->pool_n, (unsigned long long)st->charged);
	for (k = 0; k < KOF_STORE_KINDS; k++)
		st->tab[k].n = 0;
	st->pool_n = 0;
	st->patch_carried = 0;
}

/* The scanner's end, or a trim: the buffers are freed and their charge is given back. Called only by kof_scan_free and kof_scan_trim.
 * Idempotent. */
void oc_store_free(struct kof_scanner *sc)
{
	struct kof_scan_store *st = &sc->store;
	uint32_t k;

	KOF_TRACE("[store] free: %llu bytes of capacity given back\n", (unsigned long long)st->charged);
	for (k = 0; k < KOF_STORE_KINDS; k++)
		free(st->tab[k].r);
	free(st->pool);
	oc_kept_give(sc, st->charged);
	memset(st, 0, sizeof *st);
}
