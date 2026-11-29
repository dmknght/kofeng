/*
 * scan_norm_patch.c - the DECRYPT step of the normalised view: what a module said a range of the object holds
 * once a cipher it knows is undone (the `norm_patch` slot, kofcontent.h), kept for the object and written into
 * the bytes the view is made from before the view's own passes run (scan_norm.c, norm_decode).
 *
 * WHY A STEP OF THE VIEW AND NOT A CHILD (owner, 2026-11-19): the decrypted strings of a program are not an
 * unpacked object; "treat them as part of the norm" - the norm is decrypt, then norm, in one view. A child (a text
 * object, or a rewritten copy of the program) was a second object beside the program, and a copy ended the host's
 * chain so the program lost its own view. Here nothing is produced: the object stays as it is, and its one view
 * carries the plaintext at the object's own offsets (1:1, so the view's boundary table is unchanged).
 *
 * THE BOUNDS. A range lies inside the object and the ranges come in increasing order, none overlapping, so a range
 * is checked against the one before it only (O(1)) and the plaintext of all of them together is at most the
 * object's size. The table is charged to the scanner's ledger as it grows and refused when the ledger has no room;
 * KOF_NORM_PATCH_MAX bounds the table's rows. A range refused for either is reported on the object (oc_scan_limit),
 * and the module is answered 0. A range that is malformed (empty, outside, shorter than its plaintext, out of order)
 * is the module's error, not a bound: it is answered 0 and traced.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../kofcore/kofdebug.h"
#include <stdlib.h>
#include <string.h>

/*
 * A DoS bound on the table, not a size the evidence was measured to need: 65536 rows is 1.5 MiB of table. The one
 * module that declares ranges (delphi_xjoin_00.c) stops at 1024 a program; the 78 Delphi programs on this machine
 * hold 48,002 string records together (kofmod/delphi.h), at most a few thousand each.
 */
#define KOF_NORM_PATCH_MAX 65536u

/* Grow a buffer of `elem`-byte rows to hold `want`, charged to the ledger; 0 when the ledger or the allocator
 * says no (the buffer is then as it was). */
static int npatch_grow(struct kof_scanner *sc, void **tab, uint64_t *cap, size_t elem, uint64_t want)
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
		if (delta > oc_scan_room(sc))
			return 0;
	}
	t = realloc(*tab, (size_t)(nc * elem));
	if (!t)
		return 0;
	*tab = t;
	*cap = nc;
	scan_charge(sc, delta);
	sc->obj.npatch.charged += delta;
	return 1;
}

int oc_norm_patch(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, const void *bytes, uint32_t n)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	struct kof_scan_obj_npatch *t;
	uint64_t cap;

	if (!sc)
		return 0;
	t = &sc->obj.npatch;
	if (!len || off > ctx->obj_size || len > ctx->obj_size - off || n > len || (n && !bytes) ||
	    (t->n && off < t->p[t->n - 1u].off + t->p[t->n - 1u].len)) {
		KOF_TRACE("[norm] patch refused: off=%llu len=%llu n=%u (object %llu, %u declared)\n", (unsigned long long)off,
			  (unsigned long long)len, (unsigned)n, (unsigned long long)ctx->obj_size, (unsigned)t->n);
		return 0;
	}
	if (t->n == KOF_NORM_PATCH_MAX) {
		OC_LIMIT(sc, "norm patch: the object's table is full");
		return 0;
	}
	cap = t->cap;
	if (!npatch_grow(sc, (void **)&t->p, &cap, sizeof *t->p, (uint64_t)t->n + 1u)) {
		OC_LIMIT(sc, "norm patch: table not grown");
		return 0;
	}
	t->cap = (uint32_t)cap;
	if (!npatch_grow(sc, (void **)&t->pool, &t->pool_cap, 1u, t->pool_n + n)) {
		OC_LIMIT(sc, "norm patch: plaintext not kept");
		return 0;
	}
	if (n)
		memcpy(t->pool + t->pool_n, bytes, n);
	t->p[t->n].off = off;
	t->p[t->n].len = len;
	t->p[t->n].at = t->pool_n;
	t->p[t->n].n = n;
	t->pool_n += n;
	t->n++;
	return 1;
}

/*
 * Write the declared ranges into `dst` (the object's copy, `dn` bytes). `keep` NULL: every byte of every range.
 * `keep` given: only the bytes it marks, which is how the bytes a view keeps verbatim are put back as the DECRYPTED
 * object holds them and not as the file does. Ranges were checked against the object they were declared on, and
 * `dn` is that object's size; a range past `dn` is cut there all the same.
 */
void sx_norm_patch_apply(const struct kof_scanner *sc, uint8_t *dst, uint64_t dn, const uint8_t *keep)
{
	const struct kof_scan_obj_npatch *t = &sc->obj.npatch;
	uint32_t i;

	for (i = 0; i < t->n; i++) {
		const struct kof_norm_patch *r = &t->p[i];
		uint64_t j, e;

		if (r->off >= dn)
			break;
		e = r->len > dn - r->off ? dn - r->off : r->len;
		if (!keep) {
			uint64_t m = r->n < e ? r->n : e;

			memcpy(dst + r->off, t->pool + r->at, (size_t)m);
			memset(dst + r->off + m, 0, (size_t)(e - m));
			continue;
		}
		for (j = 0; j < e; j++) {
			uint64_t o = r->off + j;

			if (keep[o >> 3] & (uint8_t)(1u << (o & 7u)))
				dst[o] = j < r->n ? t->pool[r->at + j] : 0u;
		}
	}
}

/*
 * The object ends: ranges were declared and no view carried them (the chain stopped before the view, the object is
 * not one a view is made of, or a bound refused the view). The plaintext was evidence, so the object says it is
 * incomplete. Before the verdict reads the object's limit.
 */
void sx_norm_patch_end(struct kof_scanner *sc)
{
	if (sc->obj.npatch.n && !sc->obj.npatch.carried) {
		KOF_TRACE("[norm] %u declared decrypted range(s) reached no view\n", (unsigned)sc->obj.npatch.n);
		oc_scan_limit(sc);
	}
}

/* Release what the ranges hold and give back what they were charged. Idempotent. */
void sx_norm_patch_drop(struct kof_scanner *sc)
{
	struct kof_scan_obj_npatch *t = &sc->obj.npatch;

	free(t->p);
	free(t->pool);
	oc_scan_release(sc, t->charged);
	memset(t, 0, sizeof *t);
}
