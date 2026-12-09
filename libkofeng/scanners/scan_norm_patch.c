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
 * WHERE THE RANGES ARE KEPT: the object's store (objctx_store.c, kind KOF_STORE_PATCH), which holds the rule a range
 * must meet, its bounds and its charge; this file is the slot's adapter and the step that reads the rows.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../kofcore/kofdebug.h"
#include <stdlib.h>
#include <string.h>

/* The `norm_patch` slot: one PATCH row of the object's store. */
int oc_norm_patch(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, const void *bytes, uint32_t n)
{
	return oc_store_submit(ctx, &(const struct kof_store_rec){ .kind = KOF_STORE_PATCH, .off = off, .len = len,
								   .value = bytes, .n = n });
}

/*
 * Write the declared ranges into `dst` (the object's copy, `dn` bytes). `keep` NULL: every byte of every range.
 * `keep` given: only the bytes it marks, which is how the bytes a view keeps verbatim are put back as the DECRYPTED
 * object holds them and not as the file does. Ranges were checked against the object they were declared on, and
 * `dn` is that object's size; a range past `dn` is cut there all the same.
 */
void sx_norm_patch_apply(const struct kof_scanner *sc, uint8_t *dst, uint64_t dn, const uint8_t *keep)
{
	uint32_t i, nr = oc_store_n(sc, KOF_STORE_PATCH);

	for (i = 0; i < nr; i++) {
		const struct kof_store_row *r = oc_store_row(sc, KOF_STORE_PATCH, i);
		const uint8_t *v = oc_store_value(sc, r);
		uint64_t j, e;

		if (r->off >= dn)
			break;
		e = r->len > dn - r->off ? dn - r->off : r->len;
		if (!keep) {
			uint64_t m = r->n < e ? r->n : e;

			memcpy(dst + r->off, v, (size_t)m);
			memset(dst + r->off + m, 0, (size_t)(e - m));
			continue;
		}
		for (j = 0; j < e; j++) {
			uint64_t o = r->off + j;

			if (keep[o >> 3] & (uint8_t)(1u << (o & 7u)))
				dst[o] = j < r->n ? v[j] : 0u;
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
	if (oc_store_n(sc, KOF_STORE_PATCH) && !sc->store.patch_carried) {
		KOF_TRACE("[norm] %u declared decrypted range(s) reached no view\n", (unsigned)oc_store_n(sc, KOF_STORE_PATCH));
		oc_scan_limit(sc);
	}
}
