/*
 * imptab_hold.h - THE IMPORT TABLE A TEST HANDS OVER (PIPE-2, 2026-12-06).
 *
 * A PE's import table is made ONCE, by the object's owner, and every reader in the lib reads the table it is handed: the diagnose
 * scan, the API-hash run and the emulated run build none of their own (they did, whenever the caller handed none). A test that
 * stands in for the owner builds the table here, with the builder the engine uses (kgenome_pe_imptab_build_led), and hands it in
 * (kgenome_diag_inputs.imports, kgenome_emu_unp_pe_req.imports). A scan reads the table until it is freed and the callers free their
 * scans in their own order, so a table made here is kept until the process ends (atexit), where it is freed: one owner, one free site.
 */
#ifndef KOFENG_TESTS_IMPTAB_HOLD_H
#define KOFENG_TESTS_IMPTAB_HOLD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <genotype/image/obj.h>
#include <genotype/image/pe_image.h>

static struct kgenome_pe_imptab **imptab_hold_v;
static unsigned imptab_hold_n, imptab_hold_cap;

static __attribute__((unused)) void imptab_hold_free_all(void)
{
	unsigned i;

	for (i = 0; i < imptab_hold_n; i++) {
		kgenome_pe_imptab_free(imptab_hold_v[i]);
		free(imptab_hold_v[i]);
	}
	free(imptab_hold_v);
	imptab_hold_v = NULL;
	imptab_hold_n = imptab_hold_cap = 0;
}

/* The import table of the PE `obj` describes over `b`/`n`, made once and kept; NULL for an object that is not a valid PE. */
static inline __attribute__((unused)) const struct kgenome_pe_imptab *imptab_hold(const struct kgenome_obj *obj, const uint8_t *b, uint64_t n)
{
	const struct kgenome_pe_info *p = obj && obj->format == KGENOME_FMT_PE ? kgenome_obj_pe(obj) : NULL;
	struct kgenome_pe_imptab *t;

	if (!p || !p->valid)
		return NULL;
	if (imptab_hold_n == imptab_hold_cap) {
		struct kgenome_pe_imptab **g = realloc(imptab_hold_v, (size_t)(imptab_hold_cap ? imptab_hold_cap * 2u : 64u) * sizeof *g);

		if (!g) {
			fprintf(stderr, "imptab_hold: out of memory\n");
			abort();
		}
		if (!imptab_hold_v)
			atexit(imptab_hold_free_all);
		imptab_hold_v = g;
		imptab_hold_cap = imptab_hold_cap ? imptab_hold_cap * 2u : 64u;
	}
	t = calloc(1, sizeof *t);
	if (!t) {
		fprintf(stderr, "imptab_hold: out of memory\n");
		abort();
	}
	kgenome_pe_imptab_build_led(kof_buf_make(b, n), p, t, NULL);
	imptab_hold_v[imptab_hold_n++] = t;
	return t;
}

#endif
