/*
 * reltab_hold.h - THE RELOCATION TABLE A TEST HANDS OVER (PIPE-6, 2026-12-06).
 *
 * An ELF's CODE relocation table is made ONCE, by the object's owner (the engine's sc_relocs), and the diagnose scan reads the
 * table it is handed (kgenome_diag_inputs.relocs); it builds none of its own (it did, whenever the caller handed none). A test that
 * stands in for the owner builds the table here, with the builder the engine uses (kgenome_elf_reloc_table_led, CODE kind), and
 * hands it in. A scan reads the table until it is freed and the callers free their scans in their own order, so a table made here
 * is kept until the process ends (atexit), where it is freed: one owner, one free site. The pattern is imptab_hold.h's.
 */
#ifndef KOFENG_TESTS_RELTAB_HOLD_H
#define KOFENG_TESTS_RELTAB_HOLD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <genotype/image/obj.h>
#include <genotype/image/elf_image.h>

static struct kgenome_elf_relocs **reltab_hold_v;
static unsigned reltab_hold_n, reltab_hold_cap;

static __attribute__((unused)) void reltab_hold_free_all(void)
{
	unsigned i;

	for (i = 0; i < reltab_hold_n; i++) {
		kgenome_elf_reloc_table_free(reltab_hold_v[i]);
		free(reltab_hold_v[i]);
	}
	free(reltab_hold_v);
	reltab_hold_v = NULL;
	reltab_hold_n = reltab_hold_cap = 0;
}

/* The CODE relocation table of the ELF `obj` describes over `b`/`n`, made once and kept; NULL for an object that is not a valid ELF. */
static inline __attribute__((unused)) const struct kgenome_elf_relocs *reltab_hold(const struct kgenome_obj *obj, const uint8_t *b, uint64_t n)
{
	const struct kgenome_elf_info *ei = obj && obj->format == KGENOME_FMT_ELF ? kgenome_obj_elf(obj) : NULL;
	struct kgenome_elf_relocs *t;

	if (!ei || !ei->valid || !b)
		return NULL;
	if (reltab_hold_n == reltab_hold_cap) {
		struct kgenome_elf_relocs **g = realloc(reltab_hold_v, (size_t)(reltab_hold_cap ? reltab_hold_cap * 2u : 64u) * sizeof *g);

		if (!g) {
			fprintf(stderr, "reltab_hold: out of memory\n");
			abort();
		}
		if (!reltab_hold_v)
			atexit(reltab_hold_free_all);
		reltab_hold_v = g;
		reltab_hold_cap = reltab_hold_cap ? reltab_hold_cap * 2u : 64u;
	}
	t = calloc(1, sizeof *t);
	if (!t) {
		fprintf(stderr, "reltab_hold: out of memory\n");
		abort();
	}
	(void)kgenome_elf_reloc_table_led(kof_buf_make(b, n), ei, KGENOME_ELF_RELOC_CODE, t, NULL);
	reltab_hold_v[reltab_hold_n++] = t;
	return t;
}

#endif
