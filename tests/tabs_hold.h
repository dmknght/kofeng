/*
 * tabs_hold.h - THE SYMBOL RECORDS A TEST HANDS OVER (fix_pipe package 8, PIPE-5, 2026-12-06).
 *
 * An ELF's .symtab and .dynsym records are parsed ONCE, by the object's owner (the engine's oc_tables, the examiner's kof_inspect_tables),
 * and every reader in the lib reads the product it is handed (kgenome_obj.tables, or the reader's `tabs` argument): the library spans,
 * the symbol block, the import set, the embedded-object candidates, the function seeds. None of them parses the table on its own (they
 * did). A test that stands in for the owner builds the product here, with the one walker (kgenome_elf_tables_make), and hands it in.
 * A reader may hold it until the test ends and the callers free their objects in their own order, so a product made here is kept until
 * the process ends (atexit), where it is freed: one owner, one free site. The pattern is imptab_hold.h's.
 */
#ifndef KOFENG_TESTS_TABS_HOLD_H
#define KOFENG_TESTS_TABS_HOLD_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <genotype/image/obj.h>
#include <genotype/image/elf_image.h>

/* PER THREAD (E26, E25-TABSHOLD-RACE fixed): hostile_lifetime's parallel instances call tabs_hold from 8 threads; one table per process grown by realloc with no
 * lock gave ASAN "attempting double-free" (F19). The main thread's are freed at exit; another thread calls tabs_hold_free_all before it ends. */
static _Thread_local struct kgenome_elf_tables **tabs_hold_v;
static _Thread_local unsigned tabs_hold_n, tabs_hold_cap;
static _Thread_local int tabs_hold_armed;

static __attribute__((unused)) void tabs_hold_free_all(void)
{
	unsigned i;

	for (i = 0; i < tabs_hold_n; i++) {
		kgenome_elf_tables_free(tabs_hold_v[i], NULL);
		free(tabs_hold_v[i]);
	}
	free(tabs_hold_v);
	tabs_hold_v = NULL;
	tabs_hold_n = tabs_hold_cap = 0;
}

/* The symbol records of the ELF `ei` describes over `b`/`n`, made once and kept; NULL when `ei` is not a valid ELF description. */
static inline __attribute__((unused)) const struct kgenome_elf_tables *tabs_hold(const struct kgenome_elf_info *ei, const uint8_t *b, uint64_t n)
{
	struct kgenome_elf_tables *t;

	if (!ei || !ei->valid || !b)
		return NULL;
	if (tabs_hold_n == tabs_hold_cap) {
		struct kgenome_elf_tables **g = realloc(tabs_hold_v, (size_t)(tabs_hold_cap ? tabs_hold_cap * 2u : 64u) * sizeof *g);

		if (!g) {
			fprintf(stderr, "tabs_hold: out of memory\n");
			abort();
		}
		if (!tabs_hold_armed) {
			tabs_hold_armed = 1;
			atexit(tabs_hold_free_all);     /* (registered by each thread that holds; at exit it frees the exiting thread's table, the main one's) */
		}
		tabs_hold_v = g;
		tabs_hold_cap = tabs_hold_cap ? tabs_hold_cap * 2u : 64u;
	}
	t = calloc(1, sizeof *t);
	if (!t) {
		fprintf(stderr, "tabs_hold: out of memory\n");
		abort();
	}
	(void)kgenome_elf_tables_make(&(const struct kgenome_elf_tables_req){ .file = kof_buf_make(b, n), .elf = ei }, t);
	tabs_hold_v[tabs_hold_n++] = t;
	return t;
}

/* ONE SLOT, for a caller that hands the product to one call and is done with it (a loop over many images): the previous product is freed and
 * this one is valid until the next call. Freed at exit like the held ones. */
static struct kgenome_elf_tables tabs_slot_t;

static __attribute__((unused)) void tabs_slot_free(void)
{
	kgenome_elf_tables_free(&tabs_slot_t, NULL);
}

static inline __attribute__((unused)) const struct kgenome_elf_tables *tabs_slot(const struct kgenome_elf_info *ei, const uint8_t *b, uint64_t n)
{
	static int armed;

	if (!armed) {
		atexit(tabs_slot_free);
		armed = 1;
	}
	kgenome_elf_tables_free(&tabs_slot_t, NULL);
	if (!ei || !ei->valid || !b)
		return NULL;
	(void)kgenome_elf_tables_make(&(const struct kgenome_elf_tables_req){ .file = kof_buf_make(b, n), .elf = ei }, &tabs_slot_t);
	return &tabs_slot_t;
}

/* The same, set on the object's descriptor (what the engine does: ctx->obj.tables); a PE or a script is left alone. */
static inline __attribute__((unused)) void tabs_hold_obj(struct kgenome_obj *o, const uint8_t *b, uint64_t n)
{
	if (o && o->format == KGENOME_FMT_ELF)
		o->tables = tabs_hold(kgenome_obj_elf(o), b, n);
}

#endif
