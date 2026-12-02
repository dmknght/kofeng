/*
 * info_itab.h - TABLES FOR A VIEW A TEST BUILDS OR PARSES BY VALUE (2026-12-02).
 *
 * The section and segment tables of an ELF or PE view are the caller's (genotype/image/image_tabs.h): a view is bound to a block before a parse
 * fills it or a test writes sec[i] into it. A test that keeps `struct kgenome_elf_info ei;` calls itab_elf(&ei) after it has wiped it (a memset
 * clears the binding) and before it parses or writes, and copies a view with itab_elf_copy (an assignment would share the tables).
 *
 * The block comes from a table keyed by the view's ADDRESS: the same variable asked again gets the same block (its entries are not cleared, as
 * a memset of the struct did not clear a table that lived inside it, and a parse fills only what it counts), a stack slot reused by another frame
 * gets it too, so a test that loops a thousand times uses one block. A block is at the bound (KGENOME_*_MAX_*) and is kept for the life of the
 * process (the table points at it, so a leak check sees it as reachable): a test is a short process.
 */
#ifndef KOFENG_TESTS_INFO_ITAB_H
#define KOFENG_TESTS_INFO_ITAB_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <genotype/image/image_tabs.h>

struct itab_slot {
	const void *k;
	uint64_t   *blk;
};

/* The block of the view at `k`, `bytes` long, made on the first ask. `tab`, `n` and `cap` are the caller's table (one per kind and file). */
static inline uint64_t *itab_block(struct itab_slot **tab, unsigned *n, unsigned *cap, const void *k, uint64_t bytes)
{
	unsigned i;

	for (i = 0; i < *n; i++)
		if ((*tab)[i].k == k)
			return (*tab)[i].blk;
	if (*n == *cap) {
		struct itab_slot *g = realloc(*tab, (size_t)(*cap ? *cap * 2u : 64u) * sizeof **tab);

		if (!g) {
			fprintf(stderr, "info_itab: out of memory\n");
			abort();
		}
		*tab = g;
		*cap = *cap ? *cap * 2u : 64u;
	}
	(*tab)[*n].k = k;
	(*tab)[*n].blk = calloc((size_t)(bytes / sizeof(uint64_t) + 1u), sizeof(uint64_t));
	if (!(*tab)[*n].blk) {
		fprintf(stderr, "info_itab: out of memory\n");
		abort();
	}
	return (*tab)[(*n)++].blk;
}

static inline struct kgenome_elf_info *itab_elf(struct kgenome_elf_info *e)
{
	static struct itab_slot *tab;
	static unsigned n, cap;

	uint64_t *blk;

	if (e->tab_tag == kgenome_tab_tag(e))
		return e;       /* already bound: its entries stay (a call that only makes sure) */
	blk = itab_block(&tab, &n, &cap, e, KGENOME_ELF_TABS_MAX_BYTES);
	memset(blk, 0, (size_t)KGENOME_ELF_TABS_MAX_BYTES);     /* a view wiped (memset, a fresh variable) had its tables wiped with it when they were arrays inside it */
	kgenome_elf_info_bind(e, blk, KGENOME_ELF_MAX_SEGMENTS, KGENOME_ELF_MAX_SECTIONS);
	return e;
}

static inline struct kgenome_pe_info *itab_pe(struct kgenome_pe_info *p)
{
	static struct itab_slot *tab;
	static unsigned n, cap;

	uint64_t *blk;

	if (p->tab_tag == kgenome_tab_tag(p))
		return p;
	blk = itab_block(&tab, &n, &cap, p, KGENOME_PE_TABS_MAX_BYTES);
	memset(blk, 0, (size_t)KGENOME_PE_TABS_MAX_BYTES);
	kgenome_pe_info_bind(p, blk, KGENOME_PE_MAX_SECTIONS);
	return p;
}

/* FOR A FUZZ ADAPTER, whose allocation guard counts every byte a call takes and fails a call that does not give it back: the same binding from STATIC
 * blocks (a few views at distinct addresses, no heap). A wipe of the view (memset) rebinds and clears, as itab_elf does. */
#define ITAB_FZ_SLOTS 6

static inline struct kgenome_elf_info *itab_elf_fz(struct kgenome_elf_info *e)
{
	static const void *key[ITAB_FZ_SLOTS];
	static uint64_t blk[ITAB_FZ_SLOTS][KGENOME_ELF_TABS_MAX_BYTES / sizeof(uint64_t) + 1u];
	unsigned i;

	if (e->tab_tag == kgenome_tab_tag(e))
		return e;
	for (i = 0; i < ITAB_FZ_SLOTS && key[i] && key[i] != e; i++)
		;
	if (i == ITAB_FZ_SLOTS)
		i = ITAB_FZ_SLOTS - 1u;         /* every slot taken: the last is shared (a fuzz case keeps a handful of views live; the stack slot of a call that returned is another's) */
	key[i] = e;
	memset(blk[i], 0, sizeof blk[i]);
	kgenome_elf_info_bind(e, blk[i], KGENOME_ELF_MAX_SEGMENTS, KGENOME_ELF_MAX_SECTIONS);
	return e;
}

static inline struct kgenome_pe_info *itab_pe_fz(struct kgenome_pe_info *p)
{
	static const void *key[ITAB_FZ_SLOTS];
	static uint64_t blk[ITAB_FZ_SLOTS][KGENOME_PE_TABS_MAX_BYTES / sizeof(uint64_t) + 1u];
	unsigned i;

	if (p->tab_tag == kgenome_tab_tag(p))
		return p;
	for (i = 0; i < ITAB_FZ_SLOTS && key[i] && key[i] != p; i++)
		;
	if (i == ITAB_FZ_SLOTS)
		i = ITAB_FZ_SLOTS - 1u;
	key[i] = p;
	memset(blk[i], 0, sizeof blk[i]);
	kgenome_pe_info_bind(p, blk[i], KGENOME_PE_MAX_SECTIONS);
	return p;
}

/* A copy with tables of its own: the destination is bound first, then the entries are copied (the source may be bound or a pack's view). */
static inline int itab_elf_copy(struct kgenome_elf_info *dst, const struct kgenome_elf_info *src)
{
	itab_elf(dst);
	return kgenome_elf_info_copy(dst, src);
}

static inline int itab_pe_copy(struct kgenome_pe_info *dst, const struct kgenome_pe_info *src)
{
	itab_pe(dst);
	return kgenome_pe_info_copy(dst, src);
}

#endif /* KOFENG_TESTS_INFO_ITAB_H */
