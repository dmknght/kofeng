/*
 * image_addr.c - an address the file uses, as an offset into it, and back.
 *
 * The translation is read from the program headers or the section table, which
 * is the genome's knowledge of the image.
 */

#include <kofcore.h>
#include "elf_image.h"
#include "image_addr.h"

/*
 * THE WAY BACK, AND IT HAD NO PUBLIC SPELLING.
 *
 * kgenome_image_addr_to_off has existed since the cures needed it: a rule knows an
 * address and has to reach the bytes. The opposite question - a caller that
 * knows a FILE OFFSET and has to put a machine at it - had only a static
 * copy inside the decoder, so the first caller outside it had nowhere to ask.
 *
 * KGENOME_BROKEN when the offset is in no mapped region, which is a fact about
 * the file rather than a failure: a .ko has no segments at all, and an
 * offset in an ELF's section headers is in no PT_LOAD.
 */
uint64_t kgenome_image_off_to_addr(const struct kgenome_obj *obj, uint64_t off)
{
	struct kgenome_image_seg g;

	if (!kgenome_image_seg_at(obj, off, &g))
		return KGENOME_BROKEN;
	return off + (uint64_t)g.delta;            /* modular: a delta is a signed offset in two's complement */
}

/* THE RUN OF A PAYLOAD'S TABLE THAT HOLDS AN OFFSET (RAWDUMP-ADDR-IDENTITY, closed 2026-12-15): the producer's table is in the order of the offsets, so a binary search.
 * With no table an address is its offset (identity, as before); with one, an address in no run is KGENOME_BROKEN. The address side is a scan of the table:
 * its runs are in offset order, not address order, and a table is the producer's regions (the emulator's are bounded by its own page budget). */
static const struct kgenome_vseg *raw_vseg_off(const struct kgenome_obj *obj, uint64_t off)
{
	uint32_t lo = 0, hi = obj->n_vseg;

	while (lo < hi) {
		uint32_t m = lo + (hi - lo) / 2u;

		if (off < obj->vseg[m].off)
			hi = m;
		else if (off - obj->vseg[m].off >= obj->vseg[m].len)
			lo = m + 1u;
		else
			return &obj->vseg[m];
	}
	return NULL;
}

int kgenome_image_seg_at(const struct kgenome_obj *obj, uint64_t off,
			 struct kgenome_image_seg *out)
{
	/* A PAYLOAD WITH NO FORMAT is code from its first byte, and its addresses are its offsets (E15): the walk of a raw payload (E14) asked this and
	 * the next function, had KGENOME_BROKEN for every target and descended no branch (code_notes t_request: jnz, call unresolved). */
	if (obj && obj->format == KGENOME_FMT_NONE) {
		const struct kgenome_vseg *v = raw_vseg_off(obj, off);

		if (!obj->n_vseg) {
			out->lo = 0;
			out->hi = (uint64_t)-1;
			out->delta = 0;
			return 1;
		}
		if (!v)
			return 0;
		out->lo = v->off;
		out->hi = v->off + v->len;
		out->delta = (int64_t)(v->va - v->off);        /* modular: a delta is a signed offset in two's complement */
		return 1;
	}
	if (!obj || !obj->file_header)
		return 0;
	if (obj->format == KGENOME_FMT_PE) {
		const struct kgenome_pe_info *p = kgenome_obj_pe(obj);
		const struct kgenome_pe_sec *s;

		if (!p->valid)
			return 0;
		s = kgenome_pe_sec_at_off(p, off);
		if (!s)
			return 0;
		out->lo = s->file_off;
		out->hi = s->file_off + s->file_size;
		out->delta = (int64_t)((p->image_base + s->mem_rva) - s->file_off);
		return 1;
	}
	if (obj->format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_seg *s = kgenome_elf_load_at_off(kgenome_obj_elf(obj), off);

		if (!s)
			return 0;
		out->lo = s->file_off;
		out->hi = s->file_off + s->file_size;
		out->delta = (int64_t)(s->mem_addr - s->file_off);
		return 1;
	}
	return 0;
}

uint64_t kgenome_image_addr_to_off(const struct kgenome_obj *obj, uint64_t addr)
{
	if (obj && obj->format == KGENOME_FMT_NONE) {
		uint32_t i;

		if (!obj->n_vseg)
			return addr;            /* (see kgenome_image_seg_at) */
		for (i = 0; i < obj->n_vseg; i++)
			if (addr >= obj->vseg[i].va && addr - obj->vseg[i].va < obj->vseg[i].len)
				return obj->vseg[i].off + (addr - obj->vseg[i].va);
		return KGENOME_BROKEN;
	}
	if (!obj || !obj->file_header)
		return KGENOME_BROKEN;
	if (obj->format == KGENOME_FMT_PE) {
		const struct kgenome_pe_info *p = kgenome_obj_pe(obj);

		/* An ADDRESS, never an RVA: the image base comes off, and a value below it is no address of the image. T1-D8 (2026-11-30, M, fixed): a value
		 * below the base was taken as an RVA, so the tier-1 walk's code pointers (an immediate, cfg_obj.c code_ptrs) made a small constant - a
		 * count, a size, a flag word - a function start inside .text (lineage_flow pe32 rows). Every caller hands an address (a decoded target, a
		 * rip, a data word checked against the image's range); an RVA is asked of kgenome_pe_rva_to_off. */
		if (addr < p->image_base)
			return KGENOME_BROKEN;
		return kgenome_pe_rva_to_off(p, addr - p->image_base);
	}
	if (obj->format == KGENOME_FMT_ELF) {
		uint64_t off;

		/*
		 * THE SEGMENT AND NOT THE SECTION.
		 *
		 * A saved entry point is an address that must be mapped, and
		 * what maps is PT_LOAD. A stripped file has no sections at
		 * all and is exactly the file a cure is most often asked
		 * about.
		 */
		if (kgenome_elf_va_to_off(kgenome_obj_elf(obj), addr, 0, &off))
			return off;
	}
	return KGENOME_BROKEN;
}

/* The ELF translations every one above answers through (moved here from elf_image.c, 2026-12-01: this file is the translation). */
/*
 * The loadable segment whose FILE half holds an address, or a file offset;
 * NULL when none does. The first in table order, which is the one every
 * translation here answers through: kgenome_elf_va_to_off, the object-wide
 * kgenome_image_* pair (image_addr.h) and the cell space (celllysis/space.c) all ask this
 * and add their own policy on top.
 */
static const struct kgenome_elf_seg *kgenome_elf_load_at_va(const struct kgenome_elf_info *e,
						 uint64_t va)
{
	uint32_t s;

	for (s = 0; s < e->seg_count && s < KGENOME_ELF_MAX_SEGMENTS; s++) {
		const struct kgenome_elf_seg *g = &e->seg[s];

		if (kgenome_elf_seg_is_load(g) && va >= g->mem_addr &&
		    va - g->mem_addr < g->file_size)
			return g;
	}
	return NULL;
}

const struct kgenome_elf_seg *kgenome_elf_load_at_off(const struct kgenome_elf_info *e,
						  uint64_t off)
{
	uint32_t s;

	for (s = 0; s < e->seg_count && s < KGENOME_ELF_MAX_SEGMENTS; s++) {
		const struct kgenome_elf_seg *g = &e->seg[s];

		if (kgenome_elf_seg_is_load(g) && off >= g->file_off &&
		    off - g->file_off < g->file_size)
			return g;
	}
	return NULL;
}

int kgenome_elf_va_to_off(const struct kgenome_elf_info *e, uint64_t va, uint64_t sz,
		      uint64_t *off)
{
	const struct kgenome_elf_seg *g = kgenome_elf_load_at_va(e, va);

	if (!g)
		return 0;
	if (sz > g->file_size - (va - g->mem_addr))
		return 0;       /* it runs past the file half */
	*off = g->file_off + (va - g->mem_addr);
	return 1;
}
