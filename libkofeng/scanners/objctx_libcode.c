/*
 * objctx_libcode.c - THE STATIC LIBRARY'S CODE on the object (celllysis/libcode.h): the case the object is, and the declaration.
 *
 * The lib decides nothing about the object and reads nothing of the engine; this is the engine's half: it says which case the object is (from facts it carries: the format's
 * routine, the map, the entry, the architecture) and hands the walk's blocks, the entry, the object's cell space and the executable section's alignment to
 * kgenome_libcode_declare once the function table has made the ownership. Nothing is decoded here and NO STRING IS COMPARED (rule 2; owner 2026-12-13); the lib steps one cursor over the
 * entry routine's first block to read the argument it gives its calls, which is the one decode it does.
 *
 * ORDER, which is the design (owner 2026-12-13: the information comes from the engine): CONTENTS declares the marker spans (LIBGUESS) and the symbol tier's bytes (STATICLIB);
 * the walk is made; the function table makes the ownership (funcs_of); this declares the code. Whatever read the map before this saw less of the library, never more.
 *
 * The marker tier (libgenome/celllysis/trueline.c `markers[]`, about 25 libc strings) feeds the map's LIBGUESS spans but is NOT an input of this rule: it is the same class of evidence the rule refuses; its defect is recorded where
 * it lives (LIBCODE-MARKERS, trueline.c) and it is not touched here (rule 8).
 */
#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include <celllysis/libcode.h>
#include <celllysis/space.h>
#include <phenotype/diag_walk_sig.h>
#include <genotype/image/obj.h>
#include <string.h>

/* The object's case, once, when its walk is made (oc_walk): the format's part from its routine, the rest from what the engine holds. */
void oc_libcode_choose(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kof_scan_routine *r = sx_routine_of(ctx->format);
	struct kgenome_libcode_probe p;

	memset(&p, 0, sizeof p);
	if (r && r->lib_code_probe && ctx->file_header)
		r->lib_code_probe(ctx, &p);
	p.symbols_named = (uint8_t)kgenome_regions_has(&sc->obj.regions, 0, UINT64_MAX, KGENOME_REG_STATICLIB);
	sc->obj.diag.libcode.cs = (uint8_t)kgenome_libcode_select(&p);
	KOF_TRACE("[libcode] case %s\n", kgenome_libcode_case_name((enum kgenome_libcode_case)sc->obj.diag.libcode.cs));
}

/* The alignment the linker gave the executable section the entry routine is in (sh_addralign, the header's claim; the lib refuses one that is not a power of two within a page): the
 * most padding it puts between two objects of that section. 0 when the object has no section table or no executable section holds the entry. */
static uint64_t lc_gap(const struct kof_obj_ctx *ctx)
{
	const struct kgenome_elf_info *e;
	uint32_t i;

	if (ctx->format != KGENOME_FMT_ELF)
		return 0;
	e = kgenome_obj_elf(&ctx->obj);
	if (!e->valid)
		return 0;
	for (i = 0; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if ((s->flags & 4u /* SHF_EXECINSTR */) && s->type == 1u /* SHT_PROGBITS */ && ctx->entry_off >= s->file_off && ctx->entry_off - s->file_off < s->file_size)
			return s->align;
	}
	return 0;
}

/* The function table has made the ownership of the walk's blocks: declare the library's code into the map. */
void oc_libcode_declare(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kgenome_cfg_obj *g;
	struct kgenome_libcode_req rq;
	struct kgenome_libcode_res res;
	struct kgenome_cell_space sp;
	kof_buf b = sc->match.m.data;

	if (sc->obj.diag.libcode.cs != KGENOME_LIBCODE_CODE)
		return;
	g = kgenome_diag_walk_blocks(sc->obj.diag.walk);
	if (!g || !b.p)
		return;
	memset(&sp, 0, sizeof sp);
	kgenome_cell_space_init(&sp, &ctx->obj, b.p, b.n);
	memset(&rq, 0, sizeof rq);
	rq.g = g;
	rq.entry = ctx->entry_off;
	rq.map = &sc->obj.regions;
	rq.led = oc_obj_led(sc);
	rq.sp = &sp;
	rq.gap = lc_gap(ctx);
	(void)kgenome_libcode_declare(&rq, &res);
	KOF_TRACE("[libcode] entry %s, C runtime %s: %u start function(s), main at %llu, layout %s (L0 %llu, gap %llu) -> %u function(s) declared (%u by layout), %llu bytes (%llu already decoded), status %s\n",
		  res.entry_owned ? "owned" : "in no function", res.c_runtime ? "shown" : "not shown", res.n_seed, (unsigned long long)res.main_off, res.layout ? "taken" : "not taken",
		  (unsigned long long)res.l0, (unsigned long long)rq.gap, res.n_fn, res.n_layout, (unsigned long long)res.bytes, (unsigned long long)res.analysed, kgenome_status_name(res.status));
	if (res.status == KGENOME_OVER_BUDGET || res.status == KGENOME_NOMEM)
		OC_LIMIT(sc, "library code: refused by the ceiling");
}
