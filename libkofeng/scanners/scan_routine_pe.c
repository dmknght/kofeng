/*
 * scan_routine_pe.c - THE PE SCAN ROUTINE (scan_routine.h): every part of the scan that is a PE's, one slot each.
 *
 * Each body below is the code that stood in a `format == KOF_FMT_PE` branch of a generic row, moved (fix_pipe P2); the row keeps the
 * latch, the allocation and the charge. Slots this format does not fill are NULL: no work.
 */
#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../analyzers/parsers/binaries/pe/pe_parse.h"
#include "../analyzers/genome_obj.h"
#include "../kofcore/kofmod/pe.h"
#include "../kofcore/kofmod/kofsym.h"
#include "../kofcore/kofdebug.h"
#include <celllysis/nucleo.h>
#include <phenotype/diag_scan.h>
#include <genotype/image/pe_image.h>
#include <genotype/image/impsearch.h>
#include <genotype/image/offmap.h>
#include <stdlib.h>
#include <string.h>

/* ---- the header ---- */

static int pe_inherit(void *view, const void *info, uint32_t len)
{
	return kgenome_pe_info_unpack(&((struct kof_pe_view *)view)->info, info, len);
}

static int pe_fact_view(const struct kof_obj_ctx *ctx)
{
	return kof_pe(ctx) != NULL;
}

static int pe_valid(const struct kof_obj_ctx *ctx)
{
	return kof_pe(ctx)->valid != 0;
}

static int pe_map_perm(const struct kof_obj_ctx *ctx, uint64_t want)
{
	const struct kgenome_pe_info *pi = kof_pe(ctx);
	uint32_t i;

	if (pi) {
		/* A section, which is where PE declares the same
		 * thing about a mapping. */
		for (i = 0; i < pi->sec_count; i++)
			if (((uint64_t)pi->sec[i].perm & want) == want)
				return 1;
		return 0;
	}
	return 0;
}

/* BUG FIX 2026-11-10: a PE's kind is its subtype, as a script's is. */
static uint64_t pe_obj_kind(const struct kof_obj_ctx *ctx)
{
	return (uint64_t)ctx->subtype;
}

/* ---- step 2: the contents ---- */

/* A PE's tables are its import table, one product of its own (oc_pe_imports keeps that latch): walked here, at step 2 (oc_tables). */
static void pe_tables(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	(void)oc_pe_imports(sc, ctx);
}

static void pe_import_table(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	kof_buf b = oc_mc(ctx)->data;

	kof_prod_ran(sc, KOF_PROD_PE_IMPORTS);
	kgenome_pe_imptab_build_led(b, kof_pe(ctx), &sc->obj.diag.pe_imp, oc_obj_led(sc));     /* charged as it grows (RP-L1) */
	/* A thunk budget or memory that stopped the walk leaves the table -
	 * and the symbol block and the graph built from it - short: say so. */
	oc_status_said(sc, sc->obj.diag.pe_imp.status);
	KOF_TRACE("[routine] pe import_table: %u entries, %u libraries, status %d\n", sc->obj.diag.pe_imp.n, sc->obj.diag.pe_imp.n_dll,
		  (int)sc->obj.diag.pe_imp.status);
}

static void pe_impsearch_req(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, struct kgenome_impsearch_req *rq)
{
	rq->pe = kof_pe(ctx);
	rq->imp = oc_pe_imports(sc, ctx);
}

/* ---- step 3: the walk and what reads it ---- */

static void pe_apihash(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b)
{
	const struct kgenome_obj *gobj;

	kof_prod_ran(sc, KOF_PROD_APIHASH);
	gobj = &(ctx)->obj;
	sc->obj.diag.apihash = oc_emu_apihash(sc, gobj, b, oc_pe_imports(sc, ctx));
	/* NULL for a valid PE, or NOMEM, is memory refused and is said; the run's
	 * other cuts (budget, stall) are read where the product is used. */
	if ((!sc->obj.diag.apihash && kof_pe(ctx) && kof_pe(ctx)->valid) ||
	    (sc->obj.diag.apihash && sc->obj.diag.apihash->status == KGENOME_NOMEM))
		OC_LIMIT(sc, "API-resolution product not made or built with memory refused");
}

static unsigned pe_servable(const struct kof_obj_ctx *ctx)
{
	(void)ctx;
	return KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_APIHASH;
}

const struct kof_scan_routine sx_routine_pe = {
	.format = KOF_FMT_PE,
	.nucleo_table = KGENOME_NUCLEO_T_PE,
	.completes_syms = 1,
	.inherit = pe_inherit,
	.fact_view = pe_fact_view,
	.valid = pe_valid,
	.map_perm = pe_map_perm,
	.obj_kind = pe_obj_kind,
	.tables = pe_tables,
	.lib_facts = NULL,
	.lib_code_probe = NULL,
	.import_table = pe_import_table,
	.impsearch_req = pe_impsearch_req,
	.relocs = NULL,
	.apihash = pe_apihash,
	.servable = pe_servable,
	.walk_observe = NULL,
	.use_map = NULL,
	.open_end = sx_dense_code_unread,
};
