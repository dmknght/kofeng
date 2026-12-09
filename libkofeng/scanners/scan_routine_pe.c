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

/* ---- the normaliser ---- */

static void pe_keep_exec(uint8_t *keep, uint64_t n, const struct kof_obj_ctx *ctx, const struct kof_src_region *r, uint32_t nr)
{
	sx_norm_keep_exec_pe(keep, n, kof_pe(ctx), r, nr);
}

static void pe_offsets(const struct kof_obj_ctx *ctx, kgenome_off_fn fn, void *user)
{
	kgenome_pe_info_offsets((struct kgenome_pe_info *)(void *)(uintptr_t)ctx->file_header, fn, user);
}

/*
 * THE IMAGE DESCRIPTION OF A NORMALISED VIEW: the parent's, carried through the collapse and PACKED.
 *
 * A view is not parsed (its header is the parent's byte for byte and no longer describes the bytes under it): it is told what it is, in a
 * description, and this builds that description. The parent's view is copied into tables of its own, because the parent is scanned on and its tables
 * are read-only here; the offsets in the copy are carried through the boundary table the collapse produced, and the copy is packed
 * (kgenome_*_info_pack): the description and its tables in one block of exactly their used size. That block is what the child's source then owns
 * (oc_rebuild_desc takes it) and what sx_inherit_image reads in place. It was a copy of the parent's whole view struct (16,304 B for an ELF), copied
 * again into a buffer the scanner kept, again by the source, and a fourth time into the scanner's view cache (COPY-DESC).
 */
static void *pe_norm_img(const struct kof_obj_ctx *ctx, const struct sx_endian *en, const struct kgenome_offmap *m, uint32_t *len)
{
	const struct kgenome_pe_info *src = ctx->file_header;
	struct kgenome_pe_info t;
	/* the copy's tables: a block at the bound, on the stack (see elf_norm_img) */
	uint64_t tab[KGENOME_PE_TABS_MAX_BYTES / sizeof(uint64_t) + 1u];
	void *out = NULL;
	uint64_t n;

	(void)en;
	*len = 0;
	memset(&t, 0, sizeof t);
	kgenome_pe_info_bind(&t, tab, src->sec_count);
	kgenome_pe_info_copy(&t, src);
	kgenome_pe_info_remap(&t, m);
	n = kgenome_pe_info_packed(&t);
	out = malloc((size_t)n);
	if (out)
		*len = (uint32_t)kgenome_pe_info_pack(&t, out, n);
	KOF_TRACE("[routine] pe norm_img: %u sections, packed %llu bytes%s\n", src->sec_count, (unsigned long long)n, out ? "" : " (not allocated)");
	return out;
}

/*
 * A PE'S SYMBOLS ARE CARRIED WHOLE, BECAUSE THERE IS NOTHING TO DROP.
 *
 * Everything below this is about ONE thing: taking the toolchain's
 * symbols out of a statically linked ELF, so a similarity question
 * asked of a view is not answered by uclibc. A PE has no such problem -
 * its symbol block is the import and export tables, which are the
 * program's own by construction and are the whole reason to have them.
 *
 * Written as "ELF only", every PE view came back with NO SYMBOLS AT
 * ALL: measured on 1003b.exe, whose child carries 159 records and
 * whose `:norm` carried none, and on 111.exe with 17 against none. The
 * view is supposed to be the object said plainly, and it was the
 * object said without its imports - which is most of what a reader
 * opens it for.
 *
 * It is a copy and not a rebuild, for the reason in the note above:
 * the view's own headers are stale wherever something collapsed ahead
 * of them, so the block cannot be read out of the view and has to
 * travel from the parent.
 */
/* TODO(owner-decided, 2026-12-06, fix_pipe P4-SYMBOL C1): this is a COPY of the parent's block for its view (SYMS-COPIES), kept for now
 * (coordinator answer A, the alternatives to the owner). Measured (work/psym run_cnt): one per PE view with records, pe corpus 637 views
 * 11.5 MB (largest 182,406 bytes), corp300 109 views 2.4 MB. Why a copy: the scanner's block is rebuilt for the next object before the
 * view is scanned, and the parent reads its own after NORMZ (SIMILAR, ANALYSE, the explain report). Ways out, to the owner:
 * (B) at the parent's end (kof_prod_publish) MOVE sc->syms.buf to the view's source (the scanner grows a new one for the next object,
 * the child record's charge is topped up, the declaration moves after the push); (C) a member of struct kof_prod, moved like the graph. */
static uint32_t pe_norm_syms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint8_t *out, uint32_t cap)
{
	const uint8_t *in;
	uint32_t n_in = 0;

	(void)sc;
	/* THE RESOLVED IMPORTS ARE ALREADY IN THIS BLOCK: c_syms completes
	 * a PE's symbols from the analysis product, and the view carries
	 * what the object says. One source, one copy. */
	in = ctx->content->syms(ctx, &n_in);
	if (!in || !n_in || n_in > cap) {
		KOF_TRACE("[norm] syms: PE symbol block refused, %u byte(s) does not fit the %u cap\n", n_in, cap);
		return 0;
	}
	memcpy(out, in, n_in);
	KOF_TRACE("[norm] syms: PE symbol block carried whole, %u byte(s)\n", n_in);
	return n_in;
}

const struct kof_scan_routine sx_routine_pe = {
	.format = KOF_FMT_PE,
	.nucleo_table = KGENOME_NUCLEO_T_PE,
	.completes_syms = 1,
	.byte_order_twin = 0,
	.inherit = pe_inherit,
	.fact_view = pe_fact_view,
	.valid = pe_valid,
	.map_perm = pe_map_perm,
	.obj_kind = pe_obj_kind,
	.tables = pe_tables,
	.lib_facts = NULL,
	.import_table = pe_import_table,
	.impsearch_req = pe_impsearch_req,
	.relocs = NULL,
	.apihash = pe_apihash,
	.servable = pe_servable,
	.walk_observe = NULL,
	.use_map = NULL,
	.keep_exec = pe_keep_exec,
	.offsets = pe_offsets,
	.norm_img = pe_norm_img,
	.norm_syms = pe_norm_syms,
	.open_end = sx_dense_code_unread,
};
