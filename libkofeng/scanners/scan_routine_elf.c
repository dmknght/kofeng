/*
 * scan_routine_elf.c - THE ELF SCAN ROUTINE (scan_routine.h): every part of the scan that is an ELF's, one slot each.
 *
 * Each body below is the code that stood in a `format == KOF_FMT_ELF` branch of a generic row, moved (fix_pipe P2); the row keeps the
 * latch, the allocation and the charge. Slots this format does not fill are NULL: no work.
 */
#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../analyzers/parsers/binaries/elf/elf_parse.h"
#include "../analyzers/parsers/binaries/sym_pool.h"
#include "../analyzers/genome_obj.h"
#include "../kofcore/kofmod/elf.h"
#include "../kofcore/kofmod/kofsym.h"
#include "../kofcore/kofdebug.h"
#include <celllysis/nucleo.h>
#include <celllysis/libcode.h>
#include <celllysis/range_facts.h>   /* kgenome_xref_startups */
#include <phenotype/diag_scan.h>      /* kgenome_diag_code_range, kgenome_diag_walk_observe */
#include <genotype/image/elf_image.h>
#include <genotype/image/offmap.h>
#include <stdlib.h>
#include <string.h>

/* ---- the header ---- */

static int elf_inherit(void *view, const void *info, uint32_t len)
{
	return kgenome_elf_info_unpack(&((struct kof_elf_view *)view)->info, info, len);
}

static int elf_fact_view(const struct kof_obj_ctx *ctx)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	return ei && ei->valid;
}

static int elf_valid(const struct kof_obj_ctx *ctx)
{
	return kof_elf(ctx)->valid != 0;
}

static int elf_map_perm(const struct kof_obj_ctx *ctx, uint64_t want)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);
	uint32_t i;

	if (ei) {
		for (i = 0; i < ei->seg_count &&
			    i < KGENOME_ELF_MAX_SEGMENTS; i++)
			if (ei->seg[i].type == 1u &&      /* PT_LOAD */
			    ((uint64_t)ei->seg[i].perm & want) == want)
				return 1;
		return 0;
	}
	return 0;
}

static uint64_t elf_obj_kind(const struct kof_obj_ctx *ctx)
{
	return (uint64_t)kof_elf(ctx)->e_type;
}

/* ---- step 2: the contents ---- */

/*
 * An ELF's tables: its .symtab and .dynsym records, parsed once (kgenome_elf_tables_make) into the scanner (sc->obj.tables; oc_tables keeps the
 * latch and puts them on the descriptor). Charged to the scanner's ceiling; a refusal is a limit and the readers answer nothing for that table
 * (no reader parses the file on its own: rule 10).
 */
static void elf_tables(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	kof_buf b = oc_mc(ctx)->data;
	struct kgenome_elf_tables_req rq;
	struct kgenome_ledger lg;
	struct kgenome_elf_tables *t;

	if (!ctx->file_header || !b.p)
		return;
	if (!(t = calloc(1, sizeof *t))) {
		OC_LIMIT(sc, "symbol tables: no memory");
		return;
	}
	memset(&rq, 0, sizeof rq);
	rq.file = b;
	rq.elf = kof_elf(ctx);
	kgenome_ledger_init(&lg, oc_scan_room(sc) ? oc_scan_room(sc) : 1u);
	rq.lg = &lg;
	if (kgenome_elf_tables_make(&rq, t) != KGENOME_OK)
		OC_LIMIT(sc, "symbol tables: refused by the ceiling or memory");
	scan_charge(sc, kgenome_elf_tables_bytes(t));
	sc->obj.tables = t;
}

static void elf_lib_facts(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf buf)
{
	/* The finder's list is a temporary now: its answer is DECLARED into the object's map (sx_lib_facts made it) and nothing else keeps it. Which tier the object
	 * needs is the object's question, answered in one place - see kgenome_true_find_object. */
	struct kgenome_true_all lib;
	uint64_t analysed = 0;
	enum kgenome_status st;

	kgenome_true_find_object(buf, kof_elf(ctx), ctx->obj.tables, &lib);   /* the object's symbol records (oc_tables) */
	st = kgenome_true_declare(&lib, &sc->obj.regions, &analysed);
	/* A span list that filled, or gaps left open because the author extents were not whole (PIPE-37/38): the cut is short, said. The map refusing a declaration
	 * (the ceiling) is said the same way. */
	if (lib.truncated) {
		KOF_TRACE("[cap] elf library spans: %u kept, the cut is not whole\n", lib.n);
		OC_LIMIT(sc, "library spans not whole (trueline list bound)");
	} else if (st != KGENOME_OK) {
		OC_LIMIT(sc, "library regions: refused by the ceiling");
	}
	if (analysed)
		KOF_TRACE("[regions] %llu bytes were decoded before the library was declared\n", (unsigned long long)analysed);
}

/* The ELF's part of the library-code case (oc_libcode_choose): it has a finder, and whether it is a static link is the lib's one answer (kgenome_elf_is_static). */
static void elf_lib_code_probe(const struct kof_obj_ctx *ctx, struct kgenome_libcode_probe *p)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	p->has_finder = ei && ei->valid;
	p->is_static = (uint8_t)kgenome_elf_is_static(ei);
	p->entry_known = (uint8_t)(ctx->entry_off != KOF_NA && ctx->entry_off != KOF_BROKEN);
	{
		uint8_t reg;

		p->arch_known = (uint8_t)kgenome_libcode_arg0(ctx->arch, &reg);
	}
}

static void elf_impsearch_req(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, struct kgenome_impsearch_req *rq)
{
	(void)sc;
	rq->elf = kof_elf(ctx);
	rq->tables = ctx->obj.tables;   /* the object's symbol records (oc_tables) */
}

/* ---- step 3: the walk and what reads it ---- */

static void elf_relocs(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	if (ei && ei->valid && b.p) {
		kof_prod_ran(sc, KOF_PROD_RELOCS);
		sc->obj.diag.relocs = &sc->obj.diag.relocs_tab;         /* the object's own header: nothing allocated for it */
		(void)kgenome_elf_reloc_table_led(b, ei, KGENOME_ELF_RELOC_CODE, sc->obj.diag.relocs, oc_obj_led(sc));   /* charged (RP-L1) */
		KOF_TRACE("[routine] elf relocs: %u records, status %d\n", sc->obj.diag.relocs->n, (int)sc->obj.diag.relocs->status);
		if (sc->obj.diag.relocs->status != KGENOME_OK)
			OC_LIMIT(sc, "relocation table not allocated or refused by the ceiling");
	}
}

static unsigned elf_servable(const struct kof_obj_ctx *ctx)
{
	const struct kgenome_elf_info *ei = kof_elf(ctx);

	if (!ei || !ei->valid)
		return 0;
	/* By the object's kind (elf_kind.c): an object file or a module, or one that asks for an interpreter, has
	 * its calls named by symbols; a static program is served by the syscall route too. */
	if (kgenome_elf_kind_relocatable(ei->kind) || kgenome_elf_kind_interp(ei->kind))
		return KGENOME_DIAG_RUN_SYMBOL;
	return KGENOME_DIAG_RUN_SYMBOL | KGENOME_DIAG_RUN_SYSCALL;
}

/*
 * THE DATA-ADDRESS MAP IS AN OBSERVER OF THE WALK (E2, 2026-12-07; owner: "tại sao lại có thể loại walk code đoc rồi ... xref feed dọc lần nữa?").
 * Registered when a module asks for it before the walk is made (elf_use_map; oc_walk -> elf_walk_observe when it makes the walk), fed by the walk's one
 * decode, kept in sc->obj.diag.use and read by c_data_xref. Asked after the walk was made, it is not there: PARTIAL, said (rule 10: no second read; made for
 * every walk it cost +4..10% on the release corpora, M, for a map no module asks).
 * It swept every executable section again through kgenome_diag_code_run (the biggest first, under the 8 KiB KGENOME_XREF_MAX). WHAT CHANGED WITH IT,
 * by construction (no corpus measures it: no module asks kof_data_xref: the defect PIPE-17 at c_data_xref): the map sees every instruction the walk reached - no
 * byte budget, the walk's decode is paid once - in the order the walk reads them, a path at a time: the registers are forgotten at the start of each
 * path (kgenome_xref_feed with NULL, as at a byte that is no code) and a RET ends a region as before; the start points are the ELF's own (step 2a).
 * PARTIAL when the walk was cut or not made (use_cut) or the map's table was full.
 */
static void use_observe(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct kof_scanner *sc = user;

	if (!sc->obj.diag.use)
		return;
	if (path_start)
		kgenome_xref_feed(sc->obj.diag.use, NULL);
	kgenome_xref_feed(sc->obj.diag.use, in);
}

/* The walk is made again: the map is of the walk that went, begun again. */
static void use_reset(void *user)
{
	struct kof_scanner *sc = user;

	kgenome_xref_free(sc->obj.diag.use);
	sc->obj.diag.use = kgenome_xref_new();
	kgenome_xref_begin(sc->obj.diag.use, sc->obj.diag.use_arch);
}

static void elf_walk_observe(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	if (!sc->obj.diag.use_ask || sc->obj.diag.use || (ctx->arch != KGENOME_ARCH_X86 && ctx->arch != KGENOME_ARCH_X86_64))
		return;                 /* not asked, registered already, or not x86 (the map reads x86 registers): c_data_xref answers PARTIAL */
	kgenome_xref_free(sc->obj.diag.use);
	sc->obj.diag.use = kgenome_xref_new();
	sc->obj.diag.use_arch = (uint8_t)ctx->arch;
	kgenome_xref_begin(sc->obj.diag.use, ctx->arch);
	if (sc->obj.diag.use && !kgenome_diag_walk_observe(sc->obj.diag.walk, &(const struct kgenome_diag_walk_obs){ use_observe, use_reset, sc })) {
		kgenome_xref_free(sc->obj.diag.use);
		sc->obj.diag.use = NULL;
	}
}

/* ELF use map: the walk made (its first reader, the function table, makes it, and the observer is fed as it is made), then the start points; 0 when
 * the object has no map (not x86, or no walk could be registered on). */
static int elf_use_map(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kgenome_func_set *fs;

	if (ctx->arch != KGENOME_ARCH_X86 && ctx->arch != KGENOME_ARCH_X86_64)
		return 0;
	if (!sc->obj.diag.walk || !kgenome_diag_walk_is_of(sc->obj.diag.walk, sc->match.m.data.p, sc->match.m.data.n)) {
		sc->obj.diag.use_ask = 1;       /* the walk is not made: the map is registered before it is (here, or by oc_walk when it makes it) */
		if (sc->obj.diag.walk)
			elf_walk_observe(sc, ctx);
	}
	fs = oc_funcs(ctx);
	if (!sc->obj.diag.use)
		return 0;
	/* THE START POINTS ARE THE LIB'S ONE READER OF THEM (kgenome_xref_startups): the entry, DT_INIT, the init arrays, every executable section the entry is not in, and what .fini_array holds with the object's own width and byte order. This file read them again beside it (use_map_startup, use_map_fini) and the copy had a defect of its own (KIND-D4: the width from the architecture, the order always little). */
	kgenome_xref_startups(&ctx->obj, kof_src_buf(sc->cur.src), sc->obj.diag.use);
	if (!fs || fs->status == KGENOME_NOMEM || (fs->partial & KGENOME_FNTAB_P_DERIVE_CAP) ||
	    !kgenome_diag_walk_is_of(sc->obj.diag.walk, sc->match.m.data.p, sc->match.m.data.n))
		sc->obj.diag.use_cut = 1;       /* the walk did not read all the code it reaches, or was not made over these bytes */
	return 1;
}

const struct kof_scan_routine sx_routine_elf = {
	.format = KOF_FMT_ELF,
	.nucleo_table = KGENOME_NUCLEO_T_ELF,
	.completes_syms = 0,
	.inherit = elf_inherit,
	.fact_view = elf_fact_view,
	.valid = elf_valid,
	.map_perm = elf_map_perm,
	.obj_kind = elf_obj_kind,
	.tables = elf_tables,
	.lib_facts = elf_lib_facts,
	.lib_code_probe = elf_lib_code_probe,
	.import_table = NULL,
	.impsearch_req = elf_impsearch_req,
	.relocs = elf_relocs,
	.apihash = NULL,
	.servable = elf_servable,
	.walk_observe = elf_walk_observe,
	.use_map = elf_use_map,
	.open_end = NULL,
};
