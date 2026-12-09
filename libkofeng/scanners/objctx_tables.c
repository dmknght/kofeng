/*
 * objctx_tables.c - STEP 2, THE CONTENTS of a described binary (fix_pipe package 8b, PIPE-3STEP): oc_contents, the step's one entry (the
 * CONTENTS row of scan_pipeline.c, and the walk when it is asked before that row); oc_tables, the object's tables gathered once; and
 * oc_tables_drop, which gives them back with the object (sx_obj_begin, the scanner's free).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <kofmod/kofsig.h>
#include <kofmod/elf.h>
#include <genotype/image/elf_image.h>
#include "objctx_int.h"
#include "scan_int.h"

/*
 * THE OBJECT'S TABLES, GATHERED ONCE (fix_pipe package 8, PIPE-5; owner 2026-12-06: "sau bước parse metadata của section hoặc segment từ phía header
 * và unpack (nếu có) thì sẽ đến bước parse sâu hơn và walk. các bước lấy các bảng gom lại 1 lần ở đây"). What the tables ARE is the format's
 * (the routine's `tables` slot: an ELF's .symtab and .dynsym records, kgenome_elf_tables_make; a PE's import table, oc_pe_imports); this keeps
 * the latch and puts the result on the object's descriptor (ctx->obj.tables), where every lib reader finds it: the library spans (trueline,
 * both passes), the symbol block, the import set, the embedded-object candidates, the walk's seeds. A format with no routine has no tables.
 * Asked by step 2 (oc_contents); a reader of step 2's products that runs earlier asks the same latch first: the symbol block (oc_syms_build, read
 * by DETECT), marked TODO(owner) there.
 */
const struct kgenome_elf_tables *oc_tables(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	const struct kof_scan_routine *r;

	if (!sc->obj.latch[KOF_OL_TABLES]) {
		sc->obj.latch[KOF_OL_TABLES] = 1;       /* (set already when a view adopted the parent's: objprod.c) */
		r = sx_routine_of(ctx->format);
		if (r && r->tables)
			r->tables(sc, ctx);
	}
	/* ON THE OBJECT'S DESCRIPTOR, where every lib reader finds it (kgenome_obj.tables). This is its one writer; the context is the pipeline's own
	 * (struct kof_pipeline.ctx, not const) and is handed to the readers' side as const, which is why the write goes through an integer. */
	if (ctx->obj.tables != sc->obj.tables)
		((struct kof_obj_ctx *)(uintptr_t)ctx)->obj.tables = sc->obj.tables;
	return sc->obj.tables;
}

/*
 * STEP 2, THE CONTENTS, ONE ENTRY (owner 2026-12-06, decided: "2. content lấy được từ section, segment nếu có. Ví dụ như bảng symbol và các cái liên
 * quan"; and the order of 2026-12-01, "the import set before the decode routines", which the owner reads as before the string decode and the disasm:
 * "cái decode là decode string và disasm mà"). In order, each a latch of its own, each answering by the object's routine:
 *   1. the tables (oc_tables),
 *   2. the import set, read from them (oc_impsearch),
 *   3. the static library's spans, read from them (sx_lib_facts).
 * Run by the CONTENTS row (scan_pipeline.c), after the unpack call and before EMBED, NORMZ and anything that walks; and asked by the walk (oc_walk)
 * when a reader before that row - a diagnose asked in DETECT - runs it, so that step 3 never runs ahead of step 2 (fix_pipe 8b: the walk asked the
 * tables only, and an object whose walk ran before the row had its import set made after the disasm). The latches make the second ask free.
 */
void oc_contents(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	(void)oc_tables(sc, ctx);
	(void)oc_impsearch(sc, ctx);
	sx_lib_facts(sc, ctx, oc_mc(ctx)->data);
}

void oc_tables_drop(struct kof_scanner *sc)
{
	if (!sc->obj.tables || sc->cur.prod_borrowed)
		return;         /* none, or a view's, which is the parent's product (objprod.c) */
	oc_scan_release(sc, kgenome_elf_tables_bytes(sc->obj.tables));
	kgenome_elf_tables_free(sc->obj.tables, NULL);
	free(sc->obj.tables);
	sc->obj.tables = NULL;
}
