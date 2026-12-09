/*
 * scan_routine - the scan routine of a format (scanners/scan_routine.h) is chosen in ONE place and its slots are the
 * branches they replaced (fix_pipe P2, 2026-12-06).
 *
 * What this pins: sx_routine_of answers a routine for PE and ELF only (every other format value, all 256, answers NULL:
 * the generic rows read NULL as "no PE/ELF work"); the slots a generic row calls without a NULL test are filled in both;
 * and each slot that was a one-format branch before the move is filled for that format alone (import table, API
 * resolution, the dense-code check at the end of OPEN: PE; the library spans, relocations, the data-address map, the
 * big-endian twin: ELF). A slot moved to the wrong table changes which objects get the work, and the corpus A/B only
 * sees it when the corpus holds such an object; this sees it always.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/scan_routine.h"
#include <celllysis/nucleo.h>

static int fails;

static void ok(int cond, const char *what)
{
	printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
	if (!cond)
		fails++;
}

/* Every slot a generic row calls without testing it for NULL (scan_facts.c, objctx_diag*.c, scan_norm*.c, objtree_embed.c), and step 2's tables
 * (objctx_tables.c oc_tables: both formats have them, fix_pipe 8b). */
static int called_unguarded_filled(const struct kof_scan_routine *r)
{
	return r->inherit && r->fact_view && r->valid && r->map_perm && r->obj_kind && r->impsearch_req &&
	       r->offsets && r->norm_img && r->tables;
}

int main(void)
{
	const struct kof_scan_routine *pe = sx_routine_of(KOF_FMT_PE);
	const struct kof_scan_routine *elf = sx_routine_of(KOF_FMT_ELF);
	unsigned v, others = 0;

	printf("scan_routine\n");
	ok(pe == &sx_routine_pe && pe->format == KOF_FMT_PE, "PE has the PE routine");
	ok(elf == &sx_routine_elf && elf->format == KOF_FMT_ELF, "ELF has the ELF routine");
	for (v = 0; v < 256u; v++)
		if (v != KOF_FMT_PE && v != KOF_FMT_ELF && sx_routine_of((uint8_t)v))
			others++;
	ok(others == 0, "no other format value has a routine");

	ok(called_unguarded_filled(pe), "PE: every slot a row calls unguarded is filled");
	ok(called_unguarded_filled(elf), "ELF: every slot a row calls unguarded is filled");
	ok(pe->servable && elf->servable && pe->keep_exec && elf->keep_exec && pe->norm_syms && elf->norm_syms,
	   "both: diagnose routes, kept code, view symbols");

	/* the PE-only branches */
	ok(pe->import_table && !elf->import_table, "import table: PE only");
	ok(pe->apihash && !elf->apihash, "API resolution: PE only");
	ok(pe->open_end && !elf->open_end, "dense code never read, at the end of OPEN: PE only");
	ok(pe->completes_syms && !elf->completes_syms, "a reported import completes the block: PE only");
	ok(pe->nucleo_table == KGENOME_NUCLEO_T_PE && elf->nucleo_table == KGENOME_NUCLEO_T_ELF, "the table of names");

	/* the ELF-only branches */
	ok(elf->lib_facts && !pe->lib_facts, "library spans: ELF only");
	ok(elf->relocs && !pe->relocs, "relocation table: ELF only");
	ok(elf->use_map && !pe->use_map, "data-address map: ELF only");
	ok(elf->byte_order_twin && !pe->byte_order_twin, "big-endian twin: ELF only");

	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
