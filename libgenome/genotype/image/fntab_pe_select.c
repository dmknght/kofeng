/*
 * fntab_pe_select.c - the PROBE and the SELECTOR of a PE's function table: the PE half of the pair fntab_select.c holds for ELF.
 *
 * THE DECISION TABLE (first row that matches wins):
 *
 *   machine / metadata                                         case        run
 *   ---------------------------------------------------------  ----------  ------------------------------------------------------------
 *   a CLI header (managed code: the code is IL)                PE_CLR      (empty, state PARTIAL: P_MANAGED)
 *   no executable section holds a byte of the file             PE_NOCODE   (empty, state PARTIAL: P_NO_CODE)
 *   x86 / x64 / ARM64 (kgenome_pe_walk_machine)                PE_WALK     WALK (the tier-1 walk's blocks, phenotype/fntab_build_walk.c; owner 2026-11-30)
 *   any other machine                                          PE_NONE     (one NONE unit per code extent, state PARTIAL: P_NO_TABLE)
 *
 * THE MACHINES (2026-12-13, owner: "dispatch cho từng arch của từng binary"). The walk admits the machines kgenome_pe_walk_machine names: x86, x64, ARM64. An ARM64 PE
 * is walked ONCE as a whole object like the others (before: PE_NONE, and every function unit made a payload walk of its own, 4 walks on one image). The routes that
 * read the trace with x86 rules (imports, the import stubs) stay x86: kgenome_diag_run_pe_symbol says UNSUPPORTED for another machine, and the ARM64 import stub
 * (`adrp; ldr; br`) is not read. Thumb-2 (ARMNT) and every other machine are PE_NONE (P_NO_TABLE). Until 2026-11-30 an ARM PE took its functions from its exception
 * table (exact); that strategy went with every metadata source of functions (owner: "bỏ luôn cái hàm có metadata chính xác").
 */
#include <string.h>

#include <kofcore.h>
#include <genotype/image/pe_types.h>
#include "pe_image.h"
#include "fntab_private.h"
#include "obj.h"

void kgenome_pe_probe(kof_buf file, const void *info, struct kgenome_fntab_meta *m)
{
	const struct kgenome_pe_info *p = info;
	uint32_t i;
	uint64_t at;

	if (!p->valid)
		return;
	m->pe_walk = (uint8_t)kgenome_pe_walk_machine(p->machine);
	/* PMA-5 (audit, round 3): MANAGED only when COMIMAGE_FLAGS_ILONLY (0x1) is set; a mixed-mode image (C++/CLI) holds native code and runs the native rows.
	 * The image's kind says it (pe_kind.c, the one decision). */
	m->pe_clr = (uint8_t)kgenome_pe_kind_managed(p->kind);
	/* no executable section holds a byte of the file: the sections' own extent (the one the walk reads) */
	m->pe_nocode = 1;
	for (i = 0; i < p->sec_count && i < KGENOME_PE_MAX_SECTIONS; i++)
		if (kgenome_pe_sec_is_code(p, &p->sec[i]) && kgenome_pe_sec_extent(&p->sec[i], file.n, &at))
			m->pe_nocode = 0;
}

struct kgenome_fntab_plan kgenome_pe_select(const struct kgenome_fntab_meta *m)
{
	struct kgenome_fntab_plan p;

	memset(&p, 0, sizeof p);
	if (m->pe_clr) {
		p.ccase = KGENOME_FNTAB_C_PE_CLR;
	} else if (m->pe_nocode) {
		p.ccase = KGENOME_FNTAB_C_PE_NOCODE;
	} else if (m->pe_walk) {
		p.ccase = KGENOME_FNTAB_C_PE_WALK;
		p.run = KGENOME_FNTAB_X_WALK;
	} else {
		p.ccase = KGENOME_FNTAB_C_PE_NONE;
	}
	return p;
}
