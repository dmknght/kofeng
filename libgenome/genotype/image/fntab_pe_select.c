/*
 * fntab_pe_select.c - the PROBE and the SELECTOR of a PE's function table: the PE half of the pair fntab_select.c holds for ELF.
 *
 * THE DECISION TABLE (first row that matches wins):
 *
 *   machine / metadata                                         case        run
 *   ---------------------------------------------------------  ----------  ------------------------------------------------------------
 *   a CLI header (managed code: the code is IL)                PE_CLR      (empty, state PARTIAL: P_MANAGED)
 *   no executable section holds a byte of the file             PE_NOCODE   (empty, state PARTIAL: P_NO_CODE)
 *   x86 / x64                                                  PE_WALK     WALK (the tier-1 walk's blocks, phenotype/fntab_build_walk.c; owner 2026-11-30)
 *   any other machine                                          PE_NONE     (one NONE unit per code extent, state PARTIAL: P_NO_TABLE)
 *
 * THE MACHINES. The walk admits a PE of x86 / x64 only (kgenome_diag_walk_ensure): every PE route (imports, API hashes, the lineage's import slots) reads the
 * trace with x86 rules, and no ARM PE sample exists in the corpora to measure a lifted gate on. Until 2026-11-30 an ARM64 / Thumb-2 PE took its functions from
 * its exception table (exact); that strategy went with every metadata source of functions (owner: "bỏ luôn cái hàm có metadata chính xác").
 * TODO(owner): default applied 2026-11-30: an ARM PE is NONE units (P_NO_TABLE); the alternative is lifting the walk's gate for ARM64 (cfg_isa has its rules;
 * the import stub there is `adrp; ldr; br`, not read).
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
	m->pe_x86 = p->machine == 0x14cu || p->machine == 0x8664u;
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
	} else if (m->pe_x86) {
		p.ccase = KGENOME_FNTAB_C_PE_WALK;
		p.run = KGENOME_FNTAB_X_WALK;
	} else {
		p.ccase = KGENOME_FNTAB_C_PE_NONE;
	}
	return p;
}
