#ifndef KGENOME_IMAGE_PE_PRIVATE_H
#define KGENOME_IMAGE_PE_PRIVATE_H

/*
 * pe_private.h - what the PE parts of the image family share and the lib's surface does not name: the layout of IMAGE_EXPORT_DIRECTORY and its one
 * reader. Two walks read the directory - kgenome_pe_exports (pe_image.c, the named exports) and kgenome_fntab_pe_export (fntab_pe_export.c, the whole
 * export address table) - and each wrote the field offsets of its own (PIPE-4b, 2026-12-06: 24/28/32/36 as names in one, 20 and 28 as numbers in the
 * other). The reader only reads; each walk keeps its own test of what it read (kgenome_pe_exports: every field it needs was read; the table strategy:
 * the whole 40-byte header lies in the file), so neither walk's answer moved (tests/lib/genome/pe_export_dir.c compares both with their old code).
 * static inline, so the lib's exported surface is unchanged.
 */

#include <kofcore.h>

#define KGENOME_PE_EXP_SIZE      40u   /* the whole directory                    */
#define KGENOME_PE_EXP_N_FUNCS   20u   /* 4  NumberOfFunctions                   */
#define KGENOME_PE_EXP_N_NAMES   24u   /* 4  NumberOfNames                       */
#define KGENOME_PE_EXP_FUNCS     28u   /* 4  AddressOfFunctions                  */
#define KGENOME_PE_EXP_NAMES     32u   /* 4  AddressOfNames                      */
#define KGENOME_PE_EXP_ORDS      36u   /* 4  AddressOfNameOrdinals               */

/* Which fields kgenome_pe_expdir_read could read whole (a field it could not is left 0). */
#define KGENOME_PE_EXPF_N_FUNCS  1u
#define KGENOME_PE_EXPF_N_NAMES  2u
#define KGENOME_PE_EXPF_FUNCS    4u
#define KGENOME_PE_EXPF_NAMES    8u
#define KGENOME_PE_EXPF_ORDS     16u

struct kgenome_pe_expdir {
	uint32_t n_funcs, n_names;      /* NumberOfFunctions, NumberOfNames            */
	uint32_t a_funcs, a_names, a_ords;      /* the three tables' RVAs, unresolved  */
};

/* The directory's fields at file offset `off`; the KGENOME_PE_EXPF_* bits of those read whole. */
static inline unsigned kgenome_pe_expdir_read(kof_buf f, uint64_t off, struct kgenome_pe_expdir *x)
{
	unsigned got = 0;

	memset(x, 0, sizeof *x);
	if (off >= f.n)
		return 0;       /* (both callers test this first; here so that off + 36 cannot wrap onto the file's start) */
	got |= kof_rd_u32(f, off + KGENOME_PE_EXP_N_FUNCS, 0, &x->n_funcs) ? KGENOME_PE_EXPF_N_FUNCS : 0u;
	got |= kof_rd_u32(f, off + KGENOME_PE_EXP_N_NAMES, 0, &x->n_names) ? KGENOME_PE_EXPF_N_NAMES : 0u;
	got |= kof_rd_u32(f, off + KGENOME_PE_EXP_FUNCS, 0, &x->a_funcs) ? KGENOME_PE_EXPF_FUNCS : 0u;
	got |= kof_rd_u32(f, off + KGENOME_PE_EXP_NAMES, 0, &x->a_names) ? KGENOME_PE_EXPF_NAMES : 0u;
	got |= kof_rd_u32(f, off + KGENOME_PE_EXP_ORDS, 0, &x->a_ords) ? KGENOME_PE_EXPF_ORDS : 0u;
	return got;
}

#endif /* KGENOME_IMAGE_PE_PRIVATE_H */
