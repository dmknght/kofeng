/*
 * fntab_select.c - the PROBE and the SELECTOR of the function table (fntab.h).
 *
 * THE DECISION TABLE (owner 2026-11-30: "đưa tầng 1 vào là thay thế luôn thuật toán cũ"; "bỏ luôn cái hàm có metadata chính xác. Toàn bộ đi theo routine mới
 * này"; for a PE: "đáng lẽ giờ này là PE cũng phải dùng thuật toán mới luôn rồi"). The first row that matches wins.
 *
 *   format  metadata                                              case          run
 *   ------  ----------------------------------------------------  ------------  ------------------------------------------------
 *   ELF     any                                                   ELF_WALK      WALK (the tier-1 walk's blocks, phenotype/fntab_build_walk.c)
 *   PE      (the PE rows are the PE's own table: fntab_pe_select.c: CLR, NOCODE, WALK for x86 / x64, NONE for every other machine)
 *   other   -                                                     NONE          (empty)
 *
 * No symbol, unwind, export or loader table is a source of functions: the walk reads the loader's tables as SEEDS (where code runs from) and the functions
 * are what it reaches (phenotype/diag_wrapper_reach.c).
 */
#include <string.h>

#include <kofcore.h>
#include <genotype/image/elf_types.h>
#include <genotype/image/pe_types.h>
#include "elf_image.h"
#include "pe_image.h"
#include "fntab_private.h"
#include "obj.h"

struct kgenome_fntab_plan kgenome_fntab_select(const struct kgenome_fntab_meta *m)
{
	struct kgenome_fntab_plan p;

	memset(&p, 0, sizeof p);
	if (!m)
		return p;
	if (m->format == KGENOME_FMT_ELF) {
		p.ccase = KGENOME_FNTAB_C_ELF_WALK;
		p.run = KGENOME_FNTAB_X_WALK;
	} else if (m->format == KGENOME_FMT_PE) {
		p = kgenome_pe_select(m);
	}
	return p;
}

int kgenome_fntab_elf_code_va(const struct kgenome_elf_info *e, uint64_t va, uint64_t *off)
{
	const struct kgenome_elf_seg *host;
	uint64_t o;

	if (!kgenome_elf_va_to_off(e, va, 1, &o))
		return 0;
	host = kgenome_elf_load_at_off(e, o);
	if (!host || !kgenome_elf_seg_is_code(host))      /* any executable segment (PMA-1): a stub section's code is code */
		return 0;
	*off = o;
	return 1;
}

/* The unwind table's section, by what the format calls it: ".eh_frame" of type PROGBITS or the x86-64 unwind type (elf_eh.c locates it). */
#define SHT_X86_64_UNWIND 0x70000001u
#define PT_GNU_EH_FRAME 0x6474e550u

int kgenome_fntab_eh_section(const struct kgenome_elf_info *e, uint32_t *idx)
{
	uint32_t i;

	for (i = 1; i < e->sec_count && i < KGENOME_ELF_MAX_SECTIONS; i++) {
		const struct kgenome_elf_sec *s = &e->sec[i];

		if ((s->type == KGENOME_ELF_SHT_PROGBITS || s->type == SHT_X86_64_UNWIND) &&
		    (s->flags & KGENOME_ELF_SHF_ALLOC) && s->file_size && !strcmp(s->name, ".eh_frame")) {
			*idx = i;
			return 1;
		}
	}
	return 0;
}

int kgenome_fntab_eh_segment(const struct kgenome_elf_info *e, uint32_t *idx)
{
	uint32_t i;

	for (i = 0; i < e->seg_count && i < KGENOME_ELF_MAX_SEGMENTS; i++)
		if (e->seg[i].type == PT_GNU_EH_FRAME && e->seg[i].file_size >= 12u) {
			*idx = i;
			return 1;
		}
	return 0;
}

void kgenome_fntab_probe(uint32_t format, kof_buf file, const void *info, struct kgenome_fntab_meta *m)
{
	memset(m, 0, sizeof *m);
	m->format = (uint8_t)format;
	if (!info || !file.p)
		return;
	if (format == KGENOME_FMT_ELF) {
		const struct kgenome_elf_info *e = info;

		if (e->valid)
			m->elf_rel = (uint8_t)kgenome_elf_kind_relocatable(e->kind);
	} else if (format == KGENOME_FMT_PE) {
		kgenome_pe_probe(file, info, m);
	}
}
