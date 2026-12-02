/*
 * scan_norm_img.c - THE IMAGE DESCRIPTION OF A NORMALISED VIEW: the parent's, carried through the collapse and PACKED.
 *
 * A view is not parsed (its header is the parent's byte for byte and no longer describes the bytes under it): it is told what it is, in a
 * description, and this builds that description. The parent's view is copied into tables of its own, because the parent is scanned on and its tables
 * are read-only here; the offsets in the copy are carried through the boundary table the collapse produced, and the copy is packed
 * (kgenome_*_info_pack): the description and its tables in one block of exactly their used size. That block is what the child's source then owns
 * (oc_rebuild_desc takes it) and what sx_inherit_image reads in place. It was a copy of the parent's whole view struct (16,304 B for an ELF), copied
 * again into a buffer the scanner kept, again by the source, and a fourth time into the scanner's view cache (COPY-DESC).
 */
#include "scan_int.h"
#include "scan_norm_endian.h"
#include <genotype/image/elf_image.h>
#include <genotype/image/pe_image.h>
#include <genotype/image/offmap.h>

#include <stdlib.h>
#include <string.h>

void *sx_norm_img(const struct kof_obj_ctx *ctx, const struct sx_endian *en, const struct kgenome_offmap *m, uint32_t *len)
{
	void *tab, *out = NULL;
	uint64_t n;

	*len = 0;
	if (ctx->format == KOF_FMT_PE) {
		const struct kgenome_pe_info *src = ctx->file_header;
		struct kgenome_pe_info t;

		tab = malloc((size_t)kgenome_pe_tabs_bytes(src->sec_count) + 1u);
		if (!tab)
			return NULL;
		memset(&t, 0, sizeof t);
		kgenome_pe_info_bind(&t, tab, src->sec_count);
		kgenome_pe_info_copy(&t, src);
		kgenome_pe_info_remap(&t, m);
		n = kgenome_pe_info_packed(&t);
		out = malloc((size_t)n);
		if (out)
			*len = (uint32_t)kgenome_pe_info_pack(&t, out, n);
	} else {
		const struct kgenome_elf_info *src = ctx->file_header;
		struct kgenome_elf_info t;

		tab = malloc((size_t)kgenome_elf_tabs_bytes(src->seg_count, src->sec_count) + 1u);
		if (!tab)
			return NULL;
		memset(&t, 0, sizeof t);
		kgenome_elf_info_bind(&t, tab, src->seg_count, src->sec_count);
		kgenome_elf_info_copy(&t, src);
		kgenome_elf_info_remap(&t, m);
		sx_endian_describe(en, &t);
		n = kgenome_elf_info_packed(&t);
		out = malloc((size_t)n);
		if (out)
			*len = (uint32_t)kgenome_elf_info_pack(&t, out, n);
	}
	free(tab);
	return out;
}
