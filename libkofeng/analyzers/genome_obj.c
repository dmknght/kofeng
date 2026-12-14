/*
 * genome_obj.c - the descriptor kgenome reads is the head of the engine's context: the layout both sides rely on, asserted.
 * See genome_obj.h.
 */
#include <stddef.h>
#include <kofmod/kofsig.h>
#include "genome_obj.h"

/* The descriptor's format values are the engine's. */
_Static_assert((int)KGENOME_FMT_ELF == (int)KOF_FMT_ELF, "format values differ");
_Static_assert((int)KGENOME_FMT_PE == (int)KOF_FMT_PE, "format values differ");
_Static_assert((int)KGENOME_FMT_SCRIPT == (int)KOF_FMT_SCRIPT, "format values differ");

/* The named members of kof_obj_ctx are the descriptor's, byte for byte (kofctx.h: one union). */
#define KOF_CTX_SAME(m, d) \
	_Static_assert(offsetof(struct kof_obj_ctx, m) == offsetof(struct kof_obj_ctx, obj) + offsetof(struct kgenome_obj, d) && \
		       sizeof(((struct kof_obj_ctx *)0)->m) == sizeof(((struct kgenome_obj *)0)->d), "kof_obj_ctx." #m " is not kgenome_obj." #d)
KOF_CTX_SAME(format, format);
KOF_CTX_SAME(arch, arch);
KOF_CTX_SAME(subtype, subtype);
KOF_CTX_SAME(subfamily, reserved);
KOF_CTX_SAME(obj_size, obj_size);
KOF_CTX_SAME(entry_off, entry_off);
KOF_CTX_SAME(file_header, file_header);
KOF_CTX_SAME(tables, tables);
KOF_CTX_SAME(vseg, vseg);
KOF_CTX_SAME(n_vseg, n_vseg);
