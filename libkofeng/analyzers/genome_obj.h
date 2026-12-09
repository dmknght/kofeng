/*
 * genome_obj.h - the engine's object, handed to kgenome as the descriptor kgenome defines.
 *
 * ONE CARRIER (fix_pipe SUBTYPE, PIPE-7/36, 2026-12-06): `struct kof_obj_ctx` holds the lib's `struct kgenome_obj` as its head
 * (kofmod/kofctx.h, a union with the named members format, arch, subtype, subfamily, obj_size, entry_off, file_header). A HEAD
 * function of the engine hands the lib `&ctx->obj`; the parsers hand it to the lib's parse, which writes the descriptor in place.
 * There is no projection and no store any more (kof_genome_obj / kof_genome_obj_store, measured up to 5 copies per object, are gone).
 * The layout is asserted in genome_obj.c.
 */
#ifndef KOFENG_GENOME_OBJ_H
#define KOFENG_GENOME_OBJ_H

#include <genotype/image/obj.h>

#endif /* KOFENG_GENOME_OBJ_H */
