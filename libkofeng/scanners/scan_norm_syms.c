/*
 * scan_norm_syms.c - the symbol view: the symbols a normalised object carries,
 * laid out as the text a rule matches against.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "../analyzers/parsers/binaries/sym_pool.h"
#include "../kofcore/kofmod/elf.h"
#include "../kofcore/kofdebug.h"
#include <string.h>


/*
 * THE VIEW'S SYMBOLS: THE PARENT'S, WITHOUT THE TOOLCHAIN'S.
 *
 * WHY IT CANNOT BE BUILT FROM THE VIEW. A symbol block is read out of the
 * object's own section table, and a view's headers describe the file before the
 * padding came out: every offset in them is stale wherever something collapsed
 * ahead of it. Measured on a uclibc bot - the file yields 677 records and its
 * view yields none, so the view carried no SYM_EXP and no SYM_IMP at all.
 *
 * AND WHY IT IS WORTH CARRYING. Two unrelated static binaries export the same
 * hundreds of libc names, so a symbol-set similarity between them measures the
 * toolchain exactly as a string-set one does. The view exists to be the
 * object's own content; its symbol half has to mean the same thing, or a
 * question asked of SYM_EXP on a view is answered by uclibc.
 *
 * THE SAME CLASSIFICATION AND NOT A SECOND ONE. A record is dropped when the
 * address it covers falls in the library spans sx_lib_facts already worked out -
 * see kgenome_true_has_addr. Nothing here decides what the library is.
 *
 * `_start` GOES WITH IT, and the header's index of it is cleared rather than
 * left pointing at whatever record now sits there: crt is the toolchain's, so
 * the record is dropped, and an index into a table that has moved underneath it
 * is worse than no index - a caller reads that index as a place to begin.
 */
uint32_t sx_norm_syms(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
			  uint8_t *out, uint32_t cap)
{
	const struct kof_scan_routine *r = sx_routine_of(ctx->format);

	if (!ctx->content || !ctx->content->syms)
		return 0;
	if (!ctx->file_header)
		return 0;
	/* The format's: a PE's block is carried whole, an ELF's without the toolchain's (scan_routine_pe.c, scan_routine_elf.c). */
	return r && r->norm_syms ? r->norm_syms(sc, ctx, out, cap) : 0;
}
