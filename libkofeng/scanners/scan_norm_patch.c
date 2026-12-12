/*
 * scan_norm_patch.c - the `norm_patch` slot: what a module said a range of the object holds once a cipher it knows is undone, kept in the object's store (objctx_store.c,
 * kind KOF_STORE_PATCH). The plaintext is read by the string pipeline (objctx_strings.c, oc_strings_patches), which declares it as a string and keeps nothing: it is not
 * written into a copy of the object any more (owner 2026-12-09: no whole-object view).
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "../kofcore/kofdebug.h"
#include <stdlib.h>
#include <string.h>

/* The `norm_patch` slot: one PATCH row of the object's store. */
int oc_norm_patch(const struct kof_obj_ctx *ctx, uint64_t off, uint64_t len, const void *bytes, uint32_t n)
{
	return oc_store_submit(ctx, &(const struct kof_store_rec){ .kind = KOF_STORE_PATCH, .off = off, .len = len,
								   .value = bytes, .n = n });
}

