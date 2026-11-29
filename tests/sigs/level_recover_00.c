/*
 * level_recover_00.c - a RECOVER module that tries to produce a child. Its step makes no child (RECOVER
 * recovers what a program says about itself, kofdefine.h), so nothing declares the level of what it makes:
 * the engine refuses the child and counts it (kof_stats.child_undeclared, oc_kid_push). Sign "LVLR" at 0.
 * Constructed bytes only.
 */

#include <kofmod/kofsig.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_RECOVER);
KOF_TARGET_FORMAT(KOF_FMT_UNKNOWN);
KOF_TARGET_CONTENT("Level-R");

KOF_DEFINE_STR(magic, "LVLR", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);

KOF_DEFINE_UNPACK
{
	if (kof_find_str_at(0u, magic) && ctx->obj_size >= 16u)
		kof_debug("Level.recover.window", kof_rebuild_window(4u, 8u));
}
