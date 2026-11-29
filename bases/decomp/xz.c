/*
 * xz.c - decode an xz stream's blocks.
 *
 * The cheapest container to add that this engine has had. Its coder is LZMA2,
 * which was written to reach 7z content and is already here and already checked
 * against a reference on 256 real streams - so this module is the twelve lines
 * that point it at a block.
 *
 * One child per block rather than one for the stream: blocks are independently
 * coded and a stream is split into them precisely so they can be handled apart,
 * so joining them here would undo the only structure the format has.
 *
 * The parser walks every stream of a concatenated file (xz_parse.c) and lists their
 * blocks in file order, so one loop opens them all, as `xz -dc` decodes them.
 */

#include <kofmod/kofsig.h>
#include <kofmod/xz.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_UNWRAP);

KOF_TARGET_FORMAT(KOF_FMT_XZ);
KOF_TARGET_CONTENT("LZMA2");

void kof_unpack(const struct kof_obj_ctx *ctx)
{
	const struct kof_xz_info *x = kof_xz(ctx);
	uint32_t i, opened = 0, unreached = 0, method;

	if (!x->valid)
		return;

	kof_debug("Xz.check", x->check);
	kof_debug("Xz.blocks", x->n_blocks);

	for (i = 0; i < x->n_blocks; i++) {
		const struct kof_xz_block *b = &x->block[i];

		if (!b->comp_size || (b->suspicious & KOF_XZ_BLK_PAST_EOF))
			continue;
		/*
		 * A filter in front of the coder is recorded and not run. Decoding
		 * only the coder half of a chain produces bytes that are not the
		 * file - the transform was applied to them on the way in and has to
		 * be undone on the way out - so the honest answer is to say the
		 * block was not read.
		 */
		if ((b->suspicious & KOF_XZ_BLK_CHAIN) ||
		    b->filter != KOF_XZ_FILTER_LZMA2) {
			unreached++;
			continue;
		}
		/*
		 * A transform in front of the coder is undone after it, and only
		 * the x86 one is undone at all - it is the only one this engine
		 * has, and it is the only one that appears in practice.
		 */
		if (b->transform && b->transform != KOF_XZ_FILTER_X86) {
			kof_debug("Xz.transform", b->transform);
			unreached++;
			continue;
		}
		method = b->transform ? KUNCOAT_METHOD_LZMA2_BCJ_X86 : KUNCOAT_METHOD_LZMA2;
		if (kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = method, .off = b->data_off, .len = b->comp_size, .out_hint =
				  b->uncomp_size }) == 0) {
			unreached++;
			continue;
		}
		if (!kof_rebuild_done())
			KOF_REBUILD_BROKEN(KOF_BROKEN_LIMIT);
		opened++;
	}

	kof_debug("Xz.opened", opened);

	if (unreached)
		kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED);
	/* BAD_HEADER too: with several streams it is a stream whose own header disagrees with its
	 * footer, and its blocks are opened but the file is not the one the format describes. */
	if (x->anomalies & (KOF_XZ_ANOM_TRUNCATED | KOF_XZ_ANOM_BAD_BLOCK |
			    KOF_XZ_ANOM_NO_INDEX | KOF_XZ_ANOM_BAD_FOOTER |
			    KOF_XZ_ANOM_BAD_HEADER))
		kof_rebuild_broken(KOF_BROKEN_DAMAGED);
	if (x->anomalies & (KOF_XZ_ANOM_BLOCKS_FULL | KOF_XZ_ANOM_EXTENTS_FULL))
		kof_rebuild_broken(KOF_BROKEN_LIMIT);
	if (!x->n_blocks)
		kof_rebuild_broken(KOF_BROKEN_DAMAGED);
}
