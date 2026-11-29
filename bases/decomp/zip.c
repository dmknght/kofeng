/*
 * zip.c - open an archive, one child per entry.
 *
 * The module that makes depth work. Everything a document hides is hidden one layer
 * further in than the archive itself: a .docm holds word/vbaProject.bin, which is a
 * COMPOUND FILE holding the macros, so reaching the macros is zip -> child -> OLE
 * -> gather. None of that is written here. Each layer is one module that produces
 * children, and the host runs the next layer on what came out - so this file only
 * has to turn entries into objects, and the docole module never has to know it was
 * reached through a zip.
 *
 * That is also why nothing here looks at names to decide what to open. A module that
 * only opened the entries it recognised would be a module that has to be taught
 * every new packaging convention, and the layer above already decides whether a
 * document is worth opening at all.
 *
 *
 * TWO KINDS OF ENTRY, AND ONLY ONE COSTS ANYTHING
 *
 *   - STORED entries are the file, sitting in the archive in the clear. They become
 *     WINDOWS: the child is the parent's own mapping seen through an offset, so it
 *     costs no copy, no memory and no byte of budget. Measured over 8 OpenDocument
 *     files, images are 97.4% of the bytes and every one is stored - so on a
 *     document the overwhelming majority of the content is opened for nothing.
 *
 *   - Everything else has to be decoded, and only DEFLATE can be. That is not much
 *     of a gap: measured over 280 archives holding 14939 entries, deflate is 92.7%
 *     of them and 75.9% of the compressed bytes.
 *
 * What is left over is said rather than skipped. 436 of those entries were
 * encrypted, which is 14.0% of the bytes in the collection - an archive nothing can
 * read must not come back clean, and the reason it gives has to distinguish "this
 * build has no decoder" from "there is no key", because only one of them is a gap
 * somebody can close.
 *
 *
 * BREADTH
 *
 * Every child an unpacker produces is alive at once - the module runs to completion
 * before any of them is scanned - so the memory ceiling bounds the total unpacked
 * size of ONE archive rather than its largest entry. An archive of a thousand
 * entries is the shape that finds it, and the corpus has them: the largest here
 * holds 991.
 *
 * Nothing is done about that here, deliberately. The limits are the host's, emit
 * refuses when they bind, and this stops when it is refused - which is the same
 * contract every other unpacker has. Working around it in one module would mean
 * every module needs the same workaround.
 */

#include <kofmod/kofsig.h>
#include <kofmod/zip.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_UNWRAP);

KOF_TARGET_FORMAT(KOF_FMT_ZIP | KOF_FMT_DOCZIP);
KOF_TARGET_CONTENT("Deflate");

void kof_unpack(const struct kof_obj_ctx *ctx)
{
	const struct kof_zip_info *z = kof_zip(ctx);
	const struct kof_zip_entry *e;
	uint32_t cur = 0, unsupported = 0, opened = 0;

	if (!z->valid)
		return;

	kof_debug("Zip.kind", z->kind);
	kof_debug("Zip.entries", z->n_entries);
	kof_debug("Zip.encrypted", z->n_encrypted);

	/*
	 * A WALK AND NOT AN ARRAY: the archive's entries are as many as its directory
	 * holds, which is not a number this module can know. The host hands them out one
	 * at a time and ends the walk where its table does.
	 */
	while ((e = kof_zip_next(ctx, &cur)) != 0) {
		/* No local header where the directory said, so there is nothing to
		 * open. The parse already recorded it; this only has to not act on a
		 * placement it does not have. */
		if (!e->data_off || !e->csize)
			continue;

		if (e->suspicious & KOF_ZIP_ENT_ENCRYPTED)
			continue;      /* counted by the parse, reported below */

		/* What this entry is called, for the report. The name is in the
		 * archive; the host reads it and makes it safe to print. */
		kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .name_off = e->name_off, .name_len = e->name_len });

		if (e->method == KOF_ZIP_M_STORE) {
			/*
			 * Free: the child is a view of bytes that already exist.
			 *
			 * What bounds the windows of an archive is the host's, for
			 * every container alike (oc_rebuild_window: the tree may offer the
			 * root plus its produced-bytes budget as windows, and says
			 * Limit past it). It was a second bound HERE - the windows
			 * together at most twice the archive - which refused an
			 * archive that lists its members three times and covered
			 * zip only.
			 *
			 * A refusal of one window is not the end of the table: the
			 * entries after it are as readable as before, and when the
			 * host really has stopped (the tree's quota, the window
			 * allowance) the next ask is answered at once, so going on
			 * costs one table row each and the report is the host's.
			 */
			if (kof_rebuild_window(e->data_off, e->csize))
				opened++;
			continue;
		}
		/*
		 * METHOD 12 IS bzip2, AND IT IS THE SAME CALL.
		 *
		 * Zip has carried it since 2001 and almost nothing writes it,
		 * which is exactly why it is worth having: an entry in a method
		 * a reader was never taught is ordinary content behind an
		 * unusual wrapper. It goes through the host like deflate does -
		 * the coding is the only thing that differs.
		 */
		if (e->method == KOF_ZIP_M_BZIP2) {
			if (kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_BZIP2, .off = e->data_off, .len = e->csize, .out_hint =
					  e->usize }) == 0)
				continue;
			if (!kof_rebuild_done())
				break;
			opened++;
			continue;
		}
		if (e->method != KOF_ZIP_M_DEFLATE) {
			unsupported++;
			continue;
		}

		/*
		 * The declared uncompressed size is not passed and not consulted.
		 * DEFLATE bounds a back reference at 32KB, so the decoder runs in
		 * fixed memory whatever the output turns out to be - and the size in
		 * the header is a number the archive chose. The host's budget is what
		 * bounds this, and it does not read that field either.
		 */
		/*
		 * The declared size goes with the call, and it is not a hint the
		 * decoder needs - DEFLATE knows where it ends. It is there so the
		 * host can see the RATIO this entry claims before spending anything
		 * on it: an entry declaring hundreds of times its own size is
		 * padding, and the host cuts it short rather than inflating a
		 * megabyte of it per megabyte of nothing.
		 */
		if (kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_DEFLATE, .off = e->data_off, .len = e->csize, .out_hint =
				  e->usize }) == 0) {
			/* Either the stream is not deflate at all, or a limit bound.
			 * The host records which; carrying on to the next entry is
			 * right in both cases, because one bad entry says nothing
			 * about the ones after it. An entry that outgrew its own
			 * bound is not this case: it comes back as the bytes decoded
			 * before the cut, closed below, carrying Limit itself. */
			continue;
		}
		/* 0 here is the TREE's bound (quota, budget, memory): the host
		 * will take no more, and has said so. */
		if (!kof_rebuild_done())
			break;
		opened++;
	}

	kof_debug("Zip.opened", opened);

	/*
	 * What could not be opened, in the order that explains it.
	 *
	 * Encryption first: it is the reason that cannot be fixed by a later build,
	 * and the first reason recorded is the one kept. An archive that is both
	 * encrypted and holds a method this engine lacks is, in practice, an
	 * encrypted archive.
	 */
	if (z->n_encrypted)
		kof_rebuild_broken(KOF_BROKEN_ENCRYPTED);
	else if (unsupported)
		kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED);
}
