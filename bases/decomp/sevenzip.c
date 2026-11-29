/*
 * sevenzip.c - say what a 7z is, when nothing can open it yet.
 *
 * This module opens nothing and produces no children, and that is the whole point
 * of it for now. A 7z compresses its own file list, so an engine without the
 * decoder does not merely fail to extract the contents - it cannot see that there
 * ARE contents. Left alone, every 7z would be scanned as one opaque object and
 * reported clean.
 *
 * So it decodes the list - one call to a decoder the engine already has, over a
 * range the parse worked out in the clear - and hands it over as a child object.
 * What it cannot do is reach the file CONTENT: that needs the folder's whole coder
 * chain and the solid block a file shares with its neighbours.
 *
 * What is left over is stated in the vocabulary a person acts on:
 *
 *   ENCRYPTED    the file list is ciphertext. No build of this engine will read it,
 *                and no amount of work here changes that - only a key does.
 *   UNSUPPORTED  the file list is compressed with something this build lacks. A
 *                later build closes that.
 *
 * Measured over 44 archives: 19 are the first kind and 24 the second. Collapsing
 * them into one verdict would tell an operator to wait for a fix that cannot come.
 *
 * When the header decoder lands this file grows children; the verdicts above stay,
 * because they are about the archive rather than about what this module does yet.
 */

#include <kofmod/kofsig.h>
#include <kofmod/sevenzip.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_UNWRAP);

KOF_TARGET_FORMAT(KOF_FMT_7Z);
KOF_TARGET_CONTENT("LZMA");

void kof_unpack(const struct kof_obj_ctx *ctx)
{
	const struct kof_7z_info *z = kof_7z(ctx);
	const struct kof_7z_folder *fo;
	uint32_t cur = 0, i, opened = 0, unreached = 0, unsized = 0, method;

	if (!z->valid)
		return;

	kof_debug("SevenZip.header_kind", z->header_kind);
	kof_debug("SevenZip.header_coder", z->hdr_coder);

	switch (z->header_kind) {
	case KOF_7Z_HDR_ENCRYPTED:
		KOF_REBUILD_BROKEN(KOF_BROKEN_ENCRYPTED);

	case KOF_7Z_HDR_PLAIN:
		/*
		 * The list is already readable where it lies. A window costs nothing
		 * and puts the names in front of every module that searches text.
		 */
		/*
		 * AND THEN THE CONTENT, which this used to return before
		 * reaching.
		 *
		 * The window above is the file LIST, handed over so the names
		 * are searchable text - that part is the design and the note
		 * above says why. What it is not is the archive: the folder
		 * loop past this switch is where the members are decoded, and
		 * the coded-header case breaks into it. This case returned.
		 *
		 * So every 7z whose header is stored plain - which is most of
		 * them, a header is only coded when it is large - handed over
		 * its name list and nothing else. Measured against bsdtar on
		 * five from the corpus: each produced one child of 114 to 190
		 * bytes, all of it header, and the member bsdtar reads (132 MB
		 * in one of them) was never extracted at all.
		 *
		 * NOT CLOSED WITH kof_rebuild_done(), unlike the coded case below it.
		 * A window is not a sink: c_window pushes the child as it is
		 * called, where kof_rebuild_write and kuncoat_decompress accumulate into one
		 * that kof_rebuild_done() closes. Calling it here finds nothing
		 * pending, answers zero, and this read that as the host
		 * refusing - every plain-header archive then reported "Limit
		 * reached" over an archive it had read fine.
		 */
		if (z->next_hdr_size &&
		    kof_rebuild_window(z->next_hdr_off, z->next_hdr_size))
			break;
		KOF_REBUILD_BROKEN(KOF_BROKEN_DAMAGED);

	case KOF_7Z_HDR_CODED:
		/*
		 * Decode the file list and hand it over as a child.
		 *
		 * Not an entry table, and that is the design rather than a shortcut.
		 * A 7z in this collection holds a median of 18 files and a maximum of
		 * 84644, with names up to 1361 characters - a table with names in it
		 * would be megabytes of view, or would cut off exactly the archives
		 * worth reading. As a child the names are UTF-16 text in an ordinary
		 * object, searched the way any other text is, with no cap and no
		 * second convention for where a name lives.
		 *
		 * The declared output length sizes the buffer and bounds nothing -
		 * the host clamps it to what the ceiling allows, and a header that
		 * lies gets a short decode rather than a large allocation.
		 */
		if (z->hdr_coder != KOF_7Z_CODER_LZMA || !z->hdr_pack_size)
			KOF_REBUILD_BROKEN(KOF_BROKEN_UNSUPPORTED);

		kof_debug("SevenZip.header_bytes", z->hdr_unpack_size);
		if (kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_LZMA_PROPS(z->hdr_lc, z->hdr_lp, z->hdr_pb), .off =
				  z->hdr_pack_off, .len = z->hdr_pack_size, .out_hint =
				  z->hdr_unpack_size }) == 0)
			KOF_REBUILD_BROKEN(KOF_BROKEN_DAMAGED);
		if (!kof_rebuild_done())
			KOF_REBUILD_BROKEN(KOF_BROKEN_LIMIT);
		break;

	default:
		/* The start header points at a header the object does not contain. */
		KOF_REBUILD_BROKEN(KOF_BROKEN_DAMAGED);
	}

	/*
	 * The content, one folder at a time.
	 *
	 * A folder is 7z's unit of decompression: one coder over one run of packed
	 * bytes, decoding to every file in it end to end. Emitting it whole rather
	 * than splitting it into files is the same choice the compound file module
	 * makes with a macro region - the bytes become searchable, which is what a
	 * scan wants, and cutting them into files needs a second table this does not
	 * read.
	 *
	 * Everything here was reported UNSUPPORTED until the engine grew an LZMA2
	 * decoder. Measured over 369 archives, 258 have a folder this can locate and
	 * every one of them is LZMA2; the rest chain a filter in front of the coder,
	 * which is still named rather than guessed at.
	 */
	kof_debug("SevenZip.folders", z->n_folders);
	/* A walk and not an array: the archive has as many folders as its header lists, which is
	 * not a number this module can know (zip.c). The folder's index - what the host takes to
	 * find its streams - is the cursor less one. */
	while ((fo = kof_7z_next(ctx, &cur)) != 0) {
		i = cur - 1u;

		/*
		 * What each folder actually is, before anything is decided
		 * about it.
		 *
		 * Without this a folder that does not open is indistinguishable
		 * from one that was never looked at: `opened 0` was the whole
		 * report, and every reason - an unread coder, a size the host
		 * clamped, a stream that did not decode - looks the same from
		 * outside. Three numbers per folder is a cheap thing to be able
		 * to read.
		 */
		kof_debug("SevenZip.folder_coder", fo->coder);
		if (fo->filter)
			kof_debug("SevenZip.folder_filter", fo->filter);
		kof_debug("SevenZip.folder_unpack", fo->unpack_size);

		/*
		 * A FOLDER WITH NO SIZES IS A READ THAT FAILED, NOT A FOLDER
		 * WITH NOTHING IN IT.
		 *
		 * This used to `continue` and say nothing, so an archive whose
		 * packed sizes the parse never picked up reported `folders 5,
		 * opened 0` with no reason attached and came back clean - the
		 * same silence the kSize bug in the parser hid behind, and it
		 * would have hidden the next one too. A folder is only ever
		 * declared because the header listed one; if this cannot say
		 * where its bytes are, the content was not looked at and the
		 * verdict has to say so.
		 */
		if (!fo->pack_size || !fo->unpack_size) {
			kof_debug("SevenZip.folder_unsized", i);
			unsized++;
			continue;
		}
		if (fo->coder != KOF_7Z_CODER_LZMA2 &&
		    fo->filter != KOF_7Z_CODER_BCJ2) {
			unreached++;
			continue;
		}
		/*
		 * A filter in front of the coder is undone after it, and only the
		 * one that appears in practice is undone at all. Measured here: 334
		 * folders have no filter, 77 use the x86 branch transform, and the
		 * two that use something else are named rather than guessed at -
		 * running the coder without its transform yields bytes that look
		 * like a program and are not one.
		 */
		if (fo->filter == KOF_7Z_CODER_BCJ2) {
			/*
			 * Four inputs, not one, so it goes by folder index: which
			 * packed stream is the code, which the call targets, which
			 * the jumps and which the range coder is in the folder's
			 * bind pairs, and only the host can follow them.
			 */
			kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .name_off = 0, .name_len = 0 });
			if (kuncoat_decompress_entry(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_BCJ2, .index = i, .out_hint = fo->unpack_size })) {
				if (!kof_rebuild_done())
					KOF_REBUILD_BROKEN(KOF_BROKEN_LIMIT);
				opened++;
			} else {
				unreached++;
			}
			continue;
		}
		if (fo->filter && fo->filter != KOF_7Z_CODER_BCJ_X86) {
			kof_debug("SevenZip.filter", fo->filter);
			unreached++;
			continue;
		}
		method = fo->filter ? KUNCOAT_METHOD_LZMA2_BCJ_X86 : KUNCOAT_METHOD_LZMA2;
		{
			uint64_t got = kuncoat_decompress(&(struct kuncoat_decompress_req){ .method = method, .off = fo->pack_off, .len =
						     fo->pack_size, .out_hint =
						     fo->unpack_size });

			kof_debug("SevenZip.folder_got", got);
			if (got == 0) {
				unreached++;
				continue;
			}
		}
		if (!kof_rebuild_done())
			KOF_REBUILD_BROKEN(KOF_BROKEN_LIMIT);
		opened++;
	}

	kof_debug("SevenZip.opened", opened);

	/*
	 * A folder the parse could not place, or a coder this does not run. Named
	 * rather than passed over: an archive whose content was never looked at must
	 * not come back clean.
	 */
	if (z->anomalies & KOF_7Z_ANOM_CODER_CHAIN)
		kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED);
	else if (unreached)
		kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED);
	else if (z->n_folders == 0)
		kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED);
	/*
	 * Last, and a different word: an unsized folder is not a coder this
	 * build lacks - a later build does not fix it - it is a header this
	 * did not read. DAMAGED is the one an operator acts on differently.
	 */
	else if (unsized)
		kof_rebuild_broken(KOF_BROKEN_DAMAGED);
}
