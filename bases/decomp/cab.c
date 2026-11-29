/*
 * cab.c - join the pieces of a cabinet's stored files.
 *
 * WHY A MODULE FOR THIS AT ALL, when every other file in a cabinet needs none.
 *
 * A stored file that fits inside one CFDATA block is a plain range, and the
 * host opens those generically from the entry table - see
 * kof_objtree_declared, which is why CAB, LHA and ARJ ship without a module
 * each. What that step deliberately does NOT do is scattered entries: joining
 * pieces is a copy and a budget, which is a different operation from pointing
 * at bytes that are already there, and it says so where it skips them.
 *
 * A cabinet makes that the ordinary case rather than an edge. A block holds at
 * most 32KB, so EVERY stored file larger than that has a block header in the
 * middle of it and arrives here as pieces. Without this module a scan reads a
 * cabinet's small files and silently ignores its large ones, which is the worst
 * way round.
 *
 * NOTHING IS DECODED. KUNCOAT_METHOD_STORED joins and emits; a folder this build
 * cannot decode has no pieces to join and is not offered - the parse counts
 * those and says so in the view, and the file is not reported broken over them,
 * for the reason pdf.c records about codings an engine simply lacks.
 */

#include <kofmod/kofsig.h>
#include <kofmod/cab.h>

KOF_TARGET_FORMAT(KOF_FMT_CAB);
KOF_TARGET_CONTENT("MSZIP/LZX");
/*
 * A CONTAINER, not a packer: a cabinet carries files that were separately
 * there. Depth through it is a directory tree rather than a layer of packing,
 * and a heuristic that weighs "this was packed" must not weigh this.
 */
KOF_ANALYZE_STEP(KOF_ANALYZE_UNWRAP);

/*
 * HOW MANY CODED FILES ONE CABINET GIVES UP.
 *
 * Each costs a decode of its whole folder - see the note at the call - so this
 * bounds work rather than interest. Sixteen because a cabinet carrying a
 * payload carries it among a handful of files; the ones with hundreds are
 * installers, where the hundredth file is a resource and the budget is better
 * spent elsewhere. What is skipped is counted and said.
 */
#define CAB_CODED_MAX 16u

void kof_unpack(const struct kof_obj_ctx *ctx)
{
	const struct kof_cab_info *c = kof_cab(ctx);
	const struct kof_entry *e;
	uint32_t cur = 0, opened = 0, coded_done = 0, skipped = 0;

	if (!c->valid)
		return;

	/* What the parse could not describe: files in a coded folder, and
	 * pieces that did not fit the pool. Reported as facts and not as
	 * damage - see the note at the top. Said before the logic acts. */
	kof_debug("Cab.coded", c->n_coded);
	kof_debug("Cab.split", c->n_split);

	/* A walk and not an array: the cabinet has as many files as its table lists (zip.c). */
	while ((e = kof_cab_next(ctx, &cur)) != 0) {
		/* The contiguous ones are the host's - opening them here would
		 * produce every small file twice. */
		if (!(e->flags & KOF_ENT_F_SCATTERED))
			continue;

		/* The name the entry already carries, so the child is called
		 * what the cabinet calls it rather than a number. */
		kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req), .name_off = e->name_off, .name_len = e->name_len });
		if (e->coding[0]) {
			/*
			 * A CODED FOLDER, WHICH IS A DECODE OF ALL OF IT.
			 *
			 * The pieces are the folder's blocks and the file is
			 * somewhere inside what they decode to, so out_hint
			 * carries where - see KUNCOAT_METHOD_MSZIP and KUNCOAT_METHOD_LZX.
			 * The parse only offers an entry for a coding the host
			 * has, and names it in the entry, so this asks for what
			 * the folder declared rather than deciding.
			 *
			 * ONE FOLDER DECODE PER FILE, which is why this stops
			 * after a bounded number of them: a folder holding two
			 * hundred files would otherwise be decoded two hundred
			 * times, and the budget would end the scan of the
			 * cabinet somewhere arbitrary rather than here.
			 */
			if (coded_done >= CAB_CODED_MAX) {
				skipped++;
				continue;
			}
			coded_done++;
			if (!kuncoat_decompress_entry(&(struct kuncoat_decompress_req){ .method = e->coding[0], .index = e->index, .out_hint =
					      e->out_hint }))
				continue;
		} else if (!kuncoat_decompress_entry(&(struct kuncoat_decompress_req){ .method = KUNCOAT_METHOD_STORED, .index = e->index, .out_hint = e->len })) {
			continue;
		}
		if (!kof_rebuild_done())
			break;
		opened++;
	}

	kof_debug("Cab.joined", opened);
	/* Coded files past the cap above: present, describable, and not opened
	 * by this pass. A bound on WORK, and so it says it bound: the object reads
	 * LIMIT and not clean (what is lost: the decoded files past the sixteenth). */
	kof_debug("Cab.skipped", skipped);
	if (skipped)
		kof_rebuild_broken(KOF_BROKEN_LIMIT);
}
