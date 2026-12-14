/*
 * emu_harvest.h - what a module does with the regions an interpreter run left.
 *
 * SHARED BECAUSE THE ANSWER IS THE SAME, NOT BECAUSE THE QUESTION IS.
 *
 * Two modules drive the interpreter for different reasons. `pecompact_pe.c`
 * recognised its packer and knows statically that it cannot decode the codec,
 * so it VOUCHES for a run and names the level that vouch is worth paying at.
 * `emu_generic_00.c` recognised nothing and asks unvouched, letting the host's
 * own density gate decide. What they do with what comes back is one procedure,
 * and a second copy of it is the thing the object pipeline forbids: no module
 * may carry its own way of creating objects or declaring regions.
 *
 * A header and not engine code, and that distinction is the whole architecture.
 * Deciding that a written page IS an image, or that four heap pages and an
 * image are ONE program, is a judgement about meaning - which is exactly the
 * decision the interpreter is not allowed to make, because it is the component
 * that executes hostile bytes. So the judgement lives on the module side.
 *
 * IT SITS IN kofmod/ WITH THE REST OF THE SDK, not beside the modules that use
 * it. A header under `bases/` is reachable only by a relative path, and the one
 * cross-directory user had to write a relative `#include` - which says the file
 * is in the wrong place. What a module may include is the SDK,
 * and this is part of it.
 *
 * WHAT IT DOES. A run leaves two kinds of thing: an IMAGE - a PE or ELF a stub
 * assembled - and SURPLUS, pages it decompressed into the heap, made
 * executable, or simply wrote. They are one program, so they come out as ONE
 * object: the image reconstructed, and the surplus folded in as extra sections
 * past its end, each keeping the guest address it was lifted from in its name.
 *
 * Handing each region over separately is what this replaces, and it read
 * badly: a row of anonymous blobs beside the file - `emu:image@0x400000`,
 * `emu:exec@0x20002000` - every one of them re-parsed from nothing by whoever
 * looked at it, and none of them saying which program they belonged to.
 *
 * AND WHEN THERE IS NO IMAGE, THE SURPLUS IS THE RESULT. A stub that never
 * assembles a PE - a shellcode decoder, a packer that runs its payload from the
 * heap - leaves only surplus, and then that is what was recovered rather than a
 * leftover beside something better. It goes out as ONE object all the same: one run, one child.
 */

#ifndef KOF_EMU_HARVEST_H
#define KOF_EMU_HARVEST_H

#define EH_PAGE   0x1000u
#define EH_MAX    64u      /* regions one run may hand over */

static uint64_t eh_up(uint64_t n)
{
	return (n + (EH_PAGE - 1u)) & ~(uint64_t)(EH_PAGE - 1u);
}

/*
 * Fold what a run left into ONE object. `n` is what kgenome_emu_ask_run answered.
 * Answers how many objects were produced (0 or 1).
 *
 * ONE RUN IS ONE CHILD, of the UNPACK layer of this object, holding EVERY region the run left (owner,
 * 2026-11-23: one layer of children a parent, and a layer is never made by deleting what was
 * recovered). Folding the regions into one object is what keeps them: a child per region would be
 * several productions of one layer, and the same-object rule (oc_kid_push) keeps one of them.
 */
static uint32_t eh_fold(const struct kof_obj_ctx *ctx, uint32_t n)
{
	uint64_t va[EH_MAX], len[EH_MAX];
	uint32_t kind[EH_MAX];
	uint32_t i, img = EH_MAX, made = 0;
	uint64_t total, at;

	if (!n)
		return 0;
	if (n > EH_MAX)
		n = EH_MAX;

	for (i = 0; i < n; i++) {
		if (!kgenome_emu_ask_region(i, &va[i], &len[i], &kind[i])) {
			len[i] = 0;
			continue;
		}
		if (kind[i] == KOF_EMU_RGN_HOSTFILE)
			len[i] = 0;             /* the host's own EMBEDDED child (routine v2): not this module's */
		if (kind[i] == KOF_EMU_RGN_IMAGE && img == EH_MAX)
			img = i;
	}

	/*
	 * ROUTINE V2 (a forced run): the ENGINE built the product into a complete file (KOF_EMU_RGN_FILE):
	 * the first is this object's child, every other a whole executable the run built in memory, a child of its own,
	 * never a section of this one. Each goes out exactly as long as it is (no page rounding, 2.4), in FILE layout and
	 * with the header the engine already wrote: no section table is declared, so the host writes no header over it
	 * (the host's own writer lays a child out in MEMORY layout - see the report, finding P1).
	 */
	for (i = 0; i < n; i++) {
		char lab[8] = { 'f', 'i', 'l', 'e', 0, 0, 0, 0 };

		if (!len[i] || kind[i] != KOF_EMU_RGN_FILE)
			continue;
		lab[4] = (char)('0' + (i / 10u) % 10u);
		lab[5] = (char)('0' + i % 10u);
		kof_rebuild_id(&(struct kof_rebuild_id_req){ .size = sizeof (struct kof_rebuild_id_req),
							     .label = made ? lab : NULL });
		if (kof_rebuild_section(&(struct kof_rebuild_section_req){ "", 0, len[i], KOF_REBUILD_PERM_R,
					  KGENOME_SECF_DATA | KGENOME_SECF_REBUILT }) >= 0 &&
		    kof_rebuild_image() && kof_rebuild_at(0) && kof_rebuild_take(i)) {
			kof_rebuild_reset();
			if (kof_rebuild_done())
				made++;
		}
		len[i] = 0;
	}
	if (img == EH_MAX && made) {
		for (i = 0; i < n && !len[i]; i++)
			;
		if (i == n)
			return made;
	}

	/* A run without an image supplies a raw dump. Each take records
	 * its own extent. Do not overwrite the first bytes or pad the dump. */
	if (img == EH_MAX) {
		uint32_t taken = 0;

		kof_rebuild_as(KOF_FMT_DECLARED_RAW, ctx->arch, 0);
		for (i = 0; i < n; i++) {
			if (!len[i])
				continue;
			if (!kof_rebuild_take(i))
				break;
			taken++;
		}
		if (taken && kof_rebuild_done())
			made++;
		return made;
	}

	/*
	 * ---- AN IMAGE, WITH THE SURPLUS FOLDED INTO IT ----------------------
	 *
	 * The span is declared as one range because that is all that is known
	 * before the bytes are in place; the image's own layout replaces it
	 * once they are, and the surplus is declared after that.
	 */
	total = eh_up(len[img]);
	for (i = 0; i < n; i++)
		if (i != img && len[i])
			total += eh_up(len[i]);

	if (kof_rebuild_section(&(struct kof_rebuild_section_req){ "", 0, total, KOF_REBUILD_PERM_R,
				  KGENOME_SECF_DATA | KGENOME_SECF_REBUILT }) < 0)
		return 0;
	if (!kof_rebuild_image()) {
		/*
		 * OVER THE OBJECT CAP WITH THE SURPLUS: THE IMAGE ALONE. The host refused the span
		 * and said so (a cut on this object); the image is the program and the surplus is
		 * what the loader left beside it, so the image is asked for again on its own and
		 * the surplus is dropped - it was said. Measured on a Themida run (fis_0D43BB34):
		 * image 16.7 MB plus 4 MB of loader allocations, over the 16 MiB cap, and the
		 * decrypted program was lost with the rest.
		 */
		kof_rebuild_reset();
		for (i = 0; i < n; i++)
			if (i != img)
				len[i] = 0;
		total = eh_up(len[img]);
		if (kof_rebuild_section(&(struct kof_rebuild_section_req){ "", 0, total, KOF_REBUILD_PERM_R,
					  KGENOME_SECF_DATA | KGENOME_SECF_REBUILT }) < 0 ||
		    !kof_rebuild_image())
			return 0;
	}
	if (!kof_rebuild_at(0) || !kof_rebuild_take(img))
		return 0;

	/*
	 * THE IMAGE'S OWN HEADER SAYS WHAT ITS SECTIONS ARE, and this is the
	 * only point at which that can be asked - the bytes had to be in place
	 * first. It replaces the one span declared above, and cuts the child
	 * back to where the image ends.
	 *
	 * ASKED BEFORE THE SURPLUS IS WRITTEN, AND THAT ORDER IS THE WHOLE
	 * POINT. The cut is to the IMAGE's end, so anything already written
	 * behind it is thrown away: the first version wrote the surplus first
	 * and lost every byte of it, leaving five declared sections with
	 * SizeOfRawData 0 and SEC_PAST_EOF on the child - measured on
	 * 007 Spy.exe.
	 *
	 * The answer is where to put the surplus. A region that begins MZ and
	 * carries no readable header is not a file; the span declared above
	 * stands, and the surplus goes behind the image as sized.
	 */
	at = kof_rebuild_layout_of_image();
	if (!at)
		at = eh_up(len[img]);

	for (i = 0; i < n; i++) {
		char nm[9];
		unsigned k;
		uint64_t pg;

		if (i == img || !len[i])
			continue;
		if (!kof_rebuild_at(at) || !kof_rebuild_take(i))
			break;
		/*
		 * NAMED BY WHERE THE RUN PUT IT, AND BY WHICH TIME.
		 *
		 * A page lifted from 0x20002000 has no address in this file and
		 * no other tie back to the program that wrote it, so the guest
		 * page number goes in the name.
		 *
		 * AND A LETTER, BECAUSE ONE ADDRESS CAN BE HANDED OVER TWICE.
		 * A guest may make the same range executable more than once and
		 * each call leaves a snapshot; the gathering drops the ones
		 * whose bytes are identical, so two that survive are the same
		 * page at two moments - before a decode and after it. Measured
		 * on 007 Spy.exe: 0x20000000 twice, 8192 bytes each, different
		 * content, and with no letter they came out as two sections
		 * called `.e020000` that nothing could tell apart.
		 *
		 * Eight characters is all a PE section name has, and six hex
		 * digits of page plus a sequence letter is what fits. No
		 * leading dot for the same reason - the name is the whole of
		 * what is known about where these bytes came from, and a dot
		 * would cost a digit of it.
		 */
		pg = va[i] >> 12;
		nm[0] = 'e';
		for (k = 0; k < 6u; k++)
			nm[6u - k] = "0123456789abcdef"[(pg >> (4u * k)) & 0xfu];
		{
			uint32_t q, seq = 0;

			for (q = 0; q < i; q++)
				if (q != img && len[q] &&
				    (va[q] >> 12) == pg)
					seq++;
			nm[7] = (char)('a' + (seq < 26u ? seq : 25u));
		}
		nm[8] = 0;
		/*
		 * The image is flat - a run's pages are at the addresses they
		 * ran at - so the address the bytes went to is also the address
		 * they are read at, and one number serves as both.
		 */
		if (kof_rebuild_section(&(struct kof_rebuild_section_req){ nm, at, eh_up(len[i]),
					  kind[i] == KOF_EMU_RGN_EXEC
					  ? (KOF_REBUILD_PERM_R | KOF_REBUILD_PERM_X)
					  : (KOF_REBUILD_PERM_R | KOF_REBUILD_PERM_W),
					  (kind[i] == KOF_EMU_RGN_EXEC
					   ? KGENOME_SECF_CODE
					   : KGENOME_SECF_DATA) |
					  KGENOME_SECF_REBUILT }) < 0)
			break;
		at += eh_up(len[i]);
	}
	kof_rebuild_done();
	return 1u;
}

#endif /* KOF_EMU_HARVEST_H */
