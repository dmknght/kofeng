/*
 * kofctx.h - struct kof_obj_ctx: everything a module knows about the object it
 * was asked about.
 *
 * Part of the module ABI; a module includes <kofmod/kofsig.h>, never this file.
 */

#ifndef KOFENG_KOFCTX_H
#define KOFENG_KOFCTX_H

#include <stdint.h>
#include <range.h>   /* struct kof_range - core */
#include "kofcontent.h"
#include <genotype/image/obj.h>   /* struct kgenome_obj: the object descriptor, one carrier (below) */

struct kof_obj_ctx {
	/*
	 * THE OBJECT DESCRIPTOR, ONE CARRIER (fix_pipe SUBTYPE, PIPE-7/36, owner 2026-12-06: "Lưu giữ thông tin trong engine, không copy sang. ABI đổi được.
	 * không bumb version"). The members below ARE the lib's `struct kgenome_obj` (genotype/image/obj.h): the parse writes them through `obj`
	 * (kof_elf_parse / kof_pe_parse hand &ctx->obj to the lib) and every call into the lib is handed &ctx->obj; nothing projects them into a
	 * second struct any more (kof_genome_obj and kof_genome_obj_store are gone). `subfamily` is the descriptor's `reserved` byte, which the lib never
	 * writes. The layout is asserted against kgenome_obj in analyzers/genome_obj.c. file_header moved here from after resolve_entry (layout change, no
	 * ABI version bump: owner).
	 *
	 * THE HEAD, MEMBER BY MEMBER: what it is, the step that writes it (fix_pipe 8b: step 1 the header, step 2 the contents) and its writer.
	 *   format, arch    step 1: the parser that identified the object (sx_identify -> kof_parser.parse), or the producer's description
	 *                   (sx_inherit_image); a declared format with no parser is set by sx_identify alone (viewless formats).
	 *   subtype         step 1: the parser, or the description (sx_inherit_image); the one second write is the declared language over a
	 *                   normalised script view (scan_pipeline.c lang_override, TODO(owner) there).
	 *   subfamily       step 1: the script parse, or the producer's declaration (scan_pipeline.c facts_lang).
	 *   obj_size        step 1: the object's length, set at the object's begin (facts_reset); a container parser writes the same value.
	 *   entry_off       step 1: KOF_NA at the object's begin (facts_reset), then the parser or the description.
	 *   file_header     step 1: the parsed view (the scanner's view cache), or the description read in place.
	 *   tables          step 2: the object's tables (oc_tables, after the unpack call), or the parent's adopted by a view (objprod.c);
	 *                   +8 B on the head (fix_pipe 8, owner: "được").
	 * TODO(owner) (owner 2026-12-06: "tất cả các value data trong đây phải được full review và optimize lại về sau"): every value in this struct,
	 * head and vtable alike - full review and optimisation later.
	 */
	union {
		struct kgenome_obj obj;
		struct {
			uint8_t  format;      /* enum kof_format */
			uint8_t  arch;        /* enum kof_arch */

			/*
			 * What KIND of thing this format holds, in the format's own vocabulary.
			 *
			 * A third prefilter axis beside format and architecture, and the reason it is
			 * an axis rather than more format values is the test that separated DOCOLE
			 * from DOCZIP: those are different formats because a document's parts live in
			 * different PLACES in each, so a module written for one cannot run against the
			 * other. A shared library and an executable are read identically - same
			 * parser, same view, same regions - so they are one format and two kinds.
			 *
			 * Deliberately NOT normalised across formats, unlike arch. The value is
			 * whatever the format's own header field says: for ELF it is e_type verbatim,
			 * for PE it is composed from the DLL characteristic and the subsystem, and
			 * those two are no more comparable than EM_AARCH64 is to
			 * IMAGE_FILE_MACHINE_ARM64. So the values are declared in elf.h and pe.h and
			 * the numbers COLLIDE between formats - KOF_ELF_REL and KOF_PE_DLL are both 1.
			 *
			 * That is safe rather than sloppy, because the target is tested first: the
			 * subtype test is only ever reached for an object of a format the module
			 * already declared. The build refuses a module that names one format's
			 * subtypes while targeting another, so the collision cannot be reached by
			 * accident.
			 *
			 * Zero for a format with no such notion, which is every container.
			 */
			uint8_t  subtype;
			/*
			 * WHICH FAMILY OF THAT FORMAT, when the subtype itself is not known.
			 *
			 * KOF_SUBFAM_NONE for every format that has no such notion, which is
			 * all of them but KOF_FMT_SCRIPT. It exists because a script can be
			 * recognised down to a family and no further: "<% ... %>" is asp, aspx
			 * or jsp and a page carrying no directive does not say which, so the
			 * subtype is 0 and the family is not. See kof_module_precond, which
			 * declines a module whose declared subtypes all sit in some OTHER
			 * family - the one thing the family is certain about.
			 *
			 * This was the `reserved` byte, so the layout is unchanged.
			 */
			uint8_t  subfamily;

			uint64_t obj_size;
			uint64_t entry_off;   /* KOF_NA if not applicable, KOF_BROKEN if unresolved */

			/*
			 * The parsed structure for format, or NULL if the format has none.
			 * A void pointer so that adding a format neither widens this struct nor
			 * puts a pointer in front of every module that will never use it.
			 * Modules do not name it: they call the accessor their format header
			 * provides, so its type and layout stay internal.
			 */
			const void *file_header;

			/* THE OBJECT'S TABLES (kgenome_obj.tables): the engine's product, made once after the header (oc_tables); a module does not read it. */
			const struct kgenome_elf_tables *tables;

			/* kgenome_obj.vseg / n_vseg: where the bytes of a raw object were in the guest; the head grew by 16 B (layout change, the version is the owner's). */
			const struct kgenome_vseg *vseg;
			uint32_t n_vseg;
		};
	};

	/*
	 * Turn a region mask into the ranges it names: sorted by offset, touching or
	 * overlapping ranges coalesced, clipped to the object. Returns how many were
	 * written, 0 if the mask names nothing present.
	 *
	 * Set by whichever parser identified the object, and reached through this
	 * pointer so the host never dispatches on format. NULL when nothing
	 * identified the object; only KOF_SCAN_ALL is answerable then, and the host
	 * answers that itself. Unrecognised bits are ignored, not refused.
	 */
	uint32_t (*resolve_scan)(const struct kof_obj_ctx *ctx, uint32_t scan_mask,
				 struct kof_range *out, uint32_t max_out);

	/*
	 * Where the bytes of ONE entry are, for a format that has entries.
	 *
	 * The same shape as resolve_scan and answering the other question. A region
	 * is what a byte IS; an entry is what a byte BELONGS TO, and the two are not
	 * interchangeable: a compound file's macro region is every VBA stream at
	 * once, while decompressing is a thing done to one stream. Joining the region
	 * gives a concatenation with no boundaries in it, which is why this exists.
	 *
	 * The ranges are in object coordinates and are NOT settled: a stream is a
	 * chain and its sectors arrive in the order the chain gives, which is the
	 * order its bytes go back together in. Sorting them would corrupt the stream.
	 *
	 * NULL for a format whose entries have no bytes of their own, and for every
	 * format that has no entries.
	 */
	uint32_t (*resolve_entry)(const struct kof_obj_ctx *ctx, uint32_t index,
				  struct kof_range *out, uint32_t max_out);


	/* Byte level access to the object. */
	const struct kof_content *content;



	/*
	 * NOT A SLOT ANY MORE. A module used to attach a finding here - a level and a
	 * name - and an object was named by the strongest one. An object is named by the
	 * diseases it has (kof_verdict_make) and a module no longer names anything, so
	 * the call is gone. The position stays so that no member after it moves: NULL
	 * by design. A module built before this calls NULL: refusing it is the ABI
	 * floor's job (KOFSIG_ABI_MIN, see the note in kofabi.h on the bump that is owed).
	 */
	void *reserved_0;

	/*
	 * The same thing said without deciding anything: what the module worked
	 * out, for whoever is watching.
	 *
	 * A note changes nothing and the module carries on - "this is UPX 1.3 with NRV2E", "the block
	 * chain stopped after four of them" - which is the difference between an
	 * answer and the reasoning behind it. Nothing in a normal scan looks at
	 * these; a host that wants them says so, and a host that does not pays one
	 * NULL test per note.
	 *
	 * Named through the same table a finding uses, so note text never enters
	 * the blob either, and a note carries one number because the interesting
	 * ones are nearly always "which version" or "how many".
	 *
	 * Called through kof_debug, which returns: the module carries on.
	 */
	void (*debug)(const struct kof_obj_ctx *ctx, uint32_t name_id,
		      uint64_t value);

	/* Host state the accessors need. Opaque, and no module has any reason to
	 * touch it; it is here so the accessors can take the context rather than
	 * reach for a global, which keeps them usable from more than one thread. */
	const void *priv;

	/*
	 * WHAT THIS OBJECT CONTAINS, as the parse found it. See struct kof_entry.
	 *
	 * Sets *out to a table the PARSE owns - it lives in the view, so it is
	 * valid as long as the view is - and returns how many entries are in it.
	 * NULL for a format with no entries, which is most of them, and returning
	 * zero is the same answer as not having the pointer.
	 *
	 * Read by the host to decide what to open, and by a tool to show what is
	 * inside without opening anything. Those were two separate walks before,
	 * and the viewer's own was built by scraping the scan's callback - which
	 * is how one missing initialiser deleted the root object from its tree and
	 * took every region row with it.
	 */
	uint32_t (*entries)(const struct kof_obj_ctx *ctx,
			    const struct kof_entry **out);

	/*
	 * HOW THIS OBJECT'S CARRIED FILES ARE FOUND. See enum kof_embed_search.
	 *
	 * The other half of carried files, and it is a SEPARATE FIELD from the
	 * mask below because it has three answers and a mask has only two.
	 *
	 * A PE or an ELF can hold a file that was read in at compile time -
	 * //go:embed, an #included blob, a resource the linker placed in
	 * .rodata - and NOTHING in the structure says so: the section table
	 * says ".rodata, 2MB, read-only data", not that some range of it is a
	 * ZIP. A parser cannot declare that without guessing, and guessing is
	 * the one thing it must not do. So the engine searches for magic and
	 * validates a header, which is format independent and belongs in one
	 * place.
	 *
	 * What is NOT format independent is where looking is worthwhile, and
	 * that is all these two fields say.
	 *
	 * WHY NOT A MASK ALONE, which is how this was first written: the
	 * comment then claimed zero meant BOTH "the whole object" and "the
	 * opt-out", which cannot both be true. An object with NO PARSE AT ALL
	 * carries a zeroed context - a raw buffer, an AMSI bytecode block,
	 * anything the sniff chain declined - and that object is the single
	 * most important one to search, since a raw dropper's payload is found
	 * no other way. A PDF is the opposite: /EF already said where every
	 * attachment is, and searching anyway is what made one document produce
	 * the same attachment twice. Spelling both as zero makes one of them
	 * wrong whichever way the default goes.
	 */
	uint8_t  embed_search;   /* enum kof_embed_search */
	uint8_t  embed_pad[3];

	/*
	 * The regions to search, read ONLY when embed_search is
	 * KOF_EMBED_SCOPED. Meaningless otherwise, and the engine does not look
	 * at it - so a parser that sets a mask and forgets the policy gets
	 * today's behaviour rather than a silent narrowing.
	 */
	uint32_t embed_scope;
};

#endif /* KOFENG_KOFCTX_H */
