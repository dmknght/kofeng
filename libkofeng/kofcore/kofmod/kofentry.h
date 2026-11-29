/*
 * kofentry.h - what the host and a module say about the entries of a
 * container: entry kinds, struct kof_entry. The decoder ids a chain holds are
 * libuncoat's (enum kuncoat_method, <decompressors/method.h>), included here.
 *
 * Part of the module ABI; a module includes <kofmod/kofsig.h>, never this file.
 */

#ifndef KOFENG_KOFENTRY_H
#define KOFENG_KOFENTRY_H

#include <stdint.h>
#include <decompressors/method.h>   /* enum kuncoat_method: the coding a module names, libuncoat's */

/*
 * What the unpacked bytes are, so the host knows whether to reassemble them.
 *
 * RAW is the ordinary answer and means the output is already a file - a gzip
 * member, a UPX packed ELF, anything the packer restores whole.
 *
 * THERE WAS A SECOND FORM HERE AND IT IS GONE.
 *
 * KOF_FORM_PE_IMAGE meant "what I just decompressed is a mapped image, put a
 * file back together out of it", and the engine answered it by hunting for a PE
 * header inside the output, allocating a SECOND buffer the size of the whole
 * image, and copying every section into it so the result could be parsed back -
 * two copies of an image to recover a layout the bytes already carried.
 *
 * A module says it where it can see it happening now: declare a span, take an
 * image, decompress into it, then kof_rebuild_layout_of_image, which reads
 * that header and DECLARES the sections. One buffer, and the module decides
 * when. See upx_pe.c and `layout_of_produced`.
 *
 * With one form left there is nothing to choose, so the argument went with it.
 */

/*
 * WHERE IT IS WORTH LOOKING FOR A FILE NOBODY DECLARED.
 *
 * Set by a parser on its context; read by the engine when it descends. Three
 * answers, and the third is not the same as "no answer" - which is the whole
 * reason this is an enumeration rather than a mask with zero meaning something.
 */
enum kof_embed_search {
	/*
	 * Nothing declared a scope, so search the whole object.
	 *
	 * The value zero deliberately, so an object with no parse at all gets
	 * the full search by simply saying nothing. That is today's behaviour
	 * and it is the correct behaviour for those objects: a raw buffer or a
	 * bytecode block has no structure to consult and no region to narrow
	 * to, and a whole PE inside one is exactly what a search is for.
	 */
	KOF_EMBED_ANYWHERE = 0,

	/*
	 * The structure names its carried files, so do not search at all.
	 *
	 * For a format whose entry table IS the answer: PDF /EF, a zip central
	 * directory, a CFB directory, a MIME part list. Searching such an
	 * object cannot find anything the parser did not already declare, and
	 * measurably does find the same bytes a second time - one attachment,
	 * two children, and the second one scanned again for nothing.
	 */
	KOF_EMBED_DECLARED = 1,

	/*
	 * Search, but only inside the regions named in ctx->embed_scope.
	 *
	 * For a format that CANNOT declare its carried files but does know
	 * where one could be. An ELF's embedded blob is in its data, never in
	 * .text; a PE's is in its overlay or its resources. Narrowing is not
	 * only cheaper - a magic-shaped run of bytes inside executable code is
	 * a false child, and not looking there is how it stops being one.
	 *
	 * It gives up the rare file hidden somewhere unexpected. That is the
	 * trade, stated rather than hidden.
	 */
	KOF_EMBED_SCOPED = 2
};

/*
 * Everything a module knows about the object it was asked about.
 *
 * The common tier holds only what means the same thing for every kind of
 * object. entry_off qualifies: it is an offset into the object for anything
 * executable and KOF_NA for anything that is not. e_type does not, because
 * ET_DYN is an ELF concept, so it lives in the ELF view.
 *
 */
/*
 * WHAT A CONTAINER SAYS IS INSIDE IT, AND WHO ACTS ON THAT.
 *
 * A region says which bytes are what KIND. This says which bytes are a THING -
 * a file, a script, a picture - and the difference is the whole of why both
 * exist.
 *
 * WHY A REGION IS NOT ENOUGH, measured rather than argued. A PDF carrying 25
 * images has them in one IMAGE region of 1.3MB, and every question about one
 * image is unanswerable there: which of the 25 matched, where that one starts,
 * whether a PE was appended to the end of one of them. Worse, the region is a
 * UNION - kof_rl_normalise merges ranges that touch - so two files laid end to
 * end become one range and a pattern can match across the seam between them,
 * which is a finding about neither file. A region is the right answer for the
 * parts of ONE thing: a PE's code across several sections is code, and a
 * pattern spanning two of them is a real pattern. It is the wrong answer for a
 * SET of independent things.
 *
 * WHY THE PARSER DECLARES AND DOES NOT ACT. A parser knows where an entry is,
 * what it is, and how it is coded; it has no business deciding whether opening
 * it is worth the budget, and it cannot know - that depends on which rules are
 * loaded, which is the host's knowledge and changes per scan. So the parser
 * fills this in and the host decides. Before this, that decision lived in the
 * unpacker MODULES, which are compiled blobs shipped in a database: skipping
 * images meant editing a blob and rebuilding it, and the policy was per format
 * rather than per engine.
 *
 * WHY THE HOST AND NOT THE MODULE PRODUCES THE CHILD. A module can emit bytes,
 * and that is all it can say about them - so every child arrived untyped and
 * was then guessed at by the sniff chain. Measured on one document: 32 children
 * were produced, 1386 rule evaluations were considered against them, and NONE
 * ran, because an unidentified child is a child no rule targets. Declaring the
 * format here is what makes the work worth doing.
 *
 * Layout rule: append only, like every other structure in this header.
 */

/*
 * What an entry IS, in terms every container shares.
 *
 * Deliberately not a format: a picture is a picture whether it arrives as JPEG
 * in a PDF or as PNG in a zip, and a host deciding whether to spend a
 * decompression on it is asking the same question either way. `format` below is
 * the separate, stronger claim a parser may or may not be able to make.
 */
enum kof_entry_kind {
	KOF_ENT_UNKNOWN = 0,
	KOF_ENT_CONTENT,      /* the container's own presentation data */
	KOF_ENT_SCRIPT,       /* code meant to run when the file is opened */
	KOF_ENT_METADATA,     /* what the file says about itself */
	KOF_ENT_IMAGE,        /* pixels */
	KOF_ENT_FONT,         /* a program for a rasteriser */
	KOF_ENT_EMBEDDED,     /* a file the container carries AS a file */
	KOF_ENT_STRUCTURE,    /* the container's own index or graph, coded */
	/*
	 * A normalised view is NOT a kind (2026-11-23: one fact, one carrier): the view of an object is
	 * what its parent is, written another way, so it carries the parent's kind, and HOW it came from
	 * the parent is its level (KOF_LEVEL_NORMALIZE, kof_result.level). The value that said it here
	 * (8, after STRUCTURE) is gone; nothing in a pack or a module ever held it.
	 */
	KOF_ENT_KIND_COUNT
};

/*
 * What an entry IS, as a word.
 *
 * Beside the enum it names, and it exists for the reason kof_format_name does:
 * every host that shows an entry needs this, and the alternative is each one
 * carrying its own table - which is how kofexaminer and kofviewer came to
 * disagree about region labels.
 *
 * SHORT WORDS, because they go in a column beside a length. And UPPER CASE, so
 * a kind cannot be mistaken for a NAME read out of the file, which sits in the
 * same cell and is whatever somebody wrote there.
 *
 * The default is "?" and not "UNKNOWN": UNKNOWN is a real kind - the parser
 * found a thing and declines to say what it is - while a value outside the
 * enumeration is this build not recognising it, which is a fault and not a
 * fact. Spelling them the same would hide the second behind the first.
 */
static inline const char *kof_entry_kind_name(uint32_t kind)
{
	switch (kind) {
	case KOF_ENT_UNKNOWN:   return "UNKNOWN";
	case KOF_ENT_CONTENT:   return "CONTENT";
	case KOF_ENT_SCRIPT:    return "SCRIPT";
	case KOF_ENT_METADATA:  return "METADATA";
	case KOF_ENT_IMAGE:     return "IMAGE";
	case KOF_ENT_FONT:      return "FONT";
	case KOF_ENT_EMBEDDED:  return "EMBEDDED";
	case KOF_ENT_STRUCTURE: return "STRUCTURE";
	default:                return "?";
	}
}
/*
 * The bytes are not one range: ask resolve_entry with this entry's `index`.
 *
 * A FLAG AND NOT A ZERO LENGTH, which is how this was first written. An
 * in-band sentinel is the shape hostile input abuses - a declared length of
 * zero then means two different things and the reader has to guess which. A
 * compound file stream is a chain rather than a range, and over 1322 streams
 * in real documents 23.6% are not consecutive, so this is the ordinary case
 * for a whole format and not an edge.
 */
#define KOF_ENT_F_SCATTERED  (1u << 0)

/*
 * THE CODING CHAIN IS INCOMPLETE: something the container declared is not in
 * `coding`, so running `coding` does NOT arrive at the original bytes.
 *
 * Two shapes of the same thing, and the flag covers both. The chain can be
 * EMPTY because the first coding was inexpressible - and an empty chain
 * otherwise means stored, which is the opposite of the truth. Or it can be
 * PARTIAL: every method in it is real and there was one more step the parser
 * could not name, so running it produces bytes that are neither the coded
 * form nor the original.
 *
 * enum kuncoat_method has no value for "a coding that exists and which I
 * cannot perform", and it should not have one: every value in it names a
 * decoder that is present. So the absence has to be said some other way, and
 * without a way to say it the absence is indistinguishable from stored.
 *
 * That is not a cosmetic difference. /Filter [/ASCII85Decode /FlateDecode]
 * reduces to no expressible chain, an empty chain reads as stored, and the
 * host would then window raw ASCII85 AS THOUGH IT WERE THE ORIGINAL BYTES -
 * a rule written against the decoded content matches nothing, and one written
 * against a fixed prefix matches the wrong thing. Reporting the range as
 * present-but-unopenable is the difference between a known gap and a silent
 * wrong answer.
 *
 * Set by the parser when it read the container's declared coding and could
 * not express all of it. THE HOST MUST CHECK IT BEFORE IT CHECKS `coding`,
 * because a partial chain looks perfectly runnable, and report
 * KOF_BROKEN_UNSUPPORTED - the honest answer: a coding this build lacks is a gap
 * a later build closes, and it is not the same thing as damage.
 */
#define KOF_ENT_F_CODED_UNKNOWN  (1u << 1)

struct kof_entry {
	/*
	 * Where the bytes are, when they are one range. Meaningless when
	 * KOF_ENT_F_SCATTERED is set, and the host must not read it then.
	 */
	uint64_t off, len;

	/* The name, as a range in THIS object and never as a string, for the
	 * reason name_next gives: the name is already in the file, and a parser
	 * has nowhere to build one. Zero length when nothing named it. */
	uint64_t name_off, name_len;

	/* What the decoded bytes should come to, when the container declares it.
	 * Zero when it does not. A hint and never a bound - the host's ceiling
	 * is what bounds, and this must never be an allocation size. */
	uint64_t out_hint;

	/*
	 * THE FORMAT'S OWN INDEX FOR THIS ENTRY, which is not its position in
	 * this array.
	 *
	 * resolve_entry takes the format's index, and a parser may build this
	 * table as a PROJECTION of something else - PDF does, from its object
	 * table, where only the rows that carry a stream become entries. So the
	 * two numbers differ, and assuming they are the same reads the wrong
	 * entry's ranges. That is a correctness bug and not a tidiness point.
	 */
	uint32_t index;

	uint32_t kind;        /* enum kof_entry_kind */
	uint32_t flags;       /* KOF_ENT_F_* */

	/*
	 * HOW TO GET BACK TO THE ORIGINAL BYTES, IN ORDER.
	 *
	 * A CHAIN and not one method, because containers have chains: PDF
	 * writes /Filter [/ASCII85Decode /FlateDecode] and the two are applied
	 * in that order. Held as a single value, a parser had to name one of
	 * them and the order was lost - PDF stored a BITMASK, said so in its
	 * own header, and the decompressor then guessed. Measured: on 1 of 3
	 * real documents that guess fails twice, reaches
	 * kof_rebuild_broken(KOF_BROKEN_UNSUPPORTED), and a clean file is reported as
	 * one the engine could not finish.
	 *
	 * Applied [0] first. A zero terminates - and a FULL array has no
	 * terminator, so a host reads at most four whatever it finds in [3].
	 *
	 * Four, because no real chain is longer and a bound is what stops a
	 * hostile one multiplying. A chain that needed a fifth is reported
	 * through KOF_ENT_F_CODED_UNKNOWN and not quietly cut to four, which
	 * is what happened while the bound sat in the loop condition instead.
	 *
	 * All zero means STORED - the bytes are already what they are - but
	 * ONLY when KOF_ENT_F_CODED_UNKNOWN is clear. Set, it means the
	 * container declared a coding that this build cannot express, and the
	 * bytes must not be handed on as if they were the original.
	 *
	 * The host stops at the first method it does not know and reports
	 * KOF_BROKEN_UNSUPPORTED, which is the honest answer: a coding this build
	 * lacks is a gap a later build closes. It must never carry on with the
	 * rest of the chain, since every step after a missed one decodes
	 * refuse.
	 */
	/*
	 * uint16_t AND NOT uint8_t, which is what this was.
	 *
	 * A method id does not fit in a byte. KUNCOAT_METHOD_LZMA is 64 and CARRIES
	 * ITS PARAMETERS IN THE ID - lc + 9*lp + 45*pb, 0..224 above the base -
	 * so the ids run to 288, and KUNCOAT_METHOD_LZMA_PROPS builds one as a
	 * uint32_t for that reason. Stored in a byte, LZMA(8,4,4) truncates to
	 * 32, which is not an invalid value that something would catch: it is
	 * KUNCOAT_METHOD_NRV2E_32, a real decoder, and the entry would then name a
	 * coding the container never declared. Exactly the class of silent
	 * wrong answer KOF_ENT_F_CODED_UNKNOWN exists to prevent, arriving
	 * through the width of the field instead.
	 *
	 * No parser fills an LZMA chain yet - PDF has no LZMA - so this is
	 * fixed while it costs four bytes and nothing else. A 7z or xz entry
	 * table is where it would have been found the hard way.
	 */
	uint16_t coding[4];   /* enum kuncoat_method each, [0] applied first */

	/*
	 * The format the parser is WILLING TO DECLARE about the decoded bytes,
	 * or KOF_FMT_UNKNOWN when it will not.
	 *
	 * A claim and not a guess. A PDF knows a content stream is a content
	 * stream because /Contents said so, and it does NOT know what is inside
	 * an /EmbeddedFile - so it declares the first and leaves the second to
	 * the sniff chain, which is what the sniff chain is for. Declaring
	 * wrongly is worse than declaring nothing: the parse named by it runs
	 * instead of the one the bytes deserve.
	 */
	uint8_t  format;
	uint8_t  reserved[3];  /* to 64 bytes; the assert below is the check */
};

/*
 * 64 bytes, and it is not tidiness: a format's view holds an ARRAY of these -
 * PDF's is 1024 long - so padding is multiplied by the entry count and paid on
 * every parse. Widening coding from 8 to 16 bits fitted in the space the
 * reserved bytes already held; the next field that does not will show up here
 * rather than as 8KB more view per document.
 */
_Static_assert(sizeof(struct kof_entry) == 64, "entry record grew padding");

#endif /* KOFENG_KOFENTRY_H */
