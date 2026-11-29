/*
 * method.h - which algorithm of libuncoat undoes a coding: the method ids of
 * struct kof_entry.coding and of a decompress request, and their names.
 *
 * DEFINED BY libuncoat: an id names one of this lib's algorithms. The engine
 * re-exports this header from <kofmod/kofsig.h> (kofentry.h) because a module
 * reads a container's own method byte and maps it to one of these. The values
 * are an ABI: a pack and a parser's entry table hold them.
 */
#ifndef KUNCOAT_METHOD_H
#define KUNCOAT_METHOD_H

#include <stdint.h>

/*
 * Which decoder kuncoat_decompress should run.
 *
 * Named here rather than taken from each format's own numbering because the
 * service is one call: a module that has read UPX's method byte maps it to one of
 * these, and a module reading some other container's maps to the same set. The
 * host does not learn a container's numbering, and a new container does not need a
 * new entry point.
 *
 * NRV2 carries its bit width in the id because the width is part of the coding
 * rather than a variant of it - see kuncoat_nrv2_bits for what that cost to learn.
 */
enum kuncoat_method {
	/*
	 * NO CODING AT ALL - the bytes are already what they are.
	 *
	 * Zero has always meant this where a chain is stored (see
	 * kof_entry.coding, "all zero means STORED"), and naming it makes the
	 * one case that needs saying expressible: an entry that is stored and
	 * SCATTERED. A stored entry in one range is a window and costs nothing;
	 * a stored entry in several is a JOIN, which is a copy and a budget,
	 * and kuncoat_decompress_entry is where that belongs.
	 *
	 * A cabinet is why. Its uncompressed folders are cut into blocks with
	 * an eight byte header between them, so a stored file larger than a
	 * block is several ranges - and every stored file over 32KB is.
	 */
	KUNCOAT_METHOD_STORED = 0,
	KUNCOAT_METHOD_DEFLATE = 1,   /* RFC 1951; streams, needs no size hint */

	/*
	 * MS-OVBA 2.4.1, the coding an Office document holds its macros in.
	 *
	 * Streams like DEFLATE and needs no size hint, for a reason worth stating:
	 * a back reference is measured from the start of the current 4096 byte
	 * chunk and cannot reach past it, so the window is fixed however long the
	 * stream runs.
	 */
	KUNCOAT_METHOD_OVBA = 2,

	/*
	 * LZMA2: LZMA cut into chunks that say what to carry over.
	 *
	 * No parameters in the id, unlike KUNCOAT_METHOD_LZMA: an LZMA2 stream carries its
	 * own properties and may change them part way through, so there is nothing
	 * for a caller to pass. It is what 7-Zip writes its content with - measured
	 * over 369 archives, every folder that could be located uses it and none use
	 * plain LZMA.
	 */
	KUNCOAT_METHOD_LZMA2 = 3,

	/*
	 * Hex text back into bytes, which is how RTF carries an embedded object.
	 *
	 * Not compression and named as a coding anyway, because it sits in exactly
	 * the same place: a module points at a range and gets an object out. The
	 * decoder skips whitespace, which is not politeness - splitting the hex
	 * with spaces is how a blob is kept from matching a fixed prefix.
	 */
	KUNCOAT_METHOD_HEXTEXT = 4,

	/*
	 * LZMA2 with the x86 branch transform undone afterwards.
	 *
	 * One method rather than a second argument, on the same reasoning that put
	 * LZMA's properties in its id: a filter is meaningless for eight of nine
	 * codings, and an argument that is ignored almost everywhere is worse than
	 * an id that says what it is. Measured over the 7z archives here, 77 folders
	 * need it and 334 do not.
	 */
	KUNCOAT_METHOD_LZMA2_BCJ_X86 = 5,

	/*
	 * RAR 2.9/3.x, the LZ half.
	 *
	 * RAR picks between LZ and PPMd per block and says which in the first bit of
	 * each block header. Measured over 13971 compressed entries here, 92.6% of
	 * blocks are LZ; a PPM block is refused rather than guessed at, and the
	 * caller is told which happened.
	 */
	KUNCOAT_METHOD_RAR3 = 6,

	/*
	 * 7z's four stream x86 filter, driven by entry index rather than by a range.
	 *
	 * BCJ2 does not read one run of bytes: it merges a main stream, a stream of
	 * call targets, a stream of jump targets and a range coder that says which
	 * candidate opcodes were converted. Which packed stream is which comes from
	 * the folder's bind pairs, so only the host can resolve it - see
	 * kuncoat_decompress_entry.
	 */
	KUNCOAT_METHOD_BCJ2 = 7,

	/*
	 * RAR 5, which shares a name with RAR3 and no code.
	 *
	 * A separate id and not a parameter of the RAR3 one: the two formats agree
	 * on nothing below the signature - different block framing, different table
	 * encoding, different slot arithmetic, different filters - so the host picks
	 * a decoder here rather than branching inside one.
	 */
	KUNCOAT_METHOD_RAR5 = 8,
	/*
	 * RFC 1950 - the same DEFLATE data behind two bytes of framing.
	 *
	 * Its own method rather than two lines in every caller, because zlib
	 * framing is not peculiar to any one format: a PDF's /FlateDecode uses
	 * it, and so does anything else that reached for the obvious library.
	 * The rule kofsig.h states for the whole unpack surface applies to it -
	 * standard and shared belongs in the host - and the first module to meet
	 * it had open-coded the header check, which is one copy away from every
	 * later one getting it subtly different.
	 *
	 * The framing is CHECKED, not assumed: a stream that does not carry a
	 * valid zlib header is decoded as raw DEFLATE from its first byte, which
	 * is what a producer that emitted RFC 1951 under a zlib name meant. So a
	 * caller that is unsure which it has can name this one and be right
	 * either way.
	 */
	KUNCOAT_METHOD_ZLIB = 9,

	/*
	 * ASCII85 back into bytes: five printable characters carry four.
	 *
	 * Not compression, and named as a coding for the reason HEXTEXT is - it
	 * sits in exactly the same place, a range in, an object out. PDF writes
	 * it IN FRONT OF a Flate to make a stream survive a text-only channel,
	 * so its whole importance is that it appears in a CHAIN: a decoder
	 * handed the Flate half alone inflates ASCII85 text and fails, which is
	 * how a clean document came to be reported as one the engine could not
	 * finish.
	 *
	 * Output is at most four fifths of input, which is what makes it usable
	 * as an INTERMEDIATE step - see the chain runner. A step whose output
	 * cannot be bounded from its input has nowhere to be put.
	 */
	KUNCOAT_METHOD_ASCII85 = 10,

	/*
	 * The other two transport codings, and see libuncoat/decoders/textcode.h for
	 * why the three belong together.
	 *
	 * ASCIIHEX is bounded by its input like ASCII85, so it can be a middle
	 * step of a chain. RUNLENGTH expands up to 128x and cannot be sized
	 * from its input, so it can only be a last step - the host reports a
	 * chain that asks for more rather than guessing a buffer.
	 *
	 * Both are rare, and that is a reason to have them rather than not:
	 * reaching for an old or unusual coding is how a file gets past a
	 * parser that only implemented the common one.
	 */
	KUNCOAT_METHOD_ASCIIHEX = 11,
	KUNCOAT_METHOD_RUNLENGTH = 12,

	/*
	 * LZW as PDF and TIFF write it - most-significant-bit first, which is
	 * NOT the GIF variant. See libuncoat/decompressors/lzw.h.
	 *
	 * Worth having because it was superseded: a filter nobody expects is a
	 * filter a parser was never taught, and that is a cheap way to put
	 * ordinary content past one.
	 *
	 * Output is unbounded, so it streams and can only be the LAST step of a
	 * chain - like DEFLATE and for the same reason.
	 */
	KUNCOAT_METHOD_LZW = 13,

	/*
	 * bzip2, whole streams of it - see libuncoat/decompressors/bunzip.h.
	 *
	 * A .bz2 file, a zip entry stored with method 12, and the compressed
	 * half of a .tar.bz2 are all this one coding, and none of them could be
	 * looked inside before it existed.
	 *
	 * THE RANGE IS THE WHOLE STREAM, "BZh" AND ALL - unlike DEFLATE, where
	 * a caller passes the coded bytes and keeps the wrapper to itself.
	 * bzip2 has no separable wrapper: the level digit in those four bytes
	 * states the block size, which the decoder needs before it can read
	 * anything, and everything after them is a bit stream that is not byte
	 * aligned. A zip entry stored with method 12 holds a complete stream for
	 * the same reason, so both callers pass the same thing.
	 *
	 * Output is unbounded, so it streams and can only be the LAST step of a
	 * chain - like DEFLATE and LZW, and for the same reason: an
	 * intermediate has to be sized from its input and a block sorted coding
	 * cannot be.
	 */
	KUNCOAT_METHOD_BZIP2 = 14,

	/*
	 * MSZIP, WHICH IS NOT ONE CODING BUT A SEQUENCE OF THEM.
	 *
	 * A cabinet's MSZIP folder is one deflate stream PER BLOCK, each behind
	 * the two bytes "CK", and every block after the first may reference up
	 * to 32KB of the previous block's output. So it is decoded through
	 * kuncoat_decompress_entry rather than kuncoat_decompress: what it needs is the list
	 * of blocks, which resolve_entry answers, and a decoder that can be
	 * seeded, which kuncoat_inflate_seeded is.
	 *
	 * `out_hint` CARRIES TWO NUMBERS for this method: the file's offset
	 * inside the folder's decoded stream in the high 32 bits, its length in
	 * the low 32. A CFFILE has both, a range can hold neither, and putting
	 * them in the entry would be one format's meaning inside the host's
	 * structure.
	 */
	KUNCOAT_METHOD_MSZIP = 15,

	/*
	 * LZX, AND THE WINDOW IS IN THE ID.
	 *
	 * The coding behind a help file's pages and most of a modern cabinet's
	 * content. Its window is not in the stream - a cabinet states it in the
	 * folder's compression type, a help file in its ControlData - so a
	 * decoder handed only the bytes cannot run, and the id carries it the
	 * way KUNCOAT_METHOD_LZMA carries its three parameters.
	 *
	 * Use KUNCOAT_METHOD_LZX(bits) or KUNCOAT_METHOD_LZX_RESET(bits) to build one, with
	 * bits from 15 to 21.
	 *
	 * `out_hint` carries where to start and how much to take: the offset
	 * INSIDE the decoded stream in the high 32 bits, the length in the low
	 * 32. A stream can only be entered at a restart point, so a file part
	 * way in is reached by decoding from that point and dropping what comes
	 * before - which is the caller's arithmetic, not the decoder's.
	 *
	 * TWO IDS, BECAUSE THE PIECES MEAN TWO DIFFERENT THINGS. An entry
	 * coded with LZX is scattered either way, and what resolve_entry hands
	 * back is read differently:
	 *
	 *   KUNCOAT_METHOD_LZX       - the pieces are ONE stream, cut up by something
	 *                       that is not the coding. A cabinet folder is
	 *                       this: the stream runs from the folder's first
	 *                       block to its last and the block headers sit in
	 *                       the middle of it, so the pieces are joined and
	 *                       decoded once.
	 *   KUNCOAT_METHOD_LZX_RESET - each piece is a stream OF ITS OWN, because the
	 *                       container restarts the coding at intervals and
	 *                       says where. A help file is this - see chm.h -
	 *                       and the pieces are decoded one after another
	 *                       with the decoder starting again at each.
	 *
	 * Running a reset container's pieces together decodes the first and
	 * produces refuse from the second, and joining them would do the same;
	 * the two cannot share an id and be told apart by the host.
	 *
	 * ABOVE THE LZMA RANGE, and that is not spare room being used up. LZMA
	 * carries three parameters in its id and runs from 64 to 288, so a base
	 * of 128 - which is what this was - made KUNCOAT_METHOD_LZX(15) and an LZMA
	 * stream with a particular lc/lp/pb THE SAME NUMBER. Nothing caught it
	 * because no parser fills an LZMA chain yet; kuncoat_method_name
	 * already answered "lzma" for every LZX id.
	 */
	KUNCOAT_METHOD_LZX_BASE = 320,
	KUNCOAT_METHOD_LZX_RESET_BASE = 352,

	KUNCOAT_METHOD_NRV2B_8 = 16, KUNCOAT_METHOD_NRV2B_16, KUNCOAT_METHOD_NRV2B_32,
	KUNCOAT_METHOD_NRV2D_8,      KUNCOAT_METHOD_NRV2D_16, KUNCOAT_METHOD_NRV2D_32,
	KUNCOAT_METHOD_NRV2E_8,      KUNCOAT_METHOD_NRV2E_16, KUNCOAT_METHOD_NRV2E_32,

	/*
	 * LZSS WITH BLOCK HUFFMAN - LHA's and ARJ's coding, which is ONE
	 * coding under four sets of constants. See lzhuf.h.
	 *
	 * Four ids and not one with a parameter, because a container names the
	 * variant and does not name a dictionary size: an archive says "-lh5-"
	 * or "method 1", and a module that had to turn that into a width would
	 * be keeping the table this enum already is.
	 *
	 * ARJ's methods 1, 2 and 3 are one id: the number says how hard the
	 * compressor looked, not what a decoder must do. Its method 4 is a
	 * different coding and has none here.
	 *
	 * THE DECODER NEEDS THE OUTPUT LENGTH, unlike every other entry here.
	 * The stream has no end marker at all - it stops when the declared
	 * original size has been produced - so out_hint is not a hint for
	 * these and a caller that does not know it cannot decode at all.
	 */
	KUNCOAT_METHOD_LZHUF_ARJ = 25,   /* ARJ -m1, -m2, -m3 */
	KUNCOAT_METHOD_LZHUF_LH5 = 26,   /* LHA -lh5-: 8KB dictionary */
	KUNCOAT_METHOD_LZHUF_LH6 = 27,   /* LHA -lh6-: 32KB */
	KUNCOAT_METHOD_LZHUF_LH7 = 28,   /* LHA -lh7-: 64KB */

	/*
	 * aPLib, which is how a Themida protected PE carries its loader.
	 *
	 * No parameters, unlike LZMA: the coding has none. The stream states
	 * neither its compressed nor its uncompressed length, so a caller
	 * bounds it with out_cap and checks what came out against whatever its
	 * container declared - see bases/unp/themida_pe.c, where the container
	 * is a section's VirtualSize.
	 */
	KUNCOAT_METHOD_APLIB = 29,

	/*
	 * LZMAT, WHICH IS WHAT MPRESS USED BEFORE IT MOVED TO LZMA.
	 *
	 * A byte oriented LZ77 with a nibble stream running through it. No
	 * parameters - the coding has none - and no declared lengths, so a
	 * caller bounds it with out_cap and checks the result against whatever
	 * its container said. Measured, two of the seven MPRESS files here are
	 * this coding and nothing else in the engine reads it.
	 *
	 * The two that follow are the same stream with MPRESS's call target
	 * conversion undone afterwards, for the same reason the LZMA pair
	 * below carries it: the transform rewrites addresses relative to a
	 * position in the OUTPUT, so it runs once the output is whole, and
	 * the width decides which opcodes were converted.
	 */
	KUNCOAT_METHOD_LZMAT = 30,
	KUNCOAT_METHOD_LZMAT_MPRESS32 = 31,
	KUNCOAT_METHOD_LZMAT_MPRESS64 = 32,

	/*
	 * ASPACK 2.X's OWN CODING - a Huffman coded LZ77, see aspack.h.
	 *
	 * No parameters, and that is measured rather than assumed: the two
	 * tables that steer it are carried in the stub and are the same bytes
	 * in every build this engine recognises. The module checks the stub's
	 * copies before it asks for a decode, so a build that differs is
	 * reported as unsupported instead of decoded into something plausible.
	 *
	 * The stream states no length; the block table in the stub does, and
	 * out_hint is that length and a hard bound.
	 *
	 * KUNCOAT_METHOD_ASPACK_E8E9 is the same coding with ASPack's call/jmp filter
	 * undone afterwards, which only the FIRST block of an image carries.
	 * The filter's marker byte differs per file and rides in the id, the
	 * way KUNCOAT_METHOD_LZMA carries lc/lp/pb and for the same reason - a
	 * parameter meaningless for every other coding is worse than an id
	 * that says what it is. 256 ids, built with KUNCOAT_METHOD_ASPACK_MARK.
	 *
	 * Placed above KUNCOAT_METHOD_LZMA_MPRESS64's 640..864 rather than in the gap
	 * below it, for the reason KUNCOAT_METHOD_LZX_RESET_BASE's note gives: an id
	 * range that overlaps another is a bug nothing catches until two
	 * codings answer to one number.
	 */
	KUNCOAT_METHOD_ASPACK = 33,

	/*
	 * LZMA carries three parameters, so the id carries them.
	 *
	 * lc, lp and pb decide the shape of the probability model and there is no
	 * default that works - a stream decoded with the wrong three produces
	 * plausible bytes that are not the file. They ride in the method id rather
	 * than in a fourth argument because every other coding needs no parameters
	 * and a parameter that is meaningless for eight of nine methods is worse
	 * than an id that says what it is.
	 *
	 * Use KUNCOAT_METHOD_LZMA_PROPS to build one. The packing is the specification's
	 * own: lc + 9*lp + 45*pb, which fits 0..224 above the base.
	 */
	KUNCOAT_METHOD_LZMA = 64,

	/*
	 * LZMA WITH MPRESS'S CALL TARGET CONVERSION UNDONE AFTERWARDS.
	 *
	 * The same arrangement KUNCOAT_METHOD_LZMA2_BCJ_X86 uses and for the same
	 * reason: the transform rewrites addresses that are relative to a
	 * position in the OUTPUT, so it can only run once the whole output is
	 * in hand, and the host is what has it. A module names the coding and
	 * the filter together because they are not separable - a caller that
	 * could ask for one without the other would be able to ask for the
	 * wrong pair.
	 *
	 * TWO BASES, NOT ONE WITH A FLAG, BECAUSE THE FILTERS DIFFER. MPRESS's
	 * 32 bit stub converts only E8 and E9; its 64 bit stub also converts
	 * FF15/FF17 and 8D05, which are rip-relative and do not exist on i386.
	 * Undoing the wide rule on a 32 bit image rewrites four bytes after
	 * every 0x8D that the packer left alone, so the pair is chosen by the
	 * image's width and the id has to carry it.
	 *
	 * Each base carries lc + 9*lp + 45*pb above it, exactly as
	 * KUNCOAT_METHOD_LZMA does - so each occupies 224, and 384..608 and 640..864
	 * are what they take. Above KUNCOAT_METHOD_LZX_RESET_BASE's 32 for the reason
	 * the note there gives: an id range that overlaps another is a bug
	 * nothing catches until two codings answer to one number.
	 */
	KUNCOAT_METHOD_LZMA_MPRESS32 = 384,
	KUNCOAT_METHOD_LZMA_MPRESS64 = 640,

	/* See KUNCOAT_METHOD_ASPACK. 896..1151, one id per marker byte. */
	KUNCOAT_METHOD_ASPACK_E8E9 = 896
};

/* ASPack's call/jmp coding with `mark` as the filter's marker byte. */
#define KUNCOAT_METHOD_ASPACK_MARK(mark)                                           \
	((uint32_t)KUNCOAT_METHOD_ASPACK_E8E9 + ((uint32_t)(mark) & 0xffu))

/*
 * Build one. `bits` is the image's width, 32 or 64, and nothing else is
 * defined - the host refuses an id it cannot place, which is what a wrong
 * width would produce.
 */
#define KUNCOAT_METHOD_LZMA_MPRESS_PROPS(lc, lp, pb, bits)                         \
	((uint32_t)((bits) == 64u ? KUNCOAT_METHOD_LZMA_MPRESS64                   \
				  : KUNCOAT_METHOD_LZMA_MPRESS32) +                \
	 (uint32_t)(lc) + 9u * (uint32_t)(lp) + 45u * (uint32_t)(pb))

#define KUNCOAT_METHOD_LZMA_PROPS(lc, lp, pb)                                      \
	((uint32_t)KUNCOAT_METHOD_LZMA + (uint32_t)(lc) + 9u * (uint32_t)(lp) +    \
	 45u * (uint32_t)(pb))

/* The LZX window, in the id - see KUNCOAT_METHOD_LZX_BASE. `bits` is 15 to 21. */
#define KUNCOAT_METHOD_LZX(bits)  ((uint32_t)KUNCOAT_METHOD_LZX_BASE + (uint32_t)(bits))
#define KUNCOAT_METHOD_LZX_RESET(bits) \
	((uint32_t)KUNCOAT_METHOD_LZX_RESET_BASE + (uint32_t)(bits))

/* Either shape, which is what a host asks when it only wants to know that the
 * coding is LZX - a name, a listing, a bound on the window. */
#define KUNCOAT_METHOD_IS_LZX(m)                                                   \
	(((m) > (uint32_t)KUNCOAT_METHOD_LZX_BASE &&                               \
	  (m) <= (uint32_t)KUNCOAT_METHOD_LZX_BASE + 21u) ||                       \
	 ((m) > (uint32_t)KUNCOAT_METHOD_LZX_RESET_BASE &&                         \
	  (m) <= (uint32_t)KUNCOAT_METHOD_LZX_RESET_BASE + 21u))

/*
 * What a coding IS, as a word.
 *
 * Here for the reason kof_entry_kind_name is here: a host that shows an entry
 * has to show its chain, and the alternative is each host inventing a
 * shorthand. One did - the viewer printed a bare "z" for "there is a coding"
 * - and a single letter with no legend anywhere is not a label, it is a thing
 * the reader has to come and ask about.
 *
 * The LZMA ids carry their parameters, so they are a range rather than a
 * value and are named by the range. The NRV2 variants differ only in bit
 * width, which is not worth a column, so they are named by family.
 */
static inline const char *kuncoat_method_name(uint32_t m)
{
	if (KUNCOAT_METHOD_IS_LZX(m))
		return "lzx";
	if (m >= KUNCOAT_METHOD_LZMA && m <= KUNCOAT_METHOD_LZMA + 224u)
		return "lzma";
	if ((m >= KUNCOAT_METHOD_LZMA_MPRESS32 && m <= KUNCOAT_METHOD_LZMA_MPRESS32 + 224u) ||
	    (m >= KUNCOAT_METHOD_LZMA_MPRESS64 && m <= KUNCOAT_METHOD_LZMA_MPRESS64 + 224u))
		return "lzma+mpress";
	if (m >= KUNCOAT_METHOD_ASPACK_E8E9 && m <= KUNCOAT_METHOD_ASPACK_E8E9 + 0xffu)
		return "aspack+e8e9";
	if (m >= KUNCOAT_METHOD_NRV2B_8 && m <= KUNCOAT_METHOD_NRV2B_32)
		return "nrv2b";
	if (m >= KUNCOAT_METHOD_NRV2D_8 && m <= KUNCOAT_METHOD_NRV2D_32)
		return "nrv2d";
	if (m >= KUNCOAT_METHOD_NRV2E_8 && m <= KUNCOAT_METHOD_NRV2E_32)
		return "nrv2e";
	switch (m) {
	case 0:                     return "";        /* nothing to undo */
	case KUNCOAT_METHOD_DEFLATE:       return "deflate";
	case KUNCOAT_METHOD_ZLIB:          return "zlib";
	case KUNCOAT_METHOD_ASCII85:       return "ascii85";
	case KUNCOAT_METHOD_ASCIIHEX:      return "asciihex";
	case KUNCOAT_METHOD_RUNLENGTH:     return "runlength";
	case KUNCOAT_METHOD_LZW:           return "lzw";
	case KUNCOAT_METHOD_OVBA:          return "ovba";
	case KUNCOAT_METHOD_LZMA2:         return "lzma2";
	case KUNCOAT_METHOD_LZMA2_BCJ_X86: return "lzma2+bcj";
	case KUNCOAT_METHOD_HEXTEXT:       return "hex";
	case KUNCOAT_METHOD_RAR3:          return "rar3";
	case KUNCOAT_METHOD_RAR5:          return "rar5";
	case KUNCOAT_METHOD_BCJ2:          return "bcj2";
	case KUNCOAT_METHOD_APLIB:         return "aplib";
	case KUNCOAT_METHOD_ASPACK:        return "aspack";
	case KUNCOAT_METHOD_LZMAT:         return "lzmat";
	case KUNCOAT_METHOD_LZMAT_MPRESS32:
	case KUNCOAT_METHOD_LZMAT_MPRESS64: return "lzmat+cto";
	case KUNCOAT_METHOD_LZHUF_ARJ:     return "arj";
	case KUNCOAT_METHOD_LZHUF_LH5:     return "lh5";
	case KUNCOAT_METHOD_LZHUF_LH6:     return "lh6";
	case KUNCOAT_METHOD_LZHUF_LH7:     return "lh7";
	default:                    return "?";
	}
}

#endif /* KUNCOAT_METHOD_H */
