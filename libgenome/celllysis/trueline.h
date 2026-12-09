/*
 * trueline.h - which bytes of an object belong to the STATIC LIBRARY, and not to
 * whoever wrote the program.
 *
 * WHY THE ENGINE NEEDS THIS AT ALL, and not just the similarity matcher: two
 * unrelated statically linked binaries share their libc, and that shared half
 * is most of the file. Measured here, two CLEAN binaries reach a median
 * string-set Jaccard of 0.25 and a 90th percentile of 0.99 purely through what
 * the linker pulled in - nothing either author wrote. Any matcher that hashes
 * those bytes is measuring the toolchain and calling it identity.
 *
 * So the library is not a nuisance to be thresholded away. It is a REGION THAT
 * WAS NEVER THE AUTHOR'S, and the honest thing is to stop hashing it.
 *
 * MARKERS, AND NOTHING ELSE. A symbol tier would be exact where symbols
 * survive, and it is not here because it has not been measured: the numbers
 * this is built on came from the marker span alone, and a
 * second source of spans would make them numbers about something else. The
 * measured coverage of this tier is in the note beside the marker table.
 *
 * DELIBERATELY BIASED TOWARDS CUTTING TOO MUCH. The two ways to be wrong are
 * not worth the same: subtracting a little user code loses a detection, while
 * leaving library code in admits a false positive on every binary that links
 * the same libc. The first fails quietly and the second fails loudly.
 */

#ifndef KGENOME_TRUELINE_H
#define KGENOME_TRUELINE_H

#include <stdint.h>
#include <range.h>   /* struct kof_range - core */
#include <kofcore.h>

struct kgenome_elf_tables;   /* the object's symbol records, genotype/image/elf_image.h */

struct kgenome_elf_info;

/*
 * The most spans one object can yield, per tier.
 *
 * SIXTEEN IS THE MARKER TIER'S NUMBER - one per loadable segment, since that
 * span runs from a segment's first marker to its last - and it is not the
 * symbol tier's. That one produces a range per library FUNC or OBJECT, which is
 * over a thousand before they are merged, and a list that fills silently drops
 * the rest: measured on a 3.2MB static build, a cap of 16 cut 3.9KB of library
 * code where the symbols named half a megabyte of it, and a cap of 512 reached
 * half.
 *
 * TWO TYPES AND NOT ONE BIG ONE, so a caller that only ever wants the marker
 * span - the block builder - is not made to carry 32KB of array it cannot fill.
 */
#define KGENOME_TRUE_MAX_SPANS     16u
#define KGENOME_TRUE_MAX_SPANS_ALL 2048u

struct kgenome_true_result {
	struct kof_range span[KGENOME_TRUE_MAX_SPANS];
	uint32_t n;
};

struct kgenome_true_all {
	struct kof_range span[KGENOME_TRUE_MAX_SPANS_ALL];
	uint32_t n;
	/*
	 * 1 WHEN span[0..n) IS SORTED BY OFFSET WITH THE ENDS NON-DECREASING - what
	 * kof_rl_normalise leaves, and every producer below ends in it. The question
	 * kgenome_true_touches is asked once per RECORD of a symbol block (531 717
	 * times over 234 dynamic ELF, 22 500 instructions each, 19 % of the whole
	 * scan) and a sorted list answers it by a binary search. A list a caller
	 * filled by hand leaves this 0 and is read the long way, which is the same
	 * answer. Appended: no field above moved.
	 */
	uint8_t  sorted;
	/*
	 * 1 WHEN THE SPANS ARE NOT THE WHOLE CUT (PIPE-37/38, 2026-12-06): a list filled (the marker tier's
	 * KGENOME_TRUE_MAX_SPANS, the symbol tier's KGENOME_TRUE_MAX_SPANS_ALL) or the author extents that guard the
	 * gaps were not whole, so no gap was closed. Library bytes are then left in, never author bytes cut; the
	 * engine reports it as a limit (scan_routine_elf: oc_scan_limit). Appended: it sits in the padding after `sorted`.
	 */
	uint8_t  truncated;
};

/*
 * Find the library spans of an ELF. Offsets are FILE offsets, so a caller can
 * subtract them from a resolved range without translating anything.
 *
 * Never fails: an object it cannot read yields n = 0, which a caller must treat
 * as "cut nothing" and not as "there is nothing to cut". That difference is
 * real and common - measured over 514 IoT-botnet ELFs, 86% yielded no span at
 * all, because a stripped static uclibc build carries none of the text this
 * recognises.
 */
void kgenome_true_find(kof_buf file, const struct kgenome_elf_info *e,
		  struct kgenome_true_result *out);

/*
 * The same, plus the symbol tier: every byte the file's own symbols attribute
 * to the implementation, exactly, in whatever region it lies.
 *
 * TWO ENTRY POINTS AND NOT A COMPLETER kgenome_true_find, WHICH IS A MEASUREMENT
 * DECISION RATHER THAN A TASTE ONE.
 *
 * The similarity matcher was calibrated against the marker span - the note at
 * the top of this file says so - and the thresholds it carries are numbers about
 * THAT set of bytes. Switching it to a wider cut does not improve it, it makes
 * its numbers about something else: measured when
 * kgenome_true_find itself was widened, a malware corpus moved 57 files from
 * infected to suspected, because the blocks those verdicts rest on no longer
 * covered the same bytes.
 *
 * So the wider cut goes where it was asked for and where nothing is calibrated
 * against it - the normalised view, whose whole purpose is to be the object's
 * own content and nobody else's. Moving the other two across is a
 * re-measurement, not an edit.
 */
void kgenome_true_find_all(kof_buf file, const struct kgenome_elf_info *e, const struct kgenome_elf_tables *tabs,
		      struct kgenome_true_all *out);

/*
 * THE CHOICE BETWEEN THE TWO ABOVE, MADE ONCE.
 *
 * Which tier is right is a property of the OBJECT and not of the caller: the
 * marker span runs from a segment's first library string to its last, which is
 * one run in a static build and, in a dynamic one, a seven-megabyte "library"
 * across a program's own code - the failure kgenome_true_find_syms exists for. So
 * the test is PT_INTERP and the answer follows from it.
 *
 * It was written out three times - the scanner, the viewer and the draft
 * builder each had their own copy of the same loop over the same segment type -
 * which is three places for a fourth tier, or a fix to the test, to be applied
 * twice and forgotten once. Callers that want the object's library spans ask
 * here; the two entry points above remain for a caller that has already decided,
 * which is what the reference generator and the tests are.
 */
void kgenome_true_find_object(kof_buf file, const struct kgenome_elf_info *e, const struct kgenome_elf_tables *tabs,
			 struct kgenome_true_all *out);

/*
 * Whether the [va, va+size) a SYMBOL covers falls in what was found.
 *
 * For a caller holding symbols rather than file offsets, so that translating an
 * address through the segments happens in one place and cannot drift from the
 * translation the spans themselves were built with. What the segments cannot
 * place is not the library's - see the note on the definition.
 */
/*
 * Does [off, off+len) touch any span - ANY overlap, not a majority: a piece of
 * the library is still something every binary built against it can produce.
 * File offsets; the one test, shared by the address form below and by whoever
 * holds offsets already.
 */
int kgenome_true_touches(const struct kgenome_true_all *lib, uint64_t off, uint64_t len);

int kgenome_true_has_addr(const struct kgenome_elf_info *e,
		     const struct kgenome_true_all *lib, uint64_t va, uint64_t size);

#endif /* KGENOME_TRUELINE_H */
