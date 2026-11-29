/*
 * kofstats.h - what a scan cost and what it met: struct kof_stats, the counters kscan_stats hands back.
 *
 * A part of <koftypes.h>, which includes it: a host still includes koftypes.h (or kofeng.h) and nothing
 * else. Split from kofresult.h by purpose (2026-11-23: that header was at its 1000-line ceiling and the
 * counters are a job of their own); nothing in the struct moved.
 */

#ifndef KOFSTATS_H
#define KOFSTATS_H

#include <stdint.h>

/*
 * What a scan cost. Exposed because the design rests on a module being cheap for the
 * objects it does not detect, and a number nobody can read is a number nobody keeps
 * honest.
 *
 * `ran` against `considered` is how much the preconditions removed; `bytes_searched`
 * against `object_bytes` is how many times over the content was read.
 */
struct kof_stats {
	uint64_t objects, object_bytes;

	/* Objects the walk reached but could not read. Counted, because the walk is the
	 * engine's now: without this the caller has no way to learn that a file was
	 * skipped, and a scan that silently omits what it could not open reads as a
	 * scan that found nothing there. */
	uint64_t unreadable;

	/*
	 * Files the walk did not open because the caller said it already had an
	 * answer - see cache_seen. Counted for the same reason `unreadable` is:
	 * a scan that quietly visits a tenth of what it was pointed at reads as
	 * a scan of a tree that has nothing in it.
	 */
	uint64_t cached;

	uint64_t considered, ran;
	uint64_t by_target, by_size, by_arch, by_subtype, by_region;

	uint64_t gram_bytes;             /* cost of building presence sets */
	uint64_t gram_answers;           /* searches answered without scanning */

	/*
	 * WHAT THE BATCHED SWEEP DID, AND WHAT IT COST.
	 *
	 * `multi_bytes` against `bytes_searched` is the whole claim this engine
	 * makes about its own scaling: the first is what a region cost read once
	 * for all of its markers, the second is what was left to read one marker
	 * at a time. A build where the second grows with the database and the
	 * first does not is a build where the sweep stopped working, and there is
	 * no other way to see that from outside.
	 *
	 * `multi_degraded` is the sweeps that could NOT finish: the object reached its read bound
	 * (a hostile file makes every position a candidate), a read of the pack failed or came
	 * back short (a truncated pack), a slice of the table failed its checksum, or the table of
	 * what was found was full. Each is reported here and the region is then answered by the
	 * per-marker path, which is exact - so a nonzero count is time lost, never a detection.
	 * `multi_reads` is the reads of the pack those sweeps made: the table's records and the
	 * markers' bytes, which stay in the pack and are read as a candidate needs them.
	 */
	uint64_t multi_passes;           /* regions read once for all their markers */
	uint64_t multi_degraded;         /* sweeps that did not finish (see above) */
	uint64_t multi_reads;            /* reads of the pack made by sweeps */
	uint64_t multi_bytes;            /* bytes those passes walked */
	uint64_t multi_answers;            /* answers written without a search */

	uint64_t searches, bytes_searched;

	/*
	 * The most produced data alive at once, over the whole scan.
	 *
	 * The one number that says whether the memory ceiling actually held. Peak
	 * rather than current, because the interesting question about a bomb is not
	 * where it ended up but how high it got, and reported rather than merely
	 * enforced: a limit nothing can observe is a limit nobody can show works.
	 */
	uint64_t peak_resident;

	/*
	 * HOW A BUFFERED DECODE GOT ITS OUTPUT BUFFER.
	 *
	 * A coding whose whole output must stay addressable while it decodes -
	 * LZMA, NRV2, aPLib, ASPack - needs a flat buffer the size of what it
	 * produces. When the caller is filling a DECLARED IMAGE the sink
	 * already is one, and the decode writes straight into it;
	 * `decode_inplace` counts those. Otherwise a scratch buffer is taken
	 * and copied across afterwards, and `decode_scratch` counts those.
	 *
	 * Published because the difference is a whole extra copy of the output
	 * and it is invisible from outside: measured on a VMProtect-under-
	 * MPRESS sample, the scratch path peaked at 15.31 MB where the objects
	 * alone are 10.21. A caller watching these can see which path its
	 * workload takes without reading the engine.
	 */
	uint64_t decode_inplace;
	uint64_t decode_scratch;

	/*
	 * How many times an ask for the emulator was honoured.
	 *
	 * Reported because it is a cost a FILE's contents can choose - a diagnose
	 * asks on what it finds, and interpreting is the most expensive thing
	 * this engine does. There is a ceiling on it; this is how a reader sees
	 * how close a scan came to it. See KOF_ENG_USE_EMU in kofmod/kofmodemu.h.
	 */
	uint64_t heur_emu;

	/*
	 * HOW MANY OBJECTS A BOUND CUT, AND SAID SO.
	 *
	 * A bound that exists to stop a hostile object (a table of a parser, the
	 * rounds of a decode, a pending list) may cut a real one short. It never does
	 * so quietly: the object it cut is marked KOF_BROKEN_LIMIT (unless an earlier
	 * reason is there) and this counts the object, so a scan of a tree can tell a
	 * clean answer from one that was bounded. Zero is the normal value.
	 */
	uint64_t limit_hits;

	/*
	 * THE SIMILARITY MATCHER'S WORK, and whether its bound cut any.
	 * `mutation_visits` is the entries of shared block lists this scanner walked,
	 * `mutation_trunc_objects` the objects on which the per-object visit budget
	 * refused a walk (their block counts are lower bounds; zero is normal).
	 */
	uint64_t mutation_visits;
	uint64_t mutation_trunc_objects;
	/*
	 * APPENDED FIELDS (memory work; struct kof_stats is read through a pointer
	 * the engine owns, so a host built against the older header never reads
	 * past the old end).
	 *
	 * `trace_capped`: objects whose decode trace was refused room - by the cap that
	 * follows the caller's allowance (a quarter of max_resident_bytes, at most
	 * 32 MiB) or by the ledger. The trace is a cache; the code is decoded again and
	 * the answer is the same, so this is a cost report and never an incompleteness.
	 * `peak_norm`: the most the normaliser's working buffers held at once.
	 * `scan_trims`: calls of kscan_trim that found something to give back.
	 */
	uint64_t trace_capped;
	uint64_t peak_norm;
	uint64_t scan_trims;
	/*
	 * A produced object that could not be spilled to a file, said by reason. Each counts an
	 * event where the engine fell back to memory under the ceiling (or refused the object):
	 * `spill_unavailable` no directory a file can be made in, `spill_small` too little
	 * free space, `spill_full` a write failed mid-object (the object is dropped, not
	 * cut), `spill_ram` the default directory is a RAM filesystem so the object stayed in
	 * heap, `spill_ceiling` the memory ceiling was reached while the file was not an option
	 * (the object is refused and marked KOF_BROKEN_LIMIT, limit_hits moves).
	 */
	uint64_t spill_unavailable, spill_small, spill_full, spill_ram, spill_ceiling;
	/* Assembled images the emulator run handed to the child instead of copying into it. */
	uint64_t emu_adopted;
	/* APPENDED: container members whose NAME was longer than the container's format
	 * allows (see oc_name_limit in scanners/objctx_child.c for the limit of each and its
	 * standard). Such a member is opened without a name, its object is reported
	 * KOF_BROKEN_DAMAGED and this counts it; zero is the normal value. */
	uint64_t names_invalid;
	/* A FORCED RUN (routine v2, objctx_emu_rebuild.c): its child - its bytes, the bytes written into it (copies
	 * per byte = copied / bytes), FILE children, bytes no region could place (findings), declared bytes dropped
	 * (stack, host pages). */
	uint64_t emu_rebuild_bytes, emu_rebuild_copied, emu_rebuild_files, emu_rebuild_unknown, emu_decl_dropped;
	/*
	 * APPENDED (similarity index in the pack): `mutation_io_objects` is the objects on
	 * which the matcher could not read all it needed from the pack's index file - the
	 * object's read allowance ran out (KOF_MTN_S_IO_BUDGET), a read failed because the
	 * file is shorter than it was (KOF_MTN_S_IO_ERROR), or a 64 KiB slice did not match its
	 * checksum (KOF_MTN_S_SLICE_CRC). Their block counts are lower bounds; zero is normal.
	 * `mutation_io_bytes` is what this scanner has read from that file.
	 */
	uint64_t mutation_io_objects;
	uint64_t mutation_io_bytes;
	/*
	 * APPENDED (tree-wide interpreter allowance, kof_scan_option.max_emu_insn):
	 * `emu_insn` is the instructions the interpreter executed for the trees this scanner
	 * has scanned (unpack runs, heuristic runs, the diagnose scan's emulations);
	 * `emu_budget_denied` is the objects whose run or emulating route was refused or cut
	 * because their tree had spent its allowance. Those objects read KOF_BROKEN_LIMIT and
	 * are in limit_hits as well. Zero is the normal value of the second.
	 */
	uint64_t emu_insn;
	uint64_t emu_budget_denied;
	/* APPENDED: objects whose own analysis was cut by its budget while a child they
	 * opened into carries the evidence - not broken, counted here and in
	 * kof_result.analysis_moot (scanners/scan_verdict.c, sx_verdict_make). */
	uint64_t analysis_moot;
	/* APPENDED: the engine's check, per top-level file, of a host that registered
	 * on_event_detected: `verdicts_counted` files had a verdict (a roll-up counts
	 * them), `verdicts_delivered` of those were given a verdict event, and
	 * `verdict_lost` is the difference. Zero is the only correct value; a nonzero
	 * one is a defect of the engine and kofscanner prints it as an error. */
	uint64_t verdicts_counted, verdicts_delivered, verdict_lost;
	/*
	 * APPENDED (audit_mem, work-once counters; they exist in every build, the [mem]/[work] traces only in DEBUG=1). Each counts how many times this scanner
	 * BUILT a product, so a test divides by `objects`: the similarity feed of an object (`work_feeds`, at most one an object), a diagnose form's expression
	 * (`work_form_asks`, at most one a form and object), a matcher of a form (`work_form_matchers`, at most one a matcher, form and object), the verdict's
	 * diseases and diagnoses (`work_verdicts`, one an object that reaches the verdict stage) and the catalog verdict (`work_catalogs`, at most one an object).
	 */
	uint64_t work_feeds, work_form_asks, work_form_matchers, work_verdicts, work_catalogs;
	/*
	 * APPENDED (prototype 2026-10-30; again since 2026-11-15, CFG signing disabled by the owner, function units carry no similarity signature -
	 * kgenome_mutation_signature): the objects on which the feed
	 * met at least one function unit and did not sketch it (KOF_MTN_S_FUNC_UNSIGNED). A block cut from a function scores 0 there; the objects are
	 * counted, not lost. Zero means the objects had no function unit or no pack had a block. Not an error.
	 */
	uint64_t mutation_unsigned_objects;
	/*
	 * APPENDED (phase A3a, FP-18): the objects on which the cut of a function region did not offer a function of the table as a unit - it lies outside the code region, or the
	 * library's span touches it (KOF_MTN_S_FUNC_DROPPED). The units that are signed do not change; this says that some function was not looked at, and the object carries
	 * the library's code. Zero: every function of the table was offered (or the object had no function region).
	 */
	uint64_t mutation_dropped_objects;
	uint64_t emu_no_start;  /* APPENDED 2026-11-23: emulate gate shape fired, no start point (kgenome_*_info.starts empty): route n/a */
	/* APPENDED 2026-11-23: children refused because nothing declared their level (an engine defect, said, never silent), and
	 * productions that met an earlier one of the same member, place or layer (one content survives: oc_kid_replaces). */
	uint64_t child_undeclared, child_reused;
};

#endif /* KOFSTATS_H */
