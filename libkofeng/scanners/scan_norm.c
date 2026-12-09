/*
 * scan_norm.c - the NORMALISE stage: render an object as a view of itself with
 * what does not vary removed, and offer it as a child.
 *
 * Runs last in the object's steps, and only when nothing was opened: a view of a
 * wrapper is a view of noise. Gate, regions, keep map, text transform, library cut,
 * symbol view and publish are the sub-steps, in that order.
 *
 * A big-endian ELF's view is also its canonical form, in little-endian order - see
 * scan_norm_endian.c. It is decided before the gate (so a refusal can be reported
 * against it), swaps UTF-16BE text before the decode passes, and swaps the
 * instruction words and the tables once the kept bytes are back.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "scan_norm_endian.h"
#include "../kofcore/kofcmp.h"
#include "../kofcore/tabgrow.h"
#include "../detectors/linkage/kofdiag.h"
#include "../kofcore/kofmod/kofsym.h"
#include "../kofcore/kofmod/elf.h"
#include "../kofcore/kofmod/pe.h"
#include "../kofcore/kofplatform.h"
#include "../analyzers/normalize/executables.h"
#include "../analyzers/genome_obj.h"
#include "../kofcore/kofdebug.h"
#include <genotype/image/offmap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


/*
 * What one normalisation holds between its steps. The two big buffers, the
 * keep and drop bitmaps, the region tables of the parent and of the view, and the
 * sorted boundary marks all live from the first allocation to the hand-over, and
 * every step reads what the one before it left, so they travel together.
 */
struct norm_work {
	struct kof_scanner *sc;
	/* What the working buffers hold, charged to the scan's ledger as they are taken
	 * and given back as they are freed - see norm_alloc. `charged` is the sum. */
	uint64_t sz_out, sz_bits, charged;
	int adopted;            /* the sink owns `out` now: it is not freed here */
	uint8_t *out, *tmp, *keep, *drop;
	const struct kgenome_true_all *lib;
	uint64_t n;
	int changed;
	/* The regions of the parent (rgn0, kept) and of the view (rgn, rewritten into the view's
	 * coordinates): one allocation of what the parent HAS plus the two the library may add.
	 * They were two arrays of sixteen and a PE with more disjoint code extents lost the
	 * later ones from the view (norm_defect_engine N3). */
	struct kof_src_region *rgn;
	struct kof_src_region *rgn0;
	/*
	 * THE BOUNDARY TABLE: every parent offset the view's description names, and
	 * where the collapse put each. `mk` is what the collapse is asked to report
	 * (sorted, no duplicates), `mk_to` what it answered. Regions, the image
	 * description and the entry all go through it, so they cannot disagree about
	 * where a byte went.
	 */
	uint64_t *mk, *mk_to;
	uint32_t n_mark, cap_mark;
	/* A table of the boundary work could not be allocated: the view's places are not all
	 * carried through the collapse, and norm_declare says so on the object. */
	int cut;
	/* The parent's description carried through the collapse and PACKED (the routine's norm_img): handed to the child, which takes it; `img` is NULL for a
	 * parent with none, and after the child has it. */
	uint8_t *img;
	uint32_t img_len;
	uint64_t entry_off;
	uint32_t nr, n_rgn0, fired;
	/* The canonical byte order of a big-endian object - scan_norm_endian.c. */
	struct sx_endian en;
	/*
	 * THE UNITS OF THE PARENT'S BLOCK CUT THAT THE DECODE OR THE NARROWING REWROTE - the
	 * author's, and not a function - which the view keeps whole. Parent offsets from the walk
	 * (norm_walk) until norm_view_describe carries them through the boundary table, and the
	 * view's own after.
	 */
	struct kof_range *fixed;
	uint32_t n_fixed, cap_fixed;
};

/*
 * Is this object one that gets a view at all. Decided from the object, its
 * format, its size and what the rest of the scan already knows - nothing is
 * allocated and nothing is produced.
 */
static int norm_wanted(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
		       kof_buf buf)
{
	/*
	 * PE AND ELF ONLY, AND ONLY WHAT WAS NOT ITSELF PRODUCED.
	 *
	 * Other formats have their own openers - an archive yields its entries,
	 * a document its streams - and normalising those would be a second
	 * answer to a question already answered.
	 *
	 * A VIEW IS NOT NORMALISED AGAIN, AND IT IS STOPPED HERE RATHER THAN
	 * BY ARITHMETIC.
	 *
	 * This used to say that nothing had to stop it because the transform is
	 * idempotent - no zero run survives eight long, no UTF-16 run survives
	 * at all - so a second pass would change nothing and produce no child.
	 * That reasoning was true of the transform and false of the OBJECT.
	 *
	 * Collapsing a zero run MOVES the bytes after it. Two stretches that
	 * were far apart end up adjacent, and a run of hex characters long
	 * enough to decode can exist in the view that existed nowhere in the
	 * parent. The decode then reports a change, a view of the view is made,
	 * and its own collapse creates the next one: measured on a 4.5 MB
	 * miner, norm//norm//norm to the depth budget, every level carrying the
	 * same detection.
	 *
	 * THE OBJECT SAYS SO ITSELF - see kof_src_kind_of - rather than
	 * being recognised by a side effect. This was "has a declared region
	 * table", which every view has EXCEPT one made from an object whose
	 * regions could not be resolved, and that exception was a real one.
	 *
	 * ONE TEST FOR BOTH NORMALISERS. The script pass in objctx.c marks the form it
	 * makes with this same kind, so a view of a view of either is refused here: they were
	 * once blind to each other (a shell script came back with four views, each a walk
	 * over bytes already in the tree), and a second, identical test used to follow.
	 */
	if (kof_src_level_of(sc->cur.src) == KOF_LEVEL_NORMALIZE)
		return 0;
	/*
	 * AND NOT WHEN NOTHING CAN READ IT. A view exists for what reads it: a detector module, a
	 * diagnose, the similarity blocks. A pack with none of them (the bare pack of a measurement,
	 * a host that loaded only unpackers) gets no view from a pass that is 66% of the Ir of the
	 * binary corpus then (callgrind, 50 files of corp300: kof_scan_mutation_units alone 38.6%, and
	 * 286 of the 300 files end "No module targets this format" after that work: BE-4). A shipped
	 * pack has all three, and for it nothing changes.
	 */
	/*
	 * A CALLER THAT LOOKS AT THE OBJECTS (kof_scan_option.reader; kscan_explain sets it) IS A READER: kofviewer lists the view in the tree, shows its hex and cuts its blocks, and a
	 * signature's first author has no pack that reads anything yet. Without this the bare pack that
	 * BE-4 made cheap also made the viewer blind to the view (tui-test: //0:norm absent). A scan that
	 * did not ask - kofscanner, a host - keeps the saving.
	 */
	if (!sc->eng || (!sc->eng->n_mods && !sc->eng->n_diag && !sx_mutation_loaded(sc) && !sc->obj.diag.all && !sc->obj.reader))
		return 0;
	/*
	 * AND NOT A SCRIPT, BECAUSE A SCRIPT HAS ITS OWN NORMALISER.
	 *
	 * This was widened to KOF_FMT_SCRIPT so that a shell or php file got
	 * its base64 and hex spans decoded, which was the right thing to want
	 * and the wrong place to get it: c_script_unpack already produces a
	 * normalised view of every script, so the object then had TWO - a
	 * `:norm` with the decode and no reformatting, and a `.NORMALIZED`
	 * with the reformatting and no decode. Neither was the object said
	 * plainly and the tree carried both.
	 *
	 * One object, one normaliser, chosen by format. The decode moved to
	 * where the script's own pass ends - see kof_exe_decode's call in
	 * c_script_unpack - so the single view now carries both halves.
	 */
	if (!ctx || !sx_routine_of(ctx->format))
		return 0;
	if (buf.n < NORM_MIN_OBJ)
		return 0;

	/*
	 * AND NOT AN OBJECT TOO LARGE TO HOLD TWICE, WHICH IS ASKED HERE AND
	 * NOT AT THE END.
	 *
	 * The two working buffers below are the OBJECT'S size each - the
	 * transform reads one and writes the other - and neither is charged to
	 * the resident budget, because the sink only charges the view when it
	 * is handed over and that is after all the work. The test at the end of
	 * this function asks about the VIEW, which by then has already cost
	 * twice the input to produce.
	 *
	 * Measured, and this is why it is here: an 800 MB ELF - a real binary
	 * with zeros appended - took the scanner to 1.6 GB of peak RSS to build
	 * a view that the ceiling at the end then refused. The file is mapped,
	 * so its size is not the scanner's to choose; what the scanner chooses
	 * is whether to copy it, and it cannot afford to copy this one twice.
	 *
	 * HALF THE HEADROOM, in the same terms the rest of the engine uses,
	 * rather than a number of its own: resident_max is the ceiling the
	 * caller set and two buffers is what this costs. An object over that is
	 * left unnormalised - it is still parsed, still scanned, still carved.
	 */
	/* (The question of whether twice the object fits is asked in norm_emit_work, after
	 * the probes: an object that could not have had a view anyway is not a loss.) */
	/*
	 * AND NOT AN OBJECT WHOSE CODE IS STILL COMPRESSED.
	 *
	 * The loop in analyze_object already stops this step when the unpack
	 * step PRODUCED something, and says why: "normalising a compressed or
	 * encrypted blob finds no zero runs and no text, because there is none
	 * to find until it has been opened". That reasoning is about the BYTES
	 * and the guard is about the outcome, so it misses the case where the
	 * bytes are exactly that and nothing opened them - a packer no module
	 * here handles. Then the object is compressed, nothing said so, and the
	 * two full-size buffers below get built over it to find the nothing the
	 * comment predicts.
	 *
	 * Measured on an MPRESS packed PE before a module for it existed: 2.7 MB
	 * of LZMA stream, normalised to no effect, at two copies of the object.
	 *
	 * THE SAME 7.5 BITS PER BYTE THE EMULATOR'S GATE USES, and for the same
	 * reason it uses it - see DENSE_EIGHTHS in emu_unpack_gate.c, where over 2678
	 * clean PEs the executable sections fall almost entirely between 6.0 and
	 * 7.0 bits and exactly one file clears 7.5. Compiled code is not this
	 * dense, and the transform has nothing to do to bytes that are.
	 *
	 * CODE AND NOT THE WHOLE OBJECT. A program with a compressed resource
	 * or an appended archive is still a program, and its code is still
	 * worth rendering; what is being asked is whether the EXECUTABLE bytes
	 * have been replaced by a stream. KGENOME_SCAN_ELF_CODE and KGENOME_SCAN_PE_CODE
	 * are the same bit, which is what lets one test serve both formats here.
	 *
	 * THE ANSWER IS MEMOISED - c_region_entropy keeps the last few masks it
	 * was asked about - so on an object the emulator's gate or a rule has
	 * already asked about, this costs a lookup rather than a pass.
	 */
	if (ctx->content && ctx->content->region_entropy &&
	    ctx->content->region_entropy(ctx, NORM_CODE_MASK) >=
	    NORM_DENSE_EIGHTHS) {
		KOF_TRACE("[norm] gate closed: code is too dense to be anything but already-compressed, no view attempted\n");
		return 0;
	}
	return 1;
}

/*
 * The parent's regions, and their coordinates kept for the library cut. 0 when the table could not
 * be allocated: the view is not made (a view without its parent's regions would rewrite the code
 * they keep), and the caller says so.
 */
static int norm_gather_regions(struct norm_work *w, struct kof_obj_ctx *ctx)
{
	/*
	 * THE PARENT'S REGIONS FIRST, because they decide what may be rewritten
	 * and they are also what the view will carry.
	 *
	 * An object nothing could parse yields none. That is not a reason to
	 * refuse: a view of it is still worth having, it simply has nothing to
	 * keep and nothing to declare, and the transform runs over the whole of
	 * it exactly as it did before regions were understood here.
	 *
	 * COUNTED FIRST AND ALLOCATED TO THE COUNT. The table was sixteen entries and the
	 * extents past them were not gathered, so the sections they were were not kept as
	 * code and the view's own table had no region for them. Two more entries are the
	 * room norm_append_library may add.
	 */
	uint32_t n = sx_norm_gather(ctx, NULL, UINT32_MAX);

	w->nr = 0;
	w->n_rgn0 = 0;
	if (!n)
		return 1;
	w->rgn = malloc(((size_t)n + 2u) * sizeof *w->rgn);
	w->rgn0 = malloc((size_t)n * sizeof *w->rgn0);
	if (!w->rgn || !w->rgn0) {
		KOF_TRACE("[norm] regions: refused, %u-entry table could not be allocated\n", n);
		return 0;
	}
	w->nr = sx_norm_gather(ctx, w->rgn, n);
	/*
	 * THE PARENT'S OWN COORDINATES, KEPT. `rgn` is rewritten into the
	 * view's below, and the library spans are file offsets - so deciding
	 * which region a span came out of has to be done against the table as
	 * it was.
	 */
	memcpy(w->rgn0, w->rgn, w->nr * sizeof w->rgn[0]);
	w->n_rgn0 = w->nr;
	return 1;
}

/*
 * The working buffer and the two bitmaps, all sized from the object, and CHARGED to
 * the scan's ledger for as long as they live. Zero means nothing was allocated and
 * nothing is left to free.
 *
 * They were not charged at all: the sink charges the view when it is handed over,
 * and the work before that - an object's size and a bit per byte twice - was
 * invisible to the ceiling and to peak_resident (13.8 MB reported where 49.9 was
 * resident, on a 31 MB PE). The charge cannot refuse: norm_wanted has already asked
 * whether twice the object fits, and what is charged here is at most that.
 */
static int norm_alloc(struct kof_scanner *sc, struct norm_work *w, kof_buf buf)
{
	const uint64_t bits = (buf.n + 7u) / 8u;

	/*
	 * ONE WORKING BUFFER, NOT TWO. The decode runs in place over a copy of
	 * the object and the collapse then compacts that same buffer in place:
	 * kof_exe_norm_masked never writes past what it has read (o <= i in every
	 * branch), so `tmp` and `out` may be one allocation. `tmp` stays an alias
	 * so the passes keep their names; it is never freed on its own.
	 */
	w->sc = sc;
	w->out = malloc((size_t)buf.n);
	w->tmp = w->out;
	w->keep = w->nr ? malloc((size_t)bits) : NULL;
	w->drop = w->lib->n ? malloc((size_t)bits) : NULL;
	if (!w->out || (w->nr && !w->keep) || (w->lib->n && !w->drop)) {
		free(w->out);
		free(w->keep);
		free(w->drop);
		w->out = w->tmp = NULL;
		w->keep = w->drop = NULL;
		return 0;
	}
	w->sz_out = buf.n;
	w->sz_bits = bits;
	w->charged = buf.n + (w->keep ? bits : 0u) + (w->drop ? bits : 0u);
	scan_charge(sc, w->charged);
	if (w->charged > sc->st.peak_norm)
		sc->st.peak_norm = w->charged;
	return 1;
}

/* Free one working buffer and give back what it was charged. */
static void norm_free_keep(struct norm_work *w)
{
	if (w->keep) {
		oc_scan_release(w->sc, w->sz_bits);
		w->charged -= w->sz_bits;
	}
	free(w->keep);
	w->keep = NULL;
}

static void norm_free_drop(struct norm_work *w)
{
	if (w->drop) {
		oc_scan_release(w->sc, w->sz_bits);
		w->charged -= w->sz_bits;
	}
	free(w->drop);
	w->drop = NULL;
}

static void norm_free_out(struct norm_work *w)
{
	if (w->adopted) {               /* the sink has it, and what it cost was given back then */
		w->out = w->tmp = NULL;
		w->adopted = 0;
		return;
	}
	if (w->out) {
		oc_scan_release(w->sc, w->sz_out);
		w->charged -= w->sz_out;
	}
	free(w->out);
	w->out = w->tmp = NULL;
}

/* Everything the work holds that the ledger knows about. Idempotent. */
static void norm_free_all(struct norm_work *w)
{
	norm_free_out(w);
	norm_free_keep(w);
	norm_free_drop(w);
}

/* Narrow every range a module declared (scan_norm_patch.c), in place; non-zero when a byte changed. Why: at the
 * call in norm_decode. */
static int norm_patch_unwide(const struct kof_scanner *sc, uint8_t *tmp, uint64_t n)
{
	uint32_t i, nr = oc_store_n(sc, KOF_STORE_PATCH);
	int changed = 0;

	for (i = 0; i < nr; i++) {
		const struct kof_store_row *r = oc_store_row(sc, KOF_STORE_PATCH, i);

		if (r->off >= n)
			break;
		changed |= kof_exe_unwide_min(tmp + r->off, r->len > n - r->off ? n - r->off : r->len, tmp + r->off, 1u);
	}
	return changed;
}

/* What may not be rewritten: the kept regions, and the instructions in code. */
static void norm_keep_build(struct norm_work *w, struct kof_obj_ctx *ctx,
			    kof_buf buf)
{
	if (w->nr) {
		sx_norm_keep_bits(w->keep, buf.n, w->rgn, w->nr, NORM_KEEP_MASK);
		/* And CODE narrowed by the format: an ELF's to the instructions in it (sx_norm_keep_exec), a PE's by the write bit
		 * (sx_norm_keep_exec_pe). */
		const struct kof_scan_routine *r = sx_routine_of(ctx->format);

		if (r && r->keep_exec && ctx->file_header)
			r->keep_exec(w->keep, buf.n, ctx, w->rgn, w->nr);
	}
}

/* What leaves the view: the static library's spans, as a bitmap. */
static void norm_drop_build(struct norm_work *w, kof_buf buf)
{
	if (w->lib->n) {
		uint32_t a;

		memset(w->drop, 0, (size_t)((buf.n + 7u) / 8u));
		for (a = 0; a < w->lib->n; a++) {
			uint64_t e;

			if (w->lib->span[a].off >= buf.n)
				continue;
			/*
			 * Clipped by the room LEFT rather than by the sum:
			 * off + len is the natural way to write this and it
			 * wraps on a length the parse got wrong, landing below
			 * off - where the loop runs zero times and the span
			 * silently drops nothing at all. Subtraction cannot
			 * wrap here, off being known smaller than buf.n.
			 */
			e = w->lib->span[a].len > buf.n - w->lib->span[a].off
				  ? buf.n
				  : w->lib->span[a].off + w->lib->span[a].len;
			sx_bits_set(w->drop, w->lib->span[a].off, e);
		}
	}
}

/*
 * Can a view result at all, decided by reading the object. A view needs one of
 * three things (see norm_collapse): the decode changes a byte, a wide run is
 * narrowed, or the static library is cut. The decode and the narrowing are asked of
 * the object as it is: when the decode changes nothing the bytes the collapse reads
 * are the object's own. The cut needs a span that falls inside the object.
 */
static int norm_view_possible(const struct norm_work *w, kof_buf buf)
{
	uint32_t a;

	/* A big-endian object that has a twin is a view by its plan alone: the
	 * swap changes the bytes the probes below read as they are, so they cannot
	 * be asked about it. */
	if (w->en.eligible && w->en.plan.n) {
		KOF_TRACE("[norm] possible: yes, big-endian twin\n");
		return 1;
	}
	/* A module declared what ranges hold once decrypted: the view is where they are written (the DECRYPT step,
	 * norm_decode), so there is a view to make whatever the probes below would say of the file's own bytes. */
	if (oc_store_n(w->sc, KOF_STORE_PATCH)) {
		KOF_TRACE("[norm] possible: yes, %u decrypted range(s) declared\n", (unsigned)oc_store_n(w->sc, KOF_STORE_PATCH));
		return 1;
	}
	for (a = 0; a < w->lib->n; a++)
		if (w->lib->span[a].off < buf.n && w->lib->span[a].len) {
			KOF_TRACE("[norm] possible: yes, the static library has a span to cut\n");
			return 1;
		}
	/* The cheaper question first, and each stops at its first yes: an object that makes a
	 * view pays for the part of it read before the evidence. */
	if (kof_exe_has_wide(buf.p, buf.n)) {
		KOF_TRACE("[norm] possible: yes, wide (UTF-16) text to narrow\n");
		return 1;
	}
	if (kof_exe_decode_would_change(buf.p, buf.n)) {
		KOF_TRACE("[norm] possible: yes, a layered decode would change a byte\n");
		return 1;
	}
	/* The string table of a one-byte coding (executables_strtab.c): the costliest read, so last. */
	if (kof_exe_strtab_would_change(buf.p, buf.n)) {
		KOF_TRACE("[norm] possible: yes, the string table coding would change a byte\n");
		return 1;
	}
	KOF_TRACE("[norm] possible: no, none of the four probes found anything to do\n");
	return 0;
}

/*
 * The decode passes over a copy, and the answer about whether they changed
 * anything.
 */
static void norm_decode(struct kof_scanner *sc, struct norm_work *w, kof_buf buf)
{
	struct kof_exe_decode_res dres;

	/*
	 * THE DECODE PASSES, THEN THE KEPT BYTES PUT BACK.
	 *
	 * kof_exe_decode runs base64 and hex, layer by layer, rewriting in
	 * place and preserving length - so running it over everything and then
	 * restoring what must not change is exact, and it is far simpler than
	 * teaching each anchor walk about a bitmap.
	 * A payload that straddles a kept boundary is decoded on the unkept
	 * side and undone on the other, which is the same answer a masked walk
	 * would give and costs nothing to arrive at.
	 *
	 * Before the collapse, because the collapse is what moves bytes and the
	 * decode has to happen while offsets still mean what the bitmap says.
	 */
	/* KNOWN DEFECT COPY-NORM (2026-12-02, M) [sev M]: sx_norm_emit copies the WHOLE object (norm_alloc malloc + this memcpy) and decodes it in place, then discards the copy when nothing changed.
	 * Root cause: the design predates the owner's new norm design (2026-12-02): except scripts, a binary is normalised only over the DATA regions determined to be used, so a whole-object working copy is the wrong shape.
	 * Trigger: any binary object, changed or not. Effect: one object-sized buffer beside the input (gdb 11.7 MB: 11.67 MB sx_norm_emit live with 11.67 MB kof_src_file, ~16% of the heap peak; python3.14 7.5 MB, libcrypto 6.3 MB).
	 * Reproducer: LD_PRELOAD heap shim (D:\kofeng_fixbugs\NOTE_STATE_2026-12-02.md, section 8) over kofscanner --heur 2. Fix: decode only the used data regions (a work buffer per region, or copy-on-first-write), keep script objects whole. */
	memcpy(w->tmp, buf.p, (size_t)buf.n);
	/*
	 * DECRYPT, THEN NORM (owner, 2026-11-19: "ý tôi là đoạn norm sẽ là decrypt -> norm thì tổng hợp luôn" - the
	 * norm is decrypt, then norm, combined; and of the strings child it replaces, "không cái //0 này không phải
	 * unpacked. Không hiển thị nó. Cái decrypt string treat nó như một đoạn norm thì được luôn").
	 *
	 * The ranges a module declared (scan_norm_patch.c) are written first, 1:1, so every pass below reads the
	 * DECRYPTED object: its text is narrowed, decoded or kept by the same rules as any other, and no byte moves
	 * (the boundary table is the object's). The restore of the kept bytes below puts back the decrypted object's
	 * bytes, not the file's: that is the second call, over the kept bytes only.
	 */
	sx_norm_patch_apply(sc, w->tmp, buf.n, NULL);
	/* UTF-16BE text first, so what follows reads it as the text it is. */
	if (w->nr)
		sx_endian_wide(&w->en, w->tmp, buf.n, w->keep);
	/*
	 * THE STRING TABLE FIRST: it is the outer coding, and what it says may itself be an escape, hex
	 * or base64 run the layered decode below then reads. It writes only the bytes the keep map
	 * leaves free, in place and 1:1, so the restore below has nothing of it to undo and the view's
	 * offsets are the parent's. Decided here, once; the matcher never decodes (scan path).
	 */
	w->changed = kof_exe_strtab(w->tmp, buf.n, w->nr ? w->keep : NULL, NULL);
	w->changed |= kof_exe_decode_ex(w->tmp, buf.n, &dres);
	w->changed |= oc_store_n(sc, KOF_STORE_PATCH) != 0;
	/* A bound of the decode fired: layers under what it left were not read, and
	 * the parent says so rather than reading as fully decoded. */
	if (dres.limit)
		oc_scan_limit(sc);
	if (w->nr && w->changed) {
		uint64_t j;
		const uint8_t *keep = w->keep;
		uint8_t *tmp = w->tmp;

		for (j = 0; j < buf.n; j++)
			if (keep[j >> 3] & (uint8_t)(1u << (j & 7u)))
				tmp[j] = buf.p[j];
		sx_norm_patch_apply(sc, tmp, buf.n, keep);
		/*
		 * AND THE ANSWER IS WHAT SURVIVED THE RESTORE, NOT WHAT THE
		 * DECODE DID.
		 *
		 * `changed` decides below whether this view is worth making at
		 * all, and a decode that happened entirely inside a KEPT region
		 * has just been undone byte for byte - so the view it would
		 * justify shows nothing the parent does not already show. It is
		 * not a hypothetical: a run of hex digits long enough to decode
		 * turns up inside an instruction stream by accident, and CODE
		 * is kept whole. Measured over 459 malware objects, 35 of them
		 * report a decode that the restore takes straight back out.
		 *
		 * Compared rather than tracked, because the restore loop cannot
		 * tell a byte it put back from a byte the decode never touched,
		 * and the comparison is one pass over an object that has
		 * already had several.
		 */
		w->changed = memcmp(w->tmp, buf.p, (size_t)buf.n) != 0;
	}
	/*
	 * THE DECLARED RANGES ARE NARROWED, KEPT CODE OR NOT (owner, 2026-11-20: "kofviewer khi xem mẫu filedata_1
	 * đang bị thiếu nhiều string như là svchost, cminfo.lic, spoolsv.exe" - "mày bị điên à cái đấy là string đã
	 * decrypt thì phải ghi vào chứ": they are decrypted strings, so they must be written in).
	 *
	 * A range a module declared through norm_patch is decoded TEXT with exact bounds, not instructions; the keep
	 * map keeps a read-only code section verbatim (sx_norm_keep_exec_pe), so the plaintext of the records in .text
	 * stayed UTF-16 (filedata_1: 38 of 42). The keep map is NOT cleared for them: a cleared range would also lose
	 * its zero fill to the collapse and move every byte after it. Each range is narrowed here, in place and 1:1, by
	 * the one narrowing routine (the text packed left, the rest of the range zero) and no byte outside a range
	 * changes. Floor 1, not KOF_EXE_NORM_WIDE_MIN: that floor stands in for the evidence that a run is text, and a
	 * declared range is that evidence ("Svchost" is 7 characters).
	 */
	w->changed |= norm_patch_unwide(sc, w->tmp, buf.n);
	/* The kept bytes are back: now the instruction words and the tables. */
	if (w->nr && sx_endian_apply(&w->en, w->tmp, buf.n))
		w->changed = 1;
}

/* One more cell for a table of the work: the doubling charged to the scan's ledger first (REV-D8h, REV-D8r); refused or not made, 0 and the
 * caller cuts the view and says so. The capacities are the amount, given back at the end of the run (kof_scan_norm). */
static int norm_tab_grow(struct norm_work *w, void **v, uint32_t *cap, uint32_t floor, size_t elt)
{
	uint32_t nc = kof_cap_double(*cap, floor);
	const uint64_t more = (uint64_t)(nc - *cap) * elt;
	void *g = nc && more <= oc_scan_room(w->sc) ? realloc(*v, (size_t)nc * elt) : NULL;

	if (!g)
		return 0;
	scan_charge(w->sc, more);
	*v = g;
	*cap = nc;
	return 1;
}

static void mark_add(struct norm_work *w, uint64_t off, uint64_t n)
{
	if (off > n)
		off = n;
	if (w->n_mark == w->cap_mark && !norm_tab_grow(w, (void **)&w->mk, &w->cap_mark, 64u, sizeof *w->mk)) {
		w->cut = 1;     /* a place not asked about maps to itself - and it is said */
		return;
	}
	w->mk[w->n_mark++] = off;
}

/*
 * THE UNITS THE VIEW KEEPS WHOLE: the parent's, where the decode or the narrowing changed them.
 *
 * kof_scan_mutation_units is the walk the scanner credits blocks from and the viewer shows them
 * from, run on the parent's own bytes, so the units are the parent's. A unit that is not a function
 * (`first` names one) and not the library's is read for a change: the decode has run, so a unit
 * whose bytes differ from the parent's, or that holds text the collapse will narrow, is one. Cutting
 * the view again would find other units than the parent's (see by_bytes), and the view's blocks are
 * the parent's units hashed over what the view holds.
 *
 * Every region the parse has (`~0u`), not the ones a loaded rule names: what is kept whole does
 * not depend on the database. No functions are asked for - a region offered a function at a time
 * gives its strings from the bytes alone, which is all that is wanted of it here.
 */
struct norm_unit_ask {
	struct norm_work *w;
	kof_buf buf;
};

static int norm_unit(void *user, uint32_t region, uint64_t off, uint64_t len, uint32_t side,
		     const struct kgenome_func *first)
{
	struct norm_unit_ask *a = user;
	struct norm_work *w = a->w;

	(void)region;
	if (first || side != KGENOME_MUTATION_SIDE_USER)
		return 0;
	if (!memcmp(w->tmp + off, a->buf.p + off, (size_t)len) &&
	    !kof_exe_has_wide(w->tmp + off, len))
		return 0;
	if (w->n_fixed == w->cap_fixed && !norm_tab_grow(w, (void **)&w->fixed, &w->cap_fixed, 64u, sizeof *w->fixed)) {
		w->cut = 1;     /* the view is cut as its own bytes say - and it is said */
		return 1;
	}
	w->fixed[w->n_fixed].off = off;
	w->fixed[w->n_fixed].len = len;
	w->n_fixed++;
	return 0;
}

/* Whether the decode changed a byte that the library does not own: only then is there a unit of the
 * author's to keep whole. Compared a block at a time, so an object it left alone costs one memcmp. */
static int norm_rewrote(const struct norm_work *w, kof_buf buf)
{
	uint64_t i, j;

	for (i = 0; i < buf.n; i += 4096u) {
		uint64_t e = buf.n - i < 4096u ? buf.n : i + 4096u;

		if (!memcmp(w->tmp + i, buf.p + i, (size_t)(e - i)))
			continue;
		for (j = i; j < e; j++)
			if (w->tmp[j] != buf.p[j] &&
			    !(w->drop && (w->drop[j >> 3] >> (j & 7u) & 1u)))
				return 1;
	}
	return 0;
}

static void norm_walk(struct norm_work *w, struct kof_obj_ctx *ctx, kof_buf buf)
{
	struct kof_scanner *sc = w->sc;
	const struct kof_scan_cut cut = { .lib = sc->cur.lib_ok ? &sc->cur.lib : NULL };
	struct norm_unit_ask ask = { w, buf };
	uint32_t a;

	if (!norm_rewrote(w, buf) && !kof_exe_has_wide(buf.p, buf.n))
		return;
	kof_scan_mutation_units(ctx, buf, ~0u, &cut, kof_scan_ext_buf(sc, 1), norm_unit, &ask);
	/* Sorted, as the cut wants them; the two edges of each go to the boundary table, which says
	 * where the collapse put them. */
	_Static_assert(offsetof(struct kof_range, off) == 0, "kof_cmp_u64 reads the offset");
	if (w->n_fixed > 1u)
		qsort(w->fixed, w->n_fixed, sizeof *w->fixed, kof_cmp_u64);
	for (a = 0; a < w->n_fixed; a++) {
		mark_add(w, w->fixed[a].off, buf.n);
		mark_add(w, w->fixed[a].off + w->fixed[a].len, buf.n);
	}
}

struct mark_ask {
	struct norm_work *w;
	uint64_t n;
};

/* The visitor of genotype/image/offmap.h, collecting: every offset and every
 * extent end the description holds is a place the collapse is asked about. */
static void mark_visit(void *user, uint64_t *off, uint64_t *len)
{
	struct mark_ask *a = user;

	if (*off == KGENOME_NA || *off == KGENOME_BROKEN)
		return;
	mark_add(a->w, *off, a->n);
	if (len)
		mark_add(a->w, *len > a->n - (*off < a->n ? *off : a->n) ? a->n : *off + *len, a->n);
}

/*
 * THE PLACES THE COLLAPSE IS ASKED ABOUT, sorted and unique, and the offsets of
 * the parent's description among them.
 *
 * AND THE COLLAPSE, WHICH IS THE ONLY PASS THAT MOVES ANYTHING - so it is the
 * only one that has to report where things went. What is asked: every region's
 * start and end, every offset the image description holds (sections, directories,
 * the header table), and the entry. They are sorted because the walk that
 * answers them runs forward once, and unique because the answer for a place is
 * one number.
 *
 * The description is copied here, off the parent's own struct, because the
 * parent is scanned on and the copy is what goes to the view.
 */
static void norm_marks_build(struct norm_work *w, struct kof_obj_ctx *ctx,
			     kof_buf buf)
{
	struct mark_ask ask;
	uint32_t a, b;

	ask.w = w;
	ask.n = buf.n;
	for (a = 0; a < w->nr; a++) {
		mark_add(w, w->rgn[a].off, buf.n);
		mark_add(w, w->rgn[a].len > buf.n - (w->rgn[a].off < buf.n ? w->rgn[a].off : buf.n)
			    ? buf.n : w->rgn[a].off + w->rgn[a].len, buf.n);
	}
	w->entry_off = ctx->entry_off;
	if (w->entry_off != KGENOME_NA && w->entry_off != KGENOME_BROKEN)
		mark_add(w, w->entry_off, buf.n);
	/* the parent's functions, every range's two ends, when the view's functions will be asked for (the same condition as norm_send_child's):
	 * they are carried through this table like a region, nothing is searched (kgenome_funcs_remap_offmap) */
	if (ctx->file_header && sx_mutation_loaded(w->sc)) {
		const struct kgenome_func_set *pf = oc_funcs(ctx);

		for (a = 0; pf && a < pf->n; a++) {
			mark_add(w, pf->v[a].off, buf.n);
			mark_add(w, pf->v[a].len > buf.n - (pf->v[a].off < buf.n ? pf->v[a].off : buf.n) ? buf.n : pf->v[a].off + pf->v[a].len, buf.n);
		}
		for (a = 0; pf && a < pf->n_rng; a++) {
			mark_add(w, pf->rng[a].off, buf.n);
			mark_add(w, pf->rng[a].len > buf.n - (pf->rng[a].off < buf.n ? pf->rng[a].off : buf.n) ? buf.n : pf->rng[a].off + pf->rng[a].len, buf.n);
		}
	}
	if (ctx->file_header && sx_routine_of(ctx->format)) {
		/* Every offset of the parent's description is a place the collapse is asked about. mark_visit writes nothing, so the parent's own view
		 * is walked and not a copy of it (the walk takes a mutable view because the remap uses the same one). */
		sx_routine_of(ctx->format)->offsets(ctx, mark_visit, &ask);
	}
	/* w->mk is NULL when no mark was made, and qsort's first argument is declared nonnull even for 0 elements (UBSAN, FM-A3) */
	if (w->n_mark > 1u)
		qsort(w->mk, w->n_mark, sizeof *w->mk, kof_cmp_u64);
	for (a = b = 0; a < w->n_mark; a++)
		if (!b || w->mk[a] != w->mk[b - 1u])
			w->mk[b++] = w->mk[a];
	w->n_mark = b;
	w->mk_to = calloc(b ? b : 1u, sizeof *w->mk_to);
	if (!w->mk_to) {
		w->n_mark = 0;          /* nothing is asked and nothing is carried */
		w->cut = 1;
	}
}

/*
 * The collapse, and the decision whether the view it made is worth having.
 * Zero means no view: everything is already freed.
 */
static int norm_collapse(struct norm_work *w, kof_buf buf)
{
	{
		const struct kof_exe_norm_req rq = {
			.in = w->tmp, .n = buf.n, .keep = w->keep, .drop = w->drop,
			.ops = KOF_EXE_NORM_NULLRUN | KOF_EXE_NORM_UNWIDE,
			.mark = w->mk, .n_mark = w->n_mark,
		};
		struct kof_exe_norm_res res = { .out = w->out, .cap = buf.n, .mark_out = w->mk_to };

		w->n = kof_exe_norm_masked(&rq, &res);
		w->fired = res.fired;
	}
	/*
	 * A VIEW IS MADE ONLY WHEN IT CAN SHOW SOMETHING THE PARENT CANNOT.
	 *
	 * `changed` is the decode passes; kof_exe_norm_masked reports whether
	 * it narrowed wide text or collapsed a zero run, and those two are not
	 * worth the same:
	 *
	 *   DE-WIDENING REVEALS. "41 00 42 00" becomes "AB", and an ASCII
	 *   pattern that could not match the parent matches the view. Same for
	 *   a decoded payload.
	 *
	 *   COLLAPSING ZEROS REVEALS NOTHING, and that is proved rather than
	 *   assumed - see the safety note in executables.h. A literal cannot
	 *   contain a zero byte, so a pattern matches a run of consecutive
	 *   NON-ZERO bytes, and collapsing to two zeros never puts two
	 *   non-zero bytes beside each other that were not beside each other
	 *   before. No match is created. A view that only collapsed zeros
	 *   therefore matches exactly what its parent matches, and scanning it
	 *   is provably redundant work.
	 *
	 * It is still done on a view that IS made, because it makes that view
	 * smaller and cheaper. It is just not a reason to make one.
	 *
	 * MEASURED, because the saving is most of the cost: of 846 ELF in
	 * /usr/bin, 746 produce a view that only collapsed zeros - 88% of the
	 * second scan, buying nothing. In a corpus of 243 Linux malware
	 * samples it is 82 of them.
	 */
	/*
	 * CUTTING THE LIBRARY IS A REASON ON ITS OWN, beside de-widening and
	 * decoding. All three REVEAL: two make unreadable bytes readable, and
	 * this one takes away bytes that belong to somebody else, so what is
	 * left is the object's own content and a similarity measured over it
	 * means something. Collapsing zeros is still not a reason - it is
	 * proved to create no match that the parent does not already have.
	 */
	if (!(w->fired & (KOF_EXE_NORM_UNWIDE | KOF_EXE_NORM_CUTLIB)) && !w->changed) {
		KOF_TRACE("[norm] collapse: no view, only zero runs collapsed - that reveals nothing new\n");
		norm_free_all(w);
		return 0;
	}
	/*
	 * A LENGTH OF ZERO MEANS TWO DIFFERENT THINGS AND THEY ARE TOLD APART
	 * BY `fired`, NOT BY THE LENGTH.
	 *
	 * kof_exe_norm_masked returns 0 when it rewrote nothing, and it also
	 * returns 0 when it rewrote everything AWAY - an object whose every
	 * byte was dropped as library has an empty view and a length to match.
	 * `fired` is set for exactly the ops that did something, so it is the
	 * one that separates them: nothing fired means nothing moved.
	 *
	 * The first case is the 1:1 rewrite - the decode found something but
	 * there was no wide text, no zero run and nothing to cut, so the view
	 * is tmp as it stands and the boundaries are where they were.
	 *
	 * The second is refused. An empty view has no bytes to scan and a
	 * region table describing none of them, and handing one over would put
	 * an object into the tree that says it is an executable and contains
	 * nothing. It takes a library covering the whole object, header
	 * included, which is not something kgenome_true_find can currently produce -
	 * the test is here so that the day it can, this says no rather than
	 * building a copy of the parent and calling it a view.
	 */
	if (!w->fired) {
		/* tmp and out are one buffer: the view is what it already holds */
		w->n = buf.n;
		if (w->n_mark)
			memcpy(w->mk_to, w->mk, (size_t)w->n_mark * sizeof *w->mk);
	} else if (!w->n) {
		KOF_TRACE("[norm] collapse: no view, the library covered the whole object - an empty view is refused\n");
		norm_free_all(w);
		return 0;
	}
	KOF_TRACE("[norm] collapse: view made, fired=0x%x %llu -> %llu byte(s)\n",
		  w->fired, (unsigned long long)buf.n, (unsigned long long)w->n);
	w->tmp = NULL;
	norm_free_drop(w);
	return 1;
}

/*
 * What the view is, in its own coordinates: the regions, the entry and the
 * image description, each carried through the boundary table the collapse just
 * filled. The description the parent's parse found is TRUE of the program and
 * only its offsets are wrong for these bytes, so they are moved; parsing the
 * view's header again would read the parent's offsets out of bytes that are no
 * longer where they point.
 */
static void norm_view_describe(struct norm_work *w, struct kof_obj_ctx *ctx)
{
	struct kgenome_offmap m;
	uint32_t a;

	m.from = w->mk;
	m.to = w->mk_to;
	m.n = w->n_mark;
	m.from_end = ctx->obj_size;
	m.to_end = w->n;
	/*
	 * THE REGIONS, IN THE VIEW'S OWN COORDINATES.
	 *
	 * Each region is its own two answers - start and end - so a region whose
	 * end no longer follows its start is dropped to length zero: that cannot
	 * happen from this transform, and a region of negative length is the sort
	 * of thing that should stop here rather than reach a matcher.
	 *
	 * Written back into rgn[] rather than straight onto the scanner:
	 * kof_mod_unpack_mode clears the pending claims, and it has not run yet.
	 * Written there and this table would be wiped before the child it
	 * describes was ever made.
	 */
	for (a = 0; a < w->nr; a++) {
		uint64_t o0 = kgenome_offmap_at(&m, w->rgn[a].off);
		uint64_t e = w->rgn[a].len > ctx->obj_size - w->rgn[a].off
			     ? ctx->obj_size : w->rgn[a].off + w->rgn[a].len;
		uint64_t o1 = kgenome_offmap_at(&m, e);

		w->rgn[a].off = o0;
		w->rgn[a].len = o1 > o0 ? o1 - o0 : 0u;
	}
	/*
	 * THE UNITS THE VIEW KEEPS WHOLE, in the view's own offsets - the same two answers a
	 * region is, taken from the same table and written over the parent's list. A unit the
	 * collapse took down to nothing is not one.
	 */
	{
		uint32_t k = 0;

		for (a = 0; a < w->n_fixed; a++) {
			uint64_t o0 = kgenome_offmap_at(&m, w->fixed[a].off);
			uint64_t o1 = kgenome_offmap_at(&m, w->fixed[a].off + w->fixed[a].len);

			if (o1 > o0) {
				w->fixed[k].off = o0;
				w->fixed[k].len = o1 - o0;
				k++;
			}
		}
		w->n_fixed = k;
	}
	if (w->entry_off != KGENOME_NA && w->entry_off != KGENOME_BROKEN)
		w->entry_off = kgenome_offmap_at(&m, w->entry_off);
	if (ctx->file_header && sx_routine_of(ctx->format)) {
		w->img = sx_routine_of(ctx->format)->norm_img(ctx, &w->en, &m, &w->img_len);
		if (!w->img)
			w->cut = 1;     /* the view is declared without its image description */
	}
	norm_free_keep(w);
}

/* The library, appended in file order under regions of its own. */
static void norm_append_library(struct norm_work *w, kof_buf buf)
{
	uint64_t n = w->n;
	uint8_t *out = w->out;

	/*
	 * AND THE LIBRARY BACK ON THE END, UNDER A NAME THAT SAYS WHAT IT IS.
	 *
	 * Cut and discarded, those bytes were a blindspot: nothing could look
	 * at them, no rule could be written about them, and the difference
	 * between the file and its view could not be accounted for. They are
	 * moved instead - appended in file order and given a region of their
	 * own, SLIB_CODE for what came out of CODE and SLIB_DATA for what came
	 * out of DATA - see KGENOME_SCAN_ELF_SLIB_CODE.
	 *
	 * WHAT THE CUT WAS FOR STILL HOLDS. A block or a measure anchored to
	 * CODE no longer reaches them, because they are not in CODE any more;
	 * a similarity taken over the view's own regions is still over the
	 * author's bytes alone. What changes is that the toolchain's half is
	 * describable rather than gone.
	 *
	 * IT FITS, AND NOT BY LUCK. The body is the input less what was
	 * dropped and less what the collapse took out; adding the dropped
	 * bytes back gives the input less the collapse, which is at most the
	 * input - and `out` is the input's size.
	 *
	 * IN FILE ORDER AND IN ONE RUN PER REGION, so each region is one
	 * extent: the spans are already sorted, so walking them twice - once
	 * for the code side, once for the data side - lays each down
	 * contiguously.
	 */
	if (w->lib->n && w->n_rgn0 && n < buf.n) {
		static const uint32_t pair[2][2] = {
			{ (uint32_t)KGENOME_SCAN_ELF_CODE,
			  (uint32_t)KGENOME_SCAN_ELF_SLIB_CODE },
			{ (uint32_t)KGENOME_SCAN_ELF_DATA,
			  (uint32_t)KGENOME_SCAN_ELF_SLIB_DATA }
		};
		uint32_t side, a, b;

		for (side = 0; side < 2u; side++) {      /* the table has room for both: see norm_gather_regions */
			uint64_t begin = n;

			for (a = 0; a < w->lib->n; a++) {
				uint64_t off = w->lib->span[a].off, e, take;
				int mine = 0;

				if (off >= buf.n)
					continue;
				e = w->lib->span[a].len > buf.n - off
				  ? buf.n : off + w->lib->span[a].len;
				/* Which of the parent's regions these bytes
				 * came out of - the same table the view's own
				 * regions were resolved from. */
				for (b = 0; b < w->n_rgn0; b++)
					if (w->rgn0[b].mask == pair[side][0] &&
					    off >= w->rgn0[b].off &&
					    off < w->rgn0[b].off + w->rgn0[b].len) {
						mine = 1;
						break;
					}
				if (!mine)
					continue;
				/*
				 * IN THE VIEW'S BYTE ORDER, which for a big-endian object is not the parent's:
				 * the plan swaps the body by words and the library is appended from the
				 * parent, so it is put through the same plan - a copy of the raw words was the
				 * one range of a canonical view in the old order (norm_defect_endian N9).
				 */
				take = e - off;
				if (take > buf.n - n) {
					take = buf.n - n;       /* cannot happen (see above), and is said if it does */
					oc_scan_limit(w->sc);
				}
				if (w->en.plan.n)
					kgenome_endian_range(out + n, buf.p, buf.n, off, take, &w->en.plan);
				else
					memcpy(out + n, buf.p + off, (size_t)take);
				n += take;
			}
			if (n > begin) {
				w->rgn[w->nr].mask = pair[side][1];
				w->rgn[w->nr].off = begin;
				w->rgn[w->nr].len = n - begin;
				w->nr++;
			}
		}
	}
	w->n = n;
}

/* Does the view fit under the three ceilings. Zero means no, and `out` is freed. */
static int norm_fits(struct kof_scanner *sc, struct norm_work *w)
{
	/*
	 * A VIEW THAT WILL NOT FIT IS NOT PRODUCED AT ALL, and finding that out
	 * HERE rather than from the sink is the whole of this test.
	 *
	 * c_emit closes what it is holding as a CHILD when the object cap is
	 * reached and then refuses the rest. For a decompressor that is right:
	 * the first 16 MB of an entry is a prefix of a real file and is worth
	 * scanning. For a view it is not. A prefix of a view still carries the
	 * parent's header, which describes a file three times its length, so
	 * the object handed over is an executable whose sections run off the
	 * end - and the structural heuristics say so.
	 *
	 * Measured, before this: /usr/bin/doxygen normalises to 25.4 MB against
	 * a 16 MB cap, the sink closed the first 16 MB as a child, and it came
	 * back ELF-other/Heur:Appended. doxygen has no overlay at all - its
	 * section table ends exactly at end of file. The finding was entirely
	 * this function's. /usr/bin/lto-dump was the same.
	 *
	 * Both ceilings are asked about, in the same terms c_emit uses, because
	 * either of them produces the same half object.
	 */
	/*
	 * The produced-bytes budget is the third ceiling and was the one not asked: a
	 * budget smaller than the view let the sink take whole chunks until it was
	 * reached and hand over what it held as the view - the first 2 MiB of 3, marked
	 * NORMALIZED, with the parent's header over it and the decoded payload (near the
	 * end) not in it. Under one chunk the sink refused the lot, so the same budget
	 * gave no view or a damaged one depending on the object's size.
	 */
	if (w->n > sc->ledger.obj_cap || w->n > sc->ledger.budget || w->n > oc_scan_room(sc)) {
		KOF_TRACE("[norm] fits: no, the %llu byte view is over a ceiling - not offered\n",
			  (unsigned long long)w->n);
		norm_free_all(w);
		oc_scan_limit(sc);      /* a view was made and cannot be offered: said */
		return 0;
	}
	return 1;
}

/*
 * Everything the child will be declared with, before its first byte goes out.
 */
/* KNOWN DEFECT PIPE-18 (2026-12-06, R) [sev L]: norm_declare copies the view's tables into sc->pend (fixed, rgn); the regions are also held twice (rgn0, norm_gather_regions),
 * the marks twice (mk_to, norm_collapse) and the symbol block once more in pend.syms (sx_norm_syms, see SYMS-COPIES). Trigger: every normalised view.
 * Effect: per-object table copies. Reproducer: none (read). Fix: the view's tables are handed over (taken), not copied. */
static void norm_declare(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
			 struct norm_work *w)
{
	if (w->cut)
		OC_LIMIT(sc, "boundary table of the view not allocated");
	/*
	 * DECLARED BEFORE THE FIRST BYTE, NOT AFTER THE LAST.
	 *
	 * kof_mod_unpack_mode clears the pending claims, so this cannot be said
	 * any earlier - and it must not be said any later. c_child is what
	 * spends them, and c_emit calls c_child by itself on any ceiling it
	 * hits. A claim made after the emit loop is a claim made after the
	 * child it was about has already been pushed.
	 *
	 * The test above means that should no longer happen. This is here so
	 * that if it does, the object that goes out is still labelled and still
	 * raw, rather than an unnamed ELF-looking blob.
	 */
	/* The word itself is in kofeng.h, because the tools read it back out
	 * of the object's name - see kobj_label. */
	/* Said through the one declaration every producer makes (oc_rebuild_host), with the level only the host
	 * may say: this object written another way. The name, the format (raw: see below) and the kind, at once. */
	{
		struct kof_rebuild_id_req id = { sizeof id, kof_src_kind_of(sc->cur.src), 0, 0, (uint8_t)KOF_FMT_DECLARED_RAW, { 0, 0 },
						 0, 0, KOF_OBJ_LABEL_NORM };
		const struct oc_rebuild_req h = { &id, KOF_LEVEL_NORMALIZE, 0, 0, NULL };

		(void)oc_rebuild_host(ctx, &h);
	}
	/*
	 * RAW, ALWAYS, AND THE DESCRIPTION DECLARED BESIDE IT.
	 *
	 * This used to declare the parent's format whenever there were regions, so
	 * that the child would be parsed - and the parse read a header that is the
	 * parent's byte for byte and no longer describes the bytes under it. A PE
	 * view came back with its section offsets past the end of the file, its
	 * entry unresolved and its code region empty, and so lost the parent's
	 * verdict. The view is not asked what it is: it is told, in kof_src_desc,
	 * and the parse is not run. A view with no description (nothing could be
	 * copied) is raw, which is what it always was without regions.
	 */
	if (w->img) {
		void *own = w->img;     /* the child takes the pack: NULL after, and w->img with it */

		oc_rebuild_desc(ctx, ctx->format, ctx->arch, ctx->subtype, w->entry_off, &own, w->img_len);
		w->img = own;
	}
	/*
	 * AND NO LANGUAGE. This stage renders only an ELF or a PE (norm_wanted), and what such a view
	 * is - format, architecture, subtype - is the description above. A declared language is the
	 * script normaliser's fact (objctx_script.c, kof_src_declare_lang): said here it reached the
	 * host as kof_result.lang_known on every executable view, and a host reads that as "a script
	 * of this family" - every PE view printed `format Script any Shell` with its PE region bits
	 * named in the script vocabulary (NV-1, 2026-11-15, norm_defect_engine nv1_view_format).
	 */
	/*
	 * AND WHAT IT IS: its parent's kind, declared with the name above. That it
	 * is a VIEW is its level (KOF_LEVEL_NORMALIZE, stamped by oc_kid_push), the
	 * one carrier: the engine's own guard against normalising a view twice and
	 * the published fact (kof_result.level) - the kind no longer says it.
	 *
	 * The script normaliser in objctx.c has declared this from the start;
	 * this one did not, and the two produce the same kind of thing.
	 */
	/* (declared with the name above: kof_rebuild_id_req.kind) */
	/* AND THE UNITS IT KEEPS WHOLE - what the view's cut leaves alone; see kof_src_declare_fixed. */
	if (w->n_fixed) {
		if (sc->pend.fixed_cap < w->n_fixed) {
			struct kof_range *g = realloc(sc->pend.fixed, w->n_fixed * sizeof *g);

			if (g) {
				sc->pend.fixed = g;
				sc->pend.fixed_cap = w->n_fixed;
			} else {
				OC_LIMIT(sc, "view units not allocated");
			}
		}
		if (sc->pend.fixed_cap >= w->n_fixed) {
			memcpy(sc->pend.fixed, w->fixed, w->n_fixed * sizeof *w->fixed);
			sc->pend.n_fixed = w->n_fixed;
		}
	}
	{
		if (oc_pend_regions(sc, w->nr)) {
			memcpy(sc->pend.rgn, w->rgn, w->nr * sizeof w->rgn[0]);
			sc->pend.n_rgn = w->nr;
		} else {
			OC_LIMIT(sc, "view regions not allocated");
		}
		/*
		 * IN THE PARENT'S VOCABULARY, and that has to travel with the
		 * table. These bits were resolved out of the parent, and a bit
		 * alone says nothing: 1u << 5 is UNCLAIMED in an ELF and
		 * OVERLAY in a PE. Without it the viewer had five region rows
		 * it could not name and dropped every one - the view showed no
		 * regions at all, which looked like the table never arrived.
		 */
		sc->pend.rgn_fmt = ctx->format;
	}
	/*
	 * AND THE SYMBOLS, HERE FOR THE REASON THE REGIONS ARE: this is after
	 * kof_mod_unpack_mode cleared the pending claims and before c_child
	 * spends them. See sx_norm_syms.
	 */
	/*
	 * ROOM FOR THE PARENT'S BLOCK, EXACTLY, AND NONE WHEN IT HAS NO RECORDS (fix_pipe P4-SYMBOL S2, 2026-12-06). The view's block is
	 * the parent's whole (PE) or the parent's less the library's records (ELF), so it is never larger than the parent's: a buffer of
	 * that size is enough, and a parent with no records gives the view none. It was max(KOF_SYM_MAX_BYTES, parent) for every view,
	 * allocated again for each (the child takes it): measured on the pe corpus, 209 MB allocated to hold 11.5 MB, and a parent with
	 * no records left a 327,696-byte buffer on the scanner (tests/unit/syms_in_place.c).
	 */
	{
		uint32_t pn = 0;

		if (ctx->content && ctx->content->syms)
			(void)ctx->content->syms(ctx, &pn);
		if (!pn) {
			KOF_TRACE("[norm] syms: the parent has no symbol records, no view block\n");
			sc->pend.n_syms = 0;
			return;
		}
		if (sc->pend.syms_cap < pn) {
			uint8_t *g = realloc(sc->pend.syms, pn);

			if (g) {
				oc_kept_grew(sc, sc->pend.syms_cap, pn);
				sc->pend.syms = g;
				sc->pend.syms_cap = pn;
			} else {
				OC_LIMIT(sc, "view symbol block not allocated");
			}
		}
	}
	if (sc->pend.syms)
		sc->pend.n_syms = sx_norm_syms(sc, ctx, sc->pend.syms,
					    sc->pend.syms_cap);
}

/* The bytes out through the sink, the functions carried over, and the child. */
static void norm_send_child(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
			    kof_buf buf, struct norm_work *w)
{
	uint64_t sent = 0, funcs_charged = 0;

	/* The buffer IS the view: the sink takes it with the charge the work made for it (it is the same memory, held from here by the
	 * sink: MEM-1), or - a file is the place, or a ceiling says no - it is emitted. */
	if (oc_sink_adopt(sc, w->out, (size_t)w->sz_out, (size_t)w->n, w->sz_out)) {
		w->charged -= w->sz_out;
		w->adopted = 1;
		sent = w->n;
	}
	if (!w->adopted)
		oc_sink_reserve(sc, w->n);
	while (sent < w->n) {
		uint64_t take = w->n - sent;

		if (take > (1u << 20))
			take = 1u << 20;
		if (!oc_rebuild_write_slot(ctx, w->out + sent, (uint32_t)take))
			break;                  /* a limit said no; keep what is */
		sent += take;
	}
	/*
	 * AND ITS FUNCTIONS, taken from the parent's and carried through the
	 * boundary table (kgenome_funcs_remap_offmap; a view in the other byte order
	 * is still searched for them, sx_endian_funcs). Only for an object whose
	 * functions are known (symbols, or the entries diagnose recovers), and
	 * only when the view went out whole.
	 *
	 * ONLY WHEN SOMETHING WILL READ THEM, and the one reader of a view's
	 * functions is the block feed (sx_mutation_feed): a view is raw, no
	 * diagnose is served on it (diag_servable), and no module reads a
	 * function table. Asking for the parent's functions here is not free -
	 * for an object nothing else analysed it is a decode of the whole code,
	 * measured at 2/3 of a scan - so a database with no block rule does not
	 * ask. The parent's functions are still built the moment a diagnose or a
	 * block feed wants them (funcs_of latches the one build).
	 */
	kgenome_funcs_free(&sc->pend.funcs);
	if (sent == w->n && ctx->file_header && sx_mutation_loaded(sc)) {
		/* The view's copy of the table (RP-L1): asked first, given back below once the child copied it; refused, no functions, said. */
		funcs_charged = (uint64_t)oc_funcs(ctx)->n * sizeof *oc_funcs(ctx)->v;
		if (funcs_charged > oc_scan_room(sc)) {
			OC_LIMIT(sc, "the view's function table over the scanner's room");
			funcs_charged = 0;
		} else if (scan_charge(sc, funcs_charged), w->en.plan.n) {
			sx_endian_funcs(ctx, buf, &w->en, kof_buf_make(w->out, w->n), &sc->pend.funcs);
		} else {
			/* through the boundary table the collapse filled: the functions' ends were asked of it (norm_marks_build) */
			const struct kgenome_offmap m = { .from = w->mk, .to = w->mk_to, .n = w->n_mark, .from_end = buf.n, .to_end = w->n };

			kgenome_funcs_remap_offmap(oc_funcs(ctx), &m, &sc->pend.funcs);
		}
	}
	/* A set the remap or the allocator cut short is a view whose functions are not all there, and a
	 * rule that reads one sees "no such function": the object says so, as funcs_of does for the
	 * parent's own set (norm_defect_engine N6). */
	oc_status_said(sc, sc->pend.funcs.status);
	norm_free_out(w);
	if (sent == w->n) {
		/*
		 * AND DECLARED RAW, WHICH IS WHAT IT NOW IS.
		 *
		 * Collapsing a zero run moves every byte after it, so the
		 * view's headers describe a file that is no longer under them:
		 * section offsets point past their sections, the last program
		 * header runs off the end. It is not an ELF any more and it is
		 * not a PE - it is a run of bytes that happens to start with
		 * one's magic.
		 *
		 * Left as its parent's format, the structural heuristics read
		 * it as a broken executable and say so. Measured on the first
		 * run of this: gawk's view came back
		 * "ELF-other/Heur:Appended", which is a finding about the
		 * normaliser rather than about gawk.
		 *
		 * Raw is the right target and needs no new format - every
		 * string and hex rule that asks for raw still searches the
		 * view, which is the whole reason it exists, and nothing that
		 * reasons about a header is offered one to reason about.
		 *
		 * SAID WITH KOF_FMT_DECLARED_RAW AND NOT WITH
		 * KOF_FMT_UNKNOWN, which is the gap this used to fall into.
		 * UNKNOWN is 0, the child builder reads the pending format as
		 * `if (sc->pend.fmt)`, and so "declared raw" and "declared
		 * nothing" were one value: the view was sniffed from its own
		 * bytes, those bytes still begin \x7fELF, and it came back a
		 * damaged executable. See the sentinel in scan.h.
		 */
		{
			/* Counted where it is pushed, by its level (oc_kid_push): a view that was
			 * refused is not a view, and is said. */
			if (!oc_rebuild_done(ctx))
				/* The push said no (the child quota, the resident ceiling, the table of children
				 * that could not grow): that is oc_scan_broken's, the sticky stop of the OPEN stage,
				 * and nothing copies it into this object's result from here - st_verdict reads only
				 * what `cut` says. A view that was wanted and not made is a limit of the object, as
				 * the ceiling above says it (silent_oom_sweep: nine allocations of kid_grow changed
				 * the answer and nothing said so). */
				oc_scan_limit(sc);
		}
	} else {
		/* The sink stopped taking bytes (a ceiling, the object cap): the view is not made, and the
		 * object is marked as one whose view was lost. */
		oc_scan_limit(sc);
	}
	oc_scan_release(sc, funcs_charged);     /* the child took the table (it is its own now, uncharged as its copy was), or none was made */
}

static void norm_emit_work(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
			   kof_buf buf, struct norm_work *w)
{

	/* A big-endian object's canonical form is decided first: the stage's own
	 * refusals are then something it can be reported against. */
	(void)sx_endian_begin(sc, ctx, buf, &w->en);
	if (!norm_wanted(sc, ctx, buf))
		return;

	/*
	 * A VIEW, NOT A SECOND EXECUTABLE - AND THE ORDER OF THE THREE PASSES
	 * IS DECIDED RATHER THAN INCIDENTAL.
	 *
	 *   0  decrypt   the ranges a module declared are written as they read
	 *                once decrypted (scan_norm_patch.c; owner, 2026-11-19:
	 *                the norm is decrypt, then norm). 1:1, before the rest,
	 *                so the plaintext goes through 1-3 like any text.
	 *   1  unwide    UTF-16 ASCII becomes ASCII. Length preserving: the
	 *                vacated half of the run is zeroed.
	 *   2  unb64     the payload of `... | base64 -d` becomes what it
	 *                decodes to. Also length preserving, also zero filled.
	 *   3  nullrun   every zero run of eight or more becomes TWO zeros.
	 *                This one SHORTENS, and it is what makes the view a
	 *                view rather than a copy.
	 *
	 * Narrow before decoding, because a payload stored as UTF-16 is not
	 * base64 until it has been narrowed, and nothing decoded can turn into
	 * wide text. Collapse LAST, because the two passes above each leave a
	 * zero run behind them and collapsing first would leave those uncollapsed
	 * - the fill from a 4 KB payload is a kilobyte of zeros that nothing
	 * will ever match.
	 *
	 * TWO ZEROS AND NOT ONE, which is the whole safety argument and is set
	 * out in executables.h: a literal pattern cannot contain a zero byte,
	 * so collapsing to two never puts two non-zero bytes beside each other
	 * that were not beside each other before. Collapsing to ONE would - and
	 * a single zero also reads as the high half of a UTF-16 character that
	 * is not there, which is the thing pass 1 exists to find.
	 *
	 * THE PARENT IS STILL SCANNED, so nothing is traded away by this. The
	 * view is an ADDITIONAL object, and a pattern that only matches the
	 * original still matches the original.
	 */
	if (!norm_gather_regions(w, ctx)) {
		oc_scan_limit(sc);              /* a view that was wanted, lost to the allocator: said */
		return;
	}
	/*
	 * AND THE STATIC LIBRARY, WHICH LEAVES THE VIEW ALTOGETHER.
	 *
	 * Those bytes are the toolchain's, not the author's: measured over 226
	 * Linux malware samples the library is a mean 22% of CODE and past half
	 * of it in 46, and two unrelated CLEAN binaries reach a string-set
	 * Jaccard of 0.99 through nothing but a shared libc. A view of what the
	 * object actually carries is a view without them.
	 *
	 * FOUND ON THE PARENT, WHERE THE PARSE IS TRUE. kgenome_true_find works from
	 * markers inside a loadable segment, so it needs segment offsets that
	 * describe the bytes it is reading - which is the case here and is not
	 * the case on a view, whose headers still describe the file before the
	 * padding came out. That is why it is refused there and used here.
	 */
	/*
	 * INHERITED, NOT WORKED OUT AGAIN - see kof_scanner.cur.lib. The gate
	 * that used to be here, refusing the cut on a dynamically linked
	 * object, moved with it: sx_lib_facts asks the marker tier only of a
	 * static build and the symbol tier of everything.
	 */
	w->lib = &sc->cur.lib;
	/*
	 * THE BUFFER IS TAKEN WHEN A VIEW IS KNOWN TO BE POSSIBLE, NOT BEFORE.
	 *
	 * A view is made only when the decode changes something, a wide run is
	 * narrowed or the library is cut (norm_collapse says so at the end), and the
	 * working buffer used to be taken, filled and walked to find out: about a
	 * fifth of the normaliser's bytes went to objects that came out with no view
	 * at all. All three are answered by reading the object. The answer "no" is
	 * exact (see the probes), "yes" is the old path unchanged.
	 */
	if (!norm_view_possible(w, buf))
		return;
	/*
	 * AND NOT AN OBJECT TOO LARGE TO HOLD TWICE - asked here, where a view is known to be
	 * possible, so that saying no is saying a view was LOST to the allowance: the object
	 * is marked incomplete (a view is evidence the matchers would have read). It was silent.
	 */
	if (buf.n > oc_scan_room(sc) / 2u) {
		KOF_TRACE("[norm] emit: a view is possible but the %llu byte object does not fit held twice - lost\n",
			  (unsigned long long)buf.n);
		oc_scan_limit(sc);
		return;
	}
	if (!norm_alloc(sc, w, buf)) {
		/* A view known to be possible, lost to the allocator: said, as the ceiling above says it
		 * (norm_defect_engine N5). Nothing was taken, so there is nothing to give back. */
		oc_scan_limit(sc);
		return;
	}
	norm_keep_build(w, ctx, buf);
	norm_drop_build(w, buf);
	/* KNOWN DEFECT PIPE-15C (2026-12-06, R) [sev L]: the comment above says unwide (pass 1) runs before unb64 (pass 2); here the layered decode (norm_decode) runs before
	 * norm_collapse narrows LE wide text. Trigger: a base64 payload stored as UTF-16LE. Effect: it is not decoded in the view. Reproducer: none (read).
	 * Fix: make the comment say what the code does (owner 2026-12-06: logic unchanged), or ask the owner to reorder. */
	norm_decode(sc, w, buf);
	norm_walk(w, ctx, buf);
	norm_marks_build(w, ctx, buf);
	if (!norm_collapse(w, buf))
		return;
	norm_view_describe(w, ctx);
	norm_append_library(w, buf);

	/*
	 * THE UNPACK VTABLE, BORROWED FOR THE LENGTH OF ONE CHILD.
	 *
	 * emit and child are NULL on the detect vtable - a detector may not
	 * produce objects, which is the rule that keeps a signature from
	 * inventing evidence - and by here the context is back in detect mode.
	 * The host is not a detector, so it turns the producing half on, makes
	 * the one child it came to make, and puts the context back exactly as
	 * it found it.
	 *
	 * Through the module sink, so the view is charged, capped and spilled
	 * by exactly the code that does that for a decompressed child. There is
	 * no second budget here and no path by which this can exceed the
	 * ceiling the caller set.
	 */
	/*
	 * THE OBJECT CAP IS THE BOUND OF AN ENTRY DECODED OUT OF A CONTAINER, NOT OF A VIEW: the view
	 * is the parent's own bytes with a few runs changed, so it is the size of an object the scan
	 * already holds whole (a root is not under the cap), and refusing it for the cap read
	 * "Limit reached" on every PE or ELF over 16 MiB whose decode changed a byte (BE-10:
	 * corp300/146_145.bin, 22.4 MB; both scan clean with --max-object 128 MiB). So for this one
	 * child the cap is the view's size at least; the produced-bytes budget and the resident
	 * ceiling, which are the tree's, are asked as before (norm_fits) and still refuse.
	 */
	{
		const uint64_t cap0 = sc->ledger.obj_cap;

		if (cap0 < w->n)
			sc->ledger.obj_cap = w->n;
		if (norm_fits(sc, w)) {
			kof_mod_unpack_mode(ctx, 1);
			norm_declare(sc, ctx, w);
			norm_send_child(sc, ctx, buf, w);
			kof_mod_unpack_mode(ctx, 0);
		}
		sc->ledger.obj_cap = cap0;
	}
}

void sx_norm_emit(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
		      kof_buf buf)
{
	struct norm_work w;
	uint32_t views0 = sc->child.n_lvl[KOF_LEVEL_NORMALIZE];

	memset(&w, 0, sizeof w);
	w.sc = sc;
	norm_emit_work(sc, ctx, buf, &w);
	KOF_TRACE("[norm] emit done: %s\n", sc->child.n_lvl[KOF_LEVEL_NORMALIZE] > views0 ? "a view was produced" : "no view was produced");
	/* The decrypted ranges went into this view (norm_decode); one not made reports them at the object's end. */
	if (sc->child.n_lvl[KOF_LEVEL_NORMALIZE] > views0)
		sc->store.patch_carried = 1;
	sx_endian_finish(sc, ctx, buf, &w.en, sc->child.n_lvl[KOF_LEVEL_NORMALIZE] > views0);
	kgenome_endian_plan_free(&w.en.plan);
	/* The boundary table and the description's copy outlive every early
	 * return above; they are released here, once. */
	norm_free_all(&w);
	oc_scan_release(sc, (uint64_t)w.cap_mark * sizeof *w.mk + (uint64_t)w.cap_fixed * sizeof *w.fixed);       /* norm_tab_grow */
	free(w.mk);
	free(w.mk_to);
	free(w.img);
	free(w.fixed);
	free(w.rgn);
	free(w.rgn0);
}
