/*
 * scan_int.h - what the units of the scanner share with each other, and with
 * nothing else.
 *
 * scan.c used to be one file of six thousand lines, and "this stage owns this
 * state" had stopped being checkable: walking a tree, opening an object,
 * normalising it, matching it and naming the verdict sat in one translation
 * unit, every part with a `static` helper the others reached for. The units
 * are split by WHICH STAGE of the pipeline they are, and each says in its first
 * lines what that is. A helper two units need is declared HERE with the `sx_`
 * prefix that marks it as internal to this family. Nothing outside scanners/
 * includes this header.
 */

#ifndef KOF_SCAN_INT_H
#define KOF_SCAN_INT_H

#include "scan.h"
#include "scan_routine.h"

#include <pthread.h>

/*
 * Iterative, with its own stack of pending directories.
 *
 * Not recursive, and no depth ceiling: a filesystem may legally be deeper than any
 * number picked here, and putting the limit on the C stack makes the failure mode a
 * stack overflow - a crash, in a library, out of a directory tree. On the heap, running
 * out is reported instead. max_depth is policy for callers who want it, not a safety
 * net: with 0 the walk ends where the kernel refuses a path (PATH_MAX), and that
 * refusal is counted in `unreadable`.
 *
 * Paths grow rather than living in a fixed buffer, so an over-long one fails visibly
 * instead of being skipped without a word.
 */
struct pending {
	char    *path;
	uint32_t depth;
};

/*
 * The work queue of a parallel walk: paths in, one worker each takes one out.
 *
 * BOUNDED, and that is the only interesting decision in it. An unbounded queue
 * would let the producer run the whole directory tree ahead of the workers and
 * hold every path in the tree at once - 14 000 strings here, and no bound at all
 * on a larger one. A bound makes the producer wait when the workers are behind,
 * which is exactly when it should.
 *
 * A ring of pointers rather than a list: the paths are strdup'd by the producer
 * and freed by whoever takes them, so ownership moves with the pointer and there
 * is nothing to walk on shutdown but the slots still holding one.
 */
struct mtq {
	pthread_mutex_t lock;
	pthread_cond_t  can_put, can_take;
	char          **slot;
	size_t          cap, head, tail, n;
	int             closed;      /* the producer has finished enumerating */
	int             aborted;     /* a callback asked to stop */
};

struct walk {
	struct kof_scanner *sc;
	const struct kof_scan_option *opt;
	kof_on_object cb;
	void *user;

	struct pending *stack;
	size_t          n, cap;

	char   *path_buf;     /* reusable, holds the entry currently being examined */
	size_t  path_cap;

	int      aborted;
	int      out_of_memory;
	uint64_t objects;
	/* Of `objects`, the ones whose name could not be allocated: counted, scanned, and
	 * never handed to the callback - see walk_result. */
	uint64_t undelivered;
	/* Unreadable names the PRODUCER of a parallel walk met. It may not write a
	 * worker's scanner while that worker is scanning with it, so it counts here
	 * and the total is added to scs[0] once the workers have joined. Zero and
	 * unused in a single threaded walk, which counts straight into the scanner
	 * - see sx_note_unreadable. */
	uint64_t unreadable;
	/* Set when the walk abandoned part of the file it was in the middle of: the
	 * children still waiting when the callback asked to abort. Such a file was
	 * not examined, so it is not offered to the cache as clean. */
	int      incomplete;
	/* Objects that reported something, or that the scan could not finish.
	 * Read across one file by scan_file - see the note there on why a file
	 * with either is never remembered. */
	uint64_t found;
	/* Of the file being scanned: whether an object had a verdict, and how many
	 * verdict events the host was given - the engine's check that what a roll-up
	 * counts was delivered (sx_scan_file, kof_stats.verdict_lost). */
	int      file_reported;
	uint64_t file_events;

	/* Set only on the producer of a parallel walk: where a regular file goes
	 * instead of being scanned here. NULL in every single threaded walk, and
	 * the one branch that tests it is the whole difference between them. */
	struct mtq *q;

	/* The file whose tree is being scanned, for the duration of scan_tree: what
	 * kof_src_cut is asked about. NULL between files. */
	struct kof_objsrc *root;
};

/* ---- the walk (scan_walk.c, for now scan.c) ------------------------------- */
int  sx_push_dir(struct walk *w, const char *path, size_t len, uint32_t depth);
void sx_read_dir(struct walk *w, const char *dir, uint32_t depth);
void sx_scan_file(struct walk *w, const char *path);

/* Whether the object in hand opened into something - a container's member, an
 * unpacked image - and so is not the subject: a normalised view is the object
 * written down again and an embedded object (a carve, an island) is a thing it
 * holds, neither counts. Read off the levels the children carry (n_lvl). The one
 * place this is asked. */
static inline int sx_opened(const struct kof_scanner *sc)
{
	return sc->child.n_lvl[KOF_LEVEL_CONTAINER] + sc->child.n_lvl[KOF_LEVEL_UNPACK] > 0;
}

/* The end of a module's turn: the infected spans it marked, out to the result. */
void sx_mod_end(struct kof_scanner *sc, struct kof_result *res);

/* ---- one object (scan.c) --------------------------------------------------- */
void sx_scan_object(struct kof_scanner *sc, kof_buf buf,
		    const struct kof_scan_option *opt, struct kof_result *out,
		    uint32_t pdepth,
		    const char *inherit_predict, uint8_t as_fmt);

/* ---- the parallel walk (scan_mt.c) ---------------------------------------- */
void sx_mtq_put(struct walk *w, const char *path, size_t len);

/* ---- the verdict (scan_verdict.c) ---- */
/* The object's verdict from the diseases it has, into the result. */
void sx_verdict_make(struct kof_scanner *sc, const struct kof_obj_ctx *ctx,
		     struct kof_result *res);
/* An unfinished analysis with nothing found becomes a limit, or a moot analysis. */
void sx_verdict_gap(struct kof_scanner *sc, const struct kof_obj_ctx *ctx,
		    struct kof_result *res, int incomplete);

/* ---- the normalised view (scan_norm*.c) ------------------------------------ */

/*
 * THE SAME EXECUTABLE, SAID PLAINLY, AS ONE CHILD.
 *
 * A UTF-16 marker is the same letters with a zero between each one, so an
 * ASCII pattern does not match it; a long run of padding is bytes every rule
 * is swept across for nothing. executables.h turns both into a shorter view
 * that says the same thing, and this is where that view becomes an object.
 *
 * A CHILD, NEVER A REWRITE. The parent keeps every byte and every offset it
 * had: cure_patch writes the file at an offset, kof_find_str_where hands a
 * module an offset to read a layout from, and a module author has no way to
 * know which view an offset came from. So the view gets its own object with
 * its own offset space and its own name, which is what the scan tree is for.
 *
 * ONE CHILD AND NOT ONE PER REGION. The presence table is 32MB built per
 * object, so N children cost N builds; one child costs one. The view is the
 * whole object normalised rather than a bag of pieces, so the ranges inside it
 * still mean what they meant.
 *
 * WHAT IT IS WORTH, measured before it was written: 2.6% of bytes on 293 ELF64
 * from /usr/bin and 1.1% on 1129 PE. That is not the reason it is here - the
 * reason is the wide marker and, later, the decoded payload - and the floor
 * below exists so the 97% of objects with nothing to gain do not pay for a
 * copy to find that out.
 */
#define NORM_MIN_OBJ   (4u << 10)   /* below this there is nothing to save */

/*
 * The executable region, in the one bit ELF and PE agree on: KGENOME_SCAN_ELF_CODE
 * and KGENOME_SCAN_PE_CODE are both 1u << 2. Written as the bit rather than as
 * either name because norm_emit serves both formats and naming one of them
 * would read as though the other were an oversight.
 */
#define NORM_CODE_MASK     (1u << 2)

/* 7.5 bits per byte, which is DENSE_EIGHTHS in emu_unpack_gate.c and is measured
 * there. Not shared through a header: the two are the same number for the same
 * reason rather than one derived from the other, and a later measurement may
 * move one without moving the other. */
#define NORM_DENSE_EIGHTHS 60u

/*
 * THE PARENT'S REGIONS, GATHERED SO THE VIEW CAN CARRY THEM.
 *
 * One entry per extent rather than per region, because a region is a list: an
 * ELF with three executable segments has three CODE extents and a view that
 * named one of them would hide the other two.
 *
 * Bits 1 to 7, which covers both vocabularies - an ELF names five kinds and a
 * PE seven, and both number from 1. Bit 0 is KOF_SCAN_ALL, which is the whole
 * object and needs no carrying; the symbol bits are 30 and 31 and are extents
 * over the canonical RECORDS, not over the file, so no byte of this buffer is
 * ever theirs.
 */
#define NORM_RGN_BITS 7u

/*
 * WHICH OF THEM MUST NOT MOVE, AS A BIT PER BYTE.
 *
 * HEADERS and CODE, and the two share their bit numbers across the formats -
 * KGENOME_SCAN_ELF_HEADERS and KGENOME_SCAN_PE_HEADERS are both 1u << 1, CODE both
 * 1u << 2 - so one test serves an ELF and a PE without asking which this is.
 * That is a coincidence of two independent choices and not a rule, so it is
 * checked here rather than relied on silently.
 */
#define NORM_KEEP_MASK ((1u << 1) | (1u << 2))

/* ---- the normalised view (scan_norm*.c) ---- */
void sx_norm_emit(struct kof_scanner *sc, struct kof_obj_ctx *ctx,       kof_buf buf);
/* The view's DECRYPT step: the ranges a module declared (scan_norm_patch.c; kept in the object's store, kind KOF_STORE_PATCH). */
void sx_norm_patch_apply(const struct kof_scanner *sc, uint8_t *dst, uint64_t dn, const uint8_t *keep);
void sx_norm_patch_end(struct kof_scanner *sc);
uint32_t sx_norm_gather(struct kof_obj_ctx *ctx, struct kof_src_region *r, uint32_t cap);
void sx_bits_set(uint8_t *b, uint64_t from, uint64_t to);
void sx_norm_keep_bits(uint8_t *keep, uint64_t n, const struct kof_src_region *r,
		       uint32_t nr, uint32_t keep_mask);
void sx_norm_keep_exec(uint8_t *keep, uint64_t n, const struct kgenome_elf_info *e,
		       const struct kof_src_region *r, uint32_t nr);
void sx_norm_keep_exec_pe(uint8_t *keep, uint64_t n, const struct kgenome_pe_info *e,
			  const struct kof_src_region *r, uint32_t nr);
struct sx_endian;
struct kgenome_offmap;
uint32_t sx_norm_syms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint8_t *out,
		      uint32_t cap);


/* ---- stages of one object (scan.c and the stage units) ---- */
int sx_prefilter(const struct kof_module *m, const struct kof_obj_ctx *ctx,
		      uint32_t present, struct kof_stats *st,      struct kof_result *out);
void sx_need_multi(struct kof_scanner *sc, struct kof_obj_ctx *ctx);
/* A string identified and decoded is declared: minhash (when long enough) then the pattern search; not kept (scan_feed.c). */
void sx_string_declare(struct kof_scanner *sc, struct kof_obj_ctx *ctx, const uint8_t *p, uint64_t n);
/* Who reads a declared string (scan_feed.c): a STRING similarity block, a STRING pattern table; 0 when none. */
#define SX_STRING_BLOCKS   1u
#define SX_STRING_PATTERNS 2u
unsigned sx_string_readers(const struct kof_scanner *sc);
void sx_need_mutation(struct kof_scanner *sc, struct kof_obj_ctx *ctx);
int sx_script_forms(struct kof_scanner *sc, const struct kof_obj_ctx *ctx,
		    const struct kof_scan_option *opt, uint32_t pdepth);
/* The SCORE stage (scan_forms.c): the obfuscation scores of a script object into out->obf, once; and the per-object release of what it holds. */
void sx_script_score(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b, struct kof_result *out);
void sx_script_score_drop(struct kof_scanner *sc);
/*
 * WHERE THE OPEN STAGE IS FOR ONE OBJECT. One value, not a flag per question:
 * FRESH until the first step asks, then REFUSED (the gate said no), ACTIVE
 * (modules are being asked), FAMILY (the predicted family opened it, so the
 * general steps are skipped) or DONE (sx_open_end has run).
 */
enum kof_open_state {
	KOF_OPEN_FRESH = 0,
	KOF_OPEN_REFUSED,
	KOF_OPEN_ACTIVE,
	KOF_OPEN_FAMILY,
	KOF_OPEN_DONE
};

struct kof_open {
	enum kof_open_state state;
	int                 applies;    /* something wanted to open this object */
};

/* The recovering modules, on every object: no gate, no chain, nothing produced.
 * See KOF_ANALYZE_RECOVER. */
void sx_recover(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
		const struct kof_scan_option *opt, struct kof_result *res);
struct kof_pipeline;
void sx_open_step(struct kof_pipeline *p);
uint32_t sx_open_end(struct kof_scanner *sc, struct kof_obj_ctx *ctx,
		     const struct kof_scan_option *opt, struct kof_open *o);
int sx_inherit_image(struct kof_scanner *sc, struct kof_obj_ctx *ctx);
void sx_identify(struct kof_scanner *sc, kof_buf buf, struct kof_obj_ctx *ctx,
		      uint8_t as_format, const void *as_view, uint32_t as_view_len);
/*
 * What an object held in memory the FILE sized - the tables of its parsed view (zip, pdf:
 * struct kof_view_ops) and the extent buffers that grew for it - given back when the object
 * is done, so what the ledger was charged is held for one object and no longer.
 * sx_walk_check is asked after an unpack module of such a format has run: was its table
 * read? A module built for the layout before the tables were dynamic reads an empty one
 * and opens nothing; the object is reported, not passed as examined.
 */
void sx_views_release(struct kof_scanner *sc);
void sx_ext_release(struct kof_scanner *sc);
void sx_walk_check(struct kof_scanner *sc, const struct kof_obj_ctx *ctx,
		   const struct kof_module *m);
/* The static library's spans of the object (sc->cur.lib), made once per object (latch KOF_OL_LIB): step 2 (oc_contents), or an earlier reader's ask. */
void sx_lib_facts(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf buf);
uint32_t sx_declared_resolve_scan(const struct kof_obj_ctx *ctx, uint32_t scan_mask,
				  struct kof_range *out, uint32_t max_out);
uint32_t sx_regions_present(const struct kof_obj_ctx *ctx, uint32_t wanted);
/* The regions KOF_SCAN_ALL ("anywhere in the object") stands for in this object's parse: every region its parser offers (scan_facts.c). */
uint32_t sx_regions_of_all(const struct kof_obj_ctx *ctx);
uint32_t sx_sym_halves_present(const struct kof_obj_ctx *ctx, uint32_t wanted);
void sx_dense_code_unread(struct kof_scanner *sc, const struct kof_obj_ctx *ctx);
struct kof_scan_cut;
void sx_feed_cut(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, uint32_t present,
		 struct kof_scan_cut *cut);
void sx_mutation_feed(struct kof_scanner *sc, struct kof_obj_ctx *ctx, uint32_t present);
/* Is any block rule loaded: the one reader of a rendering's functions. */
int sx_mutation_loaded(const struct kof_scanner *sc);
void sx_mod_begin(struct kof_scanner *sc, const struct kof_module *m);
const struct kof_module *sx_derived_by(const struct kof_scanner *sc);

/* ---- ceilings the unpack stage and scan.c share --------------------------- */

/*
 * HOW MANY LAYERS OF PACKING THE INTERPRETER WILL GO THROUGH.
 *
 * Counted in PACKER layers, not tree depth - a tar inside a tar is not two
 * layers of packing, and pdepth already makes that distinction for the
 * heuristic. Emulator output is marked as a packer's, so it adds a layer like
 * any other unpacked payload.
 *
 * Two, because a packer wrapped in another packer is a real thing and a third
 * layer has not been seen: no object in the malware corpus reaches even the
 * second by this route. The reason for a ceiling at all is cost - each layer is
 * its own budget, up to 256 million instructions, so an object crafted to nest
 * could otherwise spend minutes of a scan on itself.
 */
#define EMU_MAX_PACKER_DEPTH 1u

/* ---- the pipeline (scan_pipeline.c) ------------------------------------------- */
/*
 * THE STAGES OF ONE OBJECT, in the order they run. Each is a row of the pipeline
 * table in scan_pipeline.c with a function that takes the object's kof_pipeline.
 *
 * The opening steps are the module ABI's own (enum kof_analyze) and keep its
 * order; what is new is that the rest of the object's life has names too, so a
 * module could say WHERE it runs instead of the engine deciding by which loop
 * happened to call it. Detectors are not all at the end: a detector that is
 * about what an unpacker produced runs between steps, and the table is what lets
 * that be a declaration and not another loop.
 */
enum kof_stage {
	KOF_STAGE_FACTS = 0,    /* step 1: the header - identify, declared regions; the host */
	KOF_STAGE_SCORE,        /* a script's obfuscation scores, as written      */
	KOF_STAGE_RECOVER,      /* what the object hides about itself - reported  */
	KOF_STAGE_DETECT,       /* detectors on the object as it arrived          */
	KOF_STAGE_EXAMINE,      /* what it asks of the engine, before it is opened */
	KOF_STAGE_UNWRAP,       /* the opening steps, in enum kof_analyze order   */
	KOF_STAGE_UNPACK,
	KOF_STAGE_DECRYPT,
	KOF_STAGE_CARVE,
	KOF_STAGE_CONTENTS,     /* step 2: the object's tables, after the unpack call - the host's own, no module */
	KOF_STAGE_EMBED,        /* the objects the host holds in its variables - the host's own, no module */
	KOF_STAGE_NORMZ,        /* the object said plainly - the host's own      */
	KOF_STAGE_SIMILAR,      /* similarity detectors, on the object that is left */
	KOF_STAGE_SCRIPT,       /* the second form of a script                    */
	KOF_STAGE_SERVE,        /* what the engine completed, declared            */
	KOF_STAGE_ANALYSE,      /* the analysis a declaration asked for           */
	KOF_STAGE_PUBLISH,      /* what the object's own scan leaves in the result */
	KOF_STAGE_VERDICT,      /* what the diseases make: the object's verdict   */
	KOF_STAGE_REPORT,       /* what each diagnose made of it - on request     */
	KOF_STAGE_COUNT
};

/*
 * EVERYTHING ONE OBJECT'S STAGES HAND EACH OTHER, in one record that lives for
 * the object and no longer. It replaces the locals of what was one function of
 * five hundred lines and the loose scanner fields that carried the same facts
 * between the parts of it: a stage reads what it needs from here and writes what
 * the next one needs here, and the table in scan_pipeline.c is the only thing that
 * says which stage follows which.
 */
struct kof_pipeline {
	/* inputs, fixed for the object */
	struct kof_scanner              *sc;
	const struct kof_scan_option    *opt;
	struct kof_result               *out;
	kof_buf                          buf;
	uint32_t                         pdepth;
	const char                      *inherit_predict;
	uint8_t                          as_fmt;
	/* the object's context, built by FACTS */
	struct kof_obj_ctx               ctx;
	uint8_t                          inherited; /* the image (format, arch, subtype...) came from a declared description: the metadata step was sx_inherit_image */
	uint32_t                         present;   /* regions and symbol halves that exist */
	/* what EXAMINE collected */
	uint32_t                         want;
	const char                      *predict;
	/* where the pipeline is, and where the OPEN stage is for this object */
	enum kof_stage                   stage;
	enum kof_analyze                 step;
	struct kof_open                  open;
	/* What the current GROUP of chain rows has produced is measured from these
	 * (group_yielded: the object was opened into children that are not carves). */
	uint32_t                         kids0, carved0;
};

void sx_obj_begin(struct kof_scanner *sc);

#endif /* KOF_SCAN_INT_H */
