#define _GNU_SOURCE
#include "kv.h"
#include "kv_decl_private.h"
#include "../libkofeng/analyzers/parsers/scripts/script_route.h"


/*
 * THE TABLE'S ROWS are units the engine cut - see kof_scan_mutation_units, which
 * the scanner feeds from - so a block made here is a unit the scanner will
 * sketch. A function when the object's symbols (or, with none, its call targets)
 * name them, a content-defined piece or a string cluster otherwise; what touches
 * the static library is cut on its own side.
 */
struct mtn_slot {
	uint32_t mask, n, quota, taken, stride;
	uint64_t bytes, seen;
};

struct mtn_cut {
	struct view *v;
	struct object *o;
	const struct kof_parser *fp;
	struct mtn_slot slot[MTN_MAX_REGION];
	uint32_t n_slot;
};


/* ---- mutation mode: blocks a researcher marked ------------------------------- */



/* Is any block in the list one carried from another sample - which is the only
 * thing the score column has a number for. */
int mtn_kept_any(const struct view *v)
{
	uint32_t i;

	for (i = 0; i < v->ed.dr.n_blk; i++)
		if (v->ed.dr.blk[i].kept)
			return 1;
	return 0;
}

/*
 * WHICH BLOCK COVERS THE BYTE THE MENU WAS OPENED ON.
 *
 * menu_off IS ALREADY A FILE OFFSET, and this used to map it again.
 *
 * Both places that set it - the hex pane's right click and the panel's
 * selection - store view_map(...) of the row they were on, so the conversion
 * from what the pane was showing to where it is in the file has already
 * happened. A block records a file offset too, so the two are directly
 * comparable and there is nothing left to convert.
 *
 * Mapping twice was invisible on the whole object, because a node covering all
 * of it has ONE extent and view_map is then the identity. On a REGION it was
 * not: the file offset went back through that region's runs and came out
 * somewhere no block covers, so "Which mutation block" greyed itself out - the
 * item is offered only when there is an answer - and the feature looked as
 * though it had never been wired up at all.
 *
 * mtn_lit_at goes the other way, from a block's file offset to a place on the
 * screen, and it still needs view_unmap. The two are not symmetric because
 * only one of them starts from something the pane measured.
 *
 * n_blk when nothing covers it, which is most bytes of most objects.
 */
uint32_t mtn_at_byte(const struct view *v)
{
	uint64_t fo = v->menu_off;
	uint32_t i;

	if (fo == KGENOME_BROKEN)
		return v->ed.dr.n_blk;
	for (i = 0; i < v->ed.dr.n_blk; i++) {
		const struct mtn_block *b = &v->ed.dr.blk[i];

		if (b->len && fo >= b->off && fo < b->off + b->len)
			return i;
	}
	return v->ed.dr.n_blk;
}

/*
 * Is this REGION offset inside a lit block, and in what colour.
 *
 * Region offsets rather than file offsets because that is what the hex pane
 * walks; a block records the file offsets it was cut from, so the comparison
 * happens in one space after view_unmap. NULL when nothing lit covers it.
 */
const char *mtn_lit_at(const struct view *v, uint64_t rgn_off)
{
	uint32_t i;

	for (i = 0; i < v->ed.dr.n_blk; i++) {
		const struct mtn_block *b = &v->ed.dr.blk[i];
		uint64_t lo;

		if (!b->lit || !b->len)
			continue;
		lo = view_unmap(v, b->off);
		if (lo == KGENOME_BROKEN)
			continue;
		if (rgn_off >= lo && rgn_off < lo + b->len)
			return mtn_colour[b->colour % MTN_COLOURS];
	}
	return NULL;
}

/*
 * Mark the current hex selection as a block.
 *
 * The hashes are taken NOW, from the bytes on screen, so the table can say what
 * the span is worth before the author commits to it. A span that yields eleven
 * hashes cannot be a rule - KGENOME_MUTATION_MIN_HASH is sixteen - and the honest
 * moment to say so is while the selection is still there to widen.
 */
static int mtn_mark(struct view *v, const struct object *o,
		    uint64_t lo, uint64_t hi, uint32_t mask, const char *rgn,
		    const char *rgn_enum, uint8_t side,
		    const char *sym, const struct kgenome_func *first)
{
	struct mtn_block *b;
	uint64_t len;
	const uint8_t *base = o->buf.p;
	const uint64_t base_n = o->buf.n;

	if (lo >= hi || lo >= base_n || !blk_reserve(&v->ed, v->ed.dr.n_blk + 1u))
		return 0;
	len = hi - lo;
	if (len > base_n - lo)
		len = base_n - lo;

	b = &v->ed.dr.blk[v->ed.dr.n_blk];
	memset(b, 0, sizeof *b);
	/* Which half of the object this came from, carried with it from here to
	 * the panel and into the generated rule - see enum kgenome_mutation_side. */
	b->side = side;
	b->off = lo;
	/* Filled below; the duplicate test needs the hashes first - see the
	 * end of this function. */
	b->len = len;
	b->mask = mask;
	snprintf(b->rgn, sizeof b->rgn, "%s", rgn ? rgn : "ALL");
	snprintf(b->rgn_enum, sizeof b->rgn_enum, "%s",
		 rgn_enum ? rgn_enum : "KOF_SCAN_ALL");
	if (sym)
		snprintf(b->sym, sizeof b->sym, "%s", sym);
	/*
	 * A FUNCTION UNIT IS A ROW WITH A CFG SIGNATURE, or the reason it has none. The engine signs it (kof_cfgsign_function: the same function
	 * the scanner's feed calls, with the same floor), and this only keeps what it answered: the keys as the row's hashes, the fold as its id.
	 * A unit below the floor (or undecodable, or of an architecture with no rules) stays listed and unsigned: `sig` NONE, no hashes, no id, and
	 * `why` says which state the engine reported. It is never a duplicate of another row and cannot be ticked into a rule.
	 */
	if (first) {
		b->fn_off = first->off;
		b->fn_len = first->len;
	}
	/* A FUNCTION UNIT HAS NO SIGNATURE (kgenome_mutation_signature: KGENOME_MUTATION_SIG_NONE, CFG signing disabled by the owner 2026-11-15): `sig` NONE, no hashes,
	 * no id - its hash cell is a dash and nothing is computed for it. It stays listed (its name opens the function's dialog, whose content is the lineage). */
	b->sig = (uint8_t)kgenome_mutation_signature(first);
	if (b->sig == KGENOME_MUTATION_SIG_NONE) {
		b->colour = (uint8_t)(v->ed.dr.n_blk % MTN_COLOURS);
		v->ed.dr.n_blk++;
		return 1;
	}
	/*
	 * DISABLED by the owner 2026-11-15: CFG and its hash are not used by the scan or the viewer; kept for re-enable.
	 * To re-enable: take this #if 0 out, with kof_cfgsign_function (analyzers/cfgsign.c) and kgenome_mutation_signature answering KGENOME_MUTATION_SIG_CFG.
	 * The code below is inside #if 0 (it holds comments, and C block comments do not nest).
	 */
#if 0 /* DISABLED by the owner 2026-11-15 (CFG) */
	if (kgenome_mutation_signature(first) == KGENOME_MUTATION_SIG_CFG) {
		struct kof_cfgsign cs;
		struct kof_cfgsign_req rq;

		memset(&rq, 0, sizeof rq);
		rq.ctx = &o->ctx;
		rq.data = o->buf;
		rq.off = first->off;
		rq.len = first->len;
		/* KNOWN DEFECT VIEWER-CFGSIGN-MTN (2026-12-10, R) [sev L]: the panel signs a function itself (kof_cfgsign_function): the signature is the engine's product and is already made by the scan's walk.
		 * Trigger: selecting a function in the Mutation panel. Effect: a signing request per function from the viewer, with its own decode when no walk is passed.
		 * Reproducer: none (read). Fix: read the function signatures the engine published for the object. */
		(void)kof_cfgsign_function(&rq, &cs);
		b->why = (uint8_t)cs.state;
		b->fn_blk = cs.sign.n_blk;
		if (cs.state == KOF_CFGSIGN_SIGNED) {
			memcpy(b->hash, cs.sign.key, (size_t)cs.sign.n_key * sizeof *cs.sign.key);
			b->n_hash = cs.sign.n_key;
			b->id = kof_mutation_fold(b->hash, b->n_hash);
		} else {
			b->sig = KGENOME_MUTATION_SIG_NONE;
		}
		b->colour = (uint8_t)(v->ed.dr.n_blk % MTN_COLOURS);
		v->ed.dr.n_blk++;
		return 1;
	}
#endif /* DISABLED by the owner 2026-11-15 (CFG) */
	b->n_hash = kgenome_mutation_unit_minhash(first, base + lo, len, b->hash);
	if (b->n_hash < kgenome_mutation_block_min(mask)) {
		/*
		 * A SPAN THAT CANNOT BE SCORED IS NOT A BLOCK.
		 *
		 * Listing it with a warning beside it was the first shape and
		 * it filled the table with padding: a run of zeroes is one
		 * distinct window however long it is, and an object's alignment
		 * gaps are most of what a carve produces. The list is what a
		 * reader can choose from, so what cannot be chosen is not in
		 * it.
		 */
		return 0;
	}
	b->id = kof_mutation_fold(b->hash, b->n_hash);
	{
		/*
		 * ONE BLOCK IS ONE ROW.
		 *
		 * Opening an infected file loads the rule that caught it, and
		 * the carve then finds the same span in the sample. Both would
		 * be rows about one block. What counts as the same block is
		 * kof_mutation_same_block's to say - see the note there on why it
		 * is not a comparison of ids.
		 */
		uint32_t d;

		for (d = 0; d < v->ed.dr.n_blk; d++) {
			struct mtn_block *o2 = &v->ed.dr.blk[d];

			if (!kof_mutation_same_block(o2->hash, o2->n_hash,
						   b->hash, b->n_hash))
				continue;
			/*
			 * AND THE ROW THAT IS ALREADY THERE LEARNS WHERE IT IS.
			 *
			 * A block loaded from a rule has no offsets - they
			 * belonged to the sample it was cut from - so its row
			 * showed a size of zero and could not be lit. The carve
			 * has just found it IN THIS FILE, which is the position
			 * it was missing. Its hashes and its score stay what the
			 * rule declared and what was measured against them; only
			 * the place is new.
			 */
			if (!o2->len) {
				o2->off = b->off;
				o2->len = b->len;
				snprintf(o2->rgn, sizeof o2->rgn, "%s",
					 b->rgn);
				snprintf(o2->sym, sizeof o2->sym, "%s", b->sym);
			}
			return 0;
		}
	}
	/* Cycled by position so neighbours never share - see mtn_colour. */
	b->colour = (uint8_t)(v->ed.dr.n_blk % MTN_COLOURS);
	v->ed.dr.n_blk++;
	return 1;
}

/*
 * CARVE THE OBJECT INTO BLOCKS. The engine's half of the job.
 *
 * Content defined boundaries, not fixed sizes: a cut chosen by a rolling hash
 * over the bytes reappears in the same place in a variant that had something
 * inserted before it, and a cut chosen by counting to four kilobytes does not.
 * That is the property the whole mode rests on - a block has to be recognisable
 * in the next sample, and a block whose edges move with every byte inserted
 * ahead of it is not.
 *
 * Per REGION, because a block is a place as much as a span - the region is what
 * a rule anchors to, and a cut that ran across the boundary between code and
 * data would produce a block belonging to neither.
 *
 * NO JUDGEMENT IS MADE HERE. Every block of the object is offered; which of
 * them identifies anything is the question the tick answers, and the one this
 * code is deliberately not qualified to.
 */
/*
 * THE BLOCK SIZES FOLLOW FROM THE SAMPLING RATE, they are not a taste.
 *
 * A block keeps the smallest KGENOME_MUTATION_MINHASH_K of its windows, so any span
 * of 23 varying bytes or more yields KGENOME_MUTATION_MIN_HASH of them and a large
 * one yields the same count. A run of padding is one window repeated and
 * collapses to a single distinct value however long it is.
 */
/*
 * THE SAME LIBRARY THE ENGINE WILL SEE - see lib_facts in the scanner.
 *
 * Not a convenience. The panel carves blocks and shows which side of enum
 * kgenome_mutation_side each one is on, and the engine decides that again when it
 * scores the rule that comes out. If the two worked the library out
 * differently, a block ticked here as the author's would be scored there as the
 * library's and the rule would match nothing - with nothing on screen to say
 * why.
 *
 * So the rule is stated once, in the same words: the marker tier only of a
 * STATIC build, because on a dynamic one its span runs between strings that are
 * the program's own, and the symbol tier of everything.
 */

static void obj_lib_find(const struct object *o, struct kgenome_regions *out)
{
	const struct kgenome_elf_info *e;
	struct kgenome_true_all spans;
	struct kgenome_regions_cfg rc;

	memset(out, 0, sizeof *out);
	if (!o || !o->info || o->ctx.format != KOF_FMT_ELF)
		return;
	if (!o->buf.p || !o->buf.n)
		return;
	e = (const struct kgenome_elf_info *)o->info;
	/* One place picks the tier - see kgenome_true_find_object. */
	memset(&rc, 0, sizeof rc);
	rc.size = o->buf.n;
	kgenome_true_find_object(o->buf, e, o->ctx.obj.tables, &spans);
	if (kgenome_regions_init(out, &rc) == KGENOME_OK)
		(void)kgenome_true_declare(&spans, out, NULL);
}

static struct mtn_slot *mtn_slot_of(struct mtn_cut *c, uint32_t mask)
{
	uint32_t i;

	for (i = 0; i < c->n_slot; i++)
		if (c->slot[i].mask == mask)
			return &c->slot[i];
	if (c->n_slot >= MTN_MAX_REGION)
		return NULL;
	memset(&c->slot[c->n_slot], 0, sizeof c->slot[0]);
	c->slot[c->n_slot].mask = mask;
	return &c->slot[c->n_slot++];
}

static int mtn_count_cb(void *user, uint32_t mask, uint64_t off, uint64_t len,
			uint32_t side, const struct kgenome_func *first)
{
	struct mtn_slot *s = mtn_slot_of(user, mask);

	(void)off; (void)side; (void)first;
	if (s) {
		s->n++;
		s->bytes += len;
	}
	return 0;
}

/* Rows per region: see the note in mtn_segment. */
static void mtn_share(struct mtn_cut *c, uint32_t format)
{
	uint32_t i, used = 0, left, big = 0;
	uint64_t total = 0;

	for (i = 0; i < c->n_slot; i++) {
		struct mtn_slot *s = &c->slot[i];

		if (kgenome_mutation_by_function(format, s->mask)) {
			s->quota = s->n;
			continue;
		}
		s->quota = 1;
		used++;
		total += s->bytes;
		if (s->bytes > c->slot[big].bytes ||
		    kgenome_mutation_by_function(format, c->slot[big].mask))
			big = i;
	}
	left = MTN_DATA_BLOCKS > used ? MTN_DATA_BLOCKS - used : 0u;
	for (i = 0; i < c->n_slot && total; i++)
		if (!kgenome_mutation_by_function(format, c->slot[i].mask))
			c->slot[i].quota += (uint32_t)
				((uint64_t)left * c->slot[i].bytes / total);
	if (total) {
		uint32_t sum = 0;

		for (i = 0; i < c->n_slot; i++)
			if (!kgenome_mutation_by_function(format, c->slot[i].mask))
				sum += c->slot[i].quota;
		if (sum < MTN_DATA_BLOCKS)
			c->slot[big].quota += MTN_DATA_BLOCKS - sum;
	}
	for (i = 0; i < c->n_slot; i++) {
		struct mtn_slot *s = &c->slot[i];

		s->stride = s->quota && s->n > s->quota
			  ? (s->n + s->quota - 1u) / s->quota : 1u;
	}
}

static int mtn_take_cb(void *user, uint32_t mask, uint64_t off, uint64_t len,
		       uint32_t side, const struct kgenome_func *first)
{
	struct mtn_cut *c = user;
	struct mtn_slot *s = mtn_slot_of(c, mask);
	const char *rn, *lbl;
	char sym[sizeof ((struct mtn_block *)0)->sym];

	/* A refused allocation ends the walk and the draft says so (blk_reserve). */
	if (!blk_reserve(&c->v->ed, c->v->ed.dr.n_blk + 1u))
		return 1;
	if (!s || s->taken >= s->quota || s->seen++ % s->stride)
		return 0;
	s->taken++;
	rn = (c->fp && c->fp->region_name && mask != KOF_SCAN_ALL)
	   ? c->fp->region_name(mask) : NULL;
	lbl = rn ? kof_region_label(rn) : "ALL";
	/* The row's name is the engine's one decision (kof_unit_name, funcs.h): a function's name, a script piece's block_<line>,
	 * or the function that holds a piece of code - the hashed piece, which had none (MTN-NAME-1). It does not make the row a
	 * function row: `first` is passed on as it came. */
	{
		const struct kgenome_func_set *fs = mtn_funcs(c->v, c->o);    /* (first: it makes the object's walk, the holder below) */
		const struct kof_unit_name_req nq = { fs, first, off, len, c->o->ctx.format, c->o->sym, c->o->sym_n,
						      c->o->buf.p, c->o->buf.n, c->o->walk };

		(void)kof_unit_name(&nq, sym, sizeof sym);
	}
	mtn_mark(c->v, c->o, off, off + len, mask, lbl, rn,
		 (uint8_t)side, sym, first);
	return 0;
}

/*
 * The object's functions, built once - see kgenome_diag_funcs_of. A normalised view
 * has no headers to build them from, so they are its parent's, found again in
 * its bytes: the same kgenome_funcs_remap the scanner maps them with when it makes
 * the view, so the table lists the units the scanner will sketch.
 *
 * A SCRIPT builds through kof_script_funcs_build (script_route.h), the same engine-side
 * adapter objctx_diag.c's funcs_of calls, so the viewer's live carve and the scanner's feed read
 * one function table for one object, not two independently written ones (rule 2): PHP only
 * today, see celllysis/script_funcs.c's own header for what is not yet covered.
 *
 * LIMIT (2026-11-16, partition from metadata only): the Blocks table lists every entry of this table as a function row, and does not show the entry's trust
 * (funcs.h enum kgenome_fn_trust) or its further ranges (kgenome_funcs_range): an object with no function metadata shows ONE row per code extent named
 * block_<offset> (trust none: an unpartitioned extent, not a function), and a function with a chained .pdata part far from its body shows its first range.
 * kofexaminer --blocks prints both (trust=, ranges=). Showing them here is a UI change for the owner to ask for (no column was added).
 * Round 4: a NONE unit holds the starts the start-only tables declare (kgenome_funcs_starts_in: the entry, init arrays, exports, exidx rows...); the
 * table lists the unit once and does not show those starts (limit; kofexaminer --blocks prints their count, starts=).
 */
const struct kgenome_func_set *mtn_funcs(struct view *v, struct object *o)
{
	if (!o->funcs_done) {
		o->funcs_done = 1;
		if (o->ctx.format == KOF_FMT_SCRIPT) {
			kof_script_funcs_build(&o->ctx, o->buf.p, o->buf.n, &o->funcs);
		} else if (o->n_rgn) {
			const struct object *anc[MAX_OBJ];
			uint32_t n = obj_ancestors(v, o, anc, MAX_OBJ);

			/* KNOWN DEFECT E29-UNITNAME-VIEW (2026-12-08, R) [sev L]: a normalised view gets no walk here (its functions are the parent's remapped), so
			 * kof_unit_name finds no holder for a view's hashed piece and the row has no name (E29 removed the table-holder path). Trigger: the Blocks
			 * table of a normalised view. Effect: a piece row there is unnamed (function rows keep their names). Reproducer: none (read).
			 * Fix: map the piece's offset to the parent through the view's offmap and ask the parent's walk (kgenome_diag_walk_fn_of on o->walk of par). */
			if (n) {
				struct object *par = &v->obj[anc[n - 1u] - v->obj];

				const struct kgenome_obj *pobj;

				pobj = &(&par->ctx)->obj;
				kgenome_diag_funcs_of_view(pobj, par->buf,
						       mtn_funcs(v, par), o->buf,
						       &o->funcs);
			}
		} else {
			const struct kgenome_obj *gobj;

			gobj = &(&o->ctx)->obj;
			/* the walk the table is made with is KEPT with the object: the holder of a piece is the walk's function (kof_unit_name, E29) - one walk,
			 * made here on request, not a second one for the names */
			o->walk = kgenome_diag_walk_new();
			kgenome_diag_funcs_with_walk(gobj, o->buf.p, o->buf.n, o->walk, &o->funcs);
		}
	}
	return &o->funcs;
}

void mtn_segment(struct view *v)
{
	struct object *o = cur_obj(v);
	const struct kof_parser *fp;
	uint32_t keep = 0, i;
	struct mtn_cut cut;
	struct kgenome_regions lib;

	/*
	 * TICKED BLOCKS ARE CARRIED, everything else is carved again.
	 *
	 * Moving to another sample is the measurement: the blocks chosen on the
	 * first one are fed to the second, and the score column finally says
	 * something other than a hundred. What is not ticked was the engine's
	 * suggestion about the object being left behind and has no business in
	 * a list about this one.
	 */
	for (i = 0; i < v->ed.dr.n_blk; i++) {
		if (!v->ed.dr.blk[i].picked)
			continue;
		blk_moved(&v->ed, i, keep);
		v->ed.dr.blk[keep] = v->ed.dr.blk[i];
		v->ed.dr.blk[keep].kept = 1;
		v->ed.dr.blk[keep].lit = 0;   /* its offsets are another file's */
		v->ed.dr.blk[keep].off = 0;
		v->ed.dr.blk[keep].len = 0;   /* so mtn_mark can learn where it is HERE */
		keep++;
	}
	v->ed.dr.n_blk = keep;
	v->mtn_scored = 0;
	if (!o || !o->buf.p || !o->buf.n || !v->ext2)
		return;
	/*
	 * A NORMALISED VIEW HAS ITS BLOCKS TOO: the scanner feeds it on its own
	 * bytes - see sx_mutation_feed - so the rows here are the units it will
	 * sketch. Its functions are its parent's, found again in its bytes
	 * (mtn_funcs); it has no library to place, the library having been moved
	 * to regions that are not offered.
	 */
	/*
	 * WHAT THIS OBJECT'S CARVE PRODUCED LAST TIME - see object.carve. Only
	 * when nothing is ticked, which is when the answer is identical.
	 */
	if (!keep && o->carve_done && o->carve) {
		/* All of it, or as many as the allocation took (blk_reserve has said so). */
		(void)blk_reserve(&v->ed, v->ed.dr.n_blk + o->n_carve);
		for (i = 0; i < o->n_carve && v->ed.dr.n_blk < v->ed.dr.cap_blk; i++)
			v->ed.dr.blk[v->ed.dr.n_blk++] = o->carve[i];
		/*
		 * AND THEIR SCORES CAME WITH THEM, which is not a shortcut.
		 * A block carved from this object scores a hundred on it BY
		 * CONSTRUCTION - every hash came out of these bytes, see the
		 * note on mtn_block.score - so re-running the matcher over the
		 * whole object would be measuring an arithmetic certainty.
		 * Only ever taken when nothing is ticked, so every row here is
		 * this object's own carve and there is nothing else in the
		 * table to have a real number.
		 */
		v->mtn_scores_known = 1;
		return;
	}
	/*
	 * THE REGION VOCABULARY, NOT THE OBJECT'S PARSER, and here the two are
	 * not the same thing.
	 *
	 * `fp` is used for one purpose in this function - naming a region bit,
	 * to label a block and to ask whether that region is excluded from
	 * hashing at all. A normalised view has no parser and its bits are the
	 * parent's, so taking o->fmt gave NULL: every block came out labelled
	 * "ALL", and kof_mutation_region_excluded was never consulted, so the
	 * regions that are deliberately not hashed were hashed.
	 */
	fp = obj_region_vocab(o);
	/* Where the library is, so no block is cut from it - see the note in
	 * the carve loop. Empty for anything that is not an ELF, and for an ELF
	 * this cannot place a library in, which is the same answer: cut
	 * nothing. */
	memset(&lib, 0, sizeof lib);
	/* Not on a view - its segment offsets are the parent's and are stale;
	 * see the same test where the scoring set is built. */
	if (!o->n_rgn)
		obj_lib_find(o, &lib);

	/*
	 * THE UNITS ARE THE ENGINE'S - kof_scan_mutation_units, the list the scanner
	 * feeds from - and so are the regions they come from and which of them are
	 * left out. What is the viewer's is only the size of the table: counted
	 * first, then every region gets a row for existing and a share of the rest
	 * by its bytes, the remainder to the largest, so a 3.85 MB CODE cannot
	 * leave DATA without a row. A region offered a function at a time keeps a
	 * row per unit. A region with more units than rows offers every n-th: the
	 * cut is the scanner's and does not move to fit a table. The ticked rows
	 * are not in the sum, so ticking one never moves where the next begins.
	 */
	memset(&cut, 0, sizeof cut);
	cut.v = v; cut.o = o; cut.fp = fp;
	{
		struct kof_ext_buf eb = kof_ext_fixed(v->ext2, KOF_SCAN_MAX_EXTENTS);
		const struct kof_scan_cut basis = { .funcs = mtn_funcs(v, o), .lib = &lib, .fixed = o->fixed, .n_fixed = o->n_fixed };

		/* KNOWN DEFECT VIEWER-UNITS-COUNT (2026-12-10, R) [sev L]: the Mutation panel counts the object's similarity units with its own pass (kof_scan_mutation_units): the viewer builds its own kof_obj_ctx (kofinspect.c identify) and calls an engine unit on it, so the object is analysed a second time outside the scan.
		 * Trigger: opening the panel on an object. Effect: a full walk of the units to count them, then another to take them (the next call).
		 * Reproducer: none (read). Fix: one engine answer holding the units (hash, place) and the match percents; the panel shows it. the viewer takes the engine's values (a hash, and for a match the percent), it does not run the analysis (CLAUDE.md 11). */
		kof_scan_mutation_units(&o->ctx, o->buf, ~0u, &basis, &eb, mtn_count_cb, &cut);
		mtn_share(&cut, o->ctx.format);
		/* KNOWN DEFECT VIEWER-UNITS-TAKE (2026-12-10, R) [sev L]: the same units are walked a second time to be taken (kof_scan_mutation_units): the count pass above has already produced them.
		 * Trigger: every open of the Mutation panel. Effect: the walk is paid twice per open and the viewer holds its own copy of the table.
		 * Reproducer: none (read). Fix: count and units in one answer, sized by the engine to what the object has (no second pass). */
		kof_scan_mutation_units(&o->ctx, o->buf, ~0u, &basis, &eb, mtn_take_cb, &cut);
	}
	/*
	 * AND KEPT, so arriving here again costs nothing - see object.carve.
	 * Only the rows this carve produced: a ticked one is the draft's and
	 * travels with it, not with the object.
	 */
	if (!keep && !o->carve_done) {
		o->carve_done = 1;
		if (v->ed.dr.n_blk) {
			o->carve = malloc(v->ed.dr.n_blk * sizeof *o->carve);
			if (o->carve) {
				memcpy(o->carve, v->ed.dr.blk,
				       v->ed.dr.n_blk * sizeof *o->carve);
				o->n_carve = v->ed.dr.n_blk;
			} else {
				o->carve_done = 0;   /* no room: ask again */
			}
		}
	}

	kgenome_regions_free(&lib);
}

/*
 * Score every marked block against the object on screen.
 *
 * THROUGH THE ENGINE'S OWN MATCHER, not a second implementation. The set is
 * built from the blocks this view holds and thrown away again - a few hundred
 * hashes, indexed in microseconds - and then fed exactly the way scan.c feeds
 * it: one pass per region a block asked for, and the region
 * resolved by the object's own parse.
 *
 * That matters more than it sounds. A viewer that computed a percentage its own
 * way would be showing an author a number the engine will not reproduce, and
 * the author would tune a threshold against it. The only defensible number here
 * is one produced by the code that will produce it later.
 *
 * Re-run only when the blocks or the object changed - see mtn_scored_obj.
 */
/*
 * THE SHAPE MEASURE, against the object the panel is showing.
 *
 * It answers the question its matcher asks, with the same call the matcher will
 * make at scan time - so a row that reads 64 is the number the generated rule
 * will see, not an approximation of it. Zero where the draft carries nothing to
 * compare against, which is the state a fresh draft is in.
 */


void mtn_rescore(struct view *v)
{
	struct kgenome_regions slib;
	struct kof_mutation_block *blk;
	uint32_t *pool;
	struct kof_mutation_set *set;
	struct kof_mutation_ctx ctx;
	struct object *o;
	uint32_t i, j, np = 0, nb = 0;

	if (!v->ed.dr.n_blk || !v->ext2)
		return;
	o = cur_obj(v);
	if (!o || !o->buf.p)
		return;
	/* On the heap: a table of thousands of blocks is megabytes, and the
	 * blocks in it hold at most KOF_MUTATION_MAX_HASH hashes each. */
	blk = malloc((size_t)v->ed.dr.n_blk * sizeof *blk);
	pool = malloc((size_t)v->ed.dr.n_blk * KOF_MUTATION_MAX_HASH * sizeof *pool);
	if (!blk || !pool) {
		free(blk);
		free(pool);
		return;
	}

	for (i = 0; i < v->ed.dr.n_blk; i++) {
		const struct mtn_block *b = &v->ed.dr.blk[i];

		v->ed.dr.blk[i].score = 0;
		/* A block too thin to score is not put in the set: the matcher
		 * refuses one and would refuse the whole set with it. */
		if (b->n_hash < kgenome_mutation_block_min(b->mask))
			continue;
		memset(&blk[nb], 0, sizeof blk[nb]);
		blk[nb].first_hash = np;
		blk[nb].n_hash = b->n_hash;
		blk[nb].scan_mask = b->mask;
		/* And the side, or a library block would be scored here by
		 * author-code windows and read as a number the engine will
		 * never reproduce - see enum kgenome_mutation_side. */
		blk[nb].side = b->side;
		for (j = 0; j < b->n_hash; j++)
			pool[np++] = b->hash[j];
		nb++;
	}
	if (!nb) {
		free(blk);
		free(pool);
		return;
	}

	/* The set borrows both arrays, so they are released after it is. */
	set = kof_mutation_build(blk, nb, pool, np);
	if (!set) {
		free(blk);
		free(pool);
		return;
	}
	if (!kof_mutation_ctx_init(&ctx, set)) {
		kof_mutation_set_free(set);
		free(blk);
		free(pool);
		return;
	}
	kof_mutation_begin(&ctx);
	/*
	 * THE ENGINE'S OWN FEED, with the library and the functions the engine
	 * would hand it: the number shown here is the one the scanner computes.
	 * Neither on a view - its headers describe its parent, so there is no
	 * library to place and no functions to name; see kgenome_mutation_units.
	 */
	memset(&slib, 0, sizeof slib);
	if (!o->n_rgn)
		obj_lib_find(o, &slib);
	{
		struct kof_ext_buf eb = kof_ext_fixed(v->ext2, KOF_SCAN_MAX_EXTENTS);
		const struct kof_scan_cut basis = { .funcs = mtn_funcs(v, o), .lib = o->n_rgn ? NULL : &slib,
						    .fixed = o->fixed, .n_fixed = o->n_fixed };

		/* KNOWN DEFECT VIEWER-FEED (2026-12-10, R) [sev L]: the viewer feeds the similarity matcher itself (kof_scan_mutation_feed) to learn which rule a block belongs to: the matcher is the engine's.
		 * Trigger: drawing the similarity marks of an object. Effect: matching logic runs in the tool; it drifts from the scan when the engine's rule changes.
		 * Reproducer: none (read). Fix: the engine reports, with the scan's result, the matched block hashes and their percent; the viewer marks them. */
		kof_scan_mutation_feed(&ctx, &o->ctx, o->buf, ~0u, o->level, &basis, &eb);
	}
	for (i = 0, nb = 0; i < v->ed.dr.n_blk; i++) {
		if (v->ed.dr.blk[i].n_hash < kgenome_mutation_block_min(v->ed.dr.blk[i].mask))
			continue;
		v->ed.dr.blk[i].score = (uint8_t)kof_mutation_pct(&ctx, nb);
		nb++;
	}
	kof_mutation_ctx_done(&ctx);
	kof_mutation_set_free(set);
	kgenome_regions_free(&slib);
	free(blk);
	free(pool);
}

/*
 * IS THIS RULE ABOUT SOME OTHER OBJECT?
 *
 * Every block it carries scores zero here, so none of them was cut from what
 * is on screen - and the panel refuses to CHANGE it for that reason:
 * a block's row shows an offset, a region and a length belonging to the file
 * it came from, and editing those against this object edits a rule about two
 * files at once.
 *
 * The rule is still SHOWN, and still scored, because that is what opening one
 * on a different sample is for.
 */
int mtn_foreign(const struct view *v)
{
	uint32_t i, carried = 0, scored = 0;

	for (i = 0; i < v->ed.dr.n_blk; i++) {
		if (!v->ed.dr.blk[i].kept)
			continue;
		carried++;
		if (v->ed.dr.blk[i].score)
			scored++;
	}
	return carried && carried == v->ed.dr.n_blk && !scored;
}


/* A percentage is digits and nothing else - the box refuses the rest rather
 * than accepting what it will then have to ignore. */
int mtn_digit(int c)
{
	return c >= '0' && c <= '9';
}


/*
 * THE LIST READS IN FILE ORDER.
 *
 * A rule loaded for an infected file puts its blocks in first and the carve
 * appends the rest, so the block the rule fired on sat at the top of the table
 * whatever its offset - on a Gafgyt sample at 0xf9ce, above five blocks that
 * come before it in the file. The table is about an object, and an object is
 * read from its start.
 *
 * A block with no place in THIS object - a declared block the carve did not
 * reproduce - has no offset to sort by and goes last, which is also where a
 * reader looking for it in the hex pane will not be sent hunting.
 *
 * Insertion sort: sixty-four rows at most, once per object.
 */
static void mtn_order(struct view *v)
{
	struct mtn_block *tmp;
	uint32_t *ord, *to;
	uint32_t i, j, n = v->ed.dr.n_blk;

	if (n < 2u)
		goto colour;
	/* Sized by the rows held. A refusal leaves the table in the order it came (the offset order is a convenience, nothing is lost) and says so. */
	tmp = malloc((size_t)n * sizeof *tmp);
	ord = malloc((size_t)n * sizeof *ord);
	to = malloc((size_t)n * sizeof *to);
	if (!tmp || !ord || !to) {
		free(tmp);
		free(ord);
		free(to);
		say_err(&v->ed, "out of memory: the block table could not be put in file order");
		goto colour;
	}

	/*
	 * SORTED AS A PERMUTATION, so what names a block can follow it.
	 *
	 * Moving the records directly leaves nothing to say where each one went
	 * - see mtn_moved - and a matcher holds an index. The order is worked
	 * out first, then applied, then the matchers are told.
	 */
	for (i = 0; i < n; i++)
		ord[i] = i;
	for (i = 1; i < n; i++) {
		uint32_t t = ord[i];

		for (j = i; j; j--) {
			const struct mtn_block *a = &v->ed.dr.blk[ord[j - 1u]];
			const struct mtn_block *b = &v->ed.dr.blk[t];
			int after = !a->len ? (b->len != 0)
				  : (b->len && b->off < a->off);

			if (!after)
				break;
			ord[j] = ord[j - 1u];
		}
		ord[j] = t;
	}
	for (i = 0; i < n; i++)
		tmp[i] = v->ed.dr.blk[ord[i]];
	{
		/* Where each block went, handed over whole: see blk_permute. */
		for (i = 0; i < n; i++) {
			v->ed.dr.blk[i] = tmp[i];
			to[ord[i]] = i;
		}
		blk_permute(&v->ed, to, n);
	}
	free(tmp);
	free(ord);
	free(to);
colour:
	/* Cycled by POSITION, so neighbours never share - which is a property
	 * of the order and has to be redone when the order changes. */
	for (i = 0; i < v->ed.dr.n_blk; i++)
		v->ed.dr.blk[i].colour = (uint8_t)(i % MTN_COLOURS);
}

/*
 * CARVED AND SCORED BEFORE THE PANEL IS LAID OUT, not while it is drawn.
 *
 * The layout decides how tall the panel is from how many blocks there are, so
 * the carve has to have happened by then. Done inside the drawing it was a
 * frame late: the first frame sized the panel for no blocks at all and the row
 * count went from zero to sixty-four, which the draft's "it just grew, show me
 * its end" rule read as new rows arriving at the bottom - so the table opened
 * scrolled to its last six blocks and the wheel was already at the stop.
 *
 * Carved on arrival at an object, because a list left over from the previous
 * file would be a list of blocks that are not in this one. Scored separately:
 * the score also moves when a block's normalizer is changed by hand, which is
 * not a re-carve.
 */
/*
 * ON ARRIVAL AT AN OBJECT THE ENGINE SAYS MATCHED: its blocks that decided a matched form are ticked, the way a reader would tick them (so
 * they become matchers), and each such matcher takes the catalog's family, variant and tag of the diagnose that decided its block.
 * What matched is the engine's report (decided_diags); nothing is worked out here.
 */
static void mtn_from_match(struct view *v)
{
	struct object *ob = cur_obj(v);
	uint32_t n = 0, i;
	const struct kof_diag_report *dd = decided_diags(v, ob, &n);

	struct { uint32_t g; uint32_t id; char name[KDET_TEXT_MAX]; } made[MAX_GROUP];
	uint32_t n_made = 0;

	/* What was loaded for the previous object is not this object's: links and the loaded list start empty on every arrival. */
	draft_links_reset(&v->ed);
	if (!dd || mtn_foreign(v))
		return;
	for (i = 0; i < v->ed.dr.n_blk; i++) {
		const struct kof_diag_report *d = NULL;
		const struct kof_diag_part *part = kdet_block_part(dd, n, v->ed.dr.blk[i].id, &d);

		if (part) {
			struct kdet_diag kd = { 0 };
			uint32_t g;

			blk_set_picked(&v->ed, i, 1);
			/* The matcher that ticking made takes the catalog's tag of the diagnose that decided the block. */
			g = grp_of_block(&v->ed, i);
			if (g < MAX_GROUP && kdet_diag_of(v->eng, d->id, &kd) && kd.has_catalog) {
				int created;
				struct kv_fam_ui *u = fam_ensure(v, &created);

				snprintf(v->ed.dr.grp[g].tag, sizeof v->ed.dr.grp[g].tag, "%.*s", KOF_NAME_MAX, kd.tag);
				/* And its family and variant, the catalog's names of the diagnose's ids (the engine's text of a variant, "Mirai.A",
				 * is not the catalog's name, "Mirai_A"); its type is then the variant's (kof_famcat_variant_type). */
				if (u) {
					int32_t f = kv_fam_find_family_id(&u->cat, kdb_diagnose_family(v->eng, d->id));
					int32_t w = kv_fam_find_variant_id(&u->cat, kdb_diagnose_variant(v->eng, d->id));

					if (f >= 0)
						unit_pick_family(v, CH_UNIT_GRP | g, (uint32_t)f);
					if (f >= 0 && w >= 0)
						unit_pick_variant(v, CH_UNIT_GRP | g, (uint32_t)w);
				}
			}
			/* The link is the diagnose's id value; the name is what the engine turns that id into (the file stem). */
			if (g < MAX_GROUP && n_made < MAX_GROUP && d->id && kd.name) {
				made[n_made].g = g;
				made[n_made].id = d->id;
				snprintf(made[n_made++].name, sizeof made[0].name, "%s", kd.name);
			}
			/* And the threshold the diagnose demands of that block, not the editor's default. */
			if (g < MAX_GROUP && kdet_part_need(d, part))
				v->ed.dr.grp[g].pct = (uint8_t)kdet_part_need(d, part);
		}
	}
	/*
	 * THE LINKS, last: a matcher is linked to the diagnose it was made from only when the draft - family, variant, format, type, tag,
	 * block, threshold - regenerates exactly what that file says (draft_link_unit decides; nothing is compared here). The format the
	 * rule targets is seeded on arrival as well (draft_seed_target, idempotent), because it is part of what the file says.
	 */
	if (n_made) {
		char dir[300];

		draft_seed_target(v);
		snprintf(dir, sizeof dir, "%s/diagnoses", v->basedir[0] ? v->basedir : "bases");
		for (i = 0; i < n_made; i++)
			(void)draft_link_unit(&v->ed, 1, made[i].g, dir, made[i].id, made[i].name);
	}
}

void mtn_sync(struct view *v)
{
	if (!v->mtn_segged || v->mtn_seg_obj != v->node[v->sel_node].obj) {
		/*
		 * WHAT THE ENGINE OFFERS ON ARRIVAL IS NOT THE READER'S EDIT (DR-2).
		 *
		 * mtn_from_match ticks blocks and sets each matcher's family, variant, tag and
		 * threshold, all of which the draft hash mixes, so an untouched draft read as edited at once and
		 * every guard that asks draft_edited (next/previous file, unpack, dump, rebuild) refused with
		 * "Finish or undo the draft first". A draft that was not edited BEFORE the arrival takes the
		 * seeded state as its baseline; one the reader had edited keeps its baseline, so the seeding is
		 * added to a real edit and cannot hide it. Chosen over a flag per field (the opt_auto shape):
		 * the seeding writes six kinds of field, each also written by a reader's click, and a flag would
		 * have to be cleared in every one of those writers.
		 */
		int was_edited = draft_edited(&v->ed);

		mtn_segment(v);
		mtn_order(v);
		v->mtn_segged = 1;
		v->mtn_seg_obj = v->node[v->sel_node].obj;
		mtn_from_match(v);
		if (!was_edited)
			draft_mark_saved(&v->ed);
		/* The rows just moved; a box open on one of them is open on a
		 * different block now. */
		if (v->edit >= ED_GRP_PCT &&
		    v->edit < ED_GRP_PCT + (int)MAX_GROUP)
			v->edit = 0;
		/* A NEW LIST STARTS AT ITS TOP: prow_home says so (the row count is not
		 * known here, prow_build has not run yet, and the scroll does not need it). */
		v->prow_off = 0;
		v->prow_home = 1;
	}
	/*
	 * AND THE RULE TARGETS THE FORMAT OF THE FILE IN FRONT OF IT.
	 *
	 * The draft seeds this when the first marker is taken; mutation mode
	 * takes no markers, so nothing seeded it and the Format row read "None"
	 * on an ELF that was plainly an ELF. Same call, same rule: only when
	 * nothing has been chosen yet, so a format the author set by hand
	 * stands.
	 */
	draft_seed_target(v);
	if (!v->mtn_scored || v->mtn_scored_n != v->ed.dr.n_blk ||
	    v->mtn_scored_obj != v->node[v->sel_node].obj) {
		/* Unless they arrived with the blocks - see mtn_scores_known. */
		if (!v->mtn_scores_known)
			mtn_rescore(v);
		v->mtn_scores_known = 0;
		v->mtn_scored = 1;
		v->mtn_scored_n = v->ed.dr.n_blk;
		v->mtn_scored_obj = v->node[v->sel_node].obj;
	}
}
