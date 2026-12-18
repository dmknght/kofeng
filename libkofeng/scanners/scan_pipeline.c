/*
 * scan_pipeline.c - one object through its stages: the pipeline table and the loop
 * that runs it.
 *
 * A stage is a function over the object's kof_pipeline and a row in `pipeline` below;
 * the order of the rows is the order things happen to an object, and it is
 * stated here once and nowhere else. The chain rows (the opening steps and the
 * host's own EMBED) are subject to the chain's stops - a child that came out, a
 * cancel - and the rows around them are not. Nothing a module says is a stop: the
 * verdict is read off every disease the object has.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objctx_int.h"
#include "objtree.h"
#include "../analyzers/parsers/kofformat.h"   /* kof_parser_of - st_publish */
#include <phenotype/diag_scan.h>   /* kgenome_diag_scan_count/_at - st_report_lineage */
#include <stdlib.h>
#include <string.h>

/*
 * OPENING AN OBJECT, IN ORDER.
 *
 * The steps of enum kof_analyze, each one a runner, tried from the top until
 * one of them produces something. What comes out is a child, and a child comes
 * back round to the top of this same list on its own pass - so the order below
 * is not "what to do to this object", it is "what to try first", and the rest
 * happens by recursion.
 *
 * WHY A TABLE AND NOT THE THREE CALLS IT REPLACES.
 *
 * The rule "stop at the first step that yields" was already here, written out
 * by hand: the open stage, then a kids0 comparison, then the host's own step under an if.
 * Written that way it holds for exactly the two things that were wired up, and
 * the next step added has to re-derive it - which is how the normalised view (a step since removed, owner 2026-12-09) came to be
 * called BEFORE unpacking in its first version, and gave a UPX stub a view of
 * its own compressed payload. Here the rule is the loop, once, and a new step
 * is a row.
 *
 * ONE ROW PER STEP. A module declares its step (KOF_ANALYZE_STEP) and the row
 * for that step asks exactly those modules, in database order, so the order the
 * steps were designed in - read a container's table, then undo a packer, then a
 * cipher, then search - is the order modules run in, and a new step is a row
 * and not a rewrite of a loop. The OPEN stage's gate and its predicted-family
 * pass run before the first row's modules; its end (declared files, the
 * ciphertext check) runs once, wherever the stage stops.
 *
 * The rows with no modules are the host's own (CONTENTS, EMBED, SIMILAR...). There is no whole-object normalised view any more (owner 2026-12-09): the strings and the data are
 * normalised by their encoding where they are read (objctx_strings.c), and nothing copies the object.
 */

/* FACTS, step 1: the per-object reset - nothing of the last object is visible - and what the caller said about the scan. */
static void facts_reset(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;

	memset(&p->ctx, 0, sizeof p->ctx);
	/* No entry point until a parser finds one (kofctx.h: KOF_NA); a zero here read as "the first byte" (FORM-1). */
	p->ctx.entry_off = KOF_NA;
	kof_mod_attach(&p->ctx, sc);
	sx_obj_begin(sc);
	/* the constants of a script are asked for at this level: the one scan of its text collects them with the names (objctx_textscan.c) */
	sc->obj.text.deep = (uint8_t)(opt && opt->heur_level >= 2);
	/*
	 * EVERY DIAGNOSE ONLY WHEN THE CALLER ASKED FOR THE REPORT, and it is
	 * said at the start of the object so the one analysis covers them all and
	 * is not run twice. A scan that did not ask computes what some reader
	 * needs: a rule that names a diagnose, or a diagnose that declares a
	 * disease the verdict reads - see diag_has_reader.
	 */
	sc->obj.diag.all = sc->diag.explain != 0;
	sc->obj.reader = opt && opt->reader != 0;
	sc->obj.diag.host_insn = opt ? opt->on_insn : NULL;
	sc->obj.diag.host_reset = opt ? opt->on_insn_reset : NULL;
	sc->obj.diag.host_done = opt ? opt->on_insn_done : NULL;
	sc->obj.diag.host_user = opt ? opt->insn_user : NULL;

	/*
	 * How big the object is, before anything tries to sx_identify it.
	 *
	 * It is a property of the bytes, not of the parse, and leaving it to the
	 * collectors meant an object nothing recognised reported a size of zero.
	 * Everything downstream reads that as an empty file: KOF_SCAN_ALL resolves
	 * to no extents, so sx_regions_present drops it, so the sx_prefilter skips every
	 * module that names it - which is precisely the modules written to run on
	 * anything, the ones with no format header at all. They could not match an
	 * unidentified object, ever, and nothing said so.
	 */
	p->ctx.obj_size = p->buf.n;

	kof_match_begin(&sc->match.m, p->buf);
}

/* FACTS, step 2: THE HEADER - what the object is (the image a producer declared, or the sniff and the parse), and the analysis of the
 * object it renders. Owner 2026-12-06: "parse chỉ là header thường còn nội dung là bước sau". */
static void facts_header(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;

	/* The RAW root is already declared on its source. */
	if (opt && opt->as_format == KOF_FMT_DECLARED_RAW)
		opt = NULL;
	/*
	 * THE CHILD'S OWN DECLARATION FIRST, then the caller's.
	 *
	 * opt->as_format is about the object the CALLER handed in - a submitted
	 * event record, which has no magic for a sniff to find. as_fmt is what
	 * the thing that produced THIS child said about it, and for a child the
	 * second is the specific claim: the caller's applies to the root of the
	 * walk and would otherwise be re-applied to every object under it.
	 */
	p->inherited = (uint8_t)sx_inherit_image(sc, &p->ctx);
	if (!p->inherited)
		sx_identify(sc, p->buf, &p->ctx,
			 p->as_fmt ? p->as_fmt : (opt ? opt->as_format : 0u),
			 opt ? opt->as_view : NULL,
			 opt ? opt->as_view_len : 0u);
	/*
	 * AND THE ANALYSIS OF THE OBJECT IT RENDERS, when it renders one - see
	 * objprod.h. After the image, before anything reads either.
	 */
	{
		const struct kof_prod *pr = kof_src_prod_of(sc->cur.src);

		if (pr)
			kof_prod_adopt(sc, pr);
	}
}

/*
 * THE DECLARED LANGUAGE OVER THE PARSED KIND, for an object with no description of its own: a normalised script view (the fold, the form,
 * scan_norm), whose bytes the parse read as one kind (the payload's own "<?php") while the producer declared the parent's. This is the one
 * place the subtype is written a second time - a later step that knows better (measured: 625 Backdoor.Shell.Agent samples depend on it,
 * objctx_script.c script_declare).
 * TODO(owner): default applied 2026-12-06 (fix_pipe SUBTYPE Q2) = keep this overwrite. The alternative: the script parse is told the declared
 * kind before it detects one (one write; the view's islands would then be carved with the declared language, output may move).
 */
static void lang_override(struct kof_pipeline *p)
{
	p->ctx.subtype = p->sc->cur.subtype;
	p->ctx.subfamily = p->sc->cur.subfam;
}

/* FACTS, step 3: the language a producer declared - metadata of step 1. (The import set and the static library's spans were here; they read the
 * object's contents and moved to step 2 after OPEN with the tables they read: the CONTENTS row, fix_pipe packages 8 and 8b.) */
static void facts_lang(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	struct kof_result *out = p->out;

	/*
	 * AND THE LANGUAGE THE PRODUCER DECLARED BEATS THE ONE READ BACK.
	 *
	 * Same reason the format is declared: a view is a view OF something,
	 * and a re-read of it answers about the bytes rather than about what
	 * they are a view of. For a normalised script the two disagree the
	 * moment the decode succeeds - the payload's own "<?php" makes the
	 * view read as PHP - and kof_module_precond then declines every rule
	 * written for the language the object actually is. See
	 * kof_src_declare_lang.
	 */
	/*
	 * ONE WRITE OF THE SUBTYPE (PIPE-35, fixed 2026-12-06; owner: "chỉ nên lưu một lần lúc parse metadata"): an object whose image came from a
	 * declared description (a script island, a rebuilt image) already had it written by that description at the metadata step
	 * (sx_inherit_image), and the declared language is not written over it a second time.
	 */
	if (sc->cur.lang && !p->inherited)
		lang_override(p);
	else if (sc->cur.lang)
		p->ctx.subfamily = sc->cur.subfam;      /* a description carries no family: the declaration's is its one writer */
	if (sc->cur.lang) {
		/* And out to the caller, which has the same problem the engine had: reading the bytes gives the wrong answer. Read from the one
		 * carrier, whoever wrote it. */
		out->subtype = p->ctx.subtype;
		out->subfamily = p->ctx.subfamily;
		out->lang_known = 1;
	}
}

/*
 * CONTENTS, STEP 2 OF A DESCRIBED BINARY (fix_pipe packages 8 and 8b; owner 2026-12-06, decided: "1. các info parse từ header -> ... đây là metadata
 * chung. Đây là bước 1 2. content lấy được từ section, segment nếu có. Ví dụ như bảng symbol và các cái liên quan 3. routine walk nếu bước 1 đủ căn
 * cứ để unpack thì đặt nó rồi gọi module unpack"). A row of its own, after the header (FACTS) and the unpack call (UNWRAP..CARVE), before EMBED
 * and everything that walks: the object's tables are gathered ONCE here and the readers made from them (oc_contents: the tables, the import
 * set, the library spans; each the routine's, by format). Not a chain row: an opened object gets it too (the library spans' cut is a limit the
 * object reports). Measured before the move (fix_pipe/one/c2run, scratch counters): no stage before EMBED read the import set or the library
 * spans. What reads step 2's products earlier asks the same latches and is marked TODO(owner) where it reads: the symbol block (oc_syms_build),
 * the walk (oc_walk), the similarity feed of an unpack module (sx_feed_cut), the emulator's PE imports (objctx_emu.c).
 */
static void st_contents(struct kof_pipeline *p)
{
	oc_contents(p->sc, &p->ctx);
}

/* FACTS, step 4: where the object's parts are - a declared region table - and which regions the loaded rules find present. */
static void facts_regions(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	struct kof_result *out = p->out;

	/*
	 * A DECLARED REGION TABLE BEATS A PARSED ONE, and for an object that
	 * has one there is no parsed one to beat.
	 *
	 * Installed after sx_identify rather than inside it because sx_identify's job
	 * is to say WHAT the object is, and this says where its parts are -
	 * which the producer knew and no reading of the bytes can recover. See
	 * kof_src_declare_regions.
	 */
	if (sc->cur.n_rgn) {
		uint32_t g;

		p->ctx.resolve_scan = sx_declared_resolve_scan;
		/* And out to the caller, which has the same problem the engine
		 * had: it cannot work these out from the bytes either. */
		/* kof_result.region is a fixed table of KOF_MAX_REGIONS (ABI): the host gets the first ones and the cut is said (rule 4). */
		if (sc->cur.n_rgn > KOF_MAX_REGIONS)
			OC_LIMIT(sc, "declared region table longer than kof_result.region");
		for (g = 0; g < sc->cur.n_rgn && g < KOF_MAX_REGIONS; g++) {
			out->region[g].mask = sc->cur.rgn[g].mask;
			out->region[g].off = sc->cur.rgn[g].off;
			out->region[g].len = sc->cur.rgn[g].len;
		}
		out->n_region = g;
		out->region_fmt = sc->cur.rgn_fmt;
	}

	{
		uint32_t resolve = sc->eng->scan_mask;

		/* a block that asks ALL needs every region the parse offers present: the feed credits ALL from them (sx_regions_of_all) */
		if (sc->mutation.set && kof_mutation_set_asks(sc->mutation.set, KOF_SCAN_ALL))
			resolve |= sx_regions_of_all(&p->ctx);

		p->present = sx_regions_present(&p->ctx, resolve);
		sc->cur.present = p->present;
		sx_values_begin(sc, &p->ctx);
		p->present |= sx_sym_halves_present(&p->ctx, resolve);
	}
}

/*
 * FACTS: what is true of the object before any module looks - its format, its
 * regions, what a library left in it - and the per-object reset that makes
 * nothing from the last object visible. Host only; no module runs here.
 */
static void st_facts(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;

	facts_reset(p);
	facts_header(p);
	facts_lang(p);
	kof_mutation_begin(&sc->mutation);
	facts_regions(p);
	KOF_TRACE("[facts] object %llu byte(s), format %u, arch %u, level %u: regions wanted %x (kof_engine.scan_mask), present %x\n",
		  (unsigned long long)p->buf.n, (unsigned)p->ctx.format, (unsigned)p->ctx.arch, (unsigned)kof_src_level_of(sc->cur.src),
		  (unsigned)sc->eng->scan_mask, (unsigned)p->present);
	sc->st.objects++;
	sc->st.object_bytes += p->buf.n;

	/*
	 * NOT HERE ANY MORE - the first module that declares a marker asks for
	 * it, and one that ends the object without declaring any never does.
	 * See kof_scanner.multi_ready for why, and sx_need_multi for how.
	 */
	sc->cur.present |= p->present;

	if (p->as_fmt == KOF_FMT_DECLARED_RAW && opt->as_format == KOF_FMT_DECLARED_RAW &&
	    opt->as_view && !kof_src_level_of(sc->cur.src) && sx_string_readers(sc)) {
		const struct kof_raw_view *rv = opt->as_view;
		uint32_t i;

		/* kscan_bytes checked these spans before creating the root. */
		for (i = 0; i < rv->count; i++)
			if (rv->region[i].mask == KOF_SCAN_STRING) {
				kof_buf b = kof_slice(p->buf, rv->region[i].off, rv->region[i].len);

				sx_string_declare(sc, &p->ctx, b.p, b.n);
			}
	}
	/* The heuristic level this scan asked for - see kof_scanner.cur.heur_lvl.
	 * Unstated is level 1. */
	sc->cur.heur_lvl = opt->heur_off ? 0u
		     : (opt->heur_level ? opt->heur_level : 1u);
}

/*
 * A STRING consumer waits for the value producers. One also requiring
 * blocks still respects the chain's choice of object to score.
 */
static void run_modules(struct kof_pipeline *p, int similarity)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;
	struct kof_result *out = p->out;

	/*
	 * ONLY THE MODULES THAT COULD TARGET THIS FORMAT - see kof_engine.mod_at.
	 * The ones outside the run are excluded for exactly the reason
	 * kof_module_precond would have excluded them, so they are counted as
	 * such and the stats keep meaning what they meant.
	 */
	{
		const struct kof_engine *e = sc->eng;
		struct kof_mod_walk walk;
		uint32_t mi;

		kof_mod_walk_begin(&walk, e, p->ctx.format);
		if (walk.indexed && !similarity) {
			/* Once per object: the second call is the same run's other half. */
			sc->st.by_target  += e->n_mods - kof_mod_walk_count(&walk);
		}

	while (kof_mod_walk_next(&walk, &mi)) {
		const struct kof_module *m = &e->mods[mi];

		if (!sx_match_phase(sc, similarity, m->reads_values || (m->scan_mask & KOF_SCAN_STRING), m->n_block != 0))
			continue;

		/*
		 * BETWEEN MODULES, WHICH IS WHERE A SLOW OBJECT CAN BE LEFT.
		 *
		 * The callback is the host's other way out and it runs once
		 * the object is finished; on a large shared object that is
		 * hundreds of milliseconds after the host asked to stop. This
		 * is the same question asked where the time is actually
		 * spent - see should_stop in kofeng.h.
		 *
		 * Before sx_prefilter rather than after: a module ruled out by
		 * the sx_prefilter costs almost nothing, so asking first is what
		 * puts the check on the path that is slow.
		 */
		if (opt->should_stop && opt->should_stop(opt->stop_user))
			break;

		if (!sx_prefilter(m, &p->ctx, p->present, &sc->st, out)) {
			if (similarity)
				KOF_TRACE("[module] similarity module %u not run: refused by the prefilter (format/arch/size/regions)\n",
					  (unsigned)mi);
			continue;
		}
		if (similarity)
			KOF_TRACE("[module] similarity module %u runs (%u block(s))\n", (unsigned)mi, (unsigned)m->n_block);

		/* What this module declared it reads, produced now that a
		 * module needing it has actually survived the sx_prefilter. */
		if (m->n_str)
			sx_need_multi(sc, &p->ctx);
		if (m->n_block)
			sx_need_mutation(sc, &p->ctx);

		sx_mod_begin(sc, m);
		m->fn(&p->ctx);
		sc->mod.cur   = NULL;
		/* What it marked goes out; nothing it did names the object. */
		sx_mod_end(sc, out);
	}
	}

}

/*
 * DETECT: the detectors, in database order, cheapest test first. Every one that
 * fires reports: nothing a detector says ends the stage.
 */
static void st_detect(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;

	run_modules(p, 0);
	/* The diagnoses whose form is made of string matchers (KDIG_SEC_FORM): answered with the same matcher and the same
	 * object the modules just searched, before the counters below are read. */
	oc_diag_forms(sc, &p->ctx, 0, p->out);

	/* Before the next kof_match_begin clears them. */
	sc->st.searches       += sc->match.m.n_calls;
	sc->st.bytes_searched += sc->match.m.n_bytes_scanned;
	sc->st.gram_bytes     += sc->match.m.n_bytes_indexed;
	/* A hex walk that could not look (no memory for the wide walk) is a "no" that
	 * is not evidence: the object says so (the result at the verdict stage). */
	if (sc->match.m.n_hex_cut)
		oc_scan_limit(sc);
}

/*
 * SIMILAR: the rules that compare the object with declared blocks - after the
 * steps that decide WHICH object that is.
 *
 * A block is cut from the normalised view, so the object it is looked for in is
 * the view. They used to run with the detectors, before the object was opened
 * or normalised: the parent was scored, its verdict (which stops at the first
 * finding) carried the parent's number, and the view - the thing the block was
 * made from - was never asked. Here the chain's own rule decides it: a step that
 * PRODUCED something (an unpacked image, a member, the view) ends the chain, so
 * a parent that has a view, or was opened, is not scored and its child is, when
 * the child reaches this stage itself; an object that produced nothing - nothing
 * to unpack, nothing a normalisation could change - is scored as it is. And a
 * detector's verdict ends the chain before this, as it ends the others.
 *
 * A parent under a rule's threshold is not clean-so-skip: the view is a child
 * and is scanned whatever the parent would have scored.
 */
static void st_similar(struct kof_pipeline *p)
{
	p->sc->obj.values.similar = 1;
	run_modules(p, 1);
	/* And the diagnoses whose form is made of blocks, scored by the set the modules' blocks are in. */
	oc_diag_forms(p->sc, &p->ctx, 1, p->out);
}

/*
 * EXAMINE: what the object asks of the engine, before it is opened.
 * What a diagnose's own declaration asks for is collected here and read by every
 * stage below.
 */
static void st_examine(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;

	/*
	 * ---- A DIAGNOSE'S OWN DECLARATION IS AN ASK -----------------------
	 *
	 * A diagnose states which files it is worth running on; this is where
	 * the engine reads that and routes. Two things follow from a match and
	 * both are the same decision:
	 *
	 *   the analysis runs on this object, and
	 *   the object is INTERPRETED, because the shape that qualifies a
	 *   msfvenom payload also says the payload is probably encrypted -
	 *   six of the seven samples here are - and the walk over a ciphertext
	 *   finds nothing. Measured: without it, x86_alpha_upper's decoded
	 *   child is never produced and the one detection on that file goes.
	 *
	 * The ask is OR-ed into what a producer asked: neither may cancel the
	 * other.
	 */
	/* STEP 2 READ BEFORE THE UNPACK CALL (fix_pipe 8b): a diagnose's sign can be an import it needs, which is read from the symbol block (made from
	 * step 2's tables: oc_syms_build asks them first), and the answer decides whether the unpack call interprets the object.
	 * TODO(owner): the case where step 1 is not enough to decide the unpack (owner 2026-12-06: open, "xác định data như nào là đủ"). Default kept:
	 * the block is built when this asks. Alternative: a sign that reads imports is asked after step 2, and the interpreter decision moves with it. */
	if (kof_scan_diag_sign_asks(&p->ctx)) {
		sc->obj.diag.ask = 1;
		p->want |= KOF_ENG_USE_EMU;
	}
	/*
	 * The family the producer decodes is the prediction, when there is one:
	 * the formatless intermediate layer a decoder peels is something
	 * nothing recognises, but its parent was a Meterp payload, so it very
	 * probably is one too, and trying that decoder first is the whole point
	 * of carrying the guess down.
	 */
	p->predict = p->inherit_predict;
}

/*
 * SCRIPT: the second form of a script, after opening, so a script that was
 * packed is read as what it turned out to be.
 */
static void st_script(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;
	struct kof_result *out = p->out;

	/*
	 * After, so a script that was packed is normalised as the source it
	 * turned out to be rather than as the wrapper - the unpacked child
	 * reaches this same step with its own parse behind it. The flag follows
	 * the open stage's rule: "not fully examined" is only worth saying about
	 * an object something actually tried to open.
	 */
	if (sx_script_forms(sc, &p->ctx, opt, p->pdepth) && sc->obj.open.broken)
		out->broken = sc->obj.open.broken;
	if (sc->eng->scan_mask & KOF_SCAN_STRING) {
		/* The chain can skip EMBED. Drain any outstanding walk before
		 * evaluating NOT, ALL or a condition combining RAW and STRING. */
		oc_strings_end(sc);
		oc_text_values(sc, &p->ctx);
		sc->obj.values.ready = 1;
		p->present |= sc->cur.present & KOF_SCAN_STRING;
		/* A module can call kof_diag() without declaring a STRING range.
		 * Running it in DETECT would turn a pending result into a miss.
		 * Settle forms first, then run their readers once per object,
		 * including any script child. See declared_values in diag_form_engine.c. */
		oc_diag_forms(sc, &p->ctx, SX_MATCH_VALUES, out);
		run_modules(p, SX_MATCH_VALUES);
	}
}

/*
 * SERVE: the block the engine completed, made before the result reads it.
 */
static void st_serve(struct kof_pipeline *p)
{
	uint32_t ns = 0;

	/*
	 * WHAT THE ENGINE COMPLETED IS THE RESULT'S, READ IN PLACE (fix_pipe P4-SYMBOL, 2026-12-06): the block is completed here and
	 * the result reads it where it is (kof_scan_result_syms, at tree_report), so a tool shows what the engine returned for a stager's
	 * symbols. It was copied into the object's source here, charged to no ledger (UNCHARGED-TABLES, removed with the copy).
	 */
	(void)kof_scan_served_syms(&p->ctx, &ns);
}

/*
 * ANALYSE: the analysis a declaration asked for, built now so that whatever reads
 * it finds it. It is a feed like the pattern and similarity feeds, demanded and
 * built on demand (see diag_ready), and not a stage of its own: nothing happens to
 * the object in it.
 */
static void st_analyse(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;

	/*
	 * ---- THE DIAGNOSE ANALYSIS RUNS, IF ANYTHING ASKED ---------------
	 *
	 * ONE ASKER, AND IT IS THE DATABASE. A diagnose declares the symbols
	 * or the file attributes that make an object worth the walk and the
	 * EXAMINE stage sets sc->obj.diag.ask from that; a module reaching for
	 * a diagnose or the graph sets it too, at the moment it asks.
	 *
	 * A module does not have to wait for this. It runs before this point,
	 * and reaching for a diagnose or the graph runs the analysis there and
	 * then - see diag_ready. This is for the object whose analysis was
	 * asked for by a DECLARATION rather than by a question.
	 *
	 * The latch inside makes it once per object however many times it is
	 * reached, and an object nobody asked about still does no work.
	 */
	if (sc->obj.diag.ask) {
		kof_scan_diag_force(&p->ctx);
		oc_diag_trace_scan(sc);
		/* The forms whose nucleo gate waited for this analysis (objctx_diag_gate.c), before the verdict reads them. */
		oc_diag_gate_settle(sc, &p->ctx);
	}
}

/*
 * WAS THE OPENER A PACKER: the step of the module that opened the object (kof_step_hides_program: UNPACK or DECRYPT).
 * TODO(owner): default applied 2026-12-06 (fix_pipe REGION-UPDATE question: step or level) = the opener's STEP. The alternative is the LEVEL of
 * any child pushed here (the old packed_here: it also counted an emulated run's image, which no module produced; kof_result.emu_unpacked says
 * that run on its own).
 */
static uint8_t opened_by_packer(const struct kof_scanner *sc)
{
	const struct kof_module *m = sc->obj.open.opened_by;

	return m && kof_step_hides_program(m->step) ? 1u : 0u;
}

/*
 * PUBLISH: two facts of the object that the host asks for and cannot work out - whether the
 * emulator produced anything from it (kof_result.emu_unpacked) and whether a packer module
 * opened it (kof_result.opened_by_packer).
 *
 * Last, because the open stage and the analysis have both run. NOT FOR A VIEW, whose open stage
 * is its parent's. An object with declared regions HAS an open stage of its own (a decrypt's
 * child that a packer then opened: PIPE-22), so it is answered like any other.
 *
 * A VIEW IS KNOWN BY ITS LEVEL (KOF_LEVEL_NORMALIZE, the one carrier), not by
 * having declared regions: a script view used to be told apart by the one BODY
 * region it declared, which made a region the carrier of a different fact.
 */
static void st_publish(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	struct kof_result *out = p->out;

	/* What the parse said was wrong with the object, every object a view included: the word a signature's anomaly condition
	 * is answered from (oc_obj_anomalies, objctx_diag_gate.c). */
	out->anomalies = oc_obj_anomalies(&p->ctx, &out->anomaly_fmt);
	/* The image description the scan read the object with, a view's included: the one carrier (kof_result.image). */
	out->image_fmt = (uint8_t)KOF_FMT_UNKNOWN;
	if (p->ctx.file_header && sx_routine_of(p->ctx.format)) {
		out->image = p->ctx.file_header;
		/* the lib's view, not the engine's wrapper around it (its account and its block): the first `supplied` bytes of the row's view */
		out->image_len = kof_view_ops_of(p->ctx.format)->supplied;
		out->image_fmt = p->ctx.format;
		out->image_entry_off = p->ctx.entry_off;
	} else if (kof_src_fmt_of(sc->cur.src) == KOF_FMT_DECLARED_RAW) {
		out->image_entry_off = p->ctx.entry_off;        /* a declared raw child (a layer snapshot): its entry, with no image */
	}
	/* What each forced emulated run of this object did (objctx_emu_obs.c), borrowed for the callback. */
	out->emu_profile = sc->obj.emu.n_prof ? sc->obj.emu.prof : NULL;
	out->n_emu_profile = sc->obj.emu.n_prof;
	/*
	 * WHO OPENED IT, AS ONE FACT (PIPE-22 and PN-1, fixed 2026-12-06; owner: "pack được xác định bằng packer"; "cái giải mã mà ra region thì
	 * engine phải có cơ chế báo update region, thông tin region được overwrite"). A decode that yields regions reports them through ONE
	 * mechanism, the producer's declaration (kof_src_declare_regions at the push), which FACTS installs over the parsed table
	 * (facts_regions); having declared regions says nothing about whether a packer later opened the object, so it no longer hides the answer
	 * (the `!sc->cur.n_rgn` guard is gone: a DECRYPT child holding a UPX file now says UPX opened it, tests/unit/unpack_chain.c row D).
	 * The answer is read off the opener itself (`opened_by`, the first module that produced here, the same module kof_result.opened_by names):
	 * a module of a step that hides the program. `packed_here` stays as the emulator gate's input (objctx_emu.c) and is not published.
	 * A normalised view has no opener of its own.
	 */
	if (kof_src_level_of(sc->cur.src) != KOF_LEVEL_NORMALIZE) {
		out->opened_by_packer = opened_by_packer(sc);
		out->emu_unpacked     = sc->obj.emu.produced;
	}
}

/*
 * WHETHER THIS OBJECT STILL HOLDS CIPHERTEXT NOBODY DECRYPTED - the one place it is decided (THM-10).
 *
 * The object carries the ranges its producer said are ciphertext (kof_src_cipher_of). It is Encrypted
 * when it carries some and none of their bytes went into a child decrypted (sc->obj.emu.cipher_decrypted,
 * counted when an emulated run's image that changed them was pushed). An object whose content was
 * decrypted into a child is not: what is still ciphertext after the run was handed to that child with
 * its own ranges, and the child says it. Read at the end of the object's pipeline, after every producer.
 */
static int obj_encrypted(const struct kof_scanner *sc)
{
	uint32_t n = 0;

	(void)kof_src_cipher_of(sc->cur.src, &n);
	return n && !sc->obj.emu.cipher_decrypted;
}

/*
 * VERDICT: what the diseases the object has make.
 *
 * ONCE, after everything that can find a disease has run, and the answer is kept
 * in the result: the set is read and the name composed from it one time and
 * nothing downstream reads it again.
 */
static void st_verdict(struct kof_pipeline *p)
{
	sx_verdict_make(p->sc, &p->ctx, p->out);
	/* A bound cut this object's evidence (oc_scan_limit): the result says so, over
	 * no earlier reason - and a clean answer is not given for it. */
	/* what the diagnose scan's node table refused or dropped, by class (kgenome_diag_nodes_keep): on the result, never silent */
	if (p->sc->obj.diag.graph) {
		struct kgenome_diag_drops dr;

		kgenome_diag_scan_drops(p->sc->obj.diag.graph, &dr);
		p->out->nodes_refused = dr.refused;
		p->out->nodes_dropped_unlinked = dr.unlinked;
		p->out->nodes_dropped_nocap = dr.nocap;
	}
	/* KNOWN DEFECT METAID-D1 (2026-11-29, M) [sev L]: a bound that fires in the REPORT stage (st_report asks the diagnoses no verdict reads, after this stage) sets the cut after this line reads it.
	 * Trigger: a form diagnose no rule reads, asked only for kscan_explain, whose object IDs spend the tree's allowance (or st_report_lineage's OC_LIMIT). Effect: limit_hits moves, the result is not KOF_BROKEN_LIMIT.
	 * Reproducer: tests/unit/diag_metaid.c, the id_work row pinned with METAID-D1.
	 * Fix: read the cut again after st_report (or ask the report's diagnoses before this stage). */
	if (p->sc->obj.open.cut && !p->out->broken)
		p->out->broken = KOF_BROKEN_LIMIT;
	/* THE OBJECT'S OWN CUT IS NOT THE PARSE'S DAMAGE (ZD-1, fixed 2026-12-01): a member cut by its own bound (oc_entry_cut) is the bytes up to
	 * the cut, and what its parse found missing is what the cut removed. The cut itself is read after the pipeline (scan_walk.c,
	 * tree_scan_object) and says Limit there; here it only keeps the parse from calling the prefix damaged. */
	if (p->sc->obj.open.damaged && !p->out->broken && !kof_src_cut(p->sc->cur.src))
		p->out->broken = KOF_BROKEN_DAMAGED;
	/* A format this build recognises and has no parser for (struct kof_parser.unsupported, the one
	 * carrier): the object was not read, and the reason is the one a later build closes. */
	{
		const struct kof_parser *fp = p->ctx.file_header ? kof_parser_of(p->ctx.format) : NULL;

		if (fp && fp->unsupported && !p->out->broken)
			p->out->broken = KOF_BROKEN_UNSUPPORTED;
	}
	/* Ciphertext this object holds and did not hand on decrypted (THM-10): said here, once, last. */
	if (!p->out->broken && obj_encrypted(p->sc))
		p->out->broken = KOF_BROKEN_ENCRYPTED;
}

/*
 * REPORT: what each diagnose made of this object, for a caller that asked.
 *
 * LAST, after every verdict is final, because asking runs the diagnoses no
 * verdict reads and rebuilds the graph with them: whatever it changes is not
 * something a verdict can have read.
 */
/*
 * THE SAME ANALYSIS, EVERY NODE - see kof_result.lineage. `st_report`'s own loop forces
 * it already whenever the database has at least one diagnose (kof_scan_diag_report calls
 * kof_scan_diag_force); an empty database must not mean an empty graph, so this forces it
 * again here - idempotent, see oc_diag_demand/oc_diag_ready - rather than depending on a
 * loop that may not have run.
 *
 * REALLOC'D TO FIT, like `gr` (the module's own wire copy, objctx_diag.c) right above it
 * in the scanner: sized by the node count, which is the object's and not a constant, and
 * kept until the object ends because a later ask in the same callback reads the same
 * records.
 */
_Static_assert(KOF_LINEAGE_PARAM_NONE == KGENOME_DIAG_PARAM_NONE && KOF_LINEAGE_PARAM_UNKNOWN == KGENOME_DIAG_PARAM_UNKNOWN,
	       "kof_diag_lineage_in.param carries the lib's answer as it is");

static void st_report_lineage(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kgenome_diag_scan *ds;
	uint32_t n, i, tot, at;

	kof_scan_diag_force(&p->ctx);
	ds = sc->obj.diag.graph;
	if (!ds)
		return;
	n = kgenome_diag_scan_count(ds);
	if (!n)
		return;
	if (!sc->diag.lineage || sc->diag.lineage_cap < n) {
		struct kof_diag_lineage_rec *g = realloc(sc->diag.lineage, (size_t)n * sizeof *g);

		if (!g) {
			OC_LIMIT(sc, "lineage block not allocated");
			return;
		}
		oc_kept_grew(sc, (uint64_t)sc->diag.lineage_cap * sizeof *g, (uint64_t)n * sizeof *g);
		sc->diag.lineage = g;
		sc->diag.lineage_cap = n;
	}
	/* every input of every node: as many as the scan holds (kgenome_diag_in_count), the view's first */
	for (i = 0, tot = 0; i < n; i++)
		tot += kgenome_diag_in_count(ds, i);
	if (tot && (!sc->diag.lineage_in || sc->diag.lineage_in_cap < tot)) {
		struct kof_diag_lineage_in *g = realloc(sc->diag.lineage_in, (size_t)tot * sizeof *g);

		if (!g) {
			OC_LIMIT(sc, "lineage inputs not allocated");
			return;
		}
		oc_kept_grew(sc, (uint64_t)sc->diag.lineage_in_cap * sizeof *g, (uint64_t)tot * sizeof *g);
		sc->diag.lineage_in = g;
		sc->diag.lineage_in_cap = tot;
	}
	for (i = 0, at = 0; i < n; i++) {
		const struct kgenome_diag_hit *h = kgenome_diag_scan_at(ds, i);
		struct kof_diag_lineage_rec *r = &sc->diag.lineage[i];
		const uint32_t nall = kgenome_diag_in_count(ds, i);
		uint8_t k, nin = h->n_in > 4u ? 4u : h->n_in;
		uint32_t q;

		r->at = h->at;
		r->attr = h->attr;
		r->val = h->val;
		r->symref = h->symref;
		r->symadd = h->symadd;
		r->cap = h->cap;
		r->flags = h->flags;
		r->bits = h->bits;
		r->n_in = nin;
		r->nr = h->nr;
		r->nr_n = h->nr_n;
		r->nr_from = h->nr_from;
		r->nr_how = h->nr_how;
		for (k = 0; k < nin; k++) {
			r->in[k].from = h->in[k].from;
			r->in[k].role = h->in[k].role;
			r->in[k].how  = h->in[k].how;
			r->in[k].kind = h->in[k].kind;
			r->in[k].flags = h->in[k].flags;
			r->in[k].param = (uint8_t)kgenome_diag_hit_param(h, h->in[k].role);
		}
		r->call = kgenome_diag_hit_call(h);
		r->in_first = at;
		r->n_all = nall;
		for (q = 0; q < nall; q++, at++) {
			const struct kgenome_diag_in *x = kgenome_diag_in_at(ds, i, q);

			sc->diag.lineage_in[at].from = x->from;
			sc->diag.lineage_in[at].role = x->role;
			sc->diag.lineage_in[at].how = x->how;
			sc->diag.lineage_in[at].kind = x->kind;
			sc->diag.lineage_in[at].flags = x->flags;
			sc->diag.lineage_in[at].param = (uint8_t)kgenome_diag_hit_param(h, x->role);
		}
	}
	p->out->lineage = sc->diag.lineage;
	p->out->n_lineage = n;
	p->out->lineage_in = tot ? sc->diag.lineage_in : NULL;
	p->out->n_lineage_in = tot;
}

static void st_report(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	uint32_t n, i, k = 0;

	oc_walk_host_done(sc, &p->ctx);
	if (!sc->diag.explain)
		return;
	n = kof_scan_diag_count(&p->ctx);
	/* One buffer for the scanner's life (made, and charged, by kof_scan_set_explain), lent to the caller for its callback
	 * - see kof_result.diag. */
	if (n && sc->diag.rep) {
		for (i = 0; i < n; i++)
			if (kof_scan_diag_report(&p->ctx, i, &sc->diag.rep[k]))
				k++;
		p->out->diag = sc->diag.rep;
		p->out->n_diag = k;
	}
	st_report_lineage(p);
}

/*
 * SCORE: a script's obfuscation scores, after its parse and before anything reads or rewrites it (scan_forms.c, sx_script_score). Every script
 * object of the tree, an island the evaluator carved included: an island reaches this row as a child, which is what makes its extraction a
 * branch of the recursive loop and its score a product of its own pipeline.
 */
static void st_score(struct kof_pipeline *p)
{
	sx_script_score(p->sc, &p->ctx, p->buf, p->out);
}

static void st_recover(struct kof_pipeline *p)
{
	sx_recover(p->sc, &p->ctx, p->opt, p->out);
}

static void st_open(struct kof_pipeline *p)
{
	sx_open_step(p);
}

/* The end of the OPEN stage, once, if it began. A refusal answers 0, which is
 * what the object's `broken` is then set to - nothing wanted to open it. */
/* Whether the rows of the current group produced a child that is not a carve:
 * a carve is a file glued on, so the host is still the subject - see
 * KOF_ANALYZE_CARVE. The one place this is asked. */
/* KNOWN DEFECT PIPE-EMU-ROOT-UNEXAMINED (2026-12-16, M) [sev H]: the interpreter's child of the root (UNPACK, Generic-Emulation) counts as the group's
 * yield, so CARVE ends the chain and EMBED and SIMILAR never run on the root; similarity-only diagnoses (Mirai strings, KOF_DIAG_SIMILAR over ELF_DATA)
 * are never asked (examined=0), and a raw dump child has no ELF_DATA region. Trigger: AUTO run opening a packed root. Effect: Mirai.A with emu_use 0, no
 * verdict with 1. Reproducer: /mnt/games/normtest/varlab/tools/vkid /mnt/games/normtest/varlab/eng/databases /mnt/games/normtest/varlab/corpus/Eragon2.0.dyn.plain.K3 1 (vs 0). Fix: do not count a child the interpreter
 * made (KOF_XF_EMULATED / opened by the emulate module) as the group's yield, as a carve is not; the root's later rows still run. */
static int group_yielded(const struct kof_pipeline *p)
{
	return p->sc->child.n - p->kids0 != p->sc->child.n_lvl[KOF_LEVEL_EMBEDDED] - p->carved0;
}

static void open_finish(struct kof_pipeline *p)
{
	if (p->open.state == KOF_OPEN_FRESH || p->open.state == KOF_OPEN_DONE)
		return;
	p->out->broken = sx_open_end(p->sc, &p->ctx, p->opt, &p->open);
}

/* The objects an executable holds in its variables. What it makes is found by looking, not declared, so it
 * is a carve: the host is still the subject (see KOF_ANALYZE_CARVE). */
static void st_embed(struct kof_pipeline *p)
{
	/* A STRING reader requests the shared native walk through oc_funcs.
	 * sx_routine_of selects PE and ELF. A RAW buffer with an architecture
	 * and CODE range misses this path, so it yields no stack strings or
	 * data references here. Explicitly supplied values can still match.
	 * In a four-byte x86-64 probe with a STRING reader, on_insn saw three
	 * instructions through ELF and zero through RAW. Calling
	 * kgenome_diag_walk_ensure directly on the same RAW bytes yielded
	 * three instructions and a CFG. This checks dispatch on one input. */
	if (sx_routine_of(p->ctx.format) && sx_string_readers(p->sc)) {
		(void)oc_funcs(&p->ctx);
		/* The similarity pass can consume references in function order.
		 * oc_strings_end also handles a pattern-only database where
		 * there is no similarity pass to visit those functions. */
		if (sx_mutation_loaded(p->sc))
			sx_need_mutation(p->sc, &p->ctx);
	}
	oc_strings_patches(p->sc, &p->ctx);
	/* KNOWN DEFECT PIPE-NO-FUNCTION-PASS (2026-12-10, R) [sev L]: with no similarity set (sx_mutation_loaded is false) there is no feed to ride, so every datum is read here together and not function by function.
	 * Trigger: a database whose only string reader is a pattern table. Effect: the string buffer is reused as before, but the places table (72 bytes a place) lives until here.
	 * Reproducer: none (read). Fix: a function loop of the engine's own, shared with the feed, when the feed is not loaded. Checklist row PIPE-17c. */
	oc_strings_end(p->sc);
	/* Release any retained instruction trace after the function pass.
	 * A later reader can reuse the CFG. A reader needing instruction
	 * bytes may still decode them again, so measure both walk count
	 * and decoded instructions when comparing CODE matching strategies. */
	oc_diag_trim(p->sc);
	(void)kof_objtree_embedded(&p->ctx, p->opt);   /* counted where each is pushed, by its level */
}

/*
 * `chain` rows are the ones the chain's stops apply to; `ends_group` closes a run
 * of rows that answer ONE question together: whether the object was opened. The
 * four opening steps are that group - an object can be a container of an encoded
 * payload, or a packer wrapped round a cipher, and the steps are ordered precisely
 * so each can act on what the one before left. Stopping between them when a child
 * appeared made the later steps never see the parent: measured, 5 of 38 encoded
 * Meterpreter stagers lost the child a decoder produced beside the one the
 * interpreter had already made. What stops the chain is the GROUP having produced
 * something, checked once at its end.
 */
#define ROW_CHAIN      1u
#define ROW_GROUP_END  2u

/*
 * DESIGN (owner 2026-11-29), not built: two phases for a binary. PHASE 1, cheap (structure): parse metadata and regions,
 * cut the DATA regions into blocks by bytes; every match that needs no decode runs here - metadata (F), anomalies (A),
 * patterns (M), data mutation blocks (window MinHash). PHASE 2, deep (code): disassembly, function partition, CFG blocks,
 * lineage, emulation - run when a loaded rule or a viewer request needs code facts. Ordering, not cutting: a match in
 * phase 1 does not end the scan ("Nothing a module says stops the scan", kofeng/CLAUDE.md). Blocks are used by their
 * KIND at their phase (the kind is carried in the pack: note above struct kof_mutation_block, kofmod/kofmutation.h).
 */
/* KNOWN DEFECT SCAN-DB-PERF-1 (2026-12-16, M) [sev H]: the first ELF CODE similarity reader costs a whole static walk (oc_funcs -> kgenome_fntab_build_walk -> kgenome_cfg_obj_build), and pipeline[] runs it for every ELF.
 * Trigger: a form with an ELF CODE block (diag-botnet, diag-trojan). Effect (2026-12-18, 254 x86-64 ELF, emulation forbidden, CPU in kscan_bytes, medians of 3): 0.27 s with a DATA form, 3.38 s with a CODE form.
 * Reproducer: tests/unit/mutation_demand.c rows code+none and data+code (a CODE reader walks; data+php no longer does: SCAN-DB-INACTIVE-ALL fixed). Callgrind of 20 files: walk 84%, signing 8%, 1.0002 decodes an instruction, one walk an object.
 * Fix: cut the walk's own cost an instruction (run and kgenome_cfg_obj_build about 900 Ir exclusive, the decoder about 530), or the owner's two phases above (code facts only for an object an eligible code rule reads). */
static const struct stage_row {
	enum kof_stage    stage;
	enum kof_analyze  step;         /* meaningful for the opening rows */
	unsigned          flags;
	void            (*run)(struct kof_pipeline *);
} pipeline[] = {
	/* step 1: the header - what the object is, its declared regions */
	{ KOF_STAGE_FACTS,     KOF_ANALYZE_UNWRAP,  0,                              st_facts },
	{ KOF_STAGE_SCORE,     KOF_ANALYZE_UNWRAP,  0,                              st_score },
	{ KOF_STAGE_RECOVER,   KOF_ANALYZE_RECOVER, 0,                              st_recover },
	/* DETECT and what the object asks: the place unchanged (owner Q3: detection is attached by a callback later) */
	{ KOF_STAGE_DETECT,    KOF_ANALYZE_UNWRAP,  0,                              st_detect },
	{ KOF_STAGE_EXAMINE,   KOF_ANALYZE_UNWRAP,  0,                              st_examine },
	/* the unpack call: the opening modules, given step 1's view of the object */
	{ KOF_STAGE_UNWRAP,    KOF_ANALYZE_UNWRAP,  ROW_CHAIN,                      st_open },
	{ KOF_STAGE_UNPACK,    KOF_ANALYZE_UNPACK,  ROW_CHAIN,                      st_open },
	{ KOF_STAGE_DECRYPT,   KOF_ANALYZE_DECRYPT, ROW_CHAIN,                      st_open },
	{ KOF_STAGE_CARVE,     KOF_ANALYZE_CARVE,   ROW_CHAIN | ROW_GROUP_END,      st_open },
	/* step 2: the contents - after the unpack call, before anything that walks */
	{ KOF_STAGE_CONTENTS,  KOF_ANALYZE_UNWRAP,  0,                              st_contents },
	/* step 3: the walk, built on the first ask (oc_walk), and what reads steps 2 and 3 */
	{ KOF_STAGE_EMBED,     KOF_ANALYZE_CARVE,   ROW_CHAIN | ROW_GROUP_END,      st_embed },
	{ KOF_STAGE_SIMILAR,   KOF_ANALYZE_UNWRAP,  ROW_CHAIN | ROW_GROUP_END,      st_similar },
	{ KOF_STAGE_SCRIPT,    KOF_ANALYZE_UNWRAP,  0,                              st_script },
	{ KOF_STAGE_SERVE,     KOF_ANALYZE_UNWRAP,  0,                              st_serve },
	{ KOF_STAGE_ANALYSE,     KOF_ANALYZE_UNWRAP,  0,                              st_analyse },
	/* the result: what the object leaves, its verdict, the report */
	{ KOF_STAGE_PUBLISH,   KOF_ANALYZE_UNWRAP,  0,                              st_publish },
	{ KOF_STAGE_VERDICT,   KOF_ANALYZE_UNWRAP,  0,                              st_verdict },
	{ KOF_STAGE_REPORT,    KOF_ANALYZE_UNWRAP,  0,                              st_report }
};

/*
 * THE STAGE'S ROW OF THE TIMING TABLE (kofdebug.h): every stage that can be the answer to "what
 * is slow" has one, not only the opening stage - the table read "unpack 100%" for a run in which
 * callgrind put the normaliser at two thirds (BE-7). The stages that carry no row of their own
 * (the host's bookkeeping) answer -1. A DEBUG build only: the macros are empty in a release one.
 */
static int stage_slot(enum kof_stage s)
{
	switch (s) {
	case KOF_STAGE_FACTS:   return (int)KOF_T_PARSE;
	case KOF_STAGE_RECOVER: return (int)KOF_T_RECOVER;
	case KOF_STAGE_DETECT:  return (int)KOF_T_MATCH;
	case KOF_STAGE_SIMILAR: return (int)KOF_T_SIMILAR;
	case KOF_STAGE_SCRIPT:  return (int)KOF_T_SCRIPT;
	default:                return -1;
	}
}

/* DEBUG: the stage's name for the trace (kof_stage in scan_int.h). In a release build KOF_TRACE keeps its
 * arguments inside a sizeof (kofdebug.h), so this is referenced and never called: `unused` says that is meant. */
static const char *__attribute__((unused)) stage_word(enum kof_stage s)
{
	static const char *const w[KOF_STAGE_COUNT] = {
		"FACTS", "SCORE", "RECOVER", "DETECT", "EXAMINE", "UNWRAP", "UNPACK", "DECRYPT", "CARVE", "CONTENTS", "EMBED", "SIMILAR", "SCRIPT",
		"SERVE", "ANALYSE", "PUBLISH", "VERDICT", "REPORT"
	};

	return (unsigned)s < (unsigned)KOF_STAGE_COUNT ? w[s] : "?";
}

static void run_row(struct kof_pipeline *p, const struct stage_row *r)
{
	const int slot = stage_slot(r->stage);

	KOF_TRACE("[stage] %s depth %u format %u arch %u size %llu\n", stage_word(r->stage), (unsigned)p->pdepth,
		  (unsigned)p->ctx.format, (unsigned)p->ctx.arch, (unsigned long long)p->buf.n);

	OC_MEM(p->sc, "stage %s begin depth %u size %llu", stage_word(r->stage), (unsigned)p->pdepth, (unsigned long long)p->buf.n);
	if (slot >= 0)
		KOF_TIME_BEGIN((enum kof_time_slot)slot);
	r->run(p);
	if (slot >= 0)
		KOF_TIME_END((enum kof_time_slot)slot);
	OC_MEM(p->sc, "stage %s end depth %u", stage_word(r->stage), (unsigned)p->pdepth);
}

/* One object through every stage. */
static void sx_pipeline_run(struct kof_pipeline *p)
{
	struct kof_scanner *sc = p->sc;
	const struct kof_scan_option *opt = p->opt;
	uint32_t i;
	int chain_begun = 0, chain_over = 0;

	for (i = 0; i < sizeof pipeline / sizeof pipeline[0]; i++) {
		const struct stage_row *r = &pipeline[i];

		p->stage = r->stage;
		p->step = r->step;
		if (!(r->flags & ROW_CHAIN)) {
			run_row(p, r);
			continue;
		}
		if (chain_over)
			continue;
		if (!chain_begun) {
			/* What the current GROUP of rows has produced is measured
			 * from where it began. */
			p->kids0 = sc->child.n;
			p->carved0 = sc->child.n_lvl[KOF_LEVEL_EMBEDDED];
			chain_begun = 1;
		}
		/* The OPEN stage ends where the host's own step begins. */
		if (r->stage == KOF_STAGE_SIMILAR)
			open_finish(p);
		run_row(p, r);
		/* The unpack run has had its chance to carry on the PE machine the API-resolution run
		 * left (EA8); nothing after this step reads it, so its pages go back now. */
		if (r->stage == KOF_STAGE_UNPACK)
			oc_emu_kept_drop(sc);
		/*
		 * PRODUCED SOMETHING, SO STOP.
		 *
		 * The object is a wrapper around the thing that just came out,
		 * and the thing is what is worth looking at. Asking a later
		 * step about the wrapper cannot help: normalising a compressed
		 * or encrypted blob finds no zero runs and no text, because
		 * there is none to find until it has been opened.
		 *
		 * n_kids is how the rest of this file already asks "was it
		 * opened" - see the open stage (scan_unpack.c), which compares
		 * the same counter across the same call. A container yields
		 * too, and stops the chain for the same reason: an archive's
		 * bytes ARE its members, and each member is normalised as
		 * itself when its own pass reaches this loop.
		 */
		/*
		 * A CARVED CHILD DOES NOT STOP THE CHAIN.
		 *
		 * The rule is "something came out of this, so the thing that
		 * came out is the subject" - true of a container's member and
		 * of an unpacked image, and false of a payload found by
		 * searching. Nothing declared that an ELF is carrying a file,
		 * so the host is a whole program that happens to have one glued
		 * on, and it still deserves the steps below.
		 *
		 * Measured before this: an 8.6 MB ELF with 4.2 MB appended had
		 * the appendix extracted and then no normalised view of itself
		 * at all, so the 4.4 MB that is the actual program - with a
		 * static library inside it to cut - was never rendered.
		 */
		/*
		 * WHAT THIS STEP PRODUCED, not what the object has.
		 *
		 * Both counters run for the whole object while `kids0` is this
		 * step's, so subtracting the total carved from the total kids
		 * and comparing against a per-step mark mixes two scopes. An
		 * earlier step's carve then reads as a shortfall in this one -
		 * harmless only because EMBED happens to end the group, which is the
		 * kind of accident that stops being true when a step is added.
		 */
		if (r->flags & ROW_GROUP_END) {
			if (group_yielded(p)) {
				chain_over = 1;
				open_finish(p);
				continue;
			}
			p->kids0 = sc->child.n;
			p->carved0 = sc->child.n_lvl[KOF_LEVEL_EMBEDDED];
		}
		/*
		 * And between steps, because a step is the unit of work that
		 * is worth interrupting: unpacking a large object is where the
		 * time goes, and a cancel asked for during it should not then
		 * pay for a normalisation nobody is waiting for.
		 */
		if (opt->should_stop && opt->should_stop(opt->stop_user)) {
			chain_over = 1;
			open_finish(p);
		}
	}
	/* A chain that ran to its end without a stop has finished the OPEN stage
	 * already, before SIMILAR; this is for one that never reached it. */
	open_finish(p);
}

void sx_scan_object(struct kof_scanner *sc, kof_buf buf,
		    const struct kof_scan_option *opt, struct kof_result *out,
		    uint32_t pdepth,
		    const char *inherit_predict, uint8_t as_fmt)
{
	struct kof_pipeline p;

	memset(&p, 0, sizeof p);
	p.sc = sc;
	p.opt = opt;
	p.out = out;
	p.buf = buf;
	p.pdepth = pdepth;
	p.inherit_predict = inherit_predict;
	p.as_fmt = as_fmt;
	sx_pipeline_run(&p);
	/* A walk made on an object whose chain stopped before EMBED (a diagnose of DETECT made it) still ends here: its last string is declared. */
	oc_strings_end(sc);
	sx_values_drop(sc);
	/* The walk's trace is a decode cache whose last reader is this object's pipeline (REPORT included): given back here, before the
	 * product moves (RP-O1, fixed 2026-12-01: it was dropped in a stage before the walk existed on an object whose first walk reader is the
	 * analysis, so it stayed to the next object; and a reader after that trim walked the object again, RP-O2). */
	oc_diag_trim(sc);
	oc_diag_tables_drop(sc);        /* (the tables' last readers ran in this pipeline: the routes and the report) */
	OC_MEM(sc, "object end depth %u size %llu (trace trimmed; products held to the next object)", (unsigned)pdepth, (unsigned long long)buf.n);
	/* What this object learned is shared with the renderings of it it made. */
	kof_prod_publish(sc);
	/* (The tables of the parsed view and the extent buffers that grew for the object are given back by the walk, after the host's callback: the
	 * image the result publishes - kof_result.image - is the live view of an ELF or a PE, and is valid until then. See tree_report's caller.) */
}
