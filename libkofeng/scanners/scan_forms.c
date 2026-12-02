/*
 * scan_forms.c - the forms of a script, as objects.
 */

#define _GNU_SOURCE

#include "scan_int.h"
#include "objtree.h"
#include "objctx_int.h"
#include "../analyzers/parsers/scripts/script_route.h"
#include <celllysis/script_islands.h>
#include <phenotype/diag_scan.h>
#include <stdlib.h>
#include <string.h>


/*
 * THE FORMS OF A SCRIPT, AS OBJECTS - and deliberately NOT inside
 * the open stage (scan_unpack.c).
 *
 * It was in there, which looked tidy and was wrong three ways, and the third
 * one is why nothing ever came of it:
 *
 *   - the open stage returns at its first line when the database has no
 *     unpacker modules. kofviewer opened with no --db is exactly that engine,
 *     so the reader who asked to see the folded form of a shell got a tree
 *     with no child in it and no reason given. Folding needs a lexical table
 *     and a parse; it does not need a database, and nothing about it should
 *     have been behind one.
 *   - it returns again once a signature has NAMED the object, unless the
 *     caller asked for every match. That is the right economy for a scan and
 *     the wrong one for these: a named webshell is the case where seeing what
 *     it builds matters most.
 *   - and it is under kof_mod_unpack_mode, which is about what a MODULE may
 *     do to the object it was handed. No module is involved here.
 *
 * What it does keep is the deep-scan gate, because that is the one condition
 * that is genuinely shared: everything here produces a child, and deep off
 * means do not descend.
 *
 * ONE CHILD AND NOT ONE PER PASS. The level is what the passes cost, not what
 * they are for: the form pass runs wherever the heuristics run, and level 2 -
 * the rung that already means "do the expensive thing the cheap things cannot"
 * - adds the fold, which walks every assignment looking for a constant right
 * hand side. What comes out is one object either way, in the LAST form the
 * levels asked for. A tree that carried the intermediate as well made the
 * reader decide which node to take a marker from, and the answer was never the
 * intermediate.
 */
int sx_script_forms(struct kof_scanner *sc, const struct kof_obj_ctx *ctx,
			const struct kof_scan_option *opt, uint32_t pdepth)
{
	if (sc->obj.open.broken || ctx->format != KOF_FMT_SCRIPT)
		return 0;
	if (!kof_objtree_may_open(opt) || pdepth > EMU_MAX_PACKER_DEPTH)
		return 0;

	return kof_scan_script_forms(ctx, opt->heur_level >= 2) != 0;
}

/*
 * THE SCORE STAGE: THE OBFUSCATION SCORES OF A SCRIPT OBJECT, made once in its own pipeline (owner, 2026-11-23: "trích xuất island -> norm cơ bản
 * -> tính obf score -> norm -> scan ... trích xuất island nên là một nhánh trong loop đệ quy"). An island the evaluator resolves is a CHILD of the
 * tree (objctx_script.c, script_island_declare: the extraction) and re-enters this loop; here, after its parse (FACTS) and before its
 * detection, its normalised view (SCRIPT) and the scan of that view, it is scored like every other script object. The file is scored at the
 * same place in its own pipeline. The result is the one carrier (kof_result.obf): the viewer, which used to ask for a scoring of its own on
 * request, reads it; a file's island rows are its children's records.
 *
 * WHAT IS SCORED: the object's bytes AS WRITTEN, in its language (ctx->subtype), code from the first byte when the object says so (a carved
 * island: kof_script_from_code), through the lib's own basic normalisation - the TEXT route's tokens of the text, each mapped to the class the
 * features were measured on, and the normalised text those tokens make (diag_text_obf_tok.c) - and nothing before it: no decode, no
 * evaluation (the owner's order: score what is written, then deobfuscate). The places of the object's island table (the one product of its
 * text, oc_script_islands: a server tag's body) are scored as units of the object when there are two or more, as the lib defines a unit.
 * NOT SCORED: a normalised view (a view stands for its parent: the parent's numbers are the view's) and an object that is not a script.
 */
_Static_assert(KOF_OBF_SCORED == KGENOME_DIAG_TEXT_OBF_SCORED && KOF_OBF_NO_MODEL == KGENOME_DIAG_TEXT_OBF_NO_MODEL &&
	       KOF_OBF_NO_CODE == KGENOME_DIAG_TEXT_OBF_NO_CODE && KOF_OBF_LIMIT == KGENOME_DIAG_TEXT_OBF_LIMIT &&
	       KOF_OBF_F_JSD_CUT == KGENOME_DIAG_TEXT_OBF_F_JSD_CUT, "kof_obf_score's states and flags are the lib's values");

void sx_script_score(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, kof_buf b, struct kof_result *out)
{
	struct kgenome_diag_text_obf_req rq;
	struct kgenome_diag_text_obf_set set;
	struct kgenome_diag_text_place *pl = NULL;
	const struct kgenome_script_islands *isl = NULL;
	struct kgenome_budget kb;
	enum kgenome_status st;
	struct kof_src_place where;
	struct kof_line_cur cur = { 0, 0, 0 };
	uint64_t need;
	uint32_t i;
	int island;

	if (ctx->format != KOF_FMT_SCRIPT || !b.p || !b.n || sc->obj.obf.v || !sc->cur.src)
		return;
	if (sc->cur.prod || kof_src_level_of(sc->cur.src) == KOF_LEVEL_NORMALIZE)
		return;
	/* an island is an EMBEDDED child whose text the program computes (KOF_XF_EVALUATED); its call site is its place in the parent */
	{
		uint32_t xf = kof_src_xf_of(sc->cur.src, NULL);

		island = kof_src_level_of(sc->cur.src) == KOF_LEVEL_EMBEDDED && (xf & KOF_XF_EVALUATED) &&
			 kof_src_place_of(sc->cur.src, &where);
	}
	memset(&rq, 0, sizeof rq);
	rq.in = b.p;
	rq.n = b.n;
	rq.lang = kof_script_textual_lang(ctx->subtype);
	rq.flags = kof_script_from_code(ctx) ? KGENOME_TEXTUAL_FRAGMENT : 0u;
	st = KGENOME_OK;
	if (rq.lang) {
		isl = oc_script_islands(ctx);
		/* KNOWN DEFECT OBF-ISL-2 (2026-11-23, R) [sev M]: "island" still has two carriers. An island the evaluator carves is a child object (one carrier,
		 * kof_src_declare_place); a place of the island table (a server tag's body: `<?php .. ?>` twice in a page) is a PLACE record of its file's set
		 * and no child. Trigger: any page with two or more tags. Effect: the two kinds reach a host by two paths (the file's records, its children).
		 * Reproducer: tests/unit/script_obf.c units(). Fix: declare places as children through script_island_declare - a change of every multi-tag
		 * page's tree (new objects, a constants walk each, evaluator islands found twice), not made without the owner (report, 2026-11-23). */
		if (isl)
			rq.n_isl = kof_script_places(isl, &pl);
		else
			st = KGENOME_TRUNCATED;         /* the table was refused (oc_script_parts said a limit): the places are not scored */
		if (isl && isl->lv[KGENOME_SCRIPT_ISL_SERVER][0].n && !pl)
			st = KGENOME_NOMEM;             /* the places could not be copied: said, not dropped */
	}
	rq.isl = pl;
	kgenome_budget_default(&kb, b.n, 0);
	kb.max_bytes = oc_lib_allow(oc_scan_room(sc));
	kb.led_account = oc_ledger_account;     /* what the scoring scan holds is the scanner's as it is taken (RP-L1: it was bounded, not charged) */
	kb.led_account_user = sc;
	rq.budget = &kb;
	/* KNOWN DEFECT OBF-LEX-1 (2026-11-23, M) [sev M]: the text is lexed again here (kgenome_diag_text_obf: kgenome_diag_scan_empty + its own lex) after the
	 * island table's lex (oc_script_parts) and beside the TEXT route's (objctx_textscan.c): work done twice. Trigger: every script object. Effect: callgrind
	 * on 198 corpus files: this stage 1.67 G of 2.56 G Ir (the lib's scoring 0.89 G, the island table now built for every script 0.53 G more than base);
	 * 0.42 -> 1.07 ms/file (--heur 1). Reproducer: valgrind --tool=callgrind kofscanner --heur 1 over php files. Fix: the lib scores the tokens of the one lex the table
	 * and the TEXT route already make (a token source in kgenome_diag_text_obf_req), and the places come from that lex. */
	kgenome_diag_text_obf(&rq, &set);
	free(pl);
	set.status = kgenome_status_merge(set.status, st);
	need = (uint64_t)set.n * sizeof *sc->obj.obf.v;
	if (set.n && need <= oc_scan_room(sc))
		sc->obj.obf.v = malloc((size_t)need);
	if (set.n && !sc->obj.obf.v) {
		OC_LIMIT(sc, "obfuscation scores over the memory ceiling");
		kgenome_diag_text_obf_free(&set);
		return;
	}
	for (i = 0; i < set.n; i++) {
		struct kof_obf_score *r = &sc->obj.obf.v[i];
		const struct kgenome_diag_text_obf_rec *g = &set.v[i];

		r->at = g->at;
		r->len = g->len;
		r->kind = (uint8_t)(g->kind == KGENOME_DIAG_TEXT_OBF_ISLAND ? KOF_OBF_PLACE : KOF_OBF_FILE);
		r->state = g->state;
		r->flags = g->flags;
		r->malewo = g->malewo;
		r->jsd3 = g->jsd3;
		/* the place of each unit, by the engine's one line count, in one forward pass (the records are in file order) */
		kof_script_line_col(b.p, b.n, g->at, &cur, &r->line, &r->col);
	}
	/* the object's own unit of an island is the island, at its call site in the parent, whose place the parent counted (kof_src_declare_place) */
	if (set.n && island) {
		sc->obj.obf.v[0].kind = (uint8_t)KOF_OBF_ISLAND;
		sc->obj.obf.v[0].at = where.at;
		sc->obj.obf.v[0].line = where.line;
		sc->obj.obf.v[0].col = where.col;
	}
	sc->obj.obf.n = set.n;
	sc->obj.obf.charged = need;
	scan_charge(sc, need);
	out->obf.v = sc->obj.obf.v;
	out->obf.n = set.n;
	out->obf.status = (uint8_t)set.status;
	kgenome_diag_text_obf_free(&set);
}

void sx_script_score_drop(struct kof_scanner *sc)
{
	if (!sc->obj.obf.v)
		return;
	free(sc->obj.obf.v);
	sc->obj.obf.v = NULL;
	sc->obj.obf.n = 0;
	oc_scan_release(sc, sc->obj.obf.charged);
	sc->obj.obf.charged = 0;
}
