/*
 * objctx_textscan.c - the ONE scan of a script's text, made for whichever stage asks first and shared by the other two.
 *
 * WHY. The symbol block (the names a script calls), the constants stage and the diagnose stage each walked the object's text with the TEXT route
 * (kgenome_diag_scan_text): the names with on_node, the constants with on_const and on_head, the graph with none. The graph does not depend on which
 * callbacks are set (tests/lib/genome/diag_text_scan_same.c, and the node dump of every script corpus), so one walk gives all three. Callgrind over 71 php, 299 js and 297 shell
 * scripts: the walks were 55 to 75% of the instructions of a scan.
 *
 * THE ORDER IS THE ENGINE'S: the names are asked first (the gate reads them), the constants next (heuristic level 2), the graph last. The scan is made by the first stage that asks and
 * it tells the names and - when the level asks for the constants and the object is one the constants stage will take - collects them, because the stage that comes later
 * cannot ask a walk that has been made. A stage that finds the scan not made for what it needs (the constants not collected: the level was not asked at that
 * moment) makes its own and replaces it, so what a stage reads is always what a walk of its own would have given.
 *
 * WHAT IS KEPT, AND UNTIL WHEN: the scan, the distinct names and the collected constants, until the object ends (kof_scan_text_drop, sx_obj_begin). The graph leaves with
 * oc_text_take, which hands the diagnose stage its scan: it is that stage's from then on, and it is freed with the diagnose product (kof_scan_diag_drop) - a caller that takes one outside
 * that stage owns it and frees it (tests/unit/text_scan_hold.c did not, and unit-asan reported the scan it took). What is held is the scanner's memory (scan_charge) and is given back with it.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "objctx_int.h"
#include "scan_int.h"
#include "../kofcore/kofdebug.h"
#include "../kofcore/tabgrow.h"
#include "../analyzers/parsers/scripts/script_apply.h"
#include "../analyzers/parsers/scripts/script_parse.h"
#include "../analyzers/parsers/scripts/script_route.h"
#include "../analyzers/parsers/scripts/script_sym.h"
#include "../analyzers/parsers/binaries/funcs.h"
#include <phenotype/diag_scan.h>
#include <phenotype/diag_text_names.h>
#include <textual/textual.h>

static int same_text(const struct kof_scan_obj_text *t, uint32_t lang, kof_buf b)
{
	return t->base == b.p && t->n == b.n && t->lang == lang;
}

/* Everything the product holds, given back; `deep` is the object's and stays. */
static void text_clear(struct kof_scanner *sc)
{
	struct kof_scan_obj_text *t = &sc->obj.text;
	uint8_t deep = t->deep, made = t->made;

	if (t->s)
		kgenome_diag_scan_free(t->s);   /* what it held leaves the scanner's account as it is freed (its ledger's account) */
	oc_scan_release(sc, (uint64_t)t->cap_name * sizeof *t->name);       /* the name table's capacity is what was charged (name_kept) */
	free(t->name);
	oc_consts_free(t->consts);
	if (t->islands) {
		kgenome_diag_text_islands_free(t->islands);
		free(t->islands);
	}
	memset(t, 0, sizeof *t);
	t->deep = deep;
	t->made = made;
}

void kof_scan_text_drop(struct kof_scanner *sc)
{
	text_clear(sc);
	sc->obj.text.deep = 0;
}

/* A name the scan told, kept (the table's own string: it stays valid). */
static void name_kept(void *user, const char *name, uint32_t len)
{
	struct kof_scanner *sc = user;
	struct kof_scan_obj_text *t = &sc->obj.text;

	(void)len;
	if (t->n_name == t->cap_name) {
		uint32_t nc = kof_cap_double(t->cap_name, 32u);
		const uint64_t more = (uint64_t)(nc - t->cap_name) * sizeof *t->name;  /* charged to the scan's ledger first (REV-D8b) */
		const char **nn = nc && more <= oc_scan_room(sc) ? realloc(t->name, (size_t)nc * sizeof *nn) : NULL;

		if (!nn) {
			t->names_lost = 1;
			return;
		}
		scan_charge(sc, more);
		t->name = nn;
		t->cap_name = nc;
	}
	t->name[t->n_name++] = name;
}

static void text_literal(void *user, const uint8_t *val, uint32_t n)
{
	struct kof_scanner *sc = user;

	sx_string_declare(sc, sc->obj.values.ctx, val, n);
}

static void text_value(void *user, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n)
{
	struct kof_scanner *sc = user;

	if (sc->obj.text.consts)
		oc_consts_on_const(sc->obj.text.consts, off, len, val, n);
	if (sc->obj.values.ctx && sx_string_readers(sc))
		sx_string_declare(sc, sc->obj.values.ctx, val, n);
}

static void text_head(void *user, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n)
{
	struct kof_scanner *sc = user;

	oc_consts_on_head(sc->obj.text.consts, off, len, val, n);
}

/* Make the scan of `b`, telling the names and - when `consts` - collecting the constants, and keep it. 1 when it was made. */
static int text_make(struct kof_scanner *sc, uint32_t lang, kof_buf b, int consts)
{
	struct kof_scan_obj_text *t = &sc->obj.text;
	struct kgenome_budget kb;
	struct kgenome_diag_text_names_acc *acc;
	struct kgenome_diag_text_req rq = { .base = b.p, .size = b.n, .lang = lang, .budget = &kb, .apply = kof_script_apply };

	text_clear(sc);
	acc = kgenome_diag_text_names_new(lang, name_kept, sc);
	if (!acc)
		return 0;
	rq.on_node = kgenome_diag_text_names_node;
	rq.user = acc;
	if (consts || sx_string_readers(sc)) {
		if (sc->obj.values.ctx && sx_string_readers(sc))
			rq.on_literal = text_literal;
		rq.on_const = text_value;
		rq.const_user = sc;
	}
	if (consts) {
		t->consts = oc_consts_new(sc, lang, b.n);
		if (!t->consts) {
			kgenome_diag_text_names_free(acc);
			return 0;
		}
		rq.on_head = text_head;
		/*
		 * ISLANDS, THE SAME WALK (2026-11-10): the set is this call's own, small allocation -
		 * a failure here does not fail the scan (the const-fold and the names still run), it
		 * only means no island is collected for this object, said once (rule 4: a cap never
		 * deletes evidence silently).
		 */
		t->islands = calloc(1, sizeof *t->islands);
		if (t->islands)
			rq.islands = t->islands;
		else
			oc_scan_limit(sc);
	}
	kgenome_budget_default(&kb, b.n, 0);
	kb.max_bytes = oc_lib_allow(oc_scan_room(sc));
	kb.led_account = oc_ledger_account;     /* what the scan holds is the scanner's as it is taken (one carrier: its ledger) */
	kb.led_account_user = sc;
	t->s = kgenome_diag_scan_text(&rq);
	kgenome_diag_text_names_free(acc);
	if (!t->s) {
		text_clear(sc);
		return 0;
	}
	t->base = b.p;
	t->n = b.n;
	t->lang = lang;
	t->made = (uint8_t)(t->made < 255u ? t->made + 1u : 255u);
	t->eval_cut = (uint8_t)(kgenome_diag_scan_eval_cut(t->s) != 0);
	return 1;
}

/* Will the constants stage take this object: the level asks, the language is one the evaluator writes, and the object is not a view of a script (a form of a form is the form). */
static int consts_expected(const struct kof_scanner *sc, uint32_t lang, kof_buf b)
{
	return sc->obj.text.deep && oc_script_consts_serves(lang) && sc->cur.src && kof_src_level_of(sc->cur.src) != KOF_LEVEL_NORMALIZE &&
	       b.n <= sc->ledger.obj_cap;
}

void oc_text_values(struct kof_scanner *sc, const struct kof_obj_ctx *ctx)
{
	kof_buf b = sc->match.m.data;
	uint32_t lang;

	if (!sx_string_readers(sc) || !oc_text_served(ctx))
		return;
	lang = kof_script_textual_lang(ctx->subtype);
	if (lang && b.n && ((!same_text(&sc->obj.text, lang, b) &&
	    (b.n > UINT32_MAX || !text_make(sc, lang, b, consts_expected(sc, lang, b)))) || sc->obj.text.eval_cut)) {
		sc->obj.values.failed = 1;
		oc_scan_limit(sc);
	}
}

static void feed_names(void *user, void (*put)(void *, const char *, uint32_t), void *put_user)
{
	const struct kof_scan_obj_text *t = &((const struct kof_scanner *)user)->obj.text;
	uint32_t i;

	for (i = 0; i < t->n_name; i++)
		put(put_user, t->name[i], (uint32_t)strlen(t->name[i]));
}

/*
 * THE SYMBOL BLOCK OF AN OBJECT: a script's names come from the one scan of its text, made now if no stage has made it; every other format is the one builder
 * sym_any.c picks (kof_syms_build_grow). `*passes` is how many times a builder ran, for the product's count.
 */
uint32_t oc_syms_build(struct kof_scanner *sc, const struct kof_obj_ctx *ctx, const struct kgenome_pe_imptab *imp, uint32_t *passes)
{
	uint32_t lang = oc_text_served(ctx) ? kof_script_textual_lang(ctx->subtype) : 0u;
	kof_buf b = kof_buf_make(sc->match.m.data.p, sc->match.m.data.n);

	const uint64_t was = sc->syms.cap;
	uint32_t n;

	if (lang && b.p && b.n && b.n <= 0xffffffffu &&
	    (same_text(&sc->obj.text, lang, b) || text_make(sc, lang, b, consts_expected(sc, lang, b))) && !sc->obj.text.names_lost)
		n = kof_syms_build_grow_script(feed_names, sc, &sc->syms.buf, &sc->syms.cap, passes);
	/*
	 * THE SYMBOL BLOCK IS THE ONE READER OF THE TABLES THAT RUNS BEFORE STEP 2 (fix_pipe package 8): DETECT reads it (the prefilter's SYM halves,
	 * the matcher's SYM search, a diagnose gate) and EXAMINE, before OPEN. Measured (fix_pipe/one/c2run, scratch counters): block reads in DETECT
	 * 476 and EXAMINE 118 on corp300 with the test signatures, 0 with the release database. So it asks the latched builder (oc_tables) itself,
	 * and the tables are then made at its first ask instead of at step 2: the same one build.
	 * TODO(owner): the owner's model is "step 1 (header) -> unpack -> step 2 (contents)"; a rule that searches symbols before OPEN is the case
	 * where step 1 is not enough. Default kept: the block is built when DETECT asks. Alternative: SYM rules move after step 2 (output may move).
	 */
	else    /* no scan (not a script the route reads, nothing to read, memory refused): the block from a scan of its own, as it always was */
		n = kof_syms_build_grow(&(const struct kof_syms_req){ .format = ctx->format, .subtype = ctx->subtype, .data = b.p, .data_n = b.n,
							 .info = ctx->file_header, .imports = imp, .elf_tables = oc_tables(sc, ctx) },
					 &sc->syms.buf, &sc->syms.cap, passes);
	oc_kept_grew(sc, was, sc->syms.cap);    /* the block grew in the scanner's kept buffer: charged (RP-L1) */
	return n;
}

struct oc_consts *oc_text_consts(struct kof_scanner *sc, uint32_t lang, kof_buf b)
{
	struct kof_scan_obj_text *t = &sc->obj.text;

	if (same_text(t, lang, b) && t->consts)
		return t->consts;
	return text_make(sc, lang, b, 1) ? t->consts : NULL;
}

int oc_text_eval_cut(const struct kof_scanner *sc)
{
	return sc->obj.text.eval_cut;
}

const struct kgenome_diag_text_island_set *oc_text_islands(struct kof_scanner *sc, uint32_t lang, kof_buf b)
{
	struct kof_scan_obj_text *t = &sc->obj.text;

	if (same_text(t, lang, b) && t->consts)
		return t->islands;
	return text_make(sc, lang, b, 1) ? t->islands : NULL;
}

struct kgenome_diag_scan *oc_text_take(struct kof_scanner *sc, uint32_t lang, kof_buf b)
{
	struct kof_scan_obj_text *t = &sc->obj.text;
	struct kgenome_diag_scan *s = t->s;

	if (!s || !same_text(t, lang, b))
		return NULL;
	t->s = NULL;            /* handed on still charged to this scanner (its ledger's account): the diagnose scan holds it now */
	return s;
}
