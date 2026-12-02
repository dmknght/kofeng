/*
 * objctx_script_consts.c - what a script computes, written where it was computed: the engine's half of the two lib calls that make it.
 *
 * `$u = str_replace('T|', '', $a . $b . $c)` says what it makes only when it runs, and a view that keeps the call says nothing about the
 * program it builds. The EVALUATOR is the lib's (kgenome_diag_text_req.on_const: the same one that reads a callee's name and the code a
 * script hands to create_function, so there is one place that knows what str_replace and a join come to; its string functions are the
 * engine's hook, script_apply.h) and the TEXT WRITER is the lib's (kgenome_textual_subst, which writes a value the way the language writes a
 * literal). What is here is the decision between them: collect what the evaluator reports, within the allowance a script's decoded text has
 * (oc_script_dec_room), and have the text written with it. It replaced an older folder (script_fold.c) that carried an evaluation of its own
 * and read perl, powershell and tcl (the only rows of its table with a variable sigil besides php) with a str_replace they do not have; this
 * is asked of every language the evaluator serves and whose row has a `quote` (oc_script_consts_serves).
 *
 * A BOUND THAT FIRES IS REPORTED (oc_scan_limit) and what was collected up to it is still written: a constant left in its computed form is
 * a view that says less, never one that says something false.
 */

#define _GNU_SOURCE

#include <stdlib.h>
#include <string.h>

#include "objctx_int.h"
#include "../kofcore/tabgrow.h"
#include "../analyzers/parsers/scripts/script_apply.h"
#include "../kofcore/kofdebug.h"
#include <phenotype/diag_scan.h>
#include <textual/textual.h>

struct sub_rec {
	uint32_t off, len, vn;
	uint8_t bare;           /* a call's head: the value is a name, written as it is */
	uint64_t voff;          /* into the arena, which moves while it grows: an offset, resolved when it stops */
};

struct oc_consts {
	struct kof_scanner *sc;         /* whose ledger holds the table and the arena (their capacities are the amount: oc_consts_free) */
	uint32_t lang;
	struct sub_rec *r;
	uint32_t n, cap;
	uint8_t *arena;
	uint64_t an, acap, room;
	int fail;
};

static void on_range(struct oc_consts *a, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n, int bare)
{

	if (a->fail)
		return;
	/* a value the language cannot write as one literal (a line break in a vbscript string, "%>" in a page) stays the expression that makes it */
	if (!bare && !kgenome_textual_subst_can(a->lang, val, n))
		return;
	if (off > 0xffffffffu || len > 0xffffffffu - off || a->an + n > a->room) {
		KOF_TRACE("[script] consts: allowance spent at off=%llu, %u byte(s) wanted\n",
			  (unsigned long long)off, n);
		a->fail = 1;            /* the allowance for what a script computes is spent */
		return;
	}
	if (a->n == a->cap) {
		uint32_t nc = kof_cap_double(a->cap, 16u);
		const uint64_t more = (uint64_t)(nc - a->cap) * sizeof *a->r;          /* charged to the scan's ledger first (REV-D8c) */
		struct sub_rec *nr = nc && more <= oc_scan_room(a->sc) ? realloc(a->r, (size_t)nc * sizeof *nr) : NULL;

		if (!nr) {
			a->fail = 1;
			return;
		}
		scan_charge(a->sc, more);
		a->r = nr;
		a->cap = nc;
	}
	if (a->an + n > a->acap) {
		uint64_t nc = a->acap ? a->acap * 2u : 4096u;
		uint8_t *na;

		while (nc < a->an + n)
			nc *= 2u;
		na = nc - a->acap <= oc_scan_room(a->sc) ? realloc(a->arena, (size_t)nc) : NULL;
		if (!na) {
			a->fail = 1;
			return;
		}
		scan_charge(a->sc, nc - a->acap);
		a->arena = na;
		a->acap = nc;
	}
	if (n)                  /* an empty value may come with no pointer */
		memcpy(a->arena + a->an, val, n);
	a->r[a->n++] = (struct sub_rec){ (uint32_t)off, (uint32_t)len, n, (uint8_t)bare, a->an };
	a->an += n;
}

int oc_script_consts_serves(uint32_t lang)
{
	return lang && kgenome_diag_text_serves(lang) && kgenome_textual_subst_can(lang, NULL, 0);
}

void oc_consts_on_const(void *u, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n)
{
	on_range(u, off, len, val, n, 0);
}

/* The head of a call whose variable is one name: written bare, where it stands. */
void oc_consts_on_head(void *u, uint64_t off, uint64_t len, const uint8_t *val, uint32_t n)
{
	on_range(u, off, len, val, n, 1);
}

struct oc_consts *oc_consts_new(struct kof_scanner *sc, uint32_t lang, uint64_t n)
{
	struct oc_consts *c = calloc(1, sizeof *c);

	if (c) {
		c->sc = sc;
		c->lang = lang;
		c->room = oc_script_dec_room(sc, n);
	}
	return c;
}

void oc_consts_free(struct oc_consts *c)
{
	if (!c)
		return;
	oc_scan_release(c->sc, (uint64_t)c->cap * sizeof *c->r + c->acap);
	free(c->r);
	free(c->arena);
	free(c);
}

/*
 * What the evaluator reported for this text, written where it was computed. The report comes from the one scan of the text (objctx_textscan.c): the one the names
 * stage made with the constants asked for, or - when none was - the one this makes and keeps for the diagnose stage.
 */
uint32_t oc_script_consts(struct kof_scanner *sc, uint32_t lang, kof_buf b, uint8_t **text, uint32_t *text_n, uint64_t *charged)
{
	struct oc_consts *a;
	struct kgenome_textual_subst *sub = NULL;
	uint8_t *out = NULL;
	uint64_t cap;
	uint32_t i, w, nr, n_sub = 0;

	*text = NULL;
	*text_n = 0;
	*charged = 0;
	a = oc_text_consts(sc, lang, b);
	/* the evaluator's bound that fired (an expression nested past it) is said: what was collected is true, and partial. NOT the scan's status: that is
	 * the names' too (a table of them that filled) and the diagnose stage reports it from its own scan of the same text. */
	if (!a || oc_text_eval_cut(sc)) {
		KOF_TRACE("[script] consts: evaluator cut, a=%p\n", (void *)a);
		oc_scan_limit(sc);
	}
	if (!a)
		return 0;
	if (a->fail)
		oc_scan_limit(sc);
	if (!a->n) {
		KOF_TRACE("[script] consts: nothing collected, lang=%u\n", (unsigned)lang);
		goto done;
	}
	sub = malloc((size_t)a->n * sizeof *sub);
	if (!sub)
		goto done;
	for (i = 0; i < a->n; i++)
		sub[i] = (struct kgenome_textual_subst){ a->r[i].off, a->r[i].len, a->arena + a->r[i].voff, a->r[i].vn, a->r[i].bare };
	/* the constants came in order, the heads after them: in file order, and a head inside a range already taken is that range's (kgenome_textual_subst_order) */
	nr = kgenome_textual_subst_order(sub, a->n);
	cap = kgenome_textual_subst_cap(lang, b.p, (uint32_t)b.n, sub, nr);
	/* The text is the scanner's memory like any other: it has to fit under the ceiling, and under what 32 bits can address. */
	if (cap > 0xffffffffu || cap > oc_scan_room(sc) / 2u) {
		KOF_TRACE("[script] consts: text buffer of %llu byte(s) over the ceiling, not written\n",
			  (unsigned long long)cap);
		oc_scan_limit(sc);
		goto done;
	}
	out = malloc((size_t)cap);
	if (!out)
		goto done;
	w = kgenome_textual_subst(lang, b.p, (uint32_t)b.n, sub, nr, out, (uint32_t)cap);
	if (!w) {
		free(out);
		goto done;
	}
	scan_charge(sc, cap);
	*charged = cap;
	*text = out;
	*text_n = w;
	n_sub = nr;
done:
	KOF_TRACE("[script] consts done: %u substitution(s), %u byte(s) written\n", (unsigned)n_sub,
		  (unsigned)*text_n);
	free(sub);
	return n_sub;
}
