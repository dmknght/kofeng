/*
 * diag_text_obf.c - THE OBFUSCATION SCORES OF A SCRIPT, AS WRITTEN (diag_scan.h, kgenome_diag_text_obf; owner 2026-11-22): the units of the text, each
 * given its MaLeWo and its 3-g Jen-Shannon. The tokens are read once for the whole text (diag_text_obf_tok.c) and an island is the run of them that
 * starts inside it, so an island is not lexed again and reads the same tokens the file does.
 *
 * WHY NO WALK. The measure this replaced (2026-11-13, "ObfScore") counted the transforms the route's constant evaluator applied to make each callee: it
 * read the text after evaluation, the layers the program computes included. The owner's order is the opposite - score what is written, then
 * deobfuscate - so nothing here evaluates, and the TEXT route's walk is not run.
 */

#include <stdlib.h>
#include <string.h>

#include "diag_text_obf_private.h"

/* The two numbers of the unit [a, e) of `x` (`bytes` its span: the file's size, an island's length) into `r`; what refused it goes to `*st`. */
static void score_unit(const struct kgenome_diag_text_obf_text *x, uint32_t a, uint32_t e, uint64_t bytes, struct kgenome_diag_text_obf_rec *r,
		       enum kgenome_status *st)
{
	const struct kgenome_diag_text_obf_model *m = &kgenome_diag_text_obf_models[x->lang];
	double f[KGENOME_DIAG_TEXT_OBF_NFEAT];
	struct kgenome_diag_text_obf_hist h;
	enum kgenome_status s;

	if (a >= e) {
		r->state = KGENOME_DIAG_TEXT_OBF_NO_CODE;
		return;
	}
	s = kgenome_diag_text_obf_features(x, a, e, bytes, f);
	if (s == KGENOME_OK)
		s = kgenome_diag_text_obf_hist_make(x, a, e, &h);
	if (s != KGENOME_OK) {
		r->state = KGENOME_DIAG_TEXT_OBF_LIMIT;
		*st = kgenome_status_merge(*st, s);
		return;
	}
	r->malewo = kgenome_diag_text_obf_malewo(m, f);
	r->jsd3 = kgenome_diag_text_obf_conformal(m, bytes, kgenome_diag_text_obf_jsd(m, &h));
	if (h.cut)
		r->flags |= KGENOME_DIAG_TEXT_OBF_F_JSD_CUT;
	kgenome_diag_text_obf_hist_free(x, &h);
	r->state = KGENOME_DIAG_TEXT_OBF_SCORED;
}

void kgenome_diag_text_obf(const struct kgenome_diag_text_obf_req *rq, struct kgenome_diag_text_obf_set *out)
{
	struct kgenome_diag_text_obf_text x;
	struct kgenome_diag_scan *s;
	struct kgenome_budget kb;
	enum kgenome_status st = KGENOME_OK;
	uint32_t n_rec, i;
	uint64_t end = 0;

	memset(out, 0, sizeof *out);
	if (!rq)
		return;
	/* the FILE, and the islands only when there are two or more: one island is the file's own number again */
	n_rec = 1u + (rq->n_isl >= 2u ? rq->n_isl : 0u);
	out->v = calloc(n_rec, sizeof *out->v);
	if (!out->v) {
		out->status = KGENOME_NOMEM;
		return;
	}
	out->n = 1;
	out->v[0].kind = KGENOME_DIAG_TEXT_OBF_FILE;
	out->v[0].len = rq->n;
	if (kgenome_diag_text_obf_lang_of(rq->lang) < 0) {
		out->v[0].state = KGENOME_DIAG_TEXT_OBF_NO_MODEL;
		return;
	}
	if (!rq->budget)
		kgenome_budget_default(&kb, rq->n, 0);
	s = kgenome_diag_scan_empty(rq->in, rq->n, rq->budget ? rq->budget : &kb, &st);
	if (!s) {
		out->v[0].state = KGENOME_DIAG_TEXT_OBF_LIMIT;
		out->status = kgenome_status_merge(st, KGENOME_NOMEM);
		return;
	}
	st = kgenome_diag_text_obf_text_make(&x, s, rq->in, rq->n, rq->lang, rq->flags);
	if (st != KGENOME_OK) {
		out->v[0].state = KGENOME_DIAG_TEXT_OBF_LIMIT;
		out->status = st;
		kgenome_diag_scan_free(s);
		return;
	}
	score_unit(&x, 0, x.n, rq->n, &out->v[0], &out->status);
	for (i = 0; n_rec > 1u && i < rq->n_isl; i++) {
		const struct kgenome_diag_text_place *q = &rq->isl[i];
		struct kgenome_diag_text_obf_rec *r;

		if (!q->len || q->off < end || q->off > rq->n || q->len > rq->n - q->off) {
			out->status = kgenome_status_merge(out->status, KGENOME_TRUNCATED);
			continue;
		}
		end = q->off + q->len;
		r = &out->v[out->n++];
		r->kind = KGENOME_DIAG_TEXT_OBF_ISLAND;
		r->at = q->off;
		r->len = q->len;
		score_unit(&x, kgenome_diag_text_obf_at(&x, q->off), kgenome_diag_text_obf_at(&x, end), q->len, r, &out->status);
	}
	kgenome_diag_text_obf_text_free(&x);
	kgenome_diag_scan_free(s);
}

void kgenome_diag_text_obf_free(struct kgenome_diag_text_obf_set *s)
{
	if (!s)
		return;
	free(s->v);
	memset(s, 0, sizeof *s);
}
