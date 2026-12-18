/*
 * scan_explain.c - where the markers and blocks of a matched detection form are, for the report (kscan_explain).
 *
 * THE THIRD LEVEL OF THE REPORT: diagnose, matcher, part (struct kof_diag_part). The first two are recorded while the form is
 * answered (objctx_diag_form.c); this is asked after, for a diagnose that matched, and only when the report is on - a scan that
 * nobody explains never gets here. Nothing is stored for it and nothing in the scan's own path calls it.
 *
 * A MARKER is located by the same matcher the scan used (kof_match_where over the extents of the regions the matcher names).
 * A BLOCK is a set of window hashes and the similarity matcher counts windows without positions, so its place is found by one more
 * walk over the object's units - the list the feed credits (kof_scan_mutation_units, cut as sx_feed_cut cuts it) - asking each unit
 * which of the block's hashes it holds (kgenome_mutation_member): the unit holding the most is the place. The percentage and the
 * count are the matcher's own (kof_mutation_pct, kof_mutation_matched), not recomputed.
 *
 * WHAT IT DOES NOT SAY: a block that lies across two units reports the one that holds more of it; an object fed whole by its
 * unpacker (level UNPACK) is one unit; a region the units list leaves out (a header) has no place and `place` is 0.
 */

#include "../kofcore/kofdebug.h"
#include "scan_int.h"
#include "objctx_int.h"
#include "../analyzers/parsers/kofformat.h"
#include "../analyzers/parsers/binaries/funcs.h"
#include "../detectors/mutations/kofmutation.h"
#include "../databases/pack/diagform.h"
#include "../databases/pack/dbtables.h"
#include "../analyzers/cfgsign.h"
#include <celllysis/mutation.h>
#include <celllysis/cfg.h>

#include <string.h>

struct xpend {
	const uint32_t *hash;
	uint32_t        n, mask, best;
	uint8_t         side;
	uint8_t         idx;            /* the part */
};

struct xwalk {
	struct kof_diag_report *out;
	struct xpend             p[KOF_DIAG_REPORT_PARTS];
	uint32_t                n_p;
	const uint8_t          *bytes;
	const uint8_t          *syms;
	uint32_t                n_syms;
	const struct kof_parser *fp;
	const struct kof_obj_ctx *ctx;
	uint64_t                n_bytes;
#if 0 /* DISABLED by the owner 2026-11-15 (CFG): the ledger of func_hold's signing; re-enable with func_hold */
	const struct kof_cfgsign_host *cfg;
#endif
};

static const char *mname(const struct kof_parser *fp, uint32_t mask)
{
	if (mask == KOF_SCAN_ALL)
		return "ALL";
	if (fp && fp->region_name && mask && !(mask & (mask - 1u))) {
		const char *n = fp->region_name(mask), *q;

		/* "KOF_SCAN_ELF_CODE" is read as "CODE": the prefix says the format, which the report's reader knows. */
		if (n && !strncmp(n, "KOF_SCAN_", 9) && (q = strchr(n + 9, '_')) != NULL)
			return q + 1;
		return n;
	}
	return NULL;
}

static uint32_t popcount_bits(const uint8_t *b, uint32_t n_bits)
{
	uint32_t i, c = 0;

	for (i = 0; i < n_bits; i++)
		c += (uint32_t)((b[i >> 3] >> (i & 7u)) & 1u);
	return c;
}

/*
 * DISABLED by the owner 2026-11-15: CFG and its hash are not used by the scan or the viewer; kept for re-enable.
 * To re-enable: take this #if 0 out, the call in unit_cb and the `cfg` member of struct xwalk (both in #if 0), with kof_cfgsign_function (analyzers/cfgsign.c) and kgenome_mutation_signature answering KGENOME_MUTATION_SIG_CFG.
 * The code below is inside #if 0 (it holds comments, and C block comments do not nest).
 */
#if 0 /* DISABLED by the owner 2026-11-15 (CFG) */
/*
 * THE HOLD OF A FUNCTION UNIT against a block: the unit's CFG sketch (kof_cfgsign_function, the one signing function) against the block's keys, as the
 * matcher scored it (kgenome_cfg_overlap: hit of taken). Returns the hits (0 when the unit is not signed) and fills the unit's id, the fold of its keys as
 * --blocks prints it.
 */
static uint32_t func_hold(const struct xwalk *w, const struct xpend *p, const struct kgenome_func *first, uint32_t *id)
{
	struct kof_cfgsign cs;
	struct kof_cfgsign_req rq;
	struct kgenome_cfg_sign bs;
	uint32_t hit, taken;

	memset(&rq, 0, sizeof rq);
	rq.ctx = w->ctx;
	rq.data.p = w->bytes;
	rq.data.n = w->n_bytes;
	rq.off = first->off;
	rq.len = first->len;
	rq.host = w->cfg;
	rq.wk = kof_scan_of(w->ctx)->obj.diag.walk;     /* the object's blocks and the table's decode, as the feed reads them */
	*id = 0;
	if (kof_cfgsign_function(&rq, &cs) != KOF_CFGSIGN_SIGNED)
		return 0;
	*id = kof_mutation_fold(cs.sign.key, cs.sign.n_key);
	kgenome_cfg_keys_sign(&bs, p->hash, p->n);
	kgenome_cfg_overlap(&cs.sign, &bs, &hit, &taken);
	return hit;
}
#endif /* DISABLED by the owner 2026-11-15 (CFG) */

static int unit_cb(void *user, uint32_t region, uint64_t off, uint64_t len, uint32_t side, const struct kgenome_func *first)
{
	struct xwalk *w = user;
	uint32_t k;

	for (k = 0; k < w->n_p; k++) {
		struct xpend *p = &w->p[k];
		uint8_t bits[(KOF_FORM_HASH_MAX + 7u) / 8u];
		uint32_t c;
		const uint32_t sig = kgenome_mutation_signature(first);
		struct kof_diag_part *part;

		if (side != p->side || !(p->mask & (region | KOF_SCAN_ALL)) || !len)
			continue;
		/* A function unit has no signature (KGENOME_MUTATION_SIG_NONE): it holds nothing of any block. */
		if (sig == KGENOME_MUTATION_SIG_NONE)
			continue;
		/* DISABLED by the owner 2026-11-15: the hold of a CFG-signed function unit. To re-enable: take this #if 0 out with func_hold's. */
#if 0 /* DISABLED by the owner 2026-11-15 (CFG) */
		if (sig == KGENOME_MUTATION_SIG_CFG) {
			c = func_hold(w, p, first, &unit_id);
		} else
#endif /* DISABLED by the owner 2026-11-15 (CFG) */
		{
			/* KNOWN DEFECT EXPLAIN-CFG-PLACE (2026-12-18, M) [sev M]: scoring holds a CFG block by key overlap (kof_mutation_cfg_unit), this replay (func_hold disabled) tests window membership, so a CFG hit is never located.
			 * Trigger: ELF_CODE SIMILAR block scoring 100% on a CFG-signed function. Effect: hit=1, place=0, no unit id.
			 * Reproducer: run.sh regions (audit 2026-12-18). Fix: keep the winning unit when the score is made, or replay the same CFG eligibility and kgenome_cfg_overlap. */
			memset(bits, 0, sizeof bits);
			kgenome_mutation_member(p->hash, p->n, w->bytes + off, len, bits);
			c = popcount_bits(bits, p->n);
		}
		if (c <= p->best)
			continue;
		p->best = c;
		part = &w->out->part[p->idx];
		part->place = 1;
		part->off = off;
		part->plen = len;
		part->region = region;
		part->place_hits = c;
		{
			uint32_t blk[KGENOME_MUTATION_MINHASH_K], nb;

			/* The unit's own id, as --blocks prints it: a near match (70%) has a different block hash than the diagnose's, which is why the id
			 * of the diagnose's block cannot find the unit's row. (A CFG-signed unit's id was its keys' fold: DISABLED by the owner 2026-11-15 with func_hold.) */
			nb = kgenome_mutation_unit_minhash(first, w->bytes + off, len, blk);
			part->unit_id = nb >= kgenome_mutation_block_min(region) ? kof_mutation_fold(blk, nb) : 0u;
		}
		part->region_name = mname(w->fp, region);
		/* NM-2: the one naming of a function (kof_func_name), kept only when it is a real name (kof_result.h: "else empty"). It was kof_sym_name_at with
		 * any section, so a function with no symbol (value 0) took the first record of value 0: a PE import or an ELF undefined symbol. */
		if (!first || !kof_func_name(first, w->syms, w->n_syms, w->bytes, w->n_bytes, part->func, sizeof part->func))
			part->func[0] = 0;
	}
	return 0;
}

void oc_explain_parts(const struct kof_obj_ctx *ctx, uint32_t i, struct kof_diag_report *out)
{
	struct kof_scanner *sc = kof_scan_of(ctx);
	const struct kof_diag *d;
	const struct kof_form *f;
	const struct kof_parser *fp;
	struct xwalk w;
	uint32_t k, a, total = 0;

	out->n_part = 0;
	out->n_part_total = 0;
	if (!sc || !sc->eng || !sc->diag.xm || i >= sc->eng->n_diag || out->state != KOF_DIAG_ST_MATCH)
		return;
	d = &sc->eng->diag[i];
	f = d->form;
	if (!f)
		return;
	fp = kof_parser_of(ctx->format);
	memset(&w, 0, sizeof w);
	w.out = out;
	w.fp = fp;
	w.ctx = ctx;
	for (k = 0; k < f->n_match && k < KOF_DIAG_REPORT_MATCH; k++) {
		const struct kof_form_match *m = &f->match[k];

		if (sc->diag.xm[i][k].result == KDET_M_NOT_ASKED)
			continue;
		if (m->kind == KOF_FORM_M_FIND && (m->rule == KOF_FORM_R_AT || kof_form_rule_is_range(m->rule)))
			continue;               /* a marker at an offset or in a range: the matcher's answer is the place; not listed */
		for (a = 0; a < m->n; a++) {
			struct kof_diag_part *part;

			total++;
			if (out->n_part >= KOF_DIAG_REPORT_PARTS)
				continue;
			part = &out->part[out->n_part];
			memset(part, 0, sizeof *part);
			part->matcher = (uint8_t)k;
			if (m->kind == KOF_FORM_M_FIND) {
				const struct kof_form_str *s = &f->str[m->arg[a]];
				struct kof_str_ent e;
				const uint8_t *bytes = f->pool + s->off;
				struct kof_ext_buf *eb = kof_scan_ext_buf(sc, 0);
				uint32_t n, j, nosym = m->mask & ~KOF_SCAN_SYM;

				memset(&e, 0, sizeof e);
				e.len = s->len;
				e.kind = s->kind;
				e.flags = s->flags;
				part->kind = KDET_P_MARKER;
				part->id = m->arg[a];
				part->n = s->len;
				part->mask = m->mask;
				part->mask_name = mname(fp, m->mask);
				n = nosym ? kof_scan_resolve_range(ctx, nosym, eb) : 0u;
				for (j = 0; j < n && !part->place; j++) {
					uint64_t at = kof_match_where(&sc->match.m, eb->v[j].off, eb->v[j].len, bytes, e.len, e.kind, e.flags);

					if (at != KGENOME_BROKEN) {
						part->place = 1;
						part->off = at;
						/* KNOWN DEFECT EXPLAIN-MARKER-PLACE (2026-12-18, M) [sev M]: plen is e.len, which for HEX is the compiled program size, and region is the constant 0.
						 * Trigger: HEX "61 6c ?? 68 61" at offset 6 of a 16-byte RAW view; a marker in an UNKNOWN extent. Effect: plen=74 instead of 5; region=0 instead of KOF_SCAN_UNKNOWN.
						 * Reproducer: run.sh diag_form_engine (audit 2026-12-18). Fix: take the end of the successful match from kof_match_where (gaps vary) and the region of the extent that holds it. */
						part->plen = e.len;
						part->region = 0;
					}
				}
				/* KNOWN DEFECT EXPLAIN-STRING-HIT (2026-12-18, M) [sev M]: fx_find counts a STRING marker by sx_value_hit, this replay asks only byte ranges and symbols, so a part the form counted shows hit=0.
				 * Trigger: KOF_SCAN_STRING (or a mixed mask) form matched on collected values. Effect: found=2/2 with hit=0 on both parts (value_pair, value_mixed).
				 * Reproducer: run.sh diag_form_engine (audit 2026-12-18). Fix: read the same sx_value_hit by form and marker id; keep place=0 when the value has no file offset. */
				part->hit = (uint8_t)(part->place || ((m->mask & KOF_SCAN_SYM) && oc_find_str_mask(ctx, m->mask, &e, bytes)));
			} else {
				const struct kof_form_block *b = &f->block[m->arg[a]];
				uint32_t gi = f->blk_base + m->arg[a];
				/* The form's own hashes are not kept (MEM-1): the engine's copy is, in the pool the matcher borrows. */
				const struct kof_mutation_block *eb_ = gi >= sc->eng->n_blk && gi - sc->eng->n_blk < sc->eng->n_dblk
					? &sc->eng->dblk[gi - sc->eng->n_blk] : NULL;
				const uint32_t *hh = eb_ ? sc->eng->dpool + eb_->first_hash : NULL;

				if (!hh) {
					continue;           /* not reachable for a loaded form; never read a table past its end */
				}
				part->kind = KDET_P_BLOCK;
				part->id = kof_mutation_fold(hh, b->n_hash);
				part->n = b->n_hash;
				part->mask = b->mask;
				part->mask_name = mname(fp, b->mask);
				part->side = b->side;
				part->pct = (uint8_t)kof_mutation_pct(&sc->mutation, gi);
				part->matched = kof_mutation_matched(&sc->mutation, gi);
				{
					/* pct is matched / n as the matcher counted them: for a block a function unit held by shape, `n` is the elements of
					 * the union the estimate was made over (kof_mutation_counts), which is not always the block's own count */
					uint32_t seen_, n_;

					if (kof_mutation_counts(&sc->mutation, gi, &seen_, &n_) && n_)
						part->n = (uint16_t)n_;
				}
				part->hit = (uint8_t)(part->pct >= m->thresh);
				w.p[w.n_p].hash = hh;
				w.p[w.n_p].n = b->n_hash;
				w.p[w.n_p].mask = b->mask;
				w.p[w.n_p].side = b->side;
				w.p[w.n_p].idx = out->n_part;
				w.n_p++;
			}
			out->n_part++;
		}
	}
	out->n_part_total = (uint8_t)(total > 255u ? 255u : total);
	if (w.n_p) {
		kof_buf b = kof_src_buf(sc->cur.src);

		w.bytes = b.p;
		w.n_bytes = b.n;
		w.syms = kof_scan_result_syms(sc, sc->cur.src, &w.n_syms);
		if (!b.p)
			return;
		if (kof_src_level_of(sc->cur.src) == KOF_LEVEL_UNPACK) {
			(void)unit_cb(&w, KOF_SCAN_ALL, 0, b.n, KGENOME_MUTATION_SIDE_USER, NULL);
		} else {
			struct kof_scan_cut cut;

			sx_feed_cut(sc, ctx, sc->cur.present, &cut);
#if 0 /* DISABLED by the owner 2026-11-15 (CFG): func_hold's ledger; re-enable with func_hold */
			w.cfg = cut.cfg;
#endif
			kof_scan_mutation_units(ctx, b, sc->cur.present, &cut, kof_scan_ext_buf(sc, 1), unit_cb, &w);
		}
	}
}
