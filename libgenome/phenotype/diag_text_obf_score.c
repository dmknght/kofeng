/*
 * diag_text_obf_score.c - THE TWO SCORERS of the obfuscation scores (diag_text_obf_private.h), over the model of one language (diag_text_obf_model.c, generated):
 * the experiment's numpy code (obfus_eval5/code/an5.py fixed_transform + obfus_eval3/code/scorers3.py Maha('lw'); obfus_eval2/code/extract_eng.py jsd and obfus_eval3/code/analyze3.py
 * conformal) evaluated in the same order, in double. What a float of the experiment was, is a float here: the JSD it compared with its calibration
 * scores was stored as float32, and so is this one before it is compared.
 */

#include <float.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "diag_text_obf_private.h"
#include <kofdebug.h>

/* ---- MaLeWo: the fixed transform, then the distance ---- */

void kgenome_diag_text_obf_da(const double f[KGENOME_DIAG_TEXT_OBF_NFEAT], double t[KGENOME_DIAG_TEXT_OBF_NFEAT])
{
	uint32_t j;

	for (j = 0; j < KGENOME_DIAG_TEXT_OBF_NFEAT; j++) {
		double x = f[j];

		if (isnan(x))
			x = 0;
		else if (isinf(x))
			x = x > 0 ? DBL_MAX : -DBL_MAX;
		if (j == 0u || j == 12u)                /* log_bytes, paren_depth */
			t[j] = x;
		else if (j == 1u || j == 2u)            /* bytes_per_token, bytes_per_structure */
			t[j] = log1p(x > 0 ? x : 0);
		else                                    /* the proportions */
			t[j] = asin(sqrt(x < 0 ? 0 : x > 1 ? 1 : x));
	}
}

double kgenome_diag_text_obf_malewo(const struct kgenome_diag_text_obf_model *m, const double f[KGENOME_DIAG_TEXT_OBF_NFEAT])
{
	double d[KGENOME_DIAG_TEXT_OBF_NFEAT], q = 0;
	uint32_t j, k;

	kgenome_diag_text_obf_da(f, d);
	for (j = 0; j < KGENOME_DIAG_TEXT_OBF_NFEAT; j++)
		d[j] -= m->centre[j];
	for (j = 0; j < KGENOME_DIAG_TEXT_OBF_NFEAT; j++) {
		double s = 0;

		for (k = 0; k < KGENOME_DIAG_TEXT_OBF_NFEAT; k++)
			s += m->prec[j * KGENOME_DIAG_TEXT_OBF_NFEAT + k] * d[k];
		q += d[j] * s;
	}
	return sqrt(q > 0 ? q : 0);
}

/* ---- the character 3-grams (feats.ngram_hist, n = 3) ---- */

uint32_t kgenome_diag_text_obf_bin3(const uint8_t *p)
{
	uint64_t h = 0;
	uint32_t k;

	for (k = 0; k < 3u; k++)
		h = h * 0x100000001B3ull + p[k] + (uint64_t)(k + 1u);
	h ^= h >> 29;
	h *= 0xBF58476D1CE4E5B9ull;
	h ^= h >> 32;
	return (uint32_t)(h & (KGENOME_DIAG_TEXT_OBF_NBINS - 1u));
}

/* The bins of a unit ascending: two passes of a radix sort over their 18 bits (9 a pass), through `tmp` (m entries). Measured on a 0.9 MB php file:
 * qsort was 29 M of the 154 M instructions the scores cost. */
static void sort_bins(uint32_t *v, uint32_t *tmp, uint32_t m)
{
	uint32_t cnt[512], pass, i;

	for (pass = 0; pass < 2u; pass++) {
		uint32_t sh = 9u * pass, sum = 0;
		uint32_t *from = pass ? tmp : v, *to = pass ? v : tmp;

		memset(cnt, 0, sizeof cnt);
		for (i = 0; i < m; i++)
			cnt[(from[i] >> sh) & 511u]++;
		for (i = 0; i < 512u; i++) {
			uint32_t c = cnt[i];

			cnt[i] = sum;
			sum += c;
		}
		for (i = 0; i < m; i++)
			to[cnt[(from[i] >> sh) & 511u]++] = from[i];
	}
}

enum kgenome_status kgenome_diag_text_obf_hist_make(const struct kgenome_diag_text_obf_text *x, uint32_t a, uint32_t e,
						     struct kgenome_diag_text_obf_hist *h)
{
	const uint8_t *p;
	uint32_t n, m, i, k;
	uint64_t need;

	memset(h, 0, sizeof *h);
	if (a >= e || e > x->n)
		return KGENOME_OK;
	p = x->u + x->t[a].u;
	n = x->t[e - 1u].u + x->t[e - 1u].un - x->t[a].u;
	if (n > KGENOME_DIAG_TEXT_OBF_CHAR_CAP) {
		n = KGENOME_DIAG_TEXT_OBF_CHAR_CAP;
		h->cut = 1;
	}
	if (n < 3u)
		return KGENOME_OK;
	m = n - 2u;
	need = 3ull * m * sizeof(uint32_t);
	if (!kgenome_ledger_charge(x->led, need))
		return (KOF_TRACE("[cut] %s:%d obfuscation score: %llu bytes of histograms are refused by the ledger\n", __FILE__, __LINE__, (unsigned long long)need), KGENOME_OVER_BUDGET);
	h->bin = malloc((size_t)m * sizeof *h->bin);
	h->cnt = malloc((size_t)m * sizeof *h->cnt);
	h->base = malloc((size_t)m * sizeof *h->base);
	h->charged = need;
	if (!h->bin || !h->cnt || !h->base) {
		kgenome_diag_text_obf_hist_free(x, h);
		return KGENOME_NOMEM;
	}
	for (i = 0; i < m; i++)
		h->bin[i] = kgenome_diag_text_obf_bin3(p + i);
	sort_bins(h->bin, h->base, m);  /* `base` is free until the JSD fills it */
	for (i = 0, k = 0; i < m; i++) {
		if (k && h->bin[k - 1u] == h->bin[i]) {
			h->cnt[k - 1u]++;
			continue;
		}
		h->bin[k] = h->bin[i];
		h->cnt[k++] = 1u;
	}
	h->n = k;
	return KGENOME_OK;
}

void kgenome_diag_text_obf_hist_free(const struct kgenome_diag_text_obf_text *x, struct kgenome_diag_text_obf_hist *h)
{
	if (h->charged && x->led)
		kgenome_ledger_release(x->led, h->charged);
	h->charged = 0;
	free(h->bin);
	free(h->cnt);
	free(h->base);
	h->bin = h->cnt = h->base = NULL;
	h->n = 0;
}

void kgenome_diag_text_obf_base(const struct kgenome_diag_text_obf_model *m, const uint32_t *bin, uint32_t n, uint32_t *cnt)
{
	uint32_t i, blk = UINT32_MAX, at = 0, end = 0, cur = 0, cur_bin = 0;
	int have = 0;

	for (i = 0; i < n; i++) {
		uint32_t k = bin[i] >> 8;

		if (k != blk) {         /* the bins ascend: a block is entered once, and read from its start */
			blk = k;
			at = m->base_blk[k];
			end = m->base_blk[k + 1u];
			have = 0;
		}
		while ((!have || cur_bin < bin[i]) && at < end) {
			uint32_t v = 0, sh = 0;

			cur_bin = (k << 8) | m->base[at++];
			while (at < end) {
				uint8_t c = m->base[at++];

				v |= (uint32_t)(c & 0x7fu) << sh;
				sh += 7u;
				if (!(c & 0x80u))
					break;
			}
			cur = v;
			have = 1;
		}
		cnt[i] = have && cur_bin == bin[i] ? cur : 0u;
	}
}

float kgenome_diag_text_obf_jsd(const struct kgenome_diag_text_obf_model *m, struct kgenome_diag_text_obf_hist *h)
{
	double tot = 0, nb = (double)KGENOME_DIAG_TEXT_OBF_NBINS, t1 = 0, t2 = 0, qs = 0, j;
	uint32_t i;

	if (!h->n)
		return 0.0f;
	kgenome_diag_text_obf_base(m, h->bin, h->n, h->base);
	for (i = 0; i < h->n; i++)
		tot += h->cnt[i];
	for (i = 0; i < h->n; i++) {
		double P = h->cnt[i] / tot, Q = (h->base[i] + 1.0) / (m->base_tot + nb), M = 0.5 * (P + Q);

		t1 += P * log2(P / M);
		t2 += Q * log2(Q / M);
		qs += Q;
	}
	j = 0.5 * t1 + 0.5 * (t2 + (1.0 - qs > 0 ? 1.0 - qs : 0.0));
	return (float)j;
}

uint32_t kgenome_diag_text_obf_bucket(const struct kgenome_diag_text_obf_model *m, uint64_t bytes)
{
	uint32_t k, b = 0;

	for (k = 0; k + 1u < KGENOME_DIAG_TEXT_OBF_BUCKETS; k++)
		b += bytes >= m->edge[k];
	return b;
}

double kgenome_diag_text_obf_conformal(const struct kgenome_diag_text_obf_model *m, uint64_t bytes, float j)
{
	uint32_t k = kgenome_diag_text_obf_bucket(m, bytes), lo = m->cal_at[k], hi = m->cal_at[k + 1u], n = hi - lo, ge;

	while (lo < hi) {               /* the first calibration score >= j */
		uint32_t md = lo + (hi - lo) / 2u;

		if (m->cal[md] < j)
			lo = md + 1u;
		else
			hi = md;
	}
	ge = m->cal_at[k + 1u] - lo;
	return -log10((1.0 + ge) / ((double)n + 1.0));
}

/* ---- the checksum of a model's tables (the generator writes it; a test recomputes it) ---- */

static uint64_t sum_u64(uint64_t h, uint64_t v)
{
	uint32_t k;

	for (k = 0; k < 8u; k++) {      /* byte order fixed (little end first), so the sum is the same on every host */
		h ^= (uint8_t)(v >> (8u * k));
		h *= 0x100000001b3ull;
	}
	return h;
}

static uint64_t sum_dbl(uint64_t h, double d)
{
	uint64_t v;

	memcpy(&v, &d, sizeof v);
	return sum_u64(h, v);
}

uint32_t kgenome_diag_text_obf_model_sum(const struct kgenome_diag_text_obf_model *ms, uint32_t n)
{
	uint64_t h = 0xcbf29ce484222325ull;
	uint32_t l, j, i;

	for (l = 0; l < n; l++) {
		const struct kgenome_diag_text_obf_model *m = &ms[l];

		h = sum_u64(h, m->n_fit);
		for (j = 0; j < KGENOME_DIAG_TEXT_OBF_NFEAT; j++)
			h = sum_dbl(h, m->centre[j]);
		for (j = 0; j < KGENOME_DIAG_TEXT_OBF_NFEAT * KGENOME_DIAG_TEXT_OBF_NFEAT; j++)
			h = sum_dbl(h, m->prec[j]);
		h = sum_u64(h, m->base_n);
		for (i = 0; i <= KGENOME_DIAG_TEXT_OBF_BLOCKS; i++)
			h = sum_u64(h, m->base_blk[i]);
		for (i = 0; i < m->base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS]; i++)
			h = sum_u64(h, m->base[i]);
		h = sum_dbl(h, m->base_tot);
		for (j = 0; j + 1u < KGENOME_DIAG_TEXT_OBF_BUCKETS; j++)
			h = sum_u64(h, m->edge[j]);
		for (j = 0; j <= KGENOME_DIAG_TEXT_OBF_BUCKETS; j++)
			h = sum_u64(h, m->cal_at[j]);
		for (i = 0; i < m->cal_at[KGENOME_DIAG_TEXT_OBF_BUCKETS]; i++)
			h = sum_dbl(h, (double)m->cal[i]);
	}
	return (uint32_t)(h ^ (h >> 32));
}
