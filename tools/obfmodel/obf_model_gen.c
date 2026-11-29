/*
 * obf_model_gen - writes libgenome/phenotype/diag_text_obf_model.c, the model tables of the obfuscation scores of a script (kgenome_diag_text_obf,
 * diag_scan.h): for php, javascript, python and shell, the centre and the inverse of the Ledoit-Wolf shrunk covariance of the clean fit set's 18
 * features through the fixed transform (MaLeWo: kgenome_diag_text_obf_da), the clean fit set's character 3-gram counts and the calibration scores per
 * size bucket (3-g Jen-Shannon).
 *
 * WHY IT IS A TOOL, AND IS NOT RUN BY `make`. The model is a function of a corpus that is not in this tree (the clean script corpus of the obfuscation
 * experiment, about 1 GB). The tables it writes are checked in, as the x86 tables are (tools/genotype/x86_gen.c); the file says it is generated, and
 * carries the checksum of what this tool wrote (kgenome_diag_text_obf_model_crc), which tests/lib/genome/diag_text_obf.c recomputes from the compiled
 * tables, so a hand edit is a test failure. Re-run: `make obf-model CORPUS=<dir>`.
 *
 * WHAT IT READS (the experiment's choices, obfus_eval2/code/lists.py and obfus_eval3/code/analyze3.py, unchanged):
 *   <corpus>/manifest.tsv  set, lang, project, label, md5, bytes, relpath, origin: the rows whose set is "clean", of 50 bytes to 2,000,000 bytes on disk
 *   <corpus>/splits.tsv    lang, repeat, part, project: repeat 0's parts. FIT = the clean files of its fit projects that hold a code token (the model);
 *                          CALIBRATE = those of its calibrate projects (the 3-gram scores' calibration). The size buckets are the quartiles of
 *                          log(bytes + 1) over every clean file of the language, written as the smallest size in each upper bucket.
 * The features, the 3-grams and the JSD are the LIB's own (diag_text_obf_private.h), so the model is fitted on exactly what the engine computes.
 *
 * tests/lib/genome/diag_text_obf.c includes this file (OBF_MODEL_GEN_NO_MAIN) and runs the fit and the packing on sets whose answer it knows.
 *
 * usage: obf_model_gen <corpus dir> <out .c>
 *        obf_model_gen --dump <php|js|py|sh> < paths    one line per unit of each file (the check against the experiment's code): the record of
 *                                                         kgenome_diag_text_obf with the engine's islands, and the unit's 18 features
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE             /* strdup */
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <phenotype/diag_text_obf_private.h>
#include <celllysis/script_islands.h>

#define NF KGENOME_DIAG_TEXT_OBF_NFEAT
#define NB KGENOME_DIAG_TEXT_OBF_NBINS
#define MIN_BYTES 50u
#define MAX_BYTES 2000000u

static const char *const lang_name[KGENOME_DIAG_TEXT_OBF_L_N] = { "php", "js", "py", "sh" };
static const uint32_t lang_id[KGENOME_DIAG_TEXT_OBF_L_N] = { KGENOME_TEXTUAL_LANG_PHP, KGENOME_TEXTUAL_LANG_JS, KGENOME_TEXTUAL_LANG_PY,
							     KGENOME_TEXTUAL_LANG_SH };

static void die(const char *what)
{
	fprintf(stderr, "obf_model_gen: %s\n", what);
	exit(1);
}

static void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1u);

	if (!p)
		die("out of memory");
	return p;
}

static uint8_t *read_file(const char *path, uint64_t *n)
{
	FILE *f = fopen(path, "rb");
	uint8_t *b;
	long sz;

	*n = 0;
	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) || (sz = ftell(f)) < 0 || fseek(f, 0, SEEK_SET)) {
		fclose(f);
		return NULL;
	}
	b = xmalloc((size_t)sz + 1u);
	if (fread(b, 1, (size_t)sz, f) != (size_t)sz) {
		free(b);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*n = (uint64_t)sz;
	return b;
}

/* ---- the corpus ---- */

enum part { P_NONE = 0, P_FIT, P_CAL, P_TEST };

struct row {
	char    *path;
	char    *project;
	uint64_t bytes;
	int      part;
	int      code;                  /* holds a code token */
	double   f[NF];
};

struct rows {
	struct row *v;
	uint32_t n, cap;
};

/* Split a tab-separated line in place: up to `max` fields. */
static uint32_t fields(char *line, char **f, uint32_t max)
{
	uint32_t k = 0;
	char *p = line;

	while (k < max) {
		char *t = strchr(p, '\t');

		f[k++] = p;
		if (!t)
			break;
		*t = 0;
		p = t + 1;
	}
	p = f[k - 1u] + strlen(f[k - 1u]);
	while (p > f[k - 1u] && (p[-1] == '\n' || p[-1] == '\r'))
		*--p = 0;
	return k;
}

struct projset {
	char   **v;
	uint32_t n, cap;
};

static void proj_add(struct projset *s, const char *p)
{
	if (s->n == s->cap) {
		s->cap = s->cap ? 2u * s->cap : 256u;
		s->v = realloc(s->v, s->cap * sizeof *s->v);
		if (!s->v)
			die("out of memory");
	}
	s->v[s->n++] = strdup(p);
}

static int proj_has(const struct projset *s, const char *p)
{
	uint32_t i;

	for (i = 0; i < s->n; i++)
		if (!strcmp(s->v[i], p))
			return 1;
	return 0;
}

static void read_rows(const char *dir, const char *lang, struct rows *R)
{
	char path[4096], line[16384], *f[8];
	struct projset fit = { 0 }, cal = { 0 }, test = { 0 };
	FILE *m;

	snprintf(path, sizeof path, "%s/splits.tsv", dir);
	if (!(m = fopen(path, "r")))
		die("cannot open splits.tsv");
	while (fgets(line, sizeof line, m)) {
		if (fields(line, f, 4) != 4 || strcmp(f[0], lang) || strcmp(f[1], "0"))
			continue;
		proj_add(!strcmp(f[2], "fit") ? &fit : !strcmp(f[2], "calibrate") ? &cal : &test, f[3]);
	}
	fclose(m);
	snprintf(path, sizeof path, "%s/manifest.tsv", dir);
	if (!(m = fopen(path, "r")))
		die("cannot open manifest.tsv");
	while (fgets(line, sizeof line, m)) {
		struct stat st;
		struct row *r;

		if (fields(line, f, 8) < 7 || strcmp(f[0], "clean") || strcmp(f[1], lang))
			continue;
		snprintf(path, sizeof path, "%s/%s", dir, f[6]);
		if (stat(path, &st) || st.st_size < (off_t)MIN_BYTES || st.st_size > (off_t)MAX_BYTES)
			continue;
		if (R->n == R->cap) {
			R->cap = R->cap ? 2u * R->cap : 1024u;
			R->v = realloc(R->v, R->cap * sizeof *R->v);
			if (!R->v)
				die("out of memory");
		}
		r = &R->v[R->n++];
		memset(r, 0, sizeof *r);
		r->path = strdup(path);
		r->project = strdup(f[2]);
		r->bytes = (uint64_t)st.st_size;
		r->part = proj_has(&fit, f[2]) ? P_FIT : proj_has(&cal, f[2]) ? P_CAL : proj_has(&test, f[2]) ? P_TEST : P_NONE;
	}
	fclose(m);
}

/* ---- one file through the lib ---- */

struct one {
	struct kgenome_diag_scan *s;
	struct kgenome_diag_text_obf_text x;
	struct kgenome_diag_text_obf_hist h;
	uint8_t *buf;
	uint64_t n;
};

/* The file's text, its features and its 3-grams. 0 when it holds no code token. */
static int one_open(struct one *o, const char *path, uint32_t lang, double f[NF])
{
	struct kgenome_budget kb;

	memset(o, 0, sizeof *o);
	o->buf = read_file(path, &o->n);
	if (!o->buf)
		die("cannot read a corpus file");
	kgenome_budget_default(&kb, o->n, 0);
	o->s = kgenome_diag_scan_empty(o->buf, o->n, &kb, NULL);
	if (!o->s)
		die("no scan");
	if (kgenome_diag_text_obf_text_make(&o->x, o->s, o->buf, o->n, lang, 0) != KGENOME_OK)
		die("the text was refused");
	if (!o->x.n)
		return 0;
	if (kgenome_diag_text_obf_features(&o->x, 0, o->x.n, o->n, f) != KGENOME_OK || kgenome_diag_text_obf_hist_make(&o->x, 0, o->x.n, &o->h) != KGENOME_OK)
		die("a unit was refused");
	return 1;
}

static void one_close(struct one *o)
{
	kgenome_diag_text_obf_hist_free(&o->x, &o->h);
	kgenome_diag_text_obf_text_free(&o->x);
	kgenome_diag_scan_free(o->s);
	free(o->buf);
}

/* ---- the fit (scorers3.EcdfNormal, Maha('lw'), ledoit_wolf_fast) ---- */

static int dbl_cmp(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return x < y ? -1 : x > y;
}

static int flt_cmp(const void *a, const void *b)
{
	float x = *(const float *)a, y = *(const float *)b;

	return x < y ? -1 : x > y;
}

struct model {
	uint32_t n_fit;
	double   centre[NF], prec[NF * NF];
	uint8_t *base;
	uint32_t base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS + 1u], base_n;
	double   base_tot;
	uint64_t edge[KGENOME_DIAG_TEXT_OBF_BUCKETS - 1u];
	float   *cal;
	uint32_t cal_at[KGENOME_DIAG_TEXT_OBF_BUCKETS + 1u];
};

/* Gauss-Jordan with partial pivoting: the inverse of the p x p matrix `a` (destroyed) into `inv`. */
static void invert(double *a, double *inv, uint32_t p)
{
	uint32_t i, j, k;

	for (i = 0; i < p * p; i++)
		inv[i] = 0;
	for (i = 0; i < p; i++)
		inv[i * p + i] = 1;
	for (k = 0; k < p; k++) {
		uint32_t piv = k;
		double d;

		for (i = k + 1u; i < p; i++)
			if (fabs(a[i * p + k]) > fabs(a[piv * p + k]))
				piv = i;
		if (a[piv * p + k] == 0)
			die("singular covariance");
		if (piv != k)
			for (j = 0; j < p; j++) {
				double t = a[k * p + j];

				a[k * p + j] = a[piv * p + j];
				a[piv * p + j] = t;
				t = inv[k * p + j];
				inv[k * p + j] = inv[piv * p + j];
				inv[piv * p + j] = t;
			}
		d = a[k * p + k];
		for (j = 0; j < p; j++) {
			a[k * p + j] /= d;
			inv[k * p + j] /= d;
		}
		for (i = 0; i < p; i++) {
			double c = a[i * p + k];

			if (i == k || c == 0)
				continue;
			for (j = 0; j < p; j++) {
				a[i * p + j] -= c * a[k * p + j];
				inv[i * p + j] -= c * inv[k * p + j];
			}
		}
	}
}

static void fit_malewo(struct model *M, const struct rows *R)
{
	uint32_t n = 0, i, j, k, r;
	double *X, *Z, S[NF * NF], C[NF * NF], P[NF * NF], loc[NF], sc[NF], mu[NF], mu_s = 0, d2 = 0, b2, lam, sq2 = 0, quad = 0, s2 = 0;

	for (r = 0; r < R->n; r++)
		n += R->v[r].part == P_FIT && R->v[r].code;
	if (n < NF + 1u || n > 65535u)
		die("the fit set is too small or too large for the tables (n_fit 19 .. 65535)");
	M->n_fit = n;
	X = xmalloc((size_t)n * NF * sizeof *X);
	Z = xmalloc((size_t)n * NF * sizeof *Z);
	for (r = 0, i = 0; r < R->n; r++)
		if (R->v[r].part == P_FIT && R->v[r].code)
			memcpy(&X[(size_t)i++ * NF], R->v[r].f, sizeof R->v[r].f);
	/* the transformed fit set, through the lib's own transform (an5.py: fixed_transform, then fit_score('S1_LW', ..., 'none')) */
	for (i = 0; i < n; i++)
		kgenome_diag_text_obf_da(&X[(size_t)i * NF], &Z[(size_t)i * NF]);
	/* Maha('lw'): loc = mean, sc = std (1 where it is <= 1e-12), Z = (A - loc) / sc */
	for (j = 0; j < NF; j++) {
		double s = 0, v = 0;

		for (i = 0; i < n; i++)
			s += Z[(size_t)i * NF + j];
		loc[j] = s / n;
		for (i = 0; i < n; i++) {
			double d = Z[(size_t)i * NF + j] - loc[j];

			v += d * d;
		}
		sc[j] = sqrt(v / n) > 1e-12 ? sqrt(v / n) : 1.0;
		for (i = 0; i < n; i++)
			Z[(size_t)i * NF + j] = (Z[(size_t)i * NF + j] - loc[j]) / sc[j];
	}
	/* Ledoit-Wolf, target trace(S)/p I; beta^2 in closed form */
	for (j = 0; j < NF; j++) {
		double s = 0;

		for (i = 0; i < n; i++)
			s += Z[(size_t)i * NF + j];
		mu[j] = s / n;
	}
	for (i = 0; i < n; i++)
		for (j = 0; j < NF; j++)
			Z[(size_t)i * NF + j] -= mu[j];
	for (j = 0; j < NF; j++)
		for (k = 0; k < NF; k++) {
			double s = 0;

			for (i = 0; i < n; i++)
				s += Z[(size_t)i * NF + j] * Z[(size_t)i * NF + k];
			S[j * NF + k] = s / n;
		}
	for (j = 0; j < NF; j++)
		mu_s += S[j * NF + j];
	mu_s /= NF;
	for (j = 0; j < NF; j++)
		for (k = 0; k < NF; k++) {
			double t = S[j * NF + k] - (j == k ? mu_s : 0);

			d2 += t * t;
			s2 += S[j * NF + k] * S[j * NF + k];
		}
	for (i = 0; i < n; i++) {
		const double *x = &Z[(size_t)i * NF];
		double sq = 0, q = 0;

		for (j = 0; j < NF; j++) {
			double s = 0;

			sq += x[j] * x[j];
			for (k = 0; k < NF; k++)
				s += S[j * NF + k] * x[k];
			q += x[j] * s;
		}
		sq2 += sq * sq;
		quad += q;
	}
	b2 = (sq2 - 2 * quad + n * s2) / ((double)n * n);
	if (b2 > d2)
		b2 = d2;
	lam = d2 == 0 ? 0.0 : b2 / d2;
	for (j = 0; j < NF; j++)
		for (k = 0; k < NF; k++)
			C[j * NF + k] = (1 - lam) * S[j * NF + k] + (j == k ? lam * mu_s : 0) + (j == k ? 1e-12 : 0);
	invert(C, P, NF);
	/* the standardisation folded in, so that the lib keeps one centre and one precision in the transformed units: (t - loc) / sc - mu = (t - centre) / sc */
	for (j = 0; j < NF; j++) {
		M->centre[j] = loc[j] + sc[j] * mu[j];
		for (k = 0; k < NF; k++)
			M->prec[j * NF + k] = P[j * NF + k] / (sc[j] * sc[k]);
	}
	fprintf(stderr, "  fit %u files, shrinkage %.6f\n", n, lam);
	free(X);
	free(Z);
}

/* np.quantile(v, q), linear: v sorted, the numpy lerp (from the upper end when the fraction is >= 0.5) */
static double quantile(const double *v, uint32_t n, double q)
{
	double pos = (n - 1u) * q, t;
	uint32_t lo = (uint32_t)floor(pos), hi = lo + 1u < n ? lo + 1u : lo;
	double d;

	t = pos - lo;
	d = v[hi] - v[lo];
	return t >= 0.5 ? v[hi] - d * (1 - t) : v[lo] + d * t;
}

static void fit_buckets(struct model *M, const struct rows *R)
{
	static const double qs[KGENOME_DIAG_TEXT_OBF_BUCKETS - 1u] = { 0.25, 0.5, 0.75 };
	double *lb = xmalloc((size_t)R->n * sizeof *lb);
	uint32_t i, k;

	for (i = 0; i < R->n; i++)
		lb[i] = log((double)R->v[i].bytes + 1);
	qsort(lb, R->n, sizeof *lb, dbl_cmp);
	for (k = 0; k + 1u < KGENOME_DIAG_TEXT_OBF_BUCKETS; k++) {
		double e = quantile(lb, R->n, qs[k]);
		uint64_t lo = 0, hi = MAX_BYTES + 1u;

		/* the smallest size whose log(bytes + 1) is >= the edge: searchsorted(edges, log(b + 1), 'right') puts it in the bucket above */
		while (lo < hi) {
			uint64_t m = lo + (hi - lo) / 2u;

			if (log((double)m + 1) >= e)
				hi = m;
			else
				lo = m + 1u;
		}
		M->edge[k] = lo;
	}
	fprintf(stderr, "  buckets from %u clean files: %llu / %llu / %llu bytes\n", R->n, (unsigned long long)M->edge[0], (unsigned long long)M->edge[1],
		(unsigned long long)M->edge[2]);
	free(lb);
}

/* The baseline packed (diag_text_obf_private.h): per block of 256 bins, each bin that has a count as its low byte and the count in LEB128. */
static void pack_base(struct model *M, const uint64_t *base)
{
	uint32_t i, r;

	M->base = xmalloc((size_t)NB * 6u);
	M->base_n = 0;
	M->base_tot = 0;
	for (i = 0, r = 0; i < NB; i++) {
		uint64_t v = base[i];

		if (!(i & 0xffu))
			M->base_blk[i >> 8] = r;
		if (!v)
			continue;
		if (v > 0xffffffffu)
			die("a 3-gram count does not fit 32 bits");
		M->base_n++;
		M->base_tot += (double)v;
		M->base[r++] = (uint8_t)(i & 0xffu);
		do {
			M->base[r++] = (uint8_t)((v & 0x7fu) | (v > 0x7fu ? 0x80u : 0u));
			v >>= 7;
		} while (v);
	}
	M->base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS] = r;
}

static void fit_jsd(struct model *M, const struct rows *R, uint32_t lang)
{
	uint64_t *base = calloc(NB, sizeof *base);
	uint32_t r, i, n_cal = 0, nb[KGENOME_DIAG_TEXT_OBF_BUCKETS] = { 0 }, at[KGENOME_DIAG_TEXT_OBF_BUCKETS];
	struct kgenome_diag_text_obf_model tm;
	float *cv;
	uint32_t *cb;

	if (!base)
		die("out of memory");
	for (r = 0; r < R->n; r++) {
		struct one o;
		double f[NF];

		if (R->v[r].part != P_FIT || !R->v[r].code)
			continue;
		if (!one_open(&o, R->v[r].path, lang, f))
			die("a fit file lost its code");
		for (i = 0; i < o.h.n; i++)
			base[o.h.bin[i]] += o.h.cnt[i];
		one_close(&o);
	}
	pack_base(M, base);
	free(base);
	memset(&tm, 0, sizeof tm);
	tm.base = M->base;
	tm.base_blk = M->base_blk;
	tm.base_n = M->base_n;
	tm.base_tot = M->base_tot;
	memcpy(tm.edge, M->edge, sizeof tm.edge);
	cv = xmalloc((size_t)R->n * sizeof *cv);
	cb = xmalloc((size_t)R->n * sizeof *cb);
	for (r = 0; r < R->n; r++) {
		struct one o;
		double f[NF];

		if (R->v[r].part != P_CAL || !R->v[r].code)
			continue;
		if (!one_open(&o, R->v[r].path, lang, f))
			die("a calibration file lost its code");
		cv[n_cal] = kgenome_diag_text_obf_jsd(&tm, &o.h);
		cb[n_cal] = kgenome_diag_text_obf_bucket(&tm, R->v[r].bytes);
		nb[cb[n_cal]]++;
		n_cal++;
		one_close(&o);
	}
	M->cal = xmalloc((size_t)n_cal * sizeof *M->cal);
	for (i = 0, r = 0; i < KGENOME_DIAG_TEXT_OBF_BUCKETS; i++) {
		at[i] = r;
		M->cal_at[i] = r;
		r += nb[i];
	}
	M->cal_at[KGENOME_DIAG_TEXT_OBF_BUCKETS] = r;
	for (i = 0; i < n_cal; i++)
		M->cal[at[cb[i]]++] = cv[i];
	for (i = 0; i < KGENOME_DIAG_TEXT_OBF_BUCKETS; i++)
		qsort(M->cal + M->cal_at[i], M->cal_at[i + 1u] - M->cal_at[i], sizeof *M->cal, flt_cmp);
	fprintf(stderr, "  3-gram baseline: %u bins (%u bytes packed), %.0f 3-grams; calibration %u files (%u / %u / %u / %u)\n", M->base_n,
		M->base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS], M->base_tot, n_cal, nb[0], nb[1], nb[2], nb[3]);
	free(cv);
	free(cb);
}

/* ---- the output ---- */

static void put_u8(FILE *o, const char *name, const uint8_t *v, uint32_t n)
{
	uint32_t i;

	fprintf(o, "static const uint8_t %s[%u] = {", name, n ? n : 1u);
	for (i = 0; i < n; i++)
		fprintf(o, "%s%u", !i ? "\n\t" : i % 24u ? "," : ",\n\t", v[i]);
	fprintf(o, "%s\n};\n", n ? "" : " 0");
}

static void put_u32(FILE *o, const char *name, const uint32_t *v, uint32_t n)
{
	uint32_t i;

	fprintf(o, "static const uint32_t %s[%u] = {", name, n ? n : 1u);
	for (i = 0; i < n; i++)
		fprintf(o, "%s%u", !i ? "\n\t" : i % 12u ? ", " : ",\n\t", v[i]);
	fprintf(o, "%s\n};\n", n ? "" : " 0");
}

static void put_flts(FILE *o, const char *name, const float *v, uint32_t n)
{
	uint32_t i;

	fprintf(o, "static const float %s[%u] = {", name, n ? n : 1u);
	for (i = 0; i < n; i++)
		fprintf(o, "%s%.9gf", !i ? "\n\t" : i % 8u ? ", " : ",\n\t", (double)v[i]);
	fprintf(o, "%s\n};\n", n ? "" : " 0");
}

static void put_row(FILE *o, const double *v, uint32_t n)
{
	uint32_t i;

	fprintf(o, "{");
	for (i = 0; i < n; i++)
		fprintf(o, "%s%.17g", i ? ", " : " ", v[i]);
	fprintf(o, " }");
}

static void write_model(const char *out, struct model *M)
{
	struct kgenome_diag_text_obf_model tm[KGENOME_DIAG_TEXT_OBF_L_N];
	char tmp[4200], name[64];
	uint64_t bytes = 0;
	uint32_t l, j, crc;
	FILE *o;

	memset(tm, 0, sizeof tm);
	for (l = 0; l < KGENOME_DIAG_TEXT_OBF_L_N; l++) {
		tm[l].n_fit = M[l].n_fit;
		memcpy(tm[l].centre, M[l].centre, sizeof tm[l].centre);
		memcpy(tm[l].prec, M[l].prec, sizeof tm[l].prec);
		tm[l].base = M[l].base;
		tm[l].base_blk = M[l].base_blk;
		tm[l].base_n = M[l].base_n;
		tm[l].base_tot = M[l].base_tot;
		memcpy(tm[l].edge, M[l].edge, sizeof tm[l].edge);
		tm[l].cal = M[l].cal;
		memcpy(tm[l].cal_at, M[l].cal_at, sizeof tm[l].cal_at);
		bytes += (uint64_t)M[l].base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS] + sizeof M[l].base_blk + (uint64_t)M[l].cal_at[KGENOME_DIAG_TEXT_OBF_BUCKETS] * sizeof(float) +
			 sizeof(struct kgenome_diag_text_obf_model);
	}
	crc = kgenome_diag_text_obf_model_sum(tm, KGENOME_DIAG_TEXT_OBF_L_N);
	snprintf(tmp, sizeof tmp, "%s.tmp", out);
	if (!(o = fopen(tmp, "w")))
		die("cannot write the output");
	fprintf(o, "/* Generated by tools/obfmodel/obf_model_gen.c from the clean script corpus (`make obf-model CORPUS=<dir>`) - do not edit.\n"
		   " * The model tables of kgenome_diag_text_obf (diag_text_obf_private.h): %llu bytes of tables. */\n"
		   "#include \"diag_text_obf_private.h\"\n\n", (unsigned long long)bytes);
	for (l = 0; l < KGENOME_DIAG_TEXT_OBF_L_N; l++) {
		snprintf(name, sizeof name, "%s_base", lang_name[l]);
		put_u8(o, name, M[l].base, M[l].base_blk[KGENOME_DIAG_TEXT_OBF_BLOCKS]);
		snprintf(name, sizeof name, "%s_blk", lang_name[l]);
		put_u32(o, name, M[l].base_blk, KGENOME_DIAG_TEXT_OBF_BLOCKS + 1u);
		snprintf(name, sizeof name, "%s_cal", lang_name[l]);
		put_flts(o, name, M[l].cal, M[l].cal_at[KGENOME_DIAG_TEXT_OBF_BUCKETS]);
		fprintf(o, "\n");
	}
	fprintf(o, "const struct kgenome_diag_text_obf_model kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_N] = {\n");
	for (l = 0; l < KGENOME_DIAG_TEXT_OBF_L_N; l++) {
		fprintf(o, "\t{ /* %s */\n\t\t.n_fit = %u,\n\t\t.centre = ", lang_name[l], M[l].n_fit);
		put_row(o, M[l].centre, NF);
		fprintf(o, ",\n\t\t.prec = {\n");
		for (j = 0; j < NF; j++) {
			uint32_t k;

			fprintf(o, "\t\t\t");
			for (k = 0; k < NF; k++)
				fprintf(o, "%s%.17g", k ? ", " : "", M[l].prec[j * NF + k]);
			fprintf(o, ",\n");
		}
		fprintf(o, "\t\t},\n\t\t.base = %s_base,\n\t\t.base_blk = %s_blk,\n\t\t.base_n = %u,\n\t\t.base_tot = %.17g,\n", lang_name[l], lang_name[l],
			M[l].base_n, M[l].base_tot);
		fprintf(o, "\t\t.edge = { %llu, %llu, %llu },\n", (unsigned long long)M[l].edge[0], (unsigned long long)M[l].edge[1],
			(unsigned long long)M[l].edge[2]);
		fprintf(o, "\t\t.cal = %s_cal,\n\t\t.cal_at = { %u, %u, %u, %u, %u },\n\t},\n", lang_name[l], M[l].cal_at[0], M[l].cal_at[1], M[l].cal_at[2],
			M[l].cal_at[3], M[l].cal_at[4]);
	}
	fprintf(o, "};\n\nconst uint32_t kgenome_diag_text_obf_model_crc = 0x%08xu;\n", crc);
	if (fclose(o) || rename(tmp, out))
		die("cannot write the output");
	fprintf(stderr, "wrote %s: %llu bytes of tables, checksum 0x%08x\n", out, (unsigned long long)bytes, crc);
}

/* ---- the check against the experiment: every unit of every file, as the API answers it ---- */

static const char *state_name(uint8_t s)
{
	switch (s) {
	case KGENOME_DIAG_TEXT_OBF_SCORED:   return "scored";
	case KGENOME_DIAG_TEXT_OBF_NO_MODEL: return "no-model";
	case KGENOME_DIAG_TEXT_OBF_NO_CODE:  return "no-code";
	default:                             return "limit";
	}
}

static int dump(const char *lname)
{
	char line[8192];
	int l;

	for (l = 0; l < (int)KGENOME_DIAG_TEXT_OBF_L_N && strcmp(lang_name[l], lname); l++)
		;
	if (l == (int)KGENOME_DIAG_TEXT_OBF_L_N)
		die("--dump: php, js, py or sh");
	while (fgets(line, sizeof line, stdin)) {
		struct kgenome_script_parts_req pq;
		struct kgenome_script_parts parts;
		struct kgenome_diag_text_place *isl = NULL;
		struct kgenome_diag_text_obf_req rq;
		struct kgenome_diag_text_obf_set set;
		struct one o;
		const struct kgenome_script_isl_list *L0;
		uint32_t i, k;
		size_t len = strlen(line);

		while (len && (line[len - 1u] == '\n' || line[len - 1u] == '\r'))
			line[--len] = 0;
		memset(&o, 0, sizeof o);
		o.buf = read_file(line, &o.n);
		if (!o.buf) {
			printf("%s\t-1\tunreadable\n", line);
			continue;
		}
		memset(&pq, 0, sizeof pq);
		pq.lang = lang_id[l];
		pq.want = KGENOME_SCRIPT_PART_ISLANDS;
		pq.in = o.buf;
		pq.n = o.n;
		kgenome_script_parts(&pq, &parts);
		L0 = &parts.isl.lv[KGENOME_SCRIPT_ISL_SERVER][0];
		isl = xmalloc((size_t)(L0->n + 1u) * sizeof *isl);
		for (i = 0; i < L0->n; i++) {
			isl[i].off = L0->v[i].off;
			isl[i].len = L0->v[i].len;
		}
		memset(&rq, 0, sizeof rq);
		rq.in = o.buf;
		rq.n = o.n;
		rq.lang = lang_id[l];
		rq.isl = isl;
		rq.n_isl = L0->n;
		kgenome_diag_text_obf(&rq, &set);
		/* the features of each unit, through the same text (white box: the API keeps them to itself) */
		o.s = kgenome_diag_scan_empty(o.buf, o.n, NULL, NULL);
		if (!o.s || kgenome_diag_text_obf_text_make(&o.x, o.s, o.buf, o.n, lang_id[l], 0) != KGENOME_OK)
			die("--dump: the text was refused");
		for (i = 0; i < set.n; i++) {
			const struct kgenome_diag_text_obf_rec *r = &set.v[i];
			uint32_t a = r->kind == KGENOME_DIAG_TEXT_OBF_FILE ? 0u : kgenome_diag_text_obf_at(&o.x, r->at);
			uint32_t e = r->kind == KGENOME_DIAG_TEXT_OBF_FILE ? o.x.n : kgenome_diag_text_obf_at(&o.x, r->at + r->len);
			double f[NF];

			printf("%s\t%u\t%s\t%llu\t%llu\t%s\t%u\t%.17g\t%.17g", line, i, r->kind == KGENOME_DIAG_TEXT_OBF_FILE ? "file" : "island",
			       (unsigned long long)r->at, (unsigned long long)r->len, state_name(r->state), e - a, r->malewo, r->jsd3);
			if (r->state == KGENOME_DIAG_TEXT_OBF_SCORED && kgenome_diag_text_obf_features(&o.x, a, e, r->len, f) == KGENOME_OK) {
				kgenome_diag_text_obf_hist_make(&o.x, a, e, &o.h);
				printf("\t%.9g", (double)kgenome_diag_text_obf_jsd(&kgenome_diag_text_obf_models[l], &o.h));
				kgenome_diag_text_obf_hist_free(&o.x, &o.h);
				for (k = 0; k < NF; k++)
					printf("\t%.17g", f[k]);
			}
			printf("\n");
		}
		kgenome_diag_text_obf_free(&set);
		one_close(&o);
		free(isl);
		kgenome_script_parts_free(&parts);
	}
	return 0;
}

#ifndef OBF_MODEL_GEN_NO_MAIN
int main(int argc, char **argv)
{
	struct model M[KGENOME_DIAG_TEXT_OBF_L_N];
	uint32_t l, r;

	if (argc == 3 && !strcmp(argv[1], "--dump"))
		return dump(argv[2]);
	if (argc != 3) {
		fprintf(stderr, "usage: obf_model_gen <corpus dir> <out .c>\n       obf_model_gen --dump <php|js|py|sh> < paths\n");
		return 2;
	}
	memset(M, 0, sizeof M);
	for (l = 0; l < KGENOME_DIAG_TEXT_OBF_L_N; l++) {
		struct rows R = { 0 };

		fprintf(stderr, "%s:\n", lang_name[l]);
		read_rows(argv[1], lang_name[l], &R);
		for (r = 0; r < R.n; r++) {
			struct one o;

			R.v[r].code = one_open(&o, R.v[r].path, lang_id[l], R.v[r].f);
			one_close(&o);
		}
		fit_malewo(&M[l], &R);
		fit_buckets(&M[l], &R);
		fit_jsd(&M[l], &R, lang_id[l]);
		for (r = 0; r < R.n; r++) {
			free(R.v[r].path);
			free(R.v[r].project);
		}
		free(R.v);
	}
	write_model(argv[2], M);
	return 0;
}
#endif /* OBF_MODEL_GEN_NO_MAIN */
