/*
 * diag_text_obf - the obfuscation scores of a script (kgenome_diag_text_obf, diag_scan.h; diag_text_obf*.c, owner 2026-11-22: MaLeWo and 3-g Jen-Shannon).
 *
 * What is pinned, each against an answer worked out apart from the code under test (by hand, or by the experiment's numpy - obfus_eval2/3 - where a
 * number is not one a person computes; the oracle values were printed by the experiment's own functions):
 *   features   the 18 of a php text, counted by hand; a php state machine (switch) and a shell one (case ... esac); encoded strings; hex names and a
 *              bracket nest; a hostile run of unclosed switches costs one pass;
 *   MaLeWo     the DA transform of each kind at its boundaries (0, 1, below 0, above 1, huge, NaN, infinity); a 3x3 precision block by hand; the
 *              fit (the generator's own, included) on 40 rows against numpy's an5.fixed_transform + Maha('lw'), the Ledoit-Wolf shrinkage
 *              included;
 *   3-grams    the bin of a 3-gram, the packed baseline read back, and the JSD of tiny texts (numpy extract_eng.jsd: the smoothing on the baseline's side);
 *   M3         the size bucket at each edge, and the conformal score with ties and an empty bucket;
 *   the API    the FILE record, and islands only from two of them; a language with no model; no code (empty, all markup, a markup island); one token;
 *              islands out of order or past the end; a budget that refuses a huge text; a long unit's 3-grams cut and said; no NaN out of hostile bytes
 *              in every language; the same answer twice; the checked-in tables are what the generator wrote (their checksum).
 * RED on the code before it: the request type, the record's numbers and every function of diag_text_obf_private.h did not exist (a build failure: this
 * harness links libkgenome.a alone).
 */

#define OBF_MODEL_GEN_NO_MAIN
#include "../../../tools/obfmodel/obf_model_gen.c"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <phenotype/diag_scan.h>
#include <textual/textual.h>

static int fails;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int near(double a, double b, double rel)
{
	return fabs(a - b) <= rel * (fabs(b) > 1 ? fabs(b) : 1.0);
}

/* The 18 features of the whole of `src` in textual language `lang`, and its token count (1 when made). */
static int feats(const char *src, uint32_t lang, double f[NF], uint32_t *ntok)
{
	struct kgenome_diag_scan *s = kgenome_diag_scan_empty((const uint8_t *)src, strlen(src), NULL, NULL);
	struct kgenome_diag_text_obf_text x;
	int ok = 0;

	if (s && kgenome_diag_text_obf_text_make(&x, s, (const uint8_t *)src, strlen(src), lang, 0) == KGENOME_OK) {
		ok = x.n && kgenome_diag_text_obf_features(&x, 0, x.n, strlen(src), f) == KGENOME_OK;
		*ntok = x.n;
		kgenome_diag_text_obf_text_free(&x);
	}
	kgenome_diag_scan_free(s);
	return ok;
}

static void features_by_hand(void)
{
	/* 17 tokens: $a = "x" . "y" ; if ( 1 ) { eval ( $a ) ; } - one line, 27 characters, 2 ";" */
	static const char php[] = "<?php $a = \"x\" . \"y\"; if (1) { eval($a); } ?>";
	double f[NF], n = 17.0;
	uint32_t nt = 0;

	CK(feats(php, KGENOME_TEXTUAL_LANG_PHP, f, &nt) && nt == 17u, "php features not made (%u tokens)", nt);
	/* a log is compared within an ulp: the compiler folds log1p of a constant exactly, libm's need not be (Python's math.log1p is libm's too) */
	CK(near(f[0], log1p((double)strlen(php)), 1e-15), "log_bytes %g", f[0]);
	CK(f[1] == 27.0 / n && f[2] == 27.0 / 3.0, "bytes per token %g, per structure %g", f[1], f[2]);
	CK(f[3] == 6.0 / 27.0 && f[4] == 0 && f[5] == 1.0 / n && f[6] == 2.0 / n && f[7] == 0, "strings %g %g %g %g %g", f[3], f[4], f[5], f[6], f[7]);
	CK(f[8] == 1.0 && f[9] == 0 && f[10] == 2.0 / n, "names %g %g %g", f[8], f[9], f[10]);
	CK(f[11] == 2.0 / n && near(f[12], log1p(2.0), 1e-15) && f[13] == 1.0 / n, "structure %g %g %g", f[11], f[12], f[13]);
	CK(f[14] == 1.0 / n && f[15] == 0 && f[16] == 0 && f[17] == 1.0 / n, "indirection %g %g %g %g", f[14], f[15], f[16], f[17]);

	/* a php state machine: $s assigned a literal 3 times and 3 cases at the switch's own depth (the one inside a nested block is not counted) */
	{
		static const char sm[] = "<?php $s = 1; $s = 2; $s = 3; switch ($s) { case 1: f(); case 2: g(); case 3: { case 9: } }";

		CK(feats(sm, KGENOME_TEXTUAL_LANG_PHP, f, &nt) && f[16] == 6.0 / nt, "flatten %g, want 6/%u", f[16], nt);
	}
	/* the shell's `case $x in ... esac`: three patterns closed by ")" after a word, and $x set three times */
	{
		static const char sh[] = "$x=1\n$x=2\n$x=3\ncase $x in\n 1) echo;;\n 2) echo;;\n 3) echo;;\nesac\n";

		CK(feats(sh, KGENOME_TEXTUAL_LANG_SH, f, &nt) && f[16] == 6.0 / nt, "shell flatten %g, want 6/%u", f[16], nt);
	}
	/* encoded strings: a 24-character base64 body with the three classes, a 20-digit hex body, five escapes; a sentence is not one */
	{
		static const char js[] = "var a = 'QUJDZGVmZ2hpamtsbW5vcDEy'; var b = '0123456789abcdef0123'; var c = '\\x41\\x42\\x43\\x44\\x45'; var d = 'hello there my friend';";

		CK(feats(js, KGENOME_TEXTUAL_LANG_JS, f, &nt) && f[7] == 3.0 / 4.0, "encoded ratio %g, want 3/4", f[7]);
	}
	/* a token's length is in characters: valid UTF-8 is one character a code point; bytes that are not (an overlong form, a surrogate) are one a byte
	 * (the experiment's Latin-1 fallback). Five tokens each: var a = '..' ; */
	{
		static const struct { const char *src; double chars; } u[] = {
			{ "var a = '\xc3\xa9';", 3 + 1 + 1 + 3 + 1 },            /* é: one character */
			{ "var a = '\xc0\xaf';", 3 + 1 + 1 + 4 + 1 },            /* an overlong "/": two */
			{ "var a = '\xed\xa0\x80';", 3 + 1 + 1 + 5 + 1 },       /* a surrogate: three */
			{ "var a = '\xf0\x9f\x98\x80';", 3 + 1 + 1 + 3 + 1 },  /* a 4-byte character: one */
			{ "var a = '\xf4\x90\x80\x80';", 3 + 1 + 1 + 6 + 1 },  /* past U+10FFFF: four */
		};
		uint32_t k;

		for (k = 0; k < sizeof u / sizeof u[0]; k++)
			CK(feats(u[k].src, KGENOME_TEXTUAL_LANG_JS, f, &nt) && nt == 5u && f[1] == u[k].chars / 5.0, "utf-8 case %u: bytes per token %g, want %g", k, f[1],
			   u[k].chars / 5.0);
	}
	/* hex names (each of the three shapes) beside two that are not (hex letters with no digit, a plain name), and a bracket nest five deep */
	{
		static const char js[] = "var _0x1f2a = 1; var abc123 = 2; var IlIl = 3; var deadbeef = 4; f(((((1)))));";

		CK(feats(js, KGENOME_TEXTUAL_LANG_JS, f, &nt) && f[9] == 3.0 / 5.0 && near(f[12], log1p(5.0), 1e-15), "hex names %g, depth %g", f[9], f[12]);
	}
	/* a member called eval is no dynamic execution: 12 tokens, one eval( that counts */
	{
		static const char js[] = "o.eval(x); eval(y);";

		CK(feats(js, KGENOME_TEXTUAL_LANG_JS, f, &nt) && nt == 12u && f[14] == 1.0 / 12.0, "dynamic %g over %u tokens, want 1/12", f[14], nt);
	}
}

/* Seven texts that take the rarer paths - python and shell dead branches, escapes of every kind, a heredoc, triple quotes, setTimeout with a string,
 * "| bash" and "sh -c", "==" and "-eq" comparisons, "?:" and "??", "and"/"or", an `if` with no bracket, a test flag that is none, empty and non-ASCII triple quotes - against the experiment's own feats_eng.features on the engine's tokens of the same
 * bytes (engdump of this tree): every feature equal (a log within an ulp). */
static void features_oracle(void)
{
	static const struct {
		const char *src;
		uint32_t lang, ntok;
		double f[NF];
	} c[] = {
		{ "x = 1\nif True:\n    y = \"x\" == x\nelif 0:\n    pass\ns = \"\"\"a\\x41\\101%41\\u0041 and some more text here\"\"\"\nt = f'''{x}'''\nu = \"%41%42%43%44%45 padding padding\"\nsetattr(o, 'a', getattr(o, 'b'))\nexec(compile(s, 'f', 'exec'))\n", KGENOME_TEXTUAL_LANG_PY, 49,
		  { 5.389071729816501, 3.693877551020408, 18.1, 0.6022099447513812, 0.0, 0.0, 0.16326530612244897, 0.25, 0.6923076923076923, 0.0, 0.2653061224489796, 0.1836734693877551, 1.0986122886681096, 0.04081632653061224, 0.04081632653061224, 0.02040816326530612, 0.0, 0.04081632653061224 } },
		{ "cat <<EOF\nhi there\nEOF\nx=${HOME}\nif [ -f /tmp/a ]; then echo 1; fi\nif false; then :; fi\necho $x | bash\nsh -c \"id\"\n[ $x -eq 1 ]\neval \"$x\"\n", KGENOME_TEXTUAL_LANG_SH, 40,
		  { 4.927253685157205, 2.625, 7.5, 0.19047619047619047, 0.0, 0.0, 0.075, 0.0, 0.4, 0.0, 0.375, 0.125, 0.6931471805599453, 0.05, 0.075, 0.025, 0.0, 0.025 } },
		{ "setTimeout(\"alert(1)\", 10); var s = '\\u0041\\u0041\\u0041\\u0041\\u0041'; if (a == 1 || b === 'x') { c = d ? e : f; } if (0) {} o?.p ?? q;", KGENOME_TEXTUAL_LANG_JS, 50,
		  { 4.90527477843843, 2.12, 21.2, 0.42452830188679247, 0.0, 0.0, 0.06, 0.3333333333333333, 0.9090909090909091, 0.0, 0.22, 0.3, 0.6931471805599453, 0.08, 0.02, 0.0, 0.0, 0.02 } },
		{ "<?php $a = <<<EOT\nabc\nEOT;\nif ($x == 1 && $y) { $f(); } $o->m(); A::b(); $z = $q ?? 1; ", KGENOME_TEXTUAL_LANG_PHP, 41,
		  { 4.477336814478207, 1.5121951219512195, 6.888888888888889, 0.22580645161290322, 0.0, 0.0, 0.024390243902439025, 0.0, 1.0, 0.0, 0.24390243902439024, 0.2926829268292683, 1.0986122886681096, 0.04878048780487805, 0.024390243902439025, 0.0, 0.0, 0.0 } },
		{ "a = 1 and 2 or 3\ns = ''''''\nt = '''x\xc3\xa9" "y\xc3\xa9'''\nif not a: pass\nwhile a and not b: a = 0\n", KGENOME_TEXTUAL_LANG_PY, 27,
		  { 4.454347296253507, 2.1481481481481484, 11.6, 0.27586206896551724, 0.0, 0.0, 0.07407407407407407, 0.0, 1.0, 0.0, 0.25925925925925924, 0.2222222222222222, 0.0, 0.18518518518518517, 0.0, 0.0, 0.0, 0.0 } },
		{ "if [ -Z a ]; then echo; fi\nif test 1 -eq 1; then echo; fi\nx=$((1+2))\n", KGENOME_TEXTUAL_LANG_SH, 28,
		  { 4.248495242049359, 1.8571428571428572, 7.428571428571429, 0.0, 0.0, 0.0, 0.0, 0.0, 0.42857142857142855, 0.0, 0.25, 0.07142857142857142, 1.0986122886681096, 0.07142857142857142, 0.0, 0.0, 0.0, 0.03571428571428571 } },
		{ "if x { y(); } else if (true) { z = !0; } a = b && c || d;\n", KGENOME_TEXTUAL_LANG_JS, 30,
		  { 4.07753744390572, 1.2666666666666666, 9.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.875, 0.0, 0.26666666666666666, 0.23333333333333334, 1.0986122886681096, 0.16666666666666666, 0.0, 0.0, 0.0, 0.03333333333333333 } },
	};
	uint32_t k, j, nt = 0;
	double f[NF];

	for (k = 0; k < sizeof c / sizeof c[0]; k++) {
		CK(feats(c[k].src, c[k].lang, f, &nt) && nt == c[k].ntok, "oracle text %u: %u tokens, want %u", k, nt, c[k].ntok);
		for (j = 0; j < NF; j++)
			CK(j == 0 || j == 12 ? near(f[j], c[k].f[j], 1e-15) : f[j] == c[k].f[j], "oracle text %u feature %u: %.17g, want %.17g", k, j, f[j], c[k].f[j]);
	}
}

/* 20000 unclosed switches: one pass over the unit (the experiment walked from each to the end: 20000 times the text), and every case counted - each
 * switch's body runs to the end of the text, but only its own case is at its depth + 1: 20000 comparisons and 20000 assignments of $s. */
static void switch_hostile(void)
{
	static const char unit[] = "$s=1;switch($s){case 1:";
	uint32_t n = 20000u, i, nt = 0;
	size_t len = 6u + n * (sizeof unit - 1u);
	char *src = malloc(len + 1u);
	double f[NF];

	if (!src)
		return;
	memcpy(src, "<?php ", 6);
	for (i = 0; i < n; i++)
		memcpy(src + 6u + i * (sizeof unit - 1u), unit, sizeof unit - 1u);
	src[len] = 0;
	CK(feats(src, KGENOME_TEXTUAL_LANG_PHP, f, &nt) && f[16] == (double)(2u * n) / nt, "the unclosed switches: flatten %g, want %u/%u", f[16], 2u * n, nt);
	free(src);
}

/* DA, the fixed transform by kind (obfus_eval5 an5.py fixed_transform), at its boundaries: a log feature as it is, a length through log1p of what is not
 * below 0, a proportion through asin(sqrt) of what is clipped to [0, 1]; a NaN is 0 and an infinity the largest double, as numpy's nan_to_num. */
static void da_kinds(void)
{
	static const double in[] = { 0.0, 1.0, 0.25, 2.0, -1.0, 1e300, 0.0, 0.0 };     /* the last two are NaN and infinity, made below */
	double f[NF], t[NF], pi2 = asin(1.0);
	uint32_t i, j;
	volatile double zero = 0.0;

	for (i = 0; i < sizeof in / sizeof in[0]; i++) {
		double x = i == 6u ? zero / zero : i == 7u ? 1.0 / zero : in[i];
		double xn = isnan(x) ? 0.0 : isinf(x) ? DBL_MAX : x;
		double len = log1p(xn > 0 ? xn : 0), prop = asin(sqrt(xn < 0 ? 0 : xn > 1 ? 1 : xn));

		for (j = 0; j < NF; j++)
			f[j] = x;
		kgenome_diag_text_obf_da(f, t);
		CK(t[0] == xn && t[12] == xn, "case %u: log_bytes / paren_depth kept (%g %g)", i, t[0], t[12]);
		CK(t[1] == len && t[2] == len, "case %u: lengths through log1p (%g)", i, t[1]);
		for (j = 3; j < NF; j++)
			if (j != 12u)
				CK(t[j] == prop, "case %u: proportion %u through asin(sqrt) (%g)", i, j, t[j]);
		for (j = 0; j < NF; j++)
			CK(!isnan(t[j]), "case %u: a NaN out of feature %u", i, j);
	}
	/* by hand: the ends of a proportion and of a length */
	for (j = 0; j < NF; j++)
		f[j] = 1.0;
	kgenome_diag_text_obf_da(f, t);
	CK(t[3] == pi2 && t[1] == log(2.0) && t[0] == 1.0, "1.0: pi/2, log 2, 1");
	f[3] = 0.25;
	f[4] = 0.0;
	f[5] = -0.5;
	f[1] = -3.0;
	f[0] = -1.0;
	kgenome_diag_text_obf_da(f, t);
	CK(near(t[3], pi2 / 3.0, 1e-15) && t[4] == 0 && t[5] == 0 && t[1] == 0 && t[0] == -1.0, "0.25: pi/6; below 0: 0; a log feature may be negative");
	f[1] = 1e300;
	kgenome_diag_text_obf_da(f, t);
	CK(near(t[1], 690.77552789821368, 1e-15), "a huge length: %.17g", t[1]);
}

static void malewo_3x3(void)
{
	struct kgenome_diag_text_obf_model m;
	double f[NF] = { 0 };

	memset(&m, 0, sizeof m);
	/* transformed d = (log_bytes 1, bytes_per_token log1p(e - 1) = 1, paren_depth -1), the proportions 0: P = [[2,1,0],[1,2,0],[0,0,1]] on
	 * (0, 1, 12) gives 2 + 2 + 2 + 1 = 7 */
	f[0] = 1.0;
	f[1] = exp(1.0) - 1.0;
	f[12] = -1.0;
	m.prec[0] = 2;
	m.prec[1] = 1;
	m.prec[NF] = 1;
	m.prec[NF + 1] = 2;
	m.prec[12 * NF + 12] = 1;
	CK(near(kgenome_diag_text_obf_malewo(&m, f), sqrt(7.0), 1e-15), "3x3 MaLeWo %.17g, want sqrt 7", kgenome_diag_text_obf_malewo(&m, f));
	/* the centre is subtracted in the transformed units */
	m.centre[0] = 1.0;
	m.centre[1] = log1p(f[1]);
	m.centre[12] = -1.0;
	CK(kgenome_diag_text_obf_malewo(&m, f) == 0, "at the centre the distance is 0");
	/* a form that comes out below 0 is a distance of 0, never a NaN */
	m.centre[0] = 0;
	m.prec[0] = -1;
	CK(kgenome_diag_text_obf_malewo(&m, f) == 0, "a negative form gave %g", kgenome_diag_text_obf_malewo(&m, f));
	/* the same features twice: the same bits */
	m.prec[0] = 2;
	CK(kgenome_diag_text_obf_malewo(&m, f) == kgenome_diag_text_obf_malewo(&m, f), "not deterministic");
}

/* The generator's fit (DA, then Ledoit-Wolf, the standardisation folded into the centre and the precision) on 40 rows and a constant feature, against
 * numpy: an5.fixed_transform, then scorers3 Maha('lw').fit, three probes (work/oracle_da.py). */
static void fit_known(void)
{
	static const double want[3] = { 3.675698062466747, 3.3409197871177807, 26.444123825466193 };
	struct rows R = { 0 };
	struct model M;
	struct kgenome_diag_text_obf_model tm;
	double p[3][NF];
	uint32_t r, j;

	memset(&M, 0, sizeof M);
	R.v = calloc(40u, sizeof *R.v);
	if (!R.v)
		return;
	R.n = R.cap = 40u;
	for (r = 0; r < 40u; r++) {
		R.v[r].part = P_FIT;
		R.v[r].code = 1;
		for (j = 0; j < NF; j++) {
			double b = (double)((r * 7u + j * 13u) % 11u);

			R.v[r].f[j] = j == 0u || j == 12u ? b * 0.5 + r * 0.05 : j == 1u || j == 2u ? b + r * 0.25 : b / 11.0;
		}
		R.v[r].f[17] = 0;
	}
	fit_malewo(&M, &R);
	memset(&tm, 0, sizeof tm);
	tm.n_fit = M.n_fit;
	memcpy(tm.centre, M.centre, sizeof tm.centre);
	memcpy(tm.prec, M.prec, sizeof tm.prec);
	memcpy(p[0], R.v[0].f, sizeof p[0]);
	for (j = 0; j < NF; j++) {
		p[1][j] = R.v[5].f[j] * 0.9;
		p[2][j] = 0.5;
	}
	p[2][0] = 30;
	p[2][1] = 500;
	p[2][2] = 200;
	for (r = 0; r < 3u; r++)
		CK(near(kgenome_diag_text_obf_malewo(&tm, p[r]), want[r], 1e-9), "fit probe %u: %.17g, want %.17g", r, kgenome_diag_text_obf_malewo(&tm, p[r]),
		   want[r]);
	free(R.v);
}

/* The 3-grams: the bin of a 3-gram (numpy feats.ngram_hist) and the JSD of tiny texts from a packed baseline of {abc: 3, xyz: 1} (extract_eng.jsd). */
static void jsd_tiny(void)
{
	uint64_t *base = calloc(NB, sizeof *base);
	struct model M;
	struct kgenome_diag_text_obf_model tm;
	struct kgenome_diag_text_obf_hist h;
	uint32_t bin[3], cnt[3], room[3], got[3];

	CK(kgenome_diag_text_obf_bin3((const uint8_t *)"abc") == 105904u && kgenome_diag_text_obf_bin3((const uint8_t *)"bcd") == 62954u &&
	   kgenome_diag_text_obf_bin3((const uint8_t *)"xyz") == 97430u, "a 3-gram's bin is not the experiment's");
	if (!base)
		return;
	memset(&M, 0, sizeof M);
	base[105904] = 3;
	base[97430] = 1;
	base[200000] = 300;             /* a count of two LEB128 bytes... */
	base[200001] = 70000;           /* ...and of three, its neighbour in the same block */
	pack_base(&M, base);
	memset(&tm, 0, sizeof tm);
	tm.base = M.base;
	tm.base_blk = M.base_blk;
	tm.base_n = M.base_n;
	tm.base_tot = 4.0;              /* the oracle's baseline is abc and xyz alone: the two big counts are only read back below */
	bin[0] = 105904u;
	bin[1] = 200000u;
	bin[2] = 200001u;
	kgenome_diag_text_obf_base(&tm, bin, 3u, got);
	CK(got[0] == 3u && got[1] == 300u && got[2] == 70000u && M.base_n == 4u, "packed baseline read back %u %u %u (%u bins)", got[0], got[1], got[2], M.base_n);
	bin[0] = 62954u;
	bin[1] = 105904u;
	bin[2] = 262143u;
	kgenome_diag_text_obf_base(&tm, bin, 3u, got);
	CK(got[0] == 0u && got[1] == 3u && got[2] == 0u, "a bin with no count, then one with, then the last");
	/* "abcd": the bins of abc and bcd once each */
	bin[0] = 62954u;
	bin[1] = 105904u;
	cnt[0] = cnt[1] = 1u;
	memset(&h, 0, sizeof h);
	h.bin = bin;
	h.cnt = cnt;
	h.base = room;
	h.n = 2u;
	CK(kgenome_diag_text_obf_jsd(&tm, &h) == 0.9998393654823303f, "JSD of abcd %.9g", (double)kgenome_diag_text_obf_jsd(&tm, &h));
	/* "abcabc": abc twice, and two other bins */
	bin[0] = 105904u;
	bin[1] = 132228u;
	bin[2] = 160322u;
	cnt[0] = 2u;
	cnt[1] = cnt[2] = 1u;
	h.n = 3u;
	CK(kgenome_diag_text_obf_jsd(&tm, &h) == 0.9998080134391785f, "JSD of abcabc %.9g", (double)kgenome_diag_text_obf_jsd(&tm, &h));
	h.n = 0;
	CK(kgenome_diag_text_obf_jsd(&tm, &h) == 0.0f, "no 3-gram: 0");
	free(M.base);
	free(base);
}

/* The generator's size buckets: the quartiles of log(bytes + 1) over the clean files, as the smallest size of each upper bucket (numpy np.quantile and
 * np.searchsorted(..., 'right'), searched over the sizes): 9 sizes put each quartile ON a size, 10 between two. */
static void buckets_known(void)
{
	static const uint64_t b9[9] = { 50, 60, 100, 1000, 5000, 20000, 77, 300, 4096 }, b10[10] = { 50, 60, 100, 1000, 5000, 20000, 77, 300, 4096, 123456 };
	struct row v[10];
	struct rows R = { v, 9, 10 };
	struct model M;
	uint32_t i;

	memset(v, 0, sizeof v);
	memset(&M, 0, sizeof M);
	for (i = 0; i < 9u; i++)
		v[i].bytes = b9[i];
	fit_buckets(&M, &R);
	CK(M.edge[0] == 77u && M.edge[1] == 300u && M.edge[2] == 4096u, "9 sizes: %llu %llu %llu", (unsigned long long)M.edge[0],
	   (unsigned long long)M.edge[1], (unsigned long long)M.edge[2]);
	for (i = 0; i < 10u; i++)
		v[i].bytes = b10[i];
	R.n = 10u;
	fit_buckets(&M, &R);
	CK(M.edge[0] == 83u && M.edge[1] == 548u && M.edge[2] == 4757u, "10 sizes: %llu %llu %llu", (unsigned long long)M.edge[0],
	   (unsigned long long)M.edge[1], (unsigned long long)M.edge[2]);
	/* the corpus readers, the calibration pass and the writer are run by `make obf-model` over the corpus, not here */
	(void)read_rows;
	(void)fit_jsd;
	(void)write_model;
	(void)dump;
}

/* The 3-gram histogram of a unit against a count by brute force: every 3-gram's bin, the distinct ones ascending, each with its count. A text whose
 * bins span the whole 18 bits (so a sort that reads only some of them is caught). */
static void hist_brute(void)
{
	static char src[4096];
	struct kgenome_diag_scan *sc;
	struct kgenome_diag_text_obf_text x;
	struct kgenome_diag_text_obf_hist h;
	uint32_t i, j, n = 0, seed = 99u;

	for (i = 0; i + 1u < sizeof src; i++) {
		seed = seed * 1103515245u + 12345u;
		src[i] = "abcdefghijklmnopqrstuvwxyz0123456789+-*/=();"[(seed >> 16) % 44u];
	}
	src[sizeof src - 1u] = 0;
	sc = kgenome_diag_scan_empty((const uint8_t *)src, strlen(src), NULL, NULL);
	if (!sc || kgenome_diag_text_obf_text_make(&x, sc, (const uint8_t *)src, strlen(src), KGENOME_TEXTUAL_LANG_JS, 0) != KGENOME_OK || !x.n) {
		CK(0, "the text was not made");
		kgenome_diag_scan_free(sc);
		return;
	}
	CK(kgenome_diag_text_obf_hist_make(&x, 0, x.n, &h) == KGENOME_OK && h.n > 200u, "histogram of %u bins", h.n);
	{
		const uint8_t *u = x.u + x.t[0].u;
		uint32_t len = x.t[x.n - 1u].u + x.t[x.n - 1u].un - x.t[0].u, tot = 0;

		for (i = 0; i + 1u < h.n; i++)
			CK(h.bin[i] < h.bin[i + 1u], "bins not ascending at %u", i);
		for (i = 0; i < h.n; i++) {
			uint32_t c = 0;

			for (j = 0; j + 3u <= len; j++)
				c += kgenome_diag_text_obf_bin3(u + j) == h.bin[i];
			if (c != h.cnt[i])
				n++;
			tot += h.cnt[i];
		}
		CK(n == 0 && tot == len - 2u, "%u bins miscounted, %u 3-grams of %u", n, tot, len - 2u);
	}
	kgenome_diag_text_obf_hist_free(&x, &h);
	kgenome_diag_text_obf_text_free(&x);
	kgenome_diag_scan_free(sc);
}

static void m3_edges(void)
{
	static const float cal[] = { 0.1f, 0.2f, 0.2f, 0.3f, /* bucket 1 */ 0.5f, /* bucket 3 */ 0.7f, 0.8f };
	struct kgenome_diag_text_obf_model m;

	memset(&m, 0, sizeof m);
	m.edge[0] = 10;
	m.edge[1] = 20;
	m.edge[2] = 30;
	m.cal = cal;
	m.cal_at[0] = 0;
	m.cal_at[1] = 4;
	m.cal_at[2] = 5;
	m.cal_at[3] = 5;
	m.cal_at[4] = 7;
	CK(kgenome_diag_text_obf_bucket(&m, 0) == 0 && kgenome_diag_text_obf_bucket(&m, 9) == 0 && kgenome_diag_text_obf_bucket(&m, 10) == 1 &&
	   kgenome_diag_text_obf_bucket(&m, 19) == 1 && kgenome_diag_text_obf_bucket(&m, 20) == 2 && kgenome_diag_text_obf_bucket(&m, 29) == 2 &&
	   kgenome_diag_text_obf_bucket(&m, 30) == 3 && kgenome_diag_text_obf_bucket(&m, UINT64_MAX) == 3, "a size in the wrong bucket");
	/* bucket 0 holds 0.1 0.2 0.2 0.3: a score equal to one counts it (>=) */
	CK(kgenome_diag_text_obf_conformal(&m, 5, 0.2f) == -log10(4.0 / 5.0), "a tie is counted");
	CK(kgenome_diag_text_obf_conformal(&m, 5, 0.31f) == -log10(1.0 / 5.0), "above every calibration score");
	CK(kgenome_diag_text_obf_conformal(&m, 5, 0.0f) == 0.0, "below every calibration score: p = 1");
	/* the same score in bucket 1 (one value 0.5) and bucket 2 (empty: p = 1) */
	CK(kgenome_diag_text_obf_conformal(&m, 10, 0.6f) == -log10(1.0 / 2.0) && kgenome_diag_text_obf_conformal(&m, 25, 0.6f) == 0.0, "bucket 1 / empty bucket 2");
	CK(kgenome_diag_text_obf_conformal(&m, 30, 0.75f) == -log10(2.0 / 3.0), "bucket 3");
}

/* ---- the API ---- */

static void score(const char *src, size_t n, uint32_t lang, const struct kgenome_diag_text_place *isl, uint32_t n_isl, const struct kgenome_budget *b,
		  struct kgenome_diag_text_obf_set *s)
{
	struct kgenome_diag_text_obf_req rq = { .in = (const uint8_t *)src, .n = n, .lang = lang, .isl = isl, .n_isl = n_isl, .budget = b };

	kgenome_diag_text_obf(&rq, s);
}

/* Are two sizes in different buckets of the model (so a test that tells them apart can). */
static int bucket_differs(const struct kgenome_diag_text_obf_model *m, uint64_t a, uint64_t b)
{
	return kgenome_diag_text_obf_bucket(m, a) != kgenome_diag_text_obf_bucket(m, b);
}

static int finite_rec(const struct kgenome_diag_text_obf_rec *r)
{
	return isfinite(r->malewo) && isfinite(r->jsd3) && r->malewo >= 0 && r->jsd3 >= 0 &&
	       (r->state == KGENOME_DIAG_TEXT_OBF_SCORED || (r->malewo == 0 && r->jsd3 == 0));
}

static void api_units(void)
{
	/* three <?php ?> pieces: [0, 28), [38, 62), [63, 79) */
	static const char page[] = "<?php $f = 'sys' . 'tem'; ?>\n<p>x</p>\n<?php $f($_GET['c']); ?>\n<?php echo 1; ?>\n";
	static const struct kgenome_diag_text_place isl[3] = { { 0, 28 }, { 38, 24 }, { 63, 16 } }, bad[3] = { { 38, 24 }, { 0, 28 }, { 70, 999 } };
	struct kgenome_diag_text_obf_set s, t;
	uint32_t i;

	/* one island: the file's record only (the island IS the file) */
	score(page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, isl, 1u, NULL, &s);
	CK(s.n == 1u && s.v[0].kind == KGENOME_DIAG_TEXT_OBF_FILE && s.v[0].at == 0 && s.v[0].len == sizeof page - 1u &&
	   s.v[0].state == KGENOME_DIAG_TEXT_OBF_SCORED && s.status == KGENOME_OK, "one island: the file only (n %u)", s.n);
	kgenome_diag_text_obf_free(&s);
	/* three islands: the file and each, in order, each scored on its own tokens */
	score(page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, isl, 3u, NULL, &s);
	CK(s.n == 4u && s.v[0].kind == KGENOME_DIAG_TEXT_OBF_FILE && s.status == KGENOME_OK, "three islands: four records (n %u)", s.n);
	for (i = 1; i < s.n && i < 4u; i++)
		CK(s.v[i].kind == KGENOME_DIAG_TEXT_OBF_ISLAND && s.v[i].at == isl[i - 1u].off && s.v[i].len == isl[i - 1u].len &&
		   s.v[i].state == KGENOME_DIAG_TEXT_OBF_SCORED && finite_rec(&s.v[i]), "island %u", i);
	CK(s.n == 4u && s.v[1].malewo != s.v[2].malewo, "two islands with different code scored the same");
	/* an island is ITS tokens of the file's one read, its length its size (log_bytes and the size bucket): the record is what the parts make of that */
	{
		struct kgenome_diag_scan *sc = kgenome_diag_scan_empty((const uint8_t *)page, sizeof page - 1u, NULL, NULL);
		struct kgenome_diag_text_obf_text x;
		struct kgenome_diag_text_obf_hist h;
		const struct kgenome_diag_text_obf_model *m = &kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_PHP];
		double f[NF];

		if (sc && s.n == 4u && kgenome_diag_text_obf_text_make(&x, sc, (const uint8_t *)page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, 0) == KGENOME_OK) {
			for (i = 1; i < 4u; i++) {
				uint32_t a = kgenome_diag_text_obf_at(&x, isl[i - 1u].off), e = kgenome_diag_text_obf_at(&x, isl[i - 1u].off + isl[i - 1u].len);

				CK(kgenome_diag_text_obf_features(&x, a, e, isl[i - 1u].len, f) == KGENOME_OK && kgenome_diag_text_obf_hist_make(&x, a, e, &h) == KGENOME_OK,
				   "island %u parts", i);
				CK(s.v[i].malewo == kgenome_diag_text_obf_malewo(m, f) &&
				   s.v[i].jsd3 == kgenome_diag_text_obf_conformal(m, isl[i - 1u].len, kgenome_diag_text_obf_jsd(m, &h)), "island %u is not its own tokens and size", i);
				kgenome_diag_text_obf_hist_free(&x, &h);
			}
			kgenome_diag_text_obf_text_free(&x);
		}
		kgenome_diag_scan_free(sc);
	}
	/* the same at a size where it matters: two islands of about 1500 bytes in a file of about 3000 - their sizes and the file's fall between other knots of
	 * log_bytes and in another size bucket, so an island scored at the file's size is a different number */
	{
		size_t cap = 8192u, w = 0, k;
		char *big = malloc(cap);
		struct kgenome_diag_text_place two[2];
		struct kgenome_diag_text_obf_set b2;
		struct kgenome_diag_scan *sc;
		struct kgenome_diag_text_obf_text x;
		struct kgenome_diag_text_obf_hist h;
		const struct kgenome_diag_text_obf_model *m = &kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_PHP];
		double f[NF];

		if (big) {
			for (i = 0; i < 2u; i++) {
				two[i].off = w;
				w += (size_t)snprintf(big + w, cap - w, "<?php ");
				for (k = 0; k < 120u; k++)
					w += (size_t)snprintf(big + w, cap - w, "$v%u = f%u(%u);\n", (unsigned)k, (unsigned)(k % 7u), (unsigned)(k * i));
				w += (size_t)snprintf(big + w, cap - w, "?>");
				two[i].len = w - two[i].off;
				w += (size_t)snprintf(big + w, cap - w, "\n<p>%u</p>\n", (unsigned)i);
			}
			score(big, w, KGENOME_TEXTUAL_LANG_PHP, two, 2u, NULL, &b2);
			sc = kgenome_diag_scan_empty((const uint8_t *)big, w, NULL, NULL);
			CK(b2.n == 3u && bucket_differs(m, two[0].len, w), "the sizes do not tell the buckets apart (%llu, %zu)", (unsigned long long)two[0].len, w);
			if (sc && b2.n == 3u && kgenome_diag_text_obf_text_make(&x, sc, (const uint8_t *)big, w, KGENOME_TEXTUAL_LANG_PHP, 0) == KGENOME_OK) {
				uint32_t a = kgenome_diag_text_obf_at(&x, two[1].off), e = kgenome_diag_text_obf_at(&x, two[1].off + two[1].len);

				(void)kgenome_diag_text_obf_features(&x, a, e, two[1].len, f);
				(void)kgenome_diag_text_obf_hist_make(&x, a, e, &h);
				CK(b2.v[2].malewo == kgenome_diag_text_obf_malewo(m, f) &&
				   b2.v[2].jsd3 == kgenome_diag_text_obf_conformal(m, two[1].len, kgenome_diag_text_obf_jsd(m, &h)), "a big island is not scored at its own size");
				kgenome_diag_text_obf_hist_free(&x, &h);
				kgenome_diag_text_obf_text_free(&x);
			}
			kgenome_diag_scan_free(sc);
			kgenome_diag_text_obf_free(&b2);
			free(big);
		}
	}
	/* the same request twice: the same bits */
	score(page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, isl, 3u, NULL, &t);
	CK(s.n == t.n && !memcmp(s.v, t.v, s.n * sizeof *s.v), "the same request answered twice differently");
	kgenome_diag_text_obf_free(&t);
	kgenome_diag_text_obf_free(&s);
	/* islands out of order, past the end: not taken, said */
	score(page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, bad, 3u, NULL, &s);
	CK(s.n == 2u && s.v[1].at == 38u && s.status == KGENOME_TRUNCATED, "bad islands: n %u status %d", s.n, (int)s.status);
	kgenome_diag_text_obf_free(&s);
	/* an island of markup only: no code, said */
	{
		static const struct kgenome_diag_text_place mk[2] = { { 0, 28 }, { 28, 10 } };

		score(page, sizeof page - 1u, KGENOME_TEXTUAL_LANG_PHP, mk, 2u, NULL, &s);
		CK(s.n == 3u && s.v[2].state == KGENOME_DIAG_TEXT_OBF_NO_CODE && finite_rec(&s.v[2]), "a markup island");
		kgenome_diag_text_obf_free(&s);
	}
}

static void api_edges(void)
{
	static const uint32_t langs[] = { KGENOME_TEXTUAL_LANG_PHP, KGENOME_TEXTUAL_LANG_JS, KGENOME_TEXTUAL_LANG_PY, KGENOME_TEXTUAL_LANG_SH,
					  KGENOME_TEXTUAL_LANG_VBS, KGENOME_TEXTUAL_LANG_NONE };
	static const char alpha[] = "$a=b('x'.\"\\x41\")[0](1);{}<?php ?>\n\xc3\xa9\xff\x80 switch case esac in";
	struct kgenome_diag_text_obf_set s;
	struct kgenome_budget kb;
	uint32_t i, k, seed = 12345u;
	char *big;

	/* a language with no model: one FILE record that says so, never a zero that reads as a score */
	score("Dim a\na = 1\n", 12u, KGENOME_TEXTUAL_LANG_VBS, NULL, 0u, NULL, &s);
	CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_NO_MODEL && s.v[0].malewo == 0 && s.v[0].jsd3 == 0, "vbs: no model");
	kgenome_diag_text_obf_free(&s);
	/* empty, and all markup: no code */
	score("", 0u, KGENOME_TEXTUAL_LANG_PHP, NULL, 0u, NULL, &s);
	CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_NO_CODE, "empty");
	kgenome_diag_text_obf_free(&s);
	score("<html><p>hi</p></html>\n", 23u, KGENOME_TEXTUAL_LANG_PHP, NULL, 0u, NULL, &s);
	CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_NO_CODE, "all markup");
	kgenome_diag_text_obf_free(&s);
	/* one token: scored, and finite (no 3-gram: the JSD is 0, every calibration score is >= it, p = 1) */
	score("x", 1u, KGENOME_TEXTUAL_LANG_JS, NULL, 0u, NULL, &s);
	CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_SCORED && finite_rec(&s.v[0]) && s.v[0].jsd3 == 0, "one token");
	kgenome_diag_text_obf_free(&s);
	/* a NULL request does nothing, and a NULL set is freed as nothing */
	kgenome_diag_text_obf(NULL, &s);
	CK(s.n == 0 && !s.v, "NULL request");
	kgenome_diag_text_obf_free(NULL);
	/* huge: 4 MiB of code under a budget of 1 MiB - refused and said, nothing made up */
	big = malloc(4u << 20);
	if (big) {
		for (i = 0; i < (4u << 20); i++)
			big[i] = "a+b;\n"[i % 5u];
		kgenome_budget_default(&kb, 4u << 20, 0);
		kb.max_bytes = 1u << 20;
		score(big, 4u << 20, KGENOME_TEXTUAL_LANG_JS, NULL, 0u, &kb, &s);
		CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_LIMIT && s.status == KGENOME_OVER_BUDGET && finite_rec(&s.v[0]),
		   "a budget refused: state %u status %d", s.n ? s.v[0].state : 99u, (int)s.status);
		kgenome_diag_text_obf_free(&s);
		/* the 3-grams of a unit longer than 64 KiB read its first 64 KiB, and the record says so */
		score(big, 200000u, KGENOME_TEXTUAL_LANG_JS, NULL, 0u, NULL, &s);
		CK(s.n == 1u && s.v[0].state == KGENOME_DIAG_TEXT_OBF_SCORED && (s.v[0].flags & KGENOME_DIAG_TEXT_OBF_F_JSD_CUT), "a long unit's 3-grams cut and said");
		kgenome_diag_text_obf_free(&s);
		score(big, 2000u, KGENOME_TEXTUAL_LANG_JS, NULL, 0u, NULL, &s);
		CK(s.n == 1u && !(s.v[0].flags & KGENOME_DIAG_TEXT_OBF_F_JSD_CUT), "a short unit's 3-grams are whole");
		kgenome_diag_text_obf_free(&s);
		free(big);
	}
	/* hostile bytes in every language, with islands made of them: no NaN, no infinity, no negative, no number off a SCORED record */
	for (k = 0; k < 600u; k++) {
		char buf[512];
		struct kgenome_diag_text_place pl[3];
		uint32_t n;

		seed = seed * 1103515245u + 12345u;
		n = 1u + (seed >> 8) % 511u;
		for (i = 0; i < n; i++) {
			seed = seed * 1103515245u + 12345u;
			buf[i] = k % 3u ? alpha[(seed >> 16) % (sizeof alpha - 1u)] : (char)(seed >> 16);
		}
		for (i = 0; i < 3u; i++) {
			pl[i].off = (seed >> (i * 3u)) % (n + 1u);
			pl[i].len = (seed >> (i * 5u)) % (n + 1u);
		}
		score(buf, n, langs[k % 6u], pl, k % 4u, NULL, &s);
		for (i = 0; i < s.n; i++)
			CK(finite_rec(&s.v[i]), "hostile %u: record %u not finite or off its state", k, i);
		CK(s.n >= 1u, "hostile %u: no FILE record", k);
		kgenome_diag_text_obf_free(&s);
	}
}

/* The checked-in tables are what the generator wrote: their checksum, and the fit set sizes it reported (2026-11-22, repeat 0 of the experiment). */
static void tables_as_generated(void)
{
	CK(kgenome_diag_text_obf_model_sum(kgenome_diag_text_obf_models, KGENOME_DIAG_TEXT_OBF_L_N) == kgenome_diag_text_obf_model_crc,
	   "the model tables were edited by hand, or not regenerated (make obf-model)");
	CK(kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_PHP].n_fit == 3394u && kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_JS].n_fit == 1804u &&
	   kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_PY].n_fit == 2300u && kgenome_diag_text_obf_models[KGENOME_DIAG_TEXT_OBF_L_SH].n_fit == 616u,
	   "fit set sizes");
}

int main(void)
{
	features_by_hand();
	features_oracle();
	switch_hostile();
	da_kinds();
	malewo_3x3();
	fit_known();
	jsd_tiny();
	hist_brute();
	buckets_known();
	m3_edges();
	api_units();
	api_edges();
	tables_as_generated();
	if (fails) {
		printf("diag_text_obf: %d FAILED\n", fails);
		return 1;
	}
	printf("diag_text_obf: ok\n");
	return 0;
}
