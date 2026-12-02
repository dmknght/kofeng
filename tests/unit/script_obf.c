/*
 * script_obf - the obfuscation scores of a script, a STAGE of every script object's own pipeline (scan_forms.c, sx_script_score; owner 2026-11-22:
 * MaLeWo and 3-g Jen-Shannon; owner 2026-11-23: "trích xuất island -> norm cơ bản -> tính obf score -> norm -> scan ... trích xuất island nên là một
 * nhánh trong loop đệ quy"). Everything here goes through the public scan (kscan_bytes) and reads kof_result.obf, the one carrier; the lib's own
 * kgenome_diag_text_obf over the same bytes is the oracle.
 *
 *   1. UNITS: a php program is one FILE record; a page with two or more tags is the FILE record and one PLACE per island of the engine's table
 *      (kof_script_parts_build, level 0 of the server layer), at and len the table's.
 *   2. AS WRITTEN: the numbers are the lib's over the raw bytes with the same places - no decode runs first - and not those of the decoded text.
 *   3. AN ISLAND THE EVALUATOR CARVES (create_function's body joined at run time from constructed pieces) is a CHILD of the tree and carries its OWN
 *      record, scored in its own pipeline: kind KOF_OBF_ISLAND, `at` the call site in its parent (the lib's kgenome_diag_text_islands is the oracle),
 *      the numbers the lib's over the island's bytes read as code from byte 0. A normalised view carries none (it stands for its parent).
 *   4. A language with no model says so; an object that is not a script carries no record.
 *   5. THE PLACE OF A RECORD as L<line>-C<column> (owner 2026-11-23), counted by the engine's one routine (kof_script_line_col): against an independent
 *      oracle over every text of up to 7 bytes of {a, CR, LF, TAB} and every offset, the cursor asked in order and out of order; LF, CR and CRLF as one
 *      break each (the twin paths), line 1 column 1, the last byte, a tab before the byte; and through the scan, the island's call site and every place
 *      of a page written with each of the three line ends. RED before it: no routine gave a column, the island's label counted LF only, and no record
 *      had a place but its byte offset (a build failure).
 *
 * RED on the code before it (2026-11-23): kof_result had no `obf`, no stage scored an object and the island child carried nothing (a build failure;
 * the old on-request route kof_script_obf scored the FILE with the place table only, so no record of the tree ever named an evaluator island:
 * OBF-ISL-1). WHY THE OLD TESTS MISSED IT: (a) and (c) - they called kof_script_obf on a hand-made context, so the scan path never ran a scoring,
 * and the dashboard test pinned the missing island row (OBF-ISL-1) instead of asking the tree.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include <kofmod/kofsig.h>
#include <kofmod/script.h>

#include "../../libkofeng/analyzers/parsers/scripts/script_parse.h"
#include "../../libkofeng/analyzers/parsers/scripts/script_route.h"
#include "../../libkofeng/analyzers/parsers/scripts/script_apply.h"
#include <celllysis/script_islands.h>
#include <phenotype/diag_scan.h>
#include <textual/textual.h>

static int fails;

#define CK(c, ...) do { if (!(c)) { printf("  FAIL %s:%d  ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define MAXO 16
struct got {
	uint32_t n;
	struct {
		uint32_t kind, level, depth;
		uint8_t  bytes[512];
		uint64_t len;
		uint32_t n_obf;
		uint8_t  status;
		struct kof_obf_score obf[8];
	} o[MAXO];
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct got *g = user;
	uint32_t k, d = 0;

	for (k = 0; name && name[k]; k++)
		d += name[k] == '/' && name[k + 1] == '/';
	if (g->n >= MAXO)
		return 0;
	g->o[g->n].kind = res->entry_kind;
	g->o[g->n].level = res->level;
	g->o[g->n].depth = d;
	g->o[g->n].len = len;
	memcpy(g->o[g->n].bytes, bytes, len < sizeof g->o[g->n].bytes ? (size_t)len : sizeof g->o[g->n].bytes);
	g->o[g->n].n_obf = res->obf.n;
	g->o[g->n].status = res->obf.status;
	for (k = 0; res->obf.v && k < res->obf.n && k < 8u; k++)
		g->o[g->n].obf[k] = res->obf.v[k];
	g->n++;
	return 0;
}

static kof_engine *eng;
static kof_scanner *scn;

static void scan(const char *src, size_t n, const char *name, struct got *g)
{
	struct kof_scan_option opt;

	memset(&opt, 0, sizeof opt);
	opt.heur_level = KOF_HEUR_LEVEL_MAX;    /* the level the viewer scans at: the island walk runs (scan_forms.c) */
	memset(g, 0, sizeof *g);
	CK(kscan_bytes(scn, src, n, name, &opt, on_object, g) > 0, "%s: not scanned", name);
}

static int parse(const char *src, struct kof_obj_ctx *ctx)
{
	struct kof_script_info si;

	memset(ctx, 0, sizeof *ctx);
	return kof_script_parse(kof_buf_make((const uint8_t *)src, strlen(src)), &si, ctx) && ctx->format == KOF_FMT_SCRIPT;
}

/* The lib's records over `p`, with the engine table's places of `ctx` when one is given (the oracle). */
static void oracle(const struct kof_obj_ctx *ctx, const char *p, size_t n, uint32_t lang, uint32_t flags, struct kgenome_diag_text_obf_set *s)
{
	struct kgenome_script_parts pt;
	struct kgenome_diag_text_place *isl = NULL;
	struct kgenome_diag_text_obf_req rq = { .in = (const uint8_t *)p, .n = n, .lang = lang, .flags = flags };

	if (ctx) {
		kof_script_parts_build(ctx, (const uint8_t *)p, n, KGENOME_SCRIPT_PART_ISLANDS, &pt, NULL);
		rq.n_isl = kof_script_places(&pt.isl, &isl);
		rq.isl = isl;
	}
	kgenome_diag_text_obf(&rq, s);
	free(isl);
	if (ctx)
		kgenome_script_parts_free(&pt);
}

/* THE ORACLE of a line and a column: the text cut into lines first (a break is LF, a CR not followed by LF, and the CRLF pair, whose two bytes both
 * belong to the line they end), then the byte found in its line. */
static void oracle_lc(const uint8_t *p, size_t n, size_t at, uint64_t *line, uint64_t *col)
{
	size_t b = 0, l = 1;

	if (at > n)
		at = n;
	for (;;) {
		size_t e = b, next;

		while (e < n && p[e] != '\n' && p[e] != '\r')
			e++;
		next = e >= n ? n : (p[e] == '\r' && e + 1u < n && p[e + 1u] == '\n') ? e + 2u : e + 1u;
		if (at < next || e >= n) {
			*line = l;
			*col = (uint64_t)(at - b) + 1u;
			return;
		}
		b = next;
		l++;
	}
}

static void line_col(void)
{
	static const uint8_t al[4] = { 'a', '\r', '\n', '\t' };
	uint8_t t[8];
	uint64_t l, c, ol, oc;
	uint32_t len, code, tot, i, bad = 0;
	struct kof_line_cur cur;

	for (len = 0; len <= 7u; len++) {
		for (tot = 1, i = 0; i < len; i++)
			tot *= 4u;
		for (code = 0; code < tot; code++) {
			uint32_t x = code, at;

			for (i = 0; i < len; i++, x /= 4u)
				t[i] = al[x % 4u];
			memset(&cur, 0, sizeof cur);
			for (at = 0; at <= len; at++) {         /* in order: one cursor */
				kof_script_line_col(t, len, at, &cur, &l, &c);
				oracle_lc(t, len, at, &ol, &oc);
				bad += l != ol || c != oc;
			}
			for (at = len + 1u; at-- > 0;) {        /* out of order: the cursor restarts */
				kof_script_line_col(t, len, at, &cur, &l, &c);
				oracle_lc(t, len, at, &ol, &oc);
				bad += l != ol || c != oc;
			}
		}
	}
	CK(bad == 0, "line/column against the oracle: %u wrong", bad);
	/* the named cases */
	{
		static const struct { const char *t; uint64_t at, l, c; } k[] = {
			{ "abc", 0, 1, 1 },                     /* line 1, column 1 */
			{ "ab\r\ncd", 4, 2, 1 },                /* CRLF */
			{ "ab\ncd", 3, 2, 1 },                   /* LF only */
			{ "ab\rcd", 3, 2, 1 },                   /* CR only */
			{ "ab\r\ncd\r\nef", 9, 3, 2 },          /* the last byte, CRLF */
			{ "ab\ncd\nef", 7, 3, 2 },              /* the last byte, LF */
			{ "ab\rcd\ref", 7, 3, 2 },              /* the last byte, CR */
			{ "x\n\tX", 3, 2, 2 },                  /* a tab before it: a byte like any other */
			{ "x\r\n\r\n\tX", 6, 3, 2 },
			{ "ab", 9, 1, 3 },                      /* past the end: the end */
		};
		for (i = 0; i < sizeof k / sizeof k[0]; i++) {
			memset(&cur, 0, sizeof cur);
			kof_script_line_col((const uint8_t *)k[i].t, strlen(k[i].t), k[i].at, &cur, &l, &c);
			CK(l == k[i].l && c == k[i].c, "case %u: L%llu-C%llu, want L%llu-C%llu", i, (unsigned long long)l, (unsigned long long)c,
			   (unsigned long long)k[i].l, (unsigned long long)k[i].c);
		}
	}
}

static int same_rec(const struct kof_obf_score *a, const struct kgenome_diag_text_obf_rec *b)
{
	return a->len == b->len && a->state == b->state && a->flags == b->flags && a->malewo == b->malewo && a->jsd3 == b->jsd3;
}

static void units(void)
{
	static const char one[] = "<?php\n$f = 'sys' . 'tem';\n$f($_GET['c']);\n";
	static const char two[] = "<?php $f = 'sys' . 'tem'; ?>\n<p>x</p>\n<?php $f($_GET['c']); ?>\n<?php echo 1; ?>\n";
	struct kof_obj_ctx ctx;
	struct kgenome_script_parts pt;
	const struct kgenome_script_isl_list *L;
	struct got g;
	uint32_t i;

	scan(one, sizeof one - 1u, "one.php", &g);
	CK(g.n >= 1u && g.o[0].n_obf == 1u && g.o[0].obf[0].kind == KOF_OBF_FILE && g.o[0].obf[0].at == 0u && g.o[0].obf[0].len == sizeof one - 1u &&
	   g.o[0].obf[0].state == KOF_OBF_SCORED, "one island: the file only (n %u)", g.o[0].n_obf);

	/* KNOWN DEFECT OBF-ISL-2 (2026-11-23, R): this row pins it - the places of a page are PLACE records of the file, not children of the tree. */
	scan(two, sizeof two - 1u, "two.php", &g);
	CK(parse(two, &ctx), "two: not a script");
	kof_script_parts_build(&ctx, (const uint8_t *)two, sizeof two - 1u, KGENOME_SCRIPT_PART_ISLANDS, &pt, NULL);
	L = &pt.isl.lv[KGENOME_SCRIPT_ISL_SERVER][0];
	CK(L->n >= 2u && g.o[0].n_obf == L->n + 1u && g.o[0].obf[0].kind == KOF_OBF_FILE && g.o[0].obf[0].len == sizeof two - 1u, "places: n %u (table %u)",
	   g.o[0].n_obf, L->n);
	for (i = 0; i < L->n && i + 1u < g.o[0].n_obf; i++)
		CK(g.o[0].obf[i + 1u].kind == KOF_OBF_PLACE && g.o[0].obf[i + 1u].at == L->v[i].off && g.o[0].obf[i + 1u].len == L->v[i].len &&
		   g.o[0].obf[i + 1u].state == KOF_OBF_SCORED, "place %u is not the engine table's", i);
	for (i = 0; i < g.o[0].n_obf && i < 8u; i++) {
		uint64_t ol, oc;

		oracle_lc((const uint8_t *)two, sizeof two - 1u, (size_t)g.o[0].obf[i].at, &ol, &oc);
		CK(g.o[0].obf[i].line == ol && g.o[0].obf[i].col == oc, "record %u's place", i);
	}
	for (i = 1; i < g.n; i++)
		CK(g.o[i].n_obf == 0u || g.o[i].obf[0].kind != KOF_OBF_ISLAND, "a page with no eval has an island child");
	kgenome_script_parts_free(&pt);
}

/* The scores are the lib's over the raw bytes with the engine's places, and not those of the text the decode makes. */
static void as_written(void)
{
	static const char src[] = "<?php eval(base64_decode('ZWNobyAiaGVsbG8iOyBzeXN0ZW0oJF9HRVRbJ2MnXSk7')); ?>\n<p>x</p>\n<?php echo 2; ?>\n";
	static const char decoded[] = "<?php echo \"hello\"; system($_GET['c']); ?>\n<p>x</p>\n<?php echo 2; ?>\n";
	struct kof_obj_ctx ctx;
	struct kgenome_diag_text_obf_set raw, dec;
	struct got g;
	uint32_t i;

	scan(src, sizeof src - 1u, "aw.php", &g);
	CK(parse(src, &ctx), "not a script");
	oracle(&ctx, src, sizeof src - 1u, KGENOME_TEXTUAL_LANG_PHP, 0u, &raw);
	CK(raw.n == 3u && g.o[0].n_obf == raw.n && g.o[0].status == (uint8_t)raw.status, "the engine's set is not the lib's (n %u / %u)", g.o[0].n_obf,
	   raw.n);
	for (i = 0; i < raw.n && i < g.o[0].n_obf; i++)
		CK(same_rec(&g.o[0].obf[i], &raw.v[i]) && g.o[0].obf[i].at == raw.v[i].at, "record %u is not the lib's over the bytes as written", i);
	oracle(NULL, decoded, sizeof decoded - 1u, KGENOME_TEXTUAL_LANG_PHP, 0u, &dec);
	CK(dec.n && (g.o[0].obf[0].malewo != dec.v[0].malewo || g.o[0].obf[0].jsd3 != dec.v[0].jsd3), "the scores are the decoded text's");
	/* the file's normalised view is not scored: it stands for its parent */
	for (i = 1; i < g.n; i++)
		if (g.o[i].level == KOF_LEVEL_NORMALIZE)
			CK(g.o[i].n_obf == 0u, "a normalised view carries a score");
	kgenome_diag_text_obf_free(&raw);
	kgenome_diag_text_obf_free(&dec);
}

/*
 * THE ISLAND, a child scored in its own pipeline (the red test of 2026-11-23). The body create_function runs is joined at run time out of two
 * literal pieces, and the body itself is constructed text (twelve assignments whose names and values are made here), so no byte string of the
 * page is the body.
 */
static void island_child(const char *eol)
{
	char page[1024], body[256];
	struct kgenome_diag_text_island_set is;
	struct kgenome_diag_text_obf_set want;
	struct got g;
	uint32_t i, k, n_isl = 0, at_isl = 0;
	size_t n, h;
	int w = 0;

	for (k = 0; k < 12u && w < (int)sizeof body - 24; k++)
		w += snprintf(body + w, sizeof body - (size_t)w, "$%c%c=%u;", 'a' + (char)(k % 26u), 'k' + (char)((k * 7u) % 13u), 31u * k + 7u);
	h = (size_t)w / 2u;
	while (h < (size_t)w && body[h - 1u] != ';')
		h++;
	/* the page's lines end with `eol`, and the call sits after a tab: its place is counted by the engine (L-C) the way the oracle counts it */
	n = (size_t)snprintf(page, sizeof page, "<?php%s$p='%.*s';$q='%s';%s$u=$p.$q;%s\t$K=create_function('',$u);$K();%s?>%s", eol, (int)h, body, body + h,
			     eol, eol, eol, eol);
	scan(page, n, "isl.php", &g);

	/* the oracle: the lib's islands of the page (the walk the engine's extraction reads) */
	kgenome_diag_text_islands((const uint8_t *)page, n, KGENOME_TEXTUAL_LANG_PHP, kof_script_apply, &is);
	CK(is.n == 1u && is.v[0].len == (uint32_t)w && !memcmp(is.v[0].data, body, (size_t)w), "the lib does not resolve the island (n %u)", is.n);
	oracle(NULL, body, (size_t)w, KGENOME_TEXTUAL_LANG_PHP, KGENOME_TEXTUAL_FRAGMENT, &want);

	CK(g.o[0].n_obf == 1u && g.o[0].obf[0].kind == KOF_OBF_FILE && g.o[0].obf[0].len == n && g.o[0].obf[0].line == 1u && g.o[0].obf[0].col == 1u,
	   "the file's own record");
	for (i = 1; i < g.n; i++) {
		if (g.o[i].kind != KOF_ENT_SCRIPT || g.o[i].len != (uint64_t)w || memcmp(g.o[i].bytes, body, (size_t)w))
			continue;
		n_isl++;
		at_isl = i;
	}
	CK(n_isl == 1u, "expected one island child, got %u of %u objects", n_isl, g.n);
	if (n_isl == 1u) {
		const struct kof_obf_score *r = &g.o[at_isl].obf[0];

		CK(g.o[at_isl].level == KOF_LEVEL_EMBEDDED && g.o[at_isl].depth == 1u, "the island is an embedded child of the file");
		CK(g.o[at_isl].n_obf == 1u, "the island child carries no score of its own (n %u)", g.o[at_isl].n_obf);
		CK(r->kind == KOF_OBF_ISLAND && is.n && r->at == is.v[0].at && r->len == (uint64_t)w && r->state == KOF_OBF_SCORED,
		   "the island's record: kind %u at 0x%llx (call site 0x%llx) len %llu state %u", r->kind, (unsigned long long)r->at,
		   (unsigned long long)(is.n ? is.v[0].at : 0u), (unsigned long long)r->len, r->state);
		CK(want.n == 1u && same_rec(r, &want.v[0]), "the island's numbers are not the lib's over its bytes read as code");
		if (is.n) {
			uint64_t ol, oc;

			oracle_lc((const uint8_t *)page, n, (size_t)is.v[0].at, &ol, &oc);
			CK(r->line == ol && r->col == oc && ol == 4u && oc >= 2u, "the island's place: L%llu-C%llu, want L%llu-C%llu (eol %u bytes)",
			   (unsigned long long)r->line, (unsigned long long)r->col, (unsigned long long)ol, (unsigned long long)oc, (unsigned)strlen(eol));
		}
	}
	/* the island's own view stands for it and is not scored */
	for (i = 1; i < g.n; i++)
		if (g.o[i].level == KOF_LEVEL_NORMALIZE)
			CK(g.o[i].n_obf == 0u, "a view carries a score");
	kgenome_diag_text_islands_free(&is);
	kgenome_diag_text_obf_free(&want);
}

static void no_model_and_not_script(void)
{
	static const char aspx[] = "<%@ Page Language=\"C#\" %>\n<html><body>\n<script runat=\"server\">\nvoid Page_Load() { Response.Write(\"x\"); }\n</script>\n</body></html>\n";
	static const uint8_t bin[64] = { 0x7f, 0x01, 0x02, 0x03, 0xff, 0xfe };
	struct got g;

	scan(aspx, sizeof aspx - 1u, "a.aspx", &g);
	CK(g.o[0].n_obf == 1u && g.o[0].obf[0].state == KOF_OBF_NO_MODEL && g.o[0].obf[0].malewo == 0 && g.o[0].obf[0].jsd3 == 0, "aspx: no model (n %u)",
	   g.o[0].n_obf);
	scan((const char *)bin, sizeof bin, "b.bin", &g);
	CK(g.n >= 1u && g.o[0].n_obf == 0u, "a binary carries a score");
}

int main(void)
{
	static const char *db = "build/test/databases-sigs";

	eng = keng_open(db);
	if (!eng) {
		printf("script_obf: no database at %s\n", db);
		return 1;
	}
	scn = kscan_new(eng);
	if (!scn) {
		keng_close(eng);
		printf("script_obf: no scanner\n");
		return 1;
	}
	units();
	as_written();
	line_col();
	island_child("\n");
	island_child("\r\n");
	island_child("\r");
	no_model_and_not_script();
	kscan_free(scn);
	keng_close(eng);
	if (fails) {
		printf("script_obf: %d FAILED\n", fails);
		return 1;
	}
	printf("script_obf: ok\n");
	return 0;
}
