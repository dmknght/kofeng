/*
 * syms_in_place - the object's symbol block is read where the engine built it (fix_pipe P4-SYMBOL, 2026-12-06; owner: "engine tạo
 * data và cơ chế khai báo value symbol. KHông copy lại gì nữa").
 *
 * RED on the old code (M):
 *   S1  t_served_in_place: an object whose block the engine completed (a reported import, `sym_import`) had the block copied at
 *       SERVE (st_serve: malloc + memcpy into the object's source, charged to no ledger: UNCHARGED-TABLES), and every later reader
 *       read the copy - so an import merged after SERVE was in the scanner's block and in no reader's (SYMS-DIVERGE). Now the result
 *       carries the scanner's block itself, borrowed for the callback (kof_result.syms), so the pointer is the scanner's.
 *   S2  t_no_records_no_alloc: the normaliser sized the view's symbol buffer max(KOF_SYM_MAX_BYTES, parent block) and allocated it
 *       for every view, so a parent with no symbol records left a 327,696-byte buffer behind; it is now sized to the parent's block
 *       and nothing is allocated when there is none.
 * Why the old tests missed them: (c) the served-symbols tests (scan_modctx.c) check what kof_scan_served_syms answers, not where the
 * result's bytes live; (a) no test scanned an object whose block was completed through the whole pipeline (no module in bases/ reports
 * an import); (b) no test read the view buffer's size after a parent with no records.
 *
 * Also pinned, true before and after: the result's block holds the reported import; a PE view carries its parent's block whole.
 * The import is reported from the host's should_stop callback, which the OPEN chain asks between its steps (before SERVE), through
 * a module context on the scanner (kof_mod_attach): the production slot, oc_sym_import, without a module in the pack.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_state.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "norm_pe_fx.h"

static int fails;

static void ok(int cond, const char *what)
{
	printf("  %s %s\n", cond ? "ok  " : "FAIL", what);
	if (!cond)
		fails++;
}

/* What one scan saw: the root's and the view's result blocks, and the scanner's block at the root's callback. */
struct seen {
	struct kof_scanner *sc;
	int inject, injected;
	const uint8_t *root_syms, *root_buf;
	uint32_t root_n, root_bn;
	uint8_t *root_copy;             /* the root's block, kept to compare with the view's */
	uint8_t *view_copy;
	uint32_t view_n;
	int view_seen;
};

static int report_import(void *user)
{
	struct seen *s = user;
	struct kof_obj_ctx ctx;

	if (!s->inject || s->injected)
		return 0;
	s->injected = 1;
	memset(&ctx, 0, sizeof ctx);
	kof_mod_attach(&ctx, s->sc);
	ctx.format = KOF_FMT_PE;
	(void)oc_sym_import(&ctx, "kernel32.dll", "Sleep");
	return 0;
}

static int on_obj(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)bytes;
	(void)len;
	if (!strstr(name, "//")) {
		s->root_syms = res->syms;
		s->root_n = res->n_syms;
		s->root_buf = s->sc->syms.buf;
		s->root_bn = s->sc->obj.sym.n;
		if (res->syms && res->n_syms) {
			s->root_copy = malloc(res->n_syms);
			if (s->root_copy)
				memcpy(s->root_copy, res->syms, res->n_syms);
		}
		return 0;
	}
	if (res->level != KOF_LEVEL_NORMALIZE)
		return 0;
	s->view_seen = 1;
	if (res->syms && res->n_syms) {
		s->view_copy = malloc(res->n_syms);
		if (s->view_copy)
			memcpy(s->view_copy, res->syms, res->n_syms);
		s->view_n = res->n_syms;
	}
	return 0;
}

static void scan(struct kof_scanner *sc, struct seen *s, int inject)
{
	static uint8_t pe[PE_MAX];
	struct kof_scan_option opt;
	uint32_t n = build_pe(pe, 3, 0xe0000020u);

	memset(s, 0, sizeof *s);
	s->sc = sc;
	s->inject = inject;
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	opt.should_stop = report_import;
	opt.stop_user = s;
	(void)kscan_bytes(sc, pe, n, "syms", &opt, on_obj, s);
}

static int holds(const uint8_t *b, uint32_t n, const char *txt)
{
	return b && n && memmem(b, n, txt, strlen(txt)) != NULL;
}

/* S2: a parent with no symbol records leaves no view symbol buffer behind. */
static void t_no_records_no_alloc(kof_engine *eng)
{
	struct kof_scanner *sc = kscan_new(eng);
	struct seen s;

	ok(sc != NULL, "a fresh scanner");
	if (!sc)
		return;
	scan(sc, &s, 0);
	ok(s.view_seen, "the PE has a normalised view");
	ok(s.root_syms == NULL && s.view_copy == NULL, "no symbols reported: none served, none carried");
	printf("  view symbol buffer left on the scanner: %u byte(s)\n", (unsigned)sc->pend.syms_cap);
	ok(sc->pend.syms_cap == 0, "no view symbol buffer is allocated for a parent with no records");
	free(s.root_copy);
	free(s.view_copy);
	kscan_free(sc);
}

/* S1: the block the engine completed is the result's, in place. */
static void t_served_in_place(kof_engine *eng)
{
	struct kof_scanner *sc = kscan_new(eng);
	struct seen s;

	ok(sc != NULL, "a fresh scanner");
	if (!sc)
		return;
	scan(sc, &s, 1);
	ok(s.injected, "the import was reported before SERVE");
	ok(s.root_syms != NULL && holds(s.root_syms, s.root_n, "Sleep"), "the root's result carries the reported import");
	ok(s.root_syms == s.root_buf && s.root_n == s.root_bn, "the result reads the scanner's block in place (no copy at SERVE)");
	ok(s.view_seen && s.view_copy && s.root_copy && s.view_n == s.root_n && !memcmp(s.view_copy, s.root_copy, s.root_n),
	   "the PE view carries its parent's block whole");
	free(s.root_copy);
	free(s.view_copy);
	kscan_free(sc);
}

int main(int argc, char **argv)
{
	kof_engine *eng = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");

	printf("syms_in_place\n");
	if (!eng) {
		printf("FAIL no database\n");
		return 1;
	}
	t_no_records_no_alloc(eng);
	t_served_in_place(eng);
	keng_close(eng);
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
