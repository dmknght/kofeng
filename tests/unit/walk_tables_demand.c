/*
 * walk_tables_demand - THE WALK'S TABLES ARE MADE ONLY WHERE A READER OF THEM CAN RUN, decided before the walk is made (E2b, 2026-12-07).
 *
 * E2 made the walk report each instruction to observers whose tables (the codemap's references, every call and jmp) replace the re-reading loops of
 * the codemap and of the PE and ELF import routes. Their only readers on the scan path are the diagnose routes: the symbol routes read the call
 * table, the lineage the codemap (kgenome_diag_walk_tables_for). The engine registered them on every walk "when the database holds diagnoses", which
 * the release database does (three diagnose packs) while none of its gates opens on the release corpora: the tables were made on every walk and read
 * by nobody (M, E2 A/B: +2.8..7.7 % scan time, memtrace +6..23 MB a stage). A table registered after the walk is made would need a second walk, so
 * the demand is decided BEFORE it: the routes a diagnose scan of the object could run (oc_diag_run_bound: the open gates, a form that could defer).
 *
 * WHAT IS HELD TO. The walk is made early, as the similarity feed or the normaliser make it (oc_funcs at DETECT, before its forms are answered:
 * the oc_diag_forms wrap, UNIT_LIBS_walk_tables_demand). Read back when the root's pipeline has ended:
 *   REL   the release database (no gate opens on a plain static ELF or a small PE): no diagnose scan ran and no table was registered or charged.
 *         Old: both tables registered (want 3) and charged.
 *   SIGS  the test database (rwx_exec / rwx_exec_pe have no sign: the gate is open on every ELF / PE, and the verdict forces the scan): the scan
 *         ran, and every table its routes read was registered on the walk made before it (none missing: a missing one is a said BAD_INPUT and an
 *         empty route).
 *   FORM  a database of one ELF form whose expression holds on the ELF and whose gate states a nucleo condition (KOF_DIAG_HAS_NUCLEO): the form
 *         asks for the analysis at DETECT, after the walk was made, with every route the format serves (oc_diag_gate_defer). On the ELF the scan
 *         ran and its tables were registered (oc_diag_form_may_defer: a form that could defer is part of the bound); on a PE, which the form is
 *         not asked of, nothing was registered.
 *
 * WHY THE OLD TESTS MISSED IT: (c) walk_observe and codemap_decode_once check what the tables hold and that no reader reads again, never whether a
 * table was made that nothing reads; the cost showed only in the A/B of the release corpora.
 *
 * Fixtures are bytes built here (no sample).
 */
#define _GNU_SOURCE

#include "../lib/genome/hk.h"         /* hk_pe: a small valid PE */
#undef CK                               /* caps_fix.h's, which counts `fails` */
#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include <phenotype/diag_scan.h>
#include <phenotype/diag_wrapper_private.h>

#define VB       0x400000u
#define TEXT_OFF 0x1000u

static kof_scanner *g_sc;
static int first_open;
static int got;                         /* the root's callback ran */
static int walk_made;
static unsigned want, run, want_after;
static uint64_t charged, charged_after;
static int graph;

void __real_oc_diag_forms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, int sim, struct kof_result *out);
void __wrap_oc_diag_forms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, int sim, struct kof_result *out);
void __wrap_oc_diag_forms(struct kof_scanner *sc, struct kof_obj_ctx *ctx, int sim, struct kof_result *out)
{
	if (!first_open) {
		first_open = 1;
		(void)oc_funcs(ctx);            /* the walk, made at DETECT before the forms (and before anything asks a diagnose) */
	}
	__real_oc_diag_forms(sc, ctx, sim, out);
}

/* The tables are given back at the end of the object's pipeline (oc_diag_tables_drop): what was registered and charged is read just before, what is left after in the callback. */
void __real_oc_diag_tables_drop(struct kof_scanner *sc);
void __wrap_oc_diag_tables_drop(struct kof_scanner *sc);
void __wrap_oc_diag_tables_drop(struct kof_scanner *sc)
{
	const struct kgenome_diag_walk *wk = sc->obj.diag.walk;

	want = wk ? wk->want : 0u;           /* (the fixtures have no child: the one object) */
	charged = wk ? wk->t_charged : 0u;
	__real_oc_diag_tables_drop(sc);
}

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct kof_scanner *sc = g_sc;
	const struct kgenome_diag_walk *wk = sc->obj.diag.walk;

	(void)bytes; (void)len; (void)res; (void)user;
	if (!name || strstr(name, "//"))
		return 0;
	got = 1;
	walk_made = wk && wk->built;
	want_after = wk ? wk->want : 0u;
	charged_after = wk ? wk->t_charged : 0u;
	graph = sc->obj.diag.graph != NULL;
	run = sc->obj.diag.run;
	return 0;
}

static void scan(const uint8_t *b, uint64_t n)
{
	struct kof_scan_option opt;

	first_open = got = walk_made = graph = 0;
	want = run = want_after = 0;
	charged = charged_after = 0;
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	(void)kscan_bytes(g_sc, b, n, "walk_tables_demand", &opt, on_object, NULL);
}

/* ---- the fixtures ---- */

static uint8_t img[1u << 14];

/* A static x86-64 ELF (ET_EXEC, one R-X PT_LOAD over the file, .text only): push rbp; call f; xor eax, eax; pop rbp; ret; f: mov eax, 1; ret. */
static uint64_t static_elf(void)
{
	static const uint8_t code[] = { 0x55, 0xe8, 0x04, 0, 0, 0, 0x31, 0xc0, 0x5d, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3 };
	static const char shstr[] = "\0.text\0.shstrtab\0";
	const uint64_t shs = TEXT_OFF + sizeof code, sh = (shs + sizeof shstr + 7u) & ~7ull, len = sh + 3u * 64u;
	uint8_t *p;

	memset(img, 0, sizeof img);
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + TEXT_OFF); put64(img, 32, 64); put64(img, 40, sh);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, 1);
	put16(img, 58, 64); put16(img, 60, 3); put16(img, 62, 2);
	p = img + 64;
	put32(p, 0, 1); put32(p, 4, 5);
	put64(p, 16, VB); put64(p, 24, VB); put64(p, 32, len); put64(p, 40, len); put64(p, 48, 0x1000);
	memcpy(img + TEXT_OFF, code, sizeof code);
	memcpy(img + 0x200, "alpha beta", 10);          /* the FORM scene's marker */
	memcpy(img + shs, shstr, sizeof shstr);
	p = img + sh + 64u;
	put32(p, 0, 1); put32(p, 4, 1); put64(p, 8, 6); put64(p, 16, VB + TEXT_OFF); put64(p, 24, TEXT_OFF); put64(p, 32, sizeof code);
	put64(p, 48, 16);
	p += 64;
	put32(p, 0, 7); put32(p, 4, 3); put64(p, 24, shs); put64(p, 32, sizeof shstr); put64(p, 48, 1);
	return len;
}

/* `ran`: whether a diagnose scan of this object is expected (the oracle of each case, written out below) */
static void one(const char *db_name, int ran, const char *what, const uint8_t *b, uint64_t n)
{
	scan(b, n);
	printf("  %-4s %-10s walk %d, scan %d run %#x, tables wanted %#x charged %llu\n", db_name, what, walk_made, graph, run, want,
	       (unsigned long long)charged);
	CK(got && walk_made);                   /* the fixture is walked, and early */
	CK((want_after & (KGENOME_DIAG_WALK_T_CODEMAP | KGENOME_DIAG_WALK_T_XFER)) == 0u && charged_after == 0u); /* given back at the pipeline's end */
	if (!ran) {
		CK(!graph);                     /* no gate opens and no form can ask: no diagnose scan */
		CK(want == 0u);                 /* old: 3 - both tables made on a walk nobody reads */
		CK(charged == 0u);
	} else {
		/* the readers, written out here as the oracle (not asked of kgenome_diag_walk_tables_for): the symbol routes read the calls, the lineage
		 * the codemap */
		const unsigned t = ((run & KGENOME_DIAG_RUN_SYMBOL) ? KGENOME_DIAG_WALK_T_XFER : 0u) |
				   ((run & KGENOME_DIAG_RUN_LINEAGE) ? KGENOME_DIAG_WALK_T_CODEMAP : 0u);

		CK(graph);
		CK(t != 0u);                    /* its routes read a table (SYMBOL: the calls; the lineage: the codemap) */
		CK((want & t) == t);            /* every table it read was registered before the walk was made */
	}
}

/* `elf`, `pe`: the scan expected on the static ELF and on the two PE */
static void with_db(const char *path, const char *db_name, int elf, int pe)
{
	kof_engine *eng = keng_open(path);
	static struct hk_pe P;
	uint64_t n;

	g_sc = eng ? kscan_new(eng) : NULL;
	if (!g_sc) {
		printf("  FAIL no engine for %s\n", path);
		fails++;
		keng_close(eng);
		return;
	}
	n = static_elf();
	one(db_name, elf, "static ELF", img, n);
	hk_pe(&P, 1);
	one(db_name, pe, "PE x64", P.b, P.n);
	hk_pe(&P, 0);
	one(db_name, pe, "PE x86", P.b, P.n);
	kscan_free(g_sc);
	g_sc = NULL;
	keng_close(eng);
}

/* The FORM scene: the test database's packs that are no diagnose, and one form, built by the real builder in a scratch directory beside the build. */
static int form_db(const char *sigs, char *db, size_t cap)
{
	static char root[64];
	char cmd[1200], path[300];
	FILE *f;
	int ok = 0;

	snprintf(root, sizeof root, "build/kof_walk_tables_XXXXXX");
	if (!mkdtemp(root))
		return 0;
	snprintf(cmd, sizeof cmd, "mkdir -p %s/base/diagnoses %s/art %s/db && cp %s/sigs-any.ksig %s/db/", root, root, root, sigs, root);
	snprintf(path, sizeof path, "%s/base/diagnoses/trojan_nf_00.c", root);
	if (system(cmd) == 0 && (f = fopen(path, "w")) != NULL) {
		fputs("KOF_DIAG_NAME(trojan_nf_00);\nKOF_TARGET_FORMAT(KOF_FMT_ELF);\nKOF_DECLARE_DISEASE(KOF_MALTYPE_TROJAN, \"exec/form-wait\");\n"
		      "KOF_TARGET_RANGE(whole, KOF_SCAN_ALL);\nKOF_DEFINE_STR(alpha, \"alpha\", KOF_CASE_EXACT, KOF_WORD_SUBSTRING);\n"
		      "KOF_DIAG_FIND(m0, KOF_FIND_ANY, whole, alpha);\nKOF_DIAG_HAS_NUCLEO(KOF_NUCLEO_ALLOC_EXEC);\n", f);
		if (fclose(f) == 0) {
			snprintf(cmd, sizeof cmd, "build/release/bin/ksigbuilder --tree %s/base %s/art %s/db --basedir %s/base >/dev/null 2>%s/err.txt",
				 root, root, root, root, root);
			ok = system(cmd) == 0;
		}
	}
	if (!ok) {
		snprintf(cmd, sizeof cmd, "rm -rf '%s'", root);
		(void)system(cmd);
		return 0;
	}
	snprintf(db, cap, "%s/db", root);
	return 1;
}

int main(int argc, char **argv)
{
	char db[200], cmd[260];
	const char *sigs = argc > 2 ? argv[2] : "build/test/databases-sigs";

	printf("walk_tables_demand\n");
	with_db(argc > 1 ? argv[1] : "build/release/databases", "rel", 0, 0);
	with_db(sigs, "sigs", 1, 1);              /* rwx_exec(_pe): no sign, a disease - the verdict forces the scan */
	if (form_db(sigs, db, sizeof db)) {
		with_db(db, "form", 1, 0);                 /* the form is an ELF's: it can ask on the ELF, never on a PE */
		snprintf(cmd, sizeof cmd, "rm -rf '%.*s'", (int)(strlen(db) - 3u), db);
		(void)system(cmd);
	} else {
		printf("  FAIL the FORM scene does not build\n");
		fails++;
	}
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
