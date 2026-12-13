/*
 * step_order - THE STEPS OF A DESCRIBED BINARY RUN IN THE OWNER'S ORDER, also for a reader that asks early (fix_pipe 8b, PIPE-3STEP;
 * owner 2026-12-06: "1. các info parse từ header -> ... đây là metadata chung. Đây là bước 1 2. content lấy được từ section, segment nếu có.
 * Ví dụ như bảng symbol và các cái liên quan 3. routine walk"; and 2026-12-01: the import set before the decode routines - "cái decode là
 * decode string và disasm mà").
 *
 * Step 2 (the CONTENTS row: the tables, the import set, the library spans) runs after the unpack call. A reader that runs inside the unpack
 * call reads step 2's products before that row; this test plays two such readers at the first row of the unpack call, by wrapping the open step
 * at link time (UNIT_LIBS_step_order in mk/tests.mk), and holds what they get:
 *
 *   LIB   the similarity feed's cut (sx_feed_cut, asked by an unpack module that declares blocks: scan_unpack.c unpack_turn) reads the library
 *         spans. HELD TO: the spans of THIS object, the same the CONTENTS row leaves - for a static ELF with four library functions (4) and
 *         for the plain ELF scanned after it (none). Old (package 8): the spans are worked out at the CONTENTS row only, and sc->cur is not
 *         wiped between objects, so the feed read none for the first object and the FIRST object's four for the second.
 *   WALK  the walk (oc_funcs -> oc_walk, as a diagnose asked in DETECT runs it). HELD TO: the import set is made before the walk
 *         (kgenome_impsearch_make before kgenome_diag_walk_new, both counted by --wrap). Old: the walk asked the tables only, and the import
 *         set came after the disasm.
 *
 * WHY THE OLD TESTS MISSED IT: no test ran a step-2 reader before the CONTENTS row (class a: the early path never executed), and the tests of
 * the library spans scan one object per scanner (class b: no second object, so a stale value is the zero one).
 *
 * The fixtures are bytes built here (no sample): ELF64 x86-64 ET_EXEC, one R-X PT_LOAD over the whole file, .text/.data/.symtab/.strtab.
 */
#define _GNU_SOURCE

#include "caps_fix.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_int.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkofeng/detectors/mutations/kofmutation.h"
#include <celllysis/trueline.h>
#include <genotype/image/impsearch.h>
#include <phenotype/diag_scan.h>

#define VB        0x400000u
#define TEXT_OFF  0x1000u
#define NSYM      16u

enum mode { M_NONE, M_LIB, M_WALK };

static enum mode mode;
static int first_open;                  /* the first row of the unpack call of the root has been seen */
static int open_lib_set;                /* what the feed's cut read there: spans, or none */
static unsigned open_lib_n;

/* How many separate runs of the library the object's map holds (what the span list's `n` was: the fixture's four functions do not touch). */
static unsigned lib_runs(const struct kgenome_regions *m)
{
	uint64_t off = 0, run = 0;
	unsigned n = 0;

	while (m) {
		const int lib = kgenome_regions_state(m, off, &run) == KGENOME_REG_STATICLIB;

		if (!run)
			break;
		n += (unsigned)lib;
		off += run;
	}
	return n;
}
static int root_lib_set;                /* what the root's pipeline left (read in the host's callback for the root): lib_ok, its spans */
static unsigned root_lib_n;
static unsigned seq, seq_imp, seq_walk; /* the order of the first import-set make and the first walk of the scan */
static kof_scanner *g_sc;

void __real_sx_open_step(struct kof_pipeline *p);
void __wrap_sx_open_step(struct kof_pipeline *p);
void __wrap_sx_open_step(struct kof_pipeline *p)
{
	if (!first_open && p->pdepth == 0) {
		first_open = 1;
		if (mode == M_LIB) {
			struct kof_scan_cut cut;
			const struct kof_mutation_set *keep = p->sc->mutation.set;

			/* the cut's library, alone: no block set, so the cut asks no functions (and no walk) */
			memset(&cut, 0, sizeof cut);
			p->sc->mutation.set = NULL;
			sx_feed_cut(p->sc, &p->ctx, p->sc->cur.present, &cut);
			p->sc->mutation.set = keep;
			open_lib_n = lib_runs(cut.lib);
			open_lib_set = open_lib_n != 0u;
		} else if (mode == M_WALK) {
			(void)oc_funcs(&p->ctx);
		}
	}
	__real_sx_open_step(p);
}

enum kgenome_status __real_kgenome_impsearch_make(const struct kgenome_impsearch_req *rq, struct kgenome_impsearch *out);
enum kgenome_status __wrap_kgenome_impsearch_make(const struct kgenome_impsearch_req *rq, struct kgenome_impsearch *out);
enum kgenome_status __wrap_kgenome_impsearch_make(const struct kgenome_impsearch_req *rq, struct kgenome_impsearch *out)
{
	if (!seq_imp)
		seq_imp = ++seq;
	return __real_kgenome_impsearch_make(rq, out);
}

struct kgenome_diag_walk *__real_kgenome_diag_walk_new(void);
struct kgenome_diag_walk *__wrap_kgenome_diag_walk_new(void);
struct kgenome_diag_walk *__wrap_kgenome_diag_walk_new(void)
{
	if (!seq_walk)
		seq_walk = ++seq;
	return __real_kgenome_diag_walk_new();
}

/* ---- the fixtures ---------------------------------------------------------------------------------------------------- */

struct sy { char name[24]; uint8_t info; uint16_t shndx; uint64_t value, size; };

static struct sy tab[NSYM];
static unsigned ntab;
static uint8_t img[1u << 16];

static void sym(const char *name, uint8_t info, uint16_t shndx, uint64_t value, uint64_t size)
{
	struct sy *s = &tab[ntab++];

	snprintf(s->name, sizeof s->name, "%s", name);
	s->info = info; s->shndx = shndx; s->value = value; s->size = size;
}

static void shdr(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr, uint64_t off, uint64_t size,
		 uint32_t link, uint64_t entsz)
{
	put32(p, 0, name); put32(p, 4, type);
	put64(p, 8, flags); put64(p, 16, addr); put64(p, 24, off);
	put64(p, 32, size); put32(p, 40, link); put32(p, 44, 0);
	put64(p, 48, 1); put64(p, 56, entsz);
}

/* tab[0..ntab) as .symtab over `text_len` bytes of nop and 0x40 of data (the shape of cap15_report.c's builder). */
static uint64_t build(unsigned text_len)
{
	static const char shstr[] = "\0.text\0.data\0.symtab\0.strtab\0.shstrtab\0";
	uint64_t data_off = TEXT_OFF + text_len, sym_off, str_off, shs_off, sh_off, len, strn = 1;
	unsigned i;
	uint8_t *p;

	sym_off = (data_off + 0x40u + 15u) & ~15ull;
	str_off = sym_off + (uint64_t)(ntab + 1u) * 24u;
	for (i = 0; i < ntab; i++)
		strn += strlen(tab[i].name) + 1u;
	shs_off = str_off + strn;
	sh_off = (shs_off + sizeof shstr + 7u) & ~7ull;
	len = sh_off + 6u * 64u;
	if (len > sizeof img)
		return 0;
	memset(img, 0, (size_t)len);
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + TEXT_OFF); put64(img, 32, 64); put64(img, 40, sh_off);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, 1);
	put16(img, 58, 64); put16(img, 60, 6); put16(img, 62, 5);
	p = img + 64;
	put32(p, 0, 1); put32(p, 4, 5);
	put64(p, 8, 0); put64(p, 16, VB); put64(p, 24, VB);
	put64(p, 32, len); put64(p, 40, len); put64(p, 48, 0x1000);
	memset(img + TEXT_OFF, 0x90, text_len);
	img[TEXT_OFF + text_len - 1u] = 0xc3;
	{
		uint64_t at = 1;

		for (i = 0; i < ntab; i++) {
			uint8_t *q = img + sym_off + (uint64_t)(i + 1u) * 24u;
			size_t l = strlen(tab[i].name) + 1u;

			put32(q, 0, (uint32_t)at);
			q[4] = tab[i].info;
			put16(q, 6, tab[i].shndx);
			put64(q, 8, tab[i].value);
			put64(q, 16, tab[i].size);
			memcpy(img + str_off + at, tab[i].name, l);
			at += l;
		}
	}
	memcpy(img + shs_off, shstr, sizeof shstr);
	p = img + sh_off;
	shdr(p + 64 * 0, 0, 0, 0, 0, 0, 0, 0, 0);
	shdr(p + 64 * 1, 1, 1, 6, VB + TEXT_OFF, TEXT_OFF, text_len, 0, 0);
	shdr(p + 64 * 2, 7, 1, 3, VB + data_off, data_off, 0x40, 0, 0);
	shdr(p + 64 * 3, 13, 2, 2, 0, sym_off, (uint64_t)(ntab + 1u) * 24u, 4, 24);
	shdr(p + 64 * 4, 21, 3, 0, 0, str_off, strn, 0, 0);
	shdr(p + 64 * 5, 29, 3, 0, 0, shs_off, sizeof shstr, 0, 0);
	return len;
}

/* A static program with `n` library functions (a library source file each, a reserved local FUNC) and an author global after each. */
static uint64_t lib_elf(unsigned n)
{
	unsigned i;
	char nm[24];

	ntab = 0;
	for (i = 0; i < n; i++) {
		snprintf(nm, sizeof nm, "libc-%05u.c", i);
		sym(nm, 4, 0xfff1u, 0, 0);
		snprintf(nm, sizeof nm, "__libfn_%05u", i);
		sym(nm, 2, 1, VB + TEXT_OFF + (uint64_t)i * 0x80u, 0x20);
	}
	for (i = 0; i < n; i++) {
		snprintf(nm, sizeof nm, "author_%05u", i);
		sym(nm, 0x12, 1, VB + TEXT_OFF + (uint64_t)i * 0x80u + 0x40u, 0x20);
	}
	return build(n * 0x80u + 0x100u);
}

/* ---- the scans ------------------------------------------------------------------------------------------------------- */

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct kof_scanner *sc = g_sc;

	(void)bytes; (void)len; (void)res; (void)user;
	if (name && !strstr(name, "//")) {      /* the root: its pipeline has just ended, sc->cur is still its own */
		root_lib_n = lib_runs(&sc->obj.regions);
		root_lib_set = root_lib_n != 0u;
	}
	return 0;
}

/* LIB: no detector runs (a detector of the test signatures asks a diagnose, which runs the walk and with it step 2, before the unpack call: that
 * would answer the feed's question before the feed asks it). The stop is asked between modules and after each opening row, so the first row
 * of the unpack call still runs and the CONTENTS row (not a chain row) still makes the spans the pipeline leaves. */
static int stop_lib(void *user)
{
	(void)user;
	return mode == M_LIB;
}

static void scan(enum mode m, uint64_t len)
{
	struct kof_scan_option opt;

	mode = m;
	first_open = 0;
	open_lib_set = 0; open_lib_n = 0; root_lib_set = 0; root_lib_n = 0;
	seq = seq_imp = seq_walk = 0;
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 64u << 20;
	opt.max_resident_bytes = 256u << 20;
	opt.max_object_bytes = 64u << 20;
	opt.should_stop = stop_lib;
	(void)kscan_bytes(g_sc, img, len, "step_order", &opt, on_object, NULL);
	mode = M_NONE;
}

int main(int argc, char **argv)
{
	kof_engine *eng;
	uint64_t a, b;

	printf("step_order\n");
	eng = keng_open(argc > 1 ? argv[1] : "build/test/databases-sigs");
	g_sc = eng ? kscan_new(eng) : NULL;
	if (!g_sc) {
		printf("  FAIL no engine\nFAIL\n");
		return 1;
	}

	/* LIB, the first object of a fresh scanner: a static program with four library functions */
	a = lib_elf(4);
	CK(a != 0);
	scan(M_LIB, a);
	printf("  lib   A (4 library functions): unpack call read %s %u, the pipeline left %u\n", open_lib_set ? "spans" : "none", open_lib_n,
	       root_lib_n);
	CK(root_lib_set && root_lib_n == 4u);                   /* the fixture is what it says */
	CK(open_lib_set == root_lib_set && open_lib_n == root_lib_n);   /* old: none (the spans were made at CONTENTS only) */

	/* LIB, the object after it: an ELF with no library at all */
	b = lib_elf(0);
	CK(b != 0);
	scan(M_LIB, b);
	printf("  lib   B (no library), after A: unpack call read %s %u, the pipeline left %u\n", open_lib_set ? "spans" : "none", open_lib_n,
	       root_lib_n);
	CK(root_lib_n == 0u);
	CK(open_lib_set == root_lib_set && open_lib_n == 0u);   /* old: A's spans, read as B's */

	/* WALK before step 2: the import set is made before the disasm */
	a = lib_elf(4);
	scan(M_WALK, a);
	printf("  walk  A: import set made at #%u, walk made at #%u\n", seq_imp, seq_walk);
	CK(seq_imp && seq_walk);
	CK(seq_imp < seq_walk);                                 /* old: the walk first */

	kscan_free(g_sc);
	keng_close(eng);
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
