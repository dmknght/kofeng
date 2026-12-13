/*
 * cap15_report - the two temporary 2048 bounds of fix_pipe CAP15 (owner 2026-12-06) and the trueline lists, each read just INSIDE
 * and just OUTSIDE its bound, and each hit REPORTED (rule 4: a cap bounds cost, it never deletes evidence silently).
 *
 * WHAT THIS CATCHES:
 *
 *   PIPE-37  fill_gaps (trueline.c) closed a gap between two library spans when the author extents that guard it had overflowed
 *            (more than KGENOME_TRUE_MAX_SPANS_ALL), so an author function in the gap was cut as library. Old: the victim's bytes
 *            are touched by the library cut. New: they are not, and the object is reported LIMIT.
 *   PIPE-38  the symbol tier's span list (2048) and the marker tier's (16) dropped spans with no word. Old: the object scans
 *            clean of any limit. New: KOF_BROKEN_LIMIT (scan_routine_elf elf_lib_facts, oc_scan_limit).
 *   DYNSYM   KGENOME_ELF_DYNSYM_CAP (elf_image.h): a walk over the whole .dynsym reads 2048 records and says so - the symbol
 *            block (kof_elf_syms: KOF_SYM_TRUNC_SOURCE), the import set (kgenome_impsearch_make: TRUNCATED, PARTIAL), the
 *            function seeds (kgenome_fntab_symtab: P_CAP), the embedded-object candidates (kgenome_image_embed_starts: TRUNCATED),
 *            and the engine reports the object LIMIT. 2048 records (the null one and 2047) are whole; 2049 are cut.
 *
 * WHY THE OLD TESTS MISSED IT: caps_syms ran the 2100-span list (class b: a boundary input) but recorded the loss as a known miss
 * and checked no report (class c); no test had more than 2048 author extents, so fill_gaps' early return was never needed (class a);
 * no test built a .dynsym past 2048 records (class a).
 *
 * The fixtures are bytes built here (no sample): ELF64 x86-64, one R-X PT_LOAD over the whole file.
 */

#include "caps_fix.h"
#include "caps_e2e.h"
#include "../../libkofeng/kofcore/kofmod/kofsym.h"
#include "../../libkofeng/analyzers/parsers/binaries/funcs.h"
#include "../../libkofeng/analyzers/parsers/binaries/elf/elf_parse.h"
#include "../../libkofeng/kofcore/kofmod/elf.h"
#include <celllysis/trueline.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/impsearch.h>
#include <genotype/image/fntab.h>
#include <genotype/image/image_embed.h>
#include <genotype/image/funcs.h>
#include <phenotype/diag_scan.h>
#include "../info_itab.h"
#include "../tabs_hold.h"
#include "../regions_lib.h"

#define VB        0x400000u
#define TEXT_OFF  0x1000u
#define NSYM_MAX  6400u
/* KGENOME_ELF_DYNSYM_CAP (elf_image.h), spelled as a number so the test also builds against the tree before it (the red run) */
#define DYNSYM_CAP 2048u

struct sy { char name[24]; uint8_t info; uint16_t shndx; uint64_t value, size; };

static struct sy tab[NSYM_MAX];
static unsigned ntab;
static uint8_t img[1u << 22];
static uint64_t g_data_off, g_data_len;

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

/*
 * The ELF of tab[0..ntab): .text (`text_len` bytes of nop), .data (`data_len` zero bytes), the symbol table as `symtype`
 * (2 .symtab, 11 .dynsym), its strings, the section names. `interp`: a PT_INTERP too (a dynamic program: the import set reads it).
 */
static uint64_t build(unsigned text_len, unsigned data_len, uint32_t symtype, int interp)
{
	static const char shstr[] = "\0.text\0.data\0.symtab\0.strtab\0.shstrtab\0.interp\0";
	static const char ld[] = "/lib64/ld-linux-x86-64.so.2";
	uint64_t data_off = TEXT_OFF + text_len, sym_off, str_off, shs_off, ld_off, sh_off, len, strn = 1;
	unsigned i, nph = interp ? 2u : 1u;
	uint8_t *p;

	sym_off = (data_off + data_len + 15u) & ~15ull;
	str_off = sym_off + (uint64_t)(ntab + 1u) * 24u;
	for (i = 0; i < ntab; i++)
		strn += strlen(tab[i].name) + 1u;
	shs_off = str_off + strn;
	ld_off = shs_off + sizeof shstr;
	sh_off = (ld_off + sizeof ld + 7u) & ~7ull;
	len = sh_off + 6u * 64u;
	if (len > sizeof img)
		return 0;
	memset(img, 0, (size_t)len);
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + TEXT_OFF); put64(img, 32, 64); put64(img, 40, sh_off);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, (uint16_t)nph);
	put16(img, 58, 64); put16(img, 60, 6); put16(img, 62, 5);
	p = img + 64;                           /* PT_LOAD R-X over the whole file */
	put32(p, 0, 1); put32(p, 4, 5);
	put64(p, 8, 0); put64(p, 16, VB); put64(p, 24, VB);
	put64(p, 32, len); put64(p, 40, len); put64(p, 48, 0x1000);
	if (interp) {
		p = img + 64 + 56;
		put32(p, 0, 3); put32(p, 4, 4);
		put64(p, 8, ld_off); put64(p, 16, VB + ld_off); put64(p, 24, VB + ld_off);
		put64(p, 32, sizeof ld); put64(p, 40, sizeof ld); put64(p, 48, 1);
	}
	memset(img + TEXT_OFF, 0x90, text_len);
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
	memcpy(img + ld_off, ld, sizeof ld);
	p = img + sh_off;
	shdr(p + 64 * 0, 0, 0, 0, 0, 0, 0, 0, 0);
	shdr(p + 64 * 1, 1, 1, 6, VB + TEXT_OFF, TEXT_OFF, text_len, 0, 0);
	shdr(p + 64 * 2, 7, 1, 3, VB + data_off, data_off, data_len, 0, 0);
	shdr(p + 64 * 3, 13, symtype, 2, 0, sym_off, (uint64_t)(ntab + 1u) * 24u, 4, 24);
	shdr(p + 64 * 4, 21, 3, 0, 0, str_off, strn, 0, 0);
	shdr(p + 64 * 5, 29, 3, 0, 0, shs_off, sizeof shstr, 0, 0);
	g_data_off = data_off;
	g_data_len = data_len;
	return len;
}

static struct kgenome_elf_info ei;
static struct kof_obj_ctx ctx;

static int parse(uint64_t len)
{
	memset(&ctx, 0, sizeof ctx);
	memset(&ei, 0, sizeof ei); itab_elf(&ei);
	return len && kof_elf_parse(kof_buf_make(img, len), &ei, &ctx) && ei.valid;
}

/* The verdict of the engine on the top object: was it reported LIMIT. */
static int scanned_limit(uint64_t len)
{
	struct e2e r;

	if (!e2e_scan(img, len, &r) || !r.n)
		return -1;
	return r.o[0].broken == KOF_BROKEN_LIMIT;
}

static struct kgenome_true_all lib;

/* ---- PIPE-37: a gap with an author symbol the overflowed `mine` dropped --------------------------------------------- */

/* Two library groups (STT_FILE + a reserved local FUNC) at text 0x000 and 0x100, `n_auth` author GLOBAL functions at 0x1000 + i*0x20
 * (none in the gap), then the author function `victim` at 0x80 - inside the gap - as the LAST symbol. */
static uint64_t gap_object(unsigned n_auth, int victim)
{
	unsigned i;
	char nm[24];

	ntab = 0;
	sym("liba-gap.c", 4, 0xfff1u, 0, 0);
	sym("__lib_gap_a", 2, 1, VB + TEXT_OFF + 0x000u, 0x20);
	sym("libb-gap.c", 4, 0xfff1u, 0, 0);
	sym("__lib_gap_b", 2, 1, VB + TEXT_OFF + 0x100u, 0x20);
	for (i = 0; i < n_auth; i++) {
		snprintf(nm, sizeof nm, "author_%05u", i);
		sym(nm, 0x12, 1, VB + TEXT_OFF + 0x1000u + (uint64_t)i * 0x20u, 0x10);
	}
	if (victim)
		sym("victim", 0x12, 1, VB + TEXT_OFF + 0x80u, 0x10);
	return build(0x1000u + (n_auth + 1u) * 0x20u, 0x40, 2, 0);
}

static void pipe37(void)
{
	static const unsigned n[] = { 0, 0, 100, 2046, 2047, 2100 };
	unsigned k;

	/* k == 0: no victim (the control: nothing guards the gap); then the victim after n author extents */
	for (k = 0; k < sizeof n / sizeof n[0]; k++) {
		uint64_t len = gap_object(n[k], k != 0);
		int touched, lim;

		CK(parse(len));
		kgenome_true_find_all(kof_buf_make(img, len), &ei, tabs_hold(&ei, img, len), &lib);
		touched = t_true_touches(&lib, TEXT_OFF + 0x80u, 0x10);
		lim = scanned_limit(len);
		printf("  pipe37: %u author extents%s -> gap byte cut as library %d, object LIMIT %d\n", n[k], k ? " + victim" : "", touched, lim);
		/* the two library functions are convicted whatever happens to the gap */
		CK(t_true_touches(&lib, TEXT_OFF + 0x000u, 0x20) && t_true_touches(&lib, TEXT_OFF + 0x100u, 0x20));
		/* no author symbol at all: the gap is clean and IS closed (fill_gaps still works below its bound) */
		if (!k)
			CK(touched && lim == 0);
		/* `mine` holds every author extent and the victim (n + 1 <= 2048): the gap is refused, nothing to report */
		if (k && n[k] + 1u <= KGENOME_TRUE_MAX_SPANS_ALL)
			CK(!touched && lim == 0);
		/* `mine` past its bound: the gap must not be closed over the dropped victim, and the object says the cut is not whole */
		if (k && n[k] + 1u > KGENOME_TRUE_MAX_SPANS_ALL)
			CK(!touched && lim == 1);
#ifdef KGENOME_ELF_DYNSYM_CAP   /* the field exists from CAP15 on */
		CK(lib.truncated == (k && n[k] + 1u > KGENOME_TRUE_MAX_SPANS_ALL));
#endif
	}
}

/* ---- PIPE-38: the symbol tier's list and the marker tier's list fill ---------------------------------------------- */

/* `n` library groups, each a reserved local FUNC at text i*0x80, and an author GLOBAL after each so no gap closes. */
static uint64_t lib_object(unsigned n)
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
	for (i = 0; i < n && i < 2048u; i++) {      /* globals after the locals, as ELF lays them out; <= 2048 keeps `mine` whole */
		snprintf(nm, sizeof nm, "author_%05u", i);
		sym(nm, 0x12, 1, VB + TEXT_OFF + (uint64_t)i * 0x80u + 0x40u, 0x20);
	}
	return build(n * 0x80u + 0x100u, 0x40, 2, 0);
}

static void pipe38_symbols(void)
{
	static const unsigned n[] = { 2000, 2048, 2049, 2100 };
	unsigned k;

	for (k = 0; k < sizeof n / sizeof n[0]; k++) {
		uint64_t len = lib_object(n[k]);
		int lim;

		CK(parse(len));
		kgenome_true_find_all(kof_buf_make(img, len), &ei, tabs_hold(&ei, img, len), &lib);
		lim = scanned_limit(len);
		printf("  pipe38: %u library functions -> %u spans, object LIMIT %d\n", n[k], (unsigned)lib.n, lim);
		CK(lib.n <= KGENOME_TRUE_MAX_SPANS_ALL);
		if (n[k] <= KGENOME_TRUE_MAX_SPANS_ALL)
			CK(lib.n == n[k] && lim == 0);          /* whole: every function convicted, nothing to report */
		else
			CK(lim == 1);                           /* past the list: reported */
#ifdef KGENOME_ELF_DYNSYM_CAP
		CK(lib.truncated == (n[k] > KGENOME_TRUE_MAX_SPANS_ALL));
#endif
	}
}

/* `runs` clusters of three "Permission denied", 128 KB apart, one segment, no section table. */
static uint64_t marker_object(unsigned runs)
{
	static const char m[] = "Permission denied";
	unsigned r, k;
	uint64_t seg = 0x1000u + (uint64_t)runs * 0x20000u;

	if (seg + 128u > sizeof img)
		return 0;
	memset(img, 0, (size_t)seg + 128u);
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + 0x1000u); put64(img, 32, 64);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, 1);
	put32(img, 64, 1); put32(img, 68, 5);
	put64(img, 72, 0); put64(img, 80, VB); put64(img, 88, VB);
	put64(img, 96, seg); put64(img, 104, seg); put64(img, 112, 0x1000);
	for (r = 0; r < runs; r++)
		for (k = 0; k < 3u; k++)
			memcpy(img + 0x1000u + (uint64_t)r * 0x20000u + k * 40u, m, sizeof m - 1u);
	return seg;
}

static void pipe38_markers(void)
{
	static const unsigned runs[] = { 16, 17, 30 };
	unsigned k;

	for (k = 0; k < sizeof runs / sizeof runs[0]; k++) {
		uint64_t len = marker_object(runs[k]);
		int lim;

		CK(parse(len));
		kgenome_true_find_all(kof_buf_make(img, len), &ei, tabs_hold(&ei, img, len), &lib);
		lim = scanned_limit(len);
		printf("  pipe38: %u marker runs -> %u spans, object LIMIT %d\n", runs[k], (unsigned)lib.n, lim);
		/* The engine reports this 2 MB object LIMIT for another bound already at 16 runs (measured on the tree before the fix), so the
		 * report of THIS list is read from the library cut itself; the field exists from CAP15 on (the red run builds without it). */
		if (runs[k] <= KGENOME_TRUE_MAX_SPANS)
			CK(lib.n == runs[k]);
		else
			CK(lib.n == KGENOME_TRUE_MAX_SPANS);
#ifdef KGENOME_ELF_DYNSYM_CAP
		CK(lib.truncated == (runs[k] > KGENOME_TRUE_MAX_SPANS));
#endif
	}
}

/* ---- the .dynsym cap ----------------------------------------------------------------------------------------------- */

/* `n` records after the null one: undefined GLOBAL FUNC imports `imp_i` (i even) and defined GLOBAL FUNC exports `exp_i` in .text
 * (i odd), and a sized OBJECT `obj_i` in .data every fourth; the last record is the import `late_import`. .dynsym, no .symtab. */
static unsigned n_imp, n_exp, n_obj;
static unsigned c_imp, c_exp, c_obj;            /* ... of them, in the first DYNSYM_CAP records (the null one and 2047) */

static uint64_t dyn_object(unsigned n, int interp)
{
	unsigned i;
	char nm[24];

	ntab = 0;
	n_imp = n_exp = n_obj = c_imp = c_exp = c_obj = 0;
	for (i = 0; i + 1u < n; i++) {
		const unsigned in = i + 1u < DYNSYM_CAP;        /* record i + 1 is read under the cap */

		if (i % 4u == 3u) {
			snprintf(nm, sizeof nm, "obj_%05u", i);
			sym(nm, 0x11, 2, VB + TEXT_OFF + 0x8000u + (uint64_t)(i / 4u) * 16u, 8);
			n_obj++; c_obj += in;
		} else if (i & 1u) {
			snprintf(nm, sizeof nm, "exp_%05u", i);
			sym(nm, 0x12, 1, VB + TEXT_OFF + (uint64_t)i * 0x10u, 0x10);
			n_exp++; c_exp += in;
		} else {
			snprintf(nm, sizeof nm, "imp_%05u", i);
			sym(nm, 0x12, 0, 0, 0);
			n_imp++; c_imp += in;
		}
	}
	sym("late_import", 0x12, 0, 0, 0);
	n_imp++; c_imp += n < DYNSYM_CAP;
	return build(0x8000u, (n / 4u + 1u) * 16u, 11, interp);
}

static int emit_cnt(void *u, uint64_t off)
{
	(void)off;
	(*(uint64_t *)u)++;
	return 1;
}

static void dynsym(void)
{
	/* records after the null one: 2047 (2048 in the table: whole), 2048 (2049: cut), 4000 */
	static const unsigned n[] = { 2047, 2048, 4000 };
	unsigned k;

	for (k = 0; k < sizeof n / sizeof n[0]; k++) {
		const int cut = n[k] + 1u > DYNSYM_CAP;
		uint64_t len = dyn_object(n[k], 1);
		kof_buf f = kof_buf_make(img, len);
		struct kgenome_elf_symtab t;
		uint8_t *blk = NULL;
		uint32_t bcap = 0, bn, passes = 0;
		struct kgenome_impsearch S;
		struct kgenome_impsearch_req rq;
		enum kgenome_status ist;
		struct kgenome_fntab_list fl;
		struct kgenome_obj gobj;
		struct kgenome_elf_info gi;
		struct kgenome_embed_span sp;
		struct kgenome_embed_req er;
		struct kgenome_embed_res es;
		uint64_t emitted = 0;
		int lim;

		CK(parse(len));
		CK(kgenome_elf_symtab_of(f, &ei, KGENOME_ELF_SYMTAB_BEST, &t) && t.origin == 2u && t.n == n[k] + 1u);

		/* the symbol block: the records the walk read, and SOURCE when the cap cut it */
		bn = kof_syms_build_grow(&(const struct kof_syms_req){ .format = KOF_FMT_ELF, .data = img, .data_n = len, .info = &ei, .elf_tables = tabs_hold(&ei, img, len) }, &blk, &bcap, &passes);
		printf("  dynsym %u records: block %u records, truncated %d\n", n[k] + 1u, kof_sym_count(blk, bn),
		       kof_sym_truncated(blk, bn));
		if (cut)
			CK(kof_sym_count(blk, bn) <= DYNSYM_CAP && bn > KOF_SYM_H_TRUNC &&
			   (blk[KOF_SYM_H_TRUNC] & KOF_SYM_TRUNC_SOURCE) && passes == 1u);
		else
			CK(kof_sym_count(blk, bn) >= n[k] && !kof_sym_truncated(blk, bn));
		free(blk);

		/* the import set: every import before the cap, PARTIAL and TRUNCATED past it */
		memset(&rq, 0, sizeof rq);
		rq.file = f;
		rq.elf = &ei;
		rq.tables = tabs_hold(&ei, img, len);
		ist = kgenome_impsearch_make(&rq, &S);
		printf("  dynsym %u records: import set %u names (of %u), status %d, state %d\n", n[k] + 1u, S.n, n_imp, (int)ist,
		       (int)S.state);
		if (cut)
			CK(ist == KGENOME_TRUNCATED && S.state == KGENOME_IMPSEARCH_PARTIAL && S.n == c_imp && S.n < n_imp && S.v);
		else
			CK(ist == KGENOME_OK && S.state == KGENOME_IMPSEARCH_COMPLETE && S.n == n_imp);
		kgenome_impsearch_free(&S, NULL);

		/* the function seeds of .dynsym: the exports before the cap, P_CAP past it */
		memset(&fl, 0, sizeof fl);
		kgenome_fntab_symtab(f, &ei, tabs_hold(&ei, img, len), 1, &fl);
		printf("  dynsym %u records: %u exported functions (of %u), P_CAP %d\n", n[k] + 1u, fl.n, n_exp,
		       (fl.partial & KGENOME_FNTAB_P_CAP) != 0);
		if (cut)
			CK((fl.partial & KGENOME_FNTAB_P_CAP) && fl.n == c_exp);
		else
			CK(!(fl.partial & KGENOME_FNTAB_P_CAP) && fl.n == n_exp);
		kgenome_fntab_list_free(&fl);

		/* the embedded-object candidates from OBJECT symbols: TRUNCATED past the cap */
		memset(&gi, 0, sizeof gi); itab_elf(&gi);
		memset(&gobj, 0, sizeof gobj);
		CK(kgenome_elf_image_parse(f, itab_elf(&gi), &gobj) && gi.valid);
		tabs_hold_obj(&gobj, img, len);
		sp.off = g_data_off;
		sp.len = g_data_len;
		memset(&er, 0, sizeof er);
		er.obj = &gobj;
		er.file = f;
		er.data = &sp;
		er.n_data = 1;
		er.flags = KGENOME_EMBED_SYMBOLS;
		er.emit = emit_cnt;
		er.user = &emitted;
		kgenome_image_embed_starts(&er, &es);
		printf("  dynsym %u records: %llu embed candidates (of %u), status %d\n", n[k] + 1u, (unsigned long long)emitted, n_obj,
		       (int)es.status);
		if (cut)
			CK(es.status == KGENOME_TRUNCATED && emitted == c_obj);
		else
			CK(es.status == KGENOME_OK && emitted == n_obj);

		/* the function table: the walk's .dynsym seeds stop at the cap and the table says a bound of cost cut it (OVER_BUDGET) */
		{
			struct kgenome_func_set fs;

			memset(&fs, 0, sizeof fs);
			kgenome_diag_funcs_of(&gobj, img, len, &fs);
			printf("  dynsym %u records: function table %u entries, state %d\n", n[k] + 1u, fs.n, (int)fs.state);
			CK((fs.state == KGENOME_FNTAB_OVER_BUDGET) == cut);
			kgenome_funcs_free(&fs);
		}

		/* the engine reports the cut object (the import set is made for every dynamic ELF at FACTS) */
		lim = scanned_limit(len);
		printf("  dynsym %u records: object LIMIT %d\n", n[k] + 1u, lim);
		CK(lim == cut);
	}
	/* .symtab is not capped: the same 4000 records as .symtab are read whole */
	{
		uint64_t len;
		struct kgenome_elf_symtab t;
		uint8_t *blk = NULL;
		uint32_t bcap = 0, bn, passes = 0;

		(void)dyn_object(4000, 0);
		len = build(0x8000u, (4000u / 4u + 1u) * 16u, 2, 0);
		CK(parse(len));
		CK(kgenome_elf_symtab_of(kof_buf_make(img, len), &ei, KGENOME_ELF_SYMTAB_BEST, &t) && t.origin == 1u);
		bn = kof_syms_build_grow(&(const struct kof_syms_req){ .format = KOF_FMT_ELF, .data = img, .data_n = len, .info = &ei, .elf_tables = tabs_hold(&ei, img, len) }, &blk, &bcap, &passes);
		CK(kof_sym_count(blk, bn) >= 4000u && !kof_sym_truncated(blk, bn));
		free(blk);
	}
}

int main(void)
{
	if (!e2e_open(NULL)) {
		printf("cap15_report: no test database (make test-sigs)\n");
		return 1;
	}
	pipe37();
	pipe38_symbols();
	pipe38_markers();
	dynsym();
	printf("cap15 report: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
