/*
 * tables_once - an ELF's symbol records are PARSED ONCE per object (fix_pipe package 8, PIPE-5; owner 2026-12-06: "các bước lấy các bảng
 * gom lại 1 lần ở đây").
 *
 * Every parse of one record is a call of kgenome_elf_symbol_at from another unit of the lib or the engine; this test wraps it at link time
 * (UNIT_LIBS_tables_once in mk/tests.mk: --wrap) and counts the calls over ONE scan of a hand-built ELF that has both tables, then
 * divides by the records the two tables hold. HELD TO: exactly 1 (each record parsed once, by the one walker, kgenome_elf_tables_make).
 * Before the product the readers each parsed the table they read: the library spans twice over .symtab, the symbol block, the import
 * set, the embedded-object candidates (measured 2.0 to 4.95 per object on the corpora, fix_pipe/one/WHY.md).
 *
 * THE CAP BOUNDARY, the second image: a .dynsym of 2049 records (one past KGENOME_ELF_DYNSYM_CAP). Held to: .symtab once and exactly
 * 2048 records of .dynsym - the cap is applied once, in the walker, and no reader parses past it or again.
 *
 * WHY THE OLD TESTS MISSED IT: parse_once counted the LOCATOR (kgenome_elf_symtab_of) and printed it as "named, not held" (class c: no
 * assertion), and no test counted the record reader (class a).
 *
 * Fixtures are bytes built here (no sample): ELF64 x86-64 ET_EXEC, one R-X PT_LOAD over the whole file, a PT_INTERP (a dynamic program, so
 * the import set reads .dynsym), .symtab and .dynsym sharing one string table.
 */
#include "caps_fix.h"
#include "caps_e2e.h"
#include <genotype/image/elf_image.h>
#include "../info_itab.h"

static unsigned long long n_rec;

int __real_kgenome_elf_symbol_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t i, struct kgenome_elf_symbol *s);
int __wrap_kgenome_elf_symbol_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t i, struct kgenome_elf_symbol *s);
int __wrap_kgenome_elf_symbol_at(kof_buf f, const struct kgenome_elf_symtab *t, uint64_t i, struct kgenome_elf_symbol *s)
{
	n_rec++;
	return __real_kgenome_elf_symbol_at(f, t, i, s);
}

#define VB        0x400000u
#define TEXT_OFF  0x1000u
#define TEXT_LEN  0x400u
#define DATA_LEN  0x100u
#define NMAX      2100u

struct sy { char name[16]; uint8_t info; uint16_t shndx; uint64_t value, size; };
struct tab { struct sy v[NMAX]; unsigned n; };

static struct tab full, dyn;
static uint8_t img[1u << 20];

static void add(struct tab *t, const char *name, uint8_t info, uint16_t shndx, uint64_t value, uint64_t size)
{
	struct sy *s = &t->v[t->n++];

	snprintf(s->name, sizeof s->name, "%s", name);
	s->info = info; s->shndx = shndx; s->value = value; s->size = size;
}

static void shdr(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr, uint64_t off, uint64_t size, uint32_t link, uint64_t entsz)
{
	put32(p, 0, name); put32(p, 4, type);
	put64(p, 8, flags); put64(p, 16, addr); put64(p, 24, off);
	put64(p, 32, size); put32(p, 40, link); put32(p, 44, 0);
	put64(p, 48, 1); put64(p, 56, entsz);
}

/* the records of `t` (after the null one) at `at`, their names appended to the string table at `str` from `*strn` on */
static void put_tab(const struct tab *t, uint64_t at, uint64_t str, uint64_t *strn)
{
	unsigned i;

	for (i = 0; i < t->n; i++) {
		uint8_t *q = img + at + (uint64_t)(i + 1u) * 24u;
		size_t l = strlen(t->v[i].name) + 1u;

		put32(q, 0, (uint32_t)*strn);
		q[4] = t->v[i].info;
		put16(q, 6, t->v[i].shndx);
		put64(q, 8, t->v[i].value);
		put64(q, 16, t->v[i].size);
		memcpy(img + str + *strn, t->v[i].name, l);
		*strn += l;
	}
}

/* sections: null, .text, .data, .symtab, .dynsym, .strtab, .shstrtab */
static uint64_t build(void)
{
	static const char shstr[] = "\0.text\0.data\0.symtab\0.dynsym\0.strtab\0.shstrtab\0";
	static const char ld[] = "/lib64/ld-linux-x86-64.so.2";
	const uint64_t data_off = TEXT_OFF + TEXT_LEN;
	uint64_t sym_off, dyn_off, str_off, shs_off, ld_off, sh_off, len, strn = 1;
	uint8_t *p;

	sym_off = (data_off + DATA_LEN + 15u) & ~15ull;
	dyn_off = sym_off + (uint64_t)(full.n + 1u) * 24u;
	str_off = dyn_off + (uint64_t)(dyn.n + 1u) * 24u;
	memset(img, 0, sizeof img);
	put_tab(&full, sym_off, str_off, &strn);
	put_tab(&dyn, dyn_off, str_off, &strn);
	shs_off = str_off + strn;
	ld_off = shs_off + sizeof shstr;
	sh_off = (ld_off + sizeof ld + 7u) & ~7ull;
	len = sh_off + 7u * 64u;
	if (len > sizeof img)
		return 0;
	memcpy(img, "\177ELF\2\1\1", 7);
	put16(img, 16, 2); put16(img, 18, 62); put32(img, 20, 1);
	put64(img, 24, VB + TEXT_OFF); put64(img, 32, 64); put64(img, 40, sh_off);
	put16(img, 52, 64); put16(img, 54, 56); put16(img, 56, 2);
	put16(img, 58, 64); put16(img, 60, 7); put16(img, 62, 6);
	p = img + 64;                           /* PT_LOAD R-X over the whole file */
	put32(p, 0, 1); put32(p, 4, 5);
	put64(p, 8, 0); put64(p, 16, VB); put64(p, 24, VB);
	put64(p, 32, len); put64(p, 40, len); put64(p, 48, 0x1000);
	p = img + 64 + 56;                      /* PT_INTERP: a dynamic program */
	put32(p, 0, 3); put32(p, 4, 4);
	put64(p, 8, ld_off); put64(p, 16, VB + ld_off); put64(p, 24, VB + ld_off);
	put64(p, 32, sizeof ld); put64(p, 40, sizeof ld); put64(p, 48, 1);
	memset(img + TEXT_OFF, 0x90, TEXT_LEN);
	img[TEXT_OFF + TEXT_LEN - 1u] = 0xc3;
	memcpy(img + shs_off, shstr, sizeof shstr);
	memcpy(img + ld_off, ld, sizeof ld);
	p = img + sh_off;
	shdr(p + 64 * 0, 0, 0, 0, 0, 0, 0, 0, 0);
	shdr(p + 64 * 1, 1, 1, 6, VB + TEXT_OFF, TEXT_OFF, TEXT_LEN, 0, 0);
	shdr(p + 64 * 2, 7, 1, 3, VB + data_off, data_off, DATA_LEN, 0, 0);
	shdr(p + 64 * 3, 13, 2, 0, 0, sym_off, (uint64_t)(full.n + 1u) * 24u, 5, 24);
	shdr(p + 64 * 4, 21, 11, 2, 0, dyn_off, (uint64_t)(dyn.n + 1u) * 24u, 5, 24);
	shdr(p + 64 * 5, 29, 3, 0, 0, str_off, strn, 0, 0);
	shdr(p + 64 * 6, 37, 3, 0, 0, shs_off, sizeof shstr, 0, 0);
	return len;
}

/* the ordinary program: a source file's local symbols, its globals, a sized variable, two imports and one export */
static void program(unsigned n_dyn_extra)
{
	unsigned i;

	memset(&full, 0, sizeof full);
	memset(&dyn, 0, sizeof dyn);
	add(&full, "crt1.c", 0x04, 0xfff1, 0, 0);                       /* STT_FILE, SHN_ABS */
	add(&full, "_start", 0x12, 1, VB + TEXT_OFF, 0x20);
	add(&full, "prog.c", 0x04, 0xfff1, 0, 0);
	add(&full, "helper", 0x02, 1, VB + TEXT_OFF + 0x40, 0x40);      /* local FUNC */
	add(&full, "table", 0x01, 2, VB + TEXT_OFF + TEXT_LEN, 0x40);   /* local OBJECT, sized */
	add(&full, "main", 0x12, 1, VB + TEXT_OFF + 0x100, 0x80);
	add(&full, "puts", 0x12, 0, 0, 0);
	add(&dyn, "puts", 0x12, 0, 0, 0);
	add(&dyn, "malloc", 0x12, 0, 0, 0);
	add(&dyn, "api_fn", 0x12, 1, VB + TEXT_OFF + 0x200, 0x40);
	for (i = 0; i < n_dyn_extra; i++) {
		char nm[16];

		snprintf(nm, sizeof nm, "f%u", i);
		add(&dyn, nm, 0x12, 0, 0, 0);
	}
}

static unsigned long long scan_count(uint64_t len)
{
	struct e2e r;

	n_rec = 0;
	CK(e2e_scan(img, len, &r));
	return n_rec;
}

/*
 * THE BEST TABLE, by an independent oracle: the walker's choice (kgenome_elf_tables_of BEST) is the one the locator makes
 * (kgenome_elf_symtab_of BEST): .symtab with its strings, else .dynsym, else a nameless .symtab. Three shapes of the same image: both tables
 * named (.symtab), .symtab's string link broken (.dynsym), .symtab nameless and no .dynsym (.symtab).
 */
static void best_shape(const char *what, uint64_t len, unsigned want_origin)
{
	struct kgenome_elf_info ei;
	struct kgenome_obj o;
	struct kgenome_elf_tables t;
	struct kgenome_elf_symtab loc;
	const struct kgenome_elf_symrecs *r;
	kof_buf f = kof_buf_make(img, len);

	memset(&ei, 0, sizeof ei);
	memset(&o, 0, sizeof o);
	CK(kgenome_elf_image_parse(f, itab_elf(&ei), &o) && ei.valid);
	CK(kgenome_elf_tables_make(&(const struct kgenome_elf_tables_req){ .file = f, .elf = &ei }, &t) == KGENOME_OK);
	r = kgenome_elf_tables_of(&t, KGENOME_ELF_SYMTAB_BEST);
	CK(kgenome_elf_symtab_of(f, &ei, KGENOME_ELF_SYMTAB_BEST, &loc) && loc.origin == want_origin);
	CK(r && r->loc.origin == want_origin && r->loc.off == loc.off && r->loc.str == loc.str && r->nv == loc.n);
	printf("tables_once: best table, %s: origin %u (want %u)\n", what, r ? r->loc.origin : 0u, want_origin);
	kgenome_elf_tables_free(&t, NULL);
}

int main(void)
{
	uint64_t len;
	unsigned long long got, want;

	if (!e2e_open(NULL)) {
		fprintf(stderr, "tables_once: no database (build/test/databases-sigs)\n");
		return 2;
	}
	/* ONE PARSE PER RECORD: both tables, the null records included (the walker reads the table whole) */
	program(0);
	len = build();
	CK(len != 0);
	want = (unsigned long long)(full.n + 1u) + (dyn.n + 1u);
	got = scan_count(len);
	printf("tables_once: ordinary ELF: %llu record parses for %llu records (%.2f per record)\n", got, want, want ? (double)got / (double)want : 0.0);
	CK(got == want);

	/* THE CAP, ONCE: a .dynsym one record past 2048 is parsed to the cap by the walker and by nobody else */
	program(2049u - 4u);            /* 3 named + 2045 extra + the null = 2049 records */
	len = build();
	CK(len != 0 && dyn.n + 1u == 2049u);
	want = (unsigned long long)(full.n + 1u) + 2048u;
	got = scan_count(len);
	printf("tables_once: .dynsym past the cap: %llu record parses, held to %llu (.symtab %u + the cap 2048)\n", got, want, full.n + 1u);
	CK(got == want);

	/* the best table, three shapes (section 3 is .symtab, 4 .dynsym: sh_link at +40, sh_type at +4) */
	program(0);
	len = build();
	best_shape("both named", len, 1u);
	{
		const uint64_t sh = (uint64_t)img[40] | (uint64_t)img[41] << 8 | (uint64_t)img[42] << 16 | (uint64_t)img[43] << 24;

		put32(img + sh + 3u * 64u, 40, 0);              /* .symtab loses its string link */
		best_shape(".symtab nameless", len, 2u);
		put32(img + sh + 4u * 64u, 4, 1);               /* and .dynsym becomes PROGBITS: no .dynsym */
		best_shape(".symtab nameless, no .dynsym", len, 1u);
	}
	if (fails) {
		printf("tables_once: %d FAIL\n", fails);
		return 1;
	}
	printf("tables_once: OK\n");
	return 0;
}
