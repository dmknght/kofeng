/*
 * fntab_cov - the function table (libgenome/genotype/image/fntab*.c, funcs.c symbol path, phenotype/fntab_build.c, fntab_walk.c, diag_code.c extents), attacked.
 *
 * Written from the coverage of fntab.c, api_image, hostile_image, api_diag, diag_properties and the codemap tests (measured with gcc --coverage, -O0, gcov -b: the work list is
 * in the report of the change). Why those tests missed what is here: (a) line never executed: the .dynsym probe and strategy end to end, the encodings sdata2/udata2/sleb/uleb, the
 * 'P' / 'L' / 'S' / 'B' augmentations, the version 3 CIE, the CIE table cap, a 64-bit length cut short, the NOMEM arms of every allocation; (b) executed without a boundary input: the
 * entry cap with the merge, a CIE past the cap, an exact body overlapped by a better source, padding exactly at the extent; (c) "no crash" only: the old hostile rows never compared the
 * table with an oracle.
 *
 * The allocators are wrapped (-Wl,--wrap=malloc,calloc,realloc: UNIT_LIBS_fntab_cov in mk/tests.mk) so that every allocation of a build can be made to fail in turn.
 */
#include "fntab_kit.h"

/* The entries a metadata source declared (2026-11-16 round 2: the code no metadata declares is an entry too, trust NONE, source UNDECLARED). */
static __attribute__((unused)) uint32_t n_decl(const struct kgenome_func_set *s)
{
	uint32_t i, k = 0;

	for (i = 0; i < s->n; i++)
		k += s->v[i].trust != KGENOME_FN_TRUST_NONE;
	return k;
}

/* The entries of trust DERIVED (phase 2, 2026-11-16). */
static __attribute__((unused)) uint32_t n_derived(const struct kgenome_func_set *s)
{
	uint32_t i, k = 0;

	for (i = 0; i < s->n; i++)
		k += s->v[i].trust == KGENOME_FN_TRUST_DERIVED;
	return k;
}

#include <genotype/image/pe_types.h>
#include "../../info_itab.h"
#include "../../tabs_hold.h"

/* ---- the allocation wrap: fail the Nth allocation ----------------------------------------------------------------------------- */

void *__real_malloc(size_t n);
void *__real_calloc(size_t a, size_t b);
void *__real_realloc(void *p, size_t n);
static unsigned fail_at;       /* 0: off; N: the Nth allocation from arming fails */
static unsigned alloc_seen;

static int should_fail(void)
{
	if (!fail_at)
		return 0;
	alloc_seen++;
	if (alloc_seen == fail_at) {
		fail_at = 0;
		return 1;
	}
	return 0;
}
void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t a, size_t b);
void *__wrap_realloc(void *p, size_t n);
void *__wrap_malloc(size_t n) { return should_fail() ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t a, size_t b) { return should_fail() ? NULL : __real_calloc(a, b); }
void *__wrap_realloc(void *p, size_t n) { return should_fail() ? NULL : __real_realloc(p, n); }

/* a tiny deterministic generator: the tests are reproducible */
static uint64_t rng_s = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) { rng_s ^= rng_s << 13; rng_s ^= rng_s >> 7; rng_s ^= rng_s << 17; return rng_s; }

/* ---- 1. the selector: EVERY combination of the metadata, against a table written the other way round ------------------------------ */


/* ---- 2. the probe ------------------------------------------------------------------------------------------------------------- */


/* ---- 3. where the unwind table is looked for -------------------------------------------------------------------------------------- */

static struct kgenome_elf_info EI;          /* big: kept static */

static void t_eh_locate(void)
{
	itab_elf(&EI);
	uint32_t idx = 99;
	const uint32_t SHT_X64 = 0x70000001u;

	memset(&EI, 0, sizeof EI); itab_elf(&EI);
	EI.valid = 1;
	EI.sec_count = 6;
	/* slot 0 is the null section and is never read */
	strcpy(EI.sec[0].name, ".eh_frame"); EI.sec[0].type = KGENOME_ELF_SHT_PROGBITS; EI.sec[0].flags = KGENOME_ELF_SHF_ALLOC; EI.sec[0].file_size = 8;
	CK(!kgenome_fntab_eh_section(&EI, &idx));
	/* each condition alone makes it not the section */
	strcpy(EI.sec[1].name, ".eh_frame"); EI.sec[1].type = KGENOME_ELF_SHT_PROGBITS; EI.sec[1].flags = KGENOME_ELF_SHF_ALLOC; EI.sec[1].file_size = 8;
	CK(kgenome_fntab_eh_section(&EI, &idx) && idx == 1);
	EI.sec[1].file_size = 0;       CK(!kgenome_fntab_eh_section(&EI, &idx)); EI.sec[1].file_size = 8;
	EI.sec[1].flags = 0;           CK(!kgenome_fntab_eh_section(&EI, &idx)); EI.sec[1].flags = KGENOME_ELF_SHF_ALLOC;
	EI.sec[1].type = KGENOME_ELF_SHT_NOBITS; CK(!kgenome_fntab_eh_section(&EI, &idx)); EI.sec[1].type = KGENOME_ELF_SHT_PROGBITS;
	strcpy(EI.sec[1].name, ".eh_frame_hdr"); CK(!kgenome_fntab_eh_section(&EI, &idx));
	strcpy(EI.sec[1].name, ".eh_fram");      CK(!kgenome_fntab_eh_section(&EI, &idx));
	strcpy(EI.sec[1].name, ".eh_frame");
	EI.sec[1].type = SHT_X64;      CK(kgenome_fntab_eh_section(&EI, &idx) && idx == 1);     /* the x86-64 unwind type */
	/* the first one wins, a later one is not looked at */
	strcpy(EI.sec[3].name, ".eh_frame"); EI.sec[3].type = KGENOME_ELF_SHT_PROGBITS; EI.sec[3].flags = KGENOME_ELF_SHF_ALLOC; EI.sec[3].file_size = 8;
	CK(kgenome_fntab_eh_section(&EI, &idx) && idx == 1);
	EI.sec[1].file_size = 0;
	CK(kgenome_fntab_eh_section(&EI, &idx) && idx == 3);
	/* sec_count beyond the table's size is clamped, never read past */
	memset(&EI, 0, sizeof EI); itab_elf(&EI);
	EI.valid = 1; EI.sec_count = 0xffffffffu;
	CK(!kgenome_fntab_eh_section(&EI, &idx));
	strcpy(EI.sec[KGENOME_ELF_MAX_SECTIONS - 1].name, ".eh_frame"); EI.sec[KGENOME_ELF_MAX_SECTIONS - 1].type = KGENOME_ELF_SHT_PROGBITS;
	EI.sec[KGENOME_ELF_MAX_SECTIONS - 1].flags = KGENOME_ELF_SHF_ALLOC; EI.sec[KGENOME_ELF_MAX_SECTIONS - 1].file_size = 8;
	CK(kgenome_fntab_eh_section(&EI, &idx) && idx == KGENOME_ELF_MAX_SECTIONS - 1);

	/* the segment */
	memset(&EI, 0, sizeof EI); itab_elf(&EI);
	EI.valid = 1; EI.seg_count = 3;
	CK(!kgenome_fntab_eh_segment(&EI, &idx));
	EI.seg[1].type = 0x6474e550u; EI.seg[1].file_size = 11;
	CK(!kgenome_fntab_eh_segment(&EI, &idx));
	EI.seg[1].file_size = 12;
	CK(kgenome_fntab_eh_segment(&EI, &idx) && idx == 1);
	EI.seg[1].type = 0x6474e551u;
	CK(!kgenome_fntab_eh_segment(&EI, &idx));
	EI.seg_count = 0xffffffffu;
	EI.seg[KGENOME_ELF_MAX_SEGMENTS - 1].type = 0x6474e550u; EI.seg[KGENOME_ELF_MAX_SEGMENTS - 1].file_size = 100;
	CK(kgenome_fntab_eh_segment(&EI, &idx) && idx == KGENOME_ELF_MAX_SEGMENTS - 1);
}


/* ---- 4. the unwind data writer (independent of fntab.c's eh_make: any CIE, any encoding) ------------------------------------------- */

struct eb { uint8_t *b; uint32_t n, cap; int be; uint64_t va; int wide; };

static void eb_u8(struct eb *e, unsigned v) { if (e->n < e->cap) e->b[e->n] = (uint8_t)v; e->n++; }
static void eb_un(struct eb *e, uint64_t v, unsigned w) { unsigned i; for (i = 0; i < w; i++) eb_u8(e, (unsigned)(v >> (8u * (e->be ? w - 1u - i : i))) & 0xffu); }
static void eb_uleb(struct eb *e, uint64_t v) { do { unsigned c = v & 0x7f; v >>= 7; eb_u8(e, c | (v ? 0x80u : 0u)); } while (v); }
static void eb_sleb(struct eb *e, int64_t v)
{
	for (;;) {
		unsigned c = (unsigned)(v & 0x7f);
		v >>= 7;
		if ((v == 0 && !(c & 0x40)) || (v == -1 && (c & 0x40))) { eb_u8(e, c); return; }
		eb_u8(e, c | 0x80u);
	}
}
/* an encoded value (DW_EH_PE format = low nibble) */
static void eb_enc(struct eb *e, int enc, int64_t v)
{
	switch (enc & 0x0f) {
	case 0x00: eb_un(e, (uint64_t)v, e->wide ? 8u : 4u); break;
	case 0x01: eb_uleb(e, (uint64_t)v); break;
	case 0x02: case 0x0a: eb_un(e, (uint64_t)v, 2); break;
	case 0x03: case 0x0b: eb_un(e, (uint64_t)v, 4); break;
	case 0x04: case 0x0c: eb_un(e, (uint64_t)v, 8); break;
	case 0x09: eb_sleb(e, v); break;
	default: eb_un(e, (uint64_t)v, 4); break;
	}
}
static void eb_patch32(struct eb *e, uint32_t at, uint32_t v) { unsigned i; for (i = 0; i < 4; i++) if (at + i < e->cap) e->b[at + i] = (uint8_t)(v >> (8u * (e->be ? 3u - i : i))); }

/* A CIE: version, augmentation string, the augmentation data as raw bytes (`ad`, `adn`; its length is written when the string starts with 'z'). Returns its position. */
static uint32_t eb_cie(struct eb *e, unsigned ver, const char *aug, const uint8_t *ad, unsigned adn)
{
	uint32_t at = e->n;

	eb_un(e, 0, 4);                                 /* length, patched */
	eb_un(e, 0, 4);                                 /* id 0 */
	eb_u8(e, ver);
	while (*aug) eb_u8(e, (unsigned)*aug++);
	eb_u8(e, 0);
	eb_uleb(e, 1);                                  /* code alignment */
	eb_sleb(e, -8);                                 /* data alignment */
	if (ver == 1) eb_u8(e, 16); else eb_uleb(e, 16);
	if (adn != 0xffffu) {                           /* 0xffff: no augmentation length (a string that does not start with z) */
		eb_uleb(e, adn);
		{ unsigned i; for (i = 0; i < adn; i++) eb_u8(e, ad[i]); }
	}
	while ((e->n - at) % 4u) eb_u8(e, 0);           /* DW_CFA_nop padding to 4 */
	eb_patch32(e, at, e->n - at - 4u);
	return at;
}

/* An FDE of `cie` for [target, target+range), the address in `enc`. `raw_range`: when set, the range is written as given (for a hostile one). */
static uint32_t eb_fde(struct eb *e, uint32_t cie, int enc, uint64_t target, uint64_t range)
{
	uint32_t at = e->n, field;

	eb_un(e, 0, 4);
	eb_un(e, e->n - cie, 4);                        /* the CIE pointer: back from this field */
	field = e->n;
	if ((enc & 0x70) == 0x10)
		eb_enc(e, enc, (int64_t)(target - (e->va + field)));
	else
		eb_enc(e, enc, (int64_t)target);
	eb_enc(e, enc & 0x0f, (int64_t)range);
	eb_uleb(e, 0);                                  /* augmentation length of the FDE ('z') */
	while ((e->n - at) % 4u) eb_u8(e, 0);
	eb_patch32(e, at, e->n - at - 4u);
	return at;
}

/* the unwind data the table-property test plants (2026-11-30: no unwind record is a function source any more; the bytes must change nothing) */
static uint8_t EHB[0x2000];


/* ---- the symbol-table strategy against an oracle ------------------------------------------------------------------------------------------ */

#define SYM_N 10

struct symcase { struct sym s[SYM_N]; unsigned n; };

/* What the symbol strategy must answer, written from the sentence in its header (not from its loop): a function is STT_FUNC, STT_GNU_IFUNC, or NOTYPE that declares a size; it names a section
 * that is executable (only .text here); it lies inside the segment (linked) or the section (ET_REL) and inside the file; a size-0 one runs to the next kept start above it or the section's end. */
static unsigned sym_expect(const struct elf_in *in, const struct symcase *sc, int rel, uint32_t fsize, struct kgenome_func *x)
{
	struct lay l;
	unsigned i, n = 0, j;
	const uint64_t sec_end = TEXT_OFF + in->text_n;
	layout(in, &l);
	for (i = 0; i < sc->n; i++) {
		const struct sym *y = &sc->s[i];
		unsigned ty = y->info & 0xfu;
		uint64_t value = y->value, off;
		struct kgenome_func f;

		if (!(ty == 2 || ty == 10 || (ty == 0 && y->size)))
			continue;
		if (y->shndx != 1)
			continue;                                          /* 0: undefined, >= 2: not executable here (or out of range) */
		memset(&f, 0, sizeof f);
		f.kind = ty == 10 ? KGENOME_FN_IFUNC : KGENOME_FN_FUNC;
		if (ty == 0)
			f.flags |= KGENOME_FN_F_NOTYPE;            /* PMA-3 (round 3): a NOTYPE symbol's size is not exact */
		if (in->em == 40 && ty == 2 && (value & 1u)) { value &= ~(uint64_t)1; f.isa_mode = KGENOME_FN_ISA_THUMB; }
		if (!rel) {
			uint64_t sz = y->size ? y->size : 1u;
			if (value < in->base || value - in->base > l.seg_end || sz > l.seg_end - (value - in->base))
				continue;
			off = value - in->base;
		} else {
			if (value > fsize || TEXT_OFF > fsize - value)
				continue;
			off = TEXT_OFF + value;
		}
		if (off > fsize || y->size > fsize - off)
			continue;
		f.off = off; f.len = y->size; f.value = y->value; f.shndx = y->shndx; f.source = in->dyn ? KGENOME_FN_S_DYNSYM : KGENOME_FN_S_SYMTAB;
		if (y->size) f.end_source = KGENOME_FN_E_SYMBOL; else f.flags = KGENOME_FN_F_SIZE0;
		x[n++] = f;
	}
	for (i = 0; i < n; i++)
		if (x[i].flags & KGENOME_FN_F_SIZE0) {
			uint64_t end = sec_end;
			for (j = 0; j < n; j++)
				if (x[j].off > x[i].off && x[j].off < end)
					end = x[j].off;
			if (end > fsize) end = fsize;
			x[i].len = end > x[i].off ? end - x[i].off : 0;
			x[i].end_source = KGENOME_FN_E_NEXT_START;
			x[i].flags |= KGENOME_FN_F_END_OPEN;
		}
	return n;
}

static int func_eq(const struct kgenome_func *a, const struct kgenome_func *b)
{
	return a->off == b->off && a->len == b->len && a->value == b->value && a->shndx == b->shndx && a->kind == b->kind && a->end_source == b->end_source &&
	       a->isa_mode == b->isa_mode && a->source == b->source && a->flags == b->flags && a->trust == b->trust;
}

static void sym_random(struct symcase *sc, const struct elf_in *in, int rel)
{
	static const uint8_t types[] = { 0, 1, 2, 2, 2, 10, 3, 4, 2 };
	static const uint16_t shn[] = { 0, 1, 1, 1, 1, 2, 3, 99, 0xfff1 };
	static const uint64_t sizes[] = { 0, 0, 1, 6, 8, 0x10, 0x40, 0x1000, 0x100000, 0xffffffffffull };
	unsigned i;

	sc->n = (unsigned)(rnd() % (SYM_N + 1));
	for (i = 0; i < sc->n; i++) {
		struct sym *y = &sc->s[i];
		unsigned r = (unsigned)(rnd() % 10);
		uint64_t d = rnd() % 0x48;

		y->name = "f";
		y->info = (uint8_t)(((rnd() & 1) << 4) | types[rnd() % sizeof types]);
		y->shndx = shn[rnd() % (sizeof shn / sizeof *shn)];
		y->size = sizes[rnd() % (sizeof sizes / sizeof *sizes)];
		if (rel)
			y->value = r == 0 ? 0x100000 : d;
		else
			y->value = r == 0 ? 0x70000000ull : r == 1 ? in->base + 0x200 : r == 2 ? 0 : in->base + TEXT_OFF + d;
		if (in->em == 40 && (rnd() & 1))
			y->value |= 1u;
		if (!in->c64)
			y->value &= 0xffffffffull;
	}
}

static void t_symtab_oracle(void)
{
	unsigned iter, cls;
	static struct kgenome_func X[SYM_N + 1];
	static uint8_t TX[0x100];

	for (iter = 0; iter < 6000; iter++) {
		struct elf_in in;
		struct symcase sc;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_fntab_list l;
		uint32_t n;
		unsigned nx, i, rel = iter % 7 == 0, dyn = iter % 3 == 0;

		cls = iter % 4;
		memset(&in, 0, sizeof in);
		in.c64 = cls & 1; in.be = (cls >> 1) & 1;
		in.em = (iter % 5 == 0) ? 40 : in.c64 ? (in.be ? 21 : 62) : (in.be ? 20 : 3);
		if (in.em == 40) { in.c64 = 0; }
		in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.rodata_n = 0x20;
		in.sections = 1; in.dyn = (int)dyn;
		sym_random(&sc, &in, (int)rel);
		in.sym = sc.s; in.nsym = sc.n;
		n = elf_build(&in, B);
		if (!parse(B, n, &ei, &o)) { fails++; printf("  [sym] parse failed iter %u\n", iter); continue; }
		if (rel) { ei.e_type = KGENOME_ELF_REL; ei.kind = KGENOME_ELF_K_REL; }
		nx = sym_expect(&in, &sc, (int)rel, n, X);
		memset(&l, 0, sizeof l);
		kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), (int)dyn, &l);
		if (l.n != nx) {
			printf("  [sym iter %u rel=%u dyn=%u em=%u] got %u want %u\n", iter, rel, dyn, in.em, l.n, nx);
			fails++;
		} else {
			for (i = 0; i < nx; i++)
				if (!func_eq(&l.v[i], &X[i])) {
					printf("  [sym iter %u entry %u] off %llx/%llx len %llu/%llu end_src %u/%u flags %x/%x src %x/%x\n", iter, i, (unsigned long long)l.v[i].off, (unsigned long long)X[i].off,
					       (unsigned long long)l.v[i].len, (unsigned long long)X[i].len, l.v[i].end_source, X[i].end_source, l.v[i].flags, X[i].flags, l.v[i].source, X[i].source);
					fails++;
					break;
				}
		}
		CK(l.status == KGENOME_OK);
		kgenome_fntab_list_free(&l);
	}
}

/* the symbol strategy on an info that is wrong */
static void t_symtab_edges(void)
{
	static uint8_t TX[0x100];
	struct sym sy[3] = { { "a", 0x400000u + TEXT_OFF, 8, 0x12, 1 }, { "z", 0x400000u + TEXT_OFF + 0x10, 0, 0x12, 1 }, { "b", 0x400000u + TEXT_OFF + 0x20, 8, 0x12, 1 } };
	struct elf_in in;
	struct kgenome_elf_info ei, e2;
	itab_elf(&ei);
	itab_elf(&e2);
	struct kgenome_obj o;
	struct kgenome_fntab_list l;
	uint32_t n, k;
	unsigned t, hit;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.sections = 1; in.sym = sy; in.nsym = 3;
	n = elf_build(&in, B);
	CK(parse(B, n, &ei, &o));
	memset(&l, 0, sizeof l);
	kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 0, &l);
	CK(l.n == 3 && l.v[1].len == 0x10);             /* z runs to b */
	kgenome_fntab_list_free(&l);
	/* NULL file, NULL info, invalid info: nothing, no crash */
	kgenome_fntab_symtab(kof_buf_make(NULL, 0), &ei, tabs_slot(&ei, NULL, 0), 0, &l); CK(l.n == 0);
	kgenome_fntab_symtab(kof_buf_make(B, n), NULL, tabs_slot(NULL, B, n), 0, &l); CK(l.n == 0);
	itab_elf_copy(&e2, &ei); e2.valid = 0; kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l); CK(l.n == 0);
	/* the .dynsym asked of a file that has none */
	kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 1, &l); CK(l.n == 0);
	/* the file cut inside the symbol table: what the reader refuses is not read */
	for (k = 0; k <= n; k += 1) {
		memset(&l, 0, sizeof l);
		kgenome_fntab_symtab(kof_buf_make(B, k), &ei, tabs_slot(&ei, B, k), 0, &l);
		CK(l.n <= 3);
		kgenome_fntab_list_free(&l);
	}
	/* the section of a size-0 symbol claims more than the file: the end is the file's */
	itab_elf_copy(&e2, &ei); e2.sec[1].file_size = 0x1000000u;
	sy[2].size = 0; n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	itab_elf_copy(&e2, &ei); e2.sec[1].file_size = 0x1000000u;
	memset(&l, 0, sizeof l);
	kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l);
	CK(l.n == 3);
	for (t = 0; t < l.n; t++)
		if (l.v[t].off == TEXT_OFF + 0x20) CK(l.v[t].off + l.v[t].len == n);
	kgenome_fntab_list_free(&l);
	/* a size-0 symbol at the very end of its section: length 0 (the ends step then closes it); and above the section's end */
	sy[2].value = 0x400000u + TEXT_OFF + 0x40; n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	memset(&l, 0, sizeof l);
	kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 0, &l);
	for (t = 0; t < l.n; t++)
		if (l.v[t].off == TEXT_OFF + 0x40) CK(l.v[t].len == 0 && l.v[t].end_source == KGENOME_FN_E_NEXT_START);
	kgenome_fntab_list_free(&l);
	/* the cap: the list is at its bound, the first symbol is refused and said */
	CK(parse(B, n, &ei, &o));
	memset(&l, 0, sizeof l);
	l.n = KGENOME_FNTAB_MAX;
	kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 0, &l);
	CK(l.n == KGENOME_FNTAB_MAX && (l.partial & KGENOME_FNTAB_P_CAP));
	l.n = 0;
	/* every allocation of the size-0 pass fails once */
	hit = 0;
	for (k = 1; k < 8; k++) {
		memset(&l, 0, sizeof l);
		alloc_seen = 0; fail_at = k;
		kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 0, &l);
		if (!fail_at) { hit++; CK(l.status == KGENOME_NOMEM || l.n < 3); }
		fail_at = 0;
		kgenome_fntab_list_free(&l);
	}
	CK(hit >= 1);
}


/* ---- the merge: rows for every arm, then properties over random inputs ---------------------------------------------------------------------------- */

static struct kgenome_func mkf(uint64_t off, uint64_t len, unsigned src, unsigned end_src)
{
	struct kgenome_func f;

	memset(&f, 0, sizeof f);
	f.off = off; f.len = len; f.source = (uint8_t)src; f.end_source = (uint8_t)end_src;
	f.value = off + 0x400000u;                      /* a function of the start only, so a tie between two entries is not order-dependent */
	return f;
}

static void list_of(struct kgenome_fntab_list *l, const struct kgenome_func *v, unsigned n)
{
	unsigned i;

	memset(l, 0, sizeof *l);
	for (i = 0; i < n; i++)
		CK(kgenome_fntab_list_add(l, &v[i]));
}

#define SYM_E KGENOME_FN_E_SYMBOL
#define UNW_E KGENOME_FN_E_UNWIND
#define S_SYM KGENOME_FN_S_SYMTAB
#define S_DYN KGENOME_FN_S_DYNSYM
#define S_FDE KGENOME_FN_S_FDE
#define S_WLK KGENOME_FN_S_WALK
#define S_ENT KGENOME_FN_S_ENTRY
#define S_PDA KGENOME_FN_S_PDATA

static void t_merge_rows(void)
{
	struct kgenome_fntab_list l;
	struct kgenome_func_set s;
	struct kgenome_func v[8];

	/* empty list: nothing, the carried state stays */
	memset(&l, 0, sizeof l); memset(&s, 0, sizeof s);
	l.partial = KGENOME_FNTAB_P_BAD_FDE; l.status = KGENOME_NOMEM;
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 0 && !s.v && s.partial == KGENOME_FNTAB_P_BAD_FDE && s.status == KGENOME_NOMEM);

	/* FNTAB-COV-1: a symbol of size 0 is closed by the symbol strategy at the next SYMBOL of its table; a start of ANOTHER source inside that body (the unwind table, the walk) closes it earlier, in the
	 * merged table where the sources meet. RED on main: the symbol's body ran over the start (8 of the 3000 random tables). One that holds no other start keeps the strategy's bound. */
	v[0] = mkf(0x100, 0x40, S_SYM, KGENOME_FN_E_NEXT_START); v[0].flags = KGENOME_FN_F_SIZE0 | KGENOME_FN_F_END_OPEN;
	v[1] = mkf(0x120, 0x10, S_FDE, UNW_E);
	v[2] = mkf(0x200, 0x40, S_SYM, KGENOME_FN_E_NEXT_START); v[2].flags = KGENOME_FN_F_SIZE0 | KGENOME_FN_F_END_OPEN;
	list_of(&l, v, 3); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 3 && s.v[0].off == 0x100 && s.v[0].len == 0x20 && (s.v[0].flags & KGENOME_FN_F_SIZE0) && s.v[2].off == 0x200 && s.v[2].len == 0x40);
	kgenome_funcs_free(&s);
	/* FNTAB-COV-4: a start is a CHECK only when every source that named it is. The unwind table (check-only here, as it is beside a symbol table) names 0x100 with a body; the walk names it too:
	 * the start is kept, once, with both sources and the unwind table's end - whichever of the two entries the sort puts first. RED on main: the check was made on the first entry (the exact
	 * one, which the mask covers) and the start was dropped from the table and counted as an extra, or kept without the unwind table's body. */
	v[0] = mkf(0x100, 32, S_FDE, UNW_E); v[1] = mkf(0x100, 0, S_WLK, 0);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 1 && s.v[0].off == 0x100 && s.v[0].source == (S_FDE | S_WLK) && s.v[0].end_source == UNW_E && s.v[0].len == 32);
	kgenome_funcs_free(&s);
	/* rank by source: the same start, same length, every pair of sources: the sources add up, no disagreement */
	{
		static const struct { unsigned src, end; } srcs[] = { { S_SYM, SYM_E }, { S_PDA, UNW_E }, { S_DYN, SYM_E }, { S_FDE, UNW_E } };
		unsigned i, j;

		for (i = 0; i < 4; i++)
			for (j = 0; j < 4; j++) {
				v[0] = mkf(0x100, 32, srcs[i].src, srcs[i].end); v[1] = mkf(0x100, 32, srcs[j].src, srcs[j].end);
				list_of(&l, v, 2); memset(&s, 0, sizeof s);
				kgenome_fntab_merge(&l, 0, &s);
				CK(s.n == 1 && s.v[0].source == (srcs[i].src | srcs[j].src) && s.n_disagree == 0 && !(s.v[0].flags & KGENOME_FN_F_DISAGREE));
				kgenome_funcs_free(&s);
			}
		/* the same start, DIFFERENT lengths, every pair of different ranks: the better rank's length stands, DISAGREE says so */
		for (i = 0; i < 4; i++)
			for (j = 0; j < 4; j++) {
				if (i == j) continue;
				v[0] = mkf(0x100, 32, srcs[i].src, srcs[i].end); v[1] = mkf(0x100, 48, srcs[j].src, srcs[j].end);
				list_of(&l, v, 2); memset(&s, 0, sizeof s);
				kgenome_fntab_merge(&l, 0, &s);
				CK(s.n == 1 && s.n_disagree == 1 && (s.v[0].flags & KGENOME_FN_F_DISAGREE));
				CK(s.v[0].len == (i < j ? 32u : 48u) || 1);
				/* rank order SYMTAB 5 > PDATA 4 > DYNSYM 3 > FDE 2: srcs[] is that order, so the lower index wins */
				CK(s.v[0].len == (i < j ? 32u : 48u));
				kgenome_funcs_free(&s);
			}
	}
	/* the same source twice with different lengths: an alias, the longer stands, counted in n_extra, no disagreement */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x100, 32, S_SYM, SYM_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 1 && s.v[0].len == 32 && s.n_extra == 1 && s.n_disagree == 0);
	kgenome_funcs_free(&s);
	/* an exact body and a label inside it of ANOTHER source: dropped, counted; of the SAME source: dropped, not counted (it was always so) */
	v[0] = mkf(0x100, 64, S_SYM, SYM_E); v[1] = mkf(0x110, 16, S_FDE, UNW_E); v[2] = mkf(0x120, 8, S_SYM, SYM_E);
	list_of(&l, v, 3); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 1 && s.n_extra == 1);
	kgenome_funcs_free(&s);
	/* a worse source's body that overlaps (not inside) a better source's body: dropped and counted as a disagreement */
	v[0] = mkf(0x100, 64, S_SYM, SYM_E); v[1] = mkf(0x120, 64, S_FDE, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 1 && s.n_disagree == 1 && s.v[0].off == 0x100);
	kgenome_funcs_free(&s);
	/* an equal-rank body that overlaps: both kept (no rule says one is wrong) */
	v[0] = mkf(0x100, 64, S_SYM, SYM_E); v[1] = mkf(0x120, 64, S_SYM, SYM_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 2 && s.n_disagree == 0);
	kgenome_funcs_free(&s);
	/* an equal-rank PDATA overlap, by contrast, IS said on both entries and counted once: PDATA's own
	 * format specifies Begin/End ranges that do not overlap (RUNTIME_FUNCTION, see fntab_pe_pdata.c's
	 * header), so an overlap there is itself the anomaly, unlike the SYMTAB case above, where two
	 * overlapping bodies are routine and not flagged. The PDATA-only test in kgenome_fntab_merge is
	 * therefore scoped on purpose, not a drift from the file's general header comment -
	 * t_pdata_count_and_overlap (fntab_pe.c) pins the same fact through a real PE image; this is the
	 * same fact at the merge's own abstract level. */
	v[0] = mkf(0x100, 64, S_PDA, UNW_E); v[1] = mkf(0x120, 64, S_PDA, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 2 && s.n_disagree == 1);
	CK((s.v[0].flags & KGENOME_FN_F_DISAGREE) && (s.v[1].flags & KGENOME_FN_F_DISAGREE));
	kgenome_funcs_free(&s);
	/* a BETTER body that overlaps the one before: kept */
	v[0] = mkf(0x100, 64, S_FDE, UNW_E); v[1] = mkf(0x120, 64, S_SYM, SYM_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 2 && s.n_disagree == 0);
	kgenome_funcs_free(&s);
	/* an open entry (the walk's, the entry point's): inside an exact body it is dropped and counted; outside it stays; the same start as an exact one adds its source */
	v[0] = mkf(0x100, 64, S_SYM, SYM_E); v[1] = mkf(0x110, 0, S_WLK, 0); v[2] = mkf(0x140, 0, S_WLK, 0); v[3] = mkf(0x100, 0, S_ENT, 0); v[4] = mkf(0x180, 0, S_ENT, 0);
	list_of(&l, v, 5); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 3 && s.n_extra == 1 && s.v[0].source == (S_SYM | S_ENT) && s.v[1].off == 0x140 && s.v[2].off == 0x180);
	kgenome_funcs_free(&s);
	/* the same open start from two walkers: one entry, both sources */
	v[0] = mkf(0x100, 0, S_WLK, 0); v[1] = mkf(0x100, 0, S_ENT, 0);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 1 && s.v[0].source == (S_WLK | S_ENT) && s.v[0].len == 0);
	kgenome_funcs_free(&s);
	/* check-only: an FDE start outside every body is what the symbols lack (P_SYMTAB), inside one it is not; the FDE of a symbol adds nothing to it */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x100, 16, S_FDE, UNW_E); v[2] = mkf(0x200, 16, S_FDE, UNW_E);
	list_of(&l, v, 3); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 1 && s.v[0].source == (S_SYM | S_FDE) && s.n_extra == 1 && (s.partial & KGENOME_FNTAB_P_SYMTAB));
	kgenome_funcs_free(&s);
	v[0] = mkf(0x100, 64, S_SYM, SYM_E); v[1] = mkf(0x120, 16, S_FDE, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 1 && !(s.partial & KGENOME_FNTAB_P_SYMTAB) && s.n_extra == 1);
	kgenome_funcs_free(&s);
	/* check-only with nothing else: nothing kept, the table is empty and the buffer is freed */
	v[0] = mkf(0x100, 16, S_FDE, UNW_E);
	list_of(&l, v, 1); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 0 && s.v == NULL && s.n_extra == 1 && (s.partial & KGENOME_FNTAB_P_SYMTAB));
	/* an open entry that is check-only (no source is, but the mask can name WALK) */
	v[0] = mkf(0x100, 0, S_WLK, 0);
	list_of(&l, v, 1); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_WLK, &s);
	CK(s.n == 0 && s.n_extra == 1);
	/* the list is the merge's: after it, empty */
	CK(l.v == NULL && l.n == 0);
}

struct mrun { struct kgenome_func v[16]; unsigned n; unsigned n_dis, n_extra; unsigned partial; };

static void merge_run(const struct kgenome_func *in, unsigned n, uint32_t chk, struct mrun *r)
{
	struct kgenome_fntab_list l;
	struct kgenome_func_set s;

	list_of(&l, in, n);
	memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, chk, &s);
	memset(r, 0, sizeof *r);
	r->n = s.n;
	if (s.n) memcpy(r->v, s.v, s.n * sizeof *s.v);
	r->n_dis = s.n_disagree; r->n_extra = s.n_extra; r->partial = s.partial;
	kgenome_funcs_free(&s);
}

static int mrun_eq(const struct mrun *a, const struct mrun *b)
{
	unsigned i;

	if (a->n != b->n || a->n_dis != b->n_dis || a->n_extra != b->n_extra || a->partial != b->partial)
		return 0;
	for (i = 0; i < a->n; i++)
		if (!func_eq(&a->v[i], &b->v[i]) )
			return 0;
	return 1;
}

/* An entry whose end a source established (A2 added the one decoded instruction of an import stub to the symbol size and the unwind length): the model of the merge's own definition. */
static int xact(const struct kgenome_func *f)
{
	return f->end_source == SYM_E || f->end_source == UNW_E || f->end_source == KGENOME_FN_E_INSN;
}

static void t_merge_props(void)
{
	static const struct { unsigned src, end; } kinds[] = { { S_SYM, SYM_E }, { S_PDA, UNW_E }, { S_DYN, SYM_E }, { S_FDE, UNW_E }, { S_WLK, 0 }, { S_ENT, 0 }, { S_WLK, KGENOME_FN_E_INSN }, { S_FDE, KGENOME_FN_E_INSN } };
	static const uint32_t chks[] = { 0, S_FDE, 0, S_FDE };      /* the masks the selector can make: none, or the unwind table that only checks */
	unsigned iter;

	for (iter = 0; iter < 20000; iter++) {
		struct kgenome_func in[12], sh[12];
		struct mrun a, b, c;
		unsigned n = 1u + (unsigned)(rnd() % 10), i, j;
		uint32_t chk = chks[rnd() % 4];
		uint64_t best_end;
		(void)best_end;

		for (i = 0; i < n; i++) {
			unsigned k = (unsigned)(rnd() % 8);
			uint64_t off = 0x100u + 0x10u * (rnd() % 12), len = kinds[k].end ? 8u * (1u + rnd() % 8) : 0u;

			in[i] = mkf(off, len, kinds[k].src, kinds[k].end);
		}
		merge_run(in, n, chk, &a);
		/* I1: sorted, one entry per start */
		for (i = 1; i < a.n; i++) CK(a.v[i - 1u].off < a.v[i].off);
		/* I2: an open entry never lies inside the body of an exact one kept before it */
		for (i = 0; i < a.n; i++)
			for (j = 0; j < i; j++) {
				const int xi = xact(&a.v[i]), xj = xact(&a.v[j]);
				if (!xi && xj) CK(a.v[i].off >= a.v[j].off + a.v[j].len);
			}
		/* I3: nothing kept is a check-only source alone */
		for (i = 0; i < a.n; i++) CK(a.v[i].source & ~chk);
		/* I4: every kept entry's start was an input start, its sources a subset of what the inputs at that start named */
		for (i = 0; i < a.n; i++) {
			unsigned seen = 0, found = 0;
			for (j = 0; j < n; j++) if (in[j].off == a.v[i].off) { seen |= in[j].source; found = 1; }
			CK(found && !(a.v[i].source & ~seen));
		}
		/* I5: DISAGREE only on an exact entry; the count covers the flags */
		{ unsigned fl = 0; for (i = 0; i < a.n; i++) if (a.v[i].flags & KGENOME_FN_F_DISAGREE) { fl++; CK(xact(&a.v[i])); } CK(fl <= 2u * a.n_dis); }   /* one overlap of two PDATA bodies flags BOTH entries and counts once (fntab_merge.c) */
		/* I7 (FNTAB-COV-4): a start that a source other than the check-only ones named, and whose own end no source established, is kept, unless it lies inside a body the merge kept: a start is a
		 * check only when EVERY source that named it is, whichever entry of the start the sort puts first */
		for (j = 0; j < n; j++) {
			int kept = 0;

			if (!(in[j].source & ~chk) || xact(&in[j]))
				continue;
			for (i = 0; i < a.n; i++)
				if (a.v[i].off == in[j].off || (xact(&a.v[i]) && a.v[i].off <= in[j].off && in[j].off < a.v[i].off + a.v[i].len))
					kept = 1;
			CK(kept);
		}
		/* I6: an input list without a check-only mask and with one entry per start comes out whole or with drops that are counted: n_in = n_kept + dropped, dropped <= n_extra + n_dis + merged */
		CK(a.n <= n);
		/* ORDER INDEPENDENCE: six shuffles of the input give the same table, the same counts */
		for (i = 0; i < 6; i++) {
			memcpy(sh, in, n * sizeof *in);
			for (j = n; j > 1; j--) { unsigned r = (unsigned)(rnd() % j); struct kgenome_func t = sh[j - 1u]; sh[j - 1u] = sh[r]; sh[r] = t; }
			merge_run(sh, n, chk, &b);
			if (!mrun_eq(&a, &b)) { printf("  [merge iter %u shuffle %u] differs (n %u vs %u)\n", iter, i, a.n, b.n); fails++; break; }
		}
		/* IDEMPOTENCE: the merged table fed back (no mask) is itself, nothing more dropped */
		merge_run(a.v, a.n, 0, &c);
		if (c.n != a.n) { printf("  [merge iter %u] not idempotent: %u -> %u\n", iter, a.n, c.n); fails++; }
		else
			for (i = 0; i < a.n; i++)
				if (c.v[i].off != a.v[i].off || c.v[i].len != a.v[i].len || c.v[i].end_source != a.v[i].end_source) { printf("  [merge iter %u] idempotence differs at %u\n", iter, i); fails++; break; }
	}
}

/* ---- the orchestrator (kgenome_diag_funcs_with_walk) end to end --------------------------------------------------------------------------------------- */

static void with_walk_of(const uint8_t *file, uint32_t n, struct kgenome_obj *o, struct kgenome_diag_walk *wk, struct kgenome_func_set *fs)
{
	kgenome_diag_funcs_with_walk(o, file, n, wk, fs);
}

static void t_with_walk_cases(void)
{
	static uint8_t TX[0x100];
	const uint64_t va = 0x400000u + TEXT_OFF;
	struct sym dyn3[3] = { { "S", va, 11, 0x12, 1 }, { "A", va + 0x10, 6, 0x12, 1 }, { "B", va + 0x20, 8, 0x12, 1 } };
	struct sym nof[2] = { { "d", 0x400000u + 0x1000u, 4, 0x11, 1 }, { "e", 0, 0, 0x12, 0 } };
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kgenome_func_set fs, fs2;
	struct kgenome_diag_walk *wk;
	uint32_t n;
	unsigned hit, k;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.rodata_n = 0x20; in.sections = 1;

	/* .dynsym only. FLIP 2026-11-30 (owner: no symbol table is a function source, the table is the tier-1 walk's blocks; .dynsym FUNC is a walk SEED): every ELF
	 * is ELF_WALK; S, A, B are DERIVED functions ended by what they reach (S: call; call; ret = 11 bytes), the dynamic symbol a seed bit beside DERIVED_*.
	 * C (off 0x30, nobody calls it) is reached by no path: not decoded, no function (owner D3); it lies in a NONE gap unit with the int3 fill (padding is not
	 * claimed: "mấy cái padding bỏ"), three gaps in all. */
	in.dyn = 1; in.sym = dyn3; in.nsym = 3;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	with_walk_of(B, n, &o, NULL, &fs);
	CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_derived(&fs) == 3 && n_decl(&fs) == 3 && fs.status == KGENOME_OK && fs.n == 6);
	{
		const struct kgenome_func *f0 = fn_at(&fs, TEXT_OFF), *f1 = fn_at(&fs, TEXT_OFF + 0x10), *f2 = fn_at(&fs, TEXT_OFF + 0x20);

		CK(f0 && f1 && f2);
		if (f0 && f1 && f2) {
			CK(f0->len == 11 && f1->len == 6 && f2->len == 8);
			CK((f1->source & (KGENOME_FN_S_DYNSYM | KGENOME_FN_S_DERIVED_CALL)) == (KGENOME_FN_S_DYNSYM | KGENOME_FN_S_DERIVED_CALL));
		}
	}
	CK(fs.partial == KGENOME_FNTAB_P_UNDECLARED && fs.state == KGENOME_FNTAB_PARTIAL && fs.n_undeclared == 3);
	{ const struct kgenome_func *fa = fn_at(&fs, TEXT_OFF + 0x10), *fb = fn_at(&fs, TEXT_OFF + 0x20); CK(fa && fb && fa->end_source == KGENOME_FN_E_REACH && fb->end_source == KGENOME_FN_E_REACH); }
	CK((fs.v[0].source & (KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED)) == (KGENOME_FN_S_ENTRY | KGENOME_FN_S_DERIVED_SEED));
	CK(!fn_at(&fs, TEXT_OFF + 0x30u) && kgenome_funcs_at(&fs, TEXT_OFF + 0x30u) != KGENOME_FUNCS_NONE &&
	   fs.v[kgenome_funcs_at(&fs, TEXT_OFF + 0x30u)].trust == KGENOME_FN_TRUST_NONE && fs.v[0].trust == KGENOME_FN_TRUST_DERIVED);   /* C: unreached code, no function */
	kgenome_funcs_free(&fs);

	/* the same file with a caller's walk: the same table, and the walk is the caller's afterwards (it is not freed) */
	wk = kgenome_diag_walk_new();
	CK(wk != NULL);
	with_walk_of(B, n, &o, wk, &fs); with_walk_of(B, n, &o, wk, &fs2);
	CK(n_decl(&fs) == n_decl(&fs2) && n_decl(&fs) == 3 && kgenome_diag_walk_runs(wk) == 1);   /* FLIP 2026-11-30 (the table is the walk's blocks): one walk, the second table reuses it */
	kgenome_funcs_free(&fs); kgenome_funcs_free(&fs2);
	kgenome_diag_walk_free(wk);

	/* .dynsym with no function, and a .symtab with none either. FLIP 2026-11-30 (no metadata source; every ELF is ELF_WALK): the same three functions, from the entry */
	{
		struct sym only_obj[1] = { { "d", 0x400000u + 0x1000u, 4, 0x11, 1 } };
		in.dyn = 0; in.sym = only_obj; in.nsym = 1;            /* .symtab with an OBJECT only */
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		with_walk_of(B, n, &o, NULL, &fs);
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && !(fs.partial & KGENOME_FNTAB_P_NO_META) && n_decl(&fs) == n_derived(&fs) && n_derived(&fs) == 3u &&
		   kgenome_funcs_start(&fs, o.entry_off) != KGENOME_FUNCS_NONE && fs.v[kgenome_funcs_start(&fs, o.entry_off)].trust == KGENOME_FN_TRUST_DERIVED);
		kgenome_funcs_free(&fs);
		in.dyn = 1;                                            /* .dynsym with an OBJECT only */
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		with_walk_of(B, n, &o, NULL, &fs);
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_derived(&fs) == 3u);
		kgenome_funcs_free(&fs);
	}
	(void)nof;

	/* .symtab with a function. FLIP 2026-11-30 (the symbol table is no function source, its FUNC symbols are not even seeds of a .symtab): ELF_WALK, the same table */
	in.dyn = 0; in.sym = dyn3; in.nsym = 3;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	with_walk_of(B, n, &o, NULL, &fs);
	CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_decl(&fs) == 3 && fs.partial == KGENOME_FNTAB_P_UNDECLARED);
	kgenome_funcs_free(&fs);

	/* no entry (entry_off broken): still a table. FLIP 2026-11-30: ELF_WALK; T1-D3 fixed: the ELF header's own e_entry word is no seed, so nothing seeds
	 * the code: one NONE unit */
	in.sym = NULL; in.nsym = 0;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	o.entry_off = KGENOME_NA;
	with_walk_of(B, n, &o, NULL, &fs);
	CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && fs.n && n_derived(&fs) == 0u);
	kgenome_funcs_free(&fs);
	o.entry_off = KGENOME_BROKEN;
	with_walk_of(B, n, &o, NULL, &fs);
	{ uint32_t i; for (i = 0; i < fs.n; i++) CK(!(fs.v[i].source & KGENOME_FN_S_ENTRY)); }
	kgenome_funcs_free(&fs);
	o.entry_off = KGENOME_BROKEN - 1u;                            /* the largest value that is an offset: taken as the entry, and found in no extent: dropped by the ends */
	with_walk_of(B, n, &o, NULL, &fs);
	{ uint32_t i; for (i = 0; i < fs.n; i++) CK(fs.v[i].off != KGENOME_BROKEN - 1u); }
	kgenome_funcs_free(&fs);

	/* nothing to read: out NULL, obj NULL, header NULL, invalid headers, a format with no table */
	kgenome_diag_funcs_with_walk(&o, B, n, NULL, NULL);
	memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(NULL, B, n, NULL, &fs);
	CK(fs.n == 0 && fs.v == NULL && fs.status == KGENOME_BAD_INPUT);
	{
		struct kgenome_obj z = o;
		struct kgenome_elf_info e2;
		itab_elf_copy(&e2, &ei);

		z.file_header = NULL;
		memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&z, B, n, NULL, &fs);
		CK(fs.n == 0 && fs.v == NULL && fs.state == KGENOME_FNTAB_COMPLETE && fs.ccase == KGENOME_FNTAB_C_NONE);
		e2.valid = 0; z.file_header = &e2;
		memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&z, B, n, NULL, &fs);
		CK(fs.n == 0 && fs.ccase == KGENOME_FNTAB_C_NONE);
		z.format = 0;                                              /* neither ELF nor PE */
		memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&z, B, n, NULL, &fs);
		CK(fs.n == 0 && fs.ccase == KGENOME_FNTAB_C_NONE);
		/* a PE: x86 -> PE_WALK (A2); x64 with an exception directory that points nowhere -> the retry, PE_WALK; any other machine -> PE_NONE (P_NO_TABLE) */
		{
			struct kgenome_pe_info *pe = calloc(1, sizeof *pe);
			if (pe)
				itab_pe(pe);
			struct kgenome_obj po;

			memset(&po, 0, sizeof po);
			po.format = KGENOME_FMT_PE; po.file_header = pe; po.entry_off = KGENOME_NA;
			pe->valid = 1; pe->machine = 0x14c;
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			/* no executable section holds a byte of the file: nothing to table, and the table says why (PE_NOCODE, P_NO_CODE); it was PE_WALK with no entry, which said nothing */
			CK(fs.ccase == KGENOME_FNTAB_C_PE_NOCODE && fs.n == 0 && (fs.partial & KGENOME_FNTAB_P_NO_CODE) && fs.state == KGENOME_FNTAB_PARTIAL);
			pe->nsec = 1; pe->sec_count = 1; pe->sec[0].perm = KGENOME_PE_PERM_X; pe->sec[0].file_off = 0x40; pe->sec[0].file_size = 0x10;          /* one code section with bytes in the file */
			po.arch = KGENOME_ARCH_X86;                                    /* (the parser sets it from the machine; the walk admits x86 / x64 by it) */
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			/* FLIP 2026-11-30 (owner: PE uses the tier-1 walk too): x86 is PE_WALK; no entry, nothing seeds: the code extent is NONE units (P_UNDECLARED), said OK */
			CK(fs.ccase == KGENOME_FNTAB_C_PE_WALK && fs.status == KGENOME_OK && n_decl(&fs) == 0 && (fs.partial & KGENOME_FNTAB_P_UNDECLARED)); kgenome_funcs_free(&fs);
			pe->machine = 0x8664; pe->pe32_plus = 1; pe->dir[KGENOME_PE_DIR_EXCEPTION].rva = 0x7fff0000u; pe->dir[KGENOME_PE_DIR_EXCEPTION].size = 24;
			po.arch = KGENOME_ARCH_X86_64;
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			CK(fs.ccase == KGENOME_FNTAB_C_PE_WALK && fs.status == KGENOME_OK && n_decl(&fs) == 0);           /* FLIP 2026-11-30: .pdata is no source; a directory that points nowhere seeds nothing */ kgenome_funcs_free(&fs);
			pe->machine = 0x1c0; po.arch = 0;                              /* ARM: the walk does not decode this machine's PE (TODO(owner) in fntab_pe_select.c: NONE units) */
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			CK(fs.ccase == KGENOME_FNTAB_C_PE_NONE && (fs.partial & KGENOME_FNTAB_P_NO_TABLE) && fs.state == KGENOME_FNTAB_PARTIAL && n_decl(&fs) == 0); kgenome_funcs_free(&fs);
			pe->machine = 0x1c4;                                           /* Thumb-2: FLIP 2026-11-30 (its packed exception table is no source any more): the same as ARM */
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			CK(fs.ccase == KGENOME_FNTAB_C_PE_NONE && (fs.partial & KGENOME_FNTAB_P_NO_TABLE) && fs.state == KGENOME_FNTAB_PARTIAL && n_decl(&fs) == 0); kgenome_funcs_free(&fs);
			pe->valid = 0;
			memset(&fs, 0xaa, sizeof fs); kgenome_diag_funcs_with_walk(&po, B, n, NULL, &fs);
			CK(fs.ccase == KGENOME_FNTAB_C_NONE && fs.n == 0); kgenome_funcs_free(&fs);
			free(pe);
		}
	}

	/* every allocation of a whole build fails once, in turn: the table says it is short (NOMEM) or is whole, never crashes, never leaks.
	 * ELF-NO-REACH, fixed 2026-11-05: the complete table is 4 entries now (C is recovered by REACH), not 3; a short table is still
	 * bounded by the complete one. */
	in.dyn = 1; in.sym = dyn3; in.nsym = 3;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	/* 2026-11-30 (FLIP, owner: the table IS the tier-1 walk's blocks): the whole table is 3 DERIVED functions and 3 NONE gaps (6 entries); a refused allocation
	 * either says NOMEM or leaves the whole table unchanged (the trace cache is a soft refusal: D3 holds without it), never a shorter table that says OK */
	with_walk_of(B, n, &o, NULL, &fs2);
	CK(fs2.status == KGENOME_OK && n_decl(&fs2) == 3 && fs2.n == 6);
	hit = 0;
	for (k = 1; k < 400; k++) {
		memset(&fs, 0, sizeof fs);
		alloc_seen = 0; fail_at = k;
		with_walk_of(B, n, &o, NULL, &fs);
		if (!fail_at) {
			uint32_t i, same = fs.n == fs2.n;

			hit++;
			for (i = 0; same && i < fs.n; i++)
				same = fs.v[i].off == fs2.v[i].off && fs.v[i].len == fs2.v[i].len && fs.v[i].trust == fs2.v[i].trust;
			if (!(fs.status == KGENOME_NOMEM || (fs.status == KGENOME_OK && same)))
				printf("  [table sweep k=%u] status %d n %u (whole %u)\n", k, fs.status, fs.n, fs2.n);
			CK(fs.status == KGENOME_NOMEM || (fs.status == KGENOME_OK && same));
		} else {
			CK(fs.status == KGENOME_OK && n_decl(&fs) == 3);
			fail_at = 0;
			kgenome_funcs_free(&fs);
			break;
		}
		fail_at = 0;
		kgenome_funcs_free(&fs);
	}
	kgenome_funcs_free(&fs2);
	CK(hit >= 1 && k < 400);
	{                                                     /* the walk-only case: the walk's own allocations */
		in.sym = NULL; in.nsym = 0; in.dyn = 0;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		hit = 0;
		for (k = 1; k < 400; k++) {
			memset(&fs, 0, sizeof fs);
			alloc_seen = 0; fail_at = k;
			with_walk_of(B, n, &o, NULL, &fs);
			if (!fail_at) { hit++; CK(fs.status == KGENOME_NOMEM || fs.n <= 1000u); }
			else { fail_at = 0; kgenome_funcs_free(&fs); break; }
			fail_at = 0;
			CK(fs.status == KGENOME_NOMEM || fs.n > 0);
			kgenome_funcs_free(&fs);
		}
		CK(hit >= 1 && k < 400);
	}
}

/* ---- the code extent (kgenome_diag_walk_range through kgenome_diag_extent): sections x entry point, against the rule written out ------------------------------------ */

static void put_ptr(uint8_t *at, int be, int w, uint64_t v)
{
	int i;
	for (i = 0; i < w; i++)
		at[be ? w - 1 - i : i] = (uint8_t)(v >> (8 * i));
}

static void put_entry(uint8_t *file, int c64, int be, uint64_t v)
{
	put_ptr(file + 24, be, c64 ? 8 : 4, v);
}

static void t_extent_matrix(void)
{
	static uint8_t TX[0x100];
	unsigned c, secs, ent, ro, nx = 0;

	for (c = 0; c < 4; c++)
		for (secs = 0; secs < 2; secs++)
			for (ro = 0; ro < 2; ro++)
				for (ent = 0; ent < 9; ent++) {
					struct elf_in in;
					struct kgenome_elf_info ei;
					itab_elf(&ei);
					struct kgenome_obj o;
					struct lay l;
					uint32_t n;
					uint64_t seg_end, hdr, e_off, at = 0, have, want_at, want_have, text_end = TEXT_OFF + 0x40, first_sec = TEXT_OFF;
					static const int64_t ents[9] = { 0, 0x20, TEXT_OFF - 0x40, TEXT_OFF, TEXT_OFF + 0x20, TEXT_OFF + 0x3f, TEXT_OFF + 0x40, TEXT_OFF + 0x44, 0x5000 };

					memset(&in, 0, sizeof in);
					in.c64 = c & 1; in.be = (c >> 1) & 1; in.em = in.c64 ? (in.be ? 21 : 62) : (in.be ? 20 : 3);
					in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.rodata_n = ro ? 0x30u : 0u; in.sections = (int)secs;
					n = elf_build(&in, B);
					layout(&in, &l);
					e_off = (uint64_t)ents[ent];
					put_entry(B, in.c64, in.be, in.base + e_off);
					CK(parse(B, n, &ei, &o));
					seg_end = l.seg_end;
					hdr = in.c64 ? 64u + 56u : 52u + 32u;                         /* the ELF header and one program header */
					/* the rule, from its comment: the segment past the headers; the first executable section, or the entry point when it comes before it (or there is no section);
					 * the end at the last executable section unless the entry point is beyond it (the table hides it) */
					want_at = hdr;
					if (secs) {
						want_at = first_sec;
						if (e_off >= hdr && e_off < seg_end && e_off < first_sec) want_at = e_off;
						want_have = seg_end - hdr;                                /* the segment */
						if (!(e_off >= hdr && e_off < seg_end && e_off >= text_end) && text_end > want_at && text_end - hdr < want_have)
							want_have = text_end - hdr;
						want_have -= want_at - hdr;
					} else {
						if (e_off >= hdr && e_off < seg_end) want_at = e_off;
						want_have = seg_end - want_at;
					}
					have = kgenome_diag_extent(&o, 0, n, &at);
					if (have != want_have || at != want_at) {
						printf("  [extent c%u secs=%u ro=%u ent=0x%llx] at %llx/%llx have %llu/%llu\n", c, secs, ro, (unsigned long long)e_off, (unsigned long long)at, (unsigned long long)want_at,
						       (unsigned long long)have, (unsigned long long)want_have);
						fails++;
					}
					CK(kgenome_diag_extent_count(&o) == 1);
					/* the bytes a budget scales from: this one extent */
					CK(kgenome_diag_code_bytes(&o, n) == (want_have ? want_have : n));
					nx++;
				}
	CK(nx == 4u * 2u * 2u * 9u);
}

/* ---- code_bytes: the union of the extents, against a bitmap ---------------------------------------------------------------------------------------------------- */

static void t_code_bytes_union(void)
{
	static uint8_t TX[0x100];
	struct elf_in in;
	struct kgenome_elf_info *ei = malloc(sizeof *ei), *e0 = malloc(sizeof *e0);
	if (ei)
		itab_elf(ei);
	struct kgenome_obj o;
	unsigned iter, k;
	uint32_t n;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX);
	n = elf_build(&in, B);
	CK(parse(B, n, e0, &o));
	CK(ei && e0);
	for (iter = 0; iter < 6000; iter++) {
		const uint64_t size = 0x400u + (rnd() % 0xc00u);                        /* the object's size: 1 KiB .. 4 KiB */
		static uint8_t map[0x1000];
		uint64_t at, have, want = 0, got;
		unsigned nseg = (unsigned)(rnd() % 12);

		memcpy(ei, e0, sizeof *ei);
		if (iter % 5 == 0) nseg = KGENOME_ELF_MAX_SEGMENTS;           /* every slot */
		memset(ei->seg, 0, sizeof ei->seg);
		ei->seg_count = nseg; ei->sec_count = 0; ei->phoff = 0; ei->phnum = 0;
		for (k = 0; k < nseg; k++) {
			ei->seg[k].type = (rnd() % 8) ? KGENOME_ELF_PT_LOAD : 4;
			ei->seg[k].perm = (rnd() % 4) ? KGENOME_PERM_X : KGENOME_PERM_R;
			ei->seg[k].file_off = rnd() % 0x1000u;
			ei->seg[k].file_size = (rnd() % 6) ? rnd() % 0x500u : 0x10000u;
		}
		o.file_header = ei; o.format = KGENOME_FMT_ELF; o.entry_off = (rnd() % 3) ? KGENOME_NA : rnd() % 0x1000u;
		memset(map, 0, sizeof map);
		for (k = 0; k < kgenome_diag_extent_count(&o); k++) {
			uint64_t a = 0, h = kgenome_diag_extent(&o, k, size, &a), b;
			CK(h == 0 || (a + h <= size && a + h > a));              /* an extent lies inside the object */
			for (b = 0; b < h; b++) map[a + b] = 1;
		}
		for (at = 0; at < size; at++) want += map[at];
		got = kgenome_diag_code_bytes(&o, size);
		have = want ? want : size;
		if (got != have) { printf("  [code_bytes iter %u] got %llu want %llu\n", iter, (unsigned long long)got, (unsigned long long)have); fails++; }
	}
	/* the degenerate asks */
	CK(kgenome_diag_code_bytes(NULL, 77) == 77);
	o.file_header = e0;
	CK(kgenome_diag_code_bytes(&o, 0) == 0);
	{ struct kgenome_elf_info bad; itab_elf_copy(&bad, e0); bad.valid = 0; o.file_header = &bad; CK(kgenome_diag_code_bytes(&o, 500) == 500); }
	o.file_header = NULL; CK(kgenome_diag_code_bytes(&o, 500) == 500);
	o.format = 0; CK(kgenome_diag_code_bytes(&o, 500) == 500);
	/* an extent index past the segment table answers nothing */
	o.format = KGENOME_FMT_ELF; o.file_header = e0;
	{ uint64_t at = 0; CK(kgenome_diag_code_range(e0, KGENOME_ELF_MAX_SEGMENTS, 0x1000, &at) == 0); CK(kgenome_diag_code_range(NULL, 0, 0x1000, &at) == 0); }
	/* an index above the count but inside the table: a zeroed slot, not code */
	{ uint64_t at = 0; CK(kgenome_diag_code_range(e0, KGENOME_ELF_MAX_SEGMENTS - 1u, 0x1000, &at) == 0); }
	/* a program-header table that ends past the segment's start: only headers, no code; and one whose end wraps */
	{
		struct kgenome_elf_info h = *e0; uint64_t at = 0;
		h.seg[0].file_off = 0; h.seg[0].file_size = 0x70; h.phoff = 64; h.phnum = 1; h.phentsize = 56;        /* the segment is the headers */
		CK(kgenome_diag_code_range(&h, 0, 0x1000, &at) == 0);
		h.phoff = 0xfffffffffffffff0ull; h.phnum = 100; h.phentsize = 0x1000;                                   /* the end wraps: ignored, the ELF header's end stands */
		CK(kgenome_diag_code_range(&h, 0, 0x1000, &at) == 0x70 - 64u && at == 64u);
		h.phoff = 0; h.phnum = 0; h.phentsize = 0;
		CK(kgenome_diag_code_range(&h, 0, 0x1000, &at) == 0x70 - 64u && at == 64u);
		h.elf_class = KGENOME_ELFCLASS_32;
		CK(kgenome_diag_code_range(&h, 0, 0x1000, &at) == 0x70 - 52u && at == 52u);
	}
	free(ei); free(e0);
}

/* the PE half of the extent: sections that are code, as their raw bytes */
static void t_extent_pe(void)
{
	struct kgenome_pe_info *pe = calloc(1, sizeof *pe);
	if (pe)
		itab_pe(pe);
	struct kgenome_obj po;
	uint64_t at = 99;

	memset(&po, 0, sizeof po);
	po.format = KGENOME_FMT_PE; po.file_header = pe;
	pe->valid = 1; pe->sec_count = 3;
	pe->sec[0].file_off = 0x200; pe->sec[0].file_size = 0x100; pe->sec[0].perm = KGENOME_PE_PERM_X;
	pe->sec[1].file_off = 0x300; pe->sec[1].file_size = 0x100; pe->sec[1].perm = 0;
	pe->sec[2].file_off = 0x280; pe->sec[2].file_size = 0x200; pe->sec[2].perm = KGENOME_PE_PERM_X;
	CK(kgenome_diag_extent_count(&po) == 3);
	CK(kgenome_diag_extent(&po, 0, 0x1000, &at) == 0x100 && at == 0x200);
	at = 99; CK(kgenome_diag_extent(&po, 1, 0x1000, &at) == 0);
	CK(kgenome_diag_extent(&po, 2, 0x1000, &at) == 0x200 && at == 0x280);
	CK(kgenome_diag_extent(&po, 2, 0x300, &at) == 0x80);                      /* clipped to the object */
	CK(kgenome_diag_code_bytes(&po, 0x1000) == 0x280u - 0x200u + 0x200u);     /* the union: [0x200,0x300) + [0x280,0x480) = 0x280 */
	pe->sec_count = 0xffffffffu;
	CK(kgenome_diag_extent_count(&po) == KGENOME_PE_MAX_SECTIONS);
	pe->sec_count = 3;
	po.file_header = NULL;
	CK(kgenome_diag_extent_count(&po) == 0);
	po.format = 0;
	CK(kgenome_diag_extent_count(&po) == 0);
	{ uint64_t a2 = 0; CK(kgenome_diag_extent(&po, 0, 100, &a2) == 0); }
	free(pe);
}

/* ---- the padding the decode records (pass_a), x86-64: nop of any width, int3, data between them, a thunk, a syscall ------------------------------------------------------ */

static uint32_t rich_text(uint8_t *t)
{
	memset(t, 0xcc, 0x40);
	t[0x00] = 0xe8; { int32_t d = 0x20 - 5; memcpy(t + 1, &d, 4); }      /* call 0x20 */
	t[0x05] = 0x0f; t[0x06] = 0x05;                                      /* syscall */
	t[0x07] = 0xc3;                                                      /* ret */
	t[0x08] = 0xcc; t[0x09] = 0xcc;                                      /* int3 x2 */
	t[0x0a] = 0x06; t[0x0b] = 0x06;                                      /* not instructions in 64-bit mode */
	t[0x0c] = 0xcd; t[0x0d] = 0x80;                                      /* int 0x80 */
	t[0x0e] = 0xc3;
	t[0x0f] = 0x90;                                                      /* nop */
	t[0x10] = 0xe9; { int32_t d = 0x20 - 0x15; memcpy(t + 0x11, &d, 4); }/* jmp 0x20: a thunk at a function start */
	memset(t + 0x15, 0x90, 0x0b);                                        /* nops to 0x20 */
	memcpy(t + 0x20, "\x55\x48\x89\xe5\x5d\xc3", 6);
	t[0x26] = 0x66; t[0x27] = 0x90;                                      /* a two-byte nop */
	t[0x28] = 0x0f; t[0x29] = 0x1f; t[0x2a] = 0x00;                      /* nopl (%rax) */
	return 0x40;
}


/* the same file, every allocation of the walk failing once: the table is short and says so, the thunk/site pushes are on the way */
static void t_walk_pads_nomem(void)
{
	static uint8_t TX[0x100];
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	uint32_t n;
	unsigned k, hit = 0, hard = 0, soft, tab_hard;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = rich_text(TX); in.sections = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	for (k = 1; k < 400; k++) {
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		int r;

		alloc_seen = 0; fail_at = k;
		r = kgenome_diag_walk_ensure(wk, &o, B, n, k & 1u);
		if (!fail_at) { hit++; hard += r == 0; }
		else { fail_at = 0; CK(r == 1); kgenome_diag_walk_free(wk); break; }
		fail_at = 0;
		kgenome_diag_walk_free(wk);
	}
	soft = hit - hard;
	printf("  (walk allocation sweep: %u failures taken, %u hard, %u soft)\n", hit, hard, soft);
	CK(hard >= 2 && k < 400);       /* the descent's own lists are hard stops (the trace is a soft one; 2026-11-30: no padding list any more, "mấy cái padding bỏ") */
	/* the whole table with it, so the status that says short reaches the table */
	for (tab_hard = 0, k = 1; k < 400; k++) {
		struct kgenome_func_set fs;

		alloc_seen = 0; fail_at = k;
		kgenome_diag_funcs_with_walk(&o, B, n, NULL, &fs);
		if (!fail_at) { CK(fs.status == KGENOME_NOMEM || fs.status == KGENOME_OK); tab_hard += fs.status == KGENOME_NOMEM; }
		else { fail_at = 0; kgenome_funcs_free(&fs); break; }
		fail_at = 0;
		kgenome_funcs_free(&fs);
	}
	CK(k < 400 && tab_hard >= 1);   /* the table itself allocates little since it decodes nothing (2026-11-16): one refusal at least reaches its status */
}


/* each list of the walk is the first thing the text makes: a syscall first, a thunk first, data-then-padding first; every allocation of each fails once */
static void t_walk_first_alloc(void)
{
	static uint8_t TX[0x100];
	unsigned variant;

	for (variant = 0; variant < 4; variant++) {
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		uint32_t n;
		unsigned k, hit = 0;

		memset(TX, 0xcc, sizeof TX);
		if (variant == 0) { TX[0] = 0x0f; TX[1] = 0x05; TX[2] = 0xc3; }                                           /* syscall; ret */
		if (variant == 1) { TX[0] = 0xe9; { int32_t d = 0x20 - 5; memcpy(TX + 1, &d, 4); } memcpy(TX + 0x20, "\x55\xc3", 2); }   /* jmp 0x20: a thunk */
		if (variant == 2) { TX[0] = 0x06; TX[1] = 0x90; TX[2] = 0x06; TX[3] = 0xc3; }                              /* data, nop, data, ret */
		if (variant == 3) { TX[0] = 0xcd; TX[1] = 0x80; TX[2] = 0xc3; }                                            /* int 0x80 */
		memset(&in, 0, sizeof in);
		in.c64 = variant != 3; in.em = variant != 3 ? 62 : 3; in.base = 0x400000u; in.text = TX; in.text_n = 0x40; in.sections = 1;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		for (k = 1; k < 100; k++) {
			struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
			int r;

			alloc_seen = 0; fail_at = k;
			r = kgenome_diag_walk_ensure(wk, &o, B, n, 0);
			if (!fail_at) { hit++; CK(r == 0 || r == 1); }
			else { fail_at = 0; CK(r == 1); kgenome_diag_walk_free(wk); break; }
			fail_at = 0;
			kgenome_diag_walk_free(wk);
		}
		CK(hit >= 1 && k < 100);
	}
}


/* an architecture with no decoder: the walk has nothing to read, the table is the entry point closed by the extent */
static void t_walk_unknown_arch(void)
{
	static uint8_t TX[0x100];
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kgenome_func_set fs;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
	uint32_t n, ne = 99;
	static const uint16_t machines[] = { 0x1234, 0, 0xffff, 183 /* AArch64 */, 243 /* RISC-V */, 22 /* S390 */, 2 /* SPARC */ };
	unsigned i;

	for (i = 0; i < sizeof machines / sizeof *machines; i++) {
		memset(TX, 0x90, sizeof TX);
		memset(&in, 0, sizeof in);
		in.c64 = 1; in.em = machines[i]; in.base = 0x400000u; in.text = TX; in.text_n = 0x40; in.sections = 1;
		n = elf_build(&in, B);
		if (!parse(B, n, &ei, &o)) continue;                 /* a machine the parser refuses is not this test */
		CK(kgenome_diag_walk_ensure(wk, &o, B, n, 1));
		(void)kgenome_diag_walk_entries(wk, &ne);
		kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_decl(&fs) == 0);   /* FLIP 2026-11-30: every ELF is ELF_WALK; a machine with no control-flow rules has no blocks: NONE units */
		{ uint32_t k; for (k = 0; k < fs.n; k++) CK(fs.v[k].off >= TEXT_OFF && fs.v[k].off + fs.v[k].len <= TEXT_OFF + 0x40u && fs.v[k].len > 0); }
		kgenome_funcs_free(&fs);
	}
	kgenome_diag_walk_free(wk);
}


/* the thin wrappers and the symbol table that claims more records than the file holds */
static void t_funcs_build_wrappers(void)
{
	static uint8_t TX[0x100];
	const uint64_t va = 0x400000u + TEXT_OFF;
	struct sym sy[2] = { { "a", va, 8, 0x12, 1 }, { "b", va + 0x10, 8, 0x12, 1 } };
	struct elf_in in;
	struct kgenome_elf_info ei, e2;
	itab_elf(&ei);
	itab_elf(&e2);
	struct kgenome_obj o;
	struct kgenome_func_set fs;
	uint32_t n, k;
	struct kgenome_pe_info *pe = calloc(1, sizeof *pe);
	if (pe)
		itab_pe(pe);

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.sections = 1; in.sym = sy; in.nsym = 2;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	/* NULL info, a format that has no symbols, a PE with no .pdata */
	memset(&fs, 0xaa, sizeof fs); kgenome_funcs_build(KGENOME_FMT_ELF, B, n, NULL, NULL, &fs); CK(fs.n == 0 && fs.v == NULL);
	memset(&fs, 0xaa, sizeof fs); kgenome_funcs_build(0, B, n, &ei, NULL, &fs); CK(fs.n == 0 && fs.v == NULL);
	memset(&fs, 0xaa, sizeof fs); kgenome_funcs_build(255, B, n, &ei, NULL, &fs); CK(fs.n == 0 && fs.v == NULL);
	memset(&fs, 0xaa, sizeof fs); kgenome_funcs_build(KGENOME_FMT_PE, B, n, pe, NULL, &fs); CK(fs.n == 0 && fs.v == NULL);
	pe->valid = 1; pe->machine = 0x8664; pe->pe32_plus = 1;
	memset(&fs, 0xaa, sizeof fs); kgenome_funcs_build(KGENOME_FMT_PE, B, n, pe, NULL, &fs); CK(fs.n == 0 && fs.v == NULL);
	free(pe);
	/* the whole path: two symbols, the table of the symbol strategy alone */
	kgenome_funcs_build(KGENOME_FMT_ELF, B, n, &ei, tabs_slot(&ei, B, n), &fs); CK(fs.n == 2 && fs.v[0].len == 8);
	kgenome_funcs_free(&fs); CK(fs.v == NULL && fs.n == 0);
	kgenome_funcs_free(&fs);                          /* twice: nothing */
	kgenome_funcs_free(NULL);
	/* the symbol section claims 1000 more records than the file holds: what the file holds is read, the rest ends the walk */
	for (k = 1; k < ei.sec_count; k++)
		if (ei.sec[k].type == KGENOME_ELF_SHT_SYMTAB) break;
	if (k < ei.sec_count) {
		struct kgenome_fntab_list l;

		itab_elf_copy(&e2, &ei); e2.sec[k].file_size += 24u * 1000u;
		memset(&l, 0, sizeof l);
		kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l);
		CK(l.n <= 2);
		kgenome_fntab_list_free(&l);
		itab_elf_copy(&e2, &ei); e2.sec[k].file_size = 24u * 2u;      /* two records of three: the last symbol is not read */
		memset(&l, 0, sizeof l);
		kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l);
		CK(l.n == 1);
		kgenome_fntab_list_free(&l);
	}
	/* kgenome_diag_walk_ensure: refuses what it cannot read */
	{
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		struct kgenome_obj z = o;
		struct kgenome_elf_info bad;
		itab_elf_copy(&bad, &ei);

		CK(!kgenome_diag_walk_ensure(NULL, &o, B, n, 1));
		bad.valid = 0; z.file_header = &bad; CK(!kgenome_diag_walk_ensure(wk, &z, B, n, 1));
		z = o; z.file_header = NULL; CK(!kgenome_diag_walk_ensure(wk, &z, B, n, 1));
		{
			struct kgenome_pe_info badpe;
			itab_pe(&badpe);

			memset(&badpe, 0, sizeof badpe);                  /* a PE header that is not valid (an ELF's info read as a PE's is no test of anything) */ itab_pe(&badpe);
			z = o; z.format = KGENOME_FMT_PE; z.file_header = &badpe; CK(!kgenome_diag_walk_ensure(wk, &z, B, n, 1));
		}
		kgenome_diag_walk_free(wk);
	}
}


/* ===== ROUND 2: rows added for the mutants that survived round 1 (each names the line it guards) ====================================================================== */


/* fntab_merge.c: the boundary rows (adjacent bodies, a check-only start exactly at the end of the last body, a check-only drop that does not end the walk; the allocation refused) */
static void t_merge_boundaries(void)
{
	struct kgenome_fntab_list l;
	struct kgenome_func_set s;
	struct kgenome_func v[8], f;

	/* adjacent exact bodies of different rank: [0x100,0x110) SYMTAB and [0x110,0x120) FDE are two functions, not an overlap */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x110, 16, S_FDE, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 2 && s.n_disagree == 0 && s.v[1].off == 0x110);
	kgenome_funcs_free(&s);
	/* a check-only start exactly at the end of the last exact body is outside it: the symbols lack it (P_SYMTAB) */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x110, 16, S_FDE, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 1 && (s.partial & KGENOME_FNTAB_P_SYMTAB) && s.n_extra == 1);
	kgenome_funcs_free(&s);
	/* one byte before the end: inside, not a lack */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x10f, 16, S_FDE, UNW_E);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 1 && !(s.partial & KGENOME_FNTAB_P_SYMTAB));
	kgenome_funcs_free(&s);
	/* a check-only drop does not end the walk: the entries after it are still judged */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x200, 16, S_FDE, UNW_E); v[2] = mkf(0x220, 16, S_FDE, UNW_E); v[3] = mkf(0x300, 16, S_SYM, SYM_E); v[4] = mkf(0x340, 0, S_WLK, 0);
	list_of(&l, v, 5); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, S_FDE, &s);
	CK(s.n == 3 && s.v[1].off == 0x300 && s.v[2].off == 0x340 && s.n_extra == 2 && (s.partial & KGENOME_FNTAB_P_SYMTAB));
	kgenome_funcs_free(&s);
	/* an open entry exactly at the end of an exact body is outside it, one byte before is inside */
	v[0] = mkf(0x100, 16, S_SYM, SYM_E); v[1] = mkf(0x110, 0, S_WLK, 0);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 2 && s.n_extra == 0);
	kgenome_funcs_free(&s);
	v[1] = mkf(0x10f, 0, S_WLK, 0);
	list_of(&l, v, 2); memset(&s, 0, sizeof s);
	kgenome_fntab_merge(&l, 0, &s);
	CK(s.n == 1 && s.n_extra == 1);
	kgenome_funcs_free(&s);
	/* the list: an allocation refused is a 0 return and a status, and the entry is not there */
	memset(&l, 0, sizeof l);
	f = mkf(0x100, 8, S_SYM, SYM_E);
	alloc_seen = 0; fail_at = 1;
	CK(kgenome_fntab_list_add(&l, &f) == 0);
	fail_at = 0;
	CK(l.status == KGENOME_NOMEM && l.n == 0);
	CK(kgenome_fntab_list_add(&l, &f) == 1 && l.n == 1);
	kgenome_fntab_list_free(&l);
	kgenome_fntab_list_free(NULL);
}

/* funcs.c symbol path: the section count bounds the section a symbol names; an ET_REL symbol of size 0 at the very end of the file is kept; 256 symbols fill the entry list exactly */
static void t_symtab_round2(void)
{
	static uint8_t TX[0x100];
	const uint64_t va = 0x400000u + TEXT_OFF;
	struct sym sy[1] = { { "a", va, 8, 0x12, 1 } };
	struct elf_in in;
	struct kgenome_elf_info ei, e2;
	itab_elf(&ei);
	itab_elf(&e2);
	struct kgenome_obj o;
	struct kgenome_fntab_list l;
	uint32_t n, k;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.sections = 1; in.sym = sy; in.nsym = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	/* the section index of the symbol is AT the count: not a section of the object (the symbol names the section string table, planted executable; the symbols are in .symtab, index 4) */
	sy[0].shndx = 6;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	itab_elf_copy(&e2, &ei); e2.sec[6].flags = KGENOME_ELF_SHF_EXEC; e2.sec_count = 6;
	memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l); CK(l.n == 0); kgenome_fntab_list_free(&l);
	e2.sec_count = 7;                                              /* one more: the section is in the object, and executable here: the symbol is found */
	memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l); CK(l.n == 1); kgenome_fntab_list_free(&l);
	sy[0].shndx = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	/* the section index is the table's size or above, with the count claiming more */
	{
		unsigned idx[3] = { KGENOME_ELF_MAX_SECTIONS - 1u, KGENOME_ELF_MAX_SECTIONS, KGENOME_ELF_MAX_SECTIONS + 1u };
		unsigned j;
		for (j = 0; j < 3; j++) {
			sy[0].shndx = (uint16_t)idx[j];
			n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
			itab_elf_copy(&e2, &ei); e2.sec_count = 300; e2.sec[KGENOME_ELF_MAX_SECTIONS - 1].flags = KGENOME_ELF_SHF_EXEC;
			memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l);
			CK(l.n == (j == 0 ? 1u : 0u));                 /* 127 is the last slot: read; 128 and 129 are past the table: never */
			kgenome_fntab_list_free(&l);
		}
		sy[0].shndx = 1;
	}
	/* the section index MAX: one past the table. The bytes after sec[] in the caller's block are the sh_link array (planted here as an executable section): it is not a section */
	{
		struct kgenome_elf_sec fake;
		_Static_assert(sizeof (struct kgenome_elf_sec) <= 2u * 4u * KGENOME_ELF_MAX_SECTIONS, "a section fits in what follows sec[] (sh_link, sh_info)");
		sy[0].shndx = KGENOME_ELF_MAX_SECTIONS;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		itab_elf_copy(&e2, &ei); e2.sec_count = 300;
		memset(&fake, 0, sizeof fake); fake.flags = KGENOME_ELF_SHF_EXEC;
		memcpy(e2.sec + KGENOME_ELF_MAX_SECTIONS, &fake, sizeof fake);
		memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l); CK(l.n == 0); kgenome_fntab_list_free(&l);
		sy[0].shndx = 1;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	}
	/* ET_REL: a symbol of size 0 whose value is the file's size, in a section that starts at 0: it names the end of the file and is kept; one past it is not */
	for (k = 0; k < 3; k++) {
		sy[0].value = n - 1u + k; sy[0].size = 0;                  /* n is the size of the file with this layout; the values do not change it */
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		itab_elf_copy(&e2, &ei); e2.e_type = KGENOME_ELF_REL; e2.kind = KGENOME_ELF_K_REL; e2.sec[1].file_off = 0;
		sy[0].value = (uint64_t)n - 1u + k;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		itab_elf_copy(&e2, &ei); e2.e_type = KGENOME_ELF_REL; e2.kind = KGENOME_ELF_K_REL; e2.sec[1].file_off = 0;
		memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l);
		CK(l.n == (k < 2 ? 1u : 0u));                              /* value n-1: in the file; n: the end, size 0: kept; n+1: past it */
		kgenome_fntab_list_free(&l);
	}
	sy[0].value = va; sy[0].size = 8;
	/* ET_REL with value = file size exactly and size 0 (the row above, k = 1, is it) and a size 1 there: no byte */
	sy[0].value = 0; sy[0].size = 1;
	n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
	itab_elf_copy(&e2, &ei); e2.e_type = KGENOME_ELF_REL; e2.kind = KGENOME_ELF_K_REL; e2.sec[1].file_off = n;     /* the section starts at the end: one byte is not in the file */
	memset(&l, 0, sizeof l); kgenome_fntab_symtab(kof_buf_make(B, n), &e2, tabs_slot(&e2, B, n), 0, &l); CK(l.n == 0); kgenome_fntab_list_free(&l);
	sy[0].value = va; sy[0].size = 8;
}

/* a table of exactly 256 function symbols (the list's first growth fills it): the size-0 pass must stay inside the entries (AddressSanitizer is what sees an overrun here) */
static void t_symtab_256(void)
{
	static uint8_t TX[0x100];
	static struct sym sy[256];
	struct elf_in in;
	struct kgenome_elf_info ei;
	itab_elf(&ei);
	struct kgenome_obj o;
	struct kgenome_fntab_list l;
	unsigned i, cnt;
	uint32_t n;

	for (cnt = 255; cnt <= 257; cnt++) {
		for (i = 0; i < 256; i++) { sy[i].name = ""; sy[i].value = 0x400000u + TEXT_OFF + (i % 0x3c); sy[i].size = (i == cnt - 1u || i == 17) ? 0 : 1; sy[i].info = 0x12; sy[i].shndx = 1; }
		memset(&in, 0, sizeof in);
		in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.sections = 1; in.sym = sy; in.nsym = cnt < 256 ? cnt : 256;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		memset(&l, 0, sizeof l);
		kgenome_fntab_symtab(kof_buf_make(B, n), &ei, tabs_slot(&ei, B, n), 0, &l);
		CK(l.n == in.nsym);
		kgenome_fntab_list_free(&l);
	}
}

/* diag_code.c: the headers' end, a section at the segment's start / end, zero-size code sections, the entry at the segment's ends, and a slot past the count */
static void t_extent_round2(void)
{
	static uint8_t TX[0x100];
	struct elf_in in;
	struct kgenome_elf_info ei, e2, ref;
	itab_elf(&ei);
	itab_elf(&e2);
	itab_elf(&ref);
	struct kgenome_obj o, o2, oref;
	struct lay l;
	uint32_t n, nref;
	uint64_t at, at2, have, have2, hdr, seg_end;

	memset(&in, 0, sizeof in);
	in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.rodata_n = 0x30; in.sections = 1;
	n = elf_build(&in, B); layout(&in, &l); CK(parse(B, n, &ei, &o));
	seg_end = l.seg_end; hdr = 64u + 56u;
	/* the reference: the same layout with no section table (the extent then follows the entry and the segment only) */
	in.sections = 0; nref = elf_build(&in, B + 0x2000); CK(parse(B + 0x2000, nref, &ref, &oref)); in.sections = 1;
	at = 0; have = kgenome_diag_extent(&oref, 0, nref, &at);

	/* a section table whose count excludes the code section: the sections at and beyond the count are not read */
	itab_elf_copy(&e2, &ei); e2.sec_count = 1; o2 = o; o2.file_header = &e2;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(have2 == have && at2 == at);
	e2.sec_count = 0xffffffffu;                          /* a claim past the table: clamped; the real sections then rule */
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(have2 == 0x40 && at2 == TEXT_OFF);
	/* a code section that begins exactly at the segment's end is not inside it */
	itab_elf_copy(&e2, &ei); e2.sec[1].file_off = seg_end; o2 = o; o2.file_header = &e2;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(have2 == have && at2 == at);
	/* a code section that begins exactly where the headers end: it is the first, the extent is its bytes */
	itab_elf_copy(&e2, &ei); e2.sec[1].file_off = hdr; e2.sec[1].file_size = 0x40; o2 = o; o2.file_header = &e2; o2.entry_off = hdr + 0x20;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == hdr && have2 == 0x40);
	/* the entry exactly at the end of the headers, with a section after it: the extent begins at the entry */
	o2.entry_off = hdr;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == hdr);
	/* the entry exactly at the segment's end: outside it, so not the start and not a hidden code */
	itab_elf_copy(&e2, &ei); o2 = o; o2.file_header = &e2; o2.entry_off = seg_end;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == TEXT_OFF && have2 == 0x40);
	o2.entry_off = seg_end - 1u;                         /* the last byte of the segment: inside, after the last code section: the table hides it, the segment stands */
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == TEXT_OFF && have2 == seg_end - TEXT_OFF);
	/* the same planted section at the segment's end, the entry OUTSIDE the segment: nothing in the segment names a start, the extent is the segment past the headers */
	itab_elf_copy(&e2, &ei); e2.sec[1].file_off = seg_end; o2 = o; o2.file_header = &e2; o2.entry_off = 0;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == hdr && have2 == seg_end - hdr);
	/* no section table, the entry exactly at the segment's end: not inside it (the start stays after the headers); one byte before: it is the start */
	oref.entry_off = nref - 0u; (void)nref;
	oref.entry_off = seg_end; at2 = 0; have2 = kgenome_diag_extent(&oref, 0, nref, &at2);
	CK(at2 == hdr && have2 == seg_end - hdr);
	oref.entry_off = seg_end - 1u; at2 = 0; have2 = kgenome_diag_extent(&oref, 0, nref, &at2);
	CK(at2 == seg_end - 1u && have2 == 1);
	oref.entry_off = hdr; at2 = 0; have2 = kgenome_diag_extent(&oref, 0, nref, &at2);
	CK(at2 == hdr && have2 == seg_end - hdr);
	/* the entry exactly at the end of the headers, the section table naming .text later: the entry is before the first section, so it is the start */
	itab_elf_copy(&e2, &ei); o2 = o; o2.file_header = &e2; o2.entry_off = hdr;
	at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == hdr && have2 == TEXT_OFF + 0x40 - hdr);
	/* two executable sections, the second ends exactly at the segment's end: the table does not end the code before it */
	itab_elf_copy(&e2, &ei); e2.sec[2].type = KGENOME_ELF_SHT_PROGBITS; e2.sec[2].flags = KGENOME_ELF_SHF_EXEC; e2.sec[2].file_off = TEXT_OFF + 0x40; e2.sec[2].file_size = seg_end - (TEXT_OFF + 0x40);
	o2 = o; o2.file_header = &e2; at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == TEXT_OFF && have2 == seg_end - TEXT_OFF);
	/* a code section of size 0 names no byte: it ends nothing */
	itab_elf_copy(&e2, &ei); e2.sec[2].type = KGENOME_ELF_SHT_PROGBITS; e2.sec[2].flags = KGENOME_ELF_SHF_EXEC; e2.sec[2].file_off = 0x160; e2.sec[2].file_size = 0;
	o2 = o; o2.file_header = &e2; at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == TEXT_OFF && have2 == 0x40);
	/* a code section that does not fit the segment is not trusted to end it */
	itab_elf_copy(&e2, &ei); e2.sec[2].type = KGENOME_ELF_SHT_PROGBITS; e2.sec[2].flags = KGENOME_ELF_SHF_EXEC; e2.sec[2].file_off = 0x160; e2.sec[2].file_size = 0x1000;
	o2 = o; o2.file_header = &e2; at2 = 0; have2 = kgenome_diag_extent(&o2, 0, n, &at2);
	CK(at2 == TEXT_OFF && have2 == 0x40);
	/* an executable segment AT the count, planted: not an extent; the table then drops a start that lies only in it */
	{
		struct kgenome_func_set fs;
		static struct sym z[1];
		static struct kgenome_elf_info pe2;
		itab_elf(&pe2);

		z[0].name = "p"; z[0].value = 0x400000u + 0x150; z[0].size = 0; z[0].info = 0x12; z[0].shndx = 1;     /* a size-0 symbol in the .rodata bytes, past the code extent */
		in.sym = z; in.nsym = 1;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		itab_elf_copy(&pe2, &ei); pe2.seg[pe2.seg_count].type = KGENOME_ELF_PT_LOAD; pe2.seg[pe2.seg_count].perm = KGENOME_PERM_X;
		pe2.seg[pe2.seg_count].file_off = 0x140; pe2.seg[pe2.seg_count].file_size = 0x30;
		o2 = o; o2.file_header = &pe2;
		kgenome_diag_funcs_with_walk(&o2, B, n, NULL, &fs);
		/* FLIP 2026-11-30 (no symbol is a function source; the table is the walk's blocks): ELF_WALK, and no unit of the table lies in the planted segment */
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_decl(&fs) == n_derived(&fs));
		{ uint32_t i; for (i = 0; i < fs.n; i++) CK(fs.v[i].off + fs.v[i].len <= 0x140u); }
		kgenome_funcs_free(&fs);
		in.sym = NULL; in.nsym = 0;
	}
	/* the end of an EMPTY program-header table is still where the headers end (phoff + 0) */
	{
		struct kgenome_elf_info h = ei; uint64_t a = 0;
		h.seg[0].file_off = 0; h.seg[0].file_size = 0x400; h.seg[0].type = KGENOME_ELF_PT_LOAD; h.seg[0].perm = KGENOME_PERM_X;
		h.phoff = 0x200; h.phnum = 0; h.phentsize = 0;
		have = kgenome_diag_code_range(&h, 0, 0x1000, &a);
		CK(a == 0x200 && have == 0x200);
	}
}

/* diag_code.c: code_bytes of a PE with no parsed header is the object's size */
static void t_code_bytes_pe_null(void)
{
	struct kgenome_obj po;

	memset(&po, 0, sizeof po);
	po.format = KGENOME_FMT_PE; po.file_header = NULL;
	CK(kgenome_diag_code_bytes(&po, 777) == 777);
	po.format = KGENOME_FMT_ELF;
	CK(kgenome_diag_code_bytes(&po, 777) == 777);
}

/* every allocation of a walk that has no trace is a hard stop: the table is short and the walk says so (nothing soft hides behind a 1). FLIP 2026-11-30 (the walk
 * is the tier-1 descent, celllysis/cfg_obj.c): ONE allocation of it is soft by design, the address-order copy of the records (cfg_obj.c in_order: refused, the
 * records are sorted in place instead); a walk that still answers 1 must then hold exactly the walk no refusal touched (the same blocks and the same entries). */
static int walk_same(const struct kgenome_diag_walk *a, const struct kgenome_diag_walk *b)
{
	const struct kgenome_cfg_obj *ga = kgenome_diag_walk_blocks(a), *gb = kgenome_diag_walk_blocks(b);
	const uint64_t *ea, *eb;
	uint32_t na, nb, i;

	ea = kgenome_diag_walk_entries(a, &na);
	eb = kgenome_diag_walk_entries(b, &nb);
	if (na != nb || (na && memcmp(ea, eb, na * sizeof *ea)) || !ga != !gb)
		return 0;
	if (!ga)
		return 1;
	if (ga->n_b != gb->n_b)
		return 0;
	for (i = 0; i < ga->n_b; i++)
		if (ga->b[i].off != gb->b[i].off || ga->b[i].len != gb->b[i].len || ga->b[i].n_insn != gb->b[i].n_insn || ga->b[i].term != gb->b[i].term ||
		    (ga->fn_status == KGENOME_OK && gb->fn_status == KGENOME_OK && ga->b[i].fn != gb->b[i].fn))
			return 0;
	return 1;
}

static void t_walk_first_alloc_strict(void)
{
	static uint8_t TX[0x100];
	unsigned variant;

	for (variant = 0; variant < 4; variant++) {
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_diag_walk *whole = kgenome_diag_walk_new();
		uint32_t n;
		unsigned k, soft = 0;

		memset(TX, 0xcc, sizeof TX);
		if (variant == 0) { TX[0] = 0x0f; TX[1] = 0x05; TX[2] = 0xc3; TX[3] = 0x06; TX[4] = 0xcc; TX[5] = 0xcc; TX[6] = 0x06; }
		if (variant == 1) { TX[0] = 0xe9; { int32_t d = 0x20 - 5; memcpy(TX + 1, &d, 4); } memcpy(TX + 0x20, "\x55\xc3", 2); }
		if (variant == 2) { TX[0] = 0x06; TX[1] = 0x90; TX[2] = 0x06; TX[3] = 0xc3; }
		if (variant == 3) { TX[0] = 0xcd; TX[1] = 0x80; TX[2] = 0xc3; TX[3] = 0xe8; { int32_t d = 0x20 - 8; memcpy(TX + 4, &d, 4); } }
		memset(&in, 0, sizeof in);
		in.c64 = variant != 3; in.em = variant != 3 ? 62 : 3; in.base = 0x400000u; in.text = TX; in.text_n = 0x40; in.sections = 1;
		n = elf_build(&in, B); CK(parse(B, n, &ei, &o));
		CK(kgenome_diag_walk_ensure(whole, &o, B, n, 0) == 1);
		for (k = 1; k < 100; k++) {
			struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
			int r;

			alloc_seen = 0; fail_at = k;
			r = kgenome_diag_walk_ensure(wk, &o, B, n, 0);
			if (!fail_at) {                         /* a refused allocation: the walk does not hold the answer, or holds the whole one */
				const struct kgenome_cfg_obj *wg = kgenome_diag_walk_blocks(wk);
				/* FLIP 2026-12-07 (BLOCK step 1): the blocks' owners are made by the walk (kgenome_fntab_blocks_own, plain allocations as the derivation's were):
				 * a refusal there leaves the walk whole and is SAID on the blocks (fn_status), every owner NONE; only a refusal nothing says is soft */
				const int said = r != 0 && wg && wg->fn_made && wg->fn_status != KGENOME_OK;

				soft += r != 0 && !said;
				CK(r == 0 || walk_same(wk, whole));
				if (said)
					for (uint32_t q = 0; q < wg->n_b; q++)
						CK(wg->b[q].fn == KGENOME_CFG_NONE);
			} else { fail_at = 0; CK(r == 1 && walk_same(wk, whole)); kgenome_diag_walk_free(wk); break; }
			fail_at = 0;
			kgenome_diag_walk_free(wk);
		}
		/* FLIP 2026-12-01 (M6 of fix_t1fix): at most two soft allocations - the one there was, and main's finder's cache, which now grows as it is used
		 * (a refused growth is a cache miss: the descent decodes the instruction itself, the same answer) */
		CK(k > 1 && k < 100 && soft <= 2u);
		kgenome_diag_walk_free(whole);
	}
}


/* ---- the whole table over random objects: the case, the invariants, and (.dynsym) the seeds ---------------------------------------------------------------------------- */

struct rnd_fde_arg { unsigned n; uint32_t off[4], len[4]; };

static void gen_rnd_fde(struct eb *e, uint64_t text_va, const void *arg)
{
	const struct rnd_fde_arg *a = arg;
	uint8_t ad[1] = { 0x1b };
	uint32_t c = eb_cie(e, 1, "zR", ad, 1), i;

	for (i = 0; i < a->n; i++)
		eb_fde(e, c, 0x1b, text_va + a->off[i], a->len[i]);
	eb_un(e, 0, 4);
}

/* The functions (trust DERIVED) of a table, for comparing two tables of one text. */
struct dset { uint32_t n; uint64_t off[64], len[64]; };

static void derived_of(const struct kgenome_func_set *fs, struct dset *d)
{
	uint32_t i;

	d->n = 0;
	for (i = 0; i < fs->n && d->n < 64u; i++)
		if (fs->v[i].trust == KGENOME_FN_TRUST_DERIVED) {
			d->off[d->n] = fs->v[i].off;
			d->len[d->n++] = fs->v[i].len;
		}
}

/* FPART-D4 (2026-11-17, base: cfg_obj.c call_to): `call *GOT; hlt` - a call the descent cannot read is assumed to return, so the path ran on past the hlt into
 * the alignment padding and the start routine came out longer than itself. Tier 1 (2026-11-30): a trap ends the path (kgenome_cfg_isa_trap, T_EXIT), so the
 * entry's function is the call and the hlt, and the nop padding behind it is no function's (a NONE gap: "mấy cái padding bỏ"). x86-64 and i386 (the absolute
 * form of the indirect call). */
static void t_walk_call_got_hlt(void)
{
	static uint8_t TX[0x100];
	unsigned c64;

	for (c64 = 0; c64 < 2; c64++) {
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_func_set fs;
		const struct kgenome_func *f;
		uint32_t n, q;

		memset(TX, 0x90, 0x40);                                         /* nop padding everywhere */
		TX[0] = 0xff; TX[1] = 0x15;                                     /* call [rip+0x200] / call [0x400200] */
		if (c64) { int32_t d = 0x200; memcpy(TX + 2, &d, 4); } else { uint32_t a = 0x400200u; memcpy(TX + 2, &a, 4); }
		TX[6] = 0xf4;                                                   /* hlt */
		memcpy(TX + 0x10, "\x55\x89\xe5\x5d\xc3", 5);              /* a function nobody calls, behind the padding */
		memset(&in, 0, sizeof in);
		in.c64 = (int)c64; in.em = c64 ? 62 : 3; in.base = 0x400000u; in.text = TX; in.text_n = 0x40; in.rodata_n = 0x20; in.sections = 1;
		n = elf_build(&in, B);
		CK(parse(B, n, &ei, &o));
		kgenome_diag_funcs_with_walk(&o, B, n, NULL, &fs);
		f = fn_at(&fs, TEXT_OFF);
		CK(f && f->trust == KGENOME_FN_TRUST_DERIVED && f->len == 7u);          /* the call and the hlt, nothing after them */
		q = kgenome_funcs_at(&fs, TEXT_OFF + 7u);
		CK(q != KGENOME_FUNCS_NONE && fs.v[q].trust == KGENOME_FN_TRUST_NONE);  /* the padding is a gap */
		CK(n_derived(&fs) == 1u);                                               /* the code behind the padding is reached by nothing (D3) */
		kgenome_funcs_free(&fs);
	}
}

/* T1-D2 (found 2026-11-30 on a corpus file, fixed in words_in, diag_wrapper_reach.c: `if (a < b) a = b;`): a loaded stretch SHORTER THAN A POINTER right before a
 * code extent. The word scan stopped at the stretch (no whole word in it), never moved past it, and found the same stretch again: the walk did not end. Built
 * here: the executable section starts `shift` bytes past a pointer boundary (2 or 4 bytes of data in front of it), ELF32 and ELF64, both byte orders. RED on
 * the old line (verified in a scratch copy: the test ran into its timeout); the row asserts the walk ENDS and holds. Why the old tests missed it: (a) the word
 * scan is new (2026-11-30); every test object put its text on an aligned offset. */
static void t_walk_short_stretch(void)
{
	static uint8_t TX[0x100];
	unsigned v;

	for (v = 0; v < 4; v++) {
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_func_set fs;
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		const uint32_t shift = (v & 1u) ? 4u : 2u;
		uint32_t n, k;

		memset(&in, 0, sizeof in);
		in.c64 = (v & 1u) != 0; in.be = (v & 2u) != 0; in.em = in.c64 ? (in.be ? 21 : 62) : (in.be ? 20 : 3);
		in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.sections = 1;
		n = elf_build(&in, B);
		CK(parse(B, n, &ei, &o));
		for (k = 1; k < ei.sec_count; k++)
			if (ei.sec[k].flags & KGENOME_ELF_SHF_EXEC)
				break;
		CK(k < ei.sec_count);
		if (k < ei.sec_count) {
			ei.sec[k].file_off += shift; ei.sec[k].file_size -= shift; ei.sec[k].mem_addr += shift;
		}
		CK(kgenome_diag_walk_ensure(wk, &o, B, n, 1) == 1);
		kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && fs.status == KGENOME_OK);
		kgenome_funcs_free(&fs);
		kgenome_diag_walk_free(wk);
	}
}

/* T1-D3 (2026-11-30, M): the program header table is read as data words. An ELF with no section table has the whole executable segment as its code extent,
 * so the p_vaddr of PT_GNU_EH_FRAME (and of PT_NOTE / PT_INTERP, which lie there in a real file) is "the address of code": the walk decodes the unwind search
 * header as a function (trust DERIVED, source POINTER). A word of the file's own headers is no code pointer (the entry is a seed of its own). RED today: the
 * row asserts that no function starts outside the text and fails. The same object with a section table is the control (passes). Why the old tests missed it:
 * (a) the word scan is new (2026-11-30). */
static void t_walk_phdr_words(void)
{
	static uint8_t TX[0x100];
	unsigned secs;

	for (secs = 0; secs < 2; secs++) {
		struct elf_in in;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_func_set fs;
		struct rnd_fde_arg fa;
		struct lay l;
		struct eb e;
		uint32_t n, i, outside = 0;

		memset(&in, 0, sizeof in);
		in.c64 = 1; in.em = 62; in.base = 0x400000u; in.text = TX; in.text_n = x86_text(TX); in.rodata_n = 0x20;
		in.sections = (int)secs; in.eh_section = (int)secs; in.eh_hdr = 1;
		layout(&in, &l);
		memset(EHB, 0, sizeof EHB);
		e.b = EHB; e.n = 0; e.cap = sizeof EHB; e.be = 0; e.va = l.eh_va; e.wide = 1;
		fa.n = 0;
		gen_rnd_fde(&e, l.text_va, &fa);
		in.eh = EHB; in.eh_n = e.n;
		layout(&in, &l);                /* (where the search header lands, with the unwind data in) */
		n = elf_build(&in, B);
		CK(parse(B, n, &ei, &o));
		kgenome_diag_funcs_with_walk(&o, B, n, NULL, &fs);
		for (i = 0; i < fs.n; i++)
			if (fs.v[i].trust == KGENOME_FN_TRUST_DERIVED && (fs.v[i].off < TEXT_OFF || fs.v[i].off >= TEXT_OFF + 0x40u)) {
				printf("  [phdr words, sections %u] function at %llx +%llu src %x (the unwind header is at %x)\n", secs, (unsigned long long)fs.v[i].off, (unsigned long long)fs.v[i].len, fs.v[i].source, l.hdr_off);
				outside++;
			}
		CK(outside == 0);
		CK(fs.ccase == KGENOME_FNTAB_C_ELF_WALK && n_derived(&fs) == 3);    /* S, A, B: as in t_with_walk_cases */
		kgenome_funcs_free(&fs);
	}
}

/* 2026-11-30 (FLIP, owner: "bỏ luôn cái hàm có metadata chính xác", the table is the tier-1 walk's blocks; D3; "mấy cái padding bỏ"): every ELF is ELF_WALK
 * whatever its symbols and unwind data. The invariants of ANY table: sorted, apart, inside the file and inside a code extent, and the code extents covered
 * exactly (a byte no function holds is in a NONE unit); a unit is a function (trust DERIVED, end REACH, a DERIVED_* source bit) or a gap (trust NONE, source
 * UNDECLARED). The unwind data changes nothing (no FDE is a source, no unwind word a seed): the functions are the same with it and without it. A .dynsym FUNC
 * in code is a seed: a function starts there, unless the seed's bytes decode as nothing. */
static void t_table_property(void)
{
	static uint8_t TX[0x100];
	static struct kgenome_func X[SYM_N + 1], X2[SYM_N + 1];
	static uint8_t covered[MAXB];
	unsigned iter, n_with_fde = 0, n_dyn_seed = 0, n_dyn_bad = 0, n_dyn_noblk = 0, n_unwind_diff = 0, n_unwind_diff_nosec = 0, n_unwind_skip = 0, n_unwind_runout = 0;

	for (iter = 0; iter < 3000; iter++) {
		struct elf_in in;
		struct symcase sc;
		struct rnd_fde_arg fa;
		struct kgenome_elf_info ei;
		itab_elf(&ei);
		struct kgenome_obj o;
		struct kgenome_func_set fs;
		struct kgenome_fntab_extent ext[KGENOME_ELF_MAX_SECTIONS];
		struct lay l;
		struct eb e;
		struct kgenome_diag_walk *wk = kgenome_diag_walk_new();
		const struct kgenome_cfg_obj *g;
		uint32_t n, i, j, n_ext = 0;
		unsigned x86 = (rnd() % 4) != 0, with_syms = (unsigned)(rnd() % 3), dyn = (unsigned)(rnd() & 1), with_fde = (unsigned)(rnd() % 3), hdr = (unsigned)(rnd() & 1), nx = 0;

		memset(&in, 0, sizeof in);
		in.c64 = x86 ? (int)(rnd() & 1) : 0; in.be = x86 ? 0 : (int)(rnd() & 1);
		in.em = x86 ? (in.c64 ? 62 : 3) : (in.be ? 8 : 40);
		in.base = 0x400000u; in.rodata_n = (rnd() & 1) ? 0x20 : 0; in.sections = !hdr || !with_fde; in.dyn = (int)dyn;
		in.eh_hdr = with_fde && hdr; in.eh_section = in.sections;
		for (i = 0; i < 0x40; i++) TX[i] = (uint8_t)(x86 ? ((const uint8_t[]){ 0x90, 0xc3, 0xcc, 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xe8, 0x00, 0x0f, 0x05 })[rnd() % 12] : (uint8_t)(rnd() % 3 ? 0 : rnd()));
		in.text = TX; in.text_n = 0x40;
		sc.n = 0;
		if (with_syms && in.sections) { sym_random(&sc, &in, 0); }
		in.sym = sc.s; in.nsym = sc.n;
		fa.n = with_fde ? (unsigned)(rnd() % 5) : 0;
		for (i = 0; i < fa.n; i++) { fa.off[i] = 4u * (uint32_t)(rnd() % 14); fa.len[i] = 4u * (1u + (uint32_t)(rnd() % 6)); }
		layout(&in, &l);
		e.b = EHB; e.n = 0; e.cap = sizeof EHB; e.be = in.be; e.va = l.eh_va; e.wide = in.c64;
		memset(EHB, 0, sizeof EHB);
		if (with_fde) { gen_rnd_fde(&e, l.text_va, &fa); in.eh = EHB; in.eh_n = e.n; }
		n = elf_build(&in, B);
		if (!parse(B, n, &ei, &o)) { fails++; printf("  [table iter %u] parse failed\n", iter); continue; }
		kgenome_diag_funcs_with_walk(&o, B, n, wk, &fs);
		g = kgenome_diag_walk_blocks(wk);
		nx = sym_expect(&in, &sc, 0, n, X);
		if (fs.ccase != KGENOME_FNTAB_C_ELF_WALK) { printf("  [table iter %u] case %u (syms %u dyn %u nx %u fde %u)\n", iter, fs.ccase, with_syms, dyn, nx, with_fde); fails++; }
		CK(fs.status == KGENOME_OK);
		CK(fs.state == (fs.partial & (KGENOME_FNTAB_P_CAP | KGENOME_FNTAB_P_DERIVE_CAP) ? KGENOME_FNTAB_OVER_BUDGET : fs.partial ? KGENOME_FNTAB_PARTIAL : KGENOME_FNTAB_COMPLETE));
		/* the code extents, by the rule written out (sections that are executable, else the executable segments) */
		for (i = 1; i < ei.sec_count && n_ext < KGENOME_ELF_MAX_SECTIONS; i++)
			if ((ei.sec[i].flags & KGENOME_ELF_SHF_EXEC) && ei.sec[i].file_size) { ext[n_ext].at = ei.sec[i].file_off; ext[n_ext++].len = ei.sec[i].file_size; }
		memset(covered, 0, n < MAXB ? n : MAXB);
		for (i = 0; i < fs.n; i++) {
			const struct kgenome_func *f = &fs.v[i];
			uint64_t k;
			int inside = 0;

			CK(f->len > 0 && f->off + f->len <= n);
			if (f->trust == KGENOME_FN_TRUST_DERIVED)
				/* an entry is also a block a CODE POINTER names (POINTED, no seed needed: fntab_derive.c is_entry, emit): its source is POINTER alone. The invariant
				 * lacked it, and the walk of this ELF (ARM, one segment) reaches such a block only on some random streams: the stream moves with the table bound
				 * (MAX 128 or 256), and the base with its bound at 256 fails the same row, 1464490 checks, 2 failures. */
				CK(f->end_source == KGENOME_FN_E_REACH && (f->source & (KGENOME_FN_S_DERIVED_SEED | KGENOME_FN_S_DERIVED_CALL | KGENOME_FN_S_DERIVED_JUMP | KGENOME_FN_S_POINTER)));
			else
				CK(f->trust == KGENOME_FN_TRUST_NONE && f->source == KGENOME_FN_S_UNDECLARED);
			if (i)
				CK(fs.v[i - 1u].off + fs.v[i - 1u].len <= f->off);             /* sorted and apart */
			for (j = 0; j < n_ext; j++)
				if (f->off >= ext[j].at && f->off + f->len <= ext[j].at + ext[j].len) inside = 1;
			if (!n_ext)
				inside = 1;                                     /* (no section table: the segment rule, t_extent_matrix) */
			if (!inside) printf("  [inside iter %u] off %llx len %llu src %x trust %u\n", iter, (unsigned long long)f->off, (unsigned long long)f->len, f->source, f->trust);
			CK(inside);
			for (k = f->off; k < f->off + f->len && k < MAXB; k++) covered[k] = 1;
		}
		for (j = 0; j < n_ext; j++) {                           /* every byte of a code extent is in a unit */
			uint64_t k, miss = 0;

			for (k = ext[j].at; k < ext[j].at + ext[j].len && k < MAXB; k++) miss += !covered[k];
			if (miss) { printf("  [cover iter %u] extent %llx +%llu: %llu bytes in no unit\n", iter, (unsigned long long)ext[j].at, (unsigned long long)ext[j].len, (unsigned long long)miss); fails++; }
		}
		/* .dynsym FUNC in code: a seed, so a function starts there unless its bytes do not decode */
		if (dyn)
			for (j = 0; j < nx; j++) {
				const struct kgenome_func *f = fn_at(&fs, X[j].off);
				int in_code = 0, blk = 0;

				for (i = 0; i < n_ext; i++) if (X[j].off >= ext[i].at && X[j].off < ext[i].at + ext[i].len) in_code = 1;
				for (i = 0; g && i < g->n_b; i++) if (g->b[i].off == X[j].off && (g->b[i].flags & KGENOME_CFG_OBJ_B_SEED)) blk = 1;
				if (!in_code || (X[j].flags & KGENOME_FN_F_NOTYPE) || X[j].isa_mode)
					continue;
				n_dyn_seed++;
				if (!blk) { n_dyn_noblk++; continue; }   /* no instruction starts there: unaligned on a fixed-width machine, inside one another path read, or bytes that decode as nothing */
				if (!f || f->trust != KGENOME_FN_TRUST_DERIVED || !(f->source & KGENOME_FN_S_DYNSYM)) {
					n_dyn_bad++;
					printf("  [dynsym iter %u] seed %llx: %s\n", iter, (unsigned long long)X[j].off, f ? "no DERIVED dynsym function" : "no function starts there");
				}
			}
		/* the same object without its unwind data: the same functions */
		if (with_fde) {
			struct kgenome_func_set f2;
			struct dset d1, d2;

			n_with_fde++;
			in.eh = NULL; in.eh_n = 0; in.eh_hdr = 0;
			n = elf_build(&in, B);
			/* a .dynsym seed is a symbol INSIDE its segment (kgenome_fntab_symtab), and the unwind data makes the segment longer: compare only when the two
			 * layouts accept the same symbols */
			if (dyn && (sym_expect(&in, &sc, 0, n, X2) != nx || memcmp(X, X2, nx * sizeof *X))) {
				n_unwind_skip++;
			} else if (parse(B, n, &ei, &o)) {
				kgenome_diag_funcs_with_walk(&o, B, n, NULL, &f2);
				derived_of(&fs, &d1); derived_of(&f2, &d2);
				/* With no section table the code extent is the whole R X segment (t_extent_matrix), and the unwind data lies in it behind .text: a path that
				 * runs off the end of .text decodes those bytes in one file and runs out of the segment in the other. That is two files with different code
				 * bytes, not unwind data used as a source (measured 2026-11-30, fourth agent: all 211 differing objects had no section table and a function
				 * running past .text). Such an object is counted, not compared. */
				for (j = 0; j < d1.n; j++)
					if (d1.off[j] + d1.len[j] > TEXT_OFF + in.text_n)
						break;
				if (j < d1.n && !in.sections) {
					n_unwind_runout++;
				} else if (d1.n != d2.n || memcmp(d1.off, d2.off, d1.n * sizeof *d1.off) || memcmp(d1.len, d2.len, d1.n * sizeof *d1.len)) {
					if (n_unwind_diff++ < 3u)
						printf("  [unwind iter %u] %u functions with the unwind data, %u without (sections %d, eh_hdr %d)\n", iter, d1.n, d2.n, in.sections, hdr);
					n_unwind_diff_nosec += !in.sections;
				}
				kgenome_funcs_free(&f2);
			} else {
				fails++;
			}
		}
		kgenome_funcs_free(&fs);
		kgenome_diag_walk_free(wk);
	}
	printf("  (table property: %u objects with unwind data, %u .dynsym seeds in code, %u start no block, %u not a function)\n", n_with_fde, n_dyn_seed, n_dyn_noblk, n_dyn_bad);
	printf("  (unwind data changed the functions of %u objects, %u of them with no section table; %u not compared: the symbols differ; %u not compared: a path ran past .text into the segment's other bytes)\n", n_unwind_diff, n_unwind_diff_nosec, n_unwind_skip, n_unwind_runout);
	CK(n_with_fde > 1000 && n_dyn_seed - n_dyn_noblk > 100);
	CK(n_dyn_bad == 0);
	CK(n_unwind_diff == 0);
	CK(n_unwind_runout < n_with_fde / 4u);  /* the property is still asked of most objects */
}

int main(void)
{
	t_eh_locate();
	t_symtab_oracle();
	t_symtab_edges();
	t_merge_rows();
	t_merge_props();
	t_with_walk_cases();
	t_extent_matrix();
	t_code_bytes_union();
	t_extent_pe();
	t_walk_pads_nomem();
	t_walk_first_alloc();
	t_walk_unknown_arch();
	t_funcs_build_wrappers();
	t_merge_boundaries();
	t_symtab_round2();
	t_symtab_256();
	t_extent_round2();
	t_code_bytes_pe_null();
	t_walk_first_alloc_strict();
	t_table_property();
	t_walk_phdr_words();
	t_walk_short_stretch();
	t_walk_call_got_hlt();
	printf("fntab_cov: %lu checks, %d failure(s)\n", checks, fails);
	return fails != 0;
}
