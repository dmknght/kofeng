/*
 * adv_kit.h - the shared kit of the ADVERSARIAL WALK tests (adv_*.c, owner's list of 2026-12-01: "A. Tầng decode" .. "G. Khác biệt giữa các bản build").
 *
 * Every object is ASSEMBLED HERE from bytes the test names (an x86 / x86-64 assembler with labels, ARM / MIPS / PPC words written from the manuals) and written
 * into an ELF or a PE by the writers below; nothing is a sample's bytes. The object is then read through the lib's own path - the image parser, the walk
 * (kgenome_diag_walk_ensure, the tier-1 descent), the function table (kgenome_diag_funcs_with_walk) - and every row asserts the CORRECT outcome the owner's
 * row names under "Kế tiếp" (or the rule of kofeng/CLAUDE.md that applies). A row the engine does not meet yet stays a FAILING row with its id
 * (ADV-<section><n>): its assertion is never weakened to pass. Each failing check prints what the engine answered (the current outcome).
 *
 * ROWS: ROW_BEGIN(id, text) .. ROW_END(); CKR(cond, fmt, ...) marks the open row failed. main() ends with adv_summary(): one line per row, PASS, FAIL,
 * KNOWN-FAIL or FIXED (see KNOWN FAILURES below), and the exit status is non-zero when a row not in the known list failed or a known row passed.
 * Header only, every helper static. Scratch: none (all in memory).
 */
#ifndef KGENOME_TESTS_ADV_KIT_H
#define KGENOME_TESTS_ADV_KIT_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <celllysis/cfg.h>
#include <celllysis/decode.h>
#include <genotype/image/obj.h>
#include <genotype/image/elf_image.h>
#include <genotype/image/pe_image.h>
#include <genotype/image/funcs.h>
#include <genotype/image/fntab.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_private.h>
#include "../../info_itab.h"

#define ADV_UNUSED __attribute__((unused))

/* ---- rows ---------------------------------------------------------------------------------------------------- */

struct adv_row { char id[24]; char what[120]; int fail; unsigned long checks; };
static struct adv_row g_rows[256];
static unsigned g_nrows;
static int g_fails;
static unsigned long g_checks;
static struct adv_row *g_row;

static ADV_UNUSED void ROW_BEGIN(const char *id, const char *what)
{
	unsigned i;

	for (i = 0; i < g_nrows; i++)
		if (!strcmp(g_rows[i].id, id)) {
			g_row = &g_rows[i];
			return;
		}
	if (g_nrows == sizeof g_rows / sizeof *g_rows) {
		g_row = NULL;
		return;
	}
	g_row = &g_rows[g_nrows++];
	memset(g_row, 0, sizeof *g_row);
	snprintf(g_row->id, sizeof g_row->id, "%s", id);
	snprintf(g_row->what, sizeof g_row->what, "%s", what);
}

static ADV_UNUSED void ROW_END(void) { g_row = NULL; }

/*
 * KNOWN FAILURES (coordinator, 2026-12-01: every row is merged, the gate must stay usable while rows fail). Each test file names its failing rows and the
 * known-defect id of the sink each one pins (adv_known_set, once, at the top of main). A check of a known row that fails prints `KNOWN-FAIL <id>` with what
 * the engine returned and does not fail the binary; a known row that PASSES prints `FIXED <id>` and DOES fail it, so the list cannot go stale and the
 * patch that fixes a sink removes the row from the list (and the known-defect comment) in the same change. A row not in the list fails as before. The
 * assertions themselves are never changed by the list.
 */
struct adv_known { const char *row, *id; };
static const struct adv_known *g_known;
static unsigned g_nknown;
static unsigned long g_known_fails;

static ADV_UNUSED void adv_known_set(const struct adv_known *k, unsigned n)
{
	g_known = k;
	g_nknown = n;
}

static ADV_UNUSED const char *adv_known_id(const char *row)
{
	unsigned i;

	for (i = 0; row && i < g_nknown; i++)
		if (!strcmp(g_known[i].row, row))
			return g_known[i].id;
	return NULL;
}

static ADV_UNUSED void adv_fail(const char *file, int line, const char *cond, const char *fmt, ...)
{
	va_list ap;
	const char *kid = g_row ? adv_known_id(g_row->id) : NULL;

	if (kid)
		printf("  KNOWN-FAIL %s [%s] %s:%d  %s  ", kid, g_row->id, file, line, cond);
	else
		printf("  FAIL [%s] %s:%d  %s  ", g_row ? g_row->id : "-", file, line, cond);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	if (kid)
		g_known_fails++;
	else
		g_fails++;
	if (g_row)
		g_row->fail = 1;
}

#define CKR(c, ...) do { g_checks++; if (g_row) g_row->checks++; if (!(c)) adv_fail(__FILE__, __LINE__, #c, __VA_ARGS__); } while (0)

static ADV_UNUSED int adv_summary(const char *file)
{
	unsigned i, nf = 0;

	unsigned nk = 0, nfixed = 0;

	for (i = 0; i < g_nrows; i++) {
		const char *kid = adv_known_id(g_rows[i].id);

		if (kid && g_rows[i].fail) {
			printf("ROW %-10s KNOWN-FAIL %s  (%lu checks)  %s\n", g_rows[i].id, kid, g_rows[i].checks, g_rows[i].what);
			nk++;
		} else if (kid) {
			printf("ROW %-10s FIXED %s: remove it from the known list (and the known-defect comment)  %s\n", g_rows[i].id, kid, g_rows[i].what);
			nfixed++;
		} else {
			printf("ROW %-10s %s  (%lu checks)  %s\n", g_rows[i].id, g_rows[i].fail ? "FAIL" : "PASS", g_rows[i].checks, g_rows[i].what);
			nf += (unsigned)g_rows[i].fail;
		}
	}
	for (i = 0; i < g_nknown; i++) {
		unsigned j, seen = 0;

		for (j = 0; j < g_nrows; j++)
			seen |= !strcmp(g_rows[j].id, g_known[i].row);
		if (!seen) {
			printf("KNOWN %s (%s) names no row that ran: remove it from the known list\n", g_known[i].row, g_known[i].id);
			nfixed++;
		}
	}
	printf("%s: %u rows, %u failing, %u known failures, %u fixed, %lu checks, %d failed checks, %lu known-failed checks\n", file, g_nrows, nf, nk, nfixed,
	       g_checks, g_fails, g_known_fails);
	return g_fails || nfixed ? 1 : 0;
}

/* ---- an x86 assembler with labels ------------------------------------------------------------------------------ */

#define ASM_LAB 96u
#define ASM_FIX 1024u
enum { FX_REL8, FX_REL32, FX_ABS32, FX_ABS64 };
struct fixup { uint32_t at; uint8_t kind, lab; int64_t add; };
struct as {
	uint8_t *b;
	uint32_t n, cap;
	uint64_t va0;                   /* the address of b[0] */
	int64_t lab[ASM_LAB];           /* -1: not placed */
	struct fixup fx[ASM_FIX];
	uint32_t nfx;
	int bad;                        /* a fixup out of range, a label never placed, an overflow */
};

static ADV_UNUSED void as_init(struct as *a, uint32_t cap, uint64_t va0)
{
	unsigned i;

	memset(a, 0, sizeof *a);
	a->b = calloc(1, cap);
	a->cap = cap;
	a->va0 = va0;
	for (i = 0; i < ASM_LAB; i++)
		a->lab[i] = -1;
}

static ADV_UNUSED void as_free(struct as *a) { free(a->b); a->b = NULL; }

static ADV_UNUSED void as_byte(struct as *a, uint8_t v)
{
	if (a->n >= a->cap) {
		a->bad = 1;
		return;
	}
	a->b[a->n++] = v;
}

/* E(a, n, b0, b1, ...): n literal bytes */
static ADV_UNUSED void E(struct as *a, unsigned n, ...)
{
	va_list ap;
	unsigned i;

	va_start(ap, n);
	for (i = 0; i < n; i++)
		as_byte(a, (uint8_t)va_arg(ap, int));
	va_end(ap);
}

static ADV_UNUSED void as_u32(struct as *a, uint32_t v) { unsigned i; for (i = 0; i < 4; i++) as_byte(a, (uint8_t)(v >> (8 * i))); }
static ADV_UNUSED void as_u64(struct as *a, uint64_t v) { unsigned i; for (i = 0; i < 8; i++) as_byte(a, (uint8_t)(v >> (8 * i))); }
static ADV_UNUSED void as_fill(struct as *a, uint32_t n, uint8_t v) { while (n--) as_byte(a, v); }
static ADV_UNUSED void as_align(struct as *a, uint32_t al, uint8_t v) { while (a->n % al) as_byte(a, v); }
static ADV_UNUSED void L(struct as *a, unsigned id) { if (id < ASM_LAB) a->lab[id] = a->n; else a->bad = 1; }
static ADV_UNUSED uint32_t LOFF(const struct as *a, unsigned id) { return (uint32_t)a->lab[id]; }

static ADV_UNUSED void as_fix(struct as *a, uint8_t kind, unsigned id, int64_t add)
{
	if (a->nfx == ASM_FIX || id >= ASM_LAB) {
		a->bad = 1;
		return;
	}
	a->fx[a->nfx].at = a->n;
	a->fx[a->nfx].kind = kind;
	a->fx[a->nfx].lab = (uint8_t)id;
	a->fx[a->nfx].add = add;
	a->nfx++;
	switch (kind) {
	case FX_REL8: as_byte(a, 0); break;
	case FX_ABS64: as_u64(a, 0); break;
	default: as_u32(a, 0); break;
	}
}

/* the usual shapes (the same bytes in 32- and 64-bit mode unless said) */
static ADV_UNUSED void J8(struct as *a, uint8_t op, unsigned id) { as_byte(a, op); as_fix(a, FX_REL8, id, 0); }        /* jcc rel8, jmp rel8 (EB), jecxz */
static ADV_UNUSED void JCC32(struct as *a, uint8_t cc, unsigned id) { as_byte(a, 0x0f); as_byte(a, (uint8_t)(0x80 | cc)); as_fix(a, FX_REL32, id, 0); }
static ADV_UNUSED void JMP32(struct as *a, unsigned id) { as_byte(a, 0xe9); as_fix(a, FX_REL32, id, 0); }
static ADV_UNUSED void CALL32(struct as *a, unsigned id) { as_byte(a, 0xe8); as_fix(a, FX_REL32, id, 0); }
static ADV_UNUSED void PUSHL(struct as *a, unsigned id) { as_byte(a, 0x68); as_fix(a, FX_ABS32, id, 0); }                /* push imm32 = the label's address */
static ADV_UNUSED void MOVL(struct as *a, uint8_t reg, unsigned id) { as_byte(a, (uint8_t)(0xb8 + reg)); as_fix(a, FX_ABS32, id, 0); }   /* mov r32, label */
static ADV_UNUSED void RET(struct as *a) { as_byte(a, 0xc3); }
static ADV_UNUSED void NOP(struct as *a) { as_byte(a, 0x90); }
/* a function that does something and returns: push ebp; mov ebp,esp; xor eax,eax; inc eax (two-byte form, valid in both modes); pop ebp; ret */
static ADV_UNUSED void BODY(struct as *a) { E(a, 9, 0x55, 0x89, 0xe5, 0x31, 0xc0, 0xff, 0xc0, 0x5d, 0xc3); }
#define BODY_LEN 9u

/* Resolve every fixup. 1 when everything was placed and fits. */
static ADV_UNUSED int as_done(struct as *a)
{
	uint32_t i;

	for (i = 0; i < a->nfx; i++) {
		const struct fixup *f = &a->fx[i];
		int64_t t, rel;

		if (a->lab[f->lab] < 0) {
			a->bad = 1;
			continue;
		}
		t = a->lab[f->lab] + f->add;
		switch (f->kind) {
		case FX_REL8:
			rel = t - (int64_t)(f->at + 1u);
			if (rel < -128 || rel > 127)
				a->bad = 1;
			a->b[f->at] = (uint8_t)rel;
			break;
		case FX_REL32:
			rel = t - (int64_t)(f->at + 4u);
			a->b[f->at] = (uint8_t)rel; a->b[f->at + 1] = (uint8_t)(rel >> 8); a->b[f->at + 2] = (uint8_t)(rel >> 16); a->b[f->at + 3] = (uint8_t)(rel >> 24);
			break;
		case FX_ABS32: {
			const uint64_t va = a->va0 + (uint64_t)t;
			unsigned k;

			for (k = 0; k < 4; k++)
				a->b[f->at + k] = (uint8_t)(va >> (8 * k));
			break;
		}
		default: {
			const uint64_t va = a->va0 + (uint64_t)t;
			unsigned k;

			for (k = 0; k < 8; k++)
				a->b[f->at + k] = (uint8_t)(va >> (8 * k));
			break;
		}
		}
	}
	return !a->bad;
}

/* ---- the ELF writer --------------------------------------------------------------------------------------------- */

#define ADV_BASE    0x400000ull
#define ADV_TEXT    0x1000u     /* file offset of .text; its address is ADV_BASE + ADV_TEXT */
#define ADV_INTERP  0x200u      /* "/lib/ld.so" inside the first segment */

struct esym { const char *name; uint64_t value; uint64_t size; uint8_t info; uint16_t shndx; };     /* shndx 1 = .text, 2 = .rodata, 3 = .data */
#define STT_FUNC_G 0x12u        /* GLOBAL FUNC */
#define STT_OBJ_G  0x11u        /* GLOBAL OBJECT */

struct elf_spec {
	int c64, be;
	uint16_t em;
	uint32_t e_flags;
	const uint8_t *text; uint32_t text_n;
	const uint8_t *ro;   uint32_t ro_n;     /* a second PT_LOAD, R */
	const uint8_t *data; uint32_t data_n;   /* a third PT_LOAD, RW */
	int64_t entry;                          /* offset in .text of the entry (0 = the first byte) */
	int entry_abs;                          /* 1: `entry_va` is e_entry as written (an entry in the header, outside every segment, ...) */
	uint64_t entry_va;
	int static_exe;                         /* 1: no PT_INTERP (a static executable: the walk reads a library anchor) */
	int no_sections;                        /* 1: e_shnum = 0, no section table */
	uint64_t text_sh_flags;                 /* 0: SHF_ALLOC|SHF_EXECINSTR (6) */
	int64_t text_sh_size;                   /* 0: text_n; otherwise the size the section header declares */
	uint32_t seg0_flags;                    /* 0: R X (5) */
	const struct esym *sym; unsigned nsym;  /* .symtab */
	uint32_t init_array_at, init_array_n;   /* a section .init_array over data[at .. at + n * ptr) (n 0: none) */
	uint32_t dynamic_at, dynamic_n;         /* PT_DYNAMIC over data[at .. at + n * 2 * ptr) (n 0: none) */
	int ro_is_eh;                           /* 1: the second section is .eh_frame (the R segment's bytes are unwind data), not .rodata */
	uint32_t ro_sh_off, ro_sh_size;         /* non-zero: the second section's header lies - this file offset and size (it may overlap .text) */
};

struct elf_lay { uint32_t ro_off, data_off, end; uint64_t ro_va, data_va; };

static ADV_UNUSED uint32_t al_up(uint32_t v, uint32_t a) { return (v + a - 1u) & ~(a - 1u); }

static ADV_UNUSED void elf_layout(const struct elf_spec *s, struct elf_lay *l)
{
	l->ro_off = al_up(ADV_TEXT + s->text_n, 0x1000u);
	l->data_off = al_up(l->ro_off + (s->ro_n ? s->ro_n : 0u), 0x1000u);
	l->end = l->data_off + s->data_n;
	l->ro_va = ADV_BASE + l->ro_off;
	l->data_va = ADV_BASE + l->data_off;
}

struct bw { uint8_t *b; int be; };
static ADV_UNUSED void bw16(struct bw *w, uint32_t at, uint32_t v) { w->b[at + (w->be ? 1u : 0u)] = (uint8_t)v; w->b[at + (w->be ? 0u : 1u)] = (uint8_t)(v >> 8); }
static ADV_UNUSED void bw32(struct bw *w, uint32_t at, uint32_t v) { int i; for (i = 0; i < 4; i++) w->b[at + (uint32_t)(w->be ? 3 - i : i)] = (uint8_t)(v >> (8 * i)); }
static ADV_UNUSED void bw64(struct bw *w, uint32_t at, uint64_t v) { int i; for (i = 0; i < 8; i++) w->b[at + (uint32_t)(w->be ? 7 - i : i)] = (uint8_t)(v >> (8 * i)); }
static ADV_UNUSED void bwp(struct bw *w, int c64, uint32_t at, uint64_t v) { if (c64) bw64(w, at, v); else bw32(w, at, (uint32_t)v); }

/* Writes the ELF; *n its size. The caller frees. */
static ADV_UNUSED uint8_t *elf_write(const struct elf_spec *s, uint32_t *n)
{
	struct elf_lay l;
	const int c64 = s->c64;
	const uint32_t ehsz = c64 ? 64u : 52u, phsz = c64 ? 56u : 32u, shsz = c64 ? 64u : 40u, symsz = c64 ? 24u : 16u, ps = c64 ? 8u : 4u;
	uint32_t nph = 0, ph = ehsz, cap, sh_at, shn = 0, symtab_off = 0, strtab_off = 0, strtab_n = 0, shstr_off, at;
	uint8_t *b;
	struct bw w;
	static const char shstr[] = "\0.text\0.rodata\0.data\0.init_array\0.symtab\0.strtab\0.shstrtab\0.eh_frame";
	/* names: .text 1, .rodata 7, .data 15, .init_array 21, .symtab 33, .strtab 41, .shstrtab 49, .eh_frame 59 */

	elf_layout(s, &l);
	cap = l.end + 0x4000u + s->nsym * (symsz + 64u);
	b = calloc(1, cap);
	w.b = b;
	w.be = s->be;
	memcpy(b, "\177ELF", 4);
	b[4] = c64 ? 2 : 1;
	b[5] = s->be ? 2 : 1;
	b[6] = 1;
	bw16(&w, 16, 2);
	bw16(&w, 18, s->em);
	bw32(&w, 20, 1);
	bwp(&w, c64, 24, s->entry_abs ? s->entry_va : ADV_BASE + ADV_TEXT + (uint64_t)s->entry);
	bwp(&w, c64, 28 + (c64 ? 4u : 0u), ph);
	bw32(&w, c64 ? 48 : 36, s->e_flags);
	bw16(&w, c64 ? 52 : 40, ehsz);
	bw16(&w, c64 ? 54 : 42, phsz);
	memcpy(b + ADV_INTERP, "/lib/ld.so", 11);
	memcpy(b + ADV_TEXT, s->text, s->text_n);
	if (s->ro_n)
		memcpy(b + l.ro_off, s->ro, s->ro_n);
	if (s->data_n)
		memcpy(b + l.data_off, s->data, s->data_n);
#define PH(type, flags, off, va, fsz, msz) do { \
	const uint32_t o_ = ph + nph * phsz; \
	if (c64) { bw32(&w, o_, type); bw32(&w, o_ + 4, flags); bw64(&w, o_ + 8, off); bw64(&w, o_ + 16, va); bw64(&w, o_ + 24, va); \
		   bw64(&w, o_ + 32, fsz); bw64(&w, o_ + 40, msz); bw64(&w, o_ + 48, 0x1000); } \
	else { bw32(&w, o_, type); bw32(&w, o_ + 4, (uint32_t)(off)); bw32(&w, o_ + 8, (uint32_t)(va)); bw32(&w, o_ + 12, (uint32_t)(va)); \
	       bw32(&w, o_ + 16, (uint32_t)(fsz)); bw32(&w, o_ + 20, (uint32_t)(msz)); bw32(&w, o_ + 24, flags); bw32(&w, o_ + 28, 0x1000); } \
	nph++; } while (0)
	if (!s->static_exe)
		PH(3u, 4u, ADV_INTERP, ADV_BASE + ADV_INTERP, 11u, 11u);
	PH(1u, s->seg0_flags ? s->seg0_flags : 5u, 0u, ADV_BASE, ADV_TEXT + s->text_n, ADV_TEXT + s->text_n);
	if (s->ro_n)
		PH(1u, 4u, l.ro_off, l.ro_va, s->ro_n, s->ro_n);
	if (s->data_n)
		PH(1u, 6u, l.data_off, l.data_va, s->data_n, s->data_n);
	if (s->dynamic_n)
		PH(2u, 6u, l.data_off + s->dynamic_at, l.data_va + s->dynamic_at, s->dynamic_n * 2u * ps, s->dynamic_n * 2u * ps);
#undef PH
	bw16(&w, c64 ? 56 : 44, nph);
	if (s->no_sections) {
		*n = l.end;
		return b;
	}
	at = l.end;
	if (s->nsym) {
		uint32_t k;

		symtab_off = al_up(at, 8u);
		strtab_off = symtab_off + (s->nsym + 1u) * symsz;
		strtab_n = 1;
		for (k = 0; k < s->nsym; k++) {
			const struct esym *y = &s->sym[k];
			const uint32_t o = symtab_off + (k + 1u) * symsz;
			const size_t ln = strlen(y->name) + 1u;

			memcpy(b + strtab_off + strtab_n, y->name, ln);
			bw32(&w, o, strtab_n);
			if (c64) {
				b[o + 4] = y->info; bw16(&w, o + 6, y->shndx); bw64(&w, o + 8, y->value); bw64(&w, o + 16, y->size);
			} else {
				bw32(&w, o + 4, (uint32_t)y->value); bw32(&w, o + 8, (uint32_t)y->size); b[o + 12] = y->info; bw16(&w, o + 14, y->shndx);
			}
			strtab_n += (uint32_t)ln;
		}
		at = strtab_off + strtab_n;
	}
	shstr_off = at;
	memcpy(b + shstr_off, shstr, sizeof shstr);
	at = shstr_off + (uint32_t)sizeof shstr;
	sh_at = al_up(at, 8u);
#define SEC(name, type, flags, addr, off, size, link, info, entsz) do { \
	const uint32_t o_ = sh_at + shn * shsz; \
	bw32(&w, o_, name); bw32(&w, o_ + 4, type); \
	if (c64) { bw64(&w, o_ + 8, flags); bw64(&w, o_ + 16, addr); bw64(&w, o_ + 24, off); bw64(&w, o_ + 32, size); bw32(&w, o_ + 40, link); \
		   bw32(&w, o_ + 44, info); bw64(&w, o_ + 48, 1); bw64(&w, o_ + 56, entsz); } \
	else { bw32(&w, o_ + 8, (uint32_t)(flags)); bw32(&w, o_ + 12, (uint32_t)(addr)); bw32(&w, o_ + 16, off); bw32(&w, o_ + 20, size); \
	       bw32(&w, o_ + 24, link); bw32(&w, o_ + 28, info); bw32(&w, o_ + 32, 1); bw32(&w, o_ + 36, entsz); } \
	shn++; } while (0)
	SEC(0, 0, 0, 0, 0, 0, 0, 0, 0);
	SEC(1, 1, s->text_sh_flags ? s->text_sh_flags : 6u, ADV_BASE + ADV_TEXT, ADV_TEXT, (uint32_t)(s->text_sh_size ? s->text_sh_size : s->text_n), 0, 0, 0);
	if (s->ro_sh_size)
		SEC(s->ro_is_eh ? 59 : 7, 1, 2, ADV_BASE + s->ro_sh_off, s->ro_sh_off, s->ro_sh_size, 0, 0, 0);     /* index 2, lying */
	else
		SEC(s->ro_is_eh ? 59 : 7, 1, 2, l.ro_va, l.ro_off, s->ro_n, 0, 0, 0);                    /* index 2 (size 0 when there is none) */
	SEC(15, 1, 3, l.data_va, l.data_off, s->data_n, 0, 0, 0);             /* index 3 */
	if (s->init_array_n)
		SEC(21, 14, 3, l.data_va + s->init_array_at, l.data_off + s->init_array_at, s->init_array_n * ps, 0, 0, ps);
	if (s->nsym) {
		const uint32_t strx = shn + 1u;

		SEC(33, 2, 0, 0, symtab_off, (s->nsym + 1u) * symsz, strx, 1, symsz);
		SEC(41, 3, 0, 0, strtab_off, strtab_n, 0, 0, 0);
	}
	SEC(49, 3, 0, 0, shstr_off, (uint32_t)sizeof shstr, 0, 0, 0);
#undef SEC
	bwp(&w, c64, c64 ? 40 : 32, sh_at);
	bw16(&w, c64 ? 58 : 46, shsz);
	bw16(&w, c64 ? 60 : 48, shn);
	bw16(&w, c64 ? 62 : 50, shn - 1u);
	*n = sh_at + shn * shsz;
	(void)cap;
	return b;
}

/* ---- the PE writer ---------------------------------------------------------------------------------------------- */

#define PE_IB32 0x400000ull
#define PE_IB64 0x140000000ull
#define PE_TEXT_RVA  0x1000u
#define PE_RDATA_RVA 0x10000u
#define PE_DATA_RVA  0x20000u

struct pe_spec {
	int plus;                               /* PE32+ (x64) */
	int dll;
	const uint8_t *text; uint32_t text_n;   /* at PE_TEXT_RVA, file 0x400 */
	const uint8_t *rdata; uint32_t rdata_n; /* at PE_RDATA_RVA */
	const uint8_t *data; uint32_t data_n;   /* at PE_DATA_RVA, RW */
	uint32_t entry_rva;                     /* 0 is written as 0 (a DLL with no entry) */
	uint32_t dir_rva[16], dir_size[16];     /* data directories, as given */
	uint32_t text_ch;                       /* 0: code, execute, read */
};

static ADV_UNUSED uint64_t pe_ib(const struct pe_spec *s) { return s->plus ? PE_IB64 : PE_IB32; }

static ADV_UNUSED void le(uint8_t *p, uint64_t v, unsigned n) { unsigned i; for (i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8u * i)); }

static ADV_UNUSED uint8_t *pe_write(const struct pe_spec *s, uint32_t *n)
{
	const uint32_t lfanew = 0x80, opt = lfanew + 24u, optsz = s->plus ? 240u : 224u, dirs = opt + (s->plus ? 112u : 96u), sect = opt + optsz;
	const uint32_t traw = 0x400u, tsz = al_up(s->text_n ? s->text_n : 1u, 0x200u);
	const uint32_t rraw = traw + tsz, rsz = al_up(s->rdata_n ? s->rdata_n : 1u, 0x200u);
	const uint32_t draw = rraw + rsz, dsz = al_up(s->data_n ? s->data_n : 1u, 0x200u);
	const uint32_t total = draw + dsz;
	uint8_t *b = calloc(1, total), *h;
	unsigned i;

	b[0] = 'M'; b[1] = 'Z';
	le(b + 0x3c, lfanew, 4);
	memcpy(b + lfanew, "PE\0\0", 4);
	le(b + lfanew + 4, s->plus ? 0x8664u : 0x14cu, 2);
	le(b + lfanew + 6, 3, 2);
	le(b + lfanew + 20, optsz, 2);
	le(b + lfanew + 22, s->dll ? 0x2102u : (s->plus ? 0x22u : 0x102u), 2);
	le(b + opt, s->plus ? 0x20bu : 0x10bu, 2);
	le(b + opt + 4, tsz, 4);
	le(b + opt + 16, s->entry_rva, 4);
	le(b + opt + 20, PE_TEXT_RVA, 4);
	if (s->plus) {
		le(b + opt + 24, PE_IB64, 8);
	} else {
		le(b + opt + 24, PE_RDATA_RVA, 4);
		le(b + opt + 28, PE_IB32, 4);
	}
	le(b + opt + 32, 0x1000, 4);
	le(b + opt + 36, 0x200, 4);
	le(b + opt + 40, 6, 2);
	le(b + opt + 48, 6, 2);
	le(b + opt + 56, PE_DATA_RVA + 0x10000u, 4);
	le(b + opt + 60, 0x400, 4);
	le(b + opt + 68, 3, 2);
	if (s->plus) {
		le(b + opt + 72, 0x100000, 8); le(b + opt + 80, 0x1000, 8); le(b + opt + 88, 0x100000, 8); le(b + opt + 96, 0x1000, 8);
		le(b + opt + 108, 16, 4);
	} else {
		le(b + opt + 72, 0x100000, 4); le(b + opt + 76, 0x1000, 4); le(b + opt + 80, 0x100000, 4); le(b + opt + 84, 0x1000, 4);
		le(b + opt + 92, 16, 4);
	}
	for (i = 0; i < 16; i++) {
		le(b + dirs + i * 8u, s->dir_rva[i], 4);
		le(b + dirs + i * 8u + 4u, s->dir_size[i], 4);
	}
	h = b + sect;
	memcpy(h, ".text", 5); le(h + 8, al_up(s->text_n ? s->text_n : 1u, 0x1000u), 4); le(h + 12, PE_TEXT_RVA, 4); le(h + 16, tsz, 4); le(h + 20, traw, 4);
	le(h + 36, s->text_ch ? s->text_ch : 0x60000020u, 4);
	h += 40;
	memcpy(h, ".rdata", 6); le(h + 8, al_up(s->rdata_n ? s->rdata_n : 1u, 0x1000u), 4); le(h + 12, PE_RDATA_RVA, 4); le(h + 16, rsz, 4); le(h + 20, rraw, 4);
	le(h + 36, 0x40000040u, 4);
	h += 40;
	memcpy(h, ".data", 5); le(h + 8, al_up(s->data_n ? s->data_n : 1u, 0x1000u), 4); le(h + 12, PE_DATA_RVA, 4); le(h + 16, dsz, 4); le(h + 20, draw, 4);
	le(h + 36, 0xc0000040u, 4);
	memcpy(b + traw, s->text, s->text_n);
	if (s->rdata_n)
		memcpy(b + rraw, s->rdata, s->rdata_n);
	if (s->data_n)
		memcpy(b + draw, s->data, s->data_n);
	*n = total;
	return b;
}

/* file offset of a .text RVA in a pe_write image */
#define PE_TOFF(rva) (0x400u + ((rva) - PE_TEXT_RVA))

/* ---- reading an object through the lib ----------------------------------------------------------------------- */

struct wres {
	uint8_t *img;
	uint32_t n;
	struct kgenome_elf_info ei;
	struct kgenome_pe_info pi;
	struct kgenome_obj o;
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	struct kgenome_func_set fs;
	int parsed, walked;
};

/* Parse, walk (with the trace) and make the function table. Takes ownership of `img`. */
static ADV_UNUSED void w_read(struct wres *r, uint8_t *img, uint32_t n, int pe)
{
	memset(r, 0, sizeof *r);
	itab_elf(&r->ei);
	itab_pe(&r->pi);   /* the view members are the caller's tables: bound to this instance */
	r->img = img;
	r->n = n;
	if (pe) {
		r->parsed = kgenome_pe_image_parse(kof_buf_make(img, n), itab_pe(&r->pi), &r->o);
		r->o.file_header = &r->pi;
	} else {
		r->parsed = kgenome_elf_image_parse(kof_buf_make(img, n), itab_elf(&r->ei), &r->o);
		r->o.file_header = &r->ei;
	}
	r->o.obj_size = n;
	if (!r->parsed)
		return;
	r->wk = kgenome_diag_walk_new();
	r->walked = kgenome_diag_walk_ensure(r->wk, &r->o, img, n, 1);
	r->g = kgenome_diag_walk_blocks(r->wk);
	kgenome_diag_funcs_with_walk(&r->o, img, n, r->wk, &r->fs);
}

static ADV_UNUSED void w_free(struct wres *r)
{
	kgenome_funcs_free(&r->fs);
	if (r->wk)
		kgenome_diag_walk_free(r->wk);
	free(r->img);
	memset(r, 0, sizeof *r);
}

static ADV_UNUSED void w_elf(struct wres *r, const struct elf_spec *s)
{
	uint32_t n;
	uint8_t *b = elf_write(s, &n);

	w_read(r, b, n, 0);
}

static ADV_UNUSED void w_pe(struct wres *r, const struct pe_spec *s)
{
	uint32_t n;
	uint8_t *b = pe_write(s, &n);

	w_read(r, b, n, 1);
}

/* a block starts at file offset `off` */
static ADV_UNUSED int blk_starts(const struct wres *r, uint64_t off)
{
	uint32_t i;

	for (i = 0; r->g && i < r->g->n_b; i++)
		if (r->g->b[i].off == off)
			return 1;
	return 0;
}

/* an instruction the walk read starts at `off` (decoded again here, by the test, along each block: the test's oracle of the block's rhythm) */
static ADV_UNUSED int insn_read_at(const struct wres *r, uint64_t off)
{
	uint32_t i;

	for (i = 0; r->g && i < r->g->n_b; i++) {
		const struct kgenome_cfg_obj_block *b = &r->g->b[i];
		uint64_t p = b->off;
		uint32_t k;

		if (off < b->off || off >= b->off + b->len)
			continue;
		for (k = 0; k < b->n_insn && p < b->off + b->len; k++) {
			struct kgenome_cell_insn in;
			uint32_t ln;

			if (p == off)
				return 1;
			ln = kgenome_cell_decode(r->o.arch, kgenome_obj_big_endian(&r->o), r->img + p, (uint32_t)(r->n - p), 0, &in);
			if (!ln)
				break;
			p += ln;
		}
	}
	return 0;
}

/* the block whose first byte is `off`, or NULL */
static ADV_UNUSED const struct kgenome_cfg_obj_block *blk_of(const struct wres *r, uint64_t off)
{
	uint32_t i;

	for (i = 0; r->g && i < r->g->n_b; i++)
		if (r->g->b[i].off == off)
			return &r->g->b[i];
	return NULL;
}

/* a FUNCTION (trust HIGH or DERIVED) starts at `off` */
static ADV_UNUSED const struct kgenome_func *fn_start(const struct wres *r, uint64_t off)
{
	const uint32_t k = kgenome_funcs_start(&r->fs, off);

	if (k == KGENOME_FUNCS_NONE)
		return NULL;
	if (r->fs.v[k].trust != KGENOME_FN_TRUST_HIGH && r->fs.v[k].trust != KGENOME_FN_TRUST_DERIVED)
		return NULL;
	return &r->fs.v[k];
}

/* the function starting at `fn` holds byte `off` in one of its ranges */
static ADV_UNUSED int fn_holds(const struct wres *r, uint64_t fn, uint64_t off)
{
	const uint32_t k = kgenome_funcs_start(&r->fs, fn);
	uint32_t j, nr;

	if (k == KGENOME_FUNCS_NONE)
		return 0;
	nr = kgenome_funcs_n_ranges(&r->fs, k);
	for (j = 0; j < nr; j++) {
		const struct kgenome_func_range g = kgenome_funcs_range(&r->fs, k, j);

		if (off >= g.off && off < g.off + g.len)
			return 1;
	}
	return 0;
}

/* the last byte (exclusive) of the function's first range, 0 when none starts there */
static ADV_UNUSED uint64_t fn_end(const struct wres *r, uint64_t fn)
{
	const uint32_t k = kgenome_funcs_start(&r->fs, fn);

	return k == KGENOME_FUNCS_NONE ? 0 : r->fs.v[k].off + r->fs.v[k].len;
}

static ADV_UNUSED void w_dump(const struct wres *r)
{
	uint32_t i;

	if (!r->g)
		return;
	printf("    walk: status %d, %u blocks, %llu insn, %u loose, %u entries\n", (int)r->g->status, r->g->n_b, (unsigned long long)r->g->n_insn, r->g->n_loose,
	       r->g->n_e);
	for (i = 0; i < r->g->n_b && i < 64u; i++)
		printf("      blk %#llx len %u insn %u term %u stop %u flags %#x\n", (unsigned long long)r->g->b[i].off, r->g->b[i].len, r->g->b[i].n_insn,
		       r->g->b[i].term, r->g->b[i].stop, r->g->b[i].flags);
	for (i = 0; i < r->g->n_loose && i < 32u; i++)
		printf("      loose from %#llx to %#llx why %u\n", (unsigned long long)r->g->loose[i].from, (unsigned long long)r->g->loose[i].target, r->g->loose[i].why);
	for (i = 0; i < r->fs.n && i < 64u; i++)
		printf("      fn %#llx len %llu trust %u src %#x flags %#x isa %u\n", (unsigned long long)r->fs.v[i].off, (unsigned long long)r->fs.v[i].len,
		       r->fs.v[i].trust, r->fs.v[i].source, r->fs.v[i].flags, r->fs.v[i].isa_mode);
}

/* x86 ELF of one text: the two modes every row runs in */
static ADV_UNUSED void x86_spec(struct elf_spec *s, int c64, const struct as *a)
{
	memset(s, 0, sizeof *s);
	s->c64 = c64;
	s->em = c64 ? 62u : 3u;
	s->text = a->b;
	s->text_n = a->n;
}

#define TOFF(a, id) (ADV_TEXT + LOFF((a), (id)))        /* file offset of a text label in an elf_write image */
static ADV_UNUSED const char *mname(int c64) { return c64 ? "x86-64" : "i386"; }

#endif /* KGENOME_TESTS_ADV_KIT_H */
