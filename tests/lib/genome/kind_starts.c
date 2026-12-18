/*
 * kind_starts.c - WHAT AN OBJECT IS AND WHERE IT STARTS (elf_kind.c, pe_kind.c), attacked (owner 2026-11-23: "dispatch cho
 * PE và ELF ... kiểm tra luôn bug hay thiếu test coverage").
 *
 *   select      both pure tables, EXHAUSTIVELY against an oracle written here as a lookup (not as the same branches), and
 *               a MUTANT check: each oracle row flipped in turn must be caught by the comparison (a wrong table row fails)
 *   matrix      constructed ELF64 headers: e_type x PT_INTERP x e_entry zero/nonzero x PT_DYNAMIC x .modinfo, parsed;
 *               the kind and the whole start list (sources, order, addresses) against the tables
 *   pie         DT_FLAGS_1 DF_1_PIE, and a DYN with no PT_DYNAMIC: PIE_STATIC, entry first
 *   hostile     constructor pointers 0, all-ones, outside every segment (counted in n_bad, never listed); DT_INIT_ARRAY
 *               past the file; DT_INIT_ARRAYSZ 2^62 (bounded by the file, terminates); 20 constructors (16 kept, `cut`);
 *               every truncation of a full header; e_phnum 0xffff; the big-endian twin reads the same list
 *   lkm         ET_REL + .modinfo + struct module: LKM with its init and exit, read from the relocations of .gnu.linkonce.this_module (named symbols,
 *               the section's symbol + addend as strip leaves it, renamed symbols: the same starts); without .modinfo: REL, no start; an init in a
 *               section that is not code: counted, not listed (E18)
 *   walk        (E18) the walk's seeds by kind: a module whose only way in is its init has a walk; a plain object is read from its relocations; the
 *               stripped and renamed twins of a REL and an LKM, and the .symtab twins of every linked kind, have the same walk blocks
 *   pe          PE32+: IMAGE_FILE_DLL x NATIVE x entry zero/nonzero x CLI header (none / mixed / IL-only) x TLS: the kind,
 *               the subtype axis, the start list; a TLS array with no terminator (bounded, `cut`); a callback outside code
 *   gate        the shape fires and the list decides: a library with a constructor opens (refused RAN); one with nothing to
 *               start answers NO with REFUSED_NO_ENTRY; the PE twins
 *   run         the ELF run starts at the library's constructor, the PE run at the TLS callback
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <genotype/image/fntab.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_private.h>      /* kgenome_diag_walk_blocks (white box) */
#include "../../info_itab.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

/* ---- byte writers, either order ---- */
static int g_be;
static void w16(uint8_t *p, uint64_t v) { if (g_be) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; } else { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); } }
static void w32(uint8_t *p, uint64_t v) { if (g_be) { w16(p, v >> 16); w16(p + 2, v); } else { w16(p, v); w16(p + 2, v >> 16); } }
static void w64(uint8_t *p, uint64_t v) { if (g_be) { w32(p, v >> 32); w32(p + 4, v); } else { w32(p, v); w32(p + 4, v >> 32); } }

/* ============================================================== the tables */

/* The ELF oracle, as a lookup: index [etype 0..4][interp][dynamic][df1][modinfo]. */
static unsigned elf_oracle(unsigned et, int interp, int dyn, int df1, int mod)
{
	switch (et) {
	case 1: return mod ? KGENOME_ELF_K_LKM : KGENOME_ELF_K_REL;
	case 2: return interp ? KGENOME_ELF_K_EXEC_DYN : KGENOME_ELF_K_EXEC;
	case 3: {
		static const unsigned t[2][2][2] = {                   /* [interp][dyn][df1] */
			{ { KGENOME_ELF_K_PIE_STATIC, KGENOME_ELF_K_PIE_STATIC }, { KGENOME_ELF_K_SHARED, KGENOME_ELF_K_PIE_STATIC } },
			{ { KGENOME_ELF_K_PIE, KGENOME_ELF_K_PIE }, { KGENOME_ELF_K_PIE, KGENOME_ELF_K_PIE } } };
		return t[interp][dyn][df1];
	}
	default: return KGENOME_ELF_K_NONE;
	}
}

static const uint16_t etypes[] = { 0, 1, 2, 3, 4, 5, 0xfe00, 0xffff };
#define N_ET (sizeof etypes / sizeof etypes[0])
#define N_ROWS (N_ET * 16u)

static unsigned elf_row(unsigned r, struct kgenome_elf_kind_probe *p)
{
	memset(p, 0, sizeof *p);
	p->e_type = etypes[r / 16u];
	p->has_interp = (uint8_t)(r & 1u);
	p->has_dynamic = (uint8_t)((r >> 1) & 1u);
	p->df1_pie = (uint8_t)((r >> 2) & 1u);
	p->has_modinfo = (uint8_t)((r >> 3) & 1u);
	return elf_oracle(p->e_type, p->has_interp, p->has_dynamic, p->df1_pie, p->has_modinfo);
}

/* How many rows disagree when the oracle's answer for row `flip` is replaced by `with` (flip == N_ROWS: none). */
static unsigned elf_mismatch(unsigned flip, unsigned with)
{
	unsigned r, bad = 0;

	for (r = 0; r < N_ROWS; r++) {
		struct kgenome_elf_kind_probe p;
		unsigned want = elf_row(r, &p);

		if (r == flip)
			want = with;
		if ((unsigned)kgenome_elf_kind_select(&p) != want)
			bad++;
	}
	return bad;
}

static unsigned pe_oracle(int valid, int native, int dll, int il)
{
	if (!valid) return KGENOME_PE_K_NONE;
	if (native) return KGENOME_PE_K_SYS;
	if (il) return dll ? KGENOME_PE_K_MANAGED_DLL : KGENOME_PE_K_MANAGED_EXE;
	return dll ? KGENOME_PE_K_DLL : KGENOME_PE_K_EXE;
}

static unsigned pe_mismatch(unsigned flip, unsigned with)
{
	unsigned r, bad = 0;

	for (r = 0; r < 16u; r++) {
		struct kgenome_pe_kind_probe p;
		unsigned want;

		memset(&p, 0, sizeof p);
		p.valid = (uint8_t)(r & 1u);
		p.subsystem_native = (uint8_t)((r >> 1) & 1u);
		p.dll = (uint8_t)((r >> 2) & 1u);
		p.clr_ilonly = (uint8_t)((r >> 3) & 1u);
		want = r == flip ? with : pe_oracle(p.valid, p.subsystem_native, p.dll, p.clr_ilonly);
		if ((unsigned)kgenome_pe_kind_select(&p) != want)
			bad++;
	}
	return bad;
}

static void t_select(void)
{
	unsigned r, k;

	CK(elf_mismatch(N_ROWS, 0) == 0);
	CK(pe_mismatch(16u, 0) == 0);
	CK(kgenome_elf_kind_select(NULL) == KGENOME_ELF_K_NONE);
	CK(kgenome_pe_kind_select(NULL) == KGENOME_PE_K_NONE);
	/* the mutants: every row, every other answer - each must be caught */
	for (r = 0; r < N_ROWS; r++) {
		struct kgenome_elf_kind_probe p;
		unsigned right = elf_row(r, &p);

		for (k = 0; k < KGENOME_ELF_K_COUNT; k++)
			if (k != right)
				CK(elf_mismatch(r, k) == 1);
	}
	for (r = 0; r < 16u; r++)
		for (k = 0; k < KGENOME_PE_K_COUNT; k++)
			if (k != pe_oracle((int)(r & 1u), (int)((r >> 1) & 1u), (int)((r >> 2) & 1u), (int)((r >> 3) & 1u)))
				CK(pe_mismatch(r, k) == 1);
	/* the axis a pack stores follows the kind */
	CK(kgenome_pe_kind_axis(KGENOME_PE_K_SYS) == KGENOME_PE_SYS);
	CK(kgenome_pe_kind_axis(KGENOME_PE_K_DLL) == KGENOME_PE_DLL && kgenome_pe_kind_axis(KGENOME_PE_K_MANAGED_DLL) == KGENOME_PE_DLL);
	CK(kgenome_pe_kind_axis(KGENOME_PE_K_EXE) == KGENOME_PE_EXE && kgenome_pe_kind_axis(KGENOME_PE_K_MANAGED_EXE) == KGENOME_PE_EXE);
	CK(kgenome_pe_kind_axis(KGENOME_PE_K_NONE) == KGENOME_PE_EXE);
	/* names: every value has one, out of range is "-" */
	for (k = 0; k < KGENOME_ELF_K_COUNT; k++)
		CK(strcmp(kgenome_elf_kind_name(k), "-") != 0);
	for (k = 0; k < KGENOME_PE_K_COUNT; k++)
		CK(strcmp(kgenome_pe_kind_name(k), "-") != 0);
	CK(!strcmp(kgenome_elf_kind_name(KGENOME_ELF_K_COUNT), "-") && !strcmp(kgenome_pe_kind_name(99), "-"));
	for (k = KGENOME_START_ENTRY; k <= KGENOME_START_TLS; k++)
		CK(strcmp(kgenome_start_src_name(k), "-") != 0);
	CK(!strcmp(kgenome_start_src_name(0), "-") && !strcmp(kgenome_start_src_name(99), "-"));
	/* the predicates are tables over the kind */
	for (k = 0; k < KGENOME_ELF_K_COUNT; k++) {
		CK(kgenome_elf_kind_relocatable(k) == (k == KGENOME_ELF_K_REL || k == KGENOME_ELF_K_LKM));
		CK(kgenome_elf_kind_interp(k) == (k == KGENOME_ELF_K_EXEC_DYN || k == KGENOME_ELF_K_PIE));
		CK(kgenome_elf_kind_pic(k) == (k == KGENOME_ELF_K_PIE || k == KGENOME_ELF_K_PIE_STATIC || k == KGENOME_ELF_K_SHARED));
		CK(kgenome_elf_kind_program(k) == (k >= KGENOME_ELF_K_EXEC && k <= KGENOME_ELF_K_PIE_STATIC));
	}
}

/* ============================================================== ELF bytes */

/*
 * One ELF64 (LE or BE), x86-64, 0x4000 bytes:
 *   0x0000 ehdr, 0x0040 phdrs
 *   PT_LOAD R+X  off 0x0000 va 0x400000 size 0x2000   (code: nops from 0x1000)
 *   PT_LOAD R+W  off 0x2000 va 0x402000 size 0x1000   (dynamic table at 0x2000, arrays at 0x2400.., interp string 0x2800)
 *   [PT_INTERP]  off 0x2800
 *   [PT_DYNAMIC] off 0x2000 size 0x100
 *   sections (when `mod`): null, .text, .modinfo, .shstrtab at 0x3000..
 */
#define ESZ 0x4000u
#define VA  0x400000ull
enum { CT_INIT = 0x401010, CT_A0 = 0x401020, CT_A1 = 0x401030, CT_PRE = 0x401040, CT_ENTRY = 0x401000 };

struct eopt {
	uint16_t et;
	int interp, dyn, df1, mod, be;
	uint64_t entry;
	int n_ctor;                 /* constructors in the init array (default 2, at CT_A0, CT_A1) */
	uint64_t arr_addr, arr_size;/* overrides when non zero */
	int bad_ctors;              /* add 0, all-ones and an unmapped pointer to the array */
	uint16_t phnum_claim;       /* overrides when non zero */
};

static uint32_t build_elf(uint8_t *f, const struct eopt *o)
{
	uint8_t *ph;
	uint16_t nph = 2;
	uint64_t d = 0x2000, arr = 0x2400;
	int i, k = 0;

	g_be = o->be;
	memset(f, 0, ESZ);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = (uint8_t)(o->be ? 2 : 1); f[6] = 1;
	w16(f + 16, o->et);
	w16(f + 18, 62);
	w32(f + 20, 1);
	w64(f + 24, o->entry);
	w64(f + 32, 64);
	w16(f + 52, 64);
	w16(f + 54, 56);
	ph = f + 64;
	w32(ph, 1); w32(ph + 4, 5); w64(ph + 8, 0); w64(ph + 16, VA); w64(ph + 24, VA); w64(ph + 32, 0x2000); w64(ph + 40, 0x2000); w64(ph + 48, 0x1000);
	ph += 56;
	w32(ph, 1); w32(ph + 4, 6); w64(ph + 8, 0x2000); w64(ph + 16, VA + 0x2000); w64(ph + 24, VA + 0x2000); w64(ph + 32, 0x1000); w64(ph + 40, 0x1000); w64(ph + 48, 0x1000);
	ph += 56;
	if (o->interp) {
		w32(ph, 3); w32(ph + 4, 4); w64(ph + 8, 0x2800); w64(ph + 16, VA + 0x2800); w64(ph + 24, VA + 0x2800); w64(ph + 32, 16); w64(ph + 40, 16);
		memcpy(f + 0x2800, "/lib/ld.so.1", 13);
		ph += 56; nph++;
	}
	if (o->dyn) {
		int n = o->n_ctor ? o->n_ctor : 2;

		w32(ph, 2); w32(ph + 4, 6); w64(ph + 8, 0x2000); w64(ph + 16, VA + 0x2000); w64(ph + 24, VA + 0x2000); w64(ph + 32, 0x100); w64(ph + 40, 0x100);
		ph += 56; nph++;
		w64(f + d, 12); w64(f + d + 8, CT_INIT); d += 16;
		w64(f + d, 32); w64(f + d + 8, VA + 0x2600); d += 16;           /* DT_PREINIT_ARRAY */
		w64(f + d, 33); w64(f + d + 8, 8); d += 16;
		w64(f + 0x2600, CT_PRE);
		w64(f + d, 25); w64(f + d + 8, o->arr_addr ? o->arr_addr : VA + arr); d += 16;
		for (i = 0; i < n; i++)
			w64(f + arr + 8u * (unsigned)k++, (uint64_t)CT_A0 + 0x10u * (unsigned)i);
		if (o->bad_ctors) {
			w64(f + arr + 8u * (unsigned)k++, 0);
			w64(f + arr + 8u * (unsigned)k++, UINT64_MAX);
			w64(f + arr + 8u * (unsigned)k++, 0x7700000000ull);
		}
		w64(f + d, 27); w64(f + d + 8, o->arr_size ? o->arr_size : 8u * (unsigned)k); d += 16;
		if (o->df1) {
			w64(f + d, 0x6ffffffb); w64(f + d + 8, 0x08000000); d += 16;
		}
	}
	w16(f + 56, o->phnum_claim ? o->phnum_claim : nph);
	for (i = 0x1000; i < 0x1800; i++)
		f[i] = 0x90;
	f[0x17ff] = 0xc3;
	if (o->mod) {
		/* section table at 0x3100: null, .text (exec, at 0x1000), .modinfo, .shstrtab */
		static const char names[] = "\0.text\0.modinfo\0.shstrtab";
		uint8_t *sh = f + 0x3100;

		memcpy(f + 0x3000, names, sizeof names);
		w64(f + 40, 0x3100);
		w16(f + 58, 64);
		w16(f + 60, 4);
		w16(f + 62, 3);
		sh += 64;
		w32(sh, 1); w32(sh + 4, 1); w64(sh + 8, 6); w64(sh + 24, 0x1000); w64(sh + 32, 0x800);
		sh += 64;
		w32(sh, 7); w32(sh + 4, 1); w64(sh + 8, 2); w64(sh + 24, 0x2c00); w64(sh + 32, 16);
		memcpy(f + 0x2c00, "license=GPL", 12);
		sh += 64;
		w32(sh, 16); w32(sh + 4, 3); w64(sh + 24, 0x3000); w64(sh + 32, sizeof names);
	}
	return ESZ;
}

static int parse_elf(const uint8_t *f, uint32_t n, struct kgenome_elf_info *e, struct kgenome_obj *o)
{
	memset(e, 0, sizeof *e);
	memset(o, 0, sizeof *o);
	return kgenome_elf_image_parse(kof_buf_make(f, n), itab_elf(e), o);
}

/* The list the tables say for this header. */
static uint32_t elf_expect(const struct eopt *o, unsigned kind, uint64_t *at, uint8_t *src)
{
	uint32_t n = 0;
	int dyn_arrays = o->dyn;

	if (kgenome_elf_kind_program(kind)) {
		if (o->entry) { at[n] = o->entry; src[n++] = KGENOME_START_ENTRY; }
		if (dyn_arrays) {
			at[n] = CT_PRE; src[n++] = KGENOME_START_PREINIT;
			at[n] = CT_INIT; src[n++] = KGENOME_START_INIT;
			at[n] = CT_A0; src[n++] = KGENOME_START_INITARR;
			at[n] = CT_A1; src[n++] = KGENOME_START_INITARR;
		}
	} else if (kind == KGENOME_ELF_K_SHARED) {
		at[n] = CT_INIT; src[n++] = KGENOME_START_INIT;
		at[n] = CT_A0; src[n++] = KGENOME_START_INITARR;
		at[n] = CT_A1; src[n++] = KGENOME_START_INITARR;
		if (o->entry) { at[n] = o->entry; src[n++] = KGENOME_START_ENTRY; }
	}
	return n;
}

static void t_matrix(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	itab_elf(&e);
	struct kgenome_obj ob;
	static const uint16_t ets[] = { 1, 2, 3, 4 };
	unsigned a, b, c, d, m, cases = 0;

	for (a = 0; a < 4; a++)
	for (b = 0; b < 2; b++)          /* PT_INTERP */
	for (c = 0; c < 2; c++)          /* e_entry */
	for (d = 0; d < 2; d++)          /* PT_DYNAMIC */
	for (m = 0; m < 2; m++) {        /* .modinfo */
		struct eopt o;
		uint64_t at[16];
		uint8_t src[16];
		uint32_t n, i;
		unsigned want;

		memset(&o, 0, sizeof o);
		o.et = ets[a]; o.interp = (int)b; o.entry = c ? CT_ENTRY : 0; o.dyn = (int)d; o.mod = (int)m;
		build_elf(f, &o);
		CK(parse_elf(f, ESZ, &e, &ob));
		want = elf_oracle(o.et, o.interp, o.dyn, 0, o.mod);
		if (e.kind != want)
			printf("  et %u interp %u entry %u dyn %u mod %u: kind %u want %u\n", o.et, b, c, d, m, e.kind, want);
		CK(e.kind == want);
		n = elf_expect(&o, want, at, src);
		CK(e.starts.n == n && !e.starts.cut && e.starts.n_bad == 0);
		for (i = 0; i < n && i < e.starts.n; i++)
			CK(e.starts.v[i].at == at[i] && e.starts.v[i].src == src[i]);
		/* the anomalies that depended on e_type now depend on the kind: the same answers */
		CK(!!(e.anomalies & KGENOME_ELF_ANOM_ENTRY_ZERO) == (o.et == 2 && !o.entry));
		CK(!(e.anomalies & KGENOME_ELF_ANOM_NO_LOAD_SEGMENT));
		/* the prefilter's axis stays e_type verbatim */
		CK(ob.subtype == o.et);
		cases++;
	}
	CK(cases == 64u);
}

static void t_pie(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	itab_elf(&e);
	struct kgenome_obj ob;
	struct eopt o;

	memset(&o, 0, sizeof o);
	o.et = 3; o.dyn = 1; o.df1 = 1; o.entry = CT_ENTRY;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_PIE_STATIC);
	CK(e.starts.n == 5 && e.starts.v[0].src == KGENOME_START_ENTRY && e.starts.v[1].src == KGENOME_START_PREINIT);
	/* the same object without DF_1_PIE is a library: its constructors first, its entry last */
	o.df1 = 0;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_SHARED);
	CK(e.starts.n == 4 && e.starts.v[0].src == KGENOME_START_INIT && e.starts.v[3].src == KGENOME_START_ENTRY);
}

static void t_hostile(void)
{
	static uint8_t f[ESZ], be[ESZ];
	static struct kgenome_elf_info e, e2;
	itab_elf(&e);
	itab_elf(&e2);
	struct kgenome_obj ob;
	struct eopt o;
	uint32_t i, cut;

	/* zero, all-ones, unmapped: counted, never listed */
	memset(&o, 0, sizeof o);
	o.et = 3; o.dyn = 1; o.bad_ctors = 1;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_SHARED && e.starts.n == 3 && e.starts.n_bad == 3);
	/* the sentinels are refused for what they are, not only because no segment holds them: an executable PT_LOAD at the top of
	 * the address space makes all-ones and all-ones-but-bit-0 addresses of code (kills the mutant that drops the sentinel test) */
	{
		uint8_t *ph = f + 64 + 56 * 3;

		w16(f + 56, 4);
		w32(ph, 1); w32(ph + 4, 5); w64(ph + 8, 0x1000); w64(ph + 16, 0xfffffffffffff000ull); w64(ph + 24, 0xfffffffffffff000ull);
		w64(ph + 32, 0x1000); w64(ph + 40, 0x1000); w64(ph + 48, 0x1000);
		w64(f + 0x2400 + 8 * 3, UINT64_MAX - 1u);   /* the zero slot becomes ones-but-bit-0 */
		CK(parse_elf(f, ESZ, &e, &ob));
		CK(e.kind == KGENOME_ELF_K_SHARED && e.starts.n == 3 && e.starts.n_bad == 3);
	}
	/* the array's address past the file: one refusal, the rest of the list stands */
	o.bad_ctors = 0; o.arr_addr = VA + 0x900000;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.starts.n == 1 && e.starts.v[0].src == KGENOME_START_INIT && e.starts.n_bad == 1);
	/* a size of 2^62: read as far as the file holds it, and it ends; the zero words past the array are refused and counted, and
	 * the one word there that does name code (the preinit array's) is taken - the declared size said it was in the array */
	o.arr_addr = 0; o.arr_size = 1ull << 62;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.starts.n == 4 && e.starts.v[3].at == CT_PRE && e.starts.n_bad > 0 && e.starts.n_bad <= ESZ / 8u);
	/* 20 constructors: 16 kept, the cap said */
	o.arr_size = 0; o.n_ctor = 20;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.starts.n == KGENOME_STARTS_MAX && e.starts.cut == 1);
	/* the big-endian twin reads the same list */
	o.n_ctor = 0; o.entry = CT_ENTRY; o.interp = 1;
	build_elf(f, &o);
	o.be = 1;
	build_elf(be, &o);
	CK(parse_elf(f, ESZ, &e, &ob) && parse_elf(be, ESZ, &e2, &ob));
	CK(e.kind == KGENOME_ELF_K_PIE && e2.kind == e.kind && e2.starts.n == e.starts.n && e.starts.n == 5);
	for (i = 0; i < e.starts.n; i++)
		CK(e2.starts.v[i].at == e.starts.v[i].at && e2.starts.v[i].src == e.starts.v[i].src);
	/* every truncation: never more than the full list, never a start past what the file holds of the arrays */
	o.be = 0;
	build_elf(f, &o);
	for (cut = 0; cut <= ESZ; cut += (cut < 0x200u ? 1u : 0x40u)) {
		static uint8_t t[ESZ];

		memcpy(t, f, cut);
		(void)parse_elf(t, cut, &e, &ob);
		CK(e.starts.n <= 5 && !e.starts.cut);
		if (cut < 4)
			CK(e.kind == KGENOME_ELF_K_NONE && e.starts.n == 0);
	}
	/* e_phnum 0xffff: the table is clamped and read as far as the file holds it */
	o.phnum_claim = 0xffff;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.starts.n <= KGENOME_STARTS_MAX);
}

/* ---- a kernel module, and a plain object file (E18: their starts and their walk come from their RELOCATIONS) ---- */

/* The .text of both (at 0x100): f `push rbp; mov rbp,rsp; pop rbp; ret` at +0, init `call f; xor eax,eax; ret` at +0x10 (the call's bytes are the relocation's
 * hole), exit `ret` at +0x20, g `nop; ret` at +0x28 (named by a word of .data in a REL), dead `nop; ret` at +0x30 (named by nothing). */
#define KO_TEXT 0x100u
struct kopt {
	int mod;                    /* .modinfo and .gnu.linkonce.this_module: an LKM */
	int init, exit;             /* struct module's init / exit relocations */
	int call;                   /* .rela.text: init's call of f */
	int data;                   /* .rela.data: a word of .data names g */
	int sym;                    /* 0: named FUNC symbols; 1: what `strip` leaves (the section's symbol + addend); 2: named, but every name changed */
	int text_exec;              /* .text is code (0: a module whose init lies in data) */
};

static uint32_t build_rel(uint8_t *f, const struct kopt *o)
{
	static const char shs[] = "\0.text\0.data\0.modinfo\0.symtab\0.strtab\0.shstrtab\0.gnu.linkonce.this_module\0.rela.gnu.linkonce.this_module\0.rela.text\0.rela.data";
	static const char str0[] = "\0f\0g\0init_module\0cleanup_module";
	static const char str2[] = "\0a\0b\0zzzz_sesame\0zzzz_closed___";
	static const uint8_t text[] = { 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
					0xe8, 0, 0, 0, 0, 0x31, 0xc0, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0,
					0xc3, 0, 0, 0, 0, 0, 0, 0, 0x90, 0xc3, 0, 0, 0, 0, 0, 0, 0x90, 0xc3 };
	/* shstrtab name offsets */
	enum { N_TEXT = 1, N_DATA = 7, N_MODINFO = 13, N_SYMTAB = 22, N_STRTAB = 30, N_SHSTRTAB = 38, N_THIS = 48, N_RTHIS = 74, N_RTEXT = 105, N_RDATA = 116 };
	uint8_t *sh, *sy, *r;
	uint32_t nsym, sf, sg, si, se;

	g_be = 0;
	memset(f, 0, ESZ);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	w16(f + 16, 1);
	w16(f + 18, 62);
	w32(f + 20, 1);
	w64(f + 40, 0x3000);
	w16(f + 52, 64);
	w16(f + 58, 64);
	w16(f + 60, 11);
	w16(f + 62, 6);
	memcpy(f + KO_TEXT, text, sizeof text);
	memcpy(f + 0x2c00, "license=GPL", 12);
	memcpy(f + 0x2e00, o->sym == 2 ? str2 : str0, sizeof str0);
	memcpy(f + 0x2f00, shs, sizeof shs);
	/* .symtab at 0x2d00 */
	sy = f + 0x2d00 + 24;
	if (o->sym == 1) {              /* the section's own symbol: what a relocation keeps when the names are gone */
		sy[4] = 0x03; w16(sy + 6, 1);
		nsym = 2;
		sf = sg = si = se = 1;
	} else {
		w32(sy, 1); sy[4] = 0x02; w16(sy + 6, 1); w64(sy + 8, 0x00); sy += 24;
		w32(sy, 3); sy[4] = 0x02; w16(sy + 6, 1); w64(sy + 8, 0x28); sy += 24;
		w32(sy, 5); sy[4] = 0x12; w16(sy + 6, 1); w64(sy + 8, 0x10); sy += 24;
		w32(sy, 17); sy[4] = 0x12; w16(sy + 6, 1); w64(sy + 8, 0x20);
		nsym = 5;
		sf = 1; sg = 2; si = 3; se = 4;
	}
#define KO_ADD(at, ty, s, a) (o->sym == 1 ? (int64_t)(a) : (int64_t)(a) - (int64_t)(at))
	/* .rela.gnu.linkonce.this_module at 0x2b00: init at +0x10, exit at +0x18 (R_X86_64_64) */
	r = f + 0x2b00;
	if (o->init) { w64(r, 0x10); w64(r + 8, ((uint64_t)si << 32) | 1u); w64(r + 16, (uint64_t)KO_ADD(0x10, 1, si, 0x10)); r += 24; }
	if (o->exit) { w64(r, 0x18); w64(r + 8, ((uint64_t)se << 32) | 1u); w64(r + 16, (uint64_t)KO_ADD(0x20, 1, se, 0x20)); r += 24; }
	/* .rela.text at 0x2b80: init's call of f (PLT32, the hole at +0x11, addend -4) */
	if (o->call) { w64(f + 0x2b80, 0x11); w64(f + 0x2b88, ((uint64_t)sf << 32) | 4u); w64(f + 0x2b90, (uint64_t)(int64_t)-4); }
	/* .rela.data at 0x2bc0: .data+0 names g (R_X86_64_64) */
	if (o->data) { w64(f + 0x2bc0, 0); w64(f + 0x2bc8, ((uint64_t)sg << 32) | 1u); w64(f + 0x2bd0, (uint64_t)KO_ADD(0x28, 1, sg, 0x28)); }
#undef KO_ADD
	sh = f + 0x3000 + 64;
	w32(sh, N_TEXT); w32(sh + 4, 1); w64(sh + 8, o->text_exec ? 6u : 2u); w64(sh + 24, KO_TEXT); w64(sh + 32, 0x40); sh += 64;
	w32(sh, N_DATA); w32(sh + 4, 1); w64(sh + 8, 3u); w64(sh + 24, 0x200); w64(sh + 32, 0x10); sh += 64;
	w32(sh, o->mod ? N_MODINFO : N_RDATA); w32(sh + 4, 1); w64(sh + 8, 2); w64(sh + 24, 0x2c00); w64(sh + 32, 16); sh += 64;   /* (no .modinfo: the section under another name) */
	w32(sh, N_SYMTAB); w32(sh + 4, 2); w64(sh + 24, 0x2d00); w64(sh + 32, 24u * nsym); w32(sh + 40, 5); w32(sh + 44, o->sym == 1 ? 2u : 3u); w64(sh + 56, 24); sh += 64;
	w32(sh, N_STRTAB); w32(sh + 4, 3); w64(sh + 24, 0x2e00); w64(sh + 32, sizeof str0); sh += 64;
	w32(sh, N_SHSTRTAB); w32(sh + 4, 3); w64(sh + 24, 0x2f00); w64(sh + 32, sizeof shs); sh += 64;
	w32(sh, o->mod ? N_THIS : N_DATA); w32(sh + 4, 1); w64(sh + 8, 3u); w64(sh + 24, 0x2a00); w64(sh + 32, 0x40); sh += 64;
	w32(sh, N_RTHIS); w32(sh + 4, 4); w64(sh + 8, 0x40); w64(sh + 24, 0x2b00); w64(sh + 32, 24u * (unsigned)((o->init != 0) + (o->exit != 0)));
	w32(sh + 40, 4); w32(sh + 44, 7); w64(sh + 56, 24); sh += 64;
	w32(sh, N_RTEXT); w32(sh + 4, 4); w64(sh + 8, 0x40); w64(sh + 24, 0x2b80); w64(sh + 32, o->call ? 24u : 0u); w32(sh + 40, 4); w32(sh + 44, 1); w64(sh + 56, 24); sh += 64;
	w32(sh, N_RDATA); w32(sh + 4, 4); w64(sh + 8, 0x40); w64(sh + 24, 0x2bc0); w64(sh + 32, o->data ? 24u : 0u); w32(sh + 40, 4); w32(sh + 44, 2); w64(sh + 56, 24);
	return ESZ;
}

/* THE STARTS OF A MODULE ARE ITS struct module's init and exit, READ FROM THE RELOCATIONS (E18, owner: ".ko thì phải đi từ cái init module", "file ko mà strip
 * thì sao?"). FLIPPED rows of E17's base, which found the start by the symbol NAME init_module: a module named so with no struct module now has no start (was
 * one); a module whose symbols are what strip leaves (the section's symbol + addend) or whose names are changed now has its starts (was none). RED on the
 * base: every row below that expects a start or an exit. */
static void t_lkm(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	itab_elf(&e);
	struct kgenome_obj ob;
	int v;

	for (v = 0; v < 3; v++) {
		build_rel(f, &(const struct kopt){ .mod = 1, .init = 1, .exit = 1, .call = 1, .sym = v, .text_exec = 1 });
		CK(parse_elf(f, ESZ, &e, &ob));
		CK(e.kind == KGENOME_ELF_K_LKM);
		CK(e.starts.n == 2 && e.starts.v[0].src == KGENOME_START_MODINIT && e.starts.v[0].at == KO_TEXT + 0x10u &&
		   e.starts.v[1].src == KGENOME_START_MODEXIT && e.starts.v[1].at == KO_TEXT + 0x20u);
	}
	/* no exit: the init alone; neither: no start (the name init_module is no start of its own) */
	build_rel(f, &(const struct kopt){ .mod = 1, .init = 1, .text_exec = 1 });
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.starts.n == 1 && e.starts.v[0].src == KGENOME_START_MODINIT && e.starts.v[0].at == KO_TEXT + 0x10u);
	build_rel(f, &(const struct kopt){ .mod = 1, .text_exec = 1 });
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_LKM && e.starts.n == 0 && e.starts.n_bad == 0);
	/* without .modinfo: REL, no start (a plain object's relocations name no struct module) */
	build_rel(f, &(const struct kopt){ .init = 1, .exit = 1, .text_exec = 1 });
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_REL && e.starts.n == 0);
	/* init in a section that is not code: counted, not listed */
	build_rel(f, &(const struct kopt){ .mod = 1, .init = 1, .exit = 1 });
	CK(parse_elf(f, ESZ, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_LKM && e.starts.n == 0 && e.starts.n_bad == 2);
}

/* ---- the walk's seeds by kind (E18: one dispatch on the kind, diag_wrapper_reach.c seed_rows) ---- */

/* The walk of an object parsed from `f`: its blocks' (offset, length) in order, *n of them (at most 64). */
static void walk_blocks(const uint8_t *f, uint32_t n, uint64_t (*out)[2], uint32_t *nb)
{
	static struct kgenome_elf_info e;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	const struct kgenome_cfg_obj *g;
	uint32_t i;

	*nb = 0;
	if (!parse_elf(f, n, &e, &ob))
		return;
	ob.file_header = &e;
	wk = kgenome_diag_walk_new();
	if (!wk)
		return;
	(void)kgenome_diag_walk_ensure(wk, &ob, f, n, 0);
	g = kgenome_diag_walk_blocks(wk);
	for (i = 0; g && i < g->n_b && i < 64u; i++) {
		out[i][0] = g->b[i].off;
		out[i][1] = g->b[i].len;
	}
	*nb = i;
	kgenome_diag_walk_free(wk);
}

static int has_block(uint64_t (*b)[2], uint32_t n, uint64_t at)
{
	uint32_t i;

	for (i = 0; i < n; i++)
		if (b[i][0] == at)
			return 1;
	return 0;
}

/* RED on the base (E17: the walk of every relocatable object was EMPTY - no entry, no segment, no dynamic table - on the six sets too, M e18/wb): a module whose
 * only way in is its struct module's init has a walk, from that init; its exit is read; a plain object is read from its relocations (a call's target, a word
 * of data that names code); what nothing names is not read; the call of the next instruction is a relocation's hole, not a callee that cuts init in two.
 * STRIPPED TWINS: the same object with named symbols, with what strip leaves (the section's symbol + addend) and with every name changed has the same walk. */
static void t_walk_rel(void)
{
	static uint8_t f[ESZ];
	uint64_t b[3][64][2];
	uint32_t n[3], v;

	/* the module with nothing but its init: one block, the init's (call-less: no .rela.text) */
	build_rel(f, &(const struct kopt){ .mod = 1, .init = 1, .sym = 1, .text_exec = 1 });
	f[KO_TEXT + 0x10] = 0x31; f[KO_TEXT + 0x11] = 0xc0; f[KO_TEXT + 0x12] = 0xc3;      /* init: xor eax,eax; ret */
	walk_blocks(f, ESZ, b[0], &n[0]);
	/* FLIPPED E24 (was n == 1, the init's block alone): the first byte of the code section is a seed of a REL and an LKM (sd_code_sections, E23-REL-UNSEEDED
	 * fixed), so the section's start is read too - here the fixture's zero fill before init, read up to the init's block */
	CK(n[0] == 2u && has_block(b[0], n[0], KO_TEXT) && has_block(b[0], n[0], KO_TEXT + 0x10u));
	/* the module with init, exit and init's call of f: f, init (whole: the call is a hole), exit; g and dead not read */
	for (v = 0; v < 3; v++) {
		build_rel(f, &(const struct kopt){ .mod = 1, .init = 1, .exit = 1, .call = 1, .sym = (int)v, .text_exec = 1 });
		walk_blocks(f, ESZ, b[v], &n[v]);
	}
	CK(n[0] == 3u && has_block(b[0], n[0], KO_TEXT) && has_block(b[0], n[0], KO_TEXT + 0x10u) && has_block(b[0], n[0], KO_TEXT + 0x20u));
	CK(!has_block(b[0], n[0], KO_TEXT + 0x15u) && !has_block(b[0], n[0], KO_TEXT + 0x28u) && !has_block(b[0], n[0], KO_TEXT + 0x30u));
	CK(n[1] == n[0] && !memcmp(b[1], b[0], sizeof b[0][0] * n[0]));
	CK(n[2] == n[0] && !memcmp(b[2], b[0], sizeof b[0][0] * n[0]));
	/* a plain object: f by the call's relocation, g by the word of .data, init by nothing (it is no start of a .o): f and g */
	for (v = 0; v < 3; v++) {
		build_rel(f, &(const struct kopt){ .call = 1, .data = 1, .sym = (int)v, .text_exec = 1 });
		walk_blocks(f, ESZ, b[v], &n[v]);
	}
	CK(n[0] == 2u && has_block(b[0], n[0], KO_TEXT) && has_block(b[0], n[0], KO_TEXT + 0x28u));
	CK(n[1] == n[0] && !memcmp(b[1], b[0], sizeof b[0][0] * n[0]));
	CK(n[2] == n[0] && !memcmp(b[2], b[0], sizeof b[0][0] * n[0]));
	/* .debug_info's relocations are not sources (strip deletes them): a non-loaded section's word naming dead is not read */
	build_rel(f, &(const struct kopt){ .call = 1, .data = 1, .sym = 1, .text_exec = 1 });
	w64(f + 0x3000 + 2u * 64u + 8u, 0);                                     /* .data no longer SHF_ALLOC: what it names is no seed */
	walk_blocks(f, ESZ, b[0], &n[0]);
	CK(n[0] == 1u && b[0][0][0] == KO_TEXT);
}

/* STRIPPED TWINS OF THE LINKED KINDS: a .symtab that names code the walk does not reach changes nothing (a .symtab name is no source: it does not survive strip;
 * the price is the defect D3-081 names at its sink, diag_wrapper_reach.c sd_exports). EXEC, EXEC_DYN, PIE, PIE_STATIC and SHARED, each with and without the table. */
static void t_walk_linked(void)
{
	static const struct { uint16_t et; int interp, dyn; unsigned kind; } k[] = {
		{ 2, 0, 0, KGENOME_ELF_K_EXEC }, { 2, 1, 0, KGENOME_ELF_K_EXEC_DYN }, { 3, 1, 0, KGENOME_ELF_K_PIE },
		{ 3, 0, 0, KGENOME_ELF_K_PIE_STATIC }, { 3, 0, 1, KGENOME_ELF_K_SHARED } };
	static uint8_t f[ESZ];
	static const char names[] = "\0.text\0.symtab\0.strtab\0.shstrtab";
	uint64_t b[2][64][2];
	uint32_t n[2], i, t;

	for (i = 0; i < sizeof k / sizeof k[0]; i++) {
		for (t = 0; t < 2u; t++) {
			static struct kgenome_elf_info e;
			struct kgenome_obj ob;
			uint8_t *sh;

			build_elf(f, &(const struct eopt){ .et = k[i].et, .interp = k[i].interp, .dyn = k[i].dyn, .entry = CT_ENTRY });
			f[0x1400] = 0xc3;                               /* a `ret` in the middle of the code that only .symtab would name */
			memcpy(f + 0x3000, names, sizeof names);
			memcpy(f + 0x3a00, "\0hidden", 8);        /* (the tables outside every loaded segment: a loaded word that names code IS a source) */
			w32(f + 0x3800 + 24, 1); f[0x3800 + 24 + 4] = 0x12; w16(f + 0x3800 + 24 + 6, 1); w64(f + 0x3800 + 24 + 8, VA + 0x1401);
			w64(f + 40, 0x3100);
			w16(f + 58, 64);
			w16(f + 60, 5);
			w16(f + 62, 4);
			sh = f + 0x3100 + 64;
			w32(sh, 1); w32(sh + 4, 1); w64(sh + 8, 6); w64(sh + 16, VA + 0x1000); w64(sh + 24, 0x1000); w64(sh + 32, 0x800); sh += 64;
			w32(sh, 7); w32(sh + 4, t ? 0u : 2u); w64(sh + 24, 0x3800); w64(sh + 32, 48); w32(sh + 40, 3); w32(sh + 44, 1); w64(sh + 56, 24); sh += 64;
			w32(sh, 15); w32(sh + 4, 3); w64(sh + 24, 0x3a00); w64(sh + 32, 8); sh += 64;
			w32(sh, 23); w32(sh + 4, 3); w64(sh + 24, 0x3000); w64(sh + 32, sizeof names);
			CK(parse_elf(f, ESZ, &e, &ob) && e.kind == k[i].kind);
			walk_blocks(f, ESZ, b[t], &n[t]);
		}
		CK(n[0] && n[0] == n[1] && !memcmp(b[0], b[1], sizeof b[0][0] * n[0]));
		CK(!has_block(b[0], n[0], 0x1401u));
	}
}

/* ============================================================== PE bytes */
#define PSZ 0x3000u
#define PBASE 0x180000000ull

struct popt {
	int dll, native, entry, clr, tls, tls_noterm;   /* clr: 0 none, 1 mixed, 2 IL only */
};

/* PE32+ x64: .text RVA 0x1000 raw 0x400 (0x1000, nops), .data RVA 0x2000 raw 0x1400 (0x1c00): TLS dir at 0x2000, callbacks at 0x2040, CLI header at 0x2100. */
static uint32_t build_pe(uint8_t *f, const struct popt *o)
{
	const uint32_t opt = 0x80u + 24u, sec = opt + 240u;
	uint8_t *s;
	uint32_t i;

	g_be = 0;
	memset(f, 0, PSZ);
	f[0] = 'M'; f[1] = 'Z';
	w32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	w16(f + 0x84, 0x8664);
	w16(f + 0x86, 2);
	w16(f + 0x94, 240);
	w16(f + 0x96, o->dll ? 0x2022 : 0x0022);
	w16(f + opt, 0x20b);
	w32(f + opt + 16, o->entry ? 0x1000 : 0);
	w64(f + opt + 24, PBASE);
	w32(f + opt + 32, 0x1000);
	w32(f + opt + 36, 0x200);
	w32(f + opt + 56, 0x4000);
	w32(f + opt + 60, 0x400);
	w16(f + opt + 68, o->native ? 1 : 2);
	w32(f + opt + 108, 16);
	if (o->tls) {
		w32(f + opt + 112 + 9 * 8, 0x2000);
		w32(f + opt + 112 + 9 * 8 + 4, 40);
	}
	if (o->clr) {
		w32(f + opt + 112 + 14 * 8, 0x2100);
		w32(f + opt + 112 + 14 * 8 + 4, 72);
		w32(f + 0x1500, 72);
		w32(f + 0x1500 + 16, o->clr == 2 ? 1u : 0u);
	}
	s = f + sec;
	memcpy(s, ".text", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x1000); w32(s + 16, 0x1000); w32(s + 20, 0x400); w32(s + 36, 0x60000020u);
	s += 40;
	memcpy(s, ".data", 5);
	w32(s + 8, 0x1c00); w32(s + 12, 0x2000); w32(s + 16, 0x1c00); w32(s + 20, 0x1400); w32(s + 36, 0xc0000040u);
	memset(f + 0x400, 0x90, 0x1000);
	f[0x13ff] = 0xc3;
	if (o->tls) {
		w64(f + 0x1400 + 24, PBASE + 0x2040);
		if (o->tls_noterm) {
			for (i = 0x1440; i + 8 <= PSZ; i += 8)          /* to the end of the file, no null */
				w64(f + i, PBASE + 0x1010 + (i - 0x1440) / 8u);
		} else {
			w64(f + 0x1440, PBASE + 0x1010);
			w64(f + 0x1448, PBASE + 0x9000);                /* outside every section: counted */
			w64(f + 0x1450, PBASE + 0x1020);
		}
	}
	return PSZ;
}

static int parse_pe(const uint8_t *f, uint32_t n, struct kgenome_pe_info *p, struct kgenome_obj *o)
{
	memset(p, 0, sizeof *p);
	memset(o, 0, sizeof *o);
	return kgenome_pe_image_parse(kof_buf_make(f, n), itab_pe(p), o);
}

static void t_pe(void)
{
	static uint8_t f[PSZ];
	static struct kgenome_pe_info p;
	itab_pe(&p);
	struct kgenome_obj ob;
	unsigned dll, nat, ent, clr, tls, cases = 0;

	for (dll = 0; dll < 2; dll++)
	for (nat = 0; nat < 2; nat++)
	for (ent = 0; ent < 2; ent++)
	for (clr = 0; clr < 3; clr++)
	for (tls = 0; tls < 2; tls++) {
		struct popt o = { (int)dll, (int)nat, (int)ent, (int)clr, (int)tls, 0 };
		unsigned want = pe_oracle(1, (int)nat, (int)dll, clr == 2);
		uint32_t n = 0;

		build_pe(f, &o);
		CK(parse_pe(f, PSZ, &p, &ob));
		CK(p.kind == want);
		CK(ob.subtype == kgenome_pe_kind_axis(want));
		CK(ob.subtype == (nat ? KGENOME_PE_SYS : dll ? KGENOME_PE_DLL : KGENOME_PE_EXE));   /* what the axis always said */
		if (want == KGENOME_PE_K_EXE || want == KGENOME_PE_K_DLL) {
			if (ent) {
				CK(p.starts.v[0].src == KGENOME_START_ENTRY && p.starts.v[0].at == 0x1000);
				n++;
			}
			if (tls) {
				CK(p.starts.v[n].src == KGENOME_START_TLS && p.starts.v[n].at == 0x1010);
				CK(p.starts.v[n + 1].src == KGENOME_START_TLS && p.starts.v[n + 1].at == 0x1020);
				CK(p.starts.n_bad == 1);
				n += 2;
			}
		} else if (want == KGENOME_PE_K_SYS) {
			n = ent;
		}
		CK(p.starts.n == n && !p.starts.cut);
		cases++;
	}
	CK(cases == 48u);
	/* a callback array with no terminator: bounded by the list's cap, said */
	{
		struct popt o = { 1, 0, 0, 0, 1, 1 };
		struct kgenome_fntab_list l;

		build_pe(f, &o);
		CK(parse_pe(f, PSZ, &p, &ob));
		CK(p.starts.n == KGENOME_STARTS_MAX && p.starts.cut == 1);
		/* the function table's strategy reads the same array through the same reader */
		memset(&l, 0, sizeof l);
		kgenome_fntab_pe_tls(kof_buf_make(f, PSZ), &p, &l);
		CK(l.n > KGENOME_STARTS_MAX);
		kgenome_fntab_list_free(&l);
	}
}

/* ============================================================== the gates and the runs */

static void xs(uint8_t *p, uint32_t n)
{
	uint64_t x = 0x9e3779b97f4a7c15ull;
	uint32_t i;

	for (i = 0; i < n; i++) {
		x ^= x << 13; x ^= x >> 7; x ^= x << 17;
		p[i] = (uint8_t)(x >> 24);
	}
}

/* The one gate, with a walk holder of its own (the entry phase is kept on it, given back with it). */
static enum kgenome_emu_unp_why gate(const struct kgenome_obj *ob, const uint8_t *f, uint64_t n, unsigned *refused)
{
	struct kgenome_emu_unp_gate_res res;
	struct kgenome_diag_walk *wk = kgenome_diag_walk_new();

	(void)kgenome_emu_unp_gate(&(const struct kgenome_emu_unp_gate_req){ .obj = ob, .file = f, .n = n, .wk = wk }, &res);
	kgenome_diag_walk_free(wk);
	*refused = res.refused;
	return res.why;
}

static void t_gate(void)
{
	static uint8_t f[ESZ + 0x8000u], pf[PSZ];
	static struct kgenome_elf_info e;
	itab_elf(&e);
	static struct kgenome_pe_info p;
	itab_pe(&p);
	struct kgenome_obj ob;
	struct eopt o;
	unsigned refused = 99;
	enum kgenome_emu_unp_why w;

	/* a DENSE library (the LOADER shape it was - a ciphertext PT_LOAD beside "mprotect" - is retired with that reason, 2026-12-17): its code segment is
	 * dense but for DT_INIT's `nop; ret`; a fourth program header still maps the old ciphertext block */
	memset(&o, 0, sizeof o);
	o.et = 3; o.dyn = 1;
	build_elf(f, &o);
	{
		uint8_t *ph = f + 64 + 56 * 3;              /* a fourth program header: the ciphertext */

		w16(f + 56, 4);
		w32(ph, 1); w32(ph + 4, 4); w64(ph + 8, ESZ); w64(ph + 16, VA + 0x10000); w64(ph + 24, VA + 0x10000);
		w64(ph + 32, 0x8000); w64(ph + 40, 0x8000);
		xs(f + ESZ, 0x8000);
		memcpy(f + 0x2900, "mprotect", 9);
		xs(f + 0x180, 0x1e80);                  /* (past the four program headers, which end at 0x120) */
		f[0x1010] = 0x90;
		f[0x1011] = 0xc3;
	}
	CK(parse_elf(f, sizeof f, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_SHARED && e.starts.n == 3);
	w = gate(&ob, f, sizeof f, &refused);
	CK(w == KGENOME_EMU_UNP_WHY_DENSE && refused == KGENOME_EMU_UNP_RAN);
	/* the run starts at the library's first start: DT_INIT */
	{
		struct kgenome_emu_unp_report rep;
		struct kgenome_budget bud;
		struct kgenome_emu *em;

		kgenome_budget_default(&bud, sizeof f, sizeof f);
		em = kgenome_emu_unp_run(f, sizeof f, &e, &bud, &rep);
		CK(em != NULL && rep.entry == CT_INIT && rep.insn > 0 && !rep.refused);
		kgenome_emu_free(em);
	}
	/* nothing to start: no dynamic table, entry 0 -> the shape still fires, the answer is NO and it is said */
	w16(f + 56, 2);
	{
		uint8_t *ph = f + 64 + 56 * 2;              /* move the ciphertext header into the third slot */

		w32(ph, 1); w32(ph + 4, 4); w64(ph + 8, ESZ); w64(ph + 16, VA + 0x10000); w64(ph + 24, VA + 0x10000);
		w64(ph + 32, 0x8000); w64(ph + 40, 0x8000); w64(ph + 48, 0x1000);
		w16(f + 56, 3);
	}
	CK(parse_elf(f, sizeof f, &e, &ob));
	CK(e.kind == KGENOME_ELF_K_PIE_STATIC && e.starts.n == 0);
	w = gate(&ob, f, sizeof f, &refused);
	CK(w == KGENOME_EMU_UNP_NO && refused == KGENOME_EMU_UNP_REFUSED_NO_ENTRY);
	CK(!strcmp(kgenome_emu_unp_refused_name(refused), "the object has no start point (no entry, constructor or TLS callback)"));
	/* a refused gate on a plain object leaves `refused` RAN */
	memset(&o, 0, sizeof o);
	o.et = 2; o.entry = CT_ENTRY;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	refused = 99;
	CK(gate(&ob, f, ESZ, &refused) == KGENOME_EMU_UNP_NO && refused == KGENOME_EMU_UNP_RAN);

	/* PE: a dense .text; a DLL with entry 0 and no TLS -> NO, said; with a TLS callback -> DENSE, the run starts there */
	{
		struct popt po = { 1, 0, 0, 0, 0, 0 };
		struct kgenome_emu_unp_report rep;
		struct kgenome_budget bud;
		struct kgenome_emu *em;
		struct kgenome_pe_imptab imp;

		build_pe(pf, &po);
		xs(pf + 0x400, 0x1000);
		CK(parse_pe(pf, PSZ, &p, &ob));
		refused = 99;
		CK(gate(&ob, pf, PSZ, &refused) == KGENOME_EMU_UNP_NO && refused == KGENOME_EMU_UNP_REFUSED_NO_ENTRY);
		po.tls = 1;
		build_pe(pf, &po);
		xs(pf + 0x400, 0x1000);
		pf[0x410] = 0x90; pf[0x411] = 0xc3;
		CK(parse_pe(pf, PSZ, &p, &ob));
		CK(gate(&ob, pf, PSZ, &refused) == KGENOME_EMU_UNP_WHY_DENSE && refused == KGENOME_EMU_UNP_RAN);
		kgenome_budget_default(&bud, PSZ, PSZ);
		/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
		kgenome_pe_imptab_build_led(kof_buf_make(pf, PSZ), &p, &imp, NULL);
		em = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){ .file = pf, .n = PSZ, .info = &p, .imports = &imp, .bud = &bud, .rep = &rep });
		kgenome_pe_imptab_free(&imp);
		CK(rep.entry == PBASE + 0x1010 && !rep.refused);
		if (em)
			kgenome_emu_free(em);
		/* IL only: no native start, NO and said, whatever the shape */
		po.clr = 2;
		build_pe(pf, &po);
		xs(pf + 0x400, 0x1000);
		CK(parse_pe(pf, PSZ, &p, &ob));
		CK(p.kind == KGENOME_PE_K_MANAGED_DLL && p.starts.n == 0);
		CK(gate(&ob, pf, PSZ, &refused) == KGENOME_EMU_UNP_NO && refused == KGENOME_EMU_UNP_REFUSED_NO_ENTRY);
	}
}

/* A view built some other way gets its kind and list from the same call; a NULL view is refused. */
static void t_decide(void)
{
	static uint8_t f[ESZ];
	static struct kgenome_elf_info e;
	itab_elf(&e);
	static struct kgenome_pe_info p;
	itab_pe(&p);
	struct kgenome_obj ob;
	struct eopt o;
	unsigned k;

	memset(&o, 0, sizeof o);
	o.et = 3; o.dyn = 1; o.interp = 1; o.entry = CT_ENTRY;
	build_elf(f, &o);
	CK(parse_elf(f, ESZ, &e, &ob));
	k = e.kind;
	e.kind = 0;
	memset(&e.starts, 0x5a, sizeof e.starts);
	kgenome_elf_kind_decide(kof_buf_make(f, ESZ), &e);
	CK(e.kind == k && e.starts.n == 5);
	kgenome_elf_kind_decide(kof_buf_make(NULL, 0), &e);
	CK(e.kind == KGENOME_ELF_K_NONE && e.starts.n == 0);
	kgenome_elf_kind_decide(kof_buf_make(f, ESZ), NULL);
	kgenome_pe_kind_decide(kof_buf_make(f, ESZ), NULL);
	memset(&p, 0, sizeof p); itab_pe(&p);
	kgenome_pe_kind_decide(kof_buf_make(f, ESZ), &p);
	CK(p.kind == KGENOME_PE_K_NONE && p.starts.n == 0);
}

int main(void)
{
	t_select();
	t_matrix();
	t_pie();
	t_hostile();
	t_lkm();
	t_walk_rel();
	t_walk_linked();
	t_pe();
	t_gate();
	t_decide();
	printf(failures ? "kind_starts: %d failure(s)\n" : "kind_starts: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
