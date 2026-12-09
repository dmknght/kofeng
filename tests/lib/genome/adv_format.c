/*
 * adv_format.c - SECTION E OF THE OWNER'S LIST (2026-12-01, "E. Định dạng file và metadata (seed sai)"): seeds an image declares wrongly, each image
 * written field by field (adv_kit.h: ELF and PE writers) and read through the lib's parser, walk, function table and - for E4 - the diagnose scan's
 * API-resolution route (kgenome_diag_scan_with KGENOME_DIAG_RUN_APIHASH). Every row asserts the CORRECT outcome of the owner's "Kế tiếp"; a row today's
 * engine does not meet stays FAILING under its id (ADV-E<n>). x86 rows run in i386 AND x86-64 (PE32 and PE32+ for PE rows).
 *
 * ROWS
 *   ADV-E1a  e_entry inside the ELF header (e_ident's padding holds `jmp .text`): the entry is read, and what it reaches is a function
 *   ADV-E1b  e_entry in the executable segment outside every section: the same
 *   ADV-E1c  e_entry in no PT_LOAD: the anomaly is said (ENTRY_UNMAPPED) and the walk ends whole
 *   ADV-E1d  DT_INIT and .init_array run before _start: both are functions
 *   ADV-E1e  PE TLS callback (runs before the entry): a function, its callee too
 *   ADV-E1f  PE DLL with entry 0: the exported function is a function, its callee too
 *   ADV-E2a  e_shnum = 0: the segment is the code; the entry's callee is a function
 *   ADV-E2b  .text without SHF_EXECINSTR inside an R-X segment: the segment decides, the code is read
 *   ADV-E2c  .text declared 16 bytes, the code longer inside the R-X segment: a callee past the 16 bytes is a function
 *   ADV-E2d  .text SHF_EXECINSTR inside an R-- segment: not code (no function), ENTRY_NOT_EXEC said
 *   ADV-E2e  a non-exec section header overlapping .text: the segment decides, the code under it is read
 *   ADV-E3a  a FUNC symbol over bytes that do not decode: no function there (metadata is a seed that must pass a decode)
 *   ADV-E3b  a FUNC symbol whose size swallows the next function: the next function (called on its own) stays a function, not inside the first
 *   ADV-E3c  an FDE over bytes that do not decode: no function there
 *   ADV-E3d  a PE32+ .pdata entry over bytes that do not decode: no function there (the honest entry beside it is one)
 *   ADV-E4   imports resolved by a hash over the export names (PEB walk, own hash rol5^c, PE32 fs:[0x30] and PE32+ gs:[0x60]): the API-resolution route
 *            names VirtualAlloc(RWX) - an ALLOC_EXEC node
 * Why the old tests missed these: (b) the function-table tests (fntab*.c) use honest images; no row put the entry in the header or outside a section,
 * stripped the section table under a walk, or gave a symbol / FDE / .pdata entry over undecodable bytes. The API-hash tests (caps_pe.c, diag_pe_emu.c)
 * call the emulator's stubs by address - no row walked the export names with a hash of its own.
 */
#include "adv_kit.h"
#include <celllysis/capability_ids.h>
#include "../../info_itab.h"
#include "../../imptab_hold.h"

#define RO_VA   (ADV_BASE + 0x2000u)
#define DATA_VA (ADV_BASE + 0x2000u)

static void done(struct wres *r)
{
	if (g_row && g_row->fail)
		w_dump(r);
	w_free(r);
}

/* entry: call G; ret; pad; G: body. Returns G's text offset. */
static uint32_t simple_text(struct as *a)
{
	enum { G = 1 };

	as_init(a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(a, G);
	RET(a);
	as_fill(a, 3, 0xcc);
	L(a, G);
	BODY(a);
	(void)as_done(a);
	return LOFF(a, G);
}

/* ---- E1 ---- */
static void e1_hdr(int c64, int outside)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t *img;
	uint32_t n, g = simple_text(&a), at = outside ? 0x300u : 9u;
	int32_t rel;

	ROW_BEGIN(outside ? "ADV-E1b" : "ADV-E1a", outside ? "entry in the R-X segment outside every section: read" : "entry in the ELF header: read");
	x86_spec(&s, c64, &a);
	s.entry_abs = 1;
	s.entry_va = ADV_BASE + at;
	img = elf_write(&s, &n);
	rel = (int32_t)(ADV_TEXT - (at + 5u));
	img[at] = 0xe9;                                         /* jmp .text */
	memcpy(img + at + 1, &rel, 4);
	w_read(&r, img, n, 0);
	CKR(r.parsed && r.walked, "%s parse %d walk %d", mname(c64), r.parsed, r.walked);
	CKR(insn_read_at(&r, at), "%s the entry at file %#x was not read", mname(c64), at);
	CKR(fn_start(&r, ADV_TEXT + g) != NULL, "%s the entry's callee G is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

static void e1_unmapped(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint32_t g = simple_text(&a);

	ROW_BEGIN("ADV-E1c", "entry in no PT_LOAD: ENTRY_UNMAPPED said, the walk ends whole");
	x86_spec(&s, c64, &a);
	s.entry_abs = 1;
	s.entry_va = 0x900000u;
	w_elf(&r, &s);
	CKR(r.parsed, "%s parse", mname(c64));
	CKR(r.ei.anomalies & KGENOME_ELF_ANOM_ENTRY_UNMAPPED, "%s anomalies %#llx lack ENTRY_UNMAPPED", mname(c64), (unsigned long long)r.ei.anomalies);
	CKR(r.walked && r.g && r.g->status == KGENOME_OK, "%s walk %d status %d", mname(c64), r.walked, r.g ? (int)r.g->status : -1);
	(void)g;
	done(&r);
	as_free(&a);
	ROW_END();
}

static void e1_init(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t data[64];
	const unsigned ps = c64 ? 8u : 4u;
	enum { I1 = 1, I2, G };

	ROW_BEGIN("ADV-E1d", "DT_INIT and .init_array before _start: functions");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 2, 0xcc);
	L(&a, I1);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, I2);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	memset(data, 0, sizeof data);
	{
		const uint64_t i2 = ADV_BASE + TOFF(&a, I2), i1 = ADV_BASE + TOFF(&a, I1), tag = 12;      /* DT_INIT */

		memcpy(data, &i2, ps);                          /* .init_array[0] (little-endian host and target) */
		memcpy(data + 16, &tag, ps);                    /* .dynamic: DT_INIT I1, DT_NULL */
		memcpy(data + 16 + ps, &i1, ps);
	}
	x86_spec(&s, c64, &a);
	s.data = data;
	s.data_n = 16u + 4u * ps;
	s.init_array_at = 0;
	s.init_array_n = 1;
	s.dynamic_at = 16;
	s.dynamic_n = 2;
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, I1)) != NULL, "%s the DT_INIT function is no function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the DT_INIT function's callee is no function", mname(c64));
	CKR(fn_start(&r, TOFF(&a, I2)) != NULL, "%s the .init_array function is no function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

static void e1_tls(int plus)
{
	struct as a;
	struct pe_spec s;
	struct wres r;
	uint8_t rdata[64], data[64];
	const uint64_t ib = plus ? PE_IB64 : PE_IB32;
	enum { CB = 1, G };

	ROW_BEGIN("ADV-E1e", "PE TLS callback before the entry: a function, its callee too");
	as_init(&a, 0x400, ib + PE_TEXT_RVA);
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 2, 0xcc);
	L(&a, CB);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", plus ? "PE32+" : "PE32");
	memset(rdata, 0, sizeof rdata);
	memset(data, 0, sizeof data);
	{
		const uint64_t cbs = ib + PE_DATA_RVA, idx = ib + PE_DATA_RVA + 0x20u, cb = ib + PE_TEXT_RVA + LOFF(&a, CB);

		if (plus) {
			memcpy(rdata + 16, &idx, 8);            /* AddressOfIndex */
			memcpy(rdata + 24, &cbs, 8);            /* AddressOfCallBacks */
			memcpy(data, &cb, 8);
		} else {
			const uint32_t i32 = (uint32_t)idx, c32 = (uint32_t)cbs, cb32 = (uint32_t)cb;

			memcpy(rdata + 8, &i32, 4);
			memcpy(rdata + 12, &c32, 4);
			memcpy(data, &cb32, 4);
		}
	}
	memset(&s, 0, sizeof s);
	s.plus = plus;
	s.text = a.b;
	s.text_n = a.n;
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.data = data;
	s.data_n = sizeof data;
	s.entry_rva = PE_TEXT_RVA;
	s.dir_rva[9] = PE_RDATA_RVA;
	s.dir_size[9] = plus ? 40u : 24u;
	w_pe(&r, &s);
	CKR(r.parsed, "%s parse", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, CB))) != NULL, "%s the TLS callback is no function", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, G))) != NULL, "%s the TLS callback's callee is no function", plus ? "PE32+" : "PE32");
	done(&r);
	as_free(&a);
	ROW_END();
}

static void e1_dll(int plus)
{
	struct as a;
	struct pe_spec s;
	struct wres r;
	uint8_t rdata[0x100];
	const uint64_t ib = plus ? PE_IB64 : PE_IB32;
	enum { EXP = 1, G };

	ROW_BEGIN("ADV-E1f", "PE DLL with entry 0: the export and its callee are functions");
	as_init(&a, 0x400, ib + PE_TEXT_RVA);
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 2, 0xcc);
	L(&a, EXP);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", plus ? "PE32+" : "PE32");
	memset(rdata, 0, sizeof rdata);
	le(rdata + 12, PE_RDATA_RVA + 0x80u, 4);                /* Name */
	le(rdata + 16, 1, 4);                                   /* Base */
	le(rdata + 20, 1, 4);                                   /* NumberOfFunctions */
	le(rdata + 24, 1, 4);                                   /* NumberOfNames */
	le(rdata + 28, PE_RDATA_RVA + 0x40u, 4);
	le(rdata + 32, PE_RDATA_RVA + 0x48u, 4);
	le(rdata + 36, PE_RDATA_RVA + 0x50u, 4);
	le(rdata + 0x40, PE_TEXT_RVA + LOFF(&a, EXP), 4);
	le(rdata + 0x48, PE_RDATA_RVA + 0x60u, 4);
	memcpy(rdata + 0x60, "Fn", 3);
	memcpy(rdata + 0x80, "adv.dll", 8);
	memset(&s, 0, sizeof s);
	s.plus = plus;
	s.dll = 1;
	s.text = a.b;
	s.text_n = a.n;
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.entry_rva = 0;
	s.dir_rva[0] = PE_RDATA_RVA;
	s.dir_size[0] = 0x90;
	w_pe(&r, &s);
	CKR(r.parsed, "%s parse", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, EXP))) != NULL, "%s the export is no function", plus ? "PE32+" : "PE32");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, G))) != NULL, "%s the export's callee is no function", plus ? "PE32+" : "PE32");
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- E2 ---- */
static void e2(int c64, int kind)
{
	static const char *id[] = { "ADV-E2a", "ADV-E2b", "ADV-E2c", "ADV-E2d", "ADV-E2e" };
	static const char *what[] = { "e_shnum = 0: the segment is the code", ".text without EXECINSTR in an R-X segment: read",
				      ".text declared short: a callee past it is a function", ".text EXECINSTR in an R-- segment: not code",
				      "a non-exec section over .text: the segment decides" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { G = 1 };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, kind == 2 ? 0x30u : 0x10u, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	switch (kind) {
	case 0: s.no_sections = 1; break;
	case 1: s.text_sh_flags = 2; break;
	case 2: s.text_sh_size = 16; break;
	case 3: s.seg0_flags = 4; break;
	default: s.ro_sh_off = ADV_TEXT + 0x10u; s.ro_sh_size = 0x20u; break;
	}
	w_elf(&r, &s);
	CKR(r.parsed, "%s parse", mname(c64));
	if (kind == 3) {
		CKR(fn_start(&r, TOFF(&a, G)) == NULL && fn_start(&r, ADV_TEXT) == NULL, "%s bytes of a non-exec segment were made functions", mname(c64));
		CKR(r.ei.anomalies & KGENOME_ELF_ANOM_ENTRY_NOT_EXEC, "%s anomalies %#llx lack ENTRY_NOT_EXEC", mname(c64), (unsigned long long)r.ei.anomalies);
	} else {
		CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s the entry's callee G is no function", mname(c64));
	}
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- E3 ---- */
static void e3_sym(int c64, int swallow)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	struct esym sym[1];
	enum { D = 1, F, G };

	ROW_BEGIN(swallow ? "ADV-E3b" : "ADV-E3a", swallow ? "a symbol whose size swallows the next function: the next stays a function" :
		  "a FUNC symbol over undecodable bytes: no function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, F);
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, D);
	as_fill(&a, 16, 0xff);
	L(&a, F);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	memset(sym, 0, sizeof sym);
	sym[0].info = STT_FUNC_G;
	sym[0].shndx = 1;
	if (swallow) {
		sym[0].name = "f";
		sym[0].value = ADV_BASE + TOFF(&a, F);
		sym[0].size = (LOFF(&a, G) - LOFF(&a, F)) + BODY_LEN;   /* F's size reaches over G */
	} else {
		sym[0].name = "bogus";
		sym[0].value = ADV_BASE + TOFF(&a, D);
		sym[0].size = 16;
	}
	s.sym = sym;
	s.nsym = 1;
	w_elf(&r, &s);
	if (swallow) {
		CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s G (called on its own) is no function", mname(c64));
		CKR(!fn_holds(&r, TOFF(&a, F), TOFF(&a, G)), "%s F's lying size swallows G", mname(c64));
	} else {
		CKR(fn_start(&r, TOFF(&a, D)) == NULL, "%s the symbol over undecodable bytes is a function (trust %u)", mname(c64),
		    kgenome_funcs_start(&r.fs, TOFF(&a, D)) != KGENOME_FUNCS_NONE ? r.fs.v[kgenome_funcs_start(&r.fs, TOFF(&a, D))].trust : 0u);
	}
	done(&r);
	as_free(&a);
	ROW_END();
}

/* one CIE and one FDE over [target, target + range), pcrel sdata4, at address `va`; returns the bytes written */
static uint32_t eh_one(uint8_t *p, uint64_t va, int c64, uint64_t target, uint32_t range)
{
	uint32_t n = 0, v;
	int32_t pc;
	const uint32_t cie_len = 20, fde_len = 16;

	memset(p, 0, 64);
	memcpy(p + n, &cie_len, 4); n += 4;
	v = 0; memcpy(p + n, &v, 4); n += 4;                    /* CIE id */
	p[n++] = 1;                                             /* version */
	p[n++] = 'z'; p[n++] = 'R'; p[n++] = 0;
	p[n++] = 1;                                             /* code align */
	p[n++] = c64 ? 0x78 : 0x7c;                             /* data align -8 / -4 */
	p[n++] = c64 ? 16 : 8;                                  /* return address register */
	p[n++] = 1;                                             /* augmentation length */
	p[n++] = 0x1b;                                          /* pcrel sdata4 */
	p[n++] = 0x0c; p[n++] = c64 ? 7 : 4; p[n++] = c64 ? 8 : 4;      /* def_cfa sp, ptr */
	p[n++] = (uint8_t)(0x80 | (c64 ? 16 : 8)); p[n++] = 1;  /* offset ra, 1 */
	n = 4 + cie_len;                                        /* (two DW_CFA_nop) */
	memcpy(p + n, &fde_len, 4); n += 4;
	v = n;                                                  /* CIE pointer: from this field back to the CIE */
	memcpy(p + n, &v, 4); n += 4;
	pc = (int32_t)((int64_t)target - (int64_t)(va + n));
	memcpy(p + n, &pc, 4); n += 4;
	memcpy(p + n, &range, 4); n += 4;
	p[n++] = 0;                                             /* augmentation length */
	n = 4 + cie_len + 4 + fde_len;
	n += 4;                                                 /* terminator */
	return n;
}

static void e3_fde(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t eh[64];
	enum { D = 1 };

	ROW_BEGIN("ADV-E3c", "an FDE over undecodable bytes: no function");
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 2, 0x31, 0xc0);
	RET(&a);
	as_fill(&a, 2, 0xcc);
	L(&a, D);
	as_fill(&a, 16, 0xff);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	s.ro = eh;
	s.ro_n = eh_one(eh, RO_VA, c64, ADV_BASE + TOFF(&a, D), 16);
	s.ro_is_eh = 1;
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, D)) == NULL, "%s the FDE over undecodable bytes made a function", mname(c64));
	done(&r);
	as_free(&a);
	ROW_END();
}

static void e3_pdata(void)
{
	struct as a;
	struct pe_spec s;
	struct wres r;
	uint8_t rdata[64];
	enum { F = 1, D };

	ROW_BEGIN("ADV-E3d", "a .pdata entry over undecodable bytes: no function");
	as_init(&a, 0x400, PE_IB64 + PE_TEXT_RVA);
	CALL32(&a, F);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, D);
	as_fill(&a, 16, 0xff);
	CKR(as_done(&a), "PE32+ assemble");
	memset(rdata, 0, sizeof rdata);
	le(rdata + 0, PE_TEXT_RVA + LOFF(&a, F), 4);            /* the honest entry */
	le(rdata + 4, PE_TEXT_RVA + LOFF(&a, F) + BODY_LEN, 4);
	le(rdata + 8, PE_RDATA_RVA + 0x30u, 4);
	le(rdata + 12, PE_TEXT_RVA + LOFF(&a, D), 4);           /* the lying entry */
	le(rdata + 16, PE_TEXT_RVA + LOFF(&a, D) + 16u, 4);
	le(rdata + 20, PE_RDATA_RVA + 0x30u, 4);
	rdata[0x30] = 1;                                        /* UNWIND_INFO version 1, no codes */
	memset(&s, 0, sizeof s);
	s.plus = 1;
	s.text = a.b;
	s.text_n = a.n;
	s.rdata = rdata;
	s.rdata_n = sizeof rdata;
	s.entry_rva = PE_TEXT_RVA;
	s.dir_rva[3] = PE_RDATA_RVA;
	s.dir_size[3] = 24;
	w_pe(&r, &s);
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, D))) == NULL, "the .pdata entry over undecodable bytes made a function");
	CKR(fn_start(&r, PE_TOFF(PE_TEXT_RVA + LOFF(&a, F))) != NULL, "the honest .pdata function is no function (control)");
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- E4 ---- */
static uint32_t hash_of(const char *s)
{
	uint32_t h = 0;

	for (; *s; s++)
		h = ((h << 5) | (h >> 27)) ^ (uint8_t)*s;
	return h;
}

/* The resolver (i386): resolve(hash) walks InLoadOrderModuleList, each module's export names, hashes h = rol(h,5) ^ c, answers the address. */
static void resolver32(struct as *a, unsigned base)
{
	enum { MOD = 0, NEXTMOD, NAMEL, HASHL, HDONE, POPNEXT };

	E(a, 4, 0x53, 0x56, 0x57, 0x55);
	E(a, 4, 0x8b, 0x6c, 0x24, 0x14);                        /* mov ebp, [esp+0x14] (the hash) */
	E(a, 6, 0x64, 0xa1, 0x30, 0, 0, 0);                     /* mov eax, fs:[0x30] */
	E(a, 3, 0x8b, 0x40, 0x0c);                              /* mov eax, [eax+0x0c] (Ldr) */
	E(a, 3, 0x8b, 0x58, 0x0c);                              /* mov ebx, [eax+0x0c] (InLoadOrder.Flink) */
	L(a, base + MOD);
	E(a, 3, 0x8b, 0x53, 0x18);                              /* mov edx, [ebx+0x18] (DllBase) */
	E(a, 2, 0x85, 0xd2);
	J8(a, 0x74, base + NEXTMOD);
	E(a, 3, 0x8b, 0x42, 0x3c);                              /* mov eax, [edx+0x3c] */
	E(a, 4, 0x8b, 0x44, 0x02, 0x78);                        /* mov eax, [edx+eax+0x78] (export dir rva) */
	E(a, 2, 0x85, 0xc0);
	J8(a, 0x74, base + NEXTMOD);
	E(a, 2, 0x01, 0xd0);                                    /* add eax, edx */
	E(a, 1, 0x50);                                          /* push eax */
	E(a, 3, 0x8b, 0x48, 0x18);                              /* mov ecx, [eax+0x18] (NumberOfNames) */
	L(a, base + NAMEL);
	J8(a, 0xe3, base + POPNEXT);                            /* jecxz */
	E(a, 1, 0x49);                                          /* dec ecx */
	E(a, 3, 0x8b, 0x04, 0x24);                              /* mov eax, [esp] */
	E(a, 3, 0x8b, 0x40, 0x20);                              /* mov eax, [eax+0x20] (AddressOfNames) */
	E(a, 2, 0x01, 0xd0);
	E(a, 3, 0x8b, 0x34, 0x88);                              /* mov esi, [eax+ecx*4] */
	E(a, 2, 0x01, 0xd6);                                    /* add esi, edx */
	E(a, 2, 0x31, 0xff);
	L(a, base + HASHL);
	E(a, 2, 0x31, 0xc0);
	E(a, 1, 0xac);                                          /* lodsb */
	E(a, 2, 0x84, 0xc0);
	J8(a, 0x74, base + HDONE);
	E(a, 3, 0xc1, 0xc7, 0x05);                              /* rol edi, 5 */
	E(a, 2, 0x31, 0xc7);                                    /* xor edi, eax */
	J8(a, 0xeb, base + HASHL);
	L(a, base + HDONE);
	E(a, 2, 0x39, 0xef);                                    /* cmp edi, ebp */
	J8(a, 0x75, base + NAMEL);
	E(a, 1, 0x58);                                          /* pop eax (export dir) */
	E(a, 3, 0x8b, 0x70, 0x24);                              /* AddressOfNameOrdinals */
	E(a, 2, 0x01, 0xd6);
	E(a, 4, 0x0f, 0xb7, 0x0c, 0x4e);                        /* movzx ecx, word [esi+ecx*2] */
	E(a, 3, 0x8b, 0x70, 0x1c);                              /* AddressOfFunctions */
	E(a, 2, 0x01, 0xd6);
	E(a, 3, 0x8b, 0x04, 0x8e);                              /* mov eax, [esi+ecx*4] */
	E(a, 2, 0x01, 0xd0);
	E(a, 4, 0x5d, 0x5f, 0x5e, 0x5b);
	RET(a);
	L(a, base + POPNEXT);
	E(a, 1, 0x58);
	L(a, base + NEXTMOD);
	E(a, 2, 0x8b, 0x1b);                                    /* mov ebx, [ebx] (Flink) */
	J8(a, 0xeb, base + MOD);
}

/* The resolver (x64): resolve(ecx = hash) over gs:[0x60] -> Ldr (+0x18) -> InLoadOrder (+0x10), DllBase +0x30, export dir at e_lfanew + 0x88. */
static void resolver64(struct as *a, unsigned base)
{
	enum { MOD = 0, NEXTMOD, NAMEL, HASHL, HDONE };

	E(a, 3, 0x53, 0x56, 0x57);
	E(a, 3, 0x41, 0x89, 0xc8);                              /* mov r8d, ecx */
	E(a, 9, 0x65, 0x48, 0x8b, 0x04, 0x25, 0x60, 0, 0, 0);   /* mov rax, gs:[0x60] */
	E(a, 4, 0x48, 0x8b, 0x40, 0x18);                        /* mov rax, [rax+0x18] (Ldr) */
	E(a, 4, 0x48, 0x8b, 0x58, 0x10);                        /* mov rbx, [rax+0x10] */
	L(a, base + MOD);
	E(a, 4, 0x48, 0x8b, 0x53, 0x30);                        /* mov rdx, [rbx+0x30] (DllBase) */
	E(a, 3, 0x48, 0x85, 0xd2);
	J8(a, 0x74, base + NEXTMOD);
	E(a, 3, 0x8b, 0x42, 0x3c);
	E(a, 7, 0x8b, 0x84, 0x02, 0x88, 0, 0, 0);               /* mov eax, [rdx+rax+0x88] */
	E(a, 2, 0x85, 0xc0);
	J8(a, 0x74, base + NEXTMOD);
	E(a, 3, 0x48, 0x01, 0xd0);
	E(a, 3, 0x49, 0x89, 0xc1);                              /* mov r9, rax */
	E(a, 4, 0x41, 0x8b, 0x49, 0x18);                        /* mov ecx, [r9+0x18] */
	L(a, base + NAMEL);
	J8(a, 0xe3, base + NEXTMOD);                            /* jrcxz */
	E(a, 2, 0xff, 0xc9);
	E(a, 4, 0x41, 0x8b, 0x41, 0x20);
	E(a, 3, 0x48, 0x01, 0xd0);
	E(a, 3, 0x8b, 0x34, 0x88);
	E(a, 3, 0x48, 0x01, 0xd6);
	E(a, 2, 0x31, 0xff);
	L(a, base + HASHL);
	E(a, 2, 0x31, 0xc0);
	E(a, 1, 0xac);
	E(a, 2, 0x84, 0xc0);
	J8(a, 0x74, base + HDONE);
	E(a, 3, 0xc1, 0xc7, 0x05);
	E(a, 2, 0x31, 0xc7);
	J8(a, 0xeb, base + HASHL);
	L(a, base + HDONE);
	E(a, 3, 0x44, 0x39, 0xc7);                              /* cmp edi, r8d */
	J8(a, 0x75, base + NAMEL);
	E(a, 4, 0x41, 0x8b, 0x71, 0x24);
	E(a, 3, 0x48, 0x01, 0xd6);
	E(a, 4, 0x0f, 0xb7, 0x0c, 0x4e);
	E(a, 4, 0x41, 0x8b, 0x71, 0x1c);
	E(a, 3, 0x48, 0x01, 0xd6);
	E(a, 3, 0x8b, 0x04, 0x8e);
	E(a, 3, 0x48, 0x01, 0xd0);
	E(a, 3, 0x5f, 0x5e, 0x5b);
	RET(a);
	L(a, base + NEXTMOD);
	E(a, 3, 0x48, 0x8b, 0x1b);
	J8(a, 0xeb, base + MOD);
}

static void e4(int plus)
{
	struct as a;
	struct pe_spec s;
	struct kgenome_pe_info info;
	itab_pe(&info);
	struct kgenome_obj obj;
	struct kgenome_diag_scan *sc;
	uint8_t *img;
	uint32_t n, i, nalloc = 0;
	const uint32_t h = hash_of("VirtualAlloc");
	enum { RES = 1, RBASE = 10 };

	ROW_BEGIN("ADV-E4", "API resolved by an own hash over the export names: VirtualAlloc(RWX) named (ALLOC_EXEC)");
	as_init(&a, 0x800, (plus ? PE_IB64 : PE_IB32) + PE_TEXT_RVA);
	E(&a, 1, 0xfc);                                         /* cld */
	if (plus) {
		E(&a, 4, 0x48, 0x83, 0xec, 0x28);
		E(&a, 1, 0xb9);
		as_u32(&a, h);
		CALL32(&a, RES);
		E(&a, 2, 0x31, 0xc9);
		E(&a, 5, 0xba, 0x00, 0x10, 0, 0);
		E(&a, 6, 0x41, 0xb8, 0x00, 0x10, 0, 0);
		E(&a, 6, 0x41, 0xb9, 0x40, 0, 0, 0);
		E(&a, 2, 0xff, 0xd0);                           /* call rax */
		E(&a, 4, 0x48, 0x83, 0xc4, 0x28);
	} else {
		E(&a, 1, 0x68);
		as_u32(&a, h);
		CALL32(&a, RES);
		E(&a, 3, 0x83, 0xc4, 0x04);
		E(&a, 2, 0x6a, 0x40);
		E(&a, 5, 0x68, 0x00, 0x10, 0, 0);
		E(&a, 5, 0x68, 0x00, 0x10, 0, 0);
		E(&a, 2, 0x6a, 0x00);
		E(&a, 2, 0xff, 0xd0);                           /* call eax */
	}
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, RES);
	if (plus)
		resolver64(&a, RBASE);
	else
		resolver32(&a, RBASE);
	CKR(as_done(&a), "%s assemble", plus ? "PE32+" : "PE32");
	memset(&s, 0, sizeof s);
	s.plus = plus;
	s.text = a.b;
	s.text_n = a.n;
	s.entry_rva = PE_TEXT_RVA;
	img = pe_write(&s, &n);
	memset(&info, 0, sizeof info); itab_pe(&info);
	memset(&obj, 0, sizeof obj);
	CKR(kgenome_pe_image_parse(kof_buf_make(img, n), itab_pe(&info), &obj), "%s parse", plus ? "PE32+" : "PE32");
	obj.file_header = &info;
	obj.obj_size = n;
	{
		struct kgenome_diag_inputs in;

		memset(&in, 0, sizeof in);
		in.imports = imptab_hold(&obj, img, n);       /* the PE's one import table, as the engine hands it (PIPE-2) */
		sc = kgenome_diag_scan_with_inputs(&obj, img, n, KGENOME_DIAG_RUN_APIHASH, &in);
	}
	for (i = 0; sc && i < kgenome_diag_scan_count(sc); i++)
		nalloc += kgenome_diag_scan_at(sc, i)->cap == KGENOME_NUCLEO_ALLOC_EXEC;
	CKR(nalloc >= 1u, "%s the hash-resolved VirtualAlloc(RWX) made %u ALLOC_EXEC nodes (scan status %d)", plus ? "PE32+" : "PE32", nalloc,
	    sc ? (int)kgenome_diag_scan_status(sc) : -1);
	kgenome_diag_scan_free(sc);
	free(img);
	as_free(&a);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-EXTENT (2026-12-01, M): row ADV-E1a pins it */
	{ "ADV-E1a", "ADV-EXTENT" },
	/* KNOWN DEFECT ADV-EXTENT (2026-12-01, M): row ADV-E1b pins it */
	{ "ADV-E1b", "ADV-EXTENT" },
	/* KNOWN DEFECT ADV-EXTENT (2026-12-01, M): row ADV-E2c pins it */
	{ "ADV-E2c", "ADV-EXTENT" },
};

int main(void)
{
	int c64, k;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		e1_hdr(c64, 0);
		e1_hdr(c64, 1);
		e1_unmapped(c64);
		e1_init(c64);
		e1_tls(c64);
		e1_dll(c64);
		for (k = 0; k < 5; k++)
			e2(c64, k);
		e3_sym(c64, 0);
		e3_sym(c64, 1);
		e3_fde(c64);
		e4(c64);
	}
	e3_pdata();
	return adv_summary("adv_format");
}
