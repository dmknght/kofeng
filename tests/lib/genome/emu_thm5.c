/*
 * emu_thm5 - the dumper's special IAT patch (the loader's library-base compare) and the virtualised entry, on
 * hand-built i386/x64 PEs (constructed bytes only): a loader section (.prot, where the run starts) and the
 * program's two sections (.text, .data), which the run is told are the program (the module's declared ranges).
 *
 *   efl_new     the newer v2 build: the loader calls CloseHandle and then VirtualAlloc five times from .prot (the
 *               dumper's trigger); .prot holds the image-base compare block, the magic jump `dec ebx ; je J`, the
 *               IAT jumper `cmp [ebp+x], eax ; je`, `cmp eax, 0x50 ; jb` and three `sub ebx, ecx ; je J`. The run
 *               reaches the compare block, then the magic jump with ebx = 1 (the je is taken on the protector's
 *               own terms), and a `cmp eax, ecx ; pushfd` site before MJ_1 with eax = kernel32's base. Expected:
 *               MJ_1 removed (the run falls through instead of reaching J), the IAT jumper `90 E9`, the three
 *               sub-je removed, and the flags the site pushed are 0x246 (InstallEFLPatch). RED on base: the run
 *               takes the je to J and never reaches the site.
 *   efl_none    the same with no library base in any register at the site: the pushed flags are the machine's,
 *               and the site is cleared (a later visit with the base is not forced either) - the dumper's
 *               "Found no base in registers!".
 *   efl_old     the older build (no `dec ebx` before MJ_1) with `cmp ecx, eax ; pushfd ; jmp` sites: forced to
 *               0x287 when eax holds the base, and only then; the patched site's later visit without the base
 *               keeps the machine's flags.
 *   efl_old_wait the older build with no base in eax at the first visit: not forced and NOT cleared (the dumper's
 *               breakpoint stays), so the second visit, with the base, is forced.
 *   efl_v3      no `cmp eax, 0x50 ; jb` (the dumper's TMIATFix4 refuses, as on any layout that is not v2):
 *               nothing is patched or forced.
 *   efl_past    a `cmp r/m32, r32 ; pushfd` after MJ_1 is not a site (GetIATBPAddressNew, "added for 213.2"),
 *               and one with a 66 before it is not either.
 *   efl_v1      v1: `cmp eax, 0x10000` and three `cmp ecx, [ebp+x] ; je`: the three je removed and the IAT
 *               jumper made unconditional when the first compare runs (TMIATFixThemidaV1). RED on base.
 *
 *   vm_iat32, vm_delphi64, msvc64 (item 2): see each case below; msvc64 also with linker 3 (kept, the dumper's
 *               precondition).
 *
 * Why the old tests missed it: (a) the special IAT patch did not exist in the engine, so no test asked; the thm4
 * tests bind library addresses or wrappers the loader already chose, they never exercise the choice.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kgenome.h>
#include <genotype/image/pe_rebuild.h>
#include "../../info_itab.h"

#define HDR     0x400u
#define TXT     0x1000u
#define DAT     0x3000u
#define PRT     0x5000u
#define SLEN    0x2000u
#define F_LEN   (HDR + 3u * SLEN)
#define BASE64  0x0000000140000000ull
#define BASE32  0x00400000u

static int failures;

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void sec(uint8_t *s, const char *name, uint32_t rva, uint32_t off, uint32_t ch)
{
	memcpy(s, name, strlen(name));
	w32(s + 8, SLEN); w32(s + 12, rva); w32(s + 16, SLEN); w32(s + 20, off); w32(s + 36, ch);
}

/* .text, .data, .prot; the entry in .prot. */
static uint8_t *pe_new(unsigned bits)
{
	uint8_t *f = calloc(1, F_LEN), *nt, *o, *s;

	if (!f)
		return NULL;
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, bits == 64 ? 0x8664u : 0x14cu); w16(nt + 6, 3);
	w16(nt + 20, bits == 64 ? 0xF0u : 0xE0u);
	w16(nt + 22, bits == 64 ? 0x0022u : 0x0102u);
	o = nt + 24;
	if (bits == 64) {
		w16(o, 0x20b); w64(o + 24, BASE64); w32(o + 108, 16);
	} else {
		w16(o, 0x10b); w32(o + 28, BASE32); w32(o + 92, 16);
	}
	o[2] = 14;                                            /* MajorLinkerVersion: MSVC 14 */
	w32(o + 16, PRT); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, PRT + SLEN); w32(o + 60, HDR); w16(o + 68, 3);
	s = o + (bits == 64 ? 0xF0 : 0xE0);
	sec(s,      ".text", TXT, HDR,            0xE0000020u);
	sec(s + 40, ".data", DAT, HDR + SLEN,     0xC0000040u);
	sec(s + 80, ".prot", PRT, HDR + 2u * SLEN, 0xE0000020u);
	return f;
}

static uint8_t *at(uint8_t *f, uint32_t rva) { return f + HDR + (rva - TXT); }

static struct kgenome_emu *run(const uint8_t *f, struct kgenome_pe_info *pi, uint64_t insn)
{
	static const struct kgenome_emu_oep prog[2] = { { TXT, SLEN }, { DAT, SLEN } };
	struct kgenome_obj o;
	struct kgenome_emu_unp_report rep;
	struct kgenome_budget bud;
	struct kgenome_pe_imptab it;
	struct kgenome_emu *e;

	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = insn;
	if (!kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(pi), &o) || !pi->valid)
		return NULL;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, F_LEN), pi, &it, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){
		.file = f, .n = F_LEN, .info = pi, .imports = &it, .bud = &bud, .rep = &rep, .oep = prog, .n_oep = 2 });
	kgenome_pe_imptab_free(&it);
	return e;
}

static uint64_t addr_of(unsigned bits, const char *name)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(bits);
	struct kgenome_emu *e;
	uint64_t a = 0;

	if (!f)
		return 0;
	at(f, PRT)[0] = 0xEB; at(f, PRT)[1] = 0xFE;
	e = run(f, &pi, 4);
	if (e) {
		a = kgenome_emu_win_addr_of(e, name);
		kgenome_emu_free(e);
	}
	free(f);
	return a;
}

static uint32_t rd32(struct kgenome_emu *e, uint64_t va)
{
	uint8_t b[4] = { 0 };

	(void)kgenome_emu_read(e, va, b, 4u);
	return r32(b);
}

/* ---- the i386 loader that reaches the dumper's trigger ---- */

#define V(rva)   (BASE32 + (rva))
#define RES      (PRT + 0x1700u)      /* the flags a site pushed */
#define RES_J    (PRT + 0x1704u)      /* 1 when the magic jump was taken */
#define RES2     (PRT + 0x1708u)      /* a second visit's flags */
#define CELL     (PRT + 0x1710u)      /* [ebp+0x10] points at itself */
#define J        (PRT + 0x1600u)
#define SITE     (PRT + 0x0200u)      /* before MJ_1 */
#define CMPB     (PRT + 0x0300u)
#define IJ       (PRT + 0x0800u)

/* CloseHandle(0), then VirtualAlloc(0, 0x1000, 0x3000, 4) five times, all from .prot; then jmp CMPB */
static unsigned trigger(uint8_t *c, uint64_t ch, uint64_t va)
{
	unsigned k = 0, i;

	c[k++] = 0x6A; c[k++] = 0x00;                                     /* push 0 */
	c[k++] = 0xB8; w32(c + k, (uint32_t)ch); k += 4;                  /* mov eax, CloseHandle */
	c[k++] = 0xFF; c[k++] = 0xD0;                                     /* call eax */
	for (i = 0; i < 5u; i++) {
		c[k++] = 0x6A; c[k++] = 0x04;
		c[k++] = 0x68; w32(c + k, 0x3000u); k += 4;
		c[k++] = 0x68; w32(c + k, 0x1000u); k += 4;
		c[k++] = 0x6A; c[k++] = 0x00;
		c[k++] = 0xB8; w32(c + k, (uint32_t)va); k += 4;
		c[k++] = 0xFF; c[k++] = 0xD0;
	}
	c[k++] = 0xBD; w32(c + k, V(CELL) - 0x10u); k += 4;              /* mov ebp, CELL - 0x10 */
	c[k++] = 0xE9; w32(c + k, (uint32_t)(CMPB - (PRT + k + 4u))); k += 4;
	return k;
}

/* `0F 84 rel32` at rva to target rva */
static void je32(uint8_t *f, uint32_t rva, uint32_t to)
{
	uint8_t *c = at(f, rva);

	c[0] = 0x0F; c[1] = 0x84; w32(c + 2, to - (rva + 6u));
}

/*
 * The v2 section. `dec` puts the `dec ebx` before MJ_1 (the newer build); `site_old` writes `cmp ecx, eax ;
 * pushfd ; jmp` sites instead of `cmp eax, ecx ; pushfd`; `base` is what eax holds at the site.
 */
static uint8_t *v2_new(uint64_t ch, uint64_t va, int dec, int site_old, uint32_t base, uint32_t base2)
{
	uint8_t *f = pe_new(32), *c;
	unsigned k;
	uint32_t y, mj2;

	if (!f)
		return NULL;
	trigger(at(f, PRT), ch, va);
	w32(at(f, CELL), V(CELL));
	/* the image-base compare block: je +0 ; mov ecx,[ebp+0x10] ; mov ecx,[ecx] ; cmp ecx,[ebp+0x10] ; je +0x10 */
	c = at(f, CMPB);
	k = 0;
	c[k++] = 0x74; c[k++] = 0x00;
	c[k++] = 0x8B; c[k++] = 0x8D; w32(c + k, 0x10u); k += 4;
	c[k++] = 0x8B; c[k++] = 0x09;
	c[k++] = 0x3B; c[k++] = 0x8D; w32(c + k, 0x10u); k += 4;
	c[k++] = 0x74; c[k++] = 0x10;
	k += 0x10u;
	/* mov ebx, 1: the magic jump is taken unless MJ_1 is removed; the older fixture runs with 2 (not taken) */
	c[k++] = 0xBB; w32(c + k, dec ? 1u : 2u); k += 4;
	/* the magic jump: dec ebx ; je J. In the older fixture MJ_1 is a second `je J` after a byte that is not
	 * `dec ebx` (at PRT + 0x701), which the run never reaches: the dumper's hardware breakpoint on it never
	 * fires and nothing is patched there. */
	y = CMPB + k;
	c[k++] = 0x4B;
	je32(f, CMPB + k, J);
	if (!dec) {
		at(f, PRT + 0x700u)[0] = 0x90;
		je32(f, PRT + 0x701u, J);
	}
	k += 6;
	/* after the magic jumps: to the site */
	c[k++] = 0xE9; w32(c + k, SITE - (CMPB + k + 4u)); k += 4;
	(void)y;
	/* the site, visited twice: eax = base, then base2; the pushed flags stored at RES, then RES2 (= RES + 8) */
	c = at(f, SITE);
	k = 0;
	c[k++] = 0xB8; w32(c + k, base); k += 4;                          /* mov eax, base */
	c[k++] = 0xBF; w32(c + k, V(RES)); k += 4;                        /* mov edi, RES */
	c[k++] = 0xBE; w32(c + k, 2u); k += 4;                            /* mov esi, 2 */
	{
		const unsigned loop = k;

		c[k++] = 0xB9; w32(c + k, 1u); k += 4;                    /* mov ecx, 1 */
		if (site_old) {
			c[k++] = 0x3B; c[k++] = 0xC8;                     /* cmp ecx, eax */
			c[k++] = 0x9C;                                    /* pushfd */
			c[k++] = 0xE9; w32(c + k, 0u); k += 4;            /* jmp +0 */
		} else {
			c[k++] = 0x39; c[k++] = 0xC8;                     /* cmp eax, ecx */
			c[k++] = 0x9C;                                    /* pushfd */
		}
		c[k++] = 0x5A;                                            /* pop edx */
		c[k++] = 0x89; c[k++] = 0x17;                             /* mov [edi], edx */
		c[k++] = 0x83; c[k++] = 0xC7; c[k++] = 0x08;              /* add edi, 8 */
		c[k++] = 0xB8; w32(c + k, base2); k += 4;                 /* mov eax, base2 */
		c[k++] = 0x4E;                                            /* dec esi */
		c[k++] = 0x75; c[k] = (uint8_t)(loop - (k + 1u)); k++;    /* jnz loop */
	}
	c[k++] = 0xEB; c[k++] = 0xFE;
	/* J: the magic jump taken */
	c = at(f, J);
	c[0] = 0xC7; c[1] = 0x05; w32(c + 2, V(RES_J)); w32(c + 6, 1u);
	c[10] = 0xEB; c[11] = 0xFE;
	/* the IAT jumper (cmp [ebp+0x20], eax ; je somewhere that is not J), cmp eax, 0x50 ; jb, three sub ebx, ecx ; je J */
	c = at(f, IJ);
	c[0] = 0x39; c[1] = 0x85; w32(c + 2, 0x20u);
	je32(f, IJ + 6u, IJ + 0x80u);
	c = at(f, IJ + 0x20u);
	c[0] = 0x83; c[1] = 0xF8; c[2] = 0x50; c[3] = 0x0F; c[4] = 0x82; w32(c + 5, 0x10u);
	for (mj2 = IJ + 0x40u, k = 0; k < 3u; k++, mj2 += 0x20u) {
		c = at(f, mj2);
		c[0] = 0x2B; c[1] = 0xD9;
		je32(f, mj2 + 2u, J);
	}
	return f;
}

static void efl_case(const char *name, int dec, int site_old, uint32_t base, uint32_t base2,
		     uint32_t want1, uint32_t want2, int want_j, int want_patch)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	uint8_t *f, ij[2] = { 0 }, mj[6] = { 0 };
	struct kgenome_emu *e;
	char what[160];

	ck(ch && va, "efl: fixture: CloseHandle and VirtualAlloc have stubs");
	f = v2_new(ch, va, dec, site_old, base, base2);
	if (!f)
		return;
	e = run(f, &pi, 20000);
	if (!e) {
		ck(0, "efl: the run was built");
		free(f);
		return;
	}
	(void)kgenome_emu_read(e, V(IJ + 6u), ij, 2u);
	(void)kgenome_emu_read(e, V(IJ + 0x42u), mj, 6u);
	snprintf(what, sizeof what, "%s: the magic jump %s", name, want_j ? "is taken (nothing patched)" : "is removed, the run falls through");
	ck(rd32(e, V(RES_J)) == (uint32_t)want_j, what);
	snprintf(what, sizeof what, "%s: the IAT jumper and the sub-je %s", name, want_patch ? "patched (90 E9, nops)" : "untouched");
	ck(want_patch ? (ij[0] == 0x90 && ij[1] == 0xE9 && mj[0] == 0x90 && mj[5] == 0x90)
		      : (ij[0] == 0x0F && ij[1] == 0x84 && mj[0] == 0x0F), what);
	snprintf(what, sizeof what, "%s: the first visit's flags are %#x (got %#x)", name, want1, rd32(e, V(RES)));
	ck(rd32(e, V(RES)) == want1, what);
	snprintf(what, sizeof what, "%s: the second visit's flags are %#x (got %#x)", name, want2, rd32(e, V(RES2)));
	ck(rd32(e, V(RES2)) == want2, what);
	kgenome_emu_free(e);
	free(f);
}

static void efl_v3(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	const uint32_t k32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 32);
	uint8_t *f = v2_new(ch, va, 1, 0, k32, k32);
	struct kgenome_emu *e;

	if (!f)
		return;
	memset(at(f, IJ + 0x20u), 0, 8);             /* no `cmp eax, 0x50 ; jb`: not the v2 layout */
	e = run(f, &pi, 20000);
	ck(e && rd32(e, V(RES_J)) == 1u && rd32(e, V(RES)) == 0u,
	   "efl_v3: without the dumper's patterns nothing is patched (the magic jump is taken, no site runs)");
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* Redirect the jump that follows the magic jump to `to`. */
static void after_magic(uint8_t *f, uint32_t to)
{
	uint8_t *m = at(f, CMPB);
	unsigned i;

	for (i = 0; i < 0x60u; i++)
		if (m[i] == 0xE9 && r32(m + i + 1) == SITE - (CMPB + i + 5u)) {
			w32(m + i + 1, to - (CMPB + i + 5u));
			return;
		}
}

/* mov eax, k32 ; mov ecx, 1 ; [66] cmp eax, ecx ; pushfd ; pop edx ; mov [RES], edx ; jmp $ */
static void site_at(uint8_t *f, uint32_t rva, uint32_t k32, int p66)
{
	uint8_t *c = at(f, rva);
	unsigned k = 0;

	c[k++] = 0xB8; w32(c + k, k32); k += 4;
	c[k++] = 0xB9; w32(c + k, 1u); k += 4;
	if (p66)
		c[k++] = 0x66;
	c[k++] = 0x39; c[k++] = 0xC8; c[k++] = 0x9C;
	c[k++] = 0x5A; c[k++] = 0x89; c[k++] = 0x15; w32(c + k, V(RES)); k += 4;
	c[k++] = 0xEB; c[k++] = 0xFE;
}

/* a site past MJ_1, and one with 66 before it: neither is forced */
static void efl_past(void)
{
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	const uint32_t k32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 32);
	unsigned v;

	for (v = 0; v < 2u; v++) {
		static struct kgenome_pe_info pi;
		itab_pe(&pi);
		uint8_t *f = v2_new(ch, va, 1, 0, k32, k32);
		const uint32_t to = v ? PRT + 0x100u : PRT + 0x1000u;   /* past MJ_1 / before it with a 66 */
		struct kgenome_emu *e;
		uint32_t fl;

		if (!f)
			return;
		site_at(f, to, k32, (int)v);
		after_magic(f, to);
		e = run(f, &pi, 20000);
		fl = e ? rd32(e, V(RES)) : 0u;
		ck(e && rd32(e, V(RES_J)) == 0u, "efl_past: the magic jumps were patched (the fixture reached the site)");
		ck(e && fl && fl != 0x246u, v ? "efl_past: a 66-prefixed compare is not a site: its flags are the machine's"
					      : "efl_past: a `cmp ; pushfd` after MJ_1 is not a site: its flags are the machine's");
		if (e)
			kgenome_emu_free(e);
		free(f);
	}
}

/* v1: cmp eax, 0x10000 ; jae, then three `cmp ecx,[ebp+x] ; je` and the IAT jumper */
static void efl_v1(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	uint8_t *f = pe_new(32), *c;
	struct kgenome_emu *e;
	unsigned k = 0, i;
	const uint32_t bc = PRT + 0x400u;
	uint8_t a[2] = { 0 }, b[6] = { 0 }, d[6] = { 0 };

	if (!f)
		return;
	trigger(at(f, PRT), ch, va);
	w32(at(f, CELL), V(CELL));
	/* the jump at the trigger's end goes to CMPB: CMPB jumps on to the first base compare */
	c = at(f, CMPB);
	c[0] = 0xE9; w32(c + 1, bc - (CMPB + 5u));
	c = at(f, PRT + 0x380u);
	c[0] = 0x3D; w32(c + 1, 0x10000u); c[5] = 0x0F; c[6] = 0x83; w32(c + 7, 0x10u);
	/* three base compares: cmp ecx,[ebp+0x10] (equal: ecx = CELL) ; je J (rel32 < 64 KiB) */
	c = at(f, bc);
	c[k++] = 0xB9; w32(c + k, V(CELL)); k += 4;                       /* mov ecx, CELL (not part of a pattern) */
	for (i = 0; i < 3u; i++) {
		c[k++] = 0x3B; c[k++] = 0x8D; w32(c + k, 0x10u); k += 4;
		je32(f, bc + k, J);
		k += 6;
	}
	c[k++] = 0xEB; c[k++] = 0xFE;
	c = at(f, J);
	c[0] = 0xC7; c[1] = 0x05; w32(c + 2, V(RES_J)); w32(c + 6, 1u);
	c[10] = 0xEB; c[11] = 0xFE;
	c = at(f, IJ);
	c[0] = 0x39; c[1] = 0x85; w32(c + 2, 0x20u);
	je32(f, IJ + 6u, IJ + 0x80u);
	/* the first base compare is the bp: the trigger's mov ecx precedes it, so the bp is at bc + 5 */
	e = run(f, &pi, 20000);
	if (e) {
		(void)kgenome_emu_read(e, V(IJ + 6u), a, 2u);
		(void)kgenome_emu_read(e, V(bc + 5u + 6u), b, 6u);
		(void)kgenome_emu_read(e, V(bc + 5u + 2u * 12u + 6u), d, 6u);
	}
	ck(e && rd32(e, V(RES_J)) == 0u, "efl_v1: the base compares' je removed: the run never reaches the wrapping path");
	ck(a[0] == 0x90 && a[1] == 0xE9 && b[0] == 0x90 && b[5] == 0x90 && d[0] == 0x90,
	   "efl_v1: the IAT jumper `90 E9`, the first and third je nops");
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* the flags `cmp a, b` (32-bit) leaves, as pushfd pushes them (bit 1 and IF set) */
static uint32_t cmp_flags(uint32_t a, uint32_t b)
{
	uint32_t r = a - b, f = 0x202u, x = r & 0xffu, n = 0;

	if (a < b) f |= 0x001u;
	for (; x; x >>= 1) n += x & 1u;
	if (!(n & 1u)) f |= 0x004u;
	if ((a & 0xfu) < (b & 0xfu)) f |= 0x010u;
	if (!r) f |= 0x040u;
	if (r & 0x80000000u) f |= 0x080u;
	if (((a ^ b) & (a ^ r)) & 0x80000000u) f |= 0x800u;
	return f;
}

/* ---- item 2: the virtualised entry ---- */

static int image(struct kgenome_emu *e, const struct kgenome_pe_info *pi, uint64_t base, uint8_t **out, uint64_t *olen)
{
	kgenome_emu_limit_insn(e, kgenome_emu_insn_count(e) + (8u << 20));
	return kgenome_emu_unp_pe_image(e, pi, base, 64u << 20, out, olen) && *out;
}

static uint32_t entry_of(const uint8_t *out) { return r32(out + r32(out + 0x3c) + 24u + 16u); }

/* 1 when the rebuilt import directory binds slot `slot` (any name) */
static int bound_at(const uint8_t *out, uint64_t olen, uint32_t slot, unsigned w)
{
	uint32_t lf = r32(out + 0x3c), d = r32(out + lf + 24u + (w == 8u ? 112u : 96u) + 8u), k;

	for (; d && d + 20u <= olen; d += 20u) {
		uint32_t ilt = r32(out + d), ft = r32(out + d + 16u);

		if (!ilt && !ft)
			break;
		for (k = 0; ilt + w * k + w <= olen; k++) {
			uint64_t v = w == 8u ? ((uint64_t)r32(out + ilt + 8u * k) | (uint64_t)r32(out + ilt + 8u * k + 4u) << 32)
					     : r32(out + ilt + 4u * k);

			if (!v)
				break;
			if (ft + w * k == slot)
				return 1;
		}
	}
	return 0;
}

static unsigned st32(uint8_t *c, uint32_t va, uint32_t v)
{
	c[0] = 0xC7; c[1] = 0x05; w32(c + 2, va); w32(c + 6, v);
	return 10;
}

static unsigned st64(uint8_t *c, uint64_t va, uint64_t v)
{
	unsigned i = 0;

	c[i++] = 0x48; c[i++] = 0xB9; w64(c + i, va); i += 8;
	c[i++] = 0x48; c[i++] = 0xB8; w64(c + i, v); i += 8;
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;
	return i;
}

/*
 * vm_iat32 / redirect: i386. The loader binds VirtualAlloc and VirtualProtect at .data+0x100 and two library
 * addresses no code reads at .data+0x800, and hands over at .text, which is `jmp` into .prot (the VM). The one
 * `call [slot]` of the program is deep in .text (past the walk from the entry). Expected: the IAT is found by
 * reading the code section straight through (only the run the code names is bound), and the entry is
 * redirected through a stub in .kofimp that restores the protector's entry in the header and jumps to the VM;
 * the `jmp` at the old entry is kept. RED on base: the section scan binds the two unreferenced addresses too,
 * and the entry is the `jmp`.
 */
static void vm_iat32(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t va = addr_of(32, "VirtualAlloc"), vp = addr_of(32, "VirtualProtect");
	const uint64_t sl = addr_of(32, "Sleep"), ex = addr_of(32, "ExitProcess");
	uint8_t *f = pe_new(32), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;

	if (!f)
		return;
	c = at(f, PRT);
	k += st32(c + k, V(DAT + 0x100u), (uint32_t)va);
	k += st32(c + k, V(DAT + 0x104u), (uint32_t)vp);
	k += st32(c + k, V(DAT + 0x800u), (uint32_t)sl);
	k += st32(c + k, V(DAT + 0x804u), (uint32_t)ex);
	c[k++] = 0xB8; w32(c + k, V(TXT)); k += 4;
	c[k++] = 0xFF; c[k++] = 0xE0;                                     /* jmp eax: hand over */
	c = at(f, PRT + 0x100u);                                          /* the VM */
	c[0] = 0xEB; c[1] = 0xFE;
	c = at(f, TXT);
	c[0] = 0xE9; w32(c + 1, (PRT + 0x100u) - (TXT + 5u));             /* the virtualised entry */
	c[5] = 0x90;                                                      /* keeps the straight read on the call */
	c = at(f, TXT + 0x1000u);
	c[0] = 0xFF; c[1] = 0x15; w32(c + 2, V(DAT + 0x104u));            /* call [VirtualProtect] */
	e = run(f, &pi, 20000);
	if (e && image(e, &pi, BASE32, &out, &olen)) {
		const uint32_t ep = entry_of(out);
		const uint8_t *p = out + ep;

		ck(bound_at(out, olen, DAT + 0x104u, 4u) && bound_at(out, olen, DAT + 0x100u, 4u),
		   "vm_iat32: the slots the code names are bound (the code read straight through)");
		ck(!bound_at(out, olen, DAT + 0x800u, 4u) && !bound_at(out, olen, DAT + 0x804u, 4u),
		   "vm_iat32: the two library addresses no code reads are not");
		ck(ep >= PRT + SLEN && p[0] == 0x6A && p[21] == 0xC7 && p[22] == 0x05 &&
		   r32(p + 23) == BASE32 + 0x80u + 0x28u && r32(p + 27) == PRT && p[15] == 0xFF && p[16] == 0x15 &&
		   r32(p + 17) == BASE32 + DAT + 0x104u && p[53] == 0xE9 && ep + 58u + r32(p + 54) == PRT + 0x100u,
		   "redirect: the entry is a stub after the imports that restores the protector's entry in the header "
		   "through VirtualProtect and jumps into the VM");
		ck(out[TXT] == 0xE9 && TXT + 5u + r32(out + TXT + 1u) == PRT + 0x100u,
		   "redirect: the `jmp` at the old entry is kept (no byte of the program overwritten)");
	} else {
		ck(0, "vm_iat32: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/*
 * vm_delphi64: amd64, a Delphi program ("Bool" at .text+10): the first two `jmp [m]` of the code read slots no
 * program call uses (two library addresses at .data+0x800), the third the IAT. The entry (.text+0x800) is `jmp`
 * into the VM. Expected: the linear read starts at the third FF 25 and only the IAT run is bound. RED on base:
 * the section scan binds both runs.
 */
static void vm_delphi64(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t va = addr_of(64, "VirtualAlloc"), vp = addr_of(64, "VirtualProtect");
	const uint64_t sl = addr_of(64, "Sleep"), ex = addr_of(64, "ExitProcess");
	uint8_t *f = pe_new(64), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0, i;
	static const uint32_t ff[3] = { TXT + 0x20u, TXT + 0x30u, TXT + 0x40u };
	static const uint32_t sl3[3] = { DAT + 0x800u, DAT + 0x808u, DAT + 0x108u };

	if (!f)
		return;
	c = at(f, PRT);
	k += st64(c + k, BASE64 + DAT + 0x100u, va);
	k += st64(c + k, BASE64 + DAT + 0x108u, vp);
	k += st64(c + k, BASE64 + DAT + 0x800u, sl);
	k += st64(c + k, BASE64 + DAT + 0x808u, ex);
	c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, BASE64 + TXT + 0x800u); k += 8;
	c[k++] = 0xFF; c[k++] = 0xE0;
	c = at(f, PRT + 0x100u);
	c[0] = 0xEB; c[1] = 0xFE;
	c = at(f, TXT);
	memcpy(c + 10, "Bool", 4);
	for (i = 0; i < 3u; i++) {
		c = at(f, ff[i]);
		c[0] = 0xFF; c[1] = 0x25; w32(c + 2, sl3[i] - (ff[i] + 6u));
	}
	c = at(f, TXT + 0x800u);
	c[0] = 0xE9; w32(c + 1, (PRT + 0x100u) - (TXT + 0x800u + 5u));
	e = run(f, &pi, 20000);
	if (e && image(e, &pi, BASE64, &out, &olen)) {
		ck(bound_at(out, olen, DAT + 0x108u, 8u) && bound_at(out, olen, DAT + 0x100u, 8u),
		   "vm_delphi64: the IAT the third `jmp [m]` names is bound");
		ck(!bound_at(out, olen, DAT + 0x800u, 8u) && !bound_at(out, olen, DAT + 0x808u, 8u),
		   "vm_delphi64: the slots the two type-metadata `jmp [m]` name are not");
	} else {
		ck(0, "vm_delphi64: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/*
 * msvc64: amd64, virtualised AND stolen. The loader reads two adjacent bytes of .text at X (the `jmp` the VM
 * replaced), CALLS the program's __security_init_cookie H (so the run hands over at H with the return address in
 * .prot), and when H returns, jumps to the CRT's main M. No `call H ; jmp` is left in the code. Expected: the
 * start is X, written back as `sub rsp, 0x28 ; call H ; add rsp, 0x28 ; jmp M` (WriteMSVCOEP). RED on base: the
 * entry is H.
 */
static void msvc64(unsigned linker)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(64), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;
	const uint32_t X = TXT + 0x100u, H = TXT + 0x400u, M = TXT + 0x600u;

	if (!f)
		return;
	w32(f + 0x40 + 24 + 4, SLEN);                                     /* SizeOfCode: the guard's range */
	f[0x40 + 24 + 2] = (uint8_t)linker;
	c = at(f, PRT);
	c[k++] = 0x48; c[k++] = 0xB9; w64(c + k, BASE64 + X); k += 8;     /* mov rcx, X */
	c[k++] = 0x8A; c[k++] = 0x01;                                     /* mov al, [rcx] */
	c[k++] = 0x8A; c[k++] = 0x41; c[k++] = 0x01;                      /* mov al, [rcx+1] */
	c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, BASE64 + H); k += 8;
	c[k++] = 0xFF; c[k++] = 0xD0;                                     /* call rax: H */
	c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, BASE64 + M); k += 8;
	c[k++] = 0xFF; c[k++] = 0xE0;                                     /* jmp rax: M */
	at(f, X)[0] = 0xE9; w32(at(f, X) + 1, (PRT + 0x100u) - (X + 5u));
	at(f, H)[0] = 0xC3;                                               /* init cookie: ret */
	at(f, M)[0] = 0xEB; at(f, M)[1] = 0xFE;
	e = run(f, &pi, 20000);
	if (e && image(e, &pi, BASE64, &out, &olen)) {
		const uint8_t *p = out + X;

		if (linker != 14u) {
			/* the dumper assumes an MSVC start only for the linkers it knows (TryFindCorrectOEP) */
			ck(entry_of(out) == H && p[0] == 0xE9, "msvc64: linker 3 is not one an MSVC start is assumed for: kept");
			goto done;
		}
		ck(entry_of(out) == X, "msvc64: the start is where the VM read the replaced jump");
		ck(p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC && p[3] == 0x28 && p[4] == 0xE8 &&
		   X + 9u + r32(p + 5) == H && p[9] == 0x48 && p[12] == 0x28 && p[13] == 0xE9 && X + 18u + r32(p + 14) == M,
		   "msvc64: written back as sub rsp, 0x28 ; call <cookie> ; add rsp, 0x28 ; jmp <main>");
	} else {
		ck(0, "msvc64: an image was rebuilt");
	}
done:
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

int main(void);
int main(void)
{
	const uint32_t k32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 32);
	const uint32_t u32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_USER32, 32);

	ck(k32 && u32, "fixture: kernel32 and user32 have bases");
	/* newer build: forced while a base is in a register, at both visits (the patched site's hook) */
	efl_case("efl_new", 1, 0, k32, u32, 0x246u, 0x246u, 0, 1);
	/* no base at the first visit: not forced, and the sites are cleared, so the second (with a base) is not either */
	efl_case("efl_none", 1, 0, 0x1234u, k32, cmp_flags(0x1234u, 1u), cmp_flags(k32, 1u), 0, 1);
	/* older build, `cmp ecx, eax ; pushfd ; jmp` sites: 0x287 when eax is the base; not when it is not */
	efl_case("efl_old", 0, 1, k32, 0x5678u, 0x287u, cmp_flags(1u, 0x5678u), 0, 0);
	/* older build, eax not a base at the first visit: the breakpoint waits (not cleared), the second is forced */
	efl_case("efl_old_wait", 0, 1, 0x5678u, k32, cmp_flags(1u, 0x5678u), 0x287u, 0, 0);
	efl_v3();
	efl_past();
	efl_v1();
	vm_iat32();
	vm_delphi64();
	msvc64(14u);
	msvc64(3u);
	printf("emu thm5: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
