/*
 * emu_thm_rebuild - what the Themida resume (fix_thm2) changed in the emulated unpack, each on a hand-built
 * PE32+ with two sections (.text, where the run starts, and .data). Constructed bytes only.
 *
 *   imports    the loader binds the program's slots itself and clears the import directory, so the rebuilt
 *              image had no import table (THM-4 "imports not rebuilt"). The guest writes the addresses of
 *              kernel32 exports into .data - three slots, a foreign value, two more - as a loader's binding
 *              leaves them. The rebuilt image must carry an import directory that names each slot, in two
 *              descriptors (RED on base: no directory). Missed because (a) nothing rebuilt imports from a
 *              run, so no test asked.
 *   imp_gap    kgenome_pe_write_imports itself: two runs of ONE library with a gap between them must be two
 *              descriptors, or the second run's names bind the slots after the first run's (RED on base: one
 *              descriptor, the fourth name at the wrong slot). Missed because (b) every caller's test
 *              declared one contiguous run per library.
 *   oep_watch  the rebuilt entry is the hand-over: the run is ended at a declared program range and rip is
 *              there. The section was entered once before, outside the declared range (a helper the
 *              loader calls), so the last section first entered - what the entry was read from - is the
 *              helper (RED on base). Missed because (b) the hand-over and the first entry into its section
 *              were always one instruction in the tests.
 *   oep_clr    a run that ends entering _CorExeMain (a managed program): the entry is the one the header
 *              holds in memory when the loader restored it outside the section the run started in (RED on
 *              base: the hop), and 0 when it did not (a guard: here the run never left .text, so the hop
 *              was 0 on base too). Missed because (a).
 *   thm6       a Zw* name is its Nt* model (ZwQueryInformationProcess(0x1e) = STATUS_PORT_NOT_SET), and
 *              CheckRemoteDebuggerPresent, IsWow64Process and GetThreadContext write the no-debugger
 *              answer into their out-parameter and succeed (RED on base: 0 over the caller's buffer).
 *              Missed because (c): unmodelled_call_is_named checks the call is logged, not the answer.
 *   dll        a DLL's entry is DllMain(image base, DLL_PROCESS_ATTACH, 0): the run started a DLL like an EXE,
 *              every register the entry address (RED on base). Missed because (a): no test ran a DLL.
 *   thm7       NtQueryInformationProcess answers ProcessDebugPort (7: 0, success), ProcessDebugObjectHandle
 *              (0x1e: handle 0, STATUS_PORT_NOT_SET) and ProcessDebugFlags (0x1f: 1, success) as Windows
 *              with no debugger does (RED on base: STATUS_INVALID_INFO_CLASS). Missed because (a).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <kgenome.h>
#include <genotype/image/pe_rebuild.h>
#include "../../info_itab.h"

#define BASE    0x0000000140000000ull
#define HDR     0x400u
#define TXT     0x1000u
#define TXTLEN  0x2000u
#define DAT     0x3000u
#define DATLEN  0x2000u
#define F_LEN   (HDR + TXTLEN + DATLEN)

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
static uint64_t r64(const uint8_t *p) { return (uint64_t)r32(p) | (uint64_t)r32(p + 4) << 32; }

static unsigned mov_rax(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB8; w64(c + 2, v); return 10; }
static unsigned mov_rcx(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB9; w64(c + 2, v); return 10; }
static unsigned mov_rdx(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xBA; w64(c + 2, v); return 10; }
static unsigned mov_r8(uint8_t *c, uint64_t v) { c[0] = 0x49; c[1] = 0xB8; w64(c + 2, v); return 10; }
static unsigned mov_r9(uint8_t *c, uint64_t v) { c[0] = 0x49; c[1] = 0xB9; w64(c + 2, v); return 10; }
/* mov [rcx], rax ; via rcx = va */
static unsigned store(uint8_t *c, uint64_t va, uint64_t v)
{
	unsigned i = mov_rcx(c, va);

	i += mov_rax(c + i, v);
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;
	return i;
}
/* mov [r?], rax where the result of a call is kept: mov rcx, va ; mov [rcx], rax */
static unsigned keep_rax(uint8_t *c, uint64_t va)
{
	unsigned i = mov_rcx(c, va);

	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;
	return i;
}

static uint8_t *pe_new(void)
{
	uint8_t *f = calloc(1, F_LEN), *nt, *o, *s;

	if (!f)
		return NULL;
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x8664); w16(nt + 6, 2); w16(nt + 20, 0xF0); w16(nt + 22, 0x0022);
	o = nt + 24;
	w16(o, 0x20b); w32(o + 16, TXT); w64(o + 24, BASE); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, DAT + DATLEN); w32(o + 60, HDR); w16(o + 68, 3); w32(o + 108, 16);
	s = o + 0xF0;
	memcpy(s, ".text\0\0", 8); w32(s + 8, TXTLEN); w32(s + 12, TXT); w32(s + 16, TXTLEN);
	w32(s + 20, HDR); w32(s + 36, 0xE0000020u);
	s += 40;
	memcpy(s, ".data\0\0", 8); w32(s + 8, DATLEN); w32(s + 12, DAT); w32(s + 16, DATLEN);
	w32(s + 20, HDR + TXTLEN); w32(s + 36, 0xE0000060u);
	return f;
}

static struct kgenome_emu *run(const uint8_t *f, struct kgenome_pe_info *pi, uint64_t insn,
			       const struct kgenome_emu_oep *oep, unsigned n_oep)
{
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
		.file = f, .n = F_LEN, .info = pi, .imports = &it, .bud = &bud, .rep = &rep, .oep = oep, .n_oep = n_oep });
	kgenome_pe_imptab_free(&it);
	return e;
}

/* The address of an export in a fresh machine (the layout is the same in every run). */
static uint64_t addr_of(const char *name)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new();
	struct kgenome_emu *e;
	uint64_t a = 0;

	if (!f)
		return 0;
	f[HDR] = 0xEB; f[HDR + 1] = 0xFE;
	e = run(f, &pi, 4, NULL, 0);
	if (e) {
		a = kgenome_emu_win_addr_of(e, name);
		kgenome_emu_free(e);
	}
	free(f);
	return a;
}

/* ---- imports ---------------------------------------------------------------------------------------- */

static uint32_t dir_rva(const uint8_t *out, unsigned d)
{
	uint32_t lf = r32(out + 0x3c);

	return r32(out + lf + 24u + 112u + 8u * d);
}

/* The name the image's import directory binds to slot `slot`, or NULL. */
static const char *bound(const uint8_t *out, uint64_t olen, uint32_t slot, unsigned *ndesc)
{
	uint32_t at = dir_rva(out, 1), k;
	const char *hit = NULL;

	*ndesc = 0;
	for (; at && at + 20u <= olen; at += 20u) {
		uint32_t ilt = r32(out + at), ft = r32(out + at + 16u);

		if (!ilt && !ft)
			break;
		(*ndesc)++;
		for (k = 0; ilt + 8u * k + 8u <= olen; k++) {
			uint64_t v = r64(out + ilt + 8u * k);

			if (!v)
				break;
			if (ft + 8u * k == slot && v + 2u < olen)
				hit = (const char *)out + v + 2u;
		}
	}
	return hit;
}

static void imports(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	static const char *const fn[5] = { "VirtualProtect", "VirtualAlloc", "ExitProcess", "GetTickCount", "Sleep" };
	static const uint32_t slot[5] = { DAT + 0x100u, DAT + 0x108u, DAT + 0x110u, DAT + 0x120u, DAT + 0x128u };
	uint64_t a[5];
	uint8_t *f = pe_new(), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned i, k = 0, nd = 0, good = 0;

	for (i = 0; i < 5u; i++)
		a[i] = addr_of(fn[i]);
	ck(a[0] && a[1] && a[2] && a[3] && a[4], "imports: fixture: the five exports have stubs");
	if (!f)
		return;
	c = f + HDR;
	for (i = 0; i < 5u; i++)
		k += store(c + k, BASE + slot[i], a[i]);
	k += store(c + k, BASE + DAT + 0x118u, 0x4141414141414141ull);   /* a foreign value between the runs */
	c[k++] = 0xEB; c[k++] = 0xFE;
	e = run(f, &pi, 2000, NULL, 0);
	ck(e != NULL, "imports: the run was made");
	if (e && kgenome_emu_unp_pe_image(e, &pi, BASE, 64u << 20, &out, &olen) && out) {
		ck(dir_rva(out, 1) != 0, "imports: the rebuilt image has an import directory");
		for (i = 0; i < 5u; i++) {
			const char *nm = bound(out, olen, slot[i], &nd);

			good += nm && !strcmp(nm, fn[i]);
		}
		ck(good == 5u, "imports: every bound slot is named, at its own slot");
		ck(nd == 2u, "imports: two runs of kernel32 are two descriptors");
		ck(dir_rva(out, 12) == DAT + 0x100u, "imports: the IAT directory starts at the first slot");
	} else {
		ck(0, "imports: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

static void imp_gap(void)
{
	static uint8_t img[0x4000];
	static const char pool[] = "kernel32.dll\0A1\0A2\0A3";
	struct kgenome_imp_decl d[3];
	uint64_t need;
	unsigned nd = 0;
	const char *nm;

	memset(d, 0, sizeof d);
	memset(img, 0, sizeof img);
	img[0x3c] = 0x40;
	d[0].iat_rva = 0x1000u; d[0].dll_off = 0; d[0].fn_off = 13;
	d[1].iat_rva = 0x1008u; d[1].dll_off = 0; d[1].fn_off = 16;
	d[2].iat_rva = 0x1100u; d[2].dll_off = 0; d[2].fn_off = 19;   /* the same library after a gap */
	need = kgenome_pe_imports_size(d, 3, pool, sizeof pool, 1);
	ck(need && kgenome_pe_write_imports(img, sizeof img, 0x2000u, d, 3, pool, sizeof pool, 1) == need,
	   "imp_gap: the table is written");
	/* point the image's import directory at it, as the header writer does */
	w32(img + 0x40 + 24u + 112u + 8u, 0x2000u);
	nm = bound(img, sizeof img, 0x1100u, &nd);
	ck(nd == 2u, "imp_gap: two runs of one library with a gap are two descriptors");
	ck(nm && !strcmp(nm, "A3"), "imp_gap: the name after the gap binds its own slot");
	nm = bound(img, sizeof img, 0x1010u, &nd);
	ck(!nm, "imp_gap: and not the slot after the first run");
}

/* ---- the entry point -------------------------------------------------------------------------------- */

static uint32_t entry_of(const uint8_t *out)
{
	return r32(out + r32(out + 0x3c) + 24u + 16u);
}

static void oep_watch(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(), *c, *out = NULL;
	struct kgenome_emu *e;
	struct kgenome_emu_oep oep = { DAT + 0x800u, 0x800u };   /* the program: the second half of .data */
	uint64_t olen = 0;
	unsigned k = 0;

	if (!f)
		return;
	c = f + HDR;
	/* the helper in .data (not the program): ret */
	f[HDR + TXTLEN + 0x100u] = 0xC3;
	/* the program's first instruction, written by the loader: spin */
	k += mov_rax(c + k, BASE + DAT + 0x900u);
	c[k++] = 0x66; c[k++] = 0xC7; c[k++] = 0x00; w16(c + k, 0xFEEBu); k += 2;   /* mov word [rax], 0xfeeb */
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;                 /* sub rsp, 0x28 */
	k += mov_rax(c + k, BASE + DAT + 0x100u);
	c[k++] = 0xFF; c[k++] = 0xD0;                                               /* call the helper */
	k += mov_rax(c + k, BASE + DAT + 0x900u);
	c[k++] = 0xFF; c[k++] = 0xE0;                                               /* jmp rax: the hand-over */
	e = run(f, &pi, 5000, &oep, 1);
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF, "oep_watch: the run ended at the hand-over");
	if (e && kgenome_emu_unp_pe_image(e, &pi, BASE, 64u << 20, &out, &olen) && out)
		ck(entry_of(out) == DAT + 0x900u, "oep_watch: the rebuilt entry is the hand-over, not the helper");
	else
		ck(0, "oep_watch: an image was rebuilt");
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* VirtualProtect(at, 0x1000, PAGE_READWRITE, old = BASE + DAT + 0x300): what a loader does before it writes into the header, which is READONLY. */
static unsigned vprot_rw(uint8_t *c, uint64_t vp, uint64_t at)
{
	unsigned k = 0;

	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;                 /* sub rsp, 0x28 */
	k += mov_rcx(c + k, at);
	k += mov_rdx(c + k, 0x1000u);
	k += mov_r8(c + k, 4u);
	k += mov_r9(c + k, BASE + DAT + 0x300u);
	k += mov_rax(c + k, vp);
	c[k++] = 0xFF; c[k++] = 0xD0;                                               /* call rax */
	return k;
}

static void oep_clr(int restore)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint64_t ll = addr_of("LoadLibraryA"), gp = addr_of("GetProcAddress");
	uint8_t *f = pe_new(), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;

	ck(ll && gp, "oep_clr: fixture: LoadLibraryA and GetProcAddress have stubs");
	if (!f)
		return;
	memcpy(f + HDR + TXTLEN, "mscoree.dll", 12);
	memcpy(f + HDR + TXTLEN + 0x20u, "_CorExeMain", 12);
	c = f + HDR;
	if (restore) {
		/* the loader puts the program's entry back into the header in memory: .data + 0x400 */
		k += vprot_rw(c + k, addr_of("VirtualProtect"), BASE);
		k += store(c + k, BASE + 0x40u + 24u + 16u, DAT + 0x400u);
	}
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;
	k += mov_rcx(c + k, BASE + DAT);
	k += mov_rax(c + k, ll);
	c[k++] = 0xFF; c[k++] = 0xD0;
	c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0xC1;                                 /* mov rcx, rax */
	k += mov_rdx(c + k, BASE + DAT + 0x20u);
	k += mov_rax(c + k, gp);
	c[k++] = 0xFF; c[k++] = 0xD0;
	c[k++] = 0xFF; c[k++] = 0xD0;                                               /* call _CorExeMain */
	c[k++] = 0xEB; c[k++] = 0xFE;
	e = run(f, &pi, 20000, NULL, 0);
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF, "oep_clr: the run ended in the runtime");
	if (e && kgenome_emu_unp_pe_image(e, &pi, BASE, 64u << 20, &out, &olen) && out)
		ck(entry_of(out) == (restore ? DAT + 0x400u : 0u),
		   restore ? "oep_clr: the entry is the one the loader restored in the header"
			   : "oep_clr: no native entry restored: 0, not the loader's last section");
	else
		ck(0, "oep_clr: an image was rebuilt");
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- a DLL ------------------------------------------------------------------------------------------ */

static void dll(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(), *c;
	struct kgenome_emu *e;
	uint8_t d[0x20];
	unsigned k = 0;

	if (!f)
		return;
	w16(f + 0x40 + 22u, 0x2022u);                                               /* IMAGE_FILE_DLL */
	c = f + HDR;
	k += mov_rax(c + k, BASE + DAT);
	c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0x08;                                /* mov [rax], rcx */
	c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0x50; c[k++] = 0x08;                 /* mov [rax+8], rdx */
	c[k++] = 0x4C; c[k++] = 0x89; c[k++] = 0x40; c[k++] = 0x10;                 /* mov [rax+0x10], r8 */
	c[k++] = 0xEB; c[k++] = 0xFE;
	e = run(f, &pi, 1000, NULL, 0);
	ck(e && kgenome_emu_read(e, BASE + DAT, d, sizeof d), "dll: the run was made");
	if (e) {
		ck(r64(d) == BASE && r64(d + 8) == 1u && r64(d + 0x10) == 0,
		   "dll: the entry is called as DllMain(image base, DLL_PROCESS_ATTACH, 0)");
		kgenome_emu_free(e);
	}
	free(f);
}

/* ---- THM-6, THM-7 ----------------------------------------------------------------------------------- */

/* Call `fn`(rcx, rdx, r8, r9, [rsp+0x20]) and keep rax at .data + `keep`. */
static unsigned call5(uint8_t *c, uint64_t fn, uint64_t a, uint64_t b, uint64_t x, uint64_t y, uint64_t z,
		      uint32_t keep)
{
	unsigned i = 0;

	i += mov_rax(c + i, z);
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x44; c[i++] = 0x24; c[i++] = 0x20;   /* mov [rsp+0x20], rax */
	i += mov_rcx(c + i, a);
	i += mov_rdx(c + i, b);
	i += mov_r8(c + i, x);
	i += mov_r9(c + i, y);
	i += mov_rax(c + i, fn);
	c[i++] = 0xFF; c[i++] = 0xD0;
	i += keep_rax(c + i, BASE + DAT + keep);
	return i;
}

static void answers(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint64_t ntq = addr_of("NtQueryInformationProcess"), zwq = addr_of("ZwQueryInformationProcess");
	uint64_t crd = addr_of("CheckRemoteDebuggerPresent"), w64p = addr_of("IsWow64Process");
	uint64_t gtc = addr_of("GetThreadContext");
	uint8_t *f = pe_new(), *c;
	struct kgenome_emu *e;
	unsigned k = 0, i;
	uint8_t d[DATLEN];

	ck(ntq && zwq && crd && w64p && gtc, "answers: fixture: the five calls have stubs");
	if (!f)
		return;
	/* every out buffer starts non-zero, so "left as it was" is told from "written" */
	memset(f + HDR + TXTLEN, 0x55, DATLEN);
	c = f + HDR;
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x38;                 /* sub rsp, 0x38 */
	k += call5(c + k, ntq, ~0ull, 7u,    BASE + DAT + 0x100u, 8u, 0, 0x000u);
	k += call5(c + k, ntq, ~0ull, 0x1eu, BASE + DAT + 0x108u, 8u, 0, 0x008u);
	k += call5(c + k, ntq, ~0ull, 0x1fu, BASE + DAT + 0x110u, 4u, 0, 0x010u);
	k += call5(c + k, zwq, ~0ull, 0x1eu, BASE + DAT + 0x118u, 8u, 0, 0x018u);
	k += call5(c + k, crd, ~0ull, BASE + DAT + 0x120u, 0, 0, 0, 0x020u);
	k += call5(c + k, w64p, ~0ull, BASE + DAT + 0x128u, 0, 0, 0, 0x028u);
	k += call5(c + k, gtc, ~1ull, BASE + DAT + 0x200u, 0, 0, 0, 0x030u);
	c[k++] = 0xEB; c[k++] = 0xFE;
	e = run(f, &pi, 20000, NULL, 0);
	ck(e && kgenome_emu_read(e, BASE + DAT, d, sizeof d), "answers: the run was made");
	if (e) {
		int drz = 1;

		ck(r64(d + 0x000) == 0 && r64(d + 0x100) == 0, "thm7: ProcessDebugPort: success, port 0");
		ck((uint32_t)r64(d + 0x008) == 0xc0000353u && r64(d + 0x108) == 0,
		   "thm7: ProcessDebugObjectHandle: STATUS_PORT_NOT_SET, handle 0");
		ck(r64(d + 0x010) == 0 && r32(d + 0x110) == 1u, "thm7: ProcessDebugFlags: success, 1");
		ck((uint32_t)r64(d + 0x018) == 0xc0000353u && r64(d + 0x118) == 0,
		   "thm6: ZwQueryInformationProcess is its Nt model");
		ck(r64(d + 0x020) == 1u && r32(d + 0x120) == 0, "thm6: CheckRemoteDebuggerPresent: TRUE, *present = FALSE");
		ck(r64(d + 0x028) == 1u && r32(d + 0x128) == 0, "thm6: IsWow64Process: TRUE, *wow64 = FALSE");
		for (i = 0; i < 6u; i++)
			drz &= r64(d + 0x200 + 0x48u + 8u * i) == 0;
		ck(r64(d + 0x030) == 1u && drz, "thm6: GetThreadContext: TRUE, the debug registers 0");
		kgenome_emu_free(e);
	}
	free(f);
}

int main(void);
int main(void)
{
	imports();
	imp_gap();
	oep_watch();
	oep_clr(1);
	oep_clr(0);
	dll();
	answers();
	printf("emu thm rebuild: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
