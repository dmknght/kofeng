/*
 * emu_thm4 - the dumper's import and entry repairs, on hand-built PEs (constructed bytes only): a loader
 * section (.prot, where the run starts) and the program's two sections (.text, .data), which the run is
 * told are the program (the module's declared ranges); the loader binds the program's slots and hands over.
 *
 *   iat       the loader binds four slots: one to a wrapper of its own that jumps to VirtualAlloc, one
 *             to VirtualProtect directly, one to a wrapper that makes a fake call to Sleep on its way to
 *             ExitProcess, one to kernelbase's GetTickCount. The program's first instruction is
 *             `call [slot 1]`. Elsewhere in .data sit two more library addresses (Sleep, ExitProcess) that
 *             are not the IAT. Expected: the four slots named, at their slots (the wrappers traced, the
 *             fake call stepped over, kernelbase spelled kernel32.dll), and not the two that the code does
 *             not lead to (the IAT is found from the code, not by the scan). RED on base: no wrapper is
 *             traced, the IAT run breaks at the first wrapper, and the scan takes the two that are not it.
 *   (THM4-D1) a fifth slot holds the protector's teardown routine, which CALLS ExitProcess at its end
 *             (fis_0D43BB34's slot 0x49a410): ExitProcess. RED on the first thm4 cut: stepped over as a fake call.
 *   iat_spent the allowance is spent before the trace: the redirected slot stays unnamed and the machine carries
 *             KGENOME_EMU_HIT_INSN, which the engine says on the object (RED on the first thm4 cut: only traced).
 *   sites     the program's `nop ; call <wrapper 1>` is written back as `call [slot 0]` (RED on base).
 *   oep_call  the program's start is virtualised: the loader CALLS the program's first native function
 *             (the return address on the stack is in .prot); the program has `call <it> ; jmp` - the start
 *             is that call (RED on base: the entry is the function).
 *   dll9      i386 DLL: eleven bytes of the start were stolen, a `jmp` left in their place before the
 *             hand-over `call`: written back, the entry moved to them (RED on base).
 *   msvc6     i386: the hand-over is `mov dl, ah` with the 46-byte prologue stolen; esp = ebp - 0x74, the
 *             SEH frame's two pointers at ebp-12 and ebp-8, GetVersion in the IAT: the prologue is written
 *             back with them and the entry moved to it (RED on base).
 *
 *   dll_main  (F6, 2026-12-17) i386 and amd64 DLL: DllMain stores its three arguments and returns TRUE. Both the run
 *             (kgenome_emu_unp_run_pe) and the build-only machine (kgenome_emu_unp_build_pe driven by kgenome_emu_run, as the
 *             walk's hybrid drives it) call it as DllMain(image base, DLL_PROCESS_ATTACH, 0), and both end with the stop
 *             FAULT at the sentinel return address, which the run reports as `returned`: the "fault after 14-16
 *             instructions" the hybrid saw on wine DLLs is this return. GREEN on base: the suspected missing frame was
 *             not reproduced (one build, pe_build, serves both paths); these rows pin it for i386, where no row ran a DLL.
 *
 * Why the old tests missed each: (a) none of these repairs existed, so no test asked; emu_thm_rebuild's
 * imports case binds library addresses only (b: no redirected slot, no code reference).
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
static uint64_t r64(const uint8_t *p) { return (uint64_t)r32(p) | (uint64_t)r32(p + 4) << 32; }

static void sec(uint8_t *s, const char *name, uint32_t rva, uint32_t off, uint32_t ch)
{
	memcpy(s, name, strlen(name));
	w32(s + 8, SLEN); w32(s + 12, rva); w32(s + 16, SLEN); w32(s + 20, off); w32(s + 36, ch);
}

/* .text, .data, .prot; the entry in .prot. `bits` 64 or 32; `dll` sets IMAGE_FILE_DLL. */
static uint8_t *pe_new(unsigned bits, int dll)
{
	uint8_t *f = calloc(1, F_LEN), *nt, *o, *s;

	if (!f)
		return NULL;
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, bits == 64 ? 0x8664u : 0x14cu); w16(nt + 6, 3);
	w16(nt + 20, bits == 64 ? 0xF0u : 0xE0u);
	w16(nt + 22, (bits == 64 ? 0x0022u : 0x0102u) | (dll ? 0x2000u : 0u));
	o = nt + 24;
	if (bits == 64) {
		w16(o, 0x20b); w64(o + 24, BASE64); w32(o + 108, 16);
	} else {
		w16(o, 0x10b); w32(o + 28, BASE32); w32(o + 92, 16);
	}
	o[2] = 14;   /* MajorLinkerVersion: MSVC 14, the dumper's precondition for an MSVC start (thm5) */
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

/* The rebuilt image, with an allowance for the import trace on top of what the run used. */
static int image(struct kgenome_emu *e, const struct kgenome_pe_info *pi, uint64_t base, uint8_t **out, uint64_t *olen)
{
	kgenome_emu_limit_insn(e, kgenome_emu_insn_count(e) + (8u << 20));
	return kgenome_emu_unp_pe_image(e, pi, base, 64u << 20, out, olen) && *out;
}

static uint64_t addr_of(unsigned bits, const char *name)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(bits, 0);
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

/* x64 code helpers */
static unsigned mov_rax(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB8; w64(c + 2, v); return 10; }
static unsigned store64(uint8_t *c, uint64_t va, uint64_t v)
{
	unsigned i = 0;

	c[i++] = 0x48; c[i++] = 0xB9; w64(c + i, va); i += 8;            /* mov rcx, va */
	i += mov_rax(c + i, v);
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;                      /* mov [rcx], rax */
	return i;
}
static unsigned jmp_abs64(uint8_t *c, uint64_t va) { unsigned i = mov_rax(c, va); c[i++] = 0xFF; c[i++] = 0xE0; return i; }

/* The name the image's import directory binds to `slot` and the library of its descriptor, or NULL. */
static const char *bound(const uint8_t *out, uint64_t olen, uint32_t slot, const char **dll)
{
	uint32_t lf = r32(out + 0x3c), d = r32(out + lf + 24u + 112u + 8u), k;

	for (; d && d + 20u <= olen; d += 20u) {
		uint32_t ilt = r32(out + d), nm = r32(out + d + 12u), ft = r32(out + d + 16u);

		if (!ilt && !ft)
			break;
		for (k = 0; ilt + 8u * k + 8u <= olen; k++) {
			uint64_t v = r64(out + ilt + 8u * k);

			if (!v)
				break;
			if (ft + 8u * k == slot && v + 2u < olen) {
				*dll = nm < olen ? (const char *)out + nm : "";
				return (const char *)out + v + 2u;
			}
		}
	}
	return NULL;
}

static void iat_and_sites(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t va = addr_of(64, "VirtualAlloc"), vp = addr_of(64, "VirtualProtect");
	const uint64_t sl = addr_of(64, "Sleep"), ex = addr_of(64, "ExitProcess"), gt = addr_of(64, "GetTickCount");
	const uint64_t k32 = kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 64);
	const uint64_t kb = kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_KBASE, 64);
	const uint64_t w1 = BASE64 + PRT + 0x800u, w2 = BASE64 + PRT + 0x900u, w3 = BASE64 + PRT + 0xA00u;
	const uint64_t gph = addr_of(64, "GetProcessHeap");
	static const uint32_t slot[5] = { DAT + 0x100u, DAT + 0x108u, DAT + 0x110u, DAT + 0x118u, DAT + 0x120u };
	static const char *const want[5] = { "VirtualAlloc", "VirtualProtect", "ExitProcess", "GetTickCount", "ExitProcess" };
	uint8_t *f = pe_new(64, 0), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0, i, good = 0;
	const char *dll = NULL;

	ck(va && vp && sl && ex && gt && k32 && kb, "iat: fixture: the exports have stubs");
	if (!f)
		return;
	/* the loader: bind the slots, leave two library addresses that are not the IAT, hand over */
	c = at(f, PRT);
	k += store64(c + k, BASE64 + slot[0], w1);
	k += store64(c + k, BASE64 + slot[1], vp);
	k += store64(c + k, BASE64 + slot[2], w2);
	k += store64(c + k, BASE64 + slot[3], kb + (gt - k32));        /* kernelbase's GetTickCount stub */
	k += store64(c + k, BASE64 + slot[4], w3);
	k += store64(c + k, BASE64 + DAT + 0x1800u, sl);
	k += store64(c + k, BASE64 + DAT + 0x1808u, ex);
	k += jmp_abs64(c + k, BASE64 + TXT);
	/* wrapper 1: jmp VirtualAlloc */
	c = at(f, PRT + 0x800u);
	k = jmp_abs64(c, va);
	/* wrapper 2: a fake call to Sleep, then jmp ExitProcess */
	c = at(f, PRT + 0x900u);
	k = 0;
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;
	k += mov_rax(c + k, sl);
	c[k++] = 0xFF; c[k++] = 0xD0;
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xC4; c[k++] = 0x28;
	k += jmp_abs64(c + k, ex);
	/* wrapper 3: the protector's teardown - a call on its way, then it CALLS ExitProcess (fis_0D43BB34's
	 * redirected ExitProcess slot, THM4-D1): a function that does not return is what the wrapper stands for */
	c = at(f, PRT + 0xA00u);
	k = 0;
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;
	k += mov_rax(c + k, gph);
	c[k++] = 0xFF; c[k++] = 0xD0;
	k += mov_rax(c + k, ex);
	c[k++] = 0xFF; c[k++] = 0xD0;
	c[k++] = 0xEB; c[k++] = 0xFE;
	/* the program: call [slot 1] ; then a protector's call site to wrapper 1 ; spin */
	c = at(f, TXT);
	c[0] = 0xFF; c[1] = 0x15; w32(c + 2, (uint32_t)(slot[1] - (TXT + 6u)));
	c[6] = 0xEB; c[7] = 0xFE;
	c = at(f, TXT + 0x40u);
	c[0] = 0x90; c[1] = 0xE8; w32(c + 2, (uint32_t)(w1 - (BASE64 + TXT + 0x41u + 5u)));
	e = run(f, &pi, 20000);
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF, "iat: the run handed over to the program");
	if (e && image(e, &pi, BASE64, &out, &olen)) {
		const uint8_t *s = out + TXT + 0x40u;

		for (i = 0; i < 5u; i++) {
			const char *nm = bound(out, olen, slot[i], &dll);

			good += nm && !strcmp(nm, want[i]) && dll && !strcmp(dll, "kernel32.dll");
		}
		ck(good >= 4u, "iat: the four slots named at their slots, the wrappers traced, kernelbase spelled kernel32");
		ck(good == 5u, "iat: a wrapper that CALLS ExitProcess after its teardown is ExitProcess (THM4-D1)");
		ck(!(kgenome_emu_hit(e) & KGENOME_EMU_HIT_INSN), "iat: every slot was taken inside the allowance, no bound said");
		ck(!bound(out, olen, DAT + 0x1800u, &dll) && !bound(out, olen, DAT + 0x1808u, &dll),
		   "iat: the IAT is the run the code leads to, not every run of library addresses");
		ck(s[0] == 0xFF && s[1] == 0x15 && TXT + 0x40u + 6u + r32(s + 2) == slot[0],
		   "sites: `nop ; call <wrapper>` is `call [its slot]` again");
	} else {
		ck(0, "iat: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* The allowance spent before the trace: the redirected slot stays unnamed and the machine says a bound cut it. */
static void iat_spent(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t va = addr_of(64, "VirtualAlloc"), vp = addr_of(64, "VirtualProtect"), gt = addr_of(64, "GetTickCount");
	uint8_t *f = pe_new(64, 0), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;
	const char *dll = NULL;

	if (!f)
		return;
	c = at(f, PRT);
	k += store64(c + k, BASE64 + DAT + 0x100u, BASE64 + PRT + 0x800u);
	k += store64(c + k, BASE64 + DAT + 0x108u, vp);
	k += store64(c + k, BASE64 + DAT + 0x110u, gt);
	k += jmp_abs64(c + k, BASE64 + TXT);
	(void)jmp_abs64(at(f, PRT + 0x800u), va);
	c = at(f, TXT);
	c[0] = 0xFF; c[1] = 0x15; w32(c + 2, (uint32_t)(DAT + 0x108u - (TXT + 6u)));
	c[6] = 0xEB; c[7] = 0xFE;
	e = run(f, &pi, 20000);
	if (e) {
		kgenome_emu_limit_insn(e, kgenome_emu_insn_count(e));          /* nothing left */
		if (kgenome_emu_unp_pe_image(e, &pi, BASE64, 64u << 20, &out, &olen) && out) {
			ck(!bound(out, olen, DAT + 0x100u, &dll), "iat_spent: with no allowance the redirected slot is not named");
			ck((kgenome_emu_hit(e) & KGENOME_EMU_HIT_INSN) != 0, "iat_spent: and the machine says the bound cut it (HIT_INSN)");
		} else {
			ck(0, "iat_spent: an image was rebuilt");
		}
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

static uint32_t entry_of(const uint8_t *out) { return r32(out + r32(out + 0x3c) + 24u + 16u); }

static void oep_call(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(64, 0), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;

	if (!f)
		return;
	/* the program: at +0x10 `call H ; jmp ...`, H at +0x100 */
	c = at(f, TXT + 0x10u);
	c[0] = 0xE8; w32(c + 1, (uint32_t)(0x100u - (0x10u + 5u)));
	c[5] = 0xE9; w32(c + 6, 0x200u);
	c = at(f, TXT + 0x100u);
	c[0] = 0xEB; c[1] = 0xFE;
	/* the protector calls H */
	c = at(f, PRT);
	c[k++] = 0x48; c[k++] = 0x83; c[k++] = 0xEC; c[k++] = 0x28;
	k += mov_rax(c + k, BASE64 + TXT + 0x100u);
	c[k++] = 0xFF; c[k++] = 0xD0;
	c[k++] = 0xEB; c[k++] = 0xFE;
	e = run(f, &pi, 5000);
	if (e && image(e, &pi, BASE64, &out, &olen))
		ck(entry_of(out) == TXT + 0x10u, "oep_call: reached from the protector, the start is the `call ; jmp` that names it");
	else
		ck(0, "oep_call: an image was rebuilt");
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* i386 helpers */
static unsigned store32(uint8_t *c, uint32_t va, uint32_t v)
{
	c[0] = 0xB8; w32(c + 1, va);                                       /* mov eax, va */
	c[5] = 0xC7; c[6] = 0x00; w32(c + 7, v);                           /* mov dword [eax], v */
	return 11;
}
static unsigned jmp_abs32(uint8_t *c, uint32_t va) { c[0] = 0xB8; w32(c + 1, va); c[5] = 0xFF; c[6] = 0xE0; return 7; }

static void dll9(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	static const uint8_t r9[11] = { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0x7D, 0x0C, 0x01, 0x75, 0x05 };
	uint8_t *f = pe_new(32, 1), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;

	if (!f)
		return;
	c = at(f, TXT + 0x20u - 11u);
	c[0] = 0xE9; w32(c + 1, 0x300u);                                   /* the jump into the VM */
	c = at(f, TXT + 0x20u);
	c[0] = 0xE8; w32(c + 1, 0x10u);                                    /* the hand-over: a call */
	c = at(f, TXT + 0x35u);
	c[0] = 0xEB; c[1] = 0xFE;
	(void)jmp_abs32(at(f, PRT), BASE32 + TXT + 0x20u);
	e = run(f, &pi, 5000);
	if (e && image(e, &pi, BASE32, &out, &olen))
		ck(entry_of(out) == TXT + 0x20u - 11u && !memcmp(out + TXT + 0x20u - 11u, r9, sizeof r9),
		   "dll9: the stolen eleven bytes written back, the entry moved to them");
	else
		ck(0, "dll9: an image was rebuilt");
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

static void msvc6(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t gv = addr_of(32, "GetVersion"), gt = addr_of(32, "GetTickCount");
	const uint32_t oep = TXT + 0x100u, st = oep - 46u;
	uint8_t *f = pe_new(32, 0), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;

	ck(gv && gt, "msvc6: fixture: GetVersion and GetTickCount have stubs");
	if (!f)
		return;
	at(f, st - 1u)[0] = 0xC3;                                          /* the gap before: a ret */
	c = at(f, oep);
	c[0] = 0x8A; c[1] = 0xD4; c[2] = 0xEB; c[3] = 0xFE;                /* mov dl, ah ; spin */
	c = at(f, PRT);
	k += store32(c + k, BASE32 + DAT + 0x100u, (uint32_t)gt);
	k += store32(c + k, BASE32 + DAT + 0x104u, (uint32_t)gv);
	c[k++] = 0x8D; c[k++] = 0x6C; c[k++] = 0x24; c[k++] = 0x74;       /* lea ebp, [esp+0x74] */
	c[k++] = 0xC7; c[k++] = 0x45; c[k++] = 0xF4; w32(c + k, 0x11111111u); k += 4;   /* [ebp-12] */
	c[k++] = 0xC7; c[k++] = 0x45; c[k++] = 0xF8; w32(c + k, 0x22222222u); k += 4;   /* [ebp-8]  */
	k += jmp_abs32(c + k, BASE32 + oep);
	e = run(f, &pi, 5000);
	if (e && image(e, &pi, BASE32, &out, &olen)) {
		const uint8_t *p = out + st;

		ck(entry_of(out) == st && p[0] == 0x55 && p[1] == 0x8B && r32(p + 6) == 0x22222222u &&
		   r32(p + 11) == 0x11111111u && p[38] == 0xFF && p[39] == 0x15 && r32(p + 40) == BASE32 + DAT + 0x104u,
		   "msvc6: the stolen prologue written back from the frame and the GetVersion slot, the entry moved to it");
	} else {
		ck(0, "msvc6: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* DllMain(hinst, reason, reserved) stores its arguments at .data and returns TRUE; run by the run and by the build-only machine. */
static void dll_main(unsigned bits)
{
	static struct kgenome_pe_info pi;
	const uint64_t base = bits == 64 ? BASE64 : BASE32, dat = base + DAT;
	uint8_t *f = pe_new(bits, 1), *c;
	unsigned k = 0, path;
	char what[160];

	if (!f)
		return;
	c = at(f, PRT);
	if (bits == 64) {
		c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, dat); k += 8;          /* mov rax, .data */
		c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0x08;                    /* mov [rax], rcx */
		c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0x50; c[k++] = 0x08;     /* mov [rax+8], rdx */
		c[k++] = 0x4C; c[k++] = 0x89; c[k++] = 0x40; c[k++] = 0x10;     /* mov [rax+16], r8 */
		c[k++] = 0xB8; w32(c + k, 1); k += 4;                           /* mov eax, 1 */
		c[k++] = 0xC3;                                                  /* ret */
	} else {
		unsigned a;

		for (a = 0; a < 3u; a++) {
			c[k++] = 0x8B; c[k++] = 0x44; c[k++] = 0x24; c[k++] = (uint8_t)(4u + 4u * a);  /* mov eax, [esp+4+4a] */
			c[k++] = 0xA3; w32(c + k, (uint32_t)(dat + 8u * a)); k += 4;                     /* mov [.data+8a], eax */
		}
		c[k++] = 0xB8; w32(c + k, 1); k += 4;                           /* mov eax, 1 */
		c[k++] = 0xC2; c[k++] = 0x0C; c[k++] = 0x00;                    /* ret 12 */
	}
	for (path = 0; path < 2u; path++) {
		struct kgenome_obj o;
		struct kgenome_emu_unp_report rep;
		struct kgenome_budget bud;
		struct kgenome_pe_imptab it;
		struct kgenome_emu *e;
		const struct kgenome_emu_unp_pe_req rq = { .file = f, .n = F_LEN, .info = &pi, .imports = &it, .bud = &bud, .rep = &rep };
		uint8_t d[24] = { 0 };
		enum kgenome_emu_stop st = KGENOME_EMU_STOP_BUDGET;
		uint64_t w = bits == 64 ? ~0ull : 0xffffffffull;

		memset(&o, 0, sizeof o);
		memset(&bud, 0, sizeof bud);
		bud.max_insn = 1000;
		if (!kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(&pi), &o) || !pi.valid)
			break;
		kgenome_pe_imptab_build_led(kof_buf_make(f, F_LEN), &pi, &it, NULL);
		if (path == 0) {
			e = kgenome_emu_unp_run_pe(&rq);
			st = rep.stop;
		} else {
			e = kgenome_emu_unp_build_pe(&rq);
			if (e)
				st = kgenome_emu_run(e);
		}
		kgenome_pe_imptab_free(&it);
		snprintf(what, sizeof what, "dll_main %u-bit, %s: DllMain(base, 1, 0) ran and returned to the sentinel%s", bits,
			 path ? "the build-only machine" : "the run", path ? "" : " (`returned`)");
		ck(e && kgenome_emu_read(e, dat, d, sizeof d) && (r64(d) & w) == base && (r64(d + 8) & w) == 1u &&
		   (r64(d + 16) & w) == 0 && st == KGENOME_EMU_STOP_FAULT && kgenome_emu_get_rip(e) == 0xdeadf00dull &&
		   kgenome_emu_insn_count(e) == (bits == 64 ? 6u : 8u) && (path || rep.returned == 1), what);
		if (e)
			kgenome_emu_free(e);
	}
	free(f);
}

int main(void);
int main(void)
{
	iat_and_sites();
	iat_spent();
	oep_call();
	dll9();
	msvc6();
	dll_main(64);
	dll_main(32);
	printf("emu thm4: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
