/*
 * emu_thm6 - the dumper's routines THM5 left out, and the machine's answers a protector reads, on hand-built
 * i386/x64 PEs (constructed bytes only): a loader section (.prot, where the run starts) and the program's two
 * sections (.text, .data), which the run is told are the program (the module's declared ranges).
 *
 *   comp_rep    item 1, the COMPRESSED variant (.text VirtualSize != SizeOfRawData): CloseHandle from .prot, a read of
 *               the text base (the first access), `rep movsb` into it (TMFinderCheck), then FOUR allocations and the
 *               v2 compare-block / magic-jump layout of emu_thm5. Expected: the special IAT patch runs (the magic jump
 *               removed, the IAT jumper `90 E9`). RED on base: a compressed image was left alone ("not built").
 *   comp_reg    the same with a plain store, edx holding the end of section 0 less 4 (the copy loop's bound).
 *   comp_v3     three accesses and no copy: taken for v3 - nothing patched although the v2 layout is there, and
 *               the writer's section (named "Themida ") is selected: an ancient build (see anc_*).
 *   anc_alloc   item 4, AncientVer: the five allocations come from a section named "Themida "; the run hands over at
 *               H called from it, and `call H ; jmp` is in .text. Expected: the entry stays H (the dumper does not
 *               look for a stolen start on an ancient build). RED on base: the entry is moved to the call.
 *   comp_v3     (above) is the same check reached through the compressed variant.
 *   handler     item 3, IsTMExceptionHandler: the same hand-over from a section NOT so named, but the return address is
 *               followed by `mov eax, [ebx+0xb8]` within 64 bytes: the protector's exception handler, not its VM.
 *               Expected: the entry stays H. RED on base. handler_none: without those bytes it is moved (unchanged).
 *   tls32       item 3, TLS: the TLS directory names one callback (AddressOfCallBacks = AddressOfIndex + 4); the
 *               loader calls it (hModule, DLL_PROCESS_ATTACH, 0) from .prot, then jumps to the start. Expected: the
 *               callback is not run and the run hands over at the start. RED on base: the run stops at the callback.
 *               tls32_bad: reason 5 is not a TLS call: the callback is the start (unchanged).
 *   tls64       amd64: the callback array right before the directory; the callback runs, the run hands over at the
 *               start. RED on base.
 *   go64, go32  item 2, Go: .text starts with the build id (`FF 20 47 6F` ... `20 FF`), the program loads a slot for
 *               its call path (`mov rax, [rip+slot] ; mov [rsp], rax`, i386 `mov eax, [slot] ; mov [esp], eax`), and
 *               two library addresses no code reads sit elsewhere in .data. Expected: only the run the load names is
 *               bound. RED on base: the section scan binds both.
 *   api_*       item 5: one row per Windows call, each a value a clean machine gives (see emu_win_query.c). RED on
 *               base: every one answered 0 and wrote nothing.
 *
 * Why the old tests missed them: (a) none of these routines or models existed, so no test asked; the thm5 rows
 * built an uncompressed image only, never a TLS directory, a Go build id, a section named "Themida " or a handler
 * after the return address; and no test called an export that has no model of its own and checked its answer
 * ((c): the event log rows only checked that a call was SAID).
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

/* the optional header and the section table */
static uint8_t *opt_of(uint8_t *f) { return f + 0x40 + 24; }
static uint8_t *sec_of(uint8_t *f, unsigned bits, unsigned i) { return opt_of(f) + (bits == 64 ? 0xF0 : 0xE0) + 40u * i; }

/* .text, .data, .prot (named `pname`); the entry in .prot; linker 14 */
static uint8_t *pe_new(unsigned bits, const char *pname)
{
	uint8_t *f = calloc(1, F_LEN), *nt, *o;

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
	o[2] = 14;
	w32(o + 16, PRT); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, PRT + SLEN); w32(o + 60, HDR); w16(o + 68, 3);
	sec(sec_of(f, bits, 0), ".text", TXT, HDR,            0xE0000020u);
	sec(sec_of(f, bits, 1), ".data", DAT, HDR + SLEN,     0xC0000040u);
	sec(sec_of(f, bits, 2), pname,   PRT, HDR + 2u * SLEN, 0xE0000020u);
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
	uint8_t *f = pe_new(bits, ".prot");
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

/* ---- an i386 code writer ---- */

#define V(rva)   (BASE32 + (rva))

struct asm32 { uint8_t *c; unsigned k; };

static void a_b(struct asm32 *a, unsigned b) { a->c[a->k++] = (uint8_t)b; }
static void a_d(struct asm32 *a, uint32_t v) { w32(a->c + a->k, v); a->k += 4; }
static void a_push(struct asm32 *a, uint32_t v) { a_b(a, 0x68); a_d(a, v); }
static void a_call(struct asm32 *a, uint64_t fn) { a_b(a, 0xB8); a_d(a, (uint32_t)fn); a_b(a, 0xFF); a_b(a, 0xD0); }
static void a_keep(struct asm32 *a, uint32_t va) { a_b(a, 0xA3); a_d(a, va); }       /* mov [va], eax */
static void a_hang(struct asm32 *a) { a_b(a, 0xEB); a_b(a, 0xFE); }

/* ---- item 1 and 4: the compressed variant, the v2 layout of emu_thm5 ---- */

#define RES_J    (PRT + 0x1704u)      /* 1 when the magic jump was taken */
#define CELL     (PRT + 0x1710u)
#define J        (PRT + 0x1600u)
#define SITE     (PRT + 0x0200u)
#define CMPB     (PRT + 0x0300u)
#define IJ       (PRT + 0x0800u)

static void je32(uint8_t *f, uint32_t rva, uint32_t to)
{
	uint8_t *c = at(f, rva);

	c[0] = 0x0F; c[1] = 0x84; w32(c + 2, to - (rva + 6u));
}

enum { TB_REP, TB_REG, TB_V3 };

/*
 * The loader: CloseHandle, the text base read then written (`how`), four allocations, then to the compare block.
 * With `v2` the v2 layout follows (the compare block, `dec ebx ; je J`, the IAT jumper, `cmp eax, 0x50 ; jb`, three
 * `sub ebx, ecx ; je J`); the run reaches the magic jump with ebx = 1 and stops at a `jmp $` after it.
 */
static uint8_t *comp_new(int how, int v2, const char *pname)
{
	uint8_t *f = pe_new(32, pname), *c;
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	struct asm32 a;
	unsigned i, k;
	uint32_t mj2;

	if (!f)
		return NULL;
	w32(sec_of(f, 32, 0) + 16, 0x1000u);                    /* .text SizeOfRawData 0x1000, VirtualSize 0x2000 */
	a.c = at(f, PRT);
	a.k = 0;
	a_push(&a, 0);
	a_call(&a, ch);
	a_b(&a, 0xA0); a_d(&a, V(TXT));                          /* mov al, [text base]: the first access */
	if (how == TB_REP) {
		a_b(&a, 0xBE); a_d(&a, V(DAT));                  /* mov esi, .data */
		a_b(&a, 0xBF); a_d(&a, V(TXT));                  /* mov edi, text base */
		a_b(&a, 0xB9); a_d(&a, 4u);                      /* mov ecx, 4 */
		a_b(&a, 0xF3); a_b(&a, 0xA4);                    /* rep movsb */
	} else if (how == TB_REG) {
		a_b(&a, 0xBA); a_d(&a, V(TXT) + SLEN - 4u);     /* mov edx, end of section 0 - 4 */
		a_b(&a, 0xC6); a_b(&a, 0x05); a_d(&a, V(TXT)); a_b(&a, 0x90);   /* mov byte [text base], 0x90 */
	} else {
		a_b(&a, 0xC6); a_b(&a, 0x05); a_d(&a, V(TXT)); a_b(&a, 0x90);
		a_b(&a, 0xC6); a_b(&a, 0x05); a_d(&a, V(TXT)); a_b(&a, 0x91);
	}
	for (i = 0; i < 4u; i++) {
		a_b(&a, 0x6A); a_b(&a, 0x04);
		a_push(&a, 0x3000u);
		a_push(&a, 0x1000u);
		a_b(&a, 0x6A); a_b(&a, 0x00);
		a_call(&a, va);
	}
	a_b(&a, 0xBD); a_d(&a, V(CELL) - 0x10u);                 /* mov ebp, CELL - 0x10 */
	a_b(&a, 0xE9); a_d(&a, (uint32_t)(CMPB - (PRT + a.k + 4u)));
	if (!v2)
		return f;
	w32(at(f, CELL), V(CELL));
	c = at(f, CMPB);
	k = 0;
	c[k++] = 0x74; c[k++] = 0x00;
	c[k++] = 0x8B; c[k++] = 0x8D; w32(c + k, 0x10u); k += 4;
	c[k++] = 0x8B; c[k++] = 0x09;
	c[k++] = 0x3B; c[k++] = 0x8D; w32(c + k, 0x10u); k += 4;
	c[k++] = 0x74; c[k++] = 0x10;
	k += 0x10u;
	c[k++] = 0xBB; w32(c + k, 1u); k += 4;
	c[k++] = 0x4B;
	je32(f, CMPB + k, J);
	k += 6;
	c[k++] = 0xEB; c[k++] = 0xFE;
	c = at(f, J);
	c[0] = 0xC7; c[1] = 0x05; w32(c + 2, V(RES_J)); w32(c + 6, 1u);
	c[10] = 0xEB; c[11] = 0xFE;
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

static void comp_case(const char *name, int how, int want_patch)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = comp_new(how, 1, ".prot"), ij[2] = { 0 };
	struct kgenome_emu *e;
	char what[200];

	if (!f)
		return;
	e = run(f, &pi, 20000);
	if (!e) {
		ck(0, "comp: the run was built");
		free(f);
		return;
	}
	(void)kgenome_emu_read(e, V(IJ + 6u), ij, 2u);
	snprintf(what, sizeof what, "%s: the magic jump %s, the IAT jumper %s", name,
		 want_patch ? "removed" : "taken", want_patch ? "90 E9" : "untouched");
	ck(want_patch ? (rd32(e, V(RES_J)) == 0u && ij[0] == 0x90 && ij[1] == 0xE9)
		      : (rd32(e, V(RES_J)) == 1u && ij[0] == 0x0F && ij[1] == 0x84), what);
	kgenome_emu_free(e);
	free(f);
}

/* ---- item 3 and 4: what the hand-over is ---- */

static int image(struct kgenome_emu *e, const struct kgenome_pe_info *pi, uint64_t base, uint8_t **out, uint64_t *olen)
{
	kgenome_emu_limit_insn(e, kgenome_emu_insn_count(e) + (8u << 20));
	return kgenome_emu_unp_pe_image(e, pi, base, 64u << 20, out, olen) && *out;
}

static uint32_t entry_of(const uint8_t *out) { return r32(out + r32(out + 0x3c) + 24u + 16u); }

#define H_FN   (TXT + 0x400u)         /* the program's function the protector calls */
#define H_CALL (TXT + 0x100u)         /* `call H ; jmp M`: the start the dumper would look for */

/* .text: `call H ; jmp M` at H_CALL, H = jmp $. The loader (at `from`, after `pre` bytes) calls H. */
static void handover_from(uint8_t *f, struct asm32 *a, int handler)
{
	uint8_t *c = at(f, H_CALL);

	c[0] = 0xE8; w32(c + 1, H_FN - (H_CALL + 5u));
	c[5] = 0xE9; w32(c + 6, (TXT + 0x600u) - (H_CALL + 10u));
	at(f, H_FN)[0] = 0xEB; at(f, H_FN)[1] = 0xFE;
	a_call(a, V(H_FN));                                       /* the return address is the next byte */
	a_hang(a);
	if (handler) {
		/* the protector's exception handler: mov eax, [ebx+0xb8] */
		a_b(a, 0x8B); a_b(a, 0x83); a_d(a, 0xB8u);
	}
}

static void oep_case(const char *name, int compressed, const char *pname, int handler, int moved)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t va = addr_of(32, "VirtualAlloc"), ch = addr_of(32, "CloseHandle");
	uint8_t *f, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	struct asm32 a;
	unsigned i;
	char what[200];

	if (compressed) {
		/* the v3 assumption from .prot: the compressed loader without the v2 layout, then the hand-over */
		f = comp_new(TB_V3, 0, pname);
		if (!f)
			return;
		a.c = at(f, CMPB);
		a.k = 0;
	} else {
		f = pe_new(32, pname);
		if (!f)
			return;
		a.c = at(f, PRT);
		a.k = 0;
		a_push(&a, 0);
		a_call(&a, ch);
		for (i = 0; i < 5u; i++) {
			a_b(&a, 0x6A); a_b(&a, 0x04);
			a_push(&a, 0x3000u);
			a_push(&a, 0x1000u);
			a_b(&a, 0x6A); a_b(&a, 0x00);
			a_call(&a, va);
		}
	}
	handover_from(f, &a, handler);
	e = run(f, &pi, 20000);
	if (e && image(e, &pi, BASE32, &out, &olen)) {
		snprintf(what, sizeof what, "%s: the entry %s (got %#x)", name,
			 moved ? "is moved to the `call ; jmp` (a start the VM stole)" : "stays at the hand-over", entry_of(out));
		ck(entry_of(out) == (moved ? H_CALL : H_FN), what);
	} else {
		ck(0, "oep: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- item 3: TLS ---- */

#define TLS_DIR  (DAT + 0x100u)
#define TLS_CB   (TXT + 0x100u)
#define TLS_OEP  (TXT + 0x200u)

static void tls32(const char *name, unsigned reason, int skipped)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(32, ".prot"), *o;
	struct kgenome_emu *e;
	struct asm32 a;
	char what[200];

	if (!f)
		return;
	o = opt_of(f);
	w32(o + 96 + 8 * 9, TLS_DIR); w32(o + 96 + 8 * 9 + 4, 24);
	w32(at(f, TLS_DIR) + 8, V(DAT + 0x200u));                /* AddressOfIndex */
	w32(at(f, TLS_DIR) + 12, V(DAT + 0x204u));               /* AddressOfCallBacks: one callback */
	w32(at(f, DAT + 0x204u), V(TLS_CB));
	a.c = at(f, PRT);
	a.k = 0;
	a_b(&a, 0x6A); a_b(&a, 0x00);                            /* push 0 */
	a_b(&a, 0x6A); a_b(&a, reason);                          /* push reason */
	a_push(&a, BASE32);                                      /* push hModule */
	a_call(&a, V(TLS_CB));
	a_b(&a, 0xB8); a_d(&a, V(TLS_OEP));
	a_b(&a, 0xFF); a_b(&a, 0xE0);                            /* jmp eax: the start */
	at(f, TLS_CB)[0] = 0xC2; at(f, TLS_CB)[1] = 0x0C;        /* ret 0xc */
	at(f, TLS_OEP)[0] = 0xEB; at(f, TLS_OEP)[1] = 0xFE;
	e = run(f, &pi, 20000);
	snprintf(what, sizeof what, "%s: the run hands over at %s", name, skipped ? "the start, not the callback" : "the callback");
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF &&
	   kgenome_emu_rip(e) == V(skipped ? TLS_OEP : TLS_CB), what);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

static void tls64(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(64, ".prot"), *o, *c;
	struct kgenome_emu *e;
	unsigned k = 0;

	if (!f)
		return;
	o = opt_of(f);
	w32(o + 112 + 8 * 9, TLS_DIR); w32(o + 112 + 8 * 9 + 4, 40);
	w64(at(f, TLS_DIR) + 16, BASE64 + DAT + 0x200u);         /* AddressOfIndex */
	w64(at(f, TLS_DIR) + 24, BASE64 + TLS_DIR - 16u);        /* AddressOfCallBacks: right before, one + the 0 */
	w64(at(f, TLS_DIR - 16u), BASE64 + TLS_CB);
	c = at(f, PRT);
	c[k++] = 0x48; c[k++] = 0xB9; w64(c + k, BASE64); k += 8;           /* mov rcx, hModule */
	c[k++] = 0xBA; w32(c + k, 1u); k += 4;                             /* mov edx, 1 */
	c[k++] = 0x45; c[k++] = 0x31; c[k++] = 0xC0;                       /* xor r8d, r8d */
	c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, BASE64 + TLS_CB); k += 8;
	c[k++] = 0xFF; c[k++] = 0xD0;                                       /* call rax */
	c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, BASE64 + TLS_OEP); k += 8;
	c[k++] = 0xFF; c[k++] = 0xE0;                                       /* jmp rax */
	at(f, TLS_CB)[0] = 0xC3;
	at(f, TLS_OEP)[0] = 0xEB; at(f, TLS_OEP)[1] = 0xFE;
	e = run(f, &pi, 20000);
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF && kgenome_emu_rip(e) == BASE64 + TLS_OEP,
	   "tls64: the callback runs and the run hands over at the start");
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- item 2: Go ---- */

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

static void go_case(unsigned bits)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const unsigned w = bits / 8u;
	const uint64_t va = addr_of(bits, "VirtualAlloc"), vp = addr_of(bits, "VirtualProtect");
	const uint64_t sl = addr_of(bits, "Sleep"), ex = addr_of(bits, "ExitProcess");
	const uint64_t base = bits == 64 ? BASE64 : BASE32;
	uint8_t *f = pe_new(bits, ".prot"), *c, *out = NULL;
	struct kgenome_emu *e;
	uint64_t olen = 0;
	unsigned k = 0;
	const uint32_t ld = TXT + 23u;      /* right after the build id: the read is straight, from its end */
	char what[160];

	if (!f)
		return;
	/* the loader binds the IAT (.data+0x100) and two addresses nothing reads (.data+0x800), then hands over at
	 * .text+0x800 */
	c = at(f, PRT);
	{
		const uint32_t slot[4] = { DAT + 0x100u, DAT + 0x100u + w, DAT + 0x800u, DAT + 0x800u + w };
		const uint64_t val[4] = { va, vp, sl, ex };
		unsigned i;

		for (i = 0; i < 4u; i++)
			if (bits == 64) {
				c[k++] = 0x48; c[k++] = 0xB9; w64(c + k, base + slot[i]); k += 8;
				c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, val[i]); k += 8;
				c[k++] = 0x48; c[k++] = 0x89; c[k++] = 0x01;
			} else {
				c[k++] = 0xC7; c[k++] = 0x05; w32(c + k, (uint32_t)(base + slot[i])); k += 4;
				w32(c + k, (uint32_t)val[i]); k += 4;
			}
	}
	if (bits == 64) {
		c[k++] = 0x48; c[k++] = 0xB8; w64(c + k, base + TXT + 0x800u); k += 8;
	} else {
		c[k++] = 0xB8; w32(c + k, (uint32_t)(base + TXT + 0x800u)); k += 4;
	}
	c[k++] = 0xFF; c[k++] = 0xE0;
	c = at(f, TXT);
	memcpy(c, "\xff Go build ID: \"x/y\"\n \xff", 23);
	c = at(f, ld);
	if (bits == 64) {
		c[0] = 0x48; c[1] = 0x8B; c[2] = 0x05; w32(c + 3, (DAT + 0x100u + w) - (ld + 7u));   /* mov rax, [rip+slot] */
		c[7] = 0x48; c[8] = 0x89; c[9] = 0x04; c[10] = 0x24;                               /* mov [rsp], rax */
	} else {
		c[0] = 0x8B; c[1] = 0x05; w32(c + 2, (uint32_t)(base + DAT + 0x100u + w));        /* mov eax, [slot] */
		c[6] = 0x89; c[7] = 0x04; c[8] = 0x24;                                             /* mov [esp], eax */
	}
	at(f, TXT + 0x800u)[0] = 0xEB; at(f, TXT + 0x800u)[1] = 0xFE;
	e = run(f, &pi, 20000);
	if (e && image(e, &pi, base, &out, &olen)) {
		snprintf(what, sizeof what, "go%u: the IAT the load names is bound", bits);
		ck(bound_at(out, olen, DAT + 0x100u, w) && bound_at(out, olen, DAT + 0x100u + w, w), what);
		snprintf(what, sizeof what, "go%u: the two library addresses no code reads are not", bits);
		ck(!bound_at(out, olen, DAT + 0x800u, w) && !bound_at(out, olen, DAT + 0x800u + w, w), what);
	} else {
		ck(0, "go: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- item 5: the machine's answers ---- */

#define R(i)    (DAT + 0x40u + 4u * (i))     /* the results, in order */
#define BUF     (DAT + 0x400u)               /* an out buffer */
#define BUF2    (DAT + 0x1400u)
#define STR     (DAT + 0x200u)               /* an input string */

static void wstr(uint8_t *p, const char *s)
{
	unsigned i;

	for (i = 0; s[i]; i++)
		w16(p + 2u * i, (uint8_t)s[i]);
}

static int wstr_is(struct kgenome_emu *e, uint64_t va, const char *s)
{
	unsigned i;
	uint8_t b[2];

	for (i = 0; ; i++) {
		if (!kgenome_emu_read(e, va + 2u * i, b, 2u) || b[1] || b[0] != (uint8_t)s[i])
			return 0;
		if (!s[i])
			return 1;
	}
}

/* a fixture whose loader is written by `fill`, run to its `jmp $` */
static struct kgenome_emu *api_run(uint8_t **fp, void (*fill)(uint8_t *f, struct asm32 *a))
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(32, ".prot");
	struct asm32 a;
	struct kgenome_emu *e;

	*fp = f;
	if (!f)
		return NULL;
	a.c = at(f, PRT);
	a.k = 0;
	fill(f, &a);
	a_hang(&a);
	e = run(f, &pi, 2000000);
	if (!e)
		ck(0, "api: the run was built");
	return e;
}

static void fill_ntqsi(uint8_t *f, struct asm32 *a)
{
	(void)f;
	a_push(a, V(BUF2)); a_push(a, 0u); a_push(a, V(BUF)); a_push(a, 0xbu);
	a_call(a, addr_of(32, "NtQuerySystemInformation")); a_keep(a, V(R(0)));     /* sizing call: length 0 */
	a_push(a, V(BUF2 + 4u)); a_push(a, 0x10000u); a_push(a, V(BUF)); a_push(a, 0xbu);
	a_call(a, addr_of(32, "ZwQuerySystemInformation")); a_keep(a, V(R(1)));
}

static void api_ntqsi(void)
{
	uint8_t *f, name[40] = { 0 };
	struct kgenome_emu *e = api_run(&f, fill_ntqsi);

	if (e) {
		(void)kgenome_emu_read(e, V(BUF) + 4u + 28u, name, 34u);
		ck(rd32(e, V(R(0))) == 0xC0000004u && rd32(e, V(BUF2)) == 4u + 4u * 0x11cu,
		   "api_ntqsi: SystemModuleInformation with no room: STATUS_INFO_LENGTH_MISMATCH and the length it needs");
		ck(rd32(e, V(R(1))) == 0u && rd32(e, V(BUF)) == 4u && !memcmp(name, "\\SystemRoot\\system32\\ntoskrnl.exe", 34) &&
		   (rd32(e, V(BUF) + 4u + 24u) >> 16) == 21u && rd32(e, V(BUF) + 4u + 8u) >= 0x80000000u,
		   "api_ntqsi: (Zw alias) the kernel and three modules, ntoskrnl.exe first, at a kernel address");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_charlower(uint8_t *f, struct asm32 *a)
{
	wstr(at(f, STR), "AbC:\\WINDOWS");
	a_push(a, V(STR)); a_call(a, addr_of(32, "CharLowerW")); a_keep(a, V(R(0)));
	a_push(a, 'Q'); a_call(a, addr_of(32, "CharLowerW")); a_keep(a, V(R(1)));
}

static void api_charlower(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_charlower);

	if (e) {
		ck(rd32(e, V(R(0))) == V(STR) && wstr_is(e, V(STR), "abc:\\windows"),
		   "api_charlower: CharLowerW(string) lowers it in place and returns the pointer");
		ck(rd32(e, V(R(1))) == 'q', "api_charlower: CharLowerW(one character) returns it lowered");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_cwd(uint8_t *f, struct asm32 *a)
{
	wstr(at(f, STR), "C:\\");
	a_push(a, V(BUF)); a_push(a, 260u); a_call(a, addr_of(32, "GetCurrentDirectoryW")); a_keep(a, V(R(0)));
	a_push(a, V(BUF2)); a_push(a, 5u); a_call(a, addr_of(32, "GetCurrentDirectoryW")); a_keep(a, V(R(1)));
	a_push(a, V(STR)); a_call(a, addr_of(32, "SetCurrentDirectoryW")); a_keep(a, V(R(2)));
	a_push(a, V(BUF2)); a_push(a, 260u); a_call(a, addr_of(32, "GetCurrentDirectoryW")); a_keep(a, V(R(3)));
}

static void api_cwd(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_cwd);

	if (e) {
		ck(rd32(e, V(R(0))) == 19u && wstr_is(e, V(BUF), "C:\\Windows\\System32"),
		   "api_cwd: GetCurrentDirectoryW is the program's directory, its length without the NUL");
		ck(rd32(e, V(R(1))) == 20u, "api_cwd: with no room, the size it needs with the NUL");
		ck(rd32(e, V(R(2))) == 1u && rd32(e, V(R(3))) == 3u && wstr_is(e, V(BUF2), "C:\\"),
		   "api_cwd: SetCurrentDirectoryW(\"C:\\\") is what GetCurrentDirectoryW then says");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_attr(uint8_t *f, struct asm32 *a)
{
	wstr(at(f, STR), "image.exe");
	wstr(at(f, STR + 0x40u), "C:\\nothere.dll");
	a_push(a, V(BUF)); a_push(a, 0u); a_push(a, V(STR)); a_call(a, addr_of(32, "GetFileAttributesExW"));
	a_keep(a, V(R(0)));
	a_push(a, V(BUF2)); a_push(a, 0u); a_push(a, V(STR + 0x40u)); a_call(a, addr_of(32, "GetFileAttributesExW"));
	a_keep(a, V(R(1)));
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(2)));
}

static void api_attr(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_attr);

	if (e) {
		ck(rd32(e, V(R(0))) == 1u && rd32(e, V(BUF)) == 0x20u && rd32(e, V(BUF) + 32u) == F_LEN &&
		   rd32(e, V(BUF) + 28u) == 0u,
		   "api_attr: GetFileAttributesExW of the program's own file: a file, the size of the file run");
		ck(rd32(e, V(R(1))) == 0u && rd32(e, V(R(2))) == 2u,
		   "api_attr: a file the machine does not have: FALSE, ERROR_FILE_NOT_FOUND");
		kgenome_emu_free(e);
	}
	free(f);
}

/* Process32First(W) then Next eleven times (two past the end); the count of TRUE answers in R(1), the last FALSE's error in R(2) */
#define PBUF2   (DAT + 0x700u)               /* eleven entries, the widest 556 bytes: inside .data */
#define PWALK   11u

static void fill_procs(uint8_t *f, struct asm32 *a, int wide)
{
	const uint32_t sz = wide ? 556u : 296u;
	unsigned i;

	w32(at(f, BUF), sz);
	a_push(a, 0u); a_push(a, 2u); a_call(a, addr_of(32, "CreateToolhelp32Snapshot")); a_keep(a, V(R(0)));
	a_push(a, V(BUF)); a_b(a, 0xFF); a_b(a, 0x35); a_d(a, V(R(0)));         /* push [R0]: the handle */
	a_call(a, addr_of(32, wide ? "Process32FirstW" : "Process32First")); a_keep(a, V(R(1)));
	/* copy the first entry's name aside, then walk to the end */
	for (i = 0; i < PWALK; i++) {
		w32(at(f, PBUF2 + sz * i), sz);
		a_push(a, V(PBUF2 + sz * i)); a_b(a, 0xFF); a_b(a, 0x35); a_d(a, V(R(0)));
		a_call(a, addr_of(32, wide ? "Process32NextW" : "Process32Next"));
		a_b(a, 0x01); a_b(a, 0x05); a_d(a, V(R(1)));                     /* add [R1], eax */
	}
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(2)));
}

static void fill_procs_a(uint8_t *f, struct asm32 *a) { fill_procs(f, a, 0); }
static void fill_procs_w(uint8_t *f, struct asm32 *a) { fill_procs(f, a, 1); }

static void api_procs(int wide)
{
	uint8_t *f, nm[16] = { 0 };
	struct kgenome_emu *e = api_run(&f, wide ? fill_procs_w : fill_procs_a);
	const uint32_t sz = wide ? 556u : 296u;
	char what[200];
	unsigned i;
	int self = 0;

	if (e) {
		(void)kgenome_emu_read(e, V(BUF) + 36u, nm, wide ? 14u : 7u);
		for (i = 0; i < PWALK; i++) {
			const uint64_t p = V(PBUF2 + sz * i);

			if (rd32(e, p + 8u) == 0x1000u && rd32(e, p + 24u) == 0x400u &&
			    (wide ? wstr_is(e, p + 36u, "image.exe") : (kgenome_emu_read(e, p + 36u, nm + 8, 8u) && !memcmp(nm + 8, "image.ex", 8))))
				self = 1;
		}
		snprintf(what, sizeof what, "api_procs%s: CreateToolhelp32Snapshot gives a handle and the walk lists 10 "
			 "processes, then ERROR_NO_MORE_FILES", wide ? "W" : "");
		ck(rd32(e, V(R(0))) && rd32(e, V(R(0))) != 0xffffffffu && rd32(e, V(R(1))) == 10u && rd32(e, V(R(2))) == 18u, what);
		snprintf(what, sizeof what, "api_procs%s: the program is in it (pid GetCurrentProcessId, parent explorer)",
			 wide ? "W" : "");
		ck(self && (wide ? (nm[0] == '[' && !nm[1]) : nm[0] == '['), what);
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_token(uint8_t *f, struct asm32 *a)
{
	(void)f;
	a_push(a, V(R(1))); a_push(a, 8u); a_push(a, 0xffffffffu); a_call(a, addr_of(32, "OpenProcessToken"));
	a_keep(a, V(R(0)));
	a_push(a, V(R(3))); a_push(a, 0u); a_push(a, 8u); a_push(a, 0xfffffffeu); a_call(a, addr_of(32, "OpenThreadToken"));
	a_keep(a, V(R(2)));
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(4)));
}

static void api_token(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_token);

	if (e) {
		ck(rd32(e, V(R(0))) == 1u && rd32(e, V(R(1))) != 0u, "api_token: OpenProcessToken: TRUE and a handle");
		ck(rd32(e, V(R(2))) == 0u && rd32(e, V(R(4))) == 1008u,
		   "api_token: OpenThreadToken: FALSE, ERROR_NO_TOKEN (the thread does not impersonate)");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_misc(uint8_t *f, struct asm32 *a)
{
	(void)f;
	a_call(a, addr_of(32, "GetUserDefaultUILanguage")); a_keep(a, V(R(0)));
	a_call(a, addr_of(32, "GetCurrentThreadId"));
	a_b(a, 0x50);                                                      /* push eax: the thread id */
	a_push(a, 0u); a_push(a, 0x1f03ffu); a_call(a, addr_of(32, "OpenThread")); a_keep(a, V(R(1)));
	a_push(a, V(R(3))); a_push(a, 0u); a_push(a, 2u); a_call(a, addr_of(32, "GetModuleHandleExW")); a_keep(a, V(R(2)));
	a_push(a, V(R(5))); a_push(a, (uint32_t)addr_of(32, "VirtualAlloc")); a_push(a, 4u);
	a_call(a, addr_of(32, "GetModuleHandleExW")); a_keep(a, V(R(4)));
}

static void api_misc(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_misc);
	const uint32_t k32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 32);

	if (e) {
		ck(rd32(e, V(R(0))) == 0x409u, "api_uilang: GetUserDefaultUILanguage is en-US");
		ck(rd32(e, V(R(1))) != 0u, "api_openthread: OpenThread of the current thread gives a handle");
		ck(rd32(e, V(R(2))) == 1u && rd32(e, V(R(3))) == BASE32,
		   "api_modex: GetModuleHandleExW(NULL) is TRUE and the program's base");
		ck(rd32(e, V(R(4))) == 1u && rd32(e, V(R(5))) == k32,
		   "api_modex: GetModuleHandleExW(FROM_ADDRESS, an address in kernel32) is kernel32");
		kgenome_emu_free(e);
	}
	free(f);
}

int main(void);
int main(void)
{
	/* item 1: the compressed variant */
	comp_case("comp_rep", TB_REP, 1);
	comp_case("comp_reg", TB_REG, 1);
	comp_case("comp_v3", TB_V3, 0);
	/* item 4 and 3: what the hand-over from the protector is */
	oep_case("anc_alloc", 0, "Themida ", 0, 0);
	oep_case("comp_v3_ancient", 1, "Themida ", 0, 0);
	oep_case("handler", 0, ".prot", 1, 0);
	oep_case("handler_none", 0, ".prot", 0, 1);
	tls32("tls32", 1u, 1);
	tls32("tls32_bad", 5u, 0);
	tls64();
	/* item 2: Go */
	go_case(64u);
	go_case(32u);
	/* item 5 */
	api_ntqsi();
	api_charlower();
	api_cwd();
	api_attr();
	api_procs(0);
	api_procs(1);
	api_token();
	api_misc();
	printf("emu thm6: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
