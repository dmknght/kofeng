/*
 * emu_thm7 - the reference dumper's routines THM6 left different, on hand-built PEs (constructed bytes only): a
 * loader section (.prot, where the run starts) and the program's two sections (.text, .data), which the run is told
 * are the program (the module's declared ranges).
 *
 *   file_*      item 1 (THM6-D1), the protected file's facts carried with the ranges (`oep_file`): the compressed
 *               loader of emu_thm6 run on the //0 shape (section 0 SizeOfRawData = VirtualSize). file_carry: the
 *               request says the protected file's section 0 was compressed: the special patch runs. file_says_not:
 *               the run's own header says compressed and the request says the file was not: nothing is patched
 *               (the carried fact wins, both ways). file_v2: kgenome_emu_unp_pe_oep_file reads the v2 layout off
 *               the protected header (last section 0x1000 on file) and not off a rebuild of it.
 *               RED on base: the request has no such member (the engine-level red row is tests/unit/thm7_oep_file.c).
 *   iat_*       item 2 (THM6-G1), DetermineIATAddress / DetermineIATSize: the program's entry is `call [seed]`.
 *               iat_back_N: one library slot N zero slots before the seed's block: taken for N = 2, 64 (the
 *               dumper crosses up to 64), not for N = 65. iat_fwd: past the seed's block, a value that is no
 *               library and a library slot 0xF8 bytes on are the IAT; a library slot 0x100 bytes past that is not.
 *               RED on base: two zeros ended the run both ways, and any other value ended it forward.
 *   guard       item 3, the i386 dumper's guard over the code (FGuardAddrs): the loader writes a call site before the
 *               guard (while unpacking, before the CloseHandle and the five allocations), then two after it - `call
 *               VirtualProtect ; nop` and `nop ; jmp Sleep` - and the IAT, and a run of two library addresses
 *               elsewhere in .data; the program's entry names no slot. Expected (FixupAPICallSites): the two later
 *               sites are `call [slot]` / `jmp [slot]`, the early one is left; (ScanData) the first guarded site's
 *               API found in the data seeds the IAT, so the other run is not imported.
 *               RED on base: no i386 site was kept (the guard was amd64's, its last two accesses), the direct
 *               calls stayed, and the section scan took both runs.
 *   antidump_*  item 4, TMInit's PE-header anti-dump: the loader reads the second character of the third section's
 *               name in the mapped header. i386: always 'p'; amd64: 'p' when it was 'i', else unchanged.
 *               RED on base: the header was the file's.
 *
 * Why the old tests missed them: (b) emu_thm4/5/6 built an IAT of consecutive slots only (no zero run, no foreign
 * value inside it), and ran the compressed loader on the protected file itself, never on the shape a module
 * rebuilt from it; (a) the i386 guard list, the ScanData seed and the header anti-dump did not exist, and no test
 * read the header from inside a run.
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

static struct kgenome_emu *run_file(const uint8_t *f, struct kgenome_pe_info *pi, uint64_t insn,
				    const struct kgenome_emu_oep_file *ff)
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
		.file = f, .n = F_LEN, .info = pi, .imports = &it, .bud = &bud, .rep = &rep, .oep = prog, .n_oep = 2, .oep_file = ff });
	kgenome_pe_imptab_free(&it);
	return e;
}

static struct kgenome_emu *run(const uint8_t *f, struct kgenome_pe_info *pi, uint64_t insn)
{
	return run_file(f, pi, insn, NULL);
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

/* The rebuilt image, with an allowance for the import trace on top of what the run used. */
static int image(struct kgenome_emu *e, const struct kgenome_pe_info *pi, uint64_t base, uint8_t **out, uint64_t *olen)
{
	kgenome_emu_limit_insn(e, kgenome_emu_insn_count(e) + (8u << 20));
	return kgenome_emu_unp_pe_image(e, pi, base, 64u << 20, out, olen) && *out;
}

/* ---- an i386 code writer ---- */

#define V(rva)   (BASE32 + (rva))

struct asm32 { uint8_t *c; unsigned k; };

static void a_b(struct asm32 *a, unsigned b) { a->c[a->k++] = (uint8_t)b; }
static void a_d(struct asm32 *a, uint32_t v) { w32(a->c + a->k, v); a->k += 4; }
static void a_push(struct asm32 *a, uint32_t v) { a_b(a, 0x68); a_d(a, v); }
static void a_call(struct asm32 *a, uint64_t fn) { a_b(a, 0xB8); a_d(a, (uint32_t)fn); a_b(a, 0xFF); a_b(a, 0xD0); }

/* ---- item 1: the protected file's facts, carried ---- */

#define RES_J    (PRT + 0x1704u)
#define CELL     (PRT + 0x1710u)
#define J        (PRT + 0x1600u)
#define CMPB     (PRT + 0x0300u)
#define IJ       (PRT + 0x0800u)

static void je32(uint8_t *f, uint32_t rva, uint32_t to)
{
	uint8_t *c = at(f, rva);

	c[0] = 0x0F; c[1] = 0x84; w32(c + 2, to - (rva + 6u));
}

/* emu_thm6's comp_new (TB_REP, v2): CloseHandle, the text base read, `rep movsb` into it, four allocations, the v2
 * compare block, `dec ebx ; je J`, the IAT jumper; `raw0` is .text's SizeOfRawData (0x2000: the //0 shape) */
static uint8_t *comp_new(uint32_t raw0)
{
	uint8_t *f = pe_new(32, ".prot"), *c;
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	struct asm32 a;
	unsigned i, k;
	uint32_t mj2;

	if (!f)
		return NULL;
	w32(sec_of(f, 32, 0) + 16, raw0);
	a.c = at(f, PRT);
	a.k = 0;
	a_push(&a, 0);
	a_call(&a, ch);
	a_b(&a, 0xA0); a_d(&a, V(TXT));
	a_b(&a, 0xBE); a_d(&a, V(DAT));
	a_b(&a, 0xBF); a_d(&a, V(TXT));
	a_b(&a, 0xB9); a_d(&a, 4u);
	a_b(&a, 0xF3); a_b(&a, 0xA4);
	for (i = 0; i < 4u; i++) {
		a_b(&a, 0x6A); a_b(&a, 0x04);
		a_push(&a, 0x3000u);
		a_push(&a, 0x1000u);
		a_b(&a, 0x6A); a_b(&a, 0x00);
		a_call(&a, va);
	}
	a_b(&a, 0xBD); a_d(&a, V(CELL) - 0x10u);
	a_b(&a, 0xE9); a_d(&a, (uint32_t)(CMPB - (PRT + a.k + 4u)));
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

static void file_case(const char *name, uint32_t raw0, const struct kgenome_emu_oep_file *ff, int want_patch)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = comp_new(raw0), ij[2] = { 0 };
	struct kgenome_emu *e;
	char what[200];

	if (!f)
		return;
	e = run_file(f, &pi, 20000, ff);
	if (!e) {
		ck(0, "file: the run was built");
		free(f);
		return;
	}
	(void)kgenome_emu_read(e, V(IJ + 6u), ij, 2u);
	snprintf(what, sizeof what, "%s: the magic jump %s, the IAT jumper %s", name, want_patch ? "removed" : "taken",
		 want_patch ? "90 E9" : "untouched");
	ck(want_patch ? (rd32(e, V(RES_J)) == 0u && ij[0] == 0x90 && ij[1] == 0xE9)
		      : (rd32(e, V(RES_J)) == 1u && ij[0] == 0x0F && ij[1] == 0x84), what);
	kgenome_emu_free(e);
	free(f);
}

static void file_v2(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_emu_oep_file ff;
	struct kgenome_obj o;
	uint8_t *f = pe_new(32, ".prot");

	if (!f)
		return;
	/* the last two sections 0x1000 in memory, the last 0x1000 on file: the v2 layout */
	w32(sec_of(f, 32, 1) + 8, 0x1000u);
	w32(sec_of(f, 32, 2) + 8, 0x1000u);
	w32(sec_of(f, 32, 2) + 16, 0x1000u);
	memset(&o, 0, sizeof o);
	ck(kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(&pi), &o) && pi.valid, "file_v2: the header parses");
	kgenome_emu_unp_pe_oep_file(&pi, &ff);
	ck(ff.v2_by_sections == 1 && ff.sec0_mem == SLEN && ff.sec0_raw == SLEN,
	   "file_v2: last 0x1000/0x1000 and the one before 0x1000 in memory: v2; section 0 read as it is");
	/* the protected file's last section 0x1000 in memory but 0x200 on file: not v2 (its rebuild would say 0x1000) */
	w32(sec_of(f, 32, 2) + 16, 0x200u);
	memset(&o, 0, sizeof o);
	(void)kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(&pi), &o);
	kgenome_emu_unp_pe_oep_file(&pi, &ff);
	ck(ff.v2_by_sections == 0, "file_v2: the last section 0x200 on file: not v2");
	free(f);
}

/* ---- item 2: DetermineIATAddress / DetermineIATSize ---- */

/* x64 code helpers */
static unsigned mov_rax(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB8; w64(c + 2, v); return 10; }
static unsigned store64(uint8_t *c, uint64_t va, uint64_t v)
{
	unsigned i = 0;

	c[i++] = 0x48; c[i++] = 0xB9; w64(c + i, va); i += 8;
	i += mov_rax(c + i, v);
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;
	return i;
}
static unsigned jmp_abs64(uint8_t *c, uint64_t va) { unsigned i = mov_rax(c, va); c[i++] = 0xFF; c[i++] = 0xE0; return i; }

/* The name the image's import directory binds to `slot`, or NULL. */
static const char *bound(const uint8_t *out, uint64_t olen, uint32_t slot)
{
	uint32_t lf = r32(out + 0x3c), d = r32(out + lf + 24u + 112u + 8u), k;

	for (; d && d + 20u <= olen; d += 20u) {
		uint32_t ilt = r32(out + d), ft = r32(out + d + 16u);

		if (!ilt && !ft)
			break;
		for (k = 0; ilt + 8u * k + 8u <= olen; k++) {
			uint64_t v = r64(out + ilt + 8u * k);

			if (!v)
				break;
			if (ft + 8u * k == slot && v + 2u < olen)
				return (const char *)out + v + 2u;
		}
	}
	return NULL;
}

/* The same for a PE32 image (four-byte thunks). */
static const char *bound32(const uint8_t *out, uint64_t olen, uint32_t slot)
{
	uint32_t lf = r32(out + 0x3c), d = r32(out + lf + 24u + 96u + 8u), k;

	for (; d && d + 20u <= olen; d += 20u) {
		uint32_t ilt = r32(out + d), ft = r32(out + d + 16u);

		if (!ilt && !ft)
			break;
		for (k = 0; ilt + 4u * k + 4u <= olen; k++) {
			uint32_t v = r32(out + ilt + 4u * k);

			if (!v)
				break;
			if (ft + 4u * k == slot && v + 2u < olen)
				return (const char *)out + v + 2u;
		}
	}
	return NULL;
}

struct st { uint32_t slot; uint64_t v; };

/* The loader writes `n` slots of .data and hands over; the program's entry is `call [seed]`. */
static uint8_t *iat_image(const struct st *s, unsigned n, uint32_t seed, uint64_t *olen, struct kgenome_emu **ep)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	uint8_t *f = pe_new(64, ".prot"), *c, *out = NULL;
	unsigned k = 0, i;

	*ep = NULL;
	if (!f)
		return NULL;
	c = at(f, PRT);
	for (i = 0; i < n; i++)
		k += store64(c + k, BASE64 + s[i].slot, s[i].v);
	k += jmp_abs64(c + k, BASE64 + TXT);
	c = at(f, TXT);
	c[0] = 0xFF; c[1] = 0x15; w32(c + 2, (uint32_t)(seed - (TXT + 6u)));
	c[6] = 0xEB; c[7] = 0xFE;
	*ep = run(f, &pi, 20000);
	if (!*ep || kgenome_emu_last_stop(*ep) != KGENOME_EMU_STOP_HANDOFF || !image(*ep, &pi, BASE64, &out, olen))
		out = NULL;
	free(f);
	return out;
}

static void iat_back(unsigned zeros)
{
	const uint64_t vp = addr_of(64, "VirtualProtect"), ex = addr_of(64, "ExitProcess"), gt = addr_of(64, "GetTickCount");
	const uint32_t seed = DAT + 0x800u, far = seed - 8u * (zeros + 1u);
	const struct st s[3] = { { far, vp }, { seed, ex }, { seed + 8u, gt } };
	struct kgenome_emu *e;
	uint64_t olen = 0;
	uint8_t *out = iat_image(s, 3, seed, &olen, &e);
	const char *nm = out ? bound(out, olen, far) : NULL;
	char what[200];

	snprintf(what, sizeof what, "iat_back_%u: the seed's block bound, and the slot %u zero slots before it %s", zeros,
		 zeros, zeros <= 64u ? "too" : "not (past 64 zeros)");
	ck(out && bound(out, olen, seed) && bound(out, olen, seed + 8u) &&
	   (zeros <= 64u ? nm && !strcmp(nm, "VirtualProtect") : !nm), what);
	free(out);
	if (e)
		kgenome_emu_free(e);
}

static void iat_fwd(void)
{
	const uint64_t ex = addr_of(64, "ExitProcess"), gt = addr_of(64, "GetTickCount");
	const uint64_t va = addr_of(64, "VirtualAlloc"), sl = addr_of(64, "Sleep");
	const uint32_t seed = DAT + 0x200u;
	/* the block, a foreign value 0x30 on, a library slot 0xF8 past the block's last, another 0x100 past that */
	const struct st s[5] = { { seed, ex }, { seed + 8u, gt }, { seed + 0x40u, 0x1122334455667788ull },
				 { seed + 8u + 0xF8u, va }, { seed + 8u + 0xF8u + 0x100u, sl } };
	struct kgenome_emu *e;
	uint64_t olen = 0;
	uint8_t *out = iat_image(s, 5, seed, &olen, &e);
	const char *nm = out ? bound(out, olen, seed + 8u + 0xF8u) : NULL;

	ck(out && bound(out, olen, seed) && bound(out, olen, seed + 8u), "iat_fwd: the seed's block bound");
	ck(nm && !strcmp(nm, "VirtualAlloc"),
	   "iat_fwd: a library slot 0xF8 bytes past the last one, with zeros and a foreign value between, is the IAT");
	ck(out && !bound(out, olen, seed + 8u + 0xF8u + 0x100u), "iat_fwd: one 0x100 bytes past the last one is not");
	free(out);
	if (e)
		kgenome_emu_free(e);
}

/* ---- item 3: the i386 guard (FGuardAddrs), FixupAPICallSites and ScanData ---- */

static void a_st32(struct asm32 *a, uint32_t va, uint32_t v) { a_b(a, 0xC7); a_b(a, 0x05); a_d(a, va); a_d(a, v); }
static void a_st8(struct asm32 *a, uint32_t va, unsigned v) { a_b(a, 0xC6); a_b(a, 0x05); a_d(a, va); a_b(a, v); }

/* six bytes of a call site, written by the protector the way it patches one: a dword and two bytes */
static void a_site(struct asm32 *a, uint32_t va, const uint8_t s[6])
{
	a_st32(a, va, r32(s));
	a_st8(a, va + 4u, s[4]);
	a_st8(a, va + 5u, s[5]);
}

static void site_bytes(uint8_t s[6], uint32_t va, int nop_first, int jmp, uint64_t tgt)
{
	const unsigned o = nop_first ? 1u : 0u;

	s[0] = s[5] = 0x90;
	s[o] = jmp ? 0xE9 : 0xE8;
	w32(s + o + 1u, (uint32_t)tgt - (va + o + 5u));
}

#define G_SITE1  (TXT + 0x100u)   /* E8 -> VirtualProtect ; nop  (after the guard) */
#define G_SITE2  (TXT + 0x200u)   /* nop ; E9 -> Sleep          (after the guard) */
#define G_EARLY  (TXT + 0x300u)   /* E8 -> ExitProcess ; nop     (before the guard: the loader still unpacking) */
#define G_IAT    (DAT + 0x100u)
#define G_DECOY  (DAT + 0x1800u)

static void guard_case(void)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint64_t ch = addr_of(32, "CloseHandle"), va = addr_of(32, "VirtualAlloc");
	const uint64_t vp = addr_of(32, "VirtualProtect"), sl = addr_of(32, "Sleep"), ex = addr_of(32, "ExitProcess");
	const uint64_t gt = addr_of(32, "GetTickCount");
	uint8_t *f = pe_new(32, ".prot"), *out = NULL, st[6];
	struct kgenome_emu *e;
	struct asm32 a;
	uint64_t olen = 0;
	unsigned i;
	const uint8_t *p;

	if (!f)
		return;
	w32(opt_of(f) + 24, DAT);                                /* BaseOfData: the guard is .text */
	at(f, TXT)[0] = 0xEB; at(f, TXT)[1] = 0xFE;              /* the program: jmp $ (no `call [m]` to seed from) */
	a.c = at(f, PRT);
	a.k = 0;
	site_bytes(st, V(G_EARLY), 0, 0, ex);
	a_site(&a, V(G_EARLY), st);
	a_push(&a, 0);
	a_call(&a, ch);
	for (i = 0; i < 5u; i++) {
		a_b(&a, 0x6A); a_b(&a, 0x04);
		a_push(&a, 0x3000u);
		a_push(&a, 0x1000u);
		a_b(&a, 0x6A); a_b(&a, 0x00);
		a_call(&a, va);
	}
	site_bytes(st, V(G_SITE1), 0, 0, vp);
	a_site(&a, V(G_SITE1), st);
	site_bytes(st, V(G_SITE2), 1, 1, sl);
	a_site(&a, V(G_SITE2), st);
	a_st32(&a, V(G_IAT), (uint32_t)vp);
	a_st32(&a, V(G_IAT + 4u), (uint32_t)sl);
	a_st32(&a, V(G_IAT + 8u), (uint32_t)ex);
	a_st32(&a, V(G_DECOY), (uint32_t)gt);
	a_st32(&a, V(G_DECOY + 4u), (uint32_t)ch);
	a_b(&a, 0xE9); a_d(&a, (uint32_t)(TXT - (PRT + a.k + 4u)));
	e = run(f, &pi, 100000);
	ck(e && kgenome_emu_last_stop(e) == KGENOME_EMU_STOP_HANDOFF, "guard: the run handed over to the program");
	if (e && image(e, &pi, BASE32, &out, &olen)) {
		p = out + G_SITE1;
		ck(p[0] == 0xFF && p[1] == 0x15 && r32(p + 2) == V(G_IAT),
		   "guard: `call VirtualProtect` written after the guard is `call [its slot]`");
		p = out + G_SITE2;
		ck(p[0] == 0xFF && p[1] == 0x25 && r32(p + 2) == V(G_IAT + 4u),
		   "guard: `nop ; jmp Sleep` is `jmp [its slot]`");
		p = out + G_EARLY;
		ck(p[0] == 0xE8, "guard: a call site written before the guard was installed is left (the dumper never saw it)");
		ck(bound32(out, olen, G_IAT) && bound32(out, olen, G_IAT + 8u),
		   "scandata: the first guarded site's API, found in the data, seeds the IAT");
		ck(!bound32(out, olen, G_DECOY), "scandata: a run of library addresses the seed does not lead to is not the IAT");
	} else {
		ck(0, "guard: an image was rebuilt");
	}
	free(out);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- item 4: TMInit's PE-header anti-dump ---- */

#define AD_CELL (DAT + 0x40u)

/* the loader reads the second character of the third section's name in the mapped header into a cell, hands over */
static void antidump_case(unsigned bits, const char *pname, unsigned want)
{
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	const uint32_t off = 0x40u + 24u + (bits == 64 ? 0xF0u : 0xE0u) + 80u + 1u;
	uint8_t *f = pe_new(bits, pname), *c, got = 0;
	struct kgenome_emu *e;
	unsigned k = 0;
	char what[200];

	if (!f)
		return;
	c = at(f, PRT);
	if (bits == 64) {
		c[k++] = 0x48; c[k++] = 0xB9; w64(c + k, BASE64 + off); k += 8;          /* mov rcx, header byte */
		c[k++] = 0x8A; c[k++] = 0x01;                                           /* mov al, [rcx] */
		c[k++] = 0x48; c[k++] = 0xB9; w64(c + k, BASE64 + AD_CELL); k += 8;
		c[k++] = 0x88; c[k++] = 0x01;                                           /* mov [rcx], al */
		k += jmp_abs64(c + k, BASE64 + TXT);
	} else {
		c[k++] = 0xA0; w32(c + k, V(off)); k += 4;
		c[k++] = 0xA2; w32(c + k, V(AD_CELL)); k += 4;
		c[k++] = 0xE9; w32(c + k, (uint32_t)(TXT - (PRT + k + 4u))); k += 4;
	}
	at(f, TXT)[0] = 0xEB; at(f, TXT)[1] = 0xFE;
	e = run(f, &pi, 1000);
	if (e)
		(void)kgenome_emu_read(e, (bits == 64 ? BASE64 : BASE32) + AD_CELL, &got, 1u);
	snprintf(what, sizeof what, "antidump_%u %s: the loader reads '%c' at the third section's name (got '%c')", bits,
		 pname, want, got ? got : '?');
	ck(e && got == want, what);
	if (e)
		kgenome_emu_free(e);
	free(f);
}

/* ---- items 5, 6, 7: the dumper's import names, the machine's answers ---- */

#define R(i)    (DAT + 0x40u + 4u * (i))     /* the results, in order */
#define BUF     (DAT + 0x400u)
#define BUF2    (DAT + 0x1400u)
#define STR     (DAT + 0x200u)

static void a_keep(struct asm32 *a, uint32_t va) { a_b(a, 0xA3); a_d(a, va); }       /* mov [va], eax */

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
	a_b(&a, 0xEB); a_b(&a, 0xFE);
	e = run(f, &pi, 2000000);
	if (!e)
		ck(0, "api: the run was built");
	return e;
}

static void fill_attr_a(uint8_t *f, struct asm32 *a)
{
	memcpy(at(f, STR), "image.exe", 10);
	memcpy(at(f, STR + 0x40u), "C:\\nothere.dll", 15);
	memcpy(at(f, STR + 0x80u), "C:\\Windows", 11);
	a_push(a, V(BUF)); a_push(a, 0u); a_push(a, V(STR)); a_call(a, addr_of(32, "GetFileAttributesExA"));
	a_keep(a, V(R(0)));
	a_push(a, V(BUF2)); a_push(a, 0u); a_push(a, V(STR + 0x40u)); a_call(a, addr_of(32, "GetFileAttributesExA"));
	a_keep(a, V(R(1)));
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(2)));
	a_push(a, V(STR)); a_call(a, addr_of(32, "GetFileAttributesA")); a_keep(a, V(R(3)));
	a_push(a, V(STR + 0x80u)); a_call(a, addr_of(32, "GetFileAttributesA")); a_keep(a, V(R(4)));
	a_push(a, V(STR + 0x40u)); a_call(a, addr_of(32, "GetFileAttributesA")); a_keep(a, V(R(5)));
	a_call(a, addr_of(32, "GetLastError")); a_keep(a, V(R(6)));
}

static void api_attr_a(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_attr_a);

	if (e) {
		ck(rd32(e, V(R(0))) == 1u && rd32(e, V(BUF)) == 0x20u && rd32(e, V(BUF) + 32u) == F_LEN,
		   "api_attr_a: GetFileAttributesExA of the program's own file: a file, the size of the file run");
		ck(rd32(e, V(R(1))) == 0u && rd32(e, V(R(2))) == 2u,
		   "api_attr_a: GetFileAttributesExA of a file the machine does not have: FALSE, ERROR_FILE_NOT_FOUND");
		ck(rd32(e, V(R(3))) == 0x20u && rd32(e, V(R(4))) == 0x10u,
		   "api_attr_a: GetFileAttributesA agrees: the program's file is a file, C:\\Windows a directory");
		ck(rd32(e, V(R(5))) == 0xffffffffu && rd32(e, V(R(6))) == 2u,
		   "api_attr_a: GetFileAttributesA of a missing file: INVALID_FILE_ATTRIBUTES, ERROR_FILE_NOT_FOUND");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_lower_a(uint8_t *f, struct asm32 *a)
{
	memcpy(at(f, STR), "KERNEL32.DLL\xC4", 14);
	a_push(a, V(STR)); a_call(a, addr_of(32, "CharLowerA")); a_keep(a, V(R(0)));
	a_push(a, 'Q'); a_call(a, addr_of(32, "CharLowerA")); a_keep(a, V(R(1)));
	memcpy(at(f, STR + 0x40u), "user32.dll", 11);
	a_push(a, V(BUF)); a_push(a, V(STR + 0x40u)); a_push(a, 0u); a_call(a, addr_of(32, "GetModuleHandleExA"));
	a_keep(a, V(R(2)));
	a_push(a, V(BUF + 8u)); a_push(a, (uint32_t)addr_of(32, "VirtualAlloc")); a_push(a, 4u);
	a_call(a, addr_of(32, "GetModuleHandleExA")); a_keep(a, V(R(3)));
	a_push(a, V(BUF + 16u)); a_push(a, 0u); a_push(a, 0u); a_call(a, addr_of(32, "GetModuleHandleExA"));
	a_keep(a, V(R(4)));
}

static void api_lower_a(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_lower_a);
	const uint32_t k32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_K32, 32);
	const uint32_t u32 = (uint32_t)kgenome_emu_win_mod_base(KGENOME_EMU_WIN_MOD_USER32, 32);
	char got[16] = { 0 };

	if (e) {
		(void)kgenome_emu_read(e, V(STR), got, 13u);
		ck(rd32(e, V(R(0))) == V(STR) && !memcmp(got, "kernel32.dll\xE4", 13),
		   "api_lower_a: CharLowerA(string) lowers it in place (Latin-1 too) and returns the pointer");
		ck(rd32(e, V(R(1))) == 'q', "api_lower_a: CharLowerA(one character) returns it lowered");
		ck(rd32(e, V(R(2))) == 1u && rd32(e, V(BUF)) == u32,
		   "api_modex_a: GetModuleHandleExA(\"user32.dll\") is TRUE and user32's base");
		ck(rd32(e, V(R(3))) == 1u && rd32(e, V(BUF + 8u)) == k32,
		   "api_modex_a: GetModuleHandleExA(FROM_ADDRESS, an address in kernel32) is kernel32");
		ck(rd32(e, V(R(4))) == 1u && rd32(e, V(BUF + 16u)) == BASE32,
		   "api_modex_a: GetModuleHandleExA(NULL) is the program's base");
		kgenome_emu_free(e);
	}
	free(f);
}

static void fill_ntqsi(uint8_t *f, struct asm32 *a)
{
	(void)f;
	w32(at(f, BUF), 0xAAAAAAAAu);
	w32(at(f, BUF2), 0xBBBBBBBBu);
	/* SystemKernelDebuggerInformation (0x23) */
	a_push(a, V(R(1))); a_push(a, 2u); a_push(a, V(BUF)); a_push(a, 0x23u);
	a_call(a, addr_of(32, "NtQuerySystemInformation")); a_keep(a, V(R(0)));
	/* SystemProcessInformation (5), not modelled */
	a_push(a, 0u); a_push(a, 0x100u); a_push(a, V(BUF2)); a_push(a, 5u);
	a_call(a, addr_of(32, "ZwQuerySystemInformation")); a_keep(a, V(R(2)));
}

static void api_ntqsi(void)
{
	uint8_t *f;
	struct kgenome_emu *e = api_run(&f, fill_ntqsi);
	uint8_t kd[2] = { 0xff, 0xff };

	if (e) {
		(void)kgenome_emu_read(e, V(BUF), kd, 2u);
		ck(rd32(e, V(R(0))) == 0u && kd[0] == 0u && kd[1] == 1u && rd32(e, V(R(1))) == 2u,
		   "api_ntqsi: SystemKernelDebuggerInformation: success, KernelDebuggerEnabled 0, NotPresent 1, length 2");
		ck(rd32(e, V(R(2))) == 0xC00000BBu && rd32(e, V(BUF2)) == 0xBBBBBBBBu,
		   "api_ntqsi: a class with no model (SystemProcessInformation): STATUS_NOT_SUPPORTED, the buffer untouched");
		ck(kgenome_emu_unmodelled_calls(e) >= 1u, "api_ntqsi: and it is counted as unmodelled");
		kgenome_emu_free(e);
	}
	free(f);
}

/* item 5: an IAT slot bound to user32 (a name Windows forwards to ntdll) is named user32's */
static void user32_case(void)
{
	const uint64_t dw = addr_of(64, "DefWindowProcA"), ex = addr_of(64, "ExitProcess");
	const uint32_t seed = DAT + 0x200u;
	const struct st s[3] = { { seed, ex }, { seed + 8u, 0 }, { seed + 16u, dw } };
	struct kgenome_emu *e;
	uint64_t olen = 0;
	uint8_t *out;
	const char *nm;

	ck(dw != 0, "user32: DefWindowProcA has a stub of user32's own");
	out = iat_image(s, 3, seed, &olen, &e);
	nm = out ? bound(out, olen, seed + 16u) : NULL;
	ck(nm && !strcmp(nm, "DefWindowProcA"), "user32: the slot is user32!DefWindowProcA (no ntdll forward to map back)");
	free(out);
	if (e)
		kgenome_emu_free(e);
}

int main(void);
int main(void)
{
	static const struct kgenome_emu_oep_file comp = { SLEN, 0x1000u, 0 }, plain = { SLEN, SLEN, 0 };

	/* item 1 */
	file_case("file_carry", SLEN, &comp, 1);
	file_case("file_says_not", 0x1000u, &plain, 0);
	file_case("file_none_own_header", 0x1000u, NULL, 1);
	file_v2();
	/* item 2 */
	iat_back(2u);
	iat_back(64u);
	iat_back(65u);
	iat_fwd();
	/* item 3 */
	guard_case();
	/* item 4 */
	antidump_case(32u, ".xrot", 'p');
	antidump_case(64u, ".idat", 'p');
	antidump_case(64u, ".xrot", 'x');
	/* items 5, 6, 7 */
	user32_case();
	api_attr_a();
	api_lower_a();
	api_ntqsi();
	printf("emu thm7: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
