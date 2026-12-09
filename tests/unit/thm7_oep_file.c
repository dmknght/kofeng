/*
 * thm7_oep_file - the protected file's own section facts reach the run of the image a module made from it.
 *
 * THM6-D1 (measured on telvm and update_v101): the Themida module declares where the program will be while the
 * PROTECTED file is the object in hand, and the run is of the //0 child it rebuilt from it, whose every
 * SizeOfRawData is its VirtualSize. The compressed variant of the special IAT patch (the text-base access watch
 * and TMFinderCheck, emu_libcmp.c) is decided by "section 0 VirtualSize != SizeOfRawData", which the child no
 * longer says - so it never armed on a real file. The facts now ride with the declared ranges
 * (struct kof_scan_xw: pend -> child -> walk -> cur -> the run's `oep_file`).
 *
 * The fixture (constructed bytes, i386): .text (VirtualSize 0x2000, SizeOfRawData 0x1000: compressed), .data,
 * .prot (the loader: CloseHandle, a read of the text base, `rep movsb` into it, four VirtualAlloc calls, the v2
 * compare block / magic jump / IAT jumper of emu_thm5/emu_thm6, then a jump into .text, the declared range, so the
 * run hands over and the image is taken). A module written here (native, eng.unp) declares .text and .data on the
 * root and makes the //0 child the way the real one does: a 0x1000 header with SizeOfRawData = VirtualSize and every
 * section at its RVA, and on //0 asks for a run (heur 2; the module asked for the interpreter on its child) and
 * reads the machine the run left:
 *
 *   carry    the magic jump was removed (the flag cell RES_J still 0) and the IAT jumper is `90 E9`: the special
 *            patch ran, so the run knew the protected file's section 0 was compressed.
 *            RED on base: the child said "not compressed", the patch was not armed: RES_J 1, the jumper `0F 84`.
 *   plain    the same root with .text SizeOfRawData = VirtualSize (not compressed): the patch is not armed and the
 *            magic jump is taken (the uncompressed path waits for five allocations; there are four). Unchanged on
 *            base. With `carry` it pins that the decision follows the ROOT's header and not a constant.
 *
 * Why the old tests missed it: (b) emu_thm6 ran the compressed loader on the protected file itself (the lib's
 * request, no module, no child), never on a rebuilt child, so the header the decision read was always the right
 * one; no engine test declared ranges on one object and ran another.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/pe.h>
#include "../info_itab.h"

#define HDR     0x400u
#define TXT     0x1000u
#define DAT     0x3000u
#define PRT     0x5000u
#define SLEN    0x2000u
#define F_LEN   (HDR + 3u * SLEN)
#define BASE32  0x00400000u
#define V(rva)  (BASE32 + (rva))

#define RES_J   (PRT + 0x1704u)
#define CELL    (PRT + 0x1710u)
#define J       (PRT + 0x1600u)
#define CMPB    (PRT + 0x0300u)
#define IJ      (PRT + 0x0800u)
#define PARK    (TXT + 0x100u)      /* `jmp $` in .text: where the loader hands over */

static int failures;
static uint8_t g_root[F_LEN];

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint8_t *at(uint8_t *f, uint32_t rva) { return f + HDR + (rva - TXT); }
static uint8_t *sec_of(uint8_t *f, unsigned i) { return f + 0x40 + 24 + 0xE0 + 40u * i; }

static void sec(uint8_t *s, const char *name, uint32_t rva, uint32_t off, uint32_t ch)
{
	memcpy(s, name, strlen(name));
	w32(s + 8, SLEN); w32(s + 12, rva); w32(s + 16, SLEN); w32(s + 20, off); w32(s + 36, ch);
}

static void pe_new(uint8_t *f)
{
	uint8_t *nt, *o;

	memset(f, 0, F_LEN);
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x14cu); w16(nt + 6, 3); w16(nt + 20, 0xE0u); w16(nt + 22, 0x0102u);
	o = nt + 24;
	w16(o, 0x10b); w32(o + 28, BASE32); w32(o + 92, 16);
	o[2] = 14;
	w32(o + 16, PRT); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, PRT + SLEN); w32(o + 60, HDR); w16(o + 68, 3);
	sec(sec_of(f, 0), ".text", TXT, HDR,            0xE0000020u);
	sec(sec_of(f, 1), ".data", DAT, HDR + SLEN,     0xC0000040u);
	sec(sec_of(f, 2), ".prot", PRT, HDR + 2u * SLEN, 0xE0000020u);
}

/* the address the interpreter gives a Windows export, asked of a machine built for a one-instruction image */
static uint64_t addr_of(const char *name)
{
	static uint8_t f[F_LEN];
	struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_obj o;
	struct kgenome_budget bud;
	struct kgenome_emu *e;
	struct kgenome_pe_imptab imp;
	uint64_t a = 0;

	pe_new(f);
	at(f, PRT)[0] = 0xEB; at(f, PRT)[1] = 0xFE;
	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = 4;
	if (!kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(&pi), &o) || !pi.valid)
		return 0;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, F_LEN), &pi, &imp, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){ .file = f, .n = F_LEN, .info = &pi, .imports = &imp, .bud = &bud });
	kgenome_pe_imptab_free(&imp);
	if (e) {
		a = kgenome_emu_win_addr_of(e, name);
		kgenome_emu_free(e);
	}
	return a;
}

struct asm32 { uint8_t *c; unsigned k; };

static void a_b(struct asm32 *a, unsigned b) { a->c[a->k++] = (uint8_t)b; }
static void a_d(struct asm32 *a, uint32_t v) { w32(a->c + a->k, v); a->k += 4; }
static void a_push(struct asm32 *a, uint32_t v) { a_b(a, 0x68); a_d(a, v); }
static void a_call(struct asm32 *a, uint64_t fn) { a_b(a, 0xB8); a_d(a, (uint32_t)fn); a_b(a, 0xFF); a_b(a, 0xD0); }

static void je32(uint8_t *f, uint32_t rva, uint32_t to)
{
	uint8_t *c = at(f, rva);

	c[0] = 0x0F; c[1] = 0x84; w32(c + 2, to - (rva + 6u));
}

static void jmp_park(uint8_t *f, uint32_t rva)
{
	uint8_t *c = at(f, rva);

	c[0] = 0xE9; w32(c + 1, PARK - (rva + 5u));
}

/* the loader of emu_thm6's comp_new (TB_REP, v2), each `jmp $` replaced by a jump into .text */
static void root_new(uint8_t *f, int compressed)
{
	const uint64_t ch = addr_of("CloseHandle"), va = addr_of("VirtualAlloc");
	struct asm32 a;
	unsigned i, k;
	uint32_t mj2;
	uint8_t *c;

	pe_new(f);
	if (compressed)
		w32(sec_of(f, 0) + 16, 0x1000u);                 /* .text SizeOfRawData 0x1000, VirtualSize 0x2000 */
	at(f, PARK)[0] = 0xEB; at(f, PARK)[1] = 0xFE;
	a.c = at(f, PRT);
	a.k = 0;
	a_push(&a, 0);
	a_call(&a, ch);
	a_b(&a, 0xA0); a_d(&a, V(TXT));                          /* mov al, [text base] */
	a_b(&a, 0xBE); a_d(&a, V(DAT));                          /* mov esi, .data */
	a_b(&a, 0xBF); a_d(&a, V(TXT));                          /* mov edi, text base */
	a_b(&a, 0xB9); a_d(&a, 4u);                              /* mov ecx, 4 */
	a_b(&a, 0xF3); a_b(&a, 0xA4);                            /* rep movsb */
	for (i = 0; i < 4u; i++) {
		a_b(&a, 0x6A); a_b(&a, 0x04);
		a_push(&a, 0x3000u);
		a_push(&a, 0x1000u);
		a_b(&a, 0x6A); a_b(&a, 0x00);
		a_call(&a, va);
	}
	a_b(&a, 0xBD); a_d(&a, V(CELL) - 0x10u);                 /* mov ebp, CELL - 0x10 */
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
	jmp_park(f, CMPB + k);
	c = at(f, J);
	c[0] = 0xC7; c[1] = 0x05; w32(c + 2, V(RES_J)); w32(c + 6, 1u);
	jmp_park(f, J + 10u);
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
}

struct seen {
	int      ran, found;
	uint64_t ip;
	uint32_t res_j;
	uint8_t  ij[2];
};
static struct seen g_seen;

/* ---- the module: what the Themida module does to the protected file, on these bytes ---- */

static void mod_thm(const struct kof_obj_ctx *ctx)
{
	static uint8_t hdr[0x1000];
	const struct kof_pe_info *pi;
	unsigned i;

	if (ctx->format != KOF_FMT_PE)
		return;
	pi = kof_pe(ctx);
	if (!pi->valid || pi->sec_count != 3u || memcmp(pi->sec[2].name, ".prot", 5))
		return;
	/* the //0 child (the image, SizeOfRawData = VirtualSize): run it, as the generic receiver does, and read the
	 * machine the run left */
	if (ctx->obj_size != F_LEN) {
		if (pi->sec[0].file_size == pi->sec[0].mem_size && ctx->obj_size == 0x1000u + F_LEN - HDR && !g_seen.ran) {
			uint8_t r[4] = { 0 };

			g_seen.ran = 1;
			(void)kgenome_emu_ask_run(0);
			g_seen.ip = kgenome_emu_ask_reg(KGENOME_EMU_ASK_REG_IP);
			g_seen.found = kgenome_emu_ask_read(V(RES_J), r, 4u) == 4u &&
				       kgenome_emu_ask_read(V(IJ + 6u), g_seen.ij, 2u) == 2u;
			g_seen.res_j = r32(r);
		}
		return;
	}
	kof_rebuild_oep_range(TXT, SLEN);
	kof_rebuild_oep_range(DAT, SLEN);
	/* the image: every section at its RVA, SizeOfRawData = VirtualSize */
	memset(hdr, 0, sizeof hdr);
	memcpy(hdr, g_root, HDR);
	w32(hdr + 0x40 + 24 + 60, 0x1000u);                  /* SizeOfHeaders */
	for (i = 0; i < 3u; i++) {
		uint8_t *s = hdr + 0x40 + 24 + 0xE0 + 40u * i;

		w32(s + 16, r32(s + 8));
		w32(s + 20, r32(s + 12));
	}
	kof_rebuild_want(KOF_ENG_USE_EMU, 2u);
	(void)kof_rebuild_write(hdr, sizeof hdr);
	(void)kof_rebuild_write(g_root + HDR, F_LEN - HDR);
	(void)kof_rebuild_done();
}

/* ---- the machine the //0 run left, read by the module ---- */
static struct seen scan_root(const char *path)
{
	struct kof_scan_option opt;
	struct kof_engine eng;
	struct kof_module m;
	struct kof_scanner *sc;
	struct seen s;

	memset(&s, 0, sizeof s);
	memset(&opt, 0, sizeof opt);
	memset(&eng, 0, sizeof eng);
	memset(&m, 0, sizeof m);
	opt.heur_level = 2;
	opt.emu_use = KOF_EMU_AUTO;
	m.fn = mod_thm;
	m.n_target = 0;
	eng.unp = &m;
	eng.n_unp = 1;
	sc = kof_scan_new(&eng);
	if (!sc)
		return s;
	memset(&g_seen, 0, sizeof g_seen);
	kof_scan_walk(sc, path, &opt, NULL, NULL);
	s = g_seen;
	kof_scan_free(sc);
	return s;
}

static void one(const char *dir, const char *name, int compressed)
{
	char path[512], what[256];
	struct seen s;
	FILE *f;

	root_new(g_root, compressed);
	snprintf(path, sizeof path, "%s/root", dir);
	f = fopen(path, "wb");
	if (!f) {
		ck(0, "the fixture was written");
		return;
	}
	fwrite(g_root, 1, F_LEN, f);
	fclose(f);
	s = scan_root(path);
	unlink(path);
	snprintf(what, sizeof what, "%s: the //0 child was run to the hand-over in .text (ip %#llx)", name,
		 (unsigned long long)s.ip);
	ck(s.ran && s.found && s.ip == V(PARK), what);
	if (!s.found)
		return;
	snprintf(what, sizeof what, "%s: the magic jump %s, the IAT jumper %s (got RES_J %u, %02X %02X)", name,
		 compressed ? "removed" : "taken", compressed ? "90 E9" : "untouched", s.res_j, s.ij[0], s.ij[1]);
	ck(compressed ? (s.res_j == 0u && s.ij[0] == 0x90 && s.ij[1] == 0xE9)
		      : (s.res_j == 1u && s.ij[0] == 0x0F && s.ij[1] == 0x84), what);
}

int main(void)
{
	char dir[256];

	snprintf(dir, sizeof dir, "build/kof_thm7_XXXXXX");
	if (!mkdtemp(dir)) {
		printf("thm7 oep file: cannot make a work directory\n");
		return 1;
	}
	one(dir, "carry", 1);
	one(dir, "plain", 0);
	rmdir(dir);
	printf("thm7 oep file: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
