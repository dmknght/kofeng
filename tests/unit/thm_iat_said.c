/*
 * thm_iat_said - a redirected import slot the rebuild's trace could not take to a library is SAID on the object
 * (CLAUDE.md rule 4: a bound that cuts evidence is reported), through the carrier of an emulation budget refusal:
 * kof_stats.emu_budget_denied and the object's Limit (oc_emu_denied).
 *
 * A constructed PE32+: .prot (where the run starts) and .data. The loader rewrites a page of .data (so the run's
 * image is handed over), binds two slots to kernel32 and one to a wrapper of its own that never reaches a
 * library (it spins), and returns. The image's import trace runs the wrapper until its bound ends it.
 * RED on the first thm4 cut: the slot was counted in a trace line only, and the object read finished.
 * Why missed: (a) the trace was new, and no test ran one to its bound through the engine.
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../libkofeng/kofcore/kofplatform.h"
#include "../../libkofeng/scanners/scan.h"
#include <kofmod/emu_harvest.h>
#include <phenotype/emu_unpack.h>
#include "../info_itab.h"

#define PE_BASE 0x0000000140000000ull
#define HDR     0x400u
#define PRT     0x1000u
#define DAT     0x2000u
#define SLEN    0x2000u
#define F_LEN   (HDR + 2u * SLEN)

static int failures;
static char root[256], obj_path[512];

static void ck(int ok, const char *what)
{
	printf("  %s: %s\n", ok ? "ok  " : "FAIL", what);
	if (!ok)
		failures++;
}

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint32_t v) { w16(p, v & 0xffffu); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32)); }
static unsigned mov_rax(uint8_t *c, uint64_t v) { c[0] = 0x48; c[1] = 0xB8; w64(c + 2, v); return 10; }
static unsigned store64(uint8_t *c, uint64_t va, uint64_t v)
{
	unsigned i = 0;

	c[i++] = 0x48; c[i++] = 0xB9; w64(c + i, va); i += 8;
	i += mov_rax(c + i, v);
	c[i++] = 0x48; c[i++] = 0x89; c[i++] = 0x01;
	return i;
}

static void pe_build(uint8_t *f, uint64_t vp, uint64_t gt)
{
	uint8_t *nt, *o, *s, *c;
	unsigned k = 0;

	memset(f, 0, F_LEN);
	f[0] = 'M'; f[1] = 'Z'; w32(f + 0x3c, 0x40);
	nt = f + 0x40; nt[0] = 'P'; nt[1] = 'E';
	w16(nt + 4, 0x8664); w16(nt + 6, 2); w16(nt + 20, 0xF0); w16(nt + 22, 0x0022);
	o = nt + 24;
	w16(o, 0x20b); w32(o + 16, PRT); w64(o + 24, PE_BASE); w32(o + 32, 0x1000); w32(o + 36, 0x200);
	w32(o + 56, DAT + SLEN); w32(o + 60, HDR); w16(o + 68, 3); w32(o + 108, 16);
	s = o + 0xF0;
	memcpy(s, ".prot", 5); w32(s + 8, SLEN); w32(s + 12, PRT); w32(s + 16, SLEN); w32(s + 20, HDR); w32(s + 36, 0xE0000020u);
	s += 40;
	memcpy(s, ".data", 5); w32(s + 8, SLEN); w32(s + 12, DAT); w32(s + 16, SLEN); w32(s + 20, HDR + SLEN); w32(s + 36, 0xC0000040u);
	c = f + HDR;
	/* rewrite .data's second page: the run's image is handed over */
	c[k++] = 0x48; c[k++] = 0xBF; w64(c + k, PE_BASE + DAT + 0x1000u); k += 8;
	c[k++] = 0xB9; w32(c + k, 0x1000u); k += 4;
	c[k++] = 0xB0; c[k++] = 0x5A; c[k++] = 0xF3; c[k++] = 0xAA;
	/* bind: a wrapper that never reaches a library, then two kernel32 slots */
	k += store64(c + k, PE_BASE + DAT + 0x100u, PE_BASE + PRT + 0x800u);
	k += store64(c + k, PE_BASE + DAT + 0x108u, vp);
	k += store64(c + k, PE_BASE + DAT + 0x110u, gt);
	c[k++] = 0xC3;                                        /* return: the run ends at its own end */
	f[HDR + 0x800u] = 0xEB; f[HDR + 0x801u] = 0xFE;       /* the wrapper: spin */
}

static int addrs(uint64_t *vp, uint64_t *gt)
{
	static uint8_t f[F_LEN];
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_obj o;
	struct kgenome_budget bud;
	struct kgenome_emu_unp_report rep;
	struct kgenome_emu *e;
	struct kgenome_pe_imptab imp;

	pe_build(f, 0, 0);
	memset(&o, 0, sizeof o);
	memset(&bud, 0, sizeof bud);
	bud.max_insn = 4;
	if (!kgenome_pe_image_parse(kof_buf_make(f, F_LEN), itab_pe(&pi), &o))
		return 0;
	/* the object's one import table, made once by the builder the engine uses and handed over (PIPE-2: the run builds none) */
	kgenome_pe_imptab_build_led(kof_buf_make(f, F_LEN), &pi, &imp, NULL);
	e = kgenome_emu_unp_run_pe(&(const struct kgenome_emu_unp_pe_req){ .file = f, .n = F_LEN, .info = &pi, .imports = &imp, .bud = &bud, .rep = &rep });
	kgenome_pe_imptab_free(&imp);
	if (!e)
		return 0;
	*vp = kgenome_emu_win_addr_of(e, "VirtualProtect");
	*gt = kgenome_emu_win_addr_of(e, "GetTickCount");
	kgenome_emu_free(e);
	return *vp && *gt;
}

static int harvest_ran;
static void mod_harvest(const struct kof_obj_ctx *ctx)
{
	if (harvest_ran++)
		return;
	(void)eh_fold(ctx, kgenome_emu_ask_run(1));
}

static uint32_t root_broken;
static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	(void)bytes; (void)len; (void)user;
	if (!strstr(name, "//"))
		root_broken = res->broken;
	return 0;
}

int main(void);
int main(void)
{
	static uint8_t pe[F_LEN];
	uint64_t vp = 0, gt = 0;
	struct kof_engine eng;
	struct kof_module m[1];
	struct kof_scan_option opt;
	struct kof_scanner *sc;
	FILE *f;

	snprintf(root, sizeof root, "build/kof_thmiat_XXXXXX");
	if (!mkdtemp(root))
		return 1;
	snprintf(obj_path, sizeof obj_path, "%s/obj", root);
	ck(addrs(&vp, &gt), "fixture: VirtualProtect and GetTickCount have stubs");
	pe_build(pe, vp, gt);
	f = fopen(obj_path, "wb");
	if (f) {
		fwrite(pe, 1, sizeof pe, f);
		fclose(f);
	}
	memset(&eng, 0, sizeof eng);
	memset(m, 0, sizeof m);
	memset(&opt, 0, sizeof opt);
	opt.heur_level = 2;
	m[0].fn = mod_harvest;
	eng.unp = m;
	eng.n_unp = 1;
	sc = kof_scan_new(&eng);
	if (sc) {
		kof_scan_walk(sc, obj_path, &opt, on_object, NULL);
		ck(harvest_ran >= 1, "the run was asked for");
		ck(sc->st.emu_budget_denied >= 1u, "the slot the trace could not take is counted (emu_budget_denied)");
		ck(root_broken == KOF_BROKEN_LIMIT, "and the object says Limit");
		kof_scan_free(sc);
	} else {
		ck(0, "scanner made");
	}
	unlink(obj_path);
	rmdir(root);
	printf("thm iat said: %s\n", failures ? "FAILED" : "ok");
	return failures ? 1 : 0;
}
