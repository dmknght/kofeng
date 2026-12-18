/*
 * walk_ep_once.c - THE ENTRY PHASE AND THE WALK MAKE ONE GRAPH (defect EPWALK-GRAPH-REBUILD, owner 2026-12-18: "sửa chỉ dựng đồ thị đúng 1 lần duy nhất").
 *
 * The entry phase (diag_walk_ep.c) used to build the CFG of the entry closure with kgenome_cfg_obj_build, keep only the instructions, and free the graph;
 * the walk (diag_wrapper_reach.c) then built it again from the entry. Every block of the entry closure was laid out twice. The walk now continues the
 * phase's descent (kgenome_cfg_obj_open in the phase, kgenome_cfg_obj_finish in the walk) and lays the object out once.
 *
 * Counted at link time with no counter in the lib: every call that lays out a graph (kgenome_cfg_obj_build, and on the fixed tree kgenome_cfg_obj_finish:
 * a weak reference, so the test also links against a lib that has no such function and then counts builds only) and every instruction decode
 * (kgenome_cell_decode). The rows, each on a PE (no main finder, so the walk's decodes are the descent's) and run phase-then-walk against walk-alone:
 *   plain   the phase reads the whole closure: ONE layout for phase plus walk; decodes phase + walk == walk alone; the same blocks; every observer sees
 *           each instruction of the graph once and the same set as walk alone
 *   stop    the phase stops on decisive evidence (a store into .data, E3) at its first instruction: the walk goes on from there (no block stopped, the
 *           same blocks as walk alone), one layout
 *   bound   the phase is cut by its work bound after 3 instructions: the walk goes on from the cut, the same blocks, one layout
 * Why the old tests missed it (CLAUDE.md, tests): (c) walk_ep.c's reuse row checked the decodes (each place decoded once) and the final graph, never how
 * many times the graph was laid out, so a second build from cached instructions passed.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kgenome.h>
#include <phenotype/diag_scan.h>
#include <phenotype/diag_private.h>              /* kgenome_diag_walk_ensure, kgenome_diag_walk_blocks (white box) */
#include <celllysis/cfg.h>
#include <genotype/image/pe_image.h>
#include "../../info_itab.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void w16(uint8_t *p, uint64_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void w32(uint8_t *p, uint64_t v) { w16(p, v); w16(p + 2, v >> 16); }
static void w64(uint8_t *p, uint64_t v) { w32(p, v); w32(p + 4, v >> 32); }

/* ============================================================== the counters, at link time */
static uint64_t n_dec, n_lay;
uint32_t __real_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out);
uint32_t __wrap_kgenome_cell_decode(unsigned arch, int be, const uint8_t *p, uint32_t n, uint64_t va, struct kgenome_cell_insn *out)
{
	n_dec++;
	return __real_kgenome_cell_decode(arch, be, p, n, va, out);
}
enum kgenome_status __real_kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out);
enum kgenome_status __wrap_kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out);
enum kgenome_status __wrap_kgenome_cfg_obj_build(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *out)
{
	n_lay++;
	return __real_kgenome_cfg_obj_build(req, out);
}
/* (weak: a lib without the two-step descent links, nothing calls the wrapper there) */
extern enum kgenome_status __real_kgenome_cfg_obj_finish(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g) __attribute__((weak));
enum kgenome_status __wrap_kgenome_cfg_obj_finish(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g);
enum kgenome_status __wrap_kgenome_cfg_obj_finish(const struct kgenome_cfg_obj_req *req, struct kgenome_cfg_obj *g)
{
	n_lay++;
	return __real_kgenome_cfg_obj_finish(req, g);
}

/* ============================================================== an observer: how many times each place of .text was handed over */
#define TXT 0x1000u
struct seen {
	uint8_t n[TXT];
	uint32_t outside;
};

static void obs(void *user, const struct kgenome_cell_insn *in, int path_start)
{
	struct seen *s = user;

	(void)path_start;
	if (in->at >= 0x400u && in->at < 0x400u + TXT)
		s->n[in->at - 0x400u]++;
	else
		s->outside++;
}

/* ============================================================== PE: .text RVA 0x1000 (raw 0x400), .data RVA 0x2000 (raw 0x1400) RW, no import */
#define PSZ   0x2400u
#define PBASE 0x140000000ull

static void build_pe(uint8_t *f, const uint8_t *code, uint32_t n)
{
	const uint32_t opt = 0x80u + 24u, sec = opt + 240u;
	uint8_t *s;

	memset(f, 0, PSZ);
	f[0] = 'M'; f[1] = 'Z';
	w32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	w16(f + 0x84, 0x8664);
	w16(f + 0x86, 2);
	w16(f + 0x94, 240);
	w16(f + 0x96, 0x0022);
	w16(f + opt, 0x20b);
	w32(f + opt + 16, 0x1000);
	w64(f + opt + 24, PBASE);
	w32(f + opt + 32, 0x1000);
	w32(f + opt + 36, 0x200);
	w32(f + opt + 56, 0x3000);
	w32(f + opt + 60, 0x400);
	w16(f + opt + 68, 2);
	w32(f + opt + 108, 16);
	s = f + sec;
	memcpy(s, ".text", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x1000); w32(s + 16, 0x1000); w32(s + 20, 0x400); w32(s + 36, 0x60000020u);
	s += 40;
	memcpy(s, ".data", 5);
	w32(s + 8, 0x1000); w32(s + 12, 0x2000); w32(s + 16, 0x1000); w32(s + 20, 0x1400); w32(s + 36, 0xc0000040u);
	memset(f + 0x400, 0xcc, TXT);
	memcpy(f + 0x400, code, n);
}

struct shape {
	uint32_t n_b;
	uint64_t n_insn;
	uint64_t b[64][3];
	uint32_t stopped;
};

static void shape_of(const struct kgenome_cfg_obj *g, struct shape *s)
{
	uint32_t k;

	memset(s, 0, sizeof *s);
	if (!g)
		return;
	s->n_b = g->n_b;
	s->n_insn = g->n_insn;
	for (k = 0; k < g->n_b; k++) {
		if (k < 64u) {
			s->b[k][0] = g->b[k].off;
			s->b[k][1] = g->b[k].len;
			s->b[k][2] = g->b[k].n_insn;
		}
		s->stopped += g->b[k].stop == KGENOME_CFG_OBJ_W_STOPPED;
	}
}

static int shape_eq(const struct shape *a, const struct shape *b)
{
	uint32_t k;

	if (a->n_b != b->n_b || a->n_insn != b->n_insn || a->n_b > 64u)
		return 0;
	for (k = 0; k < a->n_b; k++)
		if (memcmp(a->b[k], b->b[k], sizeof a->b[k]))
			return 0;
	return 1;
}

/* one row: walk alone, then phase (bound `max_insn`, 0 = its own) then walk; `want_stop` the phase must stop on its evidence, `want_cut` be cut */
static void row(const char *name, const uint8_t *code, uint32_t n, uint64_t max_insn, int want_stop, int want_cut)
{
	static uint8_t f[PSZ];
	static struct kgenome_pe_info p;
	static struct seen s_alone, s_once;
	static struct shape g_alone, g_once;
	struct kgenome_obj ob;
	struct kgenome_diag_walk *wk;
	struct kgenome_diag_walk_ep_res r;
	uint64_t d_alone, d_once, l_alone, l_once;
	uint32_t i, twice = 0, differ = 0;

	build_pe(f, code, n);
	memset(&p, 0, sizeof p);
	memset(&ob, 0, sizeof ob);
	CK(kgenome_pe_image_parse(kof_buf_make(f, PSZ), itab_pe(&p), &ob));
	/* the walk alone */
	memset(&s_alone, 0, sizeof s_alone);
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ .fn = obs, .user = &s_alone }) == 1);
	n_dec = n_lay = 0;
	CK(kgenome_diag_walk_ensure(wk, &ob, f, PSZ, 0));
	d_alone = n_dec;
	l_alone = n_lay;
	shape_of(kgenome_diag_walk_blocks(wk), &g_alone);
	kgenome_diag_walk_free(wk);
	/* the phase, then the walk */
	memset(&s_once, 0, sizeof s_once);
	wk = kgenome_diag_walk_new();
	CK(kgenome_diag_walk_observe(wk, &(const struct kgenome_diag_walk_obs){ .fn = obs, .user = &s_once }) == 1);
	n_dec = n_lay = 0;
	CK(kgenome_diag_walk_ep(&(const struct kgenome_diag_walk_ep_req){ .wk = wk, .obj = &ob, .base = f, .size = PSZ, .max_insn = max_insn }, &r) == 1);
	CK(!want_stop || r.stopped);
	CK(!want_cut || r.status == KGENOME_OVER_BUDGET);
	CK(kgenome_diag_walk_ensure(wk, &ob, f, PSZ, 0));
	d_once = n_dec;
	l_once = n_lay;
	shape_of(kgenome_diag_walk_blocks(wk), &g_once);
	CK(kgenome_diag_walk_runs(wk) == 1u);
	kgenome_diag_walk_free(wk);
	for (i = 0; i < TXT; i++) {
		twice += s_once.n[i] > 1u;
		differ += (s_once.n[i] != 0) != (s_alone.n[i] != 0);
	}
	printf("  %-6s layouts alone %llu, phase+walk %llu; decodes alone %llu, phase+walk %llu (phase read %llu); blocks %u/%u; observer twice %u differ %u\n",
	       name, (unsigned long long)l_alone, (unsigned long long)l_once, (unsigned long long)d_alone, (unsigned long long)d_once,
	       (unsigned long long)r.n_insn, g_alone.n_b, g_once.n_b, twice, differ);
	CK(l_alone == 1u);
	CK(l_once == 1u);                       /* the defect: 2 (the phase's build, then the walk's) */
	CK(d_once == d_alone);
	CK(g_alone.n_b > 0u && shape_eq(&g_alone, &g_once) && !g_once.stopped);
	CK(!twice && !differ && !s_once.outside && !s_alone.outside);
}

int main(void)
{
	/* call f; mov ecx, 3; L: dec ecx; jnz L; ret;  f (at +0x40): nop x4; ret */
	static uint8_t plain[0x48];
	/* mov byte [rip -> .data], 1 (E3); call f; L: dec ecx; jnz L; ret;  f (at +0x40): nop; ret */
	static uint8_t stop[0x48];

	memset(plain, 0xcc, sizeof plain);
	memcpy(plain, "\xe8\x3b\0\0\0\xb9\3\0\0\0\xff\xc9\x75\xfc\xc3", 15);
	memcpy(plain + 0x40, "\x90\x90\x90\x90\xc3", 5);
	memset(stop, 0xcc, sizeof stop);
	memcpy(stop, "\xc6\x05\0\0\0\0\x01\xe8\x34\0\0\0\xff\xc9\x75\xfc\xc3", 17);
	w32(stop + 2, 0x2010u - (0x1000u + 7u));
	memcpy(stop + 0x40, "\x90\xc3", 2);
	printf("walk_ep_once: the entry phase and the walk lay the graph out once\n");
	row("plain", plain, sizeof plain, 0, 0, 0);
	row("stop", stop, sizeof stop, 0, 1, 0);
	row("bound", plain, sizeof plain, 3, 0, 1);
	if (failures) {
		printf("walk_ep_once: %d FAILED\n", failures);
		return 1;
	}
	printf("walk_ep_once: ok\n");
	return 0;
}
