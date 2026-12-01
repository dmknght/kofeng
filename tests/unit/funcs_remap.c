/*
 * funcs_remap - the functions of a normalised view, found again from its parent's.
 *
 * A view is the parent with padding collapsed and the library taken out, so its
 * functions are the parent's bytes at new offsets. What this pins: a function
 * that survives is found at its new offset with its symbol fields intact; one the
 * library owned (cut out) and one whose body the collapse rewrote are absent; the
 * order is kept; and nothing is read past either buffer.
 *
 * THROUGH THE BOUNDARY TABLE (2026-11-30, kgenome_funcs_remap_offmap, the engine's path for a view in the parent's byte order): the same view,
 * the functions' ends asked of the collapse: A, B and C are kept - C with the run it holds shortened - and the library's is not. And the tier-1
 * shape: 4000 small functions, each with an immediate whose zero bytes the collapse shortens (`mov eax, 1` is b8 01 00 00 00): every one is kept at
 * its two answers. RED before (the engine searched for the bytes, kgenome_funcs_remap): none of them is found and the windows of the search grow
 * until its work bound fires (OVER_BUDGET) - corp300 171_120.bin, a PE DLL whose tier-1 table has 4969 units, came back "Limit reached". Why the
 * old rows missed it: (b) four large functions, none of which the collapse touched but C, which the row pinned as dropped (c: the limit as answer).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/analyzers/parsers/binaries/funcs.h"
#include <genotype/image/offmap.h>

static int failures;

static void check(int cond, const char *what)
{
	if (!cond) {
		printf("  FAIL %s\n", what);
		failures++;
	}
}

static void fill(uint8_t *p, size_t n, uint8_t seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (uint8_t)(seed + i * 7u + (i >> 3));
}

int main(void)
{
	/* parent: A(0..64) pad(16 zeros) LIB(80..144) B(144..208) C(208..272) */
	uint8_t par[272], view[256];
	struct kgenome_func f[4];
	struct kgenome_func_set pf, out;
	size_t at = 0;

	memset(par, 0, sizeof par);
	fill(par, 64, 1);
	fill(par + 80, 64, 50);
	fill(par + 144, 64, 100);
	fill(par + 208, 64, 150);
	/* the view: A, the pad collapsed to 2 bytes, the library cut, B, then C
	 * with a zero run inside it shortened (so C is not byte-identical) */
	memset(view, 0, sizeof view);
	memcpy(view + at, par, 64); at += 64;
	at += 2;
	memcpy(view + at, par + 144, 64); at += 64;
	memcpy(view + at, par + 208, 30); at += 30;
	at += 2;
	memcpy(view + at, par + 208 + 30, 10); at += 10;     /* the run shrank */

	memset(f, 0, sizeof f);
	f[0].off = 0;   f[0].len = 64; f[0].value = 0x1000; f[0].shndx = 1;
	f[1].off = 80;  f[1].len = 64; f[1].value = 0x1050;      /* the library's */
	f[2].off = 144; f[2].len = 64; f[2].value = 0x1090;
	f[3].off = 208; f[3].len = 64; f[3].value = 0x10d0;
	pf.v = f; pf.n = 4; pf.status = KGENOME_OK;

	kgenome_funcs_remap(par, sizeof par, &pf, view, at, &out);
	check(out.n == 2, "A and B survive; the library's and the rewritten C do not");
	if (out.n == 2) {
		check(out.v[0].off == 0 && out.v[0].len == 64, "A stays at 0");
		check(out.v[0].value == 0x1000 && out.v[0].shndx == 1,
		      "A keeps its symbol fields");
		check(out.v[1].off == 66 && out.v[1].len == 64,
		      "B moves to 66, after A and the collapsed pad");
		check(out.v[1].value == 0x1090, "B keeps its value");
		check(memcmp(view + out.v[1].off, par + 144, 64) == 0,
		      "B's bytes are where it says");
	}
	kgenome_funcs_free(&out);

	/* nothing to map, and a hostile function extent, are both empty answers */
	pf.n = 0;
	kgenome_funcs_remap(par, sizeof par, &pf, view, at, &out);
	check(out.n == 0 && !out.v, "no functions in, none out");
	f[0].off = 1000; f[0].len = 64; pf.n = 1;
	kgenome_funcs_remap(par, sizeof par, &pf, view, at, &out);
	check(out.n == 0, "an extent past the parent is skipped, not read");
	kgenome_funcs_remap(NULL, 0, &pf, view, at, &out);
	check(out.n == 0, "no parent, no functions");

	/* the same view through its boundary table: marks at A, LIB, B, C's ends; C's inner run of 4 zeros (at 208+30..) became 2 */
	{
		const uint64_t mk[] = { 0, 64, 80, 144, 208, 272 }, to[] = { 0, 64, 66, 66, 130, 172 };
		const struct kgenome_offmap m = { .from = mk, .to = to, .n = 6, .from_end = sizeof par, .to_end = at };

		f[0].off = 0; f[0].len = 64;
		memset(&pf, 0, sizeof pf);
		pf.v = f; pf.n = 4; pf.status = KGENOME_OK;
		kgenome_funcs_remap_offmap(&pf, &m, &out);
		check(out.n == 3 && out.status == KGENOME_OK, "offmap: A, B and C (shortened) are kept, the library's is not");
		if (out.n == 3) {
			check(out.v[0].off == 0 && out.v[0].len == 64 && out.v[0].value == 0x1000, "offmap: A at 0 with its fields");
			check(out.v[1].off == 66 && out.v[1].len == 64 && out.v[1].value == 0x1090, "offmap: B at 66");
			check(out.v[2].off == 130 && out.v[2].len == 42, "offmap: C at 130, two bytes shorter");
		}
		kgenome_funcs_free(&out);
	}
	/* the tier-1 shape: N functions of 8 bytes `b8 01 00 00 00 90 90 c3`, each followed by 8 zero bytes; the view collapses every zero run of
	 * three or more to two */
	{
		enum { N = 4000, FL = 8, GAP = 8 };
		uint8_t *pp = calloc((size_t)N * (FL + GAP), 1), *vv = calloc((size_t)N * (FL + GAP), 1);
		struct kgenome_func *ff = calloc(N, sizeof *ff);
		uint64_t *mk = calloc(2u * N, sizeof *mk), *to = calloc(2u * N, sizeof *to), vn = 0;
		struct kgenome_func_set ps;
		uint32_t i;
		int ok = 1;

		for (i = 0; pp && vv && ff && mk && to && i < N; i++) {
			const uint64_t o = (uint64_t)i * (FL + GAP);

			memcpy(pp + o, "\xb8\x01\x00\x00\x00\x90\x90\xc3", FL);
			ff[i].off = o;
			ff[i].len = FL;
			mk[2u * i] = o;
			to[2u * i] = vn;
			memcpy(vv + vn, "\xb8\x01\x00\x00\x90\x90\xc3", FL - 1u);   /* the immediate's three zeros became two */
			vn += FL - 1u;
			mk[2u * i + 1u] = o + FL;
			to[2u * i + 1u] = vn;
			vn += 2u;                                                      /* the gap's eight zeros became two */
		}
		if (pp && vv && ff && mk && to) {
			const struct kgenome_offmap m = { .from = mk, .to = to, .n = 2u * N, .from_end = (uint64_t)N * (FL + GAP), .to_end = vn };

			memset(&ps, 0, sizeof ps);
			ps.v = ff;
			ps.n = N;
			kgenome_funcs_remap_offmap(&ps, &m, &out);
			check(out.n == N && out.status == KGENOME_OK, "offmap: every one of 4000 small functions is kept");
			for (i = 0; out.n == N && i < N; i++)
				ok &= out.v[i].off == (uint64_t)i * (FL - 1u + 2u) && out.v[i].len == FL - 1u;
			check(ok, "offmap: each at its two answers");
			kgenome_funcs_free(&out);
			/* the byte search the engine used before: none is found (the bytes changed) and the search's work bound fires */
			kgenome_funcs_remap(pp, (uint64_t)N * (FL + GAP), &ps, vv, vn, &out);
			check(out.n < N, "the byte search loses functions whose immediate the collapse shortened (why the engine stopped using it)");
			kgenome_funcs_free(&out);
		}
		free(pp); free(vv); free(ff); free(mk); free(to);
	}

	if (failures) {
		printf("funcs_remap: %d failure(s)\n", failures);
		return 1;
	}
	printf("funcs_remap: survive/cut/rewritten, offsets, fields, bounds - ok\n");
	return 0;
}
