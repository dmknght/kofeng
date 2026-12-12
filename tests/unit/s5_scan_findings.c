/*
 * s5_scan_findings - rows that pin what the S5 corpus scan (AUTORUN_t1, 2026-11-30) found
 * in the engine, each built from bytes (no sample is embedded). A row asserts the CURRENT
 * behaviour and names the id of its defect comment; the patch that fixes the sink flips the row.
 *
 * S5-1: the filtering counters. kofscanner --stats prints "NOTE: ran + skipped is N, not M"
 * on every object a detection form was asked for (measured: /usr/bin/ls, 8 vs 0), because
 * oc_diag_forms counts `ran` with no `considered`. The old test (api_engine_scan.c) checks
 * only considered >= ran, which the defect breaks the other way and nothing ran there
 * (class (c): the result was checked loosely, never the identity the scanner relies on).
 *
 * S5-2 (retired 2026-12-10 with the whole-object view): kofexaminer re-parses a normalised view's bytes as a file and prints that parse's
 * segments and sections. The view moved bytes and is never parsed by the engine (it carries
 * the parent's description through the offmap), so the tool shows a table the engine does
 * not have: "sections 0 of 3 declared" here, garbage section rows on an ARM Mirai sample of
 * the corpus. Missed because no test ran the examiner on an object that makes a view.
 *
 * S5-3: kof_exe_norm_masked's kept-run copy measures the WHOLE run of 0xff keep-map bytes
 * and only then clips it to the next boundary mark, so a kept stretch holding many marks is
 * walked once per mark: quadratic. Corpus: a 24 MB PE64 spent 11.3 s (release) in the
 * normalise stage, every gdb sample on that loop. Missed because the tests of the collapse
 * (normalize_exe.c, norm_fuzz.c) check the bytes it makes, never its cost with many marks
 * inside one kept region (class (b): no boundary input of that shape).
 *
 * S5-4: the decode's second round walks, for every write of the hex pass, the token after it
 * up to the next space/tab/newline/NUL (kof_exe_dec_note_run) without merging overlapping
 * stretches, so N writes on one long line walk N tails of the rest of the line. A 52 KB VBS
 * of Bazaar.2026.08 (HEUR-Trojan.Script.Generic-53ae8086...) spends the 8x work budget in round
 * two (696 notes, 3.75 MB of stretches noted) and the object is "Limit reached". Missed: the
 * decode tests layer payloads on short lines (class (b): no long line with many writes).
 */

#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
#include "caps_fix.h"
#include "caps_e2e.h"
#include "../../libkofeng/kofeng.h"
#include "../../libkofeng/analyzers/normalize/executables.h"
#include <time.h>

static uint8_t img[1u << 20];
static uint8_t code[4096];

static void t_s5_1_counters(void)
{
	struct e2e r;
	const struct kof_stats *st;
	uint64_t len, skipped;

	/* 4 KiB of x86-64 code (push/mov/call/ret repeated): an ELF that the release database's similarity forms
	 * (the botnet_mirai_flood_* diagnoses, KOF_TARGET_FORMAT ELF) are asked about. */
	for (len = 0; len + 8 <= 4096; len += 8)
		memcpy(code + len, "\x55\x48\x89\xe5\xe8\x00\x00\xc3", 8);
	len = cf_elf64(img, sizeof img, code, 4096);
	CK(e2e_scan(img, len, &r));
	st = kscan_stats(e2e_sc);
	CK(st != NULL);
	if (!st)
		return;
	skipped = st->by_target + st->by_size + st->by_arch + st->by_subtype + st->by_region;
	printf("s5-1: considered %llu ran %llu skipped %llu\n", (unsigned long long)st->considered,
	       (unsigned long long)st->ran, (unsigned long long)skipped);
	/* S5-1 (fixed 2026-12-01): a form diagnose that ran adds to `ran` AND to `considered` (objctx_diag_form.c oc_diag_forms),
	 * so the identity the scanner's --stats checks holds. */
	CK(st->ran + skipped == st->considered);
	CK(st->ran > 0);
}

static double cpu_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* One collapse of `n` kept bytes with `n_mark` boundaries; returns the CPU seconds of `reps` runs. */
static double norm_cost(const uint8_t *in, uint64_t n, const uint8_t *keep, const uint64_t *mk, uint32_t n_mark,
			uint8_t *out, uint64_t *mk_out, unsigned reps)
{
	struct kof_exe_norm_req rq;
	struct kof_exe_norm_res res;
	double t0 = cpu_now();
	unsigned k;

	for (k = 0; k < reps; k++) {
		memset(&rq, 0, sizeof rq);
		memset(&res, 0, sizeof res);
		rq.in = in; rq.n = n; rq.keep = keep;
		rq.ops = KOF_EXE_NORM_NULLRUN | KOF_EXE_NORM_UNWIDE;
		rq.mark = n_mark ? mk : NULL; rq.n_mark = n_mark;
		res.out = out; res.cap = n; res.mark_out = n_mark ? mk_out : NULL;
		(void)kof_exe_norm_masked(&rq, &res);
	}
	return cpu_now() - t0;
}

static void t_s5_3_norm_marks(void)
{
	enum { N = 1u << 20, STEP = 256u, NM = N / STEP };
	uint8_t *in = malloc(N), *keep = malloc(N / 8u), *out = malloc(N);
	uint64_t *mk = malloc(NM * sizeof *mk), *mo = malloc(NM * sizeof *mo);
	double plain, marked;
	uint32_t i;

	CK(in && keep && out && mk && mo);
	if (!in || !keep || !out || !mk || !mo)
		goto done;
	memset(in, 0x90, N);                 /* CODE: non-zero, kept whole */
	memset(keep, 0xff, N / 8u);
	for (i = 0; i < NM; i++)
		mk[i] = (uint64_t)i * STEP + 8u;  /* a boundary every 256 bytes (functions, relocs) */
	plain = norm_cost(in, N, keep, mk, 0, out, mo, 4);
	marked = norm_cost(in, N, keep, mk, NM, out, mo, 4);
	CK(memcmp(in, out, N) == 0);          /* a kept stretch is copied unchanged */
	CK(mo[NM - 1u] == mk[NM - 1u]);        /* and every mark lands where it was */
	printf("s5-3: %u kept bytes, %u marks: %.4f s, no marks: %.4f s (x%.0f)\n", (unsigned)N, (unsigned)NM, marked,
	       plain, plain > 0 ? marked / plain : 0.0);
	/* S5-3 (fixed 2026-12-01): the run is measured to next_mark only, so 4096 marks cost about the copy (it was x600-880: each mark re-measured the
	 * rest of the kept run). A generous bound: a time, on a shared machine. */
	CK(marked < 8.0 * plain + 0.005);
done:
	free(in); free(keep); free(out); free(mk); free(mo);
}

static void t_s5_4_decode_tails(void)
{
	/* The sample's shape once the script view has squeezed its blanks: Array("48656c6c","6f20776f",...) - 400 quoted
	 * 8-digit hex literals (four text bytes each) on ONE line, no space, tab, newline or NUL until its end. */
	static const char *const lit[4] = { "48656c6c", "6f20776f", "726c6421", "21212121" };   /* "Hello world!!!!!" */
	enum { RUNS = 400 };
	uint64_t n = 0, i;
	uint8_t *p = malloc(RUNS * 11u + 32u);
	struct kof_exe_decode_res res;
	int changed;

	CK(p != NULL);
	if (!p)
		return;
	memcpy(p, "a=Array(", 8); n = 8;
	for (i = 0; i < RUNS; i++) {
		if (i)
			p[n++] = ',';
		p[n++] = '"';
		memcpy(p + n, lit[i & 3u], 8);
		n += 8;
		p[n++] = '"';
	}
	p[n++] = ')';
	p[n++] = '\n';
	memset(&res, 0, sizeof res);
	changed = kof_exe_decode_ex(p, n, &res);
	printf("s5-4: %llu bytes, changed %d, rounds %u, walked %llu (%.1fx), limit 0x%x, dropped %llu\n", (unsigned long long)n,
	       changed, res.rounds, (unsigned long long)res.scanned, (double)res.scanned / (double)n, res.limit,
	       (unsigned long long)res.dropped);
	CK(changed);
	/* S5-4 (fixed 2026-12-01): a stretch that meets the last one extends it (executables.c kof_exe_dec_note), so round two walks the
	 * line once: under 2x walked, no limit. */
	CK((res.limit & KOF_EXE_DEC_WORK) == 0 && res.scanned < 2u * n);
	CK(res.dropped == 0);
	free(p);
}

int main(int argc, char **argv)
{
	/* The release database, as tool_agree.c reads it: the forms that trip the counters are its diagnoses. */
	CK(e2e_open(argc > 1 ? argv[1] : "build/release/databases"));
	t_s5_1_counters();
	t_s5_3_norm_marks();
	t_s5_4_decode_tails();
	printf("s5 scan findings: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
