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
 * S5-2: kofexaminer re-parses a normalised view's bytes as a file and prints that parse's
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
	/* KNOWN DEFECT S5-1 (2026-11-30, M): pinned here. A form diagnose that ran adds to `ran` and not to
	 * `considered`, so ran + skipped exceeds considered by the forms asked. Fixed: ran + skipped == considered. */
	CK(st->ran + skipped > st->considered);
}

/* An ELF64 whose zero run and UTF-16 text sit BEFORE its section table: the view collapses
 * both, so the table's bytes move and the header's e_shoff no longer points at them. */
static uint64_t mk_view_elf(uint8_t *b, uint64_t cap)
{
	static const char shs[] = "\0.text\0.shstrtab\0";
	static const char txt[] = "THIS_IS_A_WIDE_STRING_OF_TEXT_32";
	uint64_t len, so, sh, i;

	for (i = 0; i < 64u; i += 8u)
		memcpy(code + i, "\x55\x48\x89\xe5\x31\xc0\x5d\xc3", 8);
	len = cf_elf64(b, cap, code, 64u);
	put32(b, 68, 5);                                /* R-X */
	len += 4096u;                                   /* zeros */
	for (i = 0; i + 1u < sizeof txt; i++)
		b[len + 2u * i] = (uint8_t)txt[i];
	len += 2u * (sizeof txt - 1u);
	so = (len + 7u) & ~7ull;
	memcpy(b + so, shs, sizeof shs);
	sh = (so + sizeof shs + 7u) & ~7ull;
	memset(b + sh, 0, 3u * 64u);
	put32(b + sh + 64, 0, 1); put32(b + sh + 64, 4, 1); put64(b + sh + 64, 8, 6);
	put64(b + sh + 64, 16, 0x400078u); put64(b + sh + 64, 24, 0x78u); put64(b + sh + 64, 32, 64u);
	put64(b + sh + 64, 48, 1);
	put32(b + sh + 128, 0, 7); put32(b + sh + 128, 4, 3); put64(b + sh + 128, 24, so);
	put64(b + sh + 128, 32, sizeof shs); put64(b + sh + 128, 48, 1);
	put64(b, 40, sh);
	put16(b, 58, 64);
	put16(b, 60, 3);
	put16(b, 62, 2);
	return sh + 3u * 64u;
}

static void t_s5_2_examiner_view(void)
{
	char dir[] = "build/kof_s5find_XXXXXX", path[128], cmd[512];
	const char *view;
	char *out = NULL;
	uint64_t len;
	size_t cap = 1u << 16, n = 0, r;
	FILE *f, *p;

	if (!mkdtemp(dir)) {
		CK(0);
		return;
	}
	snprintf(path, sizeof path, "%s/view.elf", dir);
	len = mk_view_elf(img, sizeof img);
	f = fopen(path, "wb");
	CK(f != NULL);
	if (!f)
		goto done;
	CK(fwrite(img, 1, (size_t)len, f) == (size_t)len);
	fclose(f);
	snprintf(cmd, sizeof cmd, "ulimit -v 4194304; timeout -s KILL 120 build/release/bin/kofexaminer --no-color "
		 "--blocks --db build/release/databases %s 2>/dev/null", path);
	p = popen(cmd, "r");
	CK(p != NULL);
	out = malloc(cap);
	if (!p || !out)
		goto done;
	while ((r = fread(out + n, 1, cap - n - 1u, p)) > 0) {
		n += r;
		if (n + 1u >= cap) {            /* the rows asserted are near the top: keep the first 64 KiB, drain the rest */
			while (fread(cmd, 1, sizeof cmd, p) > 0)
				;
			break;
		}
	}
	out[n] = 0;
	pclose(p);
	view = strstr(out, "//0:norm\n");
	CK(strstr(out, "sections  3 of 3 declared") != NULL);   /* the parent's own table */
	CK(view != NULL);                                       /* a view was made        */
	/* KNOWN DEFECT S5-2 (2026-11-30, M): pinned here. The view's rows are the tool's own parse of the moved
	 * bytes: its section table is not found. Fixed: the view prints the parent's table (3 of 3) or none. */
	CK(view && strstr(view, "sections  0 of 3 declared") != NULL);
done:
	free(out);
	unlink(path);
	rmdir(dir);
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
	/* KNOWN DEFECT S5-4 (2026-11-30, M): pinned here. One line of quoted hex literals, ONE layer, spends the whole 8x
	 * work budget in round two and reports a limit. Fixed: under 2x walked, limit 0. */
	CK((res.limit & KOF_EXE_DEC_WORK) != 0 && res.scanned > 4u * n);
	free(p);
}

int main(int argc, char **argv)
{
	/* The release database, as tool_agree.c reads it: the forms that trip the counters are its diagnoses. */
	CK(e2e_open(argc > 1 ? argv[1] : "build/release/databases"));
	t_s5_1_counters();
	t_s5_2_examiner_view();
	t_s5_3_norm_marks();
	t_s5_4_decode_tails();
	printf("s5 scan findings: %s\n", fails ? "FAILED" : "ok");
	return fails != 0;
}
