/*
 * Regression tests for the matching audit, 2026-12-17.
 * Run unit_match_contract --strict to require correct results even for the
 * documented defects. In ordinary runs known_miss.h flags stale annotations.
 * A control or a mismatch outside the named cases always fails.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "known_miss.h"
#include "../../libkofeng/detectors/pattern/kofmatch.h"
#include "../../libkofeng/detectors/pattern/kofpix.h"
#include "../../libkofeng/databases/pack/dbcore.h"

static unsigned failures, checks;
static int strict;

#define CHECK(expr) do { \
	checks++; \
	if (!(expr)) { \
		fprintf(stderr, "FAIL match_contract.c:%d %s\n", __LINE__, #expr); \
		failures++; \
	} \
} while (0)

static __attribute__((unused)) void defect(int correct, const char *id, const char *what)
{
	checks++;
	if (strict) {
		if (!correct)
			fprintf(stderr, "FAIL %s %s\n", id, what);
		failures += !correct;
	} else {
		KM_CHECK(correct, what, id);
	}
}

/* Count the distance to the first hit, including that byte, or the whole
 * span on a miss. Counting the requested length overcharges early hits. */
static uint64_t visited;

static void *counted_memchr(const void *s, int ch, size_t n)
{
	void *p = memchr(s, ch, n);
	visited += p ? (size_t)((const uint8_t *)p - (const uint8_t *)s) + 1u : n;
	return p;
}

#define memchr counted_memchr
#include "../../libkofeng/detectors/pattern/kofmatch_lit.h"
#undef memchr

static void literal_work(void)
{
	uint8_t hay[4096];
	const uint8_t abc[] = "abc";
	uint64_t at;
	unsigned over = 0;

	for (size_t n = 512; n <= sizeof hay; n *= 2u) {
		for (int upper = 0; upper < 2; upper++) {
			memset(hay, upper ? 'A' : 'a', n);
			visited = 0;
			CHECK(!find_lit(hay, n, abc, 3, 1, &at));
			CHECK(visited <= 3u * n);
			hay[n - 4] = upper ? 'a' : 'A';
			visited = 0;
			CHECK(!find_lit(hay, n, abc, 3, 1, &at));
			if (visited > 3u * n)
				over++;
			memcpy(hay + n - 3, "AbC", 3);
			CHECK(find_lit(hay, n, abc, 3, 1, &at) && at == n - 3);
		}
	}
	CHECK(!over);
}

/* Each of the 27 strings has three independently chosen neighbours.
 * For the gap pattern the only possible starts are 0 and 1. For the
 * literal the four bytes occur exactly once, at 2. No matching API is
 * used to derive the expected positions. */
static void windows(struct kof_match_ctx *m, int gap)
{
	_Alignas(8) uint8_t prog[KOF_HEX_MAX_PROG];
	const uint8_t *b = gap ? prog : (const uint8_t *)"ABCD";
	uint8_t kind = gap ? KOF_STR_HEX : KOF_STR_LITERAL;
	uint8_t flags = gap ? 0 : KOF_STR_FULLWORD;
	uint16_t len = gap ? (uint16_t)kof_hex_compile("41 [0-1] 42 43 44 45", prog, sizeof prog, NULL) : 4u;
	unsigned missed = 0, extra = 0, later = 0, total = 0;

	if (!len) {
		CHECK(len);
		return;
	}
	for (unsigned v = 0; v < 27; v++) {
		static const uint8_t sym[] = " AX";
		uint8_t h[7] = { sym[v % 3], sym[v / 3 % 3], 'A', 'B', 'C', 'D', sym[v / 9] };
		int valid[7] = {0};
		uint64_t first = KGENOME_BROKEN, where;

		if (gap) {
			memcpy(h + 2, "BCDE", 4);
			valid[0] = h[0] == 'A';
			valid[1] = h[1] == 'A';
		} else {
			valid[2] = h[1] == ' ' && h[6] == ' ';
		}
		kof_match_begin(m, kof_buf_make(h, sizeof h));
		for (unsigned i = 0; i < 7; i++) {
			int want = 0;

			CHECK(kof_match_at(m, i, b, len, kind, flags) == valid[i]);
			if (valid[i] && first == KGENOME_BROKEN)
				first = i;
			for (unsigned j = i; j < 7; j++) {
				int got = kof_match_starts(m, i, j, b, len, kind, flags);

				want |= valid[j];
				total++;
				if (gap && valid[0] && valid[1] && !i && !j && !got)
					missed++;
				else if (!gap && i == 2 && h[1] != ' ' && h[6] == ' ' && got)
					extra++;
				else {
					if (got != want)
						fprintf(stderr, "variant %u gap %d range [%u,%u] expected %d got %d\n",
						        v, gap, i, j, want, got);
					CHECK(got == want);
				}
			}
		}
		where = kof_match_where(m, 0, 7, b, len, kind, flags);
		if (gap && valid[0] && valid[1] && where == 1)
			later++;
		else
			CHECK(where == first);
		CHECK(kof_match_in(m, 0, 7, b, len, kind, flags) == (first != KGENOME_BROKEN));
		CHECK(!kof_match_starts(m, 2, 1, b, len, kind, flags));
		CHECK(!kof_match_starts(m, 7, UINT64_MAX, b, len, kind, flags));
		CHECK(kof_match_starts(m, 0, UINT64_MAX, b, len, kind, flags) == (first != KGENOME_BROKEN));
	}
	printf("  %s windows %u, missed %u, extra %u, later offset %u\n",
	       gap ? "gap" : "fullword", total, missed, extra, later);
	CHECK(total == 756);
	if (gap) {
		CHECK(!later);
		CHECK(!missed);
	} else {
		CHECK(!extra);
	}
}

/* WHERE IS THE LEAST i WITH AT(i), and STARTS(i, i) is AT(i), for a program
 * whose anchor run can overlap itself after an alternation of unequal lengths:
 * in "X.XYAAAA" the first anchor (4) is reached from 2 by X Y and from 0 by
 * X ????, the next anchor (5) only from 0. hex_search stops at the first anchor
 * that admits a start, so this pins that the earliest start is in its window.
 * Random hays over the pattern's own bytes; the oracle is kof_match_at. */
static void later_anchor(struct kof_match_ctx *m)
{
	_Alignas(8) uint8_t prog[KOF_HEX_MAX_PROG];
	const uint8_t abc[] = "XYA.";
	uint16_t len = (uint16_t)kof_hex_compile("58 (59 | ?? ?? ?? ?? ) 41 41 41", prog, sizeof prog, NULL);
	uint32_t rs = 0x1234567u, wrong = 0, starts = 0, round;
	uint8_t hay[18];

	CHECK(len);
	if (!len)
		return;
	for (round = 0; round < 200000u; round++) {
		uint64_t best = KGENOME_BROKEN, i;

		for (i = 0; i < sizeof hay; i++) {
			rs = rs * 1103515245u + 12345u;
			hay[i] = abc[(rs >> 16) % 4u];
		}
		kof_match_begin(m, kof_buf_make(hay, sizeof hay));
		for (i = sizeof hay; i-- > 0;) {
			int a = kof_match_at(m, i, prog, len, KOF_STR_HEX, 0);

			if (a)
				best = i;
			starts += kof_match_starts(m, i, i, prog, len, KOF_STR_HEX, 0) != a;
		}
		wrong += kof_match_where(m, 0, sizeof hay, prog, len, KOF_STR_HEX, 0) != best;
	}
	printf("  later-anchor rounds 200000, where wrong %u, starts wrong %u\n", wrong, starts);
	CHECK(!wrong);
	CHECK(!starts);
}

static void boundaries(struct kof_match_ctx *m)
{
	_Alignas(8) uint8_t prog[KOF_HEX_MAX_PROG];
	const uint8_t text[] = "xABCD ", lit[] = "ABCD";
	const uint8_t wide[] = { 'A', 0, 'B', 0 };
	const uint8_t left[] = { 'x', 0, 'A', 0, 'B', 0 };
	uint8_t right[] = { 'A', 0, 'B', 0, 'x', 0 };
	uint8_t wf = KOF_STR_FULLWORD | KOF_STR_WIDE;
	uint8_t h[] = " ABCD ";

	for (int rx = 0; rx < 2; rx++) {
		uint16_t n = (uint16_t)(rx ? kof_regex_compile("ABCD", prog, sizeof prog, NULL)
		                          : kof_hex_compile("41 42 43 44", prog, sizeof prog, NULL));
		unsigned bad = 0;

		if (!n) {
			CHECK(n);
			continue;
		}
		kof_match_begin(m, kof_buf_make(text, sizeof text - 1));
		CHECK(!kof_match_at(m, 1, prog, n, KOF_STR_HEX, KOF_STR_FULLWORD));
		CHECK(kof_match_in(m, 1, 4, lit, 4, KOF_STR_LITERAL, KOF_STR_FULLWORD));
		CHECK(kof_match_in(m, 1, 4, prog, n, KOF_STR_HEX, KOF_STR_FULLWORD));
		CHECK(!kof_match_in(m, 1, 3, prog, n, KOF_STR_HEX, 0));
		/* One non-space neighbour at a time isolates each side. */
		for (unsigned side = 0; side <= 5; side += 5) {
			static const uint8_t neighbours[] = " \t\r\n\v\f!._x0";
			for (size_t i = 0; i < sizeof neighbours - 1; i++) {
				int space = i < 6;
				int punct = neighbours[i] == '!' || neighbours[i] == '.';
				int got;

				h[side] = neighbours[i];
				kof_match_begin(m, kof_buf_make(h, sizeof h - 1));
				CHECK(kof_match_at(m, 1, lit, 4, KOF_STR_LITERAL, KOF_STR_TOKEN) == space);
				CHECK(kof_match_at(m, 1, prog, n, KOF_STR_HEX, KOF_STR_FULLWORD) == (space || punct));
				got = kof_match_at(m, 1, prog, n, KOF_STR_HEX, KOF_STR_TOKEN);
				if (punct)
					bad += got != 0;
				else
					CHECK(got == space);
			}
			h[side] = ' ';
		}
		CHECK(!bad);
	}
	kof_match_begin(m, kof_buf_make(left, sizeof left));
	CHECK(!kof_match_at(m, 2, wide, 4, KOF_STR_LITERAL, wf));
	CHECK(!kof_match_starts(m, 2, 2, wide, 4, KOF_STR_LITERAL, wf));
	kof_match_begin(m, kof_buf_make(right, sizeof right));
	CHECK(!kof_match_in(m, 0, 6, wide, 4, KOF_STR_LITERAL, wf));
	CHECK(kof_match_in(m, 0, 4, wide, 4, KOF_STR_LITERAL, wf));
	CHECK(kof_match_in(m, 0, 5, wide, 4, KOF_STR_LITERAL, wf));
	right[5] = '!';
	kof_match_begin(m, kof_buf_make(right, sizeof right));
	CHECK(kof_match_in(m, 0, 5, wide, 4, KOF_STR_LITERAL, wf));
}

/* Only inject during matching. Building the table, opening it and allocating
 * the hit set must all succeed before a negative answer is meaningful. */
static int inject;
static unsigned faults;
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n);

void *__wrap_malloc(size_t n)
{
	if (inject && !faults) {
		faults++;
		return NULL;
	}
	return __real_malloc(n);
}

#define ANCHOR "41 42 43 44 45 46 47 48 49 4A 4B 4C"
static const uint8_t exact[] = "ABCDEFGHIJKL";

static void pix_case(struct kof_match_ctx *m, const char *source, const uint8_t *h,
                     size_t n, uint8_t flags, int expected, int oom)
{
	_Alignas(8) uint8_t prog[KOF_HEX_MAX_PROG];
	struct kofpix_marker mk = { .bytes = prog, .kind = KOF_STR_HEX, .flags = flags,
	                            .regs = KOF_SCAN_STRING };
	struct kofpix_open_req rq = {0};
	struct kofpix_open_res res;
	struct kofpix_build_stat st;
	struct kofpix_ctx c;
	struct kofpix *px;
	struct kofpix_set *set;
	struct kof_range extent = {0, n};
	uint64_t size;
	uint8_t *sec;
	int hit;

	mk.len = (uint16_t)kof_hex_compile(source, prog, sizeof prog, NULL);
	if (!mk.len) {
		fprintf(stderr, "hex compile failed %s\n", kof_hex_error());
		CHECK(mk.len);
		return;
	}
	kof_match_begin(m, kof_buf_make(h, n));
	CHECK(kof_match_at(m, 0, prog, mk.len, mk.kind, flags) == expected);
	CHECK(kof_match_in(m, 0, n, prog, mk.len, mk.kind, flags) == expected);
	sec = kofpix_build(&mk, 1, &size, &st, NULL);
	if (!sec) {
		CHECK(sec);
		return;
	}
	rq.src.fd = -1;
	rq.src.sec_len = size;
	rq.src.mem = sec;
	rq.src.pool_mem = prog;
	rq.src.pool_len = mk.len;
	rq.filter_budget = 1u << 20;
	rq.filter_default = KOFPIX_FILTER_DEFAULT;
	px = kofpix_open(&rq, &res);
	set = px ? kofpix_set_make(&px, 1) : NULL;
	if (!set || !kofpix_ctx_init(&c, set, 1u << 22)) {
		CHECK(0 && "PIX setup failed");
		goto out;
	}
	/* A memory-backed table needs no file read buffers. With no extra
	 * room the initial hit table still has to serve a one-marker scan. */
	CHECK(!kofpix_set_reads_file(set) && !c.slice && !c.pool_buf);
	CHECK(kofpix_set_regions(set) == KOF_SCAN_STRING && kofpix_set_resident(set) > 0);
	CHECK(kofpix_ctx_fixed(set) >= sizeof c && kofpix_ctx_fixed(set) < kofpix_ctx_fixed(NULL));
	CHECK(kofpix_ctx_held(&c) == 0);
	kofpix_ctx_limit(&c, 0);
	CHECK(c.found.cap_max == c.found.cap);
	kofpix_ctx_begin(&c);
	CHECK(kofpix_sweep(set, &c, (uint32_t)__builtin_ctz(KOF_SCAN_STRING), m, &extent, 1) == n);
	CHECK(!kofpix_ctx_held(&c) && !c.n_slice_reads && !c.n_pool_reads);
	CHECK(!c.last && !c.status && !m->n_hex_cut);
	hit = !!(kofpix_found_get(&c, mk.uid) & KOF_SCAN_STRING);
	if (expected)
		CHECK(c.n_verify > 0);
	if (expected && (flags & KOF_STR_ICASE) && n >= sizeof exact - 1 &&
	    memcmp(h, exact, sizeof exact - 1))
		CHECK(hit);
	else
		CHECK(hit == expected);

	if (oom) {
		/* The same descriptor must be found again after recovery. */
		kofpix_ctx_begin(&c);
		faults = 0;
		inject = 1;
		kofpix_sweep(set, &c, (uint32_t)__builtin_ctz(KOF_SCAN_STRING), m, &extent, 1);
		inject = 0;
		CHECK(faults == 1 && c.n_verify > 0);
		CHECK(!(kofpix_found_get(&c, mk.uid) & KOF_SCAN_STRING));
		CHECK(c.last != 0);
		kof_match_begin(m, kof_buf_make(h, n));
		faults = 0;
		inject = 1;
		hit = kof_match_at(m, 0, prog, mk.len, mk.kind, flags);
		inject = 0;
		CHECK(!hit && faults == 1 && m->n_hex_cut == 1);
		kof_match_begin(m, kof_buf_make(h, n));
		kofpix_ctx_begin(&c);
		kofpix_sweep(set, &c, (uint32_t)__builtin_ctz(KOF_SCAN_STRING), m, &extent, 1);
		CHECK(!m->n_hex_cut && !c.last && !c.status);
		CHECK(kofpix_found_get(&c, mk.uid) & KOF_SCAN_STRING);
	}
	kofpix_ctx_begin(&c);
	CHECK(!kofpix_found_get(&c, mk.uid) && !c.n_verify && !c.status);
	kofpix_ctx_free(&c);
out:
	if (set)
		kofpix_set_free(set);
	if (px)
		kofpix_close(px);
	free(sec);
}

static void pix_cases(struct kof_match_ctx *m)
{
	const uint8_t lower[] = "abcdefghijkl", near[] = "abcdefghijkx";
	/* The 257 gap lengths and alternatives of length 1 or 256 give
	 * all lengths 1..512. The next group expands these to 2..514,
	 * forcing the wide walk. Only the longest path reaches the final B. */
	char source[1024] = ANCHOR " [0-256] (41 | ";
	uint8_t data[sizeof exact - 1 + 514 + 1];
	char *p = source + strlen(source);

	pix_case(m, ANCHOR, exact, sizeof exact - 1, KOF_STR_ICASE, 1, 0);
	pix_case(m, ANCHOR, lower, sizeof lower - 1, 0, 0, 0);
	pix_case(m, ANCHOR, lower, sizeof lower - 1, KOF_STR_ICASE, 1, 0);
	pix_case(m, ANCHOR, near, sizeof near - 1, KOF_STR_ICASE, 0, 0);
	for (unsigned i = 0; i < 256; i++, p += 3)
		memcpy(p, "41 ", 3);
	strcpy(p, ") (41 | 41 41) 42");
	memset(data, 'A', sizeof data);
	memcpy(data, exact, sizeof exact - 1);
	data[sizeof data - 1] = 'B';
	pix_case(m, source, data, sizeof data, 0, 1, 1);
	data[sizeof data - 1] = 'C';
	pix_case(m, source, data, sizeof data, 0, 0, 0);
}

/* The same lookup must survive the transition to an active gram filter,
 * a memo hit, and reuse of the same slots on the next object. */
static void lookup_paths(void)
{
	static const uint8_t objects[][16] = { "xxabcdefghijkl", "xx------------", "xxABCDEFGHIJKL" };
	_Alignas(8) uint8_t prog[KOF_HEX_MAX_PROG];
	struct kof_match_ctx m = { .gram_min = 1 };
	const struct kof_range whole = {0, 14}, split[] = {{0, 7}, {7, 7}};
	uint16_t len = (uint16_t)kof_hex_compile(ANCHOR, prog, sizeof prog, NULL);
	uint64_t answered = 0;
	struct kof_match_req req = { .ext = &whole, .next = 1, .slot = KOF_MEMO_NONE,
	                             .answered = &answered };
	const struct kof_match_pat patterns[] = {
		{exact, 12, KOF_STR_LITERAL, 0},
		{exact, 12, KOF_STR_LITERAL, KOF_STR_ICASE},
		{prog, len, KOF_STR_HEX, 0},
		{prog, len, KOF_STR_HEX, KOF_STR_ICASE}
	};

	if (!len || !kof_match_state_init(&m, 4, 4)) {
		CHECK(0 && "lookup setup failed");
		return;
	}
	for (unsigned i = 0; i < 3; i++) {
		kof_match_begin(&m, kof_buf_make(objects[i], whole.len));
		CHECK(!m.gram_use);
		req.ext = &whole;
		req.next = 1;
		req.slot = KOF_MEMO_NONE;
		req.pat = patterns[1];
		/* Two uncached passes pay for the lazy presence set. */
		for (unsigned j = 0; j < 2; j++)
			CHECK(kof_match_lookup(&m, &req) == (i != 1));
		for (unsigned j = 0; j < 4; j++) {
			int want = i == 2 || (i == 0 && (j & 1u));
			uint64_t calls;

			req.slot = j;
			req.pat = patterns[j];
			CHECK(kof_match_memo_get(&m, j) == -1);
			CHECK(kof_match_lookup(&m, &req) == want);
			CHECK(m.gram_use && kof_match_memo_get(&m, j) == want);
			calls = m.n_calls;
			CHECK(kof_match_lookup(&m, &req) == want && m.n_calls == calls);
		}
		/* No match may bridge two contiguous but separate extents. */
		req.slot = KOF_MEMO_NONE;
		req.ext = split;
		req.next = 2;
		CHECK(!kof_match_lookup(&m, &req));
	}
	CHECK(answered > 0);
	kof_match_state_free(&m);
}

int main(int argc, char **argv)
{
	struct kof_match_ctx m = {0};

	strict = argc > 1 && !strcmp(argv[1], "--strict");
	if (!kof_match_state_init(&m, 0, 0))
		return 1;
	literal_work();
	lookup_paths();
	windows(&m, 0);
	windows(&m, 1);
	later_anchor(&m);
	boundaries(&m);
	pix_cases(&m);
	kof_match_state_free(&m);
	printf("match_contract %s: %u checks, %u known misses, %u failures\n",
	       strict ? "strict" : "default", checks, km_known(), failures);
	return failures != 0 || km_failed();
}
