/*
 * genome / regions - kgenome_regions (celllysis/regions.h) against a byte-per-byte oracle.
 *
 * The oracle is one state per byte, raised by max(). After EVERY declaration the map must answer the same as the array for every byte (state, and the length
 * of the run that holds it), must hold the canonical form (kgenome_regions_check) and the counts of the answer (raised, same, higher, first_higher, analysed,
 * clipped) must equal the array's. Chunks of 4, 6 and 8 boundaries force every split and every emptied chunk. The join is checked as a law: the same
 * declarations in another order give the same map. A failing allocator or a small ledger is injected: the refused call leaves the map byte for byte what it was.
 * Hostile offsets and lengths (UINT64_MAX, off + len wrapping) are clipped, never read.
 *
 * usage: regions
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <kgenome.h>

static int fails;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define N 300u

static uint64_t rng = 0x243F6A8885A308D3ull;

static uint32_t rnd(uint32_t m)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (uint32_t)((rng >> 11) % m);
}

struct alloc {
	int fail_after;         /* -1: never; else the number of allocations still granted */
	long live;
};

static void *a_alloc(void *u, size_t n)
{
	struct alloc *a = u;

	if (a->fail_after == 0)
		return NULL;
	if (a->fail_after > 0)
		a->fail_after--;
	a->live++;
	return malloc(n);
}

static void a_release(void *u, void *p, size_t n)
{
	struct alloc *a = u;

	(void)n;
	a->live--;
	free(p);
}

/* the map says what the array says: every byte's state, and how long its run lasts */
static int same_as(const struct kgenome_regions *r, const uint8_t *o, uint64_t size)
{
	uint64_t i;

	if (!kgenome_regions_check(r))
		return 0;
	for (i = 0; i < size; i++) {
		uint64_t run = 0, j = i + 1u;
		const enum kgenome_reg_state s = kgenome_regions_state(r, i, &run);

		while (j < size && o[j] == o[i])
			j++;
		if ((unsigned)s != o[i] || run != j - i)
			return 0;
	}
	return 1;
}

/* the oracle's declaration: the counts the answer must carry */
static void o_declare(uint8_t *o, uint64_t off, uint64_t len, unsigned st, uint64_t size, struct kgenome_regions_res *w)
{
	uint64_t i, e = off + len < off ? UINT64_MAX : off + len;

	memset(w, 0, sizeof *w);
	if (!len || st == 0)
		return;
	if (off >= size) {
		w->clipped = len;
		return;
	}
	if (e > size) {
		w->clipped = e - size;
		e = size;
	}
	for (i = off; i < e; i++) {
		if (o[i] < st) {
			w->raised++;
			if (KGENOME_REG_IS_LIB(st) && o[i] != 0)
				w->analysed++;
			o[i] = (uint8_t)st;
		} else if (o[i] == st) {
			w->same++;
		} else {
			if (!w->higher)
				w->first_higher = i;
			w->higher++;
		}
	}
}

static int res_eq(const struct kgenome_regions_res *a, const struct kgenome_regions_res *b)
{
	return a->raised == b->raised && a->same == b->same && a->higher == b->higher && (!a->higher || a->first_higher == b->first_higher) &&
	       a->analysed == b->analysed && a->clipped == b->clipped;
}

static void random_run(uint32_t chunk, uint64_t size, int ops)
{
	struct alloc al = { -1, 0 };
	struct kgenome_cfg_mem mem = { a_alloc, a_release, &al, NULL };
	struct kgenome_regions_cfg cfg = { size, chunk, &mem, NULL };
	struct kgenome_regions r;
	uint8_t o[N];
	int i;

	memset(o, 0, sizeof o);
	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	CK(same_as(&r, o, size));
	for (i = 0; i < ops; i++) {
		const uint64_t off = rnd((uint32_t)size + 8u);          /* sometimes outside the object */
		const uint64_t len = rnd(4) == 0 ? rnd(200) : rnd(12);
		const unsigned st = rnd(7);
		struct kgenome_regions_res res, want;
		enum kgenome_status s;
		const uint64_t inside = off >= size ? 0 : (off + len > size ? size - off : len);

		s = kgenome_regions_declare(&r, off, len, (enum kgenome_reg_state)st, &res);
		o_declare(o, off, len, st, size, &want);
		CK(res_eq(&res, &want));
		CK(s == (st && len && len != inside ? KGENOME_TRUNCATED : KGENOME_OK));
		if (!same_as(&r, o, size)) {
			printf("  FAIL map differs from the oracle: chunk %u state %u (#%d) off %llu len %llu\n", chunk, st, i,
			       (unsigned long long)off, (unsigned long long)len);
			fails++;
			break;
		}
	}
	kgenome_regions_free(&r);
	CK(al.live == 0);               /* every block given back */
}

/* the join is a law: the same declarations in any order are the same map */
static void order(void)
{
	int round;

	for (round = 0; round < 200; round++) {
		struct kgenome_regions_cfg cfg = { N, 4, NULL, NULL };
		struct kgenome_regions a, b;
		uint64_t off[12], len[12];
		unsigned st[12];
		uint8_t o[N];
		int i, j;

		memset(o, 0, sizeof o);
		for (i = 0; i < 12; i++) {
			off[i] = rnd(N);
			len[i] = 1u + rnd(50);
			st[i] = 1u + rnd(6);
		}
		CK(kgenome_regions_init(&a, &cfg) == KGENOME_OK);
		CK(kgenome_regions_init(&b, &cfg) == KGENOME_OK);
		for (i = 0; i < 12; i++)
			(void)kgenome_regions_declare(&a, off[i], len[i], (enum kgenome_reg_state)st[i], NULL);
		for (i = 11; i >= 0; i--) {
			j = (i * 5) % 12;               /* 5 is coprime with 12: a permutation */
			(void)kgenome_regions_declare(&b, off[j], len[j], (enum kgenome_reg_state)st[j], NULL);
			(void)kgenome_regions_declare(&b, off[j], len[j], (enum kgenome_reg_state)st[j], NULL);     /* and idempotent */
		}
		for (i = 0; i < 12; i++) {
			struct kgenome_regions_res w;

			o_declare(o, off[i], len[i], st[i], N, &w);
		}
		CK(same_as(&a, o, N));
		CK(same_as(&b, o, N));
		kgenome_regions_free(&a);
		kgenome_regions_free(&b);
	}
}

static void edges(void)
{
	struct kgenome_regions_cfg cfg = { 100, 4, NULL, NULL };
	struct kgenome_regions r;
	struct kgenome_regions_res res;
	uint64_t run;

	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	CK(kgenome_regions_state(&r, 5, &run) == KGENOME_REG_UNDECODED && run == 95);
	CK(kgenome_regions_declare(&r, 10, 20, KGENOME_REG_DECODED, &res) == KGENOME_OK && res.raised == 20);
	/* a failed decode never lowers a decode; a decode raises a failure */
	CK(kgenome_regions_declare(&r, 10, 5, KGENOME_REG_FAILED_NODECODE, &res) == KGENOME_OK && res.higher == 5 && res.first_higher == 10 && res.raised == 0);
	CK(kgenome_regions_declare(&r, 40, 10, KGENOME_REG_FAILED_NODECODE, &res) == KGENOME_OK && res.raised == 10);
	CK(kgenome_regions_declare(&r, 40, 10, KGENOME_REG_DECODED, &res) == KGENOME_OK && res.raised == 10);
	/* the library over bytes already decoded: they are counted as analysed; a decode over the library is refused and said */
	CK(kgenome_regions_declare(&r, 0, 45, KGENOME_REG_STATICLIB, &res) == KGENOME_OK && res.raised == 45 && res.analysed == 20 + 5);
	CK(kgenome_regions_declare(&r, 20, 40, KGENOME_REG_DECODED, &res) == KGENOME_OK && res.higher == 25 && res.first_higher == 20 && res.raised == 15 - 5);
	CK(kgenome_regions_state(&r, 44, &run) == KGENOME_REG_STATICLIB);
	/* touching runs of one state are one run */
	CK(kgenome_regions_declare(&r, 45, 55, KGENOME_REG_STATICLIB, &res) == KGENOME_OK);
	CK(kgenome_regions_state(&r, 0, &run) == KGENOME_REG_STATICLIB && run == 100);
	CK(kgenome_regions_check(&r));
	/* hostile */
	CK(kgenome_regions_declare(&r, UINT64_MAX, UINT64_MAX, KGENOME_REG_DECODED, &res) == KGENOME_TRUNCATED && res.clipped == UINT64_MAX);
	CK(kgenome_regions_declare(&r, 90, UINT64_MAX, KGENOME_REG_DECODED, NULL) == KGENOME_TRUNCATED);
	CK(kgenome_regions_declare(&r, 5, 0, KGENOME_REG_DECODED, NULL) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, 5, 5, KGENOME_REG_UNDECODED, NULL) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, 5, 5, (enum kgenome_reg_state)7, NULL) == KGENOME_BAD_INPUT);
	CK(kgenome_regions_state(&r, 100, &run) == KGENOME_REG_UNDECODED && run == 0);
	CK(kgenome_regions_state(&r, UINT64_MAX, &run) == KGENOME_REG_UNDECODED && run == 0);
	CK(kgenome_regions_status(&r) == KGENOME_TRUNCATED);
	kgenome_regions_free(&r);
	CK(kgenome_regions_declare(&r, 0, 5, KGENOME_REG_DECODED, NULL) == KGENOME_BAD_INPUT);
	CK(kgenome_regions_declare(NULL, 0, 5, KGENOME_REG_DECODED, NULL) == KGENOME_BAD_INPUT);
	CK(kgenome_regions_init(NULL, &cfg) == KGENOME_BAD_INPUT);
	CK(kgenome_regions_init(&r, NULL) == KGENOME_BAD_INPUT);
	cfg.size = (UINT64_C(1) << 61) + 1u;
	CK(kgenome_regions_init(&r, &cfg) == KGENOME_BAD_INPUT);
	cfg.size = UINT64_C(1) << 61;           /* the largest: an offset near it is stored whole */
	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, cfg.size - 3u, 3, KGENOME_REG_DECODED, NULL) == KGENOME_OK);
	CK(kgenome_regions_state(&r, cfg.size - 1u, &run) == KGENOME_REG_DECODED && run == 1);
	CK(kgenome_regions_state(&r, cfg.size - 4u, &run) == KGENOME_REG_UNDECODED && run == 1);
	CK(kgenome_regions_check(&r));
	kgenome_regions_free(&r);
	kgenome_regions_free(&r);       /* safe twice */
}

/* the reasons of a failure are their own states: the later in the enum stays, in either order; `has` asks for exactly one state */
static void reasons(void)
{
	struct kgenome_regions_cfg cfg = { 100, 4, NULL, NULL };
	struct kgenome_regions r;
	struct kgenome_regions_res res;
	uint64_t run;

	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, 60, 4, KGENOME_REG_FAILED_OVERLAP, NULL) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, 60, 4, KGENOME_REG_FAILED_OUTSIDE, &res) == KGENOME_OK && res.higher == 4 && res.raised == 0);
	CK(kgenome_regions_declare(&r, 70, 4, KGENOME_REG_FAILED_OUTSIDE, NULL) == KGENOME_OK);
	CK(kgenome_regions_declare(&r, 70, 4, KGENOME_REG_FAILED_OVERLAP, &res) == KGENOME_OK && res.raised == 4);
	CK(kgenome_regions_state(&r, 60, &run) == KGENOME_REG_FAILED_OVERLAP && run == 4);
	CK(kgenome_regions_state(&r, 70, &run) == KGENOME_REG_FAILED_OVERLAP && run == 4);
	CK(kgenome_regions_has(&r, 0, 100, KGENOME_REG_FAILED_OVERLAP) && !kgenome_regions_has(&r, 0, 100, KGENOME_REG_FAILED_OUTSIDE));
	CK(kgenome_regions_has(&r, 63, 1, KGENOME_REG_FAILED_OVERLAP) && !kgenome_regions_has(&r, 64, 6, KGENOME_REG_FAILED_OVERLAP));
	CK(!kgenome_regions_has(&r, 0, 0, KGENOME_REG_FAILED_OVERLAP) && !kgenome_regions_has(&r, 100, 5, KGENOME_REG_FAILED_OVERLAP));
	CK(!kgenome_regions_has(NULL, 0, 5, KGENOME_REG_STATICLIB) && !kgenome_regions_has(&r, 0, UINT64_MAX, KGENOME_REG_STATICLIB));
	CK(kgenome_regions_has(&r, 50, UINT64_MAX, KGENOME_REG_FAILED_OVERLAP));
	CK(KGENOME_REG_IS_FAILED(KGENOME_REG_FAILED_OUTSIDE) && !KGENOME_REG_IS_FAILED(KGENOME_REG_DECODED) && !KGENOME_REG_IS_FAILED(KGENOME_REG_UNDECODED));
	CK(kgenome_regions_check(&r));
	kgenome_regions_free(&r);
}

/* A refused allocation: the map is what it was, and the status says which refusal. */
static void refusal(void)
{
	uint32_t grant;

	for (grant = 0; grant < 12; grant++) {
		struct alloc al = { -1, 0 };
		struct kgenome_cfg_mem mem = { a_alloc, a_release, &al, NULL };
		struct kgenome_regions_cfg cfg = { N, 4, &mem, NULL };
		struct kgenome_regions r;
		uint8_t o[N], before[N];
		int i;

		memset(o, 0, sizeof o);
		CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
		al.fail_after = (int)grant;
		for (i = 0; i < 60; i++) {
			const uint64_t off = rnd(N), len = 1u + rnd(20);
			const unsigned st = 1u + rnd(6);
			struct kgenome_regions_res res, want;
			enum kgenome_status s;

			memcpy(before, o, sizeof o);
			s = kgenome_regions_declare(&r, off, len, (enum kgenome_reg_state)st, &res);
			if (s == KGENOME_NOMEM) {
				CK(kgenome_regions_status(&r) == KGENOME_NOMEM);
				CK(same_as(&r, before, N));             /* nothing changed */
				CK(res.raised == 0 && res.same == 0 && res.higher == 0);
				break;
			}
			o_declare(o, off, len, st, N, &want);
			CK(same_as(&r, o, N));
		}
		al.fail_after = -1;
		kgenome_regions_free(&r);
		CK(al.live == 0);
	}
}

/* A ledger too small: OVER_BUDGET, the map unchanged, and the ledger whole again after free. */
static void ledger(void)
{
	struct kgenome_ledger led;
	struct kgenome_regions_cfg cfg;
	struct kgenome_regions r;
	uint64_t i;
	int refused = 0;

	kgenome_ledger_init(&led, 4000);
	cfg.size = 1u << 20;
	cfg.chunk = 4;
	cfg.mem = NULL;
	cfg.led = &led;
	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	for (i = 0; i < 2000; i++) {
		const uint64_t held = kgenome_regions_held(&r);

		if (kgenome_regions_declare(&r, i * 3, 1, KGENOME_REG_DECODED, NULL) == KGENOME_OVER_BUDGET) {
			uint64_t run;

			refused = 1;
			CK(kgenome_regions_held(&r) == held);
			CK(kgenome_regions_state(&r, i * 3, &run) == KGENOME_REG_UNDECODED);
			break;
		}
		CK(kgenome_regions_check(&r));
	}
	CK(refused);
	CK(kgenome_regions_status(&r) == KGENOME_OVER_BUDGET);
	CK(kgenome_regions_held(&r) <= 4000);
	kgenome_regions_free(&r);
	CK(kgenome_ledger_room(&led) == 4000);
}

/* kgenome_regions_peek (the consumer's window) answers what kgenome_regions_state answers, whatever the order of the asks, and a window zeroed after a declaration
 * is not stale. Asks in runs (the walk's pattern), at random, and past the end. */
static void peek(void)
{
	struct kgenome_regions_cfg cfg = { 1000, 4, NULL, NULL };
	struct kgenome_regions r;
	struct kgenome_regions_win w;
	uint32_t i, k;

	CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
	memset(&w, 0, sizeof w);
	for (k = 0; k < 40; k++) {
		const uint64_t off = (uint64_t)(rnd(960u)), len = 1u + rnd(30u);

		CK(kgenome_regions_declare(&r, off, len, (enum kgenome_reg_state)(1u + rnd(6u)), NULL) == KGENOME_OK);
		memset(&w, 0, sizeof w);                /* (a declaration: the window is the consumer's to reset) */
		for (i = 0; i < 400; i++) {
			const uint64_t at = (i % 3u) ? (uint64_t)(rnd(1100u)) : (uint64_t)((i * 7u) % 1100u);

			CK(kgenome_regions_peek(&r, &w, at) == kgenome_regions_state(&r, at, NULL));
		}
	}
	kgenome_regions_free(&r);
}

int main(void)
{
	edges();
	peek();
	reasons();
	random_run(4, 120, 3000);
	random_run(6, 200, 3000);
	random_run(8, N, 3000);
	random_run(0, N, 500);                  /* the default chunk */
	order();
	refusal();
	ledger();
	if (fails)
		printf("genome regions: FAILED (%d)\n", fails);
	else
		printf("genome regions: ok\n");
	return fails != 0;
}
