/*
 * genome / true_declare - the static library's spans declared in the region map (kgenome_true_declare) against the linear overlap test, the question every
 * consumer asks. For random span lists (sorted-normalised and hand-filled, overlapping, touching, empty, past the object, wrapping) and random
 * ranges, "the map holds LIBRARY in [off, off+len)" must equal "touches" for every range that lies inside the object: the same answer from the new carrier.
 *
 * usage: true_declare
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <kgenome.h>

static int fails;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static uint64_t rng = 0x9E3779B97F4A7C15ull;

static uint32_t rnd(uint32_t m)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return (uint32_t)((rng >> 11) % m);
}

/* Does any byte of [off, off + len) carry STATICLIB: the map walked run by run, as a consumer does. */
static int any_lib(const struct kgenome_regions *r, uint64_t off, uint64_t len)
{
	const uint64_t end = off + len;

	while (off < end) {
		uint64_t run;

		if (KGENOME_REG_IS_LIB(kgenome_regions_state(r, off, &run)))
			return 1;
		off += run ? run : end;
	}
	return 0;
}

/* ANY overlap of [off, off + len) with a span, the plain loop: the oracle (the finder's own test, removed with the span-list queries). */
static int overlaps(const struct kgenome_true_all *lib, uint64_t off, uint64_t len)
{
	uint32_t i;

	for (i = 0; i < lib->n; i++)
		if (off < lib->span[i].off + lib->span[i].len && lib->span[i].off < off + len)
			return 1;
	return 0;
}

int main(void)
{
	static struct kgenome_true_all lib;
	const uint64_t size = 500;
	int round;

	for (round = 0; round < 400; round++) {
		struct kgenome_regions_cfg cfg = { size, 4, NULL, NULL };
		struct kgenome_regions r;
		uint32_t i, q;
		int outside = 0;

		memset(&lib, 0, sizeof lib);
		lib.n = rnd(12);
		for (i = 0; i < lib.n; i++) {
			lib.span[i].off = rnd((uint32_t)size);
			lib.span[i].len = 1u + rnd(60);
			if (lib.span[i].off + lib.span[i].len > size)
				outside = 1;
		}
		CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
		{
			const enum kgenome_status st = kgenome_true_declare(&lib, &r, NULL);

			CK(st == (outside ? KGENOME_TRUNCATED : KGENOME_OK));
		}
		CK(kgenome_regions_check(&r));
		for (q = 0; q < 300; q++) {
			const uint64_t off = rnd((uint32_t)size);
			const uint64_t len = 1u + rnd(40);

			if (off + len > size)
				continue;
			CK(overlaps(&lib, off, len) == any_lib(&r, off, len));
		}
		kgenome_regions_free(&r);
	}
	{
		struct kgenome_regions_cfg cfg = { size, 4, NULL, NULL };
		struct kgenome_regions r;

		memset(&lib, 0, sizeof lib);
		lib.truncated = 1;
		CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
		CK(kgenome_true_declare(&lib, &r, NULL) == KGENOME_TRUNCATED);
		CK(kgenome_regions_status(&r) == KGENOME_TRUNCATED);
		CK(kgenome_true_declare(NULL, &r, NULL) == KGENOME_BAD_INPUT);
		kgenome_regions_free(&r);
	}
	/* EVIDENCE: the marker tier's stretch is a guess, what only the symbols name is exact; a symbol-only span (no marker) is exact, and so is its part outside a marker span */
	{
		struct kgenome_regions_cfg cfg = { size, 4, NULL, NULL };
		struct kgenome_regions r;
		uint64_t run;

		memset(&lib, 0, sizeof lib);
		lib.n = 3;
		lib.span[0].off = 100; lib.span[0].len = 100;           /* [100, 200): the first half symbols, the second a marker stretch */
		lib.span[1].off = 300; lib.span[1].len = 50;            /* [300, 350): symbols only */
		lib.span[2].off = 400; lib.span[2].len = 20;            /* [400, 420): a marker stretch only */
		lib.n_marker = 2;
		lib.marker[0].off = 150; lib.marker[0].len = 50;
		lib.marker[1].off = 400; lib.marker[1].len = 20;
		CK(kgenome_regions_init(&r, &cfg) == KGENOME_OK);
		CK(kgenome_true_declare(&lib, &r, NULL) == KGENOME_OK);
		CK(kgenome_regions_state(&r, 100, &run) == KGENOME_REG_STATICLIB && run == 50);
		CK(kgenome_regions_state(&r, 150, &run) == KGENOME_REG_LIBGUESS && run == 50);
		CK(kgenome_regions_state(&r, 300, &run) == KGENOME_REG_STATICLIB && run == 50);
		CK(kgenome_regions_state(&r, 400, &run) == KGENOME_REG_LIBGUESS && run == 20);
		CK(kgenome_regions_has_lib(&r, 410, 1) && !kgenome_regions_has(&r, 410, 1, KGENOME_REG_STATICLIB));
		CK(kgenome_regions_check(&r));
		kgenome_regions_free(&r);
	}
	if (fails)
		printf("genome true_declare: FAILED (%d)\n", fails);
	else
		printf("genome true_declare: ok\n");
	return fails != 0;
}
