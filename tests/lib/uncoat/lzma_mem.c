/*
 * lzma_mem - the LZMA model's tables come from the caller's holder, not from the C allocator (LZMA-MEM-1, 2026-12-01).
 *
 * LZMA-MEM-1: lz_set_props reallocated the probabilities and the literal coder with the C allocator, up to about 6 MiB at lc 8 lp 4 (0.4 MiB at lc 8 lp 0), outside any
 * ledger the caller keeps: the engine's ceiling did not see the largest working set a 7z or an LZMA-coded object asks for.
 *
 * The measure is the allocator's: this test replaces malloc and counts what is taken from it while a decode runs. Given a holder
 * (struct kuncoat_mem), the decoder takes nothing from the C allocator; every byte it takes from the holder it gives back; a holder whose room is
 * smaller than the model answers KUNCOAT_OVER_BUDGET with nothing written. The plain spelling (no holder) decodes as it always did.
 *
 * RED on base (measured, base variant: no holder exists, the plain spelling at lc 8): 0.4 MB taken from the C allocator.
 * WHY THE OLD TESTS MISSED IT: (c) the LZMA tests check the output and the status; none asks where the decoder's memory comes from.
 */
#define _GNU_SOURCE

#if defined(__SANITIZE_ADDRESS__)
/* The measure replaces malloc, which the sanitizer owns: not measured under it (the release build runs it). */
#include <stdio.h>
int main(void)
{
	printf("%s: not measured under the address sanitizer\n", "lzma_mem");
	return 0;
}
#else

#include <malloc.h>

#include "hostile_common.h"
#include "hostile_lzenc.h"
#include <decompressors/lzma.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void __libc_free(void *);

static uint64_t taken;          /* bytes the C allocator handed out while `count` is set */
static int count;

void *malloc(size_t n)
{
	void *p = __libc_malloc(n);

	if (p && count)
		taken += malloc_usable_size(p);
	return p;
}

void *calloc(size_t a, size_t b)
{
	void *p = __libc_calloc(a, b);

	if (p && count)
		taken += malloc_usable_size(p);
	return p;
}

void *realloc(void *o, size_t n)
{
	void *p = __libc_realloc(o, n);

	if (p && count)
		taken += malloc_usable_size(p);
	return p;
}

void free(void *p)
{
	__libc_free(p);
}

struct hold {
	uint64_t held, room, peak;
};

static void *take(void *user, uint64_t bytes)
{
	struct hold *h = user;
	void *p;

	if (bytes > h->room - h->held)
		return NULL;
	p = __libc_calloc(1, (size_t)bytes);
	if (p) {
		h->held += bytes;
		if (h->held > h->peak)
			h->peak = h->held;
	}
	return p;
}

static void give(void *user, void *p, uint64_t bytes)
{
	((struct hold *)user)->held -= bytes;
	__libc_free(p);
}

int main(void)
{
	static uint8_t stream[256], out[64], out2[64];
	struct hv_lz e;
	size_t n;
	uint64_t p = 0, p2 = 0;
	enum kuncoat_status st, st2;
	const uint8_t props = 8u;               /* lc 8, lp 0, pb 0: the largest literal model at lp 0 */

	memset(&e, 0, sizeof e);
	CK(hv_lz_init(&e, stream, sizeof stream, 8u, 0, 0, 64));
	hv_lz_lit(&e, 'x');
	hv_lz_lit(&e, 'y');
	hv_lz_end_marker(&e);
	n = hv_lz_rc_finish(&e);
	hv_lz_free(&e);

	{       /* a holder with room: the same answer as the plain spelling, nothing from the C allocator, everything given back */
		struct hold h = { 0, 64u << 20, 0 };
		const struct kuncoat_mem mem = { take, give, &h };

		taken = 0;
		count = 1;
		st = kuncoat_lzma_decode_mem(props, stream, n, out, sizeof out, &p, &mem);
		count = 0;
		CKF(taken == 0, "LZMA-MEM-1: %llu bytes from the C allocator while a holder was given", (unsigned long long)taken);
		CKF(h.peak >= (256u << 10), "the model at lc 8 was not taken from the holder (peak %llu)", (unsigned long long)h.peak);
		CKF(h.held == 0, "%llu bytes not given back", (unsigned long long)h.held);
		st2 = kuncoat_lzma_decode(8u, 0, 0, stream, n, out2, sizeof out2, &p2);
		CKF(st == st2 && p == p2 && p == 2 && !memcmp(out, out2, 2) && out[0] == 'x', "holder %s/%llu, plain %s/%llu",
		    kuncoat_status_name(st), (unsigned long long)p, kuncoat_status_name(st2), (unsigned long long)p2);
	}
	{       /* a holder without the room: OVER_BUDGET, nothing produced, nothing held */
		struct hold h = { 0, 4096u, 0 };
		const struct kuncoat_mem mem = { take, give, &h };

		p = 99;
		st = kuncoat_lzma_decode_mem(props, stream, n, out, sizeof out, &p, &mem);
		CKF(st == KUNCOAT_OVER_BUDGET && p == 0 && h.held == 0, "small room: %s, produced %llu, held %llu", kuncoat_status_name(st),
		    (unsigned long long)p, (unsigned long long)h.held);
	}
	{       /* props 225 and above spell no lc/lp/pb */
		struct hold h = { 0, 64u << 20, 0 };
		const struct kuncoat_mem mem = { take, give, &h };

		st = kuncoat_lzma_decode_mem(225u, stream, n, out, sizeof out, &p, &mem);
		CKF(st == KUNCOAT_CORRUPT && h.held == 0, "props 225: %s", kuncoat_status_name(st));
	}
	{       /* LZMA2 through a holder: a chunk with new properties (control 0xe0) at lc 3 */
		struct hold h = { 0, 4096u, 0 };
		const struct kuncoat_mem mem = { take, give, &h };
		static const uint8_t chunk[] = { 0xe0, 0x00, 0x00, 0x00, 0x05, 0x5d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

		p = 99;
		st = kuncoat_lzma2_decode_mem(chunk, sizeof chunk, out, sizeof out, &p, &mem);
		CKF(st == KUNCOAT_OVER_BUDGET && h.held == 0, "lzma2 small room: %s, held %llu", kuncoat_status_name(st), (unsigned long long)h.held);
	}
	return hv_done("lzma_mem");
}
#endif
