/*
 * koftext.c - a text in the encodings a file stores it in (kofcore.h kof_tenc_*, libkofeng/kofcore/koftext.c): the
 * one UTF-16 encoder and the one finder the viewer's Find and kof_dsrc_widen ask.
 *
 * Held against oracles written here, independently of the code under test:
 *   - the encoder: known vectors (ASCII, a Vietnamese letter, a supplementary code point as a surrogate pair), every
 *     code point U+0000..U+10FFFF (surrogates excluded) through a canonical UTF-8 writer and back out of the UTF-16,
 *     and EVERY input of one, two and three bytes: what is accepted must re-encode to the same bytes canonically (so
 *     no overlong form, surrogate or out-of-range point is accepted) - together with the sweep this is the exact set;
 *   - the finder: a naive model over an exhaustive small alphabet (every haystack of 8 bytes over {A, a, B, 0} and
 *     every query of 1..3 letters, both case rules), hit by hit;
 *   - the boundaries: a hit at the very end, a UTF-16 string cut by the end, an odd offset, "A\0B" against "AB", a
 *     unit whose LOW byte is a letter and whose high byte is not (U+0141 against U+0161 must not fold), invalid UTF-8
 *     and an over-long text (reported in `skipped`, the bytes still searched), and a large haystack (linear).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../libkofeng/kofcore/kofcore.h"
#include "known_miss.h"

static int fails, checks;

#define CK(cond) do { checks++; if (!(cond)) { if (fails < 30) printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

/* ---- the oracle's own UTF-8 writer and UTF-16 reader ---------------------------------------------------- */

static size_t ref_utf8(uint32_t cp, uint8_t *o)
{
	if (cp < 0x80u) { o[0] = (uint8_t)cp; return 1; }
	if (cp < 0x800u) { o[0] = (uint8_t)(0xc0u | (cp >> 6)); o[1] = (uint8_t)(0x80u | (cp & 63u)); return 2; }
	if (cp < 0x10000u) {
		o[0] = (uint8_t)(0xe0u | (cp >> 12)); o[1] = (uint8_t)(0x80u | ((cp >> 6) & 63u));
		o[2] = (uint8_t)(0x80u | (cp & 63u));
		return 3;
	}
	o[0] = (uint8_t)(0xf0u | (cp >> 18)); o[1] = (uint8_t)(0x80u | ((cp >> 12) & 63u));
	o[2] = (uint8_t)(0x80u | ((cp >> 6) & 63u)); o[3] = (uint8_t)(0x80u | (cp & 63u));
	return 4;
}

/* UTF-16 (LE or BE) back to UTF-8 through the canonical writer; 0 when the units are not well formed. */
static int ref_back(const uint8_t *u, size_t n, int be, uint8_t *o, size_t *on)
{
	size_t i;

	*on = 0;
	if (n & 1u)
		return 0;
	for (i = 0; i < n; i += 2u) {
		uint32_t a = be ? (uint32_t)(u[i] << 8 | u[i + 1u]) : (uint32_t)(u[i] | u[i + 1u] << 8), cp = a;

		if (a >= 0xdc00u && a < 0xe000u)
			return 0;
		if (a >= 0xd800u && a < 0xdc00u) {
			uint32_t b;

			if (i + 4u > n)
				return 0;
			b = be ? (uint32_t)(u[i + 2u] << 8 | u[i + 3u]) : (uint32_t)(u[i + 2u] | u[i + 3u] << 8);
			if (b < 0xdc00u || b >= 0xe000u)
				return 0;
			cp = 0x10000u + ((a - 0xd800u) << 10) + (b - 0xdc00u);
			i += 2u;
		}
		*on += ref_utf8(cp, o + *on);
	}
	return 1;
}

/* ---- the encoder ------------------------------------------------------------------------------------------ */

static void t_vectors(void)
{
	uint8_t o[64];
	const char *why = "x";

	CK(kof_tenc_encode((const uint8_t *)"Ab", 2, KOF_TENC_UTF16LE, o, sizeof o, &why) == 4 && !memcmp(o, "A\0b\0", 4) && !why);
	CK(kof_tenc_encode((const uint8_t *)"Ab", 2, KOF_TENC_UTF16BE, o, sizeof o, &why) == 4 && !memcmp(o, "\0A\0b", 4));
	CK(kof_tenc_encode((const uint8_t *)"Ab", 2, KOF_TENC_BYTES, o, sizeof o, &why) == 2 && !memcmp(o, "Ab", 2));
	/* U+1EC7 (the Vietnamese e with circumflex and dot below), three bytes of UTF-8 */
	CK(kof_tenc_encode((const uint8_t *)"Vi\xe1\xbb\x87t", 6, KOF_TENC_UTF16LE, o, sizeof o, &why) == 8 &&
	   !memcmp(o, "V\0i\0\xc7\x1et\0", 8));
	CK(kof_tenc_encode((const uint8_t *)"\xe1\xbb\x87", 3, KOF_TENC_UTF16BE, o, sizeof o, &why) == 2 && !memcmp(o, "\x1e\xc7", 2));
	/* U+1F600: a surrogate pair */
	CK(kof_tenc_encode((const uint8_t *)"\xf0\x9f\x98\x80", 4, KOF_TENC_UTF16LE, o, sizeof o, &why) == 4 &&
	   !memcmp(o, "\x3d\xd8\x00\xde", 4));
	CK(kof_tenc_encode((const uint8_t *)"\xf0\x9f\x98\x80", 4, KOF_TENC_UTF16BE, o, sizeof o, &why) == 4 &&
	   !memcmp(o, "\xd8\x3d\xde\x00", 4));
	CK(kof_tenc_encode((const uint8_t *)"", 0, KOF_TENC_UTF16LE, o, sizeof o, &why) == 0);
	/* refused with a reason, never encoded as something else */
	{
		static const struct { const char *b; size_t n; } bad[] = {
			{ "\x80", 1 }, { "\xc0\x80", 2 }, { "\xc1\xbf", 2 }, { "\xe0\x80\x80", 3 }, { "\xe0\x9f\xbf", 3 },
			{ "\xed\xa0\x80", 3 }, { "\xed\xbf\xbf", 3 }, { "\xf0\x80\x80\x80", 4 }, { "\xf0\x8f\xbf\xbf", 4 },
			{ "\xf4\x90\x80\x80", 4 }, { "\xf5\x80\x80\x80", 4 }, { "\xff", 1 }, { "\xe1\x80", 2 }, { "a\xc3", 2 },
			{ "\xc3\x28", 2 }, { "\xf0\x9f\x98", 3 } };
		size_t k;

		for (k = 0; k < sizeof bad / sizeof bad[0]; k++) {
			why = NULL;
			CK(kof_tenc_encode((const uint8_t *)bad[k].b, bad[k].n, KOF_TENC_UTF16LE, o, sizeof o, &why) == -1 && why);
		}
	}
	/* the room: exactly enough, and one byte short, for both unit sizes */
	CK(kof_tenc_encode((const uint8_t *)"abc", 3, KOF_TENC_UTF16LE, o, 6, &why) == 6);
	CK(kof_tenc_encode((const uint8_t *)"abc", 3, KOF_TENC_UTF16LE, o, 5, &why) == -1 && why);
	CK(kof_tenc_encode((const uint8_t *)"\xf0\x9f\x98\x80", 4, KOF_TENC_UTF16LE, o, 4, &why) == 4);
	CK(kof_tenc_encode((const uint8_t *)"\xf0\x9f\x98\x80", 4, KOF_TENC_UTF16LE, o, 3, &why) == -1);
	CK(kof_tenc_encode((const uint8_t *)"abc", 3, KOF_TENC_BYTES, o, 2, &why) == -1);
	CK(kof_tenc_encode((const uint8_t *)"a", 1, (enum kof_tenc)KOF_TENC_N, o, sizeof o, &why) == -1);
	CK(kof_tenc_encode((const uint8_t *)"a", 1, KOF_TENC_UTF16LE, o, sizeof o, NULL) == 2);
	CK(!strcmp(kof_tenc_name(KOF_TENC_UTF16LE), "UTF-16LE") && !strcmp(kof_tenc_name(KOF_TENC_UTF16BE), "UTF-16BE") &&
	   !strcmp(kof_tenc_name(KOF_TENC_BYTES), "bytes") && !strcmp(kof_tenc_name((enum kof_tenc)9), "?"));
}

/* Every code point, both byte orders: encode its canonical UTF-8, read the units back. */
static void t_every_code_point(void)
{
	uint32_t cp;
	unsigned bad = 0;

	for (cp = 0; cp <= 0x10ffffu; cp++) {
		uint8_t in[4], u[8], back[8];
		size_t n, bn;
		int be;

		if (cp >= 0xd800u && cp < 0xe000u)
			continue;
		n = ref_utf8(cp, in);
		for (be = 0; be < 2; be++) {
			long w = kof_tenc_encode(in, n, be ? KOF_TENC_UTF16BE : KOF_TENC_UTF16LE, u, sizeof u, NULL);

			if (w != (cp >= 0x10000u ? 4 : 2) || !ref_back(u, (size_t)w, be, back, &bn) || bn != n || memcmp(back, in, n))
				bad++;
		}
	}
	CK(bad == 0);
}

/* Every input of 1..3 bytes: an accepted one re-encodes to itself (canonical), and the count of accepted inputs is
 * the count of valid UTF-8 strings of that length, worked out from the code point counts. */
static void t_every_short_input(void)
{
	uint32_t x;
	unsigned long acc[4] = { 0 }, wrong = 0;
	int len;

	for (len = 1; len <= 3; len++) {
		uint32_t top = 1u << (8 * len);

		for (x = 0; x < top; x++) {
			uint8_t in[3], u[16], back[16];
			size_t bn;
			long w;
			int k;

			for (k = 0; k < len; k++)
				in[k] = (uint8_t)(x >> (8 * (len - 1 - k)));
			w = kof_tenc_encode(in, (size_t)len, KOF_TENC_UTF16LE, u, sizeof u, NULL);
			if (w < 0)
				continue;
			acc[len]++;
			if (!ref_back(u, (size_t)w, 0, back, &bn) || bn != (size_t)len || memcmp(back, in, (size_t)len))
				wrong++;
		}
	}
	CK(wrong == 0);
	/* 1 byte: 128. 2 bytes: 128*128 + 1920 (U+0080..U+07FF). 3 bytes: 128^3 + 2*128*1920 + (65536-2048-2048). */
	CK(acc[1] == 128ul);
	CK(acc[2] == 128ul * 128ul + 1920ul);
	CK(acc[3] == 128ul * 128ul * 128ul + 2ul * 128ul * 1920ul + (65536ul - 2048ul - 2048ul));
}

/* ---- the finder ------------------------------------------------------------------------------------------- */

static int find1(const uint8_t *h, uint64_t n, uint64_t from, const char *t, size_t tn, unsigned encs, int icase,
		 struct kof_tenc_hit *hit)
{
	struct kof_tenc_find_req rq;

	memset(&rq, 0, sizeof rq);
	rq.hay = kof_buf_make(h, n);
	rq.from = from;
	rq.text = (const uint8_t *)t;
	rq.text_n = tn;
	rq.encs = (uint8_t)encs;
	rq.icase = (uint8_t)icase;
	return kof_tenc_find(&rq, hit);
}

static void t_find_cases(void)
{
	struct kof_tenc_hit hit;
	uint8_t h[256];

	/* ASCII text found as UTF-16LE at an even and at an odd offset, as UTF-16BE, and as bytes - in file order */
	memset(h, 0xcc, sizeof h);
	memcpy(h + 10, "K\0e\0r\0n\0e\0l\0", 12);
	memcpy(h + 41, "K\0e\0r\0n\0e\0l\0", 12);
	memcpy(h + 80, "\0K\0e\0r\0n\0e\0l", 12);
	memcpy(h + 120, "Kernel", 6);
	CK(find1(h, sizeof h, 0, "Kernel", 6, KOF_TENC_ALL, 0, &hit) && hit.at == 10 && hit.len == 12 && hit.enc == KOF_TENC_UTF16LE && !hit.skipped);
	CK(find1(h, sizeof h, 11, "Kernel", 6, KOF_TENC_ALL, 0, &hit) && hit.at == 41 && hit.enc == KOF_TENC_UTF16LE);
	CK(find1(h, sizeof h, 42, "Kernel", 6, KOF_TENC_ALL, 0, &hit) && hit.at == 80 && hit.enc == KOF_TENC_UTF16BE && hit.len == 12);
	CK(find1(h, sizeof h, 81, "Kernel", 6, KOF_TENC_ALL, 0, &hit) && hit.at == 120 && hit.enc == KOF_TENC_BYTES && hit.len == 6);
	CK(!find1(h, sizeof h, 121, "Kernel", 6, KOF_TENC_ALL, 0, &hit) && hit.at == UINT64_MAX);
	/* only what was asked for */
	CK(find1(h, sizeof h, 0, "Kernel", 6, KOF_TENC_BIT(KOF_TENC_BYTES), 0, &hit) && hit.at == 120);
	CK(find1(h, sizeof h, 0, "Kernel", 6, KOF_TENC_BIT(KOF_TENC_UTF16BE), 0, &hit) && hit.at == 80);
	CK(!find1(h, sizeof h, 0, "Kernel", 6, 0, 0, &hit));
	/* the case rule: ASCII letters, either way, in every encoding */
	CK(find1(h, sizeof h, 0, "KERNEL", 6, KOF_TENC_ALL, 1, &hit) && hit.at == 10);
	CK(find1(h, sizeof h, 42, "kernel", 6, KOF_TENC_ALL, 1, &hit) && hit.at == 80);
	CK(!find1(h, sizeof h, 0, "KERNEL", 6, KOF_TENC_ALL, 0, &hit));
	/* the tie: at one offset the UTF-16 reading wins ("a" is both "a" and "a\0" at 0) */
	CK(find1((const uint8_t *)"a\0b", 3, 0, "a", 1, KOF_TENC_ALL, 0, &hit) && hit.at == 0 && hit.enc == KOF_TENC_UTF16LE && hit.len == 2);
	/* one string, one hit: LE after a zero byte is also BE one byte earlier; reported once, as LE */
	CK(find1((const uint8_t *)"\0A\0B\0", 5, 0, "AB", 2, KOF_TENC_ALL, 0, &hit) && hit.at == 1 && hit.enc == KOF_TENC_UTF16LE &&
	   !find1((const uint8_t *)"\0A\0B\0", 5, 2, "AB", 2, KOF_TENC_ALL, 0, &hit));
	/* only BE asked for: then the BE reading is the answer */
	CK(find1((const uint8_t *)"\0A\0B\0", 5, 0, "AB", 2, KOF_TENC_BIT(KOF_TENC_UTF16BE), 0, &hit) && hit.at == 0);
	/* BE alone (no zero after it) stays BE */
	CK(find1((const uint8_t *)"\0A\0Bz", 5, 0, "AB", 2, KOF_TENC_ALL, 0, &hit) && hit.at == 0 && hit.enc == KOF_TENC_UTF16BE);
	/* the end: a UTF-16 string that ends exactly at the end is found; one cut by the end is not */
	CK(find1((const uint8_t *)"xxA\0B\0", 6, 0, "AB", 2, KOF_TENC_ALL, 0, &hit) && hit.at == 2 && hit.len == 4);
	CK(!find1((const uint8_t *)"xxA\0B", 5, 0, "AB", 2, KOF_TENC_ALL, 0, &hit));
	CK(!find1((const uint8_t *)"xx\0A\0", 5, 0, "AB", 2, KOF_TENC_ALL, 0, &hit));
	/* "A\0B" is neither "AB" in bytes nor in UTF-16 ("A\0B\0"), and "AB" is not "A\0B\0" */
	CK(!find1((const uint8_t *)"A\0Bz", 4, 0, "AB", 2, KOF_TENC_ALL, 1, &hit));
	CK(find1((const uint8_t *)"A\0B\0", 4, 0, "A\x00" "B", 3, KOF_TENC_BIT(KOF_TENC_BYTES), 0, &hit) && hit.at == 0 && hit.len == 3);
	/* a UNIT is folded, not a byte: U+0141 (41 01) is not U+0161 (61 01) under the case rule, and "A" (41 00) is "a" */
	CK(!find1((const uint8_t *)"\x61\x01", 2, 0, "\xc5\x81", 2, KOF_TENC_BIT(KOF_TENC_UTF16LE), 1, &hit));
	CK(find1((const uint8_t *)"\x41\x01", 2, 0, "\xc5\x81", 2, KOF_TENC_BIT(KOF_TENC_UTF16LE), 1, &hit) && hit.at == 0);
	CK(!find1((const uint8_t *)"\x01\x61", 2, 0, "\xc5\x81", 2, KOF_TENC_BIT(KOF_TENC_UTF16BE), 1, &hit));
	CK(!find1((const uint8_t *)"A\x01", 2, 0, "a", 1, KOF_TENC_BIT(KOF_TENC_UTF16LE), 1, &hit));
	CK(find1((const uint8_t *)"A\0", 2, 0, "a", 1, KOF_TENC_BIT(KOF_TENC_UTF16LE), 1, &hit));
	CK(find1((const uint8_t *)"\0A", 2, 0, "a", 1, KOF_TENC_BIT(KOF_TENC_UTF16BE), 1, &hit));
	/* a non-ASCII text (Vietnamese) in UTF-16LE at an odd offset */
	{
		static const uint8_t viet[] = "xT\0i\0\xbf\x1en\0g\0 \0V\0i\0\xc7\x1et\0";

		CK(find1(viet, sizeof viet - 1u, 0, "Ti\xe1\xba\xbfng Vi\xe1\xbb\x87t", 14, KOF_TENC_ALL, 0, &hit) && hit.at == 1 &&
		   hit.len == 20 && hit.enc == KOF_TENC_UTF16LE);
		CK(find1(viet, sizeof viet - 1u, 0, "TI\xe1\xba\xbfNG VI\xe1\xbb\x87T", 14, KOF_TENC_ALL, 1, &hit) && hit.at == 1);
	}
	/* a text that is not UTF-8: the bytes are searched, the UTF-16 forms are not and say why */
	CK(find1((const uint8_t *)"zz\xff\xfe", 4, 0, "\xff\xfe", 2, KOF_TENC_ALL, 0, &hit) && hit.at == 2 && hit.enc == KOF_TENC_BYTES &&
	   hit.skipped == (KOF_TENC_BIT(KOF_TENC_UTF16LE) | KOF_TENC_BIT(KOF_TENC_UTF16BE)) && hit.why);
	CK(!find1((const uint8_t *)"zzzz", 4, 0, "\xff", 1, KOF_TENC_ALL, 0, &hit) && hit.skipped && hit.why);
	/* a text over the cap: the same, said */
	{
		static uint8_t big[2000];
		static char t[KOF_TENC_TEXT_MAX + 2u];

		memset(big, 'q', sizeof big);
		memset(t, 'q', sizeof t - 1u);
		CK(find1(big, sizeof big, 0, t, KOF_TENC_TEXT_MAX + 1u, KOF_TENC_ALL, 0, &hit) && hit.at == 0 && hit.enc == KOF_TENC_BYTES &&
		   hit.skipped == (KOF_TENC_BIT(KOF_TENC_UTF16LE) | KOF_TENC_BIT(KOF_TENC_UTF16BE)) && hit.why &&
		   strstr(hit.why, "512"));         /* the cap, named - not an encoding failure */
		CK(find1(big, sizeof big, 0, t, KOF_TENC_TEXT_MAX, KOF_TENC_ALL, 0, &hit) && !hit.skipped);
	}
	/* empty text, empty haystack, a start past the end, a text longer than the haystack */
	CK(!find1(h, sizeof h, 0, "", 0, KOF_TENC_ALL, 0, &hit) && !hit.skipped);
	CK(!find1(NULL, 0, 0, "a", 1, KOF_TENC_ALL, 0, &hit));
	CK(!find1(h, sizeof h, 1000, "Kernel", 6, KOF_TENC_ALL, 0, &hit));
	CK(!find1((const uint8_t *)"ab", 2, 0, "abc", 3, KOF_TENC_ALL, 0, &hit));
	CK(find1((const uint8_t *)"abc", 3, 0, "abc", 3, KOF_TENC_ALL, 0, &hit) && hit.at == 0 && hit.len == 3);
	CK(find1((const uint8_t *)"abc", 3, 2, "c", 1, KOF_TENC_ALL, 0, &hit) && hit.at == 2 && hit.len == 1);
}

/* The model: the three encodings written out by hand for an ASCII query, compared unit by unit. */
static int model_at(const uint8_t *h, unsigned n, unsigned i, const char *q, unsigned qn, int enc, int icase)
{
	unsigned k, w = enc == KOF_TENC_BYTES ? 1u : 2u;

	if (i + qn * w > n)
		return 0;
	for (k = 0; k < qn; k++) {
		uint8_t c = (uint8_t)q[k], lo, hi = 0;

		if (enc == KOF_TENC_BYTES)
			lo = h[i + k];
		else if (enc == KOF_TENC_UTF16LE)
			lo = h[i + 2 * k], hi = h[i + 2 * k + 1];
		else
			hi = h[i + 2 * k], lo = h[i + 2 * k + 1];
		if (hi)
			return 0;
		if (icase) {
			if (lo >= 'A' && lo <= 'Z')
				lo = (uint8_t)(lo + 32);
			if (c >= 'A' && c <= 'Z')
				c = (uint8_t)(c + 32);
		}
		if (lo != c)
			return 0;
	}
	return 1;
}

static void t_exhaustive_alphabet(void)
{
	static const uint8_t alpha[4] = { 'A', 'a', 'B', 0 };
	static const char qa[3] = { 'A', 'a', 'B' };
	unsigned hx, qx, qn, mism = 0, seen = 0;

	for (hx = 0; hx < 65536u; hx++) {
		uint8_t h[8];
		unsigned k;

		for (k = 0; k < 8; k++)
			h[k] = alpha[(hx >> (2 * k)) & 3u];
		for (qn = 1; qn <= 3; qn++) {
			unsigned top = qn == 1 ? 3 : qn == 2 ? 9 : 27;

			for (qx = 0; qx < top; qx++) {
				char q[3];
				unsigned t = qx, icase;

				for (k = 0; k < qn; k++, t /= 3)
					q[k] = qa[t % 3];
				for (icase = 0; icase < 2; icase++) {
					uint64_t from = 0;
					unsigned i;
					struct kof_tenc_hit hit;

					/* walk every hit the finder reports against every hit the model knows, in order */
					for (i = 0; i < 8; i++) {
						static const int order[3] = { KOF_TENC_UTF16LE, KOF_TENC_UTF16BE, KOF_TENC_BYTES };
						int e, want = -1;

						if (i < from)
							continue;
						for (e = 0; e < 3; e++)
							if (model_at(h, 8, i, q, qn, order[e], (int)icase) &&
							    !(order[e] == KOF_TENC_UTF16BE && i + 1u < 8u &&
							      model_at(h, 8, i + 1u, q, qn, KOF_TENC_UTF16LE, (int)icase))) {
								want = order[e];
								break;
							}
						if (want < 0)
							continue;
						seen++;
						if (!find1(h, 8, from, q, qn, KOF_TENC_ALL, (int)icase, &hit) || hit.at != i || hit.enc != want ||
						    hit.len != qn * (want == KOF_TENC_BYTES ? 1u : 2u))
							mism++;
						from = i + 1u;
					}
					if (find1(h, 8, from, q, qn, KOF_TENC_ALL, (int)icase, &hit))
						mism++;         /* the finder has one the model has not */
				}
			}
		}
	}
	CK(mism == 0);
	CK(seen > 100000u);     /* the sweep really meets hits of every kind */
}

/* Linear: a haystack that defeats the first-byte test at every offset, 4 MiB and 16 MiB, both case rules. */
static void t_linear(void)
{
	uint64_t n = 16u << 20;
	uint8_t *h = malloc(n);
	struct kof_tenc_hit hit;
	double t[2];
	int k;

	CK(h != NULL);
	if (!h)
		return;
	for (k = 0; k < 2; k++) {
		uint64_t m = k ? n : n / 4u, i;
		struct timespec a, b;

		for (i = 0; i < m; i++)
			h[i] = (i & 1u) ? 0 : 'A';
		h[m - 2] = 'B';
		h[m - 1] = 0;
		clock_gettime(CLOCK_MONOTONIC, &a);
		CK(find1(h, m, 0, "AAAAAAAB", 8, KOF_TENC_ALL, 1, &hit) && hit.at == m - 16u && hit.enc == KOF_TENC_UTF16LE);   /* not BE at m - 17 */
		clock_gettime(CLOCK_MONOTONIC, &b);
		t[k] = (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9;
	}
	printf("  linear: 4 MiB %.3f s, 16 MiB %.3f s\n", t[0], t[1]);
	CK(t[1] < 10.0 && t[1] < t[0] * 8.0 + 0.05);
	free(h);
}

int main(void)
{
	t_vectors();
	t_every_code_point();
	t_every_short_input();
	t_find_cases();
	t_exhaustive_alphabet();
	t_linear();
	printf("koftext: %d checks, %s\n", checks, fails || km_failed() ? "FAILED" : "ok");
	return fails != 0 || km_failed();
}
