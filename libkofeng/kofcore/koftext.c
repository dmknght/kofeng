/* koftext.c - a text in the encodings a file stores it in; see kofcore.h (kof_tenc_*). */

#include <kofcore.h>

const char *kof_tenc_name(enum kof_tenc e)
{
	switch (e) {
	case KOF_TENC_BYTES:   return "bytes";
	case KOF_TENC_UTF16LE: return "UTF-16LE";
	case KOF_TENC_UTF16BE: return "UTF-16BE";
	default:               return "?";
	}
}

/*
 * One code point out of UTF-8 at in[*i], or -1. Strict, because a lenient reading is a second
 * spelling of the same text and the search would then find bytes nobody typed: an overlong form,
 * a surrogate (U+D800..U+DFFF), anything past U+10FFFF and a sequence cut by the end are refused.
 */
static long utf8_next(const uint8_t *in, size_t n, size_t *i)
{
	uint32_t c = in[*i], cp, lo = 0x80u, hi = 0xbfu;
	size_t k, more;

	if (c < 0x80u) {
		(*i)++;
		return (long)c;
	}
	if (c >= 0xc2u && c <= 0xdfu) {
		more = 1;
		cp = c & 0x1fu;
	} else if (c >= 0xe0u && c <= 0xefu) {
		more = 2;
		cp = c & 0x0fu;
		if (c == 0xe0u)
			lo = 0xa0u;             /* below is overlong */
		else if (c == 0xedu)
			hi = 0x9fu;             /* above is a surrogate */
	} else if (c >= 0xf0u && c <= 0xf4u) {
		more = 3;
		cp = c & 0x07u;
		if (c == 0xf0u)
			lo = 0x90u;             /* below is overlong */
		else if (c == 0xf4u)
			hi = 0x8fu;             /* above is past U+10FFFF */
	} else {
		return -1;                      /* a continuation byte, C0, C1, F5..FF */
	}
	if (more > n - *i - 1u)
		return -1;
	for (k = 1; k <= more; k++) {
		uint32_t b = in[*i + k];

		if (b < (k == 1 ? lo : 0x80u) || b > (k == 1 ? hi : 0xbfu))
			return -1;
		cp = (cp << 6) | (b & 0x3fu);
	}
	*i += more + 1u;
	return (long)cp;
}

static void put_unit(uint8_t *o, uint32_t u, int be)
{
	o[be ? 1 : 0] = (uint8_t)(u & 0xffu);
	o[be ? 0 : 1] = (uint8_t)(u >> 8);
}

long kof_tenc_encode(const uint8_t *in, size_t n, enum kof_tenc enc, uint8_t *out, size_t cap,
		     const char **why)
{
	size_t i = 0, o = 0;
	int be = enc == KOF_TENC_UTF16BE;
	const char *dummy;

	if (!why)
		why = &dummy;
	*why = NULL;
	if (!in && n) {
		*why = "no text";
		return -1;
	}
	if (enc == KOF_TENC_BYTES) {
		if (n > cap) {
			*why = "the text does not fit";
			return -1;
		}
		if (n)
			memcpy(out, in, n);
		return (long)n;
	}
	if (enc != KOF_TENC_UTF16LE && enc != KOF_TENC_UTF16BE) {
		*why = "no such encoding";
		return -1;
	}
	while (i < n) {
		long cp = utf8_next(in, n, &i);
		uint32_t u = (uint32_t)cp;

		if (cp < 0) {
			*why = "the text is not valid UTF-8";
			return -1;
		}
		if (u >= 0x10000u) {
			if (o > cap || cap - o < 4u) {
				*why = "the text does not fit once encoded as UTF-16";
				return -1;
			}
			u -= 0x10000u;
			put_unit(out + o, 0xd800u | (u >> 10), be);
			put_unit(out + o + 2u, 0xdc00u | (u & 0x3ffu), be);
			o += 4u;
		} else {
			if (o > cap || cap - o < 2u) {
				*why = "the text does not fit once encoded as UTF-16";
				return -1;
			}
			put_unit(out + o, u, be);
			o += 2u;
		}
	}
	return (long)o;
}

/* Whether the n bytes at p are the pattern, bytewise (ASCII letters folded when asked). */
static int at_bytes(const uint8_t *p, const uint8_t *pat, uint32_t n, int icase)
{
	uint32_t k;

	if (!icase)
		return !memcmp(p, pat, n);
	for (k = 0; k < n; k++)
		if (kof_lower_byte(p[k]) != kof_lower_byte(pat[k]))
			return 0;
	return 1;
}

/* The same unit by unit: a unit is folded only when its high byte is zero in both (an ASCII letter is
 * U+0041..U+005A, never the low half of a larger unit). `lo` is the index of the low byte in a unit. */
static int at_units(const uint8_t *p, const uint8_t *pat, uint32_t n, int icase, unsigned lo)
{
	uint32_t k;
	unsigned hi = lo ^ 1u;

	if (!icase)
		return !memcmp(p, pat, n);
	for (k = 0; k < n; k += 2u) {
		if (p[k + hi] != pat[k + hi])
			return 0;
		if (pat[k + hi] == 0 ? kof_lower_byte(p[k + lo]) != kof_lower_byte(pat[k + lo])
				     : p[k + lo] != pat[k + lo])
			return 0;
	}
	return 1;
}

int kof_tenc_find(const struct kof_tenc_find_req *rq, struct kof_tenc_hit *hit)
{
	/* At one offset the longer reading wins: the UTF-16 forms before the bytes. */
	static const uint8_t order[KOF_TENC_N] = { KOF_TENC_UTF16LE, KOF_TENC_UTF16BE, KOF_TENC_BYTES };
	uint8_t wide[2][KOF_TENC_TEXT_MAX * 2u];
	const uint8_t *pat[KOF_TENC_N] = { 0 };
	uint32_t len[KOF_TENC_N] = { 0 }, shortest = UINT32_MAX;
	const uint8_t *h;
	uint64_t n, i;
	int icase;
	unsigned e;

	hit->at = UINT64_MAX;
	hit->len = 0;
	hit->enc = KOF_TENC_BYTES;
	hit->skipped = 0;
	hit->why = NULL;
	if (!rq->text || !rq->text_n)
		return 0;
	for (e = 0; e < KOF_TENC_N; e++) {
		const char *why = NULL;
		long w;

		if (!(rq->encs & KOF_TENC_BIT(e)))
			continue;
		if (e == KOF_TENC_BYTES) {
			if (rq->text_n > UINT32_MAX) {
				w = -1;
				why = "the text is too long";
			} else {
				pat[e] = rq->text;
				w = (long)rq->text_n;
			}
		} else if (rq->text_n > KOF_TENC_TEXT_MAX) {
			w = -1;
			why = "the text is over 512 bytes, not searched as UTF-16";
		} else {
			w = kof_tenc_encode(rq->text, rq->text_n, (enum kof_tenc)e, wide[e - 1u], sizeof wide[0], &why);
			pat[e] = wide[e - 1u];
		}
		if (w <= 0) {
			pat[e] = NULL;
			hit->skipped |= (uint8_t)KOF_TENC_BIT(e);
			if (!hit->why)
				hit->why = why;
			continue;
		}
		len[e] = (uint32_t)w;
		if (len[e] < shortest)
			shortest = len[e];
	}
	h = rq->hay.p;
	n = rq->hay.n;
	icase = rq->icase != 0;
	if (!h || shortest == UINT32_MAX || shortest > n)
		return 0;
	for (i = rq->from; i <= n - shortest; i++) {
		unsigned k;

		for (k = 0; k < KOF_TENC_N; k++) {
			unsigned en = order[k];
			int ok;

			if (!pat[en] || len[en] > n - i || (!icase && h[i] != pat[en][0]))
				continue;
			if (en == KOF_TENC_BYTES)
				ok = at_bytes(h + i, pat[en], len[en], icase);
			else
				ok = at_units(h + i, pat[en], len[en], icase, en == KOF_TENC_UTF16BE ? 1u : 0u);
			/*
			 * ONE STRING, TWO READINGS: a UTF-16LE text after a zero byte reads, one byte
			 * earlier, as UTF-16BE ("\0K\0e" is BE "Ke" and, from the K, LE "Ke"). Zero
			 * padding before a string is the common case, so every wide string would be
			 * found twice. The LE reading one byte on is the one reported: the BE hit is
			 * dropped when it is there (the same choice the normaliser's endian pass makes).
			 */
			if (ok && en == KOF_TENC_UTF16BE && pat[KOF_TENC_UTF16LE] && len[KOF_TENC_UTF16LE] <= n - i - 1u &&
			    at_units(h + i + 1u, pat[KOF_TENC_UTF16LE], len[KOF_TENC_UTF16LE], icase, 0u))
				ok = 0;
			if (!ok)
				continue;
			hit->at = i;
			hit->len = len[en];
			hit->enc = (uint8_t)en;
			return 1;
		}
	}
	return 0;
}
