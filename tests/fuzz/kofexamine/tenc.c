/*
 * kofexamine/tenc - the text the Find dialog is given, and the object it searches: kof_tenc_find and kof_tenc_encode
 * (kofcore.h), what kofexamine/kv_find.c asks for every search. Byte 0 picks the encodings (low 3 bits, 0 = all) and the
 * case rule (bit 3), byte 1 the text's length, then the text (any bytes: invalid UTF-8 is what a paste can bring), then the
 * haystack.
 * Held: every hit lies inside the haystack, in an encoding that was asked for and was not skipped, with the length that
 * encoding gives the text, at increasing offsets; the bytes there ARE the text (checked against the encoder's own output,
 * folded by an oracle written here); a skipped encoding has a reason; an encoding accepted by the encoder has an even length
 * of at most four bytes a text byte; the names are never NULL.
 */
#include <string.h>

#include <kofcore.h>

#include "../../lib/fuzz_drv.h"

static void add(struct fz_corpus *c, const char *name, unsigned sel, const char *text, size_t tn, const char *hay, size_t hn)
{
	uint8_t buf[600];

	buf[0] = (uint8_t)sel;
	buf[1] = (uint8_t)tn;
	memcpy(buf + 2, text, tn);
	memcpy(buf + 2 + tn, hay, hn);
	fz_corpus_add(c, name, buf, 2u + tn + hn);
}

static void seeds(struct fz_corpus *c)
{
	static const char wide[] = "xxK\0e\0r\0n\0e\0l\0\0K\0e\0r\0n\0e\0lKernel";

	add(c, "ascii-all", 0, "Kernel", 6, wide, sizeof wide - 1u);
	add(c, "ascii-icase", 8, "kernel", 6, wide, sizeof wide - 1u);
	add(c, "viet-le", 2, "Vi\xe1\xbb\x87t", 6, "zV\0i\0\xc7\x1et\0z", 10);
	add(c, "surrogate-pair", 6, "\xf0\x9f\x98\x80", 4, "\x3d\xd8\x00\xde\xd8\x3d\xde\x00", 8);
	add(c, "invalid-utf8", 0, "\xff\xfe\xc0", 3, "\xff\xfe\xc0\xff\xfe", 5);
	add(c, "cut-at-end", 0, "AB", 2, "A\0B", 3);
}

static const char *const dict[] = { "\0", "\xc3\xa0", "\xe1\xbb\x87", "\xf0\x9f\x98\x80", "\xed\xa0\x80", NULL };

static uint8_t fold(uint8_t b)
{
	return b >= 'A' && b <= 'Z' ? (uint8_t)(b + 32) : b;
}

/* The oracle: are the n bytes at p the encoded text e, under the case rule (a UTF-16 unit folded only when both high bytes
 * are zero)? */
static int same(const uint8_t *p, const uint8_t *e, uint32_t n, unsigned enc, int icase)
{
	uint32_t k;

	for (k = 0; k < n; k++) {
		int lowpos = enc == KOF_TENC_BYTES || (enc == KOF_TENC_UTF16LE ? !(k & 1u) : (k & 1u));
		uint32_t hk = enc == KOF_TENC_UTF16LE ? k + 1u : k - 1u;
		int foldable = icase && lowpos && (enc == KOF_TENC_BYTES || (p[hk] == 0 && e[hk] == 0));

		if (foldable ? fold(p[k]) != fold(e[k]) : p[k] != e[k])
			return 0;
	}
	return 1;
}

static int run(struct fz_ctx *c, const uint8_t *in, size_t n)
{
	struct kof_tenc_find_req rq;
	struct kof_tenc_hit hit;
	uint8_t enc[KOF_TENC_N][4u * 255u];
	long elen[KOF_TENC_N];
	unsigned e, hits = 0;
	uint64_t last = 0;
	int first = 1;

	if (n < 2)
		return 0;
	memset(&rq, 0, sizeof rq);
	rq.encs = (uint8_t)((in[0] & 7u) ? (in[0] & 7u) : KOF_TENC_ALL);
	rq.icase = (uint8_t)((in[0] >> 3) & 1u);
	rq.text_n = in[1] <= n - 2u ? in[1] : n - 2u;
	rq.text = in + 2;
	rq.hay = kof_buf_make(in + 2 + rq.text_n, n - 2u - rq.text_n);
	for (e = 0; e < KOF_TENC_N; e++) {
		const char *why = NULL;

		elen[e] = kof_tenc_encode(rq.text, rq.text_n, (enum kof_tenc)e, enc[e], sizeof enc[e], &why);
		FZ_CHECK(c, elen[e] >= 0 || why != NULL, "a refusal without a reason");
		if (e != KOF_TENC_BYTES && elen[e] >= 0)
			FZ_CHECK(c, !(elen[e] & 1) && (size_t)elen[e] <= 4u * rq.text_n, "UTF-16 of an odd length or too long");
		FZ_CHECK(c, kof_tenc_name((enum kof_tenc)e) != NULL, "a NULL name");
		fz_digest(c, (uint64_t)elen[e] + e);
	}
	for (rq.from = 0; kof_tenc_find(&rq, &hit); rq.from = hit.at + 1u) {
		if (!fz_step(&c->steps, 1))
			break;
		FZ_CHECK(c, hit.enc < KOF_TENC_N && (rq.encs & KOF_TENC_BIT(hit.enc)) && !(hit.skipped & KOF_TENC_BIT(hit.enc)),
			 "a hit in an encoding not asked for, or skipped");
		if (hit.enc >= KOF_TENC_N)
			break;
		FZ_CHECK(c, elen[hit.enc] > 0 && hit.len == (uint32_t)elen[hit.enc], "a hit of the wrong length");
		FZ_CHECK(c, hit.at <= rq.hay.n && hit.len <= rq.hay.n - hit.at, "a hit outside the haystack");
		FZ_CHECK(c, first || hit.at > last, "hits not in increasing order");
		if (elen[hit.enc] > 0 && hit.len == (uint32_t)elen[hit.enc] && hit.at <= rq.hay.n && hit.len <= rq.hay.n - hit.at)
			FZ_CHECK(c, same(rq.hay.p + hit.at, enc[hit.enc], hit.len, hit.enc, rq.icase), "the bytes there are not the text");
		FZ_CHECK(c, !hit.skipped || hit.why != NULL, "skipped without a reason");
		fz_digest(c, hit.at << 4 ^ hit.enc ^ (uint64_t)hit.skipped << 2);
		last = hit.at;
		first = 0;
		hits++;
	}
	fz_digest(c, hits);
	return 0;
}

FZ_ADAPTER(kx_tenc, .name = "kofexamine/tenc", .covers = "kof_tenc_find kof_tenc_encode kof_tenc_name", .shape = FZ_REQ,
	   .seeds = seeds, .dict = dict, .run = run);
