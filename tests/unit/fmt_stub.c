/*
 * fmt_stub - the formats this build RECOGNISES and does not read (owner, 2026-11-23: "tạo luôn sniff cho các dạng file py
 * bytecode, dex ... chỉ tạo dummy ... gọi báo unsupported"): KOF_FMT_PYC and KOF_FMT_DEX, rows whose parse takes the object and
 * whose `unsupported` mark makes the result read KOF_BROKEN_UNSUPPORTED, and the picture formats, identified as the existing
 * KOF_FMT_IMAGE. Bytes built here; no sample is read.
 *
 *   SNIFF   per format: a valid header, the same header truncated, and a near miss (one field the sniff checks, wrong).
 *   ORDER   the first row that accepts, as sx_identify walks them: "GIF89a;<?php" is a script (the image row is below the
 *           script row), a PNG with a zip glued on is the zip (every new row is below the containers).
 *   SCAN    a .pyc and a .dex read UNSUPPORTED; a picture reads clean; none is offered to the interpreter (kof_stats.heur_emu),
 *           while an unclaimed blob is - the control that shows the counter can move.
 *   CH-1    a zip of 600 small pictures at --heur 2: no member reads LIMIT and limit_hits stays 0. Before, every member was
 *           KOF_FMT_UNKNOWN, each took one of the tree's 512 runs (KOF_SCAN_EMU_MAX), and the members past it read LIMIT
 *           (measured on four APKs, review_child/out/mixed_h2.tsv, 2026-11-23).
 *
 * Why the old tests missed it: (a) no test scanned a picture, a .pyc or a .dex at --heur 2, and no test counted the interpreter's
 * runs on a container's members.
 *
 * usage: fmt_stub
 */
#define _GNU_SOURCE
#include "hostile_engine.h"
#include "../../libkofeng/analyzers/parsers/kofformat.h"

static kof_engine *eng;

/* ---- the bytes ------------------------------------------------------------------------------------------------------- */

/* A CPython 3.12 module (magic 3531, PEP 552 flags 0, then a code object 'c' | FLAG_REF), `n` bytes. */
static size_t mk_pyc(uint8_t *b, size_t n, uint32_t magic, uint32_t flags, size_t hdr)
{
	memset(b, 0x11, n);
	b[0] = (uint8_t)magic;
	b[1] = (uint8_t)(magic >> 8);
	b[2] = 0x0d;
	b[3] = 0x0a;
	if (hdr == 16u) {
		b[4] = (uint8_t)flags;
		b[5] = (uint8_t)(flags >> 8);
		b[6] = (uint8_t)(flags >> 16);
		b[7] = (uint8_t)(flags >> 24);
	}
	b[hdr] = 0xe3;
	return n;
}

static size_t mk_dex(uint8_t *b, size_t n, uint32_t hsize)
{
	memset(b, 0x22, n);
	memcpy(b, "dex\n035\0", 8u);
	b[0x24] = (uint8_t)hsize;
	b[0x25] = (uint8_t)(hsize >> 8);
	b[0x26] = 0;
	b[0x27] = 0;
	b[0x28] = 0x78;
	b[0x29] = 0x56;
	b[0x2a] = 0x34;
	b[0x2b] = 0x12;
	return n;
}

static size_t mk_png(uint8_t *b, size_t n)
{
	static const uint8_t h[16] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 'I', 'H', 'D', 'R' };
	size_t i;

	for (i = 0; i < n; i++)
		b[i] = (uint8_t)(i * 37u + 11u);
	memcpy(b, h, sizeof h);
	return n;
}

/* The first row whose sniff accepts, in the table's order - sx_identify's walk without the parse (every row here parses what
 * its sniff took). */
static uint8_t first_row(const uint8_t *b, size_t n)
{
	uint32_t k, nr;
	const struct kof_parser *p = kof_parser_list(&nr);

	for (k = 0; k < nr; k++)
		if (p[k].sniff(kof_buf_make(b, n)))
			return p[k].format;
	return KOF_FMT_UNKNOWN;
}

static int sniff(uint8_t fmt, const uint8_t *b, size_t n)
{
	const struct kof_parser *p = kof_parser_of(fmt);

	return p && p->sniff(kof_buf_make(b, n));
}

static void t_sniffs(void)
{
	uint8_t b[512];
	size_t n;

	/* Python: 3.12 (16-byte header), 3.5 (12), 2.7 (8) - valid, truncated, near miss */
	n = mk_pyc(b, 64, 3531u, 0, 16);
	CK(sniff(KOF_FMT_PYC, b, n) && first_row(b, n) == KOF_FMT_PYC, "pyc 3.12 is identified");
	CK(!sniff(KOF_FMT_PYC, b, 16), "pyc 3.12 cut at its header is not (nothing after it)");
	mk_pyc(b, 64, 3531u, 0x10u, 16);
	CK(!sniff(KOF_FMT_PYC, b, 64), "pyc 3.12 with flags 0x10 (PEP 552 has two bits) is not");
	mk_pyc(b, 64, 3531u, 0, 16);
	b[16] = 0x64;
	CK(!sniff(KOF_FMT_PYC, b, 64), "pyc 3.12 whose body is not a code object is not");
	n = mk_pyc(b, 64, 3351u, 0, 12);
	CK(sniff(KOF_FMT_PYC, b, n), "pyc 3.5 (12-byte header) is identified");
	n = mk_pyc(b, 64, 62211u, 0, 8);
	CK(sniff(KOF_FMT_PYC, b, n), "pyc 2.7 (8-byte header) is identified");
	mk_pyc(b, 64, 0x6261u, 0, 8);         /* "ab\r\n": a two-character CRLF line */
	CK(!sniff(KOF_FMT_PYC, b, 64), "a CRLF text line with a 'c' at 8 is not a pyc");
	CK(!sniff(KOF_FMT_PYC, b, 3), "three bytes are not a pyc");

	/* DEX */
	n = mk_dex(b, 0x200, 0x70u);
	CK(sniff(KOF_FMT_DEX, b, n) && first_row(b, n) == KOF_FMT_DEX, "dex is identified");
	CK(!sniff(KOF_FMT_DEX, b, 0x6f), "dex cut inside its header is not");
	mk_dex(b, 0x200, 0x71u);
	CK(!sniff(KOF_FMT_DEX, b, 0x200), "dex whose header_size is not 0x70 is not");
	mk_dex(b, 0x200, 0x70u);
	b[5] = 'x';
	CK(!sniff(KOF_FMT_DEX, b, 0x200), "dex whose version is not three digits is not");

	/* pictures */
	n = mk_png(b, 256);
	CK(sniff(KOF_FMT_IMAGE, b, n) && first_row(b, n) == KOF_FMT_IMAGE, "png is an image");
	CK(!sniff(KOF_FMT_IMAGE, b, 15), "png cut before its IHDR is not");
	b[12] = 'X';
	CK(!sniff(KOF_FMT_IMAGE, b, n), "png whose first chunk is not IHDR is not");
	memset(b, 0x33, 64);
	b[0] = 0xff; b[1] = 0xd8; b[2] = 0xff; b[3] = 0xe0;
	CK(sniff(KOF_FMT_IMAGE, b, 64), "jpeg is an image");
	b[3] = 0x10;
	CK(!sniff(KOF_FMT_IMAGE, b, 64), "jpeg whose first marker is not one is not");
	CK(!sniff(KOF_FMT_IMAGE, b, 3), "three bytes of jpeg are not");
	memset(b, 0, 64);
	memcpy(b, "GIF89a", 6);
	CK(sniff(KOF_FMT_IMAGE, b, 64), "gif is an image");
	CK(!sniff(KOF_FMT_IMAGE, b, 12), "gif cut inside its screen descriptor is not");
	memcpy(b, "GIF88a", 6);
	CK(!sniff(KOF_FMT_IMAGE, b, 64), "GIF88a is not");
	memset(b, 0, 64);
	memcpy(b, "RIFF\x20\0\0\0WEBPVP8 ", 16);
	CK(sniff(KOF_FMT_IMAGE, b, 64), "webp is an image");
	memcpy(b + 8, "WAVE", 4);
	CK(!sniff(KOF_FMT_IMAGE, b, 64), "a RIFF that is not WEBP is not");
	memset(b, 0, 64);
	b[0] = 'B'; b[1] = 'M'; b[10] = 54; b[14] = 40;
	CK(sniff(KOF_FMT_IMAGE, b, 64), "bmp is an image");
	b[14] = 41;
	CK(!sniff(KOF_FMT_IMAGE, b, 64), "bmp with an unknown DIB size is not");
	b[14] = 40; b[6] = 1;
	CK(!sniff(KOF_FMT_IMAGE, b, 64), "bmp whose reserved word is not zero is not");
	CK(!sniff(KOF_FMT_IMAGE, b, 25), "bmp cut inside its headers is not");
}

static void t_order(void)
{
	static const char poly[] = "GIF89a;<?php system($_GET['c']); ?>\n";
	struct he_w z = { 0 };
	struct he_member m = { "a.txt", "member text that is no format at all", 37 };
	uint8_t png[256];

	CK(first_row((const uint8_t *)poly, sizeof poly - 1u) == KOF_FMT_SCRIPT, "GIF89a;<?php stays a script (%u)",
	   first_row((const uint8_t *)poly, sizeof poly - 1u));
	mk_png(png, sizeof png);
	he_put(&z, png, sizeof png);
	he_zip(&z, &m, 1);
	CK(!z.oom && first_row(z.p, z.n) == KOF_FMT_ZIP, "a png with a zip glued on is the zip (%u)", first_row(z.p, z.n));
	he_free(&z);
}

/* ---- the scan -------------------------------------------------------------------------------------------------------- */

struct seen {
	unsigned objects, unsupported, limit, other_broken;
};

static int on_obj(const char *name, const void *b, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = (struct seen *)user;

	(void)name; (void)b; (void)len;
	s->objects++;
	if (res->broken == KOF_BROKEN_UNSUPPORTED)
		s->unsupported++;
	else if (res->broken == KOF_BROKEN_LIMIT)
		s->limit++;
	else if (res->broken)
		s->other_broken++;
	return 0;
}

static uint64_t scan(const void *p, size_t n, struct seen *s, uint64_t *limit_hits)
{
	struct kof_scan_option o = he_opt();
	kof_scanner *sc;
	uint64_t emu;

	memset(s, 0, sizeof *s);
	o.heur_level = 2;
	o.emu_use = KOF_EMU_AUTO;
	if (!eng)
		eng = keng_open(HE_DB);
	sc = eng ? kscan_new(eng) : NULL;
	if (!sc)
		return UINT64_MAX;
	(void)kscan_bytes(sc, p, n, "o.bin", &o, on_obj, s);
	emu = kscan_stats(sc)->heur_emu;
	if (limit_hits)
		*limit_hits = kscan_stats(sc)->limit_hits;
	kscan_free(sc);
	return emu;
}

static void t_scan(void)
{
	static uint8_t b[8192];
	struct seen s;
	uint64_t emu;
	size_t i;

	for (i = 0; i < sizeof b; i++)
		b[i] = (uint8_t)(he_next() >> 24);
	emu = scan(b, sizeof b, &s, NULL);
	CK(emu != UINT64_MAX, "the database %s opens and a scanner is made", HE_DB);
	CK(emu >= 1u && emu != UINT64_MAX, "control: an unclaimed blob is offered to the interpreter (heur_emu %llu)", (unsigned long long)emu);

	mk_pyc(b, sizeof b, 3531u, 0, 16);
	emu = scan(b, sizeof b, &s, NULL);
	CK(s.objects == 1 && s.unsupported == 1, "a pyc reads UNSUPPORTED (%u of %u)", s.unsupported, s.objects);
	CK(emu == 0, "a pyc is not offered to the interpreter (heur_emu %llu)", (unsigned long long)emu);

	mk_dex(b, sizeof b, 0x70u);
	emu = scan(b, sizeof b, &s, NULL);
	CK(s.objects == 1 && s.unsupported == 1, "a dex reads UNSUPPORTED (%u of %u)", s.unsupported, s.objects);
	CK(emu == 0, "a dex is not offered to the interpreter (heur_emu %llu)", (unsigned long long)emu);

	mk_png(b, sizeof b);
	emu = scan(b, sizeof b, &s, NULL);
	CK(s.objects == 1 && s.unsupported == 0 && s.limit == 0 && s.other_broken == 0, "a png reads clean (%u/%u/%u)",
	   s.unsupported, s.limit, s.other_broken);
	CK(emu == 0, "a png is not offered to the interpreter (heur_emu %llu)", (unsigned long long)emu);
}

/* CH-1: 600 pictures in one zip, more than the tree's KOF_SCAN_EMU_MAX runs. */
static void t_ch1(void)
{
	enum { N = 600 };
	static uint8_t pic[N][96];
	static char names[N][16];
	static struct he_member m[N];
	struct he_w z = { 0 };
	struct seen s;
	uint64_t lh = 0, emu;
	unsigned i;

	for (i = 0; i < N; i++) {
		mk_png(pic[i], sizeof pic[i]);
		pic[i][40] = (uint8_t)i;
		pic[i][41] = (uint8_t)(i >> 8);
		snprintf(names[i], sizeof names[i], "r/%u.png", i);
		m[i].name = names[i];
		m[i].data = pic[i];
		m[i].len = (uint32_t)sizeof pic[i];
	}
	he_zip(&z, m, N);
	CK(!z.oom, "the zip was written");
	emu = scan(z.p, z.n, &s, &lh);
	CK(s.objects == N + 1u, "every member was scanned (%u objects)", s.objects);
	CK(s.limit == 0 && lh == 0, "no member reads LIMIT (%u, limit_hits %llu)", s.limit, (unsigned long long)lh);
	CK(emu == 0, "no picture took a run of the interpreter (heur_emu %llu)", (unsigned long long)emu);
	he_free(&z);
}

int main(void)
{
	t_sniffs();
	t_order();
	t_scan();
	t_ch1();
	if (eng)
		keng_close(eng);
	printf("fmt_stub: %u checks, %u failed\n", he_checks, he_fails);
	return he_fails ? 1 : 0;
}
