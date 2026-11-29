/*
 * delphi_xjoin - the Delphi worm whose infected files end in enc("xJoinFt"), through the whole engine
 * (bases/decoders/delphi_xjoin_00.c, kofmod/delphi.h). Everything is built from bytes here; the two samples the module
 * was written against are a measurement only (see the patch's report), never a fixture.
 *
 * The cipher is written out here a second time on purpose, as the ENCRYPTING side (the program's sub_64A004), so the
 * module's decryption is checked against an independent writer: c1 = 21(v%10) + 2((3k-2)%27 + v/100) + 12,
 * c2 = 13(v%10) + 3((3k-1)%37 + (v/10)%10) + 2, c3 = (3k)%78 + prev/10 + 14(v%10+1) + noise; a value 0x80..0x9f is
 * stored as its CP1252 character in a UTF-16 literal.
 *
 * WHAT IS ASSERTED
 *   STRINGS     a PE32 with an .itext section and UnicodeString literal records - plain text, ciphertexts (one with
 *               a CP1252-mapped unit, one in the code section, which the view keeps verbatim), a ciphertext of a
 *               non-printable text, a record longer than 0x4000 units, a record cut by the end of the file - gives
 *               NO child but its own normalised view (owner, 2026-11-19: the strings are not an unpacked object; the
 *               norm is decrypt, then norm). The view is BYTE FOR BYTE the view of the same file with every record
 *               that decrypts already holding its plaintext, narrowed (the rest of the record zero): one transform,
 *               decrypt first, and nothing outside a record changed. The plaintexts are in it, narrowed - every
 *               record, the one in the kept code section and the ones under the run floor too (owner, 2026-11-20). Two designs
 *               before were a derived copy of the PE (it ended the root's chain) and a text child of lines.
 *   GATES       no .itext: nothing. No literal that decrypts to "xJoinFt" (the family's marker): nothing.
 *   INFECTION   [worm copy][original][u32 len][enc("xJoinFt")]: the worm copy and the 25-byte trailer are marked BODY on
 *               the file, the worm copy and the original come out as children byte for byte, and the worm copy's own
 *               view is the view of its decrypted bytes. A length field that does not fit: no mark, no child.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../../libkofeng/kofeng.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

#define BASE      0x400000u
#define TEXT_OFF  0x400u
#define ITEXT_OFF 0x600u
#define DATA_OFF  0x800u
#define DATA_LEN  0x1000u
#define PE_LEN    (DATA_OFF + DATA_LEN)
#define BIG       (3u * PE_LEN + 4096u)

static void p16(uint8_t *b, uint32_t at, uint32_t v)
{
	b[at] = (uint8_t)v;
	b[at + 1u] = (uint8_t)(v >> 8);
}

static void p32(uint8_t *b, uint32_t at, uint32_t v)
{
	p16(b, at, v & 0xffffu);
	p16(b, at + 2u, v >> 16);
}

static void sec(uint8_t *f, uint32_t at, const char *name, uint32_t rva, uint32_t off, uint32_t len, uint32_t ch)
{
	memcpy(f + at, name, strlen(name));
	p32(f, at + 8, len);
	p32(f, at + 12, rva);
	p32(f, at + 16, len);
	p32(f, at + 20, off);
	p32(f, at + 36, ch);
}

/* A PE32: .text, then `second` (".itext" for a Delphi program), then .data. */
static void pe32(uint8_t *f, const char *second, uint8_t fill)
{
	const uint32_t o = 0x98u, s = o + 0xe0u;

	memset(f, 0, PE_LEN);
	f[0] = 'M';
	f[1] = 'Z';
	p32(f, 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	p16(f, 0x84, 0x014c);
	p16(f, 0x86, 3);
	p16(f, 0x94, 0xe0);
	p16(f, 0x96, 0x0102);
	p16(f, o, 0x010b);
	p32(f, o + 16, 0x1000);
	p32(f, o + 20, 0x1000);
	p32(f, o + 24, 0x3000);
	p32(f, o + 28, BASE);
	p32(f, o + 32, 0x1000);
	p32(f, o + 36, 0x200);
	p16(f, o + 40, 6);
	p16(f, o + 48, 6);
	p32(f, o + 56, 0x5000);
	p32(f, o + 60, 0x400);
	p16(f, o + 68, 2);
	p32(f, o + 92, 16);
	sec(f, s, ".text", 0x1000, TEXT_OFF, 0x200, 0x60000020u);
	sec(f, s + 40u, second, 0x2000, ITEXT_OFF, 0x200, 0x60000020u);
	sec(f, s + 80u, ".data", 0x3000, DATA_OFF, DATA_LEN, 0xc0000040u);
	memset(f + TEXT_OFF, fill, 0x200);
	f[TEXT_OFF] = 0xc3;
}

/* ---- the encrypting side ---------------------------------------------------------------------------------- */

static const uint16_t cp1252[32] = {
	0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
	0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178 };

/* The values of enc(text); `seed` picks the noise. Returns the count (3 a character). */
static unsigned enc(const char *text, unsigned seed, uint32_t *out)
{
	unsigned k, n = (unsigned)strlen(text), prev = 0;

	for (k = 1; k <= n; k++) {
		unsigned v = (uint8_t)text[k - 1u];

		seed = seed * 1103515245u + 12345u;
		out[3 * k - 3] = 21u * (v % 10u) + 2u * ((3u * k - 2u) % 27u + v / 100u) + 12u;
		out[3 * k - 2] = 13u * (v % 10u) + 3u * ((3u * k - 1u) % 37u + (v / 10u) % 10u) + 2u;
		out[3 * k - 1] = (3u * k) % 78u + prev / 10u + 14u * (v % 10u + 1u) + (seed >> 16) % 12u;
		prev = v;
	}
	return 3u * n;
}

/* A UnicodeString record at f[at]: the head, Length, the units, a zero unit. Returns the offset after it, 4-aligned. */
static uint32_t ustr(uint8_t *f, uint32_t at, const uint32_t *u, uint32_t n)
{
	static const uint8_t head[8] = { 0xb0, 0x04, 0x02, 0x00, 0xff, 0xff, 0xff, 0xff };
	uint32_t i;

	memcpy(f + at, head, 8);
	p32(f, at + 8u, n);
	for (i = 0; i < n; i++)
		p16(f, at + 12u + 2u * i, u[i] >= 0x80u && u[i] < 0xa0u && cp1252[u[i] - 0x80u] ? cp1252[u[i] - 0x80u] : u[i]);
	return (at + 12u + 2u * n + 2u + 3u) & ~3u;
}

static uint32_t ustr_text(uint8_t *f, uint32_t at, const char *s)
{
	uint32_t u[64], i, n = (uint32_t)strlen(s);

	for (i = 0; i < n; i++)
		u[i] = (uint8_t)s[i];
	return ustr(f, at, u, n);
}

/* What the record at `at` holds once decrypted AND narrowed by the view: the plaintext packed left, every other byte
 * of the record zero (kof_exe_unwide's layout). */
static void narrow_rec(uint8_t *f, uint32_t at, const char *s)
{
	uint32_t n = (uint32_t)strlen(s), units;

	units = (uint32_t)f[at + 8u] | (uint32_t)f[at + 9u] << 8 | (uint32_t)f[at + 10u] << 16 | (uint32_t)f[at + 11u] << 24;
	memset(f + at + 12u, 0, 2u * units);
	memcpy(f + at + 12u, s, n);
}

/*
 * THE PROGRAM. `marker` puts enc("xJoinFt") among the literals. `f` is the file; `narrow`, when given, the same file
 * with every record that decrypts holding its plaintext, narrowed - what the view must be made from.
 */
static const char *const secret[] = { "xJoinFt", "C:\\Windows\\system.ini", "https://", "Svchost" };

static void program(uint8_t *f, uint8_t *narrow, const char *second, int marker)
{
	uint32_t at = DATA_OFF, u[256], n, i, rec[4] = { 0 }, zz;
	static const uint8_t head[8] = { 0xb0, 0x04, 0x02, 0x00, 0xff, 0xff, 0xff, 0xff };

	pe32(f, second, 0x90);
	at = ustr_text(f, at, "Hello, plain");                  /* not a ciphertext: left alone */
	at = ustr_text(f, at, "abcdef");                        /* 6 units, still not one */
	for (i = marker ? 0u : 1u; i < 4u; i++) {
		unsigned seed = 7u + i;

		n = enc(secret[i], seed, u);
		/* the third one has a unit stored as its CP1252 character: re-encrypt until a value lands on one */
		while (i == 2u && seed < 5000u) {
			unsigned j, hit = 0;

			for (j = 0; j < n; j++)
				hit |= u[j] >= 0x80u && u[j] < 0xa0u && cp1252[u[j] - 0x80u];
			if (hit)
				break;
			n = enc(secret[i], ++seed, u);
		}
		/* the last one in the code section, which the view keeps as the file has it - so the plaintext must be put
		 * back there over the kept bytes, not the ciphertext */
		if (i == 3u) {
			rec[i] = TEXT_OFF + 0x40u;
			(void)ustr(f, rec[i], u, n);
			continue;
		}
		rec[i] = at;
		at = ustr(f, at, u, n);
	}
	/* a ciphertext with one unit changed (the second character's c3, +20): it no longer inverts, so it stays. NOTE: the
	 * c3 window check alone cannot be isolated by a test - a c3 outside 0..13 of noise moves d0 and then c1 or c2 fails
	 * first (measured: the mutant that drops the window check survives this whole file) */
	n = enc("Wininit", 5u, u);
	u[5] += 20u;
	at = ustr(f, at, u, n);
	/* the ciphertext of a text with a control character: it decrypts and is not printable, so it stays */
	n = enc("bad\x01text", 3u, u);
	at = ustr(f, at, u, n);
	/* a Length over 0x4000: not a record */
	zz = at;
	at = ustr_text(f, at, "zz");
	p32(f, zz + 8u, 0x4001u);
	/* a record cut by the end of the file: its Length runs past it */
	memcpy(f + PE_LEN - 16u, head, 8);
	p32(f, PE_LEN - 8u, 100);
	if (!narrow)
		return;
	memcpy(narrow, f, PE_LEN);
	for (i = marker ? 0u : 1u; i < 4u; i++)
		narrow_rec(narrow, rec[i], secret[i]);
}

/* ---- the scan --------------------------------------------------------------------------------------------- */

struct seen {
	char name[256];
	uint8_t *b;
	uint64_t n;
	struct kof_infected inf[KOF_MAX_INFECTED];
	uint32_t n_inf;
};

static struct seen obj[16], view[8];
static unsigned n_obj, n_norm_root, n_norm;

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	(void)user;
	if (strstr(name, ":norm")) {
		const char *a = strstr(name, "//");

		if (n_norm < 8u) {
			snprintf(view[n_norm].name, sizeof view[n_norm].name, "%s", name);
			view[n_norm].b = malloc(len ? (size_t)len : 1u);
			if (view[n_norm].b && bytes)
				memcpy(view[n_norm].b, bytes, (size_t)len);
			view[n_norm].n = len;
		}
		n_norm++;
		n_norm_root += a && !strstr(a + 2, "//");       /* the file's own view: one level down */
		return 0;
	}
	if (n_obj >= 16u)
		return 0;
	snprintf(obj[n_obj].name, sizeof obj[n_obj].name, "%s", name);
	obj[n_obj].b = malloc(len ? (size_t)len : 1u);
	if (obj[n_obj].b && bytes)
		memcpy(obj[n_obj].b, bytes, (size_t)len);
	obj[n_obj].n = len;
	obj[n_obj].n_inf = res ? res->n_infected : 0u;
	if (res && res->n_infected)
		memcpy(obj[n_obj].inf, res->infected, sizeof obj[n_obj].inf);
	n_obj++;
	return 0;
}

static void clear(void)
{
	unsigned i;

	for (i = 0; i < n_obj; i++)
		free(obj[i].b);
	for (i = 0; i < n_norm && i < 8u; i++)
		free(view[i].b);
	n_obj = 0;
	n_norm = n_norm_root = 0;
}

static int scan(kof_scanner *sc, const char *path, const uint8_t *f, uint64_t n)
{
	struct kof_scan_option opt;
	FILE *fp = fopen(path, "wb");

	clear();
	if (!fp || fwrite(f, 1, (size_t)n, fp) != (size_t)n) {
		if (fp)
			fclose(fp);
		return 0;
	}
	fclose(fp);
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 8u << 20;
	opt.max_resident_bytes = 64u << 20;
	opt.max_object_bytes = 8u << 20;
	return kscan_path(sc, path, &opt, on_object, NULL) >= 0;
}

static const struct seen *root(void)
{
	unsigned i;

	for (i = 0; i < n_obj; i++)
		if (!strstr(obj[i].name, "//"))
			return &obj[i];
	return NULL;
}

static unsigned kids(void)
{
	unsigned i, k = 0;

	for (i = 0; i < n_obj; i++)
		k += strstr(obj[i].name, "//") != NULL;
	return k;
}

static const struct seen *kid_equal(const uint8_t *b, uint64_t n)
{
	unsigned i;

	for (i = 0; i < n_obj; i++)
		if (strstr(obj[i].name, "//") && obj[i].n == n && !memcmp(obj[i].b, b, (size_t)n))
			return &obj[i];
	return NULL;
}

/* The view whose name has `levels` "//" in it (1: the file's own), copied out: `*n` bytes, NULL when there is none. */
static uint8_t *view_copy(unsigned levels, uint64_t *n)
{
	unsigned i;

	for (i = 0; i < n_norm && i < 8u; i++) {
		const char *a = view[i].name;
		unsigned k = 0;

		while ((a = strstr(a, "//")) != NULL) {
			k++;
			a += 2;
		}
		if (k == levels && view[i].b) {
			uint8_t *c = malloc(view[i].n ? (size_t)view[i].n : 1u);

			if (c)
				memcpy(c, view[i].b, (size_t)view[i].n);
			*n = view[i].n;
			return c;
		}
	}
	return NULL;
}

static int holds(const uint8_t *b, uint64_t n, const char *s)
{
	return b && memmem(b, (size_t)n, s, strlen(s)) != NULL;
}

/* The same, as the UTF-16LE text a record holds. */
static int holds_wide(const uint8_t *b, uint64_t n, const char *s)
{
	uint8_t w[128];
	size_t i, k = strlen(s);

	for (i = 0; i < k && i < 64u; i++) {
		w[2u * i] = (uint8_t)s[i];
		w[2u * i + 1u] = 0;
	}
	return b && memmem(b, (size_t)n, w, 2u * i) != NULL;
}

/* A child that is a PE: a second copy of a program */
static int kid_mz(void)
{
	unsigned i;

	for (i = 0; i < n_obj; i++)
		if (strstr(obj[i].name, "//") && obj[i].n >= 2u && obj[i].b[0] == 'M' && obj[i].b[1] == 'Z')
			return 1;
	return 0;
}

static uint32_t trailer(uint8_t *f, uint32_t at, uint32_t size_field, const char *marker)
{
	uint32_t u[32], n = enc(marker, 11u, u), i;

	p32(f, at, size_field);
	for (i = 0; i < n; i++) {
		if (u[i] > 255u) {
			printf("  FAIL a trailer value over 255\n");
			failures++;
		}
		f[at + 4u + i] = (uint8_t)u[i];
	}
	return at + 4u + n;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	const char *path = "build/test/delphi_xjoin.tmp";
	static uint8_t f[BIG], narrow[BIG], orig[PE_LEN];
	kof_engine *eng = keng_open(db);
	kof_scanner *sc;
	uint8_t *got = NULL, *want = NULL;
	uint64_t got_n = 0, want_n = 0;
	uint32_t n, worm, m, i;

	if (!eng) {
		printf("delphi_xjoin: no database at %s\n", db);
		return 1;
	}
	sc = kscan_new(eng);
	if (!sc) {
		keng_close(eng);
		return 1;
	}

	/* STRINGS: no child; the file's one view is the view of its decrypted bytes */
	program(f, narrow, ".itext", 1);
	CK(scan(sc, path, f, PE_LEN));
	CK(kids() == 0u && !kid_mz());
	CK(n_norm_root == 1u && n_norm == 1u);
	CK(root() && root()->n_inf == 0u && root()->n == PE_LEN && !memcmp(root()->b, f, PE_LEN));    /* the file is not changed */
	got = view_copy(1u, &got_n);
	/*
	 * EVERY DECLARED RECORD IS NARROWED, IN THE KEPT CODE SECTION TOO (owner, 2026-11-20: "cái đấy là string đã decrypt
	 * thì phải ghi vào chứ"). The view is BYTE FOR BYTE the view of the same file with every record holding its
	 * plaintext already narrowed (packed left, the rest of the record zero): the record in .text is narrowed although
	 * .text is kept verbatim, "xJoinFt" and "Svchost" are narrowed although they are under the run floor, and no byte
	 * outside a record differs from what the view made of the file before. Before the fix: the .text record stayed wide.
	 */
	CK(scan(sc, path, narrow, PE_LEN));
	CK(kids() == 0u && n_norm == 1u);
	want = view_copy(1u, &want_n);
	CK(got && want && got_n == want_n && !memcmp(got, want, (size_t)got_n));
	for (i = 0; i < 4u; i++)
		CK(holds(got, got_n, secret[i]) && !holds_wide(got, got_n, secret[i]));
	free(got);
	free(want);
	got = want = NULL;

	/* GATES */
	program(f, NULL, ".itexx", 1);
	CK(scan(sc, path, f, PE_LEN));
	CK(kids() == 0u);
	CK(n_norm == 1u && (got = view_copy(1u, &got_n)) != NULL && !holds(got, got_n, secret[1]));
	free(got);
	got = NULL;
	program(f, NULL, ".itext", 0);
	CK(scan(sc, path, f, PE_LEN));
	CK(kids() == 0u);
	CK(n_norm == 1u && (got = view_copy(1u, &got_n)) != NULL && !holds(got, got_n, secret[1]));
	free(got);
	got = NULL;

	/* INFECTION: [worm copy][original][u32 len][enc("xJoinFt")] */
	program(f, narrow, ".itext", 1);
	worm = trailer(f, PE_LEN, PE_LEN, "xAF0005");          /* the worm copy's own trailer */
	(void)trailer(narrow, PE_LEN, PE_LEN, "xAF0005");
	CK(scan(sc, path, narrow, worm));                       /* the worm copy alone, decrypted: what its view must be */
	want = view_copy(1u, &want_n);
	pe32(orig, ".rdata", 0x55);
	memcpy(orig + DATA_OFF, "the host program, intact", 24);
	m = PE_LEN;
	memcpy(f + worm, orig, m);
	n = trailer(f, worm + m, m, "xJoinFt");
	CK(scan(sc, path, f, n));
	CK(root() && root()->n_inf == 2u);
	if (root() && root()->n_inf == 2u) {
		const struct seen *r = root();

		CK(r->inf[0].off == 0 && r->inf[0].len == worm && r->inf[0].kind == KOF_INF_BODY);
		CK(r->inf[1].off == n - 25u && r->inf[1].len == 25u && r->inf[1].kind == KOF_INF_BODY);
	}
	CK(kid_equal(f, worm) != NULL);                         /* the worm copy */
	CK(kid_equal(orig, m) != NULL);                         /* the original, byte for byte */
	CK(kids() == 2u);
	got = NULL;
	for (i = 0; i < n_norm && i < 8u; i++)                  /* the worm copy's view: that of its decrypted bytes */
		if (want && view[i].n == want_n && !memcmp(view[i].b, want, (size_t)want_n))
			got = view[i].b;
	CK(got != NULL);
	free(want);
	want = NULL;
	got = NULL;
	if (failures) {
		for (i = 0; i < n_obj; i++)
			printf("  object %s  %llu bytes\n", obj[i].name, (unsigned long long)obj[i].n);
		for (i = 0; i < n_norm && i < 8u; i++)
			printf("  view %s  %llu bytes\n", view[i].name, (unsigned long long)view[i].n);
	}

	/* a length field that does not fit: nothing */
	p32(f, n - 25u, n);
	CK(scan(sc, path, f, n));
	CK(root() && root()->n_inf == 0u && kids() == 0u);

	clear();
	remove(path);
	kscan_free(sc);
	keng_close(eng);
	printf("delphi_xjoin: %s\n", failures ? "FAILED" : "ok");
	return failures != 0;
}
