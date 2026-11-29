/*
 * zip_member_facts - what a zip states about each member, held to the bytes the engine opens: the zip64 extra field of a
 * central record (DF-1), the CRC-32 of a member (DF-2) and the end record (DF-5). Archives built byte by byte here; no
 * file is read or written.
 *
 *   DF-1  kof_zip_parse took a member's local header offset and sizes from the 32 bit slots only. A slot of 0xffffffff
 *         says "the value is in the 0x0001 extra" (APPNOTE 4.5.3), as zipfile's force_zip64, Info-ZIP and 7-Zip write
 *         it; the member was placed at 4 GiB, nothing opened and the root read Damaged. Rows: every saturation
 *         pattern opens to its bytes (stored and deflate, so csize != usize tells the field order), an unknown subfield
 *         before the 0x0001 one is stepped over, and a hostile extra (none, cut, shorter than the saturated slots,
 *         empty, an offset past the end, an offset past INT64_MAX) opens nothing of that member and the root says
 *         DAMAGED. The "short" row puts the right offset just after the extra, so a reader that does not hold the
 *         subfield to its own size, or the subfield to the area, opens the member and fails here.
 *         Why the old tests missed it: (a) the per-entry extra was never read by anything; the zip64 rows of
 *         ctr_valid / zip_cd_arith saturate only the END record.
 *   DF-2  the CRC-32 a central record states was read and never compared: a member whose bytes changed was scanned as
 *         if whole. Rows: a stored and a deflate member each with one byte flipped are still opened, ARE the flipped
 *         bytes, and their own object reads DAMAGED while the sibling reads clean; a member behind a data descriptor
 *         (local CRC 0) is clean; a member cut by its own object cap reads LIMIT, and a prefix the tree's budget cut is
 *         not DAMAGED (the CRC is of the whole member).
 *         Why the old tests missed it: (c) the container tests checked a member's bytes and "not broken", and their
 *         writer (ctr_writers.h cw_zip) wrote CRC 0 for every member, so nothing could have noticed.
 *   DF-5  NO_EOCD was not among zip's damage bits: a zip cut before its end record was one clean object with no member.
 *         Rows: the end record stripped, its signature damaged: the root reads DAMAGED; the intact archive is clean.
 *         Why the old tests missed it: (b) the NOEND lie of the writers was only asked "no crash, no member".
 *
 * Every case runs in a forked child with an alarm.
 *
 * usage: zip_member_facts
 */
#define _GNU_SOURCE
#include "hostile_engine.h"
#include "../lib/ctr_writers.h"
#include "../lib/ctr_scan.h"
#include "../../libkofeng/scanners/scan.h"
#include "../../libkofeng/scanners/scan_state.h"
#include "../../libkofeng/scanners/objctx_int.h"
#include "../../libkofeng/analyzers/parsers/containers/zip_parse.h"
#include "../../libkofeng/analyzers/parsers/kofformat.h"
#include <kofmod/kofsig.h>
#include <kofmod/lha.h>
#include <kofmod/arj.h>
#include <kofmod/cab.h>
#include <kofmod/chm.h>
#include <kofmod/tar.h>

/* How the 0x0001 extra of a central record is written. */
enum xm {
	X_GOOD = 0, X_UNKNOWN_FIRST, X_NONE, X_CUT, X_SHORT, X_ZERO, X_PAST, X_HUGE,
	X_UNKNOWN_ONLY,            /* an extra with only a subfield of another id */
	X_TRAILING,                /* that subfield and three bytes too few for another header */
	X_AREA_PAST_EOF,           /* a good extra whose declared length runs past the file (the last record only) */
	X_NEAR_MAX,                /* the offset INT64_MAX - 15: past the file, and over INT64_MAX once a stub's shift is added */
	X_GARBAGE                  /* no slot saturated and a 0x0001 subfield of garbage: it must not be read */
};

#define Z_USIZE 1u
#define Z_CSIZE 2u
#define Z_OFF   4u

struct zm {
	const char    *name;
	const uint8_t *plain;      /* the member's bytes */
	size_t         n;
	unsigned       method;     /* 0 stored, 8 deflate (stored blocks: cw_deflate_stored) */
	unsigned       z64;        /* Z_*: the central slots written 0xffffffff, their values in the 0x0001 extra */
	int            xm;         /* enum xm */
	int            flip;       /* one data byte flipped after the CRC was taken */
	int            desc;       /* sizes and CRC behind a data descriptor (bit 3) */
	const uint8_t *packed;     /* method 8: this deflate stream instead of stored blocks of `plain` */
	size_t         pn;
};

struct zopt {
	int no_end;                /* the end record left out */
	int bad_end_sig;           /* the end record's signature damaged */
	unsigned stub;             /* bytes in front of the archive (a self-extracting stub): the offsets stay the archive's */
};

/* An archive of `n` (at most 8) members, in order, then the central directory and (unless told not to) the end record. */
static void zwrite(struct cw *w, const struct zm *m, unsigned n, const struct zopt *o)
{
	uint32_t lho[8], csz[8], cd, i;
	size_t eocd, base = 0;

	if (o && o->stub) {
		while (base < o->stub)
			cw_u8(w, 'S'), base++;
	}
	for (i = 0; i < n; i++) {
		uint32_t crc = cw_crc32(m[i].plain, m[i].n);
		uint32_t fl = m[i].desc ? 8u : 0u;
		size_t d0, nl = strlen(m[i].name);

		lho[i] = (uint32_t)(w->n - base);
		cw_u32(w, 0x04034b50u);
		cw_u16(w, m[i].z64 ? 45u : 20u); cw_u16(w, fl); cw_u16(w, m[i].method); cw_u16(w, 0); cw_u16(w, 0x21);
		cw_u32(w, m[i].desc ? 0u : crc);
		cw_u32(w, 0); cw_u32(w, 0);              /* sizes: patched below (or left 0 behind a descriptor) */
		cw_u16(w, (uint32_t)nl);
		cw_u16(w, m[i].z64 ? 20u : 0u);
		cw_put(w, m[i].name, nl);
		if (m[i].z64) {                          /* the local zip64 extra: both sizes, as writers put it */
			cw_u16(w, 1); cw_u16(w, 16);
			cw_u64(w, 0); cw_u64(w, 0);
		}
		d0 = w->n;
		if (m[i].packed)
			cw_put(w, m[i].packed, m[i].pn);
		else if (m[i].method == 8)
			cw_deflate_stored(w, m[i].plain, m[i].n);
		else
			cw_put(w, m[i].plain, m[i].n);
		csz[i] = (uint32_t)(w->n - d0);
		if (m[i].flip)                           /* a payload byte (past a stored block's 5 byte header) */
			w->p[d0 + (m[i].method == 8 ? 5u : 0u) + m[i].n / 2u] ^= 0x20u;
		if (!m[i].desc) {
			cw_at32(w, base + lho[i] + 18u, m[i].z64 ? 0xffffffffu : csz[i]);
			cw_at32(w, base + lho[i] + 22u, m[i].z64 ? 0xffffffffu : (uint32_t)m[i].n);
		}
		if (m[i].z64) {
			cw_at64(w, base + lho[i] + 30u + nl + 4u, m[i].n);
			cw_at64(w, base + lho[i] + 30u + nl + 12u, csz[i]);
		}
		if (m[i].desc) {
			cw_u32(w, 0x08074b50u);
			cw_u32(w, crc);
			cw_u32(w, csz[i]);
			cw_u32(w, (uint32_t)m[i].n);
		}
	}
	cd = (uint32_t)(w->n - base);
	for (i = 0; i < n; i++) {
		unsigned z = m[i].z64, k = (unsigned)(!!(z & Z_USIZE) + !!(z & Z_CSIZE) + !!(z & Z_OFF));
		uint32_t crc = cw_crc32(m[i].plain, m[i].n), xlen = 0, clen = 0;
		uint64_t off = lho[i];
		size_t nl = strlen(m[i].name);

		switch (m[i].xm) {
		case X_GOOD:          xlen = z ? 4u + 8u * k : 0u; break;
		case X_UNKNOWN_FIRST: xlen = 8u + 4u + 8u * k; break;
		case X_NONE:          xlen = 0; break;
		case X_CUT:           xlen = 4u + 8u * (k - 1u); clen = 8u; break;   /* the subfield says 8k bytes; the area holds 8(k-1) */
		case X_SHORT:         xlen = 4u + 8u * (k - 1u); clen = 8u; break;
		case X_ZERO:          xlen = 4u; break;
		case X_PAST:          xlen = 4u + 8u * k; off = 0x7fff0000u; break;
		case X_HUGE:          xlen = 4u + 8u * k; off = 0x8000000000000010ull; break;
		case X_UNKNOWN_ONLY:  xlen = 8u; break;
		case X_TRAILING:      xlen = 8u + 3u; break;
		case X_AREA_PAST_EOF: xlen = 0xffffu; break;
		case X_NEAR_MAX:      xlen = 4u + 8u * k; off = 0x7ffffffffffffff0ull; break;
		case X_GARBAGE:       xlen = 4u + 24u; break;
		}
		cw_u32(w, 0x02014b50u);
		cw_u16(w, 0x031e); cw_u16(w, z ? 45u : 20u); cw_u16(w, m[i].desc ? 8u : 0u); cw_u16(w, m[i].method);
		cw_u16(w, 0); cw_u16(w, 0x21);
		cw_u32(w, crc);
		cw_u32(w, (z & Z_CSIZE) ? 0xffffffffu : csz[i]);
		cw_u32(w, (z & Z_USIZE) ? 0xffffffffu : (uint32_t)m[i].n);
		cw_u16(w, (uint32_t)nl); cw_u16(w, xlen); cw_u16(w, clen); cw_u16(w, 0); cw_u16(w, 0);
		cw_u32(w, 0100644u << 16);
		cw_u32(w, (z & Z_OFF) ? 0xffffffffu : lho[i]);
		cw_put(w, m[i].name, nl);
		if (m[i].xm == X_UNKNOWN_FIRST || m[i].xm == X_UNKNOWN_ONLY || m[i].xm == X_TRAILING) {
			cw_u16(w, 0xcafe); cw_u16(w, 4); cw_str(w, "abcd");
		}
		switch (m[i].xm) {
		case X_TRAILING:
			cw_u16(w, 1); cw_u8(w, 24);           /* three bytes: not a subfield header */
			break;
		case X_GARBAGE:
			cw_u16(w, 1); cw_u16(w, 24);
			cw_u64(w, 0x1111111111111111ull); cw_u64(w, 0x2222222222222222ull); cw_u64(w, 0x3333333333333333ull);
			break;
		case X_GOOD: case X_UNKNOWN_FIRST: case X_PAST: case X_HUGE: case X_AREA_PAST_EOF: case X_NEAR_MAX:
			if (!z)
				break;
			cw_u16(w, 1); cw_u16(w, 8u * k);
			if (z & Z_USIZE) cw_u64(w, m[i].n);
			if (z & Z_CSIZE) cw_u64(w, csz[i]);
			if (z & Z_OFF)   cw_u64(w, off);
			break;
		case X_CUT:                                    /* the subfield runs past the area; the true offset follows as the comment */
			cw_u16(w, 1); cw_u16(w, 8u * k);
			if (z & Z_USIZE) cw_u64(w, m[i].n);
			if (z & Z_CSIZE) cw_u64(w, csz[i]);
			cw_u64(w, lho[i]);
			break;
		case X_SHORT:                                  /* one field short; the true offset follows as the comment */
			cw_u16(w, 1); cw_u16(w, 8u * (k - 1u));
			if (z & Z_USIZE) cw_u64(w, m[i].n);
			if (z & Z_CSIZE) cw_u64(w, csz[i]);
			cw_u64(w, lho[i]);
			break;
		case X_ZERO:
			cw_u16(w, 1); cw_u16(w, 0);
			break;
		default:
			break;
		}
	}
	if (o && o->no_end)
		return;
	eocd = w->n;
	cw_u32(w, 0x06054b50u);
	cw_u16(w, 0); cw_u16(w, 0);
	cw_u16(w, n); cw_u16(w, n);
	cw_u32(w, (uint32_t)(eocd - base - cd));
	cw_u32(w, cd);
	cw_u16(w, 0);
	if (o && o->bad_end_sig)
		w->p[eocd] ^= 0x01u;
}

static uint8_t A[3000], B[9000], C[1u + 258u * 1000u];

static void fill(void)
{
	cs_fill(A, sizeof A, 1);
	cs_fill(B, sizeof B, 2);
	cs_fill(C, sizeof C, 3);
}

static const struct cs_obj *root_of(const struct cs_run *r)
{
	unsigned i, k = r->n < CS_MAXOBJ ? r->n : CS_MAXOBJ;

	for (i = 0; i < k; i++)
		if (r->o[i].depth == 0)
			return &r->o[i];
	return NULL;
}

/* Write the archive and scan it (the caller has filled the members' bytes). */
static void scan(const char *what, const struct zm *m, unsigned n, const struct zopt *zo, struct kof_scan_option *opt,
		 struct cs_run *r)
{
	struct cw w = { 0 };
	struct kof_scan_option o = opt ? *opt : cs_opt();

	zwrite(&w, m, n, zo);
	CK(!w.oom && w.n, "%s: the archive was written", what);
	CK(cs_scan(w.p, w.n, "r.zip", &o, r) == 0, "%s: the scan ran", what);
	cw_free(&w);
}

/* A member is opened, is these bytes, and reads `broken`. */
static void member_is(const char *what, const struct cs_run *r, const char *name, const void *p, size_t n, uint32_t broken)
{
	char tail[64];
	const struct cs_obj *o;

	snprintf(tail, sizeof tail, ":%s", name);
	o = cs_find(r, tail);
	CK(o != NULL, "%s: %s was opened", what, name);
	if (!o)
		return;
	CK(o->len == n && o->hash == cs_fnv(p, n), "%s: %s is its bytes (%llu, wanted %zu)", what, name, (unsigned long long)o->len, n);
	CK(o->broken == broken, "%s: %s reads broken %u, wanted %u", what, name, o->broken, broken);
}

static void member_absent(const char *what, const struct cs_run *r, const char *name)
{
	char tail[64];

	snprintf(tail, sizeof tail, ":%s", name);
	CK(cs_find(r, tail) == NULL, "%s: %s was not opened", what, name);
}

static void root_is(const char *what, const struct cs_run *r, uint32_t broken)
{
	const struct cs_obj *o = root_of(r);

	CK(o && o->broken == broken, "%s: the root reads broken %u, wanted %u", what, o ? o->broken : 99u, broken);
}

/* ---- DF-1: the zip64 extra ------------------------------------------------------------------------------ */

static int zip64_good(unsigned x)
{
	/* every saturation pattern of the three slots, on a stored and a deflate member, with the extra plain or behind
	 * an unknown subfield */
	unsigned z = (x & 7u) ? (x & 7u) : 7u;
	int xm = (x & 8u) ? X_UNKNOWN_FIRST : X_GOOD;
	struct zm m[2] = {
		{ "s.bin", A, sizeof A, 0, z, xm, 0, 0, NULL, 0 },
		{ "d.bin", B, sizeof B, 8, z, xm, 0, 0, NULL, 0 },
	};
	struct cs_run r;
	char what[64];

	snprintf(what, sizeof what, "zip64 slots %u%s", z, xm == X_UNKNOWN_FIRST ? " after an unknown subfield" : "");
	fill();
	m[0].plain = A; m[1].plain = B;
	scan(what, m, 2, NULL, NULL, &r);
	member_is(what, &r, "s.bin", A, sizeof A, KOF_BROKEN_NONE);
	member_is(what, &r, "d.bin", B, sizeof B, KOF_BROKEN_NONE);
	root_is(what, &r, KOF_BROKEN_NONE);
	cs_free(&r);
	return he_fails != 0;
}

static int zip64_hostile(unsigned x)
{
	static const struct { int xm; const char *what; } rows[] = {
		{ X_NONE,  "saturated slots, no extra" },
		{ X_CUT,   "the 0x0001 subfield claims more than the extra area holds" },
		{ X_SHORT, "the 0x0001 subfield is shorter than the saturated slots (the offset follows outside it)" },
		{ X_ZERO,  "an empty 0x0001 subfield" },
		{ X_PAST,  "the extra's offset is past the end of the file" },
		{ X_HUGE,  "the extra's offset is past INT64_MAX" },
	};
	struct zm m[2] = {
		{ "ok.bin",  A, sizeof A, 0, 0, X_GOOD, 0, 0, NULL, 0 },
		{ "bad.bin", B, sizeof B, 8, 7, rows[x].xm, 0, 0, NULL, 0 },
	};
	struct cs_run r;

	fill();
	m[0].plain = A; m[1].plain = B;
	scan(rows[x].what, m, 2, NULL, NULL, &r);
	member_is(rows[x].what, &r, "ok.bin", A, sizeof A, KOF_BROKEN_NONE);
	member_absent(rows[x].what, &r, "bad.bin");
	root_is(rows[x].what, &r, KOF_BROKEN_DAMAGED);
	cs_free(&r);
	return he_fails != 0;
}

/* ---- DF-2: the CRC-32 ------------------------------------------------------------------------------------ */

static int crc_rows(unsigned x)
{
	struct cs_run r;
	struct kof_scan_option o = cs_opt();

	fill();
	switch (x) {
	case 0: {                                          /* both methods whole: clean */
		struct zm m[2] = { { "s.bin", A, sizeof A, 0, 0, 0, 0, 0, NULL, 0 }, { "d.bin", B, sizeof B, 8, 0, 0, 0, 0, NULL, 0 } };

		scan("crc whole", m, 2, NULL, NULL, &r);
		member_is("crc whole", &r, "s.bin", A, sizeof A, KOF_BROKEN_NONE);
		member_is("crc whole", &r, "d.bin", B, sizeof B, KOF_BROKEN_NONE);
		root_is("crc whole", &r, KOF_BROKEN_NONE);
		break;
	}
	case 1: case 2: {                                  /* one byte flipped: still opened, the flipped bytes, DAMAGED */
		unsigned meth = x == 1 ? 0u : 8u;
		const char *what = x == 1 ? "crc stored flip" : "crc deflate flip";
		struct zm m[2] = { { "ok.bin", A, sizeof A, 0, 0, 0, 0, 0, NULL, 0 }, { "bad.bin", B, sizeof B, meth, 0, 0, 1, 0, NULL, 0 } };
		static uint8_t flipped[sizeof B];

		memcpy(flipped, B, sizeof B);
		flipped[sizeof B / 2u] ^= 0x20u;
		scan(what, m, 2, NULL, NULL, &r);
		member_is(what, &r, "ok.bin", A, sizeof A, KOF_BROKEN_NONE);
		member_is(what, &r, "bad.bin", flipped, sizeof flipped, KOF_BROKEN_DAMAGED);
		break;
	}
	case 3: {                                          /* behind a data descriptor: the local CRC is 0, the central one is right */
		struct zm m[1] = { { "dd.bin", A, sizeof A, 0, 0, 0, 0, 1, NULL, 0 } };

		scan("crc descriptor", m, 1, NULL, NULL, &r);
		member_is("crc descriptor", &r, "dd.bin", A, sizeof A, KOF_BROKEN_NONE);
		break;
	}
	case 4: {                                          /* a member cut by its own object cap is LIMIT, not DAMAGED */
		struct zm m[1] = { { "big.bin", C, sizeof C, 8, 0, 0, 0, 0, NULL, 0 } };
		char tail[16] = ":big.bin";
		const struct cs_obj *b;
		struct he_w pk = { 0 };

		memset(C, 'q', sizeof C);                /* what he_deflate_run inflates to; the archive stays under the cap */
		he_deflate_run(&pk, 'q', 1000);
		m[0].packed = pk.p; m[0].pn = pk.n;
		o.max_object_bytes = 100000;             /* above the decoder's first write, below the member */
		scan("crc cut", m, 1, NULL, &o, &r);
		free(pk.p);
		b = cs_find(&r, tail);
		CK(b && b->len < sizeof C && b->broken == KOF_BROKEN_LIMIT, "crc cut: the member is a prefix that reads LIMIT (%llu bytes, broken %u)",
		   b ? (unsigned long long)b->len : 0ull, b ? b->broken : 99u);
		break;
	}
	case 5: {                                          /* a prefix the TREE's budget cut (no mark on the child) is not DAMAGED */
		struct zm m[1] = { { "big.bin", C, sizeof C, 8, 0, 0, 0, 0, NULL, 0 } };
		const struct cs_obj *b;
		struct he_w pk = { 0 };

		memset(C, 'q', sizeof C);
		he_deflate_run(&pk, 'q', 1000);
		m[0].packed = pk.p; m[0].pn = pk.n;
		o.max_produced_bytes = 100000;
		scan("crc budget", m, 1, NULL, &o, &r);
		free(pk.p);
		b = cs_find(&r, ":big.bin");
		CK(b && b->len < sizeof C && b->broken != KOF_BROKEN_DAMAGED,
		   "crc budget: the member is a prefix the stated CRC says nothing about (%llu bytes, broken %u)",
		   b ? (unsigned long long)b->len : 0ull, b ? b->broken : 99u);
		break;
	}
	default:
		return 0;
	}
	cs_free(&r);
	return he_fails != 0;
}

/* ---- DF-5: the end record -------------------------------------------------------------------------------- */

static int eocd_rows(unsigned x)
{
	struct zm m[1] = { { "a.bin", A, sizeof A, 0, 0, 0, 0, 0, NULL, 0 } };
	struct zopt zo = { x == 1, x == 2, 0 };
	const char *what = x == 0 ? "end record intact" : x == 1 ? "end record stripped" : "end record signature damaged";
	struct cs_run r;

	fill();
	m[0].plain = A;
	scan(what, m, 1, &zo, NULL, &r);
	root_is(what, &r, x == 0 ? KOF_BROKEN_NONE : KOF_BROKEN_DAMAGED);
	if (x == 0)
		member_is(what, &r, "a.bin", A, sizeof A, KOF_BROKEN_NONE);
	cs_free(&r);
	return he_fails != 0;
}

/* ---- white box: kof_zip_parse and zip64_entry, entry by entry ------------------------------------------ */

/* Parse an archive of two members (ok.bin: stored A; bad.bin: deflate B with slots `z` and extra `xm`). */
static int parse2(unsigned z, int xm, unsigned stub, struct kof_zip_info *zi, struct cw *w)
{
	struct zm m[2] = {
		{ "ok.bin",  A, sizeof A, 0, 0, X_GOOD, 0, 0, NULL, 0 },
		{ "bad.bin", B, sizeof B, 8, z, xm, 0, 0, NULL, 0 },
	};
	struct zopt zo = { 0, 0, stub };
	struct kof_obj_ctx ctx;

	fill();
	memset(w, 0, sizeof *w);
	zwrite(w, m, 2, &zo);
	memset(zi, 0, sizeof *zi);
	memset(&ctx, 0, sizeof ctx);
	return kof_zip_parse(kof_buf_make(w->p, w->n), zi, &ctx);
}

static int parse_rows(unsigned x)
{
	static const struct { int xm; unsigned z, stub; int placed; const char *what; } rows[] = {
		{ X_GOOD,          7, 0,  1, "every slot saturated, a good extra" },
		{ X_GOOD,          7, 64, 1, "the same behind a 64 byte stub: the extra's offset is shifted like the directory" },
		{ X_GOOD,          4, 64, 1, "the offset alone saturated behind a stub" },
		{ X_NEAR_MAX,      7, 64, 0, "offset INT64_MAX-15 plus a stub's shift: the sum overflows, unresolved" },
		{ X_NEAR_MAX,      7, 0,  0, "offset INT64_MAX-15 with no shift: past the file, no local header" },
		{ X_UNKNOWN_ONLY,  7, 0,  0, "saturated slots, an extra holding only another id" },
		{ X_TRAILING,      7, 0,  0, "another id, then three bytes: no header fits" },
		{ X_AREA_PAST_EOF, 7, 0,  0, "the extra's declared length runs past the file" },
		{ X_NONE,          7, 0,  0, "saturated slots, no extra" },
		{ X_CUT,           7, 0,  0, "the subfield runs past its area" },
		{ X_SHORT,         7, 0,  0, "the subfield holds fewer values than slots are saturated" },
		{ X_ZERO,          7, 0,  0, "an empty subfield" },
		{ X_HUGE,          7, 0,  0, "offset past INT64_MAX" },
		{ X_GARBAGE,       0, 0,  1, "no slot saturated: a 0x0001 subfield is not read" },
	};
	struct kof_zip_info zi;
	struct cw w;
	const struct kof_zip_entry *e;
	const char *what;

	if (x >= sizeof rows / sizeof rows[0])
		return 0;
	what = rows[x].what;
	CK(parse2(rows[x].z, rows[x].xm, rows[x].stub, &zi, &w) == 1 && zi.valid, "%s: parsed", what);
	CK(zi.n_entries == 2, "%s: two entries (%u)", what, zi.n_entries);
	if (zi.n_entries == 2) {
		e = &zi.entry[1];
		CK(zi.base_delta == (int64_t)rows[x].stub, "%s: base_delta %lld", what, (long long)zi.base_delta);
		if (rows[x].placed) {
			uint64_t lho = rows[x].stub + 30u + 6u + sizeof A;   /* the second local header: after ok.bin's header, name and data */

			CK(e->local_off == lho && e->data_off == lho + 30u + 7u + (rows[x].z ? 20u : 0u),
			   "%s: placed at its local header (%llu, data %llu)", what, (unsigned long long)e->local_off, (unsigned long long)e->data_off);
			CK(e->usize == sizeof B && e->csize == sizeof B + 5u, "%s: sizes %llu / %llu", what, (unsigned long long)e->usize,
			   (unsigned long long)e->csize);
			CK(!(zi.anomalies & (KOF_ZIP_ANOM_BAD_LOCAL | KOF_ZIP_ANOM_DATA_PAST_EOF)), "%s: no damage anomaly (%llx)", what,
			   (unsigned long long)zi.anomalies);
		} else {
			CK(e->data_off == 0 && (e->suspicious & KOF_ZIP_ENT_NO_LOCAL), "%s: not placed", what);
			CK((zi.anomalies & KOF_ZIP_ANOM_BAD_LOCAL) != 0, "%s: said (BAD_LOCAL)", what);
			if (rows[x].xm != X_NEAR_MAX || rows[x].stub)
				CK(e->local_off == UINT64_MAX, "%s: unresolved, nothing of the extra kept (%llx)", what,
				   (unsigned long long)e->local_off);
		}
		CK(zi.entry[0].data_off != 0 && zi.entry[0].usize == sizeof A, "%s: the member before it is untouched", what);
	}
	kof_zip_release(&zi);
	cw_free(&w);
	return he_fails != 0;
}

/* ---- white box: what a zip states about the next child (oc_pend_crc), and the comparison (oc_kid_push) --- */

static int pend_rows(unsigned x)
{
	struct kof_zip_info zi;
	struct cw w;
	struct kof_obj_ctx ctx;
	kof_scanner *sc;
	const struct kof_zip_entry *s0, *d1;
	struct kof_zip_entry outside;
	uint32_t cur = 0;

	(void)x;
	if (!cs_eng)
		cs_eng = keng_open(HE_DB);
	sc = cs_eng ? kscan_new(cs_eng) : NULL;
	if (!sc)
		return 9;
	CK(parse2(0, X_GOOD, 0, &zi, &w) == 1 && zi.n_entries == 2, "pend: the archive parses");
	memset(&ctx, 0, sizeof ctx);
	ctx.format = KOF_FMT_ZIP;
	ctx.file_header = &zi;
	ctx.priv = sc;
	s0 = &zi.entry[0];
	d1 = &zi.entry[1];

	/* the walk records the row it hands out, and the end of the walk clears it */
	CK(oc_view_next(&ctx, &cur) == s0 && sc->obj.open.view_row == s0, "pend: the walk's first row is recorded");
	oc_pend_crc(&ctx, s0->data_off, s0->csize, 0);
	CK(sc->pend.crc_set && sc->pend.crc == s0->crc32 && s0->crc32 == cw_crc32(A, sizeof A) && sc->pend.crc_len == sizeof A,
	   "pend: a stored member's window states its CRC and size");
	oc_pend_crc(&ctx, s0->data_off + 1u, s0->csize, 0);
	CK(!sc->pend.crc_set, "pend: another offset states nothing (and clears what was stated)");
	oc_pend_crc(&ctx, s0->data_off, s0->csize - 1u, 0);
	CK(!sc->pend.crc_set, "pend: another length states nothing");
	oc_pend_crc(&ctx, s0->data_off, s0->csize, 1);
	CK(!sc->pend.crc_set, "pend: a coding asked of a stored member states nothing");
	CK(oc_view_next(&ctx, &cur) == d1 && sc->obj.open.view_row == d1, "pend: the second row is recorded");
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 0);
	CK(!sc->pend.crc_set, "pend: a window over a deflate member states nothing");
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(sc->pend.crc_set && sc->pend.crc == cw_crc32(B, sizeof B) && sc->pend.crc_len == sizeof B, "pend: a decode of a deflate member states its CRC");
	zi.entry[1].suspicious |= KOF_ZIP_ENT_ENCRYPTED;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: an encrypted member states nothing");
	zi.entry[1].suspicious &= ~(uint32_t)KOF_ZIP_ENT_ENCRYPTED;
	sc->sink.len = 1;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: a sink that already holds bytes is more than this member");
	sc->sink.len = 0;
	ctx.format = KOF_FMT_GZIP;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: another format states nothing");
	ctx.format = KOF_FMT_DOCZIP;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(sc->pend.crc_set, "pend: a document zip is the same view");
	ctx.format = KOF_FMT_ZIP;
	outside = *d1;
	sc->obj.open.view_row = &outside;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: a row that is not in this view's table states nothing");
	sc->obj.open.view_row = NULL;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: a module that walked nothing states nothing");
	{                                                  /* a row just below and just past the table (one array, so the order is defined) */
		struct kof_zip_entry arr[4], *keep = zi.entry;

		arr[0] = *s0; arr[1] = *s0; arr[2] = *d1; arr[3] = *d1;
		zi.entry = &arr[1];
		sc->obj.open.view_row = &arr[0];
		oc_pend_crc(&ctx, s0->data_off, s0->csize, 0);
		CK(!sc->pend.crc_set, "pend: a row below the table states nothing");
		sc->obj.open.view_row = &arr[3];
		oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
		CK(!sc->pend.crc_set, "pend: a row past the table states nothing");
		sc->obj.open.view_row = &arr[2];
		oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
		CK(sc->pend.crc_set, "pend: the last row of the table does");
		zi.entry = NULL;
		oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
		CK(!sc->pend.crc_set, "pend: a view with no table states nothing");
		zi.entry = keep;
	}
	sc->obj.open.view_row = d1;
	zi.valid = 0;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: an invalid view states nothing");
	zi.valid = 1;
	ctx.file_header = NULL;
	oc_pend_crc(&ctx, d1->data_off, d1->csize, 1);
	CK(!sc->pend.crc_set, "pend: no view states nothing");
	ctx.file_header = &zi;
	CK(oc_view_next(&ctx, &cur) == NULL && sc->obj.open.view_row == NULL, "pend: the end of the walk clears the row");
	{                                                  /* the walk's own refusals answer NULL and record nothing */
		uint32_t c2 = 0;

		sc->obj.open.view_row = s0;
		CK(oc_view_next(&ctx, NULL) == NULL && sc->obj.open.view_row == s0, "walk: no cursor, no row");
		ctx.file_header = NULL;
		CK(oc_view_next(&ctx, &c2) == NULL && sc->obj.open.view_row == s0, "walk: no view, no row");
		ctx.file_header = &zi;
		ctx.format = KOF_FMT_PE;
		CK(oc_view_next(&ctx, &c2) == NULL && sc->obj.open.view_row == s0, "walk: a format with no walkable table, no row");
		ctx.format = KOF_FMT_ZIP;
		ctx.priv = NULL;
		CK(oc_view_next(&ctx, &c2) == s0, "walk: a context with no scanner still walks");
		ctx.priv = sc;
	}
	sc->pend.crc_set = 1;
	oc_pend_clear(sc);
	CK(!sc->pend.crc_set, "pend: the pending set's one clear drops it");

	/* the comparison, at the push: (stated length, child bytes, own cut) -> the child's own reason */
	{
		static const struct { uint64_t len; size_t n; int flip; uint32_t cut, want; const char *what; } c[] = {
			{ sizeof A, sizeof A,      0, 0,                0,                  "whole and equal: nothing" },
			{ sizeof A, sizeof A,      1, 0,                KOF_BROKEN_DAMAGED, "whole and changed: DAMAGED" },
			{ sizeof A, sizeof A - 1u, 1, 0,                0,                  "shorter than stated: a prefix, nothing said" },
			{ sizeof A - 1u, sizeof A, 1, 0,                KOF_BROKEN_DAMAGED, "longer than stated and not equal: DAMAGED" },
			{ sizeof A, sizeof A,      1, KOF_BROKEN_LIMIT, KOF_BROKEN_LIMIT,   "its own cut stands" },
		};
		unsigned k;

		for (k = 0; k < sizeof c / sizeof c[0] + 1u; k++) {
			int stated = k < sizeof c / sizeof c[0];
			unsigned r = stated ? k : 1u;
			uint8_t *b = (uint8_t *)malloc(c[r].n);
			struct kof_objsrc *kid;

			if (!b)
				return 9;
			memcpy(b, A, c[r].n);
			if (c[r].flip)
				b[0] ^= 1u;
			kid = kof_src_heap(b, c[r].n);
			if (!kid)
				return 9;
			if (c[r].cut)
				kof_src_mark_cut(kid, c[r].cut);
			kof_src_ref(kid);
			sc->pend.crc = cw_crc32(A, sizeof A);
			sc->pend.crc_len = c[r].len;
			sc->pend.crc_set = (uint8_t)stated;
			sc->pend.level = KOF_LEVEL_CONTAINER;   /* a member, declared as a host producer does (oc_rebuild_host) */
			(void)oc_kid_push(sc, kid);
			if (stated)
				CK(kof_src_cut(kid) == c[r].want, "compare: %s (%u)", c[r].what, kof_src_cut(kid));
			else
				CK(kof_src_cut(kid) == 0, "compare: nothing stated, nothing compared (%u)", kof_src_cut(kid));
			CK(!sc->pend.crc_set, "compare: the statement is spent with the child");
			kof_src_unref(kid);
		}
	}
	kscan_free(sc);
	kof_zip_release(&zi);
	cw_free(&w);
	return he_fails != 0;
}

/* ---- white box: the damage bits, every row of the table --------------------------------------------------- */

static int damage_rows(unsigned x)
{
	const uint64_t zipd = KOF_ZIP_ANOM_NO_EOCD | KOF_ZIP_ANOM_CD_PAST_EOF | KOF_ZIP_ANOM_DATA_PAST_EOF | KOF_ZIP_ANOM_BAD_LOCAL;

	(void)x;
	CK(kof_parser_damage_bits(NULL) == 0, "damage: no parser, no bits");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_ZIP)) == zipd, "damage: zip names NO_EOCD with its other damage bits");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_DOCZIP)) == zipd || !kof_parser_of(KOF_FMT_DOCZIP),
	   "damage: a document zip is the same row");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_LHA)) == KOF_LHA_ANOM_TRUNCATED, "damage: lha");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_ARJ)) == KOF_ARJ_ANOM_TRUNCATED, "damage: arj");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_CAB)) == (KOF_CAB_ANOM_TRUNCATED | KOF_CAB_ANOM_ENTRY_PAST_EOF), "damage: cab");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_CHM)) == (KOF_CHM_ANOM_TRUNCATED | KOF_CHM_ANOM_ENTRY_PAST_EOF), "damage: chm");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_TAR)) == KOF_TAR_ANOM_TRUNCATED, "damage: tar");
	CK(kof_parser_damage_bits(kof_parser_of(KOF_FMT_PE)) == 0, "damage: a format with no row has none");
	return he_fails != 0;
}

/* ---- the driver ------------------------------------------------------------------------------------------ */

struct job {
	int (*fn)(unsigned);
	unsigned arg;
};

static int run_job(void *p)
{
	struct job *j = (struct job *)p;

	return j->fn(j->arg) ? 1 : 0;
}

int main(void)
{
	static const struct { int (*fn)(unsigned); unsigned n; const char *what; } groups[] = {
		{ zip64_good,    16, "DF-1 zip64 extra" },
		{ zip64_hostile,  6, "DF-1 hostile extra" },
		{ crc_rows,       6, "DF-2 crc" },
		{ eocd_rows,      3, "DF-5 end record" },
		{ parse_rows,    14, "DF-1 parse, white" },
		{ pend_rows,      1, "DF-2 pend, white" },
		{ damage_rows,    1, "DF-5 bits, white" },
	};
	unsigned g, x, bad = 0;

	for (g = 0; g < sizeof groups / sizeof groups[0]; g++)
		for (x = 0; x < groups[g].n; x++) {
			struct job j = { groups[g].fn, x };
			struct he_status st = he_child(run_job, &j, 60);

			printf("%-20s %2u %s\n", groups[g].what, x, he_how(st));
			bad |= !he_ok(st);
		}
	printf("zip_member_facts: %s\n", bad ? "FAIL" : "ok");
	return bad ? 1 : 0;
}
