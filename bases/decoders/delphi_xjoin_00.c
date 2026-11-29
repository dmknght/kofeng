/*
 * delphi_xjoin_00.c - the Delphi EXE-prepending worm whose infected files end in enc("xJoinFt") (Unit1/TForm1,
 * Dropbox C2). Two jobs, one cipher.
 *
 * THE CIPHER (the program's own decrypt routine, sub_64AD28). Each plaintext character, a CP1252 value v (0..255),
 * k counting from 1, prev the value before it (0 for the first), became three characters:
 *
 *     c1 = 21*(v%10) + 2*((3k-2)%27 + v/100) + 12
 *     c2 = 13*(v%10) + 3*((3k-1)%37 + (v/10)%10) + 2
 *     c3 = (3k)%78 + prev/10 + 14*(v%10 + 1) + noise,   noise in 0..11 (the routine accepts 0..13)
 *
 * A ciphertext character 127..159 is written as the CP1252 character of that value, so a UTF-16 unit is read through
 * the CP1252 table first. Decryption inverts the three and then CHECKS them: c1 and c2 exactly, c3 inside the window.
 * Text that is not a ciphertext fails the check, which is what lets this read every literal of a program and touch
 * only the encrypted ones. A plaintext must also be printable (tab, 0x20..0x7e, 0xa0..0xff).
 *
 * JOB 1, THE STRINGS. On a Delphi program (kofmod/delphi.h: the .itext gate, the UnicodeString records) the literals
 * whose units decrypt are DECLARED to the host (kof_norm_patch): the record's units hold the plaintext as UTF-16LE,
 * the rest of the record zero. Nothing is produced. The host writes them into the bytes the program's ONE normalised
 * view is made from, before the view's own passes, so the plaintext is narrowed like any other text and sits at the
 * record's own offset (owner, 2026-11-19: the strings child is not an unpacked object, do not show it; the norm is
 * decrypt, then norm - the owner's words are quoted where the host composes the view, scan_norm.c). Two designs
 * before this one were wrong: a rewritten copy of the whole PE (a second program, which ended the root's chain and
 * took its view), then a text child of "offset plaintext" lines (an object that is not one). This is a CARVE: the
 * host stays the subject and keeps its whole pipeline. THE FAMILY GATE is the program's own infection marker: nothing
 * is declared unless one literal decrypts to "xJoinFt", so the records are walked once to the marker and then once
 * to declare. Measured 2026-11-19: both samples hold it (42 records decrypt in each, the reference extractor's 42,
 * same text). On the 78 other Delphi programs on this machine the engine with this module made no child and no
 * mark. The reference decryptor alone accepted 15 one-character records in 8 of them, which is why the marker is
 * the gate. The trailer rule hit none of the 10,367 PE files.
 *
 * JOB 2, THE INFECTION. An infected EXE is
 *
 *     [worm copy][original EXE][u32 len(original)][enc("xJoinFt"), 21 bytes]
 *
 * and a worm copy itself ends in [u32 size-before-append][enc("xAF" + 4 digits), 21 bytes]. On an infected EXE the
 * worm copy and the 25-byte trailer are marked BODY, and both parts are opened as children: the worm copy (which
 * then goes through job 1) and the original program, byte for byte what the worm itself restores.
 * TODO(owner): the original's range is marked with no kind. KOF_INF_* has BODY (cut it out) and DAMAGE (put it back),
 * and the host's intact program is neither. The smallest addition is a third kind (KOF_INF_HOST 2u, "the host's
 * own bytes, intact: what a repair keeps"). That is an ABI word in infected.h, so it is the owner's decision.
 *
 * WHAT IT COSTS ON ANY OTHER PE: the section names (the .itext gate) and 21 bytes at the end. The literal walk runs
 * only on a Delphi program; on one without the marker each record is read once, on one with it the records up to the
 * marker are read twice.
 */

#include <kofmod/kofsig.h>
#include <kofmod/pe.h>
#include <kofmod/delphi.h>

KOF_ANALYZE_STEP(KOF_ANALYZE_CARVE);   /* the host stays the subject - see JOB 1 */

KOF_TARGET_FORMAT(KOF_FMT_PE);
KOF_TARGET_CONTENT("Delphi-XJoin");

KOF_DEFINE_HEXSTR(xj_ustr, "B0 04 02 00 FF FF FF FF");

#define XJ_TRAIL     21u                                   /* enc() of a 7-character marker */
#define XJ_TAIL      (XJ_TRAIL + 4u)                       /* and the u32 before it */
#define XJ_MIN       50u                                   /* the smallest file the layout can describe */
#define XJ_PLAIN_MAX (KOF_DELPHI_USTR_MAX / 3u + 1u)       /* the longest plaintext a record can hold */

KOF_DELPHI_DEFINE_IS(xj_is_delphi)
KOF_DELPHI_DEFINE_USTR_AT(xj_ustr_at)

/* The cipher's value of one ciphertext unit: the CP1252 code of the 27 characters CP1252 places at 0x80..0x9f, the
 * unit itself otherwise. */
static int32_t xj_value(uint32_t u)
{
	static const uint16_t uni[32] = {
		0x20ac, 0, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017d, 0,
		0, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0, 0x017e, 0x0178 };
	uint32_t i;

	if (u >= 0x100u)
		for (i = 0; i < 32u; i++)
			if (uni[i] && uni[i] == u)
				return (int32_t)(0x80u + i);
	return (int32_t)u;
}

/* One ciphertext unit: a UTF-16 unit of a literal (`wide`), or a byte of a trailer. */
static uint32_t xj_unit(const struct kof_obj_ctx *ctx, uint64_t off, uint32_t i, int wide)
{
	return wide ? (uint32_t)kof_u16(off + 2u * (uint64_t)i) : (uint32_t)kof_u8(off + i);
}

/* Decrypt `n` units at `off` into out[]; the plaintext's length, or 0 when the units are not a ciphertext or the text
 * is not printable. `out` holds XJ_PLAIN_MAX. */
static uint32_t xj_decrypt(const struct kof_obj_ctx *ctx, uint64_t off, uint32_t n, int wide, uint8_t *out)
{
	int32_t prev = 0;
	uint32_t k;

	if (!n || n % 3u || n / 3u > XJ_PLAIN_MAX)
		return 0;
	for (k = 1; k <= n / 3u; k++) {
		int32_t c1 = xj_value(xj_unit(ctx, off, 3u * k - 3u, wide));
		int32_t c2 = xj_value(xj_unit(ctx, off, 3u * k - 2u, wide));
		int32_t c3 = xj_value(xj_unit(ctx, off, 3u * k - 1u, wide));
		int32_t kk = (int32_t)k, d0, t, h, v, noise;

		d0 = (c3 - prev / 10 - (3 * kk) % 78) / 14 - 1;
		t = (c2 - 13 * d0 - 2) / 3 - (3 * kk - 1) % 37;
		h = (c1 - 21 * d0 - 12) / 2 - (3 * kk - 2) % 27;
		v = 100 * h + 10 * t + d0;
		if (v < 0 || v > 255)
			return 0;
		if (c1 != 21 * (v % 10) + 2 * ((3 * kk - 2) % 27 + v / 100) + 12)
			return 0;
		if (c2 != 13 * (v % 10) + 3 * ((3 * kk - 1) % 37 + (v / 10) % 10) + 2)
			return 0;
		noise = c3 - ((3 * kk) % 78 + prev / 10 + 14 * (v % 10 + 1));
		if (noise < 0 || noise > 13)
			return 0;
		if (!(v == 9 || (v >= 0x20 && v < 0x7f) || (v >= 0xa0 && v <= 0xff)))
			return 0;
		out[k - 1u] = (uint8_t)v;
		prev = v;
	}
	return n / 3u;
}

static int xj_is(const uint8_t *p, uint32_t n, const char *s)
{
	uint32_t i;

	for (i = 0; i < n; i++)
		if (!s[i] || p[i] != (uint8_t)s[i])
			return 0;
	return !s[n];
}

/* JOB 2: an infected EXE. 1 when the object is one (whatever the host accepted), 0 when it is not. */
static int xj_infected(const struct kof_obj_ctx *ctx)
{
	uint8_t p[XJ_PLAIN_MAX];
	uint64_t size = ctx->obj_size, m, worm;
	uint32_t n;

	if (size < XJ_MIN)
		return 0;
	n = xj_decrypt(ctx, size - XJ_TRAIL, XJ_TRAIL, 0, p);
	if (n == 7u && p[0] == 'x' && p[1] == 'A' && p[2] == 'F') {
		uint32_t ver = 0, i;

		for (i = 3; i < 7u && p[i] >= '0' && p[i] <= '9'; i++)
			ver = ver * 10u + (uint32_t)(p[i] - '0');
		kof_debug("XJoin.copy.version", ver);
		return 0;
	}
	if (!xj_is(p, n, "xJoinFt"))
		return 0;
	m = kof_u32(size - XJ_TAIL);
	if (!m || m > size - XJ_TAIL) {
		kof_debug("XJoin.infected.bad_length", m);
		return 1;
	}
	worm = size - XJ_TAIL - m;
	kof_mark_infected(0, worm, KOF_INF_BODY);
	kof_mark_infected(size - XJ_TAIL, XJ_TAIL, KOF_INF_BODY);
	kof_debug("XJoin.infected.original", m);
	/* A window is a whole child (no done): a refusal means the tree takes no more, and the host has said so. */
	if (worm && !kof_rebuild_window(0, worm))
		return 1;
	(void)kof_rebuild_window(worm, m);
	return 1;
}

/*
 * The next record at or after `*from` whose units decrypt: its first unit's offset in `*text`, its units in `*units`,
 * the plaintext in p[] (XJ_PLAIN_MAX), and the plaintext's length; 0 when there is none.
 */
static uint32_t xj_next(const struct kof_obj_ctx *ctx, uint64_t *from, uint64_t *text, uint32_t *units, uint8_t *p)
{
	while (*from < ctx->obj_size) {
		uint64_t h = kof_find_str_where(*from, ctx->obj_size - *from, xj_ustr);
		uint32_t pn;

		if (h == KOF_BROKEN || h >= ctx->obj_size)
			return 0;
		*from = h + KOF_DELPHI_USTR_HDR;
		if (!xj_ustr_at(ctx, h, text, units))
			continue;
		pn = xj_decrypt(ctx, *text, *units, 1, p);
		if (pn)
			return pn;
	}
	return 0;
}

void kof_unpack(const struct kof_obj_ctx *ctx)
{
	const struct kof_pe_info *pe = kof_pe(ctx);
	uint8_t p[XJ_PLAIN_MAX], w[2u * XJ_PLAIN_MAX];
	uint64_t from = 0, text;
	uint32_t units, pn, n = 0, refused = 0, i;

	if (xj_infected(ctx))
		return;
	if (!xj_is_delphi(pe))
		return;
	/* The family gate first: nothing is declared unless a literal decrypts to the marker. */
	while ((pn = xj_next(ctx, &from, &text, &units, p)) != 0)
		if (xj_is(p, pn, "xJoinFt"))
			break;
	if (!pn)
		return;
	/* Then every record, in file order (the order the host takes them in): the plaintext as the UTF-16LE text the
	 * record holds (every printable value is its own code point, see xj_decrypt), the rest of the record zero. */
	from = 0;
	while ((pn = xj_next(ctx, &from, &text, &units, p)) != 0) {
		for (i = 0; i < pn; i++) {
			w[2u * i] = p[i];
			w[2u * i + 1u] = 0;
		}
		n++;
		if (!kof_norm_patch(text, 2u * (uint64_t)units, w, 2u * pn))
			refused++;
	}
	kof_debug("XJoin.str.decrypted", n);
	if (refused)
		kof_debug("XJoin.str.refused", refused);    /* a bound the host hit is reported on the object by the host */
}
