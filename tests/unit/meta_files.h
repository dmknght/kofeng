/*
 * meta_files.h - CONSTRUCTED ELF AND PE BYTES for the metadata tests (tests/unit/diag_metaid.c, tests/unit/diag_form_generate.c): the
 * sections and segments a metadata leaf is asked about, built here once so the two tests scan the same shapes. No malware: headers and
 * tables written field by field.
 */
#ifndef KOF_TEST_META_FILES_H
#define KOF_TEST_META_FILES_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static inline void mf_put16(uint8_t *b, unsigned at, uint16_t v) { b[at] = (uint8_t)v; b[at + 1u] = (uint8_t)(v >> 8); }
static inline void mf_put32(uint8_t *b, unsigned at, uint32_t v) { mf_put16(b, at, (uint16_t)v); mf_put16(b, at + 2u, (uint16_t)(v >> 16)); }
static inline void mf_put64(uint8_t *b, unsigned at, uint64_t v) { mf_put32(b, at, (uint32_t)v); mf_put32(b, at + 4u, (uint32_t)(v >> 32)); }

/*
 * An x86-64 ET_EXEC of `ns` sections (section 0 the null one, the last .shstrtab, the others ".s<k>" of 16 bytes each, flags[k]) and the
 * segments segs[] (type, flags). The sections' bytes: section k holds k repeated, so its entropy is 0, except section 1 which holds 0..15
 * (entropy 4.00).
 */
struct mf_seg { uint32_t type, flags; };

static size_t mf_make_elf(uint8_t *b, size_t cap, unsigned ns, const uint64_t *flags, const char *const *names, const struct mf_seg *segs,
		       unsigned np)
{
	unsigned k, ph = 0x40, data = ph + 56u * np, str, sh, so = 1;
	char strtab[4096];

	memset(b, 0, cap);
	data = (data + 15u) & ~15u;
	str = data + 16u * ns;
	strtab[0] = 0;
	for (k = 1; k + 1u < ns; k++) {
		char nm[16];
		const char *n = names && names[k] ? names[k] : nm;

		snprintf(nm, sizeof nm, ".s%u", k);
		memcpy(strtab + so, n, strlen(n) + 1u);
		so += (unsigned)strlen(n) + 1u;
	}
	memcpy(strtab + so, ".shstrtab", 10);
	so += 10u;
	sh = (str + so + 63u) & ~63u;
	if (sh + 64u * ns > cap)
		return 0;
	memcpy(b, "\177ELF\2\1\1", 7);
	mf_put16(b, 16, 2);
	mf_put16(b, 18, 62);
	mf_put32(b, 20, 1);
	mf_put64(b, 24, 0x400000u + data);
	mf_put64(b, 32, ph);
	mf_put64(b, 40, sh);
	mf_put16(b, 52, 64);
	mf_put16(b, 54, 56);
	mf_put16(b, 56, (uint16_t)np);
	mf_put16(b, 58, 64);
	mf_put16(b, 60, (uint16_t)ns);
	mf_put16(b, 62, (uint16_t)(ns - 1u));
	for (k = 0; k < np; k++) {
		unsigned at = ph + 56u * k;

		mf_put32(b, at, segs[k].type);
		mf_put32(b, at + 4u, segs[k].flags);
		mf_put64(b, at + 8u, segs[k].type == 1u ? 0u : data);
		mf_put64(b, at + 16u, 0x400000u);
		mf_put64(b, at + 32u, segs[k].type == 1u ? sh + 64u * ns : 0u);
		mf_put64(b, at + 40u, segs[k].type == 1u ? sh + 64u * ns : 0u);
		mf_put64(b, at + 48u, 0x1000u);
	}
	memcpy(b + str, strtab, so);
	{
		unsigned nameoff = 1;

		for (k = 1; k < ns; k++) {
			unsigned at = sh + 64u * k, j;

			mf_put32(b, at, nameoff);
			nameoff += (unsigned)strlen(strtab + nameoff) + 1u;
			if (k + 1u == ns) {
				mf_put32(b, at + 4u, 3);
				mf_put64(b, at + 24u, str);
				mf_put64(b, at + 32u, so);
				continue;
			}
			mf_put32(b, at + 4u, 1);
			mf_put64(b, at + 8u, flags ? flags[k] : 2u);
			mf_put64(b, at + 16u, 0x400000u + data + 16u * k);
			mf_put64(b, at + 24u, data + 16u * k);
			mf_put64(b, at + 32u, 16);
			for (j = 0; j < 16u; j++)
				b[data + 16u * k + j] = (uint8_t)(k == 1u ? j : k);
		}
	}
	return sh + 64u * ns;
}

/*
 * A PE32+ console executable of the sections sec[] (name, characteristics), 0x200 raw bytes each from file offset 0x400, rva 0x1000 a
 * section; `marker` (or nothing) written at the start of the last section's bytes. No imports, no exports.
 */
struct mf_pesec { const char *name; uint32_t ch; };

static size_t mf_make_pe(uint8_t *pe, size_t cap, const struct mf_pesec *sec, unsigned n, const char *marker)
{
	const unsigned o = 0x98, sh = o + 0xf0;
	unsigned k;
	size_t end = 0x400u + 0x200u * n;

	if (end > cap || sh + 40u * n > 0x400u)
		return 0;
	memset(pe, 0, end);
	pe[0] = 'M';
	pe[1] = 'Z';
	mf_put32(pe, 0x3c, 0x80);
	memcpy(pe + 0x80, "PE\0\0", 4);
	mf_put16(pe, 0x84, 0x8664);
	mf_put16(pe, 0x86, (uint16_t)n);
	mf_put16(pe, 0x94, 0xf0);
	mf_put16(pe, 0x96, 0x22);
	mf_put16(pe, o, 0x20b);
	mf_put32(pe, o + 16, 0x1000);
	mf_put32(pe, o + 20, 0x1000);
	mf_put64(pe, o + 24, 0x140000000ull);
	mf_put32(pe, o + 32, 0x1000);
	mf_put32(pe, o + 36, 0x200);
	mf_put16(pe, o + 40, 6);
	mf_put16(pe, o + 48, 6);
	mf_put32(pe, o + 56, 0x1000u * (n + 1u));
	mf_put32(pe, o + 60, 0x400);
	mf_put16(pe, o + 68, 3);
	mf_put32(pe, o + 108, 16);
	for (k = 0; k < n; k++) {
		unsigned at = sh + 40u * k;

		snprintf((char *)pe + at, 9, "%s", sec[k].name);
		mf_put32(pe, at + 8, 0x200);
		mf_put32(pe, at + 12, 0x1000u * (k + 1u));
		mf_put32(pe, at + 16, 0x200);
		mf_put32(pe, at + 20, 0x400u + 0x200u * k);
		mf_put32(pe, at + 36, sec[k].ch);
	}
	if (marker)
		memcpy(pe + 0x400u + 0x200u * (n - 1u), marker, strlen(marker));
	return end;
}

#endif /* KOF_TEST_META_FILES_H */
