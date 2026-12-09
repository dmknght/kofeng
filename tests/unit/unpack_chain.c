/*
 * unpack_chain - THE UNPACK / DECRYPT CHAIN AS MAIN RUNS IT, pinned on built bytes (fix_pipe, 2026-12-06).
 *
 * A characterisation test: every row is what main (base/) does today, so a phase that moves a stage, a routine slot, a level or
 * the packed carrier and changes any of it shows as a red row. It must pass on base AND on the fix_pipe tree.
 *
 * The coordinator's list (2026-12-06): packed only, payload-crypted only, packed then crypted (a child of UNPACK that DECRYPT
 * opens), crypted then packed; the strxor string case is pinned in strxor_tab.c beside its own builder. Each case asserts every
 * object the scan reports, in callback order: its depth in the tree, its level (kof_result.level: what step made it), who opened
 * it (opened_by, the content word the module declared) and opened_by_packer (the published form of packed_here).
 *
 * The bytes: a UPX/ELF (tests/unit/upx_elf_fixture.h, the stored/compressed shapes upx 4.2.4 writes) and the msfvenom XOR wrapper
 * (tests/unit/msf_xor_fixture.h). No sample.
 *
 * What main does that a reader might not expect, written here so the row is not "fixed" by accident:
 *   - DECRYPT is level UNPACK (kof_level_of_step), so an object a crypter opened is opened_by_packer too.
 *   - PACKED THEN CRYPTED (row C): UPX's child is opened by XOR and is not reported - the XOR module supersedes the layer it
 *     peeled (kof_rebuild_supersedes) - so the scan reports the root and the payload, two levels down.
 *   - CRYPTED THEN PACKED (row D): the child XOR gives back carries the header the module declares (declared regions), UPX opens
 *     it, and its result says opened_by "UPX" with opened_by_packer 0: st_publish skips an object with declared regions. That
 *     row pins defect PIPE-22 (scan_pipeline.c, st_publish) and flips when it is fixed.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

#include "../../libkofeng/kofeng.h"
#include "../lib/uncoat/hostile_nrvenc.h"

#include "upx_elf_fixture.h"
#include "msf_xor_fixture.h"

static unsigned fails;

#define MAX_ROWS 16u

struct row {
	unsigned depth;         /* "//" in the name */
	unsigned level;
	unsigned packer;        /* opened_by_packer */
	char by[16];            /* opened_by, "-" for NULL */
	uint64_t len;
};

static struct row rows[MAX_ROWS];
static unsigned n_rows;

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct row *r;
	const char *p;

	(void)bytes;
	(void)user;
	if (n_rows == MAX_ROWS)
		return 0;
	r = &rows[n_rows++];
	memset(r, 0, sizeof *r);
	for (p = strstr(name, "//"); p; p = strstr(p + 2, "//"))
		r->depth++;
	r->level = res->level;
	r->packer = res->opened_by_packer;
	snprintf(r->by, sizeof r->by, "%s", res->opened_by ? res->opened_by : "-");
	r->len = len;
	return 0;
}

static int scan(kof_scanner *sc, const char *path, const uint8_t *f, uint64_t n)
{
	struct kof_scan_option opt;
	FILE *fp = fopen(path, "wb");

	if (!fp || fwrite(f, 1, (size_t)n, fp) != (size_t)n) {
		if (fp)
			fclose(fp);
		return 0;
	}
	fclose(fp);
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 1u << 20;
	opt.max_resident_bytes = 16u << 20;
	opt.max_object_bytes   = 2u << 20;
	n_rows = 0;
	return kscan_path(sc, path, &opt, on_object, NULL) >= 0;
}

/* A stored zip of one member: the archive is OPENED by a container module (step UNWRAP), which is not a packer (PN-1). */
static uint32_t crc32_of(const uint8_t *p, uint32_t n)
{
	uint32_t c = 0xffffffffu, i, k;

	for (i = 0; i < n; i++) {
		c ^= p[i];
		for (k = 0; k < 8u; k++)
			c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
	}
	return ~c;
}

static void le16(uint8_t *b, uint16_t v) { b[0] = (uint8_t)v; b[1] = (uint8_t)(v >> 8); }
static void le32(uint8_t *b, uint32_t v) { le16(b, (uint16_t)v); le16(b + 2, (uint16_t)(v >> 16)); }

static uint32_t zip_one(uint8_t *z, const uint8_t *data, uint32_t n)
{
	static const char nm[] = "a.txt";
	const uint32_t nl = sizeof nm - 1u, crc = crc32_of(data, n), cd = 30u + nl + n;
	uint8_t *c = z + cd, *e;

	memset(z, 0, 30u + nl + n + 46u + nl + 22u);
	le32(z, 0x04034b50u); le16(z + 4, 10); le32(z + 14, crc); le32(z + 18, n); le32(z + 22, n); le16(z + 26, (uint16_t)nl);
	memcpy(z + 30, nm, nl); memcpy(z + 30 + nl, data, n);
	le32(c, 0x02014b50u); le16(c + 4, 20); le16(c + 6, 10); le32(c + 16, crc); le32(c + 20, n); le32(c + 24, n); le16(c + 28, (uint16_t)nl);
	memcpy(c + 46, nm, nl);
	e = c + 46 + nl;
	le32(e, 0x06054b50u); le16(e + 8, 1); le16(e + 10, 1); le32(e + 12, 46u + nl); le32(e + 16, cd);
	return cd + 46u + nl + 22u;
}

/* One expected object: depth, level, opened_by_packer, opened_by. */
struct want {
	unsigned depth, level, packer;
	const char *by;
};

static void expect(const char *cs, const struct want *w, unsigned n)
{
	unsigned i;

	printf("  %s: %u object(s)\n", cs, n_rows);
	for (i = 0; i < n_rows; i++)
		printf("    depth=%u level=%s packer=%u by=%s len=%llu\n", rows[i].depth, kof_child_level_name(rows[i].level),
		       rows[i].packer, rows[i].by, (unsigned long long)rows[i].len);
	if (n_rows != n) {
		printf("  FAIL %s: %u objects, want %u\n", cs, n_rows, n);
		fails++;
		return;
	}
	for (i = 0; i < n; i++) {
		if (rows[i].depth == w[i].depth && rows[i].level == w[i].level && rows[i].packer == w[i].packer &&
		    !strcmp(rows[i].by, w[i].by))
			continue;
		printf("  FAIL %s object %u: depth=%u level=%u packer=%u by=%s, want depth=%u level=%u packer=%u by=%s\n", cs, i,
		       rows[i].depth, rows[i].level, rows[i].packer, rows[i].by, w[i].depth, w[i].level, w[i].packer, w[i].by);
		fails++;
	}
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	static const uint8_t key[3] = { 0xa5, 0x3c, 0x01 };
	static uint8_t layer[FILEMAX + 4096], elf[FILEMAX + 8192];
	char path[256];
	kof_engine *eng = keng_open(db);
	kof_scanner *sc;
	uint8_t *f = malloc(FILEMAX);
	uint64_t nl, ne;
	uint32_t flen;

	if (!eng) {
		printf("unpack chain: no database at %s\n", db);
		return 2;
	}
	sc = kscan_new(eng);
	if (!sc || !f)
		return 2;
	snprintf(path, sizeof path, "build/test/unpack-chain-%d.bin", (int)getpid());
	printf("unpack_chain\n");

	/* A. PACKED ONLY: a UPX/ELF whose original is plain code. */
	make_original(0);
	flen = build(f, S_PACKED_F22);
	if (!scan(sc, path, f, flen))
		return 2;
	{
		static const struct want w[] = {
			{ 0, KOF_LEVEL_NONE, 1, "UPX" },
			{ 1, KOF_LEVEL_UNPACK, 0, "-" },
		};
		expect("A packed only", w, sizeof w / sizeof w[0]);
	}

	/* B. CRYPTED ONLY: one XOR layer at the entry of an ELF. */
	nl = wrap(layer, payload, sizeof payload, 0xcf, 0xe0, 0x22, key, 3);
	ne = build_elf(elf, layer, nl);
	if (!scan(sc, path, elf, ne))
		return 2;
	{
		static const struct want w[] = {
			{ 0, KOF_LEVEL_NONE, 1, "XOR" },
			{ 1, KOF_LEVEL_UNPACK, 0, "-" },
		};
		expect("B crypted only", w, sizeof w / sizeof w[0]);
	}

	/* C. PACKED THEN CRYPTED: the UPX original carries the XOR layer at its entry (CODE_AT), so the child UPX gives back is
	 * what DECRYPT opens. */
	make_original(0);
	nl = wrap(layer, payload, sizeof payload, 0x71, 0xa8, 0xe4, key, 3);
	memcpy(orig + CODE_AT, layer, (size_t)nl);
	flen = build(f, S_PACKED_F22);
	if (!scan(sc, path, f, flen))
		return 2;
	{
		static const struct want w[] = {
			{ 0, KOF_LEVEL_NONE, 1, "UPX" },
			/* depth 1, UPX's child, is opened by XOR and not reported: the XOR module supersedes the layer it peeled
			 * (kof_rebuild_supersedes, msf_xor.c "ONE OBJECT, NOT THREE") */
			{ 2, KOF_LEVEL_UNPACK, 0, "-" },
		};
		expect("C packed then crypted", w, sizeof w / sizeof w[0]);
	}

	/* D. CRYPTED THEN PACKED: an XOR layer whose plaintext is a whole UPX/ELF file. */
	make_original(0);
	flen = build(f, S_PACKED_F22);
	nl = wrap(layer, f, flen, 0x95, 0x24, 0x45, key, 3);
	ne = build_elf(elf, layer, nl);
	if (!scan(sc, path, elf, ne))
		return 2;
	{
		static const struct want w[] = {
			{ 0, KOF_LEVEL_NONE, 1, "XOR" },
			/* PIPE-22 (fixed 2026-12-06): UPX opened the object a decrypt declared the image of, and the object says a packer opened it */
			{ 1, KOF_LEVEL_UNPACK, 1, "UPX" },
			{ 2, KOF_LEVEL_UNPACK, 0, "-" },
		};
		expect("D crypted then packed", w, sizeof w / sizeof w[0]);
	}

	/* E. A CONTAINER: the zip module opens the archive and is no packer - opened_by_packer is the OPENER's step (PN-1), not "something opened it". */
	{
		static const uint8_t txt[] = "plain text inside an archive\n";
		static uint8_t z[512];
		const uint32_t zn = zip_one(z, txt, sizeof txt - 1u);

		if (!scan(sc, path, z, zn))
			return 2;
		printf("  E zip: root opened by %s, packer %u\n", n_rows ? rows[0].by : "?", n_rows ? rows[0].packer : 9u);
		if (!n_rows || !strcmp(rows[0].by, "-") || rows[0].packer != 0u) {
			printf("  FAIL E zip: the archive must be opened (by %s) and not by a packer (packer %u)\n", n_rows ? rows[0].by : "?",
			       n_rows ? rows[0].packer : 9u);
			fails++;
		}
	}

	unlink(path);
	free(f);
	kscan_free(sc);
	keng_close(eng);
	printf("%s\n", fails ? "FAIL" : "PASS");
	return fails ? 1 : 0;
}
