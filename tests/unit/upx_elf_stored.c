/*
 * upx_elf_stored - UPX-ELF-DYN-SHORTFALL, reproduced from simulated bytes.
 *
 * The UPX/ELF module (bases/unp/upx_elf_00.c) is a blob, so the only way to run it is the whole
 * engine: this builds small UPX-packed ELFs at run time from inert bytes (block 0 an ELF64 header
 * and its program headers, packed with a literal/match NRV2B stream from
 * tests/lib/uncoat/hostile_nrvenc.h), scans them and requires the unpacked object to be the
 * original byte for byte. No sample and no packed real file.
 *
 * The two shapes that lost bytes, measured on `upx 4.2.4` output of one test source (the PIE
 * build kept 4096 of 17144 bytes, the static one 674504 of 759432):
 *   1. a STORED block in the chain: sz_cpr == sz_unc, method byte 0 (the stub copies it). The
 *      module took method 0 for "not a coding: the chain ended" and dropped the code segment and
 *      everything after it.
 *   2. a format-22 PackHeader whose sizes are the WHOLE file's (u_len = p_filesize, c_len = the
 *      PackHeader's own offset): the tail block (section headers and what follows the last
 *      PT_LOAD) was looked for under that pair, never found, and dropped.
 *   5. the x86 branch filter (ftid 0x49): the module put back displacement = stored - (offset of the NEXT instruction), four short of the original
 *      (UPX's filter adds the offset of the displacement FIELD): measured on the static fixture, 13854 bytes of the code differed from `upx -d`.
 * And what the fix must not do:
 *   3. a record of two equal sizes AFTER the layout is filled is not a block (the chain ends where
 *      the last PT_LOAD ends);
 *   4. a record whose method the module does not run, BEFORE the layout is filled, is a short
 *      unpack and is said (kof_result.broken UNSUPPORTED on the packed object, the module's
 *      container, which is where kof_rebuild_broken lands), not a clean end.
 *
 * Why the old tests missed it: (a) no test ran a stored block or a format-22 tail through the
 * module (the lines were never executed), nor the x86 inverse filter (tests/unit/upx_filter_words.c
 * covers the ARM and PowerPC word filters only); the fixture pin tests/unit/upx_elf_dyn_shortfall.c
 * measured the loss and pinned it as today's behaviour (c).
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

static unsigned fails;
#define CK(c, ...)                                                               \
	do {                                                                     \
		if (!(c)) {                                                      \
			fails++;                                                 \
			printf("FAIL %s:%d ", __FILE__, __LINE__);               \
			printf(__VA_ARGS__);                                     \
			printf("\n");                                            \
		}                                                                \
	} while (0)

static uint8_t got_obj[ORIG + 4096];
static uint64_t got_len;
static uint32_t got_broken, root_broken;
static int got_found;

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	(void)user;
	if (!strstr(name, "//"))
		root_broken = res->broken;
	if (strstr(name, "//") && !got_found) {
		memcpy(got_obj, bytes, len < sizeof got_obj ? (size_t)len : sizeof got_obj);
		got_len = len;
		got_broken = res->broken;
		got_found = 1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	char path[256];
	kof_engine *eng = keng_open(db);
	kof_scanner *sc;
	uint8_t *f = malloc(FILEMAX);
	unsigned round, sh;

	if (!eng) {
		printf("upx elf stored: no database at %s - skipped\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	if (!sc || !f)
		return 1;
	snprintf(path, sizeof path, "build/test/upx-stored-%d.bin", (int)getpid());

	for (sh = S_STORED_F22; sh <= S_UNKNOWN_METHOD; sh++) {
		for (round = 0; round < 4; round++) {
			struct kof_scan_option opt;
			uint32_t flen, i;
			FILE *fp;

			make_original(round);
			if (sh == S_FILTER49)
				plant_branches(round);
			flen = build(f, (enum shape)sh);
			if (!flen)
				continue;               /* a marker the filter could not keep: not a file UPX writes */
			fp = fopen(path, "wb");
			if (!fp || fwrite(f, 1, flen, fp) != flen)
				return 1;
			fclose(fp);

			memset(&opt, 0, sizeof opt);
			opt.max_produced_bytes = 1u << 20;
			opt.max_resident_bytes = 16u << 20;
			opt.max_object_bytes   = 2u << 20;
			got_found = 0;
			got_len = 0;
			got_broken = root_broken = 0;
			kscan_path(sc, path, &opt, on_object, NULL);
			CK(got_found, "shape %u round %u: no unpacked object", sh, round);
			if (!got_found)
				continue;
			if (sh == S_UNKNOWN_METHOD) {
				/* header page and its gap only, and SAID: the layout wants the code segment */
				CK(got_len == CODE_AT, "shape %u round %u: %llu bytes, want the header page %u",
				   sh, round, (unsigned long long)got_len, CODE_AT);
				CK(root_broken == KOF_BROKEN_UNSUPPORTED,
				   "shape %u round %u: a chain cut by a coding this build lacks is broken=%u (root %u), want UNSUPPORTED",
				   sh, round, got_broken, root_broken);
				continue;
			}
			CK(got_len == ORIG, "shape %u round %u: unpacked %llu bytes, the original is %u",
			   sh, round, (unsigned long long)got_len, ORIG);
			for (i = 0; i < ORIG && i < got_len && got_obj[i] == orig[i]; i++)
				;
			CK(i == ORIG, "shape %u round %u: first byte that is not the original: %u", sh, round, i);
			CK(got_broken == KOF_BROKEN_NONE && root_broken == KOF_BROKEN_NONE,
			   "shape %u round %u: a whole unpack is broken=%u (root %u)", sh, round, got_broken, root_broken);
		}
	}
	unlink(path);
	kscan_free(sc);
	keng_close(eng);
	free(f);
	printf("upx elf stored: %u failure(s)\n", fails);
	return fails ? 1 : 0;
}
