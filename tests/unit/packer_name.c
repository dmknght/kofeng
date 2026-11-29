/*
 * packer_name - ONE PACKER, ONE NAME: the engine reports a recognised packer as two values,
 * kof_result.opened_by (the name: the opening module's KOF_TARGET_CONTENT) and
 * kof_result.packer_build (the version the module read from the binary, or NULL), whichever
 * path of the module opened the file.
 *
 * The defect (owner, 2026-11-23): one packer had two names. upx_elf_00 named a file "UPX.ELF"
 * (the prefix of its first debug note, mod_tag) when it read a version out of the stub's
 * "$Id: UPX x.yy" string, and "Unpack:ELF?UPX" (unwrap_name: step, format, content) when it
 * did not, because unwrap_name ran only for a module that had not called kof_rebuild_build.
 * Measured on /mnt/games/normtest/review_child/mixed: 48 objects "UPX.ELF", 12 "Unpack:ELF?UPX".
 *
 * Built from inert bytes (tests/unit/upx_elf_fixture.h): the same UPX-packed ELF scanned twice,
 * once as it is and once with "$Id: UPX 3.95 ..." written into the loader's bytes. Both scans
 * must open the file (a child comes out), name it "UPX", and differ only in the version.
 *
 * Why the old tests missed it: (c) every test that ran the UPX/ELF module (upx_elf_stored,
 * upx_elf_dyn_shortfall) checked the unpacked bytes and never the name the result carried, and
 * the only test of the name (api_engine_modabi) pinned the debug-note prefix as the right answer.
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

/* What the scan said about the file itself, and whether a child came out of it. */
struct seen {
	char     name[64], ver[64];
	int      has_name, has_ver, kids;
	uint8_t  opened_by_packer;
};

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *res, void *user)
{
	struct seen *s = user;

	(void)bytes;
	(void)len;
	if (strstr(name, "//")) {
		s->kids++;
		return 0;
	}
	s->has_name = res->opened_by != NULL;
	s->has_ver = res->packer_build != NULL;
	snprintf(s->name, sizeof s->name, "%s", res->opened_by ? res->opened_by : "");
	snprintf(s->ver, sizeof s->ver, "%s", res->packer_build ? res->packer_build : "");
	s->opened_by_packer = res->opened_by_packer;
	return 0;
}

static void scan_file(kof_scanner *sc, const char *path, const uint8_t *f, uint32_t flen, struct seen *s)
{
	struct kof_scan_option opt;
	FILE *fp = fopen(path, "wb");

	memset(s, 0, sizeof *s);
	if (!fp || fwrite(f, 1, flen, fp) != flen) {
		CK(0, "could not write %s", path);
		if (fp)
			fclose(fp);
		return;
	}
	fclose(fp);
	memset(&opt, 0, sizeof opt);
	opt.max_produced_bytes = 1u << 20;
	opt.max_resident_bytes = 16u << 20;
	opt.max_object_bytes   = 2u << 20;
	kscan_path(sc, path, &opt, on_object, s);
}

/* The loader's 200 bytes of nops after the chain's end hold the $Id string in a real stub. */
static int put_id(uint8_t *f, uint32_t flen, const char *id)
{
	uint32_t i, run = 0;

	for (i = 0; i < flen; i++) {
		run = f[i] == 0x90u ? run + 1u : 0u;
		if (run == 200u) {
			memcpy(f + i + 1u - 200u + 8u, id, strlen(id));
			return 1;
		}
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
	struct seen plain, with_id, short_id;
	uint32_t flen;

	if (!eng) {
		printf("packer name: no database at %s - skipped\n", db);
		return 0;
	}
	sc = kscan_new(eng);
	if (!sc || !f)
		return 1;
	snprintf(path, sizeof path, "build/test/packer-name-%d.bin", (int)getpid());

	make_original(0);
	flen = build(f, S_STORED_F22);
	CK(flen != 0, "the fixture builds");

	/* No $Id: the module reads no version and calls nothing. */
	scan_file(sc, path, f, flen, &plain);
	CK(plain.kids >= 1, "the UPX/ELF module opens the fixture (%d children)", plain.kids);
	CK(plain.has_name && !strcmp(plain.name, "UPX"), "without $Id the name is the declared content \"UPX\" (got \"%s\")", plain.name);
	CK(!plain.has_ver, "without $Id there is no version (got \"%s\")", plain.ver);
	CK(plain.opened_by_packer, "and a packer opened it");

	/* With $Id: the same name, and the version alone. */
	CK(put_id(f, flen, "$Id: UPX 3.95 Copyright (C) 1996-2018 the UPX Team"), "room for the $Id string");
	scan_file(sc, path, f, flen, &with_id);
	CK(with_id.kids >= 1, "the module still opens it (%d children)", with_id.kids);
	CK(with_id.has_name && !strcmp(with_id.name, "UPX"), "with $Id the name is still \"UPX\" (got \"%s\")", with_id.name);
	CK(with_id.has_ver && !strcmp(with_id.ver, "3.95"), "and the version is the text read from the binary alone (got \"%s\")", with_id.ver);

	/* ONE PACKER, ONE NAME: the two paths agree on it. */
	CK(!strcmp(plain.name, with_id.name), "one name for both paths (\"%s\" vs \"%s\")", plain.name, with_id.name);

	/* A release under three characters is not read as one: the name stays, the version does not. */
	make_original(0);
	flen = build(f, S_STORED_F22);
	CK(put_id(f, flen, "$Id: UPX 3 "), "room for the short $Id string");
	scan_file(sc, path, f, flen, &short_id);
	CK(short_id.has_name && !strcmp(short_id.name, "UPX") && !short_id.has_ver,
	   "a cut $Id gives the name and no version (\"%s\", \"%s\")", short_id.name, short_id.ver);

	unlink(path);
	kscan_free(sc);
	keng_close(eng);
	free(f);
	printf("packer name: %u failure(s)\n", fails);
	return fails ? 1 : 0;
}
