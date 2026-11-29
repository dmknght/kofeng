/*
 * pesec_delphi_unsup.c - a Delphi-shaped PE32 was reported "Unsupported by this build" (PESEC-D2).
 *
 * Measured on the incident sample (filedata_1, Delphi PE32 i386, 11 sections, 2026-11-18): kofscanner
 * says the FILE is "Unsupported by this build". A DEBUG trace shows the UNPACK step's VMProtect module
 * (bases/unp/vmprotect_pe.c, kof_unpack) calling oc_rebuild_broken(KOF_BROKEN_UNSUPPORTED) and leaving
 * no note. Cause (read, then reproduced here): the 3.9+ branch counts every section with a VirtualSize,
 * no raw size, no raw offset and no UNINIT bit (0x80) as a packed destination. Delphi writes .bss and
 * .tls exactly so (characteristics 0xC0000000), which gives two such sections = VMP_MIN_BLK. The module
 * then finds no table and reports UNSUPPORTED about a plain, unpacked program.
 *
 * Fixed in the module: the 3.9+ shape needs a hollow section that is CODE or EXECUTE (what the packer
 * leaves and a linker never writes; 411 of 411 such files in a 7909-PE corpus, 0 of 67 Delphi files).
 * Row D failed on the old module (broken was KOF_BROKEN_UNSUPPORTED) and passes on the fixed one.
 *   D  the Delphi shape (.text .data, then .bss and .tls with no file bytes, 0xC0000000): KOF_BROKEN_NONE.
 *   C  control, the same bytes with the UNINIT bit set on .bss (one hollow section left): KOF_BROKEN_NONE.
 *   T  control, .tls alone given file bytes and .bss kept as Delphi writes it: NONE (one hollow section).
 *   V  the packer's shape is still recognised: the same file with .text hollow too (no file bytes,
 *      0x60000020) and no table in it is KOF_BROKEN_UNSUPPORTED, as before (mutant: a module that drops
 *      the 3.9+ branch altogether passes D, C and T and fails here).
 *
 * The bytes are built here; the sample is only where the shape was measured.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../libkofeng/kofeng.h"

static int fails;
#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

#define PE_N 0x800u

static void w(uint8_t *b, uint32_t off, uint64_t v, unsigned n)
{
	unsigned i;

	for (i = 0; i < n; i++)
		b[off + i] = (uint8_t)(v >> (8u * i));
}

struct sec { const char *name; uint32_t va, vs, raw_off, raw_sz, ch; };

/* A PE32 i386 with the sections given: headers in the first 0x400 bytes, the entry at .text. */
static void make_pe(uint8_t *b, const struct sec *s, unsigned n)
{
	const uint32_t lfanew = 0x80, opt = lfanew + 24u, sect = opt + 224u;
	unsigned i;

	memset(b, 0, PE_N);
	b[0] = 'M'; b[1] = 'Z';
	w(b, 0x3c, lfanew, 4);
	memcpy(b + lfanew, "PE\0\0", 4);
	w(b, lfanew + 4, 0x14c, 2);              /* i386 */
	w(b, lfanew + 6, n, 2);
	w(b, lfanew + 20, 224, 2);
	w(b, lfanew + 22, 0x0102, 2);            /* executable, 32-bit */
	w(b, opt, 0x10b, 2);
	w(b, opt + 4, 0x200, 4);                 /* SizeOfCode */
	w(b, opt + 16, 0x1000, 4);               /* entry */
	w(b, opt + 20, 0x1000, 4);               /* BaseOfCode */
	w(b, opt + 28, 0x400000, 4);             /* ImageBase */
	w(b, opt + 32, 0x1000, 4);               /* SectionAlignment */
	w(b, opt + 36, 0x200, 4);                /* FileAlignment */
	w(b, opt + 40, 4, 2);                    /* OS version */
	w(b, opt + 48, 4, 2);                    /* subsystem version */
	w(b, opt + 56, 0x6000, 4);               /* SizeOfImage */
	w(b, opt + 60, 0x400, 4);                /* SizeOfHeaders */
	w(b, opt + 68, 2, 2);                    /* GUI */
	w(b, opt + 72, 0x100000, 4);
	w(b, opt + 76, 0x4000, 4);
	w(b, opt + 80, 0x100000, 4);
	w(b, opt + 84, 0x1000, 4);
	w(b, opt + 92, 16, 4);                   /* NumberOfRvaAndSizes */
	for (i = 0; i < n; i++) {
		uint8_t *h = b + sect + i * 40u;

		memcpy(h, s[i].name, strlen(s[i].name));
		w(b, sect + i * 40u + 8, s[i].vs, 4);
		w(b, sect + i * 40u + 12, s[i].va, 4);
		w(b, sect + i * 40u + 16, s[i].raw_sz, 4);
		w(b, sect + i * 40u + 20, s[i].raw_off, 4);
		w(b, sect + i * 40u + 36, s[i].ch, 4);
	}
	/* .text: a short function and int3 fill; .data: a counted pattern that is not a packed stream */
	memset(b + 0x400, 0xcc, 0x200);
	{
		static const uint8_t code[] = { 0x55, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3 };

		memcpy(b + 0x400, code, sizeof code);
	}
	for (i = 0; i < 0x200u; i++)
		b[0x600 + i] = (uint8_t)(i * 7u);
}

static uint32_t g_broken;
static unsigned g_objs;

static int on_object(const char *name, const void *bytes, uint64_t len, const struct kof_result *r, void *user)
{
	(void)bytes; (void)len; (void)user;
	g_objs++;
	if (strcmp(name, "pe") == 0)
		g_broken = r->broken;           /* the file itself, not its normalised view */
	return 0;
}

static uint32_t scan(struct kof_engine *eng, const uint8_t *b)
{
	struct kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option opt;

	CK(sc != NULL);
	if (!sc)
		return 0xffffffffu;
	memset(&opt, 0, sizeof opt);
	opt.max_object_depth = 4;
	opt.heur_level = KOF_HEUR_LEVEL_MAX;
	opt.emu_use = KOF_EMU_NEVER;
	g_broken = 0xffffffffu;
	g_objs = 0;
	kscan_bytes(sc, b, PE_N, "pe", &opt, on_object, NULL);
	kscan_free(sc);
	CK(g_objs >= 1u);
	return g_broken;
}

int main(void)
{
	static uint8_t b[PE_N];
	struct kof_engine *eng = keng_open("build/release/databases");
	struct sec delphi[4] = {
		{ ".text", 0x1000, 0x200,  0x400, 0x200, 0x60000020u },
		{ ".data", 0x2000, 0x200,  0x600, 0x200, 0xc0000040u },
		{ ".bss",  0x3000, 0x2000, 0,     0,     0xc0000000u },
		{ ".tls",  0x5000, 0x44,   0,     0,     0xc0000000u },
	};
	uint32_t br;

	CK(eng != NULL);
	if (!eng) {
		printf("pesec_delphi_unsup: no release database (build it with make)\n");
		return 1;
	}

	/* D: PESEC-D2 - a plain Delphi layout is finished, not "Unsupported by this build" */
	make_pe(b, delphi, 4);
	br = scan(eng, b);
	printf("  D: Delphi shape (.bss and .tls hollow, 0xC0000000): broken %u (%s)\n", br, kverdict_broken_name(br));
	CK(br == KOF_BROKEN_NONE);              /* PESEC-D2: was KOF_BROKEN_UNSUPPORTED */

	/* C: one bit apart - .bss carries UNINIT - and the object is finished */
	delphi[2].ch = 0xc0000080u;
	make_pe(b, delphi, 4);
	br = scan(eng, b);
	printf("  C: .bss with UNINIT: broken %u (%s)\n", br, kverdict_broken_name(br));
	CK(br == KOF_BROKEN_NONE);

	/* T: .bss as Delphi writes it, .tls given file bytes: one hollow section, finished */
	delphi[2].ch = 0xc0000000u;
	delphi[3].raw_off = 0x600;
	delphi[3].raw_sz = 0x200;
	make_pe(b, delphi, 4);
	br = scan(eng, b);
	printf("  T: only .bss hollow: broken %u (%s)\n", br, kverdict_broken_name(br));
	CK(br == KOF_BROKEN_NONE);

	/* V: the code section hollow as well - the packer's shape, with no table: still said, not called clean */
	{
		/* the entry is in the one section with bytes, the stub's; .text has none */
		const struct sec packed[4] = {
			{ ".stub", 0x1000, 0x200,  0x400, 0x200, 0x60000020u },
			{ ".text", 0x2000, 0x1000, 0,     0,     0x60000020u },
			{ ".bss",  0x3000, 0x2000, 0,     0,     0xc0000000u },
			{ ".tls",  0x5000, 0x44,   0,     0,     0xc0000000u },
		};

		make_pe(b, packed, 4);
	}
	br = scan(eng, b);
	printf("  V: .text hollow too (no table): broken %u (%s)\n", br, kverdict_broken_name(br));
	CK(br == KOF_BROKEN_UNSUPPORTED);

	keng_close(eng);
	printf("pesec_delphi_unsup: %d failure(s)\n", fails);
	return fails != 0;
}
