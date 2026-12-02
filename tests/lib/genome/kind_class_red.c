/*
 * kind_class_red.c - "is this image managed code" had THREE answers (2026-11-23, found while moving the kind decisions to
 * one place): the function table said managed only for an IL-only CLI header (COMIMAGE_FLAGS_ILONLY, PMA-5), the lineage
 * class (kgenome_diag_class_of) said managed for ANY CLI header, and the region cut asks whether metadata heaps exist. A
 * mixed-mode (C++/CLI) image holds native code: the function table follows it and the lineage was told there was nothing
 * native to follow. Now the class reads the image's kind (pe_kind.c), the one decision.
 *
 * Constructed bytes: a PE32 x86 EXE with one executable section and a COM descriptor whose CLI header has Flags 0
 * (mixed) or 1 (IL only). Written against the parse and the class only, so it runs on the code before the change too.
 *
 * Why the old tests missed it: (b) the only managed fixtures were IL-only; no test built a CLI header without ILONLY.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <kgenome.h>
#include "../../info_itab.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }

#define SIZE 0x800u

/* PE32 i386 EXE: .text at RVA 0x1000 / raw 0x400 (0x400 bytes); the CLI header at RVA 0x1100. */
static void build(uint8_t *f, uint32_t clr_flags)
{
	const uint32_t opt = 0x80u + 4u + 20u, sec = opt + 224u;
	uint8_t *s;

	memset(f, 0, SIZE);
	f[0] = 'M'; f[1] = 'Z';
	put32(f + 0x3c, 0x80);
	memcpy(f + 0x80, "PE\0\0", 4);
	put16(f + 0x84, 0x14c);
	put16(f + 0x86, 1);
	put16(f + 0x94, 224);
	put16(f + 0x96, 0x0102);
	put16(f + opt, 0x10b);
	put32(f + opt + 16, 0x1000);            /* AddressOfEntryPoint: the native stub */
	put32(f + opt + 28, 0x400000);
	put32(f + opt + 32, 0x1000);
	put32(f + opt + 36, 0x200);
	put32(f + opt + 56, 0x2000);
	put32(f + opt + 60, 0x400);
	put16(f + opt + 68, 3);                 /* console */
	put32(f + opt + 92, 16);
	put32(f + opt + 96 + 14 * 8, 0x1100);   /* COM descriptor */
	put32(f + opt + 96 + 14 * 8 + 4, 72);
	s = f + sec;
	memcpy(s, ".text", 5);
	put32(s + 8, 0x400); put32(s + 12, 0x1000); put32(s + 16, 0x400); put32(s + 20, 0x400);
	put32(s + 36, 0x60000020u);
	f[0x400] = 0xff; f[0x401] = 0x25;       /* jmp [_CorExeMain] */
	put32(f + 0x500, 72);                   /* cb */
	put16(f + 0x504, 2); put16(f + 0x506, 5);
	put32(f + 0x500 + 16, clr_flags);
}

int main(void)
{
	static uint8_t f[SIZE];
	static struct kgenome_pe_info pi;
	itab_pe(&pi);
	struct kgenome_obj o;
	unsigned c;

	build(f, 0);
	memset(&pi, 0, sizeof pi); itab_pe(&pi);
	CK(kgenome_pe_image_parse(kof_buf_make(f, SIZE), itab_pe(&pi), &o));
	CK(pi.clr_len != 0);
	c = kgenome_diag_class_of(&o);
	printf("  mixed-mode  class 0x%x\n", c);
	CK(!(c & KGENOME_CLASS_MANAGED));        /* RED before: any CLI header said managed */

	build(f, 1);
	memset(&pi, 0, sizeof pi); itab_pe(&pi);
	CK(kgenome_pe_image_parse(kof_buf_make(f, SIZE), itab_pe(&pi), &o));
	c = kgenome_diag_class_of(&o);
	printf("  il-only     class 0x%x\n", c);
	CK((c & KGENOME_CLASS_MANAGED) != 0);

	printf(failures ? "kind_class_red: %d failure(s)\n" : "kind_class_red: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
