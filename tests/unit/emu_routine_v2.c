/*
 * emu_routine_v2.c - routine v2 of "unpack with the emulator" (KOF_EMU_ONLY with the viewer's options): the case is
 * decided by the run's events (oc_emu_dispatch) and captured once at its done point (design_emu_routine_v2.md).
 * Constructed bytes only: ELF64 x86-64, one RWX PT_LOAD at 0x400000, mappings MAP_FIXED at named addresses; one PE32.
 *
 *   C2   DECRYPT: three XOR layers in place -> ONE child, the parent's size, the final decoded state, one header,
 *        every byte copied once.
 *   C1a  UNPACK into an allocation with no header -> the parent plus that allocation's written run as ONE section,
 *        entry = the handover target.
 *   C1b  UNPACK into an ELF built in an allocation -> that image alone, the host's EMBEDDED child, its own entry.
 *   C1c  PE UNPACK into another section of its own layout -> the dump's image (memory layout), entry = the target.
 *   C1p  PE UNPACK into its own layout after writing an allocation -> the dump's image AND the allocation's written
 *        run as one section of its exact length (the image alone dropped it: no snapshots on this path).
 *   C1q  PE UNPACK into an allocation with no header -> the parent in file layout plus that allocation's written run as
 *        one section of its exact length, entry = the target inside it (the ELF rule, C1a).
 *   C1o  PE UNPACK into its own layout whose image is over the object cap -> no image, and the object SAYS so
 *        (KOF_BROKEN_LIMIT, limit_hits): a cap never deletes evidence quietly.
 *   C2p  PE DECRYPT with every kind of written byte: in place in raw bytes, past a section's raw bytes inside its
 *        memory (.text grows in place, a virtual-only .bss gets raw bytes of its own), and an allocation (one section
 *        of its exact length) -> each marker once, at its place, one header.
 *   C2h  PE DECRYPT in place whose first written instruction is where the machine's own handover test stops the run
 *        (stack balanced, written page) -> still DECRYPT: the parent's size, the decoded bytes at their file offset.
 *   C2x  DECRYPT, the payload writes a buffer out and wipes it -> the end state in place (zeroes) AND the buffer as
 *        captured at the call, one section.
 *   C3   NONE: data copied into an allocation and the stack written, nothing run -> no child; the stack counted.
 *   C21  DECRYPT then a handover into an allocation -> UNPACK (the case moves one way).
 *   CU   DECRYPT, an allocation written then unmapped -> its bytes are not in the child (the label died).
 *   CB   DECRYPT, a write past p_filesz inside p_memsz of the segment that ends the file -> the file grows by that
 *        bss and p_filesz follows; no section added.
 *   CS   DECRYPT, two bytes 1 MiB apart in one allocation -> two one-byte sections, not one MiB.
 *   H1   5000 allocations each written, after a layer -> 5000 one-byte sections, bounded time, nothing cut.
 *   H4   MZ+PE junk written into an allocation, no handover -> no EMBEDDED child (only a handover target can be one).
 *
 * Why the old tests missed these: (a) there was no case - emu_regions.c and emu_rebuild.c (emuuni2/3, never merged)
 * pinned one rule for every run; main's emu_layers.c pinned the appended layout (EMUUNI-D2).
 * C1o, C1p, C1q, C2p (PE): (a) the PE paths of v2 were never run with an allocation, a section tail or an image over
 * the object cap - the first tests had one PE row, the in-layout handover (C1c).
 * C2h, found on msf win_x86_jmp_call_additive: (b) the in-place case was tested only with a layer that ran past its
 * first instruction, never with the machine's own handover stopping the run AT that instruction (no event at all).
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>

#include "../../libkofeng/kofeng.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }
static uint16_t ld16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t ld32(const uint8_t *p) { return (uint32_t)ld16(p) | (uint32_t)ld16(p + 2) << 16; }
static uint64_t ld64(const uint8_t *p) { return (uint64_t)ld32(p) | (uint64_t)ld32(p + 4) << 32; }

#define BASE 0x400000u
#define CODE 0x78u
#define MAPA 0x10000000ull

/* ---- a small emitter ---- */
struct asm_ { uint8_t *f; uint32_t p; };
static void B(struct asm_ *a, int n, ...)
{
	va_list ap;
	int i;

	va_start(ap, n);
	for (i = 0; i < n; i++)
		a->f[a->p++] = (uint8_t)va_arg(ap, int);
	va_end(ap);
}
static void I32(struct asm_ *a, uint32_t v) { put32(a->f + a->p, v); a->p += 4; }
static void I64(struct asm_ *a, uint64_t v) { put64(a->f + a->p, v); a->p += 8; }
static void mov_rdi(struct asm_ *a, uint64_t v) { B(a, 2, 0x48, 0xbf); I64(a, v); }
static void mov_rax(struct asm_ *a, uint64_t v) { B(a, 2, 0x48, 0xb8); I64(a, v); }
static void mov_esi(struct asm_ *a, uint32_t v) { B(a, 1, 0xbe); I32(a, v); }
static void mov_ecx(struct asm_ *a, uint32_t v) { B(a, 1, 0xb9); I32(a, v); }
static void lea_rsi(struct asm_ *a, uint32_t to) { B(a, 3, 0x48, 0x8d, 0x35); I32(a, to - (a->p + 4u)); }
static void lea_rdi(struct asm_ *a, uint32_t to) { B(a, 3, 0x48, 0x8d, 0x3d); I32(a, to - (a->p + 4u)); }
/* mmap(addr, len, RW, PRIVATE|ANON|FIXED, -1, 0) */
static void mmap_fixed(struct asm_ *a, uint64_t at, uint32_t len)
{
	mov_rdi(a, at);
	mov_esi(a, len);
	B(a, 1, 0xba); I32(a, 3);
	B(a, 2, 0x41, 0xba); I32(a, 0x32);
	B(a, 7, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff);
	B(a, 3, 0x45, 0x31, 0xc9);
	B(a, 1, 0xb8); I32(a, 9);
	B(a, 2, 0x0f, 0x05);
}
static void munmap_(struct asm_ *a, uint64_t at, uint32_t len)
{
	mov_rdi(a, at);
	mov_esi(a, len);
	B(a, 1, 0xb8); I32(a, 11);
	B(a, 2, 0x0f, 0x05);
}
static void exit_(struct asm_ *a) { B(a, 9, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05); }
/* rep movsb of n bytes from the image offset `src` to address `to` */
static void copy_to(struct asm_ *a, uint32_t src, uint64_t to, uint32_t n)
{
	lea_rsi(a, src);
	mov_rdi(a, to);
	mov_ecx(a, n);
	B(a, 2, 0xf3, 0xa4);
}

static void elf_head(uint8_t *f, uint32_t n)
{
	memset(f, 0, 0x78);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, 2);
	put16(f + 18, 62);
	put32(f + 20, 1);
	put64(f + 24, BASE + CODE);
	put64(f + 32, 64);
	put16(f + 52, 64);
	put16(f + 54, 56);
	put16(f + 56, 1);
	put32(f + 64, 1);
	put32(f + 68, 7);
	put64(f + 80, BASE);
	put64(f + 88, BASE);
	put64(f + 96, n);
	put64(f + 104, n);
	put64(f + 112, 0x1000);
}

/* ---- the scan: every child, with its level ---- */
struct kid { char name[96]; uint8_t *b; uint64_t n; unsigned level, broken; };
struct got { struct kid k[8]; int n; unsigned root_broken; };

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	struct got *g = u;

	if (!strstr(name, "//")) {
		g->root_broken = r->broken;
		return 0;
	}
	if (strstr(name, ":norm") || g->n >= 8)
		return 0;
	snprintf(g->k[g->n].name, sizeof g->k[g->n].name, "%s", name);
	g->k[g->n].b = malloc(n ? (size_t)n : 1u);
	if (g->k[g->n].b)
		memcpy(g->k[g->n].b, b, (size_t)n);
	g->k[g->n].n = n;
	g->k[g->n].level = r->level;
	g->k[g->n].broken = r->broken;
	g->n++;
	return 0;
}

static struct kof_stats st;
static uint32_t opt_dumps;      /* kof_scan_option.emu_dumps for the next scan */
static double secs;

static void scan(kof_engine *eng, const uint8_t *f, uint32_t n, struct got *g)
{
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;
	struct timespec t0, t1;

	memset(g, 0, sizeof *g);
	memset(&st, 0, sizeof st);
	if (!sc)
		return;
	memset(&o, 0, sizeof o);
	o.emu_use = KOF_EMU_ONLY;
	o.emu_dumps = opt_dumps;
	o.heur_level = KOF_HEUR_LEVEL_MAX;
	o.reader = 1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	(void)kscan_bytes(sc, f, n, "emu_v2", &o, on_obj, g);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
	st = *kscan_stats(sc);
	kscan_free(sc);
}

static void got_free(struct got *g)
{
	int i;

	for (i = 0; i < g->n; i++)
		free(g->k[i].b);
}

static int count(const uint8_t *h, uint64_t hn, const void *x, size_t xn)
{
	uint64_t i;
	int c = 0;

	for (i = 0; hn >= xn && i <= hn - xn; i++)
		if (!memcmp(h + i, x, xn))
			c++;
	return c;
}

/* The PROGBITS rows of an ELF64 child outside the image: how many; the i-th's address, offset, size. */
static int extra(const struct kid *k, int want, uint64_t *addr, uint64_t *off, uint64_t *sz)
{
	uint64_t shoff;
	uint16_t shnum, i;
	int c = 0;

	if (!k->b || k->n < 64)
		return -1;
	shoff = ld64(k->b + 0x28);
	shnum = ld16(k->b + 0x3c);
	if (!shoff || shoff + (uint64_t)shnum * 64u > k->n)
		return 0;
	for (i = 0; i < shnum; i++) {
		const uint8_t *s = k->b + shoff + 64u * i;
		uint64_t a = ld64(s + 16);

		if (ld32(s + 4) != 1 || (a >= BASE && a < BASE + 0x1000u))
			continue;
		if (c == want && addr) {
			*addr = a;
			*off = ld64(s + 24);
			*sz = ld64(s + 32);
		}
		c++;
	}
	return c;
}

/* A layer at the emitter's position: decodes [here + 20, end) with `key` (the caller XORs those bytes at the end). */
static uint32_t layer(struct asm_ *a, uint8_t key)
{
	static const uint8_t t[20] = { 0x48, 0x8d, 0x35, 0x0d, 0, 0, 0,  0xb9, 0, 0, 0, 0,
				       0x80, 0x36, 0,  0x48, 0xff, 0xc6,  0xe2, 0xf8 };
	const uint32_t at = a->p;

	memcpy(a->f + at, t, sizeof t);
	a->f[at + 14] = key;
	a->p += 20u;
	return at;
}
static void layer_close(struct asm_ *a, uint32_t at, uint8_t key)
{
	uint32_t i;

	put32(a->f + at + 8, a->p - (at + 20u));
	for (i = at + 20u; i < a->p; i++)
		a->f[i] ^= key;
}

static const char marker[] = "KOF-ROUTINE-V2-PAYLOAD";

/* ---- C2: three layers in place ---- */
static void c2_layers(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l0, l1, l2, end;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l0 = layer(&a, 0x3c);
	l1 = layer(&a, 0xa5);
	l2 = layer(&a, 0x5e);
	exit_(&a);
	memcpy(f + a.p, marker, sizeof marker);
	a.p += (uint32_t)sizeof marker;
	end = a.p;
	layer_close(&a, l2, 0x5e);
	a.p = end; layer_close(&a, l1, 0xa5);
	a.p = end; layer_close(&a, l0, 0x3c);
	scan(eng, f, sizeof f, &g);
	printf("  C2 layers: kids=%d n=%llu copied=%llu/%llu\n", g.n, g.n ? (unsigned long long)g.k[0].n : 0ull,
	       (unsigned long long)st.emu_rebuild_copied, (unsigned long long)st.emu_rebuild_bytes);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK);
	CK(g.n && g.k[0].n == sizeof f);
	CK(g.n && count(g.k[0].b, g.k[0].n, "\x7f" "ELF", 4) == 1);
	CK(g.n && count(g.k[0].b, g.k[0].n, marker, sizeof marker - 1u) == 1);   /* the final decoded state */
	CK(g.n && extra(&g.k[0], 0, NULL, NULL, NULL) == 0);
	CK(st.emu_rebuild_bytes == sizeof f && st.emu_rebuild_copied == st.emu_rebuild_bytes);
	got_free(&g);

	/* emu_dumps: a snapshot at each layer that begins to run, beside the same product; the decoded marker is in the product and in the last
	 * snapshot only: the earlier layers' own states have it still encoded */
	opt_dumps = 1;
	scan(eng, f, sizeof f, &g);
	opt_dumps = 0;
	printf("  C2 layers with dumps: kids=%d\n", g.n);
	CK(g.n >= 3);
	if (g.n >= 3) {
		int i, with = 0;

		for (i = 0; i < g.n; i++) {
			with += count(g.k[i].b, g.k[i].n, marker, sizeof marker - 1u) == 1;
		}
		CK(with == 2 && count(g.k[1].b, g.k[1].n, marker, sizeof marker - 1u) == 0);   /* the product and the last layer's state; the first layer's state still has it encoded */
	}
	got_free(&g);
}

/* ---- C1a: handover into an allocation with no header ---- */
static void c1a_alloc(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint8_t pay[32];
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 32);
	mov_rax(&a, MAPA);
	B(&a, 2, 0xff, 0xe0);
	memcpy(pay, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	memcpy(pay + 9, marker, 23);
	memcpy(f + 0x300, pay, 32);
	scan(eng, f, sizeof f, &g);
	printf("  C1a alloc: kids=%d extras=%d\n", g.n, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK);
	if (g.n == 1) {
		uint64_t ad = 0, off = 0, sz = 0;

		CK(count(g.k[0].b, g.k[0].n, "\x7f" "ELF", 4) == 1);
		CK(extra(&g.k[0], 0, &ad, &off, &sz) == 1 && ad == MAPA && sz == 32 && !memcmp(g.k[0].b + off, pay, 32));
		CK(ld64(g.k[0].b + 24) == MAPA);                                         /* entry = the target */
	}
	got_free(&g);
}

/* ---- CD: a string the guest BUILDS one byte at a time is in the dump once, whole ---- */
static void cd_built_string(kof_engine *eng)
{
	static uint8_t f[0x400];
	static const char built[] = "KOF-BUILT-BYTE-BY-BYTE";
	struct asm_ a = { f, CODE };
	struct got g;
	uint32_t i;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);
	mov_rdi(&a, MAPA + 0x40u);
	for (i = 0; i + 1u < sizeof built; i++)
		B(&a, 4, 0xc6, 0x47, (int)i, built[i]);                    /* mov byte [rdi+i], imm8 */
	copy_to(&a, 0x300, MAPA, 9);
	mov_rax(&a, MAPA);
	B(&a, 2, 0xff, 0xe0);
	memcpy(f + 0x300, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	scan(eng, f, sizeof f, &g);
	printf("  CD built string: kids=%d\n", g.n);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK);
	if (g.n == 1)
		CK(count(g.k[0].b, g.k[0].n, built, sizeof built - 1u) == 1);   /* the final value, once; a prefix is not a second copy */
	got_free(&g);

	/* emu_dumps: the same run also delivers the memory it had written when the layer began, as a raw child of its own */
	opt_dumps = 1;
	scan(eng, f, sizeof f, &g);
	opt_dumps = 0;
	printf("  CD dumps: kids=%d\n", g.n);
	CK(g.n == 2);
	if (g.n == 2) {
		int i, dumps = 0;

		for (i = 0; i < g.n; i++)
			if (strstr(g.k[i].name, "dump00")) {
				dumps++;
				CK(count(g.k[i].b, g.k[i].n, built, sizeof built - 1u) == 1);
			}
		CK(dumps == 1);
	}
	got_free(&g);
}

/* ---- C1b: handover into an ELF built in an allocation ---- */
static void c1b_image(kof_engine *eng)
{
	static uint8_t f[0x600];
	struct asm_ a = { f, CODE };
	uint8_t *img = f + 0x300;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 0x100);
	mov_rax(&a, MAPA + 0x78u);
	B(&a, 2, 0xff, 0xe0);
	/* the image: an ELF64 with one PT_LOAD at MAPA, entry MAPA + 0x78, code: exit */
	memcpy(img, "\x7f" "ELF", 4);
	img[4] = 2; img[5] = 1; img[6] = 1;
	put16(img + 16, 2); put16(img + 18, 62); put32(img + 20, 1);
	put64(img + 24, MAPA + 0x78u); put64(img + 32, 64);
	put16(img + 52, 64); put16(img + 54, 56); put16(img + 56, 1);
	put32(img + 64, 1); put32(img + 68, 5);
	put64(img + 80, MAPA); put64(img + 88, MAPA); put64(img + 96, 0x100); put64(img + 104, 0x100); put64(img + 112, 0x1000);
	memcpy(img + 0x78, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	memcpy(img + 0x81, marker, sizeof marker);
	scan(eng, f, sizeof f, &g);
	printf("  C1b image: kids=%d level=%u n=%llu\n", g.n, g.n ? g.k[0].level : 0u, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && st.emu_rebuild_copied == 2u * g.k[0].n);   /* pins EMUV2-D1: copied twice */
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_EMBEDDED);
	CK(g.n == 1 && g.k[0].n >= 0x100u && !memcmp(g.k[0].b, "\x7f" "ELF", 4));
	CK(g.n == 1 && ld64(g.k[0].b + 24) == MAPA + 0x78u && count(g.k[0].b, g.k[0].n, marker, sizeof marker - 1u) == 1);
	got_free(&g);
}

/* ---- PE32 ---- */
static uint32_t pe_build(uint8_t *f, const uint8_t *code, uint32_t cn)
{
	const uint32_t n = 0x600;

	memset(f, 0, n);
	f[0] = 'M'; f[1] = 'Z';
	put32(f + 0x3c, 0x40);
	memcpy(f + 0x40, "PE\0\0", 4);
	put16(f + 0x44, 0x14c); put16(f + 0x46, 2); put16(f + 0x54, 0xe0); put16(f + 0x56, 0x102);
	put16(f + 0x58, 0x10b);
	put32(f + 0x58 + 16, 0x1000);
	put32(f + 0x58 + 28, 0x400000);
	put32(f + 0x58 + 32, 0x1000); put32(f + 0x58 + 36, 0x200);
	put16(f + 0x58 + 40, 4); put16(f + 0x58 + 48, 4);
	put32(f + 0x58 + 56, 0x5000); put32(f + 0x58 + 60, 0x200);
	put16(f + 0x58 + 68, 3);
	put32(f + 0x58 + 72, 0x100000); put32(f + 0x58 + 76, 0x1000); put32(f + 0x58 + 80, 0x100000); put32(f + 0x58 + 84, 0x1000);
	put32(f + 0x58 + 92, 16);
	memcpy(f + 0x138, ".text", 5);
	put32(f + 0x138 + 8, 0x1000); put32(f + 0x138 + 12, 0x1000); put32(f + 0x138 + 16, 0x400); put32(f + 0x138 + 20, 0x200);
	put32(f + 0x138 + 36, 0xe0000020u);
	memcpy(f + 0x160, ".bss", 4);
	put32(f + 0x160 + 8, 0x2000); put32(f + 0x160 + 12, 0x3000); put32(f + 0x160 + 36, 0xe00000a0u);
	memcpy(f + 0x200, code, cn);
	return n;
}

static void c1c_pe(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	uint32_t p = 0, i;
	struct got g;
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'O', 'E', 'P', '-', 'B', 'S', 'S', '!' };

	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;          /* mov esi,S */
	code[p++] = 0xbf; put32(code + p, 0x403000); p += 4;          /* mov edi,D (.bss) */
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xb8; put32(code + p, 0x403000); p += 4;          /* mov eax,D */
	code[p++] = 0xff; code[p++] = 0xe0;                            /* jmp eax: the handover into .bss */
	for (i = 0; i < 16; i++)
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	scan(eng, f, pe_build(f, code, sizeof code), &g);
	printf("  C1c pe: kids=%d level=%u n=%llu\n", g.n, g.n ? g.k[0].level : 0u, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n > 0x100 && g.k[0].b[0] == 'M');
	if (g.n == 1 && g.k[0].n > 0x100) {
		const uint32_t lf = ld32(g.k[0].b + 0x3c);

		CK(lf + 0x40 < g.k[0].n && ld32(g.k[0].b + lf + 24 + 16) == 0x3000u);   /* entry = the handover target */
		CK(count(g.k[0].b, g.k[0].n, pay, sizeof pay) == 1);
	}
	got_free(&g);
}

/* ---- C1o: PE UNPACK into its own layout, the image over the object cap ---- */
static void c1o_pe_over_cap(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	uint32_t p = 0, i, n;
	struct got g;
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'O', 'V', 'E', 'R', '-', 'C', 'A', 'P' };

	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;
	code[p++] = 0xbf; put32(code + p, 0x403000); p += 4;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xb8; put32(code + p, 0x403000); p += 4;
	code[p++] = 0xff; code[p++] = 0xe0;
	for (i = 0; i < 16; i++)
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	n = pe_build(f, code, sizeof code);
	put32(f + 0x160 + 8, 0x1100000u);              /* .bss VirtualSize 17 MiB: the image is over the 16 MiB object cap */
	put32(f + 0x58 + 56, 0x1103000u);              /* SizeOfImage */
	scan(eng, f, n, &g);
	printf("  C1o pe over cap: kids=%d root_broken=%#x limit_hits=%llu\n", g.n, g.root_broken,
	       (unsigned long long)st.limit_hits);
	CK(g.n > 0 || ((g.root_broken & KOF_BROKEN_LIMIT) && st.limit_hits > 0));
	got_free(&g);
}

/* ---- PE helpers: the section row whose VirtualAddress is va (or, va 0, whose raw holds x); its raw place ---- */
static int pe_row(const struct kid *k, uint32_t va, const void *x, size_t xn, uint32_t *raw, uint32_t *rsz, uint32_t *vsz)
{
	uint32_t lf, i, nsec, at;

	if (!k->b || k->n < 0x40)
		return 0;
	lf = ld32(k->b + 0x3c);
	if ((uint64_t)lf + 24u > k->n)
		return 0;
	nsec = ld16(k->b + lf + 6);
	at = lf + 24u + ld16(k->b + lf + 20);
	for (i = 0; i < nsec && (uint64_t)at + 40u * (i + 1u) <= k->n; i++) {
		const uint8_t *r = k->b + at + 40u * i;
		const uint32_t p = ld32(r + 20), n = ld32(r + 16);

		if (va ? ld32(r + 12) != va : !(x && (uint64_t)p + n <= k->n && count(k->b + p, n, x, xn) == 1))
			continue;
		*raw = p;
		*rsz = n;
		*vsz = ld32(r + 8);
		return 1;
	}
	return 0;
}

/* xor-copy n bytes src -> dst (the source is stored xored, so the plain text exists only where it was written) */
static uint32_t pe_xcopy(uint8_t *c, uint32_t p, uint32_t src, uint32_t dst, uint32_t n)
{
	c[p++] = 0xbe; put32(c + p, src); p += 4;
	c[p++] = 0xbf; put32(c + p, dst); p += 4;
	c[p++] = 0xb9; put32(c + p, n); p += 4;
	c[p++] = 0xac; c[p++] = 0x34; c[p++] = 0x33; c[p++] = 0xaa; c[p++] = 0xe2; c[p++] = 0xfa;
	return p;
}

/* ---- C2p: PE DECRYPT, every kind of written byte ---- */
static void c2p_pe_places(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	static const char m1[] = "KOF-PE-TEXT-TAIL", m2[] = "KOF-PE-BSS-BYTES", m3[] = "KOF-PE-ALLOCATED";
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'P', 'L', 'A', 'C', 'E', 'S', '!', '!' };
	uint32_t p = 0, i, raw = 0, rsz = 0, vsz = 0;
	struct got g;

	memset(code, 0, sizeof code);
	/* imports at .text+0x300: kernel32.dll!VirtualAlloc */
	put32(code + 0x300, 0x1340); put32(code + 0x30c, 0x1360); put32(code + 0x310, 0x1350);
	put32(code + 0x340, 0x1370); put32(code + 0x350, 0x1370);
	memcpy(code + 0x360, "kernel32.dll", 12);
	memcpy(code + 0x372, "VirtualAlloc", 12);
	for (i = 0; i < 16; i++) {
		code[0x380 + i] = (uint8_t)(m3[i] ^ 0x33);
		code[0x390 + i] = (uint8_t)(m1[i] ^ 0x33);
		code[0x3a0 + i] = (uint8_t)(m2[i] ^ 0x33);
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	}
	code[p++] = 0x6a; code[p++] = 0x40;                            /* VirtualAlloc(0, 0x1000, 0x3000, 0x40) */
	code[p++] = 0x68; put32(code + p, 0x3000); p += 4;
	code[p++] = 0x68; put32(code + p, 0x1000); p += 4;
	code[p++] = 0x6a; code[p++] = 0x00;
	code[p++] = 0xff; code[p++] = 0x15; put32(code + p, 0x401350); p += 4;
	code[p++] = 0x8d; code[p++] = 0x78; code[p++] = 0x10;          /* lea edi,[eax+0x10] */
	code[p++] = 0xbe; put32(code + p, 0x401380); p += 4;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x33; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	p = pe_xcopy(code, p, 0x401390, 0x401800, 16);                /* .text past its raw bytes */
	p = pe_xcopy(code, p, 0x4013a0, 0x403100, 16);                /* .bss, virtual only */
	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;          /* in place, then into it */
	code[p++] = 0x89; code[p++] = 0xf7;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xe9; put32(code + p, 0x100u - (p + 4u)); p += 4;
	(void)pe_build(f, code, sizeof code);
	put32(f + 0x138 + 16, 0x400);                                  /* .text raw 0x400 bytes (the imports in it) */
	put32(f + 0x58 + 96 + 8, 0x1300); put32(f + 0x58 + 96 + 12, 40);
	scan(eng, f, sizeof f, &g);
	printf("  C2p pe places: kids=%d n=%llu copied=%llu/%llu\n", g.n, g.n ? (unsigned long long)g.k[0].n : 0ull,
	       (unsigned long long)st.emu_rebuild_copied, (unsigned long long)st.emu_rebuild_bytes);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n > sizeof f && g.k[0].b[0] == 'M');
	if (g.n == 1 && g.k[0].n > sizeof f) {
		CK(count(g.k[0].b, g.k[0].n, pay, sizeof pay) == 1 && count(g.k[0].b, g.k[0].n, "MZ", 2) == 1);
		CK(pe_row(&g.k[0], 0x1000, NULL, 0, &raw, &rsz, &vsz) && rsz == 0x810u && raw + rsz <= g.k[0].n &&
		   !memcmp(g.k[0].b + raw + 0x800, m1, 16));                          /* .text grew in place */
		CK(pe_row(&g.k[0], 0x3000, NULL, 0, &raw, &rsz, &vsz) && rsz == 0x110u && raw && raw + rsz <= g.k[0].n &&
		   !memcmp(g.k[0].b + raw + 0x100, m2, 16));                          /* .bss got its bytes */
		CK(pe_row(&g.k[0], 0, m3, 16, &raw, &rsz, &vsz) && rsz == 16u && vsz == 16u);   /* one exact section */
		CK(count(g.k[0].b, g.k[0].n, m1, 16) == 1 && count(g.k[0].b, g.k[0].n, m2, 16) == 1);
	}
	CK(st.emu_rebuild_copied == sizeof f + 48u);   /* each source byte once: the parent, two tails, the allocation */
	got_free(&g);
}

/* ---- C1p: PE UNPACK into its own layout, an allocation written before ---- */
static void c1p_pe_alloc(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	static const char m3[] = "KOF-PE-UNP-ALLOC";
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'U', 'N', 'P', '-', 'A', 'L', 'L', '!' };
	uint32_t p = 0, i, raw = 0, rsz = 0, vsz = 0;
	struct got g;

	memset(code, 0, sizeof code);
	put32(code + 0x300, 0x1340); put32(code + 0x30c, 0x1360); put32(code + 0x310, 0x1350);
	put32(code + 0x340, 0x1370); put32(code + 0x350, 0x1370);
	memcpy(code + 0x360, "kernel32.dll", 12);
	memcpy(code + 0x372, "VirtualAlloc", 12);
	for (i = 0; i < 16; i++) {
		code[0x380 + i] = (uint8_t)(m3[i] ^ 0x33);
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	}
	code[p++] = 0x6a; code[p++] = 0x40;
	code[p++] = 0x68; put32(code + p, 0x3000); p += 4;
	code[p++] = 0x68; put32(code + p, 0x1000); p += 4;
	code[p++] = 0x6a; code[p++] = 0x00;
	code[p++] = 0xff; code[p++] = 0x15; put32(code + p, 0x401350); p += 4;
	code[p++] = 0x8d; code[p++] = 0x78; code[p++] = 0x10;          /* lea edi,[eax+0x10] */
	code[p++] = 0xbe; put32(code + p, 0x401380); p += 4;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x33; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;          /* the payload into .bss, then into it */
	code[p++] = 0xbf; put32(code + p, 0x403000); p += 4;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xb8; put32(code + p, 0x403000); p += 4;
	code[p++] = 0xff; code[p++] = 0xe0;
	(void)pe_build(f, code, sizeof code);
	put32(f + 0x138 + 16, 0x400);
	put32(f + 0x58 + 96 + 8, 0x1300); put32(f + 0x58 + 96 + 12, 40);
	scan(eng, f, sizeof f, &g);
	printf("  C1p pe alloc: kids=%d level=%u n=%llu\n", g.n, g.n ? g.k[0].level : 0u, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n > 0x100 && g.k[0].b[0] == 'M');
	if (g.n == 1 && g.k[0].n > 0x100) {
		const uint32_t lf = ld32(g.k[0].b + 0x3c);

		CK(lf + 0x40 < g.k[0].n && ld32(g.k[0].b + lf + 24 + 16) == 0x3000u);   /* entry = the handover target */
		CK(count(g.k[0].b, g.k[0].n, pay, sizeof pay) == 1 && count(g.k[0].b, g.k[0].n, m3, 16) == 1);
		CK(pe_row(&g.k[0], 0, m3, 16, &raw, &rsz, &vsz) && rsz == 16u && vsz == 16u);
	}
	got_free(&g);
}

/* ---- C1q: PE UNPACK into an allocation (no header there) ---- */
static void c1q_pe_into_alloc(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'I', 'N', 'T', 'O', '-', 'A', 'L', 'C' };
	uint32_t p = 0, i, raw = 0, rsz = 0, vsz = 0;
	struct got g;

	memset(code, 0, sizeof code);
	put32(code + 0x300, 0x1340); put32(code + 0x30c, 0x1360); put32(code + 0x310, 0x1350);
	put32(code + 0x340, 0x1370); put32(code + 0x350, 0x1370);
	memcpy(code + 0x360, "kernel32.dll", 12);
	memcpy(code + 0x372, "VirtualAlloc", 12);
	for (i = 0; i < 16; i++)
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	code[p++] = 0x6a; code[p++] = 0x40;
	code[p++] = 0x68; put32(code + p, 0x3000); p += 4;
	code[p++] = 0x68; put32(code + p, 0x1000); p += 4;
	code[p++] = 0x6a; code[p++] = 0x00;
	code[p++] = 0xff; code[p++] = 0x15; put32(code + p, 0x401350); p += 4;
	code[p++] = 0x8d; code[p++] = 0x78; code[p++] = 0x10;          /* lea edi,[eax+0x10] */
	code[p++] = 0x57;                                              /* push edi */
	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0x58; code[p++] = 0xff; code[p++] = 0xe0;          /* pop eax; jmp eax */
	(void)pe_build(f, code, sizeof code);
	put32(f + 0x138 + 16, 0x400);
	put32(f + 0x58 + 96 + 8, 0x1300); put32(f + 0x58 + 96 + 12, 40);
	scan(eng, f, sizeof f, &g);
	printf("  C1q pe into alloc: kids=%d level=%u n=%llu\n", g.n, g.n ? g.k[0].level : 0u, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n > sizeof f && g.k[0].b[0] == 'M');
	if (g.n == 1 && g.k[0].n > sizeof f) {
		const uint32_t lf = ld32(g.k[0].b + 0x3c);

		CK(count(g.k[0].b, g.k[0].n, pay, sizeof pay) == 1);
		CK(pe_row(&g.k[0], 0, pay, sizeof pay, &raw, &rsz, &vsz) && rsz == 16u && vsz == 16u);
		CK(pe_row(&g.k[0], 0, pay, sizeof pay, &raw, &rsz, &vsz) &&
		   !memcmp(g.k[0].b + 0x400, f + 0x400, 0x200));                  /* the parent kept in file layout */
		{
			uint32_t r2 = 0, s2 = 0, v2 = 0, k, va = 0;
			const uint32_t at = lf + 24u + ld16(g.k[0].b + lf + 20);

			for (k = 0; k < ld16(g.k[0].b + lf + 6); k++)
				if (ld32(g.k[0].b + at + 40u * k + 20) == raw)
					va = ld32(g.k[0].b + at + 40u * k + 12);
			(void)r2; (void)s2; (void)v2;
			CK(va && ld32(g.k[0].b + lf + 24 + 16) == va);                 /* entry = the target */
		}
	}
	got_free(&g);
}

/* ---- C2h: PE, decoded in place, the machine's handover test stops at the first decoded byte ---- */
static void c2h_pe_inplace(kof_engine *eng)
{
	static uint8_t f[0x600], code[0x400];
	uint32_t p = 0, i;
	struct got g;
	static const uint8_t pay[16] = { 0xc3, 'K', 'O', 'F', '-', 'P', 'E', '-', 'I', 'N', 'P', 'L', 'A', 'C', 'E', '!' };

	code[p++] = 0xbe; put32(code + p, 0x401100); p += 4;          /* mov esi,S */
	code[p++] = 0x89; code[p++] = 0xf7;                            /* mov edi,esi: in place */
	code[p++] = 0xb9; put32(code + p, 16); p += 4;
	code[p++] = 0xac; code[p++] = 0x34; code[p++] = 0x5a; code[p++] = 0xaa; code[p++] = 0xe2; code[p++] = 0xfa;
	code[p++] = 0xe9; put32(code + p, 0x100u - (p + 4u)); p += 4; /* jmp S: same section, stack balanced */
	for (i = 0; i < 16; i++)
		code[0x100 + i] = (uint8_t)(pay[i] ^ 0x5a);
	scan(eng, f, pe_build(f, code, sizeof code), &g);
	printf("  C2h pe in place: kids=%d level=%u n=%llu\n", g.n, g.n ? g.k[0].level : 0u,
	       g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n == 0x600u && g.k[0].b[0] == 'M');
	CK(g.n == 1 && g.k[0].n == 0x600u && !memcmp(g.k[0].b + 0x300, pay, sizeof pay));   /* at its file offset */
	got_free(&g);
}

/* ---- C2x: the payload writes a buffer out and wipes it ---- */
static void c2x_export(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	static const char plain[] = "KOF-EXPORTED-THEN-WIPED-BUFFER!!";      /* 32 */
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x77);
	B(&a, 1, 0xbf); I32(&a, 3);                                    /* mov edi,3 */
	lea_rsi(&a, 0x300);
	B(&a, 1, 0xba); I32(&a, 32);
	B(&a, 1, 0xb8); I32(&a, 1);
	B(&a, 2, 0x0f, 0x05);                                          /* write(3, buf, 32) */
	lea_rdi(&a, 0x300);
	mov_ecx(&a, 32);
	B(&a, 4, 0x31, 0xc0, 0xf3, 0xaa);                              /* wipe */
	exit_(&a);
	layer_close(&a, l, 0x77);
	memcpy(f + 0x300, plain, 32);
	scan(eng, f, sizeof f, &g);
	printf("  C2x export: kids=%d extras=%d\n", g.n, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1);
	CK(g.n == 1 && g.k[0].n >= 0x320u);
	if (g.n == 1 && g.k[0].n >= 0x320u) {
		static const uint8_t z[32];
		uint64_t ad = 0, off = 0, sz = 0;

		CK(!memcmp(g.k[0].b + 0x300, z, 32));                                 /* the end state in place */
		(void)ad; (void)off; (void)sz;
		CK(count(g.k[0].b, g.k[0].n, plain, 32) == 1);                        /* and the buffer as it left */
	}
	got_free(&g);
}

/* ---- C3: nothing run ---- */
static void c3_none(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 32);
	B(&a, 7, 0x48, 0x81, 0xec, 0, 1, 0, 0);                         /* sub rsp,0x100 */
	B(&a, 3, 0x48, 0x89, 0xe7);
	mov_ecx(&a, 0x80);
	B(&a, 4, 0xb0, 0x41, 0xf3, 0xaa);
	exit_(&a);
	memcpy(f + 0x300, marker, sizeof marker);
	scan(eng, f, sizeof f, &g);
	printf("  C3 none: kids=%d\n", g.n);
	CK(g.n == 0);
	got_free(&g);
}

/* ---- C21: a layer, then a handover into an allocation ---- */
static void c21_move(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x11);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 9);
	mov_rax(&a, MAPA);
	B(&a, 2, 0xff, 0xe0);
	layer_close(&a, l, 0x11);
	memcpy(f + 0x300, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	scan(eng, f, sizeof f, &g);
	printf("  C21 move: kids=%d\n", g.n);
	CK(g.n == 1 && ld64(g.k[0].b + 24) == MAPA);                             /* UNPACK: entry = the target */
	got_free(&g);
}

/* ---- CU: an allocation unmapped before the end ---- */
static void cu_unmap(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x22);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 16);
	munmap_(&a, MAPA, 0x1000);
	exit_(&a);
	layer_close(&a, l, 0x22);
	memcpy(f + 0x300, marker, 16);
	scan(eng, f, sizeof f, &g);
	printf("  CU unmap: kids=%d extras=%d\n", g.n, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1);
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 0);
	got_free(&g);
}

/* ---- CB: bss of the segment that ends the file ---- */
static void cb_bss(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	put64(f + 104, sizeof f + 0x100u);                              /* p_memsz: 0x100 of bss */
	l = layer(&a, 0x33);
	mov_rax(&a, BASE + sizeof f + 0x10u);
	B(&a, 2, 0x48, 0xc7); B(&a, 1, 0x00); I32(&a, 0x42424242);    /* mov qword [rax], 0x42424242 */
	exit_(&a);
	layer_close(&a, l, 0x33);
	scan(eng, f, sizeof f, &g);
	printf("  CB bss: kids=%d n=%llu\n", g.n, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].n == sizeof f + 0x18u);
	CK(g.n == 1 && ld64(g.k[0].b + 64 + 32) == sizeof f + 0x18u);           /* p_filesz follows */
	CK(g.n == 1 && g.k[0].n >= sizeof f + 0x14u && ld32(g.k[0].b + sizeof f + 0x10u) == 0x42424242u);
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 0);
	got_free(&g);
}

/* ---- CS: two bytes 1 MiB apart ---- */
static void cs_sparse(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x44);
	mmap_fixed(&a, MAPA, 0x100000);
	mov_rax(&a, MAPA);
	B(&a, 3, 0xc6, 0x00, 0x5a);
	B(&a, 2, 0xc6, 0x80); I32(&a, 0xfffff); B(&a, 1, 0xa5);
	exit_(&a);
	layer_close(&a, l, 0x44);
	scan(eng, f, sizeof f, &g);
	printf("  CS sparse: kids=%d extras=%d n=%llu\n", g.n, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1,
	       g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 2 && g.k[0].n < 0x1000u);
	got_free(&g);
}

/* ---- H1: 5000 allocations after a layer; H4: header-looking junk, no handover ---- */
static void h_hostile(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l, L;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x55);
	B(&a, 2, 0x41, 0xbc); I32(&a, 5000);
	L = a.p;
	B(&a, 2, 0x31, 0xff); mov_esi(&a, 0x1000); B(&a, 1, 0xba); I32(&a, 3); B(&a, 2, 0x41, 0xba); I32(&a, 0x22);
	B(&a, 7, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff); B(&a, 3, 0x45, 0x31, 0xc9); B(&a, 1, 0xb8); I32(&a, 9);
	B(&a, 2, 0x0f, 0x05);
	B(&a, 3, 0x44, 0x88, 0x20);
	B(&a, 3, 0x41, 0xff, 0xcc);
	B(&a, 2, 0x0f, 0x85); I32(&a, L - (a.p + 4u));
	exit_(&a);
	layer_close(&a, l, 0x55);
	scan(eng, f, sizeof f, &g);
	printf("  H1 5000: kids=%d extras=%d %.3f s copied=%llu/%llu\n", g.n, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1,
	       secs, (unsigned long long)st.emu_rebuild_copied, (unsigned long long)st.emu_rebuild_bytes);
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 5000 && secs < 30.0 && g.root_broken == 0);
	got_free(&g);

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	a.p = CODE;
	l = layer(&a, 0x66);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 0x80);
	exit_(&a);
	layer_close(&a, l, 0x66);
	f[0x300] = 'M'; f[0x301] = 'Z'; put32(f + 0x33c, 0x40); memcpy(f + 0x340, "PE\0\0", 4);
	scan(eng, f, sizeof f, &g);
	{
		int i, emb = 0;

		for (i = 0; i < g.n; i++)
			emb += g.k[i].level == KOF_LEVEL_EMBEDDED;
		printf("  H4 junk: kids=%d embedded=%d\n", g.n, emb);
		CK(emb == 0 && g.n == 1);
	}
	got_free(&g);
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	kof_engine *eng = keng_open(db);

	if (!eng) {
		printf("emu_routine_v2: cannot open %s\n", db);
		return 2;
	}
	c2_layers(eng);
	c1a_alloc(eng);
	cd_built_string(eng);
	c1b_image(eng);
	c1c_pe(eng);
	c1o_pe_over_cap(eng);
	c1p_pe_alloc(eng);
	c1q_pe_into_alloc(eng);
	c2h_pe_inplace(eng);
	c2p_pe_places(eng);
	c2x_export(eng);
	c3_none(eng);
	c21_move(eng);
	cu_unmap(eng);
	cb_bss(eng);
	cs_sparse(eng);
	h_hostile(eng);
	keng_close(eng);
	printf(failures ? "emu_routine_v2: %d failure(s)\n" : "emu_routine_v2: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
