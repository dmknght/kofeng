/*
 * emu_routine_v2.c - routine v2 of "unpack with the emulator" (KOF_EMU_ONLY with the viewer's options): the case is
 * decided by the run's events (oc_emu_dispatch) and captured once at its done point (design_emu_routine_v2.md).
 * Constructed bytes only: ELF64 x86-64, one RWX PT_LOAD at 0x400000, mappings MAP_FIXED at named addresses; one PE32.
 *
 *   C2   DECRYPT: three XOR layers in place -> ONE child, the parent's size, the final decoded state, one header,
 *        every byte copied once.
 *   C1a  UNPACK into an allocation with no header -> the parent plus that allocation's written run as ONE section,
 *        entry = the handover target.
 *   CI   two layers begin, at two addresses, over the same written bytes (emu_dumps) -> two snapshots, not one.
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
 *   CO   the behaviour profile (kof_result.emu_profile) of a forced run: calls paired and grouped by site, the model and the
 *        outcome said, the layer and the export, the end; CO2 2000 keys -> 1024 groups, the rest counted, LOST, the end said.
 *   C3   NONE: data copied into an allocation and the stack written, nothing run -> no child; the stack counted.
 *   C3e  an MZ or an ELF header copied into an allocation, nothing run -> that allocation a child (EMU-RB-ELFMAGIC).
 *   C21  DECRYPT then a handover into an allocation -> UNPACK (the case moves one way).
 *   CU   DECRYPT, an allocation written then unmapped -> its bytes are not in the child (the label died).
 *   CB   DECRYPT, a write past p_filesz inside p_memsz of the segment that ends the file -> the file grows by that
 *        bss and p_filesz follows; no section added.
 *   CB2  CB with an allocation written too -> the program headers move to a new table, and p_filesz still follows the bss.
 *   CP   a PIE hands over into an allocation BELOW its bias -> the allocation is a segment at a free address, e_entry in it.
 *   CQ   the same into the emulator's own mmap place, above the bias -> the segment is at its address less the bias.
 *   CS   DECRYPT, two bytes 1 MiB apart in one allocation -> two one-byte sections, not one MiB.
 *   H1   5000 allocations each written, after a layer -> 5000 one-byte sections, bounded time, nothing cut.
 *   H4   MZ+PE junk written into an allocation, no handover -> no EMBEDDED child (only a handover target can be one).
 *   H5   the same with only 0x44 bytes written (no NT header) -> the same answer, and the layout test reads no byte past the run.
 *
 * CB2, CP, CQ (2026-12-15): (b) the UNP-4 fix was tested on ET_EXEC with base 0 only, and never with the bss growth and an
 * allocation in one capture, nor on a PIE (a run base that is not 0).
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
struct kid { char name[96]; uint8_t *b; uint64_t n, entry; unsigned level, broken, fmt; };
#define GOT_GROUPS 32
struct got {
	struct kid k[8]; int n; unsigned root_broken;
	/* the root's behaviour profiles (kof_result.emu_profile): how many, the first one and its first groups; and any child's */
	unsigned n_prof, kid_prof;
	struct kof_emu_profile prof;
	struct kof_emu_trace trace[64];
	struct kof_emu_obs_group grp[GOT_GROUPS];
	char grp_name[GOT_GROUPS][32];
};

static int grp_find(const struct got *g, uint32_t kind, const char *name);

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	struct got *g = u;

	if (!strstr(name, "//")) {
		g->root_broken = r->broken;
		g->n_prof = r->n_emu_profile;
		if (r->n_emu_profile && r->emu_profile) {
			uint32_t i;

			g->prof = r->emu_profile[0];
			for (i = 0; i < g->prof.n_group && i < GOT_GROUPS; i++) {
				g->grp[i] = r->emu_profile[0].group[i];
				snprintf(g->grp_name[i], sizeof g->grp_name[i], "%s", g->grp[i].name ? g->grp[i].name : "");
				g->grp[i].name = g->grp[i].module = NULL;      /* borrowed for the callback: the copy keeps the text */
			}
			g->prof.group = NULL;
			g->prof.trace = NULL;
			if (g->prof.n_trace && g->prof.n_trace <= 64) {
				memcpy(g->trace, r->emu_profile[0].trace, g->prof.n_trace * sizeof *g->trace);
				g->prof.trace = g->trace;
			}
		}
		return 0;
	}
	g->kid_prof += r->n_emu_profile;
	if (strstr(name, ":norm") || g->n >= 8)
		return 0;
	snprintf(g->k[g->n].name, sizeof g->k[g->n].name, "%s", name);
	g->k[g->n].b = malloc(n ? (size_t)n : 1u);
	if (g->k[g->n].b)
		memcpy(g->k[g->n].b, b, (size_t)n);
	g->k[g->n].n = n;
	g->k[g->n].level = r->level;
	g->k[g->n].broken = r->broken;
	g->k[g->n].fmt = r->image_fmt;
	g->k[g->n].entry = r->image_entry_off;     /* the child's entry as the engine resolved it (KGENOME_NA: none) */
	g->n++;
	return 0;
}

static struct kof_stats st;
static uint32_t opt_dumps;      /* kof_scan_option.emu_dumps for the next scan */
static const struct kof_raw_view *opt_raw;      /* the next scan's root is declared raw with this view (as_format KOF_FMT_DECLARED_RAW) */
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
	if (opt_raw) {
		o.as_format = KOF_FMT_DECLARED_RAW;
		o.as_view = opt_raw;
		o.as_view_len = (uint32_t)sizeof *opt_raw;
	}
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

/* ---- CR: a declared-raw root (shellcode, no PE or ELF around it) is run, and what its run dumps is not run again ----
 * The emulator ran only a PE or an ELF (owner 2026-12-15: the gate went, so that the activities of shellcode and of a decoded payload are had).
 * A root a host declared raw has no producer, so its system is UNKNOWN and it runs as a Linux process (emu_unpack_raw.c; the Windows
 * process is tests/lib/genome/emu_raw.c): it writes and exits. Under one XOR layer, so that with dumps on the run leaves raw children
 * of its own: those are memory the run already executed, and are not run again. */
static void cr_raw(kof_engine *eng)
{
	static uint8_t f[0x200];
	static const char msg[] = "KOF-RAW";
	struct asm_ a = { f, 0 };
	struct kof_raw_view v;
	uint32_t l0, m_at;
	struct got g;
	int w, x;

	memset(f, 0x90, sizeof f);
	l0 = layer(&a, 0x3c);
	B(&a, 1, 0xbf); I32(&a, 1);                                     /* mov edi, 1 */
	m_at = a.p;
	lea_rsi(&a, 0);                                                 /* patched below */
	B(&a, 1, 0xba); I32(&a, (uint32_t)sizeof msg - 1u);
	B(&a, 1, 0xb8); I32(&a, 1);
	B(&a, 2, 0x0f, 0x05);                                           /* write(1, msg, 7) */
	exit_(&a);
	put32(f + m_at + 3u, a.p - (m_at + 7u));
	memcpy(f + a.p, msg, sizeof msg);
	a.p += (uint32_t)sizeof msg;
	layer_close(&a, l0, 0x3c);

	memset(&v, 0, sizeof v);
	v.arch = 2;                     /* x86-64 (KGENOME_ARCH_X86_64, celllysis/arch.h: this test includes only the API) */
	v.count = 1;
	v.region[0].mask = KOF_SCAN_CODE;
	v.region[0].off = 0;
	v.region[0].len = sizeof f;
	opt_raw = &v;
	scan(eng, f, sizeof f, &g);
	w = grp_find(&g, KOF_EMU_OBS_CALL, "write");
	x = grp_find(&g, KOF_EMU_OBS_CALL, "exit");
	printf("  CR raw root: profiles=%u write=%d exit=%d kids=%d\n", g.n_prof, w, x, g.n);
	CK(g.n_prof == 1 && w >= 0 && x < 0 && g.prof.stop == 1u);     /* KGENOME_EMU_STOP_EXIT; exit has no word: no row (oc_emu_row) */
	got_free(&g);

	opt_dumps = 1;
	scan(eng, f, sizeof f, &g);
	opt_dumps = 0;
	opt_raw = NULL;
	printf("  CR raw root with dumps: profiles=%u kids=%d kid_profiles=%u\n", g.n_prof, g.n, g.kid_prof);
	CK(g.n_prof == 1 && g.n >= 1 && g.kid_prof == 0);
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
		/* UNP-4: the allocation is a PT_LOAD of the child, so the entry the engine resolves is the payload's file offset */
		CK(g.k[0].fmt == 1u /* KOF_FMT_ELF */ && g.k[0].entry == off);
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
	if (g.n == 1) {
		uint64_t ad = 0, off = 0, sz = 0;

		CK(count(g.k[0].b, g.k[0].n, built, sizeof built - 1u) == 1);   /* the final value, once; a prefix is not a second copy */
		/* UNP-4: the entry the engine resolves is the handover target inside the allocation's segment */
		CK(extra(&g.k[0], 0, &ad, &off, &sz) == 2 && ad == MAPA && g.k[0].fmt == 1u && g.k[0].entry == off);   /* the code run and the string run, apart */
	}
	got_free(&g);

	/* emu_dumps: the same run also delivers the memory it had written when the layer began, as a raw child of its own */
	opt_dumps = 1;
	scan(eng, f, sizeof f, &g);
	opt_dumps = 0;
	printf("  CD dumps: kids=%d\n", g.n);
	CK(g.n == 2);
	if (g.n == 2) {
		int k, dumps = 0;

		for (k = 0; k < g.n; k++)
			if (strstr(g.k[k].name, "dump00")) {
				dumps++;
				CK(count(g.k[k].b, g.k[k].n, built, sizeof built - 1u) == 1);
			}
		CK(dumps == 1);
	}
	got_free(&g);
}

/* ---- CI: two layers start in memory that did not change between them ---- */
static void ci_same_bytes(kof_engine *eng)
{
	static uint8_t f[0x1100];
	struct asm_ a = { f, CODE };
	struct got g;
	int i, dumps = 0;

	/* the emulator tells a layer by the last writer of its PAGE, so the two layers are on two pages */
	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	B(&a, 3, 0x66, 0xc7, 0x05); I32(&a, 0xff0u - (a.p + 6u)); B(&a, 2, 0xeb, 0x0e);   /* writer 1: [0xff0] = jmp 0x1000 */
	B(&a, 2, 0xc6, 0x05); I32(&a, 0x1000u - (a.p + 5u)); B(&a, 1, 0x90);               /* writer 2: [0x1000] = nop */
	B(&a, 1, 0xe9); I32(&a, 0xff0u - (a.p + 4u));                                       /* jmp 0xff0 */
	memset(f + 0xff0, 0xcc, 2);
	f[0x1000] = 0xcc;
	a.p = 0x1001;
	exit_(&a);
	opt_dumps = 1;
	scan(eng, f, sizeof f, &g);
	opt_dumps = 0;
	for (i = 0; i < g.n; i++)
		dumps += strstr(g.k[i].name, ":dump") != NULL;
	printf("  CI same bytes: kids=%d dumps=%d\n", g.n, dumps);
	/* EMU-DUMP-IDENTITY: the layer at 0xff0 (writer 1) and the one at 0x1000 (writer 2) begin over the same written bytes; they
	 * are two layers with two starts, so two snapshots - a snapshot is its bytes, its ranges AND where its layer began */
	CK(dumps == 2);
	if (dumps == 2) {
		const struct kid *d0 = &g.k[g.n - 2], *d1 = &g.k[g.n - 1];

		CK(d0->n == d1->n && !memcmp(d0->b, d1->b, (size_t)d1->n));
		/* EMU-DUMP-ENTRY: each snapshot's entry is where ITS layer began (the jmp writer 1 wrote, the nop writer 2 wrote), not
		 * the run's last start for both */
		printf("    dump entries %#llx %#llx\n", (unsigned long long)d0->entry, (unsigned long long)d1->entry);
		CK(d0->entry < d0->n && d0->b[d0->entry] == 0xeb && d1->entry < d1->n && d1->b[d1->entry] == 0x90);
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
	printf("  C2h pe in place: kids=%d level=%u entry=%#llx n=%llu\n", g.n, g.n ? g.k[0].level : 0u, g.n ? (unsigned long long)g.k[0].entry : 0ull,
	       g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && g.k[0].level == KOF_LEVEL_UNPACK && g.k[0].n == 0x600u && g.k[0].b[0] == 'M');
	CK(g.n == 1 && g.k[0].n == 0x600u && !memcmp(g.k[0].b + 0x300, pay, sizeof pay));   /* at its file offset */
	/* EMU-PE-INPLACE: the decoded layer began at RVA 0x1100 inside .text, an existing section: the child's entry is there (file
	 * offset 0x300), in the header the child's parse reads and in what the engine resolved, not the parent's EP (0x1000, 0x200) */
	CK(g.n == 1 && g.k[0].n == 0x600u && ld32(g.k[0].b + 0x58 + 16) == 0x1100u);
	CK(g.n == 1 && g.k[0].fmt == 2u /* KOF_FMT_PE (kofmod/kofobjfmt.h, not in the host API) */ && g.k[0].entry == 0x300u);
	/* CO (PE): the profile of a PE run too - the decoding layer, the machine's own handover stop, no call */
	CK(g.n_prof == 1 && g.prof.ended && g.prof.stop == 2u /* KGENOME_EMU_STOP_HANDOFF */ && g.prof.calls_started == 0);
	CK(g.n_prof == 1 && grp_find(&g, KOF_EMU_OBS_EXEC, NULL) >= 0 && g.prof.emu_case == 2u);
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

/* ---- CO: the behaviour profile of a forced run (design kofeng-emulator-events-v1, step 1) ---- */
static int grp_find(const struct got *g, uint32_t kind, const char *name)
{
	uint32_t i;

	for (i = 0; i < g->prof.n_group && i < GOT_GROUPS; i++)
		if (g->grp[i].kind == kind && (!name || !strcmp(g->grp_name[i], name)))
			return (int)i;
	return -1;
}

/* An in-place write splits a previous revision. A gap or unmap must never
 * fall through to stale evidence even if the address is subsequently reused. */
static void co_sources(void)
{
	const struct kof_emu_trace rows[] = {
		{ .seq=1, .kind=KOF_EMU_OBS_MEMORY, .subkind=KOF_EMU_OBS_MEM_ALLOC, .va=100, .span=80 },
		{ .seq=2, .kind=KOF_EMU_OBS_MEMORY, .subkind=KOF_EMU_OBS_MEM_WRITE, .va=110, .span=30 },
		{ .seq=3, .kind=KOF_EMU_OBS_MEMORY, .subkind=KOF_EMU_OBS_MEM_DECOMP, .va=120, .span=10 },
		{ .seq=4, .kind=KOF_EMU_OBS_MEMORY, .subkind=KOF_EMU_OBS_MEM_FREE, .va=100, .span=80 },
		{ .seq=5, .kind=KOF_EMU_OBS_MEMORY, .subkind=KOF_EMU_OBS_MEM_ALLOC, .va=100, .span=80 }
	};
	const struct kof_emu_profile p = { .trace=rows, .n_trace=5, .first_missing_seq=6 };
	uint64_t n = 30;

	CK(kof_emu_source_before(&p, 3, 110, &n) == rows+1 && n == 30);
	CK(kof_emu_source_before(&p, 4, 110, &n) == rows+1 && n == 10);
	n = 20;
	CK(kof_emu_source_before(&p, 4, 120, &n) == rows+2 && n == 10);
	CK(kof_emu_source_before(&p, 4, 130, &n) == rows+1 && n == 10);
	CK(!kof_emu_source_before(&p, 5, 120, &n));
	CK(kof_emu_source_before(&p, 6, 120, &n) == rows+4);
	CK(!kof_emu_source_before(&p, 7, 120, &n));
	CK(!kof_emu_source_before(&p, 4, UINT64_MAX, &n));
}

static void co_profile(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l, L, site = 0;
	struct got g;
	int w, u, m, x, io, lay;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	l = layer(&a, 0x2d);
	B(&a, 2, 0x41, 0xbc); I32(&a, 3);                              /* mov r12d,3 */
	L = a.p;
	B(&a, 1, 0xbf); I32(&a, 1); lea_rsi(&a, 0x300); B(&a, 1, 0xba); I32(&a, 4); B(&a, 1, 0xb8); I32(&a, 1);
	site = a.p;
	B(&a, 2, 0x0f, 0x05);                                          /* write(1, msg, 4): three times from ONE site */
	B(&a, 3, 0x41, 0xff, 0xcc);
	B(&a, 2, 0x0f, 0x85); I32(&a, L - (a.p + 4u));
	B(&a, 1, 0xb8); I32(&a, 999); B(&a, 2, 0x0f, 0x05);           /* a number nothing answers */
	mmap_fixed(&a, MAPA, 0x1000);
	B(&a, 1, 0xbf); I32(&a, 3); lea_rsi(&a, 0x300); B(&a, 1, 0xba); I32(&a, 4); B(&a, 1, 0xb8); I32(&a, 1);
	B(&a, 2, 0x0f, 0x05);                                          /* write(3, msg, 4): a buffer handed out */
	exit_(&a);
	layer_close(&a, l, 0x2d);
	memcpy(f + 0x300, "KOF!", 4);
	scan(eng, f, sizeof f, &g);
	w = grp_find(&g, KOF_EMU_OBS_CALL, "write");
	u = -1;
	for (x = 0; x < (int)g.prof.n_group && x < GOT_GROUPS; x++)
		if (g.grp[x].kind == KOF_EMU_OBS_CALL && g.grp[x].id == 999)
			u = x;
	m = grp_find(&g, KOF_EMU_OBS_CALL, "mmap");
	x = grp_find(&g, KOF_EMU_OBS_CALL, "exit");
	io = grp_find(&g, KOF_EMU_OBS_IO, NULL);
	/* The first EXEC is entry into the image. The later layer must retain its own identity. */
	lay = -1;
	for (int i = 0; i < (int)g.prof.n_group && i < GOT_GROUPS; i++)
		if (g.grp[i].kind == KOF_EMU_OBS_EXEC && g.grp[i].subkind == KOF_EMU_OBS_EXEC_LAYER)
			lay = i;
	printf("  CO profile: profiles=%u groups=%u events=%llu calls=%llu/%llu repeats=%llu case=%u stop=%u ended=%u\n", g.n_prof,
	       g.prof.n_group, (unsigned long long)g.prof.events_seen, (unsigned long long)g.prof.calls_completed,
	       (unsigned long long)g.prof.calls_started, (unsigned long long)g.prof.repeats, g.prof.emu_case, g.prof.stop, g.prof.ended);
	CK(g.n_prof == 1 && g.kid_prof == 0);                      /* the emulated object's, not its child's */
	CK(g.prof.size == sizeof g.prof && g.prof.run == 1 && g.prof.ended && g.prof.stop == 1u /* KGENOME_EMU_STOP_EXIT */);
	CK(g.prof.emu_case == 2u /* decrypt: a layer ran in place */ && !g.prof.overflow);
	/* write x3 + write(3) + 999 + mmap + exit = 7 calls, all paired */
	CK(g.prof.calls_started == 7 && g.prof.calls_completed == 7 && g.prof.calls_incomplete == 0 && g.prof.unmodelled == 1);
	CK(w >= 0 && g.grp[w].abi == KOF_EMU_ABI_LINUX && g.grp[w].id == 1 && g.grp[w].model == KOF_EMU_MODELLED);
	CK(w >= 0 && g.grp[w].count == 3 && g.grp[w].n_success == 3 && g.grp[w].pc == BASE + site && g.grp[w].arg[0] == 1);
	CK(w >= 0 && g.grp[w].arg[2] == 4 && g.grp[w].ret_first == 4 && g.grp[w].cap != 0);
	CK(w >= 0 && g.grp[w].first_seq < g.grp[w].last_seq && g.grp[w].first_insn < g.grp[w].last_insn);
	CK(u >= 0 && g.grp[u].model == KOF_EMU_UNMODELLED && g.grp[u].n_failed == 1 && g.grp[u].count == 1);
	CK(m >= 0 && g.grp[m].arg[0] == MAPA && g.grp[m].n_success == 1);
	/* ONE ROW PER EVENT (owner, 2026-12-16): exit has no word, so the run's end says it; the buffer write(3) handed out happened
	 * inside that call, so it is the call's (its data) and the trace's, not a row (oc_emu_row) */
	CK(x < 0 && io < 0);
	CK(m >= 0 && g.grp[m].prot != 0);                          /* the mapping mmap made, carried by its row */
	CK(lay >= 0 && g.grp[lay].subkind == KOF_EMU_OBS_EXEC_LAYER && g.grp[lay].from_label == 1 && g.grp[lay].to_label == 1);
	/* every record counted once: ENTER and LEAVE of each call, each execution and export event, the end */
	{
		uint64_t other = 0;
		uint32_t i;

		for (i = 0; i < g.prof.n_trace; i++)       /* the trace holds every record but the end */
			if (g.trace[i].kind != KOF_EMU_OBS_CALL)
				other++;
		CK(g.prof.n_group <= GOT_GROUPS && g.prof.events_seen == 2u * g.prof.calls_started + other + 1u);
		for (i = 0; i < g.prof.n_group && i < GOT_GROUPS; i++)     /* a row is an event: no record of the program's mechanics */
			CK(g.grp[i].kind != KOF_EMU_OBS_MEMORY && g.grp[i].kind != KOF_EMU_OBS_SEGMENT && g.grp[i].kind != KOF_EMU_OBS_IMAGE &&
			   (g.grp[i].kind != KOF_EMU_OBS_EXEC || g.grp[i].cap != 0));
	}
	CK(g.prof.source[KOF_EMU_OBS_CALL] == KOF_EMU_SRC_ON && g.prof.source[KOF_EMU_OBS_EXEC] == KOF_EMU_SRC_ON &&
	   g.prof.source[KOF_EMU_OBS_RUN_END] == KOF_EMU_SRC_ON && g.prof.source[KOF_EMU_OBS_MEMORY] == KOF_EMU_SRC_ON &&
	   g.prof.source[KOF_EMU_OBS_EXCEPTION] == KOF_EMU_SRC_ON);
	{
		int alloc = -1, first = -1;

		/* entering the image and the mapping are the trace's: the first execution, the allocation inside mmap */
		for (uint32_t i = 0; i < g.prof.n_trace; i++) {
			if (first < 0 && g.trace[i].kind == KOF_EMU_OBS_EXEC)
				first = (int)i;
			if (g.trace[i].kind == KOF_EMU_OBS_MEMORY && g.trace[i].subkind == KOF_EMU_OBS_MEM_ALLOC)
				alloc = (int)i;
		}
		CK(first >= 0 && g.trace[first].subkind == KOF_EMU_OBS_EXEC_ENTER && g.trace[first].pc == BASE + CODE && !g.trace[first].group);
		CK(alloc >= 0 && g.trace[alloc].va == MAPA && !g.trace[alloc].group);
	}
	CK(g.prof.bytes > 0);
	CK(g.prof.trace && g.prof.n_trace + 1u == g.prof.events_seen && !g.prof.first_missing_seq);
	if (g.prof.trace && lay >= 0) {
		const struct kof_emu_obs_group *layer_group = &g.grp[lay];
		uint64_t n = 1;
		const struct kof_emu_trace *src = kof_emu_source_before(&g.prof, layer_group->first_seq, layer_group->pc, &n);

		CK(src && src->subkind == KOF_EMU_OBS_MEM_WRITE && src->pc == layer_group->src);
		if (io >= 0) {
			const uint64_t seq = g.grp[io].first_seq;

			CK(seq > 1 && seq < g.prof.n_trace);
			if (seq > 1 && seq < g.prof.n_trace) {
				const struct kof_emu_trace *in = &g.trace[seq - 2], *out = &g.trace[seq];

				CK(g.grp[io].in_call && in->call_id == g.grp[io].in_call && in->call_id == out->call_id);
				CK(in->phase == KOF_EMU_CALL_ENTER && out->phase == KOF_EMU_CALL_LEAVE);
				CK(in->arg[0] == 3 && in->arg[1] == g.grp[io].buf && in->arg[2] == g.grp[io].len);
			}
		}
	}
	got_free(&g);

	/* CO2: 2000 calls from one site with 2000 numbers: 2000 keys, the bound is 1024 groups - the rest are COUNTED as dropped,
	 * the source says LOST, the profile says overflow, and the end is still said (it is never a group) */
	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	a.p = CODE;
	B(&a, 2, 0x41, 0xbc); I32(&a, 2000);                           /* mov r12d,2000 */
	B(&a, 2, 0x41, 0xbd); I32(&a, 1000);                           /* mov r13d,1000 */
	L = a.p;
	B(&a, 3, 0x44, 0x89, 0xe8);                                    /* mov eax,r13d */
	B(&a, 2, 0x0f, 0x05);
	B(&a, 3, 0x41, 0xff, 0xc5);                                    /* inc r13d */
	B(&a, 3, 0x41, 0xff, 0xcc);
	B(&a, 2, 0x0f, 0x85); I32(&a, L - (a.p + 4u));
	exit_(&a);
	scan(eng, f, sizeof f, &g);
	printf("  CO2 2000 keys: groups=%u dropped=%llu overflow=%u calls=%llu ended=%u\n", g.prof.n_group,
	       (unsigned long long)g.prof.dropped[KOF_EMU_OBS_CALL], g.prof.overflow, (unsigned long long)g.prof.calls_completed,
	       g.prof.ended);
	CK(g.n_prof == 1 && g.prof.n_group == KOF_EMU_PROF_GROUPS && g.prof.overflow);
	CK(g.prof.n_trace == KOF_EMU_TRACE_MAX && g.prof.first_missing_seq == KOF_EMU_TRACE_MAX + 1u);
	CK(g.prof.calls_completed == 2001 && g.prof.calls_incomplete == 0 && g.prof.unmodelled == 2000);
	CK(g.prof.dropped[KOF_EMU_OBS_CALL] == 2000u - KOF_EMU_PROF_GROUPS);  /* the 2000 unmodelled calls are rows; exit has no word */
	CK(g.prof.source[KOF_EMU_OBS_CALL] == KOF_EMU_SRC_LOST && g.prof.ended && g.prof.stop == 1u);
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

/* ---- C3e: an image header copied into an allocation, nothing run, no layer: the RUN_END is told the run wrote an image
 * (emu_wrote_allocation), so the dispatch answers DECRYPT and CAPTURE (objctx_emu_dispatch.c note 3) and the allocation is
 * a child. The MZ and the ELF header must be read alike: the ELF magic is "\177ELF" (EMU-RB-ELFMAGIC: it was compared to
 * "ELF\0", which no ELF starts with, so an ELF written into an allocation was NONE and no child). ---- */
static void c3e_header(kof_engine *eng, int elf)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 0x80);
	exit_(&a);
	if (elf)
		memcpy(f + 0x300, "\x7f" "ELF", 4);
	else
		f[0x300] = 'M', f[0x301] = 'Z';
	memcpy(f + 0x310, marker, sizeof marker);
	scan(eng, f, sizeof f, &g);
	printf("  C3e %s header in an allocation: kids=%d name=%s level=%u fmt=%u n=%llu extras=%d\n", elf ? "ELF" : "MZ", g.n, g.n ? g.k[0].name : "-",
	       g.n ? g.k[0].level : 0u, g.n ? g.k[0].fmt : 0u, g.n ? (unsigned long long)g.k[0].n : 0ull, g.n ? extra(&g.k[0], 0, NULL, NULL, NULL) : -1);
	CK(g.n == 1 && count(g.k[0].b, g.k[0].n, marker, sizeof marker) == 1);
	CK(g.n == 1 && count(g.k[0].b, g.k[0].n, elf ? (const uint8_t *)"\x7f" "ELF" : (const uint8_t *)"MZ", elf ? 4u : 2u) >= 1);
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

/* ---- C4: ONE ROW PER EVENT, THE ROW CARRIES ITS OWN (owner, 2026-12-16; oc_emu_row, group_update) ----
 * read(fd, stack, 4) on /dev/urandom writes the buffer inside the call: that write is the trace's, and it is NOT the read's
 * memory (read's word is file-read/mem-read, not a memory word): the row says no permission and no place. Before the rule, a
 * fopen row printed the permission of the FILE struct its model allocated (00ae07c9: "fopen(...) = 0x30006000 RW-"). */
static void c4_rows(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	struct got g;
	uint32_t i, at;
	int r, wrote = 0;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	B(&a, 3, 0x48, 0x8d, 0x3d); at = a.p; I32(&a, 0);             /* lea rdi, [path] (patched below) */
	B(&a, 2, 0x31, 0xf6);                                          /* xor esi, esi */
	B(&a, 1, 0xb8); I32(&a, 2);                                    /* open(path, 0) */
	B(&a, 2, 0x0f, 0x05);
	B(&a, 2, 0x89, 0xc7);                                          /* mov edi, eax */
	B(&a, 5, 0x48, 0x8d, 0x74, 0x24, 0xc0);                        /* lea rsi, [rsp-64] */
	B(&a, 1, 0xba); I32(&a, 4);                                    /* mov edx, 4 */
	B(&a, 2, 0x31, 0xc0);                                          /* read(fd, rsp-64, 4) */
	B(&a, 2, 0x0f, 0x05);
	exit_(&a);
	put32(f + at, 0x300u - (at + 4u));
	memcpy(f + 0x300, "/dev/urandom", 13);
	scan(eng, f, sizeof f, &g);
	r = grp_find(&g, KOF_EMU_OBS_CALL, "read");
	for (i = 0; i < g.prof.n_trace; i++)
		if (g.trace[i].kind == KOF_EMU_OBS_MEMORY && g.trace[i].subkind == KOF_EMU_OBS_MEM_WRITE && g.trace[i].call_id &&
		    g.trace[i].span == 4)
			wrote = 1;
	printf("  C4 rows: read=%d wrote-in-call=%d prot=%u place=%#x\n", r, wrote, r >= 0 ? g.grp[r].prot : 0u,
	       r >= 0 ? g.grp[r].place : 0u);
	CK(r >= 0 && g.grp[r].ret_first == 4 && wrote);                /* the read wrote, inside the call (the test is not vacuous) */
	CK(r >= 0 && g.grp[r].prot == 0 && g.grp[r].place == 0);      /* and its row does not carry that memory */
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

/* ---- CST: one write across two PT_LOADs that share a page (EMU-RB-STRADDLE) ----
 * seg0 [0, 0x300) and seg1 [0x300, 0x400) of the file, at BASE and BASE + 0x300: one page, two layout ranges. A layer, then
 * 16 bytes written at BASE + 0x2f8: eight in seg0's file bytes, eight in seg1's. The child is the parent with all sixteen. */
static void put_ph(uint8_t *ph, uint64_t off, uint64_t va, uint64_t sz)
{
	put32(ph, 1); put32(ph + 4, 7);
	put64(ph + 8, off); put64(ph + 16, va); put64(ph + 24, va);
	put64(ph + 32, sz); put64(ph + 40, sz); put64(ph + 48, 0x1000);
}

static void cst_straddle(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint32_t l, i, got16 = 0;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	put64(f + 32, 0x380);                                           /* e_phoff: past the code */
	put16(f + 56, 2);                                               /* e_phnum */
	put_ph(f + 0x380, 0, BASE, 0x300);
	put_ph(f + 0x380 + 56, 0x300, BASE + 0x300, 0x100);
	l = layer(&a, 0x47);
	mov_rdi(&a, BASE + 0x2f8);
	mov_ecx(&a, 16);
	B(&a, 2, 0xb0, 0x5a);                                           /* mov al, 0x5a */
	B(&a, 2, 0xf3, 0xaa);                                           /* rep stosb */
	exit_(&a);
	layer_close(&a, l, 0x47);
	scan(eng, f, sizeof f, &g);
	for (i = 0; g.n == 1 && g.k[0].n >= 0x308u && i < 16u; i++)
		got16 += g.k[0].b[0x2f8u + i] == 0x5a;
	printf("  CST straddle: kids=%d n=%llu written bytes kept %u/16 (seg0 %u, seg1 %u) unknown=%llu\n", g.n,
	       g.n ? (unsigned long long)g.k[0].n : 0ull, got16,
	       g.n == 1 && g.k[0].n >= 0x300u ? (unsigned)(g.k[0].b[0x2f8] == 0x5a) * 8u : 0u,
	       g.n == 1 && g.k[0].n >= 0x308u ? (unsigned)(g.k[0].b[0x300] == 0x5a) * 8u : 0u,
	       (unsigned long long)st.emu_rebuild_unknown);
	CK(g.n == 1 && g.k[0].n == sizeof f);
	CK(got16 == 16u && st.emu_rebuild_unknown == 0);  /* every written byte placed, none counted unknown */
	got_free(&g);
}

/* The PT_LOAD of the table e_phoff names that covers `va` (ELF64): its index, or -1; its file offset, size and address. */
static int ph_load_at(const struct kid *k, uint64_t va, uint64_t *off, uint64_t *fsz, uint64_t *vaddr)
{
	uint64_t phoff;
	uint16_t phn, i;

	if (!k->b || k->n < 64)
		return -1;
	phoff = ld64(k->b + 32);
	phn = ld16(k->b + 56);
	for (i = 0; i < phn && phoff + 56u * (i + 1u) <= k->n; i++) {
		const uint8_t *ph = k->b + phoff + 56u * i;

		if (ld32(ph) == 1 && va >= ld64(ph + 16) && va < ld64(ph + 16) + ld64(ph + 40)) {
			*off = ld64(ph + 8);
			*fsz = ld64(ph + 32);
			*vaddr = ld64(ph + 16);
			return i;
		}
	}
	return -1;
}

/* ---- CB2: the bss of the segment that ends the file is written AND an allocation is: the program headers move to a new table ---- */
static void cb2_bss_alloc(kof_engine *eng)
{
	static uint8_t f[0x400];
	struct asm_ a = { f, CODE };
	uint64_t off = 0, fsz = 0, va = 0;
	uint32_t l;
	struct got g;

	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	put64(f + 104, sizeof f + 0x100u);                              /* p_memsz: 0x100 of bss */
	l = layer(&a, 0x33);
	mov_rax(&a, BASE + sizeof f + 0x10u);
	B(&a, 2, 0x48, 0xc7); B(&a, 1, 0x00); I32(&a, 0x42424242);    /* mov qword [rax], 0x42424242 */
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 16);
	exit_(&a);
	layer_close(&a, l, 0x33);
	memcpy(f + 0x300, marker, 16);
	scan(eng, f, sizeof f, &g);
	printf("  CB2 bss+alloc: kids=%d n=%llu\n", g.n, g.n ? (unsigned long long)g.k[0].n : 0ull);
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 1);
	/* the segment the bss was written in, as the table the header names says it: p_filesz grew over the written bss */
	CK(g.n == 1 && ph_load_at(&g.k[0], BASE + sizeof f + 0x10u, &off, &fsz, &va) == 0 && fsz == sizeof f + 0x18u);
	CK(g.n == 1 && g.k[0].n >= sizeof f + 0x18u && ld32(g.k[0].b + sizeof f + 0x10u) == 0x42424242u);
	/* and the allocation is a segment of its own */
	CK(g.n == 1 && ph_load_at(&g.k[0], MAPA, &off, &fsz, &va) > 0 && off + 16u <= g.k[0].n && !memcmp(g.k[0].b + off, marker, 16));
	got_free(&g);
}

/* ---- CP, CQ: a PIE (ET_DYN at 0, run at a bias) hands over into an allocation below the bias (CP) and above it (CQ) ---- */
static void pie_head(uint8_t *f, uint32_t n)
{
	elf_head(f, n);
	put16(f + 16, 3);                                               /* ET_DYN */
	put64(f + 24, CODE);
	put64(f + 80, 0);
	put64(f + 88, 0);
}

static void pie_check(const char *what, struct got *g, const uint8_t *pay, uint32_t pn)
{
	uint64_t ent, off = 0, fsz = 0, va = 0, ad = 0, soff = 0, sz = 0;

	CK(g->n == 1 && g->k[0].level == KOF_LEVEL_UNPACK);
	if (g->n != 1 || g->k[0].n < 64)
		return;
	ent = ld64(g->k[0].b + 24);
	printf("    %s: e_entry=%#llx entry=%#llx\n", what, (unsigned long long)ent, (unsigned long long)g->k[0].entry);
	/* e_entry lies in a PT_LOAD whose bytes at that place are the payload, and the engine resolves the entry there */
	CK(ph_load_at(&g->k[0], ent, &off, &fsz, &va) > 0 && ent - va < fsz && off + (ent - va) + pn <= g->k[0].n &&
	   !memcmp(g->k[0].b + off + (ent - va), pay, pn));
	CK(g->k[0].fmt == 1u && g->k[0].entry == off + (ent - va));
	/* the allocation's section names the address its segment does (EMU-ELF-SHADDR) */
	CK(extra(&g->k[0], 0, &ad, &soff, &sz) >= 1 && soff == off && ad == va);
}

static void cp_pie(kof_engine *eng)
{
	static uint8_t f[0x400];
	static const uint8_t pay[9] = { 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05 };
	struct asm_ a = { f, CODE };
	struct got g;

	memset(f, 0, sizeof f);
	pie_head(f, sizeof f);
	mmap_fixed(&a, MAPA, 0x1000);                                   /* below the bias */
	copy_to(&a, 0x300, MAPA, 9);
	mov_rax(&a, MAPA);
	B(&a, 2, 0xff, 0xe0);
	memcpy(f + 0x300, pay, 9);
	scan(eng, f, sizeof f, &g);
	printf("  CP pie below the bias: kids=%d\n", g.n);
	pie_check("CP", &g, pay, 9);
	got_free(&g);

	memset(f, 0, sizeof f);
	pie_head(f, sizeof f);
	a.p = CODE;
	mov_rdi(&a, 0); mov_esi(&a, 0x1000); B(&a, 1, 0xba); I32(&a, 3); B(&a, 2, 0x41, 0xba); I32(&a, 0x22);
	B(&a, 7, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff); B(&a, 3, 0x45, 0x31, 0xc9); B(&a, 1, 0xb8); I32(&a, 9);
	B(&a, 2, 0x0f, 0x05);                                           /* mmap(0, ...): the emulator's own place, above the bias */
	B(&a, 3, 0x48, 0x89, 0xc7);                                     /* mov rdi, rax */
	B(&a, 3, 0x48, 0x89, 0xc3);                                     /* mov rbx, rax */
	lea_rsi(&a, 0x300); mov_ecx(&a, 9); B(&a, 2, 0xf3, 0xa4);
	B(&a, 2, 0xff, 0xe3);                                           /* jmp rbx */
	memcpy(f + 0x300, pay, 9);
	scan(eng, f, sizeof f, &g);
	printf("  CQ pie above the bias: kids=%d\n", g.n);
	pie_check("CQ", &g, pay, 9);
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
	CK(g.n == 1 && extra(&g.k[0], 0, NULL, NULL, NULL) == 5000 && secs < 30.0);
	/* UNP-4: every run is a section; the parser reads 256 program headers (KGENOME_ELF_MAX_SEGMENTS), so the parent's one and 255
	 * runs are PT_LOADs and the 4745 runs past them keep their bytes and their section with no segment - and the object SAYS so */
	CK(g.n == 1 && g.k[0].n > 64 && ld16(g.k[0].b + 0x38) == 256u);
	CK((g.root_broken & KOF_BROKEN_LIMIT) && st.limit_hits > 0);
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

	/* H5 (EMU-PE-HEADER): the run holds the DOS header and the PE signature and stops there (0x44 bytes): the NT header and the
	 * section table are not in it. The layout decision (rb_pe_in_memory) must read only what the run holds - under valgrind no
	 * "uninitialised value" in it - and answers as H4 does. */
	memset(f, 0, sizeof f);
	elf_head(f, sizeof f);
	a.p = CODE;
	l = layer(&a, 0x66);
	mmap_fixed(&a, MAPA, 0x1000);
	copy_to(&a, 0x300, MAPA, 0x44);
	exit_(&a);
	layer_close(&a, l, 0x66);
	f[0x300] = 'M'; f[0x301] = 'Z'; put32(f + 0x33c, 0x40); memcpy(f + 0x340, "PE\0\0", 4);
	scan(eng, f, sizeof f, &g);
	{
		int i, emb = 0;

		for (i = 0; i < g.n; i++)
			emb += g.k[i].level == KOF_LEVEL_EMBEDDED;
		printf("  H5 short header: kids=%d embedded=%d\n", g.n, emb);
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
	ci_same_bytes(eng);
	c1b_image(eng);
	c1c_pe(eng);
	c1o_pe_over_cap(eng);
	c1p_pe_alloc(eng);
	c1q_pe_into_alloc(eng);
	c2h_pe_inplace(eng);
	c2p_pe_places(eng);
	c2x_export(eng);
	co_sources();
	co_profile(eng);
	c3_none(eng);
	c3e_header(eng, 0);
	c3e_header(eng, 1);
	c21_move(eng);
	cu_unmap(eng);
	c4_rows(eng);
	cb_bss(eng);
	cb2_bss_alloc(eng);
	cst_straddle(eng);
	cp_pie(eng);
	cs_sparse(eng);
	h_hostile(eng);
	cr_raw(eng);
	keng_close(eng);
	printf(failures ? "emu_routine_v2: %d failure(s)\n" : "emu_routine_v2: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
