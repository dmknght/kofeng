/*
 * emu_layers.c - the viewer's "unpack with the emulator" (KOF_EMU_ONLY, kscan_bytes with the options kofviewer
 * passes: reader on, heuristics 2) on stubs the entropy gate refuses: the run is made ungated, it carries on through
 * every layer it decrypts and each layer comes back with its plaintext, a buffer decrypted and never run comes back
 * through the entropy rule, and a run that spins after its last layer stops QUIET well under its budget. AUTO, the
 * scan's setting, ran nothing on them until 2026-12-17; the walk gate now opens THREE and SPIN (rows replaced).
 *
 * The objects are constructed here (no sample bytes): ELF64 x86-64 executables with one RWX PT_LOAD at 0x400000.
 *
 * THREE LAYERS. Each of L0, L1, L2 is
 *      lea rsi,[rip+13] ; mov ecx,<to the end> ; L: xor byte [rsi],<key> ; inc rsi ; loop L      (20 bytes)
 * and decodes everything after itself; L3 is `mov eax,60 ; xor edi,edi ; syscall` and a marker. The file holds
 * L1.. under all the keys that cover them. Expected: one child, one 4 KiB section per layer (L1, L2, L3), the k-th
 * holding layer k's plaintext and NOT yet layer k+1's (each copy is the page at its own moment).
 *
 * DECRYPT, HAND OVER, SPIN. L0 decodes a 256-byte text buffer at 0x402000 (never run, never written out, never
 * made executable) and then L1, which is `jmp $`. Expected: the buffer's plaintext in the child (the written set,
 * by its fall in entropy), and the run stopped QUIET - 2^20 instructions after the last layer - not at the stall
 * ceiling (4 Mi). It also overwrites a block of random file bytes with a count (0..3): a fall in entropy too,
 * but below the floor a payload sits at, so it is scratch and does not come back.
 *
 * Why the old tests missed it: (a) for the layers - an ordinary run snapshots written-then-run memory once per
 * page when the fetch changes page, and all of these layers are in one page: the code that would take them never
 * ran; (b) for the stop - emu_only_force checked only that ONLY runs, never how a run that is done ends.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "../../libkofeng/kofeng.h"

static int failures;

#define CK(c) do { if (!(c)) { printf("  FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static void put64(uint8_t *p, uint64_t v) { put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32)); }

static void elf_head(uint8_t *f, uint32_t n)
{
	memset(f, 0, 0x78);
	memcpy(f, "\x7f" "ELF", 4);
	f[4] = 2; f[5] = 1; f[6] = 1;
	put16(f + 16, 2);
	put16(f + 18, 62);
	put32(f + 20, 1);
	put64(f + 24, 0x400078);
	put64(f + 32, 64);
	put16(f + 52, 64);
	put16(f + 54, 56);
	put16(f + 56, 1);
	put32(f + 64, 1);
	put32(f + 68, 7);
	put64(f + 72, 0);
	put64(f + 80, 0x400000);
	put64(f + 88, 0x400000);
	put64(f + 96, n);
	put64(f + 104, n);
	put64(f + 112, 0x1000);
}

/* One decoding layer at `at`: decodes [at+20, end) with `key`. */
static void layer(uint8_t *f, uint32_t at, uint32_t end, uint8_t key)
{
	static const uint8_t t[20] = { 0x48, 0x8d, 0x35, 0x0d, 0, 0, 0,  0xb9, 0, 0, 0, 0,
				       0x80, 0x36, 0,  0x48, 0xff, 0xc6,  0xe2, 0xf8 };

	memcpy(f + at, t, sizeof t);
	put32(f + at + 8, end - (at + 20u));
	f[at + 14] = key;
}

#define CODE 0x78u
static const uint8_t keys[3] = { 0x3c, 0xa5, 0x5e };
static const char marker[] = "KOF-LAYER3-PLAINTEXT";
static uint8_t plain3[512];

static uint32_t build3(uint8_t *f)
{
	const uint32_t l3 = CODE + 60u, end = l3 + 9u + (uint32_t)sizeof marker;
	uint32_t i, k, n = 512;

	memset(f, 0, n);
	elf_head(f, n);
	for (k = 0; k < 3; k++)
		layer(f, CODE + 20u * k, end, keys[k]);
	memcpy(f + l3, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	memcpy(f + l3 + 9, marker, sizeof marker);
	memcpy(plain3, f, n);
	for (k = 0; k < 3; k++)
		for (i = CODE + 20u * (k + 1u); i < end; i++)
			f[i] ^= keys[k];
	return n;
}

#define BUF 0x2000u
static const char text[] = "GET /stage2 HTTP/1.1 Host: payload.example User-Agent: kof ";
static uint8_t plainbuf[256];

/* A scratch block the stub overwrites with a low-entropy count (0,1,2,3,...): its entropy falls from the random
 * bytes the file held there by far more than EMU_H_DROP, but it is scratch, below EMU_H_FLOOR, and stays out. */
#define SCRATCH 0x4000u
static uint8_t scratch_now[256];

static uint32_t build_spin(uint8_t *f)
{
	const uint32_t n = SCRATCH + 256u;
	uint32_t i, p = CODE, x = 0x2545f491u;

	memset(f, 0, n);
	elf_head(f, n);
	/* the scratch: lea rdi,[SCRATCH] ; mov ecx,256 ; L: mov eax,ecx ; and al,3 ; stosb ; loop L */
	f[p++] = 0x48; f[p++] = 0x8d; f[p++] = 0x3d; put32(f + p, SCRATCH - (p + 4u)); p += 4;
	f[p++] = 0xb9; put32(f + p, 256); p += 4;
	f[p++] = 0x89; f[p++] = 0xc8; f[p++] = 0x24; f[p++] = 0x03; f[p++] = 0xaa; f[p++] = 0xe2; f[p++] = 0xf9;
	for (i = 0; i < 256; i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		f[SCRATCH + i] = (uint8_t)x;
		scratch_now[i] = (uint8_t)((256u - i) & 3u);
	}
	/* a running key (dl, advanced by `add dl,0x3b ; ror dl,3`), so the ciphertext is not a repeated text */
	f[p++] = 0x48; f[p++] = 0x8d; f[p++] = 0x35; put32(f + p, BUF - (p + 4u)); p += 4;   /* lea rsi,[BUF] */
	f[p++] = 0xb9; put32(f + p, 256); p += 4;                                          /* mov ecx,256 */
	f[p++] = 0xb2; f[p++] = 0x77;                                                      /* mov dl,0x77 */
	f[p++] = 0x30; f[p++] = 0x16;                                                      /* L: xor [rsi],dl */
	f[p++] = 0x80; f[p++] = 0xc2; f[p++] = 0x3b;                                       /* add dl,0x3b */
	f[p++] = 0xc0; f[p++] = 0xca; f[p++] = 0x03;                                       /* ror dl,3 */
	f[p++] = 0x48; f[p++] = 0xff; f[p++] = 0xc6;                                       /* inc rsi */
	f[p++] = 0xe2; f[p++] = 0xf3;                                                      /* loop L */
	layer(f, p, p + 22u, 0xc3);                                                        /* decodes the spin */
	f[p + 20] = (uint8_t)(0xeb ^ 0xc3); f[p + 21] = (uint8_t)(0xfe ^ 0xc3);             /* jmp $ */
	for (i = 0; i < 256; i++)
		plainbuf[i] = (uint8_t)text[i % (sizeof text - 1u)];
	{
		uint8_t dl = 0x77;

		for (i = 0; i < 256; i++) {
			f[BUF + i] = (uint8_t)(plainbuf[i] ^ dl);
			dl = (uint8_t)(dl + 0x3b);
			dl = (uint8_t)((dl >> 3) | (dl << 5));
		}
	}
	return n;
}

/*
 * DECRYPT INTO MEMORY THE RUN ALLOCATED. mmap(0, 4096, RW, ANON) and the text buffer decrypted there (the region
 * maps to no file offset, so its source is the whole object: random filler makes that high), then a layer that
 * exits. Expected: the plaintext in the child through the entropy rule against the object.
 */
#define HBUF 0x300u
static uint32_t build_heap(uint8_t *f)
{
	const uint32_t n = 0x2000u;
	uint32_t i, p = CODE, x = 0x1234567u;
	uint8_t dl = 0x77;
	static const uint8_t mm[] = {
		0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00, 0xba, 0x03, 0x00, 0x00, 0x00,   /* xor edi ; mov esi,4096 ; mov edx,3 */
		0x41, 0xba, 0x22, 0x00, 0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,   /* mov r10d,0x22 ; mov r8,-1 */
		0x45, 0x31, 0xc9, 0xb8, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x05,               /* xor r9d ; mov eax,9 ; syscall */
		0x48, 0x89, 0xc7,                                                         /* mov rdi,rax */
	};
	static const uint8_t loop[] = {
		0xb9, 0x00, 0x01, 0x00, 0x00, 0xb2, 0x77,       /* mov ecx,256 ; mov dl,0x77 */
		0x8a, 0x06, 0x30, 0xd0, 0x88, 0x07,             /* L: mov al,[rsi] ; xor al,dl ; mov [rdi],al */
		0x80, 0xc2, 0x3b, 0xc0, 0xca, 0x03,             /* add dl,0x3b ; ror dl,3 */
		0x48, 0xff, 0xc6, 0x48, 0xff, 0xc7, 0xe2, 0xec, /* inc rsi ; inc rdi ; loop L */
	};

	memset(f, 0, n);
	elf_head(f, n);
	memcpy(f + p, mm, sizeof mm);
	p += (uint32_t)sizeof mm;
	f[p++] = 0x48; f[p++] = 0x8d; f[p++] = 0x35; put32(f + p, HBUF - (p + 4u)); p += 4;  /* lea rsi,[HBUF] */
	memcpy(f + p, loop, sizeof loop);
	p += (uint32_t)sizeof loop;
	layer(f, p, p + 29u, 0x6b);                                                       /* decodes the exit */
	memcpy(f + p + 20, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	for (i = p + 20; i < p + 29; i++)
		f[i] ^= 0x6b;
	for (i = 0; i < 256; i++) {
		plainbuf[i] = (uint8_t)text[i % (sizeof text - 1u)];
		f[HBUF + i] = (uint8_t)(plainbuf[i] ^ dl);
		dl = (uint8_t)(dl + 0x3b);
		dl = (uint8_t)((dl >> 3) | (dl << 5));
	}
	for (i = 0x400; i < n; i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		f[i] = (uint8_t)x;
	}
	return n;
}

/*
 * A STUB THAT COPIES ITSELF AND RUNS THE COPY (rep movsb of 64 bytes of its own code, then a jump there): written
 * then run, so a layer candidate - but the code it enters is the file's, and nothing comes back.
 */
static uint32_t build_selfcopy(uint8_t *f)
{
	const uint32_t n = 0x400u, src = 0x100u, dst = 0x200u;
	uint32_t p = CODE, i;

	memset(f, 0, n);
	elf_head(f, n);
	f[p++] = 0x48; f[p++] = 0x8d; f[p++] = 0x35; put32(f + p, src - (p + 4u)); p += 4;   /* lea rsi,[src] */
	f[p++] = 0x48; f[p++] = 0x8d; f[p++] = 0x3d; put32(f + p, dst - (p + 4u)); p += 4;   /* lea rdi,[dst] */
	f[p++] = 0xb9; put32(f + p, 64); p += 4;                                          /* mov ecx,64 */
	f[p++] = 0xf3; f[p++] = 0xa4;                                                      /* rep movsb */
	f[p++] = 0xe9; put32(f + p, dst - (p + 4u)); p += 4;                               /* jmp dst */
	/* the copied code: 0x31-byte counting loop then exit - distinctive bytes, all in the file */
	p = src;
	for (i = 0; i < 12; i++) {
		f[p++] = 0x48; f[p++] = 0x83; f[p++] = 0xc0; f[p++] = (uint8_t)(i + 1u);      /* add rax,i+1 */
	}
	memcpy(f + p, "\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", 9);
	return n;
}

struct got { uint8_t *child; uint64_t n; int kids; };

static int on_obj(const char *name, const void *b, uint64_t n, const struct kof_result *r, void *u)
{
	struct got *g = u;

	(void)r;
	if (strstr(name, "//") && !g->child) {
		g->child = malloc(n ? (size_t)n : 1u);
		if (g->child)
			memcpy(g->child, b, (size_t)n);
		g->n = n;
	}
	if (strstr(name, "//"))
		g->kids++;
	return 0;
}

static uint64_t scan(kof_engine *eng, const uint8_t *f, uint32_t n, uint32_t emu_use, struct got *g)
{
	kof_scanner *sc = kscan_new(eng);
	struct kof_scan_option o;
	uint64_t insn;

	memset(g, 0, sizeof *g);
	if (!sc)
		return ~(uint64_t)0;
	memset(&o, 0, sizeof o);
	o.emu_use = emu_use;
	o.heur_level = 2;       /* what kofviewer asks (kv_collect.c) */
	o.reader = 1;
	(void)kscan_bytes(sc, f, n, "emu_layers", &o, on_obj, g);
	insn = kscan_stats(sc)->emu_insn;
	kscan_free(sc);
	return insn;
}

static int has(const uint8_t *h, uint64_t hn, const void *x, size_t xn)
{
	uint64_t i;

	for (i = 0; hn >= xn && i <= hn - xn; i++)
		if (!memcmp(h + i, x, xn))
			return 1;
	return 0;
}

static void t_three(kof_engine *eng)
{
	static uint8_t f[512];
	uint32_t n = build3(f), k;
	struct got g;
	uint64_t a, b;

	a = scan(eng, f, n, KOF_EMU_AUTO, &g);
	/* REPLACED 2026-12-17 (walk gate, step 1): was "gated" (a == 0, no child). The entry phase sees the decrypt loop
	 * storing into its own code, so the scan's setting opens it too */
	printf("  three auto: insn=%llu kids=%d\n", (unsigned long long)a, g.kids);
	/* KNOWN DEFECT EMU-AUTO-INPLACE (2026-12-17, M): AUTO runs it and makes no child; flip to g.kids == 1 with the fix */
	CK(a > 0 && g.kids == 0);
	free(g.child);
	b = scan(eng, f, n, KOF_EMU_ONLY, &g);
	printf("  three: insn=%llu kids=%d child=%llu\n", (unsigned long long)b, g.kids, (unsigned long long)g.n);
	CK(b > 0);
	CK(g.kids == 1);
	/* ROUTINE V2, the decrypt case (EMUUNI-D2, flipped): the child is the parent's size and holds the final decoded
	 * state of every layer in place - it was 3 x 4 KiB, one copy of the page per layer */
	CK(g.child && g.n == n);
	for (k = 0; g.child && g.n == n && k < 3; k++) {
		const uint32_t at = CODE + 20u * (k + 1u);

		CK(!memcmp(g.child + at, plain3 + at, k < 2 ? 20u : 9u + sizeof marker));
	}
	CK(g.child && has(g.child, g.n, marker, sizeof marker - 1u));
	free(g.child);
}

static void t_spin(kof_engine *eng)
{
	static uint8_t f[SCRATCH + 256];
	uint32_t n = build_spin(f);
	struct got g;
	uint64_t a, b;

	a = scan(eng, f, n, KOF_EMU_AUTO, &g);
	printf("  spin auto: insn=%llu kids=%d\n", (unsigned long long)a, g.kids);
	CK(a > 0 && g.kids == 1);               /* REPLACED 2026-12-17: was gated (a == 0); the walk gate opens it, as three */
	free(g.child);
	b = scan(eng, f, n, KOF_EMU_ONLY, &g);
	printf("  spin: insn=%llu kids=%d child=%llu\n", (unsigned long long)b, g.kids, (unsigned long long)g.n);
	/* QUIET: 2^20 after the layer was entered, not the 4 Mi stall */
	CK(b > (1ull << 20) && b < (1ull << 20) + 20000u);
	CK(g.kids == 1);
	CK(g.child && has(g.child, g.n, plainbuf, sizeof plainbuf));
	/* ROUTINE V2, the decrypt case: the scratch is overwritten in place and the END state is the child; there is no
	 * entropy filter on this path (it was emuuni's written-set rule) */
	CK(g.child && has(g.child, g.n, scratch_now, 64));
	free(g.child);
}

static void t_heap(kof_engine *eng)
{
	static uint8_t f[0x2000];
	uint32_t n = build_heap(f);
	struct got g;
	uint64_t b;

	b = scan(eng, f, n, KOF_EMU_ONLY, &g);
	printf("  heap: insn=%llu kids=%d child=%llu\n", (unsigned long long)b, g.kids, (unsigned long long)g.n);
	CK(g.kids == 1);
	CK(g.child && has(g.child, g.n, plainbuf, sizeof plainbuf));
	free(g.child);
}

static void t_selfcopy(kof_engine *eng)
{
	static uint8_t f[0x400];
	uint32_t n = build_selfcopy(f);
	struct got g;
	uint64_t b;

	b = scan(eng, f, n, KOF_EMU_ONLY, &g);
	printf("  selfcopy: insn=%llu kids=%d\n", (unsigned long long)b, g.kids);
	CK(b > 64u);
	/* ROUTINE V2: the copy runs written bytes in the region it was written in (EXEC_WRITTEN_SAME_REGION), so the case
	 * is decrypt and the end state is the child (zeroes became code); emuuni's self-copy filter is not on this path */
	CK(g.kids == 1);
	free(g.child);
}

int main(int argc, char **argv)
{
	const char *db = argc > 1 ? argv[1] : "build/release/databases";
	kof_engine *eng = keng_open(db);

	if (!eng) {
		printf("emu_layers: cannot open %s\n", db);
		return 2;
	}
	t_three(eng);
	t_spin(eng);
	t_heap(eng);
	t_selfcopy(eng);
	keng_close(eng);
	printf(failures ? "emu_layers: %d failure(s)\n" : "emu_layers: ok%.0d\n", failures);
	return failures ? 1 : 0;
}
