/*
 * strings_arch - the string observer (celllysis/strings.c) against built code, one row per instruction set (fix_pipe P5-1, RED first).
 *
 * Each row is instructions worked out from the architecture's encoding diagrams, decoded by the engine's own decoder (kgenome_cell_decode) and fed
 * to the observer as the walk would; the expected answer is the exact set of file offsets it names and the stack strings it builds. The object is a
 * 4 KiB image mapped at 0x10000 (offset = va - 0x10000). Rows that carry the laptop's recorded faults (DESIGN_P5_STRINGS.md §6):
 *   INV-STRREG-FOLLOW-LE-ONLY  the same text built for both byte orders (A32, MIPS, PPC) and pool / GOT words read in the object's order;
 *   INV-STRREG-WORD-BY-ARCH    a word read at the object's width (MIPS32 GOT 4 bytes, MIPS64 GOT 8, AArch64 `ldr x` 8) and kgenome_obj_ptr_size
 *                              answering from the class, not the arch (an ELFCLASS32 x86-64 object is 4);
 *   INV-GATE-WIDENED-STRREG    every value of the architecture byte has a tested row or is UNSUPPORTED;
 *   x86 rip-relative from the NEXT instruction, AArch64 and A32 pc-relative from THIS one; an `adrp` page is not a place, the `add` after it is;
 *   STACKSTR-PUSH-ONE          one `push imm32` is no string, two are.
 * Why the old tests missed these (CLAUDE.md audit loop): (a) no row ever ran a big-endian or 32-bit RISC object through the laptop's collector.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include <celllysis/celllysis.h>
#include <genotype/image/obj.h>

static int failures;

static void ok(const char *what, int cond)
{
	if (!cond) {
		printf("  FAIL %s\n", what);
		failures++;
	}
}

#define VA0 0x10000ull
#define IMG 4096u

static uint8_t img[IMG];

static uint64_t map(void *priv, uint64_t va)
{
	(void)priv;
	return va >= VA0 && va < VA0 + IMG ? va - VA0 : KGENOME_BROKEN;
}

struct got {
	uint64_t off[32];
	unsigned n_off;
	char text[8][64];
	uint64_t first[8], end[8];
	unsigned n_text;
	int refuse;
};

static int on_place(void *u, uint64_t off)
{
	struct got *g = u;

	if (g->refuse)
		return 0;
	if (g->n_off < 32u)
		g->off[g->n_off++] = off;
	return 1;
}

static int on_built(void *u, const struct kgenome_strings_built *b)
{
	struct got *g = u;

	if (g->n_text < 8u && b->n < 64u) {
		memcpy(g->text[g->n_text], b->bytes, b->n);
		g->text[g->n_text][b->n] = 0;
		g->first[g->n_text] = b->first;
		g->end[g->n_text] = b->end;
		g->n_text++;
	}
	return 1;
}

static void put_word(uint64_t off, uint64_t v, unsigned w, int be)
{
	unsigned i;

	for (i = 0; i < w; i++)
		img[off + i] = (uint8_t)(v >> (8u * (be ? w - 1u - i : i)));
}

/* Feed `n` bytes of code at offset `at` (decoded at VA0 + at) through the observer; the code bytes are put into the image first. */
static enum kgenome_status run(unsigned arch, int be, unsigned ptr, uint64_t gp, const uint8_t *code, unsigned n, uint64_t at, struct got *g,
			       struct kgenome_strings *s)
{
	const struct kgenome_strings_cb cb = { on_place, on_built, g, NULL };
	struct kgenome_strings_req rq;
	unsigned pos = 0;
	enum kgenome_status st;

	memcpy(img + at, code, n);
	memset(&rq, 0, sizeof rq);
	rq.arch = arch;
	rq.ptr = ptr;
	rq.be = be;
	rq.base = img;
	rq.size = IMG;
	rq.off_of_va = map;
	rq.gp = gp;
	rq.cb = &cb;
	st = kgenome_strings_begin(s, &rq);
	if (st != KGENOME_OK)
		return st;
	while (pos < n) {
		struct kgenome_cell_insn in;
		const uint32_t len = kgenome_cell_decode(arch, be, img + at + pos, n - pos, VA0 + at + pos, &in);

		if (!len) {
			printf("  (undecodable at +%u)\n", pos);
			break;
		}
		in.at = at + pos;
		in.at_va = VA0 + at + pos;
		kgenome_strings_feed(s, &in, pos == 0);
		pos += len;
	}
	return kgenome_strings_end(s);
}

static int has_off(const struct got *g, uint64_t off)
{
	unsigned i;

	for (i = 0; i < g->n_off; i++)
		if (g->off[i] == off)
			return 1;
	return 0;
}

static int has_text(const struct got *g, const char *t)
{
	unsigned i;

	for (i = 0; i < g->n_text; i++)
		if (!strcmp(g->text[i], t))
			return 1;
	return 0;
}

/* Words of a fixed-width set, in the code's byte order. */
static unsigned words(uint8_t *out, const uint32_t *w, unsigned n, int be)
{
	unsigned i;

	for (i = 0; i < n; i++) {
		out[4 * i + 0] = (uint8_t)(be ? w[i] >> 24 : w[i]);
		out[4 * i + 1] = (uint8_t)(be ? w[i] >> 16 : w[i] >> 8);
		out[4 * i + 2] = (uint8_t)(be ? w[i] >> 8 : w[i] >> 16);
		out[4 * i + 3] = (uint8_t)(be ? w[i] : w[i] >> 24);
	}
	return 4u * n;
}

static void row_x86(void)
{
	static const uint8_t code[] = {
		0x68, 0x00, 0x08, 0x01, 0x00,                   /* push 0x10800                 -> 0x800 */
		0xa1, 0x00, 0x09, 0x01, 0x00,                   /* mov eax, [0x10900]           -> 0x900 */
		0x68, 0x65, 0x66, 0x67, 0x68,                   /* push 'efgh' */
		0x68, 0x61, 0x62, 0x63, 0x64,                   /* push 'abcd'                  -> "abcdefgh" */
		0x31, 0xc0,                                     /* xor eax, eax (ends the run) */
		0xc7, 0x45, 0xf8, 0x31, 0x32, 0x33, 0x34,       /* mov dword [ebp-8], '1234' */
		0xc7, 0x45, 0xfc, 0x35, 0x36, 0x37, 0x00,       /* mov dword [ebp-4], '567\0'   -> "1234567" */
		0x31, 0xc0,
		0x68, 0x77, 0x78, 0x79, 0x7a,                   /* one push 'wxyz': no string (STACKSTR-PUSH-ONE) */
		0x31, 0xc0,
	};
	struct got g;
	struct kgenome_strings s;

	memset(&g, 0, sizeof g);
	ok("x86: begin", run(KGENOME_ARCH_X86, 0, 4, 0, code, sizeof code, 0x100, &g, &s) == KGENOME_OK);
	ok("x86: push imm address", has_off(&g, 0x800));
	ok("x86: [abs] address", has_off(&g, 0x900));
	ok("x86: two named, no more", g.n_off == 2u);
	ok("x86: push run", has_text(&g, "abcdefgh"));
	ok("x86: mov [ebp-k]", has_text(&g, "1234567"));
	ok("x86: one push is no string", !has_text(&g, "wxyz") && g.n_text == 2u);
	ok("x86: stack string code range", g.n_text >= 1u && g.first[0] == 0x100 + 10 && g.end[0] == 0x100 + 20);
}

/* A call keeps what the callee preserves (ebx) and forgets the rest (eax): kgenome_cell_call_keeps. */
static void row_x86_call(void)
{
	static const uint8_t kept[] = {
		0xbb, 0x61, 0x62, 0x63, 0x64,                   /* mov ebx, 'abcd' */
		0xe8, 0x00, 0x00, 0x00, 0x00,                   /* call next */
		0x89, 0x5c, 0x24, 0x08,                         /* mov [esp+8], ebx */
		0xc7, 0x44, 0x24, 0x0c, 0x65, 0x66, 0x67, 0x00, /* mov dword [esp+12], 'efg\0' */
		0xc3,
	};
	static const uint8_t lost[] = {
		0xb8, 0x61, 0x62, 0x63, 0x64,                   /* mov eax, 'abcd' */
		0xe8, 0x00, 0x00, 0x00, 0x00,                   /* call next */
		0x89, 0x44, 0x24, 0x08,                         /* mov [esp+8], eax: eax is the callee's */
		0xc7, 0x44, 0x24, 0x0c, 0x65, 0x66, 0x67, 0x00,
		0xc3,
	};
	struct got g;
	struct kgenome_strings s;

	memset(&g, 0, sizeof g);
	ok("x86: callee-saved register kept across a call", run(KGENOME_ARCH_X86, 0, 4, 0, kept, sizeof kept, 0x200, &g, &s) == KGENOME_OK &&
	   has_text(&g, "abcdefg"));
	memset(&g, 0, sizeof g);
	ok("x86: caller-saved register forgotten by a call", run(KGENOME_ARCH_X86, 0, 4, 0, lost, sizeof lost, 0x200, &g, &s) == KGENOME_OK &&
	   !has_text(&g, "abcdefg"));
}

/* AArch64 big-endian DATA (aarch64_be: the code words stay little-endian): an 8-byte pool word read at the object's width and order. */
static void row_a64_be(void)
{
	const uint32_t w[] = { 0x58000082u /* ldr x2, 0x1001c (at 0x1000c) */, 0xd65f03c0u };
	uint8_t code[16];
	struct got g;
	struct kgenome_strings s;

	memset(img, 0, sizeof img);
	put_word(0x1c, 0x10b00, 8, 1);
	memset(&g, 0, sizeof g);
	(void)words(code, w, 2, 0);
	ok("a64 BE data: 8-byte pool word, big-endian", run(KGENOME_ARCH_ARM64, 1, 8, 0, code, 8, 0xc, &g, &s) == KGENOME_OK && has_off(&g, 0xb00));
}

static void row_x64(void)
{
	static const uint8_t code[] = {
		0x48, 0x8d, 0x3d, 0xf9, 0x07, 0x00, 0x00,       /* lea rdi, [rip+0x7f9] at 0x10000: next 0x10007 -> 0x10800 */
		0xb8, 0x61, 0x62, 0x63, 0x64,                   /* mov eax, 'abcd' */
		0x89, 0x44, 0x24, 0x08,                         /* mov [rsp+8], eax */
		0xc7, 0x44, 0x24, 0x0c, 0x65, 0x66, 0x67, 0x00, /* mov dword [rsp+12], 'efg\0' -> "abcdefg" */
		0xc3,
	};
	struct got g;
	struct kgenome_strings s;

	memset(&g, 0, sizeof g);
	ok("x64: begin", run(KGENOME_ARCH_X86_64, 0, 8, 0, code, sizeof code, 0, &g, &s) == KGENOME_OK);
	ok("x64: rip-relative from the next instruction", has_off(&g, 0x800) && !has_off(&g, 0x7f9));
	ok("x64: stack string through a register", has_text(&g, "abcdefg"));
}

static void row_a32(int be)
{
	const uint32_t w[] = {
		0xe59f0010u,    /* 0x300 ldr r0, [pc, #16]     pool at 0x300+8+16 = 0x318 (an address) */
		0xe3001a00u,    /* 0x304 movw r1, #0xa00 */
		0xe3401001u,    /* 0x308 movt r1, #1           -> 0x10a00 */
		0xe59f200cu,    /* 0x30c ldr r2, [pc, #12]     pool at 0x30c+8+12 = 0x320 (an offset) */
		0xe08f2002u,    /* 0x310 add r2, pc, r2        pc reads 0x10318 */
		0xe12fff1eu,    /* 0x314 bx lr */
	};
	/* "abcdefg": the constants each byte order needs to lay the same text in memory */
	const uint32_t st_le[] = { 0xe3063261u, 0xe3463463u, 0xe58d3008u, 0xe3063665u, 0xe3403067u, 0xe58d300cu, 0xe12fff1eu };
	const uint32_t st_be[] = { 0xe3063364u, 0xe3463162u, 0xe58d3008u, 0xe3063700u, 0xe3463566u, 0xe58d300cu, 0xe12fff1eu };
	uint8_t code[64];
	unsigned n;
	struct got g;
	struct kgenome_strings s;
	char what[64];
	const char *o = be ? "BE" : "LE";

	memset(img, 0, sizeof img);
	put_word(0x318, 0x10800, 4, be);                       /* the pools are DATA: the object's order */
	put_word(0x320, 0x10b00 - 0x10318, 4, be);
	memset(&g, 0, sizeof g);
	n = words(code, w, 6, be);
	snprintf(what, sizeof what, "a32 %s: begin", o);
	ok(what, run(KGENOME_ARCH_ARM, be, 4, 0, code, n, 0x300, &g, &s) == KGENOME_OK);
	snprintf(what, sizeof what, "a32 %s: literal pool word", o);
	ok(what, has_off(&g, 0x800));
	snprintf(what, sizeof what, "a32 %s: movw+movt", o);
	ok(what, has_off(&g, 0xa00));
	snprintf(what, sizeof what, "a32 %s: PIC pool offset + pc", o);
	ok(what, has_off(&g, 0xb00));
	memset(&g, 0, sizeof g);
	n = words(code, be ? st_be : st_le, 7, be);
	snprintf(what, sizeof what, "a32 %s: stack string movw/movt+str", o);
	ok(what, run(KGENOME_ARCH_ARM, be, 4, 0, code, n, 0x400, &g, &s) == KGENOME_OK && has_text(&g, "abcdefg"));
}

static void row_a64(void)
{
	const uint32_t w[] = {
		0x90000000u,            /* 0x000 adrp x0, 0x10000       (a page: not a place) */
		0x91200000u,            /* 0x004 add x0, x0, #0x800     -> 0x10800 */
		0x10004fc1u,            /* 0x008 adr x1, 0x10a00 */
		0x58000082u,            /* 0x00c ldr x2, 0x1001c        (literal: from THIS instruction) */
		0xd65f03c0u,            /* 0x010 ret */
	};
	const uint32_t st[] = {
		0x528c4c23u,            /* movz w3, #0x6261 */
		0x72ac8c63u,            /* movk w3, #0x6463, lsl #16 */
		0xb9000be3u,            /* str w3, [sp, #8] */
		0x528ccca4u,            /* movz w4, #0x6665 */
		0x72a00ce4u,            /* movk w4, #0x67, lsl #16 */
		0xb9000fe4u,            /* str w4, [sp, #12]            -> "abcdefg" */
		0xd65f03c0u,
	};
	uint8_t code[64];
	unsigned n;
	struct got g;
	struct kgenome_strings s;

	memset(img, 0, sizeof img);
	put_word(0x1c, 0x10b00, 8, 0);
	memset(&g, 0, sizeof g);
	n = words(code, w, 5, 0);
	ok("a64: begin", run(KGENOME_ARCH_ARM64, 0, 8, 0, code, n, 0, &g, &s) == KGENOME_OK);
	ok("a64: adrp+add", has_off(&g, 0x800));
	ok("a64: adrp page alone is not a place", !has_off(&g, 0));
	ok("a64: adr", has_off(&g, 0xa00));
	ok("a64: ldr literal, 8-byte word from this instruction", has_off(&g, 0xb00));
	ok("a64: exactly three", g.n_off == 3u);
	memset(&g, 0, sizeof g);
	n = words(code, st, 7, 0);
	ok("a64: stack string movz/movk+str", run(KGENOME_ARCH_ARM64, 0, 8, 0, code, n, 0x400, &g, &s) == KGENOME_OK && has_text(&g, "abcdefg"));
}

static void row_mips(unsigned arch, int be, unsigned ptr)
{
	const uint32_t w[] = {
		0x3c040001u,            /* lui a0, 1 */
		0x24840800u,            /* addiu a0, a0, 0x800          -> 0x10800 */
		ptr == 8u ? 0xdf850010u /* ld a1, 0x10(gp) */ : 0x8f850010u /* lw a1, 0x10(gp) */,
		0x03e00008u,            /* jr ra */
		0x00000000u,            /* nop */
	};
	const uint32_t st_be[] = { 0x3c086162u, 0x35086364u, 0xafa80008u, 0x3c096566u, 0x35296700u, 0xafa9000cu, 0x03e00008u, 0 };
	const uint32_t st_le[] = { 0x3c086463u, 0x35086261u, 0xafa80008u, 0x3c090067u, 0x35296665u, 0xafa9000cu, 0x03e00008u, 0 };
	uint8_t code[64];
	unsigned n;
	struct got g;
	struct kgenome_strings s;
	char what[80];
	const char *nm = arch == KGENOME_ARCH_MIPS64 ? "mips64" : "mips";

	memset(img, 0, sizeof img);
	put_word(0xc10, 0x10900, ptr, be);              /* the GOT entry at $gp + 0x10, the object's width and order */
	memset(&g, 0, sizeof g);
	n = words(code, w, 5, be);
	snprintf(what, sizeof what, "%s %s: lui+addiu", nm, be ? "BE" : "LE");
	ok(what, run(arch, be, ptr, VA0 + 0xc00, code, n, 0, &g, &s) == KGENOME_OK && has_off(&g, 0x800));
	snprintf(what, sizeof what, "%s %s: GOT word through $gp (%u bytes)", nm, be ? "BE" : "LE", ptr);
	ok(what, has_off(&g, 0x900));                  /* lw (MIPS32) and ld (MIPS64) are loads with a MEM operand of their width (FIXP1 F2) */
	memset(&g, 0, sizeof g);
	(void)run(arch, be, ptr, 0, code, n, 0, &g, &s);
	snprintf(what, sizeof what, "%s %s: no $gp -> counted, not named", nm, be ? "BE" : "LE");
	ok(what, s.limit_gp == 1u && !has_off(&g, 0x900));
	memset(&g, 0, sizeof g);
	n = words(code, be ? st_be : st_le, 8, be);
	snprintf(what, sizeof what, "%s %s: stack string lui/ori+sw", nm, be ? "BE" : "LE");
	ok(what, run(arch, be, ptr, 0, code, n, 0x400, &g, &s) == KGENOME_OK && has_text(&g, "abcdefg"));     /* sw is a store to [sp + 8] (FIXP1 F2) */
}

static void row_ppc(unsigned arch, unsigned ptr)
{
	const uint32_t w[] = {
		0x3c600001u,            /* lis r3, 1 */
		0x38630800u,            /* addi r3, r3, 0x800           -> 0x10800 */
		0x3c800001u,            /* lis r4, 1 */
		0x60840a00u,            /* ori r4, r4, 0xa00            -> 0x10a00 */
		0xe8620010u,            /* ld r3, 0x10(r2)  (TOC: counted on PPC64) */
		0x4e800020u,            /* blr */
	};
	const uint32_t st[] = { 0x3ca06162u, 0x60a56364u, 0x90a10008u, 0x3cc06566u, 0x60c66700u, 0x90c1000cu, 0x4e800020u };
	uint8_t code[64];
	unsigned n;
	struct got g;
	struct kgenome_strings s;
	const char *nm = arch == KGENOME_ARCH_PPC64 ? "ppc64" : "ppc";
	char what[64];

	memset(img, 0, sizeof img);
	memset(&g, 0, sizeof g);
	n = words(code, w, arch == KGENOME_ARCH_PPC64 ? 6 : 4, 1);
	snprintf(what, sizeof what, "%s BE: lis+addi, lis+ori", nm);
	ok(what, run(arch, 1, ptr, 0, code, n, 0, &g, &s) == KGENOME_OK && has_off(&g, 0x800) && has_off(&g, 0xa00));
	if (arch == KGENOME_ARCH_PPC64)
		ok("ppc64 BE: TOC load counted", s.limit_toc == 1u);
	memset(&g, 0, sizeof g);
	n = words(code, st, 7, 1);
	snprintf(what, sizeof what, "%s BE: stack string lis/ori+stw", nm);
	ok(what, run(arch, 1, ptr, 0, code, n, 0x400, &g, &s) == KGENOME_OK && has_text(&g, "abcdefg"));
}

/* INV-GATE-WIDENED-STRREG: every architecture value has a tested row above or is UNSUPPORTED. */
static void row_gate(void)
{
	static const unsigned tested[] = { KGENOME_ARCH_X86, KGENOME_ARCH_X86_64, KGENOME_ARCH_ARM, KGENOME_ARCH_ARM64, KGENOME_ARCH_MIPS,
					   KGENOME_ARCH_MIPS64, KGENOME_ARCH_PPC, KGENOME_ARCH_PPC64 };
	const struct kgenome_strings_cb cb = { on_place, on_built, NULL, NULL };
	unsigned a, i, bad = 0;

	for (a = 0; a < 256u; a++) {
		struct kgenome_strings s;
		struct kgenome_strings_req rq;
		int t = 0;

		for (i = 0; i < sizeof tested / sizeof tested[0]; i++)
			t |= tested[i] == a;
		memset(&rq, 0, sizeof rq);
		rq.arch = a;
		rq.ptr = 4;
		rq.base = img;
		rq.size = IMG;
		rq.off_of_va = map;
		rq.cb = &cb;
		if (kgenome_strings_supported(a) != t || kgenome_strings_begin(&s, &rq) != (t ? KGENOME_OK : KGENOME_UNSUPPORTED))
			bad++;
	}
	ok("gate: a row for exactly the tested architectures", bad == 0);
}

/* A refusal stops the observer and is said; a bad request is BAD_INPUT. */
static void row_status(void)
{
	static const uint8_t code[] = { 0x68, 0x00, 0x08, 0x01, 0x00, 0x68, 0x00, 0x09, 0x01, 0x00 };
	struct got g;
	struct kgenome_strings s;
	struct kgenome_strings_req rq;

	memset(&g, 0, sizeof g);
	g.refuse = 1;
	ok("status: refusal is OVER_BUDGET", run(KGENOME_ARCH_X86, 0, 4, 0, code, sizeof code, 0, &g, &s) == KGENOME_OVER_BUDGET);
	memset(&rq, 0, sizeof rq);
	rq.arch = KGENOME_ARCH_X86;
	rq.ptr = 2;
	ok("status: width 2 is BAD_INPUT", kgenome_strings_begin(&s, &rq) == KGENOME_BAD_INPUT);
}

/* kgenome_obj_ptr_size: from the class, not the architecture's name. */
static void row_ptr_size(void)
{
	struct kgenome_elf_info e;
	struct kgenome_pe_info p;
	struct kgenome_obj o;

	memset(&e, 0, sizeof e);
	memset(&p, 0, sizeof p);
	memset(&o, 0, sizeof o);
	o.format = KGENOME_FMT_ELF;
	o.arch = KGENOME_ARCH_X86_64;
	o.file_header = &e;
	e.elf_class = 1;                                /* ELFCLASS32: an x32 object */
	ok("ptr: ELFCLASS32 x86-64 is 4", kgenome_obj_ptr_size(&o) == 4u);
	e.elf_class = KGENOME_ELFCLASS_64;
	o.arch = KGENOME_ARCH_MIPS;
	ok("ptr: ELFCLASS64 mips is 8", kgenome_obj_ptr_size(&o) == 8u);
	o.format = KGENOME_FMT_PE;
	o.arch = KGENOME_ARCH_X86_64;
	o.file_header = &p;
	ok("ptr: PE32 is 4", kgenome_obj_ptr_size(&o) == 4u);
	p.pe32_plus = 1;
	ok("ptr: PE32+ is 8", kgenome_obj_ptr_size(&o) == 8u);
	o.file_header = NULL;
	ok("ptr: no header is 0", kgenome_obj_ptr_size(&o) == 0u);
}

int main(void)
{
	row_x86();
	row_x86_call();
	row_x64();
	row_a32(0);
	row_a32(1);
	row_a64();
	row_a64_be();
	row_mips(KGENOME_ARCH_MIPS, 1, 4);
	row_mips(KGENOME_ARCH_MIPS, 0, 4);
	row_mips(KGENOME_ARCH_MIPS64, 1, 8);
	row_mips(KGENOME_ARCH_MIPS64, 0, 8);
	row_ppc(KGENOME_ARCH_PPC, 4);
	row_ppc(KGENOME_ARCH_PPC64, 8);
	row_gate();
	row_status();
	row_ptr_size();
	printf("strings_arch: %s (%d failure(s))\n", failures ? "FAIL" : "ok", failures);
	return failures ? 1 : 0;
}
