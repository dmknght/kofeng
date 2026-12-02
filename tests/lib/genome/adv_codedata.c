/*
 * adv_codedata.c - SECTION C OF THE OWNER'S LIST (2026-12-01, "C. Ranh giới code/data"): data that sits where code may be, each object built from bytes
 * (adv_kit.h) and read through the lib's walk, function table and frame/signature. Every row asserts the CORRECT outcome of the owner's "Kế tiếp"; a
 * row today's engine does not meet stays FAILING under its id (ADV-C<n>). x86 rows run in i386 AND x86-64.
 *
 * ROWS
 *   ADV-C1a  data that reads as code (a prologue and a call) inside .text, referenced by a memory read AND an immediate, in an ELF with sections and in
 *            one with none (the whole R-X segment is code): no function starts at the data, the call target the data names is no function
 *   ADV-C1b  an ASCII string inside .text named as an argument (push / lea): no function starts at the string
 *   ADV-C2a  ARM A32 literal pool behind `bl abort` (the continuation is read: owner Q1): the pool word (a `bl X` look-alike) is data - no instruction is
 *            read at it and X is no function
 *   ADV-C2b  AArch64 `ldr x0, literal` pool behind `bl abort`: the same
 *   ADV-C2c  MIPS (LE and BE) `bal L; nop; .word; L: lw a0,0(ra)`: the word the call skips is data - not read, the `jal X` it looks like names no function
 *   ADV-C3a  an immediate that is the address of the middle of an instruction: no function there, the real one intact
 *   ADV-C3b  a data word (a hash) equal to the address of bytes that do not decode (FF FF ...): no function there
 *   ADV-C3c  a data word equal to the address of ASCII text inside .text (it decodes, as inc/dec or REX): not a function until it passes a decode check
 *   ADV-C4a  trailing padding of every kind (multi-byte nop 66 0F 1F.., 0F 1F 80.., 66 2E 0F 1F 84.., int3, zero fill): the function ends at its ret
 *   ADV-C4b  two functions equal but for the length of an executed nop run (alignment inside the body): their CFG signatures are equal
 * Why the old tests missed these: (b) no row put data in front of the walk where the flow continues (behind a noreturn call), no row named data by an
 * immediate, and no row compared the signatures of two functions that differ only in padding.
 */
#include "adv_kit.h"
#include <phenotype/frame.h>

#define RO_VA   (ADV_BASE + 0x2000u)
#define DATA_VA (ADV_BASE + 0x2000u)            /* .data with no .rodata, a text under 0x1000 bytes */

static void done(struct wres *r)
{
	if (g_row && g_row->fail)
		w_dump(r);
	w_free(r);
}

static void W32(struct as *a, uint32_t v, int be)
{
	if (be)
		E(a, 4, (int)(v >> 24), (int)(v >> 16 & 0xff), (int)(v >> 8 & 0xff), (int)(v & 0xff));
	else
		as_u32(a, v);
}

/* ---- C1 ---- */
static void c1a(int c64, int nosec)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	enum { D = 1, X, G };

	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	E(&a, 3, 0x8b, 0x04, 0x25);                             /* mov eax, [D] */
	as_fix(&a, FX_ABS32, D, 0);
	MOVL(&a, 1, D);                                         /* mov ecx, D */
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, D);
	E(&a, 3, 0x55, 0x89, 0xe5);                             /* data: reads as push ebp; mov ebp,esp; call X; ret */
	CALL32(&a, X);
	RET(&a);
	E(&a, 8, 'c', 'o', 'n', 'f', 'i', 'g', 0, 0);
	as_fill(&a, 4, 0xcc);
	L(&a, X);
	BODY(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	s.no_sections = nosec;
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, D)) == NULL, "%s%s data read by `mov eax,[D]` is a function", mname(c64), nosec ? " (no sections)" : "");
	CKR(fn_start(&r, TOFF(&a, X)) == NULL, "%s%s the call target named by the data is a function", mname(c64), nosec ? " (no sections)" : "");
	CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s%s G (control) is no function", mname(c64), nosec ? " (no sections)" : "");
	done(&r);
	as_free(&a);
}

static void c1b(int c64)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	static const char str[] = "/bin/sh -c 'echo HELLO; exit'";
	unsigned i;
	enum { S = 1 };

	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (c64) {
		E(&a, 3, 0x48, 0x8d, 0x3d);                     /* lea rdi, [rip + S] */
		as_fix(&a, FX_REL32, S, 0);
	} else {
		PUSHL(&a, S);
	}
	E(&a, 2, 0xff, 0xd0);                                   /* call eax (system, unknown) */
	RET(&a);
	L(&a, S);
	for (i = 0; i < sizeof str; i++)
		as_byte(&a, (uint8_t)str[i]);
	CKR(as_done(&a), "%s assemble", mname(c64));
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	CKR(fn_start(&r, TOFF(&a, S)) == NULL, "%s the string named as an argument is a function", mname(c64));
	done(&r);
	as_free(&a);
}

/* ---- C2 ---- */
static void c2_arm(void)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const uint32_t pool = 0x0c, abrt = 0x20, x = 0x60;

	ROW_BEGIN("ADV-C2a", "ARM literal pool behind bl abort: not read, the bl look-alike's target no function");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	W32(&a, 0xe59f0004u, 0);                                /* 0x00 ldr r0, [pc, #4] -> the pool at 0x0c */
	W32(&a, 0xeb000000u | (((abrt - 4u - 8u) >> 2) & 0xffffffu), 0);       /* 0x04 bl abort: its continuation (0x08) is read (owner Q1) */
	W32(&a, 0xe320f000u, 0);                                /* 0x08 nop */
	W32(&a, 0xeb000000u | (((x - pool - 8u) >> 2) & 0xffffffu), 0);        /* 0x0c the pool word: reads as bl X */
	while (a.n < abrt)
		W32(&a, 0xe7f000f0u, 0);
	W32(&a, 0xeafffffeu, 0);                                /* abort: b . */
	while (a.n < x)
		W32(&a, 0xe7f000f0u, 0);
	W32(&a, 0xe3a00001u, 0);                                /* X: mov r0,#1; bx lr */
	W32(&a, 0xe12fff1eu, 0);
	memset(&s, 0, sizeof s);
	s.em = 40;
	s.e_flags = 0x05000000u;
	s.text = a.b;
	s.text_n = a.n;
	w_elf(&r, &s);
	CKR(!insn_read_at(&r, ADV_TEXT + pool), "the literal pool word was read as an instruction");
	CKR(fn_start(&r, ADV_TEXT + x) == NULL, "the pool word's look-alike target X is a function");
	done(&r);
	as_free(&a);
	ROW_END();
}

static void c2_a64(void)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const uint32_t pool = 0x08, abrt = 0x20, x = 0x40;

	ROW_BEGIN("ADV-C2b", "AArch64 ldr literal pool behind bl abort: not read, the bl look-alike's target no function");
	as_init(&a, 0x200, ADV_BASE + ADV_TEXT);
	W32(&a, 0x58000000u | (((pool - 0u) >> 2) << 5), 0);   /* 0x00 ldr x0, pool */
	W32(&a, 0x94000000u | (((abrt - 4u) >> 2) & 0x3ffffffu), 0);           /* 0x04 bl abort */
	W32(&a, 0x94000000u | (((x - pool) >> 2) & 0x3ffffffu), 0);            /* 0x08 the pool: reads as bl X */
	W32(&a, 0, 0);
	while (a.n < abrt)
		W32(&a, 0, 0);
	W32(&a, 0x14000000u, 0);                                /* abort: b . */
	while (a.n < x)
		W32(&a, 0, 0);
	W32(&a, 0x52800020u, 0);                                /* X: mov w0,#1; ret */
	W32(&a, 0xd65f03c0u, 0);
	memset(&s, 0, sizeof s);
	s.c64 = 1;
	s.em = 183;
	s.text = a.b;
	s.text_n = a.n;
	w_elf(&r, &s);
	CKR(!insn_read_at(&r, ADV_TEXT + pool), "the literal pool word was read as an instruction");
	CKR(fn_start(&r, ADV_TEXT + x) == NULL, "the pool word's look-alike target X is a function");
	done(&r);
	as_free(&a);
	ROW_END();
}

static void c2_mips(int be)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	const uint64_t tva = ADV_BASE + ADV_TEXT;
	const uint32_t word = 0x08, x = 0x40;

	ROW_BEGIN("ADV-C2c", "MIPS bal over an embedded word: the word is data, its jal look-alike names no function");
	as_init(&a, 0x200, tva);
	W32(&a, 0x04110002u, be);                               /* 0x00 bal L (0x0c) */
	W32(&a, 0, be);                                         /* 0x04 nop */
	W32(&a, 0x0c000000u | (uint32_t)(((tva + x) >> 2) & 0x3ffffffu), be);  /* 0x08 the embedded word: reads as jal X */
	W32(&a, 0x8fe40000u, be);                               /* 0x0c L: lw a0, 0(ra) */
	W32(&a, 0x1000ffffu, be);                               /* b . */
	W32(&a, 0, be);
	while (a.n < x)
		W32(&a, 0, be);
	W32(&a, 0x24020001u, be);                               /* X: li v0,1; jr ra; nop */
	W32(&a, 0x03e00008u, be);
	W32(&a, 0, be);
	memset(&s, 0, sizeof s);
	s.em = 8;
	s.be = be;
	s.text = a.b;
	s.text_n = a.n;
	w_elf(&r, &s);
	CKR(!insn_read_at(&r, ADV_TEXT + word), "MIPS %s the embedded word was read as an instruction", be ? "BE" : "LE");
	CKR(fn_start(&r, ADV_TEXT + x) == NULL, "MIPS %s the embedded word's look-alike target X is a function", be ? "BE" : "LE");
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- C3 ---- */
static void c3(int c64, int kind)
{
	static const char *id[] = { "ADV-C3a", "ADV-C3b", "ADV-C3c" };
	static const char *what[] = { "an immediate naming the middle of an instruction: no function there", "a data word naming undecodable bytes: no function there",
				      "a data word naming ASCII text in .text: no function there" };
	struct as a;
	struct elf_spec s;
	struct wres r;
	uint8_t data[16];
	uint32_t k_off = 0;
	enum { G = 1, JUNK, TXT };

	ROW_BEGIN(id[kind], what[kind]);
	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	if (kind == 0) {
		E(&a, 1, 0xbb);                                 /* mov ebx, G + 2 (the second byte of `mov ebp,esp`) */
		as_fix(&a, FX_ABS32, G, 2);
	}
	CALL32(&a, G);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, G);
	BODY(&a);
	L(&a, JUNK);
	as_fill(&a, 8, 0xff);                                   /* FF FF: FF /7 is undefined */
	L(&a, TXT);
	{
		static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWX";
		unsigned i;

		for (i = 0; i < sizeof t - 1u; i++)
			as_byte(&a, (uint8_t)t[i]);
	}
	CKR(as_done(&a), "%s assemble", mname(c64));
	k_off = kind == 0 ? TOFF(&a, G) + 2u : kind == 1 ? TOFF(&a, JUNK) : TOFF(&a, TXT);
	x86_spec(&s, c64, &a);
	if (kind) {
		const uint64_t v = ADV_BASE + k_off;

		memset(data, 0, sizeof data);
		if (c64)
			memcpy(data, &v, 8);
		else {
			const uint32_t v32 = (uint32_t)v;
			memcpy(data, &v32, 4);
		}
		s.data = data;
		s.data_n = sizeof data;
	}
	w_elf(&r, &s);
	CKR(fn_start(&r, k_off) == NULL, "%s the constant's target %#x is a function", mname(c64), k_off);
	CKR(fn_start(&r, TOFF(&a, G)) != NULL && fn_end(&r, TOFF(&a, G)) == TOFF(&a, G) + BODY_LEN, "%s the real function G: %s, ends at %llu (want %u)",
	    mname(c64), fn_start(&r, TOFF(&a, G)) ? "present" : "absent", (unsigned long long)fn_end(&r, TOFF(&a, G)), TOFF(&a, G) + BODY_LEN);
	done(&r);
	as_free(&a);
	ROW_END();
}

/* ---- C4 ---- */
static void c4a(int c64)
{
	static const struct { uint8_t b[16]; uint8_t n; const char *name; } pad[] = {
		{ { 0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00 }, 6, "66 0F 1F 44 00 00" },
		{ { 0x0f, 0x1f, 0x80, 0x00, 0x00, 0x00, 0x00 }, 7, "0F 1F 80 00000000" },
		{ { 0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00 }, 10, "66 2E 0F 1F 84 .." },
		{ { 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc }, 7, "int3 x7" },
		{ { 0, 0, 0, 0, 0, 0, 0, 0 }, 8, "zero fill x8" },
		{ { 0x90, 0x90, 0x90, 0x90, 0x90 }, 5, "nop x5" },
	};
	unsigned k;

	ROW_BEGIN("ADV-C4a", "trailing padding of every kind is not the function's");
	for (k = 0; k < sizeof pad / sizeof *pad; k++) {
		struct as a;
		struct elf_spec s;
		struct wres r;
		unsigned i;
		enum { F = 1, G };

		as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
		CALL32(&a, F);
		CALL32(&a, G);
		RET(&a);
		L(&a, F);
		BODY(&a);
		for (i = 0; i < pad[k].n; i++)
			as_byte(&a, pad[k].b[i]);
		L(&a, G);
		BODY(&a);
		CKR(as_done(&a), "%s assemble", mname(c64));
		x86_spec(&s, c64, &a);
		w_elf(&r, &s);
		CKR(fn_end(&r, TOFF(&a, F)) == TOFF(&a, F) + BODY_LEN, "%s padding %s: F ends at %llu (want %u)", mname(c64), pad[k].name,
		    (unsigned long long)fn_end(&r, TOFF(&a, F)), TOFF(&a, F) + BODY_LEN);
		CKR(fn_start(&r, TOFF(&a, G)) != NULL, "%s padding %s: G is no function", mname(c64), pad[k].name);
		done(&r);
		as_free(&a);
	}
	ROW_END();
}

/* F: xor eax,eax; <nops>; L: dec ecx; jnz L; ret - the nop run is executed (it is the alignment of the loop head) */
static int c4b_sign(int c64, unsigned nops, struct kgenome_cfg_sign *out)
{
	struct as a;
	struct elf_spec s;
	struct wres r;
	struct kgenome_frame_src fsrc;
	struct kgenome_frame fr;
	struct kgenome_cfg_sign_req rq;
	const struct kgenome_func *f;
	unsigned i;
	int ok = 0;
	enum { F = 1, LP };

	as_init(&a, 0x400, ADV_BASE + ADV_TEXT);
	CALL32(&a, F);
	RET(&a);
	as_fill(&a, 3, 0xcc);
	L(&a, F);
	E(&a, 2, 0x31, 0xc0);
	for (i = 0; i < nops; i++)
		NOP(&a);
	L(&a, LP);
	E(&a, 2, 0xff, 0xc9);
	J8(&a, 0x75, LP);
	E(&a, 2, 0xff, 0xc0);
	RET(&a);
	if (!as_done(&a)) {
		as_free(&a);
		return 0;
	}
	x86_spec(&s, c64, &a);
	w_elf(&r, &s);
	memset(out, 0, sizeof *out);
	f = fn_start(&r, TOFF(&a, F));
	if (f) {
		memset(&fsrc, 0, sizeof fsrc);
		fsrc.obj = &r.o;
		fsrc.base = r.img;
		fsrc.size = r.n;
		fsrc.fs = &r.fs;
		fsrc.wk = r.wk;
		if (kgenome_frame_make(&fsrc, f->off, f->len, 0, &fr) == KGENOME_FRAME_OK) {
			memset(&rq, 0, sizeof rq);
			rq.g = &fr.cfg;
			ok = kgenome_cfg_sign(&rq, out) == KGENOME_OK;
		}
		kgenome_frame_release(&fr, NULL);
	}
	w_free(&r);
	as_free(&a);
	return ok;
}

static void c4b(int c64)
{
	struct kgenome_cfg_sign s1, s7;
	int ok1, ok7;

	ROW_BEGIN("ADV-C4b", "two functions that differ only in an executed nop run sign the same");
	ok1 = c4b_sign(c64, 1, &s1);
	ok7 = c4b_sign(c64, 7, &s7);
	CKR(ok1 && ok7, "%s signing: %d %d", mname(c64), ok1, ok7);
	CKR(ok1 && ok7 && s1.canon == s7.canon && s1.n_key == s7.n_key && !memcmp(s1.key, s7.key, s1.n_key * sizeof *s1.key),
	    "%s signatures differ with the nop count: canon %#llx vs %#llx, keys %u vs %u", mname(c64), (unsigned long long)s1.canon,
	    (unsigned long long)s7.canon, s1.n_key, s7.n_key);
	ROW_END();
}

/* The rows that fail today, each with the known-defect id of the sink it pins (adv_kit.h, KNOWN FAILURES; measured 2026-12-01 on main). */
static const struct adv_known KNOWN[] = {
	/* KNOWN DEFECT ADV-CODEPTR (2026-12-01, M): row ADV-C1a pins it */
	{ "ADV-C1a", "ADV-CODEPTR" },
	/* KNOWN DEFECT ADV-CODEPTR (2026-12-01, M): row ADV-C1b pins it */
	{ "ADV-C1b", "ADV-CODEPTR" },
	/* KNOWN DEFECT ADV-POOL (2026-12-01, M): row ADV-C2a pins it */
	{ "ADV-C2a", "ADV-POOL" },
	/* KNOWN DEFECT ADV-POOL (2026-12-01, M): row ADV-C2b pins it */
	{ "ADV-C2b", "ADV-POOL" },
	/* KNOWN DEFECT ADV-POOL (2026-12-01, M): row ADV-C2c pins it */
	{ "ADV-C2c", "ADV-POOL" },
	/* KNOWN DEFECT ADV-SEEDWORD (2026-12-01, M): row ADV-C3c pins it */
	{ "ADV-C3c", "ADV-SEEDWORD" },
};

int main(void)
{
	int c64;

	adv_known_set(KNOWN, (unsigned)(sizeof KNOWN / sizeof *KNOWN));
	for (c64 = 0; c64 < 2; c64++) {
		ROW_BEGIN("ADV-C1a", "data that reads as code, referenced as data: no function (with and without sections)");
		c1a(c64, 0);
		c1a(c64, 1);
		ROW_END();
		ROW_BEGIN("ADV-C1b", "an ASCII string in .text named as an argument: no function");
		c1b(c64);
		ROW_END();
		c3(c64, 0);
		c3(c64, 1);
		c3(c64, 2);
		c4a(c64);
		c4b(c64);
	}
	c2_arm();
	c2_a64();
	c2_mips(0);
	c2_mips(1);
	return adv_summary("adv_codedata");
}
